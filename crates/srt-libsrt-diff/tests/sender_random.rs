//! Random sender streams: pushes (ordered fragmentation and unordered single
//! packets), cumulative Light and Full/Small ACKs, NAK ranges including
//! sequence wrap, retransmission drains, TLPKTDROP expiry and time advances,
//! compared after every step.
//!
//! The fold tracks only what the scenario itself has sent, acknowledged and
//! expired (using the profile's documented threshold) so it never consults
//! either implementation to choose an input.

use std::collections::BTreeMap;

use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use srt_libsrt_diff::model::SEQUENCE_MASK;
use srt_libsrt_diff::{SenderAction, SenderProfile, SeqRange, oracle_available, run_sender_fresh};

/// Retransmission suppression floor plus one RTT estimate: NAK generation
/// never re-reports a position retransmitted less than 200 ms ago, where
/// srt-rs's queue-time suppression would hold it back and libsrt's pop-time
/// check would not be exercised deterministically.
const RETRANSMIT_COOLDOWN_US: u64 = 200_000;

#[derive(Clone, Debug)]
enum Step {
    Push {
        ordered: bool,
        packets: u32,
        tag: u8,
        remainder: u32,
    },
    Ack {
        target: u32,
        advertised_free: u8,
        full: bool,
    },
    Nak {
        start: u32,
        len: u32,
    },
    Retransmit,
    AdvanceMs(u32),
    Expire,
    DropReqSubmitted,
    RetireDrops,
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        10 => (prop::bool::weighted(0.7), 0u32..4, any::<u8>(), 0u32..1024)
            .prop_map(|(ordered, packets, tag, remainder)| Step::Push {
                ordered,
                packets,
                tag,
                remainder,
            }),
        6 => (0u32..2048, 0u8..32, prop::bool::weighted(0.7))
            .prop_map(|(target, advertised_free, full)| Step::Ack {
                target,
                advertised_free,
                full,
            }),
        4 => (0u32..4096, 1u32..6).prop_map(|(start, len)| Step::Nak { start, len }),
        3 => Just(Step::Retransmit),
        7 => prop_oneof![1u32..25, 25u32..300, 300u32..1_800]
            .prop_map(Step::AdvanceMs),
        4 => Just(Step::Expire),
        4 => Just(Step::DropReqSubmitted),
        4 => Just(Step::RetireDrops),
    ]
}

fn initial_seq() -> impl Strategy<Value = u32> {
    prop_oneof![
        Just(0u32),
        (0u32..64).prop_map(|back| SEQUENCE_MASK - back),
        0u32..=SEQUENCE_MASK,
    ]
}

struct Shadow {
    profile: SenderProfile,
    /// Live (not acknowledged, not expired) offsets from initial_seq and
    /// their submission time.
    live: BTreeMap<u64, u64>,
    base: u64,
    next: u64,
    /// libsrt/lib model relative flow-window balance (`m_iFlowWindowSize`).
    flow_window: i64,
    /// Retained tombstones at the front (`dropped` but not retired yet) and
    /// how many of that prefix have had their DROPREQ submitted.
    pending_dropped: u64,
    notified_dropped: u64,
    last_retransmit: BTreeMap<u64, u64>,
    pending_nak: Option<(u64, u64)>,
    now_us: u64,
}

impl Shadow {
    fn new(profile: SenderProfile) -> Self {
        Self {
            profile,
            live: BTreeMap::new(),
            base: 0,
            next: 0,
            flow_window: i64::from(profile.flow_window),
            pending_dropped: 0,
            notified_dropped: 0,
            last_retransmit: BTreeMap::new(),
            pending_nak: None,
            now_us: profile.time_base_us,
        }
    }

    fn seq(&self, offset: u64) -> u32 {
        (self.profile.initial_seq.wrapping_add(offset as u32)) & SEQUENCE_MASK
    }

    fn credit(&self) -> u64 {
        let in_flight = u64::try_from(self.live.len()).expect("live count fits u64");
        let negotiated = i64::from(self.profile.flow_window);
        let effective = self.flow_window.clamp(0, negotiated) as u64;
        if effective == 0 {
            return 0;
        }
        let flight = self.next.wrapping_sub(self.base);
        let to_boundary = effective.saturating_sub(flight);
        let window_left = u64::from(self.profile.flow_window).saturating_sub(in_flight);
        to_boundary.min(window_left)
    }

    fn push(&mut self, step: &Step) -> Option<SenderAction> {
        let Step::Push {
            ordered,
            packets,
            tag,
            remainder,
        } = step
        else {
            return None;
        };
        let credit = self.credit();
        if credit == 0 {
            return None;
        }
        let wanted = if *ordered {
            1 + u64::from(packets % 4)
        } else {
            1
        };
        let packets = wanted.min(credit);
        let max_payload = u64::from(self.profile.max_payload);
        let len = if *ordered {
            (packets - 1) * max_payload + 1 + u64::from(*remainder) % max_payload
        } else {
            1 + u64::from(*remainder) % max_payload
        };
        let payload: Vec<u8> = (0..len)
            .map(|i| tag.wrapping_add((i % 251) as u8))
            .collect();
        for offset in self.next..self.next + packets {
            self.live.insert(offset, self.now_us);
        }
        self.next += packets;
        Some(SenderAction::Push {
            payload,
            ordered: *ordered,
        })
    }

    fn ack(&mut self, step: &Step) -> Option<SenderAction> {
        let Step::Ack {
            target,
            advertised_free,
            full,
        } = step
        else {
            return None;
        };
        let ack_offset = u64::from(*target) % (self.next + 1);
        // libsrt sndDropTooLate already advanced its virtual m_iSndLastAck to
        // the physical front past pending TLPKTDROP tombstones. ACKs below
        // that front are stale: they retire no partial tombstones, do not
        // debit Lite credit, and cannot replace a Full advertisement.
        let physical_front = self.base + self.pending_dropped;
        if ack_offset >= physical_front && ack_offset > self.base && ack_offset <= self.next {
            let progress = ack_offset - self.base;
            let tomb_retired = progress.min(self.pending_dropped);
            let live_retired = progress - tomb_retired;
            self.live.retain(|&offset, _| offset >= ack_offset);
            self.base = ack_offset;
            self.pending_dropped -= tomb_retired;
            self.notified_dropped = self
                .notified_dropped
                .saturating_sub(tomb_retired.min(self.notified_dropped));
            // Cumulative ACK credits retired tombstones and consumes only
            // live progress from the relative flow window; a Full ACK below
            // overwrites this with its advertisement.
            self.flow_window += i64::try_from(tomb_retired).expect("tombstones fit i64")
                - i64::try_from(live_retired).expect("live progress fits i64");
        }
        let free = u32::from(*advertised_free).min(self.profile.flow_window);
        let advertised = if *full {
            if ack_offset >= physical_front {
                // set_peer_window with the current virtual physical anchor.
                self.flow_window = i64::from(free);
            }
            Some(free)
        } else {
            None
        };
        Some(SenderAction::Ack {
            ack_seq: self.seq(ack_offset),
            advertised_free: advertised,
        })
    }

    fn nak(&mut self, step: &Step) -> Option<SenderAction> {
        let Step::Nak { start, len } = step else {
            return None;
        };
        if self.pending_nak.is_some() || self.live.is_empty() {
            return None;
        }
        let eligible = |offset: u64| {
            self.last_retransmit
                .get(&offset)
                .is_none_or(|&at| self.now_us.saturating_sub(at) >= RETRANSMIT_COOLDOWN_US)
        };
        let mut runs = Vec::new();
        let mut current: Option<(u64, u64)> = None;
        for offset in self.base..self.next {
            if !self.live.contains_key(&offset) || !eligible(offset) {
                if let Some(run) = current.take() {
                    runs.push(run);
                }
                continue;
            }
            current = match current {
                Some((lo, hi)) if hi + 1 == offset => Some((lo, offset)),
                Some(run) => {
                    runs.push(run);
                    Some((offset, offset))
                }
                None => Some((offset, offset)),
            };
        }
        if let Some(run) = current {
            runs.push(run);
        }
        if runs.is_empty() {
            return None;
        }
        let (run_lo, run_hi) = runs[(u64::from(*start) % runs.len() as u64) as usize];
        let run_len = run_hi - run_lo + 1;
        let len = u64::from((*len).max(1)).min(run_len);
        let slack = run_len - len + 1;
        let lo = run_lo + (u64::from(*start) % slack);
        let hi = lo + len - 1;
        self.pending_nak = Some((lo, hi));
        Some(SenderAction::Nak {
            ranges: vec![SeqRange {
                first: self.seq(lo),
                last: self.seq(hi),
            }],
        })
    }

    fn retransmit(&mut self) -> Option<SenderAction> {
        if let Some((lo, hi)) = self.pending_nak.take() {
            for offset in lo..=hi {
                if self.live.contains_key(&offset) {
                    self.last_retransmit.insert(offset, self.now_us);
                }
            }
        }
        Some(SenderAction::RetransmitAll)
    }

    fn expire(&mut self) -> SenderAction {
        if self.profile.tlpktdrop {
            // SenderBuffer::drop_expired retires already-notified tombstones
            // before scanning for newly expired messages.
            self.retire_notified();
            let threshold_us = u64::from(self.profile.expiry_threshold_ms()) * 1_000;
            let mut dropped = 0u64;
            for &sent_at in self.live.values() {
                if self.now_us.saturating_sub(sent_at) > threshold_us {
                    dropped += 1;
                } else {
                    break;
                }
            }
            if dropped != 0 {
                let live_start = self.base + self.pending_dropped;
                self.live
                    .retain(|&offset, _| offset >= live_start + dropped);
                self.pending_dropped += dropped;
            }
        }
        SenderAction::Expire
    }

    fn advance(&mut self, step: &Step) -> Option<SenderAction> {
        let Step::AdvanceMs(ms) = step else {
            return None;
        };
        let ms = u64::from((*ms).max(1));
        self.now_us += ms * 1_000;
        Some(SenderAction::Advance(ms * 1_000))
    }

    fn retire_notified(&mut self) {
        let retired = self.notified_dropped;
        if retired == 0 {
            return;
        }
        self.base += retired;
        self.pending_dropped -= retired;
        self.notified_dropped -= retired;
        self.flow_window += i64::try_from(retired).expect("retired drops fit i64");
    }

    fn dropreq_submitted(&mut self) -> SenderAction {
        self.notified_dropped = self.pending_dropped;
        SenderAction::DropReqSubmitted
    }

    fn retire_drops(&mut self) -> SenderAction {
        self.retire_notified();
        SenderAction::RetireDrops
    }

    fn apply(&mut self, step: &Step) -> Option<SenderAction> {
        match step {
            Step::Push { .. } => self.push(step),
            Step::Ack { .. } => self.ack(step),
            Step::Nak { .. } => self.nak(step),
            Step::Retransmit => self.retransmit(),
            Step::AdvanceMs(_) => self.advance(step),
            Step::Expire => Some(self.expire()),
            Step::DropReqSubmitted => Some(self.dropreq_submitted()),
            Step::RetireDrops => Some(self.retire_drops()),
        }
    }
}

fn build_actions(profile: SenderProfile, steps: &[Step]) -> Vec<SenderAction> {
    let mut shadow = Shadow::new(profile);
    steps.iter().filter_map(|step| shadow.apply(step)).collect()
}

fn scenario() -> impl Strategy<Value = (SenderProfile, Vec<Step>)> {
    (
        initial_seq(),
        4u32..=48,
        (204u16..=300).prop_map(|quarter| quarter * 4),
        prop_oneof![Just(8u32), 8u32..=64],
        prop::bool::weighted(0.75),
        prop::collection::vec(step(), 1..=120),
    )
        .prop_map(
            |(initial_seq, flow_window, latency_ms, max_payload, tlpktdrop, steps)| {
                let profile = SenderProfile {
                    initial_seq,
                    flow_window,
                    latency_ms,
                    max_payload,
                    time_base_us: 10_000_000,
                    tlpktdrop,
                };
                (profile, steps)
            },
        )
}

#[test]
fn random_sender_action_streams_agree_with_libsrt() {
    if !oracle_available("random_sender_action_streams_agree_with_libsrt") {
        return;
    }
    let mut runner = TestRunner::new(Config {
        failure_persistence: None,
        ..Config::default()
    });
    let result = runner.run(&scenario(), |(profile, steps)| {
        let actions = build_actions(profile, &steps);
        let outcome = run_sender_fresh(profile, &actions).expect("oracle available");
        if let Err(divergence) = outcome {
            return Err(TestCaseError::fail(format!(
                "{divergence}\nprofile: {profile:?}\nactions: {actions:#?}"
            )));
        }
        Ok(())
    });
    if let Err(error) = result {
        panic!("{error}");
    }
}
