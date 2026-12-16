//! Shared sender model and trace comparison for the libsrt differential.
//!
//! Every synthetic time is a whole millisecond offset from the profile's time
//! base. The sender profile feeds a packet's source timestamp equal to its
//! submission time (elapsed microseconds from the time base): libsrt's
//! `CSndBuffer` derives both the wire timestamp and TLPKTDROP age from that
//! origin time, while srt-rs keeps a packet's source timestamp and its
//! submission `sent_time`; holding them equal isolates the buffer, ACK/NAK
//! and expiry state machines rather than timestamp skew between the two.

use std::fmt;

use crate::model::{Packet, SEQUENCE_MASK, SeqRange, canonical_ranges};

/// Largest flow window the sender profile accepts (the negotiated live
/// window ceiling).
pub const MAX_SENDER_WINDOW: u32 = 65_536;

/// Configuration shared by both senders in one scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SenderProfile {
    /// Peer initial sequence number.
    pub initial_seq: u32,
    /// Handshake-negotiated static flow window, in packets.
    pub flow_window: u32,
    /// Peer negotiated receive latency, in milliseconds. Must be a multiple
    /// of 4 so srt-rs's `latency * 125 / 100` threshold is a whole
    /// millisecond and can be aligned with libsrt's millisecond-granular
    /// drop gate.
    pub latency_ms: u16,
    /// Largest payload carried in one DATA packet.
    pub max_payload: u32,
    /// TSBPD/synthetic time base, microseconds since the epoch.
    pub time_base_us: u64,
    /// Whether sender-side TLPKTDROP is enabled.
    pub tlpktdrop: bool,
}

impl SenderProfile {
    /// Live sender profile with 120 ms latency, 1316-byte payloads and
    /// TLPKTDROP enabled.
    #[must_use]
    pub fn live(initial_seq: u32, flow_window: u32) -> Self {
        Self {
            initial_seq,
            flow_window,
            latency_ms: 120,
            max_payload: 1316,
            time_base_us: 10_000_000,
            tlpktdrop: true,
        }
    }

    /// srt-rs sender TLPKTDROP threshold in whole milliseconds.
    #[must_use]
    pub fn expiry_threshold_ms(&self) -> u32 {
        (u64::from(self.latency_ms) * 5 / 4).max(1_000) as u32
    }

    /// Whether libsrt's `SRTO_SNDDROPDELAY` can make `CUDT::sndDropTooLate`
    /// compute the same threshold as srt-rs.
    ///
    /// libsrt's formula is
    /// `max(latency + drop_delay, 1000) + 2 * COMM_SYN_INTERVAL_US / 1000`,
    /// so its minimum is 1020 ms. srt-rs's `max(1.25 * latency, 1000 ms)`
    /// falls below that until `1.25 * latency >= 1020 ms`, i.e. latency at
    /// least 816 ms. Below it the two implementations intentionally differ
    /// by libsrt's extra two-SYN control interval.
    #[must_use]
    pub fn expiry_threshold_is_aligned(&self) -> bool {
        self.expiry_threshold_ms() >= 1_020
    }

    /// libsrt `SRTO_SNDDROPDELAY` that makes `CUDT::sndDropTooLate` compute
    /// the same threshold when [`Self::expiry_threshold_is_aligned`]. At
    /// lower latency libsrt's 1020 ms floor dominates; see above.
    #[must_use]
    pub fn libsrt_drop_delay_ms(&self) -> i32 {
        self.expiry_threshold_ms() as i32 - 20 - i32::from(self.latency_ms)
    }
}

/// Position of a packet in its message (the PB field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    /// Whole message in one packet (11).
    Single,
    /// First fragment (10).
    First,
    /// Middle fragment (00).
    Middle,
    /// Last fragment (01).
    Last,
}

/// One DATA packet emitted by a sender: first transmission or
/// retransmission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentPacket {
    /// 31-bit sequence number.
    pub seq: u32,
    /// 26-bit message number.
    pub msgno: u32,
    /// Message boundary bits.
    pub position: Position,
    /// DATA order flag (O bit).
    pub order_flag: bool,
    /// Retransmission flag (R bit).
    pub retransmitted: bool,
    /// Source timestamp in microseconds from the profile time base.
    pub timestamp: u32,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

/// One sender action at the current synthetic time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SenderAction {
    /// Enqueue one application message.
    Push {
        /// Message bytes.
        payload: Vec<u8>,
        /// Whether to use the ordered message-fragmentation path. False is
        /// a single unordered packet; the payload must fit one packet.
        ordered: bool,
    },
    /// Process one cumulative ACK. `Some(free)` is a Full/Small ACK carrying
    /// advertised receive-buffer space; `None` is a Light ACK carrying no
    /// window advertisement.
    Ack {
        /// Next expected sequence (all earlier sequences acknowledged).
        ack_seq: u32,
        /// Advertised free receive-buffer packets, for a non-Light ACK.
        advertised_free: Option<u32>,
    },
    /// Process one peer loss report (NAK).
    Nak {
        /// Lost sequence ranges, inclusive and circular.
        ranges: Vec<SeqRange>,
    },
    /// Pop every pending retransmission at the current time.
    RetransmitAll,
    /// Advance synthetic time, microseconds (must be a whole millisecond).
    Advance(u64),
    /// One TLPKTDROP expiry scan: tombstone expired messages and return
    /// DROPREQ ranges, without crediting or retiring them yet. Pending
    /// tombstones form the virtual physical front used for ACK staleness and
    /// Full/Small advertisement gating.
    Expire,
    /// Mark pending DROPREQ ranges as submitted to the transport.
    DropReqSubmitted,
    /// Retire tombstones whose DROPREQs were submitted, applying the fake
    /// ACK credit and advancing the oldest-unacknowledged base.
    RetireDrops,
}

/// Result of a peer loss report on one sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NakOutcome {
    /// Report accepted; `dropped` lists tombstoned messages answered with
    /// DROPREQ (empty for a report naming only live packets).
    Applied {
        /// Tombstoned message ranges named by the report.
        dropped: Vec<SeqRange>,
    },
    /// Report queued beyond the visit budget.
    Deferred,
    /// Report shed because queued reports already cover a window.
    Shed,
    /// Report rejected. srt-rs validates all-or-none and rejects without
    /// committing, so its `dropped` is always empty; the libsrt shim mirrors
    /// libsrt's incremental commit, so `dropped` exposes DROPREQ ranges
    /// produced by valid tombstone ranges before a later invalid range
    /// rejected the report (and valid live ranges before it remain queued).
    /// Pinned as an explicit divergence.
    Rejected {
        /// DROPREQ ranges emitted by valid prefix ranges before rejection.
        dropped: Vec<SeqRange>,
    },
}

/// One TLPKTDROP expiry pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SenderExpiry {
    /// Canonical sequence positions dropped, in circular order from the
    /// profile initial sequence.
    pub ranges: Vec<SeqRange>,
    /// Number of dropped packets.
    pub packets: u32,
    /// Payload bytes released.
    pub bytes: u64,
}

/// Sender state visible after every step.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct SenderSnapshot {
    /// Oldest unacknowledged sequence.
    pub oldest_unacked: u32,
    /// Next sequence to assign.
    pub next_seq: u32,
    /// Retained unacknowledged packets.
    pub packets_in_buffer: u32,
    /// Packets queued for retransmission.
    pub packets_in_loss_list: u32,
    /// New-data window credit, in packets.
    pub remaining_window: u32,
    /// Cumulative positions newly inserted into the loss list by NAKs.
    pub total_lost: u64,
    /// Cumulative retransmissions emitted.
    pub total_retransmits: u64,
    /// Cumulative packets dropped by TLPKTDROP.
    pub total_dropped: u64,
    /// Cumulative payload bytes dropped by TLPKTDROP.
    pub total_dropped_bytes: u64,
}

/// Outcome of one sender step on one implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SenderStepOutcome {
    /// Nothing observable from this action.
    None,
    /// Packets emitted by a push (first transmissions).
    Pushed(Vec<SentPacket>),
    /// ACK processed; observable changes are in the snapshot.
    Acked,
    /// NAK result.
    Nak(NakOutcome),
    /// Packets emitted by draining retransmissions.
    Retransmitted(Vec<SentPacket>),
    /// TLPKTDROP pass result.
    Expired(SenderExpiry),
}

/// One step of a sender scenario.
pub trait Sender {
    /// Enqueue one message at `now_us` and return its first transmissions.
    fn push(&mut self, payload: &[u8], ordered: bool, now_us: u64) -> Vec<SentPacket>;
    /// Process a cumulative ACK. An ACK below the virtual physical front
    /// (oldest unacknowledged plus pending TLPKTDROP tombstones) is stale and
    /// must not retire tombstones, debit Lite credit, or apply an advertised
    /// Full/Small window.
    fn ack(&mut self, ack_seq: u32, advertised_free: Option<u32>);
    /// Process a peer loss report.
    fn nak(&mut self, ranges: &[SeqRange], now_us: u64) -> NakOutcome;
    /// Pop all pending retransmissions at `now_us`.
    fn retransmit_all(&mut self, now_us: u64) -> Vec<SentPacket>;
    /// Run one TLPKTDROP expiry scan at `now_us` (tombstone only).
    fn expire(&mut self, now_us: u64) -> SenderExpiry;
    /// Mark DROPREQ ranges emitted by earlier [`Self::expire`] calls as
    /// submitted to the transport (without retiring them yet).
    fn dropreq_submitted(&mut self);
    /// Retire notified tombstones, crediting their drop window.
    fn retire_drops(&mut self);
    /// Observable state after the step.
    fn snapshot(&self) -> SenderSnapshot;
}

/// The first observation on which the two senders disagree.
#[derive(Clone, Debug)]
pub struct SenderDivergence {
    /// Index of the step after which they disagreed.
    pub step: usize,
    /// That step.
    pub action: SenderAction,
    /// Synthetic time of the step.
    pub now_us: u64,
    /// The observation that differs.
    pub observable: &'static str,
    /// libsrt's value.
    pub libsrt: String,
    /// srt-rs's value.
    pub srt_rs: String,
}

impl fmt::Display for SenderDivergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "step {} {:?} at t={}us: {} differs\n  libsrt: {}\n  srt-rs: {}",
            self.step, self.action, self.now_us, self.observable, self.libsrt, self.srt_rs
        )
    }
}

/// What a sender scenario produced, identical on both sides when it returns
/// `Ok`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SenderTrace {
    /// First-transmission packets emitted by each push.
    pub pushes: Vec<Vec<SentPacket>>,
    /// Non-empty retransmission batches.
    pub retransmits: Vec<Vec<SentPacket>>,
    /// Non-empty TLPKTDROP drops.
    pub drops: Vec<SenderExpiry>,
    /// Snapshot after every step.
    pub snapshots: Vec<SenderSnapshot>,
}

fn apply(sender: &mut dyn Sender, action: &SenderAction, now_us: u64) -> SenderStepOutcome {
    match action {
        SenderAction::Push { payload, ordered } => {
            SenderStepOutcome::Pushed(sender.push(payload, *ordered, now_us))
        }
        SenderAction::Ack {
            ack_seq,
            advertised_free,
        } => {
            sender.ack(*ack_seq, *advertised_free);
            SenderStepOutcome::Acked
        }
        SenderAction::Nak { ranges } => SenderStepOutcome::Nak(sender.nak(ranges, now_us)),
        SenderAction::RetransmitAll => {
            SenderStepOutcome::Retransmitted(sender.retransmit_all(now_us))
        }
        SenderAction::Advance(_) => SenderStepOutcome::None,
        SenderAction::Expire => SenderStepOutcome::Expired(sender.expire(now_us)),
        SenderAction::DropReqSubmitted => {
            sender.dropreq_submitted();
            SenderStepOutcome::None
        }
        SenderAction::RetireDrops => {
            sender.retire_drops();
            SenderStepOutcome::None
        }
    }
}

fn record(trace: &mut SenderTrace, outcome: &SenderStepOutcome) {
    match outcome {
        SenderStepOutcome::Pushed(packets) => trace.pushes.push(packets.clone()),
        SenderStepOutcome::Retransmitted(packets) if !packets.is_empty() => {
            trace.retransmits.push(packets.clone());
        }
        SenderStepOutcome::Expired(expiry) if expiry.packets != 0 => {
            trace.drops.push(expiry.clone());
        }
        _ => {}
    }
}

/// Run `actions` on both senders, comparing every step's outcome and the
/// snapshot after it. Time starts at the profile's time base.
///
/// # Errors
/// The first [`SenderDivergence`].
pub fn run_sender(
    profile: SenderProfile,
    actions: &[SenderAction],
    libsrt: &mut dyn Sender,
    srt_rs: &mut dyn Sender,
) -> Result<SenderTrace, SenderDivergence> {
    let origin = profile.initial_seq;
    let mut now_us = profile.time_base_us;
    let mut trace = SenderTrace::default();
    for (step, action) in actions.iter().enumerate() {
        if let SenderAction::Advance(by) = action {
            now_us += by;
        }
        let diverge =
            |observable, libsrt: &dyn fmt::Debug, srt_rs: &dyn fmt::Debug| SenderDivergence {
                step,
                action: action.clone(),
                now_us,
                observable,
                libsrt: format!("{libsrt:#?}"),
                srt_rs: format!("{srt_rs:#?}"),
            };
        let expected = normalize_outcome(origin, apply(libsrt, action, now_us));
        let actual = normalize_outcome(origin, apply(srt_rs, action, now_us));
        if expected != actual {
            return Err(diverge("step outcome", &expected, &actual));
        }
        record(&mut trace, &expected);
        let expected = libsrt.snapshot();
        let actual = srt_rs.snapshot();
        if expected != actual {
            return Err(diverge("snapshot", &expected, &actual));
        }
        trace.snapshots.push(expected);
    }
    Ok(trace)
}

fn normalize_outcome(origin: u32, outcome: SenderStepOutcome) -> SenderStepOutcome {
    match outcome {
        SenderStepOutcome::Expired(mut expiry) => {
            expiry.ranges = canonical_ranges(origin, expiry.ranges);
            SenderStepOutcome::Expired(expiry)
        }
        SenderStepOutcome::Nak(NakOutcome::Applied { dropped }) => {
            SenderStepOutcome::Nak(NakOutcome::Applied {
                dropped: canonical_ranges(origin, dropped),
            })
        }
        other => other,
    }
}

/// [`run_sender`] against a fresh pair of senders for `profile`, or `None`
/// when the oracle is not built.
///
/// # Errors
/// The first [`SenderDivergence`].
pub fn run_sender_fresh(
    profile: SenderProfile,
    actions: &[SenderAction],
) -> Option<Result<SenderTrace, SenderDivergence>> {
    let mut libsrt = crate::libsrt_sender(profile)?;
    let mut srt_rs = crate::SrtRsSender::new(profile);
    Some(run_sender(profile, actions, libsrt.as_mut(), &mut srt_rs))
}

/// Build a deterministic push action whose payload splits into `packets`
/// blocks of at most `max_payload`.
///
/// # Panics
/// If `packets` is zero or `max_payload` is zero.
#[must_use]
pub fn fragmented_payload(packets: usize, max_payload: usize, tag: u8) -> Vec<u8> {
    assert!(packets > 0 && max_payload > 0);
    let len = (packets - 1) * max_payload + max_payload.div_ceil(2);
    (0..len)
        .map(|i| tag.wrapping_add((i % 251) as u8))
        .collect()
}

/// A single-packet message payload.
#[must_use]
pub fn single_payload(packet: &Packet) -> Vec<u8> {
    packet.payload.clone()
}

/// Sequence range helper for a single position.
#[must_use]
pub fn position(seq: u32) -> SeqRange {
    SeqRange {
        first: seq & SEQUENCE_MASK,
        last: seq & SEQUENCE_MASK,
    }
}
