//! Hand-written sender scenarios with known libsrt/native-buffer behavior.

#![allow(clippy::cognitive_complexity)]

use srt_libsrt_diff::sender_model::fragmented_payload;
use srt_libsrt_diff::{
    NakOutcome, Position, SenderAction, SenderProfile, SenderTrace, SentPacket, SeqRange,
    oracle_available, run_sender_fresh,
};

const WINDOW: u32 = 16;

fn agree(test: &str, profile: SenderProfile, actions: &[SenderAction]) -> Option<SenderTrace> {
    if !oracle_available(test) {
        return None;
    }
    match run_sender_fresh(profile, actions).expect("oracle available") {
        Ok(trace) => Some(trace),
        Err(divergence) => panic!("{test}: {divergence}"),
    }
}

fn single(_seq: u32, tag: u8) -> SenderAction {
    SenderAction::Push {
        payload: vec![tag, tag ^ 0x55, 0, 1],
        ordered: false,
    }
}

#[test]
fn push_fragmentation_sequence_and_message_numbers_match_libsrt() {
    let profile = SenderProfile::live(0x7FFF_FFFE, WINDOW);
    let three = fragmented_payload(3, profile.max_payload as usize, 0x11);
    let two = fragmented_payload(2, profile.max_payload as usize, 0x44);
    let actions = [
        single(0, 0xAA),
        SenderAction::Push {
            payload: three.clone(),
            ordered: true,
        },
        SenderAction::Push {
            payload: two.clone(),
            ordered: true,
        },
    ];
    let Some(trace) = agree(
        "push_fragmentation_sequence_and_message_numbers_match_libsrt",
        profile,
        &actions,
    ) else {
        return;
    };
    assert_eq!(trace.pushes.len(), 3);
    let first: &[SentPacket] = &trace.pushes[0];
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].seq, 0x7FFF_FFFE);
    assert_eq!(first[0].msgno, 1);
    assert_eq!(first[0].position, Position::Single);
    assert!(!first[0].order_flag);
    assert!(!first[0].retransmitted);
    assert_eq!(first[0].timestamp, 0);
    assert_eq!(first[0].payload, vec![0xAA, 0xFF, 0, 1]);

    let second = &trace.pushes[1];
    assert_eq!(second.len(), 3);
    assert_eq!(
        second.iter().map(|p| p.seq).collect::<Vec<_>>(),
        [0x7FFF_FFFF, 0, 1]
    );
    assert!(second.iter().all(|p| p.msgno == 2 && p.order_flag));
    assert_eq!(
        second.iter().map(|p| p.position).collect::<Vec<_>>(),
        [Position::First, Position::Middle, Position::Last]
    );
    assert_eq!(
        second
            .iter()
            .flat_map(|p| p.payload.iter().copied())
            .collect::<Vec<_>>(),
        three
    );

    let third = &trace.pushes[2];
    assert_eq!(third.len(), 2);
    assert_eq!(third.iter().map(|p| p.seq).collect::<Vec<_>>(), [2, 3]);
    assert!(third.iter().all(|p| p.msgno == 3 && p.order_flag));
    assert_eq!(
        third.iter().map(|p| p.position).collect::<Vec<_>>(),
        [Position::First, Position::Last]
    );
    assert_eq!(
        third
            .iter()
            .flat_map(|p| p.payload.iter().copied())
            .collect::<Vec<_>>(),
        two
    );

    let last = trace.snapshots.last().expect("snapshot per step");
    assert_eq!(last.next_seq, 4);
    assert_eq!(last.oldest_unacked, 0x7FFF_FFFE);
    assert_eq!(last.packets_in_buffer, 6);
    assert_eq!(last.remaining_window, WINDOW - 6);
}

#[test]
fn cumulative_acks_lite_and_full_credit_match_libsrt() {
    let profile = SenderProfile::live(1000, 8);
    let actions = [
        single(0, 1),
        single(0, 2),
        single(0, 3),
        single(0, 4),
        // Light ACK: retires 1000 and 1001 without recycling their credit.
        SenderAction::Ack {
            ack_seq: 1002,
            advertised_free: None,
        },
        single(0, 5),
        single(0, 6),
        single(0, 7),
        single(0, 8),
        // Full ACK of the whole flight advertising four free slots.
        SenderAction::Ack {
            ack_seq: 1008,
            advertised_free: Some(4),
        },
        single(0, 9),
        // Stale Light ACK before the oldest unacknowledged sequence.
        SenderAction::Ack {
            ack_seq: 1000,
            advertised_free: None,
        },
        // Stale Full ACK must not reopen credit.
        SenderAction::Ack {
            ack_seq: 1000,
            advertised_free: Some(8),
        },
    ];
    let Some(trace) = agree(
        "cumulative_acks_lite_and_full_credit_match_libsrt",
        profile,
        &actions,
    ) else {
        return;
    };
    let after_push4 = &trace.snapshots[3];
    assert_eq!(after_push4.remaining_window, 4);
    assert_eq!(after_push4.oldest_unacked, 1000);
    assert_eq!(after_push4.next_seq, 1004);
    assert_eq!(after_push4.packets_in_buffer, 4);

    let after_lite = &trace.snapshots[4];
    assert_eq!(after_lite.oldest_unacked, 1002);
    assert_eq!(after_lite.packets_in_buffer, 2);
    assert_eq!(
        after_lite.remaining_window, 4,
        "a Light ACK retires packets without recycling their credit"
    );

    let after_push8 = &trace.snapshots[8];
    assert_eq!(after_push8.remaining_window, 0);
    assert_eq!(after_push8.next_seq, 1008);

    let after_full = &trace.snapshots[9];
    assert_eq!(after_full.oldest_unacked, 1008);
    assert_eq!(after_full.next_seq, 1008);
    assert_eq!(after_full.packets_in_buffer, 0);
    assert_eq!(after_full.remaining_window, 4);

    let last = trace.snapshots.last().expect("snapshot per step");
    assert_eq!(last.oldest_unacked, 1008);
    assert_eq!(last.next_seq, 1009);
    assert_eq!(last.remaining_window, 3);
}

#[test]
fn nak_retransmits_exact_blocks_with_rexmit_flag_and_original_stamp() {
    let profile = SenderProfile::live(100, WINDOW);
    let frag = fragmented_payload(3, profile.max_payload as usize, 0x31);
    let actions = [
        SenderAction::Push {
            payload: frag.clone(),
            ordered: true,
        },
        SenderAction::Advance(1_000),
        single(0, 0x99),
        SenderAction::Nak {
            ranges: vec![
                SeqRange {
                    first: 100,
                    last: 100,
                },
                SeqRange {
                    first: 102,
                    last: 102,
                },
            ],
        },
        SenderAction::RetransmitAll,
        SenderAction::Advance(200_000),
        SenderAction::Nak {
            ranges: vec![SeqRange {
                first: 101,
                last: 101,
            }],
        },
        SenderAction::RetransmitAll,
    ];
    let Some(trace) = agree(
        "nak_retransmits_exact_blocks_with_rexmit_flag_and_original_stamp",
        profile,
        &actions,
    ) else {
        return;
    };
    assert_eq!(trace.retransmits.len(), 2);
    let first = &trace.retransmits[0];
    assert_eq!(first.iter().map(|p| p.seq).collect::<Vec<_>>(), [100, 102]);
    assert_eq!(first[0].position, Position::First);
    assert_eq!(first[1].position, Position::Last);
    assert!(first.iter().all(|p| p.retransmitted && p.order_flag));
    assert!(first.iter().all(|p| p.msgno == 1 && p.timestamp == 0));
    assert_eq!(
        first[0].payload,
        frag[..profile.max_payload as usize].to_vec()
    );
    assert_eq!(
        first[1].payload,
        frag[2 * profile.max_payload as usize..].to_vec()
    );

    let second = &trace.retransmits[1];
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].seq, 101);
    assert_eq!(second[0].position, Position::Middle);
    assert_eq!(
        second[0].payload,
        frag[profile.max_payload as usize..2 * profile.max_payload as usize].to_vec()
    );
    assert_eq!(second[0].timestamp, 0);

    let last = trace.snapshots.last().expect("snapshot");
    assert_eq!(last.total_lost, 3);
    assert_eq!(last.total_retransmits, 3);
    assert_eq!(last.packets_in_loss_list, 0);
}

#[test]
fn tlpktdrop_drops_only_prefix_past_aligned_threshold() {
    let profile = SenderProfile {
        latency_ms: 1_000,
        ..SenderProfile::live(1000, WINDOW)
    };
    assert_eq!(profile.expiry_threshold_ms(), 1_250);
    assert!(profile.expiry_threshold_is_aligned());
    assert_eq!(profile.libsrt_drop_delay_ms(), 230);
    let actions = [
        SenderAction::Push {
            payload: fragmented_payload(2, profile.max_payload as usize, 0x71),
            ordered: true,
        },
        SenderAction::Advance(500_000),
        single(0, 0x44),
        SenderAction::Advance(749_000),
        SenderAction::Expire,
        SenderAction::Advance(1_000),
        SenderAction::Expire,
        SenderAction::Advance(1_000),
        SenderAction::Expire,
        SenderAction::DropReqSubmitted,
        SenderAction::RetireDrops,
    ];
    let Some(trace) = agree(
        "tlpktdrop_drops_only_prefix_past_aligned_threshold",
        profile,
        &actions,
    ) else {
        return;
    };
    assert_eq!(trace.drops.len(), 1);
    let drop = &trace.drops[0];
    assert_eq!(
        drop.ranges,
        [SeqRange {
            first: 1000,
            last: 1001
        }]
    );
    assert_eq!(drop.packets, 2);
    assert_eq!(
        drop.bytes,
        u64::from(profile.max_payload + profile.max_payload.div_ceil(2))
    );
    let before = &trace.snapshots[7];
    assert_eq!(before.total_dropped, 0, "exact threshold is not exceeded");
    let tombstoned = &trace.snapshots[8];
    assert_eq!(tombstoned.oldest_unacked, 1000);
    assert_eq!(tombstoned.next_seq, 1003);
    assert_eq!(tombstoned.packets_in_buffer, 3);
    assert_eq!(tombstoned.total_dropped, 2);
    assert_eq!(tombstoned.total_dropped_bytes, drop.bytes);
    let submitted = &trace.snapshots[9];
    assert_eq!(submitted, tombstoned);
    let retired = &trace.snapshots[10];
    assert_eq!(retired.oldest_unacked, 1002);
    assert_eq!(retired.packets_in_buffer, 1);
    assert_eq!(retired.remaining_window, WINDOW - 1);
    assert_eq!(retired.total_dropped, 2);
    assert_eq!(retired.total_dropped_bytes, drop.bytes);
}

#[test]
fn nak_across_a_wrap_and_ack_independent_of_retransmit_credit() {
    let profile = SenderProfile::live(0x7FFF_FFFD, 8);
    let actions = [
        single(0, 1),
        single(0, 2),
        single(0, 3),
        single(0, 4),
        // Close new-data credit with a Full ACK carrying zero free slots.
        SenderAction::Ack {
            ack_seq: 0x7FFF_FFFD,
            advertised_free: Some(0),
        },
        SenderAction::Nak {
            ranges: vec![SeqRange {
                first: 0x7FFF_FFFE,
                last: 0,
            }],
        },
        SenderAction::RetransmitAll,
    ];
    let Some(trace) = agree(
        "nak_across_a_wrap_and_ack_independent_of_retransmit_credit",
        profile,
        &actions,
    ) else {
        return;
    };
    assert_eq!(trace.snapshots[3].remaining_window, 4);
    let closed = &trace.snapshots[4];
    assert_eq!(closed.remaining_window, 0);
    let retransmitted = &trace.retransmits[0];
    assert_eq!(
        retransmitted.iter().map(|p| p.seq).collect::<Vec<_>>(),
        [0x7FFF_FFFE, 0x7FFF_FFFF, 0]
    );
    let last = trace.snapshots.last().expect("snapshot");
    assert_eq!(last.total_lost, 3);
    assert_eq!(last.total_retransmits, 3);
    assert_eq!(last.packets_in_loss_list, 0);
}

#[test]
fn nak_of_only_live_positions_applies_without_dropreq() {
    let profile = SenderProfile::live(500, WINDOW);
    let actions = [
        single(0, 1),
        single(0, 2),
        SenderAction::Nak {
            ranges: vec![SeqRange {
                first: 500,
                last: 501,
            }],
        },
    ];
    let Some(trace) = agree(
        "nak_of_only_live_positions_applies_without_dropreq",
        profile,
        &actions,
    ) else {
        return;
    };
    assert_eq!(trace.snapshots[2].packets_in_loss_list, 2);
    assert_eq!(trace.snapshots[2].total_lost, 2);
}

#[test]
fn empty_expiry_and_disabled_tlpktdrop_are_no_ops() {
    let profile = SenderProfile {
        tlpktdrop: false,
        ..SenderProfile::live(0, 8)
    };
    let actions = [
        single(0, 1),
        SenderAction::Advance(5_000_000),
        SenderAction::Expire,
    ];
    let Some(trace) = agree(
        "empty_expiry_and_disabled_tlpktdrop_are_no_ops",
        profile,
        &actions,
    ) else {
        return;
    };
    assert!(trace.drops.is_empty());
}

/// TLPKTDROP raises libsrt's relative flow-window credit above the
/// negotiated/congestion-window ceiling. A later cumulative ACK must let the
/// effective boundary slide with the ACK: libsrt keeps `m_iFlowWindowSize`
/// relative (4 -> 6 after dropping 2, then 6 -> 5 on a Lite ACK at 3) and
/// caps it at the LiveCC congestion window 4, leaving `4 - 1 = 3` credits.
/// srt-rs models the same relative flow balance, so both now report 3.
#[test]
fn tlpktdrop_lite_ack_credit_matches_libsrt() {
    let profile = SenderProfile {
        latency_ms: 856,
        max_payload: 8,
        tlpktdrop: true,
        ..SenderProfile::live(0, 4)
    };
    assert!(profile.expiry_threshold_is_aligned());
    let actions = [
        SenderAction::Push {
            payload: (0..9).collect(),
            ordered: true,
        },
        SenderAction::Advance(1_071_000),
        SenderAction::Expire,
        SenderAction::DropReqSubmitted,
        single(0, 10),
        single(0, 11),
        SenderAction::Ack {
            ack_seq: 3,
            advertised_free: None,
        },
        SenderAction::RetireDrops,
    ];
    let Some(trace) = agree(
        "tlpktdrop_lite_ack_credit_matches_libsrt",
        profile,
        &actions,
    ) else {
        return;
    };
    assert_eq!(trace.drops.len(), 1);
    assert_eq!(trace.drops[0].packets, 2);
    let after_drop = &trace.snapshots[2];
    assert_eq!(after_drop.oldest_unacked, 0);
    assert_eq!(after_drop.next_seq, 2);
    assert_eq!(after_drop.packets_in_buffer, 2);
    assert_eq!(after_drop.remaining_window, 2);
    let after_submit = &trace.snapshots[3];
    assert_eq!(after_submit, after_drop);
    let before_ack = &trace.snapshots[5];
    assert_eq!(before_ack.oldest_unacked, 0);
    assert_eq!(before_ack.next_seq, 4);
    assert_eq!(before_ack.packets_in_buffer, 4);
    assert_eq!(before_ack.remaining_window, 0);
    let after_ack = &trace.snapshots[6];
    assert_eq!(after_ack.oldest_unacked, 3);
    assert_eq!(after_ack.next_seq, 4);
    assert_eq!(after_ack.packets_in_buffer, 1);
    assert_eq!(after_ack.remaining_window, 3);
    // Retire after the ACK has already retired both tombstones is a no-op.
    assert_eq!(&trace.snapshots[7], after_ack);
}

/// Same TLPKTDROP/window-accounting boundary from the other ACK side: a
/// Full/Small ACK with zero advertised free space closes the relative flow
/// window, then TLPKTDROP adds the two dropped packets back (credit 2).
/// srt-rs models the same relative balance and now agrees on credit 2 rather
/// than reporting 0 from a fixed absolute boundary.
#[test]
fn tlpktdrop_zero_full_ack_credit_matches_libsrt_after_expiry() {
    let profile = SenderProfile {
        latency_ms: 856,
        max_payload: 8,
        tlpktdrop: true,
        ..SenderProfile::live(0, 4)
    };
    let actions = [
        SenderAction::Push {
            payload: (0..9).collect(),
            ordered: true,
        },
        SenderAction::Advance(1_071_000),
        SenderAction::Ack {
            ack_seq: 0,
            advertised_free: Some(0),
        },
        SenderAction::Expire,
        SenderAction::DropReqSubmitted,
        SenderAction::RetireDrops,
    ];
    let Some(trace) = agree(
        "tlpktdrop_zero_full_ack_credit_matches_libsrt_after_expiry",
        profile,
        &actions,
    ) else {
        return;
    };
    assert_eq!(trace.snapshots[2].remaining_window, 0);
    let tombstoned = &trace.snapshots[3];
    assert_eq!(tombstoned.oldest_unacked, 0);
    assert_eq!(tombstoned.next_seq, 2);
    assert_eq!(tombstoned.packets_in_buffer, 2);
    assert_eq!(tombstoned.remaining_window, 0);
    assert_eq!(tombstoned.total_dropped, 2);
    assert_eq!(tombstoned.total_dropped_bytes, 9);
    assert_eq!(&trace.snapshots[4], tombstoned);
    let retired = &trace.snapshots[5];
    assert_eq!(retired.oldest_unacked, 2);
    assert_eq!(retired.next_seq, 2);
    assert_eq!(retired.packets_in_buffer, 0);
    assert_eq!(retired.remaining_window, 2);
    assert_eq!(retired.total_dropped, 2);
    assert_eq!(retired.total_dropped_bytes, 9);
}

/// Below 816 ms latency libsrt's `sndDropTooLate` minimum is 1020 ms while
/// srt-rs uses the draft's `max(1.25 * latency, 1000 ms)`. The differential
/// pins that policy difference instead of hiding it: the aligned scenarios
/// configure latency >= 816 ms.
#[test]
fn low_latency_sender_drop_threshold_differs_from_libsrt_by_one_syn_interval() {
    let profile = SenderProfile::live(0, 8);
    assert!(!profile.expiry_threshold_is_aligned());
    if !oracle_available(
        "low_latency_sender_drop_threshold_differs_from_libsrt_by_one_syn_interval",
    ) {
        return;
    }
    let actions = [
        single(0, 1),
        SenderAction::Advance(1_001_000),
        SenderAction::Expire,
    ];
    let mut libsrt = srt_libsrt_diff::libsrt_sender(profile).expect("oracle");
    let mut srt_rs = srt_libsrt_diff::SrtRsSender::new(profile);
    let divergence = srt_libsrt_diff::run_sender(profile, &actions, libsrt.as_mut(), &mut srt_rs)
        .expect_err("libsrt keeps the packet for another 19 ms");
    assert_eq!(divergence.step, 2);
    assert!(divergence.libsrt.contains("packets: 0"), "{divergence}");
    assert!(divergence.srt_rs.contains("packets: 1"), "{divergence}");
}

#[test]
fn nak_outcome_for_sent_positions_is_applied() {
    let profile = SenderProfile::live(10, 4);
    let action = SenderAction::Nak {
        ranges: vec![SeqRange {
            first: 10,
            last: 10,
        }],
    };
    let Some(trace) = agree(
        "nak_outcome_for_sent_positions_is_applied",
        profile,
        &[single(0, 7), action],
    ) else {
        return;
    };
    assert_eq!(trace.snapshots[1].packets_in_loss_list, 1);
}

#[test]
fn a_loss_report_past_the_newest_sent_packet_is_rejected_by_both() {
    let profile = SenderProfile::live(10, 4);
    let actions = [
        single(0, 7),
        SenderAction::Nak {
            ranges: vec![SeqRange {
                first: 12,
                last: 12,
            }],
        },
    ];
    let Some(trace) = agree(
        "a_loss_report_past_the_newest_sent_packet_is_rejected_by_both",
        profile,
        &actions,
    ) else {
        return;
    };
    assert_eq!(trace.snapshots[1].packets_in_loss_list, 0);
    let _ = NakOutcome::Rejected {
        dropped: Vec::new(),
    };
}

/// NAK into a retained tombstone returns the DROPREQ range. For a complete
/// dropped message range, libsrt's `processCtrlLossReport` DROPREQ and srt-rs's
/// `DroppedMessage` range match exactly.
#[test]
fn nak_into_fragmented_tombstone_full_range_matches_libsrt() {
    let profile = SenderProfile {
        latency_ms: 856,
        max_payload: 8,
        tlpktdrop: true,
        ..SenderProfile::live(0, 8)
    };
    let payload: Vec<u8> = (0..9).collect();
    let actions = [
        SenderAction::Push {
            payload: payload.clone(),
            ordered: true,
        },
        SenderAction::Advance(1_071_000),
        SenderAction::Expire,
        SenderAction::Nak {
            ranges: vec![SeqRange { first: 0, last: 1 }],
        },
    ];
    let Some(trace) = agree(
        "nak_into_fragmented_tombstone_full_range_matches_libsrt",
        profile,
        &actions,
    ) else {
        return;
    };
    assert_eq!(trace.snapshots[2].total_dropped, 2);
    assert_eq!(trace.snapshots[3].packets_in_loss_list, 0);
    assert_eq!(trace.snapshots[3].total_lost, 0);

    use srt_libsrt_diff::Sender;
    let mut libsrt = srt_libsrt_diff::libsrt_sender(profile).expect("oracle");
    let mut srt_rs = srt_libsrt_diff::SrtRsSender::new(profile);
    let now = profile.time_base_us;
    libsrt.push(&payload, true, now);
    srt_rs.push(&payload, true, now);
    let expired_at = now + 1_071_000;
    libsrt.expire(expired_at);
    srt_rs.expire(expired_at);
    let range = SeqRange { first: 0, last: 1 };
    let expected = libsrt.nak(&[range], expired_at);
    let actual = srt_rs.nak(&[range], expired_at);
    assert_eq!(actual, expected);
    assert_eq!(
        expected,
        NakOutcome::Applied {
            dropped: vec![range]
        }
    );
}

/// libsrt's DROPREQ for a NAK names the loss-report subrange below
/// `m_iSndLastAck`; srt-rs's tombstone answer names the whole dropped message
/// run. Pin this explicit subrange divergence rather than claiming arbitrary
/// tombstone NAK ranges agree.
#[test]
fn nak_subrange_of_fragmented_tombstone_is_an_explicit_divergence() {
    let profile = SenderProfile {
        latency_ms: 856,
        max_payload: 8,
        tlpktdrop: true,
        ..SenderProfile::live(0, 8)
    };
    let payload: Vec<u8> = (0..9).collect();
    if !oracle_available("nak_subrange_of_fragmented_tombstone_is_an_explicit_divergence") {
        return;
    }
    use srt_libsrt_diff::Sender;
    let mut libsrt = srt_libsrt_diff::libsrt_sender(profile).expect("oracle");
    let mut srt_rs = srt_libsrt_diff::SrtRsSender::new(profile);
    let now = profile.time_base_us;
    libsrt.push(&payload, true, now);
    srt_rs.push(&payload, true, now);
    let expired_at = now + 1_071_000;
    libsrt.expire(expired_at);
    srt_rs.expire(expired_at);
    let subrange = SeqRange { first: 1, last: 1 };
    assert_eq!(
        libsrt.nak(&[subrange], expired_at),
        NakOutcome::Applied {
            dropped: vec![subrange]
        }
    );
    assert_eq!(
        srt_rs.nak(&[subrange], expired_at),
        NakOutcome::Applied {
            dropped: vec![SeqRange { first: 0, last: 1 }]
        }
    );
}

#[test]
fn pending_tombstone_lite_ack_below_physical_front_is_ignored() {
    let profile = SenderProfile {
        latency_ms: 856,
        max_payload: 8,
        tlpktdrop: true,
        ..SenderProfile::live(0, 8)
    };
    let actions = [
        single(0, 1),
        single(0, 2),
        SenderAction::Advance(500_000),
        single(0, 3),
        single(0, 4),
        SenderAction::Advance(571_000),
        SenderAction::Expire,
        SenderAction::Ack {
            ack_seq: 1,
            advertised_free: None,
        },
    ];
    let Some(trace) = agree(
        "pending_tombstone_lite_ack_below_physical_front_is_ignored",
        profile,
        &actions,
    ) else {
        return;
    };
    let after_expire = &trace.snapshots[6];
    assert_eq!(after_expire.oldest_unacked, 0);
    assert_eq!(after_expire.next_seq, 4);
    assert_eq!(after_expire.packets_in_buffer, 4);
    assert_eq!(after_expire.remaining_window, 4);
    assert_eq!(after_expire.total_dropped, 2);
    // The ACK at 1 enters only part of the pending tombstone prefix [0, 2):
    // libsrt's virtual base is already 2, so both implementations ignore it.
    assert_eq!(&trace.snapshots[7], after_expire);
}

#[test]
fn pending_tombstone_full_ack_at_pre_drop_base_is_ignored() {
    let profile = SenderProfile {
        latency_ms: 856,
        max_payload: 8,
        tlpktdrop: true,
        ..SenderProfile::live(0, 8)
    };
    let actions = [
        single(0, 1),
        single(0, 2),
        SenderAction::Advance(500_000),
        single(0, 3),
        single(0, 4),
        SenderAction::Advance(571_000),
        SenderAction::Expire,
        SenderAction::Ack {
            ack_seq: 0,
            advertised_free: Some(1),
        },
    ];
    let Some(trace) = agree(
        "pending_tombstone_full_ack_at_pre_drop_base_is_ignored",
        profile,
        &actions,
    ) else {
        return;
    };
    let after_expire = &trace.snapshots[6];
    assert_eq!(after_expire.oldest_unacked, 0);
    assert_eq!(after_expire.remaining_window, 4);
    // Naming the pre-drop logical base 0 is below the virtual physical base
    // 2: the Full/Small advertisement of 1 must not replace the flow window.
    assert_eq!(&trace.snapshots[7], after_expire);
}

/// libsrt commits validated ranges incrementally before hitting an invalid
/// tail, while srt-rs intentionally validates a loss report all-or-none.
/// Pin that explicit divergence: the same rejected report leaves the valid
/// prefix queued in libsrt and leaves srt-rs untouched.
#[test]
fn nak_invalid_tail_commits_valid_prefix_in_libsrt_but_is_all_or_none_in_srt_rs() {
    let profile = SenderProfile::live(10, 8);
    if !oracle_available(
        "nak_invalid_tail_commits_valid_prefix_in_libsrt_but_is_all_or_none_in_srt_rs",
    ) {
        return;
    }
    use srt_libsrt_diff::Sender;
    let mut libsrt = srt_libsrt_diff::libsrt_sender(profile).expect("oracle");
    let mut srt_rs = srt_libsrt_diff::SrtRsSender::new(profile);
    let now = profile.time_base_us;
    assert_eq!(libsrt.push(&[1, 2, 3], false, now).len(), 1);
    assert_eq!(srt_rs.push(&[1, 2, 3], false, now).len(), 1);
    assert_eq!(libsrt.push(&[4, 5, 6], false, now).len(), 1);
    assert_eq!(srt_rs.push(&[4, 5, 6], false, now).len(), 1);

    let report = [
        SeqRange {
            first: 10,
            last: 10,
        },
        // Sequence 12 is past the newest sent sequence (11).
        SeqRange {
            first: 12,
            last: 12,
        },
    ];
    assert_eq!(
        libsrt.nak(&report, now),
        NakOutcome::Rejected {
            dropped: Vec::new()
        }
    );
    assert_eq!(
        srt_rs.nak(&report, now),
        NakOutcome::Rejected {
            dropped: Vec::new()
        }
    );

    let lib_snapshot = libsrt.snapshot();
    let rs_snapshot = srt_rs.snapshot();
    assert_eq!(lib_snapshot.total_lost, 1);
    assert_eq!(lib_snapshot.packets_in_loss_list, 1);
    assert_eq!(rs_snapshot.total_lost, 0);
    assert_eq!(rs_snapshot.packets_in_loss_list, 0);

    let lib_retransmits = libsrt.retransmit_all(now);
    assert_eq!(lib_retransmits.len(), 1);
    assert_eq!(lib_retransmits[0].seq, 10);
    assert!(srt_rs.retransmit_all(now).is_empty());
}

/// libsrt commits a valid tombstone range's DROPREQ before rejecting a later
/// invalid range; expose that prefix in `NakOutcome::Rejected { dropped }`.
/// srt-rs validates all-or-none, so its rejected outcome carries no prefix.
#[test]
fn nak_invalid_tail_exposes_committed_prefix_dropreq_from_libsrt() {
    let profile = SenderProfile {
        latency_ms: 856,
        max_payload: 8,
        tlpktdrop: true,
        ..SenderProfile::live(0, 8)
    };
    if !oracle_available("nak_invalid_tail_exposes_committed_prefix_dropreq_from_libsrt") {
        return;
    }
    use srt_libsrt_diff::Sender;
    let mut libsrt = srt_libsrt_diff::libsrt_sender(profile).expect("oracle");
    let mut srt_rs = srt_libsrt_diff::SrtRsSender::new(profile);
    let now = profile.time_base_us;
    let payload: Vec<u8> = (0..9).collect();
    assert_eq!(libsrt.push(&payload, true, now).len(), 2);
    assert_eq!(srt_rs.push(&payload, true, now).len(), 2);
    let expired_at = now + 1_071_000;
    let expiry = libsrt.expire(expired_at);
    assert_eq!(expiry.packets, 2);
    assert_eq!(srt_rs.expire(expired_at).packets, 2);

    let prefix = SeqRange { first: 0, last: 1 };
    let invalid_tail = SeqRange { first: 2, last: 2 };
    let report = [prefix, invalid_tail];
    assert_eq!(
        libsrt.nak(&report, expired_at),
        NakOutcome::Rejected {
            dropped: vec![prefix]
        }
    );
    assert_eq!(
        srt_rs.nak(&report, expired_at),
        NakOutcome::Rejected {
            dropped: Vec::new()
        }
    );
}
