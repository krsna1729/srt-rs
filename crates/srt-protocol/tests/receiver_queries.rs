//! Protocol-native receiver progression queries and insertion transitions.

use srt_proto::Timestamp;
use srt_proto::receiver::{LossRange, ReceiveTransition, ReceiverBuffer};
use srt_proto::wire::{DataPacket, PacketPosition};

const MASK: u32 = 0x7fff_ffff;

fn packet(seq: u32, timestamp: u32) -> DataPacket {
    DataPacket {
        sequence_number: seq,
        position: PacketPosition::Single,
        order_flag: false,
        encryption_flag: 0,
        retransmitted: false,
        message_number: 1,
        timestamp,
        dest_socket_id: 1,
        payload: vec![1, 2, 3].into(),
    }
}

fn loss(first: u32, last: u32) -> LossRange {
    LossRange {
        first_seq: first,
        last_seq: last,
    }
}

fn at(micros: u64) -> Timestamp {
    Timestamp::from_micros(micros)
}

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "one scenario walks the receiver query surface through empty, gapped and complete states"
)]
fn receiver_queries_cover_empty_gapped_complete_and_duplicates() {
    let mut buf = ReceiverBuffer::new(100, 120, at(0), 0);
    buf.set_tsbpd_enabled(false);
    let now = at(1_000);

    assert_eq!(buf.contiguous_received_end(), None);
    assert_eq!(buf.first_missing_sequence(), None);
    assert_eq!(buf.first_present_sequence_after_first_gap(), None);
    assert_eq!(buf.next_deliverable_sequence(), None);
    assert_eq!(buf.oldest_retained_sequence(), None);
    assert_eq!(buf.next_loss_run(), None);
    assert_eq!(buf.contiguous_ack_frontier(), 100);
    assert_eq!(buf.classification_frontier(), 99);

    // A complete in-order prefix retains packets for TSBPD while the ACK
    // frontier and expected position move ahead of them.
    assert_eq!(buf.receive(packet(100, 1), now), None);
    assert_eq!(buf.receive(packet(101, 2), now), None);
    assert_eq!(buf.contiguous_received_end(), Some(102));
    assert_eq!(buf.first_missing_sequence(), None);
    assert_eq!(buf.next_loss_run(), None);
    assert_eq!(buf.oldest_retained_sequence(), Some(100));
    assert_eq!(buf.next_deliverable_sequence(), Some(100));
    assert_eq!(buf.contiguous_ack_frontier(), 102);

    // A gap after the contiguous region exposes the missing position, the
    // first retained packet after it, and the loss run without scans.
    assert_eq!(buf.receive(packet(103, 3), now), Some(loss(102, 102)));
    assert_eq!(buf.contiguous_received_end(), Some(102));
    assert_eq!(buf.first_missing_sequence(), Some(102));
    assert_eq!(buf.first_present_sequence_after_first_gap(), Some(103));
    assert_eq!(buf.next_loss_run(), Some(loss(102, 102)));
    assert_eq!(buf.oldest_retained_sequence(), Some(100));
    assert_eq!(buf.next_deliverable_sequence(), Some(100));
    assert_eq!(buf.contiguous_ack_frontier(), 102);

    // Duplicate delivery changes none of the derived queries.
    let before = (
        buf.contiguous_received_end(),
        buf.first_missing_sequence(),
        buf.oldest_retained_sequence(),
        buf.contiguous_ack_frontier(),
    );
    assert_eq!(buf.receive(packet(103, 3), now), None);
    assert_eq!(
        (
            buf.contiguous_received_end(),
            buf.first_missing_sequence(),
            buf.oldest_retained_sequence(),
            buf.contiguous_ack_frontier(),
        ),
        before
    );

    // Fill the head gap: the initial contiguous region now extends through it.
    assert_eq!(buf.receive(packet(102, 4), now), None);
    assert_eq!(buf.first_missing_sequence(), None);
    assert_eq!(buf.contiguous_received_end(), Some(104));
    assert_eq!(buf.contiguous_ack_frontier(), 104);
}

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "one scenario checks every query across the 31-bit wrap and loss-run boundaries"
)]
fn receiver_queries_cover_wrap_loss_runs_and_delivery_blocking() {
    let mut buf = ReceiverBuffer::new(MASK - 1, 120, at(0), 0);
    buf.set_tsbpd_enabled(false);
    let now = at(1_000);

    // Wrapping start: MASK-1 present, MASK and 0 missing, 1 present.
    buf.receive(packet(MASK - 1, 1), now);
    assert_eq!(buf.receive(packet(1, 2), now), Some(loss(MASK, 0)));
    assert_eq!(buf.oldest_retained_sequence(), Some(MASK - 1));
    assert_eq!(buf.contiguous_received_end(), Some(MASK));
    assert_eq!(buf.first_missing_sequence(), Some(MASK));
    assert_eq!(buf.first_present_sequence_after_first_gap(), Some(1));
    assert_eq!(buf.next_loss_run(), Some(loss(MASK, 0)));
    assert_eq!(buf.next_deliverable_sequence(), Some(MASK - 1));
    assert_eq!(buf.contiguous_ack_frontier(), MASK);

    // Delivery of the retained head is followed by blocking on the wrap gap.
    assert_eq!(
        buf.pop_ready(now).map(|packet| packet.sequence_number),
        Some(MASK - 1)
    );
    assert_eq!(buf.oldest_retained_sequence(), Some(1));
    assert_eq!(buf.next_deliverable_sequence(), None);
    assert_eq!(buf.contiguous_received_end(), Some(2));

    // Recovering both gap positions across the wrap makes delivery contiguous.
    buf.receive(packet(MASK, 3), now);
    buf.receive(packet(0, 4), now);
    assert_eq!(buf.first_missing_sequence(), None);
    assert_eq!(
        buf.oldest_retained_sequence(),
        Some(MASK),
        "recovered pre-head packets become the circular oldest retained"
    );
    assert_eq!(buf.next_deliverable_sequence(), Some(MASK));
    assert_eq!(buf.contiguous_received_end(), Some(2));
}
#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "one scenario checks query and transition results across drops, forced advance and delivery"
)]
fn receiver_queries_follow_drops_forced_advance_and_transitions() {
    let mut buf = ReceiverBuffer::new(100, 120, at(0), 0);
    buf.set_tsbpd_enabled(false);
    let now = at(1_000);

    let first = buf.receive_with_transition(packet(100, 10), now);
    assert_eq!(
        first,
        ReceiveTransition {
            accepted: true,
            new_loss: None,
            earliest_delivery_changed: true,
            closed_initial_gap: false,
        }
    );
    let gap = buf.receive_with_transition(packet(102, 20), now);
    assert_eq!(gap.new_loss, Some(loss(101, 101)));
    assert!(!gap.closed_initial_gap);
    assert!(!gap.earliest_delivery_changed);

    // Filling the head gap reports the closed initial gap and advances ACK.
    let close = buf.receive_with_transition(packet(101, 30), now);
    assert!(close.accepted && close.closed_initial_gap);
    assert!(!close.earliest_delivery_changed);
    assert_eq!(buf.expected_sequence(), 103);

    // Forced advance folds skipped positions into the frontier without loss
    // declarations and without fabricating ACK evidence past received data.
    buf.advance_expected_sequence(106);
    assert_eq!(buf.classification_frontier(), 105);
    assert_eq!(buf.first_missing_sequence(), None);
    assert_eq!(buf.next_loss_run(), None);
    assert_eq!(buf.oldest_retained_sequence(), None);
    assert_eq!(buf.contiguous_received_end(), None);
    assert_eq!(buf.contiguous_ack_frontier(), 103);
    assert_eq!(buf.expected_sequence(), 106);

    // A forward DROPREQ cleans losses and follow-on data remains deliverable.
    let mut dropped = ReceiverBuffer::new(200, 120, at(0), 0);
    dropped.set_tsbpd_enabled(false);
    dropped.receive(packet(200, 1), now);
    dropped.receive(packet(203, 2), now);
    assert_eq!(dropped.next_loss_run(), Some(loss(201, 202)));
    let summary = dropped.drop_range(201, 202).expect("bounded drop");
    assert_eq!(summary.sequence_count, 2);
    assert_eq!(summary.losses_removed, 2);
    assert_eq!(dropped.first_missing_sequence(), None);
    assert_eq!(dropped.next_loss_run(), None);
    assert_eq!(dropped.contiguous_received_end(), Some(201));
    assert_eq!(dropped.next_deliverable_sequence(), Some(200));
    assert_eq!(dropped.expected_sequence(), 204);
}
