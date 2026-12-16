//! Telemetry decomposition contracts for issue #70.
//!
//! The receiver timestamps are driven through the public sans-I/O APIs so the
//! test pins the causal planes rather than implementation details.

use bytes::Bytes;
use srt_proto::receiver::ReceiverBuffer;
use srt_proto::wire::{DataPacket, PacketPosition};
use srt_proto::{ConnectionOptions, ConnectionOutput, SrtConnection, TimerId, Timestamp};
use std::time::Duration;

fn ts(micros: u64) -> Timestamp {
    Timestamp::from_micros(micros)
}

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

fn transfer(source: &mut SrtConnection, target: &mut SrtConnection, now: Timestamp) {
    while let Some(output) = source.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(datagram) = output {
            target.feed_recv_buf(&datagram, now).unwrap();
        }
    }
}

fn connected_pair() -> (SrtConnection, SrtConnection) {
    connected_pair_with_delay(0)
}

fn connected_pair_with_delay(tsbpd_delay: u16) -> (SrtConnection, SrtConnection) {
    let options = ConnectionOptions {
        tsbpd_delay,
        ..ConnectionOptions::default()
    };
    let mut caller = SrtConnection::new_caller(options.clone());
    let mut listener = SrtConnection::new_listener(options);
    caller.connect(ts(0)).unwrap();
    for round in 0..8 {
        let now = ts(round * 1_000);
        transfer(&mut caller, &mut listener, now);
        transfer(&mut listener, &mut caller, now);
    }
    assert_eq!(caller.state(), srt_proto::ConnectionState::Connected);
    assert_eq!(listener.state(), srt_proto::ConnectionState::Connected);
    (caller, listener)
}

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "one linear telemetry scenario checks arrival, delivery, repeat and drop fields in order"
)]
fn receiver_decomposes_arrival_delivery_drop_and_duplicate_latency() {
    let mut buf = ReceiverBuffer::new(0, 100, ts(0), 0);

    // TSBPD deadline for timestamp 0 with 100 ms delay and base 0 is 100_000.
    buf.receive(packet(0, 0), ts(10_000));
    buf.receive(packet(1, 0), ts(150_000));

    let stats = buf.stats();
    assert_eq!(stats.data_arrived_before_tsbpd_deadline, 1);
    assert_eq!(stats.data_arrived_after_tsbpd_deadline, 1);
    assert_eq!(stats.arrival_slack_total_micros, 90_000);
    assert_eq!(stats.arrival_slack_max_micros, 90_000);
    assert_eq!(stats.arrival_lateness_total_micros, 50_000);
    assert_eq!(stats.arrival_lateness_max_micros, 50_000);

    assert_eq!(buf.pop_ready(ts(180_000)).unwrap().sequence_number, 0);
    assert_eq!(buf.pop_ready(ts(210_000)).unwrap().sequence_number, 1);
    let stats = buf.stats();
    assert_eq!(stats.packets_delivered, 2);
    assert_eq!(stats.delivery_lateness_total_micros, 80_000 + 110_000);
    assert_eq!(stats.delivery_lateness_max_micros, 110_000);

    // A repeat after delivery is a duplicate physical arrival, not a new loss.
    buf.receive(packet(0, 0), ts(220_000));
    let stats = buf.stats();
    assert_eq!(stats.duplicates_after_delivery, 1);
    assert_eq!(stats.total_duplicates, 1);

    // Peer DROPREQ reason category.
    let mut peer = ReceiverBuffer::new(0, 100, ts(0), 0);
    peer.receive(packet(5, 0), ts(1));
    let dropped = peer.drop_missing_range(0, 2).unwrap();
    assert_eq!(dropped.sequence_count, 3);
    let stats = peer.stats();
    assert_eq!(stats.packets_dropped_by_peer_dropreq, 3);
    assert_eq!(stats.packets_dropped_by_tlpktdrop, 0);
    assert_eq!(stats.total_dropped, 3);

    // Receiver TLPKTDROP reason category: loss 0 with packet 1 due at 100 ms.
    let mut late = ReceiverBuffer::new(0, 100, ts(0), 0);
    late.receive(packet(1, 0), ts(1));
    let gap = late.drop_too_late(ts(100_000)).expect("head gap due");
    assert_eq!(gap.first_seq, 0);
    assert_eq!(gap.last_seq, 0);
    let stats = late.stats();
    assert_eq!(stats.packets_dropped_by_tlpktdrop, 1);
    assert_eq!(stats.packets_dropped_by_peer_dropreq, 0);
    assert_eq!(stats.total_dropped, 1);
}

#[test]
fn retained_duplicate_is_not_counted_as_after_delivery() {
    let mut buf = ReceiverBuffer::new(0, 100, ts(0), 0);
    buf.receive(packet(0, 0), ts(10_000));
    buf.receive(packet(0, 0), ts(20_000));
    let stats = buf.stats();
    assert_eq!(stats.total_duplicates, 1);
    assert_eq!(stats.duplicates_after_delivery, 0);

    buf.pop_ready(ts(150_000)).expect("packet delivered");
    buf.receive(packet(0, 0), ts(160_000));
    let stats = buf.stats();
    assert_eq!(stats.total_duplicates, 2);
    assert_eq!(stats.duplicates_after_delivery, 1);
}

#[test]
fn arrival_and_delivery_maxima_track_largest_sample() {
    let mut buf = ReceiverBuffer::new(0, 100, ts(0), 0);
    buf.receive(packet(0, 0), ts(90_000));
    buf.receive(packet(1, 0), ts(70_000));
    let stats = buf.stats();
    assert_eq!(stats.data_arrived_before_tsbpd_deadline, 2);
    assert_eq!(stats.arrival_slack_total_micros, 40_000);
    assert_eq!(stats.arrival_slack_max_micros, 30_000);

    buf.receive(packet(2, 0), ts(250_000));
    buf.receive(packet(3, 0), ts(200_000));
    let stats = buf.stats();
    assert_eq!(stats.data_arrived_after_tsbpd_deadline, 2);
    assert_eq!(stats.arrival_lateness_total_micros, 250_000);
    assert_eq!(stats.arrival_lateness_max_micros, 150_000);

    buf.pop_ready(ts(180_000)).expect("head packet delivered");
    let stats = buf.stats();
    assert_eq!(stats.delivery_lateness_total_micros, 80_000);
    assert_eq!(stats.delivery_lateness_max_micros, 80_000);
    buf.pop_ready(ts(260_000)).expect("second packet delivered");
    let stats = buf.stats();
    assert_eq!(stats.delivery_lateness_total_micros, 240_000);
    assert_eq!(stats.delivery_lateness_max_micros, 160_000);
}

#[test]
fn tsbpd_disabled_does_not_report_deadline_telemetry() {
    let mut buf = ReceiverBuffer::new(0, 100, ts(0), 0);
    buf.set_tsbpd_enabled(false);
    buf.receive(packet(0, 0), ts(10_000));
    assert!(buf.pop_ready(ts(500_000)).is_some());
    let stats = buf.stats();
    assert_eq!(stats.data_arrived_before_tsbpd_deadline, 0);
    assert_eq!(stats.data_arrived_after_tsbpd_deadline, 0);
    assert_eq!(stats.arrival_slack_total_micros, 0);
    assert_eq!(stats.arrival_slack_max_micros, 0);
    assert_eq!(stats.arrival_lateness_total_micros, 0);
    assert_eq!(stats.arrival_lateness_max_micros, 0);
    assert_eq!(stats.packets_delivered, 1);
    assert_eq!(stats.delivery_lateness_total_micros, 0);
    assert_eq!(stats.delivery_lateness_max_micros, 0);
}

#[test]
fn partial_message_delivery_timer_fire_is_productive() {
    let (mut caller, mut listener) = connected_pair_with_delay(120);
    while listener.poll_event().is_some() {}
    let sent = ts(100_000);
    let fragment = caller.effective_max_payload_size();
    let payload = vec![7u8; 65 * fragment];
    caller
        .send_message(&payload, sent)
        .expect("fragmented message queued");
    while let Some(output) = caller.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(datagram) = output {
            listener.feed_recv_buf(&datagram, sent).unwrap();
        }
    }
    assert_eq!(
        listener
            .receiver_stats()
            .expect("receiver stats")
            .packets_in_buffer,
        65,
        "all fragments wait for the delayed playout deadline"
    );
    let before = listener.stats().timers;
    listener
        .handle_timer(TimerId::DeliveryContinue, ts(300_000))
        .unwrap();
    let after = listener.stats().timers;
    assert_eq!(after.fires, before.fires + 1);
    assert_eq!(
        after.productive,
        before.productive + 1,
        "popping a partial fragmented message into the assembler is useful timer work"
    );
}

#[test]
fn connection_reports_application_backlog_counts_and_age() {
    let (mut caller, mut listener) = connected_pair();
    let now = ts(100_000);
    caller.send(b"queued payload", now).unwrap();
    transfer(&mut caller, &mut listener, now);
    listener
        .handle_timer(TimerId::DeliveryContinue, ts(102_000))
        .unwrap();

    let stats = listener.receiver_stats().expect("receiver stats");
    assert!(stats.application_backlog_packets >= 1);
    assert!(stats.application_backlog_peak_packets >= 1);

    listener
        .handle_timer(TimerId::DeliveryContinue, ts(250_000))
        .unwrap();
    let stats = listener.receiver_stats().expect("receiver stats");
    assert!(
        stats.application_backlog_age_peak_micros >= 148_000,
        "backlog age must observe elapsed protocol time: {stats:?}"
    );
    // Advance the protocol clock without observing backlog, then drain it.
    // The final drain interval must still be recorded instead of discarded.
    assert!(listener.feed_recv_buf(&[], ts(300_000)).is_err());
    while listener.poll_event().is_some() {}
    let stats = listener.receiver_stats().expect("receiver stats");
    assert!(
        stats.application_backlog_age_peak_micros >= 198_000,
        "final backlog drain interval must be recorded: {stats:?}"
    );
    assert_eq!(stats.application_backlog_packets, 0);
}

#[test]
fn feed_recv_bytes_refreshes_backlog_clock() {
    let (mut caller, mut listener) = connected_pair();
    while listener.poll_event().is_some() {}
    let now = ts(100_000);
    caller.send(b"queued payload", now).unwrap();
    transfer(&mut caller, &mut listener, now);
    listener
        .handle_timer(TimerId::DeliveryContinue, ts(102_000))
        .unwrap();

    caller
        .handle_timer(TimerId::Keepalive, ts(10_000_000))
        .unwrap();
    let mut keepalives = Vec::new();
    while let Some(output) = caller.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(packet) = output {
            keepalives.push(Bytes::from(packet));
        }
    }
    assert!(!keepalives.is_empty(), "caller emits a due keepalive");
    for packet in keepalives {
        listener
            .feed_recv_bytes(packet, ts(10_000_000))
            .expect("keepalive accepted");
    }
    while listener.poll_event().is_some() {}
    let stats = listener.receiver_stats().expect("receiver stats");
    assert!(
        stats.application_backlog_age_peak_micros >= 9_800_000,
        "feed_recv_bytes must refresh the backlog observation clock: {stats:?}"
    );
}

#[test]
fn connection_counts_timer_fires_and_productive_fires() {
    let mut conn = SrtConnection::new_caller(ConnectionOptions::default());
    conn.handle_timer(TimerId::Ack, ts(0)).unwrap();
    let initial = conn.stats().timers;
    assert_eq!(initial.fires, 1);
    assert_eq!(initial.productive, 0, "empty ACK tick does nothing");

    conn.connect(ts(0)).unwrap();
    while conn.poll_output().unwrap().is_some() {}
    conn.handle_timer(TimerId::Handshake, ts(1_000_000))
        .unwrap();
    let snapshot = conn.stats();
    let current = snapshot.timers;
    assert_eq!(current.fires, 2);
    assert!(
        current.productive >= 1,
        "retransmitted handshake is useful work"
    );

    let interval = snapshot.interval_since(&snapshot, Duration::from_millis(10));
    assert_eq!(interval.timers.fires.count, Some(0));
    assert_eq!(interval.timers.productive.count, Some(0));

    let previous = srt_proto::ConnectionStats {
        timers: srt_proto::TimerStats {
            fires: 100,
            productive: 40,
        },
        ..srt_proto::ConnectionStats::default()
    };
    let delta = snapshot.interval_since(&previous, Duration::from_millis(100));
    assert_eq!(
        delta.timers.fires.count, None,
        "different snapshots regress"
    );
    assert_eq!(delta.timers.productive.count, None);
}

#[test]
fn idle_connected_timer_rearm_is_not_productive() {
    let (_caller, mut listener) = connected_pair();
    let before = listener.stats().timers;
    listener
        .handle_timer(TimerId::Keepalive, ts(100_000))
        .unwrap();
    let after = listener.stats().timers;
    assert_eq!(after.fires, before.fires + 1);
    assert_eq!(
        after.productive, before.productive,
        "rearming the keepalive timer with no datagram/event/state change is not productive"
    );
}
