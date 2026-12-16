use proptest::prelude::*;
use srt_proto::{
    ConnectionOptions, ConnectionOutput, ConnectionState, GroupMemberState, GroupMode,
    SrtConnection, SrtGroup, TimerId, Timestamp,
};

fn ts(micros: u64) -> Timestamp {
    Timestamp::from_micros(micros)
}

fn transfer(source: &mut SrtConnection, target: &mut SrtConnection, now: Timestamp) {
    while let Some(output) = source.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(packet) = output {
            target.feed_recv_buf(&packet, now).expect("packet decodes");
        }
    }
}

fn establish_pair(options: ConnectionOptions) -> (SrtConnection, SrtConnection) {
    establish_pair_at(
        ConnectionOptions {
            tsbpd_delay: 0,
            ..options
        },
        0,
    )
}

fn establish_pair_at(options: ConnectionOptions, origin: u64) -> (SrtConnection, SrtConnection) {
    let mut caller = SrtConnection::new_caller(options.clone());
    let mut listener = SrtConnection::new_listener(options);
    caller.connect(ts(origin)).expect("caller connects");
    // A zero-transit handshake: the listener's TSBPD base comes from the
    // CONCLUSION timestamp, so it must see the same transit as DATA.
    for _ in 0..10 {
        transfer(&mut caller, &mut listener, ts(origin));
        transfer(&mut listener, &mut caller, ts(origin));
        if caller.state() == ConnectionState::Connected
            && listener.state() == ConnectionState::Connected
        {
            return (caller, listener);
        }
    }
    panic!("pair did not connect");
}

fn drain(connection: &mut SrtConnection) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    while let Some(output) = connection.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(packet) = output {
            packets.push(packet);
        }
    }
    packets
}

/// P03/S02 interaction: an oversized shared payload must be the caller's
/// error, not a group health event. Before this fix, `send_shared_internal`
/// rejecting an oversized payload (added for P03) fed straight into
/// `mark_send_failure` on every active member, which -- since the window is
/// open -- scores `Broken` (permanent, no requalify path). One
/// too-large `group.send` used to kill the group forever; it must instead
/// return an error while every member stays `Active` and a normal-size send
/// right after still reaches every leg.
#[test]
fn oversized_shared_payload_is_rejected_without_breaking_any_member() {
    let (caller_a, _listener_a) = establish_pair(ConnectionOptions::default());
    let (caller_b, _listener_b) = establish_pair(ConnectionOptions::default());
    let limit = caller_a.effective_max_payload_size();
    let mut group = SrtGroup::new(0x4000_0040, GroupMode::Broadcast).expect("group");
    group.add_member(1, 1, caller_a).expect("first member");
    group.add_member(2, 1, caller_b).expect("second member");

    let oversized = vec![0xEE; limit + 1];
    assert!(group.send(&oversized, ts(100_000)).is_err());
    for member_id in [1u32, 2u32] {
        assert_eq!(
            group.member(member_id).expect("member").state(),
            GroupMemberState::Active,
            "member {member_id} must not be marked Broken by a rejected oversized payload"
        );
    }

    let ok_payload = vec![0xEE; limit];
    assert_eq!(
        group
            .send(&ok_payload, ts(100_001))
            .expect("group still sends after the rejection"),
        2,
        "both members still send a normal-size payload"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn broadcast_requalifies_after_arbitrary_flow_window(
        flow_window in 3u32..16,
        payload in prop::collection::vec(any::<u8>(), 1..256),
    ) {
        let (caller_a, mut listener_a) = establish_pair(ConnectionOptions {
            flow_window_packets: flow_window,
            ..ConnectionOptions::default()
        });
        let (caller_b, _) = establish_pair(ConnectionOptions::default());
        let mut group = SrtGroup::new(0x4000_0020, GroupMode::Broadcast).expect("group");
        group.add_member(1, 1, caller_a).expect("first member");
        group.add_member(2, 1, caller_b).expect("second member");

        let mut stalled_packets = Vec::new();
        while group.member(1).expect("first member").connection().can_send() {
            prop_assert_eq!(group.send(&payload, ts(100_000)).expect("group sends"), 2);
            stalled_packets.extend(drain(
                group.member_mut(1).expect("first member").connection_mut(),
            ));
            let _ = drain(group.member_mut(2).expect("second member").connection_mut());
        }

        prop_assert_eq!(group.send(&payload, ts(101_000)).expect("healthy leg sends"), 1);
        prop_assert_eq!(
            group.member(1).expect("first member").state(),
            GroupMemberState::Unstable,
        );
        for packet in stalled_packets {
            listener_a.feed_recv_buf(&packet, ts(102_000)).expect("data decodes");
            while listener_a.poll_event().is_some() {}
        }
        // The first stalled packet already sent a DATA-path Full ACK at
        // 102 ms; like libsrt's `checkACKTimer`, the next Full ACK (carrying
        // the final position) is due one ACK interval later.
        listener_a.handle_timer(TimerId::Ack, ts(112_000)).expect("ack timer");
        transfer(
            &mut listener_a,
            group.member_mut(1).expect("first member").connection_mut(),
            ts(112_000),
        );

        prop_assert!(group.can_send());
        prop_assert_eq!(
            group.member(1).expect("first member").state(),
            GroupMemberState::Active,
        );
        prop_assert_eq!(group.send(&payload, ts(113_000)).expect("both legs rejoin"), 2);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn fragmented_delivery_preserves_group_reservations_across_sequence_wrap(
        initial_seq in 0u32..=0x7fff_ffff,
        payload in prop::collection::vec(any::<u8>(), 1..5_000),
    ) {
        const WINDOW: u32 = 32;
        let (mut source, listener) = establish_pair(ConnectionOptions {
            initial_seq: Some(initial_seq),
            tsbpd_delay: 0,
            flow_window_packets: WINDOW,
            receive_buffer_packets: WINDOW,
            delivery_queue_packets: WINDOW,
            ..ConnectionOptions::default()
        });
        let mut receiver = SrtGroup::new(0x4000_0032, GroupMode::Backup).expect("receiver group");
        receiver.add_member(1, 1, listener).expect("receiver member");

        source.send_message(&payload, ts(100_000)).expect("fragmented send");
        source.send(b"following", ts(100_001)).expect("following send");
        let packets = drain(&mut source);
        let packet_count = packets.len() as u32 - 1;
        for packet in packets {
            receiver
                .member_mut(1)
                .expect("receiver member")
                .connection_mut()
                .feed_recv_buf(&packet, ts(110_000))
                .expect("packet decodes");
        }

        let first = receiver.poll_data(ts(120_000)).expect("fragmented delivery");
        prop_assert_eq!(first.sequence_number, initial_seq);
        prop_assert_eq!(first.packet_count, packet_count);
        prop_assert!(first.payload.eq(payload.as_slice()));
        prop_assert_eq!(
            receiver
                .member(1)
                .expect("receiver member")
                .connection()
                .receiver_stats()
                .expect("receiver stats")
                .available_buffer_packets,
            WINDOW - 1,
        );

        let following = receiver.poll_data(ts(120_000)).expect("following delivery");
        prop_assert_eq!(
            following.sequence_number,
            initial_seq.wrapping_add(packet_count) & 0x7fff_ffff,
        );
        prop_assert_eq!(
            receiver
                .member(1)
                .expect("receiver member")
                .connection()
                .receiver_stats()
                .expect("receiver stats")
                .available_buffer_packets,
            WINDOW,
        );
    }

    /// Regression test for a real interop bug: the two ends of a 2-leg
    /// Backup group can independently (and non-deterministically -- e.g.
    /// depending on which leg's handshake happens to complete first over
    /// the network) decide a different leg is "Active". collect_events
    /// used to filter incoming DATA by the local Active/Standby label, so
    /// whichever side's local choice disagreed with which physical leg the
    /// sender actually used would silently drop every payload sent on it.
    /// Regardless of the order legs are added to the receiving group
    /// (simulating that race), every payload sent through the sending
    /// group must still be delivered.
    #[test]
    fn backup_group_delivers_regardless_of_receiver_add_order(
        reverse_receive_order in any::<bool>(),
        weight_a in 1u16..200,
        weight_b in 1u16..200,
        payloads in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..64), 1..6),
    ) {
        let (caller_a, listener_a) = establish_pair(ConnectionOptions::default());
        let (caller_b, listener_b) = establish_pair(ConnectionOptions::default());

        let mut sender = SrtGroup::new(0x4000_0030, GroupMode::Backup).expect("sender group");
        sender.add_member(1, weight_a, caller_a).expect("leg 1");
        sender.add_member(2, weight_b, caller_b).expect("leg 2");

        let mut receiver = SrtGroup::new(0x4000_0031, GroupMode::Backup).expect("receiver group");
        if reverse_receive_order {
            receiver.add_member(2, weight_b, listener_b).expect("leg 2");
            receiver.add_member(1, weight_a, listener_a).expect("leg 1");
        } else {
            receiver.add_member(1, weight_a, listener_a).expect("leg 1");
            receiver.add_member(2, weight_b, listener_b).expect("leg 2");
        }

        for payload in &payloads {
            sender.send(payload, ts(100_000)).expect("group sends");
            for member_id in [1u32, 2u32] {
                let packets = drain(
                    sender
                        .member_mut(member_id)
                        .expect("sender member")
                        .connection_mut(),
                );
                for packet in packets {
                    let _ = receiver
                        .member_mut(member_id)
                        .expect("receiver member")
                        .connection_mut()
                        .feed_recv_buf(&packet, ts(100_000));
                }
            }
            let delivered = receiver.poll_data(ts(100_000)).map(|packet| packet.payload);
            prop_assert!(delivered.as_ref().is_some_and(|received| received.eq(payload.as_slice())));
        }
    }
}

/// Whether `packets` carry any DATA.
fn carries_data(packets: &[Vec<u8>]) -> bool {
    packets.iter().any(|packet| {
        matches!(
            srt_proto::wire::SrtPacket::decode(packet),
            Ok(srt_proto::wire::SrtPacket::Data(_))
        )
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Backup failover against srtgo's group buffer model
    /// (zsiec/srtgo `internal/core/group.go`: `bufferMsg` keeps each sent
    /// payload until an ACK prunes it, `activate` replays the buffer onto
    /// the promoted member before new data). The active leg delivers
    /// `delivered` payloads, the first `acked` of them acknowledged, then
    /// dies: `lost` more never arrive. The standby takes over for `after`
    /// sends; its window holds `window` packets, at least
    /// `MIN_FLOW_WINDOW_PACKETS`. Model: the takeover replays every
    /// unacknowledged payload, so the k-th send after it fits only while
    /// `unacked + k + 1 <= window`; the first that does not fit fails, and a
    /// takeover that cannot fit even the first emits nothing. The receiving
    /// group delivers exactly the payloads sent successfully, once, in order.
    #[test]
    fn backup_failover_matches_the_srtgo_buffer_model(
        delivered in 0usize..48,
        acked in prop_oneof![Just(usize::MAX), 0usize..48],
        lost in prop_oneof![Just(0usize), 0usize..48],
        after in 1usize..4,
        window in 3u32..48,
    ) {
        let acked = acked.min(delivered);
        let (caller_a, listener_a) = establish_pair(ConnectionOptions::default());
        let (caller_b, listener_b) = establish_pair(ConnectionOptions {
            flow_window_packets: window,
            ..Default::default()
        });
        let mut sender = SrtGroup::new(0x4000_0040, GroupMode::Backup).expect("sender group");
        sender.add_member(1, 100, caller_a).expect("active");
        sender.add_member(2, 1, caller_b).expect("standby");
        let mut receiver = SrtGroup::new(0x4000_0041, GroupMode::Backup).expect("receiver group");
        receiver.add_member(1, 100, listener_a).expect("active");
        receiver.add_member(2, 1, listener_b).expect("standby");
        let payload = |index: usize| vec![u8::try_from(index).expect("small index"); 8];
        let mut received: Vec<Vec<u8>> = Vec::new();
        let mut collect = |receiver: &mut SrtGroup, now| {
            while let Some(packet) = receiver.poll_data(now) {
                received.push(packet.payload.chunks().flat_map(|chunk| chunk.to_vec()).collect());
            }
        };

        let now = ts(100_000);
        for index in 0..delivered {
            sender.send(&payload(index), now).expect("the active sends");
            for packet in drain(sender.member_mut(1).expect("active").connection_mut()) {
                let _ = receiver.member_mut(1).expect("active").connection_mut().feed_recv_buf(&packet, now);
            }
            collect(&mut receiver, now);
            if index + 1 == acked {
                let leg = receiver.member_mut(1).expect("active").connection_mut();
                leg.handle_timer(TimerId::Ack, ts(110_000)).expect("ack timer");
                for packet in drain(leg) {
                    let _ = sender.member_mut(1).expect("active").connection_mut().feed_recv_buf(&packet, ts(110_000));
                }
            }
        }
        for index in delivered..delivered + lost {
            sender.send(&payload(index), now).expect("the active sends");
            let _lost = drain(sender.member_mut(1).expect("active").connection_mut());
        }
        prop_assert!(sender.mark_member_broken(1));

        let unacked = delivered + lost - acked;
        let capacity = window.max(srt_proto::MIN_FLOW_WINDOW_PACKETS) as usize;
        let fitting = (0..after).take_while(|k| unacked + k < capacity).count();
        let later = ts(120_000);
        for k in 0..after {
            let sent = sender.send(&payload(delivered + lost + k), later);
            prop_assert_eq!(sent.is_ok(), k < fitting, "send {} after the takeover", k);
            if sent.is_err() {
                break;
            }
        }
        let takeover = drain(sender.member_mut(2).expect("standby").connection_mut());
        if fitting == 0 {
            prop_assert!(!carries_data(&takeover), "a refused takeover emits nothing");
        }
        for packet in takeover {
            let _ = receiver.member_mut(2).expect("standby").connection_mut().feed_recv_buf(&packet, later);
        }
        collect(&mut receiver, later);
        let sent = if fitting == 0 { delivered } else { delivered + lost + fitting };
        let expected: Vec<Vec<u8>> = (0..sent).map(payload).collect();
        prop_assert_eq!(received, expected);
    }
}

/// The DATA sequences and DROPREQ ranges `packets` carry, in order.
fn data_and_dropreqs(packets: &[Vec<u8>]) -> (Vec<u32>, Vec<(u32, u32)>) {
    use srt_proto::wire::{ControlType, SrtPacket};
    let mut sequences = Vec::new();
    let mut dropreqs = Vec::new();
    for packet in packets {
        match SrtPacket::decode(packet).expect("packet decodes") {
            SrtPacket::Data(data) => sequences.push(data.sequence_number),
            SrtPacket::Control(control) if control.control_type == ControlType::DropReq => {
                let word = |at: usize| {
                    u32::from_be_bytes(control.control_info[at..at + 4].try_into().expect("word"))
                };
                dropreqs.push((word(0), word(4)));
            }
            SrtPacket::Control(_) => {}
        }
    }
    (sequences, dropreqs)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Backup takeover across the replay history bound, against a bounded
    /// group buffer model. The active sends `MAX_BACKUP_HISTORY + extra`
    /// payloads, its peer acknowledges the first `acked`, then it is marked
    /// broken or removed. The standby joins before or after the flight.
    /// Model: the group keeps the newest `MAX_BACKUP_HISTORY` sends, so the
    /// takeover replays from `start = max(acked, extra)` through the new
    /// payload, and `[acked, start)` is beyond replay. With live drop the
    /// new carrier counts that range dropped and announces it with one
    /// DROPREQ ahead of the replay; without it (the file API negotiates no
    /// TLPKTDROP) a takeover that would skip is refused and emits no DATA.
    #[test]
    fn backup_takeover_across_the_history_bound_matches_a_bounded_buffer_model(
        extra in 0u32..8,
        acked in 0u32..16,
        live in any::<bool>(),
        remove in any::<bool>(),
        late_join in any::<bool>(),
    ) {
        let history = u32::try_from(srt_proto::group::MAX_BACKUP_HISTORY).expect("small bound");
        let options = ConnectionOptions {
            congestion_control: if live { "live" } else { "file" }.to_owned(),
            ..Default::default()
        };
        let (caller_a, mut listener_a) = establish_pair(options.clone());
        let standby = || establish_pair(options.clone()).0;
        let mut sender = SrtGroup::new(0x4000_0050, GroupMode::Backup).expect("sender group");
        sender.add_member(1, 100, caller_a).expect("active");
        if !late_join {
            sender.add_member(2, 1, standby()).expect("early standby");
        }

        let now = ts(100_000);
        for index in 0..history + extra {
            sender.send(b"flight", now).expect("the active sends");
            let packets = drain(sender.member_mut(1).expect("active").connection_mut());
            if index < acked {
                for packet in packets {
                    listener_a.feed_recv_buf(&packet, now).expect("delivered");
                }
            }
        }
        if acked > 0 {
            listener_a.handle_timer(TimerId::Ack, ts(110_000)).expect("ack timer");
            for packet in drain(&mut listener_a) {
                sender
                    .member_mut(1)
                    .expect("active")
                    .connection_mut()
                    .feed_recv_buf(&packet, ts(110_000))
                    .expect("ack");
            }
        }
        if late_join {
            sender.add_member(2, 1, standby()).expect("late standby");
        }
        if remove {
            prop_assert!(sender.remove_member(1));
        } else {
            prop_assert!(sender.mark_member_broken(1));
        }

        let start = acked.max(extra);
        let skipped = start - acked;
        let ready = sender.can_send();
        let sent = sender.send(b"after", ts(120_000));
        let standby = sender.member_mut(2).expect("standby").connection_mut();
        let (sequences, dropreqs) = data_and_dropreqs(&drain(standby));
        if skipped > 0 && !live {
            prop_assert!(!ready);
            prop_assert!(sent.is_err());
            prop_assert!(sequences.is_empty(), "a refused takeover emits no DATA");
            prop_assert!(dropreqs.is_empty(), "a refused takeover emits no DROPREQ");
        } else {
            prop_assert!(ready);
            prop_assert!(sent.is_ok());
            prop_assert_eq!(sequences, (start..=history + extra).collect::<Vec<_>>());
            let expected: Vec<(u32, u32)> =
                (skipped > 0).then(|| (acked, start - 1)).into_iter().collect();
            prop_assert_eq!(dropreqs, expected);
            let dropped = standby.sender_stats().expect("sender").total_dropped;
            prop_assert_eq!(dropped, u64::from(skipped));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn backup_replay_preserves_each_source_instant(
        origin in 160_000u64..190_000,
        spacing in 1u64..10_000,
        count in 1usize..7,
        initial_sequence in 0u32..=0x7fff_ffff,
    ) {
        let options = ConnectionOptions {
            initial_seq: Some(initial_sequence),
            tsbpd_delay: 120,
            ..Default::default()
        };
        let (primary, primary_listener) = establish_pair_at(options.clone(), 0);
        let mut sender = SrtGroup::new(0x4000_0063, GroupMode::Backup).unwrap();
        sender.add_member(1, 100, primary).unwrap();
        let mut receiver = SrtGroup::new(0x4000_0064, GroupMode::Backup).unwrap();
        receiver.add_member(1, 100, primary_listener).unwrap();
        prop_assert!(receiver.poll_data(ts(90_000)).is_none());

        for index in 0..count {
            let now = ts(100_000 + index as u64 * spacing);
            prop_assert!(sender.can_send());
            sender.send(&[index as u8], now).unwrap();
            let _lost = drain(sender.member_mut(1).unwrap().connection_mut());
        }
        let (standby, listener) = establish_pair_at(options, origin);
        sender.add_member(2, 1, standby).unwrap();
        receiver.add_member(2, 1, listener).unwrap();
        prop_assert!(receiver.poll_data(ts(origin)).is_none());
        sender.mark_member_broken(1);
        prop_assert!(sender.can_send());
        sender.send(b"after", ts(200_000)).unwrap();
        for packet in drain(sender.member_mut(2).unwrap().connection_mut()) {
            receiver.member_mut(2).unwrap().connection_mut()
                .feed_recv_buf(&packet, ts(200_000)).unwrap();
        }
        for index in 0..=count {
            let source = if index == count { 200_000 } else { 100_000 + index as u64 * spacing };
            let due = source + 120_000;
            for at in [due - 1, due] {
                let member = receiver.member_mut(2).unwrap().connection_mut();
                member.handle_timer(TimerId::Ack, ts(at)).unwrap();
                let _ = drain(member);
                let packet = receiver.poll_data(ts(at));
                if at < due {
                    prop_assert!(packet.is_none());
                } else {
                    let packet = packet.expect("original source deadline");
                    prop_assert_eq!(packet.source_time, ts(source));
                    prop_assert_eq!(packet.sequence_number, initial_sequence.wrapping_add(index as u32) & 0x7fff_ffff);
                    if index == count {
                        prop_assert!(packet.payload.eq(&b"after"[..]));
                    } else {
                        prop_assert!(packet.payload.eq(&[index as u8][..]));
                    }
                }
            }
        }
        prop_assert!(receiver.poll_data(ts(400_000)).is_none());
    }
}

const GROUP_MODEL_WINDOW: u32 = 32;
const GROUP_MODEL_MASK: u32 = 0x7fff_ffff;

fn model_data_packet(packet: &[u8]) -> Option<(u32, Vec<u8>)> {
    match srt_proto::wire::SrtPacket::decode(packet).expect("wire packet decodes") {
        srt_proto::wire::SrtPacket::Data(data) => {
            Some((data.sequence_number, data.payload.to_vec()))
        }
        _ => None,
    }
}

struct GroupModel {
    sender_live: std::collections::BTreeSet<u32>,
    receiver_live: std::collections::BTreeSet<u32>,
    broken: std::collections::BTreeSet<u32>,
    broken_baseline: std::collections::BTreeMap<u32, u64>,
    retired_senders: Vec<(u32, SrtConnection, u64)>,
    known_payloads: std::collections::BTreeMap<u32, Vec<u8>>,
    pending: std::collections::BTreeMap<u32, Option<u32>>,
    reserved: std::collections::BTreeMap<u32, u32>,
    delivered_seqs: std::collections::BTreeSet<u32>,
    last_delivered: Option<u32>,
    next_send: u32,
    next_receive: u32,
    wire: std::collections::BTreeMap<u32, std::collections::VecDeque<Vec<u8>>>,
}

impl GroupModel {
    fn new() -> Self {
        Self {
            sender_live: [1, 2].into_iter().collect(),
            receiver_live: [1, 2].into_iter().collect(),
            broken: Default::default(),
            broken_baseline: Default::default(),
            retired_senders: Vec::new(),
            known_payloads: Default::default(),
            pending: Default::default(),
            reserved: Default::default(),
            delivered_seqs: Default::default(),
            last_delivered: None,
            next_send: 0,
            next_receive: 0,
            wire: [(1, Default::default()), (2, Default::default())]
                .into_iter()
                .collect(),
        }
    }

    fn send(&mut self, sender: &mut SrtGroup, payload: &[u8], now: Timestamp) {
        let result = sender.send(payload, now);
        let mut new_seqs = std::collections::BTreeMap::new();
        for leg in [1u32, 2] {
            let Some(member) = sender.member_mut(leg) else {
                continue;
            };
            for packet in drain(member.connection_mut()) {
                let Some((sequence, bytes)) = model_data_packet(&packet) else {
                    continue;
                };
                assert!(
                    !self.broken.contains(&leg),
                    "Broken member {leg} must never emit DATA without explicit re-add"
                );
                if let Some(existing) = self.known_payloads.get(&sequence) {
                    assert_eq!(
                        existing, &bytes,
                        "a logical sequence changed payload on retransmission"
                    );
                } else if let Some(existing) = new_seqs.get(&sequence) {
                    assert_eq!(
                        existing, &bytes,
                        "one logical send emitted different payloads on two legs"
                    );
                } else {
                    new_seqs.insert(sequence, bytes);
                }
                self.wire.entry(leg).or_default().push_back(packet);
            }
        }
        if result.is_ok() {
            assert_eq!(
                new_seqs.len(),
                1,
                "one successful logical send creates exactly one new sequence"
            );
            let (sequence, bytes) = new_seqs.into_iter().next().unwrap();
            assert_eq!(
                sequence, self.next_send,
                "logical send sequence regressed or skipped"
            );
            assert_eq!(bytes, payload, "wire payload differs from logical payload");
            self.known_payloads.insert(sequence, bytes);
            self.next_send = (sequence + 1) & GROUP_MODEL_MASK;
        } else {
            assert!(
                new_seqs.is_empty(),
                "a failed send must not emit an unaccounted new logical sequence"
            );
        }
    }

    fn deliver(&mut self, receiver: &mut SrtGroup, leg: u32, duplicate: bool, now: Timestamp) {
        let Some(queue) = self.wire.get_mut(&leg) else {
            return;
        };
        let packet = if duplicate {
            queue.front().cloned()
        } else {
            queue.pop_front()
        };
        let Some(packet) = packet else {
            return;
        };
        let Some((sequence, _)) = model_data_packet(&packet) else {
            return;
        };
        if !self.receiver_live.contains(&leg) {
            return;
        }
        receiver
            .member_mut(leg)
            .expect("live receiver member")
            .connection_mut()
            .feed_recv_buf(&packet, now)
            .expect("queued DATA decodes for the live member");
        if !self.pending.contains_key(&sequence) && sequence >= self.next_receive {
            self.pending.insert(sequence, Some(leg));
            *self.reserved.entry(leg).or_default() += 1;
        }
    }

    fn poll(&mut self, receiver: &mut SrtGroup, now: Timestamp) {
        let mut empty_rounds = 0usize;
        while empty_rounds < receiver.members().len().max(1) + 1 {
            let Some(event) = receiver.poll_event(now) else {
                empty_rounds += 1;
                continue;
            };
            empty_rounds = 0;
            let srt_proto::GroupEvent::DataReceived(packet) = event else {
                continue;
            };
            let sequence = packet.sequence_number;
            let actual: Vec<u8> = packet
                .payload
                .chunks()
                .flat_map(|chunk| chunk.to_vec())
                .collect();
            let expected = self
                .known_payloads
                .get(&sequence)
                .expect("delivered sequence was previously sent");
            assert_eq!(
                &actual, expected,
                "logical DATA delivered with the wrong payload"
            );
            assert!(
                self.delivered_seqs.insert(sequence),
                "logical DATA sequence {sequence} delivered more than once"
            );
            if let Some(last) = self.last_delivered {
                assert!(
                    sequence > last,
                    "logical sequence regressed from {last} to {sequence}"
                );
            }
            self.last_delivered = Some(sequence);
            if sequence != self.next_receive {
                assert!(
                    self.receiver_live.is_empty(),
                    "logical stream skipped {:#x} while members remained",
                    self.next_receive
                );
            }
            self.next_receive = (sequence + 1) & GROUP_MODEL_MASK;
            let owner = self
                .pending
                .remove(&sequence)
                .expect("delivered sequence was pending");
            if let Some(owner_id) = owner {
                let count = self
                    .reserved
                    .get_mut(&owner_id)
                    .expect("owner had a reservation");
                assert!(*count > 0, "reservation count underflowed");
                *count -= 1;
            }
        }
    }

    fn mark_broken(&mut self, sender: &mut SrtGroup, leg: u32) {
        if !self.sender_live.contains(&leg) {
            return;
        }
        assert!(
            sender.mark_member_broken(leg),
            "live sender member is marked Broken"
        );
        sender.refresh_member_states();
        assert_eq!(
            sender.member(leg).unwrap().state(),
            GroupMemberState::Broken
        );
        let baseline = sender
            .member(leg)
            .unwrap()
            .connection()
            .sender_stats()
            .expect("sender stats")
            .total_sent;
        self.broken.insert(leg);
        self.broken_baseline.insert(leg, baseline);
    }

    fn remove(&mut self, sender: &mut SrtGroup, receiver: &mut SrtGroup, leg: u32) {
        // The property calls this only at a quiescent point after poll, so
        // old wire queues belong to the removed ownership generation.
        if let Some(connection) = sender.remove_member_connection(leg) {
            let baseline = connection.sender_stats().expect("sender stats").total_sent;
            self.retired_senders.push((leg, connection, baseline));
        }
        if let Some(connection) = receiver.remove_member_connection(leg) {
            assert_eq!(
                connection
                    .receiver_stats()
                    .expect("receiver stats")
                    .available_buffer_packets,
                GROUP_MODEL_WINDOW,
                "removed receiver member returned every group reservation"
            );
        }
        self.sender_live.remove(&leg);
        self.receiver_live.remove(&leg);
        self.broken.remove(&leg);
        self.broken_baseline.remove(&leg);
        for owner in self.pending.values_mut() {
            if *owner == Some(leg) {
                *owner = None;
            }
        }
        self.reserved.remove(&leg);
        self.wire.entry(leg).or_default().clear();
    }

    fn assert_invariants(&self, sender: &SrtGroup, receiver: &SrtGroup) {
        assert_eq!(
            receiver.members().len(),
            self.receiver_live.len(),
            "member set diverged from receiver model"
        );
        for leg in &self.receiver_live {
            let member = receiver.member(*leg).expect("live receiver member");
            let available = member
                .connection()
                .receiver_stats()
                .expect("receiver stats")
                .available_buffer_packets;
            let reserved = *self.reserved.get(leg).unwrap_or(&0);
            assert_eq!(
                available,
                GROUP_MODEL_WINDOW - reserved,
                "live member {leg} holds a physical reservation not owned by group state"
            );
        }
        for leg in &self.broken {
            let member = sender.member(*leg).expect("broken member remains");
            assert_eq!(
                member.state(),
                GroupMemberState::Broken,
                "Broken member {leg} became eligible without explicit re-add"
            );
            assert_eq!(
                member.connection().sender_stats().unwrap().total_sent,
                *self.broken_baseline.get(leg).unwrap(),
                "Broken member {leg} emitted DATA"
            );
        }
        for (leg, connection, baseline) in &self.retired_senders {
            assert_eq!(
                connection.sender_stats().unwrap().total_sent,
                *baseline,
                "removed sender leg {leg} kept emitting after ownership moved on"
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn adversarial_group_state_machine_preserves_invariants(
        backup in any::<bool>(),
        actions in prop::collection::vec(any::<u8>(), 8..=36),
    ) {
        let mode = if backup { GroupMode::Backup } else { GroupMode::Broadcast };
        let options = || ConnectionOptions {
            initial_seq: Some(0),
            tsbpd_delay: 0,
            flow_window_packets: GROUP_MODEL_WINDOW,
            receive_buffer_packets: GROUP_MODEL_WINDOW,
            delivery_queue_packets: GROUP_MODEL_WINDOW,
            congestion_control: "file".to_owned(),
            ..Default::default()
        };
        let (caller_a, listener_a) = establish_pair(options());
        let (caller_b, listener_b) = establish_pair(options());
        let mut sender = SrtGroup::new(0x4000_0200, mode).unwrap();
        let mut receiver = SrtGroup::new(0x4000_0201, mode).unwrap();
        sender.add_member(1, 100, caller_a).unwrap();
        sender.add_member(2, 1, caller_b).unwrap();
        receiver.add_member(1, 100, listener_a).unwrap();
        receiver.add_member(2, 1, listener_b).unwrap();
        let _ = drain(sender.member_mut(1).unwrap().connection_mut());
        let _ = drain(sender.member_mut(2).unwrap().connection_mut());
        let _ = drain(receiver.member_mut(1).unwrap().connection_mut());
        let _ = drain(receiver.member_mut(2).unwrap().connection_mut());
        let mut model = GroupModel::new();
        for (step, action) in actions.into_iter().enumerate() {
            let now = ts(1_000_000 + step as u64 * 10_000);
            match action % 8 {
                0..=2 => {
                    let payload = vec![action, step as u8, 0x5a];
                    model.send(&mut sender, &payload, now);
                }
                3..=4 => {
                    let leg = if action & 0x08 == 0 { 1 } else { 2 };
                    let duplicate = action & 0x10 != 0;
                    model.deliver(&mut receiver, leg, duplicate, now);
                }
                5 => {
                    let leg = if action & 0x08 == 0 { 1 } else { 2 };
                    model.mark_broken(&mut sender, leg);
                }
                6 => {
                    let leg = if action & 0x08 == 0 { 1 } else { 2 };
                    model.remove(&mut sender, &mut receiver, leg);
                }
                _ => {
                    let leg = if action & 0x08 == 0 { 1 } else { 2 };
                    model.deliver(&mut receiver, leg, false, now);
                }
            }
            sender.refresh_member_states();
            model.poll(&mut receiver, now);
            model.assert_invariants(&sender, &receiver);
        }
        // Remove remaining live members in ascending order; each removal is
        // quiescent because poll has run after the last delivery. Once no
        // member remains, the group may advance past any abandoned gap.
        for leg in [1u32, 2] {
            model.poll(&mut receiver, ts(9_100_000));
            model.remove(&mut sender, &mut receiver, leg);
            sender.refresh_member_states();
            model.poll(&mut receiver, ts(9_100_000));
            model.assert_invariants(&sender, &receiver);
        }
        assert!(sender.members().is_empty());
        assert!(receiver.members().is_empty());
    }
}
