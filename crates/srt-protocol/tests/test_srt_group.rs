use srt_proto::crypto::CipherMode;
use srt_proto::group::GroupPacket;
use srt_proto::handshake::{GroupExtensionData, GroupType};
use srt_proto::test_support::wire_checker::check_pair;
use srt_proto::wire::{ControlPacket, ControlType, SrtPacket};
use srt_proto::{
    ConnectionOptions, ConnectionOutput, ConnectionState, GroupMemberState, GroupMode,
    SrtConnection, SrtGroup, TimerId, Timestamp,
};

fn ts(micros: u64) -> Timestamp {
    Timestamp::from_micros(micros)
}

#[test]
fn group_member_limit_is_enforced() {
    let mut group = SrtGroup::new(0x4000_0100, GroupMode::Broadcast).unwrap();
    for member_id in 0..srt_proto::MAX_GROUP_MEMBERS as u32 {
        group
            .add_member(
                member_id,
                1,
                SrtConnection::new_caller(ConnectionOptions::default()),
            )
            .unwrap();
    }
    let result = group.add_member(
        srt_proto::MAX_GROUP_MEMBERS as u32,
        1,
        SrtConnection::new_caller(ConnectionOptions::default()),
    );
    assert!(result.is_err());
    assert_eq!(group.members().len(), srt_proto::MAX_GROUP_MEMBERS);
}

#[test]
fn group_debug_counts_members_without_listing_them() {
    let mut group = SrtGroup::new(0x4000_0100, GroupMode::Broadcast).unwrap();
    for member_id in 0..2 {
        group
            .add_member(
                member_id,
                1,
                SrtConnection::new_caller(ConnectionOptions::default()),
            )
            .unwrap();
    }
    for debug in [
        format!("{group:?}"),
        format!("{:?}", group.into_retirement()),
    ] {
        assert!(debug.contains("member_count: 2"));
        assert!(!debug.contains("SrtGroupMember"));
    }
}

fn transfer(caller: &mut SrtConnection, listener: &mut SrtConnection, now: Timestamp) {
    while let Some(output) = caller.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(packet) = output {
            listener
                .feed_recv_buf(&packet, now)
                .expect("packet should decode");
        }
    }
}

fn establish_pair() -> (SrtConnection, SrtConnection) {
    establish_pair_with_options(ConnectionOptions {
        tsbpd_delay: 0,
        ..Default::default()
    })
}

fn establish_pair_with_options(options: ConnectionOptions) -> (SrtConnection, SrtConnection) {
    establish_timed_pair(ConnectionOptions {
        tsbpd_delay: 0,
        ..options
    })
}

fn establish_timed_pair(options: ConnectionOptions) -> (SrtConnection, SrtConnection) {
    let mut caller = SrtConnection::new_caller(options.clone());
    let mut listener = SrtConnection::new_listener(options);
    check_pair(&mut caller, &mut listener);
    caller.connect(ts(0)).expect("caller should connect");
    // A zero-transit handshake: the listener's TSBPD base comes from the
    // CONCLUSION timestamp, so it must see the same transit as DATA.
    for _ in 0..10 {
        transfer(&mut caller, &mut listener, ts(0));
        while let Some(output) = listener.poll_output().unwrap() {
            if let ConnectionOutput::SendPacket(packet) = output {
                caller
                    .feed_recv_buf(&packet, ts(0))
                    .expect("response should decode");
            }
        }
        if caller.state() == ConnectionState::Connected
            && listener.state() == ConnectionState::Connected
        {
            return (caller, listener);
        }
    }
    panic!("pair did not connect");
}

fn packets_from(connection: &mut SrtConnection) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    while let Some(output) = connection.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(packet) = output {
            packets.push(packet);
        }
    }
    packets
}

fn transfer_to_group_member(
    source: &mut SrtConnection,
    group: &mut SrtGroup,
    member_id: u32,
    now: Timestamp,
) {
    for packet in packets_from(source) {
        group
            .member_mut(member_id)
            .expect("group member")
            .connection_mut()
            .feed_recv_buf(&packet, now)
            .expect("packet should decode");
    }
}

#[test]
fn broadcast_sends_one_sequence_to_every_active_member() {
    let (mut caller_a, mut listener_a) = establish_pair();
    let (mut caller_b, mut listener_b) = establish_pair();
    caller_a.synchronize_send_sequence(100).unwrap();
    caller_b.synchronize_send_sequence(200).unwrap();
    let mut group = SrtGroup::new(0x4000_0001, GroupMode::Broadcast).unwrap();
    group.add_member(1, 100, caller_a).unwrap();
    group.add_member(2, 100, caller_b).unwrap();

    assert_eq!(group.send(b"broadcast", ts(100_000)).unwrap(), 2);
    let packets_a = packets_from(group.member_mut(1).unwrap().connection_mut());
    let packets_b = packets_from(group.member_mut(2).unwrap().connection_mut());
    assert_eq!(packets_a.len(), 1);
    assert_eq!(packets_b.len(), 1);

    let sequence_a = match SrtPacket::decode(&packets_a[0]).unwrap() {
        SrtPacket::Data(packet) => packet.sequence_number,
        SrtPacket::Control(_) => panic!("broadcast send should produce data"),
    };
    let sequence_b = match SrtPacket::decode(&packets_b[0]).unwrap() {
        SrtPacket::Data(packet) => packet.sequence_number,
        SrtPacket::Control(_) => panic!("broadcast send should produce data"),
    };
    assert_eq!(sequence_a, sequence_b);
    listener_a
        .feed_recv_buf(&packets_a[0], ts(100_000))
        .unwrap();
    listener_b
        .feed_recv_buf(&packets_b[0], ts(100_000))
        .unwrap();
}

#[test]
fn aligned_group_member_retransmits_after_sequence_jump() {
    let options = ConnectionOptions {
        initial_seq: Some(0),
        flow_window_packets: 32,
        receive_buffer_packets: 32,
        ..ConnectionOptions::default()
    };
    let (mut leader, _) = establish_pair_with_options(options.clone());
    let (joining, _) = establish_pair_with_options(options);
    leader.synchronize_send_sequence(1_000).unwrap();

    let mut group = SrtGroup::new(0x4000_0018, GroupMode::Broadcast).unwrap();
    group.add_member(1, 1, leader).unwrap();
    group.add_member(2, 1, joining).unwrap();
    group.send(b"aligned", ts(100_000)).unwrap();
    packets_from(group.member_mut(1).unwrap().connection_mut());
    let sent = packets_from(group.member_mut(2).unwrap().connection_mut());
    assert_eq!(data_sequence(&sent[0]), 1_000);

    let member = group.member_mut(2).unwrap().connection_mut();
    let mut nak = ControlPacket::new(ControlType::Nak, 0, member.socket_id());
    nak.control_info.extend_from_slice(&1_000u32.to_be_bytes());
    let mut encoded = Vec::new();
    nak.encode(&mut encoded)
        .expect("packet fits configured datagram bound");
    member.feed_recv_buf(&encoded, ts(101_000)).unwrap();

    let retransmitted = packets_from(member)
        .into_iter()
        .filter_map(|packet| SrtPacket::decode(&packet).ok())
        .find_map(|packet| match packet {
            SrtPacket::Data(packet) if packet.retransmitted => Some(packet.sequence_number),
            _ => None,
        });
    assert_eq!(retransmitted, Some(1_000));
}

#[test]
fn broadcast_backpressure_requalifies_the_recovered_leg() {
    let constrained = ConnectionOptions {
        flow_window_packets: 3,
        ..Default::default()
    };
    let (caller_a, mut listener_a) = establish_pair_with_options(constrained);
    let (caller_b, _) = establish_pair();
    let mut group = SrtGroup::new(0x4000_0015, GroupMode::Broadcast).unwrap();
    group.add_member(1, 1, caller_a).unwrap();
    group.add_member(2, 1, caller_b).unwrap();

    let mut stalled_packets = Vec::new();
    while group.member(1).unwrap().connection().can_send() {
        assert_eq!(group.send(b"fill", ts(100_000)).unwrap(), 2);
        stalled_packets.extend(packets_from(group.member_mut(1).unwrap().connection_mut()));
        let _ = packets_from(group.member_mut(2).unwrap().connection_mut());
    }

    assert!(group.member(2).unwrap().connection().can_send());
    assert!(group.can_send());
    assert_eq!(group.send(b"continue", ts(101_000)).unwrap(), 1);
    assert_eq!(group.member(1).unwrap().state(), GroupMemberState::Unstable);
    assert_eq!(group.member(2).unwrap().state(), GroupMemberState::Active);

    for packet in stalled_packets {
        listener_a.feed_recv_buf(&packet, ts(102_000)).unwrap();
        while listener_a.poll_event().is_some() {}
    }
    // The first stalled packet already sent a DATA-path Full ACK at 102 ms;
    // like libsrt's `checkACKTimer`, the next Full ACK (carrying the final
    // position) is due one ACK interval later.
    listener_a.handle_timer(TimerId::Ack, ts(112_000)).unwrap();
    transfer(
        &mut listener_a,
        group.member_mut(1).unwrap().connection_mut(),
        ts(112_000),
    );

    assert!(group.can_send());
    assert_eq!(group.member(1).unwrap().state(), GroupMemberState::Active);
    assert_eq!(group.send(b"rejoined", ts(113_000)).unwrap(), 2);
}

#[test]
fn broadcast_receive_deduplicates_and_advances_other_links() {
    let (mut source_a, listener_a) = establish_pair();
    let (mut source_b, listener_b) = establish_pair();
    let mut group = SrtGroup::new(0x4000_0002, GroupMode::Broadcast).unwrap();
    group.add_member(1, 100, listener_a).unwrap();
    group.add_member(2, 100, listener_b).unwrap();

    // Both sources send "hello" — each to its own listener. The group
    // deduplicates and delivers only one copy.
    source_a.send(b"hello", ts(100_000)).unwrap();
    let pkt_a = packets_from(&mut source_a).pop().unwrap();
    source_b.send(b"hello", ts(100_000)).unwrap();
    let pkt_b = packets_from(&mut source_b).pop().unwrap();

    group
        .member_mut(1)
        .unwrap()
        .connection_mut()
        .feed_recv_buf(&pkt_a, ts(100_000))
        .unwrap();
    group
        .member_mut(2)
        .unwrap()
        .connection_mut()
        .feed_recv_buf(&pkt_b, ts(100_000))
        .unwrap();

    let delivered = group.poll_data(ts(120_000)).unwrap();
    assert!(delivered.payload.eq(&b"hello"[..]));
    // Second copy is deduplicated — only one delivery.
    assert!(group.poll_data(ts(120_000)).is_none());
    assert_eq!(
        group
            .member(1)
            .unwrap()
            .connection()
            .receiver_stats()
            .unwrap()
            .available_buffer_packets,
        8_192
    );
    assert_eq!(
        group
            .member(2)
            .unwrap()
            .connection()
            .receiver_stats()
            .unwrap()
            .available_buffer_packets,
        8_192
    );
}

fn wrapping_receive_group(group_id: u32, window: u32) -> (SrtGroup, SrtConnection, SrtConnection) {
    let options = ConnectionOptions {
        flow_window_packets: window,
        receive_buffer_packets: window,
        ..removal_options(0x7fff_ffff)
    };
    let (source_a, listener_a) = establish_pair_with_options(options.clone());
    let (source_b, listener_b) = establish_pair_with_options(options);
    let mut group = SrtGroup::new(group_id, GroupMode::Broadcast).unwrap();
    group.add_member(1, 1, listener_a).unwrap();
    group.add_member(2, 1, listener_b).unwrap();
    (group, source_a, source_b)
}

fn send_group_test_data(source: &mut SrtConnection, now: Timestamp) -> Vec<u8> {
    source.send(b"data", now).unwrap();
    packets_from(source)
        .into_iter()
        .find(|packet| matches!(SrtPacket::decode(packet), Ok(SrtPacket::Data(_))))
        .expect("source sends one DATA packet")
}

fn member_ack_packets(group: &mut SrtGroup, member_id: u32) -> Vec<ControlPacket> {
    packets_from(group.member_mut(member_id).unwrap().connection_mut())
        .into_iter()
        .filter_map(|packet| match SrtPacket::decode(&packet).unwrap() {
            SrtPacket::Control(ack) if ack.control_type == ControlType::Ack => Some(ack),
            _ => None,
        })
        .collect()
}

fn member_ack_tick(group: &mut SrtGroup, member_id: u32, now: Timestamp) -> Vec<ControlPacket> {
    group
        .member_mut(member_id)
        .unwrap()
        .connection_mut()
        .handle_timer(TimerId::Ack, now)
        .unwrap();
    member_ack_packets(group, member_id)
}

fn ack_position(ack: &ControlPacket) -> u32 {
    u32::from_be_bytes(ack.control_info[..4].try_into().unwrap())
}

#[test]
fn group_retirement_does_not_ack_other_leg_until_actual_evidence_across_wrap() {
    const LAST: u32 = 0x7fff_ffff;
    let (mut group, mut source_a, mut source_b) =
        wrapping_receive_group(0x4000_0020, REMOVAL_WINDOW);
    let late = send_group_test_data(&mut source_b, ts(1_000));
    assert_eq!(data_sequence(&late), LAST);
    for (i, sequence) in [LAST, 0, 1].into_iter().enumerate() {
        let now = ts((i as u64 + 1) * 1_000);
        feed_member(
            &mut group,
            1,
            &send_group_test_data(&mut source_a, now),
            now,
        );
        assert_eq!(
            next_data(&mut group, now).unwrap().sequence_number,
            sequence
        );
    }

    // Leg 2 has seen none of the three positions delivered by the group.
    let acks = member_ack_tick(&mut group, 2, ts(10_000));
    let [ack] = acks.as_slice() else {
        panic!("expected one Full ACK");
    };
    assert_eq!(ack.control_info.len(), 28);
    assert_eq!(ack_position(ack), LAST);

    // A real sender ACKACKs the clamped position; neither cadence should
    // repeat it after confirmation when its advertised window is unchanged.
    let mut wire = Vec::new();
    ack.encode(&mut wire).unwrap();
    source_b.feed_recv_buf(&wire, ts(11_000)).unwrap();
    transfer_to_group_member(&mut source_b, &mut group, 2, ts(12_000));
    assert!(member_ack_tick(&mut group, 2, ts(20_000)).is_empty());

    let next = send_group_test_data(&mut source_b, ts(20_000));
    let SrtPacket::Data(mut outside) = SrtPacket::decode(&next).unwrap() else {
        panic!("expected DATA");
    };
    assert_eq!(outside.sequence_number, 0);
    let message_number = outside.message_number;
    outside.sequence_number = 2 + REMOVAL_WINDOW;
    wire.clear();
    outside.encode(&mut wire).unwrap();
    feed_member(&mut group, 2, &wire, ts(20_000));
    assert!(member_ack_packets(&mut group, 2).is_empty());

    // DATA that was valid on leg 2 arrives late, after its delivery position
    // was retired. It proves receipt of LAST, not of the next two positions.
    feed_member(&mut group, 2, &late, ts(21_000));
    let acks = member_ack_packets(&mut group, 2);
    assert_eq!(acks.iter().map(ack_position).collect::<Vec<_>>(), [0]);
    assert!(next_data(&mut group, ts(21_000)).is_none());

    // A legitimate sender drop is also evidence, even for an already
    // retired position, but does not acknowledge the next position.
    let socket_id = group.member(2).unwrap().connection().socket_id();
    let mut drop = ControlPacket::new(ControlType::DropReq, 22_000, socket_id);
    drop.type_specific_info = message_number;
    drop.control_info.extend_from_slice(&[0; 8]); // Inclusive range 0..=0.
    wire.clear();
    drop.encode(&mut wire).unwrap();
    feed_member(&mut group, 2, &wire, ts(22_000));
    let acks = member_ack_tick(&mut group, 2, ts(31_000));
    assert_eq!(acks.iter().map(ack_position).collect::<Vec<_>>(), [1]);
}

#[test]
fn group_gap_retirement_unblocks_the_held_leg_suffix_across_wrap() {
    const LAST: u32 = 0x7fff_ffff;
    let (mut group, mut source_a, mut source_b) =
        wrapping_receive_group(0x4000_0021, REMOVAL_WINDOW);
    let _missing = send_group_test_data(&mut source_b, ts(1_000));
    let suffix = send_group_test_data(&mut source_b, ts(2_000));
    assert_eq!(data_sequence(&suffix), 0);
    feed_member(&mut group, 2, &suffix, ts(2_000));
    let acks = member_ack_tick(&mut group, 2, ts(10_000));
    assert_eq!(acks.iter().map(ack_position).collect::<Vec<_>>(), [LAST]);

    let head = send_group_test_data(&mut source_a, ts(11_000));
    feed_member(&mut group, 1, &head, ts(11_000));
    assert_eq!(
        next_data(&mut group, ts(11_000)).unwrap().sequence_number,
        LAST
    );
    // No additional leg-2 DATA is needed. Its retained packet is already
    // evidence, and there is no remaining delivery gap before it.
    let acks = member_ack_tick(&mut group, 2, ts(20_000));
    assert_eq!(acks.iter().map(ack_position).collect::<Vec<_>>(), [1]);
    assert_eq!(
        next_data(&mut group, ts(20_000)).unwrap().sequence_number,
        0
    );
    assert!(next_data(&mut group, ts(20_000)).is_none());
}

#[test]
fn group_light_ack_reports_only_late_leg_data_across_wrap() {
    let (mut group, mut source_a, mut source_b) = wrapping_receive_group(0x4000_0022, 128);
    let mut late = Vec::new();
    for i in 0..65 {
        let now = ts((i + 1) * 1_000);
        feed_member(
            &mut group,
            1,
            &send_group_test_data(&mut source_a, now),
            now,
        );
        assert!(next_data(&mut group, now).is_some());
        if i < 64 {
            late.push(send_group_test_data(&mut source_b, now));
        }
    }
    member_ack_tick(&mut group, 2, ts(100_000));
    for packet in &late {
        feed_member(&mut group, 2, packet, ts(101_000));
    }
    let acks = member_ack_packets(&mut group, 2);
    let [ack] = acks.as_slice() else {
        panic!("expected one Light ACK");
    };
    assert_eq!(ack.control_info.len(), 4);
    assert_eq!(ack_position(ack), 63); // The group's next delivery is 64.
    assert!(next_data(&mut group, ts(101_000)).is_none());
}

#[test]
fn fragmented_group_message_advances_by_every_reassembled_packet() {
    const SEQUENCE_MASK: u32 = 0x7fff_ffff;

    for initial_seq in [100, SEQUENCE_MASK - 1] {
        let options = ConnectionOptions {
            initial_seq: Some(initial_seq),
            tsbpd_delay: 0,
            ..ConnectionOptions::default()
        };
        let (mut source, listener) = establish_pair_with_options(options);
        let mut group = SrtGroup::new(0x4000_0019, GroupMode::Backup).unwrap();
        group.add_member(1, 1, listener).unwrap();

        let fragmented = vec![0x5a; 3_000];
        source.send_message(&fragmented, ts(100_000)).unwrap();
        source.send(b"following", ts(100_001)).unwrap();
        for packet in packets_from(&mut source) {
            group
                .member_mut(1)
                .unwrap()
                .connection_mut()
                .feed_recv_buf(&packet, ts(110_000))
                .unwrap();
        }

        let first = group.poll_data(ts(120_000)).unwrap();
        assert_eq!(first.sequence_number, initial_seq);
        assert_eq!(first.packet_count, 3);
        assert!(first.payload.eq(&fragmented[..]));

        let following = group.poll_data(ts(120_000)).unwrap();
        assert_eq!(
            following.sequence_number,
            initial_seq.wrapping_add(3) & SEQUENCE_MASK
        );
        assert_eq!(following.packet_count, 1);
        assert!(following.payload.eq(&b"following"[..]));
    }
}

#[test]
fn group_pending_payloads_remain_charged_to_the_member_window() {
    const WINDOW: u32 = 32;
    let options = ConnectionOptions {
        initial_seq: Some(0),
        tsbpd_delay: 0,
        flow_window_packets: WINDOW,
        receive_buffer_packets: WINDOW,
        delivery_queue_packets: WINDOW,
        ..ConnectionOptions::default()
    };
    let (mut source, listener) = establish_pair_with_options(options);
    let mut group = SrtGroup::new(0x4000_001a, GroupMode::Backup).unwrap();
    group.add_member(1, 1, listener).unwrap();

    for sequence_number in 0..WINDOW {
        source.send(&[sequence_number as u8], ts(100_000)).unwrap();
    }
    for packet in packets_from(&mut source) {
        group
            .member_mut(1)
            .unwrap()
            .connection_mut()
            .feed_recv_buf(&packet, ts(110_000))
            .unwrap();
    }

    assert_eq!(group.poll_data(ts(120_000)).unwrap().sequence_number, 0);
    assert_eq!(
        group
            .member(1)
            .unwrap()
            .connection()
            .receiver_stats()
            .unwrap()
            .available_buffer_packets,
        1
    );

    for expected in 1..WINDOW {
        assert_eq!(
            group.poll_data(ts(120_000)).unwrap().sequence_number,
            expected
        );
    }
    assert_eq!(
        group
            .member(1)
            .unwrap()
            .connection()
            .receiver_stats()
            .unwrap()
            .available_buffer_packets,
        WINDOW
    );
}

#[test]
fn group_catch_up_discards_obsolete_partial_member_message() {
    const WINDOW: u32 = 32;
    let options = ConnectionOptions {
        initial_seq: Some(100),
        tsbpd_delay: 0,
        flow_window_packets: WINDOW,
        receive_buffer_packets: WINDOW,
        ..ConnectionOptions::default()
    };
    let (mut source_a, listener_a) = establish_pair_with_options(options.clone());
    let (mut source_b, listener_b) = establish_pair_with_options(options);
    let mut group = SrtGroup::new(0x4000_001b, GroupMode::Broadcast).unwrap();
    group.add_member(1, 1, listener_a).unwrap();
    group.add_member(2, 1, listener_b).unwrap();

    let fragmented = vec![0x33; 3_000];
    source_a.send_message(&fragmented, ts(100_000)).unwrap();
    source_b.send_message(&fragmented, ts(100_000)).unwrap();
    for packet in packets_from(&mut source_a) {
        group
            .member_mut(1)
            .unwrap()
            .connection_mut()
            .feed_recv_buf(&packet, ts(110_000))
            .unwrap();
    }
    let first_fragment = packets_from(&mut source_b).remove(0);
    group
        .member_mut(2)
        .unwrap()
        .connection_mut()
        .feed_recv_buf(&first_fragment, ts(110_000))
        .unwrap();

    let delivered = group.poll_data(ts(120_000)).unwrap();
    assert_eq!(delivered.packet_count, 3);
    assert!(delivered.payload.eq(&fragmented[..]));
    assert_eq!(
        group
            .member(2)
            .unwrap()
            .connection()
            .receiver_stats()
            .unwrap()
            .available_buffer_packets,
        WINDOW
    );
}

#[test]
fn fragmented_group_delivery_releases_already_pending_overlaps() {
    const WINDOW: u32 = 32;
    let options_a = ConnectionOptions {
        initial_seq: Some(100),
        tsbpd_delay: 0,
        flow_window_packets: WINDOW,
        receive_buffer_packets: WINDOW,
        ..ConnectionOptions::default()
    };
    let options_b = ConnectionOptions {
        initial_seq: Some(101),
        ..options_a.clone()
    };
    let (mut source_a, listener_a) = establish_pair_with_options(options_a);
    let (mut source_b, listener_b) = establish_pair_with_options(options_b);
    let mut group = SrtGroup::new(0x4000_001c, GroupMode::Broadcast).unwrap();
    group.add_member(1, 1, listener_a).unwrap();
    group.add_member(2, 1, listener_b).unwrap();

    source_a
        .send_message(&vec![0x44; 3_000], ts(100_000))
        .unwrap();
    source_b.send(b"overlap-101", ts(100_000)).unwrap();
    source_b.send(b"overlap-102", ts(100_001)).unwrap();
    for packet in packets_from(&mut source_a) {
        group
            .member_mut(1)
            .unwrap()
            .connection_mut()
            .feed_recv_buf(&packet, ts(110_000))
            .unwrap();
    }
    for packet in packets_from(&mut source_b) {
        group
            .member_mut(2)
            .unwrap()
            .connection_mut()
            .feed_recv_buf(&packet, ts(110_000))
            .unwrap();
    }

    assert_eq!(group.poll_data(ts(120_000)).unwrap().packet_count, 3);
    assert!(group.poll_data(ts(120_000)).is_none());
    assert_eq!(
        group
            .member(2)
            .unwrap()
            .connection()
            .receiver_stats()
            .unwrap()
            .available_buffer_packets,
        WINDOW
    );
}

#[test]
fn backup_promotion_preserves_sequence_without_replaying_acknowledged_data() {
    let (caller_a, mut listener_a) = establish_pair();
    let (caller_b, _listener_b) = establish_pair();
    let mut group = SrtGroup::new(0x4000_0003, GroupMode::Backup).unwrap();
    group.add_member(1, 100, caller_a).unwrap();
    group.add_member(2, 1, caller_b).unwrap();

    assert_eq!(group.member(1).unwrap().state(), GroupMemberState::Active);
    assert_eq!(group.member(2).unwrap().state(), GroupMemberState::Standby);
    group.send(b"primary", ts(100_000)).unwrap();
    let primary_packet = packets_from(group.member_mut(1).unwrap().connection_mut())
        .pop()
        .unwrap();
    assert_eq!(data_sequence(&primary_packet), 0);
    listener_a
        .feed_recv_buf(&primary_packet, ts(100_000))
        .unwrap();
    listener_a.handle_timer(TimerId::Ack, ts(105_000)).unwrap();
    transfer_to_group_member(&mut listener_a, &mut group, 1, ts(105_000));

    assert!(group.remove_member(1));
    group.send(b"backup", ts(110_000)).unwrap();
    let packets = packets_from(group.member_mut(2).unwrap().connection_mut());
    assert_eq!(
        packets.len(),
        1,
        "no DROPREQ or replay for acknowledged DATA"
    );
    assert_eq!(data_sequence(&packets[0]), 1);
    assert_eq!(group.member(2).unwrap().state(), GroupMemberState::Active);
}

/// A standby whose window cannot hold the stalled flight plus the next
/// payload cannot take over without leaving a hole: the send is refused and
/// the standby emits no DATA.
#[test]
fn backup_failover_refuses_when_the_standby_cannot_hold_the_flight() {
    let options = ConnectionOptions {
        flow_window_packets: 3,
        ..Default::default()
    };
    let (primary, _) = establish_pair_with_options(options.clone());
    let (backup, _) = establish_pair_with_options(options);
    let mut group = SrtGroup::new(0x4000_0016, GroupMode::Backup).unwrap();
    group.add_member(1, 100, primary).unwrap();
    group.add_member(2, 1, backup).unwrap();

    while group.member(1).unwrap().connection().can_send() {
        assert_eq!(group.send(b"fill", ts(100_000)).unwrap(), 1);
        let _ = packets_from(group.member_mut(1).unwrap().connection_mut());
    }

    assert!(!group.can_send());
    let error = group.send(b"fail over", ts(101_000)).unwrap_err();
    assert!(error.to_string().contains("cannot replay"), "{error}");
    assert_eq!(group.member(1).unwrap().state(), GroupMemberState::Unstable);
    assert!(data_sequences(group.member_mut(2).unwrap().connection_mut()).is_empty());
}

/// The standby that takes over replays what the old active sent and never
/// had acknowledged, at the same sequences, before the new payload: the
/// receiving group delivers every payload once, in order, with no hole.
#[test]
fn backup_failover_replays_the_unacknowledged_prefix() {
    let (caller_a, listener_a) = establish_pair();
    let (caller_b, listener_b) = establish_pair();
    let mut sender = SrtGroup::new(0x4000_0020, GroupMode::Backup).unwrap();
    sender.add_member(1, 100, caller_a).unwrap();
    sender.add_member(2, 1, caller_b).unwrap();
    let mut receiver = SrtGroup::new(0x4000_0021, GroupMode::Backup).unwrap();
    receiver.add_member(1, 100, listener_a).unwrap();
    receiver.add_member(2, 1, listener_b).unwrap();

    sender.send(b"p0", ts(100_000)).unwrap();
    for packet in packets_from(sender.member_mut(1).unwrap().connection_mut()) {
        feed_member(&mut receiver, 1, &packet, ts(100_000));
    }
    assert!(
        receiver
            .poll_data(ts(100_000))
            .unwrap()
            .payload
            .eq(&b"p0"[..])
    );
    sender.send(b"p1", ts(101_000)).unwrap();
    sender.send(b"p2", ts(102_000)).unwrap();
    let _lost = packets_from(sender.member_mut(1).unwrap().connection_mut());

    assert!(sender.mark_member_broken(1));
    sender.send(b"p3", ts(110_000)).unwrap();
    let takeover = packets_from(sender.member_mut(2).unwrap().connection_mut());
    let sequences: Vec<u32> = takeover
        .iter()
        .filter_map(|packet| match SrtPacket::decode(packet) {
            Ok(SrtPacket::Data(data)) => Some(data.sequence_number),
            _ => None,
        })
        .collect();
    assert_eq!(sequences, vec![0, 1, 2, 3], "nothing was acknowledged");

    for packet in &takeover {
        feed_member(&mut receiver, 2, packet, ts(111_000));
    }
    for expected in [&b"p1"[..], b"p2", b"p3"] {
        let delivered = receiver.poll_data(ts(111_000)).unwrap();
        assert!(delivered.payload.eq(expected), "expected {expected:?}");
    }
    assert!(receiver.poll_data(ts(111_000)).is_none());
}

/// An active flight longer than the replay history's bound has lost its
/// oldest entries. With live drop negotiated, a takeover starts at the
/// oldest retained send and gives up the evicted ones as TLPKTDROP gives up
/// a too-late message: they count as dropped, one DROPREQ ahead of the
/// replay tells the peer, and a later NAK into them gets another.
/// The standby joins after eviction; the DROPREQ spans the sequence wrap.
#[test]
fn backup_failover_skips_what_the_history_bound_evicted() {
    const EVICTED: u32 = 3;
    const MASK: u32 = 0x7fff_ffff;
    const ISN: u32 = MASK - 1;
    let history = u32::try_from(srt_proto::group::MAX_BACKUP_HISTORY).unwrap();
    let sequence_at = |offset| (ISN + offset) & MASK;
    let options = ConnectionOptions {
        initial_seq: Some(ISN),
        ..Default::default()
    };
    let (caller_a, _) = establish_pair_with_options(options.clone());
    let (caller_b, mut listener_b) = establish_pair_with_options(options);
    let mut group = SrtGroup::new(0x4000_0023, GroupMode::Backup).unwrap();
    group.add_member(1, 100, caller_a).unwrap();

    send_unacknowledged(&mut group, 1, history + EVICTED, b"unacknowledged");
    group.add_member(2, 1, caller_b).unwrap();
    assert!(group.mark_member_broken(1));
    assert!(group.can_send(), "readiness agrees with the takeover");
    group.send(b"after", ts(100_000)).unwrap();

    let takeover = packets_from(group.member_mut(2).unwrap().connection_mut());
    let decoded: Vec<SrtPacket> = takeover
        .iter()
        .map(|packet| SrtPacket::decode(packet).unwrap())
        .collect();
    let Some(SrtPacket::Control(first)) = decoded.first() else {
        panic!("the DROPREQ leads the replay");
    };
    assert_eq!(
        dropreq_range(first),
        Some((0, ISN, sequence_at(EVICTED - 1)))
    );
    let sequences: Vec<u32> = decoded
        .iter()
        .filter_map(|packet| match packet {
            SrtPacket::Data(data) => Some(data.sequence_number),
            SrtPacket::Control(_) => None,
        })
        .collect();
    assert_eq!(
        sequences,
        (EVICTED..=history + EVICTED)
            .map(sequence_at)
            .collect::<Vec<_>>(),
        "the replay resumes at the oldest retained send"
    );
    let stats = group
        .member(2)
        .unwrap()
        .connection()
        .sender_stats()
        .unwrap();
    assert_eq!(
        (stats.total_dropped, stats.total_bytes_dropped),
        (u64::from(EVICTED), 0),
        "the evicted payloads are counted, their bytes are unknown"
    );

    // The peer retires the skipped range instead of reporting it lost.
    feed_all(&mut listener_b, &takeover, ts(100_000));
    let peer = listener_b.receiver_stats().unwrap();
    assert_eq!(
        (peer.total_dropped, peer.total_lost),
        (u64::from(EVICTED), 0)
    );

    // Had that DROPREQ been lost, a NAK into the range gets it again.
    let member = group.member_mut(2).unwrap().connection_mut();
    let mut nak = ControlPacket::new(ControlType::Nak, 0, member.socket_id());
    nak.control_info
        .extend_from_slice(&(sequence_at(1) | 0x8000_0000).to_be_bytes());
    nak.control_info
        .extend_from_slice(&sequence_at(2).to_be_bytes());
    let mut encoded = Vec::new();
    nak.encode(&mut encoded)
        .expect("packet fits configured datagram bound");
    member.feed_recv_buf(&encoded, ts(101_000)).unwrap();
    let retry = packets_from(member);
    assert_eq!(dropreqs(&retry), vec![(0, sequence_at(1), sequence_at(2))]);
    feed_all(&mut listener_b, &retry, ts(101_000));
    assert_eq!(
        listener_b.receiver_stats().unwrap().total_dropped,
        u64::from(EVICTED),
        "the NAK-triggered retry does not recount the original drop"
    );

    // A second takeover reannounces the first drop because the previous
    // peer's ACK was lost, but counts only the newly evicted sequence.
    let (caller_c, mut listener_c) = establish_pair_with_options(ConnectionOptions {
        initial_seq: Some(ISN),
        ..Default::default()
    });
    group.add_member(3, 1, caller_c).unwrap();
    assert!(group.mark_member_broken(2));
    group.send(b"next carrier", ts(102_000)).unwrap();
    let next = group.member_mut(3).unwrap().connection_mut();
    let packets = packets_from(next);
    let SrtPacket::Control(drop) = SrtPacket::decode(&packets[0]).unwrap() else {
        panic!("the next carrier reports its own gap before replay");
    };
    assert_eq!(dropreq_range(&drop), Some((0, ISN, sequence_at(EVICTED))));
    assert_eq!(next.sender_stats().unwrap().total_dropped, 1);
    feed_all(&mut listener_c, &packets, ts(102_000));
    let stats = listener_c.receiver_stats().unwrap();
    assert_eq!(stats.total_dropped, u64::from(EVICTED + 1));
    assert_eq!(stats.total_received, u64::from(history + 1));
    assert_eq!(stats.total_lost, 0);
}

/// Without live drop (the file transmission API negotiates no TLPKTDROP)
/// nothing would ever give up the evicted packets, so a standby joining after
/// eviction must refuse takeover despite its cursor being at the group tail.
#[test]
fn backup_failover_without_live_drop_refuses_a_history_gap() {
    let options = ConnectionOptions {
        congestion_control: "file".to_owned(),
        ..Default::default()
    };
    let (caller_a, _listener_a) = establish_pair_with_options(options.clone());
    let (caller_b, _listener_b) = establish_pair_with_options(options);
    let mut group = SrtGroup::new(0x4000_0024, GroupMode::Backup).unwrap();
    group.add_member(1, 100, caller_a).unwrap();

    for _ in 0..=srt_proto::group::MAX_BACKUP_HISTORY {
        group.send(b"unacknowledged", ts(100_000)).unwrap();
        let _lost = packets_from(group.member_mut(1).unwrap().connection_mut());
    }
    group.add_member(2, 1, caller_b).unwrap();
    assert!(group.mark_member_broken(1));
    assert!(!group.can_send());
    let error = group.send(b"after", ts(100_000)).unwrap_err();
    assert!(error.to_string().contains("cannot replay"), "{error}");
    assert!(data_sequences(group.member_mut(2).unwrap().connection_mut()).is_empty());
}

/// The standby can hold every replayed packet, but its receive window
/// cannot accept the first replayed DATA if the DROPREQ is lost.
#[test]
fn backup_failover_refuses_a_skip_outside_the_standby_window() {
    let history = u32::try_from(srt_proto::group::MAX_BACKUP_HISTORY).unwrap();
    let standby_window = history + 1;
    let flight = history + standby_window;
    let (primary, _) = establish_pair_with_options(ConnectionOptions {
        flow_window_packets: flight,
        ..Default::default()
    });
    let (standby, _) = establish_pair_with_options(ConnectionOptions {
        flow_window_packets: standby_window,
        ..Default::default()
    });
    let mut group = SrtGroup::new(0x4000_0025, GroupMode::Backup).unwrap();
    group.add_member(1, 100, primary).unwrap();
    group.add_member(2, 1, standby).unwrap();
    for _ in 0..flight {
        group.send(b"unacknowledged", ts(100_000)).unwrap();
        let _lost = packets_from(group.member_mut(1).unwrap().connection_mut());
    }
    let _handshake_tail = packets_from(group.member_mut(2).unwrap().connection_mut());
    assert!(group.mark_member_broken(1));
    assert!(!group.can_send());
    assert!(group.send(b"after", ts(100_000)).is_err());
    assert!(packets_from(group.member_mut(2).unwrap().connection_mut()).is_empty());
}

/// A locally abandoned prefix must still fit the next peer's receive
/// window until a peer acknowledges it. The middle carrier's entire burst
/// is lost, so the third peer starts with no knowledge of that prefix.
#[test]
fn backup_second_takeover_checks_the_entire_unacknowledged_skip() {
    let history = u32::try_from(srt_proto::group::MAX_BACKUP_HISTORY).unwrap();
    let narrow = history + 1;
    let flight = history + narrow;
    let wide = flight + 2;
    let pair = |window| {
        establish_pair_with_options(ConnectionOptions {
            flow_window_packets: window,
            receive_buffer_packets: window,
            ..Default::default()
        })
    };
    for window in [narrow, wide] {
        let (primary, _) = pair(wide);
        let (standby, _) = pair(wide);
        let (third, mut peer) = pair(window);
        let mut group = SrtGroup::new(0x4000_0026, GroupMode::Backup).unwrap();
        group.add_member(1, 100, primary).unwrap();
        group.add_member(2, 2, standby).unwrap();
        send_unacknowledged(&mut group, 1, flight, b"flight");
        assert!(group.mark_member_broken(1));
        group.send(b"second", ts(110_000)).unwrap();
        let _lost = packets_from(group.member_mut(2).unwrap().connection_mut());
        group.add_member(3, 1, third).unwrap();
        let _handshake_tail = packets_from(group.member_mut(3).unwrap().connection_mut());
        assert!(group.mark_member_broken(2));

        let ready = group.can_send();
        let result = group.send(b"third", ts(120_000));
        let third = group.member_mut(3).unwrap().connection_mut();
        let packets = packets_from(third);
        if window == narrow {
            assert!(!ready, "the unconfirmed prefix exceeds third-leg credit");
            assert!(result.is_err());
            assert!(packets.is_empty());
        } else {
            assert!(ready);
            assert_eq!(result.unwrap(), 1);
            assert_eq!(third.sender_stats().unwrap().total_dropped, 1);
            feed_all(&mut peer, &packets, ts(120_000));
            assert!(
                received_payload(&mut peer, b"third"),
                "the new payload reaches the third peer"
            );
            let stats = peer.receiver_stats().unwrap();
            assert_eq!(stats.total_dropped, u64::from(narrow + 1));
            assert_eq!(stats.total_received, u64::from(history + 1));
            assert_eq!(stats.total_lost, 0);
        }
    }
}

#[test]
fn backup_reverse_receive_expiry_is_not_a_peer_ack() {
    let history = u32::try_from(srt_proto::group::MAX_BACKUP_HISTORY).unwrap();
    let (primary, mut primary_peer) = establish_pair();
    let (standby, mut standby_peer) = establish_pair();
    let mut group = SrtGroup::new(0x4000_0027, GroupMode::Backup).unwrap();
    group.add_member(1, 100, primary).unwrap();
    group.add_member(2, 1, standby).unwrap();
    for _ in 0..history + 3 {
        group.send(b"outbound", ts(100_000)).unwrap();
        let _lost = packets_from(group.member_mut(1).unwrap().connection_mut());
    }

    // No outbound DATA reached the peer. Independently, reverse DATA 0–2
    // is lost and reverse DATA 3 arrives. Expiry locally retires overlapping
    // positions from the outbound sender without proving receipt.
    for _ in 0..4 {
        primary_peer.send(b"reverse", ts(101_000)).unwrap();
    }
    let reverse = packets_from(&mut primary_peer);
    let active = group.member_mut(1).unwrap().connection_mut();
    active
        .feed_recv_buf(reverse.last().unwrap(), ts(101_000))
        .unwrap();
    active.handle_timer(TimerId::Ack, ts(110_000)).unwrap();
    assert_eq!(active.receiver_stats().unwrap().total_dropped, 3);
    assert_eq!(
        active.sender_stats().unwrap().packets_in_buffer,
        history + 1
    );

    assert!(group.mark_member_broken(1));
    group.send(b"after", ts(111_000)).unwrap();
    let takeover = packets_from(group.member_mut(2).unwrap().connection_mut());
    feed_all(&mut standby_peer, &takeover, ts(111_000));
    let stats = standby_peer.receiver_stats().unwrap();
    assert_eq!((stats.total_dropped, stats.total_lost), (3, 0));
    assert_eq!(stats.total_received, u64::from(history + 1));
}

#[test]
fn backup_old_carrier_ack_does_not_prove_the_standby_receive_base() {
    let history = u32::try_from(srt_proto::group::MAX_BACKUP_HISTORY).unwrap();
    let narrow = history + 1;
    let flight = history + narrow + 1;
    let (primary, mut primary_peer) = establish_pair_with_options(ConnectionOptions {
        flow_window_packets: flight,
        receive_buffer_packets: flight,
        ..Default::default()
    });
    let narrow_options = ConnectionOptions {
        flow_window_packets: narrow,
        receive_buffer_packets: narrow,
        ..Default::default()
    };
    let (standby, _) = establish_pair_with_options(narrow_options.clone());
    let mut group = SrtGroup::new(0x4000_0028, GroupMode::Backup).unwrap();
    group.add_member(1, 100, primary).unwrap();
    group.add_member(2, 2, standby).unwrap();
    for sequence in 0..flight {
        group.send(b"outbound", ts(100_000)).unwrap();
        let outgoing = packets_from(group.member_mut(1).unwrap().connection_mut());
        if sequence < narrow {
            feed_all(&mut primary_peer, &outgoing, ts(100_000));
            while primary_peer.poll_event().is_some() {}
        }
    }
    primary_peer
        .handle_timer(TimerId::Ack, ts(105_000))
        .unwrap();
    transfer_to_group_member(&mut primary_peer, &mut group, 1, ts(105_000));
    let primary = group.member(1).unwrap().connection();
    assert_eq!(
        primary.sender_stats().unwrap().packets_in_buffer,
        history + 1
    );

    let _handshake_tail = packets_from(group.member_mut(2).unwrap().connection_mut());
    assert!(group.mark_member_broken(1));
    assert!(
        !group.can_send(),
        "the first replay is beyond the standby window"
    );
    assert!(group.send(b"after", ts(110_000)).is_err());
    assert!(packets_from(group.member_mut(2).unwrap().connection_mut()).is_empty());

    // An otherwise identical leg negotiated the higher ISN on the wire.
    // Its actual receiver can fit the one missing packet and the replay.
    let (fitting, mut peer) = establish_pair_with_options(ConnectionOptions {
        initial_seq: Some(narrow),
        ..narrow_options
    });
    group.add_member(3, 1, fitting).unwrap();
    let _handshake_tail = packets_from(group.member_mut(3).unwrap().connection_mut());
    assert!(group.mark_member_broken(2));
    assert!(group.can_send());
    group.send(b"after", ts(110_000)).unwrap();
    let takeover = packets_from(group.member_mut(3).unwrap().connection_mut());
    feed_all(&mut peer, &takeover, ts(110_000));
    let stats = peer.receiver_stats().unwrap();
    assert_eq!((stats.total_dropped, stats.total_lost), (1, 0));
    assert_eq!(stats.total_received, u64::from(history + 1));
    assert!(received_payload(&mut peer, b"after"));
}

/// Send `count` group payloads whose packets the member's peer never sees.
fn send_unacknowledged(group: &mut SrtGroup, member_id: u32, count: u32, payload: &[u8]) {
    for _ in 0..count {
        group.send(payload, ts(100_000)).unwrap();
        let _lost = packets_from(group.member_mut(member_id).unwrap().connection_mut());
    }
}

fn feed_all(peer: &mut SrtConnection, packets: &[Vec<u8>], now: Timestamp) {
    for packet in packets {
        peer.feed_recv_buf(packet, now).unwrap();
    }
}

/// Drain the peer's events; whether one delivered `expected`.
fn received_payload(peer: &mut SrtConnection, expected: &[u8]) -> bool {
    let events: Vec<_> = std::iter::from_fn(|| peer.poll_event()).collect();
    events.into_iter().any(|event| {
        matches!(
            event,
            srt_proto::ConnectionEvent::DataReceived { payload, .. } if payload.eq(expected)
        )
    })
}

fn dropreqs(packets: &[Vec<u8>]) -> Vec<(u32, u32, u32)> {
    packets
        .iter()
        .filter_map(|packet| match SrtPacket::decode(packet) {
            Ok(SrtPacket::Control(control)) => dropreq_range(&control),
            _ => None,
        })
        .collect()
}

/// `(message number, first, last)` of a DROPREQ.
fn dropreq_range(control: &ControlPacket) -> Option<(u32, u32, u32)> {
    (control.control_type == ControlType::DropReq).then(|| {
        let word =
            |at: usize| u32::from_be_bytes(control.control_info[at..at + 4].try_into().unwrap());
        (control.type_specific_info, word(0), word(4))
    })
}

/// A Backup active that holds unacknowledged data and hears nothing from its
/// peer for longer than its stability timeout hands over to the standby,
/// though its connection is still up and its window is not full.
#[test]
fn backup_active_without_response_fails_over_after_stability_timeout() {
    let (caller_a, _listener_a) = establish_pair();
    let (caller_b, _listener_b) = establish_pair();
    let mut group = SrtGroup::new(0x4000_0022, GroupMode::Backup).unwrap();
    group.add_member(1, 100, caller_a).unwrap();
    group.add_member(2, 1, caller_b).unwrap();

    let start = 100_000;
    group.send(b"p0", ts(start)).unwrap();
    let _lost = packets_from(group.member_mut(1).unwrap().connection_mut());
    let timeout = group.backup_stability_timeout_micros(1).unwrap();
    assert!(timeout >= srt_proto::group::BACKUP_MIN_STABILITY_TIMEOUT_MICROS);

    group.send(b"p1", ts(start + timeout)).unwrap();
    let _lost = packets_from(group.member_mut(1).unwrap().connection_mut());
    assert_eq!(group.member(1).unwrap().state(), GroupMemberState::Active);
    assert!(data_sequences(group.member_mut(2).unwrap().connection_mut()).is_empty());

    group.send(b"p2", ts(start + timeout + 1)).unwrap();
    assert_eq!(group.member(1).unwrap().state(), GroupMemberState::Unstable);
    assert_eq!(
        group.member(1).unwrap().connection().state(),
        ConnectionState::Connected
    );
    assert_eq!(group.member(2).unwrap().state(), GroupMemberState::Active);
    assert_eq!(
        data_sequences(group.member_mut(2).unwrap().connection_mut()),
        vec![0, 1, 2]
    );
}

fn feed_member(group: &mut SrtGroup, member_id: u32, packet: &[u8], now: Timestamp) {
    group
        .member_mut(member_id)
        .unwrap()
        .connection_mut()
        .feed_recv_buf(packet, now)
        .unwrap();
}

/// The DATA sequences `connection` emits, in order.
fn data_sequences(connection: &mut SrtConnection) -> Vec<u32> {
    packets_from(connection)
        .iter()
        .filter_map(|packet| match SrtPacket::decode(packet) {
            Ok(SrtPacket::Data(data)) => Some(data.sequence_number),
            _ => None,
        })
        .collect()
}

#[test]
fn backup_delivers_standby_payload_arriving_with_active_shutdown() {
    let (mut caller_a, listener_a) = establish_pair();
    let (mut caller_b, listener_b) = establish_pair();
    let mut group = SrtGroup::new(0x4000_0004, GroupMode::Backup).unwrap();
    group.add_member(1, 100, listener_a).unwrap();
    group.add_member(2, 1, listener_b).unwrap();

    caller_a.send(b"primary", ts(100_000)).unwrap();
    let primary_packet = packets_from(&mut caller_a).pop().unwrap();
    caller_a.disconnect(ts(101_000));
    let shutdown_packet = packets_from(&mut caller_a)
        .into_iter()
        .find(|packet| {
            matches!(
                SrtPacket::decode(packet),
                Ok(SrtPacket::Control(control)) if control.control_type == ControlType::Shutdown
            )
        })
        .expect("active member should emit shutdown");

    caller_b.synchronize_send_sequence(1).unwrap();
    caller_b.send(b"backup", ts(102_000)).unwrap();
    let backup_packet = packets_from(&mut caller_b).pop().unwrap();

    group
        .member_mut(1)
        .unwrap()
        .connection_mut()
        .feed_recv_buf(&primary_packet, ts(102_000))
        .unwrap();
    group
        .member_mut(1)
        .unwrap()
        .connection_mut()
        .feed_recv_buf(&shutdown_packet, ts(102_000))
        .unwrap();
    group
        .member_mut(2)
        .unwrap()
        .connection_mut()
        .feed_recv_buf(&backup_packet, ts(102_000))
        .unwrap();

    assert!(
        group
            .poll_data(ts(103_000))
            .unwrap()
            .payload
            .eq(&b"primary"[..])
    );
    assert!(
        group
            .poll_data(ts(103_000))
            .unwrap()
            .payload
            .eq(&b"backup"[..])
    );
    assert_eq!(group.member(2).unwrap().state(), GroupMemberState::Active);
}

fn data_sequence(packet: &[u8]) -> u32 {
    match SrtPacket::decode(packet).unwrap() {
        SrtPacket::Data(packet) => packet.sequence_number,
        SrtPacket::Control(_) => panic!("expected data packet"),
    }
}

#[test]
fn group_rejects_invalid_and_duplicate_ids() {
    assert!(SrtGroup::new(1, GroupMode::Broadcast).is_err());
    let (caller_a, _) = establish_pair();
    let (caller_b, _) = establish_pair();
    let mut group = SrtGroup::new(0x4000_0010, GroupMode::Broadcast).unwrap();
    group.add_member(7, 1, caller_a).unwrap();
    assert!(group.add_member(7, 2, caller_b).is_err());
    assert_eq!(group.members().len(), 1);
}

#[test]
fn backup_removal_promotes_highest_weight_with_stable_tie_break() {
    let (primary, _) = establish_pair();
    let (standby_high_id, _) = establish_pair();
    let (standby_low_id, _) = establish_pair();
    let mut group = SrtGroup::new(0x4000_0011, GroupMode::Backup).unwrap();
    group.add_member(9, 1, primary).unwrap();
    group.add_member(5, 100, standby_high_id).unwrap();
    group.add_member(3, 100, standby_low_id).unwrap();

    assert!(group.remove_member(9));
    assert!(!group.remove_member(9));
    assert_eq!(group.send(b"failover", ts(100_000)).unwrap(), 1);
    assert_eq!(group.member(3).unwrap().state(), GroupMemberState::Active);
    assert_eq!(group.member(5).unwrap().state(), GroupMemberState::Standby);
}

const REMOVAL_WINDOW: u32 = 32;

/// Members without TSBPD (and so without TLPKTDROP): the group never gives
/// up on a gap they leave, so payloads behind it stay pending until it
/// fills. With TLPKTDROP a member releases a packet only once it is due, and
/// the group skips the gap before it at once, as libsrt's group reader does.
fn removal_options(initial_seq: u32) -> ConnectionOptions {
    ConnectionOptions {
        initial_seq: Some(initial_seq),
        congestion_control: "file".to_string(),
        flow_window_packets: REMOVAL_WINDOW,
        receive_buffer_packets: REMOVAL_WINDOW,
        ..ConnectionOptions::default()
    }
}

fn available_window(connection: &SrtConnection) -> u32 {
    connection
        .receiver_stats()
        .expect("connected member has a receiver")
        .available_buffer_packets
}

fn member_window(group: &SrtGroup, member_id: u32) -> u32 {
    available_window(group.member(member_id).expect("group member").connection())
}

/// A group whose logical stream waits at sequence 101: member 2 delivered
/// 100 and will later fill the gap.
fn group_waiting_at_101(group_id: u32) -> (SrtGroup, SrtConnection) {
    let (mut gap_source, gap_member) = establish_pair_with_options(removal_options(100));
    let mut group = SrtGroup::new(group_id, GroupMode::Broadcast).unwrap();
    group.add_member(2, 1, gap_member).unwrap();
    gap_source.send(b"start", ts(100_000)).unwrap();
    transfer_to_group_member(&mut gap_source, &mut group, 2, ts(110_000));
    assert_eq!(
        next_data(&mut group, ts(120_000)).unwrap().sequence_number,
        100
    );
    (group, gap_source)
}

/// The next logical payload. One `poll_data` visit collects member events
/// round-robin and may return before reaching the member that holds the
/// next sequence, so poll once per possible member before calling it absent.
fn next_data(group: &mut SrtGroup, now: Timestamp) -> Option<GroupPacket> {
    (0..=srt_proto::MAX_GROUP_MEMBERS).find_map(|_| group.poll_data(now))
}

/// Feed only the DATA packets whose sequence is in `sequences`.
fn transfer_sequences_to_group_member(
    source: &mut SrtConnection,
    group: &mut SrtGroup,
    member_id: u32,
    sequences: std::ops::RangeInclusive<u32>,
    now: Timestamp,
) {
    for packet in packets_from(source) {
        if matches!(SrtPacket::decode(&packet), Ok(SrtPacket::Data(data)) if sequences.contains(&data.sequence_number))
        {
            group
                .member_mut(member_id)
                .expect("group member")
                .connection_mut()
                .feed_recv_buf(&packet, now)
                .expect("packet should decode");
        }
    }
}

/// A complete payload the group already collected from a member belongs to
/// the group. Removing that member -- by either API -- must not lose it: it
/// is delivered once, in order, after the gap fills. An incomplete message
/// on the removed leg never becomes deliverable, and the removed leg's
/// reservation is released exactly once, at detach, so a later poll cannot
/// release it again into a member that reuses the ID.
#[test]
fn removed_member_complete_pending_payload_is_delivered_once_in_order() {
    for return_connection in [false, true] {
        let (mut group, mut gap_source) = group_waiting_at_101(0x4000_001d);
        let (mut ahead_source, ahead_member) = establish_pair_with_options(removal_options(102));
        group.add_member(1, 1, ahead_member).unwrap();

        // Member 1 holds complete 102 behind the gap, plus only the first
        // fragment of a 103..=105 message.
        ahead_source.send(b"held", ts(120_001)).unwrap();
        ahead_source
            .send_message(&[0x66; 3_000], ts(120_002))
            .unwrap();
        transfer_sequences_to_group_member(
            &mut ahead_source,
            &mut group,
            1,
            102..=103,
            ts(120_002),
        );
        assert!(next_data(&mut group, ts(120_002)).is_none());
        assert_eq!(member_window(&group, 1), REMOVAL_WINDOW - 2);

        if return_connection {
            let removed = group.remove_member_connection(1).unwrap();
            // The held payload's reservation came back; the incomplete
            // fragment is still the leg's own.
            assert_eq!(available_window(&removed), REMOVAL_WINDOW - 1);
        } else {
            assert!(group.remove_member(1));
        }
        let (_replacement_source, replacement) = establish_pair_with_options(removal_options(106));
        group.add_member(1, 1, replacement).unwrap();

        gap_source.send(b"fill", ts(130_000)).unwrap();
        transfer_to_group_member(&mut gap_source, &mut group, 2, ts(130_000));
        let filled = next_data(&mut group, ts(140_000)).unwrap();
        assert_eq!(filled.sequence_number, 101);
        assert!(filled.payload.eq(&b"fill"[..]));
        let held = next_data(&mut group, ts(140_000))
            .expect("the removed member's complete payload survives removal");
        assert_eq!(
            (held.sequence_number, held.member_id, held.packet_count),
            (102, 1, 1)
        );
        assert!(held.payload.eq(&b"held"[..]));
        assert!(next_data(&mut group, ts(140_000)).is_none());
        assert!(next_data(&mut group, ts(150_000)).is_none());
        assert_eq!(member_window(&group, 1), REMOVAL_WINDOW);
        assert_eq!(member_window(&group, 2), REMOVAL_WINDOW);
    }
}

/// A group-owned payload overlapped by a longer delivered message is
/// retired by the ordinary poll rule, and releases nothing: its reservation
/// already went back when its member was removed.
#[test]
fn removed_member_pending_overlap_retires_without_a_second_release() {
    let (mut group, mut gap_source) = group_waiting_at_101(0x4000_001f);
    let (mut single_source, single_member) = establish_pair_with_options(removal_options(103));
    let (mut long_source, long_member) = establish_pair_with_options(removal_options(102));
    group.add_member(1, 1, single_member).unwrap();
    group.add_member(3, 1, long_member).unwrap();

    single_source.send(b"overlap-103", ts(120_001)).unwrap();
    transfer_to_group_member(&mut single_source, &mut group, 1, ts(120_001));
    long_source
        .send_message(&[0x77; 3_000], ts(120_001))
        .unwrap();
    transfer_to_group_member(&mut long_source, &mut group, 3, ts(120_001));
    assert!(next_data(&mut group, ts(120_001)).is_none());

    assert!(group.remove_member(1));
    let (_replacement_source, replacement) = establish_pair_with_options(removal_options(106));
    group.add_member(1, 1, replacement).unwrap();

    gap_source.send(b"fill", ts(130_000)).unwrap();
    transfer_to_group_member(&mut gap_source, &mut group, 2, ts(130_000));
    assert_eq!(
        next_data(&mut group, ts(140_000)).unwrap().sequence_number,
        101
    );
    let long = next_data(&mut group, ts(140_000)).unwrap();
    assert_eq!((long.sequence_number, long.packet_count), (102, 3));
    assert!(next_data(&mut group, ts(140_000)).is_none());
    assert_eq!(member_window(&group, 1), REMOVAL_WINDOW);
    assert_eq!(member_window(&group, 3), REMOVAL_WINDOW);
}

/// Payloads the group keeps for removed members are charged to no member
/// window, so member churn cannot grow them past the largest member
/// receive window. The ones nearest delivery are kept.
#[test]
fn member_churn_cannot_accumulate_uncharged_pending_payloads() {
    const CHURNED: u32 = REMOVAL_WINDOW + 8;
    let (mut group, mut gap_source) = group_waiting_at_101(0x4000_001e);

    for offset in 0..CHURNED {
        let sequence = 102 + offset;
        let (mut source, member) = establish_pair_with_options(removal_options(sequence));
        group.add_member(1, 1, member).unwrap();
        source.send(&sequence.to_be_bytes(), ts(120_001)).unwrap();
        transfer_to_group_member(&mut source, &mut group, 1, ts(120_001));
        assert!(next_data(&mut group, ts(120_001)).is_none());
        assert!(group.remove_member(1));
    }

    gap_source.send(b"close gap", ts(130_000)).unwrap();
    transfer_to_group_member(&mut gap_source, &mut group, 2, ts(130_000));
    for expected in 101..102 + REMOVAL_WINDOW {
        let packet = next_data(&mut group, ts(140_000)).unwrap();
        assert_eq!(packet.sequence_number, expected);
        if expected > 101 {
            assert!(packet.payload.eq(&expected.to_be_bytes()[..]));
        }
    }
    assert!(next_data(&mut group, ts(140_000)).is_none());
    assert_eq!(member_window(&group, 2), REMOVAL_WINDOW);
}

/// Add `member_id` holding one complete payload at `sequence`, collected by
/// the group behind its gap.
fn hold_one(group: &mut SrtGroup, member_id: u32, sequence: u32) {
    let (mut source, member) = establish_pair_with_options(removal_options(sequence));
    group.add_member(member_id, 1, member).unwrap();
    source.send(&sequence.to_be_bytes(), ts(120_001)).unwrap();
    transfer_to_group_member(&mut source, group, member_id, ts(120_001));
    assert!(next_data(group, ts(120_001)).is_none());
}

/// Group-owned payloads past the limit are retired farthest first across the
/// sequence wrap, a live member's reserved payload is never one of them, and
/// delivered group-owned payloads stop counting toward the limit.
#[test]
fn churn_retires_only_group_owned_payloads_farthest_first_across_the_wrap() {
    const CHURNED: u32 = REMOVAL_WINDOW + 8;
    let start = 0x7FFF_FFF0u32;
    let seq = |offset: u32| start.wrapping_add(offset) & 0x7FFF_FFFF;
    let (mut gap_source, gap_member) = establish_pair_with_options(removal_options(start));
    let mut group = SrtGroup::new(0x4000_0020, GroupMode::Broadcast).unwrap();
    group.add_member(2, 1, gap_member).unwrap();
    gap_source.send(b"start", ts(100_000)).unwrap();
    transfer_to_group_member(&mut gap_source, &mut group, 2, ts(110_000));
    assert_eq!(
        next_data(&mut group, ts(120_000)).unwrap().sequence_number,
        start
    );

    // A live member holds the farthest payload; churn leaves one window and
    // eight more of group-owned payloads before it, crossing the wrap.
    let live = seq(2 + CHURNED);
    hold_one(&mut group, 3, live);
    for offset in 0..CHURNED {
        hold_one(&mut group, 1, seq(2 + offset));
        assert!(group.remove_member(1));
    }

    // The nearest window of them is kept; the farthest eight were retired.
    gap_source.send(b"close gap", ts(130_000)).unwrap();
    transfer_to_group_member(&mut gap_source, &mut group, 2, ts(130_000));
    expect_exactly(&mut group, (1..2 + REMOVAL_WINDOW).map(seq));
    // Resending the retired eight releases the live member's payload.
    let (mut refill, refill_member) =
        establish_pair_with_options(removal_options(seq(2 + REMOVAL_WINDOW)));
    group.add_member(4, 1, refill_member).unwrap();
    for _ in 0..CHURNED - REMOVAL_WINDOW {
        refill.send(b"refill", ts(150_000)).unwrap();
    }
    transfer_to_group_member(&mut refill, &mut group, 4, ts(150_000));
    expect_exactly(&mut group, (2 + REMOVAL_WINDOW..=2 + CHURNED).map(seq));
    assert_eq!(member_window(&group, 3), REMOVAL_WINDOW);

    // Exactly one window of new group-owned payloads behind a new gap is
    // within the limit: all of it is delivered.
    for offset in 0..REMOVAL_WINDOW {
        hold_one(&mut group, 1, seq(4 + CHURNED + offset));
        assert!(group.remove_member(1));
    }
    let (mut fill, fill_member) = establish_pair_with_options(removal_options(seq(3 + CHURNED)));
    group.add_member(5, 1, fill_member).unwrap();
    fill.send(b"fill", ts(170_000)).unwrap();
    transfer_to_group_member(&mut fill, &mut group, 5, ts(170_000));
    expect_exactly(
        &mut group,
        (3 + CHURNED..4 + CHURNED + REMOVAL_WINDOW).map(seq),
    );
}

/// The group delivers exactly `sequences`, in order, and then nothing.
fn expect_exactly(group: &mut SrtGroup, sequences: impl Iterator<Item = u32>) {
    for sequence in sequences {
        let packet = next_data(group, ts(200_000)).unwrap();
        assert_eq!(packet.sequence_number, sequence);
    }
    assert!(next_data(group, ts(200_000)).is_none());
}

/// Removing a member whose reservations outnumber what the group already
/// owns keeps both sets of payloads: each is delivered once, in order, and
/// none releases into the member that later reuses an ID.
#[test]
fn removal_merges_into_what_the_group_already_owns() {
    let (mut group, mut gap_source) = group_waiting_at_101(0x4000_0021);
    hold_one(&mut group, 1, 102);
    assert!(group.remove_member(1));

    let (mut pair_source, pair_member) = establish_pair_with_options(removal_options(103));
    group.add_member(3, 1, pair_member).unwrap();
    pair_source.send(b"103", ts(120_001)).unwrap();
    pair_source.send(b"104", ts(120_001)).unwrap();
    transfer_to_group_member(&mut pair_source, &mut group, 3, ts(120_001));
    assert!(next_data(&mut group, ts(120_001)).is_none());
    assert!(next_data(&mut group, ts(120_001)).is_none());
    assert!(group.remove_member(3));
    let (_replacement_source, replacement) = establish_pair_with_options(removal_options(106));
    group.add_member(1, 1, replacement).unwrap();

    gap_source.send(b"fill", ts(130_000)).unwrap();
    transfer_to_group_member(&mut gap_source, &mut group, 2, ts(130_000));
    expect_exactly(&mut group, 101..=104);
    assert_eq!(member_window(&group, 1), REMOVAL_WINDOW);
    assert_eq!(member_window(&group, 2), REMOVAL_WINDOW);
}

#[test]
fn group_with_no_healthy_members_fails_without_panicking() {
    let (member, _) = establish_pair();
    let mut group = SrtGroup::new(0x4000_0012, GroupMode::Backup).unwrap();
    group.add_member(1, 1, member).unwrap();
    assert!(group.mark_member_broken(1));
    assert!(!group.mark_member_broken(99));
    assert!(group.send(b"unroutable", ts(100_000)).is_err());
}

#[test]
fn group_send_sequence_wraps_at_srt_sequence_boundary() {
    let (mut member, _) = establish_pair();
    member.synchronize_send_sequence(0x7fff_ffff).unwrap();
    let mut group = SrtGroup::new(0x4000_0013, GroupMode::Backup).unwrap();
    group.add_member(1, 1, member).unwrap();

    group.send(b"last", ts(100_000)).unwrap();
    let last = packets_from(group.member_mut(1).unwrap().connection_mut())
        .pop()
        .unwrap();
    group.send(b"wrapped", ts(101_000)).unwrap();
    let wrapped = packets_from(group.member_mut(1).unwrap().connection_mut())
        .pop()
        .unwrap();
    assert_eq!(data_sequence(&last), 0x7fff_ffff);
    assert_eq!(data_sequence(&wrapped), 0);
}

#[test]
fn pending_member_becomes_active_after_handshake() {
    let mut caller = SrtConnection::new_caller(ConnectionOptions {
        tsbpd_delay: 0,
        ..Default::default()
    });
    let listener = SrtConnection::new_listener(ConnectionOptions {
        tsbpd_delay: 0,
        ..Default::default()
    });
    let mut group = SrtGroup::new(0x4000_0014, GroupMode::Broadcast).unwrap();
    group.add_member(1, 1, listener).unwrap();
    assert_eq!(group.member(1).unwrap().state(), GroupMemberState::Pending);

    caller.connect(ts(0)).unwrap();
    for round in 0..10 {
        let now = ts(round * 10_000);
        transfer(
            &mut caller,
            group.member_mut(1).unwrap().connection_mut(),
            now,
        );
        while let Some(output) = group
            .member_mut(1)
            .unwrap()
            .connection_mut()
            .poll_output()
            .unwrap()
        {
            if let ConnectionOutput::SendPacket(packet) = output {
                caller.feed_recv_buf(&packet, now).unwrap();
            }
        }
        if caller.state() == ConnectionState::Connected
            && group.member(1).unwrap().connection().state() == ConnectionState::Connected
        {
            break;
        }
    }
    group.send(b"activated", ts(100_000)).unwrap();
    assert_eq!(group.member(1).unwrap().state(), GroupMemberState::Active);
}

#[test]
fn late_pending_member_waits_for_handshake_before_sequence_alignment() {
    let (active, _) = establish_pair();
    let pending = SrtConnection::new_caller(ConnectionOptions {
        tsbpd_delay: 0,
        ..Default::default()
    });
    let mut group = SrtGroup::new(0x4000_0017, GroupMode::Broadcast).unwrap();
    group.add_member(1, 1, active).unwrap();

    // A newly added caller has no sender buffer until its handshake completes.
    // Adding it to an already active group must retain it as Pending rather
    // than attempting sequence alignment against that absent buffer.
    group.add_member(2, 1, pending).unwrap();
    assert_eq!(group.member(2).unwrap().state(), GroupMemberState::Pending);
}

const LEG_WINDOW: u32 = 32;

/// A leg with a 32-packet window, encrypted with `cipher` (plaintext when
/// `None`), whose ends carry Backup group metadata when `bonded`, as every
/// leg of a bonded connection does.
fn backup_leg(
    initial_seq: u32,
    bonded: bool,
    cipher: Option<CipherMode>,
) -> (SrtConnection, SrtConnection) {
    backup_leg_with_delay(initial_seq, bonded, cipher, 0)
}

fn backup_leg_with_delay(
    initial_seq: u32,
    bonded: bool,
    cipher: Option<CipherMode>,
    tsbpd_delay: u16,
) -> (SrtConnection, SrtConnection) {
    backup_leg_with_window(initial_seq, bonded, cipher, tsbpd_delay, LEG_WINDOW)
}

fn backup_leg_with_window(
    initial_seq: u32,
    bonded: bool,
    cipher: Option<CipherMode>,
    tsbpd_delay: u16,
    window: u32,
) -> (SrtConnection, SrtConnection) {
    let (mut caller, mut listener) = establish_timed_pair(ConnectionOptions {
        initial_seq: Some(initial_seq),
        flow_window_packets: window,
        receive_buffer_packets: window,
        tsbpd_delay,
        group_extension: bonded.then_some(GroupExtensionData {
            group_id: 0x4000_0030,
            group_type: GroupType::Backup,
            flags: 0,
            weight: 1,
        }),
        passphrase: cipher.map(|_| "bonded-leg-passphrase".to_string()),
        cipher_mode: cipher.unwrap_or_default(),
        ..Default::default()
    });
    // An encrypted caller sends DATA only once its initial KMREQ is answered.
    for _ in 0..4 {
        if caller.can_send() && listener.can_send() {
            return (caller, listener);
        }
        transfer(&mut caller, &mut listener, ts(0));
        transfer(&mut listener, &mut caller, ts(0));
    }
    panic!("the initial key exchange did not complete");
}

const GCM: Option<CipherMode> = Some(CipherMode::Gcm);

fn data_packets(connection: &mut SrtConnection) -> Vec<(u32, Vec<u8>)> {
    packets_from(connection)
        .into_iter()
        .filter_map(|packet| match SrtPacket::decode(&packet) {
            Ok(SrtPacket::Data(data)) => Some((data.sequence_number, packet)),
            _ => None,
        })
        .collect()
}

/// Give up whatever gap TLPKTDROP gives up by `now`, then drain deliveries.
fn delivered_payloads(peer: &mut SrtConnection, now: Timestamp) -> Vec<Vec<u8>> {
    peer.handle_timer(TimerId::Ack, now).unwrap();
    std::iter::from_fn(|| peer.poll_event())
        .filter_map(|event| match event {
            srt_proto::ConnectionEvent::DataReceived { payload, .. } => {
                Some(payload.chunks().flatten().copied().collect())
            }
            _ => None,
        })
        .collect()
}

/// Issue #212: a Backup takeover with no history gap moves the standby's
/// send cursor to the group position, which the standby's receiver never
/// ACKed (srt-rs and libsrt receivers do not ACK a group-advanced prefix).
/// Here its base, the handshake ISN, lags that position by more than a
/// window. The receiver must deliver the takeover once instead of dropping
/// every packet of it while `send` succeeds.
#[test]
fn backup_takeover_a_window_past_the_standby_receive_base_is_delivered() {
    let (primary, mut primary_peer) = backup_leg(1_000, true, GCM);
    let (standby, mut standby_peer) = backup_leg(0, true, GCM);
    let mut group = SrtGroup::new(0x4000_0031, GroupMode::Backup).unwrap();
    group.add_member(1, 100, primary).unwrap();
    group.add_member(2, 1, standby).unwrap();
    group.send(b"primary", ts(100_000)).unwrap();
    let carried = packets_from(group.member_mut(1).unwrap().connection_mut());
    feed_all(&mut primary_peer, &carried, ts(100_000));
    primary_peer
        .handle_timer(TimerId::Ack, ts(105_000))
        .unwrap();
    transfer_to_group_member(&mut primary_peer, &mut group, 1, ts(105_000));
    let _handshake_tail = packets_from(group.member_mut(2).unwrap().connection_mut());

    assert!(group.remove_member(1));
    group.send(b"backup", ts(110_000)).unwrap();
    let takeover = data_packets(group.member_mut(2).unwrap().connection_mut());
    assert_eq!(
        takeover.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        [1_001],
        "no replay: the primary's flight was acknowledged"
    );
    for (_, packet) in &takeover {
        standby_peer.feed_recv_buf(packet, ts(110_000)).unwrap();
    }
    assert_eq!(
        delivered_payloads(&mut standby_peer, ts(120_000)),
        [b"backup".to_vec()]
    );
}

#[test]
fn legacy_backup_accepts_takeover_before_acked_primary_media_plays() {
    for (cipher, start) in [
        (None, 0),
        (None, 0x7fff_fff0),
        (Some(CipherMode::Ctr), 0),
        (Some(CipherMode::Ctr), 0x7fff_fff0),
    ] {
        let (primary_tx, primary_rx) = backup_leg_with_delay(start, true, cipher, 500);
        let (standby_tx, standby_rx) = backup_leg_with_delay(start, true, cipher, 120);
        let mut sender = SrtGroup::new(0x4000_0031, GroupMode::Backup).unwrap();
        let mut receiver = SrtGroup::new(0x4000_0032, GroupMode::Backup).unwrap();
        sender.add_member(1, 100, primary_tx).unwrap();
        sender.add_member(2, 1, standby_tx).unwrap();
        receiver.add_member(1, 100, primary_rx).unwrap();
        receiver.add_member(2, 1, standby_rx).unwrap();
        let mut expected = Vec::new();
        for i in 0..LEG_WINDOW {
            let payload = format!("primary-{i}").into_bytes();
            sender.send(&payload, ts(100_000)).unwrap();
            expected.push(payload);
        }
        transfer_to_group_member(
            sender.member_mut(1).unwrap().connection_mut(),
            &mut receiver,
            1,
            ts(100_000),
        );
        assert!(receiver.poll_data(ts(101_000)).is_none());
        let old = receiver.member_mut(1).unwrap().connection_mut();
        old.handle_timer(TimerId::Ack, ts(120_000)).unwrap();
        transfer_to_group_member(old, &mut sender, 1, ts(120_000));

        // Standby admission must not send an ACK for primary DATA.
        assert!(
            member_ack_tick(&mut receiver, 2, ts(120_000))
                .iter()
                .all(|ack| ack_position(ack) == start)
        );
        assert!(sender.remove_member(1));
        sender.send(b"takeover", ts(130_000)).unwrap();
        let packets = data_packets(sender.member_mut(2).unwrap().connection_mut());
        let takeover_seq = (start + LEG_WINDOW) & 0x7fff_ffff;
        assert_eq!(
            packets.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
            [takeover_seq],
            "the old flight was ACKed, so no replay"
        );
        receiver
            .member_mut(2)
            .unwrap()
            .connection_mut()
            .feed_recv_buf(&packets[0].1, ts(130_000))
            .unwrap();
        assert!(
            member_ack_tick(&mut receiver, 2, ts(150_000))
                .iter()
                .any(|ack| ack_position(ack) == takeover_seq + 1)
        );
        assert!(receiver.poll_data(ts(150_000)).is_none());

        // The standby is due at 250 ms; the acknowledged primary prefix
        // is retained until 600 ms. Do not skip it to deliver the standby.
        assert!(receiver.poll_data(ts(300_000)).is_none());
        assert_eq!(receiver.skipped_receive_packets(), 0);

        expected.push(b"takeover".to_vec());
        for payload in expected {
            let packet = receiver.poll_data(ts(650_000)).expect("in-order media");
            assert!(
                packet.payload.eq(payload.as_slice()),
                "{cipher:?} initial sequence {start}"
            );
        }
        assert!(receiver.poll_data(ts(650_000)).is_none());
        assert_eq!(receiver.skipped_receive_packets(), 0);
    }
}

#[test]
fn legacy_backup_replays_from_the_first_hole_after_a_retained_prefix() {
    let (primary_tx, primary_rx) = backup_leg_with_window(0, true, None, 500, 64);
    let (standby_tx, standby_rx) = backup_leg_with_delay(0, true, None, 120);
    let mut sender = SrtGroup::new(0x4000_0031, GroupMode::Backup).unwrap();
    let mut receiver = SrtGroup::new(0x4000_0032, GroupMode::Backup).unwrap();
    sender.add_member(1, 100, primary_tx).unwrap();
    sender.add_member(2, 1, standby_tx).unwrap();
    receiver.add_member(1, 100, primary_rx).unwrap();
    receiver.add_member(2, 1, standby_rx).unwrap();
    for i in 0..LEG_WINDOW + 2 {
        sender.send(&i.to_be_bytes(), ts(100_000)).unwrap();
    }
    let flight = data_packets(sender.member_mut(1).unwrap().connection_mut());
    let old = receiver.member_mut(1).unwrap().connection_mut();
    for (seq, bytes) in flight {
        if seq != LEG_WINDOW {
            old.feed_recv_buf(&bytes, ts(100_000)).unwrap();
        }
    }
    old.handle_timer(TimerId::Ack, ts(120_000)).unwrap();
    transfer_to_group_member(old, &mut sender, 1, ts(120_000));
    assert!(receiver.poll_data(ts(121_000)).is_none());

    assert!(sender.remove_member(1));
    sender.send(b"takeover", ts(130_000)).unwrap();
    let replay = data_packets(sender.member_mut(2).unwrap().connection_mut());
    assert_eq!(
        replay.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        [LEG_WINDOW, LEG_WINDOW + 1, LEG_WINDOW + 2],
    );
    let standby = receiver.member_mut(2).unwrap().connection_mut();
    for (_, bytes) in replay {
        standby.feed_recv_buf(&bytes, ts(130_000)).unwrap();
    }
    assert!(
        member_ack_tick(&mut receiver, 2, ts(150_000))
            .iter()
            .any(|ack| ack_position(ack) == LEG_WINDOW + 3)
    );
    assert!(receiver.poll_data(ts(300_000)).is_none());

    for i in 0..LEG_WINDOW + 2 {
        let packet = receiver.poll_data(ts(650_000)).expect("in-order media");
        assert!(packet.payload.eq(i.to_be_bytes().as_slice()));
    }
    let packet = receiver.poll_data(ts(650_000)).expect("takeover media");
    assert!(packet.payload.eq(&b"takeover"[..]));
    assert!(receiver.poll_data(ts(650_000)).is_none());
    assert_eq!(receiver.skipped_receive_packets(), 0);
}

/// The rebase gives up only positions the sender can no longer send. A
/// sender whose flight spans its whole window may deliver the oldest
/// packet after the newest; both arrive, in order.
#[test]
fn idle_bonded_leg_rebase_keeps_the_oldest_position_still_in_flight() {
    let (mut sender, mut receiver) = backup_leg(0, true, GCM);
    let oldest = 1_000;
    sender.synchronize_send_sequence(oldest).unwrap();
    for offset in 0..LEG_WINDOW {
        sender
            .send(format!("p{}", oldest + offset).as_bytes(), ts(100_000))
            .unwrap();
    }
    let flight = data_packets(&mut sender);
    let (newest, last) = flight.last().unwrap();
    assert_eq!(*newest, oldest + LEG_WINDOW - 1);
    receiver.feed_recv_buf(last, ts(100_000)).unwrap();
    receiver.feed_recv_buf(&flight[0].1, ts(100_000)).unwrap();
    assert_eq!(
        delivered_payloads(&mut receiver, ts(120_000)),
        [b"p1000".to_vec(), b"p1031".to_vec()]
    );
}

/// A peer outside a group cannot move its send sequence without an ACK, so
/// its beyond-window DATA is still a protocol violation and is dropped.
#[test]
fn beyond_window_data_from_an_unbonded_peer_is_not_rebased() {
    let (mut sender, mut receiver) = backup_leg(0, false, GCM);
    sender.synchronize_send_sequence(1_000).unwrap();
    sender.send(b"jump", ts(100_000)).unwrap();
    for (_, packet) in data_packets(&mut sender) {
        receiver.feed_recv_buf(&packet, ts(100_000)).unwrap();
    }
    assert!(delivered_payloads(&mut receiver, ts(120_000)).is_empty());
}

/// Only authenticated DATA may move the base. Under CTR (no tag) or
/// plaintext a forged beyond-window packet would rebase the leg and the
/// group would skip to it, so those legs drop it as before (#212 stays open
/// for them).
#[test]
fn beyond_window_data_on_an_unauthenticated_bonded_leg_is_not_rebased() {
    for cipher in [None, Some(CipherMode::Ctr)] {
        let (mut sender, mut receiver) = backup_leg(0, true, cipher);
        sender.synchronize_send_sequence(1_000).unwrap();
        sender.send(b"jump", ts(100_000)).unwrap();
        for (_, packet) in data_packets(&mut sender) {
            receiver.feed_recv_buf(&packet, ts(100_000)).unwrap();
        }
        assert!(
            delivered_payloads(&mut receiver, ts(120_000)).is_empty(),
            "{cipher:?} leg rebased on unauthenticated DATA"
        );
    }
}

/// A GCM packet whose header was moved beyond the window fails its tag
/// check before it can rebase the leg: genuine DATA still lands.
#[test]
fn tampered_gcm_data_beyond_the_window_is_not_rebased() {
    let (mut sender, mut receiver) = backup_leg(0, true, GCM);
    sender.send(b"genuine", ts(100_000)).unwrap();
    sender.send(b"second", ts(100_000)).unwrap();
    let flight = data_packets(&mut sender);
    let SrtPacket::Data(mut tampered) = SrtPacket::decode(&flight[1].1).unwrap() else {
        panic!("expected DATA");
    };
    tampered.sequence_number = flight[1].0 + LEG_WINDOW + 8;
    let mut wire = Vec::new();
    tampered.encode(&mut wire).unwrap();
    assert!(receiver.feed_recv_buf(&wire, ts(100_000)).is_err());
    receiver.feed_recv_buf(&flight[0].1, ts(100_000)).unwrap();
    assert_eq!(
        delivered_payloads(&mut receiver, ts(120_000)),
        [b"genuine".to_vec()]
    );
}

/// Drain every logical payload the receiver can deliver immediately.
fn collect_payloads(group: &mut SrtGroup, now: Timestamp) -> Vec<(u32, Vec<u8>)> {
    let mut packets = Vec::new();
    for _ in 0..=srt_proto::MAX_GROUP_MEMBERS * 4 {
        let Some(packet) = group.poll_data(now) else {
            if !group.has_receive_continuation() {
                break;
            }
            continue;
        };
        packets.push((
            packet.sequence_number,
            packet
                .payload
                .chunks()
                .flat_map(|chunk| chunk.to_vec())
                .collect(),
        ));
    }
    packets
}

fn shutdown_packet(source: &mut SrtConnection) -> Vec<u8> {
    packets_from(source)
        .into_iter()
        .find(|packet| {
            matches!(
                SrtPacket::decode(packet),
                Ok(SrtPacket::Control(control))
                    if control.control_type == ControlType::Shutdown
            )
        })
        .expect("peer emits SHUTDOWN")
}

fn data_sequences_from(packets: &[Vec<u8>]) -> Vec<u32> {
    packets
        .iter()
        .filter_map(|packet| match SrtPacket::decode(packet) {
            Ok(SrtPacket::Data(data)) => Some(data.sequence_number),
            _ => None,
        })
        .collect()
}

#[test]
fn removing_active_member_during_pending_logical_data_delivers_it_once() {
    let (mut gap_source, gap_member) = establish_pair_with_options(removal_options(100));
    let (mut pending_source, pending_member) = establish_pair_with_options(removal_options(101));
    let mut group = SrtGroup::new(0x4000_0101, GroupMode::Broadcast).unwrap();
    group.add_member(2, 1, gap_member).unwrap();
    group.add_member(1, 1, pending_member).unwrap();

    pending_source.send(b"pending", ts(110_000)).unwrap();
    transfer_to_group_member(&mut pending_source, &mut group, 1, ts(110_000));
    assert!(next_data(&mut group, ts(120_000)).is_none());
    assert_eq!(member_window(&group, 1), REMOVAL_WINDOW - 1);

    let removed = group.remove_member_connection(1).expect("active member");
    assert_eq!(available_window(&removed), REMOVAL_WINDOW);
    assert!(group.member(1).is_none());

    let (_replacement_source, replacement) = establish_pair_with_options(removal_options(106));
    group.add_member(1, 1, replacement).unwrap();

    gap_source.send(b"gap", ts(130_000)).unwrap();
    transfer_to_group_member(&mut gap_source, &mut group, 2, ts(130_000));
    let gap = next_data(&mut group, ts(140_000)).expect("gap delivery");
    assert_eq!(gap.sequence_number, 100);
    assert!(gap.payload.eq(&b"gap"[..]));
    let pending = next_data(&mut group, ts(140_000)).expect("pending delivery");
    assert_eq!((pending.sequence_number, pending.member_id), (101, 1));
    assert!(pending.payload.eq(&b"pending"[..]));
    assert!(next_data(&mut group, ts(140_000)).is_none());
    assert!(next_data(&mut group, ts(150_000)).is_none());
    assert_eq!(member_window(&group, 1), REMOVAL_WINDOW);
    assert_eq!(member_window(&group, 2), REMOVAL_WINDOW);
}

#[test]
fn removing_standby_during_active_failover_keeps_group_consistent() {
    let constrained = ConnectionOptions {
        flow_window_packets: 3,
        ..Default::default()
    };
    let (caller_a, _listener_a) = establish_pair_with_options(constrained);
    let (caller_b, _listener_b) = establish_pair();
    let mut group = SrtGroup::new(0x4000_0102, GroupMode::Backup).unwrap();
    group.add_member(1, 100, caller_a).unwrap();
    group.add_member(2, 1, caller_b).unwrap();

    // The active leg fails while a standby exists; the standby is removed
    // before the failover send can promote it.
    assert!(group.mark_member_broken(1));
    assert_eq!(group.member(1).unwrap().state(), GroupMemberState::Broken);
    assert!(group.remove_member_connection(2).is_some());
    assert_eq!(group.members().len(), 1);
    assert!(group.member(2).is_none());
    assert!(!group.can_send());
    assert!(group.send(b"cannot", ts(102_000)).is_err());
    assert_eq!(
        group.member(1).unwrap().state(),
        GroupMemberState::Broken,
        "a Broken member is never eligible again without an explicit re-add"
    );
}

#[test]
fn simultaneous_physical_disconnect_and_logical_poll_keeps_queued_data() {
    let (mut source_a, listener_a) = establish_pair_with_options(removal_options(0));
    let (mut source_b, listener_b) = establish_pair_with_options(removal_options(0));
    let mut group = SrtGroup::new(0x4000_0103, GroupMode::Broadcast).unwrap();
    group.add_member(1, 1, listener_a).unwrap();
    group.add_member(2, 1, listener_b).unwrap();

    source_a.send(b"queued-a", ts(100_000)).unwrap();
    let data = packets_from(&mut source_a);
    for packet in &data {
        feed_member(&mut group, 1, packet, ts(100_000));
    }
    source_a.disconnect(ts(100_000));
    source_b.disconnect(ts(100_000));
    let shutdown_a = shutdown_packet(&mut source_a);
    let shutdown_b = shutdown_packet(&mut source_b);
    feed_member(&mut group, 1, &shutdown_a, ts(100_000));
    feed_member(&mut group, 2, &shutdown_b, ts(100_000));

    let delivered = next_data(&mut group, ts(100_000)).expect("queued data survives disconnect");
    assert_eq!(delivered.sequence_number, 0);
    assert!(delivered.payload.eq(&b"queued-a"[..]));
    assert!(next_data(&mut group, ts(100_001)).is_none());
    assert_eq!(group.member(1).unwrap().state(), GroupMemberState::Broken);
    assert_eq!(group.member(2).unwrap().state(), GroupMemberState::Broken);
    assert_eq!(group.skipped_receive_packets(), 0);
}

#[test]
fn duplicate_from_old_leg_after_logical_delivery_is_not_reowned() {
    const WINDOW: u32 = 32;
    let options = || ConnectionOptions {
        initial_seq: Some(0),
        tsbpd_delay: 0,
        flow_window_packets: WINDOW,
        receive_buffer_packets: WINDOW,
        delivery_queue_packets: WINDOW,
        ..Default::default()
    };
    let (mut source_a, listener_a) = establish_pair_with_options(options());
    let (mut source_b, listener_b) = establish_pair_with_options(options());
    let mut group = SrtGroup::new(0x4000_0104, GroupMode::Broadcast).unwrap();
    group.add_member(1, 1, listener_a).unwrap();
    group.add_member(2, 1, listener_b).unwrap();

    source_b.send(b"owner-b", ts(100_000)).unwrap();
    for packet in packets_from(&mut source_b) {
        feed_member(&mut group, 2, &packet, ts(100_000));
    }
    let delivered = next_data(&mut group, ts(110_000)).expect("owner delivers");
    assert_eq!((delivered.sequence_number, delivered.member_id), (0, 2));
    assert!(delivered.payload.eq(&b"owner-b"[..]));
    assert_eq!(member_window(&group, 2), WINDOW);

    source_a.send(b"late-a", ts(120_000)).unwrap();
    for packet in packets_from(&mut source_a) {
        feed_member(&mut group, 1, &packet, ts(120_000));
    }
    assert!(next_data(&mut group, ts(130_000)).is_none());
    assert!(next_data(&mut group, ts(131_000)).is_none());
    assert_eq!(member_window(&group, 1), WINDOW);
    assert_eq!(member_window(&group, 2), WINDOW);
    assert_eq!(group.skipped_receive_packets(), 0);

    source_a.send(b"next", ts(140_000)).unwrap();
    for packet in packets_from(&mut source_a) {
        feed_member(&mut group, 1, &packet, ts(140_000));
    }
    let next = next_data(&mut group, ts(150_000)).expect("following payload");
    assert_eq!(next.sequence_number, 1);
    assert!(next.payload.eq(&b"next"[..]));
}

#[test]
fn removed_member_with_reserved_multi_packet_message_releases_once() {
    let (mut group, mut gap_source) = group_waiting_at_101(0x4000_0105);
    let (mut fragmented_source, fragmented_member) =
        establish_pair_with_options(removal_options(102));
    group.add_member(1, 1, fragmented_member).unwrap();

    let fragmented = vec![0x5a; 3_000];
    fragmented_source
        .send_message(&fragmented, ts(120_000))
        .unwrap();
    transfer_to_group_member(&mut fragmented_source, &mut group, 1, ts(120_000));
    assert!(next_data(&mut group, ts(120_001)).is_none());
    assert_eq!(member_window(&group, 1), REMOVAL_WINDOW - 3);

    let removed = group.remove_member_connection(1).expect("reserved member");
    assert_eq!(
        available_window(&removed),
        REMOVAL_WINDOW,
        "all reserved packet slots of the multi-packet message return on removal"
    );
    let (_replacement_source, replacement) = establish_pair_with_options(removal_options(106));
    group.add_member(1, 1, replacement).unwrap();

    gap_source.send(b"fill", ts(130_000)).unwrap();
    transfer_to_group_member(&mut gap_source, &mut group, 2, ts(130_000));
    assert_eq!(
        next_data(&mut group, ts(140_000)).unwrap().sequence_number,
        101
    );
    let packet = next_data(&mut group, ts(140_000)).expect("multi-packet delivery");
    assert_eq!(packet.sequence_number, 102);
    assert_eq!(packet.packet_count, 3);
    assert!(packet.payload.eq(fragmented.as_slice()));
    assert!(next_data(&mut group, ts(140_001)).is_none());
    assert_eq!(member_window(&group, 1), REMOVAL_WINDOW);
    assert_eq!(member_window(&group, 2), REMOVAL_WINDOW);
}

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "one lifetime race scenario checks a late member completing after group progression"
)]
fn late_connection_completes_after_group_state_moved_on() {
    let options = ConnectionOptions {
        initial_seq: Some(0),
        tsbpd_delay: 0,
        ..Default::default()
    };
    let (caller_a, listener_a) = establish_pair_with_options(options.clone());
    let caller_b = SrtConnection::new_caller(options.clone());
    let listener_b = SrtConnection::new_listener(options);
    let mut sender = SrtGroup::new(0x4000_0106, GroupMode::Broadcast).unwrap();
    sender.add_member(1, 1, caller_a).unwrap();
    let mut receiver = SrtGroup::new(0x4000_0107, GroupMode::Broadcast).unwrap();
    receiver.add_member(1, 1, listener_a).unwrap();

    for index in 0..3u8 {
        let source = 100_000 + u64::from(index) * 1_000;
        sender.send(&[index], ts(source)).unwrap();
        let packets = packets_from(sender.member_mut(1).unwrap().connection_mut());
        for packet in packets {
            feed_member(&mut receiver, 1, &packet, ts(source + 500));
        }
        let delivered = next_data(&mut receiver, ts(source + 500)).expect("early payload");
        assert_eq!(delivered.sequence_number, u32::from(index));
        assert!(delivered.payload.eq(&[index][..]));
    }

    sender.add_member(2, 1, caller_b).unwrap();
    receiver.add_member(2, 1, listener_b).unwrap();
    assert_eq!(sender.member(2).unwrap().state(), GroupMemberState::Pending);
    assert_eq!(
        receiver.member(2).unwrap().state(),
        GroupMemberState::Pending
    );

    let base = 200_000u64;
    sender
        .member_mut(2)
        .unwrap()
        .connection_mut()
        .connect(ts(base))
        .unwrap();
    for round in 0..10u64 {
        let now = ts(base + round * 1_000);
        let to_listener = packets_from(sender.member_mut(2).unwrap().connection_mut());
        for packet in to_listener {
            receiver
                .member_mut(2)
                .unwrap()
                .connection_mut()
                .feed_recv_buf(&packet, now)
                .unwrap();
        }
        let to_caller = packets_from(receiver.member_mut(2).unwrap().connection_mut());
        for packet in to_caller {
            sender
                .member_mut(2)
                .unwrap()
                .connection_mut()
                .feed_recv_buf(&packet, now)
                .unwrap();
        }
        if sender.member(2).unwrap().connection().state() == ConnectionState::Connected
            && receiver.member(2).unwrap().connection().state() == ConnectionState::Connected
        {
            break;
        }
    }
    assert_eq!(
        sender.member(2).unwrap().connection().state(),
        ConnectionState::Connected
    );
    assert_eq!(
        receiver.member(2).unwrap().connection().state(),
        ConnectionState::Connected
    );
    assert_eq!(sender.member(2).unwrap().state(), GroupMemberState::Pending);
    sender.refresh_member_states();
    receiver.refresh_member_states();
    assert_eq!(sender.member(2).unwrap().state(), GroupMemberState::Active);
    assert_eq!(
        sender
            .member(2)
            .unwrap()
            .connection()
            .next_sequence_number(),
        Some(3)
    );

    sender.send(b"late", ts(300_000)).unwrap();
    let late_member1 = packets_from(sender.member_mut(1).unwrap().connection_mut());
    let late_member2 = packets_from(sender.member_mut(2).unwrap().connection_mut());
    assert_eq!(data_sequences_from(&late_member2), vec![3]);
    for packet in &late_member1 {
        feed_member(&mut receiver, 1, packet, ts(300_000));
    }
    let delivered = next_data(&mut receiver, ts(300_000)).expect("late payload");
    assert_eq!(delivered.sequence_number, 3);
    assert!(delivered.payload.eq(&b"late"[..]));
    for packet in &late_member2 {
        feed_member(&mut receiver, 2, packet, ts(300_001));
    }
    assert!(next_data(&mut receiver, ts(300_001)).is_none());

    sender.send(b"via-late", ts(310_000)).unwrap();
    let member1_packets = packets_from(sender.member_mut(1).unwrap().connection_mut());
    let member2_packets = packets_from(sender.member_mut(2).unwrap().connection_mut());
    assert_eq!(data_sequences_from(&member2_packets), vec![4]);
    drop(member1_packets);
    for packet in &member2_packets {
        feed_member(&mut receiver, 2, packet, ts(310_000));
    }
    let delivered = next_data(&mut receiver, ts(310_000)).expect("late leg carries");
    assert_eq!(delivered.sequence_number, 4);
    assert!(delivered.payload.eq(&b"via-late"[..]));
    assert!(next_data(&mut receiver, ts(310_001)).is_none());
    assert_eq!(receiver.skipped_receive_packets(), 0);
}

#[test]
fn backup_failover_around_sequence_wrap_replays_and_delivers_once() {
    const MASK: u32 = 0x7fff_ffff;
    const ISN: u32 = MASK - 1;
    let options = ConnectionOptions {
        initial_seq: Some(ISN),
        tsbpd_delay: 0,
        ..Default::default()
    };
    let (caller_a, listener_a) = establish_pair_with_options(options.clone());
    let (caller_b, listener_b) = establish_pair_with_options(options);
    let mut sender = SrtGroup::new(0x4000_0108, GroupMode::Backup).unwrap();
    sender.add_member(1, 100, caller_a).unwrap();
    sender.add_member(2, 1, caller_b).unwrap();
    let mut receiver = SrtGroup::new(0x4000_0109, GroupMode::Backup).unwrap();
    receiver.add_member(1, 100, listener_a).unwrap();
    receiver.add_member(2, 1, listener_b).unwrap();

    sender.send(b"p0", ts(100_000)).unwrap();
    sender.send(b"p1", ts(101_000)).unwrap();
    let _primary_flight = packets_from(sender.member_mut(1).unwrap().connection_mut());
    assert!(sender.mark_member_broken(1));
    sender.refresh_member_states();
    assert_eq!(sender.member(2).unwrap().state(), GroupMemberState::Active);
    sender.send(b"p2", ts(110_000)).unwrap();
    let takeover = packets_from(sender.member_mut(2).unwrap().connection_mut());
    assert_eq!(
        data_sequences_from(&takeover),
        vec![ISN, MASK, 0],
        "the unacknowledged flight crosses the wrap before the new payload"
    );
    for packet in &takeover {
        feed_member(&mut receiver, 2, packet, ts(110_000));
    }
    let delivered = collect_payloads(&mut receiver, ts(110_000));
    let expected: Vec<(u32, Vec<u8>)> = vec![
        (ISN, b"p0".to_vec()),
        (MASK, b"p1".to_vec()),
        (0, b"p2".to_vec()),
    ];
    assert_eq!(delivered, expected);
    assert!(collect_payloads(&mut receiver, ts(111_000)).is_empty());
    assert_eq!(receiver.skipped_receive_packets(), 0);

    sender.send(b"p3", ts(120_000)).unwrap();
    let next = packets_from(sender.member_mut(2).unwrap().connection_mut());
    assert_eq!(data_sequences_from(&next), vec![1]);
    for packet in &next {
        feed_member(&mut receiver, 2, packet, ts(120_000));
    }
    assert_eq!(
        collect_payloads(&mut receiver, ts(120_000)),
        vec![(1, b"p3".to_vec())]
    );
}

fn establish_plain_pair(options: ConnectionOptions) -> (SrtConnection, SrtConnection) {
    let mut caller = SrtConnection::new_caller(options.clone());
    let mut listener = SrtConnection::new_listener(options);
    caller.connect(ts(0)).expect("caller connects");
    for _ in 0..10 {
        transfer(&mut caller, &mut listener, ts(0));
        transfer(&mut listener, &mut caller, ts(0));
        if caller.state() == ConnectionState::Connected
            && listener.state() == ConnectionState::Connected
        {
            return (caller, listener);
        }
    }
    panic!("plain pair did not connect");
}

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "one scenario drives repeated active/standby oscillation and checks at-most-once delivery"
)]
fn backup_roles_oscillate_repeatedly_without_duplicate_delivery() {
    let options = ConnectionOptions {
        tsbpd_delay: 0,
        ..Default::default()
    };
    let (caller_a, listener_a) = establish_plain_pair(options.clone());
    let (caller_b, listener_b) = establish_plain_pair(options);
    let mut sender = SrtGroup::new(0x4000_0110, GroupMode::Backup).unwrap();
    sender.add_member(1, 100, caller_a).unwrap();
    sender.add_member(2, 1, caller_b).unwrap();
    let mut receiver = SrtGroup::new(0x4000_0111, GroupMode::Backup).unwrap();
    receiver.add_member(1, 100, listener_a).unwrap();
    receiver.add_member(2, 1, listener_b).unwrap();

    let timeout = sender
        .backup_stability_timeout_micros(1)
        .unwrap()
        .max(sender.backup_stability_timeout_micros(2).unwrap());
    let t0 = 100_000u64;
    let gap = timeout + 1_000;

    fn deliver_from_leg(
        group: &mut SrtGroup,
        member_id: u32,
        packets: Vec<Vec<u8>>,
        now: Timestamp,
    ) -> Vec<(u32, Vec<u8>)> {
        for packet in packets {
            feed_member(group, member_id, &packet, now);
        }
        collect_payloads(group, now)
    }

    sender.send(b"p0", ts(t0)).unwrap();
    let a_flight = packets_from(sender.member_mut(1).unwrap().connection_mut());
    assert_eq!(
        deliver_from_leg(&mut receiver, 1, a_flight, ts(t0)),
        vec![(0, b"p0".to_vec())]
    );

    let t1 = t0 + gap;
    sender.send(b"p1", ts(t1)).unwrap();
    assert_eq!(
        sender.member(1).unwrap().state(),
        GroupMemberState::Unstable
    );
    assert_eq!(sender.member(2).unwrap().state(), GroupMemberState::Active);
    let b_flight = packets_from(sender.member_mut(2).unwrap().connection_mut());
    assert_eq!(
        deliver_from_leg(&mut receiver, 2, b_flight, ts(t1)),
        vec![(1, b"p1".to_vec())],
        "B's replay of p0 is deduplicated"
    );

    receiver
        .member_mut(1)
        .unwrap()
        .connection_mut()
        .handle_timer(TimerId::Ack, ts(t1 + 1_000))
        .unwrap();
    let acks_a = packets_from(receiver.member_mut(1).unwrap().connection_mut());
    for packet in acks_a {
        sender
            .member_mut(1)
            .unwrap()
            .connection_mut()
            .feed_recv_buf(&packet, ts(t1 + 1_000))
            .unwrap();
    }
    sender.refresh_member_states();
    assert_eq!(sender.member(1).unwrap().state(), GroupMemberState::Standby);
    assert_eq!(sender.member(2).unwrap().state(), GroupMemberState::Active);

    let t2 = t1 + gap;
    sender.send(b"p2", ts(t2)).unwrap();
    assert_eq!(sender.member(1).unwrap().state(), GroupMemberState::Active);
    assert_eq!(
        sender.member(2).unwrap().state(),
        GroupMemberState::Unstable
    );
    let a_flight = packets_from(sender.member_mut(1).unwrap().connection_mut());
    assert_eq!(
        deliver_from_leg(&mut receiver, 1, a_flight, ts(t2)),
        vec![(2, b"p2".to_vec())]
    );

    receiver
        .member_mut(2)
        .unwrap()
        .connection_mut()
        .handle_timer(TimerId::Ack, ts(t2 + 1_000))
        .unwrap();
    let acks_b = packets_from(receiver.member_mut(2).unwrap().connection_mut());
    for packet in acks_b {
        sender
            .member_mut(2)
            .unwrap()
            .connection_mut()
            .feed_recv_buf(&packet, ts(t2 + 1_000))
            .unwrap();
    }
    sender.refresh_member_states();
    assert_eq!(sender.member(2).unwrap().state(), GroupMemberState::Standby);
    assert_eq!(sender.member(1).unwrap().state(), GroupMemberState::Active);

    let t3 = t2 + gap;
    sender.send(b"p3", ts(t3)).unwrap();
    assert_eq!(
        sender.member(1).unwrap().state(),
        GroupMemberState::Unstable
    );
    assert_eq!(sender.member(2).unwrap().state(), GroupMemberState::Active);
    let b_flight = packets_from(sender.member_mut(2).unwrap().connection_mut());
    assert_eq!(
        deliver_from_leg(&mut receiver, 2, b_flight, ts(t3)),
        vec![(3, b"p3".to_vec())]
    );
    assert!(collect_payloads(&mut receiver, ts(t3 + 1)).is_empty());
    assert_eq!(receiver.skipped_receive_packets(), 0);
}

#[test]
fn all_members_failing_preserves_queued_application_data() {
    let (mut source_a, listener_a) = establish_pair_with_options(removal_options(0));
    let (mut source_b, listener_b) = establish_pair_with_options(removal_options(1));
    let mut group = SrtGroup::new(0x4000_0112, GroupMode::Broadcast).unwrap();
    group.add_member(1, 1, listener_a).unwrap();
    group.add_member(2, 1, listener_b).unwrap();

    source_a.send(b"first", ts(100_000)).unwrap();
    source_b.send(b"second", ts(100_000)).unwrap();
    let first = packets_from(&mut source_a);
    let second = packets_from(&mut source_b);
    for packet in &first {
        feed_member(&mut group, 1, packet, ts(100_000));
    }
    for packet in &second {
        feed_member(&mut group, 2, packet, ts(100_000));
    }
    source_a.disconnect(ts(100_000));
    source_b.disconnect(ts(100_000));
    let shutdown_a = shutdown_packet(&mut source_a);
    let shutdown_b = shutdown_packet(&mut source_b);
    feed_member(&mut group, 1, &shutdown_a, ts(100_000));
    feed_member(&mut group, 2, &shutdown_b, ts(100_000));

    let delivered = collect_payloads(&mut group, ts(101_000));
    assert_eq!(
        delivered,
        vec![(0, b"first".to_vec()), (1, b"second".to_vec())],
        "queued application DATA drains once even after every member fails"
    );
    assert!(collect_payloads(&mut group, ts(102_000)).is_empty());
    assert_eq!(group.member(1).unwrap().state(), GroupMemberState::Broken);
    assert_eq!(group.member(2).unwrap().state(), GroupMemberState::Broken);
    assert!(group.send(b"after", ts(110_000)).is_err());
    assert_eq!(group.skipped_receive_packets(), 0);
}

#[test]
fn caller_and_listener_group_teardown_races_complete_at_ownership_boundary() {
    // Two independent group pairs: the sender group has unacknowledged calls
    // queued, the receiver group holds collected logical DATA behind a gap.
    let (caller_a, _peer_a) = establish_pair_with_options(removal_options(0));
    let (caller_b, _peer_b) = establish_pair_with_options(removal_options(0));
    let mut sender = SrtGroup::new(0x4000_0113, GroupMode::Broadcast).unwrap();
    sender.add_member(1, 1, caller_a).unwrap();
    sender.add_member(2, 1, caller_b).unwrap();
    sender.send(b"zero", ts(100_000)).unwrap();
    sender.send(b"one", ts(101_000)).unwrap();

    let (mut gap_source, listener_gap) = establish_pair_with_options(removal_options(0));
    let (mut pending_source, listener_pending) = establish_pair_with_options(removal_options(1));
    let mut receiver = SrtGroup::new(0x4000_0114, GroupMode::Broadcast).unwrap();
    receiver.add_member(2, 1, listener_gap).unwrap();
    receiver.add_member(1, 1, listener_pending).unwrap();
    pending_source.send(b"held", ts(100_000)).unwrap();
    for packet in packets_from(&mut pending_source) {
        feed_member(&mut receiver, 1, &packet, ts(100_000));
    }
    assert!(receiver.poll_data(ts(110_000)).is_none());
    assert!(
        receiver.has_pending_data(),
        "the receiver holds collected DATA behind the missing first sequence"
    );
    gap_source.send(b"gap", ts(100_000)).unwrap();
    let _unfed_gap = packets_from(&mut gap_source);

    sender.disconnect(ts(120_000));
    receiver.disconnect(ts(120_000));
    // Drain shutdown/control output from both groups at the boundary, but do
    // not finish either side's logical teardown first.
    for member_id in [1u32, 2] {
        let _ = packets_from(sender.member_mut(member_id).unwrap().connection_mut());
        let _ = packets_from(receiver.member_mut(member_id).unwrap().connection_mut());
    }

    let mut sender_retirement = sender.into_retirement();
    let mut receiver_retirement = receiver.into_retirement();
    assert_eq!(sender_retirement.reclaim(0), 0);
    assert_eq!(receiver_retirement.reclaim(0), 0);
    let mut reclaimed = 0;
    for _ in 0..100_000 {
        if sender_retirement.is_complete() && receiver_retirement.is_complete() {
            break;
        }
        let step = sender_retirement.reclaim(3) + receiver_retirement.reclaim(3);
        assert!(step > 0, "interleaved retirement must always make progress");
        reclaimed += step;
    }
    assert!(sender_retirement.is_complete());
    assert!(receiver_retirement.is_complete());
    assert!(reclaimed > 0);
}
