//! Receiver progression across group member ownership transfer (#66).

use srt_proto::{
    ConnectionOptions, ConnectionOutput, ConnectionState, GroupMode, SrtConnection, SrtGroup,
    Timestamp,
};

const SEQUENCE_MASK: u32 = 0x7fff_ffff;

fn ts(micros: u64) -> Timestamp {
    Timestamp::from_micros(micros)
}

fn packets_from(connection: &mut SrtConnection) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    while let Some(output) = connection.poll_output().expect("poll output") {
        if let ConnectionOutput::SendPacket(packet) = output {
            packets.push(packet);
        }
    }
    packets
}

fn establish_pair(options: ConnectionOptions) -> (SrtConnection, SrtConnection) {
    let mut caller = SrtConnection::new_caller(options.clone());
    let mut listener = SrtConnection::new_listener(options);
    caller.connect(ts(0)).expect("caller connects");
    for _ in 0..10 {
        for packet in packets_from(&mut caller) {
            listener
                .feed_recv_buf(&packet, ts(0))
                .expect("request decodes");
        }
        for packet in packets_from(&mut listener) {
            caller
                .feed_recv_buf(&packet, ts(0))
                .expect("response decodes");
        }
        if caller.state() == ConnectionState::Connected
            && listener.state() == ConnectionState::Connected
        {
            return (caller, listener);
        }
    }
    panic!("pair did not connect");
}

#[test]
fn receiver_member_connection_transfer_preserves_progression() {
    let options = ConnectionOptions {
        tsbpd_delay: 120,
        ..Default::default()
    };
    let (mut sender, receiver) = establish_pair(options);

    let mut first_group = SrtGroup::new(0x4000_0011, GroupMode::Broadcast).expect("first group");
    first_group
        .add_member(1, 100, receiver)
        .expect("connected receiver joins first group");

    let mut wire = Vec::new();
    for i in 0..4u32 {
        sender
            .send(
                format!("packet-{i}").as_bytes(),
                ts(10_000 + u64::from(i) * 1_000),
            )
            .expect("sender sends");
        wire.extend(packets_from(&mut sender));
    }
    for packet in &wire {
        first_group
            .member_mut(1)
            .expect("member")
            .connection_mut()
            .feed_recv_buf(packet, ts(14_000))
            .expect("receiver accepts DATA");
    }

    let before = first_group
        .member(1)
        .expect("member")
        .connection()
        .receiver_stats()
        .expect("receiver stats");
    let before_losses = first_group
        .member(1)
        .expect("member")
        .connection()
        .receiver_loss_counters()
        .expect("loss counters");
    assert!(before.packets_in_buffer > 0);
    assert_eq!(before.max_buffer_packets, 8192);
    assert_eq!(
        before.packets_in_buffer + before.packets_in_loss_list + before.available_buffer_packets,
        before.max_buffer_packets,
        "fresh receiver occupancy ledger matches the configured window"
    );

    // Ownership transfer: remove returns the protocol core with its receiver
    // intact; adding that core to another group must not duplicate or discard
    // progression reservations.
    let transferred = first_group
        .remove_member_connection(1)
        .expect("member connection returned");
    let after_remove = transferred
        .receiver_stats()
        .expect("receiver stats after removal");
    assert_eq!(after_remove, before);
    assert_eq!(
        transferred
            .receiver_loss_counters()
            .expect("loss counters after removal"),
        before_losses
    );

    let mut second_group = SrtGroup::new(0x4000_0012, GroupMode::Broadcast).expect("second group");
    second_group
        .add_member(7, 100, transferred)
        .expect("transferred receiver joins second group");
    let after_add = second_group
        .member(7)
        .expect("transferred member")
        .connection()
        .receiver_stats()
        .expect("receiver stats after add");
    assert_eq!(after_add, before);

    // Group alignment is a forced advance over the same receiver: it cannot
    // push occupancy past the configured window or corrupt the ACK/expected
    // relationship.
    assert_eq!(after_add.total_received, before.total_received);
    let next = sender
        .next_sequence_number()
        .expect("sender assigned a next sequence");
    let target = next.wrapping_add(16) & SEQUENCE_MASK;
    second_group
        .member_mut(7)
        .expect("transferred member")
        .connection_mut()
        .advance_receive_sequence(target, ts(20_000));
    let aligned = second_group
        .member(7)
        .expect("transferred member")
        .connection()
        .receiver_stats()
        .expect("receiver stats after alignment");
    assert_eq!(
        aligned.packets_in_buffer, 0,
        "forced advance cleared retained DATA"
    );
    assert_eq!(
        aligned.packets_in_loss_list, 0,
        "forced advance left no losses"
    );
    assert_eq!(
        aligned.available_buffer_packets, aligned.max_buffer_packets,
        "forced advance restored the full window"
    );
    assert_eq!(
        aligned.packets_in_buffer + aligned.packets_in_loss_list + aligned.available_buffer_packets,
        aligned.max_buffer_packets
    );
}
