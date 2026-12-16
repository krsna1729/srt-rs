//! Deterministic replay of minimized historical malformed-control regressions.
//!
//! Every seed in `corpus/malformed-controls/malformed-controls.hex` is a real
//! encoded SRT control datagram. The test decodes and feeds each one through
//! the public wire/connection paths and checks that malformed controls never
//! panic, never advance live sender/receiver state, never retire unsent ACK
//! data, never release an unrelated live DROPREQ region, and never downgrade
//! an established encrypted session.

use std::collections::{BTreeMap, BTreeSet};

use srt_proto::crypto::{CipherMode, KeyLength};
use srt_proto::handshake::{HandshakePacket, HandshakeType, SRT_REJ_GROUP, SRT_REJ_ROGUE};
use srt_proto::test_support::wire_checker::check_pair;
use srt_proto::wire::{ControlType, SrtPacket};
use srt_proto::{
    ConnectionEvent, ConnectionOptions, ConnectionOutput, ConnectionState, ErrorKind,
    SrtConnection, TimerId, Timestamp,
};

const CALLER_SOCKET_ID: u32 = 0x1111;
const LISTENER_SOCKET_ID: u32 = 0x2222;

fn ts(micros: u64) -> Timestamp {
    Timestamp::from_micros(micros)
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

fn drain_events(connection: &mut SrtConnection) {
    while connection.poll_event().is_some() {}
}

fn transfer(source: &mut SrtConnection, target: &mut SrtConnection, now: Timestamp) {
    for packet in packets_from(source) {
        target
            .feed_recv_buf(&packet, now)
            .expect("well-formed peer packet decodes");
    }
}

fn establish(
    caller_options: ConnectionOptions,
    listener_options: ConnectionOptions,
) -> (SrtConnection, SrtConnection) {
    let mut caller = SrtConnection::new_caller(caller_options);
    let mut listener = SrtConnection::new_listener(listener_options);
    check_pair(&mut caller, &mut listener);
    caller.connect(ts(0)).expect("caller connects");
    for round in 0..20 {
        let now = ts(round * 1_000);
        transfer(&mut caller, &mut listener, now);
        transfer(&mut listener, &mut caller, now);
        if caller.state() == ConnectionState::Connected
            && listener.state() == ConnectionState::Connected
            && caller.can_send()
            && listener.can_send()
        {
            drain_events(&mut caller);
            drain_events(&mut listener);
            let _ = packets_from(&mut caller);
            let _ = packets_from(&mut listener);
            return (caller, listener);
        }
    }
    panic!("pair did not connect");
}

fn plain_options(socket_id: u32) -> ConnectionOptions {
    ConnectionOptions {
        socket_id,
        initial_seq: Some(0),
        tsbpd_delay: 0,
        ..ConnectionOptions::default()
    }
}

fn plain_pair() -> (SrtConnection, SrtConnection) {
    establish(
        plain_options(CALLER_SOCKET_ID),
        plain_options(LISTENER_SOCKET_ID),
    )
}

fn encrypted_pair() -> (SrtConnection, SrtConnection) {
    let options = |socket_id: u32| ConnectionOptions {
        socket_id,
        initial_seq: Some(0),
        tsbpd_delay: 0,
        passphrase: Some("malformed-control-corpus".to_owned()),
        crypto_salt: Some([0x42; 16]),
        crypto_sek: Some(vec![0x5a; 32]),
        key_length: KeyLength::Aes256,
        cipher_mode: CipherMode::Gcm,
        ..ConnectionOptions::default()
    };
    establish(options(CALLER_SOCKET_ID), options(LISTENER_SOCKET_ID))
}

fn decode_hex(hex: &str, label: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "{label}: even hex length");
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII hex"), 16)
                .expect("valid hex byte")
        })
        .collect()
}

fn corpus_entries() -> Vec<(String, String, Vec<u8>)> {
    let mut entries = Vec::new();
    let mut classes = BTreeMap::<String, usize>::new();
    let mut labels = BTreeSet::new();
    for line in include_str!("corpus/malformed-controls/malformed-controls.hex").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let (label, hex) = line.split_once('|').expect("corpus entry has key|hex");
        let (class, name) = label.split_once('/').expect("class/label key");
        assert!(labels.insert(label.to_owned()), "duplicate label {label}");
        let bytes = decode_hex(hex, label);
        assert!(bytes.len() >= 16, "{label}: a real control header");
        assert!(
            matches!(SrtPacket::decode(&bytes), Ok(SrtPacket::Control(_))),
            "{label}: seed must decode as a real SRT control packet"
        );
        *classes.entry(class.to_owned()).or_default() += 1;
        entries.push((class.to_owned(), name.to_owned(), bytes));
    }
    let expected: BTreeSet<&str> = [
        "kmreq",
        "kmrsp",
        "encrypted-state",
        "ack",
        "dropreq",
        "config",
        "negotiation",
        "handshake-state",
        "targeting",
        "integer-extremes",
        "extension-length",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        classes.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        expected,
        "every historical malformed-control class needs at least one fixed seed"
    );
    for (class, count) in &classes {
        assert!(*count > 0, "class {class} has seeds");
    }
    entries
}

fn assert_rejected_without_state_change(
    target: &mut SrtConnection,
    bytes: &[u8],
    now: Timestamp,
    label: &str,
) {
    let before_state = target.state();
    let before_stats = target.stats();
    let before_next = target.next_sequence_number();
    while target.poll_event().is_some() {}
    let _ = packets_from(target);
    let error = target
        .feed_recv_buf(bytes, now)
        .expect_err("malformed control is rejected");
    assert_eq!(error.kind, ErrorKind::InvalidData, "{label}");
    assert_eq!(target.state(), before_state, "{label}: state");
    assert_eq!(target.stats(), before_stats, "{label}: stats");
    assert_eq!(
        target.next_sequence_number(),
        before_next,
        "{label}: cursor"
    );
    assert!(
        packets_from(target).is_empty(),
        "{label}: rejected control emitted output"
    );
    assert!(
        target.poll_event().is_none(),
        "{label}: rejected control emitted an event"
    );
}

fn encrypted_roundtrip(
    sender: &mut SrtConnection,
    receiver: &mut SrtConnection,
    payload: &[u8],
    now: Timestamp,
) {
    while sender.poll_output().unwrap().is_some() {}
    let received_before = receiver
        .receiver_stats()
        .expect("connected receiver")
        .total_received;
    sender.send(payload, now).expect("encrypted sender sends");
    let packets = packets_from(sender);
    assert!(!packets.is_empty());
    let mut carried_data = false;
    for packet in packets {
        if let SrtPacket::Data(data) = SrtPacket::decode(&packet).expect("packet decodes") {
            carried_data = true;
            assert_ne!(
                data.encryption_flag, 0,
                "established security state must not downgrade to plaintext DATA"
            );
        }
        receiver
            .feed_recv_buf(&packet, now)
            .expect("authentic encrypted packet is accepted");
    }
    assert!(carried_data, "sender emitted DATA");
    assert_eq!(
        receiver
            .receiver_stats()
            .expect("connected receiver")
            .total_received,
        received_before + 1,
        "established security state still accepts authentic encrypted DATA"
    );
    while receiver.poll_event().is_some() {}
}

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "one corpus replay dispatches every historical malformed-control class and checks its rejection semantics"
)]
fn malformed_control_corpus_classes_replay_with_semantic_assertions() {
    let entries = corpus_entries();

    // Class metadata is asserted while dispatching each seed below; the map
    // prevents a newly added class from silently going unhandled.
    let mut handled = BTreeMap::<String, usize>::new();
    let (mut caller, _listener) = plain_pair();
    let (mut ack_sender, _ack_listener) = plain_pair();
    for (index, payload) in [&b"flight-0"[..], b"flight-1", b"flight-2"]
        .into_iter()
        .enumerate()
    {
        ack_sender
            .send(payload, ts(500_000 + index as u64))
            .expect("seed flight send");
    }
    let seed_flight = packets_from(&mut ack_sender);
    assert_eq!(seed_flight.len(), 3);
    let (mut encrypted_caller, mut encrypted_listener) = encrypted_pair();

    let mut next_now = 1_000_000u64;
    for (class, name, bytes) in &entries {
        next_now += 1_000;
        let now = ts(next_now);
        *handled.entry(class.clone()).or_default() += 1;
        match class.as_str() {
            "kmreq" | "kmrsp" | "encrypted-state" => {
                assert_rejected_without_state_change(
                    &mut encrypted_caller,
                    bytes,
                    now,
                    &format!("{class}/{name}"),
                );
            }
            "ack" => {
                // A real three-packet flight makes ACK retirement observable.
                let before_sender = ack_sender.sender_stats().expect("sender stats");
                let before = ack_sender.stats();
                let before_next = ack_sender.next_sequence_number();
                let before_state = ack_sender.state();
                let result = ack_sender.feed_recv_buf(bytes, now);
                match result {
                    Ok(()) => {
                        assert_eq!(
                            name, "ack-reversed-stale-position",
                            "only the stale duplicate ACK seed is accepted"
                        );
                        let after = ack_sender.sender_stats().expect("sender stats");
                        assert_eq!(
                            after.packets_in_buffer, before_sender.packets_in_buffer,
                            "{name}: accepted stale ACK retired a packet"
                        );
                        assert_eq!(
                            after.total_sent, before_sender.total_sent,
                            "{name}: accepted stale ACK changed total sent"
                        );
                        // libsrt initializes m_iSndLastFullAck to the ISN and
                        // ignores a Full ACK whose cumulative position has not
                        // advanced past it (seqoff <= 0), so a duplicate ACK
                        // at the initial sequence carries no new RTT feedback.
                        assert_eq!(
                            after.peer_rtt_micros, None,
                            "{name}: repeated initial ACK must not carry RTT feedback"
                        );
                        assert_eq!(
                            after.peer_rtt_variance_micros, None,
                            "{name}: repeated initial ACK must not carry RTT variance"
                        );
                    }
                    Err(error) => {
                        assert_eq!(error.kind, ErrorKind::InvalidData, "{name}");
                        assert_eq!(
                            ack_sender.stats(),
                            before,
                            "{name}: rejected ACK changed connection state/stats"
                        );
                        assert!(
                            packets_from(&mut ack_sender).is_empty(),
                            "{name}: rejected ACK emitted output"
                        );
                        assert!(
                            ack_sender.poll_event().is_none(),
                            "{name}: rejected ACK emitted an event"
                        );
                    }
                }
                assert_eq!(ack_sender.state(), before_state, "{name}: state");
                assert_eq!(
                    ack_sender.next_sequence_number(),
                    before_next,
                    "{name}: cursor"
                );
                let after = ack_sender.sender_stats().expect("sender stats");
                assert_eq!(
                    after.packets_in_buffer, before_sender.packets_in_buffer,
                    "{name}: ACK changed unsent/unacknowledged buffer"
                );
                assert_eq!(
                    after.total_sent, before_sender.total_sent,
                    "{name}: total sent"
                );
                while ack_sender.poll_event().is_some() {}
                let _ = packets_from(&mut ack_sender);
            }
            "dropreq" => {
                let before = caller.stats();
                let before_state = caller.state();
                let _ = packets_from(&mut caller);
                let error = caller
                    .feed_recv_buf(bytes, now)
                    .expect_err("invalid DROPREQ is rejected");
                assert_eq!(error.kind, ErrorKind::InvalidData, "{name}");
                assert_eq!(caller.state(), before_state, "{name}");
                assert_eq!(
                    caller.stats(),
                    before,
                    "{name}: invalid DROPREQ released live receiver state"
                );
                assert!(packets_from(&mut caller).is_empty(), "{name}: output");
            }
            "config" | "extension-length" => {
                let SrtPacket::Control(control) =
                    SrtPacket::decode(bytes).expect("control decodes")
                else {
                    panic!("{name}: expected control");
                };
                let error = HandshakePacket::decode(&control)
                    .expect_err("malformed config/extension seed fails handshake decode");
                assert_eq!(error.kind, ErrorKind::InvalidData, "{name}");
                assert_rejected_without_state_change(&mut caller, bytes, now, name);
            }
            "negotiation" => {
                let SrtPacket::Control(control) =
                    SrtPacket::decode(bytes).expect("control decodes")
                else {
                    panic!("{name}: expected control");
                };
                let hs = HandshakePacket::decode(&control).expect("negotiation seed decodes");
                if name.starts_with("induction-") {
                    assert!(
                        hs.flow_window < 2,
                        "{name}: pathological flow window is decoded faithfully"
                    );
                    let mut stateless_listener =
                        SrtConnection::new_listener(plain_options(CALLER_SOCKET_ID));
                    let error = stateless_listener
                        .feed_recv_buf(bytes, now)
                        .expect_err("unusable flow window is rejected before admission");
                    assert_eq!(error.kind, ErrorKind::InvalidData, "{name}");
                    assert_ne!(
                        stateless_listener.state(),
                        ConnectionState::Connected,
                        "{name}: rejected induction must not connect"
                    );
                    assert!(
                        packets_from(&mut stateless_listener).is_empty(),
                        "{name}: rejected induction answered"
                    );
                } else {
                    assert!(
                        hs.peer_mss_rejection_reason(srt_proto::handshake::IpFamily::V4, 8)
                            .is_some(),
                        "{name}: pathological MSS is recognized as unusable"
                    );
                    let mut pending_listener =
                        SrtConnection::new_listener(plain_options(LISTENER_SOCKET_ID));
                    pending_listener
                        .begin_listener_handshake_at_conclusion(CALLER_SOCKET_ID, now)
                        .expect("listener awaits conclusion");
                    let error = pending_listener
                        .feed_recv_buf(bytes, now)
                        .expect_err("pathological peer MSS must fail the handshake");
                    assert_eq!(
                        error.kind,
                        ErrorKind::HandshakeRejected,
                        "{name}: {}",
                        error.reason
                    );
                    assert!(
                        error.reason.contains("MSS"),
                        "{name}: rejected through the MSS policy, got: {}",
                        error.reason
                    );
                    let packets = packets_from(&mut pending_listener);
                    assert_eq!(packets.len(), 1, "{name}: listener emits one rejection");
                    let SrtPacket::Control(control) =
                        SrtPacket::decode(&packets[0]).expect("rejection decodes")
                    else {
                        panic!("{name}: rejection must be a control packet");
                    };
                    let rejection =
                        HandshakePacket::decode(&control).expect("rejection handshake decodes");
                    assert_eq!(rejection.handshake_type, HandshakeType::Rejected);
                    assert_eq!(
                        rejection.reject_reason,
                        Some(SRT_REJ_ROGUE),
                        "{name}: rejection must carry SRT_REJ_ROGUE"
                    );
                    assert_ne!(
                        pending_listener.state(),
                        ConnectionState::Connected,
                        "{name}: pathological MSS must not complete the handshake"
                    );
                }
            }
            "handshake-state" => {
                let SrtPacket::Control(control) =
                    SrtPacket::decode(bytes).expect("control decodes")
                else {
                    panic!("{name}: expected control");
                };
                let decoded = HandshakePacket::decode(&control);
                assert!(
                    decoded.is_ok(),
                    "{name}: late handshake seed is well-framed"
                );
                assert_rejected_without_state_change(&mut caller, bytes, now, name);
            }
            "targeting" => {
                let SrtPacket::Control(control) =
                    SrtPacket::decode(bytes).expect("control decodes")
                else {
                    panic!("{name}: expected control");
                };
                if control.control_type == ControlType::Handshake {
                    let hs = HandshakePacket::decode(&control).expect("group conclusion decodes");
                    let group = hs
                        .get_group_extension()
                        .expect("bogus GROUP extension survives raw decode");
                    assert!(
                        !group.is_valid_for_libsrt(),
                        "{name}: GROUP id without SRTGROUP_MASK must be rejected by libsrt policy"
                    );
                    let mut pending_listener =
                        SrtConnection::new_listener(plain_options(LISTENER_SOCKET_ID));
                    pending_listener
                        .begin_listener_handshake_at_conclusion(CALLER_SOCKET_ID, now)
                        .expect("listener awaits conclusion");
                    let error = pending_listener
                        .feed_recv_buf(bytes, now)
                        .expect_err("invalid peer GROUP must be rejected");
                    assert_eq!(error.kind, ErrorKind::HandshakeRejected, "{name}");
                    assert!(
                        error.reason.contains("GROUP"),
                        "{name}: rejected through GROUP policy, got: {}",
                        error.reason
                    );
                    let packets = packets_from(&mut pending_listener);
                    assert_eq!(packets.len(), 1, "{name}: listener emits one rejection");
                    let SrtPacket::Control(control) =
                        SrtPacket::decode(&packets[0]).expect("rejection decodes")
                    else {
                        panic!("{name}: rejection must be a control packet");
                    };
                    let rejection =
                        HandshakePacket::decode(&control).expect("rejection handshake decodes");
                    assert_eq!(rejection.handshake_type, HandshakeType::Rejected);
                    assert_eq!(
                        rejection.reject_reason,
                        Some(SRT_REJ_GROUP),
                        "{name}: rejection must carry SRT_REJ_GROUP"
                    );
                    assert_ne!(pending_listener.state(), ConnectionState::Connected);
                } else {
                    assert_rejected_without_state_change(&mut caller, bytes, now, name);
                }
            }
            "integer-extremes" => {
                let SrtPacket::Control(control) =
                    SrtPacket::decode(bytes).expect("control decodes")
                else {
                    panic!("{name}: expected control");
                };
                let hs = HandshakePacket::decode(&control)
                    .expect("extreme reject reason decodes without panic");
                assert_eq!(hs.handshake_type, HandshakeType::Rejected, "{name}");
                assert!(hs.reject_reason.is_some(), "{name}: reason recovered");
                // Symmetric extreme encode path must also stay panic-free.
                let _ = HandshakePacket::new_rejection(1, 2, i32::MAX).encode(0, 0);
                assert_rejected_without_state_change(&mut caller, bytes, now, name);
            }
            other => panic!("unhandled malformed-control class {other}"),
        }
    }

    assert_eq!(
        handled.into_keys().collect::<BTreeSet<_>>(),
        entries
            .iter()
            .map(|(class, _, _)| class.clone())
            .collect::<BTreeSet<_>>()
    );

    // Malformed crypto controls must leave the established secured session
    // usable, still emitting and accepting authenticated ciphertext.
    encrypted_roundtrip(
        &mut encrypted_caller,
        &mut encrypted_listener,
        b"after malformed controls",
        ts(next_now + 10_000),
    );
    encrypted_roundtrip(
        &mut encrypted_listener,
        &mut encrypted_caller,
        b"reverse after malformed controls",
        ts(next_now + 20_000),
    );
}

#[test]
fn invalid_dropreq_cannot_release_a_live_sequence_region() {
    let (mut caller, mut listener) = plain_pair();
    for (index, payload) in [&b"live-a"[..], b"live-b", b"live-c"]
        .into_iter()
        .enumerate()
    {
        listener
            .send(payload, ts(2_000_000 + index as u64))
            .unwrap();
    }
    let live = packets_from(&mut listener);
    assert_eq!(live.len(), 3);
    for (index, packet) in live.iter().enumerate() {
        caller
            .feed_recv_buf(packet, ts(2_000_100 + index as u64))
            .expect("live DATA decodes");
    }
    let _ = packets_from(&mut caller);
    let before = caller.stats();
    let live_entries: Vec<_> = corpus_entries()
        .into_iter()
        .filter(|(class, _, _)| class == "dropreq")
        .collect();
    assert!(!live_entries.is_empty());
    for (_, name, bytes) in live_entries {
        let error = caller
            .feed_recv_buf(&bytes, ts(2_100_000))
            .expect_err("invalid DROPREQ is rejected");
        assert_eq!(error.kind, ErrorKind::InvalidData, "{name}");
        assert_eq!(caller.stats(), before, "{name}: live region untouched");
        assert_eq!(caller.state(), ConnectionState::Connected, "{name}");
    }
    let mut delivered = Vec::new();
    while let Some(event) = caller.poll_event() {
        if let ConnectionEvent::DataReceived { payload, .. } = event {
            delivered.push(
                payload
                    .chunks()
                    .flat_map(|chunk| chunk.to_vec())
                    .collect::<Vec<_>>(),
            );
        }
    }
    assert_eq!(
        delivered,
        vec![b"live-a".to_vec(), b"live-b".to_vec(), b"live-c".to_vec()]
    );
}

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "one bounded scenario exercises each malformed ACK class against one sent flight"
)]
fn invalid_ack_cannot_retire_unsent_or_unacknowledgeable_data() {
    let (mut caller, mut listener) = plain_pair();
    for (index, payload) in [&b"flight-0"[..], b"flight-1", b"flight-2"]
        .into_iter()
        .enumerate()
    {
        caller.send(payload, ts(4_000_000 + index as u64)).unwrap();
    }
    let flight = packets_from(&mut caller);
    assert_eq!(flight.len(), 3);
    let before = caller.sender_stats().expect("sender stats");
    assert_eq!(before.packets_in_buffer, 3);
    let before_next = caller.next_sequence_number();
    let ack_seeds: Vec<_> = corpus_entries()
        .into_iter()
        .filter(|(class, _, _)| class == "ack")
        .collect();
    assert!(ack_seeds.len() >= 3);
    for (_, name, bytes) in ack_seeds {
        let before_stats = caller.stats();
        let result = caller.feed_recv_buf(&bytes, ts(4_100_000));
        match result {
            Ok(()) => {
                assert_eq!(name, "ack-reversed-stale-position");
                let after = caller.sender_stats().expect("sender stats");
                assert_eq!(after.packets_in_buffer, before.packets_in_buffer);
                assert_eq!(after.total_sent, before.total_sent);
                // Repeated/non-advancing Full ACK at the ISN: no feedback
                // processing (libsrt m_iSndLastFullAck starts at the ISN).
                assert_eq!(after.peer_rtt_micros, None);
                assert_eq!(after.peer_rtt_variance_micros, None);
            }
            Err(error) => {
                assert_eq!(error.kind, ErrorKind::InvalidData, "{name}");
                assert_eq!(
                    caller.sender_stats(),
                    Some(before),
                    "{name}: rejected ACK changed sender state"
                );
                assert_eq!(
                    caller.stats(),
                    before_stats,
                    "{name}: rejected ACK changed stats"
                );
                assert!(packets_from(&mut caller).is_empty(), "{name}: output");
                assert!(caller.poll_event().is_none(), "{name}: event");
            }
        }
        let after = caller.sender_stats().expect("sender stats");
        assert_eq!(
            after.packets_in_buffer, before.packets_in_buffer,
            "{name}: invalid ACK retired unacknowledgeable data"
        );
        assert_eq!(
            caller.next_sequence_number(),
            before_next,
            "{name}: invalid ACK moved the send cursor"
        );
        assert_eq!(caller.state(), ConnectionState::Connected, "{name}");
        let _ = packets_from(&mut caller);
        while caller.poll_event().is_some() {}
    }
    for (index, packet) in flight.iter().enumerate() {
        listener
            .feed_recv_buf(packet, ts(4_200_000 + index as u64))
            .expect("original flight still delivers");
    }
    let mut delivered = Vec::new();
    while let Some(event) = listener.poll_event() {
        if let ConnectionEvent::DataReceived { payload, .. } = event {
            delivered.push(
                payload
                    .chunks()
                    .flat_map(|chunk| chunk.to_vec())
                    .collect::<Vec<_>>(),
            );
        }
    }
    assert_eq!(
        delivered,
        vec![
            b"flight-0".to_vec(),
            b"flight-1".to_vec(),
            b"flight-2".to_vec()
        ]
    );
}

#[test]
fn rejected_malformed_control_does_not_refresh_peer_liveness() {
    let (mut caller, _listener) = plain_pair();
    let bytes = corpus_entries()
        .into_iter()
        .find(|(_, name, _)| name == "dropreq-reversed-range")
        .expect("dropreq corpus seed")
        .2;
    let now = ts(10_000_000);
    let error = caller
        .feed_recv_buf(&bytes, now)
        .expect_err("malformed DROPREQ is rejected");
    assert_eq!(error.kind, ErrorKind::InvalidData);
    caller
        .handle_timer(TimerId::Inactivity, now)
        .expect("inactivity timer runs");
    assert_eq!(
        caller.state(),
        ConnectionState::Disconnected,
        "rejected control must not postpone the inactivity timeout"
    );
}

#[test]
fn existing_hostile_control_corpus_replays_without_state_change() {
    // hostile-controls.hex addresses socket ID 1; pin the caller to 1 so each
    // entry is rejected by shape/semantic validation, not destination mismatch.
    let (mut caller, _listener) = establish(plain_options(1), plain_options(LISTENER_SOCKET_ID));
    let mut count = 0usize;
    for line in include_str!("corpus/hostile-controls.hex").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let (label, hex) = line.split_once('|').expect("label|hex");
        let bytes = decode_hex(hex, label);
        count += 1;
        assert_rejected_without_state_change(&mut caller, &bytes, ts(5_000_000), label);
    }
    assert!(count >= 12, "existing hostile corpus entries replayed");
}
