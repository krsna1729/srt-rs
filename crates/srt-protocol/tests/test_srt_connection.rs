//! SRT 接続の e2e テスト
//!
//! sansio パターンを活用して、実ソケットなしで Caller/Listener の相互接続をテストする。

use std::time::Duration;

use srt_proto::crypto::{CipherMode, CryptoContext, KeyFlag, KeyLength};
use srt_proto::handshake::{GroupExtensionData, GroupType};
use srt_proto::test_support::wire_checker::check_pair;
use srt_proto::wire::{ControlPacket, ControlType, DataPacket, PacketPosition, SrtPacket};
use srt_proto::{
    ConnectionEvent, ConnectionOptions, ConnectionOutput, ConnectionState, ConnectionStats,
    ErrorKind, SrtConnection, TimerId, Timestamp,
};

/// テスト用のデフォルトオプション (TSBPD 遅延を 0 にして即時配信)
fn test_options() -> ConnectionOptions {
    ConnectionOptions {
        tsbpd_delay: 0,
        ..Default::default()
    }
}

fn test_options_with_repay() -> ConnectionOptions {
    ConnectionOptions {
        tsbpd_delay: 0,
        pacing_repay: true,
        ..Default::default()
    }
}

/// テスト用のタイムスタンプを生成
fn ts(micros: u64) -> Timestamp {
    Timestamp::from_micros(micros)
}

/// Caller の出力パケットを Listener に転送
fn transfer_caller_to_listener(
    caller: &mut SrtConnection,
    listener: &mut SrtConnection,
    now: Timestamp,
) {
    while let Some(output) = caller.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(data) = output {
            let _ = listener.feed_recv_buf(&data, now);
        }
    }
}

/// Listener の出力パケットを Caller に転送
fn transfer_listener_to_caller(
    listener: &mut SrtConnection,
    caller: &mut SrtConnection,
    now: Timestamp,
) {
    while let Some(output) = listener.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(data) = output {
            let _ = caller.feed_recv_buf(&data, now);
        }
    }
}

/// 双方向でパケットを交換 (1ラウンド)
fn exchange_packets(caller: &mut SrtConnection, listener: &mut SrtConnection, now: Timestamp) {
    transfer_caller_to_listener(caller, listener, now);
    transfer_listener_to_caller(listener, caller, now);
}

/// Like `exchange_packets`, but also returns the encryption key flag (KK
/// field) of every DATA packet the caller sent this round -- so a test can
/// assert which key a payload actually went out under, not just that it
/// eventually decrypts (which a sender that silently never switched keys
/// would also satisfy, since the listener still holds the original key
/// too).
fn capture_and_transfer(
    caller: &mut SrtConnection,
    listener: &mut SrtConnection,
    now: Timestamp,
) -> Vec<u8> {
    let mut kk_fields = Vec::new();
    while let Some(output) = caller.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(data) = output {
            if let Ok(SrtPacket::Data(packet)) = SrtPacket::decode(&data) {
                kk_fields.push(packet.encryption_flag);
            }
            let _ = listener.feed_recv_buf(&data, now);
        }
    }
    transfer_listener_to_caller(listener, caller, now);
    kk_fields
}

/// 接続が確立するまでパケットを交換. Both ends run under the strict wire
/// checker from their first datagram.
fn establish_connection(
    caller: &mut SrtConnection,
    listener: &mut SrtConnection,
) -> Result<(), String> {
    let now = ts(0);
    check_pair(caller, listener);
    caller.connect(now).map_err(|e| e.to_string())?;

    // 最大 10 ラウンドで接続確立を試みる. Every round runs at the connect
    // instant: the listener's TSBPD base comes from the CONCLUSION
    // timestamp, so the handshake must see the same zero transit as DATA.
    for _ in 0..10 {
        exchange_packets(caller, listener, now);

        if caller.state() == ConnectionState::Connected
            && listener.state() == ConnectionState::Connected
            && caller.can_send()
            && listener.can_send()
        {
            return Ok(());
        }
    }

    Err(format!(
        "connection not established: caller={:?}, listener={:?}",
        caller.state(),
        listener.state()
    ))
}

/// イベントから Connected を探す
fn find_connected_event(conn: &mut SrtConnection) -> bool {
    while let Some(event) = conn.poll_event() {
        if matches!(event, ConnectionEvent::Connected) {
            return true;
        }
    }
    false
}

#[test]
fn received_bytes_fan_out_to_multiple_shared_sends() {
    let mut upstream_caller = SrtConnection::new_caller(test_options());
    let mut upstream_listener = SrtConnection::new_listener(test_options());
    let mut downstream_a_caller = SrtConnection::new_caller(test_options());
    let mut downstream_a_listener = SrtConnection::new_listener(test_options());
    let mut downstream_b_caller = SrtConnection::new_caller(test_options());
    let mut downstream_b_listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut upstream_caller, &mut upstream_listener).expect("upstream pair");
    establish_connection(&mut downstream_a_caller, &mut downstream_a_listener)
        .expect("first downstream pair");
    establish_connection(&mut downstream_b_caller, &mut downstream_b_listener)
        .expect("second downstream pair");

    let now = ts(20_000);
    upstream_caller
        .send(b"fan-out payload", now)
        .expect("upstream send");
    transfer_caller_to_listener(&mut upstream_caller, &mut upstream_listener, now);
    let payload = std::iter::from_fn(|| upstream_listener.poll_event())
        .find_map(|event| match event {
            ConnectionEvent::DataReceived { payload, .. } => Some(payload),
            _ => None,
        })
        .expect("upstream delivery");
    assert_eq!(payload.chunk_count(), 1);
    let payload = payload.into_chunks().next().expect("single packet payload");
    let original_ptr = payload.as_ptr();

    downstream_a_caller
        .send_shared(payload.clone(), now)
        .expect("first shared send");
    downstream_b_caller
        .send_shared(payload.clone(), now)
        .expect("second shared send");
    assert_eq!(payload.as_ptr(), original_ptr);
    assert_eq!(payload.as_ref(), b"fan-out payload");

    transfer_caller_to_listener(&mut downstream_a_caller, &mut downstream_a_listener, now);
    transfer_caller_to_listener(&mut downstream_b_caller, &mut downstream_b_listener, now);
    assert_eq!(
        collect_received_data(&mut downstream_a_listener),
        vec![b"fan-out payload".to_vec()]
    );
    assert_eq!(
        collect_received_data(&mut downstream_b_listener),
        vec![b"fan-out payload".to_vec()]
    );
}

#[test]
fn public_connection_and_telemetry_are_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<SrtConnection>();
    assert_send_sync::<ConnectionStats>();
}

#[test]
fn connection_options_debug_redacts_secret_material() {
    let options = ConnectionOptions {
        passphrase: Some("do-not-log-this-passphrase".to_string()),
        crypto_sek: Some(vec![0xA7; 16]),
        ..Default::default()
    };
    let debug = format!("{options:?}");
    assert!(!debug.contains("do-not-log-this-passphrase"));
    assert!(!debug.contains("167, 167"));
    assert_eq!(debug.matches("[REDACTED]").count(), 2);
}

#[test]
fn connection_debug_omits_private_configuration() {
    let conn = SrtConnection::new_caller(ConnectionOptions {
        passphrase: Some("do-not-log-this-passphrase".to_string()),
        stream_id: Some("do-not-log-this-stream-id".to_string()),
        ..Default::default()
    });
    let debug = format!("{conn:?}");
    assert!(debug.contains("role: Caller"));
    assert!(!debug.contains("do-not-log-this-passphrase"));
    assert!(!debug.contains("do-not-log-this-stream-id"));
}

/// イベントから受信データを収集
fn collect_received_data(conn: &mut SrtConnection) -> Vec<Vec<u8>> {
    let mut data = Vec::new();
    while let Some(event) = conn.poll_event() {
        if let ConnectionEvent::DataReceived { payload, .. } = event {
            let mut message = Vec::with_capacity(payload.len());
            for chunk in payload.chunks() {
                message.extend_from_slice(chunk);
            }
            data.push(message);
        }
    }
    data
}

// ============================================================================
// ハンドシェイクテスト
// ============================================================================

#[test]
fn test_handshake_without_encryption() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    assert_eq!(caller.state(), ConnectionState::Connected);
    assert_eq!(listener.state(), ConnectionState::Connected);

    // Connected イベントが発火していることを確認
    assert!(find_connected_event(&mut caller));
    assert!(find_connected_event(&mut listener));
}

#[test]
fn connected_connection_rejects_packets_for_another_socket_id() {
    let mut caller = SrtConnection::new_caller(ConnectionOptions {
        socket_id: 0x1111,
        tsbpd_delay: 0,
        ..Default::default()
    });
    let mut listener = SrtConnection::new_listener(ConnectionOptions {
        socket_id: 0x2222,
        tsbpd_delay: 0,
        ..Default::default()
    });
    establish_connection(&mut caller, &mut listener).expect("connected pair");
    while caller.poll_output().unwrap().is_some() {}
    while listener.poll_output().unwrap().is_some() {}

    caller.send(b"wrong destination", ts(20_000)).expect("send");
    let packet = loop {
        let output = caller.poll_output().unwrap().expect("data packet");
        if let ConnectionOutput::SendPacket(bytes) = output {
            break bytes;
        }
    };
    let SrtPacket::Data(mut data) = SrtPacket::decode(&packet).expect("decode data") else {
        panic!("expected data packet");
    };
    data.dest_socket_id = 0x3333;
    let mut misrouted = Vec::new();
    data.encode(&mut misrouted)
        .expect("packet fits configured datagram bound");

    let error = listener
        .feed_recv_buf(&misrouted, ts(20_001))
        .expect_err("wrong destination must be rejected");
    assert_eq!(error.kind, ErrorKind::InvalidData);
    assert!(collect_received_data(&mut listener).is_empty());
}

#[test]
fn connected_connection_rejects_zero_destination_handshake() {
    let mut caller = SrtConnection::new_caller(ConnectionOptions {
        socket_id: 0x1111,
        tsbpd_delay: 0,
        ..Default::default()
    });
    let mut listener = SrtConnection::new_listener(ConnectionOptions {
        socket_id: 0x2222,
        tsbpd_delay: 0,
        ..Default::default()
    });
    establish_connection(&mut caller, &mut listener).expect("connected pair");

    let mut attacker = SrtConnection::new_caller(ConnectionOptions {
        socket_id: 0x3333,
        ..Default::default()
    });
    attacker.connect(ts(20_000)).expect("attacker starts");
    let induction = loop {
        let output = attacker.poll_output().unwrap().expect("induction output");
        if let ConnectionOutput::SendPacket(bytes) = output {
            break bytes;
        }
    };

    let error = listener
        .feed_recv_buf(&induction, ts(20_001))
        .expect_err("zero-destination handshake must not reach connected state");
    assert_eq!(error.kind, ErrorKind::InvalidData);
    assert_eq!(listener.state(), ConnectionState::Connected);
}

#[test]
fn test_handshake_retransmits_after_packet_loss() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    check_pair(&mut caller, &mut listener);
    caller.connect(ts(0)).expect("caller connection starts");
    while caller.poll_output().unwrap().is_some() {}

    caller
        .handle_timer(TimerId::Handshake, ts(1_000_000))
        .expect("caller handshake retry");
    transfer_caller_to_listener(&mut caller, &mut listener, ts(1_000_000));
    while listener.poll_output().unwrap().is_some() {}

    // The listener does not resend its lost answer (libsrt answers each
    // request once, core.cpp:11769-11810): the caller's retry drives it.
    listener
        .handle_timer(TimerId::Handshake, ts(2_000_000))
        .expect("listener handshake timer");
    while let Some(output) = listener.poll_output().unwrap() {
        assert!(
            !matches!(output, ConnectionOutput::SendPacket(_)),
            "the listener resent a handshake unprompted"
        );
    }

    caller
        .handle_timer(TimerId::Handshake, ts(2_000_000))
        .expect("caller induction retry");
    transfer_caller_to_listener(&mut caller, &mut listener, ts(2_000_000));
    transfer_listener_to_caller(&mut listener, &mut caller, ts(2_000_000));
    transfer_caller_to_listener(&mut caller, &mut listener, ts(2_000_001));
    transfer_listener_to_caller(&mut listener, &mut caller, ts(2_000_001));

    assert_eq!(caller.state(), ConnectionState::Connected);
    assert_eq!(listener.state(), ConnectionState::Connected);
}

#[test]
fn test_handshake_with_encryption() {
    let passphrase = "test-passphrase".to_string();

    let caller_opts = ConnectionOptions {
        passphrase: Some(passphrase.clone()),
        // local patch (crates/srt-protocol/VENDOR.md, upstream
        // issue 0052): crypto_salt is now required when passphrase is set,
        // no implicit zero default.
        crypto_salt: Some([0x42; 16]),
        key_length: KeyLength::Aes128,
        cipher_mode: CipherMode::Ctr,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let listener_opts = ConnectionOptions {
        passphrase: Some(passphrase),
        key_length: KeyLength::Aes128,
        tsbpd_delay: 0,
        ..Default::default()
    };

    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(listener_opts);

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    assert_eq!(caller.state(), ConnectionState::Connected);
    assert_eq!(listener.state(), ConnectionState::Connected);
}

#[test]
fn encrypted_connections_generate_fresh_default_key_material() {
    fn conclusion_packet() -> Vec<u8> {
        let mut caller = SrtConnection::new_caller(ConnectionOptions {
            socket_id: 0x1111,
            passphrase: Some("random-key-material".to_string()),
            key_length: KeyLength::Aes128,
            ..Default::default()
        });
        let mut listener = SrtConnection::new_listener(ConnectionOptions {
            socket_id: 0x2222,
            ..Default::default()
        });
        check_pair(&mut caller, &mut listener);
        caller.connect(ts(0)).expect("start caller");
        transfer_caller_to_listener(&mut caller, &mut listener, ts(0));
        transfer_listener_to_caller(&mut listener, &mut caller, ts(1));
        while let Some(output) = caller.poll_output().unwrap() {
            if let ConnectionOutput::SendPacket(bytes) = output {
                return bytes;
            }
        }
        panic!("caller did not emit conclusion");
    }

    assert_ne!(conclusion_packet(), conclusion_packet());
}

#[test]
fn encrypted_connection_rejects_an_explicit_all_zero_sek() {
    let mut caller = SrtConnection::new_caller(ConnectionOptions {
        socket_id: 0x1111,
        passphrase: Some("zero-key-must-fail".to_string()),
        crypto_salt: Some([0x42; 16]),
        crypto_sek: Some(vec![0; 16]),
        key_length: KeyLength::Aes128,
        ..Default::default()
    });
    let mut listener = SrtConnection::new_listener(ConnectionOptions {
        socket_id: 0x2222,
        ..Default::default()
    });
    check_pair(&mut caller, &mut listener);
    caller.connect(ts(0)).expect("start caller");
    transfer_caller_to_listener(&mut caller, &mut listener, ts(0));

    let mut error = None;
    while let Some(output) = listener.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(bytes) = output {
            error = caller.feed_recv_buf(&bytes, ts(1)).err();
        }
    }
    let error = error.expect("zero SEK must fail during induction response handling");
    assert_eq!(error.kind, srt_proto::ErrorKind::CryptoError);
    assert!(error.reason.contains("all zero"));
}

#[test]
fn listener_can_apply_stream_policy_before_encrypted_conclusion() {
    let passphrase = "stream-policy-passphrase".to_string();
    let caller_opts = ConnectionOptions {
        passphrase: Some(passphrase.clone()),
        crypto_salt: Some([0x24; 16]),
        key_length: KeyLength::Aes256,
        stream_id: Some("publish:encrypted-stream".to_string()),
        tsbpd_delay: 0,
        ..Default::default()
    };
    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(test_options());

    check_pair(&mut caller, &mut listener);
    caller.connect(ts(0)).expect("caller connection starts");
    transfer_caller_to_listener(&mut caller, &mut listener, ts(0));
    transfer_listener_to_caller(&mut listener, &mut caller, ts(0));
    listener
        .set_listener_policy(Some(passphrase), KeyLength::Aes256, 2_000, 32_768, 8_548)
        .expect("listener policy is still mutable before conclusion");

    for round in 1..10 {
        exchange_packets(&mut caller, &mut listener, ts(round * 10_000));
        if caller.state() == ConnectionState::Connected
            && listener.state() == ConnectionState::Connected
            && caller.can_send()
            && listener.can_send()
        {
            return;
        }
    }

    panic!(
        "stream policy was not applied before encrypted conclusion: caller={:?}, listener={:?}",
        caller.state(),
        listener.state()
    );
}

#[test]
fn listener_encryption_mismatches_fail_closed_with_km_errors() {
    let cases = [
        (
            Some("caller-only-secret".to_owned()),
            None,
            "peer is unsecured",
        ),
        (
            None,
            Some("listener-only-secret".to_owned()),
            "peer has no secret",
        ),
        (
            Some("caller-wrong-secret".to_owned()),
            Some("listener-right-secret".to_owned()),
            "peer has wrong secret",
        ),
    ];

    for (caller_secret, listener_secret, caller_reason) in cases {
        let mut caller = SrtConnection::new_caller(ConnectionOptions {
            passphrase: caller_secret,
            tsbpd_delay: 0,
            ..ConnectionOptions::default()
        });
        let mut listener = SrtConnection::new_listener(ConnectionOptions {
            passphrase: listener_secret,
            tsbpd_delay: 0,
            ..ConnectionOptions::default()
        });
        check_pair(&mut caller, &mut listener);
        caller.connect(ts(0)).expect("start caller");
        transfer_caller_to_listener(&mut caller, &mut listener, ts(0));
        transfer_listener_to_caller(&mut listener, &mut caller, ts(1));

        let conclusion = loop {
            if let Some(ConnectionOutput::SendPacket(packet)) = caller.poll_output().unwrap() {
                break packet;
            }
        };
        let listener_error = listener
            .feed_recv_buf(&conclusion, ts(2))
            .expect_err("encryption mismatch must fail");
        assert_eq!(listener_error.kind, ErrorKind::CryptoError);
        assert_eq!(listener.state(), ConnectionState::Disconnected);

        let caller_error = loop {
            let output = listener.poll_output().unwrap().expect("KM error response");
            if let ConnectionOutput::SendPacket(packet) = output
                && let Err(error) = caller.feed_recv_buf(&packet, ts(3))
            {
                break error;
            }
        };
        assert_eq!(caller_error.kind, ErrorKind::HandshakeRejected);
        assert!(caller_error.reason.contains(caller_reason));
        assert_eq!(caller.state(), ConnectionState::Disconnected);
    }
}

#[test]
fn test_handshake_with_aes256() {
    let passphrase = "test-passphrase-256".to_string();

    let caller_opts = ConnectionOptions {
        passphrase: Some(passphrase.clone()),
        // local patch (crates/srt-protocol/VENDOR.md, upstream
        // issue 0052): crypto_salt is now required when passphrase is set,
        // no implicit zero default.
        crypto_salt: Some([0x42; 16]),
        key_length: KeyLength::Aes256,
        cipher_mode: CipherMode::Ctr,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let listener_opts = ConnectionOptions {
        passphrase: Some(passphrase),
        key_length: KeyLength::Aes256,
        tsbpd_delay: 0,
        ..Default::default()
    };

    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(listener_opts);

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    assert_eq!(caller.state(), ConnectionState::Connected);
    assert_eq!(listener.state(), ConnectionState::Connected);
}

#[test]
fn test_handshake_with_stream_id() {
    let stream_id = "#!::r=live/stream1".to_string();

    let caller_opts = ConnectionOptions {
        stream_id: Some(stream_id.clone()),
        tsbpd_delay: 0,
        ..Default::default()
    };
    let listener_opts = test_options();

    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(listener_opts);

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // Listener 側で Stream ID を受信できていることを確認
    assert_eq!(listener.peer_stream_id(), Some(stream_id.as_str()));
}

#[test]
fn test_handshake_with_group_metadata_on_both_legs() {
    let caller_group = GroupExtensionData {
        group_id: 0x4000_1001,
        group_type: GroupType::Broadcast,
        flags: 0,
        weight: 100,
    };
    let listener_group = GroupExtensionData {
        group_id: 0x4000_2002,
        group_type: GroupType::Broadcast,
        flags: 0,
        weight: 100,
    };

    let caller_opts = ConnectionOptions {
        group_extension: Some(caller_group),
        tsbpd_delay: 0,
        ..Default::default()
    };
    let listener_opts = ConnectionOptions {
        group_extension: Some(listener_group),
        tsbpd_delay: 0,
        ..Default::default()
    };

    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(listener_opts);

    establish_connection(&mut caller, &mut listener).expect("group handshake should establish");

    assert_eq!(listener.peer_group_extension(), Some(caller_group));
    assert_eq!(caller.peer_group_extension(), Some(listener_group));
}

// ============================================================================
// データ送受信テスト
// ============================================================================

#[test]
fn test_data_transfer_caller_to_listener() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // イベントをクリア
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    // Caller からデータ送信
    let test_data = b"Hello, SRT!";
    let now = ts(100_000);
    caller.send(test_data, now).expect("send should succeed");

    // パケット転送
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    // ACK タイマー発火をシミュレート (データ配信のため)
    listener
        .handle_timer(TimerId::Ack, now)
        .expect("timer should succeed");

    // Listener 側でデータ受信を確認
    let received = collect_received_data(&mut listener);
    assert_eq!(received.len(), 1);
    assert_eq!(received[0], test_data);
}

/// PEERERROR and CGWARNING are deliberate live-mode no-ops (VENDOR.md,
/// "Explicit live-only scope"): libsrt 1.5 sends PEERERROR only from
/// `recvfile` and never sends CGWARNING. Either one, as libsrt encodes it,
/// is valid peer activity that neither surfaces an event nor stalls or
/// tears down the live session.
#[test]
fn peer_error_and_congestion_warning_leave_a_live_session_unchanged() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());
    establish_connection(&mut caller, &mut listener).expect("connection should be established");
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    let now = ts(100_000);
    // libsrt `CPacket::pack`: PEERERROR carries its error code (EFILE,
    // 4000) in the type-specific field; both carry one zero pad word.
    for (control_type, type_specific_info) in [
        (ControlType::PeerError, 4000),
        (ControlType::CongestionWarning, 0),
    ] {
        let packet = ControlPacket {
            control_type,
            subtype: 0,
            type_specific_info,
            timestamp: 0,
            dest_socket_id: caller.socket_id(),
            control_info: vec![0; 4],
        };
        let mut buf = Vec::new();
        packet.encode(&mut buf).expect("control encodes");
        caller.feed_recv_buf(&buf, now).expect("accepted");
    }
    assert_eq!(caller.state(), ConnectionState::Connected);
    assert!(caller.poll_event().is_none(), "no event surfaces");

    assert!(caller.can_send(), "the sender is not stalled");
    caller.send(b"after", now).expect("send");
    transfer_caller_to_listener(&mut caller, &mut listener, now);
    listener.handle_timer(TimerId::Ack, now).expect("ack timer");
    assert_eq!(collect_received_data(&mut listener), [b"after".to_vec()]);
}

#[test]
fn test_data_transfer_with_encryption() {
    let passphrase = "encryption-test".to_string();

    let caller_opts = ConnectionOptions {
        passphrase: Some(passphrase.clone()),
        // local patch (crates/srt-protocol/VENDOR.md, upstream
        // issue 0052): crypto_salt is now required when passphrase is set,
        // no implicit zero default.
        crypto_salt: Some([0x42; 16]),
        key_length: KeyLength::Aes128,
        cipher_mode: CipherMode::Ctr,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let listener_opts = ConnectionOptions {
        passphrase: Some(passphrase),
        key_length: KeyLength::Aes128,
        tsbpd_delay: 0,
        ..Default::default()
    };

    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(listener_opts);

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // イベントをクリア
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    // 暗号化されたデータ送信
    let test_data = b"Encrypted message!";
    let now = ts(100_000);
    caller.send(test_data, now).expect("send should succeed");

    // パケット転送
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    // ACK タイマー発火
    listener
        .handle_timer(TimerId::Ack, now)
        .expect("timer should succeed");

    // 復号化されたデータを確認
    let received = collect_received_data(&mut listener);
    assert_eq!(received.len(), 1);
    assert_eq!(received[0], test_data);
}

#[test]
fn test_multiple_data_packets() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // イベントをクリア
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    // 複数パケット送信
    let packets: Vec<&[u8]> = vec![b"Packet 1", b"Packet 2", b"Packet 3"];

    for (i, data) in packets.iter().enumerate() {
        let now = ts(100_000 + (i as u64) * 1000);
        caller.send(data, now).expect("send should succeed");
        transfer_caller_to_listener(&mut caller, &mut listener, now);
    }

    // ACK タイマー発火
    let now = ts(200_000);
    listener
        .handle_timer(TimerId::Ack, now)
        .expect("timer should succeed");

    // 全パケット受信を確認
    let received = collect_received_data(&mut listener);
    assert_eq!(received.len(), 3);
    assert_eq!(received[0], b"Packet 1");
    assert_eq!(received[1], b"Packet 2");
    assert_eq!(received[2], b"Packet 3");
}

// ============================================================================
// 双方向通信テスト
// ============================================================================

#[test]
fn test_bidirectional_communication() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // イベントをクリア
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    let now = ts(100_000);

    // Caller → Listener
    caller
        .send(b"From Caller", now)
        .expect("send should succeed");
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    // Listener → Caller
    listener
        .send(b"From Listener", now)
        .expect("send should succeed");
    transfer_listener_to_caller(&mut listener, &mut caller, now);

    // ACK タイマー発火
    caller
        .handle_timer(TimerId::Ack, now)
        .expect("timer should succeed");
    listener
        .handle_timer(TimerId::Ack, now)
        .expect("timer should succeed");

    // 受信確認
    let caller_received = collect_received_data(&mut caller);
    let listener_received = collect_received_data(&mut listener);

    assert_eq!(caller_received.len(), 1);
    assert_eq!(caller_received[0], b"From Listener");

    assert_eq!(listener_received.len(), 1);
    assert_eq!(listener_received[0], b"From Caller");
}

// ============================================================================
// 切断テスト
// ============================================================================

#[test]
fn test_disconnect() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // イベントをクリア
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    // Caller から切断
    let now = ts(100_000);
    caller.disconnect(now);

    // Shutdown パケット転送
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    // Listener が Disconnected イベントを受信
    let mut disconnected = false;
    while let Some(event) = listener.poll_event() {
        if matches!(event, ConnectionEvent::Disconnected { .. }) {
            disconnected = true;
        }
    }
    assert!(disconnected, "listener should receive disconnected event");

    assert_eq!(listener.state(), ConnectionState::Disconnected);
}

// ============================================================================
// エラーケーステスト
// ============================================================================

#[test]
fn test_send_before_connected() {
    let mut caller = SrtConnection::new_caller(test_options());

    // 接続前に送信を試みる
    let result = caller.send(b"test", ts(0));
    assert!(result.is_err());
}

#[test]
fn test_caller_connect_twice() {
    let mut caller = SrtConnection::new_caller(test_options());

    caller.connect(ts(0)).expect("first connect should succeed");

    // 2回目の connect はエラーにならない (状態がすでに変わっているため)
    // ただし Caller 以外で connect を呼ぶとエラー
    let mut listener = SrtConnection::new_listener(test_options());
    let result = listener.connect(ts(0));
    assert!(result.is_err());
}

// ============================================================================
// タイマーテスト
// ============================================================================

#[test]
fn test_keepalive_timer() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // Keepalive タイマー発火
    let now = ts(1_000_000);
    caller
        .handle_timer(TimerId::Keepalive, now)
        .expect("timer should succeed");

    // Keepalive パケットが送信される
    let mut has_packet = false;
    while let Some(output) = caller.poll_output().unwrap() {
        if matches!(output, ConnectionOutput::SendPacket(_)) {
            has_packet = true;
        }
    }
    assert!(has_packet);
}

#[test]
fn test_nak_timer() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // NAK タイマー発火
    let now = ts(1_000_000);
    listener
        .handle_timer(TimerId::Nak, now)
        .expect("timer should succeed");

    // 接続は維持される
    assert_eq!(listener.state(), ConnectionState::Connected);
}

#[test]
fn test_retransmit_timer() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // Retransmit タイマー発火
    let now = ts(1_000_000);
    caller
        .handle_timer(TimerId::RetransmitContinue, now)
        .expect("timer should succeed");

    // 接続は維持される
    assert_eq!(caller.state(), ConnectionState::Connected);
}

#[test]
fn test_inactivity_timeout() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // イベントをクリア
    while caller.poll_event().is_some() {}

    // 非活性タイムアウト発火
    let now = ts(10_000_000);
    caller
        .handle_timer(TimerId::Inactivity, now)
        .expect("timer should succeed");

    // 切断される
    assert_eq!(caller.state(), ConnectionState::Disconnected);

    // Disconnected イベントが発生
    let mut disconnected = false;
    while let Some(event) = caller.poll_event() {
        if matches!(event, ConnectionEvent::Disconnected { .. }) {
            disconnected = true;
        }
    }
    assert!(disconnected);
}

// ============================================================================
// 統計テスト
// ============================================================================

#[test]
fn test_sender_stats() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // 初期状態の統計
    let stats = caller.sender_stats().expect("stats should be available");
    assert_eq!(stats.packets_in_buffer, 0);
    assert_eq!(stats.total_sent, 0);

    // データ送信
    let now = ts(100_000);
    caller.send(b"test data", now).expect("send should succeed");

    // 送信後の統計
    let stats = caller.sender_stats().expect("stats should be available");
    assert_eq!(stats.packets_in_buffer, 1);
    assert_eq!(stats.total_sent, 1);
}

#[test]
fn test_receiver_stats() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // 初期状態の統計
    let stats = listener
        .receiver_stats()
        .expect("stats should be available");
    assert_eq!(stats.total_received, 0);

    // データ受信
    let now = ts(100_000);
    caller.send(b"test data", now).expect("send should succeed");
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    // 受信後の統計
    let stats = listener
        .receiver_stats()
        .expect("stats should be available");
    assert_eq!(stats.total_received, 1);
}

/// The O(1) loss counters read the same totals the buffer-walking
/// statistics report, after both a gap and a duplicate.
#[test]
fn receiver_loss_counters_match_receiver_stats() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());
    assert_eq!(listener.receiver_loss_counters(), None);
    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    let now = ts(100_000);
    let mut data = Vec::new();
    for payload in [&b"one"[..], b"two", b"three"] {
        caller.send(payload, now).expect("send should succeed");
        while let Some(output) = caller.poll_output().unwrap() {
            if let ConnectionOutput::SendPacket(packet) = output {
                data.push(packet);
            }
        }
    }
    // The first twice (a duplicate), the second never (a gap).
    for packet in [&data[0], &data[0], &data[2]] {
        listener.feed_recv_buf(packet, now).expect("DATA accepted");
    }

    let stats = listener.receiver_stats().expect("receiver stats");
    let counters = listener.receiver_loss_counters().expect("loss counters");
    assert_eq!(stats.total_duplicates, 1);
    assert!(stats.total_lost >= 1, "the gap counts as lost");
    assert_eq!(counters.total_lost, stats.total_lost);
    assert_eq!(counters.total_duplicates, stats.total_duplicates);
}

#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "linear test scenario script checking each stats field after each step"
)]
fn connection_stats_cover_restream_quality_inputs() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    assert!(caller.stats().sender.is_none());
    assert!(caller.stats().receiver.is_none());
    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    let baseline = caller.stats();
    caller.send(b"one", ts(100_000)).expect("first send");
    transfer_caller_to_listener(&mut caller, &mut listener, ts(100_000));
    caller.send(b"three", ts(110_000)).expect("second send");
    transfer_caller_to_listener(&mut caller, &mut listener, ts(110_000));

    let queued = caller.stats().sender.expect("sender snapshot");
    assert_eq!(queued.packets_in_flight, 2);
    assert_eq!(queued.payload_bytes_in_buffer, 8);
    assert_eq!(queued.buffer_span_micros, 10_000);
    assert_eq!(queued.available_buffer_bytes, None);

    listener
        .handle_timer(TimerId::Ack, ts(120_000))
        .expect("full ACK");
    transfer_listener_to_caller(&mut listener, &mut caller, ts(120_000));

    let current = caller.stats();
    let sender = current.sender.expect("sender snapshot");
    assert_eq!(sender.total_sent, 2);
    assert_eq!(sender.total_bytes_sent, 8);
    assert_eq!(sender.total_srt_bytes_sent, 40);
    assert_eq!(sender.total_data_packets_sent, 2);
    // Each receive crossed the 10 ms ACK cadence, then the explicit timer
    // emitted a third full ACK.
    assert_eq!(sender.total_acks_received, 3);
    assert_eq!(sender.packets_in_flight, 0);
    assert!(sender.peer_rtt_micros.is_some());
    assert!(sender.peer_receiving_rate_bytes_per_second.is_some());
    assert!(sender.peer_link_capacity_bytes_per_second.is_some());
    assert_eq!(sender.flow_window_packets, sender.congestion_window_packets);

    let receiving = listener.stats().receiver.expect("receiver snapshot");
    assert_eq!(receiving.total_received, 2);
    assert_eq!(receiving.total_bytes_received, 40);
    assert_eq!(receiving.total_acks_sent, 3);
    assert!(receiving.receiving_rate_packets_per_second > 0);
    assert!(receiving.receiving_rate_bytes_per_second > 0);
    assert!(receiving.link_capacity_bytes_per_second.is_some());
    assert_eq!(receiving.tsbpd_delay_micros, 0);
    assert_eq!(receiving.available_buffer_bytes, None);

    // This is the one-second sampling contract used by Restream: cumulative
    // snapshots stay intact and the adapter derives interval rates itself.
    let interval = current.interval_since(&baseline, Duration::from_secs(1));
    let sending = interval.sender.expect("sending interval");
    assert_eq!(sending.packets_sent.count, Some(2));
    assert_eq!(sending.srt_bytes_sent.per_second, Some(40.0));

    // Undecryptable input is counted at the rejection transition even when
    // the connection has no crypto context and returns an error to its owner.
    let undecryptable = DataPacket {
        sequence_number: 2,
        position: PacketPosition::Single,
        order_flag: false,
        encryption_flag: 0b01,
        retransmitted: false,
        message_number: 3,
        timestamp: 130_000,
        dest_socket_id: listener.socket_id(),
        payload: vec![1, 2, 3].into(),
    };
    let mut encoded = Vec::new();
    undecryptable
        .encode(&mut encoded)
        .expect("packet fits configured datagram bound");
    assert!(listener.feed_recv_buf(&encoded, ts(130_000)).is_err());
    assert_eq!(
        listener
            .stats()
            .receiver
            .expect("receiver snapshot")
            .total_undecryptable,
        1
    );
}

#[test]
fn encrypted_connection_counts_and_rejects_plaintext_data() {
    let mut caller = SrtConnection::new_caller(ConnectionOptions {
        passphrase: Some("telemetry-passphrase".to_string()),
        crypto_salt: Some([0x24; 16]),
        tsbpd_delay: 0,
        ..Default::default()
    });
    let mut listener = SrtConnection::new_listener(ConnectionOptions {
        passphrase: Some("telemetry-passphrase".to_string()),
        tsbpd_delay: 0,
        ..Default::default()
    });
    establish_connection(&mut caller, &mut listener).expect("encrypted connection");

    let plaintext = DataPacket {
        sequence_number: 0,
        position: PacketPosition::Single,
        order_flag: false,
        encryption_flag: 0,
        retransmitted: false,
        message_number: 1,
        timestamp: 100_000,
        dest_socket_id: listener.socket_id(),
        payload: b"must be encrypted".to_vec().into(),
    };
    let mut encoded = Vec::new();
    plaintext
        .encode(&mut encoded)
        .expect("packet fits configured datagram bound");

    assert!(listener.feed_recv_buf(&encoded, ts(100_000)).is_err());
    let receiver = listener.stats().receiver.expect("receiver telemetry");
    assert_eq!(receiver.total_undecryptable, 1);
    assert_eq!(receiver.total_data_packets_received, 0);
}

// ============================================================================
// パケットペーシングテスト
// ============================================================================

#[test]
fn test_packet_pacing() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // パケット送信間隔を設定 (1000μs = 1ms)
    caller.set_packet_send_period(1000);

    // 最初の送信
    let now = ts(100_000);
    caller.send(b"first", now).expect("send should succeed");

    // 直後は送信不可
    assert!(!caller.can_send_with_pacing(ts(100_500)));
    assert!(caller.time_until_send(ts(100_500)) > 0);

    // 1ms 後は送信可能
    assert!(caller.can_send_with_pacing(ts(101_000)));
    assert_eq!(caller.time_until_send(ts(101_000)), 0);
}

#[test]
fn pacing_demand_admits_one_extra_packet_at_the_same_instant() {
    let mut caller = SrtConnection::new_caller(test_options_with_repay());
    let mut listener = SrtConnection::new_listener(test_options());
    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    caller.set_packet_send_period(1000);
    caller.send(b"first", ts(100_000)).expect("send");
    caller.set_pacing_demand(true);

    let now = ts(102_500);
    assert!(caller.can_send_with_pacing(now));
    caller.send(b"second", now).expect("repay first extra");
    assert!(caller.can_send_with_pacing(now));
    caller.send(b"third", now).expect("repay second extra");
    assert!(
        !caller.can_send_with_pacing(now),
        "bounded repay admitted a third packet at the same instant"
    );
}

#[test]
fn pacing_demand_requires_static_enable() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());
    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    caller.set_packet_send_period(1000);
    caller.send(b"first", ts(100_000)).expect("send");
    caller.set_pacing_demand(true);

    // `Off` stays off even with demand: only the idle-gap packet is due.
    let now = ts(102_500);
    assert!(caller.can_send_with_pacing(now));
    caller.send(b"second", now).expect("idle resume");
    assert!(
        !caller.can_send_with_pacing(now),
        "Off + demand admitted a second immediate packet"
    );
}

#[test]
fn pacing_demand_off_still_refuses_a_second_packet_after_a_gap() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());
    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    caller.set_packet_send_period(1000);
    caller.send(b"first", ts(100_000)).expect("send");

    let now = ts(110_000);
    assert!(caller.can_send_with_pacing(now));
    caller.send(b"second", now).expect("idle resume");
    assert!(
        !caller.can_send_with_pacing(now),
        "idle path admitted a second immediate packet"
    );
}

#[test]
fn discard_idle_pacing_debt_restores_the_one_packet_idle_contract() {
    let mut caller = SrtConnection::new_caller(test_options_with_repay());
    let mut listener = SrtConnection::new_listener(test_options());
    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    caller.set_packet_send_period(1000);
    caller.send(b"first", ts(100_000)).expect("send");
    caller.set_pacing_demand(true);
    let now = ts(102_500);
    caller.send(b"catch-up", now).expect("repay");
    caller.discard_idle_pacing_debt(now);
    assert!(
        !caller.can_send_with_pacing(now),
        "idle discard left a past deadline"
    );
}

#[test]
fn set_pacing_demand_before_connect_is_a_noop() {
    let mut caller = SrtConnection::new_caller(test_options());
    caller.set_pacing_demand(true);
    caller.discard_idle_pacing_debt(ts(0));
}

// ============================================================================
// ACK/NAK/ACKACK テスト
// ============================================================================

#[test]
fn test_ack_ackack_flow() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // データ送信
    let now = ts(100_000);
    caller.send(b"test data", now).expect("send should succeed");
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    // ACK 生成 (Listener)
    let now = ts(110_000);
    listener
        .handle_timer(TimerId::Ack, now)
        .expect("timer should succeed");

    // ACK を Caller に転送
    transfer_listener_to_caller(&mut listener, &mut caller, now);

    // Caller が ACKACK を送信
    // (送信バッファがクリアされる)
    let stats = caller.sender_stats().expect("stats should be available");
    assert_eq!(stats.packets_in_buffer, 0);
}

#[test]
fn test_has_retransmit() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // 初期状態では再送なし
    assert!(!caller.has_retransmit());

    // データ送信
    let now = ts(100_000);
    caller.send(b"test", now).expect("send should succeed");

    // まだ再送リストは空
    assert!(!caller.has_retransmit());
}

#[test]
fn test_process_retransmit() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // データ送信
    let now = ts(100_000);
    caller.send(b"test", now).expect("send should succeed");

    // 再送処理 (NAK がなければ何もしない)
    caller.process_retransmit(now);

    // パケットはまだバッファにある
    let stats = caller.sender_stats().expect("stats should be available");
    assert_eq!(stats.packets_in_buffer, 1);
}

// ============================================================================
// 追加テスト: より多くのコードパスをカバー
// ============================================================================

#[test]
fn test_can_send() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    // 未接続時は送信不可
    assert!(!caller.can_send());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // 接続後は送信可能
    assert!(caller.can_send());
}

#[test]
fn test_large_data_transfer() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // イベントをクリア
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    // 2KB のデータを送信 (複数パケットに分割される) -- send_message は
    // 1 パケット分を超えるペイロードをフラグメント化する唯一の API
    // (send は単一パケット専用で、上限を超えると拒否される)
    let test_data = vec![0xAB; 2000];
    let now = ts(100_000);
    caller
        .send_message(&test_data, now)
        .expect("send should succeed");

    // パケット転送
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    // ACK タイマー発火
    listener
        .handle_timer(TimerId::Ack, now)
        .expect("timer should succeed");

    // データ受信を確認
    let received = collect_received_data(&mut listener);
    assert!(!received.is_empty());

    // 受信データの合計が送信データと一致
    let total_received: Vec<u8> = received.into_iter().flatten().collect();
    assert_eq!(total_received, test_data);
}

#[test]
fn test_receive_encrypted_data_with_aes256() {
    let passphrase = "aes256-encrypt-test".to_string();

    let caller_opts = ConnectionOptions {
        passphrase: Some(passphrase.clone()),
        // local patch (crates/srt-protocol/VENDOR.md, upstream
        // issue 0052): crypto_salt is now required when passphrase is set,
        // no implicit zero default.
        crypto_salt: Some([0x42; 16]),
        key_length: KeyLength::Aes256,
        cipher_mode: CipherMode::Ctr,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let listener_opts = ConnectionOptions {
        passphrase: Some(passphrase),
        key_length: KeyLength::Aes256,
        tsbpd_delay: 0,
        ..Default::default()
    };

    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(listener_opts);

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // イベントをクリア
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    // 暗号化されたデータ送信
    let test_data = b"AES-256 encrypted message!";
    let now = ts(100_000);
    caller.send(test_data, now).expect("send should succeed");

    // パケット転送
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    // ACK タイマー発火
    listener
        .handle_timer(TimerId::Ack, now)
        .expect("timer should succeed");

    // 復号化されたデータを確認
    let received = collect_received_data(&mut listener);
    assert_eq!(received.len(), 1);
    assert_eq!(received[0], test_data);
}

#[test]
fn test_listener_receive_shutdown() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // イベントをクリア
    while listener.poll_event().is_some() {}

    // Listener から切断
    let now = ts(100_000);
    listener.disconnect(now);

    // Shutdown パケット転送
    transfer_listener_to_caller(&mut listener, &mut caller, now);

    // Caller が Disconnected イベントを受信
    let mut disconnected = false;
    while let Some(event) = caller.poll_event() {
        if matches!(event, ConnectionEvent::Disconnected { .. }) {
            disconnected = true;
        }
    }
    assert!(disconnected, "caller should receive disconnected event");
}

#[test]
fn test_multiple_sends_before_transfer() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");

    // イベントをクリア
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    let now = ts(100_000);

    // 複数のデータを続けて送信
    for i in 0..5 {
        let data = format!("Message {}", i);
        caller
            .send(data.as_bytes(), now)
            .expect("send should succeed");
    }

    // まとめてパケット転送
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    // ACK タイマー発火
    listener
        .handle_timer(TimerId::Ack, now)
        .expect("timer should succeed");

    // 全データ受信を確認
    let received = collect_received_data(&mut listener);
    assert_eq!(received.len(), 5);
}

/// End-to-end loss recovery: a dropped DATA packet must produce a NAK from
/// the listener and a retransmit from the caller. No prior test in this
/// file exercised the full loss -> NAK -> retransmit round trip (the
/// existing `test_nak_timer`/`test_process_retransmit` tests fire the
/// relevant timers but never simulate an actual gap), so this was an
/// unverified path until this test -- added after a live netem differential
/// run needed to confirm the mechanism itself works before trusting its
/// recovery-rate numbers.
#[test]
#[expect(
    clippy::cognitive_complexity,
    reason = "linear loss -> NAK -> retransmit scenario; steps must run in order"
)]
fn test_dropped_packet_triggers_nak_then_retransmit() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());

    establish_connection(&mut caller, &mut listener).expect("connection should be established");
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    let now = ts(100_000);
    for i in 0..10 {
        let data = format!("Message {}", i);
        caller
            .send(data.as_bytes(), now)
            .expect("send should succeed");
    }

    // Deliver every DATA packet except the 6th (index 5), simulating one
    // lost packet.
    let mut idx = 0;
    while let Some(output) = caller.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(data) = output {
            if idx != 5 {
                let _ = listener.feed_recv_buf(&data, now);
            }
            idx += 1;
        }
    }

    // Advance time and fire the listener's NAK timer.
    let now2 = ts(150_000);
    listener
        .handle_timer(TimerId::Nak, now2)
        .expect("nak timer");

    // Transfer the listener's output (should include a NAK) to the caller.
    let mut nak_sent = false;
    while let Some(output) = listener.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(data) = output {
            nak_sent = true;
            let _ = caller.feed_recv_buf(&data, now2);
        }
    }
    assert!(
        nak_sent,
        "listener should have emitted a NAK for the dropped packet"
    );

    let stats = caller.sender_stats().expect("stats");
    // Gap detection emits an immediate NAK and the timer emits a periodic
    // retry; both reach the caller at `now2`. The retry left the peer before
    // the retransmission could have arrived, so it re-sends nothing and
    // reports no new loss.
    assert_eq!(stats.total_naks_received, 2);
    assert_eq!(stats.total_retransmits, 1);
    assert_eq!(stats.total_lost, 1);
    assert!(stats.total_retransmitted_srt_bytes > 0);

    // The retransmission goes out but never reaches the listener. Its next
    // report, more than the caller's RTT estimate (initially 100 ms) after
    // the retransmission, is evidence it was lost and re-sends it.
    while caller.poll_output().unwrap().is_some() {}
    let now3 = ts(260_000);
    listener
        .handle_timer(TimerId::Nak, now3)
        .expect("nak timer");
    while let Some(output) = listener.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(data) = output {
            let _ = caller.feed_recv_buf(&data, now3);
        }
    }
    while caller.poll_output().unwrap().is_some() {}
    let stats = caller.sender_stats().expect("stats");
    assert_eq!(stats.total_naks_received, 3);
    assert_eq!(stats.total_retransmits, 2);
    assert_eq!(stats.total_lost, 2);

    let receiver = listener.receiver_stats().expect("receiver stats");
    assert_eq!(receiver.total_naks_sent, 3);
    assert_eq!(receiver.total_lost, 1);
}

#[test]
fn default_socket_id_zero_is_auto_assigned_nonzero() {
    let options = ConnectionOptions::default();
    assert_eq!(
        options.socket_id, 0,
        "default should be zero before normalization"
    );

    let caller = SrtConnection::new_caller(ConnectionOptions::default());
    let listener = SrtConnection::new_listener(ConnectionOptions::default());

    assert_ne!(caller.socket_id(), 0, "caller socket_id must be nonzero");
    assert_ne!(
        listener.socket_id(),
        0,
        "listener socket_id must be nonzero"
    );
    assert_ne!(
        caller.socket_id(),
        listener.socket_id(),
        "independently created connections should get distinct socket IDs"
    );
}

#[test]
fn explicit_socket_id_is_preserved() {
    let options = ConnectionOptions {
        socket_id: 0x42,
        ..Default::default()
    };
    let caller = SrtConnection::new_caller(options);
    assert_eq!(caller.socket_id(), 0x42);
}

#[test]
fn test_handshake_with_aes_gcm() {
    let passphrase = "gcm-test-passphrase".to_string();
    let caller_opts = ConnectionOptions {
        passphrase: Some(passphrase.clone()),
        crypto_salt: Some([0x42; 16]),
        key_length: KeyLength::Aes128,
        cipher_mode: CipherMode::Gcm,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let listener_opts = ConnectionOptions {
        passphrase: Some(passphrase),
        key_length: KeyLength::Aes128,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(listener_opts);

    establish_connection(&mut caller, &mut listener).expect("GCM handshake should succeed");
    assert_eq!(caller.state(), ConnectionState::Connected);
    assert_eq!(listener.state(), ConnectionState::Connected);
}

#[test]
fn test_data_transfer_with_aes_gcm() {
    let passphrase = "gcm-data-test".to_string();
    let caller_opts = ConnectionOptions {
        passphrase: Some(passphrase.clone()),
        crypto_salt: Some([0x42; 16]),
        key_length: KeyLength::Aes128,
        cipher_mode: CipherMode::Gcm,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let listener_opts = ConnectionOptions {
        passphrase: Some(passphrase),
        key_length: KeyLength::Aes128,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(listener_opts);

    establish_connection(&mut caller, &mut listener).expect("GCM handshake should succeed");
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    let test_data = b"Authenticated + encrypted via AES-GCM!";
    let now = ts(100_000);
    caller.send(test_data, now).expect("send should succeed");
    transfer_caller_to_listener(&mut caller, &mut listener, now);
    listener
        .handle_timer(TimerId::Ack, now)
        .expect("timer should succeed");

    let received = collect_received_data(&mut listener);
    assert_eq!(received.len(), 1);
    assert_eq!(received[0], test_data);
}

#[test]
fn test_data_transfer_with_aes256_gcm() {
    let passphrase = "gcm-256-data-test".to_string();
    let caller_opts = ConnectionOptions {
        passphrase: Some(passphrase.clone()),
        crypto_salt: Some([0x42; 16]),
        key_length: KeyLength::Aes256,
        cipher_mode: CipherMode::Gcm,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let listener_opts = ConnectionOptions {
        passphrase: Some(passphrase),
        key_length: KeyLength::Aes256,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(listener_opts);

    establish_connection(&mut caller, &mut listener).expect("GCM-256 handshake should succeed");
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    let test_data = b"AES-256-GCM encrypted data transfer";
    let now = ts(100_000);
    caller.send(test_data, now).expect("send should succeed");
    transfer_caller_to_listener(&mut caller, &mut listener, now);
    listener
        .handle_timer(TimerId::Ack, now)
        .expect("timer should succeed");

    let received = collect_received_data(&mut listener);
    assert_eq!(received.len(), 1);
    assert_eq!(received[0], test_data);
}

// ============================================================================
// Message reassembly tests
// ============================================================================

#[test]
fn send_message_fragments_and_reassembles() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());
    establish_connection(&mut caller, &mut listener).expect("connected");
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    let payload: Vec<u8> = (0..4000u32).map(|i| (i % 256) as u8).collect();
    let now = ts(100_000);
    caller
        .send_message(&payload, now)
        .expect("send_message should succeed");
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    let received = collect_received_data(&mut listener);
    assert_eq!(
        received.len(),
        1,
        "multi-packet message should be reassembled into one event"
    );
    assert_eq!(received[0], payload);
}

#[test]
fn send_message_single_packet_passthrough() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());
    establish_connection(&mut caller, &mut listener).expect("connected");
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    let payload = b"small payload";
    let now = ts(100_000);
    caller
        .send_message(payload, now)
        .expect("send_message should succeed");
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    let received = collect_received_data(&mut listener);
    assert_eq!(received.len(), 1);
    assert_eq!(received[0], payload);
}

#[test]
fn multiple_messages_reassemble_independently() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());
    establish_connection(&mut caller, &mut listener).expect("connected");
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    let payload1: Vec<u8> = vec![0xAA; 3000];
    let payload2: Vec<u8> = vec![0xBB; 2000];
    let now = ts(100_000);

    caller.send_message(&payload1, now).expect("msg1");
    caller.send_message(&payload2, now).expect("msg2");
    transfer_caller_to_listener(&mut caller, &mut listener, now);

    let received = collect_received_data(&mut listener);
    assert_eq!(received.len(), 2);
    assert_eq!(received[0], payload1);
    assert_eq!(received[1], payload2);
}

#[test]
fn named_dropreq_discards_a_missing_fragment_without_blocking_the_next_message() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());
    establish_connection(&mut caller, &mut listener).expect("connected");
    while caller.poll_event().is_some() {}
    while listener.poll_event().is_some() {}

    let payload: Vec<u8> = vec![0xCC; 4000];
    let now = ts(100_000);
    caller.send_message(&payload, now).expect("send");

    // Collect all output packets from caller.
    let mut packets = Vec::new();
    while let Some(output) = caller.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(data) = output {
            packets.push(data);
        }
    }
    assert!(
        packets.len() >= 3,
        "should have at least 3 data packets, got {}",
        packets.len()
    );

    // Feed only first packet — partial message, not delivered.
    listener
        .feed_recv_buf(&packets[0], now)
        .expect("feed first");
    let received = collect_received_data(&mut listener);
    assert!(
        received.is_empty(),
        "partial message should not be delivered"
    );

    // Construct and feed a DROPREQ covering the whole message.
    let first_pkt = SrtPacket::decode(&packets[0]).expect("decode");
    let data_pkt = match first_pkt {
        SrtPacket::Data(d) => d,
        _ => panic!("expected data packet"),
    };
    let msg_num = data_pkt.message_number;
    let first_seq = data_pkt.sequence_number;
    let last_data = SrtPacket::decode(packets.last().unwrap()).expect("decode last");
    let last_seq = match last_data {
        SrtPacket::Data(d) => d.sequence_number,
        _ => panic!("expected data packet"),
    };

    let mut dropreq = srt_proto::wire::ControlPacket::new(
        srt_proto::wire::ControlType::DropReq,
        100,
        listener.socket_id(),
    );
    dropreq.type_specific_info = msg_num & 0x03FF_FFFF;
    let mut cif = Vec::new();
    srt_proto::write_u32(&mut cif, first_seq);
    srt_proto::write_u32(&mut cif, last_seq);
    dropreq.control_info = cif;
    let mut buf = Vec::new();
    dropreq
        .encode(&mut buf)
        .expect("packet fits configured datagram bound");

    // An already-buffered suffix cannot complete a message with a hole.
    listener
        .feed_recv_buf(packets.last().unwrap(), now)
        .unwrap();
    listener.feed_recv_buf(&buf, now).expect("feed dropreq");
    caller.send(b"next", now).unwrap();
    transfer_caller_to_listener(&mut caller, &mut listener, now);
    assert_eq!(collect_received_data(&mut listener), [b"next".to_vec()]);
}

#[test]
fn dropreq_rejects_high_bit_endpoints() {
    for (first_seq, last_seq) in [(0x8000_0000, 0), (0, 0x8000_0000)] {
        let mut caller = SrtConnection::new_caller(test_options());
        let mut listener = SrtConnection::new_listener(test_options());
        establish_connection(&mut caller, &mut listener).expect("connected");

        let mut dropreq = srt_proto::wire::ControlPacket::new(
            srt_proto::wire::ControlType::DropReq,
            100,
            listener.socket_id(),
        );
        let mut cif = Vec::with_capacity(8);
        srt_proto::write_u32(&mut cif, first_seq);
        srt_proto::write_u32(&mut cif, last_seq);
        dropreq.control_info = cif;
        let mut encoded = Vec::new();
        dropreq
            .encode(&mut encoded)
            .expect("packet fits configured datagram bound");

        let error = listener
            .feed_recv_buf(&encoded, ts(100_000))
            .expect_err("DROPREQ endpoints must be 31-bit sequence numbers");
        assert_eq!(error.kind, ErrorKind::InvalidData);
        assert_eq!(listener.state(), ConnectionState::Connected);
    }
}

#[test]
fn dropreq_rejects_range_larger_than_receive_window() {
    let mut caller = SrtConnection::new_caller(test_options());
    let mut listener = SrtConnection::new_listener(test_options());
    establish_connection(&mut caller, &mut listener).expect("connected");

    let mut dropreq = srt_proto::wire::ControlPacket::new(
        srt_proto::wire::ControlType::DropReq,
        100,
        listener.socket_id(),
    );
    let mut cif = Vec::with_capacity(8);
    srt_proto::write_u32(&mut cif, 0);
    srt_proto::write_u32(&mut cif, 0x7FFF_FFFF);
    dropreq.control_info = cif;
    let mut encoded = Vec::new();
    dropreq
        .encode(&mut encoded)
        .expect("packet fits configured datagram bound");

    let error = listener
        .feed_recv_buf(&encoded, ts(100_000))
        .expect_err("DROPREQ range must fit the negotiated receive window");
    assert_eq!(error.kind, ErrorKind::InvalidData);
    assert_eq!(listener.state(), ConnectionState::Connected);
}

/// A live pair whose receiver holds DATA for 120 ms before delivery, so a
/// recovered packet is still buffered when a late control arrives.
fn buffered_live_pair() -> (SrtConnection, SrtConnection) {
    let options = || ConnectionOptions {
        tsbpd_delay: 120,
        ..Default::default()
    };
    let mut caller = SrtConnection::new_caller(options());
    let mut listener = SrtConnection::new_listener(options());
    establish_connection(&mut caller, &mut listener).expect("connected");
    (caller, listener)
}

/// Send three payloads from the caller; returns their DATA datagrams.
fn send_three(caller: &mut SrtConnection, now: Timestamp) -> Vec<Vec<u8>> {
    for payload in [b"zero", b"one!", b"two!"] {
        caller.send(payload, now).expect("send");
    }
    let datagrams: Vec<Vec<u8>> = drain_data_datagrams(caller)
        .into_iter()
        .map(|(_, _, _, wire)| wire)
        .collect();
    assert_eq!(datagrams.len(), 3);
    datagrams
}

/// Run the listener's ACK ticks past the TSBPD delay, collecting delivery.
fn deliver_until(listener: &mut SrtConnection, from_us: u64, until_us: u64) -> Vec<Vec<u8>> {
    let mut received = Vec::new();
    let mut now_us = from_us;
    while now_us <= until_us {
        listener
            .handle_timer(TimerId::Ack, ts(now_us))
            .expect("ACK tick");
        received.extend(collect_received_data(listener));
        now_us += 10_000;
    }
    received
}

fn three_payloads() -> Vec<Vec<u8>> {
    vec![b"zero".to_vec(), b"one!".to_vec(), b"two!".to_vec()]
}

/// A loss report that a later ACK overtook: the receiver reports DATA 1
/// lost, recovers it, and acknowledges past it, and the ACK reaches the
/// sender before the report. The sender must not answer the stale report
/// in a way that costs the receiver the packet it recovered.
#[test]
fn a_loss_report_an_ack_overtook_keeps_the_recovered_packet() {
    let (mut caller, mut listener) = buffered_live_pair();
    let datagrams = send_three(&mut caller, ts(1_000));

    listener.feed_recv_buf(&datagrams[0], ts(1_000)).unwrap();
    listener.feed_recv_buf(&datagrams[2], ts(1_000)).unwrap();
    let mut delayed = Vec::new();
    while let Some(output) = listener.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(data) = output {
            delayed.push(data);
        }
    }
    assert!(
        delayed.iter().any(|data| matches!(
            SrtPacket::decode(data),
            Ok(SrtPacket::Control(packet)) if packet.control_type == ControlType::Nak
        )),
        "the gap is reported"
    );

    listener.feed_recv_buf(&datagrams[1], ts(2_000)).unwrap();
    listener
        .handle_timer(TimerId::Ack, ts(11_000))
        .expect("ACK tick");
    transfer_listener_to_caller(&mut listener, &mut caller, ts(12_000));
    for data in &delayed {
        let _ = caller.feed_recv_buf(data, ts(13_000));
    }
    transfer_caller_to_listener(&mut caller, &mut listener, ts(14_000));

    assert_eq!(
        deliver_until(&mut listener, 20_000, 300_000),
        three_payloads()
    );
}

/// A DROPREQ naming no message (message number 0) gives up only what is
/// missing: libsrt sends one for any loss report below its last ACK, so it
/// can name a packet the receiver recovered since, and libsrt's own
/// receiver keeps received packets (`processCtrlDropReq`).
#[test]
fn an_unnamed_dropreq_keeps_packets_already_received() {
    let (mut caller, mut listener) = buffered_live_pair();
    let datagrams = send_three(&mut caller, ts(1_000));
    for data in &datagrams {
        listener.feed_recv_buf(data, ts(1_000)).unwrap();
    }
    let first_seq = decoded_data(&datagrams[1]).sequence_number;

    let mut dropreq = ControlPacket::new(ControlType::DropReq, 100, listener.socket_id());
    let mut cif = Vec::with_capacity(8);
    srt_proto::write_u32(&mut cif, first_seq);
    srt_proto::write_u32(&mut cif, first_seq);
    dropreq.control_info = cif;
    let mut encoded = Vec::new();
    dropreq
        .encode(&mut encoded)
        .expect("packet fits configured datagram bound");
    listener
        .feed_recv_buf(&encoded, ts(2_000))
        .expect("feed DROPREQ");

    assert_eq!(
        deliver_until(&mut listener, 10_000, 300_000),
        three_payloads()
    );
}

// ============================================================================
// V01: deterministic simulation of scenarios not previously covered at the
// full-connection level (key rotation over the wire, sequence-number wrap
// across a real transfer) -- purely sans-I/O, driven by injected
// Timestamps, same pattern as every other test in this file.
// ============================================================================

/// The DATA packet a wire datagram carries.
fn decoded_data(datagram: &[u8]) -> DataPacket {
    match SrtPacket::decode(datagram).expect("the datagram decodes") {
        SrtPacket::Data(packet) => packet,
        other => panic!("expected a DATA datagram, got {other:?}"),
    }
}

/// The wire datagram with its retransmission flag cleared.
fn mask_retransmit_flag(datagram: &[u8]) -> Vec<u8> {
    let mut masked = datagram.to_vec();
    // Byte 4 carries the position/order/key/retransmit bits; the
    // retransmission flag is 0x04 there (`srt_packet`'s header packing).
    masked[4] &= !0x04;
    masked
}

/// Drain the caller's DATA datagrams as (sequence, KK field, retransmit flag,
/// wire bytes).
fn drain_data_datagrams(caller: &mut SrtConnection) -> Vec<(u32, u8, bool, Vec<u8>)> {
    let mut datagrams = Vec::new();
    while let Some(output) = caller.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(data) = output
            && let Ok(SrtPacket::Data(packet)) = SrtPacket::decode(&data)
        {
            datagrams.push((
                packet.sequence_number,
                packet.encryption_flag,
                packet.retransmitted,
                data,
            ));
        }
    }
    datagrams
}

/// Move only the listener's key-management controls back to the caller.
///
/// The DATA flow is deliberately left unacknowledged: the point of these
/// scenarios is a packet that is still retained (and therefore still
/// retransmittable) when the key generation changes underneath it.
fn transfer_key_management_to_caller(
    listener: &mut SrtConnection,
    caller: &mut SrtConnection,
    now: Timestamp,
) {
    while let Some(output) = listener.poll_output().unwrap() {
        if let ConnectionOutput::SendPacket(data) = output
            && let Ok(SrtPacket::Control(packet)) = SrtPacket::decode(&data)
            && packet.control_type == ControlType::UserDefined
        {
            let _ = caller.feed_recv_buf(&data, now);
        }
    }
}

/// A NAK naming one sequence, as a receiver that served a later sequence
/// would report it.
fn single_loss_nak(dest_socket_id: u32, sequence: u32) -> Vec<u8> {
    let packet = ControlPacket {
        control_type: ControlType::Nak,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 0,
        dest_socket_id,
        control_info: (sequence & 0x7FFF_FFFF).to_be_bytes().to_vec(),
    };
    let mut buf = Vec::new();
    packet.encode(&mut buf).expect("NAK encodes");
    buf
}

/// Rotate the caller's key while its earlier flight stays unacknowledged,
/// returning the KK field a *new* transmission uses afterwards.
fn rotate_caller_key(caller: &mut SrtConnection, listener: &mut SrtConnection) -> u8 {
    let packets_to_switch = 4u64;
    caller
        .seed_encrypted_packet_count_for_test(CryptoContext::KM_REFRESH_PERIOD - packets_to_switch)
        .expect("seed the refresh boundary");

    let mut provided = false;
    for i in 0..packets_to_switch {
        let now = ts(1_100_000 + i * 10_000);
        caller.send(b"rotation window", now).expect("send");
        while let Some(event) = caller.poll_event() {
            if matches!(event, ConnectionEvent::KeyRefreshNeeded { .. }) {
                caller
                    .provide_new_sek(&[0x5a; 16], now)
                    .expect("pre-announce a replacement SEK");
                provided = true;
            }
        }
        // Deliver the KMREQ (and only that) to the listener, then the
        // KMRSP back: the rotation must complete on both sides.
        while let Some(output) = caller.poll_output().unwrap() {
            if let ConnectionOutput::SendPacket(data) = output
                && let Ok(SrtPacket::Control(packet)) = SrtPacket::decode(&data)
                && packet.control_type == ControlType::UserDefined
            {
                let _ = listener.feed_recv_buf(&data, now);
            }
        }
        transfer_key_management_to_caller(listener, caller, now);
    }
    assert!(provided, "the accelerated count must request a new SEK");

    // The rotation is complete only once a *new* transmission goes out under
    // the replacement key.
    let now = ts(1_200_000);
    caller.send(b"after rotation", now).expect("send");
    let datagrams = drain_data_datagrams(caller);
    assert_eq!(datagrams.len(), 1, "one datagram");
    assert!(datagrams[0].0 > 0);

    // Push the counter past the point where the retired generation would
    // normally be decommissioned. The pre-rotation packet is still retained
    // and unacknowledged, so it is a live dependency on that generation: the
    // old key must survive until it is acknowledged or dropped.
    caller
        .seed_encrypted_packet_count_for_test(
            CryptoContext::KM_REFRESH_PERIOD + CryptoContext::KM_PRE_ANNOUNCE_PERIOD,
        )
        .expect("seed past the decommission boundary");
    caller
        .send(b"past decommission", ts(1_300_000))
        .expect("send");
    let _ = drain_data_datagrams(caller);

    datagrams[0].1
}

/// A retransmission reproduces the first transmission's protected bytes under
/// the *same* key generation, even after the connection has rotated onto the
/// next one.
///
/// Reference behaviour: libsrt stores the first transmission's key-flag bits
/// in the send-buffer block and re-reads the already-encrypted payload on
/// retransmission (`CSndBuffer::readData`, `core.cpp` `packLostData` /
/// `extractCleanRexmitPacket`, v1.5.7 @ `899348d8`), and Robotweax keeps the
/// protected packet selected on first send. Re-encrypting from the retained
/// stamp reproduces both modes deterministically for CTR and GCM, so no
/// second copy of the media is retained.
#[test]
fn a_retransmission_keeps_the_first_transmission_crypto_identity() {
    for cipher_mode in [CipherMode::Ctr, CipherMode::Gcm] {
        let passphrase = "retransmission-passphrase".to_string();
        let caller_opts = ConnectionOptions {
            passphrase: Some(passphrase.clone()),
            crypto_salt: Some([0x37; 16]),
            key_length: KeyLength::Aes128,
            cipher_mode,
            tsbpd_delay: 0,
            ..Default::default()
        };
        let listener_opts = ConnectionOptions {
            passphrase: Some(passphrase),
            key_length: KeyLength::Aes128,
            cipher_mode,
            tsbpd_delay: 0,
            ..Default::default()
        };
        let mut caller = SrtConnection::new_caller(caller_opts);
        let mut listener = SrtConnection::new_listener(listener_opts);
        establish_connection(&mut caller, &mut listener).expect("connected");

        // First transmission, captured from the wire before any ACK reaches
        // the caller: this packet stays retained.
        let now = ts(1_000_000);
        caller.send(b"retransmit me", now).expect("send");
        let first = drain_data_datagrams(&mut caller);
        assert_eq!(first.len(), 1);
        let (sequence, first_kk, first_is_retransmit, first_bytes) = first[0].clone();
        assert!(!first_is_retransmit);

        // The connection rotates while that packet is still unacknowledged.
        let rotated_kk = rotate_caller_key(&mut caller, &mut listener);
        assert_ne!(
            rotated_kk, first_kk,
            "{cipher_mode:?}: the fixture must actually have rotated the key"
        );

        // The peer reports the still-retained sequence as lost. Not about
        // pacing: the rotation fixture's later sends must not hold the
        // retransmission back.
        caller.set_packet_send_period(0);
        caller
            .feed_recv_buf(&single_loss_nak(caller.socket_id(), sequence), now)
            .expect("the loss report is accepted");
        let retransmission = drain_data_datagrams(&mut caller);
        assert_eq!(
            retransmission.len(),
            1,
            "{cipher_mode:?}: the NAK must produce exactly one retransmission"
        );
        let (seq, kk, is_retransmit, bytes) = &retransmission[0];
        assert_eq!(*seq, sequence);
        assert!(is_retransmit, "{cipher_mode:?}: marked as a retransmission");
        assert_eq!(
            *kk, first_kk,
            "{cipher_mode:?}: a retransmission must keep the first transmission's key generation"
        );
        // The datagrams must be identical apart from the retransmission flag
        // in the header (the retransmit bit is excluded from the GCM AAD for
        // exactly this reason, so the tag over the payload is unchanged).
        let first_packet = decoded_data(&first_bytes);
        let retransmitted_packet = decoded_data(bytes);
        assert_eq!(
            retransmitted_packet.payload, first_packet.payload,
            "{cipher_mode:?}: a retransmission must reproduce the protected payload exactly"
        );
        assert_eq!(
            mask_retransmit_flag(bytes),
            mask_retransmit_flag(&first_bytes),
            "{cipher_mode:?}: only the retransmission flag may differ on the wire"
        );
    }
}

/// Retransmitting is not a first transmission: it must not consume a value
/// from the crypto counter that drives key rotation.
#[test]
fn a_retransmission_does_not_advance_the_first_transmission_crypto_counter() {
    let passphrase = "counter-passphrase".to_string();
    let mut caller = SrtConnection::new_caller(ConnectionOptions {
        passphrase: Some(passphrase.clone()),
        crypto_salt: Some([0x51; 16]),
        key_length: KeyLength::Aes128,
        tsbpd_delay: 0,
        ..Default::default()
    });
    let mut listener = SrtConnection::new_listener(ConnectionOptions {
        passphrase: Some(passphrase),
        key_length: KeyLength::Aes128,
        tsbpd_delay: 0,
        ..Default::default()
    });
    establish_connection(&mut caller, &mut listener).expect("connected");

    let now = ts(1_000_000);
    caller.send(b"retransmit me", now).expect("send");
    let first = drain_data_datagrams(&mut caller);
    let (sequence, _, _, _) = first[0].clone();

    // One counter value short of the pre-announcement threshold: a single
    // further first transmission must request a new SEK, a retransmission
    // must not.
    caller
        .seed_encrypted_packet_count_for_test(
            CryptoContext::KM_REFRESH_PERIOD - CryptoContext::KM_PRE_ANNOUNCE_PERIOD - 1,
        )
        .expect("seed below the pre-announcement threshold");

    // Past the first transmission's pacing slot, so the retransmission goes
    // at once.
    caller
        .feed_recv_buf(
            &single_loss_nak(caller.socket_id(), sequence),
            ts(1_001_000),
        )
        .expect("the loss report is accepted");
    let retransmission = drain_data_datagrams(&mut caller);
    assert_eq!(retransmission.len(), 1);
    assert!(retransmission[0].2, "a retransmission went out");
    assert!(
        !std::iter::from_fn(|| caller.poll_event())
            .any(|event| matches!(event, ConnectionEvent::KeyRefreshNeeded { .. })),
        "a retransmission must not consume a first-transmission counter value"
    );

    // Positive control: a real first transmission at the same counter does
    // request the new SEK.
    caller.send(b"new data", ts(1_010_000)).expect("send");
    assert!(
        std::iter::from_fn(|| caller.poll_event())
            .any(|event| matches!(event, ConnectionEvent::KeyRefreshNeeded { .. })),
        "a first transmission at the threshold must still request a new SEK"
    );
}

/// V01: a real on-wire key rotation between two connected peers -- not just
/// `CryptoContext`'s own internal state machine (already covered by
/// `crypto.rs`'s unit tests), but the full `provide_new_sek` ->
/// `send_km_request` -> KMREQ delivered to the peer round trip, checking
/// the sender's own encryption key flag (KK field) actually flips from
/// Even to Odd on the wire -- not just that data keeps decrypting, which a
/// sender that silently never switched keys would also satisfy (the
/// listener still holds the original key too). `SRT_CMD_KMRSP` is handled
/// as a pure acknowledgement with no effect on the sender's own switch
/// timing (see `srt_connection.rs`'s handling of it), so there is nothing
/// for a black-box test to observe on that leg specifically.
/// `seed_encrypted_packet_count_for_test` (the `test-support` feature's
/// accelerated-refresh hook, otherwise only exercised by `srt-bench`'s
/// live libsrt interop test) lets this stay a fast, deterministic
/// simulation instead of a real 2^25-packet transfer.
#[test]
fn key_rotation_exchanges_km_control_packets_and_data_keeps_flowing() {
    let passphrase = "rotation-passphrase".to_string();
    let caller_opts = ConnectionOptions {
        passphrase: Some(passphrase.clone()),
        crypto_salt: Some([0x11; 16]),
        key_length: KeyLength::Aes128,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let listener_opts = ConnectionOptions {
        passphrase: Some(passphrase),
        key_length: KeyLength::Aes128,
        tsbpd_delay: 0,
        ..Default::default()
    };
    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(listener_opts);
    establish_connection(&mut caller, &mut listener).expect("connected");

    // Baseline: a message sent under the original key arrives correctly,
    // and is genuinely tagged Even -- the state this test claims to move
    // away from, not an assumption.
    let now = ts(1_000_000);
    caller
        .send(b"before rotation", now)
        .expect("send before rotation");
    let baseline_kk = capture_and_transfer(&mut caller, &mut listener, now);
    assert_eq!(
        baseline_kk,
        vec![KeyFlag::Even.to_kk_field()],
        "the connection must start on the Even key"
    );
    assert_eq!(
        collect_received_data(&mut listener),
        vec![b"before rotation".to_vec()]
    );

    // Accelerate past the refresh boundary without transmitting 2^25
    // packets, then send one more message: this is what makes the
    // connection's own `check_km_refresh` notice a rotation is due.
    const PACKETS_TO_SWITCH: u64 = 4;
    caller
        .seed_encrypted_packet_count_for_test(
            srt_proto::crypto::CryptoContext::KM_REFRESH_PERIOD - PACKETS_TO_SWITCH,
        )
        .expect("seed encrypted packet count for accelerated key refresh");

    let mut refresh_requested = false;
    for i in 0..PACKETS_TO_SWITCH {
        let now = ts(1_000_000 + (i + 1) * 10_000);
        caller
            .send(b"during rotation window", now)
            .expect("send during rotation window");
        while let Some(event) = caller.poll_event() {
            if matches!(event, ConnectionEvent::KeyRefreshNeeded { .. }) {
                refresh_requested = true;
                caller
                    .provide_new_sek(&[0x5a; 16], now)
                    .expect("pre-announce replacement SEK");
            }
        }
        exchange_packets(&mut caller, &mut listener, now);
    }
    assert!(
        refresh_requested,
        "accelerating the packet count must have triggered KeyRefreshNeeded"
    );
    // Every payload sent during the rotation window must still have
    // decrypted correctly on the listener -- the KMREQ/KMRSP exchange
    // happens alongside real data, not instead of it.
    assert_eq!(
        collect_received_data(&mut listener),
        vec![b"during rotation window".to_vec(); PACKETS_TO_SWITCH as usize]
    );

    // A message sent after the rotation has fully completed (the caller
    // has both announced the new key via KMREQ and actually switched onto
    // it) must be tagged Odd, not just "still decryptable" -- a sender
    // that silently never switched keys would also pass a decrypt-only
    // check, since the listener still holds the original key too.
    let now = ts(2_000_000);
    caller
        .send(b"after rotation", now)
        .expect("send after rotation");
    let post_rotation_kk = capture_and_transfer(&mut caller, &mut listener, now);
    assert_eq!(
        post_rotation_kk,
        vec![KeyFlag::Odd.to_kk_field()],
        "the sender must actually have switched onto the pre-announced key, \
         not merely announced it"
    );
    assert_eq!(
        collect_received_data(&mut listener),
        vec![b"after rotation".to_vec()],
        "data sent after the key rotation completed must still decrypt correctly"
    );
    assert_eq!(caller.state(), ConnectionState::Connected);
    assert_eq!(listener.state(), ConnectionState::Connected);
}

fn assert_nonce_reuse_rejected_before_admission(automatic_key_refresh: bool) {
    let options = || ConnectionOptions {
        passphrase: Some("rotation-passphrase".to_owned()),
        cipher_mode: CipherMode::Gcm,
        key_length: KeyLength::Aes256,
        ..test_options()
    };
    let connected_caller = || {
        let mut caller = SrtConnection::new_caller(options());
        let mut listener = SrtConnection::new_listener(options());
        establish_connection(&mut caller, &mut listener).expect("encrypted handshake");
        if automatic_key_refresh {
            caller.enable_automatic_key_refresh();
        }
        caller
    };

    let mut caller = connected_caller();
    caller
        .seed_encrypted_packet_count_for_test((1 << 31) - 1)
        .unwrap();
    let now = ts(1_000_000);
    let next = caller.next_sequence_number();
    let fragmented = vec![0; caller.effective_max_payload_size() + 1];
    let err = caller.send_message(&fragmented, now).unwrap_err();
    assert_eq!(err.kind, ErrorKind::CryptoError);
    assert_eq!(caller.next_sequence_number(), next, "no partial admission");
    caller.send(b"last unique sequence", now).unwrap();

    // The new KMREQ has not been acknowledged, so the current generation
    // is still active and no additional new DATA can use it.
    let next = caller.next_sequence_number();
    let err = caller.send(b"would reuse a nonce", now).unwrap_err();
    assert_eq!(err.kind, ErrorKind::CryptoError);
    assert_eq!(caller.next_sequence_number(), next);

    let mut aligned = connected_caller();
    aligned.seed_encrypted_packet_count_for_test(1).unwrap();
    let used = aligned.next_sequence_number().unwrap().wrapping_sub(1) & 0x7FFF_FFFF;
    aligned.synchronize_send_sequence(used).unwrap();
    let err = aligned
        .send_shared_with_sequence(bytes::Bytes::from_static(b"bonded rewind"), used, now)
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::CryptoError);
    assert_eq!(aligned.next_sequence_number(), Some(used));
}

#[test]
fn automatic_key_refresh_rejects_nonce_reuse_before_admission() {
    assert_nonce_reuse_rejected_before_admission(true);
}

#[test]
fn manual_key_refresh_rejects_nonce_reuse_before_admission() {
    assert_nonce_reuse_rejected_before_admission(false);
}

/// V01: sequence numbers wrapping mid-stream (the 31-bit space SRT DATA
/// packets use) across a real, connected transfer -- not just
/// `SenderBuffer`'s own unit-level wraparound arithmetic (already covered
/// by `prop_sender.rs`), but a genuine caller/listener pair exchanging real
/// packets whose sequence numbers cross `0x7FFF_FFFF` back to `0`, checking
/// every message still arrives with correct content and in order.
#[test]
fn sequence_numbers_wrap_across_a_real_connected_transfer() {
    const MESSAGES_TO_SEND: u32 = 12;
    // Chosen so the stream crosses the wrap boundary partway through.
    let initial_seq = 0x7FFF_FFFF - (MESSAGES_TO_SEND / 2);
    let caller_opts = ConnectionOptions {
        initial_seq: Some(initial_seq),
        tsbpd_delay: 0,
        ..Default::default()
    };
    let mut caller = SrtConnection::new_caller(caller_opts);
    let mut listener = SrtConnection::new_listener(test_options());
    establish_connection(&mut caller, &mut listener).expect("connected");

    let expected: Vec<Vec<u8>> = (0..MESSAGES_TO_SEND)
        .map(|i| format!("message {i}").into_bytes())
        .collect();
    let mut received = Vec::new();
    for (i, message) in expected.iter().enumerate() {
        let now = ts(1_000_000 + i as u64 * 10_000);
        caller.send(message, now).expect("send across the wrap");
        exchange_packets(&mut caller, &mut listener, now);
        received.extend(collect_received_data(&mut listener));
    }

    assert_eq!(
        received, expected,
        "every message must arrive with correct content and in order, \
         whether its sequence number was before or after the 31-bit wrap"
    );
    assert_eq!(caller.state(), ConnectionState::Connected);
    assert_eq!(listener.state(), ConnectionState::Connected);
}
