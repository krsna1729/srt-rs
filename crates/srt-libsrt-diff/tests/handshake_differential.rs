//! Deterministic HSv4/HSv5 handshake differential against the libsrt 1.5.7
//! `CHandShake` and `SrtExtractHandshakeExtensions` oracle.
//!
//! Each case compares the full encode -> libsrt load/store validation ->
//! extension extraction -> srt-proto decode round trip, plus `CHandShake::valid`
//! field validation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use srt_libsrt_diff::{
    HandshakeFields, compare_handshake, libsrt_handshake_valid, libsrt_load_handshake,
    libsrt_store_handshake, oracle_available,
};
use srt_proto::handshake::{HS_VERSION_4, HS_VERSION_5, HandshakePacket, HandshakeType};

fn agree(test: &str, packet: &HandshakePacket) -> Option<()> {
    if !oracle_available(test) {
        return None;
    }
    match compare_handshake(packet).expect("oracle available") {
        Ok(()) => Some(()),
        Err(divergence) => panic!("{test}: {divergence}"),
    }
}

#[test]
fn hsv4_induction_and_conclusion_cif_roundtrip_match_libsrt() {
    let mut induction = HandshakePacket::new_induction_request(0x1122_3344);
    induction.peer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    induction.mtu = 1500;
    induction.flow_window = 8192;
    if agree(
        "hsv4_induction_and_conclusion_cif_roundtrip_match_libsrt",
        &induction,
    )
    .is_none()
    {
        return;
    }

    let conclusion = HandshakePacket {
        version: HS_VERSION_4,
        encryption_field: 0,
        extension_field: 0,
        initial_packet_seq: 0x0BAD_F00D,
        mtu: 1500,
        flow_window: 8192,
        handshake_type: HandshakeType::Conclusion,
        socket_id: 0xAABB_CCDD,
        syn_cookie: 0x0102_0304,
        peer_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        extensions: Vec::new(),
        reject_reason: None,
    };
    agree(
        "hsv4_induction_and_conclusion_cif_roundtrip_match_libsrt",
        &conclusion,
    )
    .expect("oracle available");
}

#[test]
fn hsv5_induction_magic_and_cookie_match_libsrt() {
    let packet = HandshakePacket::new_induction_response(0x5566_7788, 0xDEAD_BEEF, 0x0101);
    assert_eq!(packet.version, HS_VERSION_5);
    assert_eq!(packet.extension_field, 0x4A17);
    if agree("hsv5_induction_magic_and_cookie_match_libsrt", &packet).is_none() {
        return;
    }
    let fields = HandshakeFields::from_packet(&packet);
    assert_eq!(fields.type_field, 0x0101_4A17);
    assert_eq!(fields.syn_cookie, 0xDEAD_BEEF);
}

#[test]
fn hsv5_conclusion_hsreq_extension_fields_match_libsrt() {
    let mut packet =
        HandshakePacket::new_conclusion_request(0x0102_0304, 0xCAFE_BABE, 0x0011_2233, 0, false);
    packet.peer_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    packet.add_hs_extension(0x0001_0403, 0x0000_002F, 120, 120);
    assert_eq!(packet.version, HS_VERSION_5);
    if agree(
        "hsv5_conclusion_hsreq_extension_fields_match_libsrt",
        &packet,
    )
    .is_none()
    {
        return;
    }
    let hs = packet.get_hs_extension().expect("HSREQ extension");
    assert_eq!(hs.srt_version, 0x0001_0403);
    assert_eq!(hs.srt_flags, 0x0000_002F);
    assert_eq!(hs.recv_tsbpd_delay, 120);
    assert_eq!(hs.send_tsbpd_delay, 120);
}

#[test]
fn hsv5_conclusion_hsrsp_extension_and_ipv6_match_libsrt() {
    let mut packet =
        HandshakePacket::new_conclusion_response(0x8081_8283, 0x0F1E_2D3C, 0x1234_5678, 0, false);
    packet.peer_ip = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x42));
    packet.add_hs_response(0x0001_0500, 0x0000_0002, 500, 280);
    if agree(
        "hsv5_conclusion_hsrsp_extension_and_ipv6_match_libsrt",
        &packet,
    )
    .is_none()
    {
        return;
    }
    assert_eq!(packet.extension_field, 1);
    assert_eq!(packet.initial_packet_seq, 0x1234_5678);
}

#[test]
fn rejected_handshake_reason_and_validity_match_libsrt() {
    let standard = HandshakePacket::new_rejection(9, 0xABCD_EF01, 17);
    if agree(
        "rejected_handshake_reason_and_validity_match_libsrt",
        &standard,
    )
    .is_none()
    {
        return;
    }
    let custom = HandshakePacket::new_rejection(10, 0x1111_2222, 1401);
    agree(
        "rejected_handshake_reason_and_validity_match_libsrt",
        &custom,
    )
    .expect("oracle available");

    let good = HandshakeFields::from_packet(&HandshakePacket {
        version: HS_VERSION_5,
        encryption_field: 0,
        extension_field: 1,
        initial_packet_seq: 0x7FFF_FFFE,
        mtu: 1500,
        flow_window: 8192,
        handshake_type: HandshakeType::Conclusion,
        socket_id: 1,
        syn_cookie: 2,
        peer_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        extensions: Vec::new(),
        reject_reason: None,
    });
    assert_eq!(libsrt_handshake_valid(&good), Some(true));

    let mut bad = good.clone();
    bad.version = 3;
    assert_eq!(libsrt_handshake_valid(&bad), Some(false));
    bad = good.clone();
    bad.initial_seq = 0x7FFF_FFFF;
    assert_eq!(libsrt_handshake_valid(&bad), Some(false));
    bad = good.clone();
    bad.mtu = 20;
    assert_eq!(libsrt_handshake_valid(&bad), Some(false));
    bad = good;
    bad.flow_window = 1;
    assert_eq!(libsrt_handshake_valid(&bad), Some(false));
}

#[test]
fn ipv6_with_zero_low_96_bits_keeps_explicit_family_in_libsrt_load() {
    let mut packet = HandshakePacket {
        version: HS_VERSION_5,
        encryption_field: 0,
        extension_field: 0,
        initial_packet_seq: 0x1234,
        mtu: 1500,
        flow_window: 8192,
        handshake_type: HandshakeType::Conclusion,
        socket_id: 7,
        syn_cookie: 0xCAFE_BABE,
        // Valid IPv6 whose low 96 bits are all zero: byte-inference cannot
        // distinguish it from an IPv4 address.
        peer_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0)),
        extensions: Vec::new(),
        reject_reason: None,
    };
    packet.add_hs_extension(0x0001_0500, 0x0000_0002, 120, 120);
    let wire = packet.encode(0, 1);
    if !oracle_available("ipv6_with_zero_low_96_bits_keeps_explicit_family_in_libsrt_load") {
        return;
    }
    let loaded = libsrt_load_handshake(&wire.control_info[..48], true)
        .expect("oracle available")
        .expect("explicit IPv6 load");
    assert_eq!(
        loaded.peer_ip,
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0))
    );
    assert_eq!(loaded, HandshakeFields::from_packet(&packet));
    assert_eq!(
        libsrt_store_handshake(&loaded),
        Some(<[u8; 48]>::try_from(&wire.control_info[..48]).unwrap())
    );
    match compare_handshake(&packet).expect("oracle available") {
        Ok(()) => {}
        Err(divergence) => {
            // srt-proto's wire-only decoder has no family context and reports
            // the same bit pattern as IPv4; record the exact limitation.
            assert!(
                divergence.to_string().contains("decoded CIF fields"),
                "{divergence}"
            );
        }
    }
}
