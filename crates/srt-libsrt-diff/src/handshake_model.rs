//! HSv4/HSv5 handshake base-CIF and extension-shape differential against
//! libsrt 1.5.7.
//!
//! For a [`HandshakePacket`] the model:
//! 1. encodes it with srt-proto and loads the 48-byte CIF with libsrt's
//!    `CHandShake::load_from`, comparing every field;
//! 2. stores the loaded fields with libsrt `CHandShake::store_to` and requires
//!    the bytes to equal srt-proto's CIF;
//! 3. runs libsrt `SrtExtractHandshakeExtensions` over the full handshake
//!    wire image and compares each extension's type/payload and the decoded
//!    HSREQ/HSRSP fields;
//! 4. rebuilds a handshake from libsrt's CIF plus the extension bytes and
//!    decodes it with srt-proto, comparing the fields and normalized
//!    extensions.

use std::fmt;
use std::net::IpAddr;

use srt_proto::handshake::{HandshakeExtension, HandshakePacket, HandshakeType, HsExtensionData};
use srt_proto::wire::{ControlPacket, ControlType};

/// Logical fields of the 48-byte handshake CIF.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeFields {
    /// Handshake version (4 for HSv4, 5 for HSv5).
    pub version: u32,
    /// Packed libsrt `m_iType`: encryption field high 16 bits, extension
    /// field low 16 bits.
    pub type_field: u32,
    /// Initial packet sequence number.
    pub initial_seq: u32,
    /// MTU advertised in the handshake.
    pub mtu: u32,
    /// Flow window advertised in the handshake.
    pub flow_window: u32,
    /// Signed libsrt `UDTRequestType` value.
    pub request_type: i32,
    /// Sender socket ID.
    pub socket_id: u32,
    /// SYN cookie.
    pub syn_cookie: u32,
    /// Peer IPv4/IPv6 address.
    pub peer_ip: IpAddr,
}

impl HandshakeFields {
    /// Project an srt-proto handshake packet onto the libsrt field layout.
    #[must_use]
    pub fn from_packet(packet: &HandshakePacket) -> Self {
        let request_type = match packet.handshake_type {
            HandshakeType::Rejected => {
                (1000i64 + i64::from(packet.reject_reason.unwrap_or(0))) as u32 as i32
            }
            other => other as u32 as i32,
        };
        Self {
            version: packet.version,
            type_field: (u32::from(packet.encryption_field) << 16)
                | u32::from(packet.extension_field),
            initial_seq: packet.initial_packet_seq & 0x7FFF_FFFF,
            mtu: packet.mtu,
            flow_window: packet.flow_window,
            request_type,
            socket_id: packet.socket_id,
            syn_cookie: packet.syn_cookie,
            peer_ip: packet.peer_ip,
        }
    }
}

/// One extension block returned by libsrt's parser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedExtension {
    /// Raw libsrt command/type word.
    pub ext_type: i32,
    /// Extension payload as wire-order bytes (including padding).
    pub data: Vec<u8>,
}

/// Extensions parsed by libsrt from a handshake wire image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedExtensions {
    /// Extension blocks in wire order.
    pub extensions: Vec<ParsedExtension>,
    /// Decoded HSREQ/HSRSP payload, if present.
    pub hsreq: Option<HsExtensionData>,
    /// Total padded extension payload bytes.
    pub payload_len: usize,
}

/// One handshake observation on which srt-proto and libsrt disagree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeDivergence {
    /// The observation that differs.
    pub observable: &'static str,
    /// libsrt's value.
    pub libsrt: String,
    /// srt-rs's value.
    pub srt_rs: String,
}

impl fmt::Display for HandshakeDivergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "handshake {} differs\n  libsrt: {}\n  srt-rs: {}",
            self.observable, self.libsrt, self.srt_rs
        )
    }
}

fn divergence(
    observable: &'static str,
    libsrt: impl fmt::Debug,
    srt_rs: impl fmt::Debug,
) -> HandshakeDivergence {
    HandshakeDivergence {
        observable,
        libsrt: format!("{libsrt:#?}"),
        srt_rs: format!("{srt_rs:#?}"),
    }
}

fn normalize_extension(ext: &HandshakeExtension) -> ParsedExtension {
    let padded_len = ext.data.len().div_ceil(4) * 4;
    let mut data = vec![0u8; padded_len];
    data[..ext.data.len()].copy_from_slice(&ext.data);
    ParsedExtension {
        ext_type: i32::from(ext.ext_type as u16),
        data,
    }
}

#[cfg(libsrt_oracle)]
fn check(packet: &HandshakePacket) -> Result<(), HandshakeDivergence> {
    use crate::libsrt_handshake;

    let control = packet.encode(0, 1);
    let wire = control.control_info.as_slice();
    let expected_fields = HandshakeFields::from_packet(packet);

    if wire.len() < 48 || !wire.len().is_multiple_of(4) {
        return Err(divergence(
            "encoded wire length",
            "multiple of 4 at least 48",
            wire.len(),
        ));
    }

    let peer_is_ipv6 = matches!(packet.peer_ip, IpAddr::V6(_));
    let loaded = libsrt_handshake::load_wire(&wire[..48], peer_is_ipv6)
        .map_err(|error| divergence("CHandShake::load_from", error, expected_fields.clone()))?;
    if loaded != expected_fields {
        return Err(divergence("handshake CIF fields", loaded, expected_fields));
    }

    let stored = libsrt_handshake::store_wire(&loaded);
    if stored.as_slice() != &wire[..48] {
        return Err(divergence(
            "CHandShake::store_to wire bytes",
            stored.to_vec(),
            wire[..48].to_vec(),
        ));
    }

    let parsed = libsrt_handshake::extract(wire).map_err(|error| {
        divergence(
            "SrtExtractHandshakeExtensions",
            error,
            expected_fields.clone(),
        )
    })?;
    let expected_extensions: Vec<ParsedExtension> =
        packet.extensions.iter().map(normalize_extension).collect();
    if parsed.extensions != expected_extensions {
        return Err(divergence(
            "handshake extensions",
            parsed.extensions,
            expected_extensions,
        ));
    }
    let expected_hsreq = packet.get_hs_extension();
    if parsed.hsreq != expected_hsreq {
        return Err(divergence(
            "HSREQ/HSRSP fields",
            parsed.hsreq,
            expected_hsreq,
        ));
    }

    // Feed srt-proto's decoder libsrt's CIF bytes followed by the extension
    // tail libsrt parsed above.
    let mut info = Vec::with_capacity(wire.len());
    info.extend_from_slice(&stored);
    info.extend_from_slice(&wire[48..]);
    let control = ControlPacket {
        control_type: ControlType::Handshake,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 0,
        dest_socket_id: 0,
        control_info: info,
    };
    let decoded = HandshakePacket::decode(&control)
        .map_err(|error| divergence("srt-proto handshake decode", "Ok", format!("{error:?}")))?;
    let decoded_fields = HandshakeFields::from_packet(&decoded);
    if decoded_fields != expected_fields {
        return Err(divergence(
            "decoded CIF fields",
            expected_fields,
            decoded_fields,
        ));
    }
    if decoded.handshake_type != packet.handshake_type
        || decoded.reject_reason != packet.reject_reason
    {
        return Err(divergence(
            "decoded handshake type",
            (packet.handshake_type, packet.reject_reason),
            (decoded.handshake_type, decoded.reject_reason),
        ));
    }
    let decoded_extensions: Vec<ParsedExtension> =
        decoded.extensions.iter().map(normalize_extension).collect();
    if decoded_extensions != expected_extensions {
        return Err(divergence(
            "decoded extensions",
            expected_extensions,
            decoded_extensions,
        ));
    }
    if decoded.extension_field != packet.extension_field {
        return Err(divergence(
            "decoded extension field",
            packet.extension_field,
            decoded.extension_field,
        ));
    }
    Ok(())
}

/// Compare `packet`'s encoding, libsrt handshake parsing and srt-proto
/// decoding, or `None` when this build has no libsrt oracle.
///
/// # Errors
/// The first [`HandshakeDivergence`].
#[must_use]
pub fn compare_handshake(packet: &HandshakePacket) -> Option<Result<(), HandshakeDivergence>> {
    #[cfg(libsrt_oracle)]
    {
        Some(check(packet))
    }
    #[cfg(not(libsrt_oracle))]
    {
        let _ = packet;
        None
    }
}

/// Parse extensions with libsrt's `SrtExtractHandshakeExtensions`, or `None`
/// without the oracle.
///
/// # Errors
/// A shim error string.
#[must_use]
pub fn libsrt_parse_extensions(wire: &[u8]) -> Option<Result<ParsedExtensions, String>> {
    #[cfg(libsrt_oracle)]
    {
        Some(crate::libsrt_handshake::extract(wire))
    }
    #[cfg(not(libsrt_oracle))]
    {
        let _ = wire;
        None
    }
}

/// Load the 48-byte CIF with libsrt `CHandShake::load_from`, or `None`
/// without the oracle.
///
/// # Errors
/// A shim error string.
/// `is_ipv6` supplies the peer socket's address family: the 48-byte wire CIF
/// carries an address field but no family tag, and an IPv6 address with an
/// all-zero low 96 bits must not be inferred as IPv4.
#[must_use]
pub fn libsrt_load_handshake(
    wire: &[u8],
    is_ipv6: bool,
) -> Option<Result<HandshakeFields, String>> {
    #[cfg(libsrt_oracle)]
    {
        Some(crate::libsrt_handshake::load_wire(wire, is_ipv6))
    }
    #[cfg(not(libsrt_oracle))]
    {
        let _ = (wire, is_ipv6);
        None
    }
}

/// Store fields with libsrt `CHandShake::store_to`, or `None` without the
/// oracle.
#[must_use]
pub fn libsrt_store_handshake(fields: &HandshakeFields) -> Option<[u8; 48]> {
    #[cfg(libsrt_oracle)]
    {
        Some(crate::libsrt_handshake::store_wire(fields))
    }
    #[cfg(not(libsrt_oracle))]
    {
        let _ = fields;
        None
    }
}

/// Check fields with libsrt `CHandShake::valid`, or `None` without the
/// oracle.
#[must_use]
pub fn libsrt_handshake_valid(fields: &HandshakeFields) -> Option<bool> {
    #[cfg(libsrt_oracle)]
    {
        Some(crate::libsrt_handshake::valid(fields))
    }
    #[cfg(not(libsrt_oracle))]
    {
        let _ = fields;
        None
    }
}
