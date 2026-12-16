//! The libsrt 1.5.7 handshake-shape side, through `cpp/handshake_shim.h`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use srt_proto::handshake::HsExtensionData;

use crate::handshake_model::{HandshakeFields, ParsedExtension, ParsedExtensions};

const OK: i32 = 0;
const E_CAPACITY: i32 = -3;
const HANDSHAKE_SIZE: usize = 48;

#[repr(C)]
#[derive(Clone, Copy)]
struct RawHandshake {
    version: u32,
    type_field: u32,
    initial_seq: u32,
    mtu: u32,
    flow_window: u32,
    request_type: i32,
    socket_id: u32,
    syn_cookie: u32,
    peer_ip: [u8; 16],
    is_ipv6: u8,
    reserved: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawExtension {
    ext_type: i32,
    offset: u32,
    len: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawHsReq {
    version: u32,
    flags: u32,
    recv_delay_ms: u16,
    send_delay_ms: u16,
    present: u8,
    reserved: [u8; 3],
}

unsafe extern "C" {
    fn srt_diff_hs_store_wire(fields: *const RawHandshake, out: *mut u8, capacity: usize) -> i32;
    fn srt_diff_hs_load_wire(
        wire: *const u8,
        len: usize,
        is_ipv6: u8,
        out: *mut RawHandshake,
    ) -> i32;
    fn srt_diff_hs_valid(fields: *const RawHandshake, valid: *mut u8) -> i32;
    fn srt_diff_hs_extract(
        wire: *const u8,
        len: usize,
        exts: *mut RawExtension,
        ext_capacity: u32,
        payload: *mut u8,
        payload_capacity: usize,
        out_count: *mut u32,
        out_payload_len: *mut usize,
        hsreq: *mut RawHsReq,
    ) -> i32;
}

fn check(status: i32, call: &str) {
    assert_eq!(
        status, OK,
        "libsrt handshake oracle: {call} failed with {status}"
    );
}

fn to_raw(fields: &HandshakeFields) -> RawHandshake {
    let mut peer_ip = [0u8; 16];
    let is_ipv6 = match fields.peer_ip {
        IpAddr::V4(ip) => {
            peer_ip[..4].copy_from_slice(&ip.octets());
            0
        }
        IpAddr::V6(ip) => {
            peer_ip.copy_from_slice(&ip.octets());
            1
        }
    };
    RawHandshake {
        version: fields.version,
        type_field: fields.type_field,
        initial_seq: fields.initial_seq,
        mtu: fields.mtu,
        flow_window: fields.flow_window,
        request_type: fields.request_type,
        socket_id: fields.socket_id,
        syn_cookie: fields.syn_cookie,
        peer_ip,
        is_ipv6,
        reserved: [0; 3],
    }
}

fn from_raw(raw: &RawHandshake) -> HandshakeFields {
    let peer_ip = if raw.is_ipv6 != 0 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&raw.peer_ip);
        IpAddr::V6(Ipv6Addr::from(octets))
    } else {
        IpAddr::V4(Ipv4Addr::new(
            raw.peer_ip[0],
            raw.peer_ip[1],
            raw.peer_ip[2],
            raw.peer_ip[3],
        ))
    };
    HandshakeFields {
        version: raw.version,
        type_field: raw.type_field,
        initial_seq: raw.initial_seq,
        mtu: raw.mtu,
        flow_window: raw.flow_window,
        request_type: raw.request_type,
        socket_id: raw.socket_id,
        syn_cookie: raw.syn_cookie,
        peer_ip,
    }
}

pub(crate) fn store_wire(fields: &HandshakeFields) -> [u8; HANDSHAKE_SIZE] {
    let raw = to_raw(fields);
    let mut out = [0u8; HANDSHAKE_SIZE];
    // SAFETY: valid input, writable 48-byte output.
    check(
        unsafe { srt_diff_hs_store_wire(&raw, out.as_mut_ptr(), out.len()) },
        "store_wire",
    );
    out
}

pub(crate) fn load_wire(wire: &[u8], is_ipv6: bool) -> Result<HandshakeFields, String> {
    if wire.len() != HANDSHAKE_SIZE {
        return Err(format!("handshake wire length {} != 48", wire.len()));
    }
    let mut raw = RawHandshake {
        version: 0,
        type_field: 0,
        initial_seq: 0,
        mtu: 0,
        flow_window: 0,
        request_type: 0,
        socket_id: 0,
        syn_cookie: 0,
        peer_ip: [0; 16],
        is_ipv6: 0,
        reserved: [0; 3],
    };
    // SAFETY: valid wire slice and writable output.
    let status =
        unsafe { srt_diff_hs_load_wire(wire.as_ptr(), wire.len(), u8::from(is_ipv6), &mut raw) };
    if status != OK {
        return Err(format!("CHandShake::load_from failed with {status}"));
    }
    Ok(from_raw(&raw))
}

pub(crate) fn valid(fields: &HandshakeFields) -> bool {
    let raw = to_raw(fields);
    let mut valid = 0u8;
    // SAFETY: valid input and writable out-parameter.
    check(unsafe { srt_diff_hs_valid(&raw, &mut valid) }, "valid");
    valid != 0
}

pub(crate) fn extract(wire: &[u8]) -> Result<ParsedExtensions, String> {
    let max_exts = (wire.len() / 4).max(1);
    let mut raw_exts = vec![RawExtension::default(); max_exts];
    let mut payload = vec![0u8; wire.len()];
    let mut count = 0u32;
    let mut payload_len = 0usize;
    let mut hsreq = RawHsReq::default();
    // SAFETY: all slices and out-parameters are valid; capacities match.
    let status = unsafe {
        srt_diff_hs_extract(
            wire.as_ptr(),
            wire.len(),
            raw_exts.as_mut_ptr(),
            u32::try_from(raw_exts.len()).expect("extension capacity fits u32"),
            payload.as_mut_ptr(),
            payload.len(),
            &mut count,
            &mut payload_len,
            &mut hsreq,
        )
    };
    if status == E_CAPACITY {
        return Err("SrtExtractHandshakeExtensions overflowed its output capacity".to_string());
    }
    check(status, "extract");
    let mut extensions = Vec::with_capacity(count as usize);
    for raw in &raw_exts[..count as usize] {
        let start = raw.offset as usize;
        let end = start + raw.len as usize;
        extensions.push(ParsedExtension {
            ext_type: raw.ext_type,
            data: payload[start..end].to_vec(),
        });
    }
    let hsreq = (hsreq.present != 0).then_some(HsExtensionData {
        srt_version: hsreq.version,
        srt_flags: hsreq.flags,
        recv_tsbpd_delay: hsreq.recv_delay_ms,
        send_tsbpd_delay: hsreq.send_delay_ms,
    });
    Ok(ParsedExtensions {
        extensions,
        hsreq,
        payload_len,
    })
}
