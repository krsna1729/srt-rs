//! The libsrt 1.5.7 sender side, through the C ABI of `cpp/sender_shim.h`.

use std::ptr::{self, NonNull};

use crate::model::SeqRange;
use crate::sender_model::{
    NakOutcome, Position, Sender, SenderExpiry, SenderProfile, SenderSnapshot, SentPacket,
};

const OK: i32 = 0;
const E_ARG: i32 = -1;
const E_STATE: i32 = -4;

#[repr(C)]
struct RawSnd {
    _opaque: [u8; 0],
}

#[repr(C)]
struct RawSndConfig {
    initial_seq: u32,
    flow_window: u32,
    max_payload: u32,
    latency_ms: u16,
    snd_drop_delay_ms: i32,
    tlpktdrop: u8,
    reserved: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawSndPacket {
    seq: u32,
    msgno_bits: u32,
    origin_time_us: i64,
    len: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawSndRange {
    first: u32,
    last: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawSndDrop {
    packets: u32,
    bytes: u32,
    first_seq: u32,
    last_seq: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawSndState {
    next_seq: u32,
    base_seq: u32,
    packets_in_buffer: u32,
    packets_in_loss_list: u32,
    remaining_window: u32,
    reserved: u32,
    total_lost: u64,
    total_retransmits: u64,
    total_dropped: u64,
    total_dropped_bytes: u64,
}

unsafe extern "C" {
    fn srt_diff_snd_create(config: *const RawSndConfig, out: *mut *mut RawSnd) -> i32;
    fn srt_diff_snd_destroy(snd: *mut RawSnd);
    fn srt_diff_snd_push(
        snd: *mut RawSnd,
        data: *const u8,
        len: usize,
        inorder: u8,
        now_us: i64,
        out_count: *mut u32,
        out_next_seq: *mut u32,
    ) -> i32;
    fn srt_diff_snd_take_original(
        snd: *mut RawSnd,
        meta: *mut RawSndPacket,
        payload: *mut u8,
        capacity: usize,
        present: *mut u8,
    ) -> i32;
    fn srt_diff_snd_ack(
        snd: *mut RawSnd,
        ack_seq: u32,
        has_advertised: u8,
        advertised_free: u32,
    ) -> i32;
    fn srt_diff_snd_nak(
        snd: *mut RawSnd,
        ranges: *const RawSndRange,
        count: usize,
        drop_ranges: *mut RawSndRange,
        drop_capacity: u32,
        out_drop_count: *mut u32,
    ) -> i32;
    fn srt_diff_snd_retransmit(
        snd: *mut RawSnd,
        meta: *mut RawSndPacket,
        payload: *mut u8,
        capacity: usize,
        present: *mut u8,
    ) -> i32;
    fn srt_diff_snd_expire(snd: *mut RawSnd, now_us: i64, out: *mut RawSndDrop) -> i32;
    fn srt_diff_snd_dropreq_submitted(snd: *mut RawSnd) -> i32;
    fn srt_diff_snd_retire(snd: *mut RawSnd) -> i32;
    fn srt_diff_snd_state(snd: *const RawSnd, out: *mut RawSndState) -> i32;
}

fn check(status: i32, call: &str) {
    assert_eq!(
        status, OK,
        "libsrt sender oracle: {call} failed with {status}"
    );
}

fn micros(us: u64) -> i64 {
    i64::try_from(us).expect("synthetic time fits i64 microseconds")
}

fn normalize_packet(meta: RawSndPacket, payload: &[u8], time_base_us: u64) -> SentPacket {
    let bits = meta.msgno_bits;
    let position = match (bits >> 30) & 3 {
        3 => Position::Single,
        2 => Position::First,
        1 => Position::Last,
        0 => Position::Middle,
        _ => unreachable!(),
    };
    let elapsed = meta.origin_time_us - i64::try_from(time_base_us).expect("time base fits i64");
    let timestamp = u32::try_from(elapsed).expect("origin timestamp fits u32");
    SentPacket {
        seq: meta.seq & 0x7FFF_FFFF,
        msgno: bits & 0x03FF_FFFF,
        position,
        order_flag: bits & (1 << 29) != 0,
        retransmitted: bits & (1 << 26) != 0,
        timestamp,
        payload: payload[..meta.len as usize].to_vec(),
    }
}

/// libsrt's `CSndBuffer`, `CSndLossList` and the mirrored sender CUDT glue.
pub struct LibsrtSender {
    snd: NonNull<RawSnd>,
    profile: SenderProfile,
    payload: Vec<u8>,
}

impl LibsrtSender {
    /// A libsrt sender configured from `profile`.
    ///
    /// # Panics
    /// If the shim rejects the configuration.
    #[must_use]
    pub fn new(profile: SenderProfile) -> Self {
        let config = RawSndConfig {
            initial_seq: profile.initial_seq,
            flow_window: profile.flow_window,
            max_payload: profile.max_payload,
            latency_ms: profile.latency_ms,
            snd_drop_delay_ms: profile.libsrt_drop_delay_ms(),
            tlpktdrop: u8::from(profile.tlpktdrop),
            reserved: [0; 3],
        };
        let mut snd = ptr::null_mut();
        // SAFETY: `config` and `snd` are valid for the call; the shim writes
        // `snd` only on success.
        check(unsafe { srt_diff_snd_create(&config, &mut snd) }, "create");
        Self {
            snd: NonNull::new(snd).expect("srt_diff_snd_create returned a handle"),
            profile,
            payload: vec![0; profile.max_payload as usize],
        }
    }

    fn take_packet(&mut self, original: bool) -> Option<SentPacket> {
        let mut meta = RawSndPacket::default();
        let mut present = 0u8;
        // SAFETY: live handle, writable `meta`, payload buffer of
        // `max_payload` bytes and a valid out-pointer.
        let status = unsafe {
            if original {
                srt_diff_snd_take_original(
                    self.snd.as_ptr(),
                    &mut meta,
                    self.payload.as_mut_ptr(),
                    self.payload.len(),
                    &mut present,
                )
            } else {
                srt_diff_snd_retransmit(
                    self.snd.as_ptr(),
                    &mut meta,
                    self.payload.as_mut_ptr(),
                    self.payload.len(),
                    &mut present,
                )
            }
        };
        check(
            status,
            if original {
                "take_original"
            } else {
                "retransmit"
            },
        );
        (present != 0).then(|| normalize_packet(meta, &self.payload, self.profile.time_base_us))
    }
}

impl Drop for LibsrtSender {
    fn drop(&mut self) {
        // SAFETY: the handle came from srt_diff_snd_create and is destroyed once.
        unsafe { srt_diff_snd_destroy(self.snd.as_ptr()) }
    }
}

impl Sender for LibsrtSender {
    fn push(&mut self, payload: &[u8], ordered: bool, now_us: u64) -> Vec<SentPacket> {
        let mut count = 0u32;
        let mut next_seq = 0u32;
        // SAFETY: `payload` is valid for `payload.len()`, the handle is live
        // and the out-pointers are valid.
        check(
            unsafe {
                srt_diff_snd_push(
                    self.snd.as_ptr(),
                    payload.as_ptr(),
                    payload.len(),
                    u8::from(ordered),
                    micros(now_us),
                    &mut count,
                    &mut next_seq,
                )
            },
            "push",
        );
        let _ = next_seq;
        let mut packets = Vec::with_capacity(count as usize);
        for _ in 0..count {
            packets.push(
                self.take_packet(true)
                    .expect("push returned a block count whose blocks are readable"),
            );
        }
        packets
    }

    fn ack(&mut self, ack_seq: u32, advertised_free: Option<u32>) {
        // SAFETY: live handle and scalar arguments.
        check(
            unsafe {
                srt_diff_snd_ack(
                    self.snd.as_ptr(),
                    ack_seq,
                    u8::from(advertised_free.is_some()),
                    advertised_free.unwrap_or(0),
                )
            },
            "ack",
        );
    }

    fn nak(&mut self, ranges: &[SeqRange], _now_us: u64) -> NakOutcome {
        let raw: Vec<RawSndRange> = ranges
            .iter()
            .map(|range| RawSndRange {
                first: range.first,
                last: range.last,
            })
            .collect();
        let mut drops = vec![RawSndRange::default(); ranges.len()];
        let mut drop_count = 0u32;
        let capacity = u32::try_from(drops.len()).expect("NAK range count fits u32");
        // SAFETY: `raw` and `drops` are valid for their lengths and the handle
        // is live; the shim writes at most `capacity` drop ranges.
        let status = unsafe {
            srt_diff_snd_nak(
                self.snd.as_ptr(),
                raw.as_ptr(),
                raw.len(),
                drops.as_mut_ptr(),
                capacity,
                &mut drop_count,
            )
        };
        let dropped: Vec<SeqRange> = drops[..drop_count as usize]
            .iter()
            .map(|range| SeqRange {
                first: range.first,
                last: range.last,
            })
            .collect();
        if status == E_STATE {
            // libsrt commits valid prefix ranges (including DROPREQ output)
            // before rejecting on an invalid tail; preserve that observable
            // prefix in the outcome.
            return NakOutcome::Rejected { dropped };
        }
        if status == E_ARG {
            return NakOutcome::Rejected {
                dropped: Vec::new(),
            };
        }
        check(status, "nak");
        NakOutcome::Applied { dropped }
    }

    fn dropreq_submitted(&mut self) {
        // SAFETY: live handle.
        check(
            unsafe { srt_diff_snd_dropreq_submitted(self.snd.as_ptr()) },
            "dropreq_submitted",
        );
    }

    fn retire_drops(&mut self) {
        // SAFETY: live handle.
        check(
            unsafe { srt_diff_snd_retire(self.snd.as_ptr()) },
            "retire_drops",
        );
    }

    fn retransmit_all(&mut self, _now_us: u64) -> Vec<SentPacket> {
        let mut packets = Vec::new();
        while let Some(packet) = self.take_packet(false) {
            packets.push(packet);
        }
        packets
    }

    fn expire(&mut self, now_us: u64) -> SenderExpiry {
        let mut drop = RawSndDrop::default();
        // SAFETY: live handle and valid out-parameter.
        check(
            unsafe { srt_diff_snd_expire(self.snd.as_ptr(), micros(now_us), &mut drop) },
            "expire",
        );
        if drop.packets == 0 {
            return SenderExpiry::default();
        }
        SenderExpiry {
            ranges: vec![SeqRange {
                first: drop.first_seq,
                last: drop.last_seq,
            }],
            packets: drop.packets,
            bytes: u64::from(drop.bytes),
        }
    }

    fn snapshot(&self) -> SenderSnapshot {
        let mut state = RawSndState::default();
        // SAFETY: live handle and valid out-parameter.
        check(
            unsafe { srt_diff_snd_state(self.snd.as_ptr(), &mut state) },
            "state",
        );
        SenderSnapshot {
            oldest_unacked: state.base_seq,
            next_seq: state.next_seq,
            packets_in_buffer: state.packets_in_buffer,
            packets_in_loss_list: state.packets_in_loss_list,
            remaining_window: state.remaining_window,
            total_lost: state.total_lost,
            total_retransmits: state.total_retransmits,
            total_dropped: state.total_dropped,
            total_dropped_bytes: state.total_dropped_bytes,
        }
    }
}

#[cfg(all(test, libsrt_oracle))]
mod tests {
    use super::*;

    const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
    const MAX_MESSAGE_BLOCKS: usize = 65536;

    fn create(config: &RawSndConfig) -> NonNull<RawSnd> {
        let mut snd = ptr::null_mut();
        // SAFETY: valid config/out pointer; the shim creates the handle.
        check(unsafe { srt_diff_snd_create(config, &mut snd) }, "create");
        NonNull::new(snd).expect("created handle")
    }

    fn push_status(snd: NonNull<RawSnd>, data: &[u8], len: usize) -> i32 {
        let mut count = 0u32;
        let mut next_seq = 0u32;
        // SAFETY: the shim rejects oversized `len` before reading `data`;
        // scalar out-pointers are valid.
        unsafe {
            srt_diff_snd_push(
                snd.as_ptr(),
                data.as_ptr(),
                len,
                1,
                0,
                &mut count,
                &mut next_seq,
            )
        }
    }

    #[test]
    fn push_rejects_message_over_native_byte_cap_before_allocation() {
        let config = RawSndConfig {
            initial_seq: 0,
            flow_window: 4,
            max_payload: 8,
            latency_ms: 120,
            snd_drop_delay_ms: -1,
            tlpktdrop: 0,
            reserved: [0; 3],
        };
        let snd = create(&config);
        let payload = [0u8; 1];
        assert_eq!(push_status(snd, &payload, MAX_MESSAGE_BYTES + 1), E_ARG);
        // SAFETY: handle was created once above.
        unsafe { srt_diff_snd_destroy(snd.as_ptr()) };
    }

    #[test]
    fn push_rejects_message_over_native_block_cap_before_allocation() {
        let config = RawSndConfig {
            initial_seq: 0,
            flow_window: 4,
            max_payload: 1,
            latency_ms: 120,
            snd_drop_delay_ms: -1,
            tlpktdrop: 0,
            reserved: [0; 3],
        };
        let snd = create(&config);
        let payload = [0u8; 1];
        assert_eq!(push_status(snd, &payload, MAX_MESSAGE_BLOCKS + 1), E_ARG);
        // SAFETY: handle was created once above.
        unsafe { srt_diff_snd_destroy(snd.as_ptr()) };
    }

    #[test]
    fn create_rejects_initial_buffer_over_native_allocation_cap() {
        let config = RawSndConfig {
            initial_seq: 0,
            flow_window: 65536,
            max_payload: 65536,
            latency_ms: 120,
            snd_drop_delay_ms: -1,
            tlpktdrop: 0,
            reserved: [0; 3],
        };
        let mut snd = ptr::null_mut();
        // SAFETY: valid config/out pointers; the shim rejects the oversized
        // CSndBuffer allocation before constructing it.
        let status = unsafe { srt_diff_snd_create(&config, &mut snd) };
        assert_eq!(status, E_ARG);
        assert!(snd.is_null());
    }
}
