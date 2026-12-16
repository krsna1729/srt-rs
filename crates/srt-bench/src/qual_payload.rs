//! Diagnostic payload identity for the conservation experiment.
//!
//! The end-of-run deficit cannot be attributed while the receiver counts every
//! DATA payload the same way: a missing payload, a fence payload, and a
//! retransmitted copy are indistinguishable from counts alone. This module gives
//! the harness payloads a small header so the receiver can tell measured DATA
//! from the diagnostic fence, and can track *which* source ticks arrived rather
//! than only how many.
//!
//! Layout, in the first [`HEADER_LEN`] bytes of a normal SRT payload:
//!
//! ```text
//! byte  0..4   magic   MEASURED_MAGIC or FENCE_MAGIC
//! byte  4..8   id      tick id (measured) or final tick id (fence)
//! byte  8..    filler  zeroes, so the payload length is unchanged
//! ```
//!
//! The payload stays exactly as long as the measured workload's, so framing,
//! pacing and MTU behaviour are untouched; only the first eight bytes differ.
//! Bytes with no recognised magic are [`PayloadKind::Foreign`] and are ignored by
//! the diagnostic accounting, so a stream carrying anything else cannot silently
//! inflate a missing-tick count.
//!
//! Connection identity already identifies the peer, so the payload carries no
//! `peer_id`: duplicating it in every payload would be bytes the wire does not
//! need to answer the question.

use bytes::Bytes;
use srt_proto::{ConnectionEvent, ReceivedPayload};
use srt_transport::advanced::admission::LogicalPeerId;
use std::collections::HashMap;

/// Magic for a measured workload payload.
pub const MEASURED_MAGIC: u32 = 0x514D_3031; // "QM01"
/// Magic for a diagnostic fence payload.
pub const FENCE_MAGIC: u32 = 0x5146_3031; // "QF01"
/// Header size in bytes.
pub const HEADER_LEN: usize = 8;
/// Maximum diagnostic window size in ticks. `TickSet` allocates one bit per
/// tick per connection, so the CLI refuses larger offers before any allocation
/// and `DiagStats` never silently truncates an expected count to `u32`.
pub const MAX_DIAG_EXPECTED_TICKS: u64 = 1_000_000;

/// What a payload is, as far as the diagnostic accounting is concerned.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PayloadKind {
    /// Measured workload payload carrying its source tick id.
    Measured { tick: u32 },
    /// Diagnostic fence carrying the last measured tick id for that peer.
    Fence { final_tick: u32 },
    /// No recognised magic: not part of the diagnostic experiment.
    Foreign,
}

/// One measured payload of `len` bytes, tagged with its source tick.
///
/// One allocation per tick; the same `Bytes` is then shared across every
/// destination, which is what the sender has always done -- the change is that
/// the shared payload now identifies its tick.
pub fn measured_payload(len: usize, tick: u32) -> Bytes {
    assert!(
        len >= HEADER_LEN,
        "a diagnostic payload must have room for the header: len={len} < {HEADER_LEN}"
    );
    let mut buffer = vec![0u8; len];
    buffer[..4].copy_from_slice(&MEASURED_MAGIC.to_be_bytes());
    buffer[4..8].copy_from_slice(&tick.to_be_bytes());
    Bytes::from(buffer)
}

/// One fence payload of `len` bytes, tagged with the last measured tick.
pub fn fence_payload(len: usize, final_tick: u32) -> Bytes {
    assert!(
        len >= HEADER_LEN,
        "a diagnostic payload must have room for the header: len={len} < {HEADER_LEN}"
    );
    let mut buffer = vec![0u8; len];
    buffer[..4].copy_from_slice(&FENCE_MAGIC.to_be_bytes());
    buffer[4..8].copy_from_slice(&final_tick.to_be_bytes());
    Bytes::from(buffer)
}

/// Classify a received payload.
pub fn classify(payload: &[u8]) -> PayloadKind {
    if payload.len() < HEADER_LEN {
        return PayloadKind::Foreign;
    }
    let magic = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let id = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    match magic {
        MEASURED_MAGIC => PayloadKind::Measured { tick: id },
        FENCE_MAGIC => PayloadKind::Fence { final_tick: id },
        _ => PayloadKind::Foreign,
    }
}

/// Which measured ticks arrived, over a window with a known tick count.
///
/// Fixed capacity, allocated once per connection from the run's expected tick
/// count: the diagnostic must not itself become an unbounded structure, and it
/// must not allocate per received payload.
#[derive(Debug, Clone)]
pub struct TickSet {
    bits: Vec<u64>,
    expected: u32,
    received: u32,
    duplicates: u32,
}

impl TickSet {
    /// Capacity for ticks `0..expected`, rejecting an allocation bound before
    /// touching the heap.
    pub fn try_new(expected_ticks: u64) -> Result<Self, String> {
        if expected_ticks > MAX_DIAG_EXPECTED_TICKS {
            return Err(format!(
                "diagnostic expected ticks {expected_ticks} exceeds maximum \
                 {MAX_DIAG_EXPECTED_TICKS}"
            ));
        }
        let expected = u32::try_from(expected_ticks)
            .map_err(|_| "diagnostic expected ticks exceed u32".to_string())?;
        let words = usize::try_from(expected_ticks / 64 + 1)
            .map_err(|_| "diagnostic tick bitmap size exceeds usize".to_string())?;
        Ok(Self {
            bits: vec![0u64; words],
            expected,
            received: 0,
            duplicates: 0,
        })
    }

    /// Capacity for ticks `0..expected`.
    ///
    /// Panics when `expected` exceeds [`MAX_DIAG_EXPECTED_TICKS`]; callers that
    /// accept untrusted input must use [`Self::try_new`].
    pub fn new(expected: u32) -> Self {
        Self::try_new(u64::from(expected))
            .expect("diagnostic expected tick count must be within bounds")
    }

    /// Record a received tick. Returns false for a tick outside the window or a
    /// duplicate, which are counted rather than trusted.
    pub fn insert(&mut self, tick: u32) -> bool {
        if tick >= self.expected {
            return false;
        }
        let (word, bit) = (tick as usize / 64, tick as usize % 64);
        let mask = 1u64 << bit;
        if self.bits[word] & mask != 0 {
            self.duplicates += 1;
            return false;
        }
        self.bits[word] |= mask;
        self.received += 1;
        true
    }

    /// Ticks that have not arrived, as compact inclusive ranges.
    pub fn missing_ranges(&self) -> Vec<(u32, u32)> {
        let mut ranges = Vec::new();
        let mut start: Option<u32> = None;
        for tick in 0..self.expected {
            let present = self.bits[tick as usize / 64] & (1u64 << (tick % 64)) != 0;
            match (present, start) {
                (false, None) => start = Some(tick),
                (true, Some(from)) => {
                    ranges.push((from, tick - 1));
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(from) = start {
            ranges.push((from, self.expected - 1));
        }
        ranges
    }

    pub fn received(&self) -> u32 {
        self.received
    }

    pub fn duplicates(&self) -> u32 {
        self.duplicates
    }

    pub fn expected(&self) -> u32 {
        self.expected
    }

    pub fn missing(&self) -> u32 {
        self.expected - self.received
    }

    /// Whether the missing ticks form one contiguous suffix ending at the last
    /// tick of the window -- the shape a truncated tail produces, as opposed to
    /// scatter, which a mid-stream hole produces. Counts cannot distinguish them,
    /// which is the whole reason this exists.
    pub fn missing_is_suffix(&self) -> bool {
        match self.missing_ranges().last() {
            Some((from, to)) => *to == self.expected - 1 && *from == self.received_of_suffix(),
            None => true,
        }
    }

    fn received_of_suffix(&self) -> u32 {
        // First missing tick of the trailing range equals the count of received
        // ticks when the missing set is exactly that suffix.
        self.received
    }

    /// Render ranges as `a-b,c-d` for a single-line artifact field.
    pub fn missing_ranges_text(&self) -> String {
        if self.missing_ranges().is_empty() {
            return "none".to_string();
        }
        self.missing_ranges()
            .iter()
            .map(|(from, to)| {
                if from == to {
                    from.to_string()
                } else {
                    format!("{from}-{to}")
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// Per-connection diagnostic state for the conservation experiment.
///
/// Created only when the run is configured for it, so a canonical capacity run
/// keeps the original payload allocation and accounting untouched.
#[derive(Debug, Clone)]
pub struct DiagStats {
    ticks: TickSet,
    pub fences_seen: u64,
    /// Measured payloads the receiver had confirmed when the fence arrived.
    pub data_at_fence: u64,
    /// Measured ticks still missing at that instant.
    pub missing_at_fence: u64,
    /// Compact rendering of the missing set, for the retained log.
    pub missing_ranges_at_fence: String,
    /// Measured ticks still missing once the post-fence period has elapsed.
    pub missing_final: u64,
    pub missing_ranges_final: String,
    /// Whether the final missing set is a trailing suffix rather than scatter.
    pub missing_is_suffix: bool,
}

impl DiagStats {
    /// Construct state after validating the expected tick bound. This is the
    /// fallible entry point for CLI-derived counts.
    pub fn try_new(expected_ticks: u64) -> Result<Self, String> {
        let ticks = TickSet::try_new(expected_ticks)?;
        Ok(Self {
            ticks,
            fences_seen: 0,
            data_at_fence: 0,
            missing_at_fence: 0,
            missing_ranges_at_fence: String::new(),
            missing_final: 0,
            missing_ranges_final: String::new(),
            missing_is_suffix: false,
        })
    }

    /// Construct state for an already-validated expected tick count.
    ///
    /// Never clamps: an out-of-range count panics rather than allocating a
    /// silently different window.
    pub fn new(expected_ticks: u64) -> Self {
        Self::try_new(expected_ticks).expect("diagnostic expected tick count must be within bounds")
    }

    /// Record a measured payload. Returns true on first observation of the tick,
    /// which is the only case that counts toward the measured application count;
    /// a repeat is a benchmark-level duplicate, counted separately from the
    /// protocol's own duplicate accounting in `receiver_stats()`.
    pub fn note_measured(&mut self, tick: u32) -> bool {
        self.ticks.insert(tick)
    }

    /// Record fence observation. Only the first fence per connection snapshots
    /// the state, so a repeated fence cannot move the observation point. The
    /// measured count is read from this connection's own tick set, never from
    /// a caller's raw datagram/event counter.
    pub fn note_fence(&mut self) -> bool {
        if self.fences_seen > 0 {
            self.fences_seen += 1;
            return false;
        }
        self.fences_seen = 1;
        self.data_at_fence = self.measured_received();
        self.missing_at_fence = u64::from(self.ticks.missing());
        self.missing_ranges_at_fence = self.ticks.missing_ranges_text();
        true
    }

    /// Close the diagnostic once the post-fence period has elapsed.
    pub fn finish(&mut self) {
        self.missing_final = u64::from(self.ticks.missing());
        self.missing_ranges_final = self.ticks.missing_ranges_text();
        self.missing_is_suffix = self.ticks.missing_is_suffix();
    }

    pub fn measured_received(&self) -> u64 {
        u64::from(self.ticks.received())
    }

    pub fn duplicate_payloads(&self) -> u64 {
        u64::from(self.ticks.duplicates())
    }

    pub fn expected(&self) -> u64 {
        u64::from(self.ticks.expected())
    }
}

/// Classify a reassembled application payload without flattening its chunks.
///
/// A single-packet message is classified from its first borrowed chunk. A
/// segmented payload whose header crosses a chunk boundary copies only the
/// fixed [`HEADER_LEN`] bytes into a stack buffer; no allocation happens on
/// the receive path.
pub fn classify_received(payload: &ReceivedPayload) -> PayloadKind {
    let mut header = [0u8; HEADER_LEN];
    let mut copied = 0usize;
    for chunk in payload.chunks() {
        if copied == 0 && chunk.len() >= HEADER_LEN {
            return classify(&chunk[..]);
        }
        let count = chunk.len().min(HEADER_LEN - copied);
        header[copied..copied + count].copy_from_slice(&chunk[..count]);
        copied += count;
        if copied == HEADER_LEN {
            break;
        }
    }
    if copied < HEADER_LEN {
        PayloadKind::Foreign
    } else {
        classify(&header)
    }
}

/// Fold one received application payload into the diagnostic accounting.
///
/// Returns the number of measured application events this payload contributes
/// (0 or 1) for diagnostic callers/tests. Runtime accounting must add its
/// canonical event count separately: it never uses this return value as
/// `data_events`, since fences and repeated ticks still occupy canonical
/// receive slots. When diagnostics are disabled this returns without touching
/// the payload at all.
pub fn note_received_payload(payload: &ReceivedPayload, diag: &mut Option<DiagStats>) -> u64 {
    let Some(d) = diag.as_mut() else {
        return 1;
    };
    match classify_received(payload) {
        // Counted on first observation only; a repeat is a benchmark-level
        // duplicate, a different layer from the protocol's own duplicate
        // counter in `receiver_stats()`.
        PayloadKind::Measured { tick } => u64::from(d.note_measured(tick)),
        PayloadKind::Fence { .. } => {
            d.note_fence();
            0
        }
        PayloadKind::Foreign => 1,
    }
}

/// Apply a finished diagnostic to a connection's row and emit its retained
/// per-connection summary once.
pub(crate) fn finish_diag_stats(diag: &mut Option<DiagStats>, stats: &mut crate::ConnStats) {
    let Some(d) = diag.as_mut() else {
        return;
    };
    d.finish();
    stats.diag_active = true;
    stats.diag_expected_ticks = d.expected();
    stats.diag_fences_seen = d.fences_seen;
    stats.diag_data_at_fence = d.data_at_fence;
    stats.diag_missing_at_fence = d.missing_at_fence;
    stats.diag_missing_final = d.missing_final;
    stats.diag_missing_is_suffix = d.missing_is_suffix;
    stats.diag_duplicate_payloads = d.duplicate_payloads();
    eprintln!(
        "[diag] measured_received={} expected={} fence_seen={} data_at_fence={} \
         missing_at_fence={} at_fence=[{}] missing_final={} final=[{}] suffix={} dup_payloads={}",
        d.measured_received(),
        d.expected(),
        d.fences_seen,
        d.data_at_fence,
        d.missing_at_fence,
        d.missing_ranges_at_fence,
        d.missing_final,
        d.missing_ranges_final,
        d.missing_is_suffix,
        d.duplicate_payloads(),
    );
}

/// Per-peer diagnostic state owned by a listener while a peer is live.
///
/// This state is diagnostic-only: canonical `data_events` accounting remains
/// owned by each runtime path and is never overwritten from here.
#[derive(Debug)]
pub(crate) struct PeerDiagnostics {
    pub(crate) stats: DiagStats,
}

impl PeerDiagnostics {
    pub(crate) fn new(expected_ticks: u64) -> Self {
        Self {
            stats: DiagStats::new(expected_ticks),
        }
    }

    pub(crate) fn note_event(&mut self, event: &ConnectionEvent) {
        let ConnectionEvent::DataReceived { payload, .. } = event else {
            return;
        };
        match classify_received(payload) {
            PayloadKind::Measured { tick } => {
                self.stats.note_measured(tick);
            }
            PayloadKind::Fence { .. } => {
                self.stats.note_fence();
            }
            PayloadKind::Foreign => {}
        }
    }
}

/// Per-listener diagnostic map for shared ingress tables.
///
/// Entries are created lazily on the first delivered payload for a logical
/// peer, removed when the runtime promotes/removes that peer (carrying the
/// state through handoff), and consumed by `finish_into` when the row is
/// finalized. Internal transport retirements are reported by
/// `PeerTable::take_retired_logical_peers_for_bench` and drained at every
/// runtime loop iteration; the final collection pass also drains any retired
/// ids before rows are finalized and drops unmatched leftovers, so retired
/// state cannot accumulate across churn.
#[derive(Debug, Default)]
pub(crate) struct ListenerDiagnostics<K = LogicalPeerId> {
    expected_ticks: Option<u64>,
    peers: HashMap<K, PeerDiagnostics>,
}

impl<K: std::hash::Hash + Eq> ListenerDiagnostics<K> {
    pub(crate) fn new(expected_ticks: Option<u64>) -> Self {
        if let Some(expected_ticks) = expected_ticks {
            assert!(
                expected_ticks <= MAX_DIAG_EXPECTED_TICKS,
                "diagnostic expected tick count must be within bounds"
            );
        }
        Self {
            expected_ticks,
            peers: HashMap::new(),
        }
    }

    pub(crate) fn note_event(&mut self, key: K, event: &ConnectionEvent) {
        let Some(expected_ticks) = self.expected_ticks else {
            return;
        };
        if !matches!(event, ConnectionEvent::DataReceived { .. }) {
            return;
        }
        self.peers
            .entry(key)
            .or_insert_with(|| PeerDiagnostics::new(expected_ticks))
            .note_event(event);
    }

    /// Drop a peer's live state as it leaves the table (promotion/removal),
    /// returning it so a handoff destination can continue the same tick set.
    pub(crate) fn remove(&mut self, key: &K) -> Option<PeerDiagnostics> {
        self.peers.remove(key)
    }

    /// Drop every remaining entry. Called after all live rows have been
    /// finalized so retired/unmatched state cannot outlive the collection
    /// pass.
    pub(crate) fn clear(&mut self) {
        self.peers.clear();
    }

    /// Finalize one row's diagnostic state into its `diag_*` fields. Canonical
    /// `data_events` accounting is left exactly as the runtime produced it.
    pub(crate) fn finish_into(&mut self, key: &K, stats: &mut crate::ConnStats) {
        let Some(expected_ticks) = self.expected_ticks else {
            return;
        };
        let diag = match self.peers.remove(key) {
            Some(tracked) => tracked.stats,
            None => DiagStats::new(expected_ticks),
        };
        let mut diag = Some(diag);
        finish_diag_stats(&mut diag, stats);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.peers.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_payload_roundtrips_and_keeps_its_length() {
        let payload = measured_payload(1316, 42);
        assert_eq!(payload.len(), 1316, "length must not change");
        assert_eq!(classify(&payload), PayloadKind::Measured { tick: 42 });
    }

    #[test]
    fn fence_payload_roundtrips_and_keeps_its_length() {
        let payload = fence_payload(1316, 45_591);
        assert_eq!(payload.len(), 1316);
        assert_eq!(
            classify(&payload),
            PayloadKind::Fence { final_tick: 45_591 }
        );
    }

    #[test]
    fn measured_and_fence_are_distinguishable_at_the_maximum_tick() {
        assert_ne!(
            classify(&measured_payload(16, u32::MAX)),
            classify(&fence_payload(16, u32::MAX))
        );
    }

    #[test]
    fn payloads_without_the_magic_are_foreign() {
        assert_eq!(classify(&[0u8; 64]), PayloadKind::Foreign);
        assert_eq!(classify(b"not a diagnostic payload"), PayloadKind::Foreign);
    }

    #[test]
    #[should_panic(expected = "must have room for the header")]
    fn constructing_a_payload_smaller_than_the_header_is_refused() {
        // Silent resizing would break the "payload length unchanged" contract the
        // framing and pacing comparison depends on.
        let _ = measured_payload(4, 0);
    }

    #[test]
    fn payloads_shorter_than_the_header_are_foreign() {
        assert_eq!(classify(&[]), PayloadKind::Foreign);
        assert_eq!(classify(&[0x51, 0x4D]), PayloadKind::Foreign);
    }

    #[test]
    fn a_tick_arriving_twice_is_counted_once() {
        let mut set = TickSet::new(100);
        assert!(set.insert(7));
        assert!(!set.insert(7), "a duplicate is not a new tick");
        assert_eq!(set.received(), 1);
        assert_eq!(set.duplicates(), 1);
    }

    #[test]
    fn ticks_outside_the_window_are_rejected_not_counted() {
        let mut set = TickSet::new(10);
        assert!(!set.insert(10));
        assert_eq!(set.received(), 0);
        assert_eq!(set.duplicates(), 0);
    }

    #[test]
    fn missing_ranges_are_compact_and_exact() {
        let mut set = TickSet::new(20);
        for tick in 0..20 {
            if !(5..=9).contains(&tick) {
                set.insert(tick);
            }
        }
        assert_eq!(set.missing_ranges(), vec![(5, 9)]);
        assert_eq!(set.missing_ranges_text(), "5-9");
        assert_eq!(set.missing(), 5);
        assert!(!set.missing_is_suffix(), "a middle hole is not a suffix");
    }

    #[test]
    fn a_truncated_tail_is_recognised_as_a_suffix() {
        let mut set = TickSet::new(20);
        for tick in 0..15 {
            set.insert(tick);
        }
        assert_eq!(set.missing_ranges(), vec![(15, 19)]);
        assert!(set.missing_is_suffix(), "15-19 is the trailing suffix");
    }

    #[test]
    fn scatter_is_not_mistaken_for_a_suffix() {
        let mut set = TickSet::new(20);
        for tick in 0..20 {
            if !matches!(tick, 3 | 11 | 19) {
                set.insert(tick);
            }
        }
        assert_eq!(set.missing_ranges(), vec![(3, 3), (11, 11), (19, 19)]);
        assert!(
            !set.missing_is_suffix(),
            "scattered gaps must not read as a truncated tail"
        );
    }

    #[test]
    fn a_complete_window_has_no_missing_ranges() {
        let mut set = TickSet::new(8);
        for tick in 0..8 {
            set.insert(tick);
        }
        assert_eq!(set.missing(), 0);
        assert_eq!(set.missing_ranges_text(), "none");
        assert!(set.missing_is_suffix());
    }

    /// The fence snapshot must be taken once, at the first fence, and must not
    /// move if the peer repeats it.
    #[test]
    fn the_fence_snapshot_is_taken_once_and_does_not_move() {
        let mut diag = DiagStats::new(10);
        for tick in 0..7 {
            diag.note_measured(tick);
        }
        assert!(diag.note_fence(), "first fence snapshots");
        assert_eq!(diag.data_at_fence, 7);
        assert_eq!(diag.missing_at_fence, 3);
        assert_eq!(diag.missing_ranges_at_fence, "7-9");
        // A late arrival before the second fence must not rewrite the snapshot.
        diag.note_measured(7);
        assert!(!diag.note_fence(), "a repeated fence does not re-snapshot");
        assert_eq!(diag.fences_seen, 2);
        assert_eq!(diag.data_at_fence, 7, "snapshot is from the first fence");
        assert_eq!(diag.missing_at_fence, 3);
    }

    /// After the post-fence period the final state is what decides whether the
    /// deficit was recovered by later sequence progress.
    #[test]
    fn finish_records_recovery_since_the_fence() {
        let mut diag = DiagStats::new(10);
        for tick in 0..7 {
            diag.note_measured(tick);
        }
        diag.note_fence();
        // The fence's later sequence progress exposes the tail and it recovers.
        for tick in 7..10 {
            diag.note_measured(tick);
        }
        diag.finish();
        assert_eq!(diag.missing_at_fence, 3);
        assert_eq!(diag.missing_final, 0, "recovered after the fence");
        assert!(diag.missing_is_suffix);
        assert_eq!(diag.duplicate_payloads(), 0);
    }

    #[test]
    fn duplicate_measured_payloads_are_counted_separately_from_arrivals() {
        let mut diag = DiagStats::new(4);
        assert!(diag.note_measured(1));
        assert!(!diag.note_measured(1));
        assert_eq!(diag.measured_received(), 1, "counts on first observation");
        assert_eq!(diag.duplicate_payloads(), 1);
    }

    #[test]
    fn classify_received_handles_measured_fence_and_foreign_payloads() {
        let measured = ReceivedPayload::from(measured_payload(64, 17));
        assert_eq!(
            classify_received(&measured),
            PayloadKind::Measured { tick: 17 }
        );
        let fence = ReceivedPayload::from(fence_payload(64, 9));
        assert_eq!(
            classify_received(&fence),
            PayloadKind::Fence { final_tick: 9 }
        );
        let short = ReceivedPayload::from(Bytes::from_static(b"short"));
        assert_eq!(classify_received(&short), PayloadKind::Foreign);
        let foreign = ReceivedPayload::from(Bytes::from_static(&[0x42; 64]));
        assert_eq!(classify_received(&foreign), PayloadKind::Foreign);
    }

    #[test]
    fn note_received_payload_counts_measured_first_observations_and_excludes_fences() {
        let mut diag = Some(DiagStats::new(4));
        let measured = ReceivedPayload::from(measured_payload(64, 1));
        assert_eq!(note_received_payload(&measured, &mut diag), 1);
        assert_eq!(note_received_payload(&measured, &mut diag), 0);
        let fence = ReceivedPayload::from(fence_payload(64, 3));
        assert_eq!(note_received_payload(&fence, &mut diag), 0);
        let foreign = ReceivedPayload::from(Bytes::from_static(&[0x42; 64]));
        assert_eq!(note_received_payload(&foreign, &mut diag), 1);
        assert_eq!(diag.as_ref().unwrap().fences_seen, 1);
        assert_eq!(diag.as_ref().unwrap().duplicate_payloads(), 1);
        assert_eq!(diag.as_ref().unwrap().data_at_fence, 1);
        assert_eq!(diag.as_ref().unwrap().missing_at_fence, 3);
    }

    #[test]
    fn listener_diagnostics_propagate_and_merge_per_logical_peer() {
        let mut diagnostics = ListenerDiagnostics::<u64>::new(Some(4));
        let event = ConnectionEvent::DataReceived {
            payload: ReceivedPayload::from(measured_payload(64, 0)),
            sequence_number: 0,
            message_number: 0,
            timestamp: 0,
            source_time: srt_proto::Timestamp::from_micros(0),
            packet_count: 1,
        };
        diagnostics.note_event(1, &event);
        diagnostics.note_event(1, &event);
        diagnostics.note_event(2, &event);
        let mut a = crate::ConnStats {
            data_events: 99,
            ..Default::default()
        };
        let mut b = crate::ConnStats {
            data_events: 99,
            ..Default::default()
        };
        diagnostics.finish_into(&1, &mut a);
        diagnostics.finish_into(&2, &mut b);
        assert_eq!(diagnostics.len(), 0, "entries are consumed on finish");
        assert_eq!(
            a.data_events, 99,
            "canonical data_events must not be overwritten by diagnostics"
        );
        assert!(a.diag_active);
        assert_eq!(a.diag_expected_ticks, 4);
        assert_eq!(a.diag_duplicate_payloads, 1);
        assert_eq!(a.diag_missing_final, 3);
        assert_eq!(b.data_events, 99);
        assert_eq!(b.diag_missing_final, 3);
        let mut agg = crate::Aggregate::new(crate::tests::config());
        agg.add(a);
        agg.add(b);
        assert_eq!(agg.diag_connections, 2);
        assert_eq!(agg.diag_expected_ticks, 8);
        assert_eq!(agg.diag_missing_final, 6);
    }

    #[test]
    fn non_diagnostic_payloads_use_the_constant_passthrough() {
        let mut diag = None;
        let fence = ReceivedPayload::from(fence_payload(64, 3));
        let measured = ReceivedPayload::from(measured_payload(64, 1));
        let foreign = ReceivedPayload::from(Bytes::from_static(&[0x42; 64]));
        assert_eq!(note_received_payload(&fence, &mut diag), 1);
        assert_eq!(note_received_payload(&measured, &mut diag), 1);
        assert_eq!(note_received_payload(&foreign, &mut diag), 1);
        assert!(diag.is_none());
    }

    #[test]
    fn clear_drops_unmatched_retired_diagnostics() {
        let mut diagnostics = ListenerDiagnostics::<u64>::new(Some(4));
        let event = ConnectionEvent::DataReceived {
            payload: ReceivedPayload::from(measured_payload(64, 0)),
            sequence_number: 0,
            message_number: 0,
            timestamp: 0,
            source_time: srt_proto::Timestamp::from_micros(0),
            packet_count: 1,
        };
        diagnostics.note_event(99, &event);
        diagnostics.clear();
        assert!(
            diagnostics.remove(&99).is_none(),
            "a peer that retired without a stats row must not outlive collection"
        );
    }

    #[test]
    fn expected_tick_bounds_reject_before_allocating() {
        assert!(TickSet::try_new(MAX_DIAG_EXPECTED_TICKS + 1).is_err());
        assert!(DiagStats::try_new(MAX_DIAG_EXPECTED_TICKS + 1).is_err());
        assert!(TickSet::try_new(4).is_ok());
        assert!(DiagStats::try_new(4).is_ok());
    }

    #[test]
    fn listener_diagnostics_handoff_preserves_observed_ticks() {
        let mut diagnostics = ListenerDiagnostics::<u64>::new(Some(4));
        let event = ConnectionEvent::DataReceived {
            payload: ReceivedPayload::from(measured_payload(64, 0)),
            sequence_number: 0,
            message_number: 0,
            timestamp: 0,
            source_time: srt_proto::Timestamp::from_micros(0),
            packet_count: 1,
        };
        diagnostics.note_event(7, &event);
        let handed_off = diagnostics
            .remove(&7)
            .expect("observed state travels through handoff");
        assert_eq!(diagnostics.len(), 0);
        let mut stats = crate::ConnStats {
            data_events: 42,
            ..Default::default()
        };
        let mut diag = Some(handed_off.stats);
        finish_diag_stats(&mut diag, &mut stats);
        assert_eq!(stats.data_events, 42);
        assert_eq!(stats.diag_expected_ticks, 4);
        assert_eq!(stats.diag_missing_final, 3);
    }

    #[test]
    fn listener_diagnostics_remove_drops_live_state() {
        let mut diagnostics = ListenerDiagnostics::<u64>::new(Some(4));
        let event = ConnectionEvent::DataReceived {
            payload: ReceivedPayload::from(measured_payload(64, 0)),
            sequence_number: 0,
            message_number: 0,
            timestamp: 0,
            source_time: srt_proto::Timestamp::from_micros(0),
            packet_count: 1,
        };
        diagnostics.note_event(7, &event);
        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics.remove(&7).is_some());
        assert_eq!(diagnostics.len(), 0);
    }

    #[test]
    fn single_tick_gaps_render_as_one_number() {
        let mut set = TickSet::new(6);
        for tick in [0u32, 1, 3, 4] {
            set.insert(tick);
        }
        assert_eq!(set.missing_ranges_text(), "2,5");
    }
}
