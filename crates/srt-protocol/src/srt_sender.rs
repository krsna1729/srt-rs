//! SRT send buffer.
//!
//! Manages holding sent packets and retransmitting them.
//!
//! ## Features
//!
//! - Buffering sent packets (retained until ACKed)
//! - Retransmit queue management via NAK
//! - Buffer release via ACK
//! - Send window management

use std::collections::{BTreeSet, VecDeque};

use crate::sender_packet_window::SenderPacketWindow;

use bytes::Bytes;

use crate::crypto_impl::{KeyFlag, TxCryptoStamp};
use crate::sender_rto::{INITIAL_RTT_VAR_MICROS, INITIAL_SRTT_MICROS, RtoArm, SenderRto};
use crate::srt_handshake::MAX_FLOW_WINDOW;
use crate::srt_packet::{DataHeader, PacketPosition, SRT_HEADER_SIZE, sequence_less_than};
use crate::srt_receiver::LossRange;
use crate::time::Timestamp;

const SEQUENCE_MASK: u32 = 0x7FFF_FFFF;
/// Stale retransmission-list entries above which a compaction pass starts.
const STALE_RETRANSMIT_COMPACT_THRESHOLD: usize = 1_024;
/// Retransmission-list entries one cumulative ACK or TLPKTDROP tick checks
/// for staleness (see [`RetransmitList`]).
pub(crate) const STALE_RETRANSMITS_CHECKED_PER_CALL: usize = 256;
/// Retransmission-list entries checked for each entry pushed while a
/// compaction pass runs: one pays for the entry itself, the other moves the
/// pass on, so it reaches the end however fast a peer's NAKs push.
pub(crate) const STALE_RETRANSMITS_CHECKED_PER_PUSH: usize = 2;
/// Retransmission-list entries one `pop_retransmit` call may inspect.
pub(crate) const MAX_STALE_RETRANSMITS_SKIPPED_PER_POP: usize = 64;
/// Pacing slots a retransmission may repay from the past (see
/// `SenderBuffer::record_retransmit_send_time`): one connection visit's
/// worth of retransmissions (`MAX_RETRANSMITS_PER_VISIT`).
const RETRANSMIT_PACING_BURST: u64 = 32;
/// Shortest hold-back for a loss report naming a recent retransmission (see
/// `SenderBuffer::retransmit_suppression_micros`): libsrt's minimum NAK
/// period (`LiveCC` `m_iMinNakInterval_us`, congctl.cpp:87), which a peer's
/// RTT reports cannot lower.
const MIN_RETRANSMIT_SUPPRESSION_MICROS: u64 = 20_000;

/// Largest DATA message number (26 bits).
const MESSAGE_NUMBER_MAX: u32 = 0x03FF_FFFF;

/// The message number after `current`. Normal messages roll
/// `MESSAGE_NUMBER_MAX` -> 1, as libsrt's `MsgNo` domain does (minimum 1,
/// packet.h:184, buffer_snd.cpp:234): zero is the packet-filter control
/// identity.
const fn next_message_number(current: u32) -> u32 {
    if current >= MESSAGE_NUMBER_MAX {
        1
    } else {
        current + 1
    }
}

/// Upper bound on repeated-DROPREQ responses to one peer loss report.
///
/// A NAK can name a whole window, and every name inside a dropped message
/// maps to one DROPREQ; without a ceiling a single datagram could be
/// amplified into thousands of control datagrams. Capping is safe because a
/// DROPREQ is idempotent: a peer that still needs one NAKs again.
pub(crate) const MAX_DROPREQ_PER_NAK: usize = 16;

/// Positions of peer loss reports one visit validates or queues for
/// retransmission. A NAK can name the whole negotiated window (up to
/// `MAX_FLOW_WINDOW`), which costs milliseconds of one Owner callback when
/// done at once; a larger report continues on later visits.
pub const MAX_NAK_POSITIONS_PER_VISIT: u32 = 4_096;
/// Pages of 64 acknowledged packets one visit drops. A cumulative ACK of a
/// full window (65,536 packets) spent about 12 ms freeing payloads in one
/// callback; it now detaches whole pages at once and drops them here.
const MAX_ACKED_PAGES_RELEASED_PER_VISIT: usize = 4;

/// "No configured limit" default max bandwidth, matching libsrt's own
/// `BW_INFINITE` (`srtcore/common.h`): 1 Gbps expressed in bytes/sec. Live
/// mode always paces off *some* bandwidth figure -- there is no "pacing
/// disabled" state in real SRT live mode, just a very generous default.
pub const DEFAULT_MAX_BANDWIDTH_BYTES_PER_SEC: u64 = 1_000_000_000 / 8;

/// Optimistic initial payload-size estimate for the pacing average, before
/// any real packets have been sent -- matches libsrt's `LiveCC` constructor
/// initializing `m_zSndAvgPayloadSize` to `maxPayloadSize()` (1500 MTU - 44
/// bytes IP/UDP/SRT overhead = 1456) rather than 0, so the first computed
/// pacing period isn't artificially tiny.
const INITIAL_AVG_PAYLOAD_SIZE_BYTES: f64 = 1456.0;

/// IIR averaging window for the payload-size estimate feeding the pacing
/// formula, matching libsrt's `avg_iir<128>` (`srtcore/congctl.cpp`,
/// `srtcore/utilities.h`): `avg = (avg * (LEN - 1) + new) / LEN`.
const AVG_PAYLOAD_SIZE_IIR_LEN: f64 = 128.0;

/// Retained sent-packet entry.
///
/// Strips fields that are redundant with the BTreeMap key (`sequence_number`)
/// or connection-wide state (`dest_socket_id`), and fields that are constant
/// in the buffer (`encryption_flag` = 0, `retransmitted` = false).
/// Saves 16 bytes per retained packet vs storing a full `DataPacket`.
#[derive(Debug, Clone)]
struct SentPacket {
    position: PacketPosition,
    order_flag: bool,
    message_number: u32,
    timestamp: u32,
    payload: Bytes,
    sent_time: Timestamp,
    retransmit_count: u32,
    /// When this packet was last retransmitted, in microseconds after
    /// `sent_time`; meaningful only once `retransmit_count` is nonzero.
    /// Saturates, which only ever makes a retransmission look older (so a
    /// later NAK re-sends rather than being held back). Sits in what was
    /// padding, so the entry does not grow.
    retransmitted_at: u32,
    /// The cryptographic reservation this packet's FIRST transmission used.
    ///
    /// Retransmission reproduces the first transmission's protected bytes
    /// when it reuses this stamp: same key generation, same sequence-derived
    /// counter, so the same ciphertext (and, under GCM, the same tag) comes
    /// out without retaining a second copy of the payload. That is what both
    /// references do -- libsrt stores the first transmission's key-flag bits
    /// with the block and re-reads the already-encrypted payload
    /// (`CSndBuffer::readData`, `core.cpp` `packLostData`), and Robotweax
    /// keeps the protected packet selected on first send. Released with the
    /// media on TLPKTDROP, because a tombstone is never transmitted again.
    crypto_stamp: Option<TxCryptoStamp>,
    /// Whether this entry is a TLPKTDROP tombstone: the message was given up
    /// as too late, so its media payload has been released and it must never
    /// be DATA-retransmitted. What remains is the identity a repeated NAK
    /// needs -- the sequence, the message number, and the surrounding
    /// tombstone run that regenerates DROPREQ -- until the cumulative ACK
    /// retires it, or `SenderBuffer::retire_notified_drops` once its
    /// DROPREQ is out.
    dropped: bool,
    /// Whether this packet's FIRST datagram has actually left the protocol for
    /// the transport.
    ///
    /// Retention in this buffer only means the packet was *accepted* by the
    /// sender (see `push_impl`); a datagram still waiting for TX capacity has
    /// not been transmitted at all. Only a submitted packet may be selected for
    /// a timeout retransmission, because retransmitting one that has never been
    /// sent would duplicate a transmission that is still pending, not repair a
    /// loss. Distinct from `sent_time`, which is the TLPKTDROP message age and
    /// is deliberately never rewritten by a retransmission.
    submitted: bool,
    /// Whether the DROPREQ covering this tombstone has actually left the
    /// protocol for the transport. Meaningless while `dropped` is false.
    ///
    /// A peer can only have learned of this drop once the DROPREQ that
    /// reports it actually reached the wire -- queuing it is not enough, for
    /// the same reason queuing DATA is not enough for `submitted`. This is
    /// the other half of what makes a position ACK-justified: see
    /// `SenderBuffer::justified_frontier`.
    drop_notified: bool,
    /// Whether this packet's latest retransmission is still waiting in the
    /// connection's output queue (S4): popped, not yet submitted. A loss
    /// report naming it is answered by that copy, so it is not queued
    /// again until the copy has gone out (`SenderBuffer::note_data_submitted`).
    retransmit_waiting: bool,
}

impl SentPacket {
    /// Record a retransmission at `now`.
    fn note_retransmitted(&mut self, now: Timestamp) {
        self.retransmit_count += 1;
        self.retransmitted_at = u32::try_from(now - self.sent_time).unwrap_or(u32::MAX);
        self.retransmit_waiting = true;
    }

    /// Whether this packet was retransmitted less than `interval`
    /// microseconds before `now`.
    fn retransmitted_within(&self, now: Timestamp, interval: u64) -> bool {
        self.retransmit_count != 0
            && now - (self.sent_time + u64::from(self.retransmitted_at)) < interval
    }
}

/// A message dropped by sender-side TLPKTDROP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedMessage {
    pub message_number: u32,
    pub first_seq: u32,
    pub last_seq: u32,
}

/// A peer loss report named a position this sender cannot corroborate: never
/// sent, already retired, or accepted but never actually submitted to the
/// wire. Carries no data -- see [`SenderBuffer::handle_nak_ranges`]'s doc
/// comment for exactly what triggers it and why the whole report is
/// rejected rather than just the offending position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidNak;

/// What became of a peer loss report on arrival; see
/// [`SenderBuffer::receive_nak`].
#[derive(Debug, PartialEq, Eq)]
pub enum NakReceipt {
    /// Validated and applied: the tombstoned messages to answer with DROPREQ.
    Applied(Vec<DroppedMessage>),
    /// Larger than one visit: queued, finished by [`SenderBuffer::continue_naks`].
    Deferred,
    /// Larger than one visit while the pending reports already cover a whole
    /// window: not processed. The peer's periodic NAK reports it again.
    Shed,
}

/// Reports [`SenderBuffer::continue_naks`] finished during one visit.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NakProgress {
    /// Tombstoned messages the finished reports named, for DROPREQ.
    pub dropped: Vec<DroppedMessage>,
    /// Arrival time of the newest report that validated, which is when the
    /// peer proved itself active.
    pub credible_at: Option<Timestamp>,
    /// Reports rejected as a whole.
    pub rejected: u32,
}

/// One peer loss report part-way through validation or commit.
#[derive(Debug)]
struct PendingNak {
    ranges: Vec<LossRange>,
    /// Positions `ranges` names in total.
    span: u32,
    /// The range being worked on and the next position in it.
    range: usize,
    next: u32,
    /// Validation has finished; `range`/`next` now walk the commit.
    committing: bool,
    tombstones: Vec<DroppedMessage>,
    seen_starts: BTreeSet<u32>,
    known_run: Option<(u32, u32)>,
    /// `peer_ack` on arrival: a position before it is skipped silently, as
    /// the peer has since confirmed it (a loss report a later ACK overtook).
    acked_end: Option<u32>,
    /// `oldest_unacked` on arrival: a position before it (and from
    /// `acked_end` on) is answered with a DROPREQ, as libsrt answers a NAK
    /// below `m_iSndLastAck`; a position retired since then, by an ACK
    /// between two visits, was retained when the peer reported it.
    retired_from: u32,
    /// `next_seq` on arrival: no position from here on was sent yet.
    sent_end: u32,
    /// `newest_submitted` on arrival: a position first submitted after the
    /// report arrived cannot be in it.
    newest_submitted: Option<u32>,
    arrived_at: Timestamp,
}

enum NakStep {
    Pending,
    Invalid,
    Applied(Vec<DroppedMessage>),
}

/// The FIFO of sequences queued for retransmission, compacted a bounded
/// number of entries per call.
///
/// An entry goes stale when the cumulative ACK retires its packet or
/// TLPKTDROP drops it; `pop_retransmit` skips stale entries it meets. Once
/// more than `STALE_RETRANSMIT_COMPACT_THRESHOLD` are stale, a compaction
/// pass checks entries in place, front to back, a budget per call: while
/// it runs the list is `entries[..kept]` (checked and kept) followed by
/// `entries[next..]` (not yet checked), and `entries[kept..next]` holds
/// nothing. A call that pushes entries while a pass runs checks
/// `STALE_RETRANSMITS_CHECKED_PER_PUSH` per entry, so the pass outruns the
/// pushes, reaches the end and drops the removed run; the list stays within
/// a few windows plus the threshold however a peer orders its NAKs and ACKs.
#[derive(Debug, Default)]
struct RetransmitList {
    entries: VecDeque<u32>,
    /// Entries the running pass checked and kept.
    kept: usize,
    /// The first entry the running pass has not checked; 0 when none runs.
    next: usize,
}

impl RetransmitList {
    fn push_back(&mut self, sequence: u32) {
        self.entries.push_back(sequence);
    }

    fn pop_front(&mut self) -> Option<u32> {
        if self.kept == 0 && self.next != 0 {
            // Nothing kept yet: the front is the removed run. Dropping a
            // front run of `u32`s only moves the head.
            self.entries.drain(..self.next);
            self.next = 0;
        }
        let sequence = self.entries.pop_front()?;
        if self.next != 0 {
            self.kept -= 1;
            self.next -= 1;
        }
        Some(sequence)
    }

    fn clear(&mut self) {
        self.entries.clear();
        (self.kept, self.next) = (0, 0);
    }

    /// The entries in FIFO order.
    #[cfg(test)]
    fn to_vec(&self) -> Vec<u32> {
        let kept = self.entries.range(..self.kept);
        kept.chain(self.entries.range(self.next..))
            .copied()
            .collect()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len() - (self.next - self.kept)
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether a compaction pass is part-way through the list.
    fn compacting(&self) -> bool {
        self.next != 0
    }

    /// Check up to `budget` entries of the running pass (starting one at
    /// the front if none runs), keeping those `live` accepts in order.
    /// Returns how many it removed.
    fn compact(&mut self, budget: usize, mut live: impl FnMut(u32) -> bool) -> usize {
        let mut removed = 0;
        for _ in 0..budget {
            let Some(&sequence) = self.entries.get(self.next) else {
                break;
            };
            count_work!(RetransmitEntriesVisited);
            self.next += 1;
            if live(sequence) {
                self.entries[self.kept] = sequence;
                self.kept += 1;
            } else {
                removed += 1;
            }
        }
        if self.next == self.entries.len() {
            // Truncating `u32`s only moves the tail.
            self.entries.truncate(self.kept);
            (self.kept, self.next) = (0, 0);
        }
        removed
    }
}

/// Send buffer.
#[derive(Debug)]
pub struct SenderBuffer {
    /// Sent packets in a direct paged sequence window.
    packets: SenderPacketWindow<SentPacket>,

    /// Loss list (packets reported via NAK, or the RTO probe), in FIFO order.
    loss_list: RetransmitList,

    /// Queue entries invalidated by ACK/TLPKTDROP and awaiting lazy removal.
    stale_retransmits: usize,

    /// The oldest un-ACKed sequence number.
    oldest_unacked: u32,

    /// The newest cumulative ACK the peer actually sent since the sequence
    /// was last set, or `NO_PEER_ACK` before one (a `u32` outside the
    /// sequence domain rather than an `Option`, which would grow the
    /// buffer; read it through `peer_ack()`). Never after `oldest_unacked`:
    /// `[peer_ack, oldest_unacked)` holds drops retired without a peer ACK
    /// (libsrt's `sndDropTooLate` fake ACK) and positions a resynchronization
    /// skipped.
    peer_ack: u32,

    /// The next send sequence number.
    next_seq: u32,

    /// The next message number.
    next_msg: u32,

    /// Handshake-negotiated static flow window, in packets.
    ///
    /// Fixed for the lifetime of the connection: the peer's advertised
    /// receive capacity (`SRT_FLOW_WINDOW` in the handshake, when it sent
    /// one) clamped to this sender's own configured maximum. Immutable
    /// because it is the ceiling, not a running balance: no ACK may enlarge
    /// the sender past it.
    negotiated_window: u32,

    /// Relative peer flow window, equivalent to libsrt's
    /// `m_iFlowWindowSize` (`core.cpp` `processCtrlAck`/`sndDropTooLate`),
    /// measured from [`Self::oldest_unacked`] (the cumulative window anchor,
    /// libsrt's `m_iSndLastAck` in normal operation).
    ///
    /// Initialized to the handshake-negotiated window. A Full/Small ACK
    /// replaces it with the advertised free space (clamped to the negotiated
    /// window); a Lite ACK subtracts the cumulative progress; TLPKTDROP
    /// fake-ACK retirement adds the retired packet count. It is deliberately
    /// allowed to exceed the negotiated window after drops: libsrt then caps
    /// the effective window with the LiveCC congestion window, while later
    /// cumulative ACK progress subtracts from the relative balance. Keeping
    /// the unclamped relative value (signed because over-ACKing a closed
    /// window can make libsrt's value negative) is what lets the effective
    /// boundary slide with ACKs after a TLPKTDROP credit increase. `i32`
    /// matches libsrt's field width and keeps [`Self`] within its inline-size
    /// budget.
    flow_window: i32,

    /// Latency (microseconds).
    latency_us: u64,
    /// Packet send interval (whole microseconds; the remainder is in
    /// `packet_send_period_fraction`).
    packet_send_period: u64,
    /// Sub-microsecond part of the computed period, in 1/65,536 µs.
    packet_send_period_fraction: u16,
    /// Fraction owed by the slots sent so far on the current schedule. When
    /// it adds up to a whole microsecond, the next slot is one microsecond
    /// later, so the schedule averages the exact period.
    pacing_fraction_carry: u16,
    /// Instant at which the next paced send becomes eligible.
    ///
    /// This is a *deadline*, not a record of the last send. It was previously
    /// named `last_send_time`, which described neither its value nor its use.
    next_send_due: Option<Timestamp>,
    /// Instant at which the next retransmission becomes eligible (0 before
    /// the first): the retransmissions' own pacing schedule (see
    /// [`Self::retransmit_pacing_wait`]). Kept apart from `next_send_due`,
    /// which the unpaced `send` paths push one period ahead per packet
    /// without waiting for it, so a burst of new data cannot delay a repair.
    retransmit_due: Timestamp,
    packet_send_period_overridden: bool,
    /// When set, a late send keeps the ideal slot even if that slot is already
    /// in the past, so a caller looping while eligible can repay missed
    /// periods. Default off preserves the idle-gap contract (exactly one
    /// immediate packet after silence). See `record_send_time`.
    repay_pacing_debt: bool,
    /// Total packets sent.
    total_sent: u64,
    /// Total bytes sent.
    total_bytes_sent: u64,
    /// SRT datagram bytes emitted, including SRT headers and retransmissions.
    total_srt_bytes_sent: u64,
    /// Retransmitted SRT datagram bytes, including SRT headers.
    total_retransmitted_srt_bytes: u64,
    /// Fixed DATA framing for this session: the SRT header and any AEAD tag
    /// (at most 32 bytes, so it shares padding with the other small fields).
    data_overhead: u8,
    /// Moving average of the sent payload size (bytes, for pacing calculation).
    avg_payload_size: f64,
    /// Maximum bandwidth (bytes/sec, equivalent to `SRTO_MAXBW`, for pacing calculation).
    max_bandwidth_bytes_per_sec: u64,
    /// Total retransmits (cumulative, equivalent to libsrt's `pktRetransTotal`).
    /// Kept separately from the sum of `retransmit_count` across entries
    /// currently in `packets` -- once an ACKed packet is removed from
    /// `packets`, the fact that it was retransmitted must not be lost (in a
    /// low-RTT environment the ACK arrives very shortly after a
    /// retransmission, so a live-scan approach would wrongly report
    /// "retransmission succeeded, but total_retransmits is nearly 0").
    total_retransmits: u64,
    /// Packets declared lost by peer NAKs (cumulative).
    total_lost: u64,
    /// Retained, unacknowledged packets whose first transmission used each
    /// key generation. A generation cannot be decommissioned while one of
    /// its packets is still retained: a retransmission has to be able to
    /// reproduce that packet's protected bytes.
    retained_tx_even: u32,
    retained_tx_odd: u32,
    /// Retained tombstones (dropped entries not yet retired by the
    /// cumulative ACK or after their DROPREQs went out). They occupy window
    /// span but no flow-window credit and no payload accounting. (Reuses the
    /// slot the never-read `max_buffer_size` field occupied, so inline state
    /// does not grow for it.)
    dropped_retained: u32,
    /// Locally discarded packets that exceeded the TLPKTDROP deadline.
    total_dropped: u64,
    /// Payload bytes in locally discarded TLPKTDROP packets.
    total_bytes_dropped: u64,
    /// Payload bytes of live packets retired by a peer ACK.
    total_bytes_acked: u64,
    /// Valid ACK control packets received from the peer.
    total_acks_received: u64,
    /// NAK control packets received from the peer.
    total_naks_received: u64,
    /// Most recent measurements advertised by a compatible non-Light peer
    /// ACK (any size `validate_ack_shape` accepts that carries RTT
    /// feedback, not only the draft's own Full ACK), kept unsmoothed for
    /// telemetry -- distinct from `sender_rtt_micros`/`sender_rtt_var_micros`,
    /// which is this sender's own further-smoothed estimate used for the
    /// RTO calculation (see [`Self::record_peer_feedback`]).
    peer_feedback: Option<PeerFeedback>,
    /// This sender's own smoothed RTT estimate, in microseconds, per the SRT
    /// draft's §4.10 RTT estimation: the peer's own (already smoothed) RTT
    /// report is folded in as one more sample, exactly like the receiver
    /// half of this crate already smooths its own raw ACKACK round-trip
    /// samples (`SrtReceiver::handle_ackack`). Distinct from
    /// `PeerFeedback::rtt_micros`, which is the peer's raw, unsmoothed-by-us
    /// report. Initialized to [`INITIAL_SRTT_MICROS`] and replaced by the
    /// peer's first real report (see `rtt_sampled`).
    sender_rtt_micros: u32,
    /// This sender's own smoothed RTT variance estimate, in microseconds,
    /// updated alongside `sender_rtt_micros`. Initialized to
    /// [`INITIAL_RTT_VAR_MICROS`].
    sender_rtt_var_micros: u32,
    /// Whether a peer report other than the initial 100/50 ms values has
    /// arrived. The first one replaces the estimate instead of being
    /// smoothed into it, as libsrt's `processCtrlAck` resets SRTT/RTTVar to
    /// the first such report (core.cpp:8926-8936).
    rtt_sampled: bool,
    /// The newest sequence number whose first datagram has actually been
    /// submitted to the transport, if any.
    ///
    /// The per-packet `submitted` flag is the truth; this is the O(1) ceiling
    /// the timeout probe starts from, so the common case never walks the
    /// window. First transmissions leave the protocol in sequence order, so it
    /// only moves forward within one sequence epoch.
    newest_submitted: Option<u32>,
    /// Sender retransmission-timeout epoch (see [`crate::sender::SenderRto`]).
    rto: SenderRto,
    /// Round-robin service position for the [`MAX_DROPREQ_PER_NAK`]
    /// anti-amplification cap.
    ///
    /// A repeated NAK covering the same loss range always finds the same
    /// tombstoned messages in the same order; without rotating which ones
    /// get served, a range spanning 17+ tombstoned messages would let the
    /// peer see only the first 16 no matter how many times it repeats the
    /// NAK, and could never advance its cumulative ACK past them. This
    /// counts total tombstones served across calls, used only as a rotating
    /// offset into whatever tombstone list the current call finds. `u16`
    /// wraps at exactly [`crate::srt_handshake::MAX_FLOW_WINDOW`] (65,536),
    /// the largest a negotiated window (and so the largest a distinct
    /// tombstone count) can ever be, so every residue is still reachable.
    dropreq_cursor: u16,
    /// Count of retained entries that are both submitted and not (yet)
    /// tombstoned -- i.e. still outstanding DATA a peer could legitimately
    /// still be holding.
    ///
    /// `newest_submitted` alone cannot answer "is anything outstanding":
    /// TLPKTDROP can tombstone a submitted entry without moving that
    /// ceiling, so a naive `newest_submitted` vs `oldest_unacked` comparison
    /// keeps reporting a flight that no longer exists once every submitted
    /// position has been given up. Incremented exactly once per sequence on
    /// its first live submission, decremented on ACK retirement or
    /// TLPKTDROP, reset on resync.
    live_submitted_count: u32,
    /// The exclusive end of the contiguous prefix (from `oldest_unacked`) a
    /// peer could legitimately have cumulatively ACKed.
    ///
    /// A position is ACK-justified once the peer could actually have learned
    /// about it: either its DATA first transmission, or (for a tombstone)
    /// the DROPREQ that reports it, has crossed the same submission boundary
    /// (`poll_output_into`) -- queuing either one is not enough. `next_seq`
    /// (merely *accepted*) is the wrong bound for this: #118 established
    /// accepted and submitted are different states. This is also not simply
    /// `max(newest_submitted, dropped_end) + 1`: TLPKTDROP can purge a
    /// queued-but-unsubmitted DATA datagram and replace it with a DROPREQ
    /// that itself has not gone out yet, leaving a live-but-not-yet-justified
    /// hole *behind* a later submitted sequence. The frontier only advances
    /// through a genuinely contiguous justified run starting at
    /// `oldest_unacked`, so such a hole correctly blocks it. Advanced
    /// incrementally by `advance_justified_frontier` whenever a submission
    /// or a DROPREQ crossing could extend it, so checking an incoming ACK is
    /// always O(1) and advancing it is amortized O(1) per position over the
    /// window's lifetime.
    justified_frontier: u32,
    /// Where `drop_expired` resumes. Every position from `oldest_unacked`
    /// up to here is a tombstone or already retired (expiry follows send
    /// order, and positions are only appended at `next_seq`), so a run of
    /// tombstones the peer has not yet acknowledged is walked once, not on
    /// every ACK tick.
    expiry_scan_from: u32,
    /// The messages TLPKTDROP gave up and the cumulative ACK has not yet
    /// retired, in sequence order, each as its DROPREQ names it. A NAK into
    /// any fragment of one finds the whole range by binary search here,
    /// instead of walking the message's tombstones.
    drop_records: VecDeque<DroppedMessage>,
    /// Peer loss reports larger than one visit's budget, oldest first, each
    /// still validated all-or-none; see [`SenderBuffer::receive_nak`].
    pending_naks: VecDeque<PendingNak>,
    /// Test-only instrumentation: number of times `tombstone_range` has
    /// actually walked a run, to pin its O(1)-per-distinct-run amortized
    /// cost against a regression back to O(run length) per requested
    /// position.
    #[cfg(test)]
    tombstone_range_calls: std::cell::Cell<u32>,
    /// Test-only instrumentation: positions `drop_expired` has visited.
    #[cfg(test)]
    expiry_scan_steps: std::cell::Cell<u32>,
}

#[derive(Debug, Clone, Copy)]
struct PeerFeedback {
    rtt_micros: u32,
    rtt_variance_micros: u32,
    available_buffer_packets: u32,
    /// Rate/link telemetry, present only once a peer ACK has actually
    /// carried a rate section (24 bytes or larger). A 16-byte Small ACK
    /// updates RTT/RTTVar/window but carries no rate section at all, so it
    /// must leave whatever rate snapshot is already here untouched rather
    /// than replacing it with zeros -- see [`SenderBuffer::record_peer_feedback`].
    rate_feedback: Option<PeerRateFeedback>,
}

/// A peer ACK's rate/link telemetry, present only in a 24-byte-or-larger
/// (reference-Full or draft Full) ACK. Fully replaced, not merged, by each
/// ACK that carries one: mixing a new 24-byte snapshot's packet/link rates
/// with a stale byte-rate left over from an earlier 28-byte ACK would
/// misrepresent the peer's own report.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PeerRateFeedback {
    pub(crate) receiving_rate_packets_per_second: u32,
    pub(crate) link_capacity_packets_per_second: u32,
    /// Only a 28/32-byte ACK carries this field. A 24-byte ACK has no
    /// explicit byte-rate at all -- `None` here means exactly that absence,
    /// never a fabricated zero.
    pub(crate) receiving_rate_bytes_per_second: Option<u32>,
}

impl SenderBuffer {
    /// Create a new send buffer.
    ///
    /// In LIVE mode, the congestion window tracks the flow window (no
    /// TCP-style AIMD growth) -- real libsrt's `LiveCC` does the same, with
    /// `m_dMaxCWndSize = flowWindowSize()`, `m_dCWndSize = m_dMaxCWndSize`;
    /// actual send control is handled by pacing (`packet_send_period`)
    /// instead (`srtcore/congctl.cpp`).
    pub fn new(initial_seq: u32, flow_window: u32, latency_ms: u16) -> Self {
        Self::new_with_encryption_overhead(initial_seq, flow_window, latency_ms, 0)
    }

    pub(crate) fn new_with_encryption_overhead(
        initial_seq: u32,
        flow_window: u32,
        latency_ms: u16,
        encryption_overhead: usize,
    ) -> Self {
        let flow_window = flow_window.clamp(1, MAX_FLOW_WINDOW);
        let mut buf = Self {
            packets: SenderPacketWindow::new(flow_window),
            loss_list: RetransmitList::default(),
            stale_retransmits: 0,
            oldest_unacked: initial_seq,
            peer_ack: Self::NO_PEER_ACK,
            next_seq: initial_seq,
            next_msg: 1,
            negotiated_window: flow_window,
            flow_window: i32::try_from(flow_window).expect("flow window fits i32"),
            latency_us: latency_ms as u64 * 1000,
            packet_send_period: 0,
            packet_send_period_fraction: 0,
            pacing_fraction_carry: 0,
            next_send_due: None,
            retransmit_due: Timestamp::from_micros(0),
            packet_send_period_overridden: false,
            repay_pacing_debt: false,
            total_sent: 0,
            total_bytes_sent: 0,
            total_srt_bytes_sent: 0,
            total_retransmitted_srt_bytes: 0,
            data_overhead: {
                let overhead = SRT_HEADER_SIZE + encryption_overhead;
                debug_assert!(overhead <= usize::from(u8::MAX));
                overhead as u8
            },
            avg_payload_size: INITIAL_AVG_PAYLOAD_SIZE_BYTES,
            max_bandwidth_bytes_per_sec: DEFAULT_MAX_BANDWIDTH_BYTES_PER_SEC,
            total_retransmits: 0,
            total_lost: 0,
            retained_tx_even: 0,
            retained_tx_odd: 0,
            dropped_retained: 0,
            total_dropped: 0,
            total_bytes_dropped: 0,
            total_bytes_acked: 0,
            total_acks_received: 0,
            total_naks_received: 0,
            peer_feedback: None,
            sender_rtt_micros: INITIAL_SRTT_MICROS,
            sender_rtt_var_micros: INITIAL_RTT_VAR_MICROS,
            rtt_sampled: false,
            newest_submitted: None,
            rto: SenderRto::new(),
            dropreq_cursor: 0,
            live_submitted_count: 0,
            justified_frontier: initial_seq,
            expiry_scan_from: initial_seq,
            drop_records: VecDeque::new(),
            pending_naks: VecDeque::new(),
            #[cfg(test)]
            tombstone_range_calls: std::cell::Cell::new(0),
            #[cfg(test)]
            expiry_scan_steps: std::cell::Cell::new(0),
        };
        buf.recompute_packet_send_period();
        buf
    }

    /// Get the next sequence number.
    pub fn next_sequence_number(&self) -> u32 {
        self.next_seq
    }

    /// The highest cumulative ACK position a peer could legitimately report,
    /// justified by actual submission to the transport rather than mere
    /// acceptance.
    ///
    /// [`Self::next_sequence_number`] is the *accepted* frontier: it
    /// advances the instant this sender assigns a sequence number, before
    /// the datagram has necessarily left the protocol for the transport. A
    /// peer can only acknowledge what it actually learned about, and it
    /// cannot have received data still sitting behind this sender's own TX
    /// capacity -- nor learned of a drop whose DROPREQ has not gone out yet.
    /// See the `justified_frontier` field's own doc comment.
    #[must_use]
    pub fn max_justified_ack_position(&self) -> u32 {
        self.justified_frontier
    }

    /// Advance `justified_frontier` through as much of the
    /// contiguous ACK-justified prefix (starting from wherever it already
    /// is) as is now available.
    ///
    /// Called after anything that can extend justification -- a DATA
    /// submission or a DROPREQ crossing the transport boundary. A live,
    /// unsubmitted entry (never dropped, `submitted` still false) or a
    /// tombstone whose DROPREQ has not yet gone out both stop the walk,
    /// exactly where the peer's own knowledge would stop. Because the
    /// frontier only ever moves forward and this is the only place it does,
    /// the total work across the window's lifetime is bounded by the number
    /// of positions that ever exist in it, not by the number of times an ACK
    /// is checked.
    fn advance_justified_frontier(&mut self) {
        while sequence_less_than(self.justified_frontier, self.next_seq) {
            // `submitted` is a historical fact -- the peer may already have
            // received this DATA before TLPKTDROP later turned the retained
            // entry into a tombstone, and tombstoning it does not make the
            // peer forget. So a position stays justified through that
            // transition on `submitted` alone; `drop_notified` only has to
            // carry justification for a position whose DATA was *never*
            // submitted.
            let justified = match self.packets.get(self.justified_frontier) {
                Some(entry) => entry.submitted || (entry.dropped && entry.drop_notified),
                None => false,
            };
            if !justified {
                break;
            }
            self.justified_frontier = self.justified_frontier.wrapping_add(1) & SEQUENCE_MASK;
        }
    }

    /// Record that the DROPREQ covering `[first_seq, last_seq]` has actually
    /// left the protocol for the transport, and advance
    /// `justified_frontier` through whatever that newly justifies.
    ///
    /// Mirrors [`Self::note_data_submitted`]'s materialization boundary:
    /// queuing a DROPREQ is not enough, for the same reason queuing DATA
    /// is not enough -- a peer cannot have learned of either until it
    /// actually crossed the wire. Bounded by the dropped message's own
    /// fragment count (one DROPREQ range names one message), not by the
    /// window.
    pub fn note_dropreq_submitted(&mut self, first_seq: u32, last_seq: u32) {
        let mut sequence = first_seq & SEQUENCE_MASK;
        let last = last_seq & SEQUENCE_MASK;
        // Only retained positions carry the flag. A range retired without a
        // peer ACK, or skipped unsent by a group takeover, lies before
        // `oldest_unacked`: step over it instead of walking it.
        if sequence_less_than(sequence, self.oldest_unacked) {
            if sequence_less_than(last, self.oldest_unacked) {
                self.advance_justified_frontier();
                return;
            }
            sequence = self.oldest_unacked;
        }
        loop {
            if let Some(entry) = self.packets.get_mut(sequence) {
                entry.drop_notified = true;
            }
            if sequence == last {
                break;
            }
            sequence = sequence.wrapping_add(1) & SEQUENCE_MASK;
        }
        self.advance_justified_frontier();
    }

    pub(crate) fn synchronize_next_sequence_number(&mut self, sequence_number: u32) -> bool {
        if !self.packets.is_empty() {
            return false;
        }
        self.next_seq = sequence_number & 0x7FFF_FFFF;
        self.oldest_unacked = self.next_seq;
        self.peer_ack = Self::NO_PEER_ACK;
        self.expiry_scan_from = self.next_seq;
        self.drop_records.clear();
        self.retained_tx_even = 0;
        self.retained_tx_odd = 0;
        self.flow_window = i32::try_from(self.negotiated_window).expect("flow window fits i32");
        self.loss_list.clear();
        self.packets.clear();
        self.stale_retransmits = 0;
        self.newest_submitted = None;
        self.dropreq_cursor = 0;
        self.live_submitted_count = 0;
        self.justified_frontier = self.next_seq;
        self.pending_naks.clear();
        true
    }

    /// Rebase an empty sender for Backup takeover, counting the
    /// `newly_dropped` skipped positions not already counted. A later NAK
    /// into the skipped range lies below the new base and gets a DROPREQ.
    pub(crate) fn skip_to_sequence_number(
        &mut self,
        newly_dropped: u32,
        sequence_number: u32,
    ) -> bool {
        if !self.synchronize_next_sequence_number(sequence_number) {
            return false;
        }
        self.total_dropped = self.total_dropped.saturating_add(u64::from(newly_dropped));
        true
    }

    /// Get the next message number.
    pub fn next_message_number(&self) -> u32 {
        self.next_msg
    }

    /// Seed the next message number, so a connection test can reach the
    /// message-number wrap on the wire.
    #[cfg(test)]
    pub(crate) fn seed_next_message_number_for_test(&mut self, next: u32) {
        self.next_msg = next;
    }

    /// Remaining new-DATA credit, in packets, using libsrt's sender-window
    /// accounting: `max(0, min(effective_flow_window, congestion_window) -
    /// flight_span)`, where this sender's LiveCC congestion window is the
    /// handshake-negotiated window.
    ///
    /// The relative `Self::flow_window` can exceed the negotiated ceiling
    /// after TLPKTDROP retirement (libsrt `sndDropTooLate` adds dropped
    /// packets to `m_iFlowWindowSize`); the effective window caps at the
    /// negotiated window, and cumulative ACK progress subtracts from the
    /// relative balance. The distance is from `Self::oldest_unacked` to
    /// `next_seq`, which includes retained tombstone/unsubmitted span, and
    /// the negotiated-window-minus-in-flight term preserves the conservative
    /// cap for direct callers that anchor ahead of retired data.
    pub fn remaining_window_packets(&self) -> u32 {
        let effective = self.effective_flow_window();
        if effective == 0 {
            return 0;
        }
        let flight = self.next_seq.wrapping_sub(self.oldest_unacked) & SEQUENCE_MASK;
        let to_boundary = effective.saturating_sub(flight);
        to_boundary.min(
            self.negotiated_window
                .saturating_sub(self.packets_in_flight()),
        )
    }

    /// Effective relative peer window in packets: libsrt's
    /// `min(m_iFlowWindowSize, m_iCongestionWindow)` with LiveCC's
    /// congestion window pinned at [`Self::negotiated_window`], clamped to
    /// zero for a negative flow balance.
    fn effective_flow_window(&self) -> u32 {
        let capped = self.flow_window.clamp(
            0,
            i32::try_from(self.negotiated_window).expect("flow window fits i32"),
        );
        u32::try_from(capped).expect("effective flow window fits u32")
    }

    /// Record the cryptographic reservation a packet's first transmission
    /// will use.
    pub fn note_data_stamp(&mut self, sequence: u32, stamp: Option<TxCryptoStamp>) {
        let Some(stamp) = stamp else {
            return;
        };
        let Some(entry) = self.packets.get_mut(sequence) else {
            return;
        };
        if entry.crypto_stamp.is_some() {
            return;
        }
        entry.crypto_stamp = Some(stamp);
        self.count_retained_stamp(stamp.key_flag, true);
    }

    /// The cryptographic reservation recorded for a retained packet.
    ///
    /// `None` covers both "no longer retained" and "sent in the clear": a
    /// retransmission of a plaintext packet needs no key generation either
    /// way.
    pub fn data_stamp(&self, sequence: u32) -> Option<TxCryptoStamp> {
        self.packets
            .get(sequence)
            .and_then(|entry| entry.crypto_stamp)
    }

    /// Retained packets per key generation: even, then odd.
    pub fn retained_stamps(&self) -> (u32, u32) {
        (self.retained_tx_even, self.retained_tx_odd)
    }

    fn count_retained_stamp(&mut self, key_flag: KeyFlag, add: bool) {
        let counter = match key_flag {
            KeyFlag::Even => &mut self.retained_tx_even,
            KeyFlag::Odd => &mut self.retained_tx_odd,
        };
        if add {
            *counter = counter.saturating_add(1);
        } else {
            *counter = counter.saturating_sub(1);
        }
    }

    /// The virtual physical send-buffer front: libsrt's `m_iSndLastAck` /
    /// `m_iSndLastDataAck` immediately after `sndDropTooLate` has advanced
    /// past all TLPKTDROP tombstones. Here those tombstones remain retained
    /// until their DROPREQ leaves or a peer ACK retires them, so compose the
    /// same virtual base from [`Self::oldest_unacked`] plus the retained
    /// tombstone prefix.
    pub(crate) fn physical_front_sequence(&self) -> u32 {
        self.oldest_unacked.wrapping_add(self.dropped_retained) & SEQUENCE_MASK
    }

    /// Whether `ack_seq` is at or ahead of the virtual physical send-buffer
    /// front. ACKs below it are stale after a TLPKTDROP: libsrt gates its
    /// Lite flow-window update and Full/Small advertisement on this virtual
    /// base, not on the still-retained logical `oldest_unacked`.
    pub(crate) fn ack_is_current(&self, ack_seq: u32) -> bool {
        ack_seq & !SEQUENCE_MASK == 0
            && !sequence_less_than(ack_seq, self.physical_front_sequence())
    }

    /// The effective peer receive-window end (31-bit, exclusive):
    /// `Self::oldest_unacked` plus the effective relative flow window
    /// (`min(max(m_iFlowWindowSize, 0), negotiated_window)`).
    pub fn peer_window_end(&self) -> u32 {
        self.oldest_unacked
            .wrapping_add(self.effective_flow_window())
            & SEQUENCE_MASK
    }

    /// The handshake-negotiated static flow window, in packets.
    pub fn negotiated_window(&self) -> u32 {
        self.negotiated_window
    }

    /// Whether sending is possible (checks window size only).
    pub fn can_send(&self) -> bool {
        self.retained_span() < self.packets.window_size()
            && self.packets_in_flight() < self.negotiated_window
            && sequence_less_than(self.next_seq, self.peer_window_end())
    }

    /// Whether an entire multi-packet message fits in the current windows.
    /// Partial messages are never admitted because their missing `Last`
    /// packet cannot be repaired by a later API call.
    pub fn can_send_message(&self, packet_count: usize) -> bool {
        u32::try_from(packet_count).is_ok_and(|count| count <= self.remaining_window_packets())
    }

    /// Whether sending is possible, including packet pacing.
    pub fn can_send_with_pacing(&self, now: Timestamp) -> bool {
        if !self.can_send() {
            return false;
        }

        // Check packet pacing.
        if self.packet_send_period > 0
            && let Some(due) = self.next_send_due
            && now.as_micros() < due.as_micros()
        {
            return false;
        }

        true
    }

    /// Time to wait until the next send is possible (microseconds).
    ///
    /// Returns 0 if sending is possible right now.
    pub fn time_until_send(&self, now: Timestamp) -> u64 {
        if !self.can_send() {
            // Return a longer wait time when the buffer is full.
            return 100_000; // 100ms
        }

        if self.packet_send_period == 0 {
            return 0;
        }

        if let Some(due) = self.next_send_due
            && now.as_micros() < due.as_micros()
        {
            return due.as_micros() - now.as_micros();
        }

        0
    }

    /// Set the packet send interval (microseconds).
    pub fn set_packet_send_period(&mut self, period: u64) {
        self.packet_send_period = period;
        self.packet_send_period_fraction = 0;
        self.pacing_fraction_carry = 0;
        self.packet_send_period_overridden = true;
    }

    /// Repay missed pacing slots on the next `record_send_time`.
    ///
    /// Canonical owner is `srt_transport::SessionConfig::set_pacing`;
    /// production code must go through it. Direct use is reserved for
    /// unit harnesses (benches, fuzz) that measure the mechanism itself.
    pub fn set_repay_pacing_debt(&mut self, repay: bool) {
        self.repay_pacing_debt = repay;
    }

    /// Drop leftover send-time debt (libsrt empty-queue). Call when demand
    /// has gone idle so a later resume admits exactly one immediate packet.
    pub fn discard_idle_pacing_debt(&mut self, now: Timestamp) {
        self.repay_pacing_debt = false;
        let step = self.fresh_pacing_step();
        if step == 0 {
            return;
        }
        let Some(due) = self.next_send_due else {
            return;
        };
        let now_us = now.as_micros();
        if due.as_micros() <= now_us {
            self.next_send_due = Some(Timestamp::from_micros(now_us.saturating_add(step)));
            self.pacing_fraction_carry = 0;
        }
    }

    /// Advance the pacing schedule after a send.
    ///
    /// The schedule is a sequence of ideal slots one period apart. Servicing is
    /// never exactly on time, so the question is what a late send does to the
    /// phase of that sequence:
    ///
    /// ```text
    /// lateness < period   keep the phase:   next due = previous due + period
    /// lateness >= period  rebase the phase: next due = now + period
    ///                    (or keep the phase when repay_pacing_debt is set)
    /// ```
    ///
    /// The first branch is the repair. Previously every send rebased from the
    /// actual send time, so a runtime that could not wake more precisely than
    /// its scheduling quantum lost that quantum on *every* packet and achieved
    /// `1/(period + lateness)` instead of `1/period`. Since no async runtime
    /// wakes at sub-millisecond resolution, that deficit is first-order at live
    /// bitrates: an 8 Mbit/s source paced at 10 Mbit/s measured 67.8% of its
    /// offered payload on a single idle connection.
    ///
    /// The rebase branch is the idle-gap contract verified against libsrt
    /// 1.5.3: after genuine silence, exactly one packet may go immediately.
    /// libsrt itself *does* repay whole-period debt while the sender queue
    /// stays non-empty. `repay_pacing_debt` is that switch: the caller tells
    /// the pacer that application data is still waiting. Default off matches
    /// the empty-queue / idle path. See `docs/perf/pacing-phase.md`.
    ///
    /// With the flag off, both branches leave the deadline strictly after
    /// `now`, so a caller looping while eligible cannot drain more than one
    /// packet per instant. With the flag on, a deadline may land at or before
    /// `now` so missed slots can be repaid in the same visit.
    ///
    /// A kept phase advances by the whole period plus one microsecond each
    /// time the carried fraction reaches a whole microsecond, so the average
    /// interval is the exact period, not the rounded one. A rebased schedule
    /// starts with the period rounded up and owes no fraction, so a restart
    /// never runs ahead of the rate.
    pub fn record_send_time(&mut self, now: Timestamp) {
        let period = self.packet_send_period;
        if period == 0 {
            self.next_send_due = Some(now);
            return;
        }
        let (carry, whole_microsecond) = self
            .pacing_fraction_carry
            .overflowing_add(self.packet_send_period_fraction);
        let slot_step = period + u64::from(whole_microsecond);
        let (next, kept_phase) = self.next_due_after_send(now, slot_step);
        self.pacing_fraction_carry = if kept_phase { carry } else { 0 };
        self.next_send_due = Some(Timestamp::from_micros(next));
    }

    /// The next deadline, and whether it keeps the schedule's phase.
    fn next_due_after_send(&self, now: Timestamp, slot_step: u64) -> (u64, bool) {
        let now_us = now.as_micros();
        let next_slot = self
            .next_send_due
            .map(|due| due.as_micros().saturating_add(slot_step));
        match next_slot {
            Some(next) if next > now_us => (next, true),
            // At most one extra packet at this instant. Full libsrt debt
            // would emit every missed slot here; with N=600 pumped in one
            // park that is an incast, not a repair.
            Some(_) if self.repay_pacing_debt => (now_us, true),
            _ => (now_us.saturating_add(self.fresh_pacing_step()), false),
        }
    }

    /// The first interval of a schedule: the exact period rounded up.
    fn fresh_pacing_step(&self) -> u64 {
        self.packet_send_period + u64::from(self.packet_send_period_fraction != 0)
    }

    /// Number of live packets in flight.
    ///
    /// TLPKTDROP tombstones are excluded: the peer has already been told (or
    /// is about to be told) that those sequences are dropped, so they hold no
    /// receive-window space on its side. They still occupy window span --
    /// that bound is [`Self::retained_span`].
    pub fn packets_in_flight(&self) -> u32 {
        (self.packets.len() as u32).saturating_sub(self.dropped_retained)
    }

    /// Retained entries, tombstones included: the window's own storage bound.
    pub fn retained_span(&self) -> u32 {
        self.packets.len() as u32
    }

    /// Number of packets in the buffer.
    pub fn packets_in_buffer(&self) -> usize {
        self.packets_in_flight() as usize
    }

    /// Whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// Only used after the owning connection has relinquished protocol authority.
    pub(crate) fn reclaim_terminal(&mut self, max_packets: usize) -> (usize, bool) {
        let mut released = 0;
        while released < max_packets && self.pending_naks.pop_front().is_some() {
            released += 1;
        }
        released += self.packets.clear_bounded(max_packets - released);
        (
            released,
            self.pending_naks.is_empty()
                && self.packets.is_empty()
                && self.packets.retired_pages() == 0,
        )
    }

    /// Whether there are packets needing retransmission.
    pub fn has_retransmit(&self) -> bool {
        self.packets.has_retransmit_queued()
    }

    /// Queue one probe retransmission of the newest packet that was actually
    /// submitted to the transport.
    ///
    /// A receiver can only name a loss it has evidence for, and a missing
    /// *suffix* of a flight provides none: no later sequence number arrives to
    /// expose the gap, so no NAK is generated, `sec_a` stays zero, and the
    /// payload is simply absent. NAK-driven recovery therefore cannot repair a
    /// lost flight tail on its own, and the sender's retransmission timer is the
    /// last party that can notice.
    ///
    /// Probing the newest *submitted* packet is the narrow answer: its arrival
    /// both repairs a lost tail directly and gives the receiver later sequence
    /// evidence, which is what exposes any older gaps to ordinary selective
    /// recovery. Replaying the whole unacknowledged flight instead would amplify
    /// an outage on every timeout, which is why this queues exactly one packet.
    ///
    /// A packet that was accepted by the sender but is still waiting for TX
    /// capacity is not eligible: it has never been on the wire, so
    /// retransmitting it would not repair a loss. The search therefore starts
    /// at the newest submitted sequence and steps down over any retained slot
    /// that has not been submitted (or is already queued). Normal operation
    /// ends the walk after one step, because the newest submitted packet is
    /// also the newest retained one.
    ///
    /// Returns the sequence queued, or `None` if nothing was eligible.
    /// Callers must only use this when no selective retransmission is already
    /// pending, so a NAK-driven recovery in progress is never widened by the
    /// timer -- and must record the returned sequence as a pending probe
    /// (see [`crate::sender_rto::SenderRto::probe_pending`]) until it is
    /// confirmed to have actually left the protocol, so a probe still sitting
    /// behind blocked TX capacity is never queued a second time.
    pub fn queue_retransmission_of_newest_submitted(&mut self) -> Option<u32> {
        let newest = self.newest_submitted?;
        let mut ceiling = newest;
        loop {
            count_work!(RtoCandidateSteps);
            let (sequence, eligible) =
                self.packets
                    .last_occupied_before(ceiling.wrapping_add(1))
                    .map(|(sequence, entry)| (sequence, entry.submitted && !entry.dropped))?;
            // Walked back past the flight: everything at or below here has
            // been acknowledged and is no longer a candidate.
            if !sequence_less_than(self.oldest_unacked, sequence.wrapping_add(1)) {
                return None;
            }
            if eligible && !self.packets.retransmit_queued_contains(sequence) {
                self.packets.queue_loss_range(
                    sequence,
                    sequence,
                    |_| true,
                    |sequence| {
                        self.loss_list.push_back(sequence);
                    },
                );
                self.compact_stale_retransmits(STALE_RETRANSMITS_CHECKED_PER_PUSH);
                return Some(sequence);
            }
            ceiling = sequence.wrapping_sub(1);
        }
    }

    /// Record that a DATA datagram actually left the protocol for the
    /// transport, and report whether that submission started a new sender-RTO
    /// epoch.
    ///
    /// Callers must only pass datagrams the transport has irrevocably accepted
    /// (reserved TX capacity already held), because everything downstream --
    /// probe eligibility, the epoch, TLPKTDROP age -- then treats the packet as
    /// having been on the wire.
    ///
    /// Returns what the caller must do with `TimerId::SenderRto`. An epoch
    /// already running is never restarted by an ordinary submission: a busy
    /// sender would otherwise postpone its own timeout indefinitely while one
    /// early packet stayed stranded. Only cumulative ACK progress restarts it,
    /// and only an empty flight disarms it. The one exception is the pending
    /// blind probe finally crossing this boundary: its deadline has to be
    /// measured from *this* instant, so the caller reprograms the epoch (keeping
    /// the accumulated backoff) rather than leaving the old one to fire
    /// immediately after the probe went out.
    pub fn note_data_submitted(&mut self, sequence: u32) -> RtoArm {
        if let Some(entry) = self.packets.get_mut(sequence) {
            // Only a live entry's first submission adds outstanding flight:
            // a caller materializing a queued datagram whose sequence has
            // since been dropped is a race `purge_stale_queued_data` (the
            // connection layer) is meant to close before this is ever
            // reached, but counting it here regardless would be wrong twice
            // over -- once for double-counting a retransmission, and once
            // for treating a tombstone as outstanding.
            if !entry.submitted && !entry.dropped {
                self.live_submitted_count = self.live_submitted_count.saturating_add(1);
            }
            entry.submitted = true;
            entry.retransmit_waiting = false;
        }
        if self
            .newest_submitted
            .is_none_or(|newest| sequence_less_than(newest, sequence))
        {
            self.newest_submitted = Some(sequence);
        }
        self.advance_justified_frontier();
        let probe_submitted = self.rto.confirm_probe_submitted(sequence);
        if !self.rto.is_armed() {
            return RtoArm::Start;
        }
        if probe_submitted {
            return RtoArm::Rearm;
        }
        RtoArm::Nothing
    }

    /// Whether anything that was actually submitted is still both
    /// unacknowledged and live (not tombstoned by TLPKTDROP).
    ///
    /// `newest_submitted` vs `oldest_unacked` alone cannot answer this:
    /// TLPKTDROP can tombstone every submitted entry without moving either
    /// boundary, which would otherwise leave the RTO timer probing a flight
    /// that no longer exists -- the `live_submitted_count` field this reads
    /// is kept accurate for exactly that reason.
    #[must_use]
    pub fn has_outstanding_submitted_data(&self) -> bool {
        self.live_submitted_count > 0
    }

    /// Whether `sequence` is still outstanding (not yet acknowledged).
    #[must_use]
    fn is_outstanding(&self, sequence: u32) -> bool {
        sequence_less_than(self.oldest_unacked, sequence.wrapping_add(1))
    }

    /// Whether `sequence` is still a live, un-tombstoned retained entry --
    /// i.e. still eligible to leave the protocol as a DATA datagram.
    ///
    /// False for a sequence already retired by the cumulative ACK (no
    /// longer retained at all) and for one TLPKTDROP has tombstoned
    /// (retained only as dropped identity, media already released). Used to
    /// keep a DATA output queued behind blocked TX capacity from
    /// materializing after the sender itself has already given up on it or
    /// the peer has already acknowledged it.
    #[must_use]
    pub fn is_live(&self, sequence: u32) -> bool {
        self.packets
            .get(sequence)
            .is_some_and(|entry| !entry.dropped)
    }

    /// Sequence of a blind RTO probe queued for retransmission but not yet
    /// confirmed to have actually left the protocol -- see
    /// [`SenderRto::probe_pending`]. Self-heals a stale marker left over from
    /// a probed sequence that was acknowledged through some other path
    /// (ordinary delivery, a differently-triggered retransmission) without
    /// ever crossing this timer's own submission boundary, or that TLPKTDROP
    /// tombstoned while the probe was still sitting behind blocked TX
    /// capacity: neither can legitimately clear via
    /// [`SenderRto::confirm_probe_submitted`], so both are dropped here
    /// instead of permanently blocking every future probe.
    #[must_use]
    pub fn rto_probe_pending(&mut self) -> Option<u32> {
        if let Some(sequence) = self.rto.probe_pending()
            && (!self.is_outstanding(sequence) || !self.is_live(sequence))
        {
            self.rto.confirm_probe_submitted(sequence);
        }
        self.rto.probe_pending()
    }

    /// Record that a blind probe of `sequence` was just queued.
    pub fn rto_set_probe_pending(&mut self, sequence: u32) {
        self.rto.set_probe_pending(sequence);
    }

    /// The oldest un-acknowledged sequence number.
    #[must_use]
    pub fn oldest_unacked_sequence(&self) -> u32 {
        self.oldest_unacked
    }

    /// Current base timeout from the peer's most recent compatible ACK
    /// feedback.
    #[must_use]
    pub fn rto_base_timeout_micros(&self) -> u64 {
        // This sender's own smoothed estimate (see `record_peer_feedback`),
        // never the peer's raw report directly -- it is already initialized
        // to the same starting constants `SenderRto::base_timeout_micros`
        // would otherwise fall back to, so there is no "no compatible ACK
        // feedback yet" case left to express with `None`.
        SenderRto::base_timeout_micros(Some((self.sender_rtt_micros, self.sender_rtt_var_micros)))
    }

    /// This sender's smoothed RTT and RTT variance, in microseconds.
    #[must_use]
    pub fn rtt_estimate_micros(&self) -> (u32, u32) {
        (self.sender_rtt_micros, self.sender_rtt_var_micros)
    }

    /// Start a fresh RTO epoch, returning the timeout to program.
    pub fn rto_start(&mut self) -> u64 {
        self.rto.start(self.rto_base_timeout_micros())
    }

    /// Reprogram the RTO epoch from the instant the pending blind probe was
    /// actually submitted, returning the timeout to program.
    ///
    /// Distinct from [`Self::rto_start`]: this preserves the accumulated
    /// backoff, because a submission is not ACK progress.
    pub fn rto_rearm(&mut self) -> u64 {
        self.rto.rearm(self.rto_base_timeout_micros())
    }

    /// Stop the RTO epoch: nothing submitted is outstanding any more.
    pub fn rto_stop(&mut self) {
        self.rto.stop();
    }

    /// Record an RTO expiry, returning the backed-off timeout to program.
    /// This is also LiveCC's RTO event: the pacing period is recomputed.
    pub fn rto_expire(&mut self) -> u64 {
        self.update_pacing_period();
        self.rto.expire(self.rto_base_timeout_micros())
    }

    /// Whether an RTO epoch is running.
    #[must_use]
    pub fn rto_is_armed(&self) -> bool {
        self.rto.is_armed()
    }

    /// Consecutive RTO expiries without cumulative ACK progress.
    #[must_use]
    pub fn rto_backoffs(&self) -> u32 {
        self.rto.backoffs()
    }

    /// Apply a Full/Small ACK's advertised receive window.
    ///
    /// `ack_seq` is the ACK's cumulative position (the receiver's next
    /// expected sequence) and `advertised_free` is the free receive-buffer
    /// size it carries, in packets. This mirrors libsrt `processCtrlAck`:
    /// the advertised value replaces the relative `Self::flow_window` and
    /// the cumulative anchor moves to `ack_seq`. The advertised value is
    /// clamped to the handshake-negotiated window to preserve the sender's
    /// ceiling against inflated advertisements; the effective boundary is
    /// still `ack_seq + min(flow_window, negotiated_window)`. A later Lite
    /// ACK subtracts its cumulative progress from the relative window while
    /// advancing the anchor, so slot recycling is impossible until a new
    /// advertisement or TLPKTDROP credit changes the balance.
    ///
    /// A stale ACK below the virtual physical front (`oldest_unacked` plus
    /// pending TLPKTDROP tombstones) is ignored, as libsrt gates this on its
    /// fake-ACK-advanced `m_iSndLastAck`; a duplicate ACK at the current base
    /// still applies its advertisement.
    pub fn set_peer_window(&mut self, ack_seq: u32, advertised_free: u32) {
        if ack_seq & !SEQUENCE_MASK != 0 {
            return;
        }
        // A stale Full/Small ACK below the virtual physical front (the
        // oldest unacked sequence plus pending TLPKTDROP tombstones) must
        // not replace the relative flow window, even from a direct caller.
        if sequence_less_than(ack_seq, self.physical_front_sequence()) {
            return;
        }
        let free = advertised_free.min(self.negotiated_window);
        // In normal call order `handle_ack` has already moved
        // `oldest_unacked` to `ack_seq`, so the delta is zero and the
        // relative window is exactly the advertisement. A direct caller may
        // anchor the advertisement ahead of (or behind) the current base;
        // express that boundary relative to `oldest_unacked` so the window
        // limit and remaining credit keep their previous meaning.
        let delta = ack_seq.wrapping_sub(self.oldest_unacked) & SEQUENCE_MASK;
        let signed_delta = if delta <= 0x3FFF_FFFF {
            i64::from(delta)
        } else {
            i64::from(delta) - 0x8000_0000
        };
        let relative = i64::from(free) + signed_delta;
        self.flow_window = relative.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    }

    /// Set the maximum bandwidth (equivalent to `SRTO_MAXBW`, bytes/sec).
    /// Immediately recomputes the pacing interval (equivalent to libsrt's
    /// `LiveCC::setMaxBW` -> `updatePktSndPeriod`, `srtcore/congctl.cpp`).
    /// If `bytes_per_sec` is 0, falls back to
    /// `DEFAULT_MAX_BANDWIDTH_BYTES_PER_SEC`, matching libsrt.
    pub fn set_max_bandwidth(&mut self, bytes_per_sec: u64) {
        self.max_bandwidth_bytes_per_sec = if bytes_per_sec == 0 {
            DEFAULT_MAX_BANDWIDTH_BYTES_PER_SEC
        } else {
            bytes_per_sec
        };
        self.packet_send_period_overridden = false;
        self.recompute_packet_send_period();
    }

    /// Set source-relative pacing from `SRTO_INPUTBW` and `SRTO_OHEADBW`.
    /// The explicit maximum-bandwidth mode takes precedence at connection
    /// setup; this method is used only when no maximum is configured.
    pub fn set_input_bandwidth(&mut self, input_bytes_per_sec: u64, overhead_percent: u8) {
        self.max_bandwidth_bytes_per_sec =
            input_bytes_per_sec.saturating_mul(100 + u64::from(overhead_percent)) / 100;
        self.packet_send_period_overridden = false;
        self.recompute_packet_send_period();
    }

    fn record_first_transmission(&mut self, size: usize) {
        self.total_sent += 1;
        self.total_bytes_sent += size as u64;
        self.total_srt_bytes_sent = self
            .total_srt_bytes_sent
            .saturating_add((size + usize::from(self.data_overhead)) as u64);
        self.record_payload_size(size);
    }

    /// LiveCC's send event (draft-sharabayko-srt-01 §5.1.2 step 1; libsrt
    /// `LiveCC::updatePayloadSize` on `TEV_SEND`, raised for every packed
    /// DATA packet): fold one original or retransmitted payload into the
    /// average the pacing period is computed from.
    fn record_payload_size(&mut self, size: usize) {
        self.avg_payload_size = (self.avg_payload_size * (AVG_PAYLOAD_SIZE_IIR_LEN - 1.0)
            + size as f64)
            / AVG_PAYLOAD_SIZE_IIR_LEN;
    }

    /// LiveCC's ACK and RTO events (draft-sharabayko-srt-01 §5.1.2 steps 2
    /// and 3; libsrt `LiveCC::onAck`/`onRTO`): recompute the pacing period
    /// from the current payload average, unless an explicit period is set.
    /// Runs on every ACK, as the draft words it ("on an acknowledgement
    /// packet reception"). libsrt skips Light and repeated Full ACKs, so
    /// this is an intentional difference: when sends change the payload
    /// average between ACKs, the period can follow it one ACK earlier.
    fn update_pacing_period(&mut self) {
        if !self.packet_send_period_overridden {
            self.recompute_packet_send_period();
        }
    }

    /// Compute the packet send interval from the average wire packet size and
    /// maximum bandwidth (equivalent to libsrt's
    /// `LiveCC::updatePktSndPeriod`, `srtcore/congctl.cpp`).
    fn recompute_packet_send_period(&mut self) {
        let wire_packet_size = self.avg_payload_size + f64::from(self.data_overhead);
        let period_us = 1_000_000.0 * wire_packet_size / self.max_bandwidth_bytes_per_sec as f64;
        let scaled = (period_us * 65_536.0).round() as u64;
        (self.packet_send_period, self.packet_send_period_fraction) = if scaled < 65_536 {
            // Below one microsecond: no more than one packet per microsecond
            // (or unpaced below half of one), as before; no fraction.
            (period_us.round() as u64, 0)
        } else {
            (scaled >> 16, scaled as u16)
        };
    }

    /// Add a payload to the buffer and produce header + payload for wire encoding.
    pub fn push(
        &mut self,
        payload: Vec<u8>,
        timestamp: u32,
        dest_socket_id: u32,
        now: Timestamp,
    ) -> Option<(DataHeader, Bytes)> {
        self.push_with_sequence(payload, timestamp, dest_socket_id, now, self.next_seq)
    }

    /// Push a packet using an externally coordinated sequence number.
    pub fn push_with_sequence(
        &mut self,
        payload: Vec<u8>,
        timestamp: u32,
        dest_socket_id: u32,
        now: Timestamp,
        sequence_number: u32,
    ) -> Option<(DataHeader, Bytes)> {
        self.push_impl(
            Bytes::from(payload),
            timestamp,
            dest_socket_id,
            now,
            sequence_number,
        )
    }

    /// Push with a shared payload — the fan-out path.
    pub fn push_shared(
        &mut self,
        payload: Bytes,
        timestamp: u32,
        dest_socket_id: u32,
        now: Timestamp,
    ) -> Option<(DataHeader, Bytes)> {
        self.push_shared_with_sequence(payload, timestamp, dest_socket_id, now, self.next_seq)
    }

    /// Push shared payload with an externally coordinated sequence number.
    pub fn push_shared_with_sequence(
        &mut self,
        payload: Bytes,
        timestamp: u32,
        dest_socket_id: u32,
        now: Timestamp,
        sequence_number: u32,
    ) -> Option<(DataHeader, Bytes)> {
        self.push_impl(payload, timestamp, dest_socket_id, now, sequence_number)
    }

    fn push_impl(
        &mut self,
        retained: Bytes,
        timestamp: u32,
        dest_socket_id: u32,
        now: Timestamp,
        sequence_number: u32,
    ) -> Option<(DataHeader, Bytes)> {
        if !self.can_send() || sequence_number != self.next_seq {
            return None;
        }

        let message_number = self.next_msg;
        let payload_len = retained.len();
        let wire_payload = retained.clone();

        self.packets
            .insert(
                sequence_number,
                SentPacket {
                    position: PacketPosition::Single,
                    order_flag: false,
                    message_number,
                    timestamp,
                    payload: retained,
                    sent_time: now,
                    retransmit_count: 0,
                    retransmitted_at: 0,
                    crypto_stamp: None,
                    dropped: false,
                    submitted: false,
                    drop_notified: false,
                    retransmit_waiting: false,
                },
            )
            .expect("alias-free live span checked by can_send");

        let header = DataHeader {
            sequence_number,
            position: PacketPosition::Single,
            order_flag: false,
            retransmitted: false,
            message_number,
            timestamp,
            dest_socket_id,
        };

        self.record_first_transmission(payload_len);

        self.next_seq = self.next_seq.wrapping_add(1) & 0x7FFF_FFFF;
        self.next_msg = next_message_number(self.next_msg);

        Some((header, wire_payload))
    }

    /// Split a large message and send it.
    pub fn push_message(
        &mut self,
        payload: &[u8],
        max_payload_size: usize,
        timestamp: u32,
        dest_socket_id: u32,
        now: Timestamp,
    ) -> Vec<(DataHeader, Bytes)> {
        if max_payload_size == 0 {
            return Vec::new();
        }
        let total_chunks = payload.len().div_ceil(max_payload_size);
        if !self.can_send_message(total_chunks) {
            return Vec::new();
        }
        let mut results = Vec::with_capacity(total_chunks);

        for (i, chunk) in payload.chunks(max_payload_size).enumerate() {
            let position = match (i, total_chunks) {
                (0, 1) => PacketPosition::Single,
                (0, _) => PacketPosition::First,
                (n, total) if n == total - 1 => PacketPosition::Last,
                _ => PacketPosition::Middle,
            };

            let retained = Bytes::copy_from_slice(chunk);
            let chunk_len = retained.len();
            let wire_payload = retained.clone();

            self.packets
                .insert(
                    self.next_seq,
                    SentPacket {
                        position,
                        order_flag: true,
                        message_number: self.next_msg,
                        timestamp,
                        payload: retained,
                        sent_time: now,
                        retransmit_count: 0,
                        retransmitted_at: 0,
                        crypto_stamp: None,
                        dropped: false,
                        submitted: false,
                        drop_notified: false,
                        retransmit_waiting: false,
                    },
                )
                .expect("alias-free live span checked by can_send");

            let header = DataHeader {
                sequence_number: self.next_seq,
                position,
                order_flag: true,
                retransmitted: false,
                message_number: self.next_msg,
                timestamp,
                dest_socket_id,
            };

            self.record_first_transmission(chunk_len);

            self.next_seq = self.next_seq.wrapping_add(1) & 0x7FFF_FFFF;
            results.push((header, wire_payload));
        }

        if !results.is_empty() {
            self.next_msg = next_message_number(self.next_msg);
        }

        results
    }

    /// Push a packet and mark its datagram as actually transmitted.
    ///
    /// The window/ACK/NAK mechanics tests need the state a real sender has
    /// once `poll_output_into` has materialized a datagram: a peer's loss
    /// report is only credible for positions that were on the wire, and the
    /// loss-report path now rejects reports naming positions that were not.
    #[cfg(test)]
    pub fn push_submitted(
        &mut self,
        payload: Vec<u8>,
        timestamp: u32,
        dest_socket_id: u32,
        now: Timestamp,
    ) -> Option<(DataHeader, Bytes)> {
        let pushed = self.push(payload, timestamp, dest_socket_id, now)?;
        self.note_data_submitted(pushed.0.sequence_number);
        Some(pushed)
    }

    /// Get a packet to retransmit at `now`, charging it to the pacing
    /// schedule (see [`Self::retransmit_pacing_wait`]) and recording when it
    /// went, so a NAK the peer sent before it could have arrived does not
    /// queue it again (see [`Self::retransmit_suppression_micros`]).
    ///
    /// `entry.sent_time` is left at its original send time and never
    /// updated (the same intent as libsrt's `CSndBuffer::Block::m_tsOriginTime`
    /// -- see `srtcore/buffer_snd.h`/`.cpp`. Rewriting it to the current time
    /// on every retransmit would make TLPKTDROP non-monotonic in sequence
    /// order: a retransmitted old packet would be "rejuvenated" and could end
    /// up expiring after a newer packet that was never retransmitted. That
    /// also defeats TLPKTDROP's purpose -- cleanly giving up once the
    /// delivery deadline passes, to bound latency -- since a packet
    /// retransmitted repeatedly would then never expire.)
    pub fn pop_retransmit(
        &mut self,
        dest_socket_id: u32,
        now: Timestamp,
    ) -> Option<(DataHeader, Bytes)> {
        // A NAK storm followed by an ACK can leave a long run of stale
        // entries at the front; one call skips a bounded number of them and
        // leaves the rest for the next (the caller continues while
        // `has_retransmit` still counts live ones).
        for _ in 0..MAX_STALE_RETRANSMITS_SKIPPED_PER_POP {
            let seq = self.loss_list.pop_front()?;
            count_work!(RetransmitEntriesVisited);
            if let Some(entry) = self.packets.pop_retransmit_slot(seq) {
                if entry.dropped {
                    // A tombstone answers a repeated NAK with DROPREQ, never
                    // with DATA: its payload is gone and the peer has been
                    // told this message is dropped.
                    self.stale_retransmits = self.stale_retransmits.saturating_sub(1);
                    continue;
                }
                entry.note_retransmitted(now);
                let payload_len = entry.payload.len();
                let wire_bytes = (payload_len + usize::from(self.data_overhead)) as u64;
                let retransmission = (
                    DataHeader {
                        sequence_number: seq,
                        position: entry.position,
                        order_flag: entry.order_flag,
                        retransmitted: true,
                        message_number: entry.message_number,
                        timestamp: entry.timestamp,
                        dest_socket_id,
                    },
                    entry.payload.clone(),
                );
                self.total_retransmits += 1;
                self.total_srt_bytes_sent = self.total_srt_bytes_sent.saturating_add(wire_bytes);
                self.total_retransmitted_srt_bytes = self
                    .total_retransmitted_srt_bytes
                    .saturating_add(wire_bytes);
                self.record_retransmit_send_time(now);
                self.record_payload_size(payload_len);
                return Some(retransmission);
            }
            self.stale_retransmits = self.stale_retransmits.saturating_sub(1);
        }
        None
    }

    /// Microseconds until the retransmission schedule has a slot (0: one
    /// may go now).
    ///
    /// Retransmissions are paced at the configured bandwidth, so a peer's
    /// loss reports cannot make them leave faster than that; libsrt's
    /// `CUDT::packData` (core.cpp:10250-10413) paces every packet it sends,
    /// retransmissions included. They keep their own schedule rather than
    /// the new-data one (`next_send_due`): `send`/`send_shared` do not wait
    /// for that one and push it one period ahead per packet, so an unpaced
    /// burst of N packets would hold the first retransmission back N
    /// periods (at 6 Mbit/s, a 300-packet I-frame is about 0.5 s). With
    /// paced new data the two schedules together allow up to twice the
    /// configured rate.
    pub fn retransmit_pacing_wait(&self, now: Timestamp) -> u64 {
        if self.packet_send_period == 0 {
            return 0;
        }
        self.retransmit_due - now
    }

    /// Charge one retransmission at `now` to the retransmission schedule.
    ///
    /// Unlike a first transmission (see [`Self::record_send_time`]), a
    /// retransmission keeps the schedule's phase and repays missed slots,
    /// as libsrt repays its accumulated `m_tdSendTimeDiff` while it has
    /// packets to send: a transport that wakes once a millisecond would
    /// otherwise cap retransmission at one packet per wake. The repaid debt
    /// is capped at `RETRANSMIT_PACING_BURST` slots, so after an idle
    /// schedule at most that many go at once.
    fn record_retransmit_send_time(&mut self, now: Timestamp) {
        let period = self.fresh_pacing_step();
        if period == 0 {
            return;
        }
        let oldest_slot = now
            .as_micros()
            .saturating_sub(period.saturating_mul(RETRANSMIT_PACING_BURST - 1));
        let slot = self.retransmit_due.as_micros().max(oldest_slot);
        self.retransmit_due = Timestamp::from_micros(slot.saturating_add(period));
    }

    /// How long after a packet's retransmission a peer loss report naming it
    /// is held back instead of queuing it again: this sender's own smoothed
    /// RTT estimate, but at least `MIN_RETRANSMIT_SUPPRESSION_MICROS`.
    ///
    /// A report arriving within one RTT of the retransmission left the peer
    /// before the retransmission could have reached it, so it carries no
    /// news. Both srt-rs and libsrt receivers repeat their whole loss list
    /// every `P = max((RTT + 4*RTTVar) / 2, 20 ms)` (`srt_receiver.rs`
    /// `nak_interval`, libsrt `LiveCC::updateNAKInterval`), so when
    /// `P < RTT` the next report is such a duplicate and is held back. The
    /// one after it arrives `2P >= RTT + 4*RTTVar` after the retransmission,
    /// past the interval, and re-sends: a lost retransmission is repaired by
    /// the first report the peer sent after it should have arrived. libsrt's
    /// own rule (`CUDT::checkRexmitRightTime`, core.cpp:9827-9862) holds back
    /// for `RTT - 4*RTTVar`, which is nothing once the variance reaches a
    /// quarter of the RTT.
    ///
    /// The RTT estimate comes from the peer's ACKs, so the floor keeps a peer
    /// reporting a tiny RTT from collapsing the interval: at most one repeat
    /// per 20 ms re-sends what a report names, and pacing at the configured
    /// bandwidth bounds the rest. A conforming receiver's periodic reports
    /// are at least 20 ms apart anyway, so the floor holds back at most one
    /// of them: the next arrives within `20 ms + P` of the retransmission.
    pub fn retransmit_suppression_micros(&self) -> u64 {
        u64::from(self.sender_rtt_micros).max(MIN_RETRANSMIT_SUPPRESSION_MICROS)
    }

    /// Process an ACK and release the buffer. This is also LiveCC's ACK
    /// event: the pacing period is recomputed.
    ///
    /// `ack_seq` is the next expected sequence number (everything below it is
    /// ACKed). ACKs below `Self::physical_front_sequence` are stale after a
    /// TLPKTDROP: they retire no partial tombstone prefix and do not debit the
    /// Lite flow balance.
    pub fn handle_ack(&mut self, ack_seq: u32) {
        self.total_acks_received = self.total_acks_received.saturating_add(1);
        let oldest_before = self.oldest_unacked;
        let ack_is_current = self.ack_is_current(ack_seq);
        let (acked, tombstones_retired) = if ack_is_current {
            self.discard_acked_internal(ack_seq)
        } else {
            // Below the virtual physical front (e.g. entering only part of
            // the pending tombstone prefix): libsrt's updateSndLossListOnACK
            // sees a non-positive offset from its fake-ACK base and retires
            // nothing, and its Lite/Full flow formulas skip the ACK as stale.
            (0, 0)
        };
        self.total_bytes_acked = self.total_bytes_acked.saturating_add(acked);
        if ack_is_current && self.oldest_unacked != oldest_before {
            // libsrt processCtrlAck Lite branch: a cumulative ACK consumes
            // the relative flow window by its progress as the anchor
            // (`oldest_unacked`) advances; this also runs before
            // set_peer_window for a Full/Small ACK, which then overwrites
            // the relative balance with the advertisement.
            //
            // A TLPKTDROP tombstone retired by this ACK may not have been
            // credited yet: `drop_expired` marks tombstones immediately but
            // only `retire_notified_drops` (after the DROPREQ leaves) adds
            // their drop credit. An ACK at or past the virtual physical
            // front credits those tombstones before subtracting live
            // progress, matching libsrt's immediate fake-ACK plus peer-ACK
            // progression; an ACK below that front never reaches this block.
            let progress = self.oldest_unacked.wrapping_sub(oldest_before) & SEQUENCE_MASK;
            let progress = i32::try_from(progress).unwrap_or(i32::MAX);
            let tombstones = i32::try_from(tombstones_retired).unwrap_or(i32::MAX);
            let live_progress = progress.saturating_sub(tombstones);
            self.flow_window = self
                .flow_window
                .saturating_add(tombstones)
                .saturating_sub(live_progress);
        }
        // Applied or not, an ACK no later than the base is the peer's word
        // that it holds everything before it: a NAK into that is stale. Only
        // one within a window of the base is credible; one further behind
        // (stale or spoofed) would, once the base moves on, wrap to read as
        // ahead of it.
        if ack_seq & !SEQUENCE_MASK == 0
            && self.oldest_unacked.wrapping_sub(ack_seq) & SEQUENCE_MASK <= self.negotiated_window
            && self
                .peer_ack()
                .is_none_or(|acked| sequence_less_than(acked, ack_seq))
        {
            self.peer_ack = ack_seq;
        }
        self.update_pacing_period();
    }

    /// `peer_ack` before the peer sent an ACK since the sequence was set.
    const NO_PEER_ACK: u32 = u32::MAX;

    /// The newest cumulative ACK the peer sent since the sequence was set.
    fn peer_ack(&self) -> Option<u32> {
        (self.peer_ack != Self::NO_PEER_ACK).then_some(self.peer_ack)
    }

    /// Discard as `discard_acked(seq)` would for every `seq` of
    /// `first..=last` in turn, in one call: the largest of them that lies
    /// after the oldest unacknowledged packet and no later than the next
    /// sequence to send is the one that takes effect.
    pub(crate) fn discard_acked_within(&mut self, first: u32, last: u32) -> u64 {
        let span = self.next_seq.wrapping_sub(self.oldest_unacked) & SEQUENCE_MASK;
        let last_distance = last.wrapping_sub(self.oldest_unacked) & SEQUENCE_MASK;
        let next_distance = self.next_seq.wrapping_sub(first) & SEQUENCE_MASK;
        let target = if last_distance != 0 && last_distance <= span {
            last
        } else if span != 0 && next_distance <= last.wrapping_sub(first) & SEQUENCE_MASK {
            self.next_seq
        } else {
            return 0;
        };
        self.discard_acked(target)
    }

    /// Discard acknowledged packets without recording a peer ACK. This is
    /// used by local sequence reconciliation paths.
    /// Returns the payload bytes of the live (not locally dropped) packets it
    /// retired.
    pub(crate) fn discard_acked(&mut self, ack_seq: u32) -> u64 {
        self.discard_acked_internal(ack_seq).0
    }

    /// [`Self::discard_acked`] returning both live payload bytes and the
    /// number of TLPKTDROP tombstones retired by the prefix.
    fn discard_acked_internal(&mut self, ack_seq: u32) -> (u64, u32) {
        if ack_seq & !SEQUENCE_MASK != 0 {
            return (0, 0);
        }

        let ack_distance = ack_seq.wrapping_sub(self.oldest_unacked) & SEQUENCE_MASK;
        let in_flight_span = self.next_seq.wrapping_sub(self.oldest_unacked) & SEQUENCE_MASK;
        if ack_distance == 0 || ack_distance > in_flight_span {
            return (0, 0);
        }
        let mut live_bytes_discarded = 0u64;

        let mut stale_count = 0;
        let mut tombstones_discarded = 0;
        let mut live_submitted_discarded = 0u32;
        let mut released_stamps = Vec::new();
        self.packets.discard_acked_prefix(
            self.oldest_unacked,
            ack_seq,
            |entry: &SentPacket, was_retransmit_queued| {
                if was_retransmit_queued {
                    stale_count += 1;
                }
                if entry.dropped {
                    tombstones_discarded += 1;
                } else {
                    live_bytes_discarded += entry.payload.len() as u64;
                    if entry.submitted {
                        live_submitted_discarded += 1;
                    }
                    if let Some(stamp) = entry.crypto_stamp {
                        released_stamps.push(stamp.key_flag);
                    }
                }
            },
        );
        self.stale_retransmits = self.stale_retransmits.saturating_add(stale_count);
        self.dropped_retained = self.dropped_retained.saturating_sub(tombstones_discarded);
        self.live_submitted_count = self
            .live_submitted_count
            .saturating_sub(live_submitted_discarded);
        for key_flag in released_stamps {
            self.count_retained_stamp(key_flag, false);
        }

        self.oldest_unacked = ack_seq;
        // Records the ACK retired entirely leave in one step: they are the
        // front of the sequence-ordered list.
        let retired_records = self.drop_records_before(ack_seq);
        self.drop_records.drain(..retired_records);
        // The frontier must never trail what the peer has just confirmed --
        // the connection layer already rejects any ACK beyond it, so this is
        // a consistency floor rather than a normal advance path (a resync
        // that rebases `oldest_unacked` ahead of a stale `justified_frontier`
        // is the one caller-reachable case).
        if sequence_less_than(self.justified_frontier, self.oldest_unacked) {
            self.justified_frontier = self.oldest_unacked;
        }
        self.compact_stale_retransmits(STALE_RETRANSMITS_CHECKED_PER_CALL);
        self.packets
            .release_retired(MAX_ACKED_PAGES_RELEASED_PER_VISIT);
        (live_bytes_discarded, tombstones_discarded)
    }

    /// Drop the next acknowledged packets a large cumulative ACK left for a
    /// later visit; returns whether any are left. Everything an ACK changes
    /// (the frontier, every count, crypto-generation retention) is settled
    /// when it is handled; only the payload memory is released here.
    pub fn release_acked_packets(&mut self) -> bool {
        self.packets
            .release_retired(MAX_ACKED_PAGES_RELEASED_PER_VISIT)
    }

    /// Whether acknowledged packets wait for [`Self::release_acked_packets`].
    pub fn has_acked_packets_to_release(&self) -> bool {
        self.packets.retired_pages() != 0
    }

    /// Process a NAK and add to the loss list.
    ///
    /// Test-only convenience wrapper for single-sequence loss lists.
    #[cfg(test)]
    pub fn handle_nak(&mut self, lost_sequences: &[u32]) {
        let ranges: Vec<LossRange> = lost_sequences
            .iter()
            .map(|&sequence| LossRange {
                first_seq: sequence,
                last_seq: sequence,
            })
            .collect();
        let _ = self.handle_nak_ranges(&ranges, Timestamp::default());
    }

    /// Validate a peer loss report completely, then commit it: either every
    /// requested position is a credible report and the whole NAK is applied,
    /// or nothing is.
    ///
    /// A loss report is evidence a receiver can only produce from what it has
    /// seen: a position it never received *while a later position arrived*.
    /// So every requested sequence must still be retained here, and each live
    /// one must have actually been transmitted -- a sequence this sender
    /// accepted but never submitted is invisible to the peer, and a future or
    /// already-retired sequence is not network loss. Any component that fails
    /// means the whole report is rejected, so a valid prefix cannot smuggle
    /// an impossible tail into the retransmission queue.
    ///
    /// Live positions are queued for DATA retransmission; tombstoned ones
    /// (messages already given up as too late) are returned for a repeated
    /// DROPREQ, capped per report so one NAK cannot be amplified into
    /// unbounded control traffic.
    ///
    /// This applies the whole report at once. A connection uses
    /// [`Self::receive_nak`], which bounds the work of one visit.
    pub fn handle_nak_ranges(
        &mut self,
        loss_ranges: &[LossRange],
        now: Timestamp,
    ) -> Result<Vec<DroppedMessage>, InvalidNak> {
        let span = self.nak_span(loss_ranges)?;
        let mut report = self.pending_nak(loss_ranges.to_vec(), span, now);
        loop {
            let mut budget = u32::MAX;
            match self.advance_nak(&mut report, &mut budget) {
                NakStep::Pending => {}
                NakStep::Invalid => return Err(InvalidNak),
                NakStep::Applied(dropped) => return Ok(dropped),
            }
        }
    }

    /// Take a peer loss report, with the semantics of
    /// [`Self::handle_nak_ranges`], spending at most
    /// `MAX_NAK_POSITIONS_PER_VISIT` positions now.
    ///
    /// A larger report is queued and finished by [`Self::continue_naks`],
    /// still all-or-none: it is validated against the window as it was when
    /// it arrived. A position the peer acknowledged after that still counts
    /// as retained, and a position sent after that does not count as sent.
    /// A report that validates within the budget is committed at once (at
    /// most its span more work). The queued reports never name more than a
    /// window: a report that would exceed that is shed before anything of it
    /// is applied, and the peer's periodic NAK reports it again.
    pub fn receive_nak(
        &mut self,
        loss_ranges: Vec<LossRange>,
        now: Timestamp,
    ) -> Result<NakReceipt, InvalidNak> {
        let span = self.nak_span(&loss_ranges)?;
        if span > MAX_NAK_POSITIONS_PER_VISIT && self.nak_queue_is_full(span) {
            return Ok(NakReceipt::Shed);
        }
        let mut report = self.pending_nak(loss_ranges, span, now);
        let mut budget = MAX_NAK_POSITIONS_PER_VISIT;
        let mut step = self.advance_nak(&mut report, &mut budget);
        if matches!(step, NakStep::Pending)
            && report.committing
            && span <= MAX_NAK_POSITIONS_PER_VISIT
        {
            let mut commit_budget = span;
            step = self.advance_nak(&mut report, &mut commit_budget);
        }
        match step {
            // Still validating: nothing of it is applied yet, so shedding
            // it here is clean.
            NakStep::Pending if !report.committing && self.nak_queue_is_full(span) => {
                Ok(NakReceipt::Shed)
            }
            NakStep::Pending => {
                self.pending_naks.push_back(report);
                Ok(NakReceipt::Deferred)
            }
            NakStep::Invalid => Err(InvalidNak),
            NakStep::Applied(dropped) => Ok(NakReceipt::Applied(dropped)),
        }
    }

    /// Whether queueing a report of `span` positions would make the queued
    /// reports name more than a window. An empty queue takes any report:
    /// `nak_span` already bounds one report by the window.
    fn nak_queue_is_full(&self, span: u32) -> bool {
        let queued = self
            .pending_naks
            .iter()
            .fold(0u32, |total, report| total.saturating_add(report.span));
        queued != 0 && queued.saturating_add(span) > self.negotiated_window
    }

    /// Continue the queued loss reports, oldest first, for one visit.
    pub fn continue_naks(&mut self) -> NakProgress {
        let mut progress = NakProgress::default();
        let mut budget = MAX_NAK_POSITIONS_PER_VISIT;
        while budget != 0
            && let Some(mut report) = self.pending_naks.pop_front()
        {
            match self.advance_nak(&mut report, &mut budget) {
                NakStep::Pending => {
                    self.pending_naks.push_front(report);
                    break;
                }
                NakStep::Invalid => progress.rejected += 1,
                NakStep::Applied(dropped) => {
                    progress.dropped.extend(dropped);
                    progress.credible_at = Some(report.arrived_at);
                }
            }
        }
        progress
    }

    /// Whether a queued loss report waits for [`Self::continue_naks`].
    pub fn has_pending_nak(&self) -> bool {
        !self.pending_naks.is_empty()
    }

    /// Positions a report names, rejecting one that names more than the
    /// negotiated window (no credible report can).
    fn nak_span(&self, loss_ranges: &[LossRange]) -> Result<u32, InvalidNak> {
        let mut requested_span = 0u32;
        for loss in loss_ranges {
            let first_seq = loss.first_seq & SEQUENCE_MASK;
            let last_seq = loss.last_seq & SEQUENCE_MASK;
            let count = (last_seq.wrapping_sub(first_seq) & SEQUENCE_MASK).saturating_add(1);
            requested_span = requested_span.saturating_add(count);
            if requested_span > self.negotiated_window {
                return Err(InvalidNak);
            }
        }
        Ok(requested_span)
    }

    fn pending_nak(&self, ranges: Vec<LossRange>, span: u32, now: Timestamp) -> PendingNak {
        PendingNak {
            next: ranges
                .first()
                .map_or(0, |loss| loss.first_seq & SEQUENCE_MASK),
            ranges,
            span,
            range: 0,
            committing: false,
            tombstones: Vec::new(),
            seen_starts: BTreeSet::new(),
            known_run: None,
            acked_end: self.peer_ack(),
            retired_from: self.oldest_unacked,
            sent_end: self.next_seq,
            newest_submitted: self.newest_submitted,
            arrived_at: now,
        }
    }

    /// Validate, then commit, the next positions of `report`, charging each
    /// position (and each tombstone run walked) to `budget`.
    ///
    /// Validation records the tombstoned messages the report touches.
    /// `known_run` caches the most recently discovered tombstone run's
    /// `(first, last)` bounds so a report spanning one heavily fragmented
    /// dropped message steps over the run instead of re-walking it per
    /// position (`tombstone_range` is O(run length)). `seen_starts` catches
    /// two requested ranges landing on the same run: an O(log D) lookup by
    /// each run's first sequence, D the distinct runs found so far. Together
    /// this keeps validation at O(requested span + D log D).
    ///
    /// Commit happens only after the last position validated; it queues live
    /// positions for retransmission in chunks of the remaining budget.
    fn advance_nak(&mut self, report: &mut PendingNak, budget: &mut u32) -> NakStep {
        if !report.committing
            && let Err(step) = self.validate_nak(report, budget)
        {
            return step;
        }
        self.commit_nak(report, budget)
    }

    /// Validate `report` range by range; `Ok` once every position is
    /// credible and the report is ready to commit, else the step to return.
    fn validate_nak(&mut self, report: &mut PendingNak, budget: &mut u32) -> Result<(), NakStep> {
        while let Some(last_seq) = report
            .ranges
            .get(report.range)
            .map(|loss| loss.last_seq & SEQUENCE_MASK)
        {
            match self.validate_nak_range(report, last_seq, budget) {
                None => return Err(NakStep::Invalid),
                Some(false) => return Err(NakStep::Pending),
                Some(true) => {
                    report.range += 1;
                    if let Some(loss) = report.ranges.get(report.range) {
                        report.next = loss.first_seq & SEQUENCE_MASK;
                    }
                }
            }
        }
        // Only a validated report reaches here, so this is the one place
        // `total_naks_received` is allowed to move: an impossible report is
        // not evidence the peer is alive and playing by the protocol.
        self.total_naks_received = self.total_naks_received.saturating_add(1);
        report.committing = true;
        report.range = 0;
        report.next = report
            .ranges
            .first()
            .map_or(0, |loss| loss.first_seq & SEQUENCE_MASK);
        Ok(())
    }

    /// Queue a validated report's positions for retransmission, at most
    /// `budget` of them; `Applied` once the last range is queued.
    fn commit_nak(&mut self, report: &mut PendingNak, budget: &mut u32) -> NakStep {
        while let Some(last_seq) = report
            .ranges
            .get(report.range)
            .map(|loss| loss.last_seq & SEQUENCE_MASK)
        {
            if *budget == 0 {
                return NakStep::Pending;
            }
            let remaining = (last_seq.wrapping_sub(report.next) & SEQUENCE_MASK) + 1;
            let chunk = remaining.min(*budget);
            let chunk_last = report.next.wrapping_add(chunk - 1) & SEQUENCE_MASK;
            count_work!(NakPositionsVisited, u64::from(chunk));
            self.queue_loss_range(report.next, chunk_last, report.arrived_at);
            *budget -= chunk;
            if chunk == remaining {
                report.range += 1;
                if let Some(loss) = report.ranges.get(report.range) {
                    report.next = loss.first_seq & SEQUENCE_MASK;
                }
            } else {
                report.next = chunk_last.wrapping_add(1) & SEQUENCE_MASK;
            }
        }
        NakStep::Applied(self.serve_dropreqs(std::mem::take(&mut report.tombstones)))
    }

    /// Validate the current range of `report` from `report.next` up to
    /// `last_seq`: `Some(true)` once it is all credible, `Some(false)` when
    /// `budget` ran out first (`report.next` is then the first position left
    /// to check), `None` at a position no peer could have reported.
    fn validate_nak_range(
        &self,
        report: &mut PendingNak,
        last_seq: u32,
        budget: &mut u32,
    ) -> Option<bool> {
        let mut sequence = report.next;
        let mut left = *budget;
        let done = loop {
            if left == 0 {
                break false;
            }
            left -= 1;
            count_work!(NakPositionsVisited);
            sequence = self.validate_nak_position(report, sequence, last_seq, &mut left)?;
            if sequence == last_seq {
                break true;
            }
            sequence = sequence.wrapping_add(1) & SEQUENCE_MASK;
        };
        report.next = sequence;
        *budget = left;
        Some(done)
    }

    /// Validate `sequence`, one position of a range ending at `last_seq`;
    /// returns the last position the check covered (a whole known tombstone
    /// run, acknowledged or below-base range is stepped over), `None` if no
    /// peer could have reported it.
    ///
    /// Credible means below the base when the report arrived (skipped if the
    /// peer had acknowledged it, else answered with a DROPREQ), or retained
    /// then and either a tombstone or submitted by then. A position missing
    /// now at or after the base was never sent or is outside the retained
    /// span, unless an ACK retired it since the report arrived.
    fn validate_nak_position(
        &self,
        report: &mut PendingNak,
        sequence: u32,
        last_seq: u32,
        budget: &mut u32,
    ) -> Option<u32> {
        if let Some((first, last)) = report.known_run
            && !sequence_less_than(sequence, first)
            && !sequence_less_than(last, sequence)
        {
            return Some(if sequence_less_than(last, last_seq) {
                last
            } else {
                last_seq
            });
        }
        report.known_run = None;
        if let Some(last) = Self::skip_nak_acked(report, sequence, last_seq, budget) {
            return Some(last);
        }
        if sequence_less_than(sequence, report.retired_from) {
            return Some(Self::record_nak_retired(report, sequence, last_seq, budget));
        }
        // Retained and sent when the report arrived: anything else is a
        // position the peer could not have observed, even if it was sent, or
        // sent and retired, since.
        let at_arrival = !sequence_less_than(sequence, report.retired_from)
            && sequence_less_than(sequence, report.sent_end);
        let credible = at_arrival
            && match self.packets.get(sequence) {
                Some(entry) if entry.dropped => {
                    report.known_run = Some(self.record_nak_tombstone(report, sequence, budget));
                    true
                }
                Some(entry) => {
                    entry.submitted
                        && report
                            .newest_submitted
                            .is_some_and(|newest| !sequence_less_than(newest, sequence))
                }
                None => sequence_less_than(sequence, self.oldest_unacked),
            };
        credible.then_some(sequence)
    }

    /// Record the part of a range from `sequence` (up to `last_seq`) that
    /// lies below the sender's base for one DROPREQ with message number 0,
    /// as libsrt answers a NAK below `m_iSndLastAck`, its peer or fake ACK
    /// (`processCtrlLossReport`, core.cpp:9150-9200): retired as dropped,
    /// skipped by a resynchronization, or never sent here, it can no longer
    /// be sent. A range reaching the base is split; its retained part is
    /// retransmitted. Charges the part's span to `budget`; returns its last
    /// position.
    fn record_nak_retired(
        report: &mut PendingNak,
        sequence: u32,
        last_seq: u32,
        budget: &mut u32,
    ) -> u32 {
        let retired_last = report.retired_from.wrapping_sub(1) & SEQUENCE_MASK;
        let last = if sequence_less_than(retired_last, last_seq) {
            retired_last
        } else {
            last_seq
        };
        *budget = budget.saturating_sub(last.wrapping_sub(sequence) & SEQUENCE_MASK);
        if report.seen_starts.insert(sequence) {
            report.tombstones.push(DroppedMessage {
                message_number: 0,
                first_seq: sequence,
                last_seq: last,
            });
        }
        report.known_run = Some((sequence, last));
        last
    }

    /// Step over the part of a range from `sequence` (up to `last_seq`) that
    /// the peer had acknowledged when the report arrived, answering nothing:
    /// the report is stale (a later ACK overtook it), and a DROPREQ for a
    /// packet the peer holds could make a receiver discard it. Only a part
    /// below the base is ever skipped, so no floor can hide a live position.
    /// Charges the part's span to `budget`; `None` if `sequence` is not
    /// acknowledged.
    fn skip_nak_acked(
        report: &PendingNak,
        sequence: u32,
        last_seq: u32,
        budget: &mut u32,
    ) -> Option<u32> {
        let acked_end = report.acked_end?;
        // Both bounds are measured forward from `sequence`, so neither can
        // wrap into a skip past the other.
        if !sequence_less_than(sequence, acked_end)
            || !sequence_less_than(sequence, report.retired_from)
        {
            return None;
        }
        let to_acked = acked_end.wrapping_sub(sequence) & SEQUENCE_MASK;
        let to_base = report.retired_from.wrapping_sub(sequence) & SEQUENCE_MASK;
        let to_last = last_seq.wrapping_sub(sequence) & SEQUENCE_MASK;
        let span = (to_acked.min(to_base) - 1).min(to_last);
        *budget = budget.saturating_sub(span);
        Some(sequence.wrapping_add(span) & SEQUENCE_MASK)
    }

    /// Record the tombstone run holding `sequence` for DROPREQ, once per
    /// run, charging its span to `budget` as walking it once cost; returns
    /// the run.
    fn record_nak_tombstone(
        &self,
        report: &mut PendingNak,
        sequence: u32,
        budget: &mut u32,
    ) -> (u32, u32) {
        let run = self.tombstone_range(sequence);
        let (first_seq, last_seq) = (run.first_seq, run.last_seq);
        *budget = budget.saturating_sub(last_seq.wrapping_sub(first_seq) & SEQUENCE_MASK);
        if report.seen_starts.insert(first_seq) {
            report.tombstones.push(run);
        }
        (first_seq, last_seq)
    }

    /// The tombstoned messages one report is answered with: at most
    /// `MAX_DROPREQ_PER_NAK`, starting at a rotating offset so a range that
    /// never shrinks (the peer keeps repeating the same NAK) serves a
    /// different window of messages each time instead of stalling on the
    /// same first ones. See `dropreq_cursor`'s doc comment.
    fn serve_dropreqs(&mut self, tombstones: Vec<DroppedMessage>) -> Vec<DroppedMessage> {
        if tombstones.is_empty() {
            return tombstones;
        }
        let len = tombstones.len();
        let start = (self.dropreq_cursor as usize) % len;
        // Take the served window by index, without rotating the rest.
        let served: Vec<DroppedMessage> = (0..len.min(MAX_DROPREQ_PER_NAK))
            .map(|offset| {
                count_work!(DropreqRunsVisited);
                tombstones[(start + offset) % len].clone()
            })
            .collect();
        self.dropreq_cursor = self.dropreq_cursor.wrapping_add(served.len() as u16);
        served
    }

    /// Queue retained, live, transmitted packets intersecting one loss range
    /// that a report arriving at `arrived_at` may re-send: no retransmission
    /// still waiting to go out, and not retransmitted within
    /// [`Self::retransmit_suppression_micros`] before it. Counts each
    /// position queued as lost, as libsrt counts the positions a report
    /// newly inserts into its loss list (core.cpp:9194, 9218).
    fn queue_loss_range(&mut self, first_seq: u32, last_seq: u32, arrived_at: Timestamp) {
        let suppression = self.retransmit_suppression_micros();
        let packets = &mut self.packets;
        let loss_list = &mut self.loss_list;
        let mut queued = 0usize;
        packets.queue_loss_range(
            first_seq & SEQUENCE_MASK,
            last_seq & SEQUENCE_MASK,
            |entry: &SentPacket| {
                !entry.dropped
                    && !entry.retransmit_waiting
                    && !entry.retransmitted_within(arrived_at, suppression)
            },
            |sequence| {
                loss_list.push_back(sequence);
                queued += 1;
            },
        );
        self.total_lost = self.total_lost.saturating_add(queued as u64);
        self.compact_stale_retransmits(queued * STALE_RETRANSMITS_CHECKED_PER_PUSH);
    }

    /// Check up to `budget` entries of the stale-entry compaction pass (see
    /// [`RetransmitList`]), starting one past the threshold. A cumulative
    /// ACK or TLPKTDROP tick checks `STALE_RETRANSMITS_CHECKED_PER_CALL`;
    /// whatever pushes entries checks `STALE_RETRANSMITS_CHECKED_PER_PUSH`
    /// per entry pushed.
    fn compact_stale_retransmits(&mut self, budget: usize) {
        if !self.loss_list.compacting()
            && self.stale_retransmits <= STALE_RETRANSMIT_COMPACT_THRESHOLD
        {
            return;
        }
        let packets = &self.packets;
        let removed = self.loss_list.compact(budget, |sequence| {
            packets.retransmit_queued_contains(sequence)
        });
        self.stale_retransmits = self.stale_retransmits.saturating_sub(removed);
    }

    /// Retain measurements carried by the most recent compatible non-Light
    /// ACK, and fold the peer's reported RTT into this sender's own
    /// smoothed estimate.
    ///
    /// The draft's §4.10 RTT estimation is defined at whichever node is doing
    /// the estimating, from its own raw round-trip samples; a receiver's
    /// `rtt_micros` report is itself already smoothed at the receiver. This
    /// sender does not get raw round-trip samples of its own (it never sees a
    /// timestamp echo the way ACKACK gives the receiver one), so the input to
    /// its own §4.10 smoothing is the peer's report, treated as one more
    /// sample rather than substituted wholesale -- otherwise every such ACK
    /// would simply replace the sender's RTO input with whatever the peer
    /// last measured, which is exactly the smoothing the draft specifies
    /// against. The exception is the first real report: it replaces the
    /// initial 100/50 ms values, as libsrt's `processCtrlAck` does
    /// (core.cpp:8926-8936), instead of taking seconds of ACKs to converge
    /// from them; reports carrying the receiver's own initial values before
    /// that change nothing. `peer_feedback` keeps the raw, unsmoothed-by-us
    /// report for telemetry; `sender_rtt_micros`/`sender_rtt_var_micros` is
    /// what the RTO and the repeat hold-back consume.
    ///
    /// `rate_feedback` is `None` when this particular ACK carried no rate
    /// section at all (a 16-byte Small ACK): the previous rate snapshot, if
    /// any, is preserved rather than zeroed. When `Some`, it *replaces* the
    /// previous snapshot wholesale -- a 24-byte ACK's absent byte-rate must
    /// not be backfilled from an older 28-byte ACK's, since that would
    /// misrepresent this report as carrying a field it does not have.
    pub(crate) fn record_peer_feedback(
        &mut self,
        rtt_micros: u32,
        rtt_variance_micros: u32,
        available_buffer_packets: u32,
        rate_feedback: Option<PeerRateFeedback>,
    ) {
        let rate_feedback = rate_feedback.or_else(|| {
            self.peer_feedback
                .and_then(|previous| previous.rate_feedback)
        });
        self.peer_feedback = Some(PeerFeedback {
            rtt_micros,
            rtt_variance_micros,
            available_buffer_packets,
            rate_feedback,
        });
        if rtt_micros == 0 {
            return;
        }
        if !self.rtt_sampled {
            if rtt_micros != INITIAL_SRTT_MICROS && rtt_variance_micros != INITIAL_RTT_VAR_MICROS {
                self.sender_rtt_micros = rtt_micros;
                self.sender_rtt_var_micros = rtt_variance_micros;
                self.rtt_sampled = true;
            }
            return;
        }
        // Smooth with EWMA: RTT = 7/8 * RTT + 1/8 * sample -- the same
        // estimator `SrtReceiver::handle_ackack` uses for its own raw
        // samples. `rtt_micros` is an untrusted peer's raw `u32` ACK field
        // (any value is wire-legal), and multiplying an already large
        // smoothed estimate by 7 in `u32` can overflow -- a debug panic, or a
        // silent wraparound in release that corrupts the RTO estimator with
        // an artificially tiny value. Both terms are widened to `u64` before
        // combining; the combined average of two `u32` values is always
        // itself `<= u32::MAX`, so narrowing back is exact, never truncating.
        let new_rtt = (7 * u64::from(self.sender_rtt_micros) + u64::from(rtt_micros)) / 8;
        self.sender_rtt_micros =
            u32::try_from(new_rtt).expect("EWMA average of two u32 values fits in u32");
        // RTTVar = 3/4 * RTTVar + 1/4 * |RTT - sample|, same widening
        // reasoning (`diff` is itself already bounded by `u32::MAX`).
        let diff = self.sender_rtt_micros.abs_diff(rtt_micros);
        let new_var = (3 * u64::from(self.sender_rtt_var_micros) + u64::from(diff)) / 4;
        self.sender_rtt_var_micros =
            u32::try_from(new_var).expect("EWMA average of two u32 values fits in u32");
    }

    /// Drop expired messages (TLPKTDROP), replacing them with tombstones.
    ///
    /// Scans in sequence order from `oldest_unacked` toward `next_seq`. When
    /// an expired packet is found, every packet sharing its `message_number`
    /// becomes a tombstone together (SRT spec: "the entire message is
    /// dropped"). Returns one `DroppedMessage` per message dropped *in this
    /// call*, so the connection answers with DROPREQ once per drop.
    ///
    /// The tombstone keeps only what a repeated NAK needs; the media payload
    /// is released here. `oldest_unacked` does not advance yet: until the
    /// peer can know of the drop, the tombstones are what a repeated NAK is
    /// matched against. They retire on the cumulative ACK, exactly like live
    /// packets, or, once their DROPREQs are out, at the start of a later
    /// call (see `retire_notified_drops`).
    pub fn drop_expired(&mut self, now: Timestamp) -> Vec<DroppedMessage> {
        self.retire_notified_drops();
        let threshold = (self.latency_us * 125 / 100).max(1_000_000);

        let mut messages = Vec::new();
        // Resume past the tombstones an earlier call already walked, unless
        // a cumulative ACK has since retired past the cursor.
        let mut seq = if sequence_less_than(self.oldest_unacked, self.expiry_scan_from)
            && !sequence_less_than(self.next_seq, self.expiry_scan_from)
        {
            self.expiry_scan_from
        } else {
            self.oldest_unacked
        };
        while sequence_less_than(seq, self.next_seq) {
            #[cfg(test)]
            self.expiry_scan_steps
                .set(self.expiry_scan_steps.get().saturating_add(1));
            match self.packets.get(seq) {
                Some(entry) => {
                    if entry.dropped {
                        seq = seq.wrapping_add(1) & 0x7FFF_FFFF;
                        continue;
                    }
                    let elapsed = now.as_micros().saturating_sub(entry.sent_time.as_micros());
                    if elapsed <= threshold {
                        break;
                    }
                    let message = self.drop_expired_message(&mut seq);
                    self.drop_records.push_back(message.clone());
                    messages.push(message);
                }
                None => {
                    seq = seq.wrapping_add(1) & 0x7FFF_FFFF;
                }
            }
        }
        self.expiry_scan_from = seq;

        self.compact_stale_retransmits(STALE_RETRANSMITS_CHECKED_PER_CALL);

        messages
    }

    /// Retire the tombstones at the front of the window whose DROPREQs have
    /// gone out, without a peer ACK, as libsrt's `sndDropTooLate` fake ACK
    /// does (core.cpp:6806-6870): their window storage returns, and the
    /// flow credit moves on by the positions retired, as if the peer had
    /// acknowledged them. A peer that stops acknowledging after drops cannot
    /// wedge the sender. A later NAK into them lies below the base and is
    /// answered with a DROPREQ for the range. Each position
    /// is walked once, when it retires; the walk stops at the first one that
    /// cannot.
    pub fn retire_notified_drops(&mut self) {
        if self.dropped_retained == 0 {
            return;
        }
        let mut end = self.oldest_unacked;
        while sequence_less_than(end, self.next_seq)
            && self
                .packets
                .get(end)
                .is_some_and(|entry| entry.dropped && entry.drop_notified)
        {
            end = end.wrapping_add(1) & SEQUENCE_MASK;
        }
        let retired = end.wrapping_sub(self.oldest_unacked) & SEQUENCE_MASK;
        if retired == 0 {
            return;
        }
        self.discard_acked(end);
        // libsrt sndDropTooLate fake ACK: the dropped packet count is added
        // to the relative flow window as the cumulative anchor
        // (`oldest_unacked`) advances to the new base. Using the relative
        // balance lets the effective boundary slide with later cumulative
        // ACKs when flow_window exceeds the negotiated/congestion-window cap.
        let retired = i32::try_from(retired).unwrap_or(i32::MAX);
        self.flow_window = self.flow_window.saturating_add(retired);
    }

    /// Turn one expired message into tombstones, reporting its range.
    fn drop_expired_message(&mut self, seq: &mut u32) -> DroppedMessage {
        let message_number = self
            .packets
            .get(*seq)
            .expect("expired message starts at a buffered packet")
            .message_number;
        let first_seq = *seq;
        let mut last_seq = first_seq;

        loop {
            let mut just_dropped = false;
            let mut was_live_submitted = false;
            let released_stamp = self.packets.get_mut(*seq).and_then(|entry| {
                if entry.dropped {
                    return None;
                }
                self.total_dropped = self.total_dropped.saturating_add(1);
                self.total_bytes_dropped = self
                    .total_bytes_dropped
                    .saturating_add(entry.payload.len() as u64);
                // The media is what occupancy is measured in; the sequence
                // identity is what the peer's repeated NAK is matched against.
                entry.payload = Bytes::new();
                was_live_submitted = entry.submitted;
                entry.dropped = true;
                just_dropped = true;
                // A tombstone is never transmitted again, so its key
                // generation is no longer a live dependency.
                entry.crypto_stamp.take()
            });
            if just_dropped {
                if let Some(stamp) = released_stamp {
                    self.count_retained_stamp(stamp.key_flag, false);
                }
                self.dropped_retained = self.dropped_retained.saturating_add(1);
                if was_live_submitted {
                    // This entry was still outstanding flight until now: the
                    // RTO estimator (`has_outstanding_submitted_data`) and
                    // any pending blind probe (`rto_probe_pending`) must stop
                    // treating it as such.
                    self.live_submitted_count = self.live_submitted_count.saturating_sub(1);
                }
                if self.packets.cancel_retransmit(*seq) {
                    // The queued loss-list entry is now answered by DROPREQ,
                    // not by a retransmission.
                    self.stale_retransmits += 1;
                }
                last_seq = *seq;
            }
            let next = seq.wrapping_add(1) & 0x7FFF_FFFF;
            if !sequence_less_than(next, self.next_seq) {
                *seq = next;
                break;
            }
            if self
                .packets
                .get(next)
                .is_some_and(|entry| entry.message_number == message_number)
            {
                *seq = next;
            } else {
                *seq = next;
                break;
            }
        }

        DroppedMessage {
            message_number,
            first_seq,
            last_seq,
        }
    }

    /// The tombstone run containing `sequence`, a tombstone: its message as
    /// a DROPREQ names it.
    ///
    /// The run is the retained part of the message's drop record: a
    /// cumulative ACK into the middle of a dropped message retires its
    /// front, never its back. Found by binary search over the records, so a
    /// one-position NAK into a dropped message of any size costs the same.
    fn tombstone_range(&self, sequence: u32) -> DroppedMessage {
        #[cfg(test)]
        self.tombstone_range_calls
            .set(self.tombstone_range_calls.get().saturating_add(1));
        let record = &self.drop_records[self.drop_records_before(sequence)];
        debug_assert!(!sequence_less_than(sequence, record.first_seq));
        let first_seq = if sequence_less_than(record.first_seq, self.oldest_unacked) {
            self.oldest_unacked
        } else {
            record.first_seq
        };
        DroppedMessage {
            first_seq,
            ..record.clone()
        }
    }

    /// How many drop records end before `sequence`: the index of the one
    /// that could contain it. Records are in sequence order and none is
    /// retired, so their ends are ordered within the retained span.
    fn drop_records_before(&self, sequence: u32) -> usize {
        let (mut low, mut high) = (0, self.drop_records.len());
        while low < high {
            count_work!(SenderRecordProbes);
            let middle = low + (high - low) / 2;
            if sequence_less_than(self.drop_records[middle].last_seq, sequence) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }

    #[cfg(test)]
    fn tombstone_range_calls(&self) -> u32 {
        self.tombstone_range_calls.get()
    }

    #[cfg(test)]
    fn expiry_scan_steps(&self) -> u32 {
        self.expiry_scan_steps.get()
    }

    /// Get the send time of the oldest packet in the buffer.
    pub fn oldest_packet_time(&self) -> Option<Timestamp> {
        self.packets
            .first_occupied_from(self.oldest_unacked)
            .map(|(_, e)| e.sent_time)
    }

    /// Number of pages currently allocated in the sender packet window.
    pub fn allocated_pages(&self) -> usize {
        self.packets.allocated_pages()
    }

    /// Total heap bytes owned by the sender packet window.
    pub fn sender_window_heap_bytes(&self) -> usize {
        self.packets.heap_bytes()
    }

    /// Get statistics.
    pub fn stats(&self) -> SenderStats {
        // Count by retransmit count. This is deliberately a live snapshot of
        // only packets currently in the buffer -- the distribution of "how
        // many times has each packet currently in the buffer been
        // retransmitted," a different metric from the cumulative total.
        let mut retransmits_once = 0u32;
        let mut retransmits_twice = 0u32;
        let mut retransmits_many = 0u32;
        // Accumulated in the histogram's own pass. The buffer runs to the
        // flow window (8192 packets by default) and this is sampled
        // periodically per connection, so a second walk of the same map is
        // a whole extra traversal per sample for one `sum()`.
        let mut payload_bytes_in_buffer = 0u64;
        for entry in self.packets.values() {
            payload_bytes_in_buffer += entry.payload.len() as u64;
            match entry.retransmit_count {
                1 => retransmits_once += 1,
                2 => retransmits_twice += 1,
                n if n >= 3 => retransmits_many += 1,
                _ => {}
            }
        }
        let oldest_time = self
            .packets
            .first_occupied_from(self.oldest_unacked)
            .map(|(_, e)| e.sent_time);
        let newest_time = self
            .packets
            .last_occupied_before(self.next_seq)
            .map(|(_, e)| e.sent_time);
        let buffer_span_micros = oldest_time.zip(newest_time).map_or(0, |(oldest, newest)| {
            newest.as_micros().saturating_sub(oldest.as_micros())
        });
        let peer = self.peer_feedback;

        SenderStats {
            packets_in_buffer: self.packets.len() as u32,
            payload_bytes_in_buffer,
            packets_in_loss_list: self.packets.retransmit_queued_count(),
            available_buffer_packets: self.remaining_window_packets(),
            available_buffer_bytes: None,
            flow_window_packets: self.negotiated_window,
            congestion_window_packets: self.negotiated_window,
            packets_in_flight: self.packets_in_flight(),
            buffer_span_micros,
            tsbpd_delay_micros: self.latency_us,
            packet_send_period_micros: self.packet_send_period,
            max_bandwidth_bytes_per_second: self.max_bandwidth_bytes_per_sec,
            peer_rtt_micros: peer.map(|feedback| feedback.rtt_micros),
            peer_rtt_variance_micros: peer.map(|feedback| feedback.rtt_variance_micros),
            peer_available_buffer_packets: peer.map(|feedback| feedback.available_buffer_packets),
            peer_receiving_rate_packets_per_second: peer
                .and_then(|feedback| feedback.rate_feedback)
                .map(|rate| rate.receiving_rate_packets_per_second),
            peer_link_capacity_packets_per_second: peer
                .and_then(|feedback| feedback.rate_feedback)
                .map(|rate| rate.link_capacity_packets_per_second),
            // Requires the peer's own measured bytes-per-packet (the
            // 28/32-byte byte-rate field): a 24-byte ACK's rate snapshot has
            // no such field, so there is nothing honest to derive here --
            // `None`, not a fabricated zero from treating the absent field
            // as 0.
            peer_link_capacity_bytes_per_second: peer
                .and_then(|feedback| feedback.rate_feedback)
                .and_then(|rate| {
                    let byte_rate = rate.receiving_rate_bytes_per_second?;
                    let packet_rate = u64::from(rate.receiving_rate_packets_per_second);
                    (packet_rate > 0).then(|| {
                        u64::from(rate.link_capacity_packets_per_second)
                            .saturating_mul(u64::from(byte_rate))
                            / packet_rate
                    })
                }),
            peer_receiving_rate_bytes_per_second: peer
                .and_then(|feedback| feedback.rate_feedback)
                .and_then(|rate| rate.receiving_rate_bytes_per_second),
            total_retransmits: self.total_retransmits,
            total_sent: self.total_sent,
            total_data_packets_sent: self.total_sent.saturating_add(self.total_retransmits),
            total_bytes_sent: self.total_bytes_sent,
            total_srt_bytes_sent: self.total_srt_bytes_sent,
            total_retransmitted_srt_bytes: self.total_retransmitted_srt_bytes,
            total_lost: self.total_lost,
            total_dropped: self.total_dropped,
            total_bytes_dropped: self.total_bytes_dropped,
            total_bytes_acked: self.total_bytes_acked,
            total_acks_received: self.total_acks_received,
            total_naks_received: self.total_naks_received,
            retransmits_once,
            retransmits_twice,
            retransmits_many,
        }
    }
}

/// Sender statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SenderStats {
    /// Number of packets in the buffer.
    pub packets_in_buffer: u32,
    /// Exact payload-byte occupancy of the local send buffer.
    pub payload_bytes_in_buffer: u64,
    /// Number of packets in the loss list.
    pub packets_in_loss_list: u32,
    /// Remaining local flow-window capacity, in packets.
    pub available_buffer_packets: u32,
    /// Byte capacity is unavailable because the send-buffer limit is packets.
    pub available_buffer_bytes: Option<u64>,
    /// Negotiated local flow window, in packets.
    pub flow_window_packets: u32,
    /// Current local congestion window, in packets.
    pub congestion_window_packets: u32,
    /// Packets sent but not yet cumulatively acknowledged.
    pub packets_in_flight: u32,
    /// Time span between oldest and newest buffered packets.
    pub buffer_span_micros: u64,
    /// Negotiated sender TSBPD delay: the peer's receive latency, which
    /// bounds this side's too-late drop.
    pub tsbpd_delay_micros: u64,
    /// Current pacing period between original packet sends.
    pub packet_send_period_micros: u64,
    /// Configured maximum pacing bandwidth.
    pub max_bandwidth_bytes_per_second: u64,
    /// RTT advertised by the peer's most recent compatible non-Light ACK
    /// feedback (any ACK size `validate_ack_shape` accepts that carries
    /// RTT/RTTVar/window: 16, 24, 28, or 32 bytes -- not only the draft's
    /// own 28-byte Full ACK).
    pub peer_rtt_micros: Option<u32>,
    /// RTT variance from the same feedback as `peer_rtt_micros`.
    pub peer_rtt_variance_micros: Option<u32>,
    /// Peer receive-buffer availability from the same feedback as
    /// `peer_rtt_micros`.
    pub peer_available_buffer_packets: Option<u32>,
    /// Peer receive rate from the most recent ACK that carried a rate
    /// section (24 bytes or larger). A 16-byte Small ACK carries no rate
    /// section at all, so it leaves this at whatever a previous
    /// rate-carrying ACK reported; `None` until the first one arrives.
    pub peer_receiving_rate_packets_per_second: Option<u32>,
    /// Peer link-capacity estimate, from the same rate-carrying ACK as
    /// `peer_receiving_rate_packets_per_second`.
    pub peer_link_capacity_packets_per_second: Option<u32>,
    /// Peer link-capacity estimate converted using its measured wire bytes
    /// per packet. `None` whenever `peer_receiving_rate_bytes_per_second`
    /// is `None` -- a 24-byte ACK's rate section has no byte-rate field to
    /// derive this from, and that absence is never backfilled with a
    /// fabricated zero or a stale value from an earlier 28-byte ACK.
    pub peer_link_capacity_bytes_per_second: Option<u64>,
    /// Peer byte receive rate. Only a 28/32-byte ACK carries this field;
    /// `None` if the most recent rate-carrying ACK was the 24-byte form (or
    /// no rate-carrying ACK has arrived yet), never a fabricated zero.
    pub peer_receiving_rate_bytes_per_second: Option<u32>,
    /// Total retransmit count.
    pub total_retransmits: u64,
    /// Unique original DATA packets emitted.
    pub total_sent: u64,
    /// All emitted DATA packets, including retransmissions.
    pub total_data_packets_sent: u64,
    /// Payload bytes in unique original DATA packets.
    pub total_bytes_sent: u64,
    /// All emitted SRT DATA bytes, including headers, AEAD tags and retransmissions.
    ///
    /// This deliberately excludes IP and UDP headers, which belong to the
    /// caller-owned transport and vary between IPv4 and IPv6.
    pub total_srt_bytes_sent: u64,
    /// Retransmitted SRT DATA bytes, including headers and any AEAD tags.
    pub total_retransmitted_srt_bytes: u64,
    /// Packets declared lost by peer NAKs.
    pub total_lost: u64,
    /// Packets locally discarded after their TLPKTDROP deadline.
    pub total_dropped: u64,
    /// Payload bytes in locally discarded packets.
    pub total_bytes_dropped: u64,
    /// Payload bytes of original packets retired by the peer's cumulative
    /// ACK (locally dropped packets excluded). What the peer confirmed, not
    /// what it played: a receiver that drops late packets itself still ACKs
    /// past them.
    pub total_bytes_acked: u64,
    /// Valid ACK control packets received.
    pub total_acks_received: u64,
    /// NAK control packets received.
    pub total_naks_received: u64,
    /// Packets retransmitted once.
    pub retransmits_once: u32,
    /// Packets retransmitted twice.
    pub retransmits_twice: u32,
    /// Packets retransmitted 3 or more times.
    pub retransmits_many: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::srt_handshake::DEFAULT_FLOW_WINDOW;
    use crate::test_support::WorkCounters;

    /// The windows every work-bound test compares.
    const WORK_BOUND_WINDOWS: [u32; 3] = [32, DEFAULT_FLOW_WINDOW, MAX_FLOW_WINDOW];

    /// Binary-search steps over at most a window of drop records.
    const RECORD_SEARCH_LIMIT: u64 = 17;

    /// A sender holding one dropped message of `window` fragments, every
    /// fragment submitted before it expired.
    fn dropped_whole_window_message(window: u32) -> SenderBuffer {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, window, 10);
        let pushed = buf.push_message(&vec![0u8; window as usize], 1, 1, 1, now);
        assert_eq!(pushed.len() as u32, window);
        for (header, _) in &pushed {
            buf.note_data_submitted(header.sequence_number);
        }
        assert_eq!(
            buf.drop_expired(Timestamp::from_micros(1_000_001)).len(),
            1,
            "one message"
        );
        buf
    }

    /// F02: a one-position NAK into a dropped message is answered from the
    /// message's drop record, so it costs the same however many fragments
    /// the message had. The old answer walked every tombstone of the
    /// message, outside the report's position budget.
    #[test]
    fn a_singleton_nak_into_a_dropped_message_does_window_independent_work() {
        let mut results = Vec::new();
        for window in WORK_BOUND_WINDOWS {
            let mut buf = dropped_whole_window_message(window);
            let middle = window / 2;
            let (receipt, work) = WorkCounters::measure(|| {
                buf.receive_nak(one_range(middle, middle), Timestamp::default())
            });
            let Ok(NakReceipt::Applied(answer)) = receipt else {
                panic!("window {window}: {receipt:?}");
            };
            assert_eq!(
                answer
                    .iter()
                    .map(|message| (message.first_seq, message.last_seq))
                    .collect::<Vec<_>>(),
                [(0, window - 1)],
                "the whole message is named again"
            );
            results.push((window, work));
        }
        eprintln!("(window, singleton NAK work): {results:?}");
        for (window, work) in results {
            assert!(
                work.sender_slot_probes == 0 && work.sender_record_probes <= RECORD_SEARCH_LIMIT,
                "window {window}: {work:?}"
            );
        }
    }

    /// A cumulative ACK below the virtual physical front (oldest_unacked 0
    /// plus the four pending tombstone positions 0..=3) is stale: libsrt's
    /// sndDropTooLate already advanced its fake-ACK base to 4, so the ACK
    /// must not retire the first record or trim the second. The current ACK
    /// at 4 retires both records together.
    #[test]
    fn stale_ack_below_dropped_virtual_front_leaves_records_intact() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, 32, 10);
        buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        for (header, _) in buf.push_message(&[0u8; 12], 4, 1, 1, now) {
            buf.note_data_submitted(header.sequence_number);
        }
        assert_eq!(buf.drop_expired(Timestamp::from_micros(1_000_001)).len(), 2);
        assert_eq!(buf.drop_records.len(), 2);
        assert_eq!(buf.physical_front_sequence(), 4);

        buf.handle_ack(2);
        assert_eq!(
            buf.drop_records.len(),
            2,
            "an ACK below the virtual front retires no record"
        );
        assert_eq!(buf.oldest_unacked_sequence(), 0);
        let answer = buf
            .handle_nak_ranges(
                &[LossRange {
                    first_seq: 3,
                    last_seq: 3,
                }],
                Timestamp::default(),
            )
            .unwrap();
        assert_eq!(
            answer
                .iter()
                .map(|message| (message.first_seq, message.last_seq))
                .collect::<Vec<_>>(),
            [(1, 3)]
        );
        buf.handle_ack(4);
        assert!(buf.drop_records.is_empty());
        assert_eq!(buf.oldest_unacked_sequence(), 4);
    }

    /// The DROPREQ answer and the per-visit work of one peer loss report,
    /// from arrival until it applied.
    fn nak_visits(
        buf: &mut SenderBuffer,
        first: u32,
        last: u32,
    ) -> (Vec<DroppedMessage>, Vec<WorkCounters>) {
        let (receipt, work) =
            WorkCounters::measure(|| buf.receive_nak(one_range(first, last), Timestamp::default()));
        let mut answer = match receipt.expect("a credible report") {
            NakReceipt::Applied(answer) => answer,
            NakReceipt::Deferred => Vec::new(),
            NakReceipt::Shed => panic!("nothing else is pending"),
        };
        let mut visits = vec![work];
        while buf.has_pending_nak() {
            let (progress, work) = WorkCounters::measure(|| buf.continue_naks());
            assert_eq!(progress.rejected, 0);
            answer.extend(progress.dropped);
            visits.push(work);
        }
        (answer, visits)
    }

    /// A sender at `window` holding `window` single-packet messages, all
    /// submitted.
    fn submitted_window(window: u32, latency_ms: u16) -> SenderBuffer {
        let mut buf = SenderBuffer::new(0, window, latency_ms);
        for _ in 0..window {
            buf.push_submitted(vec![1], 1, 1, Timestamp::default())
                .expect("the window is open");
        }
        buf
    }

    fn most(works: &[WorkCounters], counter: impl Fn(&WorkCounters) -> u64) -> u64 {
        works.iter().map(counter).max().unwrap_or(0)
    }

    /// F17: after a NAK storm, cumulative ACKs leave the retransmission
    /// list full of stale entries. Each ACK checks a bounded number of them
    /// and each pop skips a bounded number, however large the window; the
    /// old compaction swept the whole list on every ACK past the threshold.
    #[test]
    fn a_nak_storm_then_acks_and_pops_does_window_independent_list_work() {
        let mut results = Vec::new();
        for window in WORK_BOUND_WINDOWS {
            let mut buf = submitted_window(window, 120);
            let step = window / 8;
            let (_, mut naks) = nak_visits(&mut buf, 0, window - 1);
            let (mut acks, mut pops) = (Vec::new(), Vec::new());
            for round in 1..8 {
                let acked = round * step;
                acks.push(WorkCounters::measure(|| buf.handle_ack(acked)).1);
                for _ in 0..4 {
                    let (popped, work) =
                        WorkCounters::measure(|| buf.pop_retransmit(1, Timestamp::default()));
                    if let Some((header, _)) = popped {
                        assert!(!sequence_less_than(header.sequence_number, acked));
                    }
                    pops.push(work);
                }
                naks.extend(nak_visits(&mut buf, acked, window - 1).1);
            }
            let list = |work: &WorkCounters| work.retransmit_entries_visited;
            results.push((
                window,
                most(&naks, list),
                most(&acks, list),
                most(&pops, list),
            ));
        }
        eprintln!("(window, most list entries per NAK visit, ACK, pop): {results:?}");
        for (window, nak, ack, pop) in results {
            assert!(
                nak <= NAK_VISIT_LIST_LIMIT
                    && ack <= STALE_RETRANSMITS_CHECKED_PER_CALL as u64
                    && pop <= MAX_STALE_RETRANSMITS_SKIPPED_PER_POP as u64,
                "window {window}: {nak} / {ack} / {pop}"
            );
        }
    }

    /// List entries one NAK visit may check: two per position it queues.
    const NAK_VISIT_LIST_LIMIT: u64 =
        (STALE_RETRANSMITS_CHECKED_PER_PUSH as u64) * MAX_NAK_POSITIONS_PER_VISIT as u64;

    /// Whole-window NAK/ACK cycles nothing pops keep the retransmission
    /// list bounded: every entry pushed while a compaction pass runs checks
    /// two more, so the pass reaches the end and drops what it removed.
    #[test]
    fn unpopped_nak_and_ack_cycles_keep_the_retransmission_list_bounded() {
        let mut results = Vec::new();
        for window in WORK_BOUND_WINDOWS {
            let mut buf = SenderBuffer::new(0, window, 120);
            let mut longest = 0;
            let mut naks = Vec::new();
            for cycle in 0..6 {
                for _ in 0..window {
                    buf.push_submitted(vec![1], 1, 1, Timestamp::default())
                        .expect("the window is open");
                }
                let first = cycle * window;
                naks.extend(nak_visits(&mut buf, first, first + window - 1).1);
                longest = longest.max(buf.loss_list.entries.len());
                buf.handle_ack(first + window);
                buf.set_peer_window(first + window, window);
                // The connection's continuation visits release the pages.
                while buf.release_acked_packets() {}
            }
            let list = most(&naks, |work| work.retransmit_entries_visited);
            results.push((window, longest, list));
        }
        eprintln!("(window, longest retransmission list, most entries per NAK visit): {results:?}");
        for (window, longest, list) in results {
            assert!(
                longest <= 2 * window as usize + STALE_RETRANSMIT_COMPACT_THRESHOLD
                    && list <= NAK_VISIT_LIST_LIMIT,
                "window {window}: {longest} / {list}"
            );
        }
    }

    /// F17: a report naming a window of dropped single-packet messages is
    /// answered with `MAX_DROPREQ_PER_NAK` of them picked by index, so no
    /// visit touches every run the report found; the old answer rotated
    /// them all.
    #[test]
    fn a_nak_over_many_dropped_messages_picks_its_dropreqs_by_index() {
        let mut results = Vec::new();
        for window in WORK_BOUND_WINDOWS {
            let mut buf = submitted_window(window, 10);
            assert_eq!(
                buf.drop_expired(Timestamp::from_micros(1_000_001)).len(),
                window as usize
            );
            let mut answers = Vec::new();
            let mut runs = 0;
            for _ in 0..2 {
                let (answer, visits) = nak_visits(&mut buf, 0, window - 1);
                runs = runs.max(most(&visits, |work| work.dropreq_runs_visited));
                answers.push(answer.iter().map(|m| m.first_seq).collect::<Vec<_>>());
            }
            assert_eq!(answers[0].len(), MAX_DROPREQ_PER_NAK, "window {window}");
            assert_ne!(
                answers[0], answers[1],
                "window {window}: the served window moves"
            );
            results.push((window, runs));
        }
        eprintln!("(window, most DROPREQ runs inspected per visit): {results:?}");
        for (window, runs) in results {
            assert!(
                runs <= MAX_DROPREQ_PER_NAK as u64,
                "window {window}: {runs}"
            );
        }
    }

    /// The RTO probe runs only while something submitted is live and
    /// nothing is queued for retransmission. TLPKTDROP tombstones only a
    /// prefix of the retained span (its scan stops at the first packet not
    /// yet expired), so the newest submitted packet is then live and the
    /// candidate walk takes one step, under any expiry and ACK order.
    #[test]
    fn the_rto_probe_takes_one_candidate_step_under_adversarial_expiry_and_acks() {
        let mut results = Vec::new();
        for window in WORK_BOUND_WINDOWS {
            let mut buf = SenderBuffer::new(0, window, 10);
            // Messages of one to four fragments admitted at times that go
            // back and forth, so expiry order is not sequence order.
            let (mut pushed, mut message) = (0u32, 0u64);
            while pushed < window {
                let fragments = (message % 4 + 1).min(u64::from(window - pushed)) as usize;
                let at = Timestamp::from_micros(message % 7 * 300_000);
                pushed += buf.push_message(&vec![0u8; fragments], 1, 1, 1, at).len() as u32;
                message += 1;
            }
            // The last quarter never leaves: accepted, not submitted.
            for sequence in 0..window - window / 4 {
                buf.note_data_submitted(sequence);
            }
            let (mut probes, mut steps) = (0u32, 0u64);
            for tick in 0..40u32 {
                let now = Timestamp::from_micros(u64::from(tick) * 100_000);
                let _ = buf.drop_expired(now);
                if tick % 3 == 1 {
                    // A peer can acknowledge only what was submitted.
                    let ahead = window / 16 * (tick % 5);
                    let target = (buf.oldest_unacked + ahead).min(window - window / 4);
                    buf.handle_ack(target);
                }
                if buf.has_outstanding_submitted_data() && !buf.has_retransmit() {
                    let (probe, work) =
                        WorkCounters::measure(|| buf.queue_retransmission_of_newest_submitted());
                    assert!(probe.is_some(), "window {window}, tick {tick}");
                    probes += 1;
                    steps = steps.max(work.rto_candidate_steps);
                    assert!(buf.pop_retransmit(1, Timestamp::default()).is_some());
                }
            }
            results.push((window, probes, steps));
        }
        eprintln!("(window, probes, most candidate steps): {results:?}");
        for (window, probes, steps) in results {
            assert!(
                probes > 0 && steps == 1,
                "window {window}: {probes} / {steps}"
            );
        }
    }

    /// A complete rate snapshot, as only a 28/32-byte ACK can report.
    fn full_rate_feedback() -> Option<PeerRateFeedback> {
        Some(PeerRateFeedback {
            receiving_rate_packets_per_second: 1_000,
            link_capacity_packets_per_second: 2_000,
            receiving_rate_bytes_per_second: Some(1_500_000),
        })
    }

    fn dropped_seqs(messages: &[DroppedMessage]) -> Vec<u32> {
        let mut seqs = Vec::new();
        for m in messages {
            let mut s = m.first_seq;
            loop {
                seqs.push(s);
                if s == m.last_seq {
                    break;
                }
                s = s.wrapping_add(1) & 0x7FFF_FFFF;
            }
        }
        seqs
    }

    #[test]
    fn test_sender_buffer_new() {
        let buf = SenderBuffer::new(1000, 8192, 120);
        assert_eq!(buf.next_sequence_number(), 1000);
        assert!(buf.can_send());
        assert!(buf.is_empty());
    }

    #[test]
    fn test_sender_buffer_push() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        let now = Timestamp::from_micros(0);

        let packet = buf.push(vec![1, 2, 3], 100, 12345, now);
        assert!(packet.is_some());
        let (hdr, _) = packet.expect("送信パケットは Some になる想定");
        assert_eq!(hdr.sequence_number, 1000);
        assert_eq!(buf.next_sequence_number(), 1001);
        assert_eq!(buf.packets_in_flight(), 1);
    }

    #[test]
    fn fragmented_message_is_all_or_nothing_at_window_boundary() {
        let mut buf = SenderBuffer::new(1000, 2, 120);
        let now = Timestamp::default();
        let before_sequence = buf.next_sequence_number();
        let before_message = buf.next_message_number();
        let packets = buf.push_message(&[7; 9], 4, 100, 1, now);
        assert!(packets.is_empty());
        assert_eq!(buf.packets_in_flight(), 0);
        assert_eq!(buf.next_sequence_number(), before_sequence);
        assert_eq!(buf.next_message_number(), before_message);
    }

    /// Normal message numbers roll 0x03ff_ffff -> 1 on every send path, as
    /// libsrt's `MsgNo` rolling domain with minimum 1 does (packet.h:184,
    /// buffer_snd.cpp:234): zero is the packet-filter control identity.
    #[test]
    fn message_numbers_wrap_to_one_never_zero() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.next_msg = 0x03FF_FFFF;
        let single = buf.push(vec![1], 100, 1, now).expect("single packet");
        assert_eq!(single.0.message_number, 0x03FF_FFFF);
        assert_eq!(buf.next_message_number(), 1, "single-packet wrap");

        buf.next_msg = 0x03FF_FFFF;
        let fragments = buf.push_message(&[7; 9], 4, 100, 1, now);
        assert_eq!(fragments.len(), 3);
        assert!(
            fragments
                .iter()
                .all(|(h, _)| h.message_number == 0x03FF_FFFF)
        );
        assert_eq!(buf.next_message_number(), 1, "fragmented wrap");
        let next = buf.push_message(&[8; 3], 4, 100, 1, now);
        assert_eq!(next[0].0.message_number, 1);
    }

    #[test]
    fn test_sender_buffer_ack() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        let now = Timestamp::from_micros(0);

        // 3 パケット送信
        buf.push(vec![1], 100, 1, now);
        buf.push(vec![2], 100, 1, now);
        buf.push(vec![3], 100, 1, now);

        assert_eq!(buf.packets_in_flight(), 3);

        // ACK 1002 = パケット 1000, 1001 を ACK
        buf.handle_ack(1002);
        assert_eq!(buf.packets_in_flight(), 1);
    }

    /// The receive-window credit regression: a Light ACK advances the
    /// cumulative acknowledgement but carries no advertisement, so the
    /// flight it acknowledges must not come back as fresh credit.
    ///
    /// Reference behaviour: libsrt debits its flow window by exactly the
    /// acknowledged progress on a lite ACK (`srtcore/core.cpp`
    /// `processCtrlAck`: `m_iFlowWindowSize -= CSeqNo::seqoff(m_iSndLastAck,
    /// ackdata_seqno)`), which is the same contract as Robotweax commit
    /// `09c852b4` ("Preserve receive-window credit across Lite ACKs"). Both
    /// keep the credit measured by the relative flow-window balance, whose
    /// effective `peer_window_end` boundary stays fixed while Lite ACK
    /// progress subtracts from the balance. Before this change the stale
    /// advertisement was compared against a flight that an ACK had just
    /// shrunk, so the acknowledged slots were handed out a second time.
    #[test]
    fn light_ack_cannot_recycle_receive_window_credit() {
        let now = Timestamp::from_micros(0);
        let mut buf = SenderBuffer::new(1_000, 4, 120);
        assert_eq!(buf.peer_window_end(), 1_004);
        assert_eq!(buf.remaining_window_packets(), 4);

        // Receiver free window = 4: the whole advertised window is usable.
        for _ in 0..4 {
            assert!(buf.push(vec![1], 1, 1, now).is_some());
        }
        assert!(!buf.can_send(), "the advertised window is full");

        // All four delivered, and a Full ACK at 1004 advertising 4 free
        // reopens the window.
        buf.handle_ack(1_004);
        buf.set_peer_window(1_004, 4);
        assert_eq!(buf.remaining_window_packets(), 4);
        for _ in 0..4 {
            assert!(buf.push(vec![1], 1, 1, now).is_some());
        }
        assert!(!buf.can_send());

        // A Light ACK advances the cumulative ACK by two and advertises
        // nothing. The two packets it acknowledges are gone from the flight,
        // but the peer freed no receive space with them: the sender may send
        // nothing more until a Small/Full ACK says otherwise.
        buf.handle_ack(1_006);
        assert_eq!(buf.packets_in_flight(), 2);
        assert_eq!(buf.remaining_window_packets(), 0);
        assert!(!buf.can_send());
    }

    /// TLPKTDROP adds the retired packets to the relative flow window; a
    /// later cumulative ACK subtracts progress while the effective window is
    /// capped at the negotiated window, so the boundary slides like libsrt's
    /// `min(m_iFlowWindowSize, m_iCongestionWindow)`.
    #[test]
    fn tlpktdrop_flow_credit_slides_with_lite_ack_like_libsrt() {
        let sent_at = Timestamp::from_micros(0);
        let expired_at = Timestamp::from_micros(1_071_000);
        let mut buf = SenderBuffer::new(0, 4, 856);
        for (header, _) in buf.push_message(&[0u8; 9], 8, 1, 1, sent_at) {
            buf.note_data_submitted(header.sequence_number);
        }
        assert_eq!(buf.packets_in_flight(), 2);
        let dropped = buf.drop_expired(expired_at);
        assert_eq!(dropped.len(), 1);
        assert_eq!((dropped[0].first_seq, dropped[0].last_seq), (0, 1));
        for message in &dropped {
            buf.note_dropreq_submitted(message.first_seq, message.last_seq);
        }
        assert!(buf.drop_expired(expired_at).is_empty());
        assert_eq!(buf.oldest_unacked_sequence(), 2);
        assert_eq!(buf.next_sequence_number(), 2);
        assert_eq!(
            buf.remaining_window_packets(),
            4,
            "relative window 4 + 2 capped at 4"
        );

        buf.push_submitted(vec![1], 1, 1, expired_at)
            .expect("dropped credit reopened the window");
        buf.push_submitted(vec![2], 1, 1, expired_at)
            .expect("two of four slots remain");
        assert_eq!(buf.next_sequence_number(), 4);
        assert_eq!(buf.remaining_window_packets(), 2);

        buf.handle_ack(3);
        assert_eq!(buf.oldest_unacked_sequence(), 3);
        assert_eq!(buf.packets_in_flight(), 1);
        assert_eq!(
            buf.remaining_window_packets(),
            3,
            "relative flow 6 -> 5, effective min(5, 4) - 1 = 3"
        );
    }

    /// A zero Free/Small advertisement before TLPKTDROP starts from flow 0;
    /// the two dropped packets add back to credit 2.
    #[test]
    fn tlpktdrop_credit_after_zero_advertisement_is_relative() {
        let now = Timestamp::from_micros(0);
        let expired_at = Timestamp::from_micros(1_071_000);
        let mut buf = SenderBuffer::new(0, 4, 856);
        for (header, _) in buf.push_message(&[0u8; 9], 8, 1, 1, now) {
            buf.note_data_submitted(header.sequence_number);
        }
        buf.set_peer_window(0, 0);
        assert_eq!(buf.remaining_window_packets(), 0);

        let dropped = buf.drop_expired(expired_at);
        assert_eq!(dropped.len(), 1);
        for message in &dropped {
            buf.note_dropreq_submitted(message.first_seq, message.last_seq);
        }
        assert!(buf.drop_expired(expired_at).is_empty());
        assert_eq!(buf.oldest_unacked_sequence(), 2);
        assert_eq!(buf.next_sequence_number(), 2);
        assert_eq!(
            buf.remaining_window_packets(),
            2,
            "flow 0 + 2 dropped packets = 2 credits"
        );
        buf.push_submitted(vec![1], 1, 1, expired_at)
            .expect("first dropped-credit slot");
        buf.push_submitted(vec![2], 1, 1, expired_at)
            .expect("second dropped-credit slot");
        assert_eq!(buf.remaining_window_packets(), 0);
    }

    /// An ACK can arrive after drop_expired marked tombstones but before
    /// the DROPREQ is submitted and `retire_notified_drops` runs. The
    /// retired tombstones must be credited before subtracting the live ACK
    /// progress, or the flow balance loses the drop credit.
    #[test]
    fn ack_before_dropreq_submission_credits_tombstones_retired_by_ack() {
        let sent_at = Timestamp::from_micros(0);
        let expired_at = Timestamp::from_micros(1_071_000);
        let mut buf = SenderBuffer::new(0, 4, 856);
        for (header, _) in buf.push_message(&[0u8; 9], 8, 1, 1, sent_at) {
            buf.note_data_submitted(header.sequence_number);
        }
        let dropped = buf.drop_expired(expired_at);
        assert_eq!(dropped.len(), 1);
        // Tombstones are retained and not credited yet: oldest stays 0 and
        // the full window span (two tombstones plus two slots) is still live
        // for admission, with two credits left.
        assert_eq!(buf.oldest_unacked_sequence(), 0);
        assert_eq!(buf.remaining_window_packets(), 2);
        assert_eq!(buf.packets_in_flight(), 0);
        assert_eq!(buf.retained_span(), 2);

        buf.push_submitted(vec![1], 1, 1, expired_at)
            .expect("live position after retained tombstones");
        buf.push_submitted(vec![2], 1, 1, expired_at)
            .expect("second live position after retained tombstones");
        assert_eq!(buf.next_sequence_number(), 4);

        // A Lite ACK at 3 retires both uncredited tombstones and one live
        // packet before DROPREQ submission/retirement: flow = 4 + 2 - 1 = 5,
        // effective min(5,4) - one live flight = 3 credits.
        buf.handle_ack(3);
        assert_eq!(buf.oldest_unacked_sequence(), 3);
        assert_eq!(buf.next_sequence_number(), 4);
        assert_eq!(buf.packets_in_flight(), 1);
        assert_eq!(buf.remaining_window_packets(), 3);
        // Retirement has nothing left to credit and must not double-add.
        buf.retire_notified_drops();
        assert_eq!(buf.remaining_window_packets(), 3);
    }

    #[test]
    fn a_small_or_full_ack_reopens_exactly_what_it_advertises() {
        let now = Timestamp::from_micros(0);
        let mut buf = SenderBuffer::new(1_000, 4, 120);
        for _ in 0..4 {
            assert!(buf.push(vec![1], 1, 1, now).is_some());
        }
        // Two delivered, two still held: the advertised credit is what the
        // window reopens by, and no more.
        buf.handle_ack(1_002);
        buf.set_peer_window(1_002, 2);
        assert_eq!(buf.remaining_window_packets(), 0);

        buf.set_peer_window(1_004, 2);
        assert_eq!(buf.remaining_window_packets(), 2);
        assert!(buf.push(vec![1], 1, 1, now).is_some());
        assert!(buf.push(vec![1], 1, 1, now).is_some());
        assert!(!buf.can_send());
    }

    #[test]
    fn peer_window_end_wraps_at_the_31_bit_boundary() {
        let now = Timestamp::from_micros(0);
        let mut buf = SenderBuffer::new(0x7FFF_FFFE, 4, 120);
        // 0x7FFFF_FFE + 4 crosses 0x7FFF_FFFF into 0x0000_0002.
        assert_eq!(buf.peer_window_end(), 2);

        for _ in 0..4 {
            assert!(buf.push(vec![1], 1, 1, now).is_some());
        }
        assert_eq!(buf.next_sequence_number(), 2);
        assert!(
            !buf.can_send(),
            "the flight fills the window across the wrap"
        );

        // Three of the four are acknowledged across the wrap; a current
        // advertisement of four then leaves room for the remaining position.
        buf.handle_ack(1);
        buf.set_peer_window(1, 4);
        assert_eq!(buf.peer_window_end(), 5);
        assert_eq!(buf.remaining_window_packets(), 3);
        for _ in 0..3 {
            assert!(buf.push(vec![1], 1, 1, now).is_some());
        }
        assert_eq!(buf.next_sequence_number(), 5);
        assert!(!buf.can_send());
    }

    #[test]
    fn a_zero_advertisement_closes_new_data_but_not_retransmission() {
        let now = Timestamp::from_micros(0);
        let mut buf = SenderBuffer::new(0, 8, 120);
        buf.push_submitted(vec![1], 1, 1, now);
        buf.push_submitted(vec![2], 1, 1, now);
        buf.handle_nak(&[0]);

        // The receiver is full: cumulative ACK at 0, zero free space.
        buf.set_peer_window(0, 0);
        assert_eq!(buf.peer_window_end(), 0);
        assert_eq!(buf.remaining_window_packets(), 0);
        assert!(!buf.can_send());

        // Requested retransmission stays eligible while the window is shut
        // (libsrt exempts retransmissions from the flow-window gate the same
        // way, `core.cpp` `packACK`/`packUniqueData`).
        let (header, _) = buf
            .pop_retransmit(1, Timestamp::default())
            .expect("a NAKed packet is retransmitted despite the closed window");
        assert_eq!(header.sequence_number, 0);
    }

    #[test]
    fn an_oversized_advertisement_cannot_enlarge_the_negotiated_window() {
        let now = Timestamp::from_micros(0);
        let mut buf = SenderBuffer::new(1_000, 4, 120);
        buf.set_peer_window(1_000, u32::MAX);
        assert_eq!(buf.peer_window_end(), 1_004);
        assert_eq!(buf.remaining_window_packets(), 4);
        for _ in 0..4 {
            assert!(buf.push(vec![1], 1, 1, now).is_some());
        }
        assert!(!buf.can_send());
    }

    #[test]
    fn test_sender_buffer_nak() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        let now = Timestamp::from_micros(0);

        buf.push_submitted(vec![1], 100, 1, now);
        buf.push_submitted(vec![2], 100, 1, now);
        buf.push_submitted(vec![3], 100, 1, now);

        // パケット 1001 を損失報告
        buf.handle_nak(&[1001]);
        assert!(buf.has_retransmit());

        // 再送パケットを取得
        let retransmit = buf.pop_retransmit(1, Timestamp::default());
        assert!(retransmit.is_some());
        let (hdr, _) = retransmit.expect("再送パケットは Some になる想定");
        assert_eq!(hdr.sequence_number, 1001);
        assert!(hdr.retransmitted);
    }

    #[test]
    fn dense_and_wrapped_nak_ranges_queue_only_retained_packets() {
        let now = Timestamp::default();
        let mut dense = SenderBuffer::new(0, 8_192, 120);
        for sequence in 0..8_192 {
            assert!(
                dense
                    .push_submitted(vec![sequence as u8], 1, 1, now)
                    .is_some()
            );
        }
        dense
            .handle_nak_ranges(
                &[LossRange {
                    first_seq: 0,
                    last_seq: 8_191,
                }],
                Timestamp::default(),
            )
            .unwrap();
        assert_eq!(dense.stats().packets_in_loss_list, 8_192);
        for expected in 0..8_192 {
            assert_eq!(
                dense
                    .pop_retransmit(1, Timestamp::default())
                    .unwrap()
                    .0
                    .sequence_number,
                expected
            );
        }

        let mut wrapped = SenderBuffer::new(0x7FFF_FFFD, 8, 120);
        for _ in 0..6 {
            assert!(wrapped.push_submitted(vec![1], 1, 1, now).is_some());
        }
        wrapped
            .handle_nak_ranges(
                &[LossRange {
                    first_seq: 0x7FFF_FFFE,
                    last_seq: 1,
                }],
                Timestamp::default(),
            )
            .unwrap();
        let queued = std::iter::from_fn(|| wrapped.pop_retransmit(1, Timestamp::default()))
            .map(|(header, _)| header.sequence_number)
            .collect::<Vec<_>>();
        assert_eq!(queued, [0x7FFF_FFFE, 0x7FFF_FFFF, 0, 1]);
    }

    /// S01: `push_with_sequence`/`push_shared_with_sequence` reject any
    /// sequence that doesn't equal `next_seq`, including immediately
    /// across the 31-bit wraparound boundary -- a plain equality check,
    /// so wrap-adjacent values need no special-casing, but must still be
    /// exercised since they are exactly where an off-by-one in the
    /// comparison would first show up.
    #[test]
    fn explicit_sequence_mismatch_near_wraparound_is_rejected_on_both_paths() {
        let now = Timestamp::default();
        let mut owned = SenderBuffer::new(0x7FFF_FFFF, 32, 120);
        assert!(
            owned.push_with_sequence(vec![1], 1, 1, now, 0).is_none(),
            "next_seq is 0x7FFFFFFF, not the post-wrap 0"
        );
        assert_eq!(
            owned.next_sequence_number(),
            0x7FFF_FFFF,
            "rejection leaves next_seq unchanged"
        );
        assert!(
            owned
                .push_with_sequence(vec![1], 1, 1, now, 0x7FFF_FFFF)
                .is_some(),
            "the actual next_seq is accepted"
        );
        assert_eq!(
            owned.next_sequence_number(),
            0,
            "accepted send wraps next_seq to 0"
        );

        let mut shared = SenderBuffer::new(0x7FFF_FFFF, 32, 120);
        let payload = Bytes::from_static(b"x");
        assert!(
            shared
                .push_shared_with_sequence(payload.clone(), 1, 1, now, 0)
                .is_none(),
            "shared path rejects the same pre-wrap mismatch"
        );
        assert_eq!(shared.next_sequence_number(), 0x7FFF_FFFF);
        assert!(
            shared
                .push_shared_with_sequence(payload, 1, 1, now, 0x7FFF_FFFF)
                .is_some()
        );
        assert_eq!(shared.next_sequence_number(), 0);
    }

    #[test]
    fn acked_stale_queue_entries_do_not_retransmit_or_hide_live_entries() {
        let mut buf = SenderBuffer::new(0, 32, 120);
        let now = Timestamp::default();
        for _ in 0..3 {
            buf.push_submitted(vec![1], 1, 1, now);
        }
        buf.handle_nak(&[0, 1]);
        buf.handle_ack(1);

        assert_eq!(buf.stats().packets_in_loss_list, 1);
        assert_eq!(
            buf.pop_retransmit(1, Timestamp::default())
                .unwrap()
                .0
                .sequence_number,
            1
        );
        assert!(buf.pop_retransmit(1, Timestamp::default()).is_none());
    }

    #[test]
    fn stale_slot_reuse_cannot_clear_a_new_retransmit() {
        let mut buf = SenderBuffer::new(0, 32, 120);
        let now = Timestamp::default();
        buf.push_submitted(vec![0], 1, 1, now);
        buf.handle_nak(&[0]);
        buf.handle_ack(1);
        // A cumulative ACK on its own releases the acknowledged flight but
        // grants no new credit; only a Small/Full advertisement moves the
        // peer's window end. Apply the same advertisement the connection
        // would, so the refill below is the refill a real peer's ACK allows.
        buf.set_peer_window(1, 32);
        for sequence in 1..=32 {
            assert!(
                buf.push_submitted(vec![sequence as u8], 1, 1, now)
                    .is_some()
            );
        }
        buf.handle_nak(&[32]);

        assert_eq!(
            buf.pop_retransmit(1, Timestamp::default())
                .unwrap()
                .0
                .sequence_number,
            32
        );
        assert!(buf.pop_retransmit(1, Timestamp::default()).is_none());
    }

    #[test]
    fn sequence_synchronization_rebases_retransmit_membership() {
        let mut buf = SenderBuffer::new(0, 32, 120);
        buf.push_submitted(vec![0], 1, 1, Timestamp::default());
        buf.handle_nak(&[0]);
        buf.handle_ack(1);
        assert!(buf.packets.is_empty());

        assert!(buf.synchronize_next_sequence_number(1_000));
        assert!(buf.loss_list.is_empty());
        assert_eq!(buf.stale_retransmits, 0);
        assert!(
            buf.push_submitted(vec![1], 1, 1, Timestamp::default())
                .is_some()
        );
        buf.handle_nak(&[1_000]);

        assert_eq!(
            buf.pop_retransmit(1, Timestamp::default())
                .unwrap()
                .0
                .sequence_number,
            1_000
        );
    }

    #[test]
    fn tlpktdrop_clears_retransmit_membership() {
        let mut buf = SenderBuffer::new(0, 32, 10);
        buf.push_submitted(vec![1], 1, 1, Timestamp::default());
        buf.handle_nak(&[0]);

        assert_eq!(
            dropped_seqs(&buf.drop_expired(Timestamp::from_micros(1_000_001))),
            [0]
        );
        assert!(!buf.has_retransmit());
        assert!(buf.pop_retransmit(1, Timestamp::default()).is_none());
    }

    #[test]
    fn sender_window_is_lazy_and_bounded_at_maximum_window() {
        let inline_bytes = size_of::<SenderBuffer>();
        let window = SenderPacketWindow::<SentPacket>::new(65_536);
        assert_eq!(window.allocated_pages(), 0);
        eprintln!("SenderBuffer inline bytes: {inline_bytes}");
        eprintln!(
            "maximum sender window directory bytes: {}",
            window.heap_bytes()
        );
        // The protocol-correctness pass added two counters (retained packets
        // per key generation, so a generation cannot be retired while one of
        // its packets still needs retransmitting) -- a deliberate, bounded
        // increase, not drift. A later pass added `dropreq_cursor` (widened
        // to `u16` to cover the full 65,536-position window) and
        // `live_submitted_count` (a `u32`, since that same window can hold
        // exactly that many outstanding entries) -- another deliberate,
        // bounded increase: both fix real correctness gaps (fair DROPREQ
        // service at full window size, and an RTO estimator that must not
        // keep treating a TLPKTDROP-tombstoned entry as outstanding flight).
        // A third pass added `justified_frontier` (a `u32`): another
        // deliberate, bounded increase fixing a real correctness gap (a
        // cumulative ACK must be justified by contiguous submission or
        // DROPREQ delivery, not merely by the highest sequence ever
        // submitted, which TLPKTDROP purging a queued-but-unsubmitted DATA
        // datagram could otherwise strand behind a hole). A fourth added
        // `total_bytes_acked` (a `u64`): peer-confirmed payload, which a
        // sender could not otherwise report without re-deriving it from
        // internal buffer accounting -- 8 bytes, deliberate. A fifth added
        // `expiry_scan_from` (a `u32`, so TLPKTDROP does not re-walk
        // unacknowledged tombstones every ACK tick) and, in test builds
        // only, its `expiry_scan_steps` counter -- 8 bytes, deliberate. A
        // sixth added `pending_naks` (a `VecDeque`, empty and unallocated
        // unless a peer loss report outgrows one visit) -- 32 bytes,
        // deliberate. A seventh added the window's `retired` pages (a
        // `Vec` of acknowledged pages awaiting a bounded release, empty
        // and unallocated until an ACK retires a whole page) -- 24 bytes,
        // deliberate. An eighth added `drop_records` (a `VecDeque` of the
        // dropped messages' ranges, unallocated until TLPKTDROP gives one
        // up) so a NAK into a dropped message is answered by binary search
        // instead of a walk of its tombstones -- 32 bytes, deliberate. A
        // ninth added the retransmission list's two compaction cursors, so
        // dropping stale entries is a bounded step per call instead of a
        // whole-list pass -- 16 bytes, deliberate. A tenth added
        // `retransmit_due` (a `Timestamp`), the retransmissions' own pacing
        // schedule, so an unpaced burst of new data cannot hold a repair
        // back -- 8 bytes, deliberate. An eleventh added `rtt_sampled` (a
        // `bool`, 8 bytes with alignment), so the peer's first real RTT
        // report replaces the initial estimate as libsrt's does instead of
        // being smoothed into it -- deliberate. A twelfth added
        // `data_overhead` (a `u8`, packed beside `rtt_sampled`), so pacing
        // and SRT byte counters charge a negotiated GCM tag -- no growth. A
        // thirteenth added the pacing period's fraction and its carry (two
        // `u16`s, packed beside them) so pacing averages the exact period --
        // no growth.
        assert!(inline_bytes <= 480);
        assert_eq!(window.heap_bytes(), 8_320);
    }

    /// Past the threshold, stale entries are compacted away a bounded step
    /// per call until none is left.
    #[test]
    fn stale_retransmit_queue_is_compacted_at_a_bounded_threshold() {
        let mut buf = SenderBuffer::new(0, 2_048, 120);
        for _ in 0..2_048 {
            buf.push_submitted(vec![1], 1, 1, Timestamp::default());
        }
        buf.handle_nak(&(0..2_048).collect::<Vec<_>>());
        buf.handle_ack(2_048);
        assert_eq!(
            buf.loss_list.len(),
            2_048 - STALE_RETRANSMITS_CHECKED_PER_CALL
        );

        let mut calls = 1;
        while !buf.loss_list.is_empty() {
            assert!(buf.drop_expired(Timestamp::default()).is_empty());
            calls += 1;
        }
        assert_eq!(calls, 2_048 / STALE_RETRANSMITS_CHECKED_PER_CALL);
        assert_eq!(buf.stale_retransmits, 0);
        assert!(!buf.loss_list.compacting());
        assert!(!buf.has_retransmit());
    }

    /// One operation on a [`RetransmitList`] the model test applies.
    #[derive(Debug, Clone)]
    enum ListOp {
        Push,
        Pop,
        Retire(u16),
        Compact(u8),
    }

    fn list_op() -> impl proptest::strategy::Strategy<Value = ListOp> {
        use proptest::prelude::*;
        prop_oneof![
            3 => Just(ListOp::Push),
            1 => Just(ListOp::Pop),
            2 => any::<u16>().prop_map(ListOp::Retire),
            2 => any::<u8>().prop_map(ListOp::Compact),
        ]
    }

    proptest::proptest! {
        /// Compaction steps interleaved with pushes and pops keep the list a
        /// FIFO that differs from the pushed order only by retired entries.
        #[test]
        fn retransmit_list_compaction_keeps_fifo_order(
            ops in proptest::collection::vec(list_op(), 1..256),
        ) {
            let mut list = RetransmitList::default();
            let mut model = VecDeque::new();
            let mut retired = std::collections::HashSet::new();
            let mut pushed = 0u32;
            for op in ops {
                match op {
                    ListOp::Push => {
                        list.push_back(pushed);
                        model.push_back(pushed);
                        pushed += 1;
                    }
                    ListOp::Pop => {
                        let popped = list.pop_front();
                        while model.front().is_some_and(|&front| Some(front) != popped) {
                            let skipped = model.pop_front().expect("checked");
                            proptest::prop_assert!(retired.contains(&skipped));
                        }
                        proptest::prop_assert_eq!(model.pop_front(), popped);
                    }
                    ListOp::Retire(at) => {
                        retired.insert(u32::from(at) % pushed.max(1));
                    }
                    ListOp::Compact(budget) => {
                        let removed = list.compact(usize::from(budget), |s| !retired.contains(&s));
                        proptest::prop_assert!(removed <= usize::from(budget));
                    }
                }
                let entries = list.to_vec();
                proptest::prop_assert_eq!(entries.len(), list.len());
                let mut rest = model.iter();
                for entry in &entries {
                    let found = rest.by_ref().find(|&&kept| {
                        kept == *entry || !retired.contains(&kept)
                    });
                    proptest::prop_assert_eq!(found, Some(entry), "{:?} vs {:?}", entries, model);
                }
                proptest::prop_assert!(rest.all(|left| retired.contains(left)));
            }
        }
    }

    /// `stats().total_retransmits` must stay accurate after the
    /// retransmitted packet is later ACKed and purged from `packets` --
    /// it used to be computed by summing `retransmit_count` across
    /// currently-buffered packets only, so a fast ACK (as happens at low
    /// RTT) made a
    /// successfully-recovered retransmission disappear from the stat
    /// entirely once its packet left the buffer.
    #[test]
    fn test_total_retransmits_survives_ack_purge() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        let now = Timestamp::from_micros(0);

        buf.push_submitted(vec![1], 100, 1, now);
        buf.push_submitted(vec![2], 100, 1, now);
        buf.push_submitted(vec![3], 100, 1, now);

        buf.handle_nak(&[1001]);
        let retransmit = buf.pop_retransmit(1, Timestamp::default());
        assert!(retransmit.is_some());
        assert_eq!(buf.stats().total_retransmits, 1);

        // ACK past every buffered packet, including the one just
        // retransmitted -- it is now fully purged from `packets`.
        buf.handle_ack(1003);
        assert_eq!(buf.packets_in_flight(), 0);

        // The retransmission genuinely happened; the stat must still say so.
        assert_eq!(buf.stats().total_retransmits, 1);
    }

    #[test]
    fn test_sequence_less_than() {
        assert!(sequence_less_than(100, 200));
        assert!(!sequence_less_than(200, 100));
        assert!(!sequence_less_than(100, 100));

        // ラップアラウンド
        assert!(sequence_less_than(0x7FFF_FFFE, 1));
    }

    #[test]
    fn test_packet_pacing() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);

        // 初期状態: パケットペーシングなし
        assert!(buf.can_send());
        assert!(buf.can_send_with_pacing(Timestamp::from_micros(0)));
        assert_eq!(buf.time_until_send(Timestamp::from_micros(0)), 0);

        // パケット送信間隔を設定 (1000 マイクロ秒 = 1ms)
        buf.set_packet_send_period(1000);

        // 送信時刻を記録
        buf.record_send_time(Timestamp::from_micros(0));

        // 直後は送信不可
        assert!(buf.can_send()); // ウィンドウのみのチェックは可
        assert!(!buf.can_send_with_pacing(Timestamp::from_micros(500))); // ペーシングで不可
        assert_eq!(buf.time_until_send(Timestamp::from_micros(500)), 500);

        // 1000μs 後は送信可能
        assert!(buf.can_send_with_pacing(Timestamp::from_micros(1000)));
        assert_eq!(buf.time_until_send(Timestamp::from_micros(1000)), 0);
    }

    /// Replaces `test_packet_pacing_after_late_wakeup_reschedules_full_period`,
    /// which asserted the defect: it required a wakeup 500us past the slot to
    /// push the next deadline to 2500 rather than 2000, so lateness was
    /// absorbed instead of repaid. Within one period the phase is now kept.
    #[test]
    fn pacing_sub_period_lateness_keeps_the_schedule_phase() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_packet_send_period(1000);
        buf.record_send_time(Timestamp::from_micros(0));

        // Serviced 500us past the 1000us slot.
        assert!(buf.can_send_with_pacing(Timestamp::from_micros(1500)));
        buf.record_send_time(Timestamp::from_micros(1500));

        // The slot after that is still 2000, not 2500: the ideal schedule did
        // not move, so the lateness is not paid for twice.
        assert!(!buf.can_send_with_pacing(Timestamp::from_micros(1999)));
        assert_eq!(buf.time_until_send(Timestamp::from_micros(1999)), 1);
        assert!(buf.can_send_with_pacing(Timestamp::from_micros(2000)));
    }

    /// The defect's cumulative form, and the reason it was first-order rather
    /// than a rounding curiosity: a runtime that is consistently a little late
    /// used to lose that lateness on every single packet.
    ///
    /// 100 sends each serviced 300us past a 1000us slot must still occupy
    /// exactly 99 periods. The old rule rebased from the actual send time and
    /// produced a 1300us cadence, i.e. ~30ms of drift over this window and a
    /// 23% rate loss that never recovered.
    #[test]
    fn pacing_repeated_sub_period_lateness_does_not_accumulate_drift() {
        const PERIOD: u64 = 1000;
        const LATENESS: u64 = 300;
        const SENDS: u64 = 100;

        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_packet_send_period(PERIOD);
        buf.record_send_time(Timestamp::from_micros(0));

        let mut sent_at = Vec::new();
        for slot in 1..=SENDS {
            let due = slot * PERIOD;
            // The deadline is exactly the ideal slot every time.
            assert_eq!(buf.time_until_send(Timestamp::from_micros(due - 1)), 1);
            let serviced = due + LATENESS;
            assert!(buf.can_send_with_pacing(Timestamp::from_micros(serviced)));
            buf.record_send_time(Timestamp::from_micros(serviced));
            sent_at.push(serviced);
        }

        let span = sent_at[sent_at.len() - 1] - sent_at[0];
        assert_eq!(
            span,
            (SENDS - 1) * PERIOD,
            "cadence drifted from the period"
        );
    }

    /// The preserve/rebase boundary is exclusive, and pinned on both sides:
    /// lateness strictly below one period keeps the phase, lateness of exactly
    /// one period or more rebases. Off-by-one here decides whether a caller
    /// can ever drain two packets at one instant.
    #[test]
    fn pacing_phase_boundary_is_exclusive_at_one_period() {
        const PERIOD: u64 = 1000;
        for (lateness, expected_due) in [(999u64, 2000u64), (1000, 3000), (1001, 3001)] {
            let mut buf = SenderBuffer::new(1000, 8192, 120);
            buf.set_packet_send_period(PERIOD);
            buf.record_send_time(Timestamp::from_micros(0));

            let serviced = PERIOD + lateness;
            buf.record_send_time(Timestamp::from_micros(serviced));

            assert!(
                !buf.can_send_with_pacing(Timestamp::from_micros(expected_due - 1)),
                "lateness {lateness}: eligible before {expected_due}"
            );
            assert!(
                buf.can_send_with_pacing(Timestamp::from_micros(expected_due)),
                "lateness {lateness}: not eligible at {expected_due}"
            );
        }
    }

    /// A period with a fraction averages the exact rate while the phase is
    /// kept: at 2.5 µs, punctual sends alternate 2 and 3 µs intervals rather
    /// than all rounding to 3 µs, which would lose a sixth of the rate. A
    /// rebased schedule starts with the period rounded up.
    #[test]
    fn pacing_carries_the_fractional_period() {
        let wire_bytes = INITIAL_AVG_PAYLOAD_SIZE_BYTES as u64 + SRT_HEADER_SIZE as u64;
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_max_bandwidth(wire_bytes * 400_000);
        buf.record_send_time(Timestamp::from_micros(0));
        let mut due = buf.time_until_send(Timestamp::from_micros(0));
        assert_eq!(due, 3, "a fresh schedule rounds its first interval up");
        for _ in 0..1000 {
            buf.record_send_time(Timestamp::from_micros(due));
            due += buf.time_until_send(Timestamp::from_micros(due));
        }
        assert_eq!(due - 3, 2500, "1,000 kept slots average 2.5 µs");

        let idle = due + 1000;
        buf.record_send_time(Timestamp::from_micros(idle));
        assert_eq!(buf.time_until_send(Timestamp::from_micros(idle)), 3);
    }

    /// An ACK or RTO recomputes `packet_send_period` from the IIR payload
    /// average (LiveCC), so the period can change between one send and the
    /// next. A shrinking period must not be able to place the next deadline
    /// at or before `now`, which would let a caller looping while eligible
    /// drain a burst.
    #[test]
    fn pacing_period_change_never_yields_a_deadline_in_the_past() {
        for (first, second, serviced, expected_due) in [
            // Shrink far below the elapsed lateness: rebase from now.
            (1000u64, 200u64, 1500u64, 1700u64),
            // Grow: the preserved phase is still ahead, so it is kept.
            (1000, 5000, 1500, 6000),
        ] {
            let mut buf = SenderBuffer::new(1000, 8192, 120);
            buf.set_packet_send_period(first);
            buf.record_send_time(Timestamp::from_micros(0));

            buf.set_packet_send_period(second);
            buf.record_send_time(Timestamp::from_micros(serviced));

            assert!(
                !buf.can_send_with_pacing(Timestamp::from_micros(serviced)),
                "{first}->{second}: immediately eligible again after the send"
            );
            assert!(buf.can_send_with_pacing(Timestamp::from_micros(expected_due)));
            assert!(!buf.can_send_with_pacing(Timestamp::from_micros(expected_due - 1)));
        }
    }

    /// LiveCC (draft-sharabayko-srt-01 §5.1.2; libsrt `LiveCC`): every sent
    /// payload, original or retransmitted, feeds the payload average, and
    /// only an ACK or RTO event recomputes the period from it.
    #[test]
    fn livecc_averages_every_send_and_recomputes_the_period_on_ack_or_rto() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_max_bandwidth(1_000_000);
        let initial = (buf.packet_send_period, buf.packet_send_period_fraction);
        let now = Timestamp::from_micros(0);
        buf.push_submitted(vec![0; 100], 100, 1, now);
        assert_eq!(
            (buf.packet_send_period, buf.packet_send_period_fraction),
            initial,
            "a send alone does not move the period"
        );
        let after_original = buf.avg_payload_size;
        assert!(after_original < INITIAL_AVG_PAYLOAD_SIZE_BYTES);

        buf.handle_nak(&[1000]);
        assert!(buf.pop_retransmit(1, now).is_some());
        assert!(
            buf.avg_payload_size < after_original,
            "the retransmission is averaged too"
        );

        // An ACK that acknowledges nothing is still LiveCC's ACK event.
        buf.handle_ack(1000);
        // 1 MB/s: one microsecond per wire byte.
        let expected = buf.avg_payload_size + f64::from(buf.data_overhead);
        assert!(buf.packet_send_period < initial.0);
        assert!((buf.packet_send_period as f64 - expected).abs() < 1.0);

        let after_ack = buf.packet_send_period;
        buf.push_submitted(vec![0; 100], 100, 1, now);
        assert_eq!(buf.packet_send_period, after_ack, "a send alone");
        let _ = buf.rto_expire();
        assert!(buf.packet_send_period < after_ack, "an RTO recomputes");
    }

    /// Spec §5.1.2: PKT_SND_PERIOD is the minimum inter-packet interval,
    /// so an idle gap must be repaid at paced rate, not as an instant
    /// burst. After N periods of silence, exactly one packet may go
    /// immediately; each further send waits a full period from `now`.
    #[test]
    fn test_pacing_no_catch_up_burst_after_idle_gap() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_packet_send_period(1000);

        // Last send at t=0, then 10 periods of silence.
        buf.record_send_time(Timestamp::from_micros(0));
        let now = Timestamp::from_micros(10_000);

        assert!(buf.can_send_with_pacing(now));
        buf.record_send_time(now); // first resumed send

        // The next nine sends are spaced a full period apart - no burst.
        for expected in 1..=3u64 {
            let due = 10_000 + expected * 1000;
            assert!(!buf.can_send_with_pacing(Timestamp::from_micros(due - 1)));
            assert!(buf.can_send_with_pacing(Timestamp::from_micros(due)));
            buf.record_send_time(Timestamp::from_micros(due));
        }
    }

    /// Reference contract, verified against libsrt 1.5.3 (see
    /// `docs/perf/pacing-phase.md`): when the sender is serviced exactly on
    /// time, the emitted cadence is exactly the configured period. This holds
    /// before and after the phase-preservation change and pins the case that
    /// must not move.
    #[test]
    fn pacing_exact_service_holds_the_configured_period() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_packet_send_period(1000);
        buf.record_send_time(Timestamp::from_micros(0));

        for slot in 1..=10u64 {
            let due = slot * 1000;
            assert!(!buf.can_send_with_pacing(Timestamp::from_micros(due - 1)));
            assert!(buf.can_send_with_pacing(Timestamp::from_micros(due)));
            buf.record_send_time(Timestamp::from_micros(due));
        }
    }

    /// Reference contract: after a genuine idle gap libsrt admits exactly one
    /// immediate packet and then resumes period spacing, independent of how
    /// long the gap was. Probed at gaps of 2, 10 and 50 periods against
    /// libsrt 1.5.3, all gap-independent.
    ///
    /// This is the property that forbids a catch-up burst, and it must survive
    /// any change to late-service handling.
    #[test]
    fn pacing_post_idle_resume_admits_exactly_one_immediate_packet() {
        for gap_periods in [2u64, 10, 50] {
            let mut buf = SenderBuffer::new(1000, 8192, 120);
            buf.set_packet_send_period(1000);
            buf.record_send_time(Timestamp::from_micros(0));

            let resume = gap_periods * 1000;
            assert!(buf.can_send_with_pacing(Timestamp::from_micros(resume)));
            buf.record_send_time(Timestamp::from_micros(resume));

            // Exactly one: the very next microsecond must already be refused,
            // however long the gap was.
            assert!(
                !buf.can_send_with_pacing(Timestamp::from_micros(resume + 1)),
                "gap of {gap_periods} periods admitted a second immediate packet"
            );
        }
    }

    /// Structural invariant behind "at most one immediate send": recording a
    /// send must never leave a deadline at or before the recorded instant, so
    /// a caller looping while eligible cannot drain a burst. Checked across
    /// on-time, sub-period-late and multi-period-late service.
    #[test]
    fn pacing_deadline_is_always_strictly_in_the_future() {
        for lateness in [0u64, 1, 300, 999, 1000, 1001, 9_999] {
            let mut buf = SenderBuffer::new(1000, 8192, 120);
            buf.set_packet_send_period(1000);
            buf.record_send_time(Timestamp::from_micros(0));

            let now = Timestamp::from_micros(1000 + lateness);
            assert!(buf.can_send_with_pacing(now));
            buf.record_send_time(now);
            assert!(
                !buf.can_send_with_pacing(now),
                "lateness {lateness} left the connection immediately eligible again"
            );
        }
    }

    /// Route B: while application demand remains, whole-period lateness is
    /// repaid so a frozen-`now` loop can emit the missed slots. Two periods
    /// late admits two packets at the same instant; the third waits.
    #[test]
    fn pacing_repays_whole_period_lateness_while_demand_remains() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_packet_send_period(1000);
        buf.set_repay_pacing_debt(true);
        buf.record_send_time(Timestamp::from_micros(0));

        let now = Timestamp::from_micros(2500);
        let mut admitted = 0u32;
        while buf.can_send_with_pacing(now) {
            buf.record_send_time(now);
            admitted += 1;
            assert!(admitted <= 4, "repay unbounded at frozen now");
        }
        assert_eq!(admitted, 2);
        assert!(!buf.can_send_with_pacing(now));
        assert!(buf.can_send_with_pacing(Timestamp::from_micros(3500)));
    }

    /// A long stall with demand still waiting must not drain every missed
    /// slot at one frozen `now` — that is an incast when many connections
    /// share a park. One extra packet per instant is the 600x8 lever
    /// (1.9 ms visits vs a 1.065 ms period); the rest waits for later visits.
    #[test]
    fn pacing_repay_is_bounded_to_one_extra_packet_per_instant() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_packet_send_period(1000);
        buf.set_repay_pacing_debt(true);
        buf.record_send_time(Timestamp::from_micros(0));

        let now = Timestamp::from_micros(10_000);
        let mut admitted = 0u32;
        while buf.can_send_with_pacing(now) {
            buf.record_send_time(now);
            admitted += 1;
            assert!(admitted <= 4, "bounded repay unbounded at frozen now");
        }
        assert_eq!(admitted, 2);
    }

    /// Clearing demand after the queue empties must restore the idle-gap
    /// contract: leftover debt is discarded, so a later resume is one packet
    /// rather than a catch-up burst of the missed periods.
    #[test]
    fn pacing_discard_idle_debt_restores_one_immediate_packet() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_packet_send_period(1000);
        buf.set_repay_pacing_debt(true);
        buf.record_send_time(Timestamp::from_micros(0));

        let catch_up = Timestamp::from_micros(2500);
        assert!(buf.can_send_with_pacing(catch_up));
        buf.record_send_time(catch_up);
        buf.discard_idle_pacing_debt(catch_up);

        assert!(
            !buf.can_send_with_pacing(catch_up),
            "idle discard left a past deadline"
        );

        let resume = Timestamp::from_micros(10_000);
        assert!(buf.can_send_with_pacing(resume));
        buf.record_send_time(resume);
        assert!(
            !buf.can_send_with_pacing(resume),
            "post-idle resume admitted a second immediate packet"
        );
    }

    /// Demand-off (the default) must still refuse a second packet after a
    /// multi-period gap; this is the same contract as
    /// `pacing_post_idle_resume_admits_exactly_one_immediate_packet`.
    #[test]
    fn pacing_demand_off_does_not_repay_an_idle_gap() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_packet_send_period(1000);
        buf.record_send_time(Timestamp::from_micros(0));

        let now = Timestamp::from_micros(2500);
        let mut admitted = 0u32;
        while buf.can_send_with_pacing(now) {
            buf.record_send_time(now);
            admitted += 1;
            assert!(admitted <= 2, "idle path burst");
        }
        assert_eq!(admitted, 1);
    }

    /// Clearing the demand bit without discarding leftover debt leaves a
    /// deadline at `now` eligible — the remaining-pending path, so the next
    /// visit can still emit the extra packet.
    #[test]
    fn pacing_clearing_demand_without_discard_keeps_a_due_at_now() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_packet_send_period(1000);
        buf.set_repay_pacing_debt(true);
        buf.record_send_time(Timestamp::from_micros(0));

        let now = Timestamp::from_micros(2500);
        assert!(buf.can_send_with_pacing(now));
        buf.record_send_time(now);
        buf.set_repay_pacing_debt(false);
        assert!(
            buf.can_send_with_pacing(now),
            "remaining demand lost the extra slot"
        );
    }

    #[test]
    fn test_packet_pacing_includes_srt_header_bytes() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_max_bandwidth(2_000_000);
        buf.record_send_time(Timestamp::from_micros(0));

        assert!(buf.time_until_send(Timestamp::from_micros(735)) > 0);
        assert_eq!(buf.time_until_send(Timestamp::from_micros(736)), 0);
    }

    #[test]
    fn input_bandwidth_reserves_configured_overhead_for_retransmission() {
        let mut buf = SenderBuffer::new(1000, 8192, 120);
        buf.set_input_bandwidth(1_000_000, 25);

        assert_eq!(buf.stats().max_bandwidth_bytes_per_second, 1_250_000);
        buf.record_send_time(Timestamp::from_micros(0));
        assert!(buf.time_until_send(Timestamp::from_micros(1177)) > 0);
        assert_eq!(buf.time_until_send(Timestamp::from_micros(1178)), 0);
    }

    #[test]
    fn test_handle_ack_wrap_around() {
        // BTreeMap の自然順とシーケンス番号順が一致しないラップアラウンド境界のテスト
        // take_while では途中で停止しラップ前のパケットが取りこぼされるが、
        // filter であれば全要素が巡回され正しく削除される
        let mut buf = SenderBuffer::new(0x7FFF_FFFD, 8192, 120);
        let now = Timestamp::from_micros(0);

        // 0x7FFF_FFFD, 0x7FFF_FFFE, 0x7FFF_FFFF (ラップ前)
        buf.push(vec![1], 100, 1, now);
        buf.push(vec![2], 100, 1, now);
        buf.push(vec![3], 100, 1, now);
        // 0, 1, 3 (ラップ後, 3 は ACK されずに残る)
        buf.push(vec![4], 100, 1, now);
        buf.push(vec![5], 100, 1, now);
        buf.push(vec![6], 100, 1, now);

        assert_eq!(buf.packets_in_flight(), 6);

        // ACK 2: 0, 1, 0x7FFF_FFFD, 0x7FFF_FFFE, 0x7FFF_FFFF が削除対象
        // BTreeMap 順: [0, 1, 3, 0x7FFF_FFFD, 0x7FFF_FFFE, 0x7FFF_FFFF]
        // take_while の場合: 0, 1 まで処理し 3 で停止 → ラップ前が残る
        // filter の場合: 全巡回 → ラップ前も削除される
        buf.handle_ack(2);
        assert_eq!(buf.packets_in_flight(), 1);
    }

    /// A sender whose peer has stopped ACKing must not grow without bound.
    ///
    /// This is the shape that produced 12 MB of resident memory *per
    /// connection* in the 600-connection bandwidth ladder: the receiver
    /// falls behind, ACKs dry up, `oldest_unacked` stops advancing, and the
    /// send buffer fills to the full flow window. TLPKTDROP is what is
    /// supposed to bound it -- the buffer should settle at roughly one
    /// drop-threshold worth of data (1 s floor), not at `flow_window`.
    #[test]
    fn buffer_stays_bounded_when_peer_stops_acking() {
        const BPS: u64 = 4_000_000;
        const PAYLOAD: usize = 1316;
        const FLOW_WINDOW: u32 = 8192;

        let mut buf = SenderBuffer::new(0, FLOW_WINDOW, 120);
        buf.set_max_bandwidth(BPS / 8);

        let mut high_water = 0u32;
        // 30 s of virtual time in 1 ms steps, never delivering an ACK.
        for ms in 0..30_000u64 {
            let now = Timestamp::from_micros(ms * 1000);
            while buf.can_send_with_pacing(now) {
                if buf.push(vec![0u8; PAYLOAD], ms as u32, 1, now).is_none() {
                    break;
                }
                buf.record_send_time(now);
            }
            // The ACK timer runs every 10 ms and is what drives TLPKTDROP.
            if ms % 10 == 0 {
                let _ = buf.drop_expired(now);
            }
            high_water = high_water.max(buf.packets_in_flight());
        }

        // One second of 4 Mbps is ~380 packets. Allow generous slack for the
        // 1.25x threshold and burst granularity, but nothing close to the
        // 8192-packet flow window.
        assert!(
            high_water < 2000,
            "send buffer reached {high_water} packets (flow window {FLOW_WINDOW}); \
             TLPKTDROP is not bounding it"
        );
    }

    #[test]
    fn test_drop_expired_threshold_1s_floor() {
        // latency_ms = 10 (10ms) の場合、1.25 * 10_000 = 12_500 < 1_000_000 なので
        // 閾値は 1_000_000 (1 秒) になる。
        let mut buf = SenderBuffer::new(0, 8192, 10);
        let send_time = Timestamp::from_micros(0);
        buf.push(vec![1], 100, 1, send_time);

        // elapsed = 1_000_000 は閾値と等しいので drop されない (> 判定)
        let now = Timestamp::from_micros(1_000_000);
        let dropped = buf.drop_expired(now);
        assert!(dropped.is_empty(), "等号では drop されないはず");

        // elapsed = 1_000_001 は閾値を超えるので drop される
        let now = Timestamp::from_micros(1_000_001);
        let dropped = buf.drop_expired(now);
        assert_eq!(
            dropped_seqs(&dropped),
            vec![0],
            "閾値超過で drop されるはず"
        );
    }

    /// TLPKTDROP age is the message's ORIGINAL send time. A retransmission --
    /// NAK-driven or the sender's own timeout probe -- must not push that
    /// deadline out, or recovery work would extend the life of data the
    /// receiver has already given up on.
    #[test]
    fn retransmission_does_not_extend_the_tlpktdrop_lifetime() {
        let mut buf = SenderBuffer::new(0, 8192, 10);
        let send_time = Timestamp::from_micros(0);
        buf.push(vec![1], 100, 1, send_time);
        assert_eq!(
            buf.note_data_submitted(0),
            RtoArm::Start,
            "first submission starts an epoch"
        );
        assert!(
            buf.queue_retransmission_of_newest_submitted().is_some(),
            "the probe queues the newest submitted packet"
        );

        // Unchanged deadline: not dropped at exactly one second (the `>` rule),
        // dropped one microsecond later, exactly as without the retransmission.
        assert!(
            buf.drop_expired(Timestamp::from_micros(1_000_000))
                .is_empty(),
            "a retransmission must not age the message"
        );
        assert_eq!(
            dropped_seqs(&buf.drop_expired(Timestamp::from_micros(1_000_001))),
            vec![0],
            "the original send time still decides TLPKTDROP"
        );
    }

    /// The three events a submission can be: the first one after an empty flight
    /// starts an epoch, an ordinary one while an epoch runs changes nothing, and
    /// the pending blind probe actually going out reprograms the epoch.
    #[test]
    fn submission_reports_which_rto_event_it_is() {
        let now = Timestamp::from_micros(0);
        let mut buf = SenderBuffer::new(0, 8192, 10);
        buf.push(vec![1], 100, 1, now);
        buf.push(vec![2], 100, 1, now);

        assert_eq!(buf.note_data_submitted(0), RtoArm::Start);
        // The connection arms the epoch when it sees `Start`; only then is there
        // a running epoch for an ordinary submission to leave alone.
        buf.rto_start();
        assert_eq!(
            buf.note_data_submitted(1),
            RtoArm::Nothing,
            "an ordinary submission must not restart a running epoch"
        );

        assert_eq!(buf.queue_retransmission_of_newest_submitted(), Some(1));
        buf.rto_set_probe_pending(1);
        assert_eq!(
            buf.note_data_submitted(0),
            RtoArm::Nothing,
            "a submission that is not the pending probe must not reprogram anything"
        );
        assert_eq!(
            buf.note_data_submitted(1),
            RtoArm::Rearm,
            "the pending probe crossing the submission boundary reprograms the epoch"
        );
    }

    #[test]
    fn test_drop_expired_threshold_125pct() {
        // latency_ms = 1000 (1000ms) の場合、1.25 * 1_000_000 = 1_250_000 > 1_000_000 なので
        // 閾値は 1_250_000 になる。
        let mut buf = SenderBuffer::new(0, 8192, 1000);
        let send_time = Timestamp::from_micros(0);
        buf.push(vec![1], 100, 1, send_time);

        // elapsed = 1_250_000 は閾値と等しいので drop されない (> 判定)
        let now = Timestamp::from_micros(1_250_000);
        let dropped = buf.drop_expired(now);
        assert!(dropped.is_empty(), "等号では drop されないはず");

        // elapsed = 1_250_001 は閾値を超えるので drop される
        let now = Timestamp::from_micros(1_250_001);
        let dropped = buf.drop_expired(now);
        assert_eq!(
            dropped_seqs(&dropped),
            vec![0],
            "閾値超過で drop されるはず"
        );
    }

    #[test]
    fn test_drop_expired_threshold_boundary() {
        // latency_ms = 800 の場合、1.25 * 800_000 = 1_000_000 = max(1_000_000, 1_000_000) = 1_000_000
        // 閾値はちょうど 1_000_000 になる (1 秒下限と 1.25 倍側の境界)。
        let mut buf = SenderBuffer::new(0, 8192, 800);
        let send_time = Timestamp::from_micros(0);
        buf.push(vec![1], 100, 1, send_time);

        // elapsed = 1_000_000 は閾値と等しいので drop されない
        let now = Timestamp::from_micros(1_000_000);
        let dropped = buf.drop_expired(now);
        assert!(dropped.is_empty(), "境界値の等号では drop されないはず");

        // elapsed = 1_000_001 は閾値を超えるので drop される
        let now = Timestamp::from_micros(1_000_001);
        let dropped = buf.drop_expired(now);
        assert_eq!(
            dropped_seqs(&dropped),
            vec![0],
            "境界値の超過で drop されるはず"
        );
    }

    #[test]
    fn test_retransmit_does_not_postpone_tlpktdrop() {
        // 回帰テスト: pop_retransmit が sent_time を今の時刻へ書き換えて
        // いた頃は、再送を繰り返すパケットが TLPKTDROP の対象から永遠に
        // 逃れられてしまっていた (libsrt の m_tsOriginTime は再送では
        // 更新されない -- 参照: pop_retransmit のドキュメント)。
        let mut buf = SenderBuffer::new(0, 8192, 10); // 閾値は 1 秒床
        let send_time = Timestamp::from_micros(0);
        buf.push_submitted(vec![1], 100, 1, send_time);

        buf.handle_nak(&[0]);
        // 元の送信からほぼ 1 秒経った時点で再送を試みる。
        let retransmitted = buf.pop_retransmit(1, Timestamp::default());
        assert!(retransmitted.is_some());

        // 元の送信から 1_000_001us -- 再送直後からはまだ 100_001us しか
        // 経っていないが、TLPKTDROP は元の送信時刻を基準にするべき。
        let now = Timestamp::from_micros(1_000_001);
        let dropped = buf.drop_expired(now);
        assert_eq!(
            dropped_seqs(&dropped),
            vec![0],
            "再送しても元の送信時刻基準の期限切れ判定は変わらないはず"
        );
    }

    #[test]
    fn test_drop_expired_advances_oldest_unacked_like_handle_ack() {
        // drop_expired は handle_ack と同じ「まだ生きている先頭パケット」
        // 境界を共有するべき -- 片方だけが進むと、その境界より前に穴が
        // 残ってしまう。
        let mut buf = SenderBuffer::new(0, 8192, 10);
        buf.push(vec![1], 100, 1, Timestamp::from_micros(0));
        buf.push(vec![2], 100, 1, Timestamp::from_micros(0));
        buf.push(vec![3], 100, 1, Timestamp::from_micros(2_000_000));

        // 先頭 2 パケットだけ期限切れ、3 番目はまだ新しい。
        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped_seqs(&dropped), vec![0, 1]);
        assert_eq!(buf.packets_in_flight(), 1);

        // ACK 2 は既に drop_expired で消えた分をカバーするだけの no-op に
        // なるはずで、seq=2 (まだ生きている) には影響しない。
        buf.handle_ack(2);
        assert_eq!(buf.packets_in_flight(), 1);

        // seq=2 (シーケンス番号としては 2) を最終的に ACK すれば空になる。
        buf.handle_ack(3);
        assert_eq!(buf.packets_in_flight(), 0);
        assert!(buf.is_empty());
    }

    /// Tombstones the peer has not acknowledged yet are walked once: later
    /// ACK ticks resume at the first live position, and a cumulative ACK
    /// that retires past the cursor restarts the walk at `oldest_unacked`.
    #[test]
    fn drop_expired_does_not_rewalk_unacknowledged_tombstones() {
        const DROPPED: u32 = 1_000;
        let mut buf = SenderBuffer::new(0, 8192, 10);
        for message in 1..=DROPPED {
            buf.push(vec![1], 100, message, Timestamp::from_micros(0));
        }
        buf.push(vec![2], 100, DROPPED + 1, Timestamp::from_micros(5_000_000));

        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len(), DROPPED as usize);
        let first_walk = buf.expiry_scan_steps();
        assert!(first_walk > DROPPED, "{first_walk}");

        for tick in 1..=10 {
            assert!(
                buf.drop_expired(Timestamp::from_micros(1_000_001 + tick))
                    .is_empty()
            );
        }
        assert_eq!(
            buf.expiry_scan_steps() - first_walk,
            10,
            "each later tick visits only the live head"
        );

        // The peer acknowledges the tombstones and the live packet: the
        // next walk starts from the new `oldest_unacked`, and a packet sent
        // after that expires normally.
        buf.handle_ack(DROPPED + 1);
        buf.push(vec![3], 100, DROPPED + 2, Timestamp::from_micros(6_000_000));
        let dropped = buf.drop_expired(Timestamp::from_micros(7_000_001));
        assert_eq!(dropped_seqs(&dropped), vec![DROPPED + 1]);
    }

    /// `total_bytes_acked` counts live payload retired by peer ACKs only:
    /// locally dropped packets (tombstones) and repeated ACKs add nothing.
    #[test]
    fn acked_bytes_count_live_payload_retired_by_peer_acks() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, 32, 10);
        buf.push_submitted(vec![1; 100], 1, 1, now)
            .expect("admitted");
        buf.push_submitted(vec![2; 60], 1, 2, now)
            .expect("admitted");
        buf.push_submitted(vec![3; 40], 1, 3, Timestamp::from_micros(5_000_000))
            .expect("admitted");
        assert_eq!(buf.stats().total_bytes_acked, 0);

        buf.handle_ack(1);
        assert_eq!(buf.stats().total_bytes_acked, 100);
        buf.handle_ack(1);
        assert_eq!(
            buf.stats().total_bytes_acked,
            100,
            "a repeated ACK retires nothing"
        );

        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len(), 1, "the second packet expires");
        buf.handle_ack(3);
        let stats = buf.stats();
        assert_eq!(stats.total_bytes_dropped, 60);
        assert_eq!(
            stats.total_bytes_acked, 140,
            "the dropped packet's tombstone is not counted as acknowledged"
        );
    }

    /// A cumulative ACK settles everything it changes at once (frontier,
    /// flight, outstanding data, acknowledged bytes), while dropping a large
    /// ACK's packets is spread over bounded visits; an ordinary ACK leaves
    /// nothing behind.
    #[test]
    fn a_full_window_ack_settles_at_once_and_drops_packets_in_bounded_visits() {
        const WINDOW: u32 = 8_192;
        const PAGE: u32 = 64;
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, WINDOW, 120);
        for _ in 0..WINDOW {
            buf.push_submitted(vec![1; 1_316], 1, 1, now)
                .expect("admitted");
        }

        buf.handle_ack(2 * PAGE);
        assert!(
            !buf.has_acked_packets_to_release(),
            "an ordinary ACK drops inline"
        );

        buf.handle_ack(WINDOW);
        assert_eq!(buf.packets_in_flight(), 0);
        assert!(buf.is_empty());
        assert!(!buf.has_outstanding_submitted_data());
        assert_eq!(buf.stats().total_bytes_acked, u64::from(WINDOW) * 1_316);

        let left = (WINDOW / PAGE) as usize - 2 - MAX_ACKED_PAGES_RELEASED_PER_VISIT;
        assert_eq!(buf.packets.retired_pages(), left);
        let mut visits = 0;
        while buf.has_acked_packets_to_release() {
            let before = buf.packets.retired_pages();
            buf.release_acked_packets();
            assert_eq!(
                before - buf.packets.retired_pages(),
                before.min(MAX_ACKED_PAGES_RELEASED_PER_VISIT)
            );
            visits += 1;
        }
        assert_eq!(visits, left.div_ceil(MAX_ACKED_PAGES_RELEASED_PER_VISIT));
    }

    /// A TLPKTDROP drop keeps the sequence identity (so a repeated NAK is
    /// still answered) and releases the media.
    #[test]
    fn a_dropped_packet_leaves_a_tombstone_until_the_ack() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, 32, 10);
        buf.push_submitted(vec![1; 100], 1, 1, now)
            .expect("admitted");

        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len(), 1);
        assert_eq!((dropped[0].first_seq, dropped[0].last_seq), (0, 0));
        assert_eq!(buf.retained_span(), 1, "the tombstone still holds span");
        assert_eq!(buf.packets_in_flight(), 0, "but no flight credit");
        let stats = buf.stats();
        assert_eq!(stats.payload_bytes_in_buffer, 0, "the media is released");
        assert_eq!(stats.total_bytes_dropped, 100);
        assert_eq!(stats.total_dropped, 1);

        // A repeated NAK for the dropped sequence is answered with DROPREQ
        // again -- the peer either lost the first one or has not removed the
        // range yet -- and never with a retransmission of released media.
        let repeated = buf
            .handle_nak_ranges(
                &[LossRange {
                    first_seq: 0,
                    last_seq: 0,
                }],
                Timestamp::default(),
            )
            .unwrap();
        assert_eq!(repeated.len(), 1);
        assert_eq!((repeated[0].first_seq, repeated[0].last_seq), (0, 0));
        assert_eq!(buf.stats().packets_in_loss_list, 0);
        assert!(buf.pop_retransmit(1, Timestamp::default()).is_none());

        // The cumulative ACK is what retires it.
        buf.handle_ack(1);
        assert_eq!(buf.retained_span(), 0);
        assert!(buf.can_send());
    }

    /// `submitted` is a historical fact: a peer that already received a
    /// sequence's DATA does not forget it just because TLPKTDROP later
    /// turns the same retained entry into a tombstone. The justified
    /// frontier must advance through such an entry on `submitted` alone,
    /// without waiting for its (separately queued) DROPREQ to also be
    /// notified.
    #[test]
    fn justified_frontier_survives_tlpktdrop_of_an_already_submitted_entry() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, 32, 10);
        buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        assert_eq!(
            buf.max_justified_ack_position(),
            1,
            "submission alone justifies it"
        );

        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len(), 1, "the same entry is now also a tombstone");
        assert_eq!(
            buf.max_justified_ack_position(),
            1,
            "TLPKTDROP tombstoning an already-submitted entry must not un-justify it"
        );
    }

    /// A fragmented message drops as one unit and expands back to its whole
    /// range from any NAKed fragment inside it.
    #[test]
    fn a_dropped_fragmented_message_expands_from_any_fragment() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, 32, 10);
        buf.push_message(&[0u8; 10], 4, 1, 1, now);
        assert_eq!(buf.retained_span(), 3, "10 bytes in 4-byte fragments");

        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len(), 1, "one drop per message");
        assert_eq!((dropped[0].first_seq, dropped[0].last_seq), (0, 2));

        // The message number is shared by every fragment, so naming the
        // middle one recovers the whole DROPREQ range.
        let repeated = buf
            .handle_nak_ranges(
                &[LossRange {
                    first_seq: 1,
                    last_seq: 1,
                }],
                Timestamp::default(),
            )
            .unwrap();
        assert_eq!(repeated.len(), 1);
        assert_eq!((repeated[0].first_seq, repeated[0].last_seq), (0, 2));
        assert_eq!(repeated[0].message_number, dropped[0].message_number);

        // And one cumulative ACK retires all three tombstones.
        buf.handle_ack(3);
        assert_eq!(buf.retained_span(), 0);
    }

    #[test]
    fn tombstones_survive_sequence_wrap_and_retire_on_the_ack() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0x7FFF_FFFE, 32, 10);
        for _ in 0..3 {
            buf.push_submitted(vec![7], 1, 1, now).expect("admitted");
        }
        assert_eq!(buf.next_sequence_number(), 1);

        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len(), 3);
        assert_eq!(buf.retained_span(), 3);

        // A range that crosses 0x7FFF_FFFF -> 0 names two of the three
        // dropped messages (each `push` is its own message), so each gets its
        // own DROPREQ.
        let across_the_wrap = buf
            .handle_nak_ranges(
                &[LossRange {
                    first_seq: 0x7FFF_FFFE,
                    last_seq: 0x7FFF_FFFF,
                }],
                Timestamp::default(),
            )
            .unwrap();
        assert_eq!(across_the_wrap.len(), 2);
        assert_eq!(
            across_the_wrap
                .iter()
                .map(|message| (message.first_seq, message.last_seq))
                .collect::<Vec<_>>(),
            [(0x7FFF_FFFE, 0x7FFF_FFFE), (0x7FFF_FFFF, 0x7FFF_FFFF)]
        );
        let past_the_wrap = buf
            .handle_nak_ranges(
                &[LossRange {
                    first_seq: 0,
                    last_seq: 0,
                }],
                Timestamp::default(),
            )
            .unwrap();
        assert_eq!(past_the_wrap.len(), 1);
        assert_eq!(past_the_wrap[0].first_seq, 0);

        // The ACK that crosses the wrap retires every tombstone.
        buf.handle_ack(1);
        assert_eq!(buf.retained_span(), 0);
        assert_eq!(buf.packets_in_flight(), 0);
    }

    /// Worst case: every retained position becomes a tombstone. Memory stays
    /// where it was, and until the DROPREQs are out (see
    /// `drops_retire_once_their_dropreqs_are_out_without_a_peer_ack`) the
    /// window backpressures instead of growing.
    #[test]
    fn an_all_tombstone_window_stays_bounded_and_backpressures() {
        let now = Timestamp::default();
        const WINDOW: u32 = 32;
        let mut buf = SenderBuffer::new(0, WINDOW, 10);
        for _ in 0..WINDOW {
            buf.push_submitted(vec![1; 64], 1, 1, now)
                .expect("admitted");
        }
        let allocated_before = buf.allocated_pages();
        let heap_before = buf.sender_window_heap_bytes();

        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len() as u32, WINDOW, "one drop per message");
        assert_eq!(buf.retained_span(), WINDOW);
        assert_eq!(buf.packets_in_flight(), 0);
        assert_eq!(buf.stats().payload_bytes_in_buffer, 0);
        // One report cannot be amplified without bound: the DROPREQ batch is
        // capped, and repeating the request produces the same bounded work.
        let answered = buf
            .handle_nak_ranges(
                &[LossRange {
                    first_seq: 0,
                    last_seq: WINDOW - 1,
                }],
                Timestamp::default(),
            )
            .unwrap();
        assert_eq!(answered.len(), MAX_DROPREQ_PER_NAK);
        assert_eq!(
            buf.handle_nak_ranges(
                &[LossRange {
                    first_seq: 0,
                    last_seq: WINDOW - 1,
                }],
                Timestamp::default()
            )
            .unwrap()
            .len(),
            MAX_DROPREQ_PER_NAK
        );

        // No room for new DATA until the peer acknowledges or the DROPREQs
        // are out: the span bound is what the window has instead of an
        // unbounded tombstone list.
        assert!(!buf.can_send());
        assert!(buf.push(vec![1], 1, 1, now).is_none());
        assert_eq!(buf.allocated_pages(), allocated_before);
        assert_eq!(buf.sender_window_heap_bytes(), heap_before);

        // The ACK retires and credits every tombstone before subtracting
        // live progress (all retired positions were locally dropped, so
        // live progress is zero): the fake-ACK drop credit reopens the
        // negotiated window relative to the new base.
        buf.handle_ack(WINDOW);
        assert_eq!(
            (buf.retained_span(), buf.remaining_window_packets()),
            (0, WINDOW)
        );
        assert!(
            buf.can_send(),
            "the retired tombstone credit reopens the flight"
        );
        buf.set_peer_window(WINDOW, 32);
        assert!(
            buf.can_send(),
            "the advertised window keeps the flight open"
        );
    }

    /// A sender whose whole `window`-packet flight TLPKTDROP gave up, one
    /// message per packet, with the messages it dropped.
    fn dropped_flight(window: u32) -> (SenderBuffer, Vec<DroppedMessage>) {
        let mut buf = SenderBuffer::new(0, window, 10);
        for _ in 0..window {
            buf.push_submitted(vec![1; 64], 1, 1, Timestamp::default())
                .expect("admitted");
        }
        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len() as u32, window);
        (buf, dropped)
    }

    /// A peer that stops acknowledging after TLPKTDROP must not wedge the
    /// sender. Once a dropped prefix's DROPREQs are out, the next expiry
    /// pass retires it the way libsrt's `sndDropTooLate` fake ACK does
    /// (core.cpp:6806-6870): window storage and flow credit return without a
    /// peer ACK.
    #[test]
    fn drops_retire_once_their_dropreqs_are_out_without_a_peer_ack() {
        const WINDOW: u32 = 32;
        let (mut buf, dropped) = dropped_flight(WINDOW);
        let allocated_before = buf.allocated_pages();
        // Until the peer can know of the drops, nothing retires: not while
        // no DROPREQ is out, nor while the oldest one is not.
        assert!(
            buf.drop_expired(Timestamp::from_micros(1_000_002))
                .is_empty()
        );
        assert_eq!(buf.retained_span(), WINDOW, "no DROPREQ is out");
        for message in &dropped[1..] {
            buf.note_dropreq_submitted(message.first_seq, message.last_seq);
        }
        assert!(
            buf.drop_expired(Timestamp::from_micros(1_000_003))
                .is_empty()
        );
        assert_eq!(buf.retained_span(), WINDOW, "the oldest DROPREQ is not out");
        buf.note_dropreq_submitted(dropped[0].first_seq, dropped[0].last_seq);
        assert!(
            buf.drop_expired(Timestamp::from_micros(1_000_004))
                .is_empty()
        );
        assert_eq!(buf.retained_span(), 0);
        assert_eq!(buf.oldest_unacked_sequence(), WINDOW);
        assert!(buf.can_send(), "the retired drops return their credit");
        assert!(buf.allocated_pages() <= allocated_before);
        for _ in 0..WINDOW {
            buf.push_submitted(vec![1; 64], 1, 1, Timestamp::default())
                .expect("admitted");
        }
        assert!(!buf.can_send(), "a full new flight fills the window");
    }

    /// A NAK into drops retired without a peer ACK is answered with one
    /// DROPREQ per range, message number 0, as libsrt answers a NAK below its
    /// fake ACK (core.cpp:9150-9200). A peer ACK below them moves nothing but
    /// narrows the answer: what the peer acknowledged is skipped silently.
    #[test]
    fn a_nak_into_retired_drops_is_answered_with_a_dropreq_for_the_range() {
        const WINDOW: u32 = 32;
        let now = Timestamp::default();
        let (mut buf, dropped) = dropped_flight(WINDOW);
        for message in &dropped {
            buf.note_dropreq_submitted(message.first_seq, message.last_seq);
        }
        assert!(
            buf.drop_expired(Timestamp::from_micros(1_000_002))
                .is_empty()
        );
        for _ in 0..WINDOW {
            buf.push_submitted(vec![1; 64], 1, 1, now)
                .expect("admitted");
        }

        let nak = |buf: &mut SenderBuffer, first_seq, last_seq| {
            buf.handle_nak_ranges(
                &[LossRange {
                    first_seq,
                    last_seq,
                }],
                now,
            )
        };
        let retired = |first_seq, last_seq| DroppedMessage {
            message_number: 0,
            first_seq,
            last_seq,
        };
        assert_eq!(
            nak(&mut buf, 0, WINDOW - 1),
            Ok(vec![retired(0, WINDOW - 1)])
        );
        assert_eq!(buf.stats().packets_in_loss_list, 0);

        buf.handle_ack(WINDOW / 2);
        assert_eq!(buf.oldest_unacked_sequence(), WINDOW);
        assert_eq!(
            nak(&mut buf, 0, 0),
            Ok(Vec::new()),
            "the peer acknowledged it"
        );
        assert_eq!(
            nak(&mut buf, WINDOW / 2, WINDOW),
            Ok(vec![retired(WINDOW / 2, WINDOW - 1)])
        );
        assert_eq!(buf.stats().packets_in_loss_list, 1, "the live position");
    }

    /// A loss report a later ACK overtook names packets the peer has since
    /// confirmed. That part is skipped, with no retransmission and no
    /// DROPREQ, which could make a receiver discard the packet it recovered;
    /// the retained rest of the range is still retransmitted.
    #[test]
    fn a_nak_an_ack_overtook_is_skipped_without_a_dropreq() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, 32, 120);
        for _ in 0..3 {
            buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        }
        buf.handle_ack(3);
        let nak = |buf: &mut SenderBuffer, first_seq, last_seq| {
            buf.handle_nak_ranges(
                &[LossRange {
                    first_seq,
                    last_seq,
                }],
                now,
            )
        };
        assert_eq!(nak(&mut buf, 1, 1), Ok(Vec::new()));
        assert_eq!(buf.stats().packets_in_loss_list, 0);

        for _ in 0..2 {
            buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        }
        assert_eq!(nak(&mut buf, 1, 4), Ok(Vec::new()));
        let resent: Vec<u32> = std::iter::from_fn(|| buf.pop_retransmit(1, now))
            .map(|(header, _)| header.sequence_number)
            .collect();
        assert_eq!(resent, [3, 4]);
    }

    /// An ACK as far behind a base of 0 as still reads as behind it.
    const FAR_BEHIND_ZERO: u32 = 0x4000_0001;

    /// A stale or spoofed ACK almost half the sequence space behind the base
    /// must not become the NAK floor: once the base moved on, it would read
    /// as ahead of it and no real ACK could replace it. Every position a NAK
    /// named after the base would then be stepped over unchecked: a retained
    /// dropped message would get no DROPREQ (its receiver keeps reporting it
    /// until its own expiry), and a report naming a position never sent
    /// would pass as credible peer activity.
    #[test]
    fn a_stale_ack_far_behind_the_base_cannot_hide_positions_after_it() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, 32, 10);
        buf.handle_ack(FAR_BEHIND_ZERO);
        for _ in 0..3 {
            buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        }
        buf.handle_ack(3);
        for _ in 0..3 {
            buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        }
        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped_seqs(&dropped), [3, 4, 5]);

        let nak = |buf: &mut SenderBuffer, first_seq, last_seq| {
            buf.handle_nak_ranges(
                &[LossRange {
                    first_seq,
                    last_seq,
                }],
                now,
            )
        };
        assert_eq!(nak(&mut buf, 3, 5), Ok(dropped));
        assert_eq!(nak(&mut buf, 6, 6), Err(InvalidNak), "never sent");
    }

    /// Only an ACK within a window of the base is a peer ACK: one further
    /// behind leaves drops later retired without a peer ACK answerable with
    /// a DROPREQ.
    #[test]
    fn an_ack_beyond_a_window_behind_the_base_is_not_a_peer_ack() {
        const WINDOW: u32 = 32;
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, WINDOW, 10);
        buf.handle_ack(FAR_BEHIND_ZERO);
        for _ in 0..WINDOW {
            buf.push_submitted(vec![1; 64], 1, 1, now)
                .expect("admitted");
        }
        for message in buf.drop_expired(Timestamp::from_micros(1_000_001)) {
            buf.note_dropreq_submitted(message.first_seq, message.last_seq);
        }
        assert!(
            buf.drop_expired(Timestamp::from_micros(1_000_002))
                .is_empty()
        );
        assert_eq!(buf.oldest_unacked_sequence(), WINDOW);

        // From 2 on, the far ACK reads as ahead of the position.
        let report = [LossRange {
            first_seq: 2,
            last_seq: WINDOW - 1,
        }];
        assert_eq!(
            buf.handle_nak_ranges(&report, now),
            Ok(vec![DroppedMessage {
                message_number: 0,
                first_seq: 2,
                last_seq: WINDOW - 1,
            }])
        );
    }

    /// Whatever the floor holds, a NAK position at or after the base is
    /// never stepped over: a floor read as ahead of the base (as one left
    /// behind by retirements without a peer ACK could after a wrap) still
    /// leaves retained drops answered and never-sent positions rejected.
    #[test]
    fn a_floor_ahead_of_the_base_never_hides_a_position_after_it() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, 32, 10);
        for _ in 0..3 {
            buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        }
        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        buf.peer_ack = 5;

        let nak = |buf: &mut SenderBuffer, first_seq, last_seq| {
            buf.handle_nak_ranges(
                &[LossRange {
                    first_seq,
                    last_seq,
                }],
                now,
            )
        };
        assert_eq!(nak(&mut buf, 0, 2), Ok(dropped));
        assert_eq!(nak(&mut buf, 3, 3), Err(InvalidNak), "never sent");
    }

    /// A NAK range reaching below the sender's base, as one from a receiver
    /// that had not seen the old carrier's last packets before a no-gap
    /// Backup takeover, is split as libsrt's `processCtrlLossReport` splits
    /// it: one DROPREQ (message number 0) for the part below
    /// `m_iSndLastAck`, retransmission for the retained rest. The report was
    /// rejected whole before, so 1000 and 1001 were never resent.
    #[test]
    fn a_nak_reaching_below_the_base_gets_a_dropreq_and_retransmits_the_rest() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, 32, 120);
        assert!(buf.synchronize_next_sequence_number(1000));
        for _ in 0..2 {
            buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        }

        assert_eq!(
            buf.handle_nak_ranges(
                &[LossRange {
                    first_seq: 990,
                    last_seq: 1001,
                }],
                now,
            ),
            Ok(vec![DroppedMessage {
                message_number: 0,
                first_seq: 990,
                last_seq: 999,
            }])
        );
        let resent: Vec<u32> = std::iter::from_fn(|| buf.pop_retransmit(1, now))
            .map(|(header, _)| header.sequence_number)
            .collect();
        assert_eq!(resent, [1000, 1001]);
    }

    /// A NAK range spanning more tombstoned messages than
    /// `MAX_DROPREQ_PER_NAK` allows must not stall on the same lexically
    /// first messages forever: repeating the identical NAK has to eventually
    /// serve every tombstone, not just the first 16 every time.
    #[test]
    fn a_repeated_broad_nak_fairly_serves_every_tombstone_over_time() {
        let now = Timestamp::default();
        const MESSAGES: u32 = 17;
        let mut buf = SenderBuffer::new(0, MESSAGES + 8, 10);
        for _ in 0..MESSAGES {
            buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        }
        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len() as u32, MESSAGES, "one tombstone per message");

        let mut ever_served: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for _ in 0..(MESSAGES as usize).div_ceil(MAX_DROPREQ_PER_NAK) + 1 {
            let served = buf
                .handle_nak_ranges(
                    &[LossRange {
                        first_seq: 0,
                        last_seq: MESSAGES - 1,
                    }],
                    Timestamp::default(),
                )
                .unwrap();
            assert_eq!(
                served.len(),
                MAX_DROPREQ_PER_NAK,
                "the anti-amplification cap still holds every round"
            );
            ever_served.extend(served.iter().map(|msg| msg.first_seq));
        }
        assert_eq!(
            ever_served.len() as u32,
            MESSAGES,
            "every tombstoned message must eventually be represented by a DROPREQ"
        );
    }

    /// The same fairness property at a scale that would have overflowed the
    /// round-robin cursor's original `u8` representation (256 tombstones):
    /// 300 one-packet tombstoned messages must all eventually be served,
    /// not just the first 256.
    #[test]
    fn a_repeated_broad_nak_fairly_serves_three_hundred_tombstones() {
        let now = Timestamp::default();
        const MESSAGES: u32 = 300;
        let mut buf = SenderBuffer::new(0, MESSAGES + 64, 10);
        for _ in 0..MESSAGES {
            buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        }
        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len() as u32, MESSAGES, "one tombstone per message");

        let mut ever_served: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for _ in 0..(MESSAGES as usize).div_ceil(MAX_DROPREQ_PER_NAK) + 1 {
            let served = buf
                .handle_nak_ranges(
                    &[LossRange {
                        first_seq: 0,
                        last_seq: MESSAGES - 1,
                    }],
                    Timestamp::default(),
                )
                .unwrap();
            assert_eq!(served.len(), MAX_DROPREQ_PER_NAK);
            ever_served.extend(served.iter().map(|msg| msg.first_seq));
        }
        assert_eq!(
            ever_served.len() as u32,
            MESSAGES,
            "every one of 300 tombstoned messages must eventually be served"
        );
    }

    /// A NAK naming a single heavily fragmented tombstoned message must walk
    /// that run exactly once, not once per requested position inside it.
    /// Before the `known_run` cache in `validate_nak_range`, a NAK spanning
    /// an M-packet dropped message called `tombstone_range` (itself O(run
    /// length)) M times, making one control datagram cost O(M^2).
    #[test]
    fn a_nak_spanning_one_huge_fragmented_tombstone_walks_the_run_once() {
        let now = Timestamp::default();
        const FRAGMENTS: u32 = 20_000;
        let mut buf = SenderBuffer::new(0, FRAGMENTS + 64, 10);
        let payload = vec![0u8; FRAGMENTS as usize];
        let pushed = buf.push_message(&payload, 1, 1, 1, now);
        assert_eq!(pushed.len() as u32, FRAGMENTS);
        for (header, _) in &pushed {
            buf.note_data_submitted(header.sequence_number);
        }

        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len(), 1, "one drop for the whole message");
        assert_eq!(dropped[0].first_seq, 0);
        assert_eq!(dropped[0].last_seq, FRAGMENTS - 1);

        let calls_before = buf.tombstone_range_calls();
        let served = buf
            .handle_nak_ranges(
                &[LossRange {
                    first_seq: 0,
                    last_seq: FRAGMENTS - 1,
                }],
                Timestamp::default(),
            )
            .unwrap();
        assert_eq!(
            served.len(),
            1,
            "one DROPREQ for the one tombstoned message"
        );
        assert_eq!(
            buf.tombstone_range_calls() - calls_before,
            1,
            "the whole run must be discovered with exactly one tombstone_range walk, \
             not one per requested position inside it"
        );

        // The walk outgrows one visit: the run found on the first visit is
        // kept, so later visits step over it instead of walking it again.
        let calls_before = buf.tombstone_range_calls();
        assert_eq!(
            buf.receive_nak(
                vec![LossRange {
                    first_seq: 0,
                    last_seq: FRAGMENTS - 1,
                }],
                now,
            ),
            Ok(NakReceipt::Deferred)
        );
        let mut served = Vec::new();
        while buf.has_pending_nak() {
            served.extend(buf.continue_naks().dropped);
        }
        assert_eq!(served.len(), 1);
        assert_eq!(buf.tombstone_range_calls() - calls_before, 1);
    }

    /// The same amortized cost holds for many distinct one-packet
    /// tombstones named by one broad NAK: `tombstone_range` runs exactly
    /// once per distinct tombstoned message, never re-walking one already
    /// discovered by an earlier position in the same report.
    #[test]
    fn a_nak_spanning_many_one_packet_tombstones_walks_each_run_once() {
        let now = Timestamp::default();
        const MESSAGES: u32 = 5_000;
        let mut buf = SenderBuffer::new(0, MESSAGES + 64, 10);
        for _ in 0..MESSAGES {
            buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        }
        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len() as u32, MESSAGES);

        let calls_before = buf.tombstone_range_calls();
        let _ = buf.handle_nak_ranges(
            &[LossRange {
                first_seq: 0,
                last_seq: MESSAGES - 1,
            }],
            Timestamp::default(),
        );
        assert_eq!(
            buf.tombstone_range_calls() - calls_before,
            MESSAGES,
            "each one-packet tombstone must be discovered exactly once"
        );
    }

    /// A peer loss report is applied whole or not at all.
    #[test]
    fn a_nak_is_applied_whole_or_not_at_all() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0, 32, 120);
        for _ in 0..4 {
            buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        }

        // Valid prefix, impossible tail: the whole report is rejected, and
        // the valid-looking prefix leaves no retransmission behind.
        let rejected = buf.handle_nak_ranges(
            &[
                LossRange {
                    first_seq: 0,
                    last_seq: 0,
                },
                LossRange {
                    first_seq: 1_000,
                    last_seq: 1_000,
                },
            ],
            Timestamp::default(),
        );
        assert!(rejected.is_err());
        assert_eq!(buf.stats().packets_in_loss_list, 0);
        assert!(buf.pop_retransmit(1, Timestamp::default()).is_none());

        // A position this sender accepted but never transmitted is not a loss
        // a peer could have observed.
        buf.push(vec![9], 1, 1, now);
        let rejected = buf.handle_nak_ranges(
            &[LossRange {
                first_seq: 4,
                last_seq: 4,
            }],
            Timestamp::default(),
        );
        assert!(rejected.is_err());
        assert_eq!(buf.stats().packets_in_loss_list, 0);

        // A live, transmitted position is retransmitted.
        let dropped = buf
            .handle_nak_ranges(
                &[LossRange {
                    first_seq: 2,
                    last_seq: 2,
                }],
                Timestamp::default(),
            )
            .unwrap();
        assert!(dropped.is_empty());
        assert_eq!(
            buf.pop_retransmit(1, Timestamp::default())
                .expect("queued")
                .0
                .sequence_number,
            2
        );

        // A repeated valid report is idempotent.
        let _ = buf.handle_nak_ranges(
            &[LossRange {
                first_seq: 1,
                last_seq: 1,
            }],
            Timestamp::default(),
        );
        let queued = buf.stats().packets_in_loss_list;
        let _ = buf.handle_nak_ranges(
            &[LossRange {
                first_seq: 1,
                last_seq: 1,
            }],
            Timestamp::default(),
        );
        assert_eq!(buf.stats().packets_in_loss_list, queued);

        // A report that names more positions than the negotiated window is
        // impossible, not merely large.
        let rejected = buf.handle_nak_ranges(
            &[LossRange {
                first_seq: 0,
                last_seq: 1 << 20,
            }],
            Timestamp::default(),
        );
        assert!(rejected.is_err());
    }

    /// A range crossing the 31-bit wrap is valid where it is logically inside
    /// the window.
    #[test]
    fn a_nak_range_that_crosses_the_wrap_is_valid() {
        let now = Timestamp::default();
        let mut buf = SenderBuffer::new(0x7FFF_FFFE, 32, 120);
        for _ in 0..3 {
            buf.push_submitted(vec![1], 1, 1, now).expect("admitted");
        }

        let dropped = buf
            .handle_nak_ranges(
                &[LossRange {
                    first_seq: 0x7FFF_FFFF,
                    last_seq: 0,
                }],
                Timestamp::default(),
            )
            .unwrap();
        assert!(dropped.is_empty());
        assert_eq!(buf.stats().packets_in_loss_list, 2);
        assert_eq!(
            buf.pop_retransmit(1, Timestamp::default())
                .expect("queued")
                .0
                .sequence_number,
            0x7FFF_FFFF
        );
        assert_eq!(
            buf.pop_retransmit(1, Timestamp::default())
                .expect("queued")
                .0
                .sequence_number,
            0
        );
    }

    fn submitted_sender(count: u32) -> SenderBuffer {
        let mut buf = SenderBuffer::new(0, count + 64, 120);
        for _ in 0..count {
            buf.push_submitted(vec![1], 1, 1, Timestamp::default())
                .expect("admitted");
        }
        buf
    }

    fn one_range(first_seq: u32, last_seq: u32) -> Vec<LossRange> {
        vec![LossRange {
            first_seq,
            last_seq,
        }]
    }

    /// A report larger than one visit is validated, then queued, across
    /// bounded visits, and nothing is queued until all of it validated.
    #[test]
    fn a_large_nak_is_validated_then_queued_across_bounded_visits() {
        const SPAN: u32 = 20_000;
        let mut buf = submitted_sender(SPAN);
        let receipt = buf.receive_nak(one_range(0, SPAN - 1), Timestamp::default());
        assert_eq!(receipt, Ok(NakReceipt::Deferred));

        // 20,000 positions validated, then 20,000 queued, 4,096 per visit:
        // ten visits, the arrival being the first.
        let mut visits = 1;
        while buf.has_pending_nak() {
            let validated_before = visits * MAX_NAK_POSITIONS_PER_VISIT;
            let queued = buf.stats().packets_in_loss_list;
            if validated_before < SPAN {
                assert_eq!(queued, 0, "visit {visits}: queued before validation ended");
            }
            assert!(queued <= validated_before.saturating_sub(SPAN));
            let progress = buf.continue_naks();
            visits += 1;
            assert_eq!(progress.rejected, 0);
        }
        assert_eq!(visits, 10);
        assert_eq!(buf.stats().packets_in_loss_list, SPAN);
        assert_eq!(buf.stats().total_naks_received, 1);
    }

    /// A deferred report with an impossible tail is rejected whole, after
    /// the visits it took, and queues nothing.
    #[test]
    fn a_deferred_nak_with_an_impossible_tail_queues_nothing() {
        let mut buf = submitted_sender(10_000);
        let mut report = one_range(0, 9_999);
        report.push(LossRange {
            first_seq: 20_000,
            last_seq: 20_000,
        });
        assert_eq!(
            buf.receive_nak(report, Timestamp::default()),
            Ok(NakReceipt::Deferred)
        );
        let mut rejected = 0;
        while buf.has_pending_nak() {
            rejected += buf.continue_naks().rejected;
        }
        assert_eq!(rejected, 1);
        assert_eq!(buf.stats().packets_in_loss_list, 0);
        assert_eq!(buf.stats().total_naks_received, 0);
    }

    /// A deferred report is judged by the window it arrived at: positions an
    /// ACK retires between visits were retained then, and a position first
    /// submitted between visits was not yet sent.
    #[test]
    fn a_deferred_nak_is_judged_by_the_window_it_arrived_at() {
        let mut buf = submitted_sender(10_000);
        let arrived_at = Timestamp::from_micros(7);
        assert_eq!(
            buf.receive_nak(one_range(0, 9_999), arrived_at),
            Ok(NakReceipt::Deferred)
        );
        buf.handle_ack(5_000);
        let mut progress = NakProgress::default();
        while buf.has_pending_nak() {
            progress = buf.continue_naks();
        }
        assert_eq!(progress.rejected, 0);
        assert_eq!(progress.credible_at, Some(arrived_at));
        assert_eq!(buf.stats().packets_in_loss_list, 5_000);

        let mut buf = submitted_sender(10_000);
        let (header, _) = buf
            .push(vec![1], 1, 1, Timestamp::default())
            .expect("admitted");
        assert_eq!(
            buf.receive_nak(one_range(0, 10_000), Timestamp::default()),
            Ok(NakReceipt::Deferred)
        );
        buf.note_data_submitted(header.sequence_number);
        let mut rejected = 0;
        while buf.has_pending_nak() {
            rejected += buf.continue_naks().rejected;
        }
        assert_eq!(
            rejected, 1,
            "position 10,000 was not on the wire on arrival"
        );

        // Positions sent, submitted and acknowledged after the report
        // arrived are retired by the time validation reaches them, but were
        // never sent when the peer reported them.
        let mut buf = submitted_sender(10_000);
        assert_eq!(
            buf.receive_nak(one_range(0, 10_005), Timestamp::default()),
            Ok(NakReceipt::Deferred)
        );
        for _ in 0..6 {
            buf.push_submitted(vec![1], 1, 1, Timestamp::default())
                .expect("admitted");
        }
        buf.handle_ack(10_006);
        let mut rejected = 0;
        while buf.has_pending_nak() {
            rejected += buf.continue_naks().rejected;
        }
        assert_eq!(
            rejected, 1,
            "positions 10,000..10,005 were unsent on arrival"
        );
    }

    /// Queued reports never name more than a window: a further large report
    /// is shed, while one within a visit's budget is still taken at once.
    #[test]
    fn large_reports_beyond_a_queued_window_are_shed() {
        const WINDOW: u32 = 10_000;
        let mut buf = SenderBuffer::new(0, WINDOW, 120);
        for _ in 0..WINDOW {
            buf.push_submitted(vec![1], 1, 1, Timestamp::default())
                .expect("admitted");
        }
        let now = Timestamp::default();
        assert_eq!(
            buf.receive_nak(one_range(0, 5_999), now),
            Ok(NakReceipt::Deferred)
        );
        assert_eq!(
            buf.receive_nak(one_range(5_000, 9_999), now),
            Ok(NakReceipt::Shed)
        );
        assert_eq!(
            buf.receive_nak(one_range(9_000, 9_999), now),
            Ok(NakReceipt::Applied(Vec::new()))
        );
        assert_eq!(buf.stats().packets_in_loss_list, 1_000);
        while buf.has_pending_nak() {
            buf.continue_naks();
        }
        assert_eq!(buf.stats().packets_in_loss_list, 7_000);
    }

    /// A report that validates within one visit is committed at once, so
    /// medium reports never queue; and reports that do queue, because a
    /// tombstone walk spent the visit, never name more than a window in
    /// total.
    #[test]
    fn queued_nak_reports_never_name_more_than_a_window() {
        let now = Timestamp::default();
        let mut buf = submitted_sender(10_000);
        for _ in 0..50 {
            let receipt = buf.receive_nak(one_range(0, 2_999), now);
            assert!(matches!(receipt, Ok(NakReceipt::Applied(_))), "{receipt:?}");
        }
        assert!(!buf.has_pending_nak());

        // One dropped message of 20,000 fragments: naming any of it walks
        // the whole run, which spends the visit before the report validates.
        const FRAGMENTS: u32 = 20_000;
        let mut buf = SenderBuffer::new(0, FRAGMENTS + 64, 10);
        for (header, _) in buf.push_message(&vec![0u8; FRAGMENTS as usize], 1, 1, 1, now) {
            buf.note_data_submitted(header.sequence_number);
        }
        assert_eq!(buf.drop_expired(Timestamp::from_micros(1_000_001)).len(), 1);
        let report = || {
            vec![
                LossRange {
                    first_seq: 0,
                    last_seq: 0,
                },
                LossRange {
                    first_seq: FRAGMENTS - 3_000,
                    last_seq: FRAGMENTS - 1,
                },
            ]
        };
        let mut receipts = Vec::new();
        for _ in 0..50 {
            receipts.push(buf.receive_nak(report(), now));
            let queued: u32 = buf.pending_naks.iter().map(|report| report.span).sum();
            assert!(queued <= buf.negotiated_window, "{queued}");
        }
        let deferred = receipts
            .iter()
            .filter(|receipt| **receipt == Ok(NakReceipt::Deferred))
            .count();
        assert_eq!(deferred, 6, "6 x 3,001 fits in 20,064; the 7th does not");
        assert_eq!(
            receipts
                .iter()
                .filter(|receipt| **receipt == Ok(NakReceipt::Shed))
                .count(),
            50 - deferred
        );
    }

    #[test]
    fn telemetry_counts_loss_retransmit_and_exact_srt_bytes() {
        let mut buf = SenderBuffer::new(10, 32, 10);
        buf.push_submitted(vec![1, 2, 3, 4], 0, 1, Timestamp::from_micros(0));

        buf.handle_nak(&[10]);
        buf.handle_nak(&[10]);
        let stats = buf.stats();
        assert_eq!(stats.total_naks_received, 2);
        assert_eq!(stats.total_lost, 1, "a queued loss is not counted twice");
        assert_eq!(stats.total_srt_bytes_sent, 20);

        assert!(buf.pop_retransmit(1, Timestamp::default()).is_some());
        let stats = buf.stats();
        assert_eq!(stats.total_retransmits, 1);
        assert_eq!(stats.total_retransmitted_srt_bytes, 20);
        assert_eq!(stats.total_srt_bytes_sent, 40);
        assert_eq!(stats.total_data_packets_sent, 2);

        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped_seqs(&dropped), vec![10]);
        let stats = buf.stats();
        assert_eq!(stats.total_dropped, 1);
        assert_eq!(stats.total_bytes_dropped, 4);
        assert_eq!(stats.payload_bytes_in_buffer, 0);
    }

    #[test]
    fn drop_expired_drops_entire_message() {
        let mut buf = SenderBuffer::new(0, 8192, 10);
        let now = Timestamp::from_micros(0);
        let packets = buf.push_message(&[0xAB; 3000], 1400, 100, 1, now);
        assert_eq!(packets.len(), 3);

        // A fresh packet that should survive.
        buf.push(vec![99], 200, 1, Timestamp::from_micros(2_000_000));

        let dropped = buf.drop_expired(Timestamp::from_micros(1_000_001));
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].message_number, 1);
        assert_eq!(dropped[0].first_seq, 0);
        assert_eq!(dropped[0].last_seq, 2);
        assert_eq!(buf.packets_in_flight(), 1);
    }

    #[test]
    fn push_message_with_zero_payload_limit_fails_closed() {
        let mut buf = SenderBuffer::new(0, 32, 10);
        let packets = buf.push_message(b"application supplied data", 0, 0, 1, Timestamp::default());
        assert!(packets.is_empty());
        assert!(buf.is_empty());
    }

    #[test]
    fn telemetry_retains_latest_full_ack_feedback() {
        let mut buf = SenderBuffer::new(0, 64, 120);
        buf.record_peer_feedback(5_000, 500, 60, full_rate_feedback());

        let stats = buf.stats();
        assert_eq!(stats.peer_rtt_micros, Some(5_000));
        assert_eq!(stats.peer_available_buffer_packets, Some(60));
        assert_eq!(stats.peer_link_capacity_bytes_per_second, Some(3_000_000));
    }

    /// The RTO's RTT input is this sender's own estimate. The peer's first
    /// real report replaces the initial 100/50 ms values, as libsrt's
    /// `processCtrlAck` resets SRTT/RTTVar to it (core.cpp:8926-8936); a
    /// report still carrying the receiver's initial values changes nothing.
    /// Every later report is folded in as one sample (SRT draft §4.10), never
    /// a direct replacement. `stats().peer_rtt_micros` (telemetry) reflects
    /// the raw report immediately.
    #[test]
    fn sender_rtt_starts_at_the_first_real_report_then_is_smoothed() {
        let mut buf = SenderBuffer::new(0, 64, 120);
        assert_eq!(
            buf.rto_base_timeout_micros(),
            SenderRto::base_timeout_micros(None),
            "before any compatible ACK feedback, the RTO base uses the same initial constants"
        );
        buf.record_peer_feedback(100_000, 50_000, 60, full_rate_feedback());
        assert_eq!(
            buf.rtt_estimate_micros(),
            (INITIAL_SRTT_MICROS, INITIAL_RTT_VAR_MICROS),
            "the receiver's initial values are no sample"
        );

        buf.record_peer_feedback(20_000, 1_000, 60, full_rate_feedback());
        assert_eq!(
            buf.stats().peer_rtt_micros,
            Some(20_000),
            "telemetry keeps the raw, unsmoothed report"
        );
        assert_eq!(
            buf.rtt_estimate_micros(),
            (20_000, 1_000),
            "the first real report replaces the initial estimate"
        );

        // A later report is one sample: RTT = 7/8 RTT + 1/8 sample.
        buf.record_peer_feedback(40_000, 1_000, 60, full_rate_feedback());
        assert_eq!(buf.rtt_estimate_micros().0, 22_500);

        // Repeated identical RTT reports converge the sender's own RTT
        // estimate toward what the peer keeps reporting (20 ms), and its
        // variance estimate toward zero (the reported RTT never varies) --
        // after the first report the peer's `rtt_variance_micros` is not part
        // of the input; the draft derives variance from the RTT residual.
        // The base timeout should settle near `rtt + 2*SYN = 40 ms`.
        for _ in 0..50 {
            buf.record_peer_feedback(20_000, 1_000, 60, full_rate_feedback());
        }
        let converged = buf.rto_base_timeout_micros();
        assert!(
            (35_000..=45_000).contains(&converged),
            "converged={converged} must settle near 40 ms (20 ms RTT + 2x10 ms SYN, \
             variance driven toward 0 by the constant reported RTT)"
        );
    }

    /// An untrusted peer's ACK RTT/RTTVar feedback is a raw `u32` field --
    /// any value is wire-legal. Repeatedly feeding values near `u32::MAX`
    /// must never overflow the EWMA arithmetic (a debug/Miri panic, or a
    /// silent release-mode wraparound that corrupts the estimator with an
    /// artificially tiny value), and the resulting RTO base timeout must
    /// stay bounded by `MAX_RTO_MICROS` throughout.
    #[test]
    fn rtt_ewma_never_overflows_on_near_u32_max_peer_feedback() {
        let mut buf = SenderBuffer::new(0, 64, 120);
        for _ in 0..8 {
            buf.record_peer_feedback(u32::MAX - 1, u32::MAX - 1, 60, full_rate_feedback());
            let timeout = buf.rto_base_timeout_micros();
            assert!(
                timeout <= crate::sender_rto::MAX_RTO_MICROS,
                "RTO base timeout {timeout} must stay bounded by MAX_RTO_MICROS"
            );
        }
        assert!(
            buf.rto_base_timeout_micros() >= 1_000_000,
            "a near-u32::MAX RTT report must drive the estimate up, not wrap it to something tiny"
        );

        // A subsequent run of small, legitimate reports must still be able
        // to pull the (now very large) estimate back down through the same
        // overflow-safe arithmetic.
        for _ in 0..200 {
            buf.record_peer_feedback(20_000, 1_000, 60, full_rate_feedback());
        }
        let recovered = buf.rto_base_timeout_micros();
        assert!(
            recovered <= crate::sender_rto::MAX_RTO_MICROS,
            "recovered={recovered} must still be bounded"
        );
    }

    /// libsrt's `sndDropTooLate` advances the virtual send-buffer front past
    /// pending TLPKTDROP tombstones immediately. Until those tombstones are
    /// retired in this model, an ACK that enters only part of their prefix
    /// (or names the pre-drop logical base) is stale: it must not retire a
    /// partial tombstone prefix or replace the advertised flow window.
    #[test]
    #[allow(
        clippy::cognitive_complexity,
        reason = "one scenario with state assertions for every stale ACK phase"
    )]
    fn pending_tombstone_virtual_front_rejects_partial_and_pre_drop_acks() {
        let mut buf = SenderBuffer::new(0, 8, 856);
        for message in 1..=2 {
            buf.push_submitted(vec![message], 1, 1, Timestamp::from_micros(0))
                .expect("first two admitted");
        }
        for message in 3..=4 {
            buf.push_submitted(vec![message], 1, 1, Timestamp::from_micros(500_000))
                .expect("newer two admitted");
        }
        let dropped = buf.drop_expired(Timestamp::from_micros(1_071_000));
        assert_eq!(dropped.len(), 2, "only the older two expire");
        assert_eq!(buf.oldest_unacked_sequence(), 0);
        assert_eq!(buf.physical_front_sequence(), 2);
        assert_eq!(buf.retained_span(), 4);
        assert_eq!(buf.packets_in_flight(), 2);
        assert_eq!(buf.remaining_window_packets(), 4);

        // Partial ACK into the pending tombstone prefix is stale.
        buf.handle_ack(1);
        assert_eq!(buf.oldest_unacked_sequence(), 0);
        assert_eq!(buf.physical_front_sequence(), 2);
        assert_eq!(buf.retained_span(), 4);
        assert_eq!(buf.packets_in_flight(), 2);
        assert_eq!(buf.remaining_window_packets(), 4);
        assert!(!buf.ack_is_current(0));
        assert!(!buf.ack_is_current(1));
        assert!(buf.ack_is_current(2));

        // A Full/Small advertisement naming the pre-drop base is stale too.
        buf.set_peer_window(0, 1);
        assert_eq!(buf.remaining_window_packets(), 4);
        assert_eq!(buf.oldest_unacked_sequence(), 0);
    }
}
