use crate::sink::{DatagramTarget, ProtocolOutputFailure, TxAttribution};
use crate::{
    DatagramSink, DatagramSlot, DenseDueIndex, DenseSlotArena, DueIndex, GroupConnectionStats,
    GroupLogicalCounters, InboundGroupStats, IngressTelemetry, ListenerPeerPolicy, MAX_DENSE_SLOTS,
    ManualTimerStore, OutputDrainBudget, OutputDrainReport, OutputDrainStatus, PeerSlotId,
    RcvTotals, SinkOutcome, WorkerMessage, group_connection_stats,
};
use srt_proto::{
    Bytes, ConnectionEvent, ConnectionOptions, ConnectionOutput, DatagramClass, DisconnectReason,
    OutputInto, OutputMeta, SrtConnection, Timestamp,
};
use std::collections::hash_map::Entry as HashEntry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Most INDUCTION answers queued for [`PeerTable::poll_outbound`] at once;
/// an INDUCTION beyond them is dropped as a capacity drop and its caller
/// retries. The queue only grows between two output drains.
const MAX_PENDING_INDUCTION_REPLIES: usize = 4096;

/// An INDUCTION response datagram: the header and an extension-free
/// handshake body (fixed fields and the 16-byte peer-IP field).
const INDUCTION_REPLY_LEN: usize = srt_proto::wire::SRT_HEADER_SIZE + 48;

/// One stateless INDUCTION answer awaiting output.
struct InductionReply {
    peer: std::net::SocketAddr,
    len: usize,
    datagram: [u8; INDUCTION_REPLY_LEN],
}

/// The SYN-cookie key and the epoch of its time buckets, one per process:
/// every table shares them, so any member of a listener layout, or worker
/// of [`PeerTable::admit_and_forward`], verifies the cookies the others
/// issue and can drop a forged one before forwarding it.
struct SynCookies {
    key: srt_lifecycle::CookieKey,
    epoch: Instant,
}

impl SynCookies {
    fn bucket(&self) -> u64 {
        self.epoch.elapsed().as_secs() / srt_lifecycle::COOKIE_BUCKET_SECS
    }
}

static SYN_COOKIES: std::sync::LazyLock<SynCookies> = std::sync::LazyLock::new(|| {
    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(secret.as_mut()).expect("OS randomness for the SYN-cookie key");
    SynCookies {
        key: srt_lifecycle::CookieKey::new(&secret),
        epoch: Instant::now(),
    }
});

// ---------------------------------------------------------------------------
// Admission peer table — shared by every reuseport ingress strategy
// ---------------------------------------------------------------------------

/// One connection tracked from admission until it is promoted, relocated,
/// or retired -- serviced off the shared listener socket by SRT Socket-ID
/// dispatch, with the UDP address retained as source validation.
/// Did this `Disconnected` reason mean the ordered close, or something
/// going wrong?
///
/// The sender ends a run by calling `SrtConnection::disconnect`, which
/// emits an SRT SHUTDOWN; the peer reports that as `peer shutdown`. The
/// sender itself gets no event for its own close, so on that side every
/// `Disconnected` is by definition unplanned.
#[must_use]
pub fn is_ordered_close(reason: &DisconnectReason) -> bool {
    matches!(reason, DisconnectReason::PeerShutdown)
}

pub struct AdmissionPeer {
    logical_peer: LogicalPeerId,
    pub conn: SrtConnection,
    pub timers: ManualTimerStore,
    pending_outputs: VecDeque<ConnectionOutput>,
    /// Live connected state, feeding `srt_lifecycle::is_terminal`. Goes
    /// false again on `Disconnected`.
    pub connected: bool,
    /// `None` until the legacy benchmark adapter arms this peer's
    /// success-window deadline on its first `Connected`.
    #[cfg(any(test, feature = "bench-internals"))]
    pub stream_deadline: Option<Instant>,
    /// Set once, on this peer's first-ever `Connected`, regardless of
    /// which consumer drains the event (A01). Final success reporting
    /// should use this rather than `connected`: a session that streamed
    /// everything and then tripped the peer-idle timeout is still a
    /// success.
    pub ever_connected: bool,
    pub data_events: u64,
    pub last_data_at: Instant,
    /// This peer went away for a reason other than the ordered close --
    /// an idle timeout, or an error. Distinct from `connected`, which
    /// also goes false on a clean shutdown, and from `stream_deadline`,
    /// which records only that it once connected.
    pub torn_down: bool,
    /// A policy rejection is queued for transmission and this entry must
    /// never accept more input. It is retired after `poll_outbound` drains
    /// the rejection packet.
    rejected: bool,
    admission_established: bool,
    last_datagram_at: Timestamp,
    /// Set when `poll_output_into` refuses this peer's peeked datagram. The
    /// queue still holds that output, so the peer must not be re-offered as
    /// ordinary work: it would rediscover the same failure every visit. The
    /// application observes the attributed failure and retires the peer.
    output_faulted: bool,
    /// The attributed retirement token for this peer, written exactly once at
    /// quarantine and stored ON the peer so it cannot be lost while the peer
    /// stays quarantined.
    output_failure: Option<ProtocolOutputFailure>,
}

impl AdmissionPeer {
    /// Stable logical identity of this physical peer, for bench-side
    /// per-peer accounting keyed on the same identity admission events use.
    #[cfg(any(test, feature = "bench-internals"))]
    #[must_use]
    pub fn logical_peer_id(&self) -> LogicalPeerId {
        self.logical_peer
    }

    /// Apply one protocol event to this peer's bookkeeping. Returns
    /// `true` exactly once per peer: on the event that is its first-ever
    /// `Connected`, which is the caller's cue to arm `stream_deadline` and
    /// treat the peer as newly admitted (relocation, `--promotion`, etc).
    ///
    /// The single implementation of "what a Connected/DataReceived/
    /// Disconnected event means for one admitted peer" -- previously
    /// hand-copied identically into each runtime adapter's per-tick
    /// admission loop, plus a slightly different copy inside
    /// `PeerTable::drain_events`. Called once, unconditionally, as
    /// part of draining the event itself (`drain_direct_events`, below) so
    /// `connected`/`torn_down`/`data_events` are correct for *any* consumer
    /// -- not only one that happens to call the legacy `drain_events` (A01):
    /// a production caller using only `poll_events` used to see none of
    /// this bookkeeping update at all, unlike a bonded group (whose
    /// `poll_events` loop already updates `connected`/`torn_down` directly).
    pub fn apply_event(&mut self, event: &srt_proto::ConnectionEvent) -> bool {
        use srt_proto::ConnectionEvent;
        match event {
            ConnectionEvent::Connected => {
                let first_connect = !self.ever_connected;
                self.ever_connected = true;
                self.connected = true;
                first_connect
            }
            ConnectionEvent::DataReceived { .. } => {
                self.data_events += 1;
                self.last_data_at = Instant::now();
                false
            }
            ConnectionEvent::Disconnected { reason } => {
                self.torn_down |= !is_ordered_close(reason);
                self.connected = false;
                false
            }
            _ => false,
        }
    }
}

/// Per-listener settings the table needs to mint new connections and to
/// decide cookie routing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BondedInputPolicy {
    /// Reject GROUP handshakes. This is the safe default: accepting the legs
    /// independently would silently lose the publisher's redundancy contract.
    #[default]
    Reject,
    /// Authenticate and admit GROUP handshakes, then automatically associate
    /// matching legs into one logical ingress stream.
    Accept,
}

#[derive(Clone, Debug)]
pub struct AdmissionOptions {
    pub socket_id: u32,
    pub tsbpd_delay: u16,
    /// Forward a handshake datagram to the acceptor its SYN cookie names.
    /// Off makes a rehashed CONCLUSION strand instead, which is only
    /// useful for measuring what the routing is worth.
    pub cookie_routing: bool,
    /// Whether this listener explicitly accepts bonded SRT publishers.
    pub bonded_inputs: BondedInputPolicy,
    /// Complete session template for peers created on a shared listener.
    /// `None` preserves the legacy socket-id/latency-only construction.
    pub connection_template: Option<ConnectionOptions>,
    pub handshake_retry_interval: Duration,
    pub handshake_timeout: Duration,
}

impl AdmissionOptions {
    /// Compatibility constructor for applications that configure the protocol
    /// connection separately.
    #[must_use]
    pub fn basic(socket_id: u32, tsbpd_delay: u16, cookie_routing: bool) -> Self {
        Self {
            socket_id,
            tsbpd_delay,
            cookie_routing,
            bonded_inputs: BondedInputPolicy::Reject,
            connection_template: None,
            handshake_retry_interval: Duration::from_micros(
                srt_proto::DEFAULT_HANDSHAKE_RETRY_INTERVAL_MICROS,
            ),
            handshake_timeout: Duration::from_micros(srt_proto::DEFAULT_HANDSHAKE_TIMEOUT_MICROS),
        }
    }
}

impl Drop for AdmissionOptions {
    fn drop(&mut self) {
        let Some(template) = self.connection_template.as_mut() else {
            return;
        };
        if let Some(passphrase) = template.passphrase.as_mut() {
            passphrase.zeroize();
        }
        if let Some(salt) = template.crypto_salt.as_mut() {
            salt.zeroize();
        }
        if let Some(sek) = template.crypto_sek.as_mut() {
            sek.zeroize();
        }
    }
}

/// Resource limits for one shared-listener admission table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerTableConfig {
    /// Total half-open plus established peers retained by this table.
    pub max_peers: usize,
    /// Incomplete handshakes retained concurrently.
    pub max_half_open_peers: usize,
    /// Fully established peers retained concurrently.
    pub max_established_peers: usize,
    /// Total peers from one source (an IPv4 address, or an IPv6 /64; an
    /// IPv4-mapped IPv6 address counts as its IPv4 address); ports do not
    /// bypass this bound.
    pub max_peers_per_ip: usize,
    pub half_open_timeout: Duration,
    /// Key-encryption-key derivations (PBKDF2, 0.2–0.4 ms each) this table
    /// starts per second, with a burst of the same size, in
    /// `1..=1_000_000`. A CONCLUSION that asks for encryption beyond it is
    /// dropped before any protocol or policy work; the caller retransmits
    /// its handshake. It bounds the owner thread's time on handshakes, not
    /// who gets admitted.
    pub max_key_derivations_per_second: u32,
    /// The share of [`Self::max_key_derivations_per_second`] one source (as
    /// for [`Self::max_peers_per_ip`]) may take per second (burst the same, in
    /// `1..=1_000_000`), checked first, so one source cycling handshakes
    /// cannot spend the budget every other source needs. The SYN cookie
    /// proves the address, so the share cannot be dodged without many real
    /// addresses, or for IPv6, many real /64s.
    pub max_key_derivations_per_source_per_second: u32,
    /// Payload bytes the send and receive windows of all established peers
    /// may hold together, each peer counted at its worst case
    /// ([`SrtConnection::window_memory_bound_bytes`], with the windows its
    /// policy chose). A peer that does not fit is rejected with
    /// [`RejectionReason::OVERLOAD`] once policy accepted it; its reservation
    /// is returned when it retires. `None` (the default) is no budget.
    pub max_window_memory_bytes: Option<u64>,
}

impl Default for PeerTableConfig {
    fn default() -> Self {
        Self {
            max_peers: 4096,
            max_half_open_peers: 1024,
            max_established_peers: 4096,
            // Safe compatibility default: the per-source mechanism is active
            // but no tighter than the table-wide bound until an application
            // chooses a tenant/source policy.
            max_peers_per_ip: 4096,
            half_open_timeout: Duration::from_secs(10),
            // At most ~5% of one owner thread at AES-256 (128 × 0.38 ms).
            max_key_derivations_per_second: 128,
            // A legitimate caller retransmits its handshake about every
            // 250 ms; eight per second leaves it room and holds one source
            // to a sixteenth of the table's budget.
            max_key_derivations_per_source_per_second: 8,
            max_window_memory_bytes: None,
        }
    }
}

/// Application authorization result for a claimed, not-yet-authenticated
/// handshake identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionDecision {
    Accept,
    Reject { reason: i32 },
}

/// A libsrt-compatible application rejection code.
///
/// The 1000-1999 range is reserved for predefined meanings and 2000-2999 for
/// application-specific reasons. The legacy [`AdmissionDecision`] API remains
/// available when exact wire compatibility requires an unchecked raw value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RejectionReason(i32);

impl RejectionReason {
    pub const BAD_REQUEST: Self = Self(1400);
    pub const UNAUTHORIZED: Self = Self(1401);
    pub const OVERLOAD: Self = Self(1402);
    pub const FORBIDDEN: Self = Self(1403);
    pub const NOT_FOUND: Self = Self(1404);
    pub const BAD_MODE: Self = Self(1405);
    pub const UNACCEPTABLE: Self = Self(1406);
    pub const INTERNAL_ERROR: Self = Self(1500);

    /// Construct an application-owned rejection in libsrt's 2000-2999 range.
    #[must_use]
    pub const fn application(code: u16) -> Option<Self> {
        if code <= 999 {
            Some(Self(2000 + code as i32))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn get(self) -> i32 {
        self.0
    }
}

/// Context made available after cookie validation and before the protocol core
/// processes a caller's CONCLUSION or KM request.
///
/// Every caller-controlled field is untrusted at this point. In particular,
/// StreamID and parsed access-control values are merely credential-validated
/// claims after a selected passphrase successfully validates the KM exchange;
/// SRT passphrase mode is not general peer authentication.
#[derive(Clone, Debug)]
pub struct AdmissionRequest {
    pub peer: std::net::SocketAddr,
    pub claimed_identity: srt_lifecycle::HandshakeIdentity,
    pub handshake: srt_proto::handshake::HandshakePacket,
    pub access_control: Option<srt_proto::stream_id::AccessControl>,
}

/// Result of resolving policy for one valid CONCLUSION.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum AdmissionResolution {
    #[default]
    Accept,
    Configure(ListenerPeerPolicy),
    Reject {
        reason: RejectionReason,
    },
    /// Leave the half-open peer untouched. A retransmitted CONCLUSION may be
    /// resolved later, but the original hard half-open expiry is not extended.
    Defer,
}

/// A synchronous, shareable admission policy for Owner-driven listeners.
///
/// It wraps the EXISTING `AdmissionRequest -> AdmissionResolution` contract of
/// [`PeerTable::admit_with_resolver`], so an application keeps request-resolved
/// per-StreamID policy (authorization, latency, encryption, receiving-group
/// identity) without abandoning the Owner's dataplane. The callback:
///
/// * runs on the packet-owner thread, after cookie validation and before the
///   caller's CONCLUSION is processed -- never for DATA, ACK, NAK, retransmits
///   or routine timers;
/// * must be synchronous and bounded: read an already-populated cache, never
///   perform network, database or authentication I/O;
/// * is stored once per listener (`Arc`), so its cost is O(listeners), not
///   O(peers), and one instance may serve several listeners or Owners.
///
/// `Debug` deliberately prints nothing about captured application state.
#[derive(Clone)]
pub struct ListenerAdmissionResolver(
    std::sync::Arc<dyn Fn(&AdmissionRequest) -> AdmissionResolution + Send + Sync>,
);

impl ListenerAdmissionResolver {
    #[must_use]
    pub fn new(
        resolve: impl Fn(&AdmissionRequest) -> AdmissionResolution + Send + Sync + 'static,
    ) -> Self {
        Self(std::sync::Arc::new(resolve))
    }

    #[must_use]
    pub fn resolve(&self, request: &AdmissionRequest) -> AdmissionResolution {
        (self.0)(request)
    }
}

impl std::fmt::Debug for ListenerAdmissionResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ListenerAdmissionResolver(..)")
    }
}

enum AdmissionHookResult {
    Accept,
    Configure(ListenerPeerPolicy),
    Reject(i32),
    Defer,
}

struct DecodedAdmissionDatagram {
    handshake: Option<srt_proto::handshake::HandshakePacket>,
    destination_socket_id: u32,
}

/// One received datagram as the admission path sees it.
///
/// Readiness scratch buffers and compio's staging slots lend the bytes
/// (`Borrowed`); a receive path that already landed the datagram in a
/// refcounted buffer (`BytesRecvBatch`) hands over the owned form, whose
/// established direct-DATA case reaches the connection as a payload slice
/// instead of a copy. Every other case reads the same bytes either way, so
/// admission policy has exactly one implementation.
enum AdmissionPayload<'a> {
    Borrowed(&'a [u8]),
    Owned(Bytes),
}

impl AdmissionPayload<'_> {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(data) => data,
            Self::Owned(data) => data,
        }
    }
}

#[derive(Default)]
struct AdmissionFeedResult {
    fed: bool,
    feed_error_kind: Option<srt_proto::ErrorKind>,
    became_established: bool,
    became_terminal: bool,
}

/// A CONCLUSION addressed to the not yet established direct peer at
/// `physical`.
#[derive(Clone, Copy)]
struct ConclusionContext<'a> {
    peer: std::net::SocketAddr,
    physical: PhysicalPeerKey,
    packet: &'a srt_proto::handshake::HandshakePacket,
    identity: &'a srt_lifecycle::HandshakeIdentity,
    now: Timestamp,
    options: &'a AdmissionOptions,
    telemetry: &'a IngressTelemetry,
}

/// Where a datagram admitted to a direct peer goes: a CONCLUSION naming no
/// live peer creates one, after its SYN cookie verified.
#[derive(Clone, Copy)]
struct AdmissionScope<'a> {
    peer: std::net::SocketAddr,
    now: Timestamp,
    options: &'a AdmissionOptions,
    worker_index: usize,
    worker_count: usize,
    telemetry: &'a IngressTelemetry,
}

/// One GCRA step at `rate` per second with a burst of `rate`: the next
/// theoretical arrival time if a unit is available at `now` (microseconds),
/// given the current one, `due`. `rate` is in `1..=1_000_000`.
fn gcra_take(due: u64, now: u64, rate: u32) -> Option<u64> {
    let rate = u64::from(rate);
    let interval = 1_000_000 / rate;
    let due = due.max(now);
    (due - now <= interval * (rate - 1)).then_some(due + interval)
}

/// The source a per-source limit charges: an IPv4 address, or the /64 an
/// IPv6 address belongs to, since one host routinely holds a whole /64 and
/// would otherwise take a fresh share per address. An IPv4-mapped address,
/// as a dual-stack socket reports an IPv4 peer, is its IPv4 address.
pub(crate) fn source_key(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip.to_canonical() {
        std::net::IpAddr::V6(v6) => {
            std::net::Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX)).into()
        }
        v4 => v4,
    }
}

#[inline]
fn decode_admission_datagram(data: &[u8]) -> Result<DecodedAdmissionDatagram, ()> {
    // Only a CONTROL packet can be a handshake (SRT's F bit, the top bit
    // of the first word). Checking it here keeps `peek_handshake` -- a
    // full `SrtPacket::decode`, which allocates a DATA payload -- off
    // the DATA path, which is every packet of a live stream. Without the
    // guard each datagram is decoded twice and the first payload allocation
    // is discarded on the next line.
    let handshake = is_control_datagram(data)
        .then(|| srt_proto::handshake::peek_handshake(data))
        .flatten();
    let destination_socket_id =
        srt_proto::wire::peek_destination_socket_id(data).map_err(|_| ())?;
    Ok(DecodedAdmissionDatagram {
        handshake,
        destination_socket_id,
    })
}

impl From<AdmissionResolution> for AdmissionHookResult {
    fn from(value: AdmissionResolution) -> Self {
        match value {
            AdmissionResolution::Accept => Self::Accept,
            AdmissionResolution::Configure(policy) => Self::Configure(policy),
            AdmissionResolution::Reject { reason } => Self::Reject(reason.get()),
            AdmissionResolution::Defer => Self::Defer,
        }
    }
}

/// Why an admission datagram was discarded without creating connection state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionDropReason {
    InvalidPacket,
    InvalidCookie,
    StaleConclusion,
    RejectedPeer,
    /// Total peer-table capacity was reached.
    Capacity,
    /// Incomplete-handshake capacity was reached.
    HalfOpenCapacity,
    /// Established-peer capacity was reached.
    EstablishedCapacity,
    /// One source IP reached its configured share.
    SourceCapacity,
    /// The key-derivation budget, the table's or this source's share of it,
    /// was spent ([`PeerTableConfig::max_key_derivations_per_second`]).
    KeyDerivationBudget,
}

/// What [`PeerTable::admit`] did with a datagram.
#[derive(Debug, PartialEq, Eq)]
pub enum Admit {
    /// Fed to the peer's connection, creating it if this is its first
    /// packet.
    Fed,
    /// Belongs to another acceptor's half-open handshake; the caller
    /// should send it there as [`WorkerMessage::Handshake`].
    ForwardTo(usize),
    /// The application rejected the conclusion before it became connected.
    Rejected,
    /// Policy resolution intentionally retained the half-open peer without
    /// feeding or extending the CONCLUSION.
    Deferred,
    /// The datagram was invalid, stale, or exceeded the configured bound.
    Dropped(AdmissionDropReason),
}

/// Stable, process-local application handle for one logical SRT connection.
///
/// It deliberately does not expose a UDP address, a physical SRT Socket ID,
/// a wire group ID, or the caller-provided StreamID. One direct connection and
/// one bonded group are both represented by exactly one handle. Retain this
/// value from [`AdmissionEvent::logical_peer`] for steady-state operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LogicalPeerId(u64);

impl LogicalPeerId {
    /// The raw id: stable for the peer's lifetime and unique within its
    /// table, so usable as a telemetry key. Not a handle and carries no
    /// meaning beyond identity.
    #[must_use]
    pub fn as_u64(self) -> u64 {
        self.0
    }

    /// Rebuild from a raw id minted by [`Self::as_u64`].
    #[must_use]
    pub(crate) fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

/// A logical peer which has been atomically retired from a [`PeerTable`].
///
/// The returned protocol cores let an application choose whether to drop them
/// immediately or retain them for its own post-close accounting.  The table no
/// longer owns any Socket-ID route, timer, admission slot, or event queue for
/// this session.
pub enum RemovedLogicalPeer {
    Direct(Box<RemovedPeerLeg>),
    Group(Vec<RemovedPeerLeg>),
}

/// One physical protocol core returned when retiring a logical peer.
pub struct RemovedPeerLeg {
    pub peer: std::net::SocketAddr,
    pub connection: SrtConnection,
}

/// A newly connected logical peer. `representative_peer` is diagnostic-only;
/// use [`Self::logical_peer`] for every lifecycle operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewlyConnectedPeer {
    pub logical_peer: LogicalPeerId,
    pub representative_peer: std::net::SocketAddr,
}

#[derive(Clone)]
enum LogicalPeerTarget {
    Direct(PhysicalPeerKey),
    Group(srt_lifecycle::LogicalGroupKey),
}

/// One physical SRT leg on a shared UDP listener.
///
/// The SRT specification permits multiple SRT sockets to share a UDP socket;
/// after the induction handshake their Destination SRT Socket ID, together
/// with the source UDP address, selects the leg. This is deliberately private:
/// applications retain [`LogicalPeerId`] rather than an L4/protocol key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PhysicalPeerKey {
    pub address: std::net::SocketAddr,
    pub local_socket_id: u32,
}

/// Snapshot of a direct or bonded logical peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogicalPeerStats {
    Direct(Box<srt_proto::ConnectionStats>),
    Group(Box<GroupConnectionStats>),
}

/// Borrowed steady-state view of an admitted SRT publisher.
///
/// It deliberately hides whether the peer is one socket or a bonded group:
/// callers use the same StreamID and telemetry operations for both. Physical
/// leg details remain available inside [`LogicalPeerStats::Group`].
pub struct LogicalPeer<'a> {
    table: &'a PeerTable,
    id: LogicalPeerId,
}

impl LogicalPeer<'_> {
    #[must_use]
    pub fn id(&self) -> &LogicalPeerId {
        &self.id
    }

    #[must_use]
    pub fn stream_id(&self) -> Option<&str> {
        match self.table.logical_peers.get(&self.id)? {
            LogicalPeerTarget::Direct(peer) => self
                .table
                .get_peer(peer)
                .and_then(|entry| entry.conn.peer_stream_id()),
            LogicalPeerTarget::Group(key) => key.stream_id.as_deref(),
        }
    }

    /// GROUP metadata used by an application's worker-affinity policy. This
    /// is descriptive only; the logical peer handle remains the session key.
    #[must_use]
    pub fn group_affinity(&self) -> Option<srt_lifecycle::GroupAffinity> {
        match self.table.logical_peers.get(&self.id)? {
            LogicalPeerTarget::Direct(peer) => self.table.get_peer(peer).and_then(|entry| {
                entry
                    .conn
                    .peer_group_extension()
                    .map(|extension| srt_lifecycle::GroupAffinity {
                        group_id: extension.group_id,
                        stream_id: entry.conn.peer_stream_id().map(str::to_owned),
                        extension,
                    })
            }),
            LogicalPeerTarget::Group(key) => {
                self.table
                    .groups
                    .get(key)
                    .map(|_| srt_lifecycle::GroupAffinity {
                        group_id: key.group_id,
                        stream_id: key.stream_id.clone(),
                        extension: self
                            .table
                            .groups
                            .get(key)
                            .and_then(|group| group.group.members().first())
                            .and_then(|member| member.connection().peer_group_extension())
                            .expect("bonded group was admitted from GROUP handshakes"),
                    })
            }
        }
    }

    #[must_use]
    pub fn stats(&self) -> Option<LogicalPeerStats> {
        match self.table.logical_peers.get(&self.id)? {
            LogicalPeerTarget::Direct(peer) => self
                .table
                .get_peer(peer)
                .map(|entry| LogicalPeerStats::Direct(Box::new(entry.conn.stats()))),
            LogicalPeerTarget::Group(key) => self.table.groups.get(key).map(|group| {
                LogicalPeerStats::Group(Box::new(group_connection_stats(
                    &group.group,
                    GroupLogicalCounters {
                        payloads_sent: group.logical_payloads_sent,
                        payload_bytes_sent: group.logical_payload_bytes_sent,
                        payloads_received: group.logical_payloads_received,
                        payload_bytes_received: group.logical_payload_bytes_received,
                    },
                    |member_id| {
                        let peer_addr = group.legs.get(&member_id).map(|leg| leg.physical.address);
                        (None, peer_addr)
                    },
                )))
            }),
        }
    }
}

/// Mutable steady-state view of an admitted SRT publisher.
///
/// [`Self::send`] and [`Self::disconnect`] arrange the table's maintenance
/// work, so callers do not need separate direct-peer and group-peer paths.
pub struct LogicalPeerMut<'a> {
    table: &'a mut PeerTable,
    id: LogicalPeerId,
}

impl LogicalPeerMut<'_> {
    #[must_use]
    pub fn id(&self) -> &LogicalPeerId {
        &self.id
    }

    #[must_use]
    pub fn stream_id(&self) -> Option<&str> {
        match self.table.logical_peers.get(&self.id)? {
            LogicalPeerTarget::Direct(peer) => self
                .table
                .get_peer(peer)
                .and_then(|entry| entry.conn.peer_stream_id()),
            LogicalPeerTarget::Group(key) => key.stream_id.as_deref(),
        }
    }

    #[must_use]
    pub fn stats(&self) -> Option<LogicalPeerStats> {
        self.table
            .logical_peer(&self.id)
            .and_then(|peer| peer.stats())
    }

    /// Whether a send can be accepted without violating the group's
    /// Broadcast or Backup semantics.
    pub fn can_send(&mut self) -> bool {
        match self.table.logical_peers.get(&self.id) {
            Some(LogicalPeerTarget::Direct(peer)) => self
                .table
                .get_peer(peer)
                .is_some_and(|entry| entry.conn.can_send()),
            Some(LogicalPeerTarget::Group(key)) => self
                .table
                .groups
                .get_mut(key)
                .is_some_and(|group| group.group.can_send()),
            None => false,
        }
    }

    /// Whether the next logical payload can be accepted, including pacing
    /// (finding 2): the caller-side counterpart,
    /// [`crate::LogicalCallerMut::can_send_with_pacing`], is what a managed
    /// facade's `Command::Send` handling must consult before calling
    /// [`Self::send`] directly, or a configured bandwidth limit is silently
    /// unenforced through that path.
    pub fn can_send_with_pacing(&mut self, now: Timestamp) -> bool {
        match self.table.logical_peers.get(&self.id) {
            Some(LogicalPeerTarget::Direct(peer)) => self
                .table
                .get_peer(peer)
                .is_some_and(|entry| entry.conn.can_send_with_pacing(now)),
            Some(LogicalPeerTarget::Group(key)) => self
                .table
                .groups
                .get_mut(key)
                .is_some_and(|group| group.group.can_send_with_pacing(now)),
            None => false,
        }
    }

    /// Send one logical payload. Broadcast returns one successful physical
    /// leg per healthy active member; Backup returns one selected leg.
    pub fn send(&mut self, payload: &[u8], now: Timestamp) -> Result<usize, srt_proto::Error> {
        match self.table.logical_peers.get(&self.id).cloned() {
            Some(LogicalPeerTarget::Direct(peer)) => {
                let entry = self.table.get_peer_mut(&peer).ok_or_else(|| {
                    srt_proto::Error::with_reason(
                        srt_proto::ErrorKind::InvalidState,
                        "logical peer no longer exists",
                    )
                })?;
                entry.conn.send(payload, now)?;
                self.table.mark_ready_physical(peer);
                Ok(1)
            }
            Some(LogicalPeerTarget::Group(key)) => {
                let group = self.table.groups.get_mut(&key).ok_or_else(|| {
                    srt_proto::Error::with_reason(
                        srt_proto::ErrorKind::InvalidState,
                        "logical peer no longer exists",
                    )
                })?;
                let legs = group.group.send(payload, now)?;
                group.logical_payloads_sent = group.logical_payloads_sent.saturating_add(1);
                group.logical_payload_bytes_sent = group
                    .logical_payload_bytes_sent
                    .saturating_add(payload.len() as u64);
                // Without this, the packets `send` just queued on each
                // leg's connection sit unsent forever: `poll_outbound`
                // only ever drains legs in `ready_legs`, it does not scan
                // every group on every call, so a group send must mark
                // its legs ready explicitly, the same as the `Direct` arm
                // above already does via `mark_ready_physical`.
                self.table.mark_group_all_ready(&key);
                Ok(legs)
            }
            None => Err(srt_proto::Error::with_reason(
                srt_proto::ErrorKind::InvalidState,
                "logical peer no longer exists",
            )),
        }
    }

    /// Send shared payload data. Uses reference-counted `Bytes` to avoid
    /// deep-copying the payload for each group leg — the fan-out path.
    pub fn send_shared(
        &mut self,
        payload: Bytes,
        now: Timestamp,
    ) -> Result<usize, srt_proto::Error> {
        let len = payload.len() as u64;
        match self.table.logical_peers.get(&self.id).cloned() {
            Some(LogicalPeerTarget::Direct(peer)) => {
                let entry = self.table.get_peer_mut(&peer).ok_or_else(|| {
                    srt_proto::Error::with_reason(
                        srt_proto::ErrorKind::InvalidState,
                        "logical peer no longer exists",
                    )
                })?;
                entry.conn.send_shared(payload, now)?;
                self.table.mark_ready_physical(peer);
                Ok(1)
            }
            Some(LogicalPeerTarget::Group(key)) => {
                let group = self.table.groups.get_mut(&key).ok_or_else(|| {
                    srt_proto::Error::with_reason(
                        srt_proto::ErrorKind::InvalidState,
                        "logical peer no longer exists",
                    )
                })?;
                let legs = group.group.send_shared(payload, now)?;
                group.logical_payloads_sent = group.logical_payloads_sent.saturating_add(1);
                group.logical_payload_bytes_sent =
                    group.logical_payload_bytes_sent.saturating_add(len);
                // See the identical comment in `send` above.
                self.table.mark_group_all_ready(&key);
                Ok(legs)
            }
            None => Err(srt_proto::Error::with_reason(
                srt_proto::ErrorKind::InvalidState,
                "logical peer no longer exists",
            )),
        }
    }

    /// Start an orderly close. A bonded peer closes every leg but remains in
    /// the table until the usual transport lifecycle reaches its terminal
    /// state.
    pub fn disconnect(&mut self, now: Timestamp) {
        match self.table.logical_peers.get(&self.id).cloned() {
            Some(LogicalPeerTarget::Direct(peer)) => {
                if let Some(entry) = self.table.get_peer_mut(&peer) {
                    entry.conn.disconnect(now);
                    self.table.mark_ready_physical(peer);
                }
            }
            Some(LogicalPeerTarget::Group(key)) => {
                if let Some(group) = self.table.groups.get_mut(&key) {
                    group.group.disconnect(now);
                    // See `send`'s identical comment: a group's legs must
                    // be marked ready explicitly, both for the SHUTDOWN
                    // this just queued and for the resulting lifecycle
                    // events, or `poll_outbound`/`poll_events` never
                    // visit them.
                    self.table.mark_group_all_ready(&key);
                }
            }
            None => {}
        }
    }

    /// Supply a replacement encryption key for this logical peer.
    ///
    /// A bonded peer receives the refresh on every physical leg so the
    /// logical stream keeps one key epoch across its redundant paths. Each
    /// successful protocol call queues its KM request; the next bounded
    /// output pass drains those requests just like ordinary sends.
    pub fn provide_new_sek(
        &mut self,
        new_sek: &[u8],
        now: Timestamp,
    ) -> Result<(), srt_proto::Error> {
        match self.table.logical_peers.get(&self.id).cloned() {
            Some(LogicalPeerTarget::Direct(peer)) => {
                let result = self
                    .table
                    .get_peer_mut(&peer)
                    .ok_or_else(no_such_logical_peer)?
                    .conn
                    .provide_new_sek(new_sek, now);
                if result.is_ok() {
                    self.table.mark_ready_physical(peer);
                }
                result
            }
            Some(LogicalPeerTarget::Group(key)) => {
                self.table.provide_group_new_sek(&key, new_sek, now)
            }
            None => Err(no_such_logical_peer()),
        }
    }
}

fn no_such_logical_peer() -> srt_proto::Error {
    srt_proto::Error::with_reason(
        srt_proto::ErrorKind::InvalidState,
        "logical peer no longer exists",
    )
}

/// One logical ingress event emitted by an admitted peer or bonded group.
///
/// For an opted-in bonded publisher, `representative_peer` is its first
/// admitted leg and `logical_peer` is the stable session identity. `DataReceived` has already
/// been ordered and deduplicated across legs.
/// Otherwise this is the unmodified protocol event. Production consumers
/// should use [`PeerTable::poll_events`]; the benchmark-only
/// `PeerTable::drain_events` adapter remains for its legacy counters and
/// promotion timing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionEvent {
    /// Wire diagnostic only; never use this as an application session key.
    pub representative_peer: std::net::SocketAddr,
    pub logical_peer: LogicalPeerId,
    pub event: ConnectionEvent,
}

struct InboundGroupLeg {
    physical: PhysicalPeerKey,
    timers: ManualTimerStore,
    pending_outputs: VecDeque<ConnectionOutput>,
    /// Per-leg quarantine; see [`AdmissionPeer::output_faulted`]. A faulted
    /// member does not stop its siblings.
    output_faulted: bool,
    /// Per-leg retirement token; see [`AdmissionPeer::output_failure`].
    output_failure: Option<ProtocolOutputFailure>,
    /// Observed after this member's queued DATA, not merely its state change.
    terminal: bool,
}

/// Where the retirement token for one quarantined peer/leg lives.
///
/// The direct variant carries an arena `PeerSlotId` (slot index AND
/// generation), not a bare slot index: the arena is generational and reuses
/// retired slots, so a raw index would let a stale key resolve against whatever
/// peer occupies the slot later.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum PeerFailureKey {
    /// Direct peer occupying this arena slot generation.
    Direct(PeerSlotId),
    /// One bonded group member, with the group's generation too.
    Group { key: GroupReadyKey, member: u32 },
}

/// Outcome of one peer materialization attempt.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PeerDrainStep {
    /// Output committed (or the front item was a timer action); keep visiting.
    Continue,
    /// The offer did not fit this visit's allowance, or the sink had no
    /// capacity. The output stays queued and the peer stays scheduled.
    Blocked,
    /// `poll_output_into` refused to materialize the peeked datagram. The
    /// output is STILL QUEUED; the error is recorded on the report and on the
    /// bounded attributed failure queue, and the leg is quarantined so it is
    /// neither re-offered nor re-reported. `leg` names the physical leg
    /// (`None` for a direct peer).
    ProtocolFailed { leg: Option<u32> },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct GroupReadyKey {
    key: srt_lifecycle::LogicalGroupKey,
    generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct GroupDeadlineKey {
    group: GroupReadyKey,
    member_id: u32,
}

struct InboundGroup {
    group: srt_proto::SrtGroup,
    legs: HashMap<u32, InboundGroupLeg>,
    leg_order: Vec<u32>,
    ready_legs: VecDeque<u32>,
    ready_legs_queued: HashSet<u32>,
    representative_peer: std::net::SocketAddr,
    logical_peer: LogicalPeerId,
    generation: u64,
    connected: bool,
    disconnect_reason: Option<DisconnectReason>,
    /// Benchmark-only success-window deadline; see [`AdmissionPeer::stream_deadline`].
    #[cfg(any(test, feature = "bench-internals"))]
    stream_deadline: Option<Instant>,
    /// See [`AdmissionPeer::ever_connected`].
    ever_connected: bool,
    data_events: u64,
    last_data_at: Instant,
    torn_down: bool,
    logical_payloads_received: u64,
    logical_payload_bytes_received: u64,
    logical_payloads_sent: u64,
    logical_payload_bytes_sent: u64,
    /// The Backup replay wake currently indexed, so per-datagram syncs touch
    /// the index (and clone the key) only to move it earlier.
    backup_replay_indexed: Option<Timestamp>,
}

#[derive(Clone, Debug)]
struct GroupMemberHandle {
    key: srt_lifecycle::LogicalGroupKey,
    member_id: u32,
}

#[expect(
    clippy::large_enum_variant,
    reason = "direct peers live inline in the slot arena; boxing adds an allocation and pointer chase per lookup"
)]
enum PeerSlotTarget {
    Direct(AdmissionPeer),
    GroupLeg(GroupMemberHandle),
    Detached,
}

impl PeerSlotTarget {
    #[inline]
    fn direct(&self) -> Option<&AdmissionPeer> {
        match self {
            Self::Direct(peer) => Some(peer),
            Self::GroupLeg(_) | Self::Detached => None,
        }
    }

    #[inline]
    fn direct_mut(&mut self) -> Option<&mut AdmissionPeer> {
        match self {
            Self::Direct(peer) => Some(peer),
            Self::GroupLeg(_) | Self::Detached => None,
        }
    }

    #[inline]
    fn group_leg(&self) -> Option<&GroupMemberHandle> {
        match self {
            Self::GroupLeg(handle) => Some(handle),
            Self::Direct(_) | Self::Detached => None,
        }
    }

    #[inline]
    fn extract_direct(self) -> Option<AdmissionPeer> {
        match self {
            Self::Direct(peer) => Some(peer),
            Self::GroupLeg(_) | Self::Detached => None,
        }
    }
}

/// The peers one acceptor is servicing off its shared listener.
///
/// This is the admission session state machine, minus I/O: it owns the
/// protocol objects and their timers, decides cookie routing, and records
/// telemetry, but never touches a socket. The caller drives the sending.
/// It lives here rather than in srt-lifecycle because it owns clocks and
/// live protocol state, which that crate deliberately does not.
pub struct PeerTable {
    automatic_key_refresh: bool,
    slots: DenseSlotArena<PeerSlotTarget>,
    /// Stateless INDUCTION answers, oldest first (at most
    /// [`MAX_PENDING_INDUCTION_REPLIES`]).
    induction_replies: VecDeque<InductionReply>,
    /// Reused body buffer for encoding INDUCTION answers.
    reply_scratch: Vec<u8>,
    /// Address, caller-ID and cookie indexes of every occupied slot, so a
    /// handshake that names no slot routes without walking the arena.
    routes: crate::route_index::RouteIndex,
    logical_peers: HashMap<LogicalPeerId, LogicalPeerTarget>,
    next_logical_peer: u64,
    source_counts: HashMap<std::net::IpAddr, usize>,
    half_open_peers: usize,
    established_peers: usize,
    /// Sum of [`SrtConnection::window_memory_bound_bytes`] over established
    /// peers, charged and released wherever `established_peers` changes.
    window_memory_bytes: u64,
    retired_protocols: crate::retirement::RetiredProtocols,
    /// Non-lossy index of peers/legs holding an undrained
    /// [`ProtocolOutputFailure`]. One entry is appended at the moment of
    /// quarantine, so its length cannot exceed the quarantined population and
    /// there is no capacity to overflow: a quarantined peer's retirement token
    /// is always discoverable.
    protocol_failure_index: crate::keyed_queue::KeyedQueue<PeerFailureKey>,
    /// Reusable per-pass scratch for records produced by the peer drain paths
    /// before they are stored on the peer/leg they belong to.
    protocol_failure_scratch: Vec<ProtocolOutputFailure>,
    half_open_deadlines: DueIndex<PhysicalPeerKey>,
    /// When the key-derivation budget is next fully replenished, in
    /// microseconds (GCRA theoretical arrival time), for the table and for
    /// each source IP that has spent part of its share. A source whose
    /// share has refilled carries no information and is pruned. The
    /// per-source times live in an exact expiry heap, so pruning retires
    /// the earliest expired entries a few at a time instead of scanning.
    key_derivations_due_micros: u64,
    key_derivations_due_by_source: DueIndex<std::net::IpAddr>,
    idle_deadlines: DueIndex<PhysicalPeerKey>,
    deadlines: DenseDueIndex,
    group_deadlines: DueIndex<GroupDeadlineKey>,
    /// Group-level Backup replay deadlines; physical leg timers stay in
    /// `group_deadlines`.
    backup_replay_deadlines: DueIndex<GroupReadyKey>,
    ready: VecDeque<PeerSlotId>,
    event_ready: VecDeque<PeerSlotId>,
    group_ready: VecDeque<GroupReadyKey>,
    group_ready_queued: HashSet<GroupReadyKey>,
    group_event_ready: VecDeque<GroupReadyKey>,
    group_event_ready_queued: HashSet<GroupReadyKey>,
    groups: HashMap<srt_lifecycle::LogicalGroupKey, InboundGroup>,
    next_group_generation: u64,
    last_now: Timestamp,
    /// SRT-level receiver totals of every logical peer this table has retired.
    ///
    /// A retired connection is handed back to the application, so its protocol
    /// accounting is no longer reachable through the table; without this ledger
    /// a run's loss and duplicate counts would silently shrink as peers churn.
    /// Fixed-size (two scalars), so churn can never grow it.
    retired_rcv: RcvTotals,
    config: PeerTableConfig,
    /// Promotion policy of a multi-Owner layout; `None` keeps every
    /// established peer on this table's listener (the default).
    relocation: Option<TableRelocation>,
    /// Established peers whose promotion decision the Owner must carry out
    /// (bind a connected socket, maybe move the session), with the layout
    /// route generation captured when the decision was made.
    pending_promotions: Vec<(
        PhysicalPeerKey,
        srt_lifecycle::PromotionDecision,
        Option<u64>,
    )>,
    /// Adopted (foreign) slots this table has freed: `(home member, slot)`.
    /// The home member holds them lent until told.
    released_slots: Vec<(usize, u32)>,
    /// Addresses the last live peer left while a layout policy is attached,
    /// so the Owner can close a promoted session's connected socket without
    /// scanning. An address another live peer still holds is not freed.
    freed_addresses: Vec<std::net::SocketAddr>,
    /// Logical peers removed internally (idle/half-open retirement, rejected
    /// admission, or explicit retire) for bench diagnostic-map cleanup.
    ///
    /// Compiled only for bench consumers and drained on every runtime loop
    /// iteration, so listener-side diagnostic state cannot accumulate for
    /// peers whose row will never be produced. Production tables carry no
    /// extra field or bookkeeping.
    #[cfg(feature = "bench-internals")]
    retired_logical_peers_for_bench: Vec<LogicalPeerId>,
}
/// The bond-group affinity a peer's handshake claims, if any; the same
/// identity `adopt_bonded_peer` groups legs by.
fn group_affinity_of(conn: &SrtConnection) -> Option<srt_lifecycle::GroupAffinity> {
    let extension = conn.peer_group_extension()?;
    srt_proto::GroupMode::from_group_type(extension.group_type)?;
    Some(srt_lifecycle::GroupAffinity {
        group_id: extension.group_id,
        stream_id: conn.peer_stream_id().map(str::to_owned),
        extension,
    })
}

/// One routing state per layout, shared by its Owners. Locked once per
/// established bonded leg and once per removal, never per packet.
pub type SharedWorkerRouter =
    std::sync::Arc<std::sync::Mutex<srt_lifecycle::WorkerRouter<std::net::SocketAddr>>>;

/// How this table, as member `member` of a layout, decides promotions.
#[derive(Clone)]
pub(crate) struct TableRelocation {
    pub(crate) mode: srt_lifecycle::Promotion,
    pub(crate) member: usize,
    pub(crate) router: SharedWorkerRouter,
    /// Callers own their UDP tuple (`SocketOwnership::Exclusive`), so a
    /// connected socket captures exactly one session.
    pub(crate) exclusive: bool,
}

/// An established session leaving its admitting member, with everything it
/// needs to continue elsewhere: protocol core, timers, queued output.
/// Opaque to the application, which only carries it to member `to`.
pub struct RelocatedLeg {
    pub(crate) to: usize,
    pub(crate) home: usize,
    pub(crate) address: std::net::SocketAddr,
    pub(crate) socket_id: u32,
    pub(crate) route_generation: Option<u64>,
    pub(crate) entry: Box<AdmissionPeer>,
}

impl std::fmt::Debug for RelocatedLeg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelocatedLeg")
            .field("to", &self.to)
            .field("home", &self.home)
            .field("address", &self.address)
            .field("socket_id", &self.socket_id)
            .field("route_generation", &self.route_generation)
            .finish_non_exhaustive()
    }
}

/// A promotion decision ready for the Owner to carry out.
#[derive(Debug)]
pub(crate) enum PromotionWork {
    /// Give this peer a connected socket on this Owner.
    PromoteHere(PhysicalPeerKey),
    /// Bind a connected socket for this session and hand both to `leg.to`.
    Relocate(Box<RelocatedLeg>),
}

impl Default for PeerTable {
    fn default() -> Self {
        Self::with_config(PeerTableConfig::default())
    }
}

/// Account one committed datagram on the admission side.
fn record_peer_pushed(report: &mut OutputDrainReport, len: usize) {
    report.sink_outcome = SinkOutcome::Accepted;
    report.actions += 1;
    report.packets += 1;
    report.bytes = report.bytes.saturating_add(len);
}

/// Account one sink refusal made BEFORE materialization: the protocol output
/// stays queued, and the typed reason is carried on the report rather than
/// being dropped.
fn record_peer_sink_rejection(report: &mut OutputDrainReport, error: &srt_proto::Error) {
    report.sink_outcome = SinkOutcome::Rejected;
    if report.sink_error_kind.is_none() {
        report.sink_error_kind = Some(error.kind);
    }
    report.sink_rejections = report.sink_rejections.saturating_add(1);
}

/// Account one protocol materialization failure for a peer/leg. The protocol
/// output stays queued; the typed kind rides on the report and the attributed
/// record goes to the table's bounded failure queue so an upper layer can
/// retire exactly the affected peer/leg instead of reading this as "nothing to
/// send".
fn record_peer_protocol_failure(
    report: &mut OutputDrainReport,
    failures: &mut Vec<ProtocolOutputFailure>,
    attribution: TxAttribution,
    error: &srt_proto::Error,
) {
    report.protocol_output_failures += 1;
    if report.protocol_output_error_kind.is_none() {
        report.protocol_output_error_kind = Some(error.kind);
    }
    report.status = OutputDrainStatus::ProtocolError;
    failures.push(crate::sink::ProtocolOutputFailure {
        attribution,
        kind: error.kind,
        reason: error.to_string(),
    });
}

fn record_peer_unavailable(report: &mut OutputDrainReport) {
    report.sink_outcome = SinkOutcome::Unavailable;
}

impl PeerTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_config(config: PeerTableConfig) -> Self {
        Self::with_partition(config, 0, 1)
    }

    /// Member `index` of a `count`-member layout: local socket IDs come only
    /// from this member's slot residue, so sessions relocated from other
    /// members keep their IDs here. See [`DenseSlotArena::with_partition`].
    #[must_use]
    pub(crate) fn with_partition(mut config: PeerTableConfig, index: usize, count: usize) -> Self {
        config.max_peers = config.max_peers.clamp(1, MAX_DENSE_SLOTS);
        config.max_half_open_peers = config.max_half_open_peers.max(1).min(config.max_peers);
        config.max_established_peers = config.max_established_peers.max(1).min(config.max_peers);
        config.max_peers_per_ip = config.max_peers_per_ip.max(1).min(config.max_peers);
        config.max_key_derivations_per_second =
            config.max_key_derivations_per_second.clamp(1, 1_000_000);
        config.max_key_derivations_per_source_per_second = config
            .max_key_derivations_per_source_per_second
            .clamp(1, 1_000_000);
        // Draw the process's cookie key now rather than on the first
        // datagram, so a missing OS RNG fails construction, not traffic.
        std::sync::LazyLock::force(&SYN_COOKIES);
        Self {
            automatic_key_refresh: false,
            slots: DenseSlotArena::with_partition(config.max_peers, index, count),
            induction_replies: VecDeque::new(),
            reply_scratch: Vec::new(),
            routes: crate::route_index::RouteIndex::default(),
            logical_peers: HashMap::new(),
            next_logical_peer: 1,
            source_counts: HashMap::new(),
            half_open_peers: 0,
            established_peers: 0,
            window_memory_bytes: 0,
            retired_protocols: crate::retirement::RetiredProtocols::new(config.max_peers),
            protocol_failure_index: crate::keyed_queue::KeyedQueue::default(),
            protocol_failure_scratch: Vec::new(),
            half_open_deadlines: DueIndex::default(),
            key_derivations_due_micros: 0,
            key_derivations_due_by_source: DueIndex::default(),
            idle_deadlines: DueIndex::default(),
            deadlines: DenseDueIndex::default(),
            group_deadlines: DueIndex::default(),
            backup_replay_deadlines: DueIndex::default(),
            ready: VecDeque::new(),
            event_ready: VecDeque::new(),
            group_ready: VecDeque::new(),
            group_ready_queued: HashSet::new(),
            group_event_ready: VecDeque::new(),
            group_event_ready_queued: HashSet::new(),
            groups: HashMap::new(),
            next_group_generation: 1,
            last_now: Timestamp::default(),
            retired_rcv: RcvTotals::default(),
            config,
            relocation: None,
            pending_promotions: Vec::new(),
            released_slots: Vec::new(),
            freed_addresses: Vec::new(),
            #[cfg(feature = "bench-internals")]
            retired_logical_peers_for_bench: Vec::new(),
        }
    }

    /// Record a logical peer that left the table so bench diagnostics can
    /// drop any per-peer state that will never reach a stats row.
    #[cfg(feature = "bench-internals")]
    fn trace_retired_logical(&mut self, logical_peer: LogicalPeerId) {
        self.retired_logical_peers_for_bench.push(logical_peer);
    }

    #[cfg(not(feature = "bench-internals"))]
    #[inline]
    fn trace_retired_logical(&mut self, _logical_peer: LogicalPeerId) {}

    /// Drain logical peers removed since the previous call. Bench listeners
    /// invoke this at loop cadence (and before final collection) to prune
    /// per-peer diagnostic state that has no remaining stats row.
    #[cfg(feature = "bench-internals")]
    pub fn take_retired_logical_peers_for_bench(&mut self) -> Vec<LogicalPeerId> {
        std::mem::take(&mut self.retired_logical_peers_for_bench)
    }

    // Built only by `owner_layout::listener_table`, which every Linux build compiles.
    #[cfg(target_os = "linux")]
    pub(crate) fn with_automatic_key_refresh(mut self) -> Self {
        self.automatic_key_refresh = true;
        self
    }

    #[inline]
    fn slot_index_for_key(&self, key: &PhysicalPeerKey) -> Option<usize> {
        let slot_idx = self.slots.slot_index_for_socket_id(key.local_socket_id);
        let slot = self.slots.get_by_slot(slot_idx)?;
        if slot.socket_id == key.local_socket_id && slot.address == key.address {
            Some(slot_idx)
        } else {
            None
        }
    }

    #[inline]
    fn get_peer(&self, key: &PhysicalPeerKey) -> Option<&AdmissionPeer> {
        let slot_idx = self.slot_index_for_key(key)?;
        self.slots.get_by_slot(slot_idx)?.value.direct()
    }

    #[inline]
    fn get_peer_mut(&mut self, key: &PhysicalPeerKey) -> Option<&mut AdmissionPeer> {
        let slot_idx = self.slot_index_for_key(key)?;
        self.slots.get_by_slot_mut(slot_idx)?.value.direct_mut()
    }

    #[inline]
    fn is_group_leg(&self, key: &PhysicalPeerKey) -> bool {
        self.slot_index_for_key(key)
            .and_then(|idx| self.slots.get_by_slot(idx))
            .is_some_and(|slot| matches!(slot.value, PeerSlotTarget::GroupLeg(_)))
    }

    fn allocate_logical_peer(&mut self, target: LogicalPeerTarget) -> LogicalPeerId {
        let id = LogicalPeerId(self.next_logical_peer);
        self.next_logical_peer = self.next_logical_peer.wrapping_add(1).max(1);
        self.logical_peers.insert(id, target);
        id
    }

    fn allocate_group_generation(&mut self) -> u64 {
        let generation = self.next_group_generation;
        self.next_group_generation = generation.wrapping_add(1).max(1);
        generation
    }

    fn group_ready_key(&self, key: &srt_lifecycle::LogicalGroupKey) -> Option<GroupReadyKey> {
        Some(GroupReadyKey {
            key: key.clone(),
            generation: self.groups.get(key)?.generation,
        })
    }

    fn enqueue_group_ready(&mut self, token: GroupReadyKey) {
        if self
            .groups
            .get(&token.key)
            .is_none_or(|group| group.generation != token.generation)
        {
            return;
        }
        if self.group_ready_queued.insert(token.clone()) {
            self.group_ready.push_back(token);
        }
    }

    fn enqueue_group_event_ready(&mut self, token: GroupReadyKey) {
        if self
            .groups
            .get(&token.key)
            .is_none_or(|group| group.generation != token.generation)
        {
            return;
        }
        if self.group_event_ready_queued.insert(token.clone()) {
            self.group_event_ready.push_back(token);
        }
    }

    fn mark_group_leg_ready(&mut self, key: &srt_lifecycle::LogicalGroupKey, member_id: u32) {
        let Some(token) = self.group_ready_key(key) else {
            return;
        };
        let inserted = if let Some(group) = self.groups.get_mut(key) {
            if !group.legs.contains_key(&member_id) {
                false
            } else if group.ready_legs_queued.insert(member_id) {
                group.ready_legs.push_back(member_id);
                true
            } else {
                false
            }
        } else {
            false
        };
        if inserted {
            self.enqueue_group_ready(token.clone());
        }
        self.enqueue_group_event_ready(token);
    }

    fn mark_group_all_ready(&mut self, key: &srt_lifecycle::LogicalGroupKey) {
        let members = self
            .groups
            .get(key)
            .map(|group| group.leg_order.clone())
            .unwrap_or_default();
        for member_id in members {
            self.mark_group_leg_ready(key, member_id);
        }
    }

    /// Refresh every leg of one bonded group with a replacement encryption
    /// key, so the logical stream keeps one key epoch across its redundant
    /// paths -- split out of [`LogicalPeerMut::provide_new_sek`]'s own
    /// match arm to keep it a plain per-target dispatcher.
    fn provide_group_new_sek(
        &mut self,
        key: &srt_lifecycle::LogicalGroupKey,
        new_sek: &[u8],
        now: Timestamp,
    ) -> Result<(), srt_proto::Error> {
        let member_ids = self
            .groups
            .get(key)
            .map(|group| group.leg_order.clone())
            .ok_or_else(no_such_logical_peer)?;
        let Some(group) = self.groups.get_mut(key) else {
            return Err(no_such_logical_peer());
        };
        for member_id in member_ids {
            let Some(member) = group.group.member_mut(member_id) else {
                return Err(srt_proto::Error::with_reason(
                    srt_proto::ErrorKind::InvalidState,
                    "logical peer group leg no longer exists",
                ));
            };
            member.connection_mut().provide_new_sek(new_sek, now)?;
        }
        self.mark_group_all_ready(key);
        Ok(())
    }

    fn sync_group_leg_deadline(&mut self, key: &srt_lifecycle::LogicalGroupKey, member_id: u32) {
        self.sync_backup_replay_deadline(key);
        let Some(group) = self.groups.get(key) else {
            return;
        };
        let token = GroupReadyKey {
            key: key.clone(),
            generation: group.generation,
        };
        let deadline_key = GroupDeadlineKey {
            group: token,
            member_id,
        };
        let new_deadline = group
            .legs
            .get(&member_id)
            .and_then(|leg| leg.timers.next_deadline());
        if self.group_deadlines.get(&deadline_key) == new_deadline {
            return;
        }
        match new_deadline {
            Some(deadline) => self.group_deadlines.set(deadline_key, deadline),
            None => self.group_deadlines.remove(&deadline_key),
        }
    }

    /// Index a Backup group's replay deadline. Input, a leg drain, or a send
    /// can each create or move it. The index keeps the earliest wake: a wake
    /// that turns out early, or whose flight was acknowledged, re-syncs.
    fn sync_backup_replay_deadline(&mut self, key: &srt_lifecycle::LogicalGroupKey) {
        let Some(group) = self.groups.get_mut(key) else {
            return;
        };
        if group.group.mode() != srt_proto::GroupMode::Backup {
            return;
        }
        let Some(deadline) = group.group.next_backup_replay_deadline() else {
            return;
        };
        if group
            .backup_replay_indexed
            .is_some_and(|indexed| indexed <= deadline)
        {
            return;
        }
        group.backup_replay_indexed = Some(deadline);
        let token = GroupReadyKey {
            key: key.clone(),
            generation: group.generation,
        };
        self.backup_replay_deadlines.set_no_later(token, deadline);
    }

    fn index_idle_peer(&mut self, peer: PhysicalPeerKey) {
        let last_datagram = self
            .get_peer(&peer)
            .filter(|entry| {
                entry.admission_established
                    && entry.conn.state() == srt_proto::ConnectionState::Connected
            })
            .map(|entry| entry.last_datagram_at);
        match last_datagram {
            // Refreshed on every accepted datagram, so only ever moved
            // earlier here: a later activity stamp leaves the entry where it
            // is, and the idle prune re-indexes it from the peer's real stamp
            // when it surfaces. No per-datagram heap work.
            Some(last_datagram) => self.idle_deadlines.set_no_later(peer, last_datagram),
            None => self.idle_deadlines.remove(&peer),
        }
    }

    fn detach_peer_for_group(&mut self, peer: &PhysicalPeerKey) -> Option<AdmissionPeer> {
        let slot_idx = self.slot_index_for_key(peer)?;
        self.deadlines.remove(slot_idx);
        self.half_open_deadlines.remove(peer);
        self.idle_deadlines.remove(peer);
        self.slots.clear_ready(slot_idx);
        self.slots.clear_event_ready(slot_idx);
        let slot = self.slots.get_by_slot_mut(slot_idx)?;
        let prev = std::mem::replace(slot.value, PeerSlotTarget::Detached);
        prev.extract_direct()
    }

    /// Re-index `slot_idx`'s routing keys from its current contents. Called
    /// wherever they can change: a slot filled, emptied or changing kind, and
    /// after handshake input (which sets a listener's peer socket ID and SYN
    /// cookie). Completed handshakes never change either, so the established
    /// data path needs no call.
    fn sync_route(&mut self, slot_idx: usize) {
        let keys = self.slots.get_by_slot(slot_idx).map(|slot| {
            let (caller_socket_id, syn_cookie) = match slot.value {
                PeerSlotTarget::Direct(entry) => (
                    Some(entry.conn.peer_socket_id()),
                    Some(entry.conn.syn_cookie()),
                ),
                PeerSlotTarget::GroupLeg(handle) => (
                    self.groups
                        .get(&handle.key)
                        .and_then(|group| group.group.member(handle.member_id))
                        .map(|member| member.connection().peer_socket_id()),
                    None,
                ),
                PeerSlotTarget::Detached => (None, None),
            };
            crate::route_index::RouteKeys {
                address: slot.address,
                caller_socket_id,
                syn_cookie,
            }
        });
        self.routes.sync(slot_idx as u32, keys);
    }

    /// The physical key of the peer occupying `slot_idx`.
    fn physical_at_slot(&self, slot_idx: u32) -> Option<PhysicalPeerKey> {
        let slot = self.slots.get_by_slot(slot_idx as usize)?;
        Some(PhysicalPeerKey {
            address: slot.address,
            local_socket_id: slot.socket_id,
        })
    }

    fn allocate_listener_socket_id(&mut self, preferred: u32) -> Option<u32> {
        let (_, socket_id) = self.slots.allocate_socket_id(preferred)?;
        Some(socket_id)
    }

    /// The live peer a CONCLUSION addressed to socket 0 belongs to: the one
    /// expecting its cookie, or a leg of the same caller socket at that
    /// address (a bonded leg keeps no cookie route).
    #[inline]
    fn route_conclusion(
        &self,
        peer: std::net::SocketAddr,
        caller_socket_id: u32,
        syn_cookie: u32,
    ) -> Option<PhysicalPeerKey> {
        self.routes
            .first_for_cookie(peer, syn_cookie)
            .or_else(|| self.routes.first_for_caller(peer, caller_socket_id))
            .and_then(|slot| self.physical_at_slot(slot))
    }

    /// Whether a datagram that arrived on the connected socket of a promoted
    /// session at `peer` may enter admission, as member `worker_index` of
    /// `worker_count`. That socket receives only this 4-tuple, which a live
    /// session already holds. A CONCLUSION passes when it belongs to a live
    /// peer (a retransmission that peer answers) or carries a cookie this
    /// member issued to that caller socket at that address
    /// ([`Self::verify_new_conclusion`]): a caller restarted on the same
    /// address and port, which libsrt accepts at once as a new connection
    /// (it matches by socket ID, `api.cpp` `locatePeer`). Any other
    /// CONCLUSION is refused before it creates state. Everything else
    /// creates no state and passes: traffic demultiplexed by socket ID, and
    /// an INDUCTION, answered without state. A peer created here never
    /// closes the live session's socket on its way out
    /// (`note_slot_freed` frees an address only once no live peer holds it).
    #[inline]
    pub(crate) fn admits_from_private_socket(
        &self,
        peer: std::net::SocketAddr,
        data: &[u8],
        worker_index: usize,
        worker_count: usize,
    ) -> bool {
        if !is_handshake_datagram(data) {
            return true;
        }
        let Ok(DecodedAdmissionDatagram {
            handshake: Some(packet),
            destination_socket_id,
        }) = decode_admission_datagram(data)
        else {
            return true;
        };
        let identity = srt_lifecycle::handshake_identity_from_handshake(&packet);
        !identity.is_conclusion
            || self
                .physical_for_datagram(peer, destination_socket_id)
                .or_else(|| self.route_conclusion(peer, packet.socket_id, identity.syn_cookie))
                .is_some()
            || Self::cookie_issuer(&packet, &identity, peer, worker_count) == Some(worker_index)
    }

    /// The member that issued a CONCLUSION's SYN cookie to this caller
    /// socket at `peer` within the cookie's lifetime, if any.
    #[inline]
    fn cookie_issuer(
        packet: &srt_proto::handshake::HandshakePacket,
        identity: &srt_lifecycle::HandshakeIdentity,
        peer: std::net::SocketAddr,
        worker_count: usize,
    ) -> Option<usize> {
        SYN_COOKIES.key.verify(
            identity.syn_cookie,
            peer,
            packet.socket_id,
            SYN_COOKIES.bucket(),
            worker_count,
        )
    }

    /// Whether a CONCLUSION naming no live peer is admitted here (`Ok`), or
    /// the outcome otherwise. Its SYN cookie must be one a member of this
    /// layout issued to this caller socket at this address within the
    /// cookie's lifetime (libsrt core.cpp:11829-11850), so a forged, expired
    /// or replayed-elsewhere CONCLUSION creates no state, never reaches the
    /// resolver and is never forwarded to another member.
    fn verify_new_conclusion(
        packet: &srt_proto::handshake::HandshakePacket,
        identity: &srt_lifecycle::HandshakeIdentity,
        scope: AdmissionScope<'_>,
    ) -> Result<(), Admit> {
        match Self::cookie_issuer(packet, identity, scope.peer, scope.worker_count) {
            None => {
                scope.telemetry.record_invalid_cookie();
                Err(Admit::Dropped(AdmissionDropReason::InvalidCookie))
            }
            Some(owner) if owner == scope.worker_index => Ok(()),
            Some(owner) if scope.options.cookie_routing => {
                scope.telemetry.record_cookie_routed();
                Err(Admit::ForwardTo(owner))
            }
            // Issued by another member, but routing is disabled: the
            // handshake is stranded here, which is the cost being measured.
            Some(_) => {
                scope.telemetry.record_stranded_conclusion();
                Err(Admit::Dropped(AdmissionDropReason::StaleConclusion))
            }
        }
    }

    /// The table limits a new peer must fit, checked before its state is
    /// created.
    #[inline]
    fn reject_new_peer(
        &self,
        peer: std::net::SocketAddr,
        telemetry: &IngressTelemetry,
    ) -> Option<Admit> {
        // Slots lent to sessions relocated to other members stay this
        // member's until released, so they are taken as much as occupied
        // ones: counting them keeps a local slot free for every admission.
        if self.len()
            + self.slots.lent_count()
            + self.retired_protocols.established
            + self.retired_protocols.half_open
            >= self.config.max_peers
        {
            telemetry.record_admission_capacity_drop();
            return Some(Admit::Dropped(AdmissionDropReason::Capacity));
        }
        if self.half_open_count() + self.retired_protocols.half_open
            >= self.config.max_half_open_peers
        {
            telemetry.record_half_open_capacity_drop();
            return Some(Admit::Dropped(AdmissionDropReason::HalfOpenCapacity));
        }
        if self.peers_for_ip(peer.ip()) >= self.config.max_peers_per_ip {
            telemetry.record_source_capacity_drop();
            return Some(Admit::Dropped(AdmissionDropReason::SourceCapacity));
        }
        None
    }

    /// The peer a datagram addressed to `destination_socket_id` belongs to,
    /// matched by socket ID and source address.
    fn physical_for_datagram(
        &self,
        address: std::net::SocketAddr,
        destination_socket_id: u32,
    ) -> Option<PhysicalPeerKey> {
        if destination_socket_id == 0 {
            return None;
        }
        let slot_idx = self.slots.slot_index_for_socket_id(destination_socket_id);
        let slot = self.slots.get_by_slot(slot_idx)?;
        (slot.socket_id == destination_socket_id && slot.address == address).then_some(
            PhysicalPeerKey {
                address,
                local_socket_id: destination_socket_id,
            },
        )
    }

    /// The lowest-slot peer at `address`; an address alone does not tell
    /// apart several SRT legs sharing it.
    pub fn physical_for_address(&self, address: std::net::SocketAddr) -> Option<PhysicalPeerKey> {
        self.routes
            .first_at(address)
            .and_then(|slot| self.physical_at_slot(slot))
    }

    /// The libsrt rejection reason for a CONCLUSION's GROUP request, `None`
    /// when it may join. Mirrors `CUDT::interpretGroup` (core.cpp:3310-3475)
    /// in its order: groups not accepted or a type at or past
    /// `SRT_GTYPE_E_END` is `SRT_REJ_GROUP`, then an ID without
    /// `SRTGROUP_MASK` is `SRT_REJ_ROGUE`. Sync on message numbers is then
    /// `SRT_REJ_GROUP`, as libsrt's `applyFlags` refuses it. The undefined
    /// type is a local restriction (libsrt creates a type-0 group; this
    /// stack cannot schedule one), refused with the same code.
    fn group_admission_refusal(
        &self,
        identity: &srt_lifecycle::HandshakeIdentity,
        handshake: &srt_proto::handshake::HandshakePacket,
        options: &AdmissionOptions,
        physical: Option<PhysicalPeerKey>,
    ) -> Option<i32> {
        use srt_proto::handshake::{
            GFLAG_SYNCONMSG, GroupType, SRT_REJ_GROUP, SRT_REJ_ROGUE, SRTGROUP_MASK,
        };
        let group = identity.group.as_ref()?;
        let extension = &group.extension;
        if options.bonded_inputs != BondedInputPolicy::Accept
            || matches!(extension.group_type, GroupType::Unknown(_))
        {
            return Some(SRT_REJ_GROUP);
        }
        if group.group_id & SRTGROUP_MASK == 0 {
            return Some(SRT_REJ_ROGUE);
        }
        let mode = srt_proto::GroupMode::from_group_type(extension.group_type)
            .filter(|_| extension.flags & GFLAG_SYNCONMSG == 0);
        let Some(mode) = mode else {
            return Some(SRT_REJ_GROUP);
        };
        self.group_member_admission(&group.logical_key(), mode, handshake.socket_id, physical)
            .err()
    }

    /// CONCLUSION processing and local adoption run under the same table
    /// borrow. Count established legs awaiting relocation as occupied too:
    /// failed socket promotion must still be able to adopt them locally.
    /// Refuses a member whose mode or socket ID conflicts with the group
    /// (`SRT_REJ_GROUP`) or that would exceed the member limit
    /// (`SRT_REJ_RESOURCE`).
    fn group_member_admission(
        &self,
        key: &srt_lifecycle::LogicalGroupKey,
        mode: srt_proto::GroupMode,
        member_id: u32,
        physical: Option<PhysicalPeerKey>,
    ) -> Result<(), i32> {
        use srt_proto::handshake::{SRT_REJ_GROUP, SRT_REJ_RESOURCE};
        let mut occupied = 0;
        if let Some(existing) = self.groups.get(key) {
            if existing.group.mode() != mode || existing.group.member(member_id).is_some() {
                return Err(SRT_REJ_GROUP);
            }
            // Broken members still own their slots and receive reservations.
            occupied = existing.group.members().len();
        }
        for (pending, _, _) in &self.pending_promotions {
            if Some(*pending) == physical {
                continue;
            }
            let Some(entry) = self.get_peer(pending) else {
                continue;
            };
            let Some(extension) = entry.conn.peer_group_extension() else {
                continue;
            };
            if extension.group_id != key.group_id
                || entry.conn.peer_stream_id() != key.stream_id.as_deref()
            {
                continue;
            }
            if srt_proto::GroupMode::from_group_type(extension.group_type) != Some(mode)
                || entry.conn.peer_socket_id() == member_id
            {
                return Err(SRT_REJ_GROUP);
            }
            occupied += 1;
        }
        (occupied < srt_proto::MAX_GROUP_MEMBERS)
            .then_some(())
            .ok_or(SRT_REJ_RESOURCE)
    }

    fn apply_policy_hook<F>(
        entry: &mut AdmissionPeer,
        request: &AdmissionRequest,
        now: Timestamp,
        telemetry: &IngressTelemetry,
        hook: F,
    ) -> Result<(), Admit>
    where
        F: FnOnce(&AdmissionRequest, &mut SrtConnection) -> AdmissionHookResult,
    {
        match hook(request, &mut entry.conn) {
            AdmissionHookResult::Accept => {}
            AdmissionHookResult::Configure(policy) => {
                if policy.apply_to(&mut entry.conn).is_err() {
                    telemetry.record_policy_error();
                    if entry
                        .conn
                        .reject(RejectionReason::INTERNAL_ERROR.get(), now)
                        .is_err()
                    {
                        telemetry.record_invalid_datagram();
                        return Err(Admit::Dropped(AdmissionDropReason::InvalidPacket));
                    }
                    entry.rejected = true;
                    return Err(Admit::Rejected);
                }
                telemetry.record_policy_configuration();
            }
            AdmissionHookResult::Reject(reason) => {
                if entry.conn.reject(reason, now).is_err() {
                    telemetry.record_invalid_datagram();
                    return Err(Admit::Dropped(AdmissionDropReason::InvalidPacket));
                }
                telemetry.record_policy_rejection();
                entry.rejected = true;
                entry.last_datagram_at = now;
                return Err(Admit::Rejected);
            }
            AdmissionHookResult::Defer => {
                telemetry.record_policy_deferred();
                return Err(Admit::Deferred);
            }
        }
        Ok(())
    }

    /// A repeat CONCLUSION to an established peer means its response was
    /// lost: the connection resends the stored response. Capacity, key
    /// derivation and policy were settled when it connected, and the policy
    /// window has closed, so none of them runs again (libsrt answers a
    /// repeat from existing state before its accept hook, api.cpp:646-676).
    fn is_established_repeat(
        &self,
        physical: PhysicalPeerKey,
        identity: &srt_lifecycle::HandshakeIdentity,
    ) -> bool {
        self.get_peer(&physical).is_some_and(|entry| {
            entry.admission_established && identity.syn_cookie == entry.conn.syn_cookie()
        })
    }

    /// The table limits a CONCLUSION must pass before policy runs for a peer
    /// that is not yet established: `existing` is the half-open peer it
    /// names, or `None` when it would create one.
    fn reject_before_policy(
        &mut self,
        packet: &srt_proto::handshake::HandshakePacket,
        identity: &srt_lifecycle::HandshakeIdentity,
        existing: Option<PhysicalPeerKey>,
        scope: AdmissionScope<'_>,
    ) -> Option<Admit> {
        let entry = existing.and_then(|physical| self.get_peer(&physical));
        if entry.is_none_or(|entry| !entry.admission_established)
            && self.established_count() + self.retired_protocols.established
                >= self.config.max_established_peers
        {
            scope.telemetry.record_established_capacity_drop();
            return Some(Admit::Dropped(AdmissionDropReason::EstablishedCapacity));
        }
        // A CONCLUSION asking for encryption makes the listener derive a
        // key-encryption key (PBKDF2) once policy has chosen its credentials.
        // Charge it only for a new peer or a half-open one whose cookie
        // matches, so a retransmission to an established peer or a forged
        // cookie costs nothing, and drop it before policy runs when the
        // budget is spent.
        let derives_key = packet
            .extensions
            .iter()
            .any(|extension| extension.ext_type == srt_proto::handshake::ExtensionType::KmReq)
            && entry.is_none_or(|entry| {
                !entry.admission_established
                    && !entry.rejected
                    && identity.syn_cookie == entry.conn.syn_cookie()
            });
        if derives_key && !self.take_key_derivation(source_key(scope.peer.ip()), scope.now) {
            scope.telemetry.record_key_derivation_drop();
            return Some(Admit::Dropped(AdmissionDropReason::KeyDerivationBudget));
        }
        None
    }

    /// Run admission policy for the CONCLUSION of a direct peer that is not
    /// yet established; `None` lets the CONCLUSION through to its
    /// connection.
    fn run_conclusion_policy<F>(&mut self, context: ConclusionContext<'_>, hook: F) -> Option<Admit>
    where
        F: FnOnce(&AdmissionRequest, &mut SrtConnection) -> AdmissionHookResult,
    {
        let ConclusionContext {
            peer,
            physical,
            packet,
            identity,
            now,
            options,
            telemetry,
        } = context;
        let group_refusal = self.group_admission_refusal(identity, packet, options, Some(physical));
        let window_room = self
            .config
            .max_window_memory_bytes
            .map(|max| max.saturating_sub(self.reserved_window_memory_bytes()));
        let result = {
            let Some(entry) = self.get_peer_mut(&physical) else {
                return Some(Admit::Dropped(AdmissionDropReason::StaleConclusion));
            };
            if entry.rejected {
                return Some(Admit::Dropped(AdmissionDropReason::RejectedPeer));
            }
            if identity.syn_cookie != entry.conn.syn_cookie() {
                telemetry.record_invalid_cookie();
                return Some(Admit::Dropped(AdmissionDropReason::InvalidCookie));
            }
            let request = AdmissionRequest {
                peer,
                claimed_identity: identity.clone(),
                handshake: packet.clone(),
                access_control: identity
                    .stream_id
                    .as_deref()
                    .and_then(srt_proto::stream_id::AccessControl::parse),
            };
            telemetry.record_policy_request();
            if let Some(reason) = group_refusal {
                if entry.conn.reject(reason, now).is_err() {
                    telemetry.record_invalid_datagram();
                    return Some(Admit::Dropped(AdmissionDropReason::InvalidPacket));
                }
                telemetry.record_policy_rejection();
                entry.rejected = true;
                entry.last_datagram_at = now;
                Some(Admit::Rejected)
            } else if let Err(admit) =
                Self::apply_policy_hook(entry, &request, now, telemetry, hook)
            {
                Some(admit)
            } else {
                Self::reject_over_window_budget(entry, window_room, now, telemetry)
            }
        };
        if matches!(result, Some(Admit::Rejected)) {
            self.mark_ready_physical(physical);
        }
        result
    }

    /// Reject a half-open peer whose windows, as policy left them, do not fit
    /// the rest of the window-memory budget
    /// ([`PeerTableConfig::max_window_memory_bytes`]). Rejected rather than
    /// dropped: policy already ran, and a dropped CONCLUSION would run it
    /// again on every retransmission. The peer connects in this same
    /// `admit`, which charges it, so no other peer is checked in between.
    fn reject_over_window_budget(
        entry: &mut AdmissionPeer,
        room: Option<u64>,
        now: Timestamp,
        telemetry: &IngressTelemetry,
    ) -> Option<Admit> {
        if entry.admission_established
            || room.is_none_or(|room| entry.conn.window_memory_bound_bytes() <= room)
        {
            return None;
        }
        if entry
            .conn
            .reject(RejectionReason::OVERLOAD.get(), now)
            .is_err()
        {
            telemetry.record_invalid_datagram();
            return Some(Admit::Dropped(AdmissionDropReason::InvalidPacket));
        }
        telemetry.record_window_memory_rejection();
        entry.rejected = true;
        entry.last_datagram_at = now;
        Some(Admit::Rejected)
    }

    /// Spend one key derivation from `source`'s share and from the table's
    /// budget if both have one; neither is spent otherwise. `source` is a
    /// [`source_key`].
    fn take_key_derivation(&mut self, source: std::net::IpAddr, now: Timestamp) -> bool {
        let now = now.as_micros();
        let source_due = self
            .key_derivations_due_by_source
            .get(&source)
            .map_or(0, |due| due.as_micros());
        let Some(source_due) = gcra_take(
            source_due,
            now,
            self.config.max_key_derivations_per_source_per_second,
        ) else {
            return false;
        };
        let Some(table_due) = gcra_take(
            self.key_derivations_due_micros,
            now,
            self.config.max_key_derivations_per_second,
        ) else {
            return false;
        };
        self.key_derivations_due_micros = table_due;
        // An expired entry (its share refilled) is the same as none. Each
        // derivation adds at most one entry and retires up to two expired
        // ones, earliest first, so the map only grows while every entry is
        // live, and drains back after a burst. A live source spent a table
        // token within the last second, and the table grants at most twice
        // its rate per second (burst plus refill): the map holds at most
        // twice the table rate plus one.
        let expired = self
            .key_derivations_due_by_source
            .discard_due(Timestamp::from_micros(now), 2);
        debug_assert!(expired <= 2, "a derivation retires at most two entries");
        count_work!(LimiterEntriesVisited, expired);
        self.key_derivations_due_by_source
            .set(source, Timestamp::from_micros(source_due));
        true
    }

    /// The half-open peer a verified CONCLUSION creates: a listener
    /// connection already past the INDUCTION it answered statelessly.
    fn new_admission_peer(
        &self,
        logical_peer: LogicalPeerId,
        physical: PhysicalPeerKey,
        caller_socket_id: u32,
        syn_cookie: u32,
        options: &AdmissionOptions,
        now: Timestamp,
    ) -> AdmissionPeer {
        let mut connection_options = options.connection_template.clone().unwrap_or_default();
        connection_options.socket_id = physical.local_socket_id;
        connection_options.tsbpd_delay = options.tsbpd_delay;
        connection_options.syn_cookie = Some(syn_cookie);
        let mut conn = SrtConnection::new_listener(connection_options);
        if self.automatic_key_refresh {
            conn.enable_automatic_key_refresh();
        }
        // The peer's MSS is an IP-layer MTU: the path family (from the real
        // source address, not the handshake's advisory peer-IP field) turns
        // it into a datagram budget. The source IP fills the peer-IP field of
        // this side's handshakes.
        conn.set_peer_address(physical.address);
        conn.set_handshake_timing(
            u64::try_from(options.handshake_retry_interval.as_micros()).unwrap_or(u64::MAX),
            u64::try_from(options.handshake_timeout.as_micros()).unwrap_or(u64::MAX),
        );
        // A fresh listener is always in the state this needs; were it not,
        // the CONCLUSION would go unanswered and the peer expire half-open.
        let begun = conn.begin_listener_handshake_at_conclusion(caller_socket_id, now);
        debug_assert!(begun.is_ok(), "a fresh listener begins at CONCLUSION");
        AdmissionPeer {
            logical_peer,
            conn,
            timers: ManualTimerStore::new(),
            pending_outputs: VecDeque::new(),
            connected: false,
            #[cfg(any(test, feature = "bench-internals"))]
            stream_deadline: None,
            ever_connected: false,
            data_events: 0,
            last_data_at: Instant::now(),
            torn_down: false,
            rejected: false,
            admission_established: false,
            last_datagram_at: now,
            output_faulted: false,
            output_failure: None,
        }
    }

    /// Create the half-open peer for a CONCLUSION naming no live peer, once
    /// its cookie verified and the table limits allow it.
    fn admit_new_conclusion(
        &mut self,
        packet: &srt_proto::handshake::HandshakePacket,
        identity: &srt_lifecycle::HandshakeIdentity,
        scope: AdmissionScope<'_>,
    ) -> Result<PhysicalPeerKey, Admit> {
        Self::verify_new_conclusion(packet, identity, scope)?;
        if let Some(drop) = self.reject_new_peer(scope.peer, scope.telemetry) {
            return Err(drop);
        }
        if let Some(drop) = self.reject_before_policy(packet, identity, None, scope) {
            return Err(drop);
        }
        // `reject_new_peer` counted every local slot that is taken.
        let Some(local_socket_id) = self.allocate_listener_socket_id(scope.options.socket_id)
        else {
            debug_assert!(false, "capacity checked before allocating a socket ID");
            scope.telemetry.record_admission_capacity_drop();
            return Err(Admit::Dropped(AdmissionDropReason::Capacity));
        };
        let physical = PhysicalPeerKey {
            address: scope.peer,
            local_socket_id,
        };
        let logical_peer = self.allocate_logical_peer(LogicalPeerTarget::Direct(physical));
        let entry = self.new_admission_peer(
            logical_peer,
            physical,
            packet.socket_id,
            identity.syn_cookie,
            scope.options,
            scope.now,
        );
        let slot_idx = self.slots.slot_index_for_socket_id(local_socket_id);
        self.slots.insert_at_slot(
            slot_idx,
            local_socket_id,
            scope.peer,
            PeerSlotTarget::Direct(entry),
        );
        *self
            .source_counts
            .entry(source_key(scope.peer.ip()))
            .or_default() += 1;
        self.half_open_peers += 1;
        self.half_open_deadlines.set(
            physical,
            scope
                .now
                .add_micros(duration_micros_saturating(self.config.half_open_timeout)),
        );
        self.sync_route(slot_idx);
        Ok(physical)
    }

    fn feed_admission_datagram(
        &mut self,
        physical: PhysicalPeerKey,
        data: &[u8],
        now: Timestamp,
    ) -> AdmissionFeedResult {
        let Some(entry_slot) = self.slot_index_for_key(&physical) else {
            debug_assert!(false, "admission feeds a peer the table holds");
            return AdmissionFeedResult::default();
        };
        let Some(entry) = self
            .slots
            .get_by_slot_mut(entry_slot)
            .and_then(|slot| slot.value.direct_mut())
        else {
            debug_assert!(false, "admission feeds a direct peer");
            return AdmissionFeedResult::default();
        };
        let feed_result = entry.conn.feed_recv_buf(data, now);
        let feed_error_kind = feed_result.as_ref().err().map(|error| error.kind);
        let fed = feed_result.is_ok();
        if fed {
            entry.last_datagram_at = now;
        }
        let became_established = fed
            && !entry.admission_established
            && entry.conn.state() == srt_proto::ConnectionState::Connected;
        if became_established {
            entry.admission_established = true;
        }
        let became_terminal =
            !fed && entry.conn.state() == srt_proto::ConnectionState::Disconnected;
        if became_terminal {
            entry.rejected = true;
        }
        self.sync_route(entry_slot);
        self.index_idle_peer(physical);
        AdmissionFeedResult {
            fed,
            feed_error_kind,
            became_established,
            became_terminal,
        }
    }

    /// A datagram its peer's connection refused. A peer this datagram
    /// created keeps no state unless it ended in a rejection to send.
    fn finish_admission_failure(
        &mut self,
        physical: PhysicalPeerKey,
        created: bool,
        conclusion: Option<&srt_lifecycle::HandshakeIdentity>,
        feed: AdmissionFeedResult,
        telemetry: &IngressTelemetry,
    ) -> Admit {
        if conclusion.is_some() && feed.feed_error_kind == Some(srt_proto::ErrorKind::CryptoError) {
            telemetry.record_credential_failure();
        }
        telemetry.record_invalid_datagram();
        if feed.became_terminal {
            self.mark_ready_physical(physical);
        } else if created {
            self.retire_physical(physical);
        }
        Admit::Dropped(AdmissionDropReason::InvalidPacket)
    }

    fn finish_admission_success(
        &mut self,
        physical: PhysicalPeerKey,
        now: Timestamp,
        became_established: bool,
    ) -> Admit {
        if became_established {
            self.half_open_peers = self.half_open_peers.saturating_sub(1);
            self.established_peers += 1;
            self.window_memory_bytes += self
                .get_peer(&physical)
                .map_or(0, |entry| entry.conn.window_memory_bound_bytes());
            self.half_open_deadlines.remove(&physical);
            if self.relocation.is_some() {
                if self.queue_promotion(physical) {
                    return Admit::Fed;
                }
            } else {
                self.adopt_bonded_peer(physical);
            }
        } else if !self
            .get_peer(&physical)
            .is_some_and(|entry| entry.admission_established)
        {
            self.half_open_deadlines.set(
                physical,
                now.add_micros(duration_micros_saturating(self.config.half_open_timeout)),
            );
        }
        self.mark_ready_physical(physical);
        Admit::Fed
    }

    /// The promotion ladder for a just-established peer of a relocating
    /// layout, kept out of line so the per-datagram admission path stays as
    /// small as without a layout. Returns `true` when the peer is leaving:
    /// it joins its bond group on the target, not here.
    #[cold]
    #[inline(never)]
    fn queue_promotion(&mut self, physical: PhysicalPeerKey) -> bool {
        let (decision, route_generation) = self.promotion_decision(physical);
        match decision {
            srt_lifecycle::PromotionDecision::RelocateTo(_) => {
                self.pending_promotions
                    .push((physical, decision, route_generation));
                return true;
            }
            srt_lifecycle::PromotionDecision::PromoteHere => {
                self.pending_promotions
                    .push((physical, decision, route_generation));
            }
            srt_lifecycle::PromotionDecision::StayOnListener => {}
        }
        self.adopt_bonded_peer(physical);
        false
    }

    /// The promotion ladder for a just-established peer. Without a layout
    /// policy, or with a poisoned router, the peer stays on the listener.
    fn promotion_decision(
        &self,
        physical: PhysicalPeerKey,
    ) -> (srt_lifecycle::PromotionDecision, Option<u64>) {
        let stay = (srt_lifecycle::PromotionDecision::StayOnListener, None);
        let Some(policy) = self.relocation.as_ref() else {
            return stay;
        };
        let Some(entry) = self.get_peer(&physical) else {
            return stay;
        };
        let group = group_affinity_of(&entry.conn);
        let Ok(mut router) = policy.router.lock() else {
            return stay;
        };
        let decision = srt_lifecycle::decide_promotion(
            policy.mode,
            physical.address,
            group,
            policy.member,
            &mut router,
            srt_lifecycle::RoutingMode::RoundRobin,
            policy.exclusive,
        );
        let route_generation = matches!(decision, srt_lifecycle::PromotionDecision::RelocateTo(_))
            .then(|| router.route_generation(&physical.address))
            .flatten();
        (decision, route_generation)
    }

    /// Attach this table to a layout's promotion policy.
    pub(crate) fn set_relocation(&mut self, relocation: TableRelocation) {
        self.relocation = Some(relocation);
    }

    /// The slot a socket ID maps to (its low bits).
    #[inline]
    pub(crate) fn slot_index_for_socket_id(&self, socket_id: u32) -> usize {
        self.slots.slot_index_for_socket_id(socket_id)
    }

    /// Whether admission decided promotions the Owner has not carried out.
    #[inline]
    pub(crate) fn has_pending_promotions(&self) -> bool {
        !self.pending_promotions.is_empty()
    }

    /// Carry out every promotion decided since the last call. `bind` makes
    /// the session's connected socket; only then does a relocating session
    /// leave -- before any of its events can reach the application -- with
    /// its slot lent until released. A session whose socket cannot be made
    /// stays on the listener (joining its group here, as under `Never`).
    /// Returns how many promotions failed that way.
    pub(crate) fn take_promotions<S>(
        &mut self,
        mut bind: impl FnMut(std::net::SocketAddr) -> Option<S>,
        mut done: impl FnMut(PromotionWork, S),
    ) -> u64 {
        let Some(member) = self.relocation.as_ref().map(|policy| policy.member) else {
            return 0;
        };
        let mut failed = 0;
        for (physical, decision, route_generation) in std::mem::take(&mut self.pending_promotions) {
            if self.get_peer(&physical).is_none() {
                continue;
            }
            let socket = bind(physical.address);
            match (decision, socket) {
                (srt_lifecycle::PromotionDecision::PromoteHere, Some(socket)) => {
                    done(PromotionWork::PromoteHere(physical), socket);
                }
                (srt_lifecycle::PromotionDecision::RelocateTo(to), Some(socket)) => {
                    if let Some(entry) = self.detach_direct(physical, true) {
                        let leg = RelocatedLeg {
                            to,
                            home: member,
                            address: physical.address,
                            socket_id: physical.local_socket_id,
                            route_generation,
                            entry: Box::new(entry),
                        };
                        done(PromotionWork::Relocate(Box::new(leg)), socket);
                    }
                }
                (srt_lifecycle::PromotionDecision::RelocateTo(_), None) => {
                    failed += 1;
                    self.adopt_bonded_peer(physical);
                }
                (srt_lifecycle::PromotionDecision::PromoteHere, None) => failed += 1,
                (srt_lifecycle::PromotionDecision::StayOnListener, _) => {}
            }
        }
        failed
    }

    /// Take in a session relocated from another member, at its own socket
    /// ID, joining its bond group here. Returns the leg if this table cannot
    /// hold it (full, over its per-IP limit, or its slot is unexpectedly
    /// taken). A refused leg releases its pending layout route here, so a
    /// failed relocation ends the session's router entry exactly once; a
    /// successful one keeps it until the session retires.
    pub(crate) fn adopt(&mut self, leg: Box<RelocatedLeg>) -> Result<(), Box<RelocatedLeg>> {
        match self.try_adopt(leg) {
            Ok(()) => Ok(()),
            Err(leg) => {
                self.release_failed_relocation(&leg);
                Err(leg)
            }
        }
    }

    fn try_adopt(&mut self, leg: Box<RelocatedLeg>) -> Result<(), Box<RelocatedLeg>> {
        let window_bytes = leg.entry.conn.window_memory_bound_bytes();
        if let Some(affinity) = group_affinity_of(&leg.entry.conn)
            && self
                .group_member_admission(
                    &affinity.logical_key(),
                    srt_proto::GroupMode::from_group_type(affinity.extension.group_type)
                        .expect("group affinity has a supported mode"),
                    leg.entry.conn.peer_socket_id(),
                    None,
                )
                .is_err()
        {
            // Preserve ownership for the caller's ordinary failed-relocation
            // path; never detach a successful session and silently lose it.
            return Err(leg);
        }
        if self.established_peers + self.retired_protocols.established
            >= self.config.max_established_peers
            || self.len() + self.retired_protocols.established + self.retired_protocols.half_open
                >= self.config.max_peers
            || self.peers_for_ip(leg.address.ip()) >= self.config.max_peers_per_ip
            || self.config.max_window_memory_bytes.is_some_and(|max| {
                self.reserved_window_memory_bytes()
                    .saturating_add(window_bytes)
                    > max
            })
        {
            return Err(leg);
        }
        let Some(slot_idx) = self.slots.adopt_socket_id(leg.socket_id) else {
            return Err(leg);
        };
        let RelocatedLeg {
            address,
            socket_id,
            mut entry,
            ..
        } = *leg;
        let physical = PhysicalPeerKey {
            address,
            local_socket_id: socket_id,
        };
        entry.logical_peer = self.allocate_logical_peer(LogicalPeerTarget::Direct(physical));
        self.slots
            .insert_at_slot(slot_idx, socket_id, address, PeerSlotTarget::Direct(*entry));
        self.established_peers += 1;
        self.window_memory_bytes += window_bytes;
        *self
            .source_counts
            .entry(source_key(address.ip()))
            .or_default() += 1;
        self.sync_route(slot_idx);
        self.index_idle_peer(physical);
        self.adopt_bonded_peer(physical);
        self.mark_ready_physical(physical);
        Ok(())
    }

    /// Release the layout route reserved for a relocation that this table
    /// refused. Its home kept the assignment for a successful move; on
    /// failure no table owns the session, so only this path releases it (the
    /// home member's later `reclaim_lent_slot` only returns the slot). The
    /// release is generation-guarded so that a route reissued at the same
    /// address while the leg was in handoff is left untouched.
    fn release_failed_relocation(&self, leg: &RelocatedLeg) {
        if leg.entry.conn.peer_group_extension().is_none() {
            return;
        }
        let Some(policy) = self.relocation.as_ref() else {
            return;
        };
        let Some(route_generation) = leg.route_generation else {
            return;
        };
        if let Ok(mut router) = policy.router.lock() {
            router.release_if_generation(&leg.address, route_generation);
        }
    }

    /// Freed adopted slots to report to their home members: `(home, slot)`.
    pub(crate) fn take_released_slots(&mut self, out: &mut Vec<(usize, u32)>) {
        out.append(&mut self.released_slots);
    }

    /// Whether peers were removed since the last [`Self::take_freed_addresses`].
    #[inline]
    pub(crate) fn has_freed_addresses(&self) -> bool {
        !self.freed_addresses.is_empty()
    }

    /// Addresses whose last peer left since the last call (layout policy
    /// only).
    pub(crate) fn take_freed_addresses(&mut self) -> std::vec::Drain<'_, std::net::SocketAddr> {
        self.freed_addresses.drain(..)
    }

    /// Whether this table still holds the physical peer `key` (direct or as
    /// a group leg).
    #[inline]
    pub(crate) fn holds(&self, key: &PhysicalPeerKey) -> bool {
        self.slot_index_for_key(key).is_some()
    }

    /// A home-member slot lent to another member is free again. `false` for
    /// an unknown or duplicate release.
    pub(crate) fn reclaim_lent_slot(&mut self, slot: u32) -> bool {
        self.slots.reclaim_lent(slot as usize)
    }

    /// Local slots currently lent to other members.
    #[must_use]
    pub fn lent_slot_count(&self) -> usize {
        self.slots.lent_count()
    }

    /// Bookkeeping when a slot leaves this table: a foreign slot goes back to
    /// its home member, a routed leg leaves the layout router, and the
    /// address is freed for the runtime (which closes a promoted connected
    /// socket there) once no live peer remains at it. The caller has already
    /// purged this slot's routes.
    fn note_slot_freed(&mut self, slot_idx: usize, address: std::net::SocketAddr, routed: bool) {
        if !self.slots.is_local_slot(slot_idx) {
            self.released_slots
                .push((self.slots.slot_owner(slot_idx), slot_idx as u32));
        }
        let Some(policy) = self.relocation.as_ref() else {
            return;
        };
        if routed && let Ok(mut router) = policy.router.lock() {
            router.release(&address);
        }
        if self.routes.first_at(address).is_none() {
            self.freed_addresses.push(address);
        }
    }

    fn adopt_bonded_peer(&mut self, peer: PhysicalPeerKey) {
        let Some(entry) = self.get_peer(&peer) else {
            return;
        };
        let Some(extension) = entry.conn.peer_group_extension() else {
            return;
        };
        let Some(mode) = srt_proto::GroupMode::from_group_type(extension.group_type) else {
            return;
        };
        let affinity = srt_lifecycle::GroupAffinity {
            group_id: extension.group_id,
            stream_id: entry.conn.peer_stream_id().map(str::to_owned),
            extension,
        };
        let key = affinity.logical_key();
        let member_id = entry.conn.peer_socket_id();
        let weight = extension.weight;
        let logical_peer = entry.logical_peer;

        if !self.groups.contains_key(&key) {
            let generation = self.allocate_group_generation();
            let group = srt_proto::SrtGroup::new(extension.group_id, mode)
                .expect("GROUP handshakes are validated before connection admission");
            self.groups.insert(
                key.clone(),
                InboundGroup {
                    group,
                    legs: HashMap::new(),
                    leg_order: Vec::new(),
                    ready_legs: VecDeque::new(),
                    ready_legs_queued: HashSet::new(),
                    representative_peer: peer.address,
                    logical_peer,
                    generation,
                    connected: false,
                    disconnect_reason: None,
                    #[cfg(any(test, feature = "bench-internals"))]
                    stream_deadline: None,
                    ever_connected: false,
                    data_events: 0,
                    last_data_at: Instant::now(),
                    torn_down: false,
                    logical_payloads_received: 0,
                    logical_payload_bytes_received: 0,
                    logical_payloads_sent: 0,
                    logical_payload_bytes_sent: 0,
                    backup_replay_indexed: None,
                },
            );
            self.logical_peers
                .insert(logical_peer, LogicalPeerTarget::Group(key.clone()));
        } else {
            // This physical leg was briefly a direct peer only while its
            // handshake completed. The existing group's handle remains the
            // sole application-visible logical identity.
            if self.logical_peers.remove(&logical_peer).is_some() {
                self.trace_retired_logical(logical_peer);
            }
        }

        let entry = self
            .detach_peer_for_group(&peer)
            .expect("connected GROUP peer remains in the ordinary peer table until adoption");
        let group = self
            .groups
            .get_mut(&key)
            .expect("group was inserted or already existed");
        group
            .group
            .add_member(member_id, weight, entry.conn)
            .expect("GROUP capacity, mode and member identity are checked before admission");
        group.legs.insert(
            member_id,
            InboundGroupLeg {
                physical: peer,
                timers: entry.timers,
                pending_outputs: entry.pending_outputs,
                output_faulted: false,
                output_failure: None,
                terminal: false,
            },
        );
        group.leg_order.push(member_id);
        let slot_idx = self.slot_index_for_key(&peer).expect("peer has slot");
        if let Some(slot) = self.slots.get_by_slot_mut(slot_idx) {
            *slot.value = PeerSlotTarget::GroupLeg(GroupMemberHandle {
                key: key.clone(),
                member_id,
            });
        }
        self.sync_route(slot_idx);
        self.mark_group_leg_ready(&key, member_id);
        self.sync_group_leg_deadline(&key, member_id);
    }
    fn admit_group_leg(&mut self, peer: PhysicalPeerKey, data: &[u8], now: Timestamp) -> Admit {
        let Some(slot_idx) = self.slot_index_for_key(&peer) else {
            return Admit::Dropped(AdmissionDropReason::StaleConclusion);
        };
        let Some(handle) = self
            .slots
            .get_by_slot(slot_idx)
            .and_then(|s| s.value.group_leg())
            .cloned()
        else {
            return Admit::Dropped(AdmissionDropReason::StaleConclusion);
        };
        let Some(group) = self.groups.get_mut(&handle.key) else {
            return Admit::Dropped(AdmissionDropReason::StaleConclusion);
        };
        let Some(member) = group.group.member_mut(handle.member_id) else {
            return Admit::Dropped(AdmissionDropReason::StaleConclusion);
        };
        let result = match member.connection_mut().feed_recv_buf(data, now) {
            Ok(()) => Admit::Fed,
            Err(_) => Admit::Dropped(AdmissionDropReason::InvalidPacket),
        };
        if matches!(result, Admit::Fed) {
            self.mark_group_leg_ready(&handle.key, handle.member_id);
            self.sync_group_leg_deadline(&handle.key, handle.member_id);
        }
        result
    }

    /// Take one datagram for `peer`.
    ///
    /// `worker_index`/`worker_count` identify this acceptor within the
    /// reuseport group so a CONCLUSION carrying someone else's cookie can
    /// be routed home rather than answered here (cookie validation would
    /// reject it) or dropped (a handshake retry).
    #[expect(
        clippy::too_many_arguments,
        reason = "peer, bytes, clock, options, worker shard and telemetry are all per-datagram inputs"
    )]
    pub fn admit(
        &mut self,
        peer: std::net::SocketAddr,
        data: &[u8],
        now: Timestamp,
        options: &AdmissionOptions,
        worker_index: usize,
        worker_count: usize,
        telemetry: &IngressTelemetry,
    ) -> Admit {
        self.admit_with_authorizer(
            peer,
            data,
            now,
            options,
            worker_index,
            worker_count,
            telemetry,
            |_| AdmissionDecision::Accept,
        )
    }

    /// Admit a datagram, authorizing a valid CONCLUSION before it is fed to
    /// the protocol core and can transition to `Connected`.
    #[expect(
        clippy::too_many_arguments,
        reason = "peer, bytes, clock, options, worker shard and telemetry are all per-datagram inputs, plus the authorizer"
    )]
    pub fn admit_with_authorizer<F>(
        &mut self,
        peer: std::net::SocketAddr,
        data: &[u8],
        now: Timestamp,
        options: &AdmissionOptions,
        worker_index: usize,
        worker_count: usize,
        telemetry: &IngressTelemetry,
        authorize: F,
    ) -> Admit
    where
        F: FnOnce(&srt_lifecycle::HandshakeIdentity) -> AdmissionDecision,
    {
        self.admit_with_policy_hook(
            peer,
            AdmissionPayload::Borrowed(data),
            now,
            options,
            worker_index,
            worker_count,
            telemetry,
            |request, _connection| match authorize(&request.claimed_identity) {
                AdmissionDecision::Accept => AdmissionHookResult::Accept,
                AdmissionDecision::Reject { reason } => AdmissionHookResult::Reject(reason),
            },
        )
    }

    /// Resolve typed per-peer policy from the caller's claimed identity and
    /// raw handshake context. The resolver runs synchronously in the packet
    /// path and should use bounded, cached work.
    #[expect(
        clippy::too_many_arguments,
        reason = "peer, bytes, clock, options, worker shard and telemetry are all per-datagram inputs, plus the resolver"
    )]
    pub fn admit_with_resolver<F>(
        &mut self,
        peer: std::net::SocketAddr,
        data: &[u8],
        now: Timestamp,
        options: &AdmissionOptions,
        worker_index: usize,
        worker_count: usize,
        telemetry: &IngressTelemetry,
        resolve: F,
    ) -> Admit
    where
        F: FnOnce(&AdmissionRequest) -> AdmissionResolution,
    {
        self.admit_with_policy_hook(
            peer,
            AdmissionPayload::Borrowed(data),
            now,
            options,
            worker_index,
            worker_count,
            telemetry,
            |request, _connection| resolve(request).into(),
        )
    }

    /// The one listener-datagram admission entry every Owner runtime uses: with
    /// a [`ListenerAdmissionResolver`] it is exactly
    /// [`Self::admit_with_resolver`]; without one it is [`Self::admit`]. Raw
    /// and managed receive paths (and every runtime) call THIS, so who is
    /// authorized and which crypto/latency/group policy applies can never
    /// depend on how the datagram arrived.
    #[expect(
        clippy::too_many_arguments,
        reason = "listener resolver plus the per-datagram peer, bytes, clock, options, shard, telemetry"
    )]
    pub fn admit_with_listener_resolver(
        &mut self,
        resolver: Option<&ListenerAdmissionResolver>,
        peer: std::net::SocketAddr,
        data: &[u8],
        now: Timestamp,
        options: &AdmissionOptions,
        worker_index: usize,
        worker_count: usize,
        telemetry: &IngressTelemetry,
    ) -> Admit {
        match resolver {
            Some(resolver) => self.admit_with_resolver(
                peer,
                data,
                now,
                options,
                worker_index,
                worker_count,
                telemetry,
                |request| resolver.resolve(request),
            ),
            None => self.admit(
                peer,
                data,
                now,
                options,
                worker_index,
                worker_count,
                telemetry,
            ),
        }
    }

    /// [`Self::admit_with_listener_resolver`] for a datagram the receive
    /// path already owns as `Bytes`.
    ///
    /// Identical policy, ordering and accounting: the same decode, the same
    /// bounded half-open prune, the same established lookup, the same
    /// handshake path. The only difference is that an established direct
    /// DATA payload reaches the connection as a refcounted slice of `data`
    /// (see [`SrtConnection::feed_recv_bytes`]) instead of a copy, which is
    /// what makes a chunk-backed receive (`BytesRecvBatch`) pay off. A
    /// datagram that is not established direct traffic -- handshake, group
    /// leg, unknown socket ID, malformed -- is handled on the same bytes as
    /// the borrowing entry point.
    #[expect(
        clippy::too_many_arguments,
        reason = "owned-bytes twin of admit_with_listener_resolver; same per-datagram inputs"
    )]
    pub fn admit_bytes_with_listener_resolver(
        &mut self,
        resolver: Option<&ListenerAdmissionResolver>,
        peer: std::net::SocketAddr,
        data: Bytes,
        now: Timestamp,
        options: &AdmissionOptions,
        worker_index: usize,
        worker_count: usize,
        telemetry: &IngressTelemetry,
    ) -> Admit {
        match resolver {
            Some(resolver) => self.admit_with_policy_hook(
                peer,
                AdmissionPayload::Owned(data),
                now,
                options,
                worker_index,
                worker_count,
                telemetry,
                |request, _connection| resolver.resolve(request).into(),
            ),
            None => self.admit_with_policy_hook(
                peer,
                AdmissionPayload::Owned(data),
                now,
                options,
                worker_index,
                worker_count,
                telemetry,
                |_request, _connection| AdmissionHookResult::Accept,
            ),
        }
    }

    /// Expert pre-CONCLUSION escape hatch.
    ///
    /// This exposes the guarded [`SrtConnection`] setters for protocol options
    /// not modeled by [`ListenerPeerPolicy`]. The hook is invoked only after
    /// capacity and cookie checks and immediately before protocol input. It
    /// must not retain the connection reference or perform unbounded I/O.
    #[expect(
        clippy::too_many_arguments,
        reason = "peer, bytes, clock, options, worker shard and telemetry are all per-datagram inputs, plus the hook"
    )]
    pub fn admit_with_connection_hook<F>(
        &mut self,
        peer: std::net::SocketAddr,
        data: &[u8],
        now: Timestamp,
        options: &AdmissionOptions,
        worker_index: usize,
        worker_count: usize,
        telemetry: &IngressTelemetry,
        hook: F,
    ) -> Admit
    where
        F: FnOnce(&AdmissionRequest, &mut SrtConnection) -> AdmissionResolution,
    {
        self.admit_with_policy_hook(
            peer,
            AdmissionPayload::Borrowed(data),
            now,
            options,
            worker_index,
            worker_count,
            telemetry,
            |request, connection| hook(request, connection).into(),
        )
    }

    fn feed_established_direct(
        &mut self,
        physical: PhysicalPeerKey,
        data: &[u8],
        now: Timestamp,
        telemetry: &IngressTelemetry,
    ) -> Option<Admit> {
        let slot_idx = self.slot_index_for_key(&physical)?;
        let slot = self.slots.get_by_slot_mut(slot_idx)?;
        let entry = slot.value.direct_mut()?;
        if !entry.admission_established {
            return None;
        }
        if entry.conn.feed_recv_buf(data, now).is_ok() {
            entry.last_datagram_at = now;
            self.index_idle_peer(physical);
            self.mark_ready_physical(physical);
            return Some(Admit::Fed);
        }
        if entry.conn.state() == srt_proto::ConnectionState::Disconnected {
            entry.rejected = true;
            self.mark_ready_physical(physical);
        }
        telemetry.record_invalid_datagram();
        Some(Admit::Dropped(AdmissionDropReason::InvalidPacket))
    }

    /// [`Self::feed_established_direct`] for a datagram the receive path
    /// already owns as `Bytes`: an accepted DATA payload reaches the
    /// connection as a slice of that buffer instead of a fresh copy. Same
    /// establishment check, bookkeeping, idle/ready transitions and drop
    /// accounting as the borrowing form.
    fn feed_established_direct_bytes(
        &mut self,
        physical: PhysicalPeerKey,
        data: Bytes,
        now: Timestamp,
        telemetry: &IngressTelemetry,
    ) -> Option<Admit> {
        let slot_idx = self.slot_index_for_key(&physical)?;
        let slot = self.slots.get_by_slot_mut(slot_idx)?;
        let entry = slot.value.direct_mut()?;
        if !entry.admission_established {
            return None;
        }
        if entry.conn.feed_recv_bytes(data, now).is_ok() {
            entry.last_datagram_at = now;
            self.index_idle_peer(physical);
            self.mark_ready_physical(physical);
            return Some(Admit::Fed);
        }
        if entry.conn.state() == srt_proto::ConnectionState::Disconnected {
            entry.rejected = true;
            self.mark_ready_physical(physical);
        }
        telemetry.record_invalid_datagram();
        Some(Admit::Dropped(AdmissionDropReason::InvalidPacket))
    }

    fn admit_established_datagram(
        &mut self,
        peer: std::net::SocketAddr,
        destination_socket_id: u32,
        payload: AdmissionPayload<'_>,
        now: Timestamp,
        telemetry: &IngressTelemetry,
    ) -> Admit {
        if let Some(admit) =
            self.feed_matching_established(peer, destination_socket_id, payload, now, telemetry)
        {
            return admit;
        }
        telemetry.record_invalid_datagram();
        Admit::Dropped(AdmissionDropReason::InvalidPacket)
    }

    /// The socket-ID-matched half of [`Self::admit_established_datagram`]:
    /// `Some` only when a live slot for exactly this peer and destination
    /// socket ID was found and consumed the datagram, `None` when nothing
    /// matched (which the caller reports as an invalid datagram).
    fn feed_matching_established(
        &mut self,
        peer: std::net::SocketAddr,
        destination_socket_id: u32,
        payload: AdmissionPayload<'_>,
        now: Timestamp,
        telemetry: &IngressTelemetry,
    ) -> Option<Admit> {
        if destination_socket_id == 0 {
            return None;
        }
        let slot_idx = self.slots.slot_index_for_socket_id(destination_socket_id);
        let slot = self.slots.get_by_slot(slot_idx)?;
        if slot.socket_id != destination_socket_id || slot.address != peer {
            return None;
        }
        let physical = PhysicalPeerKey {
            address: peer,
            local_socket_id: destination_socket_id,
        };
        if matches!(&slot.value, PeerSlotTarget::GroupLeg(_)) {
            return Some(self.admit_group_leg(physical, payload.as_slice(), now));
        }
        if !matches!(&slot.value, PeerSlotTarget::Direct(_)) {
            return None;
        }
        match payload {
            AdmissionPayload::Owned(data) => {
                self.feed_established_direct_bytes(physical, data, now, telemetry)
            }
            AdmissionPayload::Borrowed(data) => {
                self.feed_established_direct(physical, data, now, telemetry)
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared core of every admit_* entry point; takes their union of per-datagram inputs"
    )]
    fn admit_with_policy_hook<F>(
        &mut self,
        peer: std::net::SocketAddr,
        payload: AdmissionPayload<'_>,
        now: Timestamp,
        options: &AdmissionOptions,
        worker_index: usize,
        worker_count: usize,
        telemetry: &IngressTelemetry,
        hook: F,
    ) -> Admit
    where
        F: FnOnce(&AdmissionRequest, &mut SrtConnection) -> AdmissionHookResult,
    {
        self.last_now = now;
        // Keep packet admission itself bounded. Remaining expired
        // handshakes stay in the indexed deadline queue for the next
        // maintenance pass instead of turning one receive into a table-wide
        // sweep.
        let expired = self.prune_half_open_bounded(now, 1);
        telemetry.record_expired_half_open(expired);
        let DecodedAdmissionDatagram {
            handshake,
            destination_socket_id,
        } = match decode_admission_datagram(payload.as_slice()) {
            Ok(decoded) => decoded,
            Err(_) => {
                telemetry.record_invalid_datagram();
                return Admit::Dropped(AdmissionDropReason::InvalidPacket);
            }
        };
        // RFC stream multiplexing routes established SRT sockets by the
        // fixed-header Destination SRT Socket ID. Handshakes addressed to
        // socket ID zero are the exception: INDUCTION is answered without
        // state, and CONCLUSION routes by its cookie and caller socket ID.
        let Some(packet) = handshake else {
            return self.admit_established_datagram(
                peer,
                destination_socket_id,
                payload,
                now,
                telemetry,
            );
        };
        let scope = AdmissionScope {
            peer,
            now,
            options,
            worker_index,
            worker_count,
            telemetry,
        };
        if packet.handshake_type == srt_proto::handshake::HandshakeType::Induction
            && destination_socket_id == 0
        {
            return self.answer_induction(&packet, scope);
        }
        let data = payload.as_slice();
        let identity = srt_lifecycle::handshake_identity_from_handshake(&packet);
        let conclusion = identity.is_conclusion.then_some(&identity);
        let physical = self
            .physical_for_datagram(peer, destination_socket_id)
            .or_else(|| {
                conclusion.and_then(|identity| {
                    self.route_conclusion(peer, packet.socket_id, identity.syn_cookie)
                })
            });
        if let Some(physical) = physical
            && self.is_group_leg(&physical)
        {
            return self.admit_group_leg(physical, data, now);
        }
        let known = physical.filter(|physical| self.get_peer(physical).is_some());
        let (physical, created) = match (known, conclusion) {
            (Some(physical), _) => (physical, false),
            (None, Some(identity)) => match self.admit_new_conclusion(&packet, identity, scope) {
                Ok(physical) => (physical, true),
                Err(admit) => return admit,
            },
            (None, None) => {
                telemetry.record_invalid_datagram();
                return Admit::Dropped(AdmissionDropReason::InvalidPacket);
            }
        };
        if let Some(identity) = conclusion
            && let Some(result) =
                self.conclusion_policy(&packet, identity, physical, created, scope, hook)
        {
            return result;
        }
        let feed = self.feed_admission_datagram(physical, data, now);
        if !feed.fed {
            return self.finish_admission_failure(physical, created, conclusion, feed, telemetry);
        }
        self.finish_admission_success(physical, now, feed.became_established)
    }

    /// Policy for a CONCLUSION to the direct peer at `physical` (`created`
    /// by it, or already known); `None` lets it through to the connection.
    /// A peer this CONCLUSION created keeps no state when policy drops it.
    fn conclusion_policy<F>(
        &mut self,
        packet: &srt_proto::handshake::HandshakePacket,
        identity: &srt_lifecycle::HandshakeIdentity,
        physical: PhysicalPeerKey,
        created: bool,
        scope: AdmissionScope<'_>,
        hook: F,
    ) -> Option<Admit>
    where
        F: FnOnce(&AdmissionRequest, &mut SrtConnection) -> AdmissionHookResult,
    {
        if self.is_established_repeat(physical, identity) {
            return None;
        }
        if !created
            && let Some(drop) = self.reject_before_policy(packet, identity, Some(physical), scope)
        {
            return Some(drop);
        }
        let result = self.run_conclusion_policy(
            ConclusionContext {
                peer: scope.peer,
                physical,
                packet,
                identity,
                now: scope.now,
                options: scope.options,
                telemetry: scope.telemetry,
            },
            hook,
        );
        if created && matches!(result, Some(Admit::Dropped(_))) {
            self.retire_physical(physical);
        } else if created {
            // Drain the new connection's handshake deadline into its timers.
            self.mark_ready_physical(physical);
        }
        result
    }

    /// Answer an INDUCTION without keeping anything (libsrt
    /// core.cpp:11755-11790): its SYN cookie binds the caller's address and
    /// socket ID to this acceptor and the current time bucket, and only a
    /// CONCLUSION echoing it creates state. One answer per request, queued
    /// for [`Self::poll_outbound`]; nothing is resent unprompted.
    fn answer_induction(
        &mut self,
        packet: &srt_proto::handshake::HandshakePacket,
        scope: AdmissionScope<'_>,
    ) -> Admit {
        if self.induction_replies.len() >= MAX_PENDING_INDUCTION_REPLIES {
            scope.telemetry.record_admission_capacity_drop();
            return Admit::Dropped(AdmissionDropReason::Capacity);
        }
        let cookie = SYN_COOKIES.key.issue(
            scope.worker_index,
            scope.peer,
            packet.socket_id,
            SYN_COOKIES.bucket(),
        );
        let encryption = scope
            .options
            .connection_template
            .as_ref()
            .filter(|template| {
                template.advertise_listener_key_length && template.passphrase.is_some()
            })
            .map(|template| template.key_length);
        let Ok(response) = SrtConnection::stateless_induction_response(
            packet,
            cookie,
            encryption,
            scope.peer.ip(),
        ) else {
            scope.telemetry.record_invalid_datagram();
            return Admit::Dropped(AdmissionDropReason::InvalidPacket);
        };
        let mut control_info = std::mem::take(&mut self.reply_scratch);
        control_info.clear();
        response.write_control_info(&mut control_info);
        let control = srt_proto::wire::ControlPacket {
            control_type: srt_proto::wire::ControlType::Handshake,
            subtype: 0,
            type_specific_info: 0,
            // The low 32 bits of the receive clock, as libsrt stamps its
            // stateless answer; the caller does not read it.
            timestamp: scope.now.as_micros() as u32,
            dest_socket_id: packet.socket_id,
            control_info,
        };
        let mut datagram = [0u8; INDUCTION_REPLY_LEN];
        let encoded = control.encode_into(&mut datagram);
        self.reply_scratch = control.control_info;
        let Ok(len) = encoded else {
            debug_assert!(false, "an INDUCTION answer fits INDUCTION_REPLY_LEN");
            scope.telemetry.record_invalid_datagram();
            return Admit::Dropped(AdmissionDropReason::InvalidPacket);
        };
        self.induction_replies.push_back(InductionReply {
            peer: scope.peer,
            len,
            datagram,
        });
        Admit::Fed
    }

    /// Remove incomplete handshakes that have stopped making progress.
    pub fn prune_half_open(&mut self, now: Timestamp) -> usize {
        self.prune_half_open_bounded(now, OutputDrainBudget::default().max_actions)
    }

    /// Remove at most `max_actions` expired incomplete handshakes. The
    /// returned count is the number of physical peers retired; stale and
    /// refreshed index entries still consume bounded index work but are not
    /// reported as removals.
    pub fn prune_half_open_bounded(&mut self, now: Timestamp, max_actions: usize) -> usize {
        if max_actions == 0 {
            return 0;
        }
        let mut due = Vec::new();
        self.half_open_deadlines
            .pop_due_bounded(now, max_actions, &mut due);
        let timeout_micros = duration_micros_saturating(self.config.half_open_timeout);
        let mut count = 0;
        for peer in due {
            let stale = self.get_peer(&peer).is_some_and(|entry| {
                !entry.admission_established
                    && now.saturating_sub(entry.last_datagram_at) >= timeout_micros
            });
            if !stale {
                if let Some(entry) = self.get_peer(&peer)
                    && !entry.admission_established
                {
                    self.half_open_deadlines
                        .set(peer, entry.last_datagram_at.add_micros(timeout_micros));
                }
                continue;
            }
            self.retire_physical(peer);
            count += 1;
        }
        count
    }

    /// Start an orderly close on at most `max_actions` established direct
    /// peers whose indexed receive timestamp has gone quiet for
    /// `idle_timeout`. The index stores physical keys, so peers sharing one
    /// UDP address remain distinct and stale heap entries cannot close a
    /// replacement slot after a generation change.
    pub fn prune_idle_bounded(
        &mut self,
        now: Timestamp,
        idle_timeout: Duration,
        max_actions: usize,
    ) -> usize {
        self.prune_idle_bounded_with_visits(now, idle_timeout, max_actions)
            .0
    }

    /// Whether idle-peer maintenance has runnable work at `now`: the earliest
    /// indexed idle deadline has passed. O(1), no peer scan; a stale index head
    /// can only over-report, which the next bounded prune clears.
    #[must_use]
    pub fn has_idle_due(&self, now: Timestamp, idle_timeout: Duration) -> bool {
        self.idle_deadlines.earliest().is_some_and(|last| {
            last.as_micros()
                .saturating_add(duration_micros_saturating(idle_timeout))
                <= now.as_micros()
        })
    }

    pub(crate) fn prune_idle_bounded_with_visits(
        &mut self,
        now: Timestamp,
        idle_timeout: Duration,
        max_actions: usize,
    ) -> (usize, usize) {
        if max_actions == 0 {
            return (0, 0);
        }
        let cutoff = Timestamp::from_micros(
            now.as_micros()
                .saturating_sub(duration_micros_saturating(idle_timeout)),
        );
        let mut due = Vec::new();
        let (visits, _) = self
            .idle_deadlines
            .pop_due_bounded(cutoff, max_actions, &mut due);
        let mut count = 0;
        for physical in due {
            let stale = self.get_peer(&physical).is_some_and(|entry| {
                entry.admission_established
                    && entry.conn.state() == srt_proto::ConnectionState::Connected
                    && now.saturating_sub(entry.last_datagram_at)
                        >= duration_micros_saturating(idle_timeout)
            });
            if stale {
                if let Some(entry) = self.get_peer_mut(&physical) {
                    entry.conn.disconnect(now);
                }
                self.mark_ready_physical(physical);
                count += 1;
            } else {
                // The timestamp was refreshed or the protocol started
                // closing while this key sat in the heap. Preserve the live
                // index entry for a later bounded visit.
                self.index_idle_peer(physical);
            }
        }
        (count, visits)
    }

    /// Compatibility wrapper that drains every currently due idle key.
    pub fn prune_idle(&mut self, now: Timestamp, idle_timeout: Duration) -> usize {
        self.prune_idle_bounded(now, idle_timeout, OutputDrainBudget::default().max_actions)
    }

    /// [`Self::admit`] plus the send it implies: forward the datagram to
    /// the acceptor its cookie names, or keep it here if that channel is
    /// gone. Dropping it instead would cost a handshake retry.
    ///
    /// The send lives here rather than in each adapter because every one
    /// of them did exactly this, and the routing decision is worthless
    /// without the delivery that follows it.
    #[expect(
        clippy::too_many_arguments,
        reason = "admit inputs plus the worker senders the routed datagram is forwarded on"
    )]
    pub fn admit_and_forward(
        &mut self,
        peer: std::net::SocketAddr,
        data: &[u8],
        now: Timestamp,
        options: &AdmissionOptions,
        worker_index: usize,
        senders: &[std::sync::mpsc::Sender<WorkerMessage>],
        telemetry: &IngressTelemetry,
    ) {
        match self.admit(
            peer,
            data,
            now,
            options,
            worker_index,
            senders.len(),
            telemetry,
        ) {
            Admit::Fed => {}
            Admit::ForwardTo(owner) => {
                let message = WorkerMessage::Handshake {
                    peer,
                    data: data.to_vec(),
                };
                if senders[owner].send(message).is_err() {
                    telemetry.record_cookie_route_failure();
                    // The half-open state existed only on the closed owner;
                    // another acceptor cannot safely synthesize it from a
                    // CONCLUSION. The caller's next handshake attempt starts
                    // with a fresh INDUCTION and cookie.
                }
            }
            Admit::Rejected | Admit::Deferred | Admit::Dropped(_) => {}
        }
    }

    /// Resolver-enabled form of [`Self::admit_and_forward`].
    ///
    /// The resolver is called only on the acceptor that owns the retained
    /// half-open state. A datagram forwarded to another acceptor is resolved
    /// there, so policy and credentials never need to cross worker channels.
    #[expect(
        clippy::too_many_arguments,
        reason = "admit inputs plus worker senders and the policy resolver"
    )]
    pub fn admit_and_forward_with_resolver<F>(
        &mut self,
        peer: std::net::SocketAddr,
        data: &[u8],
        now: Timestamp,
        options: &AdmissionOptions,
        worker_index: usize,
        senders: &[std::sync::mpsc::Sender<WorkerMessage>],
        telemetry: &IngressTelemetry,
        resolve: F,
    ) -> Admit
    where
        F: FnOnce(&AdmissionRequest) -> AdmissionResolution,
    {
        let result = self.admit_with_resolver(
            peer,
            data,
            now,
            options,
            worker_index,
            senders.len(),
            telemetry,
            resolve,
        );
        if let Admit::ForwardTo(owner) = &result {
            let message = WorkerMessage::Handshake {
                peer,
                data: data.to_vec(),
            };
            if senders[*owner].send(message).is_err() {
                telemetry.record_cookie_route_failure();
                return Admit::Dropped(AdmissionDropReason::StaleConclusion);
            }
        }
        result
    }

    /// Fire due peers' timers and collect what ready peers want to send.
    ///
    /// Timer outputs are applied to the peer's own store; only packets
    /// come back, because sending is the one part of the maintenance tick
    /// that is genuinely per-runtime. `out` is reused across ticks rather
    /// than reallocated -- this runs once per tick per acceptor.
    pub fn poll_outbound(
        &mut self,
        now: Timestamp,
        out: &mut Vec<(std::net::SocketAddr, Vec<u8>)>,
    ) {
        let _ = self.poll_outbound_bounded(now, OutputDrainBudget::default(), out);
    }

    /// Bounded counterpart to [`Self::poll_outbound`] (finding 3): fires
    /// due direct-peer timers and drains ready output up to
    /// `budget.max_actions`/`max_packets`/`max_bytes`, so one
    /// continuously active connection cannot monopolize a shared driver
    /// visit the way an unconditional full-table drain could -- the same
    /// contract [`crate::CallerTable::poll_outbound_bounded`] already
    /// gives the caller side.
    ///
    /// Deadline visits, stale ready tokens, timer outputs and packets share
    /// the same action allowance. A call therefore performs at most
    /// `max_actions` table/index visits even under simultaneous timer churn.
    /// Drain ready output into any [`DatagramSink`].
    pub fn poll_outbound_bounded_to<S: DatagramSink + ?Sized>(
        &mut self,
        now: Timestamp,
        budget: OutputDrainBudget,
        sink: &mut S,
    ) -> OutputDrainReport {
        self.poll_outbound_bounded_to_with_visits(now, budget, sink)
            .0
    }

    pub(crate) fn poll_outbound_bounded_to_with_visits<S: DatagramSink + ?Sized>(
        &mut self,
        now: Timestamp,
        budget: OutputDrainBudget,
        sink: &mut S,
    ) -> (OutputDrainReport, usize) {
        self.last_now = now;
        let mut rejected = Vec::new();
        let mut report = OutputDrainReport::default();
        let mut reply_visits = 0;
        let replies_blocked =
            self.drain_induction_replies(budget, sink, &mut report, &mut reply_visits);
        let (mut visits, direct_due_remaining) =
            self.mark_due_peers_bounded(now, budget.max_actions.saturating_sub(reply_visits));
        visits = visits.saturating_add(reply_visits);
        let direct_blocked = self.poll_direct_outbound_bounded(
            now,
            budget,
            sink,
            &mut rejected,
            &mut report,
            &mut visits,
        );
        self.remove_rejected_peers(rejected);
        let (group_due_visits, group_due_remaining) =
            self.mark_due_group_legs_bounded(now, budget.max_actions.saturating_sub(visits));
        visits = visits.saturating_add(group_due_visits);
        let group_blocked =
            self.poll_group_outbound_bounded(now, budget, sink, &mut report, &mut visits);
        if replies_blocked
            || direct_due_remaining
            || group_due_remaining
            || direct_blocked
            || group_blocked
            || visits >= budget.max_actions
            || self.has_pending_output(now)
        {
            report.status = OutputDrainStatus::BudgetExhausted;
        }
        (report, visits)
    }

    /// Send queued stateless INDUCTION answers, oldest first, within
    /// `budget`; `true` when one is left queued.
    fn drain_induction_replies<S: DatagramSink + ?Sized>(
        &mut self,
        budget: OutputDrainBudget,
        sink: &mut S,
        report: &mut OutputDrainReport,
        visits: &mut usize,
    ) -> bool {
        while let Some(reply) = self.induction_replies.front() {
            if *visits >= budget.max_actions
                || report.packets >= budget.max_packets
                || report.bytes.saturating_add(reply.len) > budget.max_bytes
            {
                return true;
            }
            let mut slot = match sink.acquire(reply.peer, reply.len) {
                Ok(Some(slot)) => slot,
                Ok(None) => {
                    record_peer_unavailable(report);
                    return true;
                }
                Err(error) => {
                    record_peer_sink_rejection(report, &error);
                    return true;
                }
            };
            slot.bytes_mut()[..reply.len].copy_from_slice(&reply.datagram[..reply.len]);
            slot.commit(reply.len, DatagramClass::Handshake, None);
            record_peer_pushed(report, reply.len);
            *visits += 1;
            self.induction_replies.pop_front();
        }
        false
    }

    /// Bounded drain into a [`Vec<(SocketAddr, Vec<u8>)>`].
    pub fn poll_outbound_bounded(
        &mut self,
        now: Timestamp,
        budget: OutputDrainBudget,
        out: &mut Vec<(std::net::SocketAddr, Vec<u8>)>,
    ) -> OutputDrainReport {
        out.clear();
        self.poll_outbound_bounded_to(now, budget, out)
    }

    #[allow(dead_code, reason = "only the mio and tokio runtimes drive this")]
    pub(crate) fn poll_outbound_bounded_with_visits(
        &mut self,
        now: Timestamp,
        budget: OutputDrainBudget,
        out: &mut Vec<(std::net::SocketAddr, Vec<u8>)>,
    ) -> (OutputDrainReport, usize) {
        out.clear();
        self.poll_outbound_bounded_to_with_visits(now, budget, out)
    }

    fn mark_due_peers_bounded(&mut self, now: Timestamp, max_work: usize) -> (usize, bool) {
        if max_work == 0 {
            return (0, self.deadlines.has_due(now));
        }
        let mut due = Vec::new();
        let (visited, due_remaining) =
            self.deadlines
                .pop_due_bounded(now, &self.slots, max_work, &mut due);
        for slot_id in due {
            let slot_idx = slot_id.slot_idx as usize;
            if self.peer_slot_output_quarantined(slot_idx) {
                continue;
            }
            if let Some(id) = self.slots.mark_ready(slot_idx) {
                self.ready.push_back(id);
            }
            if let Some(id) = self.slots.mark_event_ready(slot_idx) {
                self.event_ready.push_back(id);
            }
        }
        (visited, due_remaining)
    }

    /// Whether the direct peer occupying `slot_idx` was quarantined by a
    /// protocol materialization failure.
    fn peer_slot_output_quarantined(&self, slot_idx: usize) -> bool {
        self.slots
            .get_by_slot(slot_idx)
            .and_then(|slot| slot.value.direct())
            .is_some_and(|entry| entry.output_faulted)
    }

    /// Drain attributed protocol materialization failures, oldest first.
    ///
    /// Each entry names the logical peer and the physical leg and carries the
    /// protocol's own error kind and reason. Every quarantined peer/leg has
    /// exactly one record and that record lives on the peer itself, so this
    /// drain cannot lose one however many peers fault before it runs; entries
    /// whose peer has since been retired are skipped because the peer (and
    /// therefore the problem) is already gone.
    pub fn poll_output_failures(
        &mut self,
        max_events: usize,
        out: &mut Vec<ProtocolOutputFailure>,
    ) {
        out.clear();
        for _ in 0..max_events {
            let Some(key) = self.protocol_failure_index.pop_front() else {
                break;
            };
            let record = match key {
                // A stale generation means the peer that faulted was retired:
                // its record went with it and this key must not read the
                // successor that reused the slot.
                PeerFailureKey::Direct(slot_id)
                    if self.slots.slot_generation(slot_id.slot_idx as usize)
                        == slot_id.generation =>
                {
                    self.slots
                        .get_by_slot_mut(slot_id.slot_idx as usize)
                        .and_then(|slot| slot.value.direct_mut())
                        .and_then(|entry| entry.output_failure.take())
                }
                PeerFailureKey::Direct(_) => None,
                PeerFailureKey::Group { key, member } => self
                    .groups
                    .get_mut(&key.key)
                    .filter(|group| group.generation == key.generation)
                    .and_then(|group| group.legs.get_mut(&member))
                    .and_then(|leg| leg.output_failure.take()),
            };
            if let Some(record) = record {
                out.push(record);
            }
        }
    }

    /// Protocol-output failures still awaiting application drain. Always equal
    /// to the number of quarantined peers/legs whose record has not been
    /// drained.
    #[must_use]
    pub fn output_failures_pending(&self) -> usize {
        self.protocol_failure_index.len()
    }

    fn poll_direct_outbound_bounded<S: DatagramSink + ?Sized>(
        &mut self,
        now: Timestamp,
        budget: OutputDrainBudget,
        sink: &mut S,
        rejected: &mut Vec<PhysicalPeerKey>,
        report: &mut OutputDrainReport,
        visits: &mut usize,
    ) -> bool {
        let mut blocked = false;
        while *visits < budget.max_actions && within_output_budget(report, budget) {
            let Some(slot_id) = self.ready.pop_front() else {
                break;
            };
            *visits += 1;
            let (peer_key, should_requeue, item_blocked) =
                self.drain_one_direct_peer_slot(slot_id, now, budget, sink, report);
            if let Some(peer_key) = peer_key {
                rejected.push(peer_key);
            }
            if should_requeue {
                let slot_idx = slot_id.slot_idx as usize;
                if let Some(id) = self.slots.mark_ready(slot_idx) {
                    self.ready.push_back(id);
                }
            }
            if item_blocked {
                blocked = true;
                break;
            }
        }
        blocked
    }

    /// Service one ready direct-peer slot: fire its due timers, drain its
    /// queued output into `out`/`report`, and update its own deadline
    /// index entry. Returns the peer's key if it must be retired for
    /// carrying a queued policy rejection -- split out of
    /// [`Self::poll_direct_outbound_bounded`]'s own loop body to keep it a
    /// plain "pop, service, repeat" dispatcher.
    fn sync_direct_peer_deadline(&mut self, slot_idx: usize) {
        if let Some(slot) = self.slots.get_by_slot_mut(slot_idx)
            && let Some(entry) = slot.value.direct_mut()
        {
            if entry.output_faulted {
                // Quarantined: leaving a live deadline would keep the table
                // reporting due work it will never act on.
                self.deadlines.remove(slot_idx);
                return;
            }
            if let Some(deadline) = entry.timers.next_deadline() {
                self.deadlines.set(slot_idx, deadline, &self.slots);
            } else {
                self.deadlines.remove(slot_idx);
            }
        }
    }

    fn drain_one_direct_peer_slot<S: DatagramSink + ?Sized>(
        &mut self,
        slot_id: PeerSlotId,
        now: Timestamp,
        budget: OutputDrainBudget,
        sink: &mut S,
        report: &mut OutputDrainReport,
    ) -> (Option<PhysicalPeerKey>, bool, bool) {
        let slot_idx = slot_id.slot_idx as usize;
        if !self.slots.clear_ready_if_generation_matches(slot_id) {
            return (None, false, false);
        }
        let Some(slot) = self.slots.get_by_slot_mut(slot_idx) else {
            return (None, false, false);
        };
        let peer_addr = slot.address;
        let peer_key = PhysicalPeerKey {
            address: peer_addr,
            local_socket_id: slot.socket_id,
        };
        let Some(entry) = slot.value.direct_mut() else {
            return (None, false, false);
        };
        entry.timers.fire_expired(now, &mut entry.conn);

        if let Some(blocked) =
            Self::drain_peer_legacy_output(peer_addr, now, budget, entry, sink, report)
        {
            self.sync_direct_peer_deadline(slot_idx);
            return (None, true, blocked);
        }

        let Some(meta) = entry.conn.peek_output() else {
            let rejected = entry.rejected.then_some(peer_key);
            self.sync_direct_peer_deadline(slot_idx);
            return (rejected, false, false);
        };

        if entry.output_faulted {
            // Already reported and still holding its queued output: offering it
            // again would rediscover the same failure every visit.
            self.sync_direct_peer_deadline(slot_idx);
            return (None, false, false);
        }
        let attribution = TxAttribution::peer(entry.logical_peer, 0);
        let mut failures = std::mem::take(&mut self.protocol_failure_scratch);
        let step = Self::drain_peer_direct_meta(
            peer_addr,
            attribution,
            None,
            now,
            budget,
            entry,
            meta,
            sink,
            &mut failures,
            report,
        );
        let blocked = match step {
            PeerDrainStep::Continue => false,
            PeerDrainStep::Blocked => true,
            PeerDrainStep::ProtocolFailed { .. } => {
                entry.output_faulted = true;
                // The retirement token is stored ON the peer in the same step
                // as the quarantine, then indexed, so it cannot be lost.
                entry.output_failure = failures.pop();
                debug_assert!(
                    entry.output_failure.is_some(),
                    "quarantine always has its attributed record"
                );
                self.protocol_failure_index
                    .push_back(PeerFailureKey::Direct(slot_id));
                false
            }
        };
        self.protocol_failure_scratch = failures;
        debug_assert!(
            self.protocol_failure_scratch.is_empty(),
            "every record produced in a visit is stored on its peer before the visit ends"
        );
        self.sync_direct_peer_deadline(slot_idx);
        (None, true, blocked)
    }

    fn drain_peer_legacy_output<S: DatagramSink + ?Sized>(
        peer_addr: std::net::SocketAddr,
        now: Timestamp,
        budget: OutputDrainBudget,
        entry: &mut AdmissionPeer,
        sink: &mut S,
        report: &mut OutputDrainReport,
    ) -> Option<bool> {
        let output = entry.pending_outputs.front()?;
        match output {
            ConnectionOutput::SendPacket(bytes) => {
                let wire_len = bytes.len();
                let exceeds_packets = report.packets >= budget.max_packets;
                let exceeds_bytes = report.bytes.saturating_add(wire_len) > budget.max_bytes;
                if exceeds_packets || exceeds_bytes {
                    return Some(true);
                }
                let mut slot = match sink.acquire(peer_addr, wire_len) {
                    Ok(Some(slot)) => slot,
                    Ok(None) => {
                        record_peer_unavailable(report);
                        return Some(true);
                    }
                    Err(error) => {
                        record_peer_sink_rejection(report, &error);
                        return Some(true);
                    }
                };
                // Already-materialized compatibility packet: the class the
                // protocol computed was dropped by the allocating
                // `ConnectionOutput::SendPacket` API upstream, so there is
                // nothing to classify it by short of parsing wire bytes.
                // `OtherControl` is the honest "no category of its own" slot
                // for it, and no submission-class accounting reads this path.
                {
                    let buf = slot.bytes_mut();
                    buf[..wire_len].copy_from_slice(bytes);
                }
                slot.commit(wire_len, DatagramClass::OtherControl, None);
                entry.pending_outputs.pop_front();
                record_peer_pushed(report, wire_len);
                Some(false)
            }
            _other => {
                let out = entry.pending_outputs.pop_front().unwrap();
                report.actions += 1;
                entry.timers.apply_output(&out, now);
                Some(false)
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "split borrows of peer entry, sink and failure list plus per-drain address, budget, meta"
    )]
    fn drain_peer_direct_meta<S: DatagramSink + ?Sized>(
        peer_addr: std::net::SocketAddr,
        attribution: TxAttribution,
        leg: Option<u32>,
        now: Timestamp,
        budget: OutputDrainBudget,
        entry: &mut AdmissionPeer,
        meta: OutputMeta,
        sink: &mut S,
        failures: &mut Vec<ProtocolOutputFailure>,
        report: &mut OutputDrainReport,
    ) -> PeerDrainStep {
        match meta {
            // The peeked class is not needed here: the class that is
            // accounted is the one `poll_output_into` reports for the
            // datagram it actually consumed, so there is exactly one source
            // of class truth on this path.
            OutputMeta::Datagram { wire_len, .. } => {
                let exceeds_packets = report.packets >= budget.max_packets;
                let exceeds_bytes = report.bytes.saturating_add(wire_len) > budget.max_bytes;
                if exceeds_packets || exceeds_bytes {
                    return PeerDrainStep::Blocked;
                }
                let mut slot = match sink.acquire_target(
                    DatagramTarget {
                        peer: peer_addr,
                        attribution,
                    },
                    wire_len,
                ) {
                    Ok(Some(slot)) => slot,
                    Ok(None) => {
                        record_peer_unavailable(report);
                        return PeerDrainStep::Blocked;
                    }
                    Err(error) => {
                        record_peer_sink_rejection(report, &error);
                        return PeerDrainStep::Blocked;
                    }
                };
                let materialized = {
                    let buf = slot.bytes_mut();
                    match entry.conn.poll_output_into_at(buf, now) {
                        Ok(Some(OutputInto::Datagram {
                            len,
                            class,
                            source_due_micros,
                        })) => Ok((len, class, source_due_micros)),
                        // The peeked datagram is still queued: a datagram that
                        // vanished between peek and poll, or a protocol
                        // refusal, is a real condition of this peer -- never
                        // "empty".
                        Ok(_) => Err(srt_proto::Error::with_reason(
                            srt_proto::ErrorKind::InvalidState,
                            "peeked datagram output vanished before materialization",
                        )),
                        Err(error) => Err(error),
                    }
                };
                match materialized {
                    Ok((len, class, source_due_micros)) => {
                        slot.commit(len, class, source_due_micros);
                        record_peer_pushed(report, len);
                        PeerDrainStep::Continue
                    }
                    Err(error) => {
                        record_peer_protocol_failure(report, failures, attribution, &error);
                        PeerDrainStep::ProtocolFailed { leg }
                    }
                }
            }
            OutputMeta::SetTimer { .. } | OutputMeta::ClearTimer { .. } => {
                let mut dummy = [];
                match entry.conn.poll_output_into(&mut dummy) {
                    Ok(Some(OutputInto::SetTimer {
                        id,
                        duration_micros,
                    })) => {
                        report.actions += 1;
                        entry.timers.apply_output(
                            &ConnectionOutput::SetTimer {
                                id,
                                duration_micros,
                            },
                            now,
                        );
                    }
                    Ok(Some(OutputInto::ClearTimer { id })) => {
                        report.actions += 1;
                        entry
                            .timers
                            .apply_output(&ConnectionOutput::ClearTimer { id }, now);
                    }
                    _ => {}
                }
                PeerDrainStep::Continue
            }
        }
    }

    fn remove_rejected_peers(&mut self, rejected: Vec<PhysicalPeerKey>) {
        for peer in rejected {
            self.retire_physical(peer);
        }
    }

    /// Fire due bonded-group-leg timers, marking the owning leg ready for
    /// the next [`Self::poll_group_outbound_bounded`]/event drain --
    /// the group-leg counterpart to [`Self::mark_due_peers_bounded`].
    fn mark_due_group_legs_bounded(&mut self, now: Timestamp, max_work: usize) -> (usize, bool) {
        let mut due = Vec::new();
        let (leg_work, leg_remaining) = self
            .group_deadlines
            .pop_due_bounded(now, max_work, &mut due);
        for deadline_key in due {
            self.mark_group_leg_ready(&deadline_key.group.key, deadline_key.member_id);
        }
        let (replay_work, replay_remaining) =
            self.service_due_backup_replays(now, max_work.saturating_sub(leg_work));
        (
            leg_work.saturating_add(replay_work),
            leg_remaining || replay_remaining,
        )
    }

    /// Replay a retained Backup flight whose response deadline passed,
    /// without waiting for another application write.
    fn service_due_backup_replays(&mut self, now: Timestamp, max_work: usize) -> (usize, bool) {
        let mut due = Vec::new();
        let result = self
            .backup_replay_deadlines
            .pop_due_bounded(now, max_work, &mut due);
        for token in due {
            let Some(group) = self.groups.get_mut(&token.key) else {
                continue;
            };
            if group.generation != token.generation {
                continue;
            }
            // The popped wake is no longer indexed; re-sync from scratch.
            group.backup_replay_indexed = None;
            group.group.service_backup_replay(now);
            self.mark_group_all_ready(&token.key);
            self.sync_backup_replay_deadline(&token.key);
        }
        result
    }

    /// Drain output only for bonded-group legs the ready-queue actually
    /// marked ready (finding 3), instead of the old unconditional scan of
    /// every group and every leg on every call. See
    /// [`Self::poll_outbound_bounded`]'s doc comment for why this does
    /// not (yet) split a single call's work further across multiple
    /// ready groups.
    fn poll_group_outbound_bounded<S: DatagramSink + ?Sized>(
        &mut self,
        now: Timestamp,
        budget: OutputDrainBudget,
        sink: &mut S,
        report: &mut OutputDrainReport,
        visits: &mut usize,
    ) -> bool {
        let mut blocked = false;
        while *visits < budget.max_actions && within_output_budget(report, budget) {
            let Some(token) = self.group_ready.pop_front() else {
                break;
            };
            *visits += 1;
            self.group_ready_queued.remove(&token);
            if self.drain_one_group_ready_token(token, now, budget, sink, report) {
                blocked = true;
                break;
            }
        }
        blocked
    }

    /// Service every ready leg of one bonded group -- split out of
    /// [`Self::poll_group_outbound_bounded`]'s own loop body to keep it a
    /// plain "pop, service, repeat" dispatcher.
    fn drain_one_group_ready_token<S: DatagramSink + ?Sized>(
        &mut self,
        token: GroupReadyKey,
        now: Timestamp,
        budget: OutputDrainBudget,
        sink: &mut S,
        report: &mut OutputDrainReport,
    ) -> bool {
        let Some(group) = self.groups.get_mut(&token.key) else {
            return false;
        };
        if group.generation != token.generation {
            return false;
        }
        let Some(member_id) = group.ready_legs.pop_front() else {
            return false;
        };
        group.ready_legs_queued.remove(&member_id);
        let Some(leg) = group.legs.get_mut(&member_id) else {
            return false;
        };
        let Some(member) = group.group.member_mut(member_id) else {
            return false;
        };
        let connection = member.connection_mut();
        leg.timers.fire_expired(now, connection);

        let peer_addr = leg.physical.address;
        if leg.output_faulted {
            // Already reported; never re-offer or re-report it.
            self.sync_group_leg_deadline(&token.key, member_id);
            if self
                .groups
                .get(&token.key)
                .is_some_and(|group| !group.ready_legs.is_empty())
            {
                self.enqueue_group_ready(token);
            }
            return false;
        }
        let attribution = TxAttribution::peer(group.logical_peer, member_id);
        let mut failures = std::mem::take(&mut self.protocol_failure_scratch);
        let mut had_output = false;
        let mut blocked = false;

        if let Some(blk) =
            Self::drain_group_leg_legacy_output(peer_addr, now, budget, leg, sink, report)
        {
            had_output = true;
            blocked = blk;
        } else if let Some(meta) = connection.peek_output() {
            had_output = true;
            match Self::drain_group_leg_direct_meta(
                now,
                budget,
                leg,
                attribution,
                member_id,
                connection,
                meta,
                sink,
                &mut failures,
                report,
            ) {
                PeerDrainStep::Continue => {}
                PeerDrainStep::Blocked => blocked = true,
                PeerDrainStep::ProtocolFailed { .. } => {
                    // Quarantine exactly this leg: its siblings in the same
                    // bonded group keep carrying traffic, and a Backup replay
                    // never targets it. The retirement token is stored on
                    // THIS leg and indexed immediately.
                    leg.output_faulted = true;
                    leg.output_failure = failures.pop();
                    debug_assert!(
                        leg.output_failure.is_some(),
                        "quarantine always has its attributed record"
                    );
                    group.group.mark_member_broken(member_id);
                    self.protocol_failure_index
                        .push_back(PeerFailureKey::Group {
                            key: token.clone(),
                            member: member_id,
                        });
                }
            }
        }
        self.protocol_failure_scratch = failures;
        debug_assert!(
            self.protocol_failure_scratch.is_empty(),
            "every record produced in a visit is stored on its leg before the visit ends"
        );

        self.sync_group_leg_deadline(&token.key, member_id);
        if had_output {
            self.mark_group_leg_ready(&token.key, member_id);
        } else if self
            .groups
            .get(&token.key)
            .is_some_and(|group| !group.ready_legs.is_empty())
        {
            self.enqueue_group_ready(token);
        }
        blocked
    }

    fn drain_group_leg_legacy_output<S: DatagramSink + ?Sized>(
        peer_addr: std::net::SocketAddr,
        now: Timestamp,
        budget: OutputDrainBudget,
        leg: &mut InboundGroupLeg,
        sink: &mut S,
        report: &mut OutputDrainReport,
    ) -> Option<bool> {
        let output = leg.pending_outputs.front()?;
        match output {
            ConnectionOutput::SendPacket(bytes) => {
                let wire_len = bytes.len();
                let exceeds_packets = report.packets >= budget.max_packets;
                let exceeds_bytes = report.bytes.saturating_add(wire_len) > budget.max_bytes;
                if exceeds_packets || exceeds_bytes {
                    return Some(true);
                }
                let mut slot = match sink.acquire(peer_addr, wire_len) {
                    Ok(Some(slot)) => slot,
                    Ok(None) => {
                        record_peer_unavailable(report);
                        return Some(true);
                    }
                    Err(error) => {
                        record_peer_sink_rejection(report, &error);
                        return Some(true);
                    }
                };
                // Already-materialized compatibility packet: see
                // `drain_peer_legacy_output` -- the class was dropped by the
                // allocating `SendPacket` API and nothing here can recover it.
                {
                    let buf = slot.bytes_mut();
                    buf[..wire_len].copy_from_slice(bytes);
                }
                slot.commit(wire_len, DatagramClass::OtherControl, None);
                leg.pending_outputs.pop_front();
                record_peer_pushed(report, wire_len);
                Some(false)
            }
            _other => {
                let out = leg.pending_outputs.pop_front().unwrap();
                report.actions += 1;
                leg.timers.apply_output(&out, now);
                Some(false)
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "split borrows of group leg, connection, sink and failures plus per-drain budget and meta"
    )]
    fn drain_group_leg_direct_meta<S: DatagramSink + ?Sized>(
        now: Timestamp,
        budget: OutputDrainBudget,
        leg: &mut InboundGroupLeg,
        attribution: TxAttribution,
        member_id: u32,
        connection: &mut SrtConnection,
        meta: OutputMeta,
        sink: &mut S,
        failures: &mut Vec<ProtocolOutputFailure>,
        report: &mut OutputDrainReport,
    ) -> PeerDrainStep {
        match meta {
            // The peeked class is not needed here: the class that is
            // accounted is the one `poll_output_into` reports for the
            // datagram it actually consumed, so there is exactly one source
            // of class truth on this path.
            OutputMeta::Datagram { wire_len, .. } => {
                let exceeds_packets = report.packets >= budget.max_packets;
                let exceeds_bytes = report.bytes.saturating_add(wire_len) > budget.max_bytes;
                if exceeds_packets || exceeds_bytes {
                    return PeerDrainStep::Blocked;
                }
                let mut slot = match sink.acquire_target(
                    DatagramTarget {
                        peer: leg.physical.address,
                        attribution,
                    },
                    wire_len,
                ) {
                    Ok(Some(slot)) => slot,
                    Ok(None) => {
                        record_peer_unavailable(report);
                        return PeerDrainStep::Blocked;
                    }
                    Err(error) => {
                        record_peer_sink_rejection(report, &error);
                        return PeerDrainStep::Blocked;
                    }
                };
                let materialized = {
                    let buf = slot.bytes_mut();
                    match connection.poll_output_into_at(buf, now) {
                        Ok(Some(OutputInto::Datagram {
                            len,
                            class,
                            source_due_micros,
                        })) => Ok((len, class, source_due_micros)),
                        Ok(_) => Err(srt_proto::Error::with_reason(
                            srt_proto::ErrorKind::InvalidState,
                            "peeked datagram output vanished before materialization",
                        )),
                        Err(error) => Err(error),
                    }
                };
                match materialized {
                    Ok((len, class, source_due_micros)) => {
                        slot.commit(len, class, source_due_micros);
                        record_peer_pushed(report, len);
                        PeerDrainStep::Continue
                    }
                    Err(error) => {
                        record_peer_protocol_failure(report, failures, attribution, &error);
                        PeerDrainStep::ProtocolFailed {
                            leg: Some(member_id),
                        }
                    }
                }
            }
            OutputMeta::SetTimer { .. } | OutputMeta::ClearTimer { .. } => {
                let mut dummy = [];
                match connection.poll_output_into(&mut dummy) {
                    Ok(Some(OutputInto::SetTimer {
                        id,
                        duration_micros,
                    })) => {
                        report.actions += 1;
                        leg.timers.apply_output(
                            &ConnectionOutput::SetTimer {
                                id,
                                duration_micros,
                            },
                            now,
                        );
                    }
                    Ok(Some(OutputInto::ClearTimer { id })) => {
                        report.actions += 1;
                        leg.timers
                            .apply_output(&ConnectionOutput::ClearTimer { id }, now);
                    }
                    _ => {}
                }
                PeerDrainStep::Continue
            }
        }
    }

    /// Whether output or a due timer can be serviced at `now`, across
    /// stateless INDUCTION answers, direct peers and bonded-group legs.
    #[must_use]
    pub fn has_pending_output(&self, now: Timestamp) -> bool {
        !self.induction_replies.is_empty()
            || !self.ready.is_empty()
            || !self.group_ready.is_empty()
            || self.deadlines.has_due(now)
            || self.group_deadlines.has_due(now)
            || self.backup_replay_deadlines.has_due(now)
    }

    /// Whether any event-ready direct peer or bonded-group leg remains.
    #[must_use]
    pub fn has_pending_events(&self) -> bool {
        !self.event_ready.is_empty() || !self.group_event_ready.is_empty()
    }

    /// Microseconds until the earliest direct peer's idle-timeout
    /// deadline, for sizing a runtime's poll timeout -- the idle-pruning
    /// counterpart to [`Self::time_until_next_deadline`]. Bonded groups
    /// have no idle concept yet (see [`Self::prune_idle_bounded`]'s doc
    /// comment).
    #[must_use]
    pub fn time_until_idle_deadline(
        &mut self,
        now: Timestamp,
        idle_timeout: Duration,
        default_us: u64,
    ) -> u64 {
        let Some(deadline) = self.idle_deadlines.earliest() else {
            return default_us;
        };
        let cutoff_micros = deadline
            .as_micros()
            .saturating_add(duration_micros_saturating(idle_timeout));
        cutoff_micros
            .saturating_sub(now.as_micros())
            .min(default_us)
    }

    /// Mark a peer whose protocol state was changed as ready for the
    /// next indexed maintenance pass.
    pub fn mark_ready_physical(&mut self, peer: PhysicalPeerKey) {
        self.reconcile_established(peer);
        if let Some(slot_idx) = self.slot_index_for_key(&peer) {
            if let Some(slot_id) = self.slots.mark_ready(slot_idx) {
                self.ready.push_back(slot_id);
            }
            if let Some(slot_id) = self.slots.mark_event_ready(slot_idx) {
                self.event_ready.push_back(slot_id);
            }
        }
    }

    /// Mark the sole ordinary peer at `peer` ready. Applications using a
    /// shared four-tuple should use [`LogicalPeerMut`] instead; an address
    /// alone does not distinguish multiple physical SRT legs.
    pub fn mark_ready(&mut self, peer: std::net::SocketAddr) {
        if let Some(physical) = self.physical_for_address(peer) {
            self.mark_ready_physical(physical);
        }
    }

    /// Microseconds until any tracked peer's next timer deadline (T05:
    /// the true minimum across direct peers *and* bonded-group legs --
    /// not "the group minimum, falling back to the peer minimum only if
    /// the group has no deadline at all", which silently ignored an
    /// earlier direct-peer deadline whenever the group had any deadline).
    pub fn time_until_next_deadline(&mut self, now: Timestamp, default_us: u64) -> u64 {
        self.last_now = now;
        let peer_deadline = self.deadlines.earliest();
        // These indexes are exact indexed heaps kept in sync with every
        // peer's and leg's own timers, so these are O(1) root reads: no
        // stale-head cleanup and no O(groups × legs) scan, whatever the
        // population (Opus review finding 6; F05).
        let group_deadline = self.group_deadlines.earliest();
        let replay_deadline = self.backup_replay_deadlines.earliest();
        [peer_deadline, group_deadline, replay_deadline]
            .into_iter()
            .flatten()
            .min()
            .map_or(default_us, |deadline| deadline.saturating_sub(now))
    }

    /// Drain logical ingress events for production consumers.
    pub fn poll_events(&mut self, out: &mut Vec<AdmissionEvent>) {
        let _ = self.poll_events_bounded(OutputDrainBudget::default().max_actions, out);
    }

    /// Bounded counterpart to [`Self::poll_events`] (finding 3): drains at
    /// most `max_events` direct-peer and bonded-group-leg events instead
    /// of the old unconditional full-table/full-group scan. Returns
    /// whether another event-ready peer or group remains queued, mirroring
    /// [`crate::CallerTable::poll_events_bounded`]. A zero limit is a
    /// useful probe and consumes nothing.
    pub fn poll_events_bounded(
        &mut self,
        max_events: usize,
        out: &mut Vec<AdmissionEvent>,
    ) -> bool {
        out.clear();
        if max_events == 0 {
            return self.has_pending_events();
        }
        let direct_visits = self.drain_direct_events_bounded(max_events, out);
        if out.len() < max_events && direct_visits < max_events {
            self.drain_group_events_bounded(max_events, max_events - direct_visits, out);
        }
        self.has_pending_events()
    }

    fn drain_direct_events_bounded(
        &mut self,
        max_events: usize,
        out: &mut Vec<AdmissionEvent>,
    ) -> usize {
        let mut visits = 0;
        while visits < max_events && out.len() < max_events {
            let Some(slot_id) = self.event_ready.pop_front() else {
                break;
            };
            visits += 1;
            let slot_idx = slot_id.slot_idx as usize;
            if !self.slots.clear_event_ready_if_generation_matches(slot_id) {
                continue;
            }
            let hit_budget = {
                let Some(slot) = self.slots.get_by_slot_mut(slot_idx) else {
                    continue;
                };
                let peer_addr = slot.address;
                let Some(entry) = slot.value.direct_mut() else {
                    continue;
                };
                while out.len() < max_events {
                    let Some(event) = entry.conn.poll_event() else {
                        break;
                    };
                    entry.apply_event(&event);
                    out.push(AdmissionEvent {
                        representative_peer: peer_addr,
                        logical_peer: entry.logical_peer,
                        event,
                    });
                }
                out.len() >= max_events
            };
            // There is no protocol-side event-count accessor: an exact
            // fill with no remaining event is cleared by the next cheap
            // probe (see `CallerTable::poll_events_bounded`'s identical
            // reasoning).
            if hit_budget && let Some(id) = self.slots.mark_event_ready(slot_idx) {
                self.event_ready.push_back(id);
            }
        }
        visits
    }

    fn drain_group_events_bounded(
        &mut self,
        max_events: usize,
        max_visits: usize,
        out: &mut Vec<AdmissionEvent>,
    ) {
        let last_now = self.last_now;
        let mut visits = 0;
        let mut group_work = 0;
        while visits < max_visits && out.len() < max_events {
            let Some(token) = self.group_event_ready.pop_front() else {
                break;
            };
            visits += 1;
            self.group_event_ready_queued.remove(&token);
            let Some(group) = self.groups.get_mut(&token.key) else {
                continue;
            };
            if group.generation != token.generation {
                continue;
            }
            drain_group_protocol_events_bounded(
                group,
                last_now,
                max_events,
                max_visits,
                &mut group_work,
                out,
            );
            let terminal_work = group_has_event_continuation(group);
            if mark_group_member_output_ready(group) {
                self.enqueue_group_ready(token.clone());
            }
            if out.len() >= max_events || group_work >= max_visits || terminal_work {
                self.enqueue_group_event_ready(token);
            }
            if group_work >= max_visits {
                break;
            }
        }
    }

    /// Drain protocol events into the legacy benchmark bookkeeping.
    ///
    /// Returns, in `newly_connected`, the peers whose *first* `Connected`
    /// fired on this tick -- the moment a promotion decision is due.
    /// `stream_len` sets each one's stream deadline from now.
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn drain_events(
        &mut self,
        stream_len: Duration,
        newly_connected: &mut Vec<NewlyConnectedPeer>,
    ) {
        self.drain_events_observed(stream_len, newly_connected, |_| {});
    }

    /// [`Self::drain_events`] with an observer for every drained
    /// [`AdmissionEvent`], so a benchmark can classify each delivered payload
    /// against its own logical peer without the transport knowing about
    /// benchmark diagnostics.
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn drain_events_observed(
        &mut self,
        stream_len: Duration,
        newly_connected: &mut Vec<NewlyConnectedPeer>,
        mut observe: impl FnMut(&AdmissionEvent),
    ) {
        newly_connected.clear();
        let mut events = Vec::new();
        self.poll_events(&mut events);
        let deadline = Instant::now() + stream_len;
        for admission_event in &events {
            observe(admission_event);
        }
        for admission_event in events {
            let peer = admission_event.representative_peer;
            let connected = matches!(&admission_event.event, ConnectionEvent::Connected);
            match self
                .logical_peers
                .get(&admission_event.logical_peer)
                .cloned()
            {
                Some(LogicalPeerTarget::Direct(physical)) => {
                    // `poll_events` (above) already applied this event to
                    // `entry` via `apply_event`, including any `connected`
                    // flip -- checking `stream_deadline.is_none()` here
                    // reproduces exactly the "first-ever Connected" signal
                    // `apply_event`'s own return value used to give,
                    // without applying the event a second time.
                    if let Some(entry) = self.get_peer_mut(&physical)
                        && connected
                        && entry.stream_deadline.is_none()
                    {
                        entry.stream_deadline = Some(deadline);
                        newly_connected.push(NewlyConnectedPeer {
                            logical_peer: admission_event.logical_peer,
                            representative_peer: peer,
                        });
                    }
                }
                Some(LogicalPeerTarget::Group(key)) => {
                    if let Some(group) = self.groups.get_mut(&key)
                        && connected
                        && group.stream_deadline.is_none()
                    {
                        group.stream_deadline = Some(deadline);
                        newly_connected.push(NewlyConnectedPeer {
                            logical_peer: admission_event.logical_peer,
                            representative_peer: peer,
                        });
                    }
                }
                None => {}
            }
        }
        // A group can become connected while its member event is drained by
        // an earlier maintenance pass. Keep the stream clock tied to the
        // persistent logical state as well as to this pass's event batch, so
        // that case cannot leave a completed bonded stream waiting for the
        // handshake deadline.
        for group in self.groups.values_mut() {
            if group.connected && group.stream_deadline.is_none() {
                group.stream_deadline = Some(deadline);
                newly_connected.push(NewlyConnectedPeer {
                    logical_peer: group.logical_peer,
                    representative_peer: group.representative_peer,
                });
            }
        }
    }

    /// Bench-side reverse lookup from a bonded group's logical key to the
    /// [`LogicalPeerId`] its events carry, so collected rows can be matched to
    /// per-peer diagnostic state.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub fn logical_peer_id_for_group_key(
        &self,
        key: &srt_lifecycle::LogicalGroupKey,
    ) -> Option<LogicalPeerId> {
        self.groups.get(key).map(|group| group.logical_peer)
    }

    /// Return the steady-state view for either an ordinary connection or an
    /// opted-in bonded group. New consumers should retain this identity from
    /// [`AdmissionEvent::logical_peer`] rather than using a bonded group's
    /// representative socket address as a session key.
    #[must_use]
    pub fn logical_peer(&self, id: &LogicalPeerId) -> Option<LogicalPeer<'_>> {
        match self.logical_peers.get(id)? {
            LogicalPeerTarget::Direct(peer) if self.get_peer(peer).is_some() => Some(LogicalPeer {
                table: self,
                id: *id,
            }),
            LogicalPeerTarget::Group(key) if self.groups.contains_key(key) => Some(LogicalPeer {
                table: self,
                id: *id,
            }),
            LogicalPeerTarget::Direct(_) | LogicalPeerTarget::Group(_) => None,
        }
    }

    /// Return the mutable steady-state view for either an ordinary connection
    /// or an opted-in bonded group.
    pub fn logical_peer_mut(&mut self, id: &LogicalPeerId) -> Option<LogicalPeerMut<'_>> {
        self.logical_peer(id)?;
        Some(LogicalPeerMut {
            table: self,
            id: *id,
        })
    }

    /// Atomically retire one logical stream. For a bonded publisher this
    /// removes every physical leg; a late datagram for any returned Socket ID
    /// is ignored and can never recreate the retired group.
    pub fn remove(&mut self, id: LogicalPeerId) -> Option<RemovedLogicalPeer> {
        match self.logical_peers.get(&id).cloned()? {
            LogicalPeerTarget::Direct(peer) => self.remove_direct(peer).map(|entry| {
                RemovedLogicalPeer::Direct(Box::new(RemovedPeerLeg {
                    peer: peer.address,
                    connection: entry.conn,
                }))
            }),
            LogicalPeerTarget::Group(key) => self.remove_group(key),
        }
    }

    /// Unroute one logical peer immediately. Keep its admission and window-memory
    /// credit until `reclaim_retired` finishes releasing the retained storage.
    pub fn retire(&mut self, id: LogicalPeerId) -> bool {
        let Some(target) = self.logical_peers.get(&id).cloned() else {
            return false;
        };
        match target {
            LogicalPeerTarget::Direct(peer) => {
                let Some(entry) = self.remove_direct(peer) else {
                    return false;
                };
                let bytes = if entry.admission_established {
                    entry.conn.window_memory_bound_bytes()
                } else {
                    0
                };
                self.retired_protocols
                    .push_direct(entry.conn, entry.admission_established, bytes);
            }
            LogicalPeerTarget::Group(key) => {
                let Some(group) = self.detach_group(key) else {
                    return false;
                };
                let members = group.group.members();
                let bytes = members
                    .iter()
                    .map(|member| member.connection().window_memory_bound_bytes())
                    .sum();
                let count = members.len();
                self.retired_protocols
                    .push_group(group.group, count, 0, bytes);
            }
        }
        true
    }

    pub fn reclaim_retired(&mut self, max_actions: usize) -> usize {
        self.retired_protocols.reclaim(max_actions)
    }

    #[must_use]
    pub fn retirements_pending(&self) -> usize {
        self.retired_protocols.sessions()
    }

    /// Benchmark-only physical extraction for the legacy reuseport promotion
    /// experiment. Production integrations use [`Self::remove`] with a
    /// [`LogicalPeerId`].
    #[cfg(feature = "bench-internals")]
    pub fn remove_direct_for_bench(&mut self, peer: std::net::SocketAddr) -> Option<AdmissionPeer> {
        self.physical_for_address(peer)
            .and_then(|physical| self.remove_direct(physical))
    }

    /// Benchmark-only direct-peer iterator for the legacy reuseport
    /// promotion experiment. It is deliberately absent from production builds.
    #[cfg(feature = "bench-internals")]
    pub fn iter_direct_for_bench(
        &mut self,
    ) -> impl Iterator<Item = (&std::net::SocketAddr, &mut AdmissionPeer)> {
        self.slots
            .iter_direct_mut()
            .filter_map(|(addr, target)| target.direct_mut().map(|entry| (addr, entry)))
    }

    /// Benchmark-only direct peer inspection for the legacy reuseport
    /// promotion experiment. It is deliberately absent from production builds.
    #[cfg(feature = "bench-internals")]
    pub fn direct_for_bench(&self, peer: std::net::SocketAddr) -> Option<&AdmissionPeer> {
        self.physical_for_address(peer)
            .and_then(|physical| self.get_peer(&physical))
    }

    /// Benchmark-only access to `admits_from_private_socket` for a
    /// single-member layout, the gate every datagram from a promoted
    /// connected socket passes.
    #[cfg(feature = "bench-internals")]
    pub fn admits_from_private_socket_for_bench(
        &self,
        peer: std::net::SocketAddr,
        data: &[u8],
    ) -> bool {
        self.admits_from_private_socket(peer, data, 0, 1)
    }

    /// Mutable twin of [`Self::direct_for_bench`]: ACK/NAK a StayOnListener
    /// peer mid-admission drain without waiting for the full peer sweep.
    ///
    /// Looks up by destination socket id from `data` (O(1) slot index), not
    /// by scanning every peer address. Address-only lookup is wrong under
    /// shared UDP tuples and turns each receive into packet×peer work.
    #[cfg(feature = "bench-internals")]
    pub fn direct_mut_for_bench(
        &mut self,
        peer: std::net::SocketAddr,
        data: &[u8],
    ) -> Option<&mut AdmissionPeer> {
        let destination_socket_id = srt_proto::wire::peek_destination_socket_id(data).ok()?;
        let physical = self.physical_for_datagram(peer, destination_socket_id)?;
        self.get_peer_mut(&physical)
    }

    fn retire_physical(&mut self, peer: PhysicalPeerKey) -> bool {
        let Some(slot_idx) = self.slot_index_for_key(&peer) else {
            return false;
        };
        let slot = self
            .slots
            .get_by_slot(slot_idx)
            .expect("physical slot retained");
        let logical = if let Some(entry) = slot.value.direct() {
            entry.logical_peer
        } else if let Some(handle) = slot.value.group_leg() {
            let Some(group) = self.groups.get(&handle.key) else {
                return false;
            };
            group.logical_peer
        } else {
            return false;
        };
        self.retire(logical)
    }

    #[cfg(test)]
    fn remove_physical(&mut self, peer: PhysicalPeerKey) -> Option<AdmissionPeer> {
        let slot_idx = self.slot_index_for_key(&peer)?;
        let is_group_leg = self
            .slots
            .get_by_slot(slot_idx)
            .is_some_and(|s| matches!(s.value, PeerSlotTarget::GroupLeg(_)));
        if is_group_leg {
            let handle = self
                .slots
                .get_by_slot(slot_idx)
                .and_then(|s| s.value.group_leg())
                .cloned()?;
            let _ = self.remove_group(handle.key)?;
            return None;
        }
        self.remove_direct(peer)
    }

    fn remove_direct(&mut self, peer: PhysicalPeerKey) -> Option<AdmissionPeer> {
        self.detach_direct(peer, false)
    }

    /// Remove one direct peer. `relocating`: the session continues on
    /// another member, so its slot is lent rather than freed, its receiver
    /// totals stay with it, and it stays in the layout router.
    fn detach_direct(&mut self, peer: PhysicalPeerKey, relocating: bool) -> Option<AdmissionPeer> {
        let slot_idx = self.slot_index_for_key(&peer)?;
        // A retired peer takes its undrained failure record with it, so the
        // index entry must go too: otherwise churn (fault, retire, repeat)
        // accumulates keys for peers that no longer exist. The key is exact
        // (slot and current generation), so this is one keyed removal, not
        // a pass over every other peer's record.
        self.protocol_failure_index
            .remove(&PeerFailureKey::Direct(PeerSlotId {
                slot_idx: slot_idx as u32,
                generation: self.slots.slot_generation(slot_idx),
            }));
        self.purge_physical_indexes(peer);
        let slot = if relocating {
            self.slots.lend_by_slot(slot_idx)?
        } else {
            self.slots.remove_by_slot(slot_idx)?
        };
        let entry = match slot.value {
            PeerSlotTarget::Direct(entry) => entry,
            PeerSlotTarget::GroupLeg(_) | PeerSlotTarget::Detached => return None,
        };
        if !relocating {
            // Sample the retiring connection before it is handed back to the
            // application: after this function returns, the table no longer
            // owns it, and a later snapshot must still carry its
            // loss/duplicate totals.
            self.add_receiver_totals(&entry.conn);
            let routed = entry.conn.peer_group_extension().is_some();
            self.note_slot_freed(slot_idx, peer.address, routed);
        }
        if !relocating {
            self.trace_retired_logical(entry.logical_peer);
        }
        self.logical_peers.remove(&entry.logical_peer);
        if entry.admission_established {
            self.established_peers = self.established_peers.saturating_sub(1);
            let window_bytes = entry.conn.window_memory_bound_bytes();
            debug_assert!(
                self.window_memory_bytes >= window_bytes,
                "established peer charged"
            );
            self.window_memory_bytes = self.window_memory_bytes.saturating_sub(window_bytes);
        } else {
            self.half_open_peers = self.half_open_peers.saturating_sub(1);
        }
        self.decrement_source_count(peer.address.ip());
        Some(entry)
    }

    fn detach_group(&mut self, key: srt_lifecycle::LogicalGroupKey) -> Option<InboundGroup> {
        let group = self.groups.remove(&key)?;
        self.trace_retired_logical(group.logical_peer);
        self.logical_peers.remove(&group.logical_peer);
        let token = GroupReadyKey {
            key,
            generation: group.generation,
        };
        self.backup_replay_deadlines.remove(&token);
        for (member_id, leg) in &group.legs {
            // Purge each leg's failure record with the group itself, by its
            // exact key; see `detach_direct`.
            self.protocol_failure_index.remove(&PeerFailureKey::Group {
                key: token.clone(),
                member: *member_id,
            });
            self.group_deadlines.remove(&GroupDeadlineKey {
                group: token.clone(),
                member_id: *member_id,
            });
            let connection = group
                .group
                .member(*member_id)
                .expect("group I/O legs are built with matching members")
                .connection();
            // Sample each leg before it is handed back to the application; see
            // `remove_direct`.
            self.add_receiver_totals(connection);
            if let Some(slot_idx) = self.slot_index_for_key(&leg.physical) {
                self.purge_physical_indexes(leg.physical);
                self.slots.remove_by_slot(slot_idx);
                self.note_slot_freed(slot_idx, leg.physical.address, true);
                self.established_peers = self.established_peers.saturating_sub(1);
                let window_bytes = connection.window_memory_bound_bytes();
                debug_assert!(
                    self.window_memory_bytes >= window_bytes,
                    "group leg charged"
                );
                self.window_memory_bytes = self.window_memory_bytes.saturating_sub(window_bytes);
                self.decrement_source_count(leg.physical.address.ip());
            }
        }
        Some(group)
    }

    fn remove_group(&mut self, key: srt_lifecycle::LogicalGroupKey) -> Option<RemovedLogicalPeer> {
        let mut group = self.detach_group(key)?;
        let removed = std::mem::take(&mut group.legs)
            .into_iter()
            .map(|(member_id, leg)| RemovedPeerLeg {
                peer: leg.physical.address,
                connection: group
                    .group
                    .remove_member_connection(member_id)
                    .expect("group I/O legs are built with matching members"),
            })
            .collect();
        Some(RemovedLogicalPeer::Group(removed))
    }

    /// Fold one relinquished connection's SRT receiver counters into this
    /// table's retired ledger. Called on every retirement path, before the
    /// connection leaves the table. Reads the protocol's scalar counters,
    /// not its buffer-walking statistics, so a retirement costs the same
    /// whatever the connection's receive window holds.
    fn add_receiver_totals(&mut self, connection: &SrtConnection) {
        self.retired_rcv
            .observe_counters(connection.receiver_loss_counters());
    }

    /// SRT-level receive totals across this table: the retired ledger plus a
    /// walk of every live logical peer -- each direct peer's connection and
    /// every member of every bonded group.
    ///
    /// Costs O(live peers) plus one buffer pass per sampled connection (the
    /// protocol's own snapshot walks each receive buffer, up to its capacity).
    /// Sized for end-of-run and low-cadence snapshots only. Never call it from
    /// a per-visit path: a population scan per service visit is exactly the
    /// cost this table's ready and deadline indexes exist to avoid.
    #[must_use]
    pub fn receiver_totals(&self) -> RcvTotals {
        let mut totals = self.retired_rcv;
        for slot in self.slots.iter() {
            if let Some(peer) = slot.value.direct() {
                totals.observe(peer.conn.receiver_stats().as_ref());
            }
        }
        for group in self.groups.values() {
            for member in group.group.members() {
                totals.observe(member.connection().receiver_stats().as_ref());
            }
        }
        totals
    }

    fn decrement_source_count(&mut self, ip: std::net::IpAddr) {
        if let HashEntry::Occupied(mut entry) = self.source_counts.entry(source_key(ip)) {
            let count = entry.get_mut();
            *count = count.saturating_sub(1);
            if *count == 0 {
                entry.remove();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, peer: &std::net::SocketAddr) -> bool {
        self.physical_for_address(*peer).is_some()
    }

    /// Test-only: every live logical peer.
    #[cfg(test)]
    pub(crate) fn logical_peer_ids_for_test(&self) -> Vec<LogicalPeerId> {
        self.logical_peers.keys().copied().collect()
    }

    /// Test-only: assert the route indexes answer, for every occupied slot's
    /// address, caller socket ID and cookie, exactly what the ascending
    /// arena walk they replaced found.
    #[cfg(test)]
    pub(crate) fn assert_routes_match_arena_walk(&self) {
        let caller_of =
            |slot: &crate::dense_slot_arena::SlotRef<'_, PeerSlotTarget>| match slot.value {
                PeerSlotTarget::Direct(entry) => Some(entry.conn.peer_socket_id()),
                PeerSlotTarget::GroupLeg(handle) => self
                    .groups
                    .get(&handle.key)
                    .and_then(|group| group.group.member(handle.member_id))
                    .map(|member| member.connection().peer_socket_id()),
                PeerSlotTarget::Detached => None,
            };
        let cookie_of = |slot: &crate::dense_slot_arena::SlotRef<'_, PeerSlotTarget>| {
            slot.value.direct().map(|entry| entry.conn.syn_cookie())
        };
        let walk =
            |matches: &dyn Fn(&crate::dense_slot_arena::SlotRef<'_, PeerSlotTarget>) -> bool| {
                self.slots
                    .iter()
                    .filter(|slot| matches(slot))
                    .map(|slot| self.slots.slot_index_for_socket_id(slot.socket_id) as u32)
                    .collect::<Vec<_>>()
            };
        let callers = self.slots.iter().filter(|slot| caller_of(slot).is_some());
        let cookies = self.slots.iter().filter(|slot| cookie_of(slot).is_some());
        assert_eq!(
            self.routes.sizes(),
            (self.slots.len(), callers.count(), cookies.count()),
            "one entry per occupied slot and key"
        );
        for slot in self.slots.iter() {
            let address = slot.address;
            let at = walk(&|other| other.address == address);
            assert_eq!(self.routes.first_at(address), at.first().copied());
            let caller = caller_of(&slot).unwrap_or(0);
            for probe in [caller, caller.wrapping_add(1)] {
                let found =
                    walk(&|other| other.address == address && caller_of(other) == Some(probe));
                assert_eq!(
                    self.routes.first_for_caller(address, probe),
                    found.first().copied(),
                    "caller {probe:#x} at {address}"
                );
            }
            let cookie = cookie_of(&slot).unwrap_or(0);
            for probe in [cookie, cookie.wrapping_add(1)] {
                let found =
                    walk(&|other| other.address == address && cookie_of(other) == Some(probe));
                assert_eq!(
                    self.routes.first_for_cookie(address, probe),
                    found.first().copied(),
                    "cookie {probe:#x} at {address}"
                );
            }
        }
    }

    /// Test-only: the arena slot index holding a direct peer's address.
    #[cfg(test)]
    pub(crate) fn peer_slot_index_for_test(&self, peer: std::net::SocketAddr) -> Option<usize> {
        let physical = self.physical_for_address(peer)?;
        self.slots
            .slot_index_for_socket_id(physical.local_socket_id)
            .into()
    }

    /// Test-only: mutable access to one direct peer by slot index.
    #[cfg(test)]
    pub(crate) fn direct_peer_mut_for_test(
        &mut self,
        slot_idx: usize,
    ) -> Option<&mut AdmissionPeer> {
        self.slots
            .get_by_slot_mut(slot_idx)
            .and_then(|slot| slot.value.direct_mut())
    }

    #[cfg(test)]
    pub(crate) fn get(&self, peer: &std::net::SocketAddr) -> Option<&AdmissionPeer> {
        self.physical_for_address(*peer)
            .and_then(|physical| self.get_peer(&physical))
    }

    #[cfg(test)]
    pub(crate) fn all_group_streams_have_deadlines(&self) -> bool {
        self.groups
            .values()
            .all(|group| group.stream_deadline.is_some())
    }

    fn purge_physical_indexes(&mut self, peer: PhysicalPeerKey) {
        self.half_open_deadlines.remove(&peer);
        self.idle_deadlines.remove(&peer);
        if let Some(slot_idx) = self.slot_index_for_key(&peer) {
            self.routes.sync(slot_idx as u32, None);
            self.deadlines.remove(slot_idx);
            self.slots.clear_ready(slot_idx);
            self.slots.clear_event_ready(slot_idx);
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    #[must_use]
    pub fn half_open_count(&self) -> usize {
        self.half_open_peers
    }

    #[must_use]
    pub fn established_count(&self) -> usize {
        self.established_peers
    }

    /// Window memory reserved by established peers
    /// ([`PeerTableConfig::max_window_memory_bytes`]).
    #[must_use]
    pub fn reserved_window_memory_bytes(&self) -> u64 {
        self.window_memory_bytes + self.retired_protocols.window_bytes
    }

    /// Snapshot every active bonded ingress with both logical delivery and
    /// per-leg wire telemetry. Ordinary unbonded peers are intentionally not
    /// included: their existing admission-state stats retain the normal
    /// single-connection meaning.
    #[must_use]
    pub fn bonded_stats(&self) -> Vec<InboundGroupStats> {
        self.groups
            .iter()
            .map(|(key, group)| InboundGroupStats {
                key: key.clone(),
                ever_connected: group.ever_connected,
                torn_down: group.torn_down,
                connection: group_connection_stats(
                    &group.group,
                    GroupLogicalCounters {
                        payloads_sent: group.logical_payloads_sent,
                        payload_bytes_sent: group.logical_payload_bytes_sent,
                        payloads_received: group.logical_payloads_received,
                        payload_bytes_received: group.logical_payload_bytes_received,
                    },
                    |member_id| {
                        let peer_addr = group.legs.get(&member_id).map(|leg| leg.physical.address);
                        (None, peer_addr)
                    },
                ),
            })
            .collect()
    }

    /// Peers charged to `ip`'s source: its address for IPv4, its /64 for
    /// IPv6 (see [`PeerTableConfig::max_peers_per_ip`]).
    #[must_use]
    pub fn peers_for_ip(&self, ip: std::net::IpAddr) -> usize {
        self.source_counts
            .get(&source_key(ip))
            .copied()
            .unwrap_or_default()
    }

    fn reconcile_established(&mut self, peer: PhysicalPeerKey) {
        let established_bytes = self.get_peer_mut(&peer).and_then(|entry| {
            if !entry.admission_established
                && entry.conn.state() == srt_proto::ConnectionState::Connected
            {
                entry.admission_established = true;
                Some(entry.conn.window_memory_bound_bytes())
            } else {
                None
            }
        });
        if let Some(window_bytes) = established_bytes {
            self.half_open_peers = self.half_open_peers.saturating_sub(1);
            self.established_peers += 1;
            self.window_memory_bytes += window_bytes;
            self.half_open_deadlines.remove(&peer);
        }
        self.index_idle_peer(peer);
    }

    /// Whether every tracked peer is done, so the benchmark acceptor can stop.
    /// Vacuously true when empty, so an acceptor that never admitted
    /// anything still exits once its connect window closes.
    #[must_use]
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn all_terminal(
        &self,
        now: Instant,
        connect_deadline: Instant,
        idle_grace: Duration,
    ) -> bool {
        self.slots
            .iter()
            .filter_map(|slot| slot.value.direct())
            .all(|p| {
                srt_lifecycle::is_terminal(
                    p.connected,
                    p.stream_deadline,
                    p.last_data_at,
                    now,
                    connect_deadline,
                    idle_grace,
                )
            })
            && self.groups.values().all(|group| {
                srt_lifecycle::is_terminal(
                    group.connected,
                    group.stream_deadline,
                    group.last_data_at,
                    now,
                    connect_deadline,
                    idle_grace,
                )
            })
    }

    /// Number of application-visible streams with at least one live SRT leg.
    /// A bonded group contributes one even when several member connections
    /// are established on the same UDP tuple.
    #[must_use]
    pub fn logical_connected_count(&self) -> usize {
        let direct = self
            .slots
            .iter()
            .filter_map(|slot| slot.value.direct())
            .filter(|entry| entry.conn.state() == srt_proto::ConnectionState::Connected)
            .count();
        let groups = self
            .groups
            .values()
            .filter(|group| {
                group.group.members().iter().any(|member| {
                    member.connection().state() == srt_proto::ConnectionState::Connected
                })
            })
            .count();
        direct + groups
    }

    /// Number of logical streams that have completed their initial SRT
    /// handshake, even if an orderly close has already begun. Reflects
    /// `poll_events`-driven state (A01): correct for a production consumer
    /// that never calls the legacy bench `drain_events`.
    #[must_use]
    pub fn logical_started_count(&self) -> usize {
        let direct = self
            .slots
            .iter()
            .filter_map(|slot| slot.value.direct())
            .filter(|entry| entry.ever_connected)
            .count();
        let groups = self
            .groups
            .values()
            .filter(|group| group.ever_connected)
            .count();
        direct + groups
    }
}

#[cfg(feature = "bench-internals")]
impl IntoIterator for PeerTable {
    type Item = (std::net::SocketAddr, AdmissionPeer);
    type IntoIter = std::vec::IntoIter<Self::Item>;

    fn into_iter(self) -> Self::IntoIter {
        self.slots
            .into_occupied()
            .filter_map(|slot| match slot.value {
                PeerSlotTarget::Direct(peer) => Some((slot.address, peer)),
                PeerSlotTarget::GroupLeg(_) | PeerSlotTarget::Detached => None,
            })
            .collect::<Vec<_>>()
            .into_iter()
    }
}

/// Per-peer entropy for the upper bits of a SYN cookie, so cookies differ
/// per connection instead of being one constant per worker.
/// Is this datagram a CONTROL packet?
///
/// SRT's first header word carries the packet type in its top bit: 1 for
/// CONTROL, 0 for DATA (`PacketType::from_first_word`). Only a CONTROL
/// packet can be a handshake, so this is the cheap pre-filter that keeps a
/// full decode off the DATA path. A datagram too short to hold a header is
/// not a handshake either.
fn is_control_datagram(data: &[u8]) -> bool {
    data.first().is_some_and(|byte| byte & 0x80 != 0)
}

/// Is this datagram a HANDSHAKE control packet? The control type is the 15
/// bits after the CONTROL bit, and HANDSHAKE is type 0, so this rejects ACK,
/// NAK and the other control traffic without decoding it.
fn is_handshake_datagram(data: &[u8]) -> bool {
    data.get(..2) == Some(&[0x80, 0x00][..])
}

fn duration_micros_saturating(timeout: Duration) -> u64 {
    u64::try_from(timeout.as_micros()).unwrap_or(u64::MAX)
}

fn drain_group_protocol_events_bounded(
    group: &mut InboundGroup,
    now: Timestamp,
    max_events: usize,
    max_work: usize,
    group_work: &mut usize,
    out: &mut Vec<AdmissionEvent>,
) {
    while out.len() < max_events && *group_work < max_work {
        let Some(event) = group.group.poll_event(now) else {
            finish_group_terminal(group, out);
            break;
        };
        *group_work += 1;
        apply_group_event(group, event, out);
    }
}

fn group_has_event_continuation(group: &InboundGroup) -> bool {
    group.group.has_receive_continuation()
        || group.group.members().iter().any(|member| {
            member.connection().state() == srt_proto::ConnectionState::Disconnected
                && !group
                    .legs
                    .get(&member.id())
                    .expect("known group leg")
                    .terminal
        })
        || (group.group.has_pending_data()
            && group.group.members().iter().all(|member| {
                member.connection().state() == srt_proto::ConnectionState::Disconnected
            }))
}

fn mark_group_member_output_ready(group: &mut InboundGroup) -> bool {
    // Releasing group reservations can queue an urgent ACK. Schedule
    // that output without manufacturing a fresh event-ready marker.
    for member in group.group.members() {
        if member.connection().peek_output().is_some()
            && group.ready_legs_queued.insert(member.id())
        {
            group.ready_legs.push_back(member.id());
        }
    }
    !group.ready_legs.is_empty()
}

/// Apply one bonded-group protocol event to its group's bookkeeping,
/// pushing the resulting application-visible event (if any) into `out` --
/// split out of [`PeerTable::drain_group_events_bounded`]'s own loop body
/// to keep it a plain "pop, apply, repeat" dispatcher.
fn apply_group_event(
    group: &mut InboundGroup,
    event: srt_proto::GroupEvent,
    out: &mut Vec<AdmissionEvent>,
) {
    match event {
        srt_proto::GroupEvent::MemberConnected { .. } => {
            if !group.ever_connected {
                group.connected = true;
                group.ever_connected = true;
                out.push(AdmissionEvent {
                    representative_peer: group.representative_peer,
                    logical_peer: group.logical_peer,
                    event: ConnectionEvent::Connected,
                });
            }
        }
        srt_proto::GroupEvent::DataReceived(packet) => {
            group.logical_payloads_received = group.logical_payloads_received.saturating_add(1);
            group.data_events = group.data_events.saturating_add(1);
            group.last_data_at = Instant::now();
            group.logical_payload_bytes_received = group
                .logical_payload_bytes_received
                .saturating_add(packet.payload.len() as u64);
            out.push(AdmissionEvent {
                representative_peer: group.representative_peer,
                logical_peer: group.logical_peer,
                event: ConnectionEvent::DataReceived {
                    payload: packet.payload,
                    sequence_number: packet.sequence_number,
                    message_number: packet.message_number,
                    timestamp: packet.timestamp,
                    source_time: packet.source_time,
                    packet_count: packet.packet_count,
                },
            });
        }
        srt_proto::GroupEvent::MemberDisconnected { member_id, reason } => {
            group
                .legs
                .get_mut(&member_id)
                .expect("known group leg")
                .terminal = true;
            group.disconnect_reason = Some(DisconnectReason::from_message(&reason));
        }
        srt_proto::GroupEvent::MemberError { error, .. } => {
            group.disconnect_reason = Some(DisconnectReason::from_message(&error));
        }
    }
}

/// A terminal member cannot stand in for its sibling's unread DATA. Consume
/// every physical terminal event and the deduplicated tail before handing the
/// application its single logical terminal event.
fn finish_group_terminal(group: &mut InboundGroup, out: &mut Vec<AdmissionEvent>) {
    if !group.connected
        || group.group.has_pending_data()
        || !group.legs.values().all(|leg| leg.terminal)
        || !group
            .group
            .members()
            .iter()
            .all(|member| member.connection().state() == srt_proto::ConnectionState::Disconnected)
    {
        return;
    }
    let Some(reason) = group.disconnect_reason.take() else {
        return;
    };
    group.connected = false;
    group.torn_down |= !is_ordered_close(&reason);
    out.push(AdmissionEvent {
        representative_peer: group.representative_peer,
        logical_peer: group.logical_peer,
        event: ConnectionEvent::Disconnected { reason },
    });
}

/// Whether a bounded output drain may still service another ready peer
/// under `budget` -- shared by [`PeerTable::poll_direct_outbound_bounded`]
/// and its group counterpart.
fn within_output_budget(report: &OutputDrainReport, budget: OutputDrainBudget) -> bool {
    report.actions < budget.max_actions
        && report.packets < budget.max_packets
        && report.bytes < budget.max_bytes
}

/// Whether a completed bounded output drain used up its packet or byte
/// budget (distinct from the action count, which the caller already
/// tracks against `self.ready`/due-remaining state directly).
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    pub(crate) fn induction_packet(socket_id: u32) -> Vec<u8> {
        let packet =
            srt_proto::handshake::HandshakePacket::new_induction_request(socket_id).encode(0, 0);
        let mut bytes = Vec::new();
        packet
            .encode(&mut bytes)
            .expect("packet fits configured datagram bound");
        bytes
    }

    fn default_options() -> AdmissionOptions {
        AdmissionOptions::basic(1, 120, false)
    }

    proptest! {
        #[test]
        fn capacity_limits_never_exceeded(
            max_peers in 2..16usize,
            max_half_open in 1..8usize,
            peer_count in 1..32u16,
        ) {
            let config = PeerTableConfig {
                max_peers,
                max_half_open_peers: max_half_open,
                max_established_peers: max_peers,
                max_peers_per_ip: max_peers,
                half_open_timeout: Duration::from_secs(60),
                ..PeerTableConfig::default()
            };
            let mut table = PeerTable::with_config(config);
            let telemetry = IngressTelemetry::new();
            let options = default_options();

            for i in 0..peer_count {
                let peer = std::net::SocketAddr::from(([10, 0, (i >> 8) as u8, i as u8], 5000));
                let _ = open_half(
                    &mut table,
                    peer,
                    100 + u32::from(i),
                    &options,
                    &telemetry,
                    Timestamp::from_micros(u64::from(i) * 1000),
                );

                let effective_max = config.max_peers.max(1);
                let effective_half_open = config.max_half_open_peers.max(1).min(effective_max);
                prop_assert!(
                    table.len() <= effective_max,
                    "total peers {} > max {}",
                    table.len(),
                    effective_max,
                );
                prop_assert!(
                    table.half_open_count() <= effective_half_open,
                    "half-open {} > max {}",
                    table.half_open_count(),
                    effective_half_open,
                );
            }
        }

        #[test]
        fn per_ip_limit_enforced(
            max_per_ip in 1..4usize,
            attempts in 1..16u16,
        ) {
            let config = PeerTableConfig {
                max_peers: 64,
                max_half_open_peers: 64,
                max_established_peers: 64,
                max_peers_per_ip: max_per_ip,
                half_open_timeout: Duration::from_secs(60),
                ..PeerTableConfig::default()
            };
            let mut table = PeerTable::with_config(config);
            let telemetry = IngressTelemetry::new();
            let options = default_options();

            let mut admitted = 0usize;
            for i in 0..attempts {
                let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 5000 + i));
                let result = open_half(
                    &mut table,
                    peer,
                    200 + u32::from(i),
                    &options,
                    &telemetry,
                    Timestamp::from_micros(u64::from(i) * 1000),
                );
                if !matches!(result, Admit::Dropped(_)) {
                    admitted += 1;
                }
            }
            let effective_limit = max_per_ip.max(1);
            prop_assert!(
                admitted <= effective_limit,
                "admitted {} from one IP > limit {}",
                admitted,
                effective_limit,
            );
        }

        #[test]
        fn many_callers_on_one_udp_tuple_are_distinct_peers(
            n in 1..16u16,
            max_half_open in 1..16usize,
        ) {
            let want = usize::from(n).min(max_half_open);
            let config = PeerTableConfig {
                max_peers: 16,
                max_half_open_peers: max_half_open,
                max_established_peers: 16,
                max_peers_per_ip: 16,
                half_open_timeout: Duration::from_secs(60),
                ..PeerTableConfig::default()
            };
            let mut table = PeerTable::with_config(config);
            let telemetry = IngressTelemetry::new();
            let options = default_options();
            let peer = std::net::SocketAddr::from(([10, 0, 0, 1], 5000));
            let mut admitted = 0usize;
            for i in 0..n {
                let result = open_half(
                    &mut table,
                    peer,
                    100 + u32::from(i),
                    &options,
                    &telemetry,
                    Timestamp::from_micros(u64::from(i) * 1000),
                );
                if !matches!(result, Admit::Dropped(_)) {
                    admitted += 1;
                }
            }
            prop_assert_eq!(admitted, want);
            prop_assert_eq!(table.half_open_count(), want);
        }
    }

    #[test]
    fn two_callers_on_one_udp_tuple_are_two_half_open_peers() {
        let mut table = PeerTable::with_config(PeerTableConfig {
            max_peers: 8,
            max_half_open_peers: 8,
            max_established_peers: 8,
            max_peers_per_ip: 8,
            half_open_timeout: Duration::from_secs(60),
            ..PeerTableConfig::default()
        });
        let telemetry = IngressTelemetry::new();
        let options = default_options();
        let peer = "10.0.0.1:5000".parse().unwrap();

        for socket_id in [1, 2] {
            assert_eq!(
                open_half(
                    &mut table,
                    peer,
                    socket_id,
                    &options,
                    &telemetry,
                    Timestamp::from_micros(u64::from(socket_id)),
                ),
                Admit::Deferred
            );
        }
        assert_eq!(table.half_open_count(), 2);
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn half_open_expiry_holds_slots_until_reclamation() {
        let config = PeerTableConfig {
            max_peers: 4,
            max_half_open_peers: 2,
            max_established_peers: 4,
            max_peers_per_ip: 4,
            half_open_timeout: Duration::from_millis(100),
            ..PeerTableConfig::default()
        };
        let mut table = PeerTable::with_config(config);
        let telemetry = IngressTelemetry::new();
        let options = default_options();

        let peer_a = "10.0.0.1:5000".parse().unwrap();
        let peer_b = "10.0.0.2:5000".parse().unwrap();
        let peer_c = "10.0.0.3:5000".parse().unwrap();

        let start = Timestamp::from_micros(0);
        for (peer, socket_id) in [(peer_a, 1), (peer_b, 2)] {
            assert_eq!(
                open_half(&mut table, peer, socket_id, &options, &telemetry, start),
                Admit::Deferred
            );
        }
        assert_eq!(table.half_open_count(), 2);

        // A CONCLUSION is refused without state, so it can be presented
        // again; each admission prunes at most one expired peer.
        let conclusion = induct(&mut table, peer_c, None, &options, &telemetry, start);
        let conclude = |table: &mut PeerTable, now| {
            table.admit(peer_c, &conclusion, now, &options, 0, 1, &telemetry)
        };
        assert_eq!(
            conclude(&mut table, start),
            Admit::Dropped(AdmissionDropReason::HalfOpenCapacity)
        );

        let later = Timestamp::from_micros(200_000);
        assert_eq!(
            conclude(&mut table, later),
            Admit::Dropped(AdmissionDropReason::HalfOpenCapacity)
        );
        assert_eq!(table.half_open_count(), 1);
        assert_eq!(table.retirements_pending(), 1);
        assert_eq!(table.reclaim_retired(0), 0);
        table.reclaim_retired(64);
        assert_eq!(table.retirements_pending(), 0);
        assert_eq!(
            conclude(&mut table, later),
            Admit::Fed,
            "physical reclamation makes the expired half-open slot reusable"
        );
    }

    /// A fresh caller at `peer`, encrypted with `passphrase` if any, through
    /// INDUCTION; returns its CONCLUSION, not yet fed.
    fn induct(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        passphrase: Option<&str>,
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
        now: Timestamp,
    ) -> Vec<u8> {
        let caller = ConnectionOptions {
            socket_id: u32::from(peer.port()),
            passphrase: passphrase.map(str::to_owned),
            ..ConnectionOptions::default()
        };
        induct_with(table, peer, caller, options, telemetry, now).1
    }

    /// A caller with `caller_options` at `peer` through the stateless
    /// INDUCTION exchange; returns it and its CONCLUSION, not yet fed.
    fn induct_with(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        caller_options: ConnectionOptions,
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
        now: Timestamp,
    ) -> (SrtConnection, Vec<u8>) {
        let mut caller = SrtConnection::new_caller(caller_options);
        caller.connect(now).expect("start caller");
        let induction = next_packet(&mut caller);
        assert_eq!(
            table.admit(peer, &induction, now, options, 0, 1, telemetry),
            Admit::Fed
        );
        let mut outbound = Vec::new();
        table.poll_outbound(now, &mut outbound);
        for (outbound_peer, packet) in outbound {
            if outbound_peer == peer {
                let _ = caller.feed_recv_buf(&packet, now);
            }
        }
        let conclusion = next_packet(&mut caller);
        (caller, conclusion)
    }

    /// The first CONCLUSION of a caller with `socket_id` at `peer`, after
    /// the stateless INDUCTION exchange at `now`; not yet fed.
    pub(crate) fn conclusion_from(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        socket_id: u32,
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
        now: Timestamp,
    ) -> Vec<u8> {
        let caller = ConnectionOptions {
            socket_id,
            ..ConnectionOptions::default()
        };
        induct_with(table, peer, caller, options, telemetry, now).1
    }

    /// [`conclusion_from`], then feed it with policy deferring it; returns
    /// what the table did with the CONCLUSION (`Deferred` leaves a half-open
    /// peer: a CONCLUSION policy lets through establishes the peer at once).
    pub(crate) fn open_half(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        socket_id: u32,
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
        now: Timestamp,
    ) -> Admit {
        let conclusion = conclusion_from(table, peer, socket_id, options, telemetry, now);
        table.admit_with_resolver(peer, &conclusion, now, options, 0, 1, telemetry, |_| {
            AdmissionResolution::Defer
        })
    }

    /// [`induct`], then feed the CONCLUSION; returns what the table did with
    /// it, and the CONCLUSION itself.
    fn conclude_as(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        passphrase: Option<&str>,
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
        now: Timestamp,
    ) -> (Admit, Vec<u8>) {
        let conclusion = induct(table, peer, passphrase, options, telemetry, now);
        let admit = table.admit(peer, &conclusion, now, options, 0, 1, telemetry);
        (admit, conclusion)
    }

    /// `peers` established callers on one table, each through a full
    /// handshake from its own IPv4 address.
    pub(crate) fn established_callers(
        table: &mut PeerTable,
        peers: usize,
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
    ) -> Vec<(std::net::SocketAddr, SrtConnection)> {
        (0..peers)
            .map(|i| {
                let peer = std::net::SocketAddr::from(([10, 1, (i >> 8) as u8, i as u8], 9000));
                let (mut caller, conclusion) =
                    admit_up_to_conclusion(table, peer, 0x100 + i as u32, options, telemetry);
                admit_conclusion(table, peer, &mut caller, &conclusion, options, telemetry);
                (peer, caller)
            })
            .collect()
    }

    /// F05: established DATA refreshes the idle index on every datagram, and
    /// the Owner's report finalization asks for the next idle and protocol
    /// deadline outside any action budget. Neither may cost work that grows
    /// with the peer population: no heap rebuild on the datagram that
    /// crosses a stale-amplification threshold, no stale-head cleanup on the
    /// finalization after churn. Bound: logarithmic per call.
    #[test]
    fn listener_deadline_indexes_do_bounded_work_per_call() {
        let options = AdmissionOptions::basic(0x3335, 0, false);
        let telemetry = IngressTelemetry::new();
        for peers in [64usize, 512, 4_096] {
            let mut table = PeerTable::with_config(PeerTableConfig {
                max_peers: peers,
                max_half_open_peers: peers,
                max_established_peers: peers,
                ..PeerTableConfig::default()
            });
            let mut callers = established_callers(&mut table, peers, &options, &telemetry);
            let limit = 4 * u64::from(peers.ilog2()) + 8;
            let mut worst_datagram = crate::work::WorkCounters::default();
            let mut out = Vec::new();
            for round in 0..8u64 {
                let now = Timestamp::from_micros(10_000 + round * 1_000);
                for (peer, caller) in &mut callers {
                    caller.send(b"refresh", now).expect("caller sends DATA");
                    let datagram = next_packet(caller);
                    let (admit, work) = crate::work::WorkCounters::measure(|| {
                        table.admit(*peer, &datagram, now, &options, 0, 1, &telemetry)
                    });
                    assert_eq!(admit, Admit::Fed);
                    if work.heap_entries_visited + work.heap_entries_cloned
                        > worst_datagram.heap_entries_visited + worst_datagram.heap_entries_cloned
                    {
                        worst_datagram = work;
                    }
                }
                // A service visit reschedules every touched peer's protocol
                // deadline; its own work is budgeted and not measured here.
                table.poll_outbound(now, &mut out);
            }
            // Finalization with a zero service budget: nothing pruned or
            // popped since the churn, then both deadline queries.
            let now = Timestamp::from_micros(20_000);
            let (_, finalize) = crate::work::WorkCounters::measure(|| {
                table.time_until_next_deadline(now, 100_000)
                    + table.time_until_idle_deadline(now, Duration::from_secs(5), 100_000)
            });
            for (what, work) in [("datagram", worst_datagram), ("finalization", finalize)] {
                assert!(
                    work.heap_entries_visited + work.heap_entries_cloned <= limit,
                    "{what} at {peers} peers: {work:?} (limit {limit})"
                );
            }
        }
    }

    /// F06: a handshake that names no slot -- an INDUCTION, a CONCLUSION
    /// from a caller the table holds no peer for, one with a cookie issued
    /// elsewhere -- is answered or refused before any state exists, so any
    /// source can repeat it per datagram. It must not walk the arena's slot
    /// domain: the work is a few index probes whatever the capacity, while
    /// the arena holds one peer.
    #[test]
    fn unknown_handshakes_route_without_walking_the_arena() {
        let telemetry = IngressTelemetry::new();
        let options = default_options();
        let now = Timestamp::from_micros(1_000);
        for max_peers in [64usize, 4_096, MAX_DENSE_SLOTS] {
            let mut table = PeerTable::with_config(PeerTableConfig {
                max_peers,
                max_half_open_peers: max_peers,
                max_established_peers: max_peers,
                max_peers_per_ip: 1,
                half_open_timeout: Duration::from_secs(60),
                ..PeerTableConfig::default()
            });
            let established: std::net::SocketAddr = "10.0.0.1:5000".parse().unwrap();
            let (admit, _) = conclude_as(&mut table, established, None, &options, &telemetry, now);
            assert_eq!(admit, Admit::Fed);

            // An INDUCTION is answered from no state at all.
            let newcomer: std::net::SocketAddr = "10.0.0.1:5001".parse().unwrap();
            let (admit, induction) = crate::work::WorkCounters::measure(|| {
                table.admit(
                    newcomer,
                    &induction_packet(77),
                    now,
                    &options,
                    0,
                    1,
                    &telemetry,
                )
            });
            assert_eq!(admit, Admit::Fed);

            // A verified CONCLUSION from a new caller on the same IP misses
            // every index, then meets the per-source cap.
            let conclusion = induct(&mut table, newcomer, None, &options, &telemetry, now);
            let (admit, capped) = crate::work::WorkCounters::measure(|| {
                table.admit(newcomer, &conclusion, now, &options, 0, 1, &telemetry)
            });
            assert_eq!(admit, Admit::Dropped(AdmissionDropReason::SourceCapacity));

            // A CONCLUSION carrying a cookie issued to another address.
            let stranger: std::net::SocketAddr = "10.0.0.2:6000".parse().unwrap();
            let elsewhere: std::net::SocketAddr = "10.0.0.3:6000".parse().unwrap();
            let conclusion = induct(&mut table, elsewhere, None, &options, &telemetry, now);
            let (admit, forged) = crate::work::WorkCounters::measure(|| {
                table.admit(stranger, &conclusion, now, &options, 0, 1, &telemetry)
            });
            assert_eq!(admit, Admit::Dropped(AdmissionDropReason::InvalidCookie));

            for (what, work) in [
                ("induction", induction),
                ("capped conclusion", capped),
                ("forged conclusion", forged),
            ] {
                assert_eq!(
                    work.arena_slot_probes, 0,
                    "{what} miss at capacity {max_peers}: {work:?}"
                );
                assert!(
                    work.route_index_probes <= 2,
                    "{what} miss at capacity {max_peers}: {work:?}"
                );
            }
        }
    }

    proptest! {
        /// F06: under admission, completion, expiry and retirement churn the
        /// route indexes answer exactly what the arena walk they replace did.
        #[test]
        fn route_indexes_track_the_arena_walk(
            ops in proptest::collection::vec((0..4u8, 0..3u16, 0..4u32), 1..40),
        ) {
            let mut table = PeerTable::with_config(PeerTableConfig {
                max_peers: 64,
                max_half_open_peers: 64,
                max_established_peers: 64,
                max_peers_per_ip: 64,
                half_open_timeout: Duration::from_secs(1),
                ..PeerTableConfig::default()
            });
            let telemetry = IngressTelemetry::new();
            let options = default_options();
            let addresses: Vec<std::net::SocketAddr> = (0..3u16)
                .map(|port| std::net::SocketAddr::from(([10, 0, 0, 1], 7000 + port)))
                .collect();
            let mut now = 1_000u64;
            for (op, port, caller) in ops {
                now += 100_000;
                let at = Timestamp::from_micros(now);
                let peer = addresses[usize::from(port)];
                match op {
                    0 => {
                        let _ = table.admit(peer, &induction_packet(caller), at, &options, 0, 1, &telemetry);
                    }
                    1 => {
                        let mut caller = SrtConnection::new_caller(ConnectionOptions {
                            socket_id: 1 + caller,
                            ..ConnectionOptions::default()
                        });
                        caller.connect(at).expect("start caller");
                        let induction = next_packet(&mut caller);
                        let _ = table.admit(peer, &induction, at, &options, 0, 1, &telemetry);
                        let mut outbound = Vec::new();
                        table.poll_outbound(at, &mut outbound);
                        for (outbound_peer, packet) in outbound {
                            if outbound_peer == peer {
                                let _ = caller.feed_recv_buf(&packet, at);
                            }
                        }
                        while let Ok(Some(output)) = caller.poll_output() {
                            if let ConnectionOutput::SendPacket(conclusion) = output {
                                let _ = table.admit(peer, &conclusion, at, &options, 0, 1, &telemetry);
                                break;
                            }
                        }
                    }
                    2 => {
                        if let Some(id) = table
                            .physical_for_address(peer)
                            .and_then(|physical| table.get_peer(&physical))
                            .map(|entry| entry.logical_peer)
                        {
                            drop(table.remove(id));
                        }
                    }
                    _ => {
                        let _ = table.prune_half_open(at);
                    }
                }
                table.assert_routes_match_arena_walk();
            }
        }
    }

    fn encrypted_listener_options() -> AdmissionOptions {
        AdmissionOptions {
            connection_template: Some(ConnectionOptions {
                passphrase: Some("listener-secret".to_owned()),
                ..ConnectionOptions::default()
            }),
            ..AdmissionOptions::basic(1, 120, false)
        }
    }

    /// Each encrypted CONCLUSION costs the owner one PBKDF2 key derivation,
    /// and a source can cycle INDUCTION + CONCLUSION pairs as fast as it
    /// likes. The table holds them to its budget, dropping the excess before
    /// any protocol work; the budget refills with time, and neither an
    /// unencrypted CONCLUSION nor a retransmission to an established peer
    /// spends it.
    #[test]
    fn encrypted_conclusions_are_held_to_the_key_derivation_budget() {
        const RATE: u32 = 4;
        let mut table = PeerTable::with_config(PeerTableConfig {
            max_key_derivations_per_second: RATE,
            ..PeerTableConfig::default()
        });
        let telemetry = IngressTelemetry::new();
        let options = encrypted_listener_options();
        let mut port = 20_000u16;
        let mut conclude = |table: &mut PeerTable, passphrase, now| {
            port += 1;
            let peer = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let (admit, conclusion) =
                conclude_as(table, peer, passphrase, &options, &telemetry, now);
            (admit, peer, conclusion)
        };
        let start = Timestamp::from_micros(1_000_000);

        for _ in 0..RATE {
            let (admit, ..) = conclude(&mut table, Some("wrong-secret"), start);
            assert_ne!(
                admit,
                Admit::Dropped(AdmissionDropReason::KeyDerivationBudget)
            );
        }
        assert_eq!(telemetry.snapshot().credential_failures, u64::from(RATE));
        assert_eq!(
            conclude(&mut table, Some("wrong-secret"), start).0,
            Admit::Dropped(AdmissionDropReason::KeyDerivationBudget)
        );
        let (unencrypted, ..) = conclude(&mut table, None, start);
        assert_ne!(
            unencrypted,
            Admit::Dropped(AdmissionDropReason::KeyDerivationBudget)
        );
        assert_eq!(telemetry.snapshot().key_derivation_drops, 1);

        // One derivation per 1 s / RATE comes back: the right key connects,
        // and the next one waits again.
        let later = start.add_micros(1_000_000 / u64::from(RATE));
        let (admit, established, conclusion) = conclude(&mut table, Some("listener-secret"), later);
        assert_eq!(admit, Admit::Fed);
        assert_eq!(
            conclude(&mut table, Some("listener-secret"), later).0,
            Admit::Dropped(AdmissionDropReason::KeyDerivationBudget)
        );
        assert_eq!(telemetry.snapshot().key_derivation_drops, 2);
        // A retransmitted CONCLUSION to the established peer derives nothing.
        assert_ne!(
            table.admit(established, &conclusion, later, &options, 0, 1, &telemetry),
            Admit::Dropped(AdmissionDropReason::KeyDerivationBudget)
        );
        assert_eq!(telemetry.snapshot().key_derivation_drops, 2);
    }

    /// Established peers reserve their worst-case window memory. A peer that
    /// does not fit what is left is rejected once policy accepted it, sized
    /// at the windows policy chose for it, and a retiring peer returns its
    /// share.
    #[test]
    fn window_memory_budget_reserves_worst_case_windows_until_retirement() {
        let per_peer =
            SrtConnection::new_listener(ConnectionOptions::default()).window_memory_bound_bytes();
        let mut table = PeerTable::with_config(PeerTableConfig {
            // Two default peers, then exactly room for a quarter-window one.
            max_window_memory_bytes: Some(2 * per_peer + per_peer / 4),
            ..PeerTableConfig::default()
        });
        let telemetry = IngressTelemetry::new();
        let options = default_options();
        let now = Timestamp::from_micros(1_000_000);
        let at = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let conclude = |table: &mut PeerTable, port| {
            conclude_as(table, at(port), None, &options, &telemetry, now)
        };
        let (first, _) = conclude(&mut table, 30_001);
        let (second, _) = conclude(&mut table, 30_002);
        assert_eq!((first, second), (Admit::Fed, Admit::Fed));
        assert_eq!(table.reserved_window_memory_bytes(), 2 * per_peer);

        let (admit, conclusion) = conclude(&mut table, 30_003);
        assert_eq!(admit, Admit::Rejected);
        assert_eq!(
            table.admit(at(30_003), &conclusion, now, &options, 0, 1, &telemetry),
            Admit::Dropped(AdmissionDropReason::RejectedPeer),
            "a retransmission is not judged again"
        );
        assert_eq!(telemetry.snapshot().window_memory_rejections, 1);
        assert_eq!(table.established_count(), 2);
        assert_eq!(table.reserved_window_memory_bytes(), 2 * per_peer);

        // Policy that quarters the windows fits exactly in what is left.
        let small = at(30_004);
        let conclusion = induct(&mut table, small, None, &options, &telemetry, now);
        let window = std::num::NonZeroU32::new(srt_proto::handshake::DEFAULT_FLOW_WINDOW / 4)
            .expect("non-zero window");
        let quarter = AdmissionResolution::Configure(crate::config::ListenerPeerPolicy {
            flow_control: crate::config::PolicyOverride::Set(crate::config::FlowControlConfig {
                window_packets: window,
                receive_buffer_packets: window,
            }),
            ..crate::config::ListenerPeerPolicy::default()
        });
        let admit =
            table.admit_with_resolver(small, &conclusion, now, &options, 0, 1, &telemetry, |_| {
                quarter
            });
        assert_eq!(admit, Admit::Fed);
        assert_eq!(
            table.reserved_window_memory_bytes(),
            2 * per_peer + per_peer / 4
        );

        // Retirement returns the share, and the next peer fits again, exactly.
        let retiring = table
            .physical_for_address(at(30_001))
            .expect("established peer");
        assert!(table.remove_direct(retiring).is_some());
        assert_eq!(
            table.reserved_window_memory_bytes(),
            per_peer + per_peer / 4
        );
        assert_eq!(conclude(&mut table, 30_005).0, Admit::Fed);
        assert_eq!(
            table.reserved_window_memory_bytes(),
            2 * per_peer + per_peer / 4
        );
        assert_eq!(telemetry.snapshot().window_memory_rejections, 1);
    }

    /// A source's share of the key-derivation budget is its own: a source
    /// cycling handshakes is held to its share and leaves the rest of the
    /// table's budget to other sources. With the budget spent, a CONCLUSION
    /// with a forged cookie or to a peer policy rejected is judged on its
    /// own terms, never charged.
    #[test]
    fn one_source_cannot_spend_the_key_derivation_budget_of_others() {
        let mut table = PeerTable::with_config(PeerTableConfig {
            max_key_derivations_per_second: 4,
            max_key_derivations_per_source_per_second: 2,
            ..PeerTableConfig::default()
        });
        let telemetry = IngressTelemetry::new();
        let options = encrypted_listener_options();
        let now = Timestamp::from_micros(1_000_000);
        let at = |host: u8, port: u16| std::net::SocketAddr::from(([127, 0, 0, host], port));
        let budget_drop = Admit::Dropped(AdmissionDropReason::KeyDerivationBudget);

        // A caller policy will reject, through INDUCTION only for now.
        let rejected = at(5, 30_001);
        let rejected_conclusion = induct(
            &mut table,
            rejected,
            Some("listener-secret"),
            &options,
            &telemetry,
            now,
        );

        // One source is held to its share of two.
        for port in 30_001..=30_002 {
            let (admit, _) = conclude_as(
                &mut table,
                at(1, port),
                Some("wrong-secret"),
                &options,
                &telemetry,
                now,
            );
            assert_ne!(admit, budget_drop);
        }
        let (admit, _) = conclude_as(
            &mut table,
            at(1, 30_003),
            Some("wrong-secret"),
            &options,
            &telemetry,
            now,
        );
        assert_eq!(admit, budget_drop);

        // Another source still connects.
        let (admit, _) = conclude_as(
            &mut table,
            at(2, 30_001),
            Some("listener-secret"),
            &options,
            &telemetry,
            now,
        );
        assert_eq!(admit, Admit::Fed);

        // Policy rejects the first caller, spending the table's last token;
        // its retransmission, before the rejection is drained, is judged as
        // a rejected peer's, not charged.
        let reject = |_: &AdmissionRequest| AdmissionResolution::Reject {
            reason: RejectionReason::FORBIDDEN,
        };
        assert_eq!(
            table.admit_with_resolver(
                rejected,
                &rejected_conclusion,
                now,
                &options,
                0,
                1,
                &telemetry,
                reject
            ),
            Admit::Rejected
        );
        assert_eq!(
            table.admit(
                rejected,
                &rejected_conclusion,
                now,
                &options,
                0,
                1,
                &telemetry
            ),
            Admit::Dropped(AdmissionDropReason::RejectedPeer)
        );
        let (admit, _) = conclude_as(
            &mut table,
            at(3, 30_001),
            Some("listener-secret"),
            &options,
            &telemetry,
            now,
        );
        assert_eq!(admit, budget_drop);
        assert_eq!(telemetry.snapshot().key_derivation_drops, 2);

        // A forged cookie does not reach the (empty) budget either.
        let forger = at(4, 30_001);
        let conclusion = induct(
            &mut table,
            forger,
            Some("listener-secret"),
            &options,
            &telemetry,
            now,
        );
        let mut handshake = srt_proto::handshake::peek_handshake(&conclusion).expect("handshake");
        handshake.syn_cookie ^= 1;
        let destination = srt_proto::wire::peek_destination_socket_id(&conclusion).expect("header");
        let mut forged = Vec::new();
        handshake
            .encode(0, destination)
            .encode(&mut forged)
            .expect("packet fits");
        assert_eq!(
            table.admit(forger, &forged, now, &options, 0, 1, &telemetry),
            Admit::Dropped(AdmissionDropReason::InvalidCookie)
        );
        assert_eq!(telemetry.snapshot().key_derivation_drops, 2);
    }

    /// Per-source key-derivation state lives only while a source's share is
    /// refilling: however many sources come and go, the table keeps at most
    /// twice its rate of them (the live ones) plus one.
    #[test]
    fn per_source_key_derivation_state_stays_bounded() {
        const RATE: u32 = 4;
        let mut table = PeerTable::with_config(PeerTableConfig {
            max_key_derivations_per_second: RATE,
            max_key_derivations_per_source_per_second: 1,
            ..PeerTableConfig::default()
        });
        let mut host = 0u32;
        for second in 0..10u64 {
            for step in 0..u64::from(RATE) {
                host += 1;
                let source = std::net::IpAddr::from(std::net::Ipv4Addr::from(0x0A00_0000 + host));
                let now = Timestamp::from_micros(second * 1_000_000 + step * 250_000);
                assert!(table.take_key_derivation(source, now));
                assert!(table.key_derivations_due_by_source.len() <= 2 * RATE as usize + 1);
            }
        }
    }

    /// F18: the derivation that finds the source map full of expired entries
    /// retires at most two of them, earliest first, through the expiry heap,
    /// rather than scanning the whole map. Two seconds of derivations at
    /// rate 64 / 512 / 4,096 fill it with 2 x rate sources, all expired by
    /// the third.
    #[test]
    fn key_derivation_pruning_does_bounded_work_per_admission() {
        for rate in [64u32, 512, 4096] {
            let mut table = PeerTable::with_config(PeerTableConfig {
                max_key_derivations_per_second: rate,
                max_key_derivations_per_source_per_second: 1,
                ..PeerTableConfig::default()
            });
            let mut host = 0u32;
            let mut next_source = || {
                host += 1;
                std::net::IpAddr::from(std::net::Ipv4Addr::from(0x0A00_0000 + host))
            };
            for second in 0..2u64 {
                let now = Timestamp::from_micros(second * 1_000_000);
                for _ in 0..rate {
                    assert!(table.take_key_derivation(next_source(), now));
                }
            }
            let late = Timestamp::from_micros(3_000_000);
            let source = next_source();
            let (taken, work) =
                crate::work::WorkCounters::measure(|| table.take_key_derivation(source, late));
            assert!(taken);
            // Two removals and one insertion, each a sift of at most the
            // heap's depth.
            let depth = u64::from(u32::BITS - (2 * rate).leading_zeros());
            assert!(
                work.limiter_entries_visited <= 2 && work.heap_entries_visited <= 3 * (depth + 1),
                "rate {rate}: {work:?}"
            );
            // Retiring two per derivation, not one, drains the map after a
            // burst: the rate entries of second 1 are now rate - 1.
            assert_eq!(
                table.key_derivations_due_by_source.len(),
                rate as usize - 1,
                "rate {rate}"
            );
        }
    }

    /// A derivation the table refuses spends nothing of the source's share:
    /// refused twice while the table is empty, the source still takes the
    /// first token the table refills.
    #[test]
    fn a_table_refusal_spends_nothing_of_the_source_share() {
        let mut table = PeerTable::with_config(PeerTableConfig {
            max_key_derivations_per_second: 4,
            max_key_derivations_per_source_per_second: 2,
            ..PeerTableConfig::default()
        });
        let start = Timestamp::from_micros(1_000_000);
        let source = |host: u8| std::net::IpAddr::from([10, 0, 0, host]);
        for host in 1..=4 {
            assert!(table.take_key_derivation(source(host), start));
        }
        assert!(!table.take_key_derivation(source(9), start));
        assert!(!table.take_key_derivation(source(9), start));
        // One table token back after 1 s / 4.
        assert!(table.take_key_derivation(source(9), start.add_micros(250_000)));
    }

    /// Per-source limits charge an IPv6 host's whole /64, not each address
    /// it can pick, and an IPv4 peer the same whether a dual-stack socket
    /// reports it as IPv4 or IPv4-mapped.
    #[test]
    fn per_source_limits_charge_an_ipv6_slash_64_and_a_mapped_ipv4_as_itself() {
        let mut table = PeerTable::with_config(PeerTableConfig {
            max_peers_per_ip: 1,
            ..PeerTableConfig::default()
        });
        let telemetry = IngressTelemetry::new();
        let options = default_options();
        let now = Timestamp::from_micros(1_000_000);
        let at =
            |address: &str| std::net::SocketAddr::new(address.parse().expect("address"), 30_001);
        let mut socket_id = 0;
        let mut admit = |table: &mut PeerTable, address| {
            socket_id += 1;
            open_half(table, at(address), socket_id, &options, &telemetry, now)
        };
        let source_drop = Admit::Dropped(AdmissionDropReason::SourceCapacity);
        assert_eq!(admit(&mut table, "2001:db8:1:2::1"), Admit::Deferred);
        assert_eq!(admit(&mut table, "2001:db8:1:2:ffff::9"), source_drop);
        assert_eq!(admit(&mut table, "2001:db8:1:3::1"), Admit::Deferred);
        assert_eq!(admit(&mut table, "192.0.2.7"), Admit::Deferred);
        assert_eq!(admit(&mut table, "::ffff:192.0.2.7"), source_drop);
        assert_eq!(admit(&mut table, "::ffff:192.0.2.8"), Admit::Deferred);
        // Retiring the /64's peer returns its share to the whole /64.
        let retiring = table
            .physical_for_address(at("2001:db8:1:2::1"))
            .expect("half-open peer");
        assert!(table.remove_direct(retiring).is_some());
        assert_eq!(admit(&mut table, "2001:db8:1:2:ffff::9"), Admit::Deferred);

        // The key-derivation share is keyed the same way.
        let mut table = PeerTable::with_config(PeerTableConfig {
            max_key_derivations_per_source_per_second: 1,
            ..PeerTableConfig::default()
        });
        let encrypted = encrypted_listener_options();
        let conclude = |table: &mut PeerTable, address| {
            conclude_as(
                table,
                at(address),
                Some("listener-secret"),
                &encrypted,
                &telemetry,
                now,
            )
            .0
        };
        assert_eq!(conclude(&mut table, "2001:db8:1:2::1"), Admit::Fed);
        assert_eq!(
            conclude(&mut table, "2001:db8:1:2::2"),
            Admit::Dropped(AdmissionDropReason::KeyDerivationBudget)
        );
    }

    fn insert_test_peer(
        table: &mut PeerTable,
        addr: std::net::SocketAddr,
        preferred_socket_id: u32,
    ) -> (PhysicalPeerKey, usize) {
        let (slot_idx, actual_id) = table
            .slots
            .allocate_socket_id(preferred_socket_id)
            .expect("slot allocated");
        let physical = PhysicalPeerKey {
            address: addr,
            local_socket_id: actual_id,
        };
        let logical_peer = table.allocate_logical_peer(LogicalPeerTarget::Direct(physical));
        let entry = table.new_admission_peer(
            logical_peer,
            physical,
            preferred_socket_id ^ 0x4000_0000,
            0,
            &default_options(),
            Timestamp::default(),
        );
        table
            .slots
            .insert_at_slot(slot_idx, actual_id, addr, PeerSlotTarget::Direct(entry));
        table.sync_route(slot_idx);
        table.established_peers += 1;
        (physical, slot_idx)
    }

    #[test]
    fn readiness_coalesces_duplicates_and_preserves_fifo() {
        let mut table = PeerTable::new();
        let addr_a = "127.0.0.1:7001".parse().unwrap();
        let addr_b = "127.0.0.1:7002".parse().unwrap();
        let (peer_a, slot_a) = insert_test_peer(&mut table, addr_a, 100);
        let (peer_b, slot_b) = insert_test_peer(&mut table, addr_b, 200);

        // 1. Initial mark ready
        table.mark_ready_physical(peer_a);
        assert_eq!(table.ready.len(), 1);
        assert_eq!(table.event_ready.len(), 1);
        assert_eq!(table.ready[0].slot_idx, slot_a as u32);

        // 2. Repeated duplicate mark_ready calls while queued coalesce to 1 entry
        table.mark_ready_physical(peer_a);
        table.mark_ready_physical(peer_a);
        assert_eq!(table.ready.len(), 1);
        assert_eq!(table.event_ready.len(), 1);

        // 3. FIFO order across multiple peers
        table.mark_ready_physical(peer_b);
        assert_eq!(table.ready.len(), 2);
        assert_eq!(table.event_ready.len(), 2);
        assert_eq!(table.ready[0].slot_idx, slot_a as u32);
        assert_eq!(table.ready[1].slot_idx, slot_b as u32);
    }

    #[test]
    fn readiness_dequeue_clears_flags_and_allows_rearm() {
        let mut table = PeerTable::new();
        let addr_a = "127.0.0.1:7001".parse().unwrap();
        let addr_b = "127.0.0.1:7002".parse().unwrap();
        let (peer_a, slot_a) = insert_test_peer(&mut table, addr_a, 100);
        let (peer_b, slot_b) = insert_test_peer(&mut table, addr_b, 200);

        table.mark_ready_physical(peer_a);
        table.mark_ready_physical(peer_b);

        // 1. Poll events drains event_ready in FIFO order and clears flags
        let mut events = Vec::new();
        table.poll_events(&mut events);
        assert!(table.event_ready.is_empty());

        // Rearm event_ready for peer_a
        table.mark_ready_physical(peer_a);
        assert_eq!(table.event_ready.len(), 1);
        assert_eq!(table.event_ready[0].slot_idx, slot_a as u32);

        // 2. Poll direct outbound drains ready queue and clears flags
        let mut out = Vec::new();
        let mut rejected = Vec::new();
        let mut report = OutputDrainReport::default();
        let mut visits = 0;
        table.poll_direct_outbound_bounded(
            Timestamp::default(),
            OutputDrainBudget::new(usize::MAX, usize::MAX, usize::MAX),
            &mut out,
            &mut rejected,
            &mut report,
            &mut visits,
        );
        assert!(table.ready.is_empty());

        // Rearm outbound for peer_b and peer_a
        table.mark_ready_physical(peer_b);
        table.mark_ready_physical(peer_a);
        assert_eq!(table.ready.len(), 2);
        assert_eq!(table.ready[0].slot_idx, slot_b as u32);
        assert_eq!(table.ready[1].slot_idx, slot_a as u32);
    }

    #[test]
    fn queued_peer_removal_and_slot_reuse_does_not_consume_stale_readiness() {
        let mut table = PeerTable::with_config(PeerTableConfig {
            max_peers: 2,
            ..Default::default()
        });
        let addr_a = "10.0.0.1:8001".parse().unwrap();
        let (peer_a, slot_a) = insert_test_peer(&mut table, addr_a, 10);

        // Enqueue peer_a in ready
        table.mark_ready_physical(peer_a);
        assert_eq!(table.ready.len(), 1);
        let stale_slot_id = table.ready[0];
        assert_eq!(stale_slot_id.slot_idx, slot_a as u32);

        // Remove peer_a while queued in ready -> advances generation of slot_a
        table.remove_physical(peer_a);

        // Reallocate slot_a for peer_b
        let addr_b = "10.0.0.2:8002".parse().unwrap();
        let (peer_b, slot_b) = loop {
            let (p, s) = insert_test_peer(&mut table, addr_b, 0);
            if s == slot_a {
                break (p, s);
            }
            table.remove_physical(p);
        };
        assert_eq!(slot_b, slot_a);

        // Generation of slot_a must be newer than stale_slot_id
        assert_ne!(
            table.slots.slot_generation(slot_a),
            stale_slot_id.generation
        );
        // Mark peer_b ready BEFORE stale peer_a entry drains
        table.mark_ready_physical(peer_b);
        assert_eq!(table.ready.len(), 2);
        assert_eq!(table.ready[0], stale_slot_id);
        assert_eq!(table.ready[1].slot_idx, slot_b as u32);

        // Poll outbound -> stale entry for peer_a is popped and skipped without clearing peer_b's flag
        let mut out = Vec::new();
        let mut rejected = Vec::new();
        let mut report = OutputDrainReport::default();
        let mut visits = 0;
        table.poll_direct_outbound_bounded(
            Timestamp::default(),
            OutputDrainBudget::new(usize::MAX, usize::MAX, usize::MAX),
            &mut out,
            &mut rejected,
            &mut report,
            &mut visits,
        );
        assert!(table.ready.is_empty());
        assert!(rejected.is_empty());

        // Dequeue cleared peer_b's flag, allowing peer_b to rearm
        table.mark_ready_physical(peer_b);
        assert_eq!(table.ready.len(), 1);
        assert_eq!(table.ready[0].slot_idx, slot_b as u32);
        assert_eq!(
            table.ready[0].generation,
            table.slots.slot_generation(slot_b)
        );
    }

    #[test]
    fn group_leg_readiness_marks_and_clears_dense_flags() {
        let mut table = PeerTable::new();
        let addr = "127.0.0.1:9001".parse().unwrap();
        let (peer, slot_idx) = insert_test_peer(&mut table, addr, 500);

        // Transform slot into GroupLeg
        let group_key = srt_lifecycle::LogicalGroupKey {
            group_id: 1,
            stream_id: None,
        };
        if let Some(slot) = table.slots.get_by_slot_mut(slot_idx) {
            *slot.value = PeerSlotTarget::GroupLeg(GroupMemberHandle {
                key: group_key,
                member_id: 1,
            });
        }
        table.sync_route(slot_idx);

        // 1. Mark ready enqueues slot
        table.mark_ready_physical(peer);
        assert_eq!(table.ready.len(), 1);
        assert_eq!(table.ready[0].slot_idx, slot_idx as u32);

        // 2. Duplicate mark coalesces
        table.mark_ready_physical(peer);
        assert_eq!(table.ready.len(), 1);

        // 3. Dequeue in poll_direct_outbound safely clears flag and skips direct processing
        let mut out = Vec::new();
        let mut rejected = Vec::new();
        let mut report = OutputDrainReport::default();
        let mut visits = 0;
        table.poll_direct_outbound_bounded(
            Timestamp::default(),
            OutputDrainBudget::new(usize::MAX, usize::MAX, usize::MAX),
            &mut out,
            &mut rejected,
            &mut report,
            &mut visits,
        );
        assert!(table.ready.is_empty());
        assert!(out.is_empty());
        assert!(rejected.is_empty());

        // 4. Group leg can be re-armed
        table.mark_ready_physical(peer);
        assert_eq!(table.ready.len(), 1);
    }

    /// Arm a bonded-group leg's timer at `now + micros_from_now`, via the
    /// same `ConnectionOutput::SetTimer` path a real connection would
    /// produce, so `next_deadline()` is under test through its normal
    /// entry point rather than a private-field poke.
    fn arm_group_leg_deadline(table: &mut PeerTable, now: Timestamp, micros_from_now: u64) {
        let group = srt_proto::SrtGroup::new(
            srt_proto::handshake::SRTGROUP_MASK | 1,
            srt_proto::GroupMode::Broadcast,
        )
        .expect("valid group");
        let key = srt_lifecycle::LogicalGroupKey {
            group_id: 1,
            stream_id: None,
        };
        let logical_peer = table.allocate_logical_peer(LogicalPeerTarget::Group(key.clone()));
        let mut leg = InboundGroupLeg {
            output_faulted: false,
            output_failure: None,
            terminal: false,
            physical: PhysicalPeerKey {
                address: "127.0.0.1:9100".parse().unwrap(),
                local_socket_id: 1,
            },
            timers: ManualTimerStore::new(),
            pending_outputs: VecDeque::new(),
        };
        leg.timers.apply_output(
            &ConnectionOutput::SetTimer {
                id: srt_proto::TimerId::Ack,
                duration_micros: micros_from_now,
            },
            now,
        );
        let mut legs = HashMap::new();
        legs.insert(1, leg);
        let generation = table.allocate_group_generation();
        table.groups.insert(
            key.clone(),
            InboundGroup {
                group,
                legs,
                leg_order: vec![1],
                ready_legs: VecDeque::new(),
                ready_legs_queued: HashSet::new(),
                representative_peer: "127.0.0.1:9100".parse().unwrap(),
                logical_peer,
                generation,
                connected: false,
                disconnect_reason: None,
                #[cfg(any(test, feature = "bench-internals"))]
                stream_deadline: None,
                ever_connected: false,
                data_events: 0,
                last_data_at: Instant::now(),
                torn_down: false,
                logical_payloads_received: 0,
                logical_payload_bytes_received: 0,
                logical_payloads_sent: 0,
                logical_payload_bytes_sent: 0,
                backup_replay_indexed: None,
            },
        );
        table.sync_group_leg_deadline(&key, 1);
    }

    /// T05: the true minimum across direct-peer and bonded-group
    /// deadlines, in both orderings, plus the documented no-deadline
    /// cases -- not "the group's own minimum, falling back to the peer's
    /// only when the group has none at all" (which silently ignored an
    /// earlier direct-peer deadline whenever the group had any).
    #[test]
    fn time_until_next_deadline_takes_the_true_minimum_of_direct_and_group() {
        let now = Timestamp::from_micros(1_000_000);

        // Direct at 10, group at 20: must yield 10.
        let mut table = PeerTable::new();
        let (_peer, slot_idx) = insert_test_peer(&mut table, "127.0.0.1:9200".parse().unwrap(), 1);
        table.deadlines.set(
            slot_idx,
            Timestamp::from_micros(now.as_micros() + 10),
            &table.slots,
        );
        arm_group_leg_deadline(&mut table, now, 20);
        assert_eq!(table.time_until_next_deadline(now, 999), 10);

        // Reverse: direct at 20, group at 10: must still yield 10.
        let mut table = PeerTable::new();
        let (_peer, slot_idx) = insert_test_peer(&mut table, "127.0.0.1:9201".parse().unwrap(), 2);
        table.deadlines.set(
            slot_idx,
            Timestamp::from_micros(now.as_micros() + 20),
            &table.slots,
        );
        arm_group_leg_deadline(&mut table, now, 10);
        assert_eq!(table.time_until_next_deadline(now, 999), 10);

        // Direct only: group population empty.
        let mut table = PeerTable::new();
        let (_peer, slot_idx) = insert_test_peer(&mut table, "127.0.0.1:9202".parse().unwrap(), 3);
        table.deadlines.set(
            slot_idx,
            Timestamp::from_micros(now.as_micros() + 15),
            &table.slots,
        );
        assert_eq!(table.time_until_next_deadline(now, 999), 15);

        // Group only: peer population empty.
        let mut table = PeerTable::new();
        arm_group_leg_deadline(&mut table, now, 25);
        assert_eq!(table.time_until_next_deadline(now, 999), 25);

        // Both empty: the documented default.
        let mut table = PeerTable::new();
        assert_eq!(table.time_until_next_deadline(now, 999), 999);

        // An already-expired deadline (in either population) must return
        // an immediate (0) service indication, not a negative/wrapped
        // value.
        let mut table = PeerTable::new();
        let (_peer, slot_idx) = insert_test_peer(&mut table, "127.0.0.1:9203".parse().unwrap(), 4);
        table.deadlines.set(
            slot_idx,
            Timestamp::from_micros(now.as_micros() - 5),
            &table.slots,
        );
        arm_group_leg_deadline(&mut table, now, 30);
        assert_eq!(table.time_until_next_deadline(now, 999), 0);
    }

    pub(crate) fn next_packet(conn: &mut SrtConnection) -> Vec<u8> {
        loop {
            match conn
                .poll_output()
                .expect("exact-size output materializes")
                .expect("connection output")
            {
                ConnectionOutput::SendPacket(bytes) => return bytes,
                ConnectionOutput::SetTimer { .. } | ConnectionOutput::ClearTimer { .. } => {}
            }
        }
    }

    /// Drives a real caller through induction against `table`, returning the
    /// caller connection plus its not-yet-fed conclusion packet.
    fn admit_up_to_conclusion(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        socket_id: u32,
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
    ) -> (SrtConnection, Vec<u8>) {
        let mut caller = SrtConnection::new_caller(ConnectionOptions {
            socket_id,
            ..ConnectionOptions::default()
        });
        caller.connect(Timestamp::default()).expect("start caller");
        assert_eq!(
            table.admit(
                peer,
                &next_packet(&mut caller),
                Timestamp::default(),
                options,
                0,
                1,
                telemetry,
            ),
            Admit::Fed
        );
        let mut outbound = Vec::new();
        table.poll_outbound(Timestamp::default(), &mut outbound);
        for (outbound_peer, packet) in outbound {
            if outbound_peer == peer {
                caller
                    .feed_recv_buf(&packet, Timestamp::from_micros(1))
                    .expect("induction response");
            }
        }
        let conclusion = next_packet(&mut caller);
        (caller, conclusion)
    }

    /// Feeds the caller's conclusion packet to `table`, completing the
    /// handshake so the listener-side `AdmissionPeer` reaches `Connected`
    /// (queued on its `SrtConnection`, not yet drained by anyone).
    fn admit_conclusion(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        caller: &mut SrtConnection,
        conclusion: &[u8],
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
    ) {
        assert_eq!(
            table.admit(
                peer,
                conclusion,
                Timestamp::from_micros(2),
                options,
                0,
                1,
                telemetry,
            ),
            Admit::Fed
        );
        let mut outbound = Vec::new();
        table.poll_outbound(Timestamp::from_micros(2), &mut outbound);
        for (outbound_peer, packet) in outbound {
            if outbound_peer == peer {
                caller
                    .feed_recv_buf(&packet, Timestamp::from_micros(3))
                    .expect("conclusion response");
            }
        }
    }

    /// T2: a CONCLUSION retransmitted because the listener's response was
    /// lost reaches an already established peer. It is answered from that
    /// connection's stored response without running policy again, as libsrt
    /// answers a repeat from existing state before the accept hook
    /// (api.cpp:646-676). Running a `Configure` policy on a connected peer
    /// fails (its policy window has closed), which dropped the
    /// retransmission and left the caller to time out.
    #[test]
    fn a_retransmitted_conclusion_is_answered_without_running_policy_again() {
        let mut table = PeerTable::new();
        let telemetry = IngressTelemetry::new();
        let options = default_options();
        let peer: std::net::SocketAddr = "10.0.0.9:5000".parse().unwrap();
        let configure = || {
            AdmissionResolution::Configure(crate::config::ListenerPeerPolicy {
                latency: crate::config::PolicyOverride::Set(Duration::from_millis(200)),
                ..crate::config::ListenerPeerPolicy::default()
            })
        };
        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, peer, 0x55, &options, &telemetry);
        let now = Timestamp::from_micros(2);
        let admit =
            table.admit_with_resolver(peer, &conclusion, now, &options, 0, 1, &telemetry, |_| {
                configure()
            });
        assert_eq!(admit, Admit::Fed);
        let mut outbound = Vec::new();
        table.poll_outbound(now, &mut outbound);
        assert_eq!(table.established_count(), 1, "the listener side connected");
        // That response is lost; the caller retransmits its CONCLUSION.
        let resolved = std::cell::Cell::new(0);
        let later = Timestamp::from_micros(300_000);
        let admit =
            table.admit_with_resolver(peer, &conclusion, later, &options, 0, 1, &telemetry, |_| {
                resolved.set(resolved.get() + 1);
                configure()
            });
        assert_eq!(admit, Admit::Fed);
        table.poll_outbound(later, &mut outbound);
        let responses: Vec<_> = outbound
            .iter()
            .filter(|(to, bytes)| {
                *to == peer
                    && decode_admission_datagram(bytes)
                        .ok()
                        .and_then(|decoded| decoded.handshake)
                        .is_some_and(|hs| {
                            hs.handshake_type == srt_proto::handshake::HandshakeType::Conclusion
                        })
            })
            .collect();
        assert_eq!(
            responses.len(),
            1,
            "the stored CONCLUSION response is resent"
        );
        caller
            .feed_recv_buf(&responses[0].1, Timestamp::from_micros(300_001))
            .expect("caller accepts the resent response");
        assert_eq!(caller.state(), srt_proto::ConnectionState::Connected);
        assert_eq!(resolved.get(), 0, "policy ran once, at admission");
        let snapshot = telemetry.snapshot();
        assert_eq!(snapshot.policy_errors, 0);
        assert_eq!(snapshot.policy_requests, 1);
    }

    /// `datagram` (one handshake control packet) with its handshake body
    /// changed by `change`: what an attacker who saw or guessed it can send.
    fn rewrite_handshake(
        datagram: &[u8],
        change: impl FnOnce(&mut srt_proto::handshake::HandshakePacket),
    ) -> Vec<u8> {
        let Ok(srt_proto::wire::SrtPacket::Control(control)) =
            srt_proto::wire::SrtPacket::decode(datagram)
        else {
            panic!("a handshake control packet");
        };
        let mut handshake =
            srt_proto::handshake::HandshakePacket::decode(&control).expect("handshake body");
        change(&mut handshake);
        let mut bytes = Vec::new();
        handshake
            .encode(control.timestamp, control.dest_socket_id)
            .encode(&mut bytes)
            .expect("handshake fits a datagram");
        bytes
    }

    /// RS1/T3: a CONCLUSION that names no live peer creates state, and
    /// reaches the resolver, only once its SYN cookie verifies: a keyed MAC
    /// over the caller's address and socket ID (libsrt checks the cookie
    /// first, core.cpp:11829-11850). A forged cookie, a genuine cookie
    /// presented for another caller socket, and one issued to another
    /// address are each dropped before policy, so a spoofer cannot make the
    /// application see failures for a victim's address (Restream bans
    /// addresses on them).
    #[test]
    fn a_conclusion_whose_cookie_was_not_issued_to_it_never_reaches_the_resolver() {
        let mut table = PeerTable::new();
        let telemetry = IngressTelemetry::new();
        let options = default_options();
        let victim: std::net::SocketAddr = "10.0.0.20:5000".parse().unwrap();
        let attacker: std::net::SocketAddr = "10.0.0.66:5000".parse().unwrap();
        // The victim is between INDUCTION and CONCLUSION; the attacker holds
        // a genuine cookie of its own.
        let (mut caller, genuine) =
            admit_up_to_conclusion(&mut table, victim, 0x20, &options, &telemetry);
        let (_, own) = admit_up_to_conclusion(&mut table, attacker, 0x66, &options, &telemetry);
        let forged = rewrite_handshake(&genuine, |hs| hs.syn_cookie ^= 0x5A5A_0000);
        let other_socket = rewrite_handshake(&genuine, |hs| hs.socket_id ^= 1);
        let resolved = std::cell::Cell::new(0);
        let resolver = |_: &AdmissionRequest| {
            resolved.set(resolved.get() + 1);
            AdmissionResolution::Accept
        };
        let now = Timestamp::from_micros(2);
        for (what, conclusion) in [
            ("a forged cookie", &forged),
            ("another caller socket's cookie", &other_socket),
            ("another address's cookie", &own),
        ] {
            let admit = table.admit_with_resolver(
                victim, conclusion, now, &options, 0, 1, &telemetry, resolver,
            );
            assert_eq!(resolved.get(), 0, "{what} reached the resolver");
            assert_eq!(
                admit,
                Admit::Dropped(AdmissionDropReason::InvalidCookie),
                "{what}"
            );
            assert!(table.is_empty(), "{what} left state");
        }
        assert_eq!(telemetry.snapshot().invalid_cookies, 3);

        // The genuine CONCLUSION still connects the victim.
        let admit =
            table.admit_with_resolver(victim, &genuine, now, &options, 0, 1, &telemetry, resolver);
        assert_eq!(admit, Admit::Fed);
        assert_eq!(resolved.get(), 1);
        let mut outbound = Vec::new();
        table.poll_outbound(now, &mut outbound);
        for (to, packet) in outbound {
            if to == victim {
                let _ = caller.feed_recv_buf(&packet, now);
            }
        }
        assert_eq!(caller.state(), srt_proto::ConnectionState::Connected);
    }

    /// S3/T4: a CONCLUSION naming no live peer is forwarded to the layout
    /// member that issued its cookie only after the cookie verifies here.
    /// Routing on an unverified worker index let any source fill another
    /// member's forwarded-CONCLUSION inbox with forgeries.
    #[test]
    fn a_conclusion_failing_its_cookie_is_not_forwarded_to_another_member() {
        let mut table = PeerTable::new();
        let telemetry = IngressTelemetry::new();
        let options = AdmissionOptions::basic(1, 120, true);
        let issued_to: std::net::SocketAddr = "10.0.0.40:5000".parse().unwrap();
        let spoofed: std::net::SocketAddr = "10.0.0.41:5000".parse().unwrap();
        let (_, conclusion) =
            admit_up_to_conclusion(&mut table, issued_to, 0x40, &options, &telemetry);
        // Claim member 1 of 2 in the cookie's low byte, where an index used
        // to travel in the clear.
        let forged = rewrite_handshake(&conclusion, |hs| {
            hs.syn_cookie = (hs.syn_cookie & !0xFF) | 1;
        });
        assert_eq!(
            table.admit(
                spoofed,
                &forged,
                Timestamp::from_micros(2),
                &options,
                0,
                2,
                &telemetry
            ),
            Admit::Dropped(AdmissionDropReason::InvalidCookie)
        );
        assert_eq!(telemetry.snapshot().cookie_routed, 0);
    }

    /// A table in a single-member relocating layout: departing peers free
    /// their addresses for the runtime, which closes a promoted connected
    /// socket there.
    fn relocating_table() -> PeerTable {
        let mut table = PeerTable::new();
        table.set_relocation(TableRelocation {
            mode: srt_lifecycle::Promotion::Relocate,
            member: 0,
            router: std::sync::Arc::new(std::sync::Mutex::new(srt_lifecycle::WorkerRouter::new(1))),
            exclusive: true,
        });
        table
    }

    /// An established session of caller socket `socket_id` at `peer`.
    fn established_at(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        socket_id: u32,
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
    ) -> SrtConnection {
        let (mut caller, conclusion) =
            admit_up_to_conclusion(table, peer, socket_id, options, telemetry);
        admit_conclusion(table, peer, &mut caller, &conclusion, options, telemetry);
        assert_eq!(caller.state(), srt_proto::ConnectionState::Connected);
        caller
    }

    /// T1: a peer leaving the table frees its address for the runtime (which
    /// closes the promoted connected socket there) only when no other live
    /// peer remains at that address. A second caller socket at a promoted
    /// session's address, rejected by policy, used to close the live
    /// session's socket on its way out.
    #[test]
    fn a_peer_leaving_an_address_another_live_peer_holds_does_not_free_it() {
        let mut table = relocating_table();
        let telemetry = IngressTelemetry::new();
        let options = default_options();
        let shared: std::net::SocketAddr = "10.0.0.50:5000".parse().unwrap();
        established_at(&mut table, shared, 0x50, &options, &telemetry);
        let now = Timestamp::from_micros(10);
        let second = conclusion_from(&mut table, shared, 0x51, &options, &telemetry, now);
        assert_eq!(
            table.admit_with_resolver(shared, &second, now, &options, 0, 1, &telemetry, |_| {
                AdmissionResolution::Reject {
                    reason: RejectionReason::FORBIDDEN,
                }
            }),
            Admit::Rejected
        );
        let mut outbound = Vec::new();
        table.poll_outbound(now, &mut outbound);
        assert_eq!(table.len(), 1, "the rejected peer left the table");
        assert_eq!(
            table.take_freed_addresses().collect::<Vec<_>>(),
            Vec::<std::net::SocketAddr>::new(),
            "the live session still holds the address"
        );
        let live_key = table.physical_for_address(shared).expect("live peer");
        assert!(table.remove_physical(live_key).is_some());
        assert_eq!(
            table.take_freed_addresses().collect::<Vec<_>>(),
            vec![shared],
            "the last peer at the address frees it"
        );
    }

    /// Run caller socket `socket_id`'s handshake at `peer` through a
    /// promoted socket's gate and then the table (member 0 of 1); returns
    /// the caller.
    fn handshake_through_promoted_socket(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        socket_id: u32,
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
        now: Timestamp,
    ) -> SrtConnection {
        let mut caller = SrtConnection::new_caller(ConnectionOptions {
            socket_id,
            ..ConnectionOptions::default()
        });
        caller.connect(now).expect("start caller");
        let mut outbound = Vec::new();
        for _ in 0..2 {
            let handshake = next_packet(&mut caller);
            assert!(
                table.admits_from_private_socket(peer, &handshake, 0, 1),
                "the caller's handshake passes the connected socket"
            );
            assert_eq!(
                table.admit(peer, &handshake, now, options, 0, 1, telemetry),
                Admit::Fed
            );
            table.poll_outbound(now, &mut outbound);
            for (_, reply) in outbound.drain(..) {
                let _ = caller.feed_recv_buf(&reply, now);
            }
        }
        caller
    }

    /// The CONCLUSION of caller socket `socket_id` at `peer` after member 0
    /// of a two-member layout answered its INDUCTION.
    fn conclusion_issued_by_member_zero_of_two(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        socket_id: u32,
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
        now: Timestamp,
    ) -> Vec<u8> {
        let mut caller = SrtConnection::new_caller(ConnectionOptions {
            socket_id,
            ..ConnectionOptions::default()
        });
        caller.connect(now).expect("start caller");
        let induction = next_packet(&mut caller);
        let _ = table.admit(peer, &induction, now, options, 0, 2, telemetry);
        let mut outbound = Vec::new();
        table.poll_outbound(now, &mut outbound);
        for (_, reply) in outbound {
            let _ = caller.feed_recv_buf(&reply, now);
        }
        next_packet(&mut caller)
    }

    /// T1: a caller restarted on a promoted session's address and port, with
    /// a new caller socket ID, completes its handshake through that session's
    /// connected socket at once, while the old session still lives: libsrt
    /// accepts it as a new connection (it matches by socket ID, `api.cpp`
    /// `locatePeer`). It used to be refused until the old session idled out
    /// (~5 s, past libsrt's 3 s default connect timeout). Whichever of the
    /// two leaves first, the address (so the connected socket) stays until
    /// the other leaves too. A CONCLUSION whose cookie this member did not
    /// issue to that caller socket at that address is still refused there.
    #[test]
    fn a_caller_restarted_at_a_live_sessions_address_connects_at_once() {
        for old_leaves_first in [true, false] {
            let mut table = relocating_table();
            let telemetry = IngressTelemetry::new();
            let options = default_options();
            let shared: std::net::SocketAddr = "10.0.0.52:5000".parse().unwrap();
            let now = Timestamp::from_micros(10);
            let old = established_at(&mut table, shared, 0x70, &options, &telemetry);
            let restarted = handshake_through_promoted_socket(
                &mut table, shared, 0x71, &options, &telemetry, now,
            );
            assert_eq!(
                restarted.state(),
                srt_proto::ConnectionState::Connected,
                "the restart connects while the old session lives"
            );
            assert_eq!((table.len(), table.established_count()), (2, 2));

            let elsewhere: std::net::SocketAddr = "10.0.0.53:5000".parse().unwrap();
            let replayed = conclusion_from(&mut table, elsewhere, 0x72, &options, &telemetry, now);
            assert!(
                !table.admits_from_private_socket(shared, &replayed, 0, 1),
                "a cookie issued to another address is refused"
            );
            let foreign = conclusion_issued_by_member_zero_of_two(
                &mut table, shared, 0x73, &options, &telemetry, now,
            );
            assert!(
                !table.admits_from_private_socket(shared, &foreign, 1, 2),
                "a cookie another member issued is never forwarded from a connected socket"
            );

            let key = |caller: &SrtConnection| PhysicalPeerKey {
                address: shared,
                local_socket_id: caller.peer_socket_id(),
            };
            let (first, second) = if old_leaves_first {
                (key(&old), key(&restarted))
            } else {
                (key(&restarted), key(&old))
            };
            assert!(table.remove_physical(first).is_some());
            assert_eq!(
                table.take_freed_addresses().collect::<Vec<_>>(),
                Vec::<std::net::SocketAddr>::new(),
                "the other session still holds the address (old leaves first: {old_leaves_first})"
            );
            assert!(table.remove_physical(second).is_some());
            assert_eq!(
                table.take_freed_addresses().collect::<Vec<_>>(),
                vec![shared],
                "the last session at the address frees it"
            );
        }
    }

    /// RS1/T3: an INDUCTION is answered from no state (libsrt
    /// core.cpp:11755-11790). Anyone can send one claiming any address, so
    /// if each kept a half-open peer, 1024 of them would fill the default
    /// half-open table and lock every real caller out for the half-open
    /// timeout.
    #[test]
    fn inductions_keep_no_state_and_cannot_lock_out_a_caller() {
        let mut table = PeerTable::new();
        let telemetry = IngressTelemetry::new();
        let options = default_options();
        let now = Timestamp::from_micros(1);
        for i in 0..1024u32 {
            let spoofed = std::net::SocketAddr::from(([10, 7, (i >> 8) as u8, i as u8], 4000));
            let _ = table.admit(
                spoofed,
                &induction_packet(0x1000 + i),
                now,
                &options,
                0,
                1,
                &telemetry,
            );
        }
        assert_eq!(
            (table.len(), table.half_open_count()),
            (0, 0),
            "no per-INDUCTION state"
        );
        let mut outbound = Vec::new();
        while table.has_pending_output(now) {
            table.poll_outbound(now, &mut outbound);
        }

        let caller_at: std::net::SocketAddr = "192.0.2.1:7000".parse().unwrap();
        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, caller_at, 0x77, &options, &telemetry);
        admit_conclusion(
            &mut table,
            caller_at,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );
        assert_eq!(caller.state(), srt_proto::ConnectionState::Connected);
    }

    /// Stateless INDUCTION answers wait in a bounded queue between output
    /// drains: one beyond it is dropped (the caller retries) rather than
    /// growing memory with the request rate.
    #[test]
    fn the_induction_answer_queue_is_bounded() {
        let mut table = PeerTable::new();
        let telemetry = IngressTelemetry::new();
        let options = default_options();
        let now = Timestamp::from_micros(1);
        let induct = |table: &mut PeerTable, i: u32| {
            let source = std::net::SocketAddr::from(([10, 8, (i >> 8) as u8, i as u8], 4000));
            table.admit(
                source,
                &induction_packet(i + 1),
                now,
                &options,
                0,
                1,
                &telemetry,
            )
        };
        for i in 0..MAX_PENDING_INDUCTION_REPLIES as u32 {
            assert_eq!(induct(&mut table, i), Admit::Fed);
        }
        assert_eq!(
            induct(&mut table, MAX_PENDING_INDUCTION_REPLIES as u32),
            Admit::Dropped(AdmissionDropReason::Capacity)
        );
        let mut outbound = Vec::new();
        table.poll_outbound(now, &mut outbound);
        assert!(!outbound.is_empty());
        assert_eq!(
            induct(&mut table, MAX_PENDING_INDUCTION_REPLIES as u32),
            Admit::Fed,
            "a drain makes room"
        );
    }

    /// T5: one INDUCTION gets one answer. The listener answers each request
    /// once, as libsrt does (core.cpp:11769-11810); the caller's own
    /// retransmissions drive any repeat. Re-sending the answer on the
    /// listener's handshake timer reflected about a dozen datagrams per
    /// (possibly forged) request at the address it claimed.
    #[test]
    fn an_induction_is_answered_by_exactly_one_datagram() {
        let mut table = PeerTable::new();
        let telemetry = IngressTelemetry::new();
        let options = default_options();
        let claimed: std::net::SocketAddr = "10.0.0.31:5000".parse().unwrap();
        let start = Timestamp::from_micros(0);
        assert_eq!(
            table.admit(
                claimed,
                &induction_packet(0x31),
                start,
                &options,
                0,
                1,
                &telemetry
            ),
            Admit::Fed
        );
        // Past the whole handshake timeout, in 10 ms steps.
        let horizon = options.handshake_timeout + Duration::from_secs(1);
        let steps = horizon.as_millis() as u64 / 10;
        let mut outbound = Vec::new();
        let mut sent = 0;
        for step in 0..=steps {
            table.poll_outbound(start.add_micros(step * 10_000), &mut outbound);
            sent += outbound.iter().filter(|(to, _)| *to == claimed).count();
        }
        assert_eq!(sent, 1, "datagrams sent for one INDUCTION");
    }

    /// A Rust caller and a Rust listener on an IPv6 path negotiate the IPv6
    /// payload from a 1500-byte MSS -- 1500 - 48 - 16 = 1436 bytes -- because
    /// the transport tells each connection its path family from the real
    /// socket addresses (the handshake's peer-IP field is advisory, and this
    /// implementation writes the unspecified IPv4 address there). Every DATA
    /// datagram the caller then emits fits a 1500-byte IPv6 path.
    #[test]
    fn an_ipv6_path_negotiates_the_ipv6_payload_on_both_sides() {
        let listener_addr: std::net::SocketAddr = "[::1]:9000".parse().expect("address");
        let caller_addr: std::net::SocketAddr = "[::1]:40000".parse().expect("address");
        let options = AdmissionOptions::basic(0x7777, 0, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let mut caller = crate::CallerConfig::builder(listener_addr)
            .build()
            .expect("caller config")
            .prepare(crate::RuntimeFlavor::Compio)
            .expect("prepared caller")
            .connection(Timestamp::default())
            .expect("caller connection");
        assert_eq!(
            table.admit(
                caller_addr,
                &next_packet(&mut caller),
                Timestamp::default(),
                &options,
                0,
                1,
                &telemetry,
            ),
            Admit::Fed
        );
        let mut outbound = Vec::new();
        table.poll_outbound(Timestamp::default(), &mut outbound);
        for (peer, packet) in outbound {
            if peer == caller_addr {
                caller
                    .feed_recv_buf(&packet, Timestamp::from_micros(1))
                    .expect("induction response");
            }
        }
        let conclusion = next_packet(&mut caller);
        admit_conclusion(
            &mut table,
            caller_addr,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );

        const IPV6_PAYLOAD: usize = 1500 - 48 - 16;
        assert_eq!(caller.state(), srt_proto::ConnectionState::Connected);
        assert_eq!(caller.effective_max_payload_size(), IPV6_PAYLOAD);
        let slot_idx = table
            .peer_slot_index_for_test(caller_addr)
            .expect("peer slot");
        let listener = table
            .direct_peer_mut_for_test(slot_idx)
            .expect("direct peer");
        assert_eq!(listener.conn.effective_max_payload_size(), IPV6_PAYLOAD);

        caller
            .send_message(&[0x47; 4 * IPV6_PAYLOAD], Timestamp::from_micros(10))
            .expect("message fits the send buffer");
        let mut data_datagrams = 0;
        while let Ok(Some(output)) = caller.poll_output() {
            if let ConnectionOutput::SendPacket(bytes) = output
                && matches!(
                    srt_proto::wire::SrtPacket::decode(&bytes),
                    Ok(srt_proto::wire::SrtPacket::Data(_))
                )
            {
                data_datagrams += 1;
                assert!(
                    bytes.len() + 48 <= 1500,
                    "a {}-byte SRT datagram does not fit a 1500-byte IPv6 path",
                    bytes.len()
                );
            }
        }
        assert_eq!(
            data_datagrams, 4,
            "the message was split at the IPv6 payload"
        );
    }

    /// A1: `AdmissionPeer::connected` must update as part of draining the
    /// event through `poll_events` itself, not only via the legacy
    /// `drain_events` (bench) path -- a bonded group's `poll_events` loop
    /// already updated `connected`/`torn_down` directly; a direct peer's
    /// did not, so a production consumer using only `poll_events` never
    /// saw a direct peer's lifecycle state change at all.
    #[test]
    fn poll_events_updates_direct_peer_lifecycle_state_without_drain_events() {
        let peer = "127.0.0.1:11000".parse().expect("address");
        let options = AdmissionOptions::basic(0x3333, 0, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, peer, 0x4444, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );

        let physical = table.physical_for_address(peer).expect("peer admitted");
        assert!(
            !table.get_peer(&physical).expect("peer entry").connected,
            "connected must not flip before the queued Connected event is drained"
        );

        let mut events = Vec::new();
        table.poll_events(&mut events);
        assert!(
            events
                .iter()
                .any(|event| matches!(event.event, ConnectionEvent::Connected)),
            "expected a Connected event among {events:?}"
        );

        assert!(
            table.get_peer(&physical).expect("peer entry").connected,
            "poll_events alone (never drain_events) must update AdmissionPeer::connected"
        );
    }

    /// The owned-datagram entry point must hand an established peer's DATA
    /// payload to the connection as a slice of the buffer it was given --
    /// that is the entire point of the chunk-backed readiness receive --
    /// while counting and ordering it exactly like the borrowing entry.
    #[test]
    fn bytes_admission_delivers_an_established_payload_without_copying() {
        let peer = "127.0.0.1:11095".parse().expect("address");
        let options = AdmissionOptions::basic(0x3335, 0, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, peer, 0x4446, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );

        caller
            .send(b"zero-copy-payload", Timestamp::from_micros(4))
            .expect("caller sends one DATA packet");
        let datagram = Bytes::from(next_packet(&mut caller));
        let base = datagram.as_ptr() as usize;
        let end = base + datagram.len();

        let admit = table.admit_bytes_with_listener_resolver(
            None,
            peer,
            datagram,
            Timestamp::from_micros(5),
            &options,
            0,
            1,
            &telemetry,
        );
        assert_eq!(admit, Admit::Fed);

        // Delivery happens on the periodic ACK timer after the negotiated
        // TSBPD delay, not at DATA receipt time.
        let mut outbound = Vec::new();
        table.poll_outbound(Timestamp::from_micros(125_000), &mut outbound);
        let mut events = Vec::new();
        table.poll_events(&mut events);
        let payload = events
            .iter()
            .find_map(|event| match &event.event {
                ConnectionEvent::DataReceived { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("the DATA payload is delivered");
        assert!(payload.eq(&b"zero-copy-payload"[..]));
        let payload_base = payload.chunks().next().expect("one packet chunk").as_ptr() as usize;
        assert!(
            (base..end).contains(&payload_base),
            "payload at {payload_base:#x} must be a slice of the fed datagram \
             [{base:#x}, {end:#x}), not a fresh copy"
        );
    }

    /// The owned entry point is an optimization for established DATA, never
    /// a second admission policy: a handshake establishes through it, and a
    /// datagram for an unknown socket ID is dropped exactly as the
    /// borrowing entry drops it.
    #[test]
    fn bytes_admission_keeps_the_borrowing_path_for_handshakes_and_strays() {
        let peer = "127.0.0.1:11096".parse().expect("address");
        let options = AdmissionOptions::basic(0x3336, 0, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let mut caller = SrtConnection::new_caller(ConnectionOptions {
            socket_id: 0x4447,
            ..ConnectionOptions::default()
        });
        caller.connect(Timestamp::default()).expect("start caller");
        assert_eq!(
            table.admit_bytes_with_listener_resolver(
                None,
                peer,
                Bytes::from(next_packet(&mut caller)),
                Timestamp::default(),
                &options,
                0,
                1,
                &telemetry,
            ),
            Admit::Fed
        );
        let mut outbound = Vec::new();
        table.poll_outbound(Timestamp::default(), &mut outbound);
        for (outbound_peer, packet) in outbound {
            if outbound_peer == peer {
                caller
                    .feed_recv_buf(&packet, Timestamp::from_micros(1))
                    .expect("induction response");
            }
        }
        assert_eq!(
            table.admit_bytes_with_listener_resolver(
                None,
                peer,
                Bytes::from(next_packet(&mut caller)),
                Timestamp::from_micros(2),
                &options,
                0,
                1,
                &telemetry,
            ),
            Admit::Fed
        );
        assert_eq!(
            table.established_count(),
            1,
            "the owned entry point completes a handshake like the borrowing one"
        );

        // A DATA datagram whose destination socket ID is not in the table.
        let stray = {
            let mut buf = Vec::new();
            srt_proto::wire::SrtPacket::Data(srt_proto::wire::DataPacket::new(
                1,
                1,
                0,
                0xDEAD_BEEF,
                Bytes::from_static(b"stray"),
            ))
            .encode(&mut buf)
            .expect("stray datagram encodes");
            buf
        };
        let now = Timestamp::from_micros(4);
        let borrowed = {
            let mut fresh = PeerTable::new();
            fresh.admit(peer, &stray, now, &options, 0, 1, &telemetry)
        };
        let owned = {
            let mut fresh = PeerTable::new();
            fresh.admit_bytes_with_listener_resolver(
                None,
                peer,
                Bytes::from(stray),
                now,
                &options,
                0,
                1,
                &telemetry,
            )
        };
        assert_eq!(
            owned,
            Admit::Dropped(AdmissionDropReason::InvalidPacket),
            "a stray DATA datagram is dropped on the owned path too"
        );
        assert_eq!(
            owned, borrowed,
            "both entry points agree on a stray datagram"
        );
    }

    /// A1: the legacy `drain_events` (bench) path must still arm
    /// `stream_deadline` exactly once, on the peer's first-ever Connected,
    /// and report it via `newly_connected` -- unchanged now that the
    /// underlying `connected`/`torn_down` mutation moved into `poll_events`.
    #[test]
    fn drain_events_still_arms_stream_deadline_once_on_first_connect() {
        let peer = "127.0.0.1:11001".parse().expect("address");
        let options = AdmissionOptions::basic(0x5555, 0, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, peer, 0x6666, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );

        let mut newly_connected = Vec::new();
        table.drain_events(Duration::from_secs(30), &mut newly_connected);
        assert_eq!(newly_connected.len(), 1);
        assert_eq!(newly_connected[0].representative_peer, peer);

        let physical = table.physical_for_address(peer).expect("peer admitted");
        assert!(
            table
                .get_peer(&physical)
                .expect("peer entry")
                .stream_deadline
                .is_some()
        );

        // A second drain (no new events) must not re-report the same peer.
        table.drain_events(Duration::from_secs(30), &mut newly_connected);
        assert!(newly_connected.is_empty());
    }

    /// A1 (Opus review): `logical_started_count`/`bonded_stats().ever_connected`
    /// must reflect a real handshake completion through `poll_events` alone
    /// -- previously both read `stream_deadline.is_some()`, which only
    /// `drain_events` (the legacy bench path) ever sets, so a production
    /// `poll_events`-only consumer always saw a started count of `0` no
    /// matter how many peers had genuinely connected.
    #[test]
    fn logical_started_count_reflects_poll_events_alone() {
        let peer = "127.0.0.1:11003".parse().expect("address");
        let options = AdmissionOptions::basic(0x9999, 0, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();
        assert_eq!(table.logical_started_count(), 0);

        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, peer, 0xaaaa, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );
        assert_eq!(
            table.logical_started_count(),
            0,
            "not started until the queued Connected event is drained"
        );

        let mut events = Vec::new();
        table.poll_events(&mut events);
        assert_eq!(
            table.logical_started_count(),
            1,
            "poll_events alone (never drain_events) must count this peer as started"
        );
    }

    /// A1: guards against a `drain_events` regression this refactor made
    /// newly possible -- applying an event's bookkeeping twice, once via
    /// its own internal `poll_events` call (which now updates
    /// `AdmissionPeer` state directly) and again via a second, redundant
    /// `apply_event` call on the same drained event. Never reachable on
    /// unmodified `main` (there `apply_event` had exactly one call site,
    /// inside `drain_events`), but a double application would be invisible
    /// for `Connected` (idempotent `connected = true`) while silently
    /// doubling `data_events` for every real payload, so it is worth
    /// pinning down explicitly now that two call sites touch the same
    /// state.
    #[test]
    fn drain_events_counts_one_data_event_exactly_once() {
        let peer = "127.0.0.1:11002".parse().expect("address");
        let options = AdmissionOptions::basic(0x7777, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, peer, 0x8888, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );
        let mut newly_connected = Vec::new();
        table.drain_events(Duration::from_secs(30), &mut newly_connected);

        caller
            .send(b"payload", Timestamp::from_micros(4))
            .expect("caller sends");
        let data_packet = next_packet(&mut caller);
        assert_eq!(
            table.admit(
                peer,
                &data_packet,
                Timestamp::from_micros(5),
                &options,
                0,
                1,
                &telemetry,
            ),
            Admit::Fed
        );

        // DATA is held by the negotiated TSBPD latency, which takes the max
        // of both sides' proposed delay -- the caller's default (120ms,
        // since `ConnectionOptions::default()` is used above) wins over the
        // listener's 20ms. Drive the peer timers past that deadline before
        // observing logical delivery (matches caller.rs's own admission
        // tests' established pattern).
        let mut outbound = Vec::new();
        table.poll_outbound(Timestamp::from_micros(125_000), &mut outbound);
        table.drain_events(Duration::from_secs(30), &mut newly_connected);

        let physical = table.physical_for_address(peer).expect("peer admitted");
        assert_eq!(
            table.get_peer(&physical).expect("peer entry").data_events,
            1,
            "one DataReceived event must count as exactly one data_events increment"
        );
    }

    /// The observer seam used by benchmark diagnostics sees the delivered
    /// application payload together with the logical identity its per-peer
    /// state is keyed on, and `AdmissionPeer::logical_peer_id` agrees.
    #[test]
    fn drain_events_observed_exposes_payload_and_logical_id() {
        let peer = "127.0.0.1:11043".parse().expect("address");
        let options = AdmissionOptions::basic(0x7777, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, peer, 0x8888, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );
        let mut newly_connected = Vec::new();
        table.drain_events_observed(Duration::from_secs(30), &mut newly_connected, |_| {});

        caller
            .send(b"observed-payload", Timestamp::from_micros(4))
            .expect("caller sends");
        let data_packet = next_packet(&mut caller);
        assert_eq!(
            table.admit(
                peer,
                &data_packet,
                Timestamp::from_micros(5),
                &options,
                0,
                1,
                &telemetry,
            ),
            Admit::Fed
        );
        let mut outbound = Vec::new();
        table.poll_outbound(Timestamp::from_micros(125_000), &mut outbound);

        let mut observed = Vec::new();
        table.drain_events_observed(Duration::from_secs(30), &mut newly_connected, |event| {
            if let ConnectionEvent::DataReceived { payload, .. } = &event.event {
                observed.push((event.logical_peer, payload.clone()));
            }
        });
        assert_eq!(observed.len(), 1, "one delivered payload observed");
        let (logical_peer, payload) = &observed[0];
        assert!(payload.eq(&b"observed-payload"[..]));
        let physical = table.physical_for_address(peer).expect("peer admitted");
        assert_eq!(
            table
                .get_peer(&physical)
                .expect("peer entry")
                .logical_peer_id(),
            *logical_peer,
            "peer id accessor must match the event identity"
        );
    }

    /// Bench listeners prune per-peer diagnostic state through this trace when
    /// a peer retires internally rather than through a promotion handoff.
    #[cfg(feature = "bench-internals")]
    #[test]
    fn retiring_a_peer_reports_its_logical_id_for_bench_cleanup() {
        let peer = "127.0.0.1:11043".parse().expect("address");
        let options = AdmissionOptions::basic(0x7777, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();
        let _caller = established_at(&mut table, peer, 0x8889, &options, &telemetry);
        let physical = table.physical_for_address(peer).expect("peer admitted");
        let logical = table.get_peer(&physical).expect("peer entry").logical_peer;
        assert!(table.take_retired_logical_peers_for_bench().is_empty());
        drop(table.remove(logical).expect("retire the peer"));
        assert_eq!(table.take_retired_logical_peers_for_bench(), vec![logical]);
        assert!(
            table.take_retired_logical_peers_for_bench().is_empty(),
            "the bench trace drains once per runtime loop"
        );
    }

    /// A retired peer's SRT-level receive totals must stay visible through the
    /// table, exactly as its live totals are, so a run's loss/duplicate
    /// accounting cannot shrink as peers churn.
    #[test]
    fn receiver_totals_report_live_peers_and_survive_retirement() {
        let peer = "127.0.0.1:11042".parse().expect("address");
        let options = AdmissionOptions::basic(0x7777, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, peer, 0x8888, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );

        caller
            .send(b"payload", Timestamp::from_micros(4))
            .expect("caller sends");
        let data_packet = next_packet(&mut caller);
        assert_eq!(
            table.admit(
                peer,
                &data_packet,
                Timestamp::from_micros(5),
                &options,
                0,
                1,
                &telemetry,
            ),
            Admit::Fed
        );
        let accepted = table.receiver_totals();

        // The identical datagram again: the receiver has not played the
        // payload out yet (the negotiated TSBPD latency is 120ms), so this is
        // a duplicate by the protocol's own rule.
        assert_eq!(
            table.admit(
                peer,
                &data_packet,
                Timestamp::from_micros(6),
                &options,
                0,
                1,
                &telemetry,
            ),
            Admit::Fed
        );
        let live = table.receiver_totals();
        assert_eq!(
            live.duplicates,
            accepted.duplicates + 1,
            "a live peer's duplicate must be visible through the table"
        );
        assert_eq!(live.lost, accepted.lost);

        let physical = table.physical_for_address(peer).expect("peer admitted");
        let logical = table.get_peer(&physical).expect("peer entry").logical_peer;
        drop(table.remove(logical).expect("retire the peer"));
        assert_eq!(
            table.receiver_totals(),
            live,
            "retiring a peer must not erase the totals it contributed"
        );
    }

    /// A04: `prune_idle` must start an orderly close on an established peer
    /// that has gone quiet past `idle_timeout`, and must leave an equally
    /// old but still-active peer completely untouched.
    ///
    /// Adversarial sink: reserves the requested capacity but hands the
    /// protocol a SHORTER buffer, so `poll_output_into` refuses
    /// (`InsufficientBuffer`) while the protocol output stays queued. That is
    /// the deterministic injection for the peer-side materialization-failure
    /// contract: no kernel, no timing.
    struct ShortPeerSink {
        committed: Vec<(std::net::SocketAddr, Vec<u8>)>,
        attributions: Vec<crate::sink::TxAttribution>,
        short_by: usize,
        /// Only this peer is failed; others materialize normally.
        failing: Option<std::net::SocketAddr>,
    }

    struct ShortPeerSlot<'a> {
        sink: &'a mut ShortPeerSink,
        peer: std::net::SocketAddr,
        buf: Vec<u8>,
    }

    impl DatagramSlot for ShortPeerSlot<'_> {
        fn bytes_mut(&mut self) -> &mut [u8] {
            &mut self.buf
        }

        fn commit(
            self,
            len: usize,
            _class: srt_proto::DatagramClass,
            _source_due_micros: Option<u64>,
        ) {
            let mut buf = self.buf;
            buf.truncate(len);
            self.sink.committed.push((self.peer, buf));
        }
    }

    impl DatagramSink for ShortPeerSink {
        type Slot<'a> = ShortPeerSlot<'a>;

        fn acquire_target(
            &mut self,
            target: crate::sink::DatagramTarget,
            wire_len: usize,
        ) -> Result<Option<Self::Slot<'_>>, srt_proto::Error> {
            let fails = self.failing.is_none_or(|peer| peer == target.peer);
            let len = if fails {
                wire_len.saturating_sub(self.short_by).max(1)
            } else {
                wire_len
            };
            self.attributions.push(target.attribution);
            Ok(Some(ShortPeerSlot {
                sink: self,
                peer: target.peer,
                buf: vec![0u8; len],
            }))
        }

        fn acquire(
            &mut self,
            peer: std::net::SocketAddr,
            wire_len: usize,
        ) -> Result<Option<Self::Slot<'_>>, srt_proto::Error> {
            self.acquire_target(crate::sink::DatagramTarget::unattributed(peer), wire_len)
        }
    }

    /// Establish one direct peer and leave it with queued listener-side output
    /// (a SHUTDOWN), which is what the materialization path then refuses.
    fn established_peer_with_queued_output(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        socket_id: u32,
        options: &AdmissionOptions,
        telemetry: &IngressTelemetry,
    ) -> LogicalPeerId {
        let (mut caller, conclusion) =
            admit_up_to_conclusion(table, peer, socket_id, options, telemetry);
        admit_conclusion(table, peer, &mut caller, &conclusion, options, telemetry);
        let slot_idx = table.peer_slot_index_for_test(peer).expect("peer slot");
        let entry = table
            .direct_peer_mut_for_test(slot_idx)
            .expect("direct peer");
        entry.conn.disconnect(Timestamp::from_micros(2_000_000));
        entry.logical_peer
    }

    /// A peer materialization failure must be typed, attributed to the logical
    /// peer, leave the output queued, and never read as "nothing to send".
    #[test]
    fn peer_protocol_materialization_failure_is_typed_and_attributed() {
        let peer: std::net::SocketAddr = "127.0.0.1:11090".parse().expect("address");
        let options = AdmissionOptions::basic(0x9111, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();
        let logical =
            established_peer_with_queued_output(&mut table, peer, 0x9112, &options, &telemetry);

        let now = Timestamp::from_micros(3_000_000);
        let mut short = ShortPeerSink {
            committed: Vec::new(),
            attributions: Vec::new(),
            short_by: 8,
            failing: None,
        };
        let report = table.poll_outbound_bounded_to(now, OutputDrainBudget::default(), &mut short);
        assert_eq!(
            report.protocol_output_failures, 1,
            "the refusal is counted on the report"
        );
        assert_eq!(
            report.protocol_output_error_kind,
            Some(srt_proto::ErrorKind::InsufficientBuffer)
        );
        assert_eq!(report.status, OutputDrainStatus::ProtocolError);
        assert!(short.committed.is_empty(), "nothing was committed");
        assert_eq!(
            short.attributions.len(),
            1,
            "one reservation, carrying the logical peer"
        );
        assert_eq!(short.attributions[0].peer_id(), Some(logical));
        assert_eq!(short.attributions[0].leg(), 0, "a direct peer is leg zero");

        let mut failures = Vec::new();
        table.poll_output_failures(8, &mut failures);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].attribution.peer_id(), Some(logical));
        assert_eq!(failures[0].kind, srt_proto::ErrorKind::InsufficientBuffer);
        assert!(!failures[0].reason.is_empty(), "the reason is preserved");
    }

    /// Follow-up: the quarantined peer is neither re-offered nor re-reported,
    /// and it stops counting as pending work.
    #[test]
    fn quarantined_peer_is_not_reoffered() {
        let peer: std::net::SocketAddr = "127.0.0.1:11092".parse().expect("address");
        let options = AdmissionOptions::basic(0x9115, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();
        established_peer_with_queued_output(&mut table, peer, 0x9116, &options, &telemetry);
        let now = Timestamp::from_micros(3_000_000);
        let mut short = ShortPeerSink {
            committed: Vec::new(),
            attributions: Vec::new(),
            short_by: 8,
            failing: None,
        };
        let report = table.poll_outbound_bounded_to(now, OutputDrainBudget::default(), &mut short);
        assert_eq!(report.protocol_output_failures, 1);
        // Drain the single attributed record: the quarantine is what makes it
        // single, and that is what the rest of this test checks.
        let mut drained = Vec::new();
        table.poll_output_failures(8, &mut drained);
        assert_eq!(drained.len(), 1);
        assert!(
            drained[0].attribution.peer_id().is_some(),
            "the failure names a logical peer"
        );

        for _ in 0..3 {
            let mut again = ShortPeerSink {
                committed: Vec::new(),
                attributions: Vec::new(),
                short_by: 8,
                failing: None,
            };
            let report =
                table.poll_outbound_bounded_to(now, OutputDrainBudget::default(), &mut again);
            assert_eq!(report.protocol_output_failures, 0, "no repeated reporting");
            assert!(again.attributions.is_empty(), "no repeated offering");
        }
        let mut more = Vec::new();
        table.poll_output_failures(8, &mut more);
        assert!(more.is_empty(), "one failure per peer, not one per visit");
        assert!(
            !table.has_pending_output(now),
            "a quarantined peer is not schedulable work"
        );
    }

    /// A successful peer materialization is unchanged: reserve, materialize,
    /// commit, with the attribution recorded.
    #[test]
    fn peer_materialization_success_still_commits_with_attribution() {
        let peer: std::net::SocketAddr = "127.0.0.1:11091".parse().expect("address");
        let options = AdmissionOptions::basic(0x9113, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();
        let logical =
            established_peer_with_queued_output(&mut table, peer, 0x9114, &options, &telemetry);
        let now = Timestamp::from_micros(3_000_000);
        let mut sink = ShortPeerSink {
            committed: Vec::new(),
            attributions: Vec::new(),
            short_by: 0,
            failing: None,
        };
        let report = table.poll_outbound_bounded_to(now, OutputDrainBudget::default(), &mut sink);
        assert_eq!(report.protocol_output_failures, 0);
        assert_eq!(sink.committed.len(), 1, "the datagram is committed");
        assert_eq!(sink.committed[0].0, peer);
        assert_eq!(sink.attributions[0].peer_id(), Some(logical));
        assert_eq!(table.output_failures_pending(), 0);
    }

    /// Adversarial peer-side counterpart: more established peers fault than the
    /// old 64-entry queue could hold, with nothing drained in between, and
    /// every one must still come back exactly once.
    #[test]
    fn every_quarantined_peer_stays_discoverable_past_any_queue_bound() {
        /// Comfortably past the 64-entry bound the queue used to have.
        const PEERS: usize = 70;
        const { assert!(PEERS > 64) };
        let options = AdmissionOptions::basic(0x9200, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();
        let now = Timestamp::from_micros(3_000_000);
        let mut expected = Vec::with_capacity(PEERS);
        for i in 0..PEERS {
            let peer: std::net::SocketAddr = format!("127.0.0.1:{}", 21_000 + i)
                .parse()
                .expect("address");
            expected.push(established_peer_with_queued_output(
                &mut table,
                peer,
                0x9200 + i as u32,
                &options,
                &telemetry,
            ));
        }

        // Every peer faults in one visit; nothing is drained until after.
        let mut short = ShortPeerSink {
            committed: Vec::new(),
            attributions: Vec::new(),
            short_by: 8,
            failing: None,
        };
        let budget = OutputDrainBudget::new(4096, 4096, 1 << 22);
        let _ = table.poll_outbound_bounded_to(now, budget, &mut short);
        assert!(short.committed.is_empty(), "no peer materialized anything");
        assert_eq!(table.output_failures_pending(), PEERS);

        let mut failures = Vec::new();
        table.poll_output_failures(PEERS * 2, &mut failures);
        assert_eq!(failures.len(), PEERS, "no record was lost");
        let mut reported: Vec<u64> = failures
            .iter()
            .filter_map(|record| record.attribution.peer_id())
            .map(|id| id.as_u64())
            .collect();
        reported.sort_unstable();
        let mut expected: Vec<u64> = expected.iter().map(|id| id.as_u64()).collect();
        expected.sort_unstable();
        assert_eq!(
            reported, expected,
            "every failed peer returned exactly once"
        );
        assert_eq!(table.output_failures_pending(), 0);
        let mut again = Vec::new();
        table.poll_output_failures(PEERS * 2, &mut again);
        assert!(again.is_empty());
    }

    /// Peer-side lifecycle boundedness: retire a quarantined direct peer
    /// WITHOUT draining its record, then let the arena reuse the slot for a
    /// fresh peer and fault that one too.
    ///
    /// The index key is generation-safe, so the successor's own record is what
    /// comes out, and the retired peer's key is purged rather than left to
    /// alias the slot it no longer owns.
    #[test]
    fn peer_failure_index_is_purged_on_retirement_and_survives_slot_reuse() {
        let options = AdmissionOptions::basic(0x9300, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();
        let peer_a: std::net::SocketAddr = "127.0.0.1:23001".parse().expect("address");
        let peer_b: std::net::SocketAddr = "127.0.0.1:23002".parse().expect("address");
        let now = Timestamp::from_micros(3_000_000);
        let budget = OutputDrainBudget::new(64, 64, 1 << 20);

        let first =
            established_peer_with_queued_output(&mut table, peer_a, 0x9301, &options, &telemetry);
        let mut short = ShortPeerSink {
            committed: Vec::new(),
            attributions: Vec::new(),
            short_by: 8,
            failing: None,
        };
        let _ = table.poll_outbound_bounded_to(now, budget, &mut short);
        assert_eq!(table.output_failures_pending(), 1);

        // Retire WITHOUT draining, then reuse the arena slot for a new peer.
        let physical_a = table.physical_for_address(peer_a).expect("physical peer");
        table.remove_physical(physical_a).expect("retired");
        assert_eq!(
            table.output_failures_pending(),
            0,
            "a retired peer's index entry is purged"
        );

        let second =
            established_peer_with_queued_output(&mut table, peer_b, 0x9302, &options, &telemetry);
        let mut short = ShortPeerSink {
            committed: Vec::new(),
            attributions: Vec::new(),
            short_by: 8,
            failing: None,
        };
        let _ = table.poll_outbound_bounded_to(now, budget, &mut short);

        let mut failures = Vec::new();
        table.poll_output_failures(64, &mut failures);
        assert_eq!(failures.len(), 1, "exactly the new peer's record");
        assert_eq!(
            failures[0].attribution.peer_id(),
            Some(second),
            "the record belongs to the peer that faulted, not to a stale slot"
        );
        assert_ne!(first, second, "distinct logical peers");
        assert_eq!(table.output_failures_pending(), 0);
    }

    /// Repeated fault/retire churn must not grow the index without bound.
    #[test]
    fn peer_failure_index_never_exceeds_the_live_quarantined_population() {
        let options = AdmissionOptions::basic(0x9400, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();
        let now = Timestamp::from_micros(3_000_000);
        let budget = OutputDrainBudget::new(64, 64, 1 << 20);
        for round in 0..32u32 {
            let peer: std::net::SocketAddr = format!("127.0.0.1:{}", 25_000 + round)
                .parse()
                .expect("address");
            established_peer_with_queued_output(
                &mut table,
                peer,
                0x9500 + round,
                &options,
                &telemetry,
            );
            let mut short = ShortPeerSink {
                committed: Vec::new(),
                attributions: Vec::new(),
                short_by: 8,
                failing: None,
            };
            let _ = table.poll_outbound_bounded_to(now, budget, &mut short);
            assert_eq!(
                table.output_failures_pending(),
                1,
                "round {round}: one live quarantined peer"
            );
            let physical = table.physical_for_address(peer).expect("physical peer");
            table.remove_physical(physical).expect("retired");
            assert_eq!(table.output_failures_pending(), 0, "round {round}: purged");
        }
    }

    /// `population` established peers, each quarantined with an undrained
    /// failure record.
    fn quarantined_peers(table: &mut PeerTable, population: u16, telemetry: &IngressTelemetry) {
        let options = AdmissionOptions::basic(0x9600, 20, false);
        for i in 0..population {
            let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 30_000 + i));
            established_peer_with_queued_output(
                table,
                peer,
                0x9600 + u32::from(i),
                &options,
                telemetry,
            );
        }
        let mut short = ShortPeerSink {
            committed: Vec::new(),
            attributions: Vec::new(),
            short_by: 8,
            failing: None,
        };
        let budget = OutputDrainBudget::new(1 << 16, 1 << 16, 1 << 28);
        let _ =
            table.poll_outbound_bounded_to(Timestamp::from_micros(3_000_000), budget, &mut short);
        assert_eq!(table.output_failures_pending(), usize::from(population));
    }

    /// One established peer holding `window` DATA packets in its receive
    /// buffer: the caller's first packet never arrives, so every later one
    /// waits behind the gap.
    fn peer_buffering(
        table: &mut PeerTable,
        peer: std::net::SocketAddr,
        window: usize,
        telemetry: &IngressTelemetry,
    ) -> LogicalPeerId {
        let options = AdmissionOptions::basic(0x9700, 120, false);
        let (mut caller, conclusion) =
            admit_up_to_conclusion(table, peer, 0x9701, &options, telemetry);
        admit_conclusion(table, peer, &mut caller, &conclusion, &options, telemetry);
        let now = Timestamp::from_micros(4);
        let mut data = Vec::new();
        for _ in 0..=window {
            caller.send(b"buffered", now).expect("caller sends");
            while let Some(output) = caller.poll_output().expect("output materializes") {
                if let ConnectionOutput::SendPacket(packet) = output
                    && packet[0] & 0x80 == 0
                {
                    data.push(packet);
                }
            }
        }
        for packet in &data[1..] {
            let admitted = table.admit(peer, packet, now, &options, 0, 1, telemetry);
            assert_eq!(admitted, Admit::Fed);
        }
        let slot_idx = table.peer_slot_index_for_test(peer).expect("peer slot");
        let entry = table
            .direct_peer_mut_for_test(slot_idx)
            .expect("direct peer");
        let buffered = entry
            .conn
            .receiver_stats()
            .expect("receiver")
            .packets_in_buffer;
        assert_eq!(buffered as usize, window, "packets held behind the gap");
        entry.logical_peer
    }

    /// F15: retiring one peer forgets its failure record and routes by the
    /// keys it is known by and folds its receive counters from scalars, so
    /// the work is the same whether 8 or 512 other peers hold failure
    /// records and whether the retiring peer buffers 4 or 512 packets.
    #[test]
    fn retiring_a_peer_does_work_independent_of_population_and_window() {
        for (population, window) in [(8, 4), (64, 64), (512, 512)] {
            let telemetry = IngressTelemetry::new();
            let mut table = PeerTable::new();
            quarantined_peers(&mut table, population, &telemetry);
            let peer = std::net::SocketAddr::from(([127, 0, 0, 2], 40_000));
            let logical = peer_buffering(&mut table, peer, window, &telemetry);
            let before = table.receiver_totals();

            let (removed, work) = crate::work::WorkCounters::measure(|| table.remove(logical));
            assert!(removed.is_some(), "the peer is retired");
            assert_eq!(
                (work.retirement_probes, work.receiver_stat_entries),
                (1, 0),
                "population {population}, window {window}: one keyed removal, no buffer walk"
            );
            assert_eq!(
                table.receiver_totals(),
                before,
                "its counters stay in the ledger"
            );
            assert_eq!(table.output_failures_pending(), usize::from(population));
        }
    }

    /// A one-leg bonded group whose leg is quarantined with its failure key
    /// indexed, as the group drain leaves it.
    fn quarantined_group(table: &mut PeerTable) -> srt_lifecycle::LogicalGroupKey {
        let address: std::net::SocketAddr = "127.0.0.3:9300".parse().expect("address");
        let (physical, slot_idx) = insert_test_peer(table, address, 0);
        let key = srt_lifecycle::LogicalGroupKey {
            group_id: 3,
            stream_id: None,
        };
        let mut group = srt_proto::SrtGroup::new(
            srt_proto::handshake::SRTGROUP_MASK | 3,
            srt_proto::GroupMode::Broadcast,
        )
        .expect("valid group");
        let connection = SrtConnection::new_listener(ConnectionOptions::default());
        table.window_memory_bytes += connection.window_memory_bound_bytes();
        group.add_member(1, 1, connection).expect("member added");
        if let Some(slot) = table.slots.get_by_slot_mut(slot_idx) {
            *slot.value = PeerSlotTarget::GroupLeg(GroupMemberHandle {
                key: key.clone(),
                member_id: 1,
            });
        }
        table.sync_route(slot_idx);
        let leg = InboundGroupLeg {
            output_faulted: true,
            output_failure: None,
            terminal: false,
            physical,
            timers: ManualTimerStore::new(),
            pending_outputs: VecDeque::new(),
        };
        let logical_peer = table.allocate_logical_peer(LogicalPeerTarget::Group(key.clone()));
        let generation = table.allocate_group_generation();
        table.groups.insert(
            key.clone(),
            InboundGroup {
                group,
                legs: HashMap::from([(1, leg)]),
                leg_order: vec![1],
                ready_legs: VecDeque::new(),
                ready_legs_queued: HashSet::new(),
                representative_peer: address,
                logical_peer,
                generation,
                connected: true,
                disconnect_reason: None,
                stream_deadline: None,
                ever_connected: true,
                data_events: 0,
                last_data_at: Instant::now(),
                torn_down: false,
                logical_payloads_received: 0,
                logical_payload_bytes_received: 0,
                logical_payloads_sent: 0,
                logical_payload_bytes_sent: 0,
                backup_replay_indexed: None,
            },
        );
        table
            .protocol_failure_index
            .push_back(PeerFailureKey::Group {
                key: GroupReadyKey {
                    key: key.clone(),
                    generation,
                },
                member: 1,
            });
        key
    }

    /// F15, bonded: retiring a group removes each leg's failure key by its
    /// exact key, whatever the number of other quarantined peers.
    #[test]
    fn retiring_a_group_removes_its_failure_keys_without_a_population_pass() {
        for population in [8, 64, 512] {
            let telemetry = IngressTelemetry::new();
            let mut table = PeerTable::new();
            quarantined_peers(&mut table, population, &telemetry);
            let key = quarantined_group(&mut table);
            assert_eq!(table.output_failures_pending(), usize::from(population) + 1);

            let (removed, work) = crate::work::WorkCounters::measure(|| table.remove_group(key));
            assert!(removed.is_some(), "the group is retired");
            assert_eq!(
                work.retirement_probes, 1,
                "population {population}: one per leg"
            );
            assert_eq!(table.output_failures_pending(), usize::from(population));
        }
    }

    #[test]
    fn prune_idle_closes_a_quiet_established_peer_but_leaves_an_active_one_alone() {
        let quiet_peer = "127.0.0.1:11010".parse().expect("address");
        let active_peer = "127.0.0.1:11011".parse().expect("address");
        let options = AdmissionOptions::basic(0x9999, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let (mut quiet_caller, quiet_conclusion) =
            admit_up_to_conclusion(&mut table, quiet_peer, 0xAAAA, &options, &telemetry);
        admit_conclusion(
            &mut table,
            quiet_peer,
            &mut quiet_caller,
            &quiet_conclusion,
            &options,
            &telemetry,
        );
        let (mut active_caller, active_conclusion) =
            admit_up_to_conclusion(&mut table, active_peer, 0xBBBB, &options, &telemetry);
        admit_conclusion(
            &mut table,
            active_peer,
            &mut active_caller,
            &active_conclusion,
            &options,
            &telemetry,
        );

        // Both peers' Connected events drained -- both are now
        // `entry.connected == true`, both admitted at roughly the same
        // (synthetic) time inside `admit_conclusion`.
        let mut events = Vec::new();
        table.poll_events(&mut events);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.event, ConnectionEvent::Connected))
                .count(),
            2,
            "both peers must reach Connected"
        );

        // The active peer sends real data just before the idle sweep,
        // refreshing its `last_datagram_at`; the quiet peer sends nothing
        // further and keeps the timestamp `admit_conclusion` left it at.
        active_caller
            .send(b"still here", Timestamp::from_micros(1_999_999))
            .expect("active caller sends");
        let refresh_packet = next_packet(&mut active_caller);
        assert_eq!(
            table.admit(
                active_peer,
                &refresh_packet,
                Timestamp::from_micros(1_999_999),
                &options,
                0,
                1,
                &telemetry,
            ),
            Admit::Fed
        );

        let idle_timeout = Duration::from_micros(1_000_000);
        let now = Timestamp::from_micros(2_000_000);
        let closed = table.prune_idle(now, idle_timeout);
        assert_eq!(closed, 1, "exactly the quiet peer must be closed");

        let mut outbound = Vec::new();
        table.poll_outbound(now, &mut outbound);
        let mut events = Vec::new();
        table.poll_events(&mut events);
        assert!(
            events
                .iter()
                .any(|event| event.representative_peer == quiet_peer
                    && matches!(
                        event.event,
                        ConnectionEvent::StateChanged(srt_proto::ConnectionState::Closing)
                    )),
            "the quiet peer must observe its close starting from prune_idle, got {events:?}"
        );
        assert!(
            events
                .iter()
                .all(|event| event.representative_peer != active_peer),
            "the active peer must observe no event at all -- prune_idle must not touch it"
        );
        let active_physical = table
            .physical_for_address(active_peer)
            .expect("still present");
        assert!(
            table
                .get_peer(&active_physical)
                .expect("entry present")
                .connected,
            "the active peer must remain connected"
        );
    }

    /// F05: an accepted datagram only ever moves a peer's idle entry
    /// earlier, so an active peer's entry can surface before its real idle
    /// deadline. The prune must re-index it from the real activity stamp:
    /// the peer is left alone then, closed once it really goes quiet, and
    /// the idle wait is exact again afterwards.
    #[test]
    fn a_refreshed_peer_surfacing_early_is_reindexed_and_closed_when_quiet() {
        let peer = "127.0.0.1:11012".parse().expect("address");
        let options = AdmissionOptions::basic(0x9999, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();
        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, peer, 0xCCCC, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );
        let mut events = Vec::new();
        table.poll_events(&mut events);

        let refreshed_at = Timestamp::from_micros(1_500_000);
        caller.send(b"still here", refreshed_at).expect("send");
        let refresh = next_packet(&mut caller);
        assert_eq!(
            table.admit(peer, &refresh, refreshed_at, &options, 0, 1, &telemetry),
            Admit::Fed
        );

        let idle_timeout = Duration::from_micros(1_000_000);
        let early = Timestamp::from_micros(2_000_000);
        assert!(
            table.has_idle_due(early, idle_timeout),
            "conservative entry"
        );
        assert_eq!(table.prune_idle(early, idle_timeout), 0, "still active");
        assert_eq!(
            table.time_until_idle_deadline(early, idle_timeout, u64::MAX),
            500_000,
            "re-indexed at the real activity stamp"
        );
        assert!(!table.has_idle_due(early, idle_timeout));
        let quiet = Timestamp::from_micros(2_500_000);
        assert_eq!(
            table.prune_idle(quiet, idle_timeout),
            1,
            "closed once quiet"
        );
    }

    /// Opus review (A04): two peers sharing one physical UDP address --
    /// exactly what `mio_transport::Owner`'s shared caller socket produces
    /// by default (K01 `SocketOwnership::Shared`) -- must each be judged
    /// on their own idle state. `prune_idle`'s first draft collected a bare
    /// `SocketAddr` and re-resolved it via `physical_for_address`, which
    /// returns only the *first* slot at that address; with two peers at
    /// one address this silently disconnected whichever peer happened to
    /// occupy that first slot, independent of which one was actually
    /// idle -- capable of closing a perfectly healthy peer while leaving
    /// the genuinely idle one untouched forever.
    #[test]
    fn prune_idle_targets_the_correct_peer_when_two_peers_share_one_address() {
        let peer_addr = "127.0.0.1:11012".parse().expect("address");
        let options = AdmissionOptions::basic(0xDDDD, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let (mut quiet_caller, quiet_conclusion) =
            admit_up_to_conclusion(&mut table, peer_addr, 0xAAAA, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer_addr,
            &mut quiet_caller,
            &quiet_conclusion,
            &options,
            &telemetry,
        );
        // `local_socket_id` is the peer's own declared socket id (the
        // value the listener demuxes on), so it is known and unambiguous
        // even with several peers sharing one address, unlike
        // `physical_for_address` which cannot pick among them.
        let quiet_physical = table
            .physical_for_address(peer_addr)
            .expect("quiet admitted");

        let (mut active_caller, active_conclusion) =
            admit_up_to_conclusion(&mut table, peer_addr, 0xBBBB, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer_addr,
            &mut active_caller,
            &active_conclusion,
            &options,
            &telemetry,
        );

        let mut events = Vec::new();
        table.poll_events(&mut events);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.event, ConnectionEvent::Connected))
                .count(),
            2,
            "both peers, sharing one address, must reach Connected"
        );

        active_caller
            .send(b"still here", Timestamp::from_micros(1_999_999))
            .expect("active caller sends");
        let refresh_packet = next_packet(&mut active_caller);
        assert_eq!(
            table.admit(
                peer_addr,
                &refresh_packet,
                Timestamp::from_micros(1_999_999),
                &options,
                0,
                1,
                &telemetry,
            ),
            Admit::Fed
        );

        // The other same-address slot -- there is no public way to name
        // it in advance (its local_socket_id is a randomly-allocated
        // listener-side value, not the caller's own declared id), so it is
        // identified here as "whichever direct slot at this address is
        // not the quiet one".
        let active_physical = table
            .slots
            .iter()
            .find(|slot| {
                slot.address == peer_addr && slot.socket_id != quiet_physical.local_socket_id
            })
            .map(|slot| PhysicalPeerKey {
                address: slot.address,
                local_socket_id: slot.socket_id,
            })
            .expect("the second peer occupies a distinct slot at the same address");

        let idle_timeout = Duration::from_micros(1_000_000);
        let now = Timestamp::from_micros(2_000_000);
        let closed = table.prune_idle(now, idle_timeout);
        assert_eq!(
            closed, 1,
            "exactly one of the two same-address peers must be closed"
        );

        assert_eq!(
            table
                .get_peer(&quiet_physical)
                .expect("quiet peer entry still present")
                .conn
                .state(),
            srt_proto::ConnectionState::Closing,
            "the quiet peer specifically must be the one closed, not whichever peer \
             happens to occupy the first slot at the shared address"
        );
        assert_eq!(
            table
                .get_peer(&active_physical)
                .expect("active peer entry still present")
                .conn
                .state(),
            srt_proto::ConnectionState::Connected,
            "the active peer must remain untouched"
        );
    }

    /// Opus review (A04): `prune_idle` must key off the protocol's own
    /// `ConnectionState`, not the `AdmissionPeer::connected` bookkeeping
    /// flag -- the latter only updates once the *application* drains the
    /// corresponding event via `poll_events`, so a peer that is genuinely
    /// `Connected` at the protocol level but whose event has not yet been
    /// drained would otherwise be invisible to idle pruning (unlike
    /// `prune_half_open`, which it must stay bounded the same way).
    #[test]
    fn prune_idle_retires_a_quiet_peer_even_before_its_connected_event_is_drained() {
        let peer = "127.0.0.1:11013".parse().expect("address");
        let options = AdmissionOptions::basic(0xEEEE, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, peer, 0xFFFF, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );
        // Deliberately never call `poll_events` -- `entry.connected` stays
        // `false` for the rest of this test, exactly as it would for an
        // application whose event loop has fallen behind.
        let physical = table.physical_for_address(peer).expect("peer admitted");
        assert!(
            !table.get_peer(&physical).expect("entry present").connected,
            "connected must not have flipped without poll_events, or this test proves nothing"
        );

        let idle_timeout = Duration::from_micros(1_000_000);
        let now = Timestamp::from_micros(2_000_000);
        let closed = table.prune_idle(now, idle_timeout);
        assert_eq!(
            closed, 1,
            "a protocol-Connected, quiet-too-long peer must be retired regardless of \
             whether its Connected event has been drained yet"
        );
    }

    #[test]
    fn direct_peer_drain_never_exceeds_declared_action_packet_or_byte_budget() {
        let peer = "127.0.0.1:11050".parse().expect("address");
        let options = AdmissionOptions::basic(0xAAAA, 20, false);
        let telemetry = IngressTelemetry::new();
        let mut table = PeerTable::new();

        let (mut caller, conclusion) =
            admit_up_to_conclusion(&mut table, peer, 0xBBBB, &options, &telemetry);
        admit_conclusion(
            &mut table,
            peer,
            &mut caller,
            &conclusion,
            &options,
            &telemetry,
        );

        let mut events = Vec::new();
        table.poll_events(&mut events);
        let peer_id = events
            .iter()
            .find_map(|e| match e.event {
                srt_proto::ConnectionEvent::Connected => Some(e.logical_peer),
                _ => None,
            })
            .expect("peer reached Connected");

        // Send 5 messages from the listener peer
        for i in 0..5 {
            table
                .logical_peer_mut(&peer_id)
                .expect("logical peer exists")
                .send(
                    format!("peer payload {i}").as_bytes(),
                    Timestamp::from_micros(100),
                )
                .expect("send succeeds");
        }

        let now = Timestamp::from_micros(100);
        let mut out = Vec::new();

        // 1. Drain with max_bytes = 0 (zero means zero work, never unlimited)
        let report = table.poll_outbound_bounded(now, OutputDrainBudget::new(10, 10, 0), &mut out);
        assert_eq!(report.bytes, 0);
        assert_eq!(out.len(), 0);
        assert_eq!(report.status, OutputDrainStatus::BudgetExhausted);

        // Sample 1 packet to measure exact wire length
        let sample =
            table.poll_outbound_bounded(now, OutputDrainBudget::new(1, 1, 100_000), &mut out);
        let wire_len = sample.bytes;
        assert!(wire_len > 0);

        // 2. Drain with max_bytes = wire_len - 1
        let report = table.poll_outbound_bounded(
            now,
            OutputDrainBudget::new(10, 10, wire_len - 1),
            &mut out,
        );
        assert_eq!(report.bytes, 0);
        assert_eq!(out.len(), 0);
        assert_eq!(report.status, OutputDrainStatus::BudgetExhausted);

        // 3. Drain with max_bytes = wire_len (fits exactly 1 packet)
        let report =
            table.poll_outbound_bounded(now, OutputDrainBudget::new(10, 10, wire_len), &mut out);
        assert_eq!(report.bytes, wire_len);
        assert_eq!(out.len(), 1);
        assert_eq!(report.status, OutputDrainStatus::BudgetExhausted);

        // 4. Drain with max_bytes = wire_len + wire_len / 2 (second packet cannot fit)
        let report = table.poll_outbound_bounded(
            now,
            OutputDrainBudget::new(10, 10, wire_len + wire_len / 2),
            &mut out,
        );
        assert_eq!(report.bytes, wire_len);
        assert_eq!(out.len(), 1);
        assert_eq!(report.status, OutputDrainStatus::BudgetExhausted);
    }
}
