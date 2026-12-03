use crate::{
    BatchIoStats, HighResWaiter, ManualTimerStore, MonotonicDeadline, OutputDrainBudget,
    OutputDrainReport, drain_connected_outputs, schedule_wait_micros, sendmsg_connected_batch,
};
use srt_proto::{ConnectionOutput, SrtConnection, Timestamp};
use std::collections::VecDeque;
use std::hash::Hash;
use std::io;
use std::os::fd::AsRawFd;
use std::time::Duration;

/// Per-connection state for mio: protocol + owned socket + manual timers.
pub struct Conn {
    conn: SrtConnection,
    socket: mio::net::UdpSocket,
    timers: ManualTimerStore,
    pending_outputs: VecDeque<ConnectionOutput>,
    io_stats: BatchIoStats,
    output_drain: OutputDrainBudget,
}

impl Conn {
    pub fn new(conn: SrtConnection, socket: mio::net::UdpSocket) -> Self {
        Self::with_budgets(conn, socket, OutputDrainBudget::default())
    }

    /// Borrow the protocol state without exposing the adapter's internals.
    #[must_use]
    pub fn protocol(&self) -> &SrtConnection {
        &self.conn
    }

    /// Mutably access protocol state for a scoped custom-driver operation.
    pub fn protocol_mut(&mut self) -> &mut SrtConnection {
        &mut self.conn
    }

    /// Borrow the runtime socket used by this connection.
    #[must_use]
    pub fn socket(&self) -> &mio::net::UdpSocket {
        &self.socket
    }

    /// Like [`Self::new`], but stores the given budget instead of the
    /// default (K02): [`Self::drain_outputs`] honors this, not a hardcoded
    /// `::default()`, on every call.
    pub fn with_budgets(
        conn: SrtConnection,
        socket: mio::net::UdpSocket,
        output_drain: OutputDrainBudget,
    ) -> Self {
        Self {
            conn,
            socket,
            timers: ManualTimerStore::new(),
            pending_outputs: VecDeque::new(),
            io_stats: BatchIoStats::default(),
            output_drain,
        }
    }

    /// Fire expired manual timers.
    pub fn fire_expired(&mut self, now: Timestamp) {
        self.timers.fire_expired(now, &mut self.conn);
    }

    /// Compatibility wrapper using this `Conn`'s stored output budget.
    /// Returns true only for `ECONNREFUSED`; transient failures remain
    /// queued for the next tick.
    pub fn drain_outputs(&mut self, now: Timestamp) -> bool {
        self.drain_outputs_bounded(now, self.output_drain)
            .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
    }

    /// Drain a bounded amount of output, retaining every unsent datagram
    /// in protocol order on `WouldBlock`, partial `sendmmsg`, or error.
    pub fn drain_outputs_bounded(
        &mut self,
        now: Timestamp,
        budget: OutputDrainBudget,
    ) -> io::Result<OutputDrainReport> {
        let report = drain_connected_outputs(
            &mut self.conn,
            &mut self.timers,
            &mut self.pending_outputs,
            now,
            budget,
            |batch| sendmsg_connected_batch(self.socket.as_raw_fd(), batch),
        )?;
        self.io_stats.record_send(&report);
        Ok(report)
    }

    #[must_use]
    pub fn has_pending_outputs(&self) -> bool {
        !self.pending_outputs.is_empty()
    }

    #[must_use]
    pub fn io_stats(&self) -> BatchIoStats {
        self.io_stats
    }

    /// Compute poll timeout from next timer deadline.
    pub fn poll_timeout(&self, default: Duration, now: Timestamp) -> Duration {
        Duration::from_micros(
            self.timers
                .time_until_earliest(now, default.as_micros() as u64),
        )
    }

    /// Relative delay until this connection's next paced send or protocol timer.
    ///
    /// The worker turns this into an absolute [`MonotonicDeadline`] on its
    /// shared [`HighResWaiter`] (issue #82 A2). This is not a per-connection
    /// tail-spin (A1).
    #[must_use]
    pub fn schedule_wait(&self, now: Timestamp) -> Duration {
        Duration::from_micros(schedule_wait_micros(
            self.conn.time_until_send(now),
            self.timers.time_until_earliest(now, u64::MAX),
        ))
    }

    /// Publish this connection onto a worker waiter and arm its next deadline.
    ///
    /// After [`HighResWaiter::wait`], the caller must service the returned due
    /// batch and repeat immediately while `WaitOutcome::due_remaining` is set.
    /// One packet per visit remains the contract; Route B multi-admit is out
    /// of scope.
    pub fn schedule_on<K>(
        &self,
        waiter: &mut HighResWaiter<K>,
        key: K,
        now: Timestamp,
    ) -> io::Result<()>
    where
        K: Clone + Eq + Hash,
    {
        waiter.register(key.clone(), self.socket.as_raw_fd())?;
        waiter.set_deadline(key, MonotonicDeadline::after(self.schedule_wait(now)))
    }
}

/// Resolve, bind, and convert a complete listener configuration to mio
/// sockets. Applications retain the prepared policy and may drive their
/// own poll/worker architecture around it.
pub fn bind_listener(
    config: &crate::ListenerConfig,
) -> Result<crate::RuntimeListener<mio::net::UdpSocket>, crate::RuntimeBuildError> {
    let prepared = config.prepare(crate::RuntimeFlavor::Mio)?;
    let sockets = prepared
        .bind_sockets()?
        .into_iter()
        .map(mio::net::UdpSocket::from_std)
        .collect();
    Ok(crate::RuntimeListener { prepared, sockets })
}

/// Build one configured caller connection and connected mio socket.
pub fn caller(
    config: &crate::CallerConfig,
    now: Timestamp,
) -> Result<Conn, crate::RuntimeBuildError> {
    let prepared = config.prepare(crate::RuntimeFlavor::Mio)?;
    prepared.require_exclusive()?;
    let socket = mio::net::UdpSocket::from_std(prepared.bind_socket()?);
    Ok(Conn::with_budgets(
        prepared.connection(now)?,
        socket,
        prepared.transport.output_drain,
    ))
}

// ---------------------------------------------------------------------------
// Owner: a single Mio-driven listener/caller pair (A03)
// ---------------------------------------------------------------------------

const OWNER_LISTENER_TOKEN: mio::Token = mio::Token(0);
const OWNER_CALLER_TOKEN: mio::Token = mio::Token(1);
/// Token of promoted socket slot `i` is `PROMOTED_TOKEN_BASE + i`.
const PROMOTED_TOKEN_BASE: usize = 2;

/// One session's own connected socket (promoted here or relocated here).
/// Receive-only: the kernel delivers the session's 4-tuple to it, while
/// replies leave through the listener socket, whose address is the same.
struct PromotedSocket {
    socket: mio::net::UdpSocket,
    recv_pending: bool,
}

/// Connected sockets of this listener's promoted sessions. Empty unless the
/// listener's plan relocates; `ready` keeps each visit proportional to the
/// sockets with work, never to all of them.
#[derive(Default)]
struct PromotedSockets {
    slots: Vec<Option<PromotedSocket>>,
    free: Vec<usize>,
    by_peer: std::collections::HashMap<std::net::SocketAddr, usize>,
    /// Slots with receive readiness not yet drained.
    ready: Vec<usize>,
}

impl PromotedSockets {
    fn token(slot: usize) -> mio::Token {
        mio::Token(PROMOTED_TOKEN_BASE + slot)
    }

    fn insert(
        &mut self,
        poll: &mio::Poll,
        peer: std::net::SocketAddr,
        socket: std::net::UdpSocket,
    ) -> io::Result<()> {
        self.remove(poll, peer);
        socket.set_nonblocking(true)?;
        let mut socket = mio::net::UdpSocket::from_std(socket);
        let slot = self.free.pop().unwrap_or(self.slots.len());
        if let Err(error) =
            poll.registry()
                .register(&mut socket, Self::token(slot), mio::Interest::READABLE)
        {
            if slot < self.slots.len() {
                self.free.push(slot);
            }
            return Err(error);
        }
        let entry = PromotedSocket {
            socket,
            // Datagrams may have queued between bind and registration.
            recv_pending: true,
        };
        if slot == self.slots.len() {
            self.slots.push(Some(entry));
        } else {
            self.slots[slot] = Some(entry);
        }
        self.by_peer.insert(peer, slot);
        self.ready.push(slot);
        Ok(())
    }

    fn remove(&mut self, poll: &mio::Poll, peer: std::net::SocketAddr) {
        let Some(slot) = self.by_peer.remove(&peer) else {
            return;
        };
        if let Some(mut entry) = self.slots[slot].take() {
            let _ = poll.registry().deregister(&mut entry.socket);
        }
        self.free.push(slot);
    }

    fn get_mut(&mut self, slot: usize) -> Option<&mut PromotedSocket> {
        self.slots.get_mut(slot)?.as_mut()
    }

    fn has_continuation_work(&self) -> bool {
        !self.ready.is_empty()
    }

    /// Record receive readiness for the promoted socket behind `token`.
    fn note_event(&mut self, token: mio::Token, event: &mio::event::Event) {
        let Some(slot) = token.0.checked_sub(PROMOTED_TOKEN_BASE) else {
            return;
        };
        if let Some(entry) = self.get_mut(slot)
            && !entry.recv_pending
            && (event.is_readable() || event.is_error())
        {
            entry.recv_pending = true;
            self.ready.push(slot);
        }
    }
}

struct OwnerListenerSide {
    /// Application admission policy, stored once per listener.
    resolver: Option<crate::ListenerAdmissionResolver>,
    socket: mio::net::UdpSocket,
    peers: crate::PeerTable,
    admission: crate::AdmissionOptions,
    telemetry: crate::IngressTelemetry,
    /// Chunk-backed scratch for the listener: ingest DATA payloads then
    /// reach admission as refcounted slices instead of copies. The caller
    /// side keeps the borrowing scratch -- it receives ACK/NAK/control
    /// traffic, which carries no payload to copy and would pay 4x the
    /// scratch memory for nothing.
    recv_batch: crate::BytesRecvBatch,
    outbound: Vec<(std::net::SocketAddr, Vec<u8>)>,
    idle_timeout: Duration,
    transport: crate::ResolvedTransportConfig,
    recv_pending: bool,
    output_pending: bool,
    event_pending: bool,
    write_blocked: bool,
    /// Layout membership and the transfers owed to other members.
    routing: crate::owner_layout::ListenerRouting,
    /// Connected sockets of sessions promoted or relocated here.
    promoted: PromotedSockets,
}

impl OwnerListenerSide {
    /// Close the sockets of sessions that left the table, then start
    /// driving the ones admission or a transfer just gave this Owner (in
    /// that order, so a peer address reused by a new session keeps its new
    /// socket). A socket that cannot be registered is dropped and counted;
    /// its session carries on through the listener socket, which the kernel
    /// then matches again.
    fn sync_promoted(&mut self, poll: &mio::Poll) {
        if self.peers.has_freed_addresses() {
            for peer in self.peers.take_freed_addresses() {
                self.promoted.remove(poll, peer);
            }
        }
        if !self.routing.has_promoted() {
            return;
        }
        let mut failed = 0;
        for (peer, socket) in self.routing.take_promoted(&self.peers) {
            if self.promoted.insert(poll, peer, socket).is_err() {
                failed += 1;
            }
        }
        self.telemetry.record_promotion_failures(failed);
    }

    /// Drain the listener socket and every promoted socket with readiness,
    /// then register the promotions this admission decided. Returns the
    /// first receive error.
    fn receive(&mut self, poll: &mio::Poll, now: Timestamp) -> Option<io::Error> {
        let mut first_error = None;
        if self.recv_pending {
            let (peers, admission, telemetry, resolver, routing) = (
                &mut self.peers,
                &self.admission,
                &self.telemetry,
                self.resolver.as_ref(),
                &mut self.routing,
            );
            if let Err(error) = drain_side_recv_bytes(
                &mut self.recv_pending,
                self.socket.as_raw_fd(),
                &mut self.recv_batch,
                self.transport.recv_budget,
                now,
                |addr, data, at| {
                    let Some(peer) = addr else { return };
                    routing.admit_bytes(peers, resolver, peer, data, at, admission, telemetry);
                },
            ) {
                first_error.get_or_insert(error);
            }
        }
        if !self.promoted.ready.is_empty()
            && let Err(error) = drain_promoted_recv(self, now)
        {
            first_error.get_or_insert(error);
        }
        self.sync_promoted(poll);
        first_error
    }
}

struct OwnerCallerSide {
    socket: mio::net::UdpSocket,
    callers: crate::CallerPool,
    recv_batch: crate::RecvBatch,
    outbound: Vec<(std::net::SocketAddr, Vec<u8>)>,
    transport: crate::ResolvedTransportConfig,
    local_bind: Option<std::net::SocketAddr>,
    connect_config: crate::ConnectConfig,
    recv_pending: bool,
    output_pending: bool,
    event_pending: bool,
    write_blocked: bool,
}

/// A single [`mio::Poll`] driving one shared-socket listener side and one
/// shared-socket caller side together (A03).
///
/// Both sides are assembled entirely from this crate's existing
/// runtime-agnostic building blocks -- [`crate::PeerTable`] and
/// [`crate::CallerTable`] already implement admission, bounded scheduling,
/// and logical-handle bookkeeping with no socket of their own; the
/// `PreparedListener`/`PreparedCaller` doc comments already say a
/// shared-socket caller "needs a custom driver using `send_to`, the same
/// pattern this crate's listener side already uses" (K01). `Owner` is that
/// missing driver, kept deliberately narrow: exactly one non-pooled
/// listener socket ([`crate::advanced::prepared::ResolvedListenerTopology::PerPort`]) and
/// exactly one caller socket shared by every [`Owner::connect`]ed session
/// (which therefore requires `SocketOwnership::Shared`, not the default
/// `Exclusive`). Pooled/reuseport listener topologies and per-caller
/// connected sockets already have their own native `Conn`-based path
/// ([`bind_listener`], [`caller`]) and are out of scope here.
///
/// Readiness stays plain Mio throughout, per this card's own charter: no
/// dynamic runtime abstraction, and the async-runtime readiness/completion
/// cancellation cards (S04/S05) do not gate this independent path.
///
/// Caller pool capacity comes from the first caller's `ConnectConfig`, unless
/// overridden with [`Owner::set_caller_pool_capacity`]; each caller keeps its
/// own attempt deadline. Each
/// socket visit has finite receive, output and event budgets. Readiness
/// continuations survive budget exhaustion, including Mio's edge-triggered
/// receive path. A socket blocked on output waits for writable readiness.
pub struct Owner {
    poll: mio::Poll,
    events: mio::Events,
    listener: Option<OwnerListenerSide>,
    caller: Option<OwnerCallerSide>,
    caller_pool_capacity: Option<std::num::NonZeroUsize>,
    socket_memory_budget: Option<std::num::NonZeroUsize>,
}

impl Owner {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            poll: mio::Poll::new()?,
            events: mio::Events::with_capacity(1024),
            listener: None,
            caller: None,
            caller_pool_capacity: None,
            socket_memory_budget: None,
        })
    }

    /// Set the shared caller pool CAPACITY (`max_in_flight`): how many
    /// handshakes this owner may have in flight at once. It is a resource
    /// bound for the whole owner and does not touch any request's
    /// `attempt_deadline`, which stays each logical caller's own
    /// `CallerConfig.connect.attempt_deadline` (its clock starts at admission,
    /// never while queued). Must be called before the first connect.
    pub fn set_caller_pool_capacity(
        &mut self,
        max_in_flight: std::num::NonZeroUsize,
    ) -> Result<(), crate::RuntimeBuildError> {
        if self.caller.is_some() {
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                "caller_pool_capacity",
                "must be set before the first connect() call, not after the caller \
                 socket and its pool already exist",
            )));
        }
        self.caller_pool_capacity = Some(max_in_flight);
        Ok(())
    }

    /// Bind and register this owner's one listener socket. May be called at
    /// most once; a second call returns an error rather than silently
    /// leaking the first socket's registration.
    pub fn listen(
        &mut self,
        config: &crate::ListenerConfig,
    ) -> Result<(), crate::RuntimeBuildError> {
        self.listen_inner(config, None, None)
    }

    /// [`Self::listen`] with a synchronous, request-resolved admission policy
    /// (`AdmissionRequest -> AdmissionResolution`): per-StreamID authorization,
    /// latency, encryption and receiving-group identity, applied after cookie
    /// validation and before CONCLUSION -- the same semantics on every Owner
    /// runtime. The callback must be bounded and cache-backed.
    pub fn listen_with_resolver(
        &mut self,
        config: &crate::ListenerConfig,
        resolver: crate::ListenerAdmissionResolver,
    ) -> Result<(), crate::RuntimeBuildError> {
        self.listen_inner(config, Some(resolver), None)
    }

    /// Attach one Owner's share of a listener topology (see
    /// [`crate::owner_plans`] with [`crate::RuntimeFlavor::Mio`]). The
    /// Owners of one layout exchange [`crate::ListenerTransfer`]s through
    /// [`Self::poll_listener_transfers`] / [`Self::accept_listener_transfer`]:
    /// misdelivered CONCLUSIONs and, under promotion `Relocate`, bonded legs
    /// moving to their group's Owner. A group's size must not change while
    /// sessions are live.
    pub fn listen_planned(
        &mut self,
        plan: &crate::OwnerListenerPlan,
        resolver: Option<crate::ListenerAdmissionResolver>,
    ) -> Result<(), crate::RuntimeBuildError> {
        self.listen_inner(&plan.config, resolver, Some(plan))
    }

    /// Drain the transfers this Owner owes other members of its layout;
    /// deliver each to member `to`. Drain after every service visit.
    pub fn poll_listener_transfers(&mut self, out: &mut Vec<crate::ListenerTransfer>) {
        if let Some(side) = self.listener.as_mut() {
            side.routing.drain_into(&mut side.peers, out);
        }
    }

    /// Apply a transfer another member of this layout sent here: a
    /// forwarded CONCLUSION goes through the same admission path as one this
    /// Owner received itself; a relocated session joins this Owner on its
    /// own connected socket.
    pub fn accept_listener_transfer(&mut self, transfer: crate::ListenerTransfer, now: Timestamp) {
        let Some(side) = self.listener.as_mut() else {
            return;
        };
        side.routing.accept(
            transfer,
            &mut side.peers,
            side.resolver.as_ref(),
            now,
            &side.admission,
            &side.telemetry,
        );
        side.output_pending = true;
        side.event_pending = true;
        side.sync_promoted(&self.poll);
    }

    /// CONCLUSION forwards this Owner dropped because their target member
    /// already had 256 undelivered or unaccepted forwards.
    #[must_use]
    pub fn listener_forwards_dropped(&self) -> u64 {
        self.listener
            .as_ref()
            .map_or(0, |side| side.routing.dropped())
    }

    fn listen_inner(
        &mut self,
        config: &crate::ListenerConfig,
        resolver: Option<crate::ListenerAdmissionResolver>,
        plan: Option<&crate::OwnerListenerPlan>,
    ) -> Result<(), crate::RuntimeBuildError> {
        if self.listener.is_some() {
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                "listener",
                "Owner::listen was already called; this owner drives exactly one listener socket",
            )));
        }
        let prepared = config.prepare(crate::RuntimeFlavor::Mio)?;
        let claim = crate::owner_layout::check_listener_topology(plan, &prepared)?;
        if !prepared.bind.is_ipv4() {
            // `sendmsg_batch` (every reply this owner ever sends) rejects a
            // non-IPv4 destination at the syscall boundary, and that
            // rejection fails the *entire* batch it is found in -- not just
            // the one datagram -- discarding healthy peers' replies too. A
            // dual-stack (`[::]`) bind would still admit a genuine IPv6
            // sender (the recv path decodes AF_INET6 correctly) with no way
            // to filter it out at admission time, only to have every reply
            // batch containing it fail forever. Reject an IPv6 bind address
            // up front rather than accept a listener that can silently
            // start breaking every co-resident peer the moment one real
            // IPv6 sender reaches it.
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                "listener.bind",
                "Owner's send path (sendmsg_batch) is IPv4-only; bind an \
                 IPv4 address instead of an IPv6 or dual-stack one",
            )));
        }
        if let Some(budget) = prepared.admission.socket_memory_budget {
            let caller_requested = self
                .caller
                .as_ref()
                .map_or(0, |c| c.transport.socket_buffer_bytes.saturating_mul(4));
            let total = crate::owner_layout::listener_socket_bytes(&prepared, plan)
                .saturating_add(caller_requested);
            if total > budget.get() {
                return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                    "admission.socket_memory_budget",
                    format!(
                        "{total} bytes requested for combined listener and caller buffers exceeds owner budget of {} bytes",
                        budget.get()
                    ),
                )));
            }
            self.socket_memory_budget = Some(budget);
        }
        let mut socket = mio::net::UdpSocket::from_std(crate::owner_layout::bind_listener_socket(
            &prepared, plan,
        )?);
        let recv_batch =
            crate::BytesRecvBatch::for_transport(socket.as_raw_fd(), &prepared.transport)?;
        self.poll.registry().register(
            &mut socket,
            OWNER_LISTENER_TOKEN,
            mio::Interest::READABLE,
        )?;
        self.listener = Some(OwnerListenerSide {
            resolver,
            socket,
            admission: prepared.admission_options(),
            idle_timeout: prepared.admission.idle_timeout,
            peers: crate::owner_layout::listener_table(&prepared, plan),
            telemetry: crate::IngressTelemetry::new(),
            recv_batch,
            outbound: Vec::new(),
            transport: prepared.transport,
            recv_pending: false,
            output_pending: false,
            event_pending: false,
            write_blocked: false,
            routing: crate::owner_layout::ListenerRouting::new(&prepared, plan, claim),
            promoted: PromotedSockets::default(),
        });
        Ok(())
    }

    /// Start one outbound session on this owner's shared caller socket,
    /// binding and registering that socket on the first call. Every
    /// subsequent call adds another logical caller on the same socket
    /// (K01's `SocketOwnership::Shared`); `config.transport.ownership` must
    /// already be `Shared` -- the default `Exclusive` would `connect()` the
    /// socket to one remote, which cannot be shared with other sessions.
    ///
    /// Later calls must use compatible shared socket settings and pool policy.
    /// A full pool queues within its configured finite queue limit; applications
    /// observe queued outcomes through the caller pool.
    pub fn connect(
        &mut self,
        config: &crate::CallerConfig,
        now: Timestamp,
    ) -> Result<crate::PoolOutcome, crate::RuntimeBuildError> {
        let mut prepared = config.prepare(crate::RuntimeFlavor::Mio)?;
        if let Some(max_in_flight) = self.caller_pool_capacity {
            prepared.connect.max_in_flight = max_in_flight;
        }
        if prepared.transport.exclusive {
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                "caller.transport.ownership",
                "Owner::connect requires SocketOwnership::Shared; an \
                 Exclusive caller connects its own socket to a single \
                 remote and cannot share this owner's one egress socket \
                 with other logical callers",
            )));
        }
        if !config.remote.is_ipv4() {
            // Same reasoning as `listen`'s bind-family check: `sendmsg_batch`
            // is IPv4-only, and one non-IPv4 destination fails the whole
            // shared batch it rides in, not just its own datagram.
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                "caller.remote",
                "Owner's send path (sendmsg_batch) is IPv4-only; connect to \
                 an IPv4 remote address instead",
            )));
        }
        if let Some(side) = self.caller.as_ref() {
            prepared.validate_shared_compatibility(
                side.local_bind,
                side.transport,
                Some(side.connect_config),
            )?;
        }
        if self.caller.is_none() {
            if let Some(budget) = self.socket_memory_budget {
                let listener_requested = self.listener.as_ref().map_or(0, |l| {
                    l.transport
                        .socket_buffer_bytes
                        .saturating_mul(4)
                        .saturating_mul(l.transport.topology.listener_socket_count().get())
                });
                let total =
                    listener_requested.saturating_add(prepared.requested_socket_memory_bytes());
                if total > budget.get() {
                    return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                        "caller.socket_memory_budget",
                        format!(
                            "{total} bytes requested for combined listener and caller buffers exceeds owner budget of {} bytes",
                            budget.get()
                        ),
                    )));
                }
            }
            let mut socket = mio::net::UdpSocket::from_std(prepared.bind_socket()?);
            self.poll.registry().register(
                &mut socket,
                OWNER_CALLER_TOKEN,
                mio::Interest::READABLE,
            )?;
            let max_in_flight = prepared.connect.max_in_flight;
            self.caller = Some(OwnerCallerSide {
                socket,
                callers: crate::CallerPool::new(max_in_flight).with_automatic_key_refresh(),
                recv_batch: crate::RecvBatch::with_capacity(
                    prepared.transport.recv_batch_capacity(),
                    crate::RecvBatch::DEFAULT_BUF_LEN,
                )
                .with_arrival_stamps(prepared.transport.receive_timestamps),
                outbound: Vec::new(),
                transport: prepared.transport,
                local_bind: prepared.local_bind,
                connect_config: prepared.connect,
                recv_pending: false,
                output_pending: false,
                event_pending: false,
                write_blocked: false,
            });
        }
        let side = self.caller.as_mut().expect("just ensured above");
        side.callers.connect(prepared, now).map_err(|error| {
            crate::RuntimeBuildError::from(crate::ConfigError::new(
                "caller.connect",
                error.to_string(),
            ))
        })
    }

    /// Poll readiness and receive within each socket's configured budget.
    /// Remember unfinished receive work across visits. Fires no timers and sends
    /// nothing; call [`Self::drive`] afterward to do both.
    ///
    /// `now` is called only *after* [`mio::Poll::poll`] returns, not before
    /// it blocks: a `Timestamp` sampled before a multi-millisecond block
    /// would feed SRT's RTT/TSBPD arithmetic a stale value on every packet
    /// this call admits or feeds, by up to the full `timeout`.
    ///
    /// A [`std::io::Error`] from one side's recv is returned only after the
    /// other side has still been given its chance to drain -- one peer's
    /// per-socket failure (a bind that later starts returning `EPERM` from
    /// a firewall rule, say) must not also silence a healthy, unrelated
    /// side for that tick.
    pub fn poll_io(
        &mut self,
        timeout: Option<Duration>,
        now: impl FnOnce() -> Timestamp,
    ) -> io::Result<()> {
        // Continue known work without relying on another readiness edge.
        let pending = self.listener.as_ref().is_some_and(|side| {
            side_has_continuation_work(
                side.recv_pending,
                side.event_pending,
                side.write_blocked,
                side.output_pending,
                side.outbound.is_empty(),
            ) || side.promoted.has_continuation_work()
        }) || self.caller.as_ref().is_some_and(|side| {
            side_has_continuation_work(
                side.recv_pending,
                side.event_pending,
                side.write_blocked,
                side.output_pending,
                side.outbound.is_empty(),
            )
        });
        let timeout = if pending {
            Some(Duration::ZERO)
        } else {
            timeout
        };
        let started = std::time::Instant::now();
        loop {
            let remaining = timeout.map(|timeout| timeout.saturating_sub(started.elapsed()));
            match self.poll.poll(&mut self.events, remaining) {
                Ok(()) => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        for event in self.events.iter() {
            let side = match event.token() {
                OWNER_LISTENER_TOKEN => self.listener.as_mut().map(|side| {
                    (
                        &mut side.recv_pending,
                        &mut side.write_blocked,
                        &mut side.socket,
                    )
                }),
                OWNER_CALLER_TOKEN => self.caller.as_mut().map(|side| {
                    (
                        &mut side.recv_pending,
                        &mut side.write_blocked,
                        &mut side.socket,
                    )
                }),
                token => {
                    if let Some(side) = self.listener.as_mut() {
                        side.promoted.note_event(token, event);
                    }
                    None
                }
            };
            if let Some((recv_pending, write_blocked, socket)) = side {
                apply_readiness_event(&self.poll, event, recv_pending, write_blocked, socket)?;
            }
        }
        let now = now();
        let mut first_error = self
            .listener
            .as_mut()
            .and_then(|side| side.receive(&self.poll, now));
        if let Some(side) = self.caller.as_mut()
            && side.recv_pending
        {
            let callers = side.callers.table_mut();
            if let Err(error) = drain_side_recv(
                &mut side.recv_pending,
                side.socket.as_raw_fd(),
                &mut side.recv_batch,
                side.transport.recv_budget,
                now,
                |addr, data, at| {
                    let Some(peer) = addr else { return };
                    let _ = callers.feed(peer, data, at);
                },
            ) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Service both sides with finite per-side limits. The visit budget is
    /// capped by each side's transport configuration. Idle/pool maintenance
    /// has the same action limit; receive and application event visits have
    /// their own configured limits.
    ///
    /// `BudgetExhausted` requests another immediate visit. `Backpressured`
    /// requests a writable wait; the unsent suffix remains owned here.
    pub fn drive(
        &mut self,
        now: Timestamp,
        budget: crate::OutputDrainBudget,
    ) -> io::Result<crate::OutputDrainStatus> {
        let mut first_error = None;
        let mut status = crate::OutputDrainStatus::Drained;
        let mut remaining = budget;
        if let Some(side) = self.listener.as_mut() {
            status = status.combine(drive_listener_side(
                &self.poll,
                side,
                now,
                &mut remaining,
                &mut first_error,
            ));
        }
        if let Some(side) = self.caller.as_mut() {
            status = status.combine(drive_caller_side(
                &self.poll,
                side,
                now,
                &mut remaining,
                &mut first_error,
            ));
        }
        if (budget.max_actions > 0 && remaining.max_actions == 0)
            || (budget.max_packets > 0 && remaining.max_packets == 0)
            || (budget.max_bytes > 0 && remaining.max_bytes == 0)
        {
            status = status.combine(crate::OutputDrainStatus::BudgetExhausted);
        }
        first_error.map_or(Ok(status), Err)
    }

    /// Drain admitted-peer lifecycle/data events for the application.
    pub fn poll_listener_events(&mut self, out: &mut Vec<crate::AdmissionEvent>) {
        out.clear();
        let Some(side) = self.listener.as_mut() else {
            return;
        };
        side.peers
            .poll_events_bounded(side.transport.output_drain.max_actions, out);
        side.event_pending = side.peers.has_pending_events();
    }

    /// Drain protocol events (A05) for every direct outbound session --
    /// the caller-side counterpart to [`Self::poll_listener_events`].
    pub fn poll_caller_events(&mut self, out: &mut Vec<crate::CallerEvent>) {
        out.clear();
        let Some(side) = self.caller.as_mut() else {
            return;
        };
        side.callers
            .table_mut()
            .poll_events_bounded(side.transport.output_drain.max_actions, out);
        side.event_pending = side.callers.table().has_pending_events();
    }

    /// Drain bounded caller-pool lifecycle outcomes. A queued request's
    /// [`crate::PoolRequestId`] must be observed here to correlate its later
    /// admission, expiry, failure, or cancellation with the original call.
    pub fn poll_caller_pool_events(&mut self, out: &mut Vec<crate::PoolEvent>) {
        out.clear();
        let Some(side) = self.caller.as_mut() else {
            return;
        };
        side.callers
            .poll_outcomes_bounded(side.transport.output_drain.max_actions, out);
    }

    /// Steady-state handle for one admitted peer: send, stats, orderly close.
    pub fn listener_peer_mut(
        &mut self,
        id: crate::LogicalPeerId,
    ) -> Option<crate::LogicalPeerMut<'_>> {
        self.listener.as_mut()?.peers.logical_peer_mut(&id)
    }

    /// Steady-state handle for one outbound session: send, stats, orderly close.
    pub fn caller_mut(
        &mut self,
        id: crate::LogicalCallerId,
    ) -> Option<crate::LogicalCallerMut<'_>> {
        self.caller
            .as_mut()?
            .callers
            .table_mut()
            .logical_caller_mut(&id)
    }

    /// Atomically retire one admitted peer, reclaiming its table entry and
    /// buffers. `disconnect()` alone only transitions protocol state and
    /// leaves the entry (and its SRT send/receive buffers) resident; a peer
    /// that reaches its terminal state without a `disconnect()` call from
    /// this side (an EXP timeout, say, rather than a received SHUTDOWN)
    /// stays in the table until an application calls this explicitly.
    pub fn remove_listener_peer(
        &mut self,
        id: crate::LogicalPeerId,
    ) -> Option<crate::RemovedLogicalPeer> {
        self.listener.as_mut()?.peers.remove(id)
    }

    /// Atomically retire one outbound session. See
    /// [`Self::remove_listener_peer`] -- the same "disconnect leaves the
    /// entry resident" caveat applies here.
    pub fn remove_caller(
        &mut self,
        id: crate::LogicalCallerId,
    ) -> Option<crate::RemovedLogicalCaller> {
        self.caller.as_mut()?.callers.remove(id)
    }

    /// Unroute a peer immediately; `drive` reclaims its retained storage within
    /// the existing action budget and retains admission credit until completion.
    pub fn retire_listener_peer(&mut self, id: crate::LogicalPeerId) -> bool {
        self.listener
            .as_mut()
            .is_some_and(|side| side.peers.retire(id))
    }

    /// Unroute a caller without synchronously freeing its whole protocol window.
    pub fn retire_caller(&mut self, id: crate::LogicalCallerId) -> bool {
        self.caller
            .as_mut()
            .is_some_and(|side| side.callers.retire(id))
    }

    /// The listener socket's bound local address, once [`Self::listen`] has
    /// been called -- useful when binding an ephemeral port (`:0`).
    #[must_use]
    pub fn listener_local_addr(&self) -> Option<std::net::SocketAddr> {
        self.listener.as_ref()?.socket.local_addr().ok()
    }

    /// A snapshot of admission-path counters (invalid datagrams, capacity
    /// drops, cookie routing, ...) for the listener side, once
    /// [`Self::listen`] has been called.
    #[must_use]
    pub fn listener_telemetry(&self) -> Option<crate::IngressTelemetrySnapshot> {
        Some(self.listener.as_ref()?.telemetry.snapshot())
    }

    /// Effective, currently-observable caller-pool state (A04) -- in
    /// flight/queued counts and lifetime started/expired totals -- once
    /// [`Self::connect`] has been called at least once.
    #[must_use]
    pub fn caller_pool_stats(&self) -> Option<crate::CallerPoolStats> {
        Some(self.caller.as_ref()?.callers.stats())
    }

    /// Microseconds until either side's next due timer, for sizing
    /// [`Self::poll_io`]'s timeout. `default_us` is returned when neither
    /// side has anything scheduled.
    #[must_use]
    pub fn time_until_next_deadline(&mut self, now: Timestamp, default_us: u64) -> u64 {
        let mut wait = default_us;
        if let Some(side) = self.listener.as_mut() {
            match listener_time_until_deadline(side, now) {
                None => return 0,
                Some(side_wait) => wait = wait.min(side_wait),
            }
        }
        if let Some(side) = self.caller.as_mut() {
            match caller_time_until_deadline(side, now) {
                None => return 0,
                Some(side_wait) => wait = wait.min(side_wait),
            }
        }
        wait
    }
}

/// The listener side's contribution to [`Owner::time_until_next_deadline`],
/// or `None` if it already has work that must run immediately (equivalent
/// to the caller-visible `0`) -- split out to keep the combining function
/// itself a plain two-branch dispatcher.
fn listener_time_until_deadline(side: &mut OwnerListenerSide, now: Timestamp) -> Option<u64> {
    if side.recv_pending || side.event_pending || side.peers.retirements_pending() != 0 {
        return None;
    }
    let mut wait = side
        .peers
        .time_until_idle_deadline(now, side.idle_timeout, u64::MAX);
    if side.write_blocked {
        return Some(wait);
    }
    if side.output_pending || !side.outbound.is_empty() || side.peers.has_pending_output(now) {
        return None;
    }
    wait = wait.min(side.peers.time_until_next_deadline(now, u64::MAX));
    Some(wait)
}

/// The caller side's counterpart to [`listener_time_until_deadline`].
/// `CallerPool::time_until_next_deadline` already combines the pool's own
/// attempt deadlines with the underlying table's protocol timers, unlike
/// the listener side's genuinely separate idle/protocol indexes.
fn caller_time_until_deadline(side: &mut OwnerCallerSide, now: Timestamp) -> Option<u64> {
    if side.recv_pending || side.event_pending || side.callers.table().retirements_pending() != 0 {
        return None;
    }
    let wait = side.callers.time_until_next_deadline(now, u64::MAX);
    if side.write_blocked {
        return Some(wait);
    }
    if side.output_pending
        || !side.outbound.is_empty()
        || side.callers.table().has_pending_output(now)
    {
        return None;
    }
    Some(wait)
}

/// Whether a side has known work that must be revisited without waiting
/// for a new readiness edge -- the identical predicate [`Owner::poll_io`]
/// applies to both the listener and caller side.
fn side_has_continuation_work(
    recv_pending: bool,
    event_pending: bool,
    write_blocked: bool,
    output_pending: bool,
    outbound_empty: bool,
) -> bool {
    recv_pending || event_pending || (!write_blocked && (output_pending || !outbound_empty))
}

/// Apply one readiness event to a side's `recv_pending`/`write_blocked`
/// bookkeeping -- split out of [`Owner::poll_io`]'s own event loop, since
/// the listener and caller side otherwise repeat this identically.
fn apply_readiness_event(
    poll: &mio::Poll,
    event: &mio::event::Event,
    recv_pending: &mut bool,
    write_blocked: &mut bool,
    socket: &mut mio::net::UdpSocket,
) -> io::Result<()> {
    *recv_pending |= event.is_readable() || event.is_error();
    if event.is_writable() && *write_blocked {
        poll.registry()
            .reregister(socket, event.token(), mio::Interest::READABLE)?;
        *write_blocked = false;
    }
    Ok(())
}

/// [`drain_side_recv`] for a side whose scratch is chunk-backed: datagrams
/// are handed to `on_datagram` as refcounted slices of the batch's chunk.
fn drain_side_recv_bytes(
    recv_pending: &mut bool,
    fd: std::os::fd::RawFd,
    recv_batch: &mut crate::BytesRecvBatch,
    recv_budget: crate::RecvBudget,
    now: srt_proto::Timestamp,
    on_datagram: impl FnMut(Option<std::net::SocketAddr>, bytes::Bytes, srt_proto::Timestamp),
) -> io::Result<()> {
    match crate::drain_recv_fd_bytes(fd, recv_batch, recv_budget, now, on_datagram) {
        Ok(report) => {
            *recv_pending = !report.would_block;
            Ok(())
        }
        Err(error) => {
            *recv_pending = false;
            Err(error)
        }
    }
}

/// Drain one side's receive path and update its `recv_pending` flag from
/// the resulting [`crate::RecvDrainReport`] -- split out of
/// [`Owner::poll_io`]'s own body, since the listener and caller side
/// otherwise repeat this identically apart from `on_datagram`.
fn drain_side_recv(
    recv_pending: &mut bool,
    fd: std::os::fd::RawFd,
    recv_batch: &mut crate::RecvBatch,
    recv_budget: crate::RecvBudget,
    now: srt_proto::Timestamp,
    on_datagram: impl FnMut(Option<std::net::SocketAddr>, &[u8], srt_proto::Timestamp),
) -> io::Result<()> {
    match crate::drain_recv_fd(fd, recv_batch, recv_budget, now, on_datagram) {
        Ok(report) => {
            *recv_pending = !report.would_block;
            Ok(())
        }
        Err(error) => {
            *recv_pending = false;
            Err(error)
        }
    }
}

/// Drain the promoted sockets that reported readiness, through the
/// listener's admission path (the table demultiplexes by socket ID, so a
/// datagram is handled as if it had reached the listener socket, except that
/// a CONCLUSION creates a peer only with a cookie verified for that 4-tuple:
/// `ListenerRouting::admit_private_bytes`).
fn drain_promoted_recv(side: &mut OwnerListenerSide, now: Timestamp) -> io::Result<()> {
    let mut ready = std::mem::take(&mut side.promoted.ready);
    let mut first_error = None;
    let (peers, admission, telemetry, resolver, routing, recv_batch, promoted) = (
        &mut side.peers,
        &side.admission,
        &side.telemetry,
        side.resolver.as_ref(),
        &mut side.routing,
        &mut side.recv_batch,
        &mut side.promoted,
    );
    ready.retain(|&slot| {
        let Some(entry) = promoted.get_mut(slot) else {
            return false;
        };
        if !entry.recv_pending {
            return false;
        }
        if let Err(error) = drain_side_recv_bytes(
            &mut entry.recv_pending,
            entry.socket.as_raw_fd(),
            recv_batch,
            side.transport.recv_budget,
            now,
            |addr, data, at| {
                let Some(peer) = addr else { return };
                routing.admit_private_bytes(peers, resolver, peer, data, at, admission, telemetry);
            },
        ) {
            // A connected socket reports an ICMP port-unreachable as
            // ECONNREFUSED once; it is this session's condition, which its
            // SRT timers already handle. Drain again next visit.
            if error.kind() == io::ErrorKind::ConnectionRefused {
                entry.recv_pending = true;
            } else {
                first_error.get_or_insert(error);
            }
        }
        entry.recv_pending
    });
    side.promoted.ready = ready;
    first_error.map_or(Ok(()), Err)
}

fn drive_listener_side(
    poll: &mio::Poll,
    side: &mut OwnerListenerSide,
    now: Timestamp,
    remaining: &mut crate::OutputDrainBudget,
    first_error: &mut Option<io::Error>,
) -> crate::OutputDrainStatus {
    let was_empty = side.outbound.is_empty();
    let before_len = side.outbound.len();
    let before_bytes: usize = side.outbound.iter().map(|(_, packet)| packet.len()).sum();
    let side_budget = remaining.intersect(side.transport.output_drain);
    let reclaimed = side.peers.reclaim_retired(side_budget.max_actions);
    remaining.consume(reclaimed, 0, 0);
    let side_budget = remaining.intersect(side.transport.output_drain);
    let (_, maintenance_visits) =
        side.peers
            .prune_idle_bounded_with_visits(now, side.idle_timeout, side_budget.max_actions);
    remaining.consume(maintenance_visits, 0, 0);
    side.sync_promoted(poll);
    let flush_budget = if was_empty {
        let side_budget = remaining.intersect(side.transport.output_drain);
        let (report, visits) =
            side.peers
                .poll_outbound_bounded_with_visits(now, side_budget, &mut side.outbound);
        remaining.consume(visits, report.packets, report.bytes);
        side.output_pending = report.status == crate::OutputDrainStatus::BudgetExhausted;
        OutputDrainBudget::new(report.packets, report.packets, report.bytes)
    } else {
        remaining.intersect(side.transport.output_drain)
    };
    let status = flush_owner_side(
        poll,
        &mut side.socket,
        OWNER_LISTENER_TOKEN,
        &mut side.outbound,
        side.recv_pending,
        side.output_pending,
        &mut side.write_blocked,
        flush_budget,
        first_error,
    );
    if !was_empty {
        let after_bytes: usize = side.outbound.iter().map(|(_, packet)| packet.len()).sum();
        let sent = before_len.saturating_sub(side.outbound.len());
        remaining.consume(sent, sent, before_bytes.saturating_sub(after_bytes));
    }
    status
}

fn drive_caller_side(
    poll: &mio::Poll,
    side: &mut OwnerCallerSide,
    now: Timestamp,
    remaining: &mut crate::OutputDrainBudget,
    first_error: &mut Option<io::Error>,
) -> crate::OutputDrainStatus {
    let was_empty = side.outbound.is_empty();
    let before_len = side.outbound.len();
    let before_bytes: usize = side.outbound.iter().map(|(_, packet)| packet.len()).sum();
    let side_budget = remaining.intersect(side.transport.output_drain);
    let reclaimed = side.callers.reclaim_retired(side_budget.max_actions);
    remaining.consume(reclaimed, 0, 0);
    let side_budget = remaining.intersect(side.transport.output_drain);
    let (_, maintenance_visits) = side
        .callers
        .poll_expirations_bounded_with_visits(now, side_budget.max_actions);
    remaining.consume(maintenance_visits, 0, 0);
    let flush_budget = if was_empty {
        let side_budget = remaining.intersect(side.transport.output_drain);
        let (report, visits) = side.callers.table_mut().poll_outbound_bounded_with_visits(
            now,
            side_budget,
            &mut side.outbound,
        );
        remaining.consume(visits, report.packets, report.bytes);
        side.output_pending = report.status == crate::OutputDrainStatus::BudgetExhausted;
        OutputDrainBudget::new(report.packets, report.packets, report.bytes)
    } else {
        remaining.intersect(side.transport.output_drain)
    };
    let status = flush_owner_side(
        poll,
        &mut side.socket,
        OWNER_CALLER_TOKEN,
        &mut side.outbound,
        side.recv_pending,
        side.output_pending,
        &mut side.write_blocked,
        flush_budget,
        first_error,
    );
    if !was_empty {
        let after_bytes: usize = side.outbound.iter().map(|(_, packet)| packet.len()).sum();
        let sent = before_len.saturating_sub(side.outbound.len());
        remaining.consume(sent, sent, before_bytes.saturating_sub(after_bytes));
    }
    status
}

/// Flush one side's already-collected `outbound` queue and fold the result
/// into that side's [`crate::OutputDrainStatus`] -- the identical tail
/// half of [`Owner::drive`]'s listener and caller branches, extracted so
/// `drive` itself stays a plain two-branch dispatcher.
#[expect(
    clippy::too_many_arguments,
    reason = "split borrows of socket and drain state shared by drive's listener and caller arms"
)]
fn flush_owner_side(
    poll: &mio::Poll,
    socket: &mut mio::net::UdpSocket,
    token: mio::Token,
    outbound: &mut Vec<(std::net::SocketAddr, Vec<u8>)>,
    recv_pending: bool,
    output_pending: bool,
    write_blocked: &mut bool,
    budget: crate::OutputDrainBudget,
    first_error: &mut Option<io::Error>,
) -> crate::OutputDrainStatus {
    if !*write_blocked {
        match crate::flush_destined_bounded(socket.as_raw_fd(), outbound, budget) {
            Ok(report) => {
                // A positive partial send is runnable immediately; only a
                // zero-progress WouldBlock needs writable readiness.
                if report.sent == 0 && report.would_block {
                    if let Err(error) = poll.registry().reregister(
                        socket,
                        token,
                        mio::Interest::READABLE.add(mio::Interest::WRITABLE),
                    ) {
                        first_error.get_or_insert(error);
                    }
                    *write_blocked = true;
                }
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    owner_side_status(
        recv_pending,
        output_pending || !outbound.is_empty(),
        *write_blocked,
    )
}

fn owner_side_status(
    recv_pending: bool,
    output_pending: bool,
    write_blocked: bool,
) -> crate::OutputDrainStatus {
    if recv_pending || (output_pending && !write_blocked) {
        crate::OutputDrainStatus::BudgetExhausted
    } else if write_blocked {
        crate::OutputDrainStatus::Backpressured
    } else {
        crate::OutputDrainStatus::Drained
    }
}

#[cfg(test)]
mod owner_tests {
    use super::*;
    use crate::{AdmissionEvent, LogicalCallerState, PoolOutcome, SocketOwnership};
    use srt_proto::ConnectionEvent;
    use std::net::SocketAddr;
    use std::num::NonZeroUsize;

    fn now_ts(start: std::time::Instant) -> Timestamp {
        Timestamp::from_micros(start.elapsed().as_micros() as u64)
    }

    fn listener_config() -> crate::ListenerConfig {
        crate::ListenerConfig::builder("127.0.0.1:0".parse().unwrap())
            .topology(crate::ListenerTopology::PerPort)
            .configure_transport(|transport| transport.promotion = crate::PromotionPolicy::Never)
            .build()
            .expect("listener config")
    }

    fn shared_caller_config(remote: SocketAddr) -> crate::CallerConfig {
        crate::CallerConfig::builder(remote)
            .ownership(SocketOwnership::Shared)
            .build()
            .expect("caller config")
    }

    /// Drive both sides of one owner for up to `timeout`, calling `done`
    /// after every tick; returns as soon as `done` reports true.
    fn drive_until(
        owner: &mut Owner,
        start: std::time::Instant,
        timeout: Duration,
        mut done: impl FnMut(&mut Owner, Timestamp) -> bool,
    ) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            let wait_us = owner.time_until_next_deadline(now_ts(start), 5_000);
            owner
                .poll_io(Some(Duration::from_micros(wait_us)), || now_ts(start))
                .expect("poll_io");
            let now = now_ts(start);
            owner
                .drive(now, OutputDrainBudget::default())
                .expect("drive");
            if done(owner, now) {
                return true;
            }
        }
        false
    }

    /// A03: an `Owner` built with one listener and one shared-socket caller
    /// (both driven by the same `mio::Poll`) must connect, exchange a known
    /// payload, and close in an orderly way through only the public API --
    /// the acceptance criteria's minimal round trip.
    #[test]
    fn owner_connects_sends_receives_and_closes_one_session() {
        let start = std::time::Instant::now();
        let mut owner = Owner::new().expect("owner builds");
        owner.listen(&listener_config()).expect("listen");
        let listen_addr = owner.listener_local_addr().expect("listener bound");

        let crate::PoolOutcome::Admitted(caller_id) = owner
            .connect(&shared_caller_config(listen_addr), now_ts(start))
            .expect("connect")
        else {
            panic!("the first caller fits the pool limit")
        };

        // Connect: both sides reach Connected.
        let mut peer_id = None;
        let connected = drive_until(&mut owner, start, Duration::from_secs(5), |owner, _now| {
            let mut events = Vec::new();
            owner.poll_listener_events(&mut events);
            for event in events {
                if let AdmissionEvent {
                    logical_peer,
                    event: ConnectionEvent::Connected,
                    ..
                } = event
                {
                    peer_id = Some(logical_peer);
                }
            }
            peer_id.is_some()
                && owner.caller_mut(caller_id).and_then(|c| c.state())
                    == Some(LogicalCallerState::Connected)
        });
        assert!(connected, "caller and listener must both reach Connected");
        let peer_id = peer_id.expect("listener admitted the caller");

        // Send: the caller pushes a known payload; the listener must
        // observe it verbatim via DataReceived.
        owner
            .caller_mut(caller_id)
            .expect("caller session still exists")
            .send(b"known message", now_ts(start))
            .expect("caller sends");

        let mut received = None;
        let got_data = drive_until(&mut owner, start, Duration::from_secs(5), |owner, _now| {
            let mut events = Vec::new();
            owner.poll_listener_events(&mut events);
            for event in events {
                if event.logical_peer == peer_id
                    && let ConnectionEvent::DataReceived { payload, .. } = event.event
                {
                    received = Some(payload.chunks().fold(
                        Vec::with_capacity(payload.len()),
                        |mut message, chunk| {
                            message.extend_from_slice(chunk);
                            message
                        },
                    ));
                }
            }
            received.is_some()
        });
        assert!(got_data, "listener must receive the caller's payload");
        assert_eq!(received.expect("checked above"), b"known message");

        // Close: the caller disconnects; the listener must observe it.
        owner
            .caller_mut(caller_id)
            .expect("caller session still exists")
            .disconnect(now_ts(start));

        let mut saw_disconnect = false;
        let closed = drive_until(&mut owner, start, Duration::from_secs(5), |owner, _now| {
            let mut events = Vec::new();
            owner.poll_listener_events(&mut events);
            for event in events {
                if event.logical_peer == peer_id
                    && matches!(event.event, ConnectionEvent::Disconnected { .. })
                {
                    saw_disconnect = true;
                }
            }
            saw_disconnect
        });
        assert!(closed, "listener must observe the caller's orderly close");
    }

    /// A03 acceptance: multiple sessions survive one stalled peer. Three
    /// callers connect; the application never touches the middle one again
    /// after it connects (a stalled/idle consumer), while the other two
    /// send and receive a payload to completion -- proving one idle session
    /// does not block the others' progress through the same owner.
    #[test]
    fn multiple_sessions_survive_one_stalled_peer() {
        let start = std::time::Instant::now();
        let mut owner = Owner::new().expect("owner builds");
        owner
            .set_caller_pool_capacity(NonZeroUsize::new(2).unwrap())
            .unwrap();
        owner.listen(&listener_config()).expect("listen");
        let listen_addr = owner.listener_local_addr().expect("listener bound");

        // The "stalled peer": not a well-behaved idle session (which
        // generates no work and so exercises no fairness at all), but an
        // unrelated flood of garbage datagrams continuously hammering the
        // listener socket for the whole test -- the actual adversarial
        // condition the bounded caller-side scheduler (P02) and the
        // per-datagram admission path exist to stay fair under.
        let flood_running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flood_handle = {
            let flood_running = flood_running.clone();
            std::thread::spawn(move || {
                let flooder = std::net::UdpSocket::bind("127.0.0.1:0").expect("flooder binds");
                let garbage = vec![0xAA_u8; 200];
                while flood_running.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = flooder.send_to(&garbage, listen_addr);
                    std::thread::sleep(Duration::from_micros(50));
                }
            })
        };
        let stop_flood = || flood_running.store(false, std::sync::atomic::Ordering::Relaxed);

        let caller_ids: Vec<_> = (0..2)
            .map(|_| {
                let crate::PoolOutcome::Admitted(id) = owner
                    .connect(&shared_caller_config(listen_addr), now_ts(start))
                    .expect("connect")
                else {
                    panic!("the first caller fits the pool limit")
                };
                id
            })
            .collect();

        let mut peer_ids = std::collections::HashSet::new();
        let all_connected =
            drive_until(&mut owner, start, Duration::from_secs(5), |owner, _now| {
                let mut events = Vec::new();
                owner.poll_listener_events(&mut events);
                for event in events {
                    if let ConnectionEvent::Connected = event.event {
                        peer_ids.insert(event.logical_peer);
                    }
                }
                peer_ids.len() == caller_ids.len()
                    && caller_ids.iter().all(|id| {
                        owner.caller_mut(*id).and_then(|c| c.state())
                            == Some(LogicalCallerState::Connected)
                    })
            });
        if !all_connected {
            stop_flood();
        }
        assert!(all_connected, "both callers must connect despite the flood");

        for id in &caller_ids {
            owner
                .caller_mut(*id)
                .expect("caller still exists")
                .send(b"still working", now_ts(start))
                .expect("caller sends");
        }

        // Attribute every delivery to the peer that sent it -- two
        // deliveries credited to one peer must not read as "both sessions
        // completed".
        let mut received_from = std::collections::HashSet::new();
        let all_received = drive_until(&mut owner, start, Duration::from_secs(5), |owner, _now| {
            let mut events = Vec::new();
            owner.poll_listener_events(&mut events);
            for event in events {
                if let ConnectionEvent::DataReceived { payload, .. } = event.event
                    && payload.eq(&b"still working"[..])
                {
                    received_from.insert(event.logical_peer);
                }
            }
            let _ = owner;
            received_from.len() == caller_ids.len()
        });
        stop_flood();
        flood_handle.join().expect("flood thread joins");
        assert!(
            all_received,
            "both sessions must complete despite the concurrent flood"
        );
        assert_eq!(
            received_from.len(),
            2,
            "the payload must be attributed to two distinct peers, not double-counted on one"
        );
    }

    /// D02-style guard, adapted for A03: `Owner::connect` must reject an
    /// `Exclusive`-ownership config rather than silently building a caller
    /// socket it then cannot share with any other logical caller.
    #[test]
    fn connect_rejects_exclusive_ownership() {
        let mut owner = Owner::new().expect("owner builds");
        let remote: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let config = crate::CallerConfig::builder(remote)
            .build()
            .expect("caller config");
        let result = owner.connect(&config, Timestamp::from_micros(0));
        assert!(
            result.is_err(),
            "Exclusive ownership must be rejected, not silently accepted"
        );
    }

    #[test]
    fn owner_enforces_socket_memory_budget_across_listener_and_caller() {
        let mut owner = Owner::new().expect("owner builds");
        let mut config = listener_config();
        config.transport.socket_buffers =
            crate::SocketBufferConfig::Bytes(std::num::NonZeroUsize::new(1_024).unwrap());
        config.admission.socket_memory_budget = std::num::NonZeroUsize::new(5_000);
        owner.listen(&config).expect("listener fits budget");

        let mut caller_cfg = shared_caller_config("127.0.0.1:9".parse().unwrap());
        caller_cfg.transport.socket_buffers =
            crate::SocketBufferConfig::Bytes(std::num::NonZeroUsize::new(1_024).unwrap());
        let err = owner
            .connect(&caller_cfg, Timestamp::default())
            .expect_err("combined listener + caller buffers must exceed budget");
        match err {
            crate::RuntimeBuildError::Config(err) => {
                assert_eq!(err.field(), "caller.socket_memory_budget");
            }
            other => panic!("expected ConfigError, got {other:?}"),
        }
    }

    /// A05, ponytail review: `poll_caller_events` (added to
    /// `mio_transport::Owner` for parity with the Tokio facade, which
    /// genuinely needs it) must actually surface a direct caller's
    /// `Connected` and `Disconnected` transitions, not sit unexercised.
    #[test]
    fn poll_caller_events_surfaces_connected_and_disconnected() {
        let start = std::time::Instant::now();
        let mut owner = Owner::new().expect("owner builds");
        owner.listen(&listener_config()).expect("listen");
        let listen_addr = owner.listener_local_addr().expect("listener bound");

        let PoolOutcome::Admitted(caller_id) = owner
            .connect(&shared_caller_config(listen_addr), now_ts(start))
            .expect("connect")
        else {
            panic!("the first caller fits the pool limit")
        };

        let mut caller_events = Vec::new();
        let connected = drive_until(&mut owner, start, Duration::from_secs(5), |owner, _now| {
            let mut events = Vec::new();
            owner.poll_listener_events(&mut events); // drive the handshake to completion
            owner.poll_caller_events(&mut caller_events);
            caller_events.iter().any(|event| {
                event.id == caller_id && matches!(event.event, ConnectionEvent::Connected)
            })
        });
        assert!(
            connected,
            "poll_caller_events must surface the caller's own Connected transition"
        );

        owner
            .caller_mut(caller_id)
            .expect("caller session still exists")
            .disconnect(now_ts(start));
        let mut caller_events = Vec::new();
        let closing = drive_until(&mut owner, start, Duration::from_secs(5), |owner, _now| {
            owner.poll_caller_events(&mut caller_events);
            caller_events.iter().any(|event| {
                event.id == caller_id
                    && matches!(
                        event.event,
                        ConnectionEvent::StateChanged(srt_proto::ConnectionState::Closing)
                    )
            })
        });
        assert!(
            closing,
            "poll_caller_events must surface the caller's own close starting"
        );
    }

    /// A04, Opus review's judgment call: `CallerPool`'s max_in_flight/
    /// attempt_deadline enforcement must be reachable through the one
    /// driver this crate ships, not merely usable as a standalone library
    /// type nothing ever exercises. `set_caller_pool_capacity` bounds
    /// `Owner::connect` to one in-flight attempt; a second request must
    /// queue, and once the first attempt (pointed at an address nothing is
    /// listening on, so its handshake can never complete) misses its
    /// deadline, the queued request must be admitted in its place --
    /// through the exact same `connect`/`drive` calls every other `Owner`
    /// test uses, with no separate opt-out code path.
    #[test]
    fn pool_capacity_bounds_and_request_deadline_expires_owner_connect() {
        let start = std::time::Instant::now();
        let mut owner = Owner::new().expect("owner builds");
        owner
            .set_caller_pool_capacity(NonZeroUsize::new(1).unwrap())
            .expect("capacity set before any connect() call");

        // Nothing listens here; the handshake can never complete on its own.
        let dead_end: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let config = crate::CallerConfig::builder(dead_end)
            .ownership(SocketOwnership::Shared)
            .connect_deadline(Duration::from_millis(50))
            .build()
            .expect("caller config");

        let first = owner
            .connect(&config, now_ts(start))
            .expect("connect first");
        assert!(matches!(first, PoolOutcome::Admitted(_)));
        let second = owner
            .connect(&config, now_ts(start))
            .expect("connect second");
        assert!(
            matches!(second, PoolOutcome::Queued(_)),
            "max_in_flight=1 must queue the second request through Owner::connect itself"
        );
        assert_eq!(owner.caller_pool_stats().expect("pool exists").queued, 1);

        let admitted = drive_until(&mut owner, start, Duration::from_secs(5), |owner, _now| {
            owner
                .caller_pool_stats()
                .is_some_and(|stats| stats.queued == 0 && stats.expired >= 1)
        });
        assert!(
            admitted,
            "the stalled first attempt must expire and the queued second one must be \
             admitted in its place, purely by driving Owner as normal"
        );
    }

    #[test]
    fn receive_budget_continues_backlog_without_a_new_edge() {
        let mut owner = Owner::new().unwrap();
        let mut config = listener_config();
        // A PerPort listener's `RecvBatch` capacity is always 1 datagram:
        // `TransportConfig::resolve_batch_size` only ever elevates it
        // above that for a *shared*-listener topology, which a single
        // PerPort `Owner` listener never is -- so `max_datagrams` above 1
        // has no effect here regardless of its value. What this test
        // actually exercises is `recv_pending` correctly carrying a
        // remembered backlog across *multiple* `poll_io` calls with no
        // new readiness edge in between, not a multi-datagram batch
        // within one call.
        config.transport.recv_budget = crate::RecvBudget::new(1, 1);
        owner.listen(&config).unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        const SENT: u64 = 7;
        for _ in 0..SENT {
            sender
                .send_to(&[0], owner.listener_local_addr().unwrap())
                .unwrap();
        }
        let now = Timestamp::from_micros(0);
        owner
            .poll_io(Some(Duration::from_millis(50)), || now)
            .unwrap();
        assert_eq!(owner.listener_telemetry().unwrap().invalid_datagrams, 1);
        assert!(owner.listener.as_ref().unwrap().recv_pending);
        // No new packets arrive. Each visit still finds the remembered
        // backlog without needing a fresh edge-triggered readiness event,
        // one datagram at a time, until the whole backlog drains.
        for _ in 0..SENT - 1 {
            owner
                .poll_io(Some(Duration::from_millis(50)), || now)
                .unwrap();
        }
        assert_eq!(owner.listener_telemetry().unwrap().invalid_datagrams, SENT);
        owner.poll_io(Some(Duration::ZERO), || now).unwrap();
        assert!(!owner.listener.as_ref().unwrap().recv_pending);
    }

    #[test]
    fn blocked_output_waits_for_writable_then_resumes() {
        let mut owner = Owner::new().unwrap();
        let collector = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        collector.set_nonblocking(true).unwrap();
        let address = collector.local_addr().unwrap();
        let now = Timestamp::from_micros(0);
        owner.connect(&shared_caller_config(address), now).unwrap();
        owner.poll_caller_events(&mut Vec::new());
        let side = owner.caller.as_mut().unwrap();
        side.outbound.push((address, vec![9]));
        side.write_blocked = true;
        owner
            .poll
            .registry()
            .reregister(
                &mut side.socket,
                OWNER_CALLER_TOKEN,
                mio::Interest::READABLE.add(mio::Interest::WRITABLE),
            )
            .unwrap();
        assert_eq!(
            owner.drive(now, OutputDrainBudget::default()).unwrap(),
            crate::OutputDrainStatus::Backpressured
        );
        assert!(owner.time_until_next_deadline(now, 10_000) > 0);
        owner
            .poll_io(Some(Duration::from_millis(50)), || now)
            .unwrap();
        assert!(!owner.caller.as_ref().unwrap().write_blocked);
        owner.drive(now, OutputDrainBudget::default()).unwrap();
        assert!(owner.caller.as_ref().unwrap().outbound.is_empty());
        let mut packet = [0; 1];
        assert_eq!(collector.recv(&mut packet).unwrap(), 1);
        assert_eq!(packet, [9]);
    }

    #[test]
    fn owner_drive_shares_the_action_budget_between_listener_and_caller() {
        let mut owner = Owner::new().unwrap();
        owner.listen(&listener_config()).unwrap();
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = sink.local_addr().unwrap();
        owner
            .connect(&shared_caller_config(remote), Timestamp::default())
            .unwrap();

        let packet = (remote, vec![7]);
        owner
            .listener
            .as_mut()
            .unwrap()
            .outbound
            .push(packet.clone());
        owner.caller.as_mut().unwrap().outbound.push(packet);

        let status = owner
            .drive(Timestamp::default(), OutputDrainBudget::new(1, 1, 64))
            .unwrap();
        assert_eq!(status, crate::OutputDrainStatus::BudgetExhausted);
        assert_eq!(owner.listener.as_ref().unwrap().outbound.len(), 0);
        assert_eq!(owner.caller.as_ref().unwrap().outbound.len(), 1);
    }

    #[test]
    fn configured_pool_limit_and_shared_socket_compatibility_are_enforced() {
        let mut owner = Owner::new().unwrap();
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let config = shared_caller_config(sink.local_addr().unwrap());
        let now = Timestamp::from_micros(0);
        assert!(matches!(
            owner.connect(&config, now).unwrap(),
            PoolOutcome::Admitted(_)
        ));
        assert!(matches!(
            owner.connect(&config, now).unwrap(),
            PoolOutcome::Queued(_)
        ));
        assert_eq!(owner.caller_pool_stats().unwrap().in_flight, 1);
        let mut different = config.clone();
        different.transport.socket_buffers =
            crate::SocketBufferConfig::Bytes(std::num::NonZeroUsize::new(65536).unwrap());
        assert!(owner.connect(&different, now).is_err());
        assert_eq!(owner.caller_pool_stats().unwrap().queued, 1);
        let mut unsupported = listener_config();
        unsupported.transport.promotion = crate::PromotionPolicy::All;
        assert!(owner.listen(&unsupported).is_err());
    }

    #[test]
    fn drive_retains_unsent_output_and_reports_continuation() {
        let mut owner = Owner::new().unwrap();
        let collector = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        collector.set_nonblocking(true).unwrap();
        crate::set_sock_bufs(collector.as_raw_fd(), 8 * 1024 * 1024).unwrap();
        let address = collector.local_addr().unwrap();
        owner
            .connect(&shared_caller_config(address), Timestamp::from_micros(0))
            .unwrap();
        // Inject a retained suffix to exercise the owner independently of
        // protocol scheduling. This exceeds Linux's per-sendmmsg iovec cap.
        const PACKETS: usize = 1100;
        owner.caller.as_mut().unwrap().outbound =
            (0..PACKETS).map(|_| (address, vec![7])).collect();
        let status = owner
            .drive(Timestamp::from_micros(0), OutputDrainBudget::default())
            .unwrap();
        assert_eq!(status, crate::OutputDrainStatus::BudgetExhausted);
        assert!(!owner.caller.as_ref().unwrap().outbound.is_empty());
        assert_eq!(
            owner.time_until_next_deadline(Timestamp::from_micros(0), 100_000),
            0
        );
        let mut received = 0;
        let mut buf = [0; 2048];
        for _ in 0..PACKETS {
            while let Ok(size) = collector.recv(&mut buf) {
                if size == 1 && buf[0] == 7 {
                    received += 1;
                }
            }
            if owner.caller.as_ref().unwrap().outbound.is_empty() {
                break;
            }
            owner
                .drive(Timestamp::from_micros(0), OutputDrainBudget::default())
                .unwrap();
        }
        while let Ok(size) = collector.recv(&mut buf) {
            if size == 1 && buf[0] == 7 {
                received += 1;
            }
        }
        assert_eq!(received, PACKETS);
    }

    /// Opus review (A03): `Owner`'s send path (`sendmsg_batch`) is
    /// IPv4-only, and a batch containing even one non-IPv4 destination
    /// fails as a whole (not just that one datagram) -- so `listen`/
    /// `connect` must reject a non-IPv4 address up front rather than admit
    /// or dial a session this owner can never actually reply to or send
    /// from.
    #[test]
    fn listen_and_connect_reject_ipv6_addresses() {
        let mut owner = Owner::new().expect("owner builds");
        let ipv6_listener = crate::ListenerConfig::builder("[::1]:0".parse().unwrap())
            .topology(crate::ListenerTopology::PerPort)
            .configure_transport(|transport| transport.promotion = crate::PromotionPolicy::Never)
            .build()
            .expect("listener config");
        assert!(
            owner.listen(&ipv6_listener).is_err(),
            "an IPv6 bind address must be rejected, not silently accepted"
        );

        let ipv6_remote: SocketAddr = "[::1]:9".parse().unwrap();
        let ipv6_caller = crate::CallerConfig::builder(ipv6_remote)
            .ownership(SocketOwnership::Shared)
            .build()
            .expect("caller config");
        assert!(
            owner
                .connect(&ipv6_caller, Timestamp::from_micros(0))
                .is_err(),
            "an IPv6 remote address must be rejected, not silently accepted"
        );
    }

    fn resolved_caller_config(
        remote: SocketAddr,
        stream_id: &str,
        passphrase: &str,
    ) -> crate::CallerConfig {
        let mut session = crate::SessionConfig::default();
        session.set_stream_id(Some(stream_id.to_owned()));
        session.set_encryption(Some(crate::EncryptionConfig::new(passphrase)));
        crate::CallerConfig::builder(remote)
            .ownership(SocketOwnership::Shared)
            .session(session)
            .build()
            .expect("caller config")
    }

    /// Per-StreamID authorization and crypto: "cam/ok" gets its own
    /// passphrase, every other StreamID is rejected. Counts invocations.
    fn stream_policy_resolver(
        calls: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> crate::ListenerAdmissionResolver {
        let calls = std::sync::Arc::clone(calls);
        crate::ListenerAdmissionResolver::new(move |request| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match request.claimed_identity.stream_id.as_deref() {
                Some("cam/ok") => {
                    crate::AdmissionResolution::Configure(crate::ListenerPeerPolicy {
                        encryption: crate::PolicyOverride::Set(Some(
                            crate::ListenerEncryptionConfig::new(
                                "tenant-passphrase-ok",
                                srt_proto::crypto::KeyLength::Aes128,
                            )
                            .expect("passphrase"),
                        )),
                        ..crate::ListenerPeerPolicy::default()
                    })
                }
                _ => crate::AdmissionResolution::Reject {
                    reason: crate::RejectionReason::FORBIDDEN,
                },
            }
        })
    }

    /// Resolver parity with the Compio Owner: the resolved per-StreamID
    /// crypto lets the right credential connect and deliver data, while a
    /// wrong credential and a rejected StreamID never connect.
    #[test]
    fn listen_with_resolver_applies_per_streamid_policy() {
        let start = std::time::Instant::now();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut owner = Owner::new().expect("owner builds");
        owner
            .listen_with_resolver(&listener_config(), stream_policy_resolver(&calls))
            .expect("listen_with_resolver");
        let addr = owner.listener_local_addr().expect("listener bound");
        let crate::PoolOutcome::Admitted(id) = owner
            .connect(
                &resolved_caller_config(addr, "cam/ok", "tenant-passphrase-ok"),
                now_ts(start),
            )
            .expect("connect")
        else {
            panic!("admitted")
        };
        let mut peer = None;
        let mut got = false;
        let ok = drive_until(&mut owner, start, Duration::from_secs(5), |owner, now| {
            let mut events = Vec::new();
            owner.poll_listener_events(&mut events);
            for event in events {
                match event.event {
                    ConnectionEvent::Connected => peer = Some(event.logical_peer),
                    ConnectionEvent::DataReceived { payload, .. } => {
                        got = payload.eq(&b"resolved"[..]);
                    }
                    _ => {}
                }
            }
            if peer.is_some()
                && owner.caller_mut(id).and_then(|c| c.state())
                    == Some(LogicalCallerState::Connected)
                && !got
            {
                let _ = owner.caller_mut(id).expect("caller").send(b"resolved", now);
            }
            got
        });
        assert!(ok, "the resolved credential connects and delivers data");
        assert!(calls.load(std::sync::atomic::Ordering::SeqCst) >= 1);

        // Wrong credential and an unauthorized StreamID, each on a fresh owner.
        for (stream, pass) in [
            ("cam/ok", "definitely-the-wrong-secret"),
            ("cam/denied", "tenant-passphrase-ok"),
        ] {
            let start = std::time::Instant::now();
            let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut owner = Owner::new().expect("owner builds");
            owner
                .listen_with_resolver(&listener_config(), stream_policy_resolver(&calls))
                .expect("listen_with_resolver");
            let addr = owner.listener_local_addr().expect("listener bound");
            let crate::PoolOutcome::Admitted(id) = owner
                .connect(&resolved_caller_config(addr, stream, pass), now_ts(start))
                .expect("connect")
            else {
                panic!("admitted")
            };
            let connected =
                drive_until(&mut owner, start, Duration::from_millis(600), |owner, _| {
                    owner.caller_mut(id).and_then(|c| c.state())
                        == Some(LogicalCallerState::Connected)
                });
            assert!(
                !connected,
                "{stream} with a bad credential must not connect"
            );
            assert!(calls.load(std::sync::atomic::Ordering::SeqCst) >= 1);
        }
    }

    /// One service visit of an Owner, listener events discarded.
    fn visit(owner: &mut Owner, start: std::time::Instant) {
        owner
            .poll_io(Some(Duration::from_micros(200)), || now_ts(start))
            .expect("poll_io");
        owner
            .drive(now_ts(start), OutputDrainBudget::default())
            .expect("drive");
        let mut events = Vec::new();
        owner.poll_listener_events(&mut events);
    }

    fn connected_callers(callers: &mut [(Owner, crate::LogicalCallerId)]) -> usize {
        callers
            .iter_mut()
            .map(|(owner, id)| owner.caller_mut(*id).and_then(|c| c.state()))
            .filter(|state| *state == Some(LogicalCallerState::Connected))
            .count()
    }

    /// One round of a layout as an application drives it: every member and
    /// caller visited, then the members' transfers delivered. Returns how
    /// many transfers moved.
    fn layout_round(
        members: &mut [Owner],
        callers: &mut [(Owner, crate::LogicalCallerId)],
        start: std::time::Instant,
    ) -> usize {
        for member in members.iter_mut() {
            visit(member, start);
        }
        for (owner, _) in callers.iter_mut() {
            visit(owner, start);
        }
        let mut transfers = Vec::new();
        for member in members.iter_mut() {
            member.poll_listener_transfers(&mut transfers);
        }
        let moved = transfers.len();
        for transfer in transfers {
            let to = transfer.to;
            members[to].accept_listener_transfer(transfer, now_ts(start));
        }
        moved
    }

    /// Same scenario as the Compio Owner's: callers send INDUCTION to a
    /// complete two-member group, a transient extra member rehashes the group
    /// (as a promotion's bind does), and forwarded CONCLUSIONs still connect
    /// every caller.
    #[test]
    fn reuseport_members_forward_rehashed_conclusions() {
        // Growing a group from 2 to 3 moves about 1 in 6 of member 0's flows
        // to member 1, so 48 callers make "none moved" a ~1e-4 event.
        const CALLERS: usize = 48;
        let start = std::time::Instant::now();
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .and_then(|probe| probe.local_addr())
            .expect("probe")
            .port();
        let config = crate::ListenerConfig::builder(SocketAddr::from(([127, 0, 0, 1], port)))
            .topology(crate::ListenerTopology::ReusePortMulti {
                acceptors: crate::WorkerCount::Count(std::num::NonZeroUsize::new(2).unwrap()),
            })
            .configure_transport(|transport| transport.promotion = crate::PromotionPolicy::Never)
            .build()
            .expect("listener config");
        let plans = crate::owner_plans(&config, crate::RuntimeFlavor::Mio).expect("plans");
        let mut members = vec![Owner::new().expect("owner")];
        // Both members are bound before any caller: the layout admits only
        // once complete. The rehash comes from a transient extra socket in
        // the group, which is what a Relocate promotion's bind does.
        for plan in &plans[1..] {
            members.push(Owner::new().expect("owner"));
            members
                .last_mut()
                .expect("member")
                .listen_planned(plan, None)
                .expect("member");
        }
        members[0]
            .listen_planned(&plans[0], None)
            .expect("member 0");
        let remote = SocketAddr::from(([127, 0, 0, 1], port));
        let mut callers: Vec<_> = (0..CALLERS)
            .map(|_| {
                let mut owner = Owner::new().expect("owner");
                let PoolOutcome::Admitted(id) = owner
                    .connect(&retrying_caller_config(remote), now_ts(start))
                    .expect("connect")
                else {
                    panic!("admitted")
                };
                (owner, id)
            })
            .collect();
        // INDUCTION out, the members reply, then the group grows by one
        // socket before any CONCLUSION.
        for (owner, _) in &mut callers {
            owner
                .drive(now_ts(start), OutputDrainBudget::default())
                .expect("drive");
        }
        for _ in 0..20 {
            for member in &mut members {
                visit(member, start);
            }
        }
        let mut transient =
            Some(crate::owner_layout::relocation_test_support::transient_group_member(port));
        let window = std::time::Instant::now() + Duration::from_secs(1);

        let mut forwarded = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while connected_callers(&mut callers) < callers.len()
            && std::time::Instant::now() < deadline
        {
            if forwarded > 0 || std::time::Instant::now() >= window {
                // The promotion completes: the group is back to its size.
                drop(transient.take());
            }
            forwarded += layout_round(&mut members, &mut callers, start);
        }
        assert_eq!(
            connected_callers(&mut callers),
            callers.len(),
            "every caller connects"
        );
        assert!(
            forwarded > 0,
            "the rehash sent some CONCLUSIONs to the other member"
        );
    }

    /// A caller that retries its handshake quickly, as a real one does.
    fn retrying_caller_config(remote: SocketAddr) -> crate::CallerConfig {
        let mut config = shared_caller_config(remote);
        config.session.handshake.retry_interval = Duration::from_millis(100);
        config.session.handshake.timeout = Duration::from_secs(10);
        config
    }

    fn two_member_group(port: u16) -> Vec<crate::OwnerListenerPlan> {
        let config = crate::ListenerConfig::builder(SocketAddr::from(([127, 0, 0, 1], port)))
            .topology(crate::ListenerTopology::ReusePortMulti {
                acceptors: crate::WorkerCount::Count(std::num::NonZeroUsize::new(2).unwrap()),
            })
            .configure_transport(|transport| transport.promotion = crate::PromotionPolicy::Never)
            .build()
            .expect("listener config");
        crate::owner_plans(&config, crate::RuntimeFlavor::Mio).expect("plans")
    }

    /// A session admitted while the group is still growing would be hashed
    /// to another member by the next member's bind and lose its data there
    /// (`reuseport_rehash.rs`). So a member admits nothing until every member
    /// is bound; callers retry and connect once the group is complete.
    #[test]
    fn a_reuseport_member_admits_nothing_until_the_group_is_complete() {
        let start = std::time::Instant::now();
        let port = crate::owner_layout::relocation_test_support::free_port();
        let plans = two_member_group(port);
        let mut members = vec![Owner::new().expect("owner")];
        members[0]
            .listen_planned(&plans[0], None)
            .expect("member 0");
        let remote = SocketAddr::from(([127, 0, 0, 1], port));
        let mut callers: Vec<_> = (0..8)
            .map(|_| {
                let mut owner = Owner::new().expect("owner");
                let PoolOutcome::Admitted(id) = owner
                    .connect(&retrying_caller_config(remote), now_ts(start))
                    .expect("connect")
                else {
                    panic!("admitted")
                };
                (owner, id)
            })
            .collect();
        let half_open = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < half_open {
            layout_round(&mut members, &mut callers, start);
        }
        assert_eq!(
            connected_callers(&mut callers),
            0,
            "no session before member 1 binds"
        );
        let drops = members[0]
            .listener_telemetry()
            .expect("listener")
            .layout_incomplete_drops;
        assert!(drops > 0, "the handshakes reached member 0 and were held");

        members.push(Owner::new().expect("owner"));
        members[1]
            .listen_planned(&plans[1], None)
            .expect("member 1");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while connected_callers(&mut callers) < callers.len()
            && std::time::Instant::now() < deadline
        {
            layout_round(&mut members, &mut callers, start);
        }
        assert_eq!(
            connected_callers(&mut callers),
            callers.len(),
            "callers retry and connect"
        );
    }

    /// Each member binds one socket of the group: attaching a plan twice, or
    /// a second layout on a live layout's address, would grow the group and
    /// is refused before any bind; a started layout cannot take a member
    /// back.
    #[test]
    fn reuseport_attaches_that_would_grow_a_live_group_are_refused() {
        let port = crate::owner_layout::relocation_test_support::free_port();
        let plans = two_member_group(port);
        let mut first = Owner::new().expect("owner");
        first.listen_planned(&plans[0], None).expect("member 0");
        let duplicate = Owner::new().expect("owner").listen_planned(&plans[0], None);
        assert!(duplicate.is_err(), "member 0 attached twice");
        let other_layout = two_member_group(port);
        let foreign = Owner::new()
            .expect("owner")
            .listen_planned(&other_layout[1], None);
        assert!(foreign.is_err(), "second layout on a live address");

        let mut second = Owner::new().expect("owner");
        second.listen_planned(&plans[1], None).expect("member 1");
        drop(second);
        let rejoin = Owner::new().expect("owner").listen_planned(&plans[1], None);
        assert!(rejoin.is_err(), "a started layout is sealed");
        drop(first);
    }

    /// Bonded publishers whose legs the kernel hashes to different members
    /// of a `Relocate` group end up as one stream each on one Owner: the leg
    /// away from its group moves there with its own connected socket, which
    /// carries its data in; replies leave through the listener socket.
    #[test]
    fn relocate_group_keeps_each_bonded_publisher_on_one_owner() {
        use crate::owner_layout::relocation_test_support::{
            RelocationRun, free_port, relocating_group,
        };
        let start = std::time::Instant::now();
        let port = free_port();
        let plans = crate::owner_plans(&relocating_group(port), crate::RuntimeFlavor::Mio)
            .expect("relocating plans");
        let mut members: Vec<Owner> = plans
            .iter()
            .map(|plan| {
                let mut owner = Owner::new().expect("owner");
                owner.listen_planned(plan, None).expect("member attaches");
                owner
            })
            .collect();
        let mut run = RelocationRun::new(port, now_ts(start));
        while run.active() {
            run.pump_publishers(now_ts(start));
            for (index, member) in members.iter_mut().enumerate() {
                member
                    .poll_io(Some(Duration::from_micros(200)), || now_ts(start))
                    .expect("poll_io");
                member
                    .drive(now_ts(start), OutputDrainBudget::default())
                    .expect("drive");
                let mut events = Vec::new();
                member.poll_listener_events(&mut events);
                run.note_events(index, &events);
            }
            let mut transfers = Vec::new();
            for member in &mut members {
                member.poll_listener_transfers(&mut transfers);
            }
            run.note_transfers(&transfers);
            for transfer in transfers {
                let to = transfer.to;
                members[to].accept_listener_transfer(transfer, now_ts(start));
            }
            run.after_round(now_ts(start));
        }
        let stats: Vec<_> = run
            .streams()
            .iter()
            .map(|&(member, id)| {
                members[member]
                    .listener_peer_mut(id)
                    .and_then(|peer| peer.stats())
            })
            .collect();
        run.finish(&stats);
    }

    /// Apply `f` to the protocol connection behind each direction of one
    /// encrypted caller/listener session: the caller's, then the listener's.
    fn for_each_session_conn(
        owner: &mut Owner,
        caller_id: crate::LogicalCallerId,
        peer_addr: SocketAddr,
        mut f: impl FnMut(&mut SrtConnection),
    ) {
        let caller = owner.caller.as_mut().expect("caller side");
        f(caller
            .callers
            .table_mut()
            .direct_connection_mut_for_test(&caller_id)
            .expect("caller connection"));
        let peers = &mut owner.listener.as_mut().expect("listener side").peers;
        let slot = peers
            .peer_slot_index_for_test(peer_addr)
            .expect("peer slot");
        f(&mut peers.direct_peer_mut_for_test(slot).expect("peer").conn);
    }

    /// Crossing the refresh threshold on a send must start a key rotation in
    /// both directions without the application handling `KeyRefreshNeeded`.
    #[test]
    fn owner_starts_caller_and_listener_key_refresh_without_app_events() {
        use srt_proto::crypto::{CryptoContext, KmRefreshState};
        const PASS: &str = "automatic-refresh-secret";

        let start = std::time::Instant::now();
        let mut owner = Owner::new().expect("owner builds");
        let listener = crate::ListenerConfig::builder("127.0.0.1:0".parse().unwrap())
            .topology(crate::ListenerTopology::PerPort)
            .configure_transport(|transport| transport.promotion = crate::PromotionPolicy::Never)
            .encryption(crate::EncryptionConfig::new(PASS))
            .build()
            .expect("listener config");
        owner.listen(&listener).expect("listen");
        let caller = crate::CallerConfig::builder(owner.listener_local_addr().expect("bound"))
            .ownership(SocketOwnership::Shared)
            .encryption(crate::EncryptionConfig::new(PASS))
            .build()
            .expect("caller config");
        let PoolOutcome::Admitted(caller_id) =
            owner.connect(&caller, now_ts(start)).expect("connect")
        else {
            panic!("the first caller fits the pool limit")
        };

        let mut peer = None;
        let connected = drive_until(&mut owner, start, Duration::from_secs(5), |owner, _| {
            let mut events = Vec::new();
            owner.poll_listener_events(&mut events);
            peer = peer.or_else(|| {
                events
                    .iter()
                    .find(|event| matches!(event.event, ConnectionEvent::Connected))
                    .map(|event| (event.logical_peer, event.representative_peer))
            });
            peer.is_some_and(|(id, _)| {
                owner
                    .listener_peer_mut(id)
                    .is_some_and(|mut p| p.can_send())
            }) && owner
                .caller_mut(caller_id)
                .is_some_and(|mut c| c.can_send())
        });
        assert!(connected, "encrypted caller and listener must connect");
        let (peer_id, peer_addr) = peer.expect("listener admitted the caller");

        for_each_session_conn(&mut owner, caller_id, peer_addr, |conn| {
            conn.seed_encrypted_packet_count_for_test(CryptoContext::KM_REFRESH_PERIOD - 2)
                .expect("seed refresh threshold");
            assert_eq!(conn.km_refresh_state_for_test(), Some(KmRefreshState::Idle));
        });
        let now = now_ts(start);
        owner
            .caller_mut(caller_id)
            .expect("caller")
            .send(b"threshold", now)
            .expect("caller sends");
        owner
            .listener_peer_mut(peer_id)
            .expect("peer")
            .send(b"threshold", now)
            .expect("listener sends");
        for_each_session_conn(&mut owner, caller_id, peer_addr, |conn| {
            assert_eq!(
                conn.km_refresh_state_for_test(),
                Some(KmRefreshState::PreAnnounce),
                "the Owner installs a fresh transmit key at the threshold"
            );
        });
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;

    /// K02: a `Conn` built via [`caller`] must actually drive with its
    /// configured `TransportConfig::output_drain`, not silently substitute
    /// [`OutputDrainBudget::default`] on every [`Conn::drain_outputs`] call.
    #[test]
    fn caller_constructs_a_conn_that_honors_its_configured_output_drain_budget() {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("peer binds");
        peer.set_nonblocking(true).expect("peer is nonblocking");
        let remote = peer.local_addr().expect("peer address");

        let distinctive = OutputDrainBudget::new(1, 1, 64 * 1024);
        let config = crate::CallerConfig::builder(remote)
            .configure_transport(|transport| {
                transport.output_drain = distinctive;
            })
            .build()
            .expect("caller config");
        let mut conn = super::caller(&config, Timestamp::from_micros(0)).expect("caller builds");

        conn.pending_outputs
            .push_back(ConnectionOutput::SendPacket(b"one".to_vec()));
        conn.pending_outputs
            .push_back(ConnectionOutput::SendPacket(b"two".to_vec()));

        // mio's `drain_outputs` wrapper returns only a bool (ECONNREFUSED),
        // not enough detail to observe budget exhaustion behaviorally, so
        // this checks the stored field directly -- the same thing every
        // other runtime's equivalent test proves by observing behavior.
        assert_eq!(
            conn.output_drain, distinctive,
            "Conn must store the configured budget, not silently keep the default"
        );
        let report = conn
            .drain_outputs_bounded(Timestamp::from_micros(0), conn.output_drain)
            .expect("drain succeeds");
        assert_eq!(report.status, crate::OutputDrainStatus::BudgetExhausted);
        assert_eq!(
            conn.pending_outputs.len(),
            1,
            "the second action must remain queued under a 1-action budget"
        );
    }
}

#[cfg(test)]
mod high_res_waiter_tests {
    use super::*;
    use srt_proto::{ConnectionOptions, SrtConnection, Timestamp};
    use std::time::Duration;

    fn caller_conn() -> SrtConnection {
        let mut conn = SrtConnection::new_caller(ConnectionOptions::default());
        conn.connect(Timestamp::from_micros(0))
            .expect("connect starts");
        conn
    }

    #[test]
    fn schedule_on_arms_the_shared_worker_waiter() {
        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        std_sock.set_nonblocking(true).expect("nonblocking");
        let socket = mio::net::UdpSocket::from_std(std_sock);
        let conn = Conn::new(caller_conn(), socket);
        let mut waiter = HighResWaiter::<u32>::new().expect("waiter");
        conn.schedule_on(&mut waiter, 3, Timestamp::from_micros(0))
            .expect("schedule");
        assert_eq!(waiter.deadline_len(), 1);
        assert!(waiter.next_deadline().is_some());
        assert!(conn.schedule_wait(Timestamp::from_micros(0)) > Duration::ZERO);
    }
}
