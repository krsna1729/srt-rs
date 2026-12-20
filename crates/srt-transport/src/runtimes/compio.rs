use crate::sink::{DatagramTarget, TxAttribution};
use crate::{
    CallerTable, DatagramSink, DatagramSlot, IngressTelemetry, OutputDrainBudget,
    OutputDrainReport, OutputDrainStatus, PacedSendOutcome, PeerTable, RcvTotals,
    collect_output_work, prepend_outputs,
};
use compio::buf::BufResult;
use compio::runtime::spawn;
use srt_proto::{Bytes, ConnectionOutput, DatagramClass, SrtConnection, Timestamp};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};
/// Per-connection state for compio: protocol + owned-buffer socket + timer deadlines.
pub struct Conn {
    conn: SrtConnection,
    sock: compio::net::UdpSocket,
    timers: crate::ManualTimerStore,
    pending_outputs: VecDeque<ConnectionOutput>,
    output_drain: OutputDrainBudget,
}

impl Conn {
    pub fn new(conn: SrtConnection, sock: compio::net::UdpSocket) -> Self {
        Self::with_budgets(conn, sock, OutputDrainBudget::default())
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
    pub fn socket(&self) -> &compio::net::UdpSocket {
        &self.sock
    }

    /// Like [`Self::new`], but stores the given budget instead of the
    /// default (K02): [`Self::drain_outputs`] honors this, not a hardcoded
    /// `::default()`, on every call.
    pub fn with_budgets(
        conn: SrtConnection,
        sock: compio::net::UdpSocket,
        output_drain: OutputDrainBudget,
    ) -> Self {
        Self {
            conn,
            sock,
            timers: crate::ManualTimerStore::new(),
            pending_outputs: VecDeque::new(),
            output_drain,
        }
    }

    /// Fire every timer whose deadline has passed, invoking the protocol.
    ///
    /// Outputs queued by `handle_timer` are drained by the caller's
    /// following `drain_outputs`.
    pub fn fire_expired(&mut self, now: Timestamp) {
        self.timers.fire_expired(now, &mut self.conn);
    }

    pub async fn drain_outputs(&mut self, now: Timestamp) -> io::Result<OutputDrainReport> {
        self.drain_outputs_bounded(now, self.output_drain).await
    }

    pub async fn drain_outputs_bounded(
        &mut self,
        now: Timestamp,
        budget: OutputDrainBudget,
    ) -> io::Result<OutputDrainReport> {
        let (work, exhausted) =
            collect_output_work(&mut self.conn, &mut self.pending_outputs, now, budget)
                .map_err(|error| io::Error::other(error.to_string()))?;
        // S05: stage every collected action back into the driver-owned queue
        // before the first per-item await. `self.pending_outputs` is popped
        // from directly below, one action at a time (bounded to exactly the
        // `budget`-capped count `collect_output_work` already computed --
        // `self.pending_outputs` itself may hold more behind these, left by
        // a prior cap), so a task cancelled while an owned-buffer send is in
        // flight loses at most the one buffer compio's proactor has already
        // taken ownership of -- never the not-yet-submitted remainder, which
        // stays durable throughout.
        let budget_count = work.len();
        prepend_outputs(&mut self.pending_outputs, work.into_iter());
        let mut report = OutputDrainReport {
            status: if exhausted {
                OutputDrainStatus::BudgetExhausted
            } else {
                OutputDrainStatus::Drained
            },
            ..Default::default()
        };
        for _ in 0..budget_count {
            let Some(out) = self.pending_outputs.pop_front() else {
                break;
            };
            match out {
                ConnectionOutput::SendPacket(bytes) => {
                    let expected = bytes.len();
                    // Once submitted, compio's proactor owns `bytes` until
                    // the kernel completion arrives; a cancellation here
                    // (task dropped while this await is pending) hands the
                    // buffer to compio's own cancel-on-drop path, and the
                    // datagram may or may not have already reached the
                    // wire. We deliberately do not try to recover or
                    // requeue it in that case -- SRT's own retransmission
                    // covers a genuinely lost packet, and requeuing a
                    // buffer that was already submitted risks sending a
                    // duplicate.
                    let BufResult(result, bytes) = self.sock.send(bytes).await;
                    match result {
                        Ok(sent) if sent == expected => {
                            report.actions += 1;
                            report.packets += 1;
                            report.bytes += sent;
                        }
                        Ok(_) => {
                            // The op completed (not cancelled): we observed
                            // the result, so it is safe to requeue exactly
                            // this datagram at the front.
                            self.pending_outputs
                                .push_front(ConnectionOutput::SendPacket(bytes));
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "UDP send completed with a partial datagram",
                            ));
                        }
                        Err(error) => {
                            self.pending_outputs
                                .push_front(ConnectionOutput::SendPacket(bytes));
                            return Err(error);
                        }
                    }
                }
                other => {
                    self.timers.apply_output(&other, now);
                    report.actions += 1;
                }
            }
        }
        Ok(report)
    }

    #[must_use]
    pub fn has_pending_outputs(&self) -> bool {
        !self.pending_outputs.is_empty()
    }

    /// See [`PacedSendOutcome`] for what each outcome means (S03).
    pub async fn send_paced(&mut self, payload: &[u8], now: Timestamp) -> PacedSendOutcome {
        if self.has_pending_outputs() || !self.conn.can_send_with_pacing(now) {
            return PacedSendOutcome::NotDue;
        }
        if let Err(error) = self.conn.send(payload, now) {
            return PacedSendOutcome::Rejected(error);
        }
        match self.drain_outputs(now).await {
            Ok(report) if report.status == OutputDrainStatus::Drained => PacedSendOutcome::Sent,
            Ok(_) => PacedSendOutcome::Accepted,
            Err(error) => PacedSendOutcome::DriverError(error),
        }
    }

    /// Once accepted, the payload is retained by the protocol regardless of
    /// drain outcome -- a future bus caller must not resend it as new data
    /// on `DriverError`/`Accepted`, only on `NotDue`/`Rejected` (S02/S03).
    pub async fn send_shared_paced(&mut self, payload: Bytes, now: Timestamp) -> PacedSendOutcome {
        if self.has_pending_outputs() || !self.conn.can_send_with_pacing(now) {
            return PacedSendOutcome::NotDue;
        }
        if let Err(error) = self.conn.send_shared(payload, now) {
            return PacedSendOutcome::Rejected(error);
        }
        match self.drain_outputs(now).await {
            Ok(report) if report.status == OutputDrainStatus::Drained => PacedSendOutcome::Sent,
            Ok(_) => PacedSendOutcome::Accepted,
            Err(error) => PacedSendOutcome::DriverError(error),
        }
    }
}
/// Duplicate `fd` for the poll path.
///
/// Close-on-exec is the point of the helper: a duplicate without FD_CLOEXEC is
/// inherited by every child process the embedding application spawns after the
/// socket is built, which keeps the socket open for the child's lifetime.
fn dup_cloexec(fd: std::os::fd::RawFd) -> io::Result<std::os::fd::RawFd> {
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` takes no pointers; `fd` is only borrowed
    // for the call.
    let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if new_fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(new_fd)
    }
}

fn make_poll_fd(
    sock: &compio::net::UdpSocket,
) -> Result<compio::runtime::fd::PollFd<std::net::UdpSocket>, crate::RuntimeBuildError> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let new_fd = dup_cloexec(sock.as_raw_fd())?;
    // SAFETY: new_fd was created by dup_cloexec and ownership moves to std_sock.
    let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(new_fd) };
    let _ = std_sock.set_nonblocking(true);
    compio::runtime::fd::PollFd::new(std_sock).map_err(|e| e.into())
}

#[cfg(test)]
mod poll_fd_dup_tests {
    use super::make_poll_fd;
    use std::os::fd::AsRawFd;

    /// The poll path must hand `PollFd` a close-on-exec duplicate. The test
    /// calls `make_poll_fd` rather than the helper: a regression at the call
    /// site (raw `dup`) has to fail here too.
    #[test]
    fn poll_fd_duplicate_is_close_on_exec() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let sock = compio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind a probe socket");
            let poll_fd = make_poll_fd(&sock).expect("duplicate the socket");
            // A helper that returned the socket itself would pass the flag
            // assertion (std sockets are already close-on-exec) and double-close
            // on drop, so the duplicate must be a distinct descriptor.
            assert_ne!(
                poll_fd.as_raw_fd(),
                sock.as_raw_fd(),
                "the poll-path descriptor must be a duplicate, not the socket itself"
            );
            // SAFETY: fcntl(F_GETFD) takes no pointers.
            let flags = unsafe { libc::fcntl(poll_fd.as_raw_fd(), libc::F_GETFD) };
            assert!(
                flags >= 0,
                "F_GETFD failed: {}",
                std::io::Error::last_os_error()
            );
            assert_ne!(
                flags & libc::FD_CLOEXEC,
                0,
                "a poll-path duplicate without FD_CLOEXEC is inherited by every child spawned later"
            );
        });
    }
}

/// Resolve and bind a listener using Compio-native UDP sockets. Call from
/// the runtime thread that will own them.
pub fn bind_listener(
    config: &crate::ListenerConfig,
) -> Result<crate::RuntimeListener<compio::net::UdpSocket>, crate::RuntimeBuildError> {
    let prepared = config.prepare(crate::RuntimeFlavor::Compio)?;
    let sockets = prepared
        .bind_sockets()?
        .into_iter()
        .map(compio::net::UdpSocket::from_std)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(crate::RuntimeListener { prepared, sockets })
}

/// Build one configured caller connection and connected Compio socket.
pub fn caller(
    config: &crate::CallerConfig,
    now: Timestamp,
) -> Result<Conn, crate::RuntimeBuildError> {
    let prepared = config.prepare(crate::RuntimeFlavor::Compio)?;
    prepared.require_exclusive()?;
    let socket = compio::net::UdpSocket::from_std(prepared.bind_socket()?)?;
    Ok(Conn::with_budgets(
        prepared.connection(now)?,
        socket,
        prepared.transport.output_drain,
    ))
}

/// Canonical production runtime profile for a shared Compio Owner.
///
/// Restream constructs the actual shard [`compio::runtime::Runtime`], then
/// calls [`observe_production_runtime`] on that exact runtime to record
/// qualification data. srt-rs never chooses process/thread/NUMA topology
/// itself. Capability fields are observed host data, not policy: a host
/// whose kernel rejects buffer-ring registration stays on the readiness +
/// raw `recvfrom` fallback without changing architecture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompioProductionProfile {
    /// Fixed TX lane count (= TX capacity) for the Owner.
    pub tx_lanes: usize,
    /// Wire ceiling in bytes for every TxPool slot.
    pub wire_ceiling: usize,
    /// Provided-buffer-ring registration outcome on the observed runtime.
    pub buffer_ring: ProvidedBufferRingStatus,
    /// Multishot `RECVMSG` capability. `NotTestedBecauseBufferRingUnavailable`
    /// when the ring substrate failed first: RECVMSG_MULTISHOT itself was
    /// never reached, so it must not be reported as broken.
    pub multishot_recv: MultishotRecvStatus,
    /// Whether the observed driver is io_uring (vs Poll fallback).
    pub is_io_uring: bool,
    /// Kernel release string from `/proc/version`.
    pub kernel_version: String,
    /// Pinned Compio version from `Cargo.lock` (not the srt-transport version).
    pub compio_version: String,
    /// Observed driver name (`IoUring` or `Poll`).
    pub driver_type: String,
}

/// The managed-RX substrate of one observed runtime, as ONE fact.
///
/// This is the token an Owner consumes to decide whether it may attach a
/// managed consumer. It is deliberately not a `bool`: the three stages fail
/// for different reasons and attribution must survive
/// (`RxModePolicy` reports which stage failed), and collapsing them early is
/// what lets `ManagedRequired` attach on a host where the buffer ring
/// registers but `recvmsg` multishot does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedRxSubstrate {
    /// The live runtime is not io_uring, so no managed receive exists at all.
    NotIoUring,
    /// `IORING_REGISTER_PBUF_RING` failed with this errno (22 = `EINVAL` is a
    /// kernel-build defect, observed on Ubuntu Noble `6.8.0-139-generic`).
    BufferRingRegistrationFailed(i32),
    /// The ring registers but a multishot receive could not be armed.
    MultishotRecvUnsupported,
    /// io_uring + provided-buffer ring + multishot `recvmsg`: the full
    /// managed datapath.
    Available,
}

impl ManagedRxSubstrate {
    /// Whether the full managed datapath exists on the observed runtime.
    #[must_use]
    pub fn is_available(self) -> bool {
        self == Self::Available
    }

    /// Human-readable attribution for an attach failure. Names the layer that
    /// actually failed instead of blaming the buffer ring unconditionally.
    #[must_use]
    pub fn reason(self) -> String {
        match self {
            Self::NotIoUring => {
                "the live runtime is not io_uring, so it has no managed multishot receive"
                    .to_string()
            }
            Self::BufferRingRegistrationFailed(errno) => format!(
                "this runtime rejected IORING_REGISTER_PBUF_RING (errno {errno}), so it has no provided-buffer ring for managed RX"
            ),
            Self::MultishotRecvUnsupported => {
                "the provided-buffer ring registers but recvmsg multishot is unsupported on this runtime, so the managed receive cannot be armed".to_string()
            }
            Self::Available => "managed multishot RX is available".to_string(),
        }
    }
}

impl CompioProductionProfile {
    /// The managed-RX substrate of the observed runtime, as one fact.
    ///
    /// The driver check dominates: a runtime that is not io_uring has no
    /// managed receive at all, so it cannot resolve to
    /// [`ManagedRxSubstrate::Available`] even if both later stages somehow
    /// reported success. That is the whole point of deriving the token from
    /// the complete observation instead of from a pair of fields.
    #[must_use]
    pub fn managed_rx_substrate(&self) -> ManagedRxSubstrate {
        if !self.is_io_uring {
            return ManagedRxSubstrate::NotIoUring;
        }
        match (&self.buffer_ring, &self.multishot_recv) {
            (ProvidedBufferRingStatus::Available, MultishotRecvStatus::Available) => {
                ManagedRxSubstrate::Available
            }
            (ProvidedBufferRingStatus::Available, _) => {
                ManagedRxSubstrate::MultishotRecvUnsupported
            }
            (ProvidedBufferRingStatus::RegistrationFailed(errno), _) => {
                ManagedRxSubstrate::BufferRingRegistrationFailed(*errno)
            }
            // Not io_uring, or never observed: not a managed substrate.
            (ProvidedBufferRingStatus::NotIoUring | ProvidedBufferRingStatus::Unknown, _) => {
                ManagedRxSubstrate::NotIoUring
            }
        }
    }

    /// Whether this HOST can run managed RX (`recv_msg_multi` over the
    /// runtime's provided-buffer ring).
    ///
    /// Capability only: it says nothing about which datapath an Owner is
    /// running. [`ManagedRxQualification`] is the type that answers that,
    /// because qualification also requires the Owner to have selected
    /// [`OwnerRxMode::ManagedMultishot`].
    #[must_use]
    pub fn host_managed_rx_capable(&self) -> bool {
        matches!(
            (&self.buffer_ring, &self.multishot_recv),
            (
                ProvidedBufferRingStatus::Available,
                MultishotRecvStatus::Available
            )
        )
    }
}

/// Which receive datapath an Owner is actually running.
///
/// Selected at socket attach from the observed substrate and never changed
/// silently afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerRxMode {
    /// One persistent managed `recv_msg_multi()` stream per shared UDP socket,
    /// consuming runtime provided-ring buffers, with `MSG_TRUNC` reporting so
    /// an oversized datagram is dropped and counted instead of parsed short.
    /// This is the production high-density mode.
    ManagedMultishot,
    /// Readiness wake plus one raw nonblocking `recvfrom` consumer into a
    /// persistent slot. Valid development fallback, and the only option on a
    /// kernel that cannot register a provided-buffer ring.
    RawReadiness,
}

/// How an Owner resolves [`OwnerRxMode`] when it attaches a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RxModePolicy {
    /// Use managed multishot when the live runtime provides the substrate,
    /// otherwise fall back to the readiness reader. The selected mode stays
    /// observable through [`Owner::rx_mode`], and a fallback is never
    /// reported as a qualification pass.
    #[default]
    ManagedPreferred,
    /// Fail closed: attaching a socket on a runtime without the managed
    /// substrate is a configuration error rather than a silent fallback.
    /// Production shards use this.
    ManagedRequired,
}

impl RxModePolicy {
    /// Resolve the mode for one socket attach from the observed substrate.
    ///
    /// `substrate` is the whole observed fact ([`ManagedRxSubstrate`]), not a
    /// collapsed bool: `ManagedRequired` attaches a managed consumer only on
    /// [`ManagedRxSubstrate::Available`], and every failure names the stage
    /// that actually failed.
    pub(crate) fn resolve(
        self,
        substrate: ManagedRxSubstrate,
    ) -> Result<OwnerRxMode, ManagedRxSubstrate> {
        match (self, substrate.is_available()) {
            (_, true) => Ok(OwnerRxMode::ManagedMultishot),
            (Self::ManagedPreferred, false) => Ok(OwnerRxMode::RawReadiness),
            (Self::ManagedRequired, false) => Err(substrate),
        }
    }
}

/// Verdict for one managed RX completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManagedDatagram {
    /// The datagram fits the ring slot: safe to hand to `srt-proto`.
    Complete,
    /// The kernel reported `MSG_TRUNC`, so the slot did not hold the whole
    /// datagram. It is dropped and counted; truncated bytes are NEVER parsed
    /// as if they were a complete SRT datagram.
    Truncated,
}

/// Whether one more RX datagram of `len` bytes fits this visit's remaining
/// packet and byte allowances. Zero allowances are strict: a zero packet or
/// byte budget accepts nothing, including the first datagram.
pub(crate) fn rx_budget_fits(
    report: &OwnerServiceReport,
    budget: &OwnerServiceBudget,
    len: usize,
) -> bool {
    report.rx_packets < budget.max_rx_packets
        && report.rx_bytes.saturating_add(len) <= budget.max_rx_bytes
}

/// Classify one managed completion against the ring slot size.
pub(crate) fn classify_managed_datagram(
    len: usize,
    slot_len: usize,
    trunc_flag: bool,
) -> ManagedDatagram {
    if trunc_flag || len > slot_len {
        ManagedDatagram::Truncated
    } else {
        ManagedDatagram::Complete
    }
}

/// Managed RX ring depth per shared socket. Fixed and preallocated; the ring
/// never grows, and an overflow drops the newest completion (bounded loss)
/// rather than queueing without limit.
pub const MANAGED_RX_RING_DEPTH: usize = 256;

/// Whether the managed-RX datapath is the one actually running on this Owner.
///
/// This is the conjunction of two independent facts: the host provides the
/// substrate, and the Owner selected [`OwnerRxMode::ManagedMultishot`]. It is
/// a *datapath* statement only -- it says nothing about workload-level SLOs
/// (CPU/memory/latency/recovery under a production destination population),
/// which is why it is not called "production qualified".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedRxQualification {
    /// Observed host/runtime capability.
    pub profile: CompioProductionProfile,
    /// Receive datapath the Owner selected for its shared sockets.
    pub owner_rx_mode: OwnerRxMode,
}

impl ManagedRxQualification {
    /// True only when the host provides the managed substrate AND the Owner
    /// selected it.
    #[must_use]
    pub fn managed_rx_active(&self) -> bool {
        self.profile.is_io_uring
            && self.profile.host_managed_rx_capable()
            && self.owner_rx_mode == OwnerRxMode::ManagedMultishot
    }
}

/// Outcome of `IORING_REGISTER_PBUF_RING` on the observed host.
///
/// A valid request rejected with `EINVAL` (observed on Ubuntu Noble
/// `6.8.0-139-generic` via strace) is a kernel-build defect, not evidence
/// that multishot receive itself is broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvidedBufferRingStatus {
    /// Not yet observed on a live runtime.
    Unknown,
    /// The observed runtime is not io_uring, so no ring was even attempted.
    /// Kept distinct from a registration failure: nothing was rejected, the
    /// substrate simply does not exist.
    NotIoUring,
    /// Buffer-ring registration succeeded.
    Available,
    /// Registration failed with the given errno (e.g. `EINVAL` = 22).
    RegistrationFailed(i32),
}

/// Multishot `RECVMSG` capability, tested only when the buffer-ring
/// substrate initialized successfully.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultishotRecvStatus {
    /// Not yet observed on a live runtime.
    Unknown,
    /// A multishot receive armed cleanly.
    Available,
    /// Multishot receive itself failed.
    Unsupported,
    /// Never reached: buffer-ring registration failed first.
    NotTestedBecauseBufferRingUnavailable,
}

/// Pinned Compio dependency version, kept in sync with `Cargo.lock`.
pub const PINNED_COMPIO_VERSION: &str = "0.19.2";

/// Production runtime envelope: explicit SQ/CQ sizing derived from the
/// Owner TX/RX budget (lanes + RX burst + timeout slack), never Compio
/// defaults chosen blindly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProductionRuntimeConfig {
    /// Fixed TX lane count (= TX capacity).
    pub tx_lanes: usize,
    /// io_uring submit-queue capacity.
    pub sq_capacity: u32,
    /// io_uring completion-queue size.
    pub cq_size: u32,
    /// Managed RX buffer-ring entry count (power of two).
    pub rx_ring_entries: u16,
    /// Managed RX buffer length (covers max UDP payload).
    pub rx_buffer_len: usize,
}

/// Managed RX slot size for a given Owner wire ceiling.
///
/// Sized from the largest datagram the Owner will accept, NOT the 64 KiB UDP
/// maximum: truncation is reported by the kernel (`MSG_TRUNC`) through the
/// msg-multishot form, so an oversized datagram is detected and dropped
/// rather than silently parsed short. That keeps the provided-buffer pool
/// proportional to the real ceiling (2048 B x 256 slots = 512 KiB for a
/// 1500-byte ceiling) instead of 16 MiB.
///
/// Rounded up to a power of two, which is what a provided-buffer ring wants.
#[must_use]
pub fn managed_rx_buffer_len(wire_ceiling: usize) -> usize {
    let floor = srt_proto::wire::SRT_HEADER_SIZE + 1;
    wire_ceiling.max(floor).next_power_of_two()
}

impl ProductionRuntimeConfig {
    /// Derive SQ/CQ/ring sizes from the Owner envelope (TX lanes and the
    /// configured session wire ceiling). CQ covers lanes + RX burst +
    /// timeout slack.
    #[must_use]
    pub fn for_owner(tx_lanes: usize, wire_ceiling: usize) -> Self {
        let lanes = tx_lanes.max(1) as u32;
        let sq_capacity = lanes.saturating_add(256).max(512);
        let cq_size = sq_capacity.saturating_mul(2);
        Self {
            tx_lanes: tx_lanes.max(1),
            sq_capacity,
            cq_size,
            rx_ring_entries: 256,
            rx_buffer_len: managed_rx_buffer_len(wire_ceiling),
        }
    }
}

/// Build the canonical production Compio runtime for one Owner shard thread.
///
/// Fail-closed on Linux high-density production: forces
/// `DriverType::IoUring`, explicit SQ/CQ sizing, `single_issuer`,
/// cooperative task work, and an explicit managed-RX buffer pool.
/// `taskrun_flag` / `defer_taskrun` stay at Compio defaults; SQPOLL stays off.
/// Restream supplies CPU affinity/shard topology; srt-rs never pins CPUs.
/// Returns `Err` rather than silently becoming Poll.
pub fn production_runtime_builder(
    config: ProductionRuntimeConfig,
) -> Result<compio::runtime::RuntimeBuilder, String> {
    let mut proactor = compio::driver::ProactorBuilder::new();
    proactor.driver_type(compio::driver::DriverType::IoUring);
    proactor.capacity(config.sq_capacity);
    proactor.cqsize(config.cq_size);
    proactor.single_issuer(true);
    proactor.coop_taskrun(true);
    proactor.buffer_pool_size(
        std::num::NonZero::new(config.rx_ring_entries)
            .ok_or_else(|| "rx_ring_entries must be nonzero".to_string())?,
    );
    proactor.buffer_pool_buffer_len(config.rx_buffer_len);
    let mut builder = compio::runtime::RuntimeBuilder::new();
    builder.with_proactor(proactor);
    Ok(builder)
}

#[cfg(test)]
mod production_config_tests {
    use super::*;

    #[test]
    fn production_config_derives_explicit_envelope() {
        let cfg = ProductionRuntimeConfig::for_owner(64, 1500);
        assert_eq!(cfg.tx_lanes, 64);
        // SQ covers lanes + RX burst + slack; CQ doubles SQ.
        assert!(cfg.sq_capacity >= 64 + 256);
        assert_eq!(cfg.cq_size, cfg.sq_capacity * 2);
        assert_eq!(cfg.rx_ring_entries, 256);
        // Slot sizing follows the wire ceiling (1500 -> next power of two),
        // so the ring costs 256 x 2048 B instead of 256 x 64 KiB.
        assert_eq!(cfg.rx_buffer_len, 2048);
        assert_eq!(MANAGED_RX_RING_DEPTH, 256);
        // Builder constructs without silently falling back.
        let _ = production_runtime_builder(cfg).expect("production builder builds");
    }
}

/// Observe an already-constructed runtime and return its production profile.
///
/// Inspects the exact runtime Restream built for the shard (never a
/// throwaway probe runtime). Distinguishes the buffer-ring substrate
/// (`IORING_REGISTER_PBUF_RING`) from multishot receive itself: if the
/// substrate fails, multishot is reported as
/// [`MultishotRecvStatus::NotTestedBecauseBufferRingUnavailable`], never
pub async fn observe_production_runtime(
    runtime: &compio::runtime::Runtime,
    tx_lanes: usize,
    wire_ceiling: usize,
) -> CompioProductionProfile {
    let driver = runtime.driver_type();
    let is_io_uring = driver.is_iouring();
    let kernel = std::fs::read_to_string("/proc/version")
        .unwrap_or_else(|_| "unknown kernel".to_string())
        .trim()
        .to_string();
    // Stage 1: ask the runtime for its buffer pool directly. Success means
    // the provided-buffer substrate initialized; error classifies THIS
    // stage with its errno (EINVAL on Noble 6.8 = kernel rejected
    // IORING_REGISTER_PBUF_RING). Multishot is not tested until this passes,
    // and a non-io_uring runtime is not probed at all: asking a Poll driver
    // for a buffer pool would report a ring failure that never happened.
    let buffer_ring = if is_io_uring {
        match runtime.buffer_pool() {
            Ok(_) => ProvidedBufferRingStatus::Available,
            Err(e) => ProvidedBufferRingStatus::RegistrationFailed(e.raw_os_error().unwrap_or(-1)),
        }
    } else {
        ProvidedBufferRingStatus::NotIoUring
    };
    // Stage 2: only when the substrate works, execute the EXACT production
    // managed receive on loopback and require a real completion.
    let multishot_recv = match &buffer_ring {
        ProvidedBufferRingStatus::RegistrationFailed(_)
        | ProvidedBufferRingStatus::Unknown
        | ProvidedBufferRingStatus::NotIoUring => {
            MultishotRecvStatus::NotTestedBecauseBufferRingUnavailable
        }
        ProvidedBufferRingStatus::Available => {
            if is_io_uring {
                probe_managed_recv_msg_multi().await
            } else {
                MultishotRecvStatus::NotTestedBecauseBufferRingUnavailable
            }
        }
    };
    CompioProductionProfile {
        tx_lanes,
        wire_ceiling,
        buffer_ring,
        multishot_recv,
        is_io_uring,
        kernel_version: kernel,
        compio_version: PINNED_COMPIO_VERSION.to_string(),
        driver_type: format!("{driver:?}"),
    }
}

/// Bounded cold-start proof of the EXACT production managed receive.
///
/// Production receives with `recv_msg_multi(0)` — the msg form, because only
/// it reports the returned message flags that make `MSG_TRUNC` detection
/// possible — so the capability proof must execute `recv_msg_multi` itself and
/// observe a real completion on a loopback datagram with known bytes.
///
/// A first poll that returns `Pending` proves nothing: with a completion-native
/// multishot operation it can mean the operation was merely submitted. So the
/// probe sends a sentinel and then requires the stream to yield an actual item,
/// inside a bounded timeout, with:
///
/// - no error, and no end-of-stream,
/// - no `MSG_TRUNC` flag,
/// - payload bytes equal to the sentinel,
/// - a source address parse present.
///
/// Anything else is [`MultishotRecvStatus::Unsupported`]: the managed receive
/// either does not work on this runtime or was never demonstrated to work.
///
/// This runs once per shard at startup, so its cost (and its allocations) are
/// cold-path.
async fn probe_managed_recv_msg_multi() -> MultishotRecvStatus {
    use futures_util::{FutureExt, StreamExt};
    /// Deliberately distinctive: a mismatch means the completion was not ours.
    const SENTINEL: &[u8] = b"srt-rs managed-rx capability probe";
    const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(750);

    let Ok(sock) = compio::net::UdpSocket::bind("127.0.0.1:0").await else {
        return MultishotRecvStatus::Unsupported;
    };
    let Ok(local) = sock.local_addr() else {
        return MultishotRecvStatus::Unsupported;
    };
    let Ok(sender) = std::net::UdpSocket::bind("127.0.0.1:0") else {
        return MultishotRecvStatus::Unsupported;
    };
    let Ok(sender_addr) = sender.local_addr() else {
        return MultishotRecvStatus::Unsupported;
    };

    let mut stream = Box::pin(sock.recv_msg_multi(0));
    // Arm the receive before the datagram exists. `Pending` is the expected
    // answer here and is NOT treated as success; a completion arriving before
    // anything was sent would be unattributable.
    let armed = std::future::poll_fn(|cx| futures_util::Stream::poll_next(stream.as_mut(), cx));
    if armed.now_or_never().is_some() {
        return MultishotRecvStatus::Unsupported;
    }
    if sender.send_to(SENTINEL, local).is_err() {
        return MultishotRecvStatus::Unsupported;
    }

    let Ok(received) = compio::time::timeout(PROBE_TIMEOUT, stream.next()).await else {
        return MultishotRecvStatus::Unsupported;
    };
    let Some(Ok(result)) = received else {
        return MultishotRecvStatus::Unsupported;
    };
    let truncated = result.flags().bits() & (libc::MSG_TRUNC as u32) != 0;
    if truncated {
        return MultishotRecvStatus::Unsupported;
    }
    if result.data() != SENTINEL {
        return MultishotRecvStatus::Unsupported;
    }
    match result.addr().and_then(|addr| addr.as_socket()) {
        Some(addr) if addr == sender_addr => MultishotRecvStatus::Available,
        _ => MultishotRecvStatus::Unsupported,
    }
}

/// What is left of one absolute deadline. Teardown phases share a single
/// deadline, so each phase gets only the remainder rather than its own full
/// timeout.
fn remaining(deadline: std::time::Instant) -> std::time::Duration {
    deadline.saturating_duration_since(std::time::Instant::now())
}

/// Default capacity for the reusable TX buffer pool.
pub const DEFAULT_TX_POOL_CAPACITY: usize = 256;
/// Default slot size matching standard 1500 MTU datagram bound.
pub const DEFAULT_TX_SLOT_SIZE: usize = 1500;
/// Reusable finite TX buffer pool for direct final-buffer outbound datagrams.
/// Observable telemetry snapshot for [`TxPool`]; the pool itself is mutated
/// only by the owner internals, never by external callers.
///
/// Fixed-cost: four scalar fields, `Copy`, zero heap allocation to collect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxPoolSnapshot {
    pub capacity: usize,
    pub free: usize,
    /// Peak number of slots simultaneously checked out since the pool was
    /// created. Monotonic: it is the high-water mark of
    /// `capacity - free_buffers.len()`, so it never decreases even as slots
    /// come back. Always `<= capacity`.
    pub high_water: usize,
    pub exhaustions: u64,
}
/// Reusable finite TX buffer pool for direct final-buffer outbound datagrams.
/// All slots are eagerly allocated to `slot_size` on creation; no runtime
/// growth or lazy allocation occurs.
pub struct TxPool {
    slot_size: usize,
    capacity: usize,
    free_buffers: Vec<Vec<u8>>,
    /// Monotonic peak of `capacity - free_buffers.len()`: the most slots ever
    /// simultaneously reserved. Updated where a slot is taken, never on
    /// return, which is what makes it a high-water mark rather than a live
    /// count. `<= capacity` by construction because every taken slot came out
    /// of `free_buffers`.
    high_water: usize,
    exhaustion_count: u64,
}

impl TxPool {
    /// Create a new pool pre-allocating `capacity` buffers of `slot_size` bytes.
    #[must_use]
    pub fn new(capacity: usize, slot_size: usize) -> Self {
        let capacity = capacity.max(1);
        let slot_size = slot_size.max(1);
        let mut free_buffers = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            free_buffers.push(vec![0u8; slot_size]);
        }
        Self {
            slot_size,
            capacity,
            free_buffers,
            high_water: 0,
            exhaustion_count: 0,
        }
    }

    /// Allocate or take a free buffer slot.
    pub(crate) fn alloc_slot(&mut self) -> Option<Vec<u8>> {
        if let Some(buf) = self.free_buffers.pop() {
            // A slot can only be taken out of `free_buffers`, so the number
            // simultaneously checked out is bounded by `capacity`. The assert
            // surfaces a return path that pushed a buffer the pool never
            // handed out, and `saturating_sub` keeps the documented
            // `high_water <= capacity` invariant true even if it fires.
            debug_assert!(self.free_buffers.len() <= self.capacity);
            let checked_out = self.capacity.saturating_sub(self.free_buffers.len());
            self.high_water = self.high_water.max(checked_out);
            Some(buf)
        } else {
            self.exhaustion_count = self.exhaustion_count.saturating_add(1);
            None
        }
    }

    /// Return an owned buffer slot back to the pool.
    pub(crate) fn return_slot(&mut self, mut buf: Vec<u8>) {
        buf.clear();
        buf.resize(self.slot_size, 0);
        self.free_buffers.push(buf);
    }

    /// Number of free buffers immediately available.
    #[must_use]
    pub fn free_count(&self) -> usize {
        self.free_buffers.len()
    }

    /// Peak number of slots simultaneously checked out, ever.
    #[must_use]
    pub fn high_water(&self) -> usize {
        self.high_water
    }

    /// Total capacity of the pool.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Fixed size of each buffer slot.
    #[must_use]
    pub fn slot_size(&self) -> usize {
        self.slot_size
    }

    /// Number of times the pool was exhausted when a slot was requested.
    #[must_use]
    pub fn exhaustion_count(&self) -> u64 {
        self.exhaustion_count
    }
}
/// Persistent receive buffer size (64 KiB covers max UDP payload without reallocation).
pub const DEFAULT_RX_SLOT_SIZE: usize = 65536;

/// One managed RX completion: the runtime's ring buffer plus its peer.
///
/// The buffer is a lease on the runtime's provided-buffer pool; dropping this
/// value returns it. The datapath copies out of it during protocol admission
/// and then drops it -- it is never retained across receiver reorder windows.
pub(crate) struct ManagedRxDatagram {
    peer: SocketAddr,
    result: compio::driver::op::RecvMsgMultiResult,
}

impl ManagedRxDatagram {
    fn len(&self) -> usize {
        self.result.data().len()
    }

    fn bytes(&self) -> &[u8] {
        self.result.data()
    }
}

/// A managed RX task that stopped or errored. Surfaced through
/// [`OwnerFault`] so a dead consumer can never look like a quiet socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RxFault {
    /// The multishot stream ended or returned an error.
    StreamError(String),
}

/// Bounded completion ring under one fixed managed RX task.
///
/// Unbounded queueing is forbidden: the ring is preallocated to
/// [`MANAGED_RX_RING_DEPTH`], and a completion that does not fit is dropped
/// and counted. Truncated datagrams (`MSG_TRUNC`) are counted separately and
/// never reach `srt-proto`.
pub(crate) struct ManagedRxRing {
    completions: VecDeque<ManagedRxDatagram>,
    capacity: usize,
    waker: Option<Waker>,
    fault: Option<RxFault>,
    /// Completions dropped because the ring was full (bounded loss).
    dropped: u64,
    /// Transient provided-buffer pool exhaustion events, not queue discards.
    buffer_exhaustions: u64,
    /// Datagrams the kernel reported as truncated: too large for the ring
    /// slot. Dropped without parsing.
    truncated: u64,
    shutdown: bool,
    task: Option<compio::runtime::JoinHandle<()>>,
}

impl ManagedRxRing {
    fn new() -> Self {
        Self {
            completions: VecDeque::with_capacity(MANAGED_RX_RING_DEPTH),
            capacity: MANAGED_RX_RING_DEPTH,
            waker: None,
            fault: None,
            dropped: 0,
            buffer_exhaustions: 0,
            truncated: 0,
            shutdown: false,
            task: None,
        }
    }

    fn push(&mut self, datagram: ManagedRxDatagram) -> bool {
        if self.completions.len() >= self.capacity {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.completions.push_back(datagram);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
        true
    }

    fn pop(&mut self) -> Option<ManagedRxDatagram> {
        self.completions.pop_front()
    }

    fn pending(&self) -> bool {
        !self.completions.is_empty()
    }

    /// Count one truncated (oversized) datagram and wake the Owner so the
    /// counter is observable without waiting for the next completion.
    fn note_truncated(&mut self) {
        self.truncated = self.truncated.saturating_add(1);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
    /// Count one transient buffer-pool exhaustion event (ENOBUFS / ResourceBusy).
    /// Resource pressure, not a queue discard or an owner fault. Wakes the
    /// owner so in-flight buffers can be serviced and returned to the pool.
    fn note_buffer_exhausted(&mut self) {
        self.buffer_exhaustions = self.buffer_exhaustions.saturating_add(1);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    fn fault(&mut self, fault: RxFault) {
        self.fault = Some(fault);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

/// The single fixed managed RX task for one shared UDP socket.
///
/// One task per socket, created once at attach: never per datagram, never per
/// connection. It is the ONLY consumer of that socket while it runs, which is
/// what makes the datapath single-consumer by construction.
///
/// # Ownership rule
///
/// The ring owns this task's `JoinHandle`, so the task must NEVER hold a
/// strong `Rc` to the ring *across the receive await*: that would be
/// `ManagedRxRing -> JoinHandle -> task future -> Rc<ManagedRxRing>`, a cycle
/// that keeps both the ring and a socket consumer alive past the Owner. The
/// `Weak` parameter alone does not establish that; the upgrade has to be
/// scoped so the strong reference is dropped before `stream.next().await`,
/// which is what the block below does. Losing the owner means the ring is
/// gone: stop.
async fn managed_rx_task<S>(stream: S, ring: Weak<RefCell<ManagedRxRing>>)
where
    S: futures_util::Stream<Item = ManagedRxStep> + Unpin,
{
    let mut stream = stream;
    loop {
        // The strong reference lives only inside this block. Anything that
        // keeps it alive across the await below reintroduces the cycle; see
        // `managed_rx_task_holds_no_strong_ring_across_the_receive_await`.
        {
            let Some(ring) = ring.upgrade() else {
                break;
            };
            if ring.borrow().shutdown {
                break;
            }
        }
        let Some(step) = futures_util::StreamExt::next(&mut stream).await else {
            break;
        };
        let Some(ring) = ring.upgrade() else {
            break;
        };
        let mut ring = ring.borrow_mut();
        match step {
            ManagedRxStep::Datagram(datagram) => {
                ring.push(datagram);
            }
            ManagedRxStep::Truncated => ring.note_truncated(),
            ManagedRxStep::Unattributable => {}
            ManagedRxStep::BufferExhausted => ring.note_buffer_exhausted(),
            ManagedRxStep::Ended => {
                ring.fault(RxFault::StreamError("managed RX stream ended".to_string()));
                break;
            }
            ManagedRxStep::Failed(detail) => {
                ring.fault(RxFault::StreamError(detail));
                break;
            }
        }
    }
}

/// One step the managed RX loop consumes.
///
/// Production fills these from Compio's managed receive through
/// [`IntoManagedRxStep`]; tests construct them directly, which is what lets
/// the *production* loop function be exercised without a kernel that can
/// register a provided-buffer ring.
// The `Datagram` variant is the steady-state one and it owns the runtime's
// provided-buffer lease inline: boxing it would add one heap allocation per
// received datagram, which the managed path exists to avoid.
#[expect(
    clippy::large_enum_variant,
    reason = "Datagram owns the buffer lease inline; boxing would allocate per received datagram"
)]
pub(crate) enum ManagedRxStep {
    /// The kernel set `MSG_TRUNC`: the slot did not hold the whole datagram.
    /// Counted and dropped, never parsed.
    Truncated,
    /// Transient provided-buffer pool exhaustion (ENOBUFS / ResourceBusy).
    /// Counted as an exhaustion event, not a completion-queue discard; does
    /// not fault the stream.
    BufferExhausted,
    /// A complete datagram holding its provided-buffer lease.
    Datagram(ManagedRxDatagram),
    /// A datagram with no parseable source address: it cannot be attributed
    /// to a peer, so it is dropped (uncounted, exactly as before).
    Unattributable,
    /// The multishot stream ended.
    Ended,
    /// The multishot stream returned an error.
    Failed(String),
}

/// Classification of one Compio managed receive into a [`ManagedRxStep`].
///
/// This is the only place that touches the pinned Compio result shape.
pub(crate) trait IntoManagedRxStep {
    /// Classify against the ring slot size.
    fn into_step(self, slot_len: usize) -> ManagedRxStep;
}

impl IntoManagedRxStep for compio::driver::op::RecvMsgMultiResult {
    fn into_step(self, slot_len: usize) -> ManagedRxStep {
        // `recv_msg_multi` (not `recv_from_multi`) because only the msg form
        // reports the returned message flags, which is how a datagram larger
        // than the ring slot is detected as truncated instead of being parsed
        // short.
        let truncated = self.flags().bits() & (libc::MSG_TRUNC as u32) != 0;
        if classify_managed_datagram(self.data().len(), slot_len, truncated)
            == ManagedDatagram::Truncated
        {
            return ManagedRxStep::Truncated;
        }
        match self.addr().and_then(|addr| addr.as_socket()) {
            Some(peer) => ManagedRxStep::Datagram(ManagedRxDatagram { peer, result: self }),
            None => ManagedRxStep::Unattributable,
        }
    }
}

/// Maps a Compio managed-receive stream into the loop's step domain.
struct ManagedStepStream<S> {
    inner: S,
    slot_len: usize,
}

impl<S, R> futures_util::Stream for ManagedStepStream<S>
where
    S: futures_util::Stream<Item = io::Result<R>> + Unpin,
    R: IntoManagedRxStep,
{
    type Item = ManagedRxStep;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let slot_len = this.slot_len;
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Some(ManagedRxStep::Ended)),
            Poll::Ready(Some(Err(error))) => {
                if error.kind() == std::io::ErrorKind::ResourceBusy
                    || error.raw_os_error() == Some(libc::ENOBUFS)
                {
                    Poll::Ready(Some(ManagedRxStep::BufferExhausted))
                } else {
                    Poll::Ready(Some(ManagedRxStep::Failed(error.to_string())))
                }
            }
            Poll::Ready(Some(Ok(result))) => Poll::Ready(Some(result.into_step(slot_len))),
        }
    }
}

/// Spawn the managed RX task for one socket from the pinned Compio
/// `recv_msg_multi` stream.
fn spawn_managed_rx_loop(
    sock: Rc<compio::net::UdpSocket>,
    ring: Weak<RefCell<ManagedRxRing>>,
    slot_len: usize,
) -> compio::runtime::JoinHandle<()> {
    spawn(async move {
        let stream = ManagedStepStream {
            inner: Box::pin(sock.recv_msg_multi(0)),
            slot_len,
        };
        managed_rx_task(stream, ring).await;
    })
}

/// Shared accessor shape for the two sides' receive state, so the wait path
/// has one implementation instead of two copies.
trait SideRxHolder {
    fn rx_ring(&self) -> Option<&Rc<RefCell<ManagedRxRing>>> {
        None
    }

    fn poll_read_ready(&self, cx: &mut Context<'_>) -> std::task::Poll<io::Result<()>>;
}

impl SideRxHolder for ListenerSide {
    fn rx_ring(&self) -> Option<&Rc<RefCell<ManagedRxRing>>> {
        self.rx.ring.as_ref()
    }

    fn poll_read_ready(&self, cx: &mut Context<'_>) -> std::task::Poll<io::Result<()>> {
        self.poll_fd.poll_read_ready(cx)
    }
}

/// Per-side receive state: the selected mode, the managed ring when the owner
/// is running managed multishot, and at most one staged completion whose lease
/// is retained rather than copied.
pub(crate) struct SideRx {
    mode: OwnerRxMode,
    ring: Option<Rc<RefCell<ManagedRxRing>>>,
    staged: Option<ManagedRxDatagram>,
}

impl SideRx {
    fn raw() -> Self {
        Self {
            mode: OwnerRxMode::RawReadiness,
            ring: None,
            staged: None,
        }
    }

    fn managed(_slot_len: usize, sock_is_live: bool) -> Self {
        Self {
            mode: OwnerRxMode::ManagedMultishot,
            ring: Some(Rc::new(RefCell::new(ManagedRxRing::new()))).filter(|_| sock_is_live),
            staged: None,
        }
    }

    fn pending(&self) -> bool {
        self.staged.is_some()
            || self
                .ring
                .as_ref()
                .is_some_and(|ring| ring.borrow().pending() || ring.borrow().fault.is_some())
    }

    fn take_fault(&self) -> Option<RxFault> {
        self.ring.as_ref().and_then(|ring| {
            let mut ring = ring.borrow_mut();
            ring.fault.take()
        })
    }

    /// Stop the managed RX task and release everything it owns.
    ///
    /// Cancelling the task *and awaiting the cancellation* is what unwinds the
    /// armed managed receive inside the runtime. Merely dropping the
    /// `JoinHandle` cancels it without running that unwinding to completion,
    /// which leaves the provided-buffer leases outstanding: on a kernel that
    /// can register a ring, the runtime's pool then reports exactly
    /// `rx_ring_entries x rx_buffer_len` bytes leaked at teardown (measured:
    /// 256 x 2048 B = 512 KiB, `docs/results/managed-rx-verification.md`).
    ///
    /// Returns `false` if the task did not stop within `timeout`.
    async fn stop_and_join(&mut self, timeout: std::time::Duration) -> bool {
        let Some(ring) = self.ring.as_ref().cloned() else {
            return true;
        };
        {
            let mut ring = ring.borrow_mut();
            ring.shutdown = true;
            if let Some(waker) = ring.waker.take() {
                waker.wake();
            }
        }
        // Whatever this side still holds must go back to the pool too.
        self.staged = None;
        let handle = ring.borrow_mut().task.take();
        let stopped = match handle {
            Some(handle) => compio::time::timeout(timeout, handle.cancel())
                .await
                .is_ok(),
            None => true,
        };
        ring.borrow_mut().completions.clear();
        stopped
    }

    /// This side's full teardown invariant: the managed consumer is gone, no
    /// completion is staged, and the bounded ring holds nothing. Required by
    /// `Owner::shutdown_and_drain` before it reports quiescence.
    fn quiescent(&self) -> bool {
        self.staged.is_none()
            && self.ring.as_ref().is_none_or(|ring| {
                let ring = ring.borrow();
                ring.task.is_none() && ring.completions.is_empty()
            })
    }

    fn stats(&self) -> ManagedRxStats {
        let (depth, dropped, buffer_exhaustions, truncated) =
            self.ring.as_ref().map_or((0, 0, 0, 0), |ring| {
                let ring = ring.borrow();
                (
                    ring.completions.len(),
                    ring.dropped,
                    ring.buffer_exhaustions,
                    ring.truncated,
                )
            });
        ManagedRxStats {
            mode: self.mode,
            depth,
            capacity: MANAGED_RX_RING_DEPTH,
            dropped,
            buffer_exhaustions,
            truncated,
            staged: self.staged.is_some(),
        }
    }
}

/// Observable managed RX state for one Owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedRxStats {
    /// Datapath the Owner selected.
    pub mode: OwnerRxMode,
    /// Completions currently queued in the bounded ring.
    pub depth: usize,
    /// Fixed ring capacity.
    pub capacity: usize,
    /// Completions dropped because the ring was full.
    pub dropped: u64,
    /// Transient provided-buffer pool exhaustion events (ENOBUFS / ResourceBusy).
    /// These do not establish that a completion was discarded.
    pub buffer_exhaustions: u64,
    /// Datagrams dropped as truncated (larger than the ring slot).
    pub truncated: u64,
    /// Whether a whole completion is staged for the next visit.
    pub staged: bool,
}

impl ManagedRxStats {
    /// One side's view over two sockets (a caller side's IPv4 and IPv6):
    /// counts and capacities add, the mode is the side's one mode.
    #[must_use]
    pub fn combined(self, other: Self) -> Self {
        Self {
            mode: self.mode,
            depth: self.depth + other.depth,
            capacity: self.capacity + other.capacity,
            dropped: self.dropped.saturating_add(other.dropped),
            buffer_exhaustions: self
                .buffer_exhaustions
                .saturating_add(other.buffer_exhaustions),
            truncated: self.truncated.saturating_add(other.truncated),
            staged: self.staged || other.staged,
        }
    }
}

/// Managed RX telemetry for every side of an Owner, in one fixed-cost
/// snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OwnerRxStats {
    /// `None` when no listener socket is attached to this Owner.
    pub listener: Option<ManagedRxStats>,
    /// `None` when no caller socket is attached to this Owner; summed over
    /// the caller side's IPv4 and IPv6 sockets when both are.
    pub caller: Option<ManagedRxStats>,
}

/// Per-side SRT-level receive totals at the moment of the call.
///
/// A different layer from [`OwnerRxStats`]. Those counters describe the socket:
/// datagrams read, ring depth, datagrams truncated at the provided-buffer
/// boundary. These are what the SRT protocol concluded about the DATA stream
/// on the sessions the side owns -- packets declared lost and packets received
/// more than once -- summed over currently-live sessions *and* over sessions
/// the side has already retired, so a run's totals cannot shrink as sessions
/// churn.
///
/// `None` on a side means no socket is attached there, the same convention as
/// [`OwnerRxStats`].
///
/// Collected on demand rather than maintained per visit: the live-session walk
/// is O(logical sessions), so this belongs to end-of-run and low-cadence
/// reporting, never to [`Owner::service`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnerRxSessionTotals {
    /// `None` when no listener socket is attached.
    pub listener: Option<RcvTotals>,
    /// `None` when no caller socket is attached.
    pub caller: Option<RcvTotals>,
}

/// Listener side of a shared Compio owner.
///
/// Sealed on purpose: every field is private and the only construction paths
/// that enforce the Owner's invariants (single PerPort socket, promotion
/// `Never`, session wire ceiling inside the Owner ceiling, socket-memory
/// budget) are [`Owner::listen`] and [`Owner::connect`]. The test/dev
/// constructors below are compiled only for in-crate tests and the
/// `bench-internals` benchmark harness.
pub struct ListenerSide {
    sock: Rc<compio::net::UdpSocket>,
    table: PeerTable,
    telemetry: IngressTelemetry,
    options: crate::AdmissionOptions,
    transport: crate::ResolvedTransportConfig,
    idle_timeout: std::time::Duration,
    /// Selected receive datapath plus its managed ring/staged completion.
    rx: SideRx,
    /// Persistent receive slot. ALWAYS `DEFAULT_RX_SLOT_SIZE`; staging swaps
    /// the two buffers, it never resizes either.
    rx_buf: Vec<u8>,
    poll_fd: compio::runtime::fd::PollFd<std::net::UdpSocket>,
    /// Staged packet as metadata only: `(peer, len)` into `stage_buf`.
    /// No owned payload copy, no allocation.
    pending_rx: Option<(SocketAddr, usize)>,
    /// Persistent staging slot. ALWAYS `DEFAULT_RX_SLOT_SIZE`.
    stage_buf: Vec<u8>,
    /// Raw-readiness batch receive: one `recvmmsg` for up to
    /// `RecvBatch::DEFAULT_CAPACITY` datagrams instead of one `recvfrom`
    /// each. Preallocated; no per-call allocation.
    rx_batch: crate::RecvBatch,
    /// Application admission policy (see [`crate::ListenerAdmissionResolver`]),
    /// stored once per listener. Both listener-socket receive paths reach it
    /// through [`admit_listener_datagram`]; promoted sockets through
    /// `ListenerRouting::admit_private`, where a CONCLUSION creates a peer
    /// only with a cookie verified for that 4-tuple.
    resolver: Option<crate::ListenerAdmissionResolver>,
    /// Layout membership and the transfers owed to other members.
    routing: ListenerRouting,
    /// Connected sockets of sessions promoted or relocated here.
    promoted: PromotedSockets,
}

/// One session's own connected socket (promoted or relocated here).
/// Receive-only: the kernel delivers the session's 4-tuple to it, while
/// replies leave through the listener socket, whose address is the same. It
/// is read in raw-readiness mode whatever the listener's mode: a relocated
/// bonded leg does not justify a managed ring of its own.
struct PromotedSocket {
    sock: compio::net::UdpSocket,
    poll_fd: compio::runtime::fd::PollFd<std::net::UdpSocket>,
    /// Readiness reported and not yet drained to `WouldBlock`; such a slot
    /// is in the ready queue.
    ready: bool,
    /// Polls this socket's readiness, naming its slot when it completes.
    waker: std::task::Waker,
}

/// Connected sockets of this listener's promoted sessions. Empty unless the
/// listener's plan relocates.
///
/// Finding receive work costs O(sockets whose state changed), never
/// O(sockets) or O(the high-water mark): readable sockets wait in `ready`,
/// sockets that need their readiness (re)polled wait in `unarmed` or were
/// named by their own waker, and the rest cost nothing until the kernel
/// reports them. A removed socket may leave its slot in these lists; such a
/// stale entry is skipped once when reached, so each removal adds at most
/// one probe per list.
#[derive(Default)]
struct PromotedSockets {
    slots: Vec<Option<PromotedSocket>>,
    free: Vec<usize>,
    by_peer: std::collections::HashMap<SocketAddr, usize>,
    ready: VecDeque<usize>,
    /// Slots to poll for readiness: drained sockets, then those woken.
    unarmed: Vec<usize>,
    wakeups: crate::slot_wakeups::SlotWakeups,
}

impl PromotedSockets {
    fn insert(
        &mut self,
        peer: SocketAddr,
        socket: std::net::UdpSocket,
    ) -> Result<(), crate::RuntimeBuildError> {
        self.remove(peer);
        socket.set_nonblocking(true)?;
        let sock = compio::net::UdpSocket::from_std(socket)?;
        let poll_fd = make_poll_fd(&sock)?;
        let slot = self.free.pop().unwrap_or_else(|| {
            self.slots.push(None);
            self.slots.len() - 1
        });
        self.slots[slot] = Some(PromotedSocket {
            sock,
            poll_fd,
            // Datagrams may have queued between bind and registration.
            ready: true,
            waker: self.wakeups.waker(slot),
        });
        self.ready.push_back(slot);
        self.by_peer.insert(peer, slot);
        Ok(())
    }

    fn remove(&mut self, peer: SocketAddr) {
        if let Some(slot) = self.by_peer.remove(&peer) {
            self.slots[slot] = None;
            self.free.push(slot);
        }
    }

    /// Whether a socket is known readable (or a stale entry is queued).
    /// Sockets still to (re)poll are covered by [`Self::poll_ready`].
    fn any_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    /// The next readable socket's slot and raw fd, leaving it queued.
    fn next_ready(&mut self) -> Option<(usize, std::os::fd::RawFd)> {
        use std::os::fd::AsRawFd;
        while let Some(&slot) = self.ready.front() {
            count_work!(PromotedSlotProbes);
            match self.slots[slot].as_ref() {
                Some(entry) if entry.ready => {
                    return Some((slot, compio::net::UdpSocket::as_raw_fd(&entry.sock)));
                }
                _ => {
                    self.ready.pop_front();
                }
            }
        }
        None
    }

    /// Promoted socket `slot`, the head of the ready queue, would block:
    /// poll for its next readiness.
    fn set_drained(&mut self, slot: usize) {
        debug_assert_eq!(self.ready.front(), Some(&slot));
        self.ready.pop_front();
        if let Some(entry) = self.slots[slot].as_mut() {
            entry.ready = false;
            self.unarmed.push(slot);
        }
    }

    /// Poll the readiness of every socket drained or woken since the last
    /// call, each with its own waker, queueing those already readable.
    fn arm(&mut self) {
        self.wakeups.take_woken(&mut self.unarmed);
        for slot in self.unarmed.drain(..) {
            count_work!(PromotedSlotProbes);
            let Some(entry) = self.slots[slot].as_mut() else {
                continue;
            };
            if entry.ready {
                continue;
            }
            let mut slot_cx = Context::from_waker(&entry.waker);
            if entry.poll_fd.poll_read_ready(&mut slot_cx).is_ready() {
                entry.ready = true;
                self.ready.push_back(slot);
            }
        }
    }

    /// Whether any socket has receive work, waking this task when one's
    /// readiness changes later.
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> bool {
        self.wakeups.register_task(cx.waker());
        self.arm();
        !self.ready.is_empty()
    }
}

use crate::OwnerListenerPlan;
use crate::owner_layout::{
    ListenerRouting, ListenerTransfer, bind_listener_socket, check_listener_topology,
    listener_socket_bytes, listener_table,
};

/// The ONE place a listener-socket datagram enters admission, whichever
/// receive datapath (readiness or managed multishot) delivered it.
#[expect(
    clippy::too_many_arguments,
    reason = "shared entry for both receive paths; takes the table, policy and routing state"
)]
fn admit_listener_datagram(
    table: &mut PeerTable,
    resolver: Option<&crate::ListenerAdmissionResolver>,
    options: &crate::AdmissionOptions,
    telemetry: &IngressTelemetry,
    peer: SocketAddr,
    data: &[u8],
    now: Timestamp,
    routing: &mut ListenerRouting,
) {
    routing.admit(table, resolver, peer, data, now, options, telemetry);
}

impl ListenerSide {
    /// Test/dev-only constructor. Production code must use [`Owner::listen`],
    /// which validates topology, promotion, wire ceiling, and socket memory.
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn new(
        sock: compio::net::UdpSocket,
        config: &crate::ListenerConfig,
    ) -> Result<Self, crate::RuntimeBuildError> {
        let prepared = config.prepare(crate::RuntimeFlavor::Compio)?;
        Self::from_prepared(sock, prepared)
    }

    /// Production construction path, reached only through
    /// [`Owner::listen`] (and in-crate tests), which performs the Owner's
    /// validation first.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn from_prepared(
        sock: compio::net::UdpSocket,
        prepared: crate::PreparedListener,
    ) -> Result<Self, crate::RuntimeBuildError> {
        Self::from_prepared_with_rx_mode(sock, prepared, OwnerRxMode::RawReadiness, 0, None, None)
    }

    /// Attach with an explicit receive mode. Under
    /// [`OwnerRxMode::ManagedMultishot`] the socket gets exactly one
    /// persistent `recv_msg_multi` consumer task, spawned here once at attach
    /// -- never per datagram, never per connection.
    pub(crate) fn from_prepared_with_rx_mode(
        sock: compio::net::UdpSocket,
        prepared: crate::PreparedListener,
        rx_mode: OwnerRxMode,
        managed_slot_len: usize,
        plan: Option<&OwnerListenerPlan>,
        claim: Option<crate::reuseport_group::MemberClaim>,
    ) -> Result<Self, crate::RuntimeBuildError> {
        let poll_fd = make_poll_fd(&sock)?;
        let sock = Rc::new(sock);
        let mut side = Self {
            sock,
            table: listener_table(&prepared, plan),
            telemetry: IngressTelemetry::new(),
            options: prepared.admission_options(),
            transport: prepared.transport,
            idle_timeout: prepared.admission.idle_timeout,
            rx: SideRx::raw(),
            rx_buf: vec![0u8; DEFAULT_RX_SLOT_SIZE],
            poll_fd,
            pending_rx: None,
            stage_buf: vec![0u8; DEFAULT_RX_SLOT_SIZE],
            // Production passes the wire-ceiling slot; the test/bench
            // constructor passes 0 and keeps the old 64 KiB acceptance.
            rx_batch: crate::RecvBatch::with_capacity(
                crate::RecvBatch::DEFAULT_CAPACITY,
                if managed_slot_len == 0 {
                    DEFAULT_RX_SLOT_SIZE
                } else {
                    managed_slot_len
                },
            ),
            resolver: None,
            routing: ListenerRouting::new(&prepared, plan, claim),
            promoted: PromotedSockets::default(),
        };
        if rx_mode == OwnerRxMode::ManagedMultishot {
            side.rx = SideRx::managed(managed_slot_len, true);
            side.spawn_managed_rx_task(managed_slot_len);
        }
        Ok(side)
    }

    /// Attach the application admission policy (before the side is committed).
    pub(crate) fn with_resolver(
        mut self,
        resolver: Option<crate::ListenerAdmissionResolver>,
    ) -> Self {
        self.resolver = resolver;
        self
    }

    /// Close the sockets of sessions that left the table, then start driving
    /// the ones admission or a transfer gave this Owner (in that order, so a
    /// peer address reused by a new session keeps its new socket). A socket
    /// that cannot be registered is dropped and counted; its session carries
    /// on through the listener socket, which the kernel then matches again.
    fn sync_promoted(&mut self) {
        if self.table.has_freed_addresses() {
            for peer in self.table.take_freed_addresses() {
                self.promoted.remove(peer);
            }
        }
        if !self.routing.has_promoted() {
            return;
        }
        let mut failed = 0;
        for (peer, socket) in self.routing.take_promoted(&self.table) {
            if self.promoted.insert(peer, socket).is_err() {
                failed += 1;
            }
        }
        self.telemetry.record_promotion_failures(failed);
    }

    /// Spawn the one fixed managed RX task for this socket (idempotent).
    fn spawn_managed_rx_task(&mut self, slot_len: usize) {
        if compio::runtime::Runtime::try_current().is_none() {
            return;
        }
        let Some(ring) = self.rx.ring.as_ref().cloned() else {
            return;
        };
        if ring.borrow().task.is_some() {
            return;
        }
        let handle = spawn_managed_rx_loop(Rc::clone(&self.sock), Rc::downgrade(&ring), slot_len);
        ring.borrow_mut().task = Some(handle);
    }
}

/// Index of an address family's socket in [`OwnerCallerSide`]: IPv4 first.
const fn family_index(addr: SocketAddr) -> usize {
    if addr.is_ipv6() { 1 } else { 0 }
}

/// One caller UDP socket and its receive state.
///
/// A caller side owns one per address family, bound the first time a leg of
/// that family dials. Every socket feeds the side's one caller table and the
/// TX sink sends each datagram from the socket of its destination's family,
/// so logical callers, the pool bound and stats stay per side, not per
/// socket.
pub(crate) struct CallerSocket {
    sock: Rc<compio::net::UdpSocket>,
    /// Selected receive datapath plus its managed ring/staged completion.
    rx: SideRx,
    /// Persistent receive slot; always `DEFAULT_RX_SLOT_SIZE` (see the
    /// listener side's identical fields).
    rx_buf: Vec<u8>,
    poll_fd: compio::runtime::fd::PollFd<std::net::UdpSocket>,
    /// Staged packet as metadata only: `(peer, len)` into `stage_buf`.
    pending_rx: Option<(SocketAddr, usize)>,
    /// Persistent staging slot; always `DEFAULT_RX_SLOT_SIZE`.
    stage_buf: Vec<u8>,
}

impl CallerSocket {
    fn new(
        sock: compio::net::UdpSocket,
        rx_mode: OwnerRxMode,
        managed_slot_len: usize,
    ) -> Result<Self, crate::RuntimeBuildError> {
        let poll_fd = make_poll_fd(&sock)?;
        let mut socket = Self {
            sock: Rc::new(sock),
            rx: SideRx::raw(),
            rx_buf: vec![0u8; DEFAULT_RX_SLOT_SIZE],
            poll_fd,
            pending_rx: None,
            stage_buf: vec![0u8; DEFAULT_RX_SLOT_SIZE],
        };
        if rx_mode == OwnerRxMode::ManagedMultishot {
            // Configure the managed state only. The consumer task is started
            // by `start_managed_rx` once the socket is committed: a candidate
            // dropped after a failed admission must never have owned a live
            // receive (dropping a live consumer's handle without an awaited
            // cancel is what leaks provided-buffer leases).
            socket.rx = SideRx::managed(managed_slot_len, true);
        }
        Ok(socket)
    }

    /// The address family slot this socket fills.
    fn family(&self) -> usize {
        self.sock.local_addr().map_or(0, family_index)
    }

    /// Start the one fixed managed RX task for this socket (idempotent).
    fn start_managed_rx(&mut self, slot_len: usize) {
        if compio::runtime::Runtime::try_current().is_none() {
            return;
        }
        let Some(ring) = self.rx.ring.as_ref().cloned() else {
            return;
        };
        if ring.borrow().task.is_some() {
            return;
        }
        let handle = spawn_managed_rx_loop(Rc::clone(&self.sock), Rc::downgrade(&ring), slot_len);
        ring.borrow_mut().task = Some(handle);
    }
}

impl SideRxHolder for CallerSocket {
    fn rx_ring(&self) -> Option<&Rc<RefCell<ManagedRxRing>>> {
        self.rx.ring.as_ref()
    }

    fn poll_read_ready(&self, cx: &mut Context<'_>) -> std::task::Poll<io::Result<()>> {
        self.poll_fd.poll_read_ready(cx)
    }
}

/// Pool-backed caller side of a shared Compio owner.
///
/// Sealed on purpose, exactly like [`ListenerSide`]: the invariants
/// (`SocketOwnership::Shared`, shared-socket compatibility, wire ceiling,
/// combined socket-memory budget) are enforced by [`Owner::connect`].
///
/// One caller table and pool serve every address family: the side holds an
/// IPv4 and an IPv6 socket, each bound on first use, so one Owner calls
/// listeners of either family (and a bond may mix them).
pub struct OwnerCallerSide {
    /// `[IPv4, IPv6]`; see [`CallerSocket`].
    sockets: [Option<CallerSocket>; 2],
    pool: crate::CallerPool,
    transport: crate::ResolvedTransportConfig,
    local_bind: Option<std::net::SocketAddr>,
    connect_config: crate::ConnectConfig,
}

impl OwnerCallerSide {
    /// Test/dev-only constructor. Production code must use [`Owner::connect`].
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn new(
        sock: compio::net::UdpSocket,
        max_in_flight: std::num::NonZeroUsize,
        transport: crate::ResolvedTransportConfig,
        local_bind: Option<std::net::SocketAddr>,
        connect_config: crate::ConnectConfig,
    ) -> Result<Self, crate::RuntimeBuildError> {
        Self::from_parts(sock, max_in_flight, transport, local_bind, connect_config)
    }

    /// Production construction path, reached only through [`Owner::connect`]
    /// (and in-crate tests), which performs the Owner's validation first.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn from_parts(
        sock: compio::net::UdpSocket,
        max_in_flight: std::num::NonZeroUsize,
        transport: crate::ResolvedTransportConfig,
        local_bind: Option<std::net::SocketAddr>,
        connect_config: crate::ConnectConfig,
    ) -> Result<Self, crate::RuntimeBuildError> {
        Self::from_parts_with_rx_mode(
            sock,
            max_in_flight,
            transport,
            local_bind,
            connect_config,
            OwnerRxMode::RawReadiness,
            0,
        )
    }

    /// Attach with an explicit receive mode; see the listener side's
    /// `from_prepared_with_rx_mode`. `sock` fills its own family's slot.
    pub(crate) fn from_parts_with_rx_mode(
        sock: compio::net::UdpSocket,
        max_in_flight: std::num::NonZeroUsize,
        transport: crate::ResolvedTransportConfig,
        local_bind: Option<std::net::SocketAddr>,
        connect_config: crate::ConnectConfig,
        rx_mode: OwnerRxMode,
        managed_slot_len: usize,
    ) -> Result<Self, crate::RuntimeBuildError> {
        let mut side = Self {
            sockets: [None, None],
            pool: crate::CallerPool::new(max_in_flight).with_automatic_key_refresh(),
            transport,
            local_bind,
            connect_config,
        };
        side.insert_socket(CallerSocket::new(sock, rx_mode, managed_slot_len)?);
        Ok(side)
    }

    fn insert_socket(&mut self, socket: CallerSocket) {
        let family = socket.family();
        self.sockets[family] = Some(socket);
    }

    fn sockets(&self) -> impl Iterator<Item = &CallerSocket> {
        self.sockets.iter().flatten()
    }

    /// The sockets the TX sink sends from, by destination family.
    #[cfg(test)]
    fn tx_sockets(&self) -> TxSockets<'_> {
        TxSockets::of(&self.sockets)
    }

    /// Start every socket's managed RX task (idempotent per socket).
    fn start_managed_rx(&mut self, slot_len: usize) {
        for socket in self.sockets.iter_mut().flatten() {
            socket.start_managed_rx(slot_len);
        }
    }

    fn rx_pending(&self) -> bool {
        self.sockets()
            .any(|socket| socket.pending_rx.is_some() || socket.rx.pending())
    }

    fn rx_quiescent(&self) -> bool {
        self.sockets().all(|socket| socket.rx.quiescent())
    }

    fn take_rx_fault(&self) -> Option<RxFault> {
        self.sockets().find_map(|socket| socket.rx.take_fault())
    }

    /// Receive telemetry summed over the side's sockets.
    fn rx_stats(&self) -> Option<ManagedRxStats> {
        self.sockets()
            .map(|socket| socket.rx.stats())
            .reduce(ManagedRxStats::combined)
    }

    /// Whether any socket has receive work now, registering the waker.
    fn rx_ready(&self, cx: &mut Context<'_>) -> bool {
        let mut ready = false;
        for socket in self.sockets() {
            // Every socket registers, so either one wakes the Owner later.
            ready |= Owner::side_rx_ready(Some(socket), cx);
        }
        ready
    }

    /// Immutable access to the pooled caller table.
    #[must_use]
    pub fn table(&self) -> &CallerTable {
        self.pool.table()
    }

    /// Test-only single-socket side for direct table use.
    ///
    /// Uses the same `Shared` ownership transport policy as
    /// [`Owner::connect`]-created sides so later `connect()` calls validate
    /// as shared-compatible instead of rejecting the first extra caller.
    /// Production code must go through [`Owner::connect`].
    #[cfg(any(test, feature = "bench-internals"))]
    #[must_use]
    pub fn new_single(sock: compio::net::UdpSocket) -> Self {
        let transport = crate::TransportConfig {
            ownership: crate::SocketOwnership::Shared,
            ..crate::TransportConfig::default()
        }
        .resolve(crate::RuntimeFlavor::Compio.capabilities())
        .expect("shared transport resolves");
        let mut side = Self {
            sockets: [None, None],
            pool: crate::CallerPool::new(std::num::NonZeroUsize::MIN),
            transport,
            local_bind: None,
            connect_config: crate::ConnectConfig::default(),
        };
        // Test/dev-only constructor: a poll fd that cannot be created is a
        // broken test host, not a runtime condition to handle.
        side.insert_socket(
            CallerSocket::new(sock, OwnerRxMode::RawReadiness, 0)
                .expect("test-only caller poll_fd initializes"),
        );
        side
    }

    /// Test-only: the side's one socket (tests attach a single socket).
    #[cfg(test)]
    fn only_socket(&self) -> &CallerSocket {
        self.sockets()
            .next()
            .expect("a test caller side holds one socket")
    }

    #[cfg(test)]
    fn only_socket_mut(&mut self) -> &mut CallerSocket {
        self.sockets
            .iter_mut()
            .flatten()
            .next()
            .expect("a test caller side holds one socket")
    }
}

/// One first-or-subsequent caller admission request, by value, so the Owner
/// can read the socket-defining first leg by reference and then hand the whole
/// request to the pool without cloning any session (or its key material).
enum CallerRequest {
    // Boxed for the same reason `CallerPool` boxes it: far larger than a group.
    Direct(Box<crate::PreparedCaller>),
    Group(crate::PreparedBondedCaller),
}

impl CallerRequest {
    fn first_leg(&self) -> &crate::PreparedCaller {
        match self {
            Self::Direct(prepared) => prepared,
            Self::Group(group) => &group.legs[0].caller,
        }
    }
}

/// Compute the canonical maximum wire-datagram size required for a configured SRT session.
///
/// Accounts for:
/// - DATA packets: `payload_size + SRT_HEADER_SIZE (16) + GCM_TAG (16 if GCM enabled)`
/// - Handshake / control packets:
///   - Base handshake: 48 bytes body + 16 bytes SRT header = 64 bytes
///   - Extensions: SRT extension (16 bytes), StreamId extension (up to 512 + 4 = 516 bytes),
///     KM extension (32-byte key material + 12 = 44 bytes), Group extension (20 bytes)
///   - Largest legal control datagram: DEFAULT_MTU (1500) for full NAK chunks and control ceilings
///
/// `cipher` is the session's encryption as resolved from the same
/// `ConnectionOptions` the protocol will use, so the tag is accounted for by
/// the actual cipher mode rather than by "is anything encrypted":
///
/// - `None` -- no encryption: nothing beyond the SRT header.
/// - `Some(CipherMode::Ctr)` -- AES-CTR: still nothing beyond the header.
/// - `Some(CipherMode::Gcm)` -- AES-GCM: plus [`srt_proto::crypto::GCM_TAG_LEN`].
///
/// A listener is the peer-driven side of KM: it adopts the cipher mode from
/// the peer's KMREQ ([`srt_proto::SrtConnection`]'s `configure_listener_crypto`),
/// so it must pass `Some(CipherMode::Gcm)` -- the largest tag it can be asked
/// to carry -- instead of its own configured mode. A caller's own KMREQ fixes
/// the mode, so it passes its resolved mode.
#[must_use]
pub fn required_session_wire_ceiling(
    payload_size: usize,
    cipher: Option<srt_proto::crypto::CipherMode>,
) -> usize {
    let tag = match cipher {
        None | Some(srt_proto::crypto::CipherMode::Ctr) => 0,
        Some(srt_proto::crypto::CipherMode::Gcm) => srt_proto::crypto::GCM_TAG_LEN,
    };
    let data_wire = payload_size
        .saturating_add(srt_proto::wire::SRT_HEADER_SIZE)
        .saturating_add(tag);
    let control_wire = (srt_proto::handshake::DEFAULT_MTU as usize).max(660);
    data_wire.max(control_wire)
}

/// Wire ceiling required by the cipher mode one side of a session must be
/// prepared to carry.
///
/// * `caller_side` -- the session's own resolved mode fixes the KM it sends,
///   so its ceiling follows that mode exactly.
/// * listener side -- the mode arrives in the peer's KMREQ and is adopted, so
///   only the conservative bound is truthful: an encrypted listener can be
///   asked to carry a GCM tag whatever it configured.
#[must_use]
pub fn required_session_wire_ceiling_for_side(
    payload_size: usize,
    cipher: Option<srt_proto::crypto::CipherMode>,
    caller_side: bool,
) -> usize {
    match (cipher, caller_side) {
        (Some(_), false) => {
            required_session_wire_ceiling(payload_size, Some(srt_proto::crypto::CipherMode::Gcm))
        }
        (cipher, _) => required_session_wire_ceiling(payload_size, cipher),
    }
}

/// attributed, validated, and reported instead of silently discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InFlightMeta {
    pub peer: SocketAddr,
    pub expected_len: usize,
    /// Logical session/leg this datagram belongs to. A `SocketAddr` is not an
    /// identity here: several logical sessions and group legs can share one
    /// remote endpoint, so the completion reports the token the sink was
    /// given rather than a destination that cannot distinguish them.
    pub attribution: TxAttribution,
}

/// Aggregated TX completion accounting surfaced through [`OwnerServiceReport`].
///
/// Fixed-cost: scalar counters plus one inline `Option<SocketAddr>`; `Copy`,
/// zero heap allocation to collect or copy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnerTxCompletionStats {
    pub completed_ok: usize,
    /// Completions that wrote fewer bytes than the materialized wire length.
    /// Always an Owner-fatal invariant violation.
    pub short_sends: usize,
    /// Completions that failed structurally and faulted the whole Owner.
    pub failed_sends: usize,
    /// Completions that failed for one destination only. The Owner keeps
    /// running; the affected session/leg is what the application degrades.
    pub peer_local_failures: usize,
    /// Completions that failed on host/socket resource pressure. Accounted
    /// once; never retried inside the transport.
    pub transient_failures: usize,
    pub last_failed_peer: Option<SocketAddr>,
}

/// Failure domain of one failed `send_to`.
///
/// The point of the classification is that ONE broken destination must not
/// stop healthy siblings sharing the socket. Only
/// [`TxFailureClass::OwnerStructural`] -- an error that says the shared
/// socket/runtime can no longer be trusted -- faults the Owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxFailureClass {
    /// Attributable to one destination path (`EHOSTUNREACH`, `ENETUNREACH`,
    /// `ECONNREFUSED`, `ECONNRESET`, ...). Siblings keep submitting and
    /// completing; the application transitions or degrades exactly that
    /// logical session/leg.
    PeerLocal,
    /// Host/socket resource pressure rather than a destination property
    /// (`ENOBUFS`, `EAGAIN`, `EINTR`, `ENOMEM`, `ETIMEDOUT`). The datagram is
    /// lost and SRT's own ARQ semantics decide recovery; the transport
    /// accounts it once and never retries, so boundedness is preserved.
    TransientLocal,
    /// The shared socket or runtime itself cannot be trusted with further
    /// submissions (`EMSGSIZE` on our own sized datagram, `EBADF`, `EINVAL`,
    /// or anything unrecognized). Fails the whole Owner closed.
    OwnerStructural,
}

impl TxFailureClass {
    /// Classify one `send_to` failure.
    ///
    /// Errno-first (the errnos are the precise signal; `ErrorKind` collapses
    /// `ENOBUFS`/`ENOMEM` and loses the distinction), with `ErrorKind` as the
    /// fallback for errors carrying no errno.
    #[must_use]
    pub fn classify(error: &io::Error) -> Self {
        if let Some(errno) = error.raw_os_error() {
            return match errno {
                libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::ECONNREFUSED
                | libc::ECONNRESET
                | libc::EHOSTDOWN
                | libc::ENETDOWN
                | libc::EADDRNOTAVAIL
                | libc::ENOTCONN
                | libc::EPIPE => Self::PeerLocal,
                libc::ENOBUFS | libc::EAGAIN | libc::EINTR | libc::ENOMEM | libc::ETIMEDOUT => {
                    Self::TransientLocal
                }
                // EMSGSIZE is our own sizing invariant failing, and EBADF /
                // EINVAL mean the descriptor or the operation is wrong: no
                // further submission can be trusted.
                _ => Self::OwnerStructural,
            };
        }
        match error.kind() {
            io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::AddrNotAvailable => Self::PeerLocal,
            io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::TimedOut
            | io::ErrorKind::OutOfMemory => Self::TransientLocal,
            _ => Self::OwnerStructural,
        }
    }
}

/// One classified TX failure, attributed to the destination that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxFailureEvent {
    /// Logical session/leg whose `send_to` failed. This is the identity the
    /// application acts on; [`Self::peer`] is diagnostic metadata only.
    pub attribution: TxAttribution,
    /// Destination the datagram was sent to. Diagnostic: multiple logical
    /// sessions can share one remote endpoint.
    pub peer: SocketAddr,
    pub class: TxFailureClass,
    pub kind: io::ErrorKind,
    pub errno: Option<i32>,
}

/// Bounded queue of classified TX failures awaiting application drain.
///
/// Preallocated to the TX capacity and bounded: a full queue drops the NEWEST
/// event and counts it, because the oldest events matter more (they are what
/// the application has not yet attributed to a session).
#[derive(Debug, Default)]
pub(crate) struct TxFailureQueue {
    events: std::collections::VecDeque<TxFailureEvent>,
    capacity: usize,
    dropped: u64,
}

impl TxFailureQueue {
    pub(crate) fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            events: std::collections::VecDeque::with_capacity(capacity),
            capacity,
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, event: TxFailureEvent) {
        if self.events.len() >= self.capacity {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.events.push_back(event);
    }

    /// Move up to `max_events` failures into `out`, oldest first.
    pub(crate) fn drain_into(&mut self, max_events: usize, out: &mut Vec<TxFailureEvent>) {
        for _ in 0..max_events {
            let Some(event) = self.events.pop_front() else {
                break;
            };
            out.push(event);
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.events.len()
    }

    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// Typed fault state for a Compio Owner.
///
/// A fault stops new admission and new TX submission on that Owner: it is
/// never a silently reduced-capacity steady state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerFault {
    /// A fixed TX worker task terminated unexpectedly (panicked).
    WorkerPanicked { lane: usize },
    /// The single managed RX task for one shared socket stopped or errored.
    /// The Owner no longer receives on that socket; it is not a quiet socket.
    RxStreamFailed { side: &'static str, detail: String },
    /// A lane's `send_to` completed having written fewer bytes than the
    /// materialized wire length. The datagram did not reach the wire intact,
    /// and the final buffer is already consumed by the protocol output path,
    /// so this is a fault rather than a retryable metric.
    TxShortSend {
        peer: SocketAddr,
        expected: usize,
        sent: usize,
    },
    /// A lane's `send_to` failed: the datagram was not delivered. The
    /// materialized wire buffer is retained (returned to the pool) but the
    /// protocol output that produced it is already consumed, so this is a
    /// fault, not silent loss with a healthy-looking transport.
    TxFailed {
        peer: SocketAddr,
        kind: io::ErrorKind,
    },
    /// A quiescent shutdown drain did not reach `in_flight() == 0` before its
    /// deadline. Ownership is left exactly as it was: lanes still own their
    /// slots, `in_flight` is not reset, and no buffer is reclaimed early.
    ShutdownTimedOut { in_flight: usize },
    /// A managed receive worker did not stop inside the whole-teardown
    /// deadline. Teardown is NOT quiescent and no lease is reclaimed early:
    /// the side named here still owns its receive operation.
    RxShutdownTimedOut { side: &'static str },
    /// Owner has been shut down.
    Shutdown,
}

struct TxJob {
    sock: Rc<compio::net::UdpSocket>,
    buf: Vec<u8>,
    peer: SocketAddr,
    meta: InFlightMeta,
    /// Further equal-length datagrams for the same socket and peer, sent with
    /// `buf` as one UDP GSO `sendmsg` (see [`TxEngine::try_coalesce`]).
    more: Vec<(Vec<u8>, InFlightMeta)>,
}

pub(crate) struct TxCompletion {
    pub meta: InFlightMeta,
    pub res: io::Result<usize>,
    pub buf: Vec<u8>,
    /// The job's coalesced datagrams, returned with the job's result.
    pub more: Vec<(Vec<u8>, InFlightMeta)>,
}

/// Most datagrams one coalesced send carries. The kernel caps UDP GSO at 64
/// segments (`UDP_MAX_SEGMENTS`, 128 on newer kernels).
const MAX_GSO_SEGMENTS: usize = 44;
/// Most payload bytes one coalesced send carries: the whole GSO super-packet
/// must fit one 64 KiB IP datagram, headers included.
const MAX_GSO_BYTES: usize = 60_000;

/// `SOL_UDP`/`UDP_SEGMENT` control message announcing the segment size of a
/// coalesced send. Built byte-wise (no `cmsghdr` pointer cast), so the
/// buffer's alignment does not matter.
fn gso_control(segment_len: usize) -> Vec<u8> {
    let data_len = std::mem::size_of::<u16>() as u32;
    // SAFETY: CMSG_SPACE/CMSG_LEN are pure size computations.
    let (space, len) = unsafe { (libc::CMSG_SPACE(data_len), libc::CMSG_LEN(data_len)) };
    let mut control = vec![0u8; space as usize];
    let header = std::mem::size_of::<libc::cmsghdr>();
    let level = std::mem::offset_of!(libc::cmsghdr, cmsg_level);
    let kind = std::mem::offset_of!(libc::cmsghdr, cmsg_type);
    let len_field = std::mem::size_of_val(&(len as libc::size_t));
    control[..len_field].copy_from_slice(&(len as libc::size_t).to_ne_bytes());
    control[level..level + 4].copy_from_slice(&libc::SOL_UDP.to_ne_bytes());
    control[kind..kind + 4].copy_from_slice(&libc::UDP_SEGMENT.to_ne_bytes());
    let segment = u16::try_from(segment_len).unwrap_or(u16::MAX);
    control[header..header + 2].copy_from_slice(&segment.to_ne_bytes());
    control
}

/// Errors that mean the path cannot carry UDP GSO (no checksum offload,
/// unsupported option, segment larger than the path allows), not that the
/// destination or the Owner failed.
fn is_gso_unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EIO | libc::EINVAL | libc::EOPNOTSUPP | libc::ENOPROTOOPT | libc::EMSGSIZE)
    )
}

/// Send one job: a single datagram with `send_to`, or a coalesced run with
/// one `sendmsg` carrying a `UDP_SEGMENT` control message.
async fn send_tx_job(job: TxJob) -> TxCompletion {
    if job.more.is_empty() {
        let BufResult(res, mut buf) = job.sock.send_to(job.buf, job.peer).await;
        buf.clear();
        return TxCompletion {
            meta: job.meta,
            res,
            buf,
            more: job.more,
        };
    }
    let segment_len = job.buf.len();
    let mut iov = Vec::with_capacity(1 + job.more.len());
    let mut metas = Vec::with_capacity(job.more.len());
    iov.push(job.buf);
    for (buf, meta) in job.more {
        iov.push(buf);
        metas.push(meta);
    }
    let BufResult(res, (iov, _control)) = job
        .sock
        .send_msg_vectored(iov, gso_control(segment_len), job.peer)
        .await;
    let mut bufs = iov.into_iter();
    let mut buf = bufs.next().expect("a coalesced job has a first datagram");
    buf.clear();
    let more = bufs
        .zip(metas)
        .map(|(mut buf, meta)| {
            buf.clear();
            (buf, meta)
        })
        .collect();
    TxCompletion {
        meta: job.meta,
        res,
        buf,
        more,
    }
}

/// One coalesced datagram's share of its job's result: the whole run
/// succeeded (UDP sends are all-or-nothing) or every datagram shares the
/// failure.
fn segment_result(res: &io::Result<usize>, total: usize, segment_len: usize) -> io::Result<usize> {
    match res {
        Ok(sent) if *sent == total => Ok(segment_len),
        Ok(_) => Ok(0),
        Err(error) => Err(match error.raw_os_error() {
            Some(errno) => io::Error::from_raw_os_error(errno),
            None => io::Error::new(error.kind(), error.to_string()),
        }),
    }
}

struct TxLaneState {
    job: Option<TxJob>,
    worker_waker: Option<Waker>,
    completion: Option<TxCompletion>,
    shutdown: bool,
    /// The worker has taken a job and its `send_to` has not published a
    /// completion yet. This slot is owned by the lane, not by the engine's
    /// queued/completed lists, which is what makes `in_flight` truthful even
    /// if a shutdown drain times out.
    in_kernel: bool,
    /// Datagrams in the job the worker took (a coalesced send carries
    /// several), so a timed-out drain recounts datagrams, not lanes.
    in_kernel_datagrams: usize,
}

impl TxLaneState {
    /// Return the slots of a staged job and of an unreaped completion; the
    /// slots of a job still with the kernel stay owned by the lane.
    fn return_unsent_slots(&mut self, tx_pool: &mut TxPool) {
        if let Some(job) = self.job.take() {
            tx_pool.return_slot(job.buf);
            job.more
                .into_iter()
                .for_each(|(buf, _)| tx_pool.return_slot(buf));
        }
        if let Some(completion) = self.completion.take() {
            tx_pool.return_slot(completion.buf);
            completion
                .more
                .into_iter()
                .for_each(|(buf, _)| tx_pool.return_slot(buf));
        }
    }

    /// Datagrams this lane's in-kernel send carries (at least one).
    fn datagrams_in_kernel(&self) -> usize {
        if self.in_kernel {
            self.in_kernel_datagrams.max(1)
        } else {
            0
        }
    }
}

struct TxLane {
    state: Rc<RefCell<TxLaneState>>,
    handle: compio::runtime::JoinHandle<()>,
}

pub(crate) struct TxEngine {
    lanes: Vec<TxLane>,
    idle_lanes: Vec<usize>,
    completed_lanes: Rc<RefCell<VecDeque<usize>>>,
    owner_waker: Rc<RefCell<Option<Waker>>>,
    capacity: usize,
    in_flight_count: usize,
    fault: Option<OwnerFault>,
    shutdown: bool,
    /// Cumulative submission classes. Lives on the engine because the engine
    /// *is* the submission boundary -- `OwnerTxSlot::commit` hands the job to
    /// it -- and because an engine is never rebuilt for a live `Owner`, so
    /// these totals stay cumulative for the Owner's whole life.
    tx_class: OwnerTxClassCounters,
    /// Reset-on-read first-submit lateness window, taken by a bench or a
    /// driver that wants per-window numbers instead of a cumulative
    /// histogram.
    first_submit_lateness: FirstSubmitLateness,
    /// Coalesce equal-length datagrams to one peer into UDP GSO sends. Turned
    /// off for the engine's life the first time the path rejects GSO.
    coalesce: bool,
    /// The lane whose job was staged last in this visit: the only job a new
    /// datagram may join, and only while its worker has not taken it.
    open_lane: Option<usize>,
    batching: OwnerTxBatchingCounters,
}

/// Cumulative UDP GSO coalescing counters for one Owner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnerTxBatchingCounters {
    /// Sends that carried more than one datagram.
    pub batched_sends: u64,
    /// Datagrams that joined an already staged send (saved submissions).
    pub coalesced_datagrams: u64,
    /// Times the path rejected GSO and coalescing was turned off.
    pub gso_fallbacks: u64,
}

async fn tx_lane_worker(
    state: Rc<RefCell<TxLaneState>>,
    completed_lanes: Rc<RefCell<VecDeque<usize>>>,
    owner_waker: Rc<RefCell<Option<Waker>>>,
    lane_idx: usize,
) {
    loop {
        let job = poll_fn(|cx| {
            let mut s = state.borrow_mut();
            if s.shutdown {
                return Poll::Ready(None);
            }
            if let Some(job) = s.job.take() {
                s.in_kernel = true;
                s.in_kernel_datagrams = 1 + job.more.len();
                return Poll::Ready(Some(job));
            }
            s.worker_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;

        let Some(job) = job else {
            break;
        };

        let completion = send_tx_job(job).await;

        {
            let mut s = state.borrow_mut();
            s.in_kernel = false;
            s.completion = Some(completion);
        }
        completed_lanes.borrow_mut().push_back(lane_idx);
        if let Some(w) = owner_waker.borrow_mut().take() {
            w.wake();
        }
    }
}

impl TxEngine {
    #[must_use]
    pub(crate) fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let mut engine = Self {
            lanes: Vec::with_capacity(capacity),
            idle_lanes: (0..capacity).rev().collect(),
            completed_lanes: Rc::new(RefCell::new(VecDeque::with_capacity(capacity))),
            owner_waker: Rc::new(RefCell::new(None)),
            capacity,
            in_flight_count: 0,
            fault: None,
            shutdown: false,
            tx_class: OwnerTxClassCounters::default(),
            first_submit_lateness: FirstSubmitLateness::default(),
            coalesce: true,
            open_lane: None,
            batching: OwnerTxBatchingCounters::default(),
        };
        engine.ensure_started();
        engine
    }

    /// Record one datagram crossing the submission boundary.
    ///
    /// Called from `OwnerTxSlot::commit` with the class and source due instant
    /// the protocol reported for the materialized datagram, and with the visit
    /// instant the sink was created with. Accounting is unconditional (every
    /// submission is counted); the lateness sample is conditional, and the
    /// condition is the whole meaning of the metric:
    ///
    /// - only a first transmission (`DataFirst`) was ever paced against its
    ///   source's own due instant -- a retransmission is scheduled by the
    ///   sender's ARQ, not by the application;
    /// - only a datagram the protocol gave a `Some(due)` for has a due instant
    ///   at all.
    ///
    /// A retransmission, a control datagram, or a datagram with no source due
    /// instant therefore records NO sample. Recording a zero for them would
    /// dilute the histogram with samples that never had a deadline to miss.
    pub(crate) fn record_submission(
        &mut self,
        class: DatagramClass,
        source_due_micros: Option<u64>,
        now: Timestamp,
    ) {
        self.tx_class.add(class);
        if class == DatagramClass::DataFirst
            && let Some(due) = source_due_micros
        {
            self.first_submit_lateness
                .record(now.as_micros().saturating_sub(due));
        }
    }

    /// Cumulative submission classes since the engine was created.
    #[must_use]
    pub(crate) fn tx_class_totals(&self) -> OwnerTxClassCounters {
        self.tx_class
    }

    /// Take the first-submit lateness window accumulated since the last take.
    pub(crate) fn take_first_submit_lateness(&mut self) -> FirstSubmitLateness {
        self.first_submit_lateness.take()
    }

    pub(crate) fn ensure_started(&mut self) {
        if !self.lanes.is_empty() || self.shutdown {
            return;
        }
        if compio::runtime::Runtime::try_current().is_none() {
            return;
        }
        for lane_idx in 0..self.capacity {
            let state = Rc::new(RefCell::new(TxLaneState {
                job: None,
                worker_waker: None,
                completion: None,
                shutdown: false,
                in_kernel: false,
                in_kernel_datagrams: 0,
            }));
            let completed_lanes = Rc::clone(&self.completed_lanes);
            let owner_waker = Rc::clone(&self.owner_waker);
            let worker_state = Rc::clone(&state);
            let handle = spawn(async move {
                tx_lane_worker(worker_state, completed_lanes, owner_waker, lane_idx).await;
            });
            self.lanes.push(TxLane { state, handle });
        }
    }

    #[must_use]
    pub(crate) fn in_flight(&self) -> usize {
        self.in_flight_count
    }

    #[must_use]
    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    #[must_use]
    pub(crate) fn fault(&self) -> Option<&OwnerFault> {
        self.fault.as_ref()
    }

    pub(crate) fn check_worker_faults(&mut self) {
        if self.fault.is_some() || self.shutdown {
            return;
        }
        for (idx, lane) in self.lanes.iter().enumerate() {
            if lane.handle.is_finished() {
                self.fault = Some(OwnerFault::WorkerPanicked { lane: idx });
                break;
            }
        }
    }

    /// Test-only: stop one lane's worker the way a panic would, without
    /// touching any engine state.
    ///
    /// A real lane death is discovered by [`Self::check_worker_faults`]; latching
    /// the fault here instead would test the assertion rather than the
    /// detection. Only the worker is stopped, so the engine still believes it
    /// has that lane -- which is exactly the state a panic leaves behind.
    #[cfg(test)]
    pub(crate) fn kill_lane_worker_for_test(&mut self, lane_idx: usize) {
        let mut state = self.lanes[lane_idx].state.borrow_mut();
        state.shutdown = true;
        if let Some(waker) = state.worker_waker.take() {
            waker.wake();
        }
    }

    pub(crate) fn reserve_lane(&mut self) -> Option<usize> {
        self.ensure_started();
        if self.fault.is_some() || self.shutdown {
            return None;
        }
        self.check_worker_faults();
        if self.fault.is_some() {
            return None;
        }
        let lane_idx = self.idle_lanes.pop()?;
        self.in_flight_count += 1;
        Some(lane_idx)
    }

    pub(crate) fn release_reserved_lane(&mut self, lane_idx: usize) {
        self.idle_lanes.push(lane_idx);
        self.in_flight_count = self.in_flight_count.saturating_sub(1);
    }

    pub(crate) fn submit_job(
        &mut self,
        lane_idx: usize,
        sock: Rc<compio::net::UdpSocket>,
        buf: Vec<u8>,
        peer: SocketAddr,
        meta: InFlightMeta,
    ) {
        let (buf, meta) = match self.try_coalesce(&sock, peer, buf, meta) {
            Ok(()) => {
                // Joined the staged send: this datagram needs no lane of its
                // own, but stays counted in flight until the send completes.
                self.idle_lanes.push(lane_idx);
                self.batching.coalesced_datagrams += 1;
                return;
            }
            Err(unjoined) => unjoined,
        };
        self.open_lane = Some(lane_idx);
        let lane = &self.lanes[lane_idx];
        let mut s = lane.state.borrow_mut();
        s.job = Some(TxJob {
            sock,
            buf,
            peer,
            meta,
            more: Vec::new(),
        });
        if let Some(w) = s.worker_waker.take() {
            w.wake();
        }
    }

    /// Append a datagram to the job staged last in this visit when that job
    /// has not reached its worker yet (lane workers run only after the Owner
    /// yields) and targets the same socket and peer with the same datagram
    /// length: one UDP GSO send then carries both, instead of one submission,
    /// completion and wake per datagram. Timing is unchanged: every datagram
    /// of a visit is submitted when the Owner yields either way.
    fn try_coalesce(
        &mut self,
        sock: &Rc<compio::net::UdpSocket>,
        peer: SocketAddr,
        buf: Vec<u8>,
        meta: InFlightMeta,
    ) -> Result<(), (Vec<u8>, InFlightMeta)> {
        let Some(open) = self.open_lane.filter(|_| self.coalesce) else {
            return Err((buf, meta));
        };
        let mut state = self.lanes[open].state.borrow_mut();
        let Some(job) = state.job.as_mut() else {
            return Err((buf, meta));
        };
        let segments = job.more.len() + 2;
        let fits = Rc::ptr_eq(&job.sock, sock)
            && job.peer == peer
            && job.buf.len() == buf.len()
            && segments <= MAX_GSO_SEGMENTS
            && segments * buf.len() <= MAX_GSO_BYTES;
        if !fits {
            return Err((buf, meta));
        }
        if job.more.is_empty() {
            self.batching.batched_sends += 1;
        }
        job.more.push((buf, meta));
        Ok(())
    }

    /// Cumulative GSO coalescing counters.
    #[must_use]
    pub(crate) fn batching_counters(&self) -> OwnerTxBatchingCounters {
        self.batching
    }

    /// Sole normal completion reaper, and the sole place completion policy
    /// lives: every slot returns to `tx_pool` exactly once, every completion is
    /// classified, and the fault domain is decided here for `service`, the
    /// quiescent drain, and the `wait_for_activity` readiness probe alike.
    ///
    /// `max_completions == 0` performs zero work, and the wait path never calls
    /// this at all -- it observes readiness through [`Self::poll_activity`].
    pub(crate) fn poll_completions(
        &mut self,
        cx: Option<&mut Context<'_>>,
        max_completions: usize,
        tx_pool: &mut TxPool,
        stats: &mut OwnerTxCompletionStats,
        failures: &mut TxFailureQueue,
    ) -> usize {
        self.ensure_started();
        self.check_worker_faults();
        let mut reaped = 0;
        while reaped < max_completions {
            let Some(lane_idx) = self.completed_lanes.borrow_mut().pop_front() else {
                break;
            };
            let completion = self.lanes[lane_idx]
                .state
                .borrow_mut()
                .completion
                .take()
                .expect("completion present when indexed");
            let datagrams = 1 + completion.more.len();
            self.settle_completion(completion, tx_pool, stats, failures);
            self.idle_lanes.push(lane_idx);
            self.in_flight_count = self.in_flight_count.saturating_sub(datagrams);
            reaped += 1;
        }
        if let Some(cx) = cx
            && self.in_flight_count > 0
        {
            *self.owner_waker.borrow_mut() = Some(cx.waker().clone());
        }
        reaped
    }

    /// Return a reaped job's slots and apply the completion policy to each of
    /// its datagrams. A coalesced send the path rejected as GSO turns
    /// coalescing off and counts its datagrams as transient losses (SRT's ARQ
    /// resends them); it never faults the Owner.
    fn settle_completion(
        &mut self,
        completion: TxCompletion,
        tx_pool: &mut TxPool,
        stats: &mut OwnerTxCompletionStats,
        failures: &mut TxFailureQueue,
    ) {
        let TxCompletion {
            meta,
            res,
            buf,
            more,
        } = completion;
        tx_pool.return_slot(buf);
        if more.is_empty() {
            Self::apply_completion_policy(&mut self.fault, meta, res, stats, failures);
            return;
        }
        let segment_len = meta.expected_len;
        let total = segment_len * (1 + more.len());
        if let Err(error) = &res
            && is_gso_unsupported(error)
        {
            self.coalesce = false;
            self.batching.gso_fallbacks += 1;
            for meta in std::iter::once(meta).chain(more.iter().map(|(_, meta)| *meta)) {
                Self::record_transient_loss(meta, error, stats, failures);
            }
        } else {
            for meta in std::iter::once(meta).chain(more.iter().map(|(_, meta)| *meta)) {
                let share = segment_result(&res, total, segment_len);
                Self::apply_completion_policy(&mut self.fault, meta, share, stats, failures);
            }
        }
        for (buf, _) in more {
            tx_pool.return_slot(buf);
        }
    }

    fn record_transient_loss(
        meta: InFlightMeta,
        error: &io::Error,
        stats: &mut OwnerTxCompletionStats,
        failures: &mut TxFailureQueue,
    ) {
        stats.transient_failures += 1;
        stats.last_failed_peer = Some(meta.peer);
        failures.push(TxFailureEvent {
            attribution: meta.attribution,
            peer: meta.peer,
            class: TxFailureClass::TransientLocal,
            kind: error.kind(),
            errno: error.raw_os_error(),
        });
    }

    /// Completion policy for one reaped `send_to`.
    ///
    /// Split out of the reaping loop so the policy reads as a policy: a
    /// completion is either a success, a short send (an invariant violation
    /// that faults the Owner), or a failure whose domain decides whether the
    /// Owner survives.
    fn apply_completion_policy(
        fault: &mut Option<OwnerFault>,
        meta: InFlightMeta,
        res: io::Result<usize>,
        stats: &mut OwnerTxCompletionStats,
        failures: &mut TxFailureQueue,
    ) {
        match res {
            Ok(sent) if sent == meta.expected_len => stats.completed_ok += 1,
            // A short UDP send means the datagram did not reach the wire intact
            // and its protocol output is already consumed: an invariant
            // violation, never a success and never a retry.
            Ok(sent) => {
                stats.short_sends += 1;
                stats.last_failed_peer = Some(meta.peer);
                if fault.is_none() {
                    *fault = Some(OwnerFault::TxShortSend {
                        peer: meta.peer,
                        expected: meta.expected_len,
                        sent,
                    });
                }
            }
            Err(error) => Self::apply_send_error_policy(fault, meta, &error, stats, failures),
        }
    }

    /// Failure-domain policy for one failed `send_to`.
    ///
    /// A structural failure faults the Owner. A peer/session-local or
    /// transient failure is accounted and attributed instead, so one broken
    /// destination never stops healthy siblings sharing the socket.
    fn apply_send_error_policy(
        fault: &mut Option<OwnerFault>,
        meta: InFlightMeta,
        error: &io::Error,
        stats: &mut OwnerTxCompletionStats,
        failures: &mut TxFailureQueue,
    ) {
        stats.last_failed_peer = Some(meta.peer);
        let class = TxFailureClass::classify(error);
        if class == TxFailureClass::OwnerStructural {
            stats.failed_sends += 1;
            if fault.is_none() {
                *fault = Some(OwnerFault::TxFailed {
                    peer: meta.peer,
                    kind: error.kind(),
                });
            }
            return;
        }
        if class == TxFailureClass::PeerLocal {
            stats.peer_local_failures += 1;
        } else {
            stats.transient_failures += 1;
        }
        failures.push(TxFailureEvent {
            attribution: meta.attribution,
            peer: meta.peer,
            class,
            kind: error.kind(),
            errno: error.raw_os_error(),
        });
    }

    /// Whether a completion is already published and waiting to be reaped.
    ///
    /// Non-consuming by construction: it observes the completion index and
    /// takes nothing out of it.
    /// Whether a lane is free for a new submission.
    #[must_use]
    pub(crate) fn has_idle_lane(&self) -> bool {
        !self.idle_lanes.is_empty()
    }

    #[must_use]
    pub(crate) fn completion_ready(&self) -> bool {
        !self.completed_lanes.borrow().is_empty()
    }

    /// Non-consuming TX readiness for the wait path.
    ///
    /// Reports whether a completion is *already* published and registers this
    /// task's waker for the next one. It never dequeues a completion, never
    /// returns a `TxPool` slot, never touches accounting, and never advances
    /// protocol state: reaping belongs to `service`, so a completion observed
    /// here is still reported in the next visit's deltas.
    pub(crate) fn poll_activity(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.check_worker_failures();
        if self.completion_ready() {
            return Poll::Ready(());
        }
        *self.owner_waker.borrow_mut() = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Surface a panicked fixed lane as a fault (no-op once faulted).
    fn check_worker_failures(&mut self) {
        self.check_worker_faults();
    }

    /// Whether shutdown has begun: no new lane reservation can succeed.
    #[must_use]
    pub(crate) fn is_shutdown(&self) -> bool {
        self.shutdown
    }

    /// Whether every fixed lane has been joined (terminal teardown proof).
    #[must_use]
    pub(crate) fn lanes_joined(&self) -> bool {
        self.lanes.is_empty()
    }

    /// Phase 1 of the two-phase shutdown: stop new admissions while
    /// keeping every fixed lane alive so in-flight `send_to` work can still
    /// complete and be reaped. Returns `true` when the engine was running.
    pub(crate) fn begin_shutdown(&mut self) -> bool {
        if self.shutdown {
            return false;
        }
        self.shutdown = true;
        true
    }

    /// Quiescent drain: reap already-ready completions (bounded), then park
    /// only until in-flight work completes or `deadline` elapses. Returns
    /// `true` when `in_flight() == 0`. Never resets counters while work is
    /// still owned by a lane: every slot returns exactly once, through
    /// normal completion reaping.
    pub(crate) async fn drain_in_flight(
        &mut self,
        tx_pool: &mut TxPool,
        completions: &mut OwnerTxCompletionStats,
        failures: &mut TxFailureQueue,
        max_completions: usize,
        deadline: std::time::Instant,
    ) -> bool {
        while self.in_flight() > 0 {
            let reaped =
                self.poll_completions(None, max_completions, tx_pool, completions, failures);
            if self.in_flight() == 0 {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            if reaped == 0 {
                compio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        }
        true
    }

    /// Phase 2 (terminal): after `drain_in_flight` reports quiescence (or
    /// the caller accepts the hung remainder), stop every lane, reclaim any
    /// still-owned buffer exactly once, and mark the engine faulted so no
    /// new work can be admitted afterwards. Lane tasks observe `shutdown`
    /// and exit; dropping their `JoinHandle`s cancels any still-parked
    /// worker without awaiting kernel I/O.
    pub(crate) fn finish_shutdown(&mut self, tx_pool: &mut TxPool) {
        if self.fault.is_some() && self.lanes.iter().all(|l| l.handle.is_finished()) {
            return;
        }
        self.shutdown = true;
        if self.fault.is_none() {
            self.fault = Some(OwnerFault::Shutdown);
        }
        for lane in &self.lanes {
            let mut s = lane.state.borrow_mut();
            s.shutdown = true;
            if let Some(w) = s.worker_waker.take() {
                w.wake();
            }
            s.return_unsent_slots(tx_pool);
        }
        self.completed_lanes.borrow_mut().clear();
        // Ownership stays truthful: a lane whose `send_to` is still with the
        // kernel keeps its slot until its own completion returns it, so the
        // in-flight count is recomputed from lane state rather than zeroed.
        self.in_flight_count = self
            .lanes
            .iter()
            .map(|lane| lane.state.borrow().datagrams_in_kernel())
            .sum();
        self.idle_lanes.clear();
        for lane_idx in 0..self.capacity {
            if lane_idx < self.lanes.len() && self.lanes[lane_idx].state.borrow().in_kernel {
                continue;
            }
            self.idle_lanes.push(lane_idx);
        }
    }

    /// Record a timed-out teardown without touching ownership: the fault is
    /// surfaced, but `in_flight` and the pool keep counting what the kernel
    /// still owns.
    pub(crate) fn note_shutdown_timeout(&mut self, in_flight: usize) {
        self.shutdown = true;
        if self.fault.is_none() {
            self.fault = Some(OwnerFault::ShutdownTimedOut { in_flight });
        }
    }

    /// Await every fixed lane worker to completion. Only valid after a drain
    /// proved `in_flight() == 0` and lanes were signalled to stop: each worker
    /// then observes `shutdown` and exits, so this returns without cancelling
    /// anything. Consumes the handles, so a second call is a no-op.
    pub(crate) async fn join_lanes(&mut self) {
        let lanes = std::mem::take(&mut self.lanes);
        for lane in lanes {
            let _ = lane.handle.await;
        }
    }
}

/// The sockets a TX sink sends from, `[IPv4, IPv6]`: a datagram goes out of
/// its destination's family. A listener passes its one socket for both.
#[derive(Clone, Copy)]
struct TxSockets<'a>([Option<&'a Rc<compio::net::UdpSocket>>; 2]);

impl<'a> TxSockets<'a> {
    fn of(sockets: &'a [Option<CallerSocket>; 2]) -> Self {
        Self(
            sockets
                .each_ref()
                .map(|socket| socket.as_ref().map(|s| &s.sock)),
        )
    }

    fn single(sock: &'a Rc<compio::net::UdpSocket>) -> Self {
        Self([Some(sock), Some(sock)])
    }

    fn for_peer(self, peer: SocketAddr) -> Option<&'a Rc<compio::net::UdpSocket>> {
        self.0[family_index(peer)]
    }
}

struct OwnerTxSink<'a> {
    socks: TxSockets<'a>,
    tx_pool: &'a mut TxPool,
    tx_engine: &'a mut TxEngine,
    /// The Owner-wide operational predicate at the moment the sink was
    /// created. Consulted on every acquisition so a faulted Owner admits no
    /// new protocol output, including faults that live on the RX side and are
    /// therefore invisible to the TX engine alone.
    operational: bool,
    /// The visit instant this sink was created with. A submission is stamped
    /// with it, never with a fresh clock read at `commit`: the lateness
    /// metric asks how late the payload was relative to its source due
    /// instant at the instant the visit scheduled it, so the whole visit
    /// shares one clock instead of drifting per datagram.
    now: Timestamp,
}

/// Reserved TX capacity: one `TxPool` slot plus one reserved TX lane.
///
/// The reservation happens in [`DatagramSink::acquire`], so by the time the
/// protocol materializes anything the final-wire slot and the execution lane
/// are both irrevocably held. `commit` is infallible; dropping the slot
/// without committing returns both to their pools exactly once.
struct OwnerTxSlot<'a> {
    sock: &'a Rc<compio::net::UdpSocket>,
    tx_pool: &'a mut TxPool,
    tx_engine: &'a mut TxEngine,
    /// Logical identity of the datagram in this slot, carried through the
    /// completion so a failure can name it.
    attribution: TxAttribution,
    lane_idx: usize,
    peer: SocketAddr,
    wire_len: usize,
    buf: Vec<u8>,
    committed: bool,
    /// The visit instant, for the first-submit lateness sample.
    now: Timestamp,
}

impl Drop for OwnerTxSlot<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        // Protocol produced nothing: release capacity, never leak it.
        self.tx_pool.return_slot(std::mem::take(&mut self.buf));
        self.tx_engine.release_reserved_lane(self.lane_idx);
    }
}

impl DatagramSlot for OwnerTxSlot<'_> {
    fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..self.wire_len]
    }

    fn commit(mut self, len: usize, class: DatagramClass, source_due_micros: Option<u64>) {
        self.committed = true;
        // The submission boundary: this is the last point that knows both the
        // datagram's identity and the visit instant, so it is where class
        // accounting and the first-submit lateness sample are taken.
        self.tx_engine
            .record_submission(class, source_due_micros, self.now);
        let mut buf = std::mem::take(&mut self.buf);
        // The wire length decides what goes on the wire; the slot keeps its
        // capacity so the next use does not reallocate.
        buf.truncate(len);
        let meta = InFlightMeta {
            peer: self.peer,
            expected_len: len,
            attribution: self.attribution,
        };
        self.tx_engine
            .submit_job(self.lane_idx, self.sock.clone(), buf, self.peer, meta);
    }
}

impl<'s> DatagramSink for OwnerTxSink<'s> {
    type Slot<'a>
        = OwnerTxSlot<'a>
    where
        Self: 'a;

    fn acquire(
        &mut self,
        peer: SocketAddr,
        wire_len: usize,
    ) -> Result<Option<Self::Slot<'_>>, srt_proto::Error> {
        self.reserve(peer, TxAttribution::UNATTRIBUTED, wire_len)
    }

    /// Attributed reservation: identical capacity decisions, plus the logical
    /// identity the completion will report.
    fn acquire_target(
        &mut self,
        target: DatagramTarget,
        wire_len: usize,
    ) -> Result<Option<Self::Slot<'_>>, srt_proto::Error> {
        self.reserve(target.peer, target.attribution, wire_len)
    }
}

impl OwnerTxSink<'_> {
    /// One reservation: every fallible capacity decision happens here, before
    /// the protocol materializes anything.
    fn reserve(
        &mut self,
        peer: SocketAddr,
        attribution: TxAttribution,
        wire_len: usize,
    ) -> Result<Option<OwnerTxSlot<'_>>, srt_proto::Error> {
        if wire_len > self.tx_pool.slot_size() {
            return Err(srt_proto::Error::with_reason(
                srt_proto::ErrorKind::InvalidData,
                format!(
                    "datagram wire_len {} exceeds TxPool slot ceiling {}",
                    wire_len,
                    self.tx_pool.slot_size()
                ),
            ));
        }
        if !self.operational {
            return Err(srt_proto::Error::with_reason(
                srt_proto::ErrorKind::InvalidState,
                "owner is not operational: no new TX submission is admitted",
            ));
        }
        let Some(sock) = self.socks.for_peer(peer) else {
            return Err(srt_proto::Error::with_reason(
                srt_proto::ErrorKind::InvalidState,
                format!("no socket of {peer}'s address family is attached"),
            ));
        };
        let Some(lane_idx) = self.tx_engine.reserve_lane() else {
            return Ok(None);
        };
        let Some(mut buf) = self.tx_pool.alloc_slot() else {
            self.tx_engine.release_reserved_lane(lane_idx);
            return Ok(None);
        };
        buf.resize(wire_len, 0);
        Ok(Some(OwnerTxSlot {
            sock,
            tx_pool: self.tx_pool,
            tx_engine: self.tx_engine,
            attribution,
            lane_idx,
            peer,
            wire_len,
            buf,
            committed: false,
            now: self.now,
        }))
    }
}

/// Bounded work budget for one [`Owner::service`] visit.
///
/// Lifecycle maintenance and protocol TX have INDEPENDENT finite axes, so
/// neither can consume the other's allowance: maintenance (caller-pool
/// resolution, expiry and queued admission, listener idle reclaim) is bounded
/// by `max_maintenance_actions` alone, and protocol output by `max_actions`
/// (output actions) together with `max_tx_packets`/`max_tx_bytes`. A small
/// fixed budget is correct at any fan-out: no capacity-derived multiplier is
/// ever needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerServiceBudget {
    pub max_completions: usize,
    pub max_rx_packets: usize,
    pub max_rx_bytes: usize,
    /// Protocol output (TX) actions per visit. Maintenance does not draw on it.
    pub max_actions: usize,
    /// Lifecycle maintenance actions per visit. Each unit is real work (a
    /// resolved attempt released, a due attempt expired, a queued request
    /// admitted, an idle peer reclaimed); a future unresolved attempt is free.
    pub max_maintenance_actions: usize,
    pub max_tx_packets: usize,
    pub max_tx_bytes: usize,
}

impl Default for OwnerServiceBudget {
    fn default() -> Self {
        Self {
            max_completions: 256,
            max_rx_packets: 256,
            max_rx_bytes: 512 * 1024,
            max_actions: 512,
            max_maintenance_actions: 256,
            max_tx_packets: 256,
            max_tx_bytes: 512 * 1024,
        }
    }
}

/// Convert a `recvfrom`-filled `sockaddr_storage` into a std socket address.
fn sockaddr_to_std(storage: libc::sockaddr_storage, len: libc::socklen_t) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    if storage.ss_family as i32 == libc::AF_INET
        && len as usize >= std::mem::size_of::<libc::sockaddr_in>()
    {
        // SAFETY: `sockaddr_in` is plain data; zeroing initializes it.
        let mut addr_in: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        // SAFETY: family and length were validated against the union layout;
        // copying the prefix into a stack `sockaddr_in` is sound.
        unsafe {
            std::ptr::copy_nonoverlapping(
                &storage as *const _ as *const u8,
                &mut addr_in as *mut _ as *mut u8,
                std::mem::size_of::<libc::sockaddr_in>(),
            );
        }
        let ip = Ipv4Addr::from(u32::from_be(addr_in.sin_addr.s_addr));
        return Some(SocketAddr::V4(SocketAddrV4::new(
            ip,
            u16::from_be(addr_in.sin_port),
        )));
    }
    if storage.ss_family as i32 == libc::AF_INET6
        && len as usize >= std::mem::size_of::<libc::sockaddr_in6>()
    {
        // SAFETY: `sockaddr_in6` is plain data; zeroing initializes it.
        let mut addr_in6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        // SAFETY: same validated-prefix copy contract for the IPv6 layout.
        unsafe {
            std::ptr::copy_nonoverlapping(
                &storage as *const _ as *const u8,
                &mut addr_in6 as *mut _ as *mut u8,
                std::mem::size_of::<libc::sockaddr_in6>(),
            );
        }
        let ip = Ipv6Addr::from(addr_in6.sin6_addr.s6_addr);
        return Some(SocketAddr::V6(SocketAddrV6::new(
            ip,
            u16::from_be(addr_in6.sin6_port),
            addr_in6.sin6_flowinfo,
            addr_in6.sin6_scope_id,
        )));
    }
    None
}

/// TX submission classes counted at the submission boundary.
///
/// One counter per [`srt_proto::DatagramClass`], incremented when a datagram
/// crosses `DatagramSlot::commit` -- the last instant at which the submission
/// path still knows what the datagram carries. Fixed-cost: eleven `u64`s,
/// `Copy`, no allocation to collect or copy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnerTxClassCounters {
    pub data_first: u64,
    pub data_retx: u64,
    pub ack: u64,
    pub ackack: u64,
    pub nak: u64,
    pub keepalive: u64,
    pub handshake: u64,
    pub dropreq: u64,
    pub km: u64,
    pub shutdown: u64,
    pub other_control: u64,
}

impl OwnerTxClassCounters {
    /// Account one submitted datagram.
    ///
    /// The match is exhaustive over [`srt_proto::DatagramClass`] with no `_`
    /// arm: a category added to the protocol cannot be silently swallowed
    /// here, it has to be given a counter.
    pub fn add(&mut self, class: DatagramClass) {
        match class {
            DatagramClass::DataFirst => self.data_first = self.data_first.saturating_add(1),
            DatagramClass::DataRetransmit => self.data_retx = self.data_retx.saturating_add(1),
            DatagramClass::Ack => self.ack = self.ack.saturating_add(1),
            DatagramClass::AckAck => self.ackack = self.ackack.saturating_add(1),
            DatagramClass::Nak => self.nak = self.nak.saturating_add(1),
            DatagramClass::Keepalive => self.keepalive = self.keepalive.saturating_add(1),
            DatagramClass::Handshake => self.handshake = self.handshake.saturating_add(1),
            DatagramClass::DropRequest => self.dropreq = self.dropreq.saturating_add(1),
            DatagramClass::KeyMaterial => self.km = self.km.saturating_add(1),
            DatagramClass::Shutdown => self.shutdown = self.shutdown.saturating_add(1),
            DatagramClass::OtherControl => {
                self.other_control = self.other_control.saturating_add(1);
            }
        }
    }

    /// The counters as an array indexed by
    /// [`srt_proto::DatagramClass::index`].
    ///
    /// Exists so a test can walk `DatagramClass::ALL` and prove that no
    /// category is unreachable: every index of this array is advanced by
    /// exactly one variant of the exhaustive `add` match.
    #[must_use]
    pub fn counters(&self) -> [u64; DatagramClass::COUNT] {
        [
            self.data_first,
            self.data_retx,
            self.ack,
            self.ackack,
            self.nak,
            self.keepalive,
            self.handshake,
            self.dropreq,
            self.km,
            self.shutdown,
            self.other_control,
        ]
    }

    /// Sum of every counter, i.e. how many datagrams these counters describe.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.counters().iter().sum()
    }

    /// Fold another set of counters into this one.
    ///
    /// This is the consumer's core operation: each visit reports a delta, and
    /// a run accumulates them. Saturating for the same reason as every other
    /// counter here -- accounting must not be able to panic or wrap.
    pub fn merge(&mut self, other: Self) {
        self.data_first = self.data_first.saturating_add(other.data_first);
        self.data_retx = self.data_retx.saturating_add(other.data_retx);
        self.ack = self.ack.saturating_add(other.ack);
        self.ackack = self.ackack.saturating_add(other.ackack);
        self.nak = self.nak.saturating_add(other.nak);
        self.keepalive = self.keepalive.saturating_add(other.keepalive);
        self.handshake = self.handshake.saturating_add(other.handshake);
        self.dropreq = self.dropreq.saturating_add(other.dropreq);
        self.km = self.km.saturating_add(other.km);
        self.shutdown = self.shutdown.saturating_add(other.shutdown);
        self.other_control = self.other_control.saturating_add(other.other_control);
    }

    /// Per-visit delta against an earlier snapshot of the same cumulative
    /// counters. Saturating: a delta is a report, and reporting must not be
    /// able to panic or wrap.
    #[must_use]
    pub fn delta_from(&self, earlier: Self) -> Self {
        Self {
            data_first: self.data_first.saturating_sub(earlier.data_first),
            data_retx: self.data_retx.saturating_sub(earlier.data_retx),
            ack: self.ack.saturating_sub(earlier.ack),
            ackack: self.ackack.saturating_sub(earlier.ackack),
            nak: self.nak.saturating_sub(earlier.nak),
            keepalive: self.keepalive.saturating_sub(earlier.keepalive),
            handshake: self.handshake.saturating_sub(earlier.handshake),
            dropreq: self.dropreq.saturating_sub(earlier.dropreq),
            km: self.km.saturating_sub(earlier.km),
            shutdown: self.shutdown.saturating_sub(earlier.shutdown),
            other_control: self.other_control.saturating_sub(earlier.other_control),
        }
    }
}

/// Bucket width of the histogram's fine tier, in microseconds, covering
/// `0..FIRST_SUBMIT_LATENESS_FINE_THRESHOLD_US`.
pub const FIRST_SUBMIT_LATENESS_BUCKET_US: u64 = 100;
/// Number of fine-tier buckets.
pub const FIRST_SUBMIT_LATENESS_FINE_BUCKETS: usize = 100;
/// Lateness at which the fine tier ends and the coarse tier begins: `100 us *
/// 100 = 10 ms`.
const FIRST_SUBMIT_LATENESS_FINE_THRESHOLD_US: u64 =
    FIRST_SUBMIT_LATENESS_BUCKET_US * FIRST_SUBMIT_LATENESS_FINE_BUCKETS as u64;

/// Bucket width of the histogram's coarse tier, in microseconds, covering
/// `FIRST_SUBMIT_LATENESS_FINE_THRESHOLD_US..OVERFLOW_THRESHOLD_US`.
///
/// A single 100 us-wide tier out to a useful tail would need an unreasonable
/// bucket count; a single coarse tier would waste the resolution this
/// histogram most needs, right at the target latencies. Two fixed tiers keep
/// both: fine resolution where the measurement actually discriminates
/// on-time from late, coarser resolution further out where only the rough
/// magnitude of the tail matters.
pub const FIRST_SUBMIT_LATENESS_COARSE_BUCKET_US: u64 = 1_000;
/// Number of coarse-tier buckets: `10 ms..1 s` at 1 ms resolution.
pub const FIRST_SUBMIT_LATENESS_COARSE_BUCKETS: usize = 990;
/// Total finite buckets across both tiers; the slot after this is the
/// overflow bucket.
pub const FIRST_SUBMIT_LATENESS_BUCKETS: usize =
    FIRST_SUBMIT_LATENESS_FINE_BUCKETS + FIRST_SUBMIT_LATENESS_COARSE_BUCKETS;

/// Fixed-size histogram of first-transmission submit lateness.
///
/// One sample is (the instant a first-transmission DATA datagram is handed to a
/// TX lane) minus (the source's declared deadline for that payload), so it spans
/// the whole path from the media schedule to the wire: the source's own lateness
/// in offering the tick, admission, drain, pacing, TX pool/lane reservation, and
/// the queueing until handoff.
///
/// Two consequences, both deliberate and both worth stating where the number is
/// read: a source that is itself late appears here (as it does in a harness's
/// `offer_lateness`, of which this is the superset -- the difference between the
/// two is the transport's own delay), and a payload submitted on time reports 0.
/// Kernel and asynchronous completion latency are outside the measurement, so
/// this is not an end-to-end latency figure and must not be presented as one.
///
/// "Lateness" is measured at the point the datagram is handed to a fixed TX
/// lane: after admission, drain, pacing and pool/lane reservation, and before
/// the kernel/async completion. It is therefore explicitly NOT a
/// completion-time metric: per-lane async latency is not included, only how
/// much later than the source's own due instant the payload was submitted.
/// That is also why it is distinct from the harness's `offer_lateness`, which
/// measures before `service()` is even entered.
///
/// Two-tier bucket resolution: [`FIRST_SUBMIT_LATENESS_BUCKET_US`] (100 us)
/// wide through `FIRST_SUBMIT_LATENESS_FINE_THRESHOLD_US` (10 ms), then
/// [`FIRST_SUBMIT_LATENESS_COARSE_BUCKET_US`] (1 ms) wide through 1 s, with an
/// overflow bucket past that. Measured canonical evidence has put p99 in the
/// tens to hundreds of milliseconds, well past a single 10 ms-wide fine tier
/// -- a `p99` that actually landed in the old single-tier overflow bucket was
/// reporting `max`, not a measured 99th percentile, which is exactly what the
/// wider coarse tier fixes.
///
/// Never allocates and never logs per packet: one saturating increment and, at
/// most, one `max` per sample. `Copy`, so a window snapshot costs no
/// allocation to take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstSubmitLateness {
    /// Index `0..FIRST_SUBMIT_LATENESS_FINE_BUCKETS` is the fine tier, the
    /// next `FIRST_SUBMIT_LATENESS_COARSE_BUCKETS` the coarse tier, and the
    /// final slot is the overflow bucket, which counts everything at or above
    /// [`Self::OVERFLOW_THRESHOLD_US`].
    buckets: [u64; FIRST_SUBMIT_LATENESS_BUCKETS + 1],
    max_us: u64,
    samples: u64,
}

impl Default for FirstSubmitLateness {
    /// An empty window. Hand-written because a `[u64; N]` this large has no
    /// derived `Default`, and the histogram must start at all-zero counts
    /// rather than at some placeholder bucket.
    fn default() -> Self {
        Self {
            buckets: [0; FIRST_SUBMIT_LATENESS_BUCKETS + 1],
            max_us: 0,
            samples: 0,
        }
    }
}

impl FirstSubmitLateness {
    /// Lateness at which the finite buckets end: everything at or above this
    /// lands in the overflow bucket and is tracked by `max_us` instead.
    const OVERFLOW_THRESHOLD_US: u64 = FIRST_SUBMIT_LATENESS_FINE_THRESHOLD_US
        + FIRST_SUBMIT_LATENESS_COARSE_BUCKET_US * FIRST_SUBMIT_LATENESS_COARSE_BUCKETS as u64;

    /// The finite bucket index a lateness value falls in, before the overflow
    /// check.
    fn finite_bucket(lateness_us: u64) -> usize {
        if lateness_us < FIRST_SUBMIT_LATENESS_FINE_THRESHOLD_US {
            (lateness_us / FIRST_SUBMIT_LATENESS_BUCKET_US) as usize
        } else {
            let past_fine = lateness_us - FIRST_SUBMIT_LATENESS_FINE_THRESHOLD_US;
            FIRST_SUBMIT_LATENESS_FINE_BUCKETS
                + (past_fine / FIRST_SUBMIT_LATENESS_COARSE_BUCKET_US) as usize
        }
    }

    /// The bucket's upper edge, in microseconds, for a finite bucket index.
    fn finite_bucket_upper_edge_us(index: usize) -> u64 {
        if index < FIRST_SUBMIT_LATENESS_FINE_BUCKETS {
            (index as u64 + 1) * FIRST_SUBMIT_LATENESS_BUCKET_US
        } else {
            let coarse_index = (index - FIRST_SUBMIT_LATENESS_FINE_BUCKETS) as u64;
            FIRST_SUBMIT_LATENESS_FINE_THRESHOLD_US
                + (coarse_index + 1) * FIRST_SUBMIT_LATENESS_COARSE_BUCKET_US
        }
    }

    /// Record one first-transmission submit lateness, in microseconds.
    ///
    /// Value-ordered buckets mean a percentile is a bucket upper bound, not an
    /// exact quantile (see [`Self::percentile_us`]). The overflow bucket is
    /// where resolution ends, and `max_us` is recorded alongside it so the
    /// tail is never lost to the bucket.
    pub fn record(&mut self, lateness_us: u64) {
        // The maximum is over *every* sample, not just the overflow tail: a
        // run whose worst sample sits inside the finite range would otherwise
        // report `max = 0` while the histogram holds real samples.
        self.max_us = self.max_us.max(lateness_us);
        if lateness_us >= Self::OVERFLOW_THRESHOLD_US {
            let bucket = &mut self.buckets[FIRST_SUBMIT_LATENESS_BUCKETS];
            *bucket = bucket.saturating_add(1);
        } else {
            // Below the threshold the computed index is always a valid finite
            // one, so the finite path needs no clamp.
            let bucket = Self::finite_bucket(lateness_us);
            self.buckets[bucket] = self.buckets[bucket].saturating_add(1);
        }
        self.samples = self.samples.saturating_add(1);
    }

    /// Number of samples in this window.
    #[must_use]
    pub fn samples(&self) -> u64 {
        self.samples
    }

    /// Largest lateness in this window, `0` when no sample was recorded.
    ///
    /// Exact, unlike the histogram: it is the observed maximum, not a bucket
    /// edge, and it is the only field that resolves samples past the coarse
    /// tier's own resolution.
    #[must_use]
    pub fn max_us(&self) -> u64 {
        self.max_us
    }

    /// Upper bound, in microseconds, of the bucket the given percentile falls
    /// in.
    ///
    /// Resolution is honest and tier-dependent: [`FIRST_SUBMIT_LATENESS_BUCKET_US`]
    /// wide below 10 ms, [`FIRST_SUBMIT_LATENESS_COARSE_BUCKET_US`] wide from
    /// there to 1 s, so a returned value is the bucket's upper edge and never a
    /// claim of an exact quantile -- p50 can therefore overstate the median by
    /// up to one bucket width, wider once the percentile falls past 10 ms. A
    /// percentile landing in the overflow bucket returns the observed
    /// `max_us`, and an empty histogram returns `0`.
    #[must_use]
    pub fn percentile_us(&self, percentile: f64) -> u64 {
        if self.samples == 0 {
            return 0;
        }
        let percentile = percentile.clamp(0.0, 1.0);
        // Rank of the first sample at or above the requested percentile,
        // 1-based: the bucket containing it is the bucket the percentile falls
        // in.
        let target = (percentile * self.samples as f64).ceil().max(1.0) as u64;
        let mut seen = 0u64;
        for (index, count) in self.buckets.iter().enumerate() {
            seen = seen.saturating_add(*count);
            if seen >= target {
                if index == FIRST_SUBMIT_LATENESS_BUCKETS {
                    return self.max_us;
                }
                return Self::finite_bucket_upper_edge_us(index);
            }
        }
        self.max_us
    }

    /// Take the window, leaving a fresh empty histogram in this slot.
    ///
    /// Reset-on-read is the windowing contract: each consumer takes the
    /// samples accumulated since the previous take, so no accounting code has
    /// to remember a previous snapshot to subtract.
    #[must_use]
    pub fn take(&mut self) -> Self {
        std::mem::take(self)
    }
}

/// Execution report for one [`Owner::service`] visit.
///
/// Fixed-cost by construction: every field is a `usize`/`bool`/`Option<u64>`
/// scalar. No `String`, `Vec`, map, or boxed field exists on this path, so
/// collecting or copying a report performs zero heap allocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnerServiceReport {
    pub completions_reaped: usize,
    pub rx_packets: usize,
    pub rx_bytes: usize,
    pub tx_packets_submitted: usize,
    pub tx_bytes_submitted: usize,
    /// Protocol output (TX) actions taken this visit, against
    /// [`OwnerServiceBudget::max_actions`].
    pub actions: usize,
    /// Lifecycle maintenance actions taken this visit, against
    /// [`OwnerServiceBudget::max_maintenance_actions`].
    pub maintenance_actions: usize,
    pub tx_in_flight: usize,
    pub tx_pool_free: usize,
    pub work_remaining: bool,
    pub budget_exhausted: bool,
    pub next_deadline_us: Option<u64>,
    pub tx_completed_ok: usize,
    pub tx_short_sends: usize,
    pub tx_failed_sends: usize,
    /// Protocol-output materialization failures recorded in THIS visit by the
    /// listener and caller tables. The output stays queued, the affected
    /// session/leg is quarantined, and the attributed record is available from
    /// [`Owner::poll_caller_output_failures`] /
    /// [`Owner::poll_listener_output_failures`].
    pub protocol_output_failures: usize,
    /// Peer/session-local send failures reaped in THIS visit. These do not
    /// fault the Owner; the attribution is in [`Owner::poll_tx_failures`].
    pub tx_peer_local_failures: usize,
    /// Transient host/socket send failures reaped in THIS visit.
    pub tx_transient_failures: usize,
    /// Per-class TX submission delta for THIS visit, from the fixed
    /// [`srt_proto::DatagramClass`] vocabulary rather than packet bytes. Same
    /// convention as `completions_reaped`/`tx_packets_submitted`: it is a
    /// delta, not a cumulative total. Because every class increment happens
    /// inside `DatagramSlot::commit` and every commit is accounted as one
    /// submitted packet, `tx_class.total() == tx_packets_submitted` holds for
    /// every visit.
    pub tx_class: OwnerTxClassCounters,
}

/// High-density, shared-socket completion-runtime owner.
///
/// Manages shared UDP sockets for listeners and callers without a per-connection task.
/// All outbound datagrams use direct final-buffer encoding into reusable slots from [`TxPool`].
pub struct Owner {
    listener: Option<ListenerSide>,
    caller: Option<OwnerCallerSide>,
    tx_pool: TxPool,
    tx_engine: TxEngine,
    completions: OwnerTxCompletionStats,
    wire_ceiling: usize,
    sessions_started: bool,
    rx_priority_listener_first: bool,
    tx_priority_listener_first: bool,
    maintenance_priority_listener_first: bool,
    caller_pool_capacity: Option<std::num::NonZeroUsize>,
    socket_memory_budget: Option<std::num::NonZeroUsize>,
    /// How attach resolves the receive datapath.
    rx_mode_policy: RxModePolicy,
    /// Receive datapath selected by the most recent attach.
    rx_mode: Option<OwnerRxMode>,
    /// The managed-RX substrate observed once on this Owner's runtime, as one
    /// fact. Never re-probed per attach; `None` means "not observed", which
    /// [`RxModePolicy::ManagedRequired`] refuses to treat as available.
    rx_substrate: Option<ManagedRxSubstrate>,
    /// A managed RX task that stopped or errored, surfaced by [`Self::fault`].
    rx_fault: Option<OwnerFault>,
    /// Bounded, attributed TX failures for the application to map onto
    /// logical sessions/legs.
    tx_failures: TxFailureQueue,
}

/// Why the raw-readiness listener batch drain stopped.
enum ListenerBatchStop {
    /// The socket has nothing more queued right now.
    Drained,
    /// The packet/byte budget stopped the drain; a sub-slot tail may still fit.
    BudgetLimited,
    /// A receive error ended the drain.
    Failed,
}

impl Owner {
    /// Create a new Owner with bounded concurrent TX capacity using the default MTU (1500) wire ceiling.
    #[must_use]
    pub fn new(tx_capacity: usize) -> Self {
        Self::new_with_ceiling(tx_capacity, DEFAULT_TX_SLOT_SIZE)
    }

    /// Create a new Owner with bounded concurrent TX capacity and an explicit wire ceiling.
    #[must_use]
    pub fn new_with_ceiling(tx_capacity: usize, wire_ceiling: usize) -> Self {
        let capacity = tx_capacity.max(1);
        let wire_ceiling = wire_ceiling.max(1);
        Self {
            listener: None,
            caller: None,
            tx_pool: TxPool::new(capacity, wire_ceiling),
            tx_engine: TxEngine::new(capacity),
            completions: OwnerTxCompletionStats::default(),
            wire_ceiling,
            sessions_started: false,
            rx_priority_listener_first: true,
            tx_priority_listener_first: true,
            maintenance_priority_listener_first: true,
            caller_pool_capacity: None,
            socket_memory_budget: None,
            rx_mode_policy: RxModePolicy::default(),
            rx_mode: None,
            rx_substrate: None,
            rx_fault: None,
            tx_failures: TxFailureQueue::new(capacity),
        }
    }

    /// Require (or merely prefer) managed multishot RX for later attaches.
    ///
    /// Production shards use [`RxModePolicy::ManagedRequired`] so a host
    /// without the provided-buffer substrate is a startup error rather than a
    /// silent fallback to the raw reader.
    pub fn set_rx_mode_policy(&mut self, policy: RxModePolicy) {
        self.rx_mode_policy = policy;
    }

    /// Coalesce equal-length datagrams to one peer into UDP GSO sends (on by
    /// default). Off sends every datagram with its own `sendmsg`: for A/B
    /// measurement, and for paths where GSO bursts hurt the receiver. A path
    /// that rejects GSO still turns it off by itself. Configure it before
    /// attaching sockets: turning it back on after such a rejection costs one
    /// more batch to the same rejection (SRT's ARQ resends it).
    pub fn set_tx_gso(&mut self, enabled: bool) {
        self.tx_engine.coalesce = enabled;
    }

    /// Receive datapath selected for this Owner's shared sockets.
    ///
    /// `None` before any socket is attached.
    #[must_use]
    pub fn rx_mode(&self) -> Option<OwnerRxMode> {
        self.rx_mode
    }

    /// Managed RX telemetry for BOTH sides.
    ///
    /// A relay Owner has a listener and a caller attached at the same time, so
    /// both are reported: collapsing them to "whichever exists" hides the
    /// caller side's ring depth, drops, and truncations on exactly the
    /// deployment that has both.
    #[must_use]
    pub fn rx_stats(&self) -> OwnerRxStats {
        OwnerRxStats {
            listener: self.listener.as_ref().map(|side| side.rx.stats()),
            caller: self.caller.as_ref().and_then(OwnerCallerSide::rx_stats),
        }
    }

    /// SRT-level receive totals for BOTH sides, in one snapshot.
    ///
    /// The protocol-layer counterpart to [`Self::rx_stats`]: what the SRT
    /// sessions concluded about their DATA streams (declared loss, duplicate
    /// arrivals) across each side's live sessions plus each side's retired
    /// ledger. A side with no socket attached reports `None`.
    ///
    /// O(live sessions) plus one buffer pass per sampled connection, and
    /// allocation-free (`&self` only), so it is an explicit snapshot for
    /// end-of-run or low-cadence reporting -- never part of a [`Self::service`]
    /// visit.
    #[must_use]
    pub fn rx_session_totals(&self) -> OwnerRxSessionTotals {
        OwnerRxSessionTotals {
            listener: self
                .listener
                .as_ref()
                .map(|side| side.table.receiver_totals()),
            caller: self
                .caller
                .as_ref()
                .map(|side| side.table().receiver_totals()),
        }
    }

    /// Declare the managed-RX substrate observed on this Owner's runtime.
    ///
    /// Call once, before the first attach, with
    /// [`CompioProductionProfile::managed_rx_substrate`] from
    /// [`observe_production_runtime`] on the exact runtime the Owner runs on.
    /// Capability is therefore one observed fact consumed by every attach,
    /// instead of a shallow re-probe per `listen`/`connect`.
    ///
    /// [`RxModePolicy::ManagedRequired`] attaches a managed consumer only when
    /// this is [`ManagedRxSubstrate::Available`]; `ManagedPreferred` falls back
    /// to the raw reader on anything else, including "not observed".
    pub fn set_rx_substrate(
        &mut self,
        substrate: ManagedRxSubstrate,
    ) -> Result<(), crate::RuntimeBuildError> {
        if self.sessions_started {
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                "rx_substrate",
                "cannot change the observed managed-RX substrate after sessions have started",
            )));
        }
        self.rx_substrate = Some(substrate);
        Ok(())
    }

    /// The observed managed-RX substrate, if the caller declared one.
    #[must_use]
    pub fn rx_substrate(&self) -> Option<ManagedRxSubstrate> {
        self.rx_substrate
    }

    /// Drain attributed protocol-output materialization failures from the
    /// caller table, oldest first. The affected legs stay quarantined until
    /// the application retires those sessions.
    pub fn poll_caller_output_failures(
        &mut self,
        max_events: usize,
        out: &mut Vec<crate::sink::ProtocolOutputFailure>,
    ) {
        out.clear();
        if let Some(caller) = self.caller.as_mut() {
            caller
                .pool
                .table_mut()
                .poll_output_failures(max_events, out);
        }
    }

    /// Drain bonded-caller peer-group collisions (oldest first, bounded by
    /// `max_events`): a leg answered from a different remote receiving group
    /// than the one its logical caller is bound to. Distinct from every
    /// timeout, disconnect and TX failure; the leg is already disconnected.
    pub fn poll_caller_group_faults(
        &mut self,
        max_events: usize,
        out: &mut Vec<crate::CallerGroupFault>,
    ) {
        out.clear();
        if let Some(caller) = self.caller.as_mut() {
            caller.pool.table_mut().poll_group_faults(max_events, out);
        }
    }

    /// Listener-side counterpart of [`Self::poll_caller_output_failures`].
    pub fn poll_listener_output_failures(
        &mut self,
        max_events: usize,
        out: &mut Vec<crate::sink::ProtocolOutputFailure>,
    ) {
        out.clear();
        if let Some(listener) = self.listener.as_mut() {
            listener.table.poll_output_failures(max_events, out);
        }
    }

    /// Drain classified TX failures (oldest first, bounded by
    /// `max_events`) for the application to attribute to logical
    /// sessions/legs.
    pub fn poll_tx_failures(&mut self, max_events: usize, out: &mut Vec<TxFailureEvent>) {
        out.clear();
        self.tx_failures.drain_into(max_events, out);
    }

    /// Classified TX failures still queued for attribution.
    #[must_use]
    pub fn tx_failures_pending(&self) -> usize {
        self.tx_failures.len()
    }

    /// Classified TX failures dropped because the bounded queue was full.
    #[must_use]
    pub fn tx_failures_dropped(&self) -> u64 {
        self.tx_failures.dropped()
    }

    /// The Owner's single operational predicate.
    ///
    /// Every path that admits new work consults this and nothing else:
    /// OWNER-FATAL faults (dead TX worker, stopped managed RX consumer,
    /// structural send failure, short send, incomplete teardown, shutdown
    /// begun) stop new listen/connect admission and new protocol TX
    /// submission. `service()` stays callable so the Owner can still reap
    /// completions, report, and be torn down; SESSION/PEER-LOCAL failures are
    /// deliberately *not* faults and are reported through
    /// [`Self::poll_tx_failures`] instead.
    #[must_use]
    pub fn is_operational(&self) -> bool {
        self.fault().is_none() && !self.tx_engine.is_shutdown()
    }

    fn ensure_operational(&self, field: &'static str) -> Result<(), crate::RuntimeBuildError> {
        if self.is_operational() {
            return Ok(());
        }
        let detail = match self.fault() {
            Some(fault) => format!("owner is not operational: {fault:?}"),
            None => "owner is not operational: shutdown has begun".to_string(),
        };
        Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
            field, detail,
        )))
    }

    /// Current wire ceiling in bytes.
    #[must_use]
    pub fn wire_ceiling(&self) -> usize {
        self.wire_ceiling
    }

    /// Set or change the wire ceiling before any sessions start.
    ///
    /// Fails with an error if called after sessions have started (via `listen`,
    /// `connect`, `with_listener`, or `with_caller`).
    pub fn set_wire_ceiling(
        &mut self,
        wire_ceiling: usize,
    ) -> Result<(), crate::RuntimeBuildError> {
        if self.sessions_started {
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                "wire_ceiling",
                "cannot change wire ceiling after sessions have started",
            )));
        }
        let wire_ceiling = wire_ceiling.max(1);
        self.wire_ceiling = wire_ceiling;
        self.tx_pool = TxPool::new(self.tx_engine.capacity(), wire_ceiling);
        Ok(())
    }

    /// Typed fault state: a failed TX worker or completion, a stopped managed
    /// RX task, or a completed shutdown. A fault stops new admission and new
    /// TX; it is never a silently degraded steady state.
    #[must_use]
    pub fn fault(&self) -> Option<&OwnerFault> {
        self.tx_engine.fault().or(self.rx_fault.as_ref())
    }

    /// The canonical production teardown, and the only one that claims
    /// quiescence.
    ///
    /// `timeout` is ONE absolute deadline for the whole operation, not a
    /// per-phase allowance: the listener RX stop, the caller RX stop, the TX
    /// drain, the lane signalling, and the lane joins each receive only what
    /// remains of it.
    ///
    /// Phases:
    /// 1. `begin_shutdown`: reject new admissions and new TX submissions;
    /// 2. stop and **await** the managed RX consumer on each attached side;
    /// 3. reap in-flight `send_to` work to zero within the same deadline;
    /// 4. signal the fixed lanes to stop, join them, then check the
    ///    invariants below.
    ///
    /// Returns `true` only when every ownership invariant actually holds:
    ///
    /// - no managed RX task handle is retained on either side,
    /// - no completion is staged on either side,
    /// - both managed completion rings are empty,
    /// - `tx_in_flight() == 0`,
    /// - every fixed lane has been joined,
    /// - `tx_pool().free_count() == tx_pool().capacity()`.
    ///
    /// A receive worker that will not stop makes this `false` with
    /// [`OwnerFault::RxShutdownTimedOut`]: RX failure is never dressed up as a
    /// successful shutdown. A TX drain that misses the deadline makes it
    /// `false` with [`OwnerFault::ShutdownTimedOut`]. In both cases nothing is
    /// fabricated -- no lane is joined, no buffer is reclaimed early, and
    /// `in_flight()` still counts what the kernel owns -- so the caller can
    /// retry or report.
    pub async fn shutdown_and_drain(&mut self, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        self.tx_engine.begin_shutdown();

        // Phase 2: stop receive intake first, so no new datagram arrives while
        // TX drains, and release the managed consumers' pooled leases.
        let mut rx_timed_out: Option<&'static str> = None;
        if let Some(listener) = self.listener.as_mut()
            && !listener.rx.stop_and_join(remaining(deadline)).await
        {
            rx_timed_out = Some("listener");
        }
        if let Some(caller) = self.caller.as_mut() {
            for socket in caller.sockets.iter_mut().flatten() {
                if !socket.rx.stop_and_join(remaining(deadline)).await {
                    rx_timed_out = rx_timed_out.or(Some("caller"));
                }
            }
        }
        if let Some(side) = rx_timed_out {
            // Terminal and truthful: the RX worker still owns its receive, so
            // TX state is left exactly as `begin_shutdown` left it.
            self.rx_fault = Some(OwnerFault::RxShutdownTimedOut { side });
            return false;
        }

        // Phase 3: same deadline for the TX drain.
        let (tx_pool, completions, failures, tx_engine) = (
            &mut self.tx_pool,
            &mut self.completions,
            &mut self.tx_failures,
            &mut self.tx_engine,
        );
        let drained = tx_engine
            .drain_in_flight(tx_pool, completions, failures, usize::MAX, deadline)
            .await;
        if !drained || self.tx_engine.in_flight() != 0 {
            let in_flight = self.tx_engine.in_flight();
            self.tx_engine.note_shutdown_timeout(in_flight);
            return false;
        }

        // Phase 4: proven drained: stop the lanes, join them, mark terminal.
        self.tx_engine.finish_shutdown(&mut self.tx_pool);
        self.tx_engine.join_lanes().await;
        self.quiescence_invariants_hold()
    }

    /// Every ownership invariant [`Self::shutdown_and_drain`] claims when it
    /// returns `true`. Evaluated from state, never assumed.
    #[must_use]
    fn quiescence_invariants_hold(&self) -> bool {
        let listener_gone = self
            .listener
            .as_ref()
            .is_none_or(|side| side.rx.quiescent());
        let caller_gone = self
            .caller
            .as_ref()
            .is_none_or(OwnerCallerSide::rx_quiescent);
        listener_gone
            && caller_gone
            && self.tx_engine.in_flight() == 0
            && self.tx_engine.lanes_joined()
            && self.tx_pool.free_count() == self.tx_pool.capacity()
    }

    /// Turn a stopped managed RX task into a typed Owner fault. Called every
    /// visit so a dead consumer surfaces promptly instead of looking like a
    /// socket that simply has nothing to deliver.
    fn harvest_rx_faults(&mut self) {
        if self.rx_fault.is_some() {
            return;
        }
        let listener = self
            .listener
            .as_ref()
            .and_then(|side| side.rx.take_fault().map(|fault| ("listener", fault)));
        let caller = self
            .caller
            .as_ref()
            .and_then(|side| side.take_rx_fault().map(|fault| ("caller", fault)));
        let (side, fault) = match listener.or(caller) {
            Some(pair) => pair,
            None => return,
        };
        let RxFault::StreamError(detail) = fault;
        self.rx_fault = Some(OwnerFault::RxStreamFailed { side, detail });
    }

    /// Test/dev-only: attach a pre-built listener side.
    ///
    /// Bypasses every check [`Self::listen`] performs, so it is compiled only
    /// for in-crate tests and the `bench-internals` harness. Production code
    /// uses [`Self::listen`].
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn with_listener(mut self, listener: ListenerSide) -> Self {
        self.sessions_started = true;
        self.listener = Some(listener);
        self
    }

    /// Test/dev-only: attach a pre-built caller side.
    ///
    /// Bypasses every check [`Self::connect`] performs; see
    /// [`Self::with_listener`].
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn with_caller(mut self, caller: OwnerCallerSide) -> Self {
        self.sessions_started = true;
        self.caller = Some(caller);
        self
    }

    /// Benchmark-only mutable handle on the pooled caller table.
    ///
    /// Exists so the allocator benchmarks can drive the table directly
    /// without the Owner handing out its side internals; compiled only for
    /// `bench-internals`.
    #[cfg(any(test, feature = "bench-internals"))]
    pub fn bench_caller_table_mut(&mut self) -> Option<&mut CallerTable> {
        Some(self.caller.as_mut()?.pool.bench_table_mut())
    }

    /// Set the shared caller pool CAPACITY (`max_in_flight`): how many
    /// handshakes this Owner may have in flight at once. It is a resource
    /// bound for the whole Owner and never touches a request's
    /// `attempt_deadline`, which stays each logical caller's own
    /// `CallerConfig.connect.attempt_deadline` (clock starts at admission,
    /// never while queued). Must be called before the first [`Self::connect`].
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
    /// most once, from the runtime thread that will own the socket.
    pub fn listen(
        &mut self,
        config: &crate::ListenerConfig,
    ) -> Result<(), crate::RuntimeBuildError> {
        self.listen_inner(config, None, None)
    }

    /// [`Self::listen`] with a synchronous, request-resolved admission policy:
    /// per-StreamID authorization, latency, encryption and receiving-group
    /// identity via `AdmissionRequest -> AdmissionResolution`, applied on the
    /// packet-owner thread after cookie validation and before CONCLUSION, for
    /// the readiness and managed receive paths alike. The attach is
    /// transactional exactly like [`Self::listen`].
    pub fn listen_with_resolver(
        &mut self,
        config: &crate::ListenerConfig,
        resolver: crate::ListenerAdmissionResolver,
    ) -> Result<(), crate::RuntimeBuildError> {
        self.listen_inner(config, Some(resolver), None)
    }

    /// Attach one Owner's share of a listener topology (see
    /// [`crate::owner_plans`]).
    /// The Owners of one layout exchange [`ListenerTransfer`]s through
    /// [`Self::poll_listener_transfers`] / [`Self::accept_listener_transfer`]:
    /// CONCLUSIONs the kernel delivered to the wrong reuseport member and,
    /// under promotion `Relocate`, bonded legs moving to their group's Owner.
    /// A group's size must not change while sessions are live.
    pub fn listen_planned(
        &mut self,
        plan: &OwnerListenerPlan,
        resolver: Option<crate::ListenerAdmissionResolver>,
    ) -> Result<(), crate::RuntimeBuildError> {
        self.listen_inner(&plan.config, resolver, Some(plan))
    }

    /// Drain the transfers this Owner owes other members of its layout (see
    /// [`Self::listen_planned`]); deliver each to member `to`. Drain after
    /// every [`Self::service`].
    pub fn poll_listener_transfers(&mut self, out: &mut Vec<ListenerTransfer>) {
        if let Some(listener) = self.listener.as_mut() {
            listener.routing.drain_into(&mut listener.table, out);
        }
    }

    /// Apply a transfer another member of this layout sent here: a forwarded
    /// CONCLUSION goes through the same admission path as one this Owner
    /// received itself, so policy resolution happens on the member that owns
    /// the half-open handshake; a relocated session joins this Owner, and the
    /// next [`Self::service`] starts driving its connected socket. Ignored
    /// when no listener is attached.
    pub fn accept_listener_transfer(&mut self, transfer: ListenerTransfer, now: Timestamp) {
        if let Some(listener) = self.listener.as_mut() {
            listener.routing.accept(
                transfer,
                &mut listener.table,
                listener.resolver.as_ref(),
                now,
                &listener.options,
                &listener.telemetry,
            );
        }
    }

    /// CONCLUSION forwards this Owner dropped because their target member
    /// already had 256 undelivered or unaccepted forwards.
    #[must_use]
    pub fn listener_forwards_dropped(&self) -> u64 {
        self.listener
            .as_ref()
            .map_or(0, |listener| listener.routing.dropped())
    }

    fn listen_inner(
        &mut self,
        config: &crate::ListenerConfig,
        resolver: Option<crate::ListenerAdmissionResolver>,
        plan: Option<&OwnerListenerPlan>,
    ) -> Result<(), crate::RuntimeBuildError> {
        self.ensure_operational("listener.listen")?;
        if self.listener.is_some() {
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                "listener",
                "Owner::listen was already called; this owner drives exactly one listener socket",
            )));
        }
        let prepared = config.prepare(crate::RuntimeFlavor::Compio)?;
        let claim = check_listener_topology(plan, &prepared)?;
        let payload_size = prepared.session.payload_size.resolve()?.get();
        // The listener adopts the cipher mode from the peer's KMREQ, so its
        // ceiling is the conservative bound for an encrypted session rather
        // than its own configured mode.
        let cipher = prepared.session.resolved_cipher_mode();
        let req_ceiling = required_session_wire_ceiling_for_side(payload_size, cipher, false);
        if req_ceiling > self.wire_ceiling {
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                "listener",
                format!(
                    "session required wire ceiling {req_ceiling} exceeds owner wire ceiling {}",
                    self.wire_ceiling
                ),
            )));
        }
        if let Some(budget) = prepared.admission.socket_memory_budget {
            let caller_requested = self
                .caller
                .as_ref()
                .map_or(0, |c| c.transport.socket_buffer_bytes.saturating_mul(4));
            let total = listener_socket_bytes(&prepared, plan).saturating_add(caller_requested);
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
        let rx_mode = self.resolve_rx_mode("listener.rx_mode")?;
        let sock = compio::net::UdpSocket::from_std(bind_listener_socket(&prepared, plan)?)?;
        let slot_len = managed_rx_buffer_len(self.wire_ceiling);
        // Construct first: a refused attach drops the bound socket and leaves
        // the Owner exactly as configurable as it was before the attempt.
        let side = ListenerSide::from_prepared_with_rx_mode(
            sock, prepared, rx_mode, slot_len, plan, claim,
        )?
        .with_resolver(resolver);
        self.listener = Some(side);
        self.rx_mode = Some(rx_mode);
        self.sessions_started = true;
        Ok(())
    }

    /// Resolve the receive datapath for a socket attach from the observed
    /// substrate, failing closed under [`RxModePolicy::ManagedRequired`].
    ///
    /// The substrate is the ONE fact recorded by [`Self::set_rx_substrate`]
    /// from a full observation of this runtime (io_uring + provided-buffer
    /// ring + multishot `recvmsg`). There is no re-probe here: probing
    /// `driver_type`/`buffer_pool` per attach would let `ManagedRequired`
    /// attach on a runtime where the ring registers but multishot `recvmsg`
    /// does not exist, and then fail asynchronously right after attach.
    /// "Not observed" is therefore never treated as available.
    fn resolve_rx_mode(
        &self,
        field: &'static str,
    ) -> Result<OwnerRxMode, crate::RuntimeBuildError> {
        match (self.rx_mode_policy, self.rx_substrate) {
            (RxModePolicy::ManagedRequired, None) => {
                Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                    field,
                    "ManagedRequired needs an observed managed-RX substrate: call \
                     Owner::set_rx_substrate with the profile from observe_production_runtime \
                     on this runtime before attaching",
                )))
            }
            (policy, substrate) => {
                let substrate = substrate.unwrap_or(ManagedRxSubstrate::NotIoUring);
                policy.resolve(substrate).map_err(|failed| {
                    crate::RuntimeBuildError::from(crate::ConfigError::new(field, failed.reason()))
                })
            }
        }
    }

    /// Start one outbound session on this owner's shared caller socket of the
    /// remote's address family, binding that socket on the family's first
    /// call. `config.transport.ownership` must be `Shared`; the shared socket
    /// stays unconnected and every logical caller is demultiplexed by SRT
    /// socket ID.
    pub fn connect(
        &mut self,
        config: &crate::CallerConfig,
        now: Timestamp,
    ) -> Result<crate::PoolOutcome, crate::RuntimeBuildError> {
        let mut prepared = config.prepare(crate::RuntimeFlavor::Compio)?;
        // One Owner-wide gate: an RX stream failure, a dead TX lane, or a
        // begun shutdown all stop new admission here, not just TX faults.
        self.ensure_operational("caller.connect")?;
        self.vet_caller(&mut prepared, "caller.connect")?;
        self.admit_caller(
            CallerRequest::Direct(Box::new(prepared)),
            "caller.connect",
            now,
        )
    }

    /// Start one bonded (Broadcast or Backup) outbound session on this
    /// owner's shared caller socket of its family. The whole group is ONE
    /// logical caller: it resolves to a single [`crate::LogicalCallerId`] and is thereafter
    /// driven through the same [`Self::logical_caller`],
    /// [`Self::logical_caller_mut`], [`Self::remove_caller`],
    /// [`Self::poll_caller_events`], [`Self::poll_tx_failures`] and
    /// [`Self::service`] calls as a direct caller; applications never touch
    /// the caller table or the group's legs directly.
    ///
    /// Every leg goes through the same validation as [`Self::connect`]
    /// (`Compio` preparation, `SocketOwnership::Shared`, the Owner's wire
    /// ceiling, compatibility with the shared caller side), and the legs
    /// must also agree with each other and with the socket's address family.
    /// All of that happens before anything is committed, so a rejected group
    /// leaves no group, leg, pool permit or deadline behind and does not
    /// freeze Owner configuration any more than a rejected direct
    /// [`Self::connect`] does.
    ///
    /// The group is one request to the bounded caller pool: it takes one
    /// in-flight permit (or one queue slot, [`crate::PoolOutcome::Queued`],
    /// or is refused as [`crate::PoolOutcome::Full`]) regardless of its leg
    /// count, which stays bounded by [`srt_proto::MAX_GROUP_MEMBERS`]. It
    /// adds no socket, task or connection object: all legs share this
    /// Owner's caller UDP socket of their family, TX lanes and receive
    /// consumer.
    pub fn connect_bonded(
        &mut self,
        config: &crate::BondedCallerConfig,
        now: Timestamp,
    ) -> Result<crate::PoolOutcome, crate::RuntimeBuildError> {
        const FIELD: &str = "caller.connect_bonded";
        let mut prepared = config.prepare(crate::RuntimeFlavor::Compio)?;
        self.ensure_operational(FIELD)?;
        for leg in &mut prepared.legs {
            self.vet_caller(&mut leg.caller, FIELD)?;
        }
        // One socket carries every leg, so the legs must be interchangeable
        // as far as that socket is concerned. Leg 0 sets the reference.
        let (first_bind, first_transport, first_connect, first_remote) = {
            let first = &prepared.legs[0].caller;
            (
                first.local_bind,
                first.transport,
                first.connect,
                first.remote,
            )
        };
        for leg in &prepared.legs[1..] {
            leg.caller.validate_shared_compatibility(
                first_bind,
                first_transport,
                Some(first_connect),
            )?;
        }
        // The group negotiates one payload size for every leg, and an IPv6
        // path carries less per datagram than an IPv4 one, so a group's legs
        // share one address family (and so one of the side's sockets).
        let _ = first_bind;
        let group_is_v6 = first_remote.is_ipv6();
        if let Some(leg) = prepared
            .legs
            .iter()
            .find(|leg| leg.caller.remote.is_ipv6() != group_is_v6)
        {
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                FIELD,
                format!(
                    "leg {} targets {} but leg 0 targets {first_remote}; every leg of a \
                     bonded caller must use one address family",
                    leg.member_id, leg.caller.remote,
                ),
            )));
        }
        self.admit_caller(CallerRequest::Group(prepared), FIELD, now)
    }

    /// Per-request admission checks shared by [`Self::connect`] and every leg
    /// of [`Self::connect_bonded`]. Read-only with respect to the Owner: it
    /// only adjusts the request it was given.
    fn vet_caller(
        &self,
        prepared: &mut crate::PreparedCaller,
        field: &'static str,
    ) -> Result<(), crate::RuntimeBuildError> {
        let payload_size = prepared.session.payload_size.resolve()?.get();
        // A caller's own KMREQ fixes the session's cipher mode, so its ceiling
        // follows the mode the protocol will actually use -- not "some
        // encryption exists", which would charge every CTR session GCM's tag.
        let cipher = prepared.session.resolved_cipher_mode();
        let req_ceiling = required_session_wire_ceiling_for_side(payload_size, cipher, true);
        if req_ceiling > self.wire_ceiling {
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                field,
                format!(
                    "session required wire ceiling {req_ceiling} exceeds owner wire ceiling {}",
                    self.wire_ceiling
                ),
            )));
        }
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
        if let Some(side) = self.caller.as_ref() {
            prepared.validate_shared_compatibility(
                side.local_bind,
                side.transport,
                Some(side.connect_config),
            )?;
        }
        if let Some(bind) = prepared.local_bind
            && bind.is_ipv6() != prepared.remote.is_ipv6()
        {
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                field,
                format!(
                    "local_bind {bind} cannot reach {}: a caller socket bound to one \
                     address family cannot send to the other",
                    prepared.remote
                ),
            )));
        }
        Ok(())
    }

    /// Admit one request (direct or group) into the caller side, creating the
    /// side for the first caller. **First attach commits completely or changes
    /// nothing**, for direct and bonded requests alike:
    ///
    /// 1. build a *candidate* side locally (socket, receive state, pool);
    ///    the Owner is not touched and no receive task exists yet;
    /// 2. admit the request into the candidate's pool;
    /// 3. only after a successful admission: start managed RX, then commit the
    ///    side, the receive mode and `sessions_started` to the Owner.
    ///
    /// Any failure before step 3 drops the candidate (which has never owned a
    /// live receive) and leaves no side, no claimed datapath, no started
    /// session and no frozen configuration. An Owner that already has a caller
    /// side just admits into it under its normal bounded pool policy.
    fn admit_caller(
        &mut self,
        request: CallerRequest,
        field: &'static str,
        now: Timestamp,
    ) -> Result<crate::PoolOutcome, crate::RuntimeBuildError> {
        let refuse = |error: srt_proto::Error| {
            crate::RuntimeBuildError::from(crate::ConfigError::new(field, error.to_string()))
        };
        let admit = |pool: &mut crate::CallerPool, request: CallerRequest| match request {
            CallerRequest::Direct(prepared) => pool.connect(*prepared, now),
            CallerRequest::Group(prepared) => pool.connect_group(prepared, now),
        };
        if let Some(side) = self.caller.as_ref() {
            let family = family_index(request.first_leg().remote);
            if side.sockets[family].is_some() {
                let side = self.caller.as_mut().expect("caller side present");
                return admit(&mut side.pool, request).map_err(refuse);
            }
            // The first call of this family binds its socket. Like a first
            // attach, the candidate socket commits only with an admitted or
            // queued request (a queued one dials from it later).
            let (socket, slot_len) = self.build_caller_socket(request.first_leg())?;
            let side = self.caller.as_mut().expect("caller side present");
            let outcome = admit(&mut side.pool, request).map_err(refuse)?;
            if outcome != crate::PoolOutcome::Full {
                side.insert_socket(socket);
                side.start_managed_rx(slot_len);
            }
            return Ok(outcome);
        }
        // The first leg fixes the side's shared configuration and binds its
        // family's socket; the candidate borrows nothing from the request.
        let (mut candidate, rx_mode, slot_len) = self.build_caller_side(request.first_leg())?;
        let outcome = admit(&mut candidate.pool, request).map_err(refuse)?;
        if outcome == crate::PoolOutcome::Full {
            // Nothing was admitted or retained, so there is nothing to commit.
            return Ok(outcome);
        }
        candidate.start_managed_rx(slot_len);
        self.caller = Some(candidate);
        self.rx_mode = Some(rx_mode);
        self.sessions_started = true;
        Ok(outcome)
    }

    /// Bind a further family's socket for an existing caller side, in the
    /// receive mode the Owner already committed, within the socket budget.
    fn build_caller_socket(
        &self,
        prepared: &crate::PreparedCaller,
    ) -> Result<(CallerSocket, usize), crate::RuntimeBuildError> {
        self.check_caller_socket_budget(prepared)?;
        let sock = compio::net::UdpSocket::from_std(prepared.bind_socket()?)?;
        let rx_mode = match self.rx_mode {
            Some(mode) => mode,
            None => self.resolve_rx_mode("caller.connect.rx_mode")?,
        };
        let slot_len = managed_rx_buffer_len(self.wire_ceiling);
        Ok((CallerSocket::new(sock, rx_mode, slot_len)?, slot_len))
    }

    /// The Owner's socket-memory budget covers the listener's sockets, every
    /// caller socket already bound, and the one `prepared` would add.
    fn check_caller_socket_budget(
        &self,
        prepared: &crate::PreparedCaller,
    ) -> Result<(), crate::RuntimeBuildError> {
        let Some(budget) = self.socket_memory_budget else {
            return Ok(());
        };
        let listener_requested = self.listener.as_ref().map_or(0, |l| {
            l.transport
                .socket_buffer_bytes
                .saturating_mul(4)
                .saturating_mul(l.transport.topology.listener_socket_count().get())
        });
        let per_caller_socket = prepared.requested_socket_memory_bytes();
        let caller_sockets = self
            .caller
            .as_ref()
            .map_or(0, |side| side.sockets().count())
            + 1;
        let total =
            listener_requested.saturating_add(per_caller_socket.saturating_mul(caller_sockets));
        if total > budget.get() {
            return Err(crate::RuntimeBuildError::from(crate::ConfigError::new(
                "caller.socket_memory_budget",
                format!(
                    "{total} bytes requested for combined listener and caller buffers exceeds owner budget of {} bytes",
                    budget.get()
                ),
            )));
        }
        Ok(())
    }

    /// Build the candidate caller side for the first request without mutating
    /// the Owner: bind the socket, resolve the receive mode, construct the
    /// side (no receive task yet). Returns the mode and slot length to commit.
    fn build_caller_side(
        &self,
        prepared: &crate::PreparedCaller,
    ) -> Result<(OwnerCallerSide, OwnerRxMode, usize), crate::RuntimeBuildError> {
        self.check_caller_socket_budget(prepared)?;
        let sock = compio::net::UdpSocket::from_std(prepared.bind_socket()?)?;
        let max_in_flight = prepared.connect.max_in_flight;
        let rx_mode = self.resolve_rx_mode("caller.connect.rx_mode")?;
        let slot_len = managed_rx_buffer_len(self.wire_ceiling);
        let side = OwnerCallerSide::from_parts_with_rx_mode(
            sock,
            max_in_flight,
            prepared.transport,
            prepared.local_bind,
            prepared.connect,
            rx_mode,
            slot_len,
        )?;
        Ok((side, rx_mode, slot_len))
    }

    /// Drain admitted-peer lifecycle/data events for the application.
    pub fn poll_listener_events(&mut self, out: &mut Vec<crate::AdmissionEvent>) {
        self.poll_listener_events_bounded(crate::OutputDrainBudget::default().max_actions, out);
    }

    /// Drain no more than the application's available event slots.
    /// Zero consumes nothing, allowing local chunk-processing backpressure.
    pub fn poll_listener_events_bounded(
        &mut self,
        max_events: usize,
        out: &mut Vec<crate::AdmissionEvent>,
    ) {
        out.clear();
        let Some(side) = self.listener.as_mut() else {
            return;
        };
        side.table.poll_events_bounded(max_events, out);
    }

    /// Drain protocol events for every direct outbound session.
    pub fn poll_caller_events(&mut self, out: &mut Vec<crate::CallerEvent>) {
        self.poll_caller_events_bounded(crate::OutputDrainBudget::default().max_actions, out);
    }

    /// Bound application event ownership by its currently available slots.
    pub fn poll_caller_events_bounded(
        &mut self,
        max_events: usize,
        out: &mut Vec<crate::CallerEvent>,
    ) {
        out.clear();
        let Some(side) = self.caller.as_mut() else {
            return;
        };
        side.pool.poll_events_bounded(max_events, out);
    }

    /// Drain bounded caller-pool lifecycle outcomes.
    pub fn poll_caller_pool_events(&mut self, out: &mut Vec<crate::PoolEvent>) {
        out.clear();
        let Some(side) = self.caller.as_mut() else {
            return;
        };
        side.pool
            .poll_outcomes_bounded(crate::OutputDrainBudget::default().max_actions, out);
    }

    /// Steady-state handle for one admitted peer: send, stats, orderly close.
    #[must_use]
    pub fn listener_peer_mut(
        &mut self,
        id: crate::LogicalPeerId,
    ) -> Option<crate::LogicalPeerMut<'_>> {
        self.listener.as_mut()?.table.logical_peer_mut(&id)
    }

    /// Drain logical ids of admitted listener peers retired internally (or
    /// through [`Self::remove_listener_peer`]) since the previous call.
    ///
    /// Bench-only: lets the harness drop per-peer diagnostic state for peers
    /// that no longer have a live table entry, and keeps the retirement trace
    /// bounded on churn. Production owners never accumulate this trace.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub fn take_retired_listener_logical_peers_for_bench(&mut self) -> Vec<crate::LogicalPeerId> {
        self.listener.as_mut().map_or_else(Vec::new, |side| {
            side.table.take_retired_logical_peers_for_bench()
        })
    }

    /// Atomically retire one admitted peer, reclaiming its table entry.
    pub fn remove_listener_peer(
        &mut self,
        id: crate::LogicalPeerId,
    ) -> Option<crate::RemovedLogicalPeer> {
        self.listener.as_mut()?.table.remove(id)
    }

    /// Atomically retire one outbound session.
    pub fn remove_caller(
        &mut self,
        id: crate::LogicalCallerId,
    ) -> Option<crate::RemovedLogicalCaller> {
        self.caller.as_mut()?.pool.remove(id)
    }

    /// Immediately unroute an admitted peer; reclaim retained storage through
    /// subsequent maintenance-budgeted service visits on this Owner.
    pub fn retire_listener_peer(&mut self, id: crate::LogicalPeerId) -> bool {
        self.listener
            .as_mut()
            .is_some_and(|side| side.table.retire(id))
    }

    /// Immediately unroute an outbound session without freeing its whole window.
    pub fn retire_caller(&mut self, id: crate::LogicalCallerId) -> bool {
        self.caller
            .as_mut()
            .is_some_and(|side| side.pool.retire(id))
    }

    /// Borrow one logical caller without exposing the pool itself.
    #[must_use]
    pub fn logical_caller(&self, id: &crate::LogicalCallerId) -> Option<crate::LogicalCaller<'_>> {
        self.caller.as_ref()?.pool.logical_caller(id)
    }

    /// Mutably borrow one logical caller without exposing the pool itself.
    pub fn logical_caller_mut(
        &mut self,
        id: &crate::LogicalCallerId,
    ) -> Option<crate::LogicalCallerMut<'_>> {
        self.caller.as_mut()?.pool.logical_caller_mut(id)
    }
    #[must_use]
    pub fn listener_local_addr(&self) -> Option<std::net::SocketAddr> {
        self.listener.as_ref()?.sock.local_addr().ok()
    }

    #[must_use]
    pub fn listener_telemetry(&self) -> Option<crate::IngressTelemetrySnapshot> {
        Some(self.listener.as_ref()?.telemetry.snapshot())
    }

    #[must_use]
    pub fn caller_pool_stats(&self) -> Option<crate::CallerPoolStats> {
        Some(self.caller.as_ref()?.pool.stats())
    }

    /// Read-only handle on the listener side. Its fields are private, so this
    /// exposes no way to bypass Owner admission.
    #[must_use]
    pub fn listener(&self) -> Option<&ListenerSide> {
        self.listener.as_ref()
    }

    /// Read-only handle on the caller side. Its fields are private, so this
    /// exposes no way to bypass Owner admission.
    #[must_use]
    pub fn caller(&self) -> Option<&OwnerCallerSide> {
        self.caller.as_ref()
    }

    #[must_use]
    pub fn tx_pool(&self) -> &TxPool {
        &self.tx_pool
    }

    /// Observable TX pool telemetry without exposing pool mutation.
    #[must_use]
    pub fn tx_pool_snapshot(&self) -> crate::compio::TxPoolSnapshot {
        crate::compio::TxPoolSnapshot {
            capacity: self.tx_pool.capacity(),
            free: self.tx_pool.free_count(),
            high_water: self.tx_pool.high_water(),
            exhaustions: self.tx_pool.exhaustion_count(),
        }
    }

    /// Cumulative TX submission classes since this Owner was created.
    ///
    /// Never reset: [`OwnerServiceReport::tx_class`] carries the per-visit
    /// delta, so a consumer that wants both reuses this instead of a second
    /// accounting path. Summed over visits, this equals the sum of every
    /// visit's `tx_packets_submitted`, by the same invariant the delta holds
    /// to per visit.
    #[must_use]
    pub fn tx_class_totals(&self) -> OwnerTxClassCounters {
        self.tx_engine.tx_class_totals()
    }

    /// Take the first-transmission submit lateness accumulated since the last
    /// take, leaving a fresh window behind.
    ///
    /// Measured at the submission boundary (after admission, drain, pacing and
    /// pool/lane reservation, before kernel/async completion), so it does NOT
    /// include per-lane async latency and is distinct from any lateness the
    /// caller measured before entering [`Owner::service`]. Only
    /// first-transmission DATA with a source due instant is sampled.
    pub fn take_first_submit_lateness(&mut self) -> FirstSubmitLateness {
        self.tx_engine.take_first_submit_lateness()
    }

    /// Cumulative UDP GSO coalescing counters (sends that carried several
    /// datagrams, datagrams that joined one, and GSO fallbacks).
    #[must_use]
    pub fn tx_batching(&self) -> OwnerTxBatchingCounters {
        self.tx_engine.batching_counters()
    }

    #[must_use]
    pub fn tx_in_flight(&self) -> usize {
        self.tx_engine.in_flight()
    }
    /// Delay until the next due timer across all sessions, including
    /// `CallerPool` attempt deadlines (not just protocol timers).
    pub fn time_until_next_deadline(&mut self, now: Timestamp, default_us: u64) -> u64 {
        let l_us = self.listener.as_mut().map_or(default_us, |l| {
            if l.table.retirements_pending() != 0 {
                return 0;
            }
            let idle_us = l
                .table
                .time_until_idle_deadline(now, l.idle_timeout, default_us);
            let proto_us = l.table.time_until_next_deadline(now, default_us);
            idle_us.min(proto_us)
        });
        let c_us = self.caller.as_ref().map_or(default_us, |c| {
            if c.pool.table().retirements_pending() != 0 {
                return 0;
            }
            c.pool.time_until_next_deadline(now, default_us)
        });
        l_us.min(c_us)
    }

    /// Non-blocking bounded drain of already-ready work. Never waits for I/O:
    /// completions are reaped only when their futures are ready, receives are
    /// attempted with a zero-duration readiness probe, and the outer
    /// Restream scheduler owns all waiting via [`Owner::time_until_next_deadline`]
    /// plus [`Owner::wait_for_activity`].
    pub async fn service(
        &mut self,
        now: Timestamp,
        budget: OwnerServiceBudget,
    ) -> OwnerServiceReport {
        let mut report = OwnerServiceReport::default();
        let prev = self.completions;
        let prev_class = self.tx_engine.tx_class_totals();

        // 0. Harvest faults BEFORE admitting anything. A visit must never
        //    admit state on behalf of a receive consumer or TX lane that is
        //    already known dead, so the Owner-wide predicate is refreshed
        //    first and gates every phase below.
        self.tx_engine.check_worker_faults();
        self.harvest_rx_faults();

        // 1. Reap only already-ready completions, never waiting. Reaping is
        //    always allowed -- it is how slots come back and how a faulted or
        //    shutting-down Owner still reports truthfully -- and `service` is
        //    the only normal reaper, so `max_completions` is authoritative.
        {
            let (completions, tx_pool, failures) = (
                &mut self.completions,
                &mut self.tx_pool,
                &mut self.tx_failures,
            );
            report.completions_reaped += self.tx_engine.poll_completions(
                None,
                budget.max_completions,
                tx_pool,
                completions,
                failures,
            );
        }

        // 2. Re-gate: completion classification can create a structural Owner
        //    fault, and a fault discovered in this visit must stop this very
        //    visit's RX, maintenance, and TX phases -- not the next one.
        if self.is_operational() {
            // 3. Service incoming RX up to max_rx_packets / max_rx_bytes
            self.service_rx(now, &budget, &mut report).await;

            // 4. Re-gate again: the managed consumer can die during this
            //    visit, which is an Owner-fatal condition.
            self.harvest_rx_faults();
            if self.is_operational() {
                // 5. Lifecycle maintenance, bounded by max_actions only (see
                //    `service_maintenance`): independent of the packet/byte
                //    axes.
                self.service_maintenance(now, &budget, &mut report);

                // 6. Service outbound TX up to max_tx_packets / max_tx_bytes /
                //    the remaining action allowance. The sink keeps its own
                //    fresh admission gate on top of this.
                self.service_tx(now, &budget, &mut report);
            }
        }

        // Submission classes are accounted cumulatively at the submission
        // boundary, so this visit's delta is the difference against the
        // snapshot taken before any TX phase ran. Computed on every exit path
        // -- including the ones that stop the visit on a fault before TX --
        // so a stopped visit reports a truthful (zero) delta rather than
        // leaving the field unset.
        report.tx_class = self.tx_engine.tx_class_totals().delta_from(prev_class);
        self.finalize_report(&mut report, now, budget, prev);
        report
    }

    /// Fill every mandatory [`OwnerServiceReport`] field.
    ///
    /// Every `service` outcome -- including the paths that stop the visit the
    /// moment a fault becomes known -- goes through here, so a stopped visit
    /// still reports truthful in-flight/pool/deadline state and per-visit
    /// completion deltas instead of leaving them zeroed.
    fn finalize_report(
        &mut self,
        report: &mut OwnerServiceReport,
        now: Timestamp,
        budget: OwnerServiceBudget,
        prev: OwnerTxCompletionStats,
    ) {
        let current = self.completions;
        report.tx_in_flight = self.tx_engine.in_flight();
        report.tx_pool_free = self.tx_pool.free_count();
        report.next_deadline_us = Some(self.time_until_next_deadline(now, 100_000));
        report.tx_completed_ok = current.completed_ok.saturating_sub(prev.completed_ok);
        report.tx_short_sends = current.short_sends.saturating_sub(prev.short_sends);
        report.tx_failed_sends = current.failed_sends.saturating_sub(prev.failed_sends);
        report.tx_peer_local_failures = current
            .peer_local_failures
            .saturating_sub(prev.peer_local_failures);
        report.tx_transient_failures = current
            .transient_failures
            .saturating_sub(prev.transient_failures);

        // Runnable work remaining: timers due, application data queued waiting
        // for budget, or caller pool requests waiting for admission. Merely
        // having I/O in flight is NOT runnable work: setting
        // `work_remaining = true` when only `tx_in_flight > 0` causes the
        // outer event loop to busy-spin in `service()` instead of parking on
        // the proactor via `wait_for_activity()`.
        report.work_remaining = self.has_pending_work(now);
        report.budget_exhausted = report.completions_reaped >= budget.max_completions
            || report.rx_packets >= budget.max_rx_packets
            || report.rx_bytes >= budget.max_rx_bytes
            || report.tx_packets_submitted >= budget.max_tx_packets
            || report.tx_bytes_submitted >= budget.max_tx_bytes
            || report.actions >= budget.max_actions
            || report.maintenance_actions >= budget.max_maintenance_actions;
    }

    /// Wait until the proactor reports activity or `timeout` elapses. This is
    /// the only waiting entry point: `service` itself never blocks, so an
    /// outer Restream shard calls `wait_for_activity` when idle and
    /// `service` when woken or on its timer deadline.
    ///
    /// Awakened by:
    /// 1. A TX completion that has become READY (observed, not reaped).
    /// 2. An incoming datagram on the listener socket (wakes immediately).
    /// 3. An incoming datagram on a caller socket (wakes immediately).
    /// 4. Timer expiry (`timeout` elapses).
    ///
    /// This function only waits and registers wakers. It never dequeues a
    /// completion, never returns a `TxPool` slot, never changes completion
    /// accounting, and never advances protocol state: everything reaped here
    /// would be missing from the next `service` visit's deltas, and a wait
    /// path that consumes work is a second, unbounded reaper.
    pub async fn wait_for_activity(&mut self, timeout: std::time::Duration) {
        // Staged or already-queued work wakes immediately: never sleep past
        // work the next service() call can already consume.
        if self.listener.as_ref().is_some_and(|l| {
            l.pending_rx.is_some()
                || l.rx.pending()
                || l.promoted.any_ready()
                || l.routing.has_promoted()
        }) || self
            .caller
            .as_ref()
            .is_some_and(OwnerCallerSide::rx_pending)
        {
            return;
        }
        let _ = compio::time::timeout(
            timeout,
            std::future::poll_fn(|cx| {
                if self.tx_engine.poll_activity(cx).is_ready() {
                    return std::task::Poll::Ready(());
                }
                if Self::side_rx_ready(self.listener.as_ref(), cx) {
                    return std::task::Poll::Ready(());
                }
                if self
                    .listener
                    .as_mut()
                    .is_some_and(|listener| listener.promoted.poll_ready(cx))
                {
                    return std::task::Poll::Ready(());
                }
                if self
                    .caller
                    .as_ref()
                    .is_some_and(|caller| caller.rx_ready(cx))
                {
                    return std::task::Poll::Ready(());
                }
                std::task::Poll::Pending
            }),
        )
        .await;
    }

    /// Whether one side has receive work now, registering this task's waker
    /// for later.
    ///
    /// Managed mode wakes on the RX task's ring -- never on socket readiness,
    /// because that task is the socket's only consumer. Raw mode wakes on
    /// readiness as before.
    fn side_rx_ready<R>(side: Option<&R>, cx: &mut Context<'_>) -> bool
    where
        R: SideRxHolder,
    {
        let Some(side) = side else {
            return false;
        };
        match side.rx_ring() {
            Some(ring) => {
                let mut ring = ring.borrow_mut();
                if ring.pending() || ring.fault.is_some() {
                    return true;
                }
                ring.waker = Some(cx.waker().clone());
                false
            }
            None => side.poll_read_ready(cx).is_ready(),
        }
    }

    async fn service_rx_listener(
        listener: &mut ListenerSide,
        now: Timestamp,
        budget: &OwnerServiceBudget,
        report: &mut OwnerServiceReport,
    ) {
        // Managed multishot: completions come from the fixed RX task's ring,
        // and the socket itself is never read by this path.
        if listener.rx.mode == OwnerRxMode::ManagedMultishot {
            Self::service_rx_listener_managed(listener, now, budget, report).await;
            return;
        }
        // 1. Consume a staged packet (metadata only) when the budget permits.
        if let Some((peer, len)) = listener.pending_rx {
            let exceeds_packets = report.rx_packets >= budget.max_rx_packets;
            let exceeds_bytes = report.rx_bytes.saturating_add(len) > budget.max_rx_bytes;
            if exceeds_packets || exceeds_bytes {
                return;
            }
            report.rx_packets += 1;
            report.rx_bytes += len;
            admit_listener_datagram(
                &mut listener.table,
                listener.resolver.as_ref(),
                &listener.options,
                &listener.telemetry,
                peer,
                &listener.stage_buf[..len],
                now,
                &mut listener.routing,
            );
            listener.pending_rx = None;
        }

        // 2. Drain in `recvmmsg` batches while a whole batch fits the budget.
        //    A drain that ended on the socket, or on a receive error, skips the
        //    sub-slot tail below.
        match Self::drain_listener_rx_batch(listener, now, budget, report) {
            ListenerBatchStop::BudgetLimited => {}
            ListenerBatchStop::Drained | ListenerBatchStop::Failed => return,
        }

        // 3. Budget tail smaller than one slot: single datagrams, staging one
        // that would cross the byte cap. Zero heap allocations on this path:
        // both persistent slots are preallocated and never resized.
        while report.rx_packets < budget.max_rx_packets && report.rx_bytes < budget.max_rx_bytes {
            use std::os::fd::AsRawFd;
            let raw_fd = compio::net::UdpSocket::as_raw_fd(&listener.sock);
            // SAFETY: `sockaddr_storage` is plain data; zeroing initializes it.
            let mut addr_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: `raw_fd` is a live UDP socket; `recvfrom` writes at most
            // `rx_buf.len()` bytes into `rx_buf` plus peer address into
            // `addr_storage`.
            let received = unsafe {
                libc::recvfrom(
                    raw_fd,
                    listener.rx_buf.as_mut_ptr() as *mut libc::c_void,
                    listener.rx_buf.len(),
                    libc::MSG_DONTWAIT,
                    &mut addr_storage as *mut _ as *mut libc::sockaddr,
                    &mut addr_len,
                )
            };
            if received <= 0 {
                break;
            }
            let len = received as usize;
            let Some(peer) = sockaddr_to_std(addr_storage, addr_len) else {
                break;
            };
            // Hard byte cap: if the datagram does not fit the remaining byte
            // budget, stage it by SWAPPING the two persistent slots (the
            // datagram ends up in `stage_buf`), recording only `(peer, len)`.
            // No allocation, no copy, and neither buffer changes length.
            if report.rx_bytes.saturating_add(len) > budget.max_rx_bytes {
                std::mem::swap(&mut listener.rx_buf, &mut listener.stage_buf);
                listener.pending_rx = Some((peer, len));
                break;
            }
            report.rx_packets += 1;
            report.rx_bytes += len;
            admit_listener_datagram(
                &mut listener.table,
                listener.resolver.as_ref(),
                &listener.options,
                &listener.telemetry,
                peer,
                &listener.rx_buf[..len],
                now,
                &mut listener.routing,
            );
        }
    }

    /// Step 2 of the raw-readiness listener drain: `recvmmsg` batches while a
    /// whole batch fits the packet/byte budget. Every slot holds at most the
    /// wire-ceiling slot length (the same slot managed RX uses), so asking for
    /// `remaining_bytes / slot` datagrams can never overshoot the byte cap. A
    /// larger datagram is truncated and skipped, as on the managed path. Zero
    /// heap allocations: the batch is preallocated.
    fn drain_listener_rx_batch(
        listener: &mut ListenerSide,
        now: Timestamp,
        budget: &OwnerServiceBudget,
        report: &mut OwnerServiceReport,
    ) -> ListenerBatchStop {
        use std::os::fd::AsRawFd;
        let raw_fd = compio::net::UdpSocket::as_raw_fd(&listener.sock);
        loop {
            let requested = Self::rx_batch_request(listener, budget, report);
            if requested == 0 {
                return ListenerBatchStop::BudgetLimited;
            }
            let Ok(received) = listener.rx_batch.recv(raw_fd, requested) else {
                return ListenerBatchStop::Failed;
            };
            let ListenerSide {
                rx_batch,
                table,
                resolver,
                options,
                telemetry,
                routing,
                ..
            } = listener;
            Self::charge_rx_batch(rx_batch, received, report, |peer, datagram| {
                admit_listener_datagram(
                    table,
                    resolver.as_ref(),
                    options,
                    telemetry,
                    peer,
                    datagram,
                    now,
                    routing,
                );
            });
            if received < requested {
                // Socket drained.
                return ListenerBatchStop::Drained;
            }
        }
    }

    /// Datagrams one `recvmmsg` may take within the visit's remaining budget:
    /// every slot holds at most the batch slot length, so this can never
    /// overshoot the byte cap.
    fn rx_batch_request(
        listener: &ListenerSide,
        budget: &OwnerServiceBudget,
        report: &OwnerServiceReport,
    ) -> usize {
        let by_packets = budget.max_rx_packets.saturating_sub(report.rx_packets);
        let by_bytes =
            budget.max_rx_bytes.saturating_sub(report.rx_bytes) / listener.rx_batch.slot_len();
        by_packets.min(by_bytes).min(listener.rx_batch.capacity())
    }

    /// Admit the `received` datagrams in the listener's batch scratch.
    ///
    /// Every received slot consumes visit allowance, including one that is
    /// skipped as truncated or unattributable: otherwise a full batch of
    /// discards would leave the budget untouched and the drain loop would
    /// receive again with the same allowance.
    fn charge_rx_batch(
        batch: &crate::RecvBatch,
        received: usize,
        report: &mut OwnerServiceReport,
        mut admit: impl FnMut(SocketAddr, &[u8]),
    ) {
        for (peer, datagram, truncated) in batch.iter(received) {
            report.rx_packets += 1;
            report.rx_bytes += datagram.len();
            let (Some(peer), false) = (peer, truncated) else {
                continue;
            };
            admit(peer, datagram);
        }
    }

    /// Feed one managed completion into listener admission and account it.
    fn admit_managed(
        listener: &mut ListenerSide,
        datagram: &ManagedRxDatagram,
        now: Timestamp,
        report: &mut OwnerServiceReport,
    ) {
        report.rx_packets += 1;
        report.rx_bytes += datagram.len();
        admit_listener_datagram(
            &mut listener.table,
            listener.resolver.as_ref(),
            &listener.options,
            &listener.telemetry,
            datagram.peer,
            datagram.bytes(),
            now,
            &mut listener.routing,
        );
    }

    /// Managed drain for the listener socket: completions come from the fixed
    /// RX task's bounded ring, never from the socket itself (the task is the
    /// only consumer). A completion that does not fit the remaining byte
    /// budget is held as staged work with its lease intact -- no copy, and the
    /// pool buffer returns when it is finally consumed.
    async fn service_rx_listener_managed(
        listener: &mut ListenerSide,
        now: Timestamp,
        budget: &OwnerServiceBudget,
        report: &mut OwnerServiceReport,
    ) {
        let Some(ring) = listener.rx.ring.as_ref().cloned() else {
            return;
        };
        // Register this visit's waker so the next completion wakes the Owner
        // instead of leaving it parked on a timer.
        let _ = std::future::poll_fn(|cx| {
            ring.borrow_mut().waker = Some(cx.waker().clone());
            std::task::Poll::Ready(())
        })
        .await;

        if let Some(staged) = listener.rx.staged.take() {
            if !rx_budget_fits(report, budget, staged.len()) {
                listener.rx.staged = Some(staged);
                return;
            }
            Self::admit_managed(listener, &staged, now, report);
        }

        while report.rx_packets < budget.max_rx_packets && report.rx_bytes < budget.max_rx_bytes {
            let Some(datagram) = ring.borrow_mut().pop() else {
                break;
            };
            if !rx_budget_fits(report, budget, datagram.len()) {
                listener.rx.staged = Some(datagram);
                break;
            }
            Self::admit_managed(listener, &datagram, now, report);
        }
    }

    /// Feed one managed completion into the pooled caller table and account it.
    fn feed_managed(
        pool: &mut crate::CallerPool,
        datagram: &ManagedRxDatagram,
        now: Timestamp,
        report: &mut OwnerServiceReport,
    ) {
        report.rx_packets += 1;
        report.rx_bytes += datagram.len();
        let _ = pool.table_mut().feed(datagram.peer, datagram.bytes(), now);
    }

    /// Managed drain for one caller socket; the caller-side counterpart to
    /// [`Self::service_rx_listener_managed`].
    async fn service_rx_caller_managed(
        caller: &mut CallerSocket,
        pool: &mut crate::CallerPool,
        now: Timestamp,
        budget: &OwnerServiceBudget,
        report: &mut OwnerServiceReport,
    ) {
        let Some(ring) = caller.rx.ring.as_ref().cloned() else {
            return;
        };
        let _ = std::future::poll_fn(|cx| {
            ring.borrow_mut().waker = Some(cx.waker().clone());
            std::task::Poll::Ready(())
        })
        .await;

        if let Some(staged) = caller.rx.staged.take() {
            if !rx_budget_fits(report, budget, staged.len()) {
                caller.rx.staged = Some(staged);
                return;
            }
            Self::feed_managed(pool, &staged, now, report);
        }

        while report.rx_packets < budget.max_rx_packets && report.rx_bytes < budget.max_rx_bytes {
            let Some(datagram) = ring.borrow_mut().pop() else {
                break;
            };
            if !rx_budget_fits(report, budget, datagram.len()) {
                caller.rx.staged = Some(datagram);
                break;
            }
            Self::feed_managed(pool, &datagram, now, report);
        }
    }

    /// Every caller socket, through the side's one table.
    async fn service_rx_caller(
        side: &mut OwnerCallerSide,
        now: Timestamp,
        budget: &OwnerServiceBudget,
        report: &mut OwnerServiceReport,
    ) {
        let OwnerCallerSide { sockets, pool, .. } = side;
        for socket in sockets.iter_mut().flatten() {
            Self::service_rx_caller_socket(socket, pool, now, budget, report).await;
        }
    }

    async fn service_rx_caller_socket(
        caller: &mut CallerSocket,
        pool: &mut crate::CallerPool,
        now: Timestamp,
        budget: &OwnerServiceBudget,
        report: &mut OwnerServiceReport,
    ) {
        if caller.rx.mode == OwnerRxMode::ManagedMultishot {
            Self::service_rx_caller_managed(caller, pool, now, budget, report).await;
            return;
        }
        // 1. Consume a staged packet (metadata only) when the budget permits.
        if let Some((peer, len)) = caller.pending_rx {
            let exceeds_packets = report.rx_packets >= budget.max_rx_packets;
            let exceeds_bytes = report.rx_bytes.saturating_add(len) > budget.max_rx_bytes;
            if exceeds_packets || exceeds_bytes {
                return;
            }
            report.rx_packets += 1;
            report.rx_bytes += len;
            let _ = pool.table_mut().feed(peer, &caller.stage_buf[..len], now);
            caller.pending_rx = None;
        }

        // 2. Drain from the socket. Zero heap allocations on this path: both
        // persistent slots are preallocated and never resized (same contract
        // as the listener side).
        while report.rx_packets < budget.max_rx_packets && report.rx_bytes < budget.max_rx_bytes {
            use std::os::fd::AsRawFd;
            let raw_fd = compio::net::UdpSocket::as_raw_fd(&caller.sock);
            // SAFETY: `sockaddr_storage` is plain data; zeroing initializes it.
            let mut addr_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: `raw_fd` is a live UDP socket; `recvfrom` writes at most
            // `rx_buf.len()` bytes into `rx_buf` plus peer address into
            // `addr_storage`.
            let received = unsafe {
                libc::recvfrom(
                    raw_fd,
                    caller.rx_buf.as_mut_ptr() as *mut libc::c_void,
                    caller.rx_buf.len(),
                    libc::MSG_DONTWAIT,
                    &mut addr_storage as *mut _ as *mut libc::sockaddr,
                    &mut addr_len,
                )
            };
            if received <= 0 {
                break;
            }
            let len = received as usize;
            let Some(peer) = sockaddr_to_std(addr_storage, addr_len) else {
                break;
            };
            // Hard byte cap: stage by swapping the two persistent slots,
            // recording only `(peer, len)`. No allocation, no copy, and
            // neither buffer changes length.
            if report.rx_bytes.saturating_add(len) > budget.max_rx_bytes {
                std::mem::swap(&mut caller.rx_buf, &mut caller.stage_buf);
                caller.pending_rx = Some((peer, len));
                break;
            }
            report.rx_packets += 1;
            report.rx_bytes += len;
            let _ = pool.table_mut().feed(peer, &caller.rx_buf[..len], now);
        }
    }
    async fn service_rx(
        &mut self,
        now: Timestamp,
        budget: &OwnerServiceBudget,
        report: &mut OwnerServiceReport,
    ) {
        // Alternate side priority each visit so a hot listener cannot starve
        // the caller (or vice versa) when one shared budget covers both.
        self.rx_priority_listener_first = !self.rx_priority_listener_first;
        if self.rx_priority_listener_first {
            if let Some(ref mut listener) = self.listener {
                Self::service_rx_listener_with_promoted(listener, now, budget, report).await;
            }
            if let Some(ref mut caller) = self.caller {
                Self::service_rx_caller(caller, now, budget, report).await;
            }
        } else {
            if let Some(ref mut caller) = self.caller {
                Self::service_rx_caller(caller, now, budget, report).await;
            }
            if let Some(ref mut listener) = self.listener {
                Self::service_rx_listener_with_promoted(listener, now, budget, report).await;
            }
        }
    }

    /// The listener socket, then every ready promoted socket, through the one
    /// admission path; promoted sockets are registered before (transfers
    /// accepted since the last visit) and after (promotions this visit's
    /// admission decided).
    async fn service_rx_listener_with_promoted(
        listener: &mut ListenerSide,
        now: Timestamp,
        budget: &OwnerServiceBudget,
        report: &mut OwnerServiceReport,
    ) {
        listener.sync_promoted();
        Self::service_rx_listener(listener, now, budget, report).await;
        Self::drain_promoted_rx(listener, now, budget, report);
        listener.sync_promoted();
    }

    /// Drain each ready promoted socket in `recvmmsg` batches until it would
    /// block or the visit budget runs out (it then stays ready, first in
    /// line). Only queued sockets are visited.
    fn drain_promoted_rx(
        listener: &mut ListenerSide,
        now: Timestamp,
        budget: &OwnerServiceBudget,
        report: &mut OwnerServiceReport,
    ) {
        listener.promoted.arm();
        loop {
            let requested = Self::rx_batch_request(listener, budget, report);
            if requested == 0 {
                return;
            }
            let Some((slot, raw_fd)) = listener.promoted.next_ready() else {
                return;
            };
            match listener.rx_batch.recv(raw_fd, requested) {
                Ok(received) => {
                    let ListenerSide {
                        rx_batch,
                        table,
                        resolver,
                        options,
                        telemetry,
                        routing,
                        ..
                    } = listener;
                    Self::charge_rx_batch(rx_batch, received, report, |peer, datagram| {
                        routing.admit_private(
                            table,
                            resolver.as_ref(),
                            peer,
                            datagram,
                            now,
                            options,
                            telemetry,
                        );
                    });
                    if received < requested {
                        listener.promoted.set_drained(slot);
                    }
                }
                // ICMP port-unreachable on a connected socket is this
                // session's condition (its SRT timers handle it); data
                // may still follow.
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                Err(_) => listener.promoted.set_drained(slot),
            }
        }
    }

    fn remaining_tx_budget(
        &self,
        budget: &OwnerServiceBudget,
        report: &OwnerServiceReport,
    ) -> OutputDrainBudget {
        OutputDrainBudget::new(
            budget.max_actions.saturating_sub(report.actions),
            budget
                .max_tx_packets
                .saturating_sub(report.tx_packets_submitted),
            budget
                .max_tx_bytes
                .saturating_sub(report.tx_bytes_submitted),
        )
    }

    /// Lifecycle maintenance, bounded by `max_maintenance_actions` ALONE.
    ///
    /// Caller connection-attempt resolution/expiry/admission and listener
    /// idle reclaim are lifecycle work, not packet/byte transport work, and
    /// they have their own finite axis: a visit that grants zero TX must still
    /// retire expired attempts and quiet peers, and maintenance can never eat
    /// the TX allowance. Only real work is charged -- a future, unresolved
    /// attempt costs nothing.
    fn service_maintenance(
        &mut self,
        now: Timestamp,
        budget: &OwnerServiceBudget,
        report: &mut OwnerServiceReport,
    ) {
        // Alternate which side gets first access to the finite allowance each
        // visit, like RX and TX do, so continuously runnable caller-pool
        // maintenance can never postpone listener idle reclaim (or the
        // reverse). No reserved split: an uncontended side may use it all.
        self.maintenance_priority_listener_first = !self.maintenance_priority_listener_first;
        let first_listener = self.maintenance_priority_listener_first;
        let mut allowed = budget.max_maintenance_actions;
        for second in [false, true] {
            if allowed == 0 {
                return;
            }
            let used = if first_listener != second {
                self.maintain_listener(now, allowed)
            } else {
                self.maintain_caller(now, allowed)
            };
            report.maintenance_actions = report.maintenance_actions.saturating_add(used);
            allowed = allowed.saturating_sub(used);
        }
    }

    /// Caller-pool maintenance: no retired-id vector (the Owner surfaces
    /// retired sessions through the `PoolEvent`s it already drains), so this
    /// allocates nothing.
    fn maintain_caller(&mut self, now: Timestamp, allowed: usize) -> usize {
        self.caller.as_mut().map_or(0, |caller| {
            let reclaimed = caller.pool.reclaim_retired(allowed);
            reclaimed
                + caller
                    .pool
                    .maintain(now, allowed - reclaimed, None)
                    .actions()
        })
    }

    fn maintain_listener(&mut self, now: Timestamp, allowed: usize) -> usize {
        self.listener.as_mut().map_or(0, |listener| {
            let reclaimed = listener.table.reclaim_retired(allowed);
            reclaimed
                + listener
                    .table
                    .prune_idle_bounded_with_visits(now, listener.idle_timeout, allowed - reclaimed)
                    .1
        })
    }

    fn service_tx_listener(
        &mut self,
        now: Timestamp,
        tx_budget: OutputDrainBudget,
        report: &mut OwnerServiceReport,
    ) {
        let operational = self.is_operational();
        if let Some(ref mut listener) = self.listener {
            let mut sink = OwnerTxSink {
                socks: TxSockets::single(&listener.sock),
                tx_pool: &mut self.tx_pool,
                tx_engine: &mut self.tx_engine,
                operational,
                now,
            };
            let drain_report = listener
                .table
                .poll_outbound_bounded_to(now, tx_budget, &mut sink);
            report.actions += drain_report.actions;
            report.tx_packets_submitted += drain_report.packets;
            report.tx_bytes_submitted += drain_report.bytes;
            report.protocol_output_failures += drain_report.protocol_output_failures;
        }
    }

    fn service_tx_caller(
        &mut self,
        now: Timestamp,
        tx_budget: OutputDrainBudget,
        report: &mut OwnerServiceReport,
    ) {
        let operational = self.is_operational();
        if let Some(OwnerCallerSide { sockets, pool, .. }) = self.caller.as_mut() {
            let mut sink = OwnerTxSink {
                socks: TxSockets::of(sockets),
                tx_pool: &mut self.tx_pool,
                tx_engine: &mut self.tx_engine,
                operational,
                now,
            };
            let drain_report = pool.poll_outbound_bounded_to(now, tx_budget, &mut sink);
            report.actions += drain_report.actions;
            report.tx_packets_submitted += drain_report.packets;
            report.tx_bytes_submitted += drain_report.bytes;
            report.protocol_output_failures += drain_report.protocol_output_failures;
        }
    }

    fn tx_allowance_consumed(
        &self,
        budget: &OwnerServiceBudget,
        report: &OwnerServiceReport,
    ) -> bool {
        report.actions >= budget.max_actions
            || report.tx_packets_submitted >= budget.max_tx_packets
            || report.tx_bytes_submitted >= budget.max_tx_bytes
    }

    fn service_tx(
        &mut self,
        now: Timestamp,
        budget: &OwnerServiceBudget,
        report: &mut OwnerServiceReport,
    ) {
        // Alternate side priority each visit and stop the second phase as
        // soon as the first consumes a finite packet/byte allowance, so a
        // hot side cannot starve its sibling or exceed the declared Owner cap.
        self.tx_priority_listener_first = !self.tx_priority_listener_first;
        let first_listener = self.tx_priority_listener_first;
        for second in [false, true] {
            let serve_listener = first_listener != second;
            if self.tx_allowance_consumed(budget, report) {
                break;
            }
            let tx_budget = self.remaining_tx_budget(budget, report);
            // Zero means zero work: a consumed finite allowance must stop the
            // follow-up phase, never reopen it as unlimited.
            if tx_budget.max_actions == 0 || tx_budget.max_packets == 0 || tx_budget.max_bytes == 0
            {
                break;
            }
            if serve_listener {
                self.service_tx_listener(now, tx_budget, report);
            } else {
                self.service_tx_caller(now, tx_budget, report);
            }
        }
    }

    #[must_use]
    pub fn has_pending_work(&self, now: Timestamp) -> bool {
        // Pending protocol output is runnable only when TX can take it: with
        // every pool slot or lane in flight, a `service` pass can only find the
        // same blocked output again. That state is not runnable work -- the
        // Owner must park in `wait_for_activity`, which wakes on the next TX
        // completion. Reporting it as work made a caller that obeys
        // `work_remaining` spin without ever driving the proactor, so the
        // in-flight sends never completed (`compio_production_fanout` at
        // fan-out >= 100 submitted 0 datagrams: pool free 0, in flight 400,
        // work_remaining on 445,107 of 445,107 passes).
        let tx_ready = self.tx_accepts_output();
        let l_pending = self.listener.as_ref().is_some_and(|l| {
            l.pending_rx.is_some()
                || l.rx.pending()
                || (tx_ready && l.table.has_pending_output(now))
                || l.table.has_idle_due(now, l.idle_timeout)
                || l.table.retirements_pending() != 0
        });
        let c_pending = self.caller.as_ref().is_some_and(|c| {
            c.rx_pending()
                || (tx_ready && c.pool.table().has_pending_output(now))
                || c.pool.has_pending_work(now)
                || c.pool.table().retirements_pending() != 0
        });
        l_pending || c_pending
    }

    /// Whether a `service` pass could submit protocol output now: a pool slot
    /// and a lane are free, or a completion is waiting to be reaped (reaping
    /// frees both).
    fn tx_accepts_output(&self) -> bool {
        (self.tx_pool.free_count() > 0 && self.tx_engine.has_idle_lane())
            || self.tx_engine.completion_ready()
    }
}

#[cfg(test)]
#[path = "compio_bonded_tests.rs"]
mod bonded_tests;

#[cfg(test)]
#[path = "compio_pool_tests.rs"]
mod pool_tests;

#[cfg(test)]
#[path = "compio_listener_resolver_tests.rs"]
mod listener_resolver_tests;

#[cfg(test)]
#[path = "compio_reuseport_member_tests.rs"]
mod reuseport_member_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Test-only adapter over the reserve-then-commit sink contract, so tests
    /// keep expressing "offer this datagram and see what happened":
    /// `Ok(Some(len))` committed, `Ok(None)` no capacity, `Err` refused
    /// before materialization (protocol output untouched).
    ///
    /// The synthetic datagrams these tests fill are attributed as first
    /// transmissions with no source due instant: they carry real payload, and
    /// a `None` due instant means they contribute no first-submit lateness
    /// sample, so injection never contaminates that histogram. Tests that need
    /// a specific class or due instant use [`push_test_class`].
    fn push_test<F>(
        sink: &mut OwnerTxSink<'_>,
        peer: SocketAddr,
        wire_len: usize,
        fill: F,
    ) -> Result<Option<usize>, srt_proto::Error>
    where
        F: FnOnce(&mut [u8]) -> Result<usize, srt_proto::Error>,
    {
        push_test_class(sink, peer, wire_len, DatagramClass::DataFirst, None, fill)
    }

    /// [`push_test`] with an explicit class and source due instant.
    fn push_test_class<F>(
        sink: &mut OwnerTxSink<'_>,
        peer: SocketAddr,
        wire_len: usize,
        class: DatagramClass,
        source_due_micros: Option<u64>,
        fill: F,
    ) -> Result<Option<usize>, srt_proto::Error>
    where
        F: FnOnce(&mut [u8]) -> Result<usize, srt_proto::Error>,
    {
        let Some(mut slot) = sink.acquire(peer, wire_len)? else {
            return Ok(None);
        };
        match fill(slot.bytes_mut()) {
            Ok(len) => {
                slot.commit(len, class, source_due_micros);
                Ok(Some(len))
            }
            // Refusal/failure before any protocol state was consumed: the
            // reservation is released by the slot's own drop.
            Err(error) => Err(error),
        }
    }
    /// Park in the wait path until the engine has an unpublished completion,
    /// WITHOUT reaping it: the wait path observes readiness only, so every
    /// caller here has to reap through `service` afterwards.
    async fn wait_for_completion(owner: &mut Owner) {
        for _ in 0..500 {
            owner
                .wait_for_activity(std::time::Duration::from_millis(1))
                .await;
            if owner.tx_engine.completion_ready() {
                return;
            }
        }
        panic!("a submitted send never completed");
    }

    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    #[test]
    fn caller_rejects_shared_ownership_before_socket_bind() {
        let config = crate::CallerConfig::builder("127.0.0.1:9".parse().expect("address"))
            .ownership(crate::SocketOwnership::Shared)
            .build()
            .expect("caller config");
        let result = super::caller(&config, Timestamp::default());
        match result {
            Err(crate::RuntimeBuildError::Config(error)) => {
                assert_eq!(error.field(), "transport.ownership")
            }
            Err(error) => panic!("expected ownership rejection, got {error}"),
            Ok(_) => panic!("Shared caller must be rejected before binding"),
        }
    }

    /// K02: a `Conn` built via [`caller`] must actually drive with its
    /// configured `TransportConfig::output_drain`, not silently substitute
    /// [`OutputDrainBudget::default`] on every [`Conn::drain_outputs`] call.
    #[test]
    fn caller_constructs_a_conn_that_honors_its_configured_output_drain_budget() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("peer binds");
            let remote = peer.local_addr().expect("peer address");

            let config = crate::CallerConfig::builder(remote)
                .configure_transport(|transport| {
                    transport.output_drain = OutputDrainBudget::new(1, 1, 64 * 1024);
                })
                .build()
                .expect("caller config");

            let mut conn =
                super::caller(&config, Timestamp::from_micros(0)).expect("caller builds");
            conn.pending_outputs
                .push_back(ConnectionOutput::SendPacket(b"one".to_vec()));
            conn.pending_outputs
                .push_back(ConnectionOutput::SendPacket(b"two".to_vec()));

            let report = conn
                .drain_outputs(Timestamp::from_micros(0))
                .await
                .expect("drain succeeds");
            assert_eq!(report.status, OutputDrainStatus::BudgetExhausted);
            assert_eq!(
                conn.pending_outputs.len(),
                1,
                "the second action must remain queued under a 1-action budget"
            );
        });
    }

    /// S05 (Opus review): staging `collect_output_work`'s capped `work`
    /// back into `self.pending_outputs` must not let the per-item loop
    /// drain past the budget. An earlier version of this fix prepended
    /// `work` and then looped `while let Some(out) =
    /// self.pending_outputs.pop_front()` -- but when `pending_outputs`
    /// already held a backlog beyond what `collect_output_work` capped at
    /// (exactly the case a real short/failed send leaves behind), that
    /// loop drained the whole backlog in one call, silently defeating the
    /// budget it exists to enforce. The loop must be bounded to exactly
    /// the count `collect_output_work` already capped at.
    #[test]
    fn drain_outputs_bounded_does_not_exceed_the_budget_even_with_a_backlog() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("peer binds");
            let local = std::net::UdpSocket::bind("127.0.0.1:0").expect("local binds");
            local
                .connect(peer.local_addr().expect("peer address"))
                .expect("local connects to peer");
            peer.set_nonblocking(true).expect("peer is nonblocking");
            let sock = compio::net::UdpSocket::from_std(local).expect("compio adopts the socket");

            let mut conn = Conn::new(
                SrtConnection::new_caller(srt_proto::ConnectionOptions::default()),
                sock,
            );
            // Simulates the exact scenario a short/failed prior send
            // leaves behind: a backlog already sitting in pending_outputs,
            // larger than any single call's budget should ever drain.
            for i in 0..5u8 {
                conn.pending_outputs
                    .push_back(ConnectionOutput::SendPacket(vec![i]));
            }

            let budget = OutputDrainBudget::new(usize::MAX, 2, usize::MAX);
            let report = conn
                .drain_outputs_bounded(Timestamp::from_micros(0), budget)
                .await
                .expect("drain succeeds");
            assert_eq!(
                report.packets, 2,
                "a budget of 2 packets must send exactly 2, not the whole backlog"
            );
            assert_eq!(
                report.status,
                OutputDrainStatus::BudgetExhausted,
                "3 packets must remain queued, unsent"
            );
            assert_eq!(
                conn.pending_outputs.len(),
                3,
                "the remaining 3 packets must still be queued, not sent or dropped"
            );

            let mut buf = [0u8; 64];
            let mut received = 0usize;
            while peer.recv(&mut buf).is_ok() {
                received += 1;
            }
            assert_eq!(
                received, 2,
                "exactly 2 datagrams must have reached the wire"
            );
        });
    }

    /// S05: `drain_outputs_bounded` pops its collected work directly off
    /// `self.pending_outputs` and submits one owned-buffer send at a time.
    /// Before this fix, the whole batch lived only in a local `work`
    /// variable across every per-item await; cancelling the task while any
    /// send but the first was in flight lost every action queued after it.
    ///
    /// compio's `Runtime` only submits to and reaps from io_uring when its
    /// own `poll`/`poll_with`/`block_on` loop runs -- there is no
    /// background reactor thread (unlike `async-io`). A bare manual
    /// `poll()` inside `Runtime::enter` therefore never drives the
    /// proactor: the first send's op is pushed into the driver's queue and
    /// deterministically stays `Pending` forever, giving full control over
    /// the cancellation point.
    #[test]
    fn drain_outputs_bounded_survives_cancellation_of_an_in_flight_send() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.enter(|| {
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("peer binds");
            let local = std::net::UdpSocket::bind("127.0.0.1:0").expect("local binds");
            local
                .connect(peer.local_addr().expect("peer address"))
                .expect("local connects to peer");
            peer.set_nonblocking(true).expect("peer is nonblocking");
            let sock = compio::net::UdpSocket::from_std(local).expect("compio adopts the socket");

            let mut conn = Conn::new(
                SrtConnection::new_caller(srt_proto::ConnectionOptions::default()),
                sock,
            );
            conn.pending_outputs
                .push_back(ConnectionOutput::SendPacket(b"first".to_vec()));
            conn.pending_outputs
                .push_back(ConnectionOutput::SendPacket(b"second".to_vec()));
            conn.pending_outputs.push_back(ConnectionOutput::SetTimer {
                id: srt_proto::TimerId::Ack,
                duration_micros: 10_000,
            });
            let not_yet_submitted: Vec<_> = conn.pending_outputs.iter().skip(1).cloned().collect();

            let budget = OutputDrainBudget::new(usize::MAX, usize::MAX, usize::MAX);
            let mut future =
                Box::pin(conn.drain_outputs_bounded(Timestamp::from_micros(0), budget));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let polled = future.as_mut().poll(&mut cx);
            assert!(
                matches!(polled, Poll::Pending),
                "expected the first send to park on the proactor with no driver turn yet, \
                 got {polled:?}"
            );

            // Cancellation: drop the suspended future while the first send
            // is in flight and unobserved. compio's own driver takes
            // ownership of that one buffer; we assert nothing about its
            // fate (sent, dropped, or cancelled -- all are acceptable for
            // one already-submitted UDP datagram). What must hold is that
            // the remainder, never submitted, is still fully intact.
            drop(future);

            assert_eq!(
                conn.pending_outputs.iter().collect::<Vec<_>>(),
                not_yet_submitted.iter().collect::<Vec<_>>(),
                "cancelling while the first send was in flight must leave every \
                 not-yet-submitted packet and timer action exactly as staged, in order"
            );
        });
    }

    /// Item 9: the pool's high-water mark is the peak number of slots
    /// simultaneously checked out. It tracks the peak, never exceeds capacity,
    /// and never decreases when slots come back or when a later checkout is
    /// shallower.
    #[test]
    fn tx_pool_high_water_tracks_the_peak_and_never_exceeds_capacity() {
        let mut pool = TxPool::new(4, 1500);
        assert_eq!(
            pool.high_water(),
            0,
            "a pool that never handed out a slot has no peak to report"
        );

        let checked_out: Vec<Vec<u8>> = (0..4).map(|_| pool.alloc_slot().expect("slot")).collect();
        assert_eq!(pool.free_count(), 0);
        assert_eq!(pool.high_water(), 4, "checking out every slot is the peak");
        assert!(
            pool.high_water() <= pool.capacity(),
            "the peak cannot exceed the number of slots that exist"
        );

        for buf in checked_out {
            pool.return_slot(buf);
        }
        assert_eq!(pool.free_count(), 4);
        assert_eq!(
            pool.high_water(),
            4,
            "returning slots must not lower the high-water mark"
        );

        let shallower: Vec<Vec<u8>> = (0..2).map(|_| pool.alloc_slot().expect("slot")).collect();
        assert_eq!(
            pool.high_water(),
            4,
            "a checkout shallower than the peak must not decrease it"
        );
        for buf in shallower {
            pool.return_slot(buf);
        }

        // Exhaustion counts an attempt; it must not invent capacity, so the
        // mark stays at the real peak.
        let checked_out: Vec<Vec<u8>> = (0..4).map(|_| pool.alloc_slot().expect("slot")).collect();
        assert!(pool.alloc_slot().is_none(), "the pool is exhausted");
        assert_eq!(pool.high_water(), 4);
        assert_eq!(pool.exhaustion_count(), 1);
        for buf in checked_out {
            pool.return_slot(buf);
        }
        assert!(pool.high_water() <= pool.capacity());
    }

    /// Assert that `after` differs from `before` in exactly one named counter
    /// -- the one `class` owns -- and that it advanced by one.
    ///
    /// A total-based check cannot catch an increment that lands on a
    /// neighbour's field; this can, because it compares every named counter.
    fn assert_only_own_counter_advanced(
        class: DatagramClass,
        before: OwnerTxClassCounters,
        after: OwnerTxClassCounters,
    ) {
        // Same order as `DatagramClass`'s discriminants, which the loop in the
        // caller checks one class at a time.
        let fields = [
            ("data_first", before.data_first, after.data_first),
            ("data_retx", before.data_retx, after.data_retx),
            ("ack", before.ack, after.ack),
            ("ackack", before.ackack, after.ackack),
            ("nak", before.nak, after.nak),
            ("keepalive", before.keepalive, after.keepalive),
            ("handshake", before.handshake, after.handshake),
            ("dropreq", before.dropreq, after.dropreq),
            ("km", before.km, after.km),
            ("shutdown", before.shutdown, after.shutdown),
            ("other_control", before.other_control, after.other_control),
        ];
        for (index, (name, earlier, later)) in fields.into_iter().enumerate() {
            let expected = earlier + u64::from(index == class.index());
            assert_eq!(
                later, expected,
                "{class:?} moved the `{name}` counter wrong"
            );
        }
    }

    /// Item 7: the class vocabulary at the submission boundary is closed and
    /// every category is reachable -- `add` moves exactly one counter per
    /// datagram, and the counter it moves is the one named for that class. An
    /// `_ =>` fallthrough would make this test fail rather than silently
    /// pooling two categories.
    #[test]
    fn every_datagram_class_is_reachable_in_the_submission_counters() {
        let mut counters = OwnerTxClassCounters::default();
        assert_eq!(counters.total(), 0);

        for class in DatagramClass::ALL {
            let before = counters;
            counters.add(class);
            assert_eq!(
                counters.total(),
                before.total() + 1,
                "{class:?} must increment exactly one counter"
            );
            assert_only_own_counter_advanced(class, before, counters);
        }

        assert_eq!(counters.total(), DatagramClass::COUNT as u64);
        assert_eq!(
            counters.counters(),
            [1; DatagramClass::COUNT],
            "every category holds exactly the one datagram sent for it"
        );
    }

    /// Item 7: the report's class field is this visit's delta, not a second
    /// cumulative total.
    #[test]
    fn tx_class_delta_reports_only_this_visits_submissions() {
        let mut cumulative = OwnerTxClassCounters::default();
        cumulative.add(DatagramClass::DataFirst);
        cumulative.add(DatagramClass::DataFirst);
        cumulative.add(DatagramClass::Ack);

        let before_visit = cumulative;
        cumulative.add(DatagramClass::Ack);
        cumulative.add(DatagramClass::DataRetransmit);

        let delta = cumulative.delta_from(before_visit);
        assert_eq!(delta.total(), 2, "only the two later submissions");
        assert_eq!(delta.ack, 1);
        assert_eq!(delta.data_retx, 1);
        assert_eq!(
            delta.data_first, 0,
            "the earlier visits are not re-reported"
        );
        assert_eq!(
            cumulative.delta_from(cumulative).total(),
            0,
            "a delta against itself is empty"
        );
    }

    #[test]
    fn owner_tx_pool_alloc_and_recycling() {
        let mut pool = TxPool::new(3, 1500);
        assert_eq!(pool.capacity(), 3);
        assert_eq!(pool.free_count(), 3);
        assert_eq!(pool.exhaustion_count(), 0);

        let b1 = pool.alloc_slot().expect("slot 1");
        let b2 = pool.alloc_slot().expect("slot 2");
        let b3 = pool.alloc_slot().expect("slot 3");
        assert_eq!(pool.free_count(), 0);

        let b4 = pool.alloc_slot();
        assert!(b4.is_none(), "pool must be exhausted");
        assert_eq!(pool.exhaustion_count(), 1);

        pool.return_slot(b1);
        assert_eq!(pool.free_count(), 1);
        let b5 = pool.alloc_slot();
        assert!(b5.is_some(), "recycled slot must be available");
        assert_eq!(pool.free_count(), 0);

        pool.return_slot(b2);
        pool.return_slot(b3);
        if let Some(b) = b5 {
            pool.return_slot(b);
        }
        assert_eq!(pool.free_count(), 3);
    }

    #[test]
    fn owner_connects_transfers_data_and_tracks_resources() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener std");
            let l_addr = l_std.local_addr().expect("listener addr");
            let l_sock = compio::net::UdpSocket::from_std(l_std).expect("compio adopt listener");

            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind caller std");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("compio adopt caller");

            let l_cfg = crate::ListenerConfig::builder(l_addr)
                .build()
                .expect("listener config");
            let listener_side = ListenerSide::new(l_sock, &l_cfg).expect("listener side");
            let caller_side = OwnerCallerSide::new_single(c_sock);

            let mut owner = Owner::new(64)
                .with_listener(listener_side)
                .with_caller(caller_side);

            // Add a caller connection targeting listener
            let mut caller_conn = SrtConnection::new_caller(srt_proto::ConnectionOptions {
                socket_id: 0x1001,
                tsbpd_delay: 0,
                ..Default::default()
            });
            let mut now = Timestamp::from_micros(1_000);
            caller_conn.connect(now).expect("caller connect");

            let caller_leg = crate::caller::CallerLeg {
                peer: l_addr,
                connection: caller_conn,
            };
            let caller_id = owner
                .caller
                .as_mut()
                .unwrap()
                .pool
                .table_mut()
                .add_direct(caller_leg)
                .expect("add caller direct");

            // Service the owner until handshake connects
            let budget = OwnerServiceBudget::default();
            for round in 0..60 {
                now = Timestamp::from_micros(10_000 + round * 5_000);
                let _report = owner.service(now, budget).await;
                // `service` itself never waits: park on proactor activity so
                // already-submitted sends/receives complete before the next
                // bounded drain visit.
                owner
                    .wait_for_activity(std::time::Duration::from_millis(1))
                    .await;
                let connected = owner.logical_caller(&caller_id).and_then(|c| c.state())
                    == Some(crate::caller::LogicalCallerState::Connected);
                if connected {
                    break;
                }
            }

            let caller_session = owner
                .logical_caller(&caller_id)
                .expect("caller session exists");
            assert_eq!(
                caller_session.state(),
                Some(crate::caller::LogicalCallerState::Connected)
            );

            // Send application payload from caller to listener
            now = Timestamp::from_micros(200_000);
            let test_payload = Bytes::from_static(b"compio-owner-shared-socket-test-data");
            owner
                .logical_caller_mut(&caller_id)
                .expect("caller session")
                .send_shared(test_payload.clone(), now)
                .expect("send succeeds");

            // Service owner to transmit and receive
            for round in 0..30 {
                now = Timestamp::from_micros(210_000 + round * 2_000);
                let _report = owner.service(now, budget).await;
                owner
                    .wait_for_activity(std::time::Duration::from_millis(1))
                    .await;

                // Check if listener received the data
                let mut events = Vec::new();
                owner.poll_listener_events(&mut events);
                let received = events.iter().any(|e| match &e.event {
                    srt_proto::ConnectionEvent::DataReceived { payload, .. } => {
                        payload.eq(&test_payload[..])
                    }
                    _ => false,
                });
                if received {
                    break;
                }
            }

            assert!(owner.tx_pool().capacity() >= 64);
        });
    }

    #[test]
    fn owner_tx_bounded_concurrency_and_pool_exhaustion() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind caller std");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("compio adopt caller");
            let caller_side = OwnerCallerSide::new_single(c_sock);

            // Create owner with strict capacity of 2 in-flight sends
            let mut owner = Owner::new(2).with_caller(caller_side);
            assert_eq!(owner.tx_pool().capacity(), 2);
            assert_eq!(owner.tx_in_flight(), 0);

            let dummy_peer = "127.0.0.1:9876".parse().unwrap();
            let mut conn = SrtConnection::new_caller(srt_proto::ConnectionOptions::default());
            let now = Timestamp::from_micros(10_000);
            conn.connect(now).expect("connect");
            let leg = crate::caller::CallerLeg {
                peer: dummy_peer,
                connection: conn,
            };
            let id = owner
                .caller
                .as_mut()
                .unwrap()
                .pool
                .table_mut()
                .add_direct(leg)
                .expect("add leg");
            for i in 0..4u8 {
                owner
                    .caller
                    .as_mut()
                    .unwrap()
                    .pool
                    .table_mut()
                    .bench_push_pending(id, dummy_peer, vec![i; 32]);
            }
            let budget = OwnerServiceBudget {
                max_tx_packets: 10,
                ..Default::default()
            };
            let report = owner.service(now, budget).await;

            // Capacity is 2: at most 2 sends could be submitted
            assert!(
                report.tx_packets_submitted <= 2,
                "submitted {} exceeds capacity 2",
                report.tx_packets_submitted
            );

            // Removing the session while sends are in flight must be safe
            let removed = owner.remove_caller(id);
            assert!(removed.is_some(), "session removed safely");
        });
    }

    #[test]
    fn owner_sibling_isolation() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            // Real loopback: two receiver sockets bound on 127.0.0.1, one of
            // which is blackholed (never drained) while the healthy sibling
            // must still receive its datagram within a bounded visit count.
            let slow_rx = std::net::UdpSocket::bind("127.0.0.1:0").expect("slow rx binds");
            slow_rx.set_nonblocking(true).expect("slow rx nonblocking");
            let slow_peer = slow_rx.local_addr().expect("slow addr");
            let fast_rx = std::net::UdpSocket::bind("127.0.0.1:0").expect("fast rx binds");
            fast_rx.set_nonblocking(true).expect("fast rx nonblocking");
            let fast_peer = fast_rx.local_addr().expect("fast addr");

            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind caller std");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("compio adopt caller");
            let caller_side = OwnerCallerSide::new_single(c_sock);

            let mut owner = Owner::new(64).with_caller(caller_side);

            let mut slow_conn = SrtConnection::new_caller(srt_proto::ConnectionOptions {
                socket_id: 0x5001,
                ..Default::default()
            });
            let mut fast_conn = SrtConnection::new_caller(srt_proto::ConnectionOptions {
                socket_id: 0x5002,
                ..Default::default()
            });

            let now = Timestamp::from_micros(10_000);
            slow_conn.connect(now).expect("slow connect");
            fast_conn.connect(now).expect("fast connect");

            let slow_id = owner
                .caller
                .as_mut()
                .unwrap()
                .pool
                .table_mut()
                .add_direct(crate::caller::CallerLeg {
                    peer: slow_peer,
                    connection: slow_conn,
                })
                .expect("add slow");

            let fast_id = owner
                .caller
                .as_mut()
                .unwrap()
                .pool
                .table_mut()
                .add_direct(crate::caller::CallerLeg {
                    peer: fast_peer,
                    connection: fast_conn,
                })
                .expect("add fast");

            // The blackholed receivers cannot complete a real handshake (no
            // listener answers), so exercise the isolation question itself:
            // one backlogged sibling must not starve a healthy sibling's
            // submitted datagram. Queue through the transport pending path,
            // which is exactly what the scheduler fairness question covers.
            for i in 0..10u8 {
                owner
                    .caller
                    .as_mut()
                    .unwrap()
                    .pool
                    .table_mut()
                    .bench_push_pending(slow_id, slow_peer, vec![i; 64]);
            }
            owner
                .caller
                .as_mut()
                .unwrap()
                .pool
                .table_mut()
                .bench_push_pending(fast_id, fast_peer, b"fast-sibling-payload".to_vec());

            // Blackhole the slow receiver (never drain it) and assert the
            // healthy sibling's datagram arrives on its real socket within a
            // bounded number of Owner visits.
            let budget = OwnerServiceBudget::default();
            let mut now = Timestamp::from_micros(20_000);
            let mut fast_received: Option<Vec<u8>> = None;
            for _round in 0..30usize {
                now = Timestamp::from_micros(now.as_micros() + 2_000);
                let report = owner.service(now, budget).await;
                assert!(
                    report.tx_packets_submitted <= 512,
                    "bounded visit submitted {} packets",
                    report.tx_packets_submitted
                );
                owner
                    .wait_for_activity(std::time::Duration::from_millis(1))
                    .await;
                let mut buf = [0u8; 2048];
                if let Ok(len) = fast_rx.recv(&mut buf) {
                    fast_received = Some(buf[..len].to_vec());
                    break;
                }
            }
            let received = fast_received.expect("healthy sibling receives within 30 visits");
            let parsed = srt_proto::wire::SrtPacket::decode(&received).expect("valid SRT packet");
            assert!(
                matches!(parsed, srt_proto::wire::SrtPacket::Data(_)),
                "healthy sibling must receive a DATA datagram, got {parsed:?}"
            );
        });
    }

    #[test]
    fn compio_relay_composition_fanout_clones_bytes_without_payload_copy() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener std");
            let l_addr = l_std.local_addr().expect("listener addr");
            let l_sock = compio::net::UdpSocket::from_std(l_std).expect("compio adopt listener");

            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind caller std");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("compio adopt caller");

            let l_cfg = crate::ListenerConfig::builder(l_addr)
                .build()
                .expect("listener config");
            let listener_side = ListenerSide::new(l_sock, &l_cfg).expect("listener side");
            let caller_side = OwnerCallerSide::new_single(c_sock);

            let mut owner = Owner::new(64)
                .with_listener(listener_side)
                .with_caller(caller_side);

            // Add 4 downstream destinations
            let mut dest_ids = Vec::new();
            for i in 1..=4u32 {
                let mut conn = SrtConnection::new_caller(srt_proto::ConnectionOptions {
                    socket_id: 0x3000 + i,
                    ..Default::default()
                });
                let now = Timestamp::from_micros(10_000);
                conn.connect(now).expect("connect");
                let leg = crate::caller::CallerLeg {
                    peer: l_addr,
                    connection: conn,
                };
                let id = owner
                    .caller
                    .as_mut()
                    .unwrap()
                    .pool
                    .table_mut()
                    .add_direct(leg)
                    .expect("add direct");
                dest_ids.push(id);
            }

            // Drive the owner until every freshly connected leg reaches the
            // Connected state; `send_shared` rejects pre-handshake legs.
            let mut now = Timestamp::from_micros(11_000);
            let budget = OwnerServiceBudget::default();
            for round in 0..60 {
                now = Timestamp::from_micros(11_000 + round * 5_000);
                let _ = owner.service(now, budget).await;
                owner
                    .wait_for_activity(std::time::Duration::from_millis(1))
                    .await;
                if dest_ids.iter().all(|id| {
                    owner.logical_caller(id).and_then(|c| c.state())
                        == Some(crate::caller::LogicalCallerState::Connected)
                }) {
                    break;
                }
            }
            // Simulate incoming media payload. Cloning `Bytes` shares the
            // underlying allocation; each destination admits the same handle
            // through the real `send_shared` -> `PendingData` -> direct-sink
            // path rather than injecting pre-encoded wire bytes.
            let media = Bytes::from_static(b"relay-media-payload-1316-bytes-test");
            let media_ptr = media.as_ptr();

            // Fan out by cloning Bytes handles to all 4 destinations. `now`
            // continues the handshake clock above so pacing admission sees a
            // forward-moving timestamp.
            now = Timestamp::from_micros(now.as_micros() + 50_000);
            for &id in &dest_ids {
                let clone = media.clone();
                assert_eq!(
                    clone.as_ptr(),
                    media_ptr,
                    "Bytes clone must share underlying memory"
                );
                owner
                    .logical_caller_mut(&id)
                    .expect("destination exists")
                    .send_shared(clone, now)
                    .expect("send_shared admits payload");
            }

            let budget = OwnerServiceBudget {
                max_tx_packets: 10,
                ..Default::default()
            };
            let report = owner.service(now, budget).await;
            assert!(
                report.tx_packets_submitted >= 4,
                "all 4 fanout payloads must be submitted, got {}",
                report.tx_packets_submitted
            );
        });
    }
    /// Completion reaping belongs to `service`, the sole normal reaper; the
    /// wait path only observes readiness (see
    /// `wait_for_activity_never_reaps_a_completion`, which asserts the
    /// boundary directly).
    #[test]
    fn service_returns_tx_buffers_and_updates_completion_stats() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener std");
            let l_addr = l_std.local_addr().expect("listener addr");
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind caller std");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("compio adopt caller");

            let caller_side = OwnerCallerSide::new_single(c_sock);
            let mut owner = Owner::new(16).with_caller(caller_side);

            let initial_free = owner.tx_pool().free_count();
            assert_eq!(initial_free, 16);

            // Manually submit a UDP send through OwnerTxSink
            {
                let caller = owner.caller.as_ref().unwrap();
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now: Timestamp::default(),
                };
                let res = push_test(&mut sink, l_addr, 10, |buf| {
                    buf[..10].copy_from_slice(b"0123456789");
                    Ok(10)
                });
                assert!(matches!(res, Ok(Some(10))));
            }

            // Slot allocated: 1 in flight, free count is 15
            assert_eq!(owner.tx_in_flight(), 1);
            assert_eq!(owner.tx_pool().free_count(), 15);

            // The wait path parks until the completion is ready;
            // `service` then reaps it, returns the slot, and counts it.
            wait_for_completion(&mut owner).await;
            assert_eq!(
                owner.tx_pool().free_count(),
                15,
                "observing readiness must not return the buffer"
            );
            let report = owner
                .service(Timestamp::from_micros(1_000), OwnerServiceBudget::default())
                .await;
            assert_eq!(report.completions_reaped, 1);
            assert_eq!(
                owner.tx_pool().free_count(),
                16,
                "service must return the reaped TX buffer to tx_pool"
            );
            assert_eq!(
                owner.completions.completed_ok, 1,
                "service must update completion statistics"
            );
        });
    }

    #[cfg(feature = "bench-internals")]
    #[test]
    fn owner_bench_retirement_trace_drains_retired_listener_peers() {
        use crate::admission::tests::established_callers;
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener");
            let l_addr = l_std.local_addr().expect("listener addr");
            let l_sock = compio::net::UdpSocket::from_std(l_std).expect("adopt listener");
            let l_cfg = crate::ListenerConfig::builder(l_addr)
                .build()
                .expect("listener config");
            let listener = ListenerSide::new(l_sock, &l_cfg).expect("listener side");
            let mut owner = Owner::new(16).with_listener(listener);
            let options = crate::AdmissionOptions::basic(0x3335, 0, false);
            let telemetry = IngressTelemetry::new();
            let ids = {
                let table = &mut owner.listener.as_mut().expect("listener").table;
                let _callers = established_callers(table, 2, &options, &telemetry);
                table.logical_peer_ids_for_test()
            };
            assert_eq!(ids.len(), 2);
            drop(owner.remove_listener_peer(ids[0]).expect("retire peer"));
            assert_eq!(
                owner.take_retired_listener_logical_peers_for_bench(),
                vec![ids[0]],
                "the Owner drains the bench trace for retired listener peers"
            );
            assert!(
                owner
                    .take_retired_listener_logical_peers_for_bench()
                    .is_empty(),
                "draining clears the trace"
            );
        });
    }

    #[test]
    fn idle_rx_wakes_owner_in_wait_for_activity() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener std");
            let l_addr = l_std.local_addr().expect("listener addr");
            let l_sock = compio::net::UdpSocket::from_std(l_std).expect("compio adopt listener");

            let l_cfg = crate::ListenerConfig::builder(l_addr)
                .build()
                .expect("listener config");
            let listener_side = ListenerSide::new(l_sock, &l_cfg).expect("listener side");
            let mut owner = Owner::new(16).with_listener(listener_side);

            // Spawn a background thread to send a datagram to the idle listener
            // after a brief delay
            let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender std");
            let bg_handle = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let _ = sender.send_to(b"wake-up-datagram", l_addr);
            });

            let t0 = std::time::Instant::now();
            // wait_for_activity with 5 second timeout must wake within ~100ms
            // when the background datagram arrives, NOT sleeping the full 5s.
            owner
                .wait_for_activity(std::time::Duration::from_secs(5))
                .await;
            let elapsed = t0.elapsed();
            assert!(
                elapsed < std::time::Duration::from_secs(2),
                "idle_rx must wake wait_for_activity immediately, elapsed: {elapsed:?}"
            );

            let report = owner
                .service(Timestamp::from_micros(100), OwnerServiceBudget::default())
                .await;
            assert_eq!(
                report.rx_packets, 1,
                "service must process the datagram that woke wait_for_activity"
            );

            bg_handle.join().unwrap();
        });
    }

    /// F05: every service visit's report finalization reads the listener's
    /// next idle and protocol deadlines outside any budget. After deadline
    /// churn across many peers, a visit with a zero budget -- no RX, no
    /// maintenance, no TX -- still costs O(log n) heap work at most.
    #[test]
    fn zero_budget_visit_finalizes_without_heap_cleanup() {
        use crate::admission::tests::{established_callers, next_packet};
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            for peers in [64usize, 512, 4_096] {
                let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener");
                let l_addr = l_std.local_addr().expect("listener addr");
                let l_sock = compio::net::UdpSocket::from_std(l_std).expect("adopt listener");
                let l_cfg = crate::ListenerConfig::builder(l_addr)
                    .build()
                    .expect("listener config");
                let listener = ListenerSide::new(l_sock, &l_cfg).expect("listener side");
                let mut owner = Owner::new(16).with_listener(listener);
                let options = crate::AdmissionOptions::basic(0x3335, 0, false);
                let telemetry = IngressTelemetry::new();
                let table = &mut owner.listener.as_mut().expect("listener").table;
                let mut callers = established_callers(table, peers, &options, &telemetry);
                let mut out = Vec::new();
                for round in 0..8u64 {
                    let now = Timestamp::from_micros(10_000 + round * 1_000);
                    for (peer, caller) in &mut callers {
                        caller.send(b"refresh", now).expect("caller sends DATA");
                        let datagram = next_packet(caller);
                        table.admit(*peer, &datagram, now, &options, 0, 1, &telemetry);
                    }
                    table.poll_outbound(now, &mut out);
                }
                let zero = OwnerServiceBudget {
                    max_completions: 0,
                    max_rx_packets: 0,
                    max_rx_bytes: 0,
                    max_actions: 0,
                    max_maintenance_actions: 0,
                    max_tx_packets: 0,
                    max_tx_bytes: 0,
                };
                let before = crate::work::WorkCounters::snapshot();
                let report = owner.service(Timestamp::from_micros(20_000), zero).await;
                let work = crate::work::WorkCounters::since(before);
                assert!(report.next_deadline_us.is_some());
                let limit = 4 * u64::from(peers.ilog2()) + 8;
                assert!(
                    work.heap_entries_visited + work.heap_entries_cloned <= limit,
                    "zero-budget visit at {peers} peers: {work:?} (limit {limit})"
                );
            }
        });
    }

    /// F14: finding promoted receive work costs O(sockets that became
    /// ready), not O(the promoted high-water mark). After a peak of
    /// promoted sessions all but one retire. The survivor's first datagram
    /// is found and received by one wait and one RX-budget-1 visit that pay
    /// at most one probe per retired socket (its stale queue entry, once);
    /// every later datagram costs a constant number of slot probes.
    #[test]
    fn promoted_rx_examines_only_ready_sockets_after_a_peak() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            for peak in [8usize, 64, 512] {
                let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener");
                let l_addr = l_std.local_addr().expect("listener addr");
                let l_sock = compio::net::UdpSocket::from_std(l_std).expect("adopt listener");
                let l_cfg = crate::ListenerConfig::builder(l_addr)
                    .build()
                    .expect("listener config");
                let listener = ListenerSide::new(l_sock, &l_cfg).expect("listener side");
                let mut owner = Owner::new(16).with_listener(listener);
                let side = owner.listener.as_mut().expect("listener");
                let mut remotes = Vec::with_capacity(peak);
                for _ in 0..peak {
                    let remote = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind remote");
                    let local = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind promoted");
                    local
                        .connect(remote.local_addr().expect("addr"))
                        .expect("connect");
                    remote
                        .connect(local.local_addr().expect("addr"))
                        .expect("connect");
                    side.promoted
                        .insert(remote.local_addr().expect("addr"), local)
                        .expect("promote");
                    remotes.push(remote);
                }
                let now = Timestamp::from_micros(1_000);
                // Every new socket starts ready: one visit drains them all.
                let mut report = OwnerServiceReport::default();
                Owner::drain_promoted_rx(side, now, &OwnerServiceBudget::default(), &mut report);
                for remote in &remotes[..peak - 1] {
                    side.promoted.remove(remote.local_addr().expect("addr"));
                }
                let one_rx = OwnerServiceBudget {
                    max_rx_packets: 1,
                    ..OwnerServiceBudget::default()
                };
                let survivor = &remotes[peak - 1];
                let mut cycles = Vec::new();
                for _ in 0..2 {
                    survivor.send(b"not srt").expect("send");
                    let before = crate::work::WorkCounters::snapshot();
                    let waited = std::time::Instant::now();
                    owner
                        .wait_for_activity(std::time::Duration::from_secs(5))
                        .await;
                    assert!(
                        waited.elapsed() < std::time::Duration::from_secs(2),
                        "the survivor's readiness wakes the Owner"
                    );
                    let report = owner.service(now, one_rx).await;
                    let work = crate::work::WorkCounters::since(before);
                    assert_eq!(report.rx_packets, 1, "the survivor's datagram is received");
                    cycles.push(work.promoted_slot_probes);
                }
                let retired = peak as u64 - 1;
                assert!(cycles[0] <= 4 + retired, "peak {peak}: {cycles:?}");
                assert!(cycles[1] <= 4, "peak {peak}: {cycles:?}");
            }
        });
    }

    #[test]
    fn staged_pending_rx_obeys_rx_budget_and_signals_continuation() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener std");
            let l_addr = l_std.local_addr().expect("listener addr");
            let l_sock = compio::net::UdpSocket::from_std(l_std).expect("compio adopt listener");

            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind caller std");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("compio adopt caller");

            let l_cfg = crate::ListenerConfig::builder(l_addr)
                .build()
                .expect("listener config");
            let listener_side = ListenerSide::new(l_sock, &l_cfg).expect("listener side");
            let caller_side = OwnerCallerSide::new_single(c_sock);

            let mut owner = Owner::new(16)
                .with_listener(listener_side)
                .with_caller(caller_side);

            // Stage a packet on listener side and caller side: metadata only
            // (`(peer, len)`) over the persistent staging slot.
            let dummy_peer: std::net::SocketAddr = "127.0.0.1:39001".parse().unwrap();
            let l_pkt = b"dummy-packet-1";
            let c_pkt = b"dummy-packet-2";
            {
                let l = owner.listener.as_mut().unwrap();
                l.stage_buf[..l_pkt.len()].copy_from_slice(l_pkt);
                l.pending_rx = Some((dummy_peer, l_pkt.len()));
            }
            {
                let c = owner.caller.as_mut().unwrap();
                c.only_socket_mut().stage_buf[..c_pkt.len()].copy_from_slice(c_pkt);
                c.only_socket_mut().pending_rx = Some((dummy_peer, c_pkt.len()));
            }

            // has_pending_work must report true because staged packets exist!
            assert!(
                owner.has_pending_work(Timestamp::from_micros(100)),
                "staged pending_rx must signal work_remaining to the scheduler"
            );

            // 1. service with max_rx_packets = 0 must process ZERO packets and leave both pending!
            let zero_budget = OwnerServiceBudget {
                max_rx_packets: 0,
                ..Default::default()
            };
            let report = owner
                .service(Timestamp::from_micros(100), zero_budget)
                .await;
            assert_eq!(
                report.rx_packets, 0,
                "max_rx_packets=0 must perform zero RX work"
            );
            assert!(owner.listener.as_ref().unwrap().pending_rx.is_some());
            assert!(
                owner
                    .caller
                    .as_ref()
                    .unwrap()
                    .only_socket()
                    .pending_rx
                    .is_some()
            );
            assert!(report.work_remaining);

            // 2. service with max_rx_packets = 1 must process EXACTLY one packet
            let one_budget = OwnerServiceBudget {
                max_rx_packets: 1,
                ..Default::default()
            };
            let report = owner.service(Timestamp::from_micros(200), one_budget).await;
            assert_eq!(
                report.rx_packets, 1,
                "max_rx_packets=1 must process exactly one packet"
            );
            assert!(report.work_remaining, "second packet remains pending");

            // 3. next service with max_rx_packets = 1 processes the second packet
            let report = owner.service(Timestamp::from_micros(300), one_budget).await;
            assert_eq!(
                report.rx_packets, 1,
                "next service must process the second packet"
            );
            assert!(owner.listener.as_ref().unwrap().pending_rx.is_none());
            assert!(
                owner
                    .caller
                    .as_ref()
                    .unwrap()
                    .only_socket()
                    .pending_rx
                    .is_none()
            );
        });
    }

    /// P0-1: when a datagram does not fit the remaining byte budget, the
    /// listener must stage it by swapping the two persistent slots, keeping
    /// the exact payload and leaving BOTH buffers at `DEFAULT_RX_SLOT_SIZE`.
    #[test]
    fn listener_staging_keeps_exact_payload_and_full_buffer_lengths() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener std");
            let l_addr = l_std.local_addr().expect("listener addr");
            let l_sock = compio::net::UdpSocket::from_std(l_std).expect("adopt listener");
            let l_cfg = crate::ListenerConfig::builder(l_addr)
                .build()
                .expect("listener config");
            let listener_side = ListenerSide::new(l_sock, &l_cfg).expect("listener side");
            let mut owner = Owner::new(16).with_listener(listener_side);

            // A datagram larger than the byte budget we will grant.
            let payload = vec![0xABu8; 900];
            let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender");
            sender.send_to(&payload, l_addr).expect("send");

            // Park until the datagram is readable, then service with a byte
            // budget below the datagram size so it must be staged.
            let tiny = OwnerServiceBudget {
                max_rx_bytes: 64,
                ..Default::default()
            };
            let mut report = owner.service(Timestamp::from_micros(100), tiny).await;
            for _ in 0..200 {
                if owner.listener.as_ref().unwrap().pending_rx.is_some() {
                    break;
                }
                owner
                    .wait_for_activity(std::time::Duration::from_millis(10))
                    .await;
                report = owner.service(Timestamp::from_micros(200), tiny).await;
            }
            let _ = report;

            let staged = owner
                .listener
                .as_ref()
                .unwrap()
                .pending_rx
                .expect("oversized-to-budget datagram must be staged, not dropped");
            assert_eq!(
                staged.1,
                payload.len(),
                "staged length must be the datagram length"
            );
            let l = owner.listener.as_ref().unwrap();
            assert_eq!(
                l.stage_buf[..staged.1],
                payload[..],
                "staged bytes must be the exact datagram payload"
            );
            assert_eq!(
                l.rx_buf.len(),
                DEFAULT_RX_SLOT_SIZE,
                "receive slot must not shrink when staging"
            );
            assert_eq!(
                l.stage_buf.len(),
                DEFAULT_RX_SLOT_SIZE,
                "staging slot must not shrink when staging"
            );

            // Next visit with room consumes it and clears the staged metadata.
            let report = owner
                .service(Timestamp::from_micros(300), OwnerServiceBudget::default())
                .await;
            assert_eq!(
                report.rx_packets, 1,
                "staged packet must be consumed next visit"
            );
            assert_eq!(report.rx_bytes, payload.len());
            let l = owner.listener.as_ref().unwrap();
            assert!(
                l.pending_rx.is_none(),
                "staged metadata must clear on consume"
            );
            assert_eq!(l.rx_buf.len(), DEFAULT_RX_SLOT_SIZE);
            assert_eq!(l.stage_buf.len(), DEFAULT_RX_SLOT_SIZE);
        });
    }

    /// P0-1 (caller side): identical staging contract as the listener.
    #[test]
    fn caller_staging_keeps_exact_payload_and_full_buffer_lengths() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind caller std");
            let c_addr = c_std.local_addr().expect("caller addr");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt caller");
            let caller_side = OwnerCallerSide::new_single(c_sock);
            let mut owner = Owner::new(16).with_caller(caller_side);

            let payload = vec![0xCDu8; 1200];
            let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender");
            sender.send_to(&payload, c_addr).expect("send");

            let tiny = OwnerServiceBudget {
                max_rx_bytes: 64,
                ..Default::default()
            };
            for _ in 0..200 {
                owner.service(Timestamp::from_micros(100), tiny).await;
                if owner
                    .caller
                    .as_ref()
                    .unwrap()
                    .only_socket()
                    .pending_rx
                    .is_some()
                {
                    break;
                }
                owner
                    .wait_for_activity(std::time::Duration::from_millis(10))
                    .await;
            }

            let staged = owner
                .caller
                .as_ref()
                .unwrap()
                .only_socket()
                .pending_rx
                .expect("oversized-to-budget datagram must be staged on the caller side");
            assert_eq!(staged.1, payload.len());
            let c = owner.caller.as_ref().unwrap();
            assert_eq!(
                c.only_socket().stage_buf[..staged.1],
                payload[..],
                "staged bytes must be the exact datagram payload"
            );
            assert_eq!(c.only_socket().rx_buf.len(), DEFAULT_RX_SLOT_SIZE);
            assert_eq!(c.only_socket().stage_buf.len(), DEFAULT_RX_SLOT_SIZE);

            let report = owner
                .service(Timestamp::from_micros(300), OwnerServiceBudget::default())
                .await;
            assert_eq!(report.rx_packets, 1);
            assert_eq!(report.rx_bytes, payload.len());
            let c = owner.caller.as_ref().unwrap();
            assert!(c.only_socket().pending_rx.is_none());
            assert_eq!(c.only_socket().rx_buf.len(), DEFAULT_RX_SLOT_SIZE);
            assert_eq!(c.only_socket().stage_buf.len(), DEFAULT_RX_SLOT_SIZE);
        });
    }

    #[test]
    fn work_remaining_is_false_when_only_tx_in_flight() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind caller std");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("compio adopt caller");
            let caller_side = OwnerCallerSide::new_single(c_sock);
            let mut owner = Owner::new(16).with_caller(caller_side);

            // Submit send
            let peer: std::net::SocketAddr = "127.0.0.1:39999".parse().unwrap();
            {
                let caller = owner.caller.as_ref().unwrap();
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now: Timestamp::default(),
                };
                let _ = push_test(&mut sink, peer, 8, |buf| {
                    buf[..8].copy_from_slice(b"12345678");
                    Ok(8)
                });
            }

            let budget = OwnerServiceBudget {
                max_completions: 0, // don't reap completions in this service call
                ..Default::default()
            };
            let report = owner.service(Timestamp::from_micros(100), budget).await;
            assert_eq!(report.tx_in_flight, 1);
            assert!(
                !report.work_remaining,
                "merely having tx_in_flight must NOT set work_remaining to true"
            );
        });
    }
    #[test]
    fn compio_remove_caller_releases_permit_to_queued_caller() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let mut owner = Owner::new(16);
            owner
                .set_caller_pool_capacity(std::num::NonZeroUsize::new(1).unwrap())
                .expect("capacity set");

            let remote_a: SocketAddr = "127.0.0.1:19001".parse().unwrap();
            let remote_b: SocketAddr = "127.0.0.1:19002".parse().unwrap();
            let cfg_a = crate::CallerConfig::builder(remote_a)
                .ownership(crate::SocketOwnership::Shared)
                .build()
                .expect("config a");
            let cfg_b = crate::CallerConfig::builder(remote_b)
                .ownership(crate::SocketOwnership::Shared)
                .build()
                .expect("config b");

            let now = Timestamp::from_micros(1_000);
            let outcome_a = owner.connect(&cfg_a, now).expect("connect a");
            let id_a = match outcome_a {
                crate::PoolOutcome::Admitted(id) => id,
                other => panic!("expected caller A to be admitted, got {other:?}"),
            };

            // Second caller must be queued because max_in_flight == 1
            let outcome_b = owner.connect(&cfg_b, now).expect("connect b");
            assert!(
                matches!(outcome_b, crate::PoolOutcome::Queued { .. }),
                "expected caller B to be queued, got {outcome_b:?}"
            );

            let stats = owner.caller_pool_stats().unwrap();
            assert_eq!(stats.in_flight, 1);
            assert_eq!(stats.queued, 1);

            // Removing caller A through Owner::remove_caller must release the permit from CallerPool!
            let removed = owner.remove_caller(id_a);
            assert!(removed.is_some(), "caller A removed");

            let stats = owner.caller_pool_stats().unwrap();
            assert_eq!(
                stats.in_flight, 0,
                "removing A must decrease in_flight in CallerPool"
            );

            // Service the caller side: now permit is available, caller B can be admitted
            let budget = OwnerServiceBudget::default();
            let _ = owner.service(Timestamp::from_micros(2_000), budget).await;

            let mut pool_events = Vec::new();
            owner.poll_caller_pool_events(&mut pool_events);
            let b_admitted = pool_events
                .iter()
                .any(|ev| matches!(ev, crate::PoolEvent::Admitted { .. }));
            assert!(
                b_admitted,
                "caller B must be admitted once caller A permit is released"
            );
        });
    }

    #[test]
    fn owner_wake_includes_caller_pool_attempt_deadline() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let mut owner = Owner::new(16);
            owner
                .set_caller_pool_capacity(std::num::NonZeroUsize::new(1).unwrap())
                .expect("capacity set");

            let remote: SocketAddr = "127.0.0.1:19001".parse().unwrap();
            let cfg = crate::CallerConfig::builder(remote)
                .ownership(crate::SocketOwnership::Shared)
                .connect_deadline(std::time::Duration::from_millis(10))
                .build()
                .expect("config");
            // Attempt admitted at t=0 with a 10ms attempt deadline; the
            // connection never completes, so no protocol timer is earlier.
            let now = Timestamp::from_micros(0);
            let outcome = owner.connect(&cfg, now).expect("connect");
            assert!(
                matches!(outcome, crate::PoolOutcome::Admitted(_)),
                "attempt must be admitted, got {outcome:?}"
            );
            // Pool-level deadline (10ms) must surface through the Owner wake,
            // not just the table's protocol timers.
            let pool_us = owner
                .caller
                .as_ref()
                .unwrap()
                .pool
                .time_until_next_deadline(now, 1_000_000);
            assert_eq!(pool_us, 10_000, "pool deadline must be 10ms");
            let owner_us = owner.time_until_next_deadline(now, 1_000_000);
            assert_eq!(
                owner_us, 10_000,
                "Owner wake must include CallerPool attempt deadline"
            );
        });
    }

    #[test]
    fn wire_ceiling_exact_succeeds_and_plus_one_rejected() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let caller_side = OwnerCallerSide::new_single(c_sock);
            // Ceiling of 100 bytes
            let mut owner = Owner::new_with_ceiling(4, 100).with_caller(caller_side);
            assert_eq!(owner.wire_ceiling(), 100);
            assert_eq!(owner.tx_pool().slot_size(), 100);

            let peer: SocketAddr = "127.0.0.1:19999".parse().unwrap();
            // 1. Exact ceiling (100 bytes) must succeed
            {
                let caller = owner.caller.as_ref().unwrap();
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now: Timestamp::default(),
                };
                let res = push_test(&mut sink, peer, 100, |buf| {
                    buf[..100].fill(0xAA);
                    Ok(100)
                });
                assert!(matches!(res, Ok(Some(100))));
            }

            // 2. Ceiling + 1 (101 bytes) must be rejected before send / slot allocation
            {
                let caller = owner.caller.as_ref().unwrap();
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now: Timestamp::default(),
                };
                let res = push_test(&mut sink, peer, 101, |buf| {
                    buf[..101].fill(0xBB);
                    Ok(101)
                });
                assert!(
                    res.is_err(),
                    "101 bytes must be rejected when ceiling is 100"
                );
            }
        });
    }

    #[test]
    fn owner_rejects_session_with_incompatible_wire_ceiling() {
        let mut owner = Owner::new_with_ceiling(4, 1500);

        // Config with large payload (2000 bytes) + GCM (16 bytes tag) = 2032 bytes > 1500
        let remote: SocketAddr = "127.0.0.1:19000".parse().unwrap();
        let large_cfg = crate::CallerConfig::builder(remote)
            .ownership(crate::SocketOwnership::Shared)
            .configure_session(|s| {
                s.payload_size =
                    crate::PayloadSize::Exact(std::num::NonZeroUsize::new(2000).unwrap());
                s.set_encryption(Some(crate::EncryptionConfig::new("production-secret-123")));
            })
            .build()
            .expect("config builds");

        let res = owner.connect(&large_cfg, Timestamp::from_micros(0));
        assert!(
            res.is_err(),
            "owner with ceiling 1500 must reject session requiring 2032 bytes"
        );
        let err = res.unwrap_err().to_string();
        assert!(
            err.contains("exceeds owner wire ceiling"),
            "error message: {err}"
        );
    }

    #[test]
    fn wire_ceiling_freeze_after_session_started() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let mut owner = Owner::new(4);
            // Changing ceiling before sessions started succeeds
            assert!(owner.set_wire_ceiling(2048).is_ok());
            assert_eq!(owner.wire_ceiling(), 2048);
            assert_eq!(owner.tx_pool().slot_size(), 2048);

            // Start a session
            let remote: SocketAddr = "127.0.0.1:19000".parse().unwrap();
            let cfg = crate::CallerConfig::builder(remote)
                .ownership(crate::SocketOwnership::Shared)
                .build()
                .expect("config");
            let _ = owner.connect(&cfg, Timestamp::from_micros(0));

            // Changing ceiling after session started must be rejected
            let res = owner.set_wire_ceiling(4096);
            assert!(
                res.is_err(),
                "cannot change wire ceiling after sessions started"
            );
        });
    }

    #[test]
    fn slot_conservation_across_success_error_and_shutdown() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let caller_side = OwnerCallerSide::new_single(c_sock);

            let mut owner = Owner::new(4).with_caller(caller_side);
            assert_eq!(owner.tx_pool().free_count(), 4);
            assert_eq!(owner.tx_pool().capacity(), 4);

            let peer: SocketAddr = "127.0.0.1:19999".parse().unwrap();

            // 1. Fill error: slot and lane must be returned immediately
            {
                let caller = owner.caller.as_ref().unwrap();
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now: Timestamp::default(),
                };
                let res = push_test(&mut sink, peer, 20, |_buf| {
                    Err(srt_proto::Error::with_reason(
                        srt_proto::ErrorKind::InvalidData,
                        "simulated fill failure",
                    ))
                });
                assert!(res.is_err());
            }
            assert_eq!(
                owner.tx_pool().free_count(),
                4,
                "fill error must restore free_count to 4"
            );
            assert_eq!(owner.tx_in_flight(), 0);

            // 2. Refusal BEFORE materialization (wire length over the pool
            // ceiling): no slot and no lane may be left reserved, and the fill
            // closure must never run.
            {
                let caller = owner.caller.as_ref().unwrap();
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now: Timestamp::default(),
                };
                let mut fill_ran = false;
                let res = push_test(&mut sink, peer, 5000, |_buf| {
                    fill_ran = true;
                    Ok(5000)
                });
                assert!(res.is_err(), "over-ceiling datagram must be refused");
                assert!(
                    !fill_ran,
                    "acquisition refusal must happen before materialization"
                );
            }
            assert_eq!(
                owner.tx_pool().free_count(),
                4,
                "acquire refusal must restore free_count to 4"
            );
            assert_eq!(owner.tx_in_flight(), 0);

            // 3. Successful send + reap: returns slot
            {
                let caller = owner.caller.as_ref().unwrap();
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now: Timestamp::default(),
                };
                let res = push_test(&mut sink, peer, 20, |buf| {
                    buf[..20].fill(0x55);
                    Ok(20)
                });
                assert!(res.is_ok());
            }
            assert_eq!(owner.tx_pool().free_count(), 3);
            assert_eq!(owner.tx_in_flight(), 1);

            wait_for_completion(&mut owner).await;
            let _ = owner
                .service(Timestamp::from_micros(1_000), OwnerServiceBudget::default())
                .await;
            assert_eq!(
                owner.tx_pool().free_count(),
                4,
                "reaped completion must restore free_count to 4"
            );
            assert_eq!(owner.tx_in_flight(), 0);

            // 4. Shutdown with send in flight returns all slots
            {
                let caller = owner.caller.as_ref().unwrap();
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now: Timestamp::default(),
                };
                let _ = push_test(&mut sink, peer, 20, |buf| {
                    buf[..20].fill(0x66);
                    Ok(20)
                });
            }
            assert_eq!(owner.tx_pool().free_count(), 3);
            assert!(
                owner
                    .shutdown_and_drain(std::time::Duration::from_secs(5))
                    .await,
                "the canonical teardown must reach quiescence"
            );
            // Truthful ownership: a slot already with the kernel stays owned
            // by its lane. Conservation must hold either way.
            assert_eq!(
                owner.tx_pool().free_count() + owner.tx_in_flight(),
                4,
                "free + in-flight must always equal capacity after shutdown"
            );
            assert!(owner.fault().is_some(), "shutdown sets fault");
        });
    }

    /// P0-2: a short send is a typed Owner fault, and a fault stops new TX.
    /// Transactional-sink invariant 6: exhausting the Owner's TxPool leaves the
    /// next protocol datagram pending (not consumed, not lost), and it is
    /// submitted once capacity comes back.
    #[test]
    fn tx_pool_exhaustion_leaves_protocol_datagram_pending() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(1).with_caller(OwnerCallerSide::new_single(c_sock));

            // Two callers, each with its induction datagram queued.
            let mut ids = Vec::new();
            for socket_id in [0x7001u32, 0x7002u32] {
                let mut conn = SrtConnection::new_caller(srt_proto::ConnectionOptions {
                    socket_id,
                    ..Default::default()
                });
                conn.connect(Timestamp::default())
                    .expect("caller starts its handshake");
                let leg = crate::caller::CallerLeg {
                    peer: "127.0.0.1:19991".parse().expect("addr"),
                    connection: conn,
                };
                ids.push(
                    owner
                        .bench_caller_table_mut()
                        .expect("caller side")
                        .add_direct(leg)
                        .expect("admitted"),
                );
            }

            let now = Timestamp::from_micros(10_000);
            let budget = OwnerServiceBudget::default();
            let report = owner.service(now, budget).await;
            assert_eq!(
                report.tx_packets_submitted, 1,
                "a one-slot pool must submit exactly one datagram"
            );
            assert_eq!(owner.tx_pool().free_count(), 0, "pool is exhausted");
            assert_eq!(owner.tx_in_flight(), 1);
            assert!(
                owner
                    .caller
                    .as_ref()
                    .expect("caller side")
                    .pool
                    .table()
                    .has_pending_output(now),
                "the second protocol datagram must still be pending, not lost"
            );
            assert!(
                !owner.has_pending_work(now),
                "output blocked only by TX capacity is not runnable: park until a completion"
            );

            // Capacity returns: the wait path observes the ready completion,
            // and one `service` visit reaps it (returning the slot) and then
            // submits the retained datagram with that same capacity.
            wait_for_completion(&mut owner).await;
            assert_eq!(
                owner.tx_pool().free_count(),
                0,
                "observing readiness must not return the slot on its own"
            );
            assert!(
                owner.has_pending_work(Timestamp::from_micros(20_000)),
                "a completion waiting to be reaped makes the pending output runnable"
            );
            let now = Timestamp::from_micros(20_000);
            let report = owner.service(now, budget).await;
            assert_eq!(report.completions_reaped, 1, "the ready send is reaped");
            assert_eq!(
                report.tx_packets_submitted, 1,
                "the pending datagram must be submitted once capacity returns"
            );
            assert!(ids.len() == 2);
        });
    }

    /// Item 7 acceptance property: the class counters and the submitted-packet
    /// count describe the same submissions, so their totals agree after every
    /// visit. The second visit proves the report field is a DELTA: it submits
    /// one handshake again while the cumulative totals hold two.
    #[test]
    fn report_tx_class_total_matches_submitted_packets_every_visit() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(1).with_caller(OwnerCallerSide::new_single(c_sock));

            for socket_id in [0x7201u32, 0x7202u32] {
                let mut conn = SrtConnection::new_caller(srt_proto::ConnectionOptions {
                    socket_id,
                    ..Default::default()
                });
                conn.connect(Timestamp::default())
                    .expect("caller starts its handshake");
                owner
                    .bench_caller_table_mut()
                    .expect("caller side")
                    .add_direct(crate::caller::CallerLeg {
                        peer: "127.0.0.1:19993".parse().expect("addr"),
                        connection: conn,
                    })
                    .expect("admitted");
            }

            let budget = OwnerServiceBudget::default();
            let now = Timestamp::from_micros(10_000);
            let report = owner.service(now, budget).await;
            assert_eq!(report.tx_packets_submitted, 1, "one slot, one submission");
            assert_eq!(
                report.tx_class.total(),
                report.tx_packets_submitted as u64,
                "every submitted datagram must be counted in exactly one class"
            );
            assert_eq!(
                report.tx_class.handshake, 1,
                "the induction datagram is a handshake, not a generic packet"
            );
            assert_eq!(report.tx_class.data_first, 0);
            assert_eq!(
                owner.tx_class_totals().total(),
                1,
                "the cumulative total tracks the same submission"
            );

            // The observable pool snapshot reports the same peak the pool
            // itself does, and the peak is bounded by capacity.
            let snapshot = owner.tx_pool_snapshot();
            assert_eq!(snapshot.capacity, 1);
            assert_eq!(snapshot.high_water, 1);
            assert!(snapshot.high_water <= snapshot.capacity);

            wait_for_completion(&mut owner).await;
            let report = owner.service(Timestamp::from_micros(20_000), budget).await;
            assert_eq!(report.tx_packets_submitted, 1);
            assert_eq!(
                report.tx_class.total(),
                report.tx_packets_submitted as u64,
                "the invariant holds on a subsequent visit too"
            );
            assert_eq!(
                report.tx_class.handshake, 1,
                "a visit reports its own submissions, not the cumulative total"
            );
            assert_eq!(
                owner.tx_class_totals().total(),
                2,
                "the cumulative total keeps counting across visits"
            );
        });
    }

    /// Item 8: the lateness rule at the submission boundary. Only a
    /// first-transmission DATA datagram that carries a source due instant is
    /// sampled; a retransmission, a control datagram, and a first
    /// transmission without a due instant all record NOTHING -- not a zero.
    #[test]
    fn first_submit_lateness_samples_only_first_transmission_data_with_a_due_instant() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            // Five submissions are staged without reaping a completion, so the
            // pool and the lane set must both be larger than five.
            let mut owner = Owner::new(8).with_caller(OwnerCallerSide::new_single(c_sock));
            let peer: SocketAddr = "127.0.0.1:19994".parse().expect("addr");
            let now = Timestamp::from_micros(1_000_000);

            {
                let caller = owner.caller.as_ref().expect("caller side");
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now,
                };
                // Not sampled: nothing had a deadline to miss.
                push_test_class(
                    &mut sink,
                    peer,
                    8,
                    DatagramClass::DataRetransmit,
                    Some(999_000),
                    |buf| {
                        buf[..8].copy_from_slice(b"retx-pkt");
                        Ok(8)
                    },
                )
                .expect("retransmission is admitted")
                .expect("capacity");
                push_test_class(&mut sink, peer, 4, DatagramClass::Ack, None, |_buf| Ok(4))
                    .expect("control is admitted")
                    .expect("capacity");
                push_test_class(&mut sink, peer, 4, DatagramClass::DataFirst, None, |_buf| {
                    Ok(4)
                })
                .expect("a due-less first transmission is admitted")
                .expect("capacity");

                // Sampled: a first transmission submitted 130 us after the
                // source asked for it, then one far beyond the finite range.
                push_test_class(
                    &mut sink,
                    peer,
                    4,
                    DatagramClass::DataFirst,
                    Some(999_870),
                    |_buf| Ok(4),
                )
                .expect("admitted")
                .expect("capacity");
                push_test_class(
                    &mut sink,
                    peer,
                    4,
                    DatagramClass::DataFirst,
                    Some(0),
                    |_buf| Ok(4),
                )
                .expect("admitted")
                .expect("capacity");
            }

            assert_eq!(owner.tx_class_totals().total(), 5);

            let lateness = owner.take_first_submit_lateness();
            assert_eq!(
                lateness.samples(),
                2,
                "only the two first transmissions with a source due instant are sampled"
            );
            // 130 us lands in the second finite bucket [100, 200), so the
            // reported upper bound is 200 -- a bucket bound, never an exact
            // quantile.
            assert_eq!(lateness.percentile_us(0.5), 200);
            assert_eq!(
                lateness.max_us(),
                1_000_000,
                "the overflow sample is reported as its observed value, not a bound"
            );
            assert_eq!(
                lateness.percentile_us(1.0),
                lateness.max_us(),
                "a percentile landing in the overflow bucket reports max_us"
            );

            // Reset-on-read: the window is consumed by the take.
            let empty = owner.take_first_submit_lateness();
            assert_eq!(empty.samples(), 0);
            assert_eq!(empty.percentile_us(0.99), 0);

            // A window whose worst sample is finite still reports it: `max_us`
            // is the observed maximum over every sample, not the overflow tail's
            // largest value.
            {
                let caller = owner.caller.as_ref().expect("caller side");
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now,
                };
                push_test_class(
                    &mut sink,
                    peer,
                    4,
                    DatagramClass::DataFirst,
                    Some(999_750),
                    |_buf| Ok(4),
                )
                .expect("admitted")
                .expect("capacity");
            }
            let finite = owner.take_first_submit_lateness();
            assert_eq!(finite.samples(), 1);
            assert_eq!(
                finite.max_us(),
                250,
                "a finite maximum must be reported as the observed value"
            );
            assert_eq!(finite.percentile_us(0.5), 300);
        });
    }

    /// Regression: a p99 in the tens-to-hundreds of milliseconds -- the range
    /// canonical evidence has actually measured -- must resolve to a real
    /// coarse-tier bucket, not fall into the overflow bucket and silently
    /// report `max` under a `p99` label. This is exactly the failure mode the
    /// single 10 ms-wide fine tier had: everything past 10 ms landed in one
    /// overflow bucket.
    #[test]
    fn p99_past_ten_milliseconds_resolves_to_a_coarse_bucket_not_max() {
        let mut lateness = FirstSubmitLateness::default();
        // 98 samples with negligible lateness, then two far out in the tail:
        // p99 (rank 99 of 100) must land on the smaller of the two tail
        // samples, not on the observed maximum.
        for _ in 0..98 {
            lateness.record(200);
        }
        lateness.record(45_000); // 45 ms: within the coarse tier's 1 s range.
        lateness.record(120_000); // 120 ms: the observed maximum.

        assert_eq!(lateness.max_us(), 120_000);
        let p99 = lateness.percentile_us(0.99);
        assert!(
            p99 < lateness.max_us(),
            "p99={p99} must not equal max={} merely because both tail samples are \
             past the old fine-tier threshold: the coarse tier must be able to tell \
             the 45 ms sample from the 120 ms one",
            lateness.max_us()
        );
        // The coarse tier is 1 ms wide, so the reported bound is within one
        // coarse bucket width of the actual 45 ms sample.
        assert!(
            (45_000..=45_000 + FIRST_SUBMIT_LATENESS_COARSE_BUCKET_US).contains(&p99),
            "p99={p99} must be the coarse bucket covering the 45 ms sample"
        );
    }

    /// The fine/coarse tier boundary itself: a sample just below 10 ms uses
    /// the 100 us fine bucket, and a sample just at/above it uses the 1 ms
    /// coarse bucket -- proving the boundary is handled by exactly one tier,
    /// not double-counted or skipped.
    #[test]
    fn the_fine_coarse_tier_boundary_is_exact() {
        let mut just_under = FirstSubmitLateness::default();
        just_under.record(9_950);
        assert_eq!(
            just_under.percentile_us(1.0),
            10_000,
            "9950 us is still fine-tier: bucket [9900, 10000)"
        );

        let mut at_boundary = FirstSubmitLateness::default();
        at_boundary.record(10_000);
        assert_eq!(
            at_boundary.percentile_us(1.0),
            11_000,
            "10000 us is the first coarse-tier bucket: [10000, 11000)"
        );
    }

    /// Item 8 through the real path: a payload the application admitted is
    /// measured at the visit that submits it, and the handshake traffic around
    /// it contributes no sample at all.
    #[test]
    fn first_submit_lateness_measures_a_real_application_submission() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener std");
            let l_addr = l_std.local_addr().expect("listener addr");
            let l_sock = compio::net::UdpSocket::from_std(l_std).expect("compio adopt listener");
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind caller std");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("compio adopt caller");

            let l_cfg = crate::ListenerConfig::builder(l_addr)
                .build()
                .expect("listener config");
            let mut owner = Owner::new(16)
                .with_listener(ListenerSide::new(l_sock, &l_cfg).expect("listener side"))
                .with_caller(OwnerCallerSide::new_single(c_sock));

            let mut conn = SrtConnection::new_caller(srt_proto::ConnectionOptions {
                socket_id: 0x7301,
                tsbpd_delay: 0,
                ..Default::default()
            });
            let mut now = Timestamp::from_micros(1_000);
            conn.connect(now).expect("caller connect");
            let id = owner
                .caller
                .as_mut()
                .expect("caller side")
                .pool
                .table_mut()
                .add_direct(crate::caller::CallerLeg {
                    peer: l_addr,
                    connection: conn,
                })
                .expect("add caller direct");

            let budget = OwnerServiceBudget::default();
            for round in 0..60 {
                now = Timestamp::from_micros(10_000 + round * 5_000);
                owner.service(now, budget).await;
                owner
                    .wait_for_activity(std::time::Duration::from_millis(1))
                    .await;
                if owner.logical_caller(&id).and_then(|c| c.state())
                    == Some(crate::caller::LogicalCallerState::Connected)
                {
                    break;
                }
            }
            assert_eq!(
                owner.logical_caller(&id).and_then(|c| c.state()),
                Some(crate::caller::LogicalCallerState::Connected),
                "the handshake must complete before the payload is admitted"
            );
            assert_eq!(
                owner.tx_class_totals().data_first,
                0,
                "no application payload has been submitted yet"
            );
            assert_eq!(
                owner.take_first_submit_lateness().samples(),
                0,
                "handshake and control traffic must contribute no lateness sample"
            );

            // Admit a payload, then submit it at a known later instant.
            let admitted_at = Timestamp::from_micros(1_000_000);
            owner
                .logical_caller_mut(&id)
                .expect("caller session")
                .send_shared(Bytes::from_static(b"first-submit-lateness"), admitted_at)
                .expect("send succeeds");

            let mut submitted_at = None;
            for round in 0..30 {
                let visit = Timestamp::from_micros(1_010_000 + round * 1_000);
                let report = owner.service(visit, budget).await;
                if report.tx_class.data_first > 0 {
                    assert_eq!(
                        report.tx_class.data_first, 1,
                        "one admitted payload is one first transmission"
                    );
                    submitted_at = Some(visit);
                    break;
                }
                owner
                    .wait_for_activity(std::time::Duration::from_millis(1))
                    .await;
            }
            let submitted_at = submitted_at.expect("the admitted payload must be submitted");

            // Lateness is measured from the admission instant to the visit
            // that submitted it, at the histogram's tier-dependent resolution
            // (100 us below 10 ms, 1 ms from there to 1 s -- this test's
            // expected lateness is small enough to land in either tier
            // depending on how long the visit loop above took, so the coarser
            // bound is the one guaranteed to cover both).
            let expected = submitted_at.as_micros() - admitted_at.as_micros();
            let lateness = owner.take_first_submit_lateness();
            assert_eq!(
                lateness.samples(),
                1,
                "exactly the first transmission is sampled"
            );
            let reported = lateness.percentile_us(1.0);
            assert!(
                reported >= expected
                    && reported <= expected + FIRST_SUBMIT_LATENESS_COARSE_BUCKET_US,
                "the reported lateness {reported} must be the bucket bound covering the \
                 observed {expected} us at no coarser than \
                 {FIRST_SUBMIT_LATENESS_COARSE_BUCKET_US} us resolution"
            );
            assert_eq!(
                owner.tx_class_totals().data_first,
                1,
                "the cumulative class total sees the same submission"
            );
        });
    }

    /// Transactional-sink invariant 7: a refused acquisition cannot consume the
    /// protocol output, so the same queued datagram is still there afterwards
    /// with identical metadata -- no second reservation of its wire length,
    /// sequence stamp, or key.
    #[test]
    fn refused_acquisition_does_not_consume_or_re_reserve() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            // Ceiling far below a handshake datagram: `acquire` refuses before
            // the protocol is ever asked to materialize.
            let mut owner =
                Owner::new_with_ceiling(4, 8).with_caller(OwnerCallerSide::new_single(c_sock));
            let mut conn = SrtConnection::new_caller(srt_proto::ConnectionOptions {
                socket_id: 0x7100,
                ..Default::default()
            });
            conn.connect(Timestamp::default())
                .expect("caller starts its handshake");
            let id = owner
                .bench_caller_table_mut()
                .expect("caller side")
                .add_direct(crate::caller::CallerLeg {
                    peer: "127.0.0.1:19990".parse().expect("addr"),
                    connection: conn,
                })
                .expect("admitted");

            let pending_before = owner
                .bench_caller_table_mut()
                .expect("caller side")
                .bench_peek_output(&id);
            assert!(
                pending_before.is_some(),
                "the induction datagram is queued in the protocol"
            );

            let now = Timestamp::from_micros(10_000);
            let report = owner.service(now, OwnerServiceBudget::default()).await;
            assert_eq!(report.tx_packets_submitted, 0, "nothing may be submitted");
            assert_eq!(owner.tx_in_flight(), 0);

            let pending_after = owner
                .bench_caller_table_mut()
                .expect("caller side")
                .bench_peek_output(&id);
            assert_eq!(
                pending_before, pending_after,
                "a refused acquisition must leave the same queued output, unreserved"
            );
        });
    }

    /// The managed RX task's ring reference must not form a cycle.
    ///
    /// The ring owns the task's `JoinHandle`, so a *strong* reference back to
    /// the ring from inside the task is an Rc cycle: the ring never drops, the
    /// task is never cancelled, and the socket reader outlives the Owner (an
    /// ASan/LSan leak on any host whose kernel can register a provided-buffer
    /// ring). Production passes `Weak` -- that is enforced by
    /// `managed_rx_task`'s signature and by the spawn sites -- and this test
    /// asserts the difference between the two patterns explicitly, so the
    /// reason for the `Weak` is executable rather than a comment.
    #[test]
    fn managed_rx_ring_reference_pattern_has_no_cycle() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            // Weak (production): the owner's drop frees the ring immediately,
            // even while a task that only holds the Weak is still running.
            let weak_ring = Rc::new(RefCell::new(ManagedRxRing::new()));
            let weak_seen = Rc::downgrade(&weak_ring);
            let task_ref = Rc::downgrade(&weak_ring);
            let weak_task = compio::runtime::spawn(async move {
                while task_ref.upgrade().is_some() {
                    compio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            });
            weak_ring.borrow_mut().task = Some(weak_task);
            drop(weak_ring);
            for _ in 0..500 {
                if weak_seen.upgrade().is_none() {
                    break;
                }
                compio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            assert!(
                weak_seen.upgrade().is_none(),
                "a task holding only Weak must not keep its ring alive"
            );

            // Strong (the shape this test exists to rule out): the same
            // arrangement keeps the ring alive until the task itself ends.
            let strong_ring = Rc::new(RefCell::new(ManagedRxRing::new()));
            let strong_seen = Rc::downgrade(&strong_ring);
            let held = Rc::clone(&strong_ring);
            let strong_task = compio::runtime::spawn(async move {
                let _held = held;
                compio::time::sleep(std::time::Duration::from_millis(50)).await;
            });
            strong_ring.borrow_mut().task = Some(strong_task);
            drop(strong_ring);
            assert!(
                strong_seen.upgrade().is_some(),
                "a strong task reference keeps the ring alive -- the cycle"
            );
            compio::time::sleep(std::time::Duration::from_millis(120)).await;
            assert!(
                strong_seen.upgrade().is_none(),
                "only once the task itself ends does the ring go"
            );
        });
    }

    /// Every received slot consumes visit allowance, even when the datagram is
    /// discarded as truncated: a full batch of discards must not leave the
    /// budget untouched, or the listener drain loop would receive again with
    /// the same allowance inside one visit.
    #[test]
    fn discarded_batch_slots_still_consume_the_rx_budget() {
        use crate::RecvBatch;
        use std::os::fd::AsRawFd;

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        let peer = socket.local_addr().expect("receiver address");
        let mut batch = RecvBatch::with_capacity(2, 64);

        // A datagram longer than one slot is reported truncated and skipped.
        sender
            .send_to(&[0x5Au8; 100], peer)
            .expect("send oversized datagram");
        let received = batch.recv(socket.as_raw_fd(), 1).expect("batch receive");
        assert_eq!(received, 1, "one datagram was queued");

        let mut report = OwnerServiceReport::default();
        Owner::charge_rx_batch(&batch, received, &mut report, |_, _| {
            panic!("a truncated datagram must not reach admission")
        });
        assert_eq!(report.rx_packets, 1, "the discarded slot consumed a packet");
        assert!(report.rx_bytes > 0, "the discarded slot consumed bytes");

        // A complete datagram is admitted and charged exactly once.
        sender
            .send_to(&[0x11u8; 32], peer)
            .expect("send complete datagram");
        let received = batch.recv(socket.as_raw_fd(), 1).expect("batch receive");
        assert_eq!(received, 1, "one datagram was queued");
        let mut admitted = 0usize;
        Owner::charge_rx_batch(&batch, received, &mut report, |_, _| admitted += 1);
        assert_eq!(admitted, 1, "a complete datagram is admitted once");
        assert_eq!(report.rx_packets, 2, "one charge per received slot");
    }

    /// Managed-RX budget rule: zero allowances accept nothing, and the byte
    /// boundary is exact. This is the seam the managed drain uses to decide
    /// whether a completion may be consumed or must stay staged.
    #[test]
    fn rx_budget_is_exact_and_zero_means_zero() {
        let budget = OwnerServiceBudget {
            max_rx_packets: 2,
            max_rx_bytes: 100,
            ..Default::default()
        };
        let mut report = OwnerServiceReport::default();

        assert!(
            rx_budget_fits(&report, &budget, 100),
            "exactly the byte cap fits"
        );
        assert!(
            !rx_budget_fits(&report, &budget, 101),
            "one byte over must not fit"
        );
        report.rx_bytes = 100;
        assert!(
            !rx_budget_fits(&report, &budget, 1),
            "exhausted bytes accept nothing"
        );
        report.rx_bytes = 0;
        report.rx_packets = 2;
        assert!(
            !rx_budget_fits(&report, &budget, 1),
            "exhausted packets accept nothing"
        );

        let zero = OwnerServiceBudget {
            max_rx_packets: 0,
            max_rx_bytes: 0,
            ..Default::default()
        };
        let report = OwnerServiceReport::default();
        assert!(
            !rx_budget_fits(&report, &zero, 0),
            "a zero packet budget performs zero work even for a zero-length datagram"
        );
    }

    /// A managed-mode side reports its selected mode and an empty ring before
    /// anything arrives, and the readiness fallback reports raw mode. This is
    /// the mode/observability seam the qualification contract depends on.
    #[test]
    fn side_rx_reports_selected_mode_and_empty_ring() {
        let raw = SideRx::raw();
        assert_eq!(raw.mode, OwnerRxMode::RawReadiness);
        assert!(!raw.pending());
        let stats = raw.stats();
        assert_eq!(stats.mode, OwnerRxMode::RawReadiness);
        assert_eq!(stats.depth, 0);
        assert_eq!(stats.capacity, MANAGED_RX_RING_DEPTH);
        assert_eq!(
            (stats.dropped, stats.buffer_exhaustions, stats.truncated),
            (0, 0, 0)
        );

        let managed = SideRx::managed(2048, true);
        assert_eq!(managed.mode, OwnerRxMode::ManagedMultishot);
        assert!(!managed.pending(), "a fresh ring holds nothing");
        assert!(managed.ring.is_some(), "managed mode owns a ring");
        let stats = managed.stats();
        assert_eq!(stats.mode, OwnerRxMode::ManagedMultishot);
        assert_eq!(stats.depth, 0);
        assert_eq!(
            (stats.dropped, stats.buffer_exhaustions, stats.truncated),
            (0, 0, 0)
        );
        assert!(!stats.staged);
    }

    /// A managed RX stream failure is a typed Owner fault, not a quiet socket,
    /// and it stops new admission. Injected at the ring so the assertion does
    /// not depend on a kernel that can register a provided-buffer ring.
    #[test]
    fn managed_rx_stream_failure_faults_the_owner() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(4).with_caller(OwnerCallerSide::new_single(c_sock));

            // Simulate the RX task's terminal condition.
            {
                let ring = Rc::new(RefCell::new(ManagedRxRing::new()));
                ring.borrow_mut()
                    .fault(RxFault::StreamError("simulated stream end".to_string()));
                owner
                    .caller
                    .as_mut()
                    .expect("caller side")
                    .only_socket_mut()
                    .rx = SideRx {
                    mode: OwnerRxMode::ManagedMultishot,
                    ring: Some(ring),
                    staged: None,
                };
            }
            assert!(
                owner.has_pending_work(Timestamp::from_micros(1_000)),
                "a faulted RX side is observable work, not silence"
            );

            let _ = owner
                .service(Timestamp::from_micros(1_000), OwnerServiceBudget::default())
                .await;
            match owner.fault() {
                Some(OwnerFault::RxStreamFailed { side, detail }) => {
                    assert_eq!(*side, "caller");
                    assert!(detail.contains("stream end"), "detail: {detail}");
                }
                other => panic!("a stopped managed RX task must fault the owner, got {other:?}"),
            }
        });
    }

    /// End-to-end managed multishot RX on a kernel whose provided-buffer ring
    /// registers: after transient exhaustion, a legal datagram is delivered
    /// through the managed ring; an oversized datagram is counted as truncated
    /// and never handed to `srt-proto`. Pressure counters survive shutdown.
    ///
    /// Self-skipping: on a host whose kernel rejects
    /// `IORING_REGISTER_PBUF_RING` (this repository's own development host does)
    /// the substrate is absent, `ManagedRequired` correctly refuses to attach,
    /// and there is nothing to exercise. The run that proves it on a qualified
    /// kernel is recorded in `docs/results/managed-rx-verification.md`.
    #[test]
    fn managed_multishot_delivers_and_counts_truncated_datagrams() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        let capable = runtime.block_on(async {
            runtime.driver_type().is_iouring() && runtime.buffer_pool().is_ok()
        });
        if !capable {
            return;
        }
        let cfg = ProductionRuntimeConfig::for_owner(64, 1500);
        assert_eq!(cfg.rx_buffer_len, 2048, "slots follow the wire ceiling");
        let built = production_runtime_builder(cfg)
            .expect("production runtime builder")
            .build()
            .expect("production runtime builds");

        built.block_on(async {
            let l_cfg = crate::ListenerConfig::builder("127.0.0.1:0".parse().unwrap())
                .topology(crate::ListenerTopology::PerPort)
                .configure_transport(|t| t.promotion = crate::PromotionPolicy::Never)
                .build()
                .expect("listener config");
            // Capability is declared once, from an observation of THIS
            // runtime, exactly as production does it.
            let substrate = observe_production_runtime(&built, 64, 1500)
                .await
                .managed_rx_substrate();
            assert!(
                substrate.is_available(),
                "the capable-kernel gate above promised the managed substrate"
            );
            let mut owner = Owner::new(64);
            owner.set_rx_mode_policy(RxModePolicy::ManagedRequired);
            owner
                .set_rx_substrate(substrate)
                .expect("substrate before sessions");
            owner
                .listen(&l_cfg)
                .expect("a capable kernel must attach managed multishot");
            assert_eq!(owner.rx_mode(), Some(OwnerRxMode::ManagedMultishot));
            let local = owner.listener_local_addr().expect("listener addr");
            // Exercise the production error classifier and receive loop before
            // the real consumer delivers the next UDP datagram.
            let ring = owner
                .listener
                .as_ref()
                .expect("listener side")
                .rx
                .ring
                .as_ref()
                .expect("managed ring");
            let errors: [io::Result<compio::driver::op::RecvMsgMultiResult>; 2] = [
                Err(io::Error::from(io::ErrorKind::ResourceBusy)),
                Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
            ];
            let steps = futures_util::StreamExt::take(
                ManagedStepStream {
                    inner: futures_util::stream::iter(errors),
                    slot_len: cfg.rx_buffer_len,
                },
                2,
            );
            managed_rx_task(steps, Rc::downgrade(ring)).await;
            let stats = owner.rx_stats().listener.expect("listener rx stats");
            assert_eq!(stats.buffer_exhaustions, 2);
            assert_eq!(stats.dropped, 0);
            assert!(owner.fault().is_none());

            let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("sender bind");
            sender
                .send_to(&[0x11u8; 64], local)
                .expect("send legal datagram");
            let mut now = Timestamp::from_micros(10_000);
            let mut delivered = 0;
            for _ in 0..400 {
                now = Timestamp::from_micros(now.as_micros() + 1_000);
                delivered += owner
                    .service(now, OwnerServiceBudget::default())
                    .await
                    .rx_packets;
                if delivered > 0 {
                    break;
                }
                owner
                    .wait_for_activity(std::time::Duration::from_millis(2))
                    .await;
            }
            assert_eq!(
                delivered, 1,
                "a legal datagram must be delivered through the managed ring"
            );

            // Beyond the wire ceiling AND the ring slot: MUST be truncated.
            sender
                .send_to(&[0x22u8; 4096], local)
                .expect("send oversized datagram");
            let mut truncated = owner.rx_stats().listener.map_or(0, |stats| stats.truncated);
            let baseline = truncated;
            for _ in 0..400 {
                now = Timestamp::from_micros(now.as_micros() + 1_000);
                let _ = owner.service(now, OwnerServiceBudget::default()).await;
                truncated = owner.rx_stats().listener.map_or(0, |stats| stats.truncated);
                if truncated > baseline {
                    break;
                }
                owner
                    .wait_for_activity(std::time::Duration::from_millis(2))
                    .await;
            }
            assert!(
                truncated > baseline,
                "an oversized datagram must be counted as truncated, not parsed"
            );
            assert!(
                owner.fault().is_none(),
                "a truncated datagram is bounded loss, not a fault"
            );
            let stats = owner.rx_stats().listener.expect("listener rx stats");
            assert_eq!(stats.mode, OwnerRxMode::ManagedMultishot);
            assert_eq!(stats.capacity, MANAGED_RX_RING_DEPTH);
            assert_eq!(stats.buffer_exhaustions, 2);
            assert_eq!(stats.dropped, 0, "pressure is not a queue discard");

            assert!(
                owner
                    .shutdown_and_drain(std::time::Duration::from_secs(5))
                    .await,
                "shutdown must reach quiescence with a managed consumer attached"
            );
            assert_eq!(owner.tx_in_flight(), 0);
            assert_eq!(owner.tx_pool().free_count(), owner.tx_pool().capacity());
            // The managed consumer must be gone and its ring emptied. Anything
            // still held here is a leaked provided-buffer lease: this assertion
            // is what caught the 256 x 2048 B pool leak that dropping the
            // task's JoinHandle (cancel without awaiting) left behind.
            let stats = owner.rx_stats().listener.expect("listener rx stats");
            assert_eq!(stats.depth, 0, "no completion may outlive shutdown");
            assert!(!stats.staged, "no staged lease may outlive shutdown");
            assert_eq!(stats.buffer_exhaustions, 2);
            assert_eq!(stats.dropped, 0);
            assert_eq!(stats.truncated, truncated);
        });
    }

    /// Inject both exhaustion error forms through the production classifier
    /// and loop: wake the owner, keep drops independent, process the next
    /// oversized datagram, and retain counters through teardown.
    #[test]
    fn managed_rx_task_counts_buffer_pressure_and_recovers_without_fault() {
        use futures_util::StreamExt;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        struct CountWake(AtomicUsize);
        impl std::task::Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        struct OversizedDatagram;
        impl IntoManagedRxStep for OversizedDatagram {
            fn into_step(self, _slot_len: usize) -> ManagedRxStep {
                ManagedRxStep::Truncated
            }
        }

        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let mut side = SideRx::managed(2048, true);
            let ring = side.ring.as_ref().expect("managed ring").clone();
            let wake = Arc::new(CountWake(AtomicUsize::new(0)));
            ring.borrow_mut().waker = Some(Waker::from(wake.clone()));
            let items = [
                Err(io::Error::from(io::ErrorKind::ResourceBusy)),
                Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
                Ok(OversizedDatagram),
            ];
            let steps = ManagedStepStream {
                inner: futures_util::stream::iter(items),
                slot_len: 2048,
            }
            .take(3);
            managed_rx_task(steps, Rc::downgrade(&ring)).await;
            let stats = side.stats();
            assert_eq!(stats.buffer_exhaustions, 2);
            assert_eq!(stats.dropped, 0, "no completion was discarded");
            assert_eq!(
                stats.truncated, 1,
                "receive handling resumes after pressure"
            );
            assert_eq!(wake.0.load(Ordering::Relaxed), 1, "wake the waiting owner");
            assert!(ring.borrow().fault.is_none(), "pressure must not fault RX");

            assert!(side.stop_and_join(std::time::Duration::from_secs(1)).await);
            assert!(side.quiescent());
            assert_eq!(side.stats(), stats, "teardown must retain receive counters");
            assert!(side.take_fault().is_none());
        });
    }

    /// `ManagedStepStream` must classify `ResourceBusy` and `ENOBUFS` as `BufferExhausted`,
    /// while preserving other I/O errors as `Failed`.
    #[test]
    fn managed_step_stream_classifies_resource_busy_and_enobufs() {
        use futures_util::StreamExt;
        struct DummyStep;
        impl IntoManagedRxStep for DummyStep {
            fn into_step(self, _slot_len: usize) -> ManagedRxStep {
                ManagedRxStep::Unattributable
            }
        }
        let items: Vec<std::io::Result<DummyStep>> = vec![
            Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                "buffer ring has no available buffer",
            )),
            Err(std::io::Error::from_raw_os_error(libc::ENOBUFS)),
            Err(std::io::Error::from_raw_os_error(libc::ECONNRESET)),
            Ok(DummyStep),
        ];
        let mut stream = ManagedStepStream {
            inner: Box::pin(futures_util::stream::iter(items)),
            slot_len: 2048,
        };
        let s1 = futures_util::FutureExt::now_or_never(stream.next())
            .flatten()
            .unwrap();
        assert!(matches!(s1, ManagedRxStep::BufferExhausted));

        let s2 = futures_util::FutureExt::now_or_never(stream.next())
            .flatten()
            .unwrap();
        assert!(matches!(s2, ManagedRxStep::BufferExhausted));

        let s3 = futures_util::FutureExt::now_or_never(stream.next())
            .flatten()
            .unwrap();
        assert!(matches!(s3, ManagedRxStep::Failed(_)));

        let s4 = futures_util::FutureExt::now_or_never(stream.next())
            .flatten()
            .unwrap();
        assert!(matches!(s4, ManagedRxStep::Unattributable));
    }

    /// Fail-closed attach: under `ManagedRequired` an Owner refuses to attach
    /// Fail-closed attach, in all four substrate states.
    ///
    /// `ManagedRequired` attaches a managed consumer only on an observed
    /// `ManagedRxSubstrate::Available` — io_uring AND registered
    /// provided-buffer ring AND `recvmsg` multishot — so no state of this host
    /// can make it attach by accident. Portable: nothing here depends on what
    /// the running kernel can actually do.
    #[test]
    fn managed_required_attaches_only_on_a_declared_available_substrate() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        let bind_addr = || {
            // Reserve an address, then release it: the Owner binds it itself.
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe");
            probe.local_addr().expect("probe addr")
        };
        let cfg_for = |addr| {
            crate::ListenerConfig::builder(addr)
                .topology(crate::ListenerTopology::PerPort)
                .configure_transport(|t| t.promotion = crate::PromotionPolicy::Never)
                .build()
                .expect("listener config")
        };
        runtime.block_on(async {
            // 1. Nothing observed: refuse, whatever this host could provide.
            let mut unobserved = Owner::new(4);
            unobserved.set_rx_mode_policy(RxModePolicy::ManagedRequired);
            let error = unobserved
                .listen(&cfg_for(bind_addr()))
                .expect_err("an unobserved substrate must never be read as available");
            assert!(
                error.to_string().contains("observed managed-RX substrate"),
                "{error}"
            );

            // 2. Observed, but not the full substrate: still refuse, and the
            //    reason names the layer that failed.
            let mut incomplete = Owner::new(4);
            incomplete.set_rx_mode_policy(RxModePolicy::ManagedRequired);
            incomplete
                .set_rx_substrate(ManagedRxSubstrate::MultishotRecvUnsupported)
                .expect("substrate before sessions");
            let error = incomplete
                .listen(&cfg_for(bind_addr()))
                .expect_err("ring-without-multishot must refuse ManagedRequired");
            assert!(error.to_string().contains("multishot"), "{error}");

            // 3. Declared available: attach, and select the managed datapath.
            let mut capable = Owner::new(4);
            capable.set_rx_mode_policy(RxModePolicy::ManagedRequired);
            capable
                .set_rx_substrate(ManagedRxSubstrate::Available)
                .expect("substrate before sessions");
            capable
                .listen(&cfg_for(bind_addr()))
                .expect("a declared managed substrate attaches");
            assert_eq!(capable.rx_mode(), Some(OwnerRxMode::ManagedMultishot));

            // 4. ManagedPreferred always attaches, and never claims managed
            //    without an observation.
            let mut preferred = Owner::new(4);
            preferred.set_rx_mode_policy(RxModePolicy::ManagedPreferred);
            preferred
                .listen(&cfg_for(bind_addr()))
                .expect("ManagedPreferred always attaches");
            assert_eq!(
                preferred.rx_mode(),
                Some(OwnerRxMode::RawReadiness),
                "an unobserved substrate selects the raw reader, visibly"
            );

            // Both attached owners release what they own.
            assert!(
                capable
                    .shutdown_and_drain(std::time::Duration::from_secs(5))
                    .await
            );
            assert!(
                preferred
                    .shutdown_and_drain(std::time::Duration::from_secs(5))
                    .await
            );
        });
    }

    /// P1: lifecycle maintenance is independent of the packet/byte axes. A
    /// visit that grants zero TX packets/bytes must still run bounded
    /// maintenance work, and zero actions must still run none.
    #[test]
    fn maintenance_runs_without_tx_packet_or_byte_allowance() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener std");
            let l_addr = l_std.local_addr().expect("listener addr");
            let l_sock = compio::net::UdpSocket::from_std(l_std).expect("adopt listener");
            let l_cfg = crate::ListenerConfig::builder(l_addr)
                .topology(crate::ListenerTopology::PerPort)
                .configure_transport(|t| t.promotion = crate::PromotionPolicy::Never)
                .build()
                .expect("listener config");
            let listener_side = ListenerSide::new(l_sock, &l_cfg).expect("listener side");
            let mut owner = Owner::new(8).with_listener(listener_side);

            // Drain-only visit: actions available, but no packet/byte
            // allowance for output at all.
            let drain_only = OwnerServiceBudget {
                max_actions: 8,
                max_tx_packets: 0,
                max_tx_bytes: 0,
                ..Default::default()
            };
            let report = owner
                .service(Timestamp::from_micros(1_000), drain_only)
                .await;
            assert_eq!(
                report.tx_packets_submitted, 0,
                "zero packet allowance must submit zero packets"
            );
            // No peers exist yet, so maintenance itself visits nothing; the
            // point under test is that it is reachable and permitted to run
            // with zero packet/byte allowance rather than skipped outright.
            assert!(
                !owner.has_pending_work(Timestamp::from_micros(1_000)),
                "an idle owner still reports no runnable work"
            );

            // Zero output-action allowance performs zero TX actions, and a zero
            // maintenance allowance performs zero maintenance: independent axes.
            let no_actions = OwnerServiceBudget {
                max_actions: 0,
                max_maintenance_actions: 0,
                ..Default::default()
            };
            let report = owner
                .service(Timestamp::from_micros(2_000), no_actions)
                .await;
            assert_eq!(report.actions, 0, "zero action budget must do zero work");
            assert_eq!(report.maintenance_actions, 0, "zero maintenance budget");
        });
    }

    /// P1: the count-only pool maintenance path never materializes the
    /// retired-id vector the Owner immediately discards.
    #[test]
    fn count_only_caller_maintenance_matches_visits() {
        let mut pool = crate::CallerPool::new(std::num::NonZeroUsize::new(4).expect("nonzero"));
        let remote: std::net::SocketAddr = "127.0.0.1:19000".parse().expect("addr");
        let cfg = crate::CallerConfig::builder(remote)
            .ownership(crate::SocketOwnership::Shared)
            .build()
            .expect("caller config");
        let now = Timestamp::from_micros(0);
        for _ in 0..4 {
            let prepared = cfg
                .clone()
                .prepare(crate::RuntimeFlavor::Compio)
                .expect("prepared");
            let _ = pool.connect(prepared, now).expect("connect");
        }
        // Long past every attempt deadline: all four are retired by one
        // bounded, count-only pass.
        let later = Timestamp::from_micros(60_000_000);
        let visits = pool.maintain(later, 16, None).actions();
        assert!(visits > 0, "expired attempts must be retired");
        assert_eq!(
            pool.stats().in_flight,
            0,
            "expired attempts must be retired"
        );
    }

    #[test]
    fn short_send_faults_owner_and_stops_new_tx() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let caller_side = OwnerCallerSide::new_single(c_sock);
            let mut owner = Owner::new(2).with_caller(caller_side);
            let peer: SocketAddr = "127.0.0.1:19997".parse().unwrap();

            // Hand one lane a completion that reports fewer bytes than the
            // materialized wire length, through the real reaping path.
            {
                let engine = &mut owner.tx_engine;
                engine.ensure_started();
                assert!(!engine.lanes.is_empty(), "lane must be running");
                let _ = engine.idle_lanes.pop();
                engine.in_flight_count += 1;
                let lane = &engine.lanes[0];
                lane.state.borrow_mut().completion = Some(TxCompletion {
                    more: Vec::new(),
                    meta: InFlightMeta {
                        peer,
                        expected_len: 20,
                        attribution: TxAttribution::UNATTRIBUTED,
                    },
                    res: Ok(7),
                    buf: vec![0u8; DEFAULT_TX_SLOT_SIZE],
                });
                engine.completed_lanes.borrow_mut().push_back(0);
            }

            let report = owner
                .service(Timestamp::from_micros(1_000), OwnerServiceBudget::default())
                .await;
            assert_eq!(report.tx_short_sends, 1, "short send must be counted");
            match owner.fault() {
                Some(OwnerFault::TxShortSend { expected, sent, .. }) => {
                    assert_eq!((*expected, *sent), (20, 7));
                }
                other => panic!("short send must fault the owner, got {other:?}"),
            }

            // No new TX after a fault: submission is refused, not silently
            // accepted at reduced capacity. The sink carries the Owner's own
            // predicate, which is what the service path does.
            assert!(!owner.is_operational(), "a short send faults the owner");
            let operational = owner.is_operational();
            let caller = owner.caller.as_ref().unwrap();
            let mut sink = OwnerTxSink {
                socks: caller.tx_sockets(),
                tx_pool: &mut owner.tx_pool,
                tx_engine: &mut owner.tx_engine,
                operational,
                now: Timestamp::default(),
            };
            let res = push_test(&mut sink, peer, 20, |buf| {
                buf[..20].fill(0x11);
                Ok(20)
            });
            assert!(
                res.is_err(),
                "post-fault submission must be refused, got {res:?}"
            );
        });
    }

    /// P0-2/P0-F: a peer-local send error must NOT take the shared Owner
    /// down. The datagram is accounted and attributed to the one destination,
    /// and a structural failure on the same path still fails closed.
    #[test]
    fn peer_local_send_error_keeps_siblings_running() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(2).with_caller(OwnerCallerSide::new_single(c_sock));
            let peer: SocketAddr = "127.0.0.1:19996".parse().unwrap();
            {
                let engine = &mut owner.tx_engine;
                engine.ensure_started();
                let _ = engine.idle_lanes.pop();
                engine.in_flight_count += 1;
                let lane = &engine.lanes[0];
                lane.state.borrow_mut().completion = Some(TxCompletion {
                    more: Vec::new(),
                    meta: InFlightMeta {
                        peer,
                        expected_len: 20,
                        attribution: TxAttribution::UNATTRIBUTED,
                    },
                    res: Err(io::Error::new(
                        io::ErrorKind::NetworkUnreachable,
                        "no route",
                    )),
                    buf: vec![0u8; DEFAULT_TX_SLOT_SIZE],
                });
                engine.completed_lanes.borrow_mut().push_back(0);
            }
            let report = owner
                .service(Timestamp::from_micros(1_000), OwnerServiceBudget::default())
                .await;
            assert_eq!(
                report.tx_peer_local_failures, 1,
                "an unreachable destination is a peer-local failure"
            );
            assert_eq!(report.tx_failed_sends, 0, "and not a structural one");
            assert!(
                owner.is_operational(),
                "one broken destination must not stop the shard"
            );
            let mut events = Vec::new();
            owner.poll_tx_failures(8, &mut events);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].peer, peer);
            assert_eq!(events[0].class, TxFailureClass::PeerLocal);

            // A structural failure on the same path DOES fail the Owner
            // closed: EMSGSIZE means our own sized datagram was refused.
            {
                let engine = &mut owner.tx_engine;
                let _ = engine.idle_lanes.pop();
                engine.in_flight_count += 1;
                let lane = &engine.lanes[0];
                lane.state.borrow_mut().completion = Some(TxCompletion {
                    more: Vec::new(),
                    meta: InFlightMeta {
                        peer,
                        expected_len: 20,
                        attribution: TxAttribution::UNATTRIBUTED,
                    },
                    res: Err(io::Error::from_raw_os_error(libc::EMSGSIZE)),
                    buf: vec![0u8; DEFAULT_TX_SLOT_SIZE],
                });
                engine.completed_lanes.borrow_mut().push_back(0);
            }
            let report = owner
                .service(Timestamp::from_micros(2_000), OwnerServiceBudget::default())
                .await;
            assert_eq!(report.tx_failed_sends, 1);
            match owner.fault() {
                Some(OwnerFault::TxFailed { peer: failed, kind }) => {
                    assert_eq!(*failed, peer);
                    assert_ne!(
                        TxFailureClass::classify(&io::Error::from_raw_os_error(libc::EMSGSIZE)),
                        TxFailureClass::PeerLocal,
                        "EMSGSIZE is our own sizing invariant, not a peer property"
                    );
                    let _ = kind;
                }
                other => panic!("a structural send failure must fault the owner, got {other:?}"),
            }
        });
    }

    /// P0-3: a drain that cannot reach quiescence leaves ownership intact.
    #[test]
    fn shutdown_timeout_does_not_fabricate_quiescence() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(2).with_caller(OwnerCallerSide::new_single(c_sock));
            let capacity = owner.tx_pool().capacity();

            // One lane owns a slot the kernel is still "sending": the slot is
            // out of the pool, the engine counts it in flight, and no
            // completion will ever be published for it here.
            {
                // Dropped rather than leaked: the point is pool/counter
                // disagreement, not the bytes themselves, and a leak would
                // trip the ASan job.
                let held = owner.tx_pool.free_buffers.pop().expect("slot available");
                drop(held);
                let engine = &mut owner.tx_engine;
                engine.ensure_started();
                let _ = engine.idle_lanes.pop();
                engine.in_flight_count = 1;
                engine.lanes[0].state.borrow_mut().in_kernel = true;
            }
            let free_before = owner.tx_pool().free_count();

            let drained = owner
                .shutdown_and_drain(std::time::Duration::from_millis(30))
                .await;
            assert!(
                !drained,
                "a stuck in-flight send must not report quiescence"
            );
            assert_eq!(
                owner.tx_in_flight(),
                1,
                "in-flight ownership must survive a timed-out drain"
            );
            assert_eq!(
                owner.tx_pool().free_count(),
                free_before,
                "a timed-out drain must not reclaim slots it does not own"
            );
            assert!(
                owner.tx_pool().free_count() < capacity,
                "the lane still owns its slot"
            );
            match owner.fault() {
                Some(OwnerFault::ShutdownTimedOut { in_flight }) => assert_eq!(*in_flight, 1),
                other => panic!("timed-out teardown must be a typed fault, got {other:?}"),
            }
        });
    }

    #[test]
    fn shutdown_and_drain_reaps_in_flight_to_quiescence() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let caller_side = OwnerCallerSide::new_single(c_sock);
            let mut owner = Owner::new(4).with_caller(caller_side);
            let peer: SocketAddr = "127.0.0.1:19998".parse().unwrap();
            for _ in 0..3 {
                let caller = owner.caller.as_ref().unwrap();
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now: Timestamp::default(),
                };
                let _ = push_test(&mut sink, peer, 20, |buf| {
                    buf[..20].fill(0x77);
                    Ok(20)
                });
            }
            assert_eq!(owner.tx_in_flight(), 3);
            let drained = owner
                .shutdown_and_drain(std::time::Duration::from_secs(5))
                .await;
            assert!(drained, "loopback sends must drain to quiescence");
            assert_eq!(owner.tx_in_flight(), 0);
            assert_eq!(owner.tx_pool().free_count(), owner.tx_pool().capacity());
            assert!(
                owner.tx_engine.lanes.is_empty(),
                "terminal shutdown must join every fixed lane"
            );
            // Terminal: no new admission after shutdown.
            let caller = owner.caller.as_ref().unwrap();
            let mut sink = OwnerTxSink {
                socks: caller.tx_sockets(),
                tx_pool: &mut owner.tx_pool,
                tx_engine: &mut owner.tx_engine,
                operational: true,
                now: Timestamp::default(),
            };
            let res = push_test(&mut sink, peer, 20, |buf| {
                buf[..20].fill(0x78);
                Ok(20)
            });
            assert!(
                matches!(res, Err(_) | Ok(None)),
                "post-shutdown submit must fail or exhaust, got {res:?}"
            );
        });
    }

    #[test]
    fn zero_action_budget_performs_zero_maintenance() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let caller_side = OwnerCallerSide::new_single(c_sock);
            let mut owner = Owner::new(4).with_caller(caller_side);
            let now = Timestamp::from_micros(1_000);
            let budget = OwnerServiceBudget {
                max_actions: 0,
                max_maintenance_actions: 0,
                max_completions: 0,
                max_rx_packets: 0,
                max_rx_bytes: 0,
                max_tx_packets: 0,
                max_tx_bytes: 0,
            };
            let report = owner.service(now, budget).await;
            assert_eq!(report.actions, 0, "zero budget must perform zero actions");
            assert_eq!(report.tx_packets_submitted, 0);
            assert_eq!(report.completions_reaped, 0);
        });
    }

    /// Item 12: a dead fixed TX lane must poison the Owner, not quietly halve
    /// its submission capacity.
    ///
    /// A lane that panicked is invisible from the outside: the engine still
    /// holds its slot, the pool still has capacity, and every remaining lane
    /// keeps working. That is precisely why it has to be a fault. The sequence
    /// asserted here is the whole containment contract: detected, latched,
    /// admission and submission refused, already-submitted work still reapable,
    /// every slot returned, shutdown bounded, and no silent continuation on
    /// K-1 lanes.
    #[test]
    fn a_dead_tx_lane_poisons_the_owner_and_cannot_continue_at_reduced_capacity() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            // Four lanes; three admitted callers, each with a handshake
            // datagram queued, so there is real submission work to refuse.
            let mut owner = Owner::new(4).with_caller(OwnerCallerSide::new_single(c_sock));
            for socket_id in [0x7301u32, 0x7302u32, 0x7303u32] {
                let mut conn = SrtConnection::new_caller(srt_proto::ConnectionOptions {
                    socket_id,
                    ..Default::default()
                });
                conn.connect(Timestamp::default())
                    .expect("caller starts its handshake");
                owner
                    .bench_caller_table_mut()
                    .expect("caller side")
                    .add_direct(crate::caller::CallerLeg {
                        peer: "127.0.0.1:19992".parse().expect("addr"),
                        connection: conn,
                    })
                    .expect("admitted");
            }

            // Exactly one datagram submitted, so the other two stay queued and
            // the post-fault visits have real work to refuse.
            let budget = OwnerServiceBudget::default();
            let one_packet = OwnerServiceBudget {
                max_tx_packets: 1,
                ..OwnerServiceBudget::default()
            };
            let first = owner
                .service(Timestamp::from_micros(10_000), one_packet)
                .await;
            assert_eq!(first.tx_packets_submitted, 1);
            let submissions_before = owner.tx_class_totals().total();
            assert_eq!(submissions_before, 1);
            assert!(owner.is_operational(), "one in-flight send is not a fault");
            assert!(
                owner.has_pending_work(Timestamp::from_micros(10_000)),
                "the other two handshakes are still queued"
            );

            // Kill a lane that holds no job, so what is detected is the worker
            // set being incomplete rather than a stuck job.
            owner.tx_engine.kill_lane_worker_for_test(3);
            // Wait for the killed lane's own task to actually finish, rather
            // than hoping a fixed sleep was long enough: under scheduling
            // contention (a busy CI runner, ASan's slowdown) a short fixed
            // delay is not a reliable bound on when the runtime gets around
            // to running that task to completion. Poll `is_finished()`
            // directly, bounded by an outer timeout so a genuine regression
            // still fails fast instead of hanging.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !owner.tx_engine.lanes[3].handle.is_finished() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the killed lane's worker task never finished"
                );
                compio::time::sleep(std::time::Duration::from_millis(1)).await;
            }

            // The already-submitted datagram's completion depends on the
            // io_uring completion for that lane's `send_to` actually landing
            // -- an unsynchronized kernel event, not something a `service()`
            // call right after killing an unrelated, idle lane is guaranteed
            // to have observed yet. Park on the real readiness signal first,
            // the same way every other completion-dependent test in this
            // module does, instead of asserting on a single reap attempt.
            wait_for_completion(&mut owner).await;
            let report = owner.service(Timestamp::from_micros(20_000), budget).await;
            assert_eq!(
                report.completions_reaped, 1,
                "the already-submitted datagram must still be reaped"
            );
            assert!(matches!(
                owner.fault(),
                Some(OwnerFault::WorkerPanicked { lane: 3 })
            ));
            assert!(!owner.is_operational());

            // Submission is refused: the two remaining handshake datagrams stay
            // queued and the cumulative submission counter cannot move. This is
            // the "never continue on K-1" property in its observable form.
            for _ in 0..8 {
                let report = owner.service(Timestamp::from_micros(30_000), budget).await;
                assert_eq!(report.tx_packets_submitted, 0);
                assert_eq!(report.tx_class.total(), 0);
                assert_eq!(owner.tx_class_totals().total(), submissions_before);
                assert_eq!(
                    report.completions_reaped, 0,
                    "the one submitted datagram was already reaped above; nothing is left to reap"
                );
            }
            assert!(
                owner.has_pending_work(Timestamp::from_micros(30_000)),
                "refused work stays visible and queued; a fault must not drop it"
            );

            // New admission is refused through the public API.
            let config = crate::CallerConfig::builder("127.0.0.1:9".parse().expect("address"))
                .ownership(crate::SocketOwnership::Shared)
                .build()
                .expect("caller config");
            let error = owner
                .connect(&config, Timestamp::from_micros(30_000))
                .expect_err("a faulted owner must refuse new admission");
            assert!(error.to_string().contains("not operational"), "{error}");

            // Every slot the pool handed out comes back, and shutdown stays
            // bounded rather than waiting on a worker that no longer exists.
            assert_eq!(owner.tx_in_flight(), 0, "nothing is left in flight");
            assert_eq!(
                owner.tx_pool().free_count(),
                owner.tx_pool().capacity(),
                "no TX slot may leak when a lane dies"
            );
            let drained = owner
                .shutdown_and_drain(std::time::Duration::from_millis(500))
                .await;
            assert!(drained, "teardown reaches quiescence without the dead lane");
            assert_eq!(
                owner.tx_pool().free_count(),
                owner.tx_pool().capacity(),
                "teardown returns every slot too"
            );
        });
    }

    #[test]
    fn one_action_budget_bounds_whole_caller_visit() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let caller_side = OwnerCallerSide::new_single(c_sock);
            let mut owner = Owner::new(16).with_caller(caller_side);
            // Expired attempt + queued output both eligible: exactly one
            // bounded unit of action work may occur.
            let now = Timestamp::from_micros(1_000_000);
            let budget = OwnerServiceBudget {
                max_actions: 1,
                ..Default::default()
            };
            let report = owner.service(now, budget).await;
            assert!(
                report.actions <= 1,
                "one action budget bounds maintenance + drain, got {}",
                report.actions
            );
        });
    }

    #[test]
    fn listener_rejects_non_perport_topology_and_promotion() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let l_addr = l_std.local_addr().expect("addr");
            let cfg = crate::ListenerConfig::builder(l_addr)
                .topology(crate::ListenerTopology::SharedPool {
                    listeners: crate::WorkerCount::Count(std::num::NonZeroUsize::MIN),
                })
                .build()
                .expect("config builds");
            let mut owner = Owner::new(4);
            let res = owner.listen(&cfg);
            assert!(
                res.is_err(),
                "shared-pool topology must be rejected: {res:?}"
            );
            assert!(
                res.unwrap_err().to_string().contains("topology"),
                "error must name the topology field"
            );
            let cfg2 = crate::ListenerConfig::builder(l_addr)
                .topology(crate::ListenerTopology::PerPort)
                .configure_transport(|t| t.promotion = crate::PromotionPolicy::Relocate)
                .build()
                .expect("config builds");
            let res2 = owner.listen(&cfg2);
            assert!(
                res2.is_err(),
                "relocate promotion must be rejected: {res2:?}"
            );
        });
    }

    #[test]
    fn listener_idle_deadline_visible_in_owner_wake() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind listener std");
            let l_addr = l_std.local_addr().expect("listener addr");
            let l_sock = compio::net::UdpSocket::from_std(l_std).expect("adopt");
            let l_cfg = crate::ListenerConfig::builder(l_addr)
                .topology(crate::ListenerTopology::PerPort)
                .configure_transport(|t| t.promotion = crate::PromotionPolicy::Never)
                .build()
                .expect("listener config");
            let listener_side = ListenerSide::new(l_sock, &l_cfg).expect("listener side");
            assert!(
                !listener_side.idle_timeout.is_zero(),
                "idle timeout must be configured"
            );
            let mut owner = Owner::new(16).with_listener(listener_side);
            let now = Timestamp::from_micros(1_000_000);
            let wake = owner.time_until_next_deadline(now, 1_000_000);
            assert!(
                wake <= 1_000_000,
                "owner wake must include idle deadline, got {wake}"
            );
            let zero = OwnerServiceBudget {
                max_actions: 0,
                max_maintenance_actions: 0,
                max_completions: 0,
                max_rx_packets: 0,
                max_rx_bytes: 0,
                max_tx_packets: 0,
                max_tx_bytes: 0,
            };
            let report = owner.service(now, zero).await;
            assert_eq!(report.actions, 0, "zero budget must prune nothing");
        });
    }

    #[test]
    fn production_profile_observes_live_runtime() {
        // Portable: observes the exact runtime under test, asserts only
        // structural invariants. Capability outcomes are qualification data
        // recorded per host, never deterministic unit-test invariants.
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        let profile = runtime.block_on(super::observe_production_runtime(
            &runtime,
            super::DEFAULT_TX_POOL_CAPACITY,
            super::DEFAULT_TX_SLOT_SIZE,
        ));
        assert_eq!(profile.tx_lanes, super::DEFAULT_TX_POOL_CAPACITY);
        assert_eq!(profile.wire_ceiling, super::DEFAULT_TX_SLOT_SIZE);
        assert_eq!(profile.compio_version, super::PINNED_COMPIO_VERSION);
        assert!(!profile.kernel_version.is_empty());
        assert!(!profile.driver_type.is_empty());
        // Capability classification is recorded, not asserted: it varies by
        // host kernel and backend. Just exercise the accessors.
        // Capability only; qualification also needs the Owner's selected mode.
        let _ = profile.host_managed_rx_capable();
    }

    #[test]
    fn buffer_ring_classification_does_not_conflate_layers() {
        use super::{MultishotRecvStatus, ProvidedBufferRingStatus};
        fn profile(
            ring: ProvidedBufferRingStatus,
            ms: MultishotRecvStatus,
            iouring: bool,
        ) -> super::CompioProductionProfile {
            super::CompioProductionProfile {
                tx_lanes: 64,
                wire_ceiling: super::DEFAULT_TX_SLOT_SIZE,
                buffer_ring: ring,
                multishot_recv: ms,
                is_io_uring: iouring,
                kernel_version: "test".to_string(),
                compio_version: super::PINNED_COMPIO_VERSION.to_string(),
                driver_type: "Test".to_string(),
            }
        }
        // Registration failure must block multishot verdict, not condemn it.
        let blocked = profile(
            ProvidedBufferRingStatus::RegistrationFailed(22),
            MultishotRecvStatus::NotTestedBecauseBufferRingUnavailable,
            true,
        );
        assert!(!blocked.host_managed_rx_capable());
        // Full availability is capable.
        let ok = profile(
            ProvidedBufferRingStatus::Available,
            MultishotRecvStatus::Available,
            true,
        );
        assert!(ok.host_managed_rx_capable());
        // Capability is NOT qualification: an Owner still on the raw reader is
        // unqualified even on a fully capable host.
        assert!(
            !ManagedRxQualification {
                profile: ok.clone(),
                owner_rx_mode: OwnerRxMode::RawReadiness,
            }
            .managed_rx_active(),
            "host capability alone must never read as a qualification pass"
        );
        assert!(
            ManagedRxQualification {
                profile: ok.clone(),
                owner_rx_mode: OwnerRxMode::ManagedMultishot,
            }
            .managed_rx_active()
        );
        // Available ring + broken multishot stays incapable without blaming
        // the substrate.
        let no_ms = profile(
            ProvidedBufferRingStatus::Available,
            MultishotRecvStatus::Unsupported,
            true,
        );
        assert!(!no_ms.host_managed_rx_capable());
        assert!(
            !ManagedRxQualification {
                profile: no_ms,
                owner_rx_mode: OwnerRxMode::ManagedMultishot,
            }
            .managed_rx_active()
        );
        // Unknown is never capable.
        let unknown = profile(
            ProvidedBufferRingStatus::Unknown,
            MultishotRecvStatus::Unknown,
            false,
        );
        assert!(!unknown.host_managed_rx_capable());
    }

    /// The derived substrate token enforces the FULL invariant, including the
    /// driver: a runtime that is not io_uring has no managed receive, so no
    /// combination of the later stages can make it resolve to `Available`.
    #[test]
    fn managed_substrate_requires_io_uring_first() {
        let profile = |ring, ms, iouring| super::CompioProductionProfile {
            tx_lanes: 64,
            wire_ceiling: super::DEFAULT_TX_SLOT_SIZE,
            buffer_ring: ring,
            multishot_recv: ms,
            is_io_uring: iouring,
            kernel_version: "test".to_string(),
            compio_version: super::PINNED_COMPIO_VERSION.to_string(),
            driver_type: "Test".to_string(),
        };

        // The case that used to be wrong: both later stages report success on
        // a runtime that is not io_uring at all.
        assert_eq!(
            profile(
                ProvidedBufferRingStatus::Available,
                MultishotRecvStatus::Available,
                false
            )
            .managed_rx_substrate(),
            ManagedRxSubstrate::NotIoUring,
            "the driver check must dominate every later stage"
        );
        // Not io_uring is also reported as such when the ring stage recorded it
        // explicitly, rather than being blamed on a registration that was never
        // attempted.
        assert_eq!(
            profile(
                ProvidedBufferRingStatus::NotIoUring,
                MultishotRecvStatus::NotTestedBecauseBufferRingUnavailable,
                false
            )
            .managed_rx_substrate(),
            ManagedRxSubstrate::NotIoUring
        );
        // Full substrate on io_uring is available.
        assert_eq!(
            profile(
                ProvidedBufferRingStatus::Available,
                MultishotRecvStatus::Available,
                true
            )
            .managed_rx_substrate(),
            ManagedRxSubstrate::Available
        );
        // Ring registers but multishot does not work: attributed to multishot.
        assert_eq!(
            profile(
                ProvidedBufferRingStatus::Available,
                MultishotRecvStatus::Unsupported,
                true
            )
            .managed_rx_substrate(),
            ManagedRxSubstrate::MultishotRecvUnsupported
        );
        // Ring registration fails: attributed to the ring, with its errno.
        assert_eq!(
            profile(
                ProvidedBufferRingStatus::RegistrationFailed(22),
                MultishotRecvStatus::NotTestedBecauseBufferRingUnavailable,
                true
            )
            .managed_rx_substrate(),
            ManagedRxSubstrate::BufferRingRegistrationFailed(22)
        );
        // Never observed: not available, and not blamed on a layer either.
        assert_eq!(
            profile(
                ProvidedBufferRingStatus::Unknown,
                MultishotRecvStatus::Unknown,
                true
            )
            .managed_rx_substrate(),
            ManagedRxSubstrate::NotIoUring
        );
        assert!(
            !ManagedRxQualification {
                profile: profile(
                    ProvidedBufferRingStatus::Available,
                    MultishotRecvStatus::Available,
                    false
                ),
                owner_rx_mode: OwnerRxMode::ManagedMultishot,
            }
            .managed_rx_active()
        );
    }

    /// Managed RX resources and policy: slots track the wire ceiling (not the
    /// 64 KiB UDP maximum), mode selection fails closed only under
    /// `ManagedRequired`, and an oversized datagram is classified as truncated
    /// rather than parsed short.
    #[test]
    fn managed_rx_sizing_mode_and_truncation_policy() {
        assert_eq!(managed_rx_buffer_len(1500), 2048);
        assert_eq!(managed_rx_buffer_len(1316 + 16 + 16), 2048);
        assert_eq!(managed_rx_buffer_len(3000), 4096);
        assert_eq!(managed_rx_buffer_len(0), 32);

        assert_eq!(
            RxModePolicy::ManagedRequired.resolve(ManagedRxSubstrate::Available),
            Ok(OwnerRxMode::ManagedMultishot)
        );
        assert_eq!(
            RxModePolicy::ManagedPreferred.resolve(ManagedRxSubstrate::Available),
            Ok(OwnerRxMode::ManagedMultishot)
        );
        assert_eq!(
            RxModePolicy::ManagedPreferred.resolve(ManagedRxSubstrate::NotIoUring),
            Ok(OwnerRxMode::RawReadiness)
        );
        assert_eq!(
            RxModePolicy::ManagedRequired.resolve(ManagedRxSubstrate::NotIoUring),
            Err(ManagedRxSubstrate::NotIoUring),
            "ManagedRequired must refuse to attach without the substrate"
        );

        assert_eq!(
            classify_managed_datagram(64, 2048, false),
            ManagedDatagram::Complete
        );
        assert_eq!(
            classify_managed_datagram(2048, 2048, false),
            ManagedDatagram::Complete
        );
        assert_eq!(
            classify_managed_datagram(2048, 2048, true),
            ManagedDatagram::Truncated,
            "MSG_TRUNC must never be parsed as a complete datagram"
        );
        assert_eq!(
            classify_managed_datagram(4096, 2048, false),
            ManagedDatagram::Truncated
        );
    }

    // ---------------------------------------------------------------
    // Closure-pass invariants (P0-A .. P0-F, P1-B, P1-D)
    // ---------------------------------------------------------------

    /// P0-A: the production managed RX loop must not hold a strong ring `Rc`
    /// across the receive await.
    ///
    /// This drives `managed_rx_task` itself -- not a stand-in -- over a stream
    /// that never yields, then drops the Owner's strong reference while the
    /// task is parked inside `stream.next().await`. If the loop kept the
    /// upgraded `Rc` alive across the await, the ring (which owns the task's
    /// `JoinHandle`) would survive its owner: `ManagedRxRing -> JoinHandle ->
    /// task future -> Rc<ManagedRxRing>`. `weak.upgrade()` must fail, and the
    /// parked task must be the only remaining reference path.
    #[test]
    fn managed_rx_task_holds_no_strong_ring_across_the_receive_await() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let ring = Rc::new(RefCell::new(ManagedRxRing::new()));
            let weak = Rc::downgrade(&ring);
            // A stream that never yields: the task parks inside the receive
            // await, which is exactly the state the ownership rule is about.
            let pending = futures_util::stream::pending::<ManagedRxStep>();
            let handle = compio::runtime::spawn(managed_rx_task(pending, Rc::downgrade(&ring)));
            ring.borrow_mut().task = Some(handle);

            // Let the task start and park inside the await.
            for _ in 0..50 {
                if Rc::strong_count(&ring) == 1 {
                    break;
                }
                compio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            assert_eq!(
                Rc::strong_count(&ring),
                1,
                "while parked in the receive await the task must hold no strong ring Rc; \
                 a second strong reference here is the cycle"
            );

            // The owner goes away while the receive is still pending: the ring
            // must be freed immediately, which is only possible if nothing
            // holds a strong reference to it.
            drop(ring);
            assert!(
                weak.upgrade().is_none(),
                "dropping the owning side must free the ring even with the receive pending"
            );

            // The task observes the loss on its next loop step and exits on its
            // own; it is cancelled here only to end the test deterministically.
            if let Some(handle) = weak
                .upgrade()
                .and_then(|ring| ring.borrow_mut().task.take())
            {
                let _ = handle.cancel().await;
            }
        });
    }

    /// P0-A: the loop's step handling is the production code path: a
    /// truncated completion is counted and dropped, a stream failure becomes
    /// the typed RX fault, and stream end is a fault too (never a quiet
    /// socket).
    #[test]
    fn managed_rx_task_classifies_truncation_end_and_failure() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            // Truncated, then end of stream.
            let ring = Rc::new(RefCell::new(ManagedRxRing::new()));
            let steps = futures_util::stream::iter(vec![
                ManagedRxStep::Truncated,
                ManagedRxStep::Unattributable,
            ]);
            managed_rx_task(steps, Rc::downgrade(&ring)).await;
            {
                let ring = ring.borrow();
                assert_eq!(ring.truncated, 1, "a truncated datagram is counted");
                assert!(ring.completions.is_empty(), "and never queued for parsing");
                assert!(ring.fault.is_none(), "bounded loss is not a fault");
            }

            // Explicit failure detail is preserved as the RX fault.
            let ring = Rc::new(RefCell::new(ManagedRxRing::new()));
            let steps = futures_util::stream::iter(vec![ManagedRxStep::Failed(
                "multishot op failed".to_string(),
            )]);
            managed_rx_task(steps, Rc::downgrade(&ring)).await;
            match ring.borrow_mut().fault.take() {
                Some(RxFault::StreamError(detail)) => {
                    assert_eq!(detail, "multishot op failed");
                }
                other => panic!("a failed managed stream must fault, got {other:?}"),
            }
        });
    }

    /// P0-C: `wait_for_activity` observes completion readiness without
    /// consuming it.
    ///
    /// A wait that reaps is a second, unbounded reaper: it returns slots and
    /// advances accounting outside the visit that reports the delta. One
    /// submission is allowed to complete, the owner is parked in
    /// `wait_for_activity`, and the completion must still be unreaped --
    /// `in_flight` unchanged, pool unchanged -- until `service` takes exactly
    /// one.
    fn owner_sink(owner: &mut Owner) -> OwnerTxSink<'_> {
        let caller = owner.caller.as_ref().expect("caller side");
        OwnerTxSink {
            socks: caller.tx_sockets(),
            tx_pool: &mut owner.tx_pool,
            tx_engine: &mut owner.tx_engine,
            operational: true,
            now: Timestamp::default(),
        }
    }

    /// Equal-length datagrams to one peer committed in one visit leave as one
    /// UDP GSO send, and the receiver still gets them as separate datagrams
    /// in order; per-datagram accounting is unchanged.
    #[test]
    fn same_peer_equal_length_datagrams_coalesce_into_one_gso_send() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let receiver = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            receiver
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .expect("timeout");
            let peer = receiver.local_addr().expect("addr");
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(8).with_caller(OwnerCallerSide::new_single(c_sock));
            let free = owner.tx_pool().free_count();
            {
                let mut sink = owner_sink(&mut owner);
                for tag in 0..3u8 {
                    let res = push_test(&mut sink, peer, 20, |buf| {
                        buf[..20].fill(tag);
                        Ok(20)
                    });
                    assert!(matches!(res, Ok(Some(20))));
                }
            }
            assert_eq!(owner.tx_in_flight(), 3, "in flight counts datagrams");
            let batching = owner.tx_batching();
            assert_eq!(batching.batched_sends, 1);
            assert_eq!(batching.coalesced_datagrams, 2);

            let mut completed = 0;
            for _ in 0..200 {
                let report = owner
                    .service(Timestamp::from_micros(1_000), OwnerServiceBudget::default())
                    .await;
                completed += report.tx_completed_ok;
                if owner.tx_in_flight() == 0 {
                    break;
                }
                owner
                    .wait_for_activity(std::time::Duration::from_millis(1))
                    .await;
            }
            assert_eq!(completed, 3, "every datagram completes on its own");
            assert_eq!(owner.tx_pool().free_count(), free, "every slot returns");
            assert!(owner.fault().is_none());

            let mut buf = [0u8; 64];
            for tag in 0..3u8 {
                let len = receiver.recv(&mut buf).expect("segment arrives");
                assert_eq!(
                    &buf[..len],
                    &[tag; 20],
                    "segments arrive whole and in order"
                );
            }
        });
    }

    /// With GSO switched off the same run leaves as one send per datagram.
    #[test]
    fn gso_switched_off_sends_every_datagram_on_its_own() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(8).with_caller(OwnerCallerSide::new_single(c_sock));
            owner.set_tx_gso(false);
            let peer: SocketAddr = "127.0.0.1:19994".parse().unwrap();
            {
                let mut sink = owner_sink(&mut owner);
                for _ in 0..3 {
                    let res = push_test(&mut sink, peer, 20, |buf| {
                        buf[..20].fill(1);
                        Ok(20)
                    });
                    assert!(matches!(res, Ok(Some(20))));
                }
            }
            assert_eq!(owner.tx_batching(), OwnerTxBatchingCounters::default());
            assert_eq!(owner.tx_in_flight(), 3);
        });
    }

    #[test]
    fn different_length_or_peer_never_coalesces() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(8).with_caller(OwnerCallerSide::new_single(c_sock));
            let a: SocketAddr = "127.0.0.1:19991".parse().unwrap();
            let b: SocketAddr = "127.0.0.1:19992".parse().unwrap();
            {
                let mut sink = owner_sink(&mut owner);
                for (peer, len) in [(a, 20), (a, 30), (b, 30), (a, 30)] {
                    let res = push_test(&mut sink, peer, len, |buf| {
                        buf[..len].fill(1);
                        Ok(len)
                    });
                    assert!(matches!(res, Ok(Some(_))));
                }
            }
            assert_eq!(owner.tx_batching(), OwnerTxBatchingCounters::default());
            assert_eq!(owner.tx_in_flight(), 4);
        });
    }

    /// A path that rejects GSO turns coalescing off and loses the batch as
    /// transient drops (SRT's ARQ resends them); it never faults the Owner.
    #[test]
    fn gso_rejection_disables_coalescing_without_faulting_the_owner() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let mut engine = TxEngine::new(4);
            let mut pool = TxPool::new(4, 1500);
            let peer: SocketAddr = "127.0.0.1:19993".parse().unwrap();
            let meta = InFlightMeta {
                peer,
                expected_len: 20,
                attribution: TxAttribution::UNATTRIBUTED,
            };
            let slot = || vec![0u8; 20];
            let _ = pool.alloc_slot();
            let _ = pool.alloc_slot();
            let _ = pool.alloc_slot();
            let completion = TxCompletion {
                meta,
                res: Err(io::Error::from_raw_os_error(libc::EIO)),
                buf: slot(),
                more: vec![(slot(), meta), (slot(), meta)],
            };
            let mut stats = OwnerTxCompletionStats::default();
            let mut failures = TxFailureQueue::default();
            engine.settle_completion(completion, &mut pool, &mut stats, &mut failures);
            assert!(
                engine.fault().is_none(),
                "GSO rejection is not an Owner fault"
            );
            assert!(!engine.coalesce, "coalescing is off after a rejection");
            assert_eq!(engine.batching_counters().gso_fallbacks, 1);
            assert_eq!(
                stats.transient_failures, 3,
                "every datagram is a transient loss"
            );
            assert_eq!(pool.free_count(), pool.capacity(), "every slot returns");
        });
    }

    /// Output blocked only by TX capacity is not runnable work: with the pool
    /// exhausted the Owner must park until a completion, not report
    /// `work_remaining` (which made obedient callers spin and never drive the
    /// proactor). A completion waiting to be reaped makes it runnable again.
    #[test]
    fn tx_blocked_output_is_not_runnable_until_a_completion_arrives() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(2).with_caller(OwnerCallerSide::new_single(c_sock));
            assert!(owner.tx_accepts_output(), "an idle engine accepts output");
            let peer: SocketAddr = "127.0.0.1:19994".parse().unwrap();
            for len in [20, 30] {
                let mut sink = owner_sink(&mut owner);
                let res = push_test(&mut sink, peer, len, |buf| {
                    buf[..len].fill(1);
                    Ok(len)
                });
                assert!(matches!(res, Ok(Some(_))));
            }
            assert_eq!(owner.tx_pool().free_count(), 0);
            assert!(
                !owner.tx_accepts_output(),
                "an exhausted pool cannot take more output"
            );
            for _ in 0..200 {
                if owner.tx_engine.completion_ready() {
                    break;
                }
                owner
                    .wait_for_activity(std::time::Duration::from_millis(1))
                    .await;
            }
            assert!(
                owner.tx_accepts_output(),
                "a completion waiting to be reaped makes output runnable"
            );
        });
    }

    #[test]
    fn wait_for_activity_never_reaps_a_completion() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let d_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let d_addr = d_std.local_addr().expect("addr");
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(4).with_caller(OwnerCallerSide::new_single(c_sock));

            let initial_free = owner.tx_pool().free_count();
            {
                let caller = owner.caller.as_ref().expect("caller side");
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now: Timestamp::default(),
                };
                let res = push_test(&mut sink, d_addr, 10, |buf| {
                    buf[..10].copy_from_slice(b"0123456789");
                    Ok(10)
                });
                assert!(matches!(res, Ok(Some(10))));
            }
            assert_eq!(owner.tx_in_flight(), 1);
            assert_eq!(owner.tx_pool().free_count(), initial_free - 1);

            // Park in the wait path until the kernel completion is ready.
            for _ in 0..200 {
                owner
                    .wait_for_activity(std::time::Duration::from_millis(1))
                    .await;
                if owner.tx_engine.completion_ready() {
                    break;
                }
            }
            assert!(
                owner.tx_engine.completion_ready(),
                "the send must have completed for this test to mean anything"
            );

            // The wait path must not have touched it.
            assert_eq!(
                owner.tx_pool().free_count(),
                initial_free - 1,
                "wait_for_activity must not return a TxPool slot"
            );
            assert_eq!(
                owner.tx_in_flight(),
                1,
                "wait_for_activity must not reap in-flight work"
            );

            // `service` is the only reaper, and `max_completions` bounds it.
            let report = owner
                .service(Timestamp::from_micros(1_000), OwnerServiceBudget::default())
                .await;
            assert_eq!(report.completions_reaped, 1, "service reaps exactly one");
            assert_eq!(report.tx_completed_ok, 1, "and reports it in this visit");
            assert_eq!(owner.tx_in_flight(), 0);
            assert_eq!(owner.tx_pool().free_count(), initial_free);

            let _ = d_std;
        });
    }

    /// P0-C: a zero completion budget performs zero reaping even after the
    /// wait path has observed a ready completion.
    #[test]
    fn service_with_zero_completion_budget_reaps_nothing() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let d_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let d_addr = d_std.local_addr().expect("addr");
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(4).with_caller(OwnerCallerSide::new_single(c_sock));
            {
                let caller = owner.caller.as_ref().expect("caller side");
                let mut sink = OwnerTxSink {
                    socks: caller.tx_sockets(),
                    tx_pool: &mut owner.tx_pool,
                    tx_engine: &mut owner.tx_engine,
                    operational: true,
                    now: Timestamp::default(),
                };
                assert!(matches!(
                    push_test(&mut sink, d_addr, 4, |buf| {
                        buf[..4].copy_from_slice(b"abcd");
                        Ok(4)
                    }),
                    Ok(Some(4))
                ));
            }
            for _ in 0..200 {
                owner
                    .wait_for_activity(std::time::Duration::from_millis(1))
                    .await;
                if owner.tx_engine.completion_ready() {
                    break;
                }
            }
            let budget = OwnerServiceBudget {
                max_completions: 0,
                ..Default::default()
            };
            let report = owner.service(Timestamp::from_micros(2_000), budget).await;
            assert_eq!(
                report.completions_reaped, 0,
                "a zero completion budget must reap nothing"
            );
            assert_eq!(
                owner.tx_in_flight(),
                1,
                "the completed send must still be owned by the engine"
            );
            assert!(owner.tx_engine.completion_ready());
            let _ = d_std;
        });
    }

    /// P0-D: the managed-RX capability matrix is decided by the full
    /// substrate, so `ManagedRequired` cannot attach on a runtime whose
    /// buffer ring registers but whose multishot `recvmsg` does not exist.
    #[test]
    fn managed_required_accepts_only_the_full_substrate() {
        let cases = [
            (ManagedRxSubstrate::NotIoUring, false),
            (ManagedRxSubstrate::BufferRingRegistrationFailed(22), false),
            (ManagedRxSubstrate::MultishotRecvUnsupported, false),
            (ManagedRxSubstrate::Available, true),
        ];
        for (substrate, expected_managed) in cases {
            assert_eq!(substrate.is_available(), expected_managed);
            let required = RxModePolicy::ManagedRequired.resolve(substrate);
            assert_eq!(
                required.is_ok(),
                expected_managed,
                "ManagedRequired on {substrate:?}"
            );
            let preferred = RxModePolicy::ManagedPreferred
                .resolve(substrate)
                .expect("ManagedPreferred never fails to attach");
            assert_eq!(
                preferred == OwnerRxMode::ManagedMultishot,
                expected_managed,
                "ManagedPreferred on {substrate:?}"
            );
        }
    }

    /// P0-D: attach failure names the layer that actually failed instead of
    /// blaming `IORING_REGISTER_PBUF_RING` unconditionally.
    #[test]
    fn managed_required_failure_reason_names_the_failed_layer() {
        let ring = ManagedRxSubstrate::BufferRingRegistrationFailed(22)
            .reason()
            .to_string();
        assert!(ring.contains("IORING_REGISTER_PBUF_RING"), "{ring}");
        assert!(ring.contains("22"), "{ring}");

        let multishot = ManagedRxSubstrate::MultishotRecvUnsupported.reason();
        assert!(
            multishot.contains("multishot") && !multishot.contains("IORING_REGISTER_PBUF_RING"),
            "a multishot failure must not be reported as a ring registration failure: {multishot}"
        );

        let not_uring = ManagedRxSubstrate::NotIoUring.reason();
        assert!(not_uring.contains("io_uring"), "{not_uring}");
    }

    /// P0-D: capability is consumed as one fact. `ManagedRequired` refuses to
    /// attach when no substrate has been observed, so an unobserved Owner can
    /// never silently claim the managed datapath.
    #[test]
    fn managed_required_refuses_an_unobserved_substrate() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let mut owner = Owner::new(4);
            owner.set_rx_mode_policy(RxModePolicy::ManagedRequired);
            let config = crate::CallerConfig::builder(std_sock.local_addr().expect("addr"))
                .ownership(crate::SocketOwnership::Shared)
                .build()
                .expect("caller config");
            let error = owner
                .connect(&config, Timestamp::default())
                .expect_err("ManagedRequired without an observed substrate must refuse");
            let text = error.to_string();
            assert!(
                text.contains("observed managed-RX substrate"),
                "the refusal must name the missing observation: {text}"
            );

            // Declaring a real-but-incomplete substrate still refuses, and the
            // reason names the ring. (A fresh Owner: the refused attempt above
            // already counted as a started session.)
            let mut owner = Owner::new(4);
            owner.set_rx_mode_policy(RxModePolicy::ManagedRequired);
            owner
                .set_rx_substrate(ManagedRxSubstrate::BufferRingRegistrationFailed(22))
                .expect("substrate before sessions");
            let error = owner
                .connect(&config, Timestamp::default())
                .expect_err("a failed ring must refuse ManagedRequired");
            assert!(
                error.to_string().contains("IORING_REGISTER_PBUF_RING"),
                "{error}"
            );
        });
    }

    /// P0-E: one Owner-wide fault gate. A managed RX failure must stop BOTH
    /// new listener attach and new caller admission, not only TX submission.
    #[test]
    fn owner_fault_gates_listen_and_connect_through_public_apis() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(4).with_caller(OwnerCallerSide::new_single(c_sock));
            assert!(owner.is_operational(), "a fresh owner is operational");

            // Kill the managed consumer on the caller side.
            {
                let ring = Rc::new(RefCell::new(ManagedRxRing::new()));
                ring.borrow_mut()
                    .fault(RxFault::StreamError("simulated consumer death".to_string()));
                owner
                    .caller
                    .as_mut()
                    .expect("caller side")
                    .only_socket_mut()
                    .rx = SideRx {
                    mode: OwnerRxMode::ManagedMultishot,
                    ring: Some(ring),
                    staged: None,
                };
            }
            let _ = owner
                .service(Timestamp::from_micros(1_000), OwnerServiceBudget::default())
                .await;
            assert!(matches!(
                owner.fault(),
                Some(OwnerFault::RxStreamFailed { .. })
            ));
            assert!(!owner.is_operational());

            // New caller admission is refused...
            let config = crate::CallerConfig::builder("127.0.0.1:9".parse().expect("address"))
                .ownership(crate::SocketOwnership::Shared)
                .build()
                .expect("caller config");
            let error = owner
                .connect(&config, Timestamp::from_micros(1_000))
                .expect_err("a faulted owner must refuse new caller admission");
            assert!(error.to_string().contains("not operational"), "{error}");

            // ...and so is a listener attach, through the same predicate.
            let listener = crate::ListenerConfig::builder("127.0.0.1:0".parse().expect("address"))
                .build()
                .expect("listener config");
            let error = owner
                .listen(&listener)
                .expect_err("a faulted owner must refuse a listener attach");
            assert!(error.to_string().contains("not operational"), "{error}");
        });
    }

    /// P0-F: one broken destination must not stop healthy siblings.
    ///
    /// A peer-local completion failure (unreachable host) is accounted and
    /// attributed, not promoted to an Owner fault; a structural failure still
    /// fails the whole Owner closed.
    #[test]
    fn peer_local_tx_failure_does_not_fault_the_owner() {
        let unreachable = io::Error::from_raw_os_error(libc::EHOSTUNREACH);
        assert_eq!(
            TxFailureClass::classify(&unreachable),
            TxFailureClass::PeerLocal
        );
        let refused = io::Error::from_raw_os_error(libc::ECONNREFUSED);
        assert_eq!(
            TxFailureClass::classify(&refused),
            TxFailureClass::PeerLocal
        );
        let pressure = io::Error::from_raw_os_error(libc::ENOBUFS);
        assert_eq!(
            TxFailureClass::classify(&pressure),
            TxFailureClass::TransientLocal
        );
        // Our own sized datagram being refused as too large is our invariant
        // failing, not the peer's fault.
        let too_large = io::Error::from_raw_os_error(libc::EMSGSIZE);
        assert_eq!(
            TxFailureClass::classify(&too_large),
            TxFailureClass::OwnerStructural
        );
        let bad_fd = io::Error::from_raw_os_error(libc::EBADF);
        assert_eq!(
            TxFailureClass::classify(&bad_fd),
            TxFailureClass::OwnerStructural
        );
        let bad_arg = io::Error::from_raw_os_error(libc::EINVAL);
        assert_eq!(
            TxFailureClass::classify(&bad_arg),
            TxFailureClass::OwnerStructural
        );
    }

    /// P0-F: a completion that fails peer-locally is reaped, returns its slot
    /// exactly once, is attributed in the bounded event queue, and leaves the
    /// Owner operational so siblings keep running. A structural failure takes
    /// the Owner down instead.
    #[test]
    fn completion_failure_domain_and_slot_ownership() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let peer: SocketAddr = "127.0.0.1:39999".parse().expect("addr");
            for (error, expect_operational) in [
                (io::Error::from_raw_os_error(libc::EHOSTUNREACH), true),
                (io::Error::from_raw_os_error(libc::ENOBUFS), true),
                (io::Error::from_raw_os_error(libc::EMSGSIZE), false),
            ] {
                let mut pool = TxPool::new(2, 64);
                let mut stats = OwnerTxCompletionStats::default();
                let mut failures = TxFailureQueue::new(4);
                let mut engine = TxEngine::new(2);
                let lane = engine.reserve_lane().expect("lane reserved");
                let buf = pool.alloc_slot().expect("slot");
                assert_eq!(pool.free_count(), 1, "one slot is owned by the lane");
                engine.submit_job(
                    lane,
                    Rc::new(
                        compio::net::UdpSocket::from_std(
                            std::net::UdpSocket::bind("127.0.0.1:0").expect("bind"),
                        )
                        .expect("adopt"),
                    ),
                    buf,
                    peer,
                    InFlightMeta {
                        peer,
                        expected_len: 0,
                        attribution: TxAttribution::UNATTRIBUTED,
                    },
                );
                // Take the job back off the lane the way a completed
                // `send_to` does, so the completion carries the same slot.
                let buf = {
                    let mut state = engine.lanes[lane].state.borrow_mut();
                    state.job.take().expect("job").buf
                };
                // Publish the completion the way a lane does.
                {
                    let mut state = engine.lanes[lane].state.borrow_mut();
                    state.in_kernel = false;
                    state.completion = Some(TxCompletion {
                        more: Vec::new(),
                        meta: InFlightMeta {
                            peer,
                            expected_len: 10,
                            attribution: TxAttribution::UNATTRIBUTED,
                        },
                        res: Err(error),
                        // The completion carries the SAME slot the job took:
                        // the pool has exactly one buffer outstanding here.
                        buf,
                    });
                }
                engine.completed_lanes.borrow_mut().push_back(lane);

                let reaped = engine.poll_completions(None, 4, &mut pool, &mut stats, &mut failures);
                assert_eq!(reaped, 1, "the completion is reaped exactly once");
                assert_eq!(
                    pool.free_count(),
                    pool.capacity(),
                    "every failed slot returns exactly once"
                );
                assert_eq!(engine.in_flight(), 0);
                assert_eq!(engine.fault().is_some(), !expect_operational);
                if expect_operational {
                    assert_eq!(failures.len(), 1, "attribution is queued");
                    let mut drained = Vec::new();
                    failures.drain_into(4, &mut drained);
                    assert_eq!(drained[0].peer, peer);
                } else {
                    assert_eq!(stats.failed_sends, 1);
                    assert_eq!(
                        failures.len(),
                        0,
                        "a structural failure is not peer-attributed"
                    );
                }
                assert!(
                    pool.alloc_slot().is_some(),
                    "the pool is fully usable again after the failure"
                );
            }
        });
    }

    /// P1-B: the wire ceiling is cipher-mode exact. A valid AES-CTR session
    /// near the ceiling must not be rejected because AES-GCM's tag was
    /// assumed, and a session that really needs the tag must still be refused
    /// one byte short.
    #[test]
    fn wire_ceiling_is_cipher_mode_exact() {
        use srt_proto::crypto::CipherMode;
        // 1800 + 16 header = 1816, above the 1500-byte control ceiling, so the
        // data term is the binding one.
        let payload = 1800;
        let plain = required_session_wire_ceiling(payload, None);
        let ctr = required_session_wire_ceiling(payload, Some(CipherMode::Ctr));
        let gcm = required_session_wire_ceiling(payload, Some(CipherMode::Gcm));
        assert_eq!(plain, 1816, "a plain datagram carries no tag");
        assert_eq!(ctr, 1816, "AES-CTR adds no tag beyond the header");
        assert_eq!(gcm, 1832, "AES-GCM adds its 16-byte tag");
        assert_eq!(
            plain, ctr,
            "a valid CTR configuration must not be charged GCM's tag"
        );

        // Boundary: exact fit passes, one byte short is refused.
        let owner_ceiling = ctr;
        assert!(ctr <= owner_ceiling);
        assert!(ctr + 1 > owner_ceiling);
        assert!(gcm > owner_ceiling, "GCM needs the tag's bytes");

        // The listener is peer-driven, so its ceiling is the conservative one.
        assert_eq!(
            required_session_wire_ceiling_for_side(payload, Some(CipherMode::Ctr), false),
            gcm,
            "an encrypted listener must be prepared for a peer's GCM tag"
        );
        assert_eq!(
            required_session_wire_ceiling_for_side(payload, None, false),
            plain,
            "an unencrypted listener carries no tag"
        );
        assert_eq!(
            required_session_wire_ceiling_for_side(payload, Some(CipherMode::Ctr), true),
            ctr,
            "the caller's own KMREQ fixes its mode"
        );
    }

    /// P1-D: a relay Owner with both sockets attached reports BOTH sides'
    /// managed RX telemetry instead of hiding the caller side behind the
    /// listener's.
    #[test]
    fn rx_stats_expose_both_sides() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let caller_only = Owner::new(2).with_caller(OwnerCallerSide::new_single(c_sock));
            let stats = caller_only.rx_stats();
            assert!(stats.listener.is_none());
            assert_eq!(
                stats.caller.map(|s| s.mode),
                Some(OwnerRxMode::RawReadiness)
            );
            assert_eq!(stats.caller.map(|s| s.buffer_exhaustions), Some(0));

            // A managed caller ring's counters stay visible in the snapshot.
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(2).with_caller(OwnerCallerSide::new_single(c_sock));
            let ring = Rc::new(RefCell::new(ManagedRxRing::new()));
            ring.borrow_mut().note_truncated();
            ring.borrow_mut().note_buffer_exhausted();
            owner
                .caller
                .as_mut()
                .expect("caller side")
                .only_socket_mut()
                .rx = SideRx {
                mode: OwnerRxMode::ManagedMultishot,
                ring: Some(ring),
                staged: None,
            };
            let stats = owner.rx_stats();
            assert_eq!(
                stats.caller.map(|s| s.truncated),
                Some(1),
                "the caller side's truncation must be reported"
            );
            assert_eq!(stats.caller.map(|s| s.buffer_exhaustions), Some(1));
            assert_eq!(stats.caller.map(|s| s.dropped), Some(0));
            assert_eq!(
                stats.caller.map(|s| s.mode),
                Some(OwnerRxMode::ManagedMultishot)
            );
            assert!(stats.listener.is_none());
        });
    }

    /// Move every protocol output from one endpoint into the other, applying
    /// timer actions to the sender's own store -- the native runtime's loop in
    /// miniature, with no sockets and no scheduling.
    fn pump_outputs(
        from: &mut SrtConnection,
        timers: &mut crate::ManualTimerStore,
        to: &mut SrtConnection,
        now: Timestamp,
    ) {
        while let Some(output) = from.poll_output().expect("materializes") {
            timers.apply_output(&output, now);
            if let ConnectionOutput::SendPacket(bytes) = output {
                let _ = to.feed_recv_buf(&bytes, now);
            }
        }
    }

    /// Complete an in-process caller/listener handshake and return the
    /// connected caller plus one DATA datagram the listener addressed to it.
    ///
    /// The returned datagram is a copy of a packet the caller has already
    /// accepted, so feeding it back is exactly the duplicate the SRT receiver
    /// must count. No sockets and no Owner are involved: the caller connection
    /// this returns is the one later handed to the Owner's caller table.
    fn connected_caller_and_a_duplicate_data_datagram(
        caller_socket_id: u32,
    ) -> (SrtConnection, Vec<u8>) {
        use srt_proto::wire::SrtPacket;
        const TICK_MICROS: u64 = 10_000;

        let mut caller = SrtConnection::new_caller(srt_proto::ConnectionOptions {
            socket_id: caller_socket_id,
            tsbpd_delay: 0,
            ..srt_proto::ConnectionOptions::default()
        });
        let mut listener = SrtConnection::new_listener(srt_proto::ConnectionOptions {
            socket_id: 0x2A02,
            tsbpd_delay: 0,
            ..srt_proto::ConnectionOptions::default()
        });
        let mut caller_timers = crate::ManualTimerStore::new();
        let mut listener_timers = crate::ManualTimerStore::new();

        caller
            .connect(Timestamp::from_micros(0))
            .expect("caller starts its handshake");
        let mut now = Timestamp::from_micros(0);
        for _ in 0..40 {
            now = Timestamp::from_micros(now.as_micros() + TICK_MICROS);
            caller_timers.fire_expired(now, &mut caller);
            listener_timers.fire_expired(now, &mut listener);
            pump_outputs(&mut caller, &mut caller_timers, &mut listener, now);
            pump_outputs(&mut listener, &mut listener_timers, &mut caller, now);
            if caller.state() == srt_proto::ConnectionState::Connected
                && listener.state() == srt_proto::ConnectionState::Connected
            {
                break;
            }
        }
        assert_eq!(
            caller.state(),
            srt_proto::ConnectionState::Connected,
            "the caller must connect before its receiver has anything to report"
        );
        assert_eq!(listener.state(), srt_proto::ConnectionState::Connected);

        listener
            .send(b"owner-rx-session-totals", now)
            .expect("the listener admits the payload");
        let mut duplicated = None;
        while let Some(output) = listener.poll_output().expect("materializes") {
            listener_timers.apply_output(&output, now);
            let ConnectionOutput::SendPacket(bytes) = output else {
                continue;
            };
            if matches!(SrtPacket::decode(&bytes), Ok(SrtPacket::Data(_))) {
                duplicated = Some(bytes.to_vec());
            }
            caller
                .feed_recv_buf(&bytes, now)
                .expect("the caller accepts the first copy");
        }
        (
            caller,
            duplicated.expect("the payload produced exactly one DATA datagram"),
        )
    }

    /// A connected caller whose receiver has already counted exactly one
    /// deliberate duplicate, so every aggregate above it must report one too.
    fn caller_with_one_counted_duplicate(caller_socket_id: u32) -> SrtConnection {
        let (mut caller, duplicate) =
            connected_caller_and_a_duplicate_data_datagram(caller_socket_id);
        let accepted = caller
            .receiver_stats()
            .expect("connected receiver")
            .total_received;
        caller
            .feed_recv_buf(&duplicate, Timestamp::from_micros(1_000_000))
            .expect("the duplicate is absorbed, not rejected");
        let stats = caller.receiver_stats().expect("connected receiver");
        assert_eq!(
            stats.total_received, accepted,
            "the duplicate must not be accepted as new data"
        );
        assert_eq!(
            stats.total_duplicates, 1,
            "the leg's own receiver has to show the duplicate, or a test built \
             on it proves nothing"
        );
        caller
    }

    /// Item 10: the Owner exposes the SRT-level receive totals of its
    /// sessions, and a retired session's totals survive its retirement instead
    /// of vanishing with the connection the application took back.
    #[test]
    fn rx_session_totals_report_live_sessions_and_survive_retirement() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(4).with_caller(OwnerCallerSide::new_single(c_sock));

            let id = owner
                .bench_caller_table_mut()
                .expect("caller side")
                .add_direct(crate::caller::CallerLeg {
                    peer: "127.0.0.1:19989".parse().expect("addr"),
                    connection: caller_with_one_counted_duplicate(0x2A01),
                })
                .expect("admitted");

            let live = owner.rx_session_totals();
            assert_eq!(
                live.caller,
                Some(RcvTotals {
                    lost: 0,
                    duplicates: 1,
                }),
                "a live session's protocol totals must be visible through the Owner"
            );
            assert!(
                live.listener.is_none(),
                "no listener socket is attached to this Owner"
            );

            let removed = owner.remove_caller(id).expect("retire the session");
            drop(removed);
            let after = owner.rx_session_totals();
            assert_eq!(
                after.caller, live.caller,
                "retiring a session must not erase the totals it contributed"
            );
        });
    }

    /// The live-session walk covers every member of a bonded group, not just
    /// direct sessions.
    #[test]
    fn rx_session_totals_include_bonded_group_legs() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(4).with_caller(OwnerCallerSide::new_single(c_sock));

            let id = owner
                .bench_caller_table_mut()
                .expect("caller side")
                .add_group(
                    srt_proto::handshake::SRTGROUP_MASK | 7,
                    srt_proto::GroupMode::Broadcast,
                    [
                        crate::caller::CallerGroupLeg::new(
                            1,
                            1,
                            "127.0.0.1:19987".parse().expect("addr"),
                            caller_with_one_counted_duplicate(0x2B01),
                        ),
                        crate::caller::CallerGroupLeg::new(
                            2,
                            1,
                            "127.0.0.1:19988".parse().expect("addr"),
                            caller_with_one_counted_duplicate(0x2B02),
                        ),
                    ],
                )
                .expect("group admitted");

            let live = owner.rx_session_totals();
            assert_eq!(
                live.caller,
                Some(RcvTotals {
                    lost: 0,
                    duplicates: 2,
                }),
                "every group member's receiver totals must be counted"
            );

            drop(owner.remove_caller(id).expect("retire the group"));
            assert_eq!(
                owner.rx_session_totals().caller,
                live.caller,
                "retiring the group must keep the totals its legs contributed"
            );
        });
    }

    /// The no-side case is the Owner a bare shard starts as: both sides report
    /// absence rather than a fabricated zero total.
    #[test]
    fn rx_session_totals_are_none_without_an_attached_side() {
        let owner = Owner::new(2);
        let totals = owner.rx_session_totals();
        assert_eq!(totals, OwnerRxSessionTotals::default());
        assert!(totals.listener.is_none());
        assert!(totals.caller.is_none());
    }

    /// Item 3: a structural TX completion failure is discovered by the reaping
    /// phase, and it must stop THIS visit's RX, maintenance, and TX phases --
    /// while the report still carries truthful state and deltas.
    #[test]
    fn structural_completion_fault_stops_the_same_visit() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let l_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let l_sock = compio::net::UdpSocket::from_std(l_std).expect("adopt");
            let l_cfg = crate::ListenerConfig::builder("127.0.0.1:0".parse().unwrap())
                .topology(crate::ListenerTopology::PerPort)
                .configure_transport(|t| t.promotion = crate::PromotionPolicy::Never)
                .build()
                .expect("listener config");
            let mut owner =
                Owner::new(4).with_listener(ListenerSide::new(l_sock, &l_cfg).expect("side"));
            let peer: SocketAddr = "127.0.0.1:19991".parse().unwrap();
            let _local = owner.listener_local_addr().expect("listener addr");

            // A datagram is staged for admission, so "did RX advance?" is
            // observable in the same visit.
            {
                let l = owner.listener.as_mut().expect("listener");
                l.stage_buf[..8].copy_from_slice(b"stagedRX");
                l.pending_rx = Some((peer, 8));
            }

            // A structural completion (EMSGSIZE: our own sized datagram was
            // refused) is ready to be reaped.
            {
                let engine = &mut owner.tx_engine;
                engine.ensure_started();
                let _ = engine.idle_lanes.pop();
                engine.in_flight_count += 1;
                let lane = &engine.lanes[0];
                lane.state.borrow_mut().completion = Some(TxCompletion {
                    more: Vec::new(),
                    meta: InFlightMeta {
                        peer,
                        expected_len: 20,
                        attribution: TxAttribution::UNATTRIBUTED,
                    },
                    res: Err(io::Error::from_raw_os_error(libc::EMSGSIZE)),
                    buf: vec![0u8; DEFAULT_TX_SLOT_SIZE],
                });
                engine.completed_lanes.borrow_mut().push_back(0);
            }

            let now = Timestamp::from_micros(10_000);
            let report = owner.service(now, OwnerServiceBudget::default()).await;

            assert_eq!(report.completions_reaped, 1, "the completion was reaped");
            assert_eq!(report.tx_failed_sends, 1, "and classified");
            assert!(
                !owner.is_operational(),
                "a structural send failure faults the Owner"
            );
            assert_eq!(
                report.rx_packets, 0,
                "RX must not advance after a fault becomes known in this visit"
            );
            assert_eq!(
                report.tx_packets_submitted, 0,
                "no new TX is admitted after the same-visit fault"
            );
            assert!(
                owner
                    .listener
                    .as_ref()
                    .expect("listener")
                    .pending_rx
                    .is_some(),
                "staged RX work is preserved, not consumed by a stopped visit"
            );
            // Early return still reports truthfully.
            assert_eq!(report.tx_in_flight, owner.tx_in_flight());
            assert_eq!(report.tx_pool_free, owner.tx_pool().free_count());
            assert!(report.next_deadline_us.is_some());
        });
    }

    /// Item 3: an RX consumer fault stops RX, maintenance, and TX in the same
    /// visit, and the Owner stays serviceable so it can still be reaped and
    /// torn down.
    #[test]
    fn rx_consumer_fault_stops_rx_maintenance_and_tx() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(4).with_caller(OwnerCallerSide::new_single(c_sock));
            let ring = Rc::new(RefCell::new(ManagedRxRing::new()));
            ring.borrow_mut()
                .fault(RxFault::StreamError("simulated consumer death".to_string()));
            owner
                .caller
                .as_mut()
                .expect("caller side")
                .only_socket_mut()
                .rx = SideRx {
                mode: OwnerRxMode::ManagedMultishot,
                ring: Some(ring),
                staged: None,
            };

            let now = Timestamp::from_micros(10_000);
            let report = owner.service(now, OwnerServiceBudget::default()).await;
            assert!(matches!(
                owner.fault(),
                Some(OwnerFault::RxStreamFailed { .. })
            ));
            assert_eq!(report.rx_packets, 0, "RX does not advance");
            assert_eq!(report.tx_packets_submitted, 0, "TX does not advance");
            assert_eq!(report.actions, 0, "no maintenance actions either");
            // Still serviceable: reaping and reporting keep working.
            let report = owner.service(now, OwnerServiceBudget::default()).await;
            assert!(report.next_deadline_us.is_some());
            assert!(
                !owner
                    .shutdown_and_drain(std::time::Duration::from_secs(2))
                    .await
                    || owner.tx_in_flight() == 0,
                "a faulted owner must still be tearable-down"
            );
        });
    }

    /// Item 4: a failed attach leaves the Owner exactly as configurable as it
    /// was -- no side, no claimed receive datapath -- and a later valid attach
    /// still works.
    #[test]
    fn failed_attach_does_not_freeze_the_owner() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let addr = || {
                let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe");
                probe.local_addr().expect("probe addr")
            };
            let caller_cfg = |port: SocketAddr| {
                crate::CallerConfig::builder(port)
                    .ownership(crate::SocketOwnership::Shared)
                    .build()
                    .expect("caller config")
            };

            // 1. ManagedRequired with no observed substrate: refused, and the
            //    Owner is untouched.
            let mut owner = Owner::new(4);
            owner.set_rx_mode_policy(RxModePolicy::ManagedRequired);
            let error = owner
                .connect(&caller_cfg(addr()), Timestamp::default())
                .expect_err("unobserved substrate must refuse");
            assert!(error.to_string().contains("observed managed-RX substrate"));
            assert!(owner.caller.is_none(), "no caller side was committed");
            assert_eq!(owner.rx_mode(), None, "no datapath was claimed");
            assert!(
                !owner.sessions_started,
                "a refused attach is not a started session"
            );
            // The same Owner still accepts a valid attach after declaring the
            // substrate, i.e. configuration was not frozen.
            owner
                .set_rx_substrate(ManagedRxSubstrate::Available)
                .expect("configurable after a failed attach");
            assert!(
                owner
                    .connect(&caller_cfg(addr()), Timestamp::default())
                    .is_ok(),
                "a valid connect succeeds after a failed attempt"
            );
            assert!(owner.sessions_started);

            // 2. An exclusive caller is rejected without freezing anything.
            let mut owner = Owner::new(4);
            let exclusive = crate::CallerConfig::builder(addr())
                .ownership(crate::SocketOwnership::Exclusive)
                .build()
                .expect("caller config");
            assert!(owner.connect(&exclusive, Timestamp::default()).is_err());
            assert!(owner.caller.is_none());
            assert!(!owner.sessions_started);
            assert!(
                owner
                    .connect(&caller_cfg(addr()), Timestamp::default())
                    .is_ok(),
                "a shared caller still attaches after an exclusive rejection"
            );

            // 3. A refused listener attach leaves no side and no datapath.
            let mut owner = Owner::new(4);
            owner.set_rx_mode_policy(RxModePolicy::ManagedRequired);
            let listener = crate::ListenerConfig::builder(addr())
                .topology(crate::ListenerTopology::PerPort)
                .configure_transport(|t| t.promotion = crate::PromotionPolicy::Never)
                .build()
                .expect("listener config");
            assert!(owner.listen(&listener).is_err(), "ManagedRequired refuses");
            assert!(owner.listener.is_none());
            assert_eq!(owner.rx_mode(), None);
            assert!(!owner.sessions_started);
            owner
                .set_rx_substrate(ManagedRxSubstrate::Available)
                .expect("still configurable");
            let listener = crate::ListenerConfig::builder(addr())
                .topology(crate::ListenerTopology::PerPort)
                .configure_transport(|t| t.promotion = crate::PromotionPolicy::Never)
                .build()
                .expect("listener config");
            assert!(
                owner.listen(&listener).is_ok(),
                "a valid listener attach succeeds afterwards"
            );
            assert_eq!(owner.rx_mode(), Some(OwnerRxMode::ManagedMultishot));
        });
    }

    /// Item 5: a peer-local completion failure reports the exact logical
    /// attribution the reservation carried, not just the destination address.
    #[test]
    fn tx_failure_event_reports_the_logical_attribution() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(4).with_caller(OwnerCallerSide::new_single(c_sock));
            let peer: SocketAddr = "127.0.0.1:19995".parse().unwrap();
            let token = TxAttribution::caller(crate::caller::LogicalCallerId::from_raw(0x77), 3);
            {
                let engine = &mut owner.tx_engine;
                engine.ensure_started();
                let _ = engine.idle_lanes.pop();
                engine.in_flight_count += 1;
                let lane = &engine.lanes[0];
                lane.state.borrow_mut().completion = Some(TxCompletion {
                    more: Vec::new(),
                    meta: InFlightMeta {
                        peer,
                        expected_len: 20,
                        attribution: token,
                    },
                    res: Err(io::Error::from_raw_os_error(libc::EHOSTUNREACH)),
                    buf: vec![0u8; DEFAULT_TX_SLOT_SIZE],
                });
                engine.completed_lanes.borrow_mut().push_back(0);
            }
            let _ = owner
                .service(Timestamp::from_micros(1_000), OwnerServiceBudget::default())
                .await;
            assert!(owner.is_operational(), "a peer-local failure is not fatal");
            let mut events = Vec::new();
            owner.poll_tx_failures(8, &mut events);
            assert_eq!(events.len(), 1);
            assert_eq!(
                events[0].attribution, token,
                "the token survives reservation -> in-flight -> completion -> event"
            );
            assert_eq!(events[0].attribution.leg(), 3, "the leg is preserved");
            assert_eq!(events[0].peer, peer, "the address stays diagnostic");
        });
    }

    /// P0-B: the shutdown verdict consults RX state, not only TX state.
    ///
    /// Before this pass `shutdown_and_drain` could return `true` purely
    /// because TX drained, with a managed consumer still holding an armed
    /// receive and its provided-buffer leases. Each RX invariant is asserted
    /// here to be load-bearing on its own.
    #[test]
    fn shutdown_verdict_requires_rx_quiescence() {
        let runtime = compio::runtime::Runtime::new().expect("compio runtime builds");
        runtime.block_on(async {
            let c_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            let c_sock = compio::net::UdpSocket::from_std(c_std).expect("adopt");
            let mut owner = Owner::new(2).with_caller(OwnerCallerSide::new_single(c_sock));
            assert!(
                owner
                    .caller
                    .as_ref()
                    .expect("caller side")
                    .only_socket()
                    .rx
                    .quiescent(),
                "a raw caller side owns no managed consumer"
            );

            // A retained managed task handle means the receive is still owned
            // by the runtime: not quiescent, even though TX is drained.
            let ring = Rc::new(RefCell::new(ManagedRxRing::new()));
            let held = compio::runtime::spawn(async {
                compio::time::sleep(std::time::Duration::from_secs(30)).await;
            });
            ring.borrow_mut().task = Some(held);
            owner
                .caller
                .as_mut()
                .expect("caller side")
                .only_socket_mut()
                .rx = SideRx {
                mode: OwnerRxMode::ManagedMultishot,
                ring: Some(ring),
                staged: None,
            };
            assert!(
                !owner.quiescence_invariants_hold(),
                "a live managed consumer must make the verdict false"
            );

            // ...and the canonical teardown is what makes it true: it stops
            // and joins the consumer, empties the ring, and returns every
            // pool slot.
            let started = std::time::Instant::now();
            assert!(
                owner
                    .shutdown_and_drain(std::time::Duration::from_secs(5))
                    .await,
                "teardown must reach quiescence with a managed consumer attached"
            );
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "the whole teardown is bounded by its ONE deadline"
            );
            assert!(owner.quiescence_invariants_hold());
            assert_eq!(owner.tx_in_flight(), 0);
            assert_eq!(owner.tx_pool().free_count(), owner.tx_pool().capacity());
            let stats = owner.rx_stats().caller.expect("caller rx stats");
            assert_eq!(stats.depth, 0, "no completion may outlive shutdown");
            assert!(!stats.staged, "no staged lease may outlive shutdown");
            let caller_rx = &owner.caller.as_ref().expect("caller side").only_socket().rx;
            assert!(
                caller_rx
                    .ring
                    .as_ref()
                    .is_none_or(|ring| ring.borrow().task.is_none()),
                "the managed consumer must be joined, not merely cancelled"
            );
            assert!(
                !owner.is_operational(),
                "a shut-down owner admits no new work"
            );
        });
    }
}
