# srt-transport

Application-facing configuration and adapter plumbing between
[`srt-protocol`](../srt-protocol) (sans-I/O) and runtime-specific I/O.
The session tables (`advanced::admission::PeerTable` and
`advanced::caller::CallerTable`), configuration, and driver budgets are
portable and run without the built-in I/O adapters. On non-Linux targets,
supply your own sockets, event loop and clock. The built-in runtime
adapters, socket-binding methods, `advanced::native_io` and
`advanced::platform` are Linux-only. A runnable `std::net::UdpSocket`
example using both tables is in
[`examples/portable_tables.rs`](examples/portable_tables.rs).

## Which adapter shape an application builds against

There are two shapes, and the difference decides how many OS resources a
deployment needs per SRT destination:

| Runtime | Endpoint shape | High-density shape |
|---|---|---|
| `mio` | `mio::Conn` — one socket, one connection | `mio::Owner` |
| `tokio` | `tokio::Conn`, and the managed `tokio::Facade` | `tokio::Owner` |
| `compio` | `compio::Conn` — simple endpoint / interop API | **`compio::Owner`** |

`Mio` and `Tokio` are the reference adapters. `Compio` is the
production high-density substrate, and its two shapes are not
interchangeable:

* `compio::Conn` — one `SrtConnection`, one socket, one task. Correct for an
  interop test, a reference implementation, or an application with genuinely
  a handful of sessions.
* `compio::Owner` — **the interface an embedding application (Restream and
  friends) should build against.** One shared listener UDP socket plus a
  shared caller UDP socket per address family per owner (one caller table and
  pool across both); O(1) runtime engines per owner (a fixed
  TX lane pool, one managed RX task per socket); bounded per-visit budgets; a
  finite direct-final-buffer TX pool; and **no task or thread per SRT
  destination**. A shard is one `Owner` driven by `Owner::service` and
  `Owner::wait_for_activity`; connection count is protocol state, not
  scheduler state.

Do not integrate by spawning one `Conn` task per destination: that
reintroduces a task per SRT stream — the cost the Owner exists to remove —
and gives up shared-socket admission, the finite TX pool, and the bounded
service budget at the same time.

### Compio Owner: production contract

* **Attach** with `Owner::listen(&ListenerConfig)`,
  `Owner::connect(&CallerConfig, now)` for a direct caller, and
  `Owner::connect_bonded(&BondedCallerConfig, now)` for one bonded
  (Broadcast or Backup) caller. The listener topology must be `PerPort` with
  promotion `Never`, callers (and every bonded leg) must be
  `SocketOwnership::Shared`, and every session's wire ceiling must fit the
  owner's. Side internals are sealed so these cannot be bypassed; applications
  never get mutable access to the caller table.
* **Bonded callers** are one logical caller: `connect_bonded` returns the same
  `PoolOutcome` as `connect`, and the admitted group is one `LogicalCallerId`
  driven through the same `logical_caller[_mut]`, `remove_caller`,
  `poll_caller_events`, `poll_tx_failures` and `service` calls as a direct
  caller. A `BondedCallerConfig` holds a `GroupConfig` (id and Broadcast or
  Backup mode) and `1..=srt_proto::MAX_GROUP_MEMBERS` legs, each a normal
  `CallerConfig` plus a weight; preparation assigns distinct member IDs, the
  GROUP extension and one shared initial sequence, and the existing `SrtGroup`
  core does all Broadcast/Backup selection. A group takes one caller-pool
  permit (or queue slot) however many legs it has, and all legs share the
  Owner's one caller UDP socket: no socket, task or connection object is added
  per leg. TX failures carry the logical group *and* the physical leg in their
  `TxAttribution`.
  Caller event polling exposes one logical `Connected`, deduplicated reverse
  `DataReceived` events, and one `Disconnected` only after every leg and its
  accepted receive tail have drained. A failed leg does not terminate a
  surviving sibling; bounded polling charges suppressed member events too.
* **Drive** with `service(now, budget)` (never blocks; every dimension
  bounded) and `wait_for_activity(timeout)` when idle. `Owner::fault()` is
  typed: a panicked TX lane, a short/failed send completion, a stopped
  managed RX task, or shutdown.
* **Shut down** with `shutdown_and_drain(timeout)`: it proves quiescence
  (`in_flight == 0`, every lane joined, pool back to capacity) or returns
  `false` with ownership untouched and `OwnerFault::ShutdownTimedOut`.
* **Receive mode** is selected at attach and observable through
  `Owner::rx_mode()`: `ManagedMultishot` (one persistent `recv_msg_multi`
  consumer per socket over the runtime provided-buffer ring; the only
  consumer) or `RawReadiness` (readiness wake + a raw `recvfrom` reader).
  `RxModePolicy::ManagedRequired` makes a host without the managed substrate a
  startup error instead of a silent degrade, and it consumes ONE observed fact:
  `ManagedRxSubstrate`, declared once through `Owner::set_rx_substrate` from
  `observe_production_runtime` on the exact shard runtime. `Available` means
  **io_uring AND a registered provided-buffer ring AND a successful actual
  `recv_msg_multi(0)` loopback completion** — the exact primitive production
  uses, executed once at startup with a sentinel payload check, never a
  shallow feature probe and never a first-poll `Pending`. Host capability
  (`CompioProductionProfile::host_managed_rx_capable`) and the selected mode
  are deliberately different facts; `ManagedRxQualification::managed_rx_active()`
  requires both, and it is a *datapath* statement, not a workload
  qualification.
* **Direct final-buffer TX** is the only datapath on this path: the protocol
  materializes into a reserved `TxPool` slot (`DatagramSink::acquire_target` →
  `poll_output_into` → infallible `commit`), so a sink refusal can never
  consume a protocol datagram, and `compio::Conn`'s legacy
  `ConnectionOutput::SendPacket(Vec<u8>)` queue is never used here.
* **A failed materialization is never "empty".** If `poll_output_into` refuses
  a peeked datagram, the output stays queued, the visit reports
  `OutputDrainStatus::ProtocolError`, and the affected logical session/leg is
  quarantined with one attributed record on the table's bounded
  `poll_output_failures` queue. Siblings keep running; the quarantined leg is
  neither re-offered nor re-reported.
* **One operational predicate.** `Owner::is_operational()` gates attach,
  submission, and every `service` phase, and `service` re-evaluates it after
  each phase that can discover a fault — so a structural completion failure or
  a dead receive consumer stops that same visit, not the next one. Peer-local
  and transient send failures are deliberately *not* faults: they are
  attributed on the bounded `poll_tx_failures` queue with a `TxAttribution`
  token (logical session + physical leg), because a `SocketAddr` cannot
  identify a session on a shared socket.
* **Attach is transactional.** A `listen`/`connect` that fails leaves the Owner
  exactly as configurable as it was: no side, no claimed receive datapath, no
  started session, no managed-RX consumer or provided-buffer lease. For the
  first caller (`connect` and `connect_bonded` alike) this is enforced by
  order: the candidate side is built locally and the request is admitted into
  the candidate's pool first; only after a successful admission is the managed
  receive started and the side, receive mode and started-session flag committed.

### Work bounds

Transport work that remote traffic can trigger once per datagram or per
service visit does not grow with the peer population or the arena size:
unknown handshakes route through exact indexes, listener deadlines live in
exact indexed heaps (finalization reads their roots), promoted-socket
receive work is found through a waker-fed ready queue, retiring a session
removes its index entries by exact key and folds its receive counters from
scalars, and the key-derivation limiter expires sources through a heap a
few at a time.
`docs/production-progress.md` (Transport work is independent of the peer
population) lists each bound, its evidence and the paths still amortized.

## Charter: this crate owns *things*

The dividing line against [`srt-lifecycle`](../srt-lifecycle) is
ownership, not subject matter. Both crates deal with admission:

* **lifecycle takes values and returns decisions.** It owns policy
  bookkeeping, but no live sockets, clocks, protocol objects, or runtime
  resources; time is passed in.
* **transport owns things.** Live `SrtConnection`s, their timers, file
  descriptors, counters.

So the admission peer table lives here, even though the promotion rule it
consults lives there. This crate depends on lifecycle (mechanism uses
policy); lifecycle never depends on this one.

```
   srt-bench ──► srt-transport ──► srt-lifecycle ──► srt-protocol
                      │                                   ▲
                      └───────────────────────────────────┘
```

## What's inside

Three layers:

The root is the application-facing configuration, logical-handle, bounded
budget, and snapshot surface. Custom owners should use the explicit
`advanced::prepared`, `advanced::admission`, `advanced::caller`,
`advanced::group`, `advanced::driver`, `advanced::native_io`, and
`advanced::platform` namespaces. Deadline indexes and dense slot structures
are implementation details and are available only through the
`bench-internals` `test_support` module.

1. **Shared utilities** (no runtime deps; socket and wait helpers are Linux-only)
   - `ManualTimerStore` — a fixed `[Option<Timestamp>; TimerId::COUNT]`
     array with a scan on fire. Every native runtime adapter's `Conn` uses
     this same store; there is no per-runtime timer-future type.
   - internal `DueIndex<K>` — a lazy-deletion deadline heap for shared loops that
     own many connections. Per-connection timer maps stay small; the index
     prevents a separate O(peers) scan just to find which maps are due.
   - `HighResWaiter<K>` — one high-resolution waiter
     per worker (issue #82 A2). Absolute `CLOCK_MONOTONIC` deadlines in a
     min-heap, `epoll_pwait2` (nanosecond timeout) with absolute-`timerfd`
     fallback, no per-connection spin. `HighResWaiter::with_capacity` gives
     each owner an explicit finite key envelope; registration and deadline
     insertion fail at that envelope. After a single wake the caller
     services every due connection. See [high-res-waiter.md](../../docs/perf/high-res-waiter.md).
   - `OutputDrainBudget` / `OutputDrainReport` — explicit per-tick action,
     packet, and byte limits shared by every runtime's output pumps. Send failures
     are returned and unsent datagrams remain queued in protocol order.
   - `RecvBatch` / `drain_recv_fd` / `tokio_transport::drain_readable` —
     reusable readiness-runtime batch receive (`recvmmsg` + optional
     `try_io`). `flush_destined` / `sendmsg_batch` /
     `sendmsg_connected_batch` are the matching destined and connected
     `sendmmsg` helpers. Partial send and `EAGAIN` keep the unsent suffix
     in protocol order. `BatchIoStats` exposes datagrams/wake,
     datagrams/syscall, packets/drain visit, and `WouldBlock` rate.
     Each drained datagram carries an arrival time on the drain's clock:
     with `TransportConfig::receive_timestamps` it is the kernel's
     `SO_TIMESTAMPNS` stamp (clamped to the previous drain's `now` and the
     current one), otherwise the drain's `now`.
     `TransportConfig::receive_gro` lets the zero-copy paths
     (`BytesRecvBatch::with_gro`) accept `UDP_GRO`-coalesced messages and
     split them into logical datagrams sharing one arrival time. The
     built-in readiness drains cap retained backing chunks at 8 KiB
     without reducing the number of messages per receive syscall.
     Arrival stamps and GRO are off by default.
   - `SessionConfig`, `TransportConfig`, `AdmissionConfig`, `CallerConfig`,
     and `ListenerConfig` — layered application configuration with capability-
     checked `Auto` policies, profiles, typed units, and raw escape hatches.
   - `SrtStackConfig` — retained low-level compatibility surface for existing
     consumers; new applications should use the layered types above.

2. **Admission machinery** (always compiled, runtime-neutral, does no I/O
   of its own — the caller performs every send)
   - `PeerTable` — the peers one acceptor is servicing
     off its shared listener socket, from first datagram until the
     connection is promoted, relocated, or retired. Mints each
     connection's SYN cookie and applies cookie routing. The benchmark-only
     `all_terminal()` helper is available only with `bench-internals`.
   - `poll_outbound()` uses a ready queue plus `DueIndex` to service only
     peers with input/output work or a due timer.
   - `poll_events()` returns unmodified `AdmissionEvent`s (including data
     payloads) for production consumers. The legacy `drain_events()` adapter
     is available only with the `bench-internals` feature.
   - Bonded input is an explicit `BondedInputPolicy`: `Reject` is the default,
     preventing silent degradation into unrelated single-leg publishers.
     With `Accept`, `PeerTable` validates each leg normally, groups matching
     `(group_id, normalized StreamID)` legs, and emits one ordinary logical
     `AdmissionEvent` stream. Consumers retain `event.logical_peer` for
     steady-state operations; its group identity stays valid if the first
     physical leg disappears. `event.peer` is only that first leg's routing
     address, retained for compatibility.
   - `logical_peer()` / `logical_peer_mut()` give direct and bonded sessions
     the same StreamID, send, orderly-close, and stats surface. Group stats
     retain both the aggregate and every physical leg rather than flattening
     a path failure into a single number.
   - `Handoff` / `WorkerMessage` — the acceptor-to-worker protocol. A
     `Handoff` carries a plain `std::net::UdpSocket` plus a bare
     `SrtConnection` because both are `Send`, whereas every runtime's own
     `Conn` holds a `!Send` timer future. The cross-thread move is
     correct *by construction*: the type has no field a `!Send` timer
     could occupy.
   - `IngressTelemetry` — promotion/routing plus invalid-input, cookie,
     capacity, authorization, and half-open-expiry counters, defined once
     so two backends' output means the same thing. `snapshot()` returns a
     plain exporter-friendly `IngressTelemetrySnapshot`; `report()` is only
     the human-readable view.

3. **Bonded transport** (always compiled, runtime-neutral)
   - `CallerTable` is the shared-socket counterpart to `PeerTable`. Add a
     direct `CallerLeg` or a bonded set of `CallerGroupLeg`s, retain the
     returned `LogicalCallerId`, then use `logical_caller_mut()` for the same
     `can_send` / `send` / orderly-close / stats lifecycle as ingress. The
     application performs `recv_from` and `send_to`; `feed()` routes replies
     by SRT Socket ID and validates the configured source address, while
     `poll_outbound()` advances every timer and returns datagrams to send.
     A bonded group can therefore share exactly one application UDP socket
     without leaking 4-tuples, Socket IDs, or leg selection into application
     code.
   - `GroupConn` owns a real UDP socket, timer store, output queue, and
     `SrtConnection` for every Broadcast or Backup leg. `drive()` is
     synchronous/nonblocking so an application registers `leg_sockets()` in
     its existing reactor rather than paying for a hidden second runtime.
     `tokio_transport::GroupConn` is the equivalent Tokio-native driver and
     owns `tokio::net::UdpSocket`s directly. It remains useful when each group
     intentionally owns its physical sockets; `CallerTable` is the shared-port
     alternative for every runtime.
   - Broadcast attempts every active leg with the same sequence number, but
     succeeds when at least one accepts the payload. A full sender window
     makes that leg `Unstable`, not broken: once its in-flight packets drain,
     the shared group core aligns its sequence and restores it automatically.
     The remaining legs keep the logical stream moving. Backup promotes a
     standby leg while an unstable leg requalifies. This matches libsrt's
     nonblocking group behavior: report backpressure only when no active
     member accepts the payload.
     On receive, group delivery can move ahead of a slow leg without ACKing
     beyond that leg's DATA or validated drop evidence. With outstanding
     DATA, Backup can replay onto a standby at the response deadline even
     if the application has stopped writing.
   - `GroupConnectionStats` exposes both **per-leg** connection snapshots and
     a group aggregate. `logical_*` counts media once at the group API;
     `wire_*` sums physical legs, so Broadcast's duplicate egress and each
     path's retransmit/loss remain visible instead of being averaged away.
     `PeerTable::bonded_stats()` returns the same view for admitted ingress
     groups, paired with their logical `(group_id, StreamID)` key. Listener
     sockets are shared, so inbound per-leg `local_addr` is intentionally
     `None`; the listening socket itself owns that address.

4. **Per-runtime `Conn`** (feature-gated): wraps an `SrtConnection`
   + that runtime's native UDP socket + a `ManualTimerStore` (the same
   type on every runtime; there is no per-runtime timer type). Each
   exposes the same small verb set: `fire_expired`, `drain_outputs`,
   `send_paced`, `recv_with_timeout`.

## Feature flags

| Feature | Runtime | I/O model |
|---|---|---|
| `mio` | raw epoll, no task model | readiness |
| `tokio` | current-thread + tasks | readiness |
| `compio` | single runtime | completion (owned buffers) |

These features enable Linux I/O only. Non-Linux builds can use the
runtime-neutral APIs without enabling any of them.

```toml
[dependencies]
srt-transport = { git = "https://github.com/krsna1729/srt-rs", rev = "<audited-commit>", features = ["tokio"] }
```

Use a pinned revision until the runtime crates pass the separate crates.io
publication gate. Path dependencies are equivalent for workspace consumers.

## Design: deliberately no lowest-common-denominator trait

A shared `trait Conn` spanning readiness-based (mio/tokio) and
completion-based (compio) execution would force an LCD API
that defeats the point of comparing the runtimes on their own terms.
Instead each `Conn` uses its runtime's idiomatic primitives directly, and
"swappable" is achieved at the **binary/CLI level**: `srt-bench` selects a
backend by argument, not by trait object. Same rationale as
[`crates/srt-bench/README.md`](../srt-bench/README.md).

## Usage sketch (mio)

```rust
use srt_transport::mio::Conn;

let mut conn = Conn::new(srt_connection, mio_socket);
let report = conn.drain_outputs_bounded(now, Default::default())?;
// A BudgetExhausted/Backpressured report means yield and service it again;
// unsent datagrams remain queued in order.
let timeout = conn.poll_timeout(Duration::from_millis(20), now);
// poll.poll(&mut events, Some(timeout)); ... feed datagrams to conn.protocol_mut()
conn.fire_expired(now);                        // service due timers
```

Async runtimes drive the same explicit verbs from their own event loop
instead: `fire_expired`, `recv_with_timeout`, `drain_outputs`/
`drain_outputs_bounded`, `send_paced`. There is no bundled
"one-call tick" convenience method; nothing in this crate or its
benchmark consumers ever needed one, so it was removed rather than kept
unused (D01).

## Application configuration

```rust
use std::num::{NonZeroU64, NonZeroUsize};
use std::time::Duration;
use srt_transport::{
    Bandwidth, BatchingPolicy, EncryptionConfig, ListenerConfig,
    PromotionPolicy, SessionConfig, TransportProfile,
};

let mut session = SessionConfig::default();
session.set_latency(Duration::from_millis(120))?;
session.set_bandwidth(Bandwidth::BitsPerSecond(
    NonZeroU64::new(100_000_000).unwrap(),
));
// For a source with a known production rate, replace the fixed ceiling above
// with input-relative pacing (libsrt's INPUTBW plus OHEADBW):
// session.set_bandwidth(Bandwidth::InputBytesPerSecond {
//     input: NonZeroU64::new(8_000_000).unwrap(),
//     overhead_percent: 25,
// });
session.set_encryption(Some(EncryptionConfig::new(std::env::var("SRT_PASSPHRASE")?)));
session.set_stream_id(Some("publish/live".to_owned()));

let listener = ListenerConfig::builder("0.0.0.0:9000".parse()?)
    .session(session)
    .profile(TransportProfile::HighDensity)
    .configure_transport(|transport| {
        // Presets are ordinary configs: override any decision.
        transport.promotion = PromotionPolicy::Bonded;
        transport.batching = BatchingPolicy::MaxDatagrams(
            NonZeroUsize::new(32).unwrap(),
        );
    })
    .configure_admission(|admission| {
        admission.limits.max_peers = 8_192;
        admission.limits.max_half_open_peers = 1_024;
        admission.limits.max_peers_per_ip = 256;
    })
    .build()?;

// Inside a Tokio runtime. The returned prepared policy owns no event loop:
// use the supplied sockets/PeerTable directly or compose your own workers.
let runtime_listener = srt_transport::tokio_transport::bind_listener(&listener)?;
let mut peers = runtime_listener.prepared.peer_table();
let admission = runtime_listener.prepared.admission_options();
```

Input-relative overhead must be 5 through 100 percent. `ProtocolDefault` and
the `BytesPerSecond`/`BitsPerSecond` variants retain fixed `MAXBW` behavior.
Live pacing charges the SRT DATA header and any GCM tag, including on bonded
legs and during Backup replay. IP and UDP headers are not part of this rate.

Encryption is opt-in. A typed `EncryptionConfig::new` caller proposes
AES-256-GCM; a typed listener uses the caller's KM request to select its cipher
and key size. An explicitly advertised listener key length can override the
caller's proposed size. GCM interop needs a compatible SRT 1.5.4+ peer; libsrt
1.5.x also needs an AEAD-enabled build (`ENABLE_AEAD_API_PREVIEW` with
OpenSSL-EVP or Botan). For CTR-only peers, select `.cipher_mode(CipherMode::Ctr)`
and the desired `.key_length(...)` using the enums in `srt_proto::crypto`.
GCM supports AES-128 and AES-256, not AES-192; selecting AES-192 without an
explicit cipher selects CTR. Raw `ConnectionOptions` keep their AES-128-CTR
defaults and listener key-length advertisement.

Generate each passphrase with a CSPRNG (for example `openssl rand -hex 32`)
and distribute it as a secret; SRT requires 10–79 bytes but length alone is
not a strength measure. See [security guidance](../../SECURITY.md).

The Compio, Mio and Tokio Owners refresh each encrypted connection's transmit
key in either role without waiting for the application to poll events. Raw
drivers must still answer `KeyRefreshNeeded` with a fresh key unless they opt
into `SrtConnection::enable_automatic_key_refresh`.

### Per-StreamID listener policy

The listener sees the caller's claimed StreamID in CONCLUSION, after cookie
validation but before KM processing. A cached resolver can select a tenant
passphrase and other handshake policy atomically. The complete contract,
including handshake ordering, composition, resolver outcomes, reuseport,
telemetry, security, and escape hatches, is in the workspace
[`listener admission guide`](../../docs/listener-admission-policy.md).

The core resolver shape is:

```rust
use srt_proto::crypto::KeyLength;
use srt_transport::{ListenerEncryptionConfig, ListenerPeerPolicy, PolicyOverride};
use srt_transport::advanced::admission::{AdmissionResolution, RejectionReason};

let outcome = peers.admit_with_resolver(
    peer,
    datagram,
    now,
    &admission,
    worker_index,
    worker_count,
    &telemetry,
    |request| {
        let Some(user) = request
            .access_control
            .as_ref()
            .and_then(|access| access.user_name())
        else {
            return AdmissionResolution::Reject {
                reason: RejectionReason::BAD_REQUEST,
            };
        };
        let Some(passphrase) = cached_tenant_passphrase(user) else {
            return AdmissionResolution::Defer;
        };
        AdmissionResolution::Configure(ListenerPeerPolicy {
            encryption: PolicyOverride::Set(Some(
                ListenerEncryptionConfig::new(passphrase, KeyLength::Aes128)
                    .expect("validated secret store entry"),
            )),
            ..ListenerPeerPolicy::default()
        })
    },
);
```

StreamID and access-control fields remain application claims; successful KM
proves possession of the selected shared credential, not general identity.
Resolvers run synchronously and should perform only bounded cached work.
`Defer` leaves the peer's original hard TTL unchanged. Multiple policy sources
can compose with `ListenerPeerPolicy::overlay`; `Inherit` never erases a
lower-priority decision. `admit_with_connection_hook` exposes
`&mut SrtConnection` in the same guarded window for future or
application-specific protocol controls;
`admit_with_authorizer` remains the raw rejection-code compatibility API.
Reuseport loops can use `admit_and_forward_with_resolver` so only the worker
that owns the half-open peer performs credential resolution.

The ten reusable benchmark controls are represented: latency, bandwidth,
group/bond metadata, promotion, cookie routing, socket buffers, ingress
topology, receive batching, workers, and caller-pool concurrency (shared pool
capacity, set per owner). The per-request connect attempt deadline
(`CallerBuilder::connect_deadline`, 15 s by default, running from admission and
never while queued) and the bounded output drain are advanced controls. CPU affinity,
connection count/workload generation, link impairment, run duration,
repetitions, and result paths remain application/deployment concerns.

`Auto` is resolved against `RuntimeFlavor`/`TransportCapabilities` and the
result is exposed as `ResolvedTransportConfig`; an explicitly requested
unsupported mechanism is an error, never a silent no-op. Applications with a
custom executor can pass `RuntimeFlavor::Custom`. Consumers that need more
control can mutate the complete raw `ConnectionOptions`, use the returned
`std::net::UdpSocket`s, instantiate any runtime `Conn` directly, or bypass the
builders entirely. Those are supported composition points, not private
implementation details.

## Consumers

- [`srt-bench`](../srt-bench) — enables **all three supported runtime
  features** (mio, tokio, compio) and builds one adapter binary per
  runtime for the bake-off.
- Application code should pick one feature and depend on only that
  module (`srt_transport::<runtime>::Conn`).
