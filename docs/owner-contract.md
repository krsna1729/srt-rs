# The shared-Owner contract

**Status:** frozen at the semantic level. Internals stay open.

This is what an embedding application may rely on when it drives a Compio
`Owner` (`srt_transport::compio::Owner`). It is deliberately written against
*observable semantics*, not against today's structures, so that batching, GSO,
a different lane implementation, a different heap representation, or different
io_uring flags can land without changing any clause here.

Everything below is pinned by tests, listed in [Test map](#test-map). A clause
without a test is a claim, not a contract.

## Scope

An `Owner` owns one shared listener UDP socket and a shared caller UDP socket
per address family (IPv4 and IPv6, each bound when the first caller of that
family dials) and drives many logical SRT sessions over them, with a fixed number of runtime
engines rather than one per session. It is the unit of thread affinity,
capacity, fault domain, and shutdown.

```text
application (one thread / one runtime)
  └── Owner
        ├── listener side  : one UDP socket, one ingress admission table
        ├── caller side    : one logical-caller table and pool, one UDP
        │                    socket per address family in use
        ├── TX pool        : fixed K slots, fixed K lanes
        └── RX path        : bounded reads into protocol-owned state
```

## Frozen

### 1. Ownership and thread affinity

An `Owner` is owned by exactly one application thread. It is neither `Send` nor
`Sync` across owners, it holds no global state, and it never spawns work onto a
thread the application did not give it. Every session's protocol state is owned
by the tables the `Owner` owns: the application never holds a connection
alongside the `Owner` that drives it.

### 2. Fixed capacity, declared at construction

`Owner::new(tx_capacity)` / `Owner::new_with_ceiling(tx_capacity, wire_ceiling)`
fix the number of concurrently outstanding outbound datagrams (K) and the
maximum wire length of one datagram. Neither grows at runtime. `K` is a ceiling
on outstanding submissions, not a target: an owner with K lanes may have any
number of sessions.

`queued + in-flight + completed-not-yet-reaped <= K` holds at every instant, and
the pool reports its own peak through `TxPoolSnapshot::high_water`.

### 3. Reserve before materialize

Every outbound datagram reserves final transport storage *and* a TX lane before
the protocol materializes a single byte into it. Therefore:

* a capacity refusal leaves the protocol output untouched and queued, so nothing
  is dropped without being accounted;
* a datagram that the protocol has materialized is irrevocably submitted: it
  cannot fail afterwards for capacity reasons, and its buffer returns to the pool
  exactly once, on completion.

This ordering is why `DatagramSlot::commit` is infallible and why the protocol's
`poll_output_into` is the submission boundary (see clause 11).

### 4. Bounded service

`Owner::service(now, budget)` performs at most the work `budget` declares, per
axis: `max_completions`, `max_rx_packets`, `max_rx_bytes`, `max_actions`,
`max_maintenance_actions`, `max_tx_packets`, `max_tx_bytes`. Zero on an axis
means zero work on that axis — never "unlimited". The visit never blocks on I/O
and never waits for a completion; completions are reaped only when already
ready.

Lifecycle maintenance and protocol output have **independent** finite axes:
`max_maintenance_actions` bounds caller-pool resolution, expiry and queued
admission, listener idle reclaim and terminal protocol reclamation; `max_actions`
(with the packet and byte caps) bounds protocol output. Neither can consume the other's allowance, so a
small fixed budget is correct at any fan-out and no capacity-derived multiplier
is ever needed. Only real work is charged: a future, still-establishing attempt
costs nothing. The report separates them (`actions` for output,
`maintenance_actions` for maintenance).

The caller pool has two separate policies. **Capacity** (`max_in_flight`,
`Owner::set_caller_pool_capacity`) is a shared resource bound. The **attempt
deadline** belongs to each logical connect request
(`CallerConfig.connect.attempt_deadline`; one validated value per bonded
request); its clock starts at admission, never while queued. Pool maintenance is
exact: attempts that stopped establishing (connected, rejected, closing) are
found through an exact per-caller resolution index and release their permit
promptly, and expiry visits only deadlines that are actually due, earliest
first.

Work outside the budget axes is bounded per call, independent of the peer
population. Report finalization reads the listener's next protocol, group and
idle deadlines from exact indexed heaps (the root of each), so even an
all-zero-budget visit does no heap cleanup; there is no stale history and no
rebuild. Finding promoted-socket receive work visits only sockets whose
readiness changed: each socket polls readiness with its own waker into a ready
queue, so neither `wait_for_activity` nor a visit walks the promoted
high-water mark. Retiring a session costs a constant number of keyed index
removals per leg and reads its receive counters without walking its receive
buffer, whatever the number of other sessions or the window size.

The returned `OwnerServiceReport` describes *that visit only*. Cumulative values
are separate, and callers accumulate deltas themselves.

### 5. Timers belong to the protocol

The `Owner` invents no timers. Connection deadlines come from protocol
outputs (`SetTimer`/`ClearTimer`) applied to the transport's timer store.
A Backup caller also contributes the group's outstanding-DATA response
deadline. The `Owner` visits deadlines that have actually elapsed; it
can replay a retained flight onto an eligible standby without another
application write. An ACKed idle group does not schedule a replay.
Pacing, ACK/NAK cadence, keepalive, handshake retry, inactivity timeout,
shutdown retry, and sender retransmission timeout remain protocol decisions.

Encrypted caller and listener connections, including bonded legs, schedule
transmit key refresh on the DATA admission path. An application does not need
to drain events to trigger refresh; the Owner drives the normal KMREQ/KMRSP
output and timers. An expired or blocked rotation cannot make the transmitter
reuse a sequence number under the same key.

### 6. Explicit continuation, never hidden queueing

Work a visit does not finish stays visible: the report says whether work remains
(`work_remaining`, `budget_exhausted`, `next_deadline_us`), `has_pending_work`
answers the same question for the next visit, and `time_until_next_deadline` says
when it is worth running again. Nothing is moved into an unbounded queue to be
forgotten: a datagram that could not be submitted stays queued in the protocol,
bounded by the protocol's own output limits.

Normal disposal uses `retire_listener_peer` / `retire_caller`. Routes, timers and
logical identity leave immediately; receive totals fold exactly once. Protocol
packet storage is retained on that same Owner and reclaimed under
`max_maintenance_actions`. Retiring physical peers still consume listener total,
half-open/established and window-payload reservations; a retiring logical caller
still consumes its caller-table slot. Credits return only when its reclamation
job completes. This keeps churn within the existing admission envelope instead
of creating an unbounded garbage queue. Pending retirement requests an immediate
next visit even when socket writes are blocked.

The `remove_listener_peer` / `remove_caller` methods instead **transfer ownership**
to a caller that needs the protocol cores; they are not the bounded disposal
path. Custom table drivers must service `PeerTable::reclaim_retired` or
`CallerTable` / `CallerPool::reclaim_retired` after `retire`.

Received messages use `srt_proto::ReceivedPayload`: borrow `chunks()` or move
packet handles with `into_chunks()`, then finish the cursor with `retire()` even
when all chunks were consumed. Applications must bound their own retained
message, packet and byte totals. The window-payload reservation is not a total
RSS bound: it excludes application queues, metadata, transport pools and kernel
socket storage.

These bounds count library reclamation actions, not elapsed or CPU time inside
the allocator/kernel. Ordinary Rust drop of unfinished storage remains
synchronous; arbitrary externally supplied `Bytes` owners can also have costly
destructors. No process-wide allocator policy or background reclamation thread
is installed. Measurements and residual outliers are recorded in
[production progress](production-progress.md#segmented-payload-retirement-and-its-measurement-limits).

### 7. Fault poisoning is total and latched

Any `OwnerFault` stops new admission and new TX submission on that `Owner`. The
first fault is latched and never cleared; `Owner::fault()` reports it. A faulted
`Owner` is not a quiet socket and not a reduced-capacity steady state: `listen`
and `connect` refuse, the TX sink refuses new protocol output, and RX maintenance
stops. Already-submitted work may still be reaped, so a faulted owner can still
return its slots and shut down.

### 8. Admission and backpressure are explicit

Sessions enter through bounded tables with declared capacity (peers, half-open
peers, established peers, peers per source (an IPv4 address or IPv6 /64);
logical callers; the caller pool). A refusal is a typed outcome the
application sees, never a silent drop, and no
table grows without a bound. A slow or overloaded peer leaves backpressure in
the protocol's own flow control, not in an unbounded transport queue.

**Outbound sessions attach through exactly two production calls:**
`Owner::connect(&CallerConfig, now)` for a direct caller and
`Owner::connect_bonded(&BondedCallerConfig, now)` for a bonded (Broadcast or
Backup) caller. Applications never mutate the caller table directly; the
bench/test-only table accessors are not part of this contract and are not
production-public.

A bonded caller is ONE logical caller:

* it resolves to a single `LogicalCallerId` and is thereafter driven through
  the same `logical_caller`, `logical_caller_mut`, `retire_caller`, `remove_caller`,
  `poll_caller_events`, `poll_tx_failures`, `service`, `wait_for_activity` and
  `shutdown_and_drain` calls as a direct caller;
* its event stream is bidirectional: one logical `Connected`, sequence-ordered
  and deduplicated reverse `DataReceived`, then exactly one `Disconnected`.
  Member failures remain internal while a sibling survives. Final termination
  waits for every physical terminal event and the accepted group receive tail;
  the bounded event drain counts suppressed physical lifecycle work as well;
* it is one request to the bounded caller pool: one in-flight permit or one
  queue slot (`PoolOutcome::Admitted` / `Queued` / `Full`) however many legs it
  has, so `max_in_flight` and the queue bound count logical callers for direct
  and bonded requests alike; its attempt deadline starts at admission, and
  expiry, cancellation, retirement or ownership extraction remove every leg,
  route and deadline together;
* its legs are bounded by `srt_proto::MAX_GROUP_MEMBERS`, are validated through
  the same Compio path as a direct caller (`SocketOwnership::Shared`, the
  owner's wire ceiling, compatibility with the shared caller side, one
  address family across the group: the group negotiates one payload size,
  which an IPv6 path carries less of per datagram), and are stamped with distinct member IDs, the GROUP
  extension and one shared initial sequence;
* it adds no socket, task, lane or connection object per leg: every leg shares
  the Owner's caller UDP socket of its family, fixed TX pool and receive
  consumer, and
  Broadcast/Backup selection is the existing `SrtGroup` core, not a second
  implementation in the runtime adapter;
* a rejected request is transactional exactly like a rejected `connect`. For
  the FIRST caller on an Owner (direct or bonded, one rule) the caller side is
  built as a candidate, the request is admitted into the candidate's pool, and
  only then is managed RX started and the side, receive mode and started-session
  flag committed, so a refusal at any earlier step leaves no side, no selected
  receive mode, no started session and no managed consumer or provided-buffer
  lease. A candidate side never owns a live receive, so it is dropped without
  the awaited cancellation a running consumer requires. A
  peer-local TX failure is attributed to the logical group *and* the physical
  leg (`TxAttribution`) without faulting the Owner.

**Inbound sessions attach through `Owner::listen` or
`Owner::listen_with_resolver`.** The latter stores one
`ListenerAdmissionResolver` (`AdmissionRequest -> AdmissionResolution`) on the
listener side and applies it through `PeerTable::admit_with_resolver` after
cookie validation and before CONCLUSION, identically for RawReadiness and
ManagedMultishot (one helper, `admit_listener_datagram`) and on the Mio and
Tokio Owners. The resolver never runs for DATA, ACK, NAK, retransmits or
timers; it must be synchronous, bounded and cache-backed; storage is
O(listeners). The receiving-group id a resolver returns is application-owned and
distinct from the caller's group id; address equality never defines a bond; a
direct caller never receives a GROUP response. See
[Listener admission and per-StreamID policy](listener-admission-policy.md#shared-owner-listeners).

**A listener topology can span several Owners, one per thread, on every
runtime.** `owner_plans(&ListenerConfig, RuntimeFlavor)` splits the configured
topology into one `OwnerListenerPlan` per Owner, and each Mio, Tokio or Compio
Owner attaches its plan with `Owner::listen_planned`; the application chooses
the layout in the config and no runtime rewrites it:

* `PerPort`: one Owner (also what `Owner::listen` attaches).
* `ReusePortMulti { acceptors: K }`: K members (`ReusePortMember { index,
  count }`) of one `SO_REUSEPORT` group on one port. Cookie routing is on:
  every member issues SYN cookies carrying its index, under one keyed MAC
  every member of the process verifies.
* `SharedPool { listeners: K }`: K Owners on ports `P..P+K`.

**The Owners of one layout talk through `ListenerTransfer`s, and the
application only routes them.** After every service visit it drains
`Owner::poll_listener_transfers` and hands each transfer to member `to` with
`accept_listener_transfer`. The payload is opaque. A transfer is one of:

* a CONCLUSION the kernel delivered to the wrong member (the group rehashed
  while a promotion's socket was in it; see below), after its SYN cookie
  verified where it arrived: one that fails verification is dropped there and
  never forwarded. Member `to` issued the cookie, creates the half-open peer
  and runs the resolver. These are the only transfers the transport drops
  under backlog (`listener_forwards_dropped`; the caller retries its
  handshake). At most 256 (`LISTENER_FORWARD_CAPACITY`) handshake transfers
  addressed to one member exist at once, across every source member: each
  holds one of that member's credits from the moment it is queued until
  `accept_listener_transfer` consumes it or the application drops it. A
  forward with no credit left is dropped at its source. An application that
  holds handshake transfers (a stalled target, a queue it never drains)
  therefore stops forwards to that member instead of growing its inbox;
  deliver promptly, and drop rather than hoard what cannot be delivered.
* under promotion `Relocate` on `ReusePortMulti`, an established bonded leg
  that the kernel hashed to a member other than the one holding its group
  (one router per layout, created by `owner_plans`, decides). The source
  member binds a socket into the reuseport group, `connect()`s it to the leg's
  peer, and sends the session with it before any of its events reach the
  application. Member `to` joins the leg to its group, drives it on that
  socket, and reports it like any other listener peer. One bonded publisher
  therefore stays one stream. If the socket cannot be made, the leg stays
  where it is, as under `Never`. A connected socket receives only its leg's
  4-tuple. A CONCLUSION arriving there passes when it belongs to a live peer
  (a retransmission that peer answers) or carries a cookie this member
  issued to that caller socket at that address (a caller restarted on the
  same address and port, which connects at once while the old leg lives, as
  libsrt accepts it); any other is dropped and counted as `invalid_datagrams`.
  The socket closes when the last peer at its address leaves the table.
* a slot release. Members allocate socket IDs from disjoint slot residues,
  so a relocated leg keeps its ID on its new member. The source member holds
  the leg's slot until the new member reports that the session ended.

All Owners of one layout must be driven with timestamps from one origin,
because a relocated session carries its timers with it.

#### Why a reuseport group's size is fixed while sessions exist

Linux picks a group member for each datagram by hashing its 4-tuple over the
*current* member count. Any change to that count moves flows that are already
established to other members
(`tests/reuseport_rehash.rs::binding_a_new_member_reroutes_existing_flows`).
A member that receives another member's established session holds no state
for it, so that session's data is dropped there.

```mermaid
sequenceDiagram
    participant C as Caller (4-tuple T)
    participant K as Kernel reuseport group
    participant A as Member 0
    participant B as Member 1
    C->>K: DATA (T)
    K->>A: hash(T) mod 1 = 0
    Note over A: session established on member 0
    B->>K: bind (group grows to 2)
    C->>K: DATA (T)
    K->>B: hash(T) mod 2 = 1
    Note over B: no state for T: DATA dropped
```

The transport enforces what it controls, from one membership record per
layout (`ReusePortGroup`, shared by the plans of one `owner_plans` call):

* **Barrier.** No member admits a datagram until every member is bound;
  earlier datagrams are dropped and counted (`layout_incomplete_drops`), and
  callers retry. No session can exist while the group is still growing.
* **One claim per member.** Attaching a plan twice would bind a socket the
  layout does not count; it is refused before the bind.
* **One layout per address.** A second layout on an address with a live
  layout would join the same kernel group; refused before the bind.
* **Sealed after start.** Once every member was bound, a member that left
  cannot rejoin. Rebuild every member from a fresh `owner_plans` instead.

The transport cannot stop a member leaving (an Owner stopping shrinks the
group). **An application must stop every member of a layout together**, and
restart a layout as a whole.

Cookie routing covers the one change that remains: a `Relocate` promotion
binds a socket into the group before it `connect()`s, so the group grows by one
socket for that window and a CONCLUSION can land on the wrong member. The SYN
cookie names the member that issued it, which forwards it there
(`reuseport_members_forward_rehashed_conclusions` on each runtime). With
cookie routing disabled, that CONCLUSION is dropped and the caller's retry
lands correctly once the window ends. That costs connection time, not
correctness, so it is allowed.

#### Layout matrix

Every combination of topology, socket ownership, promotion and cookie routing,
on every runtime, is either attached by the plans `owner_plans` returns or
refused with an error, never rewritten
(`owner_layout::tests::every_plan_attaches_and_every_refusal_is_resolve_or_documented`).

| Topology | Ownership | Promotion | Verdict | Refused by / proven by |
|---|---|---|---|---|
| `PerPort` | any | `Never` (or `Auto`) | allowed: one Owner | layout matrix test |
| `PerPort` | any | `Relocate`, `Bonded`, `All` | refused | `owner_plans`: promotion needs a reuseport group |
| `ReusePortMulti{K}` | `Exclusive` | `Never`, `Relocate` (`Auto` = `Relocate`) | allowed: K members, barrier, cookie routing on by default | `a_reuseport_member_admits_nothing_until_the_group_is_complete` |
| `ReusePortMulti{K}` | `Exclusive` | `Bonded`, `All` (local promotion) | refused | `owner_plans`: local promotion grows the group per session |
| `ReusePortMulti{K}` | `Shared` | `Relocate`, `Bonded`, `All` | refused | `TransportConfig::resolve`: the first `connect()` steals later handshakes on a shared tuple (`listener_prepare_rejects_shared_ownership_with_forbidden_promotion`) |
| `ReusePortMulti{K}` | `Shared` | `Never` (or `Auto`) | allowed | layout matrix test |
| `SharedPool{K}` | any | `Never` (or `Auto`) | allowed: K Owners on ports `P..P+K` | layout matrix test |
| `SharedPool{K}` | any | `Relocate`, `Bonded`, `All` | refused | `owner_plans`: no group to relocate within |
| `ReusePortSingle` | any | any | refused | `owner_plans`: needs a relocation target the Owners do not have |
| any multi-Owner | any | any | port 0 refused | `owner_plans`: every Owner must bind a known port |
| reuseport, second attach of a member, a second layout on a live address, or a rejoin after start | | | refused | `reuseport_attaches_that_would_grow_a_live_group_are_refused`, `reuseport_group` unit, property and loom tests |

Cookie routing (`Auto`, `Enabled`, `Disabled`) is allowed in every row; `Auto`
is on for reuseport topologies and inert elsewhere.

#### Choosing a layout

Correctness never depends on the choice below; the numbers guide defaults.
Measure on your host with `cargo xtask ingest-matrix`
([performance loop](performance-loop.md#ingest-scaling-on-the-production-listener)).

Measured on a 6-vCPU KVM guest (AMD EPYC, kernel 7.0), listener on 3 CPUs,
compio sender on the other 3, 1.8 Mbit/s publishers, 3 interleaved
repetitions, medians; every cell delivered 100 % of what was offered
(`docs/plans/ingest-scaling.plan`, 2026-10-04):

| Layout | Listener CPU µs per delivered packet at 50 / 100 / 200 publishers |
|---|---|
| `ReusePortMulti{1}` (one Owner) | 48.0 / 44.6 / 32.3 |
| `ReusePortMulti{2}` | 72.4 / 56.1 / 44.8 |
| `ReusePortMulti{4}` | 75.6 / 65.7 / 43.6 |
| `SharedPool{2}` | 64.6 / 54.6 / 42.8 |

The senders offered 77–93 % of the configured rate and the host reported CPU
pressure, so these are costs below saturation, not capacity ceilings.
`Relocate` and `Never` measure the same here: without bonded publishers
nothing relocates.

* Start with one Owner (`ReusePortMulti{1}` or `PerPort`). Below saturation it
  is the cheapest per packet; its time goes to the per-packet receive path
  (allocation and copies in profiles), not to syscalls or the kernel's
  socket lookup.
* Add members (`ReusePortMulti{K}`) only when one Owner's thread saturates:
  each member takes its kernel-hashed share of publishers, and per-packet
  cost rises (more threads waking for fewer packets each). Keep the default
  `Relocate` so a bonded publisher stays one stream.
* Use `SharedPool{K}` only when callers can be spread over K ports
  themselves; it needs no reuseport support.

### 9. Completion ownership

The `Owner` owns completions until it reaps them; the application never reaches
into the TX path. Each reaped slot returns to the pool exactly once. Every
completion is classified:

* success (bytes written equal the materialized length);
* a short send or a structural send failure — an invariant violation that faults
  the whole `Owner`;
* a peer-local or transient failure — accounted once, attributed to the logical
  session/leg, never retried inside the transport, and never fatal to healthy
  siblings sharing the socket.

Attribution is a logical session identity, not a socket address: several
sessions and group legs can share one remote endpoint.

### 10. Bounded close

`shutdown_and_drain(timeout)` stops admission, drains in-flight work, and reports
whether quiescence was actually reached inside the deadline. It never fabricates
quiescence: a timeout leaves ownership exactly as it was and says so. No detached
task retains the socket after the owner is gone, and receive tasks join inside
the same bounded teardown.

### 11. Telemetry meanings

* `OwnerServiceReport` fields are per-visit deltas.
* `tx_packets_submitted` counts datagrams that reached the submission boundary
  (reserved, materialized, handed to a lane) — it is not an application-accepted
  count and not a kernel-completion count.
* TX class counters partition exactly those submissions:
  `sum(classes) == tx_packets_submitted` for every visit, and the class of a
  datagram is decided by the protocol, not inferred from bytes.
* `TxPoolSnapshot` reports `capacity`, `free`, `high_water` (monotonic peak of
  simultaneously checked-out slots, never above `capacity`), and `exhaustions`.
* `ManagedRxStats::buffer_exhaustions` counts transient provided-buffer pressure
  reports (`ENOBUFS` / `ResourceBusy`), not datagrams lost. Pressure wakes the
  Owner and receive handling continues without an Owner fault.
  `dropped` counts actual completion-ring discards; `truncated` counts oversized
  datagrams discarded without parsing. These counters survive receive shutdown
  and do not measure kernel UDP socket drops or protocol wire loss.
* First-submit lateness is measured from the source's declared deadline for a
  first transmission to the point the datagram is handed to a TX lane, so it
  spans the deadline-to-wire path including the source's own lateness. It is not
  a completion-time metric and not an end-to-end latency figure: per-lane
  asynchronous and kernel completion latency are outside it. Control datagrams
  and retransmissions have no source deadline and contribute no sample.

## Composed memory envelope

The frozen clauses bound each term separately. This section composes them for one
Owner. No single byte budget is enforced across the three layers, so the envelope
is a derivation with one enforced term, not a checked invariant:

| Term | Bound | Enforced by |
|---|---|---|
| Window payload per established peer | `(flow_window_packets + receive_buffer_packets) * (DEFAULT_MTU - SRT_HEADER_SIZE)` = 1,484 bytes per retained packet; `handle_data_packet` rejects an inbound payload above that constant, so a payload length cannot exceed the charge | `PeerTableConfig::max_window_memory_bytes`, charge held until retirement completes; payload length enforced, not the retained allocation (next row) |
| Readiness receive chunk retention | a retained payload from the built-in Mio or Tokio receive drain pins at most 8 KiB of backing storage, including when the drain splits a coalesced UDP message | bounded by `BytesRecvBatch`; not charged to the window reservation |
| Window payload per table | the above times `max_peers`, refused with `OVERLOAD` when it does not fit | `reserved_window_memory_bytes`, `window_memory_rejections` |
| Per-connection metadata | inline `SrtConnection` (a production x64 probe measured 1,600 bytes), loss bitmap 8,592 bytes, sender window directory 8,320 bytes, receiver window directory (window / 64 pages, plus three words per 64 pages), one assembler partial per fragmented message, event and output queues capped by `MAX_EVENT_QUEUE_ACTIONS`, `MAX_OUTPUT_QUEUE_ACTIONS` and `MAX_OUTPUT_QUEUE_BYTES` | not charged; pinned by `maximum_loss_bitmap_heap_footprint_stays_bounded` and `sender_window_is_lazy_and_bounded_at_maximum_window` |
| Transport structures | peer and caller slot arrays, dense routing arrays `next_power_of_two(min(max(max_peers, 64) * members, 65,536))`, scheduler heaps and maps preallocated by `max_peers` / `max_callers`, retirement jobs charged to admission until completion | not charged; sized at construction |
| Runtime and I/O | two persistent 65,536-byte read and staging buffers per attached side, 32 receive-batch slots, 256 managed completions, provided-buffer pool `256 * next_power_of_two(ceiling)` (512 KiB at a 1,500 ceiling), SQ/CQ rings, fixed telemetry | not charged; `production_config_derives_explicit_envelope` |
| Kernel socket storage | requested charge `4 * requested_buffer_bytes * sockets`, the resolved OS values, promotion bindings | requested-size budget only; actual kernel memory is not bounded |

For an Owner with `P` peers and `C` callers the payload length term is bounded and
enforced, and every other term is bounded by a configuration maximum fixed at
construction, but the sum is not tracked against a single budget. The 8 KiB
backing allocation bound is specific to the built-in readiness receive drains;
applications that supply their own `Bytes` control the size of their backing
allocations. Allocator overhead and kernel bookkeeping are outside every term.
Multi-Owner totals multiply by the number of prepared Owners and
listener tables (`PerPort`, `ReusePortMulti`, `SharedPool`), each with its own
`max_window_memory_bytes`; the process total is the sum over Owners.

## Not frozen

These are implementation choices an embedding application must not depend on;
each may change without notice while every clause above still holds:

* `TxPool`'s representation (today: a `Vec<Vec<u8>>` of pre-allocated slots) and
  its slot size policy.
* The TX lane implementation (today: fixed Compio tasks with a same-thread
  job handoff) and the number of lanes relative to `K`.
* The deadline heap and ready-queue representations on either side.
* io_uring flags, batching, and whether datagrams are submitted individually or
  as a batch.
* The concrete timer store type, as long as its semantics are those of
  clause 5.
* The RX path's mechanism (batched raw-readiness receive versus a persistent
  multishot consumer), as long as RX budgets and truncation accounting are those of
  clauses 4 and 11.
* The layout of any protocol-owned structure.

## Test map

All names below are in `crates/srt-transport/src/runtimes/compio.rs`'s test module
unless a path is given. The bonded-caller tests live in
`crates/srt-transport/src/runtimes/compio_bonded_tests.rs`, with the pool- and
config-level halves in `caller_pool.rs` and `config.rs`.

| Clause | Pinned by |
|---|---|
| 1 ownership | Not `Send`/`Sync`: enforced by the type; `owner_sibling_isolation` |
| 2 fixed capacity | `owner_tx_bounded_concurrency_and_pool_exhaustion`, `owner_tx_pool_alloc_and_recycling`, `tx_pool_high_water_tracks_the_peak_and_never_exceeds_capacity` |
| 3 reserve before materialize | `tx_pool_exhaustion_leaves_protocol_datagram_pending`, `owner_connects_transfers_data_and_tracks_resources` |
| 4 bounded service | `future_attempts_do_not_starve_handshake_tx_under_a_tiny_fixed_budget`, `tiny_budgets_let_maintenance_and_tx_both_make_progress`, `rx_budget_is_exact_and_zero_means_zero`, `service_with_zero_completion_budget_reaps_nothing`, `service_returns_tx_buffers_and_updates_completion_stats`, `one_action_budget_bounds_whole_caller_visit` |
| 5 protocol-owned timers | `owner_wake_includes_caller_pool_attempt_deadline`, `crates/srt-transport/tests/tail_recovery.rs` |
| 5 managed key refresh | `owner_rotates_caller_and_listener_keys_without_polling_app_events` (`compio_listener_resolver_tests.rs`), `automatic_key_refresh_rejects_nonce_reuse_before_admission` (`crates/srt-protocol/tests/test_srt_connection.rs`) |
| 6 explicit continuation | `tx_pool_exhaustion_leaves_protocol_datagram_pending`, `owner_tx_bounded_concurrency_and_pool_exhaustion` |
| 7 fault poisoning | `managed_rx_stream_failure_faults_the_owner`, `rx_consumer_fault_stops_rx_maintenance_and_tx`, `owner_fault_gates_listen_and_connect_through_public_apis`, `failed_attach_does_not_freeze_the_owner`, `a_dead_tx_lane_poisons_the_owner_and_cannot_continue_at_reduced_capacity` |
| 8 admission/backpressure | listener resolver (`compio_listener_resolver_tests.rs`): `per_streamid_crypto_and_latency_apply_through_owner_rx`, `resolver_reject_refuses_the_publisher`, `resolver_defer_is_bounded_by_the_half_open_ttl`, `resolver_is_not_invoked_for_data_ack_nak_or_timers`, `every_compio_listener_admission_site_uses_the_one_helper`, `same_receiver_group_id_across_legs_is_one_bond`, `independent_receiver_group_ids_collide_on_the_caller`, `direct_callers_never_get_a_group_response`; `owner_rejects_session_with_incompatible_wire_ceiling`, `owner_capacity_never_rewrites_a_request_deadline`, `shared_callers_may_differ_in_deadline_but_not_in_capacity`, `bonded_legs_with_different_deadlines_are_refused_transactionally`, `pending_work_includes_runnable_pool_work`, `owner_wake_includes_caller_pool_attempt_deadline`, bonded: `bonded_connect_admits_one_logical_caller_immediately`, `queued_bonded_request_keeps_its_id_and_its_deadline_starts_at_admission`, `full_pool_refuses_a_bonded_request_without_retaining_it`, `bonded_attempt_deadline_retires_the_whole_group`, `remove_caller_reclaims_every_leg_route_and_deadline`, `bonded_leg_count_is_bounded_by_the_protocol_limit`, `rejected_bonded_attach_is_transactional`, `failed_first_bonded_admission_leaves_the_owner_untouched`, `failed_first_admission_under_managed_rx_starts_no_consumer`, `caller_side_construction_starts_no_managed_task`, `first_direct_connect_commits_side_mode_and_session_together`, `bonded_and_direct_callers_share_one_socket_at_fixed_runtime_cost`, `one_owner_calls_ipv4_and_ipv6_listeners`, `a_local_bind_of_the_other_family_is_refused`, `broadcast_send_reaches_every_established_leg`, `backup_send_uses_the_established_leg_only`, `shutdown_with_a_live_bonded_caller_is_quiescent` |
| 9 completion ownership | `service_returns_tx_buffers_and_updates_completion_stats`, `tx_failure_event_reports_the_logical_attribution`, `owner_sibling_isolation`, `bonded_tx_failure_is_attributed_to_group_and_leg` |
| 10 bounded close | `shutdown_and_drain_reaps_in_flight_to_quiescence`, `shutdown_timeout_does_not_fabricate_quiescence`, `shutdown_verdict_requires_rx_quiescence`, `a_dead_tx_lane_poisons_the_owner_and_cannot_continue_at_reduced_capacity` |
| 11 telemetry meanings | `report_tx_class_total_matches_submitted_packets_every_visit`, `tx_class_delta_reports_only_this_visits_submissions`, `first_submit_lateness_samples_only_first_transmission_data_with_a_due_instant`, `first_submit_lateness_measures_a_real_application_submission`, `tx_pool_high_water_tracks_the_peak_and_never_exceeds_capacity`, `rx_stats_expose_both_sides`, `rx_session_totals_report_live_sessions_and_survive_retirement`, `rx_session_totals_are_none_without_an_attached_side`, `rx_session_totals_include_bonded_group_legs` |

Managed receive-pressure accounting is also pinned by
`managed_rx_task_counts_buffer_pressure_and_recovers_without_fault` and
`managed_multishot_delivers_and_counts_truncated_datagrams`.

Row-level evidence is gated separately, in `cargo xtask qualify`: a
qualification row must be a row of the workload it claims (the whole requested
fanout established at both endpoints, `data_offered == generated_ticks x
established`, and `data_accepted == data_offered`), must decompose its wire
submissions (`sum(tx_class_*) == tx_class_total == tx_submitted_wire`), and must
carry the first-submit lateness fields. A canonical artifact (`--require-clean`)
additionally has to report `owner_faulted=false`, `git_dirty=false`,
`built_by_scaling=true`, a drained pre-window, and its packet-level duplicates
bounded by the retransmission traffic that explains them. That gate is the
executable form of clause 11 for published results.
