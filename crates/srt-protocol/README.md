# srt-proto

The independently versioned Cargo package is `srt-proto`; its Rust library
crate is `srt_proto`, the fork's explicit protocol namespace.

The integrated endpoint intentionally keeps `ConnectionOutput::SendPacket(Vec<u8>)`
as its simple ownership contract for the 0.1 API. Callers that own a reusable
buffer can use `wire::*::encode_into`; a transactional direct-output API will be
added only if allocation measurements show that the integrated endpoint needs it.

`ConnectionOptions`, `ConnectionEvent`, `ConnectionOutput`, and the related
0.1 enums remain exhaustive so callers can construct and match them directly;
future additions require an explicit versioned API review.

Sans-I/O SRT (Secure Reliable Transport) protocol implementation — the
protocol core of this workspace. Vendored from
[shiguredo/srt-rs](https://github.com/shiguredo/srt-rs) (`develop`,
commit `6779cdd`, 2026-08-16) via `git subtree`; see
[VENDOR.md](VENDOR.md) for provenance, every local patch applied on top,
the pure-Rust crypto swap, and upstream-pull instructions.

The crate performs **no I/O and owns no clocks**: it is a buffer-driven
state machine. Callers feed received datagrams in, drain packets to send
and events out, and drive timers explicitly. This makes the entire SRT
protocol testable, benchmarkable, and fuzzable with zero sockets.

## Module map

| Module | Contents |
|---|---|
| `srt_connection` | `SrtConnection` — the central state machine (handshake, encryption, keepalive, ACK/NAK scheduling, inactivity timeout) |
| `handshake` | Caller-listener handshake v4/v5: INDUCTION → CONCLUSION, extensions (HS, KM, SID, GROUP, congestion), reject reasons |
| `wire` | Wire format: `DataPacket` / `ControlPacket` decode/encode (F-bit dispatch, 16-byte header) |
| `receiver` | `ReceiverBuffer`: reordering, loss list, TSBPD delivery, ACK/NAK generation, RTT estimation, `ReceiverStats` |
| `sender` | `SenderBuffer`: flow window, congestion window, pacing (`time_until_send`), retransmit queue, `SenderStats` |
| `group` | Bonding groups: `SrtGroup` with Broadcast / Backup modes, member lifecycle, group-level send/receive |
| `crypto` | `CryptoContext`: PBKDF2-HMAC-SHA1 KEK derivation, AES Key Wrap SEK exchange, `CipherMode::Ctr`/`Gcm` payload encryption (AES-CTR or authenticated AES-GCM); key material is redacted in `Debug` and zeroized on drop |
| `stream_id` | StreamID + `#!::k=v,…` access-control parsing (`AccessControl`, `StreamType`, `StreamMode`) |
| `buf`, `error`, `time` | Internal checked big-endian cursor helpers (`raw-codec` feature for compatibility tooling), `Error`/`ErrorKind` with backtrace capture, `Timestamp` (µs, injected) |

The default root exports are the complete sans-I/O endpoint surface. Protocol
component APIs are also available under explicit namespaces: `sender`,
`receiver`, `handshake`, `crypto`, `wire`, `group`, and `stream_id`. Those
modules expose protocol semantics that can be composed into an alternative
state machine; packet windows, loss bitmaps, estimators, assemblers, and raw
cursor implementation details remain private. The untyped cursor compatibility
surface is opt-in through the `raw-codec` feature.

Handshake attempts default to libsrt-compatible 250 ms request spacing
with non-early jitter and a 3 s deadline for the complete induction plus
conclusion exchange. Applications needing different bounds can call
`SrtConnection::set_handshake_timing(retry_interval_micros,
timeout_micros)` before starting or admitting a connection.

## Core API

```rust
use srt_proto::{
    ConnectionOptions, ConnectionEvent, ConnectionOutput,
    ConnectionState, SrtConnection, TimerId, Timestamp,
};

let mut conn = SrtConnection::new_caller(ConnectionOptions {
    socket_id: 0x1000_0001,
    stream_id: Some("#!::r=live/stream1".into()),
    ..Default::default() // tsbpd_delay=120ms; no passphrase, so no encryption
});
conn.connect(Timestamp::from_micros(0))?;

loop {
    // 1. feed any UDP datagrams you received
    conn.feed_recv_buf(&datagram, now)?;

    // 2. fire timers the connection asked for
    conn.handle_timer(TimerId::Ack, now)?;

    // 3. drain wire output -> UDP sendto
    while let Some(out) = conn.poll_output()? {
        match out {
            ConnectionOutput::SendPacket(bytes) => { /* sock.send(&bytes) */ }
            ConnectionOutput::SetTimer { id, duration_micros } => { /* schedule */ }
            ConnectionOutput::ClearTimer { id } => { /* cancel */ }
        }
    }

    // 4. consume application events
    while let Some(ev) = conn.poll_event() {
        match ev {
            ConnectionEvent::Connected => break,
            ConnectionEvent::DataReceived { payload, .. } => { /* enqueue bounded application work */ }
            ConnectionEvent::StateChanged(_) | ConnectionEvent::Error(_)
            | ConnectionEvent::Disconnected { .. }
            | ConnectionEvent::KeyRefreshNeeded { .. } => {}
        }
    }
}
```

Adding a passphrase to default `ConnectionOptions` enables AES-256-GCM.
For a legacy listener without compatible GCM support, explicitly set
`cipher_mode: CipherMode::Ctr` and the peer's key length (for example,
`key_length: KeyLength::Aes128`). Listeners accept the cipher and key length
from the caller's KM request.

srt-rs currently supports flow-control and receive windows up to 65,536
packets. This is an implementation and resource limit, not an SRT wire-protocol
limit. See `MAX_FLOW_WINDOW` when validating application configuration.

`ConnectionEvent::DataReceived::payload` and `GroupPacket::payload` are
`ReceivedPayload`, not contiguous `Bytes`. A single-packet message retains its
original `Bytes`; a fragmented message retains packet chunks in wire order.
Message number, first sequence number, packet count and first-fragment source
time are unchanged. There is no implicit flattening, `Deref` or `AsRef<[u8]>`.
Use `chunks()` to borrow chunks, or `into_chunks()` to consume owned packet
handles without copying their data.

On an Owner thread, finish an owning chunk cursor through `PayloadChunks::retire`
even after its final chunk: consumed metadata or shared packet handles can remain.
Retain the resulting `PayloadRetirement` in bounded local work and call
`reclaim(max_actions)` until `is_complete()`. One action visits one original
packet slot, including a consumed slot; zero performs no work. Ordinary Rust
drop remains synchronous, so dropping an unfinished cursor is not a bounded
retirement operation.

Use `SrtConnection::into_retirement` or `SrtGroup::into_retirement` for terminal
protocol storage. These relinquish protocol authority and expose the same
explicit action-budgeted cleanup. They add no GC thread and do not impose a
hard allocator or kernel CPU-time bound. See the
[Owner disposal contract](../../docs/owner-contract.md#6-explicit-continuation-never-hidden-queueing).

When `passphrase` is set on a caller, a fresh salt and stream encryption key
are generated from the operating system CSPRNG unless the application supplies
them explicitly. Explicit keys consisting entirely of zero bytes are rejected.
Do not log or persist `ConnectionOptions`: its `Debug` implementation redacts
the passphrase and SEK, and the connection zeroizes its owned copies after the
handshake and on drop. See [SECURITY.md](SECURITY.md) for the protocol threat
model, including SRT's lack of payload authentication.

Sending: `can_send_with_pacing(now)` / `time_until_send(now)` gate
`send(payload, now)`; `send_with_sequence` pins an explicit sequence
number; `set_packet_send_period` caps rate. Listeners may apply policy
mid-handshake via `set_listener_policy(passphrase, key_length,
tsbpd_delay, flow_window, rcvbuf)` — mirrors libsrt's accept hook. The guarded
listener setters work only after INDUCTION has created a listening connection
and before CONCLUSION is processed. Full-stack applications should normally
enter that window through
`srt_transport::advanced::admission::PeerTable::admit_with_resolver`,
which preserves cookie validation, rejection delivery, deferral bounds, and
admission telemetry; see the
[`listener admission guide`](../../docs/listener-admission-policy.md).
Telemetry: `stats()` returns a non-clearing, direction-aware connection
snapshot with cumulative loss/retransmit/drop/undecrypt and ACK/NAK counters,
instantaneous rates, RTT, capacity, pacing, and exact queue occupancy.
`ConnectionStats::interval_since` derives interval counts and rates using the
caller's elapsed duration, keeping the sans-I/O core independent of a wall
clock. The older `sender_stats()` / `receiver_stats()` accessors remain
available. Field semantics and the Restream/libSRT mapping are documented in
[TELEMETRY.md](TELEMETRY.md).

Bonded Broadcast and Backup receivers establish their logical receive base
from the first connected member's peer handshake ISN. A first-collected leg
that lost the prefix cannot discard a recoverable sibling copy, including
across the 31-bit sequence wrap; collection and gap retirement remain bounded.
Backup `can_send()` includes a standby able to retain the entire replay flight
plus the next packet, so readiness-guarded sends can take over a full active
window. `can_send_with_pacing(now)` also applies the existing stability timeout
before checking the chosen carrier. Group legs inherit the first connected
member's send-clock origin and the group's current receive timebase, wrap phase
and drift. Explicit wrap generations prevent an idle member or removal order
from regressing that clock. A member with unresolved raw packets, losses or a
partial message defers a forward carry until that old-clock state is retired;
complete queued messages already retain their converted source time. Takeover
replay preserves source instants and spacing even when the new leg's handshake
began later; admission service, pacing, RTO and key rotation use the current time.
History bounds and refusal of an incomplete replay interval are unchanged.
After every physical core is Disconnected, an unrecoverable group gap may be
skipped to drain its accepted tail, but only after bounded collection proves
no earlier member event or already-due raw DATA remains. Group polling refills
freed application slots under one shared 64-action packet/retired-assembly
budget; partial messages yield immediate continuation instead of proving an
empty queue or requiring a separate ACK timer turn. Teardown adapters must drain
`poll_event` and check `has_pending_data()` (including lifecycle events and
bounded continuations) before emitting the logical terminal event; a Broken
label or a physical Closing state alone is not terminal-drain proof.
`has_receive_continuation()` distinguishes an immediate bounded-work requeue
from a live pending payload that must wait for its normal gap deadline.

## Interop status

Wire-compatible with real libsrt, verified both directions including
encrypted payload exchange (byte-exact known payload through AES-CTR) —
details and evidence in [VENDOR.md](VENDOR.md#crypto-backend-pure-rust-rustcrypto-stack-not-aws-lc-rs).
Control packets carry libsrt's 4-byte zero padding so Wireshark's SRT
dissector stays happy (`LIBSRT_COMPAT_PADDING` in `srt_connection.rs`).

The supported connection topology is caller-to-listener. SRT rendezvous
(simultaneous NAT-to-NAT dialing via WAVEAHAND and AGREEMENT) is not
implemented: those handshake frame types decode for safe peer handling, but
the state machine does not initiate or complete a rendezvous exchange. Use a
reachable listener for every connection.

### Handshake negotiation

HSv5 negotiation follows libsrt 1.5.7:

- Latency is negotiated per direction. `tsbpd_delay` is this side's proposal
  for both directions; each direction ends at the larger of the two peers'
  proposals for it, so the two receive delays of a session can differ (a
  libsrt peer with `SRTO_RCVLATENCY` 20 ms and `SRTO_PEERLATENCY` 500 ms
  against a 120 ms listener gives the listener a 500 ms receive delay and the
  caller 120 ms). `receiver_stats().tsbpd_delay_micros` is the local playout
  delay, `sender_stats().tsbpd_delay_micros` the peer's (the sender's drop
  horizon). `HandshakePacket::add_hs_extension` and `add_hs_response` take
  the RCV and SND halves separately.
- Periodic NAK reports are local receive policy and always on; a peer that
  clears NAKREPORT (libsrt `SRTO_NAKREPORT=0`) only declares that it will not
  send them itself.
- A peer whose STREAM flag declares the other transmission API (stream/file
  versus message/live) is refused before `Connected`: a listener answers
  `SRT_REJ_MESSAGEAPI`, a caller fails its attempt.
- A caller that sent GROUP requires the listener's mirror GROUP extension
  and fails its attempt without one (libsrt `SRT_REJ_GROUP`); a listener
  accepting bonded callers must therefore set a receiving group. Direct
  callers are unaffected.
- A peer that does not advertise REXMITFLG is refused (`SRT_REJ_ROGUE` from a
  listener). Every libsrt since 1.2.0 advertises it, and this implementation
  does not support the legacy 27-bit message-number layout.
- AES-GCM uses the modern (libsrt 1.5.4+) nonce/AAD layout only. A GCM
  session whose peer advertises SRT 1.5.3 or older, for which libsrt would
  use its legacy layout, is refused in both roles (`SRT_REJ_CRYPTO`, libsrt's
  code for conflicting cryptographic configurations, from a listener), and
  `connect` refuses a local `srt_version` of 1.5.3 or older with GCM.
  `SrtConnection::peer_srt_version` reports the peer's advertised version.

### Wire emission

Packets carry what libsrt 1.5.7 emits:

- A caller stamps one timestamp epoch at `connect` and keeps it for its
  handshake, DATA and control packets. The listener's TSBPD base comes from
  the CONCLUSION timestamp, so DATA is held for its latency however long the
  handshake took.
- DATA message numbers roll `0x03ff_ffff` -> 1, never 0 (libsrt reserves
  0 for packet-filter control packets).
- A listener's INDUCTION response echoes the caller's ISN. A caller refuses
  a CONCLUSION response that carries another ISN (libsrt `MN_SECURITY`);
  the INDUCTION response's ISN is not checked, as in libsrt.
- An empty `stream_id` is not sent. `congestion_control` must be 1 to 16
  bytes, the names libsrt accepts: `connect` refuses another, and a listener
  configured with one refuses callers with `SRT_REJ_CONGESTION`. Received
  handshakes with an empty SID, or an empty or over-16-byte congestion
  block, fail to decode, as libsrt refuses them.
- `"file"` is accepted as a congestion-control name for wire compatibility
  with libsrt's File API: it advertises STREAM mode and omits the
  TSBPD/TLPKTDROP flags. This crate does not implement FileCC or a
  byte-stream/file-transfer API; `send`/`send_message` remain
  message-oriented. Use the live mode for supported streaming.
- An outbound GROUP extension must carry an `SRTGROUP_MASK` ID and a group
  type libsrt defines (undefined, broadcast, backup):
  `GroupExtensionData::is_valid_for_libsrt`. `connect`,
  `set_group_extension` (now returning `Result`) and
  `set_listener_group_extension` refuse another; a listener configured with
  one through `ConnectionOptions` refuses bonded callers with
  `SRT_REJ_GROUP`. Received GROUP values are still decoded raw for policy.
- Full ACK numbers are 31-bit like libsrt's (`CAckNo`): they start at 1 and
  roll 0x7fff_ffff -> 0. A 24/28/32-byte ACK numbered 0 is accepted and
  acknowledged with ACKACK 0, whose RTT sample is taken.
- In live (TSBPD) mode `send_message` still fragments a payload over one
  packet. This is an srt-rs extension: libsrt's sender refuses such a
  message (`MN_XSIZE`). A libsrt receiver reassembles it, but its
  application must read with a buffer that holds the whole message, or the
  message arrives truncated. See VENDOR.md, "Message reassembly and DROPREQ".
- TLPKTDROP gives up only a gap at the unread buffer head, like libsrt's
  TSBPD loop. An unread packet before a loss keeps it recoverable, even if
  a later packet is due. The connection alternates delivery and expiry,
  with at most 64 packets/gaps per visit and a zero-delay `DeliveryContinue`
  when capped. Fragment assembly survives these delivery-only continuations;
  only an actual expired gap invalidates an incomplete message. Retired
  assembly storage is reclaimed once per visit, after gap expiry.
  `ReceiverBuffer::drop_too_late` returns `Option<LossRange>` (at most one head
  gap per call), not a list. A DROPREQ
  makes its packets unreachable at once; their storage is released in visits
  of at most 256 work units (`ReceiverBuffer::release_retired_packets`, run on
  each DATA, drop and ACK tick). See VENDOR.md, "Receive-side work bounds".
- A peer-shutdown drain distinguishes due unread DATA from an incomplete,
  unrecoverable tail. The inactivity timer cannot truncate a fully received
  fragmented message merely because its first delivery visit ends before
  the assembler emits an application event. A deferred inactivity decision
  remains armed, so an incomplete tail exposed by continuation work still
  closes instead of retaining the connection indefinitely.
- The handshake peer-IP field carries the peer's IP, as libsrt's does; a
  libsrt peer reports it as its own local address. Transports set it with
  `SrtConnection::set_peer_address(SocketAddr)`, which replaces
  `set_ip_family` and also sets the path family. The field uses libsrt's
  layout: each 4-byte group of the address byte-reversed.

## Testing

```sh
cargo test -p srt-proto      # unit + integration + doctests
cargo bench -p srt-proto     # criterion benches:
                              #   core_packet_loop      per-packet CPU cost, zero I/O
                              #   core_packet_loop_io   same over real loopback UDP
                              #   receiver_loss_scan    O(n)->O(1) loss-list fix regression guard
                              #   receiver_tsbpd_scan   TSBPD delivery-scan cost
cargo test -p pbt             # property-based suites, one per core module
```

The separate `crates/srt-libsrt-diff` package compares real libsrt 1.5.7
receive-buffer code with `ReceiverBuffer` under the same synthetic packet
and time streams. It checks readiness, exact delivery, cumulative ACK
position, losses and TLPKTDROP after every action, including a final drain.
It is excluded from ordinary workspace builds; see
[`docs/live-interop-validation.md`](../../docs/live-interop-validation.md#deterministic-receiver-differential)
for the pinned source, run command, profile boundaries and sanitizer check.

`tests/allocation_guard.rs` asserts steady-state per-packet allocation
count stays **bounded and flat** (not zero — wire encoding, receive-buffer
insertion, and application-event ownership require bounded allocations;
measured 5/packet crate-side, with a generous 12/packet regression
ceiling, documented in that file's header).

**Strict wire checker.** Most tests run srt-rs against srt-rs, so srt-rs's
own receiver decides what is acceptable, and an emitter regression it
tolerates passes. The connected-wire fixtures therefore install
`srt_proto::test_support::wire_checker` (built for this crate's tests and
behind the opt-in `test-support` feature; production builds carry none of
it). The hook sits in `SrtConnection::poll_output_into`, which
`poll_output` delegates to, so every datagram is checked as it leaves the
protocol, before any simulated loss, reordering or rewrite. The receive
entry points record what the endpoint actually got (including packets a
test fabricated or rewrote) as peer input, and negotiation-dependent rules
are judged against that. The checker parses the raw header and CIF words
itself rather than reusing `HandshakePacket::decode` or the connection's
control validation, so it does not inherit their tolerance. A violation
panics with the rule name and a packet summary.

Each rule cites the libsrt 1.5.7 source it follows (`rule` module docs):
INDUCTION request and response shape (ISN echo), CONCLUSION identity, ISN,
cookie and extension categories, HSREQ/HSRSP role, version, REXMITFLG,
STREAM and directional latency, KMRSP state byte order, SID/congestion
bounds, GROUP validity, the word-swapped peer IP, DATA sequence continuity
from the ISN, R only on retransmissions, nonzero message numbers, fragment
boundaries, KK, one timestamp epoch and the destination ID, ACK sizes and
the 31-bit ACK number, NAK encoding and frontier, ACKACK echo, reserved
control fields and the DROPREQ shape. A sequence skip must be announced by a
DROPREQ, sent or still queued when the connection drops; a bonded member's
send-sequence override is judged at its next DATA. Profile rules libsrt and
srt-rs deliberately differ on (live multi-packet messages) are
`OptionalRule`s, off by default.

Fixtures under the checker: `connected_pair`, `drive_handshake_to_connected`,
`FlightHarness` and the handshake-rewrite helpers in `srt_connection.rs`;
`establish_connection` and the manual handshakes in
`tests/test_srt_connection.rs`; `tests/test_srt_group.rs`,
`tests/handshake_admission.rs`, `tests/test_tsbpd_time_base.rs` and
`tests/transactional_output_wire_equivalence.rs`; the `pbt` connection
properties; and srt-transport's `deterministic_sim` and `tail_recovery`.
Install it on a new caller/listener pair with
`test_support::wire_checker::check_pair` before `connect`. A test that sets
private state no wire could produce says so and opts out
(`wire_checker = None`) or records the fixture context
(`note_seeded_ack_number`, `record_received`).

Fuzz targets under [`fuzz/`](fuzz/) (`cargo-fuzz`, nightly): decode paths
and stateful connection input must never panic on attacker input. Run record and the panic they already
caught: [VENDOR.md § Fuzzing](VENDOR.md#fuzzing).

## Local patches on the vendored code

Every behavioral deviation from upstream is tagged `// local patch
(crates/srt-protocol/VENDOR.md, …)` at the call site. Highlights: crypto
key redaction/zeroization (upstream 0049/0050), no default-zero crypto
salt (0052), CONFIG-bit set for SID/congestion extensions (found by live
capture vs. libsrt), handshake reject-reason decoding (was silently
swallowing rejections), i32 overflow panic found by fuzzing. Full table +
upstream-pull workflow: [VENDOR.md](VENDOR.md). Public rustdoc was also
translated from Japanese to English throughout — recorded separately in
[VENDOR.md § Documentation language](VENDOR.md#documentation-language)
since it isn't a behavioral patch and touches too many lines per file to
tag individually.

## Licensing

Apache-2.0 ([LICENSE](LICENSE)); the workspace root carries the same
license plus a third-party audit
([THIRD-PARTY-LICENSES.md](../../THIRD-PARTY-LICENSES.md),
[deny.toml](../../deny.toml)) — `cargo deny check licenses` passes with
zero warnings, superseding the manual-only audit noted in VENDOR.md.
