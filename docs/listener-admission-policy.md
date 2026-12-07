# Listener admission and per-StreamID policy

This guide is the application contract for selecting listener policy from an
incoming SRT handshake. Use it when one listening address serves several
tenants, resources, credentials, or bonding groups.

The recommended entry point is
`srt_transport::advanced::admission::PeerTable::admit_with_resolver`. It provides typed policy,
bounded deferral, rejection codes, telemetry, and a guarded raw escape hatch
without moving application policy into the sans-I/O protocol core.

## Where the decision happens

SRT listener admission is a two-packet handshake:

1. `INDUCTION` is answered without keeping any state: the answer carries a
   SYN cookie, a keyed MAC (HMAC-SHA1) over the caller's address and port,
   its socket ID and a 60 s time bucket. It does not carry StreamID.
2. `CONCLUSION` echoes that cookie and carries StreamID, GROUP, and KM
   extensions.
3. `PeerTable` verifies the cookie first (issued to this address and caller
   socket, in this bucket or the previous one), then checks capacity and
   ownership, creates the half-open peer and decodes one `AdmissionRequest`.
   A CONCLUSION whose cookie does not verify is dropped (`invalid_cookies`)
   before any of that: it creates no state, is never forwarded to another
   acceptor and never reaches the resolver, so a spoofer cannot make the
   application see failures for someone else's address.
4. The application resolver accepts, configures, rejects, or defers the peer.
5. Only after that result is applied does `SrtConnection::feed_recv_buf`
   interpret CONCLUSION and process KM.

This is libsrt's order (`processConnectRequest`, core.cpp:11755-11850): no
state before a CONCLUSION whose cookie checks out. INDUCTION answers wait for
`poll_outbound` in a queue of at most 4096 (an INDUCTION beyond it is a
capacity drop; the caller retries), and each request is answered exactly
once: a listener never resends a handshake answer on its own timer, the
caller's retransmissions drive any repeat.

Routing a handshake that matches no live peer (a stale or foreign
CONCLUSION) costs a constant number of ordered-index lookups (by address and
SYN cookie, by address and caller socket ID) and one MAC, not a walk of the
slot arena, so rejection stays cheap at any table capacity.

This is the same timing boundary as Haivision SRT's
[`srt_listen_callback`](https://github.com/Haivision/srt/blob/fcae57145c000a9e7b72aa777adb8f85c2463242/docs/API/API-functions.md#srt_listen_callback):
CONCLUSION has arrived but has not yet been interpreted, so a passphrase chosen
from StreamID participates in KM processing for that connection.

`AdmissionRequest` contains:

- `peer`: the UDP source address;
- `claimed_identity`: handshake phase, claimed StreamID, GROUP affinity, and
  SYN cookie;
- `handshake`: the decoded handshake for advanced policy; and
- `access_control`: the parsed `#!::k=v,...` StreamID convention, when valid.

Every field remains untrusted. The cookie proves only that the caller
received the listener's INDUCTION answer at the address it claims, within the
last one to two minutes; it is not an authentication primitive. Treat StreamID
as a routing or credential-selection claim, not authenticated identity. A
successful KM exchange proves possession of the selected shared passphrase; it
does not prove a person, account, or endpoint identity.

Handshake v4 cannot carry StreamID or other extensions. A resolver that
requires StreamID should reject a request where it is absent instead of
silently selecting a default tenant.

## Recommended resolver

Start from a prepared listener so the session template and transport/admission
mechanisms are validated together. Resolve only the fields that differ for one
peer:

```rust
use srt_proto::{Timestamp, crypto::KeyLength};
use srt_transport::{
    ListenerConfig, ListenerEncryptionConfig, ListenerPeerPolicy, PolicyOverride, RuntimeFlavor,
};
use srt_transport::advanced::admission::{AdmissionResolution, RejectionReason};
use srt_transport::advanced::telemetry::IngressTelemetry;

let listener = ListenerConfig::builder("0.0.0.0:9000".parse()?).build()?;
let prepared = listener.prepare(RuntimeFlavor::Tokio)?;
let mut peers = prepared.peer_table();
let admission = prepared.admission_options();
let telemetry = IngressTelemetry::new();

// Called by the application's UDP receive loop for each datagram.
let outcome = peers.admit_with_resolver(
    peer,
    &datagram,
    Timestamp::from_micros(elapsed_micros),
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

        // Populate this cache outside the receive loop. The resolver is
        // synchronous and must remain bounded.
        let Some(passphrase) = cached_tenant_passphrase(user) else {
            return AdmissionResolution::Defer;
        };

        let encryption = ListenerEncryptionConfig::new(
            passphrase,
            KeyLength::Aes128,
        )
        .expect("credential cache contains validated SRT passphrases");

        AdmissionResolution::Configure(ListenerPeerPolicy {
            encryption: PolicyOverride::Set(Some(encryption)),
            ..ListenerPeerPolicy::default()
        })
    },
);
```

`ListenerPeerPolicy` can override encryption, latency, bandwidth, flow control,
and GROUP metadata. Every field defaults to `PolicyOverride::Inherit`, which
retains the prepared listener value. `PolicyOverride::Set(None)` deliberately
disables an inherited optional value; it is not the same as `Inherit`.

Policy can be assembled in independent layers. Apply lower-priority defaults
first and higher-priority decisions last:

```rust
let mut policy = service_policy;
policy.overlay(tenant_policy);
policy.overlay(resource_policy);
AdmissionResolution::Configure(policy)
```

Only `Set` values replace an earlier layer, so a component that does not own a
setting cannot accidentally reset it. Validation and application happen before
protocol input. Invalid typed policy fails closed with an internal-error
rejection and increments `policy_errors`.

## Resolver outcomes

| Result | Effect |
|---|---|
| `Accept` | Process CONCLUSION with the prepared listener policy unchanged. |
| `Configure(policy)` | Validate and atomically apply explicit per-peer overrides, then process CONCLUSION. |
| `Reject { reason }` | Queue a rejection response, mark the half-open peer terminal, and never establish it. A replay of the same CONCLUSION while its cookie is valid is a new attempt and meets policy again. |
| `Defer` | Retain the untouched half-open peer (created by this CONCLUSION) for a retransmitted CONCLUSION; do not extend its hard expiry, which runs from that first CONCLUSION. |

Continue draining `PeerTable::poll_outbound` after `Rejected` or a terminal KM
failure so the queued protocol response reaches the caller before the peer is
retired.

Use `Defer` only for a cache miss that another task is already resolving. It is
not an invitation to perform database or network I/O in the packet path. The
half-open capacity limit and timeout remain active, so repeated misses cannot
retain state forever.

`RejectionReason` exposes standard application meanings and
`RejectionReason::application(0..=999)` for the SRT user range 2000-2999.
Prefer coarse responses such as `UNAUTHORIZED` or `FORBIDDEN`; detailed
differences can disclose whether a tenant or resource exists. The raw
`AdmissionDecision` API remains available when an integration must preserve an
existing numeric wire contract. See Haivision's
[rejection-code registry](https://github.com/Haivision/srt/blob/fcae57145c000a9e7b72aa777adb8f85c2463242/docs/API/rejection-codes.md).

## Shared Owner listeners

An Owner that drives a listener socket accepts the same resolver contract, so
an application does not have to abandon the Owner dataplane to keep
per-StreamID policy:

```rust
let resolver = ListenerAdmissionResolver::new(|request: &AdmissionRequest| {
    // Read an already-populated cache; never perform I/O here.
    AdmissionResolution::Accept
});
owner.listen_with_resolver(&listener_config, resolver)?;
```

`Owner::listen(config)` is unchanged and applies no application policy.
`listen_with_resolver` exists on the Compio, Mio and Tokio Owners
(`tokio::Facade::spawn_with_resolver` for the facade) and is transactional
exactly like `listen`.

- **Timing.** The resolver runs after cookie verification and before CONCLUSION,
  on the packet-owner thread, through `PeerTable::admit_with_resolver`. Owners
  add no second admission engine; Configure, Reject, Defer, telemetry and the
  half-open TTL are the table's own. A Deferred peer keeps the hard half-open
  expiry its first CONCLUSION set. A CONCLUSION repeated after the peer
  connected (its response was lost) is answered from the established
  connection without running the resolver again: its policy window has
  closed.
- **Never on the data path.** It does not run for DATA, ACK, NAK, retransmits
  or timers. Its cost is per admitted handshake, not per packet.
- **Bounded and cache-backed.** The callback is synchronous and bounded. It is
  stored once per listener (an `Arc`), so storage is O(listeners), not
  O(peers). `Debug` prints nothing about captured state.
- **One path for every Compio receive mode.** RawReadiness and
  ManagedMultishot both call one helper, so changing the receive mode never
  changes who is authorized or which crypto, latency or group policy applies.

### Caller group id and receiving group id

A bonded caller's GROUP request identifies the **caller** group. It alone
decides inbound grouping: the same caller group id with a compatible StreamID is
one logical inbound bonded peer. The **receiving** group id is a different
identity that the listener returns in its GROUP response, chosen by the
resolver with `ListenerPeerPolicy { group: Set(Some(GroupConfig::new(id, mode))) }`.

- The receiving group id is application-owned. Use one id for every leg and
  every endpoint that belongs to one logical receiver; use different ids for
  independent receivers. The Owner never generates one.
- A caller pins the first responder's id and treats a different one as a group
  collision (libsrt: `SRT_REJ_GROUP`; srt-rs: `CallerGroupFault`). Address,
  hostname, port and socket id never define a bond.
- A bonded caller refuses a response that carries no GROUP extension at all
  (libsrt: `SRT_REJ_GROUP`; srt-rs: the leg's handshake fails and it never
  becomes active), so a listener that accepts bonded callers must set a
  receiving group.
- Direct callers, which send no GROUP request, never receive a GROUP response,
  whatever the policy carries. They need no receiving-group identity.
- The receiving group id is independent of delivery mode; Broadcast and Backup
  behave alike.

A bonded CONCLUSION the listener cannot join is refused with libsrt's reason
(`CUDT::interpretGroup`): `SRT_REJ_GROUP` (wire 1015) when bonded inputs are
not accepted, the group type is one this stack cannot run, sync on message
numbers (`GFLAG_SYNCONMSG`) is requested, or the leg conflicts with the
group's mode or an existing member; `SRT_REJ_ROGUE` (1004) when the group ID
lacks `SRTGROUP_MASK`.

Inbound groups have the same `srt_proto::MAX_GROUP_MEMBERS` (64) member limit
as outbound groups (libsrt has none). A valid-cookie CONCLUSION that would
exceed it receives `SRT_REJ_RESOURCE` (1003) before establishment, rather than
succeeding and failing during adoption. Concurrent half-open handshakes do not
reserve slots: their CONCLUSIONs are serialized against the current membership.
Established legs
awaiting relocation do reserve their fallback capacity; relocation adoption
rechecks the destination before taking ownership. Broken members retain their
slots and receive-reservation ownership until group retirement, so replacement
churn cannot bypass the limit. A destination that refuses a relocated leg
returns its ownership through the existing failed-relocation path, as with
other destination capacity limits.

## Reuseport and worker ownership

For a single acceptor or shared listener loop, call `admit_with_resolver`
directly. For several `SO_REUSEPORT` acceptors, call
`admit_and_forward_with_resolver`.

The latter first routes a rehashed CONCLUSION back to the acceptor that issued
its cookie, after verifying it: every acceptor of a process shares the cookie
key, so a CONCLUSION that fails verification is dropped where it arrived and
never forwarded. Only the issuing acceptor invokes the resolver. Credentials
and resolved policy therefore stay local instead of crossing worker channels.
A forwarded worker must run the same resolver when it handles the forwarded
`WorkerMessage::Handshake`.

## Telemetry contract

Export `IngressTelemetry::snapshot()` from the same shared counter instance
passed to admission. The snapshot uses independent relaxed atomic loads: each
field is a safe cumulative counter, but the full snapshot is not a
cross-counter transaction.

| Counter | Operational meaning |
|---|---|
| `policy_requests` | Verified-cookie CONCLUSION attempts presented to policy, including retransmissions to a peer that is not yet established (a `Defer`red one). A repeat to an established peer is answered from its stored response and never reaches policy. |
| `policy_configurations` | Typed per-peer configurations successfully applied. Plain `Accept` is not included. |
| `policy_deferred` | Attempts retained without feeding CONCLUSION or refreshing expiry. |
| `policy_rejections` | Application policy rejections. |
| `policy_errors` | Invalid/out-of-state policy produced by the application; sustained nonzero values indicate a configuration bug. |
| `credential_failures` | KM failed after policy selected a credential, or encryption negotiation otherwise failed closed. |
| `key_derivation_drops` | Encrypted CONCLUSIONs dropped, before policy and protocol work, because the table's key-derivation budget (`max_key_derivations_per_second`) was spent. The caller retransmits. Sustained nonzero values with rising `credential_failures` mean a source is cycling handshakes to burn PBKDF2 time. |
| `window_memory_rejections` | Peers rejected with `OVERLOAD` (1402) after policy accepted them, because their worst-case window memory did not fit what was left of `max_window_memory_bytes`. A rejection is final for that handshake; the caller connects again later. Sustained nonzero values mean the budget, or the windows policy grants, are too large for the established population. |
| `expired_half_open` | Incomplete peers (a CONCLUSION deferred, or not yet answered) removed after their hard inactivity bound. |
| `invalid_cookies` / `cookie_route_failures` | CONCLUSIONs whose cookie failed verification (forged, expired, or issued to another address or caller socket), and failed cross-worker delivery. |
| capacity-drop counters | Total, half-open, established, and per-source limits shedding load (checked at a verified CONCLUSION), and INDUCTION answers beyond the 4096-answer queue. |

These are attempt counters, not unique-connection counters. Export rates or
deltas rather than attaching an unbounded StreamID label. Never put StreamID,
passphrases, or parsed access-control fields into logs or metric labels unless
the application has explicitly sanitized and bounded them.

Use `report()` only for a uniform human-readable shutdown line. Metrics and
control planes should consume `snapshot()` so field names and units remain
stable.

## Escape hatches and composition boundary

Choose the narrowest surface that fits:

| Need | API |
|---|---|
| Listener-wide validated defaults | `ListenerConfig` / `SessionConfig` / `AdmissionConfig` |
| Per-peer typed policy | `admit_with_resolver` + `ListenerPeerPolicy` |
| Existing raw rejection callback | `admit_with_authorizer` |
| Protocol control not modeled in typed policy | `admit_with_connection_hook` |
| Fully custom listener loop | prepared sockets + public `PeerTable` methods |
| Fully custom sans-I/O integration | `SrtConnection` guarded listener setters |

`admit_with_connection_hook` receives both `&AdmissionRequest` and
`&mut SrtConnection` in the same post-cookie, pre-CONCLUSION window. The
connection reference cannot escape the closure, and guarded setters reject use
after the listener leaves `Listening`. The hook may combine raw setters with a
typed `AdmissionResolution`; it must not feed the datagram itself, retain the
connection reference, or perform unbounded work.

At the protocol layer, `set_listener_encryption`, `set_listener_latency`,
`set_listener_bandwidth` (or `set_listener_bandwidth_options` for
input-relative pacing), `set_listener_flow_control`,
`set_listener_group_extension`, and the combined `set_listener_policy` are the
supported raw controls. Applications are not forced through the facade, but
the facade remains the safer default because it validates typed units,
composes overlays, accounts telemetry, and preserves admission ordering.
`set_listener_group_extension` and `set_group_extension` refuse a GROUP that
libsrt would refuse (an ID without `SRTGROUP_MASK`, or a type other than
undefined, broadcast or backup).

## Security checklist

- Keep resolver work local, cached, deterministic, and bounded.
- Validate cache entries before they enter the packet path; SRT passphrases
  must be 10-79 bytes for interoperability.
- Keep total, half-open, established, per-source, key-derivation, and
  socket-memory limits enabled. Each encrypted CONCLUSION from a half-open
  peer costs one PBKDF2 derivation (about 0.2 ms for AES-128 and 0.4 ms for
  AES-192/256) on the owner thread. `max_key_derivations_per_second` (default
  128, burst the same) caps that at about 5% of one owner thread, and
  `max_key_derivations_per_source_per_second` (default 8) holds one source
  to its share first, so a source cycling handshakes cannot lock other
  sources out. Under a flood from many sources it sheds admission, not
  established media; raise the table rate if a mass reconnect of encrypted
  callers must finish faster. The budget is per table, like the window-memory
  budget: `ReusePortSingle` prepares one table and `PerPort` one per port, while
  `ReusePortMulti` and `SharedPool` prepare one per member, and a deployment with
  K listener processes multiplies the aggregate PBKDF2 allowance by K. No
  process- or host-global limiter exists. Exhaustion drops the CONCLUSION before
  policy runs and sends no rejection, so the caller retransmits;
  `key_derivation_drops` counts table and source refusals without separating
  them. Per-source state lives only while a source's share refills and
  expires through a heap, at most two sources per derivation, so the limiter
  itself never scans its sources. The budget covers key derivation only:
  decoding, routing, INDUCTION handling and unencrypted CONCLUSION policy
  work are limited per visit by the owner service budget, not by this rate.
  Callers derive a KEK once per connect attempt through
  `CryptoContext::new_sender` and caller tables have no derivation bucket, so a listener that keeps rejecting bounds that work only by the
  application's reconnect cadence.
- Set `max_window_memory_bytes` to bound the payload one table can buffer.
  Each established peer reserves its worst case, `(flow window + receive
  window) × 1,484` bytes at the windows policy chose (about 24 MB at the
  default 8,192-packet windows). Logical retirement keeps this reservation
  charged until bounded physical payload reclamation completes. It does not
  include metadata, application queues, transport pools or kernel socket memory.
  Off by default; the static per-peer window limits still apply. The budget is per
  table, so per member of a reuseport layout: a member checks its own budget
  when it adopts a relocated leg, and refusing one ends a session the peer
  already saw connect. Give every member of a layout the same budget.
- Per-source limits (`max_peers_per_ip` and the key-derivation share) charge
  an IPv4 address, or an IPv6 /64, since one host routinely holds a whole /64;
  an IPv4-mapped address from a dual-stack socket counts as its IPv4 address.
  Callers behind one NAT address, or in one IPv6 /64, share a source: at the
  default share, 50 encrypted callers reconnecting together take about 6 s,
  within the 10 s half-open timeout. Raise the per-source share where many
  legitimate callers sit behind one address. Callers reaching the listener
  through NAT64 share the translator's /64, and a 6to4 site gets one source
  per /64 it uses; raise the share or `max_peers_per_ip` for such
  deployments.
- Treat `Defer` volume and half-open expiry as abuse signals.
- Use unique tenant credentials, but do not treat them as general identity.
- Put an authenticated protocol inside SRT when integrity or endpoint identity
  matters; SRT's AES-CTR payload encryption is malleable.
- Avoid tenant-enumerating rejection details and timing differences.
- Do not log secret-bearing configuration or unsanitized StreamID claims.

The workspace-wide threat model and disclosure process are in
[`SECURITY.md`](../SECURITY.md). Haivision's StreamID conventions and access
control model are described in its pinned
[access-control guide](https://github.com/Haivision/srt/blob/fcae57145c000a9e7b72aa777adb8f85c2463242/docs/features/access-control.md).
