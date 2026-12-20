# Live Interop Validation vs libsrt (srt-live-transmit / srt-file-transmit)

Real-socket cross-validation of this workspace's protocol core against the
reference implementation, run 2026-08-25. libsrt built from source at
`master` (1.5.6, encryption enabled); Rust side driven through
`srt_proto` with a purpose-built listener/caller (`/tmp/srt-interop/rxbin`)
plus `srt-bench` for sustained-rate runs.

Test payload: 5,000,000 random bytes (`md5 ac4f9de38cec18157125f66d5b5455f4`),
chunked by srt-live-transmit at 1316 B (3,800 packets).

## Results

| # | Direction | Mode | Crypto | Loss | Result |
|---|---|---|---|---|---|
| A | libsrt → Rust | live (LiveCC) | plain | 0 % | **PASS** — md5 identical, 3800/3800 packets |
| B | Rust → libsrt | live, bench sender @8 Mbps | plain | 0 % | **PASS** — 4546 pkts sent, received stream byte-pattern exact (all `0x42`) |
| C | libsrt → Rust | live | AES-128, shared passphrase | 0 % | **PASS** — md5 identical after decryption |
| D | Rust → libsrt | live | AES-128 | 0 % | **PASS** — decrypted content pattern-exact on libsrt side |
| E | libsrt → Rust | live | AES-256 | 0 % | **PASS** — md5 identical |
| F | libsrt → Rust | live | plain | 2 % | **PASS** — full ARQ recovery, md5 identical (deployment-guide "good network" tier) |
| G | libsrt → Rust | live | plain | 5 % | **PASS** — md5 identical at latency=500 ms |
| H | Wrong passphrase, both caller/listener directions | — | AES-128 mismatched | 0 % | **PASS** — each listener rejects BADSECRET before application data; the Rust caller surfaces libsrt's reason 10 and the libsrt caller decodes the Rust KMRSP as `BADSECRET`. Positive controls with the right passphrase connect. |
| I | StreamID propagation and authorization | live | — | 0 % | **PASS** — StreamID completes the real-libsrt handshake; a real libsrt caller is also accepted and rejected by the Rust listener's policy. Stock `srt-live-transmit` does not expose an allow-list policy. |

### Partial recovery under extreme loss (expected behavior)

At **15 % random loss / latency=1500 ms**, delivery was 3541/3800 packets
(93 %); the missing ~7 % were dropped as too-late on the receiver and matched
by sender-side drops. This is TLPKTDROP operating as specified (draft §4.6):
packets whose retransmission cannot beat the play deadline are sacrificed to
hold latency constant. Not a defect; at that loss rate the deployment guide's
own table demands latency ≥ RTT×8–13 plus high bandwidth overhead, which a
lossy single-socket proxy at ~0.9 Mbps input cannot provide.

## Tooling notes (for reproduction)

- `srt-live-transmit` treats an input URI with a host as **caller** mode;
  listener mode needs explicit `?mode=listener` (`SrtInterpretMode`,
  `apps/socketoptions.cpp:30`).
- Its FILE-source epoll fails on `<` pipe stdin in this environment ("Failed
  to add FILE source to poll") — feed via `udp://` source or a regular file.
- `srt-file-transmit` defaults to FileCC; against this live-only core it must
  be given `transtype=live`… but then its `sendfile2` API trips libsrt's own
  "LiveCC: invalid API use" guard. Use `srt-live-transmit` for interop with a
  live-mode peer.
- AEAD-enabled `srt-live-transmit` takes `cryptomode=2` (an integer
  `SRTO_CRYPTOMODE`), not `cryptomode=aes-gcm`. Distro builds without the preview
  feature skip these tests; that is not a passing GCM interop result.
  libsrt selects its legacy AEAD nonce and AAD layout for a peer advertising
  SRT 1.5.3 or older. Our GCM uses the 1.5.4+ layout, so connections advertise
  1.5.4 (`gcm_caller_advertises_the_modern_aead_wire_version`). Peers that
  only implement the legacy 1.5.2-1.5.3 AEAD layout remain unsupported.
- Handshake packet from the crafted-python probe must be the full 64-byte
  frame (16 header + 48 CIF incl. 16-byte peer IP).

## Interpretation

- Both handshake directions, KMREQ/KMRSP key exchange, AES-128/256 CTR
  payload encryption/decryption, ACK/NAK recovery under real loss, TSBPD
  delivery ordering, TLPKTDROP bounds, reject-reason propagation, StreamID
  propagation/authorization, and broadcast bonding behave correctly against
  the reference implementation. StreamID authorization remains an application
  policy; the interop suite supplies the policy-bearing Rust listener harness.
- The historical compliance findings mentioned in the original manual notes
  (latency negotiation, induction validation, and pacing) are fixed; see
  [`VENDOR.md`](../crates/srt-protocol/VENDOR.md#protocol-compliance-remediation)
  for their regression evidence. The matching defaults used here are therefore
  a baseline rather than a limitation.
- Between interop runs, srt-rs-to-srt-rs fixtures are held to the same
  libsrt 1.5.7 wire rules by the strict wire checker
  (`srt_proto::test_support::wire_checker`; see the srt-proto README,
  "Testing"). It checks every emitted datagram, so an emitter regression
  that srt-rs's own receiver tolerates fails the unit and integration tests
  instead of waiting for this suite.

## Automation plan: capture these tests in `crates/srt-bench/tests/libsrt_interop.rs`

The manual session above now maps onto a repeatable baseline in the interop
suite. It keeps skip-if-absent gating via `command_available` for developer
machines, while CI installs `srt-tools` and runs the suite in its dedicated
`libsrt-interop` job.

Implemented and verified against the installed libsrt 1.5.3 package:

- libsrt live caller → Rust listener: plain, AES-128, AES-256, byte exact.
- Rust live caller → libsrt listener: plain, AES-128, and AES-256, byte exact.
- libsrt file caller → Rust listener: retained as a separate FileCC wire
  check. Debian sid's libsrt 1.5.6 can return non-zero after printing `File
  sent` and `Buffers flushed` when this bounded test listener closes; the test
  therefore requires byte-exact received data and those completion markers
  before accepting that version-specific exit status.
- The live caller uses a loopback UDP source rather than `file://con`:
  `srt-live-transmit` cannot reliably poll piped stdin in this environment.
  Each child has an explicit timeout plus a bounded reaping path.

### Coverage gap: manual session vs. current file

| Manual test | In file today | Captured as |
|---|---|---|
| A. libsrt→Rust plain live (byte-exact) | ✔ `libsrt_live_transmit_caller_sends_udp_to_rust_listener` | automated |
| B. Rust caller → libsrt listener | ✔ `rust_live_caller_sends_stream_to_libsrt_listener` | automated |
| C/D. AES-128 both directions | ✔ two live tests | automated |
| E. AES-256 both directions | ✔ two live tests | automated |
| F/G. ARQ recovery under 5 % loss | ✔ `libsrt_caller_recovers_payload_under_5pct_loss` and `rust_caller_recovers_payload_under_5pct_loss` | automated in normal CI, both directions |
| J. KM refresh | ✔ `rust_live_caller_refreshes_key_with_libsrt_listener` and `libsrt_live_caller_refreshes_key_with_rust_listener` | automated in both directions; each crosses a real new-SEK boundary without a 2²⁵-packet transfer |
| H. Wrong-passphrase rejection + reason propagation | ✔ `rust_live_caller_wrong_passphrase_is_rejected_by_libsrt_listener` and `libsrt_live_caller_wrong_passphrase_is_rejected_by_rust_listener` | automated in both directions (matching-passphrase AES-128 tests are the positive controls) |
| I. StreamID propagation and authorization | ✔ propagation plus `libsrt_caller_obeys_rust_stream_id_policy` | automated; real libsrt caller is both accepted and rejected by the Rust listener policy |
| K. Broadcast bonding | ✔ `libsrt_broadcast_group_interoperates_with_rust_listener` and `rust_broadcast_group_interoperates_with_libsrt_listener` | automated in the bonding-enabled Debian sid image; both group-caller directions establish two physical legs and deliver one logical payload |
| K2. Bonding topology (one receiving group) | ✔ `libsrt_group_to_independent_receivers_is_rejected_with_a_group_collision`, `libsrt_group_to_one_receiver_with_two_endpoints_forms_one_group`, `compio_owner_bond_to_one_libsrt_receiver_with_two_endpoints_passes`, `compio_owner_bond_to_independent_libsrt_receivers_reports_a_peer_group_collision` | a bonded caller group has exactly ONE remote receiving group. libsrt pins the first responder's mirror-group ID and rejects a later leg naming another with `SRT_REJ_GROUP`; distinct addresses/ports of one receiver process are valid legs, two independent receivers are not. srt-rs enforces the same identity (`SrtGroup::peer_group_id`, `PeerGroupCollision`, `CallerGroupFault`) |
| L. INPUTBW/OHEADBW | ✔ `rust_input_bandwidth_caller_sends_stream_to_libsrt_listener` and `libsrt_input_bandwidth_caller_sends_stream_to_rust_listener` | automated byte-exact live delivery in both directions; the exact source-rate plus overhead pacing calculation is unit-tested |

### Helper status

1. `send_to_libsrt_listener` is the mirror-image helper: it starts a real
   `srt-live-transmit` listener and drives a Rust caller through
   `srt_bench::driver`. Independent caller/listener encryption options make
   the wrong-passphrase assertion possible; the caller also accepts a
   StreamID.
2. `lossy_udp_proxy_thread` is a std-only, fixed-forward A→B and learned-return
   B→A proxy. It deterministically drops every twentieth DATA packet while
   preserving control traffic, so handshake and NAK behavior stay observable.
3. The loss cases use several 1 KB packets and a trailing marker after the
   last intentionally dropped packet, so that final loss is observable as a
   NAK rather than an ambiguous end-of-stream gap.
4. Binary discovery stays `command_available` on PATH — no build-directory
   probing.
5. `libsrt_bonded_multiport_listener.c` is the one-receiver/two-endpoint
   control: a single libsrt process listening on two UDP ports and accepting
   them as one bond (`srt_accept_bond`), which is how bonding spans network
   paths. Keep it: it stops a future change from equating
   "different endpoint" with "different receiver". `libsrt_bonded_caller.c`
   takes an optional second `host port` pair and exits 3 when libsrt rejects a
   leg with `SRT_REJ_GROUP`; `libsrt_bonded_listener.c` takes an optional
   expected-member count (1 = an independent single-leg receiver). Both
   listener fixtures bind the port(s) they are given, the harness passes 0,
   and print `listening <port>...` once `srt_listen` succeeds; the harness
   starts the peer only after reading that line. A released port-0 socket
   plus a fixed startup sleep let a port-raced or slow listener miss the
   libsrt caller's 3-second connect window, which turned the expected
   `SRT_REJ_GROUP` (exit 3) into a plain connect failure (exit 1).
   `libsrt_bonded_caller.c` and `libsrt_bonded_listener.c` are intentionally
   small C fixtures over libsrt's public group API. `srt-live-transmit` exposes `groupconnect`, but its
   single-client listener closes its accept socket after the first connection,
   so it cannot serve as the independent two-leg group peer this test needs.
   Its group-aware listener accepts the mirror group once, after which libsrt
   attaches later physical legs in the background and the fixture reads the
   logical stream with `srt_recvmsg2(group_id, ...)`. Its 15-second bounded
   delivery window accommodates that asynchronous attachment on loaded CI
   runners. The accepted group is switched to nonblocking receive before
   polling: libsrt's blocking group receive holds the group lock and would
   otherwise delay background attachment of the second leg. The fixture then
   confirms two mirror members before reading; the Rust caller primes once a
   leg is live and separately proves its two-leg broadcast selection.

### Loss-recovery gate

All follow existing conventions: skip-with-note when prereqs are missing,
byte-exact assertion style, driver-event context in assert messages.

| Test name | Asserts |
|---|---|
| `libsrt_caller_recovers_payload_under_5pct_loss` | proxy at 0.05, negotiated 500 ms latency, byte equality after recovery (F/G) |
| `rust_caller_recovers_payload_under_5pct_loss` | same proxy and latency in the inverse topology; trailing packet makes the final forced loss NAK-observable |

### Gating and runtime budget

- The completed negative-encryption and StreamID-propagation cases use the
  same auto-skip gating as the existing tests; each is bounded and the suite
  stays green on machines without libsrt on PATH.
- The loss test uses a deterministic every-twentieth-DATA-packet proxy and is
  part of the normal interop suite. Its bounded 15-second driver deadline
  makes a failed recovery diagnostic rather than an unbounded CI delay.
- The KM-refresh tests exercise both implementations as the refresher: Rust
  seeds its test-only counter immediately before the normal 2²⁵-packet
  boundary, while libsrt uses its documented tiny test cadence. Both send real
  encrypted packets through the peer without changing production timing.
- Distro `srt-tools` packages expose the group declarations but compile
  bonding out. The cached Debian sid image rebuilds the current sid source
  with `ENABLE_BONDING=ON`; its native image-validation workflow sets
  `SRT_REQUIRE_BONDING=1`, making the group test a required gate rather than
  a local-machine assumption.
- A bonded Rust caller becomes media-ready only after a bounded transport
  `drive` pass promotes completed handshakes into `active_legs`. The native
  listener independently waits for two *connected* mirror members, then uses
  the public `SRT_MSGCTRL` member-state array and an `SRT_LIVE_MAX_PLSIZE`
  receive buffer required by libsrt's live-mode API.
- FileCC remains out of scope (`transtype=file` congestion-control mismatch
  against this live-only core; see tooling notes above).

### Local bonding validation without containers

Docker is a CI implementation detail, not a developer prerequisite. The
shared test is always the same Cargo invocation:

```sh
cargo test -p srt-bench --test libsrt_interop \
  broadcast_group_interoperates
```

With ordinary distro `srt-tools`, that one scenario reports a skip: Ubuntu
and Debian sid ship the public group declarations but compile the feature out.
All other interop scenarios remain runnable with the usual `srt-tools`
installation.

To exercise the bonding scenario locally, install a bonding-enabled libsrt in
any user-writable prefix; no Docker daemon or root installation is required.
The only requirements are a C compiler, CMake, the TLS development package
used by libsrt, and libsrt built with `-DENABLE_BONDING=ON`. For example, from
an unpacked libsrt source tree:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DENABLE_BONDING=ON -DENABLE_TESTING=OFF -DUSE_ENCLIB=openssl-evp
cmake --build build
cmake --install build --prefix "$HOME/.local"

export PATH="$HOME/.local/bin:$PATH"
export CPATH="$HOME/.local/include${CPATH:+:$CPATH}"
export LIBRARY_PATH="$HOME/.local/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$HOME/.local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
SRT_REQUIRE_BONDING=1 cargo test -p srt-bench --test libsrt_interop \
  libsrt_broadcast_group_interoperates_with_rust_listener -- --exact
```

`SRT_REQUIRE_BONDING=1` turns the known capability skip into a failure. CI
uses that same switch in the cached sid image; developers opt into it only
when they have installed a capable library.

Native C fixtures try the canonical `-lsrt` before distro-specific library
names, so the include, link and runtime paths above select the same SDK even
when a distro `libsrt-gnutls` is also installed.

### Risks / decisions taken

1. **stdin-epoll flake**: this sandbox saw "Failed to add FILE source to
   poll" when piping stdin to `srt-live-transmit`. The implemented forward
   tests therefore use the `udp://`-source pattern proven in this session;
   do not reintroduce piped stdin for live sources.
2. **StreamID authorization**: `srt-live-transmit` accepts any StreamID; its
   `streamid=` URI option is not an allow-list. The interop suite therefore
   drives the public Rust `PeerTable` listener policy against a real libsrt
   caller, verifying both allowed delivery and `UNAUTHORIZED` rejection before
   `Connected`. The sample tool logs that rejection but exits zero, so the test
   asserts the wire diagnostic and listener state rather than its exit code.
3. **External-process scheduling**: Rust-owned endpoints bind `127.0.0.1:0`
   and retain that socket; black-box listeners retry only an immediate
   startup failure. Dynamic ports prevent cross-connection, but they do not
   make libsrt's process-global initialization and teardown independent. The
   interop binary therefore serializes only its real-libsrt cases; ordinary
   unit, property, and loom tests remain parallel.
4. **Robotweax 0.3.2 as a second reference**: the same suite runs against
   Robotweax's `srt-live-transmit` build (version-bound to Haivision 1.5.7
   sources) by putting it first on `PATH`. Right after connecting, Robotweax
   announces its transmit key again under the *same* key index with a new
   salt and SEK (a directional re-key). libsrt 1.5.7 installs such a KMREQ
   (`haicrypt/hcrypt_ctx_rx.c` replaces the key under its selector and
   re-derives the KEK for a new salt). srt-rs used to accept only the next
   key generation and refused it, so Robotweax never began sending DATA:
   its AES-128, AES-256, GCM, and key-refresh callers failed (14/18 passed).
   srt-rs now follows libsrt here, keeps separate transmit and receive
   keys, and installs both-key (KK = 3) refresh announcements; the suite
   passes 18/18 against both Haivision 1.5.7 and Robotweax 0.3.2. Hardening
   kept beyond libsrt: a reflected local transmit key, a known key under
   another selector or salt, one of the last four replaced receive keys,
   and one SEK under both selectors are refused, and fresh-salt KEK
   derivations are bounded per connection (two at once, then one per
   second). The key-refresh test now drives 40 packets through a recording
   proxy and asserts a KK = 3 KMREQ, an exact-body KMRSP for every KMREQ,
   and DATA under both selectors; the earlier 4-packet version never
   reached libsrt's pre-announce threshold, so no refresh occurred.

The automated suite is the reproducible form of the manual results. On a
developer machine without the optional tools and development library, the
corresponding scenarios skip; the CI image explicitly requires bonding.

## Robotweax v0.3.7 live rerun

The same selected matrix passed **18/18**, with no skips, on Linux x86-64.
The Rust revision was `34a09ae9e1d30e43fce97bb419648cfb6f382850`.
The peer was [Robotweax v0.3.7](https://github.com/Robotweax/transport/releases/tag/v0.3.7),
commit `9b5d629dd3da6e08508aa8f2cbe460c5e1fc1e69`, built with OpenSSL 3.5.5
and `ENABLE_AEAD_API_PREVIEW=ON`.

Build the CLI using the [tagged Robotweax recipe](https://github.com/Robotweax/transport/blob/v0.3.7/docs/srt-live-transmit.md)
against that SDK and its pinned Haivision 1.5.7 CLI source. Put the resulting
binary first on `PATH` as `srt-live-transmit` and its SDK library directory
first on `LD_LIBRARY_PATH`. This run checked that `ldd` resolved `libsrt.so.0.3`
from the tagged build and that the executable exposed `cryptomode`.

```sh
cargo test --locked -p srt-bench --test libsrt_interop -- \
  --test-threads=1 --nocapture live_ _gcm_ _5pct_loss compio_owner_direct
```

Coverage includes bidirectional Live caller/listener transfer (including
AES-CTR, AES-GCM, key refresh and 5% loss), negative passphrase checks,
TSBPD sequence order, and the direct Compio Owner caller. This does not
qualify late packets across retired key generations or the release's
optional profiles. See the [release-by-release applicability review](differential-audit-robotweax.md#release-review-v033v037).

The receive-key, pending-handshake, per-leg ACK and Backup replay fixes
passed the same direct matrix 18/18 against both Robotweax v0.3.7 and
Haivision 1.5.7. The bonding selection ran with `SRT_REQUIRE_BONDING=1`:

```sh
cargo test --locked -p srt-bench --test libsrt_interop -- --test-threads=1 \
  broadcast_group_interoperates broadcast_bond_interoperates \
  libsrt_group_to compio_owner_bond_to libsrt_bonded_caller_
```

Haivision and Robotweax both pass 10/10. The two cases with one receiver
reached through two endpoints use the `libsrt_bonded_multiport_listener`
fixture, which accepts with `srt_accept_bond` over both listening sockets.
Robotweax scopes a mirror group to one listener unless `srt_accept_bond` puts
the listeners in one domain. Each unbonded listener therefore acts as an
independent receiver: the second leg is answered by another mirror, so the
caller rejects it with `SRT_REJ_GROUP`. libsrt 1.5.7 joins the existing
mirror from either listener, so the fixture's earlier per-socket
`srt_accept` passed only against Haivision.

## Robotweax v0.5.2 live matrix

Use [Robotweax Transport v0.5.2](https://github.com/Robotweax/transport/releases/tag/v0.5.2)
at `0b8b60e12790be13a0065166e0e1c3eb26e15a38`, with OpenSSL, shared libraries
and AEAD preview enabled. Build and install its SDK, then build its
[tagged CLI recipe](https://github.com/Robotweax/transport/blob/v0.5.2/docs/srt-live-transmit.md)
against that SDK and the pinned Haivision CLI source, not Haivision's library.
Put the resulting CLI on `PATH` as `srt-live-transmit`. Set `sdk_lib` to the
Robotweax SDK library directory, which contains `pkgconfig/robotweax-srt.pc`.

```sh
export LD_LIBRARY_PATH="$sdk_lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PKG_CONFIG_PATH="$sdk_lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export SRT_INTEROP_PKG_CONFIG=robotweax-srt
export SRT_REQUIRE_INTEROP=1 SRT_REQUIRE_BONDING=1 SRT_REQUIRE_GCM=1
ldd "$(command -v srt-live-transmit)" | grep -F "$sdk_lib/librobotweax-srt.so.0.5"
cargo test --locked -p srt-bench --test libsrt_matrix -- \
  --test-threads=1 --nocapture \
  mandatory_caller_listener_wire_state_stats_teardown mandatory_encryption_passphrase_fail_closed \
  mandatory_shutdown_and_reconnect_both_directions extended_gcm_ extended_tsbpd_ \
  extended_tlpktdrop_ extended_loss_ extended_timestamp_wrap_ \
  extended_broadcast_group_ extended_backup_group_ extended_encrypted_listener_sender_startup_
```

The selected C fixtures link against the Robotweax SDK; the test does not fall
back to Haivision if SDK selection fails. Keep the system pkg-config search
directories available for the SDK's OpenSSL dependency. The CLI has no File or bonding
frontend: the C fixtures cover bonding separately and the selection excludes
the cell that requires `srt-file-transmit`. Run the same selection with the
Haivision v1.5.7 tools and `SRT_INTEROP_PKG_CONFIG=srt` against its isolated
SDK for comparison. The live cases check idle Backup replay after either a
forward-only or two-way path outage and encrypted listener startup at 200 ms
simulated RTT with a deterministically dropped DATA datagram. They do not enable proprietary
extensions. Repeated timestamp wraps are tested with a synthetic clock in the
receiver differential below, not by running a live session for hours.

## Deterministic receiver differential

`crates/srt-libsrt-diff` drives `ReceiverBuffer` and libsrt 1.5.7's real
`CRcvBuffer`, `CTsbpdTime`, `CRcvLossList` and `CUnitQueue` with identical
packet and synthetic-time streams. The C++ shim mirrors only the surrounding
`CUDT` loss recording, live ACK-position calculation and head-gap TLPKTDROP
service (`core.cpp:10738-10972,11200-11214,8318-8336,5669-5703,5856-5878`).
No sockets, worker threads, sleeps or real-clock stream reads are used.

The same crate and command also run sender-buffer and HSv4/HSv5 handshake
differentials against the same pinned checkout. The native build compiles
`buffer_rcv.cpp`, `buffer_snd.cpp`, `buffer_tools.cpp`, `handshake.cpp`,
`core.cpp` (linker section GC keeps the handshake extension extractor; the
socket/control paths are unreachable), `tsbpd_time.cpp`, `list.cpp`,
`queue.cpp`, `packet.cpp`, `common.cpp`, `strerror_defs.cpp`, `sync.cpp` and
`sync_cxx11.cpp`, plus the three C++ shims. `core.cpp`'s `SrtExtractHandshakeExtensions`
is exported at global namespace in 1.5.7 despite its header declaration inside
`namespace srt`; `handshake_shim.cpp` binds that actual symbol.

Obtain the pinned [libsrt source](https://github.com/Haivision/srt/tree/899348d8318eb9a3c5a5b6ec43c4a1114288773a),
then run from the repository root:

```sh
git clone https://github.com/Haivision/srt.git /tmp/libsrt-oracle
git -C /tmp/libsrt-oracle checkout 899348d8318eb9a3c5a5b6ec43c4a1114288773a
LIBSRT_SRC=/tmp/libsrt-oracle SRT_DIFF_REQUIRE_ORACLE=1 PROPTEST_CASES=10000 \
  cargo test --locked --manifest-path crates/srt-libsrt-diff/Cargo.toml
```

A C++17 compiler is required. The build compiles the oracle source closure
with function/data sections and linker garbage collection; it does
not download sources. Ordinary workspace builds exclude this package and
remain native-dependency-free. Without `LIBSRT_SRC`, local differential
tests explicitly report a skip; `SRT_DIFF_REQUIRE_ORACLE=1` turns that into
a failure. CI sets both variables and checks out the exact revision above.
Header changes in the source tree invalidate the native build too.

The equality profile is live TSBPD with SOLO messages, no drift correction,
and an application backlog held in the receiver rather than a separate
delivery queue. Compare after every action:

- exact delivered sequence, message number, bytes and absolute play time;
- readiness at the same synthetic microsecond;
- cumulative DATA ACK position and canonical circular loss/drop ranges.

libsrt reserves one ring slot, so its physical ring is `W+1` for Rust's
usable window `W`. Duplicate and belated admissions are both "old".
Advertised free space is not equated: the implementations account
acknowledged-but-unread data differently. libsrt's empty-buffer
out-of-window disconnect ends a scenario explicitly; it is not counted as
continued delivery agreement. No payload or deadline mismatch is ignored.
Peer DROPREQ policy, fragmented-message assembly, ACKACK-driven drift and
socket-level negotiation are outside this buffer profile; their existing
protocol/property/live-interop tests remain necessary.

Calibration covers non-monotone timestamps, missing and recovered heads,
conflicting duplicates, window boundaries, DATA-sequence wrap and timestamp
wrap. A self-test deliberately omits the C++ TLPKTDROP service and requires
disagreement. Random streams include loss, replay, jitter, reads and deadline
boundaries; a final bounded service/read tail checks eventual delivery.
The separate CI job runs 10,000 cases and a 1,000-case native ASan/UBSan
pass. Unknown divergences fail and shrink to a replayable action stream.

The first finding was premature loss expiry behind an unread packet:
`drop_too_late` could ACK beyond a recoverable loss when the successor was
due but an earlier packet was not yet read. libsrt expires only a gap at
the buffer head (`buffer_rcv.cpp:677-692`). The receiver now does the same;
connection service alternates delivery and expiry within the existing
visit budgets. `unread_head_keeps_a_later_loss_recoverable` pins this
independently against libsrt.

### Sender differential

`srt-libsrt-diff` drives `srt_proto::sender::SenderBuffer` against libsrt's
real `CSndBuffer` and `CSndLossList` from the pinned source (`buffer_snd.cpp`,
`buffer_tools.cpp`, `list.cpp`, `packet.cpp`), with a C++ shim and Rust model
mirroring only the sender-buffer `CUDT` anchors: `sendmsg2` fragmentation /
message-number / source-time admission, `updateSndLossListOnACK` and
`processCtrlAck` Full/Lite flow-window updates with the virtual physical
base, `processCtrlLossReport` incremental range validation/commit,
original `packUniqueData` read, NAK retransmission pop/rexmit flag, and
`sndDropTooLate` TLPKTDROP expiration. Synthetic timestamps drive both sides;
no sockets, worker threads, real-clock scheduling, crypto, pacing timer or RTO
timer state machine is exercised.

Calibration tests cover ordered fragmentation, sequence wrap, message and
position fields, Lite/Full cumulative ACK credit, stale ACKs and NAKs, exact
NAK retransmit payload/flag/timestamp, TLPKTDROP threshold alignment, and
loss-report rejection beyond the newest sent sequence. TLPKTDROP is modeled as
three separate actions matching the connection's real interleaving:
`Expire` runs the expiry scan and marks tombstones, `DropReqSubmitted` marks
the returned DROPREQ ranges as crossing the transport, and `RetireDrops`
applies the fake-ACK credit/retirement (an ACK may arrive between any of
them). `CSndBuffer`'s dropped blocks are removed at `Expire`; the split shim
and srt-rs retain tombstones logically and defer the fake window/base update
until retire or peer-ACK accounting, so all-step snapshots compare this
split-model state rather than raw libsrt's immediate fake-ACK state while
tombstones are still pending. `packets_in_buffer` includes retained tombstones
and an ACK retires/credits retained tombstones it crosses before subtracting
live progress. Like `sndDropTooLate`'s immediate virtual `m_iSndLastAck`
advance, `oldest_unacked + pending tombstones` is the physical front for ACK
staleness: an ACK below it (a partial tombstone prefix or the pre-drop base)
does not retire tombstones, debit Lite credit or replace a Full/Small
advertisement. Deterministic tests
`pending_tombstone_lite_ack_below_physical_front_is_ignored` and
`pending_tombstone_full_ack_at_pre_drop_base_is_ignored` pin those gates;
`ack_before_dropreq_submission_credits_tombstones_retired_by_ack` pins the
current-ACK credit path. Random streams compare every step's
push/retransmit/drop observations and sender snapshots (`oldest_unacked`,
`next_seq`, buffer/loss counts, `remaining_window`, `total_lost`,
`total_retransmits`, `total_dropped`, `total_dropped_bytes`). All random
profiles, including TLPKTDROP-enabled ones, include mixed Push, Ack (Lite and
Full), Nak, RetransmitAll, Advance, Expire, DropReqSubmitted and RetireDrops;
the relative flow-window model keeps TLPKTDROP fake-ACK credit and cumulative
ACK progress consistent with libsrt after every modeled step.

The sender oracle also returns libsrt `processCtrlLossReport`'s DROPREQ ranges
for NAK portions below the retained/acknowledged base. A complete dropped
message range agrees (`nak_into_fragmented_tombstone_full_range_matches_libsrt`);
a NAK naming only a subrange of a fragmented tombstoned message is an explicit
divergence (`nak_subrange_of_fragmented_tombstone_is_an_explicit_divergence`):
libsrt answers with the reported subrange, while srt-rs names the whole
tombstone message range. The shim mirrors libsrt's incremental loss-report
commit: valid ranges before an invalid tail stay inserted and can retransmit,
and valid prefix tombstone ranges emit DROPREQ ranges exposed by
`NakOutcome::Rejected { dropped }`. srt-rs intentionally validates all-or-none
and rejects with an empty `dropped` list; the prefix loss/DROPREQ behavior is
pinned by `nak_invalid_tail_commits_valid_prefix_in_libsrt_but_is_all_or_none_in_srt_rs`
and `nak_invalid_tail_exposes_committed_prefix_dropreq_from_libsrt`.
Random NAK ranges target live positions; tombstone DROPREQ ranges are covered
deterministically, and NAKs into already-retired positions with a peer ACK
overtaking them remain outside the compared oracle outcome (libsrt resends a
DROPREQ where srt-rs skips an acknowledged stale position). The shim rejects
before calling libsrt any payload over 16 MiB or over 65,536 blocks, and any
initial `(flow_window + 1) * max_payload` CSndBuffer allocation over 128 MiB
(the latter leaves room for a maximum window of ordinary SRT payloads while
ruling out multi-gigabyte growth); boundary tests pin each fail-closed check.

### Handshake differential

`tests/handshake_differential.rs` directly exercises deterministic HSv4 and
HSv5 cases against libsrt's `CHandShake::load_from`, `store_to`, `valid` and
`SrtExtractHandshakeExtensions` (`handshake.cpp` plus the extractor in
`core.cpp`). Each case compares srt-proto's encode and decode of the 48-byte
CIF fields (version, packed type, initial sequence, MTU, flow window, request
type/reject reason, socket ID, SYN cookie, IPv4/IPv6 peer address) and
normalized extension bytes, plus HSREQ/HSRSP decoded fields. Covered cases:
HSv4 induction/conclusion, HSv5 induction magic/cookie/type, HSv5 conclusion
with HSREQ, HSv5 conclusion with HSRSP and IPv6, standard/custom rejection
codes, and `CHandShake::valid` boundary mutations. The 48-byte CIF has no
address-family tag, so the shim/`HandshakeFields` load path carries the peer
socket family explicitly instead of inferring IPv6 from nonzero address bits;
`ipv6_with_zero_low_96_bits_keeps_explicit_family_in_libsrt_load` pins a valid
IPv6 address with an all-zero low 96 bits. (srt-proto's standalone wire-only
decoder still uses its documented bit heuristic for that ambiguous pattern,
so `compare_handshake` reports that decoded-field limitation rather than
claiming full decode agreement.) This is wire/field shape coverage only:
`CUDT` handshake negotiation state transitions, rendezvous, bonding/group
negotiation, key-material semantics and socket setup are outside this oracle
and remain covered by live interop tests.

### Sender TLPKTDROP/ACK credit calibration (fixed)

A deterministic sender differential exposed a sender-window accounting
difference, now fixed in `crates/srt-protocol/src/srt_sender.rs`. libsrt's
`m_iFlowWindowSize` is relative to the cumulative anchor: TLPKTDROP
(`sndDropTooLate`) adds the dropped packet count (`4 -> 6` with a four-packet
negotiated window and two drops), Lite ACK progress subtracts from it
(`6 -> 5`), and the LiveCC congestion window caps the effective window at the
negotiated ceiling (`min(5, 4) - 1 live = 3` credits). The earlier srt-rs model
tried to track a fixed absolute `peer_window_end`, which shifted by drops but
not by later cumulative ACK progress and reported 2 instead of 3. It also
reported 0 credits after a zero Free/Small advertisement followed by two
TLPKTDROP drops where libsrt's relative balance is `0 + 2 = 2`.

`srt-protocol` now stores the relative flow-window balance (`flow_window:
i32`, matching libsrt's field width and staying in `SenderBuffer`'s inline-size
budget), resets it on a Full/Small advertisement (advertisements remain
clamped to the negotiated window as a deliberate hardening difference), adds
retired drops in `retire_notified_drops`, and derives `peer_window_end` /
remaining credit from `oldest_unacked + min(flow_window, negotiated_window)`
against the flight distance. `handle_ack` credits any TLPKTDROP tombstones
retired by the ACK before subtracting the pre-retirement drop credit and only
subtracts the live progress outside those tombstone positions; this closes
the drop -> peer-ACK-before-service-retirement path. ACKs below the virtual
physical front (`oldest_unacked + pending tombstones`) are stale and ignored
for tombstone retirement, Lite flow updates and Full/Small advertisement
acceptance, matching libsrt's immediate `sndDropTooLate` fake-ACK base. The
Full/Small ACK feedback block keeps a separate `m_iSndLastFullAck`-style
progress cursor (`SrtConnection::last_full_ack`): RTT/RTTVar/rate telemetry and
the RTO estimator process a first Full ACK even when that ACK is below the
physical front and its advertised window is ignored, while duplicate/stale
Full ACKs do not reprocess feedback. The deterministic connection regression
`full_ack_below_pending_tombstones_updates_feedback_once_not_window` pins
this split gate (`core.cpp:8843-8930`). This preserves the
non-TLPKTDROP Lite/Full ACK credit behavior and has no hot-path allocation.
The two formerly divergent scenarios are now agreement regressions:
`tlpktdrop_lite_ack_credit_matches_libsrt` and
`tlpktdrop_zero_full_ack_credit_matches_libsrt_after_expiry` in
`tests/sender_calibration.rs`, and the split-phase ACK regression lives in
`srt-protocol` unit tests. The below-816 ms TLPKTDROP threshold policy
difference remains deliberate and is pinned by
`low_latency_sender_drop_threshold_differs_from_libsrt_by_one_syn_interval`.
The sender oracle still covers only `CSndBuffer`/`CSndLossList` plus mirrored
CUDT buffer glue, not full CUDT socket/thread/pacing/RTO state.

## Live conformance matrix rerun (2026-12-16)

The behavioral/conformance matrix passed against both pinned references:

- Haivision libsrt 1.5.7 (`899348d8318eb9a3c5a5b6ec43c4a1114288773a`,
  OpenSSL-EVP + AEAD preview + bonding): `libsrt_interop` 34/34 full suite
  (including the 18-cell live matrix and 10-cell bonding matrix) and
  `libsrt_matrix` 13/13 (4 mandatory + 9 extended).
- Haivision libsrt 1.5.4 (`a8c6b65520f814c5bd8f801be48c33ceece7c4a6`,
  OpenSSL-EVP + AEAD preview + bonding): `libsrt_matrix` 13/13 (4 mandatory +
  9 extended).
- Robotweax v0.3.7 (`9b5d629dd3da6e08508aa8f2cbe460c5e1fc1e69`,
  `ENABLE_AEAD_API_PREVIEW=ON`): `libsrt_interop` 18/18 live matrix and 10/10
  bonding matrix.

No test skipped in those runs; all three reference builds supplied AEAD and
bonding. This rerun covers the issue #66–#70 protocol, telemetry and corpus
changes and the issue #72 cell manifest described below.

## Conformance matrix manifest

Issue #72 adds a permanent behavioral/conformance matrix on top of this suite:
pinned live libsrt revisions (v1.5.4 and v1.5.7 source commits), a mandatory
per-change subset, a scheduled full matrix, semantic assertions for handshake
fields, state transitions, rejection reasons, sequence/ACK progression,
ordering, retransmission, TSBPD/TLPKTDROP timing, stats directionality and
teardown, and explicit classification of SRT spec requirements versus libsrt
interop quirks versus srt-rs implementation limits (65,536-packet flow window,
rendezvous unsupported). See
[`interop-matrix.md`](interop-matrix.md) for the cell manifest and pinned
container/version strategy.
