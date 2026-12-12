# VENDOR.md — shiguredo/srt-rs import

The independently versioned Cargo package is `srt-proto`; the library crate
is intentionally named `srt_proto` so the fork has an explicit protocol
namespace separate from its upstream provenance.

This library crate (`srt_proto`, packaged as `srt-proto`) is a vendored import of
[`shiguredo/srt-rs`](https://github.com/shiguredo/srt-rs), imported via
`git subtree` so future upstream commits can be pulled in with a normal
merge rather than a manual re-copy. It was selected for its pure-Rust,
sans-I/O protocol core and existing handshake, encryption, StreamID, and
bonding support. Current compatibility and verification status is documented
in this file, the crate [README](README.md), and the root
root [README](../../README.md) and [SECURITY.md](../../SECURITY.md).

## Contents

- [Provenance](#provenance)
- [What was trimmed from the upstream tree](#what-was-trimmed-from-the-upstream-tree)
- [Local patches](#local-patches)
- [Protocol compliance remediation](#protocol-compliance-remediation)
- [Sender-side work bounds](#sender-side-work-bounds)
- [Intentional compatibility differences](#intentional-compatibility-differences)
- [Documentation language](#documentation-language)
- [Crypto backend: pure-Rust RustCrypto stack, not aws-lc-rs](#crypto-backend-pure-rust-rustcrypto-stack-not-aws-lc-rs)
- [Fuzzing](#fuzzing)
- [Pulling future upstream commits](#pulling-future-upstream-commits)
- [Import-time upstream issue snapshot](#import-time-upstream-issue-snapshot)
- [License and dependency audit](#license-and-dependency-audit)

## Provenance

- Upstream: <https://github.com/shiguredo/srt-rs>
- Branch: `develop` (this is upstream's actively-developed default branch,
  confirmed via `git remote show origin` — not `main`, which lags behind)
- Commit at import: `6779cdddb7cd3233032e06538243715d50df3d0b`
  (2026-08-16 10:53:50 +0900)
- License: Apache-2.0 (upstream `LICENSE`, matching the workspace license)
- Import method: `git subtree add --prefix=crates/srt-protocol
  shiguredo-srt 6779cddd... --squash`

**A note on the commit choice, since `develop` moved again within the same
session this was vendored in:** between first reading this repo
(`5a8aa3b`, 00:04) and the actual import (`6779cdd`, 10:53), 20 commits
landed on `develop`, and the import-time HEAD commit's own message reads
*"0049-0069 の polish をやり直すため一度元に戻す"* ("reverting once to
redo the 0049-0069 polish"). This looked concerning until checked directly:
`git diff 5a8aa3b 6779cdd --stat -- src/ crates/` is **empty** — the entire
20-commit batch touched only `issues/*.md` tracking files, never `src/`.
The "revert" was to issue-tracker paperwork, not code. `6779cdd` was chosen
deliberately after confirming this, not blindly as "whatever's newest."

## What was trimmed from the upstream tree

Removed from the vendored copy (not needed by this repo, and would otherwise
need separate Cargo workspace-member wiring to avoid breaking `cargo build
--workspace`):

- `crates/c-api/` — C FFI bindings for other languages to call this crate.
  this repo consumes it as a normal Rust dependency; irrelevant here.
- `examples/srt_caller/`, `examples/srt_listener/` — upstream's own demo
  binaries. This workspace drives the same protocol core through its transport
  adapters and benchmark binaries instead.

Also removed entirely (`git rm`, not `--cached` — not present on disk in
this checkout, retrievable from the `shiguredo-srt` remote or the subtree-
add commit's history if needed): upstream's own `README.md`, `CHANGES.md`,
`issues/` (open + closed ticket files), `AGENTS.md`, `CLAUDE.md`,
`.markdownlint.jsonc`, `Makefile`, `canary.py`, `prek.toml`,
`refs/srt/draft-sharabayko-srt.md` — not because they're not useful
(the import review used several of them), but to keep this subtree focused on
the code and tests that form the dependency. Rewriting vendored upstream
content to follow a different repository's documentation layout would also
fight future `subtree pull`s. Read the omitted material directly from the live
upstream repo
(<https://github.com/shiguredo/srt-rs/tree/develop>) or from disk in this
checkout when reconstructing an import — they are upstream artifacts, not part
of this crate's published documentation contract.

**Kept, and wired into this repo's root workspace** (`Cargo.toml`
`members`): `pbt/` (property-based tests, one per core module; extend these
rather than duplicating them). `fuzz/` is kept but stays
`exclude`d from the main workspace (matches upstream's own original
`Cargo.toml`; `cargo fuzz` tooling handles it separately, avoiding
nightly-toolchain requirements leaking into the main build).

The vendored crate's own `[workspace]` block (which listed the four paths
above) was removed from `crates/srt-protocol/Cargo.toml` — a crate cannot
both be a member of this repo's root workspace and declare its own separate
workspace. `pbt/Cargo.toml`'s `srt_proto = { path = "../" }` dependency
still resolves correctly regardless of which workspace root is in effect.

## Local patches

Applied directly on top of the squashed import commit, each tagged
`// local patch (crates/srt-protocol/VENDOR.md, upstream issue
NNNN)` at the call site so a future `git subtree pull` merge — or a
maintainer just reading the diff — can tell local patches apart from
vendored code, and recognize when an upstream fix has made a local patch
redundant:

| Issue | Severity (upstream's own label) | Fix |
|---|---|---|
| [0049](https://github.com/shiguredo/srt-rs/blob/develop/issues/0049-bug-fix-crypto-context-debug-leaks-secret-keys.md) | Critical | `CryptoContext` had `#[derive(Debug)]`, printing raw `kek`/`sek_even`/`sek_odd` key bytes via `{:?}`/`dbg!()`. Replaced with a manual `Debug` impl that redacts those three fields (`src/crypto.rs`). |
| [0050](https://github.com/shiguredo/srt-rs/blob/develop/issues/0050-bug-fix-crypto-context-drop-not-zeroize-secret-keys.md) | Critical | `Vec<u8>`'s default `Drop` frees `kek`/`sek_even`/`sek_odd` without zeroing — key material could linger in freed heap memory. Added a `Drop` impl that zeroes all three (`src/crypto.rs`). |
| [0052](https://github.com/shiguredo/srt-rs/blob/develop/issues/0052-bug-fix-crypto-salt-default-all-zero.md) | High | `handle_handshake_caller` defaulted an unset `crypto_salt` to `[0u8; 16]`, making PBKDF2 derive the same KEK from the same passphrase every time (defeats rainbow-table resistance). It now generates a fresh salt from the OS CSPRNG. An omitted SEK is likewise generated per connection instead of silently becoming an all-zero key; explicit all-zero SEKs are rejected. The listener derives both values from the peer's KMREQ. (`src/srt_connection.rs`, `src/crypto.rs`). |
| *(not upstream-tracked — found here, via live capture against real libsrt, not from upstream's own issue list)* | Critical for StreamID-dependent features | `add_sid_extension`/`add_congestion_extension` wrote the extension bytes correctly but never set the `CONFIG` bit (`0x0004`) in `extension_field`. Real libsrt gates its own extension-scanning loop on that exact bit (confirmed at `srtcore/core.cpp:2925,12433`) and always sets it itself when adding a SID/congestion extension (`core.cpp:1708`). Without the fix: a Rust caller's StreamID was correctly encoded on the wire (verified via `tcpdump` — packet size delta matched the StreamID length exactly) but a real libsrt listener silently never looked for it. This crate's own `test_sid_extension_basic` didn't catch it because it only round-trips through this crate's own `decode()`, which doesn't gate on the flag either — only a real cross-implementation test surfaces this class of bug. Fixed in `src/srt_handshake.rs`; added `test_sid_extension_sets_config_flag`/`test_congestion_extension_sets_config_flag` regression tests. Live-verified fixed against real libsrt in both directions (Rust caller → libsrt listener and libsrt caller → Rust listener). |
| *(not upstream-tracked — missing capability, not a regression)* | Critical — silently swallowed all rejections | Reject-reason handling didn't exist at all. Real libsrt encodes a rejected handshake as `1000 + SRT_REJECT_REASON` in the wire's handshake-type field (`srtcore/handshake.h`'s `URQFailure`); `HandshakeType::from_u32` only recognized 5 fixed success values and hard-errored on anything else, so `decode()` failed on any real rejection response with a generic "unknown handshake type" error, and separately `handle_handshake_caller`'s match had a silent `_ => {}` catch-all with no arm for a decoded rejection at all — a caller connecting to a passphrase-enforcing listener without one would just hang until its own handshake timeout, with the actual reason never surfacing anywhere. Added a `Rejected` sentinel variant, a `reject_reason: Option<i32>` field on `HandshakePacket`, a `new_rejection` constructor, and a proper `HandshakeType::Rejected` match arm in `handle_handshake_caller` that surfaces the reason via `Error::handshake_rejected`. The initially deferred listener-side decision point is now wired through `SrtConnection::reject` and `srt_transport::PeerTable::{admit_with_authorizer, admit_with_resolver, admit_with_connection_hook}`; typed per-peer policy is applied after cookie validation and before CONCLUSION/KM processing. Live-verified against a real libsrt listener with `SRTO_PASSPHRASE` set, connected to by a Rust caller with none: libsrt's own log reported `rsp(REJECT): 1011 - Password required or unexpected`; the Rust caller independently decoded and reported `reason=11` — the exact same value (`1011 - 1000 = 11 = SRT_REJ_UNSECURE`), confirmed byte-for-byte against real libsrt, not just self-consistent. `src/srt_handshake.rs`, `src/srt_connection.rs`; regression tests there and in `pbt/tests/prop_handshake.rs` (two existing property tests, `test_handshake_type_from_u32_invalid` and `test_decode_invalid_handshake_type`, encoded the *old* behavior as their spec and had to be narrowed to the true-invalid `[2,999]` range, plus new complementary tests for the now-valid `>=1000` range). |
| *(not upstream-tracked — found by inverse live encryption interop)* | High — rejection was effective but misclassified on the wire | KMRSP failure status used the generic big-endian SRT word encoder. libsrt copies `SRT_KM_STATE` into the KM payload before its handshake word swap, so its interoperable extension bytes are little-endian; the old `00 00 00 04` arrived as unknown state `0x04000000` and libsrt fell back to `NOSECRET` instead of recognizing `BADSECRET`. Encode/decode the four-byte KM failure payload explicitly as little-endian, assert the exact `04 00 00 00` wire bytes, and surface listener unwrap failure as terminal `HandshakeRejected` rather than a raw crypto error. Real `srt-live-transmit` callers with a mismatched passphrase now observe `BADSECRET`, complementing the existing Rust-caller → libsrt rejection test. `src/srt_handshake.rs`, `src/srt_connection.rs`; `test_km_error_response` and `libsrt_live_caller_wrong_passphrase_is_rejected_by_rust_listener`. |
| *(this repo's bug, introduced by the reject-reason patch above, not upstream's)* | Panic on adversarial input — found by `cargo fuzz run fuzz_handshake_decode`, within the first few thousand of 12M+ iterations | `decode()`'s `handshake_type_raw as i32 - 1000` panicked ("attempt to subtract with overflow") for any `handshake_type_raw >= 0x8000_0000` — casting such a value to `i32` already lands near `i32::MIN`, and subtracting 1000 more underflows `i32`'s range. No real libsrt peer sends a value that large, but `decode()` must never panic on attacker-controlled input; this is exactly what the malformed-input release fuzz gate exists to catch, and it did on the first run. Fixed by widening to `i64` (cannot overflow for any `u32` input) before narrowing to the public `i32` field. Found the same class of bug by code review in `encode()`'s mirror-image addition (`1000 + reject_reason` overflowing for `reject_reason` near `i32::MAX`) and fixed it the same way, proactively — the fuzzer only exercises `decode()`, not `encode()`. `src/srt_handshake.rs`; regression tests `test_decode_adversarial_huge_handshake_type_does_not_panic` and `test_encode_extreme_reject_reason_does_not_panic`. See [Fuzzing](#fuzzing) below for the full run record. |
| *(not upstream-tracked — transport compatibility and fan-in hardening)* | High under fan-in | Handshake retry timing used a five-retry approximation whose effective deadline reset on the induction-to-conclusion transition; its symmetric jitter could also schedule a request before the nominal cadence. The connection now defaults to libsrt's 250 ms minimum request spacing, adds jitter only after that minimum, and enforces one configurable 3 s deadline across the complete attempt. Listener success also clears the handshake timer, matching the caller path. `src/srt_connection.rs`; unit, integration, and property regressions cover the timing bounds and whole-attempt deadline. |
| *(not upstream-tracked — pass-3 admission audit, T3/T5)* | High — reflection and state exhaustion from forged handshakes | A listener resent its handshake answer on its own retry timer until the attempt timed out, so one (possibly forged) INDUCTION reflected about a dozen datagrams at the address it claimed; and a listener connection existed from INDUCTION, so each forged INDUCTION held transport state. libsrt answers each request once and keeps nothing before a CONCLUSION whose cookie verifies (`processConnectRequest`, core.cpp:11755-11850). A listener's handshake timer now only bounds the attempt and never resends (`a_listener_never_resends_a_handshake_answer_unprompted`). `SrtConnection::stateless_induction_response` builds libsrt's stateless INDUCTION answer (the request's socket ID, ISN and flow window echoed, the transport's cookie and encryption advertisement), and `begin_listener_handshake_at_conclusion` starts a listener at the CONCLUSION the transport verified; `HandshakePacket::write_control_info` encodes a handshake body into a reused buffer. The cookie itself (a keyed MAC) lives in `srt-lifecycle` and its use in `srt-transport` admission. `src/srt_connection.rs`, `src/srt_handshake.rs`. |
| *(not upstream-tracked — missing capability, a transport correctness gap this repo found by measurement)* | High — a lost flight tail was stranded forever | The sender had no timeout of its own: `TimerId::Retransmit` was only ever armed by `process_retransmit` to continue an already-filled NAK-driven queue, so the retransmission path was reachable only through a NAK. A receiver can only NAK a gap that a *later* sequence number exposes, and a lost suffix of a flight exposes none — `sec_a` stayed zero, no loss was reported, and the payload was simply absent with nothing left to ask for it. Added `crate::sender_rto::SenderRto` and `TimerId::SenderRto`: a real elapsed-time timeout (`SRTT + 4*RTTVar + 2*COMM_SYN`, exponential backoff) armed when DATA is actually submitted to the transport, reset only on cumulative ACK progress, and expiring into exactly one probe of the newest submitted packet. The old continuation timer is now `TimerId::RetransmitContinue`, which carries no notion of loss or elapsed time. `src/sender_rto.rs`, `src/srt_sender.rs` (`note_data_submitted`, `SentPacket::submitted`, `newest_submitted`), `src/srt_connection.rs` (`poll_output_into` submission boundary, `handle_ack` progress, `handle_sender_rto_timeout`). Deterministic regressions fail without the trigger: `crates/srt-protocol/src/srt_connection.rs` (unit, five scenarios), `crates/srt-transport/tests/tail_recovery.rs` (through the real `ManualTimerStore`). |
| [0054](https://github.com/shiguredo/srt-rs/blob/develop/issues/0054-bug-fix-ackack-condition-too-loose.md) | (upstream: not labeled; spec-compliance) | `handle_ack` sent an ACKACK for any received ACK with `control_info.len() >= 16`, but the draft (draft-sharabayko-srt.md `#ctrl-pkt-ack`) only defines Full ACK (28-byte CIF) as acknowledged, not Small ACK (16-byte CIF). Originally changed to `>= 28`, following the draft alone. A later review checking the *pinned Haivision reference* (`899348d8`, `core.cpp`'s `CUDT::sendCtrl`/`processCtrlAck`) found that conclusion was itself incomplete: `CUDT::sendCtrl` emits a 4-, 16-, 24-, 28-, or 32-byte ACK CIF, while `CUDT::processCtrlAck` on the receive side accepts any 4-byte Light ACK or any non-Light ACK of at least 16 bytes -- materially wider than what it actually emits. Of the 16-byte Small form, pinned Haivision is shown emitting only the deployed numbered variant (Robotweax pins a regression for exactly this variant); the unnumbered form is the draft's own definition, which this crate also accepts. This crate deliberately accepts the bounded set of sizes pinned Haivision is actually shown to emit -- {4, 16, 24, 28, 32} -- matching Robotweax's bounded decoder, rather than mirroring Haivision's wider receive-side tolerance, and acknowledges every one of them that carries an ACK number with ACKACK, not only the 28-byte form. The condition is now `type_specific_info != 0` (equivalent to "carries an ACK number", which `validate_ack_shape` already enforces per accepted size), and `validate_control_information`/`handle_ack` accept and parse RTT/RTTVar/window feedback for the full `{4, 16, 24, 28, 32}` set rather than only `{4, 16, 28}`. `src/srt_connection.rs`. |
| [0056](https://github.com/shiguredo/srt-rs/blob/develop/issues/0056-bug-fix-conclusion-kmreq-silent-failure.md) | (upstream: not labeled; defensive-only, not a live bug per upstream's own analysis) | `send_conclusion_request`'s `wrap_sek` failure was silently swallowed via `if let Ok(...)`. Cannot currently fail given today's invariants (KEK/SEK lengths are validated earlier), but the KM refresh path (`provide_new_sek` → `start_pre_announce`) already propagates the same error class via `?` — this was the one exceptional silent-drop. Changed `send_conclusion_request` to return `Result<(), Error>` and propagate. `src/srt_connection.rs`. |
| [0057](https://github.com/shiguredo/srt-rs/blob/develop/issues/0057-bug-fix-encode-le-words-utf8-boundary.md) | Data loss (upstream: not labeled) | `encode_le_words` (used by `add_sid_extension`/`add_congestion_extension`) truncated at a raw byte offset when a string exceeded the 512-byte extension limit. If that offset landed mid-UTF-8-character, the result was invalid UTF-8, which then failed `decode_le_words`'s `String::from_utf8` on the peer side — silently losing the entire StreamID rather than just the truncated tail. Switched to `str::floor_char_boundary` (stable since Rust 1.91, workspace MSRV 1.93). `src/srt_handshake.rs`; regression test `test_sid_extension_truncates_on_a_utf8_char_boundary` (171 × "あ" = 513 bytes, truncation point lands mid-character). |
| [0075](https://github.com/shiguredo/srt-rs/blob/develop/issues/0075-bug-fix-available-buffer-flow-control.md) | Missing feature (upstream: not labeled) | `handle_ack` parsed a Full ACK's `available_buffer` field (receiver's free buffer capacity) and stored it for telemetry via `record_peer_feedback`, but never fed it to `SenderBuffer::set_flow_window` — which existed but had no caller. Receive-window flow control described by the spec never actually engaged; the sender's flow window stayed fixed at its handshake-negotiated value regardless of how full the peer's receive buffer got. Wired `handle_ack` to call `sender.set_flow_window(available_buffer_packets.min(self.options.flow_window_packets))` — clamped to the negotiated window (not applied directly, unlike upstream's proposed fix) so a buggy or adversarial peer advertising an inflated `available_buffer` can only ever shrink the sender's effective window, never grow it past what was already negotiated. `src/srt_connection.rs`. |

| *(not upstream-tracked — found here by differential review against the pinned reference)* | High — malformed handshake wire silently accepted | Three accept-side gaps in the HSv5 decoder, none of which the wire format's own bounds catch: `decode_extensions` advanced past an extension header/bodies it had not fully validated, so a truncated extension could be read as a shorter valid one; duplicate known extension types were silently collapsed to the last one; and a known extension category (SID/congestion/filter/group) could be present without the `extension_field` bit that gates it. Separately, a handshake `initial_packet_seq` with bit 31 set was accepted and would have wrapped the 31-bit DATA sequence space. Extensions now parse transactionally (nothing is committed until the whole vector validates), a repeated known type is rejected, a known category requires its `extension_field` bit, and a high-bit ISN is rejected. `src/srt_handshake.rs`; regressions `extension_decode_rejects_truncated_headers_and_bodies`, `extension_decode_rejects_duplicate_known_categories`, `known_extensions_require_their_category_flag`, `handshake_isn_high_bit_is_rejected_not_aliased`, plus the property suite. |
| *(not upstream-tracked — the CVE-2026-55868 class, checked against Haivision v1.5.7 `899348d8` and Robotweax 0.2.x policy)* | Critical — post-establishment key-management downgrade/replay | Haivision's 1.5.7 hardening specifically stops post-establishment KMRSP traffic from changing an already-secured session's security state; Robotweax states the resulting policy explicitly (malformed/stale KMREQ/KMRSP must not disable encryption, install plaintext, acknowledge unrelated rotation, replace the active key, or refresh liveness). This crate accepted any decodable KMRSP and any KMREQ whose selector differed from the current key, so a delayed handshake failure, a duplicated success or a replayed message could alter a secured session's state. A KMRSP is now matched against the pending KMREQ and consumed once; a refresh KMREQ must name the peer's next generation and the session's own cipher/salt/key length, with a bounded four-entry history of complete messages rejecting replays (SRT's 2-bit KK selector alone cannot distinguish a delayed message from a new generation); `provide_new_sek` refuses a second rotation while one is outstanding. `src/srt_connection.rs`; regression `hostile_key_management_cannot_downgrade_a_secured_session` (six hostile injections, each asserted to leave state/histories/liveness/output/events untouched, with clear DATA rejected and the next authentic encrypted DATA delivered). |
| *(not upstream-tracked — state-transition audit, per Haivision's late-handshake-rollback finding)* | High — established session could be rolled back or retargeted | A CONCLUSION retransmission must be answered, but every other late handshake reached the completed-state branch: a REJECTION or a fresh INDUCTION arriving after connection would re-send a handshake response, and a CONCLUSION naming a different socket, cookie or ISN was accepted as the same session's. Late handshakes are now checked against the established session before that branch (a genuine CONCLUSION retransmission is still answered); anything else is rejected without touching state. Correction (T2): "still answered" held only for a retransmission addressed to the listener's socket ID, which no caller sends. A caller (libsrt too) addresses every CONCLUSION, repeats included, to socket 0, and the established listener's destination check refused that, so one lost CONCLUSION response stalled the caller until its handshake timeout; the regression rewrote the destination to hide it. A connected listener now accepts a socket-0 handshake into this check (a connected caller still refuses one), and the regression feeds the repeat as sent on the wire. `src/srt_connection.rs`; regression `late_handshakes_cannot_roll_back_or_retarget_a_connected_session`. |
| *(not upstream-tracked — protocol audit against libsrt's own MSS derivation)* | High — outbound payload 28 bytes over what a reference peer can receive | The handshake MTU field is an *IP-layer* MTU for every reference implementation (`CPacket::ETH_MAX_MTU_SIZE` = 1500, payload = `mss - (UDP_HDR_SIZE + HDR_SIZE)` = 1456, the same derivation libsrt's `SRT_LIVE_MAX_PLSIZE` comment states), but this core never read a peer's value and sized DATA at `DEFAULT_MTU - SRT_HEADER_SIZE` = 1484. A 1457–1484-byte payload was therefore "protocol legal" here while exceeding a libsrt peer's receive buffer. Both roles now fail closed on a peer MSS outside the derived bounds -- below `ip_udp_overhead + SRT_HEADER_SIZE + min_payload`, where `min_payload` is this implementation's own structural floor (one 8-byte NAK record, stricter than libsrt's 4-byte `MinimumMSS`), or above `MAX_PEER_MSS` (1500) -- and negotiate the outbound budget as `min(local budget, peer mss - IP/UDP overhead)`: 1456 payload bytes against a reference default-MSS IPv4 peer, exactly libsrt's own value. The upper bound is a **local policy, not a reference rule**: pinned libsrt's *caller* rejects a larger response MSS, but its *listener* takes `min(local_mss, peer_mss)` and `SRTO_MSS` itself may exceed 1500 (bounded by the UDP buffers), so two jumbo-configured libsrt peers interoperate where this implementation refuses — it implements no jumbo/path-MTU negotiation and refuses rather than clamps. `src/srt_handshake.rs`, `src/srt_connection.rs`, `crates/srt-bench/src/model.rs`, `docs/bench-capacity-frontier.md`; regressions `peer_mss_derivation_is_the_wire_layout_arithmetic`, `peer_mss_rejection_bounds_are_derived_and_inclusive`, `peer_mss_bounds_are_derived_from_wire_semantics_and_enforced`, `an_unusable_listener_mss_fails_the_caller_and_leaves_the_listener_serving`, `a_connection_at_the_negotiated_minimum_still_reports_loss`. |
| *(not upstream-tracked — key-refresh reliability, closing the transaction the downgrade fix opened)* | High — a lost KMREQ/KMRSP could strand or misdirect a rotation | A repeat of a KMREQ whose keys are already installed is answered again without reinstalling a key; a recently replaced key is refused (see the receive-key row below). Outgoing rotations retransmit the same KMREQ on a bounded schedule and do not switch the sender key until its matching KMRSP arrives. **After retry exhaustion the connection closes with a protocol-error disconnect and sends SHUTDOWN**: every KMRSP could be lost even though the peer installed the new key, so discarding the candidate and continuing on the old key would silently desynchronize the session. `provide_new_sek` refuses calls after disconnection. `src/srt_connection.rs`, `src/crypto.rs`; regressions `a_lost_kmrsp_is_retried_and_the_rotation_completes`, `a_lost_kmreq_is_retried_and_an_unanswered_rotation_fails_closed`, `exhausting_km_responses_cannot_leave_peers_on_different_keys`. |
| *(not upstream-tracked — KM receive semantics checked against Haivision 1.5.7 `899348d8` and Robotweax 0.3.2)* | High — libsrt and Robotweax refreshes were refused | srt-rs kept one key set for both directions, decoded only single-key KM messages, and accepted a post-connect KMREQ only for the next key generation. A peer's KMREQ therefore overwrote the local transmit selector, libsrt's both-key refresh (KK = 3, even SEK first) failed with `invalid KK field`, and Robotweax's same-selector re-key with a new salt and SEK was refused, so Robotweax encrypted callers never sent DATA. A runtime KMRSP failure state was also encoded big-endian. Now: transmit and receive keys are separate (`CryptoContext::install_rx_keys` changes receive slots only; DATA is decrypted with the slot's own salt); `KmKeySelection` decodes even, odd and both; a valid KMREQ may replace the key under its selector with a new SEK and/or salt, as `haicrypt/hcrypt_ctx_rx.c` does, and is answered with a KMRSP echoing its exact body; the runtime failure KMRSP uses the little-endian KM-state word. Hardening kept beyond libsrt: an announced key not already in its slot is refused if it is a local transmit key, is held under another selector or salt, or is one of the last four keys replaced in a receive slot; one SEK under both selectors is refused; installation is transactional (derive, unwrap and validate before any slot changes); fresh-salt KEK derivations are bounded per connection to two for its lifetime, never refilled (libsrt keeps its salt for the session; Robotweax announces one fresh TX salt); a refused KMREQ gets no KMRSP and changes nothing, and salts with a cached KEK keep installing. `src/crypto.rs`, `src/srt_connection.rs`, `src/srt_handshake.rs`; regressions `same_selector_replacement_after_connect_is_installed`, `libsrt_both_key_announcement_installs_both_receive_slots`, `peer_key_announcement_leaves_the_local_transmit_key_unchanged`, `refresh_kmreq_without_crypto_gets_nosecret_response`, the hardening tests `a_reflected_transmit_key_is_not_installed_as_a_receive_key`, `a_known_receive_key_cannot_change_selector_or_salt`, `a_retired_receive_key_cannot_be_reinstalled`, `a_both_key_announcement_of_one_key_twice_is_refused`, `an_identical_current_kmreq_is_answered_without_reinstalling`, `a_failed_unwrap_under_a_fresh_salt_leaves_every_key_untouched`, `fresh_salt_kek_derivations_are_bounded_per_connection`, and interop `libsrt_live_caller_refreshes_key_with_rust_listener` (18/18 against both references). |
| *(not upstream-tracked — directional key establishment, compared with Robotweax 0.3.2 `prepare_bidirectional_sender`)* | High — initial opposite-direction DATA reused a key and CTR/GCM nonce | HSv5 adopts the caller's DATA sequence in both directions. Independent RX/TX storage alone still cloned the same handshake SEK and salt, so equal first sequences reused the cipher nonce. Both caller and listener now preserve handshake material only for legacy-peer RX and announce fresh local TX SEKs using ordinary runtime KMREQ/KMRSP under the negotiated salt. Either role's DATA admission and `Connected` event wait for its exact KMRSP; early peer DATA stays in the bounded receive buffer until then, with `Connected` emitted before delivery. This also prevents nonce reuse when only one endpoint is srt-rs and the other retains cloned handshake keys. The existing byte-identical retry/fail-closed policy applies. No nonce or wire-format discriminator is added. Production-path CTR/GCM regressions: `initial_bidirectional_crypto_uses_distinct_confirmed_keys` and `first_bidirectional_ciphertexts_do_not_reuse_nonce_{ctr,gcm}`; runtime verification is recorded by the integrating change, not asserted here. |
| *(not upstream-tracked — retired transmit-key reflection, compared with Robotweax 0.3.2 retired TX identities)* | High — decommissioning a TX schedule removed reflection protection | A captured outbound KMREQ became acceptable receive material as soon as its TX slot was zeroed. Four retired TX SEK identities are now retained in a separate bounded zeroizing ring, including keys displaced by slot replacement; no cipher schedule is retained solely for reflection checks. A reflected identity remains refused under either selector or salt without changing RX state. Queued/retained DATA still owns TX schedule lifetime through the existing stamp counts. Production-path CTR/GCM regression: `retired_transmit_key_reflection_cannot_replace_live_receive_key`; the KM property model includes independent initial TX material, normal postannouncement retirement, retired reflections, and peer DATA protected before the hostile request. |
| *(review follow-up against pinned Haivision and Robotweax implementations)* | Handshake interoperability and diagnosis | A valid GROUP extension can contain trailing whole words; both references consume its first two words, so this decoder now accepts at least eight bytes and keeps the group identity instead of rejecting or dropping it. The listener uses the validated CONCLUSION flow window, not the earlier INDUCTION value, when constructing the sender window. Admission counts only KM negotiation failures as `credential_failures`; malformed flow-window, MSS, version and filter rejections no longer masquerade as bad credentials. Regressions: `group_extension_ignores_trailing_words_without_losing_membership`, `listener_uses_the_conclusion_flow_window_for_sending`, `malformed_conclusion_is_not_counted_as_a_credential_failure`. |
| *(not upstream-tracked — conflation guard requested by the same differential review)* | (spec-compliance; test-only) | An ACK number is a full independent 32-bit value, distinct from the 31-bit DATA sequence space -- including its high bit -- and ACKACK must match that complete identity. A hardening pass that rejects high-bit *sequence* numbers makes it easy for a later refactor to mask an ACK number with `& 0x7fff_ffff`, so `ack_numbers_keep_all_32_bits_across_the_high_bit_and_wrap` drives the receiver across `0x7ffffffe -> 0x7fffffff -> 0x80000000 -> 0xfffffffe -> 0xffffffff -> 0 -> 1`, asserting the ACK number keeps every bit while the cumulative position stays in the DATA space, and that a masked number does not confirm the real one. `src/srt_receiver.rs`. |

**Already independently covered, cross-referenced but not separately patched:**
upstream opened several more issues (0053, 0055, 0058–0061, 0070–0074) after
this crate's import; `git log --oneline 6779cdd..develop -- src/ crates/` is
empty as of this check (2026-08-25) — none of them have landed in upstream's
own code yet either, only in `issues/*.md` write-ups. Cross-checked all of
them against this fork's current code:

- **0055** (loss_list `Vec` → `HashSet`, O(n) retains under load) — already
  `FxHashSet` here, tagged inline as upstream issue 0055.
- **0058** (`add_millis`'s `millis * 1000` overflowing `u64`) — already
  `saturating_mul` here (`src/time.rs`), now tagged inline.
- **0070** (`ConnectionOptions`'s `#[derive(Debug)]` leaking
  passphrase/SEK) — already a manual redacting `Debug` impl here
  (`src/srt_connection.rs`), now tagged inline. Same class of issue as 0049,
  one layer up the public API.
- **0072** (omitted `crypto_sek` silently defaulting to an all-zero key) —
  covered by this fork's existing 0052 patch above, which already generates
  a fresh SEK from the OS CSPRNG when omitted and rejects an explicit
  all-zero SEK. Design differs from upstream's own proposed fix for 0072
  (hard error requiring the caller to always supply a SEK) — both close the
  same security hole, by different means; not reconciled, just noted.
- **0073** (`find_deliverable_seq`'s full `loss_list` scan) — already the
  `loss_list_min` circular-minimum cache here (`src/srt_receiver.rs`),
  tagged inline as upstream issue 0073.
- **0074** (one crafted packet forcing ~2^30 `loss_list` entries) — this
  fork found and fixed the identical bug independently, via its own
  fuzzing/pathology work rather than by reading this upstream issue; now
  cross-tagged inline in `src/srt_receiver.rs`'s existing gap-size guard.

Not applicable: 0053/0071 (`crates/c-api`, excluded from this vendor import
entirely — see [What was trimmed](#what-was-trimmed-from-the-upstream-tree));
0060/0061 (pure cosmetic refactors, no behavior change).

The crypto fixes include regression tests that prove independently-created
encrypted callers emit different handshake material, explicit zero SEKs are
rejected, and secret-bearing configuration is redacted. All tests across the crate (unit +
integration + property-based + doctests) pass after these patches —
verified via `cargo test -p srt-proto` and `cargo test -p pbt`.

## Protocol compliance remediation

The completed line-by-line protocol review is summarized here as durable local
patch guidance. The executable cross-implementation scenarios are in
[`docs/live-interop-validation.md`](../../docs/live-interop-validation.md).

| Area | Local behavior and regression evidence |
|---|---|
| Handshake negotiation and admission | HSv5 latency is negotiated per direction, as in libsrt `processSrtMsg_HSREQ`/`processSrtMsg_HSRSP`: the peer's SND half (with TSBPDSND) proposes this side's receive delay and its RCV half (with TSBPDRCV) the peer's receive delay; a listener takes the larger of each proposal and its configured latency and answers the two results separately, adding TSBPDSND only when the peer declared TSBPDRCV, and a caller adopts the HSRSP halves as negotiated. The receiver plays out at the local receive delay and the sender's drop horizon uses the peer's (`receiver_stats`/`sender_stats` `tsbpd_delay_micros`). Optional live features are gated on mutually advertised flags. A caller rejects a non-SRT-magic or non-v5 induction response. GROUP is emitted only in CONCLUSION; unknown group types round-trip to policy instead of being erased. Covered by `handshake_negotiates_the_larger_latency_for_both_peers`, `listener_negotiates_each_latency_direction_from_its_own_hsreq_half`, `caller_adopts_each_latency_direction_from_its_own_hsrsp_half`, `hsrsp_answers_tsbpdsnd_only_to_a_peer_declaring_tsbpdrcv`, `latency_halves_without_their_tsbpd_flag_are_ignored`, `caller_rejects_induction_response_without_srt_magic`, `caller_rejects_legacy_induction_response`, and handshake wire tests. |
| Periodic NAK reporting | Local periodic NAK reports depend only on local policy (always enabled), as libsrt gates them on `m_config.bRcvNakReport` alone (`checkNAKTimer`, `fillSrtHandshake_HSRSP`); a peer's NAKREPORT describes the reports it sends, and no longer silences this side's. A loss report is sent "immediately" on a detected gap (draft §4.8.2); a single-packet gap that reordering fills in the same receive batch is withdrawn before it is sent. Covered by `local_periodic_nak_repeats_losses_when_the_peer_clears_nakreport`, `peer_capabilities_disable_optional_live_behaviour`, and `a_singleton_gap_filled_in_the_same_batch_sends_no_nak`. |
| Transmission API agreement | The HS extension's STREAM flag (set for `congestion_control == "file"`, clear for live) must match the local API in both roles, as libsrt checks in `processSrtMsg_HSREQ`: a listener refuses a mismatch with `SRT_REJ_MESSAGEAPI` and a caller fails on a mismatched HSRSP, both before `Connected`. Covered by `listener_rejects_a_peer_declaring_the_other_transmission_api` and `caller_rejects_a_peer_declaring_the_other_transmission_api` (all live/file x STREAM combinations at SRT 1.3.0 and 1.5.4). |
| Retransmission flag | DATA bit 26 is always the R (retransmitted) flag; the legacy 27-bit message-number layout is not supported. libsrt advertises REXMITFLG unconditionally in every HSREQ since 1.2.0 and echoes it to a requester that sent it (`fillSrtHandshake_HSREQ`, `fillSrtHandshake_HSRSP`, core.cpp:1367-1387), so every peer at the 1.3.0 HSv5 floor carries it. A peer that omits it is refused in both roles, the listener answering `SRT_REJ_ROGUE` (the code used for an HSv5 peer whose claims contradict its version). Covered by `a_peer_without_rexmitflg_is_refused_in_both_roles`. |
| Legacy AES-GCM layout | libsrt selects its legacy GCM nonce/AAD layout for a peer at SRT 1.5.3 or older (`core.cpp:6295-6303`, `crypto.cpp:184,339-342,500-504`); this crate implements only the modern layout. It records the peer's advertised version (`peer_srt_version`) and refuses a GCM session in which the peer advertises 1.5.3 or older, in both roles; a listener answers `SRT_REJ_CRYPTO` (17, conflicting cryptographic configurations in AEAD builds), the closest libsrt code, since libsrt itself never refuses here. A local `srt_version` of 1.5.3 or older with GCM is refused by `connect` (and by a listener receiving a GCM KMREQ). CTR is unaffected. Covered by `gcm_with_a_peer_at_srt_1_5_3_or_older_is_refused_in_both_roles` and `a_local_srt_1_5_3_advertisement_cannot_use_gcm` (boundaries 0x010503/0x010504). |
| Caller key-length advertisement | A caller without a fixed SEK adopts the listener's advertised key length for its KMREQ; its CONCLUSION encryption field now advertises that negotiated length instead of the configured one, as libsrt's `checkUpdateCryptoKeyLen` (core.cpp:5229-5265) updates its own advertisement. Covered by `caller_conclusion_advertises_the_key_length_its_kmreq_uses`. |
| Caller initial sequence identity | INDUCTION, CONCLUSION, and the first DATA use the same selected initial sequence number. This matters for native transports, which choose a nonzero random sequence, and for listeners that bind the handshake cookie to that identity. A listener's INDUCTION response echoes the request's ISN, as libsrt answers by rewriting the received handshake (core.cpp:11768-11811). A caller refuses a CONCLUSION response whose ISN is not its own, failing its attempt without notifying the listener, as libsrt's caller connect fails with `MN_SECURITY` (core.cpp:4085-4086; libsrt applies it in its default blocking connect). Like libsrt (`processConnectResponse`), the INDUCTION response's ISN is not checked. The CONCLUSION response's cookie is not checked either: the draft has the listener answer "without the cookie" (§4.3.1.2), libsrt's caller does not compare it, and datarhei/gosrt (MediaMTX) sends 0. Covered by `handshake_and_first_data_keep_the_same_initial_sequence`, `listener_induction_response_echoes_the_request_isn`, `caller_refuses_a_conclusion_response_with_another_isn`, and the real Robotweax native-Owner caller interop scenario. |
| SID and congestion bounds | libsrt refuses an empty SID block and an empty or over-16-byte congestion block on receive (`interpretSrtHandshake`, core.cpp:2950-2960, 3001-3007; `CSrtConfig::MAX_CONG_LENGTH`, socketconfig.h:217). An empty `stream_id` is therefore not emitted; `congestion_control` is validated (1-16 bytes) instead of truncated to 512 bytes: `connect` refuses another name before sending, and a listener with one refuses callers with `SRT_REJ_CONGESTION` (13) instead of emitting it. The decoder refuses the same shapes libsrt refuses. Covered by `an_empty_stream_id_is_not_emitted`, `caller_refuses_a_congestion_name_outside_libsrt_bounds`, `listener_refuses_callers_with_a_congestion_name_outside_libsrt_bounds`, `empty_config_strings_are_refused_like_libsrt`, and `congestion_names_above_16_bytes_are_refused_like_libsrt`. |
| TSBPD timing | The receiver has a libsrt-style drift tracer; a listener stamps its session clock before handshake responses, so the caller derives the correct time base. A caller keeps the epoch `connect` stamped for every later DATA and control timestamp instead of restarting it at `Connected`, as libsrt stamps `tsStartTime` once when the socket opens (`clearData`, `setPacketTS`); the listener derives its TSBPD base from the CONCLUSION timestamp, so a restarted epoch made caller DATA look as old as the handshake took. The TSBPD base is signed, so a peer clock older than the receiver's (a libsrt bonded member stamps the group's age, group.h:768-782) cannot clamp it. The wrap period starts on a DATA or KEEPALIVE timestamp past `MAX - 30 s` and ends on a delivered post-wrap DATA or a KEEPALIVE stamped from 30 s up to half the range; libsrt feeds KEEPALIVE timestamps to `updateBaseTime` (core.cpp:12673) and ends only within [30 s, 60 s]. Unlike libsrt, a KEEPALIVE does not end it while a pre-wrap packet is held or a loss is unresolved, since folding the carry would push that packet ~71.6 minutes late. Covered by drift, `listener_conclusion_response_carries_session_timestamp`, `caller_data_and_keepalive_continue_the_handshake_epoch`, `wrapping_period_ends_at_libsrt_inclusive_upper_boundary`, `handshake_timestamp_beyond_the_local_clock_keeps_tsbpd_on_schedule`, `keepalives_carry_the_tsbpd_wrap_across_a_data_pause`, `wrap_period_ends_on_a_later_post_wrap_delivery`, `keepalive_keeps_the_wrap_period_open_while_a_pre_wrap_packet_is_held`, `keepalive_keeps_the_wrap_period_open_while_a_loss_is_unresolved`, and pbt `tsbpd_play_time_survives_the_wrap_across_keepalive_covered_pauses` tests. |
| Live TSBPD delivery order | Only the circular sequence head can become ready, including when source timestamps decrease; the order flag does not permit bypassing it. Readiness and the pending shutdown deadline inspect that head, not the receive window. This matches draft §7.1 and libsrt 1.5.7 `CRcvBuffer::isRcvDataReady`. Covered by `tsbpd_head_blocks_later_packets_with_earlier_timestamps`, `tsbpd_delivery_matches_a_sequence_ordered_queue`, `replayed_data_cannot_repeat_window_sized_delivery_work`, and `peer_shutdown_waits_for_the_sequence_head_not_the_minimum_timestamp`. |
| Receiver TLPKTDROP | Like libsrt (`core.cpp:5693-5703`, `buffer_rcv.cpp:677-692`), only a gap at the unread buffer head can expire when the first retained packet after it is due. Unread packets before a loss keep it recoverable, including with a future head, non-monotone timestamps or application backpressure. The connection alternates delivery and expiry within its existing packet/gap budgets. The `max(1.25 × latency, 1 s)` fallback applies only to a loss with no retained successor. Covered by `tlpktdrop_spares_a_loss_behind_a_future_head` and the independent `unread_head_keeps_a_later_loss_recoverable` libsrt differential calibration. |
| ACK/NAK and shutdown lifecycle | Full ACK numbers start at one and live in libsrt's 31-bit domain, rolling 0x7fff_ffff -> 0 (`CAckNo::incack`, common.h:728-735; core.cpp:8566-8571); zero is not reserved, since libsrt tells a Light ACK by its 4-byte length (core.cpp:8754-8766) and accepts and ACKACKs a Full ACK numbered 0. So a 24/28/32-byte ACK numbered 0 is accepted and acknowledged, and an ACKACK names a sent ACK when it lies no further behind the current number than the Full ACKs generated (zero only after the wrap). Covered by `a_full_ack_numbered_zero_gets_its_ackack_and_rtt_sample`, `ack_numbers_follow_libsrts_31_bit_domain_through_zero`, and `ackack_history_keeps_exact_identity_across_the_ack_number_wrap`. An ACKACK consumes the ACK record it matches and every older one, as libsrt's ACK window moves its tail past the match (window.cpp:82-140); an ACKACK that matches nothing (never sent, evicted, already acknowledged, or older than an acknowledged one) takes no RTT or drift sample and leaves ACK suppression alone (core.cpp:8994-9027), and the connection refuses it, so it is not banked as peer activity. Covered by `replayed_ackack_takes_no_second_rtt_or_drift_sample`, `ackack_consumes_every_older_ack_record` and `a_replayed_ackack_is_refused_without_an_rtt_sample`. An ACKACK suppresses periodic ACKs only after confirming the latest Full ACK, including reordered ACKACK protection; the receiver still reports a reopened buffer window. Oversized loss reports are clamped, local disconnect flushes ready TSBPD data, and Closing retransmits SHUTDOWN within its bounded timeout. A peer SHUTDOWN drains what was accepted for at most one inactivity timeout after the SHUTDOWN, however many KEEPALIVEs follow (libsrt counts a broken socket down with `m_iBrokenCounter`), still deferring to a deliverable tail's TSBPD deadline, and emits one terminal event; covered by `keepalives_cannot_hold_a_peer_shutdown_drain_open` and `a_drain_completed_by_the_inactivity_tick_emits_one_terminal_event`. Covered by receiver, close-state, parser, and property tests. |
| Sender pacing and idle traffic | Packet pacing accounts for the 16-byte SRT header and schedules the next send from the actual send time, preventing an idle backlog from bursting. Retransmissions are paced at the configured bandwidth on a schedule of their own, so a peer's loss reports cannot push retransmissions past that rate; unlike new data they repay missed slots, capped at one visit (32), so a transport waking once a millisecond is not held to one retransmission per wake. libsrt's `packData` paces new data and retransmissions on one `m_tsNextSendTime` (core.cpp:10250-10413); here the unpaced `send`/`send_shared` paths push the new-data schedule one period ahead per packet without waiting for it, so a shared schedule held a NAK right after a burst of N packets back N periods. With paced new data the two schedules together allow up to twice the configured rate. `INPUTBW` plus `OHEADBW` support maps a known source rate and 5–100% retransmission allowance to the effective pacing ceiling; explicit `MAXBW` retains libsrt precedence. Keepalives require outbound idleness. Covered by `test_packet_pacing_includes_srt_header_bytes`, `test_pacing_no_catch_up_burst_after_idle_gap`, `input_bandwidth_reserves_configured_overhead_for_retransmission`, `retransmissions_are_paced_at_the_configured_bandwidth`, `a_nak_right_after_an_unpaced_burst_is_answered_at_once`, and real-libsrt live interop. LiveCC follows draft-sharabayko-srt-01 §5.1.2 and libsrt `LiveCC`: every sent payload, original or retransmitted, feeds the payload average (libsrt `TEV_SEND` → `updatePayloadSize`), and the period `(average + header) × 10⁶ / MAX_BW` is recomputed on each ACK and RTO (`SenderBuffer::handle_ack`/`rto_expire`; libsrt `onAck`/`onRTO`) and on a bandwidth change, not on every send. libsrt skips Light and repeated Full ACKs; recomputing on them too, as the draft words it, is an intentional difference: when sends change the payload average between ACKs, the period follows it one ACK earlier. The period keeps a 1/65,536 µs fraction that successive sends carry; see *LiveCC payload average and pacing period* below. Covered by `livecc_averages_every_send_and_recomputes_the_period_on_ack_or_rto` and `pacing_carries_the_fractional_period`. |
| Key refresh | `KeyRefreshNeeded` is emitted once per refresh cycle and rearmed only after `provide_new_sek` begins pre-announcement. A refresh KMREQ without a local crypto context receives `KMRSP(NOSECRET)` immediately. Covered by `key_refresh_needed_is_emitted_once_until_sek_is_provided` and `refresh_kmreq_without_crypto_gets_nosecret_response`. The draft-vs-libsrt refresh cadence remains the intentional difference documented below. |
| Group receive gap | Like libsrt's group reader (`CUDTGroup::recv` delivers the lowest readable packet across members and counts what it passed over as dropped), a sequence no member delivers holds the receiving group only until the packet after it is due. Members release a packet once it is due. When the oldest pending packet's play time has passed on the member that delivered it, the group first collects members' queued releases, so a copy another member already released is delivered rather than skipped. It then skips to that packet and counts the skip (`skipped_receive_packets`). Without TSBPD and TLPKTDROP the group keeps waiting. Covered by `group_receiver_skips_a_sequence_every_member_lost` and `group_receiver_takes_a_sequence_another_member_still_holds`. |
| Bonded group admission | A pending group leg is retained until its handshake creates the sender buffer, then aligned when it becomes active; adding a late caller leg to an already active group no longer fails prematurely. A caller that sent GROUP refuses a CONCLUSION response without a GROUP extension before `Connected`, as libsrt's bonded initiator does (`SRT_REJ_GROUP`, `interpretSrtHandshake`); direct callers are unaffected. Covered by `late_pending_member_waits_for_handshake_before_sequence_alignment`, `caller_requires_a_group_response_only_when_it_sent_group`, `a_leg_without_a_group_report_is_refused_before_it_connects`, `a_response_without_group_identity_is_refused`, and two-way real-libsrt broadcast interop in `libsrt_broadcast_group_interoperates_with_rust_listener` and `rust_broadcast_group_interoperates_with_libsrt_listener`. A listener refuses a bonded CONCLUSION it cannot join with libsrt's reason (`interpretGroup`, core.cpp:3310-3475; `CUDTGroup::applyFlags`, group.cpp:642): `SRT_REJ_GROUP` (15) when bonded inputs are not accepted, for a type at or past `SRT_GTYPE_E_END`, for sync on message numbers (`GFLAG_SYNCONMSG`, which this stack does not implement), or for a mode or member conflict; `SRT_REJ_ROGUE` (4) for an ID without `SRTGROUP_MASK`, checked before the undefined type, which libsrt accepts but this stack cannot schedule and refuses locally with `SRT_REJ_GROUP`. These were all `BAD_MODE` (1405), an access-control code. The local 64-member limit (libsrt has none) answers `SRT_REJ_RESOURCE` (3). Covered by `bonded_conclusions_libsrt_refuses_carry_its_rejection_reasons` and `inbound_broadcast_member_capacity_rejects_racing_and_churn_joins`. |
| Outbound GROUP validity | libsrt's `interpretGroup` refuses a GROUP whose type is not below `SRT_GTYPE_E_END` (`SRT_REJ_GROUP`) or whose ID lacks `SRTGROUP_MASK` (`SRT_REJ_ROGUE`) (core.cpp:3317-3331), and `CUDTGroup::applyFlags` refuses `GFLAG_SYNCONMSG` (`SRT_REJ_GROUP`, group.cpp:642). An outbound GROUP must pass `GroupExtensionData::is_valid_for_libsrt`: `connect`, `set_group_extension` (now fallible) and `set_listener_group_extension` refuse another, and a listener configured with one through `ConnectionOptions` refuses bonded callers with `SRT_REJ_GROUP` (15) instead of emitting it; direct callers are unaffected. Received values are still decoded raw (`GroupType::Unknown`) for admission policy. Covered by `outbound_groups_libsrt_refuses_are_configuration_errors`, `listener_refuses_bonded_callers_when_its_own_group_is_invalid`, and `bonded_conclusions_libsrt_refuses_carry_its_rejection_reasons` (crafting the refused GROUP on the wire). |
| Message reassembly and DROPREQ | Multi-packet message reassembly is implemented: `send_message` fragments payloads exceeding the negotiated MTU, and the receiver's `MessageAssembler` buffers fragments and delivers complete messages. In live (TSBPD) mode this is an srt-rs extension libsrt 1.5.7 never emits: its sender refuses a message over one packet with `MN_XSIZE` (core.cpp:7003-7011). A libsrt receiver accepts it: no receive path checks the boundary flags against TSBPD (core.cpp), `CRcvBuffer::updateNonreadPos` makes only whole PB_FIRST..PB_LAST messages readable, `isRcvDataReady` times the message by its first packet, and `readMessage` copies fragments until PB_LAST (buffer_rcv.cpp:393-495, 708-730, 824-855). The reading application's buffer must hold the whole message; a smaller one (live apps commonly read `SRT_LIVE_MAX_PLSIZE`, 1456 bytes) gets a truncated copy and an error log (buffer_rcv.cpp:489-493). This is established from source, not exercised against libsrt. `DROPREQ` is fully implemented: the sender emits it when TLPKTDROP drops a message, and the receiver processes it by purging the affected sequence range and any in-progress reassembly. Sender-side TLPKTDROP is message-aware (drops all fragments of a message together). A DROPREQ with message number 0 names no message (an answer to a loss report below the sender's base, or a takeover skip) and may follow a report a later ACK overtook, so it gives up only the missing positions of its range and keeps every packet already received (`ReceiverBuffer::drop_missing_range`), as libsrt keeps received packets for every DROPREQ (`processCtrlDropReq`: nothing with TSBPD and TLPKTDROP, `KEEP_EXISTING` otherwise). A named message's DROPREQ still purges its range, because live srt-rs messages can span packets. Covered by `send_message_fragments_and_reassembles`, `dropreq_drops_receiver_message`, `an_unnamed_dropreq_keeps_packets_already_received`, `a_loss_report_an_ack_overtook_keeps_the_recovered_packet`, property tests (`fragmentation_reassembly_roundtrip`), and fuzz targets (`fuzz_message_reassembly`, `fuzz_connection_feed`). |
| Receive-side work bounds | Each receive entry point does work independent of the receive window (up to 65,536 packets). The loss list is a three-level lazy bitset, so classifying a wide gap or clearing a range costs a constant number of words. The expected sequence is the first loss or the frontier + 1, libsrt's ACK rule (core.cpp:8318-8358): a DROPREQ hole no longer pins the ACK. `drop_too_late` returns `Option<LossRange>` and inspects at most one gap at the unread buffer head, with one successor lookup and one deadline. The connection alternates popping ready packets and expiring that head gap, at most 64 packets/gaps per visit; a capped visit continues on `DeliveryContinue`. A DROPREQ retires its packets by page and 64-page block; storage is released at most 256 work units per visit on DATA, drop, forced advance and ACK ticks. A DROPREQ reaching behind the retained span is clipped to it. The group receiver finds its oldest pending payload in two ordered lookups. Covered by the per-finding tests named in docs/production-progress.md and by `receive_entry_points_do_window_independent_work`. |
| Send-side work bounds | Every send entry point a peer can trigger repeatedly does work independent of the send window (up to 65,536 packets); retirement, expiry, DROPREQ submission and overflow teardown are amortized O(1) per submitted packet. TLPKTDROP keeps a sequence-ordered record of each message it gave up until it retires, so a NAK into any fragment of a dropped message is answered by binary search over the records instead of a walk of the message's tombstones; libsrt answers a stale range from its reported bounds without reconstructing the message (core.cpp:9155-9207). Dropped messages retire on the cumulative ACK or, once their DROPREQs are out, at the next expiry pass without one, returning window storage and flow credit as libsrt's `sndDropTooLate` fake ACK does (core.cpp:6806-6870), so a peer that stops acknowledging after drops cannot wedge the sender. The full list is [Sender-side work bounds](#sender-side-work-bounds). |
| DATA message numbers | Normal message numbers roll `0x03ff_ffff` -> 1 on both the single-packet and fragmented send paths, never 0: libsrt's `MsgNo` rolling domain has minimum 1 (`packet.h:184`, `buffer_snd.cpp:234`), and message number 0 is the packet-filter control identity (`core.cpp:11082-11108`, `packetfilter.cpp`). Covered by `message_numbers_wrap_to_one_never_zero`. |
| Handshake peer-IP field | libsrt fills it with the address of the handshake's recipient (`CIPAddress::ntop`, core.cpp:3782 for the caller, 6011 for the listener) and a peer records the received value as its own local address, reported by `srt_getsockname` on an accepted socket and as the group member's `agent` (core.cpp:4983, 6055-6057, 3486; api.cpp:798-805); it never validates it. `SrtConnection::set_peer_address(SocketAddr)` replaces `set_ip_family`: the transport passes the peer's address, which sets the path family and fills the field of every INDUCTION, CONCLUSION and KM-failure handshake (rejections stay `0.0.0.0`; unset, the field is `0.0.0.0` as before). The field now uses libsrt's byte layout: four native words byte-swapped by `CPacket::toNetworkByteOrder` (packet.cpp:435-446), so on its little-endian hosts each 4-byte group is reversed (192.0.2.1 is sent as `01 02 00 c0`); srt-rs previously wrote and read plain octets. Covered by `handshakes_carry_the_peer_ip_the_transport_set` and `peer_ip_uses_libsrts_word_swapped_layout`. |
| Backup failover | Like libsrt (`group.cpp` `sendBackup_CheckIdleTime`, `sendBackupRexmit`), a Backup group replays its carrier's unacknowledged sends at their original sequences and source times before sending new payload. An active with unacknowledged data that hears nothing for `max(60 ms, 2·SRTT+4·RTTVar)` is demoted to Unstable when a standby takes over. Unlike libsrt's group buffer, the replay history is bounded by `MAX_BACKUP_HISTORY`. The new carrier counts newly evicted, still-unacknowledged packets in `total_dropped` (not `total_bytes_dropped`). Before replay it sends a DROPREQ for the whole unconfirmed prefix, including earlier drops whose ACK has not arrived, without recounting them. A later NAK into that prefix gets another DROPREQ. The skip requires negotiated live drop and enough receive window for the first DATA to expose the entire unconfirmed gap even if the DROPREQ is lost. A standby that cannot admit the skip or retained flight refuses takeover with `InvalidState`. Covered by the Backup failover and idle replay integration cases and `backup_takeover_across_the_history_bound_matches_a_bounded_buffer_model`. A takeover without a history gap moves the standby's send cursor to the group position, as libsrt's `overrideSndSeqNo` does, without proof of the standby receiver's base. That proof cannot come from the wire: neither libsrt (`updateIdleLinkFrom` sets the idle link's last ACK and ACKACK together, so `sendCtrlAck` has nothing to send) nor srt-rs (`ack_evidence_offset`) ACKs a group-advanced prefix on an idle link, and libsrt breaks a link whose ACK exceeds what it sent (`processCtrlAck`), which an idle libsrt Backup link has not. The receivers carry the safety instead. libsrt advances an idle Backup link to the active link's ACK on every ACK (`updateLatestRcv`), so a takeover starting at the sender's oldest unacknowledged packet never lands beyond its window. An srt-rs receiver advances idle legs only on group playout, which can trail the ACK by a window or more. An idle bonded leg (no retained DATA; unresolved losses, such as those a DROPREQ beyond the frontier records, do not count) with live drop and peer group metadata negotiated, whose first *authenticated* DATA lands beyond its window, therefore moves its base to `seq - window + 1`, as playout would. A conforming sender keeps its flight within one advertised window of its oldest unacknowledged packet, so this gives up only positions it will never send on that leg. libsrt instead breaks the connection there (`SEQUENCE DISCREPANCY`). Only AES-GCM authenticates DATA, so only a GCM leg (the default) rebases. Under AES-CTR (no tag) or plaintext, one forged beyond-window packet would rebase the leg; TLPKTDROP would then give up the gap, the group would skip to the forged position (`skip_given_up_gap`) and discard all genuine DATA as behind it, blacking out the group. CTR and plaintext legs therefore still drop beyond-window DATA, and the stall described in issue #212 remains open for them. Beyond-window DATA from a peer without group metadata is also still dropped. Covered by `backup_takeover_a_window_past_the_standby_receive_base_is_delivered`, `idle_bonded_leg_rebase_keeps_the_oldest_position_still_in_flight`, `beyond_window_data_from_an_unbonded_peer_is_not_rebased`, `beyond_window_data_on_an_unauthenticated_bonded_leg_is_not_rebased`, `tampered_gcm_data_beyond_the_window_is_not_rebased` and `idle_rebase_moves_only_a_receiver_retaining_nothing`. |
| Explicit live-only scope | `PEERERROR` and congestion warnings (CGWARNING) are accepted as peer activity and otherwise ignored, deliberately. In libsrt 1.5 (`core.cpp`) PEERERROR is sent only by `recvfile` on a file write failure, and its handler clears `m_bPeerHealth`, which only ends a blocking `sendmsg`/`sendfile` wait for send-buffer space with `MJ_PEERERROR`; CGWARNING is never sent (its one sender is commented out) and its handler scales the send interval by 1.125. A live-only session has no file transfer and no blocking send, so neither can mean anything to it; surfacing them as `ConnectionEvent` variants would break exhaustive matches in consumers (restream matches `ConnectionEvent` exhaustively) for messages no reference peer emits in live mode, and honouring CGWARNING would let any peer throttle a live sender. Covered by `peer_error_and_congestion_warning_leave_a_live_session_unchanged`. FileCC is not exposed. Packet filter/FEC (`PACKET_FILTER` flag, `ExtensionType::Filter`) is recognized in the handshake parser but never advertised and not implemented: a peer that *negotiates* filtering (a FILTER extension) is refused with `SRT_REJ_FILTER` rather than silently skipped, because a session whose two peers disagree about whether recovery filtering exists is worse than no session -- the same fail-closed rule the reference applies to an unhonourable filter negotiation. The `PACKET_FILTER` capability flag alone stays acceptable, matching the reference, which rejects the extension negotiation and not the advertisement. Rendezvous remains unsupported; caller/listener is the supported topology. Bonding balancing (group type 3) is parsed but rejected; Broadcast and Backup are the supported group modes. This is deliberate scope, not silent packet-decoding loss. |

Future changes in these areas require the focused protocol suite, property
suite, transport/lifecycle suites where applicable, and the dedicated libsrt
interop suite. If an upstream subtree pull supplies equivalent behavior,
retain the regression tests and replace the local implementation rather than
silently dropping the compatibility guarantee.

**Why patch locally instead of waiting for upstream:** this code carries real
stream encryption. All three are
small, mechanical, exactly-as-upstream-specified fixes (each issue file
already states the precise design direction) — the cost of patching now is
low and the cost of shipping with an open, self-identified Critical crypto
bug is not a tradeoff worth making for the sake of staying byte-identical
to upstream.

## Sender-side work bounds

A peer sends ACKs and NAKs as often as it likes, so every send-side path it
can make run once per datagram does work independent of the send window
(32 to 65,536 packets). `WorkCounters` (unit tests only) counts each loop;
the tests compare W = 32 / 8,192 / 65,536.

| Repeatable path | Work per call | Tests |
|---|---|---|
| NAK into a dropped message (F02) | Binary search over the sender's drop records (at most 17 probes at the maximum window); the message's tombstones are not walked. A NAK range reaching below the sender's base (`oldest_unacked`: drops retired without a peer ACK, or positions a Backup takeover skipped or never sent on this leg) is answered with one DROPREQ for that part of the range, message number 0, in O(1), and its retained rest is retransmitted, as libsrt's `processCtrlLossReport` answers a range below `m_iSndLastAck`, its peer or fake ACK (core.cpp:9150-9200); these share the `MAX_DROPREQ_PER_NAK` cap. Unlike libsrt, the part below the newest ACK the peer actually sent is skipped without a DROPREQ: such a report is stale (a later ACK overtook it), and answering it could cost the receiver a recovered packet. Only an ACK within one window of the base counts, so a stale or spoofed one far behind cannot wrap to read as ahead of the base, and nothing at or after the base is ever skipped. A report naming a position beyond what was sent is still rejected whole. | `a_singleton_nak_into_a_dropped_message_does_window_independent_work`, `a_nak_into_a_partly_acknowledged_dropped_message_names_its_retained_part`, `a_nak_into_retired_drops_is_answered_with_a_dropreq_for_the_range`, `a_nak_reaching_below_the_base_gets_a_dropreq_and_retransmits_the_rest`, `a_nak_an_ack_overtook_is_skipped_without_a_dropreq`, `a_stale_ack_far_behind_the_base_cannot_hide_positions_after_it`, `an_ack_beyond_a_window_behind_the_base_is_not_a_peer_ack`, `a_floor_ahead_of_the_base_never_hides_a_position_after_it`, `prop_sender_differential_state_machine` |
| Duplicate or non-advancing ACK (F03) | No visit of the output queue: only an ACK that retired something (or a TLPKTDROP drop) purges stale DATA from it. A purge is one in-place pass, at most `MAX_OUTPUT_QUEUE_ACTIONS` (8,192) visits, never one shift per removal. | `a_non_advancing_ack_does_not_rescan_queued_output` |
| Stale retransmission entries (F17) | Entries the cumulative ACK or TLPKTDROP made stale are compacted in place, a bounded pass per call: an ACK or tick checks 256, a NAK visit two per entry it queues, so the pass outruns the pushes and reaches the end (whole-window NAK/ACK cycles that nothing pops keep the list within two windows plus 1,024). `pop_retransmit` inspects at most 64 entries per call. | `a_nak_storm_then_acks_and_pops_does_window_independent_list_work`, `unpopped_nak_and_ack_cycles_keep_the_retransmission_list_bounded`, `retransmit_list_compaction_keeps_fifo_order`, `stale_retransmit_queue_is_compacted_at_a_bounded_threshold` |
| DROPREQ answer to a NAK (F17) | At most `MAX_DROPREQ_PER_NAK` (16) of the report's tombstone runs, picked by index from a rotating cursor; the rest are not rotated. | `a_nak_over_many_dropped_messages_picks_its_dropreqs_by_index` |
| NAK validation and commit | At most `MAX_NAK_POSITIONS_PER_VISIT` (4,096) positions to validate per visit (a report that validates within the visit also commits in it); a larger report continues on `RetransmitContinue`. | `a_large_nak_is_validated_then_queued_across_bounded_visits` |
| Repeated NAK for a recent retransmission (R1/S1, R6) | Queues nothing and counts no loss: a position retransmitted less than `max(SRTT, 20 ms)` before the report arrived is held back, because the peer sent that report before the retransmission could reach it. The peer's periodic NAK (every `max((RTT + 4·RTTVar)/2, 20 ms)`) re-reports after the interval, which re-sends. SRTT comes from the peer's ACKs, so the 20 ms floor (libsrt's minimum NAK period, `LiveCC` congctl.cpp:87) is what bounds a peer reporting a tiny RTT: at most one re-send of a position per 20 ms, within the configured bandwidth. The first real RTT report replaces the initial 100/50 ms estimate, as libsrt's `processCtrlAck` does (core.cpp:8926-8936), so the hold-back matches the path from the first ACK. libsrt's `checkRexmitRightTime` holds back for `RTT − 4·RTTVar` (core.cpp:9827-9862), nothing once the variance reaches a quarter of the RTT. | `a_repeated_nak_retransmits_each_loss_once_per_rtt`, `a_tiny_peer_rtt_does_not_collapse_the_repeat_hold_back`, `a_lost_retransmission_is_re_sent_once_rtt_feedback_exists`, `prop_sender_differential_state_machine` |
| Peer-triggered output while TX is blocked (S4) | A peer can send ACKs and NAKs faster than a transport with no TX capacity drains the output queue, whose overflow disconnects. Each answer waits at most once: one ACKACK, one `RetransmitContinue` arm, one retransmission per packet (a NAK naming a packet whose retransmission has not been submitted yet queues nothing), and at most one report's DROPREQ answers (`MAX_DROPREQ_PER_NAK`). A later request is answered once the waiting one has gone out; libsrt sends these as best-effort datagrams and never queues them. | `an_ack_storm_while_tx_is_blocked_keeps_one_ackack_waiting`, `a_nak_storm_while_tx_is_blocked_queues_each_retransmission_once`, `a_nak_storm_while_tx_is_blocked_keeps_one_continuation_waiting`, `a_nak_storm_into_dropped_messages_keeps_one_reports_dropreqs_waiting` |
| RTO probe | One candidate step: the probe runs only while something submitted is live and nothing is queued for retransmission, and TLPKTDROP tombstones only a prefix of the retained span, so the newest submitted packet is live. | `the_rto_probe_takes_one_candidate_step_under_adversarial_expiry_and_acks` |

`send_entry_points_do_window_independent_work` replays random streams of
sends, output polls, duplicate, stale and advancing ACKs, singleton, wide and
overlapping NAKs (into dropped messages once TLPKTDROP has run) and ACK, RTO
and retransmit timer ticks at all three windows against the same constants.

Four paths are amortized instead: cumulative-ACK retirement, sender expiry
(TLPKTDROP), DROPREQ submission and output-queue overflow teardown. Each
costs O(1) per submitted packet, because a packet is retired, expired,
reported dropped or released at teardown once; one call can still do Θ(K)
for the K packets it settles, and a peer cannot make it repeat. libsrt is
Θ(K) on the same operations: `CSndBuffer::ackData` and `dropLateData` step
over every block they release (buffer_snd.cpp:549-575, 654-690), a dropped
message's DROPREQ range is found by walking its blocks (`readData`,
buffer_snd.cpp:469-500), and `~CSndBuffer` frees each block
(buffer_snd.cpp:112-130). They are not indexed: settling a cumulative ACK
from per-page mark populations instead of visiting each retired packet (F07)
cost +13.9% instructions per steady-state packet, for work no peer can
repeat, and was dropped.

## Intentional compatibility differences

### Key-material refresh cadence

`KM_REFRESH_PERIOD` is `2^25` packets and `KM_PRE_ANNOUNCE_PERIOD` is 4,000
packets. Those are the SRT draft §6.1.6 recommendation and are kept as the
library defaults. libsrt instead ships operational defaults of `2^24` and
4,096 respectively (`HAICRYPT_DEF_KM_REFRESH_RATE` and
`HAICRYPT_DEF_KM_PRE_ANNOUNCE`).

Key refresh is independently scheduled in each direction, so this difference
does not change the wire format or prevent interoperation with libsrt. It does
mean an operator comparing packet-count logs will see this implementation
refresh half as often. Treat the constants as an intentional draft-aligned
default, not a claim of byte-for-byte libsrt operational behavior.

### LiveCC payload average and pacing period

The draft (§5.1.2) averages payload sizes as `7/8 * AvgPayloadSize + 1/8 *
PacketPayloadSize`; libsrt uses `avg_iir<128>`. This implementation follows
libsrt (`AVG_PAYLOAD_SIZE_IIR_LEN`), so its period moves at the reference's
pace. The draft's RTO step says to "follow the same steps as described in
method (1)" (the payload average); libsrt's `onRTO` recomputes the period,
as the ACK step does, and so does this implementation.

The draft calls `PKT_SND_PERIOD` the minimum interval. libsrt truncates it to
whole microseconds (`m_tdSendInterval`, core.cpp:8052), so whenever the
period has a fraction every interval is shorter than it and the rate exceeds
`MAX_BW`: at 2.5 µs, libsrt sends at 1.25 times the limit. This
implementation keeps the fraction and carries it across new-data sends, so
steady paced new data at a period of at least 1 µs averages exactly the
period, and a single interval can be up to 1 µs shorter than it. The carry
does not apply elsewhere: retransmissions keep their own schedule with the
period rounded up, a period below 1 µs is rounded (or left unpaced below
half of one), and the two schedules together can exceed `MAX_BW` (see the
sender pacing row above).

## Documentation language

Upstream's public rustdoc (`///`/`//!`) was written primarily in Japanese —
consistent with Shiguredo's own origin, but not with the rest of this
workspace (`srt-transport`/`srt-lifecycle`, written fresh here, are English
throughout) and not readable by most of the crates.io/docs.rs audience this
crate is being published to. Translated to English ahead of the open-source
release: `buf.rs`, `crypto.rs`, `error.rs`, `srt_connection.rs`,
`srt_handshake.rs`, `srt_packet.rs`, `srt_receiver.rs`, `srt_sender.rs`,
`stream_id.rs`, `time.rs` (`srt_group.rs` was already English — it just
lacked doc comments on 22 public items, also added). Every public item now
has an English doc comment; `cargo doc` output is 100% English.

This is not tagged with the per-line `// local patch (...)` marker the table
above uses — it touches doc comments pervasively throughout each file rather
than a handful of call sites, so a line-by-line marker isn't practical.
Recorded here instead, at the file level.

**Implication for `subtree pull`:** a future pull will likely surface merge
conflicts on any doc comment upstream also touches (most commonly if
upstream itself edits that Japanese text). Resolve by re-translating
upstream's updated text to English rather than reverting to Japanese, to
keep the crate's public docs consistently English. Internal (non-doc, `//`)
implementation comments were deliberately left as-is in the larger files and
may still contain Japanese — out of scope for this pass, since they don't
appear in rustdoc output; revisit if that inconsistency matters later.

## Crypto backend: pure-Rust RustCrypto stack, not aws-lc-rs

The vendored crate originally depended on `aws-lc-rs`, which pulls in
`aws-lc-sys` — a `cmake`+C-compiler native build step at compile time.
That's exactly the native-toolchain dependency this migration exists to remove:
the protocol core should not reintroduce libsrt's C/C++ build chain through its
crypto backend. Replaced
with pure-Rust [RustCrypto](https://github.com/RustCrypto) crates —
**all audited crates, no hand-rolled crypto primitives**:

| Primitive | Crate(s) |
|---|---|
| KEK derivation (PBKDF2-HMAC-SHA1) | `pbkdf2` + `sha1` |
| SEK wrap/unwrap (AES Key Wrap, RFC 3394) | `aes-kw` |
| Payload encryption (AES-CTR) | `ctr` + `aes`, driven via the `cipher` crate's traits |

**A real trap worth naming, since it's what made hand-rolling AES-CTR/
AES-KW look necessary in an earlier draft of this patch:** pinning older
`hmac`/`sha1`/`pbkdf2` (the versions that happen to line up with commonly-
seen tutorial examples) alongside current `ctr`/`aes-kw` pulls in **two
incompatible generations of the `cipher`/`aes` traits simultaneously**
(`cipher 0.4`/`aes 0.8` vs `cipher 0.5`/`aes 0.9`) — and it still compiles,
because Cargo allows multiple versions of the same crate to coexist across
separate parts of the dependency graph. It just means the AES-CTR path and
the AES-KW path end up on incompatible cipher-trait generations with no
single consistent `aes::Aes128`/`Aes256` type usable across both — which
is genuinely awkward, and an understandable reason to reach for hand-rolled
mode-of-operation code instead of untangling it. The actual fix is simpler:
bump `hmac`/`sha1`/`pbkdf2` to their current versions (`0.13`/`0.11`/`0.13`
at the time of this patch) so everything resolves onto one consistent
generation. Verified directly (a scratch `cargo build` with only these
deps) before applying this patch — single `aes`/`cipher` version each, no
duplicates.

**Live-verified against real libsrt, both directions, with actual encrypted
data exchange — not just handshake completion**, using Rust and native test
caller/listener binaries configured with the same passphrase and known payload:

- Rust caller (new crypto stack) → real libsrt listener: libsrt received
  and decrypted `"the quick brown fox jumps over the lazy dog 0123456789"`
  byte-for-byte correctly.
- Real libsrt caller → Rust listener (new crypto stack): same payload,
  same byte-exact match, other direction.

This is strong evidence by construction: AES-CTR is a keystream XOR — any
error in KEK derivation, SEK unwrap, or counter-block construction would
produce garbage ciphertext/plaintext, not a byte-exact match. A wrong
implementation essentially cannot pass this test by accident.

The existing `tests/test_crypto.rs` known-answer tests (independent
counter-block construction, byte-placement regression checks — see that
file's own header comment for why round-trip tests alone can't catch a
counter-block placement bug) were updated to call `ctr`/`aes` directly
instead of `aws_lc_rs`, preserving their original purpose: an
independently-reconstructed encryption path to compare against
`CryptoContext::encrypt`'s own output, not a like-for-like restatement of
the same code under test.

`aws-lc-sys`'s `cmake`+C-compiler build requirement (previously the
`aws-lc-rs` era's caveat in this section) no longer applies —
`crates/srt-protocol` now has zero native build dependencies.

## Fuzzing

The vendored crate ships four `libFuzzer` targets under `fuzz/`:
`fuzz_packet_decode`, `fuzz_handshake_decode`, the stateful
`fuzz_connection_feed`, and the transport admission target `fuzz_admission`.
The fuzz package is excluded from the main
workspace (`exclude = ["crates/srt-protocol/fuzz"]` in the root
`Cargo.toml`) and needing its own empty `[workspace]` table (see the
comment in `fuzz/Cargo.toml`) plus `cargo-fuzz` and a nightly toolchain,
neither installed by default in a fresh environment:

```sh
cargo install cargo-fuzz --locked   # once
cd crates/srt-protocol/fuzz
cargo +nightly fuzz run fuzz_packet_decode -- -max_total_time=60
cargo +nightly fuzz run fuzz_handshake_decode -- -max_total_time=60
cargo +nightly fuzz run fuzz_connection_feed  -- -max_total_time=60
cargo +nightly fuzz run fuzz_admission        -- -max_total_time=60
```

**Run record:** `fuzz_packet_decode` — clean across two runs (12.5M then
18.5M executions, ~31M total, zero crashes). `fuzz_handshake_decode` —
**found a real panic within the first few thousand of its first 12M+
executions** (see the [Local patches](#local-patches) table above for the
bug and fix), then clean for a further 8.75M executions after the fix.
This is the malformed-input evidence the release gate is intended to produce,
and it did its job on the first real run. CI runs bounded smokes for all four
targets; retained minimized corpora under `fuzz/corpus/` seed later runs.

## Pulling future upstream commits

```sh
git fetch shiguredo-srt develop
git subtree pull --prefix=crates/srt-protocol shiguredo-srt develop --squash
```

This performs a real merge against the squashed import history, so local
patches (above) will show as ordinary merge conflicts if upstream touches
the same lines — most likely because upstream fixed the same issue
themselves, in which case prefer upstream's version and drop the local
patch. Re-run `cargo test -p srt-proto -p pbt` after any pull, and
re-check the trimmed paths above (`crates/c-api`, `examples/`) in case
upstream reintroduces them — re-remove or reconsider case by case.

If the `shiguredo-srt` remote isn't configured in a fresh clone:

```sh
git remote add shiguredo-srt https://github.com/shiguredo/srt-rs.git
```

## Import-time upstream issue snapshot

At import time, `issues/` (open) vs. `issues/closed/` showed 27 closed
issues and roughly 20 open ones on `develop`, numbered up to `0069`. Only
0049/0050/0052 (above) were patched — they were the ones with direct,
concrete security implications identified at import. The original watch list
also named 0051, 0056, 0059, and 0066. This paragraph is provenance, not the
current project backlog: KM negotiation now fails closed, receive/flight
windows are bounded and configurable, and current release status is maintained
in the root [README](../../README.md) and [SECURITY.md](../../SECURITY.md).
Re-check upstream `issues/closed/` and every local patch after any
`subtree pull`; prefer an upstream fix and remove the local patch when the
behavior and regression coverage are equivalent.

## License and dependency audit

The original import used a manual dependency review. The repository now runs
`cargo deny check` in its root release gates, with policy and any review-dated
exceptions documented in `deny.toml` and
[`docs/dependency-exceptions.md`](../../docs/dependency-exceptions.md).

**Current state (post crypto-backend swap, see above):** dependencies are
`aes`, `aes-kw`, `cipher`, `ctr`, `hmac`, `pbkdf2`, `sha1`, plus their own
transitive deps (`cmov`, `cpubits`, `ctutils`, `digest`, `inout`, and
`typenum`/`generic-array`/`hybrid-array` already shared with this repo's
existing dependency tree), all pure Rust, all from crates.io. All license
expressions resolve to a term already in `deny.toml`'s `[licenses] allow`
list (MIT, Apache-2.0 both appear across this set). No GPL/copyleft term.
**Zero native (C/C++) build dependencies** — confirmed via a clean `cargo
build` with no `cc`/`cmake`/`jobserver` compilation step, unlike the
`aws-lc-rs` era below.

**Historical note (no longer applicable, kept for context):** the original
`aws-lc-rs` dependency pulled in `aws-lc-sys`, which built a C library via
`cmake` at compile time — a new native-build-tooling requirement (cmake +
a C compiler) separate from and in addition to this repo's existing
FFmpeg/libsrt static-build toolchain. This was the direct motivation for
the crypto backend swap documented above; it no longer applies.
