# libsrt behavioral/conformance regression matrix (issue #72)

This matrix records which live libsrt cells this repository verifies, how each
observable semantic is asserted, which cells block every change, and which run
on the scheduled full matrix. The existing black-box suite remains in
[`crates/srt-bench/tests/libsrt_interop.rs`](../crates/srt-bench/tests/libsrt_interop.rs);
the semantic matrix cells live in
[`crates/srt-bench/tests/libsrt_matrix.rs`](../crates/srt-bench/tests/libsrt_matrix.rs).

## Pinned reference implementations

| Image | Source revision | Built features | Purpose |
|---|---|---|---|
| `ghcr.io/<owner>/srt-rs-interop-libsrt-v1.5.4` | `a8c6b65520f814c5bd8f801be48c33ceece7c4a6` (tag `v1.5.4`) | OpenSSL-EVP, bonding, AEAD preview | Older pinned live version |
| `ghcr.io/<owner>/srt-rs-interop-libsrt-v1.5.7` | `899348d8318eb9a3c5a5b6ec43c4a1114288773a` (tag `v1.5.7`) | OpenSSL-EVP, bonding, AEAD preview | Current pinned live version |
| `ghcr.io/<owner>/srt-rs-interop-sid` | Debian sid source package | OpenSSL-EVP, bonding | Rolling distro drift detector |
| Ubuntu `srt-tools` job | Distro package | GnuTLS, no bonding/AEAD | Existing package baseline |

Both pinned images are built from
[`.github/containers/interop-libsrt.Dockerfile`](../.github/containers/interop-libsrt.Dockerfile)
with `LIBSRT_REF` at the full commit above and assert the checked-out commit
matches before compiling. The image sets `SRT_REQUIRE_INTEROP=1`,
`SRT_REQUIRE_BONDING=1`, and `SRT_REQUIRE_GCM=1` so a missing capability is a
failure, not a silent skip. The scheduled matrix runs both pinned versions.

## Classification vocabulary

Every cell in this document and its assertions are labeled with one of:

- **SRT spec** — required observable behavior from the SRT draft / wire
  handshake (HSv5 INDUCTION/CONCLUSION, StreamID/congestion extensions,
  rejection reasons, sequence/ACK progression, TSBPD/TLPKTDROP, ARQ).
- **libsrt interop quirk** — behavior of the reference implementation that is
  not necessarily a spec mandate, which srt-rs mirrors for interoperability
  (for example libsrt 1.5.4 omitting a default `live` CONGCTL extension,
  libsrt file-transmit returning non-zero after printing completion markers,
  and cryptographic key-refresh announcement ordering).
- **srt-rs implementation limit** — deliberate local/resource policy, not a
  claim about the SRT protocol: the 65,536-packet flow/receive window cap
  (`srt_proto::handshake::MAX_FLOW_WINDOW`), no rendezvous/WAVEAHAND support,
  no packet-filter recovery, no legacy 1.5.2–1.5.3 GCM layout, and live
  payload fragmentation via `send_message` being an srt-rs extension that
  libsrt receivers reassemble but libsrt senders refuse.

## Cell manifest

### Mandatory cells (run on every change)

| Cell | Test | Semantics asserted | Classification |
|---|---|---|---|
| Caller↔listener plaintext | `libsrt_matrix::mandatory_caller_listener_wire_state_stats_teardown` | Real libsrt caller HSREQ fields (version, TSBPD SND/RCV flags, 150/150 ms latency, StreamID, default 8192 flow window); Rust HSRSP negotiated 150/150 ms delay and `live` CONGCTL; Listening→Connected→Closing→Disconnected transition; contiguous DATA sequence; ACK sequence advances to last+1; receiver stats count unique packets/ACKs with zero loss/retransmit; send direction counters remain zero; Rust SHUTDOWN emission. | SRT spec + libsrt default-CONGCTL quirk |
| Correct/wrong/missing passphrase | `libsrt_matrix::mandatory_encryption_passphrase_fail_closed`; existing `libsrt_interop::*aes*` cells | Matching AES-128/256-CTR and KM refresh both directions (existing); wrong passphrase returns wire KMRSP `BadSecret` and never connects/delivers; missing caller passphrase returns `NoSecret` rather than plaintext downgrade; encrypted libsrt listener rejects plaintext Rust caller with empty stdout. | SRT spec |
| StreamID, congestion, rejection reasons | `libsrt_matrix::mandatory_stream_id_congestion_and_rejection_reasons`; existing `libsrt_interop::*stream_id*` | Admission request carries caller StreamID and never a conflicting congestion mode; Rust CONCLUSION response declares `live`; denied StreamID emits wire REJECTED with exact reason `1401` (`UNAUTHORIZED`), no Connected/Data; `srt-file-transmit` declares `file` on the wire. | SRT spec + libsrt 1.5.4 default-omission quirk |
| Shutdown and reconnect both directions | `libsrt_matrix::mandatory_shutdown_and_reconnect_both_directions` | Sequential libsrt callers on one Rust listener UDP port each connect, deliver distinct payloads, observe Closing and Disconnected, emit SHUTDOWN, and negotiate a fresh starting sequence (not the prior connection's ISN); Rust caller to libsrt listener sends exactly N packets, receives peer ACKs, enters Closing/Disconnected, and reconnects cleanly on a second listener. | SRT spec |
| Loss recovery (existing) | `libsrt_interop::libsrt_caller_recovers_payload_under_5pct_loss`, `rust_caller_recovers_payload_under_5pct_loss` | Deterministic 5% DATA loss recovered byte-exact both directions (stats-level assertions in extended loss cell). | SRT spec |

### Extended cells (scheduled full matrix)

| Cell | Test | Semantics asserted | Classification |
|---|---|---|---|
| AES-GCM fail-closed gate | `libsrt_matrix::extended_gcm_interop_or_fail_closed_gate`; existing GCM tests | With AEAD libsrt: Rust GCM KMREQ observed, GCM transfer byte-exact in both directions, and Rust sender/receiver DATA statistics match UDP datagram lengths including the 16-byte GCM tag. Without AEAD: `SRT_REQUIRE_GCM=1` fails the cell; otherwise a GCM-required Rust caller still advertises GCM in KMREQ and must fail closed (never Connected, empty peer output) rather than downgrade. | SRT spec + srt-rs legacy-GCM/implementation limit |
| Encrypted listener startup under delay and loss | `libsrt_matrix::extended_encrypted_listener_sender_startup_under_delay_and_loss` | C listener sends as soon as it accepts. A proxy adds 100 ms one way in each direction and drops the first listener DATA datagram. Rust must connect and receive the exact payload; the proxy must observe retransmission. | SRT spec |
| TSBPD delivery timing | `libsrt_matrix::extended_tsbpd_delivery_timing` | 300 ms negotiated receiver delay: first DataReceived occurs 150–1200 ms after wire DATA arrival, delivery times monotonic, stats report ≥300 ms negotiated delay. | SRT spec |
| TLPKTDROP | `libsrt_matrix::extended_tlpktdrop_late_packet_semantics` | Proxy drops one sequence's every transmission; receiver reports loss + dropped, skips exactly that gap, delivers remaining ordered payload with visible +2 sequence gap. | SRT spec |
| Loss, reorder, retransmit | `libsrt_matrix::extended_loss_reorder_retransmit_semantics` | Deterministic DATA drop + adjacent packet swap; libsrt retransmits with R flag observed, receiver reports lost/retransmitted/NAK, Rust ACK sequence progresses past its first value, output byte-exact and strictly sequence-ordered. | SRT spec |
| Timestamp wrap/drift | `libsrt_matrix::extended_timestamp_wrap_semantics`; `receiver-differential` job | Proxy rewrites handshake/DATA timestamps across the 32-bit wrap; observed wire timestamps decrease at wrap, all payloads deliver in order with zero loss/drop. A pinned libsrt 1.5.7 receiver differential also checks exact deadlines, order, and payload over 12 synthetic rollovers. ACKACK-driven clock drift is not covered. | SRT spec |
| Message + stream semantics | `libsrt_matrix::extended_message_and_stream_semantics`; existing max-payload and `send_message` cells | libsrt message-API caller sends three distinct messages → Rust preserves three message boundaries, message numbers advance, DATA positions are Single; Rust `send_message` fragments 2500 bytes into First/Last packets and libsrt reassembles one 2500-byte message. | SRT spec + srt-rs live-fragmentation extension |
| Broadcast group | `libsrt_matrix::extended_broadcast_group_semantics`; existing broadcast cells | libsrt two-leg Broadcast group: wire GROUP type 1 echoed, two active legs, one logical deduplicated payload. | SRT spec (bonding) |
| Backup group | `libsrt_matrix::extended_backup_group_semantics` (`fixtures/libsrt_backup_caller.c`) | libsrt two-leg Backup group: wire GROUP type 2 echoed, two legs with exactly one active and one standby, one logical payload delivered. | SRT spec (bonding) |
| Backup replay during outage | `libsrt_matrix::extended_backup_group_idle_replay`, `extended_backup_group_forward_outage` | Cut both directions or just the forward direction on the active leg. The standby must replay the outstanding tail without another application write; the C listener receives the prefix and tail exactly once and in order. A deterministic protocol test verifies that a duplicate ACK and KEEPALIVE do not postpone replay, but an advancing ACK does. | SRT spec (bonding) |
| Rendezvous | `libsrt_matrix::extended_rendezvous_handler_is_fail_closed` | Crafted WAVEAHAND fed to a Rust listener: state remains non-Connected and no response is emitted. | srt-rs implementation limit (unsupported) |
| Flow-window bound | documented here; protocol unit tests pin `MAX_FLOW_WINDOW` clamping | 65,536 packets is an srt-rs implementation/resource limit, not an SRT wire limit. | srt-rs implementation limit |

### Existing 34-test suite

All pre-existing tests in `libsrt_interop.rs` remain required and are part of
the full matrix; they cover file-transmit caller, live UDP-source callers,
AES-128/256, key refresh, wrong passphrase both directions, StreamID policy,
INPUTBW/OHEADBW, Compio Owner direct and bonded callers, and group topology
collision/receiver-group identity. They are run unchanged.

## Skip and fail-closed rules

- Local `cargo test -p srt-bench --test libsrt_matrix` skips cells cleanly
  when `srt-live-transmit`/`srt-file-transmit` or the C fixture SDK is absent;
  `SRT_REQUIRE_INTEROP=1` turns absence into failure.
- `SRT_REQUIRE_BONDING=1` turns missing bonding into failure (new group
  fixtures also exit 77 when libsrt exposes group declarations without the
  implementation).
- `SRT_REQUIRE_GCM=1` makes the GCM capability check fail closed. When the
  flag is unset and the local libsrt lacks AEAD, the cell still verifies that
  a GCM-required Rust caller fails without downgrade.
- Tests never fabricate a pass when a binary is absent: skip status is logged
  as `INTEROP_CELL cell=<id> status=skip reason=...`; pass as
  `INTEROP_CELL cell=<id> status=pass`.

- `SRT_INTEROP_PKG_CONFIG` explicitly selects the SDK for matrix C fixtures,
  with no fallback to system libsrt. See the
  [Robotweax Transport recipe](live-interop-validation.md#robotweax-v052-live-matrix)
  for matching CLI and fixture providers.

## CI structure

- Every change: existing `libsrt-interop`/`libsrt-interop-sid` jobs, plus a
  mandatory job that builds the pinned v1.5.7 image from
  `.github/containers/interop-libsrt.Dockerfile` in the job (`load: true`)
  and runs `libsrt_matrix` filtered to `mandatory_`. It does not pull a
  pre-published GHCR image, so PR CI does not depend on post-merge publish.
- Scheduled/manual: full `libsrt_interop` plus full `libsrt_matrix` matrix on
  pinned v1.5.4 and v1.5.7 images, alongside the existing receiver
  differential (pinned libsrt 1.5.7 source, 10,000 cases + sanitizers).
- Image workflow `.github/workflows/interop-image.yml` validates pinned
  images and publishes both pinned images plus the rolling Debian sid image;
  `.github/containers/interop-sid.Dockerfile` remains the rolling distro drift
  detector.
