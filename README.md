# srt-rs

[![CI](https://github.com/krsna1729/srt-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/krsna1729/srt-rs/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Pure-Rust SRT (Secure Reliable Transport) workspace: a sans-I/O protocol
core, runtime-specific transport adapters, a runtime-neutral admission
policy layer, and an executable benchmark harness that compares the three
supported runtimes (Mio readiness baseline, Tokio managed async, Compio
io_uring completion) against each other on real loopback UDP traffic.

No C toolchain, no libsrt linkage — the entire stack is Rust
(`rust-toolchain.toml` pins 1.96.0).

## Crates

| Crate | Path | Role |
|---|---|---|
| [`srt-proto`](crates/srt-protocol) (library `srt_proto`) | `crates/srt-protocol` | Sans-I/O SRT protocol core: handshake (v4/v5), encryption, ACK/NAK/TSBPD, bonding groups, StreamID access control |
| [`srt-transport`](crates/srt-transport) | `crates/srt-transport` | Mechanism: per-runtime UDP adapters, bonded caller and opt-in logical-ingress groups, admission peer table, handoff message types, socket helpers, and ingress telemetry |
| [`srt-lifecycle`](crates/srt-lifecycle) | `crates/srt-lifecycle` | Policy: worker routing, group affinity, promotion ladder, SYN-cookie codec, terminal-state rule |
| [`srt-bench`](crates/srt-bench) | `crates/srt-bench` | Caller/listener binaries + bake-off harness across the three supported runtimes (mio, tokio, compio) |

Inside `crates/srt-protocol`: [`pbt/`](crates/srt-protocol/pbt)
(proptest suites, workspace member) and
[`fuzz/`](crates/srt-protocol/fuzz) (libFuzzer decode targets, excluded
from the workspace; needs `cargo-fuzz` + nightly).

## Architecture

Four crates, layered so that dependencies only ever point downward:

```
  ┌──────────────────────────────────────────────────────────────┐
  │ srt-bench          event loops · recv/send primitives ·      │
  │ (application)      task spawning · CLI · matrix & reporting  │
  └───────────┬──────────────────────────────────┬───────────────┘
              │                                  │
  ┌───────────▼──────────────────┐   ┌───────────▼───────────────┐
  │ srt-transport  (MECHANISM)   │──►│ srt-lifecycle  (POLICY)   │
  │                              │   │                           │
  │ owns things:                 │   │ owns no state:            │
  │  · PeerTable / AdmissionPeer │   │  · WorkerRouter           │
  │  · ManualTimerStore          │   │  · decide_promotion()     │
  │  · Handoff / WorkerMessage   │   │  · CookieKey (SYN cookie) │
  │  · IngressTelemetry          │   │  · is_terminal()          │
  │  · bind_reuseport, recvmmsg  │   │  · handshake identity     │
  │  · per-runtime Conn (feature)│   │                           │
  └───────────┬──────────────────┘   └───────────┬───────────────┘
              │                                  │
  ┌───────────▼──────────────────────────────────▼───────────────┐
  │ srt-proto (library: srt_proto) sans-I/O state machine   │
  │ SrtConnection · feed_recv_buf() → poll_output()/poll_event() │
  │ handshake · encryption · ACK/NAK/TSBPD · bonding · StreamID  │
  └──────────────────────────────────────────────────────────────┘
```

The split between the middle two crates is the load-bearing one:

* **srt-lifecycle takes values and returns decisions.** It owns no
  sockets, no clocks, and no protocol objects — time is passed *in*
  (`is_terminal(now, …)`), which is why its rules are testable without
  any I/O at all.
* **srt-transport owns things.** Live `SrtConnection`s, their timers, the
  fds. That is why the admission peer table lives there and not beside
  the policy it calls.

The protocol core performs **zero I/O**: callers feed datagrams in
(`feed_recv_buf`) and drain packets/events out (`poll_output`,
`poll_event`). Time is injected as `Timestamp` (µs since session start).
This makes the core testable without sockets and lets every runtime drive
it with its own native primitives — see `crates/srt-transport/README.md`
for why there is deliberately no lowest-common-denominator abstraction.
Consuming applications start from the layered `SessionConfig`,
`TransportConfig`, `AdmissionConfig`, `ListenerConfig`, and `CallerConfig`
surfaces. They include capability-resolved topology, batching, worker,
promotion, caller-pool, socket-budget, and cookie-routing policy alongside the
protocol settings. Presets remain freely overrideable, and raw
`ConnectionOptions`, prepared standard sockets, `PeerTable`, lifecycle policy,
and each runtime-native `Conn` stay public as supported escape hatches.

### Listener ingress strategies
A listener can accept many callers four different ways. All four are
implemented on all three supported runtimes, so a sweep compares
*strategies* rather than reporting where coverage happens to exist.

```
  per-port              shared-pool:K          reuseport-multi:K      reuseport-single:W
  ────────              ─────────────          ─────────────────      ──────────────────
  N sockets             K sockets              1 port, K sockets      1 port, K sockets
  N ports               K ports                SO_REUSEPORT           SO_REUSEPORT
  1 conn each           many conns each        kernel hashes flows    1 acceptor thread
                        no SO_REUSEPORT        acceptor == worker     + W worker threads

  :12345 ─ c0           :12345 ┬ c0 c4 c8      :12345 ┬ [acc0] ─┐     :12345 ─ [acceptor]
  :12346 ─ c1           :12346 ┼ c1 c5 c9             ├ [acc1] ─┤              │ promotes
  :12347 ─ c2           :12347 ┼ c2 c6 …              ├ [acc2] ─┼─ peers       │ every conn
  :…     ─ …            :12348 ┴ c3 c7                └ [acc3] ─┘              ▼
                                                                         [w0] [w1] [w2]
```

`--promotion` then decides which connections get their own connected
socket once they reach `Connected`. The modes nest:

```
  Never  ⊂  Relocate  ⊂  Bonded  ⊂  All
  │         │            │          │
  │         │            │          └─ every connection
  │         │            └───────────── every bonded leg
  │         └────────────────────────── only bonded legs whose group
  │                                     owner is another worker
  └──────────────────────────────────── nothing; affinity abandoned
```

Promotion buys independent scheduling and costs socket churn plus
SO_REUSEPORT group perturbation. Which way that trades is
**runtime-dependent** — measured, not assumed — which is the entire
reason `srt-bench` exists.

## Library quick start

Pin an audited repository revision and enable only the runtime used by the
application:

```toml
[dependencies]
srt-transport = { git = "https://github.com/krsna1729/srt-rs", rev = "<commit>", features = ["tokio"] }
```

```rust
use std::time::Duration;
use srt_transport::{ListenerConfig, TransportProfile};

let listener = ListenerConfig::builder("0.0.0.0:9000".parse()?)
    .latency(Duration::from_millis(120))?
    .profile(TransportProfile::HighDensity)
    .build()?;

// Call inside the selected runtime. The prepared policy, sockets, PeerTable,
// raw ConnectionOptions, and Conn constructors remain available for custom
// event loops or ownership models.
let listener = srt_transport::tokio_transport::bind_listener(&listener)?;
```

See [`crates/srt-transport/README.md`](crates/srt-transport/README.md) for
layering, profiles, capability resolution, admission limits, and escape hatches.
Listeners that select credentials, authorization, or GROUP policy from an
incoming StreamID should start with
[`docs/listener-admission-policy.md`](docs/listener-admission-policy.md). It
documents the exact pre-CONCLUSION hook window, composable typed overrides,
reuseport ownership, deferral, rejection, telemetry, and raw escape hatches.
Shared Owners take the same resolver through `Owner::listen_with_resolver`.

## Benchmark quick start

`srt-bench` is one binary: it runs a role, orchestrates a sweep of them,
and reports on the results. There is no shell harness to keep in sync.

```sh
# Sweep a matrix. One child process per role per cell; results append to TSV.
srt-bench matrix --runtimes mio,tokio,compio \
  --ingress per-port,shared-pool:4,reuseport-multi:4,reuseport-single:4 \
  --encryption plain,128,192,256 --connections 25 --reps 3 \
  --out scratch/base.tsv

# Median table, grouped by whichever dimensions answer your question.
srt-bench report scratch/base.tsv --by ingress,runtime

# Syscall / io_uring attribution for one pair (needs `perf`).
srt-bench sysprof --runtime compio --connections 150

# A single run, either role (connection *i* lives on port+i for per-port):
srt-bench runtime=mio mode=receiver 12000 13 120 --connections 4
srt-bench runtime=tokio mode=sender 127.0.0.1 12000 8 120 --connections 4
```

Each side prints one `STATS role=… backend=… …` line, and with `--out`
also appends a row to a TSV whose columns are defined once in
`harness::COLUMNS` — the process that has the numbers writes them, so no
downstream tool re-parses stdout. Field meanings:
[`crates/srt-bench/README.md`](crates/srt-bench/README.md).

Benchmark results are intentionally local: `--out` writes raw TSVs under the
gitignored `scratch/` directory. See [`docs/performance-loop.md`](docs/performance-loop.md),
[`docs/cpu-budget.md`](docs/cpu-budget.md), and [`docs/reading-results.md`](docs/reading-results.md)
for reproducible runs and result interpretation.

## Development

### Quality gate

All local quality checks are unified in `cargo xtask`. Install the git
pre-commit hook once, and every commit runs the fast checks (fmt, clippy,
complexity, rustdoc, typos) automatically:

```sh
cargo xtask install-hooks   # sets core.hooksPath to .githooks
```

The full CI suite and the fast pre-commit gate:

```sh
cargo xtask ci              # fmt, clippy, reportcard, doc, typos, test, loom, deny, package, fuzz-build
cargo xtask precommit       # fast gate only (fmt, clippy, reportcard, doc, typos)
```

Individual checks:

```sh
cargo xtask fmt             # rustfmt --check
cargo xtask lint            # clippy --workspace -D warnings
cargo xtask reportcard      # complexity ratchet and report (needs rust-code-analysis-cli)
cargo xtask doc             # rustdoc -D warnings
cargo xtask typos           # spellcheck (needs typos-cli)
cargo xtask test            # cargo nextest run --workspace, then doctests
cargo xtask loom            # loom concurrency models
cargo xtask deny            # cargo-deny: published + workspace policy
cargo xtask package         # dry-run crate package
cargo xtask geiger          # unsafe surface inventory (needs cargo-geiger)
```

External tools (`typos-cli`, `cargo-deny`, `rust-code-analysis-cli`,
`cargo-nextest`, `cargo-geiger`) are not
auto-installed. If missing, xtask prints the exact `cargo install` command
and fails.

The report card applies the same absolute limit to every in-scope function:
cyclomatic complexity 20 and cognitive complexity 15, configured in
the `[workspace.metadata.reportcard]` section of [`Cargo.toml`](Cargo.toml).
Totals, averages, and percentiles are
informational trend data; adding ordinary functions is fine when each function
stays within the limits.

### Workspace lints

Lint policy is centralized in the root `Cargo.toml` under
`[workspace.lints]`. Clippy's cognitive-complexity lint is configured at 15 in
`clippy.toml`, matching the report-card gate.

### Testing

```sh
cargo test -p srt-proto        # unit + integration + doctests
cargo test -p pbt                # property-based tests (proptest)
cargo test -p srt-lifecycle
cargo test -p srt-transport --all-features
cargo bench -p srt-proto       # criterion: core packet loop, loss/tsbpd scans
cargo bench -p srt-transport     # admission limits and deadline/index tradeoffs
```

Receiver progression authority and invariants are documented in
[`docs/receiver-progression-invariants.md`](docs/receiver-progression-invariants.md),
and the network/protocol/runtime/application latency decomposition is in
[`docs/telemetry-decomposition.md`](docs/telemetry-decomposition.md).

Kani proofs (`#[cfg(kani)] mod kani_proofs`, run by the `Kani bounded proofs`
CI job) check `DenseSlotArena` in `srt-transport` and bounded protocol state
in `srt-proto`. Over any 3 allocations and removals in `DenseSlotArena`: an
issued Socket ID resolves exactly while its session lives, IDs are distinct,
and the arena admits at most `max_slots` sessions; slot reuse and preferred IDs
get a new generation, so no earlier ID resolves again. Kani builds use a
2-slot routing floor instead of 64 so CBMC can model the arena.

In `srt-proto`, the harnesses check:
- sender RTO base-timeout bounds and monotonic timeout/backoff capping over 8
  expiries, `start` resetting accumulated backoffs, `stop` clearing on
  disarm, and pending-probe ownership;
- a fixed 128-bit range-bitset sequence (set, clear, full clear, full set) for
  change counts, population, concrete next-set/next-clear queries, and final
  membership at a symbolic probe;
- a concrete loss-bitmap insertion/removal spanning the 31-bit sequence wrap,
  with length and membership at a symbolic window probe; and
- a concrete sender packet-window slot collision across the wrap with
  retransmit-queue accounting.

Kani builds shrink the sender packet window to 4-slot pages and cap its
accepted window domain at 64 packets (16 pages, one summary word);
production keeps 64-slot pages and the 65,536-packet domain.

```sh
cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup
cargo kani -p srt-transport --lib -Z stubbing
cargo kani -p srt-proto --lib -Z stubbing
```

### Optional developer dependencies

Rust 1.96.0 is pinned by `rust-toolchain.toml`; `cargo test` needs no C
toolchain or libsrt. Install the distribution package `srt-tools` only when
running real-libsrt interoperability tests locally (it provides
`srt-file-transmit` and `srt-live-transmit`):

```sh
cargo test -p srt-bench --test libsrt_interop -- --test-threads=1 --nocapture
cargo test -p srt-bench --test libsrt_matrix -- --test-threads=1 --nocapture
```

The libsrt interoperability suite and the behavioral/conformance matrix
require matching libsrt tools and development headers. The matrix manifests
pinned reference versions and distinguishes SRT specification requirements,
libsrt quirks, and srt-rs implementation limits in
[`docs/interop-matrix.md`](docs/interop-matrix.md); recorded live runs are in
[`docs/live-interop-validation.md`](docs/live-interop-validation.md).

Fuzzing additionally needs nightly Rust and `cargo-fuzz`.

Fuzzing (decode paths must never panic on attacker input — they already
caught one real overflow, see `crates/srt-protocol/VENDOR.md`):

```sh
cd crates/srt-protocol/fuzz
cargo +nightly fuzz run fuzz_packet_decode    -- -max_total_time=60
cargo +nightly fuzz run fuzz_handshake_decode -- -max_total_time=60
cargo +nightly fuzz run fuzz_connection_feed  -- -max_total_time=60
cargo +nightly fuzz run fuzz_admission         -- -max_total_time=60
```

The stateful targets first establish a valid caller/listener pair and then drive
structured packet, timer, send, and drain action sequences. `fuzz.dict` seeds
SRT control/handshake fields; `fuzz_admission` additionally varies source
populations, capacity, routing, authorization, expiry, and malformed traffic.
Minimized corpora are retained under each target's `fuzz/corpus/` directory for
release runs.

### Protocol crate releases

The [release workflow](.github/workflows/release.yml) checks that a `v*` tag
matches the `srt-proto` version, then runs verification and a package dry run.
Pushing a tag never publishes to crates.io. To publish a verified revision,
manually dispatch the workflow with **publish** enabled. The crates.io
environment and its registry token are used only by that publish job, after
verification succeeds.


## Licensing

Workspace code is Apache-2.0 ([LICENSE](LICENSE), mirrored in each crate
directory). Third-party dependency licenses are audited in
[THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) and enforced by
`cargo deny check licenses` ([deny.toml](deny.toml)) — currently clean:
every registry package in `Cargo.lock` resolves to a permitted permissive
term.

Benchmarks write all raw output under `scratch/` (gitignored) — never
`/tmp` — so concurrent runs on shared machines don't clobber each other
or leak artifacts outside the repo.

## Notes

- `.cargo/config.toml` caps parallel rustc jobs at 8 (OOM guard on shared
  machines), selects the `mold` linker, and sets
  `-C target-cpu=x86-64-v3` so measurements exercise the instruction set
  the host actually has. Override jobs with `CARGO_BUILD_JOBS=N`. Never
  set `RUSTFLAGS` when building for measurement: a set value — even an
  empty one — *replaces* that list rather than merging with it.
- `--release` is the measurement profile (LTO, `codegen-units=1`, debug
  line tables for `perf`). `cargo build --profile quick` is the same
  optimisation level without LTO for a ~4x faster edit-compile loop; it
  is **not** valid for recorded numbers.
- `crates/srt-protocol/VENDOR.md` documents provenance (git-subtree import
  of [shiguredo/srt-rs](https://github.com/shiguredo/srt-rs)), every local
  patch applied on top, and how to pull future upstream commits.
- Smol, Monoio, and Glommio were removed from the supported runtime matrix
  in `b984c9e`; historical multi-runtime comparisons (for example
  `docs/cpu-budget.md`) are retained as pre-reduction records and are not
  reproducible against the current source.
