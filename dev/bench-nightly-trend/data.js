window.BENCHMARK_DATA = {
  "lastUpdate": 1797417868995,
  "repoUrl": "https://github.com/krsna1729/srt-rs",
  "entries": {
    "Benchmark": [
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "id": "cae714ec6f7ab88f183671c95e911738df1d3254",
          "message": "ci(bench): chart a fixed trend plan that always finishes\n\nProblem: neither benchmark trend has moved since 2026-10-13.\n- Bench nightly charted throughput-matrix.plan (768 cells) only when it\n  finished inside a 5h box; it never did (about 510 cells, mio and tokio\n  only), so the chart step was skipped every night (6 of 6 checked).\n- Bench weekly ran breadth (~40 min), a 3h throughput box and a fixed\n  150-minute full-matrix slice: 370+ minutes against the 360-minute job\n  limit, so it was cancelled 3 weeks running before charting anything.\n\nChange:\n- New docs/plans/throughput-trend.plan: 48 cells (3 runtimes x 2 ingress\n  x 2 encryption x 200/1200 connections x 1/4 Mbit/s) with\n  throughput-matrix.plan's fixed baseline. Both workflows run it with no\n  time box and chart only it: every point is the same cells measured to\n  completion. Nightly runs 1 rep, weekly 3.\n- The exploratory runs (nightly throughput-matrix sweep, weekly\n  full-matrix slice) get the job time left, minus 20 minutes for the\n  report/chart/upload steps, instead of fixed boxes. They keep their TSV\n  artifacts and never chart.\n- The trend charts get fresh gh-pages series, dev/bench-nightly-trend and\n  dev/bench-weekly-trend: dev/bench-nightly holds three 2026-10 points\n  from throughput-matrix.plan under the same per-runtime names, and\n  mixing them would draw a false step.\n- Weekly no longer runs throughput-matrix.plan: it duplicated the nightly\n  exploration at the same rep count.\n\nEvidence:\n- Last completed nightly (run 41392028037): 508 throughput cells in 5h;\n  steps before the sweep take 16 minutes.\n- Local (this host, release srt-bench): throughput-trend.plan --reps 1\n  ran 48 cells (96 rows) in 1,807 s, exit 0; the github-benchmark report\n  gives one median pkt/s series per runtime (compio 12,094; mio 35,633;\n  tokio 22,937).",
          "timestamp": "2026-11-03T06:14:21Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/cae714ec6f7ab88f183671c95e911738df1d3254"
        },
        "date": 1793711962892,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 29147.6,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 74680.6,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 46997.5,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "9fecafab7b3b0ecc30e5f06c4f39bf5ddac53a5c",
          "message": "ci(bench): chart a fixed trend plan that always finishes (#182)\n\nProblem: neither benchmark trend has moved since 2026-10-13.\n- Bench nightly charted throughput-matrix.plan (768 cells) only when it\n  finished inside a 5h box; it never did (about 510 cells, mio and tokio\n  only), so the chart step was skipped every night (6 of 6 checked).\n- Bench weekly ran breadth (~40 min), a 3h throughput box and a fixed\n  150-minute full-matrix slice: 370+ minutes against the 360-minute job\n  limit, so it was cancelled 3 weeks running before charting anything.\n\nChange:\n- New docs/plans/throughput-trend.plan: 48 cells (3 runtimes x 2 ingress\n  x 2 encryption x 200/1200 connections x 1/4 Mbit/s) with\n  throughput-matrix.plan's fixed baseline. Both workflows run it with no\n  time box and chart only it: every point is the same cells measured to\n  completion. Nightly runs 1 rep, weekly 3.\n- The exploratory runs (nightly throughput-matrix sweep, weekly\n  full-matrix slice) get the job time left, minus 20 minutes for the\n  report/chart/upload steps, instead of fixed boxes. They keep their TSV\n  artifacts and never chart.\n- The trend charts get fresh gh-pages series, dev/bench-nightly-trend and\n  dev/bench-weekly-trend: dev/bench-nightly holds three 2026-10 points\n  from throughput-matrix.plan under the same per-runtime names, and\n  mixing them would draw a false step.\n- Weekly no longer runs throughput-matrix.plan: it duplicated the nightly\n  exploration at the same rep count.\n\nEvidence:\n- Last completed nightly (run 41392028037): 508 throughput cells in 5h;\n  steps before the sweep take 16 minutes.\n- Local (this host, release srt-bench): throughput-trend.plan --reps 1\n  ran 48 cells (96 rows) in 1,807 s, exit 0; the github-benchmark report\n  gives one median pkt/s series per runtime (compio 12,094; mio 35,633;\n  tokio 22,937).",
          "timestamp": "2026-11-03T13:22:11Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/9fecafab7b3b0ecc30e5f06c4f39bf5ddac53a5c"
        },
        "date": 1793789134668,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 24828.1,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 57042.6,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 38240.8,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "9fecafab7b3b0ecc30e5f06c4f39bf5ddac53a5c",
          "message": "ci(bench): chart a fixed trend plan that always finishes (#182)\n\nProblem: neither benchmark trend has moved since 2026-10-13.\n- Bench nightly charted throughput-matrix.plan (768 cells) only when it\n  finished inside a 5h box; it never did (about 510 cells, mio and tokio\n  only), so the chart step was skipped every night (6 of 6 checked).\n- Bench weekly ran breadth (~40 min), a 3h throughput box and a fixed\n  150-minute full-matrix slice: 370+ minutes against the 360-minute job\n  limit, so it was cancelled 3 weeks running before charting anything.\n\nChange:\n- New docs/plans/throughput-trend.plan: 48 cells (3 runtimes x 2 ingress\n  x 2 encryption x 200/1200 connections x 1/4 Mbit/s) with\n  throughput-matrix.plan's fixed baseline. Both workflows run it with no\n  time box and chart only it: every point is the same cells measured to\n  completion. Nightly runs 1 rep, weekly 3.\n- The exploratory runs (nightly throughput-matrix sweep, weekly\n  full-matrix slice) get the job time left, minus 20 minutes for the\n  report/chart/upload steps, instead of fixed boxes. They keep their TSV\n  artifacts and never chart.\n- The trend charts get fresh gh-pages series, dev/bench-nightly-trend and\n  dev/bench-weekly-trend: dev/bench-nightly holds three 2026-10 points\n  from throughput-matrix.plan under the same per-runtime names, and\n  mixing them would draw a false step.\n- Weekly no longer runs throughput-matrix.plan: it duplicated the nightly\n  exploration at the same rep count.\n\nEvidence:\n- Last completed nightly (run 41392028037): 508 throughput cells in 5h;\n  steps before the sweep take 16 minutes.\n- Local (this host, release srt-bench): throughput-trend.plan --reps 1\n  ran 48 cells (96 rows) in 1,807 s, exit 0; the github-benchmark report\n  gives one median pkt/s series per runtime (compio 12,094; mio 35,633;\n  tokio 22,937).",
          "timestamp": "2026-11-03T13:22:11Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/9fecafab7b3b0ecc30e5f06c4f39bf5ddac53a5c"
        },
        "date": 1793875556164,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 29104,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 70074.2,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 48889,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "9fecafab7b3b0ecc30e5f06c4f39bf5ddac53a5c",
          "message": "ci(bench): chart a fixed trend plan that always finishes (#182)\n\nProblem: neither benchmark trend has moved since 2026-10-13.\n- Bench nightly charted throughput-matrix.plan (768 cells) only when it\n  finished inside a 5h box; it never did (about 510 cells, mio and tokio\n  only), so the chart step was skipped every night (6 of 6 checked).\n- Bench weekly ran breadth (~40 min), a 3h throughput box and a fixed\n  150-minute full-matrix slice: 370+ minutes against the 360-minute job\n  limit, so it was cancelled 3 weeks running before charting anything.\n\nChange:\n- New docs/plans/throughput-trend.plan: 48 cells (3 runtimes x 2 ingress\n  x 2 encryption x 200/1200 connections x 1/4 Mbit/s) with\n  throughput-matrix.plan's fixed baseline. Both workflows run it with no\n  time box and chart only it: every point is the same cells measured to\n  completion. Nightly runs 1 rep, weekly 3.\n- The exploratory runs (nightly throughput-matrix sweep, weekly\n  full-matrix slice) get the job time left, minus 20 minutes for the\n  report/chart/upload steps, instead of fixed boxes. They keep their TSV\n  artifacts and never chart.\n- The trend charts get fresh gh-pages series, dev/bench-nightly-trend and\n  dev/bench-weekly-trend: dev/bench-nightly holds three 2026-10 points\n  from throughput-matrix.plan under the same per-runtime names, and\n  mixing them would draw a false step.\n- Weekly no longer runs throughput-matrix.plan: it duplicated the nightly\n  exploration at the same rep count.\n\nEvidence:\n- Last completed nightly (run 41392028037): 508 throughput cells in 5h;\n  steps before the sweep take 16 minutes.\n- Local (this host, release srt-bench): throughput-trend.plan --reps 1\n  ran 48 cells (96 rows) in 1,807 s, exit 0; the github-benchmark report\n  gives one median pkt/s series per runtime (compio 12,094; mio 35,633;\n  tokio 22,937).",
          "timestamp": "2026-11-03T13:22:11Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/9fecafab7b3b0ecc30e5f06c4f39bf5ddac53a5c"
        },
        "date": 1793961948098,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 30748.5,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 74281.6,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 47548.3,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "id": "91eeef82a2c0dd0e3f1263ab0a8e062af572d8d2",
          "message": "Record Robotweax rekey cause as unestablished\n\nThe interop record stated why Robotweax's encrypted callers fail as fact.\nThe trace shows only a post-connect same-index KMREQ with a new salt and\nSEK; whether Robotweax is reacting to this receiver's handshake KMRSP is\nnot established. Reword the risk item to the observation.\n\nEvidence: documentation only.",
          "timestamp": "2026-11-06T14:09:36Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/91eeef82a2c0dd0e3f1263ab0a8e062af572d8d2"
        },
        "date": 1794048313938,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 25574.9,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 58762.6,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 39703.1,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "5f5c566e9bff7c7c5ffabd1ca02365c876ece8f3",
          "message": "perf(protocol): bound receive-side work per datagram, tick and group poll (F01, F04, F09-F13) (#188)\n\n* test(protocol): count receive-side loop work in one WorkCounters snapshot\n\nProblem: the receiver's work bounds were measured by four ad-hoc counters\nthat disagreed on what they count. `receive_expected_sequence_scans`\ncounted scan invocations, not iterations; `loss_detection_steps` counted\nlogical gap positions, not operations; `delivery_time_checks` and the\nthread-local `LOSS_WORDS_TOUCHED` lived in different places, and nothing\ncounted packet-slot probes, successor lookups, loss enumeration, group\npending-key scans or released payloads. A per-entry-point bound could not\nbe stated, let alone asserted.\n\nChange: add `test_support::WorkCounters`, a scalar-only, thread-local\nsnapshot/reset of nine counters (packet-slot probes, bitmap data and\nsummary words, successor and deadline probes, loss entries visited,\nfrontier steps, group pending keys visited, released chunks). The\n`count_work!` macro increments them inside each loop iteration and\nexpands to nothing unless the crate is built for its own tests or with\n`test-support`. The four old counters are removed and their tests now\nread the snapshot; the classification-step asserts check `total_lost`,\nwhich is the same quantity.\n\nEvidence: `cargo test -p srt-proto -p pbt` passes; `cargo check -p\nsrt-proto` (no features) builds the counting sites away with no unused\nwarnings.\n\n* fix(protocol): classify a wide DATA gap in constant bitmap work (F11)\n\nProblem: `detect_losses` inserted the interval a far-ahead DATA exposes\nby walking one loss-bitmap data word, and updating one summary word, per\n64 positions. One DATA at base + W - 1 cost 2,049 bitmap words at the\n65,536-packet window. The existing test pinned that cost as its \"bound\"\n(1,024/1,025 data-word visits), so it protected nothing.\n\nChange: add `RangeBitset`, a three-level bitset (data words, per-block\nnonzero/full word masks with a kept population, and top-level block\nmasks). A mask bit is authoritative, so assigning a range rewrites at most\ntwo partial words, two partial blocks' masks and the top masks; covered\nwords and blocks keep stale contents until a point update reopens them.\nRange counts and next-set/next-clear searches are bounded the same way.\n`LossBitmap` now stores its circular window in one, so classifying,\nclearing or testing loss positions no longer depends on the gap width.\n\nEvidence: `wide_gap_classification_work_is_window_independent` measures\nthe bitmap words of one wide-gap receive at W = 32 / 8,192 / 65,536 with\nan aligned and an unaligned ISN against a limit of 32: before 3/4,\n257/258, 2,049/2,050 (failed); after 9/14, 13/18, 13/18. Reverting\nwhole-word assignment to a per-word loop fails it again (517 / 4,101).\n`RangeBitset` is checked against a model under random range and point\nupdates at capacities 64 to 65,536. Heap: 8,592 bytes at the maximum\nwindow (was 8,320), 1,088 at the default (budget 1,100).\n\n* fix(protocol): bound periodic NAK bitmap reads by the runs reported (F09)\n\nProblem: the periodic NAK's output cap did not bound its bitmap reads.\nAt most eight losses were collected through `iter()`, which reads every\ndata word; longer lists walked every word from the resume point through\nthe window, empty words included. One far loss cost 1,089 bitmap words at\nthe 65,536-packet window; nine sparse losses cost 1,610.\n\nChange: walk runs with `RangeBitset::next_one` / `next_zero`, which use the\nword and block masks to jump over empty and full stretches, so each\nreported run costs a constant number of word reads however far apart the\nruns are or however long one is. The eight-loss sort path and its\n`emit_sorted_runs` helper go: the run walk is already ordered.\n\nEvidence: `periodic_nak_bitmap_reads_scale_with_runs_not_window` checks\none far loss, nine sparse losses, one window-wide run and an alternating\nlist cut after 16 runs at W = 32 / 8,192 / 65,536 against 24 words per\nrun (+1). Before: far 3 / 193 / 1,089, sparse 6 / 267 / 1,610, dense\n6 / 129 / 1,025 (failed). After: far 16 / 19 / 20, sparse 62 / 104 /\n118, dense 14 / 8 / 8, alternating 101 / 108 / 108. Scanning word by word\nto the next run fails it again (603 at 65,536).\n\n* fix(protocol): derive the expected sequence after a head repair (F12)\n\nProblem: when expected DATA repaired a loss, `advance_expected_seq` probed\nthe packet window one position at a time through the retained suffix.\nReceiving 1..W-1 with future deadlines and then 0 cost W frontier steps\nand W + 3 slot probes (65,539 at the 65,536-packet window). It also\nstopped at any position that was neither a packet nor a loss, so a\nDROPREQ hole between two repaired losses pinned the ACK there for good.\n\nChange: the next expected sequence is the oldest loss, or the position\nafter the classification frontier when nothing is missing -- libsrt's\nfirst-loss-or-next ACK position (`getFirstNoncontSequence`). Both are\nconstant-work lookups now that the loss list answers `first()` from its\nmasks.\n\nEvidence: `filling_the_head_hole_does_not_scan_the_retained_suffix` at\nW = 32 / 8,192 / 65,536, limit 0 frontier steps and 8 slot probes:\nbefore 32 / 8,192 / 65,536 steps (failed), after 0 steps and 2 probes at\nevery window; restoring the probe loop fails it again.\n`dropped_positions_between_repaired_losses_do_not_pin_the_ack` pins the\nACK fix: the old loop left the ACK at 103, now 106.\n\n* fix(protocol): inspect only the head gap on a TLPKTDROP tick (F01)\n\nProblem: `drop_too_late`, run on every connected ACK tick, enumerated\nevery loss, and for each one looked up the retained successor and\ncomputed its deadline, then collected, removed and re-hashed the expired\npositions and stepped the expected sequence through them. One DATA a\nwindow ahead with a far-future timestamp left W - 1 losses that every\nnot-yet-due tick re-walked: 65,535 loss entries, successor lookups and\ndeadline evaluations per tick at the 65,536-packet window.\n\nChange: like libsrt's TSBPD loop (`CUDT::tsbpd` checks the first valid\npacket after the head gap, core.cpp:5673-5703), inspect only the head\ngap: one successor lookup and one deadline decide every loss in it, the\ngap goes in one range clear, and the walk stops at the first gap that is\nnot due. At most `MAX_EXPIRED_GAPS_PER_VISIT` (64) gaps go per call; the\nconnection continues a capped visit on the zero-delay `DeliveryContinue`\ntimer, so a due backlog is still given up at once rather than a tick\nlater. `drop_too_late` now returns the gaps as `LossRange`s, and the\nconnection's local sender reconciliation takes one call per gap\n(`discard_acked_within`, equivalent to the old per-sequence calls).\n\nFor monotone timestamps the gaps given up are the same as before; with\nnon-monotone timestamps a later gap whose successor is due no longer goes\nahead of an earlier one that is not, matching libsrt.\n\nEvidence: `tlpktdrop_tick_work_is_window_independent`, eight not-due\nticks at W = 32 / 8,192 / 65,536 (limit: no loss enumeration, one\nsuccessor, one deadline, 16 bitmap words): before 31 / 8,191 / 65,535\nentries, successors and deadlines per tick (failed); after 0 / 1 / 1 at\nevery window. `tlpktdrop_due_backlog_retires_in_bounded_visits` retires\nW/2 due gaps in 64-gap visits of bounded work, and\n`a_due_gap_backlog_is_given_up_in_continued_visits` checks the\nconnection continues them. Mutations -- per-loss successor/deadline\nenumeration, no per-visit cap, no continuation flag -- each fail one of\nthem.\n\n* fix(protocol): retire a DROPREQ's packets by page, release them in budgeted visits (F10)\n\nProblem: a DROPREQ cost O(range width) in the call that applied it. The\npacket window removed and freed every covered packet before returning,\nand the expected sequence was stepped one position at a time through the\ndropped interval. A valid full-window DROPREQ over a retained window\nfreed 65,536 packets and probed 67,585 slots in one call at the\n65,536-packet window; one over an empty interval at the expected\nsequence stepped the frontier 65,536 times.\n\nChange: the packet window keeps, per block of 64 pages, a mask of pages\nretired by a range removal, and one bit per block retired wholesale, next\nto the block's live count. `remove_range` removes the values of the at\nmost two partial pages at its ends at once, marks whole pages and blocks\nretired, and adjusts the live count from page occupancy and block counts:\nconstant work. Retired values are unreachable at once; their storage is\nreleased by `release_retired`, at most `MAX_RETIRED_RELEASED_PER_VISIT`\n(256) work units per call, from a cursor starting at the range. Inserting\ninto a retired page releases that page first. The receiver runs one\nvisit per DATA, drop and forced advance (`release_retired_packets`), the\nconnection one per ACK tick, so an idle receiver still frees the storage.\nAfter the drop the expected sequence is re-derived as the first loss or\nfrontier + 1. A retired range is cleared by slot, so the receiver clips a\nDROPREQ to the live packet span first (a range reaching back before the\nspan could otherwise alias a retained packet further on).\n\nThe window's idle heap grows by two mask words per block: 2,064 to\n2,096 bytes at the default window.\n\nEvidence: `wide_dropreq_work_per_visit_is_window_independent` (limit\n2 * 256 + 16 slot probes plus releases, 96 bitmap words, no frontier\nsteps), at W = 32 / 8,192 / 65,536: before, retained window 35+32 /\n8,449+8,192 / 67,585+65,536 slot probes plus releases, empty interval\n32 / 8,192 / 65,536 frontier steps (failed); after, retained 1+32 /\n10+252 / 24+252, empty 1 / 2 / 16 probes and no frontier steps; the\nrelease visits that follow stay within the same limit and finish in at\nmost W/192 + 1 visits. Mutations: releasing synchronously, stepping the\nexpected sequence, dropping the clip, leaving retired values reachable,\nreviving a page without releasing it, and removing the ACK-tick or\narrival release each fail a test (`a_dropreq_behind_the_span_spares_packets_sharing_its_slots`,\n`ack_ticks_release_packets_a_dropreq_removed`,\n`arriving_data_releases_dropped_packets`, and the packet-window proptest,\nwhich now bursts runs and releases partially).\n\n* fix(protocol): advance a lagging group member by range clear (F04)\n\nProblem: group delivery advances every member's receiver to the next\ngroup sequence on each delivered payload. `advance_expected_sequence`\ncollected every loss into a vector to find those below the target, so a\nmember lagging behind a wide gap -- one DATA a window ahead, W - 2 losses\n-- re-walked its whole loss list on every group poll: 65,534 loss\nentries and 1,159 bitmap words per delivered packet at the\n65,536-packet window, plus an allocation.\n\nChange: the F12 rule. The skipped losses go in one range clear from the\nexpected sequence, and the expected sequence becomes the first loss left\nor the frontier + 1 (at least the target). The forced advance also runs\none budgeted release visit for packets it retired. The loss list's\n`iter` is now test-only.\n\nEvidence: `forced_advance_work_is_window_independent`, worst of eight\none-step advances behind a W - 2 loss gap at W = 32 / 8,192 / 65,536\n(limit: no loss enumeration or frontier steps, 32 bitmap words): before\n31 / 8,190 / 65,534 loss entries and 8 / 263 / 1,159 words (failed);\nafter 0 entries and 8 words at every window. Restoring the enumeration\nfails it again.\n\n* fix(protocol): find the group's pending head and stale fragments by ordered lookup (F13)\n\nProblem: the group's receive side found its oldest pending payload by\nreducing over every pending key -- on every poll, every given-up-gap\ncheck and every owned-payload bound -- and delivering a multi-packet\nmessage probed each of its interior sequences for stale fragments. A\nbacklog of 65,536 pending payloads cost 65,535 key visits per head\nlookup; delivering one message spanning 65,536 packets cost 65,537.\n\nChange: pending sequences span less than half the sequence space, so the\noldest is the numerically first key unless a key lies half a space above\nit, in which case the span wraps and the first such key is oldest: two\nordered lookups. The interior of a delivered message is cleared by\nordered range (two across a wrap), visiting only keys that are present.\n`bound_group_owned_pending` uses the same head lookup.\n\nEvidence: `pending_head_and_fragment_delivery_work_is_backlog_independent`\n(wrapping backlog, limit 8 key visits) at 32 / 8,192 / 65,536: before\n31 / 8,191 / 65,535 head visits and 33 / 8,193 / 65,537 delivery visits\n(failed); after 2 and 4 at every size. Ignoring the wrap lookup returns\nthe wrong head (Some(0) instead of 2^31 - 4) and fails it.\n\n* test(protocol): compile the work counters into unit tests only\n\nProblem: `count_work!` expanded under `any(test, feature =\n\"test-support\")`. The crate's benches build the library through the\nself dev-dependency with `test-support`, so every Criterion run measured\nthe counter increments too -- not the production code.\n\nChange: the counters, `test_support::work` and `WorkCounters` exist only\nunder `cfg(test)`. No other target uses them; benches and dependents'\ntests (even with `test-support`) now run uncounted code, the same as a\nrelease build.\n\nEvidence: `cargo check -p srt-proto` and `--features\ntest-support,raw-codec` build without warnings, and the lib work-bound\ntests still count.\n\n* test(protocol): property-test that receive entry points do window-independent work\n\nAdds `receive_entry_points_do_window_independent_work`: 48 random\naction streams, each replayed at W = 32 / 8,192 / 65,536 from an initial\nsequence within 64 of the wrap. Actions are DATA arrivals up to a window\nahead with non-monotone timestamps, duplicates, DROPREQs reaching behind\nthe retained span, TLPKTDROP ticks, forced advances as a lagging group\nmember sees them, release visits and deliveries. Every call's\nWorkCounters delta must stay under the same limits at every window: 672\nslot probes plus releases, 66 successor and deadline probes, 1,584\nbitmap words, 2 frontier steps, no loss enumeration and no pending-key\nscan.\n\nRuntime: 0.09 s in a debug test build. Mutations caught: stepping the\nexpected sequence through a drop (3 frontier steps at W = 65,536 for a\n2-wide drop) and enumerating losses on a forced advance.\n\n* docs: describe the window-independent receive-side bounds\n\nDocuments the bounds from this PR: the loss bitmap, the expected-sequence\nrule, the TLPKTDROP head-gap rule and the drop_too_late return type, the\ndeferred DROPREQ release, and the group head lookup. Updates the loss\nbitmap's maximum footprint (8,592 bytes) in the owner contract and marks\nthe open drop_too_late/advance_expected_sequence note as superseded.\n\n* perf(protocol): read loss runs a word at a time and trim hot-path bookkeeping\n\nProblem: interleaved A/B Criterion runs against 207573d on vmi3423592\nshowed the periodic NAK walk taking 14.0 us -> 48.5 us on an\nalternating-loss window: two descents through the bitset's summary levels\nper one-packet run. They also showed the in-order receive/pop path slower.\n\nChange: `for_each_run_segment` descends once per nonzero data word and\ntakes every run inside the word with bit operations, following a run\nthat reaches the word's end with `next_zero`. `RangeBitset::set` updates\nits one word directly instead of going through the range assignment.\nThe packet window keeps each block's three mask words adjacent (no\ndivide by three to index them), skips the retired-page check on insert\nand successor search when nothing is retired, and marks its point\noperations `#[inline]`.\n\nEvidence (median of 3 interleaved rounds, before -> after): periodic NAK\nalternating 14.07 -> 19.07 us (was 48.5), dense 650 -> 77 ns, one loss\n170 -> 69 ns. In-order receive/pop is still slower: healthy_in_order/1\n99.9 -> 114.9 ns, tsbpd zero_loss buffered 1.30 -> 1.45 ms (see the PR\nfor the full table). Work-bound tests are unchanged and pass.\n\n* perf(protocol): keep DROPREQ retirement bookkeeping off the in-order path\n\nProblem: the receive-side work bounds cost the ordinary in-order steady\nstate 10-25% (healthy_in_order/1 97.8 -> 116.2 ns, /30 2.68 -> 3.20 us,\nTSBPD drain-per-packet 1.46 -> 1.71 ms). Bisected with interleaved\nCriterion runs and with `perf stat -e instructions` over a deterministic\nreceive+pop driver (instructions per packet, in-order / TSBPD drain):\n\n  207573d base           715 / 851\n  7aeab3e F11 bitset     790 / 990\n  257c250 F09            745 / 899\n  39818f2 F01            747 / 904\n  a4688ad F10 retire     873 / 1062   <- the step (Criterion: +17..23%)\n  006d878 head           872 / 1053\n\nCauses, on the in-order path:\n- F10: insert tested `has_retired() || retired_blocks != 0` and every\n  point insert/remove kept a second counter (`stored`); the grown window\n  ops pushed `Page::remove` out of line, so pop took its value back\n  through memory. The receive path also ran a release visit per packet.\n- F11: LossBitmap contains/remove/first no longer short-circuited on an\n  empty loss list, as the lazily allocated bitmap they replaced did.\n\nChange:\n- The packet window counts `retired_held` (retired values awaiting\n  release) instead of `stored`; inserting or removing a live value never\n  touches it. When it reaches zero the wholesale block marks are dropped\n  (`settle_retired`; per-page marks already clear as pages empty), so\n  \"nothing retired\" is one test and insert no longer checks\n  `retired_blocks`.\n- `revive_page` and `Page::demote` are cold; `Page::remove` is always\n  inlined. The successor search skips the retired filter when nothing is\n  retired. `release_retired_packets` tests `has_retired()` first.\n- LossBitmap contains/remove/first return at once on an empty loss list.\n\nNo bound changes: retirement, release budgets and the work counters are\nas before.\n\nEvidence: interleaved Criterion medians, 4 rounds rotating binary order,\nbase 207573d / head 006d878 / this change, vmi3423592 (6 vCPU KVM),\n`taskset -c 3 <bench> --bench <case> --warm-up-time 1\n--measurement-time 3`:\n\n  healthy_in_order/1           97.8 ns / 116.2 (+18.8%) / 100.4 (+2.6%)\n  healthy_in_order/30          2.68 us / 3.20 (+19.2%) / 2.77 (+3.1%)\n  healthy_in_order/1000        100.6 us / 109.8 (+9.2%) / 101.3 (+0.7%)\n  tsbpd zero_loss_empty        1.49 ms / 1.41 / 1.29 (noise)\n  tsbpd zero_loss_250ms_buf    1.42 ms / 1.60 (+12.9%) / 1.42 (-0.2%)\n  tsbpd 250ms_drain_per_pkt    1.46 ms / 1.71 (+17.2%) / 1.57 (+8.2%)\n  drop_range max_legal/dense   14.6 us / 1.23 / 1.22\n  drop_range max_legal/mixed   956 us / 823 / 896\n  full_window_gap/65536        10.5 us / 7.27 / 7.51\n  periodic_nak dense_loss      570 ns / 73.3 / 71.3\n  periodic_nak alternating     13.7 us / 18.1 / 17.8 (unchanged by this)\n\nDriver instructions per packet: in-order 715.6 / 871.6 / 764.6, TSBPD\ndrain 850.5 / 1052.9 / 917.7; cycles (median of 7 alternating runs):\nin-order 341.3 / 389.3 / 341.5, TSBPD drain 326.4 / 394.4 / 347.4.\nWhat remains is inherent to retiring by mark: the per-block live counts\nthat let a whole 64-page block retire in O(1) (~25 instructions per\npacket) and the reachability test on get/remove (~16).\n\n`cargo test -p srt-proto -p pbt --all-features`, including the work-bound\ntests and `receive_entry_points_do_window_independent_work`, and\n`RUSTFLAGS=-Zsanitizer=address cargo +nightly test -p srt-proto\n--all-targets --target x86_64-unknown-linux-gnu` pass.\n\n* chore: untrack Criterion output committed under crates/srt-protocol/target\n\nProblem: 006d878 committed 432 Criterion result files from a stray\ncrates/srt-protocol/target/criterion directory; .gitignore only ignored\nthe workspace-root /target.\n\nChange: drop them from the index (the files stay on disk) and ignore\ntarget/ at any depth.",
          "timestamp": "2026-11-08T10:19:06Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/5f5c566e9bff7c7c5ffabd1ca02365c876ece8f3"
        },
        "date": 1794134724710,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 30499.4,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 75501.8,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 48009.5,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "ba833dd6b6521506e33b17075963a6103997e4c0",
          "message": "Fix fragmented delivery across TLPKTDROP continuations (#192)\n\nIndependent review found that delivery-budget continuation invalidated a still-valid partial message against the cumulative receive frontier. Remove service-entry invalidation; invalidate only after actual head-gap expiry, then reclaim retired assembly once per visit so incomplete-message shutdown still completes.\n\nAlso match libsrt empty-buffer discrepancy handling only when TLPKTDROP is enabled, rather than silently ending disabled-drop differential scenarios.\n\nEvidence on vmi3423592 (AMD EPYC KVM, 6 vCPU): both 129-fragment production-connection regressions failed before, including peer shutdown; all 151 connection tests pass after. Disabled-drop calibration failed before with admissions [NoRoom] instead of [NoRoom, Accepted]; all 10 native libsrt calibration tests pass after. Commands: cargo test -p srt-proto --lib srt_connection::tests; LIBSRT_SRC=/tmp/srt-hunt/libsrt-1.5.7 SRT_DIFF_REQUIRE_ORACLE=1 cargo test --locked --manifest-path crates/srt-libsrt-diff/Cargo.toml --test calibration.",
          "timestamp": "2026-11-09T03:20:39Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/ba833dd6b6521506e33b17075963a6103997e4c0"
        },
        "date": 1794221152806,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 25900.8,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 63402,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 40554.6,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "ba833dd6b6521506e33b17075963a6103997e4c0",
          "message": "Fix fragmented delivery across TLPKTDROP continuations (#192)\n\nIndependent review found that delivery-budget continuation invalidated a still-valid partial message against the cumulative receive frontier. Remove service-entry invalidation; invalidate only after actual head-gap expiry, then reclaim retired assembly once per visit so incomplete-message shutdown still completes.\n\nAlso match libsrt empty-buffer discrepancy handling only when TLPKTDROP is enabled, rather than silently ending disabled-drop differential scenarios.\n\nEvidence on vmi3423592 (AMD EPYC KVM, 6 vCPU): both 129-fragment production-connection regressions failed before, including peer shutdown; all 151 connection tests pass after. Disabled-drop calibration failed before with admissions [NoRoom] instead of [NoRoom, Accepted]; all 10 native libsrt calibration tests pass after. Commands: cargo test -p srt-proto --lib srt_connection::tests; LIBSRT_SRC=/tmp/srt-hunt/libsrt-1.5.7 SRT_DIFF_REQUIRE_ORACLE=1 cargo test --locked --manifest-path crates/srt-libsrt-diff/Cargo.toml --test calibration.",
          "timestamp": "2026-11-09T03:20:39Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/ba833dd6b6521506e33b17075963a6103997e4c0"
        },
        "date": 1794307539315,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 26048.9,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 63325.2,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 40635.2,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "8a697efb9e12cc78d22de099298d76b78adc385d",
          "message": "Fix connection drains, bonded transitions and directional encryption (#193)\n\n* Fix connection drains, bonded ordering and directional encryption\n\nProblem: inactivity could truncate complete fragmented messages or lose incomplete-tail expiry. Bonded receive could skip recoverable backpressured DATA; failover hid viable standbys and restamped retained packets. Independent members could overfill group capacity. Initial bidirectional encrypted traffic reused handshake key/nonce space, and retired TX keys could be reflected as RX material.\n\nPreserve bounded drain continuations and inactivity decisions; service group delivery under one shared64-action budget before declaring a gap impossible. Inherit a group-owned clock with explicit wrap phases, retain progress across member churn, and defer epoch carries while raw packets/losses/assembly still need the old epoch. Preserve original replay source times separately from current service time. Recheck admission capacity, preserve failed-adoption ownership, and expose logical caller lifecycle events. Confirm fresh directional TX keys through standard KMREQ/KMRSP before application readiness; retain bounded zeroizing TX identities and reject post-terminal confirmations. Extract polling phases and regression setup/assertions without changing behavior or exempting complexity gates.\n\nEvidence: independent crypto/delivery and bonded reviews APPROVE, including final extraction deltas. Targeted batch:160 connection unit tests;112 protocol integration tests;13 delivery/KM/group properties;85 caller/admission tests;22 Compio bonded Owner tests. Receiver inline budget passes. Delivery matrix covers576 deterministic scenarios plus64 action-model cases. Changed extraction paths were rechecked; all-target/all-feature Clippy passes. Six deliberate mutations exercise terminal-KMRSP, wrap refresh, prewrap carry, group refill, group continuation and64-member guards; original incomplete-tail hang fails before its fix. All guards restored and regressions pass.\n\nInterop:18/18 Haivision1.5.7 and18/18 Robotweax0.3.2 on filters live_ _gcm_ _5pct_loss compio_owner_direct, serial. Post-extraction native public-C encrypted bidirectional exchange, Compio broadcast bonding and Compio direct caller also pass against Haivision1.5.7. One earlier Robotweax loss-case failure did not reproduce in isolated baseline/current checks or the final matrix; cause remains unattributed. No behavior workaround or gate override added.\n\nPerformance host vmi3423592:AMD EPYC KVM,6vCPU,x86-64-v3. Isolated ba833dd6 export vs final tree; env -u RUSTFLAGS RUSTC_WORKSPACE_WRAPPER= cargo bench -p srt-proto --bench core_packet_loop -- 'core_packet_loop/(plain_send_recv|aes128_send_recv|aes128_gcm_send_recv)/64$' --warm-up-time 1 --measurement-time 2 --sample-size 20 --save-baseline NAME. Group uses --bench group_requalification and identical settings. Separate target directories, saved transitions-before/after. Median us [95%CI] before/after:plain58.891[57.183,61.981]/62.881[61.707,66.110];CTR140.457[134.484,156.809]/147.851[143.651,154.028];GCM198.139[189.008,205.903]/205.904[197.897,211.810];group16.376[15.120,17.319]/15.436[14.916,17.359]. Intervals overlap; no gain or clear regression claimed. These workloads cover direct batch64 packet loops and group requalification, not group-receive capacity.\n\n* Wait for confirmed keys in resolver UDP fixtures\n\nCI caught two resolver tests sending as soon as coarse LogicalCallerState::Connected was visible, before the new directional KM confirmation completed. Wait for LogicalCallerMut::can_send while continuing the same bounded two-Owner pump; document the protocol-state/writability distinction. No production behavior or readiness guard changed.\n\nEvidence: failed CI run42881974386 reported534 transport tests passing and2 resolver send failures. The unchanged resolver behavior assertions now pass:env RUSTC_WORKSPACE_WRAPPER= cargo test -p srt-transport --all-features --lib compio_transport::listener_resolver_tests (8 passed). Independent crypto/delivery critic APPROVE. Latency still measured from each actual send; credentials, refusals and resolver invocation checks unchanged.",
          "timestamp": "2026-11-10T23:22:57Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/8a697efb9e12cc78d22de099298d76b78adc385d"
        },
        "date": 1794393923687,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 26513.6,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 63249.8,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 40076.5,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "8a697efb9e12cc78d22de099298d76b78adc385d",
          "message": "Fix connection drains, bonded transitions and directional encryption (#193)\n\n* Fix connection drains, bonded ordering and directional encryption\n\nProblem: inactivity could truncate complete fragmented messages or lose incomplete-tail expiry. Bonded receive could skip recoverable backpressured DATA; failover hid viable standbys and restamped retained packets. Independent members could overfill group capacity. Initial bidirectional encrypted traffic reused handshake key/nonce space, and retired TX keys could be reflected as RX material.\n\nPreserve bounded drain continuations and inactivity decisions; service group delivery under one shared64-action budget before declaring a gap impossible. Inherit a group-owned clock with explicit wrap phases, retain progress across member churn, and defer epoch carries while raw packets/losses/assembly still need the old epoch. Preserve original replay source times separately from current service time. Recheck admission capacity, preserve failed-adoption ownership, and expose logical caller lifecycle events. Confirm fresh directional TX keys through standard KMREQ/KMRSP before application readiness; retain bounded zeroizing TX identities and reject post-terminal confirmations. Extract polling phases and regression setup/assertions without changing behavior or exempting complexity gates.\n\nEvidence: independent crypto/delivery and bonded reviews APPROVE, including final extraction deltas. Targeted batch:160 connection unit tests;112 protocol integration tests;13 delivery/KM/group properties;85 caller/admission tests;22 Compio bonded Owner tests. Receiver inline budget passes. Delivery matrix covers576 deterministic scenarios plus64 action-model cases. Changed extraction paths were rechecked; all-target/all-feature Clippy passes. Six deliberate mutations exercise terminal-KMRSP, wrap refresh, prewrap carry, group refill, group continuation and64-member guards; original incomplete-tail hang fails before its fix. All guards restored and regressions pass.\n\nInterop:18/18 Haivision1.5.7 and18/18 Robotweax0.3.2 on filters live_ _gcm_ _5pct_loss compio_owner_direct, serial. Post-extraction native public-C encrypted bidirectional exchange, Compio broadcast bonding and Compio direct caller also pass against Haivision1.5.7. One earlier Robotweax loss-case failure did not reproduce in isolated baseline/current checks or the final matrix; cause remains unattributed. No behavior workaround or gate override added.\n\nPerformance host vmi3423592:AMD EPYC KVM,6vCPU,x86-64-v3. Isolated ba833dd6 export vs final tree; env -u RUSTFLAGS RUSTC_WORKSPACE_WRAPPER= cargo bench -p srt-proto --bench core_packet_loop -- 'core_packet_loop/(plain_send_recv|aes128_send_recv|aes128_gcm_send_recv)/64$' --warm-up-time 1 --measurement-time 2 --sample-size 20 --save-baseline NAME. Group uses --bench group_requalification and identical settings. Separate target directories, saved transitions-before/after. Median us [95%CI] before/after:plain58.891[57.183,61.981]/62.881[61.707,66.110];CTR140.457[134.484,156.809]/147.851[143.651,154.028];GCM198.139[189.008,205.903]/205.904[197.897,211.810];group16.376[15.120,17.319]/15.436[14.916,17.359]. Intervals overlap; no gain or clear regression claimed. These workloads cover direct batch64 packet loops and group requalification, not group-receive capacity.\n\n* Wait for confirmed keys in resolver UDP fixtures\n\nCI caught two resolver tests sending as soon as coarse LogicalCallerState::Connected was visible, before the new directional KM confirmation completed. Wait for LogicalCallerMut::can_send while continuing the same bounded two-Owner pump; document the protocol-state/writability distinction. No production behavior or readiness guard changed.\n\nEvidence: failed CI run42881974386 reported534 transport tests passing and2 resolver send failures. The unchanged resolver behavior assertions now pass:env RUSTC_WORKSPACE_WRAPPER= cargo test -p srt-transport --all-features --lib compio_transport::listener_resolver_tests (8 passed). Independent crypto/delivery critic APPROVE. Latency still measured from each actual send; credentials, refusals and resolver invocation checks unchanged.",
          "timestamp": "2026-11-10T23:22:57Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/8a697efb9e12cc78d22de099298d76b78adc385d"
        },
        "date": 1794480340456,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 23796.9,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 55898.5,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 37997.3,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "id": "026555733c90a7409ba9b233db6cc84480e479d3",
          "message": "fix(bench): drain shared-listener admission replies before promotion\n\nThe Mio and Compio reuseport-multi listeners serviced only materialized peers. Stateless INDUCTION replies live on PeerTable, so the nightly and weekly trend cells admitted no connections. Drain the table at a fixed timestamp before moving connected peers to their sockets; keep the existing plans and production transport unchanged.\n\nIndependent review approved. Linux x86-64: eight 200-connection matrix cells (Mio/Compio, plain/AES-128, promotion all/never, concurrency 50) completed and delivered 81,281–98,584 packets per listener. Plain established 200/200; encrypted established 183–188/200 with the existing key-derivation budget. Format check and optimized build passed.",
          "timestamp": "2026-11-29T12:35:28Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/026555733c90a7409ba9b233db6cc84480e479d3"
        },
        "date": 1795976157418,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 31004.6,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 77896.9,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 47148.9,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "b0b9298c4969b06d0ae13f5b4e612eba5b307faa",
          "message": "fix(bench): drain shared-listener admission replies before promotion (#198)\n\nThe Mio and Compio reuseport-multi listeners serviced only materialized peers. Stateless INDUCTION replies live on PeerTable, so the nightly and weekly trend cells admitted no connections. Drain the table at a fixed timestamp before moving connected peers to their sockets; keep the existing plans and production transport unchanged.\n\nIndependent review approved. Linux x86-64: eight 200-connection matrix cells (Mio/Compio, plain/AES-128, promotion all/never, concurrency 50) completed and delivered 81,281–98,584 packets per listener. Plain established 200/200; encrypted established 183–188/200 with the existing key-derivation budget. Format check and optimized build passed.",
          "timestamp": "2026-11-29T18:16:48Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/b0b9298c4969b06d0ae13f5b4e612eba5b307faa"
        },
        "date": 1796035590028,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 22217.7,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 56315.4,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 37010.1,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "b0b9298c4969b06d0ae13f5b4e612eba5b307faa",
          "message": "fix(bench): drain shared-listener admission replies before promotion (#198)\n\nThe Mio and Compio reuseport-multi listeners serviced only materialized peers. Stateless INDUCTION replies live on PeerTable, so the nightly and weekly trend cells admitted no connections. Drain the table at a fixed timestamp before moving connected peers to their sockets; keep the existing plans and production transport unchanged.\n\nIndependent review approved. Linux x86-64: eight 200-connection matrix cells (Mio/Compio, plain/AES-128, promotion all/never, concurrency 50) completed and delivered 81,281–98,584 packets per listener. Plain established 200/200; encrypted established 183–188/200 with the existing key-derivation budget. Format check and optimized build passed.",
          "timestamp": "2026-11-29T18:16:48Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/b0b9298c4969b06d0ae13f5b4e612eba5b307faa"
        },
        "date": 1796122060488,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 26014.9,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 65083.5,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 41126.5,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "b0b9298c4969b06d0ae13f5b4e612eba5b307faa",
          "message": "fix(bench): drain shared-listener admission replies before promotion (#198)\n\nThe Mio and Compio reuseport-multi listeners serviced only materialized peers. Stateless INDUCTION replies live on PeerTable, so the nightly and weekly trend cells admitted no connections. Drain the table at a fixed timestamp before moving connected peers to their sockets; keep the existing plans and production transport unchanged.\n\nIndependent review approved. Linux x86-64: eight 200-connection matrix cells (Mio/Compio, plain/AES-128, promotion all/never, concurrency 50) completed and delivered 81,281–98,584 packets per listener. Plain established 200/200; encrypted established 183–188/200 with the existing key-derivation budget. Format check and optimized build passed.",
          "timestamp": "2026-11-29T18:16:48Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/b0b9298c4969b06d0ae13f5b4e612eba5b307faa"
        },
        "date": 1796208418815,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 41141.8,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 102542.6,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 61288.4,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "b0b9298c4969b06d0ae13f5b4e612eba5b307faa",
          "message": "fix(bench): drain shared-listener admission replies before promotion (#198)\n\nThe Mio and Compio reuseport-multi listeners serviced only materialized peers. Stateless INDUCTION replies live on PeerTable, so the nightly and weekly trend cells admitted no connections. Drain the table at a fixed timestamp before moving connected peers to their sockets; keep the existing plans and production transport unchanged.\n\nIndependent review approved. Linux x86-64: eight 200-connection matrix cells (Mio/Compio, plain/AES-128, promotion all/never, concurrency 50) completed and delivered 81,281–98,584 packets per listener. Plain established 200/200; encrypted established 183–188/200 with the existing key-derivation budget. Format check and optimized build passed.",
          "timestamp": "2026-11-29T18:16:48Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/b0b9298c4969b06d0ae13f5b4e612eba5b307faa"
        },
        "date": 1796294828128,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 26806.3,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 67728.7,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 42279.6,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2c1861977a5612a82a6bcaf9cf64127979003fd8",
          "message": "Default typed SRT to AES-256-GCM and rotate keys in Owners (#202)\n\nProblem: typed EncryptionConfig sessions defaulted to AES-128-CTR (malleable, no\nintegrity), Owners left KM refresh to application event polling, and a GCM\nnonce derived from the 31-bit sequence number could repeat under one key if\nsequence gaps were never charged.\n\nChange:\n- EncryptionConfig::new defaults to AES-256 with GCM (CTR for AES-192);\n  .cipher_mode() overrides it; AES-192 + GCM is rejected. Typed callers stop\n  advertising a listener key length (raw ConnectionOptions unchanged).\n- SrtConnection::enable_automatic_key_refresh(): fresh random SEK at the\n  refresh threshold; Compio, Mio and Tokio Owners enable it for callers and\n  listeners; failure closes the connection. Raw drivers keep KeyRefreshNeeded.\n- CryptoContext charges skipped sequences at resync and refuses encryption\n  before 2^31 positions under one key for automatic sessions.\n- PeerTable builder gated on target_os = \"linux\", matching owner_layout.\n- SECURITY.md, README and owner contract document the defaults, CTR legacy\n  path and CSPRNG passphrases.\n\nEvidence (local, Linux x86_64):\n- typed_encryption tests 2, Compio Owner rotation 1, Mio/Tokio Owner rotation 2,\n  test_srt_connection key filter 3: all passed.\n- libsrt GCM interop (AES-128, AES-256) against libsrt built with\n  ENABLE_AEAD_API_PREVIEW=ON (openssl-evp): 2 passed.\n- Mutations caught: nonce bound u64::MAX; rotation removed from Compio, Mio and\n  Tokio caller pools.\n- PR CI green on 34a09ae.",
          "timestamp": "2026-12-04T05:48:47Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/2c1861977a5612a82a6bcaf9cf64127979003fd8"
        },
        "date": 1796381138149,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 41787.3,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 103675.5,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 64886,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "2c1861977a5612a82a6bcaf9cf64127979003fd8",
          "message": "Default typed SRT to AES-256-GCM and rotate keys in Owners (#202)\n\nProblem: typed EncryptionConfig sessions defaulted to AES-128-CTR (malleable, no\nintegrity), Owners left KM refresh to application event polling, and a GCM\nnonce derived from the 31-bit sequence number could repeat under one key if\nsequence gaps were never charged.\n\nChange:\n- EncryptionConfig::new defaults to AES-256 with GCM (CTR for AES-192);\n  .cipher_mode() overrides it; AES-192 + GCM is rejected. Typed callers stop\n  advertising a listener key length (raw ConnectionOptions unchanged).\n- SrtConnection::enable_automatic_key_refresh(): fresh random SEK at the\n  refresh threshold; Compio, Mio and Tokio Owners enable it for callers and\n  listeners; failure closes the connection. Raw drivers keep KeyRefreshNeeded.\n- CryptoContext charges skipped sequences at resync and refuses encryption\n  before 2^31 positions under one key for automatic sessions.\n- PeerTable builder gated on target_os = \"linux\", matching owner_layout.\n- SECURITY.md, README and owner contract document the defaults, CTR legacy\n  path and CSPRNG passphrases.\n\nEvidence (local, Linux x86_64):\n- typed_encryption tests 2, Compio Owner rotation 1, Mio/Tokio Owner rotation 2,\n  test_srt_connection key filter 3: all passed.\n- libsrt GCM interop (AES-128, AES-256) against libsrt built with\n  ENABLE_AEAD_API_PREVIEW=ON (openssl-evp): 2 passed.\n- Mutations caught: nonce bound u64::MAX; rotation removed from Compio, Mio and\n  Tokio caller pools.\n- PR CI green on 34a09ae.",
          "timestamp": "2026-12-04T05:48:47Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/2c1861977a5612a82a6bcaf9cf64127979003fd8"
        },
        "date": 1796467515025,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 39848.8,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 100062.8,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 63656.4,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "b210123ed729e8cfdd4603d0c38a6a9db3457dd7",
          "message": "Fix Robotweax-derived receive-key, handshake, group ACK, Backup and GCM byte gaps (#203)\n\n* docs: audit Robotweax 0.3.3–0.3.7 and refresh live interop\n\n- Record source-level applicability for each release since 0.3.2.\n- Record the 18/18 Linux live matrix against the tagged 0.3.7 SDK and keep its coverage separate from the audit.\n\n* Fix Robotweax-derived receive-key, handshake, group ACK, Backup and GCM byte gaps\n\nProblem (Robotweax v0.3.3–v0.3.7 source review, docs/differential-audit-robotweax.md):\n- Receive-key replacement kept only the active even/odd keys: late GCM DATA failed authentication and late CTR DATA decrypted to garbage. A failed detached GCM open dropped the caller's tag.\n- Pending caller/listener handshakes stored peer socket ID, settings, stream ID and group metadata before cookie/ISN/KM validation. An unrelated INDUCTION or rejection could rewrite or end the attempt.\n- Group delivery retirement raised a lagging Broadcast leg's wire ACK beyond that leg's own DATA or drop evidence.\n- Backup replay ran only from send_backup. With no further application write, the group never moved a silent carrier's flight to the standby.\n- Pacing and SRT byte counters ignored the negotiated 16-byte GCM tag.\n\nChange:\n- crypto.rs: one bounded prior GCM key per selector (at most 69,536 positions, never across a 31-bit epoch), tried after the current key fails. Ambiguous CTR DATA is dropped. A late same-selector replacement drops at most one flow window past the receive cursor, or less once the other selector appears. Detached GCM open authenticates before it removes the tag. SECURITY.md documents both CTR limits and the per-key epoch limit.\n- srt_connection.rs: validate cookie, socket ID, ISN, request/response shape and KMRSP before storing any peer state. The listener validates KM before metadata. A foreign-ISN CONCLUSION and non-handshake control received while pending are ignored rather than failing the attempt (deliberate libsrt deviations, documented). Haivision's accepted-child socket ID still completes.\n- srt_receiver.rs: ack_evidence_offset caps each leg's ACK at its own evidence. Group retirement can release held suffixes but cannot raise the cap.\n- srt_group: next_backup_replay_deadline/service_backup_replay. Admission is all-or-nothing via SrtConnection::can_admit_group_replay (window, retained span, key-space headroom, output-queue room). Only a former carrier waits for its flight to drain; a lone carrier requalifies when its window reopens.\n- Transport: the replay deadline is scheduled in CallerTable, PeerTable (backup_replay_deadlines, cached so per-datagram syncs touch the index only to move it earlier, Backup groups only), GroupConn and Tokio GroupConn. A caller or listener leg quarantined for an output failure is marked Broken. Only Backup groups reindex on first-transmission DATA.\n- srt_sender.rs / srt_receiver.rs: data_overhead (a u8; no SenderBuffer growth) charges the header plus GCM tag in pacing and in sent and received SRT byte counters.\n\nEvidence:\n- New regressions, each failing under its mutation on this tree:\n  - ack_sequence → expected_seq: group_retirement_does_not_ack_other_leg_until_actual_evidence_across_wrap and group_light_ack_reports_only_late_leg_data_across_wrap fail.\n  - PeerTable replay servicing disabled: listener_backup_replays_at_the_group_deadline_without_another_write fails.\n  - PeerTable quarantine without mark_member_broken: a_quarantined_listener_leg_is_broken_in_its_group fails (legs Active, Standby).\n  - CTR allows_ctr guard removed: ambiguous_ctr_data_does_not_reach_the_application fails.\n  - Unbounded late CTR overlap: late_ctr_replacement_resumes_within_one_flow_window fails.\n  - Prior GCM candidate disabled: late_gcm_data_opens_under_the_prior_generation fails.\n  - ConclusionSent INDUCTION match guard removed: unrelated_pending_handshakes_leave_the_caller_attempt_intact fails.\n  - Backup recovery gate applied to the current carrier: a_lone_backup_carrier_requalifies_when_its_window_reopens fails.\n  - pacing_and_srt_bytes_include_the_negotiated_gcm_tag fails before the sender change (left 20, right 36).\n- cargo test -p srt-proto --all-features and -p srt-transport --all-features: all pass. cargo xtask precommit (fmt, clippy, reportcard, doc, typos): pass.\n- Live interop on Linux x86-64: direct matrix 18/18 against Haivision 1.5.7 and 18/18 against Robotweax v0.3.7. Bonding with SRT_REQUIRE_BONDING=1: Haivision 10/10, Robotweax 8/10. The two Robotweax failures (one receiver, two endpoints) reproduce identically on origin/main 2c18619.\n- Independent review (pr-reviewer): no blockers. Fixed S1 (bounded late CTR overlap), S2 (lone-carrier requalify), S3 (Backup-only, cached replay indexing), S4 (listener quarantine marks Broken), and S5 (epoch limit documented), plus the doc nits.\n\n* Model fail-closed CTR overlap; drop bootstrap-only exemption\n\nProblem: CI prop_km_model failed. Two same-selector CTR replacements with no DATA in between refused the new key, because the no-DATA exemption applied only to the bootstrap handshake key. The model also expected libsrt's decrypt-with-whatever-the-slot-holds behavior after a replacement that followed the selector's own DATA.\nChange: a CTR replacement before any CTR DATA has been seen never opens an overlap, whatever key it replaces. This matches SECURITY.md (\"replaced after its own DATA was seen\"). RxKey.bootstrap is removed. The KM model now names FAIL_CLOSED_CTR: after such a replacement it expects that selector's DATA to be refused up to 65,536 positions past the receive cursor, or until DATA under the other selector bounds the old generation.\nEvidence: cargo test -p pbt passes, including prop_km_model whose minimal cases were [Kmreq(Even) x2] and then [PeerData(Even), Kmreq(Even) x2]. cargo test -p srt-proto --all-features passes. cargo xtask precommit passes. CTR and key-refresh interop (refreshes_key, aes128, aes256): 6/6 against Haivision 1.5.7 and 6/6 against Robotweax v0.3.7.",
          "timestamp": "2026-12-05T16:47:18Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/b210123ed729e8cfdd4603d0c38a6a9db3457dd7"
        },
        "date": 1796553913065,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 35893.6,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 96869.7,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 57862.1,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "569288e89392c1d1551576bc8428ca0254098eeb",
          "message": "Fix the bonding collision flake; align group admission and LiveCC with libsrt and the draft (#207)\n\n* Fix the bonding collision flake; align group admission and LiveCC with libsrt and the draft\n\nProblem: libsrt_group_to_independent_receivers_is_rejected_with_a_group_collision failed once against Haivision 1.5.7 (caller exit 1, not 3). The harness released a port-0 socket and handed the number to the C listener (TOCTOU; libsrt binds with SO_REUSEADDR), then slept a fixed 150 ms before starting the caller, whose libsrt connect window is 3 s. A listener that bound late or lost its port turned the expected SRT_REJ_GROUP into a plain connect failure. Manual runs with listener B delayed: 0-2.5 s exit 3, 3.5 s and 5 s exit 1. Each fixture compile also leaked a /tmp/srt-interop-libsrt-bonding-* directory (499 found).\nA compliance review against draft-sharabayko-srt-01 and libsrt 1.5.7 found: (1) a listener accepted an inbound GROUP with GFLAG_SYNCONMSG, which this stack does not implement and libsrt refuses (CUDTGroup::applyFlags); an outbound one passed is_valid_for_libsrt. (2) Every group refusal answered BAD_MODE (1405), an access-control code; libsrt interpretGroup answers SRT_REJ_GROUP, or SRT_REJ_ROGUE for an ID without SRTGROUP_MASK. (3) LiveCC averaged only first transmissions and recomputed the period on every send; the draft (5.1.2) and libsrt (TEV_SEND, onAck, onRTO) average every sent payload, retransmissions included, and recompute the period on ACK and RTO.\nChange: listener fixtures bind port 0 and print \"listening <port>...\" after srt_listen; ReadyListener spawns them, waits for that line and collects the remaining stdout, replacing free_port plus the sleeps in six tests. Fixtures compile once per process into CARGO_TARGET_TMPDIR (staged and renamed). is_valid_for_libsrt requires GFLAG_SYNCONMSG clear. PeerTable::group_admission_refusal returns libsrt reasons: SRT_REJ_GROUP for groups not accepted, an unrunnable type, sync on message numbers, or a mode or member conflict; SRT_REJ_ROGUE for a missing mask; the local 64-member limit answers the new SRT_REJ_RESOURCE (3). SenderBuffer feeds retransmitted payloads into the average, and SrtConnection recomputes the period on a non-Light ACK and on RTO. VENDOR.md records these behaviors, the zero-cookie CONCLUSION reply (draft 4.3.1.2: the listener answers \"without the cookie\"), the NAK withdrawal, and an intentional-differences entry for IIR 128 vs the draft 7/8 and the fractional period carry vs libsrt whole-microsecond truncation (which exceeds MAX_BW).\nEvidence: with a 4 s delay injected before srt_bind, the collision test fails on the origin/main harness (left Some(1), right Some(3), the original failure) and passes with ready listeners. New tests: bonded_conclusions_libsrt_refuses_carry_its_rejection_reasons (4 wire-crafted cases), member-limit reason in inbound_broadcast_member_capacity_rejects_racing_and_churn_joins, an M-flag case in group_cases, livecc_averages_every_send_and_recomputes_the_period_on_ack_or_rto, livecc_period_follows_small_payloads_after_an_ack_or_an_rto. Mutation checks, each failing its tests: outbound M-flag check, inbound M-flag check, ROGUE->GROUP, RESOURCE->GROUP, no retransmit averaging, per-send recompute, no ACK hook, no RTO hook.\ncargo xtask precommit passes; cargo test --locked: srt-proto --all-features 719 passed, pbt 201, srt-transport --all-features 591, 0 failed. Interop: direct 18/18 against Haivision 1.5.7 and Robotweax v0.3.7; bonding (SRT_REQUIRE_BONDING=1) 10/10 in each of 5 runs against both.\n\n* Add the connection-level LiveCC ACK/RTO test\n\nlivecc_period_follows_small_payloads_after_an_ack_or_an_rto: 256 sends of 100 bytes at 1 MB/s leave the period at 1472 us; a Small ACK or an RTO then drops it below half. Removing the ACK hook or the RTO hook in SrtConnection fails it (1472 -> 1472 us).\n\n* Recompute LiveCC pacing in the public sender events; match libsrt group-refusal order\n\nReview findings: (1) the recompute hook was crate-private, so a standalone public SenderBuffer never adapted its period; (2) it ran only for current non-Light ACKs, so a progressing Full ACK behind a Light ACK or a local drop skipped it (libsrt tracks m_iSndLastFullAck separately, core.cpp:8841-8856); (3) an Undefined-type GROUP without SRTGROUP_MASK answered SRT_REJ_GROUP where libsrt interpretGroup answers SRT_REJ_ROGUE (type check is only >= E_END, core.cpp:3317-3330); (4) VENDOR.md overstated the exact-rate claim.\nChange: SenderBuffer::handle_ack and rto_expire recompute the period themselves (every ACK, as the draft words it; recomputing is idempotent, so libsrt skipping Light and repeated Full ACKs makes no difference); the SrtConnection hooks are removed. group_admission_refusal checks in libsrt order: groups not accepted or type >= E_END (GROUP), missing mask (ROGUE), then undefined type or GFLAG_SYNCONMSG (GROUP). VENDOR.md limits the exact-average claim to steady new-data pacing at periods >= 1 us and names the exceptions.\nEvidence: livecc_averages_every_send_and_recomputes_the_period_on_ack_or_rto now drives handle_ack and rto_expire; bonded_conclusions_libsrt_refuses_carry_its_rejection_reasons gains undefined, undefined-without-mask (ROGUE) and unknown-without-mask (GROUP) cases. Mutations, each failing: no recompute in handle_ack, none in rto_expire, mask check moved after the mode check, unknown-type check moved after the mask. cargo xtask precommit passes; srt-proto --all-features 720 passed, srt-transport --all-features 591 passed, 0 failed.\n\n* Describe the ACK-recompute and undefined-type differences accurately\n\nRe-review: recomputing on Light and repeated Full ACKs is not a no-op when sends move the payload average between ACKs; it is an intentional draft-aligned difference (the period follows one ACK earlier). libsrt makeMePeerOf accepts type 0; refusing the undefined type is a local restriction. Doc comments and VENDOR.md now say so. No code change; cargo xtask precommit passes.",
          "timestamp": "2026-12-07T07:01:17Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/569288e89392c1d1551576bc8428ca0254098eeb"
        },
        "date": 1796640382031,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 39397.6,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 100488.4,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 60926.2,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "3cc2929be1a4663b1f49f27d45efffe0f1c70ebd",
          "message": "Apply the cargo-minor-patch bumps from #196 and drop a stale lint expectation (#209)\n\nProblem: Dependabot #196 (aes 0.9.4, zeroize 1.9.2, bytes 1.12.2, mio 1.2.5, loom 0.7.3) failed clippy: aes 0.9.4 shrank the AES-GCM key state, so the #[expect(clippy::large_enum_variant)] on CachedGcm became an unfulfilled expectation, an error under -D warnings. Its branch also predates the serde_json advisory fix on main.\nChange: the same five exact versions applied on current main (cargo update --precise), which also drops the unmaintained pin-utils (RUSTSEC-2026-0441) from the lockfile; the expectation is removed because the variants are no longer unbalanced.\nEvidence: cargo xtask precommit passes; cargo test --locked: srt-proto --all-features 720 passed, srt-transport --all-features 591 passed, 0 failed; cargo deny check advisories ok.",
          "timestamp": "2026-12-07T16:40:11Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/3cc2929be1a4663b1f49f27d45efffe0f1c70ebd"
        },
        "date": 1796726719849,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 26395.4,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 65754.6,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 41966.1,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "3cc2929be1a4663b1f49f27d45efffe0f1c70ebd",
          "message": "Apply the cargo-minor-patch bumps from #196 and drop a stale lint expectation (#209)\n\nProblem: Dependabot #196 (aes 0.9.4, zeroize 1.9.2, bytes 1.12.2, mio 1.2.5, loom 0.7.3) failed clippy: aes 0.9.4 shrank the AES-GCM key state, so the #[expect(clippy::large_enum_variant)] on CachedGcm became an unfulfilled expectation, an error under -D warnings. Its branch also predates the serde_json advisory fix on main.\nChange: the same five exact versions applied on current main (cargo update --precise), which also drops the unmaintained pin-utils (RUSTSEC-2026-0441) from the lockfile; the expectation is removed because the variants are no longer unbalanced.\nEvidence: cargo xtask precommit passes; cargo test --locked: srt-proto --all-features 720 passed, srt-transport --all-features 591 passed, 0 failed; cargo deny check advisories ok.",
          "timestamp": "2026-12-07T16:40:11Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/3cc2929be1a4663b1f49f27d45efffe0f1c70ebd"
        },
        "date": 1796813172644,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 26231.2,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 67155.9,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 42464.4,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "3cc2929be1a4663b1f49f27d45efffe0f1c70ebd",
          "message": "Apply the cargo-minor-patch bumps from #196 and drop a stale lint expectation (#209)\n\nProblem: Dependabot #196 (aes 0.9.4, zeroize 1.9.2, bytes 1.12.2, mio 1.2.5, loom 0.7.3) failed clippy: aes 0.9.4 shrank the AES-GCM key state, so the #[expect(clippy::large_enum_variant)] on CachedGcm became an unfulfilled expectation, an error under -D warnings. Its branch also predates the serde_json advisory fix on main.\nChange: the same five exact versions applied on current main (cargo update --precise), which also drops the unmaintained pin-utils (RUSTSEC-2026-0441) from the lockfile; the expectation is removed because the variants are no longer unbalanced.\nEvidence: cargo xtask precommit passes; cargo test --locked: srt-proto --all-features 720 passed, srt-transport --all-features 591 passed, 0 failed; cargo deny check advisories ok.",
          "timestamp": "2026-12-07T16:40:11Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/3cc2929be1a4663b1f49f27d45efffe0f1c70ebd"
        },
        "date": 1796899604211,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 40975.2,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 102622,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 64284.8,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "dependabot[bot]",
            "username": "dependabot[bot]",
            "email": "49699333+dependabot[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "9e8277e6ab45c9e6e445878f400fd26e178e3dbd",
          "message": "chore(deps): bump rustc-hash (#211)\n\nBumps the cargo-minor-patch group with 1 update: [rustc-hash](https://github.com/rust-lang/rustc-hash).\n\n\nUpdates `rustc-hash` from 2.1.3 to 2.1.4\n- [Release notes](https://github.com/rust-lang/rustc-hash/releases)\n- [Changelog](https://github.com/rust-lang/rustc-hash/blob/main/CHANGELOG.md)\n- [Commits](https://github.com/rust-lang/rustc-hash/compare/v2.1.3...v2.1.4)\n\n---\nupdated-dependencies:\n- dependency-name: rustc-hash\n  dependency-version: 2.1.4\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: cargo-minor-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-11T10:25:33Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/9e8277e6ab45c9e6e445878f400fd26e178e3dbd"
        },
        "date": 1796986002466,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 28589.9,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 74420.5,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 47290.2,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "b204627f00838b67d58bb3361a3cff300d05a8fe",
          "message": "Sender: answer a NAK below the base with a DROPREQ (libsrt parity); bump yanked lock entries (#215)\n\n* chore(deps): move off yanked pin-project-lite and serde lock entries\n\nProblem: Cargo.lock pinned pin-project-lite 0.2.17 and serde, serde_core\nand serde_derive 1.0.229, all yanked on crates.io.\n\nChange: cargo update -p pin-project-lite -p serde -p serde_core\n-p serde_derive only (0.2.19, 1.0.230). No other lock entries move.\n\nEvidence: cargo test -p srt-proto and clippy -p srt-proto --all-targets\n--all-features -D warnings pass with the new lock.\n\n* fix(sender): answer a NAK below the base with a DROPREQ, as libsrt does\n\nProblem: SenderBuffer validated a NAK all-or-none and answered positions\nbelow its base (oldest_unacked) with a DROPREQ only when they were drops\nretired without a peer ACK ([peer_ack, oldest_unacked)). Any position\nbelow the peer's last ACK, or below a no-gap Backup takeover's new base\n(synchronize_next_sequence_number sets peer_ack = base), rejected the\nwhole report. A receiver NAKing a range that straddles that base\ntherefore got neither a DROPREQ for the part below nor a retransmission\nof the retained part.\n\nlibsrt (v1.5.4 core.cpp processCtrlLossReport) splits each range at\nm_iSndLastAck, its peer or fake ACK: the part below gets one DROPREQ\nwith message number 0, the rest goes to the loss list. Only a range\nbeyond m_iSndCurrSeqNo is discarded.\n\nChange (libsrt parity, split): every position below oldest_unacked as of\nthe report's arrival gets the message-number-0 DROPREQ, and a straddling\nrange is split. The report stays all-or-none for positions at or above\nthe base, so a beyond-sent position still rejects it whole. peer_ack and\nPendingNak::dropped_from only narrowed this, so they are removed, and\nskip_to_sequence_number no longer takes wire_from (the connection still\nsends the takeover DROPREQ from it). These DROPREQs share\nMAX_DROPREQ_PER_NAK, so one report still yields at most 16.\n\nTests:\n- a_nak_reaching_below_the_base_gets_a_dropreq_and_retransmits_the_rest\n  (new): after synchronize_next_sequence_number(1000), a NAK 990..=1001\n  yields DROPREQ 990..=999 and retransmits 1000 and 1001.\n- a_nak_into_retired_drops_is_answered_with_a_dropreq_for_the_range: a\n  NAK for a position the peer acknowledged now gets a DROPREQ, not\n  InvalidNak (the contract changes to libsrt's).\n- prop_sender_differential_state_machine: the model NAKs 1..=window\n  positions below the base after every step and expects one DROPREQ for\n  the whole range, with nothing queued.\n\nMutation: with the below-base branch disabled (the old answer for the\nno-gap base), all three tests fail.\n\nChecks: cargo test -p srt-proto and -p pbt --test prop_sender pass;\nclippy -p srt-proto --all-targets --all-features -D warnings, fmt,\ntypos and reportcard are clean.\n\n* test(pbt): drop the sender model's now-unused sequence comparison\n\nProblem: CI (cargo xtask ci, -D warnings) failed to compile\nprop_sender: the `less` closure only served the removed model_peer_ack.\n\nChange: remove it.\n\nEvidence: cargo clippy -p pbt --all-targets -D warnings (with RUSTFLAGS\n-D warnings) is clean.\n\n* fuzz(sender_window): accept a message-0 DROPREQ for a range below the base\n\nProblem: CI's fuzz smoke (fuzz_sender_window, crash input Cgo/AQU=)\npanicked with \"DROPREQ for a position that was never dropped\". The\noracle required every DROPREQ a NAK yields to name a tracked tombstone.\nSince the previous commit, a NAK below the base (here [0,0] against\nbase 0x013f0a0a) is answered with a message-number-0 DROPREQ, as libsrt\nanswers one below m_iSndLastAck.\n\nChange: a DROPREQ must now name a tracked tombstone, or carry message\nnumber 0 and lie wholly behind the base sampled before the NAK.\n\nEvidence: for the CI crash input, the decoded action is a NAK [0,0]\nanswered by DROPREQ msgno 0 [0,0]; 0 lies behind the base, so the new\noracle accepts it. The tombstone half is unchanged. cargo check of the\nfuzz target passes; there is no local nightly/cargo-fuzz, so the fuzz\nsmoke itself runs in CI.\n\n* fix(dropreq): keep received packets for an unnamed DROPREQ; skip NAKs a peer ACK overtook\n\nProblem (review of 1b34529): removing the peer_ack floor made the sender\nanswer a NAK for positions the peer had already acknowledged with a\nmessage-number-0 DROPREQ. The srt-rs receiver handled every DROPREQ\nwith drop_range -> remove_drop_packets, which removes received packets\nstill waiting for TSBPD delivery. Trigger: NAK(N), then N arrives, then\nACK(>N) overtakes the NAK. The sender answers the stale NAK with\nDROPREQ [N,N], and the receiver destroys the packet it recovered.\n\nlibsrt v1.5.4 processCtrlDropReq never removes a received packet:\nwith TSBPD and TLPKTDROP it only clears the loss lists and moves the\nreceive position; otherwise it drops with KEEP_EXISTING.\n\nChange:\n- Receiver: a message-number-0 DROPREQ goes to the new\n  ReceiverBuffer::drop_missing_range. It clears losses, advances the\n  frontier and the expected sequence, and keeps received packets.\n  libsrt senders send these for every NAK below their last ACK, so this\n  also protects srt-rs receivers from them. A named message's DROPREQ\n  keeps drop_range: live srt-rs messages can span packets\n  (send_message fragments), so they are not all solo, and purging a\n  dropped message's fragments remains wanted. The existing\n  a_dropreq_behind_the_span_spares_packets_sharing_its_slots exercises\n  that named-message path; its expectation (remove the range, spare a\n  slot alias) was not the bug and is unchanged.\n- Sender (defence in depth): peer_ack is back, now the newest real\n  ACK since the sequence was set. It is a u32 with a NO_PEER_ACK\n  sentinel, to keep SenderBuffer within its pinned 480-byte bound. The\n  part of a NAK below it is skipped silently (no DROPREQ, no\n  retransmission); the rest below the base still gets the msgno-0\n  DROPREQ, including after a no-gap takeover, where peer_ack resets.\n- Doc fix: validate_nak_position's stale \"drop retired without a peer\n  ACK\" wording.\n\nTests:\n- a_loss_report_an_ack_overtook_keeps_the_recovered_packet (new, pair\n  level, TSBPD 120 ms): DATA 1 lost, NAK held, DATA 1 arrives, ACK\n  delivered, then the held NAK. All three payloads are delivered.\n- an_unnamed_dropreq_keeps_packets_already_received (new): a crafted\n  msgno-0 DROPREQ for a received packet, as libsrt sends one, keeps it.\n- Both fail on 1b34529 (checked in an isolated tree and target dir:\n  \"one!\" is lost, delivery is [zero, two!]).\n- a_nak_an_ack_overtook_is_skipped_without_a_dropreq (new, sender\n  unit).\n- a_nak_into_retired_drops_is_answered_with_a_dropreq_for_the_range: a\n  NAK below a stale ACK is now Ok(empty), not a DROPREQ.\n- prop_sender_differential_state_machine: models the floor.\n\nMutations:\n- Receiver guard off: an_unnamed_dropreq_keeps_packets_already_received\n  fails. The pair test still passes, because the sender floor stops the\n  DROPREQ.\n- Sender floor off: a_nak_an_ack_overtook_is_skipped_without_a_dropreq,\n  the retired-drops test and the property test fail. The pair test still\n  passes, because the receiver guard keeps the packet.\n- Both off: both new integration tests fail.\n\nChecks: cargo test -p srt-proto and -p pbt --test prop_sender pass;\nclippy -p srt-proto -p pbt --all-targets --all-features -D warnings,\nfmt, typos and reportcard are clean.\n\n* fix(sender): bound the NAK floor to a window below the base, never past it\n\nProblem (re-review of 7fea2f6): handle_ack recorded any ACK at or below\noldest_unacked as peer_ack, however old. With peer_ack unset, an ACK\nalmost 2^30 behind (stale or spoofed) was accepted. Once the base\nadvanced, it wrapped to read as ahead of the base, and real ACKs could\nno longer replace it. skip_nak_acked then stepped every NAKed position\nafter the base over without validating it.\n\nEffect: retained dropped messages a NAK named got no DROPREQ (the\nreceiver keeps reporting them until its own expiry), and a report\nnaming a never-sent position passed as credible peer activity. Live\nretained packets were still retransmitted, because commit_nak queues\nthe whole range; so the effect is lost DROPREQs and missed validation,\nnot lost retransmission.\n\nChange:\n- handle_ack records peer_ack only for an ACK within negotiated_window\n  below the base, and only if it is newer than the current one.\n- skip_nak_acked skips only positions below both the floor and the\n  report's base (retired_from). Both bounds are measured forward from\n  the position, so a corrupted floor can never hide a position at or\n  after the base.\n- VENDOR.md F02 row updated.\n\nTests (sender unit):\n- a_stale_ack_far_behind_the_base_cannot_hide_positions_after_it: ACK\n  0x4000_0001 at base 0, ACK 3, three more packets dropped. A NAK 3..=5\n  gets their DROPREQs, and a NAK for never-sent 6 is InvalidNak.\n- an_ack_beyond_a_window_behind_the_base_is_not_a_peer_ack: the far ACK,\n  then a 32-packet flight dropped and retired without a peer ACK. A NAK\n  2..=31 gets DROPREQ msgno 0 2..=31.\n- a_floor_ahead_of_the_base_never_hides_a_position_after_it: peer_ack\n  forced ahead of the base. A NAK 0..=2 into retained drops gets their\n  DROPREQs, and never-sent 3 is InvalidNak.\n\nMutations:\n- Window bound replaced by 7fea2f6's \"at or below the base\": the\n  beyond-a-window test fails.\n- Base clamp removed from skip_nak_acked: the floor-ahead test fails.\n- Both removed (7fea2f6 behaviour): all three fail, got Ok([]).\n\nChecks: cargo test -p srt-proto and -p pbt --test prop_sender pass;\nclippy -p srt-proto -p pbt --all-targets --all-features -D warnings,\nfmt, typos and reportcard are clean.",
          "timestamp": "2026-12-12T03:31:07Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/b204627f00838b67d58bb3361a3cff300d05a8fe"
        },
        "date": 1797072380842,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 41980.7,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 103033.4,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 65067.8,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "9fffbdf54eba68379817a20a6f07ac9247f3d610",
          "message": "Admit legacy Backup takeover using retained receive data (#218)\n\n* Use retained Backup receive data to admit legacy takeover\n\n- Avoid dropping a no-gap takeover while the old leg has ACKed a contiguous prefix that still awaits group playout. Use only that locally retained prefix to advance an empty, legacy standby receive window; never advance group playout or standby ACK evidence.\n- Do not skip over the old leg’s retained DATA just because the standby has a later packet ready. Keep rejecting unauthenticated beyond-window DATA without a sibling proof.\n- 65 focused protocol cases passed, including plaintext and CTR takeover before playout with 31-bit wrap coverage, and all 34 libsrt interop cases passed with SRT_REQUIRE_BONDING=1 at Haivision 899348d8.\n\n* Exercise Backup skip guard with unequal playout delays\n\n- Make standby DATA due while the old leg still retains the acknowledged prefix. Require no skip before that prefix plays.\n- Disabling the guard fails at the 300 ms poll. Restoring it passes 65 focused protocol cases and all 34 bonding-enabled libsrt interop cases.\n\n* Flatten the legacy Backup regression matrix\n\n- Keep the same four cipher/sequence cases without nested loops that exceeded the test complexity limit. Targeted Clippy with -D warnings and the timed regression both pass.\n\n* Prove the retained Backup prefix independently of its suffix\n\n- Stop the proof at the first missing packet even if a later DATA arrives or a DROPREQ advances the ACK. Preserve the constant-time fully contiguous case and skip full indexed blocks when searching for a hole.\n- Cover a 64-packet primary and 32-packet standby with a reordered tail, and a dropped position across sequence wrap. Both regressions fail with the old all-or-nothing proof. Scoped Clippy, 67 protocol tests, and 34 bonding-enabled real-libsrt interop tests pass.",
          "timestamp": "2026-12-13T05:40:26Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/9fffbdf54eba68379817a20a6f07ac9247f3d610"
        },
        "date": 1797158757899,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 30807.9,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 74043.4,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 52365.7,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "9fffbdf54eba68379817a20a6f07ac9247f3d610",
          "message": "Admit legacy Backup takeover using retained receive data (#218)\n\n* Use retained Backup receive data to admit legacy takeover\n\n- Avoid dropping a no-gap takeover while the old leg has ACKed a contiguous prefix that still awaits group playout. Use only that locally retained prefix to advance an empty, legacy standby receive window; never advance group playout or standby ACK evidence.\n- Do not skip over the old leg’s retained DATA just because the standby has a later packet ready. Keep rejecting unauthenticated beyond-window DATA without a sibling proof.\n- 65 focused protocol cases passed, including plaintext and CTR takeover before playout with 31-bit wrap coverage, and all 34 libsrt interop cases passed with SRT_REQUIRE_BONDING=1 at Haivision 899348d8.\n\n* Exercise Backup skip guard with unequal playout delays\n\n- Make standby DATA due while the old leg still retains the acknowledged prefix. Require no skip before that prefix plays.\n- Disabling the guard fails at the 300 ms poll. Restoring it passes 65 focused protocol cases and all 34 bonding-enabled libsrt interop cases.\n\n* Flatten the legacy Backup regression matrix\n\n- Keep the same four cipher/sequence cases without nested loops that exceeded the test complexity limit. Targeted Clippy with -D warnings and the timed regression both pass.\n\n* Prove the retained Backup prefix independently of its suffix\n\n- Stop the proof at the first missing packet even if a later DATA arrives or a DROPREQ advances the ACK. Preserve the constant-time fully contiguous case and skip full indexed blocks when searching for a hole.\n- Cover a 64-packet primary and 32-packet standby with a reordered tail, and a dropped position across sequence wrap. Both regressions fail with the old all-or-nothing proof. Scoped Clippy, 67 protocol tests, and 34 bonding-enabled real-libsrt interop tests pass.",
          "timestamp": "2026-12-13T05:40:26Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/9fffbdf54eba68379817a20a6f07ac9247f3d610"
        },
        "date": 1797245250373,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 41042.5,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 99584.7,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 63116.9,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "Saikrishna Edupuganti",
            "username": "krsna1729",
            "email": "6157640+krsna1729@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "9fffbdf54eba68379817a20a6f07ac9247f3d610",
          "message": "Admit legacy Backup takeover using retained receive data (#218)\n\n* Use retained Backup receive data to admit legacy takeover\n\n- Avoid dropping a no-gap takeover while the old leg has ACKed a contiguous prefix that still awaits group playout. Use only that locally retained prefix to advance an empty, legacy standby receive window; never advance group playout or standby ACK evidence.\n- Do not skip over the old leg’s retained DATA just because the standby has a later packet ready. Keep rejecting unauthenticated beyond-window DATA without a sibling proof.\n- 65 focused protocol cases passed, including plaintext and CTR takeover before playout with 31-bit wrap coverage, and all 34 libsrt interop cases passed with SRT_REQUIRE_BONDING=1 at Haivision 899348d8.\n\n* Exercise Backup skip guard with unequal playout delays\n\n- Make standby DATA due while the old leg still retains the acknowledged prefix. Require no skip before that prefix plays.\n- Disabling the guard fails at the 300 ms poll. Restoring it passes 65 focused protocol cases and all 34 bonding-enabled libsrt interop cases.\n\n* Flatten the legacy Backup regression matrix\n\n- Keep the same four cipher/sequence cases without nested loops that exceeded the test complexity limit. Targeted Clippy with -D warnings and the timed regression both pass.\n\n* Prove the retained Backup prefix independently of its suffix\n\n- Stop the proof at the first missing packet even if a later DATA arrives or a DROPREQ advances the ACK. Preserve the constant-time fully contiguous case and skip full indexed blocks when searching for a hole.\n- Cover a 64-packet primary and 32-packet standby with a reordered tail, and a dropped position across sequence wrap. Both regressions fail with the old all-or-nothing proof. Scoped Clippy, 67 protocol tests, and 34 bonding-enabled real-libsrt interop tests pass.",
          "timestamp": "2026-12-13T05:40:26Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/9fffbdf54eba68379817a20a6f07ac9247f3d610"
        },
        "date": 1797331600114,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 43374.1,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 103095.6,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 61091.9,
            "unit": "pkt/s"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "dependabot[bot]",
            "username": "dependabot[bot]",
            "email": "49699333+dependabot[bot]@users.noreply.github.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "26d4dfc9f01d23dc632e2377369b400ca897c966",
          "message": "chore(deps): bump the cargo-minor-patch group with 4 updates (#219)\n\nBumps the cargo-minor-patch group with 4 updates: [getrandom](https://github.com/rust-random/getrandom), [socket2](https://github.com/rust-lang/socket2), [mio](https://github.com/tokio-rs/mio) and [tokio](https://github.com/tokio-rs/tokio).\n\n\nUpdates `getrandom` from 0.4.3 to 0.4.4\n- [Changelog](https://github.com/rust-random/getrandom/blob/master/CHANGELOG.md)\n- [Commits](https://github.com/rust-random/getrandom/compare/v0.4.3...v0.4.4)\n\nUpdates `socket2` from 0.6.5 to 0.6.7\n- [Release notes](https://github.com/rust-lang/socket2/releases)\n- [Changelog](https://github.com/rust-lang/socket2/blob/master/CHANGELOG.md)\n- [Commits](https://github.com/rust-lang/socket2/compare/v0.6.5...v0.6.7)\n\nUpdates `mio` from 1.2.5 to 1.2.6\n- [Release notes](https://github.com/tokio-rs/mio/releases)\n- [Changelog](https://github.com/tokio-rs/mio/blob/master/CHANGELOG.md)\n- [Commits](https://github.com/tokio-rs/mio/compare/v1.2.5...v1.2.6)\n\nUpdates `tokio` from 1.54.1 to 1.54.2\n- [Release notes](https://github.com/tokio-rs/tokio/releases)\n- [Commits](https://github.com/tokio-rs/tokio/compare/tokio-1.54.1...tokio-1.54.2)\n\n---\nupdated-dependencies:\n- dependency-name: getrandom\n  dependency-version: 0.4.4\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: cargo-minor-patch\n- dependency-name: socket2\n  dependency-version: 0.6.7\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: cargo-minor-patch\n- dependency-name: mio\n  dependency-version: 1.2.6\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: cargo-minor-patch\n- dependency-name: tokio\n  dependency-version: 1.54.2\n  dependency-type: direct:production\n  update-type: version-update:semver-patch\n  dependency-group: cargo-minor-patch\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>\nCo-authored-by: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
          "timestamp": "2026-12-15T11:31:36Z",
          "url": "https://github.com/krsna1729/srt-rs/commit/26d4dfc9f01d23dc632e2377369b400ca897c966"
        },
        "date": 1797417868299,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "compio",
            "value": 30540.1,
            "unit": "pkt/s"
          },
          {
            "name": "mio",
            "value": 76688.5,
            "unit": "pkt/s"
          },
          {
            "name": "tokio",
            "value": 46845.8,
            "unit": "pkt/s"
          }
        ]
      }
    ]
  }
}