# Timeliness telemetry decomposition

A packet can miss a user-visible latency objective at four different
boundaries. `ConnectionStats` and the transport telemetry must name the
boundary instead of collapsing every miss into one generic loss/late counter.

```text
network arrival
      |
      v
protocol accepts it before its TSBPD deadline
      |
      v
protocol makes it deliverable
      |
      v
runtime/application polls it
      |
      v
application consumes it
```

## Planes and authoritative fields

| Plane | Question | Authoritative counters / snapshots |
|---|---|---|
| Network -> protocol deadline | Did the packet arrive before its playout deadline? | `ReceiverStats::data_arrived_before_tsbpd_deadline`, `data_arrived_after_tsbpd_deadline`, `arrival_slack_total_micros`, `arrival_slack_max_micros`, `arrival_lateness_total_micros`, `arrival_lateness_max_micros` (TSBPD-enabled sessions only) |
| Protocol readiness | How late was a packet when the receiver made it deliverable, and how long did it wait between deadline and polling? | `ReceiverStats::packets_delivered`; `delivery_lateness_total_micros`, `delivery_lateness_max_micros` (TSBPD-enabled sessions only) |
| Application backlog | How many received packets are waiting in the bounded application queue, and how old is that queue? | `ReceiverStats::application_backlog_packets`, `application_backlog_peak_packets`, `application_backlog_age_peak_micros`; transport `ShardTelemetrySnapshot::queue_items`, `queue_oldest_age_us`, `queue_peak_age_us` |
| Runtime service | How late did the owner visit run relative to its intended deadline? | `ShardTelemetrySnapshot::service_visits`, `lateness_samples`, `lateness_max_us`, `lateness_buckets` |
| Timer productivity | Did a fired protocol timer produce output, an event, or a state transition? | `TimerStats::fires`, `TimerStats::productive` |
| Drop reason | Was a missing/received position dropped by TSBPD timeout or by a peer DROPREQ? | `ReceiverStats::packets_dropped_by_tlpktdrop`, `packets_dropped_by_peer_dropreq` (still included in `total_dropped` / interval `packets_dropped`) |
| Duplicate physical arrival | Did a packet arrive again after the logical position had already been delivered/retired? | `ReceiverStats::duplicates_after_delivery` (still included in `total_duplicates` / interval `packets_duplicate`) |

All counters are cumulative and non-clearing. Interval counts and rates are
derived from two snapshots with `ConnectionStats::interval_since`, as for the
existing sender/receiver counters. Maximum/high-water fields
(`arrival_slack_max_micros`, `arrival_lateness_max_micros`,
`delivery_lateness_max_micros`, `application_backlog_peak_packets`,
`application_backlog_age_peak_micros`) are snapshot only and are not subtracted
into interval deltas. Instantaneous fields (`application_backlog_*`) describe
the sample moment and are not turned into rates.

## Keeping the decomposition cheap

- Arrival slack/lateness is computed once at acceptance from the same
  `delivery_time` calculation already used for playout prerequisites; no
  per-packet trace or allocation is added.
- Delivery lateness is computed once when a deliverable packet is popped. It
  is the time from the packet's TSBPD deadline to the protocol delivery poll,
  so it captures runtime/app scheduling delay rather than network delay.
- Application backlog age is observed only at protocol clock events that
  already carry `Timestamp`; the transport's shard telemetry supplies the
  runtime-facing queue age independently.
- Duplicate and drop categories are split at the existing decision points so
  the totals remain unchanged and no new scan is introduced.
- The receiver timing counters live in one boxed fixed-size block, and the rate
  estimator is boxed alongside it, so the inline receiver footprint guard
  stays within its existing budget.
- Timer productivity ignores self-rearming `SetTimer`/`ClearTimer` actions: a
  fire counts only when handling emitted a datagram, queued an event, changed
  state/handshake, changed receiver or assembler progress (packet delivery,
  retention/loss accounting, drop categories, inherited group receive clock),
  or changed pending application delivery counters.
- TSBPD deadline counters are not fabricated when TSBPD is disabled: arrival
  before/after-deadline and delivery-lateness fields stay zero, while
  `packets_delivered` still counts protocol deliveries.
