# Receiver progression: single-source-of-truth invariants (#66)

This document audits the progression coordinates of `ReceiverBuffer`
(`crates/srt-protocol/src/srt_receiver.rs`). It states which state is
authoritative for each protocol fact, which values are derived indexes or
cached hints, and the invariants that survive duplicate arrival, loss
recovery, forced advance, TLPKTDROP, DROPREQ, group ownership transfer,
31-bit wraparound, and application backlog.

The audited state is intentionally **not** collapsed into one counter:
delivery positions, per-leg ACK evidence, classified loss membership,
retained payloads, and application-owned backlog are distinct domains.
`ReceiverBuffer` keeps one authority per domain and derives the rest.

## Authority table

| Semantic fact | Authoritative state | Derived / index-only state | Authority rule and repair | Pinned by |
| --- | --- | --- | --- | --- |
| Next cumulative receive/delivery position (first unresolved) | `expected_seq` with `loss_list.first()` and `loss_detection_frontier` | `ReceiverBuffer::expected_sequence()`, `first_unresolved_seq()` | At every externally observable point, `expected_seq == loss_list.first().unwrap_or(loss_detection_frontier + 1)` (31-bit circular). Every mutation that removes losses, advances the frontier, or receives the expected position re-derives it through `first_unresolved_seq()`. Forced advance and DROPREQ move it by clearing the affected interval, not by walking positions. | `receiver_progression_queries_match_reference_model`; unit tests `forced_advance_accounts_for_skipped_positions_at_frontier`, `drop_range_keeps_or_advances_first_loss_as_needed`, `dropped_positions_between_repaired_losses_do_not_pin_the_ack` |
| Classified receive interval | `loss_detection_frontier` | `classification_frontier()` | Positions through the inclusive frontier form one contiguous classified interval. It never moves backward; DATA beyond it classifies only the newly exposed suffix, while DATA at or behind it can only recover a recorded loss, fill/retire an already classified position, or be a duplicate. `advance_expected_sequence` and `advance_drop_frontier` extend it without exposing skipped/dropped positions as new loss. | `wide_gap_classification_work_is_window_independent`; `loss_frontier_emits_each_newly_exposed_position_once`; reference model |
| Loss membership and oldest loss | `loss_list` (`LossBitmap` over the negotiated window) | `first_missing_sequence()`, `next_loss_run()`, `generate_periodic_nak()`, `stats().packets_in_loss_list`, `ReceiverBuffer::is_lost` (crate) | The bitmap is the sole membership authority; its `RangeBitset` summary words are an internal index, not a second set. Entries are inserted only for newly classified positions beyond the frontier, removed on recovery, DROPREQ, TLPKTDROP, or forced advance, and remain within the circular window relative to `expected_seq`. No loss position precedes `expected_seq`. | `loss_membership_matches_exposed_but_unreceived_positions`; `loss_bitmap_range_ops_and_runs_cross_words_and_sequence_wrap`; `loss_bitmap_matches_set_for_non_power_of_two_windows`; reference model |
| Retained payload membership | `packets: AdaptiveReceiverPacketWindow` | Sparse/dense page masks, page summary words, live/retired counts, `stats().packets_in_buffer`, `sparse_pages()`/`dense_pages()` | The packet window is the sole membership authority. Its page occupancy masks and summary words are indexes over the same slots; retired pages are excluded from live lookups until bounded release. No cached mirror counts payloads. | `receiver_packet_storage_is_ordered`; `wide_dropreq_work_per_visit_is_window_independent`; reference model |
| Oldest retained delivery position | `packets` (derived via circular successor order from the live span) | `oldest_retained_seq: Option<u32>` cache; `oldest_retained_sequence()` | `oldest_retained_seq` is locally repairable and never independently mutated as evidence: insertion lowers it when a retained sequence precedes the current head (`insert_retained_packet`); delivery replaces it with the next live successor (`remove_retained_packet`); removal of the oldest in a DROPREQ range replaces it with the successor after the range (`remove_drop_packets`); forced advance clears the range below the target and re-derives it from the packet window (`refresh_retained_hints`); empty window clears it. It may precede `expected_seq` when TSBPD retains acknowledged packets for playout; that is not stale state. | `retained_prefix_stops_at_a_drop_even_when_the_ack_passes_it`; `forced_advance_retires_old_packets_before_rebasing_live_span`; `retained_packet_anchors_drop_progress_across_sequence_wrap`; reference model |
| Initial contiguous received region | `packets` occupancy masks | `contiguous_received_end()`, `retained_prefix_end()` | Derived from consecutive live slots starting at `oldest_retained_seq`; no separate contiguous-prefix cache. It stops at the first absent slot (received packet gap) and is wrap-aware; it does not equate dropped/retired positions with received DATA. | `receiver_queries_cover_empty_gapped_complete_and_duplicates`; `receiver_queries_cover_wrap_loss_runs_and_delivery_blocking`; reference model |
| First present sequence after first gap | `packets` circular successor structure | `first_present_sequence_after_first_gap()` | Derived from `loss_list.first()` plus a successor search; filtered to strictly-forward circular order so a predecessor cannot be mistaken for a post-gap packet. No cached post-gap pointer. | `receiver_queries_cover_empty_gapped_complete_and_duplicates`; `receiver_queries_cover_wrap_loss_runs_and_delivery_blocking`; reference model |
| Next loss run | `loss_list` range search | `next_loss_run()` | Oldest contiguous run beginning at the oldest loss, returned as an inclusive wrap-aware `LossRange`; computed by one run query, not by enumerating loss positions or walking the window. | `receiver_queries_cover_empty_gapped_complete_and_duplicates`; `receiver_queries_cover_wrap_loss_runs_and_delivery_blocking`; periodic NAK bitmap work tests; reference model |
| Next deliverable sequence (deliverable successor) | `oldest_retained_seq` plus `loss_list.first()` | `next_deliverable_sequence()`, `find_deliverable_seq(now)` (crate/test view) | There is no `delivery_seq_hint` cache. Delivery candidate is the oldest retained packet only when no older unresolved loss precedes it; `find_deliverable_seq` then adds the TSBPD deadline check. This preserves strict circular delivery order even with decreasing timestamps. | `tsbpd_head_blocks_later_packets_with_earlier_timestamps`; `tsbpd_recovered_head_blocks_an_earlier_deadline`; reference model |
| Earliest pending TSBPD delivery | `oldest_retained_seq` + retained entry timestamp + TSBPD time base/drift/wrap state | `earliest_pending_deadline()`, `deliverable_sequence(now)` (test support) | Derived from the head entry, never sorted across the window. An insertion changes it only when the inserted packet becomes the new oldest retained entry or opens the timestamp wrap period (which changes the pre-wrap carry applied to an existing head); `receive_with_transition` reports this as `earliest_delivery_changed` without adding a scan to the healthy path. | `tsbpd_head_blocks_later_packets_with_earlier_timestamps`; `tsbpd_delivery_matches_a_sequence_ordered_queue`; `receiver_transition_reports_earliest_and_initial_gap`; reference model |
| Insertion transition facts | Pre/post authority in `receive_with_transition` | `ReceiveTransition` (`accepted`, `new_loss`, `earliest_delivery_changed`, `closed_initial_gap`) | Returned, not stored: `accepted` is whether the packet was retained; `new_loss` is the newly classified suffix; `closed_initial_gap` is true when the oldest loss position before insertion was the inserted sequence; `earliest_delivery_changed` compares the head deadline across the insertion only in the rare head/wrap-changing cases. `receive()` delegates and returns only `new_loss`; no transition cache is authoritative. | `receiver_transition_reports_earliest_and_initial_gap`; `in_order_receive_transition_adds_no_work_to_healthy_path`; reference model |
| Per-leg contiguous ACK frontier | `ack_evidence_offset` relative to `expected_seq` | `ack_sequence()`, `contiguous_ack_frontier()`, `AckPacket::ack_seq`, `last_ack_seq`, `last_ackacked_seq` | The ACK position is `expected_seq + min(0, ack_evidence_offset)`, i.e. `min(expected, absolute DATA/drop evidence frontier)` in circular order. DATA and DROPREQ advance evidence; forced advance and group retirement move expected without fabricating evidence, leaving the offset negative and the ACK clamped behind expected until this leg has evidence. `ack_evidence_offset` is a single scalar relative coordinate, never a second expected sequence. | `receiver_progression_queries_match_reference_model`; `group_retirement_does_not_ack_other_leg_until_actual_evidence_across_wrap`; `group_light_ack_reports_only_late_leg_data_across_wrap`; `dropped_positions_between_repaired_losses_do_not_pin_the_ack` |
| ACK bookkeeping and suppression | `last_ack_time`, `last_ack_seq`, `packets_since_ack`, `full_acks_sent`, `last_ackacked_seq`/`number`, `last_advertised_buffer`, `window_reopen_armed`, ACK timestamp ring | `should_send_ack`, `ack_number()`, `should_emit_timer_ack`, `receive_window_reopened`, cumulative ACK counters | Bookkeeping records what was sent/confirmed; it does not advance progression. ACK generation recomputes position and available-buffer from authority; periodic suppression compares recorded confirmation to recomputed position and advertised capacity. ACK numbers are low 31 bits of the full-ACK counter. | `test_periodic_ack_suppressed_until_position_or_buffer_changes`; `stale_ackack_does_not_confirm_a_newer_full_ack`; `ack_numbers_follow_libsrts_31_bit_domain_through_zero` |
| Receive-window occupancy and available capacity | `packets.len()` + `loss_list.len()` + `application_backlog_packets` (each domain authoritative) | `protocol_occupancy()`, `receive_occupancy()`, `available_buffer_packets()`, `ReceiverStats::{packets_in_buffer, packets_in_loss_list, available_buffer_packets}` | The three domains are distinct authorities but share one hard configured window. `available = max_buffer_size - packets.len() - loss_list.len() - application_backlog_packets` never underflows; `protocol_occupancy + application_backlog_packets <= max_buffer_size` is invariant across accepted DATA, DROPREQ/drop missing, forced advance, delivery/queue transfer, and reconnect retirements. Loss reservations for forward DATA count the positions that will become losses as well as the arriving packet. | `receiver_state_machine_preserves_hard_occupancy`; `application_backlog_consumes_and_restores_receive_capacity`; `application_backlog_bounds_forward_drop_loss_reservations`; reference model |
| Application backlog accounting | `application_backlog_packets` owned by the connection's delivery queue (`set_application_backlog_packets`) | `available_buffer_packets()` / advertised ACK window | Backlog transfers occupied packet positions from the receiver's retained queue to the application queue rather than freeing capacity; setting it asserts no overflow and clamps to the configured window. Popping from the receiver into backlog does not change `expected_seq`, loss membership, or ACK position. | `application_backlog_consumes_and_restores_receive_capacity`; connection queue transfer tests |
| Group membership and ownership transfer | Owning `SrtConnection` / `SrtGroup` member lifecycle; receiver progression remains authoritative inside each leg | Group cursor (`next_receive_sequence`), group pending/owned packet reservations, inherited `GroupReceiveTime` | Transferring a member out (`remove_member_connection`) and adding it to another group moves the `SrtConnection` with its receiver intact; group-owned payload reservations are charged once, then bounded by the remaining member window. Group alignment transfers the connection's receive positions via `advance_expected_sequence` (forced advance: no fabricated ACK evidence) and inherits receive clock phase only when the receiver clock has drained (retained packets and losses empty) or at an equal/newer phase. Clock inheritance never rewrites sequence membership or occupancy. | `receiver_member_connection_transfer_preserves_progression`; existing group backup/replacement fixtures (`backup_member_state.rs`, `backup_prefix_challenger.rs`); reference model forced-advance/group-time transitions |
| TSBPD wrap state | Sender timestamps in retained entries + `tsbpd_time_base`, `wrapping_period_active`, `wrap_generation`, `drift_tracer` | `tsbpd_times(timestamp)`, `delivery_time(entry)`, `find_deliverable_with_times(now)`, `pop_ready_with_source_time`, `group_time()`, `gives_up_at()`, `estimated_tail_drop_time()` | Wrapping is inferred from retained packet timestamps and KEEPALIVE/ACKACK inputs; the period opens on a timestamp at/after `WRAPPING_PERIOD_START`, stays open while a pre-wrap retained head or unresolved loss could exist, and closes by folding `MAX_TIMESTAMP + 1` into the time base at `[30s, 60s]` or the next post-wrap delivery. `wrap_generation` is a monotonic epoch counter so group peers can compare phases independent of signed drift. No packet copy carries a cached delivery time. | `test_wrapping_period_delivery_time_compensation`; `packets_buffered_when_the_wrap_period_starts_stay_in_order`; `keepalive_keeps_the_wrap_period_open_while_a_pre_wrap_packet_is_held`; `keepalive_keeps_the_wrap_period_open_while_a_loss_is_unresolved` |

## Invariant checklist by transition

1. **Duplicate arrival** (`receive_with_transition`, packet already retained):
   no sequence state, loss, retained occupancy, ACK evidence, or backlog moves;
   `accepted == false`, `closed_initial_gap == false`,
   `earliest_delivery_changed == false`. A late valid DATA behind `expected_seq`
   is counted as a duplicate for payload retention but may advance ACK
   evidence up to that packet (never past it).
2. **Recovered loss**: removing a loss at or after `expected_seq` cannot move
   `expected_seq` backward; if the recovered position was the expected/first
   loss, `expected_seq` re-derives to the next loss or `frontier + 1`, and
   `closed_initial_gap` is true exactly when the oldest missing position was
   filled. Filling an out-of-order loss leaves `expected_seq` at the older gap.
3. **Forced advance** (group alignment / ownership catch-up):
   positions skipped through the new target are folded into the classification
   frontier without entering the loss list, retained packets and losses below
   the target are removed in bounded range operations, and `expected_seq`
   re-derives from remaining losses or `frontier + 1`. ACK evidence is not
   fabricated; the ACK frontier stays clamped to actual evidence.
4. **TLPKTDROP (`drop_too_late`)**: gives up at most the single head gap;
   removes its losses, records drop evidence through the gap end, re-derives
   `expected_seq`, and leaves retained packets untouched. A retained packet
   before the oldest loss blocks expiry.
5. **DROPREQ (`drop_range` / `drop_missing_range`)**: validates window and
   occupancy before mutation; extends the frontier and classifies newly
   exposed prefix loss; removes only requested-range packets (when allowed) and
   losses; re-derives `expected_seq`; counts each dropped position once. The
   cached oldest retained hint is repaired from the successor after the range
   when the range removes the current oldest.
6. **Delivery (`pop_ready` / `pop_ready_with_source_time`)**: only the oldest
   retained entry can be delivered when no older loss blocks it and its TSBPD
   deadline is due; popping removes that entry and repairs `oldest_retained_seq`
   to the next live successor. It does not alter `expected_seq`, losses, or
   ACK evidence.
7. **Group ownership transfer**: removing a member returns its protocol core
   with receiver state intact; adding it to another group does not duplicate or
   drop receiver reservations. Group-driven forced advance follows the forced
   advance rules above; inherited receive clock state is applied only when the
   receiver has no retained packets/losses or on equal/newer phase, and does not
   rewrite sequence coordinates.
8. **Wraparound (31-bit sequence and 32-bit timestamp)**: all fifo/circular
   comparisons use `sequence_greater_than` / `sequence_less_than` /
   `SEQUENCE_MASK`, range arithmetic works across `0x7fff_ffff -> 0`, and
   timestamp carry is applied through `packet_base_time` rather than cached in
   packet records.
9. **Application backlog**: `protocol_occupancy + application_backlog_packets
   <= max_buffer_size`; queue transfer conserves occupied positions; advertised
   available capacity is always the derived subtraction, never a separate
   counter.

## Exposed read-only query surface (#67)

The additive API in `srt_proto::receiver` exposes the same authorities without
changing scheduling or duplicating state:

- `ReceiverBuffer::contiguous_received_end()`
- `ReceiverBuffer::first_missing_sequence()`
- `ReceiverBuffer::first_present_sequence_after_first_gap()`
- `ReceiverBuffer::next_deliverable_sequence()`
- `ReceiverBuffer::oldest_retained_sequence()`
- `ReceiverBuffer::next_loss_run()`
- `ReceiverBuffer::contiguous_ack_frontier()`
- `ReceiverBuffer::classification_frontier()`
- `ReceiverBuffer::receive_with_transition() -> ReceiveTransition`
  (`accepted`, `new_loss`, `earliest_delivery_changed`, `closed_initial_gap`)
  while `ReceiverBuffer::receive()` remains the loss-only compatibility path.

These queries are derived from existing authority (packet window occupancy
masks, loss bitmap runs/summary, scalar expected/frontier/evidence, and the
oldest-retained cache). The insertion transition captures only local pre/post
facts and adds no window scan to the healthy in-order receive path; work-counter
and reference-model tests pin that property.
