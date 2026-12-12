//! Property-based tests for SRT SenderBuffer

use proptest::prelude::*;
use srt_proto::Timestamp;
use srt_proto::receiver::LossRange;
use srt_proto::sender::{DroppedMessage, InvalidNak, NakReceipt, SenderBuffer};
use std::collections::HashSet;

/// Push a packet and mark its datagram as transmitted.
///
/// A peer's loss report is only credible for positions that were actually on
/// the wire, and the sender now rejects a report naming a position it never
/// transmitted, so the model has to be in the state a real sender reaches
/// once the transport has materialized the datagram.
fn push_transmitted(buf: &mut SenderBuffer, payload: Vec<u8>, now: Timestamp) -> bool {
    match buf.push(payload, 100, 1, now) {
        Some((header, _)) => {
            buf.note_data_submitted(header.sequence_number);
            true
        }
        None => false,
    }
}

/// Report single-sequence losses the way a receiver does, arriving at `now`.
fn report_losses(buf: &mut SenderBuffer, sequences: &[u32], now: Timestamp) {
    let ranges: Vec<LossRange> = sequences
        .iter()
        .map(|&sequence| LossRange {
            first_seq: sequence,
            last_seq: sequence,
        })
        .collect();
    let _ = buf.handle_nak_ranges(&ranges, now);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    #[test]
    fn test_sender_buffer_new(
        initial_seq in 0u32..0x7FFF_FFFFu32,
        flow_window in 1u32..10000u32,
        latency_ms in 0u16..1000u16,
    ) {
        let buf = SenderBuffer::new(initial_seq, flow_window, latency_ms);
        prop_assert_eq!(buf.next_sequence_number(), initial_seq);
        prop_assert!(buf.can_send());
        prop_assert!(buf.is_empty());
        prop_assert_eq!(buf.packets_in_flight(), 0);
    }

    #[test]
    fn test_sender_buffer_push_increments_seq(
        initial_seq in 0u32..0x7FFF_FF00u32,
        payload_len in 1usize..1000usize,
    ) {
        let mut buf = SenderBuffer::new(initial_seq, 8192, 120);
        let now = Timestamp::from_micros(0);
        let payload = vec![0u8; payload_len];

        let packet = buf.push(payload.clone(), 100, 12345, now);
        prop_assert!(packet.is_some());
        let (hdr, payload_bytes) = packet.expect("送信パケットは Some になる想定");
        prop_assert_eq!(hdr.sequence_number, initial_seq);
        prop_assert_eq!(payload_bytes.len(), payload_len);
        prop_assert_eq!(buf.next_sequence_number(), (initial_seq + 1) & 0x7FFF_FFFF);
        prop_assert_eq!(buf.packets_in_flight(), 1);
    }

    #[test]
    fn test_sender_buffer_push_multiple(
        initial_seq in 0u32..0x7FFF_FF00u32,
        count in 1usize..16usize, // 初期 congestion_window は 16
    ) {
        let mut buf = SenderBuffer::new(initial_seq, 8192, 120);
        let now = Timestamp::from_micros(0);

        for i in 0..count {
            let packet = buf.push(vec![i as u8], 100, 12345, now);
            prop_assert!(packet.is_some());
        }

        prop_assert_eq!(buf.packets_in_flight(), count as u32);
        prop_assert_eq!(
            buf.next_sequence_number(),
            (initial_seq.wrapping_add(count as u32)) & 0x7FFF_FFFF
        );
    }

    #[test]
    fn test_sender_buffer_ack_clears_packets(
        initial_seq in 0u32..0x7FFF_FF00u32,
        count in 1usize..16usize, // 初期 congestion_window は 16
        ack_count in 0usize..16usize,
    ) {
        let mut buf = SenderBuffer::new(initial_seq, 8192, 120);
        let now = Timestamp::from_micros(0);

        // パケットを送信
        for i in 0..count {
            buf.push(vec![i as u8], 100, 12345, now);
        }

        // ACK を処理
        let ack_seq = initial_seq.wrapping_add(ack_count.min(count) as u32) & 0x7FFF_FFFF;
        buf.handle_ack(ack_seq);

        let expected_remaining = count.saturating_sub(ack_count);
        prop_assert_eq!(buf.packets_in_flight(), expected_remaining as u32);
    }

    #[test]
    fn test_sender_buffer_nak_adds_to_loss_list(
        initial_seq in 0u32..0x7FFF_FF00u32,
    ) {
        let mut buf = SenderBuffer::new(initial_seq, 8192, 120);
        let now = Timestamp::from_micros(0);

        // 3 パケット送信
        push_transmitted(&mut buf, vec![1], now);
        push_transmitted(&mut buf, vec![2], now);
        push_transmitted(&mut buf, vec![3], now);

        prop_assert!(!buf.has_retransmit());

        // 中間のパケットを NAK
        let lost_seq = (initial_seq + 1) & 0x7FFF_FFFF;
        report_losses(&mut buf, &[lost_seq], now);

        prop_assert!(buf.has_retransmit());
    }

    #[test]
    fn retransmit_queue_matches_unique_retained_reference_model(
        initial_seq in 0u32..0x7FFF_FFE0u32,
        reports in prop::collection::vec(prop::collection::vec(0u8..48, 0..48), 0..24),
    ) {
        const SEQUENCE_MASK: u32 = 0x7FFF_FFFF;
        let mut sender = SenderBuffer::new(initial_seq, 32, 120);
        for _ in 0..32 {
            push_transmitted(&mut sender, vec![1], Timestamp::default());
        }

        let mut seen = HashSet::new();
        let mut expected = Vec::new();
        for report in reports {
            let sequences = report
                .into_iter()
                .map(|offset| initial_seq.wrapping_add(u32::from(offset)) & SEQUENCE_MASK)
                .collect::<Vec<_>>();
            // A report is applied whole or not at all: one position outside
            // the retained window invalidates the entire report, so the model
            // must predict the same no-op.
            let every_position_retained = sequences.iter().all(|&sequence| {
                (sequence.wrapping_sub(initial_seq) & SEQUENCE_MASK) < 32
            });
            report_losses(&mut sender, &sequences, Timestamp::default());
            if !every_position_retained {
                continue;
            }
            for sequence in sequences {
                if seen.insert(sequence) {
                    expected.push(sequence);
                }
            }
        }

        let actual = std::iter::from_fn(|| sender.pop_retransmit(1, Timestamp::default()))
            .map(|(header, _)| header.sequence_number)
            .collect::<Vec<_>>();
        prop_assert_eq!(actual, expected);
    }

    #[test]
    fn test_sender_buffer_retransmit(
        initial_seq in 0u32..0x7FFF_FF00u32,
    ) {
        let mut buf = SenderBuffer::new(initial_seq, 8192, 120);
        let now = Timestamp::from_micros(0);

        // 3 パケット送信
        push_transmitted(&mut buf, vec![1], now);
        push_transmitted(&mut buf, vec![2], now);
        push_transmitted(&mut buf, vec![3], now);

        // 中間のパケットを NAK
        let lost_seq = (initial_seq + 1) & 0x7FFF_FFFF;
        report_losses(&mut buf, &[lost_seq], now);

        // 再送パケットを取得
        let retransmit = buf.pop_retransmit(1, now);
        prop_assert!(retransmit.is_some());
        let (hdr, _payload) = retransmit.expect("再送パケットは Some になる想定");
        prop_assert_eq!(hdr.sequence_number, lost_seq);
        prop_assert!(hdr.retransmitted);

        // 再送後は loss_list が空
        prop_assert!(!buf.has_retransmit());
    }

    /// The negotiated window is the credit: filling it closes new DATA, and
    /// an ACK alone does not reopen it (only an advertised window does).
    #[test]
    fn test_sender_buffer_flow_window(
        flow_window in 1u32..64u32,
    ) {
        let mut buf = SenderBuffer::new(0, flow_window, 120);
        let now = Timestamp::from_micros(0);

        // フローウィンドウ分のパケットを送信
        for i in 0..flow_window {
            let packet = buf.push(vec![i as u8], 100, 1, now);
            prop_assert!(packet.is_some());
        }

        // これ以上は送信不可
        prop_assert!(!buf.can_send());
        let packet = buf.push(vec![0], 100, 1, now);
        prop_assert!(packet.is_none());

        // The cumulative ACK retires the flight but grants no new credit.
        buf.handle_ack(flow_window);
        prop_assert!(!buf.can_send());

        // A current advertisement of the same window reopens it.
        buf.set_peer_window(flow_window, flow_window);
        prop_assert!(buf.can_send());
    }

    #[test]
    fn test_sender_buffer_flow_window_gates_send(
        cwnd in 1u32..50u32,
    ) {
        let mut buf = SenderBuffer::new(0, cwnd, 120);
        let now = Timestamp::from_micros(0);

        // 交渉済みウィンドウ分のパケットを送信
        for i in 0..cwnd {
            let packet = buf.push(vec![i as u8], 100, 1, now);
            prop_assert!(packet.is_some());
        }

        // これ以上は送信不可
        prop_assert!(!buf.can_send());
    }

    #[test]
    fn test_sender_buffer_pacing(
        period in 100u64..10000u64,
    ) {
        let mut buf = SenderBuffer::new(0, 8192, 120);
        buf.set_packet_send_period(period);

        // 送信時刻を記録
        let send_time = Timestamp::from_micros(0);
        buf.record_send_time(send_time);

        // 直後は送信不可
        let half_period = Timestamp::from_micros(period / 2);
        prop_assert!(!buf.can_send_with_pacing(half_period));
        prop_assert!(buf.time_until_send(half_period) > 0);

        // period 経過後は送信可能
        let after_period = Timestamp::from_micros(period);
        prop_assert!(buf.can_send_with_pacing(after_period));
        prop_assert_eq!(buf.time_until_send(after_period), 0);
    }

    /// Demand-off: a frozen-`now` loop never admits more than one packet,
    /// including after multi-period lateness.
    #[test]
    fn prop_pacing_idle_admits_one_at_a_frozen_now(
        period in 100u64..10_000u64,
        lateness in 0u64..100_000u64,
    ) {
        let mut buf = SenderBuffer::new(0, 8192, 120);
        buf.set_packet_send_period(period);
        buf.record_send_time(Timestamp::from_micros(0));
        let now = Timestamp::from_micros(period.saturating_add(lateness));
        prop_assert_eq!(admit_count(&mut buf, now), 1);
    }

    /// Demand-on: sub-period lateness still admits one; a whole period or
    /// more admits exactly two, never a catch-up burst of every missed slot.
    #[test]
    fn prop_pacing_demand_admits_at_most_two_at_a_frozen_now(
        period in 100u64..10_000u64,
        lateness in 0u64..100_000u64,
    ) {
        let mut buf = SenderBuffer::new(0, 8192, 120);
        buf.set_packet_send_period(period);
        buf.set_repay_pacing_debt(true);
        buf.record_send_time(Timestamp::from_micros(0));
        let now = Timestamp::from_micros(period.saturating_add(lateness));
        let admitted = admit_count(&mut buf, now);
        if lateness < period {
            prop_assert_eq!(admitted, 1);
        } else {
            prop_assert_eq!(admitted, 2);
        }
    }

    /// Discarding leftover debt after a demand-on send restores the idle
    /// contract: a later resume is one packet, gap-independent.
    #[test]
    fn prop_pacing_discard_restores_one_immediate_resume(
        period in 100u64..10_000u64,
        lateness in 0u64..50_000u64,
        gap_periods in 2u64..20u64,
    ) {
        let mut buf = SenderBuffer::new(0, 8192, 120);
        buf.set_packet_send_period(period);
        buf.set_repay_pacing_debt(true);
        buf.record_send_time(Timestamp::from_micros(0));
        let catch_up = Timestamp::from_micros(period.saturating_add(lateness));
        let _ = admit_count(&mut buf, catch_up);
        buf.discard_idle_pacing_debt(catch_up);
        let resume = Timestamp::from_micros(
            catch_up
                .as_micros()
                .saturating_add(period.saturating_mul(gap_periods)),
        );
        prop_assert_eq!(admit_count(&mut buf, resume), 1);
    }

    #[test]
    fn test_sender_buffer_stats(
        count in 1usize..16usize, // 初期 congestion_window は 16
    ) {
        let mut buf = SenderBuffer::new(0, 8192, 120);
        let now = Timestamp::from_micros(0);

        for i in 0..count {
            buf.push(vec![i as u8; 100], 100, 1, now);
        }

        let stats = buf.stats();
        prop_assert_eq!(stats.packets_in_buffer, count as u32);
        prop_assert_eq!(stats.total_sent, count as u64);
        prop_assert_eq!(stats.total_bytes_sent, (count * 100) as u64);
    }

    #[test]
    fn test_sender_buffer_drop_expired(
        latency_ms in 10u16..1000u16,
    ) {
        let mut buf = SenderBuffer::new(0, 8192, latency_ms);
        let send_time = Timestamp::from_micros(0);

        // パケットを送信
        buf.push(vec![1], 100, 1, send_time);
        buf.push(vec![2], 100, 1, send_time);

        // 新閾値: max(latency_us * 125 / 100, 1_000_000)
        let latency_us = latency_ms as u64 * 1000;
        let threshold = (latency_us * 125 / 100).max(1_000_000);

        // 閾値経過前は drop されない
        let before_expire = Timestamp::from_micros(threshold.saturating_sub(1000));
        let dropped = buf.drop_expired(before_expire);
        prop_assert!(dropped.is_empty());

        // 閾値経過後は drop される
        let after_expire = Timestamp::from_micros(threshold + 1000);
        let dropped = buf.drop_expired(after_expire);
        prop_assert_eq!(dropped.len(), 2);
    }

    #[test]
    fn test_sender_buffer_message_split(
        payload_size in 1usize..1500usize, // congestion_window に収まるように
        max_payload in 100usize..500usize,
    ) {
        let mut buf = SenderBuffer::new(0, 8192, 120);
        let now = Timestamp::from_micros(0);
        let payload = vec![0u8; payload_size];

        let packets = buf.push_message(&payload, max_payload, 100, 1, now);

        let expected_count = payload_size.div_ceil(max_payload);
        prop_assert_eq!(packets.len(), expected_count);

        // 全ペイロードが含まれているか確認
        let total_bytes: usize = packets.iter().map(|(_, b)| b.len()).sum();
        prop_assert_eq!(total_bytes, payload_size);
    }

    #[test]
    fn test_sender_buffer_oldest_packet_time(
        initial_seq in 0u32..0x7FFF_FF00u32,
    ) {
        let mut buf = SenderBuffer::new(initial_seq, 8192, 120);

        // 空の場合は None
        prop_assert!(buf.oldest_packet_time().is_none());

        // パケットを追加
        let t1 = Timestamp::from_micros(1000);
        buf.push(vec![1], 100, 1, t1);

        let t2 = Timestamp::from_micros(2000);
        buf.push(vec![2], 100, 1, t2);

        // 最古のパケット時刻を取得
        let oldest = buf.oldest_packet_time();
        prop_assert!(oldest.is_some());
        prop_assert_eq!(
            oldest.expect("最古パケット時刻は Some になる想定")
                .as_micros(),
            1000
        );
    }

    #[test]
    fn test_sequence_wraparound(
        offset in 0u32..5u32, // 初期 congestion_window は 16
    ) {
        // シーケンス番号のラップアラウンドをテスト
        let initial_seq = 0x7FFF_FFFF - offset;
        let mut buf = SenderBuffer::new(initial_seq, 8192, 120);
        let now = Timestamp::from_micros(0);

        // ラップアラウンドを超えてパケットを送信
        for _ in 0..(offset + 10) {
            buf.push(vec![0], 100, 1, now);
        }

        // シーケンス番号が正しくラップアラウンド
        let expected = ((initial_seq as u64 + offset as u64 + 10) & 0x7FFF_FFFF) as u32;
        prop_assert_eq!(buf.next_sequence_number(), expected);
    }

    /// `notify_after[i]` models the queued DROPREQs going out after
    /// operation `i`. Once they are out, the next TLPKTDROP pass retires the
    /// dropped prefix without a peer ACK (S6), and a NAK into the retired
    /// drops is answered with one DROPREQ for the range. It is generated
    /// after `operations` so the persisted regression seeds still produce
    /// the same first three inputs.
    #[test]
    fn prop_sender_differential_state_machine(
        initial_seq in 0u32..0x7FFF_FFFFu32,
        window_size in 64u32..256u32,
        operations in prop::collection::vec(0u8..10u8, 1..100),
        notify_after in prop::collection::vec(any::<bool>(), 100),
    ) {
        const MASK: u32 = 0x7FFF_FFFF;
        let mut buf = SenderBuffer::new(initial_seq, window_size, 10);

        let mut model_packets = std::collections::BTreeMap::new();
        // TLPKTDROP tombstones: retained sequence identity with no payload.
        let mut model_dropped = std::collections::HashSet::new();
        let mut model_queue = std::collections::VecDeque::new();
        let mut model_retransmit_set = std::collections::HashSet::new();
        let mut model_oldest_unacked = initial_seq & MASK;
        // The newest real cumulative ACK; `[model_peer_ack,
        // model_oldest_unacked)` are drops retired without one.
        let mut model_peer_ack: Option<u32> = None;
        // Tombstones whose DROPREQ went out.
        let mut model_notified = HashSet::new();
        let less = |a: u32, b: u32| {
            let distance = b.wrapping_sub(a) & MASK;
            distance > 0 && distance < 0x4000_0000
        };
        let room = |retained: usize, flight: usize, to_end: u32| {
            retained < window_size as usize
                && flight < window_size as usize
                && to_end > 0
                && to_end < 0x4000_0000
        };
        let mut model_next_seq = initial_seq & MASK;
        // The peer's advertised window end, moved only by the valid-ACK op
        // (which models a Full ACK carrying the same window back).
        let mut model_window_end = (initial_seq & MASK).wrapping_add(window_size) & MASK;
        // When each packet was last retransmitted. A loss report arriving
        // less than the sender's RTT estimate later must not queue it again;
        // one arriving at or after that must.
        let mut model_retransmitted_at = std::collections::HashMap::new();
        let suppression = u64::from(buf.rtt_estimate_micros().0);
        let mut model_lost = 0u64;
        // Retransmissions popped but not yet submitted, in pop order. A loss
        // report naming one must not queue it again until it is submitted.
        let mut model_waiting = std::collections::VecDeque::new();

        let mut current_time_us = 1_000u64;

        for (step, op) in operations.into_iter().enumerate() {
            current_time_us += 1_000;
            let now = Timestamp::from_micros(current_time_us);
            let may_queue = move |seq: u32,
                                  retransmitted_at: &std::collections::HashMap<u32, u64>|
             -> bool {
                retransmitted_at
                    .get(&seq)
                    .is_none_or(|&at| current_time_us - at >= suppression)
            };

            match op {
                0 => {
                    // Push 1..4 packets while both windows allow it
                    let count = 1 + (current_time_us as usize % 4);
                    for _ in 0..count {
                        let retained = model_packets.len() + model_dropped.len();
                        let flight = model_packets.len();
                        let to_end =
                            model_window_end.wrapping_sub(model_next_seq) & MASK;
                        if !room(retained, flight, to_end) {
                            break;
                        }
                        let seq = model_next_seq;
                        let pushed = buf.push(vec![1, 2, 3], 1, 1, now);
                        prop_assert!(pushed.is_some());
                        let (header, _) = pushed.expect("admitted");
                        prop_assert_eq!(header.sequence_number, seq);
                        buf.note_data_submitted(seq);
                        model_packets.insert(seq, now);
                        model_next_seq = model_next_seq.wrapping_add(1) & MASK;
                    }
                }
                1 => {
                    // Valid cumulative ACK advancing by 1..=in_flight
                    if !model_packets.is_empty() {
                        let in_flight = model_packets.len();
                        let advance = 1 + (current_time_us as usize % in_flight);
                        let ack_seq = model_oldest_unacked.wrapping_add(advance as u32) & MASK;
                        buf.handle_ack(ack_seq);
                        // A Full ACK carries the receiver's free window.
                        buf.set_peer_window(ack_seq, window_size);
                        model_window_end = ack_seq.wrapping_add(window_size) & MASK;

                        // Retire prefix in model
                        let mut cur = model_oldest_unacked;
                        while cur != ack_seq {
                            model_packets.remove(&cur);
                            model_retransmit_set.remove(&cur);
                            model_waiting.retain(|&waiting| waiting != cur);
                            // A tombstone is retired by the same cumulative
                            // ACK that retires a live packet.
                            model_dropped.remove(&cur);
                            model_notified.remove(&cur);
                            cur = cur.wrapping_add(1) & MASK;
                        }
                        model_oldest_unacked = ack_seq;
                        model_peer_ack = Some(ack_seq);
                    }
                }
                2 => {
                    // Stale / duplicate ACK (behind oldest_unacked or high bit set)
                    let stale_ack = if current_time_us.is_multiple_of(2) {
                        model_oldest_unacked.wrapping_sub(1) & MASK
                    } else {
                        model_oldest_unacked | 0x8000_0000
                    };
                    buf.handle_ack(stale_ack);
                    // A stale ACK moves nothing, but one into the retired
                    // drops narrows what a NAK is answered with.
                    if stale_ack & !MASK == 0
                        && model_peer_ack.is_none_or(|acked| less(acked, stale_ack))
                    {
                        model_peer_ack = Some(stale_ack);
                    }
                }
                3 => {
                    // Future / out-of-window ACK (strictly ahead of next_seq)
                    let future_ack = model_next_seq.wrapping_add(1 + (current_time_us as u32 % 50)) & MASK;
                    buf.handle_ack(future_ack);
                }
                4 | 5 => {
                    // NAK a random sequence in the in-flight span (4), or the
                    // oldest one, queued or not (5).
                    if op == 5 || !model_packets.is_empty() {
                        let offset = match model_packets.len() {
                            0 => 0,
                            in_flight => (current_time_us as usize % in_flight) as u32,
                        };
                        let nak_seq = if op == 4 {
                            model_oldest_unacked.wrapping_add(offset) & MASK
                        } else {
                            model_oldest_unacked
                        };
                        let queued_before = buf.stats().packets_in_loss_list;
                        report_losses(&mut buf, &[nak_seq], now);
                        // A repeat within the interval of the last
                        // retransmission, or while it still waits to go out,
                        // never re-sends; one after it always does.
                        let queues = model_packets.contains_key(&nak_seq)
                            && !model_retransmit_set.contains(&nak_seq)
                            && !model_waiting.contains(&nak_seq)
                            && may_queue(nak_seq, &model_retransmitted_at);
                        prop_assert_eq!(
                            buf.stats().packets_in_loss_list,
                            queued_before + u32::from(queues)
                        );
                        if queues {
                            model_retransmit_set.insert(nak_seq);
                            model_queue.push_back(nak_seq);
                            model_lost += 1;
                        }
                    }
                }
                6 => {
                    // Pop retransmit
                    if buf.has_retransmit() {
                        let popped = buf.pop_retransmit(1, now);
                        prop_assert!(popped.is_some());
                        let seq = popped.unwrap().0.sequence_number;

                        // Find matching entry in model
                        let mut found = false;
                        while let Some(q_seq) = model_queue.pop_front() {
                            if model_retransmit_set.remove(&q_seq) {
                                prop_assert_eq!(seq, q_seq);
                                found = true;
                                break;
                            }
                        }
                        prop_assert!(found);
                        model_retransmitted_at.insert(seq, current_time_us);
                        model_waiting.push_back(seq);
                    }
                }
                7 => {
                    // TLPKTDROP (advance time past 1s threshold). First the
                    // dropped prefix whose DROPREQs are out retires and
                    // returns its credit; then the media of every expired
                    // message goes, its sequence identity staying.
                    let mut retired = 0u32;
                    while model_oldest_unacked != model_next_seq
                        && model_notified.remove(&model_oldest_unacked)
                    {
                        model_dropped.remove(&model_oldest_unacked);
                        model_oldest_unacked = model_oldest_unacked.wrapping_add(1) & MASK;
                        retired += 1;
                    }
                    model_window_end = model_window_end.wrapping_add(retired) & MASK;
                    let drop_time = Timestamp::from_micros(current_time_us + 2_000_000);
                    let dropped = buf.drop_expired(drop_time);
                    for msg in dropped {
                        let mut cur = msg.first_seq;
                        loop {
                            model_packets.remove(&cur);
                            model_retransmit_set.remove(&cur);
                            model_waiting.retain(|&waiting| waiting != cur);
                            model_dropped.insert(cur);
                            if cur == msg.last_seq {
                                break;
                            }
                            cur = cur.wrapping_add(1) & MASK;
                        }
                    }
                }
                8 => {
                    // Time passes: up to one and a half suppression intervals.
                    current_time_us += current_time_us % (suppression * 3 / 2);
                }
                9 => {
                    // The oldest waiting retransmission goes out.
                    if let Some(seq) = model_waiting.pop_front() {
                        buf.note_data_submitted(seq);
                    }
                }
                _ => unreachable!(),
            }

            if notify_after[step] {
                for &seq in &model_dropped {
                    if model_notified.insert(seq) {
                        buf.note_dropreq_submitted(seq, seq);
                    }
                }
            }
            // A NAK below the base (at most a window, the most a report may
            // name) queues nothing. The part the peer acknowledged is
            // skipped; the rest, retired as dropped or never sent, is
            // answered with one DROPREQ, as libsrt answers a NAK below
            // `m_iSndLastAck`.
            let below_span = 1 + step as u32 % window_size;
            let first_seq = model_oldest_unacked.wrapping_sub(below_span) & MASK;
            let last_seq = model_oldest_unacked.wrapping_sub(1) & MASK;
            let answered_from = match model_peer_ack {
                Some(acked) if less(first_seq, acked) => acked,
                _ => first_seq,
            };
            let expected = if answered_from == model_oldest_unacked {
                Vec::new()
            } else {
                vec![DroppedMessage { message_number: 0, first_seq: answered_from, last_seq }]
            };
            let queued_before = buf.stats().packets_in_loss_list;
            prop_assert_eq!(
                buf.handle_nak_ranges(&[LossRange { first_seq, last_seq }], now),
                Ok(expected)
            );
            prop_assert_eq!(buf.stats().packets_in_loss_list, queued_before);

            // Assert invariants after each operation
            prop_assert_eq!(buf.oldest_unacked_sequence(), model_oldest_unacked);
            prop_assert_eq!(
                buf.can_send(),
                room(
                    model_packets.len() + model_dropped.len(),
                    model_packets.len(),
                    model_window_end.wrapping_sub(model_next_seq) & MASK,
                )
            );
            prop_assert_eq!(buf.packets_in_flight() as usize, model_packets.len());
            prop_assert_eq!(
                buf.retained_span() as usize,
                model_packets.len() + model_dropped.len()
            );
            prop_assert_eq!(
                buf.is_empty(),
                model_packets.is_empty() && model_dropped.is_empty()
            );
            prop_assert_eq!(buf.next_sequence_number(), model_next_seq);
            prop_assert_eq!(buf.has_retransmit(), !model_retransmit_set.is_empty());
            prop_assert_eq!(buf.stats().packets_in_loss_list as usize, model_retransmit_set.len());
            prop_assert_eq!(buf.stats().total_lost, model_lost);
            prop_assert_eq!(
                buf.oldest_packet_time().is_some(),
                !(model_packets.is_empty() && model_dropped.is_empty())
            );
        }
    }
}

fn admit_count(buf: &mut SenderBuffer, now: Timestamp) -> u32 {
    let mut admitted = 0u32;
    while buf.can_send_with_pacing(now) {
        buf.record_send_time(now);
        admitted += 1;
        assert!(
            admitted <= 8,
            "pacing admit loop exceeded bound at frozen now"
        );
    }
    admitted
}

/// A sender holding `count` transmitted packets, the first `expired` of them
/// sent early enough for TLPKTDROP to have tombstoned them (one message per
/// `fragments` packets).
fn nak_sender(count: u32, expired: u32, fragments: u32) -> SenderBuffer {
    let mut buf = SenderBuffer::new(0, count + 64, 10);
    let mut pushed = 0;
    while pushed < count {
        let sent_at = if pushed < expired { 0 } else { 2_000_000 };
        let len = fragments.min(count - pushed) as usize;
        for (header, _) in
            buf.push_message(&vec![0u8; len], 1, 1, 1, Timestamp::from_micros(sent_at))
        {
            buf.note_data_submitted(header.sequence_number);
            pushed += 1;
        }
    }
    let _ = buf.drop_expired(Timestamp::from_micros(1_500_000));
    buf
}

fn nak_ranges(raw: &[(u32, u32)]) -> Vec<LossRange> {
    raw.iter()
        .map(|&(first, len)| LossRange {
            first_seq: first,
            last_seq: first + len,
        })
        .collect()
}

/// Finish a report through `receive_nak` and `continue_naks`, as a
/// connection does, returning what the whole-report path would.
fn receive_in_visits(
    buf: &mut SenderBuffer,
    ranges: Vec<LossRange>,
) -> Result<Vec<DroppedMessage>, InvalidNak> {
    match buf.receive_nak(ranges, Timestamp::default())? {
        NakReceipt::Applied(dropped) => Ok(dropped),
        NakReceipt::Shed => panic!("an empty queue never sheds"),
        NakReceipt::Deferred => {
            let mut dropped = Vec::new();
            while buf.has_pending_nak() {
                let progress = buf.continue_naks();
                if progress.rejected != 0 {
                    return Err(InvalidNak);
                }
                dropped.extend(progress.dropped);
            }
            Ok(dropped)
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// With nothing changing between visits, a report taken in bounded
    /// visits is accepted or rejected exactly when the whole-report path
    /// does, and applies the same retransmissions and DROPREQs.
    #[test]
    fn bounded_nak_visits_match_the_whole_report(
        count in 1u32..12_000,
        expired_share in 0u32..=100,
        fragments in 1u32..64,
        raw in proptest::collection::vec((0u32..12_500, 0u32..3_000), 1..12),
    ) {
        let expired = count * expired_share / 100;
        let ranges = nak_ranges(&raw);
        let mut whole = nak_sender(count, expired, fragments);
        let mut bounded = nak_sender(count, expired, fragments);

        let expected = whole.handle_nak_ranges(&ranges, Timestamp::default());
        let got = receive_in_visits(&mut bounded, ranges);
        prop_assert_eq!(&got, &expected);
        prop_assert_eq!(
            bounded.stats().packets_in_loss_list,
            whole.stats().packets_in_loss_list
        );
        prop_assert_eq!(
            bounded.stats().total_naks_received,
            whole.stats().total_naks_received
        );
    }

    /// With ACKs, new sends and TLPKTDROP between visits, the bounded path
    /// never queues a position that is not retained and live, and its queue
    /// always drains.
    #[test]
    fn bounded_nak_visits_survive_interleaved_sender_changes(
        ops in proptest::collection::vec((0u8..5, 0u32..8_000, 0u32..3_000), 1..60),
    ) {
        let mut buf = nak_sender(6_000, 0, 4);
        let mut now = 2_000_000u64;
        for (op, position, len) in ops {
            now += 50_000;
            match op {
                0 => {
                    let _ = buf.receive_nak(
                        nak_ranges(&[(position, len)]),
                        Timestamp::from_micros(now),
                    );
                }
                1 => {
                    let _ = buf.continue_naks();
                }
                2 => buf.handle_ack(position.min(buf.next_sequence_number())),
                3 => {
                    let _ = push_transmitted(&mut buf, vec![0; 16], Timestamp::from_micros(now));
                }
                _ => {
                    let _ = buf.drop_expired(Timestamp::from_micros(now));
                }
            }
            prop_assert!(buf.stats().packets_in_loss_list <= buf.packets_in_flight());
        }
        let mut visits = 0;
        while buf.has_pending_nak() {
            let _ = buf.continue_naks();
            visits += 1;
            prop_assert!(visits <= 64, "the queue names at most a window: it drains");
        }
    }
}
