//! The srt-proto side: `SenderBuffer` driven with the same messages, ACKs,
//! NAKs, expiry passes and synthetic times, observed through its public API.

use srt_proto::Bytes;
use srt_proto::Timestamp;
use srt_proto::receiver::LossRange;
use srt_proto::sender::{DroppedMessage, NakReceipt, SenderBuffer};
use srt_proto::wire::{DataHeader, PacketPosition};

use crate::model::SeqRange;
use crate::sender_model::{
    NakOutcome, Position, Sender, SenderExpiry, SenderProfile, SenderSnapshot, SentPacket,
};

fn convert(header: DataHeader, payload: Bytes) -> SentPacket {
    let position = match header.position {
        PacketPosition::Single => Position::Single,
        PacketPosition::First => Position::First,
        PacketPosition::Middle => Position::Middle,
        PacketPosition::Last => Position::Last,
    };
    SentPacket {
        seq: header.sequence_number,
        msgno: header.message_number,
        position,
        order_flag: header.order_flag,
        retransmitted: header.retransmitted,
        timestamp: header.timestamp,
        payload: payload.to_vec(),
    }
}

fn dropped_range(message: &DroppedMessage) -> SeqRange {
    SeqRange {
        first: message.first_seq,
        last: message.last_seq,
    }
}

/// srt-proto's send buffer under the scenario profile.
pub struct SrtRsSender {
    buffer: SenderBuffer,
    profile: SenderProfile,
    pending_dropreqs: Vec<SeqRange>,
}

impl SrtRsSender {
    /// A sender for `profile`.
    #[must_use]
    pub fn new(profile: SenderProfile) -> Self {
        let buffer =
            SenderBuffer::new(profile.initial_seq, profile.flow_window, profile.latency_ms);
        Self {
            buffer,
            profile,
            pending_dropreqs: Vec::new(),
        }
    }

    fn timestamp_at(&self, now_us: u64) -> u32 {
        u32::try_from(
            now_us
                .checked_sub(self.profile.time_base_us)
                .expect("sender time stays at or after the time base"),
        )
        .expect("sender timestamp fits u32 microseconds")
    }
}

impl Sender for SrtRsSender {
    fn push(&mut self, payload: &[u8], ordered: bool, now_us: u64) -> Vec<SentPacket> {
        let timestamp = self.timestamp_at(now_us);
        let now = Timestamp::from_micros(now_us);
        if ordered {
            self.buffer
                .push_message(
                    payload,
                    self.profile.max_payload as usize,
                    timestamp,
                    1,
                    now,
                )
                .into_iter()
                .map(|(header, bytes)| {
                    self.buffer.note_data_submitted(header.sequence_number);
                    convert(header, bytes)
                })
                .collect()
        } else {
            self.buffer
                .push(payload.to_vec(), timestamp, 1, now)
                .map(|(header, bytes)| {
                    self.buffer.note_data_submitted(header.sequence_number);
                    convert(header, bytes)
                })
                .into_iter()
                .collect()
        }
    }

    fn ack(&mut self, ack_seq: u32, advertised_free: Option<u32>) {
        self.buffer.handle_ack(ack_seq);
        // `set_peer_window` applies the same virtual-physical-front stale-ACK
        // gate as libsrt's processCtrlAck Full/Small branch.
        if let Some(free) = advertised_free {
            self.buffer.set_peer_window(ack_seq, free);
        }
    }

    fn nak(&mut self, ranges: &[SeqRange], now_us: u64) -> NakOutcome {
        let loss_ranges: Vec<LossRange> = ranges
            .iter()
            .map(|range| LossRange {
                first_seq: range.first,
                last_seq: range.last,
            })
            .collect();
        let now = Timestamp::from_micros(now_us);
        let mut dropped = Vec::new();
        match self.buffer.receive_nak(loss_ranges, now) {
            Ok(NakReceipt::Applied(messages)) => {
                dropped.extend(messages.iter().map(dropped_range));
            }
            Ok(NakReceipt::Deferred) => {
                while self.buffer.has_pending_nak() {
                    let progress = self.buffer.continue_naks();
                    if progress.rejected != 0 {
                        return NakOutcome::Rejected {
                            dropped: Vec::new(),
                        };
                    }
                    dropped.extend(progress.dropped.iter().map(dropped_range));
                }
            }
            Ok(NakReceipt::Shed) => return NakOutcome::Shed,
            Err(_) => {
                return NakOutcome::Rejected {
                    dropped: Vec::new(),
                };
            }
        }
        NakOutcome::Applied { dropped }
    }

    fn retransmit_all(&mut self, now_us: u64) -> Vec<SentPacket> {
        let now = Timestamp::from_micros(now_us);
        let mut packets = Vec::new();
        while let Some((header, bytes)) = self.buffer.pop_retransmit(1, now) {
            self.buffer.note_data_submitted(header.sequence_number);
            packets.push(convert(header, bytes));
        }
        packets
    }

    fn expire(&mut self, now_us: u64) -> SenderExpiry {
        if !self.profile.tlpktdrop {
            return SenderExpiry::default();
        }
        let now = Timestamp::from_micros(now_us);
        let before = self.buffer.stats();
        // drop_expired retires already-notified tombstones at entry, then
        // marks newly expired messages as tombstones and returns DROPREQ
        // ranges. DROPREQ submission and retirement are separate steps so a
        // peer ACK can interleave before either.
        let dropped = self.buffer.drop_expired(now);
        for message in &dropped {
            self.pending_dropreqs.push(dropped_range(message));
        }
        let after = self.buffer.stats();
        let packets = u32::try_from(after.total_dropped - before.total_dropped)
            .expect("dropped packet count fits u32");
        if packets == 0 {
            return SenderExpiry::default();
        }
        SenderExpiry {
            ranges: dropped.iter().map(dropped_range).collect(),
            packets,
            bytes: after.total_bytes_dropped - before.total_bytes_dropped,
        }
    }

    fn dropreq_submitted(&mut self) {
        for range in self.pending_dropreqs.drain(..) {
            self.buffer.note_dropreq_submitted(range.first, range.last);
        }
    }

    fn retire_drops(&mut self) {
        self.buffer.retire_notified_drops();
    }

    fn snapshot(&self) -> SenderSnapshot {
        let stats = self.buffer.stats();
        SenderSnapshot {
            oldest_unacked: self.buffer.oldest_unacked_sequence(),
            next_seq: self.buffer.next_sequence_number(),
            packets_in_buffer: stats.packets_in_buffer,
            packets_in_loss_list: stats.packets_in_loss_list,
            remaining_window: stats.available_buffer_packets,
            total_lost: stats.total_lost,
            total_retransmits: stats.total_retransmits,
            total_dropped: stats.total_dropped,
            total_dropped_bytes: stats.total_bytes_dropped,
        }
    }
}
