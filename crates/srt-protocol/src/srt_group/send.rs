//! The send side of a bonded group: fanning one logical payload out over
//! its members per [`GroupMode`], and the member health a failed send
//! reports.

use bytes::Bytes;

use super::{
    BACKUP_MIN_STABILITY_TIMEOUT_MICROS, BackupHistoryGap, GroupMemberState, GroupMode,
    MAX_BACKUP_HISTORY, SEQUENCE_MASK, SrtGroup,
};
use crate::error::Error;
use crate::srt_connection::{ConnectionState, SrtConnection};
use crate::srt_packet::sequence_less_than;
use crate::time::Timestamp;

impl BackupHistoryGap {
    fn before_replay(wire_from: u32, oldest: u32, first: u32) -> Option<Self> {
        (wire_from != first).then_some(Self {
            wire_from,
            newly_dropped: first.wrapping_sub(oldest) & SEQUENCE_MASK,
        })
    }
}

impl SrtGroup {
    /// Send one payload through the group per its [`GroupMode`]. Returns the
    /// number of members it was actually sent on.
    pub fn send(&mut self, payload: &[u8], now: Timestamp) -> Result<usize, Error> {
        self.refresh_states();
        self.validate_payload_size(payload.len())?;
        self.send_mode(Bytes::copy_from_slice(payload), now)
    }

    /// Send shared payload data across group members. Uses reference-counted
    /// `Bytes` to avoid deep-copying the payload for each leg.
    pub fn send_shared(&mut self, payload: Bytes, now: Timestamp) -> Result<usize, Error> {
        self.refresh_states();
        self.validate_payload_size(payload.len())?;
        self.send_mode(payload, now)
    }

    fn validate_payload_size(&self, payload_len: usize) -> Result<(), Error> {
        // Reject an oversized payload once, here, before the per-member fan-out.
        // `send_broadcast`/`send_backup` route a member connection's rejection
        // through `mark_send_failure`, which has no way to tell "this payload
        // is too large for every leg" apart from an actual member health
        // problem -- since the window is open, it would score as `Broken`
        // (permanent, no requalify path) and, for a same-size payload,
        // deterministically do that to every active member. There is no
        // group-level fragmenting send to fall back to (`send`/`send_shared`
        // are the only group entry points), so this must be the caller's
        // error, not the group's.
        if let Some(&first) = self.active_indices().first() {
            let limit = self.members[first].connection.effective_max_payload_size();
            if payload_len > limit {
                return Err(Error::invalid_state(
                    "payload exceeds the maximum single-packet size for this group",
                ));
            }
        }
        Ok(())
    }

    fn send_mode(&mut self, payload: Bytes, now: Timestamp) -> Result<usize, Error> {
        match self.mode {
            GroupMode::Broadcast => self.send_broadcast(payload, now),
            GroupMode::Backup => self.send_backup(payload, now),
        }
    }

    /// Whether the group can accept the next logical send, including takeover.
    ///
    /// Broadcast attempts every active leg, but its logical send succeeds as
    /// soon as any member accepts the payload. A member whose sender window
    /// is full becomes temporarily unstable; once its in-flight packets drain
    /// it is sequence-aligned and automatically rejoins the active set. Backup
    /// promotes a standby member while an unstable leg requalifies.
    pub fn can_send(&mut self) -> bool {
        self.refresh_states();
        if self.mode == GroupMode::Backup {
            self.trim_carrier_history();
            return self.backup_send_ready(None);
        }
        let active = self.active_indices();
        match self.mode {
            GroupMode::Broadcast => active
                .iter()
                .any(|&index| self.members[index].connection.can_send()),
            GroupMode::Backup => unreachable!("Backup readiness handled above"),
        }
    }

    pub fn can_send_with_pacing(&mut self, now: Timestamp) -> bool {
        self.refresh_states();
        if self.mode == GroupMode::Backup {
            self.trim_carrier_history();
            if let Some(index) = self.stale_backup_standby(now)
                && self.backup_member_ready(index, None)
            {
                return self.members[index].connection.can_send_with_pacing(now);
            }
            return self.backup_send_ready(Some(now));
        }
        let active = self.active_indices();
        match self.mode {
            GroupMode::Broadcast => active
                .iter()
                .any(|&index| self.members[index].connection.can_send_with_pacing(now)),
            GroupMode::Backup => unreachable!("Backup readiness handled above"),
        }
    }

    /// Readiness includes the same pressure takeover that `send_backup`
    /// attempts. Merely waiting for a full active window must not hide a
    /// standby able to replay the complete retained flight plus a new packet.
    fn backup_send_ready(&self, now: Option<Timestamp>) -> bool {
        let Some(index) = self.first_active_index() else {
            return false;
        };
        if self.members[index].connection.can_send() {
            return self.backup_member_ready(index, now);
        }
        // Match `promote_backup_member`'s priority, rather than advertising
        // a lower-priority leg that the actual send would not choose.
        self.backup_standby_index()
            .is_some_and(|index| self.backup_member_ready(index, now))
    }

    fn backup_member_ready(&self, index: usize, now: Option<Timestamp>) -> bool {
        let member = &self.members[index];
        let connection = &member.connection;
        if !now.map_or_else(
            || connection.can_send(),
            |now| connection.can_send_with_pacing(now),
        ) {
            return false;
        }
        let takes_over = self.backup_carrier.is_some_and(|id| id != member.id);
        if let Some(first) = self.backup_replay_start().filter(|_| takes_over) {
            self.backup_replay_ready(
                index,
                first,
                self.backup_history.len() + 1,
                self.backup_history_gap,
            )
        } else {
            self.backup_window_ready(index, self.next_send_sequence, 1)
        }
    }

    /// Even without retained DATA, a prior unconfirmed drop must be
    /// announced before the next carrier sends new DATA.
    fn backup_replay_start(&self) -> Option<u32> {
        self.backup_history
            .front()
            .map(|&(sequence, _, _)| sequence)
            .or(self.backup_history_gap.and(self.next_send_sequence))
    }

    fn backup_replay_ready(
        &self,
        index: usize,
        first: u32,
        packets: usize,
        gap: Option<BackupHistoryGap>,
    ) -> bool {
        gap.is_none_or(|gap| {
            self.members[index]
                .connection
                .peer_accepts_live_skip(gap.wire_from, first, packets)
        }) && self.backup_window_ready(index, Some(first), packets)
    }

    fn backup_window_ready(&self, index: usize, sequence: Option<u32>, packets: usize) -> bool {
        let connection = &self.members[index].connection;
        let Some(sender) = connection.sender_buffer() else {
            return false;
        };
        let room = sender.remaining_window_packets().min(
            sender
                .negotiated_window()
                .saturating_sub(sender.retained_span()),
        );
        connection.can_send()
            && (room as usize) >= packets
            && sequence.is_none_or(|first| {
                connection.next_sequence_number() == Some(first) || sender.is_empty()
            })
    }

    fn backup_carrier_index(&self) -> Option<usize> {
        let id = self.backup_carrier?;
        self.members.iter().position(|member| member.id == id)
    }

    pub(super) fn trim_carrier_history(&mut self) {
        if let Some(carrier) = self.backup_carrier_index() {
            self.trim_backup_history(carrier);
        }
    }

    /// The group's send-side wake, separate from every physical SRT timer.
    /// No submitted flight, no retained payloads, or inadequate standby
    /// credit needs a wake: normal RX or leg progress can make it actionable.
    #[must_use]
    pub fn next_backup_replay_deadline(&self) -> Option<Timestamp> {
        self.backup_replay_plan().map(|(_, _, deadline)| deadline)
    }

    /// Drive a due Backup takeover after input and physical timers, before
    /// draining output. It reserves space for the retained flight only.
    pub fn service_backup_replay(&mut self, now: Timestamp) {
        if self.mode != GroupMode::Backup || self.backup_carrier.is_none() {
            return;
        }
        self.refresh_states();
        let Some((carrier, target, deadline)) = self.backup_replay_plan() else {
            return;
        };
        if now < deadline {
            return;
        }
        if self.take_over_backup_flight(target, None, now).is_ok() {
            self.activate_backup_takeover(carrier, target);
        } else {
            self.backup_replay_retry_at = now.add_micros(BACKUP_MIN_STABILITY_TIMEOUT_MICROS);
        }
    }

    fn backup_replay_plan(&self) -> Option<(usize, usize, Timestamp)> {
        let &(front, _, _) = self.backup_history.front()?;
        let carrier = self.backup_carrier_index()?;
        let connection = &self.members[carrier].connection;
        let sender = connection.sender_buffer()?;
        let deadline = self.backup_carrier_deadline(carrier)?;
        let target = self
            .first_active_index()
            .filter(|&index| index != carrier)
            .or_else(|| self.backup_standby_index())?;
        let oldest = sender.oldest_unacked_sequence();
        // The history is contiguous. Locate the unacknowledged suffix without
        // walking or copying it on every transport-side deadline update. If
        // the bound evicted the carrier's oldest packets, it is all of it.
        let first = if sequence_less_than(oldest, front) {
            front
        } else {
            oldest
        };
        let acked = (first.wrapping_sub(front) & SEQUENCE_MASK) as usize;
        let retained = self.backup_history.len().saturating_sub(acked);
        let confirmed = self.backup_confirmed_prefix(connection, oldest);
        let gap = BackupHistoryGap::before_replay(confirmed, oldest, first);
        if retained == 0 || !self.backup_replay_ready(target, first, retained, gap) {
            return None;
        }
        let deadline = deadline.max(self.backup_replay_retry_at);
        let pace = self.members[target].connection.time_until_send(deadline);
        Some((carrier, target, deadline.add_micros(pace)))
    }

    fn activate_backup_takeover(&mut self, carrier: usize, target: usize) {
        if self.members[carrier].state == GroupMemberState::Active {
            self.members[carrier].state = GroupMemberState::Unstable;
        }
        self.members[target].state = GroupMemberState::Active;
    }

    pub fn time_until_send(&self, now: Timestamp) -> u64 {
        self.members
            .iter()
            .filter(|m| {
                matches!(
                    m.state,
                    GroupMemberState::Active | GroupMemberState::Standby
                )
            })
            .map(|m| m.connection.time_until_send(now))
            .min()
            .unwrap_or(100_000)
    }

    fn send_broadcast(&mut self, payload: Bytes, now: Timestamp) -> Result<usize, Error> {
        let active = self.active_indices();
        if active.is_empty() {
            return Err(Error::invalid_state("no active Broadcast group members"));
        }
        let sequence_number = self.sequence_for_send(&active)?;
        let mut sent = 0;
        for index in active {
            let sent_on_member = self.members[index].connection.can_send()
                && self.members[index]
                    .connection
                    .send_shared_with_sequence(payload.clone(), sequence_number, now)
                    .is_ok();
            if sent_on_member {
                sent += 1;
            } else {
                self.mark_send_failure(index);
            }
        }
        if sent == 0 {
            return Err(Error::invalid_state("all Broadcast group members failed"));
        }
        self.next_send_sequence = Some(sequence_number.wrapping_add(1) & 0x7FFF_FFFF);
        Ok(sent)
    }

    /// One Backup send. After a carrier stops making ACK progress, or its
    /// window fills, a standby can take over by replaying the unacknowledged
    /// flight before the new payload. Partial takeovers are refused, except
    /// that live drop skips what the history bound evicted.
    fn send_backup(&mut self, payload: Bytes, now: Timestamp) -> Result<usize, Error> {
        let mut index = self
            .first_active_index()
            .ok_or_else(|| Error::invalid_state("no active Backup group members"))?;
        let live = Some(payload.len());
        if let Some(standby) = self.stale_backup_standby(now)
            && self.take_over_backup_flight(standby, live, now).is_ok()
        {
            self.activate_backup_takeover(index, standby);
            index = standby;
        } else {
            self.take_over_backup_flight(index, live, now)?;
        }
        let sequence_number = self.sequence_for_send(&[index])?;
        if !self.members[index].connection.can_send()
            || self.members[index]
                .connection
                .send_shared_with_sequence(payload.clone(), sequence_number, now)
                .is_err()
        {
            self.mark_send_failure(index);
            self.promote_backup_member();
            index = self
                .first_active_index()
                .ok_or_else(|| Error::invalid_state("all Backup group members failed"))?;
            self.take_over_backup_flight(index, live, now)?;
            self.members[index]
                .connection
                .send_shared_with_sequence(payload.clone(), sequence_number, now)
                .map_err(|_| Error::invalid_state("Backup promotion send failed"))?;
        }
        self.next_send_sequence = Some(sequence_number.wrapping_add(1) & 0x7FFF_FFFF);
        self.record_backup_send(index, sequence_number, payload, now);
        Ok(1)
    }

    fn stale_backup_standby(&self, now: Timestamp) -> Option<usize> {
        let carrier = self.backup_carrier_index()?;
        if self.members[carrier].state != GroupMemberState::Active
            || self.backup_carrier_deadline(carrier)? > now
        {
            return None;
        }
        self.backup_standby_index()
    }

    fn backup_carrier_deadline(&self, index: usize) -> Option<Timestamp> {
        let member = &self.members[index];
        let connection = &member.connection;
        let sender = connection.sender_buffer()?;
        if !sender.has_outstanding_submitted_data() {
            return None;
        }
        if member.state == GroupMemberState::Broken
            || connection.state() != ConnectionState::Connected
        {
            return Some(Timestamp::default());
        }
        let admitted = sender
            .oldest_packet_time()?
            .max(self.backup_carrier_started_at);
        // Reverse-path controls prove the peer is alive, not that the
        // carrier's forward DATA path works. Only cumulative ACK progress
        // or the beginning of a new submitted flight restarts this clock.
        let progress = connection.send_progress_at().max(admitted);
        let timeout = self.backup_stability_timeout_micros(member.id)?;
        // Preserve the strict stability test: elapsed time must exceed the
        // threshold. The first eligible microsecond is the scheduled wake.
        Some(progress.add_micros(timeout + 1))
    }

    /// Prepare the member at `index` to carry the next Backup send: the
    /// previous carrier's still unacknowledged flight is replayed onto it,
    /// at the same sequences, when it takes over; otherwise it is aligned to
    /// the group sequence. If the history bound evicted the flight's oldest
    /// packets, the takeover starts at the oldest retained one and the new
    /// carrier gives up the rest as dropped (count, DROPREQ), as libsrt's
    /// `sendBackupRexmit` skips what it cannot send; that needs a peer that
    /// drops too-late packets, else the takeover is refused.
    ///
    /// The standby's receive base is not checked without a gap: no receiver
    /// ACKs a group-advanced prefix on an idle leg, so the sender only knows
    /// the handshake ISN, and refusing on that would block ordinary failover.
    /// The receivers keep the jump within their window instead: libsrt on
    /// every ACK, srt-rs on AES-GCM legs only (VENDOR.md, "Backup failover";
    /// `SrtConnection::rebase_idle_group_leg`).
    fn take_over_backup_flight(
        &mut self,
        index: usize,
        live_payload_len: Option<usize>,
        now: Timestamp,
    ) -> Result<(), Error> {
        let member_id = self.members[index].id;
        let takes_over = self
            .backup_carrier
            .is_some_and(|carrier| carrier != member_id);
        if takes_over {
            self.trim_carrier_history();
        }
        let Some(first) = self.backup_replay_start().filter(|_| takes_over) else {
            return if self.next_send_sequence.is_some() {
                self.align_member_sequence(member_id)
            } else {
                Ok(())
            };
        };
        let refused =
            || Error::invalid_state("Backup failover cannot replay the unacknowledged interval");
        let packets = self.backup_history.len() + usize::from(live_payload_len.is_some());
        let gap = self.backup_history_gap;
        if !self.backup_replay_ready(index, first, packets, gap) {
            return Err(refused());
        }
        self.preflight_backup_replay(index, first, packets, live_payload_len, gap.is_some(), now)?;
        let connection = &mut self.members[index].connection;
        match gap {
            Some(gap) => {
                connection.skip_send_sequence(gap.wire_from, gap.newly_dropped, first, now)
            }
            None if connection.next_sequence_number() != Some(first) => {
                connection.synchronize_send_sequence(first)
            }
            None => Ok(()),
        }
        .map_err(|_| refused())?;
        for (sequence, payload, source_time) in &self.backup_history {
            connection
                .send_shared_with_sequence_at(payload.clone(), *sequence, *source_time, now)
                .map_err(|_| refused())?;
        }
        self.set_backup_carrier(index, now);
        Ok(())
    }

    fn preflight_backup_replay(
        &mut self,
        index: usize,
        first: u32,
        packets: usize,
        live_payload_len: Option<usize>,
        dropreq: bool,
        now: Timestamp,
    ) -> Result<(), Error> {
        let connection = &mut self.members[index].connection;
        let limit = connection.effective_max_payload_size();
        let mut bytes = live_payload_len.unwrap_or_default();
        if bytes <= limit {
            for (_, payload, _) in &self.backup_history {
                if payload.len() > limit {
                    return Err(Error::invalid_state(
                        "Backup failover cannot replay an oversized payload",
                    ));
                }
                bytes += payload.len();
            }
            if connection.can_admit_group_replay(first, packets, bytes, dropreq, now) {
                return Ok(());
            }
        }
        Err(Error::invalid_state(
            "Backup failover cannot replay the unacknowledged interval",
        ))
    }

    fn set_backup_carrier(&mut self, index: usize, now: Timestamp) {
        let id = self.members[index].id;
        if self.backup_carrier != Some(id) {
            self.backup_carrier = Some(id);
            self.backup_carrier_started_at = now;
            self.backup_replay_retry_at = Timestamp::default();
        }
    }

    /// Keep a sent payload until its carrier's peer acknowledges it.
    fn record_backup_send(&mut self, index: usize, sequence: u32, payload: Bytes, now: Timestamp) {
        if self.backup_carrier.is_none() {
            self.backup_acknowledged = sequence;
        }
        self.set_backup_carrier(index, now);
        if self.backup_history.len() >= MAX_BACKUP_HISTORY {
            self.backup_history.pop_front();
        }
        self.backup_history.push_back((sequence, payload, now));
        self.trim_backup_history(index);
    }

    /// Retire replay payloads through the carrier's local send frontier.
    /// Keep any dropped prefix live for the next peer until it is ACKed.
    fn trim_backup_history(&mut self, index: usize) {
        let connection = &self.members[index].connection;
        let Some(sender) = connection.sender_buffer() else {
            return;
        };
        let oldest = sender.oldest_unacked_sequence();
        while self
            .backup_history
            .front()
            .is_some_and(|&(front, _, _)| sequence_less_than(front, oldest))
        {
            self.backup_history.pop_front();
        }
        let first = self
            .backup_history
            .front()
            .map_or(sender.next_sequence_number(), |&(sequence, _, _)| sequence);
        self.backup_acknowledged = self.backup_confirmed_prefix(connection, oldest);
        self.backup_history_gap =
            BackupHistoryGap::before_replay(self.backup_acknowledged, oldest, first);
    }

    fn backup_confirmed_prefix(&self, connection: &SrtConnection, oldest: u32) -> u32 {
        connection
            .validated_peer_ack()
            .filter(|&ack| {
                sequence_less_than(self.backup_acknowledged, ack)
                    && !sequence_less_than(oldest, ack)
            })
            .unwrap_or(self.backup_acknowledged)
    }

    fn sequence_for_send(&self, active: &[usize]) -> Result<u32, Error> {
        let sequence_number = self
            .next_send_sequence
            .or_else(|| {
                active
                    .first()
                    .and_then(|&index| self.members[index].connection.next_sequence_number())
            })
            .ok_or_else(|| Error::invalid_state("group member is not connected"))?;
        if active.iter().any(|&index| {
            self.members[index].connection.next_sequence_number() != Some(sequence_number)
        }) {
            return Err(Error::invalid_state("group member sequence mismatch"));
        }
        Ok(sequence_number)
    }

    fn mark_send_failure(&mut self, index: usize) {
        let member = &mut self.members[index];
        member.state = if member.connection.state() == ConnectionState::Connected
            && !member.connection.can_send()
        {
            GroupMemberState::Unstable
        } else {
            GroupMemberState::Broken
        };
    }
}
