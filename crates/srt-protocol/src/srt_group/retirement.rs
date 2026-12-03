use super::{GroupEvent, SrtGroup};
use crate::{ConnectionRetirement, PayloadRetirement};

/// Terminal group storage, including member reservation indexes and cores.
/// The transport retains all admission/memory credit until this is complete.
#[must_use]
pub struct GroupRetirement {
    group: SrtGroup,
    connection: Option<ConnectionRetirement>,
    payload: PayloadRetirement,
}

impl std::fmt::Debug for GroupRetirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupRetirement")
            .field("group", &self.group)
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

impl SrtGroup {
    /// Relinquish the entire group's authority without merging or destroying
    /// member reservation indexes, pending messages, or connection windows.
    pub fn into_retirement(self) -> GroupRetirement {
        GroupRetirement {
            group: self,
            connection: None,
            payload: PayloadRetirement::default(),
        }
    }
}

impl GroupRetirement {
    /// Release at most `max_actions` chunks, index entries, events or member
    /// transitions. Zero performs no work. No member-removal merge is needed
    /// because a terminal group will never deliver or admit another message.
    pub fn reclaim(&mut self, max_actions: usize) -> usize {
        let mut used = 0;
        while used < max_actions {
            let step = self.reclaim_step(max_actions - used);
            if step == 0 {
                break;
            }
            used += step;
        }
        used
    }

    fn reclaim_step(&mut self, max_actions: usize) -> usize {
        if !self.payload.is_complete() {
            return self.payload.reclaim(max_actions);
        }
        if let Some(connection) = self.connection.as_mut() {
            let used = connection.reclaim(max_actions);
            if connection.is_complete() && used < max_actions {
                self.connection = None;
                return used + 1;
            }
            return used;
        }
        if let Some((_, packet)) = self.group.pending.pop_first() {
            self.payload = packet.payload.retire();
            return 1;
        }
        if let Some(event) = self.group.events.pop_front() {
            if let GroupEvent::DataReceived(packet) = event {
                self.payload = packet.payload.retire();
            }
            return 1;
        }
        if self.group.owned.pop_first().is_some() {
            return 1;
        }
        if let Some(member) = self.group.members.last_mut() {
            if member.reserved.pop_first().is_none() {
                let member = self.group.members.pop().expect("member retained");
                self.connection = Some(member.connection.into_retirement());
            }
            return 1;
        }
        usize::from(self.group.collisions.pop_front().is_some())
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.payload.is_complete()
            && self.connection.is_none()
            && self.group.pending.is_empty()
            && self.group.events.is_empty()
            && self.group.owned.is_empty()
            && self.group.members.is_empty()
            && self.group.collisions.is_empty()
    }
}
