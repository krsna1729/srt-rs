//! Bonded-caller receiving-group identity, on the runtime-neutral core.
//!
//! libsrt's rule (`CUDT::interpretGroup`): the first leg whose response
//! carries a GROUP extension binds the caller's group to that extension's
//! group ID (the responder's mirror group); a later leg naming a different
//! one is rejected with `SRT_REJ_GROUP`. Addresses never decide it.

use crate::*;
use srt_proto::handshake::{GroupExtensionData, GroupType, SRTGROUP_MASK};
use srt_proto::{ConnectionOptions, GroupMode, PeerGroupCollision, SrtConnection, Timestamp};
use std::net::SocketAddr;

const CALLER_GROUP: u32 = SRTGROUP_MASK | 0x55;

struct Receiver {
    table: PeerTable,
    /// The mirror-group ID this receiver returns in CONCLUSION; `None`
    /// answers without any GROUP extension.
    mirror: Option<u32>,
}

impl Receiver {
    fn new(mirror: u32) -> Self {
        Self {
            table: PeerTable::new(),
            mirror: Some(SRTGROUP_MASK | mirror),
        }
    }

    fn without_identity() -> Self {
        Self {
            table: PeerTable::new(),
            mirror: None,
        }
    }
}

fn group_type(mode: GroupMode) -> GroupType {
    match mode {
        GroupMode::Broadcast => GroupType::Broadcast,
        GroupMode::Backup => GroupType::Backup,
    }
}

fn leg(member_id: u32, socket_id: u32, peer: SocketAddr, mode: GroupMode) -> CallerGroupLeg {
    let mut connection = SrtConnection::new_caller(ConnectionOptions {
        socket_id,
        initial_seq: Some(1234),
        group_extension: Some(GroupExtensionData {
            group_id: CALLER_GROUP,
            group_type: group_type(mode),
            flags: 0,
            weight: 1,
        }),
        ..ConnectionOptions::default()
    });
    connection
        .connect(Timestamp::default())
        .expect("caller starts handshake");
    CallerGroupLeg::new(member_id, 1, peer, connection)
}

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Drive the caller against receivers reachable at `routes` (destination
/// address -> receiver index). Destinations with no route are unreachable:
/// their datagrams vanish.
fn pump(
    callers: &mut CallerTable,
    receivers: &mut [Receiver],
    routes: &[(SocketAddr, usize)],
    rounds: std::ops::Range<u64>,
) {
    let mut options = AdmissionOptions::basic(900, 0, true);
    options.bonded_inputs = BondedInputPolicy::Accept;
    let telemetry = IngressTelemetry::new();
    for round in rounds {
        let now = Timestamp::from_micros(round * 50_000);
        let mut outbound = Vec::new();
        callers.poll_outbound(now, &mut outbound);
        for (peer, packet) in outbound.drain(..) {
            let Some((_, index)) = routes.iter().find(|(address, _)| *address == peer) else {
                continue;
            };
            let mirror = receivers[*index].mirror;
            receivers[*index].table.admit_with_connection_hook(
                peer,
                &packet,
                now,
                &options,
                0,
                1,
                &telemetry,
                |request, connection| {
                    if let (Some(mirror), Some(group)) =
                        (mirror, request.handshake.get_group_extension())
                    {
                        // A real receiver answers with its own mirror group.
                        connection
                            .set_group_extension(GroupExtensionData {
                                group_id: mirror,
                                ..group
                            })
                            .expect("the mirror group is a valid libsrt group");
                    }
                    AdmissionResolution::Accept
                },
            );
        }
        for receiver in receivers.iter_mut() {
            let mut replies = Vec::new();
            receiver.table.poll_outbound(now, &mut replies);
            for (peer, packet) in replies {
                if routes.iter().any(|(address, _)| *address == peer) {
                    let _ = callers.feed(peer, &packet, now);
                }
            }
        }
    }
}

fn group_of(callers: &CallerTable, id: LogicalCallerId) -> Box<GroupConnectionStats> {
    match callers.logical_caller(&id).expect("caller").stats() {
        Some(LogicalCallerStats::Group(stats)) => stats,
        _ => panic!("group stats"),
    }
}

fn faults(callers: &mut CallerTable) -> Vec<CallerGroupFault> {
    let mut out = Vec::new();
    callers.poll_group_faults(8, &mut out);
    out
}

fn two_leg_caller(a: SocketAddr, b: SocketAddr) -> (CallerTable, LogicalCallerId) {
    two_leg_caller_in(a, b, GroupMode::Broadcast)
}

fn two_leg_caller_in(
    a: SocketAddr,
    b: SocketAddr,
    mode: GroupMode,
) -> (CallerTable, LogicalCallerId) {
    let mut callers = CallerTable::new();
    let id = add_two_legs(&mut callers, a, b, mode);
    (callers, id)
}

fn add_two_legs(
    callers: &mut CallerTable,
    a: SocketAddr,
    b: SocketAddr,
    mode: GroupMode,
) -> LogicalCallerId {
    callers
        .add_group(
            CALLER_GROUP,
            mode,
            [leg(1, 102, a, mode), leg(2, 103, b, mode)],
        )
        .expect("group admitted")
}

/// One receiver reachable at two endpoints is ONE receiving group: both legs
/// connect and nothing collides, whatever the addresses look like.
#[test]
fn two_endpoints_of_one_receiver_form_one_valid_group() {
    let (a, b) = (addr(11001), addr(11002));
    let (mut callers, id) = two_leg_caller(a, b);
    let mut receivers = [Receiver::new(0x7001)];
    pump(&mut callers, &mut receivers, &[(a, 0), (b, 0)], 0..12);
    assert_eq!(group_of(&callers, id).aggregate.active_legs, 2);
    assert!(faults(&mut callers).is_empty());
}

/// Two independent receivers (different mirror groups) are not one bond: the
/// leg that connects second is broken and reported, attributably.
#[test]
fn independent_receivers_collide_on_the_second_leg() {
    let (a, b) = (addr(11001), addr(11002));
    let (mut callers, id) = two_leg_caller(a, b);
    let mut receivers = [Receiver::new(0x7001), Receiver::new(0x7002)];
    // Leg A completes alone first, then leg B.
    pump(&mut callers, &mut receivers, &[(a, 0)], 0..8);
    assert_eq!(group_of(&callers, id).aggregate.active_legs, 1);
    pump(&mut callers, &mut receivers, &[(a, 0), (b, 1)], 8..24);

    let found = faults(&mut callers);
    assert_eq!(found.len(), 1, "exactly one collision: {found:?}");
    assert_eq!(found[0].id, id);
    assert_eq!(found[0].peer, b);
    assert_eq!(
        found[0].collision,
        PeerGroupCollision {
            member_id: 2,
            expected_peer_group_id: SRTGROUP_MASK | 0x7001,
            actual_peer_group_id: SRTGROUP_MASK | 0x7002,
        }
    );
    assert_eq!(
        group_of(&callers, id).aggregate.active_legs,
        1,
        "the colliding leg never becomes an active member"
    );
}

/// Connection order does not change the verdict: whichever leg connects
/// first defines the group, and the other one collides.
#[test]
fn reversed_connection_order_reaches_the_same_verdict() {
    let (a, b) = (addr(11001), addr(11002));
    let (mut callers, id) = two_leg_caller(a, b);
    let mut receivers = [Receiver::new(0x7001), Receiver::new(0x7002)];
    pump(&mut callers, &mut receivers, &[(b, 1)], 0..8);
    pump(&mut callers, &mut receivers, &[(a, 0), (b, 1)], 8..24);

    let found = faults(&mut callers);
    assert_eq!(found.len(), 1, "exactly one collision: {found:?}");
    assert_eq!(found[0].id, id);
    assert_eq!(found[0].peer, a);
    assert_eq!(found[0].collision.member_id, 1);
    assert_eq!(
        found[0].collision.expected_peer_group_id,
        SRTGROUP_MASK | 0x7002
    );
    assert_eq!(
        found[0].collision.actual_peer_group_id,
        SRTGROUP_MASK | 0x7001
    );
}

/// A Broadcast leg that is merely unreachable is a normal degraded bond,
/// never a collision.
#[test]
fn an_unreachable_broadcast_leg_is_degradation_not_collision() {
    let (a, b) = (addr(11001), addr(11002));
    let (mut callers, id) = two_leg_caller(a, b);
    let mut receivers = [Receiver::new(0x7001)];
    pump(&mut callers, &mut receivers, &[(a, 0)], 0..40);
    assert_eq!(group_of(&callers, id).aggregate.active_legs, 1);
    assert!(faults(&mut callers).is_empty());
    assert_eq!(callers.group_faults_pending(), 0);
}

/// A response with no GROUP extension means the receiver did not understand
/// the group: libsrt's bonded initiator refuses that leg (`SRT_REJ_GROUP`),
/// so it never carries the bond. It is not a receiving-group collision, and
/// a later identified leg still binds and carries.
#[test]
fn a_response_without_group_identity_is_refused() {
    let (a, b) = (addr(11001), addr(11002));
    let (mut callers, id) = two_leg_caller(a, b);
    // Leg A's receiver names no group; leg B's names one.
    let mut receivers = [Receiver::without_identity(), Receiver::new(0x7002)];
    pump(&mut callers, &mut receivers, &[(a, 0), (b, 1)], 0..12);
    assert_eq!(group_of(&callers, id).aggregate.active_legs, 1);
    assert!(faults(&mut callers).is_empty());
}

/// The receiving-group invariant does not depend on the group mode: a Backup
/// bond whose standby leg answers from another receiving group collides too.
#[test]
fn backup_mode_collides_on_independent_receivers() {
    let (a, b) = (addr(11001), addr(11002));
    let (mut callers, id) = two_leg_caller_in(a, b, GroupMode::Backup);
    let mut receivers = [Receiver::new(0x7001), Receiver::new(0x7002)];
    pump(&mut callers, &mut receivers, &[(a, 0)], 0..8);
    pump(&mut callers, &mut receivers, &[(a, 0), (b, 1)], 8..24);

    let found = faults(&mut callers);
    assert_eq!(found.len(), 1, "exactly one collision: {found:?}");
    assert_eq!(found[0].id, id);
    assert_eq!(found[0].peer, b);
    assert_eq!(found[0].collision.member_id, 2);
    let stats = group_of(&callers, id);
    assert_eq!(stats.aggregate.active_legs, 1, "only the first leg carries");
}

/// Backup with two endpoints of one receiver is a valid bond, and an
/// unreachable backup leg is degradation, not a collision.
#[test]
fn backup_mode_accepts_one_receiver_and_tolerates_an_unreachable_leg() {
    let (a, b) = (addr(11001), addr(11002));
    let (mut callers, _) = two_leg_caller_in(a, b, GroupMode::Backup);
    let mut receivers = [Receiver::new(0x7001)];
    pump(&mut callers, &mut receivers, &[(a, 0), (b, 0)], 0..12);
    assert!(faults(&mut callers).is_empty());

    let (mut degraded, id) = two_leg_caller_in(a, b, GroupMode::Backup);
    let mut receivers = [Receiver::new(0x7001)];
    pump(&mut degraded, &mut receivers, &[(a, 0)], 0..40);
    assert!(faults(&mut degraded).is_empty());
    assert_eq!(degraded.group_faults_pending(), 0);
    assert!(group_of(&degraded, id).aggregate.active_legs >= 1);
}

/// Several offending legs of one logical caller raise ONE application-level
/// fault (its first); the others are still broken but stay silent.
#[test]
fn one_logical_caller_retains_a_single_fault() {
    let (a, b, c) = (addr(11001), addr(11002), addr(11003));
    let mut callers = CallerTable::new();
    let id = callers
        .add_group(
            CALLER_GROUP,
            GroupMode::Broadcast,
            [
                leg(1, 102, a, GroupMode::Broadcast),
                leg(2, 103, b, GroupMode::Broadcast),
                leg(3, 104, c, GroupMode::Broadcast),
            ],
        )
        .expect("group admitted");
    let mut receivers = [
        Receiver::new(0x7001),
        Receiver::new(0x7002),
        Receiver::new(0x7003),
    ];
    pump(&mut callers, &mut receivers, &[(a, 0)], 0..8);
    pump(
        &mut callers,
        &mut receivers,
        &[(a, 0), (b, 1), (c, 2)],
        8..24,
    );

    assert_eq!(callers.group_faults_pending(), 1, "one retained fault");
    let found = faults(&mut callers);
    assert_eq!(found.len(), 1, "one fault for the caller: {found:?}");
    assert_eq!(found[0].id, id);
    assert_eq!(callers.group_faults_pending(), 0);
    assert_eq!(group_of(&callers, id).aggregate.active_legs, 1);
}

/// Churn: a caller collides, is retired WITHOUT anyone draining the fault,
/// and a new one takes its place, over and over. Retained fault state stays
/// bounded by the live callers and is reclaimed with each retired caller.
#[test]
fn undrained_faults_are_reclaimed_with_their_caller_under_churn() {
    let (a, b) = (addr(11001), addr(11002));
    let mut callers = CallerTable::with_max_callers(2);
    for round in 0..64 {
        let id = add_two_legs(&mut callers, a, b, GroupMode::Broadcast);
        let mut receivers = [Receiver::new(0x7001), Receiver::new(0x7002)];
        pump(&mut callers, &mut receivers, &[(a, 0)], 0..8);
        pump(&mut callers, &mut receivers, &[(a, 0), (b, 1)], 8..24);
        assert_eq!(
            callers.group_faults_pending(),
            1,
            "round {round}: exactly this caller's fault is retained"
        );
        assert!(callers.remove(id).is_some());
        assert_eq!(
            callers.group_faults_pending(),
            0,
            "round {round}: removing the caller reclaims its undrained fault"
        );
    }
    assert!(
        faults(&mut callers).is_empty(),
        "nothing stale is delivered"
    );
    assert!(callers.is_empty());
}

/// The group's counters separate the logical payload an application sends from
/// the physical packets its legs put on the wire. A Broadcast send over two
/// active legs is one logical payload and two physical packets, and a second
/// send advances both by exactly their own step: no leg double-counts the
/// logical side, and no packet is invented or lost in the aggregation.
#[test]
fn the_aggregate_separates_logical_payloads_from_wire_packets() {
    let (a, b) = (addr(12001), addr(12002));
    let mut callers = CallerTable::with_max_callers(2);
    let id = add_two_legs(&mut callers, a, b, GroupMode::Broadcast);
    let mut receivers = [Receiver::new(0x7001)];
    pump(&mut callers, &mut receivers, &[(a, 0), (b, 0)], 0..12);
    assert_eq!(
        group_of(&callers, id).aggregate.active_legs,
        2,
        "both legs carry"
    );

    let payload = b"one logical payload";
    let sent = |callers: &mut CallerTable, now: u64| {
        callers
            .logical_caller_mut(&id)
            .expect("logical caller")
            .send(payload, Timestamp::from_micros(now))
            .expect("send admits the payload")
    };
    assert_eq!(
        sent(&mut callers, 700_000),
        2,
        "Broadcast sends on both legs"
    );
    pump(&mut callers, &mut receivers, &[(a, 0), (b, 0)], 14..18);

    let stats = group_of(&callers, id).aggregate;
    assert_eq!(stats.logical_payloads_sent, 1, "one logical payload");
    assert_eq!(stats.logical_payload_bytes_sent, payload.len() as u64);
    assert_eq!(
        stats.wire_packets_retransmitted, 0,
        "nothing is retransmitted, so the wire counts are the originals"
    );
    assert_eq!(stats.wire_packets_sent, 2, "one physical packet per leg");
    assert_eq!(stats.wire_payload_bytes_sent, 2 * payload.len() as u64);

    assert_eq!(sent(&mut callers, 800_000), 2);
    pump(&mut callers, &mut receivers, &[(a, 0), (b, 0)], 18..22);

    let stats = group_of(&callers, id).aggregate;
    assert_eq!(
        stats.logical_payloads_sent, 2,
        "the logical side advances once"
    );
    assert_eq!(stats.logical_payload_bytes_sent, 2 * payload.len() as u64);
    assert_eq!(
        stats.wire_packets_retransmitted, 0,
        "nothing is retransmitted, so the wire counts are the originals"
    );
    assert_eq!(stats.wire_packets_sent, 4, "the wire side advances per leg");
    assert_eq!(stats.wire_payload_bytes_sent, 4 * payload.len() as u64);
}

fn data_destinations(table: &mut PeerTable, now: u64, payload: &[u8]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    table.poll_outbound(Timestamp::from_micros(now), &mut out);
    out.into_iter()
        .filter(|(_, packet)| packet[0] & 0x80 == 0 && packet.ends_with(payload))
        .map(|(peer, _)| peer)
        .collect()
}

/// A receiver that has accepted a two-leg Backup group from one caller, and
/// the group's logical peer.
fn backup_listener(a: SocketAddr, b: SocketAddr, mirror: u32) -> (PeerTable, LogicalPeerId) {
    let (mut callers, _) = two_leg_caller_in(a, b, GroupMode::Backup);
    let mut receiver = Receiver::new(mirror);
    pump(
        &mut callers,
        std::slice::from_mut(&mut receiver),
        &[(a, 0), (b, 0)],
        0..12,
    );
    let mut events = Vec::new();
    receiver.table.poll_events(&mut events);
    let peer = events
        .iter()
        .find(|event| matches!(event.event, srt_proto::ConnectionEvent::Connected))
        .expect("the bonded peer connected")
        .logical_peer;
    (receiver.table, peer)
}

/// A listener-side Backup group replays its unacknowledged flight onto the
/// standby leg at the group's response deadline, with no further write.
#[test]
fn listener_backup_replays_at_the_group_deadline_without_another_write() {
    let (a, b) = (addr(12101), addr(12102));
    let (mut table, peer) = backup_listener(a, b, 0x7101);
    let table = &mut table;
    let payload = b"the listener's last write";
    let sent = 700_000;
    table
        .logical_peer_mut(&peer)
        .expect("logical peer")
        .send(payload, Timestamp::from_micros(sent))
        .expect("Backup admits the payload");
    let carrier = data_destinations(table, sent, payload);
    assert_eq!(carrier.len(), 1, "Backup sends on one leg");
    let standby = if carrier[0] == a { b } else { a };

    // The caller never answers, so the carrier stays silent. Only the
    // table's own deadlines can move the flight to the standby.
    let replayed = (1..=60)
        .any(|step| data_destinations(table, sent + step * 50_000, payload).contains(&standby));
    assert!(
        replayed,
        "the standby replays the retained flight without another write"
    );
}

/// Shortens every buffer for the first peer it serves, so materializing that
/// leg's datagrams fails.
#[derive(Default)]
struct FailingPeerSink {
    failing_peer: Option<SocketAddr>,
}

struct DiscardSlot(Vec<u8>);

impl DatagramSlot for DiscardSlot {
    fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    fn commit(self, _len: usize, _class: srt_proto::DatagramClass, _due: Option<u64>) {}
}

impl DatagramSink for FailingPeerSink {
    type Slot<'a> = DiscardSlot;

    fn acquire(
        &mut self,
        peer: SocketAddr,
        wire_len: usize,
    ) -> Result<Option<Self::Slot<'_>>, srt_proto::Error> {
        let failing = *self.failing_peer.get_or_insert(peer);
        let len = if peer == failing { 1 } else { wire_len };
        Ok(Some(DiscardSlot(vec![0; len])))
    }
}

/// A listener leg quarantined for an output failure is Broken in the group,
/// so a Backup replay can never pick a leg that will not send.
#[test]
fn a_quarantined_listener_leg_is_broken_in_its_group() {
    let (a, b) = (addr(12201), addr(12202));
    let (mut table, peer) = backup_listener(a, b, 0x7201);
    let now = Timestamp::from_micros(700_000);
    table
        .logical_peer_mut(&peer)
        .expect("logical peer")
        .send(b"to the failing leg", now)
        .expect("Backup admits the payload");
    let mut sink = FailingPeerSink::default();
    table.poll_outbound_bounded_to(now, OutputDrainBudget::default(), &mut sink);
    let mut failures = Vec::new();
    table.poll_output_failures(8, &mut failures);
    assert_eq!(failures.len(), 1, "one leg is quarantined");
    let stats = table.bonded_stats();
    let states: Vec<_> = stats[0]
        .connection
        .legs
        .iter()
        .map(|leg| leg.state)
        .collect();
    assert!(
        states.contains(&srt_proto::GroupMemberState::Broken),
        "leg states {states:?}"
    );
}
