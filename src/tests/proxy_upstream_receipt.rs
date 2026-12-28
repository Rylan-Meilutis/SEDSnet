//! A segment proxy (a frozen owner with no local endpoint handler and a
//! downstream route) acknowledges its upstream as soon as it has accepted the
//! write and owns downstream delivery itself. A dead downstream owner is the
//! proxy's exhaustion, never the publisher's.
//!
//! Topology: N0 <-umbilical-> N1 <-CAN bus-> {N5, N4}; N5 <-radio-> N7.
//! One ordered managed variable; every board applies it via its update
//! callback only (no endpoint handler anywhere).
use super::*;
use crate::router::Clock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct SimClock(Arc<AtomicU64>);
impl Clock for SimClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

const N0: usize = 0;
const N1: usize = 1;
const N5: usize = 2;
const N4: usize = 3;
const RR: usize = 4;
const NAMES: [&str; 5] = ["N0", "N1", "N5", "N4", "N7"];

type Outbox = Arc<Mutex<Vec<Vec<u8>>>>;

struct Side {
    node: usize,
    id: RouterSideId,
    out: Outbox,
    /// Indices into `Sim::sides` this side's frames reach.
    peers: Vec<usize>,
}

struct Sim {
    now: Arc<AtomicU64>,
    nodes: Vec<Router>,
    sides: Vec<Side>,
    ty: DataType,
    ep: DataEndpoint,
    applied: Vec<Arc<AtomicUsize>>,
    /// Drop everything the N7 transmits (a listening station).
    n7_mute: bool,
    /// Drop the N0's receipts on the umbilical.
    n0_acks_lost: bool,
    /// N1 does not relay the variable onto CAN (the real N1 on the pad: the
    /// AV bay hears the N0's write over the radio, through N5).
    n1_no_can_relay: bool,
    /// Every delivered frame: (from side index, to side index, bytes).
    log: Vec<(usize, usize, Vec<u8>)>,
}

const UMB_N0: usize = 0;
const UMB_N1: usize = 1;
const CAN_N1: usize = 2;
const CAN_N5: usize = 3;
const CAN_N4: usize = 4;
const RADIO_N5: usize = 5;
const RADIO_RR: usize = 6;

fn schema() -> (DataType, DataEndpoint) {
    crate::tests::ensure_common_test_schema();
    let ep = crate::config::register_endpoint("PROXY_RECEIPT_EP", false).unwrap();
    let ty = crate::config::register_data_type_with_description(
        "PROXY_RECEIPT_STATE",
        "ordered managed state for the proxy receipt sim",
        MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::Ordered,
        16,
    )
    .unwrap();
    (ty, ep)
}

impl Sim {
    fn new(n0_writer: bool) -> Self {
        Self::with_n1_handler(n0_writer, false)
    }

    /// `n1_handler`: N1 also has an endpoint handler for the variable (the
    /// real N1 handles FLIGHT_STATE locally), so it is a local owner, not a
    /// segment proxy.
    fn with_n1_handler(n0_writer: bool, n1_handler: bool) -> Self {
        let (ty, ep) = schema();
        let now = Arc::new(AtomicU64::new(1_000));
        let mut nodes = Vec::new();
        let mut applied = Vec::new();
        for (i, name) in NAMES.iter().enumerate() {
            let handlers = if i == N1 && n1_handler {
                vec![EndpointHandler::new_packet_handler(ep, |_| Ok(()))]
            } else {
                Vec::new()
            };
            let node = Router::new_with_clock(
                RouterConfig::new(handlers).with_sender(*name),
                Box::new(SimClock(now.clone())),
            );
            let perm = if i == N0 && n0_writer {
                NetworkVariablePermissions::READ_WRITE
            } else {
                NetworkVariablePermissions::READ_ONLY
            };
            node.enable_network_variable(ty, perm).unwrap();
            let count = Arc::new(AtomicUsize::new(0));
            let c = count.clone();
            node.on_network_variable_update(ty, move |_| {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .unwrap();
            nodes.push(node);
            applied.push(count);
        }
        let mut sim = Self {
            now,
            nodes,
            sides: Vec::new(),
            ty,
            ep,
            applied,
            n7_mute: false,
            n0_acks_lost: false,
            n1_no_can_relay: false,
            log: Vec::new(),
        };
        for (node, name) in [
            (N0, "umbilical"),
            (N1, "umbilical"),
            (N1, "can"),
            (N5, "can"),
            (N4, "can"),
            (N5, "radio"),
            (RR, "radio"),
        ] {
            let out: Outbox = Arc::default();
            let tx = out.clone();
            let id = sim.nodes[node].add_side_packed(name, move |b: &[u8]| {
                tx.lock().unwrap().push(b.to_vec());
                Ok(())
            });
            sim.sides.push(Side {
                node,
                id,
                out,
                peers: Vec::new(),
            });
        }
        sim.sides[UMB_N0].peers = vec![UMB_N1];
        sim.sides[UMB_N1].peers = vec![UMB_N0];
        sim.sides[CAN_N1].peers = vec![CAN_N5, CAN_N4];
        sim.sides[CAN_N5].peers = vec![CAN_N1, CAN_N4];
        sim.sides[CAN_N4].peers = vec![CAN_N1, CAN_N5];
        sim.sides[RADIO_N5].peers = vec![RADIO_RR];
        sim.sides[RADIO_RR].peers = vec![RADIO_N5];
        sim
    }

    /// Close the cycle: the N0 on the radio with N5 (and the N7), as on the
    /// pad: N0-umbilical-N1-CAN-N5-radio-N0.
    fn with_n0_radio(mut self) -> Self {
        let out: Outbox = Arc::default();
        let tx = out.clone();
        let id = self.nodes[N0].add_side_packed("radio", move |b: &[u8]| {
            tx.lock().unwrap().push(b.to_vec());
            Ok(())
        });
        self.sides.push(Side {
            node: N0,
            id,
            out,
            peers: vec![RADIO_N5, RADIO_RR],
        });
        let n0_radio = self.sides.len() - 1;
        self.sides[RADIO_N5].peers.push(n0_radio);
        self.sides[RADIO_RR].peers.push(n0_radio);
        self
    }

    fn is_ack(bytes: &[u8]) -> bool {
        wire_format::peek_routing_envelope(bytes).is_ok_and(|e| e.ty == DataType::ReliableAck)
    }

    fn deliver(&mut self) {
        for from in 0..self.sides.len() {
            let frames = std::mem::take(&mut *self.sides[from].out.lock().unwrap());
            for b in frames {
                if self.sides[from].node == RR && self.n7_mute {
                    continue;
                }
                if from == UMB_N0 && self.n0_acks_lost && Self::is_ack(&b) {
                    continue;
                }
                if from == CAN_N1
                    && self.n1_no_can_relay
                    && wire_format::peek_routing_envelope(&b).is_ok_and(|e| e.ty == self.ty)
                {
                    continue;
                }
                for to in self.sides[from].peers.clone() {
                    let (node, id) = (self.sides[to].node, self.sides[to].id);
                    let _ = self.nodes[node].rx_packed_from_side(&b, id);
                    self.log.push((from, to, b.clone()));
                }
            }
        }
    }

    fn step(&mut self) {
        self.now.fetch_add(50, Ordering::SeqCst);
        for node in &self.nodes {
            let _ = node.periodic(0);
        }
        self.deliver();
        for node in &self.nodes {
            let _ = node.process_all_queues();
        }
        self.deliver();
    }

    fn run(&mut self, ms: u64) {
        for _ in 0..ms / 50 {
            self.step();
        }
    }

    fn bootstrap(&mut self) {
        for node in &self.nodes {
            node.announce_discovery().unwrap();
        }
        self.run(3_000);
    }

    fn packet(&self, node: usize, timestamp: u64, value: u8) -> Packet {
        Packet::new(
            self.ty,
            &[self.ep],
            NAMES[node],
            timestamp,
            Arc::<[u8]>::from([value]),
        )
        .unwrap()
    }

    fn pending(&self, node: usize) -> Vec<(u64, Vec<&'static str>)> {
        self.nodes[node]
            .export_reliable_pending_stats()
            .into_iter()
            .filter(|p| p.data_type == self.ty)
            .map(|p| {
                let owners = p
                    .pending_destinations
                    .iter()
                    .map(|h| {
                        NAMES
                            .iter()
                            .copied()
                            .find(|n| Router::sender_hash(n) == *h)
                            .unwrap_or("?")
                    })
                    .collect();
                (p.packet_id, owners)
            })
            .collect()
    }

    fn exhausted(&self, node: usize) -> crate::diagnostics::ReliableExhaustionCounts {
        self.nodes[node].export_runtime_stats().reliable.exhausted
    }

    fn gave_up(&self, node: usize) -> u64 {
        let c = self.exhausted(node);
        c.end_to_end_ordered
            + c.end_to_end_unordered
            + c.silent_owner_retired_ordered
            + c.silent_owner_retired_unordered
    }

    fn value(&self, node: usize) -> Option<u8> {
        self.nodes[node]
            .cached_managed_variable(self.ty)
            .map(|p| p.payload()[0])
    }

    /// Receipts for `packet_id` sent out of side `from`.
    fn acks_from(&self, from: usize, packet_id: u64) -> usize {
        self.log
            .iter()
            .filter(|(f, _, b)| {
                *f == from
                    && Self::is_ack(b)
                    && wire_format::unpack_packet(b)
                        .is_ok_and(|p| p.payload() == packet_id.to_le_bytes())
            })
            .count()
    }

    /// The first data frame of the managed type sent out of side `from`.
    fn first_data_from(&self, from: usize) -> Option<Vec<u8>> {
        self.log.iter().find_map(|(f, _, b)| {
            (*f == from && wire_format::peek_routing_envelope(b).is_ok_and(|e| e.ty == self.ty))
                .then(|| b.clone())
        })
    }
}

/// Case A: a listening N7 (transmits nothing) is still advertised as an
/// owner. The N0's write completes once every reachable board applied it; N5
/// owns the N7 delivery and gives it up itself.
#[test]
fn silent_downstream_owner_is_the_proxys_exhaustion_not_the_publishers() {
    let mut sim = Sim::new(true);
    sim.bootstrap();
    sim.n7_mute = true;
    let before = [sim.gave_up(N0), sim.gave_up(N1), sim.gave_up(N5)];
    sim.nodes[N0]
        .set_network_variable(sim.packet(N0, 5_000, 15))
        .unwrap();
    // Well within the N0's own retry budget (8 x 200 ms).
    sim.run(600);
    for node in [N1, N5, N4, RR] {
        assert_eq!(
            sim.value(node),
            Some(15),
            "{} applied the write",
            NAMES[node]
        );
    }
    assert!(
        sim.pending(N0).is_empty(),
        "N0 write completes: {:?}",
        sim.pending(N0)
    );
    assert!(
        sim.pending(N1).is_empty(),
        "N1 segment completes: {:?}",
        sim.pending(N1)
    );
    assert!(
        sim.pending(N5)
            .iter()
            .any(|(_, owners)| owners.contains(&"N7")),
        "N5 owns the silent N7 delivery: {:?}",
        sim.pending(N5)
    );
    sim.run(6_000);
    assert!(
        sim.pending(N5).is_empty(),
        "N5 gave the N7 up: {:?}",
        sim.pending(N5)
    );
    assert_eq!(sim.gave_up(N0), before[0], "no exhaustion at the publisher");
    assert_eq!(sim.gave_up(N1), before[1], "no exhaustion at N1");
    assert!(
        sim.gave_up(N5) > before[2],
        "N5 counts the dead downstream owner: {:?}",
        sim.exhausted(N5)
    );
    assert_eq!(
        sim.applied[N0].load(Ordering::SeqCst),
        0,
        "a writer is not re-applied"
    );
}

/// Case B: the N0's receipts are lost on the umbilical. The N7's write
/// completes at the N7; N1 owns the N0 delivery and its failure.
#[test]
fn lost_upstream_receipts_are_the_segment_proxys_failure_not_the_publishers() {
    let mut sim = Sim::new(false);
    sim.bootstrap();
    sim.n0_acks_lost = true;
    let before = [sim.gave_up(RR), sim.gave_up(N5), sim.gave_up(N1)];
    sim.nodes[RR].tx(sim.packet(RR, 6_000, 15)).unwrap();
    sim.run(600);
    for node in [N0, N1, N5, N4] {
        assert_eq!(
            sim.value(node),
            Some(15),
            "{} applied the write",
            NAMES[node]
        );
    }
    assert!(
        sim.pending(RR).is_empty(),
        "N7 write completes: {:?}",
        sim.pending(RR)
    );
    assert!(
        sim.pending(N5).is_empty(),
        "N5 segment completes: {:?}",
        sim.pending(N5)
    );
    assert!(
        sim.pending(N1)
            .iter()
            .any(|(_, owners)| owners.contains(&"N0")),
        "N1 owns the N0 delivery: {:?}",
        sim.pending(N1)
    );
    sim.run(6_000);
    assert!(
        sim.pending(N1).is_empty(),
        "N1 gave the N0 up: {:?}",
        sim.pending(N1)
    );
    assert_eq!(sim.gave_up(RR), before[0], "no exhaustion at the publisher");
    assert_eq!(sim.gave_up(N5), before[1], "no exhaustion at N5");
    assert!(
        sim.gave_up(N1) > before[2],
        "N1 counts the lost N0 receipts: {:?}",
        sim.exhausted(N1)
    );
}

/// A duplicate of an upstream packet the proxy already acknowledged, arriving
/// again on its original side, gets the receipt again: while the downstream
/// contract is still pending, and after it completed.
#[test]
fn duplicate_on_the_original_side_is_acknowledged_again() {
    let mut sim = Sim::new(true);
    sim.bootstrap();
    sim.n7_mute = true;
    sim.nodes[N0]
        .set_network_variable(sim.packet(N0, 5_000, 15))
        .unwrap();
    sim.run(600);

    // N5: its N7 delivery is still pending.
    let frame = sim
        .first_data_from(CAN_N1)
        .expect("N1 forwarded the write on CAN");
    let id = wire_format::packet_id_from_wire(&frame).unwrap();
    assert!(!sim.pending(N5).is_empty(), "N5 still owns the N7 delivery");
    let acks = sim.acks_from(CAN_N5, id);
    assert!(acks >= 1, "N5 acknowledged N1");
    sim.nodes[N5]
        .rx_packed_from_side(&frame, sim.sides[CAN_N5].id)
        .unwrap();
    let _ = sim.nodes[N5].process_all_queues();
    sim.deliver();
    assert!(
        sim.acks_from(CAN_N5, id) > acks,
        "N5 re-acknowledges a pending duplicate"
    );

    // N1: its CAN segment completed.
    let frame = sim.first_data_from(UMB_N0).expect("N0 sent the write");
    let id = wire_format::packet_id_from_wire(&frame).unwrap();
    assert!(sim.pending(N1).is_empty());
    sim.run(400);
    let acks = sim.acks_from(UMB_N1, id);
    assert!(acks >= 1, "N1 acknowledged N0");
    sim.nodes[N1]
        .rx_packed_from_side(&frame, sim.sides[UMB_N1].id)
        .unwrap();
    let _ = sim.nodes[N1].process_all_queues();
    sim.deliver();
    assert!(
        sim.acks_from(UMB_N1, id) > acks,
        "N1 re-acknowledges a completed duplicate"
    );
    // The duplicate recreated no downstream child contract.
    assert!(sim.pending(N1).is_empty(), "{:?}", sim.pending(N1));
}

/// The pad's cycle, N0-umbilical-N1-CAN-N5-radio-N0 (P-fcprobe): N1 gets the
/// N0's write over the umbilical first and N5's forwarded copy over CAN as a
/// duplicate. N1 receipts that duplicate back toward N5 on the side it came
/// from, so N5's downstream contract completes and N5 never exhausts.
#[test]
fn a_duplicate_on_another_side_is_receipted_back_on_that_side() {
    let mut sim = Sim::with_n1_handler(true, true).with_n0_radio();
    sim.n1_no_can_relay = true;
    sim.bootstrap();
    let before = sim.gave_up(N5);
    sim.nodes[N0]
        .set_network_variable(sim.packet(N0, 5_000, 15))
        .unwrap();
    // N5 forwards the N0's radio copy to N1 over CAN; N1 already has it over
    // the umbilical. N1 receipts that copy back over CAN at once: N5's
    // downstream contract completes before N5 has to retry it.
    let mut forwarded = false;
    for _ in 0..(crate::config::runtime_reliable_retransmit_ms() / 50).max(2) {
        sim.run(50);
        forwarded |= sim
            .pending(N5)
            .iter()
            .any(|(_, owners)| owners.contains(&"N1"));
        if forwarded && sim.pending(N5).is_empty() {
            break;
        }
    }
    assert!(forwarded, "N5 forwarded the write to N1");
    let retry_ms = crate::config::runtime_reliable_retransmit_ms();
    assert!(
        sim.pending(N5).is_empty(),
        "N5's contract completes on N1's receipt of its first copy (within {retry_ms} ms): {:?}",
        sim.pending(N5)
    );
    for node in [N1, N5, N4, RR] {
        assert_eq!(
            sim.value(node),
            Some(15),
            "{} applied the write",
            NAMES[node]
        );
    }
    sim.run(6_000);
    assert!(
        sim.pending(N0).is_empty(),
        "N0 write completes: {:?}",
        sim.pending(N0)
    );
    assert!(
        sim.pending(N5).is_empty(),
        "N5's downstream contract completes: {:?}",
        sim.pending(N5)
    );
    assert_eq!(
        sim.gave_up(N5),
        before,
        "no exhaustion at N5: {:?}",
        sim.exhausted(N5)
    );
}
