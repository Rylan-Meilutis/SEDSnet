//! Large network time steps: convergence through relays and lossy links, the
//! time-base epoch, and ordering of station-time-stamped state across a step.
//!
//! Field fault (2026-11-16): a station's network clock was 3 h 49 min off.
//! The operator's correction was slewed at 5% (76 h to converge), followers
//! (3% frequency range) lagged by seconds, and after a step back boards and
//! the managed FLIGHT_STATE cache refused every later command because it was
//! stamped "older" than the last one applied.
use crate::config::{DataEndpoint, DataType};
use crate::packet::Packet;
use crate::router::{NetworkVariablePermissions, Router, RouterConfig, RouterSideId};
use crate::timesync::{
    NetworkStampAge, PartialNetworkTime, TimeSyncConfig, TimeSyncRole, TimeSyncStepReason,
};
use crate::timesync_discipline::SyncState;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Real UTC at the start of the simulation.
const UTC: u64 = 1_793_000_000_000;
const HOUR: u64 = 3_600_000;
/// The station's stale clock in the field: 3 h 49 min behind.
const FIELD_OFFSET: u64 = 3 * HOUR + 49 * 60_000;
/// Simulation tick, ms.
const TICK: u64 = 1;

type Wire = Arc<Mutex<Vec<Vec<u8>>>>;
/// Every frame a node put on a link: (from node, bytes).
type Tap = Arc<Mutex<Vec<(usize, Vec<u8>)>>>;

struct Rng(u64);
impl Rng {
    fn unit(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[derive(Clone, Copy)]
struct LinkSpec {
    delay_ms: u64,
    loss: f64,
}

const CAN: LinkSpec = LinkSpec {
    delay_ms: 1,
    loss: 0.0,
};
const WIFI: LinkSpec = LinkSpec {
    delay_ms: 3,
    loss: 0.0,
};

struct Link {
    a: usize,
    b: usize,
    side_a: RouterSideId,
    side_b: RouterSideId,
    a_out: Wire,
    b_out: Wire,
    spec: LinkSpec,
    up: bool,
}

struct Net {
    now: Arc<AtomicU64>,
    names: Vec<&'static str>,
    cfgs: Vec<TimeSyncConfig>,
    nodes: Vec<Router>,
    links: Vec<Link>,
    /// (deliver at ms, link, toward b, bytes)
    flight: Vec<(u64, usize, bool, Vec<u8>)>,
    rng: Rng,
    tapped: Tap,
}

fn station() -> TimeSyncConfig {
    TimeSyncConfig {
        role: TimeSyncRole::Source,
        priority: 50,
        ..Default::default()
    }
}

fn board() -> TimeSyncConfig {
    TimeSyncConfig::default()
}

fn router(name: &'static str, cfg: TimeSyncConfig, now: &Arc<AtomicU64>) -> Router {
    let read = now.clone();
    Router::new_with_clock(
        RouterConfig::default().with_sender(name).with_timesync(cfg),
        Box::new(move || read.load(Ordering::SeqCst)),
    )
}

impl Net {
    fn new(nodes: &[(&'static str, TimeSyncConfig)], seed: u64) -> Self {
        // Every board has run for a while.
        let now = Arc::new(AtomicU64::new(60_000));
        Self {
            names: nodes.iter().map(|(n, _)| *n).collect(),
            cfgs: nodes.iter().map(|(_, c)| *c).collect(),
            nodes: nodes.iter().map(|(n, c)| router(n, *c, &now)).collect(),
            now,
            links: Vec::new(),
            flight: Vec::new(),
            rng: Rng(seed | 1),
            tapped: Arc::default(),
        }
    }

    fn side(&self, node: usize, peer: usize, out: &Wire) -> RouterSideId {
        let tx = out.clone();
        let tap = self.tapped.clone();
        self.nodes[node].add_side_packed(format!("to{peer}"), move |bytes: &[u8]| {
            tx.lock().unwrap().push(bytes.to_vec());
            tap.lock().unwrap().push((node, bytes.to_vec()));
            Ok(())
        })
    }

    fn link(&mut self, a: usize, b: usize, spec: LinkSpec) -> usize {
        let (a_out, b_out): (Wire, Wire) = (Arc::default(), Arc::default());
        let side_a = self.side(a, b, &a_out);
        let side_b = self.side(b, a, &b_out);
        // Both ends know the link's physical minimum (a true lower bound):
        // exchanges that crossed directly prove a tight bound.
        let min_ns = (spec.delay_ms.saturating_sub(1) * 1_000_000) as u32;
        self.nodes[a].set_side_timesync_min_delay(side_a, min_ns);
        self.nodes[b].set_side_timesync_min_delay(side_b, min_ns);
        self.links.push(Link {
            a,
            b,
            side_a,
            side_b,
            a_out,
            b_out,
            spec,
            up: true,
        });
        self.links.len() - 1
    }

    /// Replaces a node with a freshly started router (a station restart): no
    /// time, epoch 0, the same links.
    fn restart(&mut self, node: usize) {
        self.nodes[node] = router(self.names[node], self.cfgs[node], &self.now);
        for i in 0..self.links.len() {
            let (a, b) = (self.links[i].a, self.links[i].b);
            let min_ns = (self.links[i].spec.delay_ms.saturating_sub(1) * 1_000_000) as u32;
            if a == node {
                let out = self.links[i].a_out.clone();
                self.links[i].side_a = self.side(node, b, &out);
                self.nodes[node].set_side_timesync_min_delay(self.links[i].side_a, min_ns);
            } else if b == node {
                let out = self.links[i].b_out.clone();
                self.links[i].side_b = self.side(node, a, &out);
                self.nodes[node].set_side_timesync_min_delay(self.links[i].side_b, min_ns);
            }
        }
    }

    fn mono(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn collect(&mut self) {
        let now = self.mono();
        for i in 0..self.links.len() {
            for toward_b in [true, false] {
                let out = if toward_b {
                    &self.links[i].a_out
                } else {
                    &self.links[i].b_out
                };
                let frames = std::mem::take(&mut *out.lock().unwrap());
                let spec = self.links[i].spec;
                for bytes in frames {
                    if !self.links[i].up || self.rng.unit() < spec.loss {
                        continue;
                    }
                    self.flight.push((now + spec.delay_ms, i, toward_b, bytes));
                }
            }
        }
    }

    fn tick(&mut self) {
        for node in &self.nodes {
            let _ = node.periodic(0);
        }
        for _ in 0..3 {
            self.collect();
            let now = self.mono();
            let mut due = Vec::new();
            self.flight.retain(|f| {
                if f.0 <= now {
                    due.push(f.clone());
                    false
                } else {
                    true
                }
            });
            for (_, link, toward_b, bytes) in due {
                let l = &self.links[link];
                let (to, side) = if toward_b {
                    (l.b, l.side_b)
                } else {
                    (l.a, l.side_a)
                };
                let _ = self.nodes[to].rx_packed_from_side(&bytes, side);
            }
            for node in &self.nodes {
                let _ = node.drain_queues_with_timeout(0);
            }
        }
        self.now.fetch_add(TICK, Ordering::SeqCst);
    }

    fn run(&mut self, ms: u64) {
        for _ in 0..ms / TICK {
            self.tick();
        }
    }

    /// Network time of `node` minus the station's, ms.
    fn offset_ms(&self, node: usize) -> Option<i64> {
        let station = self.nodes[0].network_time_ms()? as i64;
        Some(self.nodes[node].network_time_ms()? as i64 - station)
    }

    fn all_within(&self, nodes: &[usize], ms: u64) -> bool {
        nodes
            .iter()
            .all(|&n| self.offset_ms(n).is_some_and(|o| o.unsigned_abs() <= ms))
    }

    /// Runs until every listed node is within `ms` of the station; elapsed ms.
    fn converge(&mut self, nodes: &[usize], ms: u64, limit_ms: u64) -> u64 {
        let start = self.mono();
        while self.mono() - start <= limit_ms {
            if self.all_within(nodes, ms) {
                return self.mono() - start;
            }
            self.tick();
        }
        panic!(
            "no convergence within {limit_ms} ms: offsets {:?}",
            nodes
                .iter()
                .map(|&n| (self.names[n], self.offset_ms(n)))
                .collect::<Vec<_>>()
        );
    }

    /// The station operator (or its host clock) sets UTC.
    fn station_sets(&self, unix_ms: u64) {
        self.nodes[0]
            .try_set_local_network_time(PartialNetworkTime::from_unix_ms(unix_ms))
            .unwrap();
    }

    fn epochs(&self) -> Vec<u16> {
        self.nodes.iter().map(|n| n.network_time_epoch()).collect()
    }
}

/// GS --Wi-Fi-- GATEWAY --CAN-- ACTUATOR, and GS --radio-- RF --CAN-- FC.
/// The actuator and the flight computer are each one relay away.
const GS: usize = 0;
const GW: usize = 1;
const AB: usize = 2;
const RF: usize = 3;
const FC: usize = 4;
const BOARDS: [usize; 4] = [GW, AB, RF, FC];

fn field_net(radio_loss: f64, seed: u64) -> Net {
    let mut net = Net::new(
        &[
            ("GS", station()),
            ("GATEWAY", board()),
            ("ACTUATOR", board()),
            ("RF", board()),
            ("FC", board()),
        ],
        seed,
    );
    net.link(GS, GW, WIFI);
    net.link(GW, AB, CAN);
    net.link(
        GS,
        RF,
        LinkSpec {
            delay_ms: 25,
            loss: radio_loss,
        },
    );
    net.link(RF, FC, CAN);
    net
}

/// A station that booted with a stale clock: the whole network follows it.
fn synced_on_stale_station(radio_loss: f64, seed: u64) -> Net {
    let mut net = field_net(radio_loss, seed);
    net.station_sets(UTC + net.mono() - FIELD_OFFSET);
    net.converge(&BOARDS, 5, 30_000);
    net.run(20_000);
    net
}

fn assert_locked_together(net: &Net, label: &str) {
    for &n in &BOARDS {
        let st = net.nodes[n].timesync_status().unwrap();
        assert_eq!(
            st.state,
            SyncState::Locked,
            "{label}: {} {st:?}",
            net.names[n]
        );
        assert!(
            net.offset_ms(n).unwrap().unsigned_abs() <= 5,
            "{label}: {} off by {:?} ms",
            net.names[n],
            net.offset_ms(n)
        );
        assert!(!st.holding);
    }
    let epochs = net.epochs();
    assert!(
        epochs.iter().all(|&e| e == epochs[0]),
        "{label}: epochs {epochs:?}"
    );
}

fn flight_state() -> (DataType, DataEndpoint) {
    crate::tests::ensure_common_test_schema();
    let endpoint = DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "TS_EPOCH_FLIGHT_STATE",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[endpoint],
        crate::ReliableMode::None,
        16,
    )
    .unwrap();
    (ty, endpoint)
}

mod sources_and_restarts;
mod steps_and_ordering;
