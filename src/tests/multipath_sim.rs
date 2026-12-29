//! Two-path load-balancing simulation: one peer reachable over a fast,
//! low-latency link (an umbilical: UART/CAN class) and over a slow,
//! high-latency link (a radio). Both routers learn both paths through
//! discovery; links model serialization rate, propagation latency, a bounded
//! driver queue (a full queue refuses with "side tx busy"), loss and outages.
//!
//! The scenarios measure which path each frame takes, delivery latency, the
//! head-of-line stall an in-order consumer would see, throughput and the
//! failover gap. `cargo test multipath_sim -- --nocapture` prints the table.
use super::*;
use crate::MessageElement;
use crate::router::{Clock, RouterSideId};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

struct SimClock(Arc<AtomicU64>);
impl Clock for SimClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct LinkSpec {
    /// Serialization rate, bytes per second.
    pub rate_bps: u64,
    /// One-way propagation latency, microseconds.
    pub latency_us: u64,
    /// Frames the driver accepts ahead of the wire before refusing.
    pub queue_frames: usize,
}

pub(crate) const FAST: LinkSpec = LinkSpec {
    rate_bps: 11_520,
    latency_us: 2_000,
    queue_frames: 16,
};
pub(crate) const SLOW: LinkSpec = LinkSpec {
    rate_bps: 2_400,
    latency_us: 60_000,
    queue_frames: 16,
};

#[derive(Default)]
struct LinkState {
    free_at_us: u64,
    /// (departure us, arrival us, bytes)
    flight: Vec<(u64, u64, Vec<u8>)>,
    up: bool,
    sent: u64,
    /// Data-type frames handed to this link: (sim ms, seq).
    data_frames: Vec<(u64, u64)>,
    /// Frames lost per 1000 while up (deterministic, by frame count).
    loss_permille: u64,
}

/// Deterministic per-frame loss draw: a hash of the link's frame count.
fn loss_draw(n: u64) -> u64 {
    let mut x = n.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (x ^ (x >> 31)) % 1_000
}

struct Link {
    spec: Mutex<LinkSpec>,
    state: Mutex<LinkState>,
}

pub(crate) struct Sim {
    pub now: Arc<AtomicU64>,
    pub nodes: [Router; 2],
    /// [node][path] side ids; path 0 = fast, 1 = slow.
    pub sides: [[RouterSideId; 2]; 2],
    links: [[Arc<Link>; 2]; 2],
    pub data_ty: DataType,
    pub urgent_ty: DataType,
    pub reverse_ty: DataType,
    pub ep: DataEndpoint,
    pub reverse_ep: DataEndpoint,
    /// (type, seq, delivery ms) at node 1.
    pub got: Arc<Mutex<Vec<(DataType, u64, u64)>>>,
    pub published: Vec<(DataType, u64, u64)>,
    seq: u64,
    /// Node 1 sends downlink telemetry this often (0: never).
    pub reverse_every_ms: u64,
}

pub(crate) struct SimSchema {
    data: DataType,
    urgent: DataType,
    reverse: DataType,
    ep: DataEndpoint,
    reverse_ep: DataEndpoint,
}

pub(crate) fn sim_schema(tag: &str, mode: crate::ReliableMode) -> SimSchema {
    crate::tests::ensure_common_test_schema();
    let ep = crate::config::register_endpoint(&format!("MP_SIM_EP_{tag}"), false).unwrap();
    let reverse_ep =
        crate::config::register_endpoint(&format!("MP_SIM_REV_EP_{tag}"), false).unwrap();
    let reverse = crate::config::register_data_type_with_description(
        &format!("MP_SIM_REVERSE_{tag}"),
        "multipath sim downlink telemetry",
        MessageElement::Static(40, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[reverse_ep],
        crate::ReliableMode::None,
        100,
    )
    .unwrap();
    let data = crate::config::register_data_type_with_description(
        &format!("MP_SIM_DATA_{tag}"),
        "multipath sim stream",
        MessageElement::Static(40, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        mode,
        100,
    )
    .unwrap();
    let urgent = crate::config::register_data_type_with_description(
        &format!("MP_SIM_URGENT_{tag}"),
        "multipath sim urgent command",
        MessageElement::Static(8, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::None,
        250,
    )
    .unwrap();
    crate::message_meta::set_type_scheduling_class(urgent, -1);
    SimSchema {
        data,
        urgent,
        reverse,
        ep,
        reverse_ep,
    }
}

impl Sim {
    pub(crate) fn new(
        tag: &str,
        mode: crate::ReliableMode,
        fast: LinkSpec,
        slow: LinkSpec,
    ) -> Self {
        Self::new_with_fec(tag, mode, fast, slow, true)
    }

    /// `new`; `fec: false` builds both paths without packet FEC (the sides
    /// otherwise take the default, `FecParams::AUTO`). Both nodes seal every
    /// frame end to end while `SIM_CRYPTO` is set.
    pub(crate) fn new_with_fec(
        tag: &str,
        mode: crate::ReliableMode,
        fast: LinkSpec,
        slow: LinkSpec,
        fec: bool,
    ) -> Self {
        let schema = sim_schema(tag, mode);
        let (data_ty, urgent_ty, ep) = (schema.data, schema.urgent, schema.ep);
        let now = Arc::new(AtomicU64::new(1_000));
        let got: Arc<Mutex<Vec<(DataType, u64, u64)>>> = Arc::default();
        let mk_links = || {
            [fast, slow].map(|spec| {
                Arc::new(Link {
                    spec: Mutex::new(spec),
                    state: Mutex::new(LinkState {
                        up: true,
                        ..Default::default()
                    }),
                })
            })
        };
        let links = [mk_links(), mk_links()];
        let a = Router::new_with_clock(
            RouterConfig::new([EndpointHandler::new_packet_handler(
                schema.reverse_ep,
                |_| Ok(()),
            )])
            .with_sender("MP_A")
            .with_e2e_encryption(sim_e2e_mode())
            .with_e2e_key_id(if SIM_CRYPTO.load(Ordering::SeqCst) {
                crate::tests::e2e_transit_crypto::ORIGIN_KEY
            } else {
                0
            }),
            Box::new(SimClock(now.clone())),
        );
        let sink = got.clone();
        let clock = now.clone();
        let b = Router::new_with_clock(
            RouterConfig::new([EndpointHandler::new_packet_handler(ep, move |p| {
                sink.lock().unwrap().push((
                    p.data_type(),
                    u64::from_le_bytes(p.payload()[..8].try_into().unwrap()),
                    clock.load(Ordering::SeqCst),
                ));
                Ok(())
            })])
            .with_sender("MP_B")
            .with_e2e_encryption(sim_e2e_mode())
            .with_e2e_key_id(if SIM_CRYPTO.load(Ordering::SeqCst) {
                crate::tests::e2e_transit_crypto::ORIGIN_KEY
            } else {
                0
            }),
            Box::new(SimClock(now.clone())),
        );
        let nodes = [a, b];
        let mut sides = [[0; 2]; 2];
        for node in 0..2 {
            for path in 0..2 {
                let link = links[node][path].clone();
                let clock = now.clone();
                let opts = crate::router::RouterSideOptions {
                    reliable_enabled: true,
                    ..Default::default()
                };
                let opts = if fec {
                    opts
                } else {
                    opts.with_fec(crate::fec::FecParams::OFF)
                };
                sides[node][path] = nodes[node].add_side_packed_with_options(
                    ["FAST", "SLOW"][path],
                    move |bytes: &[u8]| {
                        let now_us = clock.load(Ordering::SeqCst) * 1_000;
                        let spec = *link.spec.lock().unwrap();
                        let mut st = link.state.lock().unwrap();
                        let queued = st.flight.iter().filter(|f| f.0 > now_us).count();
                        if queued >= spec.queue_frames {
                            return Err(TelemetryError::Io("side tx busy"));
                        }
                        let ser = (bytes.len() as u64 * 1_000_000).div_ceil(spec.rate_bps.max(1));
                        let depart = st.free_at_us.max(now_us) + ser;
                        st.free_at_us = depart;
                        st.sent += 1;
                        if let Ok(info) = crate::wire_format::peek_frame_info(bytes)
                            && info.envelope.ty == data_ty
                            && let Ok(pkt) = crate::wire_format::unpack_packet(bytes)
                        {
                            let seq = u64::from_le_bytes(pkt.payload()[..8].try_into().unwrap());
                            st.data_frames.push((now_us / 1_000, seq));
                        }
                        let lost = !st.up
                            || (st.loss_permille != 0 && loss_draw(st.sent) < st.loss_permille);
                        if !lost {
                            st.flight
                                .push((depart, depart + spec.latency_us, bytes.to_vec()));
                        } else {
                            // Occupies the wire, never arrives.
                            st.flight.push((depart, u64::MAX, Vec::new()));
                        }
                        Ok(())
                    },
                    opts,
                );
            }
        }
        Self {
            now,
            nodes,
            sides,
            links,
            data_ty,
            urgent_ty,
            reverse_ty: schema.reverse,
            ep,
            reverse_ep: schema.reverse_ep,
            got,
            published: Vec::new(),
            seq: 0,
            reverse_every_ms: 50,
        }
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    pub(crate) fn set_up(&self, path: usize, up: bool) {
        for links in &self.links {
            links[path].state.lock().unwrap().up = up;
        }
    }

    /// Both directions of `path` lose `permille` of their frames while up.
    #[cfg(feature = "fec")]
    pub(crate) fn set_loss(&self, path: usize, permille: u64) {
        for links in &self.links {
            links[path].state.lock().unwrap().loss_permille = permille;
        }
    }

    pub(crate) fn publish(&mut self, ty: DataType) -> u64 {
        self.seq += 1;
        let len = if ty == self.urgent_ty { 8 } else { 40 };
        let mut payload = vec![0u8; len];
        payload[..8].copy_from_slice(&self.seq.to_le_bytes());
        let pkt = Packet::new(
            ty,
            &[self.ep],
            "MP_A",
            self.now_ms(),
            Arc::<[u8]>::from(payload),
        )
        .unwrap();
        self.published.push((ty, self.seq, self.now_ms()));
        let _ = self.nodes[0].tx_queue(pkt);
        self.seq
    }

    /// Node 1 publishes one downlink frame toward node 0.
    pub(crate) fn publish_reverse(&self) {
        let pkt = Packet::new(
            self.reverse_ty,
            &[self.reverse_ep],
            "MP_B",
            self.now_ms(),
            Arc::<[u8]>::from(vec![0u8; 40]),
        )
        .unwrap();
        let _ = self.nodes[1].tx_queue(pkt);
    }

    /// One millisecond: service both routers, then deliver due frames.
    pub(crate) fn step(&mut self) {
        if self.reverse_every_ms != 0 && self.now_ms().is_multiple_of(self.reverse_every_ms) {
            self.publish_reverse();
        }
        for node in &self.nodes {
            let _ = node.periodic(0);
        }
        let now_us = self.now_ms() * 1_000;
        for node in 0..2 {
            for path in 0..2 {
                let due: Vec<Vec<u8>> = {
                    let mut st = self.links[node][path].state.lock().unwrap();
                    let mut due = Vec::new();
                    st.flight.retain(|f| {
                        if f.1 <= now_us {
                            due.push(f.2.clone());
                            false
                        } else {
                            f.1 != u64::MAX || f.0 > now_us
                        }
                    });
                    due
                };
                let peer = 1 - node;
                for bytes in due {
                    let _ = self.nodes[peer].rx_packed_from_side(&bytes, self.sides[peer][path]);
                }
            }
        }
        for node in &self.nodes {
            let _ = node.periodic(0);
        }
        self.now.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn run_ms(&mut self, ms: u64) {
        for _ in 0..ms {
            self.step();
        }
    }

    /// The application declares both links' rate and latency.
    pub(crate) fn declare_links(&self) {
        for node in 0..2 {
            for path in 0..2 {
                let spec = *self.links[node][path].spec.lock().unwrap();
                self.nodes[node]
                    .set_side_link_estimate(
                        self.sides[node][path],
                        spec.rate_bps,
                        spec.latency_us as u32,
                    )
                    .unwrap();
            }
        }
    }

    /// Lets discovery learn both paths, then clears the counters.
    pub(crate) fn warm_up(&mut self) {
        self.warm_up_for(15_000);
    }

    /// `warm_up` with a shorter settling time.
    pub(crate) fn warm_up_for(&mut self, ms: u64) {
        self.run_ms(ms);
        for links in &self.links {
            for link in links {
                link.state.lock().unwrap().data_frames.clear();
            }
        }
        self.got.lock().unwrap().clear();
        self.published.clear();
    }

    /// Data frames node 0 handed to each path since warm-up, by seq.
    pub(crate) fn path_frames(&self, path: usize) -> Vec<(u64, u64)> {
        self.links[0][path]
            .state
            .lock()
            .unwrap()
            .data_frames
            .clone()
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Metrics {
    pub published: usize,
    pub delivered: usize,
    pub fast_frames: usize,
    pub slow_frames: usize,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub max_ms: u64,
    /// Mean / max time an in-order consumer holds a frame for an earlier one.
    pub hol_mean_ms: f64,
    pub hol_max_ms: u64,
    pub out_of_order: usize,
    /// Longest gap between consecutive deliveries (failover).
    pub max_gap_ms: u64,
    pub throughput_bps: u64,
    /// Deliveries of a frame already delivered.
    pub duplicates: usize,
}

pub(crate) fn metrics(sim: &Sim, ty: DataType, since_ms: u64) -> Metrics {
    let published: Vec<_> = sim
        .published
        .iter()
        .filter(|p| p.0 == ty && p.2 >= since_ms)
        .collect();
    let got = sim.got.lock().unwrap().clone();
    let mut first: std::collections::BTreeMap<u64, u64> = Default::default();
    let mut arrival_order = Vec::new();
    let mut duplicates = 0;
    for (t, seq, at) in got.iter() {
        if *t != ty {
            continue;
        }
        if first.contains_key(seq) {
            duplicates += 1;
        } else {
            first.insert(*seq, *at);
            arrival_order.push(*seq);
        }
    }
    let mut lat = Vec::new();
    let mut hol = Vec::new();
    let mut release = 0u64;
    let mut last_delivery: Option<u64> = None;
    let mut max_gap = 0;
    let mut bytes = 0u64;
    let (mut t0, mut t1) = (u64::MAX, 0);
    for (_, seq, at) in &published {
        let Some(&got_at) = first.get(seq) else {
            continue;
        };
        lat.push(got_at - at);
        release = release.max(got_at);
        hol.push(release - got_at);
        bytes += 40;
        t0 = t0.min(*at);
        t1 = t1.max(got_at);
    }
    let mut deliveries: Vec<u64> = published
        .iter()
        .filter_map(|p| first.get(&p.1).copied())
        .collect();
    deliveries.sort_unstable();
    for d in deliveries {
        if let Some(prev) = last_delivery {
            max_gap = max_gap.max(d - prev);
        }
        last_delivery = Some(d);
    }
    let mut ooo = 0;
    for w in arrival_order.windows(2) {
        if w[1] < w[0] {
            ooo += 1;
        }
    }
    let seqs: std::collections::BTreeSet<u64> = published.iter().map(|p| p.1).collect();
    let count = |path| {
        sim.path_frames(path)
            .iter()
            .filter(|(_, s)| seqs.contains(s))
            .count()
    };
    lat.sort_unstable();
    let pct = |p: usize| {
        lat.get((lat.len().saturating_sub(1)) * p / 100)
            .copied()
            .unwrap_or(0)
    };
    Metrics {
        published: published.len(),
        delivered: lat.len(),
        fast_frames: count(0),
        slow_frames: count(1),
        p50_ms: pct(50),
        p95_ms: pct(95),
        max_ms: lat.last().copied().unwrap_or(0),
        hol_mean_ms: if hol.is_empty() {
            0.0
        } else {
            hol.iter().sum::<u64>() as f64 / hol.len() as f64
        },
        hol_max_ms: hol.iter().copied().max().unwrap_or(0),
        out_of_order: ooo,
        max_gap_ms: max_gap,
        throughput_bps: if t1 > t0 { bytes * 1000 / (t1 - t0) } else { 0 },
        duplicates,
    }
}

fn report(name: &str, m: &Metrics) {
    println!(
        "MPSIM {name:<28} pub {:>4} got {:>4} fast {:>4} slow {:>4} | lat p50 {:>5} p95 {:>5} max {:>5} ms | hol mean {:>7.1} max {:>5} ms ooo {:>3} | gap {:>5} ms | {:>6} B/s | dup {:>3}",
        m.published,
        m.delivered,
        m.fast_frames,
        m.slow_frames,
        m.p50_ms,
        m.p95_ms,
        m.max_ms,
        m.hol_mean_ms,
        m.hol_max_ms,
        m.out_of_order,
        m.max_gap_ms,
        m.throughput_bps,
        m.duplicates
    );
}

/// Light periodic stream: 20 Hz, well under either link's capacity.
pub(crate) fn scenario_light(mode: crate::ReliableMode, tag: &str, declare: bool) -> Metrics {
    let mut sim = Sim::new(tag, mode, FAST, SLOW);
    if declare {
        sim.declare_links();
    }
    sim.warm_up();
    let start = sim.now_ms();
    for i in 0..4_000u64 {
        if i % 50 == 0 {
            sim.publish(sim.data_ty);
        }
        sim.step();
    }
    sim.run_ms(3_000);
    metrics(&sim, sim.data_ty, start)
}

/// Bursts of four frames every 100 ms (the four-packet dispatch example).
pub(crate) fn scenario_burst4(mode: crate::ReliableMode, tag: &str, declare: bool) -> Metrics {
    let mut sim = Sim::new(tag, mode, FAST, SLOW);
    if declare {
        sim.declare_links();
    }
    sim.warm_up();
    let start = sim.now_ms();
    for i in 0..4_000u64 {
        if i % 100 == 0 {
            for _ in 0..4 {
                sim.publish(sim.data_ty);
            }
        }
        sim.step();
    }
    sim.run_ms(3_000);
    metrics(&sim, sim.data_ty, start)
}

/// Offered load above the fast link alone but within both: two ~56-byte
/// frames every 9 ms (about 12.4 kB/s against 11.5 + 2.4 kB/s).
pub(crate) fn scenario_saturate(mode: crate::ReliableMode, tag: &str, declare: bool) -> Metrics {
    let mut sim = Sim::new(tag, mode, FAST, SLOW);
    if declare {
        sim.declare_links();
    }
    sim.warm_up();
    let start = sim.now_ms();
    // Reliable modes saturate for less time: retransmit storms make the
    // baseline's run very long.
    let publish_ms = if mode == crate::ReliableMode::None {
        4_000
    } else {
        1_500
    };
    for i in 0..publish_ms {
        if i % 9 == 0 {
            sim.publish(sim.data_ty);
            sim.publish(sim.data_ty);
        }
        sim.step();
    }
    sim.run_ms(5_000);
    metrics(&sim, sim.data_ty, start)
}

/// 20 Hz stream; the fast path goes dark at 2 s for 3 s, then returns.
pub(crate) fn scenario_failover(
    mode: crate::ReliableMode,
    tag: &str,
    declare: bool,
) -> (Metrics, Metrics) {
    let mut sim = Sim::new(tag, mode, FAST, SLOW);
    if declare {
        sim.declare_links();
    }
    sim.warm_up();
    let start = sim.now_ms();
    for i in 0..9_000u64 {
        if i == 2_000 {
            sim.set_up(0, false);
        }
        if i == 5_000 {
            sim.set_up(0, true);
        }
        if i % 50 == 0 {
            sim.publish(sim.data_ty);
        }
        sim.step();
    }
    sim.run_ms(5_000);
    let all = metrics(&sim, sim.data_ty, start);
    let after = metrics(&sim, sim.data_ty, start + 6_000);
    (all, after)
}

/// Urgent commands during a saturating bulk stream.
pub(crate) fn scenario_urgent(tag: &str, declare: bool) -> Metrics {
    let mut sim = Sim::new(tag, crate::ReliableMode::None, FAST, SLOW);
    if declare {
        sim.declare_links();
    }
    sim.warm_up();
    let start = sim.now_ms();
    for i in 0..4_000u64 {
        if i % 4 == 0 {
            sim.publish(sim.data_ty);
        }
        if i % 500 == 250 {
            sim.publish(sim.urgent_ty);
        }
        sim.step();
    }
    sim.run_ms(3_000);
    let mut m = metrics(&sim, sim.urgent_ty, start);
    // Urgent frames counted per path from the raw link logs is not tracked;
    // report deliveries only.
    m.fast_frames = 0;
    m.slow_frames = 0;
    m
}

/// Urgent commands while an Ordered stream bursts and the fast path dies
/// (2 s) and returns (5 s): `(urgent, ordered stream)` metrics.
pub(crate) fn scenario_urgent_ordered_failover(tag: &str, declare: bool) -> (Metrics, Metrics) {
    let mut sim = Sim::new(tag, crate::ReliableMode::Ordered, FAST, SLOW);
    if declare {
        sim.declare_links();
    }
    sim.warm_up();
    run_urgent_failover(&mut sim, 4, 100)
}

/// Urgent commands while a `mode` stream sends `burst` frames every
/// `every_ms` and the fast path dies (2 s) and returns (5 s):
/// `(urgent, stream)` metrics. `fec`: keep the sides' default packet FEC
/// (`FecParams::AUTO`); otherwise both paths run without it.
pub(crate) fn scenario_urgent_stream_failover(
    mode: crate::ReliableMode,
    tag: &str,
    declare: bool,
    burst: usize,
    every_ms: u64,
    fec: bool,
) -> (Metrics, Metrics) {
    let mut sim = Sim::new_with_fec(tag, mode, FAST, SLOW, fec);
    if declare {
        sim.declare_links();
    }
    sim.warm_up();
    run_urgent_failover(&mut sim, burst, every_ms)
}

/// The urgent-under-failover load on a prepared, warmed-up `sim`: `burst`
/// stream frames every `every_ms`.
fn run_urgent_failover(sim: &mut Sim, burst: usize, every_ms: u64) -> (Metrics, Metrics) {
    let start = sim.now_ms();
    for i in 0..9_000u64 {
        if i == 2_000 {
            sim.set_up(0, false);
        }
        if i == 5_000 {
            sim.set_up(0, true);
        }
        if i % every_ms == 0 {
            for _ in 0..burst {
                sim.publish(sim.data_ty);
            }
        }
        if i % 250 == 125 {
            sim.publish(sim.urgent_ty);
        }
        sim.step();
    }
    sim.run_ms(5_000);
    let mut urgent = metrics(sim, sim.urgent_ty, start);
    urgent.fast_frames = 0;
    urgent.slow_frames = 0;
    (urgent, metrics(sim, sim.data_ty, start))
}

/// Packet FEC on the radio of both nodes while the radio loses `loss_permille`
/// of its frames, under the urgent-under-failover load with a `mode` stream
/// (declared links): `(urgent, stream, receiver's radio FEC stats)`.
#[cfg(feature = "fec")]
pub(crate) fn scenario_fec_lossy_radio_failover(
    mode: crate::ReliableMode,
    tag: &str,
    loss_permille: u64,
    burst: usize,
    every_ms: u64,
) -> (Metrics, Metrics, crate::fec::FecStats) {
    let mut sim = Sim::new(tag, mode, FAST, SLOW);
    sim.declare_links();
    for node in 0..2 {
        sim.nodes[node]
            .set_side_fec(sim.sides[node][1], crate::fec::FecParams::RADIO)
            .unwrap();
    }
    sim.set_loss(1, loss_permille);
    sim.warm_up();
    let (urgent, stream) = run_urgent_failover(&mut sim, burst, every_ms);
    let stats = sim.nodes[1].fec_side_stats(sim.sides[1][1]).unwrap();
    (urgent, stream, stats)
}

fn run_case(scenario: &str, mode: crate::ReliableMode, declare: bool) {
    let d = if declare { "decl" } else { "learn" };
    let label = match mode {
        crate::ReliableMode::None => "be",
        crate::ReliableMode::Unordered => "unord",
        crate::ReliableMode::Ordered => "ord",
    };
    let tag = format!("{}_{label}_{d}", scenario.to_uppercase());
    let name = format!("{d}/{scenario}/{label}");
    // Every class, best effort included, is delivered at most once.
    let once = |m: &Metrics| assert_eq!(m.duplicates, 0, "{name} {m:?}");
    match scenario {
        "light" => {
            let m = scenario_light(mode, &tag, declare);
            report(&name, &m);
            once(&m);
        }
        "burst4" => {
            let m = scenario_burst4(mode, &tag, declare);
            report(&name, &m);
            once(&m);
        }
        "saturate" => {
            let m = scenario_saturate(mode, &tag, declare);
            report(&name, &m);
            once(&m);
        }
        "failover" => {
            let (all, after) = scenario_failover(mode, &tag, declare);
            report(&name, &all);
            report(&format!("{d}/failover-recovered/{label}"), &after);
            once(&all);
        }
        "urgent" => {
            let m = scenario_urgent(&tag, declare);
            report(&format!("{d}/urgent-under-load"), &m);
            once(&m);
        }
        "urgent-ord-failover" => {
            let (urgent, stream) = scenario_urgent_ordered_failover(&tag, declare);
            report(&format!("{d}/urgent-ord-failover"), &urgent);
            report(&format!("{d}/urgent-ord-failover/stream"), &stream);
        }
        _ => unreachable!(),
    }
}

/// Runs `case` in a fresh test process: discovery carries the whole
/// process-global schema, so cases sharing a process would each warm up
/// with a larger catalog than the last.
/// Set (in an `isolated` child) to seal every frame end to end.
static SIM_CRYPTO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn sim_e2e_mode() -> crate::router::RouterE2eEncryptionMode {
    if SIM_CRYPTO.load(Ordering::SeqCst) {
        crate::router::RouterE2eEncryptionMode::ForceAll
    } else {
        crate::router::RouterConfig::default_e2e_encryption_mode()
    }
}

fn isolated(name: &str, case: impl FnOnce()) {
    const CHILD: &str = "SEDSNET_MULTIPATH_SIM_CHILD";
    if std::env::var_os(CHILD).is_some() {
        case();
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("tests::multipath_sim::{name}"),
            "--include-ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if let Some(at) = line.find("MPSIM") {
            println!("{}", &line[at..]);
        }
    }
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The before/after table: `cargo test --lib multipath_sim::report --
/// --ignored --nocapture --test-threads 8`.
macro_rules! report_cases {
    ($($name:ident: $scenario:literal, $mode:ident, $declare:literal;)*) => {
        mod report {
            $(
                #[test]
                #[ignore = "simulation report; run explicitly"]
                fn $name() {
                    super::isolated(concat!("report::", stringify!($name)), || {
                        super::run_case($scenario, crate::ReliableMode::$mode, $declare)
                    });
                }
            )*
        }
    };
}

report_cases! {
    learn_light_be: "light", None, false;
    learn_burst4_be: "burst4", None, false;
    learn_saturate_be: "saturate", None, false;
    learn_failover_be: "failover", None, false;
    learn_light_unord: "light", Unordered, false;
    learn_burst4_unord: "burst4", Unordered, false;
    learn_saturate_unord: "saturate", Unordered, false;
    learn_failover_unord: "failover", Unordered, false;
    learn_light_ord: "light", Ordered, false;
    learn_burst4_ord: "burst4", Ordered, false;
    learn_saturate_ord: "saturate", Ordered, false;
    learn_failover_ord: "failover", Ordered, false;
    learn_urgent: "urgent", None, false;
    learn_urgent_ord_failover: "urgent-ord-failover", Ordered, false;
    decl_light_be: "light", None, true;
    decl_burst4_be: "burst4", None, true;
    decl_saturate_be: "saturate", None, true;
    decl_failover_be: "failover", None, true;
    decl_light_unord: "light", Unordered, true;
    decl_burst4_unord: "burst4", Unordered, true;
    decl_saturate_unord: "saturate", Unordered, true;
    decl_failover_unord: "failover", Unordered, true;
    decl_light_ord: "light", Ordered, true;
    decl_burst4_ord: "burst4", Ordered, true;
    decl_saturate_ord: "saturate", Ordered, true;
    decl_failover_ord: "failover", Ordered, true;
    decl_urgent: "urgent", None, true;
    decl_urgent_ord_failover: "urgent-ord-failover", Ordered, true;
}

/// Regressions over the two-path simulation, each in its own process (see
/// `isolated`).
mod regressions {
    use super::*;

    /// Ordered bursts over an umbilical and a radio: every frame arrives, in
    /// order, once, over the fast path (the stream used to pin its released
    /// frames and replays to the radio and deliver 28 of 160).
    #[test]
    fn ordered_bursts_over_two_paths_arrive_in_order_at_fast_path_latency() {
        isolated(
            "regressions::ordered_bursts_over_two_paths_arrive_in_order_at_fast_path_latency",
            || {
                for declare in [false, true] {
                    let tag = format!("REG_ORD_BURST_{declare}");
                    let m = scenario_burst4(crate::ReliableMode::Ordered, &tag, declare);
                    assert_eq!(m.delivered, m.published, "{m:?}");
                    assert_eq!((m.out_of_order, m.duplicates), (0, 0), "{m:?}");
                    assert!(m.p95_ms <= 100, "{m:?}");
                    assert_eq!(m.slow_frames, 0, "{m:?}");
                }
            },
        );
    }

    /// The fast path dies for 3 s under an Ordered stream (declared links):
    /// nothing is lost (the stream used to exhaust its retries on the dead
    /// path and drop its queued tail), nothing is reordered, and nothing is
    /// delivered twice (a frame addressed to the receiver used to be
    /// forwarded back over the other path and return after the duplicate
    /// filter forgot it).
    #[test]
    fn ordered_failover_delivers_everything_once_in_order() {
        isolated(
            "regressions::ordered_failover_delivers_everything_once_in_order",
            || {
                let (all, after) =
                    scenario_failover(crate::ReliableMode::Ordered, "REG_ORD_FAIL", true);
                assert_eq!(all.delivered, all.published, "{all:?}");
                assert_eq!((all.out_of_order, all.duplicates), (0, 0), "{all:?}");
                // Back on the fast path once it has drained the backlog.
                assert!(after.p50_ms <= 20, "{after:?}");
            },
        );
    }

    /// Unordered failover with declared links: the radio is not saturated by
    /// copies of every frame or by stale backlog, so the stream recovers fast
    /// (p95 used to be 3.4 s with an 816 ms mean head-of-line stall).
    #[test]
    fn unordered_failover_with_declared_links_recovers_quickly() {
        isolated(
            "regressions::unordered_failover_with_declared_links_recovers_quickly",
            || {
                let (all, _) =
                    scenario_failover(crate::ReliableMode::Unordered, "REG_UNORD_FAIL", true);
                assert_eq!(all.delivered, all.published, "{all:?}");
                assert!(all.p95_ms <= 2_000, "{all:?}");
                assert!(all.hol_mean_ms <= 200.0, "{all:?}");
            },
        );
    }

    /// Fast streams failing over between two paths deliver every frame once:
    /// late copies (end-to-end replays, hop retransmits, the second path's
    /// copy) are recognised by their origin however many frames later they
    /// arrive. Unordered 4-frame bursts at 10 Hz used to see 25 duplicates
    /// (the receiver's 32-entry recently-seen window had forgotten them).
    /// Urgent commands (best effort) all arrive; with declared links every
    /// stream frame does too. With learned links delivery across the outage
    /// is reported, not asserted (see the 9.0.0 known limitations).
    fn fast_stream_case(
        name: &str,
        mode: crate::ReliableMode,
        burst: usize,
        every_ms: u64,
        declare: bool,
        fec: bool,
    ) {
        isolated(&format!("regressions::{name}"), || {
            let tag = format!("REG_{}", name.to_uppercase());
            let (urgent, stream) =
                scenario_urgent_stream_failover(mode, &tag, declare, burst, every_ms, fec);
            report(&format!("fast/{name}/urgent"), &urgent);
            report(&format!("fast/{name}/stream"), &stream);
            assert_eq!(stream.duplicates, 0, "{name} {stream:?}");
            assert_eq!(urgent.delivered, urgent.published, "{name} {urgent:?}");
            // Urgent commands here are best effort: they carry an origin
            // too (SEDSnet 10), so every multipath copy is recognised.
            assert_eq!(urgent.duplicates, 0, "{name} {urgent:?}");
            if declare {
                assert_eq!(stream.delivered, stream.published, "{name} {stream:?}");
            }
        });
    }

    macro_rules! fast_stream_cases {
        ($($name:ident: $mode:ident, $burst:literal, $every:literal, $declare:literal, $fec:literal;)*) => {
            $(
                #[test]
                fn $name() {
                    fast_stream_case(
                        stringify!($name),
                        crate::ReliableMode::$mode,
                        $burst,
                        $every,
                        $declare,
                        $fec,
                    );
                }
            )*
        };
    }

    fast_stream_cases! {
        fast_unordered_bursts_declared_once: Unordered, 4, 100, true, false;
        fast_unordered_bursts_learned_once: Unordered, 4, 100, false, false;
        fast_unordered_40hz_declared_once: Unordered, 1, 25, true, false;
        fast_unordered_40hz_learned_once: Unordered, 1, 25, false, false;
        fast_ordered_bursts_declared_once: Ordered, 4, 100, true, false;
        // The sides' default packet FEC (`FecParams::AUTO`) on both paths.
        fast_unordered_bursts_learned_default_fec_once: Unordered, 4, 100, false, true;
    }

    /// The failover cases with every frame sealed end to end: the same
    /// delivery, and no seal nonce is used under two associated data.
    #[test]
    fn crypto_on_ordered_failover_delivers_everything_once_in_order() {
        isolated(
            "regressions::crypto_on_ordered_failover_delivers_everything_once_in_order",
            || {
                let _guard = crate::tests::e2e_transit_crypto::recorder_guard();
                SIM_CRYPTO.store(true, Ordering::SeqCst);
                let (all, _) =
                    scenario_failover(crate::ReliableMode::Ordered, "REG_CRYPTO_ORD", true);
                assert_eq!(all.delivered, all.published, "{all:?}");
                assert_eq!((all.out_of_order, all.duplicates), (0, 0), "{all:?}");
                assert!(!crate::tests::e2e_transit_crypto::seals().is_empty());
                crate::tests::e2e_transit_crypto::assert_no_nonce_reuse("ordered failover");
            },
        );
    }

    #[test]
    fn crypto_on_fast_unordered_stream_with_default_fec_once() {
        isolated(
            "regressions::crypto_on_fast_unordered_stream_with_default_fec_once",
            || {
                let _guard = crate::tests::e2e_transit_crypto::recorder_guard();
                SIM_CRYPTO.store(true, Ordering::SeqCst);
                let (urgent, stream) = scenario_urgent_stream_failover(
                    crate::ReliableMode::Unordered,
                    "REG_CRYPTO_FAST",
                    true,
                    4,
                    100,
                    true,
                );
                assert_eq!(urgent.delivered, urgent.published, "{urgent:?}");
                assert_eq!(stream.delivered, stream.published, "{stream:?}");
                assert_eq!((urgent.duplicates, stream.duplicates), (0, 0));
                crate::tests::e2e_transit_crypto::assert_no_nonce_reuse("fast stream");
            },
        );
    }

    /// Urgent commands keep the lowest latency while an Ordered stream bursts
    /// and the fast path fails and returns (declared links).
    #[test]
    fn urgent_frames_stay_fast_under_ordered_failover_load() {
        isolated(
            "regressions::urgent_frames_stay_fast_under_ordered_failover_load",
            || {
                let (urgent, stream) = scenario_urgent_ordered_failover("REG_URGENT_ORD", true);
                assert_eq!(urgent.delivered, urgent.published, "{urgent:?}");
                // Radio: 60 ms propagation plus one frame of serialization and
                // a little driver backlog; the umbilical: a few ms.
                assert!(urgent.max_ms <= 150, "{urgent:?}");
                assert!(urgent.p50_ms <= 20, "{urgent:?}");
                assert_eq!(stream.delivered, stream.published, "{stream:?}");
                assert_eq!((stream.out_of_order, stream.duplicates), (0, 0));
            },
        );
    }
}

/// Packet FEC and multipath scheduling together: both nodes protect their
/// radio side (`FecParams::RADIO`), the radio loses 10 % of its frames, and the
/// umbilical dies for 3 s under an Ordered or Unordered stream plus urgent
/// commands. Every stream frame arrives once (Ordered: in order), the
/// receiver rebuilds lost radio frames from repairs, and urgent frames keep
/// the lowest latency.
#[cfg(feature = "fec")]
#[test]
fn fec_on_lossy_radio_with_multipath_failover() {
    isolated("fec_on_lossy_radio_with_multipath_failover", || {
        // 4-frame bursts every 100 ms (40 Hz) for both modes.
        for (mode, burst, every_ms) in [
            (crate::ReliableMode::Ordered, 4, 100),
            (crate::ReliableMode::Unordered, 4, 100),
        ] {
            let tag = format!("FEC_MP_{mode:?}");
            let (urgent, stream, fec) =
                scenario_fec_lossy_radio_failover(mode, &tag, 100, burst, every_ms);
            report(&format!("fec/urgent/{mode:?}"), &urgent);
            report(&format!("fec/stream/{mode:?}"), &stream);
            println!("MPSIM fec/{mode:?} receiver radio {fec:?}");
            assert_eq!(stream.delivered, stream.published, "{mode:?} {stream:?}");
            assert_eq!(stream.duplicates, 0, "{mode:?} {stream:?}");
            assert_eq!(urgent.duplicates, 0, "{mode:?} {urgent:?}");
            if mode == crate::ReliableMode::Ordered {
                assert_eq!(stream.out_of_order, 0, "{stream:?}");
            }
            assert!(fec.repair_frames_received > 0, "{mode:?} {fec:?}");
            assert!(fec.recovered_frames > 0, "{mode:?} {fec:?}");
            // Urgent frames go on every path: the umbilical while it is up,
            // the lossy radio (with its repairs) while it is down.
            // Best effort: FEC rebuilds most frames the radio loses.
            assert!(urgent.delivered * 10 >= urgent.published * 9, "{urgent:?}");
            assert!(urgent.p50_ms <= 20, "{mode:?} {urgent:?}");
            assert!(
                urgent.p50_ms <= stream.p50_ms,
                "{mode:?} {urgent:?} {stream:?}"
            );
            assert!(
                urgent.p95_ms <= stream.p95_ms,
                "{mode:?} {urgent:?} {stream:?}"
            );
        }
    });
}

/// Reliable traffic over both links teaches the sender each link's one-way
/// latency from hop ACKs and the far board's latency from its receipts.
#[test]
fn hop_acks_and_receipts_teach_link_and_board_latency() {
    let mut sim = Sim::new("ESTIMATES", crate::ReliableMode::Unordered, FAST, SLOW);
    sim.warm_up_for(4_000);
    for _ in 0..20 {
        sim.publish(sim.data_ty);
        sim.run_ms(50);
    }
    sim.run_ms(2_000);
    let fast = sim.nodes[0]
        .export_runtime_stats()
        .sides
        .into_iter()
        .find(|side| side.side_id == sim.sides[0][0])
        .unwrap()
        .adaptive;
    // The true one-way latency is 2 ms plus serialization; the estimate is
    // the windowed minimum of half the hop round trip.
    assert!(fast.latency_samples > 0, "{fast:?}");
    assert!(
        (1_000..=20_000).contains(&fast.latency_us),
        "fast link one-way estimate {fast:?}"
    );
    let paths = sim.nodes[0].export_destination_paths();
    // The only board that acknowledges anything is the receiver.
    let row = paths
        .iter()
        .find(|row| row.source == "receipt")
        .unwrap_or_else(|| panic!("no receipt-learned path to the board: {paths:?}"));
    assert!(row.samples > 0 && row.latency_us > 0, "{row:?}");
    assert_eq!(
        row.side_name,
        ["FAST", "SLOW"][usize::from(row.side_id != sim.sides[0][0])]
    );
}
