//! Scenarios shared by the hosted and the Cortex-M binary.
//!
//! Each scenario builds its routers outside the measured region and then
//! measures only the work of one router (the device under test) or one codec
//! call, the way a board would spend it. Every record carries:
//!
//! - `insns`: retired instructions in the measured regions (None when the
//!   platform has no counter);
//! - `allocs` / `bytes`: heap allocations and bytes requested in them;
//! - `peak`: heap high-water above the live heap at the scenario's start;
//! - `locks` (no_std only): router lock hook calls, an RTOS mutex each;
//! - `clock`: clock callback reads.
//!
//! The binary provides `crate::platform` with the counters and the output.
//! Nothing here depends on wall-clock time: the router clock is simulated.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::hint::black_box;
use core::sync::atomic::{AtomicU32, Ordering};

use sedsnet::config::{DataEndpoint, DataType};
use sedsnet::router::{
    Clock, EndpointHandler, Router, RouterConfig, RouterSideId, RouterSideOptions,
};
use sedsnet::timesync::{TimeSyncConfig, TimeSyncRole};
use sedsnet::{TelemetryResult, wire_format};

use crate::platform;

/// Allocation counters a platform keeps.
#[derive(Clone, Copy, Default)]
pub struct AllocStats {
    pub allocs: u64,
    pub bytes: u64,
    pub live: u64,
    pub peak: u64,
}

// ---------------------------------------------------------------------------
// Measurement
// ---------------------------------------------------------------------------

static NOW_MS: AtomicU32 = AtomicU32::new(1_000_000);
static CLOCK_READS: AtomicU32 = AtomicU32::new(0);

fn advance_ms(ms: u32) {
    NOW_MS.fetch_add(ms, Ordering::Relaxed);
}

fn now_ms() -> u64 {
    u64::from(NOW_MS.load(Ordering::Relaxed))
}

/// Instruction-paced time (overload scenario): while `PACE_PER_MS` is
/// non-zero, the clock reads `PACE_BASE_MS + executed / PACE_PER_MS`.
static PACE_PER_MS: AtomicU32 = AtomicU32::new(0);
static mut PACE_START: u64 = 0;
static mut PACE_BASE_MS: u64 = 0;

fn paced_now() -> Option<u64> {
    let per_ms = PACE_PER_MS.load(Ordering::Relaxed);
    if per_ms == 0 {
        return None;
    }
    let now = platform::instructions()?;
    unsafe { Some(PACE_BASE_MS + (now - PACE_START) / u64::from(per_ms)) }
}

fn clock() -> Box<dyn Clock + Send + Sync> {
    Box::new(|| {
        CLOCK_READS.fetch_add(1, Ordering::Relaxed);
        paced_now().unwrap_or_else(|| u64::from(NOW_MS.load(Ordering::Relaxed)))
    })
}

/// Scenario filter for profiling (`SEDSNET_PERF_ONLY` at build time).
const ONLY: Option<&str> = option_env!("SEDSNET_PERF_ONLY");

fn selected(key: &str) -> bool {
    ONLY.is_none_or(|only| only.starts_with(key) || key.starts_with(only))
}

/// Shortens long loops when building a profile (the trace is per block).
fn iterations(full: u32) -> u32 {
    if ONLY.is_some() {
        (full / 10).max(1)
    } else {
        full
    }
}

/// Boundaries of measured regions; the profiler attributes only the
/// instructions executed between them.
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn perf_region_begin() {
    // Distinct bodies, so identical-code folding keeps two addresses.
    black_box(1u32);
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn perf_region_end() {
    black_box(2u32);
}

/// Accumulates measured regions of one scenario.
pub struct Meter {
    name: &'static str,
    ops: u64,
    insns: Option<u64>,
    allocs: u64,
    bytes: u64,
    locks: u64,
    clock: u64,
    max_region: u64,
    base_live: u64,
    overhead: u64,
    /// Profile markers around regions (SEDSNET_PERF_ONLY names this scenario).
    traced: bool,
    /// Host allocation tracing (SEDSNET_PERF_TRACE_ALLOCS names it).
    trace_allocs: bool,
}

impl Meter {
    fn new(name: &'static str) -> Self {
        let overhead = calibrate();
        platform::reset_peak();
        let base_live = platform::alloc_stats().live;
        Self {
            name,
            ops: 0,
            insns: platform::instructions().map(|_| 0),
            allocs: 0,
            bytes: 0,
            locks: 0,
            clock: 0,
            max_region: 0,
            base_live,
            overhead,
            traced: ONLY.is_some_and(|only| name.starts_with(only)),
            trace_allocs: platform::trace_scenario(name),
        }
    }

    /// Measures `f`, counting it as `ops` operations.
    #[inline(never)]
    fn region<R>(&mut self, ops: u64, f: impl FnOnce() -> R) -> R {
        if self.traced {
            perf_region_begin();
        }
        if self.trace_allocs {
            platform::tracing(true);
        }
        let a0 = platform::alloc_stats();
        let l0 = platform::locks();
        let c0 = CLOCK_READS.load(Ordering::Relaxed);
        let i0 = platform::instructions();
        let r = black_box(f());
        let i1 = platform::instructions();
        let c1 = CLOCK_READS.load(Ordering::Relaxed);
        let l1 = platform::locks();
        let a1 = platform::alloc_stats();
        if self.trace_allocs {
            platform::tracing(false);
        }
        if self.traced {
            perf_region_end();
        }
        if let (Some(total), Some(i0), Some(i1)) = (self.insns.as_mut(), i0, i1) {
            let d = (i1 - i0).saturating_sub(self.overhead);
            *total += d;
            self.max_region = self.max_region.max(d);
        }
        self.ops += ops;
        self.allocs += a1.allocs - a0.allocs;
        self.bytes += a1.bytes - a0.bytes;
        self.locks += l1 - l0;
        self.clock += u64::from(c1.wrapping_sub(c0));
        r
    }

    fn finish(self) {
        self.finish_with("");
    }

    fn finish_with(self, extra: &str) {
        let stats = platform::alloc_stats();
        let peak = stats.peak.saturating_sub(self.base_live);
        let insns = match self.insns {
            Some(v) => format!("{v}"),
            None => String::from("-"),
        };
        let max = match self.insns {
            Some(_) => format!("{}", self.max_region),
            None => String::from("-"),
        };
        platform::emit(&format!(
            "PERF name={} ops={} insns={} allocs={} bytes={} peak={} locks={} clock={} max={}{}{}",
            self.name,
            self.ops,
            insns,
            self.allocs,
            self.bytes,
            peak,
            self.locks,
            self.clock,
            max,
            if extra.is_empty() { "" } else { " " },
            extra
        ));
    }
}

/// Instructions an empty region costs (subtracted from every region).
fn calibrate() -> u64 {
    let mut best = u64::MAX;
    for _ in 0..16 {
        let (Some(a), Some(b)) = (platform::instructions(), platform::instructions()) else {
            return 0;
        };
        best = best.min(b - a);
    }
    best
}

/// Reports a memory footprint (gated on `peak`; the allocations it took to
/// get there are informational).
fn emit_value(name: &'static str, bytes: u64, allocs: u64) {
    platform::emit(&format!(
        "PERF name={name} ops=1 insns=- allocs=- bytes={bytes} peak={bytes} locks=- clock=- max=- setup_allocs={allocs}"
    ));
}

// ---------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------

/// Frames one router transmitted toward another. Pushing never allocates
/// once the buffers have grown to the scenario's working size, so the
/// transmit callback costs what a board's copy into a DMA buffer costs.
pub struct Wire(UnsafeCell<WireBuf>);

struct WireBuf {
    bytes: Vec<u8>,
    frames: Vec<(u32, u32)>,
}

// The harness is single threaded.
unsafe impl Sync for Wire {}
unsafe impl Send for Wire {}

impl Wire {
    fn new() -> Arc<Self> {
        Arc::new(Self(UnsafeCell::new(WireBuf {
            bytes: Vec::with_capacity(16 * 1024),
            frames: Vec::with_capacity(256),
        })))
    }

    fn push(&self, frame: &[u8]) {
        let buf = unsafe { &mut *self.0.get() };
        let start = buf.bytes.len() as u32;
        buf.bytes.extend_from_slice(frame);
        buf.frames.push((start, frame.len() as u32));
    }

    fn len(&self) -> usize {
        unsafe { (*self.0.get()).frames.len() }
    }

    fn clear(&self) {
        let buf = unsafe { &mut *self.0.get() };
        buf.bytes.clear();
        buf.frames.clear();
    }

    /// Moves every frame into `out` (reused, no allocation once grown).
    fn take_into(&self, out: &mut Frames) {
        out.clear();
        let buf = unsafe { &mut *self.0.get() };
        out.bytes.extend_from_slice(&buf.bytes);
        out.frames.extend_from_slice(&buf.frames);
        buf.bytes.clear();
        buf.frames.clear();
    }
}

/// Harness-owned copy of frames in flight.
#[derive(Default)]
pub struct Frames {
    bytes: Vec<u8>,
    frames: Vec<(u32, u32)>,
}

impl Frames {
    fn with_capacity() -> Self {
        Self {
            bytes: Vec::with_capacity(16 * 1024),
            frames: Vec::with_capacity(256),
        }
    }
    fn clear(&mut self) {
        self.bytes.clear();
        self.frames.clear();
    }
    fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.frames
            .iter()
            .map(|&(s, l)| &self.bytes[s as usize..(s + l) as usize])
    }
    fn len(&self) -> usize {
        self.frames.len()
    }
}

fn tx_into(wire: &Arc<Wire>) -> impl Fn(&[u8]) -> TelemetryResult<()> + Send + Sync + 'static {
    let wire = wire.clone();
    move |bytes: &[u8]| {
        wire.push(bytes);
        Ok(())
    }
}

/// A board-to-board bus: 64-byte frames (CAN FD sized), compact header
/// templates, per-hop reliability, one peer on the link.
fn bus_options() -> RouterSideOptions {
    let mut opts = RouterSideOptions::default().with_small_packet_transport(64);
    opts.reliable_enabled = true;
    opts.point_to_point = true;
    opts
}

/// A serial link to a host: larger frames, compact headers, reliable.
fn serial_options() -> RouterSideOptions {
    let mut opts = RouterSideOptions::default().with_small_packet_transport(1024);
    opts.reliable_enabled = true;
    opts.point_to_point = true;
    opts
}

/// One end of a link between two routers.
struct Link {
    side: RouterSideId,
    /// Frames this end transmitted (toward the other end).
    out: Arc<Wire>,
}

/// A network of routers joined by point-to-point links.
struct Net {
    routers: Vec<Router>,
    /// (router a, end on a, router b, end on b)
    links: Vec<(usize, Link, usize, Link)>,
    scratch: Frames,
}

impl Net {
    fn new() -> Self {
        Self {
            routers: Vec::new(),
            links: Vec::new(),
            scratch: Frames::with_capacity(),
        }
    }

    fn add(&mut self, router: Router) -> usize {
        self.routers.push(router);
        self.routers.len() - 1
    }

    /// Joins routers `a` and `b`; returns the link index.
    fn link(&mut self, a: usize, b: usize, opts: RouterSideOptions, name: &str) -> usize {
        let a_out = Wire::new();
        let b_out = Wire::new();
        let a_side =
            self.routers[a].add_side_packed_with_options(name, tx_into(&a_out), opts.clone());
        let b_side = self.routers[b].add_side_packed_with_options(name, tx_into(&b_out), opts);
        self.links.push((
            a,
            Link {
                side: a_side,
                out: a_out,
            },
            b,
            Link {
                side: b_side,
                out: b_out,
            },
        ));
        self.links.len() - 1
    }

    /// Delivers frames queued toward router `to` (from every link) into its
    /// receive queue. Returns the number of frames.
    fn deliver_to(&mut self, to: usize) -> usize {
        let mut n = 0;
        for li in 0..self.links.len() {
            let (a, b) = (self.links[li].0, self.links[li].2);
            let (wire, side) = if b == to {
                (self.links[li].1.out.clone(), self.links[li].3.side)
            } else if a == to {
                (self.links[li].3.out.clone(), self.links[li].1.side)
            } else {
                continue;
            };
            if wire.len() == 0 {
                continue;
            }
            wire.take_into(&mut self.scratch);
            for frame in self.scratch.iter() {
                let _ = self.routers[to].rx_packed_queue_from_side(frame, side);
            }
            n += self.scratch.len();
        }
        n
    }

    /// Exchanges frames among all routers except `skip` until quiet.
    fn pump_except(&mut self, skip: Option<usize>) {
        for _ in 0..64 {
            let mut moved = 0;
            for r in 0..self.routers.len() {
                if Some(r) == skip {
                    continue;
                }
                moved += self.deliver_to(r);
                let _ = self.routers[r].drain_queues_with_timeout(0);
            }
            if moved == 0 {
                return;
            }
        }
    }

    fn pump(&mut self) {
        self.pump_except(None);
    }

    /// Runs discovery and time sync until routes and time are settled.
    fn converge(&mut self) {
        for _ in 0..60 {
            advance_ms(50);
            for r in &self.routers {
                let _ = r.announce_discovery();
                let _ = r.periodic(0);
            }
            self.pump();
        }
        for _ in 0..200 {
            advance_ms(10);
            for r in &self.routers {
                let _ = r.periodic(0);
            }
            self.pump();
        }
    }

    /// Heap the harness itself holds (link buffers), excluded from footprints.
    fn harness_bytes(&self) -> u64 {
        let wire = |w: &Wire| {
            let b = unsafe { &*w.0.get() };
            (b.bytes.capacity() + b.frames.capacity() * 8) as u64
        };
        let links: u64 = self
            .links
            .iter()
            .map(|(_, a, _, b)| wire(&a.out) + wire(&b.out))
            .sum();
        links
            + (self.scratch.bytes.capacity() + self.scratch.frames.capacity() * 8) as u64
            + (self.links.capacity() * core::mem::size_of::<(usize, Link, usize, Link)>()) as u64
    }

    fn clear_wires(&self) {
        for (_, a, _, b) in &self.links {
            a.out.clear();
            b.out.clear();
        }
    }
}

static DELIVERED: AtomicU32 = AtomicU32::new(0);

fn counting_handler(endpoint: &str) -> EndpointHandler {
    EndpointHandler::new_packet_handler(DataEndpoint::named(endpoint), |_pkt| {
        DELIVERED.fetch_add(1, Ordering::Relaxed);
        Ok(())
    })
}

fn timesync(role: TimeSyncRole, priority: u64) -> TimeSyncConfig {
    TimeSyncConfig {
        role,
        priority,
        ..TimeSyncConfig::default()
    }
}

/// A sensor board: stores to its SD card, time sync follower.
fn leaf_router(name: &str) -> Router {
    Router::new_with_clock(
        RouterConfig::new([counting_handler("SD_CARD")])
            .with_sender(name)
            .with_timesync(timesync(TimeSyncRole::Consumer, 100)),
        clock(),
    )
}

/// The radio/host end: consumes RADIO, time source.
fn hub_router(name: &str) -> Router {
    let router = Router::new_with_clock(
        RouterConfig::new([counting_handler("RADIO")])
            .with_sender(name)
            .with_timesync(timesync(TimeSyncRole::Source, 10)),
        clock(),
    );
    router.set_local_network_time(sedsnet::timesync::PartialNetworkTime::from_unix_ms(
        1_767_225_600_000,
    ));
    router
}

/// A forwarding node with no local endpoints.
fn relay_router(name: &str) -> Router {
    Router::new_with_clock(
        RouterConfig::new([])
            .with_sender(name)
            .with_timesync(timesync(TimeSyncRole::Consumer, 50)),
        clock(),
    )
}

const IMU: [f32; 6] = [0.1, -9.81, 0.2, 0.01, 0.02, -0.03];
const GPS: [f32; 3] = [32.99, -106.97, 1401.0];

fn imu(i: u32) -> [f32; 6] {
    let mut v = IMU;
    v[0] += i as f32;
    v
}

fn message_512(i: u32) -> String {
    let mut s = String::with_capacity(512);
    while s.len() < 500 {
        s.push_str("status ok; valve closed; pressure nominal; ");
    }
    s.push_str(&format!("{i:08}"));
    s
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

const N: u32 = 200;

/// Wire format: encode and decode a typical 6 x f32 telemetry packet, and
/// a 512-byte text packet (compressible).
fn wire_codec() {
    let ty = DataType::named("IMU_DATA");
    let eps = [DataEndpoint::named("RADIO"), DataEndpoint::named("SD_CARD")];
    let pkts: Vec<_> = (0..N)
        .map(|i| {
            sedsnet::packet::Packet::from_f32_slice(ty, &imu(i), &eps, now_ms() + u64::from(i))
                .unwrap()
        })
        .collect();
    let mut m = Meter::new("wire.pack_small");
    let frames: Vec<_> = pkts
        .iter()
        .map(|p| m.region(1, || wire_format::pack_packet(p)))
        .collect();
    m.finish();
    let mut m = Meter::new("wire.unpack_small");
    for f in &frames {
        m.region(1, || black_box(wire_format::unpack_packet(f).unwrap()));
    }
    m.finish();

    let mty = DataType::named("MESSAGE_DATA");
    let texts: Vec<_> = (0..N / 4).map(message_512).collect();
    let pkts: Vec<_> = texts
        .iter()
        .map(|t| sedsnet::packet::Packet::from_str_slice(mty, t, &eps, now_ms()).unwrap())
        .collect();
    let mut m = Meter::new("wire.pack_text512");
    let frames: Vec<_> = pkts
        .iter()
        .map(|p| m.region(1, || wire_format::pack_packet(p)))
        .collect();
    m.finish();
    let mut m = Meter::new("wire.unpack_text512");
    for f in &frames {
        m.region(1, || black_box(wire_format::unpack_packet(f).unwrap()));
    }
    m.finish();
}

/// leaf <-bus-> hub, converged.
fn leaf_and_hub() -> (Net, usize, usize) {
    let mut net = Net::new();
    let leaf = net.add(leaf_router("NODE_LEAF"));
    let hub = net.add(hub_router("NODE_HUB"));
    net.link(leaf, hub, bus_options(), "bus");
    net.converge();
    (net, leaf, hub)
}

/// A board logs a sample: local SD delivery plus transmission on the bus.
fn leaf_log() {
    let (mut net, leaf, _hub) = leaf_and_hub();
    let ty = DataType::named("IMU_DATA");
    // Warm the header templates.
    for i in 0..16 {
        advance_ms(1);
        net.routers[leaf].log(ty, &imu(i)).unwrap();
        net.pump();
    }
    let mut m = Meter::new("leaf.log_immediate");
    for i in 0..N {
        advance_ms(1);
        m.region(1, || net.routers[leaf].log(ty, &imu(i)).unwrap());
        net.pump();
    }
    m.finish();

    let mut m = Meter::new("leaf.log_queue_drain");
    for i in 0..N {
        advance_ms(1);
        m.region(1, || {
            net.routers[leaf].log_queue(ty, &imu(i)).unwrap();
            net.routers[leaf].drain_queues_with_timeout(1).unwrap();
        });
        net.pump();
    }
    m.finish();

    // A burst queued faster than it drains, then drained.
    let mut m = Meter::new("leaf.queue_burst32");
    for round in 0..8 {
        advance_ms(1);
        m.region(32, || {
            for i in 0..32 {
                net.routers[leaf]
                    .log_queue(ty, &imu(round * 32 + i))
                    .unwrap();
            }
            net.routers[leaf].drain_queues_with_timeout(0).unwrap();
        });
        net.pump();
    }
    m.finish();

    // A 512-byte text packet: compression and fragmentation over 64-byte frames.
    let mty = DataType::named("MESSAGE_DATA");
    let texts: Vec<_> = (0..N / 4).map(message_512).collect();
    let mut m = Meter::new("leaf.log_text512");
    for t in &texts {
        advance_ms(1);
        m.region(1, || net.routers[leaf].log(mty, t.as_bytes()).unwrap());
        net.pump();
    }
    m.finish();
}

// Never inlined into `run_all`: its locals would deepen every scenario's stack.
#[cfg(feature = "fec")]
#[inline(never)]
/// Packet FEC: the codec alone on 48-byte frames, and a board logging over
/// a link that sends repairs (k = 8, r = 2 split to 64-byte frames, and the
/// radio default k = 2, r = 1), compared with `leaf.log_immediate`. Only in
/// the `fec` / `fec-xor` profiles (`perf_smoke.py --mcu-features fec`).
fn fec_paths() {
    use sedsnet::fec::{FecDecoder, FecEncoder, FecParams};
    let frames: Vec<Vec<u8>> = (0..N)
        .map(|i| {
            let mut f: Vec<u8> = (0..44u32).map(|b| (i * 31 + b * 7) as u8 & 0x1F).collect();
            let crc = sedsnet::crc32::crc32(&f);
            f.extend_from_slice(&crc.to_le_bytes());
            f
        })
        .collect();
    // The XOR-only build has one repair row.
    const R: u8 = if cfg!(feature = "fec-xor") { 1 } else { 2 };
    for (name, r) in [("fec.encode48_r1", 1u8), ("fec.encode48_r2", 2u8)] {
        if r > R {
            continue;
        }
        let mut enc = FecEncoder::new(FecParams::new(8, r, 0));
        let mut m = Meter::new(name);
        for f in &frames {
            m.region(1, || {
                if enc.protect(f, 0) {
                    let _ = enc.emit_repairs(|b| {
                        black_box(b);
                        Ok::<(), ()>(())
                    });
                }
            });
        }
        m.finish();
    }
    // Receiver: keep every frame; one loss per block rebuilt from one repair.
    let mut enc = FecEncoder::new(FecParams::new(8, R, 0));
    let mut wire: Vec<(bool, Vec<u8>)> = Vec::new();
    for (i, f) in frames.iter().enumerate() {
        wire.push((i % 8 != 3, f.clone()));
        if enc.protect(f, 0) {
            let _ = enc.emit_repairs(|b| {
                wire.push((true, b.to_vec()));
                Ok::<(), ()>(())
            });
        }
    }
    let mut dec = FecDecoder::new(12);
    let mut m = Meter::new("fec.rx48_k8_one_loss");
    for (keep, f) in &wire {
        if !keep {
            continue;
        }
        m.region(1, || {
            if sedsnet::fec::is_repair(f) {
                dec.accept_repair(f, |r| {
                    black_box(r);
                });
            } else if sedsnet::fec::frame_crc_ok(f) {
                dec.accept_source(f);
            }
        });
    }
    assert!(dec.recovered() >= N / 8 - 1, "fec did not recover");
    m.finish();

    let mut net = Net::new();
    let leaf = net.add(leaf_router("NODE_LEAF"));
    let hub = net.add(hub_router("NODE_HUB"));
    net.link(
        leaf,
        hub,
        bus_options().with_fec(FecParams::new(8, R, 0)),
        "bus",
    );
    net.converge();
    let ty = DataType::named("IMU_DATA");
    for i in 0..16 {
        advance_ms(1);
        net.routers[leaf].log(ty, &imu(i)).unwrap();
        net.pump();
    }
    let mut m = Meter::new("fec.leaf_log_k8r2");
    for i in 0..N {
        advance_ms(1);
        m.region(1, || net.routers[leaf].log(ty, &imu(i)).unwrap());
        net.pump();
    }
    m.finish();

    // The radio default (k = 2, r = 1) on a serial link: one repair per two frames.
    let mut net = Net::new();
    let leaf = net.add(leaf_router("NODE_LEAF"));
    let hub = net.add(hub_router("NODE_HUB"));
    net.link(
        leaf,
        hub,
        serial_options().with_fec(FecParams::new(2, 1, 0)),
        "serial",
    );
    net.converge();
    for i in 0..16 {
        advance_ms(1);
        net.routers[leaf].log(ty, &imu(i)).unwrap();
        net.pump();
    }
    let mut m = Meter::new("fec.leaf_log_k2r1");
    for i in 0..N {
        advance_ms(1);
        m.region(1, || net.routers[leaf].log(ty, &imu(i)).unwrap());
        net.pump();
    }
    m.finish();
}

/// A board receives a sample from the hub and stores it.
fn leaf_receive() {
    let (mut net, leaf, hub) = leaf_and_hub();
    let ty = DataType::named("IMU_DATA");
    for i in 0..16 {
        advance_ms(1);
        net.routers[hub].log(ty, &imu(i)).unwrap();
        net.pump();
    }
    let before = DELIVERED.load(Ordering::Relaxed);
    let mut m = Meter::new("leaf.rx_deliver");
    for i in 0..N {
        advance_ms(1);
        net.routers[hub].log(ty, &imu(i)).unwrap();
        let _ = net.routers[hub].drain_queues_with_timeout(0);
        m.region(1, || {
            net.deliver_to(leaf);
            net.routers[leaf].drain_queues_with_timeout(1).unwrap();
        });
        net.pump();
    }
    // Each sample reaches the hub's RADIO handler and the leaf's SD handler.
    assert!(
        DELIVERED.load(Ordering::Relaxed) - before >= 2 * N,
        "samples not delivered"
    );
    m.finish();
}

/// leaf <-bus-> relay <-serial-> hub: the relay forwards.
fn relay_forward() {
    let mut net = Net::new();
    let leaf = net.add(leaf_router("NODE_LEAF2"));
    let relay = net.add(relay_router("NODE_RELAY"));
    let hub = net.add(hub_router("NODE_HUB2"));
    net.link(leaf, relay, bus_options(), "bus");
    net.link(relay, hub, serial_options(), "serial");
    net.converge();
    for (label, ty, count) in [
        ("relay.forward_small", DataType::named("IMU_DATA"), N),
        ("relay.forward_reliable", DataType::named("GPS_DATA"), N),
    ] {
        for i in 0..16 {
            advance_ms(1);
            if ty == DataType::named("GPS_DATA") {
                net.routers[leaf].log(ty, &GPS).unwrap();
            } else {
                net.routers[leaf].log(ty, &imu(i)).unwrap();
            }
            net.pump();
        }
        let mut m = Meter::new(label);
        for i in 0..count {
            advance_ms(1);
            if ty == DataType::named("GPS_DATA") {
                let mut v = GPS;
                v[2] += i as f32;
                net.routers[leaf].log(ty, &v).unwrap();
            } else {
                net.routers[leaf].log(ty, &imu(i)).unwrap();
            }
            // The relay's work on the way out ...
            m.region(1, || {
                net.deliver_to(relay);
                net.routers[relay].drain_queues_with_timeout(1).unwrap();
            });
            // ... and on the way back (ACKs), counted to the same packet.
            net.deliver_to(hub);
            let _ = net.routers[hub].drain_queues_with_timeout(0);
            net.deliver_to(leaf);
            let _ = net.routers[leaf].drain_queues_with_timeout(0);
            m.region(0, || {
                net.deliver_to(relay);
                net.routers[relay].drain_queues_with_timeout(1).unwrap();
            });
            net.pump();
        }
        m.finish();
    }
}

/// Reliable delivery over the bus: send, then process the peer's ACK.
fn reliable_ack() {
    let (mut net, leaf, hub) = leaf_and_hub();
    let ty = DataType::named("GPS_DATA");
    for _ in 0..16 {
        advance_ms(1);
        net.routers[leaf].log(ty, &GPS).unwrap();
        net.pump();
    }
    let mut m = Meter::new("reliable.send_and_ack");
    for i in 0..N {
        advance_ms(1);
        let mut v = GPS;
        v[2] += i as f32;
        m.region(1, || {
            net.routers[leaf].log(ty, &v).unwrap();
            net.routers[leaf].drain_queues_with_timeout(1).unwrap();
        });
        net.deliver_to(hub);
        let _ = net.routers[hub].drain_queues_with_timeout(0);
        m.region(0, || {
            net.deliver_to(leaf);
            net.routers[leaf].drain_queues_with_timeout(1).unwrap();
        });
        net.pump();
    }
    m.finish();
}

/// Discovery beacons: building and sending one, receiving a peer's.
fn discovery_beacons() {
    let (mut net, leaf, hub) = leaf_and_hub();
    let mut m = Meter::new("discovery.announce_tx");
    for _ in 0..32 {
        advance_ms(100);
        m.region(1, || {
            net.routers[leaf].announce_discovery().unwrap();
            net.routers[leaf].drain_queues_with_timeout(0).unwrap();
        });
        net.pump();
    }
    m.finish();
    let mut m = Meter::new("discovery.announce_rx");
    for _ in 0..32 {
        advance_ms(100);
        net.routers[hub].announce_discovery().unwrap();
        let _ = net.routers[hub].drain_queues_with_timeout(0);
        m.region(1, || {
            net.deliver_to(leaf);
            net.routers[leaf].drain_queues_with_timeout(0).unwrap();
        });
        net.pump();
    }
    m.finish();
}

/// Time sync: the timestamp read every logged packet takes, on a follower.
fn timesync_reads() {
    let (net, leaf, _hub) = leaf_and_hub();
    let mut m = Meter::new("timesync.network_time_ms");
    for _ in 0..N {
        advance_ms(1);
        m.region(1, || black_box(net.routers[leaf].network_time_ms()));
    }
    m.finish();
}

/// Saturated queue admission: a small queue budget, packets logged faster
/// than they are drained, so every admission must select a victim.
fn saturated_admission() {
    let mut net = Net::new();
    let leaf = net.add(Router::new_with_clock(
        RouterConfig::new([counting_handler("SD_CARD")])
            .with_sender("NODE_SAT")
            .with_memory_config(sedsnet::config::RuntimeMemoryConfig {
                max_queue_budget: 4 * 1024,
                ..Default::default()
            })
            .unwrap(),
        clock(),
    ));
    let hub = net.add(hub_router("NODE_HUB3"));
    net.link(leaf, hub, bus_options(), "bus");
    net.converge();
    let ty = DataType::named("IMU_DATA");
    let bty = DataType::named("BATTERY_STATUS");
    for i in 0..256 {
        let _ = net.routers[leaf].log_queue(ty, &imu(i));
    }
    let mut m = Meter::new("queue.saturated_admission");
    for i in 0..N {
        advance_ms(1);
        m.region(1, || {
            let _ = net.routers[leaf].log_queue(ty, &imu(i));
            let _ = net.routers[leaf].log_queue(bty, &[12.0f32, 1.5]);
        });
    }
    m.finish();
    net.clear_wires();
}

/// A relay whose receive queue filled while it was busy: a 16 KiB queue
/// budget saturated by a burst, then drained. Reports instructions per
/// forwarded frame (admission of the burst is not counted).
fn relay_backlog() {
    let mut net = Net::new();
    let leaf = net.add(leaf_router("NODE_LEAF5"));
    let relay = net.add(Router::new_with_clock(
        RouterConfig::new([])
            .with_sender("NODE_RELAY5")
            .with_timesync(timesync(TimeSyncRole::Consumer, 50))
            .with_memory_config(sedsnet::config::RuntimeMemoryConfig {
                max_queue_budget: 16 * 1024,
                ..Default::default()
            })
            .unwrap(),
        clock(),
    ));
    let hub = net.add(hub_router("NODE_HUB5"));
    net.link(leaf, relay, bus_options(), "bus");
    let serial = net.link(relay, hub, serial_options(), "serial");
    net.converge();
    let ty = DataType::named("IMU_DATA");
    for i in 0..16 {
        advance_ms(1);
        net.routers[leaf].log(ty, &imu(i)).unwrap();
        net.pump();
    }
    let mut m = Meter::new("relay.backlog_drain");
    for round in 0..4u32 {
        // The burst arrives while the relay is busy elsewhere.
        for i in 0..400 {
            net.routers[leaf].log(ty, &imu(round * 400 + i)).unwrap();
        }
        net.deliver_to(relay);
        let out = net.links[serial].1.out.clone();
        out.clear();
        advance_ms(1);
        m.region(0, || {
            net.routers[relay].drain_queues_with_timeout(0).unwrap()
        });
        m.ops += out.len() as u64;
        net.clear_wires();
        net.pump();
    }
    m.finish();
}

/// Sustained overload: the relay may execute 100k instructions per
/// millisecond (its clock advances with the instructions it executes) and
/// is offered frames faster than it can forward them. Each pass admits the
/// frames that arrived by now, then services the queues for at most 1 ms.
/// Needs an instruction counter. Informational (not gated): the forwarded
/// rate is a dynamic outcome that small, unrelated changes can move a lot.
fn relay_overload() {
    if platform::instructions().is_none() {
        return;
    }
    const PER_MS: u32 = 100_000;
    const OFFERED_PER_S: u64 = 8_000;
    let mut net = Net::new();
    let leaf = net.add(leaf_router("NODE_LEAF6"));
    let relay = net.add(Router::new_with_clock(
        RouterConfig::new([])
            .with_sender("NODE_RELAY6")
            .with_timesync(timesync(TimeSyncRole::Consumer, 50))
            .with_memory_config(sedsnet::config::RuntimeMemoryConfig {
                max_queue_budget: 16 * 1024,
                ..Default::default()
            })
            .unwrap(),
        clock(),
    ));
    let hub = net.add(hub_router("NODE_HUB6"));
    let bus = net.link(leaf, relay, bus_options(), "bus");
    let serial = net.link(relay, hub, serial_options(), "serial");
    net.converge();
    let ty = DataType::named("IMU_DATA");
    for i in 0..16 {
        advance_ms(1);
        net.routers[leaf].log(ty, &imu(i)).unwrap();
        net.pump();
    }
    // Frames encoded ahead of time, so only the relay's work is paced.
    let mut frames = Frames {
        bytes: Vec::with_capacity(OFFERED_PER_S as usize * 48),
        frames: Vec::with_capacity(OFFERED_PER_S as usize),
    };
    let mut chunk = Frames::with_capacity();
    let bus_out = net.links[bus].1.out.clone();
    for i in 0..OFFERED_PER_S as u32 {
        if i % 64 == 0 {
            advance_ms(1);
        }
        if net.routers[leaf].log(ty, &imu(i)).is_err() {
            platform::emit("PERF info relay.overload: leaf log refused");
        }
        bus_out.take_into(&mut chunk);
        for f in chunk.iter() {
            let start = frames.bytes.len() as u32;
            frames.bytes.extend_from_slice(f);
            frames.frames.push((start, f.len() as u32));
        }
    }
    net.clear_wires();
    let relay_side = net.links[bus].3.side;
    let serial_out = net.links[serial].1.out.clone();
    let base_ms = now_ms();
    unsafe {
        PACE_BASE_MS = base_ms;
        PACE_START = platform::instructions().unwrap();
    }
    PACE_PER_MS.store(PER_MS, Ordering::Relaxed);
    let mut next = 0usize;
    let mut forwarded = 0u64;
    let mut passes = 0u64;
    // A meter only so --profile can mark the region; no record is emitted.
    let mut m = Meter::new("relay.overload");
    m.region(0, || {
        loop {
            let now = paced_now().unwrap();
            if now >= base_ms + 1000 {
                break;
            }
            let due = (((now - base_ms) * OFFERED_PER_S) / 1000) as usize;
            while next < due.min(frames.len()) {
                let (s, l) = frames.frames[next];
                let _ = net.routers[relay].rx_packed_queue_from_side(
                    &frames.bytes[s as usize..(s + l) as usize],
                    relay_side,
                );
                next += 1;
            }
            let _ = net.routers[relay].drain_queues_with_timeout(1);
            passes += 1;
            forwarded += serial_out.len() as u64;
            net.clear_wires();
        }
    });
    PACE_PER_MS.store(0, Ordering::Relaxed);
    NOW_MS.store((base_ms + 1000) as u32, Ordering::Relaxed);
    platform::emit(&format!(
        "PERF info relay.overload: forwarded {forwarded} frames in one paced second \
         (offered {OFFERED_PER_S}/s at {PER_MS} instructions/ms; admitted {next}, {passes} queue passes)"
    ));
}

/// Without `cryptography` (the default mcu image, as on boards that do not
/// seal) routers cannot seal: no crypto scenarios.
#[cfg(not(feature = "cryptography"))]
fn crypto_paths() {}

/// End-to-end sealed traffic (software AEAD): seal on send, open on receive.
#[cfg(feature = "cryptography")]
fn crypto_paths() {
    const KEY: u32 = 0x5EED;
    // Sealing needs a boot epoch that cannot repeat: firmware gives a
    // hardware RNG value or a boot counter before creating routers.
    sedsnet::router::set_boot_entropy(0x5EED_1234);
    sedsnet::crypto::register_software_key(KEY, b"0123456789abcdef0123456789abcdef").unwrap();
    let sealed = |r: RouterConfig| {
        r.with_e2e_encryption(sedsnet::router::RouterE2eEncryptionMode::ForceAll)
            .with_e2e_key_id(KEY)
    };
    let mut net = Net::new();
    let leaf = net.add(Router::new_with_clock(
        sealed(RouterConfig::new([counting_handler("SD_CARD")]).with_sender("NODE_SEAL")),
        clock(),
    ));
    let hub = net.add(Router::new_with_clock(
        sealed(RouterConfig::new([counting_handler("RADIO")]).with_sender("NODE_OPEN")),
        clock(),
    ));
    net.link(leaf, hub, bus_options(), "bus");
    net.converge();
    let ty = DataType::named("IMU_DATA");
    for i in 0..16 {
        advance_ms(1);
        net.routers[leaf].log(ty, &imu(i)).unwrap();
        net.pump();
    }
    let before = DELIVERED.load(Ordering::Relaxed);
    let mut tx = Meter::new("crypto.seal_tx");
    let mut rx = Meter::new("crypto.open_rx");
    for i in 0..N / 2 {
        advance_ms(1);
        tx.region(1, || net.routers[leaf].log(ty, &imu(i)).unwrap());
        rx.region(1, || {
            net.deliver_to(hub);
            net.routers[hub].drain_queues_with_timeout(1).unwrap();
        });
        net.pump();
    }
    assert!(
        DELIVERED.load(Ordering::Relaxed) - before >= N,
        "sealed samples not delivered"
    );
    tx.finish();
    rx.finish();
    sedsnet::crypto::clear_software_keys();
}

/// How firmware drives a router: every millisecond it polls discovery,
/// services the queues with a 1 ms budget, polls time sync and asks whether
/// work remains. With no application traffic this should cost almost
/// nothing; periodic beacons and time sync exchanges are amortized into the
/// per-tick average. `max` is the costliest tick.
fn idle_ticks(label: &'static str, net: &mut Net, dut: usize, ticks: u32) {
    let mut m = Meter::new(label);
    let mut busy_ticks = 0u32;
    for _ in 0..ticks {
        advance_ms(1);
        let before = m.insns;
        m.region(1, || {
            net.deliver_to(dut);
            let r = &net.routers[dut];
            let _ = r.poll_discovery();
            let _ = r.drain_queues_with_timeout(1);
            let _ = r.poll_timesync();
            black_box(r.has_queued_work())
        });
        if let (Some(a), Some(b)) = (before, m.insns) {
            // Ticks that did more than a tenth of the costliest idle bound.
            if b - a > 2_000 {
                busy_ticks += 1;
            }
        }
        idle_peers(net, dut);
    }
    m.finish_with(&format!("busy_ticks={busy_ticks}"));

    // Informational: the same loop split per call (instructions and lock
    // calls per tick). Not gated; the reads add their own cost.
    let mut parts = [0u64; 5];
    let mut lock_parts = [0u64; 5];
    let split_ticks = (ticks / 10).max(1);
    for _ in 0..split_ticks {
        advance_ms(1);
        let mark = || (platform::instructions(), platform::locks());
        let t0 = mark();
        net.deliver_to(dut);
        let r = &net.routers[dut];
        let t1 = mark();
        let _ = r.poll_discovery();
        let t2 = mark();
        let _ = r.drain_queues_with_timeout(1);
        let t3 = mark();
        let _ = r.poll_timesync();
        let t4 = mark();
        black_box(r.has_queued_work());
        let t5 = mark();
        for (i, (a, b)) in [(t0, t1), (t1, t2), (t2, t3), (t3, t4), (t4, t5)]
            .into_iter()
            .enumerate()
        {
            if let (Some(x), Some(y)) = (a.0, b.0) {
                parts[i] += y - x;
            }
            lock_parts[i] += b.1 - a.1;
        }
        idle_peers(net, dut);
    }
    let t = u64::from(split_ticks);
    let names = [
        "rx",
        "poll_discovery",
        "drain_queues",
        "poll_timesync",
        "has_queued_work",
    ];
    let mut line = format!("PERF info {label} per tick:");
    for i in 0..5 {
        line.push_str(&format!(
            " {}={}/{}L",
            names[i],
            parts[i] / t,
            lock_parts[i] / t
        ));
    }
    platform::emit(&line);
}

/// The peers run on their own CPUs.
fn idle_peers(net: &mut Net, dut: usize) {
    for r in 0..net.routers.len() {
        if r != dut {
            net.deliver_to(r);
            let _ = net.routers[r].periodic(0);
        }
    }
}

fn idle() {
    let (mut net, leaf, _hub) = leaf_and_hub();
    idle_ticks("idle.leaf_tick", &mut net, leaf, iterations(30_000));

    let mut net = Net::new();
    let leaf = net.add(leaf_router("NODE_LEAF3"));
    let relay = net.add(relay_router("NODE_RELAY2"));
    let hub = net.add(hub_router("NODE_HUB4"));
    let aux = net.add(leaf_router("NODE_AUX"));
    net.link(leaf, relay, bus_options(), "bus");
    net.link(relay, hub, serial_options(), "serial");
    net.link(aux, relay, bus_options(), "aux");
    net.converge();
    idle_ticks("idle.relay_tick", &mut net, relay, iterations(30_000));

    // The documented one-call loop.
    let (mut net, leaf, _hub) = leaf_and_hub();
    let mut m = Meter::new("idle.periodic_tick");
    for _ in 0..iterations(30_000) {
        advance_ms(1);
        m.region(1, || {
            net.deliver_to(leaf);
            let _ = net.routers[leaf].periodic(1);
        });
        net.deliver_to(1);
        let _ = net.routers[1].periodic(0);
    }
    m.finish();
}

/// Heap held by routers: a fresh leaf router, and a converged leaf/hub pair
/// with one bus link (harness link buffers excluded).
fn footprint() {
    let before = platform::alloc_stats();
    let router = leaf_router("NODE_FOOT");
    let after = platform::alloc_stats();
    emit_value(
        "footprint.router_new",
        after.live - before.live,
        after.allocs - before.allocs,
    );
    drop(router);
    let base = platform::alloc_stats();
    let (net, _leaf, _hub) = leaf_and_hub();
    let after = platform::alloc_stats();
    emit_value(
        "footprint.converged_pair",
        (after.live - base.live).saturating_sub(net.harness_bytes()),
        after.allocs - base.allocs,
    );
    drop(net);
}

pub fn run_all() {
    let groups: [(&str, fn()); 13] = [
        ("footprint", footprint),
        ("wire", wire_codec),
        ("leaf.log", leaf_log),
        ("leaf.rx", leaf_receive),
        ("relay", relay_forward),
        ("relay.backlog", relay_backlog),
        ("relay.overload", relay_overload),
        ("reliable", reliable_ack),
        ("discovery", discovery_beacons),
        ("timesync", timesync_reads),
        ("queue", saturated_admission),
        ("crypto", crypto_paths),
        ("idle", idle),
    ];
    for (key, scenario) in groups {
        if selected(key) {
            scenario();
        }
    }
    // Only in the fec / fec-xor profiles; last, so the default scenarios run
    // exactly as in the default image.
    #[cfg(feature = "fec")]
    if selected("fec") {
        fec_paths();
    }
    platform::emit("PERF done");
}
