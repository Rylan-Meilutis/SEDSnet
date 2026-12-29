//! Fuzz harness bodies, shared by the cargo-fuzz targets in `fuzz_targets/`
//! and by the regression test (`tests/fuzz_regressions.rs`), which replays the
//! minimized inputs in `fuzz/regressions/<target>/` on every test run.
//!
//! Every body must accept any input without panicking, hanging or growing
//! memory without bound. Frame CRCs are replaced by a constant (see
//! [`setup`]) so the fuzzer reaches the decoders behind them; the CRC check
//! itself is exercised by the normal test suite.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use sedsnet::config::{
    DataEndpoint, DataType, register_data_type_with_description, register_endpoint_with_description,
};
use sedsnet::packet::Packet;
use sedsnet::relay::Relay;
use sedsnet::router::{Clock, EndpointHandler, Router, RouterConfig, RouterSideOptions};
mod c_abi;
pub use c_abi::c_abi;

use sedsnet::{MessageClass, MessageDataType, MessageElement, ReliableMode};

/// The synthetic schema every body uses.
pub struct Schema {
    pub ep: DataEndpoint,
    pub plain: DataType,
    pub ordered: DataType,
    pub unordered: DataType,
    pub dynamic: DataType,
}

extern "C" fn zero_crc(_seed: u32, _data: *const u8, _len: usize) -> u32 {
    0
}

/// One-time process setup: constant CRCs and the synthetic schema.
pub fn setup() -> &'static Schema {
    static SCHEMA: OnceLock<Schema> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        sedsnet::crc32::set_crc32_fn(Some(zero_crc));
        let ep = register_endpoint_with_description("FUZZ_EP", "", false).unwrap();
        let reg = |name: &str, element, mode| {
            register_data_type_with_description(name, "", element, &[ep], mode, 16).unwrap()
        };
        Schema {
            ep,
            plain: reg(
                "FUZZ_PLAIN",
                MessageElement::Static(4, MessageDataType::UInt8, MessageClass::Data),
                ReliableMode::None,
            ),
            ordered: reg(
                "FUZZ_ORDERED",
                MessageElement::Static(2, MessageDataType::UInt16, MessageClass::Data),
                ReliableMode::Ordered,
            ),
            unordered: reg(
                "FUZZ_UNORDERED",
                MessageElement::Static(1, MessageDataType::UInt32, MessageClass::Data),
                ReliableMode::Unordered,
            ),
            dynamic: reg(
                "FUZZ_DYNAMIC",
                MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
                ReliableMode::None,
            ),
        }
    })
}

/// Run every packet-level decoder on a decoded packet.
fn decode_packet_views(pkt: &Packet) {
    let _ = sedsnet::discovery::decode_discovery_announce(pkt);
    let _ = sedsnet::discovery::decode_discovery_link_capabilities(pkt);
    let _ = sedsnet::discovery::decode_discovery_address(pkt);
    let _ = sedsnet::discovery::decode_managed_variable_request(pkt);
    let _ = sedsnet::discovery::decode_discovery_timesync_sources(pkt);
    let _ = sedsnet::discovery::decode_discovery_schema(pkt);
    let _ = sedsnet::discovery::decode_discovery_topology(pkt);
    let _ = sedsnet::discovery::decode_discovery_topology_update(pkt);
    let _ = sedsnet::timesync::decode_timesync_announce(pkt);
    let _ = sedsnet::timesync::decode_timesync_request(pkt);
    let _ = sedsnet::timesync::decode_timesync_response(pkt);
    let _ = pkt.to_string();
    let mut buf = [0u8; 64];
    let _ = pkt.read_payload_range(0, &mut buf);
    // A decoded packet must pack and decode again.
    let frame = sedsnet::wire_format::pack_packet(pkt);
    let _ = sedsnet::wire_format::unpack_packet(&frame);
}

/// Canonical frame decoders: header peeks, full unpack, reliable header rewrite.
pub fn frame_decode(data: &[u8]) {
    setup();
    let _ = sedsnet::wire_format::peek_frame_info(data);
    let _ = sedsnet::wire_format::peek_frame_info_unchecked(data);
    let _ = sedsnet::wire_format::peek_envelope(data);
    if let Ok(Some(_)) = sedsnet::wire_format::reliable_header_offset(data) {
        let mut copy = data.to_vec();
        let _ = sedsnet::wire_format::rewrite_reliable_header(&mut copy, 0x5, 7, 3);
    }
    if let Ok(pkt) = sedsnet::wire_format::unpack_packet(data) {
        decode_packet_views(&pkt);
    }
    let _ = sedsnet::side_peek::side_chunk(data);
    let _ = sedsnet::side_peek::side_full_frame(data);
    let _ = sedsnet::side_peek::side_template_id(data);
    let _ = sedsnet::side_peek::peek_side_frame_type(data);
    let mut peeker = sedsnet::side_peek::SideFramePeeker::default();
    for part in data.split(|b| *b == 0xA5) {
        let _ = peeker.peek(part);
    }
}

/// Compact bundles, delta batches and FEC repair frames.
pub fn bundle_decode(data: &[u8]) {
    setup();
    if let Ok(frames) = sedsnet::wire_bundle::unpack_bundle_frames(data) {
        for f in &frames {
            let _ = sedsnet::wire_format::unpack_packet(f);
        }
    }
    #[cfg(feature = "batch-delta")]
    if let Ok(frames) = sedsnet::wire_bundle::batch::unpack_batch_frames(data) {
        for f in &frames {
            let _ = sedsnet::wire_format::unpack_packet(f);
        }
    }
    let _ = sedsnet::fec::is_repair(data);
    let _ = sedsnet::fec::frame_crc_ok(data);
    // A decoder fed alternating source and repair frames cut from the input.
    let mut dec = sedsnet::fec::FecDecoder::new(data.first().copied().unwrap_or(8));
    for part in data.split(|b| *b == 0xA5) {
        if sedsnet::fec::is_repair(part) {
            dec.accept_repair(part, |rebuilt| {
                let _ = sedsnet::wire_format::unpack_packet(rebuilt);
            });
        } else {
            dec.accept_source(part);
        }
    }
    let _ = dec.stats();
}

/// Discovery, schema, topology and time-source payload decoders.
pub fn discovery_decode(data: &[u8]) {
    setup();
    let _ = sedsnet::discovery::decode_discovery_payload(data);
    let _ = sedsnet::discovery::decode_discovery_timesync_sources_payload(data);
    let _ = sedsnet::discovery::decode_discovery_topology_payload(data);
    if let Ok(snapshot) = sedsnet::discovery::decode_discovery_schema_payload(data) {
        let _ = format!("{snapshot:?}");
    }
}

// ---------------------------------------------------------------------------
// Router RX: three nodes in a line (A - M - B), M a router or a relay. The
// input is a script: real traffic between the nodes, plus damaged, dropped,
// duplicated and injected frames, with time advancing.
// ---------------------------------------------------------------------------

struct FuzzClock(Arc<AtomicU64>);

impl Clock for FuzzClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

type Wire = Arc<Mutex<VecDeque<Vec<u8>>>>;

enum Middle {
    Router(Router, [usize; 2]),
    Relay(Relay, [usize; 2]),
}

struct Net {
    now: Arc<AtomicU64>,
    a: Router,
    b: Router,
    mid: Middle,
    a_side: usize,
    b_side: usize,
    // 0: A->M, 1: M->A, 2: M->B, 3: B->M
    wires: [Wire; 4],
}

const MAX_WIRE_FRAMES: usize = 256;

/// With `SEDSNET_FUZZ_CAPTURE=<dir>` set, every frame a node sends is also
/// written to `<dir>`: seeds for the decoder targets.
fn capture(bytes: &[u8]) {
    static DIR: OnceLock<Option<std::path::PathBuf>> = OnceLock::new();
    if let Some(dir) = DIR.get_or_init(|| std::env::var_os("SEDSNET_FUZZ_CAPTURE").map(Into::into))
    {
        let name = format!(
            "{:08x}-{}",
            sedsnet::crc32::crc32_software(bytes),
            bytes.len()
        );
        let _ = std::fs::write(dir.join(name), bytes);
    }
}

fn wire_tx(w: &Wire) -> impl Fn(&[u8]) -> sedsnet::TelemetryResult<()> + Send + Sync + 'static {
    let w = w.clone();
    move |bytes: &[u8]| {
        capture(bytes);
        let mut q = w.lock().unwrap();
        if q.len() < MAX_WIRE_FRAMES {
            q.push_back(bytes.to_vec());
        }
        Ok(())
    }
}

fn side_options(flags: u8) -> RouterSideOptions {
    let mut o = RouterSideOptions {
        reliable_enabled: flags & 1 != 0,
        compact_bundle: flags & 2 != 0,
        point_to_point: flags & 4 != 0,
        link_local_enabled: flags & 8 != 0,
        ..RouterSideOptions::default()
    };
    if flags & 0x10 != 0 {
        o = o.with_small_packet_transport(if flags & 0x20 != 0 { 48 } else { 0 });
    }
    o
}

impl Net {
    fn new(flags: u8, side_flags: u8) -> Self {
        let schema = setup();
        let now = Arc::new(AtomicU64::new(1_000));
        let wires: [Wire; 4] = Default::default();
        let handler = || {
            vec![EndpointHandler::new_packet_handler(
                schema.ep,
                |pkt: &Packet| {
                    let _ = pkt.payload();
                    Ok(())
                },
            )]
        };
        let mk = |name: &str| {
            let mut cfg = RouterConfig::new(handler()).with_sender(name);
            if flags & 1 != 0 {
                cfg = cfg.with_timesync(sedsnet::timesync::TimeSyncConfig {
                    role: if name == "NODE_A" {
                        sedsnet::timesync::TimeSyncRole::Source
                    } else {
                        sedsnet::timesync::TimeSyncRole::Auto
                    },
                    ..Default::default()
                });
            }
            Router::new_with_clock(cfg, Box::new(FuzzClock(now.clone())))
        };
        let a = mk("NODE_A");
        let b = mk("NODE_B");
        let opts = side_options(side_flags);
        let a_side = a.add_side_packed_with_options("LINK", wire_tx(&wires[0]), opts.clone());
        let b_side = b.add_side_packed_with_options("LINK", wire_tx(&wires[3]), opts.clone());
        let mid = if flags & 2 != 0 {
            let r = Relay::new(Box::new(FuzzClock(now.clone())));
            let s0 = r.add_side_packed_with_options("WEST", wire_tx(&wires[1]), opts.clone());
            let s1 = r.add_side_packed_with_options("EAST", wire_tx(&wires[2]), opts.clone());
            Middle::Relay(r, [s0, s1])
        } else {
            let r = mk("NODE_M");
            let s0 = r.add_side_packed_with_options("WEST", wire_tx(&wires[1]), opts.clone());
            let s1 = r.add_side_packed_with_options("EAST", wire_tx(&wires[2]), opts.clone());
            Middle::Router(r, [s0, s1])
        };
        Net {
            now,
            a,
            b,
            mid,
            a_side,
            b_side,
            wires,
        }
    }

    fn deliver(&self, wire: usize, bytes: &[u8]) {
        let _ = match (&self.mid, wire) {
            (Middle::Router(r, s), 0) => r.rx_packed_from_side(bytes, s[0]),
            (Middle::Router(r, s), 3) => r.rx_packed_from_side(bytes, s[1]),
            (Middle::Relay(r, s), 0) => r.rx_packed_from_side(s[0], bytes),
            (Middle::Relay(r, s), 3) => r.rx_packed_from_side(s[1], bytes),
            (_, 1) => self.a.rx_packed_from_side(bytes, self.a_side),
            (_, _) => self.b.rx_packed_from_side(bytes, self.b_side),
        };
    }

    fn pop(&self, wire: usize) -> Option<Vec<u8>> {
        self.wires[wire].lock().unwrap().pop_front()
    }

    fn service(&self, timeout_ms: u32) {
        let _ = self.a.periodic(timeout_ms);
        let _ = self.b.periodic(timeout_ms);
        match &self.mid {
            Middle::Router(r, _) => {
                let _ = r.periodic(timeout_ms);
            }
            Middle::Relay(r, _) => {
                let _ = r.periodic(timeout_ms);
            }
        }
    }
}

/// Byte reader over the fuzz script.
struct Script<'a>(&'a [u8]);

impl Script<'_> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.u8()?, self.u8()?]))
    }
    fn bytes(&mut self, max: usize) -> &[u8] {
        let n = usize::from(self.u8().unwrap_or(0))
            .min(max)
            .min(self.0.len());
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head
    }
}

/// The router RX path end to end: framing, discovery, time sync, reliable
/// delivery, batching, compact bundles and FEC, against a scripted peer.
pub fn router_rx(data: &[u8]) {
    let schema = setup();
    let mut s = Script(data);
    let (Some(flags), Some(side_flags)) = (s.u8(), s.u8()) else {
        return;
    };
    let net = Net::new(flags, side_flags);
    let mut steps = 0;
    while let Some(op) = s.u8() {
        steps += 1;
        if steps > 512 {
            break;
        }
        let wire = usize::from(op >> 4) & 3;
        match op & 0x0F {
            // Application traffic from A or B.
            0 | 1 => {
                let node = if op & 1 == 0 { &net.a } else { &net.b };
                let v = s.u16().unwrap_or(0);
                let _ = match (op >> 4) & 3 {
                    0 => node.log(schema.plain, &v.to_le_bytes().repeat(2)),
                    1 => node.log(schema.ordered, &[v, v ^ 0xFFFF]),
                    2 => node.log(schema.unordered, &[u32::from(v)]),
                    _ => node.log(schema.dynamic, s.bytes(200)),
                };
            }
            // Deliver the next frame unchanged.
            2 => {
                if let Some(f) = net.pop(wire) {
                    net.deliver(wire, &f);
                }
            }
            // Deliver the next frame with one byte changed.
            3 => {
                let pos = usize::from(s.u8().unwrap_or(0));
                let x = s.u8().unwrap_or(1);
                if let Some(mut f) = net.pop(wire) {
                    if !f.is_empty() {
                        let i = pos % f.len();
                        f[i] ^= x;
                    }
                    net.deliver(wire, &f);
                }
            }
            // Deliver the next frame truncated.
            4 => {
                let keep = usize::from(s.u8().unwrap_or(0));
                if let Some(f) = net.pop(wire) {
                    net.deliver(wire, &f[..keep.min(f.len())]);
                }
            }
            // Drop the next frame.
            5 => {
                let _ = net.pop(wire);
            }
            // Deliver the next frame twice.
            6 => {
                if let Some(f) = net.pop(wire) {
                    net.deliver(wire, &f);
                    net.deliver(wire, &f);
                }
            }
            // Inject raw bytes.
            7 => {
                let raw = s.bytes(255).to_vec();
                net.deliver(wire, &raw);
            }
            // Deliver every pending frame on all wires (bounded).
            8 => {
                for _ in 0..64 {
                    let mut any = false;
                    for w in 0..4 {
                        if let Some(f) = net.pop(w) {
                            net.deliver(w, &f);
                            any = true;
                        }
                    }
                    if !any {
                        break;
                    }
                }
            }
            // Advance time and run periodic service.
            9 => {
                let dt = u64::from(s.u16().unwrap_or(0));
                net.now.fetch_add(dt, Ordering::Relaxed);
                net.service(0);
            }
            // Large time jump.
            10 => {
                let dt = u64::from(s.u16().unwrap_or(0)) << 12;
                net.now.fetch_add(dt, Ordering::Relaxed);
                net.service(0);
            }
            // Splice: the next frame's head plus injected bytes.
            11 => {
                let cut = usize::from(s.u8().unwrap_or(0));
                let tail = s.bytes(64).to_vec();
                if let Some(mut f) = net.pop(wire) {
                    f.truncate(cut.min(f.len()));
                    f.extend_from_slice(&tail);
                    net.deliver(wire, &f);
                }
            }
            12 => {
                let _ = net.a.poll_discovery();
                let _ = net.b.poll_discovery();
            }
            _ => net.service(0),
        }
    }
}
