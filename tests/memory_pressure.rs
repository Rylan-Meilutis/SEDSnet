#![cfg(feature = "std")]
#[path = "support/side_chunk.rs"]
mod side_chunk;
use sedsnet::config::{register_data_type_with_description, register_endpoint_with_description};
use sedsnet::packet::Packet;
use sedsnet::router::{EndpointHandler, Router, RouterConfig};
use sedsnet::{MessageClass, MessageDataType, MessageElement, ReliableMode, TelemetryError};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
struct CountingAllocator;
std::thread_local! {
    static LIVE_ALLOCATION_DELTA: std::cell::Cell<Option<isize>> = const { std::cell::Cell::new(None) };
    static PEAK_ALLOCATION_DELTA: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    static MAX_ALLOCATION: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static ALLOCATION_COUNT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static REFUSE_CONTIGUOUS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static CONTIGUOUS_REFUSALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;
unsafe impl std::alloc::GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        let _ = LIVE_ALLOCATION_DELTA.try_with(|n| {
            if let Some(old) = n.get() {
                let current = old + layout.size() as isize;
                n.set(Some(current));
                let _ = PEAK_ALLOCATION_DELTA.try_with(|p| p.set(p.get().max(current)));
            }
        });
        let _ = MAX_ALLOCATION.try_with(|largest| {
            if let Some(n) = largest.get() {
                largest.set(Some(n.max(layout.size())));
            }
        });
        let _ = ALLOCATION_COUNT.try_with(|count| {
            if let Some(n) = count.get() {
                count.set(Some(n + 1));
            }
        });
        // Simulate a fragmented pool: small objects still fit, but a larger
        // contiguous queue ring does not. Return NULL instead of panicking.
        let refused = REFUSE_CONTIGUOUS
            .try_with(|limit| limit.get().is_some_and(|bytes| layout.size() >= bytes))
            .unwrap_or(false);
        if refused {
            let _ = CONTIGUOUS_REFUSALS.try_with(|n| n.set(n.get() + 1));
            return core::ptr::null_mut();
        }
        unsafe { std::alloc::System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        let _ = LIVE_ALLOCATION_DELTA.try_with(|n| {
            if let Some(old) = n.get() {
                n.set(Some(old - layout.size() as isize));
            }
        });
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
}

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static ALLOW: AtomicBool = AtomicBool::new(true);
extern "C" fn probe(_additional: usize, _largest: usize) -> bool {
    ALLOW.load(Ordering::Relaxed)
}
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        sedsnet::memory_admission::set_probe(None);
        ALLOW.store(true, Ordering::Relaxed);
        #[cfg(feature = "compact-packet-store")]
        sedsnet::packet_store::set_default_store(None);
    }
}

// Build a real migration-safe wire frame without exposing private Packet
// constructors. Protocol codes: static flag64, Float32=1, UInt8=2, Data=0.
/// Bytes of the per-packet fields before the payload (timestamp and nonce):
/// a contract is inserted before them, at the end of the static header.
fn per_packet_field_len(packet: &Packet) -> usize {
    let uleb = |mut v: u64| {
        let mut n = 1;
        while v >= 0x80 {
            v >>= 7;
            n += 1;
        }
        n
    };
    // The origin field of application types (SEDSnet 10): epoch, then the
    // sequence when stamped.
    let ty = packet.data_type().as_u32();
    let origin = if ty == 0 || ty > 18 {
        if packet.origin().is_some() { 4 } else { 2 }
    } else {
        0
    };
    uleb(packet.timestamp())
        + if packet.nonce() != 0 {
            uleb(u64::from(packet.nonce()))
        } else {
            0
        }
        + origin
}

fn cached_inline_test_wire(packet: &Packet, shape: Option<(u8, u8)>) -> Vec<u8> {
    let mut wire = sedsnet::wire_format::pack_packet(packet).to_vec();
    if let Some((primitive, count)) = shape {
        assert_eq!(wire[0] & 0x17, 0, "fixture expects plain best-effort input");
        wire[0] |= 4;
        // The contract ends the static header, before the timestamp.
        let start = wire.len() - 4 - packet.payload().len() - per_packet_field_len(packet);
        wire.splice(start..start, [3, 2, 64 | primitive, count]);
        let crc_offset = wire.len() - 4;
        let crc = crc32fast::hash(&wire[..crc_offset]);
        wire[crc_offset..].copy_from_slice(&crc.to_le_bytes());
    }
    wire
}

static CACHED_ACCEPTS: AtomicUsize = AtomicUsize::new(0);
extern "C" fn fragmented_cached_probe(additional: usize, largest: usize, work: u32) -> bool {
    let accepted = work == sedsnet::memory_admission::WORK_CACHED_TRANSIT
        && additional <= 1280
        && largest <= 256;
    if accepted {
        CACHED_ACCEPTS.fetch_add(1, Ordering::Relaxed);
    }
    accepted
}

fn cached_relay_endpoint_count(endpoint_count: usize, inline_contract: bool, wrapped: bool) {
    use sedsnet::discovery::{
        TopologyBoardNode, build_discovery_announce, build_discovery_topology,
    };
    use sedsnet::relay::{Relay, RelaySideOptions};
    use std::sync::atomic::AtomicU64;
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let suffix = format!("{endpoint_count}_{inline_contract}_{wrapped}");
    let ep = register_endpoint_with_description(&format!("RELAY_CACHED_SINK_{suffix}"), "", false)
        .unwrap();
    let ep2 = register_endpoint_with_description(&format!("RELAY_CACHED_SD_{suffix}"), "", false)
        .unwrap();
    let ep3 =
        register_endpoint_with_description(&format!("RELAY_CACHED_HEARTBEAT_{suffix}"), "", false)
            .unwrap();
    let endpoints = &([ep, ep2, ep3])[..endpoint_count];
    let ty = register_data_type_with_description(
        &format!("RELAY_CACHED_DATA_{suffix}"),
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        endpoints,
        ReliableMode::None,
        0,
    )
    .unwrap();
    let clock = Arc::new(AtomicU64::new(0));
    let tick = clock.clone();
    let relay = Relay::new(Box::new(move || tick.load(Ordering::Relaxed)));
    let mut opts = RelaySideOptions::default()
        .with_small_packet_transport(64)
        .with_point_to_point();
    opts.max_side_transport_templates = 1;
    let ingress = relay.add_side_packed_with_options("can", |_| Ok(()), opts.clone());
    let sent = Arc::new(AtomicUsize::new(0));
    let output = sent.clone();
    let egress = relay.add_side_packed_with_options(
        "uart",
        move |_| {
            output.fetch_add(1, Ordering::Relaxed);
            Ok(())
        },
        opts,
    );
    relay
        .rx_from_side(
            egress,
            build_discovery_topology(
                "GS",
                0,
                &[TopologyBoardNode {
                    sender_id: "GS".into(),
                    reachable_endpoints: vec![ep],
                    reachable_timesync_sources: vec![],
                    connections: vec![],
                }],
            )
            .unwrap(),
        )
        .unwrap();
    relay.drain_queues_with_timeout(0).unwrap();
    let packet = |timestamp| {
        Packet::new(
            ty,
            endpoints,
            "RELAY_SOURCE",
            timestamp,
            Arc::<[u8]>::from((timestamp as f32).to_le_bytes()),
        )
        .unwrap()
    };
    let wire =
        |timestamp| cached_inline_test_wire(&packet(timestamp), inline_contract.then_some((1, 1)));
    relay.rx_packed_from_side(ingress, &wire(0)).unwrap();
    relay.drain_queues_with_timeout(0).unwrap();
    relay
        .rx_from_side(
            ingress,
            build_discovery_announce("RELAY_SOURCE", 0, &[]).unwrap(),
        )
        .unwrap();
    relay.drain_queues_with_timeout(0).unwrap();
    // A different warm type evicts the one-entry optional TX dictionary.
    // Only cached bounded work is admitted below; it must forward canonical
    // bytes rather than allocate a replacement compression template.
    let churn_ty = register_data_type_with_description(
        &format!("RELAY_CACHED_CHURN_{suffix}"),
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        endpoints,
        ReliableMode::None,
        0,
    )
    .unwrap();
    let churn = Packet::from_f32_slice(churn_ty, &[0.0], endpoints, 0).unwrap();
    relay
        .rx_packed_from_side(ingress, &sedsnet::wire_format::pack_packet(&churn))
        .unwrap();
    relay.drain_queues_with_timeout(0).unwrap();
    assert_eq!(wire(0)[0] & 4 != 0, inline_contract);
    let mismatched = cached_inline_test_wire(&packet(90), Some((2, 4)));
    let compact_frames = if wrapped {
        let (full, _) = compact_status_frames(&packet(0));
        relay.rx_packed_from_side(ingress, &full).unwrap();
        relay.drain_queues_with_timeout(0).unwrap();
        (1..=32)
            .map(|ts| compact_status_frames(&packet(ts)).1)
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let before = sent.load(Ordering::Relaxed);
    sedsnet::memory_admission::set_probe_v2(Some(if wrapped {
        compact_cached_probe
    } else {
        fragmented_cached_probe
    }));
    for timestamp in 1..=32 {
        let canonical;
        let input = if wrapped {
            compact_frames[timestamp as usize - 1].as_slice()
        } else {
            canonical = wire(timestamp);
            canonical.as_slice()
        };
        relay.rx_packed_from_side(ingress, input).unwrap();
        relay.drain_queues_with_timeout(0).unwrap();
    }
    assert_eq!(sent.load(Ordering::Relaxed) - before, 32);
    assert!(matches!(
        relay.rx_packed_from_side(ingress, &mismatched),
        Err(TelemetryError::Io("memory pressure"))
    ));
    let unknown = Packet::new(
        ty,
        endpoints,
        "UNDISCOVERED_RELAY_SOURCE",
        99,
        Arc::<[u8]>::from(0f32.to_le_bytes()),
    )
    .unwrap();
    assert!(matches!(
        relay.rx_packed_from_side(ingress, &sedsnet::wire_format::pack_packet(&unknown)),
        Err(TelemetryError::Io("memory pressure"))
    ));
    relay.rx_packed_from_side(ingress, &wire(100)).unwrap();
    clock.store(200_000, Ordering::Relaxed);
    assert!(matches!(
        relay.drain_queues_with_timeout(0),
        Err(TelemetryError::Io("memory pressure"))
    ));
    assert_eq!(sent.load(Ordering::Relaxed) - before, 32);
}

fn compact_status_frames(packet: &Packet) -> (Vec<u8>, Vec<u8>) {
    use sedsnet::router::RouterSideOptions;
    let frames = Arc::new(std::sync::Mutex::new(Vec::new()));
    let output = frames.clone();
    let sender = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
    sender.add_side_packed_with_options(
        "wire",
        move |bytes| {
            output.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions::default()
            .with_small_packet_transport(128)
            .with_point_to_point(),
    );
    let bootstrap = Packet::new(
        packet.data_type(),
        packet.endpoints(),
        packet.sender(),
        0,
        Arc::<[u8]>::from(packet.payload()),
    )
    .unwrap();
    sender.tx(bootstrap).unwrap();
    sender.tx(packet.clone()).unwrap();
    let mut frames = frames.lock().unwrap();
    assert_eq!(frames.len(), 2);
    let compact = frames.pop().unwrap();
    let full = frames.pop().unwrap();
    assert_eq!(full[0], 0x60, "expected FULL template frame");
    assert_eq!(compact[0] & 0xFC, 0x70, "expected compact status frame");
    (full, compact)
}

// A compact wrapper first allocates only bounded reconstruction buffers. Full
// routing/decoder admission must still run when the owned frame is dispatched.
extern "C" fn compact_cached_probe(additional: usize, largest: usize, work: u32) -> bool {
    (work == sedsnet::memory_admission::WORK_GENERAL
        && additional > 512
        && additional <= 1024
        && largest <= 256)
        || fragmented_cached_probe(additional, largest, work)
}
fn large_snapshot_graph() -> Vec<sedsnet::discovery::TopologyBoardNode> {
    (0..16)
        .map(|i| sedsnet::discovery::TopologyBoardNode {
            sender_id: format!("NODE_{i:02}_{}", "long_name".repeat(12)),
            reachable_endpoints: vec![],
            reachable_timesync_sources: vec![],
            connections: vec!["GB".into()],
        })
        .collect()
}

#[path = "memory_pressure/admission_recovery.rs"]
mod admission_recovery;
#[path = "memory_pressure/allocation_free_paths.rs"]
mod allocation_free_paths;
#[path = "memory_pressure/cached_bridges.rs"]
mod cached_bridges;
#[path = "memory_pressure/compact_and_snapshots.rs"]
mod compact_and_snapshots;
#[path = "memory_pressure/control_reclaim.rs"]
mod control_reclaim;
#[path = "memory_pressure/fragments_and_transit.rs"]
mod fragments_and_transit;
#[path = "memory_pressure/metadata_and_scheduling.rs"]
mod metadata_and_scheduling;
#[path = "memory_pressure/reserved_control.rs"]
mod reserved_control;
#[path = "memory_pressure/topology_recovery.rs"]
mod topology_recovery;
