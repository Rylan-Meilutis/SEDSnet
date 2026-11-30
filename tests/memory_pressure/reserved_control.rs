//! Reserved admission for bounded reliable control and topology refresh.

use super::*;

static SMALL_CONTROL_ACCEPTS: AtomicUsize = AtomicUsize::new(0);

extern "C" fn only_small_control(additional: usize, largest: usize, work: u32) -> bool {
    let allowed = work == sedsnet::memory_admission::WORK_SMALL_PROTECTED
        && (2048..=2432).contains(&additional)
        && largest <= 160;
    if allowed {
        SMALL_CONTROL_ACCEPTS.fetch_add(1, Ordering::Relaxed);
    }
    allowed
}

#[test]
fn bounded_reliable_control_uses_reserved_admission_in_router_and_relay() {
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep = register_endpoint_with_description("SMALL_CONTROL_SINK", "", false).unwrap();
    let make = |name, size, priority, reliability| {
        register_data_type_with_description(
            name,
            "",
            MessageElement::Static(size, MessageDataType::UInt8, MessageClass::Data),
            &[ep],
            reliability,
            priority,
        )
        .unwrap()
    };
    let control = make("SMALL_CONTROL_VALID", 2, 200, ReliableMode::Ordered);
    let bulk = make("SMALL_CONTROL_BULK", 2, 199, ReliableMode::Ordered);
    let large = make("SMALL_CONTROL_LARGE", 256, 255, ReliableMode::Ordered);
    let unreliable = make("SMALL_CONTROL_UNRELIABLE", 2, 255, ReliableMode::None);
    let wire = |ty, size| {
        sedsnet::wire_format::pack_packet(
            &Packet::new(ty, &[ep], "CONTROL_SOURCE", 1, Arc::from(vec![1u8; size])).unwrap(),
        )
        .to_vec()
    };
    let good = wire(control, 2);
    let mut bad_crc = good.clone();
    *bad_crc.last_mut().unwrap() ^= 1;
    let mut compressed = good.clone();
    compressed[0] |= 1;
    let n = compressed.len();
    let crc = crc32fast::hash(&compressed[..n - 4]);
    compressed[n - 4..].copy_from_slice(&crc.to_le_bytes());
    let mut encrypted = good.clone();
    encrypted[0] |= 0x10;
    let n = encrypted.len();
    let crc = crc32fast::hash(&encrypted[..n - 4]);
    encrypted[n - 4..].copy_from_slice(&crc.to_le_bytes());
    let rejected = [
        wire(bulk, 2),
        wire(large, 256),
        wire(unreliable, 2),
        bad_crc,
        compressed,
        encrypted,
    ];
    let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
    let side = router.add_side_packed("control-in", |_| Ok(()));
    let relay = sedsnet::relay::Relay::new(Box::new(|| 0));
    let relay_side = relay.add_side_packed("control-in", |_| Ok(()));
    SMALL_CONTROL_ACCEPTS.store(0, Ordering::Relaxed);
    sedsnet::memory_admission::set_probe_v2(Some(only_small_control));
    router.rx_packed_queue_from_side(&good, side).unwrap();
    relay.rx_packed_from_side(relay_side, &good).unwrap();
    assert_eq!(SMALL_CONTROL_ACCEPTS.load(Ordering::Relaxed), 2);
    for frame in rejected {
        assert!(router.rx_packed_queue_from_side(&frame, side).is_err());
        assert!(relay.rx_packed_from_side(relay_side, &frame).is_err());
    }
    assert_eq!(SMALL_CONTROL_ACCEPTS.load(Ordering::Relaxed), 2);
    // A legacy callback still gets the original conservative estimate.
    sedsnet::memory_admission::set_probe(Some(probe));
    ALLOW.store(false, Ordering::Relaxed);
    assert!(router.rx_packed_queue_from_side(&good, side).is_err());
}

#[test]
fn topology_encoding_does_not_clone_normalized_graph_strings() {
    use sedsnet::discovery::{
        TopologyBoardNode, build_discovery_topology, build_discovery_topology_delta,
        decode_discovery_topology_update, normalize_topology_boards,
    };
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep = register_endpoint_with_description("TOPOLOGY_CODEC_ALLOC_DEST", "", false).unwrap();
    build_discovery_topology("WARMUP", 0, &[]).unwrap();
    for count in [4, 32, 128] {
        let mut graph = (0..count)
            .map(|index| TopologyBoardNode {
                sender_id: format!("BOARD_{index:03}"),
                reachable_endpoints: vec![ep],
                reachable_timesync_sources: vec!["GPS_A".into(), "GPS_B".into()],
                connections: vec!["EDGE_A".into(), "EDGE_B".into()],
            })
            .collect::<Vec<_>>();
        normalize_topology_boards(&mut graph);
        let original = graph.clone();
        let removed = vec!["REMOVED_B".into(), "REMOVED_A".into()];
        for delta in [false, true] {
            ALLOCATION_COUNT.with(|n| n.set(Some(0)));
            let packet = if delta {
                build_discovery_topology_delta("GB", 1, &graph, &removed)
            } else {
                build_discovery_topology("GB", 1, &graph)
            }
            .unwrap();
            let allocations = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
            println!("topology nodes={count} delta={delta} allocations={allocations}");
            assert!(
                allocations <= 8,
                "graph codec allocated {allocations} times: nodes={count}, delta={delta}"
            );
            let decoded = decode_discovery_topology_update(&packet).unwrap();
            assert_eq!(decoded.boards, original);
            assert_eq!(decoded.incremental, delta);
            assert_eq!(
                decoded.removed,
                if delta {
                    vec!["REMOVED_A", "REMOVED_B"]
                } else {
                    vec![]
                }
            );
            assert_eq!(graph, original, "encoding mutated its borrowed graph");
        }
        // Noncanonical public inputs keep the existing normalization behavior.
        let canonical = build_discovery_topology("GB", 1, &graph).unwrap();
        graph.reverse();
        for board in &mut graph {
            board.connections.reverse();
            board.connections.push(board.sender_id.clone());
            board.connections.push("EDGE_A".into());
            board.reachable_timesync_sources.reverse();
            board.reachable_timesync_sources.push("GPS_A".into());
            board.reachable_endpoints.push(ep);
        }
        graph.push(graph[0].clone());
        let normalized = build_discovery_topology("GB", 1, &graph).unwrap();
        assert_eq!(normalized.payload(), canonical.payload());
    }
}

#[test]
fn memory_counters_are_allocation_free_even_when_admission_refuses_work() {
    let _lock = TEST_LOCK.lock().unwrap();
    let router = Router::new(RouterConfig::new([]));
    router.add_side_packed("memory-profile", |_| Ok(()));
    let _reset = Reset;
    ALLOW.store(false, Ordering::Relaxed);
    sedsnet::memory_admission::set_probe(Some(probe));
    ALLOCATION_COUNT.with(|n| n.set(Some(0)));
    let counters = router.memory_counters();
    let allocations = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
    assert_eq!(allocations, 0);
    assert_eq!(counters[0], 1);
    assert!(counters[1] > 0);
    assert_eq!(counters[3], 0);
    assert_eq!(counters[4], 0);
    assert!(counters[5] > 0);
    assert_eq!(counters[13], 0);
}

#[test]
fn sparse_router_and_relay_side_metadata_avoids_large_btree_leaf_allocations() {
    let _lock = TEST_LOCK.lock().unwrap();
    // Exclude registry and queue initialization from side-table measurement.
    let _ = sedsnet::config::schema_fingerprint();
    let router = Router::new(RouterConfig::new([]));
    MAX_ALLOCATION.with(|n| n.set(Some(0)));
    router.add_side_packed("can", |_| Ok(()));
    router.add_side_packed("uart", |_| Ok(()));
    let largest_router = MAX_ALLOCATION.with(|n| n.replace(None).unwrap());
    assert!(
        largest_router <= 1024,
        "router side metadata requested {largest_router} bytes"
    );
    let relay = sedsnet::relay::Relay::new(Box::new(|| 0));
    MAX_ALLOCATION.with(|n| n.set(Some(0)));
    relay.add_side_packed("can", |_| Ok(()));
    relay.add_side_packed("uart", |_| Ok(()));
    let largest_relay = MAX_ALLOCATION.with(|n| n.replace(None).unwrap());
    assert!(
        largest_relay <= 1024,
        "relay side metadata requested {largest_relay} bytes"
    );
}

#[test]
fn sparse_managed_cache_avoids_large_leaf_and_reuses_entry_on_updates() {
    let _lock = TEST_LOCK.lock().unwrap();
    let ep = register_endpoint_with_description("SPARSE_CACHE_EP", "", false).unwrap();
    let ty = register_data_type_with_description(
        "SPARSE_CACHE_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        16,
    )
    .unwrap();
    let router = Router::new(RouterConfig::new([]));
    router
        .enable_network_variable(
            ty,
            sedsnet::router::NetworkVariablePermissions {
                read: true,
                write: true,
            },
        )
        .unwrap();
    let first = Packet::new(ty, &[ep], "GS", 1, vec![1].into()).unwrap();
    let changed = Packet::new(ty, &[ep], "GS", 2, vec![2].into()).unwrap();
    MAX_ALLOCATION.with(|n| n.set(Some(0)));
    router.seed_managed_variable(first).unwrap();
    let largest = MAX_ALLOCATION.with(|n| n.replace(None).unwrap());
    assert!(
        largest <= 512,
        "sparse managed cache requested {largest} bytes"
    );
    ALLOCATION_COUNT.with(|n| n.set(Some(0)));
    router.seed_managed_variable(changed).unwrap();
    let allocations = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
    assert_eq!(
        allocations, 0,
        "a managed-value update must reuse its entry"
    );
    assert_eq!(router.cached_managed_variable(ty).unwrap().payload(), &[2]);
}

#[test]
fn duplicate_topology_refresh_fits_small_headroom_on_router_and_relay() {
    use sedsnet::discovery::{
        TopologyBoardNode, build_discovery_topology, build_discovery_topology_delta,
    };
    use sedsnet::relay::Relay;
    use std::sync::atomic::AtomicU64;
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let boards: Vec<_> = (0..32)
        .map(|n| TopologyBoardNode {
            sender_id: format!("NOOP_PEER_{n:02}"),
            reachable_endpoints: vec![sedsnet::config::DataEndpoint(800 + n)],
            reachable_timesync_sources: vec!["UTC".into()],
            connections: vec!["GS".into()],
        })
        .collect();
    let full = build_discovery_topology("NOOP_PEER_00", 1, &boards).unwrap();
    let delta =
        build_discovery_topology_delta("NOOP_PEER_00", 2, &boards[3..5], &["ALREADY_GONE".into()])
            .unwrap();
    let mut changed = boards.clone();
    changed[0]
        .reachable_endpoints
        .push(sedsnet::config::DataEndpoint(900));
    let changed = build_discovery_topology("NOOP_PEER_00", 3, &changed).unwrap();
    let clock = Arc::new(AtomicU64::new(1));
    let tick = clock.clone();
    let router = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(move || tick.load(Ordering::Relaxed)),
    );
    let side = router.add_side_packed("noop", |_| Ok(()));
    let relay_tick = clock.clone();
    let relay = Relay::new(Box::new(move || relay_tick.load(Ordering::Relaxed)));
    let relay_side = relay.add_side_packed("noop", |_| Ok(()));
    router.rx_from_side(&full, side).unwrap();
    relay.rx_from_side(relay_side, full.clone()).unwrap();
    relay.process_rx_queue().unwrap();
    router.clear_queues();
    relay.clear_queues();
    // The full retained side is several KiB; ordinary guarded graph cloning
    // cannot pass this admission limit. An exact retry must still renew life.
    extern "C" fn tiny(additional: usize, largest: usize) -> bool {
        additional <= 1024 && largest <= 128
    }
    sedsnet::memory_admission::set_probe(Some(tiny));
    MAX_ALLOCATION.with(|n| n.set(Some(0)));
    for time in 2..12 {
        clock.store(time * 1000, Ordering::Relaxed);
        router.rx_from_side(&full, side).unwrap();
        router.rx_from_side(&delta, side).unwrap();
        relay.rx_from_side(relay_side, full.clone()).unwrap();
        relay.rx_from_side(relay_side, delta.clone()).unwrap();
        relay.process_rx_queue().unwrap();
    }
    let largest = MAX_ALLOCATION.with(|n| n.replace(None).unwrap());
    assert!(
        largest <= full.payload().len() + 256,
        "duplicate topology allocated a graph-sized block: {largest}"
    );
    assert!(matches!(
        router.rx_from_side(&changed, side),
        Err(TelemetryError::Io("memory pressure"))
    ));
    relay.rx_from_side(relay_side, changed).unwrap();
    assert!(matches!(
        relay.process_rx_queue(),
        Err(TelemetryError::Io("memory pressure"))
    ));
    sedsnet::memory_admission::set_probe(None);
    assert!(
        router
            .export_topology()
            .routes
            .iter()
            .flat_map(|r| &r.announcers)
            .any(|p| p.sender_id == "NOOP_PEER_00" && p.age_ms == 0)
    );
    assert!(
        relay
            .export_topology()
            .routes
            .iter()
            .flat_map(|r| &r.announcers)
            .any(|p| p.sender_id == "NOOP_PEER_00" && p.age_ms == 0)
    );
}

#[test]
fn unchanged_unsequenced_topology_wire_needs_no_allocations_or_queue_headroom() {
    use sedsnet::discovery::{
        TopologyBoardNode, build_discovery_topology, build_discovery_topology_delta,
    };
    use sedsnet::relay::Relay;
    use sedsnet::wire_format::{ReliableHeader, pack_packet, pack_packet_with_reliable};
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let nodes = vec![TopologyBoardNode {
        sender_id: "PX".into(),
        reachable_endpoints: vec![sedsnet::config::DataEndpoint(1200)],
        reachable_timesync_sources: vec![],
        connections: vec![],
    }];
    let full = build_discovery_topology("PX", 1, &nodes).unwrap();
    let wire = pack_packet(&full);
    let empty_delta = pack_packet(&build_discovery_topology_delta("PX", 2, &[], &[]).unwrap());
    assert_eq!(wire[0] & 1, 0, "fixture must exercise uncompressed wire");
    assert_eq!(empty_delta[0] & 1, 0);
    let mut changed_nodes = nodes.clone();
    changed_nodes[0]
        .reachable_endpoints
        .push(sedsnet::config::DataEndpoint(1201));
    let changed = pack_packet(&build_discovery_topology("PX", 3, &changed_nodes).unwrap());
    let sequenced = pack_packet_with_reliable(
        &full,
        ReliableHeader {
            flags: 0,
            seq: 7,
            ack: 0,
        },
    );
    let piggyback = pack_packet_with_reliable(
        &full,
        ReliableHeader {
            flags: sedsnet::wire_format::RELIABLE_FLAG_UNSEQUENCED,
            seq: 0,
            ack: 9,
        },
    );
    let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
    let side = router.add_side_packed("can", |_| Ok(()));
    let relay = Relay::new(Box::new(|| 0));
    let relay_side = relay.add_side_packed("can", |_| Ok(()));
    router.rx_from_side(&full, side).unwrap();
    relay.rx_from_side(relay_side, full.clone()).unwrap();
    relay.process_rx_queue().unwrap();
    router.clear_queues();
    relay.clear_queues();
    ALLOW.store(false, Ordering::Relaxed);
    sedsnet::memory_admission::set_probe(Some(probe));
    ALLOCATION_COUNT.with(|n| n.set(Some(0)));
    for _ in 0..20 {
        router.rx_packed_queue_from_side(&wire, side).unwrap();
        router
            .rx_packed_queue_from_side(&empty_delta, side)
            .unwrap();
        relay.rx_packed_from_side(relay_side, &wire).unwrap();
        relay.rx_packed_from_side(relay_side, &empty_delta).unwrap();
    }
    let allocations = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
    assert_eq!(
        allocations, 0,
        "known unsequenced retries should borrow retained state"
    );
    for frame in [&changed, &sequenced, &piggyback] {
        assert!(matches!(
            router.rx_packed_queue_from_side(frame, side),
            Err(TelemetryError::Io("memory pressure"))
        ));
        assert!(matches!(
            relay.rx_packed_from_side(relay_side, frame),
            Err(TelemetryError::Io("memory pressure"))
        ));
    }
    let mut corrupt = wire.to_vec();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    assert!(router.rx_packed_queue_from_side(&corrupt, side).is_err());
    assert!(relay.rx_packed_from_side(relay_side, &corrupt).is_err());
    let unknown = pack_packet(&build_discovery_topology("UNKNOWN", 4, &nodes).unwrap());
    assert!(matches!(
        router.rx_packed_queue_from_side(&unknown, side),
        Err(TelemetryError::Io("memory pressure"))
    ));
    assert!(matches!(
        relay.rx_packed_from_side(relay_side, &unknown),
        Err(TelemetryError::Io("memory pressure"))
    ));
}
