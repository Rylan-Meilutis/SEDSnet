//! Compact cached bridges, schema snapshots and compressed transit.

use super::*;

#[test]
fn compact_cached_bridge_admits_only_reconstruction_before_cached_dispatch() {
    use sedsnet::discovery::{
        TopologyBoardNode, build_discovery_announce, build_discovery_topology,
    };
    use sedsnet::router::{NetworkVariablePermissions, RouterSideOptions};
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep = register_endpoint_with_description("COMPACT_CACHED_FRAGMENT_SINK", "", false).unwrap();
    let ty = register_data_type_with_description(
        "COMPACT_CACHED_FRAGMENT_DATA",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    let cold_ty = register_data_type_with_description(
        "COMPACT_COLD_FRAGMENT_DATA",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    let sent = Arc::new(AtomicUsize::new(0));
    let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
    let mut opts = RouterSideOptions::default()
        .with_small_packet_transport(64)
        .with_point_to_point();
    opts.max_side_transport_templates = 1;
    let ingress = router.add_side_packed_with_options("can", |_| Ok(()), opts.clone());
    let output = sent.clone();
    let egress = router.add_side_packed_with_options(
        "uart",
        move |_| {
            output.fetch_add(1, Ordering::Relaxed);
            Ok(())
        },
        opts,
    );
    router
        .rx_from_side(
            &build_discovery_topology(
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
            egress,
        )
        .unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    let packet = |timestamp| {
        Packet::new(
            ty,
            &[ep],
            "CACHED_SOURCE",
            timestamp,
            Arc::<[u8]>::from((timestamp as f32).to_le_bytes()),
        )
        .unwrap()
    };
    let warm = sedsnet::wire_format::pack_packet(&packet(0));
    router.rx_packed_from_side(&warm, ingress).unwrap();
    let announce = build_discovery_announce(packet(0).sender(), 0, &[]).unwrap();
    router.rx_from_side(&announce, ingress).unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    // A different warm type evicts the one-entry optional TX dictionary.
    // Only cached bounded work is admitted below; it must forward canonical
    // bytes rather than allocate a replacement compression template.
    let churn_ty = register_data_type_with_description(
        "COMPACT_CACHED_FRAGMENT_CHURN",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    let churn = Packet::from_f32_slice(churn_ty, &[0.0], &[ep], 0).unwrap();
    router
        .rx_packed_from_side(&sedsnet::wire_format::pack_packet(&churn), ingress)
        .unwrap();
    let (full, _) = compact_status_frames(&packet(0));
    router.rx_packed_from_side(&full, ingress).unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    let compact_frames = (1..=32)
        .map(|ts| compact_status_frames(&packet(ts)).1)
        .collect::<Vec<_>>();
    let before = sent.load(Ordering::Relaxed);
    CACHED_ACCEPTS.store(0, Ordering::Relaxed);
    sedsnet::memory_admission::set_probe_v2(Some(compact_cached_probe));
    for compact in &compact_frames {
        router.rx_packed_queue_from_side(compact, ingress).unwrap();
        router.drain_queues_with_timeout(0).unwrap();
    }
    assert_eq!(sent.load(Ordering::Relaxed) - before, 32);
    assert!(CACHED_ACCEPTS.load(Ordering::Relaxed) >= 64); // Queueing and dispatch verify the cache.
    let cold = Packet::from_f32_slice(cold_ty, &[1.0], &[ep], 99).unwrap();
    assert!(matches!(
        router.rx_packed_queue_from_side(&sedsnet::wire_format::pack_packet(&cold), ingress),
        Err(TelemetryError::Io("memory pressure"))
    ));
    let discovery = build_discovery_announce("UNKNOWN_PEER", 99, &[]).unwrap();
    assert!(matches!(
        router.rx_packed_queue_from_side(&sedsnet::wire_format::pack_packet(&discovery), ingress),
        Err(TelemetryError::Io("memory pressure"))
    ));
    let unknown = Packet::new(
        ty,
        &[ep],
        "UNDISCOVERED_SOURCE",
        99,
        Arc::<[u8]>::from(0f32.to_le_bytes()),
    )
    .unwrap();
    assert!(matches!(
        router.rx_packed_queue_from_side(&sedsnet::wire_format::pack_packet(&unknown), ingress),
        Err(TelemetryError::Io("memory pressure"))
    ));
    // A queue-time classification is not permission to decode later metadata.
    router
        .rx_packed_queue_from_side(&sedsnet::wire_format::pack_packet(&packet(100)), ingress)
        .unwrap();
    router
        .enable_network_variable(
            ty,
            NetworkVariablePermissions {
                read: true,
                write: true,
            },
        )
        .unwrap();
    assert!(matches!(
        router.drain_queues_with_timeout(0),
        Err(TelemetryError::Io("memory pressure"))
    ));
    assert_eq!(sent.load(Ordering::Relaxed) - before, 32);
    // The legacy setter disables the extended probe; no hint changes old callers.
    sedsnet::memory_admission::set_probe(None);
    router.drain_queues_with_timeout(0).unwrap();
}

#[test]
fn compact_cached_relay_admits_only_reconstruction_before_cached_dispatch() {
    for endpoints in [1, 3] {
        cached_relay_endpoint_count(endpoints, false, true);
    }
}

// A captured gateway OOM occurred while constructing a full discovery reply.
// The old schema branch checked a fixed 8 KiB and skipped the learned graph.
static FIRST_SNAPSHOT_SCRATCH: AtomicUsize = AtomicUsize::new(0);

extern "C" fn reject_snapshot_scratch(additional: usize, _largest: usize) -> bool {
    let _ =
        FIRST_SNAPSHOT_SCRATCH.compare_exchange(0, additional, Ordering::SeqCst, Ordering::SeqCst);
    false
}

#[test]
fn router_full_schema_snapshot_admits_learned_graph_before_allocating() {
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let router = Router::new_with_clock(RouterConfig::default().with_sender("GB"), Box::new(|| 0));
    router.add_side_packed("radio", |_| Ok(()));
    let ingress = router.add_side_packed("can", |_| Ok(()));
    router
        .rx_from_side(
            &sedsnet::discovery::build_discovery_topology("PEER", 0, &large_snapshot_graph())
                .unwrap(),
            ingress,
        )
        .unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    let retained_routes = router.export_topology().routes;
    assert!(!retained_routes.is_empty());
    FIRST_SNAPSHOT_SCRATCH.store(0, Ordering::SeqCst);
    sedsnet::memory_admission::set_probe(Some(reject_snapshot_scratch));
    ALLOCATION_COUNT.with(|n| n.set(Some(0)));
    assert!(matches!(
        router.announce_discovery(),
        Err(TelemetryError::Io("memory pressure"))
    ));
    let allocations = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
    assert_eq!(allocations, 0, "refused snapshot allocated working storage");
    let scratch = FIRST_SNAPSHOT_SCRATCH.load(Ordering::SeqCst);
    assert!(
        scratch > 8192,
        "full schema bypassed retained graph: {scratch}"
    );
    sedsnet::memory_admission::set_probe(None);
    assert_eq!(router.export_topology().routes, retained_routes);
    router.announce_discovery().unwrap();
    router.drain_queues_with_timeout(0).unwrap();
}

#[test]
fn relay_full_schema_snapshot_admits_learned_graph_before_allocating() {
    use sedsnet::relay::{Relay, RelayConfig};
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let relay = Relay::new_with_config(RelayConfig::default().with_sender("GB"), Box::new(|| 0));
    relay.add_side_packed("radio", |_| Ok(()));
    let ingress = relay.add_side_packed("can", |_| Ok(()));
    relay
        .rx_from_side(
            ingress,
            sedsnet::discovery::build_discovery_topology("PEER", 0, &large_snapshot_graph())
                .unwrap(),
        )
        .unwrap();
    relay.drain_queues_with_timeout(0).unwrap();
    let retained_routes = relay.export_topology().routes;
    assert!(!retained_routes.is_empty());
    FIRST_SNAPSHOT_SCRATCH.store(0, Ordering::SeqCst);
    sedsnet::memory_admission::set_probe(Some(reject_snapshot_scratch));
    ALLOCATION_COUNT.with(|n| n.set(Some(0)));
    assert!(matches!(
        relay.announce_discovery(),
        Err(TelemetryError::Io("memory pressure"))
    ));
    let allocations = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
    assert_eq!(allocations, 0, "refused snapshot allocated working storage");
    let scratch = FIRST_SNAPSHOT_SCRATCH.load(Ordering::SeqCst);
    assert!(
        scratch > 8192,
        "full schema bypassed retained graph: {scratch}"
    );
    sedsnet::memory_admission::set_probe(None);
    assert_eq!(relay.export_topology().routes, retained_routes);
    relay.announce_discovery().unwrap();
    relay.drain_queues_with_timeout(0).unwrap();
}

#[test]
fn compressed_opaque_transit_uses_bounded_admission_on_router_and_relay() {
    use sedsnet::discovery::{
        TopologyBoardNode, build_discovery_announce, build_discovery_topology,
    };
    use sedsnet::relay::{Relay, RelaySideOptions};
    use sedsnet::router::{NetworkVariablePermissions, RouterSideOptions};
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep = register_endpoint_with_description("COMPRESSED_TRANSIT_SINK", "", false).unwrap();
    let ty = register_data_type_with_description(
        "COMPRESSED_TRANSIT_DATA",
        "",
        MessageElement::Static(256, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    let packet = |ts| {
        Packet::new(
            ty,
            &[ep],
            "COMPRESSED_TRANSIT_SOURCE",
            ts,
            Arc::<[u8]>::from([0u8; 256]),
        )
        .unwrap()
    };
    let raw = |ts| sedsnet::wire_format::pack_packet(&packet(ts));
    assert_ne!(
        raw(0)[0] & 1,
        0,
        "fixture must exercise actual zstd compression"
    );
    assert!(raw(0).len() <= 64);
    let topology = build_discovery_topology(
        "GS",
        0,
        &[TopologyBoardNode {
            sender_id: "GS".into(),
            reachable_endpoints: vec![ep],
            reachable_timesync_sources: vec![],
            connections: vec![],
        }],
    )
    .unwrap();
    // This test intentionally exercises retained compressed transit. Its sink
    // must advertise that codec; legacy/unknown sinks now require raw payloads.
    let mut capabilities = RouterSideOptions::default().link_capabilities();
    capabilities.flags |= sedsnet::discovery::LINK_CAPABILITY_PAYLOAD_COMPRESSION;
    let sink_address = sedsnet::discovery::build_discovery_address(
        "GS",
        0,
        &sedsnet::discovery::AddressAdvertisement {
            hostname: "GS".into(),
            address: 42,
            requested_address: 42,
            mode: sedsnet::discovery::ADDRESS_MODE_STATIC,
            state: sedsnet::discovery::ADDRESS_STATE_APPROVED,
            birth_ms: 1,
            owner_hash: 42,
            reachable_endpoints: vec![ep],
            reachable_network_variables: vec![],
            reachable_timesync_sources: vec![],
            link_capabilities: capabilities,
        },
    )
    .unwrap();
    let announce = build_discovery_announce("COMPRESSED_TRANSIT_SOURCE", 0, &[]).unwrap();
    let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
    let opts = RouterSideOptions::default();
    let ri = router.add_side_packed_with_options("can", |_| Ok(()), opts.clone());
    let router_out = Arc::new(std::sync::Mutex::new(Vec::new()));
    let out = router_out.clone();
    let ro = router.add_side_packed_with_options(
        "uart",
        move |b| {
            out.lock().unwrap().push(b.to_vec());
            Ok(())
        },
        opts,
    );
    router.rx_from_side(&sink_address, ro).unwrap();
    router.rx_from_side(&topology, ro).unwrap();
    router.rx_from_side(&announce, ri).unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    router.rx_packed_from_side(&raw(0), ri).unwrap();
    router_out.lock().unwrap().clear();

    let relay = Relay::new(Box::new(|| 0));
    let opts = RelaySideOptions::default();
    let li = relay.add_side_packed_with_options("can", |_| Ok(()), opts.clone());
    let relay_out = Arc::new(std::sync::Mutex::new(Vec::new()));
    let out = relay_out.clone();
    let lo = relay.add_side_packed_with_options(
        "uart",
        move |b| {
            out.lock().unwrap().push(b.to_vec());
            Ok(())
        },
        opts,
    );
    relay.rx_from_side(lo, sink_address).unwrap();
    relay.rx_from_side(lo, topology).unwrap();
    relay.rx_from_side(li, announce).unwrap();
    relay.drain_queues_with_timeout(0).unwrap();
    relay.rx_packed_from_side(li, &raw(0)).unwrap();
    relay.drain_queues_with_timeout(0).unwrap();
    relay_out.lock().unwrap().clear();
    CACHED_ACCEPTS.store(0, Ordering::Relaxed);
    sedsnet::memory_admission::set_probe_v2(Some(fragmented_cached_probe));
    for ts in 1..=32 {
        let bytes = raw(ts);
        router.rx_packed_queue_from_side(&bytes, ri).unwrap();
        router.drain_queues_with_timeout(0).unwrap();
        relay.rx_packed_from_side(li, &bytes).unwrap();
        relay.drain_queues_with_timeout(0).unwrap();
        for output in [&router_out, &relay_out] {
            let wire = output.lock().unwrap().pop().unwrap();
            // Small-packet transport may add the ordinary full wrapper even
            // with dictionaries disabled; the canonical payload must be exact.
            if wire.starts_with(b"SDT\x01") {
                let n = wire.len();
                assert_eq!(crc32fast::hash(&wire[..n - 4]).to_le_bytes(), wire[n - 4..]);
                assert_eq!(&wire[4..n - 4], bytes.as_ref());
            } else {
                assert_eq!(wire, bytes.as_ref());
            }
        }
    }
    assert!(CACHED_ACCEPTS.load(Ordering::Relaxed) >= 128);
    // Corruption still fails CRC validation; compression is never permission
    // to treat bytes as locally decoded or skip current role checks.
    let mut corrupt = raw(40).to_vec();
    let n = corrupt.len();
    corrupt[n - 1] ^= 1;
    assert!(router.rx_packed_queue_from_side(&corrupt, ri).is_err());
    assert!(relay.rx_packed_from_side(li, &corrupt).is_err());
    router
        .enable_network_variable(
            ty,
            NetworkVariablePermissions {
                read: true,
                write: true,
            },
        )
        .unwrap();
    assert!(matches!(
        router.rx_packed_queue_from_side(&raw(41), ri),
        Err(TelemetryError::Io("memory pressure"))
    ));
}
