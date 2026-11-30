//! Cached-transit bridges and relays forwarding without general scratch.

use super::*;

#[test]
fn cached_bridge_forwards_in_small_fragments_without_admitting_cold_work() {
    use sedsnet::discovery::{
        TopologyBoardNode, build_discovery_announce, build_discovery_topology,
    };
    use sedsnet::router::{NetworkVariablePermissions, RouterSideOptions};
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep = register_endpoint_with_description("CACHED_FRAGMENT_SINK", "", false).unwrap();
    let ty = register_data_type_with_description(
        "CACHED_FRAGMENT_DATA",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    let cold_ty = register_data_type_with_description(
        "COLD_FRAGMENT_DATA",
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
        "CACHED_FRAGMENT_CHURN",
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
    let before = sent.load(Ordering::Relaxed);
    CACHED_ACCEPTS.store(0, Ordering::Relaxed);
    sedsnet::memory_admission::set_probe_v2(Some(fragmented_cached_probe));
    for timestamp in 1..=32 {
        router
            .rx_packed_queue_from_side(
                &sedsnet::wire_format::pack_packet(&packet(timestamp)),
                ingress,
            )
            .unwrap();
        router.drain_queues_with_timeout(0).unwrap();
    }
    assert_eq!(sent.load(Ordering::Relaxed) - before, 32);
    assert!(CACHED_ACCEPTS.load(Ordering::Relaxed) >= 64); // Handoff and dispatch both verify the cache.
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
fn standalone_relay_uses_cached_scratch_and_rechecks_expired_routes() {
    for endpoint_count in [1, 3] {
        for inline_contract in [false, true] {
            cached_relay_endpoint_count(endpoint_count, inline_contract, false);
        }
    }
}

#[test]
fn repeated_topology_merge_reuses_retained_nodes_without_scratch_allocations() {
    let _lock = TEST_LOCK.lock().unwrap();
    use sedsnet::discovery::{TopologyBoardNode, merge_topology_boards};
    let board = |name: &str, endpoints: Vec<sedsnet::config::DataEndpoint>| TopologyBoardNode {
        sender_id: name.into(),
        reachable_endpoints: endpoints,
        reachable_timesync_sources: vec!["UTC".into()],
        connections: vec!["GS".into()],
    };
    let mut retained = vec![
        board("AB", vec![sedsnet::config::DataEndpoint(5)]),
        board("VB", vec![sedsnet::config::DataEndpoint(6)]),
    ];
    let refresh = retained.clone();
    ALLOCATION_COUNT.with(|n| n.set(Some(0)));
    let started = std::time::Instant::now();
    for _ in 0..1000 {
        merge_topology_boards(&mut retained, &refresh);
    }
    let elapsed = started.elapsed();
    let count = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
    println!(
        "unchanged topology: {count} allocations; host nanoseconds per merge: {}",
        elapsed.as_nanos() / 1000
    );
    assert_eq!(
        count, 0,
        "unchanged topology cloned retained nodes or duplicate strings"
    );
    assert_eq!(retained, refresh);
    // Keep last-wins destination semantics, union source duplicates, and
    // normalize ordering/self connections without losing any new reachability.
    retained.insert(0, board("AB", vec![sedsnet::config::DataEndpoint(9)]));
    let mut updates = vec![
        board("AB", vec![sedsnet::config::DataEndpoint(7)]),
        board("AB", vec![sedsnet::config::DataEndpoint(8)]),
        board("FC", vec![]),
    ];
    updates[0].connections.push("AB".into());
    merge_topology_boards(&mut retained, &updates);
    assert_eq!(
        retained
            .iter()
            .map(|n| n.sender_id.as_str())
            .collect::<Vec<_>>(),
        vec!["AB", "FC", "VB"]
    );
    assert_eq!(
        retained[0].reachable_endpoints,
        vec![
            sedsnet::config::DataEndpoint(5),
            sedsnet::config::DataEndpoint(7),
            sedsnet::config::DataEndpoint(8)
        ]
    );
    assert_eq!(retained[0].connections, vec!["GS"]);
    assert_eq!(retained[0].reachable_timesync_sources, vec!["UTC"]);
}

#[test]
fn cached_two_and_three_endpoint_bridges_forward_without_general_scratch() {
    for endpoint_count in [2, 3] {
        for inline_contract in [false, true] {
            cached_multi_endpoint_bridge(endpoint_count, inline_contract);
        }
    }
}

fn cached_multi_endpoint_bridge(endpoint_count: usize, inline_contract: bool) {
    use sedsnet::discovery::{
        TopologyBoardNode, build_discovery_announce, build_discovery_topology,
    };
    use sedsnet::router::{NetworkVariablePermissions, RouterSideOptions};
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let suffix = format!("{endpoint_count}_{inline_contract}");
    let ep = register_endpoint_with_description(
        &format!("CACHED_MULTI_FRAGMENT_SINK_{suffix}"),
        "",
        false,
    )
    .unwrap();
    let ep2 =
        register_endpoint_with_description(&format!("CACHED_MULTI_SD_CARD_{suffix}"), "", false)
            .unwrap();
    let ep3 =
        register_endpoint_with_description(&format!("CACHED_MULTI_HEARTBEAT_{suffix}"), "", false)
            .unwrap();
    let endpoints = &([ep, ep2, ep3])[..endpoint_count];
    let ty = register_data_type_with_description(
        &format!("CACHED_MULTI_FRAGMENT_DATA_{suffix}"),
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        endpoints,
        ReliableMode::None,
        0,
    )
    .unwrap();
    let cold_ty = register_data_type_with_description(
        &format!("COLD_MULTI_FRAGMENT_DATA_{suffix}"),
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        endpoints,
        ReliableMode::None,
        0,
    )
    .unwrap();
    let sent = Arc::new(AtomicUsize::new(0));
    let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
    let opts = RouterSideOptions::default()
        .with_small_packet_transport(64)
        .with_point_to_point();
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
    let packet =
        |timestamp| Packet::from_f32_slice(ty, &[timestamp as f32], endpoints, timestamp).unwrap();
    let wire =
        |timestamp| cached_inline_test_wire(&packet(timestamp), inline_contract.then_some((1, 1)));
    let warm = wire(0);
    router.rx_packed_from_side(&warm, ingress).unwrap();
    assert_eq!(wire(0)[0] & 4 != 0, inline_contract);
    let mismatched = cached_inline_test_wire(&packet(90), Some((2, 4)));
    let before = sent.load(Ordering::Relaxed);
    CACHED_ACCEPTS.store(0, Ordering::Relaxed);
    sedsnet::memory_admission::set_probe_v2(Some(fragmented_cached_probe));
    for timestamp in 1..=32 {
        router
            .rx_packed_queue_from_side(&wire(timestamp), ingress)
            .unwrap();
        router.drain_queues_with_timeout(0).unwrap();
    }
    assert_eq!(sent.load(Ordering::Relaxed) - before, 32);
    assert!(matches!(
        router.rx_packed_queue_from_side(&mismatched, ingress),
        Err(TelemetryError::Io("memory pressure"))
    ));
    assert!(CACHED_ACCEPTS.load(Ordering::Relaxed) >= 64); // Handoff and dispatch both verify the cache.
    let cold = Packet::from_f32_slice(cold_ty, &[1.0], endpoints, 99).unwrap();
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
        .rx_packed_queue_from_side(&wire(100), ingress)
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
