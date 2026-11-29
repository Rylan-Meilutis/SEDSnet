//! Status ingress reclaiming bulk work while preserving control traffic.

use super::*;

static CONTROL_HEADROOM_CALLS: AtomicUsize = AtomicUsize::new(0);

extern "C" fn headroom_after_two_bulk_evictions(_: usize, _: usize) -> bool {
    CONTROL_HEADROOM_CALLS.fetch_add(1, Ordering::Relaxed) >= 2
}

#[test]
fn router_status_ingress_reclaims_bulk_but_preserves_control() {
    for compact in [false, true] {
        router_status_reclaim(compact);
    }
}

fn router_status_reclaim(compact: bool) {
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep =
        register_endpoint_with_description(&format!("CONTROL_RECLAIM_LOCAL_{compact}"), "", false)
            .unwrap();
    let make_type = |name: &str, priority| {
        register_data_type_with_description(
            name,
            "",
            MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
            &[ep],
            ReliableMode::None,
            priority,
        )
        .unwrap()
    };
    let bulk = make_type(&format!("CONTROL_RECLAIM_BULK_{compact}"), 0);
    let status = make_type(&format!("CONTROL_RECLAIM_STATUS_{compact}"), 200);
    let protected = make_type(&format!("CONTROL_RECLAIM_PROTECTED_{compact}"), 201);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let output = seen.clone();
    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            ep,
            move |packet| {
                output.lock().unwrap().push(packet.data_type());
                Ok(())
            },
        )]),
        Box::new(|| 0),
    );
    let opts = if compact {
        sedsnet::router::RouterSideOptions::default()
            .with_small_packet_transport(128)
            .with_point_to_point()
    } else {
        sedsnet::router::RouterSideOptions::default()
    };
    let side = router.add_side_packed_with_options("can", |_| Ok(()), opts);
    let packet = Packet::from_f32_slice(status, &[4.0], &[ep], 4).unwrap();
    let bytes = if compact {
        let (full, compact) = compact_status_frames(&packet);
        router.rx_packed_from_side(&full, side).unwrap();
        seen.lock().unwrap().clear();
        compact
    } else {
        sedsnet::wire_format::pack_packet(&packet).to_vec()
    };
    for (ty, time) in [(bulk, 1), (bulk, 2), (protected, 3)] {
        router
            .tx_queue(Packet::from_f32_slice(ty, &[time as f32], &[ep], time).unwrap())
            .unwrap();
    }
    CONTROL_HEADROOM_CALLS.store(0, Ordering::Relaxed);
    sedsnet::memory_admission::set_probe(Some(headroom_after_two_bulk_evictions));
    router.rx_packed_from_side(&bytes, side).unwrap();
    sedsnet::memory_admission::set_probe(None);
    router.drain_queues_with_timeout(0).unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![status, protected]);
    // A CRC-corrupt high-priority frame must not evict anything.
    seen.lock().unwrap().clear();
    router
        .tx_queue(Packet::from_f32_slice(bulk, &[5.0], &[ep], 5).unwrap())
        .unwrap();
    let mut invalid = bytes.to_vec();
    *invalid.last_mut().unwrap() ^= 1;
    ALLOW.store(false, Ordering::Relaxed);
    sedsnet::memory_admission::set_probe(Some(probe));
    assert!(router.rx_packed_from_side(&invalid, side).is_err());
    sedsnet::memory_admission::set_probe(None);
    router.drain_queues_with_timeout(0).unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![bulk]);
}

#[test]
fn relay_status_ingress_reclaims_bulk_but_preserves_control() {
    for compact in [false, true] {
        relay_status_reclaim(compact);
    }
}

fn relay_status_reclaim(compact: bool) {
    use sedsnet::discovery::{TopologyBoardNode, build_discovery_topology};
    use sedsnet::relay::Relay;
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep = register_endpoint_with_description(
        &format!("RELAY_CONTROL_RECLAIM_SINK_{compact}"),
        "",
        false,
    )
    .unwrap();
    let make_type = |name: &str, priority| {
        register_data_type_with_description(
            name,
            "",
            MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
            &[ep],
            ReliableMode::None,
            priority,
        )
        .unwrap()
    };
    let bulk = make_type(&format!("RELAY_CONTROL_RECLAIM_BULK_{compact}"), 0);
    let status = make_type(&format!("RELAY_CONTROL_RECLAIM_STATUS_{compact}"), 200);
    let protected = make_type(&format!("RELAY_CONTROL_RECLAIM_PROTECTED_{compact}"), 201);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let output = seen.clone();
    let relay = Relay::new(Box::new(|| 0));
    let opts = if compact {
        sedsnet::relay::RelaySideOptions::default()
            .with_small_packet_transport(128)
            .with_point_to_point()
    } else {
        sedsnet::relay::RelaySideOptions::default()
    };
    let ingress = relay.add_side_packed_with_options("can", |_| Ok(()), opts);
    let egress = relay.add_side_packed("uart", move |bytes| {
        let packet = sedsnet::wire_format::unpack_packet(bytes)?;
        if [bulk, status, protected].contains(&packet.data_type()) {
            output.lock().unwrap().push(packet.data_type());
        }
        Ok(())
    });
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
    let packet = Packet::from_f32_slice(status, &[4.0], &[ep], 4).unwrap();
    let bytes = if compact {
        let (full, compact) = compact_status_frames(&packet);
        relay.rx_packed_from_side(ingress, &full).unwrap();
        relay.drain_queues_with_timeout(0).unwrap();
        seen.lock().unwrap().clear();
        compact
    } else {
        sedsnet::wire_format::pack_packet(&packet).to_vec()
    };
    for (ty, time) in [(bulk, 1), (bulk, 2), (protected, 3)] {
        relay
            .rx_from_side(
                ingress,
                Packet::from_f32_slice(ty, &[time as f32], &[ep], time).unwrap(),
            )
            .unwrap();
    }
    CONTROL_HEADROOM_CALLS.store(0, Ordering::Relaxed);
    sedsnet::memory_admission::set_probe(Some(headroom_after_two_bulk_evictions));
    relay.rx_packed_from_side(ingress, &bytes).unwrap();
    sedsnet::memory_admission::set_probe(None);
    relay.drain_queues_with_timeout(0).unwrap();
    let got = seen.lock().unwrap();
    assert_eq!(got.len(), 2);
    assert!(got.contains(&status) && got.contains(&protected) && !got.contains(&bulk));
    drop(got);
    seen.lock().unwrap().clear();
    relay
        .rx_from_side(
            ingress,
            Packet::from_f32_slice(bulk, &[5.0], &[ep], 5).unwrap(),
        )
        .unwrap();
    let mut invalid = bytes.to_vec();
    *invalid.last_mut().unwrap() ^= 1;
    ALLOW.store(false, Ordering::Relaxed);
    sedsnet::memory_admission::set_probe(Some(probe));
    assert!(relay.rx_packed_from_side(ingress, &invalid).is_err());
    sedsnet::memory_admission::set_probe(None);
    relay.drain_queues_with_timeout(0).unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        vec![bulk],
        "corrupt compact control reclaimed unrelated traffic"
    );
}

#[test]
fn managed_subscription_request_avoids_full_schema_scratch() {
    use sedsnet::discovery::build_managed_variable_request;
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep = register_endpoint_with_description("SUBSCRIPTION_HEADROOM_SINK", "", false).unwrap();
    let ty = register_data_type_with_description(
        "SUBSCRIPTION_HEADROOM_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    extern "C" fn subscription_headroom(additional: usize, largest: usize) -> bool {
        additional <= 5000 && largest <= 2048
    }
    let router = Router::new_with_clock(RouterConfig::default().with_sender("GB"), Box::new(|| 0));
    let side = router.add_side_packed("uart", |_| Ok(()));
    sedsnet::memory_admission::set_probe(Some(subscription_headroom));
    for time in 1..=3 {
        let packet = build_managed_variable_request("GS", time, ty).unwrap();
        let bytes = sedsnet::wire_format::pack_packet(&packet);
        router.rx_packed_from_side(&bytes, side).unwrap();
    }
    assert!(
        router
            .export_topology()
            .routes
            .iter()
            .any(|route| route.side_id == side && route.reachable_network_variables.contains(&ty))
    );
}

#[test]
fn relay_forwards_subscription_request_without_schema_scratch() {
    use sedsnet::discovery::build_managed_variable_request;
    use sedsnet::relay::Relay;
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep =
        register_endpoint_with_description("RELAY_SUBSCRIPTION_HEADROOM_SINK", "", false).unwrap();
    let ty = register_data_type_with_description(
        "RELAY_SUBSCRIPTION_HEADROOM_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    let sent = Arc::new(AtomicUsize::new(0));
    let output = sent.clone();
    let relay = Relay::new(Box::new(|| 0));
    let side = relay.add_side_packed("upstream", |_| Ok(()));
    relay.add_side_packed("downstream", move |bytes| {
        if sedsnet::wire_format::peek_envelope(bytes)?.ty
            == sedsnet::config::DataType::ManagedVariableRequest
        {
            output.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    });
    extern "C" fn subscription_headroom(additional: usize, largest: usize) -> bool {
        additional <= 5000 && largest <= 2048
    }
    sedsnet::memory_admission::set_probe(Some(subscription_headroom));
    let packet = build_managed_variable_request("GS", 1, ty).unwrap();
    relay
        .rx_packed_from_side(side, &sedsnet::wire_format::pack_packet(&packet))
        .unwrap();
    relay.drain_queues_with_timeout(0).unwrap();
    assert_eq!(sent.load(Ordering::Relaxed), 1);
}

#[test]
fn topology_summary_does_not_copy_repeated_sources_or_endpoints() {
    use sedsnet::discovery::{TopologyBoardNode, summarize_topology_boards};
    let _lock = TEST_LOCK.lock().unwrap();
    let ep = register_endpoint_with_description("SUMMARY_UNIQUE_SINK", "", false).unwrap();
    let board = TopologyBoardNode {
        sender_id: "BOARD".into(),
        reachable_endpoints: vec![ep, sedsnet::config::DataEndpoint::Discovery],
        reachable_timesync_sources: vec!["UTC".into()],
        connections: vec![],
    };
    let boards = vec![board; 1000];
    ALLOCATION_COUNT.with(|count| count.set(Some(0)));
    let (endpoints, sources) = summarize_topology_boards(&boards);
    let count = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
    assert!(count <= 6, "summary duplicated repeated fields: {count}");
    assert_eq!(endpoints, vec![ep]);
    assert_eq!(sources, vec!["UTC"]);
}

#[test]
fn topology_updates_move_new_nodes_and_do_not_clone_retained_graphs() {
    use sedsnet::discovery::{DiscoveryTopologyUpdate, TopologyBoardNode, apply_topology_update};
    let _lock = TEST_LOCK.lock().unwrap();
    let board = |name: &str, ep| TopologyBoardNode {
        sender_id: name.into(),
        reachable_endpoints: vec![sedsnet::config::DataEndpoint(ep)],
        reachable_timesync_sources: vec!["UTC".into()],
        connections: vec!["GS".into()],
    };
    let mut retained = vec![board("AB", 5), board("VB", 6)];
    // Prepare input outside the measured region: decoding already owns it.
    let updates: Vec<_> = (0..1000)
        .map(|i| DiscoveryTopologyUpdate {
            incremental: i % 2 == 0,
            boards: retained.clone(),
            removed: vec![],
        })
        .collect();
    ALLOCATION_COUNT.with(|n| n.set(Some(0)));
    for update in updates {
        assert!(!apply_topology_update(&mut retained, update));
    }
    let count = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
    assert_eq!(count, 0, "unchanged update copied the retained graph");
    let update = DiscoveryTopologyUpdate {
        incremental: true,
        boards: vec![board("VB", 7), board("FC", 8)],
        removed: vec!["AB".into(), "VB".into()],
    };
    retained.reserve(1);
    ALLOCATION_COUNT.with(|n| n.set(Some(0)));
    assert!(apply_topology_update(&mut retained, update));
    let count = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
    assert_eq!(count, 0, "decoded replacement buffers were copied");
    assert_eq!(
        retained
            .iter()
            .map(|n| n.sender_id.as_str())
            .collect::<Vec<_>>(),
        vec!["FC", "VB"]
    );
    assert_eq!(
        retained[1].reachable_endpoints,
        vec![sedsnet::config::DataEndpoint(7)]
    );
    // Removing and replacing the same node with identical content is unchanged.
    let same = retained[1].clone();
    assert!(!apply_topology_update(
        &mut retained,
        DiscoveryTopologyUpdate {
            incremental: true,
            boards: vec![same],
            removed: vec!["VB".into()],
        }
    ));
    assert!(apply_topology_update(
        &mut retained,
        DiscoveryTopologyUpdate {
            incremental: false,
            boards: vec![],
            removed: vec![],
        }
    ));
    assert!(retained.is_empty());
}
