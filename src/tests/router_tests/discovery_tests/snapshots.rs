//! Topology export, unacked snapshots and router side removal.

use super::*;

#[test]
fn router_exports_topology_and_adaptive_discovery_schedule() {
    ensure_topology_test_schema();

    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            |_pkt| Ok(()),
        )]),
        StepClock::new_box(0, 0),
    );
    let side_a = router.add_side_packet("A", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let discovery_pkt =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("SD_CARD")]).unwrap();
    router.rx_from_side(&discovery_pkt, side_a).unwrap();

    let snap_before = router.export_topology();
    assert_eq!(
        snap_before.advertised_endpoints,
        vec![DataEndpoint::named("SD_CARD"), DataEndpoint::named("RADIO")]
    );
    assert_eq!(snap_before.routes.len(), 1);
    assert_eq!(snap_before.routes[0].side_name, "A");
    assert_eq!(
        snap_before.current_announce_interval_ms,
        DISCOVERY_FAST_INTERVAL_MS
    );

    assert!(router.poll_discovery().unwrap());

    let snap_after = router.export_topology();
    assert_eq!(snap_after.next_announce_ms, DISCOVERY_FAST_INTERVAL_MS);
    assert!(snap_after.current_announce_interval_ms >= DISCOVERY_FAST_INTERVAL_MS);
}

#[test]
fn router_does_not_stack_periodic_discovery_behind_an_unacked_snapshot() {
    ensure_topology_test_schema();
    let now_ms = Arc::new(AtomicU64::new(0));
    let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let sent_cb = sent.clone();
    let router = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    router.add_side_packed_with_options(
        "radio",
        move |bytes| {
            sent_cb.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: true,
            ..RouterSideOptions::default()
        },
    );

    assert!(router.poll_discovery().unwrap());
    router.process_all_queues().unwrap();
    let first_count = sent.lock().unwrap().len();
    assert!(first_count > 0);

    now_ms.store(DISCOVERY_FAST_INTERVAL_MS, Ordering::SeqCst);
    assert!(!router.poll_discovery().unwrap());
}

#[test]
fn router_unacked_schema_blocks_only_the_affected_side() {
    ensure_topology_test_schema();
    let now_ms = Arc::new(AtomicU64::new(0));
    let reliable_seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let best_effort_seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let reliable_seen_c = reliable_seen.clone();
    let best_effort_seen_c = best_effort_seen.clone();
    let router = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    let held_side = router.add_side_packed_with_options(
        "reliable_radio",
        move |bytes| {
            reliable_seen_c.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: true,
            ..RouterSideOptions::default()
        },
    );
    router.add_side_packed_with_options(
        "best_effort_umbilical",
        move |bytes| {
            best_effort_seen_c.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions::default(),
    );

    assert!(router.poll_discovery().unwrap());
    router.process_all_queues().unwrap();
    let held_schema = router.test_hold_schema_owner(held_side, 0).unwrap();
    let blocked_count = |frames: &Vec<Vec<u8>>| {
        frames
            .iter()
            .filter(|bytes| {
                let info = crate::wire_format::peek_frame_info(bytes).unwrap();
                info.reliable
                    .is_some_and(|h| h.flags & crate::wire_format::RELIABLE_FLAG_UNSEQUENCED == 0)
            })
            .count()
    };
    let reliable_first = blocked_count(&reliable_seen.lock().unwrap());
    let best_effort_first = best_effort_seen.lock().unwrap().len();
    assert!(reliable_first > 0);
    assert!(best_effort_first > 0);

    // A real topology change must propagate despite another side waiting for an ACK.
    router.add_side_packet("new_side", |_pkt| Ok(()));
    now_ms.store(DISCOVERY_FAST_INTERVAL_MS, Ordering::SeqCst);
    assert!(router.poll_discovery().unwrap());
    // Drain only the newly queued snapshot; do not turn this routing
    // assertion into a reliable-retransmit timing test.
    now_ms.store(0, Ordering::SeqCst);
    router.process_tx_queue().unwrap();
    assert_eq!(
        blocked_count(&reliable_seen.lock().unwrap()),
        reliable_first
    );
    assert!(router.test_schema_owner_current(held_side, &held_schema));
    assert!(best_effort_seen.lock().unwrap().len() > best_effort_first);
}

#[test]
fn relay_does_not_stack_periodic_discovery_behind_an_unacked_snapshot() {
    let now_ms = Arc::new(AtomicU64::new(0));
    let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let sent_cb = sent.clone();
    let relay = Relay::new(Box::new(SharedClock {
        now_ms: now_ms.clone(),
    }));
    relay.add_side_packed_with_options(
        "radio",
        move |bytes| {
            sent_cb.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RelaySideOptions {
            reliable_enabled: true,
            ..RelaySideOptions::default()
        },
    );

    assert!(relay.poll_discovery().unwrap());
    relay.process_all_queues().unwrap();
    let first_count = sent.lock().unwrap().len();
    assert!(first_count > 0);

    now_ms.store(DISCOVERY_FAST_INTERVAL_MS, Ordering::SeqCst);
    assert!(!relay.poll_discovery().unwrap());
}

#[test]
fn relay_unacked_schema_blocks_only_the_affected_side() {
    let now_ms = Arc::new(AtomicU64::new(0));
    let reliable_seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let best_effort_seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let reliable_seen_c = reliable_seen.clone();
    let best_effort_seen_c = best_effort_seen.clone();
    let relay = Relay::new(Box::new(SharedClock {
        now_ms: now_ms.clone(),
    }));
    let held_side = relay.add_side_packed_with_options(
        "reliable_radio",
        move |bytes| {
            reliable_seen_c.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RelaySideOptions {
            reliable_enabled: true,
            ..RelaySideOptions::default()
        },
    );
    relay.add_side_packed_with_options(
        "best_effort_umbilical",
        move |bytes| {
            best_effort_seen_c.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RelaySideOptions::default(),
    );

    assert!(relay.poll_discovery().unwrap());
    relay.process_all_queues().unwrap();
    let held_schema = relay.test_hold_schema_owner(held_side, 0).unwrap();
    let blocked_count = |frames: &Vec<Vec<u8>>| {
        frames
            .iter()
            .filter(|bytes| {
                let info = crate::wire_format::peek_frame_info(bytes).unwrap();
                info.reliable
                    .is_some_and(|h| h.flags & crate::wire_format::RELIABLE_FLAG_UNSEQUENCED == 0)
            })
            .count()
    };
    let reliable_first = blocked_count(&reliable_seen.lock().unwrap());
    let best_effort_first = best_effort_seen.lock().unwrap().len();
    assert!(reliable_first > 0);
    assert!(best_effort_first > 0);

    // A real topology change must propagate despite another side waiting for an ACK.
    relay.add_side_packet("new_side", |_pkt| Ok(()));
    now_ms.store(DISCOVERY_FAST_INTERVAL_MS, Ordering::SeqCst);
    assert!(relay.poll_discovery().unwrap());
    now_ms.store(0, Ordering::SeqCst);
    relay.process_tx_queue().unwrap();
    assert_eq!(
        blocked_count(&reliable_seen.lock().unwrap()),
        reliable_first
    );
    assert!(relay.test_schema_owner_current(held_side, &held_schema));
    assert!(best_effort_seen.lock().unwrap().len() > best_effort_first);
}

#[test]
fn router_exports_board_graph_and_tracks_transitive_endpoint_holders() {
    ensure_topology_test_schema();

    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side_a = router.add_side_packet("A", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let topology = vec![
        TopologyBoardNode {
            sender_id: "REMOTE_A".to_string(),
            reachable_endpoints: vec![
                DataEndpoint::named("SD_CARD"),
                DataEndpoint::TimeSync,
                DataEndpoint::TelemetryError,
            ],
            reachable_timesync_sources: Vec::new(),
            connections: vec!["SENSOR_B".to_string()],
        },
        TopologyBoardNode {
            sender_id: "SENSOR_B".to_string(),
            reachable_endpoints: vec![DataEndpoint::named("RADIO")],
            reachable_timesync_sources: Vec::new(),
            connections: vec!["REMOTE_A".to_string()],
        },
    ];
    let topology_pkt = build_discovery_topology("REMOTE_A", 0, &topology).unwrap();
    router.rx_from_side(&topology_pkt, side_a).unwrap();

    let snap = router.export_topology();
    assert_eq!(snap.routes.len(), 1);
    assert_eq!(snap.routes[0].announcers.len(), 1);
    assert_eq!(snap.routes[0].announcers[0].sender_id, "REMOTE_A");
    assert!(
        snap.routes[0].announcers[0]
            .routers
            .iter()
            .any(|board| board.sender_id == "SENSOR_B"
                && board.reachable_endpoints == vec![DataEndpoint::named("RADIO")])
    );
    assert!(
        snap.routers
            .iter()
            .any(|board| board.sender_id == "SENSOR_B"
                && board.connections.contains(&"REMOTE_A".to_string()))
    );
    assert!(
        snap.links
            .iter()
            .any(|link| link.source == "REMOTE_A" && link.target == "SENSOR_B")
    );

    assert!(
        snap.advertised_endpoints
            .contains(&DataEndpoint::named("RADIO")),
        "transitive endpoint holders should contribute to exported reachability"
    );
    assert!(!snap.advertised_endpoints.contains(&DataEndpoint::TimeSync));
    assert!(
        !snap
            .advertised_endpoints
            .contains(&DataEndpoint::TelemetryError)
    );
}

#[test]
fn discovery_leave_prunes_client_topology_and_stats_immediately() {
    ensure_topology_test_schema();

    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side_a = router.add_side_packet("A", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let discovery_pkt =
        build_discovery_announce("LEAVING_NODE", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    router.rx_from_side(&discovery_pkt, side_a).unwrap();
    let stats = router.client_stats("LEAVING_NODE").unwrap();
    assert!(stats.connected);
    assert_eq!(stats.side_names, vec!["A"]);
    assert_eq!(
        stats.reachable_endpoints,
        vec![DataEndpoint::named("RADIO")]
    );

    let leave = crate::discovery::build_discovery_leave("LEAVING_NODE", 1).unwrap();
    router.rx_from_side(&leave, side_a).unwrap();

    assert!(router.client_stats("LEAVING_NODE").is_none());
    assert!(
        !router
            .export_topology()
            .routers
            .iter()
            .any(|board| board.sender_id == "LEAVING_NODE")
    );
}

#[test]
fn router_remove_side_stops_transmit_and_rejects_removed_ingress() {
    crate::tests::ensure_common_test_schema();
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();

    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side_a = router.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    router.remove_side(side_a).unwrap();

    let msg = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    router.tx(msg.clone()).unwrap();

    assert!(seen_a.lock().unwrap().is_empty());
    assert_eq!(seen_b.lock().unwrap().len(), 1);
    match router.rx_from_side(&msg, side_a) {
        Err(TelemetryError::HandlerError(msg)) => {
            assert!(msg.contains("invalid side id"));
        }
        other => panic!("expected invalid removed side error, got {other:?}"),
    }
}

#[test]
fn router_remove_side_updates_discovery_routes_and_announces_remaining_topology() {
    crate::tests::ensure_common_test_schema();
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();

    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            |_pkt| Ok(()),
        )]),
        zero_clock(),
    );
    let side_a = router.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    let discovery_pkt =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("SD_CARD")]).unwrap();
    router.rx_from_side(&discovery_pkt, side_a).unwrap();
    assert_eq!(router.export_topology().routes.len(), 1);

    // Publish the addition first so the remaining side has a precise
    // baseline from which to emit a removal delta.
    assert!(router.poll_discovery().unwrap());
    router.process_tx_queue().unwrap();

    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();
    router.remove_side(side_a).unwrap();

    let snap = router.export_topology();
    assert!(snap.routes.is_empty());
    assert_eq!(
        snap.advertised_endpoints,
        vec![DataEndpoint::named("RADIO")]
    );
    assert!(router.poll_discovery().unwrap());
    router.process_tx_queue().unwrap();

    assert!(seen_a.lock().unwrap().is_empty());
    let b_pkts = seen_b.lock().unwrap().clone();
    let announce = b_pkts
        .iter()
        .find(|pkt| pkt.data_type() == DataType::DiscoveryAddress)
        .unwrap();
    let eps = crate::discovery::decode_discovery_address(announce)
        .unwrap()
        .reachable_endpoints;
    assert_eq!(eps, vec![DataEndpoint::named("RADIO")]);
    let update = b_pkts
        .iter()
        .find(|pkt| pkt.data_type() == DataType::DiscoveryTopology)
        .map(crate::discovery::decode_discovery_topology_update)
        .transpose()
        .unwrap()
        .expect("removal must emit an incremental topology update");
    assert!(update.incremental);
    assert!(update.removed.iter().any(|sender| sender == "REMOTE_A"));
}

#[test]
fn router_can_suppress_detailed_topology_on_a_constrained_side() {
    ensure_topology_test_schema();
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();
    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            |_pkt| Ok(()),
        )]),
        zero_clock(),
    );
    let side = router.add_side_packet("constrained", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router
        .set_typed_route(None, DataType::DiscoveryTopology, side, false)
        .unwrap();

    assert!(router.poll_discovery().unwrap());
    router.process_tx_queue().unwrap();

    let packets = seen.lock().unwrap();
    assert!(
        packets
            .iter()
            .any(|pkt| pkt.data_type() == DataType::DiscoveryAddress)
    );
    assert!(
        !packets
            .iter()
            .any(|pkt| pkt.data_type() == DataType::DiscoveryTopology)
    );
}
