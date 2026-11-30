//! Discovery-driven route selection for best-effort and reliable traffic.

use super::*;

#[test]
fn router_uses_discovery_routes_for_outbound_packets() {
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

    let discovery_pkt =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    router.rx_from_side(&discovery_pkt, side_a).unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    let msg = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    router.tx(msg).unwrap();

    let got_a = seen_a.lock().unwrap().clone();
    let got_b = seen_b.lock().unwrap().clone();
    assert_eq!(
        count_packets_of_type(&got_a, DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&got_b, DataType::named("GPS_DATA")),
        0
    );
}

#[test]
fn router_prefers_direct_topology_path_over_reflected_route() {
    ensure_topology_test_schema();
    let direct_seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let reflected_seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let direct_seen_c = direct_seen.clone();
    let reflected_seen_c = reflected_seen.clone();
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let direct = router.add_side_packet("UMBILICAL", move |packet| {
        direct_seen_c.lock().unwrap().push(packet.clone());
        Ok(())
    });
    let reflected = router.add_side_packet("ROCKET", move |packet| {
        reflected_seen_c.lock().unwrap().push(packet.clone());
        Ok(())
    });
    let endpoint = DataEndpoint::named("RADIO");

    for (side, announcer, boards) in [
        (
            direct,
            "GATEWAY",
            vec![
                TopologyBoardNode {
                    sender_id: "GATEWAY".into(),
                    reachable_endpoints: vec![],
                    reachable_timesync_sources: vec![],
                    connections: vec!["VALVE".into()],
                },
                TopologyBoardNode {
                    sender_id: "VALVE".into(),
                    reachable_endpoints: vec![endpoint],
                    reachable_timesync_sources: vec![],
                    connections: vec!["GATEWAY".into()],
                },
            ],
        ),
        (
            reflected,
            "RF",
            vec![
                TopologyBoardNode {
                    sender_id: "RF".into(),
                    reachable_endpoints: vec![],
                    reachable_timesync_sources: vec![],
                    connections: vec!["GROUND".into()],
                },
                TopologyBoardNode {
                    sender_id: "GROUND".into(),
                    reachable_endpoints: vec![],
                    reachable_timesync_sources: vec![],
                    connections: vec!["RF".into(), "GATEWAY".into()],
                },
                TopologyBoardNode {
                    sender_id: "GATEWAY".into(),
                    reachable_endpoints: vec![],
                    reachable_timesync_sources: vec![],
                    connections: vec!["GROUND".into(), "VALVE".into()],
                },
                TopologyBoardNode {
                    sender_id: "VALVE".into(),
                    reachable_endpoints: vec![endpoint],
                    reachable_timesync_sources: vec![],
                    connections: vec!["GATEWAY".into()],
                },
            ],
        ),
    ] {
        router
            .rx_from_side(
                &build_discovery_announce(announcer, 1, &[endpoint]).unwrap(),
                side,
            )
            .unwrap();
        router
            .rx_from_side(
                &build_discovery_topology(announcer, 2, &boards).unwrap(),
                side,
            )
            .unwrap();
    }
    direct_seen.lock().unwrap().clear();
    reflected_seen.lock().unwrap().clear();

    router
        .tx(Packet::new(
            DataType::named("GPS_DATA"),
            &[endpoint],
            "GROUND",
            3,
            Arc::from([0u8; 12]),
        )
        .unwrap())
        .unwrap();

    assert_eq!(
        count_packets_of_type(&direct_seen.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&reflected_seen.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );
}

#[test]
fn discovery_uses_split_horizon_for_reachable_endpoints() {
    ensure_topology_test_schema();
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side_a = router.add_side_packet("A", move |pkt: &Packet| {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router.add_side_packet("B", move |pkt: &Packet| {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    router
        .rx_from_side(
            &build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
            side_a,
        )
        .unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();
    router.announce_discovery().unwrap();
    router.process_all_queues().unwrap();

    let decode_address = |packets: &Arc<Mutex<Vec<Packet>>>| {
        let guard = packets.lock().unwrap();
        let packet = guard
            .iter()
            .find(|pkt| pkt.data_type() == DataType::DiscoveryAddress)
            .unwrap();
        crate::discovery::decode_discovery_address(packet).unwrap()
    };
    assert!(
        !decode_address(&seen_a)
            .reachable_endpoints
            .contains(&DataEndpoint::named("RADIO"))
    );
    assert!(
        decode_address(&seen_b)
            .reachable_endpoints
            .contains(&DataEndpoint::named("RADIO"))
    );
}

#[test]
fn discovery_advertisements_are_republished_hop_by_hop() {
    ensure_topology_test_schema();
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b_c = seen_b.clone();
    let router =
        Router::new_with_clock(RouterConfig::default().with_sender("BRIDGE"), zero_clock());
    let side_a = router.add_side_packet("A", |_packet| Ok(()));
    router.add_side_packet("B", move |packet| {
        seen_b_c.lock().unwrap().push(packet.clone());
        Ok(())
    });
    let remote_topology = vec![TopologyBoardNode {
        sender_id: "REMOTE_A".into(),
        reachable_endpoints: vec![DataEndpoint::named("RADIO")],
        reachable_timesync_sources: vec![],
        connections: vec![],
    }];

    router
        .rx_from_side(
            &build_discovery_topology("REMOTE_A", 1, &remote_topology).unwrap(),
            side_a,
        )
        .unwrap();
    assert!(
        seen_b.lock().unwrap().iter().all(|packet| {
            packet.data_type() != DataType::DiscoveryTopology || packet.sender() != "REMOTE_A"
        }),
        "an original remote advertisement must not be reflected as adjacent"
    );

    router.announce_discovery().unwrap();
    router.process_all_queues().unwrap();
    let seen = seen_b.lock().unwrap();
    let aggregate = seen
        .iter()
        .find(|packet| packet.data_type() == DataType::DiscoveryTopology)
        .expect("bridge did not publish its aggregate topology");
    assert_eq!(aggregate.sender(), "BRIDGE");
    assert!(
        crate::discovery::decode_discovery_topology(aggregate)
            .unwrap()
            .iter()
            .any(|board| board.sender_id == "REMOTE_A")
    );
}

#[test]
fn discovered_network_variable_owner_avoids_endpoint_fanout() {
    ensure_topology_test_schema();
    let ty = DataType::named("GPS_DATA");
    let ep = DataEndpoint::named("RADIO");

    let owner_announcements: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let owner_announcements_c = owner_announcements.clone();
    let owner = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, |_| Ok(()))])
            .with_sender("OWNER"),
        zero_clock(),
    );
    owner.enable_managed_variable(ty).unwrap();
    owner.add_side_packet("uplink", move |pkt: &Packet| {
        owner_announcements_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    owner.announce_discovery().unwrap();
    owner.process_all_queues().unwrap();

    let non_owner_announcements: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let non_owner_announcements_c = non_owner_announcements.clone();
    let non_owner = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, |_| Ok(()))])
            .with_sender("NON_OWNER"),
        zero_clock(),
    );
    non_owner.add_side_packet("uplink", move |pkt: &Packet| {
        non_owner_announcements_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    non_owner.announce_discovery().unwrap();
    non_owner.process_all_queues().unwrap();

    let owner_tx: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let other_tx: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let owner_tx_c = owner_tx.clone();
    let other_tx_c = other_tx.clone();
    let source = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let owner_side = source.add_side_packet("owner", move |pkt: &Packet| {
        owner_tx_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let other_side = source.add_side_packet("other", move |pkt: &Packet| {
        other_tx_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    for packet in owner_announcements.lock().unwrap().iter() {
        source.rx_from_side(packet, owner_side).unwrap();
    }
    for packet in non_owner_announcements.lock().unwrap().iter() {
        source.rx_from_side(packet, other_side).unwrap();
    }
    owner_tx.lock().unwrap().clear();
    other_tx.lock().unwrap().clear();

    source.enable_managed_variable(ty).unwrap();
    source
        .set_network_variable(Packet::from_f32_slice(ty, &[1.0, 2.0, 3.0], &[ep], 1).unwrap())
        .unwrap();
    assert_eq!(count_packets_of_type(&owner_tx.lock().unwrap(), ty), 1);
    assert_eq!(count_packets_of_type(&other_tx.lock().unwrap(), ty), 0);
}

#[test]
fn queued_discovery_is_processed_before_queued_telemetry_routing() {
    ensure_topology_test_schema();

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

    let discovery_pkt =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    router.rx_queue_from_side(discovery_pkt, side_a).unwrap();
    router
        .tx_queue(
            Packet::from_f32_slice(
                DataType::named("GPS_DATA"),
                &[1.0, 2.0, 3.0],
                &[DataEndpoint::named("RADIO")],
                1,
            )
            .unwrap(),
        )
        .unwrap();

    router.process_tx_queue().unwrap();

    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );
}

#[test]
fn reliable_immediate_tx_prefers_highest_overlap_discovered_holder() {
    ensure_topology_test_schema();
    let reliable_ty = ensure_reliable_overlap_test_schema();
    let gs = DataEndpoint::named("GROUND_STATION");
    let actuator = DataEndpoint::named("ACTUATOR_BOARD");
    let radio = DataEndpoint::named("RADIO");

    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();
    let seen_c_c = seen_c.clone();

    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side_a = router.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_b = router.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_c = router.add_side_packet("C", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    router
        .rx_from_side(
            &build_discovery_announce("GS_ONLY", 0, &[gs]).unwrap(),
            side_a,
        )
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_announce("BEST_HOLDER", 0, &[gs, actuator]).unwrap(),
            side_b,
        )
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_announce("UNRELATED", 0, &[radio]).unwrap(),
            side_c,
        )
        .unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();
    seen_c.lock().unwrap().clear();

    let pkt = Packet::from_f32_slice(reliable_ty, &[9.0], &[gs, actuator], 1).unwrap();
    router.tx(pkt).unwrap();

    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), reliable_ty),
        0
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), reliable_ty),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_c.lock().unwrap(), reliable_ty),
        0
    );
}

#[test]
fn reliable_queued_tx_prefers_highest_overlap_discovered_holder() {
    ensure_topology_test_schema();
    let reliable_ty = ensure_reliable_overlap_test_schema();
    let gs = DataEndpoint::named("GROUND_STATION");
    let actuator = DataEndpoint::named("ACTUATOR_BOARD");
    let radio = DataEndpoint::named("RADIO");

    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();
    let seen_c_c = seen_c.clone();

    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side_a = router.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_b = router.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_c = router.add_side_packet("C", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    router
        .rx_from_side(
            &build_discovery_announce("GS_ONLY", 0, &[gs]).unwrap(),
            side_a,
        )
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_announce("BEST_HOLDER", 0, &[gs, actuator]).unwrap(),
            side_b,
        )
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_announce("UNRELATED", 0, &[radio]).unwrap(),
            side_c,
        )
        .unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();
    seen_c.lock().unwrap().clear();

    router
        .tx_queue(Packet::from_f32_slice(reliable_ty, &[7.0], &[gs, actuator], 2).unwrap())
        .unwrap();
    router.process_tx_queue().unwrap();

    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), reliable_ty),
        0
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), reliable_ty),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_c.lock().unwrap(), reliable_ty),
        0
    );
}

#[test]
fn reliable_tracking_ignores_local_endpoint_only_discovery_announcers() {
    ensure_topology_test_schema();
    let reliable_ty = ensure_reliable_overlap_test_schema();
    let gs = DataEndpoint::named("GROUND_STATION");
    let actuator = DataEndpoint::named("ACTUATOR_BOARD");

    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(gs, |_pkt| Ok(()))])
            .with_sender("SRC"),
        StepClock::new_box(0, 0),
    );
    let side = router.add_side_packed_with_options(
        "link",
        |_bytes| Ok(()),
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
    );

    router
        .rx_from_side(
            &build_discovery_announce("GS_ONLY", 0, &[gs]).unwrap(),
            side,
        )
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_announce("ACTUATOR_ONLY", 0, &[actuator]).unwrap(),
            side,
        )
        .unwrap();

    let pkt = Packet::from_f32_slice(reliable_ty, &[3.0], &[gs, actuator], 10).unwrap();
    let packet_id = pkt.packet_id();
    router.tx(pkt).unwrap();

    assert_eq!(
        router.debug_end_to_end_pending_destination_count(packet_id),
        Some(1),
        "local-only endpoint announcers must not create phantom end-to-end ack expectations",
    );
}

#[test]
fn reliable_command_re_resolves_at_an_aggregated_discovery_next_hop() {
    ensure_topology_test_schema();
    let reliable_ty = ensure_reliable_overlap_test_schema();
    let gs = DataEndpoint::named("GROUND_STATION");
    let actuator = DataEndpoint::named("ACTUATOR_BOARD");

    let source_to_gateway: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let delivered: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let source_wire = source_to_gateway.clone();
    let delivered_wire = delivered.clone();

    let source = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(gs, |_pkt| Ok(()))])
            .with_sender("GS"),
        zero_clock(),
    );
    let gateway = Router::new_with_clock(RouterConfig::default().with_sender("GW"), zero_clock());
    let source_side = source.add_side_packed("gateway", move |bytes: &[u8]| {
        source_wire.lock().unwrap().push(bytes.to_vec());
        Ok(())
    });
    let gateway_uplink = gateway.add_side_packed("source", |_bytes: &[u8]| Ok(()));
    let gateway_child = gateway.add_side_packet("child", move |pkt: &Packet| {
        delivered_wire.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    source
        .rx_from_side(
            &build_discovery_announce("GW", 0, &[actuator]).unwrap(),
            source_side,
        )
        .unwrap();
    let child_address = crate::discovery::AddressAdvertisement {
        hostname: "AB".into(),
        address: 42,
        requested_address: 0,
        mode: crate::discovery::ADDRESS_MODE_DYNAMIC,
        state: crate::discovery::ADDRESS_STATE_APPROVED,
        birth_ms: 0,
        owner_hash: 42,
        reachable_endpoints: vec![actuator],
        reachable_network_variables: vec![],
        reachable_timesync_sources: vec![],
        link_capabilities: crate::discovery::LinkCapabilities {
            version: 1,
            flags: 0,
            profile: crate::discovery::LINK_PROFILE_CANONICAL,
            max_frame_bytes: 0,
            compact_header_target_bytes: 0,
            max_side_transport_templates: 0,
        },
    };
    gateway
        .rx_from_side(
            &crate::discovery::build_discovery_address("AB", 0, &child_address).unwrap(),
            gateway_child,
        )
        .unwrap();
    source_to_gateway.lock().unwrap().clear();
    delivered.lock().unwrap().clear();

    source
        .tx(Packet::from_f32_slice(reliable_ty, &[1.0], &[gs, actuator], 1).unwrap())
        .unwrap();
    for frame in source_to_gateway.lock().unwrap().drain(..) {
        gateway.rx_packed_from_side(&frame, gateway_uplink).unwrap();
    }

    assert_eq!(
        count_packets_of_type(&delivered.lock().unwrap(), reliable_ty),
        1
    );
}
