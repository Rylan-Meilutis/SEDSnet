//! Endpoint and managed-variable ownership across gateways, and topology requests.

use super::*;

#[test]
fn discovered_endpoint_routes_reliably_back_across_a_two_sided_hub() {
    ensure_topology_test_schema();
    let reliable_ty = ensure_reliable_overlap_test_schema();
    let n0_endpoint = DataEndpoint::named("GROUND_STATION");
    let delivered: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let delivered_c = delivered.clone();

    let n0 = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            n0_endpoint,
            move |pkt| {
                delivered_c.lock().unwrap().push(pkt.clone());
                Ok(())
            },
        )])
        .with_sender("N0"),
        zero_clock(),
    ));
    // Hub also owns this schema endpoint locally. The frozen
    // destination contract must still identify it as an intermediate
    // hop and continue toward BaseStation.
    let hub = Arc::new(Router::new_with_clock(
        RouterConfig::new([EndpointHandler::new_packet_handler(n0_endpoint, |_| Ok(()))])
            .with_sender("GW"),
        zero_clock(),
    ));
    let valve = Arc::new(Router::new_with_clock(
        RouterConfig::default().with_sender("N2"),
        zero_clock(),
    ));

    let n0_from_hub = Arc::new(Mutex::new(None));
    let hub_from_n0 = Arc::new(Mutex::new(None));
    let hub_from_valve = Arc::new(Mutex::new(None));
    let valve_from_hub = Arc::new(Mutex::new(None));
    let opts = RouterSideOptions {
        reliable_enabled: true,
        ..RouterSideOptions::default()
    };
    let best_effort_opts = RouterSideOptions {
        reliable_enabled: false,
        ..RouterSideOptions::default()
    };

    let hub_c = hub.clone();
    let hub_from_n0_c = hub_from_n0.clone();
    let n0_side = n0.add_side_packed_with_options(
        "N0_TO_GW",
        move |bytes| {
            if let Some(side) = *hub_from_n0_c.lock().unwrap() {
                hub_c.rx_packed_from_side(bytes, side)?;
            }
            Ok(())
        },
        opts.clone(),
    );
    let n0_c = n0.clone();
    let n0_from_hub_c = n0_from_hub.clone();
    let hub_uplink = hub.add_side_packed_with_options(
        "GW_TO_N0",
        move |bytes| {
            if let Some(side) = *n0_from_hub_c.lock().unwrap() {
                n0_c.rx_packed_from_side(bytes, side)?;
            }
            Ok(())
        },
        best_effort_opts,
    );
    *n0_from_hub.lock().unwrap() = Some(n0_side);
    *hub_from_n0.lock().unwrap() = Some(hub_uplink);

    let valve_c = valve.clone();
    let valve_from_hub_c = valve_from_hub.clone();
    let hub_downlink = hub.add_side_packed_with_options(
        "GW_TO_N2",
        move |bytes| {
            if let Some(side) = *valve_from_hub_c.lock().unwrap() {
                valve_c.rx_packed_from_side(bytes, side)?;
            }
            Ok(())
        },
        opts.clone(),
    );
    let hub_c = hub.clone();
    let hub_from_valve_c = hub_from_valve.clone();
    let valve_side = valve.add_side_packed_with_options(
        "N2_TO_GW",
        move |bytes| {
            if let Some(side) = *hub_from_valve_c.lock().unwrap() {
                hub_c.rx_packed_from_side(bytes, side)?;
            }
            Ok(())
        },
        opts,
    );
    *valve_from_hub.lock().unwrap() = Some(valve_side);
    *hub_from_valve.lock().unwrap() = Some(hub_downlink);

    n0.announce_discovery().unwrap();
    hub.announce_discovery().unwrap();
    valve.announce_discovery().unwrap();
    pump_routers(&[n0.as_ref(), hub.as_ref(), valve.as_ref()], 24);

    let valve_topology = valve.export_topology();
    assert!(
        valve_topology
            .routes
            .iter()
            .any(|route| { route.reachable_endpoints.contains(&n0_endpoint) }),
        "Valve must discover the BaseStation endpoint through Hub"
    );

    valve
        .tx(Packet::from_f32_slice(reliable_ty, &[1.0], &[n0_endpoint], 10).unwrap())
        .unwrap();
    pump_routers(&[valve.as_ref(), hub.as_ref(), n0.as_ref()], 24);
    assert_eq!(delivered.lock().unwrap().len(), 1);
}

#[test]
fn managed_variable_reaches_every_owner_behind_a_two_sided_router() {
    ensure_topology_test_schema();
    // Network variables use their frozen destination contract for end-to-end delivery;
    // they do not need to consume hop-reliable sequencing state on every transport.
    let ty = ensure_managed_variable_test_schema();
    // A network variable's schema endpoint is descriptive metadata;
    // ownership is advertised independently through discovery.  No
    // board registers this endpoint as a normal packet handler.
    let endpoint = DataEndpoint::named("SD_CARD");
    let n0 = Arc::new(Router::new_with_clock(
        RouterConfig::default().with_sender("N0"),
        zero_clock(),
    ));
    let n5 = Arc::new(Router::new_with_clock(
        RouterConfig::default().with_sender("N5"),
        zero_clock(),
    ));
    let power = Arc::new(Router::new_with_clock(
        RouterConfig::default().with_sender("N4"),
        zero_clock(),
    ));
    let flight = Arc::new(Router::new_with_clock(
        RouterConfig::default().with_sender("N1"),
        zero_clock(),
    ));

    let observed = |router: &Arc<Router>| {
        let values = Arc::new(Mutex::new(Vec::new()));
        let values_c = values.clone();
        router
            .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
            .unwrap();
        router
            .on_network_variable_update(ty, move |packet| {
                values_c.lock().unwrap().push(packet.data_as_f32()?[0]);
                Ok(())
            })
            .unwrap();
        values
    };
    let n5_values = observed(&n5);
    let power_values = observed(&power);
    let flight_values = observed(&flight);
    n0.enable_network_variable(ty, NetworkVariablePermissions::READ_WRITE)
        .unwrap();
    assert!(
        !n5.export_topology()
            .advertised_endpoints
            .contains(&endpoint),
        "managed-variable metadata endpoints must not become local endpoint claims",
    );

    let reliable = RouterSideOptions {
        reliable_enabled: true,
        ..RouterSideOptions::default()
    };
    let best_effort = RouterSideOptions {
        reliable_enabled: false,
        ..RouterSideOptions::default()
    };
    let n0_c = n0.clone();
    n5.add_side_packed_with_options(
        "radio",
        move |bytes| n0_c.rx_packed_from_side(bytes, 0),
        reliable.clone(),
    );
    let power_c = power.clone();
    let flight_c = flight.clone();
    n5.add_side_packed_with_options(
        "can",
        move |bytes| {
            power_c.rx_packed_from_side(bytes, 0)?;
            flight_c.rx_packed_from_side(bytes, 0)
        },
        best_effort.clone(),
    );
    let n5_c = n5.clone();
    let _n0_radio = n0.add_side_packed_with_options(
        "radio",
        move |bytes| n5_c.rx_packed_from_side(bytes, 0),
        reliable,
    );
    let n5_c = n5.clone();
    let flight_c = flight.clone();
    power.add_side_packed_with_options(
        "can",
        move |bytes| {
            n5_c.rx_packed_from_side(bytes, 1)?;
            flight_c.rx_packed_from_side(bytes, 0)
        },
        best_effort.clone(),
    );
    let n5_c = n5.clone();
    let power_c = power.clone();
    flight.add_side_packed_with_options(
        "can",
        move |bytes| {
            n5_c.rx_packed_from_side(bytes, 1)?;
            power_c.rx_packed_from_side(bytes, 0)
        },
        best_effort,
    );

    for router in [&n0, &n5, &power, &flight] {
        router.announce_discovery().unwrap();
    }
    pump_routers(
        &[n0.as_ref(), n5.as_ref(), power.as_ref(), flight.as_ref()],
        96,
    );
    // N5 has now learned the two CAN-side owners; publish its
    // aggregate split-horizon snapshot back across the radio side.
    n5.announce_discovery().unwrap();
    pump_routers(
        &[n0.as_ref(), n5.as_ref(), power.as_ref(), flight.as_ref()],
        96,
    );
    // Managed-variable subscriptions advertise their type-specific ownership without a
    // conventional endpoint callback. Discovery must identify all three replicas without
    // turning the message's delivery endpoints into false local endpoint claims.
    // Queue a complete control burst before servicing any router. Real BaseStation
    // startup publishes several managed variables together; serializing each publish
    // behind its ACKs hid packet-id/return-route bugs under concurrent traffic.
    for (index, value) in [1.0_f32, 0.0, 1.0].into_iter().enumerate() {
        let packet = Packet::from_f32_slice(ty, &[value], &[endpoint], 100 + index as u64)
            .unwrap()
            .with_nonce(index as u16 + 1);
        n0.set_network_variable(packet).unwrap();
    }
    pump_routers(
        &[n0.as_ref(), n5.as_ref(), power.as_ref(), flight.as_ref()],
        256,
    );
    assert_eq!(
        n0.export_runtime_stats()
            .reliable
            .end_to_end_pending_destination_count,
        0,
        "managed-variable callbacks must ACK every targeted owner in a control burst",
    );

    let expected = vec![1.0_f32, 0.0, 1.0];
    assert_eq!(*n5_values.lock().unwrap(), expected);
    assert_eq!(*power_values.lock().unwrap(), expected);
    assert_eq!(*flight_values.lock().unwrap(), expected);
}

#[test]
fn address_summary_does_not_replace_detailed_endpoint_ownership() {
    ensure_topology_test_schema();
    let endpoint = DataEndpoint::named("SD_CARD");
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side = router.add_side_packet("hub-link", |_| Ok(()));
    let summary = crate::discovery::AddressAdvertisement {
        hostname: "N8".into(),
        address: 42,
        requested_address: 0,
        mode: crate::discovery::ADDRESS_MODE_DYNAMIC,
        state: crate::discovery::ADDRESS_STATE_APPROVED,
        birth_ms: 0,
        owner_hash: 42,
        reachable_endpoints: vec![endpoint],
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
    let address = crate::discovery::build_discovery_address("N8", 2, &summary).unwrap();
    router.rx_from_side(&address, side).unwrap();

    let summarized_route = &router.export_topology().routes[0];
    assert_eq!(summarized_route.reachable_endpoints, vec![endpoint]);
    assert!(
        summarized_route.announcers[0].routers.is_empty(),
        "an aggregate address summary must select the link without inventing an owner",
    );

    let topology = build_discovery_topology(
        "N8",
        3,
        &[
            TopologyBoardNode {
                sender_id: "N8".into(),
                reachable_endpoints: vec![],
                reachable_timesync_sources: vec![],
                connections: vec!["N0".into()],
            },
            TopologyBoardNode {
                sender_id: "N0".into(),
                reachable_endpoints: vec![endpoint],
                reachable_timesync_sources: vec![],
                connections: vec!["N8".into()],
            },
        ],
    )
    .unwrap();
    router.rx_from_side(&topology, side).unwrap();

    let route = &router.export_topology().routes[0].announcers[0];
    let hub = route
        .routers
        .iter()
        .find(|board| board.sender_id == "N8")
        .expect("hub topology node");
    let base = route
        .routers
        .iter()
        .find(|board| board.sender_id == "N0")
        .expect("base topology node");
    assert!(hub.reachable_endpoints.is_empty());
    assert_eq!(base.reachable_endpoints, vec![endpoint]);
}

#[test]
fn minimal_discovery_ping_preserves_ownership_until_explicit_withdrawal() {
    ensure_topology_test_schema();
    let endpoint = DataEndpoint::named("RADIO");
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side = router.add_side_packet("n0", |_| Ok(()));
    let relay = Relay::new(zero_clock());
    let relay_side = relay.add_side_packet("n0", |_| Ok(()));
    for endpoints in [vec![endpoint], vec![]] {
        let topology = build_discovery_topology(
            "N0",
            1,
            &[TopologyBoardNode {
                sender_id: "N0".into(),
                reachable_endpoints: endpoints.clone(),
                reachable_timesync_sources: vec![],
                connections: vec![],
            }],
        )
        .unwrap();
        router.rx_from_side(&topology, side).unwrap();
        relay.rx_from_side(relay_side, topology).unwrap();
        let ping = build_discovery_announce("N0", 2, &[]).unwrap();
        router.rx_from_side(&ping, side).unwrap();
        relay.rx_from_side(relay_side, ping).unwrap();
        relay.process_all_queues().unwrap();
        for snapshot in [router.export_topology(), relay.export_topology()] {
            let board = snapshot.routes[0].announcers[0]
                .routers
                .iter()
                .find(|board| board.sender_id == "N0")
                .unwrap();
            assert_eq!(
                board.reachable_endpoints, endpoints,
                "empty keepalive must not erase ownership; explicit topology must still withdraw it"
            );
        }
    }
}

#[test]
fn topology_requests_use_elected_master_and_late_joiners_get_fresh_topology() {
    ensure_topology_test_schema();

    let opts = RouterSideOptions {
        reliable_enabled: true,
        ..RouterSideOptions::default()
    };

    let a = Arc::new(Router::new_with_clock(
        RouterConfig::default().with_sender("A_NODE"),
        zero_clock(),
    ));
    let b = Arc::new(Router::new_with_clock(
        RouterConfig::default().with_sender("B_NODE"),
        zero_clock(),
    ));
    let c = Arc::new(Router::new_with_clock(
        RouterConfig::default().with_sender("C_NODE"),
        zero_clock(),
    ));

    let a_ingress_from_b: Arc<Mutex<Option<usize>>> = Arc::new(Mutex::new(None));
    let b_ingress_from_a: Arc<Mutex<Option<usize>>> = Arc::new(Mutex::new(None));
    let b_ingress_from_c: Arc<Mutex<Option<usize>>> = Arc::new(Mutex::new(None));
    let c_ingress_from_b: Arc<Mutex<Option<usize>>> = Arc::new(Mutex::new(None));

    let b_for_a = b.clone();
    let b_ingress_from_a_c = b_ingress_from_a.clone();
    let _a_to_b = a.add_side_packed_with_options(
        "A_TO_B",
        move |bytes| {
            if let Some(side) = *b_ingress_from_a_c.lock().unwrap() {
                b_for_a.rx_packed_from_side(bytes, side)?;
            }
            Ok(())
        },
        opts.clone(),
    );

    let a_for_b = a.clone();
    let a_ingress_from_b_c = a_ingress_from_b.clone();
    let b_to_a = b.add_side_packed_with_options(
        "B_TO_A",
        move |bytes| {
            if let Some(side) = *a_ingress_from_b_c.lock().unwrap() {
                a_for_b.rx_packed_from_side(bytes, side)?;
            }
            Ok(())
        },
        opts.clone(),
    );
    *b_ingress_from_a.lock().unwrap() = Some(b_to_a);
    *a_ingress_from_b.lock().unwrap() = Some(_a_to_b);

    a.announce_discovery().unwrap();
    b.announce_discovery().unwrap();
    pump_routers(&[a.as_ref(), b.as_ref()], 6);

    let b_to_c_frames: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let b_to_c_frames_c = b_to_c_frames.clone();
    let c_to_b_frames: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let c_to_b_frames_c = c_to_b_frames.clone();
    let c_for_b = c.clone();
    let c_ingress_from_b_c = c_ingress_from_b.clone();
    let _b_to_c = b.add_side_packed_with_options(
        "B_TO_C",
        move |bytes| {
            b_to_c_frames_c.lock().unwrap().push(bytes.to_vec());
            if let Some(side) = *c_ingress_from_b_c.lock().unwrap() {
                c_for_b.rx_packed_from_side(bytes, side)?;
            }
            Ok(())
        },
        opts.clone(),
    );

    let b_for_c = b.clone();
    let b_ingress_from_c_c = b_ingress_from_c.clone();
    let c_to_b = c.add_side_packed_with_options(
        "C_TO_B",
        move |bytes| {
            c_to_b_frames_c.lock().unwrap().push(bytes.to_vec());
            if let Some(side) = *b_ingress_from_c_c.lock().unwrap() {
                b_for_c.rx_packed_from_side(bytes, side)?;
            }
            Ok(())
        },
        opts,
    );
    *c_ingress_from_b.lock().unwrap() = Some(c_to_b);
    *b_ingress_from_c.lock().unwrap() = Some(_b_to_c);

    assert!(
        !c.export_topology()
            .routers
            .iter()
            .any(|board| board.sender_id == "A_NODE")
    );
    b_to_c_frames.lock().unwrap().clear();
    c_to_b_frames.lock().unwrap().clear();

    c.request_topology().unwrap();
    c.request_schema().unwrap();
    pump_routers(
        &[c.as_ref(), b.as_ref(), a.as_ref(), b.as_ref(), c.as_ref()],
        8,
    );

    let c_topology = c.export_topology();
    assert!(
        c_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "A_NODE")
            && c_topology
                .routers
                .iter()
                .any(|board| board.sender_id == "B_NODE")
            && c_topology
                .routers
                .iter()
                .any(|board| board.sender_id == "C_NODE")
    );

    let a_topology = a.export_topology();
    assert!(
        a_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "C_NODE"),
        "topology reply propagation should update routers along the path too"
    );

    let request_frames = c_to_b_frames.lock().unwrap().clone();
    assert!(request_frames.iter().any(|bytes| {
        wire_format::peek_frame_info(bytes.as_slice())
            .map(|frame| {
                frame.envelope.ty == DataType::DiscoveryTopologyRequest && frame.reliable.is_some()
            })
            .unwrap_or(false)
    }));

    let frames = b_to_c_frames.lock().unwrap().clone();
    let frame_summary: Vec<(DataType, String, bool)> = frames
        .iter()
        .map(|bytes| {
            let frame = wire_format::peek_frame_info(bytes.as_slice()).unwrap();
            let pkt = wire_format::unpack_packet(bytes.as_slice()).unwrap();
            (
                frame.envelope.ty,
                pkt.sender().to_string(),
                frame.reliable.is_some(),
            )
        })
        .collect();
    assert!(
        frames.iter().any(|bytes| {
            let frame = wire_format::peek_frame_info(bytes.as_slice()).unwrap();
            frame.envelope.ty == DataType::DiscoveryTopology && frame.reliable.is_some()
        }),
        "{frame_summary:?}"
    );
    assert!(
        frames.iter().any(|bytes| {
            let frame = wire_format::peek_frame_info(bytes.as_slice()).unwrap();
            frame.envelope.ty == DataType::DiscoverySchema && frame.reliable.is_some()
        }),
        "{frame_summary:?}"
    );
}

#[cfg(feature = "timesync")]
#[test]
fn timesync_leadership_is_separate_from_discovery_master_election() {
    let boards = vec![
        TopologyBoardNode {
            sender_id: "A_NODE".to_string(),
            reachable_endpoints: Vec::new(),
            reachable_timesync_sources: vec!["A_NODE".to_string()],
            connections: vec!["B_NODE".to_string()],
        },
        TopologyBoardNode {
            sender_id: "B_NODE".to_string(),
            reachable_endpoints: Vec::new(),
            reachable_timesync_sources: vec!["B_NODE".to_string()],
            connections: vec!["A_NODE".to_string(), "C_NODE".to_string()],
        },
        TopologyBoardNode {
            sender_id: "C_NODE".to_string(),
            reachable_endpoints: Vec::new(),
            reachable_timesync_sources: Vec::new(),
            connections: vec!["B_NODE".to_string()],
        },
    ];
    assert_eq!(
        crate::discovery::elect_discovery_master("C_NODE", &boards),
        "B_NODE"
    );

    let mut tracker = crate::timesync::TimeSyncTracker::new(crate::timesync::TimeSyncConfig {
        role: crate::timesync::TimeSyncRole::Consumer,
        priority: 100,
        ..Default::default()
    });
    tracker
        .handle_announce(
            &crate::timesync::build_timesync_announce_with_sender("A_NODE", 1, 1_000).unwrap(),
            0,
        )
        .unwrap();
    tracker
        .handle_announce(
            &crate::timesync::build_timesync_announce_with_sender("B_NODE", 20, 1_000).unwrap(),
            0,
        )
        .unwrap();

    let leader = tracker.leader(0, false);
    assert!(matches!(
        leader,
        Some(crate::timesync::TimeSyncLeader::Remote(ref src)) if src.sender == "A_NODE"
    ));
}
