//! Runtime, typed and weighted routes and network-variable segments.

use super::*;

#[test]
fn router_runtime_routes_support_asymmetric_and_ingress_only_links() {
    ensure_topology_test_schema();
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

    router.set_route(None, side_b, false).unwrap();
    router.set_route(None, side_c, false).unwrap();
    router.set_route(Some(side_a), side_b, true).unwrap();
    router.set_route(Some(side_b), side_a, false).unwrap();
    router.set_side_egress_enabled(side_c, false).unwrap();

    let local_tx = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    router.tx(local_tx).unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );
    assert_eq!(
        count_packets_of_type(&seen_c.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );

    let from_a = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[4.0, 5.0, 6.0],
        &[DataEndpoint::named("RADIO")],
        2,
    )
    .unwrap();
    router.rx_from_side(&from_a, side_a).unwrap();
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_c.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );

    let from_b = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[7.0, 8.0, 9.0],
        &[DataEndpoint::named("RADIO")],
        3,
    )
    .unwrap();
    router.rx_from_side(&from_b, side_b).unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );

    let from_c = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[10.0, 11.0, 12.0],
        &[DataEndpoint::named("RADIO")],
        4,
    )
    .unwrap();
    router.rx_from_side(&from_c, side_c).unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_c.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );
}

#[test]
fn router_typed_routes_can_target_one_or_many_sides() {
    ensure_topology_test_schema();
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

    let discovery_b =
        build_discovery_announce("REMOTE_B", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    let discovery_c =
        build_discovery_announce("REMOTE_C", 1, &[DataEndpoint::named("RADIO")]).unwrap();
    router.rx_from_side(&discovery_b, side_b).unwrap();
    router.rx_from_side(&discovery_c, side_c).unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();
    seen_c.lock().unwrap().clear();

    router
        .set_typed_route(None, DataType::named("GPS_DATA"), side_b, true)
        .unwrap();
    router
        .set_typed_route(None, DataType::named("GPS_DATA"), side_c, true)
        .unwrap();
    router
        .set_source_route_mode(None, RouteSelectionMode::Fanout)
        .unwrap();

    let gps_pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    router.tx(gps_pkt).unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );
    let first_b = count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA"));
    let first_c = count_packets_of_type(&seen_c.lock().unwrap(), DataType::named("GPS_DATA"));
    assert_eq!(first_b + first_c, 2);

    router
        .clear_typed_route(None, DataType::named("GPS_DATA"), side_b)
        .unwrap();
    router
        .clear_typed_route(None, DataType::named("GPS_DATA"), side_c)
        .unwrap();

    let fallback_pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[7.0, 8.0, 9.0],
        &[DataEndpoint::named("RADIO")],
        2,
    )
    .unwrap();
    router.tx(fallback_pkt).unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );
    let total_b = count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA"));
    let total_c = count_packets_of_type(&seen_c.lock().unwrap(), DataType::named("GPS_DATA"));
    assert_eq!(
        total_b + total_c,
        4,
        "an explicit fanout policy remains active after typed routes are cleared"
    );

    let _ = side_a;
}

#[test]
fn network_variables_reach_all_discovered_owner_segments() {
    ensure_topology_test_schema();
    let ty = DataType::named("GPS_DATA");
    let endpoint = DataEndpoint::named("RADIO");
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_cb = seen_a.clone();
    let seen_b_cb = seen_b.clone();
    let owner_announcements = |sender: &'static str| {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_cb = captured.clone();
        let owner = Router::new_with_clock(
            RouterConfig::new(vec![EndpointHandler::new_packet_handler(endpoint, |_| {
                Ok(())
            })])
            .with_sender(sender),
            zero_clock(),
        );
        owner.enable_managed_variable(ty).unwrap();
        owner.add_side_packet("uplink", move |packet| {
            captured_cb.lock().unwrap().push(packet.clone());
            Ok(())
        });
        owner.announce_discovery().unwrap();
        owner.process_all_queues().unwrap();
        captured.lock().unwrap().clone()
    };
    let router = Router::new_with_clock(
        RouterConfig::default().with_reliable_enabled(true),
        zero_clock(),
    );
    let side_a = router.add_side_packet("rocket", move |packet| {
        seen_a_cb.lock().unwrap().push(packet.clone());
        Ok(())
    });
    let side_b = router.add_side_packet("fill", move |packet| {
        seen_b_cb.lock().unwrap().push(packet.clone());
        Ok(())
    });
    for packet in owner_announcements("RF") {
        router.rx_from_side(&packet, side_a).unwrap();
    }
    for packet in owner_announcements("GATEWAY") {
        router.rx_from_side(&packet, side_b).unwrap();
    }
    router
        .rx_from_side(
            &build_discovery_topology(
                "RF",
                1,
                &[TopologyBoardNode {
                    sender_id: "RF".into(),
                    reachable_endpoints: vec![endpoint],
                    reachable_timesync_sources: vec![],
                    connections: vec![],
                }],
            )
            .unwrap(),
            side_a,
        )
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_topology(
                "GATEWAY",
                1,
                &[
                    TopologyBoardNode {
                        sender_id: "GATEWAY".into(),
                        reachable_endpoints: vec![],
                        reachable_timesync_sources: vec![],
                        connections: vec!["FILL_OWNER".into()],
                    },
                    TopologyBoardNode {
                        sender_id: "FILL_OWNER".into(),
                        reachable_endpoints: vec![endpoint],
                        reachable_timesync_sources: vec![],
                        connections: vec!["GATEWAY".into()],
                    },
                ],
            )
            .unwrap(),
            side_b,
        )
        .unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();
    router
        .enable_network_variable(ty, NetworkVariablePermissions::READ_WRITE)
        .unwrap();
    router
        .set_source_route_mode(None, RouteSelectionMode::Fanout)
        .unwrap();
    let variable = Packet::from_f32_slice(ty, &[1.0, 2.0, 3.0], &[endpoint], 2).unwrap();
    router.set_network_variable(variable).unwrap();
    assert_eq!(count_packets_of_type(&seen_a.lock().unwrap(), ty), 1);
    assert_eq!(count_packets_of_type(&seen_b.lock().unwrap(), ty), 1);

    router.clear_source_route_mode(None).unwrap();
    let adaptive = Packet::from_f32_slice(ty, &[4.0, 5.0, 6.0], &[endpoint], 3).unwrap();
    router.set_network_variable(adaptive).unwrap();
    let total = count_packets_of_type(&seen_a.lock().unwrap(), ty)
        + count_packets_of_type(&seen_b.lock().unwrap(), ty);
    assert_eq!(
        total, 4,
        "discovered network-variable owners on independent segments must all receive state"
    );
}

#[test]
fn detailed_endpoint_topology_cannot_narrow_managed_variable_segments() {
    ensure_topology_test_schema();
    let ty = ensure_managed_variable_test_schema();
    let endpoint = DataEndpoint::named("SD_CARD");
    let rocket_seen = Arc::new(Mutex::new(Vec::new()));
    let fill_seen = Arc::new(Mutex::new(Vec::new()));
    let rocket_seen_cb = rocket_seen.clone();
    let fill_seen_cb = fill_seen.clone();
    let router = Router::new_with_clock(
        RouterConfig::default().with_reliable_enabled(true),
        zero_clock(),
    );
    router
        .enable_network_variable(ty, NetworkVariablePermissions::READ_WRITE)
        .unwrap();
    let rocket = router.add_side_packet("rocket", move |packet| {
        rocket_seen_cb.lock().unwrap().push(packet.clone());
        Ok(())
    });
    let fill = router.add_side_packet("fill", move |packet| {
        fill_seen_cb.lock().unwrap().push(packet.clone());
        Ok(())
    });

    let owner_address = |sender: &str, address: u32| {
        crate::discovery::build_discovery_address(
            sender,
            address as u64,
            &crate::discovery::AddressAdvertisement {
                hostname: sender.into(),
                address,
                requested_address: address,
                mode: crate::discovery::ADDRESS_MODE_STATIC,
                state: crate::discovery::ADDRESS_STATE_APPROVED,
                birth_ms: 0,
                owner_hash: address as u64,
                reachable_endpoints: vec![],
                reachable_network_variables: vec![ty],
                reachable_timesync_sources: vec![],
                link_capabilities: crate::discovery::LinkCapabilities {
                    version: 1,
                    flags: 0,
                    profile: crate::discovery::LINK_PROFILE_CANONICAL,
                    max_frame_bytes: 0,
                    compact_header_target_bytes: 0,
                    max_side_transport_templates: 0,
                },
            },
        )
        .unwrap()
    };
    router
        .rx_from_side(&owner_address("RF", 1), rocket)
        .unwrap();
    router.rx_from_side(&owner_address("GB", 2), fill).unwrap();

    // Only the fill segment advertises FLIGHT_STATE as an ordinary
    // endpoint. That endpoint detail must not erase the independent
    // managed-variable owner learned on the rocket segment.
    router
        .rx_from_side(
            &build_discovery_topology(
                "RF",
                3,
                &[TopologyBoardNode {
                    sender_id: "FC".into(),
                    reachable_endpoints: vec![],
                    reachable_timesync_sources: vec![],
                    connections: vec!["RF".into()],
                }],
            )
            .unwrap(),
            rocket,
        )
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_topology(
                "GB",
                4,
                &[TopologyBoardNode {
                    sender_id: "VB".into(),
                    reachable_endpoints: vec![endpoint],
                    reachable_timesync_sources: vec![],
                    connections: vec!["GB".into()],
                }],
            )
            .unwrap(),
            fill,
        )
        .unwrap();
    rocket_seen.lock().unwrap().clear();
    fill_seen.lock().unwrap().clear();

    for (nonce, value) in [(1, 1.0_f32), (2, 0.0), (3, 1.0)] {
        router
            .set_network_variable(
                Packet::from_f32_slice(ty, &[value], &[endpoint], nonce)
                    .unwrap()
                    .with_nonce(nonce as u16),
            )
            .unwrap();
        router.process_all_queues().unwrap();
    }
    assert_eq!(count_packets_of_type(&rocket_seen.lock().unwrap(), ty), 3);
    assert_eq!(count_packets_of_type(&fill_seen.lock().unwrap(), ty), 3);
}

#[test]
fn explicit_ingress_fanout_crosses_both_router_egress_sides() {
    ensure_topology_test_schema();
    let ty = DataType::named("GPS_DATA");
    let endpoint = DataEndpoint::named("RADIO");
    let seen_left = Arc::new(AtomicUsize::new(0));
    let seen_right = Arc::new(AtomicUsize::new(0));
    let left_cb = seen_left.clone();
    let right_cb = seen_right.clone();
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let ingress = router.add_side_packet("can", |_packet| Ok(()));
    let left = router.add_side_packet("radio-a", move |packet| {
        if packet.data_type() == ty {
            left_cb.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    let right = router.add_side_packet("radio-b", move |packet| {
        if packet.data_type() == ty {
            right_cb.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    router
        .rx_from_side(
            &build_discovery_announce("LEFT", 1, &[endpoint]).unwrap(),
            left,
        )
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_announce("RIGHT", 1, &[endpoint]).unwrap(),
            right,
        )
        .unwrap();
    router
        .set_source_route_mode(Some(ingress), RouteSelectionMode::Fanout)
        .unwrap();
    let packet = Packet::from_f32_slice(ty, &[1.0, 2.0, 3.0], &[endpoint], 2).unwrap();
    router.rx_from_side(&packet, ingress).unwrap();
    assert_eq!(seen_left.load(Ordering::SeqCst), 1);
    assert_eq!(seen_right.load(Ordering::SeqCst), 1);
}

#[test]
fn router_typed_routes_still_respect_base_route_disables() {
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
    let side_b = router.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    router
        .set_typed_route(None, DataType::named("GPS_DATA"), side_b, true)
        .unwrap();
    router.set_route(None, side_b, false).unwrap();

    let gps_pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    assert!(router.tx(gps_pkt).is_err());

    assert!(seen_a.lock().unwrap().is_empty());
    assert!(seen_b.lock().unwrap().is_empty());

    let _ = side_a;
}

#[test]
fn router_weighted_route_mode_splits_discovered_paths_by_weight() {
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
    let side_b = router.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    let discovery_a =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    let discovery_b =
        build_discovery_announce("REMOTE_B", 1, &[DataEndpoint::named("RADIO")]).unwrap();
    router.rx_from_side(&discovery_a, side_a).unwrap();
    router.rx_from_side(&discovery_b, side_b).unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    router
        .set_source_route_mode(None, RouteSelectionMode::Weighted)
        .unwrap();
    router.set_route_weight(None, side_a, 2).unwrap();
    router.set_route_weight(None, side_b, 1).unwrap();

    for seq in 0..6 {
        let pkt = Packet::from_f32_slice(
            DataType::named("IMU_DATA"),
            &[
                seq as f32,
                seq as f32 + 1.0,
                seq as f32 + 2.0,
                seq as f32 + 3.0,
                seq as f32 + 4.0,
                seq as f32 + 5.0,
            ],
            &[DataEndpoint::named("RADIO")],
            seq as u64,
        )
        .unwrap();
        router.tx(pkt).unwrap();
    }

    assert_eq!(seen_a.lock().unwrap().len(), 4);
    assert_eq!(seen_b.lock().unwrap().len(), 2);
}

#[test]
fn router_discovery_defaults_to_adaptive_load_balancing() {
    crate::tests::ensure_common_test_schema();
    ensure_topology_test_schema();

    let now_ms = Arc::new(AtomicU64::new(0));
    let armed = Arc::new(AtomicBool::new(false));
    let seen_a = Arc::new(AtomicUsize::new(0));
    let seen_b = Arc::new(AtomicUsize::new(0));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();
    let now_a = now_ms.clone();
    let now_b = now_ms.clone();
    let armed_b = armed.clone();

    let router = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    let side_a = router.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        if pkt.data_type() == DataType::named("IMU_DATA") {
            seen_a_c.fetch_add(1, Ordering::SeqCst);
        }
        now_a.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    let side_b = router.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        if pkt.data_type() == DataType::named("IMU_DATA") {
            seen_b_c.fetch_add(1, Ordering::SeqCst);
        }
        let delay_ms =
            if armed_b.load(Ordering::SeqCst) && pkt.data_type() == DataType::named("IMU_DATA") {
                4
            } else {
                1
            };
        now_b.fetch_add(delay_ms, Ordering::SeqCst);
        Ok(())
    });
    router.set_side_egress_enabled(side_a, false).unwrap();
    router.set_side_egress_enabled(side_b, false).unwrap();

    let discovery_a =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    let discovery_b =
        build_discovery_announce("REMOTE_B", 1, &[DataEndpoint::named("RADIO")]).unwrap();
    router.rx_from_side(&discovery_a, side_a).unwrap();
    router.rx_from_side(&discovery_b, side_b).unwrap();
    router.set_side_egress_enabled(side_a, true).unwrap();
    router.set_side_egress_enabled(side_b, true).unwrap();
    seen_a.store(0, Ordering::SeqCst);
    seen_b.store(0, Ordering::SeqCst);
    armed.store(true, Ordering::SeqCst);

    for seq in 0..24 {
        let pkt = Packet::from_f32_slice(
            DataType::named("IMU_DATA"),
            &[
                seq as f32,
                seq as f32 + 1.0,
                seq as f32 + 2.0,
                seq as f32 + 3.0,
                seq as f32 + 4.0,
                seq as f32 + 5.0,
            ],
            &[DataEndpoint::named("RADIO")],
            seq as u64,
        )
        .unwrap();
        router.tx(pkt).unwrap();
    }

    let a = seen_a.load(Ordering::SeqCst);
    let b = seen_b.load(Ordering::SeqCst);
    assert_eq!(a + b, 24);
    assert!(
        a > b,
        "expected faster side to receive more traffic: a={a}, b={b}"
    );
    assert!(b > 0, "expected adaptive balancing instead of failover");

    let stats = router.export_runtime_stats();
    let side_a_stats = stats
        .sides
        .iter()
        .find(|side| side.side_name == "A")
        .unwrap();
    let side_b_stats = stats
        .sides
        .iter()
        .find(|side| side.side_name == "B")
        .unwrap();
    assert!(
        side_a_stats.adaptive.estimated_capacity_bps > side_b_stats.adaptive.estimated_capacity_bps,
        "expected adaptive capacity estimate to favor faster side"
    );
}
