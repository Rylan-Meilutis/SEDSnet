//! Relay discovery routing, typed routes and side removal.

use super::*;

#[test]
fn relay_uses_discovery_routes_for_selective_fanout() {
    ensure_topology_test_schema();
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();

    let relay = Relay::new(zero_clock());
    let side_a = relay.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let _side_b = relay.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_c = relay.add_side_packet("C", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let discovery_pkt =
        build_discovery_announce("NODE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    relay.rx_from_side(side_a, discovery_pkt).unwrap();
    relay.process_all_queues().unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    let msg = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[9.0, 8.0, 7.0],
        &[DataEndpoint::named("RADIO")],
        2,
    )
    .unwrap();
    relay.rx_from_side(side_c, msg).unwrap();
    relay.process_all_queues().unwrap();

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
fn relay_advertises_only_remote_routes_on_each_side() {
    ensure_topology_test_schema();
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();
    let relay = Relay::new(zero_clock());
    let side_a = relay.add_side_packet_with_options(
        "A",
        move |pkt: &Packet| {
            seen_a_c.lock().unwrap().push(pkt.clone());
            Ok(())
        },
        RelaySideOptions {
            reliable_enabled: false,
            ..RelaySideOptions::default()
        },
    );
    let side_b = relay.add_side_packet_with_options(
        "B",
        move |pkt: &Packet| {
            seen_b_c.lock().unwrap().push(pkt.clone());
            Ok(())
        },
        RelaySideOptions {
            reliable_enabled: false,
            ..RelaySideOptions::default()
        },
    );

    relay
        .rx_from_side(
            side_a,
            build_discovery_announce("NODE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        )
        .unwrap();
    relay
        .rx_from_side(
            side_b,
            build_discovery_announce("NODE_B", 0, &[DataEndpoint::named("SD_CARD")]).unwrap(),
        )
        .unwrap();
    relay.process_all_queues().unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    relay.announce_discovery().unwrap();
    relay.process_all_queues().unwrap();
    let endpoints_on = |packets: &Vec<Packet>| {
        packets
            .iter()
            .find(|pkt| pkt.data_type() == DataType::DiscoveryAnnounce)
            .map(|pkt| crate::discovery::decode_discovery_announce(pkt).unwrap())
            .expect("relay did not advertise an endpoint summary")
    };
    let to_a = endpoints_on(&seen_a.lock().unwrap());
    let to_b = endpoints_on(&seen_b.lock().unwrap());
    assert_eq!(to_a, vec![DataEndpoint::named("SD_CARD")]);
    assert_eq!(to_b, vec![DataEndpoint::named("RADIO")]);
}

#[test]
fn relay_runtime_routes_support_asymmetric_and_ingress_only_links() {
    ensure_topology_test_schema();
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();
    let seen_c_c = seen_c.clone();

    let relay = Relay::new(zero_clock());
    let side_a = relay.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_b = relay.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_c = relay.add_side_packet("C", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    relay.set_route(Some(side_a), side_b, true).unwrap();
    relay.set_route(Some(side_b), side_a, false).unwrap();
    relay.set_side_egress_enabled(side_c, false).unwrap();

    let pkt_a = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    relay.rx_from_side(side_a, pkt_a).unwrap();
    relay.process_all_queues().unwrap();
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_c.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );

    let pkt_b = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[4.0, 5.0, 6.0],
        &[DataEndpoint::named("RADIO")],
        2,
    )
    .unwrap();
    relay.rx_from_side(side_b, pkt_b).unwrap();
    relay.process_all_queues().unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );

    let pkt_c = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[7.0, 8.0, 9.0],
        &[DataEndpoint::named("RADIO")],
        3,
    )
    .unwrap();
    relay.rx_from_side(side_c, pkt_c).unwrap();
    relay.process_all_queues().unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        0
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
fn relay_can_disable_ingress_for_a_side() {
    crate::tests::ensure_common_test_schema();
    let relay = Relay::new(zero_clock());
    let side = relay.add_side_packet("A", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });
    relay.set_side_ingress_enabled(side, false).unwrap();

    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        4,
    )
    .unwrap();

    match relay.rx_from_side(side, pkt) {
        Err(TelemetryError::HandlerError(msg)) => {
            assert!(msg.contains("ingress disabled"));
        }
        other => panic!("expected ingress-disabled error, got {other:?}"),
    }
}

#[test]
fn relay_typed_routes_can_target_one_or_many_sides() {
    ensure_topology_test_schema();
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_d: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();
    let seen_c_c = seen_c.clone();
    let seen_d_c = seen_d.clone();

    let relay = Relay::new(zero_clock());
    let side_a = relay.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_b = relay.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let _side_c = relay.add_side_packet("C", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_d = relay.add_side_packet("D", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_d_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    relay
        .rx_from_side(
            side_b,
            build_discovery_announce("REMOTE_B", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        )
        .unwrap();
    relay
        .rx_from_side(
            side_d,
            build_discovery_announce("REMOTE_D", 1, &[DataEndpoint::named("RADIO")]).unwrap(),
        )
        .unwrap();
    relay.process_all_queues().unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();
    seen_c.lock().unwrap().clear();
    seen_d.lock().unwrap().clear();

    relay
        .set_typed_route(Some(side_a), DataType::named("GPS_DATA"), side_b, true)
        .unwrap();
    relay
        .set_typed_route(Some(side_a), DataType::named("GPS_DATA"), side_d, true)
        .unwrap();
    relay
        .set_source_route_mode(Some(side_a), RouteSelectionMode::Fanout)
        .unwrap();

    let gps_pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    relay.rx_from_side(side_a, gps_pkt).unwrap();
    relay.process_all_queues().unwrap();

    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );
    let first_b = count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA"));
    let first_c = count_packets_of_type(&seen_c.lock().unwrap(), DataType::named("GPS_DATA"));
    let first_d = count_packets_of_type(&seen_d.lock().unwrap(), DataType::named("GPS_DATA"));
    assert_eq!(first_c, 0);
    let first_targets = first_b + first_d;
    assert!((1..=2).contains(&first_targets));

    relay
        .clear_typed_route(Some(side_a), DataType::named("GPS_DATA"), side_b)
        .unwrap();
    relay
        .clear_typed_route(Some(side_a), DataType::named("GPS_DATA"), side_d)
        .unwrap();

    let fallback_pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[9.0, 8.0, 7.0],
        &[DataEndpoint::named("RADIO")],
        2,
    )
    .unwrap();
    relay.rx_from_side(side_a, fallback_pkt).unwrap();
    relay.process_all_queues().unwrap();

    let total_b = count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA"));
    let total_c = count_packets_of_type(&seen_c.lock().unwrap(), DataType::named("GPS_DATA"));
    let total_d = count_packets_of_type(&seen_d.lock().unwrap(), DataType::named("GPS_DATA"));
    assert_eq!(total_c, 0);
    let total_targets = total_b + total_d;
    assert!(total_targets >= first_targets);
    assert!(total_targets <= first_targets + 2);
}

#[test]
fn relay_remove_side_stops_transmit_and_rejects_removed_ingress() {
    ensure_topology_test_schema();
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();
    let seen_c_c = seen_c.clone();

    let relay = Relay::new(zero_clock());
    let side_a = relay.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_b = relay.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    relay.add_side_packet("C", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    relay.remove_side(side_a).unwrap();

    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        5,
    )
    .unwrap();
    relay.rx_from_side(side_b, pkt.clone()).unwrap();
    relay.process_all_queues().unwrap();

    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );
    assert_eq!(
        count_packets_of_type(&seen_c.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    match relay.rx_from_side(side_a, pkt) {
        Err(TelemetryError::HandlerError(msg)) => {
            assert!(msg.contains("invalid side id"));
        }
        other => panic!("expected invalid removed side error, got {other:?}"),
    }
}

#[test]
fn relay_remove_side_updates_discovery_routes_and_announces_remaining_topology() {
    crate::tests::ensure_common_test_schema();
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();

    let relay = Relay::new(zero_clock());
    let side_a = relay.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_b = relay.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    let discovery_pkt =
        build_discovery_announce("REMOTE_B", 0, &[DataEndpoint::named("SD_CARD")]).unwrap();
    relay.rx_from_side(side_b, discovery_pkt).unwrap();
    relay.process_rx_queue().unwrap();
    assert_eq!(relay.export_topology().routes.len(), 1);

    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();
    relay.remove_side(side_a).unwrap();

    let snap = relay.export_topology();
    assert_eq!(snap.routes.len(), 1);
    assert_eq!(
        snap.advertised_endpoints,
        vec![DataEndpoint::named("SD_CARD")]
    );
    assert!(relay.poll_discovery().unwrap());
    relay.process_all_queues().unwrap();

    assert!(seen_a.lock().unwrap().is_empty());
    let b_pkts = seen_b.lock().unwrap().clone();
    let announce = b_pkts
        .iter()
        .find(|pkt| pkt.data_type() == DataType::DiscoveryAnnounce)
        .unwrap();
    let eps = crate::discovery::decode_discovery_announce(announce).unwrap();
    assert!(
        eps.is_empty(),
        "a relay must not reflect a route learned from the only remaining side back to it"
    );
    assert!(
        b_pkts
            .iter()
            .any(|pkt| pkt.data_type() == DataType::DiscoveryTopology)
    );
}
