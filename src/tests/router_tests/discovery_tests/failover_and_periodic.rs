//! Failover/weighted route modes, periodic dispatch and control priority.

use super::*;

#[test]
fn router_failover_route_mode_switches_when_preferred_path_expires() {
    crate::tests::ensure_common_test_schema();
    let now_ms = Arc::new(AtomicU64::new(0));
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();

    let router = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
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
    router.rx_from_side(&discovery_a, side_a).unwrap();
    now_ms.store(DISCOVERY_ROUTE_TTL_MS / 2, Ordering::SeqCst);
    let discovery_b = build_discovery_announce(
        "REMOTE_B",
        DISCOVERY_ROUTE_TTL_MS / 2,
        &[DataEndpoint::named("RADIO")],
    )
    .unwrap();
    router.rx_from_side(&discovery_b, side_b).unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    router
        .set_source_route_mode(None, RouteSelectionMode::Failover)
        .unwrap();
    router.set_route_priority(None, side_a, 0).unwrap();
    router.set_route_priority(None, side_b, 1).unwrap();

    let pkt1 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    router.tx(pkt1).unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );

    now_ms.store(DISCOVERY_ROUTE_TTL_MS + 1, Ordering::SeqCst);
    let pkt2 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[2.0, 3.0, 4.0],
        &[DataEndpoint::named("RADIO")],
        2,
    )
    .unwrap();
    router.tx(pkt2).unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
}

#[test]
fn router_weighted_route_mode_falls_back_to_remaining_path_when_other_path_expires() {
    crate::tests::ensure_common_test_schema();
    let now_ms = Arc::new(AtomicU64::new(0));
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();

    let router = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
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
    router.rx_from_side(&discovery_a, side_a).unwrap();
    now_ms.store(DISCOVERY_ROUTE_TTL_MS / 2, Ordering::SeqCst);
    let discovery_b = build_discovery_announce(
        "REMOTE_B",
        DISCOVERY_ROUTE_TTL_MS / 2,
        &[DataEndpoint::named("RADIO")],
    )
    .unwrap();
    router.rx_from_side(&discovery_b, side_b).unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    router
        .set_source_route_mode(None, RouteSelectionMode::Weighted)
        .unwrap();
    router.set_route_weight(None, side_a, 1).unwrap();
    router.set_route_weight(None, side_b, 1).unwrap();

    for seq in 0..2 {
        let pkt = Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[seq as f32, seq as f32 + 1.0, seq as f32 + 2.0],
            &[DataEndpoint::named("RADIO")],
            seq as u64,
        )
        .unwrap();
        router.tx(pkt).unwrap();
    }
    let before_a = count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA"));
    let before_b = count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA"));
    assert_eq!(before_a + before_b, 2);

    now_ms.store(DISCOVERY_ROUTE_TTL_MS + 1, Ordering::SeqCst);
    let pkt3 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[9.0, 10.0, 11.0],
        &[DataEndpoint::named("RADIO")],
        3,
    )
    .unwrap();
    router.tx(pkt3).unwrap();

    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        before_a
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        before_b + 1
    );
}

#[test]
fn router_failover_route_mode_switches_when_preferred_side_is_removed() {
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
        .set_source_route_mode(None, RouteSelectionMode::Failover)
        .unwrap();
    router.set_route_priority(None, side_a, 0).unwrap();
    router.set_route_priority(None, side_b, 1).unwrap();

    let pkt1 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    router.tx(pkt1).unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );

    router.remove_side(side_a).unwrap();
    let pkt2 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[4.0, 5.0, 6.0],
        &[DataEndpoint::named("RADIO")],
        2,
    )
    .unwrap();
    router.tx(pkt2).unwrap();

    let before_a = count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA"));
    let before_b = count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA"));
    assert_eq!(before_a + before_b, 2);
}

#[test]
fn relay_weighted_route_mode_splits_discovered_paths_by_weight() {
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
    let side_c = relay.add_side_packet("C", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let discovery_a =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    let discovery_b =
        build_discovery_announce("REMOTE_B", 1, &[DataEndpoint::named("RADIO")]).unwrap();
    relay.rx_from_side(side_a, discovery_a).unwrap();
    relay.rx_from_side(side_b, discovery_b).unwrap();
    relay.process_rx_queue().unwrap();
    relay.process_tx_queue().unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    relay
        .set_source_route_mode(Some(side_c), RouteSelectionMode::Weighted)
        .unwrap();
    relay.set_route_weight(Some(side_c), side_a, 2).unwrap();
    relay.set_route_weight(Some(side_c), side_b, 1).unwrap();

    for seq in 0..6 {
        let pkt = Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[seq as f32, seq as f32 + 1.0, seq as f32 + 2.0],
            &[DataEndpoint::named("RADIO")],
            seq as u64,
        )
        .unwrap();
        relay.rx_from_side(side_c, pkt).unwrap();
    }
    relay.process_all_queues().unwrap();

    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        4
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        2
    );
}

#[test]
fn relay_failover_route_mode_switches_when_preferred_path_expires() {
    crate::tests::ensure_common_test_schema();
    let now_ms = Arc::new(AtomicU64::new(0));
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();

    let relay = Relay::new(Box::new(SharedClock {
        now_ms: now_ms.clone(),
    }));
    let side_a = relay.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_b = relay.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_c = relay.add_side_packet("C", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let discovery_a =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    relay.rx_from_side(side_a, discovery_a).unwrap();
    relay.process_rx_queue().unwrap();
    relay.process_tx_queue().unwrap();
    now_ms.store(DISCOVERY_ROUTE_TTL_MS / 2, Ordering::SeqCst);
    let discovery_b = build_discovery_announce(
        "REMOTE_B",
        DISCOVERY_ROUTE_TTL_MS / 2,
        &[DataEndpoint::named("RADIO")],
    )
    .unwrap();
    relay.rx_from_side(side_b, discovery_b).unwrap();
    relay.process_rx_queue().unwrap();
    relay.process_tx_queue().unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    relay
        .set_source_route_mode(Some(side_c), RouteSelectionMode::Failover)
        .unwrap();
    relay.set_route_priority(Some(side_c), side_a, 0).unwrap();
    relay.set_route_priority(Some(side_c), side_b, 1).unwrap();

    let pkt1 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    relay.rx_from_side(side_c, pkt1).unwrap();
    relay.process_all_queues().unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );

    now_ms.store(DISCOVERY_ROUTE_TTL_MS + 1, Ordering::SeqCst);
    let pkt2 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[2.0, 3.0, 4.0],
        &[DataEndpoint::named("RADIO")],
        2,
    )
    .unwrap();
    relay.rx_from_side(side_c, pkt2).unwrap();
    relay.process_all_queues().unwrap();
    let before_a = count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA"));
    let before_b = count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA"));
    assert_eq!(before_a + before_b, 2);
}

#[test]
fn relay_weighted_route_mode_falls_back_to_remaining_path_when_other_path_expires() {
    crate::tests::ensure_common_test_schema();
    let now_ms = Arc::new(AtomicU64::new(0));
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();

    let relay = Relay::new(Box::new(SharedClock {
        now_ms: now_ms.clone(),
    }));
    let side_a = relay.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_b = relay.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_c = relay.add_side_packet("C", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let discovery_a =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    relay.rx_from_side(side_a, discovery_a).unwrap();
    relay.process_all_queues().unwrap();
    now_ms.store(DISCOVERY_ROUTE_TTL_MS / 2, Ordering::SeqCst);
    let discovery_b = build_discovery_announce(
        "REMOTE_B",
        DISCOVERY_ROUTE_TTL_MS / 2,
        &[DataEndpoint::named("RADIO")],
    )
    .unwrap();
    relay.rx_from_side(side_b, discovery_b).unwrap();
    relay.process_all_queues().unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    relay
        .set_source_route_mode(Some(side_c), RouteSelectionMode::Weighted)
        .unwrap();
    relay.set_route_weight(Some(side_c), side_a, 1).unwrap();
    relay.set_route_weight(Some(side_c), side_b, 1).unwrap();

    for seq in 0..2 {
        let pkt = Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[seq as f32, seq as f32 + 1.0, seq as f32 + 2.0],
            &[DataEndpoint::named("RADIO")],
            seq as u64,
        )
        .unwrap();
        relay.rx_from_side(side_c, pkt).unwrap();
    }
    relay.process_all_queues().unwrap();
    let before_a = count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA"));
    let before_b = count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA"));
    assert_eq!(before_a + before_b, 2);

    now_ms.store(DISCOVERY_ROUTE_TTL_MS + 1, Ordering::SeqCst);
    let pkt3 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[9.0, 10.0, 11.0],
        &[DataEndpoint::named("RADIO")],
        3,
    )
    .unwrap();
    relay.rx_from_side(side_c, pkt3).unwrap();
    relay.process_all_queues().unwrap();

    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        before_a
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        before_b + 1
    );
}

#[test]
fn relay_failover_route_mode_switches_when_preferred_side_is_removed() {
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
    let side_c = relay.add_side_packet("C", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let discovery_a =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    let discovery_b =
        build_discovery_announce("REMOTE_B", 1, &[DataEndpoint::named("RADIO")]).unwrap();
    relay.rx_from_side(side_a, discovery_a).unwrap();
    relay.rx_from_side(side_b, discovery_b).unwrap();
    relay.process_all_queues().unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    relay
        .set_source_route_mode(Some(side_c), RouteSelectionMode::Failover)
        .unwrap();
    relay.set_route_priority(Some(side_c), side_a, 0).unwrap();
    relay.set_route_priority(Some(side_c), side_b, 1).unwrap();

    let pkt1 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    relay.rx_from_side(side_c, pkt1).unwrap();
    relay.process_all_queues().unwrap();
    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        0
    );

    relay.remove_side(side_a).unwrap();
    let pkt2 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[4.0, 5.0, 6.0],
        &[DataEndpoint::named("RADIO")],
        2,
    )
    .unwrap();
    relay.rx_from_side(side_c, pkt2).unwrap();
    relay.process_all_queues().unwrap();

    assert_eq!(
        count_packets_of_type(&seen_a.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::named("GPS_DATA")),
        1
    );
}

#[test]
fn router_can_disable_ingress_for_a_side() {
    crate::tests::ensure_common_test_schema();
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side = router.add_side_packet("A", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });
    router.set_side_ingress_enabled(side, false).unwrap();

    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        5,
    )
    .unwrap();

    match router.rx_from_side(&pkt, side) {
        Err(TelemetryError::HandlerError(msg)) => {
            assert!(msg.contains("ingress disabled"));
        }
        other => panic!("expected ingress-disabled error, got {other:?}"),
    }
}

#[cfg(feature = "timesync")]
#[test]
fn router_periodic_dispatches_discovery_and_timesync_when_enabled() {
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();

    let router = Router::new_with_clock(
        RouterConfig::default().with_timesync(crate::timesync::TimeSyncConfig {
            role: crate::timesync::TimeSyncRole::Source,
            ..Default::default()
        }),
        zero_clock(),
    );
    router.add_side_packet("NET", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    router.periodic(0).unwrap();

    let pkts = seen.lock().unwrap().clone();
    assert!(pkts.iter().any(|pkt| matches!(
        pkt.data_type(),
        DataType::DiscoveryAddress
            | DataType::DiscoveryAnnounce
            | DataType::DiscoveryTopology
            | DataType::DiscoveryTimeSyncSources
    )));
    assert!(
        pkts.iter()
            .any(|pkt| pkt.data_type() == DataType::TimeSyncAnnounce)
    );
}

#[cfg(feature = "timesync")]
#[test]
fn router_periodic_can_skip_timesync_but_still_dispatch_discovery() {
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();

    let router = Router::new_with_clock(
        RouterConfig::default().with_timesync(crate::timesync::TimeSyncConfig {
            role: crate::timesync::TimeSyncRole::Source,
            ..Default::default()
        }),
        zero_clock(),
    );
    router.add_side_packet("NET", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    router.periodic_no_timesync(0).unwrap();

    let pkts = seen.lock().unwrap().clone();
    assert!(pkts.iter().any(|pkt| matches!(
        pkt.data_type(),
        DataType::DiscoveryAddress
            | DataType::DiscoveryAnnounce
            | DataType::DiscoveryTopology
            | DataType::DiscoveryTimeSyncSources
    )));
    assert!(
        pkts.iter()
            .all(|pkt| pkt.data_type() != DataType::TimeSyncAnnounce)
    );
}

#[cfg(feature = "timesync")]
#[test]
fn queued_timesync_packets_precede_normal_telemetry() {
    crate::tests::ensure_common_test_schema();
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();

    let router = Router::new_with_clock(
        RouterConfig::default().with_timesync(crate::timesync::TimeSyncConfig {
            role: crate::timesync::TimeSyncRole::Consumer,
            ..Default::default()
        }),
        zero_clock(),
    );
    router.add_side_packet("NET", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    router
        .log_queue(DataType::named("GPS_DATA"), &[1.0_f32, 2.0, 3.0])
        .unwrap();
    let announce =
        crate::timesync::build_timesync_announce_with_sender("SRC_FAST", 1, 1_700).unwrap();
    router.rx(&announce).unwrap();
    router.process_tx_queue().unwrap();

    let pkts = seen.lock().unwrap().clone();
    assert!(pkts.len() >= 2);
    let gps_idx = pkts
        .iter()
        .position(|pkt| pkt.data_type() == DataType::named("GPS_DATA"))
        .expect("expected queued GPS packet");
    let request_idx = pkts
        .iter()
        .position(|pkt| pkt.data_type() == DataType::TimeSyncRequest)
        .expect("expected queued time-sync request");
    assert!(request_idx < gps_idx);
}

#[test]
fn queued_discovery_packets_precede_normal_telemetry() {
    crate::tests::ensure_common_test_schema();
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();

    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            |_pkt| Ok(()),
        )]),
        zero_clock(),
    );
    router.add_side_packet("NET", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    router
        .log_queue(DataType::named("GPS_DATA"), &[1.0_f32, 2.0, 3.0])
        .unwrap();
    router.announce_discovery().unwrap();
    router.process_tx_queue().unwrap();

    let pkts = seen.lock().unwrap().clone();
    let gps_idx = pkts
        .iter()
        .position(|pkt| pkt.data_type() == DataType::named("GPS_DATA"))
        .unwrap();
    assert!(gps_idx > 0);
    assert!(
        pkts[..gps_idx]
            .iter()
            .all(|pkt| crate::discovery::is_discovery_type(pkt.data_type()))
    );
}

#[test]
fn reliable_packets_use_discovery_selection_instead_of_flooding() {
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
    let side_b = router.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    let discovery_pkt =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    router.rx_from_side(&discovery_pkt, side_a).unwrap();
    let discovery_pkt =
        build_discovery_announce("REMOTE_B", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    router.rx_from_side(&discovery_pkt, side_b).unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    let msg = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[5.0, 6.0, 7.0],
        &[DataEndpoint::named("RADIO")],
        3,
    )
    .unwrap();
    router.tx(msg).unwrap();

    let seen_a_len = seen_a.lock().unwrap().len();
    let seen_b_len = seen_b.lock().unwrap().len();
    assert_eq!(
        seen_a_len + seen_b_len,
        1,
        "reliable outbound traffic should follow one discovered path instead of flooding",
    );
}
