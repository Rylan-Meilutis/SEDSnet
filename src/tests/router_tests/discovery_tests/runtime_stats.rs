//! Router and relay runtime statistics export.

use super::*;

#[test]
fn router_exports_runtime_stats_with_route_and_type_details() {
    ensure_topology_test_schema();

    let now_ms = Arc::new(AtomicU64::new(0));
    let seen_a = Arc::new(AtomicUsize::new(0));
    let seen_b = Arc::new(AtomicUsize::new(0));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();
    let now_a = now_ms.clone();
    let now_b = now_ms.clone();

    let router = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    let retry_budget = Arc::new(AtomicUsize::new(0));
    let retry_budget_c = retry_budget.clone();
    let side_a = router.add_side_packet("A", move |_pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.fetch_add(1, Ordering::SeqCst);
        now_a.fetch_add(1, Ordering::SeqCst);
        if retry_budget_c.fetch_add(1, Ordering::SeqCst) < 2 {
            // Exercise ordinary immediate handler retries. Explicit transport
            // backpressure is deferred and has its own queue/fairness tests.
            return Err(TelemetryError::Io("transient handler error"));
        }
        Ok(())
    });
    let side_b = router.add_side_packet("B", move |_pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.fetch_add(1, Ordering::SeqCst);
        now_b.fetch_add(3, Ordering::SeqCst);
        Ok(())
    });

    let discovery_a =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    let discovery_b =
        build_discovery_announce("REMOTE_B", 1, &[DataEndpoint::named("RADIO")]).unwrap();
    router.rx_from_side(&discovery_a, side_a).unwrap();
    router.rx_from_side(&discovery_b, side_b).unwrap();

    router
        .set_source_route_mode(None, RouteSelectionMode::Weighted)
        .unwrap();
    router.set_route(None, side_b, false).unwrap();
    router.set_route_weight(None, side_a, 2).unwrap();
    router.set_route_weight(None, side_b, 1).unwrap();
    router.set_route_priority(None, side_a, 7).unwrap();
    router
        .set_typed_route(None, DataType::named("GPS_DATA"), side_a, true)
        .unwrap();
    router
        .set_typed_route(None, DataType::named("GPS_DATA"), side_b, false)
        .unwrap();

    for seq in 0..3 {
        let pkt = Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[seq as f32, seq as f32 + 1.0, seq as f32 + 2.0],
            &[DataEndpoint::named("RADIO")],
            seq as u64,
        )
        .unwrap();
        router.tx_queue(pkt).unwrap();
    }

    let queued = router.export_runtime_stats();
    assert!(queued.queues.tx_len >= 3);
    assert!(queued.queues.tx_bytes > 0);
    assert_eq!(queued.queues.rx_len, 0);

    router.process_tx_queue().unwrap();

    let stats = router.export_runtime_stats();
    assert_eq!(
        stats
            .route_modes
            .iter()
            .find(|mode| mode.src_side_id.is_none())
            .unwrap()
            .selection_mode,
        Some(RouteSelectionMode::Weighted)
    );
    assert!(
        stats
            .route_overrides
            .iter()
            .any(|route| route.src_side_id.is_none()
                && route.dst_side_id == side_b
                && !route.enabled)
    );
    assert!(
        stats
            .route_weights
            .iter()
            .any(|weight| weight.src_side_id.is_none()
                && weight.dst_side_id == side_a
                && weight.weight == 2)
    );
    assert!(
        stats
            .route_priorities
            .iter()
            .any(|priority| priority.src_side_id.is_none()
                && priority.dst_side_id == side_a
                && priority.priority == 7)
    );
    assert!(
        stats
            .typed_route_overrides
            .iter()
            .any(|route| route.src_side_id.is_none()
                && route.data_type == DataType::named("GPS_DATA")
                && route.dst_side_id == side_a
                && route.enabled)
    );
    assert!(
        stats
            .typed_route_overrides
            .iter()
            .any(|route| route.src_side_id.is_none()
                && route.data_type == DataType::named("GPS_DATA")
                && route.dst_side_id == side_b
                && !route.enabled)
    );
    assert_eq!(stats.discovery.route_count, 2);
    assert_eq!(stats.discovery.announcer_count, 2);
    assert_eq!(stats.queues.tx_len, 0);
    assert_eq!(stats.queues.rx_len, 0);
    assert_eq!(stats.reliable.reliable_return_route_count, 0);
    assert_eq!(stats.reliable.end_to_end_pending_count, 0);
    assert_eq!(stats.total_handler_failures, 0);
    assert_eq!(stats.total_handler_retries, 0);

    let side_a_stats = side_stats(&stats, side_a);
    let side_b_stats = side_stats(&stats, side_b);
    let side_a_type = type_stats(side_a_stats, DataType::named("GPS_DATA"));
    assert!(side_a_stats.rx_packets >= 1);
    assert!(!side_a_stats.reliable_enabled);
    assert!(!side_a_stats.link_local_enabled);
    assert!(side_a_stats.ingress_enabled);
    assert!(side_a_stats.egress_enabled);
    assert!(side_a_stats.tx_packets >= 3);
    assert_eq!(side_a_stats.tx_retries, 2);
    assert_eq!(side_a_stats.total_handler_retries, 2);
    assert_eq!(side_a_stats.tx_handler_failures, 0);
    assert_eq!(side_a_stats.local_handler_failures, 0);
    assert_eq!(side_a_stats.local_delivery_packets, 0);
    assert_eq!(side_a_type.tx_packets, 3);
    assert_eq!(side_a_type.handler_failures, 0);
    assert_eq!(side_a_type.relayed_tx_packets, 0);
    assert!(side_a_stats.adaptive.auto_balancing_enabled);
    assert!(side_a_stats.adaptive.estimated_capacity_bps > 0);
    assert!(
        side_a_stats.adaptive.peak_capacity_bps >= side_a_stats.adaptive.estimated_capacity_bps
    );
    assert!(side_a_stats.adaptive.current_usage_bps > 0);
    assert!(side_a_stats.adaptive.peak_usage_bps >= side_a_stats.adaptive.current_usage_bps);
    assert_eq!(
        side_a_stats.adaptive.effective_weight,
        side_a_stats.adaptive.available_headroom_bps.max(1)
    );
    assert!(side_a_stats.adaptive.sample_count >= 3);
    assert!(side_a_stats.adaptive.last_observed_ms > 0);
    assert_eq!(
        side_b_stats
            .data_types
            .iter()
            .find(|item| item.data_type == DataType::named("GPS_DATA"))
            .map(|item| item.tx_packets)
            .unwrap_or(0),
        0
    );
}

#[test]
fn relay_exports_runtime_stats_with_route_and_bandwidth_details() {
    ensure_topology_test_schema();

    let now_ms = Arc::new(AtomicU64::new(0));
    let now_a = now_ms.clone();
    let now_b = now_ms.clone();

    let relay = Relay::new(Box::new(SharedClock {
        now_ms: now_ms.clone(),
    }));
    let side_a = relay.add_side_packet("A", move |_pkt: &Packet| -> TelemetryResult<()> {
        now_a.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    let side_b = relay.add_side_packet("B", move |_pkt: &Packet| -> TelemetryResult<()> {
        now_b.fetch_add(4, Ordering::SeqCst);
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

    relay
        .set_source_route_mode(Some(side_c), RouteSelectionMode::Weighted)
        .unwrap();
    relay.set_route(Some(side_c), side_b, false).unwrap();
    relay.set_route_weight(Some(side_c), side_a, 2).unwrap();
    relay.set_route_weight(Some(side_c), side_b, 1).unwrap();
    relay.set_route_priority(Some(side_c), side_a, 4).unwrap();
    relay
        .set_typed_route(Some(side_c), DataType::named("GPS_DATA"), side_a, true)
        .unwrap();
    relay
        .set_typed_route(Some(side_c), DataType::named("GPS_DATA"), side_b, false)
        .unwrap();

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
    let queued = relay.export_runtime_stats();
    assert_eq!(queued.queues.rx_len, 6);
    assert!(queued.queues.rx_bytes > 0);
    relay.process_all_queues().unwrap();

    let stats = relay.export_runtime_stats();
    assert_eq!(
        stats
            .route_modes
            .iter()
            .find(|mode| mode.src_side_id == Some(side_c))
            .unwrap()
            .selection_mode,
        Some(RouteSelectionMode::Weighted)
    );
    assert!(
        stats
            .route_overrides
            .iter()
            .any(|route| route.src_side_id == Some(side_c)
                && route.dst_side_id == side_b
                && !route.enabled)
    );
    assert!(
        stats
            .route_weights
            .iter()
            .any(|weight| weight.src_side_id == Some(side_c)
                && weight.dst_side_id == side_a
                && weight.weight == 2)
    );
    assert!(
        stats
            .route_priorities
            .iter()
            .any(|priority| priority.src_side_id == Some(side_c)
                && priority.dst_side_id == side_a
                && priority.priority == 4)
    );
    assert!(
        stats
            .typed_route_overrides
            .iter()
            .any(|route| route.src_side_id == Some(side_c)
                && route.data_type == DataType::named("GPS_DATA")
                && route.dst_side_id == side_a
                && route.enabled)
    );
    assert!(
        stats
            .typed_route_overrides
            .iter()
            .any(|route| route.src_side_id == Some(side_c)
                && route.data_type == DataType::named("GPS_DATA")
                && route.dst_side_id == side_b
                && !route.enabled)
    );
    assert_eq!(stats.queues.rx_len, 0);
    assert_eq!(stats.queues.tx_len, 0);
    assert_eq!(stats.total_handler_failures, 0);
    assert_eq!(stats.total_handler_retries, 0);

    let ingress_stats = side_stats(&stats, side_c);
    assert_eq!(ingress_stats.rx_packets, 6);
    assert_eq!(ingress_stats.relayed_rx_packets, 6);
    assert!(stats.reliable.reliable_return_route_count <= ingress_stats.rx_packets as usize);
    let ingress_type = type_stats(ingress_stats, DataType::named("GPS_DATA"));
    assert_eq!(ingress_type.rx_packets, 6);
    assert_eq!(ingress_type.relayed_rx_packets, 6);
    let egress_a = side_stats(&stats, side_a);
    let egress_b = side_stats(&stats, side_b);
    assert!(egress_a.tx_packets > egress_b.tx_packets);
    assert!(egress_a.adaptive.estimated_capacity_bps > 0);
    assert!(egress_a.adaptive.current_usage_bps > 0);
    assert!(egress_a.adaptive.peak_usage_bps >= egress_a.adaptive.current_usage_bps);
    assert_eq!(
        egress_a.adaptive.effective_weight,
        egress_a.adaptive.available_headroom_bps.max(1)
    );
    assert!(egress_a.adaptive.last_observed_ms > 0);
    assert_eq!(
        egress_b
            .data_types
            .iter()
            .find(|item| item.data_type == DataType::named("GPS_DATA"))
            .map(|item| item.tx_packets)
            .unwrap_or(0),
        0
    );
    assert!(stats.discovery.route_count >= 2);
}

#[test]
fn router_runtime_stats_track_ingress_local_handler_failures_and_relayed_rx() {
    ensure_topology_test_schema();

    let failing =
        EndpointHandler::new_packet_handler(DataEndpoint::named("SD_CARD"), |_pkt: &Packet| {
            Err(TelemetryError::HandlerError("local handler failed"))
        });
    let router = Router::new_with_clock(RouterConfig::new(vec![failing]), zero_clock());
    let side = router.add_side_packet("INGRESS", |_pkt: &Packet| Ok(()));

    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD")],
        1,
    )
    .unwrap();
    assert!(matches!(
        router.rx_from_side(&pkt, side),
        Err(TelemetryError::HandlerError("local handler failed"))
    ));

    let stats = router.export_runtime_stats();
    let ingress = side_stats(&stats, side);
    let gps = type_stats(ingress, DataType::named("GPS_DATA"));

    assert_eq!(stats.total_handler_failures, 1);
    assert_eq!(stats.total_handler_retries, MAX_HANDLER_RETRIES as u64);
    assert_eq!(ingress.rx_packets, 1);
    assert!(ingress.rx_bytes > 0);
    assert_eq!(ingress.relayed_rx_packets, 1);
    assert_eq!(ingress.local_delivery_packets, 0);
    assert_eq!(ingress.local_handler_failures, 1);
    assert_eq!(ingress.total_handler_retries, MAX_HANDLER_RETRIES as u64);
    assert_eq!(gps.rx_packets, 1);
    assert_eq!(gps.relayed_rx_packets, 1);
    assert_eq!(gps.handler_failures, 1);
}

#[test]
fn relay_runtime_stats_track_tx_failures_and_retries() {
    ensure_topology_test_schema();

    let relay = Relay::new(zero_clock());
    let side_a = relay.add_side_packet("A", |_pkt: &Packet| {
        Err(TelemetryError::Io("side tx failed hard"))
    });
    let side_b = relay.add_side_packet("B", |_pkt: &Packet| Ok(()));
    let side_c = relay.add_side_packet("C", |_pkt: &Packet| Ok(()));

    let discovery_a =
        build_discovery_announce("REMOTE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    relay.rx_from_side(side_a, discovery_a).unwrap();
    relay.process_rx_queue().unwrap();

    relay
        .set_source_route_mode(Some(side_c), RouteSelectionMode::Failover)
        .unwrap();
    relay.set_route(Some(side_c), side_b, false).unwrap();
    relay.set_route_priority(Some(side_c), side_a, 0).unwrap();

    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[9.0, 8.0, 7.0],
        &[DataEndpoint::named("RADIO")],
        42,
    )
    .unwrap();
    relay.rx_from_side(side_c, pkt).unwrap();
    assert!(matches!(
        relay.process_all_queues(),
        Err(TelemetryError::Io("side tx failed hard"))
    ));

    let stats = relay.export_runtime_stats();
    let failing_side = side_stats(&stats, side_a);
    let ingress = side_stats(&stats, side_c);
    let gps_failures = failing_side
        .data_types
        .iter()
        .find(|item| item.data_type == DataType::named("GPS_DATA"))
        .map(|item| item.handler_failures)
        .unwrap_or(0);

    assert_eq!(stats.total_handler_failures, 1);
    assert_eq!(stats.total_handler_retries, 1);
    assert!(
        stats
            .route_overrides
            .iter()
            .any(|route| route.src_side_id == Some(side_c)
                && route.dst_side_id == side_b
                && !route.enabled)
    );
    assert!(
        stats
            .route_priorities
            .iter()
            .any(|priority| priority.src_side_id == Some(side_c)
                && priority.dst_side_id == side_a
                && priority.priority == 0)
    );
    assert_eq!(ingress.rx_packets, 1);
    assert_eq!(ingress.relayed_rx_packets, 1);
    assert_eq!(failing_side.tx_packets, 0);
    assert_eq!(failing_side.tx_handler_failures, 1);
    assert_eq!(failing_side.tx_retries, 1);
    assert_eq!(failing_side.total_handler_retries, 1);
    assert_eq!(gps_failures, 0);
    let gps_tx_retries = failing_side
        .data_types
        .iter()
        .find(|item| item.data_type == DataType::named("GPS_DATA"))
        .map(|item| item.tx_retries)
        .unwrap_or(0);
    assert_eq!(gps_tx_retries, 0);
}
