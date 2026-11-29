//! Slow-link liveness, incremental summaries and adaptive capacity.

use super::*;

#[test]
fn link_probe_samples_seed_adaptive_capacity_without_sending_probe_frames() {
    ensure_topology_test_schema();

    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let fast = router.add_side_packet("ETHERNET", |_pkt| Ok(()));
    let slow = router.add_side_packet("LORA", |_pkt| Ok(()));

    router
        .note_side_link_probe_sample(fast, 10_000, 10)
        .unwrap();
    router
        .note_side_link_probe_sample(slow, 250, 5_000)
        .unwrap();

    let stats = router.export_runtime_stats();
    let fast_stats = stats
        .sides
        .iter()
        .find(|side| side.side_name == "ETHERNET")
        .unwrap();
    let slow_stats = stats
        .sides
        .iter()
        .find(|side| side.side_name == "LORA")
        .unwrap();
    assert!(
        fast_stats.adaptive.estimated_capacity_bps > slow_stats.adaptive.estimated_capacity_bps
    );
}

#[test]
fn slow_links_get_only_liveness_between_topology_changes() {
    ensure_topology_test_schema();

    let now_ms = Arc::new(AtomicU64::new(5_000));
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();

    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            |_pkt| Ok(()),
        )]),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    let side = router.add_side_packet("LORA", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    router
        .note_side_link_probe_sample(side, 250, 5_000)
        .unwrap();
    router.announce_discovery().unwrap();
    router.process_tx_queue().unwrap();
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|pkt| pkt.data_type() == DataType::DiscoverySchema)
    );

    seen.lock().unwrap().clear();
    now_ms.store(10_000, Ordering::SeqCst);
    assert!(!router.poll_discovery().unwrap());
    router.process_tx_queue().unwrap();
    assert!(
        seen.lock().unwrap().is_empty(),
        "slow side should wait for the lightweight ping cadence"
    );

    now_ms.store(
        5_000 + DISCOVERY_SLOW_LINK_PING_INTERVAL_MS,
        Ordering::SeqCst,
    );
    assert!(router.poll_discovery().unwrap());
    router.process_tx_queue().unwrap();

    let pkts = seen.lock().unwrap().clone();
    assert_eq!(pkts.len(), 1);
    assert_eq!(pkts[0].data_type(), DataType::DiscoveryAnnounce);
    assert!(
        crate::discovery::decode_discovery_announce(&pkts[0])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn topology_change_sends_only_incremental_route_summary_on_slow_link() {
    ensure_topology_test_schema();

    let now_ms = Arc::new(AtomicU64::new(5_000));
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();
    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            |_pkt| Ok(()),
        )])
        .with_sender("BRIDGE"),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    let slow = router.add_side_packet("SLOW_UPLINK", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let ingress = router.add_side_packet("LOCAL_BUS", |_pkt| Ok(()));
    router
        .note_side_link_probe_sample(slow, 250, 5_000)
        .unwrap();

    // Consume the initial full advertisement. A topology change must
    // update routes immediately without repeating that full graph.
    router.announce_discovery().unwrap();
    router.process_tx_queue().unwrap();
    let initial_packets = seen.lock().unwrap().clone();
    let initial_wire_bytes: usize = initial_packets
        .iter()
        .map(|packet| crate::wire_format::pack_packet(packet).len())
        .sum();
    seen.lock().unwrap().clear();

    now_ms.store(10_000, Ordering::SeqCst);
    router
        .rx_from_side(
            &build_discovery_announce("REMOTE_SD", 10_000, &[DataEndpoint::named("SD_CARD")])
                .unwrap(),
            ingress,
        )
        .unwrap();

    assert!(router.poll_discovery().unwrap());
    router.process_tx_queue().unwrap();
    let packets = seen.lock().unwrap().clone();
    let topology_updates: Vec<_> = packets
        .iter()
        .filter(|pkt| pkt.data_type() == DataType::DiscoveryTopology)
        .map(|pkt| crate::discovery::decode_discovery_topology_update(pkt).unwrap())
        .collect();
    assert!(
        topology_updates.iter().all(|update| update.incremental),
        "a route addition must not resend the full topology graph"
    );
    assert!(
        !packets
            .iter()
            .any(|pkt| pkt.data_type() == DataType::DiscoverySchema),
        "a route addition must not resend the schema"
    );
    let incremental_wire_bytes: usize = packets
        .iter()
        .map(|packet| crate::wire_format::pack_packet(packet).len())
        .sum();
    assert!(
        incremental_wire_bytes < initial_wire_bytes,
        "incremental update ({incremental_wire_bytes} B) must be smaller than full discovery ({initial_wire_bytes} B)"
    );
    let address = packets
        .iter()
        .find(|pkt| pkt.data_type() == DataType::DiscoveryAddress)
        .expect("topology change must emit an immediate route summary");
    assert!(
        crate::discovery::decode_discovery_address(address)
            .unwrap()
            .reachable_endpoints
            .contains(&DataEndpoint::named("SD_CARD")),
        "the new transitive endpoint must be advertised immediately"
    );

    // Repeat the same idempotent delta a small, bounded number of
    // times. Losing one discovery control frame must not postpone
    // convergence until the 120-second full repair snapshot.
    let mut retry_at_ms = 10_250;
    let mut retry_interval_ms = 500;
    for _retry in 1..crate::discovery::DISCOVERY_INCREMENTAL_RETRY_COUNT {
        seen.lock().unwrap().clear();
        now_ms.store(retry_at_ms, Ordering::SeqCst);
        assert!(router.poll_discovery().unwrap());
        router.process_tx_queue().unwrap();
        let retry_packets = seen.lock().unwrap().clone();
        let update = retry_packets
            .iter()
            .find(|pkt| pkt.data_type() == DataType::DiscoveryTopology)
            .map(crate::discovery::decode_discovery_topology_update)
            .transpose()
            .unwrap()
            .expect("bounded retry must repeat the topology delta");
        assert!(update.incremental);
        assert!(
            update
                .boards
                .iter()
                .any(|board| board.sender_id == "REMOTE_SD")
        );
        retry_at_ms += retry_interval_ms;
        retry_interval_ms *= 2;
    }

    seen.lock().unwrap().clear();
    now_ms.store(retry_at_ms, Ordering::SeqCst);
    assert!(router.poll_discovery().unwrap());
    router.process_tx_queue().unwrap();
    assert!(
        seen.lock().unwrap().is_empty(),
        "bounded delta retries must stop on a slow link"
    );
}

#[test]
fn enabling_network_variable_forces_fresh_slow_link_advertisement() {
    ensure_topology_test_schema();

    let now_ms = Arc::new(AtomicU64::new(5_000));
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();
    let router = Router::new_with_clock(
        RouterConfig::default().with_sender("VARIABLE_NODE"),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    let slow = router.add_side_packet("SLOW_UPLINK", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router
        .note_side_link_probe_sample(slow, 250, 5_000)
        .unwrap();

    router.announce_discovery().unwrap();
    router.process_tx_queue().unwrap();
    seen.lock().unwrap().clear();

    now_ms.store(10_000, Ordering::SeqCst);
    router
        .enable_network_variable(
            DataType::named("GPS_DATA"),
            crate::router::NetworkVariablePermissions::READ_ONLY,
        )
        .unwrap();
    assert!(router.poll_discovery().unwrap());
    router.process_tx_queue().unwrap();

    let packets = seen.lock().unwrap().clone();
    assert!(
        !packets
            .iter()
            .any(|pkt| pkt.data_type() == DataType::DiscoveryTopology),
        "network-variable registration must not restart full discovery"
    );
    let address = packets
        .iter()
        .find(|pkt| pkt.data_type() == DataType::DiscoveryAddress)
        .expect("network-variable registration must bypass slow full-summary deadline");
    let advertised = crate::discovery::decode_discovery_address(address).unwrap();
    assert!(
        advertised
            .reachable_network_variables
            .contains(&DataType::named("GPS_DATA"))
    );
}

#[test]
fn newly_discovered_variable_owner_gets_only_the_cached_latest_value() {
    ensure_topology_test_schema();

    let ty = DataType::named("GPS_DATA");
    let endpoint = DataEndpoint::named("RADIO");
    let owner_seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let unrelated_seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let owner_seen_c = owner_seen.clone();
    let unrelated_seen_c = unrelated_seen.clone();
    let router = Router::new_with_clock(
        RouterConfig::default().with_sender("VARIABLE_WRITER"),
        zero_clock(),
    );
    router
        .enable_network_variable(ty, NetworkVariablePermissions::READ_WRITE)
        .unwrap();
    let owner_side = router.add_side_packet("owner", move |pkt: &Packet| {
        owner_seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router.add_side_packet("unrelated", move |pkt: &Packet| {
        unrelated_seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    // With no discovered remote owner, updates remain local instead
    // of being broadcast to every side. Only the latest value matters.
    router
        .set_network_variable(Packet::from_f32_slice(ty, &[1.0, 2.0, 3.0], &[endpoint], 1).unwrap())
        .unwrap();
    router
        .set_network_variable(Packet::from_f32_slice(ty, &[4.0, 5.0, 6.0], &[endpoint], 2).unwrap())
        .unwrap();
    router.process_all_queues().unwrap();
    assert!(
        owner_seen
            .lock()
            .unwrap()
            .iter()
            .all(|pkt| pkt.data_type() != ty)
    );
    assert!(
        unrelated_seen
            .lock()
            .unwrap()
            .iter()
            .all(|pkt| pkt.data_type() != ty)
    );

    let address = crate::discovery::AddressAdvertisement {
        hostname: "VARIABLE_READER".into(),
        address: 42,
        requested_address: 0,
        mode: crate::discovery::ADDRESS_MODE_DYNAMIC,
        state: crate::discovery::ADDRESS_STATE_APPROVED,
        birth_ms: 0,
        owner_hash: 42,
        reachable_endpoints: Vec::new(),
        reachable_network_variables: vec![ty],
        reachable_timesync_sources: Vec::new(),
        link_capabilities: crate::discovery::LinkCapabilities {
            version: 1,
            flags: 0,
            profile: crate::discovery::LINK_PROFILE_CANONICAL,
            max_frame_bytes: 0,
            compact_header_target_bytes: 0,
            max_side_transport_templates: 0,
        },
    };
    let advertisement =
        crate::discovery::build_discovery_address("VARIABLE_READER", 3, &address).unwrap();
    router.rx_from_side(&advertisement, owner_side).unwrap();
    router.process_all_queues().unwrap();

    let owner_values: Vec<Vec<f32>> = owner_seen
        .lock()
        .unwrap()
        .iter()
        .filter(|pkt| pkt.data_type() == ty)
        .map(|pkt| pkt.data_as_f32().unwrap())
        .collect();
    assert_eq!(owner_values, vec![vec![4.0, 5.0, 6.0]]);
    assert!(
        unrelated_seen
            .lock()
            .unwrap()
            .iter()
            .all(|pkt| pkt.data_type() != ty),
        "owner discovery must not fan the cached value out to unrelated sides"
    );

    // Repeating the same idempotent advertisement must not replay the
    // value again; only an actual ownership addition triggers it.
    router.rx_from_side(&advertisement, owner_side).unwrap();
    router.process_all_queues().unwrap();
    assert_eq!(
        owner_seen
            .lock()
            .unwrap()
            .iter()
            .filter(|pkt| pkt.data_type() == ty)
            .count(),
        1
    );
}

#[test]
fn relay_slow_links_get_only_liveness_between_topology_changes() {
    let now_ms = Arc::new(AtomicU64::new(5_000));
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();

    let relay = Relay::new(Box::new(SharedClock {
        now_ms: now_ms.clone(),
    }));
    let side = relay.add_side_packet("LORA", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    relay.note_side_link_probe_sample(side, 250, 5_000).unwrap();
    relay.announce_discovery().unwrap();
    relay.process_tx_queue().unwrap();
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|pkt| pkt.data_type() == DataType::DiscoverySchema)
    );

    seen.lock().unwrap().clear();
    now_ms.store(
        5_000 + DISCOVERY_SLOW_LINK_PING_INTERVAL_MS,
        Ordering::SeqCst,
    );
    assert!(relay.poll_discovery().unwrap());
    relay.process_tx_queue().unwrap();

    let pkts = seen.lock().unwrap().clone();
    assert_eq!(pkts.len(), 1);
    assert_eq!(pkts[0].data_type(), DataType::DiscoveryAnnounce);
    assert!(
        crate::discovery::decode_discovery_announce(&pkts[0])
            .unwrap()
            .is_empty()
    );
}

#[cfg(feature = "timesync")]
#[test]
fn timesync_announces_throttle_only_the_measured_slow_side() {
    let now_ms = Arc::new(AtomicU64::new(5_000));
    let seen_fast: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_slow: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_fast_c = seen_fast.clone();
    let seen_slow_c = seen_slow.clone();

    let router = Router::new_with_clock(
        RouterConfig::default().with_timesync(crate::timesync::TimeSyncConfig {
            role: crate::timesync::TimeSyncRole::Source,
            announce_interval_ms: 1_000,
            ..Default::default()
        }),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    let fast = router.add_side_packet("ETHERNET", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_fast_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let slow = router.add_side_packet("LORA", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_slow_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let local_sender = router.sender().to_string();
    let local_sources = [local_sender.as_str()];

    router
        .set_source_route_mode(None, RouteSelectionMode::Fanout)
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_timesync_sources("FAST_TS", 0, &local_sources).unwrap(),
            fast,
        )
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_timesync_sources("SLOW_TS", 1, &local_sources).unwrap(),
            slow,
        )
        .unwrap();
    router.process_rx_queue().unwrap();
    router.process_tx_queue().unwrap();
    seen_fast.lock().unwrap().clear();
    seen_slow.lock().unwrap().clear();
    router
        .note_side_link_probe_sample(slow, 250, 5_000)
        .unwrap();

    now_ms.store(6_000, Ordering::SeqCst);
    assert!(router.poll_timesync().unwrap());
    router.process_tx_queue().unwrap();
    assert_eq!(
        count_packets_of_type(&seen_fast.lock().unwrap(), DataType::TimeSyncAnnounce),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_slow.lock().unwrap(), DataType::TimeSyncAnnounce),
        1
    );

    seen_fast.lock().unwrap().clear();
    seen_slow.lock().unwrap().clear();
    now_ms.store(7_000, Ordering::SeqCst);
    assert!(router.poll_timesync().unwrap());
    router.process_tx_queue().unwrap();
    assert_eq!(
        count_packets_of_type(&seen_fast.lock().unwrap(), DataType::TimeSyncAnnounce),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_slow.lock().unwrap(), DataType::TimeSyncAnnounce),
        0
    );
    // A route check must not consume the same slow-link allowance twice.
    // Once allowed, subsequent announcements remain throttled for the full
    // configured interval, then one actual announcement is allowed again.
    seen_fast.lock().unwrap().clear();
    seen_slow.lock().unwrap().clear();
    let ready = 6000 + crate::discovery::TIMESYNC_SLOW_LINK_MIN_INTERVAL_MS;
    now_ms.store(ready, Ordering::SeqCst);
    router.note_side_link_probe_sample(slow, 250, 5000).unwrap();
    assert!(router.poll_timesync().unwrap());
    router.process_tx_queue().unwrap();
    assert_eq!(
        count_packets_of_type(&seen_fast.lock().unwrap(), DataType::TimeSyncAnnounce),
        1
    );
    assert_eq!(
        count_packets_of_type(&seen_slow.lock().unwrap(), DataType::TimeSyncAnnounce),
        1
    );
}
