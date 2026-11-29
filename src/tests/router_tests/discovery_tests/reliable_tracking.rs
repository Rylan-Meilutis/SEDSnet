//! End-to-end reliable tracking, bounded state and queued discovery learning.

use super::*;

#[test]
fn route_expiry_does_not_acknowledge_either_reliable_mode() {
    use std::sync::Arc;

    ensure_topology_test_schema();
    for mode in [crate::ReliableMode::Ordered, crate::ReliableMode::Unordered] {
        let ty = crate::config::register_data_type_with_description(
            if mode == crate::ReliableMode::Ordered {
                "ORDERED_EXPIRY"
            } else {
                "UNORDERED_EXPIRY"
            },
            "expiry reliability fixture",
            crate::MessageElement::Static(
                3,
                crate::MessageDataType::Float32,
                crate::MessageClass::Data,
            ),
            &[DataEndpoint::named("RADIO")],
            mode,
            1,
        )
        .unwrap();

        let now_ms = Arc::new(AtomicU64::new(0));
        let clock = Box::new(SharedClock {
            now_ms: now_ms.clone(),
        });
        let router = Router::new_with_clock(RouterConfig::default().with_sender("SRC"), clock);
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
                &build_discovery_announce("DEST_A", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
                side,
            )
            .unwrap();
        router
            .rx_from_side(
                &build_discovery_announce("DEST_B", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
                side,
            )
            .unwrap();

        let pkt =
            Packet::from_f32_slice(ty, &[11.0, 0.0, 0.0], &[DataEndpoint::named("RADIO")], 11)
                .unwrap();
        let packet_id = pkt.packet_id();
        router.tx(pkt).unwrap();
        assert_eq!(
            router.debug_end_to_end_pending_destination_count(packet_id),
            Some(2)
        );

        let ack = Packet::new(
            DataType::ReliableAck,
            &crate::message_meta(DataType::ReliableAck).endpoints,
            "E2EACK:DEST_A",
            0,
            Arc::<[u8]>::from(packet_id.to_le_bytes().to_vec()),
        )
        .unwrap();
        router.rx_from_side(&ack, side).unwrap();
        assert_eq!(
            router.debug_end_to_end_pending_destination_count(packet_id),
            Some(1)
        );

        now_ms.store(DISCOVERY_ROUTE_TTL_MS + 1, Ordering::SeqCst);
        router.periodic_no_timesync(0).unwrap();
        assert_eq!(
            router.debug_end_to_end_pending_destination_count(packet_id),
            // Neither an ordered nor an unordered destination has ACKed.
            // Route expiry may change retry routing, never delivery success.
            Some(1)
        );
    }
}

#[test]
fn in_flight_end_to_end_destinations_survive_topology_reachability_changes() {
    crate::tests::ensure_common_test_schema();
    let router = Router::new_with_clock(
        RouterConfig::default().with_sender("SRC"),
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
            &build_discovery_announce("DEST_A", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
            side,
        )
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_announce("DEST_B", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
            side,
        )
        .unwrap();

    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[21.0, 0.0, 0.0],
        &[DataEndpoint::named("RADIO")],
        21,
    )
    .unwrap();
    let packet_id = pkt.packet_id();
    router.tx(pkt).unwrap();
    assert_eq!(
        router.debug_end_to_end_pending_destination_count(packet_id),
        Some(2)
    );

    router
        .rx_from_side(
            &build_discovery_announce("DEST_A", 1, &[DataEndpoint::named("SD_CARD")]).unwrap(),
            side,
        )
        .unwrap();
    router
        .rx_from_side(
            &build_discovery_announce("DEST_B", 1, &[DataEndpoint::named("SD_CARD")]).unwrap(),
            side,
        )
        .unwrap();

    assert_eq!(
        router.debug_end_to_end_pending_destination_count(packet_id),
        Some(2)
    );
}

#[test]
fn in_flight_end_to_end_destinations_survive_runtime_data_type_removal() {
    crate::tests::ensure_common_test_schema();
    use crate::config::{register_data_type_with_description, remove_data_type_by_name};
    use crate::{MessageClass, MessageDataType, MessageElement, ReliableMode};

    let type_name = "DISCOVERY_INFLIGHT_TYPE_9101";
    let _ = remove_data_type_by_name(type_name);
    let custom_ty = register_data_type_with_description(
        type_name,
        "inflight custom type",
        MessageElement::Dynamic(MessageDataType::Binary, MessageClass::Data),
        &[DataEndpoint::named("RADIO")],
        ReliableMode::None,
        3,
    )
    .unwrap();

    let router = Router::new_with_clock(
        RouterConfig::default().with_sender("SRC"),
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
            &build_discovery_announce("DEST_A", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
            side,
        )
        .unwrap();

    let pkt = Packet::new(
        custom_ty,
        &[DataEndpoint::named("RADIO")],
        "SRC",
        0,
        Arc::<[u8]>::from(vec![1u8, 2, 3, 4]),
    )
    .unwrap();
    let packet_id = pkt.packet_id();
    // This best-effort schema requests a receipt explicitly. Ordinary
    // best-effort telemetry must not acquire tracking implicitly; the frozen
    // contract must still survive removal of its runtime schema definition.
    let wire = wire_format::pack_packet_with_wire_contract(
        &pkt,
        None,
        Some(crate::message_meta(custom_ty).element),
        &[crate::packet::hash_bytes_u64(
            0x517C_C1B7_2722_0A95,
            b"DEST_A",
        )],
    )
    .unwrap();
    router.tx_packed(wire).unwrap();
    assert_eq!(
        router.debug_end_to_end_pending_destination_count(packet_id),
        Some(1)
    );

    assert!(remove_data_type_by_name(type_name).unwrap());
    router.periodic_no_timesync(0).unwrap();
    assert_eq!(
        router.debug_end_to_end_pending_destination_count(packet_id),
        Some(1)
    );
}

#[test]
fn explicit_target_contract_skips_wrong_local_router_delivery() {
    crate::tests::ensure_common_test_schema();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();
    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            move |_pkt| {
                hits_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )])
        .with_sender("LOCAL"),
        StepClock::new_box(0, 0),
    );
    let side = router.add_side_packet("LINK", |_pkt: &Packet| Ok(()));

    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[41.0, 0.0, 0.0],
        &[DataEndpoint::named("RADIO")],
        41,
    )
    .unwrap();
    let wire = wire_format::pack_packet_with_wire_contract(
        &pkt,
        Some(wire_format::ReliableHeader {
            flags: wire_format::RELIABLE_FLAG_UNSEQUENCED,
            seq: 0,
            ack: 0,
        }),
        Some(crate::message_meta(pkt.data_type()).element),
        &[crate::packet::hash_bytes_u64(
            0x517C_C1B7_2722_0A95,
            "OTHER_DEST".as_bytes(),
        )],
    )
    .unwrap();
    router.rx_packed_from_side(&wire, side).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[test]
fn reliable_router_state_stays_bounded_under_unacked_traffic() {
    crate::tests::ensure_common_test_schema();
    let router = Router::new_with_clock(
        RouterConfig::default().with_sender("SRC"),
        StepClock::new_box(0, 0),
    );
    let side = router.add_side_packed_with_options(
        "link",
        |_bytes| Ok(()),
        RouterSideOptions {
            reliable_enabled: true,
            ..RouterSideOptions::default()
        },
    );

    router
        .rx_from_side(
            &build_discovery_announce("DEST_A", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
            side,
        )
        .unwrap();

    for idx in 0..(RELIABLE_MAX_END_TO_END_PENDING.max(1) + 4) {
        let pkt = Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[idx as f32, 0.0, 0.0],
            &[DataEndpoint::named("RADIO")],
            idx as u64,
        )
        .unwrap();
        let _ = router.tx(pkt);
    }

    assert!(router.debug_end_to_end_tracked_count() <= RELIABLE_MAX_END_TO_END_PENDING.max(1));

    for idx in 0..(RELIABLE_MAX_RETURN_ROUTES.max(1) + 4) {
        let pkt = Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[idx as f32, 1.0, 0.0],
            &[DataEndpoint::named("RADIO")],
            (1000 + idx) as u64,
        )
        .unwrap();
        router.rx_from_side(&pkt, side).unwrap();
    }

    assert!(router.debug_reliable_return_route_count() <= RELIABLE_MAX_RETURN_ROUTES.max(1));
}

#[test]
fn discovery_topology_counts_against_shared_queue_budget() {
    ensure_topology_test_schema();
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side = router.add_side_packed("link", |_bytes| Ok(()));

    let mut refused = 0;
    for idx in 0..128 {
        let boards = vec![TopologyBoardNode {
            sender_id: format!("REMOTE_BOARD_{idx}_{}", "x".repeat(512)),
            reachable_endpoints: vec![DataEndpoint::named("RADIO"), DataEndpoint::named("SD_CARD")],
            reachable_timesync_sources: vec![format!("TIME_{idx}_{}", "y".repeat(256))],
            connections: vec![format!("CONN_{idx}_{}", "z".repeat(512))],
        }];
        let sender = format!("SRC_{idx}");
        let pkt = build_discovery_topology(&sender, idx as u64, &boards).unwrap();
        match router.rx_from_side(&pkt, side) {
            Ok(()) => {}
            Err(TelemetryError::Io("shared priority queue saturated")) => refused += 1,
            other => panic!("unexpected topology admission result: {other:?}"),
        }
    }

    assert!(
        router.debug_shared_queue_bytes_used() <= crate::config::MAX_QUEUE_BUDGET,
        "discovery topology state must be part of the shared queue budget"
    );
    assert!(refused > 0, "excess metadata must be refused");
    assert!(
        router
            .export_topology()
            .routes
            .iter()
            .any(|route| route.side_id == side
                && route
                    .announcers
                    .iter()
                    .any(|peer| peer.sender_id == "SRC_0")),
        "new topology must not erase a retained peer"
    );
}

#[test]
fn multi_node_memory_exhaustion_keeps_runtime_pools_bounded() {
    // Other unit tests register process-global schemas. Their unrelated catalog
    // can already exceed this fixture's 24 KiB before its workload starts.
    // Keep the exact workload/bounds in a fresh process of this feature binary.
    const CHILD: &str = "SEDSNET_TEST_MULTI_NODE_MEMORY_CHILD";
    if std::env::var(CHILD).as_deref() != Ok("1") {
        let qualified = concat!(
            module_path!(),
            "::multi_node_memory_exhaustion_keeps_runtime_pools_bounded"
        );
        let name = qualified.split_once("::").unwrap().1;
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads=1", "--nocapture"])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn isolated memory fixture");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                result => {
                    let _ = child.kill();
                    let output = child
                        .wait_with_output()
                        .expect("reap failed memory fixture");
                    panic!(
                        "isolated memory fixture timed out or wait failed: {result:?}; {output:?}"
                    );
                }
            }
        }
        let output = child
            .wait_with_output()
            .expect("collect isolated memory fixture");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "isolated memory fixture failed: {stdout} {stderr}"
        );
        assert!(
            stdout.contains("running 1 test") && stdout.contains("1 passed; 0 failed"),
            "isolated memory fixture did not execute exactly one test: {stdout} {stderr}"
        );
        println!(
            "ISOLATED_MEMORY_WORKLOAD: exact child passed; six nodes, 180 rounds, 24576-byte bound unchanged"
        );
        return;
    }
    ensure_topology_test_schema();
    let budget = 24 * 1024usize;
    let memory = RuntimeMemoryConfig::new(budget, 16, 512, 1.5).unwrap();
    let ep = DataEndpoint::named("RADIO");
    let mut nodes = Vec::new();
    let mut max_discovery_seen = Vec::new();

    for idx in 0..6usize {
        let cfg = RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, |_pkt| Ok(()))])
            .with_hostname(format!("MEM_NODE_{idx}"))
            .with_memory_config(memory)
            .unwrap();
        let router = Router::new_with_clock(cfg, zero_clock());
        let side = router.add_side_packed("mesh", |_bytes| Ok(()));
        nodes.push((format!("node-{idx}"), router, side));
        max_discovery_seen.push(0u64);
    }

    fn assert_pool(label: &str, router: &Router, budget: usize, queued_inputs: u64) {
        let json: serde_json::Value =
            serde_json::from_str(&router.export_memory_layout_json()).unwrap();
        let used = json["shared_queue_bytes_used"].as_u64().unwrap();
        let allocated = json["shared_queue_bytes_allocated"].as_u64().unwrap();
        assert_eq!(
            allocated, budget as u64,
            "{label}: runtime memory pool changed unexpectedly"
        );
        assert!(
            used <= allocated,
            "{label}: shared queue budget exceeded: used={used} allocated={allocated} layout={json}"
        );
        assert!(
            json["discovery_bytes_used"].as_u64().unwrap() <= allocated,
            "{label}: discovery state exceeded pool: layout={json}"
        );
        assert!(
            json["rx_queue_bytes_used"].as_u64().unwrap()
                + json["tx_queue_bytes_used"].as_u64().unwrap()
                <= allocated,
            "{label}: queued packet state exceeded pool: layout={json}"
        );

        if queued_inputs > 128 {
            let retained =
                json["rx_queue_len"].as_u64().unwrap() + json["tx_queue_len"].as_u64().unwrap();
            assert!(
                retained < queued_inputs,
                "{label}: low memory pool did not evict queued work: retained={retained} inputs={queued_inputs} layout={json}"
            );
        }
    }

    fn discovery_bytes(router: &Router) -> u64 {
        let json: serde_json::Value =
            serde_json::from_str(&router.export_memory_layout_json()).unwrap();
        json["discovery_bytes_used"].as_u64().unwrap()
    }

    let mut queued_inputs = 0u64;
    for round in 0..180u64 {
        let topology = (0..4)
            .map(|slot| TopologyBoardNode {
                sender_id: format!(
                    "REMOTE_{round}_{slot}_{}",
                    "n".repeat(48 + (slot * 8) as usize)
                ),
                reachable_endpoints: vec![DataEndpoint::named("RADIO")],
                reachable_timesync_sources: vec![format!("TIME_{round}_{slot}_{}", "t".repeat(32))],
                connections: vec![format!("LINK_{round}_{slot}_{}", "c".repeat(64))],
            })
            .collect::<Vec<_>>();
        let topology_pkt =
            build_discovery_topology(&format!("DISCOVERY_SRC_{round}"), round, &topology).unwrap();

        for (idx, (label, router, side)) in nodes.iter().enumerate() {
            let learned = router.rx_from_side(&topology_pkt, *side);
            assert!(
                matches!(
                    learned,
                    Ok(()) | Err(TelemetryError::Io("shared priority queue saturated"))
                ),
                "{label}: topology admission failed at round {round}: result={learned:?}; queued_inputs={queued_inputs}; layout={}; queue_lengths_rx_tx_recent={:?}; remaining_e2e_owners={}",
                router.export_memory_layout_json(),
                router.debug_queue_lengths(),
                router.debug_end_to_end_tracked_count(),
            );
            max_discovery_seen[idx] = max_discovery_seen[idx].max(discovery_bytes(router));
            let queued = router.log_queue_ts(
                DataType::named("GPS_DATA"),
                round * 10 + idx as u64,
                &[round as f32, idx as f32, (round + idx as u64) as f32],
            );
            // Retained discovery may leave no room for new telemetry. Reject
            // it explicitly rather than erasing live routes to admit a packet.
            assert!(
                matches!(
                    queued,
                    Ok(()) | Err(TelemetryError::Io("shared priority queue saturated"))
                ),
                "{label}: unexpected telemetry admission failure at round {round}: {queued:?}; queued_inputs={queued_inputs}; layout={}; queue_lengths_rx_tx_recent={:?}; remaining_e2e_owners={}",
                router.export_memory_layout_json(),
                router.debug_queue_lengths(),
                router.debug_end_to_end_tracked_count(),
            );
            let pkt = Packet::from_f32_slice(
                DataType::named("GPS_DATA"),
                &[idx as f32, round as f32, 42.0],
                &[DataEndpoint::named("RADIO")],
                10_000 + round * 10 + idx as u64,
            )
            .unwrap();
            let received = router.rx_queue(pkt);
            assert!(
                matches!(
                    received,
                    Ok(()) | Err(TelemetryError::Io("shared priority queue saturated"))
                ),
                "{label}: RX admission failed at round {round}: result={received:?}; queued_inputs={queued_inputs}; layout={}; queue_lengths_rx_tx_recent={:?}; remaining_e2e_owners={}",
                router.export_memory_layout_json(),
                router.debug_queue_lengths(),
                router.debug_end_to_end_tracked_count(),
            );
            queued_inputs += u64::from(queued.is_ok()) + u64::from(received.is_ok());

            if round % 15 == 0 {
                assert_pool(label, router, budget, queued_inputs);
            }
        }
    }

    for (idx, (label, router, _side)) in nodes.iter().enumerate() {
        assert_pool(label, router, budget, queued_inputs);
        assert!(
            max_discovery_seen[idx] > 0,
            "{label}: pressure test did not add any discovered node state"
        );
    }
}

#[test]
fn queued_packed_discovery_learns_routes_for_locally_handled_endpoints() {
    ensure_topology_test_schema();
    let seen_remote: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_remote_c = seen_remote.clone();

    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            |_pkt| Ok(()),
        )]),
        zero_clock(),
    );
    let side_remote =
        router.add_side_packet("REMOTE", move |pkt: &Packet| -> TelemetryResult<()> {
            seen_remote_c.lock().unwrap().push(pkt.clone());
            Ok(())
        });

    let discovery_pkt =
        build_discovery_announce("REMOTE_NODE", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    let discovery_bytes = wire_format::pack_packet(&discovery_pkt);
    router
        .rx_packed_queue_from_side(discovery_bytes.as_ref(), side_remote)
        .unwrap();
    router.process_rx_queue().unwrap();

    let topo = router.export_topology();
    assert_eq!(topo.routes.len(), 1);
    assert_eq!(
        topo.routes[0].reachable_endpoints,
        vec![DataEndpoint::named("RADIO")]
    );
    assert_eq!(
        topo.advertised_endpoints,
        vec![DataEndpoint::named("RADIO")]
    );

    let msg = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        11,
    )
    .unwrap();
    router.tx(msg).unwrap();

    let got = seen_remote.lock().unwrap().clone();
    assert_eq!(count_packets_of_type(&got, DataType::named("GPS_DATA")), 0);
}

#[test]
fn queued_packet_discovery_updates_route_table_after_full_queue_drain() {
    crate::tests::ensure_common_test_schema();
    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            |_pkt| Ok(()),
        )]),
        zero_clock(),
    );
    let side_fill =
        router.add_side_packet("FILL", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let discovery_pkt = build_discovery_announce(
        "AB",
        0,
        &[DataEndpoint::named("RADIO"), DataEndpoint::TimeSync],
    )
    .unwrap();
    router.rx_queue_from_side(discovery_pkt, side_fill).unwrap();
    router.process_all_queues_with_timeout(0).unwrap();

    let topo = router.export_topology();
    assert_eq!(topo.routes.len(), 1);
    assert_eq!(topo.routes[0].side_name, "FILL");
    assert_eq!(
        topo.routes[0].reachable_endpoints,
        vec![DataEndpoint::named("RADIO")]
    );
    assert!(
        topo.advertised_endpoints
            .contains(&DataEndpoint::named("SD_CARD")),
        "local endpoints should remain advertised"
    );
    assert!(
        topo.advertised_endpoints
            .contains(&DataEndpoint::named("RADIO")),
        "learned remote endpoints should be reflected in advertised discovery state"
    );
}

#[test]
fn queued_packed_discovery_timesync_sources_update_route_table_after_full_queue_drain() {
    crate::tests::ensure_common_test_schema();
    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            |_pkt| Ok(()),
        )]),
        zero_clock(),
    );
    let side_fill =
        router.add_side_packet("FILL", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let announce = build_discovery_announce("AB", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    let announce_bytes = wire_format::pack_packet(&announce);
    router
        .rx_packed_queue_from_side(announce_bytes.as_ref(), side_fill)
        .unwrap();

    let sources = build_discovery_timesync_sources("AB", 0, &["AB", "AB_BACKUP"]).unwrap();
    let source_bytes = wire_format::pack_packet(&sources);
    router
        .rx_packed_queue_from_side(source_bytes.as_ref(), side_fill)
        .unwrap();

    router.process_all_queues_with_timeout(0).unwrap();

    let topo = router.export_topology();
    assert_eq!(topo.routes.len(), 1);
    assert_eq!(topo.routes[0].side_name, "FILL");
    assert_eq!(
        topo.routes[0].reachable_endpoints,
        vec![DataEndpoint::named("RADIO")]
    );
    assert_eq!(
        topo.routes[0].reachable_timesync_sources,
        vec!["AB".to_string(), "AB_BACKUP".to_string()]
    );
    assert!(
        topo.advertised_timesync_sources.contains(&"AB".to_string()),
        "learned timesync sources should be exported in topology"
    );
}

#[test]
fn queued_packed_discovery_from_same_sender_is_ignored_and_local_endpoint_does_not_flood() {
    crate::tests::ensure_common_test_schema();
    use crate::config::DEVICE_IDENTIFIER;

    let seen_remote: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_remote_c = seen_remote.clone();

    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            |_pkt| Ok(()),
        )]),
        zero_clock(),
    );
    let side_remote =
        router.add_side_packet("REMOTE", move |pkt: &Packet| -> TelemetryResult<()> {
            seen_remote_c.lock().unwrap().push(pkt.clone());
            Ok(())
        });

    let discovery_pkt =
        build_discovery_announce(DEVICE_IDENTIFIER, 0, &[DataEndpoint::named("RADIO")]).unwrap();
    let discovery_bytes = wire_format::pack_packet(&discovery_pkt);
    router
        .rx_packed_queue_from_side(discovery_bytes.as_ref(), side_remote)
        .unwrap();
    router.process_rx_queue().unwrap();

    let topo = router.export_topology();
    assert!(topo.routes.is_empty());
    assert_eq!(
        topo.advertised_endpoints,
        vec![DataEndpoint::named("RADIO")]
    );

    let msg = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[4.0, 5.0, 6.0],
        &[DataEndpoint::named("RADIO")],
        12,
    )
    .unwrap();
    router.tx(msg).unwrap();

    assert!(seen_remote.lock().unwrap().is_empty());
}
