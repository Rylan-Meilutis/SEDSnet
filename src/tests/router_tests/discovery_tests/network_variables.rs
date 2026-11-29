//! Network-variable caching, ordering and memory budgets.

use super::*;

#[test]
fn managed_variable_request_replays_latest_value_to_endpoint_handler() {
    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    let ep = DataEndpoint::named("RADIO");

    let seen_client: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_client_c = seen_client.clone();

    let source = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, |_pkt| Ok(()))])
            .with_sender("SOURCE"),
        zero_clock(),
    ));
    source.enable_managed_variable(ty).unwrap();
    source.log(ty, &[1.0_f32, 2.0, 3.0]).unwrap();

    let client = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            ep,
            move |pkt: &Packet| {
                seen_client_c.lock().unwrap().push(pkt.clone());
                Ok(())
            },
        )])
        .with_sender("CLIENT_RESTARTED"),
        zero_clock(),
    ));

    client.enable_managed_variable(ty).unwrap();

    let client_for_source = client.clone();
    source.add_side_packet("to-client", move |pkt: &Packet| {
        client_for_source.rx_from_side(pkt, 0)
    });
    let source_for_client = source.clone();
    client.add_side_packet("to-source", move |pkt: &Packet| {
        source_for_client.rx_from_side(pkt, 0)
    });

    client.request_managed_variable(ty).unwrap();
    source.process_all_queues().unwrap();
    client.process_all_queues().unwrap();

    let seen = seen_client.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].data_type(), ty);
    assert_eq!(seen[0].data_as_f32().unwrap(), vec![1.0, 2.0, 3.0]);
}

#[test]
fn read_only_variable_replica_relays_refresh_request() {
    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    let forwarded: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let forwarded_cb = forwarded.clone();
    let bridge = Router::new_with_clock(
        RouterConfig::default().with_sender("READ_ONLY_BRIDGE"),
        zero_clock(),
    );
    bridge
        .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();
    bridge
        .seed_managed_variable(
            Packet::from_f32_slice(ty, &[1.0_f32, 2.0, 3.0], &[DataEndpoint::named("RADIO")], 0)
                .unwrap(),
        )
        .unwrap();
    let ingress = bridge.add_side_packet("client", |_packet| Ok(()));
    bridge.add_side_packet("owner", move |packet| {
        forwarded_cb.lock().unwrap().push(packet.clone());
        Ok(())
    });

    let request = crate::discovery::build_managed_variable_request("CLIENT", 1, ty).unwrap();
    bridge.rx_from_side(&request, ingress).unwrap();
    bridge.process_all_queues().unwrap();

    assert!(forwarded.lock().unwrap().iter().any(|packet| {
        packet.data_type() == DataType::ManagedVariableRequest
            && crate::discovery::decode_managed_variable_request(packet) == Ok(ty)
    }));
    let topology = bridge.export_topology();
    let client_route = topology
        .routes
        .iter()
        .find(|route| route.side_id == ingress)
        .expect("request ingress becomes a discovered subscriber route");
    assert!(client_route.reachable_network_variables.contains(&ty));
    assert!(client_route.announcers.is_empty());
}

#[test]
fn network_variable_getter_requests_missing_value_and_uses_cache() {
    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    let ep = DataEndpoint::named("RADIO");

    let source = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, |_pkt| Ok(()))])
            .with_sender("NV_SOURCE"),
        zero_clock(),
    ));
    let value = Packet::from_f32_slice(ty, &[9.0_f32, 8.0, 7.0], &[ep], 1).unwrap();
    source.seed_managed_variable(value).unwrap();

    let client = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, |_pkt| Ok(()))])
            .with_sender("NV_CLIENT"),
        zero_clock(),
    ));

    let client_for_source = client.clone();
    source.add_side_packet("to-client", move |pkt: &Packet| {
        client_for_source.rx_from_side(pkt, 0)
    });
    let source_for_client = source.clone();
    client.add_side_packet("to-source", move |pkt: &Packet| {
        source_for_client.rx_from_side(pkt, 0)
    });

    assert!(client.get_network_variable(ty, None).unwrap().is_none());
    source.process_all_queues().unwrap();
    client.process_all_queues().unwrap();

    let cached = client.get_network_variable(ty, None).unwrap().unwrap();
    assert_eq!(cached.data_as_f32().unwrap(), vec![9.0, 8.0, 7.0]);
}

#[test]
fn network_variable_update_callback_runs_on_inbound_cache_change() {
    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    let ep = DataEndpoint::named("RADIO");

    let source = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, |_pkt| Ok(()))])
            .with_sender("NV_SOURCE_CB"),
        zero_clock(),
    ));
    let value = Packet::from_f32_slice(ty, &[4.0_f32, 5.0, 6.0], &[ep], 1).unwrap();
    source.seed_managed_variable(value).unwrap();

    let client = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, |_pkt| Ok(()))])
            .with_sender("NV_CLIENT_CB"),
        zero_clock(),
    ));
    let callback_values = Arc::new(Mutex::new(Vec::<Vec<f32>>::new()));
    let callback_values_c = callback_values.clone();
    client
        .on_network_variable_update(ty, move |pkt| {
            callback_values_c.lock().unwrap().push(pkt.data_as_f32()?);
            Ok(())
        })
        .unwrap();

    let client_for_source = client.clone();
    source.add_side_packet("to-client", move |pkt: &Packet| {
        client_for_source.rx_from_side(pkt, 0)
    });
    let source_for_client = source.clone();
    client.add_side_packet("to-source", move |pkt: &Packet| {
        source_for_client.rx_from_side(pkt, 0)
    });

    assert!(client.get_network_variable(ty, None).unwrap().is_none());
    source.process_all_queues().unwrap();
    client.process_all_queues().unwrap();

    assert_eq!(
        *callback_values.lock().unwrap(),
        vec![vec![4.0_f32, 5.0, 6.0]]
    );
    client.process_all_queues().unwrap();
    assert_eq!(callback_values.lock().unwrap().len(), 1);
}

#[test]
fn network_variable_rejects_an_out_of_order_older_update() {
    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    let ep = DataEndpoint::named("RADIO");
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side = router.add_side_packet("wire", |_pkt| Ok(()));
    router
        .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();
    let observed = Arc::new(Mutex::new(Vec::<Vec<f32>>::new()));
    let observed_c = observed.clone();
    router
        .on_network_variable_update(ty, move |pkt| {
            observed_c.lock().unwrap().push(pkt.data_as_f32()?);
            Ok(())
        })
        .unwrap();

    let newest = Packet::from_f32_slice(ty, &[1.0, 1.0, 1.0], &[ep], 200)
        .unwrap()
        .with_nonce(3);
    let older = Packet::from_f32_slice(ty, &[0.0, 0.0, 0.0], &[ep], 100)
        .unwrap()
        .with_nonce(2);
    router.rx_from_side(&newest, side).unwrap();
    router.rx_from_side(&older, side).unwrap();

    assert_eq!(
        router
            .get_cached_network_variable(ty)
            .unwrap()
            .unwrap()
            .data_as_f32()
            .unwrap(),
        vec![1.0, 1.0, 1.0]
    );
    assert_eq!(*observed.lock().unwrap(), vec![vec![1.0, 1.0, 1.0]]);
}

#[test]
fn network_variable_accepts_rapid_same_timestamp_updates() {
    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    let ep = DataEndpoint::named("RADIO");
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side = router.add_side_packet("wire", |_pkt| Ok(()));
    router
        .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();

    let first = Packet::from_f32_slice(ty, &[1.0, 1.0, 1.0], &[ep], 0)
        .unwrap()
        .with_nonce(u16::MAX);
    let second = Packet::from_f32_slice(ty, &[0.0, 0.0, 0.0], &[ep], 0)
        .unwrap()
        .with_nonce(1);
    router.rx_from_side(&first, side).unwrap();
    router.rx_from_side(&second, side).unwrap();

    assert_eq!(
        router
            .get_cached_network_variable(ty)
            .unwrap()
            .unwrap()
            .data_as_f32()
            .unwrap(),
        vec![0.0, 0.0, 0.0]
    );
}

#[test]
fn compact_sender_alias_cannot_roll_back_a_newer_managed_value() {
    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    let ep = DataEndpoint::named("RADIO");
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side = router.add_side_packed("wire", |_bytes| Ok(()));
    router
        .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();

    let newest = Packet::new(
        ty,
        &[ep],
        "GROUND_STATION",
        200,
        Arc::from([1.0_f32, 1.0, 1.0].map(f32::to_le_bytes).concat()),
    )
    .unwrap();
    router.seed_managed_variable(newest).unwrap();

    let stale = Packet::new(
        ty,
        &[ep],
        "GROUND_STATION",
        100,
        Arc::from([0.0_f32, 0.0, 0.0].map(f32::to_le_bytes).concat()),
    )
    .unwrap();
    let stale_wire = crate::wire_format::pack_packet(&stale);
    router.rx_packed_from_side(&stale_wire, side).unwrap();

    assert_eq!(
        router
            .get_cached_network_variable(ty)
            .unwrap()
            .unwrap()
            .data_as_f32()
            .unwrap(),
        vec![1.0, 1.0, 1.0]
    );
}

#[test]
fn network_variable_setter_caches_and_respects_permissions() {
    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    let ep = DataEndpoint::named("RADIO");
    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, |_pkt| Ok(()))]),
        zero_clock(),
    );
    let pkt = Packet::from_f32_slice(ty, &[1.0_f32, 2.0, 3.0], &[ep], 1).unwrap();

    router.set_network_variable(pkt.clone()).unwrap();
    assert_eq!(
        router
            .get_cached_network_variable(ty)
            .unwrap()
            .unwrap()
            .data_as_f32()
            .unwrap(),
        vec![1.0, 2.0, 3.0]
    );

    router
        .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();
    assert_eq!(
        router.set_network_variable(pkt),
        Err(TelemetryError::PermissionDenied)
    );
    router
        .enable_network_variable(ty, NetworkVariablePermissions::WRITE_ONLY)
        .unwrap();
    assert_eq!(
        router.get_cached_network_variable(ty),
        Err(TelemetryError::PermissionDenied)
    );
}

#[test]
fn reentrant_network_variable_update_precedes_ordinary_user_queue() {
    use std::sync::Weak;
    use std::sync::atomic::AtomicBool;

    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    let ep = DataEndpoint::named("RADIO");
    let router_slot = Arc::new(Mutex::new(Weak::<Router>::new()));
    let seen = Arc::new(Mutex::new(Vec::<Vec<f32>>::new()));
    let injected = Arc::new(AtomicBool::new(false));

    let router = Arc::new(Router::new_with_clock(
        RouterConfig::default().with_sender("NV_PRIORITY"),
        zero_clock(),
    ));
    *router_slot.lock().unwrap() = Arc::downgrade(&router);

    let router_slot_c = router_slot.clone();
    let seen_c = seen.clone();
    let injected_c = injected.clone();
    router.add_side_packet("wire", move |pkt: &Packet| {
        if pkt.data_type() == ty {
            seen_c.lock().unwrap().push(pkt.data_as_f32()?);
            if !injected_c.swap(true, Ordering::SeqCst) {
                router_slot_c
                    .lock()
                    .unwrap()
                    .upgrade()
                    .unwrap()
                    .set_network_variable(Packet::from_f32_slice(
                        ty,
                        &[4.0, 5.0, 6.0],
                        &[ep],
                        2,
                    )?)?;
            }
        }
        Ok(())
    });

    router
        .tx(Packet::from_f32_slice(ty, &[1.0, 2.0, 3.0], &[ep], 1).unwrap())
        .unwrap();
    seen.lock().unwrap().clear();
    router
        .tx_queue(Packet::from_f32_slice(ty, &[7.0, 8.0, 9.0], &[ep], 3).unwrap())
        .unwrap();
    router.process_all_queues().unwrap();

    assert_eq!(
        *seen.lock().unwrap(),
        vec![vec![4.0, 5.0, 6.0], vec![7.0, 8.0, 9.0]]
    );
}

#[test]
fn compact_transport_callback_preserves_network_variable_priority() {
    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    let ep = DataEndpoint::named("RADIO");
    let priorities = Arc::new(Mutex::new(Vec::<u8>::new()));
    let priorities_c = priorities.clone();
    let router = Router::new_with_clock(
        RouterConfig::default().with_sender("NV_WIRE_PRIORITY"),
        zero_clock(),
    );
    router.add_side_packed_with_priority_and_options(
        "wire",
        move |_frame, priority| {
            priorities_c.lock().unwrap().push(priority);
            Ok(())
        },
        RouterSideOptions::default().with_small_packet_transport(24),
    );

    router
        .set_network_variable(Packet::from_f32_slice(ty, &[1.0, 2.0, 3.0], &[ep], 1).unwrap())
        .unwrap();

    let priorities = priorities.lock().unwrap();
    assert!(
        priorities.len() > 1,
        "test packet should use transport chunks"
    );
    assert!(priorities.iter().all(|priority| *priority == 254));
}

#[test]
fn router_and_relay_memory_layout_exports_queue_breakdown() {
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let memory = crate::config::RuntimeMemoryConfig::new(4096, 8, 512, 2.0).unwrap();
    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, |_pkt| Ok(()))])
            .with_memory_config(memory)
            .unwrap(),
        zero_clock(),
    );
    let router_json: serde_json::Value =
        serde_json::from_str(&router.export_memory_layout_json()).unwrap();
    assert_eq!(router_json["kind"], "router");
    assert_eq!(router_json["shared_queue_bytes_allocated"], 4096);
    assert!(
        router_json["shared_queue_bytes_allocated"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(router_json["rx_queue_bytes_used"].is_u64());
    assert!(router_json["tx_queue_bytes_allocated"].as_u64().unwrap() > 0);
    assert!(router_json["network_variable_cache_bytes_used"].is_u64());
    assert_eq!(router_json["recent_rx_bytes_allocated"], 64);

    let relay_cfg = crate::relay::RelayConfig::default()
        .with_memory_config(memory)
        .unwrap();
    let relay = Relay::new_with_config(relay_cfg, zero_clock());
    let relay_json: serde_json::Value =
        serde_json::from_str(&relay.export_memory_layout_json()).unwrap();
    assert_eq!(relay_json["kind"], "relay");
    assert_eq!(relay_json["shared_queue_bytes_allocated"], 4096);
    assert!(relay_json["shared_queue_bytes_allocated"].as_u64().unwrap() > 0);
    assert!(relay_json["rx_queue_bytes_used"].is_u64());
    assert!(relay_json["replay_queue_bytes_allocated"].as_u64().unwrap() > 0);
    assert_eq!(relay_json["recent_rx_bytes_allocated"], 64);
}

#[test]
fn router_runtime_memory_budget_caps_queued_state() {
    let _ = crate::config::try_get_message_meta(DataType::TelemetryError);
    crate::tests::ensure_common_test_schema();
    // This best-effort fixture is declared in the test schema, but is not a
    // built-in protocol type or part of the smaller common fixture. Register
    // only its declared runtime metadata when running this test in isolation.
    if DataType::try_named("BAROMETER_DATA").is_none() {
        let fixture = crate::config::schema_snapshot_from_json_bytes(include_bytes!(
            "../../../../telemetry_config.test.json"
        ))
        .unwrap();
        let barometer = fixture
            .types
            .into_iter()
            .find(|ty| ty.name == "BAROMETER_DATA")
            .unwrap();
        register_data_type_with_description(
            &barometer.name,
            &barometer.description,
            barometer.element,
            &barometer.endpoints,
            barometer.reliable,
            barometer.priority,
        )
        .unwrap();
    }
    let ep = DataEndpoint::named("RADIO");
    // Leave room for the initial discovery snapshot, then verify that
    // sustained user traffic remains within the shared pool.
    // Registered schemas are process-wide and grow during this suite. Keep
    // the same 16 KiB traffic allowance in addition to that fixed metadata.
    let budget = crate::config::schema_bytes_used().saturating_add(16_384);
    let memory = crate::config::RuntimeMemoryConfig::new(budget, 8, 512, 1.5).unwrap();
    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, |_pkt| Ok(()))])
            .with_memory_config(memory)
            .unwrap(),
        zero_clock(),
    );
    router.add_side_packed("budget-link", |_bytes| Ok(()));

    // Saturate with best-effort reports: accepted reliable originals are
    // protected and exert backpressure instead of silently losing ownership.
    for idx in 0..300u64 {
        router
            .log_queue_ts(
                DataType::named("BAROMETER_DATA"),
                idx,
                &[idx as f32, 2.0_f32, 3.0_f32],
            )
            .unwrap();
        let pkt = Packet::from_f32_slice(
            DataType::named("BAROMETER_DATA"),
            &[9.0_f32, 8.0_f32, idx as f32],
            &[DataEndpoint::named("SD_CARD")],
            idx + 10_000,
        )
        .unwrap();
        router.rx_queue(pkt).unwrap();
    }

    let json: serde_json::Value =
        serde_json::from_str(&router.export_memory_layout_json()).unwrap();
    let used = json["shared_queue_bytes_used"].as_u64().unwrap();
    let allocated = json["shared_queue_bytes_allocated"].as_u64().unwrap();
    assert_eq!(allocated, budget as u64);
    assert!(
        used <= allocated,
        "router queued state exceeded runtime memory budget: used={used} allocated={allocated}"
    );
    assert!(router.debug_shared_queue_bytes_used() <= budget);
    assert!(
        json["rx_queue_len"].as_u64().unwrap() + json["tx_queue_len"].as_u64().unwrap() < 600,
        "low budget should evict older queued work instead of growing without bound"
    );
}

#[test]
fn relay_runtime_memory_budget_caps_queued_state() {
    crate::tests::ensure_common_test_schema();
    // The shared ceiling includes the process-wide registered schema. Other
    // tests legitimately add types before this runs; retain an 8 KiB queue
    // allowance above that existing metadata instead of requiring its eviction.
    let budget = crate::config::schema_bytes_used().saturating_add(8192);
    let memory = crate::config::RuntimeMemoryConfig::new(budget, 8, 512, 1.5).unwrap();
    let relay_cfg = crate::relay::RelayConfig::default()
        .with_memory_config(memory)
        .unwrap();
    let relay = Relay::new_with_config(relay_cfg, zero_clock());
    let side_a = relay.add_side_packet("A", |_pkt| Ok(()));
    relay.add_side_packet("B", |_pkt| Ok(()));

    for idx in 0..400u64 {
        let pkt = Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[idx as f32, 4.0_f32, 5.0_f32],
            &[DataEndpoint::named("RADIO")],
            idx,
        )
        .unwrap();
        relay.rx_from_side(side_a, pkt).unwrap();
    }

    let json: serde_json::Value = serde_json::from_str(&relay.export_memory_layout_json()).unwrap();
    let used = json["shared_queue_bytes_used"].as_u64().unwrap();
    let allocated = json["shared_queue_bytes_allocated"].as_u64().unwrap();
    assert_eq!(allocated, budget as u64);
    assert!(
        used <= allocated,
        "relay queued state exceeded runtime memory budget: used={used} allocated={allocated}"
    );
    assert!(
        json["rx_queue_len"].as_u64().unwrap() < 400,
        "low budget should evict older relay RX work instead of growing without bound"
    );
}
