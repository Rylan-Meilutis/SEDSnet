//! Multi-minute deterministic multinode churn soak (ignored by default).

use super::soak_harness::*;
use super::*;

#[test]
#[ignore = "multi-minute deterministic soak: run explicitly with cargo test --test reliable_drop_test comprehensive_multinode_churn_soak_exercises_stack_features -- --ignored --nocapture"]
fn comprehensive_multinode_churn_soak_exercises_stack_features() {
    #[cfg(feature = "compact-packet-store")]
    let arena = {
        let arena = sedsnet::packet_store::PacketStore::new(512 * 1024, 4096, 512).unwrap();
        sedsnet::packet_store::set_default_store(Some(arena.clone()));
        arena
    };
    ensure_common_test_schema();
    // Explicit finite downstream admission model. Original unbounded
    // callback/FIFO failure is retained as a separate negative witness.
    let topology = RocketTopology::with_callback_backpressure(true);
    let tick_count = std::env::var("SEDSNET_SOAK_TICKS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1_440);
    let tick_ms = std::env::var("SEDSNET_SOAK_TICK_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(250);

    let var_ty = DataType(3_860);
    let bytes_ty = DataType(3_861);
    let _ = sedsnet::config::remove_data_type(var_ty);
    let _ = sedsnet::config::remove_data_type(bytes_ty);
    sedsnet::config::register_data_type_id_with_description(
        var_ty,
        "SOAK_NETWORK_VARIABLE",
        "Network-variable value exercised by the long churn soak.",
        MessageElement::Static(1, MessageDataType::UInt32, MessageClass::Data),
        &[DataEndpoint::named("SD_CARD")],
        ReliableMode::None,
        40,
    )
    .unwrap();
    sedsnet::config::register_data_type_id_with_description(
        bytes_ty,
        "SOAK_DYNAMIC_BYTES",
        "Large dynamic byte payload used to exercise compression and chunking paths.",
        MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        &[DataEndpoint::named("SD_CARD")],
        ReliableMode::None,
        30,
    )
    .unwrap();

    topology
        .gs
        .enable_network_variable(var_ty, NetworkVariablePermissions::READ_WRITE)
        .unwrap();
    topology
        .valve
        .enable_network_variable(var_ty, NetworkVariablePermissions::READ_WRITE)
        .unwrap();
    topology
        .actuator
        .enable_network_variable(var_ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();
    topology
        .gs
        .set_source_route_mode(None, RouteSelectionMode::Weighted)
        .unwrap();
    topology
        .gs
        .set_route_weight(None, topology.gs_gw_side, 4)
        .unwrap();
    topology
        .gs
        .set_route_weight(None, topology.gs_rf_side, 1)
        .unwrap();
    topology
        .gs
        .set_typed_route(None, DataType::named("GPS_DATA"), topology.gs_gw_side, true)
        .unwrap();
    topology
        .gs
        .set_typed_route(None, var_ty, topology.gs_gw_side, true)
        .unwrap();
    topology
        .gs
        .set_typed_route(None, bytes_ty, topology.gs_gw_side, true)
        .unwrap();
    topology
        .gw
        .set_source_route_mode(None, RouteSelectionMode::Failover)
        .unwrap();
    topology
        .rf
        .set_source_route_mode(None, RouteSelectionMode::Weighted)
        .unwrap();
    topology
        .gw
        .set_typed_route(None, DataType::named("GPS_DATA"), topology.gw_ab_side, true)
        .unwrap();
    topology
        .gw
        .set_route_priority(None, topology.gw_ab_side, 1)
        .unwrap();

    let temp_router_side = topology.daq.add_side_packed_with_options(
        "planned_temp_diag",
        |_bytes| Ok(()),
        RouterSideOptions {
            max_frame_bytes: 40,
            ..RouterSideOptions::default().with_ipv6_like_compact_header_target()
        },
    );
    topology.daq.remove_side(temp_router_side).unwrap();
    let temp_relay_side = topology.gw.add_side_packet_with_options(
        "planned_temp_ingress",
        |_pkt| Ok(()),
        RelaySideOptions {
            ingress_enabled: false,
            egress_enabled: false,
            ..RelaySideOptions::default()
        },
    );
    topology
        .gw
        .set_side_ingress_enabled(temp_relay_side, true)
        .unwrap();
    topology
        .gw
        .set_side_egress_enabled(temp_relay_side, true)
        .unwrap();
    topology.gw.remove_side(temp_relay_side).unwrap();

    topology.gs.set_timesync_config(Some(TimeSyncConfig {
        role: TimeSyncRole::Source,
        priority: 1,
        ..TimeSyncConfig::default()
    }));
    topology
        .gs
        .set_local_network_time(sedsnet::timesync::PartialNetworkTime {
            year: Some(2026),
            month: Some(6),
            day: Some(25),
            hour: Some(12),
            minute: Some(0),
            second: Some(0),
            nanosecond: Some(0),
        });
    topology
        .actuator
        .set_timesync_config(Some(TimeSyncConfig::default()));

    let p2p_hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let p2p_stream_hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let hits = p2p_hits.clone();
        topology
            .actuator
            .bind_p2p_port(80, move |msg| {
                let payload = core::str::from_utf8(msg.payload).unwrap_or("<binary>");
                hits.lock().unwrap().push(format!(
                    "AB:{}:{}:{payload}",
                    msg.source_hostname, msg.source_port
                ));
                Ok(())
            })
            .unwrap();
    }
    {
        let hits = p2p_hits.clone();
        topology
            .valve
            .bind_p2p_port(8080, move |msg| {
                let payload = core::str::from_utf8(msg.payload).unwrap_or("<binary>");
                hits.lock().unwrap().push(format!(
                    "VB:{}:{}:{payload}",
                    msg.source_hostname, msg.source_port
                ));
                Ok(())
            })
            .unwrap();
    }
    {
        let hits = p2p_hits.clone();
        topology
            .daq
            .bind_p2p_port(7000, move |msg| {
                let payload = core::str::from_utf8(msg.payload).unwrap_or("<binary>");
                hits.lock().unwrap().push(format!(
                    "DAQ:{}:{}:{payload}",
                    msg.source_hostname, msg.source_port
                ));
                Ok(())
            })
            .unwrap();
    }
    {
        let hits = p2p_stream_hits.clone();
        topology
            .actuator
            .bind_p2p_stream_port(8081, move |event| {
                let payload = core::str::from_utf8(event.payload).unwrap_or("<binary>");
                hits.lock().unwrap().push(format!(
                    "{:?}:{}:{}:{}:{payload}",
                    event.kind, event.peer_hostname, event.peer_port, event.sequence
                ));
                Ok(())
            })
            .unwrap();
    }

    let mut policy = SoakLinkPolicy::new();
    let mut issued_reliable = 0u32;
    let mut issued_variables = 0u32;
    let mut issued_large_payloads = 0u32;
    let mut issued_p2p_hostname = 0u32;
    let mut issued_p2p_address = 0u32;
    let mut issued_p2p_streams = 0u32;
    let mut active_stream: Option<u32> = None;
    let mut active_stream_opened_tick = 0usize;
    let mut active_stream_sent = false;

    topology.gs.announce_discovery().unwrap();
    topology.gw.announce_discovery().unwrap();
    topology.rf.announce_discovery().unwrap();
    topology.actuator.announce_discovery().unwrap();
    topology.valve.announce_discovery().unwrap();
    topology.daq.announce_discovery().unwrap();
    topology.power.announce_discovery().unwrap();
    topology.flight.announce_discovery().unwrap();

    for tick in 0..tick_count {
        policy.maybe_churn(tick);

        if tick == 120 {
            topology
                .gs
                .set_side_egress_enabled(topology.gs_rf_side, false)
                .unwrap();
            policy.planned_disconnects += 1;
        }
        if tick == SOAK_REPLY_OUTAGE_TICK {
            // Ask for the peers' Schema while the Gateway cannot answer.
            topology.gs.request_schema().unwrap();
        }
        if tick == 155 {
            topology
                .gs
                .set_side_egress_enabled(topology.gs_rf_side, true)
                .unwrap();
        }
        if tick == 260 {
            topology
                .gw
                .set_side_ingress_enabled(topology.gw_daq_side, false)
                .unwrap();
            policy.planned_disconnects += 1;
        }
        if tick == 300 {
            topology
                .gw
                .set_side_ingress_enabled(topology.gw_daq_side, true)
                .unwrap();
        }
        if tick == tick_count / 2 {
            topology
                .gw
                .clear_typed_route(None, DataType::named("GPS_DATA"), topology.gw_ab_side)
                .unwrap();
            topology
                .gs
                .set_source_route_mode(None, RouteSelectionMode::Failover)
                .unwrap();
        }

        if tick % 48 == 0 {
            let pkt = Packet::from_f32_slice(
                DataType::named("GPS_DATA"),
                &[issued_reliable as f32, 0.25, 0.5],
                &[DataEndpoint::named("RADIO")],
                topology.now.load(Ordering::SeqCst),
            )
            .unwrap()
            .with_nonce((issued_reliable & 0xFFFF) as u16);
            topology.gs.tx(pkt).unwrap();
            issued_reliable += 1;
        }

        if tick % 96 == 0 {
            let pkt = Packet::from_u32_slice(
                var_ty,
                &[issued_variables],
                &[DataEndpoint::named("SD_CARD")],
                topology.now.load(Ordering::SeqCst),
            )
            .unwrap();
            topology.gs.set_network_variable(pkt).unwrap();
            issued_variables += 1;
        }

        if tick % 144 == 0 {
            let payload = vec![(tick & 0xFF) as u8; 320];
            let pkt = Packet::new(
                bytes_ty,
                &[DataEndpoint::named("SD_CARD")],
                "SOAK_GS",
                topology.now.load(Ordering::SeqCst),
                Arc::<[u8]>::from(payload),
            )
            .unwrap();
            topology.gs.tx(pkt).unwrap();
            issued_large_payloads += 1;
        }

        if tick % 72 == 0 {
            let payload = format!("GET /status/{issued_p2p_hostname} HTTP/1.1\r\n\r\n");
            if topology
                .gs
                .send_p2p_to_hostname("AB", 80, 49_152, payload.as_bytes())
                .is_ok()
            {
                issued_p2p_hostname += 1;
            }
        }

        if tick % 108 == 0 {
            let payload = format!("POST /valve/{issued_p2p_hostname} HTTP/1.1\r\n\r\n");
            if topology
                .gs
                .send_p2p_to_hostname("VB", 8080, 49_153, payload.as_bytes())
                .is_ok()
            {
                issued_p2p_hostname += 1;
            }
        }

        if tick % 120 == 0
            && let Some(entry) = topology.gs.resolve_hostname("DAQ")
        {
            let payload = format!("GET /samples/{issued_p2p_address} HTTP/1.1\r\n\r\n");
            if topology
                .gs
                .send_p2p_to_address(entry.address, 7000, 49_154, payload.as_bytes())
                .is_ok()
            {
                issued_p2p_address += 1;
            }
        }

        if tick >= 80
            && tick % 20 == 0
            && active_stream.is_none()
            && let Ok(stream) = topology.gs.open_p2p_stream_to_hostname("AB", 8081, 49_155)
        {
            active_stream = Some(stream);
            active_stream_opened_tick = tick;
            active_stream_sent = false;
        }

        if tick >= 80
            && !active_stream_sent
            && tick.saturating_sub(active_stream_opened_tick) > 80
            && let Some(stream) = active_stream.take()
        {
            let _ = topology.gs.reset_p2p_stream(stream);
            active_stream_sent = false;
        }

        if tick >= 80
            && tick % 16 == 0
            && let Some(stream) = active_stream
        {
            let payload = format!("GET /stream/{issued_p2p_streams} HTTP/1.1\r\n\r\n");
            if topology
                .gs
                .send_p2p_stream(stream, payload.as_bytes())
                .is_ok()
            {
                issued_p2p_streams += 1;
                active_stream_sent = true;
            }
        }

        if tick >= 160
            && active_stream_sent
            && tick % 160 == 120
            && let Some(stream) = active_stream.take()
        {
            let _ = topology.gs.close_p2p_stream(stream);
            active_stream_sent = false;
        }

        if tick % 50 == 0 {
            topology.gs.announce_discovery().unwrap();
            topology.gw.announce_discovery().unwrap();
            topology.rf.announce_discovery().unwrap();
            topology.actuator.announce_discovery().unwrap();
            topology.valve.announce_discovery().unwrap();
            topology.daq.announce_discovery().unwrap();
            topology.power.announce_discovery().unwrap();
            topology.flight.announce_discovery().unwrap();
            topology.gs.request_topology().unwrap();
            topology.gs.request_schema().unwrap();
        }

        if tick % 64 == 0 {
            let _ = topology.valve.get_network_variable(var_ty, Some(10));
            let _ = topology.actuator.get_network_variable(var_ty, Some(10));
        }

        tolerate_soak_backpressure(topology.gs.periodic(0));
        tolerate_soak_backpressure(topology.actuator.periodic(0));
        tolerate_soak_backpressure(topology.valve.periodic(0));
        tolerate_soak_backpressure(topology.daq.periodic(0));
        tolerate_soak_backpressure(topology.power.periodic(0));
        tolerate_soak_backpressure(topology.flight.periodic(0));
        tolerate_soak_backpressure(topology.gw.periodic(0));
        tolerate_soak_backpressure(topology.rf.periodic(0));
        pump_soak_topology(&topology, tick, &mut policy);
        topology.advance(tick_ms);
    }

    policy.down_until_tick.fill(0);
    for settle_tick in 0..800 {
        tolerate_soak_backpressure(topology.gs.periodic(0));
        tolerate_soak_backpressure(topology.actuator.periodic(0));
        tolerate_soak_backpressure(topology.valve.periodic(0));
        tolerate_soak_backpressure(topology.daq.periodic(0));
        tolerate_soak_backpressure(topology.power.periodic(0));
        tolerate_soak_backpressure(topology.flight.periodic(0));
        tolerate_soak_backpressure(topology.gw.periodic(0));
        tolerate_soak_backpressure(topology.rf.periodic(0));
        pump_soak_topology(&topology, tick_count + settle_tick, &mut policy);
        topology.advance(RELIABLE_RETRANSMIT_MS);
    }

    // After the lossy/disconnected run, prove a fresh command still reaches
    // its destination. Merely observing any traffic earlier is insufficient.
    policy.inject_loss = false;
    policy.down_until_tick.fill(0);
    let recovery_marker = 65_000u32;
    topology
        .gs
        .tx(Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[recovery_marker as f32, 0.25, 0.5],
            &[DataEndpoint::named("RADIO")],
            topology.now.load(Ordering::SeqCst),
        )
        .unwrap()
        .with_nonce(65_000))
        .unwrap();
    for recovery_tick in 0..400 {
        pump_soak_topology(&topology, tick_count + 800 + recovery_tick, &mut policy);
        topology.advance(RELIABLE_RETRANSMIT_MS);
        if topology
            .actuator_hits
            .lock()
            .unwrap()
            .contains(&recovery_marker)
        {
            break;
        }
    }
    assert!(
        topology
            .actuator_hits
            .lock()
            .unwrap()
            .contains(&recovery_marker),
        "fresh command must arrive after restoring links; GS topology={:?}; Gateway topology={:?}; Actuator topology={:?}; GS runtime={:?}; Gateway runtime={:?}",
        topology.gs.export_topology(),
        topology.gw.export_topology(),
        topology.actuator.export_topology(),
        topology.gs.export_runtime_stats(),
        topology.gw.export_runtime_stats()
    );
    eprintln!(
        "fault-injection ordered delivery failures: {}; post-recovery delivery: PASS",
        SOAK_ORDERED_FAILURES.load(Ordering::SeqCst)
    );

    // Hop streams that gave up during an outage resumed. The planned
    // reply outage makes at least one give up; once links are clean,
    // fresh Schema rounds cross every hop, nothing gives up again, and
    // every queue drains (a stream still stuck would hold its frames).
    let hop_exhausted = |topology: &RocketTopology| -> u64 {
        [
            topology.gs.export_runtime_stats(),
            topology.gw.export_runtime_stats(),
            topology.rf.export_runtime_stats(),
            topology.actuator.export_runtime_stats(),
            topology.valve.export_runtime_stats(),
            topology.daq.export_runtime_stats(),
            topology.power.export_runtime_stats(),
            topology.flight.export_runtime_stats(),
        ]
        .iter()
        .map(|stats| stats.reliable.exhausted.hop_ordered)
        .sum()
    };
    let exhausted_in_faults = hop_exhausted(&topology);
    assert!(
        exhausted_in_faults >= 1 && SOAK_HOP_EXHAUSTED.load(Ordering::SeqCst) >= 1,
        "an outage longer than the hop retry window must have exercised hop resynchronisation"
    );
    for round in 0..3 {
        topology.gs.request_schema().unwrap();
        for resume_tick in 0..40 {
            pump_soak_topology(
                &topology,
                tick_count + 1_400 + round * 40 + resume_tick,
                &mut policy,
            );
            topology.advance(RELIABLE_RETRANSMIT_MS);
        }
    }
    assert_eq!(
        hop_exhausted(&topology),
        exhausted_in_faults,
        "a hop stream gave up again on clean links: it did not resume"
    );
    for (name, stats) in [
        ("GS", topology.gs.export_runtime_stats()),
        ("GW", topology.gw.export_runtime_stats()),
        ("RF", topology.rf.export_runtime_stats()),
        ("AB", topology.actuator.export_runtime_stats()),
        ("VB", topology.valve.export_runtime_stats()),
        ("DAQ", topology.daq.export_runtime_stats()),
        ("PB", topology.power.export_runtime_stats()),
        ("FC", topology.flight.export_runtime_stats()),
    ] {
        assert_eq!(
            (stats.queues.tx_len, stats.queues.replay_len),
            (0, 0),
            "{name} still holds frames after recovery on clean links: {:?}",
            stats.queues
        );
    }
    eprintln!(
        "hop resynchronisations during faults: {exhausted_in_faults}; post-recovery resumption: PASS"
    );
    let actuator_hits = topology.actuator_hits.lock().unwrap().clone();
    assert!(
        !actuator_hits.is_empty(),
        "actuator should receive reliable packets during churn: got 0, issued {issued_reliable}"
    );
    assert!(
        policy.delivered > 100,
        "soak did not deliver enough frames: {policy:?}"
    );
    assert!(
        policy.dropped > 0,
        "soak did not drop any frames: {policy:?}"
    );
    assert!(
        policy.random_disconnects > 0 && policy.planned_disconnects >= 2,
        "disconnect/reconnect paths were not exercised: {policy:?}"
    );
    assert!(topology.gs.export_topology().routers.len() >= 2);
    assert!(topology.gw.export_topology().routers.len() >= 2);
    let gs_stats = topology.gs.export_runtime_stats();
    let gs_tx_packets: u64 = gs_stats.sides.iter().map(|side| side.tx_packets).sum();
    let gs_rx_packets: u64 = gs_stats.sides.iter().map(|side| side.rx_packets).sum();
    assert!(gs_tx_packets > 0);
    assert!(gs_rx_packets > 0);
    assert!(gs_stats.discovery.route_count > 0 || gs_stats.discovery.announcer_count > 0);
    let gw_stats = topology.gw.export_runtime_stats();
    let accepted = topology
        .callback_admission
        .accepted
        .each_ref()
        .map(|n| n.load(Ordering::Relaxed));
    let refused = topology
        .callback_admission
        .refused
        .each_ref()
        .map(|n| n.load(Ordering::Relaxed));
    let max_queued = topology
        .callback_admission
        .max_queued
        .each_ref()
        .map(|n| n.load(Ordering::Relaxed));
    assert!(
        refused.iter().any(|n| *n != 0),
        "finite callback backpressure must actually be exercised"
    );
    for (link, maximum) in max_queued.iter().enumerate() {
        assert!(
            *maximum <= original_link_quantum(link) as u64,
            "hidden accepted backlog exceeded declared model capacity"
        );
    }
    println!(
        "SOAK_CALLBACK_ADMISSION accepted={accepted:?} refused={refused:?} max_queued={max_queued:?}"
    );

    let gw_tx_packets: u64 = gw_stats.sides.iter().map(|side| side.tx_packets).sum();
    let gw_rx_packets: u64 = gw_stats.sides.iter().map(|side| side.rx_packets).sum();
    assert!(gw_tx_packets > 0);
    assert!(gw_rx_packets > 0);
    assert!(
        topology
            .gs
            .export_memory_layout_json()
            .contains("network_variable_cache_bytes")
    );
    assert!(
        topology
            .valve
            .get_cached_network_variable(var_ty)
            .unwrap()
            .is_some()
    );
    assert!(topology.gs.network_time_ms().is_some());
    assert!(issued_large_payloads > 0);
    assert_eq!(topology.gs.current_address(), 0x1001);
    assert_eq!(topology.actuator.current_address(), 0x2001);
    assert_eq!(topology.power.current_address(), 0x3001);
    assert_ne!(
        topology.valve.current_address(),
        0x2001,
        "requested valve address should shift when it conflicts with AB's static address"
    );
    assert_ne!(topology.daq.current_address(), 0);
    let gs_ab = topology.gs.resolve_hostname("AB").unwrap();
    let gs_vb = topology.gs.resolve_hostname("VB").unwrap();
    let gs_daq = topology.gs.resolve_hostname("DAQ").unwrap();
    assert_eq!(gs_ab.address, 0x2001);
    assert_eq!(
        gs_ab.mode,
        sedsnet::router::AddressAssignmentMode::Static(0x2001)
    );
    assert_ne!(gs_vb.address, 0x2001);
    assert_eq!(gs_daq.address, topology.daq.current_address());
    assert!(issued_p2p_hostname > 0);
    assert!(issued_p2p_address > 0);
    let p2p_stream_hits = p2p_stream_hits.lock().unwrap().clone();
    assert!(
        issued_p2p_streams > 0,
        "P2P stream data was never issued; stream hits: {p2p_stream_hits:?}"
    );
    let p2p_hits = p2p_hits.lock().unwrap().clone();
    let gs_topology_senders: Vec<String> = topology
        .gs
        .export_topology()
        .routers
        .iter()
        .map(|board| board.sender_id.clone())
        .collect();
    assert!(
        p2p_hits
            .iter()
            .any(|hit| hit.starts_with("AB:GS:49152:GET /status/")),
        "static-address P2P hostname service was not exercised: hits={p2p_hits:?}, topology={gs_topology_senders:?}"
    );
    assert!(
        p2p_hits
            .iter()
            .any(|hit| hit.starts_with("VB:GS:49153:POST /valve/")),
        "requested-address P2P hostname service was not exercised: {p2p_hits:?}"
    );
    assert!(
        p2p_hits
            .iter()
            .any(|hit| hit.starts_with("DAQ:GS:49154:GET /samples/")),
        "dynamic-address P2P address service was not exercised: {p2p_hits:?}"
    );
    assert!(
        p2p_stream_hits
            .iter()
            .any(|hit| hit.starts_with("Accepted:GS:49155:0:")),
        "P2P stream accept was not exercised: {p2p_stream_hits:?}"
    );
    assert!(
        p2p_stream_hits
            .iter()
            .any(|hit| hit.contains("GET /stream/")),
        "P2P stream data was not exercised: {p2p_stream_hits:?}"
    );

    exercise_compact_side_transport_in_soak(topology.now.clone());

    {
        sedsnet::crypto::register_software_key(0xC0DE, b"0123456789abcdef0123456789abcdef")
            .unwrap();
        let encrypted_ty = DataType(3_862);
        let _ = sedsnet::config::remove_data_type(encrypted_ty);
        sedsnet::config::register_data_type_id_with_description_and_e2e_encryption(
            encrypted_ty,
            "SOAK_E2E_BYTES",
            "Encrypted byte payload used by the long churn soak.",
            MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            &[DataEndpoint::named("RADIO")],
            ReliableMode::None,
            50,
            sedsnet::E2eEncryptionPolicy::PreferOn,
        )
        .unwrap();
        let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_c = captured.clone();
        let crypto_router = Router::new_with_clock(
            RouterConfig::default()
                .with_sender("SOAK_CRYPTO")
                .with_e2e_encryption(RouterE2eEncryptionMode::Preferred)
                .with_e2e_key_id(0xC0DE),
            shared_clock(topology.now.clone()),
        );
        crypto_router.add_side_packed("encrypted-link", move |bytes| {
            *captured_c.lock().unwrap() = bytes.to_vec();
            Ok(())
        });
        let payload = [9_u8, 8, 7, 6, 5, 4, 3, 2];
        crypto_router
            .tx(Packet::new(
                encrypted_ty,
                &[DataEndpoint::named("RADIO")],
                "SOAK_CRYPTO",
                topology.now.load(Ordering::SeqCst),
                Arc::<[u8]>::from(&payload[..]),
            )
            .unwrap())
            .unwrap();
        let wire = captured.lock().unwrap().clone();
        assert!(!wire.windows(payload.len()).any(|window| window == payload));
        let decoded = wire_format::unpack_packet(&wire).unwrap();
        assert_eq!(decoded.data_type(), encrypted_ty);
        assert_eq!(decoded.payload(), payload);
    }

    let _ = sedsnet::config::remove_data_type(var_ty);
    let _ = sedsnet::config::remove_data_type(bytes_ty);
    #[cfg(feature = "compact-packet-store")]
    {
        eprintln!("churn arena stats: {:?}", arena.stats());
        sedsnet::packet_store::set_default_store(None);
    }
}
