//! Relay topology, link-local scoping and timesync discovery routing.

use super::*;

#[test]
fn relay_exports_aggregated_topology() {
    ensure_topology_test_schema();

    let relay = Relay::new(zero_clock());
    let side_a = relay.add_side_packet("A", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });
    relay.add_side_packet("B", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let discovery_pkt = build_discovery_announce(
        "NODE_A",
        0,
        &[DataEndpoint::named("RADIO"), DataEndpoint::named("SD_CARD")],
    )
    .unwrap();
    relay.rx_from_side(side_a, discovery_pkt).unwrap();
    relay.process_all_queues().unwrap();

    let snap = relay.export_topology();
    assert_eq!(
        snap.advertised_endpoints,
        vec![DataEndpoint::named("SD_CARD"), DataEndpoint::named("RADIO")]
    );
    assert!(snap.routers.iter().any(
        |board| board.sender_id == "RELAY" && board.connections.contains(&"NODE_A".to_string())
    ));
    assert_eq!(snap.routes.len(), 1);
    assert_eq!(snap.routes[0].side_name, "A");
    assert_eq!(snap.routes[0].announcers.len(), 1);
    assert_eq!(snap.routes[0].announcers[0].sender_id, "NODE_A");
    assert!(
        snap.routes[0].announcers[0]
            .routers
            .iter()
            .any(|board| board.sender_id == "NODE_A")
    );
}

#[test]
fn relay_periodic_dispatches_discovery() {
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
    relay.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    let discovery_pkt =
        build_discovery_announce("NODE_A", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    relay.rx_from_side(side_a, discovery_pkt).unwrap();
    relay.periodic(0).unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    relay.periodic(0).unwrap();

    assert!(
        seen_b
            .lock()
            .unwrap()
            .iter()
            .any(|pkt| pkt.data_type() == DataType::DiscoveryAnnounce)
    );
}

#[test]
fn relay_end_to_end_acked_holders_clear_when_discovered_holder_expires() {
    crate::tests::ensure_common_test_schema();
    let now_ms = Arc::new(AtomicU64::new(0));
    let relay = Relay::new(Box::new(SharedClock {
        now_ms: now_ms.clone(),
    }));
    let side = relay.add_side_packet("A", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    relay
        .rx_from_side(
            side,
            build_discovery_announce("DEST_A", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        )
        .unwrap();
    relay.process_all_queues().unwrap();

    let packet_id = 77u64;
    let ack = Packet::new(
        DataType::ReliableAck,
        &crate::message_meta(DataType::ReliableAck).endpoints,
        "E2EACK:DEST_A",
        0,
        Arc::<[u8]>::from(packet_id.to_le_bytes().to_vec()),
    )
    .unwrap();
    relay.rx_from_side(side, ack).unwrap();
    relay.process_all_queues().unwrap();
    assert_eq!(
        relay.debug_end_to_end_acked_destination_count(packet_id),
        Some(1)
    );

    now_ms.store(DISCOVERY_ROUTE_TTL_MS + 1, Ordering::SeqCst);
    relay.periodic(0).unwrap();
    assert_eq!(
        relay.debug_end_to_end_acked_destination_count(packet_id),
        None
    );
}

#[test]
fn relay_keeps_forwarding_to_unacked_destinations_after_reachability_changes() {
    crate::tests::ensure_common_test_schema();
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();
    let relay = Relay::new(zero_clock());
    let ingress =
        relay.add_side_packet("INGRESS", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });
    let link = relay.add_side_packet("LINK", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    relay
        .rx_from_side(
            link,
            build_discovery_announce("DEST_A", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        )
        .unwrap();
    relay
        .rx_from_side(
            link,
            build_discovery_announce("DEST_B", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        )
        .unwrap();
    relay.process_all_queues().unwrap();

    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[31.0, 0.0, 0.0],
        &[DataEndpoint::named("RADIO")],
        31,
    )
    .unwrap();
    let packet_id = pkt.packet_id();
    relay.rx_from_side(ingress, pkt.clone()).unwrap();
    relay.process_all_queues().unwrap();
    seen.lock().unwrap().clear();

    let ack = Packet::new(
        DataType::ReliableAck,
        &crate::message_meta(DataType::ReliableAck).endpoints,
        "E2EACK:DEST_A",
        0,
        Arc::<[u8]>::from(packet_id.to_le_bytes().to_vec()),
    )
    .unwrap();
    relay.rx_from_side(link, ack).unwrap();
    relay.process_all_queues().unwrap();

    relay
        .rx_from_side(
            link,
            build_discovery_announce("DEST_B", 1, &[DataEndpoint::named("SD_CARD")]).unwrap(),
        )
        .unwrap();
    relay.process_all_queues().unwrap();

    relay.rx_from_side(ingress, pkt).unwrap();
    relay.process_all_queues().unwrap();
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|p| p.data_type() == DataType::named("GPS_DATA"))
    );
}

#[test]
fn reliable_relay_state_stays_bounded_under_unacked_traffic() {
    crate::tests::ensure_common_test_schema();
    let relay = Relay::new(zero_clock());
    let side = relay.add_side_packet("A", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    for idx in 0..(RELIABLE_MAX_RETURN_ROUTES.max(1) + 4) {
        let pkt = Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[idx as f32, 2.0, 0.0],
            &[DataEndpoint::named("RADIO")],
            idx as u64,
        )
        .unwrap();
        relay.rx_from_side(side, pkt).unwrap();
    }
    assert!(relay.debug_reliable_return_route_count() <= RELIABLE_MAX_RETURN_ROUTES.max(1));

    let packet_id = 123u64;
    for idx in 0..(RELIABLE_MAX_END_TO_END_PENDING.max(1) + 4) {
        let ack = Packet::new(
            DataType::ReliableAck,
            &crate::message_meta(DataType::ReliableAck).endpoints,
            &format!("E2EACK:DEST_{idx}"),
            idx as u64,
            Arc::<[u8]>::from(packet_id.to_le_bytes().to_vec()),
        )
        .unwrap();
        relay.rx_from_side(side, ack).unwrap();
    }
    assert!(
        relay
            .debug_end_to_end_acked_destination_count(packet_id)
            .unwrap_or(0)
            <= RELIABLE_MAX_END_TO_END_PENDING.max(1)
    );

    for idx in 0..(RELIABLE_MAX_END_TO_END_ACK_CACHE.max(1) + 4) {
        let ack = Packet::new(
            DataType::ReliableAck,
            &crate::message_meta(DataType::ReliableAck).endpoints,
            "E2EACK:DEST_A",
            idx as u64,
            Arc::<[u8]>::from((10_000u64 + idx as u64).to_le_bytes().to_vec()),
        )
        .unwrap();
        relay.rx_from_side(side, ack).unwrap();
    }
    assert!(
        relay.debug_end_to_end_acked_packet_count() <= RELIABLE_MAX_END_TO_END_ACK_CACHE.max(1)
    );
}

#[test]
fn link_local_only_packets_stay_on_software_bus_sides() {
    let Some(software_bus) = endpoint_by_name("SOFTWARE_BUS") else {
        return;
    };
    let Some(ipc_message) = datatype_by_name("IPC_MESSAGE") else {
        return;
    };
    let seen_net: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_ll: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_net_c = seen_net.clone();
    let seen_ll_c = seen_ll.clone();

    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    router.add_side_packet("NET", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_net_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router.add_side_packet_with_options(
        "LL",
        move |pkt: &Packet| -> TelemetryResult<()> {
            seen_ll_c.lock().unwrap().push(pkt.clone());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: false,
            link_local_enabled: true,
            ..RouterSideOptions::default()
        },
    );

    let pkt = Packet::new(
        ipc_message,
        &[software_bus],
        "IPC_NODE",
        7,
        Arc::<[u8]>::from(b"hello-ipc".as_slice()),
    )
    .unwrap();
    router.tx(pkt).unwrap();

    let ipc_count_net = seen_net
        .lock()
        .unwrap()
        .iter()
        .filter(|pkt| pkt.data_type() == ipc_message)
        .count();
    let ipc_count_ll = seen_ll
        .lock()
        .unwrap()
        .iter()
        .filter(|pkt| pkt.data_type() == ipc_message)
        .count();
    assert_eq!(ipc_count_net, 0);
    assert_eq!(ipc_count_ll, 1);
}

#[test]
fn runtime_registered_ipc_stays_off_network_sides() {
    ensure_topology_test_schema();
    let ep_name = "RUNTIME_IPC_EP_9901";
    let ty_name = "RUNTIME_IPC_MSG_9901";
    let _ = remove_data_type_by_name(ty_name);
    let _ = remove_endpoint_by_name(ep_name);

    let runtime_ipc_ep = register_endpoint_with_description(ep_name, "runtime ipc endpoint", true)
        .expect("register runtime ipc endpoint");
    let runtime_ipc_ty = register_data_type_with_description(
        ty_name,
        "runtime ipc type",
        MessageElement::Dynamic(MessageDataType::Binary, MessageClass::Data),
        &[runtime_ipc_ep],
        ReliableMode::None,
        1,
    )
    .expect("register runtime ipc type");

    let seen_net: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_ll: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_net_c = seen_net.clone();
    let seen_ll_c = seen_ll.clone();

    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    router.add_side_packet("NET", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_net_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router.add_side_packet_with_options(
        "IPC",
        move |pkt: &Packet| -> TelemetryResult<()> {
            seen_ll_c.lock().unwrap().push(pkt.clone());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: false,
            link_local_enabled: true,
            ..RouterSideOptions::default()
        },
    );

    let pkt = Packet::new(
        runtime_ipc_ty,
        &[runtime_ipc_ep],
        "RUNTIME_IPC_NODE",
        17,
        Arc::<[u8]>::from(b"runtime-ipc".as_slice()),
    )
    .unwrap();
    router.tx(pkt).unwrap();

    let ipc_count_net = seen_net
        .lock()
        .unwrap()
        .iter()
        .filter(|pkt| pkt.data_type() == runtime_ipc_ty)
        .count();
    let ipc_count_ll = seen_ll
        .lock()
        .unwrap()
        .iter()
        .filter(|pkt| pkt.data_type() == runtime_ipc_ty)
        .count();
    assert_eq!(ipc_count_net, 0);
    assert_eq!(ipc_count_ll, 1);

    assert!(remove_data_type_by_name(ty_name).unwrap());
    assert!(remove_endpoint_by_name(ep_name).unwrap());
}

#[test]
fn link_local_routes_ignore_non_link_local_discovery_candidates() {
    let Some(software_bus) = endpoint_by_name("SOFTWARE_BUS") else {
        return;
    };
    let Some(ipc_message) = datatype_by_name("IPC_MESSAGE") else {
        return;
    };
    let seen_net: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_ll: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_net_c = seen_net.clone();
    let seen_ll_c = seen_ll.clone();

    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let side_net = router.add_side_packet("NET", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_net_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_ll = router.add_side_packet_with_options(
        "LL",
        move |pkt: &Packet| -> TelemetryResult<()> {
            seen_ll_c.lock().unwrap().push(pkt.clone());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: false,
            link_local_enabled: true,
            ..RouterSideOptions::default()
        },
    );

    let pkt_net = build_discovery_announce("NET_NODE", 0, &[software_bus]).unwrap();
    router.rx_from_side(&pkt_net, side_net).unwrap();
    let pkt_ll = build_discovery_announce("LL_NODE", 0, &[software_bus]).unwrap();
    router.rx_from_side(&pkt_ll, side_ll).unwrap();
    seen_net.lock().unwrap().clear();
    seen_ll.lock().unwrap().clear();

    let pkt = Packet::new(
        ipc_message,
        &[software_bus],
        "IPC_NODE",
        8,
        Arc::<[u8]>::from(b"stay-local".as_slice()),
    )
    .unwrap();
    router.tx(pkt).unwrap();

    let ipc_count_net = seen_net
        .lock()
        .unwrap()
        .iter()
        .filter(|pkt| pkt.data_type() == ipc_message)
        .count();
    let ipc_count_ll = seen_ll
        .lock()
        .unwrap()
        .iter()
        .filter(|pkt| pkt.data_type() == ipc_message)
        .count();
    assert_eq!(ipc_count_net, 0);
    assert_eq!(ipc_count_ll, 1);
}

#[test]
fn relay_link_local_routes_ignore_non_link_local_discovery_candidates() {
    let Some(software_bus) = endpoint_by_name("SOFTWARE_BUS") else {
        return;
    };
    let Some(ipc_message) = datatype_by_name("IPC_MESSAGE") else {
        return;
    };
    let seen_net: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_ll: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_net_c = seen_net.clone();
    let seen_ll_c = seen_ll.clone();

    let relay = Relay::new(zero_clock());
    let side_net = relay.add_side_packet("NET", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_net_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_ll = relay.add_side_packet_with_options(
        "LL",
        move |pkt: &Packet| -> TelemetryResult<()> {
            seen_ll_c.lock().unwrap().push(pkt.clone());
            Ok(())
        },
        crate::relay::RelaySideOptions {
            reliable_enabled: false,
            link_local_enabled: true,
            ..crate::relay::RelaySideOptions::default()
        },
    );
    let side_src = relay.add_side_packet("SRC", |_pkt: &Packet| -> TelemetryResult<()> { Ok(()) });

    let pkt_net = build_discovery_announce("NET_NODE", 0, &[software_bus]).unwrap();
    relay.rx_from_side(side_net, pkt_net).unwrap();
    let pkt_ll = build_discovery_announce("LL_NODE", 0, &[software_bus]).unwrap();
    relay.rx_from_side(side_ll, pkt_ll).unwrap();
    relay.process_all_queues().unwrap();
    seen_net.lock().unwrap().clear();
    seen_ll.lock().unwrap().clear();

    let pkt = Packet::new(
        ipc_message,
        &[software_bus],
        "IPC_NODE",
        9,
        Arc::<[u8]>::from(b"relay-local".as_slice()),
    )
    .unwrap();
    relay.rx_from_side(side_src, pkt).unwrap();
    relay.process_all_queues().unwrap();

    let ipc_count_net = seen_net
        .lock()
        .unwrap()
        .iter()
        .filter(|pkt| pkt.data_type() == ipc_message)
        .count();
    let ipc_count_ll = seen_ll
        .lock()
        .unwrap()
        .iter()
        .filter(|pkt| pkt.data_type() == ipc_message)
        .count();
    assert_eq!(ipc_count_net, 0);
    assert_eq!(ipc_count_ll, 1);
}

#[test]
fn discovery_hides_link_local_endpoints_from_network_sides() {
    let Some(software_bus) = endpoint_by_name("SOFTWARE_BUS") else {
        return;
    };
    let seen_net: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_ll: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_net_c = seen_net.clone();
    let seen_ll_c = seen_ll.clone();

    let router = Router::new_with_clock(
        RouterConfig::new(vec![
            EndpointHandler::new_packet_handler(software_bus, |_pkt| Ok(())),
            EndpointHandler::new_packet_handler(DataEndpoint::named("RADIO"), |_pkt| Ok(())),
        ]),
        zero_clock(),
    );
    router.add_side_packet("NET", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_net_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router.add_side_packet_with_options(
        "LL",
        move |pkt: &Packet| -> TelemetryResult<()> {
            seen_ll_c.lock().unwrap().push(pkt.clone());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: false,
            link_local_enabled: true,
            ..RouterSideOptions::default()
        },
    );

    router.announce_discovery().unwrap();
    router.process_tx_queue().unwrap();

    let net = seen_net.lock().unwrap().clone();
    let ll = seen_ll.lock().unwrap().clone();
    let net_announce = net
        .iter()
        .find(|pkt| pkt.data_type() == DataType::DiscoveryAddress)
        .unwrap();
    let ll_announce = ll
        .iter()
        .find(|pkt| pkt.data_type() == DataType::DiscoveryAddress)
        .unwrap();
    let net_eps = crate::discovery::decode_discovery_address(net_announce)
        .unwrap()
        .reachable_endpoints;
    let ll_eps = crate::discovery::decode_discovery_address(ll_announce)
        .unwrap()
        .reachable_endpoints;
    assert!(!net_eps.contains(&software_bus));
    assert!(net_eps.contains(&DataEndpoint::named("RADIO")));
    assert!(ll_eps.contains(&software_bus));
}

#[cfg(feature = "timesync")]
#[test]
fn discovery_keeps_timesync_endpoint_out_of_user_reachability_when_enabled() {
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();

    let router = Router::new_with_clock(
        RouterConfig::default().with_timesync(crate::timesync::TimeSyncConfig::default()),
        zero_clock(),
    );
    router.add_side_packet("NET", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    router.announce_discovery().unwrap();
    router.process_tx_queue().unwrap();

    let topo = router.export_topology();
    assert!(!topo.advertised_endpoints.contains(&DataEndpoint::TimeSync));
}

#[cfg(feature = "timesync")]
#[test]
fn timesync_packets_use_discovery_candidates_instead_of_flooding() {
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();

    let router = Router::new_with_clock(
        RouterConfig::default().with_timesync(crate::timesync::TimeSyncConfig::default()),
        zero_clock(),
    );
    let side_a = router.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    let discovery_pkt = build_discovery_timesync_sources("REMOTE_A", 0, &["REMOTE_A"]).unwrap();
    router.rx_from_side(&discovery_pkt, side_a).unwrap();
    let announce =
        crate::timesync::build_timesync_announce_with_sender("REMOTE_A", 1, 1_000).unwrap();
    router.rx_from_side(&announce, side_a).unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    let request = crate::timesync::build_timesync_request(1, 123).unwrap();
    router.tx(request).unwrap();

    assert_eq!(seen_a.lock().unwrap().len(), 1);
    assert!(seen_b.lock().unwrap().is_empty());
    assert_eq!(
        seen_a.lock().unwrap()[0].data_type(),
        DataType::TimeSyncRequest
    );
}

#[cfg(feature = "timesync")]
#[test]
fn timesync_announcements_propagate_away_from_the_source() {
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();
    let relay = Router::new_with_clock(RouterConfig::default().with_sender("RELAY"), zero_clock());
    let side_a = relay.add_side_packet("source", move |packet: &Packet| {
        seen_a_c.lock().unwrap().push(packet.clone());
        Ok(())
    });
    relay.add_side_packet("downstream", move |packet: &Packet| {
        seen_b_c.lock().unwrap().push(packet.clone());
        Ok(())
    });

    let announce = crate::timesync::build_timesync_announce_with_sender("RF", 1, 1_000).unwrap();
    relay.rx_from_side(&announce, side_a).unwrap();

    assert!(seen_a.lock().unwrap().is_empty());
    assert_eq!(
        count_packets_of_type(&seen_b.lock().unwrap(), DataType::TimeSyncAnnounce),
        1,
    );
}

#[cfg(feature = "timesync")]
#[test]
fn discovery_advertises_local_timesync_source_ids() {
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

    router.announce_discovery().unwrap();
    router.process_tx_queue().unwrap();

    let pkts = seen.lock().unwrap().clone();
    let src_pkt = pkts
        .iter()
        .find(|pkt| pkt.data_type() == DataType::DiscoveryAddress)
        .unwrap();
    let sources = crate::discovery::decode_discovery_address(src_pkt)
        .unwrap()
        .reachable_timesync_sources;
    assert!(sources.contains(&crate::config::DEVICE_IDENTIFIER.to_string()));
}

#[cfg(feature = "timesync")]
#[test]
fn timesync_requests_prefer_exact_discovered_source_route() {
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();

    let router = Router::new_with_clock(
        RouterConfig::default().with_timesync(crate::timesync::TimeSyncConfig::default()),
        zero_clock(),
    );
    let side_a = router.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let side_b = router.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    let generic_timesync =
        build_discovery_announce("SIDE_A", 0, &[DataEndpoint::TimeSync]).unwrap();
    router.rx_from_side(&generic_timesync, side_a).unwrap();
    let exact_source = build_discovery_timesync_sources("SIDE_B", 0, &["SRC_BEST"]).unwrap();
    router.rx_from_side(&exact_source, side_b).unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    let source_announce =
        crate::timesync::build_timesync_announce_with_sender("SRC_BEST", 1, 1000).unwrap();
    router.rx(&source_announce).unwrap();
    seen_a.lock().unwrap().clear();
    seen_b.lock().unwrap().clear();

    let request = crate::timesync::build_timesync_request(1, 123).unwrap();
    router.tx(request).unwrap();

    assert!(seen_a.lock().unwrap().is_empty());
    assert_eq!(seen_b.lock().unwrap().len(), 1);
    assert_eq!(
        seen_b.lock().unwrap()[0].data_type(),
        DataType::TimeSyncRequest
    );
}

#[cfg(feature = "timesync")]
#[test]
fn timesync_responses_return_only_to_requesting_side() {
    let seen_a: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_b: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_a_c = seen_a.clone();
    let seen_b_c = seen_b.clone();

    let router = Router::new_with_clock(
        RouterConfig::default().with_timesync(crate::timesync::TimeSyncConfig {
            role: crate::timesync::TimeSyncRole::Source,
            ..Default::default()
        }),
        zero_clock(),
    );
    let side_a = router.add_side_packet("A", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_a_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router.add_side_packet("B", move |pkt: &Packet| -> TelemetryResult<()> {
        seen_b_c.lock().unwrap().push(pkt.clone());
        Ok(())
    });

    let request = crate::timesync::build_timesync_request(7, 111).unwrap();
    router.rx_from_side(&request, side_a).unwrap();
    router.process_tx_queue().unwrap();

    let got_a = seen_a.lock().unwrap().clone();
    let got_b = seen_b.lock().unwrap().clone();
    assert_eq!(
        got_a
            .iter()
            .filter(|pkt| pkt.data_type() == DataType::TimeSyncResponse)
            .count(),
        1
    );
    assert_eq!(
        got_b
            .iter()
            .filter(|pkt| pkt.data_type() == DataType::TimeSyncResponse)
            .count(),
        0
    );
}
