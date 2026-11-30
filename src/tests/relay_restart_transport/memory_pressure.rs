//! Relay route and discovery retention under memory pressure.

use super::*;

#[test]
fn wrapped_acks_use_reserved_headroom_during_memory_pressure() {
    extern "C" fn only_control(additional: usize, largest: usize) -> bool {
        additional <= 512 && largest <= 160
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
        }
    }
    let rx = Relay::new(Box::new(|| 0));
    let opts = RelaySideOptions::default()
        .with_small_packet_transport(0)
        .with_point_to_point();
    let b = rx.add_side_packed_with_options("wire", |_| Ok(()), opts);
    let packet = Packet::new(
        crate::DataType::ReliableAck,
        &[crate::DataEndpoint::Discovery],
        "GS",
        100,
        Arc::<[u8]>::from([0; 8]),
    )
    .unwrap();
    let raw = wire_format::pack_packet(&packet);
    // Current senders use canonical ACKs; older peers can still wrap them.
    let mut body = vec![1];
    body.extend_from_slice(&raw);
    let full = wrap_side_transport_frame(SIDE_TRANSPORT_KIND_FULL, &body);
    let timestamp = extract_side_header_template(&raw).unwrap().timestamp;
    let compact = crate::side_transport::test_compact_frame(&raw, 1, timestamp);
    let ordinary = Packet::new(
        crate::DataType::DiscoverySchema,
        &[crate::DataEndpoint::Discovery],
        "GS",
        101,
        Arc::<[u8]>::from([1; 32]),
    )
    .unwrap();
    let ordinary = wire_format::pack_packet(&ordinary);
    let _reset = Reset;
    crate::memory_admission::set_probe(Some(only_control));
    assert!(
        rx.decode_side_transport_frame(b, &ordinary).is_err(),
        "ordinary ingress must remain refused"
    );
    for wire in [raw.as_ref(), full.as_ref(), compact.as_ref()] {
        let decoded = rx.decode_side_transport_frame(b, wire).unwrap().unwrap();
        assert_eq!(decoded, raw);
        let packet = wire_format::unpack_packet(&decoded).unwrap();
        assert_eq!(packet.data_type(), crate::DataType::ReliableAck);
    }
}

#[test]
fn short_budget_still_dispatches_retained_relay_tx() {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    crate::tests::ensure_common_test_schema();
    let time = Arc::new(AtomicU64::new(0));
    let clock = time.clone();
    let relay = Relay::new(Box::new(move || clock.fetch_add(1, Ordering::Relaxed)));
    let sent = Arc::new(AtomicUsize::new(0));
    let count = sent.clone();
    let ty = crate::DataType::named("GPS_DATA");
    let side = relay.add_side_packed("output", move |wire| {
        if wire_format::peek_routing_envelope(wire).is_ok_and(|env| env.ty == ty) {
            count.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    });
    let packet = Packet::new(
        ty,
        &[crate::DataEndpoint::named("RADIO")],
        "GS",
        1,
        Arc::<[u8]>::from([0; 12]),
    )
    .unwrap();
    relay
        .state
        .lock()
        .push_tx(RelayTxItem {
            src: None,
            dst: side,
            data: RouterItem::Packet(packet),
            priority: 255,
            retry_after_ms: 0,
        })
        .unwrap();
    relay.process_all_queues_with_timeout(1).unwrap();
    assert_eq!(
        sent.load(Ordering::Relaxed),
        1,
        "RX budget boundary must not starve retained TX"
    );
}

#[test]
fn malformed_discovery_preserves_retained_relay_routes() {
    crate::tests::ensure_common_test_schema();
    let relay = Relay::new(Box::new(|| 1));
    let side = relay.add_side_packed("CAN", |_| Ok(()));
    let mut route = DiscoverySideState::default();
    route.announcers.insert(
        "VB".into(),
        Box::new(DiscoverySenderState {
            last_seen_ms: 1,
            advertised_reachable: vec![crate::DataEndpoint::named("RADIO")],
            ..Default::default()
        }),
    );
    relay
        .state
        .lock()
        .discovery_routes
        .insert(side, route.clone());
    let packet = Packet::new(
        crate::DataType::DiscoveryTimeSyncSources,
        &[crate::DataEndpoint::Discovery],
        "VB",
        1,
        Arc::<[u8]>::from([0xff; 4]),
    )
    .unwrap();
    assert!(
        relay
            .learn_discovery_item(side, &RouterItem::Packet(packet))
            .is_err()
    );
    assert_eq!(relay.state.lock().discovery_routes[&side], route);
}

#[test]
fn discovery_growth_drops_telemetry_before_live_routes() {
    crate::tests::ensure_common_test_schema();
    let relay = Relay::new(Box::new(|| 1));
    let side = relay.add_side_packed("CAN", |_| Ok(()));
    let endpoint = crate::DataEndpoint::named("RADIO");
    let mut route = DiscoverySideState {
        reachable: vec![endpoint],
        ..Default::default()
    };
    for name in ["AB", "VB"] {
        route.announcers.insert(
            name.into(),
            Box::new(DiscoverySenderState {
                last_seen_ms: 1,
                reachable: vec![endpoint],
                advertised_reachable: vec![endpoint],
                ..Default::default()
            }),
        );
    }
    let mut st = relay.state.lock();
    st.discovery_routes.insert(side, route.clone());
    st.push_tx(RelayTxItem {
        src: None,
        dst: side,
        data: RouterItem::Packed(crate::shared_bytes::convert(Arc::<[u8]>::from([0; 512]))),
        priority: 1,
        retry_after_ms: 0,
    })
    .unwrap();
    st.push_tx(RelayTxItem {
        src: None,
        dst: side,
        data: RouterItem::Packed(crate::shared_bytes::convert(Arc::<[u8]>::from([0; 32]))),
        priority: 255,
        retry_after_ms: 0,
    })
    .unwrap();
    st.memory.max_queue_budget = st.shared_queue_bytes_used();
    // Simulate new discovery metadata arriving while the shared queue is full.
    st.discovery_routes
        .get_mut(&side)
        .unwrap()
        .reachable_timesync_sources
        .push("x".repeat(128));
    let expected = st.discovery_routes[&side].clone();
    st.fit_discovery_budget();
    assert_eq!(
        st.discovery_routes.get(&side),
        Some(&expected),
        "a telemetry backlog erased AB and VB routes"
    );
    assert!(st.shared_queue_bytes_used() <= st.memory.max_queue_budget);
    assert_eq!(st.transmit_queue.len(), 1);
    assert_eq!(
        st.transmit_queue.lowest_priority(|item| item.priority),
        Some(255),
        "discard low-priority telemetry before control"
    );
}

#[test]
fn incoming_relay_packet_cannot_evict_the_only_live_route() {
    crate::tests::ensure_common_test_schema();
    let relay = Relay::new(Box::new(|| 1));
    let side = relay.add_side_packed("CAN", |_| Ok(()));
    let endpoint = crate::DataEndpoint::named("RADIO");
    let mut route = DiscoverySideState {
        reachable: vec![endpoint],
        ..Default::default()
    };
    for name in ["AB", "VB"] {
        route.announcers.insert(
            name.into(),
            Box::new(DiscoverySenderState {
                last_seen_ms: 1,
                reachable: vec![endpoint],
                advertised_reachable: vec![endpoint],
                ..Default::default()
            }),
        );
    }
    let mut st = relay.state.lock();
    st.discovery_routes.insert(side, route.clone());
    st.memory.max_queue_budget = st.shared_queue_bytes_used() + 64;
    assert!(st.make_shared_queue_room(128, 0, None).is_err());
    assert_eq!(st.discovery_routes.get(&side), Some(&route));
}

#[test]
fn known_discovery_survives_snapshot_memory_pressure() {
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(core::sync::atomic::AtomicU64::new(1));
    let clock = now.clone();
    let node = Relay::new_with_config(
        RelayConfig::default().with_sender("GB"),
        Box::new(move || clock.load(core::sync::atomic::Ordering::Relaxed)),
    );
    let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
    let output = sent.clone();
    let side = node.add_side_packet("CAN", move |pkt| {
        output.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let endpoint = crate::DataEndpoint::named("RADIO");
    let ad = discovery::AddressAdvertisement {
        hostname: "AB".into(),
        address: 42,
        requested_address: 42,
        mode: discovery::ADDRESS_MODE_REQUESTED,
        state: discovery::ADDRESS_STATE_REQUEST,
        birth_ms: 1,
        owner_hash: 42,
        reachable_endpoints: vec![endpoint],
        reachable_network_variables: vec![],
        reachable_timesync_sources: vec![],
        link_capabilities: RelaySideOptions::default().link_capabilities(),
    };
    let baseline = discovery::build_discovery_address("AB", 1, &ad).unwrap();
    node.learn_discovery_item(side, &RouterItem::Packet(baseline))
        .unwrap();
    {
        let mut st = node.state.lock();
        let peer = st
            .discovery_routes
            .get_mut(&side)
            .unwrap()
            .announcers
            .get_mut("AB")
            .unwrap();
        peer.has_full_topology = true;
        peer.has_schema = true;
        let throttle = st.discovery_side_throttle.entry(side).or_default();
        throttle.set_has_sent_full(true);
        throttle.next_ping_ms = 0;
    }
    extern "C" fn only_small_work(additional: usize, _: usize) -> bool {
        additional < 2048
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
        }
    }
    let _reset = Reset;
    crate::memory_admission::set_probe(Some(only_small_work));
    for ms in (5_000..=300_000).step_by(5_000) {
        now.store(ms, core::sync::atomic::Ordering::Relaxed);
        // A restart request invalidates the TX baseline. A refused full reply
        // must not disable small liveness traffic for the rest of the run.
        if ms == 150_000 {
            node.state
                .lock()
                .discovery_side_throttle
                .entry(side)
                .or_default()
                .set_has_sent_full(false);
        }
        let repeated = discovery::build_discovery_address("AB", ms, &ad).unwrap();
        node.learn_discovery_item(side, &RouterItem::Packet(repeated))
            .unwrap();
        let ping = discovery::build_discovery_announce("AB", ms, &[]).unwrap();
        node.learn_discovery_item(side, &RouterItem::Packet(ping))
            .unwrap();
        node.queue_discovery_announce(false, true).unwrap();
        node.process_tx_queue().unwrap();
        let st = node.state.lock();
        let peer = &st.discovery_routes[&side].announcers["AB"];
        assert_eq!(peer.last_seen_ms, ms);
        assert_eq!(peer.advertised_reachable, vec![endpoint]);
    }
    let packets = sent.lock().unwrap();
    assert!(
        packets
            .last()
            .is_some_and(|packet| packet.timestamp() >= 295_000),
        "a refused restart baseline must not permanently stop keepalives"
    );
    let pings = packets
        .iter()
        .filter(|pkt| pkt.data_type() == crate::DataType::DiscoveryAnnounce)
        .count();
    assert!(
        (20..=60).contains(&pings),
        "keepalives must be bounded but outlive the 30-second route TTL: {pings}"
    );
    assert!(
        packets
            .iter()
            .all(|pkt| pkt.data_type() == crate::DataType::DiscoveryAnnounce)
    );
    drop(packets);
    let before = node.state.lock().discovery_routes[&side].clone();
    let unknown = discovery::build_discovery_announce("UNKNOWN", 300_001, &[]).unwrap();
    assert!(
        node.learn_discovery_item(side, &RouterItem::Packet(unknown))
            .is_err()
    );
    let mut changed = ad.clone();
    changed
        .reachable_endpoints
        .push(crate::DataEndpoint::named("SD_CARD"));
    let update = discovery::build_discovery_address("AB", 300_001, &changed).unwrap();
    assert!(
        node.learn_discovery_item(side, &RouterItem::Packet(update))
            .is_err()
    );
    assert_eq!(
        node.state.lock().discovery_routes[&side],
        before,
        "pressure liveness must not admit new peers or changed endpoint claims"
    );
    now.store(
        300_000 + discovery::DISCOVERY_ROUTE_TTL_MS + 1,
        core::sync::atomic::Ordering::Relaxed,
    );
    let mut st = node.state.lock();
    Router::prune_discovery_routes_locked(&mut st, now.load(core::sync::atomic::Ordering::Relaxed));
    assert!(
        !st.discovery_routes.contains_key(&side),
        "a silent peer must still expire"
    );
}

#[test]
fn compact_address_bootstrap_survives_full_snapshot_refusal() {
    crate::tests::ensure_common_test_schema();
    extern "C" fn summaries_only(additional: usize, _: usize) -> bool {
        additional < 8192
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
        }
    }
    let node = Relay::new_with_config(RelayConfig::default().with_sender("GB"), Box::new(|| 1));
    let side = node.add_side_packet("CAN", |_| Ok(()));
    let _reset = Reset;
    crate::memory_admission::set_probe(Some(summaries_only));
    for (i, name) in ["AB", "VB", "DAQ"].into_iter().enumerate() {
        let ad = discovery::AddressAdvertisement {
            hostname: name.into(),
            address: 42 + i as u32,
            requested_address: 42 + i as u32,
            mode: discovery::ADDRESS_MODE_REQUESTED,
            state: discovery::ADDRESS_STATE_REQUEST,
            birth_ms: 1,
            owner_hash: 42 + i as u64,
            reachable_endpoints: vec![crate::DataEndpoint::named("RADIO")],
            reachable_network_variables: vec![],
            reachable_timesync_sources: vec![],
            link_capabilities: RelaySideOptions::default().link_capabilities(),
        };
        let packet = discovery::build_discovery_address(name, 1, &ad).unwrap();
        node.learn_discovery_item(side, &RouterItem::Packet(packet))
            .unwrap();
        let st = node.state.lock();
        assert!(st.discovery_routes[&side].announcers.contains_key(name));
    }
    assert_eq!(
        node.state.lock().discovery_routes[&side].announcers.len(),
        3
    );
    let unknown = discovery::build_discovery_announce("UNKNOWN", 1, &[]).unwrap();
    assert!(
        node.learn_discovery_item(side, &RouterItem::Packet(unknown))
            .is_err(),
        "full discovery admission remains guarded"
    );
}

#[test]
fn chunked_schema_resumes_after_transport_backpressure() {
    crate::tests::ensure_common_test_schema();
    for packed_input in [false, true] {
        let allowance = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let callback_allowance = allowance.clone();
        let accepted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let callback_accepted = accepted.clone();
        let node = Relay::new_with_config(RelayConfig::default().with_sender("GB"), Box::new(|| 1));
        let side = node.add_side_packed_with_options(
            "bounded CAN",
            move |bytes| {
                if callback_allowance
                    .try_update(
                        core::sync::atomic::Ordering::Relaxed,
                        core::sync::atomic::Ordering::Relaxed,
                        |left| left.checked_sub(1),
                    )
                    .is_err()
                {
                    return Err(crate::TelemetryError::Io("CAN queue full"));
                }
                callback_accepted
                    .lock()
                    .unwrap()
                    .push(Arc::<[u8]>::from(bytes));
                Ok(())
            },
            RelaySideOptions::default()
                .with_small_packet_transport(128)
                .with_point_to_point(),
        );
        let packet = crate::packet::Packet::new(
            crate::DataType::DiscoverySchema,
            &[crate::DataEndpoint::Discovery],
            "GB",
            100,
            Arc::from((0..3600).map(|i| (i % 251) as u8).collect::<Vec<_>>()),
        )
        .unwrap();
        let raw = crate::wire_format::pack_packet(&packet);
        let expected = crate::side_transport::SideTransportFrames::split(
            crate::shared_bytes::convert(raw.clone()),
            128,
            b"GB",
        )
        .unwrap()
        .collect::<Vec<_>>();
        let item = if packed_input {
            RouterItem::Packed(crate::shared_bytes::convert(raw))
        } else {
            RouterItem::Packet(packet)
        };
        let handler = node.state.lock().sides[side]
            .as_ref()
            .unwrap()
            .tx_handler
            .clone();
        let mut complete = false;
        for _ in 0..100 {
            allowance.store(1, core::sync::atomic::Ordering::Relaxed);
            match node.call_side_tx_handler(side, &handler, &item, true) {
                Ok(()) => {
                    complete = true;
                    break;
                }
                Err(crate::TelemetryError::Io(_)) => {}
                other => panic!("unexpected chunk dispatch result: {other:?}"),
            }
        }
        assert!(
            complete,
            "partial acceptance must complete instead of replaying chunk zero forever"
        );
        let received = accepted.lock().unwrap();
        assert_eq!(
            received
                .iter()
                .map(|frame| frame.as_ref())
                .collect::<Vec<_>>(),
            expected
                .iter()
                .map(|frame| frame.as_ref())
                .collect::<Vec<_>>(),
            "every accepted chunk is sent once, in order, with one transfer identity"
        );
    }
}

#[test]
fn new_peer_and_schema_cannot_evict_existing_routes() {
    crate::tests::ensure_common_test_schema();
    let node = Relay::new_with_config(RelayConfig::default().with_sender("GB"), Box::new(|| 1));
    let side = node.add_side_packet("CAN", |_| Ok(()));
    let ad = discovery::AddressAdvertisement {
        hostname: "AB".into(),
        address: 42,
        requested_address: 42,
        mode: discovery::ADDRESS_MODE_REQUESTED,
        state: discovery::ADDRESS_STATE_REQUEST,
        birth_ms: 1,
        owner_hash: 42,
        reachable_endpoints: vec![crate::DataEndpoint::named("RADIO")],
        reachable_network_variables: vec![],
        reachable_timesync_sources: vec![],
        link_capabilities: RelaySideOptions::default().link_capabilities(),
    };
    let packet = discovery::build_discovery_address("AB", 1, &ad).unwrap();
    node.learn_discovery_item(side, &RouterItem::Packet(packet))
        .unwrap();
    let before = {
        let mut st = node.state.lock();
        st.memory.max_queue_budget = st.shared_queue_bytes_used() + 64;
        st.discovery_routes[&side].clone()
    };
    let mut new_peer = ad.clone();
    new_peer.hostname = "VB".into();
    new_peer.address = 43;
    new_peer.requested_address = 43;
    new_peer.owner_hash = 43;
    let packet = discovery::build_discovery_address("VB", 2, &new_peer).unwrap();
    assert!(
        node.learn_discovery_item(side, &RouterItem::Packet(packet))
            .is_err()
    );
    assert_eq!(node.state.lock().discovery_routes[&side], before);
    let schema_before = crate::config::schema_bytes_used();
    let schema = crate::config::OwnedRuntimeSchemaSnapshot {
        endpoints: vec![crate::config::OwnedEndpointDefinition {
            id: crate::DataEndpoint(8888),
            name: "PROTECTED_ROUTE_PRESSURE_ENDPOINT".into(),
            description: "x".repeat(4096),
            link_local_only: false,
        }],
        types: vec![],
    };
    let packet =
        discovery::build_discovery_schema_from_owned_snapshot("NEW_BOARD", 3, schema).unwrap();
    assert!(
        node.learn_discovery_item(side, &RouterItem::Packet(packet))
            .is_err()
    );
    assert_eq!(
        crate::config::schema_bytes_used(),
        schema_before,
        "a refused schema must leave the registry unchanged"
    );
    let st = node.state.lock();
    assert_eq!(st.discovery_routes[&side], before);
    assert!(st.shared_queue_bytes_used() <= st.memory.max_queue_budget);
}
