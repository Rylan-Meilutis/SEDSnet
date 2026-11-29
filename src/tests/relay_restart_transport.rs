use super::*;

#[test]
fn relay_chunk_identity_and_loss_are_bounded() {
    crate::tests::ensure_common_test_schema();
    let relay = Relay::new(Box::new(|| 0));
    let side = relay.add_side_packed_with_options(
        "CAN",
        |_| Ok(()),
        RelaySideOptions::default()
            .with_template_transport()
            .with_point_to_point(),
    );
    // Relay full frames include a leading one-byte template ID, then a real
    // frame: a reassembled FULL body is CRC-checked as it enters.
    let body = |fill| {
        let mut out = vec![fill];
        out.extend_from_slice(&crate::tests::canonical_frame_with_payload(160, fill));
        out
    };
    let a = wrap_side_transport_frame(SIDE_TRANSPORT_KIND_FULL, &body(1));
    let b = wrap_side_transport_frame(SIDE_TRANSPORT_KIND_FULL, &body(2));
    let first = relay
        .split_side_transport_frame(side, a.clone(), 128)
        .unwrap()
        .collect::<Vec<_>>();
    let repeat = relay
        .split_side_transport_frame(side, a, 128)
        .unwrap()
        .collect::<Vec<_>>();
    let second = relay
        .split_side_transport_frame(side, b, 128)
        .unwrap()
        .collect::<Vec<_>>();
    assert_eq!(&first[0][1..3], &repeat[0][1..3]);
    assert_ne!(&first[0][1..3], &second[0][1..3]);
    assert!(
        relay
            .decode_side_transport_frame(side, &first[0])
            .unwrap()
            .is_none()
    );
    let mut decoded = None;
    for frame in second {
        decoded = relay.decode_side_transport_frame(side, &frame).unwrap();
    }
    let b_frame = body(2);
    let packet = |bytes: &[u8]| {
        let p = crate::wire_format::unpack_packet(bytes).unwrap();
        (p.data_type(), p.payload().to_vec())
    };
    assert_eq!(packet(decoded.unwrap().as_ref()), packet(&b_frame[1..]));
    for i in 0..1000u32 {
        let mut data = vec![0; 180];
        data[..4].copy_from_slice(&i.to_le_bytes());
        let frame = wrap_side_transport_frame(SIDE_TRANSPORT_KIND_FULL, &data);
        let chunks = relay
            .split_side_transport_frame(side, frame, 128)
            .unwrap()
            .collect::<Vec<_>>();
        relay.decode_side_transport_frame(side, &chunks[0]).unwrap();
        assert!(relay.state.lock().side_transport[&side].rx_chunks.len() <= 4);
    }
}

#[test]
fn unacknowledged_schema_does_not_silence_relay_liveness() {
    use std::sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    };
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let emitted = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let output = emitted.clone();
    let relay = Relay::new(Box::new(move || clock.load(Ordering::Relaxed)));
    let side = relay.add_side_packed_with_options(
        "CAN",
        move |frame| {
            output.lock().unwrap().push(frame.to_vec());
            Ok(())
        },
        RelaySideOptions {
            reliable_enabled: true,
            ..Default::default()
        },
    );
    relay.announce_discovery().unwrap();
    relay.process_tx_queue().unwrap();
    let held_schema = relay.test_hold_schema_owner(side, 0).unwrap();
    assert!(
        relay
            .state
            .lock()
            .reliable_tx
            .iter()
            .any(|((s, ty), tx)| *s == side
                && *ty == crate::DataType::DiscoverySchema.as_u32()
                && !tx.sent.is_empty())
    );
    assert!(
        relay
            .state
            .lock()
            .reliable_tx
            .get(&(side, crate::DataType::DiscoverySchema.as_u32()))
            .and_then(|stream| stream.sent.get(&held_schema.0))
            .is_some_and(|sent| sent.bytes.as_ref() == held_schema.1.as_ref())
    );
    emitted.lock().unwrap().clear();
    for ms in (1_000..=60_000).step_by(1_000) {
        now.store(ms, Ordering::Relaxed);
        relay.poll_discovery().unwrap();
        // Hold the schema ACK outstanding; drain only new advertisements.
        drain_originals_without_reliable_timeouts(&relay).unwrap();
    }
    assert!(
        relay
            .state
            .lock()
            .reliable_tx
            .get(&(side, crate::DataType::DiscoverySchema.as_u32()))
            .and_then(|stream| stream.sent.get(&held_schema.0))
            .is_some_and(|sent| sent.bytes.as_ref() == held_schema.1.as_ref())
    );
    let frames = emitted.lock().unwrap();
    let types: Vec<_> = frames
        .iter()
        .map(|frame| wire_format::peek_envelope(frame).unwrap().ty)
        .collect();
    let pings = types
        .iter()
        .filter(|ty| **ty == crate::DataType::DiscoveryAnnounce)
        .count();
    assert!(
        (3..=5).contains(&pings),
        "keepalives must continue at a bounded rate despite a lost schema ACK; got {pings}"
    );
    assert!(
        types
            .iter()
            .all(|ty| *ty != crate::DataType::DiscoveryTopology)
    );
}

#[test]
fn zero_template_capacity_does_not_retain_timestamp_entries() {
    crate::tests::ensure_common_test_schema();
    let ty = crate::config::register_data_type_with_description(
        "RELAY_ZERO_TEMPLATE_CAPACITY",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[crate::DataEndpoint::named("RADIO")],
        crate::ReliableMode::None,
        1,
    )
    .unwrap();
    let tx = Relay::new(Box::new(|| 0));
    let rx = Relay::new(Box::new(|| 0));
    let opts = RelaySideOptions {
        max_side_transport_templates: 0,
        ..RelaySideOptions::default()
            .with_small_packet_transport(0)
            .with_point_to_point()
    };
    let a = tx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
    let b = rx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
    for index in 0..32 {
        let packet = Packet::new(
            ty,
            &[crate::DataEndpoint::named("RADIO")],
            &format!("PEER{index}"),
            index,
            Arc::<[u8]>::from([0u8]),
        )
        .unwrap();
        let raw = wire_format::pack_packet(&packet);
        let frames = tx
            .encode_side_transport_frames(
                a,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(
            rx.decode_side_transport_frame(b, &frames[0]).unwrap(),
            Some(crate::shared_bytes::convert(raw))
        );
    }
    let st = tx.state.lock();
    assert!(st.side_transport[&a].tx_template_ids.is_empty());
    assert!(
        st.side_transport[&a].tx_last_timestamps.is_empty(),
        "disabled compression must not leak one timestamp entry per header"
    );
    drop(st);
    let st = rx.state.lock();
    assert_eq!(st.side_transport[&b].rx_template_count(), 0);
    assert!(
        st.side_transport[&b].rx_last_timestamps.is_empty(),
        "zero-capacity RX must not retain timestamps without templates"
    );
}

#[test]
fn reliable_control_survives_a_missing_compact_dictionary() {
    crate::tests::ensure_common_test_schema();
    let status = crate::config::register_data_type_with_description(
        "RELAY_RELIABLE_HEADER_RECOVERY",
        "ordered status header recovery",
        crate::MessageElement::Static(2, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[crate::DataEndpoint::named("RADIO")],
        crate::ReliableMode::Ordered,
        200,
    )
    .unwrap();
    for ty in [
        crate::DataType::ReliableAck,
        crate::DataType::ReliablePartialAck,
        crate::DataType::ReliablePacketRequest,
        status,
    ] {
        let tx = Relay::new(Box::new(|| 0));
        let rx = Relay::new(Box::new(|| 0));
        let opts = RelaySideOptions::default()
            .with_small_packet_transport(0)
            .with_point_to_point();
        let a = tx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
        let b = rx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
        let packet = Packet::new(
            ty,
            crate::message_meta(ty).endpoints_ref(),
            "GS",
            100,
            Arc::<[u8]>::from(vec![0u8; crate::get_needed_message_size(ty)]),
        )
        .unwrap();
        let raw = wire_format::pack_packet(&packet);
        let _ = tx
            .encode_side_transport_frames(
                a,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap();
        // Lose the initial header (or restart the receiver), then send control.
        let frames = tx
            .encode_side_transport_frames(a, opts, crate::shared_bytes::convert(raw.clone()))
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(
            rx.decode_side_transport_frame(b, &frames[0]).unwrap(),
            Some(crate::shared_bytes::convert(raw)),
            "reliability control cannot depend on a possibly lost template"
        );
        assert!(
            tx.state.lock().side_transport[&a]
                .tx_template_ids
                .is_empty(),
            "self-describing reliable frames must not retain unused TX templates"
        );
        assert_eq!(
            rx.state.lock().side_transport[&b].rx_template_count(),
            0,
            "self-describing reliable frames must not consume the RX dictionary"
        );
    }
}

#[test]
fn restarting_peer_refreshes_relay_application_headers_without_erasing_rx() {
    crate::tests::ensure_common_test_schema();
    let ty = crate::config::register_data_type_with_description(
        "RELAY_RESTART_BEST_EFFORT",
        "",
        crate::MessageElement::Static(12, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[crate::DataEndpoint::named("RADIO")],
        crate::ReliableMode::None,
        1,
    )
    .unwrap();
    for schema_request in [false, true] {
        let tx = Relay::new(Box::new(|| 100));
        let opts = RelaySideOptions::default()
            .with_small_packet_transport(0)
            .with_point_to_point();
        let side = tx.add_side_packed_with_options("uart", |_| Ok(()), opts.clone());
        let unrelated = tx.add_side_packed_with_options("radio", |_| Ok(()), opts.clone());
        let packet = Packet::new(
            ty,
            &[crate::DataEndpoint::named("RADIO")],
            "AB",
            50,
            Arc::<[u8]>::from([0u8; 12]),
        )
        .unwrap();
        let raw = wire_format::pack_packet(&packet);
        let initial = tx
            .encode_side_transport_frames(
                side,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap()
            .collect::<Vec<_>>();
        tx.decode_side_transport_frame(side, &initial[0])
            .unwrap()
            .unwrap();
        let _ = tx
            .encode_side_transport_frames(
                unrelated,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap();
        let request = if schema_request {
            discovery::build_discovery_schema_request("GS", 2)
        } else {
            discovery::build_discovery_topology_request("GS", 2)
        }
        .unwrap();
        tx.learn_discovery_item(side, &RouterItem::Packet(request))
            .unwrap();
        let restarted = Relay::new(Box::new(|| 100));
        let rx = restarted.add_side_packed_with_options("uart", |_| Ok(()), opts.clone());
        let frames = tx
            .encode_side_transport_frames(
                side,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap()
            .collect::<Vec<_>>();
        assert!(
            restarted
                .decode_side_transport_frame(rx, &frames[0])
                .unwrap()
                .is_some()
        );
        assert_eq!(tx.state.lock().side_transport[&side].rx_template_count(), 1);
        let frames = tx
            .encode_side_transport_frames(
                unrelated,
                opts.clone(),
                crate::shared_bytes::convert(raw),
            )
            .unwrap()
            .collect::<Vec<_>>();
        let empty = Relay::new(Box::new(|| 100));
        let rx = empty.add_side_packed_with_options("uart", |_| Ok(()), opts);
        assert!(matches!(
            empty.decode_side_transport_frame(rx, &frames[0]),
            Err(TelemetryError::Unpack("unknown side compact template"))
        ));
    }
}

#[test]
fn queue_service_expires_incomplete_transfers_without_new_fragments() {
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
    let clock = now.clone();
    let router = Relay::new(Box::new(move || {
        clock.load(core::sync::atomic::Ordering::Relaxed)
    }));
    let side = router.add_side_packed("CAN", |_| Ok(()));
    let retained = Arc::<[u8]>::from([42; 128]);
    let witness = Arc::downgrade(&retained);
    router
        .state
        .lock()
        .side_transport
        .get_mut(&side)
        .unwrap()
        .rx_chunks
        .insert(
            7,
            SideChunkAssembly {
                last_seen_ms: 0,
                total: 2,
                received_count: 1,
                received: vec![Some(crate::shared_bytes::convert(retained)), None],
            },
        );
    router
        .state
        .lock()
        .side_transport
        .get_mut(&side)
        .unwrap()
        .refresh_rx_chunk_bytes();
    now.store(2000, core::sync::atomic::Ordering::Relaxed);
    router.process_tx_queue_with_timeout(1).unwrap();
    assert!(witness.upgrade().is_some(), "live transfer expired early");
    extern "C" fn deny_new_work(_: usize, _: usize) -> bool {
        false
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
        }
    }
    let _reset = Reset;
    crate::memory_admission::set_probe(Some(deny_new_work));
    now.store(2001, core::sync::atomic::Ordering::Relaxed);
    router.process_tx_queue_with_timeout(1).unwrap();
    assert!(
        witness.upgrade().is_none(),
        "abandoned transfer pinned its payload without new ingress"
    );
    assert!(
        router.state.lock().side_transport[&side]
            .rx_chunks
            .is_empty()
    );
}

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

#[test]
fn schema_reclaims_queued_data_before_refusing_update() {
    crate::tests::ensure_common_test_schema();
    let node = Relay::new(Box::new(|| 1));
    let side = node.add_side_packed("CAN", |_| Ok(()));
    {
        let mut st = node.state.lock();
        st.push_tx(RelayTxItem {
            src: None,
            dst: side,
            data: RouterItem::Packed(crate::shared_bytes::convert(Arc::<[u8]>::from(vec![
                0;
                2048
            ]))),
            priority: 254,
            retry_after_ms: 0,
        })
        .unwrap();
        st.memory.max_queue_budget = st.shared_queue_bytes_used();
    }
    let schema = crate::config::OwnedRuntimeSchemaSnapshot {
        endpoints: vec![crate::config::OwnedEndpointDefinition {
            id: crate::DataEndpoint(8891),
            name: "SCHEMA_RECLAIM_relay".into(),
            description: "x".repeat(512),
            link_local_only: false,
        }],
        types: vec![],
    };
    let packet =
        discovery::build_discovery_schema_from_owned_snapshot("NEW_BOARD", 3, schema).unwrap();
    node.learn_discovery_item(side, &RouterItem::Packet(packet))
        .unwrap();
    let st = node.state.lock();
    assert!(
        st.transmit_queue.is_empty(),
        "queued data must give way to the new schema"
    );
    assert!(st.shared_queue_bytes_used() <= st.memory.max_queue_budget);
    assert_eq!(
        crate::DataEndpoint::try_from_u32(8891),
        Some(crate::DataEndpoint(8891))
    );
    drop(st);
    crate::config::remove_endpoint(crate::DataEndpoint(8891)).unwrap();
}

#[test]
fn keepalive_fits_reserved_control_headroom() {
    crate::tests::ensure_common_test_schema();
    let node = Relay::new_with_config(RelayConfig::default().with_sender("RF"), Box::new(|| 5000));
    let sent = Arc::new(core::sync::atomic::AtomicUsize::new(0));
    let output = sent.clone();
    let side = node.add_side_packet("UART", move |pkt| {
        if pkt.data_type() == crate::DataType::DiscoveryAnnounce && pkt.payload().is_empty() {
            output.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    });
    node.state
        .lock()
        .discovery_side_throttle
        .entry(side)
        .or_default()
        .set_has_sent_full(true);
    extern "C" fn control_only(additional: usize, _: usize) -> bool {
        additional <= 512
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
        }
    }
    let _reset = Reset;
    crate::memory_admission::set_probe(Some(control_only));
    node.queue_discovery_announce(false, true).unwrap();
    node.process_tx_queue().unwrap();
    assert_eq!(sent.load(core::sync::atomic::Ordering::Relaxed), 1);
    node.queue_discovery_announce(false, true).unwrap();
    node.process_tx_queue().unwrap();
    assert_eq!(
        sent.load(core::sync::atomic::Ordering::Relaxed),
        1,
        "keepalives were not rate limited"
    );
}

#[test]
fn relay_busy_transport_retains_work_and_services_healthy_side() {
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let read_clock = now.clone();
    let relay = Relay::new(Box::new(move || read_clock.load(Ordering::Relaxed)));
    let blocked = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(AtomicUsize::new(0));
    let flag = blocked.clone();
    let count = attempts.clone();
    let opts = RelaySideOptions {
        reliable_enabled: false,
        ..Default::default()
    };
    let busy = relay.add_side_packet_with_options(
        "busy",
        move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            if flag.load(Ordering::Relaxed) {
                Err(TelemetryError::Io("side tx busy"))
            } else {
                Ok(())
            }
        },
        opts.clone(),
    );
    let delivered = Arc::new(AtomicUsize::new(0));
    let healthy_count = delivered.clone();
    let healthy = relay.add_side_packet_with_options(
        "healthy",
        move |_| {
            healthy_count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        },
        opts,
    );
    relay.clear_tx_queue();
    let packet = Arc::new(crate::discovery::build_discovery_schema_request("GS", 0).unwrap());
    for dst in [busy, healthy] {
        relay
            .state
            .lock()
            .push_tx(RelayTxItem {
                src: None,
                dst,
                data: RouterItem::Packet((*packet).clone()),
                priority: 255,
                retry_after_ms: 0,
            })
            .unwrap();
    }
    relay.drain_queues_with_timeout(0).unwrap();
    assert_eq!(delivered.load(Ordering::Relaxed), 1);
    let first = attempts.load(Ordering::Relaxed);
    assert!(first > 0);
    for _ in 0..100 {
        relay.drain_queues_with_timeout(0).unwrap();
    }
    assert_eq!(attempts.load(Ordering::Relaxed), first);
    blocked.store(false, Ordering::Relaxed);
    now.store(1, Ordering::Relaxed);
    relay.drain_queues_with_timeout(0).unwrap();
    assert_eq!(attempts.load(Ordering::Relaxed), first + 1);
    assert_eq!(delivered.load(Ordering::Relaxed), 1);
}

#[test]
fn rejected_first_template_frame_is_retried_self_describing() {
    crate::tests::ensure_common_test_schema();
    let ty = crate::config::register_data_type_with_description(
        "RELAY_BUSY_FIRST_TEMPLATE",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[crate::DataEndpoint::named("RADIO")],
        crate::ReliableMode::None,
        1,
    )
    .unwrap();
    let tx = Relay::new(Box::new(|| 0u64));
    let rx = Relay::new(Box::new(|| 0u64));
    let opts = RelaySideOptions::default()
        .with_small_packet_transport(0)
        .with_point_to_point();
    let a = tx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
    let b = rx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
    let packet = Packet::new(
        ty,
        &[crate::DataEndpoint::named("RADIO")],
        "BUSY_PEER",
        1,
        crate::shared_bytes::convert(Arc::<[u8]>::from([42u8])),
    )
    .unwrap();
    let raw = wire_format::pack_packet(&packet);
    // No byte of the dictionary bootstrap reaches the receiver.
    let first = tx
        .encode_side_transport_frames(a, opts.clone(), crate::shared_bytes::convert(raw.clone()))
        .unwrap();
    assert!(
        tx.send_side_frames_resumable(a, first, |_| Err(TelemetryError::Io("side tx busy")))
            .is_err()
    );
    let retry = tx
        .encode_side_transport_frames(a, opts.clone(), crate::shared_bytes::convert(raw.clone()))
        .unwrap();
    let mut received = None;
    tx.send_side_frames_resumable(a, retry, |frame| {
        assert_eq!(
            frame[0], SIDE_TRANSPORT_KIND_FULL,
            "retry requires the unaccepted dictionary bootstrap"
        );
        received = rx.decode_side_transport_frame(b, frame)?;
        Ok(())
    })
    .unwrap();
    assert_eq!(received, Some(crate::shared_bytes::convert(raw.clone())));
    // Compression resumes once a full frame has actually been accepted.
    let next = tx
        .encode_side_transport_frames(a, opts, crate::shared_bytes::convert(raw.clone()))
        .unwrap();
    tx.send_side_frames_resumable(a, next, |frame| {
        assert_eq!(frame[0] & 0xFC, SIDE_TRANSPORT_KIND_COMPACT);
        assert_eq!(
            rx.decode_side_transport_frame(b, frame)?,
            Some(crate::shared_bytes::convert(raw.clone()))
        );
        Ok(())
    })
    .unwrap();
}

#[test]
fn relay_tx_service_consumes_queued_receipt_before_retry() {
    crate::tests::ensure_common_test_schema();
    let ep = crate::DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "RELAY_QUEUED_RECEIPT",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::Ordered,
        1,
    )
    .unwrap();
    let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
    let clock = now.clone();
    let relay = Relay::new(Box::new(move || {
        clock.load(core::sync::atomic::Ordering::Relaxed)
    }));
    let side = relay.add_side_packed_with_options(
        "CAN",
        |_| Ok(()),
        RelaySideOptions {
            reliable_enabled: true,
            ..Default::default()
        },
    );
    let packet = Packet::new(ty, &[ep], "PEER", 1, Arc::<[u8]>::from([42u8])).unwrap();
    let mut sent = OrdMap::new();
    sent.insert(
        1,
        ReliableSent {
            bytes: crate::shared_bytes::convert(wire_format::pack_packet(&packet)),
            offer_stamp: 0,
            first_offer: FirstHopOffer::Complete,
            retries: 0,
            queued: false,
            partial_acked: false,
        },
    );
    relay.state.lock().reliable_tx.insert(
        (side, ty.as_u32()),
        ReliableTxState {
            next_seq: 2,
            sent_order: VecDeque::from([1]),
            sent,
            resync: None,
        },
    );
    let mut payload = Vec::new();
    payload.extend_from_slice(&ty.as_u32().to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    let ack = Packet::new(
        crate::DataType::ReliableAck,
        &[crate::DataEndpoint::TelemetryError],
        "PEER",
        2,
        Arc::<[u8]>::from(payload),
    )
    .unwrap();
    relay
        .rx_packed_from_side(side, &wire_format::pack_packet(&ack))
        .unwrap();
    now.store(
        runtime_reliable_retransmit_ms(),
        core::sync::atomic::Ordering::Relaxed,
    );
    relay.process_tx_queue_with_timeout(1).unwrap();
    assert!(
        relay.state.lock().reliable_tx[&(side, ty.as_u32())]
            .sent
            .is_empty(),
        "TX service must read an already-queued ACK before replaying data"
    );
}

#[test]
fn receipt_budget_does_not_starve_transmit() {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    let node = Relay::new(Box::new(move || clock.fetch_add(1, Ordering::Relaxed)));
    let side = node.add_side_packed("wire", move |_| {
        accepted.fetch_add(1, Ordering::Relaxed);
        Ok(())
    });
    node.clear_queues();
    let packet = Packet::new(
        crate::DataType::ReliableAck,
        &[crate::DataEndpoint::TelemetryError],
        "E2EACK:PEER",
        1,
        Arc::<[u8]>::from([0u8; 8]),
    )
    .unwrap();
    node.state
        .lock()
        .push_tx(RelayTxItem {
            src: None,
            dst: side,
            data: RouterItem::Packet(packet.clone()),
            priority: 250,
            retry_after_ms: 0,
        })
        .unwrap();
    node.rx_packed_from_side(
        side,
        &wire_format::pack_packet(
            &Packet::new(
                crate::DataType::ReliableAck,
                &[crate::DataEndpoint::TelemetryError],
                "RX_PEER",
                2,
                Arc::<[u8]>::from([0u8; 8]),
            )
            .unwrap(),
        ),
    )
    .unwrap();
    node.drain_queues_with_timeout(1).unwrap();
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "control RX exhausting its cooperative budget must still allow one queued TX"
    );
}

#[test]
fn stable_network_sends_liveness_without_periodic_route_or_schema_refresh() {
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let clock = now.clone();
    let output = Arc::new(std::sync::Mutex::new(Vec::<Packet>::new()));
    let sent = output.clone();
    let node = Relay::new_with_config(
        RelayConfig::new().with_sender("STABLE"),
        Box::new(move || clock.load(std::sync::atomic::Ordering::Relaxed)),
    );
    let stable = node.add_side_packet("stable", move |pkt| {
        sent.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    let baseline = discovery::build_discovery_topology(
        "PEER",
        0,
        &[discovery::TopologyBoardNode {
            sender_id: "PEER".into(),
            reachable_endpoints: vec![crate::DataEndpoint::named("RADIO")],
            reachable_timesync_sources: vec![],
            connections: vec!["STABLE".into()],
        }],
    )
    .unwrap();
    let schema = discovery::build_discovery_schema("PEER", 0).unwrap();
    node.rx_from_side(stable, baseline).unwrap();
    node.rx_from_side(stable, schema).unwrap();
    node.process_rx_queue().unwrap();

    node.announce_discovery().unwrap();
    node.process_tx_queue().unwrap();
    output.lock().unwrap().clear();
    for ms in (1_000..=300_000).step_by(1_000) {
        now.store(ms, std::sync::atomic::Ordering::Relaxed);
        if ms % 10_000 == 0 {
            let alive = discovery::build_discovery_announce("PEER", ms, &[]).unwrap();
            node.rx_from_side(stable, alive).unwrap();
            node.process_rx_queue().unwrap();
        }
        node.poll_discovery().unwrap();
        node.process_tx_queue().unwrap();
    }
    let frames = output.lock().unwrap();
    assert!(
        (14..=20).contains(&frames.len()),
        "expected bounded liveness only: {}",
        frames.len()
    );
    assert!(
        frames
            .iter()
            .all(|pkt| pkt.data_type() == crate::DataType::DiscoveryAnnounce
                && pkt.payload().is_empty()),
        "unchanged routes must not be broadcast again, even after 120 seconds"
    );
    drop(frames);
    let new_side = node.add_side_packet("new_link", |_| Ok(()));
    let newcomer =
        discovery::build_discovery_announce("NEW", 300_000, &[crate::DataEndpoint::named("RADIO")])
            .unwrap();
    node.rx_from_side(new_side, newcomer).unwrap();
    node.process_rx_queue().unwrap();
    node.poll_discovery().unwrap();
    node.process_tx_queue().unwrap();
    assert!(
        output
            .lock()
            .unwrap()
            .iter()
            .any(|pkt| pkt.data_type() == crate::DataType::DiscoveryTopology),
        "adding a link must still advertise changed topology"
    );
}

#[test]
fn ordinary_native_and_packed_traffic_renew_only_the_matching_peer() {
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let clock = now.clone();
    let node = Relay::new_with_config(
        RelayConfig::new().with_sender("GS"),
        Box::new(move || clock.load(std::sync::atomic::Ordering::Relaxed)),
    );
    let side = node.add_side_packet("CAN", |_| Ok(()));
    for name in ["LIVE", "SILENT"] {
        let pkt =
            discovery::build_discovery_announce(name, 0, &[crate::DataEndpoint::named("RADIO")])
                .unwrap();
        node.rx_from_side(side, pkt).unwrap();
        node.process_rx_queue().unwrap();
    }
    let ty = crate::DataType::named("GPS_DATA");
    for i in 1..=18 {
        now.store(i * 10_000, std::sync::atomic::Ordering::Relaxed);
        let packet = Packet::new(
            ty,
            &[crate::DataEndpoint::named("RADIO")],
            "LIVE",
            i * 10_000,
            vec![0; 12].into(),
        )
        .unwrap();
        if i % 2 == 0 {
            node.rx_from_side(side, packet.clone()).unwrap();
            node.process_rx_queue().unwrap();
        } else {
            node.rx_packed_from_side(side, &crate::wire_format::pack_packet(&packet))
                .unwrap();
            node.process_rx_queue().unwrap();
        }
        node.poll_discovery().unwrap();
        let st = node.state.lock();
        let route = st
            .discovery_routes
            .get(&side)
            .expect("active ingress retained");
        assert_eq!(route.announcers["LIVE"].last_seen_ms, i * 10_000);
        if i >= 4 {
            assert!(
                !route.announcers.contains_key("SILENT"),
                "one peer's traffic cannot renew another peer"
            );
        }
    }
    now.store(211_000, std::sync::atomic::Ordering::Relaxed);
    node.poll_discovery().unwrap();
    assert!(
        !node
            .state
            .lock()
            .discovery_routes
            .get(&side)
            .is_some_and(|r| r.announcers.contains_key("LIVE")),
        "actual silence must expire the route"
    );
}

#[test]
fn delayed_liveness_send_does_not_cause_an_immediate_refresh_burst() {
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let clock = now.clone();
    let count = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let sent = count.clone();
    let node = Relay::new_with_config(
        RelayConfig::new().with_sender("LATE"),
        Box::new(move || clock.load(std::sync::atomic::Ordering::Relaxed)),
    );
    node.add_side_packet("busy", move |pkt| {
        if pkt.data_type() == crate::DataType::DiscoveryAnnounce {
            sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    });
    node.announce_discovery().unwrap();
    node.process_tx_queue().unwrap();
    now.store(20_000, std::sync::atomic::Ordering::Relaxed);
    node.poll_discovery().unwrap();
    now.store(30_000, std::sync::atomic::Ordering::Relaxed);
    node.process_tx_queue().unwrap();
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);
    now.store(35_000, std::sync::atomic::Ordering::Relaxed);
    node.poll_discovery().unwrap();
    node.process_tx_queue().unwrap();
    assert_eq!(
        count.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "queued timestamp is not the successful transmission time"
    );
    now.store(45_000, std::sync::atomic::Ordering::Relaxed);
    node.poll_discovery().unwrap();
    node.process_tx_queue().unwrap();
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 2);
}

#[test]
fn compact_frames_refresh_live_peer_at_ingress_without_dispatch() {
    crate::tests::ensure_common_test_schema();
    let ty = crate::config::register_data_type_with_description(
        "COMPACT_LIVENESS_RELAY_TEST",
        "compact ingress test",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[crate::DataEndpoint::named("RADIO")],
        crate::ReliableMode::None,
        0,
    )
    .unwrap();
    struct RemoveTestType(crate::DataType);
    impl Drop for RemoveTestType {
        fn drop(&mut self) {
            let _ = crate::config::remove_data_type(self.0);
        }
    }
    let _remove_type = RemoveTestType(ty);
    let now = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let clock = now.clone();
    let node = Relay::new_with_config(
        RelayConfig::new().with_sender("GS"),
        Box::new(move || clock.load(std::sync::atomic::Ordering::Relaxed)),
    );
    let source = Relay::new_with_config(RelayConfig::new().with_sender("LIVE"), Box::new(|| 0));
    let opts = RelaySideOptions {
        header_template_enabled: true,
        point_to_point: true,
        max_frame_bytes: 0,
        ..Default::default()
    };
    let side = node.add_side_packed_with_options("CAN", |_| Ok(()), opts.clone());
    let tx = source.add_side_packed_with_options("CAN", |_| Ok(()), opts.clone());
    let announcement =
        discovery::build_discovery_announce("LIVE", 0, &[crate::DataEndpoint::named("RADIO")])
            .unwrap();
    node.rx_from_side(side, announcement).unwrap();
    node.process_rx_queue().unwrap();
    let mut compact = 0;
    let mut last_compact = None;
    for i in 1..=600 {
        now.store(i * 100, std::sync::atomic::Ordering::Relaxed);
        let pkt = Packet::new(
            ty,
            &[crate::DataEndpoint::named("RADIO")],
            "LIVE",
            i * 100,
            vec![0; 1].into(),
        )
        .unwrap();
        let raw = crate::shared_bytes::convert(wire_format::pack_packet(&pkt));
        let frames = source
            .encode_side_transport_frames(tx, opts.clone(), raw)
            .unwrap();
        for frame in frames {
            let (kind, _) = parse_side_transport_wrapper(&frame)
                .unwrap()
                .expect("header templates enabled");
            if kind == SIDE_TRANSPORT_KIND_COMPACT {
                compact += 1;
                last_compact = Some(frame.clone());
            }
            node.decode_side_transport_frame(side, &frame).unwrap();
        }
        assert_eq!(
            node.state.lock().discovery_routes[&side].announcers["LIVE"].last_seen_ms,
            i * 100,
            "compact data must count even if forwarding bypasses the normal RX dispatcher"
        );
    }
    assert!(
        compact > 500,
        "fixture must exercise actual compact frames: {compact}"
    );
    let last = last_compact.expect("compact fixture");
    now.store(61_000, std::sync::atomic::Ordering::Relaxed);
    let mut corrupt = last.to_vec();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(node.decode_side_transport_frame(side, &corrupt).is_err());
    assert_eq!(
        node.state.lock().discovery_routes[&side].announcers["LIVE"].last_seen_ms,
        60_000,
        "bad CRC is not liveness"
    );
    extern "C" fn refuse_payload(_: usize, _: usize) -> bool {
        false
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
        }
    }
    let _reset = Reset;
    crate::memory_admission::set_probe(Some(refuse_payload));
    assert!(node.decode_side_transport_frame(side, &last).is_err());
    assert_eq!(
        node.state.lock().discovery_routes[&side].announcers["LIVE"].last_seen_ms,
        61_000,
        "allocation refusal must not turn a live known peer into a stale route"
    );
}

#[test]
fn stable_noop_poll_does_not_reserve_scratch_or_shed_data() {
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let clock = now.clone();
    let node = Relay::new_with_config(
        RelayConfig::new().with_sender("QUIET"),
        Box::new(move || clock.load(std::sync::atomic::Ordering::Relaxed)),
    );
    node.add_side_packet("quiet", |_| Ok(()));
    node.announce_discovery().unwrap();
    node.process_tx_queue().unwrap();
    static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    extern "C" fn count_and_refuse(_: usize, _: usize) -> bool {
        CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        false
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
        }
    }
    let _reset = Reset;
    CALLS.store(0, std::sync::atomic::Ordering::Relaxed);
    crate::memory_admission::set_probe(Some(count_and_refuse));
    for ms in 1_000..10_000 {
        now.store(ms, std::sync::atomic::Ordering::Relaxed);
        assert!(
            !node.poll_discovery().unwrap(),
            "no metadata is due before liveness deadline"
        );
    }
    assert_eq!(
        CALLS.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "a no-op must not reserve snapshot memory or evict queued traffic"
    );
}
