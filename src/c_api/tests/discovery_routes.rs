//! Discovery, side removal, route policy and periodic service through the C ABI.

use super::*;

#[test]
fn router_c_abi_can_announce_and_poll_discovery() {
    let now_ms = Arc::new(AtomicU64::new(0));
    let hits = AtomicUsize::new(0);
    let side_name = b"NET";
    let mut did_queue = false;

    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint(101),
            |_pkt| Ok(()),
        )]),
        Box::new(TestClock {
            now_ms: now_ms.clone(),
        }),
    );
    let router = Box::into_raw(Box::new(SedsRouter {
        inner: Arc::from(router),
    }));

    let side_id = seds_router_add_side_packet(
        router,
        side_name.as_ptr() as *const c_char,
        side_name.len(),
        Some(pkt_counter_cb),
        (&hits as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    assert!(side_id >= 0);

    assert_eq!(seds_router_announce_discovery(router), 0);
    assert_eq!(seds_router_process_tx_queue(router), 0);
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    now_ms.store(DISCOVERY_FAST_INTERVAL_MS, Ordering::SeqCst);
    assert_eq!(seds_router_poll_discovery(router, &mut did_queue), 0);
    assert!(!did_queue);
    assert_eq!(seds_router_process_tx_queue(router), 0);
    // Stable cadence does not resend addresses/topology/schema.
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    now_ms.store(
        crate::discovery::DISCOVERY_SLOW_LINK_PING_INTERVAL_MS,
        Ordering::SeqCst,
    );
    assert_eq!(seds_router_poll_discovery(router, &mut did_queue), 0);
    assert_eq!(seds_router_process_tx_queue(router), 0);
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    seds_router_free(router);
}

#[test]
fn router_c_abi_queued_packed_ingress_retries_side_tx_and_relays() {
    let side_name_a = b"can";
    let side_name_b = b"uart";
    let tx_state = PackedTxState::default();

    let router = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
    assert!(!router.is_null());

    let side_a = seds_router_add_side_packed(
        router,
        side_name_a.as_ptr() as *const c_char,
        side_name_a.len(),
        Some(packed_ok_cb),
        ptr::null_mut(),
        true,
    );
    assert!(side_a >= 0);

    let side_b = seds_router_add_side_packed(
        router,
        side_name_b.as_ptr() as *const c_char,
        side_name_b.len(),
        Some(packed_retry_once_cb),
        (&tx_state as *const PackedTxState).cast_mut().cast(),
        true,
    );
    assert!(side_b >= 0);

    let pkt =
        Packet::from_f32_slice(DataType(100), &[1.0, 2.0, 3.0], &[DataEndpoint(101)], 33).unwrap();
    let wire = pack_packet(&pkt);

    assert_eq!(
        seds_router_rx_packed_packet_to_queue_from_side(
            router,
            side_a as u32,
            wire.as_ptr(),
            wire.len(),
        ),
        0
    );
    assert_eq!(seds_router_process_all_queues_with_timeout(router, 0), 0);

    assert!(tx_state.attempts.load(Ordering::SeqCst) >= 2);
    let delivered = tx_state.delivered.lock().unwrap().clone();
    assert_eq!(count_packed_frames_of_type(&delivered, DataType(100)), 1);
    assert!(!delivered[0].is_empty());

    seds_router_free(router);
}

#[test]
fn router_c_abi_remove_side_stops_discovery_tx() {
    let hits_a = AtomicUsize::new(0);
    let hits_b = AtomicUsize::new(0);
    let side_name_a = b"A";
    let side_name_b = b"B";

    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint(101),
            |_pkt| Ok(()),
        )]),
        Box::new(TestClock {
            now_ms: Arc::new(AtomicU64::new(0)),
        }),
    );
    let router = Box::into_raw(Box::new(SedsRouter {
        inner: Arc::from(router),
    }));

    let side_a = seds_router_add_side_packet(
        router,
        side_name_a.as_ptr() as *const c_char,
        side_name_a.len(),
        Some(pkt_counter_cb),
        (&hits_a as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    let side_b = seds_router_add_side_packet(
        router,
        side_name_b.as_ptr() as *const c_char,
        side_name_b.len(),
        Some(pkt_counter_cb),
        (&hits_b as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    assert!(side_a >= 0);
    assert!(side_b >= 0);
    assert_eq!(seds_router_remove_side(router, side_a), 0);
    assert_eq!(
        seds_router_remove_side(router, side_a),
        status_from_err(TelemetryError::BadArg)
    );

    assert_eq!(seds_router_announce_discovery(router), 0);
    assert_eq!(seds_router_process_tx_queue(router), 0);
    assert_eq!(hits_a.load(Ordering::SeqCst), 0);
    assert!(hits_b.load(Ordering::SeqCst) > 0);

    seds_router_free(router);
}

#[test]
fn relay_c_abi_remove_side_stops_discovery_tx() {
    let hits_a = AtomicUsize::new(0);
    let hits_b = AtomicUsize::new(0);
    let side_name_a = b"A";
    let side_name_b = b"B";

    let relay = Relay::new(Box::new(TestClock {
        now_ms: Arc::new(AtomicU64::new(0)),
    }));
    let relay = Box::into_raw(Box::new(SedsRelay {
        inner: Arc::new(relay),
    }));

    let side_a = seds_relay_add_side_packet(
        relay,
        side_name_a.as_ptr() as *const c_char,
        side_name_a.len(),
        Some(pkt_counter_cb),
        (&hits_a as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    let side_b = seds_relay_add_side_packet(
        relay,
        side_name_b.as_ptr() as *const c_char,
        side_name_b.len(),
        Some(pkt_counter_cb),
        (&hits_b as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    assert!(side_a >= 0);
    assert!(side_b >= 0);
    assert_eq!(seds_relay_remove_side(relay, side_a), 0);
    assert_eq!(
        seds_relay_remove_side(relay, side_a),
        status_from_err(TelemetryError::BadArg)
    );

    let discovery_pkt = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
    unsafe {
        (*relay)
            .inner
            .rx_from_side(side_b as RelaySideId, discovery_pkt)
            .unwrap();
    }
    assert_eq!(seds_relay_process_rx_queue(relay), 0);
    hits_a.store(0, Ordering::SeqCst);
    hits_b.store(0, Ordering::SeqCst);

    assert_eq!(seds_relay_announce_discovery(relay), 0);
    assert_eq!(seds_relay_process_tx_queue(relay), 0);
    assert_eq!(hits_a.load(Ordering::SeqCst), 0);
    assert!(hits_b.load(Ordering::SeqCst) > 0);

    seds_relay_free(relay);
}

#[test]
fn router_c_abi_runtime_routes_can_limit_local_tx_to_one_side() {
    let hits = AtomicUsize::new(0);
    let side_name_a = b"A";
    let side_name_b = b"B";

    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint(101),
            |_pkt| Ok(()),
        )]),
        Box::new(TestClock {
            now_ms: Arc::new(AtomicU64::new(0)),
        }),
    );
    let router = Box::into_raw(Box::new(SedsRouter {
        inner: Arc::from(router),
    }));

    let side_a = seds_router_add_side_packet(
        router,
        side_name_a.as_ptr() as *const c_char,
        side_name_a.len(),
        Some(pkt_counter_cb),
        (&hits as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    let side_b = seds_router_add_side_packet(
        router,
        side_name_b.as_ptr() as *const c_char,
        side_name_b.len(),
        Some(pkt_counter_cb),
        (&hits as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    assert!(side_a >= 0);
    assert!(side_b >= 0);
    assert_eq!(seds_router_set_route(router, -1, side_b, false), 0);

    assert_eq!(seds_router_announce_discovery(router), 0);
    assert_eq!(seds_router_process_tx_queue(router), 0);
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    seds_router_free(router);
}

#[test]
fn router_c_abi_weighted_route_mode_splits_local_tx() {
    let hits_a = AtomicUsize::new(0);
    let hits_b = AtomicUsize::new(0);
    let side_name_a = b"A";
    let side_name_b = b"B";

    let router = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(TestClock {
            now_ms: Arc::new(AtomicU64::new(0)),
        }),
    );
    let router = Box::into_raw(Box::new(SedsRouter {
        inner: Arc::from(router),
    }));

    let side_a = seds_router_add_side_packet(
        router,
        side_name_a.as_ptr() as *const c_char,
        side_name_a.len(),
        Some(pkt_counter_cb),
        (&hits_a as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    let side_b = seds_router_add_side_packet(
        router,
        side_name_b.as_ptr() as *const c_char,
        side_name_b.len(),
        Some(pkt_counter_cb),
        (&hits_b as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    let discovery_pkt_a = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
    let discovery_pkt_b = build_discovery_announce("REMOTE_B", 1, &[DataEndpoint(101)]).unwrap();
    unsafe {
        (*router)
            .inner
            .rx_from_side(&discovery_pkt_a, side_a as usize)
            .unwrap();
        (*router)
            .inner
            .rx_from_side(&discovery_pkt_b, side_b as usize)
            .unwrap();
    }
    hits_a.store(0, Ordering::SeqCst);
    hits_b.store(0, Ordering::SeqCst);

    assert_eq!(seds_router_set_source_route_mode(router, -1, 1), 0);
    assert_eq!(seds_router_set_route_weight(router, -1, side_a, 2), 0);
    assert_eq!(seds_router_set_route_weight(router, -1, side_b, 1), 0);

    for seq in 0..6 {
        let pkt = Packet::from_f32_slice(
            DataType(100),
            &[seq as f32, seq as f32 + 1.0, seq as f32 + 2.0],
            &[DataEndpoint(101)],
            seq as u64,
        )
        .unwrap();
        unsafe {
            (*router).inner.tx(pkt).unwrap();
        }
    }

    assert_eq!(hits_a.load(Ordering::SeqCst), 4);
    assert_eq!(hits_b.load(Ordering::SeqCst), 2);

    seds_router_free(router);
}

#[test]
fn router_c_abi_typed_routes_can_target_selected_sides() {
    let hits_a = PacketTypeCounter {
        hits: AtomicUsize::new(0),
        ty: DataType(100),
    };
    let hits_b = PacketTypeCounter {
        hits: AtomicUsize::new(0),
        ty: DataType(100),
    };
    let hits_c = PacketTypeCounter {
        hits: AtomicUsize::new(0),
        ty: DataType(100),
    };
    let side_name_a = b"A";
    let side_name_b = b"B";
    let side_name_c = b"C";

    let router = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(TestClock {
            now_ms: Arc::new(AtomicU64::new(0)),
        }),
    );
    let router = Box::into_raw(Box::new(SedsRouter {
        inner: Arc::from(router),
    }));

    let side_a = seds_router_add_side_packet(
        router,
        side_name_a.as_ptr() as *const c_char,
        side_name_a.len(),
        Some(pkt_type_counter_cb),
        (&hits_a as *const PacketTypeCounter).cast_mut().cast(),
        false,
    );
    let side_b = seds_router_add_side_packet(
        router,
        side_name_b.as_ptr() as *const c_char,
        side_name_b.len(),
        Some(pkt_type_counter_cb),
        (&hits_b as *const PacketTypeCounter).cast_mut().cast(),
        false,
    );
    let side_c = seds_router_add_side_packet(
        router,
        side_name_c.as_ptr() as *const c_char,
        side_name_c.len(),
        Some(pkt_type_counter_cb),
        (&hits_c as *const PacketTypeCounter).cast_mut().cast(),
        false,
    );
    assert!(side_a >= 0);
    assert!(side_b >= 0);
    assert!(side_c >= 0);

    let discovery_b = build_discovery_announce("REMOTE_B", 0, &[DataEndpoint(101)]).unwrap();
    let discovery_c = build_discovery_announce("REMOTE_C", 1, &[DataEndpoint(101)]).unwrap();
    unsafe {
        assert_eq!(
            ok_or_status((*router).inner.rx_from_side(&discovery_b, side_b as usize)),
            0
        );
        assert_eq!(
            ok_or_status((*router).inner.rx_from_side(&discovery_c, side_c as usize)),
            0
        );
    }

    assert_eq!(
        seds_router_set_typed_route(router, -1, DataType(100).as_u32(), side_b, true),
        0
    );
    assert_eq!(
        seds_router_set_typed_route(router, -1, DataType(100).as_u32(), side_c, true),
        0
    );
    assert_eq!(seds_router_set_source_route_mode(router, -1, 0), 0);

    let pkt =
        Packet::from_f32_slice(DataType(100), &[1.0, 2.0, 3.0], &[DataEndpoint(101)], 1).unwrap();
    unsafe {
        assert_eq!(ok_or_status((*router).inner.tx(pkt)), 0);
    }
    assert_eq!(hits_a.hits.load(Ordering::SeqCst), 0);
    assert_eq!(hits_b.hits.load(Ordering::SeqCst), 1);
    assert_eq!(hits_c.hits.load(Ordering::SeqCst), 1);

    assert_eq!(
        seds_router_clear_typed_route(router, -1, DataType(100).as_u32(), side_b),
        0
    );
    assert_eq!(
        seds_router_clear_typed_route(router, -1, DataType(100).as_u32(), side_c),
        0
    );

    let pkt =
        Packet::from_f32_slice(DataType(100), &[4.0, 5.0, 6.0], &[DataEndpoint(101)], 2).unwrap();
    unsafe {
        assert_eq!(ok_or_status((*router).inner.tx(pkt)), 0);
    }
    assert_eq!(hits_a.hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        hits_b.hits.load(Ordering::SeqCst) + hits_c.hits.load(Ordering::SeqCst),
        4
    );

    seds_router_free(router);
}

#[test]
fn router_c_abi_periodic_runs_discovery_and_queue_processing() {
    let hits = AtomicUsize::new(0);
    let side_name = b"NET";

    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint(101),
            |_pkt| Ok(()),
        )]),
        Box::new(TestClock {
            now_ms: Arc::new(AtomicU64::new(0)),
        }),
    );
    let router = Box::into_raw(Box::new(SedsRouter {
        inner: Arc::from(router),
    }));

    let side_id = seds_router_add_side_packet(
        router,
        side_name.as_ptr() as *const c_char,
        side_name.len(),
        Some(pkt_counter_cb),
        (&hits as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    assert!(side_id >= 0);

    assert_eq!(seds_router_periodic_no_timesync(router, 0), 0);
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    seds_router_free(router);
}

#[test]
fn relay_c_abi_can_announce_and_poll_discovery() {
    let now_ms = Arc::new(AtomicU64::new(0));
    let hits = AtomicUsize::new(0);
    let side_name_a = b"A";
    let side_name_b = b"B";
    let mut did_queue = false;

    let relay = Relay::new(Box::new(TestClock {
        now_ms: now_ms.clone(),
    }));
    let relay = Box::into_raw(Box::new(SedsRelay {
        inner: Arc::new(relay),
    }));

    let side_a = seds_relay_add_side_packet(
        relay,
        side_name_a.as_ptr() as *const c_char,
        side_name_a.len(),
        Some(pkt_counter_cb),
        (&hits as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    let side_b = seds_relay_add_side_packet(
        relay,
        side_name_b.as_ptr() as *const c_char,
        side_name_b.len(),
        Some(pkt_counter_cb),
        (&hits as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    assert!(side_a >= 0);
    assert!(side_b >= 0);
    assert_eq!(seds_relay_set_route(relay, side_a, side_b, false), 0);

    let discovery_pkt = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
    unsafe {
        (*relay)
            .inner
            .rx_from_side(side_a as RelaySideId, discovery_pkt)
            .unwrap();
    }
    assert_eq!(seds_relay_process_rx_queue(relay), 0);
    assert_eq!(seds_relay_process_tx_queue(relay), 0);
    let hits_after_learning = hits.load(Ordering::SeqCst);

    assert_eq!(seds_relay_announce_discovery(relay), 0);
    assert_eq!(seds_relay_process_tx_queue(relay), 0);
    assert!(hits.load(Ordering::SeqCst) > hits_after_learning);

    now_ms.store(DISCOVERY_FAST_INTERVAL_MS, Ordering::SeqCst);
    assert_eq!(seds_relay_poll_discovery(relay, &mut did_queue), 0);
    if did_queue {
        assert_eq!(seds_relay_process_tx_queue(relay), 0);
        assert!(hits.load(Ordering::SeqCst) > hits_after_learning);
    }

    seds_relay_free(relay);
}

#[test]
fn relay_c_abi_periodic_runs_discovery_and_queue_processing() {
    let hits = AtomicUsize::new(0);
    let side_name_a = b"A";
    let side_name_b = b"B";

    let relay = Relay::new(Box::new(TestClock {
        now_ms: Arc::new(AtomicU64::new(0)),
    }));
    let relay = Box::into_raw(Box::new(SedsRelay {
        inner: Arc::new(relay),
    }));

    let side_a = seds_relay_add_side_packet(
        relay,
        side_name_a.as_ptr() as *const c_char,
        side_name_a.len(),
        Some(pkt_counter_cb),
        (&hits as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    let side_b = seds_relay_add_side_packet(
        relay,
        side_name_b.as_ptr() as *const c_char,
        side_name_b.len(),
        Some(pkt_counter_cb),
        (&hits as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    assert!(side_a >= 0);
    assert!(side_b >= 0);

    let discovery_pkt = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
    unsafe {
        (*relay)
            .inner
            .rx_from_side(side_a as RelaySideId, discovery_pkt)
            .unwrap();
    }

    assert_eq!(seds_relay_periodic(relay, 0), 0);
    let hits_after_learning = hits.load(Ordering::SeqCst);
    assert_eq!(seds_relay_periodic(relay, 0), 0);
    // Each healthy side receives a compact reachability summary plus the
    // changed topology nodes, not a complete topology restart.
    assert_eq!(hits.load(Ordering::SeqCst), hits_after_learning + 4);

    seds_relay_free(relay);
}

#[test]
fn relay_c_abi_runtime_routes_can_limit_discovery_to_one_side() {
    let hits_a = AtomicUsize::new(0);
    let hits_b = AtomicUsize::new(0);
    let side_name_a = b"A";
    let side_name_b = b"B";

    let relay = Relay::new(Box::new(TestClock {
        now_ms: Arc::new(AtomicU64::new(0)),
    }));
    let relay = Box::into_raw(Box::new(SedsRelay {
        inner: Arc::new(relay),
    }));

    let side_a = seds_relay_add_side_packet(
        relay,
        side_name_a.as_ptr() as *const c_char,
        side_name_a.len(),
        Some(pkt_counter_cb),
        (&hits_a as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    let side_b = seds_relay_add_side_packet(
        relay,
        side_name_b.as_ptr() as *const c_char,
        side_name_b.len(),
        Some(pkt_counter_cb),
        (&hits_b as *const AtomicUsize).cast_mut().cast(),
        false,
    );
    assert!(side_a >= 0);
    assert!(side_b >= 0);

    let discovery_pkt = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
    unsafe {
        (*relay)
            .inner
            .rx_from_side(side_a as RelaySideId, discovery_pkt)
            .unwrap();
    }
    assert_eq!(seds_relay_process_rx_queue(relay), 0);
    assert_eq!(seds_relay_process_tx_queue(relay), 0);
    hits_a.store(0, Ordering::SeqCst);
    hits_b.store(0, Ordering::SeqCst);

    assert_eq!(seds_relay_set_route(relay, -1, side_b, false), 0);
    assert_eq!(seds_relay_announce_discovery(relay), 0);
    assert_eq!(seds_relay_process_tx_queue(relay), 0);
    assert!(hits_a.load(Ordering::SeqCst) > 0);
    assert_eq!(hits_b.load(Ordering::SeqCst), 0);

    seds_relay_free(relay);
}

#[test]
fn relay_c_abi_typed_routes_can_target_selected_sides() {
    let hits_a = PacketTypeCounter {
        hits: AtomicUsize::new(0),
        ty: DataType(100),
    };
    let hits_b = PacketTypeCounter {
        hits: AtomicUsize::new(0),
        ty: DataType(100),
    };
    let hits_c = PacketTypeCounter {
        hits: AtomicUsize::new(0),
        ty: DataType(100),
    };
    let hits_d = PacketTypeCounter {
        hits: AtomicUsize::new(0),
        ty: DataType(100),
    };
    let side_name_a = b"A";
    let side_name_b = b"B";
    let side_name_c = b"C";
    let side_name_d = b"D";

    let relay = Relay::new(Box::new(TestClock {
        now_ms: Arc::new(AtomicU64::new(0)),
    }));
    let relay = Box::into_raw(Box::new(SedsRelay {
        inner: Arc::new(relay),
    }));

    let side_a = seds_relay_add_side_packet(
        relay,
        side_name_a.as_ptr() as *const c_char,
        side_name_a.len(),
        Some(pkt_type_counter_cb),
        (&hits_a as *const PacketTypeCounter).cast_mut().cast(),
        false,
    );
    let side_b = seds_relay_add_side_packet(
        relay,
        side_name_b.as_ptr() as *const c_char,
        side_name_b.len(),
        Some(pkt_type_counter_cb),
        (&hits_b as *const PacketTypeCounter).cast_mut().cast(),
        false,
    );
    let side_c = seds_relay_add_side_packet(
        relay,
        side_name_c.as_ptr() as *const c_char,
        side_name_c.len(),
        Some(pkt_type_counter_cb),
        (&hits_c as *const PacketTypeCounter).cast_mut().cast(),
        false,
    );
    let side_d = seds_relay_add_side_packet(
        relay,
        side_name_d.as_ptr() as *const c_char,
        side_name_d.len(),
        Some(pkt_type_counter_cb),
        (&hits_d as *const PacketTypeCounter).cast_mut().cast(),
        false,
    );
    assert!(side_a >= 0);
    assert!(side_b >= 0);
    assert!(side_c >= 0);
    assert!(side_d >= 0);
    let discovery_b = build_discovery_announce("REMOTE_B", 0, &[DataEndpoint(101)]).unwrap();
    let discovery_d = build_discovery_announce("REMOTE_D", 1, &[DataEndpoint(101)]).unwrap();
    unsafe {
        (*relay)
            .inner
            .rx_from_side(side_b as RelaySideId, discovery_b)
            .unwrap();
        (*relay)
            .inner
            .rx_from_side(side_d as RelaySideId, discovery_d)
            .unwrap();
    }
    assert_eq!(seds_relay_process_all_queues(relay), 0);
    hits_a.hits.store(0, Ordering::SeqCst);
    hits_b.hits.store(0, Ordering::SeqCst);
    hits_c.hits.store(0, Ordering::SeqCst);
    hits_d.hits.store(0, Ordering::SeqCst);

    assert_eq!(
        seds_relay_set_typed_route(relay, side_a, DataType(100).as_u32(), side_b, true),
        0
    );
    assert_eq!(
        seds_relay_set_typed_route(relay, side_a, DataType(100).as_u32(), side_d, true),
        0
    );
    assert_eq!(seds_relay_set_source_route_mode(relay, side_a, 0), 0);

    let pkt =
        Packet::from_f32_slice(DataType(100), &[1.0, 2.0, 3.0], &[DataEndpoint(101)], 1).unwrap();
    unsafe {
        (*relay)
            .inner
            .rx_from_side(side_a as RelaySideId, pkt)
            .unwrap();
    }
    assert_eq!(seds_relay_process_all_queues(relay), 0);
    assert_eq!(hits_a.hits.load(Ordering::SeqCst), 0);
    assert_eq!(hits_b.hits.load(Ordering::SeqCst), 1);
    assert_eq!(hits_c.hits.load(Ordering::SeqCst), 0);
    assert_eq!(hits_d.hits.load(Ordering::SeqCst), 1);

    seds_relay_free(relay);
}
