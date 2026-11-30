//! Re-entry, schema recovery, queue drains and slow-link clock allowances.

use super::*;

#[test]
fn immediate_cross_wired_router_reentry_falls_back_to_queue() {
    let Some(ipc_message) = datatype_by_name("IPC_MESSAGE") else {
        return;
    };

    let remaining = Arc::new(AtomicUsize::new(6));
    let sequence = Arc::new(AtomicUsize::new(1));
    let a_slot = Arc::new(Mutex::new(None::<Arc<Router>>));
    let b_slot = Arc::new(Mutex::new(None::<Arc<Router>>));

    let a_remaining = remaining.clone();
    let a_sequence = sequence.clone();
    let a_router = a_slot.clone();
    let router_a = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            move |_pkt: &Packet| {
                if a_remaining
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_err()
                {
                    return Ok(());
                }
                let seq = a_sequence.fetch_add(1, Ordering::SeqCst) as u64;
                let pkt = Packet::new(
                    ipc_message,
                    &[DataEndpoint::named("SD_CARD")],
                    "A_NODE",
                    seq,
                    Arc::<[u8]>::from(b"bounce-a".as_slice()),
                )?;
                a_router
                    .lock()
                    .unwrap()
                    .as_ref()
                    .expect("router A initialized")
                    .tx(pkt)
            },
        )])
        .with_sender("A_NODE"),
        StepClock::new_default_box(),
    ));

    let b_remaining = remaining.clone();
    let b_sequence = sequence.clone();
    let b_router = b_slot.clone();
    let router_b = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            move |_pkt: &Packet| {
                if b_remaining
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_err()
                {
                    return Ok(());
                }
                let seq = b_sequence.fetch_add(1, Ordering::SeqCst) as u64;
                let pkt = Packet::new(
                    ipc_message,
                    &[DataEndpoint::named("RADIO")],
                    "B_NODE",
                    seq,
                    Arc::<[u8]>::from(b"bounce-b".as_slice()),
                )?;
                b_router
                    .lock()
                    .unwrap()
                    .as_ref()
                    .expect("router B initialized")
                    .tx(pkt)
            },
        )])
        .with_sender("B_NODE"),
        StepClock::new_default_box(),
    ));

    *a_slot.lock().unwrap() = Some(router_a.clone());
    *b_slot.lock().unwrap() = Some(router_b.clone());

    let a_in_tx = Arc::new(AtomicBool::new(false));
    let a_reentered = Arc::new(AtomicBool::new(false));
    let b_in_tx = Arc::new(AtomicBool::new(false));
    let b_reentered = Arc::new(AtomicBool::new(false));

    let router_b_for_side = router_b.clone();
    let a_in_tx_flag = a_in_tx.clone();
    let a_reentered_flag = a_reentered.clone();
    let side_a = router_a.add_side_packet("A_TO_B", move |pkt: &Packet| {
        if a_in_tx_flag.swap(true, Ordering::SeqCst) {
            a_reentered_flag.store(true, Ordering::SeqCst);
        }
        let result = router_b_for_side.rx_from_side(pkt, 0);
        a_in_tx_flag.store(false, Ordering::SeqCst);
        result
    });

    let router_a_for_side = router_a.clone();
    let b_in_tx_flag = b_in_tx.clone();
    let b_reentered_flag = b_reentered.clone();
    let side_b = router_b.add_side_packet("B_TO_A", move |pkt: &Packet| {
        if b_in_tx_flag.swap(true, Ordering::SeqCst) {
            b_reentered_flag.store(true, Ordering::SeqCst);
        }
        let result = router_a_for_side.rx_from_side(pkt, 0);
        b_in_tx_flag.store(false, Ordering::SeqCst);
        result
    });

    assert_eq!(side_a, 0);
    assert_eq!(side_b, 0);

    let first = Packet::new(
        ipc_message,
        &[DataEndpoint::named("SD_CARD")],
        "START",
        0,
        Arc::<[u8]>::from(b"start".as_slice()),
    )
    .unwrap();
    router_a.tx(first).unwrap();

    for _ in 0..8 {
        router_a.process_all_queues().unwrap();
        router_b.process_all_queues().unwrap();
    }

    assert!(!a_reentered.load(Ordering::SeqCst));
    assert!(!b_reentered.load(Ordering::SeqCst));
    assert!(remaining.load(Ordering::SeqCst) < 6);
}

#[test]
fn missing_schema_recovery_retries_until_valid_merge_without_flooding_other_links() {
    ensure_topology_test_schema();
    let now_ms = Arc::new(AtomicU64::new(0));
    let router = Router::new_with_clock(
        RouterConfig::default().with_sender("SCHEMA_HOST"),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    let relay = Relay::new(Box::new(SharedClock {
        now_ms: now_ms.clone(),
    }));
    let router_requests = Arc::new(AtomicUsize::new(0));
    let relay_requests = Arc::new(AtomicUsize::new(0));
    let unrelated_requests = Arc::new(AtomicUsize::new(0));
    let count = router_requests.clone();
    let rs = router.add_side_packet("missing-schema", move |p| {
        if p.data_type() == DataType::DiscoverySchemaRequest {
            count.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    let count = relay_requests.clone();
    let ls = relay.add_side_packet("missing-schema", move |p| {
        if p.data_type() == DataType::DiscoverySchemaRequest {
            count.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    let count = unrelated_requests.clone();
    router.add_side_packet("unrelated", move |p| {
        if p.data_type() == DataType::DiscoverySchemaRequest {
            count.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    let count = unrelated_requests.clone();
    relay.add_side_packet("unrelated", move |p| {
        if p.data_type() == DataType::DiscoverySchemaRequest {
            count.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    let topology = build_discovery_topology(
        "SCHEMA_PEER",
        0,
        &[TopologyBoardNode {
            sender_id: "SCHEMA_PEER".into(),
            reachable_endpoints: vec![],
            reachable_timesync_sources: vec![],
            connections: vec![],
        }],
    )
    .unwrap();
    router.rx_from_side(&topology, rs).unwrap();
    relay.rx_from_side(ls, topology).unwrap();
    relay.process_all_queues().unwrap();
    router.poll_discovery().unwrap();
    relay.poll_discovery().unwrap();
    // Lose both initial schema and the first repair reply. Frequent polls
    // must not duplicate requests, even though topology is already healthy.
    for (now, expected) in [(999, 0), (1000, 1), (5999, 1), (6000, 2)] {
        now_ms.store(now, Ordering::SeqCst);
        for _ in 0..3 {
            router.poll_discovery().unwrap();
            relay.poll_discovery().unwrap();
            router.process_all_queues().unwrap();
            relay.process_all_queues().unwrap();
        }
        assert_eq!(router_requests.load(Ordering::SeqCst), expected);
        assert_eq!(relay_requests.load(Ordering::SeqCst), expected);
        assert_eq!(unrelated_requests.load(Ordering::SeqCst), 0);
    }
    // An invalid snapshot must not mark synchronization complete.
    let bad = Packet::new(
        DataType::DiscoverySchema,
        &[DataEndpoint::Discovery],
        "SCHEMA_PEER",
        6001,
        Arc::from([255u8]),
    )
    .unwrap();
    assert!(router.rx_from_side(&bad, rs).is_err());
    let _ = relay.rx_from_side(ls, bad);
    let _ = relay.process_all_queues();
    now_ms.store(11000, Ordering::SeqCst);
    router.poll_discovery().unwrap();
    relay.poll_discovery().unwrap();
    router.process_all_queues().unwrap();
    relay.process_all_queues().unwrap();
    assert_eq!(router_requests.load(Ordering::SeqCst), 3);
    assert_eq!(relay_requests.load(Ordering::SeqCst), 3);
    let schema = crate::discovery::build_discovery_schema("SCHEMA_PEER", 11001).unwrap();
    router.rx_from_side(&schema, rs).unwrap();
    relay.rx_from_side(ls, schema).unwrap();
    relay.process_all_queues().unwrap();
    now_ms.store(16000, Ordering::SeqCst);
    router.poll_discovery().unwrap();
    relay.poll_discovery().unwrap();
    router.process_all_queues().unwrap();
    relay.process_all_queues().unwrap();
    assert_eq!(router_requests.load(Ordering::SeqCst), 3);
    assert_eq!(relay_requests.load(Ordering::SeqCst), 3);
}

#[test]
fn ingress_without_matching_route_does_not_spill_to_only_other_link() {
    ensure_topology_test_schema();
    let seen = Arc::new(Mutex::new(Vec::<Packet>::new()));
    let output = seen.clone();
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let fill = router.add_side_packet("fill", |_| Ok(()));
    let radio = router.add_side_packet("radio", move |pkt| {
        output.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    router
        .rx_from_side(
            &build_discovery_announce("AV_BAY", 0, &[DataEndpoint::named("SD_CARD")]).unwrap(),
            radio,
        )
        .unwrap();
    seen.lock().unwrap().clear();
    let packet = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("RADIO")],
        42,
    )
    .unwrap();
    let _ = router.rx_from_side(&packet, fill);
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.data_type() == packet.data_type()),
        "absence of a destination route is not permission to use the other link"
    );
    // Learning the destination restores forwarding without a compiled route.
    router
        .rx_from_side(
            &build_discovery_announce("AV_BAY", 1, &[DataEndpoint::named("RADIO")]).unwrap(),
            radio,
        )
        .unwrap();
    seen.lock().unwrap().clear();
    let routed = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[4.0, 5.0, 6.0],
        &[DataEndpoint::named("RADIO")],
        43,
    )
    .unwrap();
    router.rx_from_side(&routed, fill).unwrap();
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|p| p.data_type() == routed.data_type())
    );
}

#[test]
fn non_owner_relay_translates_downstream_ack_to_original_contract() {
    ensure_managed_variable_test_schema();
    let ep = DataEndpoint::named("ACTUATOR_BOARD");
    let ty = register_data_type_with_description(
        "RELAY_ONLY_ORDERED_VARIABLE",
        "owner behind a non-owning relay",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        1,
    )
    .unwrap();
    let now_ms = Arc::new(AtomicU64::new(0));
    let source = Router::new_with_clock(
        RouterConfig::default().with_sender("GS"),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    let relay = Router::new_with_clock(
        RouterConfig::default().with_sender("RF"),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    let child = Router::new_with_clock(
        RouterConfig::default().with_sender("FC"),
        Box::new(SharedClock {
            now_ms: now_ms.clone(),
        }),
    );
    source
        .enable_network_variable(ty, NetworkVariablePermissions::READ_WRITE)
        .unwrap();
    child
        .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();
    let forward = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let downstream = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let child_acks = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let upstream = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let capture = |queue: Arc<Mutex<Vec<Vec<u8>>>>| {
        move |bytes: &[u8]| {
            queue.lock().unwrap().push(bytes.to_vec());
            Ok(())
        }
    };
    let source_side = source.add_side_packed("radio", capture(forward.clone()));
    let relay_up = relay.add_side_packed("radio", capture(upstream.clone()));
    let relay_down = relay.add_side_packed("can", capture(downstream.clone()));
    let child_side = child.add_side_packed("can", capture(child_acks.clone()));
    let advertisement = |name: &str, address: u32| {
        crate::discovery::build_discovery_address(
            name,
            0,
            &crate::discovery::AddressAdvertisement {
                hostname: name.into(),
                address,
                requested_address: address,
                mode: crate::discovery::ADDRESS_MODE_STATIC,
                state: crate::discovery::ADDRESS_STATE_APPROVED,
                birth_ms: 0,
                owner_hash: address as u64,
                reachable_endpoints: vec![],
                reachable_network_variables: vec![ty],
                reachable_timesync_sources: vec![],
                link_capabilities: crate::discovery::LinkCapabilities {
                    version: 1,
                    flags: 0,
                    profile: crate::discovery::LINK_PROFILE_CANONICAL,
                    max_frame_bytes: 0,
                    compact_header_target_bytes: 0,
                    max_side_transport_templates: 0,
                },
            },
        )
        .unwrap()
    };
    source
        .rx_from_side(&advertisement("RF", 1), source_side)
        .unwrap();
    relay
        .rx_from_side(&advertisement("FC", 2), relay_down)
        .unwrap();
    forward.lock().unwrap().clear();
    downstream.lock().unwrap().clear();
    child_acks.lock().unwrap().clear();
    upstream.lock().unwrap().clear();
    source
        .set_network_variable(
            Packet::new(ty, &[ep], "GS", 100, 1.0_f32.to_le_bytes().to_vec().into()).unwrap(),
        )
        .unwrap();
    source.process_all_queues().unwrap();
    assert_eq!(
        source
            .export_runtime_stats()
            .reliable
            .end_to_end_pending_destination_count,
        1
    );
    let originals: Vec<_> = forward.lock().unwrap().drain(..).collect();
    for frame in &originals {
        relay.rx_packed_from_side(frame, relay_up).unwrap();
    }
    relay.process_all_queues().unwrap();
    // Merely queuing a forwarded value must not acknowledge its delivery.
    assert_eq!(
        source
            .export_runtime_stats()
            .reliable
            .end_to_end_pending_destination_count,
        1
    );
    for frame in downstream.lock().unwrap().drain(..) {
        child.rx_packed_from_side(&frame, child_side).unwrap();
    }
    child.process_all_queues().unwrap();
    assert_eq!(
        child
            .cached_managed_variable(ty)
            .unwrap()
            .data_as_f32()
            .unwrap(),
        vec![1.0]
    );
    for frame in child_acks.lock().unwrap().drain(..) {
        relay.rx_packed_from_side(&frame, relay_down).unwrap();
    }
    relay.process_all_queues().unwrap();
    // Lose the first upstream receipt, then replay the publisher's packet.
    upstream.lock().unwrap().clear();
    now_ms.store(1500, Ordering::SeqCst);
    for frame in &originals {
        relay.rx_packed_from_side(frame, relay_up).unwrap();
    }
    relay.process_all_queues().unwrap();
    assert!(
        !downstream.lock().unwrap().iter().any(|wire| {
            wire_format::unpack_packet(wire).is_ok_and(|packet| packet.data_type() == ty)
        }),
        "a completed proxy must replay its own receipt without retransmitting to children"
    );
    for frame in downstream.lock().unwrap().drain(..) {
        child.rx_packed_from_side(&frame, child_side).unwrap();
    }
    child.process_all_queues().unwrap();
    for frame in child_acks.lock().unwrap().drain(..) {
        relay.rx_packed_from_side(&frame, relay_down).unwrap();
    }
    relay.process_all_queues().unwrap();
    for frame in upstream.lock().unwrap().drain(..) {
        source.rx_packed_from_side(&frame, source_side).unwrap();
    }
    source.process_all_queues().unwrap();
    assert_eq!(
        source
            .export_runtime_stats()
            .reliable
            .end_to_end_pending_destination_count,
        0
    );
    assert!(
        relay.debug_reliable_return_route_count()
            <= crate::config::runtime_reliable_max_return_routes()
    );
    // A newer ordered value must proceed without waiting for another receipt
    // for the already completed value. No child is pumped during this check.
    downstream.lock().unwrap().clear();
    source
        .set_network_variable(
            Packet::new(ty, &[ep], "GS", 1600, 2.0_f32.to_le_bytes().to_vec().into()).unwrap(),
        )
        .unwrap();
    source.process_all_queues().unwrap();
    for frame in forward.lock().unwrap().drain(..) {
        relay.rx_packed_from_side(&frame, relay_up).unwrap();
    }
    relay.process_all_queues().unwrap();
    assert!(
        downstream.lock().unwrap().iter().any(|wire| {
            wire_format::unpack_packet(wire).is_ok_and(|packet| {
                packet.data_type() == ty && packet.data_as_f32().unwrap() == vec![2.0]
            })
        }),
        "the next ordered value must not wait on a resurrected child cohort"
    );
}

#[test]
fn explicit_queue_drains_do_not_generate_periodic_discovery() {
    ensure_topology_test_schema();
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let router_sent = Arc::new(AtomicUsize::new(0));
    let observed = router_sent.clone();
    router.add_side_packet("wire", move |_| {
        observed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    });
    for _ in 0..10 {
        router.drain_queues_with_timeout(1).unwrap();
    }
    assert_eq!(router_sent.load(Ordering::Relaxed), 0);
    router.periodic(1).unwrap();
    assert!(router_sent.load(Ordering::Relaxed) > 0);

    let relay = Relay::new(zero_clock());
    let relay_sent = Arc::new(AtomicUsize::new(0));
    let observed = relay_sent.clone();
    relay.add_side_packet("wire", move |_| {
        observed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    });
    for _ in 0..10 {
        relay.drain_queues_with_timeout(1).unwrap();
    }
    assert_eq!(relay_sent.load(Ordering::Relaxed), 0);
    relay.periodic(1).unwrap();
    assert!(relay_sent.load(Ordering::Relaxed) > 0);
}

#[test]
fn bounded_discovery_drain_yields_before_routing_remaining_announcements() {
    ensure_topology_test_schema();
    let router = Router::new_with_clock(RouterConfig::default(), StepClock::new_box(0, 1));
    let sent = Arc::new(AtomicUsize::new(0));
    let observed = sent.clone();
    let side = router.add_side_packet("wire", move |packet| {
        if packet.data_type() == DataType::named("GPS_DATA") {
            observed.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    });
    for sender in ["FIRST", "SECOND", "THIRD"] {
        router
            .rx_queue_from_side(
                build_discovery_announce(sender, 0, &[DataEndpoint::named("RADIO")]).unwrap(),
                side,
            )
            .unwrap();
    }
    router
        .tx_queue(
            Packet::from_f32_slice(
                DataType::named("GPS_DATA"),
                &[1.0, 2.0, 3.0],
                &[DataEndpoint::named("RADIO")],
                1,
            )
            .unwrap(),
        )
        .unwrap();
    router.drain_queues_with_timeout(1).unwrap();
    assert_eq!(router.export_topology().routes[0].announcers.len(), 1);
    // One fair RX/TX pair is atomic: exhausting RX's budget must yield the
    // remaining discovery work, while still draining a ready telemetry item.
    assert_eq!(sent.load(Ordering::Relaxed), 1);
    // The remaining announcements finish without duplicating the data.
    router.drain_queues_with_timeout(0).unwrap();
    assert_eq!(router.export_topology().routes[0].announcers.len(), 3);
    assert_eq!(sent.load(Ordering::Relaxed), 1);
}

#[test]
fn queued_schema_request_defers_response_transmission_to_tx_service() {
    let sent = Arc::new(AtomicUsize::new(0));
    let output = sent.clone();
    let router =
        Router::new_with_clock(RouterConfig::new([]).with_hostname("BRIDGE"), zero_clock());
    let side = router.add_side_packet("requester", move |_packet: &Packet| {
        output.fetch_add(1, Ordering::Relaxed);
        Ok(())
    });
    let request = Packet::new(
        DataType::DiscoverySchemaRequest,
        &[DataEndpoint::Discovery],
        "RECOVERING",
        1,
        Arc::from([]),
    )
    .unwrap();
    let wire = wire_format::pack_packet(&request);
    router.rx_packed_queue_from_side(&wire, side).unwrap();
    router.process_rx_queue_with_timeout(0).unwrap();
    assert_eq!(
        sent.load(Ordering::Relaxed),
        0,
        "schema RX recursively sent a full response burst"
    );
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    assert!(
        sent.load(Ordering::Relaxed) > 0,
        "deferring schema TX must not discard the recovery response"
    );
}

#[test]
fn busy_transport_yields_without_spinning_or_blocking_healthy_side() {
    use core::sync::atomic::AtomicU64;
    ensure_topology_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let read_clock = now.clone();
    let router = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(move || read_clock.load(Ordering::Relaxed)),
    );
    let blocked = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(AtomicUsize::new(0));
    let busy = blocked.clone();
    let calls = attempts.clone();
    router.add_side_packet("busy", move |packet| {
        if packet.data_type() != DataType::DiscoverySchemaRequest {
            return Ok(());
        }
        let count = calls.fetch_add(1, Ordering::Relaxed);
        // Fail the old spin deterministically, even when its clock is frozen.
        if count > 32 {
            return Err(TelemetryError::BadArg);
        }
        if busy.load(Ordering::Relaxed) {
            Err(TelemetryError::Io("side tx busy"))
        } else {
            Ok(())
        }
    });
    let healthy = Arc::new(AtomicUsize::new(0));
    let delivered = healthy.clone();
    router.add_side_packet("healthy", move |packet| {
        if packet.data_type() == DataType::DiscoverySchemaRequest {
            delivered.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    });
    router
        .tx_queue(crate::discovery::build_discovery_schema_request("GS", 0).unwrap())
        .unwrap();
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    assert_eq!(healthy.load(Ordering::Relaxed), 1);
    let first_attempts = attempts.load(Ordering::Relaxed);
    assert!(first_attempts > 0 && first_attempts <= MAX_HANDLER_RETRIES + 1);
    // More drain calls in the same millisecond must not busy-spin either.
    for _ in 0..100 {
        router.dispatch_tx_queue_with_timeout(0).unwrap();
    }
    assert_eq!(attempts.load(Ordering::Relaxed), first_attempts);
    blocked.store(false, Ordering::Relaxed);
    now.store(1, Ordering::Relaxed);
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    assert_eq!(attempts.load(Ordering::Relaxed), first_attempts + 1);
    assert_eq!(
        healthy.load(Ordering::Relaxed),
        1,
        "successful sides must not be replayed"
    );
}

#[test]
fn one_best_effort_publication_advances_weighted_route_cursor_once() {
    ensure_topology_test_schema();
    let ty = register_data_type_with_description(
        "SINGLE_TX_ROUTE_PLAN",
        "",
        MessageElement::Static(4, MessageDataType::Float32, MessageClass::Data),
        &[DataEndpoint::named("RADIO")],
        ReliableMode::None,
        16,
    )
    .unwrap();
    for queued in [false, true] {
        let counts = Arc::new(Mutex::new([0usize; 4]));
        let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
        let ep = DataEndpoint::named("RADIO");
        for index in 0..4 {
            let hits = counts.clone();
            let side = router.add_side_packet(format!("PATH{index}"), move |packet: &Packet| {
                if packet.data_type() == ty {
                    hits.lock().unwrap()[index] += 1;
                }
                Ok(())
            });
            let announce = build_discovery_announce(&format!("SINK{index}"), 0, &[ep]).unwrap();
            router.rx_from_side(&announce, side).unwrap();
            router.set_route_weight(None, side, 1).unwrap();
        }
        router.drain_queues_with_timeout(0).unwrap();
        router
            .set_source_route_mode(None, RouteSelectionMode::Weighted)
            .unwrap();
        for sequence in 0..4 {
            let packet = Packet::from_f32_slice(ty, &[0.0; 4], &[ep], sequence).unwrap();
            if queued {
                router.tx_queue(packet).unwrap();
            } else {
                router.tx(packet).unwrap();
            }
        }
        router.drain_queues_with_timeout(0).unwrap();
        assert_eq!(
            *counts.lock().unwrap(),
            [1, 1, 1, 1],
            "one publication must not select and advance twice (queued={queued})"
        );
    }
}

#[cfg(feature = "timesync")]
#[test]
fn forwarding_one_clock_announcement_consumes_one_slow_link_allowance() {
    ensure_topology_test_schema();
    for (packed, queued) in [(false, false), (true, false), (false, true), (true, true)] {
        let now = Arc::new(AtomicU64::new(5000));
        let clock = now.clone();
        let received = Arc::new(Mutex::new(0usize));
        let hits = received.clone();
        let bridge = Router::new_with_clock(
            RouterConfig::default(),
            Box::new(move || clock.load(Ordering::SeqCst)),
        );
        let incoming = bridge.add_side_packet("ETHERNET", |_| Ok(()));
        let outgoing = bridge.add_side_packet("RADIO", move |packet: &Packet| {
            if packet.data_type() == DataType::TimeSyncAnnounce {
                *hits.lock().unwrap() += 1;
            }
            Ok(())
        });
        bridge
            .note_side_link_probe_sample(outgoing, 250, 5000)
            .unwrap();
        for (stamp, expected) in [(5000, 1usize), (6000, 1), (35000, 2)] {
            now.store(stamp, Ordering::SeqCst);
            bridge
                .note_side_link_probe_sample(outgoing, 250, 5000)
                .unwrap();
            let packet = Packet::new(
                DataType::TimeSyncAnnounce,
                &[DataEndpoint::TimeSync],
                "GS",
                stamp,
                crate::router::encode_slice_le(&[1u64, 1792640000000 + stamp]),
            )
            .unwrap();
            match (packed, queued) {
                (false, false) => bridge.rx_from_side(&packet, incoming),
                (true, false) => {
                    bridge.rx_packed_from_side(&wire_format::pack_packet(&packet), incoming)
                }
                (false, true) => bridge.rx_queue_from_side(packet, incoming),
                (true, true) => {
                    bridge.rx_packed_queue_from_side(&wire_format::pack_packet(&packet), incoming)
                }
            }
            .unwrap();
            bridge.drain_queues_with_timeout(0).unwrap();
            assert_eq!(
                *received.lock().unwrap(),
                expected,
                "the reachability check must not consume a transmission allowance"
            );
        }
    }
}

#[cfg(feature = "timesync")]
#[test]
fn failed_clock_handoff_does_not_spend_its_slow_link_allowance() {
    ensure_topology_test_schema();
    let now = Arc::new(AtomicU64::new(5000));
    let clock = now.clone();
    let busy = Arc::new(AtomicBool::new(true));
    let blocked = busy.clone();
    let received = Arc::new(AtomicUsize::new(0));
    let hits = received.clone();
    let bridge = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(move || clock.load(Ordering::SeqCst)),
    );
    let incoming = bridge.add_side_packet("ETHERNET", |_| Ok(()));
    let outgoing = bridge.add_side_packet("RADIO", move |packet: &Packet| {
        if packet.data_type() == DataType::TimeSyncAnnounce {
            if blocked.load(Ordering::SeqCst) {
                return Err(TelemetryError::Io("side tx busy"));
            }
            hits.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    bridge
        .note_side_link_probe_sample(outgoing, 250, 5000)
        .unwrap();
    let packet = Packet::new(
        DataType::TimeSyncAnnounce,
        &[DataEndpoint::TimeSync],
        "GS",
        5000,
        crate::router::encode_slice_le(&[1u64, 1792640005000]),
    )
    .unwrap();
    bridge.rx_from_side(&packet, incoming).unwrap();
    assert_eq!(received.load(Ordering::SeqCst), 0);
    busy.store(false, Ordering::SeqCst);
    now.store(5010, Ordering::SeqCst);
    bridge.drain_queues_with_timeout(0).unwrap();
    assert_eq!(
        received.load(Ordering::SeqCst),
        1,
        "failed handoff must not block its retry for30seconds"
    );
}
