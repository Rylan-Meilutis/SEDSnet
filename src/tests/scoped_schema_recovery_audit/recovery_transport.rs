//! Scoped recovery over small transports, shared media and refused catalogs.

use super::*;

#[test]
fn scoped_request_reassembles_before_response_on_small_sdt_transport() {
    crate::tests::ensure_common_test_schema();
    let clock = Arc::new(AtomicU64::new(1000));
    let source = Router::new_with_clock(
        RouterConfig::new([]).with_sender("SOURCE"),
        Box::new(|| 1000),
    );
    let frames = Arc::new(RouterMutex::new(Vec::new()));
    let output = frames.clone();
    let side = source.add_side_packed_with_options(
        "small",
        move |b| {
            output.lock().push(b.to_vec());
            Ok(())
        },
        RouterSideOptions::default().with_small_packet_transport(32),
    );
    let (target, target_side, replies) = capture_node("TARGET", clock);
    let mut addresses = [1, 2, 3, 4, 5, 6, 7, 8];
    addresses[0] = target.current_address();
    let request =
        discovery::build_scoped_discovery_schema_request("SOURCE", 1000, &addresses).unwrap();
    source
        .send_reliable_to_side(side, RouterItem::Packet(request), false)
        .unwrap();
    let captured = frames.lock().clone();
    assert!(captured.len() > 1);
    assert!(captured.iter().all(|b| b.len() <= 32));
    for frame in &captured[..captured.len() - 1] {
        target.rx_packed_from_side(frame, target_side).unwrap();
        target.drain_queues_with_timeout(0).unwrap();
        assert!(
            !replies
                .lock()
                .iter()
                .any(|p| p.data_type() == DataType::DiscoverySchema)
        );
    }
    target
        .rx_packed_from_side(captured.last().unwrap(), target_side)
        .unwrap();
    target.drain_queues_with_timeout(0).unwrap();
    assert_eq!(
        replies
            .lock()
            .iter()
            .filter(|p| p.data_type() == DataType::DiscoverySchema)
            .count(),
        1
    );
}

#[test]
fn zero_source_alias_keeps_legacy_recovery_without_poisoning_other_peers() {
    crate::tests::ensure_common_test_schema();
    let clock = Arc::new(AtomicU64::new(1000));
    let (node, side, sent) = capture_node("OBSERVER", clock.clone());
    // Address advertisements reject zero, but valid topology's compact sender
    // can be @addr:0. Exercise actual wire ingress, not just invented private state.
    let topology = discovery::build_discovery_topology(
        "@addr:0",
        1000,
        &[discovery::TopologyBoardNode {
            sender_id: "@addr:0".into(),
            reachable_endpoints: vec![],
            reachable_timesync_sources: vec![],
            connections: vec![],
        }],
    )
    .unwrap();
    node.rx_packed_from_side(&wire_format::pack_packet(&topology), side)
        .unwrap();
    assert!(
        node.state.lock().discovery_routes[&side]
            .announcers
            .contains_key("@addr:0")
    );
    seed_missing(&node, side, &[0x1234], 1000);
    node.poll_discovery_announce().unwrap();
    node.drain_queues_with_timeout(0).unwrap();
    assert!(
        sent.lock()
            .iter()
            .rev()
            .find(|p| p.data_type() == DataType::DiscoverySchemaRequest)
            .unwrap()
            .payload()
            .is_empty(),
        "one unaddressable peer must preserve the old broad query, not fail all recovery"
    );
    assert_eq!(
        node.state.lock().discovery_side_throttle[&side].schema_request_cursor,
        0
    );
    let schema = discovery::build_discovery_schema("@addr:0", 1001).unwrap();
    node.rx_packed_from_side(&wire_format::pack_packet(&schema), side)
        .unwrap();
    clock.store(6000, Ordering::Relaxed);
    node.poll_discovery_announce().unwrap();
    node.drain_queues_with_timeout(0).unwrap();
    let last = sent
        .lock()
        .iter()
        .rev()
        .find(|p| p.data_type() == DataType::DiscoverySchemaRequest)
        .cloned()
        .unwrap();
    assert_eq!(
        discovery::schema_request_targets(last.payload()).unwrap(),
        0x1234u32.to_le_bytes()
    );
}

#[test]
fn finite_192_byte_shared_medium_completes_missing_catalog_without_known_reply() {
    use core::sync::atomic::AtomicUsize;
    crate::tests::ensure_common_test_schema();
    for legacy in [false, true] {
        let now = Arc::new(AtomicU64::new(1000));
        let credit = Arc::new(AtomicUsize::new(192));
        let accepted = Arc::new(RouterMutex::new(Vec::<(usize, u64, Vec<u8>)>::new()));
        let history = Arc::new(RouterMutex::new(Vec::<(usize, u64, usize, u8)>::new()));
        let mut nodes = Vec::new();
        let mut sides = Vec::new();
        for (index, name) in ["OBSERVER", "KNOWN_PEER", "MISSING_PEER"]
            .into_iter()
            .enumerate()
        {
            let clock = now.clone();
            let node = Router::new_with_clock(
                RouterConfig::new([]).with_sender(name),
                Box::new(move || clock.load(Ordering::Relaxed)),
            );
            let c = credit.clone();
            let bus = accepted.clone();
            let at = now.clone();
            let record = history.clone();
            let side = node.add_side_packed_with_priority_and_options(
                "shared",
                move |bytes, priority| {
                    assert!(bytes.len() <= 192);
                    let mut available = c.load(Ordering::Relaxed);
                    loop {
                        let Some(remaining) = available.checked_sub(bytes.len()) else {
                            return Err(TelemetryError::Io("side tx busy"));
                        };
                        match c.compare_exchange_weak(
                            available,
                            remaining,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(next) => available = next,
                        }
                    }
                    record
                        .lock()
                        .push((index, at.load(Ordering::Relaxed), bytes.len(), priority));
                    bus.lock()
                        .push((index, at.load(Ordering::Relaxed), bytes.to_vec()));
                    Ok(())
                },
                RouterSideOptions::default().with_small_packet_transport(192),
            );
            nodes.push(node);
            sides.push(side);
        }
        {
            let mut st = nodes[0].state.lock();
            for (i, name) in [(1, "KNOWN_PEER"), (2, "MISSING_PEER")] {
                st.discovery_routes
                    .entry(sides[0])
                    .or_default()
                    .announcers
                    .insert(
                        name.into(),
                        Box::new(DiscoverySenderState {
                            advertised_address: Some(nodes[i].current_address()),
                            has_full_topology: true,
                            last_seen_ms: 1000,
                            ..DiscoverySenderState::default()
                        }),
                    );
            }
            st.discovery_side_throttle
                .entry(sides[0])
                .or_default()
                .next_schema_request_ms = 1000;
        }
        let initial = discovery::build_discovery_schema("KNOWN_PEER", 1000).unwrap();
        nodes[0]
            .learn_discovery_packet(&initial, Some(sides[0]), true)
            .unwrap();
        if legacy {
            let query = discovery::build_discovery_schema_request("OBSERVER", 1000).unwrap();
            nodes[0]
                .emit_internal_tx(
                    RouterTxItem::ToSide {
                        src: None,
                        dst: sides[0],
                        data: RouterItem::Packet(query),
                    },
                    true,
                    true,
                )
                .unwrap();
        } else {
            nodes[0].poll_discovery_announce().unwrap();
        }
        let mut completed = None;
        // Explicit deterministic finite budget:192 actual SDK bytes each150ms,
        // shared by all three senders; no carry/loan. Atomic link callbacks,
        // not a claim of modem packetization/physical500ms/Bay equivalence.
        for tick in (1000..=31000u64).step_by(150) {
            now.store(tick, Ordering::Relaxed);
            credit.store(192, Ordering::Relaxed);
            for _ in 0..12 {
                for node in &nodes {
                    node.drain_queues_with_timeout(0).unwrap();
                }
                let wire = core::mem::take(&mut *accepted.lock());
                if wire.is_empty() {
                    break;
                }
                for (from, _at, bytes) in wire {
                    for (to, node) in nodes.iter().enumerate() {
                        if to != from {
                            node.rx_packed_queue_from_side(&bytes, sides[to]).unwrap();
                        }
                    }
                }
            }
            if nodes[0].state.lock().discovery_routes[&sides[0]].announcers["MISSING_PEER"]
                .has_schema
            {
                completed = Some(tick);
                // Let the old broadcast control's other catalog finish too.
                if !nodes.iter().any(|node| node.has_queued_work()) {
                    break;
                }
            }
        }
        assert!(
            completed.is_some(),
            "legitimate missing catalog must fully assemble on finite192B medium"
        );
        let known_generations = nodes[1].state.lock().schema_response_sequence;
        if legacy {
            assert!(
                known_generations > 0,
                "old emptyrequest control must actually create redundant known catalog"
            );
        } else {
            assert_eq!(
                known_generations, 0,
                "validscope must not startknowncataloggeneration"
            );
        }
        let rows = history.lock();
        assert!(rows.iter().any(|&(from, _, _, _)| from == 2));
        assert!(rows.iter().all(|&(_, _, len, _)| len <= 192));
        for time in rows.iter().map(|v| v.1) {
            assert!(
                rows.iter()
                    .filter(|v| v.1 == time)
                    .map(|v| v.2)
                    .sum::<usize>()
                    <= 192
            );
        }
        println!(
            "FINITE_SCHEMA_RECOVERY {}",
            serde_json::json!({"legacy_empty_control":legacy,"missing_catalog_complete_ms":completed,"known_schema_generation_sequence":known_generations,"frames":rows.len(),"actual_bytes":rows.iter().map(|v|v.2).sum::<usize>(),"max_frame_bytes":192,"shared_bytes_per_150ms":192,"all_accepted_frames":&*rows})
        );
    }
}

#[test]
fn excluded_router_and_relay_still_forward_scoped_request_to_downstream_target() {
    crate::tests::ensure_common_test_schema();
    for relay_role in [false, true] {
        let (downstream, down_side, replies) =
            capture_node("DOWNSTREAM", Arc::new(AtomicU64::new(1000)));
        downstream
            .set_address_assignment(AddressAssignmentMode::Static(0x2222))
            .unwrap();
        let captured = Arc::new(RouterMutex::new(Vec::<Vec<u8>>::new()));
        let output = captured.clone();
        let request =
            discovery::build_scoped_discovery_schema_request("RECOVERER", 1000, &[0x2222]).unwrap();
        let wire = wire_format::pack_packet(&request);
        if relay_role {
            let transit = crate::relay::Relay::new_with_config(
                crate::relay::RelayConfig::new().with_sender("TRANSIT"),
                Box::new(|| 1000),
            );
            let source = transit.add_side_packed("upstream", |_| Ok(()));
            transit.add_side_packed("downstream", move |b| {
                output.lock().push(b.to_vec());
                Ok(())
            });
            transit.rx_packed_from_side(source, &wire).unwrap();
            transit.drain_queues_with_timeout(0).unwrap();
        } else {
            let transit = Router::new_with_clock(
                RouterConfig::new([]).with_sender("TRANSIT"),
                Box::new(|| 1000),
            );
            let source = transit.add_side_packed("upstream", |_| Ok(()));
            transit.add_side_packed("downstream", move |b| {
                output.lock().push(b.to_vec());
                Ok(())
            });
            transit.rx_packed_from_side(&wire, source).unwrap();
            transit.drain_queues_with_timeout(0).unwrap();
            assert_eq!(transit.state.lock().schema_response_sequence, 0);
        }
        let forwarded: Vec<_> = captured
            .lock()
            .iter()
            .map(|b| wire_format::unpack_packet(b).unwrap())
            .collect();
        assert_eq!(
            forwarded
                .iter()
                .filter(|p| p.data_type() == DataType::DiscoverySchemaRequest)
                .count(),
            1,
            "relay_role={relay_role}"
        );
        assert!(
            !forwarded
                .iter()
                .any(|p| p.data_type() == DataType::DiscoverySchema)
        );
        let query = forwarded
            .iter()
            .find(|p| p.data_type() == DataType::DiscoverySchemaRequest)
            .unwrap();
        assert_eq!(query.payload(), request.payload());
        downstream
            .rx_packed_from_side(&wire_format::pack_packet(query), down_side)
            .unwrap();
        downstream.drain_queues_with_timeout(0).unwrap();
        assert_eq!(
            replies
                .lock()
                .iter()
                .filter(|p| p.data_type() == DataType::DiscoverySchema)
                .count(),
            1
        );
    }
}

#[test]
fn throttle_boolean_flags_preserve_all_combinations_and_independent_state() {
    let getters: [fn(&DiscoverySideThrottleState) -> bool; 5] = [
        DiscoverySideThrottleState::schema_response_active,
        DiscoverySideThrottleState::schema_response_started,
        DiscoverySideThrottleState::schema_response_pending,
        DiscoverySideThrottleState::pending_incremental,
        DiscoverySideThrottleState::has_sent_full,
    ];
    let setters: [fn(&mut DiscoverySideThrottleState, bool); 5] = [
        DiscoverySideThrottleState::set_schema_response_active,
        DiscoverySideThrottleState::set_schema_response_started,
        DiscoverySideThrottleState::set_schema_response_pending,
        DiscoverySideThrottleState::set_pending_incremental,
        DiscoverySideThrottleState::set_has_sent_full,
    ];
    assert_eq!(DiscoverySideThrottleState::default().flags, 0);
    for reserved in [0, 0xe0] {
        for combination in 0u8..32 {
            let mut state = DiscoverySideThrottleState {
                flags: reserved,
                schema_request_cursor: 0x12345678,
                schema_response_phase: SchemaResponsePhase::Owned,
                incremental_retries_remaining: 7,
                next_schema_request_ms: 6000,
                next_schema_response_ms: 9000,
                ..Default::default()
            };
            for (i, set) in setters.iter().enumerate() {
                set(&mut state, combination & (1 << i) != 0);
            }
            assert_eq!(state.flags, reserved | combination);
            assert_eq!(state.clone().flags, state.flags);
            for (index, set) in setters.iter().enumerate() {
                for value in [false, true] {
                    let mut copy = state.clone();
                    set(&mut copy, value);
                    let expected = if value {
                        reserved | combination | (1 << index)
                    } else {
                        (reserved | combination) & !(1 << index)
                    };
                    assert_eq!(copy.flags, expected);
                    for (bit, get) in getters.iter().enumerate() {
                        assert_eq!(get(&copy), expected & (1 << bit) != 0);
                    }
                    assert_eq!(copy.schema_request_cursor, 0x12345678);
                    assert_eq!(copy.schema_response_phase, SchemaResponsePhase::Owned);
                    assert_eq!(copy.incremental_retries_remaining, 7);
                    assert_eq!(copy.next_schema_request_ms, 6000);
                    assert_eq!(copy.next_schema_response_ms, 9000);
                }
            }
        }
    }
}

/// Run SMALL_BUDGET_NODE for ten minutes with one full-topology peer missing
/// its catalog. Whenever the node names that peer in a schema request, the
/// peer answers with its whole catalog in SDT chunks (`answer`), as on a CAN
/// bus. Returns the request times.
fn unanswerable_catalog_requests(answer: bool) -> (Vec<u64>, u8) {
    crate::tests::ensure_common_test_schema();
    let clock = Arc::new(AtomicU64::new(1000));
    let (node, side, sent) = capture_node("SMALL_BUDGET_NODE", clock.clone());
    let peer = "LARGE_CATALOG_PEER";
    let address = sender_address_u32(peer);
    seed_missing(&node, side, &[address], 1000);
    {
        let mut st = node.state.lock();
        let route = st.discovery_routes.get_mut(&side).unwrap();
        let state = route.announcers.remove("PEER_0").unwrap();
        route.announcers.insert(peer.into(), state);
    }
    let catalog = discovery::build_discovery_schema(peer, 1000).unwrap();
    let mut chunks = Vec::new();
    crate::side_transport::send_packet_chunks(&catalog, 110, peer.as_bytes(), &mut 0, |chunk| {
        chunks.push(chunk.to_vec());
        Ok(())
    })
    .unwrap();
    assert!(
        chunks.len() > 8,
        "catalog spans many chunks: {}",
        chunks.len()
    );
    // Far less room than the catalog's chunk assembly needs, as on an 8 KiB
    // board receiving another board's 4-5 KiB catalog.
    let needed: usize = chunks.iter().map(|c| c.len() + 48).sum();
    {
        let mut st = node.state.lock();
        let protected = st.protected_metadata_bytes_used();
        st.memory.max_queue_budget = protected + needed / 2;
    }
    let mut handled = 0;
    for now in (1000..=600_000u64).step_by(1000) {
        clock.store(now, Ordering::Relaxed);
        {
            let mut st = node.state.lock();
            for state in st
                .discovery_routes
                .get_mut(&side)
                .unwrap()
                .announcers
                .values_mut()
            {
                state.last_seen_ms = now;
            }
        }
        node.poll_discovery_announce().unwrap();
        node.drain_queues_with_timeout(0).unwrap();
        let requests: Vec<_> = sent
            .lock()
            .iter()
            .filter(|p| p.data_type() == DataType::DiscoverySchemaRequest)
            .cloned()
            .collect();
        for request in &requests[handled..] {
            let targets =
                scope_addresses(discovery::schema_request_targets(request.payload()).unwrap());
            assert_eq!(targets, vec![address]);
            if answer {
                for chunk in &chunks {
                    let _ = node.rx_packed_from_side(chunk, side);
                }
                let _ = node.drain_queues_with_timeout(0);
            }
        }
        handled = requests.len();
    }
    let st = node.state.lock();
    let state = &st.discovery_routes[&side].announcers[peer];
    assert!(!state.has_schema);
    let times = sent
        .lock()
        .iter()
        .filter(|p| p.data_type() == DataType::DiscoverySchemaRequest)
        .map(|p| p.timestamp())
        .collect();
    (times, state.schema_refusals)
}

/// A catalog this node's chunk receive budget refuses can never be
/// reassembled here. Asking for it every 5 s forever makes the peer resend
/// the whole catalog on the shared link each time (the fullnet's endless
/// 4-5 KiB re-sends). Back off per refusal; never give up entirely.
#[test]
fn refused_catalog_backs_off_instead_of_being_requested_forever() {
    let (times, refusals) = unanswerable_catalog_requests(true);
    assert!(refusals >= 3, "refusals {refusals}");
    // 10 minutes at the 5 s baseline retry would be about 120 requests.
    assert!(times.len() <= 12, "requests after refusals: {times:?}");
    assert!(
        *times.last().unwrap() >= 400_000,
        "backed off, not abandoned: {times:?}"
    );
    for pair in times.windows(2) {
        assert!(pair[1] - pair[0] <= discovery::DISCOVERY_SCHEMA_REFUSED_RETRY_MAX_MS + 1000);
    }
}

/// A catalog that is merely lost (lossy link, nothing refused here) keeps the
/// baseline recovery cadence: those requests also make the peer re-announce.
#[test]
fn lost_catalog_keeps_the_baseline_recovery_cadence() {
    let (times, refusals) = unanswerable_catalog_requests(false);
    assert_eq!(refusals, 0);
    assert!(times.len() >= 100, "lost-catalog requests: {}", times.len());
}
