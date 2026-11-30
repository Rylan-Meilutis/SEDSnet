use super::*;

#[test]
fn ordered_pending_window_is_bounded_and_exhaustion_cancels_the_tail() {
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "ORDERED_WINDOW_REGRESSION",
        "bounded ordered window",
        MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::Ordered,
        200,
    )
    .unwrap();
    let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
    let clock = now.clone();
    let router = Router::new_with_clock(
        RouterConfig::new([]),
        Box::new(move || clock.load(Ordering::Relaxed)),
    );
    let capacity = runtime_reliable_max_end_to_end_pending().max(1);
    for index in 0..capacity {
        let item = RouterItem::Packet(
            Packet::new(
                ty,
                &[ep],
                "SOURCE",
                index as u64 + 1,
                Arc::<[u8]>::from([index as u8]),
            )
            .unwrap(),
        );
        assert_eq!(
            router.register_end_to_end_reliable_tx(&item, None).unwrap(),
            index == 0
        );
    }
    let rejected = RouterItem::Packet(
        Packet::new(
            ty,
            &[ep],
            "SOURCE",
            capacity as u64 + 1,
            Arc::<[u8]>::from([0]),
        )
        .unwrap(),
    );
    assert!(
        router
            .register_end_to_end_reliable_tx(&rejected, None)
            .is_err()
    );
    {
        let mut state = router.state.lock();
        assert_eq!(state.end_to_end_reliable_tx.len(), capacity);
        let first = state.end_to_end_reliable_tx_order[0];
        state
            .end_to_end_reliable_tx
            .get_mut(&first)
            .unwrap()
            .retries = runtime_reliable_max_retries();
    }
    now.store(runtime_reliable_retransmit_ms(), Ordering::Relaxed);
    assert!(router.process_end_to_end_reliable_timeouts().is_err());
    assert!(router.state.lock().end_to_end_reliable_tx.is_empty());
    let exhausted = router.export_runtime_stats().reliable.exhausted;
    assert_eq!(
        (exhausted.end_to_end_ordered, exhausted.end_to_end_unordered),
        (1, 0),
        "only the head ran out of retries"
    );
}
/// An Unordered end-to-end delivery that runs out of retries is dropped
/// alone and with no error, but counted, and kept (the most recent
/// eight) for the application to log.
#[test]
#[cfg(feature = "std")]
fn unordered_end_to_end_exhaustion_is_counted_and_kept() {
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "UNORDERED_EXHAUSTION_COUNT",
        "unordered exhaustion",
        MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::Unordered,
        200,
    )
    .unwrap();
    let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
    let clock = now.clone();
    let router = Router::new_with_clock(
        RouterConfig::new([]),
        Box::new(move || clock.load(Ordering::Relaxed)),
    );
    let mut ids = Vec::new();
    for index in 0..10u8 {
        let packet = Packet::new(
            ty,
            &[ep],
            "SOURCE",
            u64::from(index) + 1,
            Arc::<[u8]>::from([index]),
        )
        .unwrap();
        ids.push(packet.packet_id());
        router
            .register_end_to_end_reliable_tx(&RouterItem::Packet(packet), None)
            .unwrap();
    }
    // One left with retries to spare stays pending.
    let spared = ids[9];
    {
        let mut state = router.state.lock();
        for (id, sent) in state.end_to_end_reliable_tx.iter_mut() {
            sent.queued = false;
            if *id != spared {
                sent.retries = runtime_reliable_max_retries();
            }
        }
    }
    now.store(runtime_reliable_retransmit_ms(), Ordering::Relaxed);
    router.process_end_to_end_reliable_timeouts().unwrap();
    assert_eq!(
        router.state.lock().end_to_end_reliable_tx.len(),
        1,
        "an Unordered one is dropped alone"
    );
    let exhausted = router.export_runtime_stats().reliable.exhausted;
    assert_eq!(
        exhausted,
        crate::diagnostics::ReliableExhaustionCounts {
            end_to_end_unordered: 9,
            ..Default::default()
        }
    );
    let taken = router.take_exhausted_reliable();
    assert_eq!(taken.len(), 8, "the most recent eight are kept");
    assert!(
        taken.iter().all(|e| e.end_to_end
            && !e.ordered
            && e.data_type == Some(ty)
            && ids[..9].contains(&e.packet_id)),
        "{taken:?}"
    );
    assert!(router.take_exhausted_reliable().is_empty());
}
/// End-to-end duplicates: a sender re-sends a reliable frame for up to its
/// retry window (4.8 s at the GS). A copy that arrives after 64 other
/// packets (the 16-entry recent-RX ring long rolled over) must not reach
/// the application again, ordered or not; the receiver still ACKs it so
/// the sender stops; a new frame from the same sender is delivered.
#[test]
fn late_reliable_duplicates_are_not_delivered_twice_but_are_acked() {
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    for (name, mode) in [
        ("LATE_DUP_ORDERED", crate::ReliableMode::Ordered),
        ("LATE_DUP_UNORDERED", crate::ReliableMode::Unordered),
    ] {
        let ty = crate::config::register_data_type_with_description(
            name,
            "late duplicate",
            MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
            &[ep],
            mode,
            200,
        )
        .unwrap();
        let delivered = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let count = delivered.clone();
        let now = Arc::new(core::sync::atomic::AtomicU64::new(10_000));
        let clock = now.clone();
        let router = Router::new_with_clock(
            RouterConfig::new([EndpointHandler::new_packet_handler(
                ep,
                move |pkt: &Packet| {
                    if pkt.data_type() == ty {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(())
                },
            )])
            .with_sender("FC")
            // The FC firmware's ring (MAX_RECENT_RX_IDS = 16).
            .with_memory_config(
                crate::config::RuntimeMemoryConfig::new(
                    crate::config::MAX_QUEUE_BUDGET,
                    16,
                    crate::config::STARTING_QUEUE_SIZE,
                    crate::config::QUEUE_GROW_STEP,
                )
                .unwrap(),
            )
            .unwrap(),
            Box::new(move || clock.load(Ordering::Relaxed)),
        );
        let acks = Arc::new(std::sync::Mutex::new(0usize));
        let seen = acks.clone();
        let side = router.add_side_packed("RADIO", move |bytes: &[u8]| -> TelemetryResult<()> {
            if crate::wire_format::unpack_packet(bytes)
                .is_ok_and(|p| p.data_type() == DataType::ReliableAck)
            {
                *seen.lock().unwrap() += 1;
            }
            Ok(())
        });
        let deploy =
            Packet::new(ty, &[ep], "GS", 1_767_225_600_000, Arc::<[u8]>::from([7u8])).unwrap();
        router.rx_from_side(&deploy, side).unwrap();
        let _ = router.process_all_queues();
        assert_eq!(delivered.load(Ordering::SeqCst), 1, "{name}");
        // 64 other reliable packets (like the repro's FLIGHT_BUZZER writes)
        // roll the recent-RX ring over many times.
        let other = crate::config::DataType::try_named("LATE_DUP_FILL").unwrap_or_else(|| {
            crate::config::register_data_type_with_description(
                "LATE_DUP_FILL",
                "telemetry",
                MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
                &[ep],
                crate::ReliableMode::Unordered,
                10,
            )
            .unwrap()
        });
        for i in 0..64u64 {
            now.fetch_add(20, Ordering::Relaxed);
            let pkt = Packet::new(
                other,
                &[ep],
                "GS",
                1_767_225_600_100 + i,
                Arc::<[u8]>::from([i as u8]),
            )
            .unwrap();
            router.rx_from_side(&pkt, side).unwrap();
            let _ = router.process_all_queues();
        }
        // The sender's re-send, 1.3 s later, inside its retry window.
        let acks_before = *acks.lock().unwrap();
        router.rx_from_side(&deploy, side).unwrap();
        let _ = router.process_all_queues();
        assert_eq!(
            delivered.load(Ordering::SeqCst),
            1,
            "{name}: the late duplicate was delivered again"
        );
        assert!(
            *acks.lock().unwrap() > acks_before,
            "{name}: the duplicate is still acknowledged"
        );
        // A new frame from the same sender is delivered.
        let next =
            Packet::new(ty, &[ep], "GS", 1_767_225_601_500, Arc::<[u8]>::from([8u8])).unwrap();
        router.rx_from_side(&next, side).unwrap();
        let _ = router.process_all_queues();
        assert_eq!(
            delivered.load(Ordering::SeqCst),
            2,
            "{name}: a new frame is delivered"
        );
    }
}

/// A newer status superseding older pending ones (the boards' Abort
/// push): completing the older sends works the same whether the type is
/// Ordered or Unordered. Ordered releases the newer send at once;
/// Unordered leaves the newer send pending and untouched. Either way the
/// completed sends are gone and never retransmitted.
#[test]
fn completing_older_sends_supersedes_them_for_ordered_and_unordered_types() {
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    for (name, mode) in [
        ("SUPERSEDE_ORDERED", crate::ReliableMode::Ordered),
        ("SUPERSEDE_UNORDERED", crate::ReliableMode::Unordered),
    ] {
        let ty = crate::config::register_data_type_with_description(
            name,
            "superseded by a newer send",
            MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
            &[ep],
            mode,
            200,
        )
        .unwrap();
        let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let clock = now.clone();
        let router = Router::new_with_clock(
            RouterConfig::new([]),
            Box::new(move || clock.load(Ordering::Relaxed)),
        );
        let item = |seq: u64| {
            RouterItem::Packet(
                Packet::new(ty, &[ep], "SOURCE", seq, Arc::<[u8]>::from([seq as u8])).unwrap(),
            )
        };
        let ordered = mode == crate::ReliableMode::Ordered;
        // Two older sends and the newer one that supersedes them.
        for seq in 1..=3u64 {
            assert_eq!(
                router
                    .register_end_to_end_reliable_tx(&item(seq), None)
                    .unwrap(),
                !ordered || seq == 1,
                "{name}: send {seq} goes out now unless it waits behind an older one"
            );
        }
        let ids: Vec<u64> = router
            .state
            .lock()
            .end_to_end_reliable_tx_order
            .iter()
            .copied()
            .collect();
        assert_eq!(ids.len(), 3, "{name}");
        let newest = ids[2];
        for &older in &ids[..2] {
            assert_eq!(router.complete_reliable(older), Ok(true), "{name}");
        }
        {
            let state = router.state.lock();
            assert_eq!(state.end_to_end_reliable_tx.len(), 1, "{name}");
            let sent = state
                .end_to_end_reliable_tx
                .get(&newest)
                .expect("newer send stays pending");
            assert!(
                !sent.waiting_for_predecessor,
                "{name}: the newer send is free to go"
            );
        }
        for &older in &ids[..2] {
            assert_eq!(router.complete_reliable(older), Ok(false), "{name}");
        }
        // Retries continue only for the newer send.
        now.store(runtime_reliable_retransmit_ms(), Ordering::Relaxed);
        let _ = router.process_end_to_end_reliable_timeouts();
        let state = router.state.lock();
        assert!(
            state.end_to_end_reliable_tx.keys().all(|id| *id == newest),
            "{name}"
        );
    }
}
#[test]
fn compact_reachability_survives_incomplete_detailed_topology() {
    crate::tests::ensure_common_test_schema();
    let router = Router::new(RouterConfig::new([]).with_sender("GB"));
    let endpoint = DataEndpoint::try_named("GROUND_STATION")
        .or_else(|| DataEndpoint::try_named("RADIO"))
        .unwrap();
    router.compact_summary_fixture(endpoint);
    let state = router.state.lock();
    let now = router.clock.now_ms();
    let advertised =
        router.advertised_discovery_endpoints_for_link_locked(&state, now, true, Some(1));
    assert!(
        advertised.contains(&endpoint),
        "compact subscriber route was lost at the bridge"
    );
    let reflected =
        router.advertised_discovery_endpoints_for_link_locked(&state, now, true, Some(0));
    assert!(
        !reflected.contains(&endpoint),
        "split horizon must still exclude ingress"
    );
    assert_eq!(
        router.advertised_discovery_timesync_sources_for_link_locked(&state, now, Some(1)),
        vec!["clock-behind-bridge".to_string()]
    );
    assert!(
        router
            .advertised_discovery_timesync_sources_for_link_locked(&state, now, Some(0))
            .is_empty()
    );
    assert!(
        !router
            .advertised_discovery_endpoints_for_link_locked(
                &state,
                now + DISCOVERY_ROUTE_TTL_MS + 1,
                true,
                Some(1)
            )
            .contains(&endpoint)
    );
    assert!(
        router
            .advertised_discovery_timesync_sources_for_link_locked(
                &state,
                now + DISCOVERY_ROUTE_TTL_MS + 1,
                Some(1)
            )
            .is_empty()
    );
}
