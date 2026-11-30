//! Fragmented fresh reports beside existing catalog prefixes.

use super::*;

#[test]
fn startup_optin_fixed_time_late_fragmented_fresh_report_keeps_all_originals() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    let now = Arc::new(AtomicU64::new(0));
    let time = now.clone();
    let memory = crate::config::RuntimeMemoryConfig::new(1024 * 1024, 128, 4096, 1.5).unwrap();
    let router = Router::new_with_clock(
        RouterConfig::new([])
            .with_sender("RF")
            .with_memory_config(memory)
            .unwrap(),
        Box::new(move || time.load(Ordering::SeqCst)),
    );
    let allowance = Arc::new(AtomicUsize::new(80));
    let credit = allowance.clone();
    let accepted = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let output = accepted.clone();
    let callback_time = now.clone();
    let options = RouterSideOptions::default().with_small_packet_transport(80);
    let side = router.add_side_packed_with_options(
        "finite-radio",
        move |raw| {
            assert!(raw.len() <= 80);
            credit
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    n.checked_sub(raw.len())
                })
                .map_err(|_| TelemetryError::Io("side tx busy"))?;
            output.lock().unwrap().push(raw.to_vec());
            // Finite accepted work consumes the public dispatch budget, so a
            // pre-policy pass services one real owner instead of draining all.
            callback_time.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        options.clone(),
    );
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    let mut expected_catalogs = Vec::new();
    for n in 0..4 {
        let catalog =
            crate::discovery::build_discovery_schema(&format!("STARTUP_LATE_CAT_{n}"), 0).unwrap();
        crate::discovery::decode_discovery_schema(&catalog).unwrap();
        assert!(catalog.data_size() > 160);
        expected_catalogs.push((catalog.packet_id(), catalog.payload().to_vec()));
        let mut owner = queued(side, RouterItem::Packet(catalog));
        owner.priority = crate::transport_priority(DataType::DiscoverySchema);
        router.state.lock().push_transmit(owner).unwrap();
    }
    for _ in 0..4 {
        allowance.store(80, Ordering::SeqCst);
        router.dispatch_tx_queue_with_timeout(1).unwrap();
        now.fetch_add(1, Ordering::SeqCst);
    }
    let first_frames = core::mem::take(&mut *accepted.lock().unwrap());
    assert_eq!(
        first_frames.len(),
        4,
        "one actual accepted prefix per pre-policy turn"
    );
    let transfers: std::collections::BTreeSet<_> = first_frames
        .iter()
        .map(|raw| {
            assert!(raw.first() == Some(&0x61));
            crate::side_transport::test_parse_chunk_frame(raw)
                .unwrap()
                .0
        })
        .collect();
    assert!(
        matches!(transfers.len(), 3 | 4),
        "baseline opens four; reserve-one candidate may open three, keeping fourth queued"
    );
    let initial_progress = format!(
        "{:?}",
        router
            .state
            .lock()
            .side_transport
            .get(&side)
            .unwrap()
            .tx_chunk_progress
    );
    let live_cursors = initial_progress.matches("Some(SideTxCursor").count();
    assert!(
        matches!(live_cursors, 3 | 4),
        "explicit startup reservation boundary: baseline four vs candidate three"
    );
    let queued_catalog_count = router
        .state
        .lock()
        .transmit_queue
        .iter()
        .filter(|q| match &q.item {
            RouterTxItem::ToSide {
                data: RouterItem::Packet(p),
                ..
            } => p.data_type() == DataType::DiscoverySchema,
            _ => false,
        })
        .count();
    assert_eq!(
        queued_catalog_count, 4,
        "reservation must retain the unstarted fourth original catalog"
    );
    assert_eq!(
        now.load(Ordering::SeqCst),
        8,
        "same fixed injection time, not after a convenient completion"
    );
    assert!(
        router.state.lock().latest_turn_credit > 0,
        "accepted canonical frames really earned the fresh turn"
    );
    let (ty, ep) = schema(
        "CAPACITY_STARTUP_LATE_FRAGMENTED_FRESH",
        crate::ReliableMode::None,
        0,
    );
    let original = Packet::new_with_nonce(
        ty,
        &[ep],
        "FC",
        now.load(Ordering::SeqCst),
        7,
        Arc::from(vec![0x55; 1024]),
    )
    .unwrap();
    assert!(
        router
            .queue_latest_egress(side, None, &RouterItem::Packet(original.clone()))
            .unwrap()
    );
    let time = now.clone();
    let receiver = Router::new_with_clock(
        RouterConfig::new([]).with_sender("GS"),
        Box::new(move || time.load(Ordering::SeqCst)),
    );
    let input = receiver.add_side_packed_with_options("finite-radio", |_| Ok(()), options);
    for frame in &first_frames {
        assert!(
            receiver
                .decode_side_transport_frame(input, frame)
                .unwrap()
                .is_none()
        );
    }
    let mut completed_catalogs = Vec::new();
    let mut original_received = false;
    let mut errors = Vec::new();
    let mut events = Vec::new();
    for _ in 0..5000 {
        allowance.store(80, Ordering::SeqCst);
        let at = now.load(Ordering::SeqCst);
        let result = router.dispatch_tx_queue_with_timeout(1);
        for frame in core::mem::take(&mut *accepted.lock().unwrap()) {
            if let Some(raw) = receiver.decode_side_transport_frame(input, &frame).unwrap() {
                let p = wire_format::unpack_packet(&raw).unwrap();
                if p.data_type() == DataType::DiscoverySchema {
                    completed_catalogs.push((p.packet_id(), p.payload().to_vec()));
                }
                if p.packet_id() == original.packet_id() {
                    assert_eq!(
                        p, original,
                        "actual independent receiver gets the exact large fresh owner"
                    );
                    assert!(!original_received, "large original completes only once");
                    assert!(
                        now.load(Ordering::SeqCst)
                            .saturating_sub(original.timestamp())
                            <= 1500,
                        "original source-forward age gate is unchanged"
                    );
                    original_received = true;
                }
            }
        }
        let st = router.state.lock();
        let large_owners = st
            .transmit_queue
            .iter()
            .filter(|q| match &q.item {
                RouterTxItem::ToSide {
                    data: RouterItem::Packet(p),
                    ..
                } => p.packet_id() == original.packet_id(),
                _ => false,
            })
            .count();
        let markers = st
            .transmit_queue
            .iter()
            .filter(|q| q.disposable & TX_LATEST_TURN != 0)
            .count();
        events.push((
            at,
            format!("{result:?}"),
            st.latest_turn_credit,
            large_owners,
            markers,
            format!(
                "{:?}",
                st.side_transport.get(&side).unwrap().tx_chunk_progress
            ),
        ));
        drop(st);
        if let Err(error) = result {
            errors.push((at, error));
            break;
        }
        if original_received && completed_catalogs.len() == expected_catalogs.len() {
            break;
        }
        now.fetch_add(1, Ordering::SeqCst);
    }
    eprintln!(
        "STARTUP_LATE_FRAGMENTED_FRESH original_id={} initial_progress={} errors={errors:?} original_received={original_received} completed_catalogs={} events={events:#?}",
        original.packet_id(),
        initial_progress,
        completed_catalogs.len()
    );
    assert!(
        errors.is_empty(),
        "an earned fragmented fresh owner must survive full catalog cursor capacity without terminal loss"
    );
    assert!(
        original_received,
        "a waiting latest marker must not pin ahead of live catalog continuations until expiry"
    );
    expected_catalogs.sort_by_key(|x| x.0);
    completed_catalogs.sort_by_key(|x| x.0);
    assert_eq!(
        completed_catalogs, expected_catalogs,
        "every exact original catalog also completes once"
    );
}
#[test]
fn partially_admitted_report_with_three_catalogs_keeps_cursor_ownership() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    let now = Arc::new(AtomicU64::new(0));
    let time = now.clone();
    let memory = crate::config::RuntimeMemoryConfig::new(1024 * 1024, 128, 4096, 1.5).unwrap();
    let router = Router::new_with_clock(
        RouterConfig::new([])
            .with_sender("RF")
            .with_memory_config(memory)
            .unwrap(),
        Box::new(move || time.load(Ordering::SeqCst)),
    );
    let allowance = Arc::new(AtomicUsize::new(80));
    let credit = allowance.clone();
    let accepted = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let output = accepted.clone();
    let callback_time = now.clone();
    let options = RouterSideOptions::default().with_small_packet_transport(80);
    let side = router.add_side_packed_with_options(
        "finite-radio",
        move |raw| {
            assert!(raw.len() <= 80);
            credit
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    n.checked_sub(raw.len())
                })
                .map_err(|_| TelemetryError::Io("side tx busy"))?;
            output.lock().unwrap().push(raw.to_vec());
            // Finite accepted work consumes the public dispatch budget, so a
            // pre-policy pass services one real owner instead of draining all.
            callback_time.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        options.clone(),
    );
    router.clear_tx_queue();
    assert_eq!(router.state.lock().latest_side(), None);
    let mut expected_catalogs = Vec::new();
    for n in 0..3 {
        let catalog =
            crate::discovery::build_discovery_schema(&format!("PARTIAL_CAT_{n}"), 0).unwrap();
        crate::discovery::decode_discovery_schema(&catalog).unwrap();
        assert!(catalog.data_size() > 160);
        expected_catalogs.push((catalog.packet_id(), catalog.payload().to_vec()));
        let mut owner = queued(side, RouterItem::Packet(catalog));
        owner.priority = crate::transport_priority(DataType::DiscoverySchema);
        router.state.lock().push_transmit(owner).unwrap();
    }
    for _ in 0..3 {
        allowance.store(80, Ordering::SeqCst);
        router.dispatch_tx_queue_with_timeout(1).unwrap();
        now.fetch_add(1, Ordering::SeqCst);
    }
    let first_frames = core::mem::take(&mut *accepted.lock().unwrap());
    assert_eq!(
        first_frames.len(),
        3,
        "one actual accepted prefix per pre-policy turn"
    );
    let transfers: std::collections::BTreeSet<_> = first_frames
        .iter()
        .map(|raw| {
            assert!(raw.first() == Some(&0x61));
            crate::side_transport::test_parse_chunk_frame(raw)
                .unwrap()
                .0
        })
        .collect();
    assert_eq!(
        transfers.len(),
        3,
        "three different original catalog transfers actually started"
    );
    let initial_progress = format!(
        "{:?}",
        router
            .state
            .lock()
            .side_transport
            .get(&side)
            .unwrap()
            .tx_chunk_progress
    );
    assert_eq!(
        initial_progress.matches("Some(SideTxCursor").count(),
        3,
        "the negative precondition is three real live cursors, never fabricated state"
    );
    router.set_latest_value_side(Some(side)).unwrap();
    assert_eq!(
        router.state.lock().latest_turn_credit,
        0,
        "policy enable does not invent credit"
    );
    let (ty, ep) = schema("CAPACITY_PARTIAL_THREE_FRESH", crate::ReliableMode::None, 0);
    let original = Packet::new_with_nonce(
        ty,
        &[ep],
        "FC",
        now.load(Ordering::SeqCst),
        7,
        Arc::from(vec![0x55; 1024]),
    )
    .unwrap();
    assert!(
        router
            .queue_latest_egress(side, None, &RouterItem::Packet(original.clone()))
            .unwrap()
    );
    let time = now.clone();
    let receiver = Router::new_with_clock(
        RouterConfig::new([]).with_sender("GS"),
        Box::new(move || time.load(Ordering::SeqCst)),
    );
    let input = receiver.add_side_packed_with_options("finite-radio", |_| Ok(()), options);
    for frame in &first_frames {
        assert!(
            receiver
                .decode_side_transport_frame(input, frame)
                .unwrap()
                .is_none()
        );
    }
    let mut fresh_started = false;
    let mut saw_full_cursor_capacity = false;
    let mut completed_catalogs = Vec::new();
    let mut original_received = false;
    let mut errors = Vec::new();
    let mut events = Vec::new();
    for _ in 0..5000 {
        allowance.store(80, Ordering::SeqCst);
        let at = now.load(Ordering::SeqCst);
        let result = router.dispatch_tx_queue_with_timeout(1);
        for frame in core::mem::take(&mut *accepted.lock().unwrap()) {
            if frame.first() == Some(&0x61) {
                let transfer = crate::side_transport::test_parse_chunk_frame(&frame)
                    .unwrap()
                    .0;
                if transfers.contains(&transfer) {
                    assert!(
                        !fresh_started || original_received,
                        "an admitted fragmented fresh owner must finish before canonical turns resume, even with all four cursors live"
                    );
                } else {
                    fresh_started = true;
                    let progress = format!(
                        "{:?}",
                        router
                            .state
                            .lock()
                            .side_transport
                            .get(&side)
                            .unwrap()
                            .tx_chunk_progress
                    );
                    saw_full_cursor_capacity |= progress.matches("Some(SideTxCursor").count() == 4;
                }
            }
            if let Some(raw) = receiver.decode_side_transport_frame(input, &frame).unwrap() {
                let p = wire_format::unpack_packet(&raw).unwrap();
                if p.data_type() == DataType::DiscoverySchema {
                    completed_catalogs.push((p.packet_id(), p.payload().to_vec()));
                }
                if p.packet_id() == original.packet_id() {
                    assert_eq!(
                        p, original,
                        "actual independent receiver gets the exact large fresh owner"
                    );
                    assert!(!original_received, "large original completes only once");
                    assert!(
                        now.load(Ordering::SeqCst)
                            .saturating_sub(original.timestamp())
                            <= 1500,
                        "original source-forward age gate is unchanged"
                    );
                    original_received = true;
                }
            }
        }
        let st = router.state.lock();
        let large_owners = st
            .transmit_queue
            .iter()
            .filter(|q| match &q.item {
                RouterTxItem::ToSide {
                    data: RouterItem::Packet(p),
                    ..
                } => p.packet_id() == original.packet_id(),
                _ => false,
            })
            .count();
        let markers = st
            .transmit_queue
            .iter()
            .filter(|q| q.disposable & TX_LATEST_TURN != 0)
            .count();
        events.push((
            at,
            format!("{result:?}"),
            st.latest_turn_credit,
            large_owners,
            markers,
            format!(
                "{:?}",
                st.side_transport.get(&side).unwrap().tx_chunk_progress
            ),
        ));
        drop(st);
        if let Err(error) = result {
            errors.push((at, error));
            break;
        }
        if original_received && completed_catalogs.len() == expected_catalogs.len() {
            break;
        }
        now.fetch_add(1, Ordering::SeqCst);
    }
    eprintln!(
        "LATE_FRAGMENTED_FRESH original_id={} initial_progress={} errors={errors:?} original_received={original_received} completed_catalogs={} events={events:#?}",
        original.packet_id(),
        initial_progress,
        completed_catalogs.len()
    );
    assert!(
        errors.is_empty(),
        "an earned fragmented fresh owner must survive full catalog cursor capacity without terminal loss"
    );
    assert!(
        original_received,
        "a waiting latest marker must not pin ahead of live catalog continuations until expiry"
    );
    assert!(
        fresh_started && saw_full_cursor_capacity,
        "actual partial fresh report shares four live slots with three catalogs"
    );
    expected_catalogs.sort_by_key(|x| x.0);
    completed_catalogs.sort_by_key(|x| x.0);
    assert_eq!(
        completed_catalogs, expected_catalogs,
        "every exact original catalog also completes once"
    );
}
