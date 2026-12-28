//! Large and concurrent reports under fresh-sample pressure.

use super::*;

#[test]
fn partially_admitted_large_report_finishes_before_canonical_turns_resume() {
    use std::sync::{
        Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    };
    let now = Arc::new(AtomicU64::new(0));
    let time = now.clone();
    let router = Router::new_with_clock(
        RouterConfig::new([]).with_sender("N0"),
        Box::new(move || time.load(Ordering::SeqCst)),
    );
    let allowance = Arc::new(AtomicUsize::new(1));
    let credit = allowance.clone();
    let output = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let frames = output.clone();
    let opts = RouterSideOptions::default().with_small_packet_transport(80);
    let side = router.add_side_packed_with_options(
        "radio",
        move |raw| {
            credit
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .map_err(|_| TelemetryError::Io("side tx busy"))?;
            frames.lock().unwrap().push(raw.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    let schema_packet =
        wire_format::unpack_packet(include_bytes!("../../../tests/bootstrap-catalog-a.bin"))
            .unwrap();
    let (ty, ep) = schema("LATEST_LARGE_MARKED_OWNER", crate::ReliableMode::None, 0);
    let original =
        Packet::new_with_nonce(ty, &[ep], "N1", 0, 7, Arc::from(vec![0x55; 1024])).unwrap();
    router
        .emit_internal_tx(
            RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: RouterItem::Packet(schema_packet),
            },
            true,
            true,
        )
        .unwrap();
    router
        .queue_latest_egress(side, None, &RouterItem::Packet(original.clone()))
        .unwrap();
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    let receiver_time = now.clone();
    let receiver = Router::new_with_clock(
        RouterConfig::new([]).with_sender("N5"),
        Box::new(move || receiver_time.load(Ordering::SeqCst)),
    );
    let input = receiver.add_side_packed_with_options("radio", |_| Ok(()), opts);
    let mut original_received = false;
    let mut saw_partial_marker = false;
    let mut schema_frames_during_large = 0;
    let mut catalog_frames_before_large = 0;
    let mut schema_transfer = None;
    for ms in 1..=64 {
        now.store(ms, Ordering::SeqCst);
        allowance.store(1, Ordering::SeqCst);
        router
            .queue_latest_egress(side, None, &packet(ty, &[ep], "N1", ms, 16))
            .unwrap();
        router.dispatch_tx_queue_with_timeout(0).unwrap();
        {
            let st = router.state.lock();
            let marked = st
                .transmit_queue
                .iter()
                .filter(|q| q.disposable & TX_LATEST_TURN != 0)
                .count();
            assert!(marked <= 1, "a fresh grant has exactly one immutable owner");
            saw_partial_marker |= marked == 1;
        }
        for raw in core::mem::take(&mut *output.lock().unwrap()) {
            // The captured catalog's transfer, learned from its first chunk.
            if let Some((transfer, 0, _, prefix)) =
                crate::side_transport::test_parse_chunk_frame(&raw)
                && wire_format::peek_frame_info_inner(prefix)
                    .is_ok_and(|info| info.envelope.ty == DataType::DiscoverySchema)
            {
                schema_transfer = Some(transfer);
            }
            let schema_chunk = crate::side_transport::test_parse_chunk_frame(&raw)
                .is_some_and(|chunk| Some(chunk.0) == schema_transfer);
            if schema_chunk && !original_received {
                if saw_partial_marker && ms > 1 {
                    schema_frames_during_large += 1;
                } else {
                    catalog_frames_before_large += 1;
                }
            }
            if let Some(raw) = receiver.decode_side_transport_frame(input, &raw).unwrap() {
                let packet = wire_format::unpack_packet(&raw).unwrap();
                if packet.packet_id() == original.packet_id() {
                    assert_eq!(packet, original);
                    original_received = true;
                }
            }
        }
        if original_received {
            break;
        }
    }
    assert!(catalog_frames_before_large > 0);
    assert!(
        saw_partial_marker && original_received,
        "the actual partial SDT owner must finish"
    );
    assert_eq!(
        schema_frames_during_large, 0,
        "canonical service must not steal an already-started report's remaining fragments"
    );
}

#[test]
fn queued_dispatch_snapshot_cannot_pick_up_a_later_policy_generation() {
    let router = Router::new_with_clock(RouterConfig::new([]).with_sender("N0"), Box::new(|| 0));
    let allowance = Arc::new(std::sync::atomic::AtomicUsize::new(1));
    let credit = allowance.clone();
    let side = router.add_side_packed("radio", move |_| {
        credit
            .try_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |n| n.checked_sub(1),
            )
            .map_err(|_| TelemetryError::Io("side tx busy"))?;
        Ok(())
    });
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    let original =
        wire_format::unpack_packet(include_bytes!("../../../tests/bootstrap-catalog-a.bin"))
            .unwrap();
    let work = {
        let mut st = router.state.lock();
        st.sides[side].as_mut().unwrap().opts =
            RouterSideOptions::default().with_small_packet_transport(80);
        st.push_transmit(queued(side, RouterItem::Packet(original.clone())))
            .unwrap();
        Router::pop_transmit_queue_locked(&mut st, 0, false).unwrap()
    };
    let old = work.service;
    router.set_latest_value_side(None).unwrap();
    router.set_latest_value_side(Some(side)).unwrap();
    assert_ne!(router.state.lock().latest_service_seq, old.token);
    router.dispatch_queued_item(work).unwrap();
    let st = router.state.lock();
    assert_eq!(st.latest_turn_credit, 0);
    assert_eq!(st.latest_turn_phase, 0);
    assert!(
        st.transmit_queue
            .iter()
            .all(|q| q.disposable & (TX_CANONICAL_TURN | TX_LATEST_TURN) == 0)
    );
    assert!(
        st.transmit_queue.iter().any(|q| matches!(&q.item,
        RouterTxItem::ToSide { data: RouterItem::Packet(packet), .. } if packet == &original)),
        "generation invalidation retains the original partially accepted owner"
    );
}
#[test]
fn egress_transition_and_service_sequence_exhaustion_fail_closed_without_owner_loss() {
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let old = {
        let mut st = router.state.lock();
        st.latest_service_seq = 10;
        st.latest_turn_phase = 3;
        st.latest_turn_credit = 80;
        EgressService {
            token: 10,
            side: 1,
            kind: 1,
        }
    };
    router.set_side_egress_enabled(side, false).unwrap();
    router.set_side_egress_enabled(side, true).unwrap();
    let context = DispatchContext {
        admitted: true,
        completion_flags: TX_CANONICAL_OWED,
        latest_service: old,
        ..Default::default()
    };
    assert_eq!(router.current_egress_requeue(&context), (0, false));
    router.finish_dispatch_turn(false, &context);
    assert_eq!(router.state.lock().latest_turn_credit, 0);
    assert_eq!(router.state.lock().latest_turn_phase, 0);
    let original =
        wire_format::unpack_packet(include_bytes!("../../../tests/bootstrap-catalog-a.bin"))
            .unwrap();
    {
        let mut st = router.state.lock();
        st.sides[side].as_mut().unwrap().opts =
            RouterSideOptions::default().with_small_packet_transport(80);
        st.push_transmit(queued(side, RouterItem::Packet(original.clone())))
            .unwrap();
        st.latest_service_seq = u32::MAX;
    }
    assert!(router.set_latest_value_side(Some(side)).is_err());
    let mut st = router.state.lock();
    let work = Router::pop_transmit_queue_locked(&mut st, 0, false).unwrap();
    assert_eq!(
        st.latest_side(),
        None,
        "exhaustion disables only the optional policy"
    );
    assert_eq!(work.service.side, 0);
    let RouterTxItem::ToSide {
        data: RouterItem::Packet(packet),
        ..
    } = work.queued.item
    else {
        panic!()
    };
    assert_eq!(
        packet, original,
        "fallback work retains the exact original owner"
    );
}

#[test]
fn five_concurrent_catalogs_retain_all_owners_under_fresh_report_pressure() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    let now = Arc::new(AtomicU64::new(0));
    let time = now.clone();
    let memory = crate::config::RuntimeMemoryConfig::new(1024 * 1024, 128, 4096, 1.5).unwrap();
    let router = Router::new_with_clock(
        RouterConfig::new([])
            .with_sender("N5")
            .with_memory_config(memory)
            .unwrap(),
        Box::new(move || time.load(Ordering::SeqCst)),
    );
    let allowance = Arc::new(AtomicUsize::new(80));
    let credit = allowance.clone();
    let accepted = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let output = accepted.clone();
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
            Ok(())
        },
        options.clone(),
    );
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    let flows: Vec<_> = (0..8)
        .map(|n| {
            schema(
                &format!("CATALOG_CAPACITY_REPORT_{n}"),
                crate::ReliableMode::None,
                0,
            )
        })
        .collect();
    let mut expected = Vec::new();
    for n in 0..5 {
        let catalog = crate::discovery::build_discovery_schema(&format!("CAT_{n}"), 0).unwrap();
        crate::discovery::decode_discovery_schema(&catalog).unwrap();
        assert!(catalog.data_size() > 80);
        expected.push((catalog.packet_id(), catalog.payload().to_vec()));
        let mut owner = queued(side, RouterItem::Packet(catalog));
        owner.priority = crate::transport_priority(DataType::DiscoverySchema);
        router.state.lock().push_transmit(owner).unwrap();
    }
    let time = now.clone();
    let receiver = Router::new_with_clock(
        RouterConfig::new([]).with_sender("N0"),
        Box::new(move || time.load(Ordering::SeqCst)),
    );
    let input = receiver.add_side_packed_with_options("finite-radio", |_| Ok(()), options);
    let mut completed = Vec::new();
    let mut terminal = None;
    let mut events = Vec::new();
    for ms in 0..=5000 {
        now.store(ms, Ordering::SeqCst);
        allowance.store(80, Ordering::SeqCst);
        for &(ty, ep) in &flows {
            assert!(
                router
                    .queue_latest_egress(side, None, &packet(ty, &[ep], "N1", ms, 16))
                    .unwrap()
            );
        }
        let result = router.dispatch_tx_queue_with_timeout(0);
        for frame in core::mem::take(&mut *accepted.lock().unwrap()) {
            if let Some(raw) = receiver.decode_side_transport_frame(input, &frame).unwrap() {
                let p = wire_format::unpack_packet(&raw).unwrap();
                if p.data_type() == DataType::DiscoverySchema {
                    crate::discovery::decode_discovery_schema(&p).unwrap();
                    completed.push((p.packet_id(), p.payload().to_vec()));
                }
            }
        }
        let st = router.state.lock();
        let queued_catalog_ids: Vec<_> = st
            .transmit_queue
            .iter()
            .filter_map(|q| match &q.item {
                RouterTxItem::ToSide {
                    data: RouterItem::Packet(p),
                    ..
                } if p.data_type() == DataType::DiscoverySchema => Some(p.packet_id()),
                _ => None,
            })
            .collect();
        events.push((
            ms,
            format!("{result:?}"),
            queued_catalog_ids,
            format!(
                "{:?}",
                st.side_transport.get(&side).unwrap().tx_chunk_progress
            ),
        ));
        drop(st);
        if let Err(error) = result {
            terminal = Some(error);
            break;
        }
        if completed.len() == expected.len() {
            break;
        }
    }
    eprintln!(
        "FIVE_CATALOG_CAPACITY expected_ids={:?} completed_ids={:?} terminal={terminal:?} events={events:#?}",
        expected.iter().map(|x| x.0).collect::<Vec<_>>(),
        completed.iter().map(|x| x.0).collect::<Vec<_>>()
    );
    assert!(
        terminal.is_none(),
        "a legal fifth canonical catalog must retain its owner and service prior cursors, not return a terminal saturation error"
    );
    expected.sort_by_key(|x| x.0);
    completed.sort_by_key(|x| x.0);
    assert_eq!(
        completed, expected,
        "all original catalog IDs and exact payloads complete once before expiry; no owner is silently lost"
    );
}
#[test]
fn late_fragmented_fresh_report_survives_four_existing_catalog_prefixes() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    let now = Arc::new(AtomicU64::new(0));
    let time = now.clone();
    let memory = crate::config::RuntimeMemoryConfig::new(1024 * 1024, 128, 4096, 1.5).unwrap();
    let router = Router::new_with_clock(
        RouterConfig::new([])
            .with_sender("N5")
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
    for n in 0..4 {
        let catalog =
            crate::discovery::build_discovery_schema(&format!("LATE_CAT_{n}"), 0).unwrap();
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
    assert_eq!(
        transfers.len(),
        4,
        "four different original catalog transfers actually started"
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
        4,
        "the negative precondition is four real live cursors, never fabricated state"
    );
    router.set_latest_value_side(Some(side)).unwrap();
    assert_eq!(
        router.state.lock().latest_turn_credit,
        0,
        "policy enable does not invent credit"
    );
    let (ty, ep) = schema(
        "CAPACITY_LATE_FRAGMENTED_FRESH",
        crate::ReliableMode::None,
        0,
    );
    let original = Packet::new_with_nonce(
        ty,
        &[ep],
        "N1",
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
        RouterConfig::new([]).with_sender("N0"),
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
    expected_catalogs.sort_by_key(|x| x.0);
    completed_catalogs.sort_by_key(|x| x.0);
    assert_eq!(
        completed_catalogs, expected_catalogs,
        "every exact original catalog also completes once"
    );
}
