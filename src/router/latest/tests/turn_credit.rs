//! Service turns, earned-byte credit and encoding deferral.

use super::*;

#[test]
fn setting_and_retry_hint_are_independent_and_remove_clears_policy() {
    let (router, side) = setup();
    router.state.lock().tx_policy_flags |= 1;
    router.set_latest_value_side(Some(side)).unwrap();
    assert_eq!(router.state.lock().tx_policy_flags & 1, 1);
    {
        let mut st = router.state.lock();
        st.tx_policy_flags &= !1;
        st.refresh_retry_hint();
        assert_eq!(st.latest_side(), Some(side));
    }
    assert!(router.set_latest_value_side(Some(127)).is_err());
    let packet_side = router.add_side_packet("callback", |_| Ok(()));
    assert!(router.set_latest_value_side(Some(packet_side)).is_err());
    router.remove_side(side).unwrap();
    assert_eq!(router.state.lock().latest_side(), None);
    router.set_latest_value_side(None).unwrap();
}
#[test]
fn direct_routing_defers_radio_encoding_but_preserves_sd_every_sample() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (ty, ep) = schema("LATEST_FANOUT", crate::ReliableMode::None, 0);
    let (_, remote_ep) = schema("LATEST_REMOTE", crate::ReliableMode::None, 0);
    let sd_count = Arc::new(AtomicUsize::new(0));
    let sd = sd_count.clone();
    let handler = EndpointHandler::new_packet_handler(ep, move |p| {
        if p.data_type() == ty {
            sd.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    let router = Router::new_with_clock(
        RouterConfig::new([handler]).with_sender("N0"),
        Box::new(|| 0),
    );
    let radio_count = Arc::new(AtomicUsize::new(0));
    let radio = radio_count.clone();
    let side = router.add_side_packed("radio", move |raw| {
        if wire_format::peek_frame_info(raw).is_ok_and(|f| f.envelope.ty == ty) {
            radio.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    for tick in 1..=10 {
        router
            .tx_item(RouterTxItem::Broadcast(packet(
                ty,
                &[ep, remote_ep],
                "N0",
                tick,
                1,
            )))
            .unwrap();
    }
    assert_eq!(
        radio_count.load(Ordering::SeqCst),
        0,
        "nothing encoded for radio before dispatch"
    );
    assert_eq!(
        sd_count.load(Ordering::SeqCst),
        10,
        "local SD/acquisition fanout keeps every value"
    );
    assert_eq!(ticks(&router.state.lock()), [10]);
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    assert_eq!(radio_count.load(Ordering::SeqCst), 1);
}
fn first_canonical_chunk_for_turn_test() -> Vec<u8> {
    let packet =
        wire_format::unpack_packet(include_bytes!("../../../tests/bootstrap-catalog-a.bin"))
            .unwrap();
    let mut first = None;
    let mut next = 0;
    let result = crate::side_transport::send_packet_chunks(&packet, 80, b"N0", &mut next, |raw| {
        if first.is_some() {
            return Err(TelemetryError::Io("side tx busy"));
        }
        first = Some(raw.to_vec());
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(next, 1);
    first.unwrap()
}
#[test]
fn earned_bytes_require_the_exact_successful_dispatch_reservation() {
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    {
        let mut st = router.state.lock();
        st.sides[side].as_mut().unwrap().opts.max_frame_bytes = 80;
        st.latest_service_seq = 7;
        st.latest_turn_phase = 3;
    }
    let tag = EgressService {
        token: 7,
        side: 1,
        kind: 1,
    };
    let good = RouterTxHandlerFn::Packed(Arc::new(|_| Ok(())));
    let busy = RouterTxHandlerFn::Packed(Arc::new(|_| Err(TelemetryError::Io("side tx busy"))));
    let raw = first_canonical_chunk_for_turn_test();
    assert!(
        router
            .packed_handler_call(side, &busy, &raw, 254, tag)
            .is_err()
    );
    assert_eq!(router.state.lock().latest_turn_credit, 0);
    router
        .packed_handler_call(side, &good, &raw, 255, EgressService::default())
        .unwrap();
    assert_eq!(
        router.state.lock().latest_turn_credit,
        0,
        "control bypass earns no catalog credit"
    );
    router
        .packed_handler_call(side, &good, &raw, 254, EgressService { token: 6, ..tag })
        .unwrap();
    assert_eq!(
        router.state.lock().latest_turn_credit,
        0,
        "stale dispatch cannot earn"
    );
    router
        .packed_handler_call(side, &good, &raw, 254, tag)
        .unwrap();
    assert_eq!(router.state.lock().latest_turn_credit, raw.len() as i32);
    {
        let mut st = router.state.lock();
        st.latest_turn_phase = 4;
    }
    router
        .packed_handler_call(side, &good, &raw, 0, EgressService { kind: 2, ..tag })
        .unwrap();
    assert_eq!(
        router.state.lock().latest_turn_credit,
        -(raw.len() as i32),
        "actual bytes spend once and retain bounded debt"
    );
    // Queue completion itself cannot earn/spend a second time.
    let context = DispatchContext {
        admitted: true,
        completion_flags: TX_LATEST_TURN,
        latest_service: EgressService { kind: 2, ..tag },
        ..Default::default()
    };
    router.finish_dispatch_turn(false, &context);
    assert_eq!(router.state.lock().latest_turn_credit, -(raw.len() as i32));
    {
        let mut st = router.state.lock();
        st.latest_turn_phase = 3;
        st.latest_turn_credit = i32::MAX - 1;
        st.sides[side].as_mut().unwrap().opts.max_frame_bytes = usize::MAX;
    }
    router
        .packed_handler_call(side, &good, &raw, 254, tag)
        .unwrap();
    assert_eq!(
        router.state.lock().latest_turn_credit,
        i32::MAX,
        "MTU*burst and earned bytes saturate without overflow"
    );
}

#[test]
fn nested_control_and_rebinding_cannot_consume_the_outer_credit() {
    let router = Arc::new(Router::new_with_clock(
        RouterConfig::new([]).with_sender("N0"),
        Box::new(|| 0),
    ));
    let side = router.add_side_packed("radio", |_| Ok(()));
    router.set_latest_value_side(Some(side)).unwrap();
    {
        let mut st = router.state.lock();
        st.latest_service_seq = 10;
        st.latest_turn_phase = 3;
        st.sides[side].as_mut().unwrap().opts.max_frame_bytes = 80;
    }
    let weak = Arc::downgrade(&router);
    let nested = RouterTxHandlerFn::Packed(Arc::new(move |raw| {
        let router = weak.upgrade().unwrap();
        let control = RouterTxHandlerFn::Packed(Arc::new(|_| Ok(())));
        router.packed_handler_call(side, &control, raw, 255, EgressService::default())?;
        assert_eq!(router.state.lock().latest_turn_credit, 0);
        assert_eq!(router.state.lock().latest_turn_phase, 3);
        Ok(())
    }));
    let raw = first_canonical_chunk_for_turn_test();
    let tag = EgressService {
        token: 10,
        side: 1,
        kind: 1,
    };
    router
        .packed_handler_call(side, &nested, &raw, 254, tag)
        .unwrap();
    assert_eq!(router.state.lock().latest_turn_credit, raw.len() as i32);
    router.state.lock().latest_turn_credit = 0;
    let weak = Arc::downgrade(&router);
    let rebind = RouterTxHandlerFn::Packed(Arc::new(move |_| {
        let router = weak.upgrade().unwrap();
        router.set_latest_value_side(None)?;
        router.set_latest_value_side(Some(side))?;
        Ok(())
    }));
    router
        .packed_handler_call(side, &rebind, &raw, 254, tag)
        .unwrap();
    assert_eq!(router.state.lock().latest_turn_credit, 0);
    let old = DispatchContext {
        admitted: true,
        completion_flags: TX_CANONICAL_OWED,
        latest_service: tag,
        ..Default::default()
    };
    router.finish_dispatch_turn(false, &old);
    assert_eq!(
        router.state.lock().latest_turn_phase,
        0,
        "old callback cannot advance a new side-policy generation"
    );
}

#[test]
fn large_side_ids_never_alias_an_encoded_latest_service_side() {
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let mut last = side;
    for n in 1..=256 {
        last = router.add_side_packed(format!("other-{n}"), |_| Ok(()));
    }
    assert!(last > 255);
    router.clear_tx_queue();
    assert!(router.set_latest_value_side(Some(last)).is_err());
    let (ty, ep) = schema("LATEST_LARGE_SIDE", crate::ReliableMode::None, 0);
    let mut owner = queued(last, packet(ty, &[ep], "N1", 0, 1));
    owner.disposable = TX_HISTORY_OWNED | TX_LATEST_TURN;
    let mut st = router.state.lock();
    st.latest_turn_phase = 4;
    assert_eq!(st.latest_dispatch_tag(&owner), 0);
    st.push_transmit(owner).unwrap();
    assert_eq!(
        st.transmit_queue.get(0).unwrap().disposable & TX_LATEST_TURN,
        0,
        "changing an owner destination cannot carry its old-side turn marker"
    );
    assert_eq!(st.latest_side(), Some(side));
}

#[test]
fn turn_flag_space_and_deferred_owner_are_stable_without_payload_or_queue_growth() {
    assert_eq!(
        TX_DISPOSABLE
            | TX_LATEST_PENDING
            | TX_HISTORY_OWNED
            | TX_E2E_CHILD
            | TX_E2E_RETRY
            | TX_CANONICAL_OWED
            | TX_CANONICAL_SERVED
            | TX_LATEST_TURN,
        u8::MAX
    );
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let original =
        wire_format::unpack_packet(include_bytes!("../../../tests/bootstrap-catalog-a.bin"))
            .unwrap();
    let mut st = router.state.lock();
    st.sides[side].as_mut().unwrap().opts =
        RouterSideOptions::default().with_small_packet_transport(80);
    let mut owner = queued(side, RouterItem::Packet(original.clone()));
    owner.disposable = TX_HISTORY_OWNED | TX_CANONICAL_OWED;
    owner.retry_after_ms = 123;
    owner.deferred_since_ms = 0;
    st.push_transmit(owner.clone()).unwrap();
    let before = st.transmit_queue.bytes_used();
    assert!(Router::pop_transmit_queue_locked(&mut st, 122, false).is_none());
    assert_eq!(st.latest_turn_phase, 1);
    assert_eq!(st.transmit_queue.bytes_used(), before);
    assert_eq!(st.transmit_queue.get(0).unwrap().retry_after_ms, 123);
    assert_eq!(st.transmit_queue.get(0).unwrap().deferred_since_ms, 0);
    let work = Router::pop_transmit_queue_locked(&mut st, 123, false).unwrap();
    assert_eq!(
        work.queued.disposable & TX_CANONICAL_OWED,
        TX_CANONICAL_OWED
    );
    assert_eq!(work.service.side, 1);
    assert!(work.service.token != 0);
    assert_eq!(st.latest_turn_phase, 3);
    assert_eq!(
        st.latest_turn_selection(true, 0),
        Some(usize::MAX),
        "nested pop cannot steal an in-flight owner"
    );
    let RouterTxItem::ToSide {
        data: RouterItem::Packet(packet),
        ..
    } = work.queued.item
    else {
        panic!()
    };
    assert_eq!(packet, original);
}
#[test]
#[cfg(feature = "compact-packet-store")]
fn compact_turn_metadata_scans_never_pin_or_duplicate_the_catalog_payload() {
    let original =
        wire_format::unpack_packet(include_bytes!("../../../tests/bootstrap-catalog-a.bin"))
            .unwrap();
    let store = crate::packet_store::PacketStore::new(8192, 8, usize::MAX).unwrap();
    let payload = crate::config::StandardSmallPayload::Managed(
        crate::packet_store::ParkedPayload::new(store.store(original.payload()).unwrap()),
    );
    let mut catalog = Packet::new_with_owned_wire_contract(
        original.data_type(),
        Arc::from(original.endpoints()),
        Arc::from(original.sender()),
        original.timestamp(),
        original.nonce(),
        payload,
        None,
        None,
    )
    .unwrap();
    catalog.park_for_queue().unwrap();
    assert_eq!(store.stats().pinned_bytes, 0);
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let mut st = router.state.lock();
    st.sides[side].as_mut().unwrap().opts =
        RouterSideOptions::default().with_small_packet_transport(80);
    let mut owner = queued(side, RouterItem::Packet(catalog));
    owner.disposable = TX_HISTORY_OWNED | TX_CANONICAL_OWED;
    owner.retry_after_ms = 1;
    st.push_transmit(owner).unwrap();
    let before = st.transmit_queue.bytes_used();
    let live_bytes = store.stats().live_bytes;
    for _ in 0..1000 {
        assert!(st.canonical_catalog_owner(st.transmit_queue.get(0).unwrap()));
        assert_eq!(st.latest_blocked_side(0), None);
        assert_eq!(st.latest_turn_selection(true, 0), Some(0));
        assert_eq!(
            store.stats().pinned_bytes,
            0,
            "metadata scanning must not hash/read the retained3.7KB payload"
        );
    }
    let clone = st.transmit_queue.get(0).unwrap().clone();
    st.retain_transmit(|_| false);
    st.push_transmit(clone).unwrap();
    assert_eq!(st.transmit_queue.bytes_used(), before);
    assert_eq!(store.stats().live_bytes, live_bytes);
    assert_eq!(store.stats().live_handles, 1);
    assert_eq!(store.stats().pinned_bytes, 0);
    assert_eq!(
        st.transmit_queue.get(0).unwrap().disposable & TX_CANONICAL_OWED,
        TX_CANONICAL_OWED
    );
}

#[test]
fn actual_hop_reliable_and_force_all_schema_paths_preserve_their_encoding_and_ack_owner() {
    use std::sync::Mutex;
    for force_all in [false, true] {
        for hop in [false, true] {
            let mut config = RouterConfig::new([])
                .with_sender("N0")
                .with_reliable_enabled(true);
            if force_all {
                config = config.with_e2e_encryption(RouterE2eEncryptionMode::ForceAll);
            }
            let tx = Router::new_with_clock(config, Box::new(|| 0));
            let frames = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            let output = frames.clone();
            let mut opts = RouterSideOptions::default().with_small_packet_transport(80);
            opts.reliable_enabled = hop;
            let side = tx.add_side_packed_with_options(
                "radio",
                move |raw| {
                    output.lock().unwrap().push(raw.to_vec());
                    Ok(())
                },
                opts.clone(),
            );
            tx.clear_tx_queue();
            tx.set_latest_value_side(Some(side)).unwrap();
            let catalog = wire_format::unpack_packet(include_bytes!(
                "../../../tests/bootstrap-catalog-a.bin"
            ))
            .unwrap();
            let owner = queued(side, RouterItem::Packet(catalog.clone()));
            assert_eq!(tx.state.lock().canonical_catalog_owner(&owner), !hop);
            // This direct encoder-path proof holds its caller-owned Packet;
            // the separate SchemaRequest service regression proves queue ownership.
            for _ in 0..100 {
                match tx.send_reliable_to_side(side, RouterItem::Packet(catalog.clone()), false) {
                    Ok(()) => break,
                    Err(TelemetryError::Io("side tx busy")) if !hop => {}
                    other => panic!("unexpected schema path result: {other:?}"),
                }
            }
            let rx =
                Router::new_with_clock(RouterConfig::new([]).with_sender("N5"), Box::new(|| 0));
            let input = rx.add_side_packed_with_options("radio", |_| Ok(()), opts);
            let mut complete = Vec::new();
            for raw in frames.lock().unwrap().iter() {
                if let Some(raw) = rx.decode_side_transport_frame(input, raw).unwrap() {
                    complete.push(raw);
                }
            }
            assert_eq!(complete.len(), 1);
            let info = wire_format::peek_routing_frame_info(complete[0].as_ref()).unwrap();
            assert_eq!(
                wire_format::unpack_packet(complete[0].as_ref()).unwrap(),
                catalog
            );
            if hop {
                let seq = info.reliable.unwrap().seq;
                assert_ne!(seq, 0);
                assert_eq!(
                    tx.state
                        .lock()
                        .reliable_tx
                        .get(&(side, DataType::DiscoverySchema.as_u32()))
                        .unwrap()
                        .sent
                        .len(),
                    1
                );
                tx.rx_packed_from_side(
                    &wire_format::pack_reliable_ack(
                        "N5",
                        DataType::DiscoverySchema,
                        0,
                        seq.wrapping_sub(1),
                    ),
                    side,
                )
                .unwrap();
                assert_eq!(
                    tx.state
                        .lock()
                        .reliable_tx
                        .get(&(side, DataType::DiscoverySchema.as_u32()))
                        .unwrap()
                        .sent
                        .len(),
                    1
                );
                tx.rx_packed_from_side(
                    &wire_format::pack_reliable_ack("N5", DataType::DiscoverySchema, 0, seq),
                    side,
                )
                .unwrap();
                assert!(
                    tx.state
                        .lock()
                        .reliable_tx
                        .get(&(side, DataType::DiscoverySchema.as_u32()))
                        .unwrap()
                        .sent
                        .is_empty()
                );
            } else {
                assert_eq!(
                    complete[0].as_ref(),
                    &include_bytes!("../../../tests/bootstrap-catalog-a.bin")[..]
                );
                assert!(info.reliable.is_some_and(|h| h.flags
                    == wire_format::RELIABLE_FLAG_UNSEQUENCED
                    && h.seq == 0));
                assert!(
                    tx.state
                        .lock()
                        .reliable_tx
                        .values()
                        .all(|state| state.sent.is_empty())
                );
            }
        }
    }
}
