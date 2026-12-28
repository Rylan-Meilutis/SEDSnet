//! Cursor provenance, scoped packet ids and control/latest capacity sharing.

use super::*;

#[test]
fn scoped_packet_ids_match_public_and_wire_identity() {
    let (ty, ep) = schema("SCOPED_ID_EQUIVALENCE", crate::ReliableMode::None, 0);
    let other = crate::config::register_endpoint("SCOPED_ID_OTHER_ENDPOINT", false).unwrap();
    for size in [0, 1, 16, 128, 4096] {
        for timestamp in [0, 127, 65536, 1_767_225_600_000] {
            #[cfg_attr(not(feature = "compact-packet-store"), allow(unused_mut))]
            let mut original = Packet::new_with_nonce(
                ty,
                &[other, ep, other],
                "SOURCE",
                timestamp,
                19,
                Arc::from((0..size).map(|index| index as u8).collect::<Vec<_>>()),
            )
            .unwrap();
            let expected = original.packet_id();
            // Parking moves the payload into the packet arena when it exists.
            #[cfg(feature = "compact-packet-store")]
            original.park_for_queue().unwrap();
            assert_eq!(original.scoped_packet_id().unwrap(), expected);
            let raw = wire_format::pack_packet(&original);
            assert_eq!(wire_format::packet_id_from_wire(&raw).unwrap(), expected);
            let decoded = wire_format::unpack_packet(&raw).unwrap();
            assert_eq!(decoded.scoped_packet_id().unwrap(), expected);
        }
    }
}

#[test]
fn cursor_latest_provenance_survives_retry_but_not_new_owner_or_expiry() {
    let mut progress = crate::side_transport::SideTxProgress::default();
    let busy: TelemetryResult<()> = Err(TelemetryError::Io("side tx busy"));
    assert_eq!(progress.begin_classified(11, 10, false, true).unwrap(), 0);
    progress.finish(11, 1, 10, &busy);
    assert!(progress.has_live_latest_owner(10));
    assert_eq!(progress.begin_classified(11, 11, false, false).unwrap(), 1);
    assert!(
        progress.has_live_latest_owner(11),
        "retry cannot erase ownership"
    );
    progress.clear_latest_owner();
    assert!(!progress.has_live_latest_owner(11));
    assert!(
        progress.has_live_key(11, 11),
        "clearing provenance never clears bytes/progress"
    );
    assert_eq!(progress.begin_classified(12, 20, true, true).unwrap(), 0);
    progress.finish(12, 1, 20, &busy);
    assert!(progress.has_live_latest_owner(2020));
    assert!(!progress.has_live_latest_owner(2021));
    assert!(progress.has_available_slot(2021));
    assert_eq!(
        progress.begin_classified(13, 2021, false, false).unwrap(),
        0
    );
    assert!(
        !progress.has_live_latest_owner(2021),
        "expired classification is not inherited"
    );
}

#[test]
#[cfg(feature = "compact-packet-store")]
fn saturated_cursor_selection_and_scoped_ids_never_retain_arena_pins() {
    let original =
        wire_format::unpack_packet(include_bytes!("../../../tests/bootstrap-catalog-a.bin"))
            .unwrap();
    let store = crate::packet_store::PacketStore::new(65536, 16, usize::MAX).unwrap();
    let stored = store.store(original.payload()).unwrap();
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    {
        let mut state = router.state.lock();
        state.sides[side].as_mut().unwrap().opts =
            RouterSideOptions::default().with_small_packet_transport(80);
        let mut progress = crate::side_transport::SideTxProgress::default();
        for nonce in 1..=4 {
            let plain = Packet::new_with_nonce(
                original.data_type(),
                original.endpoints(),
                &format!("SCOPED_CATALOG_{nonce}"),
                original.timestamp(),
                nonce,
                Arc::from(original.payload()),
            )
            .unwrap();
            let expected = plain.packet_id();
            let payload = crate::config::StandardSmallPayload::Managed(
                crate::packet_store::ParkedPayload::new(stored.clone()),
            );
            let mut managed = Packet::new_with_owned_wire_contract(
                original.data_type(),
                Arc::from(original.endpoints()),
                Arc::from(plain.sender()),
                original.timestamp(),
                nonce,
                payload,
                None,
                None,
            )
            .unwrap();
            managed.park_for_queue().unwrap();
            assert_eq!(managed.scoped_packet_id().unwrap(), expected);
            let key = crate::side_transport::canonical_packet_progress_key(expected, 80);
            progress.begin_classified(key, 0, false, false).unwrap();
            progress.finish(key, 1, 0, &Err::<(), _>(TelemetryError::Io("side tx busy")));
            let mut owner = queued(side, RouterItem::Packet(managed));
            owner.disposable = TX_HISTORY_OWNED | TX_CANONICAL_SERVED;
            state.push_transmit(owner).unwrap();
        }
        state
            .side_transport
            .entry(side)
            .or_default()
            .tx_chunk_progress = Some(Box::new(progress));
        assert_eq!(
            state.transmit_queue.len(),
            4,
            "four distinct source owners avoid legitimate schema-snapshot coalescence"
        );
        let before = store.stats();
        assert_eq!(before.pinned_bytes, 0);
        let queue_bytes = state.transmit_queue.bytes_used();
        for _ in 0..1000 {
            assert!(
                state
                    .latest_turn_selection(true, 0)
                    .is_some_and(|index| index != usize::MAX)
            );
            let stats = store.stats();
            assert_eq!(stats.pinned_bytes, 0);
            assert_eq!(stats.live_bytes, before.live_bytes);
            assert_eq!(stats.live_handles, before.live_handles);
            assert_eq!(state.transmit_queue.bytes_used(), queue_bytes);
        }
    }
    drop(router);
    drop(stored);
    assert_eq!(store.stats().live_handles, 0);
    assert_eq!(store.stats().live_bytes, 0);
    assert_eq!(store.stats().pinned_bytes, 0);
}

fn fragmented_forwarding_control_and_latest_share_capacity(control_first: bool) {
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    };
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let memory = crate::config::RuntimeMemoryConfig::new(1024 * 1024, 128, 4096, 1.5).unwrap();
    let router = Router::new_with_clock(
        RouterConfig::new([])
            .with_sender("N5")
            .with_memory_config(memory)
            .unwrap(),
        Box::new(move || clock.load(Ordering::SeqCst)),
    );
    let allowance = Arc::new(AtomicUsize::new(80));
    let credit = allowance.clone();
    let accepted = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let output = accepted.clone();
    let control_started = Arc::new(AtomicBool::new(false));
    let started = control_started.clone();
    let clock = now.clone();
    let options = RouterSideOptions::default().with_small_packet_transport(80);
    let side = router.add_side_packed_with_priority_and_options(
        "finite-radio",
        move |raw, priority| {
            assert!(raw.len() <= 80);
            // Declared driver refusal after the first control prefix. This is
            // an ownership test, not a physical-RFD latency benchmark.
            if priority == 255
                && started.load(Ordering::SeqCst)
                && clock.load(Ordering::SeqCst) < 100
            {
                return Err(TelemetryError::Io("side tx busy"));
            }
            credit
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    n.checked_sub(raw.len())
                })
                .map_err(|_| TelemetryError::Io("side tx busy"))?;
            if priority == 255 {
                started.store(true, Ordering::SeqCst);
            }
            output.lock().unwrap().push(raw.to_vec());
            clock.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        options.clone(),
    );
    router.clear_tx_queue();
    let suffix = if control_first {
        "CONTROL_FIRST"
    } else {
        "FRESH_FIRST"
    };
    let (fresh_ty, fresh_ep) = schema(
        &format!("CAPACITY_FRESH_{suffix}"),
        crate::ReliableMode::None,
        0,
    );
    let (control_ty, control_ep) = schema(
        &format!("CAPACITY_CONTROL_{suffix}"),
        crate::ReliableMode::Ordered,
        255,
    );
    let control = Packet::new_with_owned_wire_contract(
        control_ty,
        Arc::from([control_ep]),
        Arc::from("SOURCE"),
        0,
        91,
        crate::config::StandardSmallPayload::from_arc(Arc::from(vec![0x33; 512])),
        Some(MessageElement::Dynamic(
            crate::MessageDataType::UInt8,
            crate::MessageClass::Data,
        )),
        Some(Arc::from([0x1919u64])),
    )
    .unwrap();
    let mut expected_catalogs = Vec::new();
    for n in 0..3 {
        let catalog =
            discovery::build_discovery_schema(&format!("CONTROL_CAT_{suffix}_{n}"), 0).unwrap();
        expected_catalogs.push((catalog.packet_id(), catalog.payload().to_vec()));
        let mut item = queued(side, RouterItem::Packet(catalog));
        item.priority = crate::transport_priority(DataType::DiscoverySchema);
        router.state.lock().push_transmit(item).unwrap();
    }
    for _ in 0..3 {
        allowance.store(80, Ordering::SeqCst);
        router.dispatch_tx_queue_with_timeout(1).unwrap();
        now.fetch_add(1, Ordering::SeqCst);
    }
    let prefixes = core::mem::take(&mut *accepted.lock().unwrap());
    assert_eq!(prefixes.len(), 3);
    let catalog_transfers: std::collections::BTreeSet<_> = prefixes
        .iter()
        .map(|raw| {
            crate::side_transport::test_parse_chunk_frame(raw)
                .unwrap()
                .0
        })
        .collect();
    assert_eq!(catalog_transfers.len(), 3);
    router.set_latest_value_side(Some(side)).unwrap();
    let fresh = Packet::new_with_nonce(
        fresh_ty,
        &[fresh_ep],
        "N1",
        now.load(Ordering::SeqCst),
        7,
        Arc::from(vec![0x55; 1024]),
    )
    .unwrap();
    // Earned credit is actual canonical admission, never seeded numerically.
    allowance.store(80, Ordering::SeqCst);
    router.dispatch_tx_queue_with_timeout(1).unwrap();
    let mut pending_frames = prefixes;
    pending_frames.extend(core::mem::take(&mut *accepted.lock().unwrap()));
    let queue_control = || {
        let mut item = queued(side, RouterItem::Packet(control.clone()));
        // Exact forwarding-stage frozen owner: non-disposable, no minted
        // latest service tag, original wire shape and receipt targets.
        item.disposable = 0;
        item.priority = 255;
        router.state.lock().push_transmit(item).unwrap();
    };
    if control_first {
        queue_control();
    } else {
        assert!(
            router
                .queue_latest_egress(side, None, &RouterItem::Packet(fresh.clone()))
                .unwrap()
        );
    }
    let mut first_transfer = None;
    for _ in 0..32 {
        allowance.store(80, Ordering::SeqCst);
        router.dispatch_tx_queue_with_timeout(1).unwrap();
        for raw in core::mem::take(&mut *accepted.lock().unwrap()) {
            if raw.first() == Some(&0x61) {
                let transfer = crate::side_transport::test_parse_chunk_frame(&raw)
                    .unwrap()
                    .0;
                if !catalog_transfers.contains(&transfer) {
                    first_transfer = Some(transfer);
                }
            }
            pending_frames.push(raw);
        }
        if first_transfer.is_some() {
            break;
        }
        now.fetch_add(1, Ordering::SeqCst);
    }
    let first_transfer = first_transfer.expect("first fragmented owner actually starts");
    assert_eq!(
        format!(
            "{:?}",
            router
                .state
                .lock()
                .side_transport
                .get(&side)
                .unwrap()
                .tx_chunk_progress
        )
        .matches("Some(SideTxCursor")
        .count(),
        4
    );
    if control_first {
        assert!(
            router
                .queue_latest_egress(side, None, &RouterItem::Packet(fresh.clone()))
                .unwrap()
        );
    } else {
        queue_control();
    }
    let clock = now.clone();
    let receiver = Router::new_with_clock(
        RouterConfig::new([]).with_sender("RECEIVER"),
        Box::new(move || clock.load(Ordering::SeqCst)),
    );
    let input = receiver.add_side_packed_with_options("finite-radio", |_| Ok(()), options);
    let mut fresh_started = false;
    let mut fresh_received = false;
    let mut control_received = false;
    let mut catalogs = Vec::new();
    let mut saw_blocked_control_owner = false;
    for _ in 0..5000 {
        for raw in core::mem::take(&mut pending_frames) {
            if raw.first() == Some(&0x61) {
                let transfer = crate::side_transport::test_parse_chunk_frame(&raw)
                    .unwrap()
                    .0;
                let is_fresh = if control_first {
                    !catalog_transfers.contains(&transfer) && transfer != first_transfer
                } else {
                    transfer == first_transfer
                };
                if is_fresh {
                    fresh_started = true;
                }
                if catalog_transfers.contains(&transfer) {
                    assert!(
                        !fresh_started || fresh_received,
                        "partial fresh cursor keeps serialization ahead of catalogs"
                    );
                }
            }
            if let Some(wire) = receiver.decode_side_transport_frame(input, &raw).unwrap() {
                let p = wire_format::unpack_packet(&wire).unwrap();
                if p.data_type() == DataType::DiscoverySchema {
                    catalogs.push((p.packet_id(), p.payload().to_vec()));
                }
                if p.packet_id() == fresh.packet_id() {
                    assert_eq!(p, fresh);
                    assert!(!fresh_received);
                    assert!(now.load(Ordering::SeqCst).saturating_sub(fresh.timestamp()) <= 1500);
                    fresh_received = true;
                }
                if p.packet_id() == control.packet_id() {
                    assert!(!control_received);
                    assert_eq!(p.payload(), control.payload());
                    assert_eq!(p.wire_shape(), control.wire_shape());
                    assert_eq!(p.wire_target_senders(), control.wire_target_senders());
                    control_received = true;
                }
            }
        }
        if !control_received {
            let state = router.state.lock();
            let count = state
                .transmit_queue
                .iter()
                .filter(|q| q.priority == 255 && q.disposable & TX_DISPOSABLE == 0)
                .count();
            assert_eq!(
                count, 1,
                "accepted untagged protected forwarding owner stays queued until fully handed off"
            );
            saw_blocked_control_owner |= now.load(Ordering::SeqCst) < 100;
        }
        if fresh_received && control_received && catalogs.len() == expected_catalogs.len() {
            break;
        }
        allowance.store(80, Ordering::SeqCst);
        router.dispatch_tx_queue_with_timeout(1).unwrap();
        pending_frames.extend(core::mem::take(&mut *accepted.lock().unwrap()));
        now.fetch_add(1, Ordering::SeqCst);
    }
    assert!(saw_blocked_control_owner && control_received && fresh_received);
    catalogs.sort_by_key(|x| x.0);
    expected_catalogs.sort_by_key(|x| x.0);
    assert_eq!(catalogs, expected_catalogs);
    // Decoder reconstruction is not an application receipt; no ACK was
    // fabricated and this fixture makes no end-to-end confirmation claim.
}
#[test]
fn protected_fragmented_control_before_large_fresh_retains_all_owned_bytes() {
    fragmented_forwarding_control_and_latest_share_capacity(true);
}
#[test]
fn protected_fragmented_control_after_large_fresh_retains_all_owned_bytes() {
    fragmented_forwarding_control_and_latest_share_capacity(false);
}

#[test]
fn reentrant_rebind_cannot_resurrect_an_old_cursor_service_classification() {
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    {
        let mut state = router.state.lock();
        state.latest_service_seq = 100;
        state.latest_turn_phase = 4;
        state.side_transport.entry(side).or_default();
    }
    let service = EgressService {
        token: 100,
        side: side as u8 + 1,
        kind: 2,
    };
    // Private reservation-boundary test. No physical write, receipt, or
    // delivery completion is synthesized by these zero-prefix callbacks.
    let result: TelemetryResult<()> =
        router.run_side_chunk_transfer(side, 123, false, service, |_next| {
            assert!(
                router
                    .state
                    .lock()
                    .side_transport
                    .get(&side)
                    .unwrap()
                    .tx_chunk_progress
                    .as_ref()
                    .unwrap()
                    .has_live_latest_owner(0)
            );
            router.set_latest_value_side(None).unwrap();
            router.set_latest_value_side(Some(side)).unwrap();
            assert!(
                !router
                    .state
                    .lock()
                    .side_transport
                    .get(&side)
                    .unwrap()
                    .tx_chunk_progress
                    .as_ref()
                    .unwrap()
                    .has_live_latest_owner(0)
            );
            Err(TelemetryError::Io("side tx busy"))
        });
    assert!(result.is_err());
    router
        .run_side_chunk_transfer(side, 124, false, service, |_next| {
            assert!(
                !router
                    .state
                    .lock()
                    .side_transport
                    .get(&side)
                    .unwrap()
                    .tx_chunk_progress
                    .as_ref()
                    .unwrap()
                    .has_live_latest_owner(0),
                "stale token/phase cannot claim a newly allocated cursor"
            );
            Ok(())
        })
        .unwrap();
    assert!(
        router
            .state
            .lock()
            .side_transport
            .get(&side)
            .unwrap()
            .tx_chunk_progress
            .as_ref()
            .unwrap()
            .is_idle()
    );
}
