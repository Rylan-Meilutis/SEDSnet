//! Side reuse, admission tokens, route layout and compact parking.

use super::*;

#[test]
fn cycle_held_callback_side_reuse_is_aba_safe() {
    let f = cycle_fixture(&[(0, 1), (1, 2), (2, 3), (3, 1)]);
    let node = f.routers[1].clone();
    let ty = f.ty;
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let release_rx = Mutex::new(release_rx);
    let first = AtomicBool::new(true);
    let weak = Arc::downgrade(&node);
    node.on_network_variable_update(ty, move |_| {
        if first.swap(false, Ordering::Relaxed) {
            entered_tx.send(()).unwrap();
            release_rx.lock().unwrap().recv().unwrap();
            weak.upgrade()
                .unwrap()
                .invalidate_network_variable_cache(ty);
            return Err(sedsnet::TelemetryError::Io("old side validation rejected"));
        }
        Ok(())
    })
    .unwrap();
    let packet = sedsnet::packet::Packet::new(ty, &[f.ep], "writer", 99, Arc::<[u8]>::from([1]))
        .unwrap()
        .with_nonce(43);
    let id = packet.packet_id();
    let target = Router::sender_hash(node.sender().as_ref());
    let data = f.routers[0]
        .attach_wire_contract_to_item(super::super::RouterItem::Packet(packet), &[target])
        .unwrap();
    let wire = match data {
        super::super::RouterItem::Packed(b) => b.to_vec(),
        super::super::RouterItem::Packet(p) => sedsnet::wire_format::pack_packet(&p).to_vec(),
    };
    let old = f
        .links
        .iter()
        .find(|l| l.from == 3 && l.to == 1)
        .unwrap()
        .side;
    let worker = node.clone();
    let first_wire = wire.clone();
    let join = std::thread::spawn(move || worker.rx_packed_from_side(&first_wire, old));
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let token = node
        .state
        .lock()
        .reliable_return_routes
        .get(&id)
        .unwrap()
        .local_admission_token;
    node.remove_side(old).unwrap();
    let replacement = node.add_side_packed_with_options(
        "replacement",
        |_| Ok(()),
        RouterSideOptions::default().with_small_packet_transport(192),
    );
    assert_eq!(replacement, old);
    assert!(node.rx_packed_from_side(&wire, replacement).is_err());
    {
        let state = node.state.lock();
        let route = state.reliable_return_routes.get(&id).unwrap();
        assert_eq!(route.local_admission_token, token);
        assert!(route.admission_cancelled);
        assert!(!route.local_admission_completed);
    }
    release_tx.send(()).unwrap();
    assert!(join.join().unwrap().is_err());
    assert!(!node.state.lock().reliable_return_routes.contains_key(&id));
    node.rx_packed_from_side(&wire, replacement).unwrap();
    {
        let state = node.state.lock();
        let route = state.reliable_return_routes.get(&id).unwrap();
        assert_eq!(route.local_admission_token, 0);
        assert!(!route.admission_cancelled);
        assert!(route.local_admission_completed);
        assert!(state.local_admission_sequence > token);
    }
}

#[test]
fn cycle_admission_token_exhaustion_is_fail_closed() {
    let f = cycle_fixture(&[(0, 1)]);
    let node = &f.routers[1];
    let side = f
        .links
        .iter()
        .find(|l| l.from == 0 && l.to == 1)
        .unwrap()
        .side;
    node.state.lock().local_admission_sequence = u64::MAX;
    let count = node.state.lock().reliable_return_routes.len();
    assert!(node.begin_reliable_local_admission(side, 101).is_err());
    assert_eq!(node.state.lock().reliable_return_routes.len(), count);
    assert_eq!(node.state.lock().local_admission_sequence, u64::MAX);
}

#[test]
fn cycle_acyclic_failed_endpoint_with_accepted_children_has_no_local_receipt() {
    let seed = cycle_fixture(&[(0, 1), (1, 2)]);
    let (ty, ep) = (seed.ty, seed.ep);
    drop(seed);
    let mut f = Fixture::new_with_endpoint_failure(
        "acyclic_endpoint_refused",
        &[(0, 1), (1, 2)],
        false,
        ty,
        ep,
        true,
    );
    let packet = sedsnet::packet::Packet::new(ty, &[ep], "writer", 99, Arc::<[u8]>::from([1]))
        .unwrap()
        .with_nonce(44);
    let id = packet.packet_id();
    let owners = [
        Router::sender_hash(f.routers[1].sender().as_ref()),
        Router::sender_hash(f.routers[2].sender().as_ref()),
    ];
    let data = f.routers[0]
        .attach_wire_contract_to_item(super::super::RouterItem::Packet(packet), &owners)
        .unwrap();
    let packet = match data {
        super::super::RouterItem::Packet(p) => p,
        super::super::RouterItem::Packed(b) => sedsnet::wire_format::unpack_packet(&b).unwrap(),
    };
    f.routers[0].set_network_variable(packet).unwrap();
    f.pump(100, 300);
    assert_eq!(
        f.callbacks.load(Ordering::Relaxed),
        1,
        "downstream child actually accepted"
    );
    assert!(f.errors > 0);
    let receipt = |from: usize, f: &Fixture| {
        f.frames.iter().any(|(a, _, b)| {
            *a == from
                && sedsnet::wire_format::unpack_packet(b).is_ok_and(|p| {
                    p.data_type() == DataType::ReliableAck
                        && p.payload() == id.to_le_bytes()
                        && Router::end_to_end_ack_sender_hash(&p) == Some(owners[from - 1])
                })
        })
    };
    assert!(
        receipt(2, &f),
        "real exact frozen child receipt must arrive"
    );
    assert!(
        !receipt(1, &f),
        "failed local endpoint cannot receive aggregate success from its accepted child"
    );
    {
        let state = f.routers[0].state.lock();
        let pending = &state
            .end_to_end_reliable_tx
            .get(&id)
            .expect("local receipt still owed")
            .pending_destinations;
        assert!(pending.contains_key(&owners[0]));
        assert!(!pending.contains_key(&owners[1]));
    }
    f.endpoint_reject.store(false, Ordering::Relaxed);
    f.pump(400, 100);
    assert!(
        receipt(1, &f),
        "same-parent retry reaches genuine callback acceptance"
    );
    assert!(
        !f.routers[0]
            .state
            .lock()
            .end_to_end_reliable_tx
            .contains_key(&id)
    );
}

#[test]
fn cycle_four_independent_backedges_do_not_serialize_deadline() {
    let mut f = cycle_fixture(&[
        (0, 1),
        (1, 2),
        (2, 3),
        (3, 1),
        (1, 4),
        (4, 5),
        (5, 1),
        (1, 6),
        (6, 7),
        (7, 1),
        (1, 8),
        (8, 9),
        (9, 1),
    ]);
    f.publish(1, 1);
    f.pump(100, 500);
    assert_eq!(f.callbacks.load(Ordering::Relaxed), 1);
    assert_eq!(f.errors, 0);
    assert!(
        f.routers
            .iter()
            .all(|r| !r.has_pending_reliable_tx_type(f.ty)),
        "independent duplicate edges must not wait behind each other's retry cooldown"
    );
}

#[test]
fn cycle_route_layout_reports_real_host_growth() {
    struct OldRoute {
        side: usize,
        delivery_completed: bool,
        last_replay_ms: u64,
        upstream_contract: Option<(u64, u64)>,
    }
    // The baseline shape is copied literally from cb51. No field packing, pool or
    // stack-size changes are used to force the normative layout.
    let old = core::mem::size_of::<OldRoute>();
    let new = core::mem::size_of::<super::super::ReliableReturnRouteState>();
    eprintln!(
        "ACTUAL_ROUTE_LAYOUT old={old} new={new} RouterInner_new={} return_route_cap={}",
        core::mem::size_of::<super::super::RouterInner>(),
        super::super::runtime_reliable_max_return_routes()
    );
    assert!(new <= old + 8);
    let witness = OldRoute {
        side: 0,
        delivery_completed: false,
        last_replay_ms: 0,
        upstream_contract: None,
    };
    assert_eq!(
        (
            witness.side,
            witness.delivery_completed,
            witness.last_replay_ms,
            witness.upstream_contract
        ),
        (0, false, 0, None)
    );
}

#[test]
fn cycle_after_drain_duplicates_have_one_receipt_per_input_and_no_data_replay() {
    let mut f = cycle_fixture(&[(0, 1), (1, 2), (2, 3), (3, 1), (2, 4)]);
    f.links
        .iter()
        .find(|l| l.from == 2 && l.to == 4)
        .unwrap()
        .blocked
        .store(true, Ordering::Relaxed);
    f.publish(1, 1);
    let id = owner_id(&f);
    f.pump(100, 10);
    let duplicate = f
        .frames
        .iter()
        .find(|(a, b, bytes)| {
            *a == 3
                && *b == 1
                && sedsnet::wire_format::peek_envelope(bytes).is_ok_and(|e| e.ty == f.ty)
        })
        .unwrap()
        .2
        .clone();
    let src = f
        .links
        .iter()
        .find(|l| l.from == 3 && l.to == 1)
        .unwrap()
        .side;
    let owner = Router::sender_hash(f.routers[1].sender().as_ref());
    let receipts = |f: &Fixture| {
        f.frames
            .iter()
            .filter(|(a, _, bytes)| {
                *a == 1
                    && sedsnet::wire_format::unpack_packet(bytes).is_ok_and(|p| {
                        p.data_type() == DataType::ReliableAck
                            && p.payload() == id.to_le_bytes()
                            && Router::end_to_end_ack_sender_hash(&p) == Some(owner)
                    })
            })
            .count()
    };
    let data = |f: &Fixture| {
        f.frames
            .iter()
            .filter(|(a, _, bytes)| {
                *a == 1 && sedsnet::wire_format::peek_envelope(bytes).is_ok_and(|p| p.ty == f.ty)
            })
            .count()
    };
    let before = receipts(&f);
    let before_data = data(&f);
    for i in 0..32 {
        f.clock.store(110 + i, Ordering::Relaxed);
        f.routers[1].rx_packed_from_side(&duplicate, src).unwrap();
        f.pump(110 + i, 1);
    }
    assert_eq!(
        receipts(&f) - before,
        32,
        "at most one side-directed receipt per valid input after physical drain"
    );
    assert_eq!(
        data(&f),
        before_data,
        "duplicate closure never expands/reforwards the value"
    );
    assert!(
        f.routers[2]
            .state
            .lock()
            .end_to_end_reliable_tx
            .contains_key(&id),
        "the distinct missing child remains owed by its segment proxy"
    );
}

#[cfg(feature = "compact-packet-store")]
#[test]
fn cycle_compact_positive_parked_owner_and_receipt_scans_stay_unpinned() {
    struct Restore(Option<Arc<crate::packet_store::PacketStore>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::packet_store::set_default_store(self.0.take());
        }
    }
    let _restore = Restore(crate::packet_store::default_store());
    let store = crate::packet_store::PacketStore::new(32768, 512, 512).unwrap();
    crate::packet_store::set_default_store(Some(store.clone()));
    let ep = sedsnet::config::register_endpoint("GENERIC_CYCLE_COMPACT_ENDPOINT", false).unwrap();
    let ty = sedsnet::config::register_data_type_with_description(
        "GENERIC_CYCLE_COMPACT_VALUE",
        "",
        MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        16,
    )
    .unwrap();
    let mut f = Fixture::new(
        "parked_cycle",
        &[(0, 1), (1, 2), (2, 3), (3, 1)],
        false,
        ty,
        ep,
    );
    let held = f.links.remove(
        f.links
            .iter()
            .position(|l| l.from == 3 && l.to == 1)
            .unwrap(),
    );
    let mut seed = 0x73912468u32;
    let payload: Vec<u8> = (0..1024)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as u8
        })
        .collect();
    let packet = sedsnet::packet::Packet::new(ty, &[ep], "writer", 99, Arc::<[u8]>::from(payload))
        .unwrap()
        .with_nonce(45);
    let id = packet.packet_id();
    f.routers[0].set_network_variable(packet).unwrap();
    f.pump(100, 20);
    // A segment proxy acknowledges on acceptance and owns delivery behind it,
    // so a router whose segment completed holds no record. The proxy (1),
    // still owed over the held back edge, and the cycle's far router (3), whose
    // record is the duplicate input below, both still own one.
    for index in [1, 3] {
        assert!(
            f.routers[index]
                .state
                .lock()
                .end_to_end_reliable_tx
                .contains_key(&id),
            "router {index} still owns its segment's delivery"
        );
    }
    // Move actual retained canonical owner bytes into the configured arena. The
    // bytes, frozen recipients and ownership maps stay exact; this gives a
    // positive witness even when automatic parking thresholds differ by profile.
    for router in &f.routers[0..4] {
        let mut st = router.state.lock();
        let Some(owner) = st.end_to_end_reliable_tx.get_mut(&id) else {
            continue;
        };
        if let super::super::RouterItem::Packed(bytes) = &mut owner.data {
            let handle = crate::shared_bytes::with_slice(bytes, |view| store.store(view))
                .unwrap()
                .unwrap();
            *bytes = crate::SharedBytes::Managed(crate::packet_store::ParkedPayload::new(handle));
        }
    }
    let input = f.routers[3]
        .state
        .lock()
        .end_to_end_reliable_tx
        .get(&id)
        .unwrap()
        .data
        .clone();
    let item = super::super::RouterRxItem {
        src: Some(held.side),
        data: input,
        priority: 254,
    };
    let positive = store.stats();
    assert!(positive.live_bytes >= 1024 && positive.live_handles > 0);
    assert_eq!(positive.pinned_bytes, 0);
    f.routers[1]
        .queue_duplicate_proxy_edge_receipt(&item, id)
        .unwrap();
    assert_eq!(ack_count(&f, 1, id), 1);
    // Also make the exact queued ACK an arena owner, exercising the coalescing
    // scan instead of allowing a zero-arena ACK path to pass vacuously.
    {
        let mut st = f.routers[1].state.lock();
        for index in 0..st.transmit_queue.len() {
            st.transmit_queue.update_metadata(index, |queued| {
                if let super::super::RouterTxItem::ToSide {
                    dst,
                    data: super::super::RouterItem::Packed(bytes),
                    ..
                } = &mut queued.item
                    && *dst == held.side
                {
                    let is_ack = crate::shared_bytes::with_slice(bytes, |view| {
                        sedsnet::wire_format::scheduling_type(view) == Some(DataType::ReliableAck)
                    })
                    .unwrap();
                    if is_ack {
                        let handle =
                            crate::shared_bytes::with_slice(bytes, |view| store.store(view))
                                .unwrap()
                                .unwrap();
                        *bytes = crate::SharedBytes::Managed(
                            crate::packet_store::ParkedPayload::new(handle),
                        );
                    }
                }
            });
        }
    }
    let baseline = store.stats();
    assert!(baseline.live_handles > positive.live_handles);
    assert_eq!(baseline.pinned_bytes, 0);
    for _ in 0..32 {
        f.routers[1]
            .queue_duplicate_proxy_edge_receipt(&item, id)
            .unwrap();
        let current = store.stats();
        assert_eq!(
            (
                current.live_bytes,
                current.live_handles,
                current.pinned_bytes
            ),
            (baseline.live_bytes, baseline.live_handles, 0)
        );
    }
    eprintln!("CYCLE_COMPACT_POSITIVE owner={positive:?} with_queued_receipt={baseline:?}");
    drop(item);
    drop(f);
    drop(held);
    let final_stats = store.stats();
    assert_eq!(
        (
            final_stats.live_bytes,
            final_stats.live_handles,
            final_stats.pinned_bytes
        ),
        (0, 0, 0)
    );
}
