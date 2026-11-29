//! Cycle receipts, back-edges and callback rejection.

use super::*;

#[test]
fn cold_cycle_owned_dependency_trace() {
    let ep = sedsnet::config::register_endpoint("GENERIC_CYCLE_ENDPOINT", false).unwrap();
    let ty = sedsnet::config::register_data_type_with_description(
        "GENERIC_CYCLE_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        16,
    )
    .unwrap();
    let mut f = Fixture::new(
        "cold_cycle",
        &[(0, 1), (1, 2), (2, 3), (3, 1)],
        false,
        ty,
        ep,
    );
    for (i, r) in f.routers.iter().enumerate() {
        eprintln!(
            "IDENTITY node={i} sender={} hash={}",
            r.sender(),
            Router::sender_hash(r.sender().as_ref())
        );
    }
    assert!(!f.rejected.load(Ordering::Relaxed));
    f.publish(1, 1);
    f.pump(100, 1);
    f.audit(100, "first physical round");
    f.pump(101, 1);
    f.audit(101, "second physical round");
    f.pump(102, 398);
    f.audit(499, "400ms later");
    f.snapshots("diagnostic");
    assert_eq!(f.callbacks.load(Ordering::Relaxed), 1);
    assert!(
        f.routers
            .iter()
            .all(|r| r.cached_managed_variable(ty).is_some())
    );
    assert!(
        f.routers
            .iter()
            .all(|r| !r.has_pending_reliable_tx_type(ty))
    );
    assert_eq!(f.errors, 0);
}

#[test]
fn cycle_missing_leaf_is_owed_by_its_segment_proxy_not_the_root() {
    let mut f = cycle_fixture(&[(0, 1), (1, 2), (2, 3), (3, 1), (2, 4)]);
    f.links
        .iter()
        .find(|l| l.from == 2 && l.to == 4)
        .unwrap()
        .blocked
        .store(true, Ordering::Relaxed);
    f.publish(1, 1);
    let id = owner_id(&f);
    f.pump(100, 500);
    // Each segment proxy acknowledges once it accepted the write; the
    // missing leaf is router 2's own delivery, never a root completion.
    assert!(
        !f.routers[0]
            .state
            .lock()
            .end_to_end_reliable_tx
            .contains_key(&id)
    );
    assert!(
        f.routers[2]
            .state
            .lock()
            .end_to_end_reliable_tx
            .contains_key(&id)
    );
    assert!(f.routers[4].cached_managed_variable(f.ty).is_none());
}

#[test]
fn cycle_callback_rejection_cannot_close_backedge() {
    let mut f = cycle_fixture(&[(0, 1), (1, 2), (2, 3), (3, 1)]);
    let weak = Arc::downgrade(&f.routers[1]);
    let ty = f.ty;
    f.routers[1]
        .on_network_variable_update(f.ty, move |_| {
            weak.upgrade()
                .unwrap()
                .invalidate_network_variable_cache(ty);
            Err(sedsnet::TelemetryError::Io("local refused"))
        })
        .unwrap();
    f.publish(1, 1);
    let id = owner_id(&f);
    f.pump(100, 1);
    let st = f.routers[1].state.lock();
    let route = st.reliable_return_routes.get(&id).unwrap();
    assert!(!route.local_admission_completed);
    assert!(!route.delivery_completed);
    drop(st);
    assert_eq!(ack_count(&f, 1, id), 0);
    assert!(
        f.routers[0]
            .state
            .lock()
            .end_to_end_reliable_tx
            .contains_key(&id)
    );
    f.pump(101, 400);
    assert!(f.errors > 0);
    assert!(
        !f.frames.iter().any(|(a, _, b)| *a == 1
            && sedsnet::wire_format::unpack_packet(b).is_ok_and(|p| p.data_type()
                == DataType::ReliableAck
                && p.payload() == id.to_le_bytes())),
        "a refused callback must never emit a completion receipt"
    );
}

#[test]
fn cycle_edge_receipt_refusal_duplicates_and_parent_are_bounded() {
    let mut f = cycle_fixture(&[(0, 1), (1, 2), (2, 3), (3, 1)]);
    let held = f.links.remove(
        f.links
            .iter()
            .position(|l| l.from == 3 && l.to == 1)
            .unwrap(),
    );
    f.publish(1, 1);
    let id = owner_id(&f);
    f.pump(100, 1);
    let body = std::mem::take(&mut *held.wire.lock().unwrap())
        .into_iter()
        .find(|b| sedsnet::wire_format::peek_envelope(b).is_ok_and(|e| e.ty == f.ty))
        .unwrap();
    let parent = f.routers[1]
        .state
        .lock()
        .reliable_return_routes
        .get(&id)
        .unwrap()
        .side;
    let limit = {
        let mut st = f.routers[1].state.lock();
        let b = st.memory.max_queue_budget;
        st.memory.max_queue_budget = 0;
        b
    };
    assert!(f.routers[1].rx_packed_from_side(&body, held.side).is_err());
    assert_eq!(ack_count(&f, 1, id), 0);
    f.routers[1].state.lock().memory.max_queue_budget = limit;
    for _ in 0..32 {
        f.routers[1].rx_packed_from_side(&body, held.side).unwrap();
    }
    assert_eq!(ack_count(&f, 1, id), 1);
    let first = f
        .frames
        .iter()
        .find(|(a, b, x)| {
            *a == 0 && *b == 1 && sedsnet::wire_format::peek_envelope(x).is_ok_and(|e| e.ty == f.ty)
        })
        .unwrap()
        .2
        .clone();
    for _ in 0..32 {
        f.routers[1].rx_packed_from_side(&first, parent).unwrap();
    }
    // The parent's segment receipt went out on acceptance; its retries are
    // answered again, once per queue (the edge receipt plus one parent).
    assert_eq!(ack_count(&f, 1, id), 2);
    {
        let st = f.routers[1].state.lock();
        let route = st.reliable_return_routes.get(&id).unwrap();
        assert_eq!(route.side, parent);
        assert!(route.delivery_completed);
        // Router 2 acknowledged as a segment proxy; router 3's receipt is
        // behind the held back edge.
        assert_eq!(
            st.end_to_end_reliable_tx
                .get(&id)
                .unwrap()
                .pending_destinations
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![Router::sender_hash(f.routers[3].sender().as_ref())]
        );
    }
    let busy = f
        .links
        .iter()
        .find(|l| l.from == 1 && l.to == 3)
        .unwrap()
        .blocked
        .clone();
    busy.store(true, Ordering::Relaxed);
    f.links.push(held);
    f.pump(101, 10);
    // The root holds router 1's segment receipt.
    assert!(
        !f.routers[0]
            .state
            .lock()
            .end_to_end_reliable_tx
            .contains_key(&id)
    );
    assert_eq!(
        ack_count(&f, 1, id),
        1,
        "physical refusal must retain exactly one edge receipt"
    );
    let due = 100 + super::super::runtime_reliable_retransmit_ms();
    f.clock.store(due, Ordering::Relaxed);
    let echo = body.clone();
    let src = f
        .links
        .iter()
        .find(|l| l.from == 3 && l.to == 1)
        .unwrap()
        .side;
    for _ in 0..32 {
        f.routers[1].rx_packed_from_side(&echo, src).unwrap();
    }
    assert_eq!(
        ack_count(&f, 1, id),
        1,
        "a due duplicate cannot stack behind a physically refused receipt"
    );
    busy.store(false, Ordering::Relaxed);
    f.pump(due + 1, 499 - due);
    assert!(
        f.routers
            .iter()
            .all(|r| !r.has_pending_reliable_tx_type(f.ty))
    );
}

#[test]
fn cycle_reversed_arrival_order_still_completes_within_500ms() {
    for reverse in [true, false] {
        let mut f = cycle_fixture(&[(0, 1), (1, 2), (2, 3), (3, 1)]);
        if reverse {
            f.links.reverse();
        } else {
            f.links.rotate_left(3);
        }
        f.publish(1, 1);
        f.pump(100, 500);
        assert_eq!(f.callbacks.load(Ordering::Relaxed), 1);
        assert_eq!(f.errors, 0);
        assert!(
            f.routers
                .iter()
                .all(|r| !r.has_pending_reliable_tx_type(f.ty))
        );
    }
}

#[test]
fn cycle_normal_endpoint_rejection_never_acknowledges() {
    let seed = cycle_fixture(&[(0, 1), (1, 2), (2, 3), (3, 1)]);
    let (ty, ep) = (seed.ty, seed.ep);
    drop(seed);
    let mut f = Fixture::new_with_endpoint_failure(
        "endpoint_refused",
        &[(0, 1), (1, 2), (2, 3), (3, 1)],
        false,
        ty,
        ep,
        true,
    );
    f.publish(1, 1);
    let id = owner_id(&f);
    f.pump(100, 1);
    assert!(
        !f.routers[1]
            .state
            .lock()
            .reliable_return_routes
            .get(&id)
            .unwrap()
            .local_admission_completed
    );
    f.pump(101, 400);
    assert!(f.errors > 0);
    assert!(!f.frames.iter().any(|(a, _, b)| *a == 1
        && sedsnet::wire_format::unpack_packet(b).is_ok_and(|p| p.data_type()
            == DataType::ReliableAck
            && p.payload() == id.to_le_bytes())));
}

#[test]
fn cycle_disabled_nonparent_egress_does_not_consume_receipt() {
    let mut f = cycle_fixture(&[(0, 1), (1, 2), (2, 3), (3, 1)]);
    let held = f.links.remove(
        f.links
            .iter()
            .position(|l| l.from == 3 && l.to == 1)
            .unwrap(),
    );
    f.publish(1, 1);
    let id = owner_id(&f);
    f.pump(100, 1);
    let body = std::mem::take(&mut *held.wire.lock().unwrap())
        .into_iter()
        .find(|b| sedsnet::wire_format::peek_envelope(b).is_ok_and(|e| e.ty == f.ty))
        .unwrap();
    let parent = f.routers[1]
        .state
        .lock()
        .reliable_return_routes
        .get(&id)
        .unwrap()
        .side;
    f.routers[1]
        .set_side_egress_enabled(held.side, false)
        .unwrap();
    f.routers[1].rx_packed_from_side(&body, held.side).unwrap();
    {
        let st = f.routers[1].state.lock();
        let route = st.reliable_return_routes.get(&id).unwrap();
        assert_eq!(route.side, parent);
        // Completed toward the parent on acceptance (the segment receipt),
        // not by the refused non-parent edge.
        assert!(route.delivery_completed);
    }
    f.routers[1]
        .set_side_egress_enabled(held.side, true)
        .unwrap();
    f.routers[1].rx_packed_from_side(&body, held.side).unwrap();
    assert_eq!(ack_count(&f, 1, id), 1);
    f.links.push(held);
    f.pump(101, 399);
    assert!(
        f.routers
            .iter()
            .all(|r| !r.has_pending_reliable_tx_type(f.ty))
    );
}

#[test]
fn cycle_concurrent_uncommitted_nv_callback_is_not_acceptance() {
    let f = cycle_fixture(&[(0, 1), (1, 2), (2, 3), (3, 1)]);
    let node = f.routers[1].clone();
    let ty = f.ty;
    let weak = Arc::downgrade(&node);
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let release_rx = Mutex::new(release_rx);
    let first = AtomicBool::new(true);
    node.on_network_variable_update(ty, move |_| {
        if first.swap(false, Ordering::Relaxed) {
            entered_tx.send(()).unwrap();
            release_rx.lock().unwrap().recv().unwrap();
            weak.upgrade()
                .unwrap()
                .invalidate_network_variable_cache(ty);
            return Err(sedsnet::TelemetryError::Io("held validation rejected"));
        }
        Ok(())
    })
    .unwrap();
    let packet = sedsnet::packet::Packet::new(ty, &[f.ep], "writer", 99, Arc::<[u8]>::from([1]))
        .unwrap()
        .with_nonce(41);
    let id = packet.packet_id();
    let target = Router::sender_hash(node.sender().as_ref());
    let data = f.routers[0]
        .attach_wire_contract_to_item(super::super::RouterItem::Packet(packet), &[target])
        .unwrap();
    let wire = match data {
        super::super::RouterItem::Packed(b) => b.to_vec(),
        super::super::RouterItem::Packet(p) => sedsnet::wire_format::pack_packet(&p).to_vec(),
    };
    let parent = f
        .links
        .iter()
        .find(|l| l.from == 0 && l.to == 1)
        .unwrap()
        .side;
    let alternate = f
        .links
        .iter()
        .find(|l| l.from == 3 && l.to == 1)
        .unwrap()
        .side;
    let worker = node.clone();
    let first_wire = wire.clone();
    let join = std::thread::spawn(move || worker.rx_packed_from_side(&first_wire, parent));
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let duplicate = node.rx_packed_from_side(&wire, alternate);
    let accepted = node
        .state
        .lock()
        .reliable_return_routes
        .get(&id)
        .is_some_and(|route| route.local_admission_completed);
    let stop_ep = sedsnet::config::register_endpoint("GENERIC_CYCLE_STOP_ENDPOINT", false).unwrap();
    let stop_ty = sedsnet::config::register_data_type_with_description(
        "GENERIC_CYCLE_STOP",
        "",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[stop_ep],
        ReliableMode::Ordered,
        200,
    )
    .unwrap();
    node.enable_network_variable(stop_ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();
    let stop_count = Arc::new(AtomicU64::new(0));
    let count = stop_count.clone();
    node.on_network_variable_update(stop_ty, move |_| {
        count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    })
    .unwrap();
    let stop =
        sedsnet::packet::Packet::new(stop_ty, &[stop_ep], "writer", 99, Arc::<[u8]>::from([1]))
            .unwrap()
            .with_nonce(42);
    let (stop_tx, stop_rx) = std::sync::mpsc::sync_channel(1);
    let stop_node = node.clone();
    let stop_join =
        std::thread::spawn(move || stop_tx.send(stop_node.rx_from_side(&stop, parent)).unwrap());
    let stop_result = stop_rx.recv_timeout(std::time::Duration::from_secs(2));
    // Fill beyond the return-route cap while the callback is held: its admission
    // row is pinned, all unrelated fixture leases retire immediately.
    let token = node
        .state
        .lock()
        .reliable_return_routes
        .get(&id)
        .unwrap()
        .local_admission_token;
    for extra in 1..super::super::runtime_reliable_max_return_routes() + 17 {
        assert!(node.note_reliable_return_route(parent, id.wrapping_add(extra as u64)));
    }
    {
        let state = node.state.lock();
        assert_eq!(
            state
                .reliable_return_routes
                .get(&id)
                .unwrap()
                .local_admission_token,
            token
        );
        assert!(
            state.reliable_return_routes.len()
                <= super::super::runtime_reliable_max_return_routes()
        );
    }
    release_tx.send(()).unwrap();
    assert!(join.join().unwrap().is_err());
    stop_join.join().unwrap();
    assert!(stop_result.unwrap().is_ok());
    assert_eq!(stop_count.load(Ordering::Relaxed), 1);
    eprintln!(
        "concurrent duplicate_result={duplicate:?} accepted_while_callback_pending={accepted}"
    );
    assert!(
        !accepted,
        "a pending/rejected required callback cannot be certified by a duplicate cache hit"
    );
}

#[test]
fn cycle_multiple_backedges_keep_all_owner_deadline() {
    for reverse in [false, true] {
        let mut f = cycle_fixture(&[(0, 1), (1, 2), (2, 3), (3, 1), (1, 4), (4, 5), (5, 1)]);
        if reverse {
            f.links.reverse();
        }
        f.publish(1, 1);
        f.pump(100, 500);
        assert_eq!(f.callbacks.load(Ordering::Relaxed), 1);
        assert_eq!(f.errors, 0);
        assert!(
            f.routers
                .iter()
                .all(|r| !r.has_pending_reliable_tx_type(f.ty))
        );
    }
}
