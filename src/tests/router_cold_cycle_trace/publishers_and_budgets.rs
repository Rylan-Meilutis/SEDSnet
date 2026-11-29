//! Receipt binding, publisher obligations and route budgets.

use super::*;

#[test]
fn cycle_edge_receipt_requires_exact_target_source_and_crc_binding() {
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
    let packet = sedsnet::wire_format::unpack_packet(&body).unwrap();
    // Reconstruct an unfrozen source identity: the production attach helper
    // intentionally preserves an already frozen cohort instead of retargeting.
    let packet = sedsnet::packet::Packet::new(
        packet.data_type(),
        packet.endpoints(),
        packet.sender(),
        packet.timestamp(),
        Arc::<[u8]>::from(packet.payload()),
    )
    .unwrap()
    .with_nonce(packet.nonce());
    let wrong_target = Router::sender_hash(f.routers[2].sender().as_ref());
    let retargeted = f.routers[0]
        .attach_wire_contract_to_item(super::super::RouterItem::Packet(packet), &[wrong_target])
        .unwrap();
    let wire = match retargeted {
        super::super::RouterItem::Packed(b) => b.to_vec(),
        super::super::RouterItem::Packet(p) => sedsnet::wire_format::pack_packet(&p).to_vec(),
    };
    assert_eq!(
        sedsnet::wire_format::packet_id_from_wire(&wire).unwrap(),
        id
    );
    f.routers[1].rx_packed_from_side(&wire, held.side).unwrap();
    assert_eq!(ack_count(&f, 1, id), 0);
    let wrong =
        sedsnet::packet::Packet::new(f.ty, &[f.ep], "other-writer", 99, Arc::<[u8]>::from([1]))
            .unwrap()
            .with_nonce(1);
    let local = Router::sender_hash(f.routers[1].sender().as_ref());
    let data = f.routers[0]
        .attach_wire_contract_to_item(super::super::RouterItem::Packet(wrong), &[local])
        .unwrap();
    let fault = super::super::RouterRxItem {
        src: Some(held.side),
        data,
        priority: 254,
    };
    // Internal-key fault injection: ordinary RX computes its key from the wire.
    // Even with a deliberately wrong key, a different retained publisher source
    // cannot authorize a receipt for this original owner.
    f.routers[1]
        .queue_duplicate_proxy_edge_receipt(&fault, id)
        .unwrap();
    assert_eq!(ack_count(&f, 1, id), 0);
    let mut damaged = body;
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    // A damaged CRC is refused where the frame enters; internal receipt
    // bookkeeping only ever sees admitted frames.
    assert!(matches!(
        f.routers[1].rx_packed_from_side(&damaged, held.side),
        Err(sedsnet::TelemetryError::Unpack("crc32 mismatch"))
    ));
    assert_eq!(ack_count(&f, 1, id), 0);
    {
        let state = f.routers[1].state.lock();
        // Only the segment receipt sent on acceptance completed it.
        assert!(
            state
                .reliable_return_routes
                .get(&id)
                .unwrap()
                .delivery_completed
        );
        // Router 2 acknowledged as a segment proxy; router 3's receipt is
        // behind the held back edge.
        assert_eq!(
            state
                .end_to_end_reliable_tx
                .get(&id)
                .unwrap()
                .pending_destinations
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![Router::sender_hash(f.routers[3].sender().as_ref())]
        );
    }
}

#[test]
fn cycle_original_publisher_is_not_a_downstream_obligation() {
    let mut f = cycle_fixture(&[(0, 1), (1, 2), (2, 0), (2, 3)]);
    f.publish(1, 1);
    let id = owner_id(&f);
    let publisher = Router::sender_hash(f.routers[0].sender().as_ref());
    f.pump(100, 1);
    let mut publisher_owed = false;
    for (i, node) in f.routers.iter().enumerate() {
        let state = node.state.lock();
        if let Some(owner) = state.end_to_end_reliable_tx.get(&id) {
            eprintln!(
                "PUBLISHER_CYCLE at100 node={i} pending={:?}",
                owner.pending_destinations
            );
            publisher_owed |= owner.pending_destinations.contains_key(&publisher);
        }
    }
    f.pump(101, 499);
    let pending: Vec<_> = f
        .routers
        .iter()
        .map(|node| node.state.lock().end_to_end_reliable_tx.contains_key(&id))
        .collect();
    eprintln!(
        "PUBLISHER_CYCLE publisher_owed={publisher_owed} pending_at500={pending:?} target_callbacks={} errors={}",
        f.callbacks.load(Ordering::Relaxed),
        f.errors
    );
    assert_eq!(f.callbacks.load(Ordering::Relaxed), 1);
    assert!(
        pending.iter().all(|p| !*p),
        "the original source echo cannot own an unfulfillable child receipt"
    );
    assert!(
        !publisher_owed,
        "the origin must not become a child of its own forwarded observation"
    );
}

#[test]
fn cycle_assigned_compact_known_publisher_closes_without_self_replay() {
    let mut f = cycle_fixture(&[(0, 1), (1, 2), (2, 0), (2, 3)]);
    let assigned = 0x1357_2468;
    f.routers[0]
        .set_address_assignment(super::super::AddressAssignmentMode::Static(assigned))
        .unwrap();
    f.pump(100, 200);
    assert_eq!(f.routers[0].current_address(), assigned);
    for node in [1, 2] {
        assert_eq!(
            f.routers[node]
                .resolve_address(assigned)
                .unwrap()
                .hostname
                .as_ref(),
            "writer"
        );
    }
    let now = f.clock.load(Ordering::Relaxed);
    let packet = sedsnet::packet::Packet::new(
        f.ty,
        &[f.ep],
        &format!("@addr:{assigned}"),
        now,
        Arc::<[u8]>::from([1]),
    )
    .unwrap()
    .with_nonce(47);
    let id = packet.packet_id();
    let original = packet.clone();
    f.routers[0].on_network_variable_update(f.ty,move |received|{
        eprintln!("ASSIGNED_OBSERVATION id_same={} sender_original={} sender_received={} time_same={} nonce_same={} payload_same={} endpoints_same={} targets_original={:?} targets_received={:?}",original.packet_id()==received.packet_id(),original.sender(),received.sender(),original.timestamp()==received.timestamp(),original.nonce()==received.nonce(),original.payload()==received.payload(),original.endpoints()==received.endpoints(),original.wire_target_senders(),received.wire_target_senders());Ok(())
    }).unwrap();
    f.routers[0].set_network_variable(packet).unwrap();
    eprintln!(
        "ASSIGNED_SOURCE callback_after_set={}",
        f.observer_callbacks[0].load(Ordering::Relaxed)
    );
    f.routers[0].process_all_queues_with_timeout(0).unwrap();
    eprintln!(
        "ASSIGNED_SOURCE callback_after_local_dispatch={}",
        f.observer_callbacks[0].load(Ordering::Relaxed)
    );
    f.pump(now + 1, 500);
    eprintln!(
        "ASSIGNED_SOURCE callback_after_air={} pending={:?}",
        f.observer_callbacks[0].load(Ordering::Relaxed),
        f.routers
            .iter()
            .map(|node| node.state.lock().end_to_end_reliable_tx.contains_key(&id))
            .collect::<Vec<_>>()
    );
    assert_eq!(f.callbacks.load(Ordering::Relaxed), 1);
    assert_eq!(
        f.observer_callbacks[0].load(Ordering::Relaxed),
        0,
        "self source echo remains suppressed"
    );
    assert!(
        f.routers
            .iter()
            .all(|node| !node.state.lock().end_to_end_reliable_tx.contains_key(&id))
    );
    assert_eq!(f.errors, 0);
}

#[test]
fn cycle_publisher_filter_preserves_frozen_unknown_and_collision_owners() {
    let f = cycle_fixture(&[(0, 1), (1, 2), (2, 0), (2, 3)]);
    let node = &f.routers[2];
    let parent = f
        .links
        .iter()
        .find(|l| l.from == 1 && l.to == 2)
        .unwrap()
        .side;
    let writer = Router::sender_hash("writer");
    let leaf = Router::sender_hash(f.routers[3].sender().as_ref());
    let make = |sender: &str| {
        sedsnet::packet::Packet::new(f.ty, &[f.ep], sender, 99, Arc::<[u8]>::from([1]))
            .unwrap()
            .with_nonce(48)
    };
    let named = make("writer");
    {
        let state = node.state.lock();
        let selected = node
            .expected_end_to_end_destinations_locked(
                &state,
                &super::super::RouterItem::Packet(named.clone()),
                Some(parent),
                true,
                true,
            )
            .unwrap();
        assert!(!selected.contains_key(&writer));
        assert!(selected.contains_key(&leaf));
    }
    let frozen = f.routers[0]
        .attach_wire_contract_to_item(super::super::RouterItem::Packet(named), &[writer, leaf])
        .unwrap();
    {
        let state = node.state.lock();
        let selected = node
            .expected_end_to_end_destinations_locked(&state, &frozen, Some(parent), true, false)
            .unwrap();
        assert!(selected.contains_key(&writer));
        assert!(selected.contains_key(&leaf));
    }
    let unknown = 0xdead_beefu32;
    {
        let state = node.state.lock();
        assert!(Router::hostname_for_address_borrowed_locked(&state, unknown).is_none());
    }
    for packed in [false, true] {
        let pkt = make(&format!("@addr:{unknown}"));
        let data = if packed {
            super::super::RouterItem::Packed(crate::shared_bytes::convert(
                sedsnet::wire_format::pack_packet(&pkt),
            ))
        } else {
            super::super::RouterItem::Packet(pkt)
        };
        let state = node.state.lock();
        let selected = node
            .expected_end_to_end_destinations_locked(&state, &data, Some(parent), true, true)
            .unwrap();
        assert!(selected.contains_key(&writer));
        assert!(selected.contains_key(&leaf));
    }
    let (a, b) = ("cycle-collision-90789", "cycle-collision-91958");
    let address = crate::packet::sender_address_u32(a);
    assert_eq!(address, crate::packet::sender_address_u32(b));
    assert_ne!(Router::sender_hash(a), Router::sender_hash(b));
    {
        let mut state = node.state.lock();
        state.address_by_value.remove(&address);
        let other = f
            .links
            .iter()
            .find(|l| l.from == 0 && l.to == 2)
            .unwrap()
            .side;
        let route = state.discovery_routes.get_mut(&other).unwrap();
        for name in [a, b] {
            route.announcers.insert(
                name.to_string(),
                Box::new(super::super::DiscoverySenderState {
                    reachable_network_variables: vec![f.ty],
                    last_seen_ms: 99,
                    ..Default::default()
                }),
            );
        }
        assert!(Router::hostname_for_address_borrowed_locked(&state, address).is_none());
    }
    for packed in [false, true] {
        let pkt = make(&format!("@addr:{address}"));
        let data = if packed {
            super::super::RouterItem::Packed(crate::shared_bytes::convert(
                sedsnet::wire_format::pack_packet(&pkt),
            ))
        } else {
            super::super::RouterItem::Packet(pkt)
        };
        let state = node.state.lock();
        let selected = node
            .expected_end_to_end_destinations_locked(&state, &data, Some(parent), true, true)
            .unwrap();
        assert!(selected.contains_key(&Router::sender_hash(a)));
        assert!(selected.contains_key(&Router::sender_hash(b)));
        assert!(selected.contains_key(&leaf));
    }
}

#[test]
fn cycle_incremental_route_budget_refusal_leaks_no_admission_or_receipt() {
    let f = cycle_fixture(&[(0, 1), (1, 2)]);
    let node = &f.routers[1];
    let side = f
        .links
        .iter()
        .find(|l| l.from == 0 && l.to == 1)
        .unwrap()
        .side;
    let packet = sedsnet::packet::Packet::new(f.ty, &[f.ep], "writer", 99, Arc::<[u8]>::from([1]))
        .unwrap()
        .with_nonce(50);
    let id = packet.packet_id();
    let data = f.routers[0]
        .attach_wire_contract_to_item(
            super::super::RouterItem::Packet(packet),
            &[Router::sender_hash(node.sender().as_ref())],
        )
        .unwrap();
    let wire = match data {
        super::super::RouterItem::Packed(b) => b.to_vec(),
        super::super::RouterItem::Packet(p) => sedsnet::wire_format::pack_packet(&p).to_vec(),
    };
    let (used, count, sequence, queue, budget) = {
        let mut state = node.state.lock();
        let saved = (
            state.shared_queue_bytes_used(),
            state.reliable_return_routes.len(),
            state.local_admission_sequence,
            state.transmit_queue.len(),
            state.memory.max_queue_budget,
        );
        state.memory.max_queue_budget =
            saved.0 + super::super::RELIABLE_RETURN_ROUTE_EXTRA_LOGICAL_BYTES - 1;
        saved
    };
    assert!(node.rx_packed_from_side(&wire, side).is_err());
    {
        let state = node.state.lock();
        assert_eq!(state.shared_queue_bytes_used(), used);
        assert_eq!(state.reliable_return_routes.len(), count);
        assert!(!state.reliable_return_routes.contains_key(&id));
        assert_eq!(state.local_admission_sequence, sequence);
        assert_eq!(state.transmit_queue.len(), queue);
    }
    assert_eq!(f.observer_callbacks[1].load(Ordering::Relaxed), 0);
    assert_eq!(ack_count(&f, 1, id), 0);
    assert!(node.cached_managed_variable(f.ty).is_none());
    // Exact headroom admits the logical record; renewing it requires no second
    // charge even when the budget is precisely the already-used amount.
    {
        node.state.lock().memory.max_queue_budget =
            used + super::super::RELIABLE_RETURN_ROUTE_EXTRA_LOGICAL_BYTES;
    }
    let guard = node
        .begin_reliable_local_admission(side, id)
        .unwrap()
        .unwrap();
    drop(guard);
    let exact = node.state.lock().shared_queue_bytes_used();
    assert_eq!(
        exact,
        used + super::super::RELIABLE_RETURN_ROUTE_EXTRA_LOGICAL_BYTES
    );
    node.state.lock().memory.max_queue_budget = exact;
    let guard = node
        .begin_reliable_local_admission(side, id)
        .unwrap()
        .unwrap();
    drop(guard);
    assert_eq!(node.state.lock().shared_queue_bytes_used(), exact);
    node.state.lock().memory.max_queue_budget = budget;
}

#[test]
fn cycle_full_return_route_window_reuses_charge_without_growth() {
    let f = cycle_fixture(&[(0, 1)]);
    let node = &f.routers[1];
    let side = f
        .links
        .iter()
        .find(|l| l.from == 0 && l.to == 1)
        .unwrap()
        .side;
    let cap = super::super::runtime_reliable_max_return_routes().max(1);
    for id in 1..=cap {
        let guard = node
            .begin_reliable_local_admission(side, id as u64)
            .unwrap()
            .unwrap();
        drop(guard);
    }
    let (used, budget) = {
        let mut state = node.state.lock();
        assert_eq!(state.reliable_return_routes.len(), cap);
        let saved = (
            state.shared_queue_bytes_used(),
            state.memory.max_queue_budget,
        );
        state.memory.max_queue_budget = saved.0;
        saved
    };
    let guard = node
        .begin_reliable_local_admission(side, u64::MAX - 1)
        .unwrap()
        .unwrap();
    drop(guard);
    {
        let mut state = node.state.lock();
        assert_eq!(state.shared_queue_bytes_used(), used);
        assert_eq!(state.reliable_return_routes.len(), cap);
        assert!(
            state
                .reliable_return_routes
                .values()
                .all(|route| route.local_admission_token == 0)
        );
        state.memory.max_queue_budget = budget;
    }
}
