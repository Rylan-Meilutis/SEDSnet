//! Managed refresh across direct, proxy, branch and multihop paths; grant handling.

use super::*;

#[test]
fn generic_managed_refresh_direct() {
    let mut f = committed("direct", &[(0, 1)], false);
    invalidate_request_and_assert(&mut f);
    assert_eq!(f.errors, 0);
}

#[test]
fn generic_managed_refresh_proxy() {
    let mut f = committed("proxy", &[(0, 1), (1, 2)], false);
    invalidate_request_and_assert(&mut f);
    assert_eq!(f.errors, 0);
}

#[test]
fn generic_managed_refresh_branch() {
    let mut f = committed("branch", &[(0, 1), (1, 2), (1, 3)], false);
    let untouched = f.routers[2].cached_managed_variable(f.ty).unwrap();
    invalidate_request_and_assert(&mut f);
    assert_eq!(
        f.routers[2].cached_managed_variable(f.ty).unwrap(),
        untouched
    );
    assert_eq!(f.errors, 0);
}

#[test]
fn generic_managed_refresh_multihop() {
    let mut f = committed("multihop", &[(0, 1), (1, 2), (2, 3)], false);
    invalidate_request_and_assert(&mut f);
    assert_eq!(f.errors, 0);
}

#[test]
fn generic_managed_rejected_callback_invalidation_retries() {
    for (name, edges) in [
        ("direct_reject", vec![(0, 1)]),
        ("proxy_reject", vec![(0, 1), (1, 2)]),
    ] {
        let f = committed(name, &edges, true);
        assert_eq!(f.errors, 1);
        assert_eq!(f.callbacks.load(Ordering::Relaxed), 2);
    }
}

#[test]
fn generic_managed_fresh_revision_crosses_completed_proxy() {
    let mut f = committed("fresh", &[(0, 1), (1, 2)], false);
    let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
    f.publish(2, 2);
    f.pump(400, 300);
    for r in &f.routers {
        let value = r.cached_managed_variable(f.ty).unwrap();
        assert_ne!(value.packet_id(), original.packet_id());
        assert_eq!(value.timestamp(), 399);
        assert_eq!(value.payload(), [2]);
        assert!(!r.has_pending_reliable_tx_type(f.ty));
    }
}

fn initial_ack(f: &Fixture, id: u64) -> Vec<u8> {
    f.frames
        .iter()
        .find_map(|(from, to, bytes)| {
            if *from != 2 || *to != 1 {
                return None;
            }
            let packet = crate::wire_format::unpack_packet(bytes).ok()?;
            (packet.data_type() == DataType::ReliableAck && packet.payload() == id.to_le_bytes())
                .then(|| bytes.clone())
        })
        .expect("initial leaf delivery must have a real old owner receipt")
}

#[test]
fn generic_managed_refresh_hop_survives_old_ack_and_transport_refusal() {
    let mut f = committed("old_ack_busy", &[(0, 1), (1, 2)], false);
    let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
    let old_ack = initial_ack(&f, original.packet_id());
    let ingress = f
        .links
        .iter()
        .find(|l| l.from == 2 && l.to == 1)
        .unwrap()
        .side;
    assert!(f.routers[2].invalidate_network_variable_cache(f.ty));
    assert!(
        f.routers[2]
            .get_network_variable(f.ty, None)
            .unwrap()
            .is_none()
    );
    f.pump(400, 3);
    assert_eq!(
        hops(&f, original.packet_id()),
        1,
        "reply must have actual shared-budget queue ownership before its transport callback"
    );
    assert_eq!(
        pending_grants(&f),
        0,
        "grant consumed only after hop admission"
    );
    assert!(
        !f.routers[1]
            .state
            .lock()
            .end_to_end_reliable_tx
            .values()
            .any(|owner| Router::item_data_type(&owner.data).ok() == Some(f.ty)),
        "no fabricated new frozen reader cohort"
    );
    f.routers[1].rx_packed_from_side(&old_ack, ingress).unwrap();
    assert_eq!(
        hops(&f, original.packet_id()),
        1,
        "old final ACK cannot retire a new ToSide hop"
    );
    f.links
        .iter()
        .find(|l| l.from == 1 && l.to == 2)
        .unwrap()
        .blocked
        .store(true, Ordering::Relaxed);
    f.pump(403, 3);
    assert!(f.routers[2].cached_managed_variable(f.ty).is_none());
    assert_eq!(
        hops(&f, original.packet_id()),
        1,
        "busy callback retains its exact original observation"
    );
    f.routers[1].rx_packed_from_side(&old_ack, ingress).unwrap();
    assert_eq!(hops(&f, original.packet_id()), 1);
    f.links
        .iter()
        .find(|l| l.from == 1 && l.to == 2)
        .unwrap()
        .blocked
        .store(false, Ordering::Relaxed);
    f.pump(406, 200);
    let restored = f.routers[2].cached_managed_variable(f.ty).unwrap();
    assert_eq!(restored.packet_id(), original.packet_id());
    assert_eq!(restored.timestamp(), 99);
    assert_eq!(hops(&f, original.packet_id()), 0);
    assert!(!f.routers[1].can_write_managed_variable(f.ty));
    assert!(!f.routers[2].can_write_managed_variable(f.ty));
}

#[test]
fn generic_managed_refresh_no_get_does_not_bypass_completed_duplicate() {
    let mut f = committed("no_get", &[(0, 1), (1, 2)], false);
    let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
    assert!(f.routers[2].invalidate_network_variable_cache(f.ty));
    let upstream = f
        .links
        .iter()
        .find(|l| l.from == 0 && l.to == 1)
        .unwrap()
        .side;
    let packet = crate::wire_format::pack_packet(&original);
    f.routers[1].rx_packed_from_side(&packet, upstream).unwrap();
    f.pump(400, 200);
    assert!(f.routers[2].cached_managed_variable(f.ty).is_none());
    assert_eq!(hops(&f, original.packet_id()), 0);
}

#[test]
fn generic_managed_refresh_duplicate_request_and_observation_are_bounded() {
    let mut f = committed("repeated", &[(0, 1), (1, 2)], false);
    invalidate_request_and_assert(&mut f);
    let before = f.callbacks.load(Ordering::Relaxed);
    let request = f
        .frames
        .iter()
        .find_map(|(from, to, b)| {
            (*from == 2
                && *to == 1
                && crate::wire_format::peek_envelope(b)
                    .is_ok_and(|e| e.ty == DataType::ManagedVariableRequest))
            .then(|| b.clone())
        })
        .unwrap();
    let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
    let value = crate::wire_format::pack_packet(&original);
    let down = f
        .links
        .iter()
        .find(|l| l.from == 2 && l.to == 1)
        .unwrap()
        .side;
    let up = f
        .links
        .iter()
        .find(|l| l.from == 0 && l.to == 1)
        .unwrap()
        .side;
    let before_frames = f
        .frames
        .iter()
        .filter(|(from, to, b)| {
            *from == 1
                && *to == 2
                && crate::wire_format::peek_envelope(b).is_ok_and(|e| e.ty == f.ty)
        })
        .count();
    for _ in 0..32 {
        f.routers[1].rx_packed_from_side(&request, down).unwrap();
        f.routers[1].rx_packed_from_side(&value, up).unwrap();
    }
    f.pump(5400, 200);
    assert_eq!(pending_grants(&f), 0);
    assert_eq!(hops(&f, original.packet_id()), 0);
    assert_eq!(f.callbacks.load(Ordering::Relaxed), before);
    assert_eq!(
        f.frames
            .iter()
            .filter(|(from, to, b)| *from == 1
                && *to == 2
                && crate::wire_format::peek_envelope(b).is_ok_and(|e| e.ty == f.ty))
            .count(),
        before_frames,
        "replayed request IDs cannot mint more hop sends"
    );
}

#[test]
fn generic_managed_refresh_grant_cancels_on_different_revision() {
    let mut f = committed("changed", &[(0, 1), (1, 2)], false);
    let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
    assert!(f.routers[2].invalidate_network_variable_cache(f.ty));
    f.routers[2].get_network_variable(f.ty, None).unwrap();
    f.pump(400, 2);
    assert_eq!(pending_grants(&f), 1);
    let upstream = f
        .links
        .iter()
        .find(|l| l.from == 0 && l.to == 1)
        .unwrap()
        .side;
    let newer = crate::packet::Packet::new(f.ty, &[f.ep], "writer", 401, Arc::<[u8]>::from([2]))
        .unwrap()
        .with_nonce(2);
    f.routers[1].rx_from_side(&newer, upstream).unwrap();
    assert_eq!(
        pending_grants(&f),
        0,
        "new revision invalidates, never counts as the owed unchanged response"
    );
    f.routers[1]
        .rx_packed_from_side(&crate::wire_format::pack_packet(&original), upstream)
        .unwrap();
    assert_eq!(hops(&f, original.packet_id()), 0);
    f.pump(402, 200);
    assert_eq!(
        f.routers[2]
            .cached_managed_variable(f.ty)
            .unwrap()
            .payload(),
        [2]
    );
}

#[test]
fn generic_managed_refresh_shared_admission_refusal_keeps_grant() {
    let mut f = committed("shared_refusal", &[(0, 1), (1, 2)], false);
    let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
    assert!(f.routers[2].invalidate_network_variable_cache(f.ty));
    f.routers[2].get_network_variable(f.ty, None).unwrap();
    f.pump(400, 2);
    assert_eq!(pending_grants(&f), 1);
    // Fault injection at the exact shared-admission boundary; no public budget
    // policy is changed by production code or relaxed by this test.
    let limit = {
        let mut state = f.routers[1].state.lock();
        let old = state.memory.max_queue_budget;
        state.memory.max_queue_budget = 0;
        old
    };
    f.pump(402, 1);
    f.routers[1].state.lock().memory.max_queue_budget = limit;
    assert_eq!(f.errors, 1);
    assert_eq!(pending_grants(&f), 1);
    assert_eq!(hops(&f, original.packet_id()), 0);
    let (_, _, reply) = f
        .frames
        .iter()
        .find(|(from, to, b)| {
            *from == 0
                && *to == 1
                && crate::wire_format::peek_envelope(b).is_ok_and(|e| e.ty == f.ty)
                && crate::wire_format::peek_envelope(b)
                    .unwrap()
                    .target_senders
                    .is_empty()
        })
        .cloned()
        .unwrap();
    let upstream = f
        .links
        .iter()
        .find(|l| l.from == 0 && l.to == 1)
        .unwrap()
        .side;
    f.routers[1].rx_packed_from_side(&reply, upstream).unwrap();
    assert_eq!(hops(&f, original.packet_id()), 1);
    assert_eq!(pending_grants(&f), 0);
    f.pump(403, 200);
    assert_eq!(
        f.routers[2]
            .cached_managed_variable(f.ty)
            .unwrap()
            .packet_id(),
        original.packet_id()
    );
}

#[test]
fn generic_managed_refresh_wrong_ingress_does_not_consume_grant() {
    let mut f = committed("wrong_ingress", &[(0, 1), (1, 2)], false);
    let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
    assert!(f.routers[2].invalidate_network_variable_cache(f.ty));
    f.routers[2].get_network_variable(f.ty, None).unwrap();
    f.pump(400, 2);
    assert_eq!(pending_grants(&f), 1);
    let downstream = f
        .links
        .iter()
        .find(|l| l.from == 2 && l.to == 1)
        .unwrap()
        .side;
    f.routers[1]
        .rx_packed_from_side(&crate::wire_format::pack_packet(&original), downstream)
        .unwrap();
    assert_eq!(pending_grants(&f), 1);
    assert_eq!(hops(&f, original.packet_id()), 0);
    f.pump(402, 200);
    assert_eq!(
        f.routers[2]
            .cached_managed_variable(f.ty)
            .unwrap()
            .packet_id(),
        original.packet_id()
    );
}

#[test]
fn generic_managed_refresh_lease_and_clock_backstep_cannot_rearm() {
    for rollback in [false, true] {
        let mut f = committed("expired", &[(0, 1), (1, 2)], false);
        let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
        assert!(f.routers[2].invalidate_network_variable_cache(f.ty));
        f.routers[2].get_network_variable(f.ty, None).unwrap();
        f.pump(400, 2);
        assert_eq!(pending_grants(&f), 1);
        f.clock.store(
            if rollback {
                398
            } else {
                401 + super::super::DISCOVERY_ROUTE_TTL_MS + 1
            },
            Ordering::Relaxed,
        );
        let upstream = f
            .links
            .iter()
            .find(|l| l.from == 0 && l.to == 1)
            .unwrap()
            .side;
        f.routers[1]
            .rx_packed_from_side(&crate::wire_format::pack_packet(&original), upstream)
            .unwrap();
        assert_eq!(pending_grants(&f), 0);
        assert_eq!(hops(&f, original.packet_id()), 0);
    }
}

#[test]
fn generic_managed_refresh_same_source_identity_does_not_reapply_warm_observers() {
    let mut f = committed("observers", &[(0, 1), (1, 2), (1, 3)], false);
    let before: Vec<_> = f
        .observer_callbacks
        .iter()
        .map(|n| n.load(Ordering::Relaxed))
        .collect();
    invalidate_request_and_assert(&mut f);
    let after: Vec<_> = f
        .observer_callbacks
        .iter()
        .map(|n| n.load(Ordering::Relaxed))
        .collect();
    assert_eq!(
        after, before,
        "source packet unchanged; transport recipient metadata is not a new application value"
    );
}
