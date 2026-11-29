//! Egress completion audit, retry tracker and handoff retry clock.

use super::*;

// Read-only completion-evidence audit. No production query/pruning API.
#[test]
fn egress_completion_audit_authoritative_local_receipt_leaves_no_completion_cache() {
    let f = setup("EGRESS_LOCAL_COMPLETION_AUDIT");
    publish(&f);
    let id = *f
        .router
        .state
        .lock()
        .end_to_end_reliable_tx
        .keys()
        .next()
        .unwrap();
    let target = Router::new_with_clock(
        RouterConfig::new([EndpointHandler::new_packet_handler(f.ep, |_| Ok(()))])
            .with_sender("FC"),
        Box::new(|| 0),
    );
    let receipts = Arc::new(Mutex::new(Vec::<Arc<[u8]>>::new()));
    let out = receipts.clone();
    let side = target.add_side_packed("return", move |w| {
        out.lock().unwrap().push(Arc::from(w));
        Ok(())
    });
    for wire in f.frames.lock().unwrap().iter() {
        target.rx_packed_from_side(wire, side).unwrap();
    }
    target.dispatch_tx_queue_with_timeout(0).unwrap();
    for receipt in receipts.lock().unwrap().iter() {
        f.router.rx_packed_from_side(receipt, f.side).unwrap();
    }
    let state = f.router.state.lock();
    assert!(!state.end_to_end_reliable_tx.contains_key(&id));
    assert!(
        state
            .forwarded_receipts
            .as_ref()
            .is_none_or(|cache| !cache.destinations.contains_key(&id)),
        "local publisher completion does not populate forwarding-receipt cache"
    );
    assert!(
        !state
            .reliable_return_routes
            .get(&id)
            .is_some_and(|route| route.delivery_completed),
        "local application-delivery marker is not publisher all-owner completion"
    );
}

#[test]
fn egress_completion_audit_timeout_has_same_absent_parent_and_receipt_cache() {
    let f = setup("EGRESS_TIMEOUT_AUDIT");
    publish(&f);
    let id = *f
        .router
        .state
        .lock()
        .end_to_end_reliable_tx
        .keys()
        .next()
        .unwrap();
    f.router
        .state
        .lock()
        .end_to_end_reliable_tx
        .get_mut(&id)
        .unwrap()
        .retries = runtime_reliable_max_retries();
    f.now
        .store(runtime_reliable_retransmit_ms(), Ordering::SeqCst);
    let _ = f.router.process_end_to_end_reliable_timeouts();
    let state = f.router.state.lock();
    assert!(!state.end_to_end_reliable_tx.contains_key(&id));
    assert!(
        state
            .forwarded_receipts
            .as_ref()
            .is_none_or(|cache| !cache.destinations.contains_key(&id))
    );
    assert!(
        !state
            .reliable_return_routes
            .get(&id)
            .is_some_and(|route| route.delivery_completed)
    );
}

#[test]
fn egress_completion_audit_packet_id_does_not_bind_frozen_owner_contract() {
    let f = setup("EGRESS_CONTRACT_AUDIT");
    let p = |targets: Vec<u64>| {
        Packet::new_with_wire_contract(
            f.ty,
            &[f.ep],
            "GS",
            123,
            7,
            Arc::from([1u8]),
            Some(crate::config::get_message_meta(f.ty).element),
            targets.into(),
        )
        .unwrap()
    };
    let first = p(vec![Router::sender_hash("FC")]);
    let changed = p(vec![Router::sender_hash("RF"), Router::sender_hash("FC")]);
    assert_eq!(first.packet_id(), changed.packet_id());
    assert_ne!(first.wire_target_senders(), changed.wire_target_senders());
    assert_ne!(
        wire_format::pack_packet(&first),
        wire_format::pack_packet(&changed)
    );
}

fn completion_actual_receipts(f: &Fixture, sender: &str, wire: &[u8]) -> Vec<Arc<[u8]>> {
    let receiver = Router::new_with_clock(
        RouterConfig::new([EndpointHandler::new_packet_handler(f.ep, |_| Ok(()))])
            .with_sender(sender),
        Box::new(|| 0),
    );
    let receipts = Arc::new(Mutex::new(Vec::<Arc<[u8]>>::new()));
    let output = receipts.clone();
    let side = receiver.add_side_packed("return", move |wire| {
        if wire_format::peek_envelope(wire).is_ok_and(|env| env.ty == DataType::ReliableAck) {
            output.lock().unwrap().push(Arc::from(wire));
        }
        Ok(())
    });
    receiver.rx_packed_from_side(wire, side).unwrap();
    receiver.dispatch_tx_queue_with_timeout(0).unwrap();
    let result = receipts.lock().unwrap().clone();
    assert!(
        !result.is_empty(),
        "actual successful owner must generate a receipt"
    );
    result
}

fn tracked_fixture(admit: bool) -> (Fixture, RetryTracker, Arc<Mutex<Vec<PackedWriteLease>>>) {
    let f = setup("INTERNAL_TRACKER");
    f.router.remove_side(f.side).unwrap();
    let leases = Arc::new(Mutex::new(Vec::new()));
    let out = leases.clone();
    let frames = f.frames.clone();
    let ty = f.ty;
    let behavior = f.mode.clone();
    let (side, tracker) = f
        .router
        .add_side_packed_leased_with_priority_and_options(
            "radio",
            move |lease, _| {
                if wire_format::peek_envelope(lease.bytes()).is_ok_and(|env| env.ty == ty) {
                    if behavior.load(Ordering::SeqCst) == 0 {
                        return Err(TelemetryError::Io("side tx busy"));
                    }
                    if admit {
                        lease.admit()?;
                    }
                    frames.lock().unwrap().push(Arc::from(lease.bytes()));
                    out.lock().unwrap().push(lease);
                }
                Ok(())
            },
            RouterSideOptions {
                reliable_enabled: false,
                header_template_enabled: false,
                ..Default::default()
            },
            RetryTrackerLimits::default(),
        )
        .unwrap();
    assert_eq!(side, f.side);
    let topology = build_discovery_topology(
        "FC",
        0,
        &[TopologyBoardNode {
            sender_id: "FC".into(),
            reachable_endpoints: vec![f.ep],
            reachable_timesync_sources: vec![],
            connections: vec!["GS".into()],
        }],
    )
    .unwrap();
    f.router.rx_from_side(&topology, side).unwrap();
    f.router.clear_tx_queue();
    (f, tracker, leases)
}

fn next_tracked_retry(f: &Fixture) {
    f.now
        .fetch_add(runtime_reliable_retransmit_ms(), Ordering::SeqCst);
    f.router.process_end_to_end_reliable_timeouts().unwrap();
    f.router.dispatch_tx_queue_with_timeout(0).unwrap();
}

fn finish_tracked(f: &Fixture, wire: &[u8]) {
    for receipt in completion_actual_receipts(f, "FC", wire) {
        f.router.rx_packed_from_side(&receipt, f.side).unwrap();
    }
}

#[test]
fn tracker_final_owner_retires_only_sdk_retry_after_physical_drain() {
    let (f, _tracker, leases) = tracked_fixture(true);
    publish(&f);
    let first = leases.lock().unwrap()[0].clone();
    assert_eq!(first.try_start(), WriteStart::Ready);
    first.report_drained().unwrap();
    next_tracked_retry(&f);
    let retry = leases.lock().unwrap().last().unwrap().clone();
    finish_tracked(&f, first.bytes());
    assert!(retry.discard_if_retired());
    assert_eq!(retry.try_start(), WriteStart::Retired);
    assert_eq!(first.try_start(), WriteStart::Ready);
}

#[test]
fn tracker_first_unknown_and_started_retries_are_retained() {
    for drained in [false, true] {
        let (f, _t, leases) = tracked_fixture(true);
        publish(&f);
        let first = leases.lock().unwrap()[0].clone();
        if drained {
            assert_eq!(first.try_start(), WriteStart::Ready);
            first.report_drained().unwrap();
        }
        next_tracked_retry(&f);
        let retry = leases.lock().unwrap().last().unwrap().clone();
        if drained {
            assert_eq!(retry.try_start(), WriteStart::Ready);
        }
        finish_tracked(&f, first.bytes());
        assert!(!retry.discard_if_retired());
        assert_eq!(retry.try_start(), WriteStart::Ready);
        assert!(!first.discard_if_retired());
    }
}

#[test]
fn tracker_late_admission_cannot_consume_prior_completion() {
    let (f, _t, leases) = tracked_fixture(false);
    publish(&f);
    let first = leases.lock().unwrap()[0].clone();
    assert_eq!(first.try_start(), WriteStart::PendingAdmission);
    first.admit().unwrap();
    assert_eq!(first.try_start(), WriteStart::Ready);
    first.report_drained().unwrap();
    next_tracked_retry(&f);
    let retry = leases.lock().unwrap().last().unwrap().clone();
    finish_tracked(&f, first.bytes());
    retry.admit().unwrap();
    assert!(!retry.discard_if_retired());
    assert_eq!(retry.try_start(), WriteStart::Ready);
}

#[test]
fn tracker_reconnect_invalidates_unconsumed_retirement_but_not_consumed_discard() {
    for discard in [false, true] {
        let (f, t, leases) = tracked_fixture(true);
        publish(&f);
        let first = leases.lock().unwrap()[0].clone();
        assert_eq!(first.try_start(), WriteStart::Ready);
        first.report_drained().unwrap();
        next_tracked_retry(&f);
        let retry = leases.lock().unwrap().last().unwrap().clone();
        finish_tracked(&f, first.bytes());
        if discard {
            assert!(retry.discard_if_retired());
        }
        t.invalidate_generation().unwrap();
        assert_eq!(
            retry.try_start(),
            if discard {
                WriteStart::Retired
            } else {
                WriteStart::Ready
            }
        );
    }
}

#[test]
fn tracker_unrelated_side_reset_does_not_invalidate_radio() {
    let (f, _t, leases) = tracked_fixture(true);
    let (_, other) = f
        .router
        .add_side_packed_leased_with_priority_and_options(
            "other",
            |_, _| Ok(()),
            RouterSideOptions::default(),
            RetryTrackerLimits::default(),
        )
        .unwrap();
    publish(&f);
    let first = leases.lock().unwrap()[0].clone();
    assert_eq!(first.try_start(), WriteStart::Ready);
    first.report_drained().unwrap();
    next_tracked_retry(&f);
    let retry = leases.lock().unwrap().last().unwrap().clone();
    other.invalidate_generation().unwrap();
    finish_tracked(&f, first.bytes());
    assert!(retry.discard_if_retired());
}

#[test]
fn tracker_waits_for_all_frozen_owners_and_rejects_unknown_receipts() {
    let (f, _t, leases) = tracked_fixture(true);
    let topology = build_discovery_topology(
        "RF",
        0,
        &[TopologyBoardNode {
            sender_id: "RF".into(),
            reachable_endpoints: vec![f.ep],
            reachable_timesync_sources: vec![],
            connections: vec!["GS".into()],
        }],
    )
    .unwrap();
    f.router.rx_from_side(&topology, f.side).unwrap();
    f.router.clear_tx_queue();
    publish(&f);
    let first = leases.lock().unwrap()[0].clone();
    assert_eq!(first.try_start(), WriteStart::Ready);
    first.report_drained().unwrap();
    next_tracked_retry(&f);
    let retry = leases.lock().unwrap().last().unwrap().clone();
    finish_tracked(&f, first.bytes());
    assert!(!retry.discard_if_retired());
    for receipt in completion_actual_receipts(&f, "RF", first.bytes()) {
        f.router.rx_packed_from_side(&receipt, f.side).unwrap();
    }
    assert!(retry.discard_if_retired());
}

#[test]
fn tracker_wrong_owner_publisher_and_legacy_receipts_retain_work() {
    for mode in 0..3 {
        let (f, _t, leases) = tracked_fixture(true);
        publish(&f);
        let first = leases.lock().unwrap()[0].clone();
        assert_eq!(first.try_start(), WriteStart::Ready);
        first.report_drained().unwrap();
        next_tracked_retry(&f);
        let retry = leases.lock().unwrap().last().unwrap().clone();
        let receipt = completion_actual_receipts(&f, "FC", first.bytes()).remove(0);
        let ack = wire_format::unpack_packet(&receipt).unwrap();
        let altered = if mode == 2 {
            Packet::new(
                ack.data_type(),
                ack.endpoints(),
                "E2EACK:FC",
                ack.timestamp(),
                Arc::from(ack.payload()),
            )
            .unwrap()
        } else {
            Packet::new_with_wire_contract(
                ack.data_type(),
                ack.endpoints(),
                ack.sender(),
                ack.timestamp(),
                ack.nonce().wrapping_add(1),
                Arc::from(ack.payload()),
                ack.wire_shape(),
                if mode == 0 {
                    vec![Router::sender_hash("UNKNOWN"), Router::sender_hash("GS")]
                } else {
                    vec![
                        Router::sender_hash("FC"),
                        Router::sender_hash("OTHER_PUBLISHER"),
                    ]
                }
                .into(),
            )
            .unwrap()
        };
        f.router
            .rx_packed_from_side(&wire_format::pack_packet(&altered), f.side)
            .unwrap();
        assert!(!retry.discard_if_retired());
        if mode == 0 {
            f.router.rx_packed_from_side(&receipt, f.side).unwrap();
            assert!(retry.discard_if_retired());
        }
    }
}

#[test]
fn tracker_timeout_and_side_reuse_never_authorize_old_proofs() {
    let (f, t, leases) = tracked_fixture(true);
    publish(&f);
    let first = leases.lock().unwrap()[0].clone();
    assert_eq!(first.try_start(), WriteStart::Ready);
    first.report_drained().unwrap();
    next_tracked_retry(&f);
    let retry = leases.lock().unwrap().last().unwrap().clone();
    f.router.remove_side(f.side).unwrap();
    let (side, _new) = f
        .router
        .add_side_packed_leased_with_priority_and_options(
            "replacement",
            |_, _| Ok(()),
            RouterSideOptions::default(),
            RetryTrackerLimits::default(),
        )
        .unwrap();
    assert_eq!(side, f.side);
    finish_tracked(&f, first.bytes());
    assert!(!retry.discard_if_retired());
    assert_eq!(retry.try_start(), WriteStart::Ready);
    t.invalidate_generation().unwrap();
}

#[test]
fn tracker_retry_provenance_survives_child_queue_admission_and_refusal() {
    let (f, _t, leases) = tracked_fixture(true);
    publish(&f);
    let first = leases.lock().unwrap()[0].clone();
    assert_eq!(first.try_start(), WriteStart::Ready);
    first.report_drained().unwrap();
    f.mode.store(0, Ordering::SeqCst);
    next_tracked_retry(&f);
    assert!(
        f.router
            .state
            .lock()
            .transmit_queue
            .iter()
            .any(|q| q.disposable & TX_E2E_CHILD != 0 && q.disposable & TX_E2E_RETRY != 0)
    );
    f.now.fetch_add(2, Ordering::SeqCst);
    f.router.dispatch_tx_queue_with_timeout(0).unwrap();
    assert_eq!(leases.lock().unwrap().len(), 1);
    f.mode.store(1, Ordering::SeqCst);
    f.now.fetch_add(2, Ordering::SeqCst);
    f.router.dispatch_tx_queue_with_timeout(0).unwrap();
    let retry = leases.lock().unwrap().last().unwrap().clone();
    assert_ne!(retry.bytes().as_ptr(), first.bytes().as_ptr());
    finish_tracked(&f, first.bytes());
    assert!(retry.discard_if_retired());
}

#[test]
fn retry_clock_starts_when_the_write_drains_not_at_handoff() {
    // A transport that holds its write most of a retry interval (GS turn
    // writer behind an RF burst) must not see a replay queued right behind
    // the first copy: the retry interval counts from the physical drain.
    let (f, _t, leases) = tracked_fixture(true);
    publish(&f);
    let first = leases.lock().unwrap()[0].clone();
    assert_eq!(first.try_start(), WriteStart::Ready);
    let interval = runtime_reliable_retransmit_ms();
    let step = || {
        f.now.fetch_add(10, Ordering::SeqCst);
        f.router.process_end_to_end_reliable_timeouts().unwrap();
        f.router.dispatch_tx_queue_with_timeout(0).unwrap();
    };
    let hold = interval * 7 / 8;
    for _ in 0..hold / 10 {
        step();
    }
    assert_eq!(
        leases.lock().unwrap().len(),
        1,
        "no replay while the first copy is held"
    );
    first.report_drained().unwrap();
    for _ in 0..interval / 10 - 2 {
        step();
        assert_eq!(
            leases.lock().unwrap().len(),
            1,
            "replay before drain + retry interval"
        );
    }
    for _ in 0..4 {
        step();
    }
    assert_eq!(
        leases.lock().unwrap().len(),
        2,
        "one replay after drain + retry interval"
    );
}

#[test]
fn urgent_sends_keep_the_handoff_retry_clock_while_held() {
    // ABORT-class traffic never re-sends slower than before the drain-based
    // clock: a copy the writer still holds is replayed one interval after
    // handoff, as in 4.x. Ordinary traffic keeps waiting for drain + interval.
    let (f, _t, leases) = tracked_fixture(true);
    assert!(crate::set_type_scheduling_class(f.ty, -1));
    publish(&f);
    let first = leases.lock().unwrap()[0].clone();
    assert_eq!(first.try_start(), WriteStart::Ready);
    let interval = runtime_reliable_retransmit_ms();
    let step = || {
        f.now.fetch_add(10, Ordering::SeqCst);
        f.router.process_end_to_end_reliable_timeouts().unwrap();
        f.router.dispatch_tx_queue_with_timeout(0).unwrap();
    };
    for _ in 0..interval / 10 - 1 {
        step();
    }
    assert_eq!(
        leases.lock().unwrap().len(),
        1,
        "no replay before one interval"
    );
    for _ in 0..3 {
        step();
    }
    let replays = leases.lock().unwrap().len();
    assert!(crate::set_type_scheduling_class(f.ty, 1));
    assert_eq!(
        replays, 2,
        "a held urgent copy replays one interval after handoff"
    );
}

#[test]
fn application_can_complete_a_pending_send_but_never_an_urgent_one() {
    let (f, _t, leases) = tracked_fixture(true);
    publish(&f);
    let id = *f
        .router
        .state
        .lock()
        .end_to_end_reliable_tx
        .keys()
        .next()
        .unwrap();
    // Urgent (ABORT-class) sends are never completed by the application.
    assert!(crate::set_type_scheduling_class(f.ty, -1));
    assert_eq!(
        f.router.complete_reliable(id),
        Err(TelemetryError::PermissionDenied)
    );
    assert!(
        f.router
            .state
            .lock()
            .end_to_end_reliable_tx
            .contains_key(&id)
    );
    assert!(crate::set_type_scheduling_class(f.ty, 1));
    // Proof of delivery from elsewhere: retries stop.
    assert_eq!(f.router.complete_reliable(id), Ok(true));
    assert!(
        !f.router
            .state
            .lock()
            .end_to_end_reliable_tx
            .contains_key(&id)
    );
    assert_eq!(f.router.complete_reliable(id), Ok(false));
    let first = leases.lock().unwrap()[0].clone();
    assert_eq!(first.try_start(), WriteStart::Ready);
    first.report_drained().unwrap();
    let before = leases.lock().unwrap().len();
    next_tracked_retry(&f);
    next_tracked_retry(&f);
    assert_eq!(
        leases.lock().unwrap().len(),
        before,
        "a completed send is not replayed"
    );
}
