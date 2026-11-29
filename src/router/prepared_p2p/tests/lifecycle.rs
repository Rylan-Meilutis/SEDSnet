//! Prepared P2P lifecycle, busy/held paths, budgets and preparation races.

use super::*;

#[test]
fn prepared_p2p_preparation_is_protocol_inert_and_drop_does_not_open() {
    let inside = Arc::new(AtomicBool::new(false));
    let r = local(&inside);
    let before = snapshot(&r);
    let plan = r
        .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(0))
        .unwrap();
    assert_eq!(snapshot(&r), before);
    assert_eq!(plan.count, 1);
    let packet = wire_format::unpack_packet(&bytes(&plan)[0]).unwrap();
    assert_eq!(packet.timestamp(), 0);
    drop(plan);
    assert_eq!(snapshot(&r), before);
}
#[test]
fn prepared_p2p_held_core_returns_busy_without_late_retention() {
    let inside = Arc::new(AtomicBool::new(false));
    let r = local(&inside);
    let mut plan = r
        .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(9000))
        .unwrap();
    let before = snapshot(&r);
    let frozen = bytes(&plan);
    let held = r.state.lock();
    std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        let reference = &r;
        let p = &mut plan;
        scope.spawn(move || {
            let start = Instant::now();
            let result = reference.try_queue_prepared_p2p(p);
            tx.send((result, start.elapsed())).unwrap();
        });
        let result = rx.recv_timeout(Duration::from_millis(500));
        drop(held);
        let (outcome, elapsed) = result.expect("try API waited for held core");
        assert_eq!(outcome, Err(TryP2pError::Busy));
        assert!(elapsed < Duration::from_millis(250));
    });
    assert_eq!(snapshot(&r), before);
    assert_eq!(bytes(&plan), frozen);
    inside.store(true, Ordering::SeqCst);
    let receipt = r.try_queue_prepared_p2p(&mut plan).unwrap();
    inside.store(false, Ordering::SeqCst);
    assert_eq!(receipt.frames_queued, 1);
    assert_eq!(
        r.try_queue_prepared_p2p(&mut plan),
        Err(TryP2pError::AlreadyAdmitted)
    );
}
#[test]
fn prepared_p2p_held_schema_returns_busy_without_session_or_sequence() {
    let inside = Arc::new(AtomicBool::new(false));
    let r = local(&inside);
    let mut plan = r
        .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(9000))
        .unwrap();
    let before = snapshot(&r);
    let held = crate::config::try_prepared_schema_guard().unwrap();
    assert_eq!(r.try_queue_prepared_p2p(&mut plan), Err(TryP2pError::Busy));
    drop(held);
    assert_eq!(snapshot(&r), before);
}
#[test]
fn prepared_p2p_loopback_callbacks_run_only_on_worker_full_lifecycle() {
    let inside = Arc::new(AtomicBool::new(false));
    let r = local(&inside);
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = events.clone();
    let guard = inside.clone();
    r.bind_p2p_stream_port(90, move |event| {
        assert!(
            !guard.load(Ordering::SeqCst),
            "handler under admission guard"
        );
        seen.lock()
            .unwrap()
            .push((event.kind, event.payload.to_vec()));
        Ok(())
    })
    .unwrap();
    let mut open = r
        .prepare_p2p_stream_open(P2pTarget::Address(11), 90, 91, Some(9000))
        .unwrap();
    inside.store(true, Ordering::SeqCst);
    let id = r.try_queue_prepared_p2p(&mut open).unwrap().stream_id;
    inside.store(false, Ordering::SeqCst);
    assert!(events.lock().unwrap().is_empty());
    r.process_all_queues().unwrap();
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.0 == P2pStreamEventKind::Accepted)
    );
    let mut data = r
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"retained"), Some(9001))
        .unwrap();
    let before = events.lock().unwrap().len();
    inside.store(true, Ordering::SeqCst);
    let receipt = r.try_queue_prepared_p2p(&mut data).unwrap();
    inside.store(false, Ordering::SeqCst);
    assert_eq!(receipt.sequence, 1);
    assert_eq!(receipt.frames_queued, 1);
    assert_eq!(events.lock().unwrap().len(), before);
    r.process_all_queues().unwrap();
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.0 == P2pStreamEventKind::Data && e.1 == b"retained")
    );
    let mut close = r
        .prepare_p2p_stream_control(id, P2pStreamOperation::Close, Some(9002))
        .unwrap();
    r.try_queue_prepared_p2p(&mut close).unwrap();
    r.process_all_queues().unwrap();
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.0 == P2pStreamEventKind::Closed)
    );
    let mut again = r
        .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(9003))
        .unwrap();
    let id = r.try_queue_prepared_p2p(&mut again).unwrap().stream_id;
    r.process_all_queues().unwrap();
    let mut reset = r
        .prepare_p2p_stream_control(id, P2pStreamOperation::Reset, Some(9004))
        .unwrap();
    r.try_queue_prepared_p2p(&mut reset).unwrap();
    r.process_all_queues().unwrap();
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.0 == P2pStreamEventKind::Reset)
    );
}
#[test]
fn prepared_p2p_router_revision_and_counter_exhaustion_do_not_aba() {
    let inside = Arc::new(AtomicBool::new(false));
    let r = local(&inside);
    let other = local(&inside);
    let mut plan = r
        .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(9000))
        .unwrap();
    let before = snapshot(&r);
    assert_eq!(
        other.try_queue_prepared_p2p(&mut plan),
        Err(TryP2pError::Stale)
    );
    assert_eq!(snapshot(&r), before);
    r.set_sender("OTHER");
    r.set_sender("LOCAL");
    assert_eq!(r.try_queue_prepared_p2p(&mut plan), Err(TryP2pError::Stale));
    r.state.lock().p2p_revision = u64::MAX - 1;
    let mut last = r
        .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(9001))
        .unwrap();
    r.try_queue_prepared_p2p(&mut last).unwrap();
    assert_eq!(r.state.lock().p2p_revision, u64::MAX);
    assert!(
        r.prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(9002))
            .is_err()
    );
    // Legacy mutation can continue but never wraps/re-enables prepared authority.
    let _ = r.open_p2p_stream_to_hostname("LOCAL", 90, 91);
    assert_eq!(r.state.lock().p2p_revision, u64::MAX);
}
#[test]
fn prepared_p2p_relay_role_refuses_before_core_wait() {
    let r = Router::new(RouterConfig::relay());
    let _held = r.state.lock();
    assert!(matches!(
        r.prepare_p2p_stream_open(P2pTarget::Hostname("X"), 90, 91, Some(0)),
        Err(TelemetryError::PermissionDenied)
    ));
}

#[test]
fn prepared_p2p_refresh_syn_data_capacity_is_atomic_and_frozen() {
    let pair = Pair::new();
    let r = &pair.a;
    let mut open = r
        .prepare_p2p_stream_open(P2pTarget::Hostname("B"), 90, 91, Some(9000))
        .unwrap();
    let id = r.try_queue_prepared_p2p(&mut open).unwrap().stream_id;
    // No worker has run SYN yet: production session genuinely has peer_id0.
    r.clear_tx_queue();
    let mut plan = r
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"twoframe"), Some(9001))
        .unwrap();
    assert_eq!(plan.count, 2);
    let frozen = bytes(&plan);
    for frame in &frozen {
        assert_eq!(wire_format::unpack_packet(frame).unwrap().timestamp(), 9001);
    }
    let (budget, queue) = {
        let mut st = r.state.lock();
        let budget = st.memory.max_queue_budget;
        let queue = std::mem::replace(
            &mut st.transmit_queue,
            BoundedDeque::new(4096, size_of::<TxQueued>(), 1.0),
        );
        (budget, queue)
    };
    let before = snapshot(r);
    assert_eq!(
        r.try_queue_prepared_p2p(&mut plan),
        Err(TryP2pError::Capacity)
    );
    assert_eq!(snapshot(r), before);
    assert_eq!(bytes(&plan), frozen);
    {
        let mut st = r.state.lock();
        st.transmit_queue = queue;
        st.memory.max_queue_budget =
            st.shared_queue_bytes_used() + plan.costs.iter().sum::<usize>() - 1;
    }
    let before = snapshot(r);
    assert_eq!(
        r.try_queue_prepared_p2p(&mut plan),
        Err(TryP2pError::Capacity)
    );
    assert_eq!(snapshot(r), before);
    assert_eq!(bytes(&plan), frozen);
    r.state.lock().memory.max_queue_budget = budget;
    let result = r.try_queue_prepared_p2p(&mut plan).unwrap();
    assert_eq!(result.frames_queued, 2);
    assert_eq!(result.sequence, 1);
    assert_eq!(
        r.state
            .lock()
            .local_services
            .as_ref()
            .unwrap()
            .p2p_stream_sessions[&id]
            .next_sequence,
        2
    );
}
#[test]
fn prepared_p2p_actual_packed_two_router_and_legacy_races() {
    let pair = Pair::new();
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = events.clone();
    pair.b
        .bind_p2p_stream_port(90, move |event| {
            seen.lock()
                .unwrap()
                .push((event.kind, event.payload.to_vec()));
            Ok(())
        })
        .unwrap();
    let mut open = pair
        .a
        .prepare_p2p_stream_open(P2pTarget::Hostname("B"), 90, 91, Some(9000))
        .unwrap();
    let id = pair.a.try_queue_prepared_p2p(&mut open).unwrap().stream_id;
    assert!(events.lock().unwrap().is_empty());
    pair.pump();
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.0 == P2pStreamEventKind::Accepted)
    );
    let mut stale = pair
        .a
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"stale"), Some(9001))
        .unwrap();
    pair.a.send_p2p_stream(id, b"legacy").unwrap();
    assert_eq!(
        pair.a.try_queue_prepared_p2p(&mut stale),
        Err(TryP2pError::Stale)
    );
    pair.pump();
    let mut data = pair
        .a
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"prepared"), Some(9002))
        .unwrap();
    assert_eq!(
        pair.a
            .try_queue_prepared_p2p(&mut data)
            .unwrap()
            .frames_queued,
        1
    );
    pair.pump();
    let values = events.lock().unwrap();
    assert!(values.iter().any(|e| e.1 == b"legacy"));
    assert!(values.iter().any(|e| e.1 == b"prepared"));
    assert!(!values.iter().any(|e| e.1 == b"stale"));
    drop(values);
    let mut stale = pair
        .a
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"closed"), Some(9003))
        .unwrap();
    pair.a.reset_p2p_stream(id).unwrap();
    assert_eq!(
        pair.a.try_queue_prepared_p2p(&mut stale),
        Err(TryP2pError::Stale)
    );
    pair.pump();
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.0 == P2pStreamEventKind::Reset)
    );
}

#[test]
fn prepared_p2p_guarded_budget_matches_existing_complete_accounting() {
    let inside = Arc::new(AtomicBool::new(false));
    let router = local(&inside);
    for pass in 0..2 {
        let state = router.state.lock();
        let expected = state.shared_queue_bytes_used();
        let schema = crate::config::try_prepared_schema_guard().unwrap();
        assert_eq!(state.prepared_shared_queue_bytes_used(&schema), expected);
        drop(schema);
        drop(state);
        if pass == 1 {
            break;
        }
        let mut plan = router
            .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(9000))
            .unwrap();
        router.try_queue_prepared_p2p(&mut plan).unwrap();
    }
}

#[test]
fn prepared_p2p_schema_change_is_stale_without_protocol_effect() {
    let inside = Arc::new(AtomicBool::new(false));
    let router = local(&inside);
    let mut plan = router
        .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(9000))
        .unwrap();
    let before = snapshot(&router);
    let policy = plan.meta.e2e_encryption;
    crate::config::set_data_type_e2e_encryption_policy(
        DataType::P2pMessage,
        E2eEncryptionPolicy::PreferOn,
    )
    .unwrap();
    let result = router.try_queue_prepared_p2p(&mut plan);
    crate::config::set_data_type_e2e_encryption_policy(DataType::P2pMessage, policy).unwrap();
    assert_eq!(result, Err(TryP2pError::Stale));
    assert_eq!(snapshot(&router), before);
}
#[test]
fn prepared_p2p_concurrent_preparations_have_one_atomic_winner() {
    let inside = Arc::new(AtomicBool::new(false));
    let router = local(&inside);
    let mut open = router
        .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(9000))
        .unwrap();
    let id = router.try_queue_prepared_p2p(&mut open).unwrap().stream_id;
    router.process_all_queues().unwrap();
    let mut first = router
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"one"), Some(9001))
        .unwrap();
    let mut second = router
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"two"), Some(9001))
        .unwrap();
    let before = snapshot(&router);
    let barrier = std::sync::Barrier::new(2);
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            barrier.wait();
            router.try_queue_prepared_p2p(&mut first)
        });
        let b = scope.spawn(|| {
            barrier.wait();
            router.try_queue_prepared_p2p(&mut second)
        });
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    assert!(a.is_ok() || matches!(a, Err(TryP2pError::Busy | TryP2pError::Stale)));
    assert!(b.is_ok() || matches!(b, Err(TryP2pError::Busy | TryP2pError::Stale)));
    let after = snapshot(&router);
    assert_eq!(after.0, before.0 + 1);
    assert_eq!(after.4, before.4 + 1);
    assert_eq!(
        router
            .state
            .lock()
            .local_services
            .as_ref()
            .unwrap()
            .p2p_stream_sessions[&id]
            .next_sequence,
        2
    );
}
#[test]
fn prepared_p2p_actual_incoming_handshake_rejects_old_pair_then_fresh_send_works() {
    let pair = Pair::new();
    let mut open = pair
        .a
        .prepare_p2p_stream_open(P2pTarget::Hostname("B"), 90, 91, Some(9000))
        .unwrap();
    let id = pair.a.try_queue_prepared_p2p(&mut open).unwrap().stream_id;
    let mut old = pair
        .a
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"old-pair"), Some(9001))
        .unwrap();
    assert_eq!(old.count, 2);
    let frozen = bytes(&old);
    pair.pump();
    let before = snapshot(&pair.a);
    assert_eq!(
        pair.a.try_queue_prepared_p2p(&mut old),
        Err(TryP2pError::Stale)
    );
    assert_eq!(snapshot(&pair.a), before);
    assert_eq!(bytes(&old), frozen);
    let mut fresh = pair
        .a
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"fresh"), Some(9001))
        .unwrap();
    assert_eq!(fresh.count, 1);
    assert!(pair.a.try_queue_prepared_p2p(&mut fresh).is_ok());
    pair.pump();
}
