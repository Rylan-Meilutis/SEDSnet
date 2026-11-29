//! Original-order control across discovery collisions and shared sides.

use super::*;

#[test]
fn healthy_original_order_control() {
    let mut f = Fixture::new();
    let mut ids = Vec::new();
    for v in [3, 2, 1, 0] {
        let p = f.packet(v);
        ids.push(p.packet_id());
        f.submit(p);
    }
    f.drain();
    let got = f.finish("healthy", &ids);
    assert_eq!(got, ids);
}

#[test]
fn direct_after_tail_discovery_collision_original_order() {
    run_direct_collision(Fixture::new(), "direct_collision", false);
}

fn run_direct_collision(mut f: Fixture, case: &str, unsequenced: bool) {
    let a = f.packet(3);
    let mut ids = vec![a.packet_id()];
    let (reached_tx, reached) = mpsc::channel();
    let (resume, resume_rx) = mpsc::channel();
    *f.audit.pause.lock().unwrap() = Some(Pause {
        id: a.packet_id(),
        reached: reached_tx,
        resume: resume_rx,
    });
    let r = f.writer.clone();
    let audit = f.audit.clone();
    let producer = Worker::spawn(move || {
        let id = a.packet_id();
        audit.event("submit_begin", serde_json::json!({"id":id}));
        let result = r.set_network_variable(a);
        audit.event(
            "submit_end",
            serde_json::json!({"id":id,"result":format!("{result:?}")}),
        );
        result
    });
    reached
        .recv_timeout(Duration::from_secs(3))
        .expect("original reached post-tail barrier");
    f.armed.store(true, Ordering::Release);
    let r = f.writer.clone();
    let discovery = Worker::spawn(move || {
        r.announce_discovery()?;
        r.process_tx_queue_with_timeout(1)
    });
    f.entered
        .recv_timeout(Duration::from_secs(3))
        .expect("real discovery owns side gate");
    resume.send(()).unwrap();
    let result = producer.join().unwrap();
    observe(
        &f.writer,
        "A_return_before_discovery_release",
        || serde_json::json!({"result":format!("{result:?}")}),
    );
    let release_clock = f.clock.fetch_add(1, Ordering::Relaxed) + 1;
    f.audit.event("release_clock_plus_one", serde_json::json!({"now":release_clock,"reason":"ordinary public TX worker1ms budget; no original UTC mutation"}));
    f.release.send(()).unwrap();
    let discovery_result = discovery.join().unwrap();
    result.unwrap();
    discovery_result.unwrap();
    for v in [2, 1, 0] {
        let p = f.packet(v);
        ids.push(p.packet_id());
        f.submit(p);
    }
    f.drain();
    let got = f.finish(case, &ids);
    if unsequenced {
        let rows = f.wire.lock().unwrap();
        let app = rows
            .iter()
            .filter(|r| ids.iter().any(|id| r["id"].as_u64() == Some(*id)))
            .collect::<Vec<_>>();
        assert_eq!(app.len(), 4);
        assert!(
            app.iter()
                .all(|r| r["reliable"]["flags"].as_u64() == Some(128)
                    && r["reliable"]["seq"].as_u64() == Some(0)),
            "actual multi-announcer default must negotiate unsequenced"
        );
        assert_eq!(
            f.third_seen
                .lock()
                .unwrap()
                .iter()
                .filter(|(id, _)| ids.contains(id))
                .map(|(id, _)| *id)
                .collect::<Vec<_>>(),
            ids
        );
    }
    assert_eq!(
        got, ids,
        "actual ordered originals must not cross a deferred direct original"
    );
}

#[test]
fn discovery_active_before_admission_preserves_original_owner_control() {
    let mut f = Fixture::new();
    f.armed.store(true, Ordering::Release);
    let r = f.writer.clone();
    let discovery = Worker::spawn(move || {
        r.announce_discovery()?;
        r.process_tx_queue_with_timeout(1)
    });
    f.entered.recv_timeout(Duration::from_secs(3)).unwrap();
    let p = f.packet(3);
    let mut ids = vec![p.packet_id()];
    f.submit(p);
    observe(&f.writer, "initial_busy_queued_owner", || {
        serde_json::Value::Null
    });
    let release_clock = f.clock.fetch_add(1, Ordering::Relaxed) + 1;
    f.audit.event("release_clock_plus_one", serde_json::json!({"now":release_clock,"reason":"ordinary public TX worker1ms budget; no original UTC mutation"}));
    f.release.send(()).unwrap();
    discovery.join().unwrap().unwrap();
    for v in [2, 1, 0] {
        let p = f.packet(v);
        ids.push(p.packet_id());
        f.submit(p);
    }
    f.drain();
    let got = f.finish("initial_busy", &ids);
    assert_eq!(got, ids);
}

#[test]
fn shared_default_sender_observation_control() {
    let mut f = Fixture::with_shared_sender(true);
    let mut ids = Vec::new();
    for value in [3, 2, 1, 0] {
        let p = f.packet(value);
        ids.push(p.packet_id());
        f.submit(p);
    }
    f.drain();
    let got = f.finish("shared_default_sender", &ids);
    assert_eq!(
        got, ids,
        "identity observation never weakens original order"
    );
}

#[test]
fn three_distinct_default_shared_side_unsequenced_collision() {
    let f = Fixture::with_peer_layout(false, true);
    assert_eq!(f.writer.sender_arc().as_ref(), "audit-writer");
    assert_eq!(f.peer.sender_arc().as_ref(), "audit-peer");
    assert_eq!(
        f.third.as_ref().unwrap().sender_arc().as_ref(),
        "audit-third"
    );
    {
        let st = f.writer.state.lock();
        assert!(f.writer.side_has_multiple_announcers_locked(
            &st,
            0,
            f.clock.load(Ordering::Relaxed)
        ));
        assert!(
            !st.source_route_modes.contains_key(&None),
            "actual default routing profile"
        );
    }
    run_direct_collision(f, "three_default_collision", true);
}

#[test]
fn three_distinct_rfd_shared_side_unsequenced_collision() {
    let f = Fixture::with_bus_profile(false, true, false);
    assert_eq!(f.writer.sender_arc().as_ref(), "audit-writer");
    assert_eq!(f.peer.sender_arc().as_ref(), "audit-peer");
    assert_eq!(
        f.third.as_ref().unwrap().sender_arc().as_ref(),
        "audit-third"
    );
    {
        let st = f.writer.state.lock();
        assert!(f.writer.side_has_multiple_announcers_locked(
            &st,
            0,
            f.clock.load(Ordering::Relaxed)
        ));
        assert!(!st.source_route_modes.contains_key(&None));
        assert!(
            !st.sides[0].as_ref().unwrap().opts.reliable_enabled,
            "public RFD shared-bus configuration"
        );
    }
    run_direct_collision(f, "three_rfd_collision", true);
}

fn group_anchors(f: &Fixture) -> Vec<Option<u64>> {
    let st = f.writer.state.lock();
    st.transmit_queue
        .iter()
        .filter(|row| row.accepted_type == f.ty.as_u32() && RouterInner::local_ordered_side(row))
        .map(RouterInner::local_side_anchor)
        .collect()
}

#[test]
fn shared_known_anchor_zero_and_token_remain_exact() {
    let mut f = Fixture::new();
    for selector in [0, 1, 2] {
        let token = f
            .writer
            .state
            .lock()
            .ordered_claim_seq
            .wrapping_add(1)
            .max(1);
        let anchor = match selector {
            0 => 0,
            1 => f.clock.load(Ordering::Relaxed) - 2,
            _ => u64::from(token),
        };
        let (first, other) = two_claimed_siblings(&mut f, Some(anchor));
        assert_eq!(group_anchors(&f), vec![Some(anchor), Some(anchor)]);
        {
            let st = f.writer.state.lock();
            assert!(st.claim_index(first.token).is_some());
            assert!(st.claim_index(other.token).is_some());
        }
        // Stale stack None must not renew the actual retained anchor.
        let stale = DispatchContext::default();
        f.clock.fetch_add(7, Ordering::Relaxed);
        f.writer
            .finish_local_ordered_claim(first, &stale, Err(TelemetryError::Io("side tx busy")))
            .unwrap();
        f.clock.fetch_add(9, Ordering::Relaxed);
        f.writer
            .finish_local_ordered_claim(other, &stale, Err(TelemetryError::Io("side tx busy")))
            .unwrap();
        assert_eq!(group_anchors(&f), vec![Some(anchor), Some(anchor)]);
        f.writer.state.lock().cancel_accepted_type(f.ty.as_u32());
    }
}

#[test]
fn concurrently_claimed_late_refusal_keeps_first_anchor() {
    let mut f = Fixture::new();
    let (first, other) = two_claimed_siblings(&mut f, None);
    assert_eq!(group_anchors(&f), vec![None, None]);
    let first_time = f.clock.load(Ordering::Relaxed);
    let (done, waited) = mpsc::channel();
    let r = f.writer.clone();
    let a = Worker::spawn(move || {
        r.finish_local_ordered_claim(
            first,
            &DispatchContext::default(),
            Err(TelemetryError::Io("side tx busy")),
        )?;
        done.send(()).unwrap();
        Ok(())
    });
    let r = f.writer.clone();
    let clock = f.clock.clone();
    let b = Worker::spawn(move || {
        waited.recv_timeout(Duration::from_secs(3)).unwrap();
        clock.fetch_add(500, Ordering::Relaxed);
        r.finish_local_ordered_claim(
            other,
            &DispatchContext::default(),
            Err(TelemetryError::Io("side tx busy")),
        )
    });
    a.join().unwrap().unwrap();
    b.join().unwrap().unwrap();
    assert_eq!(group_anchors(&f), vec![Some(first_time), Some(first_time)]);
    let lifetime = runtime_reliable_retransmit_ms()
        .saturating_mul(u64::from(runtime_reliable_max_retries()) + 1);
    f.clock.store(first_time + lifetime, Ordering::Relaxed);
    let before = f.wire.lock().unwrap().len();
    let error = f.writer.dispatch_tx_queue_with_timeout(1).unwrap_err();
    assert!(matches!(
        error,
        TelemetryError::HandlerError("accepted reliable delivery expired before dispatch")
    ));
    assert_eq!(
        f.wire.lock().unwrap().len(),
        before,
        "expired sibling cannot emit"
    );
    assert!(group_anchors(&f).is_empty());
}

#[test]
fn slow_first_success_does_not_start_group_ttl() {
    let mut f = Fixture::new();
    let (first, other) = two_claimed_siblings(&mut f, None);
    let lifetime = runtime_reliable_retransmit_ms()
        .saturating_mul(u64::from(runtime_reliable_max_retries()) + 1);
    f.clock.fetch_add(lifetime + 100, Ordering::Relaxed);
    let completed = DispatchContext {
        admitted: true,
        ..Default::default()
    };
    f.writer
        .finish_local_ordered_claim(first, &completed, Ok(()))
        .unwrap();
    assert_eq!(
        group_anchors(&f),
        vec![None],
        "successful side is not a refusal"
    );
    let first_refusal = f.clock.load(Ordering::Relaxed);
    f.writer
        .finish_local_ordered_claim(
            other,
            &DispatchContext::default(),
            Err(TelemetryError::Io("side tx busy")),
        )
        .unwrap();
    assert_eq!(group_anchors(&f), vec![Some(first_refusal)]);
}

#[test]
fn packed_local_origin_is_numeric_crc_checked_and_foreign_inert() {
    let mut f = Fixture::new();
    let p = f.packet(3);
    let wire = wire_format::pack_packet(&p);
    let frame = wire_format::peek_routing_frame_info(&wire).unwrap();
    assert_eq!(
        frame.envelope.source_address,
        sender_address_u32(f.writer.sender_arc().as_ref())
    );
    assert!(
        f.writer
            .local_ordered_candidate(
                &RouterItem::Packed(crate::shared_bytes::convert(wire.clone())),
                f.ty
            )
            .unwrap()
    );
    let alias = format!("@addr:{}", frame.envelope.source_address);
    assert_eq!(sender_address_u32(&alias), sender_address_u32(p.sender()));
    let foreign = Packet::new(
        f.ty,
        &[f.ep],
        "foreign-audit",
        p.timestamp(),
        Arc::<[u8]>::from([3]),
    )
    .unwrap();
    assert!(
        !f.writer
            .local_ordered_candidate(
                &RouterItem::Packed(crate::shared_bytes::convert(wire_format::pack_packet(
                    &foreign
                ))),
                f.ty
            )
            .unwrap()
    );
    // A corrupted local-origin frame is refused where it enters the router;
    // the ordering predicate only ever sees admitted frames.
    let mut corrupt = wire.to_vec();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(matches!(
        f.writer.tx_packed(Arc::<[u8]>::from(corrupt)),
        Err(TelemetryError::Unpack("crc32 mismatch"))
    ));
    // Public packed owner path and actual second-router delivery, not predicate alone.
    let id = p.packet_id();
    f.writer.tx_packed(wire).unwrap();
    f.drain();
    assert_eq!(f.finish("packed_numeric", &[id]), vec![id]);
}

#[test]
fn queued_two_sides_one_busy_success_never_replays() {
    let mut f = Fixture::new();
    let (second_peer, got, second_ep) = attach_second_actual_peer(&mut f);
    let ty = f.ty;
    f.armed.store(true, Ordering::Release);
    let r = f.writer.clone();
    let discovery = Worker::spawn(move || {
        r.announce_discovery()?;
        r.process_tx_queue_with_timeout(1)
    });
    f.entered.recv_timeout(Duration::from_secs(3)).unwrap();
    let mut ids = Vec::new();
    for v in [3, 2, 1, 0] {
        let p = multi_packet(&mut f, second_ep, v);
        assert_two_selected_no_managed_cohort(&f, &p);
        ids.push(p.packet_id());
        f.submit(p);
    }
    f.writer.dispatch_tx_queue_with_timeout(1).unwrap();
    second_peer.process_all_queues().unwrap();
    assert_eq!(*got.lock().unwrap(), vec![ids[0]]);
    assert!(f.seen.lock().unwrap().is_empty());
    {
        let st = f.writer.state.lock();
        assert_eq!(
            st.transmit_queue
                .iter()
                .filter(|q| q.accepted_type == ty.as_u32() && RouterInner::local_ordered_side(q))
                .count(),
            1
        );
        assert_eq!(
            st.transmit_queue
                .iter()
                .filter(|q| q.accepted_type == ty.as_u32()
                    && q.delivery_state == QueuedDelivery::OrderedTail)
                .count(),
            3
        );
    }
    f.writer.dispatch_tx_queue_with_timeout(1).unwrap();
    second_peer.process_all_queues().unwrap();
    assert_eq!(
        *got.lock().unwrap(),
        vec![ids[0]],
        "successful side is not replayed"
    );
    f.clock.fetch_add(1, Ordering::Relaxed);
    f.release.send(()).unwrap();
    discovery.join().unwrap().unwrap();
    for _ in 0..8 {
        f.writer.process_all_queues().unwrap();
        f.peer.process_all_queues().unwrap();
        second_peer.process_all_queues().unwrap();
        f.clock.fetch_add(1, Ordering::Relaxed);
    }
    assert_eq!(*got.lock().unwrap(), ids);
    assert_eq!(f.finish("two_sides_one_busy", &ids), ids);
}
