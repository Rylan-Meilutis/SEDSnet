//! Group refusal, local expiry and retired local work.

use super::*;

#[test]
fn constrained_ring_group_refusal_has_no_output_or_hidden_reservation() {
    let mut f = Fixture::new();
    let (_second, got, ep) = attach_second_actual_peer(&mut f);
    let p = multi_packet(&mut f, ep, 3);
    let ty = f.ty;
    assert_two_selected_no_managed_cohort(&f, &p);
    {
        let mut st = f.writer.state.lock();
        assert_eq!(st.transmit_queue.len(), 0);
        // A deliberate fixed one-slot queue fixture after normal discovery.
        // Byte budget is unchanged; no fake routing, sender or reliable flags.
        st.transmit_queue =
            BoundedDeque::new(st.memory.max_queue_budget, size_of::<TxQueued>(), 1.0);
        assert_eq!(st.transmit_queue.capacity(), 1);
    }
    let reservation_before = f.writer.state.lock().codec_reserved_bytes;
    f.writer
        .tx_item(RouterTxItem::Broadcast(RouterItem::Packet(p)))
        .unwrap();
    assert!(got.lock().unwrap().is_empty());
    assert!(f.seen.lock().unwrap().is_empty());
    let anchor = {
        let st = f.writer.state.lock();
        let rows = st
            .transmit_queue
            .iter()
            .filter(|r| r.accepted_type == ty.as_u32())
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].delivery_state, QueuedDelivery::DeferredOrdered);
        assert!(rows[0].ignore_local);
        assert!(!RouterInner::local_ordered_side(rows[0]));
        rows[0].deferred_since_ms
    };
    assert_eq!(
        f.writer.state.lock().codec_reserved_bytes,
        reservation_before
    );
    let lifetime = runtime_reliable_retransmit_ms()
        .saturating_mul(u64::from(runtime_reliable_max_retries()) + 1);
    f.clock.store(anchor + lifetime, Ordering::Relaxed);
    assert!(matches!(
        f.writer.dispatch_tx_queue_with_timeout(1),
        Err(TelemetryError::HandlerError(
            "accepted reliable delivery expired before dispatch"
        ))
    ));
    assert!(got.lock().unwrap().is_empty());
    assert!(f.seen.lock().unwrap().is_empty());
    assert!(
        !f.writer
            .state
            .lock()
            .transmit_queue
            .iter()
            .any(|r| r.accepted_type == ty.as_u32())
    );
}

#[test]
fn retired_local_expiry_cannot_cancel_fresh_same_type_owner() {
    let mut f = Fixture::new();
    let (first, old_claim) = two_claimed_siblings(&mut f, None);
    let anchor = f.clock.load(Ordering::Relaxed);
    f.writer
        .finish_local_ordered_claim(
            first,
            &DispatchContext::default(),
            Err(TelemetryError::Io("side tx busy")),
        )
        .unwrap();
    let lifetime = runtime_reliable_retransmit_ms()
        .saturating_mul(u64::from(runtime_reliable_max_retries()) + 1);
    f.clock.store(anchor + lifetime, Ordering::Relaxed);
    let (side, data) = {
        let st = f.writer.state.lock();
        let row = st
            .transmit_queue
            .get(st.claim_index(old_claim.token).unwrap())
            .unwrap();
        let RouterTxItem::ToSide { dst, data, .. } = &row.item else {
            panic!("actual local side claim")
        };
        (*dst, data.clone())
    };
    let (reached_tx, reached) = mpsc::channel();
    let (resume, resume_rx) = mpsc::channel();
    *EXPIRY_PAUSE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap() = Some(ExpiryPause {
        router: Arc::as_ptr(&f.writer) as usize,
        token: old_claim.token,
        reached: reached_tx,
        resume: resume_rx,
    });
    let r = f.writer.clone();
    let old = Worker::spawn(move || {
        let mut context = DispatchContext {
            claim: Some(old_claim),
            ..Default::default()
        };
        r.send_local_ordered_side(side, data, &mut context, true)
    });
    reached
        .recv_timeout(Duration::from_secs(3))
        .expect("old owner reached actual expiry outside Core");
    // These are the real public cancellation and submission operations.
    f.writer.clear_tx_queue();
    let fresh = f.packet(2);
    let tail = f.packet(1);
    let expected = vec![fresh.packet_id(), tail.packet_id()];
    f.writer.tx_queue(fresh).unwrap();
    f.writer.tx_queue(tail).unwrap();
    let before = queue(&f.writer);
    write_case_artifact(
        "stale-expiry-before",
        &serde_json::json!({"expected":expected,"anchor":anchor,"old_claim":old_claim.token,"queue":before}),
    );
    resume.send(()).unwrap();
    let old_result = old.join().unwrap();
    assert!(
        old_result.is_err(),
        "expired or retired old work cannot report success"
    );
    let after = queue(&f.writer);
    write_case_artifact(
        "stale-expiry-after",
        &serde_json::json!({"expected":expected,"old_result":format!("{old_result:?}"),"queue":after}),
    );
    let actual = after
        .iter()
        .filter(|row| row["accepted_type"].as_u64() == Some(u64::from(f.ty.as_u32())))
        .filter_map(|row| row["item"]["data"]["id"].as_u64())
        .collect::<Vec<_>>();
    assert_eq!(
        actual, expected,
        "retired old expiry must not cancel a newly admitted same-type head/tail"
    );
    assert!(
        f.wire
            .lock()
            .unwrap()
            .iter()
            .all(|row| row["type"].as_u64() != Some(u64::from(f.ty.as_u32()))),
        "retired work cannot emit"
    );
}

#[test]
fn retired_known_local_work_never_falls_back_to_ordinary_send() {
    let mut f = Fixture::new();
    let (old_claim, _other) = two_claimed_siblings(&mut f, None);
    let work = {
        let st = f.writer.state.lock();
        let row = st
            .transmit_queue
            .get(st.claim_index(old_claim.token).unwrap())
            .unwrap()
            .clone();
        assert!(RouterInner::local_ordered_side(&row));
        TxWork {
            queued: row,
            claim: Some(old_claim),
            owed_turn: false,
            #[cfg(feature = "latest-value-egress")]
            service: EgressService::default(),
        }
    };
    let (reached_tx, reached) = mpsc::channel();
    let (resume, resume_rx) = mpsc::channel();
    *CHILD_DISPATCH_PAUSE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap() = Some(ExpiryPause {
        router: Arc::as_ptr(&f.writer) as usize,
        token: old_claim.token,
        reached: reached_tx,
        resume: resume_rx,
    });
    let r = f.writer.clone();
    let worker = Worker::spawn(move || r.dispatch_queued_item(work));
    reached
        .recv_timeout(Duration::from_secs(3))
        .expect("actual known child paused before generic dispatch");
    f.writer.clear_tx_queue();
    let fresh = f.packet(2);
    let tail = f.packet(1);
    let expected = vec![fresh.packet_id(), tail.packet_id()];
    f.writer.tx_queue(fresh).unwrap();
    f.writer.tx_queue(tail).unwrap();
    write_case_artifact(
        "retired-dispatch-before",
        &serde_json::json!({"expected":expected,"queue":queue(&f.writer)}),
    );
    resume.send(()).unwrap();
    let result = worker.join().unwrap();
    let after = queue(&f.writer);
    let wire = f.wire.lock().unwrap().clone();
    write_case_artifact(
        "retired-dispatch-after",
        &serde_json::json!({"expected":expected,"old_result":format!("{result:?}"),"queue":after,"wire":wire}),
    );
    assert!(
        wire.iter()
            .all(|row| row["type"].as_u64() != Some(u64::from(f.ty.as_u32()))),
        "retired known local work cannot become ordinary side output"
    );
    assert!(
        result.is_err(),
        "retired local work returns old-owner error"
    );
    let ids = after
        .iter()
        .filter(|row| row["accepted_type"].as_u64() == Some(u64::from(f.ty.as_u32())))
        .filter_map(|row| row["item"]["data"]["id"].as_u64())
        .collect::<Vec<_>>();
    assert_eq!(
        ids, expected,
        "fresh same-type head/tail must survive retired old work"
    );
}

impl Drop for CodecProbeReset {
    fn drop(&mut self) {
        crate::memory_admission::set_probe(None);
        *CODEC_PROBE_ROUTER.get().unwrap().lock().unwrap() = Weak::new();
    }
}
