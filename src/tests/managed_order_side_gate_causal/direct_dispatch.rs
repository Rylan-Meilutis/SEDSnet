//! Compressed staging, direct multi-side dispatch and group accounting.

use super::*;

#[test]
fn compressed_direct_local_stages_plaintext_outside_core() {
    let mut f = Fixture::new();
    let ty = crate::config::register_data_type_with_description(
        "ORDER_AUDIT_COMPRESSED_VALUE",
        "Actual codec retained local original",
        crate::MessageElement::Dynamic(crate::MessageDataType::Binary, crate::MessageClass::Data),
        &[f.ep],
        crate::ReliableMode::Ordered,
        16,
    )
    .unwrap();
    f.ty = ty;
    f.writer.enable_managed_variable(ty).unwrap();
    let packet = Packet::new(
        ty,
        &[f.ep],
        f.writer.sender_arc().as_ref(),
        f.clock.load(Ordering::Relaxed),
        Arc::<[u8]>::from(vec![b'Q'; 1024]),
    )
    .unwrap()
    .with_nonce(999);
    let id = packet.packet_id();
    // Actual public standalone packing already applies beneficial compression.
    // Retain its real bytes, no header/flag fabrication or second compression.
    let compressed = wire_format::pack_packet(&packet);
    assert_eq!(compressed[0] & 0x11, 1);
    assert_eq!(wire_format::packet_id_from_wire(&compressed).unwrap(), id);
    *CODEC_PROBE_ROUTER
        .get_or_init(|| Mutex::new(Weak::new()))
        .lock()
        .unwrap() = Arc::downgrade(&f.writer);
    CODEC_PROBE_CALLS.store(0, Ordering::SeqCst);
    CODEC_PROBE_HELD.store(0, Ordering::SeqCst);
    let _reset = CodecProbeReset;
    crate::memory_admission::set_probe(Some(codec_owner_probe));
    CODEC_PROBE_REFUSE.store(true, Ordering::SeqCst);
    assert!(
        f.writer.tx_packed(compressed.clone()).is_err(),
        "required plaintext staging refuses before packet admission"
    );
    assert!(
        !queue(&f.writer)
            .iter()
            .any(|row| row["accepted_type"].as_u64() == Some(u64::from(ty.as_u32())))
    );
    assert!(
        f.wire
            .lock()
            .unwrap()
            .iter()
            .all(|row| row["id"].as_u64() != Some(id))
    );
    CODEC_PROBE_REFUSE.store(false, Ordering::SeqCst);
    CODEC_PROBE_CALLS.store(0, Ordering::SeqCst);
    f.writer.tx_packed(compressed).unwrap();
    f.drain();
    assert!(
        CODEC_PROBE_CALLS.load(Ordering::SeqCst) > 0,
        "actual large codec work observed"
    );
    assert_eq!(
        CODEC_PROBE_HELD.load(Ordering::SeqCst),
        0,
        "observed codec scratch admission must not run under writer Core"
    );
    assert_eq!(f.finish("compressed_local", &[id]), vec![id]);
}

#[test]
fn inactive_trace_never_constructs_metadata_value() {
    let _f = Fixture::new();
    let other = Router::new(RouterConfig::new([]).with_sender("inactive-observer"));
    let evaluated = AtomicBool::new(false);
    observe(&other, "must_not_construct", || {
        evaluated.store(true, Ordering::SeqCst);
        serde_json::json!({"inactive":true})
    });
    assert!(!evaluated.load(Ordering::SeqCst));
}

#[test]
fn direct_two_selected_sides_are_attempted_before_return() {
    let mut f = Fixture::new();
    let (second, got, ep) = attach_second_actual_peer(&mut f);
    let p = multi_packet(&mut f, ep, 3);
    assert_two_selected_no_managed_cohort(&f, &p);
    let id = p.packet_id();
    f.writer.tx(p).unwrap();
    // Only receiver service; no sender queue pump may complete the API contract.
    f.peer.process_all_queues().unwrap();
    second.process_all_queues().unwrap();
    assert_eq!(*got.lock().unwrap(), vec![id]);
    assert_eq!(*f.seen.lock().unwrap(), vec![(id, 3)]);
    assert!(
        !f.writer
            .state
            .lock()
            .transmit_queue
            .iter()
            .any(|q| q.accepted_type == f.ty.as_u32())
    );
}

#[test]
fn direct_busy_first_still_attempts_second_before_return() {
    let mut f = Fixture::new();
    let (second, got, ep) = attach_second_actual_peer(&mut f);
    let p = multi_packet(&mut f, ep, 3);
    assert_two_selected_no_managed_cohort(&f, &p);
    let id = p.packet_id();
    let (reached_tx, reached) = mpsc::channel();
    let (resume, resume_rx) = mpsc::channel();
    *f.audit.pause.lock().unwrap() = Some(Pause {
        id,
        reached: reached_tx,
        resume: resume_rx,
    });
    let r = f.writer.clone();
    let producer = Worker::spawn(move || r.tx(p));
    reached
        .recv_timeout(Duration::from_secs(3))
        .expect("original direct owner admitted before Discovery");
    f.armed.store(true, Ordering::Release);
    let r = f.writer.clone();
    let discovery = Worker::spawn(move || {
        r.announce_discovery()?;
        r.process_tx_queue_with_timeout(1)
    });
    f.entered.recv_timeout(Duration::from_secs(3)).unwrap();
    resume.send(()).unwrap();
    producer.join().unwrap().unwrap();
    second.process_all_queues().unwrap();
    assert_eq!(*got.lock().unwrap(), vec![id]);
    assert!(f.seen.lock().unwrap().is_empty());
    assert_eq!(
        f.writer
            .state
            .lock()
            .transmit_queue
            .iter()
            .filter(|q| q.accepted_type == f.ty.as_u32() && RouterInner::local_ordered_side(q))
            .count(),
        1
    );
    f.clock.fetch_add(1, Ordering::Relaxed);
    f.release.send(()).unwrap();
    discovery.join().unwrap().unwrap();
    for _ in 0..8 {
        f.writer.process_all_queues().unwrap();
        f.peer.process_all_queues().unwrap();
        second.process_all_queues().unwrap();
        f.clock.fetch_add(1, Ordering::Relaxed);
    }
    assert_eq!(*got.lock().unwrap(), vec![id]);
    assert_eq!(*f.seen.lock().unwrap(), vec![(id, 3)]);
}

#[test]
fn sibling_token_exhaustion_preserves_original_before_conversion() {
    let mut f = Fixture::new();
    let side = f
        .writer
        .add_side_packet("token-second", |_: &Packet| Ok(()));
    let data = RouterItem::Packet(f.packet(3));
    let claim = TxClaim {
        token: u32::MAX,
        ordered: true,
        side_retry: false,
    };
    {
        let mut st = f.writer.state.lock();
        st.ordered_claim_seq = u32::MAX;
        st.push_transmit(TxQueued {
            disposable: 0,
            item: RouterTxItem::Broadcast(data.clone()),
            ignore_local: true,
            priority: 16,
            delivery_state: QueuedDelivery::ClaimedOrdered,
            accepted_type: f.ty.as_u32(),
            deferred_since_ms: u64::from(claim.token),
            retry_after_ms: 0,
        })
        .unwrap();
    }
    let before = queue(&f.writer);
    assert!(matches!(
        f.writer
            .admit_local_ordered_group(&data, &[0, side], claim, None),
        Err(TelemetryError::HandlerError(
            "local ordered claim tokens exhausted"
        ))
    ));
    assert_eq!(queue(&f.writer), before);
    assert_eq!(f.writer.state.lock().ordered_claim_seq, u32::MAX);
    assert!(f.wire.lock().unwrap().is_empty());
}

#[test]
fn ordinary_group_schema_contention_preserves_synchronous_admission() {
    let mut f = Fixture::new();
    let side = f
        .writer
        .add_side_packet("schema-witness-second", |_: &Packet| Ok(()));
    let data = RouterItem::Packet(f.packet(3));
    let claim = {
        let mut st = f.writer.state.lock();
        let token = st.ordered_claim_seq.checked_add(1).unwrap();
        st.ordered_claim_seq = token;
        st.push_transmit(TxQueued {
            disposable: 0,
            item: RouterTxItem::Broadcast(data.clone()),
            ignore_local: true,
            priority: 16,
            delivery_state: QueuedDelivery::ClaimedOrdered,
            accepted_type: f.ty.as_u32(),
            deferred_since_ms: u64::from(token),
            retry_after_ms: 0,
        })
        .unwrap();
        TxClaim {
            token,
            ordered: true,
            side_retry: false,
        }
    };
    let before = queue(&f.writer);
    let (reached_tx, reached) = mpsc::channel();
    let (resume, resume_rx) = mpsc::channel();
    let (result_tx, results) = mpsc::channel();
    *GROUP_ACCOUNTING_PAUSE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap() = Some(ExpiryPause {
        router: Arc::as_ptr(&f.writer) as usize,
        token: claim.token,
        reached: reached_tx,
        resume: resume_rx,
    });
    let r = f.writer.clone();
    let worker = Worker::spawn(move || {
        let result = r.admit_local_ordered_group(&data, &[0, side], claim, None);
        result_tx.send(result).unwrap();
        Ok(())
    });
    reached
        .recv_timeout(Duration::from_secs(3))
        .expect("actual staged original reached accounting boundary");
    let schema = crate::config::try_prepared_schema_guard().expect("staging released schema");
    resume.send(()).unwrap();
    // Timeout distinguishes legitimate waiting from immediate SchemaBusy refusal;
    // it is not a delivery timeout and does not enlarge any SDK deadline.
    let early = results.recv_timeout(Duration::from_millis(50));
    drop(schema);
    let (immediate, result) = match early {
        Ok(result) => (true, result),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            (false, results.recv_timeout(Duration::from_secs(3)).unwrap())
        }
        Err(error) => panic!("accounting worker disconnected: {error}"),
    };
    worker.join().unwrap().unwrap();
    let after = queue(&f.writer);
    write_case_artifact(
        "ordinary-schema-held",
        &serde_json::json!({"immediate_before_schema_release":immediate,"result":format!("{:?}",result.as_ref().map(|work|work.as_ref().map(Vec::len))),"before":before,"after":after,"clock":f.clock.load(Ordering::Relaxed)}),
    );
    if result.is_err() {
        assert_eq!(
            after, before,
            "schema contention must not partially convert or lose original"
        );
    }
    assert!(
        result.is_ok(),
        "ordinary synchronous admission was spuriously refused by held schema: {:?}",
        result.as_ref().map(|work| work.as_ref().map(Vec::len))
    );
    assert!(
        !immediate,
        "actual held schema must be rechecked only after release"
    );
    assert_eq!(result.unwrap().unwrap().len(), 2);
}

struct CapacityCallbackLease;

impl Drop for CapacityCallbackLease {
    fn drop(&mut self) {
        *CAPACITY_CALLBACK_PROBE
            .get_or_init(|| Mutex::new(None))
            .lock()
            .unwrap() = None;
    }
}

#[test]
fn actual_side_capacity_pressure_retains_original_until_available() {
    // Existing public RFD shared-bus profile: real three-router Discovery,
    // reliable_enabled=false, natural unsequenced frames. No forced wire flags.
    let mut f = Fixture::with_bus_profile(false, true, false);
    let p = f.packet(3);
    let identity = (p.packet_id(), p.timestamp());
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let refusing = Arc::new(AtomicBool::new(true));
    *CAPACITY_CALLBACK_PROBE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap() = Some(CapacityCallbackProbe {
        router: Arc::as_ptr(&f.writer) as usize,
        ty: f.ty,
        refusing: refusing.clone(),
        attempts: attempts.clone(),
    });
    let _lease = CapacityCallbackLease;
    let result = f.writer.tx(p);
    let after_first = queue(&f.writer);
    write_case_artifact(
        "capacity-callback-first",
        &serde_json::json!({"identity":identity,"result":format!("{result:?}"),"attempts":*attempts.lock().unwrap(),"queue":after_first,"wire":*f.wire.lock().unwrap(),"clock":f.clock.load(Ordering::Relaxed)}),
    );
    assert_eq!(
        *attempts.lock().unwrap(),
        vec![identity],
        "one actual public side callback refused"
    );
    assert!(
        f.wire.lock().unwrap().is_empty(),
        "callback refusal retained no wire frame or diagnostic packet"
    );
    assert!(
        result.is_ok(),
        "accepted original must survive transient capacity refusal: {result:?}"
    );
    assert_eq!(after_first.len(), 1);
    assert_eq!(after_first[0]["delivery"], "DeferredLocalOrderedSide");
    assert_eq!(
        after_first[0]["item"]["data"]["id"].as_u64(),
        Some(identity.0)
    );
    assert_eq!(
        after_first[0]["item"]["data"]["utc"].as_u64(),
        Some(identity.1)
    );
    let anchor = after_first[0]["since"].as_u64().unwrap();
    assert_eq!(anchor, f.clock.load(Ordering::Relaxed));
    assert_eq!(after_first[0]["retry_after"].as_u64(), Some(anchor + 1));
    refusing.store(false, Ordering::Release);
    f.clock.fetch_add(1, Ordering::Relaxed);
    f.drain();
    let app = f
        .wire
        .lock()
        .unwrap()
        .iter()
        .filter(|row| row["type"].as_u64() == Some(u64::from(f.ty.as_u32())))
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(app.len(), 1);
    assert_eq!(app[0]["id"].as_u64(), Some(identity.0));
    assert_eq!(app[0]["utc"].as_u64(), Some(identity.1));
    assert_eq!(
        *attempts.lock().unwrap(),
        vec![identity, identity],
        "retry retains immutable ID and original UTC"
    );
    assert_eq!(*f.seen.lock().unwrap(), vec![(identity.0, 3)]);
    assert_eq!(*f.third_seen.lock().unwrap(), vec![(identity.0, 3)]);
    assert!(
        !f.wire
            .lock()
            .unwrap()
            .iter()
            .any(|row| row["type"].as_u64() == Some(u64::from(DataType::TelemetryError.as_u32())))
    );
    assert!(
        !f.writer
            .state
            .lock()
            .transmit_queue
            .iter()
            .any(|row| row.accepted_type == f.ty.as_u32())
    );
    write_case_artifact(
        "capacity-callback-complete",
        &serde_json::json!({"identity":identity,"anchor":anchor,"attempts":*attempts.lock().unwrap(),"wire":app,"queue":queue(&f.writer)}),
    );
}
