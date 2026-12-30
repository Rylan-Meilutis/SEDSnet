use super::*;

/// Frames in flight: (destination, side, bytes).
type Air = Arc<std::sync::Mutex<Vec<(Arc<Router>, RouterSideId, Vec<u8>)>>>;

/// An application that has decided a peer is out of range (an N7 that took
/// over from a primary it can no longer hear) retires it at once: a frame
/// owed to it and to a reachable owner completes on the reachable owner's
/// receipt, and one owed only to it completes now, instead of both waiting
/// for the full retry span on a peer that can never answer.
#[test]
fn forgetting_a_peer_retires_it_from_pending_frames() {
    crate::tests::ensure_common_test_schema();
    let endpoint = DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "FORGET_PEER_WRITE",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[endpoint],
        crate::ReliableMode::Unordered,
        16,
    )
    .unwrap();
    let node = Router::new_with_clock(RouterConfig::new([]).with_sender("N7"), Box::new(|| 1000));
    let radio = node.add_side_packed("radio", |_| Ok(()));
    node.clear_queues();
    let (n5, n0) = (Router::sender_hash("N5"), Router::sender_hash("N0"));
    let frame = |timestamp: u64, owners: &[u64]| {
        let packet =
            Packet::new(ty, &[endpoint], "N7", timestamp, Arc::<[u8]>::from([1u8])).unwrap();
        let item = RouterItem::Packed(crate::shared_bytes::convert(wire_format::pack_packet(
            &packet,
        )));
        let id = Router::get_hash(&item);
        node.register_end_to_end_reliable_tx(
            &item,
            Some(
                owners
                    .iter()
                    .map(|owner| (*owner, radio))
                    .collect::<OrdMap<_, _>>(),
            ),
        )
        .unwrap();
        id
    };
    let both = frame(1, &[n5, n0]);
    let n0_only = frame(2, &[n0]);
    let n5_only = frame(3, &[n5]);

    assert_eq!(node.forget_peer("N0").unwrap(), 2);
    {
        let st = node.state.lock();
        assert_eq!(
            st.end_to_end_reliable_tx[&both]
                .pending_destinations
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![n5],
            "still owed to the reachable owner"
        );
        assert!(
            !st.end_to_end_reliable_tx.contains_key(&n0_only),
            "owed to no one else: complete"
        );
        assert_eq!(
            st.end_to_end_reliable_tx[&n5_only]
                .pending_destinations
                .len(),
            1,
            "untouched"
        );
    }
    let receipt = Packet::new_with_wire_contract(
        DataType::ReliableAck,
        message_meta(DataType::ReliableAck).endpoints_ref(),
        "E2EACK:N5",
        2,
        3,
        Arc::<[u8]>::from(both.to_le_bytes()),
        None,
        Arc::from([n5, Router::sender_hash("N7")]),
    )
    .unwrap();
    node.handle_internal_reliable_packet(&receipt, Some(radio), true)
        .unwrap();
    assert!(
        !node.state.lock().end_to_end_reliable_tx.contains_key(&both),
        "the reachable owner's receipt completes it"
    );
    assert_eq!(node.forget_peer("N0").unwrap(), 0, "nothing left to retire");
}

/// Forgetting a peer never completes a frame of a declared-urgent type (as
/// complete_reliable never does): one owed only to the forgotten peer stays
/// pending and retries out its span; one also owed to a reachable owner
/// still drops the forgotten peer and waits for that owner's receipt. A type
/// merely named `ABORT`, never declared urgent, gets no such protection:
/// SEDSnet takes behaviour from declarations only, never from names.
#[test]
fn forgetting_a_peer_never_completes_a_declared_urgent_frame() {
    crate::tests::ensure_common_test_schema();
    let endpoint = DataEndpoint::named("RADIO");
    let register = |name: &str| {
        crate::config::register_data_type_with_description(
            name,
            "",
            crate::MessageElement::Static(
                1,
                crate::MessageDataType::UInt8,
                crate::MessageClass::Data,
            ),
            &[endpoint],
            crate::ReliableMode::Unordered,
            16,
        )
        .unwrap()
    };
    // The same ABORT definition router_managed_refresh registers (the type
    // registry is process-wide).
    let abort_ep =
        crate::config::register_endpoint("GENERIC_REFRESH_CHURN_ENDPOINT", false).unwrap();
    let abort = crate::config::register_data_type_with_description(
        "ABORT",
        "Diagnostic application Stop ownership",
        crate::MessageElement::Dynamic(crate::MessageDataType::String, crate::MessageClass::Error),
        &[abort_ep],
        crate::ReliableMode::Unordered,
        0,
    )
    .unwrap();
    let urgent = register("FORGET_PEER_URGENT");
    assert!(crate::set_type_scheduling_class(urgent, -1));
    let node = Router::new_with_clock(RouterConfig::new([]).with_sender("N7"), Box::new(|| 1000));
    let radio = node.add_side_packed("radio", |_| Ok(()));
    node.clear_queues();
    let (n5, n0) = (Router::sender_hash("N5"), Router::sender_hash("N0"));
    let frame = |ty: DataType, timestamp: u64, owners: &[u64]| {
        let ep = if ty == abort { abort_ep } else { endpoint };
        let packet = Packet::new(ty, &[ep], "N7", timestamp, Arc::<[u8]>::from(*b"K")).unwrap();
        let item = RouterItem::Packed(crate::shared_bytes::convert(wire_format::pack_packet(
            &packet,
        )));
        let id = Router::get_hash(&item);
        node.register_end_to_end_reliable_tx(
            &item,
            Some(
                owners
                    .iter()
                    .map(|owner| (*owner, radio))
                    .collect::<OrdMap<_, _>>(),
            ),
        )
        .unwrap();
        id
    };
    let abort_n0_only = frame(abort, 1, &[n0]);
    let urgent_n0_only = frame(urgent, 2, &[n0]);
    let urgent_both = frame(urgent, 3, &[n5, n0]);
    let abort_both = frame(abort, 4, &[n5, n0]);
    assert_eq!(
        node.forget_peer("N0").unwrap(),
        3,
        "every frame but the urgent one owed to the forgotten peer alone"
    );
    let st = node.state.lock();
    assert_eq!(
        st.end_to_end_reliable_tx[&urgent_n0_only]
            .pending_destinations
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![n0],
        "an urgent frame owed to no one else is never completed by forget_peer"
    );
    assert_eq!(
        st.end_to_end_reliable_tx[&urgent_both]
            .pending_destinations
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![n5],
        "an urgent frame still owed to a reachable owner waits for its receipt"
    );
    assert!(
        !st.end_to_end_reliable_tx.contains_key(&abort_n0_only),
        "an undeclared type named ABORT completes like any other type"
    );
    assert_eq!(
        st.end_to_end_reliable_tx[&abort_both]
            .pending_destinations
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![n5],
        "and drops the forgotten owner like any other type"
    );
    drop(st);
    // complete_reliable follows the same declaration, never the name.
    assert!(matches!(
        node.complete_reliable(urgent_both),
        Err(crate::TelemetryError::PermissionDenied)
    ));
    assert!(
        node.state
            .lock()
            .end_to_end_reliable_tx
            .contains_key(&urgent_both)
    );
    assert_eq!(node.complete_reliable(abort_both), Ok(true));
    assert!(crate::set_type_scheduling_class(urgent, 0));
    assert_eq!(
        node.complete_reliable(urgent_both),
        Ok(true),
        "no longer declared urgent: completes like any other type"
    );
}

/// A station that went silent (its discovery leave lost): an Unordered
/// frame the N0 acknowledged but the N7 never did completes for the N0 when
/// its retries run out, and the N7 is retired from the other Unordered
/// frames still pending. It stays owed every Ordered frame (the application
/// re-sends from an Ordered exhaustion and its owners) and every frame of a
/// declared-urgent type; a type merely named `ABORT` is retired like any
/// other Unordered type.
#[test]
fn an_owner_that_missed_every_retry_is_retired_not_the_stream() {
    crate::tests::ensure_common_test_schema();
    let endpoint = DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "SILENT_OWNER_UNORDERED",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[endpoint],
        crate::ReliableMode::Unordered,
        16,
    )
    .unwrap();
    let ordered = crate::config::register_data_type_with_description(
        "SILENT_OWNER_ORDERED",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[endpoint],
        crate::ReliableMode::Ordered,
        16,
    )
    .unwrap();
    let abort_ep =
        crate::config::register_endpoint("GENERIC_REFRESH_CHURN_ENDPOINT", false).unwrap();
    let abort = crate::config::register_data_type_with_description(
        "ABORT",
        "Diagnostic application Stop ownership",
        crate::MessageElement::Dynamic(crate::MessageDataType::String, crate::MessageClass::Error),
        &[abort_ep],
        crate::ReliableMode::Unordered,
        0,
    )
    .unwrap();
    let urgent = crate::config::register_data_type_with_description(
        "SILENT_OWNER_URGENT",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[endpoint],
        crate::ReliableMode::Unordered,
        16,
    )
    .unwrap();
    assert!(crate::set_type_scheduling_class(urgent, -1));
    let now = Arc::new(core::sync::atomic::AtomicU64::new(1_000));
    let clock = now.clone();
    let node = Router::new_with_clock(
        RouterConfig::new([]).with_sender("N5"),
        Box::new(move || clock.load(Ordering::SeqCst)),
    );
    let radio = node.add_side_packed("radio", |_| Ok(()));
    node.clear_queues();
    let (n0, rr) = (Router::sender_hash("N0"), Router::sender_hash("N7"));
    let frame = |ty: DataType, ep: DataEndpoint, timestamp: u64, owners: &[u64]| {
        let packet = Packet::new(ty, &[ep], "N5", timestamp, Arc::<[u8]>::from(*b"K")).unwrap();
        let item = node
            .attach_wire_contract_to_item(RouterItem::Packet(packet), owners)
            .unwrap();
        let id = Router::get_hash(&item);
        node.register_end_to_end_reliable_tx(
            &item,
            Some(
                owners
                    .iter()
                    .map(|owner| (*owner, radio))
                    .collect::<OrdMap<_, _>>(),
            ),
        )
        .unwrap();
        id
    };
    let head = frame(ty, endpoint, 1, &[n0, rr]);
    // The N0 acknowledges the head; the N7 never answers.
    node.state
        .lock()
        .end_to_end_reliable_tx
        .get_mut(&head)
        .unwrap()
        .pending_destinations
        .remove(&n0);
    let span = runtime_reliable_retransmit_ms() * (u64::from(runtime_reliable_max_retries()) + 2);
    let (mut later, mut ordered_rr, mut abort_rr, mut urgent_rr) = (None, None, None, None);
    let mut elapsed = 0;
    while node.state.lock().end_to_end_reliable_tx.contains_key(&head) && elapsed < 2 * span {
        if later.is_none() && elapsed >= span / 2 {
            // Sent while the head still retries: another Unordered frame, an
            // Ordered one, an undeclared type named ABORT and a declared-urgent
            // one, each also owed to the N7.
            later = Some(frame(ty, endpoint, 2, &[n0, rr]));
            ordered_rr = Some(frame(ordered, endpoint, 3, &[n0, rr]));
            abort_rr = Some(frame(abort, abort_ep, 4, &[n0, rr]));
            urgent_rr = Some(frame(urgent, endpoint, 5, &[n0, rr]));
        }
        now.fetch_add(10, Ordering::SeqCst);
        elapsed += 10;
        let _ = node.process_all_queues_with_timeout(0);
    }
    let st = node.state.lock();
    assert!(
        !st.end_to_end_reliable_tx.contains_key(&head),
        "the head completed for the N0"
    );
    let owners = |id: u64| {
        st.end_to_end_reliable_tx[&id]
            .pending_destinations
            .keys()
            .copied()
            .collect::<Vec<_>>()
    };
    assert_eq!(
        owners(later.unwrap()),
        vec![n0],
        "the silent N7 is retired from the other Unordered frames"
    );
    let mut both = vec![n0, rr];
    both.sort_unstable();
    assert_eq!(
        owners(ordered_rr.unwrap()),
        both,
        "an Ordered frame keeps every owner"
    );
    assert_eq!(
        owners(urgent_rr.unwrap()),
        both,
        "a declared-urgent frame keeps every owner"
    );
    assert_eq!(
        owners(abort_rr.unwrap()),
        vec![n0],
        "an undeclared type named ABORT is retired like any Unordered type"
    );
    drop(st);
    assert!(crate::set_type_scheduling_class(urgent, 0));
    // Counted with the exhaustion counters: the N7 retired from the head
    // and the later Unordered frame, the head completed only after it.
    let counts = node.export_runtime_stats().reliable.exhausted;
    assert_eq!(
        (
            counts.silent_owner_retired_unordered,
            counts.silent_owner_completed_unordered,
            counts.silent_owner_retired_ordered,
            counts.silent_owner_completed_ordered,
            counts.end_to_end_unordered,
        ),
        (3, 1, 0, 0, 0),
        "{counts:?}"
    );
}

/// N7 and N0 share a radio bus with N5, which relays onto a CAN side where
/// N1 is. After the N0 is cut and the N7 forgets it (its takeover), a
/// reliable frame from the N7 to an N1 endpoint must still reach N1 through
/// N5 and N1's receipt must complete it at the N7.
#[test]
fn after_forgetting_the_primary_a_frame_still_reaches_a_board_behind_the_relay() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "FORGET_RELAY_WRITE",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::Unordered,
        16,
    )
    .unwrap();
    let now = Arc::new(AtomicU64::new(1_000));
    let clock = |n: &Arc<AtomicU64>| {
        let n = n.clone();
        Box::new(move || n.load(Ordering::Relaxed)) as Box<dyn Clock + Send + Sync>
    };
    let got = Arc::new(AtomicU32::new(0));
    let g = got.clone();
    let n1 = Arc::new(Router::new_with_clock(
        RouterConfig::new([EndpointHandler::new_packet_handler(ep, move |_| {
            g.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })])
        .with_sender("N1"),
        clock(&now),
    ));
    let n5 = Arc::new(Router::new_with_clock(
        RouterConfig::new([]).with_sender("N5"),
        clock(&now),
    ));
    let n7 = Arc::new(Router::new_with_clock(
        RouterConfig::new([]).with_sender("N7"),
        clock(&now),
    ));
    let n0 = Arc::new(Router::new_with_clock(
        RouterConfig::new([]).with_sender("N0"),
        clock(&now),
    ));
    // Frames in flight: (destination, side, bytes)
    let air: Air = Arc::new(Mutex::new(Vec::new()));
    let n0_up = Arc::new(AtomicBool::new(true));
    // Side ids: n5 0 radio, 1 can; n7 0 radio; n0 0 radio; n1 0 can.
    let (a, f, g2, r2) = (air.clone(), n1.clone(), n0.clone(), n7.clone());
    let up = n0_up.clone();
    n5.add_side_packed("radio", move |b| {
        let mut q = a.lock().unwrap();
        q.push((r2.clone(), 0, b.to_vec()));
        if up.load(Ordering::Relaxed) {
            q.push((g2.clone(), 0, b.to_vec()));
        }
        Ok(())
    });
    let a = air.clone();
    n5.add_side_packed("can", move |b| {
        a.lock().unwrap().push((f.clone(), 0, b.to_vec()));
        Ok(())
    });
    let (a, rfc, g3) = (air.clone(), n5.clone(), n0.clone());
    let up = n0_up.clone();
    n7.add_side_packed("radio", move |b| {
        let mut q = a.lock().unwrap();
        q.push((rfc.clone(), 0, b.to_vec()));
        if up.load(Ordering::Relaxed) {
            q.push((g3.clone(), 0, b.to_vec()));
        }
        Ok(())
    });
    let (a, rfc, r3) = (air.clone(), n5.clone(), n7.clone());
    let up = n0_up.clone();
    n0.add_side_packed("radio", move |b| {
        if up.load(Ordering::Relaxed) {
            let mut q = a.lock().unwrap();
            q.push((rfc.clone(), 0, b.to_vec()));
            q.push((r3.clone(), 0, b.to_vec()));
        }
        Ok(())
    });
    let (a, rfc) = (air.clone(), n5.clone());
    n1.add_side_packed("can", move |b| {
        a.lock().unwrap().push((rfc.clone(), 1, b.to_vec()));
        Ok(())
    });
    let all = [n1.clone(), n5.clone(), n7.clone(), n0.clone()];
    let pump = |rounds: usize| {
        for _ in 0..rounds {
            for r in &all {
                r.process_all_queues().unwrap();
            }
            let batch: Vec<_> = air.lock().unwrap().drain(..).collect();
            for (to, side, bytes) in batch {
                let _ = to.rx_packed_from_side(&bytes, side);
            }
        }
    };
    for r in &all {
        r.announce_discovery().unwrap();
    }
    pump(20);
    for r in &all {
        r.announce_discovery().unwrap();
    }
    pump(20);
    let send = |ts: u64| {
        n7.tx(Packet::new(ty, &[ep], "N7", ts, Arc::<[u8]>::from([1u8])).unwrap())
            .unwrap();
        pump(20);
    };
    send(2);
    assert_eq!(
        got.load(Ordering::Relaxed),
        1,
        "baseline: N1 receives through N5"
    );
    assert!(
        n7.export_reliable_pending_stats().is_empty(),
        "baseline: N1's receipt completes it"
    );
    n0_up.store(false, Ordering::Relaxed);
    assert!(n7.forget_peer("N0").is_ok());
    send(3);
    assert_eq!(
        got.load(Ordering::Relaxed),
        2,
        "after forgetting the primary N1 still receives"
    );
    assert!(
        n7.export_reliable_pending_stats().is_empty(),
        "and its receipt still completes it"
    );
}

/// fullnet C-fix2/Cshort: the primary forgot an idle (listening) N7 when it
/// went Offline, and later the N1 behind N5 refused the N7's takeover
/// FLIGHT_STATE and FLIGHT_COMMAND (its handler-level refusal counter rose)
/// while N5 accepted them. The N1 authorizes a station by resolving the
/// frame's compact sender address to its hostname. Does the primary's forget
/// make a board behind the relay lose the N7?
#[test]
fn a_board_behind_the_relay_keeps_resolving_a_peer_another_station_forgot() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(1_000));
    let clock = |n: &Arc<AtomicU64>| {
        let n = n.clone();
        Box::new(move || n.load(Ordering::Relaxed)) as Box<dyn Clock + Send + Sync>
    };
    let n1 = Arc::new(Router::new_with_clock(
        RouterConfig::new([]).with_sender("N1"),
        clock(&now),
    ));
    let n5 = Arc::new(Router::new_with_clock(
        RouterConfig::new([]).with_sender("N5"),
        clock(&now),
    ));
    let n7 = Arc::new(Router::new_with_clock(
        RouterConfig::new([]).with_sender("N7"),
        clock(&now),
    ));
    let n0 = Arc::new(Router::new_with_clock(
        RouterConfig::new([]).with_sender("N0"),
        clock(&now),
    ));
    let air: Air = Arc::new(Mutex::new(Vec::new()));
    let radio = [n5.clone(), n7.clone(), n0.clone()];
    for (me, side) in [(n5.clone(), 0usize), (n7.clone(), 0), (n0.clone(), 0)] {
        let (a, peers) = (air.clone(), radio.clone());
        let mine = me.clone();
        me.add_side_packed("radio", move |b| {
            let mut q = a.lock().unwrap();
            for p in &peers {
                if !Arc::ptr_eq(p, &mine) {
                    q.push((p.clone(), 0, b.to_vec()));
                }
            }
            Ok(())
        });
        let _ = side;
    }
    let (a, f) = (air.clone(), n1.clone());
    n5.add_side_packed("can", move |b| {
        a.lock().unwrap().push((f.clone(), 0, b.to_vec()));
        Ok(())
    });
    let (a, r) = (air.clone(), n5.clone());
    n1.add_side_packed("can", move |b| {
        a.lock().unwrap().push((r.clone(), 1, b.to_vec()));
        Ok(())
    });
    let all = [n1.clone(), n5.clone(), n7.clone(), n0.clone()];
    let pump = |rounds: usize| {
        for _ in 0..rounds {
            for r in &all {
                r.process_all_queues().unwrap();
            }
            let batch: Vec<_> = air.lock().unwrap().drain(..).collect();
            for (to, side, bytes) in batch {
                let _ = to.rx_packed_from_side(&bytes, side);
            }
        }
    };
    for _ in 0..2 {
        for r in &all {
            r.announce_discovery().unwrap();
        }
        pump(20);
    }
    // What the N7's frames carry as their source (seen on air: the name's identity).
    let n7_sender = format!("@addr:{}", crate::packet::sender_address_u32("N7"));
    assert!(
        n5.sender_matches_hostname(&n7_sender, "N7"),
        "N5 resolves the N7"
    );
    assert!(
        n1.sender_matches_hostname(&n7_sender, "N7"),
        "N1 resolves the N7 through N5"
    );
    // The primary decides the N7 is out of range and forgets it, then keeps announcing.
    n0.forget_peer("N7").unwrap();
    now.fetch_add(1_000, Ordering::Relaxed);
    for r in [&n0, &n5] {
        r.announce_discovery().unwrap();
    }
    pump(20);
    assert!(
        n5.sender_matches_hostname(&n7_sender, "N7"),
        "N5 still resolves the N7"
    );
    assert!(
        n1.sender_matches_hostname(&n7_sender, "N7"),
        "N1 still resolves the N7 after the primary forgot it"
    );
}
