//! Canonical catalog streams, schema service freshness and refusal handling.

use super::*;

#[test]
fn canonical_catalog_chunks_do_not_block_independent_latest_reports() {
    use std::sync::{
        Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    };
    let (ty, ep) = schema("LATEST_CANONICAL_CATALOG", crate::ReliableMode::None, 0);
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let router = Router::new_with_clock(
        RouterConfig::new([]).with_sender("RF"),
        Box::new(move || clock.load(Ordering::SeqCst)),
    );
    let allowance = Arc::new(AtomicUsize::new(1));
    let credit = allowance.clone();
    let captured = Arc::new(Mutex::new(Vec::<Arc<[u8]>>::new()));
    let frames = captured.clone();
    let options = RouterSideOptions::default().with_small_packet_transport(192);
    let side = router.add_side_packed_with_options(
        "radio",
        move |raw| {
            if raw.first() == Some(&SIDE_TRANSPORT_KIND_CHUNK)
                && credit
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_err()
            {
                return Err(TelemetryError::Io("side tx busy"));
            }
            frames.lock().unwrap().push(Arc::from(raw));
            Ok(())
        },
        options.clone(),
    );
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    let catalog = crate::discovery::build_discovery_schema("RF", 0).unwrap();
    assert!(catalog.payload().len() > 192);
    let expected_catalog = catalog.payload().to_vec();
    router
        .emit_internal_tx(
            RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: RouterItem::Packet(catalog),
            },
            true,
            true,
        )
        .unwrap();
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    assert_eq!(captured.lock().unwrap().len(), 1);
    assert!(
        !router.state.lock().side_transport[&side]
            .tx_chunk_progress
            .as_ref()
            .unwrap()
            .is_idle()
    );
    now.store(2, Ordering::SeqCst);
    router
        .queue_latest_egress(side, None, &packet(ty, &[ep], "FC", 2, 1))
        .unwrap();
    for tick in 2..=10 {
        now.store(tick, Ordering::SeqCst);
        match router.dispatch_tx_queue_with_timeout(0) {
            Ok(()) | Err(TelemetryError::HandlerError(_)) => {}
            Err(error) => panic!("unexpected dispatch error: {error:?}"),
        }
    }
    assert!(
        captured.lock().unwrap().len() > 1,
        "a canonical catalog owns no TX dictionary history; independent reports must pass before its remaining chunks"
    );
    // Complete the exact retained transfer, then prove both original owners
    // decode in one real receiver despite report/chunk interleaving.
    allowance.store(1000, Ordering::SeqCst);
    now.store(12, Ordering::SeqCst);
    // Busy retry retains and resumes the exact original canonical owner.
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    assert_eq!(router.state.lock().transmit_queue.len(), 0);
    let receiver = Router::new_with_clock(RouterConfig::new([]).with_sender("GS"), Box::new(|| 12));
    let input = receiver.add_side_packed_with_options("radio", |_| Ok(()), options);
    let mut catalogs = Vec::new();
    let mut reports = Vec::new();
    for frame in captured.lock().unwrap().iter() {
        if let Some(canonical) = receiver.decode_side_transport_frame(input, frame).unwrap() {
            let packet = wire_format::unpack_packet(&canonical).unwrap();
            if packet.data_type() == DataType::DiscoverySchema {
                catalogs.push(packet.payload().to_vec());
            }
            if packet.data_type() == ty {
                reports.push((packet.timestamp(), packet.payload().to_vec()));
            }
        }
    }
    assert_eq!(catalogs, [expected_catalog]);
    assert_eq!(reports, [(2, vec![2])]);
}
#[test]
fn schema_service_keeps_two_five_hz_flows_fresh_under_finite_capacity() {
    use std::sync::{
        Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    };
    let flows = [
        schema("LATEST_CATALOG_FLOW_A", crate::ReliableMode::None, 0),
        schema("LATEST_CATALOG_FLOW_B", crate::ReliableMode::None, 0),
    ];
    let now = Arc::new(AtomicU64::new(0));
    let time = now.clone();
    let router = Router::new_with_clock(
        RouterConfig::new([]).with_sender("RF"),
        Box::new(move || time.load(Ordering::SeqCst)),
    );
    // Finite synthetic transport: at most320B per200ms, no unused credit
    // carried forward. This is an SDK service proof, not an RFD profile.
    let allowance = Arc::new(AtomicUsize::new(320));
    let credit = allowance.clone();
    let accepted = Arc::new(Mutex::new(Vec::<Arc<[u8]>>::new()));
    let output = accepted.clone();
    let options = RouterSideOptions::default().with_small_packet_transport(192);
    let side = router.add_side_packed_with_options(
        "finite-radio",
        move |raw| {
            credit
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    n.checked_sub(raw.len())
                })
                .map_err(|_| TelemetryError::Io("side tx busy"))?;
            output.lock().unwrap().push(Arc::from(raw));
            Ok(())
        },
        options.clone(),
    );
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    let request = crate::discovery::build_discovery_schema_request("GS", 0).unwrap();
    router
        .learn_discovery_packet(&request, Some(side), true)
        .unwrap();
    // Freeze the real service's one admitted catalog snapshot. Never inject
    // or replace its owner; production poll/dispatch must retain and finish it.
    let expected = {
        let st = router.state.lock();
        st.transmit_queue
            .iter()
            .find_map(|q| match &q.item {
                RouterTxItem::ToSide {
                    data: RouterItem::Packet(p),
                    ..
                } if p.data_type() == DataType::DiscoverySchema => {
                    Some((p.packet_id(), p.payload().to_vec()))
                }
                _ => None,
            })
            .expect("real schema request admitted a catalog")
    };
    assert!(expected.1.len() > 192);
    let duration = ((expected.1.len().div_ceil(176) as u64) * 200 + 4000).max(8000);
    assert!(
        duration <= 120000,
        "fixture catalog exceeds bounded native scene"
    );
    let time = now.clone();
    let receiver = Router::new_with_clock(
        RouterConfig::new([]).with_sender("GS"),
        Box::new(move || time.load(Ordering::SeqCst)),
    );
    let input = receiver.add_side_packed_with_options("radio", |_| Ok(()), options);
    let mut reports = [Vec::<(u64, u64)>::new(), Vec::new()];
    let mut catalogs = Vec::new();
    for ms in 0..=duration {
        now.store(ms, Ordering::SeqCst);
        if ms % 200 == 0 {
            allowance.store(320, Ordering::SeqCst);
            for (index, &(ty, ep)) in flows.iter().enumerate() {
                router
                    .queue_latest_egress(side, None, &packet(ty, &[ep], "FC", ms, [24, 12][index]))
                    .unwrap();
            }
        }
        router.poll_schema_response_on_side(side).unwrap();
        match router.dispatch_tx_queue_with_timeout(0) {
            Ok(()) | Err(TelemetryError::HandlerError(_)) => {}
            Err(error) => panic!("unexpected finite transport error: {error:?}"),
        }
        for raw in core::mem::take(&mut *accepted.lock().unwrap()) {
            if let Some(canonical) = receiver.decode_side_transport_frame(input, &raw).unwrap() {
                let p = wire_format::unpack_packet(&canonical).unwrap();
                if p.data_type() == DataType::DiscoverySchema {
                    crate::discovery::decode_discovery_schema(&p).unwrap();
                    catalogs.push((p.packet_id(), p.payload().to_vec()));
                }
                for (n, &(ty, _)) in flows.iter().enumerate() {
                    if p.data_type() == ty {
                        assert_eq!(p.payload(), vec![p.timestamp() as u8; [24, 12][n]]);
                        assert!(
                            ms - p.timestamp() <= 500,
                            "fresh report waited{}ms",
                            ms - p.timestamp()
                        );
                        reports[n].push((p.timestamp(), ms));
                    }
                }
            }
        }
    }
    assert_eq!(
        catalogs,
        [expected],
        "the actual service must finish the single original catalog"
    );
    let state = router.state.lock();
    let throttle = &state.discovery_side_throttle[&side];
    assert!(!throttle.schema_response_active() && !throttle.schema_response_pending());
    for flow in reports {
        assert!(
            flow.first().expect("flow delivered a report").1 <= 400,
            "startup schema suppressed the first five-Hz report until {:?}",
            flow.first()
        );
        let steady = flow
            .iter()
            .filter(|(source, _)| *source >= 1000)
            .collect::<Vec<_>>();
        assert!(
            steady.len() as u64 >= (duration - 1000) / 200 - 1,
            "five-Hz report cadence lost during catalog"
        );
        assert!(
            steady.windows(2).all(|w| w[1].1 - w[0].1 <= 400),
            "unbounded report gap"
        );
    }
}
#[test]
fn canonical_stream_proof_retains_unknown_and_stateful_first_refusals() {
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let catalog = crate::discovery::build_discovery_schema("RF", 0).unwrap();
    assert!(catalog.payload().len() > 192);
    let key = crate::side_transport::canonical_packet_progress_key(catalog.packet_id(), 192);
    let mut owner = queued(side, RouterItem::Packet(catalog.clone()));
    owner.disposable = TX_HISTORY_OWNED;
    let mut state = router.state.lock();
    state.sides[side].as_mut().unwrap().opts =
        RouterSideOptions::default().with_small_packet_transport(192);
    state.push_transmit(owner).unwrap();
    assert!(
        state.independently_streaming_catalog(state.transmit_queue.get(0).unwrap(), 0),
        "the actual canonical streaming branch has no history even at its first refusal"
    );
    assert_eq!(state.latest_blocked_side(0), None);
    let mut progress = crate::side_transport::SideTxProgress::default();
    progress.begin(key ^ 1, 0, true).unwrap();
    progress.finish(
        key ^ 1,
        1,
        0,
        &Err::<(), _>(TelemetryError::Io("side tx busy")),
    );
    state
        .side_transport
        .get_mut(&side)
        .unwrap()
        .tx_chunk_progress = Some(Box::new(progress));
    assert_eq!(
        state.latest_blocked_side(0),
        Some(side),
        "no independent catalog can erase ANY outstanding stateful history"
    );
    state
        .side_transport
        .get_mut(&side)
        .unwrap()
        .tx_chunk_progress = None;
    state.sides[side].as_mut().unwrap().opts.reliable_enabled = true;
    assert!(
        !state.independently_streaming_catalog(state.transmit_queue.get(0).unwrap(), 0),
        "hop sequencing can transform the Packet before its callback"
    );
    assert_eq!(state.latest_blocked_side(0), Some(side));
    state.sides[side].as_mut().unwrap().opts.reliable_enabled = false;
    state.retain_transmit(|_| false);
    let mut packed = queued(
        side,
        RouterItem::Packed(crate::shared_bytes::convert(wire_format::pack_packet(
            &catalog,
        ))),
    );
    packed.disposable = TX_HISTORY_OWNED | TX_CANONICAL_OWED | TX_CANONICAL_SERVED;
    state.push_transmit(packed).unwrap();
    assert!(
        !state.independently_streaming_catalog(state.transmit_queue.get(0).unwrap(), 2001),
        "a type peek cannot exempt Packed canonical or wrapped SDT owners"
    );
    assert_eq!(state.latest_blocked_side(2001), Some(side));
    assert_eq!(
        state.transmit_queue.get(0).unwrap().disposable & TX_CANONICAL_TURN,
        0,
        "representation conversion invalidates only its private turn flags"
    );
    assert!(RouterInner::transmit_eviction_candidate(&state.transmit_queue).is_none());
}
#[test]
fn fair_and_priority_pressure_never_evict_opt_in_encoded_history() {
    let (ty, ep) = schema("LATEST_HISTORY_EVICT", crate::ReliableMode::None, 0);
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let mut st = router.state.lock();
    st.transmit_queue = BoundedDeque::new(512, 512, 1.0);
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 0, 1)))
        .unwrap();
    let work = Router::pop_transmit_queue_locked(&mut st, 0, false).unwrap();
    assert_eq!(work.queued.disposable, TX_HISTORY_OWNED);
    let mut retry = work.queued;
    retry.retry_after_ms = 1;
    st.push_transmit(retry).unwrap();
    assert!(RouterInner::tx_bulk_owner(st.transmit_queue.get(0).unwrap()).is_none());
    for tick in 1..=40 {
        let _ = st.push_transmit(queued(
            side,
            packet(ty, &[ep], &format!("FLOOD_{tick}"), tick, 1),
        ));
        assert!(
            st.transmit_queue
                .iter()
                .any(|q| q.disposable == TX_HISTORY_OWNED)
        );
    }
    // Priority admission may reclaim disposable freshness samples, never history.
    let mut control = queued(side, packet(ty, &[ep], "CONTROL", 100, 1));
    control.priority = 255;
    st.push_transmit(control).unwrap();
    assert!(
        st.transmit_queue
            .iter()
            .any(|q| q.disposable == TX_HISTORY_OWNED)
    );
    assert!(st.transmit_queue.bytes_used() <= 512);
    st.memory.max_queue_budget = st.shared_queue_bytes_used();
    let _ = st.push_transmit(queued(side, packet(ty, &[ep], "NEW", 101, 128)));
    assert!(
        st.transmit_queue
            .iter()
            .any(|q| q.disposable == TX_HISTORY_OWNED)
    );
    assert!(st.shared_queue_bytes_used() <= st.memory.max_queue_budget);
}
fn repeated_refusal(interval: u64) {
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    };
    let (ty, ep) = schema(
        if interval == 0 {
            "LATEST_BUSY_SUBMS"
        } else {
            "LATEST_BUSY_1MS"
        },
        crate::ReliableMode::None,
        0,
    );
    let (_, remote) = schema(
        if interval == 0 {
            "LATEST_BUSY_REMOTE0"
        } else {
            "LATEST_BUSY_REMOTE1"
        },
        crate::ReliableMode::None,
        0,
    );
    let (command, command_ep) = schema(
        if interval == 0 {
            "LATEST_COMMAND0"
        } else {
            "LATEST_COMMAND1"
        },
        crate::ReliableMode::None,
        255,
    );
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let sd = Arc::new(AtomicUsize::new(0));
    let disk = sd.clone();
    let handler = EndpointHandler::new_packet_handler(ep, move |_| {
        disk.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    let router = Router::new_with_clock(
        RouterConfig::new([handler]).with_sender("GS"),
        Box::new(move || clock.load(Ordering::SeqCst)),
    );
    let busy = Arc::new(AtomicBool::new(true));
    let refuse = busy.clone();
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = attempts.clone();
    let controls = Arc::new(AtomicUsize::new(0));
    let control = controls.clone();
    let delivered = Arc::new(Mutex::new(Vec::new()));
    let output = delivered.clone();
    let side = router.add_side_packed("radio", move |raw| {
        let info = wire_format::peek_frame_info(raw)?;
        if info.envelope.ty == ty && !info.ack_only() {
            count.fetch_add(1, Ordering::SeqCst);
            if refuse.load(Ordering::SeqCst) {
                return Err(TelemetryError::Io("side tx busy"));
            }
            output.lock().unwrap().push(info.envelope.timestamp_ms);
        } else {
            control.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    router
        .queue_latest_egress(side, None, &packet(ty, &[remote], "GS", 0, 1))
        .unwrap();
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    for tick in 1..=20 {
        now.store(tick * interval, Ordering::SeqCst);
        router
            .tx_item(RouterTxItem::Broadcast(packet(ty, &[ep], "GS", tick, 1)))
            .unwrap();
        router
            .queue_latest_egress(side, None, &packet(ty, &[remote], "GS", tick, 1))
            .unwrap();
        router.dispatch_tx_queue_with_timeout(0).unwrap();
        assert_eq!(
            ticks(&router.state.lock()).len(),
            2,
            "one attempted owner plus newest pending, not one attempted owner per sample"
        );
    }
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        if interval == 0 { 1 } else { 21 },
        "busy service must retry only the existing encoded owner"
    );
    assert_eq!(sd.load(Ordering::SeqCst), 20, "SD acquisition never slows");
    // Commands and ACKs use their ordinary ownership and remain dispatchable.
    router
        .tx_item_impl(
            RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: packet(command, &[command_ep], "GS", 30, 1),
            },
            true,
            false,
        )
        .unwrap();
    let ack = wire_format::pack_reliable_ack("GS", ty, 30, 1);
    router
        .tx_item_impl(
            RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: RouterItem::Packed(crate::shared_bytes::convert(ack)),
            },
            true,
            false,
        )
        .unwrap();
    assert_eq!(controls.load(Ordering::SeqCst), 2);
    let other_count = Arc::new(AtomicUsize::new(0));
    let other = other_count.clone();
    let other_side = router.add_side_packet("other-side", move |_| {
        other.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    for tick in 1..=20 {
        router
            .tx_item_impl(
                RouterTxItem::ToSide {
                    src: None,
                    dst: other_side,
                    data: packet(ty, &[remote], "GS", tick, 1),
                },
                true,
                false,
            )
            .unwrap();
    }
    assert_eq!(other_count.load(Ordering::SeqCst), 20);
    busy.store(false, Ordering::SeqCst);
    now.store(30, Ordering::SeqCst);
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    assert_eq!(*delivered.lock().unwrap(), [0, 20]);
}
#[test]
fn submillisecond_refusal_defers_fresh_encoding_without_blocking_sd_controls_or_other_sides() {
    repeated_refusal(0);
}
#[test]
fn millisecond_refusal_defers_fresh_encoding_without_blocking_sd_controls_or_other_sides() {
    repeated_refusal(1);
}
#[test]
fn invalid_packed_payload_cannot_displace_a_valid_pending_sample() {
    let (ty, ep) = schema("LATEST_INVALID", crate::ReliableMode::None, 0);
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let RouterItem::Packet(p) = packet(ty, &[ep], "GS", 2, 1) else {
        unreachable!()
    };
    let mut raw = wire_format::pack_packet(&p).to_vec();
    raw.truncate(raw.len() - 4);
    // Valid CRC, malformed header: both endpoint-encoding bits set never
    // occurs in a canonical frame (a v7 frame has no declared payload
    // length to mismatch).
    raw[0] |= 0x60;
    let crc = crc32fast::hash(&raw);
    raw.extend_from_slice(&crc.to_le_bytes());
    let invalid = RouterItem::Packed(crate::shared_bytes::convert(Arc::<[u8]>::from(raw)));
    let mut st = router.state.lock();
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 1, 1)))
        .unwrap();
    assert!(!st.latest_data_eligible(&invalid, 0));
    st.push_transmit(queued(side, invalid)).unwrap();
    assert_eq!(st.transmit_queue.len(), 2);
    assert_eq!(
        with_view(
            match &st.transmit_queue.get(0).unwrap().item {
                RouterTxItem::ToSide { data, .. } => data,
                _ => unreachable!(),
            },
            |v| v.timestamp()
        ),
        Some(1)
    );
}
