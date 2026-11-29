//! Chunk identity, schema liveness, template capacity and restarting peers.

use super::*;

#[test]
fn relay_chunk_identity_and_loss_are_bounded() {
    crate::tests::ensure_common_test_schema();
    let relay = Relay::new(Box::new(|| 0));
    let side = relay.add_side_packed_with_options(
        "CAN",
        |_| Ok(()),
        RelaySideOptions::default()
            .with_template_transport()
            .with_point_to_point(),
    );
    // Relay full frames include a leading one-byte template ID, then a real
    // frame: a reassembled FULL body is CRC-checked as it enters.
    let body = |fill| {
        let mut out = vec![fill];
        out.extend_from_slice(&crate::tests::canonical_frame_with_payload(160, fill));
        out
    };
    let a = wrap_side_transport_frame(SIDE_TRANSPORT_KIND_FULL, &body(1));
    let b = wrap_side_transport_frame(SIDE_TRANSPORT_KIND_FULL, &body(2));
    let first = relay
        .split_side_transport_frame(side, a.clone(), 128)
        .unwrap()
        .collect::<Vec<_>>();
    let repeat = relay
        .split_side_transport_frame(side, a, 128)
        .unwrap()
        .collect::<Vec<_>>();
    let second = relay
        .split_side_transport_frame(side, b, 128)
        .unwrap()
        .collect::<Vec<_>>();
    assert_eq!(&first[0][1..3], &repeat[0][1..3]);
    assert_ne!(&first[0][1..3], &second[0][1..3]);
    assert!(
        relay
            .decode_side_transport_frame(side, &first[0])
            .unwrap()
            .is_none()
    );
    let mut decoded = None;
    for frame in second {
        decoded = relay.decode_side_transport_frame(side, &frame).unwrap();
    }
    let b_frame = body(2);
    let packet = |bytes: &[u8]| {
        let p = crate::wire_format::unpack_packet(bytes).unwrap();
        (p.data_type(), p.payload().to_vec())
    };
    assert_eq!(packet(decoded.unwrap().as_ref()), packet(&b_frame[1..]));
    for i in 0..1000u32 {
        let mut data = vec![0; 180];
        data[..4].copy_from_slice(&i.to_le_bytes());
        let frame = wrap_side_transport_frame(SIDE_TRANSPORT_KIND_FULL, &data);
        let chunks = relay
            .split_side_transport_frame(side, frame, 128)
            .unwrap()
            .collect::<Vec<_>>();
        relay.decode_side_transport_frame(side, &chunks[0]).unwrap();
        assert!(relay.state.lock().side_transport[&side].rx_chunks.len() <= 4);
    }
}

#[test]
fn unacknowledged_schema_does_not_silence_relay_liveness() {
    use std::sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    };
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let emitted = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let output = emitted.clone();
    let relay = Relay::new(Box::new(move || clock.load(Ordering::Relaxed)));
    let side = relay.add_side_packed_with_options(
        "CAN",
        move |frame| {
            output.lock().unwrap().push(frame.to_vec());
            Ok(())
        },
        RelaySideOptions {
            reliable_enabled: true,
            ..Default::default()
        },
    );
    relay.announce_discovery().unwrap();
    relay.process_tx_queue().unwrap();
    let held_schema = relay.test_hold_schema_owner(side, 0).unwrap();
    assert!(
        relay
            .state
            .lock()
            .reliable_tx
            .iter()
            .any(|((s, ty), tx)| *s == side
                && *ty == crate::DataType::DiscoverySchema.as_u32()
                && !tx.sent.is_empty())
    );
    assert!(
        relay
            .state
            .lock()
            .reliable_tx
            .get(&(side, crate::DataType::DiscoverySchema.as_u32()))
            .and_then(|stream| stream.sent.get(&held_schema.0))
            .is_some_and(|sent| sent.bytes.as_ref() == held_schema.1.as_ref())
    );
    emitted.lock().unwrap().clear();
    for ms in (1_000..=60_000).step_by(1_000) {
        now.store(ms, Ordering::Relaxed);
        relay.poll_discovery().unwrap();
        // Hold the schema ACK outstanding; drain only new advertisements.
        drain_originals_without_reliable_timeouts(&relay).unwrap();
    }
    assert!(
        relay
            .state
            .lock()
            .reliable_tx
            .get(&(side, crate::DataType::DiscoverySchema.as_u32()))
            .and_then(|stream| stream.sent.get(&held_schema.0))
            .is_some_and(|sent| sent.bytes.as_ref() == held_schema.1.as_ref())
    );
    let frames = emitted.lock().unwrap();
    let types: Vec<_> = frames
        .iter()
        .map(|frame| wire_format::peek_envelope(frame).unwrap().ty)
        .collect();
    let pings = types
        .iter()
        .filter(|ty| **ty == crate::DataType::DiscoveryAnnounce)
        .count();
    assert!(
        (3..=5).contains(&pings),
        "keepalives must continue at a bounded rate despite a lost schema ACK; got {pings}"
    );
    assert!(
        types
            .iter()
            .all(|ty| *ty != crate::DataType::DiscoveryTopology)
    );
}

#[test]
fn zero_template_capacity_does_not_retain_timestamp_entries() {
    crate::tests::ensure_common_test_schema();
    let ty = crate::config::register_data_type_with_description(
        "RELAY_ZERO_TEMPLATE_CAPACITY",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[crate::DataEndpoint::named("RADIO")],
        crate::ReliableMode::None,
        1,
    )
    .unwrap();
    let tx = Relay::new(Box::new(|| 0));
    let rx = Relay::new(Box::new(|| 0));
    let opts = RelaySideOptions {
        max_side_transport_templates: 0,
        ..RelaySideOptions::default()
            .with_small_packet_transport(0)
            .with_point_to_point()
    };
    let a = tx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
    let b = rx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
    for index in 0..32 {
        let packet = Packet::new(
            ty,
            &[crate::DataEndpoint::named("RADIO")],
            &format!("PEER{index}"),
            index,
            Arc::<[u8]>::from([0u8]),
        )
        .unwrap();
        let raw = wire_format::pack_packet(&packet);
        let frames = tx
            .encode_side_transport_frames(
                a,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(
            rx.decode_side_transport_frame(b, &frames[0]).unwrap(),
            Some(crate::shared_bytes::convert(raw))
        );
    }
    let st = tx.state.lock();
    assert!(st.side_transport[&a].tx_template_ids.is_empty());
    assert!(
        st.side_transport[&a].tx_last_timestamps.is_empty(),
        "disabled compression must not leak one timestamp entry per header"
    );
    drop(st);
    let st = rx.state.lock();
    assert_eq!(st.side_transport[&b].rx_template_count(), 0);
    assert!(
        st.side_transport[&b].rx_last_timestamps.is_empty(),
        "zero-capacity RX must not retain timestamps without templates"
    );
}

#[test]
fn reliable_control_survives_a_missing_compact_dictionary() {
    crate::tests::ensure_common_test_schema();
    let status = crate::config::register_data_type_with_description(
        "RELAY_RELIABLE_HEADER_RECOVERY",
        "ordered status header recovery",
        crate::MessageElement::Static(2, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[crate::DataEndpoint::named("RADIO")],
        crate::ReliableMode::Ordered,
        200,
    )
    .unwrap();
    for ty in [
        crate::DataType::ReliableAck,
        crate::DataType::ReliablePartialAck,
        crate::DataType::ReliablePacketRequest,
        status,
    ] {
        let tx = Relay::new(Box::new(|| 0));
        let rx = Relay::new(Box::new(|| 0));
        let opts = RelaySideOptions::default()
            .with_small_packet_transport(0)
            .with_point_to_point();
        let a = tx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
        let b = rx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
        let packet = Packet::new(
            ty,
            crate::message_meta(ty).endpoints_ref(),
            "GS",
            100,
            Arc::<[u8]>::from(vec![0u8; crate::get_needed_message_size(ty)]),
        )
        .unwrap();
        let raw = wire_format::pack_packet(&packet);
        let _ = tx
            .encode_side_transport_frames(
                a,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap();
        // Lose the initial header (or restart the receiver), then send control.
        let frames = tx
            .encode_side_transport_frames(a, opts, crate::shared_bytes::convert(raw.clone()))
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(
            rx.decode_side_transport_frame(b, &frames[0]).unwrap(),
            Some(crate::shared_bytes::convert(raw)),
            "reliability control cannot depend on a possibly lost template"
        );
        assert!(
            tx.state.lock().side_transport[&a]
                .tx_template_ids
                .is_empty(),
            "self-describing reliable frames must not retain unused TX templates"
        );
        assert_eq!(
            rx.state.lock().side_transport[&b].rx_template_count(),
            0,
            "self-describing reliable frames must not consume the RX dictionary"
        );
    }
}

#[test]
fn restarting_peer_refreshes_relay_application_headers_without_erasing_rx() {
    crate::tests::ensure_common_test_schema();
    let ty = crate::config::register_data_type_with_description(
        "RELAY_RESTART_BEST_EFFORT",
        "",
        crate::MessageElement::Static(12, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[crate::DataEndpoint::named("RADIO")],
        crate::ReliableMode::None,
        1,
    )
    .unwrap();
    for schema_request in [false, true] {
        let tx = Relay::new(Box::new(|| 100));
        let opts = RelaySideOptions::default()
            .with_small_packet_transport(0)
            .with_point_to_point();
        let side = tx.add_side_packed_with_options("uart", |_| Ok(()), opts.clone());
        let unrelated = tx.add_side_packed_with_options("radio", |_| Ok(()), opts.clone());
        let packet = Packet::new(
            ty,
            &[crate::DataEndpoint::named("RADIO")],
            "AB",
            50,
            Arc::<[u8]>::from([0u8; 12]),
        )
        .unwrap();
        let raw = wire_format::pack_packet(&packet);
        let initial = tx
            .encode_side_transport_frames(
                side,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap()
            .collect::<Vec<_>>();
        tx.decode_side_transport_frame(side, &initial[0])
            .unwrap()
            .unwrap();
        let _ = tx
            .encode_side_transport_frames(
                unrelated,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap();
        let request = if schema_request {
            discovery::build_discovery_schema_request("GS", 2)
        } else {
            discovery::build_discovery_topology_request("GS", 2)
        }
        .unwrap();
        tx.learn_discovery_item(side, &RouterItem::Packet(request))
            .unwrap();
        let restarted = Relay::new(Box::new(|| 100));
        let rx = restarted.add_side_packed_with_options("uart", |_| Ok(()), opts.clone());
        let frames = tx
            .encode_side_transport_frames(
                side,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap()
            .collect::<Vec<_>>();
        assert!(
            restarted
                .decode_side_transport_frame(rx, &frames[0])
                .unwrap()
                .is_some()
        );
        assert_eq!(tx.state.lock().side_transport[&side].rx_template_count(), 1);
        let frames = tx
            .encode_side_transport_frames(
                unrelated,
                opts.clone(),
                crate::shared_bytes::convert(raw),
            )
            .unwrap()
            .collect::<Vec<_>>();
        let empty = Relay::new(Box::new(|| 100));
        let rx = empty.add_side_packed_with_options("uart", |_| Ok(()), opts);
        assert!(matches!(
            empty.decode_side_transport_frame(rx, &frames[0]),
            Err(TelemetryError::Unpack("unknown side compact template"))
        ));
    }
}

#[test]
fn queue_service_expires_incomplete_transfers_without_new_fragments() {
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
    let clock = now.clone();
    let router = Relay::new(Box::new(move || {
        clock.load(core::sync::atomic::Ordering::Relaxed)
    }));
    let side = router.add_side_packed("CAN", |_| Ok(()));
    let retained = Arc::<[u8]>::from([42; 128]);
    let witness = Arc::downgrade(&retained);
    router
        .state
        .lock()
        .side_transport
        .get_mut(&side)
        .unwrap()
        .rx_chunks
        .insert(
            7,
            SideChunkAssembly {
                last_seen_ms: 0,
                total: 2,
                received_count: 1,
                received: vec![Some(crate::shared_bytes::convert(retained)), None],
            },
        );
    router
        .state
        .lock()
        .side_transport
        .get_mut(&side)
        .unwrap()
        .refresh_rx_chunk_bytes();
    now.store(2000, core::sync::atomic::Ordering::Relaxed);
    router.process_tx_queue_with_timeout(1).unwrap();
    assert!(witness.upgrade().is_some(), "live transfer expired early");
    extern "C" fn deny_new_work(_: usize, _: usize) -> bool {
        false
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
        }
    }
    let _reset = Reset;
    crate::memory_admission::set_probe(Some(deny_new_work));
    now.store(2001, core::sync::atomic::Ordering::Relaxed);
    router.process_tx_queue_with_timeout(1).unwrap();
    assert!(
        witness.upgrade().is_none(),
        "abandoned transfer pinned its payload without new ingress"
    );
    assert!(
        router.state.lock().side_transport[&side]
            .rx_chunks
            .is_empty()
    );
}
