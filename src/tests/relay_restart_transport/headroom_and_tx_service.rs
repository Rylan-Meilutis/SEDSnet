//! Reserved headroom, busy transports and receipt/transmit service.

use super::*;

#[test]
fn schema_reclaims_queued_data_before_refusing_update() {
    crate::tests::ensure_common_test_schema();
    let node = Relay::new(Box::new(|| 1));
    let side = node.add_side_packed("CAN", |_| Ok(()));
    {
        let mut st = node.state.lock();
        st.push_tx(RelayTxItem {
            src: None,
            dst: side,
            data: RouterItem::Packed(crate::shared_bytes::convert(Arc::<[u8]>::from(vec![
                0;
                2048
            ]))),
            priority: 254,
            retry_after_ms: 0,
        })
        .unwrap();
        st.memory.max_queue_budget = st.shared_queue_bytes_used();
    }
    let schema = crate::config::OwnedRuntimeSchemaSnapshot {
        endpoints: vec![crate::config::OwnedEndpointDefinition {
            id: crate::DataEndpoint(8891),
            name: "SCHEMA_RECLAIM_relay".into(),
            description: "x".repeat(512),
            link_local_only: false,
        }],
        types: vec![],
    };
    let packet =
        discovery::build_discovery_schema_from_owned_snapshot("NEW_BOARD", 3, schema).unwrap();
    node.learn_discovery_item(side, &RouterItem::Packet(packet))
        .unwrap();
    let st = node.state.lock();
    assert!(
        st.transmit_queue.is_empty(),
        "queued data must give way to the new schema"
    );
    assert!(st.shared_queue_bytes_used() <= st.memory.max_queue_budget);
    assert_eq!(
        crate::DataEndpoint::try_from_u32(8891),
        Some(crate::DataEndpoint(8891))
    );
    drop(st);
    crate::config::remove_endpoint(crate::DataEndpoint(8891)).unwrap();
}

#[test]
fn keepalive_fits_reserved_control_headroom() {
    crate::tests::ensure_common_test_schema();
    let node = Relay::new_with_config(RelayConfig::default().with_sender("RF"), Box::new(|| 5000));
    let sent = Arc::new(core::sync::atomic::AtomicUsize::new(0));
    let output = sent.clone();
    let side = node.add_side_packet("UART", move |pkt| {
        if pkt.data_type() == crate::DataType::DiscoveryAnnounce && pkt.payload().is_empty() {
            output.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    });
    node.state
        .lock()
        .discovery_side_throttle
        .entry(side)
        .or_default()
        .set_has_sent_full(true);
    extern "C" fn control_only(additional: usize, _: usize) -> bool {
        additional <= 512
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
        }
    }
    let _reset = Reset;
    crate::memory_admission::set_probe(Some(control_only));
    node.queue_discovery_announce(false, true).unwrap();
    node.process_tx_queue().unwrap();
    assert_eq!(sent.load(core::sync::atomic::Ordering::Relaxed), 1);
    node.queue_discovery_announce(false, true).unwrap();
    node.process_tx_queue().unwrap();
    assert_eq!(
        sent.load(core::sync::atomic::Ordering::Relaxed),
        1,
        "keepalives were not rate limited"
    );
}

#[test]
fn relay_busy_transport_retains_work_and_services_healthy_side() {
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let read_clock = now.clone();
    let relay = Relay::new(Box::new(move || read_clock.load(Ordering::Relaxed)));
    let blocked = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(AtomicUsize::new(0));
    let flag = blocked.clone();
    let count = attempts.clone();
    let opts = RelaySideOptions {
        reliable_enabled: false,
        ..Default::default()
    };
    let busy = relay.add_side_packet_with_options(
        "busy",
        move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            if flag.load(Ordering::Relaxed) {
                Err(TelemetryError::Io("side tx busy"))
            } else {
                Ok(())
            }
        },
        opts.clone(),
    );
    let delivered = Arc::new(AtomicUsize::new(0));
    let healthy_count = delivered.clone();
    let healthy = relay.add_side_packet_with_options(
        "healthy",
        move |_| {
            healthy_count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        },
        opts,
    );
    relay.clear_tx_queue();
    let packet = Arc::new(crate::discovery::build_discovery_schema_request("GS", 0).unwrap());
    for dst in [busy, healthy] {
        relay
            .state
            .lock()
            .push_tx(RelayTxItem {
                src: None,
                dst,
                data: RouterItem::Packet((*packet).clone()),
                priority: 255,
                retry_after_ms: 0,
            })
            .unwrap();
    }
    relay.drain_queues_with_timeout(0).unwrap();
    assert_eq!(delivered.load(Ordering::Relaxed), 1);
    let first = attempts.load(Ordering::Relaxed);
    assert!(first > 0);
    for _ in 0..100 {
        relay.drain_queues_with_timeout(0).unwrap();
    }
    assert_eq!(attempts.load(Ordering::Relaxed), first);
    blocked.store(false, Ordering::Relaxed);
    now.store(1, Ordering::Relaxed);
    relay.drain_queues_with_timeout(0).unwrap();
    assert_eq!(attempts.load(Ordering::Relaxed), first + 1);
    assert_eq!(delivered.load(Ordering::Relaxed), 1);
}

#[test]
fn rejected_first_template_frame_is_retried_self_describing() {
    crate::tests::ensure_common_test_schema();
    let ty = crate::config::register_data_type_with_description(
        "RELAY_BUSY_FIRST_TEMPLATE",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[crate::DataEndpoint::named("RADIO")],
        crate::ReliableMode::None,
        1,
    )
    .unwrap();
    let tx = Relay::new(Box::new(|| 0u64));
    let rx = Relay::new(Box::new(|| 0u64));
    let opts = RelaySideOptions::default()
        .with_small_packet_transport(0)
        .with_point_to_point();
    let a = tx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
    let b = rx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
    let packet = Packet::new(
        ty,
        &[crate::DataEndpoint::named("RADIO")],
        "BUSY_PEER",
        1,
        crate::shared_bytes::convert(Arc::<[u8]>::from([42u8])),
    )
    .unwrap();
    let raw = wire_format::pack_packet(&packet);
    // No byte of the dictionary bootstrap reaches the receiver.
    let first = tx
        .encode_side_transport_frames(a, opts.clone(), crate::shared_bytes::convert(raw.clone()))
        .unwrap();
    assert!(
        tx.send_side_frames_resumable(a, first, |_| Err(TelemetryError::Io("side tx busy")))
            .is_err()
    );
    let retry = tx
        .encode_side_transport_frames(a, opts.clone(), crate::shared_bytes::convert(raw.clone()))
        .unwrap();
    let mut received = None;
    tx.send_side_frames_resumable(a, retry, |frame| {
        assert_eq!(
            frame[0], SIDE_TRANSPORT_KIND_FULL,
            "retry requires the unaccepted dictionary bootstrap"
        );
        received = rx.decode_side_transport_frame(b, frame)?;
        Ok(())
    })
    .unwrap();
    assert_eq!(received, Some(crate::shared_bytes::convert(raw.clone())));
    // Compression resumes once a full frame has actually been accepted.
    let next = tx
        .encode_side_transport_frames(a, opts, crate::shared_bytes::convert(raw.clone()))
        .unwrap();
    tx.send_side_frames_resumable(a, next, |frame| {
        assert_eq!(frame[0] & 0xFC, SIDE_TRANSPORT_KIND_COMPACT);
        assert_eq!(
            rx.decode_side_transport_frame(b, frame)?,
            Some(crate::shared_bytes::convert(raw.clone()))
        );
        Ok(())
    })
    .unwrap();
}

#[test]
fn relay_tx_service_consumes_queued_receipt_before_retry() {
    crate::tests::ensure_common_test_schema();
    let ep = crate::DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "RELAY_QUEUED_RECEIPT",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::Ordered,
        1,
    )
    .unwrap();
    let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
    let clock = now.clone();
    let relay = Relay::new(Box::new(move || {
        clock.load(core::sync::atomic::Ordering::Relaxed)
    }));
    let side = relay.add_side_packed_with_options(
        "CAN",
        |_| Ok(()),
        RelaySideOptions {
            reliable_enabled: true,
            ..Default::default()
        },
    );
    let packet = Packet::new(ty, &[ep], "PEER", 1, Arc::<[u8]>::from([42u8])).unwrap();
    let mut sent = OrdMap::new();
    sent.insert(
        1,
        ReliableSent {
            bytes: crate::shared_bytes::convert(wire_format::pack_packet(&packet)),
            offer_stamp: 0,
            first_offer: FirstHopOffer::Complete,
            retries: 0,
            queued: false,
            partial_acked: false,
        },
    );
    relay.state.lock().reliable_tx.insert(
        (side, ty.as_u32()),
        ReliableTxState {
            next_seq: 2,
            sent_order: VecDeque::from([1]),
            sent,
            resync: None,
        },
    );
    let mut payload = Vec::new();
    payload.extend_from_slice(&ty.as_u32().to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    let ack = Packet::new(
        crate::DataType::ReliableAck,
        &[crate::DataEndpoint::TelemetryError],
        "PEER",
        2,
        Arc::<[u8]>::from(payload),
    )
    .unwrap();
    relay
        .rx_packed_from_side(side, &wire_format::pack_packet(&ack))
        .unwrap();
    now.store(
        runtime_reliable_retransmit_ms(),
        core::sync::atomic::Ordering::Relaxed,
    );
    relay.process_tx_queue_with_timeout(1).unwrap();
    assert!(
        relay.state.lock().reliable_tx[&(side, ty.as_u32())]
            .sent
            .is_empty(),
        "TX service must read an already-queued ACK before replaying data"
    );
}

#[test]
fn receipt_budget_does_not_starve_transmit() {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    let node = Relay::new(Box::new(move || clock.fetch_add(1, Ordering::Relaxed)));
    let side = node.add_side_packed("wire", move |_| {
        accepted.fetch_add(1, Ordering::Relaxed);
        Ok(())
    });
    node.clear_queues();
    let packet = Packet::new(
        crate::DataType::ReliableAck,
        &[crate::DataEndpoint::TelemetryError],
        "E2EACK:PEER",
        1,
        Arc::<[u8]>::from([0u8; 8]),
    )
    .unwrap();
    node.state
        .lock()
        .push_tx(RelayTxItem {
            src: None,
            dst: side,
            data: RouterItem::Packet(packet.clone()),
            priority: 250,
            retry_after_ms: 0,
        })
        .unwrap();
    node.rx_packed_from_side(
        side,
        &wire_format::pack_packet(
            &Packet::new(
                crate::DataType::ReliableAck,
                &[crate::DataEndpoint::TelemetryError],
                "RX_PEER",
                2,
                Arc::<[u8]>::from([0u8; 8]),
            )
            .unwrap(),
        ),
    )
    .unwrap();
    node.drain_queues_with_timeout(1).unwrap();
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "control RX exhausting its cooperative budget must still allow one queued TX"
    );
}
