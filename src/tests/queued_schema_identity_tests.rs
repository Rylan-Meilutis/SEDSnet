use super::*;

fn catalog(timestamp: u64, byte: u8) -> Packet {
    Packet::new(
        crate::DataType::DiscoverySchema,
        &[DataEndpoint::Discovery],
        "SCHEMA_PEER",
        timestamp,
        crate::shared_bytes::convert(Arc::<[u8]>::from(vec![byte; 1024])),
    )
    .unwrap()
}

#[test]
fn inline_and_large_typed_publications_share_headers_and_keep_le_bytes() {
    crate::tests::ensure_common_test_schema();
    let endpoint = DataEndpoint::named("SD_CARD");
    let ty = crate::config::register_data_type_with_description(
        "INLINE_TYPED_BOUNDARY",
        "",
        MessageElement::Dynamic(crate::MessageDataType::UInt32, crate::MessageClass::Data),
        &[endpoint],
        crate::ReliableMode::None,
        16,
    )
    .unwrap();
    let sender: Arc<str> = Arc::from("N6_SOURCE");
    let endpoints = message_meta(ty);
    for count in [
        0,
        1,
        crate::config::STACK_PAYLOAD_SIZE / 4,
        crate::config::STACK_PAYLOAD_SIZE / 4 + 1,
        64,
    ] {
        let values = (0..count)
            .map(|i| 0x1234_5678u32.wrapping_add(i as u32))
            .collect::<Vec<_>>();
        log_raw(sender.clone(), ty, &values, 42, |packet| {
            let bytes = values
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<_>>();
            assert_eq!(packet.payload(), bytes);
            assert_eq!(packet.sender().as_ptr(), sender.as_ptr());
            assert_eq!(
                packet.endpoints().as_ptr(),
                endpoints.endpoints_ref().as_ptr()
            );
            packet.validate().unwrap();
            Ok(())
        })
        .unwrap();
    }
    #[derive(Clone, Copy)]
    struct BadWidth;
    impl LeBytes for BadWidth {
        const WIDTH: usize = 0;
        fn write_le(self, _: &mut [u8]) {
            unreachable!()
        }
        fn from_le_slice(_: &[u8]) -> Self {
            Self
        }
    }
    assert!(matches!(
        log_raw(sender.clone(), ty, &[BadWidth], 42, |_| Ok(())),
        Err(TelemetryError::BadArg)
    ));
    #[derive(Clone, Copy)]
    struct HugeWidth;
    impl LeBytes for HugeWidth {
        const WIDTH: usize = usize::MAX;
        fn write_le(self, _: &mut [u8]) {
            unreachable!()
        }
        fn from_le_slice(_: &[u8]) -> Self {
            Self
        }
    }
    assert!(matches!(
        log_raw(sender, ty, &[HugeWidth, HugeWidth], 42, |_| Ok(())),
        Err(TelemetryError::PacketTooLarge(_))
    ));
}

#[test]
fn queue_accounting_reports_live_cost_without_draining_or_pinning() {
    crate::tests::ensure_common_test_schema();
    let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 42u64));
    let packet = Packet::new(
        crate::DataType::named("IMU_DATA"),
        &[DataEndpoint::named("SD_CARD")],
        "SOURCE",
        1,
        crate::shared_bytes::convert(Arc::<[u8]>::from([0u8; 24])),
    )
    .unwrap();
    router.tx_queue(packet).unwrap();
    assert!(router.has_queued_work());
    let expected = router.memory_counters();
    let a = router.queue_counters();
    assert_eq!(a[0], 1);
    assert_eq!(a[1], 0);
    assert_eq!(a[2], 1);
    assert_eq!(a[3], expected[3]);
    assert_eq!(a[4], expected[4]);
    assert_eq!(a[5], crate::DataType::named("IMU_DATA").as_u32());
    assert_eq!(a[14], 42);
    assert_eq!(a[15], 0);
    assert_eq!(router.queue_counters(), a);
    assert_eq!(router.memory_counters(), expected);
    router.drain_queues_with_timeout(0).unwrap();
    let empty = router.queue_counters();
    assert_eq!(empty[2], 0);
    assert_eq!(empty[4], 0);
    assert_eq!(router.memory_counters()[4], 0);
    assert!(!router.has_queued_work());
}

#[test]
fn repeated_schema_preserves_partial_transfer_but_updates_and_other_sides_do_not_coalesce() {
    let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0u64));
    let side = router.add_side_packed("A", |_| Ok(()));
    let other_side = router.add_side_packed("B", |_| Ok(()));
    let original = catalog(1, 42);
    let duplicate = catalog(2, 42);
    assert_ne!(original.packet_id(), duplicate.packet_id());
    let mut st = router.state.lock();
    st.transmit_queue.clear();
    let queued = |dst, pkt| TxQueued {
        disposable: TX_DISPOSABLE,
        item: RouterTxItem::ToSide {
            src: None,
            dst,
            data: RouterItem::Packet(pkt),
        },
        ignore_local: true,
        priority: 255,
        delivery_state: QueuedDelivery::Untracked,
        accepted_type: 0,
        deferred_since_ms: 0,
        retry_after_ms: 123,
    };
    st.push_transmit(queued(side, original.clone())).unwrap();
    st.push_transmit(queued(side, duplicate.clone())).unwrap();
    assert_eq!(st.transmit_queue.len(), 1);
    let pending = st.transmit_queue.iter().next().unwrap();
    assert_eq!(pending.retry_after_ms, 123);
    assert!(
        matches!(&pending.item, RouterTxItem::ToSide { data: RouterItem::Packet(pkt), .. }
        if pkt.packet_id() == original.packet_id())
    );
    st.push_transmit(queued(other_side, duplicate)).unwrap();
    assert_eq!(st.transmit_queue.len(), 2);
    let changed = catalog(3, 43);
    st.push_transmit(queued(side, changed.clone())).unwrap();
    assert_eq!(st.transmit_queue.len(), 2);
    assert!(st.transmit_queue.iter().any(|queued| matches!(&queued.item,
        RouterTxItem::ToSide { dst, data: RouterItem::Packet(pkt), .. }
        if *dst == side && pkt.packet_id() == changed.packet_id())));
}

#[test]
fn repeated_announcements_complete_one_fragment_per_dispatch() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    let allowance = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::new(std::sync::Mutex::new(Vec::<Arc<[u8]>>::new()));
    let available = allowance.clone();
    let frames = accepted.clone();
    let node = Router::new_with_clock(RouterConfig::default(), Box::new(|| 1u64));
    let side = node.add_side_packed_with_options(
        "bounded CAN",
        move |bytes| {
            if available
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                    count.checked_sub(1)
                })
                .is_err()
            {
                return Err(TelemetryError::Io("side tx busy"));
            }
            frames.lock().unwrap().push(Arc::<[u8]>::from(bytes));
            Ok(())
        },
        RouterSideOptions::default().with_small_packet_transport(128),
    );
    let handler = node.state.lock().sides[side]
        .as_ref()
        .unwrap()
        .tx_handler
        .clone();
    let mut complete = false;
    for timestamp in 1..100 {
        // Incompressible bytes ensure this really uses several chunks.
        let mut state = 0x517cc1b7u32;
        let payload: Vec<u8> = (0..3600)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        let packet = Packet::new(
            crate::DataType::DiscoverySchema,
            &[crate::DataEndpoint::Discovery],
            "SCHEMA_PEER",
            timestamp,
            crate::shared_bytes::convert(Arc::<[u8]>::from(payload)),
        )
        .unwrap();
        node.state
            .lock()
            .push_transmit(TxQueued {
                disposable: TX_DISPOSABLE,
                item: RouterTxItem::ToSide {
                    src: None,
                    dst: side,
                    data: RouterItem::Packet(packet),
                },
                ignore_local: true,
                priority: 255,
                delivery_state: QueuedDelivery::Untracked,
                accepted_type: 0,
                deferred_since_ms: 0,
                retry_after_ms: 0,
            })
            .unwrap();
        let data = match &node.state.lock().transmit_queue.iter().next().unwrap().item {
            RouterTxItem::ToSide { data, .. } => data.clone(),
            _ => panic!("unexpected item"),
        };
        allowance.store(1, Ordering::Relaxed);
        match node.call_side_tx_handler(side, &handler, &data, false) {
            Ok(()) => {
                complete = true;
                break;
            }
            Err(TelemetryError::Io(_)) => {}
            other => panic!("unexpected result: {other:?}"),
        }
    }
    assert!(
        complete,
        "new announcement timestamps must not replay the prefix forever"
    );
    let received = accepted.lock().unwrap();
    // One transfer ID and consecutive fragment indices prove prefix reuse
    // did not create incomplete transfers or duplicate accepted fragments.
    assert!(
        received.len() > 1,
        "fixture must exercise fragmentation, not a compressed single frame"
    );
    let parse = crate::side_transport::test_parse_chunk_frame;
    let (transfer_id, _, total, _) = parse(&received[0]).unwrap();
    assert_eq!(usize::from(total), received.len());
    for (index, frame) in received.iter().enumerate() {
        let (transfer, chunk_index, _, _) = parse(frame).unwrap();
        assert_eq!(transfer, transfer_id);
        assert_eq!(usize::from(chunk_index), index);
    }
}
#[test]
fn schema_receipt_resolves_assigned_numeric_address_without_adding_peers() {
    let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0u64));
    let side = router.add_side_packed("A", |_| Ok(()));
    let assigned = 0x1234u32;
    assert_ne!(sender_address_u32("SCHEMA_PEER"), assigned);
    {
        let mut st = router.state.lock();
        st.discovery_routes
            .entry(side)
            .or_default()
            .announcers
            .insert(
                "SCHEMA_PEER".into(),
                Box::new(DiscoverySenderState {
                    advertised_address: Some(assigned),
                    ..DiscoverySenderState::default()
                }),
            );
    }
    router.note_schema_received(side, "@addr:4660");
    router.note_schema_received(side, "@addr:4661");
    let st = router.state.lock();
    let peers = &st.discovery_routes.get(&side).unwrap().announcers;
    assert_eq!(peers.len(), 1);
    assert!(peers["SCHEMA_PEER"].has_schema);
}
#[test]
fn busy_handler_returns_after_one_attempt_and_other_errors_keep_retry_budget() {
    let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0u64));
    let attempts = core::cell::Cell::new(0);
    let result: Result<((), usize), _> = router.retry_with_attempts(8, &|| {
        attempts.set(attempts.get() + 1);
        Err(TelemetryError::Io("side tx busy"))
    });
    assert!(matches!(
        result,
        Err((TelemetryError::Io("side tx busy"), 1))
    ));
    assert_eq!(attempts.get(), 1);
    attempts.set(0);
    let result: Result<((), usize), _> = router.retry_with_attempts(3, &|| {
        attempts.set(attempts.get() + 1);
        Err(TelemetryError::Io("permanent handler failure"))
    });
    assert!(matches!(
        result,
        Err((TelemetryError::Io("permanent handler failure"), 3))
    ));
    assert_eq!(attempts.get(), 3);
}
#[test]
fn rejected_first_template_frame_is_retried_self_describing() {
    crate::tests::ensure_common_test_schema();
    let ty = crate::config::register_data_type_with_description(
        "ROUTER_BUSY_FIRST_TEMPLATE",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[crate::DataEndpoint::named("RADIO")],
        crate::ReliableMode::None,
        1,
    )
    .unwrap();
    let tx = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0u64));
    let rx = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0u64));
    let opts = RouterSideOptions::default()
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
fn already_queued_receipt_precedes_ordered_retry_exhaustion() {
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "QUEUED_RECEIPT_DEADLINE",
        "",
        MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::Ordered,
        1,
    )
    .unwrap();
    for isr in [false, true] {
        let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let clock = now.clone();
        let router = Router::new_with_clock(
            RouterConfig::new([]).with_hostname("N1"),
            Box::new(move || clock.load(Ordering::Relaxed)),
        );
        let side = router.add_side_packed("CAN", |_| Ok(()));
        let packet = Packet::new(ty, &[ep], "N1", 1, Arc::<[u8]>::from([42u8])).unwrap();
        let id = packet.packet_id();
        let owner = Router::sender_hash("N0");
        let mut destinations = OrdMap::new();
        destinations.insert(owner, side);
        router.state.lock().end_to_end_reliable_tx.insert(
            id,
            EndToEndReliableSent {
                #[cfg(feature = "std")]
                completion_epoch: 0,
                #[cfg(feature = "std")]
                pending_type: ty.as_u32(),
                ordered_type: Some(ty.as_u32()),
                waiting_for_predecessor: false,
                data: RouterItem::Packet(packet),
                pending_destinations: destinations,
                tracked_destinations: true,
                last_send_ms: 0,
                retries: runtime_reliable_max_retries(),
                queued: false,
            }
            .try_box()
            .unwrap(),
        );
        let snapshot = router.export_reliable_pending_stats();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].packet_id, id);
        assert_eq!(snapshot[0].data_type, ty);
        assert_eq!(snapshot[0].pending_destinations, vec![owner]);
        assert_eq!(snapshot[0].retries, runtime_reliable_max_retries());
        assert!(!snapshot[0].queued);
        assert!(!snapshot[0].waiting_for_predecessor);
        let ack = Packet::new_with_wire_contract(
            DataType::ReliableAck,
            message_meta(DataType::ReliableAck).endpoints_ref(),
            "E2EACK:N0",
            1,
            1,
            Arc::<[u8]>::from(id.to_le_bytes()),
            None,
            Arc::from([owner, Router::sender_hash("N1")]),
        )
        .unwrap();
        let packed = wire_format::pack_packet(&ack);
        if isr {
            router.rx_packed_queue_from_side_isr(&packed, side).unwrap();
        } else {
            router.rx_packed_queue_from_side(&packed, side).unwrap();
        }
        now.store(runtime_reliable_retransmit_ms(), Ordering::Relaxed);
        router
            .drain_queues_with_timeout(1)
            .expect("a received ACK must be processed before cancelling its ordered delivery");
        assert!(!router.state.lock().end_to_end_reliable_tx.contains_key(&id));
        assert!(router.export_reliable_pending_stats().is_empty());
    }
}
#[test]
fn embedded_hub_receipt_with_numeric_sender_clears_host_pending_owner() {
    crate::tests::ensure_common_test_schema();
    // Captured after the actual hub UART and Pico mailbox. The owner
    // hash is carried in the contract, because the ACK sender is numeric.
    // (Re-encoded in the SEDSnet 7 layout by tools/wire_v6_to_v7.py.)
    let bytes = [
        0x0c, 0x01, 0xb4, 0xe6, 0xdd, 0x94, 0x07, 0x14, 0x03, 0x44, 0x02, 0x02, 0x06, 0x25, 0xd2,
        0x59, 0x1b, 0xbb, 0xfc, 0xa7, 0x5f, 0x43, 0x92, 0x9e, 0x12, 0xbb, 0xfc, 0xa7, 0xd4, 0xe5,
        0xea, 0xb6, 0xb7, 0x33, 0xff, 0x90, 0x02, 0x26, 0xa2, 0xa0, 0xbe, 0x39, 0x65, 0xe2, 0xd8,
        0x31, 0xd8, 0x14, 0xfc,
    ];
    let ack = wire_format::unpack_packet(&bytes).unwrap();
    // Owner hash carried by the captured frame (the capture names no host here).
    let owner: u64 = 12104755624610505990;
    assert_eq!(Router::end_to_end_ack_sender_hash(&ack), Some(owner));
    let id = Router::decode_end_to_end_reliable_ack(ack.payload()).unwrap();
    let router = Router::new(RouterConfig::new([]).with_hostname("N0"));
    let side = router.add_side_packed("Pico", |_| Ok(()));
    let data = ack.clone();
    router.state.lock().end_to_end_reliable_tx.insert(
        id,
        EndToEndReliableSent {
            #[cfg(feature = "std")]
            completion_epoch: 0,
            #[cfg(feature = "std")]
            pending_type: data.data_type().as_u32(),
            ordered_type: None,
            waiting_for_predecessor: false,
            data: RouterItem::Packet(data),
            pending_destinations: OrdMap::from([(owner, side)]),
            tracked_destinations: true,
            last_send_ms: 0,
            retries: 0,
            queued: false,
        }
        .try_box()
        .unwrap(),
    );
    router.rx_packed_queue_from_side(&bytes, side).unwrap();
    router.drain_queues_with_timeout(1).unwrap();
    assert!(router.export_reliable_pending_stats().is_empty());
}

#[test]
fn frozen_delivery_contract_bypasses_dictionary_even_for_best_effort_schema() {
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "MANAGED_CONTROL_WITH_FROZEN_OWNERS",
        "",
        MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::None,
        16,
    )
    .unwrap();
    let router = Router::new(RouterConfig::new([]).with_hostname("N0"));
    let opts = RouterSideOptions::default().with_template_transport();
    let side = router.add_side_packed_with_options("radio", |_| Ok(()), opts.clone());
    let packet = Packet::new_with_wire_contract(
        ty,
        &[ep],
        "N0",
        1,
        1,
        Arc::<[u8]>::from([1u8]),
        None,
        Arc::from([Router::sender_hash("N5")]),
    )
    .unwrap();
    let raw = wire_format::pack_packet(&packet);
    assert_eq!(
        router
            .item_service_priority(&RouterItem::Packet(packet.clone()))
            .unwrap(),
        254
    );
    assert_eq!(
        router
            .item_service_priority(&RouterItem::Packed(crate::shared_bytes::convert(
                raw.clone()
            )))
            .unwrap(),
        254
    );
    assert!(
        !wire_format::peek_routing_frame_info_unchecked(&raw)
            .unwrap()
            .envelope
            .is_reliable
    );
    for _ in 0..3 {
        let frames = router
            .encode_side_transport_frames(
                side,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap();
        let mut count = 0;
        router
            .send_side_frames_resumable(side, frames, |bytes| {
                assert_eq!(
                    bytes,
                    raw.as_ref(),
                    "delivery contract must remain independently decodable"
                );
                count += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(count, 1);
    }
}

#[test]
fn managed_receive_queues_keep_service_priority_with_low_schema_priority() {
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "MANAGED_RX_SERVICE_PRIORITY",
        "",
        MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::None,
        16,
    )
    .unwrap();
    let router = Router::new(RouterConfig::new([]).with_hostname("N5"));
    router
        .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();
    let side = router.add_side_packed("radio", |_| Ok(()));
    router.clear_queues();
    let packet = Packet::new(ty, &[ep], "N0", 1, Arc::<[u8]>::from([1])).unwrap();
    let wire = wire_format::pack_packet(&packet);
    router.rx_queue(packet.clone()).unwrap();
    router.rx_queue_from_side(packet.clone(), side).unwrap();
    router.rx_packed_queue(&wire).unwrap();
    router.rx_packed_queue_from_side(&wire, side).unwrap();
    for _ in 0..4 {
        let queued = router
            .pop_next_queued_control_rx_item()
            .unwrap()
            .expect("registered managed controls must precede queued bulk work");
        assert_eq!(
            queued.priority,
            crate::transport_priority(DataType::ManagedVariableValue)
        );
    }
    assert!(router.pop_next_queued_control_rx_item().unwrap().is_none());
}

#[test]
fn managed_value_keeps_service_priority_after_side_backpressure() {
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = crate::config::register_data_type_with_description(
        "MANAGED_RETRY_SERVICE_PRIORITY",
        "",
        MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::None,
        16,
    )
    .unwrap();
    let router = Router::new(RouterConfig::new([]).with_hostname("N0"));
    router
        .enable_network_variable(ty, NetworkVariablePermissions::READ_WRITE)
        .unwrap();
    let side = router.add_side_packed("radio", |_| Err(TelemetryError::Io("side tx busy")));
    let packet = Packet::new(ty, &[ep], "N0", 1, Arc::<[u8]>::from([1])).unwrap();
    let item = RouterItem::Packet(packet);
    for queued in [
        RouterTxItem::Broadcast(item.clone()),
        RouterTxItem::ToSide {
            src: None,
            dst: side,
            data: item.clone(),
        },
    ] {
        router.tx_queue_item_for_retry(queued, true).unwrap();
        let queued = router.state.lock().transmit_queue.pop_front().unwrap();
        assert_eq!(
            queued.priority,
            crate::transport_priority(DataType::ManagedVariableValue),
            "a busy side must not demote managed controls to bulk application priority"
        );
        assert!(queued.retry_after_ms > 0);
    }
}
#[test]
fn receipt_budget_does_not_starve_transmit() {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    let node = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(move || clock.fetch_add(1, Ordering::Relaxed)),
    );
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
        .push_transmit(TxQueued {
            disposable: TX_DISPOSABLE,
            item: RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: RouterItem::Packet(packet.clone()),
            },
            ignore_local: true,
            priority: 250,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: 0,
            deferred_since_ms: 0,
            retry_after_ms: 0,
        })
        .unwrap();
    node.rx_packed_queue_from_side(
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
        side,
    )
    .unwrap();
    node.drain_queues_with_timeout(1).unwrap();
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "control RX exhausting its cooperative budget must still allow one queued TX"
    );
}
#[test]
fn receipt_budget_does_not_starve_bulk_transmit() {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    crate::tests::ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    let node = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(move || clock.fetch_add(1, Ordering::Relaxed)),
    );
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
        .push_transmit(TxQueued {
            disposable: TX_DISPOSABLE,
            item: RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: RouterItem::Packet(packet.clone()),
            },
            ignore_local: true,
            priority: 1,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: 0,
            deferred_since_ms: 0,
            retry_after_ms: 0,
        })
        .unwrap();
    node.rx_packed_queue_from_side(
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
        side,
    )
    .unwrap();
    node.process_all_queues_with_timeout_impl(1).unwrap();
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "control RX exhausting its cooperative budget must still allow one queued bulk TX"
    );
}
