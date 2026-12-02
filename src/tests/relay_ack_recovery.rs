use super::*;
use crate::{DataEndpoint, DataType};

#[test]
fn compact_ack_uses_frozen_owner_and_returns_after_cache_churn() {
    crate::tests::ensure_common_test_schema();
    for original in [false, true] {
        for packed in [false, true] {
            for extra_side in [false, true] {
                let relay = Relay::new(Box::new(|| 0));
                let output = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
                let sent = output.clone();
                let uart = relay.add_side_packed("uart", move |bytes| {
                    sent.lock().unwrap().push(bytes.to_vec());
                    Ok(())
                });
                let can = relay.add_side_packed("can", |_| Ok(()));
                if extra_side {
                    relay.add_side_packed("other", |_| Ok(()));
                }
                relay
                    .rx_from_side(
                        uart,
                        discovery::build_discovery_announce(
                            "GS",
                            0,
                            &[DataEndpoint::named("RADIO")],
                        )
                        .unwrap(),
                    )
                    .unwrap();
                relay.process_all_queues().unwrap();
                output.lock().unwrap().clear();
                let packet_id = 1234u64;
                relay.note_reliable_return_route(uart, packet_id);
                for index in 0..runtime_reliable_max_return_routes().max(1) {
                    relay.note_reliable_return_route(can, 10000 + index as u64);
                }
                assert!(
                    !relay
                        .state
                        .lock()
                        .reliable_return_routes
                        .contains_key(&packet_id)
                );
                let ack = Packet::new(
                    DataType::ReliableAck,
                    &[DataEndpoint::Discovery],
                    "@addr:305441741",
                    1,
                    Arc::<[u8]>::from(packet_id.to_le_bytes()),
                )
                .unwrap();
                let mut targets = vec![Router::sender_hash("VB")];
                if original {
                    targets.push(Router::sender_hash("GS"));
                }
                let raw = wire_format::pack_packet_with_wire_contract(&ack, None, None, &targets)
                    .unwrap();
                assert!(
                    wire_format::unpack_packet(&raw)
                        .unwrap()
                        .sender()
                        .starts_with("@addr:")
                );
                if packed {
                    relay.rx_packed_from_side(can, &raw).unwrap();
                } else {
                    relay
                        .rx_from_side(can, wire_format::unpack_packet(&raw).unwrap())
                        .unwrap();
                }
                relay.process_all_queues().unwrap();
                let count = output
                    .lock()
                    .unwrap()
                    .iter()
                    .filter_map(|bytes| wire_format::unpack_packet(bytes).ok())
                    .filter(|p| p.data_type() == DataType::ReliableAck)
                    .count();
                assert_eq!(
                    count,
                    usize::from(original || !extra_side),
                    "use the frozen publisher route or an unambiguous bridge path"
                );
            }
        }
    }
}

#[test]
fn reliable_data_retry_survives_return_route_cache_churn() {
    crate::tests::ensure_common_test_schema();
    for packed in [false, true] {
        let now = Arc::new(core::sync::atomic::AtomicU64::new(10_000));
        let clock = now.clone();
        let router = Relay::new(Box::new(move || {
            clock.load(core::sync::atomic::Ordering::Relaxed)
        }));
        let forwarded = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let output = forwarded.clone();
        let uart = router.add_side_packed("uart", move |bytes| {
            output.lock().unwrap().push(bytes.to_vec());
            Ok(())
        });
        let can = router.add_side_packed("can", |_| Ok(()));
        let ep = DataEndpoint::named("RADIO");
        router
            .rx_from_side(
                uart,
                discovery::build_discovery_announce("GS", 0, &[ep]).unwrap(),
            )
            .unwrap();
        router.process_all_queues().unwrap();
        let ty = crate::config::register_data_type_with_description(
            "RETURN_CACHE_RETRY_DATA",
            "",
            crate::MessageElement::Static(
                1,
                crate::MessageDataType::UInt8,
                crate::MessageClass::Data,
            ),
            &[ep],
            crate::ReliableMode::Ordered,
            200,
        )
        .unwrap();
        let packet = Packet::new(ty, &[ep], "VB", 1, Arc::<[u8]>::from([1])).unwrap();
        let raw = wire_format::pack_packet_with_wire_contract(
            &packet,
            None,
            None,
            &[Router::sender_hash("GS")],
        )
        .unwrap();
        let deliver = || {
            if packed {
                router.rx_packed_from_side(can, &raw).unwrap();
            } else {
                router
                    .rx_from_side(can, wire_format::unpack_packet(&raw).unwrap())
                    .unwrap();
            }
            router.process_all_queues().unwrap();
        };
        let count = || {
            forwarded
                .lock()
                .unwrap()
                .iter()
                .filter_map(|b| wire_format::unpack_packet(b).ok())
                .filter(|p| p.data_type() == ty)
                .count()
        };
        deliver();
        assert_eq!(count(), 1);
        now.fetch_add(
            runtime_reliable_retransmit_ms(),
            core::sync::atomic::Ordering::Relaxed,
        );
        for index in 0..runtime_reliable_max_return_routes().max(1) {
            router.note_reliable_return_route(can, 10000 + index as u64);
        }
        deliver();
        assert_eq!(count(), 2, "cache churn must not restart the retry delay");
        deliver();
        assert_eq!(count(), 2, "immediate echoes remain suppressed");
    }
}

#[test]
fn origin_stamped_retry_survives_return_route_cache_churn() {
    crate::tests::ensure_common_test_schema();
    for packed in [false, true] {
        let now = Arc::new(core::sync::atomic::AtomicU64::new(10_000));
        let clock = now.clone();
        let router = Relay::new(Box::new(move || {
            clock.load(core::sync::atomic::Ordering::Relaxed)
        }));
        let forwarded = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let output = forwarded.clone();
        let uart = router.add_side_packed("uart", move |bytes| {
            output.lock().unwrap().push(bytes.to_vec());
            Ok(())
        });
        let can = router.add_side_packed("can", |_| Ok(()));
        let ep = DataEndpoint::named("RADIO");
        router
            .rx_from_side(
                uart,
                discovery::build_discovery_announce("GS", 0, &[ep]).unwrap(),
            )
            .unwrap();
        router.process_all_queues().unwrap();
        let ty = crate::config::register_data_type_with_description(
            "RETURN_CACHE_ORIGIN_RETRY_DATA",
            "",
            crate::MessageElement::Static(
                1,
                crate::MessageDataType::UInt8,
                crate::MessageClass::Data,
            ),
            &[ep],
            crate::ReliableMode::Ordered,
            200,
        )
        .unwrap();
        let packet = Packet::new(ty, &[ep], "VB", 1, Arc::<[u8]>::from([1])).unwrap();
        // SEDSnet 10: the sender stamps its origin, so the relay judges the
        // retry by the source's anti-replay window and recent_rx never holds
        // its packet ID.
        let raw = wire_format::with_reliable_origin(
            &wire_format::pack_packet_with_wire_contract(
                &packet,
                None,
                None,
                &[Router::sender_hash("GS")],
            )
            .unwrap(),
            wire_format::ReliableOrigin { epoch: 7, seq: 1 },
        )
        .unwrap()
        .unwrap()
        .to_vec();
        let deliver = || {
            if packed {
                router.rx_packed_from_side(can, &raw).unwrap();
            } else {
                router
                    .rx_from_side(can, wire_format::unpack_packet(&raw).unwrap())
                    .unwrap();
            }
            router.process_all_queues().unwrap();
        };
        let count = || {
            forwarded
                .lock()
                .unwrap()
                .iter()
                .filter_map(|b| wire_format::unpack_packet(b).ok())
                .filter(|p| p.data_type() == ty && p.sender() == "VB")
                .count()
        };
        deliver();
        assert_eq!(count(), 1);
        now.fetch_add(
            runtime_reliable_retransmit_ms(),
            core::sync::atomic::Ordering::Relaxed,
        );
        // Real traffic churns the relay: other sources' targeted reliable
        // frames, each with its own origin, take every return route and roll
        // the recent-ID cache (the gateway hears ~80 such frames a second).
        let churn = runtime_reliable_max_return_routes().max(1)
            + crate::config::RuntimeMemoryConfig::default().max_recent_rx_ids
            + 8;
        for index in 0..churn {
            let other =
                Packet::new(ty, &[ep], "DAQ", 100 + index as u64, Arc::<[u8]>::from([2])).unwrap();
            let frame = wire_format::with_reliable_origin(
                &wire_format::pack_packet_with_wire_contract(
                    &other,
                    None,
                    None,
                    &[Router::sender_hash("GS")],
                )
                .unwrap(),
                wire_format::ReliableOrigin {
                    epoch: 9,
                    seq: 1 + index as u16,
                },
            )
            .unwrap()
            .unwrap();
            router.rx_packed_from_side(can, &frame).unwrap();
            router.process_all_queues().unwrap();
        }
        deliver();
        assert_eq!(
            count(),
            2,
            "a retry whose evicted route it relearns is forwarded, not rate-limited against itself"
        );
        deliver();
        assert_eq!(count(), 2, "immediate echoes remain suppressed");
    }
}
