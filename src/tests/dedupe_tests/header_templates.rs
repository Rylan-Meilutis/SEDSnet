//! Packed side header templates and timestamp omission.

use super::*;

#[test]
fn packed_side_header_templates_reduce_followup_frame_size() {
    crate::tests::ensure_common_test_schema();
    let delivered = Arc::new(AtomicUsize::new(0));
    let delivered_c = delivered.clone();
    let receiver = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            move |_pkt: &Packet| {
                delivered_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )]),
        zero_clock(),
    ));
    let receiver_side_id = Arc::new(Mutex::new(None));
    let receiver_side_id_c = receiver_side_id.clone();
    let frames = Arc::new(Mutex::new(Vec::<usize>::new()));
    let frames_c = frames.clone();
    let receiver_c = receiver.clone();

    let sender = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let small_side = sender.add_side_packed_small_packets(
        "link",
        move |bytes: &[u8]| {
            frames_c.lock().unwrap().push(bytes.len());
            let side = receiver_side_id_c
                .lock()
                .unwrap()
                .expect("receiver side id");
            receiver_c.rx_packed_from_side(bytes, side)
        },
        0,
    );
    sender.set_side_point_to_point(small_side, true).unwrap();
    let rx_side = receiver.add_side_packed_with_options(
        "link",
        |_bytes| Ok(()),
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            ..RouterSideOptions::default()
        },
    );
    *receiver_side_id.lock().unwrap() = Some(rx_side);

    let pkt_a = Packet::from_f32_slice(
        best_effort_type(),
        &[1.0_f32, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD")],
        10_000,
    )
    .unwrap()
    .with_nonce(11);
    let pkt_b = Packet::from_f32_slice(
        best_effort_type(),
        &[4.0_f32, 5.0, 6.0],
        &[DataEndpoint::named("SD_CARD")],
        10_001,
    )
    .unwrap()
    .with_nonce(12);

    sender.tx(pkt_a).unwrap();
    sender.tx(pkt_b).unwrap();

    let lens = frames.lock().unwrap();
    assert_eq!(delivered.load(Ordering::SeqCst), 2);
    assert_eq!(lens.len(), 2);
    assert!(lens[1] < lens[0], "second frame should use compact header");

    let stats = sender.export_runtime_stats();
    let side = stats
        .sides
        .iter()
        .find(|side| side.side_name == "link")
        .expect("link side stats");
    assert!(side.header_template_enabled);
    assert_eq!(side.side_transport_profile, "ipv6_like");
    assert_eq!(side.side_transport_full_frames, 1);
    assert_eq!(side.side_transport_compact_frames, 1);
    assert_eq!(side.side_transport_compact_delta_frames, 0);
    assert!(side.side_transport_bytes_saved > 0);
    assert_eq!(
        side.compact_header_target_bytes,
        crate::router::IPV6_LIKE_COMPACT_HEADER_TARGET_BYTES
    );
    assert!(
        side.side_transport_min_compact_overhead_bytes
            .expect("compact overhead")
            <= side.compact_header_target_bytes,
        "simple compact follow-up frames should fit the configured overhead target"
    );
    assert_eq!(side.side_transport_compact_target_misses, 0);
}

#[test]
fn compact_templates_from_multiple_bus_producers_do_not_alias() {
    crate::tests::ensure_common_test_schema();
    let delivered = Arc::new(Mutex::new(Vec::<String>::new()));
    let delivered_c = delivered.clone();
    let receiver = Router::new_with_clock(
        RouterConfig::new([EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            move |packet| {
                delivered_c
                    .lock()
                    .unwrap()
                    .push(packet.sender().to_string());
                Ok(())
            },
        )]),
        zero_clock(),
    );
    let receiver_side = receiver.add_side_packed_with_options(
        "shared-can",
        |_| Ok(()),
        RouterSideOptions {
            header_template_enabled: true,
            max_side_transport_templates: 8,
            ..RouterSideOptions::default()
        },
    );

    let frames_a = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let frames_b = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let make_sender = |name: &'static str, frames: Arc<Mutex<Vec<Vec<u8>>>>| {
        let router =
            Router::new_with_clock(RouterConfig::default().with_sender(name), zero_clock());
        router.add_side_packed_with_options(
            "shared-can",
            move |bytes| {
                frames.lock().unwrap().push(bytes.to_vec());
                Ok(())
            },
            RouterSideOptions {
                header_template_enabled: true,
                max_side_transport_templates: 8,
                ..RouterSideOptions::default()
            },
        );
        router
    };
    let sender_a = make_sender("PRODUCER_A", frames_a.clone());
    let sender_b = make_sender("PRODUCER_B", frames_b.clone());

    for (router, sender, base) in [
        (&sender_a, "PRODUCER_A", 10u16),
        (&sender_b, "PRODUCER_B", 20u16),
    ] {
        for offset in 0..2u16 {
            router
                .tx(Packet::new(
                    best_effort_type(),
                    &[DataEndpoint::named("SD_CARD")],
                    sender,
                    u64::from(base + offset),
                    Arc::from(
                        [f32::from(offset), 0.0, 0.0]
                            .into_iter()
                            .flat_map(f32::to_le_bytes)
                            .collect::<Vec<_>>(),
                    ),
                )
                .unwrap()
                .with_nonce(base + offset))
                .unwrap();
        }
    }

    let a = frames_a.lock().unwrap().clone();
    let b = frames_b.lock().unwrap().clone();
    assert_eq!(a.len(), 2);
    assert_eq!(b.len(), 2);
    for frame in [&a[0], &b[0], &a[1], &b[1]] {
        receiver
            .rx_packed_from_side(frame.as_slice(), receiver_side)
            .unwrap();
    }
    assert_eq!(
        *delivered.lock().unwrap(),
        vec!["PRODUCER_A", "PRODUCER_B", "PRODUCER_A", "PRODUCER_B"]
    );
}

#[test]
fn compact_templates_are_disabled_after_shared_bus_discovery() {
    crate::tests::ensure_common_test_schema();
    let frames = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let frames_c = frames.clone();
    let sender = Router::new_with_clock(RouterConfig::default().with_sender("LOCAL"), zero_clock());
    let side = sender.add_side_packed_with_options(
        "shared-can",
        move |bytes| {
            frames_c.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            max_side_transport_templates: 8,
            ..RouterSideOptions::default()
        },
    );
    for peer in ["PEER_A", "PEER_B"] {
        sender
            .rx_from_side(
                &build_discovery_announce(peer, 0, &[DataEndpoint::named("SD_CARD")]).unwrap(),
                side,
            )
            .unwrap();
    }
    frames.lock().unwrap().clear();

    for nonce in 1..=2u16 {
        sender
            .tx(Packet::from_f32_slice(
                best_effort_type(),
                &[f32::from(nonce), 0.0, 0.0],
                &[DataEndpoint::named("SD_CARD")],
                u64::from(nonce),
            )
            .unwrap()
            .with_nonce(nonce))
            .unwrap();
    }
    let stats = sender.export_runtime_stats();
    let side = stats
        .sides
        .iter()
        .find(|side| side.side_name == "shared-can")
        .unwrap();
    assert_eq!(side.side_transport_tx_template_count, 0);
    assert_eq!(side.side_transport_compact_frames, 0);
}

#[test]
fn chunk_transfer_ids_do_not_collide_across_bus_producers() {
    crate::tests::ensure_common_test_schema();
    let ty = DataType::try_named("SHARED_BUS_CHUNK_TEST").unwrap_or_else(|| {
        crate::config::register_data_type_with_description(
            "SHARED_BUS_CHUNK_TEST",
            "multi-producer chunk reassembly regression test",
            crate::MessageElement::Dynamic(
                crate::MessageDataType::Binary,
                crate::MessageClass::Data,
            ),
            &[DataEndpoint::named("SD_CARD")],
            crate::ReliableMode::None,
            1,
        )
        .unwrap()
    });
    let delivered = Arc::new(Mutex::new(Vec::<(String, Vec<u8>)>::new()));
    let delivered_c = delivered.clone();
    let receiver = Router::new_with_clock(
        RouterConfig::new([EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            move |packet| {
                delivered_c
                    .lock()
                    .unwrap()
                    .push((packet.sender().to_string(), packet.payload().to_vec()));
                Ok(())
            },
        )]),
        zero_clock(),
    );
    let receiver_side = receiver.add_side_packed_with_options(
        "shared-can",
        |_| Ok(()),
        RouterSideOptions {
            max_frame_bytes: 64,
            ..RouterSideOptions::default()
        },
    );

    let capture = |sender: &'static str, salt: u8| {
        let frames = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let frames_c = frames.clone();
        let router =
            Router::new_with_clock(RouterConfig::default().with_sender(sender), zero_clock());
        router.add_side_packed_with_options(
            "shared-can",
            move |bytes| {
                frames_c.lock().unwrap().push(bytes.to_vec());
                Ok(())
            },
            RouterSideOptions {
                max_frame_bytes: 64,
                ..RouterSideOptions::default()
            },
        );
        router
            .tx(Packet::new(
                ty,
                &[DataEndpoint::named("SD_CARD")],
                sender,
                u64::from(salt),
                Arc::from(
                    (0..180u16)
                        .map(|value| (value as u8).wrapping_add(salt))
                        .collect::<Vec<_>>(),
                ),
            )
            .unwrap()
            .with_nonce(u16::from(salt)))
            .unwrap();
        let captured = frames.lock().unwrap().clone();
        assert!(captured.len() > 1);
        let chunk =
            |frame: &[u8]| crate::side_transport::test_parse_chunk_frame(frame).map(|c| c.0);
        let application_transfer_id = chunk(captured.last().unwrap()).unwrap();
        captured
            .into_iter()
            .filter(|frame| chunk(frame) == Some(application_transfer_id))
            .collect::<Vec<_>>()
    };
    let a = capture("PRODUCER_A", 0x11);
    let b = capture("PRODUCER_B", 0x77);
    let transfer_id = |frame: &[u8]| {
        crate::side_transport::test_parse_chunk_frame(frame)
            .unwrap()
            .0
    };
    assert_ne!(transfer_id(&a[0]), transfer_id(&b[0]));
    for index in 0..a.len().max(b.len()) {
        if let Some(frame) = a.get(index) {
            receiver.rx_packed_from_side(frame, receiver_side).unwrap();
        }
        if let Some(frame) = b.get(index) {
            receiver.rx_packed_from_side(frame, receiver_side).unwrap();
        }
    }
    let delivered = delivered.lock().unwrap();
    assert_eq!(delivered.len(), 2, "delivered={delivered:?}");
    let expected_a = (0..180u16)
        .map(|value| (value as u8).wrapping_add(0x11))
        .collect::<Vec<_>>();
    let expected_b = (0..180u16)
        .map(|value| (value as u8).wrapping_add(0x77))
        .collect::<Vec<_>>();
    assert!(delivered.contains(&("PRODUCER_A".into(), expected_a)));
    assert!(delivered.contains(&("PRODUCER_B".into(), expected_b)));
}

#[test]
fn packed_side_header_templates_preserve_absolute_unchanged_timestamps() {
    crate::tests::ensure_common_test_schema();
    let delivered_payloads = Arc::new(Mutex::new(Vec::<Vec<f32>>::new()));
    let delivered_payloads_c = delivered_payloads.clone();
    let receiver = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            move |pkt: &Packet| {
                let mut payload = Vec::with_capacity(pkt.payload().len() / 4);
                for chunk in pkt.payload().as_chunks::<4>().0 {
                    payload.push(f32::from_le_bytes(*chunk));
                }
                delivered_payloads_c.lock().unwrap().push(payload);
                Ok(())
            },
        )]),
        zero_clock(),
    ));
    let receiver_side_id = Arc::new(Mutex::new(None));
    let receiver_side_id_c = receiver_side_id.clone();
    let frames = Arc::new(Mutex::new(Vec::<usize>::new()));
    let frames_c = frames.clone();
    let receiver_c = receiver.clone();

    let sender = Router::new_with_clock(RouterConfig::default(), zero_clock());
    sender.add_side_packed_with_options(
        "link",
        move |bytes: &[u8]| {
            frames_c.lock().unwrap().push(bytes.len());
            let side = receiver_side_id_c
                .lock()
                .unwrap()
                .expect("receiver side id");
            receiver_c.rx_packed_from_side(bytes, side)
        },
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            compact_header_target_bytes: 20,
            ..RouterSideOptions::default()
                .with_omitted_unchanged_compact_timestamps_for_type(best_effort_type())
        },
    );
    let rx_side = receiver.add_side_packed_with_options(
        "link",
        |_bytes| Ok(()),
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            compact_header_target_bytes: 20,
            ..RouterSideOptions::default()
                .with_omitted_unchanged_compact_timestamps_for_type(best_effort_type())
        },
    );
    *receiver_side_id.lock().unwrap() = Some(rx_side);

    let pkt_a = Packet::from_f32_slice(
        best_effort_type(),
        &[1.0_f32, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD")],
        10_000,
    )
    .unwrap()
    .with_nonce(21);
    let pkt_b = Packet::from_f32_slice(
        best_effort_type(),
        &[4.0_f32, 5.0, 6.0],
        &[DataEndpoint::named("SD_CARD")],
        10_000,
    )
    .unwrap()
    .with_nonce(22);

    sender.tx(pkt_a).unwrap();
    sender.tx(pkt_b).unwrap();

    let lens = frames.lock().unwrap();
    assert_eq!(lens.len(), 2);
    assert!(lens[1] < lens[0], "second frame should use compact header");
    drop(lens);

    let delivered = delivered_payloads.lock().unwrap();
    assert_eq!(delivered.len(), 2);
    assert_eq!(delivered[0], vec![1.0, 2.0, 3.0]);
    assert_eq!(delivered[1], vec![4.0, 5.0, 6.0]);
    drop(delivered);

    let stats = sender.export_runtime_stats();
    let side = stats
        .sides
        .iter()
        .find(|side| side.side_name == "link")
        .expect("link side stats");
    assert_eq!(side.side_transport_full_frames, 1);
    assert_eq!(side.side_transport_compact_frames, 1);
    assert_eq!(side.side_transport_compact_delta_frames, 0);
    assert_eq!(side.side_transport_compact_omitted_timestamp_frames, 0);
    assert!(side.side_transport_bytes_saved > 0);
    assert_eq!(side.side_transport_compact_target_misses, 0);
}

#[test]
fn packed_side_timestamp_omission_policy_does_not_apply_to_other_types() {
    crate::tests::ensure_common_test_schema();
    let other_ty = DataType::try_named("POLICY_OTHER_DATA").unwrap_or_else(|| {
        use crate::config::register_data_type_with_description;
        use crate::{MessageClass, MessageDataType, MessageElement, ReliableMode};
        register_data_type_with_description(
            "POLICY_OTHER_DATA",
            "test type that should not inherit GPS timestamp omission policy",
            MessageElement::Static(3, MessageDataType::Float32, MessageClass::Data),
            &[DataEndpoint::named("SD_CARD")],
            ReliableMode::None,
            1,
        )
        .expect("register POLICY_OTHER_DATA")
    });
    let delivered = Arc::new(AtomicUsize::new(0));
    let delivered_c = delivered.clone();
    let receiver = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            move |_pkt: &Packet| {
                delivered_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )]),
        zero_clock(),
    ));
    let receiver_side_id = Arc::new(Mutex::new(None));
    let receiver_side_id_c = receiver_side_id.clone();
    let receiver_c = receiver.clone();

    let sender = Router::new_with_clock(RouterConfig::default(), zero_clock());
    sender.add_side_packed_with_options(
        "link",
        move |bytes: &[u8]| {
            let side = receiver_side_id_c
                .lock()
                .unwrap()
                .expect("receiver side id");
            receiver_c.rx_packed_from_side(bytes, side)
        },
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            compact_header_target_bytes: 20,
            ..RouterSideOptions::default()
                .with_omitted_unchanged_compact_timestamps_for_type(best_effort_type())
        },
    );
    let rx_side = receiver.add_side_packed_with_options(
        "link",
        |_bytes| Ok(()),
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            compact_header_target_bytes: 20,
            ..RouterSideOptions::default()
                .with_omitted_unchanged_compact_timestamps_for_type(best_effort_type())
        },
    );
    *receiver_side_id.lock().unwrap() = Some(rx_side);

    let pkt_a = Packet::from_f32_slice(
        other_ty,
        &[1.0_f32, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD")],
        10_000,
    )
    .unwrap()
    .with_nonce(31);
    let pkt_b = Packet::from_f32_slice(
        other_ty,
        &[4.0_f32, 5.0, 6.0],
        &[DataEndpoint::named("SD_CARD")],
        10_000,
    )
    .unwrap()
    .with_nonce(32);

    sender.tx(pkt_a).unwrap();
    sender.tx(pkt_b).unwrap();

    assert_eq!(delivered.load(Ordering::SeqCst), 2);
    let stats = sender.export_runtime_stats();
    let side = stats
        .sides
        .iter()
        .find(|side| side.side_name == "link")
        .expect("link side stats");
    assert_eq!(side.side_transport_full_frames, 1);
    assert_eq!(side.side_transport_compact_frames, 1);
    assert_eq!(side.side_transport_compact_delta_frames, 0);
    assert_eq!(side.side_transport_compact_omitted_timestamp_frames, 0);
}

#[test]
fn packed_side_template_dictionary_is_bounded() {
    crate::tests::ensure_common_test_schema();
    let receiver = Arc::new(Router::new_with_clock(
        RouterConfig::default(),
        zero_clock(),
    ));
    let receiver_side_id = Arc::new(Mutex::new(None));
    let receiver_side_id_c = receiver_side_id.clone();
    let receiver_c = receiver.clone();

    let sender = Router::new_with_clock(RouterConfig::default(), zero_clock());
    sender.add_side_packed_with_options(
        "bounded-link",
        move |bytes: &[u8]| {
            let side = receiver_side_id_c
                .lock()
                .unwrap()
                .expect("receiver side id");
            receiver_c.rx_packed_from_side(bytes, side)
        },
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            max_side_transport_templates: 1,
            ..RouterSideOptions::default()
        },
    );
    let rx_side = receiver.add_side_packed_with_options(
        "bounded-link",
        |_bytes| Ok(()),
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            max_side_transport_templates: 1,
            ..RouterSideOptions::default()
        },
    );
    *receiver_side_id.lock().unwrap() = Some(rx_side);

    for (sender_id, ts, nonce) in [("SRC_A", 1, 1), ("SRC_B", 2, 2), ("SRC_A", 3, 3)] {
        let mut payload = Vec::new();
        payload.extend_from_slice(&(ts as f32).to_le_bytes());
        payload.extend_from_slice(&0.0f32.to_le_bytes());
        payload.extend_from_slice(&0.0f32.to_le_bytes());
        let pkt = Packet::new(
            best_effort_type(),
            &[DataEndpoint::named("SD_CARD")],
            sender_id,
            ts,
            Arc::<[u8]>::from(payload),
        )
        .unwrap()
        .with_nonce(nonce);
        sender.tx(pkt).unwrap();
    }

    let stats = sender.export_runtime_stats();
    let side = stats
        .sides
        .iter()
        .find(|side| side.side_name == "bounded-link")
        .expect("bounded side stats");
    assert_eq!(side.max_side_transport_templates, 1);
    assert_eq!(side.side_transport_profile, "template");
    assert_eq!(side.side_transport_tx_template_count, 1);
    assert_eq!(side.side_transport_full_frames, 3);
    assert_eq!(side.side_transport_compact_frames, 0);
    assert!(side.side_transport_template_evictions >= 2);
}

#[test]
fn bounded_side_template_dictionaries_remain_synchronized() {
    crate::tests::ensure_common_test_schema();
    // Compare one-way template evictions only; generated ACKs use their own
    // templates and legitimately add to the receiver side eviction counter.
    let delivered = Arc::new(AtomicUsize::new(0));
    let delivered_c = delivered.clone();
    let receiver = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            move |_pkt: &Packet| {
                delivered_c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )])
        .with_reliable_enabled(false),
        zero_clock(),
    ));
    let receiver_side_id = Arc::new(Mutex::new(None));
    let receiver_side_id_c = receiver_side_id.clone();
    let receiver_c = receiver.clone();

    let sender = Router::new_with_clock(RouterConfig::default(), zero_clock());
    sender.add_side_packed_with_options(
        "bounded-link",
        move |bytes: &[u8]| {
            let side = receiver_side_id_c
                .lock()
                .unwrap()
                .expect("receiver side id");
            receiver_c.rx_packed_from_side(bytes, side)
        },
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            max_side_transport_templates: 2,
            ..RouterSideOptions::default()
        },
    );
    let rx_side = receiver.add_side_packed_with_options(
        "bounded-link",
        |_bytes| Ok(()),
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            max_side_transport_templates: 2,
            ..RouterSideOptions::default()
        },
    );
    *receiver_side_id.lock().unwrap() = Some(rx_side);

    let sources = ["SRC_A", "SRC_B", "SRC_C", "SRC_A", "SRC_B", "SRC_C"];
    for (index, sender_id) in sources.into_iter().enumerate() {
        let payload: Arc<[u8]> = [index as f32, 0.0, 0.0]
            .into_iter()
            .flat_map(f32::to_le_bytes)
            .collect::<Vec<_>>()
            .into();
        let pkt = Packet::new(
            best_effort_type(),
            &[DataEndpoint::named("SD_CARD")],
            sender_id,
            index as u64,
            payload,
        )
        .unwrap()
        .with_nonce(index as u16 + 1);
        sender.tx(pkt).unwrap();
    }

    assert_eq!(delivered.load(Ordering::SeqCst), sources.len());
    let tx_stats = sender.export_runtime_stats();
    let tx_side = tx_stats
        .sides
        .iter()
        .find(|side| side.side_name == "bounded-link")
        .expect("bounded sender side stats");
    let rx_stats = receiver.export_runtime_stats();
    let rx_side = rx_stats
        .sides
        .iter()
        .find(|side| side.side_name == "bounded-link")
        .expect("bounded receiver side stats");
    assert_eq!(tx_side.side_transport_tx_template_count, 2);
    assert_eq!(rx_side.side_transport_rx_template_count, 2);
    assert!(tx_side.side_transport_template_evictions > 0);
    assert_eq!(
        tx_side.side_transport_template_evictions,
        rx_side.side_transport_template_evictions
    );
}
