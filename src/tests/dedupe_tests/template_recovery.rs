//! Template capacity negotiation, loss recovery and chunking.

use super::*;

#[test]
fn packed_sender_honors_smaller_discovered_peer_template_capacity() {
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
    let receiver_c = receiver.clone();

    let sender = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let sender_side = sender.add_side_packed_with_options(
        "mismatched-link",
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
            max_side_transport_templates: 8,
            ..RouterSideOptions::default()
        },
    );
    let rx_side = receiver.add_side_packed_with_options(
        "mismatched-link",
        |_bytes| Ok(()),
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            max_side_transport_templates: 4,
            ..RouterSideOptions::default()
        },
    );
    *receiver_side_id.lock().unwrap() = Some(rx_side);

    /* Populate the larger sender dictionary before discovery so learning
     * the constrained peer must actively shrink existing state. */
    for (index, sender_id) in ["SRC_A", "SRC_B", "SRC_C", "SRC_D", "SRC_E", "SRC_F"]
        .into_iter()
        .enumerate()
    {
        let payload: Arc<[u8]> = [index as f32, 0.0, 0.0]
            .into_iter()
            .flat_map(f32::to_le_bytes)
            .collect::<Vec<_>>()
            .into();
        sender
            .tx(Packet::new(
                best_effort_type(),
                &[DataEndpoint::named("SD_CARD")],
                sender_id,
                index as u64 + 1,
                payload,
            )
            .unwrap()
            .with_nonce(index as u16 + 100))
            .unwrap();
    }
    let before_discovery = sender.export_runtime_stats();
    let before_side = before_discovery
        .sides
        .iter()
        .find(|side| side.side_name == "mismatched-link")
        .expect("sender side before discovery");
    assert_eq!(before_side.side_transport_tx_template_count, 6);

    let peer_advertisement = crate::discovery::AddressAdvertisement {
        hostname: "RECEIVER".into(),
        address: 42,
        requested_address: 0,
        mode: crate::discovery::ADDRESS_MODE_DYNAMIC,
        state: crate::discovery::ADDRESS_STATE_APPROVED,
        birth_ms: 0,
        owner_hash: 42,
        reachable_endpoints: vec![DataEndpoint::named("SD_CARD")],
        reachable_network_variables: Vec::new(),
        reachable_timesync_sources: Vec::new(),
        link_capabilities: crate::discovery::LinkCapabilities {
            version: 1,
            flags: crate::discovery::LINK_CAPABILITY_HEADER_TEMPLATES,
            profile: crate::discovery::LINK_PROFILE_TEMPLATE,
            max_frame_bytes: 0,
            compact_header_target_bytes: 0,
            max_side_transport_templates: 4,
        },
    };
    let discovery =
        crate::discovery::build_discovery_address("RECEIVER", 0, &peer_advertisement).unwrap();
    sender.rx_from_side(&discovery, sender_side).unwrap();
    sender.process_all_queues().unwrap();

    let sources = [
        "SRC_A", "SRC_B", "SRC_C", "SRC_D", "SRC_E", "SRC_F", "SRC_A", "SRC_B", "SRC_C", "SRC_D",
        "SRC_E", "SRC_F",
    ];
    for (index, sender_id) in sources.into_iter().enumerate() {
        let payload: Arc<[u8]> = [index as f32, 0.0, 0.0]
            .into_iter()
            .flat_map(f32::to_le_bytes)
            .collect::<Vec<_>>()
            .into();
        sender
            .tx(Packet::new(
                best_effort_type(),
                &[DataEndpoint::named("SD_CARD")],
                sender_id,
                index as u64 + 1,
                payload,
            )
            .unwrap()
            .with_nonce(index as u16 + 1))
            .unwrap();
        sender.process_all_queues().unwrap();
        receiver.process_all_queues().unwrap();
    }

    let receiver_stats = receiver.export_runtime_stats();
    let receiver_side = receiver_stats
        .sides
        .iter()
        .find(|side| side.side_name == "mismatched-link")
        .expect("mismatched receiver side stats");
    let received_values = receiver_side
        .data_types
        .iter()
        .find(|item| item.data_type == best_effort_type())
        .expect("received GPS data stats");
    assert_eq!(received_values.rx_packets, sources.len() as u64 + 6);
    assert_eq!(receiver_side.side_transport_rx_template_count, 4);
    let stats = sender.export_runtime_stats();
    let side = stats
        .sides
        .iter()
        .find(|side| side.side_name == "mismatched-link")
        .expect("mismatched sender side stats");
    assert_eq!(side.side_transport_tx_template_count, 4);
}

#[test]
fn compact_side_recovers_when_initial_full_template_is_lost() {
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
    let receiver_c = receiver.clone();
    let transmitted = Arc::new(AtomicUsize::new(0));
    let transmitted_c = transmitted.clone();

    let sender = Router::new_with_clock(RouterConfig::default(), zero_clock());
    sender.add_side_packed_with_options(
        "lossy-link",
        move |bytes: &[u8]| {
            if transmitted_c.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(());
            }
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
        "lossy-link",
        |_bytes| Ok(()),
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            max_side_transport_templates: 2,
            ..RouterSideOptions::default()
        },
    );
    *receiver_side_id.lock().unwrap() = Some(rx_side);

    for index in 0..11u16 {
        let pkt = Packet::from_f32_slice(
            best_effort_type(),
            &[index as f32, 0.0, 0.0],
            &[DataEndpoint::named("SD_CARD")],
            u64::from(index),
        )
        .unwrap()
        .with_nonce(index + 1);
        sender.tx(pkt).unwrap();
    }

    assert_eq!(transmitted.load(Ordering::SeqCst), 11);
    assert_eq!(delivered.load(Ordering::SeqCst), 2);
    let stats = sender.export_runtime_stats();
    let side = stats
        .sides
        .iter()
        .find(|side| side.side_name == "lossy-link")
        .expect("lossy sender side stats");
    assert_eq!(side.side_transport_full_frames, 2);
    assert_eq!(side.side_transport_compact_frames, 9);
}

#[test]
fn topology_change_resynchronizes_a_missing_compact_template_immediately() {
    use crate::discovery::build_discovery_announce;

    crate::tests::ensure_common_test_schema();
    // This test drops best-effort data to exercise compact-template recovery.
    // Reliable frames are self-describing and tested separately.
    let template_type = crate::config::register_data_type_with_description(
        "TEMPLATE_RESET_DATA",
        "best-effort template recovery fixture",
        crate::MessageElement::Static(
            3,
            crate::MessageDataType::Float32,
            crate::MessageClass::Data,
        ),
        &[DataEndpoint::named("SD_CARD")],
        crate::ReliableMode::None,
        1,
    )
    .unwrap();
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
        .with_sender("RECEIVER"),
        zero_clock(),
    ));
    let receiver_side_id = Arc::new(Mutex::new(None));
    let receiver_side_id_c = receiver_side_id.clone();
    let receiver_c = receiver.clone();
    let transmitted = Arc::new(AtomicUsize::new(0));
    let transmitted_c = transmitted.clone();

    let sender =
        Router::new_with_clock(RouterConfig::default().with_sender("SENDER"), zero_clock());
    let lossy = sender.add_side_packed_with_options(
        "lossy-link",
        move |bytes: &[u8]| {
            if transmitted_c.fetch_add(1, Ordering::SeqCst) == 0 {
                return Ok(());
            }
            let side = receiver_side_id_c
                .lock()
                .unwrap()
                .expect("receiver side id");
            receiver_c.rx_packed_from_side(bytes, side)
        },
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            ..RouterSideOptions::default()
        },
    );
    let ingress = sender.add_side_packet("new-peer", |_pkt| Ok(()));
    let rx_side = receiver.add_side_packed_with_options(
        "lossy-link",
        |_bytes| Ok(()),
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            ..RouterSideOptions::default()
        },
    );
    *receiver_side_id.lock().unwrap() = Some(rx_side);

    sender
        .rx_from_side(
            &build_discovery_announce("STORAGE_NODE", 0, &[DataEndpoint::named("SD_CARD")])
                .unwrap(),
            lossy,
        )
        .unwrap();

    let packet = |nonce| {
        Packet::from_f32_slice(
            template_type,
            &[nonce as f32, 0.0, 0.0],
            &[DataEndpoint::named("SD_CARD")],
            u64::from(nonce),
        )
        .unwrap()
        .with_nonce(nonce)
    };
    sender.tx(packet(1)).unwrap(); // Full template is lost.
    sender.tx(packet(2)).unwrap(); // Compact frame cannot be decoded.
    assert_eq!(delivered.load(Ordering::SeqCst), 0);

    sender
        .rx_from_side(
            &build_discovery_announce("NEW_PEER", 2, &[DataEndpoint::named("RADIO")]).unwrap(),
            ingress,
        )
        .unwrap();
    sender.tx(packet(3)).unwrap();
    receiver.process_all_queues().unwrap();

    assert_eq!(transmitted.load(Ordering::SeqCst), 3);
    let stats = sender.export_runtime_stats();
    let side = stats
        .sides
        .iter()
        .find(|side| side.side_name == "lossy-link")
        .expect("lossy sender side stats");
    assert_eq!(side.side_transport_full_frames, 2);
    assert_eq!(side.side_transport_compact_frames, 1);
    let received = receiver.export_runtime_stats();
    let received_gps = received.sides[0]
        .data_types
        .iter()
        .find(|item| item.data_type == template_type)
        .expect("post-topology-change full frame must decode as GPS_DATA");
    assert_eq!(received_gps.rx_packets, 1);
}

#[test]
fn compact_header_target_misses_are_counted() {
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
        "tight-target",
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
            compact_header_target_bytes: 1,
            ..RouterSideOptions::default()
        },
    );
    let rx_side = receiver.add_side_packed_with_options(
        "tight-target",
        |_bytes| Ok(()),
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            ..RouterSideOptions::default()
        },
    );
    *receiver_side_id.lock().unwrap() = Some(rx_side);

    for (value, nonce) in [(1.0, 11), (2.0, 12)] {
        let pkt = Packet::from_f32_slice(
            best_effort_type(),
            &[value, 0.0, 0.0],
            &[DataEndpoint::named("SD_CARD")],
            nonce as u64,
        )
        .unwrap()
        .with_nonce(nonce);
        sender.tx(pkt).unwrap();
    }

    let stats = sender.export_runtime_stats();
    let side = stats
        .sides
        .iter()
        .find(|side| side.side_name == "tight-target")
        .expect("tight target side stats");
    assert_eq!(side.side_transport_compact_frames, 1);
    assert_eq!(side.side_transport_compact_target_misses, 1);
}

#[test]
fn packed_side_chunking_reassembles_for_fixed_size_links() {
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
    let chunk_count = Arc::new(AtomicUsize::new(0));
    let chunk_count_c = chunk_count.clone();
    let max_seen = Arc::new(AtomicUsize::new(0));
    let max_seen_c = max_seen.clone();
    let receiver_c = receiver.clone();
    let sender = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let max_frame_bytes = 48usize;

    let small_side = sender.add_side_packed_small_packets(
        "fixed-link",
        move |bytes: &[u8]| {
            chunk_count_c.fetch_add(1, Ordering::SeqCst);
            let mut current = max_seen_c.load(Ordering::SeqCst);
            while bytes.len() > current
                && max_seen_c
                    .compare_exchange(current, bytes.len(), Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
            {
                current = max_seen_c.load(Ordering::SeqCst);
            }
            let side = receiver_side_id_c
                .lock()
                .unwrap()
                .expect("receiver side id");
            receiver_c.rx_packed_from_side(bytes, side)
        },
        max_frame_bytes,
    );
    sender.set_side_point_to_point(small_side, true).unwrap();
    let rx_side = receiver.add_side_packed_with_options(
        "fixed-link",
        |_bytes| Ok(()),
        RouterSideOptions {
            header_template_enabled: true,
            point_to_point: true,
            max_frame_bytes,
            ..RouterSideOptions::default()
        },
    );
    *receiver_side_id.lock().unwrap() = Some(rx_side);

    // Deterministic ASCII noise remains large after compression; a repeated
    // character can now fit one frame after the endpoint-header reduction.
    let mut state = 0x12345678u32;
    let payload = (0..180)
        .map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            32 + ((state >> 24) % 95) as u8
        })
        .collect::<Vec<_>>();
    let pkt = Packet::new(
        DataType::TelemetryError,
        &[DataEndpoint::named("SD_CARD")],
        "CHUNK_SRC",
        55,
        Arc::<[u8]>::from(payload),
    )
    .unwrap()
    .with_nonce(21);

    sender.tx(pkt).unwrap();

    assert_eq!(delivered.load(Ordering::SeqCst), 1);
    assert!(chunk_count.load(Ordering::SeqCst) > 1);
    assert!(max_seen.load(Ordering::SeqCst) <= max_frame_bytes);
}
