//! Hot paths that must not allocate temporary buffers or maps.

use super::*;

#[test]
fn idle_dispatch_with_learned_routes_does_not_allocate_destination_maps() {
    use sedsnet::discovery::{TopologyBoardNode, build_discovery_topology};
    let _lock = TEST_LOCK.lock().unwrap();
    let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
    let side = router.add_side_packed("learned-network", |_| Ok(()));
    let topology = build_discovery_topology(
        "PEER",
        0,
        &[TopologyBoardNode {
            sender_id: "DESTINATION".into(),
            reachable_endpoints: vec![sedsnet::config::DataEndpoint::Discovery],
            reachable_timesync_sources: vec![],
            connections: vec!["PEER".into()],
        }],
    )
    .unwrap();
    router.rx_from_side(&topology, side).unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    ALLOCATION_COUNT.with(|count| count.set(Some(0)));
    for _ in 0..100 {
        router.drain_queues_with_timeout(1).unwrap();
    }
    let allocations = ALLOCATION_COUNT.with(|count| count.replace(None).unwrap());
    assert_eq!(
        allocations, 0,
        "idle queue service allocated topology scratch"
    );
}

#[test]
fn small_wire_packets_do_not_allocate_temporary_contract_buffers() {
    let _lock = TEST_LOCK.lock().unwrap();
    let ep = register_endpoint_with_description("SMALL_WIRE_ALLOCATION", "", false).unwrap();
    let ty = register_data_type_with_description(
        "SMALL_WIRE_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    let plain = Packet::from_f32_slice(ty, &[1.0], &[ep], 1).unwrap();
    let reliable_ty = register_data_type_with_description(
        "SMALL_WIRE_RELIABLE_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        0,
    )
    .unwrap();
    let reliable = Packet::from_f32_slice(reliable_ty, &[2.0], &[ep], 127).unwrap();
    // Captured GroundStation receipt with a frozen shape and two targets.
    let ack = sedsnet::wire_format::unpack_packet(&[
        0x0c, 0x01, 0xcd, 0x8d, 0xbb, 0x3b, 0x14, 0x03, 0x44, 0x02, 0x02, 0xee, 0x92, 0x01, 0x79,
        0x4a, 0x2b, 0xa4, 0xed, 0x5f, 0x43, 0x92, 0x9e, 0x12, 0xbb, 0xfc, 0xa7, 0xef, 0x01, 0x95,
        0x95, 0x02, 0x16, 0x70, 0x23, 0x4b, 0xe4, 0x25, 0xad, 0x09, 0x55, 0xee, 0x95, 0x21,
    ])
    .unwrap();
    for packet in [ack, plain, reliable] {
        // Populate sender-address caches before counting the hot path.
        let warm = sedsnet::wire_format::pack_packet(&packet);
        ALLOCATION_COUNT.with(|count| count.set(Some(0)));
        let packed = sedsnet::wire_format::pack_packet(&packet);
        let allocations = ALLOCATION_COUNT.with(|count| count.replace(None).unwrap());
        eprintln!(
            "small wire encoder: {} bytes, {allocations} allocations",
            packed.len()
        );
        assert!(
            allocations <= 2,
            "small packet encoding allocated {allocations} buffers; only header scratch and final shared frame are needed"
        );
        assert_eq!(packed, warm, "removing scratch buffers changed wire bytes");
        ALLOCATION_COUNT.with(|count| count.set(Some(0)));
        for _ in 0..64 {
            assert_eq!(
                sedsnet::wire_format::packet_wire_size(&packet),
                packed.len()
            );
        }
        let size_allocations = ALLOCATION_COUNT.with(|count| count.replace(None).unwrap());
        assert_eq!(
            size_allocations, 0,
            "wire sizing must not allocate a frame/header"
        );
        let decoded = sedsnet::wire_format::unpack_packet(&packed).unwrap();
        assert_eq!(decoded.packet_id(), packet.packet_id());
        assert_eq!(decoded.payload(), packet.payload());
    }
}

#[test]
fn frozen_receipt_wire_identity_does_not_allocate_metadata() {
    let _lock = TEST_LOCK.lock().unwrap();
    let hex =
        "0c01cd8dbb3b1403440202ee9201794a2ba4ed5f43929e12bbfca7ef019595021670234be425ad0955ee9521";
    let bytes: Vec<u8> = hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let expected = sedsnet::wire_format::unpack_packet(&bytes)
        .unwrap()
        .packet_id();
    assert_eq!(
        sedsnet::wire_format::packet_id_from_wire(&bytes).unwrap(),
        expected
    );
    let receipt = sedsnet::wire_format::unpack_packet(&bytes).unwrap();
    sedsnet::wire_format::pack_packet(&receipt); // Cache its canonical sender.
    ALLOCATION_COUNT.with(|count| count.set(Some(0)));
    let decoded = sedsnet::wire_format::unpack_packet(&bytes).unwrap();
    let decode_allocations = ALLOCATION_COUNT.with(|count| count.replace(None).unwrap());
    assert_eq!(decoded.packet_id(), expected);
    assert_eq!(
        decode_allocations, 1,
        "receipt targets used temporary owned storage"
    );
    ALLOCATION_COUNT.with(|count| count.set(Some(0)));
    for _ in 0..64 {
        assert_eq!(
            sedsnet::wire_format::packet_id_from_wire(&bytes).unwrap(),
            expected
        );
    }
    let allocations = ALLOCATION_COUNT.with(|count| count.replace(None).unwrap());
    assert_eq!(
        allocations, 0,
        "receipt identity built owned endpoint/contract metadata"
    );
}

#[test]
fn wire_decode_reuses_owned_metadata_without_duplicate_allocations() {
    let _lock = TEST_LOCK.lock().unwrap();
    let ep = register_endpoint_with_description("DECODE_ALLOC_SINK", "", false).unwrap();
    let ty = register_data_type_with_description(
        "DECODE_ALLOC_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    let packet = Packet::new(
        ty,
        &[ep],
        "DECODE_ALLOC_SOURCE",
        123,
        Arc::from(1.25f32.to_le_bytes()),
    )
    .unwrap();
    let wire = sedsnet::wire_format::pack_packet(&packet);
    // Warm schema/address lookup state before counting retained metadata.
    sedsnet::wire_format::unpack_packet(&wire).unwrap();
    ALLOCATION_COUNT.with(|count| count.set(Some(0)));
    let decoded = sedsnet::wire_format::unpack_packet(&wire).unwrap();
    let allocations = ALLOCATION_COUNT.with(|count| count.replace(None).unwrap());
    assert_eq!(decoded.payload(), packet.payload());
    assert_eq!(decoded.packet_id(), packet.packet_id());
    assert_eq!(
        allocations, 0,
        "temporary decoded metadata or payload allocations"
    );
}

#[test]
fn explicit_endpoint_bitmap_decodes_into_final_storage() {
    let _lock = TEST_LOCK.lock().unwrap();
    let a = register_endpoint_with_description("BITMAP_ALLOC_A", "", false).unwrap();
    let b = register_endpoint_with_description("BITMAP_ALLOC_B", "", false).unwrap();
    let ty = register_data_type_with_description(
        "BITMAP_ALLOC_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[a, b],
        ReliableMode::None,
        0,
    )
    .unwrap();
    // An explicit subset forces a bitmap instead of the default schema list.
    let packet = Packet::new(
        ty,
        &[b],
        "BITMAP_ALLOC_SOURCE",
        456,
        Arc::from(2.5f32.to_le_bytes()),
    )
    .unwrap();
    let wire = sedsnet::wire_format::pack_packet(&packet);
    sedsnet::wire_format::unpack_packet(&wire).unwrap();
    ALLOCATION_COUNT.with(|count| count.set(Some(0)));
    let decoded = sedsnet::wire_format::unpack_packet(&wire).unwrap();
    let allocations = ALLOCATION_COUNT.with(|count| count.replace(None).unwrap());
    assert_eq!(decoded.endpoints(), &[b]);
    assert_eq!(decoded.payload(), packet.payload());
    assert_eq!(decoded.packet_id(), packet.packet_id());
    assert_eq!(
        allocations, 1,
        "endpoint bitmap built temporary owned storage"
    );
}

#[test]
fn malformed_target_count_is_rejected_before_allocation() {
    let _lock = TEST_LOCK.lock().unwrap();
    let ep = register_endpoint_with_description("TARGET_BOUND_SINK", "", false).unwrap();
    let ty = register_data_type_with_description(
        "TARGET_BOUND_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    let packet = Packet::new(
        ty,
        &[ep],
        "TARGET_BOUND_SOURCE",
        1,
        Arc::from(1.0f32.to_le_bytes()),
    )
    .unwrap();
    let mut wire = sedsnet::wire_format::pack_packet(&packet).to_vec();
    // Add a CRC-valid contract claiming 127 target hashes but carrying none.
    // It ends the static header, before the timestamp and nonce.
    wire[0] |= 0x04;
    let prefix = wire.len() - 4 - packet.payload().len() - per_packet_field_len(&packet);
    wire.splice(prefix..prefix, [2, 1, 127]);
    let crc_offset = wire.len() - 4;
    let crc = crc32fast::hash(&wire[..crc_offset]);
    wire[crc_offset..].copy_from_slice(&crc.to_le_bytes());
    ALLOCATION_COUNT.with(|count| count.set(Some(0)));
    let result = sedsnet::wire_format::unpack_packet(&wire);
    let allocations = ALLOCATION_COUNT.with(|count| count.replace(None).unwrap());
    assert!(
        matches!(
            result,
            Err(TelemetryError::Unpack("wire contract target count"))
        ),
        "{result:?}"
    );
    assert_eq!(
        allocations, 0,
        "untrusted target count allocated scratch storage"
    );
}

#[test]
fn waiting_ordered_receipts_do_not_allocate_idle_maintenance_scratch() {
    use sedsnet::discovery::{TopologyBoardNode, build_discovery_topology};
    let _lock = TEST_LOCK.lock().unwrap();
    let ep = register_endpoint_with_description("IDLE_RECEIPT_SINK", "", false).unwrap();
    let ty = register_data_type_with_description(
        "IDLE_RECEIPT_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        0,
    )
    .unwrap();
    let router = Router::new_with_clock(
        RouterConfig::default().with_sender("IDLE_SOURCE"),
        Box::new(|| 0),
    );
    let side = router.add_side_packed("receipt-link", |_| Ok(()));
    let topology = build_discovery_topology(
        "IDLE_DESTINATION",
        0,
        &[TopologyBoardNode {
            sender_id: "IDLE_DESTINATION".into(),
            reachable_endpoints: vec![ep],
            reachable_timesync_sources: vec![],
            connections: vec![],
        }],
    )
    .unwrap();
    router.rx_from_side(&topology, side).unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    for timestamp in 1..=3 {
        router
            .tx(Packet::new(ty, &[ep], "IDLE_SOURCE", timestamp, Arc::from([1])).unwrap())
            .unwrap();
    }
    router.drain_queues_with_timeout(0).unwrap();
    assert_eq!(
        router
            .export_runtime_stats()
            .reliable
            .end_to_end_pending_count,
        3
    );
    ALLOCATION_COUNT.with(|count| count.set(Some(0)));
    for _ in 0..100 {
        router.drain_queues_with_timeout(1).unwrap();
    }
    let allocations = ALLOCATION_COUNT.with(|count| count.replace(None).unwrap());
    assert_eq!(
        allocations, 0,
        "waiting receipts repeatedly allocated maintenance scratch"
    );
    assert_eq!(
        router
            .export_runtime_stats()
            .reliable
            .end_to_end_pending_count,
        3
    );
}

#[test]
fn best_effort_telemetry_keeps_small_frames_and_does_not_fill_receipt_window() {
    use sedsnet::discovery::{TopologyBoardNode, build_discovery_topology};
    let _lock = TEST_LOCK.lock().unwrap();
    let ep = register_endpoint_with_description("BEST_EFFORT_GS", "", false).unwrap();
    let ty = register_data_type_with_description(
        "BEST_EFFORT_SIX_FLOATS",
        "",
        MessageElement::Static(6, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    let router = Router::new_with_clock(RouterConfig::default().with_sender("FC"), Box::new(|| 0));
    let sizes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let output = sizes.clone();
    let side = router.add_side_packed("radio", move |bytes| {
        if sedsnet::wire_format::peek_envelope(bytes).is_ok_and(|env| env.ty == ty) {
            output.lock().unwrap().push(bytes.len());
        }
        Ok(())
    });
    let topology = build_discovery_topology(
        "GS",
        0,
        &[TopologyBoardNode {
            sender_id: "GS".into(),
            reachable_endpoints: vec![ep],
            reachable_timesync_sources: vec![],
            connections: vec![],
        }],
    )
    .unwrap();
    router.rx_from_side(&topology, side).unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    // No receiver receipts: a best-effort stream must still keep sending.
    // Exercise four times the normal retained-receipt window.
    for timestamp in 1..=64 {
        let packet = Packet::new(ty, &[ep], "FC", timestamp, Arc::from([0u8; 24])).unwrap();
        // The router stamps an origin: 2 bytes more than the unstamped field.
        let plain_size = sedsnet::wire_format::pack_packet(&packet).len() + 2;
        router.tx(packet).unwrap();
        assert_eq!(
            router
                .export_runtime_stats()
                .reliable
                .end_to_end_pending_count,
            0,
            "best-effort telemetry retained a receipt/retry record"
        );
        let actual = *sizes.lock().unwrap().last().expect("telemetry sent");
        assert_eq!(
            actual, plain_size,
            "best-effort telemetry gained a frozen receipt contract"
        );
        assert!(
            actual <= 48,
            "six-float telemetry must fit one CAN-FD frame"
        );
    }
    assert_eq!(sizes.lock().unwrap().len(), 64);
}

extern "C" fn small_restart_probe(additional: usize, largest: usize) -> bool {
    additional <= 2048 && largest <= 512
}

#[test]
fn known_peer_restart_does_not_require_a_full_discovery_snapshot_under_pressure() {
    use sedsnet::discovery::{
        ADDRESS_MODE_STATIC, ADDRESS_STATE_APPROVED, AddressAdvertisement, LinkCapabilities,
        build_discovery_address,
    };
    use std::sync::atomic::AtomicU64;
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep = register_endpoint_with_description("RESTART_RETURN_PATH", "", false).unwrap();
    let clock = Arc::new(AtomicU64::new(0));
    let tick = clock.clone();
    let router = Router::new_with_clock(
        RouterConfig::default(),
        Box::new(move || tick.load(Ordering::Relaxed)),
    );
    let side = router.add_side_packed("known-peer", |_| Ok(()));
    let mut ad = AddressAdvertisement {
        hostname: "BOOT_PEER".into(),
        address: 42,
        requested_address: 42,
        mode: ADDRESS_MODE_STATIC,
        state: ADDRESS_STATE_APPROVED,
        birth_ms: 0,
        owner_hash: 77,
        reachable_endpoints: vec![ep],
        reachable_network_variables: vec![],
        reachable_timesync_sources: vec![],
        link_capabilities: LinkCapabilities {
            version: 1,
            flags: 0,
            profile: 0,
            max_frame_bytes: 64,
            compact_header_target_bytes: 40,
            max_side_transport_templates: 8,
        },
    };
    router
        .rx_from_side(&build_discovery_address("BOOT_PEER", 1, &ad).unwrap(), side)
        .unwrap();
    router.clear_queues();
    // The peer restarts; ownership and route contents remain identical.
    clock.store(200_000, Ordering::Relaxed);
    ad.birth_ms = 200_000;
    let restarted = build_discovery_address("BOOT_PEER", 200_000, &ad).unwrap();
    sedsnet::memory_admission::set_probe(Some(small_restart_probe));
    router
        .rx_from_side(&restarted, side)
        .expect("known incarnation must recover with small headroom");
    assert!(router.export_topology().routes.iter().any(|route| {
        route
            .announcers
            .iter()
            .any(|peer| peer.sender_id == "BOOT_PEER" && peer.age_ms == 0)
    }));
    // A changed owner still needs normal transactional admission.
    ad.owner_hash += 1;
    sedsnet::memory_admission::set_probe(None);
    let different_owner = build_discovery_address("BOOT_PEER", 200_001, &ad).unwrap();
    sedsnet::memory_admission::set_probe(Some(small_restart_probe));
    assert!(matches!(
        router.rx_from_side(&different_owner, side),
        Err(TelemetryError::Io("memory pressure"))
    ));
    // A contender for the same requested address must still trigger collision
    // arbitration, even when the original owner and summary are unchanged.
    sedsnet::memory_admission::set_probe(None);
    let mut contender = ad.clone();
    contender.hostname = "BOOT_CONTENDER".into();
    contender.address = 43;
    contender.owner_hash = 88;
    router
        .rx_from_side(
            &build_discovery_address("BOOT_CONTENDER", 200_002, &contender).unwrap(),
            side,
        )
        .unwrap();
    assert!(router.address_book().iter().any(|entry| {
        entry.hostname.as_ref() == "BOOT_CONTENDER" && entry.requested_address == 42
    }));
    ad.owner_hash = 77;
    ad.birth_ms = 200_003;
    let contested_restart = build_discovery_address("BOOT_PEER", 200_003, &ad).unwrap();
    sedsnet::memory_admission::set_probe(Some(small_restart_probe));
    assert!(matches!(
        router.rx_from_side(&contested_restart, side),
        Err(TelemetryError::Io("memory pressure"))
    ));
}
