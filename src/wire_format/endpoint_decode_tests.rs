use super::*;

/// The time-base epoch is a flagged header field: absent for epoch 0,
/// round-tripped with and without a delivery contract, folded into packet
/// identity on both the decoded and the wire path, visible to envelope
/// peeks, sized exactly, carried through compact bundles, and a present
/// zero is malformed.
#[test]
fn time_epoch_round_trips_in_the_header() {
    let ep = message_meta(DataType::TimeSyncAnnounce).endpoints_ref()[0];
    let plain = Packet::new_with_nonce(
        DataType::TimeSyncAnnounce,
        &[ep],
        "GS",
        1_793_000_000_000,
        77,
        crate::router::encode_slice_le(&[5u64, 6]),
    )
    .unwrap();
    let bytes = pack_packet(&plain);
    assert_eq!(bytes[0] & FLAG_TIME_EPOCH, 0, "epoch 0 adds nothing");
    assert_eq!(unpack_packet(&bytes).unwrap().time_epoch(), 0);
    let mut ids = alloc::collections::BTreeSet::new();
    for epoch in [1u16, 127, 128, 300, crate::packet::MAX_TIME_EPOCH] {
        let pkt = plain.clone().with_time_epoch(epoch);
        let bytes = pack_packet(&pkt);
        assert_ne!(bytes[0] & FLAG_TIME_EPOCH, 0);
        assert_eq!(
            bytes[0] & FLAG_WIRE_CONTRACT,
            0,
            "an epoch alone is no contract"
        );
        assert_eq!(bytes.len(), packet_wire_size(&pkt));
        let back = unpack_packet(&bytes).unwrap();
        assert_eq!(back.time_epoch(), epoch);
        assert_eq!(back.timestamp(), pkt.timestamp());
        assert_eq!(back.packet_id(), pkt.packet_id());
        assert_eq!(packet_id_from_wire(&bytes).unwrap(), pkt.packet_id());
        assert_eq!(peek_envelope(&bytes).unwrap().time_epoch, epoch);
        assert!(peek_envelope(&bytes).unwrap().target_senders.is_empty());
        assert!(ids.insert(pkt.packet_id()), "epoch is part of identity");
    }
    assert!(!ids.contains(&plain.packet_id()));

    // With a frozen delivery contract (shape and targets).
    let frozen = Packet::new_with_wire_contract(
        DataType::ReliableAck,
        message_meta(DataType::ReliableAck).endpoints_ref(),
        "E2EACK:GS",
        100,
        1,
        Arc::from(42u64.to_le_bytes()),
        Some(MessageElement::Static(
            2,
            crate::MessageDataType::UInt32,
            crate::MessageClass::Data,
        )),
        Arc::from([123u64, 456]),
    )
    .unwrap()
    .with_time_epoch(9);
    let bytes = pack_packet(&frozen);
    assert_eq!(bytes.len(), packet_wire_size(&frozen));
    let back = unpack_packet(&bytes).unwrap();
    assert_eq!(back.time_epoch(), 9);
    assert_eq!(back.wire_target_senders(), &[123, 456]);
    assert_eq!(back.packet_id(), frozen.packet_id());
    assert_eq!(packet_id_from_wire(&bytes).unwrap(), frozen.packet_id());

    // Compact bundles rebuild the canonical frames byte for byte.
    let a = pack_packet(&plain.clone().with_time_epoch(3));
    let d = pack_packet(&plain.clone().with_time_epoch(200));
    #[cfg(feature = "compact-bundle")]
    {
        let b = pack_packet(&frozen);
        let c = pack_packet(&plain);
        let bundle = crate::wire_bundle::pack_bundle(&[&a, &b, &c]).unwrap();
        let frames = crate::wire_bundle::unpack_bundle_frames(&bundle).unwrap();
        assert_eq!(frames, vec![a.to_vec(), b.to_vec(), c.to_vec()]);
        // Consecutive epoch-only contracts (the second one elided), a
        // two-byte epoch, and a full contract between them.
        let a2 = pack_packet(&plain.clone().with_time_epoch(3).with_nonce(78));
        let bundle = crate::wire_bundle::pack_bundle(&[&a, &a2, &d, &b, &a]).unwrap();
        let frames = crate::wire_bundle::unpack_bundle_frames(&bundle).unwrap();
        assert_eq!(
            frames,
            vec![a.to_vec(), a2.to_vec(), d.to_vec(), b.to_vec(), a.to_vec()]
        );
    }
    // The side transport reads past an epoch-only contract.
    for frame in [&a, &d] {
        assert!(crate::side_transport::extract_side_header_template(frame).is_ok());
    }

    // The epoch follows the type and source: one byte below epoch 128.
    let c = pack_packet(&plain);
    let one = pack_packet(&plain.clone().with_time_epoch(1));
    assert_eq!(
        one.len(),
        c.len() + 1,
        "a step costs one byte below epoch 128"
    );
    assert_eq!(
        pack_packet(&plain.clone().with_time_epoch(128)).len(),
        c.len() + 2
    );
    let at = 1
        + uleb128_size(u64::from(DataType::TimeSyncAnnounce.as_u32()))
        + uleb128_size(u64::from(sender_address_u32("GS")));
    assert_eq!(one[at], 1);
    // A present zero epoch is malformed.
    let mut zero = one[..one.len() - 4].to_vec();
    zero[at] = 0;
    append_crc32(&mut zero);
    assert!(unpack_packet(&zero).is_err());
    assert!(peek_envelope(&zero).is_err());
}

#[test]
fn numeric_sender_alias_keeps_packet_wire_and_receipt_identity() {
    let ty = DataType::ReliableAck;
    let make = |sender: &str| {
        Packet::new_with_wire_contract(
            ty,
            message_meta(ty).endpoints_ref(),
            sender,
            200,
            9,
            Arc::from(42u64.to_le_bytes()),
            Some(MessageElement::Static(
                2,
                crate::MessageDataType::UInt32,
                crate::MessageClass::Data,
            )),
            Arc::from([123u64]),
        )
        .unwrap()
    };
    let named = make("FC");
    let alias = alloc::format!("@addr:{}", sender_address_u32("FC"));
    let unresolved = make(&alias);
    assert_eq!(unresolved.packet_id(), named.packet_id());
    let named_wire = pack_packet(&named);
    let alias_wire = pack_packet(&unresolved);
    assert_eq!(alias_wire, named_wire);
    assert_eq!(packet_id_from_wire(&alias_wire).unwrap(), named.packet_id());
    assert_eq!(
        unpack_packet(&alias_wire).unwrap().packet_id(),
        named.packet_id()
    );
}

#[test]
fn scheduling_type_is_bounded_and_never_replaces_frame_validation() {
    let pkt = Packet::new_with_wire_contract(
        DataType::ReliableAck,
        message_meta(DataType::ReliableAck).endpoints_ref(),
        "E2EACK:GS",
        100,
        1,
        Arc::from(42u64.to_le_bytes()),
        Some(MessageElement::Static(
            2,
            crate::MessageDataType::UInt32,
            crate::MessageClass::Data,
        )),
        Arc::from([123u64]),
    )
    .unwrap();
    let mut bytes = pack_packet(&pkt).to_vec();
    assert_eq!(scheduling_type(&bytes), Some(DataType::ReliableAck));
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    assert_eq!(scheduling_type(&bytes), Some(DataType::ReliableAck));
    assert!(peek_routing_envelope(&bytes).is_err());
    assert!(unpack_packet(&bytes).is_err());
    assert_eq!(scheduling_type(&[0, 0x80]), None);
    let mut overlong = [0xffu8; 1024];
    overlong[0] = 0x1f;
    assert_eq!(scheduling_type(&overlong), None);
    assert_eq!(
        scheduling_type(&[0x60, 1]),
        None,
        "side-transport kinds have no type"
    );
    assert_eq!(scheduling_type(&[]), None);
    let unknown_prefix = [0, 0xff, 0xff, 0xff, 0xff, 0x0f];
    assert_eq!(scheduling_type(&unknown_prefix), Some(DataType(u32::MAX)));
    assert!(peek_routing_envelope(&unknown_prefix).is_err());
    assert!(unpack_packet(&unknown_prefix).is_err());
}

#[test]
fn receipt_contract_omits_redundant_builtin_endpoints() {
    for ty in [
        DataType::ReliableAck,
        DataType::ReliablePartialAck,
        DataType::ReliablePacketRequest,
    ] {
        let shape = Some(MessageElement::Static(
            2,
            crate::MessageDataType::UInt32,
            crate::MessageClass::Data,
        ));
        let targets: Arc<[u64]> = Arc::from([0xa7fcbb129e92435f, 0x41426f62de53eb28]);
        let payload: Arc<[u8]> = Arc::from(0x9c2a63d6d7d44100u64.to_le_bytes());
        let make = |eps: &[DataEndpoint]| {
            Packet::new_with_wire_contract(
                ty,
                eps,
                "E2EACK:GS",
                1791737696510,
                1234,
                payload.clone(),
                shape,
                targets.clone(),
            )
            .unwrap()
        };
        let packet = make(message_meta(ty).endpoints_ref());
        let packed = pack_packet(&packet);
        assert_eq!(packed[0] & FLAG_ENDPOINTS_MASK, 0);
        assert_ne!(packed[0] & FLAG_WIRE_CONTRACT, 0);
        let routing = peek_routing_envelope(&packed).unwrap();
        assert_eq!(routing.endpoints().collect::<Vec<_>>(), packet.endpoints());
        assert_eq!(
            routing.target_senders().collect::<Vec<_>>(),
            targets.as_ref()
        );
        let decoded = unpack_packet(&packed).unwrap();
        assert_eq!(decoded.packet_id(), packet.packet_id());
        assert_eq!(decoded.payload(), packet.payload());
        assert_eq!(decoded.wire_target_senders(), targets.as_ref());
        // An explicit endpoint is one ID with no count.
        let explicit = pack_packet(&make(&[DataEndpoint::Discovery]));
        assert_eq!(explicit[0] & FLAG_ENDPOINTS_MASK, ENDPOINTS_ONE);
        assert_eq!(
            explicit.len(),
            packed.len() + uleb128_size(u64::from(DataEndpoint::Discovery.0))
        );
        assert_eq!(
            unpack_packet(&explicit).unwrap().endpoints(),
            &[DataEndpoint::Discovery]
        );
    }
}

#[test]
fn borrowed_routing_header_preserves_targets_and_validates_truncated_contracts() {
    let targets: Arc<[u64]> = Arc::from([1, u64::MAX, 42]);
    let packet = Packet::new_with_wire_contract(
        DataType::DiscoverySchema,
        &[DataEndpoint::Discovery],
        "PEER",
        1234,
        7,
        Arc::from([1u8, 2, 3]),
        Some(MessageElement::Dynamic(
            crate::MessageDataType::Binary,
            crate::MessageClass::Data,
        )),
        targets.clone(),
    )
    .unwrap();
    let packed = pack_packet(&packet);
    let routing = peek_routing_envelope(&packed).unwrap();
    let full = unpack_packet(&packed).unwrap();
    assert_eq!(routing.ty, full.data_type());
    assert_eq!(routing.endpoints().collect::<Vec<_>>(), full.endpoints());
    assert_eq!(
        routing.target_senders().collect::<Vec<_>>(),
        targets.as_ref()
    );
    assert_eq!(routing.timestamp_ms, full.timestamp());
    // Cut through the header, recomputing CRC so truncation validation runs.
    let data = verify_crc32(&packed).unwrap();
    let header_end = parse_frame_header(data).unwrap().static_end;
    for end in 0..header_end {
        let mut truncated = data[..end].to_vec();
        append_crc32(&mut truncated);
        assert!(
            peek_routing_envelope(&truncated).is_err(),
            "accepted cut at {end}"
        );
    }
}

#[test]
fn large_packet_with_long_prefix_does_not_grow_packing_buffer() {
    let payload: Vec<u8> = (0..3500)
        .map(|i| ((i * 73 + i / 251) % 256) as u8)
        .collect();
    let packet = Packet::new(
        DataType::DiscoverySchema,
        &[DataEndpoint::Discovery],
        "LONG_PREFIX_SENDER",
        u64::MAX,
        payload.into(),
    )
    .unwrap()
    .with_nonce(u16::MAX);
    assert!(header_size_bytes(&packet) > 16);
    let packed = pack_packet(&packet);
    let unpacked = unpack_packet(&packed).unwrap();
    assert_eq!(unpacked.payload(), packet.payload());
    assert_eq!(unpacked.timestamp(), u64::MAX);
    assert_eq!(unpacked.nonce(), u16::MAX);
}

#[test]
#[cfg(feature = "std")]
fn endpoint_encodings_round_trip_and_reject_noncanonical_lists() {
    crate::tests::ensure_common_test_schema();
    let two = [DataEndpoint::named("SD_CARD"), DataEndpoint::named("RADIO")];
    for eps in [&two[..1], &two[..]] {
        let pkt =
            Packet::from_f32_slice(DataType::named("GPS_DATA"), &[1.0, 2.0, 3.0], eps, 5).unwrap();
        let bytes = pack_packet(&pkt);
        assert_eq!(
            bytes[0] & FLAG_ENDPOINTS_MASK,
            if eps.len() == 1 {
                ENDPOINTS_ONE
            } else {
                ENDPOINTS_LIST
            }
        );
        assert_eq!(bytes.len(), packet_wire_size(&pkt));
        let back = unpack_packet(&bytes).unwrap();
        assert_eq!(back.packet_id(), pkt.packet_id());
        assert_eq!(packet_id_from_wire(&bytes).unwrap(), pkt.packet_id());
    }
    // A counted list of one ID is not canonical (0x20 encodes it).
    let pkt = Packet::from_f32_slice(DataType::named("GPS_DATA"), &[1.0, 2.0, 3.0], &two[..1], 5)
        .unwrap();
    let bytes = pack_packet(&pkt);
    let data = &bytes[..bytes.len() - 4];
    let header = parse_frame_header(data).unwrap();
    let id_at = header.static_end - header.endpoint_list.unwrap().len();
    let mut listed = alloc::vec![(data[0] & !FLAG_ENDPOINTS_MASK) | ENDPOINTS_LIST];
    listed.extend_from_slice(&data[1..id_at]);
    listed.push(1);
    listed.extend_from_slice(&data[id_at..]);
    append_crc32(&mut listed);
    assert!(unpack_packet(&listed).is_err());
    // Both endpoint bits set is a side-transport marker, never a frame.
    let mut marker = data.to_vec();
    marker[0] |= FLAG_ENDPOINTS_MASK;
    append_crc32(&mut marker);
    assert!(unpack_packet(&marker).is_err());
    assert!(peek_envelope(&marker).is_err());
}
