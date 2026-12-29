//! End-to-end payload encryption policy and sealing.

use super::*;

#[test]
fn required_e2e_type_rejects_tx_without_crypto_support() {
    let _crypto_guard = crypto_test_guard();
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = DataType(3_901);
    let _ = remove_data_type(ty);
    register_data_type_id_with_description_and_e2e_encryption(
        ty,
        "E2E_REQUIRED_TEST",
        "",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        10,
        E2eEncryptionPolicy::RequireOn,
    )
    .unwrap();

    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    assert_eq!(router.log(ty, &[7_u8]), Err(TelemetryError::BadArg));

    let _ = remove_data_type(ty);
}

#[test]
fn forced_e2e_router_rejects_plain_user_data_without_crypto_support() {
    let _crypto_guard = crypto_test_guard();
    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    let router = Router::new_with_clock(
        RouterConfig::default().with_e2e_encryption(RouterE2eEncryptionMode::ForceAll),
        zero_clock(),
    );
    assert_eq!(
        router.log(ty, &[1.0_f32, 2.0, 3.0]),
        Err(TelemetryError::BadArg)
    );
}

unsafe extern "C" fn test_crypto_seal(
    key_id: u32,
    _nonce: *const u8,
    _nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    ciphertext_out: *mut u8,
    ciphertext_cap: usize,
    ciphertext_len_out: *mut usize,
    tag_out: *mut u8,
    tag_cap: usize,
    tag_len_out: *mut usize,
    _user: *mut core::ffi::c_void,
) -> i32 {
    if ciphertext_cap < plaintext_len || tag_cap < 4 {
        return -1;
    }
    let plain = unsafe { core::slice::from_raw_parts(plaintext, plaintext_len) };
    let out = unsafe { core::slice::from_raw_parts_mut(ciphertext_out, ciphertext_cap) };
    for (idx, byte) in plain.iter().copied().enumerate() {
        out[idx] = byte ^ key_id as u8 ^ 0xA5;
    }
    let aad = unsafe { core::slice::from_raw_parts(aad, aad_len) };
    let mut tag = [0u8; 4];
    for (idx, byte) in aad.iter().copied().enumerate() {
        tag[idx % 4] ^= byte;
    }
    for idx in 0..plaintext_len {
        tag[idx % 4] ^= out[idx];
    }
    tag[0] ^= key_id as u8;
    let tag_out = unsafe { core::slice::from_raw_parts_mut(tag_out, tag_cap) };
    tag_out[..4].copy_from_slice(&tag);
    unsafe {
        *ciphertext_len_out = plaintext_len;
        *tag_len_out = 4;
    }
    0
}

unsafe extern "C" fn test_crypto_open(
    key_id: u32,
    _nonce: *const u8,
    _nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    tag: *const u8,
    tag_len: usize,
    plaintext_out: *mut u8,
    plaintext_cap: usize,
    plaintext_len_out: *mut usize,
    _user: *mut core::ffi::c_void,
) -> i32 {
    if plaintext_cap < ciphertext_len || tag_len != 4 {
        return -1;
    }
    let aad = unsafe { core::slice::from_raw_parts(aad, aad_len) };
    let mut expected = [0u8; 4];
    for (idx, byte) in aad.iter().copied().enumerate() {
        expected[idx % 4] ^= byte;
    }
    let cipher = unsafe { core::slice::from_raw_parts(ciphertext, ciphertext_len) };
    for (idx, byte) in cipher.iter().copied().enumerate() {
        expected[idx % 4] ^= byte;
    }
    expected[0] ^= key_id as u8;
    let tag = unsafe { core::slice::from_raw_parts(tag, tag_len) };
    if tag != expected {
        return -1;
    }
    let out = unsafe { core::slice::from_raw_parts_mut(plaintext_out, plaintext_cap) };
    for (idx, byte) in cipher.iter().copied().enumerate() {
        out[idx] = byte ^ key_id as u8 ^ 0xA5;
    }
    unsafe {
        *plaintext_len_out = ciphertext_len;
    }
    0
}

fn refresh_crc32(bytes: &mut [u8]) {
    let data_len = bytes.len() - 4;
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&bytes[..data_len]);
    let crc = hasher.finalize();
    bytes[data_len..].copy_from_slice(&crc.to_le_bytes());
}

fn register_test_encryption() {
    crate::crypto::register_c_cryptography_provider(crate::crypto::CCryptographyProvider {
        seal: Some(test_crypto_seal),
        open: Some(test_crypto_open),
        user: core::ptr::null_mut(),
    });
}

#[test]
fn preferred_e2e_type_seals_packed_side_payload_and_roundtrips() {
    let _crypto_guard = crypto_test_guard();
    crate::tests::ensure_common_test_schema();
    register_test_encryption();
    let ep = DataEndpoint::named("RADIO");
    let ty = DataType(3_902);
    let _ = remove_data_type(ty);
    register_data_type_id_with_description_and_e2e_encryption(
        ty,
        "E2E_PREFERRED_TEST",
        "",
        MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        10,
        E2eEncryptionPolicy::PreferOn,
    )
    .unwrap();

    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_for_side = captured.clone();
    let router = Router::new_with_clock(
        RouterConfig::default()
            .with_e2e_encryption(RouterE2eEncryptionMode::Preferred)
            .with_e2e_key_id(0x5A),
        zero_clock(),
    );
    router.add_side_packed("crypto-link", move |bytes| {
        *captured_for_side.lock().unwrap() = bytes.to_vec();
        Ok(())
    });

    let payload = [1_u8, 2, 3, 4, 5, 6];
    router.log(ty, &payload).unwrap();
    let wire = captured.lock().unwrap().clone();
    assert!(!wire.windows(payload.len()).any(|window| window == payload));
    let decoded = wire_format::unpack_packet(&wire).unwrap();
    assert_eq!(decoded.data_type(), ty);
    assert_eq!(decoded.payload(), payload);

    let _ = remove_data_type(ty);
    crate::crypto::clear_c_cryptography_provider();
}

#[test]
fn software_crypto_fallback_seals_payload_when_no_shim_is_registered() {
    let _crypto_guard = crypto_test_guard();
    crate::tests::ensure_common_test_schema();
    crate::crypto::register_software_key(0x91, b"0123456789abcdef0123456789abcdef").unwrap();
    let ep = DataEndpoint::named("RADIO");
    let ty = DataType(3_905);
    let _ = remove_data_type(ty);
    register_data_type_id_with_description_and_e2e_encryption(
        ty,
        "E2E_SOFTWARE_FALLBACK_TEST",
        "",
        MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        10,
        E2eEncryptionPolicy::PreferOn,
    )
    .unwrap();

    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_for_side = captured.clone();
    let router = Router::new_with_clock(
        RouterConfig::default()
            .with_e2e_encryption(RouterE2eEncryptionMode::Preferred)
            .with_e2e_key_id(0x91),
        zero_clock(),
    );
    router.add_side_packed("software-crypto-link", move |bytes| {
        *captured_for_side.lock().unwrap() = bytes.to_vec();
        Ok(())
    });

    let payload = [3_u8, 1, 4, 1, 5, 9, 2, 6];
    router.log(ty, &payload).unwrap();
    let wire = captured.lock().unwrap().clone();
    assert!(!wire.windows(payload.len()).any(|window| window == payload));
    let decoded = wire_format::unpack_packet(&wire).unwrap();
    assert_eq!(decoded.data_type(), ty);
    assert_eq!(decoded.payload(), payload);

    let mut tampered = wire;
    let data_len = tampered.len() - 4;
    tampered[data_len - 1] ^= 0x20;
    refresh_crc32(&mut tampered);
    assert!(wire_format::unpack_packet(&tampered).is_err());

    let _ = remove_data_type(ty);
}

#[test]
fn encrypted_payload_rejects_authenticated_header_tamper() {
    let _crypto_guard = crypto_test_guard();
    crate::tests::ensure_common_test_schema();
    register_test_encryption();
    let ep = DataEndpoint::named("RADIO");
    let ty = DataType(3_903);
    let _ = remove_data_type(ty);
    register_data_type_id_with_description_and_e2e_encryption(
        ty,
        "E2E_TAMPER_TEST",
        "",
        MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        10,
        E2eEncryptionPolicy::RequireOn,
    )
    .unwrap();

    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_for_side = captured.clone();
    let router = Router::new_with_clock(
        RouterConfig::default()
            .with_e2e_encryption(RouterE2eEncryptionMode::RequiredOnly)
            .with_e2e_key_id(0x33),
        zero_clock(),
    );
    router.add_side_packed("crypto-link", move |bytes| {
        *captured_for_side.lock().unwrap() = bytes.to_vec();
        Ok(())
    });

    router.log(ty, &[9_u8, 8, 7, 6]).unwrap();
    let mut wire = captured.lock().unwrap().clone();
    wire[1] ^= 0x01;
    refresh_crc32(&mut wire);
    assert!(wire_format::unpack_packet(&wire).is_err());

    let _ = remove_data_type(ty);
    crate::crypto::clear_c_cryptography_provider();
}

#[test]
fn preferred_e2e_fanout_reaches_three_boards_with_same_endpoint_and_rejects_mods() {
    let _crypto_guard = crypto_test_guard();
    crate::tests::ensure_common_test_schema();
    register_test_encryption();
    let ep = DataEndpoint::named("RADIO");
    let ty = DataType(3_904);
    let _ = remove_data_type(ty);
    register_data_type_id_with_description_and_e2e_encryption(
        ty,
        "E2E_THREE_BOARD_RADIO_TEST",
        "",
        MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        10,
        E2eEncryptionPolicy::PreferOn,
    )
    .unwrap();

    let seen_a = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_b = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_c = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));

    let mk_board = |name: &'static str, seen: Arc<Mutex<Vec<Vec<u8>>>>| {
        Router::new_with_clock(
            RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, move |pkt| {
                seen.lock().unwrap().push(pkt.payload().to_vec());
                Ok(())
            })])
            .with_sender(name)
            .with_e2e_key_id(0x44),
            zero_clock(),
        )
    };

    let board_a = Arc::new(mk_board("BOARD_A", seen_a.clone()));
    let board_b = Arc::new(mk_board("BOARD_B", seen_b.clone()));
    let board_c = Arc::new(mk_board("BOARD_C", seen_c.clone()));
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));

    let source = Router::new_with_clock(
        RouterConfig::default()
            .with_sender("SOURCE")
            .with_e2e_key_id(0x44),
        zero_clock(),
    );

    let a = board_a.clone();
    let b = board_b.clone();
    let c = board_c.clone();
    let captured_for_side = captured.clone();
    source.add_side_packed("shared-radio", move |bytes| {
        *captured_for_side.lock().unwrap() = bytes.to_vec();
        a.rx_packed(bytes)?;
        b.rx_packed(bytes)?;
        c.rx_packed(bytes)?;
        Ok(())
    });

    let payload = [42_u8, 9, 7, 1];
    source.log(ty, &payload).unwrap();
    assert_eq!(seen_a.lock().unwrap().as_slice(), &[payload.to_vec()]);
    assert_eq!(seen_b.lock().unwrap().as_slice(), &[payload.to_vec()]);
    assert_eq!(seen_c.lock().unwrap().as_slice(), &[payload.to_vec()]);

    let wire = captured.lock().unwrap().clone();
    assert!(!wire.windows(payload.len()).any(|window| window == payload));

    // A tampered copy keeps the delivered frame's origin: dropped as a copy,
    // never delivered.
    let mut header_tampered = wire.clone();
    header_tampered[1] ^= 0x01;
    refresh_crc32(&mut header_tampered);
    let _ = board_a.rx_packed(&header_tampered);
    assert_eq!(seen_a.lock().unwrap().len(), 1);
    // With a fresh origin it does not open either (the origin is
    // authenticated data too): it moves no window, and as a copy (by its
    // sealed section) of a frame that did not open it is dropped.
    let fresh = |frame: &[u8]| {
        let origin = crate::wire_format::peek_routing_frame_info(frame)
            .unwrap()
            .origin(frame)
            .unwrap();
        crate::wire_format::with_reliable_origin(
            frame,
            crate::wire_format::ReliableOrigin {
                epoch: origin.epoch,
                seq: origin.seq.wrapping_add(7),
            },
        )
        .unwrap()
        .unwrap()
    };
    let _ = board_a.rx_packed(&fresh(&header_tampered));
    assert_eq!(seen_a.lock().unwrap().len(), 1);

    let mut payload_tampered = wire;
    let data_len = payload_tampered.len() - 4;
    payload_tampered[data_len - 1] ^= 0x55;
    refresh_crc32(&mut payload_tampered);
    let _ = board_b.rx_packed(&payload_tampered);
    assert_eq!(seen_b.lock().unwrap().len(), 1);
    let _ = board_b.rx_packed(&fresh(&payload_tampered));
    assert_eq!(seen_b.lock().unwrap().len(), 1);

    let _ = remove_data_type(ty);
    crate::crypto::clear_c_cryptography_provider();
}

#[test]
fn relay_and_handlerless_router_forward_sealed_frames_without_the_key() {
    let _crypto_guard = crypto_test_guard();
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = DataType(3_907);
    let _ = remove_data_type(ty);
    register_data_type_id_with_description_and_e2e_encryption(
        ty,
        "E2E_RELAY_OPAQUE_TEST",
        "",
        MessageElement::Static(4, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        10,
        E2eEncryptionPolicy::RequireOn,
    )
    .unwrap();

    // Seal one frame, then drop every key: transit nodes hold none.
    crate::crypto::register_software_key(0x92, b"0123456789abcdef0123456789abcdef").unwrap();
    let sealed = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sealed_out = sealed.clone();
    let sender = Router::new_with_clock(
        RouterConfig::default()
            .with_e2e_encryption(RouterE2eEncryptionMode::RequiredOnly)
            .with_e2e_key_id(0x92),
        zero_clock(),
    );
    sender.add_side_packed("tx", move |bytes| {
        *sealed_out.lock().unwrap() = bytes.to_vec();
        Ok(())
    });
    sender.log(ty, &[1_u8, 2, 3, 4]).unwrap();
    let sealed = sealed.lock().unwrap().clone();
    assert!(wire_format::frame_is_sealed(&sealed));
    crate::crypto::clear_software_keys();

    let forwarded = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let relay = Relay::new(zero_clock());
    let ingress = relay.add_side_packed("in", |_bytes: &[u8]| -> TelemetryResult<()> { Ok(()) });
    let out = forwarded.clone();
    relay.add_side_packed("out", move |bytes: &[u8]| -> TelemetryResult<()> {
        out.lock().unwrap().push(bytes.to_vec());
        Ok(())
    });
    relay.rx_packed_from_side(ingress, &sealed).unwrap();
    relay.process_all_queues().unwrap();
    assert!(forwarded.lock().unwrap().contains(&sealed));

    // A router with no handler for the endpoint forwards it the same way.
    let transit_out = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let transit = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let transit_in = transit.add_side_packed("in", |_bytes| Ok(()));
    let out = transit_out.clone();
    transit.add_side_packed("out", move |bytes| {
        out.lock().unwrap().push(bytes.to_vec());
        Ok(())
    });
    transit.rx_packed_from_side(&sealed, transit_in).unwrap();
    transit.process_all_queues().unwrap();
    assert!(transit_out.lock().unwrap().contains(&sealed));

    // A consumer without the key still fails closed.
    let consumer = Router::new_with_clock(
        RouterConfig::new([EndpointHandler::new_packet_handler(ep, |_pkt| Ok(()))]),
        zero_clock(),
    );
    let side = consumer.add_side_packed("in", |_bytes| Ok(()));
    assert_eq!(
        consumer
            .rx_packed_from_side(&sealed, side)
            .and_then(|()| consumer.process_all_queues()),
        Err(TelemetryError::BadArg)
    );

    let _ = remove_data_type(ty);
}
