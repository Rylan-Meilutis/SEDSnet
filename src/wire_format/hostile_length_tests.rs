use super::*;

fn uleb(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        out.push(if v == 0 { byte } else { byte | 0x80 });
        if v == 0 {
            break;
        }
    }
}

/// A compressed payload's logical size is a wire field. A size no zstd input
/// of that length can decode to is refused before the output is allocated
/// (it used to be allocated first: a 20-byte frame could ask for gigabytes,
/// and a size above `isize::MAX` panicked).
#[test]
fn compressed_logical_size_is_bounded_by_the_input() {
    let input = [0x28u8, 0xB5, 0x2F, 0xFD, 0, 0, 1, 0, 0];
    for huge in [usize::MAX, usize::MAX / 2 + 1, 1usize << 40] {
        assert!(payload_compression::decompress(&input, huge).is_err());
    }
    // A real payload still decodes.
    let payload = [7u8; 4096];
    let (compressed, bytes) = payload_compression::compress_if_beneficial(&payload);
    assert!(compressed);
    assert_eq!(
        payload_compression::decompress(&bytes, payload.len()).unwrap(),
        payload
    );
}

/// A sealed payload's plaintext length is a wire field too: it cannot exceed
/// the ciphertext, and nothing is allocated for a length that does.
#[cfg(feature = "cryptography")]
#[test]
fn sealed_plaintext_length_is_bounded_by_the_ciphertext() {
    const SOURCE: u32 = 0x0102_0304;
    let mut frame = Vec::new();
    uleb(0, &mut frame); // key id
    uleb(u64::MAX / 2 + 2, &mut frame); // plaintext length
    uleb(E2E_NONCE_LEN as u64, &mut frame); // nonce length
    frame.extend_from_slice(&SOURCE.to_le_bytes()); // sealer: the source
    frame.extend_from_slice(&[0xAA; E2E_NONCE_LEN - 4]);
    uleb(1, &mut frame); // tag length
    frame.push(0xBB);
    frame.extend_from_slice(&[1, 2, 3]); // ciphertext
    let mut r = ByteReader::new(&frame);
    assert!(matches!(
        read_encrypted_payload(&mut r, &[], 0..0, usize::MAX, SOURCE),
        Err(TelemetryError::Unpack("bad e2e payload length"))
    ));
}

/// An inline static shape whose count times the element size overflows is
/// a size mismatch, not an overflow (a panic in checked builds, a wrapped
/// size that accepted a short payload otherwise).
#[test]
fn inline_static_shape_count_overflow_is_refused() {
    let ep = message_meta(DataType::TimeSyncAnnounce).endpoints_ref()[0];
    for (count, dt) in [
        (usize::MAX / 8 + 2, crate::MessageDataType::Float64),
        (usize::MAX, crate::MessageDataType::UInt16),
        (usize::MAX / 16 + 1, crate::MessageDataType::UInt128),
    ] {
        let shape = MessageElement::Static(count, dt, crate::MessageClass::Data);
        assert!(
            Packet::validate_payload_against_element(shape, &[0u8; 16]).is_err(),
            "{count} x {dt:?}"
        );
        assert!(
            Packet::new_with_wire_contract(
                DataType::TimeSyncAnnounce,
                &[ep],
                "N0",
                1,
                1,
                Arc::from([0u8; 16]),
                Some(shape),
                Arc::from([]),
            )
            .is_err()
        );
    }
}
