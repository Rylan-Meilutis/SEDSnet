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
#[test]
fn sealed_plaintext_length_is_bounded_by_the_ciphertext() {
    let mut frame = Vec::new();
    uleb(0, &mut frame); // key id
    uleb(u64::MAX / 2 + 2, &mut frame); // plaintext length
    uleb(1, &mut frame); // nonce length
    frame.push(0xAA);
    uleb(1, &mut frame); // tag length
    frame.push(0xBB);
    frame.extend_from_slice(&[1, 2, 3]); // ciphertext
    let mut r = ByteReader::new(&frame);
    assert!(read_encrypted_payload(&mut r, &[], usize::MAX).is_err());
}
