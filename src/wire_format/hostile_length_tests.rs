use super::*;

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
