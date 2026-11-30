use super::*;
use crate::packet::Packet;

fn frame(ts: u64, nonce: u16, payload: &[u8]) -> Arc<[u8]> {
    let ep = crate::message_meta(DataType::TimeSyncAnnounce).endpoints_ref()[0];
    let pkt = Packet::new(
        DataType::TimeSyncAnnounce,
        &[ep],
        "CODEC",
        ts,
        Arc::from(payload),
    )
    .unwrap()
    .with_nonce(nonce)
    .with_time_epoch(2);
    wire_format::pack_packet(&pkt)
}

fn compact(raw: &[u8], id: u32, generation: u8, base: u64) -> Vec<u8> {
    let parts = extract_side_header_template_view(raw).unwrap();
    let head = compact_frame_head(&parts, id, generation, base);
    frame_with_crc_from_parts(&[head.as_slice(), parts.payload]).to_vec()
}

fn rebuild(template: &SideHeaderTemplate, bytes: &[u8], base: u64) -> TelemetryResult<Vec<u8>> {
    check_frame_crc(bytes)?;
    let (_, _, off) = template_id_and_gen(bytes)?;
    Ok(reconstruct_side_compact_frame(template, bytes, off, base)?.to_vec())
}

#[test]
fn full_frames_round_trip_and_every_byte_is_checked() {
    let raw = frame(1_795_000_000_000, 300, &[7; 16]);
    let full = encode_full_frame(&raw, 3, 5, -40).to_vec();
    assert_eq!(
        full.len(),
        raw.len() + 3,
        "kind, one-byte id/generation, one-byte base delta"
    );
    // Any hop can check the frame alone.
    check_frame_crc(&full).unwrap();
    let (id, generation, delta, back) = decode_full_frame(&full).unwrap();
    assert_eq!(
        (id, generation, delta, back.as_ref()),
        (3, 5, -40, raw.as_ref())
    );
    for at in 0..full.len() {
        for bit in 0..8 {
            let mut bad = full.clone();
            bad[at] ^= 1 << bit;
            assert!(
                decode_full_frame(&bad).is_err(),
                "corruption at {at}.{bit} accepted"
            );
        }
    }
}

#[test]
fn compact_frames_rebuild_exactly_and_damage_is_detected() {
    let base = 1_795_000_000_000;
    let first = frame(base, 300, &[7; 16]);
    let template = extract_side_header_template(&first).unwrap().template;
    for (ts, nonce, payload) in [
        (base + 100, 301, [8u8; 16]),
        (base - 5, 302, [9; 16]),
        (base, 1, [0; 16]),
    ] {
        let raw = frame(ts, nonce, &payload);
        let bytes = compact(&raw, 1, 6, base);
        assert!(bytes.len() <= 1 + 1 + 3 + 3 + 16 + 4);
        assert_eq!(side_frame_kind(&bytes), Some(SIDE_TRANSPORT_KIND_COMPACT));
        assert_eq!(template_id_and_gen(&bytes).unwrap(), (1, 6, 2));
        assert_eq!(rebuild(&template, &bytes, base).unwrap(), raw.to_vec());
        for at in 0..bytes.len() {
            for bit in 0..8 {
                let mut bad = bytes.clone();
                bad[at] ^= 1 << bit;
                assert!(
                    check_frame_crc(&bad).is_err(),
                    "corruption at {at}.{bit} accepted"
                );
            }
        }
    }
    // Ids above 15 or generations wrap within the field.
    let raw = frame(base, 7, &[1; 16]);
    let bytes = compact(&raw, 300, 7, base);
    assert_eq!(template_id_and_gen(&bytes).unwrap().0, 300);
    assert_eq!(template_id_and_gen(&bytes).unwrap().1, 7);
    assert_eq!(unpack_template_base(pack_template_base(base, 5)), (base, 5));
}
