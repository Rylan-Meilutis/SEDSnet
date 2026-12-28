//! `seds_pkt_pack_len` is an upper bound on what `seds_pkt_pack` writes, and
//! `seds_pkt_pack` fails (instead of returning a positive size) when a real
//! buffer is too small.
use super::*;
use crate::c_api::packet::{seds_pkt_pack, seds_pkt_pack_len};

fn schema() -> (u32, u32) {
    let ep = crate::config::register_endpoint("C_PACK_LEN_EP", false).unwrap();
    let ty = crate::config::register_data_type(
        "C_PACK_LEN",
        MessageElement::Static(4, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::None,
        0,
    )
    .unwrap();
    (ty.as_u32(), ep.as_u32())
}

fn view(ty: u32, eps: &[u32], sender: &[u8], payload: &[u8], ts: u64) -> SedsPacketView {
    SedsPacketView {
        ty,
        data_size: payload.len(),
        sender: sender.as_ptr() as *const c_char,
        sender_len: sender.len(),
        endpoints: eps.as_ptr(),
        num_endpoints: eps.len(),
        timestamp: ts,
        payload: payload.as_ptr(),
        payload_len: payload.len(),
        time_epoch: 0,
    }
}

#[test]
fn pack_len_bounds_pack_even_when_pack_adds_a_nonce() {
    let (ty, ep) = schema();
    let eps = [ep];
    let sender = b"PACK_LEN_SENDER";
    let payload = [1u8, 2, 3, 4];
    // A timestamp newer than any other packet of the test process: the size
    // query must not use up its freshness, and packing it again (same
    // millisecond) needs a nonce. Then an old stamp, which always needs one.
    for ts in [(1u64 << 62) + 7, (1u64 << 62) + 7, 1] {
        let v = view(ty, &eps, sender, &payload, ts);
        let need = seds_pkt_pack_len(&v);
        assert!(need > 0, "pack_len {need}");
        let mut buf = vec![0u8; need as usize];
        let got = seds_pkt_pack(&v, buf.as_mut_ptr(), buf.len());
        assert!(
            got > 0 && got <= need,
            "pack {got} with a pack_len ({need}) buffer"
        );
        assert!(
            got >= need - 2,
            "pack_len over-reports by more than a nonce"
        );
        let pkt = crate::wire_format::unpack_packet(&buf[..got as usize]).unwrap();
        assert_eq!(pkt.payload(), &payload[..]);
        assert_eq!(pkt.timestamp(), ts);
    }
}

#[test]
fn pack_into_a_short_buffer_is_an_error_and_null_is_a_size_query() {
    let (ty, ep) = schema();
    let eps = [ep];
    let payload = [9u8, 8, 7, 6];
    let v = view(ty, &eps, b"PACK_SHORT", &payload, 5);
    let need = seds_pkt_pack(&v, ptr::null_mut(), 0);
    assert!(need > 0);
    let mut buf = vec![0xAAu8; need as usize - 1];
    let rc = seds_pkt_pack(&v, buf.as_mut_ptr(), buf.len());
    assert_eq!(
        rc,
        status_from_err(TelemetryError::SizeMismatch {
            expected: 0,
            got: 0
        })
    );
    assert_eq!(rc, -4, "SEDS_SIZE_MISMATCH");
    assert!(buf.iter().all(|&b| b == 0xAA), "short buffer was written");
}
