//! Empty caller buffers may be NULL. `slice::from_raw_parts` needs a
//! non-NULL pointer even for length 0, so every entry point builds its
//! slices through `c_slice`, which these calls exercise (debug builds check
//! the precondition and abort).

use super::*;
use crate::c_api::crypto::seds_crypto_open;
use crate::c_api::packet::{
    seds_owned_header_free, seds_owned_header_view, seds_pkt_unpack_header_owned,
    seds_pkt_unpack_owned, seds_pkt_validate_packed,
};

#[test]
fn c_abi_empty_null_input_buffers_are_not_dereferenced() {
    let null = ptr::null::<u8>();
    assert!(seds_pkt_unpack_owned(null, 0).is_null());
    assert!(seds_pkt_unpack_header_owned(null, 0).is_null());
    assert_ne!(seds_pkt_validate_packed(null, 0), SedsResult::SedsOk as i32);
    let router = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
    assert!(!router.is_null());
    let _ = seds_router_receive_packed(router, null, 0);
    let _ = seds_router_rx_packed_packet_to_queue(router, null, 0);
    seds_router_free(router);
    let relay = seds_relay_new(None, ptr::null_mut());
    assert!(!relay.is_null());
    let _ = seds_relay_rx_packed_from_side(relay, 0, null, 0);
    seds_relay_free(relay);
    let mut out = [0u8; 8];
    let mut out_len = 0usize;
    let _ = seds_crypto_open(
        1,
        [1u8; 12].as_ptr(),
        12,
        null,
        0,
        null,
        0,
        [0u8; 16].as_ptr(),
        16,
        out.as_mut_ptr(),
        out.len(),
        &mut out_len,
    );
}

/// The header view the library hands out has no payload (NULL, 0); passing
/// it to the view functions is refused or rendered, never undefined.
#[test]
fn c_abi_header_view_without_payload_renders() {
    let ep = crate::message_meta(DataType::TimeSyncAnnounce).endpoints_ref()[0];
    let pkt = Packet::new(
        DataType::TimeSyncAnnounce,
        &[ep],
        "N0",
        5,
        crate::router::encode_slice_le(&[1u64, 2]),
    )
    .unwrap();
    let frame = crate::wire_format::pack_packet(&pkt);
    let hdr = seds_pkt_unpack_header_owned(frame.as_ptr(), frame.len());
    assert!(!hdr.is_null());
    let mut view: SedsPacketView = unsafe { core::mem::zeroed() };
    assert_eq!(seds_owned_header_view(hdr, &mut view), 0);
    assert!(view.payload.is_null());
    let _ = seds_pkt_to_string_len(&view);
    let mut buf = [0 as c_char; 256];
    let _ = seds_pkt_header_string(&view, buf.as_mut_ptr(), buf.len());
    let _ = seds_pkt_to_string(&view, buf.as_mut_ptr(), buf.len());
    seds_owned_header_free(hdr);
}

/// Router handles are shared between threads (and ISRs). Renaming one from
/// one thread while another uses it created a `&mut SedsRouter` over a
/// handle another thread held as `&`: aliasing undefined behaviour (Miri
/// reports it). The setters now borrow the handle shared, as every other
/// entry point does.
#[test]
fn c_abi_sender_rename_shares_the_handle_with_other_threads() {
    struct Handle(*mut SedsRouter);
    unsafe impl Send for Handle {}
    unsafe impl Sync for Handle {}
    let router = Handle(seds_router_new(None, ptr::null_mut(), ptr::null(), 0));
    assert!(!router.0.is_null());
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let r = &router;
            for _ in 0..3 {
                let mut address = 0u32;
                let _ = seds_router_current_address(r.0, &mut address);
            }
        });
        for name in ["NODE_X", "NODE_Y", "NODE_Z"] {
            assert_eq!(
                seds_router_set_sender_id(router.0, name.as_ptr().cast(), name.len()),
                0
            );
        }
        reader.join().unwrap();
    });
    seds_router_free(router.0);
    let relay = seds_relay_new(None, ptr::null_mut());
    assert_eq!(seds_relay_set_sender_id(relay, c"RELAY_X".as_ptr(), 7), 0);
    seds_relay_free(relay);
}
