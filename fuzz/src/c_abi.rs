//! The C ABI entry points that take caller buffers of network bytes.

use core::ffi::{c_char, c_void};

#[repr(C)]
#[derive(Clone, Copy)]
struct PacketView {
    ty: u32,
    data_size: usize,
    sender: *const c_char,
    sender_len: usize,
    endpoints: *const u32,
    num_endpoints: usize,
    timestamp: u64,
    payload: *const u8,
    payload_len: usize,
    time_epoch: u16,
}

#[repr(C)]
struct Opaque {
    _p: [u8; 0],
}

type Transmit = Option<extern "C" fn(*const u8, usize, *mut c_void) -> i32>;

unsafe extern "C" {
    fn seds_pkt_unpack_owned(bytes: *const u8, len: usize) -> *mut Opaque;
    fn seds_owned_pkt_free(p: *mut Opaque);
    fn seds_owned_pkt_view(p: *const Opaque, out: *mut PacketView) -> i32;
    fn seds_pkt_unpack_header_owned(bytes: *const u8, len: usize) -> *mut Opaque;
    fn seds_owned_header_free(h: *mut Opaque);
    fn seds_owned_header_view(h: *const Opaque, out: *mut PacketView) -> i32;
    fn seds_pkt_validate_packed(bytes: *const u8, len: usize) -> i32;
    fn seds_pkt_to_string_len(pkt: *const PacketView) -> i32;
    fn seds_pkt_to_string(pkt: *const PacketView, buf: *mut c_char, len: usize) -> i32;
    fn seds_pkt_header_string(pkt: *const PacketView, buf: *mut c_char, len: usize) -> i32;
    fn seds_compact_bundle_unpack(
        b: *const u8,
        len: usize,
        each: Transmit,
        user: *mut c_void,
    ) -> i32;
    fn seds_compact_bundle_frame_ok(frame: *const u8, len: usize) -> i32;
    fn seds_frame_priority(frame: *const u8, len: usize) -> i32;
    fn seds_fec_is_repair(bytes: *const u8, len: usize) -> i32;
    fn seds_fec_decoder_new(window: u8) -> *mut Opaque;
    fn seds_fec_decoder_free(dec: *mut Opaque);
    fn seds_fec_decoder_accept_source(dec: *mut Opaque, frame: *const u8, len: usize) -> i32;
    fn seds_fec_decoder_accept_repair(
        dec: *mut Opaque,
        bytes: *const u8,
        len: usize,
        out: Transmit,
        user: *mut c_void,
    ) -> i32;
}

extern "C" fn each_frame(bytes: *const u8, len: usize, _user: *mut c_void) -> i32 {
    // SAFETY: the library hands out a valid frame for the call.
    let frame = unsafe { core::slice::from_raw_parts(bytes, len) };
    let _ = sedsnet::wire_format::unpack_packet(frame);
    0
}

/// Render a view the library handed out through the string functions.
///
/// # Safety
/// `view` must have been filled by the library and its owner still alive.
unsafe fn render(view: &PacketView) {
    let mut buf = [0 as c_char; 512];
    unsafe {
        let _ = seds_pkt_to_string_len(view);
        let _ = seds_pkt_to_string(view, buf.as_mut_ptr(), buf.len());
        let _ = seds_pkt_header_string(view, buf.as_mut_ptr(), buf.len());
        let _ = seds_pkt_header_string(view, buf.as_mut_ptr(), 3);
    }
}

pub fn c_abi(data: &[u8]) {
    super::setup();
    let (p, n) = (data.as_ptr(), data.len());
    // SAFETY: every pointer is `data` with its length, a handle the library
    // returned and frees below, or a view of such a handle.
    unsafe {
        let _ = seds_pkt_validate_packed(p, n);
        let pkt = seds_pkt_unpack_owned(p, n);
        if !pkt.is_null() {
            let mut view: PacketView = core::mem::zeroed();
            if seds_owned_pkt_view(pkt, &mut view) == 0 {
                render(&view);
            }
            seds_owned_pkt_free(pkt);
        }
        let hdr = seds_pkt_unpack_header_owned(p, n);
        if !hdr.is_null() {
            let mut view: PacketView = core::mem::zeroed();
            if seds_owned_header_view(hdr, &mut view) == 0 {
                render(&view);
            }
            seds_owned_header_free(hdr);
        }
        let _ = seds_compact_bundle_frame_ok(p, n);
        let _ = seds_frame_priority(p, n);
        let _ = seds_compact_bundle_unpack(p, n, Some(each_frame), core::ptr::null_mut());
        let _ = seds_fec_is_repair(p, n);
        let dec = seds_fec_decoder_new(data.first().copied().unwrap_or(8));
        if !dec.is_null() {
            for part in data.split(|b| *b == 0xA5) {
                if seds_fec_is_repair(part.as_ptr(), part.len()) == 1 {
                    let _ = seds_fec_decoder_accept_repair(
                        dec,
                        part.as_ptr(),
                        part.len(),
                        Some(each_frame),
                        core::ptr::null_mut(),
                    );
                } else {
                    let _ = seds_fec_decoder_accept_source(dec, part.as_ptr(), part.len());
                }
            }
            seds_fec_decoder_free(dec);
        }
    }
}
