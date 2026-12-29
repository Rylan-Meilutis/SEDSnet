//! The standalone FEC decoder's `out` callback may feed the rebuilt frame
//! back into the same decoder (a C receive path records every frame whose
//! CRC checked). The decoder is no longer borrowed while `out` runs; this
//! re-entry was aliasing undefined behaviour (Miri reports it).

use super::*;
use crate::c_api::fec::*;

extern "C" fn record_into_decoder(bytes: *const u8, len: usize, user: *mut c_void) -> i32 {
    let dec = user.cast::<SedsFecDecoder>();
    assert_eq!(seds_fec_decoder_accept_source(dec, bytes, len), 0);
    0
}

extern "C" fn collect(bytes: *const u8, len: usize, user: *mut c_void) -> i32 {
    let out = unsafe { &mut *user.cast::<Vec<Vec<u8>>>() };
    out.push(unsafe { core::slice::from_raw_parts(bytes, len) }.to_vec());
    0
}

#[test]
fn c_abi_fec_decoder_out_callback_may_reenter_the_decoder() {
    let params = SedsFecParams {
        k: 4,
        r: 1,
        window: 8,
        adaptive: false,
        flush_ms: 0,
    };
    let enc = seds_fec_encoder_new(&params);
    let dec = seds_fec_decoder_new(8);
    assert!(!enc.is_null() && !dec.is_null());
    let frames: Vec<Vec<u8>> = (0..4u8)
        .map(|i| {
            let mut f = vec![0x01, i, i.wrapping_mul(3), 7, 9];
            let crc = crate::crc32::crc32(&f);
            f.extend_from_slice(&crc.to_le_bytes());
            f
        })
        .collect();
    for f in &frames {
        let _ = seds_fec_encoder_protect(enc, f.as_ptr(), f.len(), 0);
    }
    let mut repairs: Vec<Vec<u8>> = Vec::new();
    let _ = seds_fec_encoder_emit_repairs(
        enc,
        0,
        Some(collect),
        (&mut repairs as *mut Vec<Vec<u8>>).cast(),
    );
    assert!(!repairs.is_empty());
    // Frame 2 is lost; the repair rebuilds it and `out` records it.
    for (i, f) in frames.iter().enumerate() {
        if i != 2 {
            assert_eq!(seds_fec_decoder_accept_source(dec, f.as_ptr(), f.len()), 0);
        }
    }
    let mut rebuilt = 0;
    for r in &repairs {
        rebuilt += seds_fec_decoder_accept_repair(
            dec,
            r.as_ptr(),
            r.len(),
            Some(record_into_decoder),
            dec.cast(),
        );
    }
    assert_eq!(rebuilt, 1);
    seds_fec_decoder_free(dec);
    seds_fec_encoder_free(enc);
}
