//! Packet FEC: side parameters and counters, and the standalone codec for
//! application writers (radio bundle writers). Builds with only
//! `fec-decode-xor` have the counters, the decoder and the helpers
//! (`SEDS_ENABLE_FEC_DECODE`); sending needs `fec` (`SEDS_ENABLE_FEC`).

use super::*;
#[cfg(feature = "fec")]
use crate::fec::FecEncoder;
use crate::fec::{FecDecoder, FecParams, FecStats};

/// C mirror of [`FecParams`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SedsFecParams {
    pub k: u8,
    pub r: u8,
    pub window: u8,
    pub adaptive: bool,
    pub flush_ms: u32,
}

impl From<SedsFecParams> for FecParams {
    fn from(p: SedsFecParams) -> Self {
        FecParams {
            k: p.k,
            r: p.r,
            flush_ms: p.flush_ms,
            window: p.window,
            adaptive: p.adaptive,
        }
    }
}

impl From<FecParams> for SedsFecParams {
    fn from(p: FecParams) -> Self {
        SedsFecParams {
            k: p.k,
            r: p.r,
            window: p.window,
            adaptive: p.adaptive,
            flush_ms: p.flush_ms,
        }
    }
}

/// C mirror of [`FecStats`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SedsFecStats {
    pub protected_frames: u32,
    pub repair_frames_sent: u32,
    pub repair_bytes_sent: u32,
    pub repair_frames_received: u32,
    pub recovered_frames: u32,
    pub unrecoverable_blocks: u32,
    pub loss_permille: u16,
    pub active_repairs: u8,
}

impl From<FecStats> for SedsFecStats {
    fn from(s: FecStats) -> Self {
        SedsFecStats {
            protected_frames: s.protected_frames,
            repair_frames_sent: s.repair_frames_sent,
            repair_bytes_sent: s.repair_bytes_sent,
            repair_frames_received: s.repair_frames_received,
            recovered_frames: s.recovered_frames,
            unrecoverable_blocks: s.unrecoverable_blocks,
            loss_permille: s.loss_permille,
            active_repairs: s.active_repairs,
        }
    }
}

/// Opaque standalone encoder.
#[cfg(feature = "fec")]
pub struct SedsFecEncoder {
    inner: FecEncoder,
}

/// Opaque standalone decoder.
pub struct SedsFecDecoder {
    inner: FecDecoder,
}

fn emitter(emit: CTransmit, user: *mut c_void) -> impl FnMut(&[u8]) -> TelemetryResult<()> {
    let user_addr = user as usize;
    move |bytes: &[u8]| match emit {
        Some(f) => side_callback_result(
            f(bytes.as_ptr(), bytes.len(), user_addr as *mut c_void),
            "fec repair refused",
        ),
        None => Err(TelemetryError::BadArg),
    }
}

fn bytes_arg<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() || len == 0 {
        None
    } else {
        Some(unsafe { c_slice(ptr, len) })
    }
}

fn write_stats(out: *mut SedsFecStats, stats: TelemetryResult<FecStats>) -> i32 {
    if out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    match stats {
        Ok(stats) => {
            unsafe { *out = stats.into() };
            status_from_result_code(SedsResult::SedsOk)
        }
        Err(e) => status_from_err(e),
    }
}

fn loss_hint(loss_permille: i32) -> Option<u16> {
    (loss_permille >= 0).then(|| loss_permille.min(1000) as u16)
}

/// Largest number of repairs per block this build sends and solves (1 with
/// the `fec-xor` feature, 4 otherwise).
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_max_repairs() -> i32 {
    i32::from(crate::fec::FEC_MAX_R)
}

/// 1 when `bytes` is a repair frame or piece (0x68 / 0x69), else 0.
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_is_repair(bytes: *const u8, len: usize) -> i32 {
    i32::from(bytes_arg(bytes, len).is_some_and(crate::fec::is_repair))
}

/// The repairs an adaptive sender uses next (see `fec::adapt_repairs`);
/// `loss_permille < 0` means unknown.
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_adapt_repairs(base: u8, current: u8, loss_permille: i32) -> i32 {
    i32::from(crate::fec::adapt_repairs(
        base,
        current,
        loss_hint(loss_permille),
    ))
}

/// The `FecParams::AUTO` parameters of a link (`fec::FecParams::for_link`):
/// `max_frame_bytes` 0 = no frame limit; `compact_bundle` = a radio.
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_params_for_link(
    max_frame_bytes: usize,
    compact_bundle: bool,
    out: *mut SedsFecParams,
) -> i32 {
    if out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    unsafe { *out = FecParams::for_link(max_frame_bytes, compact_bundle).into() };
    status_from_result_code(SedsResult::SedsOk)
}

// ---------------------------------------------------------------- router

/// Turn sending repairs on (default) or off for every side of the router;
/// receiving is unaffected.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_fec_enabled(r: *mut SedsRouter, enabled: bool) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    unsafe { &(*r).inner }.set_fec_enabled(enabled);
    status_from_result_code(SedsResult::SedsOk)
}

/// 1 when the router sends repairs (see `seds_router_set_fec_enabled`), 0
/// when not, negative status.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_fec_enabled(r: *const SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    i32::from(unsafe { &(*r).inner }.fec_enabled())
}

/// Set the FEC repairs a router side sends (`params == NULL` turns them off;
/// `SEDS_FEC_PARAMS_AUTO` restores the default).
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_side_fec(
    r: *mut SedsRouter,
    side_id: u32,
    params: *const SedsFecParams,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let params = if params.is_null() {
        FecParams::OFF
    } else {
        unsafe { *params }.into()
    };
    ok_or_status(unsafe { &(*r).inner }.set_side_fec(side_id as usize, params))
}

/// The FEC repairs a router side sends.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_side_fec(
    r: *mut SedsRouter,
    side_id: u32,
    out: *mut SedsFecParams,
) -> i32 {
    if r.is_null() || out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    match unsafe { &(*r).inner }.side_fec(side_id as usize) {
        Ok(p) => {
            unsafe { *out = p.into() };
            status_from_result_code(SedsResult::SedsOk)
        }
        Err(e) => status_from_err(e),
    }
}

/// FEC counters of a router side.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_fec_side_stats(
    r: *mut SedsRouter,
    side_id: u32,
    out: *mut SedsFecStats,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    write_stats(out, unsafe { &(*r).inner }.fec_side_stats(side_id as usize))
}

/// Give an adaptive side a measured loss (per mille, 0..=1000); a negative
/// value clears it (the receiver's own estimate is used again).
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_side_fec_loss_hint(
    r: *mut SedsRouter,
    side_id: u32,
    loss_permille: i32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(
        unsafe { &(*r).inner }.set_side_fec_loss_hint(side_id as usize, loss_hint(loss_permille)),
    )
}

/// Protect a frame the application wrote to the side itself (a compact
/// bundle); repairs due now go to `emit` (send them right after `frame`).
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_fec_protect_frame(
    r: *mut SedsRouter,
    side_id: u32,
    frame: *const u8,
    len: usize,
    emit: CTransmit,
    user: *mut c_void,
) -> i32 {
    let Some(frame) = bytes_arg(frame, len) else {
        return status_from_err(TelemetryError::BadArg);
    };
    if r.is_null() || emit.is_none() {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(unsafe { &(*r).inner }.fec_protect_frame(
        side_id as usize,
        frame,
        emitter(emit, user),
    ))
}

/// Close the side's open block when past `flush_ms` (or always with `force`)
/// and hand its repairs to `emit` (call at the end of a radio turn).
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_fec_flush_side(
    r: *mut SedsRouter,
    side_id: u32,
    force: bool,
    emit: CTransmit,
    user: *mut c_void,
) -> i32 {
    if r.is_null() || emit.is_none() {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(unsafe { &(*r).inner }.fec_flush_side(
        side_id as usize,
        force,
        emitter(emit, user),
    ))
}

// ---------------------------------------------------------------- relay

/// Relay counterpart of `seds_router_set_fec_enabled`.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_fec_enabled(r: *mut SedsRelay, enabled: bool) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    unsafe { &(*r).inner }.set_fec_enabled(enabled);
    status_from_result_code(SedsResult::SedsOk)
}

/// Relay counterpart of `seds_router_fec_enabled`.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_fec_enabled(r: *const SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    i32::from(unsafe { &(*r).inner }.fec_enabled())
}

/// Relay counterpart of `seds_router_set_side_fec`.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_side_fec(
    r: *mut SedsRelay,
    side_id: u32,
    params: *const SedsFecParams,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let params = if params.is_null() {
        FecParams::OFF
    } else {
        unsafe { *params }.into()
    };
    ok_or_status(unsafe { &(*r).inner }.set_side_fec(side_id as usize, params))
}

/// Relay counterpart of `seds_router_side_fec`.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_side_fec(
    r: *mut SedsRelay,
    side_id: u32,
    out: *mut SedsFecParams,
) -> i32 {
    if r.is_null() || out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    match unsafe { &(*r).inner }.side_fec(side_id as usize) {
        Ok(p) => {
            unsafe { *out = p.into() };
            status_from_result_code(SedsResult::SedsOk)
        }
        Err(e) => status_from_err(e),
    }
}

/// Relay counterpart of `seds_router_fec_side_stats`.
#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_fec_side_stats(
    r: *mut SedsRelay,
    side_id: u32,
    out: *mut SedsFecStats,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    write_stats(out, unsafe { &(*r).inner }.fec_side_stats(side_id as usize))
}

/// Relay counterpart of `seds_router_set_side_fec_loss_hint`.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_side_fec_loss_hint(
    r: *mut SedsRelay,
    side_id: u32,
    loss_permille: i32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(
        unsafe { &(*r).inner }.set_side_fec_loss_hint(side_id as usize, loss_hint(loss_permille)),
    )
}

/// Relay counterpart of `seds_router_fec_protect_frame`.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_fec_protect_frame(
    r: *mut SedsRelay,
    side_id: u32,
    frame: *const u8,
    len: usize,
    emit: CTransmit,
    user: *mut c_void,
) -> i32 {
    let Some(frame) = bytes_arg(frame, len) else {
        return status_from_err(TelemetryError::BadArg);
    };
    if r.is_null() || emit.is_none() {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(unsafe { &(*r).inner }.fec_protect_frame(
        side_id as usize,
        frame,
        emitter(emit, user),
    ))
}

/// Relay counterpart of `seds_router_fec_flush_side`.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_fec_flush_side(
    r: *mut SedsRelay,
    side_id: u32,
    force: bool,
    emit: CTransmit,
    user: *mut c_void,
) -> i32 {
    if r.is_null() || emit.is_none() {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(unsafe { &(*r).inner }.fec_flush_side(
        side_id as usize,
        force,
        emitter(emit, user),
    ))
}

// ---------------------------------------------------------------- codec

/// A standalone encoder (NULL for NULL or invalid parameters).
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_encoder_new(params: *const SedsFecParams) -> *mut SedsFecEncoder {
    if params.is_null() {
        return ptr::null_mut();
    }
    let params: FecParams = unsafe { *params }.into();
    if !params.validate() {
        return ptr::null_mut();
    }
    Box::into_raw(Box::new(SedsFecEncoder {
        inner: FecEncoder::new(params),
    }))
}

#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_encoder_free(enc: *mut SedsFecEncoder) {
    if !enc.is_null() {
        drop(unsafe { Box::from_raw(enc) });
    }
}

/// Add a frame just sent: 1 when its block is full (call
/// `seds_fec_encoder_emit_repairs` now), 0 when not, negative status.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_encoder_protect(
    enc: *mut SedsFecEncoder,
    frame: *const u8,
    len: usize,
    now_ms: u64,
) -> i32 {
    let Some(frame) = bytes_arg(frame, len) else {
        return status_from_err(TelemetryError::BadArg);
    };
    if enc.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    i32::from(unsafe { &mut (*enc).inner }.protect(frame, now_ms))
}

/// 1 when a partly filled block is past its flush deadline, else 0.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_encoder_due(enc: *mut SedsFecEncoder, now_ms: u64) -> i32 {
    if enc.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    i32::from(unsafe { &(*enc).inner }.due(now_ms))
}

/// Close the open block and hand each repair (split into 0x69 pieces of at
/// most `max_frame` bytes; 0 = whole) to `emit`. Returns the frames emitted.
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_encoder_emit_repairs(
    enc: *mut SedsFecEncoder,
    max_frame: usize,
    emit: CTransmit,
    user: *mut c_void,
) -> i32 {
    if enc.is_null() || emit.is_none() {
        return status_from_err(TelemetryError::BadArg);
    }
    let mut send = emitter(emit, user);
    let mut count = 0i32;
    match unsafe { &mut (*enc).inner }.emit_repairs_split(max_frame, |b| {
        count += 1;
        send(b)
    }) {
        Ok(()) => count,
        Err(e) => status_from_err(e),
    }
}

/// Repairs per block from the next block on (adaptive writers).
#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_encoder_set_active_repairs(enc: *mut SedsFecEncoder, r: u8) -> i32 {
    if enc.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    unsafe { &mut (*enc).inner }.set_active_repairs(r);
    status_from_result_code(SedsResult::SedsOk)
}

#[cfg(feature = "fec")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_encoder_stats(
    enc: *const SedsFecEncoder,
    out: *mut SedsFecStats,
) -> i32 {
    if enc.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    write_stats(out, Ok(unsafe { &(*enc).inner }.stats()))
}

/// A standalone decoder keeping at least `window` recent frames (0 = automatic).
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_decoder_new(window: u8) -> *mut SedsFecDecoder {
    Box::into_raw(Box::new(SedsFecDecoder {
        inner: FecDecoder::new(window),
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_decoder_free(dec: *mut SedsFecDecoder) {
    if !dec.is_null() {
        drop(unsafe { Box::from_raw(dec) });
    }
}

/// Record a received source frame whose CRC checked.
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_decoder_accept_source(
    dec: *mut SedsFecDecoder,
    frame: *const u8,
    len: usize,
) -> i32 {
    let Some(frame) = bytes_arg(frame, len) else {
        return status_from_err(TelemetryError::BadArg);
    };
    if dec.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    unsafe { &mut (*dec).inner }.accept_source(frame);
    status_from_result_code(SedsResult::SedsOk)
}

/// Process a repair frame or piece; each rebuilt frame goes to `out`.
/// Returns the number of frames rebuilt.
#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_decoder_accept_repair(
    dec: *mut SedsFecDecoder,
    bytes: *const u8,
    len: usize,
    out: CTransmit,
    user: *mut c_void,
) -> i32 {
    let Some(bytes) = bytes_arg(bytes, len) else {
        return status_from_err(TelemetryError::BadArg);
    };
    if dec.is_null() || out.is_none() {
        return status_from_err(TelemetryError::BadArg);
    }
    // The rebuilt frames are handed out once the decoder is no longer
    // borrowed: `out` may pass them to the caller's receive path, which
    // records source frames in this same decoder.
    let mut rebuilt: Vec<Vec<u8>> = Vec::new();
    unsafe { &mut (*dec).inner }.accept_repair(bytes, |f| rebuilt.push(f.to_vec()));
    let mut deliver = emitter(out, user);
    for f in &rebuilt {
        let _ = deliver(f);
    }
    i32::try_from(rebuilt.len()).unwrap_or(i32::MAX)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_fec_decoder_stats(
    dec: *const SedsFecDecoder,
    out: *mut SedsFecStats,
) -> i32 {
    if dec.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    write_stats(out, Ok(unsafe { &(*dec).inner }.stats()))
}

#[cfg(all(test, feature = "fec"))]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static FRAMES: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

    extern "C" fn keep(bytes: *const u8, len: usize, _user: *mut c_void) -> i32 {
        FRAMES
            .lock()
            .unwrap()
            .push(unsafe { c_slice(bytes, len) }.to_vec());
        0
    }

    fn frame(seed: u8, len: usize) -> Vec<u8> {
        let mut f: Vec<u8> = (0..len).map(|i| seed.wrapping_mul(7) ^ i as u8).collect();
        f[0] &= 0x1F;
        let crc = crate::crc32::crc32(&f);
        f.extend_from_slice(&crc.to_le_bytes());
        f
    }

    #[test]
    fn c_codec_round_trip_and_side_settings() {
        FRAMES.lock().unwrap().clear();
        let params = SedsFecParams {
            k: 3,
            r: 1,
            window: 0,
            adaptive: false,
            flush_ms: 0,
        };
        assert!(seds_fec_encoder_new(ptr::null()).is_null());
        let bad = SedsFecParams { k: 99, ..params };
        assert!(seds_fec_encoder_new(&bad).is_null());
        let enc = seds_fec_encoder_new(&params);
        let sources: Vec<Vec<u8>> = (0..3).map(|i| frame(i, 10 + usize::from(i))).collect();
        for (i, f) in sources.iter().enumerate() {
            assert_eq!(
                seds_fec_encoder_protect(enc, f.as_ptr(), f.len(), 0),
                i32::from(i == 2)
            );
        }
        assert_eq!(
            seds_fec_encoder_emit_repairs(enc, 0, Some(keep), ptr::null_mut()),
            1
        );
        let mut stats = SedsFecStats::from(FecStats::default());
        assert_eq!(seds_fec_encoder_stats(enc, &mut stats), 0);
        assert_eq!((stats.protected_frames, stats.repair_frames_sent), (3, 1));
        seds_fec_encoder_free(enc);
        let repair = FRAMES.lock().unwrap().pop().unwrap();
        assert_eq!(seds_fec_is_repair(repair.as_ptr(), repair.len()), 1);
        assert_eq!(seds_fec_is_repair(sources[0].as_ptr(), sources[0].len()), 0);

        let dec = seds_fec_decoder_new(0);
        for f in [&sources[0], &sources[2]] {
            assert_eq!(seds_fec_decoder_accept_source(dec, f.as_ptr(), f.len()), 0);
        }
        assert_eq!(
            seds_fec_decoder_accept_repair(
                dec,
                repair.as_ptr(),
                repair.len(),
                Some(keep),
                ptr::null_mut()
            ),
            1
        );
        assert_eq!(FRAMES.lock().unwrap().pop().unwrap(), sources[1]);
        assert_eq!(seds_fec_decoder_stats(dec, &mut stats), 0);
        assert_eq!(stats.recovered_frames, 1);
        seds_fec_decoder_free(dec);

        assert_eq!(seds_fec_adapt_repairs(1, 1, -1), 1);
        assert_eq!(seds_fec_adapt_repairs(1, 1, 5), 0);
        assert!(seds_fec_max_repairs() >= 1);

        let r = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
        let side =
            seds_router_add_side_packed(r, ptr::null(), 0, Some(keep), ptr::null_mut(), false);
        assert!(side >= 0);
        let side = side as u32;
        assert_eq!(seds_router_set_side_fec(r, side, &params), 0);
        let mut got = SedsFecParams { k: 0, ..params };
        assert_eq!(seds_router_side_fec(r, side, &mut got), 0);
        assert_eq!((got.k, got.r), (3, 1));
        assert!(seds_router_set_side_fec(r, side, &bad) < 0);
        assert!(seds_router_set_side_fec(r, 77, &params) < 0);
        assert_eq!(seds_router_set_side_fec_loss_hint(r, side, 40), 0);
        assert_eq!(seds_router_fec_side_stats(r, side, &mut stats), 0);
        assert_eq!((stats.loss_permille, stats.active_repairs), (40, 1));
        assert_eq!(seds_router_set_side_fec_loss_hint(r, side, -1), 0);
        // An application-written frame (a bundle) is protected by the side.
        for f in &sources {
            assert_eq!(
                seds_router_fec_protect_frame(
                    r,
                    side,
                    f.as_ptr(),
                    f.len(),
                    Some(keep),
                    ptr::null_mut()
                ),
                0
            );
        }
        assert_eq!(
            seds_router_fec_flush_side(r, side, true, Some(keep), ptr::null_mut()),
            0
        );
        assert!(
            FRAMES
                .lock()
                .unwrap()
                .iter()
                .any(|f| crate::fec::is_repair(f))
        );
        assert_eq!(seds_router_set_side_fec(r, side, ptr::null()), 0);
        assert_eq!(seds_router_side_fec(r, side, &mut got), 0);
        assert_eq!(got.r, 0);
        seds_router_free(r);
    }
}

#[cfg(all(test, feature = "fec"))]
mod isr_tests {
    use super::*;
    use crate::config::DataEndpoint;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    static HITS: AtomicUsize = AtomicUsize::new(0);
    static WIRE: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

    extern "C" fn count(_bytes: *const u8, _len: usize, _user: *mut c_void) -> i32 {
        HITS.fetch_add(1, Ordering::SeqCst);
        0
    }

    extern "C" fn capture(bytes: *const u8, len: usize, _user: *mut c_void) -> i32 {
        WIRE.lock()
            .unwrap()
            .push(unsafe { c_slice(bytes, len) }.to_vec());
        0
    }

    /// C ISR entry: frames and repairs queued with
    /// `seds_router_rx_packed_packet_to_queue_from_side_isr`, one frame lost,
    /// rebuilt when `seds_router_process_rx_queue` drains in task context.
    #[test]
    fn c_isr_path_rebuilds_a_lost_frame() {
        crate::tests::ensure_common_test_schema();
        HITS.store(0, Ordering::SeqCst);
        WIRE.lock().unwrap().clear();
        let sd = DataEndpoint::named("SD_CARD");
        let desc = SedsLocalEndpointDesc {
            endpoint: sd.as_u32(),
            packet_handler: None,
            packed_handler: Some(count),
            user: ptr::null_mut(),
        };
        let rx = seds_router_new(None, ptr::null_mut(), &desc, 1);
        let rx_side =
            seds_router_add_side_packed(rx, ptr::null(), 0, Some(capture), ptr::null_mut(), false);
        let tx = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
        let tx_side =
            seds_router_add_side_packed(tx, ptr::null(), 0, Some(capture), ptr::null_mut(), false);
        let params = SedsFecParams {
            k: 4,
            r: 1,
            window: 0,
            adaptive: false,
            flush_ms: 0,
        };
        assert_eq!(seds_router_set_side_fec(tx, tx_side as u32, &params), 0);
        for i in 0..8u32 {
            let pkt = crate::packet::Packet::from_f32_slice(
                crate::config::DataType::named("GPS_DATA"),
                &[i as f32, 2.0, 3.0],
                &[sd],
                u64::from(i),
            )
            .unwrap();
            unsafe { &(*tx).inner }.tx(pkt).unwrap();
        }
        let wire = core::mem::take(&mut *WIRE.lock().unwrap());
        assert_eq!(wire.iter().filter(|f| crate::fec::is_repair(f)).count(), 2);
        let mut sources = 0;
        for f in &wire {
            if !crate::fec::is_repair(f) {
                sources += 1;
                if sources == 6 {
                    continue; // lost on the link
                }
            }
            assert_eq!(
                seds_router_rx_packed_packet_to_queue_from_side_isr(
                    rx,
                    rx_side as u32,
                    f.as_ptr(),
                    f.len()
                ),
                0
            );
            assert_eq!(seds_router_process_rx_queue(rx), 0);
        }
        assert_eq!(HITS.load(Ordering::SeqCst), 8);
        let mut stats = SedsFecStats::from(FecStats::default());
        assert_eq!(
            seds_router_fec_side_stats(rx, rx_side as u32, &mut stats),
            0
        );
        assert_eq!(stats.recovered_frames, 1);
        seds_router_free(rx);
        seds_router_free(tx);
    }
}
