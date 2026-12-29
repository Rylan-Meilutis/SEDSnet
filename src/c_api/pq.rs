//! Post-quantum crypto back-end hooks for firmware (`pq-symmetric`,
//! `crypto-hw-*`): the hardware TRNG and the HASH / AES peripherals.

use super::*;

/// Registers the hardware TRNG that seeds SEDSnet's DRBG. `fill` writes
/// `len` bytes and returns 0 (ok), 1 (seed error flag), 2 (clock error
/// flag) or any other value (failure); `reinit` (optional) restarts the
/// peripheral and returns 0 on success.
#[unsafe(no_mangle)]
pub extern "C" fn seds_pq_register_trng(
    fill: Option<crate::pq::rng::CTrngFill>,
    reinit: Option<crate::pq::rng::CTrngReinit>,
    user: *mut c_void,
) -> i32 {
    let Some(fill) = fill else {
        return status_from_err(TelemetryError::BadArg);
    };
    // SAFETY: the firmware takes on the callback contract documented in
    // C-Headers/sedsnet.h.
    unsafe { crate::pq::rng::register_c_trng(fill, reinit, user) };
    status_from_result_code(SedsResult::SedsOk)
}

/// Removes the TRNG and wipes the DRBG state.
#[unsafe(no_mangle)]
pub extern "C" fn seds_pq_clear_trng() {
    crate::pq::rng::clear_trng();
}

/// Fills `out` from the health-checked DRBG. Returns SEDS_IO when the TRNG
/// failed its checks (the buffer is zeroed) and SEDS_PACKET_TOO_LARGE above
/// 64 KiB per call.
#[unsafe(no_mangle)]
pub extern "C" fn seds_pq_random(out: *mut u8, len: usize) -> i32 {
    if out.is_null() && len != 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    if len == 0 {
        return status_from_result_code(SedsResult::SedsOk);
    }
    // SAFETY: the caller passes a writable buffer of `len` bytes.
    let out = unsafe { slice::from_raw_parts_mut(out, len) };
    match crate::pq::rng::fill(out) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(crate::pq::rng::RngError::TooLarge) => {
            status_from_err(TelemetryError::PacketTooLarge("pq rng request"))
        }
        Err(_) => status_from_err(TelemetryError::Io("pq rng")),
    }
}

/// Sets the per-device DRBG personalisation (at most 64 bytes).
#[unsafe(no_mangle)]
pub extern "C" fn seds_pq_set_personalization(data: *const u8, len: usize) -> i32 {
    if data.is_null() && len != 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    if len > crate::pq::rng::MAX_PERSONALIZATION {
        return status_from_err(TelemetryError::PacketTooLarge("pq personalization"));
    }
    let data = if len == 0 {
        &[][..]
    } else {
        // SAFETY: the caller passes a readable buffer of `len` bytes.
        unsafe { slice::from_raw_parts(data, len) }
    };
    match crate::pq::rng::set_personalization(data) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(_) => status_from_err(TelemetryError::PacketTooLarge("pq personalization")),
    }
}

/// Registers the HASH peripheral: `sha256` required, `hmac` optional.
#[cfg(feature = "crypto-hw-hash")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_pq_register_hw_hash(
    sha256: Option<crate::pq::hw::CSha256Fn>,
    hmac: Option<crate::pq::hw::CHmacSha256Fn>,
    user: *mut c_void,
) -> i32 {
    let Some(sha256) = sha256 else {
        return status_from_err(TelemetryError::BadArg);
    };
    // SAFETY: as for seds_pq_register_trng.
    unsafe { crate::pq::hw::register_hash(sha256, hmac, user) };
    status_from_result_code(SedsResult::SedsOk)
}

/// Registers the AES / SAES / CRYP peripheral for AES-256-GCM.
#[cfg(feature = "crypto-hw-aes")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_pq_register_hw_aes(
    seal: Option<crate::pq::hw::CGcmSealFn>,
    open: Option<crate::pq::hw::CGcmOpenFn>,
    user: *mut c_void,
) -> i32 {
    let (Some(seal), Some(open)) = (seal, open) else {
        return status_from_err(TelemetryError::BadArg);
    };
    // SAFETY: as for seds_pq_register_trng.
    unsafe { crate::pq::hw::register_aes(seal, open, user) };
    status_from_result_code(SedsResult::SedsOk)
}

/// Removes every hardware crypto callback (software from then on).
#[cfg(any(feature = "crypto-hw-hash", feature = "crypto-hw-aes"))]
#[unsafe(no_mangle)]
pub extern "C" fn seds_pq_clear_hw() {
    crate::pq::hw::clear();
}
