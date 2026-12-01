//! Clock adapters, string/error formatting and process-wide runtime settings.

use super::*;

/// Validate that a width is one of the allowed sizes.
#[inline]
pub(super) fn width_is_valid(width: usize) -> bool {
    matches!(width, 0 | 1 | 2 | 4 | 8 | 16)
}

/// FFI-facing clock adapter that calls back into C when present.
pub(super) type CNowMs = Option<extern "C" fn(user: *mut c_void) -> u64>;

pub(super) struct FfiClock {
    pub(super) cb: CNowMs,
    pub(super) user_addr: usize,
}

/// Optional microsecond clock for C routers (`seds_set_clock_us`): same
/// epoch as the router's millisecond callback, for sub-millisecond time sync
/// stamps. 0 when unset.
static CLOCK_US: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

type CNowUs = extern "C" fn() -> u64;

fn clock_us() -> Option<u64> {
    match CLOCK_US.load(core::sync::atomic::Ordering::Acquire) {
        0 => None,
        f => {
            // SAFETY: only `seds_set_clock_us` stores, and only a `CNowUs`.
            let f: CNowUs = unsafe { core::mem::transmute::<usize, CNowUs>(f) };
            Some(f())
        }
    }
}

/// Mixes board entropy (a hardware RNG value, ADC noise, a boot counter kept
/// in flash) into the boot epoch of every router created afterwards; see
/// [`crate::router::set_boot_entropy`].
#[unsafe(no_mangle)]
pub extern "C" fn seds_set_boot_entropy(entropy: u32) {
    crate::router::set_boot_entropy(entropy);
}

/// Gives routers created afterwards exactly `epoch` as their boot epoch (0:
/// draw one); see [`crate::router::set_boot_epoch`].
#[unsafe(no_mangle)]
pub extern "C" fn seds_set_boot_epoch(epoch: u16) {
    crate::router::set_boot_epoch(epoch);
}

/// Installs a microsecond clock for every C-created router, in the same epoch
/// as the millisecond callback each router was created with (e.g. board
/// microseconds since the router's start). Time sync then stamps and
/// disciplines at microsecond resolution. Pass NULL to remove it.
#[unsafe(no_mangle)]
pub extern "C" fn seds_set_clock_us(now_us: Option<CNowUs>) {
    CLOCK_US.store(
        now_us.map_or(0, |f| f as usize),
        core::sync::atomic::Ordering::Release,
    );
}

impl Clock for FfiClock {
    fn now_ms(&self) -> u64 {
        if let Some(us) = clock_us() {
            return us / 1_000;
        }
        if let Some(f) = self.cb {
            f(self.user_addr as *mut c_void)
        } else {
            0
        }
    }

    fn now_ns(&self) -> u64 {
        match clock_us() {
            Some(us) => us.saturating_mul(1_000),
            None => self.now_ms().saturating_mul(1_000_000),
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_pkt_header_string_len(pkt: *const SedsPacketView) -> i32 {
    if pkt.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let view = unsafe { &*pkt };
    let tpkt = match view_to_packet(view) {
        Ok(p) => p,
        Err(_) => return status_from_err(TelemetryError::BadArg),
    };
    let s = tpkt.header_string();
    (s.len() + 1) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_pkt_to_string_len(pkt: *const SedsPacketView) -> i32 {
    let result = packet_to_string(pkt);
    if let Err(err) = result {
        return err;
    }
    let s = result.unwrap();
    (s.len() + 1) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_error_to_string_len(error_code: i32) -> i32 {
    let s = error_code_to_string(error_code);
    (s.len() + 1) as i32
}

fn packet_to_string(pkt: *const SedsPacketView) -> Result<String, i32> {
    if pkt.is_null() {
        return Err(status_from_err(TelemetryError::BadArg));
    }
    let view = unsafe { &*pkt };
    let tpkt = match view_to_packet(view) {
        Ok(p) => p,
        Err(_) => return Err(status_from_err(TelemetryError::BadArg)),
    };
    Ok(tpkt.as_string())
}

fn error_code_to_string(error_code: i32) -> &'static str {
    let result = TelemetryErrorCode::try_from_i32(error_code);

    match result {
        Some(s) => s.as_str(),
        None => {
            if error_code == SedsResult::SedsOk as i32 {
                "SEDS OK"
            } else if error_code == SedsResult::SedsErr as i32 {
                "SEDS ERROR"
            } else {
                "Unknown error"
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_pkt_header_string(
    pkt: *const SedsPacketView,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if pkt.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let view = unsafe { &*pkt };
    let tpkt = match view_to_packet(view) {
        Ok(p) => p,
        Err(_) => return status_from_err(TelemetryError::BadArg),
    };
    let s = tpkt.header_string();
    unsafe { write_str_to_buf(&s, buf, buf_len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_pkt_to_string(
    pkt: *const SedsPacketView,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    let result = packet_to_string(pkt);
    if let Err(err) = result {
        return err;
    }
    let s = result.unwrap();
    unsafe { write_str_to_buf(&s, buf, buf_len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_error_to_string(error_code: i32, buf: *mut c_char, buf_len: usize) -> i32 {
    let s = error_code_to_string(error_code);
    unsafe { write_str_to_buf(s, buf, buf_len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_runtime_device_identifier(buf: *mut c_char, buf_len: usize) -> i32 {
    let value = runtime_device_identifier();
    unsafe { write_str_to_buf(&value, buf, buf_len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_set_runtime_device_identifier(
    sender: *const c_char,
    sender_len: usize,
) -> i32 {
    if sender_len == 0 || sender.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(sender), sender_len) };
    let sender_id = match from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return status_from_err(TelemetryError::BadArg),
    };
    ok_or_status(set_runtime_device_identifier(sender_id))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_get_runtime_tuning_config(out: *mut SedsRuntimeTuningConfig) -> i32 {
    if out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    unsafe { *out = runtime_tuning_config().into() };
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_set_runtime_tuning_config(cfg: *const SedsRuntimeTuningConfig) -> i32 {
    if cfg.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let cfg = unsafe { *cfg };
    ok_or_status(set_runtime_tuning_config(cfg.into()))
}
