//! Reliable completion, discovery, managed/network variables and periodic service.

use super::*;

/// Completes one pending end-to-end reliable send by packet id when the
/// application holds other proof of delivery. Returns SEDS_OK when it was
/// pending and is now complete, a not-found status when nothing was pending,
/// and a permission-denied status for urgent types (ABORT is never completed).
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_complete_reliable(r: *mut SedsRouter, packet_id: u64) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.complete_reliable(packet_id) {
        Ok(true) => status_from_result_code(SedsResult::SedsOk),
        Ok(false) => status_from_err(TelemetryError::Io("reliable send not pending")),
        Err(e) => status_from_err(e),
    }
}

/// For a driver that queues frames itself: true when `bytes` (a frame this
/// router handed to `side_id`) is a relayed reliable copy every destination
/// owner has already acknowledged. Drop it instead of writing it.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_relayed_frame_satisfied(
    r: *mut SedsRouter,
    side_id: u32,
    bytes: *const u8,
    len: usize,
) -> bool {
    if r.is_null() || bytes.is_null() || len == 0 {
        return false;
    }
    let router = unsafe { &(*r).inner };
    let slice = unsafe { slice::from_raw_parts(bytes, len) };
    router.relayed_frame_satisfied(side_id as usize, slice)
}

/// Decodes a 7-bit time sync error code (health byte bits 0..7) to an upper
/// bound in microseconds; UINT32_MAX for 127 (unknown).
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_timesync_error_code_us(code: u8) -> u32 {
    let ns = crate::timesync_discipline::decode_error_code(code);
    if ns == u64::MAX {
        u32::MAX
    } else {
        (ns / 1_000).min(u64::from(u32::MAX - 1)) as u32
    }
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_poll_timesync(r: *mut SedsRouter, out_did_queue: *mut bool) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.poll_timesync() {
        Ok(did_queue) => {
            if !out_did_queue.is_null() {
                unsafe { *out_did_queue = did_queue };
            }
            status_from_result_code(SedsResult::SedsOk)
        }
        Err(e) => status_from_err(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_announce_discovery(r: *mut SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.announce_discovery())
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_announce_leave(r: *mut SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.announce_leave())
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_poll_discovery(r: *mut SedsRouter, out_did_queue: *mut bool) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.poll_discovery() {
        Ok(did_queue) => {
            if !out_did_queue.is_null() {
                unsafe { *out_did_queue = did_queue };
            }
            status_from_result_code(SedsResult::SedsOk)
        }
        Err(e) => status_from_err(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_enable_managed_variable(r: *mut SedsRouter, ty: DataType) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.enable_managed_variable(ty))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_enable_network_variable(
    r: *mut SedsRouter,
    ty: DataType,
    can_read: bool,
    can_write: bool,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.enable_network_variable(
        ty,
        crate::router::NetworkVariablePermissions {
            read: can_read,
            write: can_write,
        },
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_on_network_variable_update(
    r: *mut SedsRouter,
    ty: DataType,
    cb: CEndpointHandler,
    user: *mut c_void,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let Some(cb_fn) = cb else {
        return status_from_err(TelemetryError::BadArg);
    };
    let user_addr = user as usize;
    let router = unsafe { &(*r).inner };
    ok_or_status(router.on_network_variable_update(ty, move |pkt: &Packet| {
        let code = with_packet_view(pkt, |view| {
            cb_fn(view as *const _, user_addr as *mut c_void)
        });
        if code == status_from_result_code(SedsResult::SedsOk) {
            Ok(())
        } else {
            Err(TelemetryError::Io("network variable update handler error"))
        }
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_disable_managed_variable(r: *mut SedsRouter, ty: DataType) {
    if r.is_null() {
        return;
    }
    let router = unsafe { &(*r).inner };
    router.disable_managed_variable(ty);
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_invalidate_network_variable_cache(
    r: *mut SedsRouter,
    ty: DataType,
    out_invalidated: *mut bool,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let invalidated = router.invalidate_network_variable_cache(ty);
    if !out_invalidated.is_null() {
        unsafe { *out_invalidated = invalidated };
    }
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_clear_network_variable_caches(
    r: *mut SedsRouter,
    out_count: *mut usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let count = router.clear_network_variable_caches();
    if !out_count.is_null() {
        unsafe { *out_count = count };
    }
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_request_managed_variable(r: *mut SedsRouter, ty: DataType) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.request_managed_variable(ty))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_network_variable_packed(
    r: *mut SedsRouter,
    bytes: *const u8,
    len: usize,
) -> i32 {
    if r.is_null() || bytes.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let data = unsafe { slice::from_raw_parts(bytes, len) };
    match unpack_packet(data).and_then(|pkt| {
        pkt.validate()?;
        let router = unsafe { &(*r).inner };
        router.set_network_variable(pkt)
    }) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(e) => status_from_err(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_seed_managed_variable_packed(
    r: *mut SedsRouter,
    bytes: *const u8,
    len: usize,
) -> i32 {
    if r.is_null() || bytes.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let data = unsafe { slice::from_raw_parts(bytes, len) };
    match unpack_packet(data).and_then(|pkt| {
        pkt.validate()?;
        let router = unsafe { &(*r).inner };
        router.seed_managed_variable(pkt)
    }) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(e) => status_from_err(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_cached_managed_variable_packed_len(
    r: *mut SedsRouter,
    ty: DataType,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let Some(pkt) = router.cached_managed_variable(ty) else {
        return 0;
    };
    i32::try_from(pack_packet(&pkt).len()).unwrap_or(i32::MAX)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_get_network_variable_packed_len(
    r: *mut SedsRouter,
    ty: DataType,
    stale_after_ms: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.get_network_variable(
        ty,
        if stale_after_ms == 0 {
            None
        } else {
            Some(u64::from(stale_after_ms))
        },
    ) {
        Ok(Some(pkt)) => i32::try_from(pack_packet(&pkt).len()).unwrap_or(i32::MAX),
        Ok(None) => 0,
        Err(e) => status_from_err(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_cached_managed_variable_packed(
    r: *mut SedsRouter,
    ty: DataType,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if r.is_null() || out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let Some(pkt) = router.cached_managed_variable(ty) else {
        return 0;
    };
    let bytes = pack_packet(&pkt);
    if out_len < bytes.len() {
        return status_from_err(TelemetryError::SizeMismatch {
            expected: bytes.len(),
            got: out_len,
        });
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
    }
    i32::try_from(bytes.len()).unwrap_or(i32::MAX)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_get_network_variable_packed(
    r: *mut SedsRouter,
    ty: DataType,
    stale_after_ms: u32,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if r.is_null() || out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let pkt = match router.get_network_variable(
        ty,
        if stale_after_ms == 0 {
            None
        } else {
            Some(u64::from(stale_after_ms))
        },
    ) {
        Ok(Some(pkt)) => pkt,
        Ok(None) => return 0,
        Err(e) => return status_from_err(e),
    };
    let bytes = pack_packet(&pkt);
    if out_len < bytes.len() {
        return status_from_err(TelemetryError::SizeMismatch {
            expected: bytes.len(),
            got: out_len,
        });
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
    }
    i32::try_from(bytes.len()).unwrap_or(i32::MAX)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_periodic(r: *mut SedsRouter, timeout_ms: u32) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.periodic(timeout_ms))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_periodic_no_timesync(r: *mut SedsRouter, timeout_ms: u32) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.periodic_no_timesync(timeout_ms))
}
