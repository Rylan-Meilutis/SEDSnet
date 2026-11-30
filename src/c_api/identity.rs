//! Router identity, peer management and discovery requests that the Rust and
//! Python APIs also expose.

use super::*;

pub(super) fn str_arg<'a>(ptr_in: *const c_char, len: usize) -> Result<&'a str, i32> {
    if len == 0 {
        return Ok("");
    }
    if ptr_in.is_null() {
        return Err(status_from_err(TelemetryError::BadArg));
    }
    let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(ptr_in), len) };
    from_utf8(bytes).map_err(|_| status_from_err(TelemetryError::BadArg))
}

/// Copy the router's sender id (hostname). Same buffer contract as
/// `seds_router_export_topology`: NULL/0 queries the size including the NUL.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_sender_id(
    r: *mut SedsRouter,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let sender = unsafe { &(*r).inner }.sender();
    unsafe { write_str_to_buf(&sender, buf, buf_len) }
}

/// Copy the relay's sender id. Same buffer contract as `seds_router_sender_id`.
#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_sender_id(r: *mut SedsRelay, buf: *mut c_char, buf_len: usize) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let sender = unsafe { &(*r).inner }.sender();
    unsafe { write_str_to_buf(&sender, buf, buf_len) }
}

/// Copy the preferred discovery master (empty when topology-based election is
/// in effect). Same buffer contract as `seds_router_sender_id`.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_preferred_discovery_master(
    r: *mut SedsRouter,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let preferred = unsafe { &(*r).inner }.preferred_discovery_master();
    unsafe { write_str_to_buf(preferred.as_deref().unwrap_or(""), buf, buf_len) }
}

/// Drop a peer now (see `Router::forget_peer`). Returns how many pending
/// reliable frames it was retired from, or a negative status.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_forget_peer(
    r: *mut SedsRouter,
    hostname: *const c_char,
    hostname_len: usize,
) -> i32 {
    if r.is_null() || hostname_len == 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let hostname = match str_arg(hostname, hostname_len) {
        Ok(hostname) => hostname,
        Err(status) => return status,
    };
    match unsafe { &(*r).inner }.forget_peer(hostname) {
        Ok(count) => count.min(i32::MAX as usize) as i32,
        Err(e) => status_from_err(e),
    }
}

/// Broadcast a discovery topology request.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_request_topology(r: *mut SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(unsafe { &(*r).inner }.request_topology())
}

/// Broadcast a discovery schema request.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_request_schema(r: *mut SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(unsafe { &(*r).inner }.request_schema())
}

/// Copy the hostname known for `address`. Returns a negative SEDS_BAD_ARG when
/// the address is unknown; otherwise the `seds_router_sender_id` buffer contract.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_resolve_address_hostname(
    r: *mut SedsRouter,
    address: u32,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let Some(entry) = unsafe { &(*r).inner }.resolve_address(address) else {
        return status_from_err(TelemetryError::BadArg);
    };
    unsafe { write_str_to_buf(&entry.hostname, buf, buf_len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_clear_rx_queue(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    unsafe { &(*r).inner }.clear_rx_queue();
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_clear_tx_queue(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    unsafe { &(*r).inner }.clear_tx_queue();
    status_from_result_code(SedsResult::SedsOk)
}
