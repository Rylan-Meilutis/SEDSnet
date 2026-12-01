//! Topology, client, runtime, reliable and memory statistics exports.

use super::*;

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_export_topology_len(r: *mut SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let json = topology_snapshot_to_json(&router.export_topology());
    (json.len() + 1) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_export_topology(
    r: *mut SedsRouter,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let json = topology_snapshot_to_json(&router.export_topology());
    unsafe { write_str_to_buf(&json, buf, buf_len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_export_client_stats_len(
    r: *mut SedsRouter,
    sender: *const c_char,
    sender_len: usize,
) -> i32 {
    if r.is_null() || (sender_len > 0 && sender.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let sender_id = if sender_len == 0 {
        ""
    } else {
        let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(sender), sender_len) };
        match from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => return status_from_err(TelemetryError::BadArg),
        }
    };
    let router = unsafe { &(*r).inner };
    match router.client_stats(sender_id) {
        Some(stats) => (client_stats_snapshot_to_json(&stats).len() + 1) as i32,
        None => ("null".len() + 1) as i32,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_export_client_stats(
    r: *mut SedsRouter,
    sender: *const c_char,
    sender_len: usize,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() || (sender_len > 0 && sender.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let sender_id = if sender_len == 0 {
        ""
    } else {
        let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(sender), sender_len) };
        match from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => return status_from_err(TelemetryError::BadArg),
        }
    };
    let router = unsafe { &(*r).inner };
    match router.client_stats(sender_id) {
        Some(stats) => {
            let json = client_stats_snapshot_to_json(&stats);
            unsafe { write_str_to_buf(&json, buf, buf_len) }
        }
        None => unsafe { write_str_to_buf("null", buf, buf_len) },
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_export_runtime_stats_len(r: *mut SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let json = runtime_stats_snapshot_to_json(&router.export_runtime_stats());
    (json.len() + 1) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_export_runtime_stats(
    r: *mut SedsRouter,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let json = runtime_stats_snapshot_to_json(&router.export_runtime_stats());
    unsafe { write_str_to_buf(&json, buf, buf_len) }
}

/// Copy pending reliable metadata without heap scratch or changing delivery.
/// Returns the total pending count (which can exceed capacity), or a negative
/// SedsResult. Caller owns a valid, aligned writable array of `capacity` rows.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_copy_reliable_pending(
    r: *mut SedsRouter,
    first: usize,
    rows: *mut crate::diagnostics::ReliablePendingRow,
    capacity: usize,
) -> i32 {
    if r.is_null()
        || (capacity != 0 && rows.is_null())
        || capacity
            > isize::MAX as usize / core::mem::size_of::<crate::diagnostics::ReliablePendingRow>()
        || (!rows.is_null()
            && !(rows as usize)
                .is_multiple_of(core::mem::align_of::<crate::diagnostics::ReliablePendingRow>()))
    {
        return status_from_err(TelemetryError::BadArg);
    }
    let out = if capacity == 0 {
        &mut []
    } else {
        // SAFETY: pointer/length/alignment are checked above; caller guarantees
        // the documented writable allocation and exclusive access to it.
        unsafe { core::slice::from_raw_parts_mut(rows, capacity) }
    };
    let router = unsafe { &(*r).inner };
    router
        .copy_reliable_pending_stats(first, out)
        .min(i32::MAX as usize) as i32
}

/// Copy versioned fixed memory counters without allocation. Returns the
/// required word count (16), even if capacity is smaller. NULL with zero
/// capacity queries the count. Output must be aligned and writable.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_copy_memory_counters(
    r: *mut SedsRouter,
    words: *mut u32,
    capacity: usize,
) -> i32 {
    if r.is_null()
        || (capacity != 0
            && (words.is_null() || !(words as usize).is_multiple_of(core::mem::align_of::<u32>())))
    {
        return status_from_err(TelemetryError::BadArg);
    }
    if capacity != 0 {
        let counters = unsafe { &(*r).inner }.memory_counters();
        unsafe {
            core::ptr::copy_nonoverlapping(counters.as_ptr(), words, capacity.min(counters.len()))
        };
    }
    16
}

/// Return1 for queued work,0 if idle, or a negative status for an invalid router.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_has_queued_work(r: *mut SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    i32::from(unsafe { &(*r).inner }.has_queued_work())
}

/// Copy allocation-free queue accounting. Returns required word count (16).
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_copy_queue_counters(
    r: *mut SedsRouter,
    words: *mut u32,
    capacity: usize,
) -> i32 {
    if r.is_null()
        || (capacity != 0
            && (words.is_null() || !(words as usize).is_multiple_of(core::mem::align_of::<u32>())))
    {
        return status_from_err(TelemetryError::BadArg);
    }
    if capacity != 0 {
        let counters = unsafe { &(*r).inner }.queue_counters();
        unsafe {
            core::ptr::copy_nonoverlapping(counters.as_ptr(), words, capacity.min(counters.len()))
        };
    }
    16
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_export_memory_layout_len(r: *mut SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let json = router.export_memory_layout_json();
    (json.len() + 1) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_export_memory_layout(
    r: *mut SedsRouter,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let json = router.export_memory_layout_json();
    unsafe { write_str_to_buf(&json, buf, buf_len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_export_topology_len(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let json = topology_snapshot_to_json(&relay.export_topology());
    (json.len() + 1) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_export_topology(
    r: *mut SedsRelay,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let json = topology_snapshot_to_json(&relay.export_topology());
    unsafe { write_str_to_buf(&json, buf, buf_len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_export_client_stats_len(
    r: *mut SedsRelay,
    sender: *const c_char,
    sender_len: usize,
) -> i32 {
    if r.is_null() || (sender_len > 0 && sender.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let sender_id = if sender_len == 0 {
        ""
    } else {
        let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(sender), sender_len) };
        match from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => return status_from_err(TelemetryError::BadArg),
        }
    };
    let relay = unsafe { &(*r).inner };
    match relay.client_stats(sender_id) {
        Some(stats) => (client_stats_snapshot_to_json(&stats).len() + 1) as i32,
        None => ("null".len() + 1) as i32,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_export_client_stats(
    r: *mut SedsRelay,
    sender: *const c_char,
    sender_len: usize,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() || (sender_len > 0 && sender.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let sender_id = if sender_len == 0 {
        ""
    } else {
        let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(sender), sender_len) };
        match from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => return status_from_err(TelemetryError::BadArg),
        }
    };
    let relay = unsafe { &(*r).inner };
    match relay.client_stats(sender_id) {
        Some(stats) => {
            let json = client_stats_snapshot_to_json(&stats);
            unsafe { write_str_to_buf(&json, buf, buf_len) }
        }
        None => unsafe { write_str_to_buf("null", buf, buf_len) },
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_export_runtime_stats_len(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let json = runtime_stats_snapshot_to_json(&relay.export_runtime_stats());
    (json.len() + 1) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_export_runtime_stats(
    r: *mut SedsRelay,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let json = runtime_stats_snapshot_to_json(&relay.export_runtime_stats());
    unsafe { write_str_to_buf(&json, buf, buf_len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_export_memory_layout_len(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let json = relay.export_memory_layout_json();
    (json.len() + 1) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_export_memory_layout(
    r: *mut SedsRelay,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let json = relay.export_memory_layout_json();
    unsafe { write_str_to_buf(&json, buf, buf_len) }
}

/// Per-board path estimates as a JSON array (hosted builds; `[]` without std).
#[cfg(feature = "std")]
fn router_destination_paths_json(router: &Router) -> String {
    destination_paths_to_json(&router.export_destination_paths())
}
#[cfg(feature = "std")]
fn relay_destination_paths_json(relay: &Relay) -> String {
    destination_paths_to_json(&relay.export_destination_paths())
}
#[cfg(not(feature = "std"))]
fn router_destination_paths_json(_router: &Router) -> String {
    String::from("[]")
}
#[cfg(not(feature = "std"))]
fn relay_destination_paths_json(_relay: &Relay) -> String {
    String::from("[]")
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_export_destination_paths_len(r: *mut SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    (router_destination_paths_json(router).len() + 1) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_export_destination_paths(
    r: *mut SedsRouter,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    unsafe { write_str_to_buf(&router_destination_paths_json(router), buf, buf_len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_export_destination_paths_len(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    (relay_destination_paths_json(relay).len() + 1) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_export_destination_paths(
    r: *mut SedsRelay,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    unsafe { write_str_to_buf(&relay_destination_paths_json(relay), buf, buf_len) }
}
