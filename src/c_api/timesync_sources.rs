//! Time sync configuration and named network-time sources beyond the basic
//! `seds_router_configure_timesync` / local-time setters.

use super::*;

/// `seds_router_configure_timesync` with every `TimeSyncConfig` field, matching
/// the Python `configure_timesync` and Rust `set_timesync_config`.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn seds_router_configure_timesync_ex(
    r: *mut SedsRouter,
    enabled: bool,
    role: u32,
    priority: u64,
    source_timeout_ms: u64,
    announce_interval_ms: u64,
    request_interval_ms: u64,
    consumer_promotion_enabled: bool,
    max_slew_ppm: u32,
    step_threshold_ms: u64,
    reference_slew_ppm: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    if !enabled {
        router.set_timesync_config(None);
        return status_from_result_code(SedsResult::SedsOk);
    }
    let role = match role {
        0 => crate::timesync::TimeSyncRole::Consumer,
        1 => crate::timesync::TimeSyncRole::Source,
        2 => crate::timesync::TimeSyncRole::Auto,
        _ => return status_from_err(TelemetryError::BadArg),
    };
    router.set_timesync_config(Some(TimeSyncConfig {
        role,
        priority,
        source_timeout_ms,
        announce_interval_ms,
        request_interval_ms,
        consumer_promotion_enabled,
        max_slew_ppm,
        step_threshold_ms,
        reference_slew_ppm,
    }));
    status_from_result_code(SedsResult::SedsOk)
}

/// Supply (or refresh) a named network-time source with its priority; fields
/// with `has_* == false` are left to other sources. `has_ttl == false` keeps it
/// until cleared with `seds_router_clear_network_time_source`.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn seds_router_update_network_time_source(
    r: *mut SedsRouter,
    source: *const c_char,
    source_len: usize,
    priority: u64,
    has_year: bool,
    year: i32,
    has_month: bool,
    month: u8,
    has_day: bool,
    day: u8,
    has_hour: bool,
    hour: u8,
    has_minute: bool,
    minute: u8,
    has_second: bool,
    second: u8,
    has_nanosecond: bool,
    nanosecond: u32,
    has_ttl: bool,
    ttl_ms: u64,
) -> i32 {
    if r.is_null() || source_len == 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let source = match super::identity::str_arg(source, source_len) {
        Ok(source) => source,
        Err(status) => return status,
    };
    unsafe { &(*r).inner }.update_network_time_source(
        source,
        priority,
        PartialNetworkTime {
            year: has_year.then_some(year),
            month: has_month.then_some(month),
            day: has_day.then_some(day),
            hour: has_hour.then_some(hour),
            minute: has_minute.then_some(minute),
            second: has_second.then_some(second),
            nanosecond: has_nanosecond.then_some(nanosecond),
        },
        has_ttl.then_some(ttl_ms),
    );
    status_from_result_code(SedsResult::SedsOk)
}

/// Remove every locally supplied network-time fragment.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_clear_local_network_time(r: *mut SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    unsafe { &(*r).inner }.clear_local_network_time();
    status_from_result_code(SedsResult::SedsOk)
}

/// Remove a named network-time source.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_clear_network_time_source(
    r: *mut SedsRouter,
    source: *const c_char,
    source_len: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let source = match super::identity::str_arg(source, source_len) {
        Ok(source) => source,
        Err(status) => return status,
    };
    unsafe { &(*r).inner }.clear_network_time_source(source);
    status_from_result_code(SedsResult::SedsOk)
}
