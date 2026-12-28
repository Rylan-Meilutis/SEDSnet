//! Network time, time synchronization configuration and local time sources.

use super::*;

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_get_network_time_ms(r: *mut SedsRouter, out_ms: *mut u64) -> i32 {
    if r.is_null() || out_ms.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let Some(ms) = router.network_time_ms() else {
        return status_from_err(TelemetryError::Io("network time unavailable"));
    };
    unsafe { *out_ms = ms };
    status_from_result_code(SedsResult::SedsOk)
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_get_network_time(
    r: *mut SedsRouter,
    out: *mut SedsNetworkTime,
) -> i32 {
    if r.is_null() || out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let Some(reading) = router.network_time() else {
        return status_from_err(TelemetryError::Io("network time unavailable"));
    };
    write_network_time(out, reading);
    status_from_result_code(SedsResult::SedsOk)
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_configure_timesync(
    r: *mut SedsRouter,
    enabled: bool,
    role: u32,
    priority: u64,
    source_timeout_ms: u64,
    announce_interval_ms: u64,
    request_interval_ms: u64,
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
        consumer_promotion_enabled: true,
        ..TimeSyncConfig::default()
    }));
    status_from_result_code(SedsResult::SedsOk)
}

/// Current network time in Unix microseconds (time sync builds).
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_get_network_time_us(r: *mut SedsRouter, out_us: *mut u64) -> i32 {
    if r.is_null() || out_us.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.network_time_ns() {
        Some(ns) if ns >= 0 => {
            unsafe { *out_us = (ns / 1_000) as u64 };
            status_from_result_code(SedsResult::SedsOk)
        }
        _ => status_from_err(TelemetryError::Io("network time unavailable")),
    }
}

/// Time sync quality for C callers. See `seds_router_get_timesync_status`.
#[cfg(feature = "timesync")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SedsTimeSyncStatus {
    /// 0 unsynced, 1 acquiring, 2 locked, 3 holdover.
    pub state: u8,
    /// Hops from the reference (0 = this node is the reference).
    pub stratum: u8,
    /// 1 when this node is the reference others follow.
    pub is_reference: u8,
    /// Bit 7 synced; bits 0..7: 0 not reported, 1..=126 error code + 1, 127 unknown.
    pub health_byte: u8,
    /// Error bound of network time in microseconds (UINT32_MAX when unknown).
    pub error_bound_us: u32,
    /// Correction still being slewed out, microseconds (positive: behind).
    pub offset_us: i32,
    /// Learned oscillator frequency correction, parts per billion.
    pub rate_ppb: i32,
    /// Age of the newest accepted exchange sample, ms (UINT32_MAX when none).
    pub last_sample_age_ms: u32,
    /// Network time-base epoch of this node's clock (SEDSnet 6).
    pub epoch: u16,
    /// Newest epoch seen on any received packet (above `epoch`: re-anchoring).
    pub newest_seen_epoch: u16,
    /// 1 while the clock is held for a source in an older epoch.
    pub holding: u8,
    /// 1 when local sources may step this node's clock.
    pub steps_allowed: u8,
    /// Reason of the last step (`TimeSyncStepReason` code), 0 when none.
    pub last_step_reason: u8,
    pub _reserved: u8,
    /// Steps and epoch changes since start.
    pub steps: u32,
    /// Age of the last step, ms (UINT32_MAX when none).
    pub last_step_age_ms: u32,
    /// New minus old reading at the last step, ms (0 for a rename or none).
    pub last_step_delta_ms: i64,
    /// Epochs before and after the last step.
    pub last_step_from_epoch: u16,
    pub last_step_to_epoch: u16,
}

/// Reads this node's time sync quality.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_get_timesync_status(
    r: *mut SedsRouter,
    out: *mut SedsTimeSyncStatus,
) -> i32 {
    if r.is_null() || out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let Some(st) = router.timesync_status() else {
        return status_from_err(TelemetryError::Io("time sync not configured"));
    };
    let clamp_u32 = |v: u64| v.min(u64::from(u32::MAX)) as u32;
    unsafe {
        *out = SedsTimeSyncStatus {
            state: st.state.code(),
            stratum: st.stratum,
            is_reference: u8::from(st.is_reference),
            health_byte: st.health_byte(),
            error_bound_us: if st.error_bound_ns == u64::MAX {
                u32::MAX
            } else {
                clamp_u32(st.error_bound_ns / 1_000)
            },
            offset_us: (st.offset_ns / 1_000).clamp(i64::from(i32::MIN), i64::from(i32::MAX))
                as i32,
            rate_ppb: st.rate_ppb.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
            last_sample_age_ms: clamp_u32(st.last_sample_age_ms),
            epoch: st.epoch,
            newest_seen_epoch: st.newest_seen_epoch,
            holding: u8::from(st.holding),
            steps_allowed: u8::from(st.steps_allowed),
            last_step_reason: st.last_step.map_or(0, |s| s.reason.code()),
            _reserved: 0,
            steps: st.steps,
            last_step_age_ms: st.last_step.map_or(u32::MAX, |s| clamp_u32(s.age_ms)),
            last_step_delta_ms: st.last_step.map_or(0, |s| s.delta_ns / 1_000_000),
            last_step_from_epoch: st.last_step.map_or(0, |s| s.from_epoch),
            last_step_to_epoch: st.last_step.map_or(0, |s| s.to_epoch),
        };
    }
    status_from_result_code(SedsResult::SedsOk)
}

/// Sets the step policy without resetting time sync state: corrections by a
/// local source above `step_threshold_ms` step (a new epoch) while steps are
/// allowed; smaller ones, and all while inhibited, slew at most at
/// `reference_slew_ppm`. 0 keeps the current value of either.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_timesync_step_policy(
    r: *mut SedsRouter,
    step_threshold_ms: u64,
    reference_slew_ppm: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let threshold = (step_threshold_ms != 0).then_some(step_threshold_ms);
    let slew = (reference_slew_ppm != 0).then_some(reference_slew_ppm);
    if router.set_timesync_step_policy(threshold, slew) {
        status_from_result_code(SedsResult::SedsOk)
    } else {
        status_from_err(TelemetryError::Io("time sync not configured"))
    }
}

/// Allows or inhibits steps of this node's clock by local sources (inhibit
/// while the application needs this clock continuous).
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_timesync_steps_allowed(r: *mut SedsRouter, allowed: bool) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    unsafe { &(*r).inner }.set_timesync_steps_allowed(allowed);
    status_from_result_code(SedsResult::SedsOk)
}

/// Current network time (Unix ms) and its time-base epoch, read together.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_get_network_time_ms_with_epoch(
    r: *mut SedsRouter,
    out_ms: *mut u64,
    out_epoch: *mut u16,
) -> i32 {
    if r.is_null() || out_ms.is_null() || out_epoch.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    match unsafe { &(*r).inner }.network_time_ms_with_epoch() {
        Some((ms, epoch)) => {
            unsafe {
                *out_ms = ms;
                *out_epoch = epoch;
            }
            status_from_result_code(SedsResult::SedsOk)
        }
        None => status_from_err(TelemetryError::Io("network time unavailable")),
    }
}

/// Age of a `(time_epoch, timestamp_ms)` stamp against this node's network
/// time, translated across the steps it remembers. `out_kind`: 0 the age in
/// `out_age_ms` is valid (negative: in the future), 1 the stamp is from a
/// newer epoch than this node's clock (it is re-anchoring; `out_age_ms` is
/// how long ago it first heard of a newer epoch), 2 the stamp is from an
/// older epoch it cannot translate (stale), 3 no network time.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_network_stamp_age_ms(
    r: *mut SedsRouter,
    time_epoch: u16,
    timestamp_ms: u64,
    out_kind: *mut u8,
    out_age_ms: *mut i64,
) -> i32 {
    if r.is_null() || out_kind.is_null() || out_age_ms.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let (kind, age) = match unsafe { &(*r).inner }.network_stamp_age_ms(time_epoch, timestamp_ms) {
        crate::timesync::NetworkStampAge::Age(age) => (0, age),
        crate::timesync::NetworkStampAge::NewerEpoch { since_ms } => {
            (1, since_ms.min(i64::MAX as u64) as i64)
        }
        crate::timesync::NetworkStampAge::OlderEpoch => (2, 0),
        crate::timesync::NetworkStampAge::NoTime => (3, 0),
    };
    unsafe {
        *out_kind = kind;
        *out_age_ms = age;
    }
    status_from_result_code(SedsResult::SedsOk)
}

/// Command-validity window check: `*out_fresh` is 1 when the stamp is at
/// most `max_age_ms` old and at most `max_ahead_ms` in the future on this
/// node's network time, judged across remembered steps (a newer-epoch stamp
/// passes while this node has known of that epoch for at most `max_age_ms`;
/// an untranslatable older epoch, or no network time, never passes).
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_network_stamp_fresh(
    r: *mut SedsRouter,
    time_epoch: u16,
    timestamp_ms: u64,
    max_age_ms: u64,
    max_ahead_ms: u64,
    out_fresh: *mut bool,
) -> i32 {
    if r.is_null() || out_fresh.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let fresh = unsafe { &(*r).inner }.network_stamp_is_fresh(
        time_epoch,
        timestamp_ms,
        max_age_ms,
        max_ahead_ms,
    );
    unsafe {
        *out_fresh = fresh;
    }
    status_from_result_code(SedsResult::SedsOk)
}

/// Raises this node's network time-base epoch to at least `min_epoch` without
/// changing its clock (restore an epoch persisted with an ordering mark at
/// boot). `out_epoch` (may be NULL) receives the epoch after the call.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_raise_time_epoch(
    r: *mut SedsRouter,
    min_epoch: u16,
    out_epoch: *mut u16,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let epoch = unsafe { &(*r).inner }.raise_network_time_epoch(min_epoch);
    if !out_epoch.is_null() {
        unsafe {
            *out_epoch = epoch;
        }
    }
    status_from_result_code(SedsResult::SedsOk)
}

/// Reports that the transport finished sending `bytes` (exactly the frame the
/// side callback received) at `sent_us` on the router's clock (the same
/// timebase as the router's now callback, in microseconds; a millisecond
/// board passes ms * 1000). Call it from task context after the TX-complete
/// interrupt recorded the instant. Frames other than time sync cost a length
/// compare.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_note_frame_sent(
    r: *mut SedsRouter,
    side_id: u32,
    bytes: *const u8,
    len: usize,
    sent_us: u64,
) -> i32 {
    if r.is_null() || (len > 0 && bytes.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let slice = unsafe { slice::from_raw_parts(bytes, len) };
    router.note_frame_sent(side_id as usize, slice, sent_us.saturating_mul(1_000));
    status_from_result_code(SedsResult::SedsOk)
}

/// `seds_router_receive_packed_from_side` with the receive instant captured
/// by the transport (router clock, microseconds), e.g. in the RX interrupt.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_receive_packed_from_side_at(
    r: *mut SedsRouter,
    side_id: u32,
    bytes: *const u8,
    len: usize,
    rx_us: u64,
) -> i32 {
    if r.is_null() || (len > 0 && bytes.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let slice = unsafe { slice::from_raw_parts(bytes, len) };
    ok_or_status(router.rx_packed_from_side_at(
        slice,
        side_id as usize,
        rx_us.saturating_mul(1_000),
    ))
}

/// Describes a side's path for time sync: per-byte delay between the
/// transmit and receive stamps (ns) and a fixed (response - request) / 2
/// asymmetry (ns). See `Router::set_side_timesync_path`.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_side_timesync_path(
    r: *mut SedsRouter,
    side_id: u32,
    byte_ns: u32,
    fixed_asymmetry_ns: i32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    router.set_side_timesync_path(side_id as usize, byte_ns, fixed_asymmetry_ns);
    status_from_result_code(SedsResult::SedsOk)
}

/// Describes a side's physical minimum one-way delay between the stamps,
/// excluding the per-byte part (ns). See `Router::set_side_timesync_min_delay`.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_side_timesync_min_delay(
    r: *mut SedsRouter,
    side_id: u32,
    min_one_way_ns: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    router.set_side_timesync_min_delay(side_id as usize, min_one_way_ns);
    status_from_result_code(SedsResult::SedsOk)
}

/// Describes how far each end's time sync stamp on a side may be off (UART,
/// DMA and ISR latency), ns. See `Router::set_side_timesync_stamp_uncertainty`.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_side_timesync_stamp_uncertainty(
    r: *mut SedsRouter,
    side_id: u32,
    stamp_ns: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    router.set_side_timesync_stamp_uncertainty(side_id as usize, stamp_ns);
    status_from_result_code(SedsResult::SedsOk)
}

/// Reports this node's absolute-time reference to its time source (e.g. a radio
/// GPS UTC minus network time, measured at the fix), carried in the next
/// requests while fresh (5 s). `valid == false` stops reporting.
#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_utc_reference_offset(
    r: *mut SedsRouter,
    valid: bool,
    offset_us: i64,
    error_us: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    router.set_utc_reference_offset(valid.then(|| {
        (
            offset_us.saturating_mul(1_000),
            u64::from(error_us).saturating_mul(1_000),
        )
    }));
    status_from_result_code(SedsResult::SedsOk)
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_local_network_time(
    r: *mut SedsRouter,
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
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.try_set_local_network_time(PartialNetworkTime {
        year: has_year.then_some(year),
        month: has_month.then_some(month),
        day: has_day.then_some(day),
        hour: has_hour.then_some(hour),
        minute: has_minute.then_some(minute),
        second: has_second.then_some(second),
        nanosecond: has_nanosecond.then_some(nanosecond),
    }) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(error) => status_from_err(error),
    }
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_local_network_date(
    r: *mut SedsRouter,
    year: i32,
    month: u8,
    day: u8,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.try_set_local_network_time(PartialNetworkTime {
        year: Some(year),
        month: Some(month),
        day: Some(day),
        ..Default::default()
    }) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(error) => status_from_err(error),
    }
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_local_network_time_hm(
    r: *mut SedsRouter,
    hour: u8,
    minute: u8,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.try_set_local_network_time(PartialNetworkTime {
        hour: Some(hour),
        minute: Some(minute),
        ..Default::default()
    }) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(error) => status_from_err(error),
    }
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_local_network_time_hms(
    r: *mut SedsRouter,
    hour: u8,
    minute: u8,
    second: u8,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.try_set_local_network_time(PartialNetworkTime {
        hour: Some(hour),
        minute: Some(minute),
        second: Some(second),
        ..Default::default()
    }) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(error) => status_from_err(error),
    }
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_local_network_time_hms_millis(
    r: *mut SedsRouter,
    hour: u8,
    minute: u8,
    second: u8,
    millisecond: u16,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.try_set_local_network_time(PartialNetworkTime {
        hour: Some(hour),
        minute: Some(minute),
        second: Some(second),
        nanosecond: Some((millisecond as u32).saturating_mul(1_000_000)),
        ..Default::default()
    }) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(error) => status_from_err(error),
    }
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_local_network_time_hms_nanos(
    r: *mut SedsRouter,
    hour: u8,
    minute: u8,
    second: u8,
    nanosecond: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.try_set_local_network_time(PartialNetworkTime {
        hour: Some(hour),
        minute: Some(minute),
        second: Some(second),
        nanosecond: Some(nanosecond),
        ..Default::default()
    }) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(error) => status_from_err(error),
    }
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_local_network_datetime(
    r: *mut SedsRouter,
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.try_set_local_network_time(PartialNetworkTime {
        year: Some(year),
        month: Some(month),
        day: Some(day),
        hour: Some(hour),
        minute: Some(minute),
        second: Some(second),
        ..Default::default()
    }) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(error) => status_from_err(error),
    }
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_local_network_datetime_millis(
    r: *mut SedsRouter,
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    millisecond: u16,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.try_set_local_network_time(PartialNetworkTime {
        year: Some(year),
        month: Some(month),
        day: Some(day),
        hour: Some(hour),
        minute: Some(minute),
        second: Some(second),
        nanosecond: Some((millisecond as u32).saturating_mul(1_000_000)),
    }) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(error) => status_from_err(error),
    }
}

#[cfg(feature = "timesync")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_local_network_datetime_nanos(
    r: *mut SedsRouter,
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    nanosecond: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.try_set_local_network_time(PartialNetworkTime {
        year: Some(year),
        month: Some(month),
        day: Some(day),
        hour: Some(hour),
        minute: Some(minute),
        second: Some(second),
        nanosecond: Some(nanosecond),
    }) {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(error) => status_from_err(error),
    }
}
