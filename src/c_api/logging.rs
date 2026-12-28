//! Typed, byte and string logging entry points.

use super::*;

fn call_log_or_queue<T: LeBytes>(
    router: *mut SedsRouter,
    ty: DataType,
    ts: Option<u64>,
    data: &[T],
    queue: bool,
) -> TelemetryResult<()> {
    unsafe {
        let r = &(*router).inner;
        if queue {
            match ts {
                Some(t) => r.log_queue_ts::<T>(ty, t, data),
                None => r.log_queue::<T>(ty, data),
            }
        } else {
            match ts {
                Some(t) => r.log_ts::<T>(ty, t, data),
                None => r.log::<T>(ty, data),
            }
        }
    }
}

#[cfg(target_endian = "big")]
fn finish_with<T: LeBytes + Copy>(
    r: *mut SedsRouter,
    ty: DataType,
    ts: Option<u64>,
    queue: bool,
    padded: &[u8],
    required_elems: usize,
    elem_size: usize,
) -> i32 {
    if get_data_type(ty) == NoData {
        return ok_or_status(unsafe {
            let router = &(*r).inner;
            if queue {
                match ts {
                    Some(t) => router.log_queue_ts::<T>(ty, t, &[]),
                    None => router.log_queue::<T>(ty, &[]),
                }
            } else {
                match ts {
                    Some(t) => router.log_ts::<T>(ty, t, &[]),
                    None => router.log::<T>(ty, &[]),
                }
            }
        });
    }

    let mut tmp: Vec<T> = Vec::with_capacity(required_elems);
    if vectorize_data::<T>(padded.as_ptr(), required_elems, elem_size, &mut tmp).is_err() {
        return status_from_err(TelemetryError::Io("vectorize_data failed"));
    }

    ok_or_status(unsafe {
        let router = &(*r).inner;
        if queue {
            match ts {
                Some(t) => router.log_queue_ts::<T>(ty, t, &tmp),
                None => router.log_queue::<T>(ty, &tmp),
            }
        } else {
            match ts {
                Some(t) => router.log_ts::<T>(ty, t, &tmp),
                None => router.log::<T>(ty, &tmp),
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_log_bytes_ex(
    r: *mut SedsRouter,
    ty_u32: u32,
    data: *const u8,
    len: usize,
    timestamp_ms_opt: *const u64,
    queue: core::ffi::c_int,
) -> i32 {
    // C `int` flag (0 = immediate, non-zero = queue), never read as `bool`.
    let queue = queue != 0;
    if r.is_null() || (len > 0 && data.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let ty = match dtype_from_u32(ty_u32) {
        Ok(t) => t,
        Err(_) => return status_from_err(TelemetryError::InvalidType),
    };

    if len > isize::MAX as usize {
        return status_from_err(TelemetryError::BadArg);
    }
    let src = if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };
    let ts = opt_ts(timestamp_ms_opt);

    if let Some(required) = fixed_payload_size_if_static(ty) {
        if src.len() == required {
            return ok_or_status(call_log_or_queue::<u8>(r, ty, ts, src, queue));
        }

        let mut tmp = vec![0u8; required];
        let ncopy = core::cmp::min(src.len(), required);
        if ncopy > 0 {
            tmp[..ncopy].copy_from_slice(&src[..ncopy]);
        }

        return ok_or_status(call_log_or_queue::<u8>(r, ty, ts, &tmp, queue));
    }

    ok_or_status(call_log_or_queue::<u8>(r, ty, ts, src, queue))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_log_f32_ex(
    r: *mut SedsRouter,
    ty_u32: u32,
    vals: *const f32,
    n_vals: usize,
    timestamp_ms_opt: *const u64,
    queue: core::ffi::c_int,
) -> i32 {
    // C `int` flag (0 = immediate, non-zero = queue), never read as `bool`.
    let queue = queue != 0;
    if r.is_null() || (n_vals > 0 && vals.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let ty = match dtype_from_u32(ty_u32) {
        Ok(t) => t,
        Err(_) => return status_from_err(TelemetryError::InvalidType),
    };
    let slice = unsafe { slice::from_raw_parts(vals, n_vals) };
    ok_or_status(call_log_or_queue::<f32>(
        r,
        ty,
        opt_ts(timestamp_ms_opt),
        slice,
        queue,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_log_string_ex(
    r: *mut SedsRouter,
    ty_u32: u32,
    bytes: *const c_char,
    len: usize,
    timestamp_ms_opt: *const u64,
    queue: core::ffi::c_int,
) -> i32 {
    // C `int` flag (0 = immediate, non-zero = queue), never read as `bool`.
    let queue = queue != 0;
    if r.is_null() || (len > 0 && bytes.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let ty = match dtype_from_u32(ty_u32) {
        Ok(t) => t,
        Err(_) => return status_from_err(TelemetryError::InvalidType),
    };

    let src = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(bytes), len) };
    let ts = opt_ts(timestamp_ms_opt);

    if let Some(required) = fixed_payload_size_if_static(ty) {
        if src.len() == required {
            return ok_or_status(call_log_or_queue::<u8>(r, ty, ts, src, queue));
        }
        let mut tmp = vec![0u8; required];
        let ncopy = core::cmp::min(src.len(), required);
        if ncopy > 0 {
            tmp[..ncopy].copy_from_slice(&src[..ncopy]);
        }
        return ok_or_status(call_log_or_queue::<u8>(r, ty, ts, &tmp, queue));
    }
    ok_or_status(call_log_or_queue::<u8>(r, ty, ts, src, queue))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_log_typed_ex(
    r: *mut SedsRouter,
    ty_u32: u32,
    data: *const c_void,
    count: usize,
    elem_size: usize,
    elem_kind: u32,
    timestamp_ms_opt: *const u64,
    queue: core::ffi::c_int,
) -> i32 {
    // C `int` flag (0 = immediate, non-zero = queue), never read as `bool`.
    let queue = queue != 0;
    if r.is_null() || (count > 0 && data.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    if !width_is_valid(elem_size) {
        return status_from_err(TelemetryError::BadArg);
    }
    let ty = match dtype_from_u32(ty_u32) {
        Ok(t) => t,
        Err(_) => return status_from_err(TelemetryError::InvalidType),
    };
    #[cfg(target_endian = "big")]
    let ts = opt_ts(timestamp_ms_opt);

    if !matches!(
        (elem_kind, elem_size),
        (SEDS_EK_UNSIGNED | SEDS_EK_SIGNED, 1 | 2 | 4 | 8 | 16) | (SEDS_EK_FLOAT, 4 | 8)
    ) {
        return status_from_err(TelemetryError::BadArg);
    }
    #[cfg(target_endian = "little")]
    {
        // Native numeric memory is already the canonical little-endian byte
        // representation. The bytes logger retains its static padding/truncation
        // and schema validation without decoding into a Vec and encoding again.
        let Some(bytes) = count
            .checked_mul(elem_size)
            .filter(|n| *n <= isize::MAX as usize)
        else {
            return status_from_err(TelemetryError::BadArg);
        };
        if let Some(required) = fixed_payload_size_if_static(ty)
            && !required.is_multiple_of(elem_size)
        {
            return status_from_err(TelemetryError::BadArg);
        }
        if count == 0 && fixed_payload_size_if_static(ty).is_none() {
            return status_from_err(TelemetryError::Io("vectorize_data failed"));
        }
        seds_router_log_bytes_ex(
            r,
            ty_u32,
            data.cast(),
            bytes,
            timestamp_ms_opt,
            core::ffi::c_int::from(queue),
        )
    }
    #[cfg(target_endian = "big")]
    {
        if let Some(required_bytes) = fixed_payload_size_if_static(ty) {
            if required_bytes % elem_size != 0 {
                return status_from_err(TelemetryError::BadArg);
            }

            let Some(src_bytes_len) = count
                .checked_mul(elem_size)
                .filter(|n| *n <= isize::MAX as usize)
            else {
                return status_from_err(TelemetryError::BadArg);
            };
            let src = if src_bytes_len == 0 {
                &[]
            } else {
                unsafe { slice::from_raw_parts(data as *const u8, src_bytes_len) }
            };

            let mut padded = vec![0u8; required_bytes];
            let ncopy = core::cmp::min(src.len(), required_bytes);
            if ncopy > 0 {
                padded[..ncopy].copy_from_slice(&src[..ncopy]);
            }

            let required_elems = required_bytes / elem_size;

            return match (elem_kind, elem_size) {
                (SEDS_EK_UNSIGNED, 1) => {
                    finish_with::<u8>(r, ty, ts, queue, &padded, required_elems, 1)
                }
                (SEDS_EK_UNSIGNED, 2) => {
                    finish_with::<u16>(r, ty, ts, queue, &padded, required_elems, 2)
                }
                (SEDS_EK_UNSIGNED, 4) => {
                    finish_with::<u32>(r, ty, ts, queue, &padded, required_elems, 4)
                }
                (SEDS_EK_UNSIGNED, 8) => {
                    finish_with::<u64>(r, ty, ts, queue, &padded, required_elems, 8)
                }
                (SEDS_EK_UNSIGNED, 16) => {
                    finish_with::<u128>(r, ty, ts, queue, &padded, required_elems, 16)
                }

                (SEDS_EK_SIGNED, 1) => {
                    finish_with::<i8>(r, ty, ts, queue, &padded, required_elems, 1)
                }
                (SEDS_EK_SIGNED, 2) => {
                    finish_with::<i16>(r, ty, ts, queue, &padded, required_elems, 2)
                }
                (SEDS_EK_SIGNED, 4) => {
                    finish_with::<i32>(r, ty, ts, queue, &padded, required_elems, 4)
                }
                (SEDS_EK_SIGNED, 8) => {
                    finish_with::<i64>(r, ty, ts, queue, &padded, required_elems, 8)
                }
                (SEDS_EK_SIGNED, 16) => {
                    finish_with::<i128>(r, ty, ts, queue, &padded, required_elems, 16)
                }

                (SEDS_EK_FLOAT, 4) => {
                    finish_with::<f32>(r, ty, ts, queue, &padded, required_elems, 4)
                }
                (SEDS_EK_FLOAT, 8) => {
                    finish_with::<f64>(r, ty, ts, queue, &padded, required_elems, 8)
                }

                _ => status_from_err(TelemetryError::BadArg),
            };
        }

        match (elem_kind, elem_size) {
            (SEDS_EK_UNSIGNED, 1) => do_vec_log_typed!(r, ty, ts, queue, data, count, u8),
            (SEDS_EK_UNSIGNED, 2) => do_vec_log_typed!(r, ty, ts, queue, data, count, u16),
            (SEDS_EK_UNSIGNED, 4) => do_vec_log_typed!(r, ty, ts, queue, data, count, u32),
            (SEDS_EK_UNSIGNED, 8) => do_vec_log_typed!(r, ty, ts, queue, data, count, u64),
            (SEDS_EK_UNSIGNED, 16) => do_vec_log_typed!(r, ty, ts, queue, data, count, u128),

            (SEDS_EK_SIGNED, 1) => do_vec_log_typed!(r, ty, ts, queue, data, count, i8),
            (SEDS_EK_SIGNED, 2) => do_vec_log_typed!(r, ty, ts, queue, data, count, i16),
            (SEDS_EK_SIGNED, 4) => do_vec_log_typed!(r, ty, ts, queue, data, count, i32),
            (SEDS_EK_SIGNED, 8) => do_vec_log_typed!(r, ty, ts, queue, data, count, i64),
            (SEDS_EK_SIGNED, 16) => do_vec_log_typed!(r, ty, ts, queue, data, count, i128),

            (SEDS_EK_FLOAT, 4) => do_vec_log_typed!(r, ty, ts, queue, data, count, f32),
            (SEDS_EK_FLOAT, 8) => do_vec_log_typed!(r, ty, ts, queue, data, count, f64),

            _ => status_from_err(TelemetryError::BadArg),
        }
    }
}

// ---------- Legacy logging wrappers (preserve existing ABI) ----------

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_log_bytes(
    r: *mut SedsRouter,
    ty_u32: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    seds_router_log_bytes_ex(r, ty_u32, data, len, ptr::null(), 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_log_f32(
    r: *mut SedsRouter,
    ty_u32: u32,
    vals: *const f32,
    n_vals: usize,
) -> i32 {
    seds_router_log_f32_ex(r, ty_u32, vals, n_vals, ptr::null(), 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_log_typed(
    r: *mut SedsRouter,
    ty_u32: u32,
    data: *const c_void,
    count: usize,
    elem_size: usize,
    elem_kind: u32,
) -> i32 {
    seds_router_log_typed_ex(r, ty_u32, data, count, elem_size, elem_kind, ptr::null(), 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_log_queue_typed(
    r: *mut SedsRouter,
    ty_u32: u32,
    data: *const c_void,
    count: usize,
    elem_size: usize,
    elem_kind: u32,
) -> i32 {
    seds_router_log_typed_ex(r, ty_u32, data, count, elem_size, elem_kind, ptr::null(), 1)
}
