//! Shared conversions, router construction and payload helpers for the Python bindings.

use super::*;

/// Element-kind tags for typed logging (mirrors C FFI).
pub(super) const EK_UNSIGNED: u32 = 0;
pub(super) const EK_SIGNED: u32 = 1;
pub(super) const EK_FLOAT: u32 = 2;

/// Map `TelemetryError` → `PyErr` with a consistent prefix.
pub(super) fn py_err_from(e: TelemetryError) -> PyErr {
    PyRuntimeError::new_err(format!("Telemetry error: {e:?}"))
}

/// Convert Python-side `int` → `DataType`, with range/validity checks.
pub(super) fn dtype_from_u32(x: u32) -> TelemetryResult<DataType> {
    DataType::try_from_u32(x).ok_or(TelemetryError::InvalidType)
}

/// Convert Python-side `int` → `DataEndpoint`, with range/validity checks.
pub(super) fn endpoint_from_u32(x: u32) -> TelemetryResult<DataEndpoint> {
    DataEndpoint::try_from_u32(x).ok_or(TelemetryError::Unpack("bad endpoint"))
}

fn router_e2e_mode_from_code(code: u8) -> Option<RouterE2eEncryptionMode> {
    match code {
        0 => Some(RouterE2eEncryptionMode::Disabled),
        1 => Some(RouterE2eEncryptionMode::RequiredOnly),
        2 => Some(RouterE2eEncryptionMode::Preferred),
        3 => Some(RouterE2eEncryptionMode::ForceAll),
        255 => Some(RouterConfig::default_e2e_encryption_mode()),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_router_config(
    handlers: Vec<EndpointHandler>,
    hostname: Option<&str>,
    address_mode: u8,
    requested_address: u32,
    timesync_enabled: bool,
    timesync_role: u8,
    timesync_priority: u64,
    timesync_source_timeout_ms: u64,
    timesync_announce_interval_ms: u64,
    timesync_request_interval_ms: u64,
    timesync_consumer_promotion_enabled: bool,
    timesync_max_slew_ppm: u32,
    e2e_mode: u8,
    e2e_key_id: u32,
    max_queue_budget: Option<usize>,
    max_recent_rx_ids: Option<usize>,
    starting_queue_size: Option<usize>,
    queue_grow_step: Option<f64>,
) -> PyResult<RouterConfig> {
    let e2e_mode =
        router_e2e_mode_from_code(e2e_mode).ok_or_else(|| PyValueError::new_err("bad e2e_mode"))?;
    let default_memory = RuntimeMemoryConfig::default();
    let memory = RuntimeMemoryConfig {
        max_queue_budget: max_queue_budget.unwrap_or(default_memory.max_queue_budget),
        max_recent_rx_ids: max_recent_rx_ids.unwrap_or(default_memory.max_recent_rx_ids),
        starting_queue_size: starting_queue_size.unwrap_or(default_memory.starting_queue_size),
        queue_grow_step: queue_grow_step.unwrap_or(default_memory.queue_grow_step),
    };
    let cfg = match address_mode {
        0 => RouterConfig::new(handlers).with_dynamic_address(),
        1 => RouterConfig::new(handlers).with_requested_address(if requested_address == 0 {
            1
        } else {
            requested_address
        }),
        2 => RouterConfig::new(handlers).with_static_address(if requested_address == 0 {
            1
        } else {
            requested_address
        }),
        _ => return Err(PyValueError::new_err("bad address_mode")),
    };
    let cfg = if let Some(hostname) = hostname {
        cfg.with_hostname(hostname)
    } else {
        cfg
    };
    let cfg = cfg
        .with_e2e_encryption(e2e_mode)
        .with_e2e_key_id(e2e_key_id)
        .with_memory_config(memory)
        .map_err(|_| PyValueError::new_err("bad memory limits"))?;
    #[cfg(feature = "timesync")]
    let cfg = if timesync_enabled {
        let role = match timesync_role {
            0 => TimeSyncRole::Consumer,
            1 => TimeSyncRole::Source,
            2 => TimeSyncRole::Auto,
            _ => return Err(PyValueError::new_err("bad timesync_role")),
        };
        cfg.with_timesync(TimeSyncConfig {
            role,
            priority: timesync_priority,
            source_timeout_ms: timesync_source_timeout_ms,
            announce_interval_ms: timesync_announce_interval_ms,
            request_interval_ms: timesync_request_interval_ms,
            consumer_promotion_enabled: timesync_consumer_promotion_enabled,
            max_slew_ppm: timesync_max_slew_ppm,
            ..TimeSyncConfig::default()
        })
    } else {
        cfg
    };
    Ok(cfg)
}

pub(super) fn build_router_with_optional_clock(
    py: Python<'_>,
    cfg: RouterConfig,
    now_keep: Option<&Py<PyAny>>,
) -> Router {
    if let Some(cb) = now_keep {
        Router::new_with_clock(
            cfg,
            Box::new(PyClock {
                cb: Some(cb.clone_ref(py)),
            }),
        )
    } else {
        Router::new(cfg)
    }
}

pub(super) fn build_endpoint_handlers(
    py: Python<'_>,
    handlers: Option<&Bound<'_, PyAny>>,
) -> PyResult<EndpointHandlerBundle> {
    let mut handlers_vec = Vec::new();
    let mut keep_pkt = Vec::new();
    let mut keep_ser = Vec::new();

    if let Some(hs) = handlers {
        let list = hs.cast::<PyList>().map_err(|_| {
            PyValueError::new_err("handlers must be list of (endpoint, pkt_cb, ser_cb) tuples")
        })?;

        for item in list.iter() {
            let tup = item
                .cast::<PyTuple>()
                .map_err(|_| PyValueError::new_err("handler must be a 3-tuple"))?;
            if tup.len() != 3 {
                return Err(PyValueError::new_err("tuple arity must be 3"));
            }

            let ep_u32: u32 = tup.get_item(0)?.extract()?;
            let endpoint = DataEndpoint(ep_u32);

            if !tup.get_item(1)?.is_none() {
                let cb: Py<PyAny> = tup.get_item(1)?.extract()?;
                let cb_for_closure = cb.clone_ref(py);
                keep_pkt.push(cb);

                let eh = EndpointHandler::new_packet_handler(endpoint, move |pkt| {
                    Python::attach(|py| {
                        let py_pkt = PyPacket { inner: pkt.clone() };
                        let any = Py::new(py, py_pkt)
                            .map_err(|_| TelemetryError::Io("packet wrapper"))?
                            .into_any();
                        let any = any.bind(py);

                        match cb_for_closure.call1(py, (any,)) {
                            Ok(_cb) => Ok(()),
                            Err(err) => {
                                err.restore(py);
                                Err(TelemetryError::Io("packet handler error"))
                            }
                        }
                    })
                });

                handlers_vec.push(eh);
            }

            if !tup.get_item(2)?.is_none() {
                let cb: Py<PyAny> = tup.get_item(2)?.extract()?;
                let cb_for_closure = cb.clone_ref(py);
                keep_ser.push(cb);

                let eh = EndpointHandler::new_packed_handler(endpoint, move |bytes| {
                    Python::attach(|py| {
                        let arg = PyBytes::new(py, bytes).into_any();
                        match cb_for_closure.call1(py, (arg,)) {
                            Ok(_cb) => Ok(()),
                            Err(err) => {
                                err.restore(py);
                                Err(TelemetryError::Io("packed handler error"))
                            }
                        }
                    })
                });

                handlers_vec.push(eh);
            }
        }
    }

    Ok((handlers_vec, keep_pkt, keep_ser))
}

/// Return the fixed payload size in bytes for a type, or `None` if dynamic.
fn required_payload_size_for(ty: DataType) -> Option<usize> {
    match message_meta(ty).element {
        MessageElement::Static(_, _, _) => Some(get_needed_message_size(ty)),
        MessageElement::Dynamic(_, _) => None,
    }
}

pub(super) fn normalize_u8_payload_for_type(ty: DataType, buf: &mut Vec<u8>) {
    if let Some(required) = required_payload_size_for(ty) {
        if buf.len() < required {
            buf.resize(required, 0u8);
        } else if buf.len() > required {
            buf.truncate(required);
        }
    }
}

pub(super) fn normalize_f32_payload_for_type(ty: DataType, vals: &mut Vec<f32>) -> PyResult<()> {
    if let Some(required_bytes) = required_payload_size_for(ty) {
        if required_bytes % 4 != 0 {
            return Err(py_err_from(TelemetryError::BadArg));
        }
        let need = required_bytes / 4;
        if vals.len() < need {
            vals.resize(need, 0.0);
        } else if vals.len() > need {
            vals.truncate(need);
        }
    }
    Ok(())
}

pub(super) fn with_router<T>(
    inner: &SArc<Router>,
    f: impl FnOnce(&Router) -> TelemetryResult<T>,
) -> PyResult<T> {
    f(inner.as_ref()).map_err(py_err_from)
}

pub(super) fn dispatch_log_slice<T: LeBytes + Copy>(
    router: &Router,
    ty: DataType,
    timestamp_ms: Option<u64>,
    queue: bool,
    values: &[T],
) -> TelemetryResult<()> {
    if queue {
        match timestamp_ms {
            Some(ts) => router.log_queue_ts::<T>(ty, ts, values),
            None => router.log_queue::<T>(ty, values),
        }
    } else {
        match timestamp_ms {
            Some(ts) => router.log_ts::<T>(ty, ts, values),
            None => router.log::<T>(ty, values),
        }
    }
}

/// Reinterpret a byte buffer as a Vec<T> using unaligned little-endian reads,
/// writing into `out` without realloc churn. Panic-safe w.r.t. `set_len`.
pub(super) fn vectorize_data<T: LeBytes + Copy>(
    base: *const u8,
    count: usize,
    elem_size: usize,
    out: &mut Vec<T>,
) -> Result<(), ()> {
    use core::{mem::size_of, ptr};

    if elem_size != size_of::<T>() || base.is_null() || count == 0 {
        return Err(());
    }

    out.reserve_exact(count);
    unsafe {
        let start_len = out.len();
        let dst = out.as_mut_ptr().add(start_len);
        for i in 0..count {
            let v = ptr::read_unaligned(base.add(i * elem_size) as *const T);
            dst.add(i).write(v);
        }
        out.set_len(start_len + count);
    }
    Ok(())
}
