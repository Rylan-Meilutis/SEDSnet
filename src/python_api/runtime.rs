//! Module-level runtime device identifier and tuning functions.

use super::*;

fn runtime_tuning_to_pydict(py: Python<'_>, cfg: RuntimeTuningConfig) -> PyResult<Py<PyDict>> {
    let out = PyDict::new(py);
    out.set_item("payload_compress_threshold", cfg.payload_compress_threshold)?;
    out.set_item("static_string_length", cfg.static_string_length)?;
    out.set_item("static_hex_length", cfg.static_hex_length)?;
    out.set_item("string_precision", cfg.string_precision)?;
    out.set_item("max_handler_retries", cfg.max_handler_retries)?;
    out.set_item("reliable_retransmit_ms", cfg.reliable_retransmit_ms)?;
    out.set_item("reliable_max_retries", cfg.reliable_max_retries)?;
    out.set_item("reliable_max_pending", cfg.reliable_max_pending)?;
    out.set_item("reliable_max_return_routes", cfg.reliable_max_return_routes)?;
    out.set_item(
        "reliable_max_end_to_end_pending",
        cfg.reliable_max_end_to_end_pending,
    )?;
    out.set_item(
        "reliable_max_end_to_end_ack_cache",
        cfg.reliable_max_end_to_end_ack_cache,
    )?;
    out.set_item("batch_max_delay_ms", cfg.batch_max_delay_ms)?;
    out.set_item("batch_bypass_priority", cfg.batch_bypass_priority)?;
    out.set_item("batch_max_bytes", cfg.batch_max_bytes)?;
    out.set_item("batch_zstd_min_items", cfg.batch_zstd_min_items)?;
    Ok(out.unbind())
}

#[pyfunction(name = "runtime_device_identifier")]
pub fn runtime_device_identifier_py() -> PyResult<String> {
    Ok(runtime_device_identifier())
}

#[pyfunction(name = "set_runtime_device_identifier")]
pub fn set_runtime_device_identifier_py(value: &str) -> PyResult<String> {
    set_runtime_device_identifier(value).map_err(py_err_from)?;
    Ok(runtime_device_identifier())
}

/// Mix entropy into the boot epoch of routers created afterwards.
#[pyfunction(name = "set_boot_entropy")]
pub fn set_boot_entropy_py(entropy: u32) {
    crate::router::set_boot_entropy(entropy);
}

/// Give routers created afterwards exactly `epoch` as their boot epoch (0:
/// draw one).
#[pyfunction(name = "set_boot_epoch")]
pub fn set_boot_epoch_py(epoch: u16) {
    crate::router::set_boot_epoch(epoch);
}

#[pyfunction(name = "runtime_tuning_config")]
pub fn runtime_tuning_config_py(py: Python<'_>) -> PyResult<Py<PyDict>> {
    runtime_tuning_to_pydict(py, runtime_tuning_config())
}

#[pyfunction(name = "set_runtime_tuning_config")]
#[pyo3(signature = (
    payload_compress_threshold=None,
    static_string_length=None,
    static_hex_length=None,
    string_precision=None,
    max_handler_retries=None,
    reliable_retransmit_ms=None,
    reliable_max_retries=None,
    reliable_max_pending=None,
    reliable_max_return_routes=None,
    reliable_max_end_to_end_pending=None,
    reliable_max_end_to_end_ack_cache=None,
    batch_max_delay_ms=None,
    batch_bypass_priority=None,
    batch_max_bytes=None,
    batch_zstd_min_items=None
))]
#[allow(clippy::too_many_arguments)]
pub fn set_runtime_tuning_config_py(
    py: Python<'_>,
    payload_compress_threshold: Option<usize>,
    static_string_length: Option<usize>,
    static_hex_length: Option<usize>,
    string_precision: Option<usize>,
    max_handler_retries: Option<usize>,
    reliable_retransmit_ms: Option<u32>,
    reliable_max_retries: Option<u32>,
    reliable_max_pending: Option<usize>,
    reliable_max_return_routes: Option<usize>,
    reliable_max_end_to_end_pending: Option<usize>,
    reliable_max_end_to_end_ack_cache: Option<usize>,
    batch_max_delay_ms: Option<u32>,
    batch_bypass_priority: Option<u32>,
    batch_max_bytes: Option<usize>,
    batch_zstd_min_items: Option<usize>,
) -> PyResult<Py<PyDict>> {
    let mut cfg = runtime_tuning_config();
    if let Some(v) = payload_compress_threshold {
        cfg.payload_compress_threshold = v;
    }
    if let Some(v) = static_string_length {
        cfg.static_string_length = v;
    }
    if let Some(v) = static_hex_length {
        cfg.static_hex_length = v;
    }
    if let Some(v) = string_precision {
        cfg.string_precision = v;
    }
    if let Some(v) = max_handler_retries {
        cfg.max_handler_retries = v;
    }
    if let Some(v) = reliable_retransmit_ms {
        cfg.reliable_retransmit_ms = v;
    }
    if let Some(v) = reliable_max_retries {
        cfg.reliable_max_retries = v;
    }
    if let Some(v) = reliable_max_pending {
        cfg.reliable_max_pending = v;
    }
    if let Some(v) = reliable_max_return_routes {
        cfg.reliable_max_return_routes = v;
    }
    if let Some(v) = reliable_max_end_to_end_pending {
        cfg.reliable_max_end_to_end_pending = v;
    }
    if let Some(v) = reliable_max_end_to_end_ack_cache {
        cfg.reliable_max_end_to_end_ack_cache = v;
    }
    if let Some(v) = batch_max_delay_ms {
        cfg.batch_max_delay_ms = v;
    }
    if let Some(v) = batch_bypass_priority {
        cfg.batch_bypass_priority = v;
    }
    if let Some(v) = batch_max_bytes {
        cfg.batch_max_bytes = v;
    }
    if let Some(v) = batch_zstd_min_items {
        cfg.batch_zstd_min_items = v;
    }
    set_runtime_tuning_config(cfg).map_err(py_err_from)?;
    runtime_tuning_to_pydict(py, cfg)
}
