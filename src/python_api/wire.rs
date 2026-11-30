//! Module-level schema policy, frame validation and compact bundle helpers
//! that mirror the C `seds_dtype_*`, `seds_pkt_validate_packed`,
//! `seds_compact_bundle_*` and `seds_frame_priority` calls.

use super::*;

/// Change a registered type's E2E policy (`E2E_PREFER_OFF`, `E2E_PREFER_ON`,
/// `E2E_REQUIRE_ON`). Same codes as C `seds_dtype_set_e2e_encryption_policy`.
#[pyfunction(name = "set_data_type_e2e_encryption_policy")]
pub fn set_data_type_e2e_encryption_policy_py(ty: u32, policy: u8) -> PyResult<()> {
    let policy = e2e_encryption_policy_from_code(policy)
        .ok_or_else(|| PyValueError::new_err("bad e2e_encryption policy"))?;
    crate::config::set_data_type_e2e_encryption_policy(DataType(ty), policy).map_err(py_err_from)
}

/// Signed scheduling class: < 0 urgent, >= 0 ordinary. False when the urgent
/// table is full.
#[pyfunction(name = "set_data_type_scheduling_class")]
pub fn set_data_type_scheduling_class_py(ty: u32, scheduling_class: i8) -> bool {
    crate::set_type_scheduling_class(DataType(ty), scheduling_class)
}

/// Fixed payload size of a static type, 0 for dynamic types (C
/// `seds_dtype_expected_size`).
#[pyfunction(name = "data_type_expected_size")]
pub fn data_type_expected_size_py(ty: u32) -> PyResult<usize> {
    let ty = dtype_from_u32(ty).map_err(py_err_from)?;
    Ok(fixed_payload_size_if_static(ty).unwrap_or(0))
}

/// Raise unless `data` is a valid canonical frame (C `seds_pkt_validate_packed`).
#[pyfunction(name = "validate_packed")]
pub fn validate_packed_py(data: &[u8]) -> PyResult<()> {
    let pkt = unpack_packet(data).map_err(|_| py_err_from(TelemetryError::Unpack("bad packet")))?;
    pkt.validate().map_err(py_err_from)
}

/// Background operations refused by the memory admission probe so far.
#[pyfunction(name = "memory_admission_rejected")]
pub fn memory_admission_rejected_py() -> usize {
    crate::memory_admission::rejected_operations()
}

/// Order two network stamps (epoch first, then milliseconds): -1, 0 or 1,
/// like C `seds_stamp_cmp`.
#[pyfunction(name = "stamp_cmp")]
pub fn stamp_cmp_py(a_epoch: u16, a_ms: u64, b_epoch: u16, b_ms: u64) -> i32 {
    match (a_epoch, a_ms).cmp(&(b_epoch, b_ms)) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

/// Upper bound in microseconds for a 7-bit time sync error code; None for 127
/// (unknown). C `seds_timesync_error_code_us` returns UINT32_MAX there.
#[cfg(feature = "timesync")]
#[pyfunction(name = "timesync_error_code_us")]
pub fn timesync_error_code_us_py(code: u8) -> Option<u32> {
    let ns = crate::timesync_discipline::decode_error_code(code);
    (ns != u64::MAX).then(|| (ns / 1_000).min(u64::from(u32::MAX - 1)) as u32)
}

#[cfg(feature = "compact-bundle")]
mod bundle {
    use super::*;

    /// True when `frame` may join a compact bundle (canonical, CRC-valid, unsealed).
    #[pyfunction(name = "compact_bundle_frame_ok")]
    pub fn compact_bundle_frame_ok_py(frame: &[u8]) -> bool {
        !frame.is_empty() && crate::wire_bundle::frame_bundleable(frame)
    }

    /// Pack frames, in order, into one bundle.
    #[pyfunction(name = "compact_bundle_pack")]
    pub fn compact_bundle_pack_py<'py>(
        py: Python<'py>,
        frames: Vec<Vec<u8>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        if frames.is_empty() || frames.len() > crate::wire_bundle::MAX_BUNDLE_RECORDS {
            return Err(py_err_from(TelemetryError::BadArg));
        }
        let slices: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        let bundle = crate::wire_bundle::pack_bundle(&slices)
            .map_err(|_| py_err_from(TelemetryError::BadArg))?;
        Ok(PyBytes::new(py, &bundle))
    }

    /// Pack frames into one bundle of at most `budget` bytes, stopping at the
    /// first frame that does not fit. Returns `(bundle or None, frames_packed)`.
    #[pyfunction(name = "compact_bundle_pack_budget")]
    #[pyo3(signature = (frames, budget, record_crc=false))]
    pub fn compact_bundle_pack_budget_py<'py>(
        py: Python<'py>,
        frames: Vec<Vec<u8>>,
        budget: usize,
        record_crc: bool,
    ) -> PyResult<(Option<Bound<'py, PyBytes>>, usize)> {
        let mut writer = crate::wire_bundle::BundleWriter::new(budget, record_crc);
        for frame in &frames {
            if !writer.try_push(frame).map_err(py_err_from)? {
                break;
            }
        }
        let packed = writer.count();
        Ok((writer.finish().map(|b| PyBytes::new(py, &b)), packed))
    }

    /// Verify a bundle and return its rebuilt canonical frames.
    #[pyfunction(name = "compact_bundle_unpack")]
    pub fn compact_bundle_unpack_py<'py>(
        py: Python<'py>,
        bundle: &[u8],
    ) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        let frames = crate::wire_bundle::unpack_bundle_frames(bundle).map_err(py_err_from)?;
        Ok(frames.iter().map(|f| PyBytes::new(py, f)).collect())
    }

    /// Transport priority of a canonical frame (0..=255), None when unknown.
    #[pyfunction(name = "frame_priority")]
    pub fn frame_priority_py(frame: &[u8]) -> Option<u8> {
        crate::wire_bundle::frame_priority(frame)
    }

    /// Set the shared ordered node-name table for compact bundles. Call once at
    /// start-up; like C `seds_set_node_table` the table lives for the process.
    #[pyfunction(name = "set_node_table")]
    pub fn set_node_table_py(names: Vec<String>) -> PyResult<()> {
        if names.is_empty() || names.len() > 64 {
            return Err(py_err_from(TelemetryError::BadArg));
        }
        let table: Vec<&'static str> = names
            .into_iter()
            .map(|name| &*Box::leak(name.into_boxed_str()))
            .collect();
        crate::wire_bundle::set_node_table(Box::leak(table.into_boxed_slice()));
        Ok(())
    }
}

pub(super) fn add_wire_api(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(set_data_type_e2e_encryption_policy_py, m)?)?;
    m.add_function(wrap_pyfunction!(set_data_type_scheduling_class_py, m)?)?;
    m.add_function(wrap_pyfunction!(data_type_expected_size_py, m)?)?;
    m.add_function(wrap_pyfunction!(validate_packed_py, m)?)?;
    m.add_function(wrap_pyfunction!(memory_admission_rejected_py, m)?)?;
    m.add_function(wrap_pyfunction!(stamp_cmp_py, m)?)?;
    #[cfg(feature = "timesync")]
    m.add_function(wrap_pyfunction!(timesync_error_code_us_py, m)?)?;
    #[cfg(feature = "compact-bundle")]
    {
        m.add_function(wrap_pyfunction!(bundle::compact_bundle_frame_ok_py, m)?)?;
        m.add_function(wrap_pyfunction!(bundle::compact_bundle_pack_py, m)?)?;
        m.add_function(wrap_pyfunction!(bundle::compact_bundle_pack_budget_py, m)?)?;
        m.add_function(wrap_pyfunction!(bundle::compact_bundle_unpack_py, m)?)?;
        m.add_function(wrap_pyfunction!(bundle::frame_priority_py, m)?)?;
        m.add_function(wrap_pyfunction!(bundle::set_node_table_py, m)?)?;
    }
    Ok(())
}
