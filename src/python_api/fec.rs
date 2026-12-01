//! Packet FEC (feature `fec`): side parameters and counters on `Router` and
//! `Relay`, and the standalone `FecEncoder` / `FecDecoder` codec for
//! application writers (radio bundle writers). Names follow the C API.

use super::*;
use crate::fec::{FecDecoder, FecEncoder, FecParams, FecStats};

fn params(k: u8, r: u8, flush_ms: u32, window: u8, adaptive: bool) -> FecParams {
    FecParams {
        k,
        r,
        flush_ms,
        window,
        adaptive,
    }
}

fn params_dict<'py>(py: Python<'py>, p: FecParams) -> PyResult<Bound<'py, PyDict>> {
    let out = PyDict::new(py);
    out.set_item("k", p.k)?;
    out.set_item("r", p.r)?;
    out.set_item("flush_ms", p.flush_ms)?;
    out.set_item("window", p.window)?;
    out.set_item("adaptive", p.adaptive)?;
    Ok(out)
}

fn stats_dict<'py>(py: Python<'py>, s: FecStats) -> PyResult<Bound<'py, PyDict>> {
    let out = PyDict::new(py);
    out.set_item("protected_frames", s.protected_frames)?;
    out.set_item("repair_frames_sent", s.repair_frames_sent)?;
    out.set_item("repair_bytes_sent", s.repair_bytes_sent)?;
    out.set_item("repair_frames_received", s.repair_frames_received)?;
    out.set_item("recovered_frames", s.recovered_frames)?;
    out.set_item("unrecoverable_blocks", s.unrecoverable_blocks)?;
    let loss = (s.loss_permille != crate::fec::FEC_LOSS_UNKNOWN).then_some(s.loss_permille);
    out.set_item("loss_permille", loss)?;
    out.set_item("active_repairs", s.active_repairs)?;
    Ok(out)
}

fn bytes_list<'py>(py: Python<'py>, frames: Vec<Vec<u8>>) -> Vec<Bound<'py, PyBytes>> {
    frames.iter().map(|f| PyBytes::new(py, f)).collect()
}

fn collect(
    f: impl FnOnce(&mut dyn FnMut(&[u8]) -> TelemetryResult<()>) -> TelemetryResult<()>,
) -> PyResult<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    f(&mut |b: &[u8]| {
        out.push(b.to_vec());
        Ok(())
    })
    .map_err(py_err_from)?;
    Ok(out)
}

#[pymethods]
impl PyRouter {
    /// Router-wide off switch for sending repairs (on by default); receiving
    /// is unaffected (C `seds_router_set_fec_enabled`).
    fn set_fec_enabled(&self, enabled: bool) {
        self.inner.set_fec_enabled(enabled)
    }

    /// Whether the router sends repairs at all.
    fn fec_enabled(&self) -> bool {
        self.inner.fec_enabled()
    }

    /// Set the FEC repairs a side sends (C `seds_router_set_side_fec`);
    /// `r = 0` turns them off, `k = 0, r = 1, adaptive = True`
    /// (`**FEC_PARAMS_AUTO`) restores the default.
    #[pyo3(signature = (side_id, k, r, flush_ms=0, window=0, adaptive=false))]
    fn set_side_fec(
        &self,
        side_id: u32,
        k: u8,
        r: u8,
        flush_ms: u32,
        window: u8,
        adaptive: bool,
    ) -> PyResult<()> {
        self.inner
            .set_side_fec(side_id as usize, params(k, r, flush_ms, window, adaptive))
            .map_err(py_err_from)
    }

    /// The FEC parameters of a side as a dict.
    fn side_fec<'py>(&self, py: Python<'py>, side_id: u32) -> PyResult<Bound<'py, PyDict>> {
        params_dict(
            py,
            self.inner.side_fec(side_id as usize).map_err(py_err_from)?,
        )
    }

    /// FEC counters of a side; `loss_permille` is `None` until measured.
    fn fec_side_stats<'py>(&self, py: Python<'py>, side_id: u32) -> PyResult<Bound<'py, PyDict>> {
        stats_dict(
            py,
            self.inner
                .fec_side_stats(side_id as usize)
                .map_err(py_err_from)?,
        )
    }

    /// Measured loss (per mille) for an adaptive side; `None` clears it.
    #[pyo3(signature = (side_id, loss_permille=None))]
    fn set_side_fec_loss_hint(&self, side_id: u32, loss_permille: Option<u16>) -> PyResult<()> {
        self.inner
            .set_side_fec_loss_hint(side_id as usize, loss_permille)
            .map_err(py_err_from)
    }

    /// Protect a frame the application wrote to the side (a compact bundle);
    /// returns the repairs to send right after it.
    fn fec_protect_frame<'py>(
        &self,
        py: Python<'py>,
        side_id: u32,
        frame: &[u8],
    ) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        let frames = collect(|emit| self.inner.fec_protect_frame(side_id as usize, frame, emit))?;
        Ok(bytes_list(py, frames))
    }

    /// Repairs of the side's open block once past `flush_ms` (always with
    /// `force`); call at the end of a radio turn.
    #[pyo3(signature = (side_id, force=false))]
    fn fec_flush_side<'py>(
        &self,
        py: Python<'py>,
        side_id: u32,
        force: bool,
    ) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        let frames = collect(|emit| self.inner.fec_flush_side(side_id as usize, force, emit))?;
        Ok(bytes_list(py, frames))
    }
}

#[pymethods]
impl PyRelay {
    /// See `Router.set_fec_enabled`.
    fn set_fec_enabled(&self, enabled: bool) {
        self.inner.set_fec_enabled(enabled)
    }

    /// See `Router.fec_enabled`.
    fn fec_enabled(&self) -> bool {
        self.inner.fec_enabled()
    }

    /// See `Router.set_side_fec`.
    #[pyo3(signature = (side_id, k, r, flush_ms=0, window=0, adaptive=false))]
    fn set_side_fec(
        &self,
        side_id: u32,
        k: u8,
        r: u8,
        flush_ms: u32,
        window: u8,
        adaptive: bool,
    ) -> PyResult<()> {
        self.inner
            .set_side_fec(side_id as usize, params(k, r, flush_ms, window, adaptive))
            .map_err(py_err_from)
    }

    /// See `Router.side_fec`.
    fn side_fec<'py>(&self, py: Python<'py>, side_id: u32) -> PyResult<Bound<'py, PyDict>> {
        params_dict(
            py,
            self.inner.side_fec(side_id as usize).map_err(py_err_from)?,
        )
    }

    /// See `Router.fec_side_stats`.
    fn fec_side_stats<'py>(&self, py: Python<'py>, side_id: u32) -> PyResult<Bound<'py, PyDict>> {
        stats_dict(
            py,
            self.inner
                .fec_side_stats(side_id as usize)
                .map_err(py_err_from)?,
        )
    }

    /// See `Router.set_side_fec_loss_hint`.
    #[pyo3(signature = (side_id, loss_permille=None))]
    fn set_side_fec_loss_hint(&self, side_id: u32, loss_permille: Option<u16>) -> PyResult<()> {
        self.inner
            .set_side_fec_loss_hint(side_id as usize, loss_permille)
            .map_err(py_err_from)
    }

    /// See `Router.fec_protect_frame`.
    fn fec_protect_frame<'py>(
        &self,
        py: Python<'py>,
        side_id: u32,
        frame: &[u8],
    ) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        let frames = collect(|emit| self.inner.fec_protect_frame(side_id as usize, frame, emit))?;
        Ok(bytes_list(py, frames))
    }

    /// See `Router.fec_flush_side`.
    #[pyo3(signature = (side_id, force=false))]
    fn fec_flush_side<'py>(
        &self,
        py: Python<'py>,
        side_id: u32,
        force: bool,
    ) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        let frames = collect(|emit| self.inner.fec_flush_side(side_id as usize, force, emit))?;
        Ok(bytes_list(py, frames))
    }
}

/// Standalone FEC sender (C `seds_fec_encoder_*`).
#[pyclass(name = "FecEncoder")]
pub struct PyFecEncoder {
    inner: FecEncoder,
}

#[pymethods]
impl PyFecEncoder {
    #[new]
    #[pyo3(signature = (k, r, flush_ms=0, window=0, adaptive=false))]
    fn new(k: u8, r: u8, flush_ms: u32, window: u8, adaptive: bool) -> PyResult<Self> {
        let p = params(k, r, flush_ms, window, adaptive);
        if !p.validate() {
            return Err(py_err_from(TelemetryError::BadArg));
        }
        Ok(Self {
            inner: FecEncoder::new(p),
        })
    }

    /// Add a frame just sent; `True` when its block is full (emit now).
    #[pyo3(signature = (frame, now_ms=0))]
    fn protect(&mut self, frame: &[u8], now_ms: u64) -> bool {
        self.inner.protect(frame, now_ms)
    }

    /// Is a partly filled block past its flush deadline?
    fn due(&self, now_ms: u64) -> bool {
        self.inner.due(now_ms)
    }

    /// Close the open block; its repairs, split into pieces of at most
    /// `max_frame` bytes (0 = whole).
    #[pyo3(signature = (max_frame=0))]
    fn emit_repairs<'py>(&mut self, py: Python<'py>, max_frame: usize) -> Vec<Bound<'py, PyBytes>> {
        let mut out = Vec::new();
        let _ = self.inner.emit_repairs_split(max_frame, |b| {
            out.push(b.to_vec());
            Ok::<(), ()>(())
        });
        bytes_list(py, out)
    }

    /// Repairs per block from the next block on.
    fn set_active_repairs(&mut self, r: u8) {
        self.inner.set_active_repairs(r);
    }

    #[getter]
    fn active_repairs(&self) -> u8 {
        self.inner.active_repairs()
    }

    #[getter]
    fn pending(&self) -> u8 {
        self.inner.pending()
    }

    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        stats_dict(py, self.inner.stats())
    }
}

/// Standalone FEC receiver (C `seds_fec_decoder_*`).
#[pyclass(name = "FecDecoder")]
pub struct PyFecDecoder {
    inner: FecDecoder,
}

#[pymethods]
impl PyFecDecoder {
    #[new]
    #[pyo3(signature = (window=0))]
    fn new(window: u8) -> Self {
        Self {
            inner: FecDecoder::new(window),
        }
    }

    /// Record a received source frame whose CRC checked.
    fn accept_source(&mut self, frame: &[u8]) {
        self.inner.accept_source(frame);
    }

    /// Process a repair frame or piece; returns the frames it rebuilt.
    fn accept_repair<'py>(&mut self, py: Python<'py>, frame: &[u8]) -> Vec<Bound<'py, PyBytes>> {
        let mut out = Vec::new();
        self.inner.accept_repair(frame, |f| out.push(f.to_vec()));
        bytes_list(py, out)
    }

    #[getter]
    fn loss_permille(&self) -> Option<u16> {
        self.inner.loss_permille()
    }

    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        stats_dict(py, self.inner.stats())
    }
}

#[pyfunction(name = "fec_is_repair")]
fn fec_is_repair_py(frame: &[u8]) -> bool {
    crate::fec::is_repair(frame)
}

#[pyfunction(name = "fec_adapt_repairs")]
#[pyo3(signature = (base, current, loss_permille=None))]
fn fec_adapt_repairs_py(base: u8, current: u8, loss_permille: Option<u16>) -> u8 {
    crate::fec::adapt_repairs(base, current, loss_permille)
}

/// The AUTO parameters of a link (C `seds_fec_params_for_link`):
/// `max_frame_bytes` 0 = no frame limit, `compact_bundle` = a radio.
#[pyfunction(name = "fec_params_for_link")]
#[pyo3(signature = (max_frame_bytes, compact_bundle=false))]
fn fec_params_for_link_py(
    py: Python<'_>,
    max_frame_bytes: usize,
    compact_bundle: bool,
) -> PyResult<Bound<'_, PyDict>> {
    params_dict(py, FecParams::for_link(max_frame_bytes, compact_bundle))
}

#[pyfunction(name = "fec_max_repairs")]
fn fec_max_repairs_py() -> u8 {
    crate::fec::FEC_MAX_R
}

pub(super) fn add_fec_api(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyFecEncoder>()?;
    m.add_class::<PyFecDecoder>()?;
    m.add_function(wrap_pyfunction!(fec_is_repair_py, m)?)?;
    m.add_function(wrap_pyfunction!(fec_adapt_repairs_py, m)?)?;
    m.add_function(wrap_pyfunction!(fec_max_repairs_py, m)?)?;
    m.add_function(wrap_pyfunction!(fec_params_for_link_py, m)?)?;
    let py = m.py();
    m.add("FEC_PARAMS_OFF", params_dict(py, FecParams::OFF)?)?;
    m.add("FEC_PARAMS_AUTO", params_dict(py, FecParams::AUTO)?)?;
    m.add("FEC_PARAMS_RADIO", params_dict(py, FecParams::RADIO)?)?;
    m.add("FEC_PROBE_BLOCKS", crate::fec::FEC_PROBE_BLOCKS)?;
    m.add("FEC_PROBE_INTERVAL_MS", crate::fec::FEC_PROBE_INTERVAL_MS)?;
    m.add("FEC_REPAIR_MARKER", crate::fec::FEC_REPAIR_MARKER)?;
    m.add(
        "FEC_REPAIR_PIECE_MARKER",
        crate::fec::FEC_REPAIR_PIECE_MARKER,
    )?;
    m.add("FEC_MAX_K", crate::fec::FEC_MAX_K)?;
    m.add("FEC_WIRE_MAX_R", crate::fec::FEC_WIRE_MAX_R)?;
    m.add("FEC_MAX_WINDOW", crate::fec::FEC_MAX_WINDOW)?;
    m.add("LINK_CAPABILITY_FEC", crate::discovery::LINK_CAPABILITY_FEC)?;
    m.add(
        "LINK_CAPABILITY_FEC_DECODE",
        crate::discovery::LINK_CAPABILITY_FEC_DECODE,
    )?;
    Ok(())
}
