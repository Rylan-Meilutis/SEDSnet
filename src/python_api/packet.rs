//! The `Packet` class and the module-level packet helpers.

use super::*;

/// Python-visible wrapper around `Packet`.
///
/// Constructed indirectly via:
/// - `unpack_packet_py`
/// - `make_packet`
/// - callbacks (router handlers)
#[pyclass(name = "Packet")]
pub struct PyPacket {
    pub(crate) inner: Packet,
}

impl_py_vec_accessors! {
    data_as_u8   -> u8;   "Decode payload as `Vec<u8>` for unsigned byte arrays.";
    data_as_u16  -> u16;  "Decode payload as `Vec<u16>` for unsigned 16-bit arrays.";
    data_as_u32  -> u32;  "Decode payload as `Vec<u32>` for unsigned 32-bit arrays.";
    data_as_u64  -> u64;  "Decode payload as `Vec<u64>` for unsigned 64-bit arrays.";

    data_as_i8   -> i8;   "Decode payload as `Vec<i8>` for signed 8-bit arrays.";
    data_as_i16  -> i16;  "Decode payload as `Vec<i16>` for signed 16-bit arrays.";
    data_as_i32  -> i32;  "Decode payload as `Vec<i32>` for signed 32-bit arrays.";
    data_as_i64  -> i64;  "Decode payload as `Vec<i64>` for signed 64-bit arrays.";

    data_as_f32  -> f32;  "Decode payload as `Vec<f32>` for float32 arrays.";
    data_as_f64  -> f64;  "Decode payload as `Vec<f64>` for float64 arrays.";

    data_as_bool -> bool; "Decode payload as `Vec<bool>` for boolean arrays.";
}

#[pymethods]
impl PyPacket {
    /// DataType as an integer (see `DataType` IntEnum).
    #[getter]
    fn ty(&self) -> u32 {
        self.inner.data_type().as_u32()
    }

    /// Declared data size for the packet payload, in bytes.
    #[getter]
    fn data_size(&self) -> usize {
        self.inner.data_size()
    }

    /// Sender identifier as a UTF-8 string.
    #[getter]
    fn sender(&self) -> String {
        self.inner.sender().to_string()
    }

    /// Endpoints as integer IDs (see `DataEndpoint` IntEnum).
    #[getter]
    fn endpoints(&self) -> Vec<u32> {
        self.inner.endpoints().iter().map(|e| e.as_u32()).collect()
    }

    /// Packet timestamp in milliseconds (source-defined semantics).
    #[getter]
    fn timestamp_ms(&self) -> u64 {
        self.inner.timestamp()
    }

    /// Network time-base epoch of the timestamp (0 until network time was
    /// first stepped). Order one sender's packets by (time_epoch, timestamp_ms).
    #[getter]
    fn time_epoch(&self) -> u16 {
        self.inner.time_epoch()
    }

    /// Raw payload bytes.
    #[getter]
    fn payload<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.payload())
    }

    /// Decode payload as a UTF-8 string for `DataType::String`.
    fn data_as_string(&self) -> PyResult<String> {
        self.inner.data_as_string().map_err(py_err_from)
    }

    /// Human-readable header string (no payload).
    fn header_string(&self) -> String {
        self.inner.header_string()
    }

    /// Full human-readable representation (header + payload summary).
    fn __str__(&self) -> String {
        self.inner.to_string()
    }

    /// Wire size in bytes when packed.
    fn wire_size(&self) -> usize {
        packet_wire_size(&self.inner)
    }

    /// Pack to wire format bytes.
    fn pack<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let bytes = pack_packet(&self.inner);
        Ok(PyBytes::new(py, &bytes))
    }
}

#[pyfunction]
/// Unpacks wire bytes into a `PyPacket` instance.
pub fn unpack_packet_py(py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let bytes: &[u8] = data.extract()?;
    let pkt = unpack_packet(bytes).map_err(py_err_from)?;
    if let Err(e) = pkt.validate() {
        return Err(py_err_from(e));
    }
    Ok(Py::new(py, PyPacket { inner: pkt })?.into_any())
}

#[pyfunction]
/// Peeks the packet envelope from wire bytes and returns a Python dictionary summary.
pub fn peek_header_py(py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let bytes: &[u8] = data.extract()?;
    let env = peek_envelope(bytes).map_err(py_err_from)?;

    let out = PyDict::new(py);
    out.set_item("ty", env.ty.as_u32())?;
    out.set_item("sender", env.sender.as_ref())?;
    out.set_item(
        "endpoints",
        env.endpoints
            .iter()
            .map(|e| e.as_u32())
            .collect::<Vec<u32>>(),
    )?;
    out.set_item("timestamp_ms", env.timestamp_ms)?;
    Ok(out.unbind().into_any())
}

#[pyfunction]
#[pyo3(signature = (ty, sender, endpoints, timestamp_ms, payload))]
/// Builds a `PyPacket` from explicit packet fields supplied by Python.
pub fn make_packet(
    py: Python<'_>,
    ty: u32,
    sender: &str,
    endpoints: Vec<u32>,
    timestamp_ms: u64,
    payload: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let ty = dtype_from_u32(ty).map_err(py_err_from)?;

    let eps: Vec<DataEndpoint> = endpoints
        .into_iter()
        .map(|e| endpoint_from_u32(e).map_err(py_err_from))
        .collect::<Result<_, _>>()?;

    let mut buf: Vec<u8> = payload.extract()?;

    normalize_u8_payload_for_type(ty, &mut buf);

    let payload_arc = AArc::<[u8]>::from(buf);

    let pkt = Packet::new(ty, &eps, sender, timestamp_ms, payload_arc).map_err(py_err_from)?;

    Ok(Py::new(py, PyPacket { inner: pkt })?.into_any())
}
