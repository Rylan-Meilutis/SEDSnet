//! `Router` transmit, receive, logging and queue processing.

use super::*;

#[pymethods]
impl PyRouter {
    fn transmit_message(&self, _py: Python<'_>, packet: &Bound<'_, PyAny>) -> PyResult<()> {
        let pkt_ref: PyRef<PyPacket> = packet.extract()?;

        let rtr = self.inner.as_ref();

        rtr.tx(pkt_ref.inner.clone()).map_err(py_err_from)
    }

    fn transmit_message_queue(&self, _py: Python<'_>, packet: &Bound<'_, PyAny>) -> PyResult<()> {
        let pkt_ref: PyRef<PyPacket> = packet.extract()?;

        let rtr = self.inner.as_ref();

        rtr.tx_queue(pkt_ref.inner.clone()).map_err(py_err_from)
    }

    fn transmit_packed_message(&self, _py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<()> {
        let bytes: &[u8] = data.extract()?;
        let arc: AArc<[u8]> = AArc::from(bytes);

        let rtr = self.inner.as_ref();

        rtr.tx_packed(arc).map_err(py_err_from)
    }

    fn transmit_packed_message_queue(
        &self,
        _py: Python<'_>,
        data: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let bytes: &[u8] = data.extract()?;
        let arc: AArc<[u8]> = AArc::from(bytes);

        let rtr = self.inner.as_ref();

        rtr.tx_packed_queue(arc).map_err(py_err_from)
    }

    fn receive_packed(&self, _py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<()> {
        let bytes: &[u8] = data.extract()?;
        let rtr = self.inner.as_ref();
        rtr.rx_packed(bytes).map_err(py_err_from)
    }

    fn receive_packet(&self, _py: Python<'_>, packet: &Bound<'_, PyAny>) -> PyResult<()> {
        let pkt_ref: PyRef<PyPacket> = packet.extract()?;
        let rtr = self.inner.as_ref();
        rtr.rx(&pkt_ref.inner).map_err(py_err_from)
    }

    // ------------------------------------------------------------------------
    //  Side-aware RX (explicit ingress side)
    // ------------------------------------------------------------------------

    fn receive_packed_from_side(
        &self,
        _py: Python<'_>,
        side_id: u32,
        data: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let bytes: &[u8] = data.extract()?;
        let rtr = self.inner.as_ref();
        rtr.rx_packed_from_side(bytes, side_id as usize)
            .map_err(py_err_from)
    }

    fn receive_packed_queue(&self, _py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<()> {
        let bytes: &[u8] = data.extract()?;
        let rtr = self.inner.as_ref();
        rtr.rx_packed_queue(bytes).map_err(py_err_from)
    }

    fn receive_packet_queue(&self, _py: Python<'_>, packet: &Bound<'_, PyAny>) -> PyResult<()> {
        let pkt_ref: PyRef<PyPacket> = packet.extract()?;
        let rtr = self.inner.as_ref();
        rtr.rx_queue(pkt_ref.inner.clone()).map_err(py_err_from)
    }

    fn receive_packed_queue_from_side(
        &self,
        _py: Python<'_>,
        side_id: u32,
        data: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let bytes: &[u8] = data.extract()?;
        let rtr = self.inner.as_ref();
        rtr.rx_packed_queue_from_side(bytes, side_id as usize)
            .map_err(py_err_from)
    }

    fn receive_packet_from_side(
        &self,
        _py: Python<'_>,
        side_id: u32,
        packet: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let pkt_ref: PyRef<PyPacket> = packet.extract()?;
        let rtr = self.inner.as_ref();
        rtr.rx_from_side(&pkt_ref.inner, side_id as usize)
            .map_err(py_err_from)
    }

    fn receive_packet_queue_from_side(
        &self,
        _py: Python<'_>,
        side_id: u32,
        packet: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let pkt_ref: PyRef<PyPacket> = packet.extract()?;
        let rtr = self.inner.as_ref();
        rtr.rx_queue_from_side(pkt_ref.inner.clone(), side_id as usize)
            .map_err(py_err_from)
    }

    // ------------------------------------------------------------------------
    //  Logging
    // ------------------------------------------------------------------------

    #[pyo3(signature = (ty, data, timestamp_ms=None, queue=false))]
    fn log_bytes(
        &self,
        _py: Python<'_>,
        ty: u32,
        data: &Bound<'_, PyAny>,
        timestamp_ms: Option<u64>,
        queue: bool,
    ) -> PyResult<()> {
        let ty = dtype_from_u32(ty).map_err(py_err_from)?;
        let mut buf: Vec<u8> = data.extract::<&[u8]>()?.to_vec();

        normalize_u8_payload_for_type(ty, &mut buf);
        with_router(&self.inner, |rtr| {
            dispatch_log_slice::<u8>(rtr, ty, timestamp_ms, queue, &buf)
        })
    }

    #[pyo3(signature = (ty, values, timestamp_ms=None, queue=false))]
    fn log_f32(
        &self,
        _py: Python<'_>,
        ty: u32,
        values: &Bound<'_, PyAny>,
        timestamp_ms: Option<u64>,
        queue: bool,
    ) -> PyResult<()> {
        let ty = dtype_from_u32(ty).map_err(py_err_from)?;
        let mut vals: Vec<f32> = values.extract()?;

        normalize_f32_payload_for_type(ty, &mut vals)?;
        with_router(&self.inner, |rtr| {
            dispatch_log_slice::<f32>(rtr, ty, timestamp_ms, queue, &vals)
        })
    }

    #[allow(clippy::too_many_arguments)] // PyO3 method: `self` and `py` are not Python-visible
    #[pyo3(signature = (ty, data, elem_size, elem_kind, timestamp_ms=None, queue=false))]
    fn log(
        &self,
        py: Python<'_>,
        ty: u32,
        data: &Bound<'_, PyAny>,
        elem_size: usize,
        elem_kind: u32,
        timestamp_ms: Option<u64>,
        queue: bool,
    ) -> PyResult<()> {
        if !(elem_size == 1 || elem_size == 2 || elem_size == 4 || elem_size == 8) {
            return Err(PyValueError::new_err("elem_size must be 1,2,4,8"));
        }
        let ty = dtype_from_u32(ty).map_err(py_err_from)?;

        let mut bytes: Vec<u8> = if let Ok(b) = data.extract::<&[u8]>() {
            b.to_vec()
        } else if let Ok(py_str) = data.cast::<pyo3::types::PyString>() {
            py_str.extract::<String>()?.into_bytes()
        } else {
            let builtins = PyModule::import(py, "builtins")?;
            match builtins.call_method1("bytes", (data.clone(),)) {
                Ok(pybytes) => pybytes.extract::<Vec<u8>>()?,
                Err(_) => {
                    let mv = builtins.getattr("memoryview")?.call1((data.clone(),))?;
                    let itemsize: usize = mv.getattr("itemsize")?.extract()?;
                    let mv_bytes = if itemsize != 1 {
                        mv.call_method1("cast", ("B",))?
                    } else {
                        mv
                    };
                    let pybytes = mv_bytes.call_method0("tobytes")?;
                    pybytes.extract::<Vec<u8>>()?
                }
            }
        };

        normalize_u8_payload_for_type(ty, &mut bytes);

        let ts = timestamp_ms;

        if elem_size == 1 && elem_kind == EK_UNSIGNED {
            return with_router(&self.inner, |rtr| {
                dispatch_log_slice::<u8>(rtr, ty, ts, queue, &bytes)
            });
        }

        macro_rules! finish_with {
            ($T:ty) => {{
                let cnt = bytes.len() / elem_size;
                if cnt == 0 || bytes.len() % elem_size != 0 {
                    return Err(PyValueError::new_err(
                        "buffer length not divisible by elem_size",
                    ));
                }
                let mut v: Vec<$T> = Vec::with_capacity(cnt);
                vectorize_data::<$T>(bytes.as_ptr(), cnt, elem_size, &mut v)
                    .map_err(|_| PyValueError::new_err("vectorize failed"))?;
                with_router(&self.inner, |rtr| {
                    dispatch_log_slice::<$T>(rtr, ty, ts, queue, &v)
                })
            }};
        }

        match (elem_kind, elem_size) {
            (EK_UNSIGNED, 2) => finish_with!(u16),
            (EK_UNSIGNED, 4) => finish_with!(u32),
            (EK_UNSIGNED, 8) => finish_with!(u64),

            (EK_SIGNED, 1) => finish_with!(i8),
            (EK_SIGNED, 2) => finish_with!(i16),
            (EK_SIGNED, 4) => finish_with!(i32),
            (EK_SIGNED, 8) => finish_with!(i64),

            (EK_FLOAT, 4) => finish_with!(f32),
            (EK_FLOAT, 8) => finish_with!(f64),

            _ => Err(PyValueError::new_err(
                "unsupported elem_kind/elem_size combination",
            )),
        }
    }
}

#[pymethods]
impl PyRouter {
    fn process_send_queue(&self) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.process_tx_queue().map_err(py_err_from)
    }

    fn process_received_queue(&self) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.process_rx_queue().map_err(py_err_from)
    }

    fn process_all_queues(&self) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.process_all_queues().map_err(py_err_from)
    }

    fn clear_rx_queue(&self) {
        self.inner.clear_rx_queue();
    }

    fn clear_tx_queue(&self) {
        self.inner.clear_tx_queue();
    }

    fn clear_queues(&self) {
        self.inner.clear_queues();
    }

    fn process_tx_queue_with_timeout(&self, timeout_ms: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.process_tx_queue_with_timeout(timeout_ms)
            .map_err(py_err_from)
    }

    fn process_rx_queue_with_timeout(&self, timeout_ms: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.process_rx_queue_with_timeout(timeout_ms)
            .map_err(py_err_from)
    }

    fn process_all_queues_with_timeout(&self, timeout_ms: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.process_all_queues_with_timeout(timeout_ms)
            .map_err(py_err_from)
    }

    fn periodic(&self, timeout_ms: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.periodic(timeout_ms).map_err(py_err_from)
    }

    fn periodic_no_timesync(&self, timeout_ms: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.periodic_no_timesync(timeout_ms).map_err(py_err_from)
    }
}
