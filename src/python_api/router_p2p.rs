//! `Router` P2P service ports, messages and streams.

use super::*;

#[pymethods]
impl PyRouter {
    fn resolve_hostname(&self, py: Python<'_>, hostname: &str) -> PyResult<Option<Py<PyAny>>> {
        let rtr = self.inner.as_ref();
        let Some(entry) = rtr.resolve_hostname(hostname) else {
            return Ok(None);
        };
        let out = PyDict::new(py);
        out.set_item("hostname", entry.hostname.as_ref())?;
        out.set_item("address", entry.address)?;
        out.set_item("requested_address", entry.requested_address)?;
        out.set_item("birth_ms", entry.birth_ms)?;
        out.set_item("owner_hash", entry.owner_hash)?;
        Ok(Some(out.into()))
    }

    fn send_p2p_to_hostname(
        &self,
        hostname: &str,
        dst_port: u16,
        src_port: u16,
        payload: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let bytes: &[u8] = payload.extract()?;
        let rtr = self.inner.as_ref();
        rtr.send_p2p_to_hostname(hostname, dst_port, src_port, bytes)
            .map_err(py_err_from)
    }

    fn send_p2p_to_address(
        &self,
        address: u32,
        dst_port: u16,
        src_port: u16,
        payload: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let bytes: &[u8] = payload.extract()?;
        let rtr = self.inner.as_ref();
        rtr.send_p2p_to_address(address, dst_port, src_port, bytes)
            .map_err(py_err_from)
    }

    fn bind_p2p_port(&mut self, py: Python<'_>, port: u16, callback: Py<PyAny>) -> PyResult<()> {
        let cb_keep = callback.clone_ref(py);
        let cb_for_closure = cb_keep.clone_ref(py);
        let rtr = self.inner.as_ref();
        rtr.bind_p2p_port(port, move |msg| {
            Python::attach(|py| {
                let meta = PyDict::new(py);
                meta.set_item("source_hostname", msg.source_hostname)
                    .map_err(|_| TelemetryError::Io("p2p metadata"))?;
                meta.set_item("source_address", msg.source_address)
                    .map_err(|_| TelemetryError::Io("p2p metadata"))?;
                meta.set_item("source_port", msg.source_port)
                    .map_err(|_| TelemetryError::Io("p2p metadata"))?;
                meta.set_item("destination_port", msg.destination_port)
                    .map_err(|_| TelemetryError::Io("p2p metadata"))?;
                let payload = PyBytes::new(py, msg.payload);
                match cb_for_closure.call1(py, (&meta, &payload)) {
                    Ok(_) => Ok(()),
                    Err(err) => {
                        err.restore(py);
                        Err(TelemetryError::Io("p2p handler error"))
                    }
                }
            })
        })
        .map_err(py_err_from)?;
        self._p2p_cbs.push(cb_keep);
        Ok(())
    }

    fn clear_p2p_port(&self, port: u16) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.clear_p2p_port(port);
        Ok(())
    }

    fn bind_p2p_stream_port(
        &mut self,
        py: Python<'_>,
        port: u16,
        callback: Py<PyAny>,
    ) -> PyResult<()> {
        let cb_keep = callback.clone_ref(py);
        let cb_for_closure = cb_keep.clone_ref(py);
        let rtr = self.inner.as_ref();
        rtr.bind_p2p_stream_port(port, move |event| {
            Python::attach(|py| {
                let meta = PyDict::new(py);
                meta.set_item("kind", format!("{:?}", event.kind))
                    .map_err(|_| TelemetryError::Io("p2p stream metadata"))?;
                meta.set_item("stream_id", event.stream_id)
                    .map_err(|_| TelemetryError::Io("p2p stream metadata"))?;
                meta.set_item("peer_stream_id", event.peer_stream_id)
                    .map_err(|_| TelemetryError::Io("p2p stream metadata"))?;
                meta.set_item("sequence", event.sequence)
                    .map_err(|_| TelemetryError::Io("p2p stream metadata"))?;
                meta.set_item("peer_hostname", event.peer_hostname)
                    .map_err(|_| TelemetryError::Io("p2p stream metadata"))?;
                meta.set_item("peer_address", event.peer_address)
                    .map_err(|_| TelemetryError::Io("p2p stream metadata"))?;
                meta.set_item("local_port", event.local_port)
                    .map_err(|_| TelemetryError::Io("p2p stream metadata"))?;
                meta.set_item("peer_port", event.peer_port)
                    .map_err(|_| TelemetryError::Io("p2p stream metadata"))?;
                let payload = PyBytes::new(py, event.payload);
                match cb_for_closure.call1(py, (&meta, &payload)) {
                    Ok(_) => Ok(()),
                    Err(err) => {
                        err.restore(py);
                        Err(TelemetryError::Io("p2p stream handler error"))
                    }
                }
            })
        })
        .map_err(py_err_from)?;
        self._p2p_cbs.push(cb_keep);
        Ok(())
    }

    fn clear_p2p_stream_port(&self, port: u16) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.clear_p2p_stream_port(port);
        Ok(())
    }

    fn open_p2p_stream_to_hostname(
        &self,
        hostname: &str,
        dst_port: u16,
        src_port: u16,
    ) -> PyResult<u32> {
        let rtr = self.inner.as_ref();
        rtr.open_p2p_stream_to_hostname(hostname, dst_port, src_port)
            .map_err(py_err_from)
    }

    fn open_p2p_stream_to_address(
        &self,
        address: u32,
        dst_port: u16,
        src_port: u16,
    ) -> PyResult<u32> {
        let rtr = self.inner.as_ref();
        rtr.open_p2p_stream_to_address(address, dst_port, src_port)
            .map_err(py_err_from)
    }

    fn send_p2p_stream(&self, stream_id: u32, payload: &Bound<'_, PyAny>) -> PyResult<()> {
        let bytes: &[u8] = payload.extract()?;
        let rtr = self.inner.as_ref();
        rtr.send_p2p_stream(stream_id, bytes).map_err(py_err_from)
    }

    fn close_p2p_stream(&self, stream_id: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.close_p2p_stream(stream_id).map_err(py_err_from)
    }

    fn reset_p2p_stream(&self, stream_id: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.reset_p2p_stream(stream_id).map_err(py_err_from)
    }

    // ------------------------------------------------------------------------
    //  Side registration
    // ------------------------------------------------------------------------
}
