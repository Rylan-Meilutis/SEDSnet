//! `Router` discovery, statistics exports and managed/network variables.

use super::*;

#[pymethods]
impl PyRouter {
    fn announce_discovery(&self) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.announce_discovery().map_err(py_err_from)
    }

    fn announce_leave(&self) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.announce_leave().map_err(py_err_from)
    }

    fn poll_discovery(&self) -> PyResult<bool> {
        let rtr = self.inner.as_ref();
        rtr.poll_discovery().map_err(py_err_from)
    }

    fn export_topology(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let rtr = self.inner.as_ref();
        topology_snapshot_to_pydict(py, rtr.export_topology())
    }

    fn client_stats(&self, py: Python<'_>, sender_id: &str) -> PyResult<Option<Py<PyDict>>> {
        let rtr = self.inner.as_ref();
        rtr.client_stats(sender_id)
            .map(|stats| client_stats_snapshot_to_pydict(py, stats))
            .transpose()
    }

    fn export_runtime_stats(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let rtr = self.inner.as_ref();
        runtime_stats_snapshot_to_pydict(py, rtr.export_runtime_stats())
    }

    fn enable_network_variable(&self, ty: u32, can_read: bool, can_write: bool) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.enable_network_variable(
            DataType::try_from_u32(ty).ok_or_else(|| PyValueError::new_err("bad data type"))?,
            NetworkVariablePermissions {
                read: can_read,
                write: can_write,
            },
        )
        .map_err(py_err_from)
    }

    fn on_network_variable_update(
        &mut self,
        py: Python<'_>,
        ty: u32,
        callback: Py<PyAny>,
    ) -> PyResult<()> {
        let cb_keep = callback.clone_ref(py);
        let cb_for_closure = cb_keep.clone_ref(py);
        let rtr = self.inner.as_ref();
        rtr.on_network_variable_update(
            DataType::try_from_u32(ty).ok_or_else(|| PyValueError::new_err("bad data type"))?,
            move |pkt: &Packet| {
                Python::attach(|py| {
                    let arg = Py::new(py, PyPacket { inner: pkt.clone() })
                        .map_err(|_| TelemetryError::Io("network variable update callback"))?;
                    match cb_for_closure.call1(py, (arg,)) {
                        Ok(_) => Ok(()),
                        Err(err) => {
                            err.restore(py);
                            Err(TelemetryError::Io("network variable update callback"))
                        }
                    }
                })
            },
        )
        .map_err(py_err_from)?;
        self._netvar_cbs.push(cb_keep);
        Ok(())
    }

    fn set_network_variable(&self, pkt: &PyPacket) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.set_network_variable(pkt.inner.clone())
            .map_err(py_err_from)
    }

    fn seed_managed_variable(&self, pkt: &PyPacket) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.seed_managed_variable(pkt.inner.clone())
            .map_err(py_err_from)
    }

    /// Forget one cached observation without changing its registration.
    ///
    /// Returns whether a cached value was removed. No refresh request is sent.
    fn invalidate_network_variable_cache(&self, ty: u32) -> PyResult<bool> {
        Ok(self.inner.invalidate_network_variable_cache(
            DataType::try_from_u32(ty).ok_or_else(|| PyValueError::new_err("bad data type"))?,
        ))
    }

    /// Forget every cached observation, including unrelated variable types.
    ///
    /// Permissions, callbacks and advertised services remain registered.
    fn clear_network_variable_caches(&self) -> usize {
        self.inner.clear_network_variable_caches()
    }

    fn request_managed_variable(&self, ty: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.request_managed_variable(
            DataType::try_from_u32(ty).ok_or_else(|| PyValueError::new_err("bad data type"))?,
        )
        .map_err(py_err_from)
    }

    #[pyo3(signature = (ty, stale_after_ms=None))]
    fn get_network_variable(
        &self,
        ty: u32,
        stale_after_ms: Option<u64>,
    ) -> PyResult<Option<PyPacket>> {
        let rtr = self.inner.as_ref();
        Ok(rtr
            .get_network_variable(
                DataType::try_from_u32(ty).ok_or_else(|| PyValueError::new_err("bad data type"))?,
                stale_after_ms,
            )
            .map_err(py_err_from)?
            .map(|inner| PyPacket { inner }))
    }

    fn cached_network_variable(&self, ty: u32) -> PyResult<Option<PyPacket>> {
        let rtr = self.inner.as_ref();
        Ok(rtr
            .get_cached_network_variable(
                DataType::try_from_u32(ty).ok_or_else(|| PyValueError::new_err("bad data type"))?,
            )
            .map_err(py_err_from)?
            .map(|inner| PyPacket { inner }))
    }

    fn export_memory_layout_json(&self) -> PyResult<String> {
        let rtr = self.inner.as_ref();
        Ok(rtr.export_memory_layout_json())
    }
}
