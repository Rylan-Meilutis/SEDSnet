//! The `Relay` class.

use super::*;

/// Python-visible relay wrapper.
///
/// The Relay:
///   - fans out packed packets from one side to all others
///   - has RX/TX queues and time-budgeted processing
///   - uses the same Clock abstraction as Router.
#[pyclass(name = "Relay")]
pub struct PyRelay {
    pub(super) inner: SArc<Relay>,
    _now_cb: Option<Py<PyAny>>,
    _tx_cbs: Vec<Option<Py<PyAny>>>,
}

#[pymethods]
impl PyRelay {
    #[new]
    #[pyo3(signature = (
        now_ms=None,
        max_queue_budget=None,
        max_recent_rx_ids=None,
        starting_queue_size=None,
        queue_grow_step=None
    ))]
    fn new(
        py: Python<'_>,
        now_ms: Option<Py<PyAny>>,
        max_queue_budget: Option<usize>,
        max_recent_rx_ids: Option<usize>,
        starting_queue_size: Option<usize>,
        queue_grow_step: Option<f64>,
    ) -> PyResult<Self> {
        let now_keep = now_ms.as_ref().map(|p| p.clone_ref(py));

        let clock = PyClock {
            cb: now_keep.as_ref().map(|p| p.clone_ref(py)),
        };

        let default_memory = RuntimeMemoryConfig::default();
        let memory = RuntimeMemoryConfig {
            max_queue_budget: max_queue_budget.unwrap_or(default_memory.max_queue_budget),
            max_recent_rx_ids: max_recent_rx_ids.unwrap_or(default_memory.max_recent_rx_ids),
            starting_queue_size: starting_queue_size.unwrap_or(default_memory.starting_queue_size),
            queue_grow_step: queue_grow_step.unwrap_or(default_memory.queue_grow_step),
        };
        let cfg = RelayConfig::default()
            .with_memory_config(memory)
            .map_err(|_| PyValueError::new_err("bad memory limits"))?;
        let relay = Relay::new_with_config(cfg, Box::new(clock));

        Ok(PyRelay {
            inner: SArc::new(relay),
            _now_cb: now_keep,
            _tx_cbs: Vec::new(),
        })
    }

    #[getter]
    fn sender_id(&self) -> String {
        self.inner.sender().to_string()
    }

    fn set_sender_id(&self, sender_id: &str) {
        self.inner.set_sender(sender_id);
    }

    #[pyo3(signature = (name, tx, reliable_enabled=false))]
    fn add_side_packed(
        &mut self,
        py: Python<'_>,
        name: &str,
        tx: Py<PyAny>,
        reliable_enabled: bool,
    ) -> PyResult<u32> {
        let cb_keep = tx.clone_ref(py);
        let cb_for_closure = cb_keep.clone_ref(py);

        let opts = RelaySideOptions {
            reliable_enabled,
            link_local_enabled: false,
            ..RelaySideOptions::default()
        };

        let id = self.inner.add_side_packed_with_options(
            name,
            move |bytes| {
                Python::attach(|py| {
                    let arg = PyBytes::new(py, bytes);
                    match cb_for_closure.call1(py, (&arg,)) {
                        Ok(_) => Ok(()),
                        Err(err) => {
                            err.restore(py);
                            Err(TelemetryError::Io("relay tx error"))
                        }
                    }
                })
            },
            opts,
        );

        if self._tx_cbs.len() <= id {
            self._tx_cbs.resize_with(id + 1, || None);
        }
        self._tx_cbs[id] = Some(cb_keep);

        Ok(id as u32)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (name, tx, reliable_enabled=false, profile="ipv6_like", max_frame_bytes=0, compact_header_target_bytes=0, max_side_transport_templates=64))]
    fn add_side_packed_profile(
        &mut self,
        py: Python<'_>,
        name: &str,
        tx: Py<PyAny>,
        reliable_enabled: bool,
        profile: &str,
        max_frame_bytes: usize,
        compact_header_target_bytes: usize,
        max_side_transport_templates: usize,
    ) -> PyResult<u32> {
        let cb_keep = tx.clone_ref(py);
        let cb_for_closure = cb_keep.clone_ref(py);
        let profile = side_transport_profile_from_name(profile)?;
        let opts = relay_side_options_for_profile(
            reliable_enabled,
            profile,
            max_frame_bytes,
            compact_header_target_bytes,
            max_side_transport_templates,
        );
        let id = self.inner.add_side_packed_with_options(
            name,
            move |bytes| {
                Python::attach(|py| {
                    let arg = PyBytes::new(py, bytes);
                    match cb_for_closure.call1(py, (&arg,)) {
                        Ok(_) => Ok(()),
                        Err(err) => {
                            err.restore(py);
                            Err(TelemetryError::Io("relay tx error"))
                        }
                    }
                })
            },
            opts,
        );
        if self._tx_cbs.len() <= id {
            self._tx_cbs.resize_with(id + 1, || None);
        }
        self._tx_cbs[id] = Some(cb_keep);
        Ok(id as u32)
    }

    #[pyo3(signature = (name, tx, reliable_enabled=false))]
    fn add_side_packet(
        &mut self,
        py: Python<'_>,
        name: &str,
        tx: Py<PyAny>,
        reliable_enabled: bool,
    ) -> PyResult<u32> {
        let cb_keep = tx.clone_ref(py);
        let cb_for_closure = cb_keep.clone_ref(py);

        let opts = RelaySideOptions {
            reliable_enabled,
            link_local_enabled: false,
            ..RelaySideOptions::default()
        };

        let id = self.inner.add_side_packet_with_options(
            name,
            move |pkt: &Packet| {
                Python::attach(|py| {
                    let py_pkt = PyPacket { inner: pkt.clone() };
                    let any = Py::new(py, py_pkt)
                        .map_err(|_| TelemetryError::Io("relay packet wrapper"))?;
                    match cb_for_closure.call1(py, (&any,)) {
                        Ok(_) => Ok(()),
                        Err(err) => {
                            err.restore(py);
                            Err(TelemetryError::Io("relay packet tx error"))
                        }
                    }
                })
            },
            opts,
        );

        if self._tx_cbs.len() <= id {
            self._tx_cbs.resize_with(id + 1, || None);
        }
        self._tx_cbs[id] = Some(cb_keep);

        Ok(id as u32)
    }

    fn remove_side(&mut self, side_id: u32) -> PyResult<()> {
        self.inner
            .remove_side(side_id as usize)
            .map_err(py_err_from)?;
        if let Some(slot) = self._tx_cbs.get_mut(side_id as usize) {
            *slot = None;
        }
        Ok(())
    }

    fn set_side_ingress_enabled(&self, side_id: u32, enabled: bool) -> PyResult<()> {
        self.inner
            .set_side_ingress_enabled(side_id as usize, enabled)
            .map_err(py_err_from)
    }

    fn set_side_egress_enabled(&self, side_id: u32, enabled: bool) -> PyResult<()> {
        self.inner
            .set_side_egress_enabled(side_id as usize, enabled)
            .map_err(py_err_from)
    }

    fn set_route(&self, src_side_id: Option<u32>, dst_side_id: u32, enabled: bool) -> PyResult<()> {
        self.inner
            .set_route(
                src_side_id.map(|id| id as usize),
                dst_side_id as usize,
                enabled,
            )
            .map_err(py_err_from)
    }

    fn clear_route(&self, src_side_id: Option<u32>, dst_side_id: u32) -> PyResult<()> {
        self.inner
            .clear_route(src_side_id.map(|id| id as usize), dst_side_id as usize)
            .map_err(py_err_from)
    }

    fn set_typed_route(
        &self,
        src_side_id: Option<u32>,
        ty: u32,
        dst_side_id: u32,
        enabled: bool,
    ) -> PyResult<()> {
        self.inner
            .set_typed_route(
                src_side_id.map(|id| id as usize),
                dtype_from_u32(ty).map_err(py_err_from)?,
                dst_side_id as usize,
                enabled,
            )
            .map_err(py_err_from)
    }

    fn clear_typed_route(
        &self,
        src_side_id: Option<u32>,
        ty: u32,
        dst_side_id: u32,
    ) -> PyResult<()> {
        self.inner
            .clear_typed_route(
                src_side_id.map(|id| id as usize),
                dtype_from_u32(ty).map_err(py_err_from)?,
                dst_side_id as usize,
            )
            .map_err(py_err_from)
    }

    fn set_source_route_mode(&self, src_side_id: Option<u32>, mode: i32) -> PyResult<()> {
        let mode = match mode {
            0 => RouteSelectionMode::Fanout,
            1 => RouteSelectionMode::Weighted,
            2 => RouteSelectionMode::Failover,
            _ => return Err(PyValueError::new_err("invalid route selection mode")),
        };
        self.inner
            .set_source_route_mode(src_side_id.map(|id| id as usize), mode)
            .map_err(py_err_from)
    }

    fn clear_source_route_mode(&self, src_side_id: Option<u32>) -> PyResult<()> {
        self.inner
            .clear_source_route_mode(src_side_id.map(|id| id as usize))
            .map_err(py_err_from)
    }

    fn set_route_weight(
        &self,
        src_side_id: Option<u32>,
        dst_side_id: u32,
        weight: u32,
    ) -> PyResult<()> {
        self.inner
            .set_route_weight(
                src_side_id.map(|id| id as usize),
                dst_side_id as usize,
                weight,
            )
            .map_err(py_err_from)
    }

    fn clear_route_weight(&self, src_side_id: Option<u32>, dst_side_id: u32) -> PyResult<()> {
        self.inner
            .clear_route_weight(src_side_id.map(|id| id as usize), dst_side_id as usize)
            .map_err(py_err_from)
    }

    fn set_route_priority(
        &self,
        src_side_id: Option<u32>,
        dst_side_id: u32,
        priority: u32,
    ) -> PyResult<()> {
        self.inner
            .set_route_priority(
                src_side_id.map(|id| id as usize),
                dst_side_id as usize,
                priority,
            )
            .map_err(py_err_from)
    }

    fn clear_route_priority(&self, src_side_id: Option<u32>, dst_side_id: u32) -> PyResult<()> {
        self.inner
            .clear_route_priority(src_side_id.map(|id| id as usize), dst_side_id as usize)
            .map_err(py_err_from)
    }

    fn rx_packed_from_side(
        &self,
        _py: Python<'_>,
        side_id: u32,
        data: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let bytes: &[u8] = data.extract()?;
        self.inner
            .rx_packed_from_side(side_id as usize, bytes)
            .map_err(py_err_from)
    }

    fn rx_packet_from_side(
        &self,
        _py: Python<'_>,
        side_id: u32,
        packet: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let pkt_ref: PyRef<PyPacket> = packet.extract()?;
        self.inner
            .rx_from_side(side_id as usize, pkt_ref.inner.clone())
            .map_err(py_err_from)
    }

    fn clear_queues(&self) {
        self.inner.clear_queues();
    }

    fn clear_rx_queue(&self) {
        self.inner.clear_rx_queue();
    }

    fn clear_tx_queue(&self) {
        self.inner.clear_tx_queue();
    }

    fn process_rx_queue(&self) -> PyResult<()> {
        self.inner.process_rx_queue().map_err(py_err_from)
    }

    fn process_tx_queue(&self) -> PyResult<()> {
        self.inner.process_tx_queue().map_err(py_err_from)
    }

    fn process_all_queues(&self) -> PyResult<()> {
        self.inner.process_all_queues().map_err(py_err_from)
    }

    fn process_rx_queue_with_timeout(&self, timeout_ms: u32) -> PyResult<()> {
        self.inner
            .process_rx_queue_with_timeout(timeout_ms)
            .map_err(py_err_from)
    }

    fn process_tx_queue_with_timeout(&self, timeout_ms: u32) -> PyResult<()> {
        self.inner
            .process_tx_queue_with_timeout(timeout_ms)
            .map_err(py_err_from)
    }

    fn process_all_queues_with_timeout(&self, timeout_ms: u32) -> PyResult<()> {
        self.inner
            .process_all_queues_with_timeout(timeout_ms)
            .map_err(py_err_from)
    }

    fn periodic(&self, timeout_ms: u32) -> PyResult<()> {
        self.inner.periodic(timeout_ms).map_err(py_err_from)
    }

    fn announce_discovery(&self) -> PyResult<()> {
        self.inner.announce_discovery().map_err(py_err_from)
    }

    fn announce_leave(&self) -> PyResult<()> {
        self.inner.announce_leave().map_err(py_err_from)
    }

    fn poll_discovery(&self) -> PyResult<bool> {
        self.inner.poll_discovery().map_err(py_err_from)
    }

    fn export_topology(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        topology_snapshot_to_pydict(py, self.inner.export_topology())
    }

    fn client_stats(&self, py: Python<'_>, sender_id: &str) -> PyResult<Option<Py<PyDict>>> {
        self.inner
            .client_stats(sender_id)
            .map(|stats| client_stats_snapshot_to_pydict(py, stats))
            .transpose()
    }

    fn export_runtime_stats(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        runtime_stats_snapshot_to_pydict(py, self.inner.export_runtime_stats())
    }

    fn export_memory_layout_json(&self) -> String {
        self.inner.export_memory_layout_json()
    }

    /// Packed side with header templates when `max_frame_bytes` is set (C
    /// `seds_relay_add_side_packed_small_packets`).
    #[pyo3(signature = (name, tx, reliable_enabled=false, max_frame_bytes=0))]
    fn add_side_packed_small_packets(
        &mut self,
        py: Python<'_>,
        name: &str,
        tx: Py<PyAny>,
        reliable_enabled: bool,
        max_frame_bytes: usize,
    ) -> PyResult<u32> {
        let cb_keep = tx.clone_ref(py);
        let cb_for_closure = cb_keep.clone_ref(py);
        let opts = RelaySideOptions {
            reliable_enabled,
            link_local_enabled: false,
            header_template_enabled: max_frame_bytes != 0,
            max_frame_bytes,
            ..RelaySideOptions::default()
        };
        let id = self.inner.add_side_packed_with_options(
            name,
            move |bytes| call_packed_tx(&cb_for_closure, bytes, None),
            opts,
        );
        if self._tx_cbs.len() <= id {
            self._tx_cbs.resize_with(id + 1, || None);
        }
        self._tx_cbs[id] = Some(cb_keep);
        Ok(id as u32)
    }

    /// Opt one packed side into latest-value egress; `None` disables.
    #[cfg(feature = "latest-value-egress")]
    #[pyo3(signature = (side_id=None))]
    fn set_latest_value_side(&self, side_id: Option<u32>) -> PyResult<()> {
        self.inner
            .set_latest_value_side(side_id.map(|id| id as usize))
            .map_err(py_err_from)
    }

    fn note_side_link_probe_sample(
        &self,
        side_id: u32,
        bytes: usize,
        duration_ms: u64,
    ) -> PyResult<()> {
        self.inner
            .note_side_link_probe_sample(side_id as usize, bytes, duration_ms)
            .map_err(py_err_from)
    }

    /// Declare a side's link: serialization rate (bytes/s) and one-way
    /// latency (us); 0 leaves either to learning.
    fn set_side_link_estimate(&self, side_id: u32, rate_bps: u64, latency_us: u32) -> PyResult<()> {
        self.inner
            .set_side_link_estimate(side_id as usize, rate_bps, latency_us)
            .map_err(py_err_from)
    }

    /// Per-board path estimates: one-way latency per first-hop side.
    fn export_destination_paths(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
        destination_paths_to_pylist(py, self.inner.export_destination_paths())
    }

    fn drain_queues_with_timeout(&self, timeout_ms: u32) -> PyResult<()> {
        self.inner
            .drain_queues_with_timeout(timeout_ms)
            .map_err(py_err_from)
    }
}
