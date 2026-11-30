//! `Router` side registration, side flags and route policy.

use super::*;

#[pymethods]
impl PyRouter {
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

        let rtr = self.inner.as_ref();

        let opts = RouterSideOptions {
            reliable_enabled,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        };

        let id = rtr.add_side_packed_with_options(
            name,
            move |bytes| {
                Python::attach(|py| {
                    let arg = PyBytes::new(py, bytes);
                    match cb_for_closure.call1(py, (&arg,)) {
                        Ok(_) => Ok(()),
                        Err(err) => {
                            err.restore(py);
                            Err(TelemetryError::Io("router side tx error"))
                        }
                    }
                })
            },
            opts,
        );

        if self._side_cbs.len() <= id {
            self._side_cbs.resize_with(id + 1, || None);
        }
        self._side_cbs[id] = Some(cb_keep);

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
        let opts = router_side_options_for_profile(
            reliable_enabled,
            profile,
            max_frame_bytes,
            compact_header_target_bytes,
            max_side_transport_templates,
        );
        let rtr = self.inner.as_ref();
        let id = rtr.add_side_packed_with_options(
            name,
            move |bytes| {
                Python::attach(|py| {
                    let arg = PyBytes::new(py, bytes);
                    match cb_for_closure.call1(py, (&arg,)) {
                        Ok(_) => Ok(()),
                        Err(err) => {
                            err.restore(py);
                            Err(TelemetryError::Io("router side tx error"))
                        }
                    }
                })
            },
            opts,
        );
        if self._side_cbs.len() <= id {
            self._side_cbs.resize_with(id + 1, || None);
        }
        self._side_cbs[id] = Some(cb_keep);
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

        let rtr = self.inner.as_ref();

        let opts = RouterSideOptions {
            reliable_enabled,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        };

        let id = rtr.add_side_packet_with_options(
            name,
            move |pkt: &Packet| {
                Python::attach(|py| {
                    let py_pkt = PyPacket { inner: pkt.clone() };
                    let any = Py::new(py, py_pkt)
                        .map_err(|_| TelemetryError::Io("router packet wrapper"))?;
                    match cb_for_closure.call1(py, (&any,)) {
                        Ok(_) => Ok(()),
                        Err(err) => {
                            err.restore(py);
                            Err(TelemetryError::Io("router packet tx error"))
                        }
                    }
                })
            },
            opts,
        );

        if self._side_cbs.len() <= id {
            self._side_cbs.resize_with(id + 1, || None);
        }
        self._side_cbs[id] = Some(cb_keep);

        Ok(id as u32)
    }

    fn remove_side(&mut self, side_id: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.remove_side(side_id as usize).map_err(py_err_from)?;
        if let Some(slot) = self._side_cbs.get_mut(side_id as usize) {
            *slot = None;
        }
        Ok(())
    }

    fn set_side_ingress_enabled(&self, side_id: u32, enabled: bool) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.set_side_ingress_enabled(side_id as usize, enabled)
            .map_err(py_err_from)
    }

    fn set_side_egress_enabled(&self, side_id: u32, enabled: bool) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.set_side_egress_enabled(side_id as usize, enabled)
            .map_err(py_err_from)
    }

    fn set_route(&self, src_side_id: Option<u32>, dst_side_id: u32, enabled: bool) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.set_route(
            src_side_id.map(|id| id as usize),
            dst_side_id as usize,
            enabled,
        )
        .map_err(py_err_from)
    }

    fn clear_route(&self, src_side_id: Option<u32>, dst_side_id: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.clear_route(src_side_id.map(|id| id as usize), dst_side_id as usize)
            .map_err(py_err_from)
    }

    fn set_typed_route(
        &self,
        src_side_id: Option<u32>,
        ty: u32,
        dst_side_id: u32,
        enabled: bool,
    ) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.set_typed_route(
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
        let rtr = self.inner.as_ref();
        rtr.clear_typed_route(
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
        let rtr = self.inner.as_ref();
        rtr.set_source_route_mode(src_side_id.map(|id| id as usize), mode)
            .map_err(py_err_from)
    }

    fn clear_source_route_mode(&self, src_side_id: Option<u32>) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.clear_source_route_mode(src_side_id.map(|id| id as usize))
            .map_err(py_err_from)
    }

    fn set_route_weight(
        &self,
        src_side_id: Option<u32>,
        dst_side_id: u32,
        weight: u32,
    ) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.set_route_weight(
            src_side_id.map(|id| id as usize),
            dst_side_id as usize,
            weight,
        )
        .map_err(py_err_from)
    }

    fn clear_route_weight(&self, src_side_id: Option<u32>, dst_side_id: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.clear_route_weight(src_side_id.map(|id| id as usize), dst_side_id as usize)
            .map_err(py_err_from)
    }

    fn set_route_priority(
        &self,
        src_side_id: Option<u32>,
        dst_side_id: u32,
        priority: u32,
    ) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.set_route_priority(
            src_side_id.map(|id| id as usize),
            dst_side_id as usize,
            priority,
        )
        .map_err(py_err_from)
    }

    fn clear_route_priority(&self, src_side_id: Option<u32>, dst_side_id: u32) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.clear_route_priority(src_side_id.map(|id| id as usize), dst_side_id as usize)
            .map_err(py_err_from)
    }

    // ------------------------------------------------------------------------
    //  TX / RX (broadcast)
    // ------------------------------------------------------------------------
}
