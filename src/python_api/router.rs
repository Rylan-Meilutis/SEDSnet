//! The `Router` class: construction, identity and addressing.

use super::*;

/// Clock implementation that delegates to an optional Python callback.
///
/// The callback should be a zero-arg function returning an `int`
/// representing milliseconds.
pub(super) struct PyClock {
    pub(super) cb: Option<Py<PyAny>>,
}

impl Clock for PyClock {
    fn now_ms(&self) -> u64 {
        if let Some(ref cb) = self.cb {
            Python::attach(|py| match cb.call0(py) {
                Ok(v) => v.extract::<u64>(py).unwrap_or(0),
                Err(_e) => 0,
            })
        } else {
            0
        }
    }
}

/// Python-visible router wrapper.
///
/// The underlying `Router` provides its own thread-safe internal locking.
/// Do not hold a wrapper mutex across callbacks: Python callbacks may inspect
/// the originating router or synchronously deliver replies through it.
/// Python callbacks are kept alive in this object.
#[pyclass(name = "Router")]
pub struct PyRouter {
    // Share the internally synchronized router without serializing callbacks.
    pub(super) inner: SArc<Router>,
    _pkt_cbs: Vec<Py<PyAny>>,
    _ser_cbs: Vec<Py<PyAny>>,
    pub(super) _side_cbs: Vec<Option<Py<PyAny>>>,
    pub(super) _netvar_cbs: Vec<Py<PyAny>>,
    pub(super) _p2p_cbs: Vec<Py<PyAny>>,
}

#[pymethods]
impl PyRouter {
    // ------------------------------------------------------------------------
    //  Singleton construction
    // ------------------------------------------------------------------------

    /// Create or retrieve a per-process singleton Router.
    #[staticmethod]
    #[pyo3(signature = (
        now_ms=None,
        handlers=None,
        hostname=None,
        address_mode=0,
        requested_address=0,
        timesync_enabled=true,
        timesync_role=0,
        timesync_priority=100,
        timesync_source_timeout_ms=5000,
        timesync_announce_interval_ms=1000,
        timesync_request_interval_ms=1000,
        timesync_consumer_promotion_enabled=true,
        timesync_max_slew_ppm=50000,
        e2e_mode=255,
        e2e_key_id=0,
        max_queue_budget=None,
        max_recent_rx_ids=None,
        starting_queue_size=None,
        queue_grow_step=None
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new_singleton(
        py: Python<'_>,
        now_ms: Option<Py<PyAny>>,
        handlers: Option<&Bound<'_, PyAny>>,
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
    ) -> PyResult<Self> {
        if let Some(existing) = GLOBAL_ROUTER_SINGLETON.get() {
            if now_ms.is_some()
                || handlers.is_some()
                || hostname.is_some()
                || address_mode != 0
                || requested_address != 0
                || !timesync_enabled
                || timesync_role != 0
                || timesync_priority != 100
                || timesync_source_timeout_ms != 5000
                || timesync_announce_interval_ms != 1000
                || timesync_request_interval_ms != 1000
                || !timesync_consumer_promotion_enabled
                || timesync_max_slew_ppm != 50000
                || e2e_mode != 255
                || e2e_key_id != 0
                || max_queue_budget.is_some()
                || max_recent_rx_ids.is_some()
                || starting_queue_size.is_some()
                || queue_grow_step.is_some()
            {
                return Err(PyRuntimeError::new_err(
                    "Router singleton already exists; cannot modify constructor options",
                ));
            }

            return Ok(PyRouter {
                inner: existing.clone(),
                _pkt_cbs: Vec::new(),
                _ser_cbs: Vec::new(),
                _side_cbs: Vec::new(),
                _netvar_cbs: Vec::new(),
                _p2p_cbs: Vec::new(),
            });
        }

        // Copy callbacks to keep them alive
        let now_keep = now_ms.as_ref().map(|p| p.clone_ref(py));

        let (handlers_vec, keep_pkt, keep_ser) = build_endpoint_handlers(py, handlers)?;
        let cfg = build_router_config(
            handlers_vec,
            hostname,
            address_mode,
            requested_address,
            timesync_enabled,
            timesync_role,
            timesync_priority,
            timesync_source_timeout_ms,
            timesync_announce_interval_ms,
            timesync_request_interval_ms,
            timesync_consumer_promotion_enabled,
            timesync_max_slew_ppm,
            e2e_mode,
            e2e_key_id,
            max_queue_budget,
            max_recent_rx_ids,
            starting_queue_size,
            queue_grow_step,
        )?;
        let router = build_router_with_optional_clock(py, cfg, now_keep.as_ref());
        let arc = SArc::new(router);

        GLOBAL_ROUTER_SINGLETON
            .set(arc.clone())
            .map_err(|_existing| PyRuntimeError::new_err("Router singleton already exists"))?;

        Ok(PyRouter {
            inner: arc,
            _pkt_cbs: keep_pkt,
            _ser_cbs: keep_ser,
            _side_cbs: Vec::new(),
            _netvar_cbs: Vec::new(),
            _p2p_cbs: Vec::new(),
        })
    }

    /// Create a new router.
    #[new]
    #[pyo3(signature = (
        now_ms=None,
        handlers=None,
        hostname=None,
        address_mode=0,
        requested_address=0,
        timesync_enabled=true,
        timesync_role=0,
        timesync_priority=100,
        timesync_source_timeout_ms=5000,
        timesync_announce_interval_ms=1000,
        timesync_request_interval_ms=1000,
        timesync_consumer_promotion_enabled=true,
        timesync_max_slew_ppm=50000,
        e2e_mode=255,
        e2e_key_id=0,
        max_queue_budget=None,
        max_recent_rx_ids=None,
        starting_queue_size=None,
        queue_grow_step=None
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        now_ms: Option<Py<PyAny>>,
        handlers: Option<&Bound<'_, PyAny>>,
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
    ) -> PyResult<Self> {
        let now_keep = now_ms.as_ref().map(|p| p.clone_ref(py));

        let (handlers_vec, keep_pkt, keep_ser) = build_endpoint_handlers(py, handlers)?;
        let cfg = build_router_config(
            handlers_vec,
            hostname,
            address_mode,
            requested_address,
            timesync_enabled,
            timesync_role,
            timesync_priority,
            timesync_source_timeout_ms,
            timesync_announce_interval_ms,
            timesync_request_interval_ms,
            timesync_consumer_promotion_enabled,
            timesync_max_slew_ppm,
            e2e_mode,
            e2e_key_id,
            max_queue_budget,
            max_recent_rx_ids,
            starting_queue_size,
            queue_grow_step,
        )?;
        let router = build_router_with_optional_clock(py, cfg, now_keep.as_ref());

        Ok(Self {
            inner: SArc::new(router),
            _pkt_cbs: keep_pkt,
            _ser_cbs: keep_ser,
            _side_cbs: Vec::new(),
            _netvar_cbs: Vec::new(),
            _p2p_cbs: Vec::new(),
        })
    }

    #[getter]
    fn sender_id(&self) -> PyResult<String> {
        let rtr = self.inner.as_ref();
        Ok(rtr.sender().to_string())
    }

    fn set_sender_id(&self, sender_id: &str) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.set_sender(sender_id);
        Ok(())
    }

    /// Prefer a named discovery master. Passing `None` or an empty string
    /// restores topology-based election; time-sync leadership is unchanged.
    #[pyo3(signature = (hostname=None))]
    fn set_preferred_discovery_master(&self, hostname: Option<&str>) -> PyResult<()> {
        let rtr = self.inner.as_ref();
        rtr.set_preferred_discovery_master(hostname);
        Ok(())
    }

    #[pyo3(signature = (address_mode=0, requested_address=0))]
    fn configure_address(&self, address_mode: u8, requested_address: u32) -> PyResult<()> {
        let mode = match address_mode {
            0 => AddressAssignmentMode::Dynamic,
            1 => AddressAssignmentMode::Requested(if requested_address == 0 {
                1
            } else {
                requested_address
            }),
            2 => AddressAssignmentMode::Static(if requested_address == 0 {
                1
            } else {
                requested_address
            }),
            _ => return Err(PyValueError::new_err("bad address_mode")),
        };
        let rtr = self.inner.as_ref();
        rtr.set_address_assignment(mode).map_err(py_err_from)?;
        Ok(())
    }

    #[getter]
    fn current_address(&self) -> PyResult<u32> {
        let rtr = self.inner.as_ref();
        Ok(rtr.current_address())
    }

    /// Compare a sender using retained, unambiguous routing identity metadata.
    fn sender_matches_hostname(&self, sender: &str, expected_hostname: &str) -> bool {
        self.inner
            .sender_matches_hostname(sender, expected_hostname)
    }
}
