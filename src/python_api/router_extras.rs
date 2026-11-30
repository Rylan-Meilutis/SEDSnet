//! `Router` methods that bring the Python binding level with the Rust and C
//! APIs: extra side kinds and flags, queue/reliable diagnostics, peer and
//! discovery management, and transport time stamps.
//!
//! Units follow the C API: microseconds where C takes `_us`, milliseconds for
//! `_ms`, nanoseconds for side time-sync path parameters.

use super::*;

fn address_entry_dict<'py>(
    py: Python<'py>,
    entry: &crate::router::AddressBookEntry,
) -> PyResult<Bound<'py, PyDict>> {
    let out = PyDict::new(py);
    out.set_item("hostname", entry.hostname.as_ref())?;
    out.set_item("address", entry.address)?;
    out.set_item("requested_address", entry.requested_address)?;
    out.set_item("birth_ms", entry.birth_ms)?;
    out.set_item("owner_hash", entry.owner_hash)?;
    out.set_item("last_seen_ms", entry.last_seen_ms)?;
    Ok(out)
}

#[pymethods]
impl PyRouter {
    // ------------------------------------------------------------------------
    //  Side kinds and flags
    // ------------------------------------------------------------------------

    /// Packed side with header templates and a frame cap (C
    /// `seds_router_add_side_packed_small_packets`).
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
        let opts = RouterSideOptions {
            reliable_enabled,
            link_local_enabled: false,
            header_template_enabled: true,
            max_frame_bytes,
            ..RouterSideOptions::default()
        };
        let id = self.inner.add_side_packed_with_options(
            name,
            move |bytes| call_packed_tx(&cb_for_closure, bytes, None),
            opts,
        );
        self.keep_side_callback(id, cb_keep);
        Ok(id as u32)
    }

    /// Profile side whose callback also receives the frame's transport
    /// priority: `tx(frame: bytes, priority: int)` (C
    /// `seds_router_add_side_packed_profile_with_priority`).
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (name, tx, reliable_enabled=false, profile="ipv6_like", max_frame_bytes=0, compact_header_target_bytes=0, max_side_transport_templates=64))]
    fn add_side_packed_profile_with_priority(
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
        let mut opts = router_side_options_for_profile(
            reliable_enabled,
            profile,
            max_frame_bytes,
            compact_header_target_bytes,
            max_side_transport_templates,
        );
        opts.link_local_enabled = false;
        let id = self.inner.add_side_packed_with_priority_and_options(
            name,
            move |bytes: &[u8], priority: u8| {
                call_packed_tx(&cb_for_closure, bytes, Some(priority))
            },
            opts,
        );
        self.keep_side_callback(id, cb_keep);
        Ok(id as u32)
    }

    fn set_side_point_to_point(&self, side_id: u32, enabled: bool) -> PyResult<()> {
        self.inner
            .set_side_point_to_point(side_id as usize, enabled)
            .map_err(py_err_from)
    }

    #[cfg(feature = "compact-bundle")]
    fn set_side_compact_bundle(&self, side_id: u32, enabled: bool) -> PyResult<()> {
        self.inner
            .set_side_compact_bundle(side_id as usize, enabled)
            .map_err(py_err_from)
    }

    #[cfg(feature = "compact-bundle")]
    fn side_compact_bundle_active(&self, side_id: u32) -> bool {
        self.inner.side_compact_bundle_active(side_id as usize)
    }

    /// Opt one packed side into latest-value egress; `None` disables.
    #[cfg(feature = "latest-value-egress")]
    #[pyo3(signature = (side_id=None))]
    fn set_latest_value_side(&self, side_id: Option<u32>) -> PyResult<()> {
        self.inner
            .set_latest_value_side(side_id.map(|id| id as usize))
            .map_err(py_err_from)
    }

    /// Seed adaptive route selection with a transport-measured link probe.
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

    // ------------------------------------------------------------------------
    //  Queues and reliable delivery
    // ------------------------------------------------------------------------

    /// Log UTF-8 text (C `seds_router_log_string_ex`): padded or truncated to a
    /// static type's size like `log_bytes`.
    #[pyo3(signature = (ty, text, timestamp_ms=None, queue=false))]
    fn log_string(
        &self,
        ty: u32,
        text: &str,
        timestamp_ms: Option<u64>,
        queue: bool,
    ) -> PyResult<()> {
        let ty = dtype_from_u32(ty).map_err(py_err_from)?;
        let mut buf = text.as_bytes().to_vec();
        normalize_u8_payload_for_type(ty, &mut buf);
        with_router(&self.inner, |rtr| {
            dispatch_log_slice::<u8>(rtr, ty, timestamp_ms, queue, &buf)
        })
    }

    /// Alias of `process_send_queue` with the Rust/C name.
    fn process_tx_queue(&self) -> PyResult<()> {
        self.inner.process_tx_queue().map_err(py_err_from)
    }

    /// Alias of `process_received_queue` with the Rust/C name.
    fn process_rx_queue(&self) -> PyResult<()> {
        self.inner.process_rx_queue().map_err(py_err_from)
    }

    fn has_queued_work(&self) -> bool {
        self.inner.has_queued_work()
    }

    fn dispatch_tx_queue_with_timeout(&self, timeout_ms: u32) -> PyResult<()> {
        self.inner
            .dispatch_tx_queue_with_timeout(timeout_ms)
            .map_err(py_err_from)
    }

    fn drain_queues_with_timeout(&self, timeout_ms: u32) -> PyResult<()> {
        self.inner
            .drain_queues_with_timeout(timeout_ms)
            .map_err(py_err_from)
    }

    /// Versioned queue counters (16 words, same layout as C
    /// `seds_router_copy_queue_counters`).
    fn queue_counters(&self) -> Vec<u32> {
        self.inner.queue_counters().to_vec()
    }

    /// Versioned memory counters (16 words, same layout as C
    /// `seds_router_copy_memory_counters`).
    fn memory_counters(&self) -> Vec<u32> {
        self.inner.memory_counters().to_vec()
    }

    /// Pending end-to-end reliable sends.
    fn reliable_pending<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let out = PyList::empty(py);
        for row in self.inner.export_reliable_pending_stats() {
            let d = PyDict::new(py);
            d.set_item("packet_id", row.packet_id)?;
            d.set_item("data_type", row.data_type.as_u32())?;
            d.set_item("pending_destinations", row.pending_destinations)?;
            d.set_item("retries", row.retries)?;
            d.set_item("queued", row.queued)?;
            d.set_item("waiting_for_predecessor", row.waiting_for_predecessor)?;
            d.set_item("last_send_ms", row.last_send_ms)?;
            out.append(d)?;
        }
        Ok(out)
    }

    /// Reliable deliveries that ran out of retries since the last call.
    fn take_exhausted_reliable<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let out = PyList::empty(py);
        for row in self.inner.take_exhausted_reliable() {
            let d = PyDict::new(py);
            d.set_item("data_type", row.data_type.map(|ty| ty.as_u32()))?;
            d.set_item("packet_id", row.packet_id)?;
            d.set_item("ordered", row.ordered)?;
            d.set_item("end_to_end", row.end_to_end)?;
            out.append(d)?;
        }
        Ok(out)
    }

    /// Complete a pending end-to-end reliable send. True when it was pending;
    /// raises for urgent types, like C `seds_router_complete_reliable`.
    fn complete_reliable(&self, packet_id: u64) -> PyResult<bool> {
        self.inner.complete_reliable(packet_id).map_err(py_err_from)
    }

    /// True when `frame` (handed to `side_id`) is a relayed reliable copy every
    /// destination already acknowledged; drop it instead of writing it.
    fn relayed_frame_satisfied(&self, side_id: u32, frame: &[u8]) -> bool {
        !frame.is_empty() && self.inner.relayed_frame_satisfied(side_id as usize, frame)
    }

    // ------------------------------------------------------------------------
    //  Identity, peers and discovery
    // ------------------------------------------------------------------------

    fn sender_matches_station(&self, sender: &str, station: &str) -> bool {
        self.inner.sender_matches_station(sender, station)
    }

    fn preferred_discovery_master(&self) -> Option<String> {
        self.inner
            .preferred_discovery_master()
            .map(|name| name.to_string())
    }

    /// Drop a peer now; returns how many pending reliable frames it was retired from.
    fn forget_peer(&self, hostname: &str) -> PyResult<usize> {
        if hostname.is_empty() {
            return Err(py_err_from(TelemetryError::BadArg));
        }
        self.inner.forget_peer(hostname).map_err(py_err_from)
    }

    fn request_topology(&self) -> PyResult<()> {
        self.inner.request_topology().map_err(py_err_from)
    }

    fn request_schema(&self) -> PyResult<()> {
        self.inner.request_schema().map_err(py_err_from)
    }

    fn resolve_address<'py>(
        &self,
        py: Python<'py>,
        address: u32,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        self.inner
            .resolve_address(address)
            .map(|entry| address_entry_dict(py, &entry))
            .transpose()
    }

    fn address_book<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let out = PyList::empty(py);
        for entry in self.inner.address_book() {
            out.append(address_entry_dict(py, &entry)?)?;
        }
        Ok(out)
    }

    fn enable_managed_variable(&self, ty: u32) -> PyResult<()> {
        self.inner
            .enable_managed_variable(dtype_from_u32(ty).map_err(py_err_from)?)
            .map_err(py_err_from)
    }

    fn disable_managed_variable(&self, ty: u32) -> PyResult<()> {
        self.inner
            .disable_managed_variable(dtype_from_u32(ty).map_err(py_err_from)?);
        Ok(())
    }
}

#[cfg(feature = "timesync")]
#[pymethods]
impl PyRouter {
    /// The transport finished sending `frame` at `sent_us` (router clock, µs).
    fn note_frame_sent(&self, side_id: u32, frame: &[u8], sent_us: u64) {
        self.inner
            .note_frame_sent(side_id as usize, frame, sent_us.saturating_mul(1_000));
    }

    /// `receive_packed_from_side` with the transport's receive instant (µs).
    fn receive_packed_from_side_at(&self, side_id: u32, data: &[u8], rx_us: u64) -> PyResult<()> {
        self.inner
            .rx_packed_from_side_at(data, side_id as usize, rx_us.saturating_mul(1_000))
            .map_err(py_err_from)
    }

    fn set_side_timesync_path(&self, side_id: u32, byte_ns: u32, fixed_asymmetry_ns: i32) {
        self.inner
            .set_side_timesync_path(side_id as usize, byte_ns, fixed_asymmetry_ns);
    }

    fn set_side_timesync_min_delay(&self, side_id: u32, min_one_way_ns: u32) {
        self.inner
            .set_side_timesync_min_delay(side_id as usize, min_one_way_ns);
    }

    fn set_side_timesync_stamp_uncertainty(&self, side_id: u32, stamp_ns: u32) {
        self.inner
            .set_side_timesync_stamp_uncertainty(side_id as usize, stamp_ns);
    }

    /// Report an absolute-time reference offset (µs) to the time source;
    /// `offset_us=None` stops reporting.
    #[pyo3(signature = (offset_us=None, error_us=0))]
    fn set_utc_reference_offset(&self, offset_us: Option<i64>, error_us: u32) {
        self.inner.set_utc_reference_offset(offset_us.map(|offset| {
            (
                offset.saturating_mul(1_000),
                u64::from(error_us).saturating_mul(1_000),
            )
        }));
    }

    /// Current network time in Unix microseconds, None without network time.
    fn network_time_us(&self) -> Option<u64> {
        self.inner
            .network_time_ns()
            .filter(|ns| *ns >= 0)
            .map(|ns| (ns / 1_000) as u64)
    }

    /// Supply or refresh a named network-time source (fields left `None` come
    /// from other sources). `ttl_ms=None` keeps it until cleared.
    #[pyo3(signature = (source, priority, year=None, month=None, day=None, hour=None, minute=None, second=None, nanosecond=None, ttl_ms=None))]
    #[allow(clippy::too_many_arguments)]
    fn update_network_time_source(
        &self,
        source: &str,
        priority: u64,
        year: Option<i32>,
        month: Option<u8>,
        day: Option<u8>,
        hour: Option<u8>,
        minute: Option<u8>,
        second: Option<u8>,
        nanosecond: Option<u32>,
        ttl_ms: Option<u64>,
    ) -> PyResult<()> {
        if source.is_empty() {
            return Err(py_err_from(TelemetryError::BadArg));
        }
        self.inner.update_network_time_source(
            source,
            priority,
            crate::timesync::PartialNetworkTime {
                year,
                month,
                day,
                hour,
                minute,
                second,
                nanosecond,
            },
            ttl_ms,
        );
        Ok(())
    }

    fn clear_local_network_time(&self) {
        self.inner.clear_local_network_time();
    }

    fn clear_network_time_source(&self, source: &str) {
        self.inner.clear_network_time_source(source);
    }
}

impl PyRouter {
    fn keep_side_callback(&mut self, id: usize, cb: Py<PyAny>) {
        if self._side_cbs.len() <= id {
            self._side_cbs.resize_with(id + 1, || None);
        }
        self._side_cbs[id] = Some(cb);
    }
}

pub(super) fn call_packed_tx(
    cb: &Py<PyAny>,
    bytes: &[u8],
    priority: Option<u8>,
) -> TelemetryResult<()> {
    Python::attach(|py| {
        let arg = PyBytes::new(py, bytes);
        let result = match priority {
            Some(priority) => cb.call1(py, (&arg, priority)),
            None => cb.call1(py, (&arg,)),
        };
        match result {
            Ok(_) => Ok(()),
            Err(err) => {
                err.restore(py);
                Err(TelemetryError::Io("router side tx error"))
            }
        }
    })
}
