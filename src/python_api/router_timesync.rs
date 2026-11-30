//! `Router` network time and time synchronization.

use super::*;
#[cfg(feature = "timesync")]
use crate::timesync::PartialNetworkTime;

#[pymethods]
impl PyRouter {
    #[cfg(feature = "timesync")]
    fn poll_timesync(&self) -> PyResult<bool> {
        let rtr = self.inner.as_ref();
        rtr.poll_timesync().map_err(py_err_from)
    }

    #[cfg(feature = "timesync")]
    #[pyo3(signature = (
        enabled=true,
        role=0,
        priority=100,
        source_timeout_ms=5000,
        announce_interval_ms=1000,
        request_interval_ms=1000,
        consumer_promotion_enabled=true,
        max_slew_ppm=50000,
        step_threshold_ms=1000,
        reference_slew_ppm=20
    ))]
    #[allow(clippy::too_many_arguments)]
    fn configure_timesync(
        &self,
        enabled: bool,
        role: u8,
        priority: u64,
        source_timeout_ms: u64,
        announce_interval_ms: u64,
        request_interval_ms: u64,
        consumer_promotion_enabled: bool,
        max_slew_ppm: u32,
        step_threshold_ms: u64,
        reference_slew_ppm: u32,
    ) -> PyResult<()> {
        let role = match role {
            0 => TimeSyncRole::Consumer,
            1 => TimeSyncRole::Source,
            2 => TimeSyncRole::Auto,
            _ => return Err(PyValueError::new_err("bad timesync role")),
        };
        let rtr = self.inner.as_ref();
        if enabled {
            rtr.set_timesync_config(Some(TimeSyncConfig {
                role,
                priority,
                source_timeout_ms,
                announce_interval_ms,
                request_interval_ms,
                consumer_promotion_enabled,
                max_slew_ppm,
                step_threshold_ms,
                reference_slew_ppm,
            }));
        } else {
            rtr.set_timesync_config(None);
        }
        Ok(())
    }
}

#[pymethods]
impl PyRouter {
    #[cfg(feature = "timesync")]
    fn network_time_ms(&self) -> PyResult<Option<u64>> {
        let rtr = self.inner.as_ref();
        Ok(rtr.network_time_ms())
    }

    /// Current network time-base epoch (0 before any step was seen).
    #[cfg(feature = "timesync")]
    fn network_time_epoch(&self) -> u16 {
        self.inner.as_ref().network_time_epoch()
    }

    /// `(unix_ms, epoch)` read together, or None without network time.
    #[cfg(feature = "timesync")]
    fn network_time_ms_with_epoch(&self) -> Option<(u64, u16)> {
        self.inner.as_ref().network_time_ms_with_epoch()
    }

    /// Age of a (time_epoch, timestamp_ms) stamp against this node's network
    /// time, translated across remembered steps: `("age", ms)`, or
    /// `("newer_epoch", since_ms)` (ms since this node first heard of a newer
    /// epoch), `("older_epoch", None)`, `("no_time", None)`.
    #[cfg(feature = "timesync")]
    fn network_stamp_age_ms(
        &self,
        time_epoch: u16,
        timestamp_ms: u64,
    ) -> (&'static str, Option<i64>) {
        match self
            .inner
            .as_ref()
            .network_stamp_age_ms(time_epoch, timestamp_ms)
        {
            crate::timesync::NetworkStampAge::Age(age) => ("age", Some(age)),
            crate::timesync::NetworkStampAge::NewerEpoch { since_ms } => {
                ("newer_epoch", Some(since_ms.min(i64::MAX as u64) as i64))
            }
            crate::timesync::NetworkStampAge::OlderEpoch => ("older_epoch", None),
            crate::timesync::NetworkStampAge::NoTime => ("no_time", None),
        }
    }

    /// Command-validity window: the stamp is at most `max_age_ms` old and at
    /// most `max_ahead_ms` ahead of this node's network time, across steps.
    #[cfg(feature = "timesync")]
    fn network_stamp_is_fresh(
        &self,
        time_epoch: u16,
        timestamp_ms: u64,
        max_age_ms: u64,
        max_ahead_ms: u64,
    ) -> bool {
        self.inner.as_ref().network_stamp_is_fresh(
            time_epoch,
            timestamp_ms,
            max_age_ms,
            max_ahead_ms,
        )
    }

    /// Raise this node's time-base epoch to at least `min_epoch` (no clock
    /// change); returns the epoch after the call.
    #[cfg(feature = "timesync")]
    fn raise_network_time_epoch(&self, min_epoch: u16) -> u16 {
        self.inner.as_ref().raise_network_time_epoch(min_epoch)
    }

    /// Allow or inhibit steps of this node's clock by local time sources.
    #[cfg(feature = "timesync")]
    fn set_timesync_steps_allowed(&self, allowed: bool) {
        self.inner.as_ref().set_timesync_steps_allowed(allowed);
    }

    /// Change the step threshold / reference slew rate in place (None keeps).
    #[cfg(feature = "timesync")]
    #[pyo3(signature = (step_threshold_ms=None, reference_slew_ppm=None))]
    fn set_timesync_step_policy(
        &self,
        step_threshold_ms: Option<u64>,
        reference_slew_ppm: Option<u32>,
    ) -> bool {
        self.inner
            .as_ref()
            .set_timesync_step_policy(step_threshold_ms, reference_slew_ppm)
    }

    /// Time sync quality as a dict, or None when time sync is not configured.
    #[cfg(feature = "timesync")]
    fn timesync_status(&self, py: Python<'_>) -> PyResult<Option<Py<PyDict>>> {
        let Some(st) = self.inner.as_ref().timesync_status() else {
            return Ok(None);
        };
        let out = PyDict::new(py);
        out.set_item(
            "state",
            match st.state {
                crate::timesync_discipline::SyncState::Unsynced => "unsynced",
                crate::timesync_discipline::SyncState::Acquiring => "acquiring",
                crate::timesync_discipline::SyncState::Locked => "locked",
                crate::timesync_discipline::SyncState::Holdover => "holdover",
            },
        )?;
        out.set_item("synced", st.state.is_synced())?;
        out.set_item("stratum", st.stratum)?;
        out.set_item("is_reference", st.is_reference)?;
        out.set_item(
            "error_bound_ns",
            (st.error_bound_ns != u64::MAX).then_some(st.error_bound_ns),
        )?;
        out.set_item("offset_ns", st.offset_ns)?;
        out.set_item("rate_ppb", st.rate_ppb)?;
        out.set_item(
            "last_sample_age_ms",
            (st.last_sample_age_ms != u64::MAX).then_some(st.last_sample_age_ms),
        )?;
        out.set_item("epoch", st.epoch)?;
        out.set_item("newest_seen_epoch", st.newest_seen_epoch)?;
        out.set_item("holding", st.holding)?;
        out.set_item("steps", st.steps)?;
        out.set_item("steps_allowed", st.steps_allowed)?;
        match st.last_step {
            Some(step) => {
                let last = PyDict::new(py);
                last.set_item("delta_ns", step.delta_ns)?;
                last.set_item("reason", step.reason.name())?;
                last.set_item("from_epoch", step.from_epoch)?;
                last.set_item("to_epoch", step.to_epoch)?;
                last.set_item("age_ms", step.age_ms)?;
                out.set_item("last_step", last)?;
            }
            None => out.set_item("last_step", py.None())?,
        }
        Ok(Some(out.unbind()))
    }

    #[cfg(feature = "timesync")]
    fn network_time(&self, py: Python<'_>) -> PyResult<Option<Py<PyDict>>> {
        let rtr = self.inner.as_ref();
        let Some(reading) = rtr.network_time() else {
            return Ok(None);
        };

        let out = PyDict::new(py);
        if let Some(v) = reading.unix_time_ms {
            out.set_item("unix_time_ms", v)?;
        }
        if let Some(v) = reading.time.year {
            out.set_item("year", v)?;
        }
        if let Some(v) = reading.time.month {
            out.set_item("month", v)?;
        }
        if let Some(v) = reading.time.day {
            out.set_item("day", v)?;
        }
        if let Some(v) = reading.time.hour {
            out.set_item("hour", v)?;
        }
        if let Some(v) = reading.time.minute {
            out.set_item("minute", v)?;
        }
        if let Some(v) = reading.time.second {
            out.set_item("second", v)?;
        }
        if let Some(v) = reading.time.nanosecond {
            out.set_item("nanosecond", v)?;
        }
        Ok(Some(out.unbind()))
    }

    #[cfg(feature = "timesync")]
    #[pyo3(signature = (
        year=None,
        month=None,
        day=None,
        hour=None,
        minute=None,
        second=None,
        nanosecond=None
    ))]
    #[allow(clippy::too_many_arguments)]
    fn set_local_network_time(
        &self,
        year: Option<i32>,
        month: Option<u8>,
        day: Option<u8>,
        hour: Option<u8>,
        minute: Option<u8>,
        second: Option<u8>,
        nanosecond: Option<u32>,
    ) -> PyResult<()> {
        // Fallible like C `seds_router_set_local_network_time`.
        self.inner
            .try_set_local_network_time(crate::timesync::PartialNetworkTime {
                year,
                month,
                day,
                hour,
                minute,
                second,
                nanosecond,
            })
            .map_err(py_err_from)
    }

    #[cfg(feature = "timesync")]
    fn set_local_network_date(&self, year: i32, month: u8, day: u8) -> PyResult<()> {
        self.try_local_time(PartialNetworkTime {
            year: Some(year),
            month: Some(month),
            day: Some(day),
            ..Default::default()
        })
    }

    #[cfg(feature = "timesync")]
    fn set_local_network_time_hm(&self, hour: u8, minute: u8) -> PyResult<()> {
        self.try_local_time(PartialNetworkTime {
            hour: Some(hour),
            minute: Some(minute),
            ..Default::default()
        })
    }

    #[cfg(feature = "timesync")]
    fn set_local_network_time_hms(&self, hour: u8, minute: u8, second: u8) -> PyResult<()> {
        self.try_local_time(PartialNetworkTime {
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            ..Default::default()
        })
    }

    #[cfg(feature = "timesync")]
    fn set_local_network_time_hms_millis(
        &self,
        hour: u8,
        minute: u8,
        second: u8,
        millisecond: u16,
    ) -> PyResult<()> {
        self.try_local_time(PartialNetworkTime {
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            nanosecond: Some(u32::from(millisecond).saturating_mul(1_000_000)),
            ..Default::default()
        })
    }

    #[cfg(feature = "timesync")]
    fn set_local_network_time_hms_nanos(
        &self,
        hour: u8,
        minute: u8,
        second: u8,
        nanosecond: u32,
    ) -> PyResult<()> {
        self.try_local_time(PartialNetworkTime {
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            nanosecond: Some(nanosecond),
            ..Default::default()
        })
    }

    #[cfg(feature = "timesync")]
    fn set_local_network_datetime(
        &self,
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> PyResult<()> {
        self.try_local_time(PartialNetworkTime {
            year: Some(year),
            month: Some(month),
            day: Some(day),
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            ..Default::default()
        })
    }

    #[cfg(feature = "timesync")]
    #[allow(clippy::too_many_arguments)]
    fn set_local_network_datetime_millis(
        &self,
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        millisecond: u16,
    ) -> PyResult<()> {
        self.try_local_time(PartialNetworkTime {
            year: Some(year),
            month: Some(month),
            day: Some(day),
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            nanosecond: Some(u32::from(millisecond).saturating_mul(1_000_000)),
        })
    }

    #[cfg(feature = "timesync")]
    #[allow(clippy::too_many_arguments)]
    fn set_local_network_datetime_nanos(
        &self,
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        nanosecond: u32,
    ) -> PyResult<()> {
        self.try_local_time(PartialNetworkTime {
            year: Some(year),
            month: Some(month),
            day: Some(day),
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            nanosecond: Some(nanosecond),
        })
    }

    // ------------------------------------------------------------------------
    //  Queue processing / clearing
    // ------------------------------------------------------------------------
}

#[cfg(feature = "timesync")]
impl PyRouter {
    /// The local-time setters raise on failure like their C counterparts.
    fn try_local_time(&self, time: PartialNetworkTime) -> PyResult<()> {
        self.inner
            .try_set_local_network_time(time)
            .map_err(py_err_from)
    }
}
