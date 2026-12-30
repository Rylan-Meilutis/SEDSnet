//! Monotonic clocks, local network time setters and packet timestamps.

use super::*;

impl Router {
    #[cfg(feature = "timesync")]
    #[inline]
    pub(super) fn monotonic_now_ns(&self) -> u64 {
        self.clock.now_ns()
    }

    #[cfg(feature = "timesync")]
    #[inline]
    pub(super) fn monotonic_now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    #[cfg(feature = "timesync")]
    pub(super) fn refresh_timesync_state(&self, now_mono_ms: u64) {
        if self.timesync.is_none() {
            return;
        }

        let now_mono_ns = self.monotonic_now_ns();
        let sender = self.sender_arc();
        let mut st = self
            .timesync
            .as_ref()
            .expect("local time service enabled")
            .lock();
        st.clock.prune_expired(now_mono_ms);
        let timeout_ms = st.cfg.map(|cfg| cfg.source_timeout_ms).unwrap_or(0);
        st.remote_sources
            .retain(|_, src| now_mono_ms.saturating_sub(src.last_sample_mono_ms) <= timeout_ms);
        Self::timesync_local_quality_locked(&mut st, now_mono_ns, &sender);
        let has_usable_time = Self::timesync_has_usable_time_locked(&st, now_mono_ns);
        let mut leader = core::mem::take(&mut st.leader_scratch);
        if let Some(tracker) = st.tracker.as_mut() {
            let _ = tracker.refresh(now_mono_ms);
            tracker.leader_into(now_mono_ms, has_usable_time, &mut leader);
        } else {
            leader = None;
        }
        Self::reconcile_pending_timesync_request_locked(&mut st, &leader, now_mono_ms);
        if let Some(TimeSyncLeader::Remote(remote)) = leader.as_ref()
            && !st.v2.has_samples_from(&remote.sender)
        {
            Self::timesync_steer_projected_locked(&mut st, remote, now_mono_ms, now_mono_ns);
        }
        st.leader_scratch = leader;
    }

    #[cfg(feature = "timesync")]
    pub(super) fn timesync_steer_projected_locked(
        st: &mut TimeSyncRuntime,
        remote: &TimeSyncSource,
        now_mono_ms: u64,
        now_mono_ns: u64,
    ) {
        // Remote samples are anchored at receipt, just like local sources.
        // Steering repeatedly toward the unprojected sample slows the clock.
        let target = st.remote_sources.get(remote.sender.as_str()).map(|src| {
            (
                src.sample_unix_ms
                    .saturating_add(now_mono_ms.saturating_sub(src.last_sample_mono_ms)),
                src.epoch,
            )
        });
        if let Some((target_ms, epoch)) = target {
            let anchored = remote.quality().anchored;
            Self::timesync_steer_remote_locked(st, now_mono_ns, target_ms, anchored, epoch);
        }
    }

    #[cfg(feature = "timesync")]
    /// Inserts or updates a named network-time source with an optional expiration TTL.
    pub fn update_network_time_source(
        &self,
        source: &str,
        priority: u64,
        time: PartialNetworkTime,
        ttl_ms: Option<u64>,
    ) {
        if self.timesync.is_none() {
            return;
        }

        let now_ms = self.monotonic_now_ms();
        let now_ns = self.monotonic_now_ns();
        let mut st = self
            .timesync
            .as_ref()
            .expect("local time service enabled")
            .lock();
        if st
            .clock
            .try_update_source(source, priority, time, now_ms, now_ns, ttl_ms)
            .is_err()
        {
            return;
        }
        if let Some(unix_ns) = time
            .to_network_time()
            .and_then(|t| t.as_unix_ns())
            .filter(|ns| *ns >= 0)
            && !Self::timesync_following_remote_locked(&st, now_ms, now_ns)
        {
            Self::timesync_local_steer_locked(
                &mut st,
                now_ns,
                unix_ns.min(i128::from(i64::MAX)) as i64,
            );
        }
    }

    #[cfg(feature = "timesync")]
    /// Sets local time, preserving the previous reading if storage is refused
    /// or a field is out of range. Use `try_set_local_network_time` when the
    /// caller needs refusal status.
    pub fn set_local_network_time(&self, time: PartialNetworkTime) {
        let _ = self.try_set_local_network_time(time);
    }

    #[cfg(feature = "timesync")]
    /// Transactionally sets any combination of local date/time fragments.
    /// New record/key allocation failure preserves all prior clock sources.
    ///
    /// Returns [`TelemetryError::BadArg`] and changes nothing when a present
    /// field is out of range (see [`PartialNetworkTime::fields_in_range`]),
    /// such as day 0 or February 29 of a common year.
    pub fn try_set_local_network_time(&self, time: PartialNetworkTime) -> TelemetryResult<()> {
        if !time.fields_in_range() {
            return Err(TelemetryError::BadArg);
        }
        let Some(runtime) = self.timesync.as_ref() else {
            return Ok(());
        };
        let observed_ns = self.monotonic_now_ns();
        let mut st = runtime.lock();
        let now_ms = self.monotonic_now_ms();
        let now_ns = self.monotonic_now_ns();
        let priority = st.cfg.map(|cfg| cfg.priority).unwrap_or(0);
        // A complete epoch sample can be advanced to the commit instant.
        // Partial fields keep the observation anchor below so their eventual
        // assembled reading also includes time spent waiting for this lock.
        let time = time
            .to_network_time()
            .and_then(|base| advance_network_time(base, now_ns.saturating_sub(observed_ns)))
            .map(PartialNetworkTime::from)
            .unwrap_or(time);
        if time.is_complete_date() && time.is_complete_time() {
            let adjusted = time;
            let update = st.clock.prepare_source(
                LOCAL_TIMESYNC_FULL_SOURCE_ID,
                priority,
                adjusted,
                now_ms,
                now_ns,
                None,
            )?;
            st.clock.commit_source(update);
            st.clock.remove_source(LOCAL_TIMESYNC_DATE_SOURCE_ID);
            st.clock.remove_source(LOCAL_TIMESYNC_TOD_SOURCE_ID);
            st.clock.remove_source(LOCAL_TIMESYNC_SUBSEC_SOURCE_ID);
            if let Some(unix_ns) = adjusted
                .to_network_time()
                .and_then(|time| time.as_unix_ns())
                .filter(|ns| *ns >= 0)
                && !Self::timesync_following_remote_locked(&st, now_ms, now_ns)
            {
                let unix_ns = unix_ns.min(i128::from(i64::MAX)) as i64;
                // A node that follows a better remote source (a backup station while the
                // base station leads) keeps its host time as a candidate only; steering
                // the clock to it would fight the exchange discipline. A
                // leading clock steps beyond the step threshold (a new epoch)
                // and otherwise slews at the reference rate its followers track.
                Self::timesync_local_steer_locked(&mut st, now_ns, unix_ns);
            }
        } else {
            // Prepare every allocation first. In particular, do not erase an
            // old full-date source before a replacement fragment can be saved.
            let date = if time.year.is_some() || time.month.is_some() || time.day.is_some() {
                Some(st.clock.prepare_source(
                    LOCAL_TIMESYNC_DATE_SOURCE_ID,
                    priority,
                    PartialNetworkTime {
                        year: time.year,
                        month: time.month,
                        day: time.day,
                        ..Default::default()
                    },
                    now_ms,
                    observed_ns,
                    None,
                )?)
            } else {
                None
            };
            let tod = if time.hour.is_some() || time.minute.is_some() || time.second.is_some() {
                Some(st.clock.prepare_source(
                    LOCAL_TIMESYNC_TOD_SOURCE_ID,
                    priority,
                    PartialNetworkTime {
                        hour: time.hour,
                        minute: time.minute,
                        second: time.second,
                        nanosecond: time.nanosecond,
                        ..Default::default()
                    },
                    now_ms,
                    observed_ns,
                    None,
                )?)
            } else {
                None
            };
            let subsec = if time.nanosecond.is_some() {
                Some(st.clock.prepare_source(
                    LOCAL_TIMESYNC_SUBSEC_SOURCE_ID,
                    priority,
                    PartialNetworkTime {
                        nanosecond: time.nanosecond,
                        ..Default::default()
                    },
                    now_ms,
                    observed_ns,
                    None,
                )?)
            } else {
                None
            };
            st.clock.remove_source(LOCAL_TIMESYNC_FULL_SOURCE_ID);
            for update in [date, tod, subsec].into_iter().flatten() {
                st.clock.commit_source(update);
            }
        }
        Ok(())
    }

    #[cfg(feature = "timesync")]
    /// Removes all locally supplied network-time fragments from the assembled clock.
    pub fn clear_local_network_time(&self) {
        if self.timesync.is_none() {
            return;
        }

        let mut st = self
            .timesync
            .as_ref()
            .expect("local time service enabled")
            .lock();
        st.clock.remove_source(LOCAL_TIMESYNC_FULL_SOURCE_ID);
        st.clock.remove_source(LOCAL_TIMESYNC_DATE_SOURCE_ID);
        st.clock.remove_source(LOCAL_TIMESYNC_TOD_SOURCE_ID);
        st.clock.remove_source(LOCAL_TIMESYNC_SUBSEC_SOURCE_ID);
    }

    #[cfg(feature = "timesync")]
    /// Sets only the local calendar date portion of network time.
    pub fn set_local_network_date(&self, year: i32, month: u8, day: u8) {
        self.set_local_network_time(PartialNetworkTime {
            year: Some(year),
            month: Some(month),
            day: Some(day),
            ..Default::default()
        });
    }

    #[cfg(feature = "timesync")]
    /// Sets the local time of day to hour and minute precision.
    pub fn set_local_network_time_hm(&self, hour: u8, minute: u8) {
        self.set_local_network_time(PartialNetworkTime {
            hour: Some(hour),
            minute: Some(minute),
            ..Default::default()
        });
    }

    #[cfg(feature = "timesync")]
    /// Sets the local time of day to second precision.
    pub fn set_local_network_time_hms(&self, hour: u8, minute: u8, second: u8) {
        self.set_local_network_time(PartialNetworkTime {
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            ..Default::default()
        });
    }

    #[cfg(feature = "timesync")]
    /// Sets the local time of day with millisecond precision.
    pub fn set_local_network_time_hms_millis(
        &self,
        hour: u8,
        minute: u8,
        second: u8,
        millisecond: u16,
    ) {
        self.set_local_network_time(PartialNetworkTime {
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            nanosecond: Some((millisecond as u32).saturating_mul(1_000_000)),
            ..Default::default()
        });
    }

    #[cfg(feature = "timesync")]
    /// Sets the local time of day with nanosecond precision.
    pub fn set_local_network_time_hms_nanos(
        &self,
        hour: u8,
        minute: u8,
        second: u8,
        nanosecond: u32,
    ) {
        self.set_local_network_time(PartialNetworkTime {
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            nanosecond: Some(nanosecond),
            ..Default::default()
        });
    }

    #[cfg(feature = "timesync")]
    /// Sets a complete local date and time with second precision.
    /// An out-of-range field sets nothing; `try_set_local_network_time`
    /// reports it.
    pub fn set_local_network_datetime(
        &self,
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) {
        self.set_local_network_time(PartialNetworkTime {
            year: Some(year),
            month: Some(month),
            day: Some(day),
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            ..Default::default()
        });
    }

    #[cfg(feature = "timesync")]
    #[allow(clippy::too_many_arguments)]
    /// Sets a complete local date and time with millisecond precision.
    /// An out-of-range field sets nothing; `try_set_local_network_time`
    /// reports it.
    pub fn set_local_network_datetime_millis(
        &self,
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        millisecond: u16,
    ) {
        self.set_local_network_time(PartialNetworkTime {
            year: Some(year),
            month: Some(month),
            day: Some(day),
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            nanosecond: Some((millisecond as u32).saturating_mul(1_000_000)),
        });
    }

    #[cfg(feature = "timesync")]
    #[allow(clippy::too_many_arguments)]
    /// Sets a complete local date and time with nanosecond precision.
    /// An out-of-range field sets nothing; `try_set_local_network_time`
    /// reports it.
    pub fn set_local_network_datetime_nanos(
        &self,
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        nanosecond: u32,
    ) {
        self.set_local_network_time(PartialNetworkTime {
            year: Some(year),
            month: Some(month),
            day: Some(day),
            hour: Some(hour),
            minute: Some(minute),
            second: Some(second),
            nanosecond: Some(nanosecond),
        });
    }

    #[cfg(feature = "timesync")]
    /// Removes a previously registered named network-time source.
    pub fn clear_network_time_source(&self, source: &str) {
        if self.timesync.is_none() {
            return;
        }

        let mut st = self
            .timesync
            .as_ref()
            .expect("local time service enabled")
            .lock();
        st.clock.remove_source(source);
    }

    #[cfg(feature = "timesync")]
    /// Replaces the active time sync configuration and resets runtime state derived from it.
    pub fn set_timesync_config(&self, cfg: Option<TimeSyncConfig>) {
        if self.timesync.is_none() {
            return;
        }

        let mut st = self
            .timesync
            .as_ref()
            .expect("local time service enabled")
            .lock();
        let stale_remote_sources: Vec<String> = st.remote_sources.keys().cloned().collect();
        st.cfg = cfg;
        st.tracker = cfg.map(TimeSyncTracker::new);
        st.disciplined_clock = SlewedNetworkClock::new(
            cfg.map(|c| c.max_slew_ppm)
                .unwrap_or(TimeSyncConfig::default().max_slew_ppm),
        );
        st.remote_sources.clear();
        st.next_seq = 1;
        st.next_announce_mono_ms = 0;
        st.next_request_mono_ms = 0;
        st.pending_request = None;
        st.clock_anchored = false;
        st.v2.reset();
        st.clock.remove_source(INTERNAL_TIMESYNC_SOURCE_ID);
        for source in stale_remote_sources {
            st.clock.remove_source(&source);
        }
        st.clock.remove_source(LOCAL_TIMESYNC_FULL_SOURCE_ID);
        st.clock.remove_source(LOCAL_TIMESYNC_DATE_SOURCE_ID);
        st.clock.remove_source(LOCAL_TIMESYNC_TOD_SOURCE_ID);
        st.clock.remove_source(LOCAL_TIMESYNC_SUBSEC_SOURCE_ID);
    }

    #[cfg(feature = "timesync")]
    /// Returns the best currently known network-time reading, if any.
    pub fn network_time(&self) -> Option<NetworkTimeReading> {
        let runtime = self.timesync.as_ref()?;

        let now_ms = self.monotonic_now_ms();
        let now_ns = self.monotonic_now_ns();
        self.refresh_timesync_state(now_ms);
        let st = runtime.lock();
        if let Some(unix_ms) = st.disciplined_clock.read_unix_ms(now_ns) {
            return Some(NetworkTimeReading {
                time: PartialNetworkTime::from_unix_ms(unix_ms),
                unix_time_ms: Some(unix_ms),
            });
        }
        st.clock.current_time(now_ns)
    }

    #[cfg(feature = "timesync")]
    /// Returns the current network time as Unix milliseconds when available.
    pub fn network_time_ms(&self) -> Option<u64> {
        // `network_time` without the calendar fields every packet timestamp
        // would build and throw away; the same reading.
        let runtime = self.timesync.as_ref()?;
        let now_ms = self.monotonic_now_ms();
        let now_ns = self.monotonic_now_ns();
        self.refresh_timesync_state(now_ms);
        let st = runtime.lock();
        if let Some(unix_ms) = st.disciplined_clock.read_unix_ms(now_ns) {
            return Some(unix_ms);
        }
        st.clock.current_time(now_ns).and_then(|t| t.unix_time_ms)
    }

    #[cfg(feature = "timesync")]
    pub(super) fn packet_timestamp_ms(&self) -> u64 {
        self.network_time_ms()
            .unwrap_or_else(|| self.monotonic_now_ms())
    }

    #[cfg(not(feature = "timesync"))]
    pub(super) fn packet_timestamp_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Packet timestamp and the epoch it was taken in.
    #[cfg(feature = "timesync")]
    pub(super) fn packet_stamp(&self) -> (u64, u16) {
        self.network_time_ms_with_epoch()
            .unwrap_or_else(|| (self.monotonic_now_ms(), self.network_time_epoch()))
    }

    #[cfg(not(feature = "timesync"))]
    pub(super) fn packet_stamp(&self) -> (u64, u16) {
        (self.clock.now_ms(), 0)
    }

    /// Epoch for an application-supplied timestamp: the current one.
    #[inline]
    pub(super) fn packet_epoch(&self) -> u16 {
        #[cfg(feature = "timesync")]
        {
            self.network_time_epoch()
        }
        #[cfg(not(feature = "timesync"))]
        {
            0
        }
    }

    #[cfg(feature = "timesync")]
    pub(super) fn queue_internal_timesync_request(
        &self,
        seq: u64,
        t1_mono_ms: u64,
        called_from_queue: bool,
        epoch: u16,
    ) -> TelemetryResult<()> {
        let pkt = self.timesync_packet(
            DataType::TimeSyncRequest,
            &[seq, t1_mono_ms],
            self.timesync_request_stamp(epoch),
            epoch,
        )?;
        let item = RouterTxItem::Broadcast(RouterItem::Packet(pkt));
        if called_from_queue {
            self.tx_queue_item(item)
        } else {
            self.tx_item(item)
        }
    }
}
