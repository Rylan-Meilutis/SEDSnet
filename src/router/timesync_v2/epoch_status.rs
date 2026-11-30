//! Network-time epochs, stamp freshness, step policy and time-sync status.

use super::*;

impl Router {
    /// Notes the epoch of any received packet: a newer one means this node's
    /// time base is behind the network's, so it asks its source at once.
    ///
    /// A leading node (a restarted station, epoch 0) adopts a newer epoch
    /// whose stamp agrees with its clock at once, so its own writes order
    /// after everything the network already holds from the first packet it
    /// hears rather than from the first request it serves.
    pub(in crate::router) fn timesync_note_rx_epoch(&self, epoch: u16, timestamp_ms: u64) {
        self.timesync_heard
            .note(epoch, timestamp_ms, self.monotonic_now_ms());
        if epoch == 0
            || epoch
                <= self
                    .timesync_epoch
                    .load(core::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        let Some(runtime) = self.timesync.as_ref() else {
            return;
        };
        let now_ms = self.monotonic_now_ms();
        let now_ns = self.monotonic_now_ns();
        let mut st = runtime.lock();
        if st.epoch.see(epoch, now_ns) {
            st.next_request_mono_ms = 0;
        }
        if st.cfg.is_some() && !Self::timesync_following_remote_locked(&st, now_ms, now_ns) {
            Self::timesync_leader_note_request_epoch_locked(
                &mut st,
                epoch,
                timestamp_ms,
                now_ns,
                false,
            );
        }
    }

    /// Raises this node's network time-base epoch to at least `min_epoch`
    /// without changing its clock, e.g. at boot from an epoch persisted with
    /// an ordering mark (a replay floor stored as `(epoch, timestamp)`).
    ///
    /// A follower raised above its source holds until the source adopts the
    /// epoch from its requests (or names a newer one when the clocks disagree),
    /// so the network's epoch never falls below an epoch any node remembers,
    /// even after every node restarted. Returns the epoch after the call.
    pub fn raise_network_time_epoch(&self, min_epoch: u16) -> u16 {
        let Some(runtime) = self.timesync.as_ref() else {
            return 0;
        };
        let now_ns = self.monotonic_now_ns();
        let mut st = runtime.lock();
        let min_epoch = min_epoch.min(crate::packet::MAX_TIME_EPOCH);
        if min_epoch > st.epoch.epoch {
            Self::timesync_epoch_changed_locked(
                &mut st,
                min_epoch,
                0,
                TimeSyncStepReason::Raised,
                now_ns,
            );
        }
        st.epoch.epoch
    }

    /// Current network time-base epoch (0 before any step was seen).
    pub fn network_time_epoch(&self) -> u16 {
        self.timesync_epoch
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// Current network time with its epoch, read together: a stamp to compare
    /// with [`Router::network_stamp_age_ms`] or to put on a packet built by
    /// the application ([`Packet::with_time_epoch`]).
    pub fn network_time_ms_with_epoch(&self) -> Option<(u64, u16)> {
        for _ in 0..2 {
            let before = self.network_time_epoch();
            let ms = self.network_time_ms()?;
            if self.network_time_epoch() == before {
                return Some((ms, before));
            }
        }
        let epoch = self.network_time_epoch();
        self.network_time_ms().map(|ms| (ms, epoch))
    }

    /// Age of a `(time_epoch, timestamp)` stamp against this node's network
    /// time, translated across the recent steps this node remembers. Use it
    /// for freshness checks instead of comparing a raw timestamp with
    /// `network_time_ms()`: a command stamped just before a 4 h step back is
    /// seconds old, not 4 h in the future, and a copy stamped before an older
    /// step is reported as [`NetworkStampAge::OlderEpoch`].
    pub fn network_stamp_age_ms(&self, epoch: u16, timestamp_ms: u64) -> NetworkStampAge {
        let Some(runtime) = self.timesync.as_ref() else {
            return NetworkStampAge::NoTime;
        };
        // Our own time judges a UTC stamp only when it reads UTC itself (a
        // follower whose source has no absolute time holds uptime-based time).
        let own = self
            .network_time_ms()
            .filter(|ms| *ms >= TIMESYNC_UTC_FLOOR_MS || timestamp_ms < TIMESYNC_UTC_FLOOR_MS);
        let Some(now_ms) = own else {
            // No usable network time of our own (never synced, or no source
            // can be reached): judge against the newest stamp heard.
            return match self.timesync_heard.read(self.monotonic_now_ms()) {
                Some((heard_epoch, heard_ms)) if epoch == heard_epoch => NetworkStampAge::Age(
                    (i128::from(heard_ms) - i128::from(timestamp_ms))
                        .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                        as i64,
                ),
                Some((heard_epoch, _)) if epoch > heard_epoch => {
                    NetworkStampAge::NewerEpoch { since_ms: 0 }
                }
                Some(_) => NetworkStampAge::OlderEpoch,
                None => NetworkStampAge::NoTime,
            };
        };
        let now_ns = self.monotonic_now_ns();
        let st = runtime.lock();
        if epoch > st.epoch.epoch {
            let since_ms = if epoch > st.epoch.newest_seen {
                0
            } else {
                st.epoch.newer_since_ms(now_ns)
            };
            return NetworkStampAge::NewerEpoch { since_ms };
        }
        match st.epoch.translate(epoch) {
            Some(delta_ns) => {
                let stamp = i128::from(timestamp_ms) + i128::from(delta_ns / 1_000_000);
                NetworkStampAge::Age(
                    (i128::from(now_ms) - stamp).clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                        as i64,
                )
            }
            None => NetworkStampAge::OlderEpoch,
        }
    }

    /// Whether a `(time_epoch, timestamp)` stamp is inside a validity window
    /// of this node's network time: at most `max_age_ms` old and at most
    /// `max_ahead_ms` ahead, judged by [`Router::network_stamp_age_ms`] and
    /// [`NetworkStampAge::is_fresh`]. This is the check for command-validity
    /// windows: it never compares a stamp with this node's clock across a
    /// step, accepts a command stamped in a newer epoch only while this node
    /// is still re-anchoring onto it, and refuses stamps from before steps it
    /// no longer remembers, and everything while it has no network time.
    pub fn network_stamp_is_fresh(
        &self,
        epoch: u16,
        timestamp_ms: u64,
        max_age_ms: u64,
        max_ahead_ms: u64,
    ) -> bool {
        self.network_stamp_age_ms(epoch, timestamp_ms)
            .is_fresh(max_age_ms, max_ahead_ms)
    }

    /// Allows or inhibits steps of this node's clock by local time sources
    /// (operator/host time, GPS) and [`Router::step_local_network_time_ns`].
    /// Inhibited, such corrections are slewed at the reference rate however
    /// large; followers still follow their source's steps. Inhibit while the
    /// application needs a leading clock to stay continuous.
    pub fn set_timesync_steps_allowed(&self, allowed: bool) {
        if let Some(runtime) = self.timesync.as_ref() {
            runtime.lock().epoch.steps_allowed = allowed;
        }
    }

    /// Changes the step threshold and/or reference slew rate of the active
    /// configuration in place, keeping all time sync state (unlike
    /// [`Router::set_timesync_config`]). `None` keeps a value. Returns `false`
    /// when time sync is not configured.
    pub fn set_timesync_step_policy(
        &self,
        step_threshold_ms: Option<u64>,
        reference_slew_ppm: Option<u32>,
    ) -> bool {
        let Some(runtime) = self.timesync.as_ref() else {
            return false;
        };
        let mut st = runtime.lock();
        let Some(cfg) = st.cfg.as_mut() else {
            return false;
        };
        if let Some(ms) = step_threshold_ms {
            cfg.step_threshold_ms = ms;
        }
        if let Some(ppm) = reference_slew_ppm {
            cfg.reference_slew_ppm = ppm;
        }
        if let Some(tracker) = st.tracker.as_mut() {
            tracker.set_step_policy(step_threshold_ms, reference_slew_ppm);
        }
        true
    }

    /// Quality of this node's network time, committing the lock hysteresis
    /// (the node's own periodic evaluation and the responses it serves).
    pub(in crate::router) fn timesync_status_locked(
        st: &mut TimeSyncRuntime,
        leader: Option<&TimeSyncLeader>,
        now_mono_ns: u64,
    ) -> TimeSyncStatus {
        let (status, discipline_state) = Self::timesync_status_peek_locked(st, leader, now_mono_ns);
        if let Some(state) = discipline_state {
            // The peek evaluated the discipline with the same time, liveness
            // and pending correction a commit would use: commit its state
            // instead of evaluating the error bound a second time.
            st.v2.discipline.commit_quality_state(state);
        }
        if matches!(leader, Some(TimeSyncLeader::Remote(_))) {
            st.v2.stratum = status.stratum;
        }
        st.v2.locked = status.state.is_synced();
        st.v2.ever_locked |= st.v2.locked;
        status
    }

    /// Quality of this node's network time without changing any state, and
    /// the discipline's state when it was evaluated (its hysteresis is what
    /// [`Self::timesync_status_locked`] commits).
    fn timesync_status_peek_locked(
        st: &TimeSyncRuntime,
        leader: Option<&TimeSyncLeader>,
        now_mono_ns: u64,
    ) -> (TimeSyncStatus, Option<SyncState>) {
        let pending = st.disciplined_clock.pending_ns(now_mono_ns);
        let offset_ns = st.disciplined_clock.pending_signed_ns(now_mono_ns);
        let rate_ppb = st.disciplined_clock.rate_ppb();
        let last_sample_age_ms = st
            .v2
            .discipline
            .newest_mono_ns()
            .map_or(u64::MAX, |m| now_mono_ns.saturating_sub(m) / 1_000_000);
        let local_reference = st.v2.local_reference;
        let mut evaluated = None;
        let (state, error_bound_ns, stratum, is_reference) = match leader {
            Some(TimeSyncLeader::Local { .. }) if local_reference => {
                (SyncState::Locked, pending, 0, true)
            }
            Some(TimeSyncLeader::Local { .. }) => {
                let (state, bound) = st.v2.discipline.peek_quality(now_mono_ns, false, pending);
                evaluated = Some(state);
                (state, bound, st.v2.stratum, true)
            }
            Some(TimeSyncLeader::Remote(remote)) => {
                let stratum = remote.quality().stratum.saturating_add(1);
                if st.v2.has_samples_from(&remote.sender) {
                    let (state, bound) = st.v2.discipline.peek_quality(now_mono_ns, true, pending);
                    evaluated = Some(state);
                    (state, bound, stratum, false)
                } else if st.disciplined_clock.is_initialized() {
                    (SyncState::Acquiring, u64::MAX, stratum, false)
                } else {
                    (SyncState::Unsynced, u64::MAX, stratum, false)
                }
            }
            None if !st.v2.discipline.is_empty() => {
                let (state, bound) = st.v2.discipline.peek_quality(now_mono_ns, false, pending);
                evaluated = Some(state);
                (state, bound, st.v2.stratum, false)
            }
            None => (SyncState::Unsynced, u64::MAX, 0, false),
        };
        (
            TimeSyncStatus {
                // A clock held for its source's newer epoch is not synced.
                state: if st.epoch.holding && state.is_synced() {
                    SyncState::Acquiring
                } else {
                    state
                },
                stratum,
                // A held clock is off its source by more than the discipline
                // knows: report the bound as unknown.
                error_bound_ns: if st.epoch.holding {
                    u64::MAX
                } else {
                    error_bound_ns
                },
                offset_ns,
                rate_ppb,
                last_sample_age_ms,
                is_reference,
                epoch: st.epoch.epoch,
                newest_seen_epoch: st.epoch.newest_seen.max(st.epoch.epoch),
                holding: st.epoch.holding,
                steps: st.epoch.steps,
                last_step: st.epoch.last_step(now_mono_ns),
                steps_allowed: st.epoch.steps_allowed,
            },
            evaluated,
        )
    }

    /// Time sync exchanges rejected because their round trip measured below
    /// the side's physical minimum: some stamp was wrong.
    pub fn timesync_sub_minimum_rejects(&self) -> u64 {
        self.timesync.as_ref().map_or(0, |runtime| {
            u64::from(runtime.lock().v2.sub_minimum_rejects())
        })
    }

    /// Current time sync quality: lock state, error bound, pending offset and
    /// learned frequency. `None` when time sync is not configured.
    ///
    /// A read only: it changes no state (the lock hysteresis is committed by
    /// the node's own periodic evaluation), so observing a node never changes
    /// what it does.
    pub fn timesync_status(&self) -> Option<TimeSyncStatus> {
        let runtime = self.timesync.as_ref()?;
        let now_ms = self.monotonic_now_ms();
        let now_ns = self.monotonic_now_ns();
        let st = runtime.lock();
        st.cfg?;
        let has_usable_time = Self::timesync_has_usable_time_locked(&st, now_ns);
        let leader = st
            .tracker
            .as_ref()
            .and_then(|t| t.leader(now_ms, has_usable_time));
        Some(Self::timesync_status_peek_locked(&st, leader.as_ref(), now_ns).0)
    }

    /// Coarse-sets this node's network time to `unix_ns` at once (a step, not a
    /// slew) while it leads, e.g. when a station without an RTC first learns
    /// UTC. The step starts a new time-base epoch: followers re-anchor to it
    /// at once and order stamps across it. Returns `false` (nothing changed)
    /// while following a remote source or while steps are inhibited
    /// ([`Router::set_timesync_steps_allowed`]).
    pub fn step_local_network_time_ns(&self, unix_ns: i64) -> bool {
        let Some(t) = crate::timesync::NetworkTime::from_unix_ns(i128::from(unix_ns.max(0))) else {
            return false;
        };
        let steps_before = {
            let Some(runtime) = self.timesync.as_ref() else {
                return false;
            };
            let st = runtime.lock();
            if !st.epoch.steps_allowed {
                return false;
            }
            st.epoch.steps
        };
        if self.try_set_local_network_time(t.into()).is_err() {
            return false;
        }
        let Some(runtime) = self.timesync.as_ref() else {
            return false;
        };
        let now_ms = self.monotonic_now_ms();
        let now_ns = self.monotonic_now_ns();
        let mut st = runtime.lock();
        if Self::timesync_following_remote_locked(&st, now_ms, now_ns) {
            return false;
        }
        // The local setter above already stepped beyond the step threshold;
        // a step to the same reading needs no second epoch.
        if st.epoch.steps != steps_before {
            if let Some(last) = st.epoch.last_step.as_mut() {
                last.reason = TimeSyncStepReason::Explicit;
            }
        } else {
            Self::timesync_local_step_locked(
                &mut st,
                now_ns,
                unix_ns,
                TimeSyncStepReason::Explicit,
            );
        }
        true
    }

    /// The router's monotonic clock, ns: the timebase of transport stamps
    /// passed to [`Router::note_frame_sent`] and the `_at` receive calls.
    pub fn clock_now_ns(&self) -> u64 {
        self.monotonic_now_ns()
    }

    /// Current network time with nanosecond resolution, when available.
    pub fn network_time_ns(&self) -> Option<i128> {
        let runtime = self.timesync.as_ref()?;
        self.refresh_timesync_state(self.monotonic_now_ms());
        let now_ns = self.monotonic_now_ns();
        runtime.lock().disciplined_clock.read_unix_ns(now_ns)
    }

    /// Receives packed bytes from a side with the transport's receive
    /// instant (router-monotonic ns), e.g. captured in the RX interrupt.
    pub fn rx_packed_from_side_at(
        &self,
        bytes: &[u8],
        side: RouterSideId,
        rx_mono_ns: u64,
    ) -> TelemetryResult<()> {
        self.timesync_set_rx_override(rx_mono_ns);
        let result = self.rx_packed_from_side(bytes, side);
        self.timesync_set_rx_override(0);
        result
    }

    /// Queues packed bytes from a side with the transport's receive instant.
    pub fn rx_packed_queue_from_side_at(
        &self,
        bytes: &[u8],
        side: RouterSideId,
        rx_mono_ns: u64,
    ) -> TelemetryResult<()> {
        self.timesync_set_rx_override(rx_mono_ns);
        let result = self.rx_packed_queue_from_side(bytes, side);
        self.timesync_set_rx_override(0);
        result
    }

    fn timesync_set_rx_override(&self, rx_mono_ns: u64) {
        if let Some(runtime) = self.timesync.as_ref() {
            runtime.lock().v2.rx_override = rx_mono_ns;
        }
    }
}
