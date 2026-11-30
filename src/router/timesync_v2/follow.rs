//! Step thresholds, epoch changes, local stepping/steering and source following.

use super::*;

impl Router {
    /// Step threshold of the active configuration, ns.
    pub(in crate::router) fn timesync_step_threshold_ns(st: &TimeSyncRuntime) -> u64 {
        st.cfg.map_or(
            crate::timesync::TIMESYNC_DEFAULT_STEP_THRESHOLD_MS * 1_000_000,
            |cfg| cfg.step_threshold_ns(),
        )
    }

    /// Records an epoch change (or a step within the epoch when `to` is the
    /// current epoch) and invalidates every exchange stamp of the old base.
    /// The next announce and request go out at once.
    pub(in crate::router) fn timesync_epoch_changed_locked(
        st: &mut TimeSyncRuntime,
        to: u16,
        delta_ns: i64,
        reason: TimeSyncStepReason,
        now_ns: u64,
    ) {
        st.epoch.record(to, delta_ns, reason, now_ns);
        st.v2.clear_exchanges();
        st.pending_request = None;
        st.next_announce_mono_ms = 0;
        st.next_request_mono_ms = 0;
    }

    /// Steps this (leading) node's own clock to `target_ns` and starts a new
    /// epoch, so followers re-anchor at once and every node can order stamps
    /// across the step.
    pub(in crate::router) fn timesync_local_step_locked(
        st: &mut TimeSyncRuntime,
        now_ns: u64,
        target_ns: i64,
        reason: TimeSyncStepReason,
    ) {
        let delta = st
            .disciplined_clock
            .read_unix_ns_at(now_ns)
            .map_or(0, |current| target_ns.saturating_sub(current));
        let rate = st.disciplined_clock.rate_ppb();
        st.disciplined_clock
            .discipline_ns(now_ns, target_ns, rate, true);
        let next = st.epoch.next_epoch();
        Self::timesync_epoch_changed_locked(st, next, delta, reason, now_ns);
        st.v2.restart_acquisition();
    }

    /// Applies a local time source reading to this node's own clock while it
    /// does not follow a remote: a step and a new epoch beyond the step
    /// threshold (steps allowed), otherwise a slew at the reference rate.
    pub(in crate::router) fn timesync_local_steer_locked(
        st: &mut TimeSyncRuntime,
        now_ns: u64,
        target_ns: i64,
    ) {
        let threshold = Self::timesync_step_threshold_ns(st);
        let current = st.disciplined_clock.read_unix_ns_at(now_ns);
        match current {
            Some(current)
                if st.epoch.steps_allowed
                    && target_ns.saturating_sub(current).unsigned_abs() > threshold =>
            {
                Self::timesync_local_step_locked(
                    st,
                    now_ns,
                    target_ns,
                    TimeSyncStepReason::LocalSource,
                );
            }
            _ => {
                let ppm = st.cfg.map_or(
                    crate::timesync::TIMESYNC_DEFAULT_REFERENCE_SLEW_PPM,
                    |cfg| cfg.reference_slew_ppm,
                );
                st.disciplined_clock
                    .steer_unix_ns_at_rate(now_ns, target_ns, ppm);
            }
        }
    }

    /// Applies a target from the elected source, whose packets carry
    /// `src_epoch`.
    ///
    /// - Source in a newer epoch: adopt it, step to the target when it is off
    ///   by more than the acquisition step, and prove lock again.
    /// - Source in an older epoch: hold the clock (the source adopts this
    ///   node's epoch from its requests).
    /// - Same epoch: more than the step threshold behind, step forward; more
    ///   than the threshold (plus the target's own error bound, when known)
    ///   ahead, announce a newer epoch upstream and hold (before this node
    ///   first locked in the epoch it steps back instead, as when acquiring:
    ///   its stamps are still marked unsynced); otherwise
    ///   discipline (`rate_ppb`) or slew as before (`allow_step` permits the
    ///   usual acquisition step).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::router) fn timesync_follow_locked(
        st: &mut TimeSyncRuntime,
        now_ns: u64,
        target_ns: i64,
        rate_ppb: Option<i64>,
        src_epoch: u16,
        target_bound_ns: Option<u64>,
        allow_step: bool,
    ) -> Follow {
        let own = st.epoch.epoch;
        if src_epoch < own {
            st.epoch.holding = true;
            return Follow::Held;
        }
        st.epoch.holding = false;
        let threshold = Self::timesync_step_threshold_ns(st);
        let current = st.disciplined_clock.read_unix_ns_at(now_ns);
        let error = current.map(|c| target_ns.saturating_sub(c));
        let rate = rate_ppb.unwrap_or_else(|| st.disciplined_clock.rate_ppb());
        if src_epoch > own {
            let step = error.is_none_or(|e| e.unsigned_abs() > ACQUIRE_STEP_NS);
            if step {
                st.disciplined_clock
                    .discipline_ns(now_ns, target_ns, rate, true);
            } else if rate_ppb.is_some() {
                st.disciplined_clock
                    .discipline_ns(now_ns, target_ns, rate, false);
            } else {
                st.disciplined_clock.steer_unix_ns(now_ns, target_ns);
            }
            let delta = if step { error.unwrap_or(0) } else { 0 };
            Self::timesync_epoch_changed_locked(
                st,
                src_epoch,
                delta,
                TimeSyncStepReason::SourceEpoch,
                now_ns,
            );
            st.v2.restart_acquisition();
            return if step {
                Follow::Stepped
            } else {
                Follow::Steered
            };
        }
        // Before it first locks in this epoch a node's stamps are marked
        // unsynced, and it may still step either way (as when acquiring).
        let locked_before = st.v2.ever_locked;
        match error {
            Some(e)
                if e.unsigned_abs() > threshold
                    && (e > 0 || (!locked_before && target_bound_ns.is_some())) =>
            {
                // The samples describe the source, which did not change: only
                // this node's clock (and the stamps it served) moved.
                st.disciplined_clock
                    .discipline_ns(now_ns, target_ns, rate, true);
                Self::timesync_epoch_changed_locked(st, own, e, TimeSyncStepReason::Resync, now_ns);
                Follow::Stepped
            }
            Some(e)
                if e < 0
                    && locked_before
                    && target_bound_ns.is_some_and(|bound| {
                        e.unsigned_abs() > threshold.saturating_add(bound)
                    }) =>
            {
                // Stepping back inside this epoch would let this node's later
                // stamps sort before its earlier ones. Name a newer epoch
                // instead; the source adopts it from the next request.
                let next = st.epoch.next_epoch();
                Self::timesync_epoch_changed_locked(
                    st,
                    next,
                    0,
                    TimeSyncStepReason::Diverged,
                    now_ns,
                );
                st.epoch.holding = true;
                Follow::Held
            }
            _ => {
                match rate_ppb {
                    Some(rate) => st
                        .disciplined_clock
                        .discipline_ns(now_ns, target_ns, rate, allow_step),
                    None if allow_step => {
                        let rate = st.disciplined_clock.rate_ppb();
                        st.disciplined_clock
                            .discipline_ns(now_ns, target_ns, rate, true);
                    }
                    None => st.disciplined_clock.steer_unix_ns(now_ns, target_ns),
                }
                Follow::Steered
            }
        }
    }

    /// A leading node serving a request that carries a newer epoch adopts it:
    /// the follower's time base is the network's. When the follower's stamp
    /// disagrees with this clock by more than the step threshold the bases
    /// differ, and a still newer epoch names this node's base.
    ///
    /// `fresh_stamp` marks a time sync request, whose stamp is taken as it is
    /// sent: only such a stamp may serve as the network's time. While steps
    /// are inhibited ([`Router::set_timesync_steps_allowed`]) a leader that
    /// disagrees with a fresh, plausible (UTC) request stamp joins the
    /// network's time base instead of making every follower step to its own:
    /// the network stays continuous (a leader restarted while steps are inhibited), and the
    /// leader's local sources then correct it under the usual policy (slewed
    /// while inhibited, stepped once steps are allowed again). Any other packet
    /// in a newer epoch is adopted only when its stamp agrees with this clock.
    pub(in crate::router) fn timesync_leader_note_request_epoch_locked(
        st: &mut TimeSyncRuntime,
        req_epoch: u16,
        req_stamp_ms: u64,
        now_ns: u64,
        fresh_stamp: bool,
    ) {
        st.epoch.see(req_epoch, now_ns);
        if req_epoch <= st.epoch.epoch {
            if fresh_stamp && req_epoch == st.epoch.epoch {
                st.epoch.followed = true;
            }
            return;
        }
        let threshold_ms = Self::timesync_step_threshold_ns(st) / 1_000_000;
        let current = st.disciplined_clock.read_unix_ms(now_ns);
        let agrees = current.is_some_and(|now_ms| now_ms.abs_diff(req_stamp_ms) <= threshold_ms);
        if agrees {
            Self::timesync_epoch_changed_locked(
                st,
                req_epoch,
                0,
                TimeSyncStepReason::Renamed,
                now_ns,
            );
            return;
        }
        if !fresh_stamp {
            // A data packet's stamp may have waited in queues: never act on
            // a disagreement it shows. The next request settles it.
            return;
        }
        // Only a leader no follower shares a base with yet joins: one that is
        // followed is the reference, and a follower in a newer epoch on
        // another base (one that named a divergence) steps back onto it.
        if !st.epoch.steps_allowed && !st.epoch.followed && req_stamp_ms >= TIMESYNC_UTC_FLOOR_MS {
            let target_ns = (i128::from(req_stamp_ms) * 1_000_000).min(i128::from(i64::MAX)) as i64;
            let delta = current.map_or(0, |c| {
                target_ns.saturating_sub((i128::from(c) * 1_000_000) as i64)
            });
            let rate = st.disciplined_clock.rate_ppb();
            st.disciplined_clock
                .discipline_ns(now_ns, target_ns, rate, true);
            st.clock_anchored = true;
            Self::timesync_epoch_changed_locked(
                st,
                req_epoch,
                delta,
                TimeSyncStepReason::Joined,
                now_ns,
            );
            st.v2.restart_acquisition();
            return;
        }
        // A different base: a still newer epoch names this node's, and the
        // followers step onto it.
        Self::timesync_epoch_changed_locked(
            st,
            req_epoch
                .saturating_add(1)
                .min(crate::packet::MAX_TIME_EPOCH),
            0,
            TimeSyncStepReason::Renamed,
            now_ns,
        );
    }

    /// A relay serving a request that carries a newer epoch passes it upstream
    /// in its own requests.
    pub(in crate::router) fn timesync_note_subtree_epoch_locked(
        st: &mut TimeSyncRuntime,
        req_epoch: u16,
        now_ns: u64,
    ) {
        st.epoch.subtree = st.epoch.subtree.max(req_epoch);
        st.epoch.see(req_epoch, now_ns);
        if req_epoch > st.epoch.epoch {
            st.next_request_mono_ms = 0;
        }
    }

    /// Epoch this node's requests carry.
    pub(in crate::router) fn timesync_request_epoch_locked(st: &TimeSyncRuntime) -> u16 {
        st.epoch.request_epoch()
    }

    /// Interval to the next announce: short while an epoch change is still
    /// being announced in a burst.
    pub(in crate::router) fn timesync_next_announce_interval_locked(
        st: &mut TimeSyncRuntime,
        interval_ms: u64,
    ) -> u64 {
        if st.epoch.announce_burst > 0 {
            st.epoch.announce_burst -= 1;
            interval_ms.min(EPOCH_ANNOUNCE_BURST_MS)
        } else {
            interval_ms
        }
    }
}
