//! Request cookies, UTC reference reports and request/response exchange handling.

use super::*;

impl Router {
    /// Chooses the request's t1 cookie: the monotonic ms as before, or a UTC
    /// report (flag bit in seq) while one is fresh (5 s).
    pub(in crate::router) fn timesync_request_cookie_locked(
        st: &TimeSyncRuntime,
        seq: u64,
        now_ms: u64,
        now_ns: u64,
    ) -> (u64, u64) {
        if let Some((offset_ns, error_ns, at)) = st.v2.utc_report
            && now_ns.saturating_sub(at) <= 5_000_000_000
        {
            // The follower's own sync error adds to the reference's.
            let own = st.v2.discipline.error_bound_ns(now_ns).unwrap_or(u64::MAX);
            let error = error_ns.saturating_add(own);
            let code = if error == u64::MAX {
                127
            } else {
                encode_error_code(error)
            };
            if code != 127
                && let Some(word) =
                    encode_utc_report_word(offset_ns / 1_000, code, (seq & 0xFFFF) as u16)
            {
                return (seq | TIMESYNC_UTC_REPORT, word);
            }
        }
        (seq, now_ms)
    }

    /// Stores a follower's UTC report carried by a request.
    #[cfg(not(feature = "std"))]
    #[inline(always)]
    pub(in crate::router) fn timesync_note_utc_report_locked(
        _: &mut TimeSyncRuntime,
        _: &str,
        _: u64,
        _: u64,
        _: u64,
    ) {
    }

    #[cfg(feature = "std")]
    pub(in crate::router) fn timesync_note_utc_report_locked(
        st: &mut TimeSyncRuntime,
        sender: &str,
        seq: u64,
        t1: u64,
        now_ns: u64,
    ) {
        if seq & TIMESYNC_UTC_REPORT == 0 {
            return;
        }
        let (offset_us, code) = decode_utc_report_word(t1);
        if code == 127 {
            return;
        }
        let head = usize::from(st.v2.utc_reports_head);
        st.v2.utc_reports[head] = Some(UtcReferenceReport {
            sender_tag: timesync_sender_tag(sender),
            offset_ns: offset_us.saturating_mul(1_000),
            error_ns: decode_error_code(code),
            received_mono_ns: now_ns,
        });
        st.v2.utc_reports_head = ((head + 1) % 4) as u8;
    }

    /// Sets this node's absolute-time reference measurement (e.g. GPS UTC
    /// minus network time, measured at the GPS fix), sent to its source in
    /// the next requests while fresh (5 s). `None` stops reporting.
    pub fn set_utc_reference_offset(&self, report: Option<(i64, u64)>) {
        let Some(runtime) = self.timesync.as_ref() else {
            return;
        };
        let now_ns = self.monotonic_now_ns();
        runtime.lock().v2.utc_report =
            report.map(|(offset_ns, error_ns)| (offset_ns, error_ns, now_ns));
    }

    /// Takes the UTC reports followers sent since the last call (oldest first).
    #[cfg(feature = "std")]
    pub fn take_utc_reference_reports(&self) -> Vec<UtcReferenceReport> {
        let Some(runtime) = self.timesync.as_ref() else {
            return Vec::new();
        };
        let mut st = runtime.lock();
        let head = usize::from(st.v2.utc_reports_head);
        let mut out = Vec::new();
        for i in 0..4 {
            if let Some(r) = st.v2.utc_reports[(head + i) % 4].take() {
                out.push(r);
            }
        }
        out
    }

    /// Records an outgoing v2 request so its answers can be matched.
    pub(in crate::router) fn timesync_record_request_locked(
        st: &mut TimeSyncRuntime,
        seq: u64,
        cookie: u64,
        t1_ns: u64,
    ) {
        st.v2.push_exchange(Exchange {
            used: true,
            answered: false,
            counter: (seq & TIMESYNC_SEQ_COUNTER_MASK) as u32,
            cookie,
            t1_ns,
            ..Default::default()
        });
        st.v2.push_tx_mark(TxMark {
            state: MarkState::Queued,
            response: false,
            word0: seq,
            word1: cookie,
            ..Default::default()
        });
    }

    /// Builds the response words for a request and records the response for
    /// transmit stamping. `rx_ns` is the request's receive instant.
    pub(in crate::router) fn timesync_build_response_locked(
        st: &mut TimeSyncRuntime,
        requester: &str,
        seq: u64,
        t1: u64,
        now_mono_ns: u64,
        status: &TimeSyncStatus,
    ) -> (u64, u64, u64, u64) {
        let tag = timesync_sender_tag(requester);
        let rx_ns = st
            .v2
            .take_rx(tag, false, seq, t1)
            .map_or(st.v2.rx_instant(now_mono_ns), |(ns, _)| ns);
        let net_at = |st: &TimeSyncRuntime, mono: u64| {
            st.disciplined_clock.read_unix_ns_at(mono).or_else(|| {
                st.clock
                    .current_time(mono)
                    .and_then(|t| t.unix_time_ms)
                    .map(|ms| ms.saturating_mul(1_000_000).min(i64::MAX as u64) as i64)
            })
        };
        let t2_ns = net_at(st, rx_ns).unwrap_or(rx_ns as i64).max(0);
        let w2 = encode_v2_receive_word(
            (t2_ns / 1_000) as u64,
            status.state.is_synced(),
            if status.error_bound_ns == u64::MAX {
                127
            } else {
                encode_error_code(status.error_bound_ns)
            },
        );
        let w3 = st.v2.served_for(tag).map_or(0, |s| {
            encode_v2_transmit_word(u64::from(s.counter), s.t3_net_us)
        });
        let words = (seq, t1, w2, w3);
        st.v2.push_tx_mark(TxMark {
            state: MarkState::Queued,
            response: true,
            word0: words.0,
            word1: words.1,
            requester_tag: tag,
            ..Default::default()
        });
        words
    }

    /// Handles a response from the elected source, whose packet carries
    /// `src_epoch`. Returns `true` when the clock was steered.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::router) fn timesync_handle_response_locked(
        st: &mut TimeSyncRuntime,
        sender: &str,
        words: (u64, u64, u64, u64),
        side: Option<RouterSideId>,
        now_mono_ns: u64,
        anchored: bool,
        src_epoch: u16,
    ) -> bool {
        let (seq, t1, t2, t3) = words;
        if st.v2.source.as_deref() != Some(sender) {
            // New source: the oscillator is the same, the samples are not.
            st.v2.discipline.restart_keep_frequency();
            st.v2.source = Some(String::from(sender));
            st.v2.locked = false;
        }
        let tag = timesync_sender_tag(sender);
        let (t4_ns, response_len) = st
            .v2
            .take_rx(tag, true, seq, t1)
            .unwrap_or((st.v2.rx_instant(now_mono_ns), 0));
        if src_epoch != st.epoch.epoch {
            // Stamps of another time base never form a sample. A newer epoch
            // is adopted at the responder's receive stamp of this request: a
            // lower bound of its time now, so the exchanges that follow only
            // ever move the clock forward within the new epoch.
            let (t2_us, _, _) = decode_v2_receive_word(t2);
            let target = (t2_us as i64).saturating_mul(1_000);
            let elapsed = now_mono_ns.saturating_sub(t4_ns).min(i64::MAX as u64) as i64;
            let floor_ns = TIMESYNC_UTC_FLOOR_MS as i64 * 1_000_000;
            if src_epoch > st.epoch.epoch && (target >= floor_ns || !st.clock_anchored) {
                let target = target.saturating_add(elapsed);
                let followed = Self::timesync_follow_locked(
                    st,
                    now_mono_ns,
                    target,
                    None,
                    src_epoch,
                    None,
                    true,
                );
                if followed != Follow::Held {
                    st.clock_anchored = anchored && target >= floor_ns;
                    return true;
                }
            } else {
                st.epoch.holding = src_epoch < st.epoch.epoch;
            }
            return false;
        }
        // The source is in this node's epoch: nothing to hold for.
        st.epoch.holding = false;
        // The t1 cookie is the request's monotonic ms (unless it carried a UTC
        // report): the round trip is known even when the response came too
        // late to match an exchange slot.
        if seq & TIMESYNC_UTC_REPORT == 0 {
            let round_trip_ms = (t4_ns / 1_000_000).saturating_sub(t1);
            if round_trip_ms <= 60_000 {
                st.v2.last_round_trip_ms = round_trip_ms as u32;
            }
        }
        let counter = (seq & TIMESYNC_SEQ_COUNTER_MASK) as u32;
        let Some(idx) = st
            .v2
            .exchanges
            .iter()
            .position(|e| e.used && !e.answered && e.counter == counter && e.cookie == t1)
        else {
            return false;
        };
        let rate = st.disciplined_clock.rate_ppb();
        let sample = {
            let (t2_us, source_synced, code) = decode_v2_receive_word(t2);
            // A known bound passes through whole (a source more than 1 s off
            // says so); only an unknown one (code 127) stands in as 1 s.
            let source_error_ns = if code == 127 {
                UNKNOWN_SOURCE_ERROR_NS
            } else {
                decode_error_code(code)
            };
            {
                let ex = &mut st.v2.exchanges[idx];
                ex.answered = true;
                ex.t4_ns = t4_ns;

                ex.t2_net_us = t2_us;
                ex.source_error_ns = source_error_ns;
                ex.response_len = response_len;
            }
            decode_v2_transmit_word(t3).and_then(|(prev, t3_us)| {
                let prev_idx = st.v2.exchanges.iter().position(|e| {
                    e.used && e.answered && (e.counter & 0xFF) as u8 == prev && e.t1_ns != 0
                })?;
                let ex = st.v2.exchanges[prev_idx];
                st.v2.exchanges[prev_idx].used = false;
                let asymmetry = st.v2.asymmetry_ns(side, &ex);
                let min_round_trip = st.v2.min_round_trip_ns(side, &ex);
                let stamp_ns = st.v2.path_entry(side).map_or(0, |(_, stamp)| stamp);
                let (t2_ns, t3_ns) = (
                    (ex.t2_net_us as i64).saturating_mul(1_000),
                    (t3_us as i64).saturating_mul(1_000),
                );
                if t3_ns < t2_ns {
                    // The responder's own stamps are inconsistent.
                    return None;
                }
                // Path delay (round trip less turnaround) on our stamps. Below a
                // described physical minimum, even negative (a reply before its
                // request), it proves one of our stamps wrong: keep the deficit as
                // evidence and leave the exchange out; never clamp it into a
                // direct crossing. (On an undescribed side a negative delay is
                // dropped as before: the responder's slewing clock can cause it.)
                let round_trip = ex.t4_ns as i64 - ex.t1_ns as i64;
                let delay = round_trip + mul_div(round_trip, rate, 1_000_000_000) - (t3_ns - t2_ns);
                let slack = 2 * i64::from(stamp_ns) + TIMESYNC_MIN_DELAY_TOLERANCE_NS as i64;
                let floor = min_round_trip.min(i64::MAX as u64) as i64;
                if floor != 0 && delay < floor - slack {
                    return Some(Err((floor - delay) as u64));
                }
                exchange_sample(
                    ex.t1_ns,
                    t2_ns,
                    t3_ns,
                    ex.t4_ns,
                    ex.source_error_ns,
                    asymmetry,
                    rate,
                )
                .map(|mut sample| {
                    sample.min_half_delay_ns =
                        (min_round_trip / 2).min(u64::from(sample.half_delay_ns)) as u32;
                    sample.stamp_error_ns = stamp_ns;
                    sample.source_unsynced = !source_synced;
                    Ok(sample)
                })
            })
        };
        let sample = match sample {
            None => return false,
            Some(Err(deficit)) => {
                st.v2.sub_minimum_rejects = st.v2.sub_minimum_rejects.saturating_add(1);
                st.v2.discipline.note_stamp_deficit(deficit, now_mono_ns);
                return false;
            }
            Some(Ok(sample)) => sample,
        };
        if let Some(target) = st.v2.discipline.target(sample.mono_ns)
            && target
                .net_ns
                .wrapping_sub((sample.mono_ns as i64).wrapping_add(sample.phi_ns))
                .unsigned_abs()
                > 1_000_000_000
        {
            // The source's own clock stepped (uptime replaced by UTC, a new
            // epoch): old samples describe a different timescale.
            st.v2.discipline.restart_keep_frequency();
        }
        if !st.v2.discipline.offer(sample) {
            return false;
        }
        Self::timesync_discipline_steer_locked(st, now_mono_ns, anchored, src_epoch);
        true
    }

    fn timesync_discipline_steer_locked(
        st: &mut TimeSyncRuntime,
        now_mono_ns: u64,
        anchored: bool,
        src_epoch: u16,
    ) {
        let Some(target) = st.v2.discipline.target(now_mono_ns) else {
            return;
        };
        let floor_ns = TIMESYNC_UTC_FLOOR_MS as i64 * 1_000_000;
        let anchored = anchored && target.net_ns >= floor_ns;
        let current = st.disciplined_clock.read_unix_ns_at(now_mono_ns);
        if !anchored && current.is_some_and(|c| c >= floor_ns) {
            // Unanchored time never drags a clock that already reads UTC.
            return;
        }
        let error = current.map(|c| (target.net_ns - c).unsigned_abs());
        let allow_step = match error {
            None => true,
            // UTC replaces unanchored time at once.
            Some(_) if anchored && !st.clock_anchored => true,
            // Before first lock timestamps are marked unsynced: converge now.
            // Once locked, slew only.
            Some(e) => {
                (!st.v2.ever_locked && e > ACQUIRE_STEP_NS)
                    // The source re-anchored (a station coarse-set its UTC):
                    // the first sample of the new timescale steps.
                    || (st.v2.discipline.len() <= 1 && e > 1_000_000_000)
            }
        };
        // A forward error beyond the step threshold steps; one as far ahead,
        // beyond what the exchange itself may be off, names a newer epoch.
        let bound = st.v2.discipline.error_bound_ns(now_mono_ns);
        let followed = Self::timesync_follow_locked(
            st,
            now_mono_ns,
            target.net_ns,
            Some(target.rate_ppb),
            src_epoch,
            bound,
            allow_step,
        );
        if followed != Follow::Held {
            st.clock_anchored = anchored;
        }
    }
}
