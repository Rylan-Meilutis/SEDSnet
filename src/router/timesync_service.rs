//! Time-sync runtime state, steering helpers and the time-sync service loop.

use super::*;

#[cfg(feature = "timesync")]
#[derive(Debug, Clone)]
pub(super) struct PendingTimeSyncRequest {
    seq: u64,
    t1_mono_ms: u64,
    source: String,
}

#[cfg(feature = "timesync")]
#[derive(Debug, Clone)]
pub(super) struct RemoteTimeSyncSource {
    pub(super) last_sample_mono_ms: u64,
    pub(super) sample_unix_ms: u64,
    side: Option<RouterSideId>,
    /// Time-base epoch of `sample_unix_ms`.
    pub(super) epoch: u16,
}

#[cfg(feature = "timesync")]
#[derive(Debug, Clone)]
pub(super) struct TimeSyncRuntime {
    pub(super) cfg: Option<TimeSyncConfig>,
    pub(super) tracker: Option<TimeSyncTracker>,
    pub(super) clock: NetworkClock,
    pub(super) disciplined_clock: SlewedNetworkClock,
    pub(super) remote_sources: OrdMap<String, Box<RemoteTimeSyncSource>>,
    pub(super) next_seq: u64,
    pub(super) next_announce_mono_ms: u64,
    pub(super) next_request_mono_ms: u64,
    pub(super) pending_request: Option<PendingTimeSyncRequest>,
    pub(super) clock_anchored: bool,
    pub(super) v2: timesync_v2::TimeSyncV2,
    /// Survives configuration changes: an epoch never goes back.
    pub(super) epoch: timesync_v2::EpochState,
    /// The leader `poll_timesync` elected last, kept so the next poll can
    /// refresh it in place instead of copying the sender name every time.
    pub(super) leader_scratch: Option<TimeSyncLeader>,
}

#[cfg(feature = "timesync")]
impl TimeSyncRuntime {
    pub(super) fn new(
        cfg: Option<TimeSyncConfig>,
        epoch: Arc<core::sync::atomic::AtomicU16>,
    ) -> Self {
        Self {
            tracker: cfg.map(TimeSyncTracker::new),
            cfg,
            clock: NetworkClock::default(),
            disciplined_clock: SlewedNetworkClock::new(
                cfg.map(|c| c.max_slew_ppm)
                    .unwrap_or(TimeSyncConfig::default().max_slew_ppm),
            ),
            remote_sources: Default::default(),
            next_seq: 1,
            next_announce_mono_ms: 0,
            next_request_mono_ms: 0,
            pending_request: None,
            clock_anchored: false,
            v2: Default::default(),
            epoch: timesync_v2::EpochState::new(epoch),
            leader_scratch: None,
        }
    }
}

impl Router {
    #[cfg(feature = "timesync")]
    pub(super) fn timesync_following_remote_locked(
        st: &TimeSyncRuntime,
        now_ms: u64,
        now_ns: u64,
    ) -> bool {
        let usable = Self::timesync_has_usable_time_locked(st, now_ns);
        st.tracker
            .as_ref()
            .is_some_and(|t| t.leader_is_remote(now_ms, usable))
    }

    #[cfg(feature = "timesync")]
    pub(super) fn reconcile_pending_timesync_request_locked(
        st: &mut TimeSyncRuntime,
        leader: &Option<TimeSyncLeader>,
        now_ms: u64,
    ) {
        let active_remote = match leader {
            Some(TimeSyncLeader::Remote(remote)) => Some(remote.sender.as_str()),
            _ => None,
        };
        let should_clear = st.pending_request.as_ref().is_some_and(|pending| {
            Some(pending.source.as_str()) != active_remote
                || now_ms < pending.t1_mono_ms
                || now_ms.saturating_sub(pending.t1_mono_ms)
                    > st.cfg.map_or(0, |cfg| {
                        // A lost exchange must not block the next one for
                        // the whole source timeout: wait two round trips.
                        st.v2
                            .last_round_trip_ms()
                            .saturating_mul(2)
                            .saturating_add(500)
                            .clamp(1_000, cfg.source_timeout_ms.max(1_000))
                    })
        });
        if should_clear {
            // The next request still keeps its interval (never more requests
            // outstanding than the round trip allows).
            st.pending_request = None;
        }
    }

    /// Steps an unanchored disciplined clock onto a local UTC reference and
    /// publishes the local candidate quality to the tracker.
    #[cfg(feature = "timesync")]
    pub(super) fn timesync_local_quality_locked(
        st: &mut TimeSyncRuntime,
        now_mono_ns: u64,
        sender: &str,
    ) -> bool {
        let reference = {
            let remote = &st.remote_sources;
            st.clock
                .current_unix_ms_filtered(now_mono_ns, |name| {
                    name != INTERNAL_TIMESYNC_SOURCE_ID && !remote.contains_key(name)
                })
                .filter(|unix_ms| *unix_ms >= TIMESYNC_UTC_FLOOR_MS)
        };
        st.v2.local_reference = reference.is_some();
        if let Some(unix_ms) = reference
            && !st.clock_anchored
        {
            match st.disciplined_clock.read_unix_ms(now_mono_ns) {
                None => st.disciplined_clock.step_unix_ms(now_mono_ns, unix_ms),
                // Unanchored time replaced by UTC: a new time base.
                Some(current) if current.abs_diff(unix_ms) > TIMESYNC_STEP_THRESHOLD_MS => {
                    let target_ns =
                        (i128::from(unix_ms) * 1_000_000).min(i128::from(i64::MAX)) as i64;
                    Self::timesync_local_step_locked(
                        st,
                        now_mono_ns,
                        target_ns,
                        crate::timesync::TimeSyncStepReason::UtcAnchor,
                    );
                }
                Some(_) => {}
            }
            st.clock_anchored = true;
        }
        // A node disciplined from an anchored source keeps carrying UTC when
        // that source goes away: it may lead (holdover/bridge) as anchored.
        // Only while no anchored remote is available (otherwise UTC learned
        // from that remote would outrank it) and while the holdover bound is
        // still within the lock threshold.
        let held_utc = st.clock_anchored
            && st.v2.is_locked()
            && !st.v2.discipline_is_empty()
            && !st.tracker.as_ref().is_some_and(|t| {
                t.best_active_source(now_mono_ns / 1_000_000)
                    .is_some_and(|src| src.quality().anchored)
            });
        let anchored = (reference.is_some() || held_utc)
            && st
                .disciplined_clock
                .read_unix_ms(now_mono_ns)
                .is_some_and(|unix_ms| unix_ms >= TIMESYNC_UTC_FLOOR_MS);
        if let Some(tracker) = st.tracker.as_mut() {
            tracker.set_local_time_anchored(anchored);
            tracker.set_local_sender(sender);
        }
        anchored
    }

    /// Steers toward the elected remote's announced time (`src_epoch` is the
    /// epoch its announce carried). UTC replaces unanchored time with a step;
    /// unanchored time never drags a clock that already reads plausible UTC.
    /// Announced time lags the truth by its queueing, so it may step a clock
    /// forward or into a newer epoch, but never names a divergence.
    #[cfg(feature = "timesync")]
    pub(super) fn timesync_steer_remote_locked(
        st: &mut TimeSyncRuntime,
        now_mono_ns: u64,
        target_ms: u64,
        anchored: bool,
        src_epoch: u16,
    ) {
        let anchored = anchored && target_ms >= TIMESYNC_UTC_FLOOR_MS;
        let current = st.disciplined_clock.read_unix_ms(now_mono_ns);
        let target_ns = (i128::from(target_ms) * 1_000_000).min(i128::from(i64::MAX)) as i64;
        if !st.disciplined_clock.is_initialized() {
            if src_epoch < st.epoch.epoch {
                st.epoch.holding = true;
                return;
            }
            st.disciplined_clock.steer_unix_ms(now_mono_ns, target_ms);
            st.clock_anchored = anchored;
            if src_epoch > st.epoch.epoch {
                Self::timesync_epoch_changed_locked(
                    st,
                    src_epoch,
                    0,
                    crate::timesync::TimeSyncStepReason::SourceEpoch,
                    now_mono_ns,
                );
            }
        } else if anchored
            || target_ms >= TIMESYNC_UTC_FLOOR_MS
            || current.is_none_or(|current| current < TIMESYNC_UTC_FLOOR_MS)
        {
            // UTC replacing unanchored time steps (5 s, or the configured
            // step threshold when smaller).
            let allow_step = anchored
                && !st.clock_anchored
                && current
                    .is_none_or(|current| current.abs_diff(target_ms) > TIMESYNC_STEP_THRESHOLD_MS);
            let followed = Self::timesync_follow_locked(
                st,
                now_mono_ns,
                target_ns,
                None,
                src_epoch,
                None,
                allow_step,
            );
            if followed != timesync_v2::Follow::Held {
                st.clock_anchored = anchored;
            }
        }
    }

    /// Returns the announce priority word and upstream side while this node may
    /// re-serve its elected remote downstream at the next stratum.
    #[cfg(feature = "timesync")]
    fn timesync_reserve_locked(
        st: &TimeSyncRuntime,
        leader: Option<&TimeSyncLeader>,
        now_mono_ns: u64,
        multi_side: bool,
    ) -> Option<(u64, RouterSideId)> {
        let Some(TimeSyncLeader::Remote(remote)) = leader else {
            return None;
        };
        let side = st.remote_sources.get(remote.sender.as_str())?.side?;
        let current = st.disciplined_clock.read_unix_ms(now_mono_ns)?;
        let quality = remote.quality();
        (multi_side && quality.stratum < TIMESYNC_MAX_STRATUM).then(|| {
            let word = encode_timesync_priority(TimeSyncQuality {
                anchored: quality.anchored && st.clock_anchored && current >= TIMESYNC_UTC_FLOOR_MS,
                stratum: quality.stratum + 1,
                priority: quality.priority,
                upstream: timesync_sender_tag(&remote.sender),
            });
            (word, side)
        })
    }

    #[cfg(feature = "timesync")]
    fn timesync_has_multiple_sides(&self) -> bool {
        self.state.lock().sides.iter().flatten().nth(1).is_some()
    }

    ///Helper function for relay_send
    #[inline]
    pub(super) fn enqueue_to_sides(
        &self,
        data: RouterItem,
        exclude: Option<RouterSideId>,
        ignore_local: bool,
    ) -> TelemetryResult<()> {
        let Some(data) = self.clear_intermediate_hop_targets(data, true)? else {
            return Ok(());
        };
        let (plan, mut st) = self.remote_side_plan_locked(&data, exclude)?;
        let ty = Self::item_data_type(&data)?;
        let priority = if st.is_managed_variable(ty.as_u32()) {
            crate::transport_priority(DataType::ManagedVariableValue)
        } else {
            Self::router_item_priority(&data)?
        };

        for &idx in plan.as_slice() {
            st.push_transmit(TxQueued {
                disposable: TX_FRESH,
                item: RouterTxItem::ToSide {
                    src: exclude,
                    dst: idx,
                    data: data.clone(),
                },
                ignore_local,
                priority,
                delivery_state: QueuedDelivery::Untracked,
                accepted_type: 0,
                deferred_since_ms: 0,
                retry_after_ms: 0,
            })?;
        }

        Ok(())
    }

    /// Timestamp of a time sync request carrying `epoch`. A relay that passes
    /// a follower's newer epoch upstream stamps 0: its own clock is not in that
    /// epoch's time base, so its stamp must not let the leader conclude that
    /// the bases agree (the leader then names a newer epoch of its own).
    #[cfg(feature = "timesync")]
    pub(super) fn timesync_request_stamp(&self, epoch: u16) -> u64 {
        if epoch > self.network_time_epoch() {
            0
        } else {
            self.packet_timestamp_ms()
        }
    }

    /// Network time and its epoch for an announce (monotonic time and epoch
    /// 0 before network time exists).
    #[cfg(feature = "timesync")]
    fn timesync_announce_stamp(&self) -> (u64, u16) {
        self.network_time_ms_with_epoch()
            .unwrap_or_else(|| (self.monotonic_now_ms(), self.network_time_epoch()))
    }

    /// A time sync packet stamped with `epoch`: the epoch its payload times
    /// were taken in (requests carry the newest epoch this node knows of).
    #[cfg(feature = "timesync")]
    pub(crate) fn timesync_packet(
        &self,
        ty: DataType,
        words: &[u64],
        timestamp: u64,
        epoch: u16,
    ) -> TelemetryResult<Packet> {
        let sender = self.sender_arc();
        // Time sync packets take their nonce from their own counter,
        // 128..=16383 in turn (two ULEB128 bytes; a hashed packet nonce takes
        // up to three), so a time sync response stays as small as a frame allows
        // with the epoch, and no two of the last 16256 time sync packets of
        // this node share a nonce (receipt IDs stay distinct). Time sync
        // packets are never sealed end to end (internal control traffic; the
        // frame encoder refuses it), so this nonce never feeds an AEAD nonce.
        let pkt = Packet::new(
            ty,
            &[DataEndpoint::TimeSync],
            sender.as_ref(),
            timestamp,
            encode_slice_le(words),
        )?;
        let nonce = timesync_v2::next_timesync_nonce();
        Ok(pkt.with_nonce(nonce).with_time_epoch(epoch))
    }

    #[cfg(feature = "timesync")]
    #[allow(clippy::too_many_arguments)]
    fn queue_internal_timesync_response(
        &self,
        seq: u64,
        t1_mono_ms: u64,
        t2_network_ms: u64,
        t3_network_ms: u64,
        dst: Option<RouterSideId>,
        called_from_queue: bool,
        epoch: u16,
    ) -> TelemetryResult<()> {
        let pkt = self.timesync_packet(
            DataType::TimeSyncResponse,
            &[seq, t1_mono_ms, t2_network_ms, t3_network_ms],
            self.packet_timestamp_ms(),
            epoch,
        )?;
        match dst {
            Some(dst) => self.emit_internal_tx(
                RouterTxItem::ToSide {
                    src: None,
                    dst,
                    data: RouterItem::Packet(pkt),
                },
                true,
                called_from_queue,
            ),
            None => self.emit_internal_tx(
                RouterTxItem::Broadcast(RouterItem::Packet(pkt)),
                true,
                called_from_queue,
            ),
        }
    }

    #[cfg(feature = "timesync")]
    fn queue_internal_timesync_to_sides(
        &self,
        ty: DataType,
        words: &[u64],
        sides: &[RouterSideId],
        timestamp: u64,
        epoch: u16,
    ) -> TelemetryResult<()> {
        let pkt = self.timesync_packet(ty, words, timestamp, epoch)?;
        for &dst in sides {
            self.emit_internal_tx(
                RouterTxItem::ToSide {
                    src: None,
                    dst,
                    data: RouterItem::Packet(pkt.clone()),
                },
                true,
                true,
            )?;
        }
        Ok(())
    }

    #[cfg(feature = "timesync")]
    /// Runs one time sync maintenance cycle and queues any required announce or request packets.
    ///
    /// The elected leader announces on every side. A node following a remote
    /// re-serves it at the next stratum only on its other sides, and requests
    /// time from that remote on the side its announces arrive from.
    pub fn poll_timesync(&self) -> TelemetryResult<bool> {
        if self.timesync.is_none() {
            return Ok(false);
        }

        let now_ms = self.monotonic_now_ms();
        let now_ns = self.monotonic_now_ns();
        let sender = self.sender_arc();
        let multi_side = self.timesync_has_multiple_sides();
        let mut queued_any = false;
        let mut announce_priority = None;
        let mut reserve = None;
        let mut request = None;

        {
            let mut st = self
                .timesync
                .as_ref()
                .expect("local time service enabled")
                .lock();
            st.clock.prune_expired(now_ms);
            let timeout_ms = st.cfg.map(|cfg| cfg.source_timeout_ms).unwrap_or(0);
            st.remote_sources
                .retain(|_, src| now_ms.saturating_sub(src.last_sample_mono_ms) <= timeout_ms);
            let Some(cfg) = st.cfg else {
                return Ok(false);
            };

            let local_anchored = Self::timesync_local_quality_locked(&mut st, now_ns, &sender);
            let has_usable_time = Self::timesync_has_usable_time_locked(&st, now_ns);
            let mut leader = core::mem::take(&mut st.leader_scratch);
            let announce_prio = if let Some(tracker) = st.tracker.as_mut() {
                tracker.poll_election(now_ms, has_usable_time, &mut leader)
            } else {
                leader = None;
                None
            };
            Self::reconcile_pending_timesync_request_locked(&mut st, &leader, now_ms);

            if let Some(TimeSyncLeader::Remote(remote)) = leader.as_ref()
                && !st.v2.has_samples_from(&remote.sender)
            {
                Self::timesync_steer_projected_locked(&mut st, remote, now_ms, now_ns);
            }
            let _ = Self::timesync_status_locked(&mut st, leader.as_ref(), now_ns);

            if now_ms >= st.next_announce_mono_ms {
                if let Some(priority) = announce_prio {
                    announce_priority = Some(encode_timesync_priority(TimeSyncQuality {
                        anchored: local_anchored,
                        stratum: 0,
                        priority,
                        upstream: 0,
                    }));
                    let interval = Self::timesync_next_announce_interval_locked(
                        &mut st,
                        cfg.announce_interval_ms,
                    );
                    st.next_announce_mono_ms = now_ms.saturating_add(interval);
                } else if let Some(found) =
                    Self::timesync_reserve_locked(&st, leader.as_ref(), now_ns, multi_side)
                {
                    reserve = Some(found);
                    let interval = Self::timesync_next_announce_interval_locked(
                        &mut st,
                        cfg.announce_interval_ms,
                    );
                    st.next_announce_mono_ms = now_ms.saturating_add(interval);
                }
            }

            if let Some(TimeSyncLeader::Remote(remote)) = leader.as_ref()
                && now_ms >= st.next_request_mono_ms
                && st.pending_request.is_none()
            {
                let seq = st.next_seq & crate::timesync::TIMESYNC_SEQ_COUNTER_MASK;
                st.next_seq = ((seq + 1) & crate::timesync::TIMESYNC_SEQ_COUNTER_MASK).max(1);
                // A request on a known side names its target so other servers on
                // a shared segment stay silent. Legacy servers echo the word.
                let side = st
                    .remote_sources
                    .get(&remote.sender)
                    .and_then(|src| src.side);
                let seq = side.map_or(seq, |_| {
                    (u64::from(timesync_sender_tag(&remote.sender)) << 32) | seq
                });
                // A follower whose bound is tight exchanges less often: the
                // learned frequency carries the clock between samples and the
                // radio is busy. One still acquiring, or whose bound grew (lost
                // or queued exchanges, a step), asks twice as often.
                let interval = if st.v2.is_locked()
                    && st
                        .v2
                        .bound_ns(now_ns)
                        .is_some_and(|bound| bound <= timesync_v2::RELAXED_REQUEST_BOUND_NS)
                {
                    cfg.request_interval_ms
                        .saturating_mul(timesync_v2::LOCKED_REQUEST_DIVISOR)
                } else if st.v2.is_locked() {
                    cfg.request_interval_ms
                } else {
                    (cfg.request_interval_ms / 2).max(timesync_v2::FAST_REQUEST_MIN_MS)
                }
                // Never more requests outstanding than the round trip allows.
                .max(st.v2.last_round_trip_ms());
                st.next_request_mono_ms = now_ms.saturating_add(interval);
                // A fresh absolute-time report rides in the t1 cookie word.
                let (seq, cookie) = Self::timesync_request_cookie_locked(&st, seq, now_ms, now_ns);
                Self::timesync_record_request_locked(&mut st, seq, cookie, now_ns);
                st.pending_request = Some(PendingTimeSyncRequest {
                    seq,
                    t1_mono_ms: cookie,
                    source: remote.sender.clone(),
                });
                request = Some((seq, cookie, side, Self::timesync_request_epoch_locked(&st)));
            }
            st.leader_scratch = leader;
        }

        if let Some(priority) = announce_priority {
            let (time_ms, epoch) = self.timesync_announce_stamp();
            let pkt = self.timesync_packet(
                DataType::TimeSyncAnnounce,
                &[priority, time_ms],
                time_ms,
                epoch,
            )?;
            self.tx_queue_item(RouterTxItem::Broadcast(RouterItem::Packet(pkt)))?;
            queued_any = true;
        }
        if let Some((priority, upstream)) = reserve {
            let sides: Vec<RouterSideId> = {
                let st = self.state.lock();
                self.eligible_side_ids_locked(&st, None, Some(DataType::TimeSyncAnnounce), false)
                    .into_iter()
                    .filter(|&side| side != upstream)
                    .collect()
            };
            if !sides.is_empty() {
                let (time_ms, epoch) = self.timesync_announce_stamp();
                self.queue_internal_timesync_to_sides(
                    DataType::TimeSyncAnnounce,
                    &[priority, time_ms],
                    &sides,
                    time_ms,
                    epoch,
                )?;
                queued_any = true;
            }
        }
        match request {
            Some((seq, t1_mono_ms, Some(side), epoch)) => {
                self.queue_internal_timesync_to_sides(
                    DataType::TimeSyncRequest,
                    &[seq, t1_mono_ms],
                    &[side],
                    self.timesync_request_stamp(epoch),
                    epoch,
                )?;
                queued_any = true;
            }
            Some((seq, t1_mono_ms, None, epoch)) => {
                self.queue_internal_timesync_request(seq, t1_mono_ms, true, epoch)?;
                queued_any = true;
            }
            None => {}
        }

        Ok(queued_any)
    }

    #[cfg(feature = "timesync")]
    pub(super) fn handle_internal_timesync_packet(
        &self,
        pkt: &Packet,
        src: Option<RouterSideId>,
        called_from_queue: bool,
    ) -> TelemetryResult<bool> {
        let Some(cfg) = self.cfg.timesync_config() else {
            if self.should_route_remote(&RouterItem::Packet(pkt.clone()), src)? {
                self.relay_send(RouterItem::Packet(pkt.clone()), src, called_from_queue)?;
            }
            return Ok(true);
        };

        let now_mono_ms = self.monotonic_now_ms();
        let now_mono_ns = self.monotonic_now_ns();
        let sender = self.sender_arc();
        let multi_side = self.timesync_has_multiple_sides();
        let local_address = self.state.lock().local_address.address;
        let mut response = None;
        let mut poll_after = false;
        // An answered exchange times its side's round trip.
        #[cfg(feature = "path-estimation")]
        let mut path_round_trip: Option<(RouterSideId, u64)> = None;

        {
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
            if st.tracker.is_none() {
                return Ok(true);
            }

            match pkt.data_type() {
                DataType::TimeSyncAnnounce => {
                    let ann = decode_timesync_announce(pkt)?;
                    let quality = decode_timesync_quality(ann.priority, ann.time_ms);
                    // Stage all three new records/keys before changing leader,
                    // sample cache or current time. A refused allocation drops
                    // only this update, preserving every prior source.
                    let tracker_update = st
                        .tracker
                        .as_ref()
                        .expect("tracker checked above")
                        .prepare_source(pkt.sender(), ann, now_mono_ms)?;
                    let remote_update = crate::peer_record::prepare(
                        &st.remote_sources,
                        pkt.sender(),
                        RemoteTimeSyncSource {
                            last_sample_mono_ms: now_mono_ms,
                            sample_unix_ms: ann.time_ms,
                            side: src,
                            epoch: pkt.time_epoch(),
                        },
                    )?;
                    let clock_update = st.clock.prepare_source(
                        pkt.sender(),
                        quality.priority,
                        PartialNetworkTime::from_unix_ms(ann.time_ms),
                        now_mono_ms,
                        now_mono_ns,
                        Some(cfg.source_timeout_ms),
                    )?;
                    remote_update.commit(&mut st.remote_sources);
                    st.clock.commit_source(clock_update);
                    let should_steer = {
                        let tracker = st.tracker.as_mut().expect("tracker checked above");
                        tracker.commit_source(tracker_update);
                        matches!(tracker.leader(now_mono_ms, has_usable_time),
                            Some(TimeSyncLeader::Remote(ref remote)) if remote.sender == pkt.sender())
                    } && (!st.v2.has_samples_from(pkt.sender())
                        // UTC replacing unanchored time is taken from the
                        // announce at once, as before.
                        || (quality.anchored && !st.clock_anchored)
                        // So is a new epoch: the source stepped.
                        || pkt.time_epoch() > st.epoch.epoch);
                    if should_steer {
                        Self::timesync_steer_remote_locked(
                            &mut st,
                            now_mono_ns,
                            ann.time_ms,
                            quality.anchored,
                            pkt.time_epoch(),
                        );
                    }
                    poll_after = true;
                }
                DataType::TimeSyncRequest => {
                    let req = decode_timesync_request(pkt)?;
                    let target = (req.seq >> 32) as u32;
                    let should_serve = {
                        let tracker = st.tracker.as_ref().expect("tracker checked above");
                        let leader = tracker.leader(now_mono_ms, has_usable_time);
                        tracker.should_serve(now_mono_ms, has_usable_time)
                            || Self::timesync_reserve_locked(
                                &st,
                                leader.as_ref(),
                                now_mono_ns,
                                multi_side,
                            )
                            .is_some()
                    } && (target == 0
                        || target == timesync_sender_tag(&sender)
                        || target == local_address);
                    if should_serve {
                        let leader = st
                            .tracker
                            .as_ref()
                            .and_then(|tracker| tracker.leader(now_mono_ms, has_usable_time));
                        // A follower in a newer epoch: the leader adopts it,
                        // a relay passes it upstream.
                        if matches!(leader, Some(TimeSyncLeader::Local { .. })) {
                            Self::timesync_leader_note_request_epoch_locked(
                                &mut st,
                                pkt.time_epoch(),
                                pkt.timestamp(),
                                now_mono_ns,
                                true,
                            );
                        } else if pkt.time_epoch() > st.epoch.epoch {
                            Self::timesync_note_subtree_epoch_locked(
                                &mut st,
                                pkt.time_epoch(),
                                now_mono_ns,
                            );
                        }
                        let status =
                            Self::timesync_status_locked(&mut st, leader.as_ref(), now_mono_ns);
                        Self::timesync_note_utc_report_locked(
                            &mut st,
                            pkt.sender(),
                            req.seq,
                            req.t1_ms,
                            now_mono_ns,
                        );
                        let (seq, t1, t2, t3) = Self::timesync_build_response_locked(
                            &mut st,
                            pkt.sender(),
                            req.seq,
                            req.t1_ms,
                            now_mono_ns,
                            &status,
                        );
                        response = Some((seq, t1, t2, t3, src, st.epoch.epoch));
                    }
                }
                DataType::TimeSyncResponse => {
                    let resp = decode_timesync_response(pkt)?;
                    let source_quality = st.tracker.as_ref().and_then(|tracker| {
                        match tracker.leader(now_mono_ms, has_usable_time) {
                            Some(TimeSyncLeader::Remote(remote))
                                if remote.sender == pkt.sender() =>
                            {
                                Some(remote.quality())
                            }
                            _ => None,
                        }
                    });
                    if let Some(quality) = source_quality {
                        let answered = st.pending_request.as_ref().is_some_and(|pending| {
                            pending.seq == resp.seq
                                && pending.t1_mono_ms == resp.t1_ms
                                && pending.source == pkt.sender()
                        });
                        if answered {
                            st.pending_request = None;
                            #[cfg(feature = "path-estimation")]
                            if resp.seq & crate::timesync::TIMESYNC_UTC_REPORT == 0
                                && let Some(side) = src
                            {
                                path_round_trip =
                                    Some((side, now_mono_ms.saturating_sub(resp.t1_ms)));
                            }
                        }
                        let steered = Self::timesync_handle_response_locked(
                            &mut st,
                            pkt.sender(),
                            (resp.seq, resp.t1_ms, resp.t2_ms, resp.t3_ms),
                            src,
                            now_mono_ns,
                            quality.anchored,
                            pkt.time_epoch(),
                        );
                        let epoch = st.epoch.epoch;
                        if steered
                            && let Some(now_unix_ms) =
                                st.disciplined_clock.read_unix_ms(now_mono_ns)
                            && let Some(remote) = st.remote_sources.get_mut(pkt.sender())
                        {
                            remote.last_sample_mono_ms = now_mono_ms;
                            remote.sample_unix_ms = now_unix_ms;
                            remote.epoch = epoch;
                        }
                    }
                }
                _ => {}
            }
        }

        #[cfg(feature = "path-estimation")]
        if let Some((side, rtt_ms)) = path_round_trip
            && rtt_ms <= 60_000
        {
            let mut st = self.state.lock();
            if let Some(stats) = st.adaptive_route_stats.get_mut(&side) {
                stats.note_round_trip(rtt_ms.saturating_mul(1_000), now_mono_ms);
            }
            #[cfg(feature = "std")]
            Self::note_destination_round_trip_locked(
                &mut st,
                Self::sender_hash(pkt.sender()),
                Some(pkt.sender()),
                side,
                rtt_ms.saturating_mul(1_000),
                now_mono_ms,
                "timesync",
            );
        }
        if let Some((seq, t1, t2, t3, dst, epoch)) = response {
            self.queue_internal_timesync_response(seq, t1, t2, t3, dst, called_from_queue, epoch)?;
        }
        if poll_after {
            let _ = crate::memory_admission::allow_drain(self.poll_timesync())?;
        }
        // Time sync is hop-by-hop: this node re-serves its elected source
        // downstream instead of relaying announces, requests or responses.
        Ok(true)
    }
}
