//! Hop-by-hop and end-to-end reliable timeout processing.

use super::*;

impl Router {
    #[cfg(test)]
    pub(super) fn process_reliable_timeouts(&self) -> TelemetryResult<()> {
        self.process_reliable_timeouts_at(self.clock.now_ms())
    }

    fn process_reliable_timeouts_at(&self, now: u64) -> TelemetryResult<()> {
        let mut requeue: Vec<(RouterSideId, DataType, u32)> = Vec::new();
        let mut failed_ordered = false;
        // Ordered hops that just gave up: (side, type, probe sequence, the
        // first given-up frame). Probes are built outside Core.
        let mut resyncs: Vec<(RouterSideId, DataType, u32, crate::SharedBytes)> = Vec::new();

        {
            let mut st = self.state.lock();
            if st.reliable_tx.is_empty() {
                return Ok(());
            }

            let RouterInner {
                reliable_tx,
                reliable_exhausted,
                #[cfg(feature = "std")]
                exhausted_recent,
                ..
            } = &mut *st;
            for ((side, ty_u32), tx_state) in reliable_tx.iter_mut() {
                let Some(ty) = DataType::try_from_u32(*ty_u32) else {
                    continue;
                };
                let interval = runtime_reliable_retransmit_ms();
                if let Some(resync) = tx_state.resync {
                    if let Some(ack) = resync.ack
                        && now.wrapping_sub(resync.ack_at_ms) >= interval
                    {
                        // ACKs have settled: resume right after the
                        // receiver's last delivered sequence.
                        let next = ack.wrapping_add(1);
                        tx_state.next_seq = if next == 0 { 1 } else { next };
                        tx_state.resync = None;
                        tx_state.sent.clear();
                        tx_state.sent_order.clear();
                        continue;
                    }
                    // Re-send the probe with backoff (up to 8 intervals), and
                    // never give up on it: it only asks where the receiver is.
                    if let Some(probe) = tx_state.sent.get(&resync.probe)
                        && !probe.queued
                        && now
                            >= probe.offer_stamp.wrapping_add(
                                interval.saturating_mul(u64::from(
                                    probe.retries.saturating_add(1).min(8),
                                )),
                            )
                    {
                        requeue.push((*side, ty, resync.probe));
                    }
                    continue;
                }
                let sent_order: Vec<u32> = tx_state.sent_order.iter().copied().collect();
                for seq in sent_order {
                    let Some(sent) = tx_state.sent.get_mut(&seq) else {
                        continue;
                    };
                    if sent.queued
                        || (!sent.first_offer.pending()
                            && now < sent.offer_stamp.wrapping_add(interval))
                    {
                        continue;
                    }
                    if sent.partial_acked {
                        // A partial ACK normally arrives with a request for
                        // the missing sequence. If that request is itself
                        // lost, retaining this flag forever pins the history
                        // entry and eventually rejects unrelated traffic with
                        // `reliable history full`. Give the request one retry
                        // interval, then resume normal bounded retransmission.
                        sent.partial_acked = false;
                        sent.offer_stamp = now;
                        continue;
                    }
                    if sent.retries >= runtime_reliable_max_retries() {
                        let ordered = matches!(reliable_mode(ty), crate::ReliableMode::Ordered);
                        Self::note_exhausted(
                            reliable_exhausted,
                            #[cfg(feature = "std")]
                            exhausted_recent,
                            crate::diagnostics::ExhaustedReliable {
                                data_type: Some(ty),
                                packet_id: u64::from(seq),
                                ordered,
                                end_to_end: false,
                            },
                        );
                        if ordered {
                            // The frames in flight are given up and reported
                            // once. The stream resynchronises (`HopResync`)
                            // instead of failing for good; the probe is the
                            // first given-up frame one sequence lower.
                            let base = tx_state.sent_order.front().copied().unwrap_or(seq);
                            let first = tx_state.sent.get(&base).map(|row| row.bytes.clone());
                            tx_state.sent.clear();
                            tx_state.sent_order.clear();
                            requeue.retain(|(s, t, _)| *s != *side || *t != ty);
                            match first {
                                Some(bytes) => {
                                    let probe = base.wrapping_sub(1);
                                    tx_state.resync = Some(HopResync {
                                        probe,
                                        ack: None,
                                        ack_at_ms: 0,
                                    });
                                    resyncs.push((*side, ty, probe, bytes));
                                }
                                None => tx_state.next_seq = 0,
                            }
                            failed_ordered = true;
                            break;
                        }
                        tx_state.sent.remove(&seq);
                        tx_state.sent_order.retain(|existing| *existing != seq);
                        continue;
                    }
                    requeue.push((*side, ty, seq));
                }
            }
            // Each hop timeout is loss evidence for its link.
            #[cfg(feature = "path-estimation")]
            for (side, _, _) in &requeue {
                if let Some(stats) = st.adaptive_route_stats.get_mut(side) {
                    stats.note_hop_loss(now);
                }
            }
        }

        for (side, ty, probe, first) in resyncs {
            self.install_hop_probe(side, ty, probe, &first, now);
        }

        let mut requeue_error = None;
        for (side, ty, seq) in requeue {
            if let Err(error) = self.queue_reliable_retransmit(side, ty, seq, true) {
                requeue_error.get_or_insert(error);
            }
        }

        // Do not mask the one transition notification behind an unrelated
        // replay queue refusal after the failed stream has been retired.
        if failed_ordered {
            return Err(TelemetryError::HandlerError(
                "ordered hop delivery exhausted retries",
            ));
        }
        if let Some(error) = requeue_error {
            return Err(error);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn process_end_to_end_reliable_timeouts(&self) -> TelemetryResult<()> {
        let now = self.clock.now_ms();
        // Leased transports report physical drain: a copy's retry interval
        // starts when it actually left, and a copy still held by the writer
        // covers its packet for up to two intervals (a writer that never
        // drains or discards cannot stall the retries forever).
        #[cfg(feature = "std")]
        let progress = self.retry_write_progress();
        self.process_end_to_end_reliable_timeouts_at(
            now,
            #[cfg(feature = "std")]
            progress,
        )
    }

    /// One queue pass's reliable timeout service: the hop timeouts, then the
    /// end-to-end timeouts (with discovery route pruning), both at `now`.
    /// With nothing pending in either, the pass needs only the pruning step,
    /// done under one lock instead of the three both services take.
    pub(super) fn process_queue_pass_timeouts(&self, now: u64) -> TelemetryResult<()> {
        #[cfg(feature = "std")]
        let progress = self.retry_write_progress();
        {
            let mut st = self.state.lock();
            // Hop streams keep their state between packets; one with nothing
            // in flight and no resync has nothing to time out.
            let hop_idle = st
                .reliable_tx
                .values()
                .all(|tx_state| tx_state.sent.is_empty() && tx_state.resync.is_none());
            if hop_idle && st.end_to_end_reliable_tx.is_empty() {
                // Nothing in flight on any hop: the hop service does nothing.
                // No pending delivery: drained-write progress matches nothing
                // and no ordered successor can be released; only pruning remains.
                if Self::prune_discovery_routes_locked(&mut st, now) {
                    Self::note_discovery_topology_change_locked(&mut st, now);
                    crate::memory_admission::allow_drain(
                        self.reconcile_end_to_end_reliable_destinations_locked(&mut st),
                    )?;
                }
                return Ok(());
            }
        }
        crate::memory_admission::allow_drain(self.process_reliable_timeouts_at(now))?;
        crate::memory_admission::allow_drain(self.process_end_to_end_reliable_timeouts_at(
            now,
            #[cfg(feature = "std")]
            progress,
        ))
    }

    fn process_end_to_end_reliable_timeouts_at(
        &self,
        now: u64,
        #[cfg(feature = "std")] progress: (Vec<(u64, u64)>, Vec<u64>),
    ) -> TelemetryResult<()> {
        let mut requeue = Vec::new();
        let mut failed_ordered_types = OrdSet::new();
        // Ordered types whose exhausted head was a segment proxy's cohort,
        // with the owners that missed it (see below).
        let mut proxy_gaps: Vec<(u32, Vec<u64>)> = Vec::new();
        let mut silenced: Vec<u64> = Vec::new();
        #[cfg(feature = "std")]
        let (drained, held) = progress;

        {
            let mut st = self.state.lock();
            // Urgent traffic (the ABORT class) keeps the handoff-based clock:
            // it never re-sends later than before drain tracking existed.
            #[cfg(feature = "std")]
            for (id, at) in drained {
                if let Some(sent) = st.end_to_end_reliable_tx.get_mut(&id)
                    && !Self::is_urgent_item(&sent.data)
                {
                    sent.last_send_ms = sent.last_send_ms.max(at);
                }
            }
            {
                if Self::prune_discovery_routes_locked(&mut st, now) {
                    Self::note_discovery_topology_change_locked(&mut st, now);
                    self.reconcile_end_to_end_reliable_destinations_locked(&mut st)?;
                }
                // Route updates reconcile their retained deliveries when the
                // topology changes. Rebuilding the destination map on every
                // queue item adds allocation and graph scans without changing
                // the frozen receipt contract.
            }
            // Retain walks the bounded pending map in place. A queue pass
            // before any retry deadline must not allocate a list of keys.
            let RouterInner {
                transmit_queue,
                end_to_end_reliable_tx,
                reliable_exhausted,
                reliable_return_routes,
                #[cfg(feature = "std")]
                exhausted_recent,
                ..
            } = &mut *st;
            end_to_end_reliable_tx.retain(|&packet_id, sent| {
                let covered = !sent.pending_destinations.is_empty()
                    && sent
                        .pending_destinations
                        .values()
                        .all(|side| Self::e2e_child_owned(transmit_queue, *side, packet_id));
                #[cfg(feature = "std")]
                let covered = covered
                    || (held.contains(&packet_id)
                        && now.wrapping_sub(sent.last_send_ms)
                            < runtime_reliable_retransmit_ms().saturating_mul(2)
                        && !Self::is_urgent_item(&sent.data));
                if covered
                    || sent.waiting_for_predecessor
                    || sent.queued
                    || now.wrapping_sub(sent.last_send_ms) < runtime_reliable_retransmit_ms()
                {
                    return true;
                }
                if sent.retries >= runtime_reliable_max_retries() {
                    // An Unordered frame others acknowledged: the owners still
                    // pending missed every retry (silent). It completes for the
                    // others once they are retired below, from it and from the
                    // other Unordered frames. Never an Ordered frame (its
                    // exhaustion, with the owners that missed it, is what the
                    // application re-sends from, e.g. the station's Aborted
                    // FLIGHT_STATE) and never an ABORT or urgent frame.
                    if sent.ordered_type.is_none()
                        && !Self::item_data_type(&sent.data)
                            .is_ok_and(|ty| crate::type_is_urgent(ty) || *ty.as_str() == *"ABORT")
                        && sent.pending_destinations.len() < Self::frozen_owner_count(&sent.data)
                    {
                        for owner in sent.pending_destinations.keys() {
                            if !silenced.contains(owner) {
                                silenced.push(*owner);
                            }
                        }
                        return true;
                    }
                    if let Some(ty) = sent.ordered_type {
                        // A segment proxy acknowledged this frame upstream when
                        // it accepted the cohort, so its publisher never learns
                        // of this exhaustion and cannot re-send. Failing the
                        // queued tail here would silently drop every later
                        // frame of the stream for the owners that did confirm
                        // this one. The gap belongs only to the owners that
                        // missed it: they are retired from the tail below,
                        // the others receive it in order.
                        let proxied = reliable_return_routes
                            .get(&packet_id)
                            .is_some_and(|route| route.upstream_contract.is_some());
                        if proxied {
                            let owners = sent.pending_destinations.keys().copied().collect();
                            proxy_gaps.push((ty, owners));
                        } else {
                            failed_ordered_types.insert(ty);
                        }
                    }
                    #[cfg(feature = "std")]
                    let ty = sent.pending_type;
                    #[cfg(not(feature = "std"))]
                    let ty = sent.ordered_type.unwrap_or(0);
                    Self::note_exhausted(
                        reliable_exhausted,
                        #[cfg(feature = "std")]
                        exhausted_recent,
                        crate::diagnostics::ExhaustedReliable {
                            data_type: DataType::try_from_u32(ty),
                            packet_id,
                            ordered: sent.ordered_type.is_some(),
                            end_to_end: true,
                        },
                    );
                    return false;
                }
                sent.retries += 1;
                requeue.push(packet_id);
                true
            });
            // Fail the queued tail too; never deliver it past an unconfirmed gap.
            st.end_to_end_reliable_tx.retain(|_, sent| {
                !sent
                    .ordered_type
                    .is_some_and(|ty| failed_ordered_types.contains(&ty))
            });
            // A proxy's tail continues for the owners that confirmed the
            // exhausted frame; never past the gap for those that missed it.
            proxy_gaps.retain(|(ty, _)| !failed_ordered_types.contains(ty));
            if !proxy_gaps.is_empty() {
                Self::retire_ordered_gap_owners_locked(&mut st, &proxy_gaps);
            }
        }

        if !silenced.is_empty() {
            self.retire_owners_from_pending(&silenced, true)?;
        }
        for packet_id in requeue {
            self.queue_end_to_end_reliable_retransmit(packet_id)?;
        }
        self.release_ordered_successors()?;
        if !failed_ordered_types.is_empty() {
            return Err(TelemetryError::HandlerError(
                "ordered end-to-end delivery exhausted retries",
            ));
        }
        Ok(())
    }
}
