//! Callback errors and TX/RX/all-queue processing passes.

use super::*;

impl Router {
    /// Error helper when we have a full Packet.
    ///
    /// Sends a TelemetryError packet to all local endpoints except the failed one (if any).
    /// If no local endpoints remain, falls back to `fallback_stdout`.
    pub(super) fn handle_callback_error(
        &self,
        pkt: &Packet,
        dest: Option<DataEndpoint>,
        e: TelemetryError,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        if !self.cfg.role.local_services() {
            return Err(e);
        }

        // Allocator refusal is backpressure, not a diagnostic packet. Even
        // formatting an error string can exhaust the remaining small blocks.
        if matches!(&e, TelemetryError::Io("memory pressure")) {
            return Err(e);
        }

        let device = self.sender_arc();
        let error_msg = match dest {
            Some(failed_local) => {
                crate::diag_text::handler_failed(Some(failed_local), false, &device, &e)
            }
            None => crate::diag_text::tx_handler_failed(&device, &e),
        };

        let mut recipients: Vec<DataEndpoint> = pkt
            .endpoints()
            .iter()
            .copied()
            .filter(|&ep| self.cfg.is_local_endpoint(ep))
            .collect();
        crate::small_sort::sort(&mut recipients);
        recipients.dedup();

        if let Some(failed_local) = dest {
            recipients.retain(|&ep| ep != failed_local);
        }

        // A side TX failure cannot be reported through the same failed
        // transport. Doing so recursively creates TelemetryError packets until
        // an embedded caller exhausts its stack.
        if recipients.is_empty() && dest.is_none() {
            fallback_stdout(&error_msg);
            return Ok(());
        }

        // Local endpoint failures may still be reported to the packet's other
        // endpoints when no local error recipient exists.
        if recipients.is_empty() {
            recipients = pkt.endpoints().to_vec();
            crate::small_sort::sort(&mut recipients);
            recipients.dedup();
            if let Some(failed_local) = dest {
                recipients.retain(|&ep| ep != failed_local);
            }
        }

        if recipients.is_empty() {
            fallback_stdout(&error_msg);
            return Ok(());
        }

        let payload = make_error_payload(&error_msg);

        let sender = self.sender_arc();
        let error_pkt = Packet::new(
            DataType::TelemetryError,
            &recipients,
            sender.as_ref(),
            self.packet_timestamp_ms(),
            crate::shared_bytes::convert(payload),
        )?;

        self.emit_internal_tx(
            RouterTxItem::Broadcast(RouterItem::Packet(error_pkt)),
            false,
            called_from_queue,
        )
    }

    // ---------- PUBLIC API: queues ----------

    /// Drain the transmit queue fully.
    #[inline]
    pub fn process_tx_queue(&self) -> TelemetryResult<()> {
        self.process_tx_queue_with_timeout(0)
    }

    /// Drain both TX and RX queues fully (same semantics as `*_with_timeout(0)`).
    #[inline]
    pub fn process_all_queues(&self) -> TelemetryResult<()> {
        self.process_all_queues_with_timeout(0)
    }

    /// Clear both the transmit and receive queues without processing.
    #[inline]
    pub fn clear_queues(&self) {
        let mut st = self.state.lock();
        st.retain_transmit(|_| false);
        st.transmit_queue.cancel_deferred_turn();
        #[cfg(feature = "latest-value-egress")]
        if st.latest_turn_phase < 3 {
            st.latest_turn_phase = 0;
            st.latest_turn_credit = 0;
        }
        for response in st.discovery_side_throttle.values_mut() {
            if response.schema_response_active() {
                response.set_schema_response_active(false);
                response.schema_response_phase = SchemaResponsePhase::Idle;
                response.set_schema_response_pending(true);
            }
        }
        st.tx_policy_flags &= !1;
        st.received_queue.clear();
        st.rx_priority_burst = 0;
        drop(st);
        let _ = self.isr_rx_queue.as_ref().map(|queue| queue.clear());
    }

    /// Clear only the receive queue without processing.
    #[inline]
    pub fn clear_rx_queue(&self) {
        let mut st = self.state.lock();
        st.received_queue.clear();
        st.rx_priority_burst = 0;
        drop(st);
        let _ = self.isr_rx_queue.as_ref().map(|queue| queue.clear());
    }

    /// Clear queued TX without processing; retained reliable delivery can retry later.
    #[inline]
    pub fn clear_tx_queue(&self) {
        let mut st = self.state.lock();
        st.retain_transmit(|_| false);
        st.transmit_queue.cancel_deferred_turn();
        #[cfg(feature = "latest-value-egress")]
        if st.latest_turn_phase < 3 {
            st.latest_turn_phase = 0;
            st.latest_turn_credit = 0;
        }
        for response in st.discovery_side_throttle.values_mut() {
            if response.schema_response_active() {
                response.set_schema_response_active(false);
                response.schema_response_phase = SchemaResponsePhase::Idle;
                response.set_schema_response_pending(true);
            }
        }
        st.tx_priority_burst = 0;
        st.tx_policy_flags &= !1;
    }

    #[cfg(test)]
    pub(super) fn pop_transmit_queue_locked(
        st: &mut RouterInner,
        now_ms: u64,
        control_only: bool,
    ) -> Option<TxWork> {
        Self::pop_transmit_queue_skipping(st, now_ms, control_only, &mut PassBusySides::default())
    }

    #[inline(never)]
    fn pop_transmit_queue_skipping(
        st: &mut RouterInner,
        now_ms: u64,
        control_only: bool,
        busy: &mut PassBusySides,
    ) -> Option<TxWork> {
        let slow = st.tx_policy_flags & 1 != 0;
        let mut next_token = st.ordered_claim_seq.wrapping_add(1).max(1);
        if slow {
            while st.claim_index(next_token).is_some() {
                next_token = next_token.wrapping_add(1).max(1);
            }
        }
        #[cfg(feature = "latest-value-egress")]
        let latest_blocked = st.latest_blocked_side(now_ms);
        #[cfg(feature = "latest-value-egress")]
        let latest_turn = st.latest_turn_selection(latest_blocked.is_none(), now_ms);
        #[cfg(feature = "latest-value-egress")]
        let latest_side = st.latest_side();
        #[cfg(feature = "latest-value-egress")]
        let latest_frame = latest_side
            .and_then(|side| st.sides.get(side)?.as_ref())
            .map_or(0, |side| side.opts.max_frame_bytes);
        // After a refusal, work for other sides goes first; when nothing else
        // can go, the refusing sides are offered their frames again.
        let passing_over = core::cell::Cell::new(busy.due(now_ms));
        let mut eligible = |queue: &VecDeque<TxQueued>, item: &TxQueued| {
            !matches!(
                item.delivery_state,
                QueuedDelivery::ClaimedOrdered
                    | QueuedDelivery::ClaimedUnordered
                    | QueuedDelivery::OrderedTail
                    | QueuedDelivery::ClaimedLocalOrderedSide
                    | QueuedDelivery::ClaimedAnchoredLocalOrderedSide
            ) && item.retry_after_ms <= now_ms
                && (!control_only || item.priority >= 200)
                && !(passing_over.get() && busy.passes_over(item))
                && !RouterInner::ordered_side_retry_waits(queue, item)
                && {
                    #[cfg(feature = "latest-value-egress")]
                    {
                        let turn_ready = latest_turn.is_none_or(|index| {
                            !latest::managed_turn_item(item, latest_side, latest_frame)
                                || queue
                                    .get(index)
                                    .is_some_and(|chosen| core::ptr::eq(chosen, item))
                        });
                        turn_ready
                            && !(item.disposable & TX_LATEST_PENDING != 0
                                && matches!(&item.item,
                        RouterTxItem::ToSide { dst, .. } if latest_blocked == Some(*dst)))
                    }
                    #[cfg(not(feature = "latest-value-egress"))]
                    {
                        true
                    }
                }
        };
        // A pick that passes over refusing sides is an extra turn for the
        // others, outside the priority rotation: it neither spends nor resets
        // the bounded turn lower bands are owed (on the refusing side too).
        let fair_before = (st.tx_priority_burst, st.transmit_queue.fair_state());
        let mut selection = st.transmit_queue.select_front_fair_deferred(
            &mut st.tx_priority_burst,
            MAX_PRIORITY_BURST,
            |item| item.priority,
            &mut eligible,
        );
        if passing_over.get()
            && let Some((_, owed_turn)) = selection.as_mut()
        {
            st.tx_priority_burst = fair_before.0;
            st.transmit_queue.restore_fair_state(fair_before.1);
            *owed_turn = false;
        }
        if selection.is_none() && passing_over.get() {
            passing_over.set(false);
            selection = st.transmit_queue.select_front_fair_deferred(
                &mut st.tx_priority_burst,
                MAX_PRIORITY_BURST,
                |item| item.priority,
                &mut eligible,
            );
            busy.clear();
        } else {
            busy.passed_over = passing_over.get();
        }
        let (selected, owed_turn) = selection?;
        #[cfg(feature = "latest-value-egress")]
        if latest_turn == Some(selected) {
            if let Some(next) = st.latest_service_seq.checked_add(1) {
                st.latest_service_seq = next;
            } else {
                st.tx_policy_flags &= 1;
                st.latest_turn_phase = 0;
                st.latest_turn_credit = 0;
                st.clear_canonical_turn_flags();
            }
            if st.latest_side().is_some()
                && st.canonical_catalog_owner(st.transmit_queue.get(selected)?)
            {
                st.latest_turn_phase = 3;
            } else if let Some(side) = st.latest_side() {
                if st
                    .transmit_queue
                    .get(selected)
                    .is_some_and(|queued| queued.disposable & TX_LATEST_TURN == 0)
                    && let Some(progress) = st
                        .side_transport
                        .get_mut(&side)
                        .and_then(|side| side.tx_chunk_progress.as_mut())
                {
                    // A genuinely new logical report cannot inherit an old
                    // cursor classification left by cancellation or rebind.
                    progress.clear_latest_owner();
                }
                st.latest_turn_phase = 4;
                st.transmit_queue
                    .update_metadata(selected, |q| q.disposable |= TX_LATEST_TURN);
            }
        }
        let current = st.transmit_queue.get(selected)?;
        let local_side = RouterInner::local_ordered_side(current);
        let local_anchor = RouterInner::local_side_anchor(current);
        let reliable = local_side || RouterInner::reliable_original_type(current).is_some();
        let ordered = reliable && RouterInner::ordered_original_type(current).is_some();
        let child = current.disposable & TX_E2E_CHILD != 0;
        let (queued, claim) = if child {
            let queued = current.clone();
            st.transmit_queue.update_metadata(selected, |item| {
                item.delivery_state = QueuedDelivery::ClaimedUnordered;
                if let RouterTxItem::ToSide { src, .. } = &mut item.item {
                    *src = Some(next_token as usize);
                }
            });
            st.ordered_claim_seq = next_token;
            (
                queued,
                Some(TxClaim {
                    token: next_token,
                    ordered: false,
                    side_retry: true,
                }),
            )
        } else if reliable {
            let queued = current.clone();
            st.transmit_queue.update_metadata(selected, |item| {
                item.delivery_state = if local_side && local_anchor.is_some() {
                    QueuedDelivery::ClaimedAnchoredLocalOrderedSide
                } else if local_side {
                    QueuedDelivery::ClaimedLocalOrderedSide
                } else if ordered {
                    QueuedDelivery::ClaimedOrdered
                } else {
                    QueuedDelivery::ClaimedUnordered
                };
                item.deferred_since_ms = u64::from(next_token);
                if let Some(anchor) = local_anchor {
                    item.retry_after_ms = anchor;
                }
            });
            st.ordered_claim_seq = next_token;
            (
                queued,
                Some(TxClaim {
                    token: next_token,
                    ordered,
                    side_retry: false,
                }),
            )
        } else {
            (st.transmit_queue.remove_pos(selected)?, None)
        };
        if claim.is_some() {
            st.tx_policy_flags |= 1;
        } else if slow {
            st.refresh_retry_hint();
        }
        // Selecting work transfers it to encoding/transport ownership. Even a
        // refused first callback may have advanced codec history. Never coalesce it.
        #[cfg(feature = "latest-value-egress")]
        let queued = {
            let mut selected = queued;
            if selected.disposable & TX_LATEST_PENDING != 0 {
                selected.disposable = TX_HISTORY_OWNED | (selected.disposable & TX_LATEST_TURN);
            }
            selected
        };
        #[cfg(feature = "latest-value-egress")]
        let service = {
            #[cfg(feature = "latest-value-egress")]
            {
                EgressService {
                    token: st.latest_service_seq,
                    side: st.latest_dispatch_tag(&queued),
                    kind: if queued.disposable & TX_CANONICAL_OWED != 0 {
                        1
                    } else if queued.disposable & TX_LATEST_TURN != 0 {
                        2
                    } else {
                        0
                    },
                }
            }
        };
        Some(TxWork {
            queued,
            claim,
            owed_turn,
            #[cfg(feature = "latest-value-egress")]
            service,
        })
    }

    /// Process packets in the transmit queue for up to `timeout_ms` milliseconds.
    /// If `timeout_ms == 0`, drains the queue fully.
    fn process_tx_queue_with_timeout_impl(&self, timeout_ms: u32) -> TelemetryResult<()> {
        let result = self.process_tx_queue_pass(timeout_ms);
        // Due delta batches leave after the pass's queued frames, so a batch
        // never takes the link ahead of an urgent frame or command already waiting.
        #[cfg(feature = "batch-delta")]
        self.batch_flush_due();
        result
    }

    fn process_tx_queue_pass(&self, timeout_ms: u32) -> TelemetryResult<()> {
        self.expire_side_chunks();
        let start = self.clock.now_ms();
        let mut busy = PassBusySides::default();
        loop {
            let received_control = crate::memory_admission::allow_drain(
                self.drain_queued_control_rx_before_tx(start, timeout_ms),
            )?;
            let control_budget_used = received_control
                && timeout_ms != 0
                && self.clock.now_ms().wrapping_sub(start) >= u64::from(timeout_ms);
            // Complete one RX/TX pair even after a cooperative RX overrun.
            // Defer timeout cancellation until queued receipts are serviced.
            if !control_budget_used {
                self.process_queue_pass_timeouts(self.clock.now_ms())?;
            }

            let pkt_opt = {
                let mut st = self.state.lock();
                let pick_now = self.clock.now_ms();
                busy.take_failures(&mut st, pick_now);
                #[cfg(feature = "std")]
                let work = if self
                    .active_queued_tx
                    .load(core::sync::atomic::Ordering::Acquire)
                    == usize::MAX
                {
                    None // Leave ownership queued; never wrap the active total.
                } else {
                    Self::pop_transmit_queue_skipping(&mut st, pick_now, false, &mut busy)
                };
                #[cfg(not(feature = "std"))]
                let work = Self::pop_transmit_queue_skipping(&mut st, pick_now, false, &mut busy);
                #[cfg(feature = "std")]
                let work = self.track_queued_tx(&mut st, work);
                work
            };
            let Some(pkt) = pkt_opt else { break };
            #[cfg(feature = "std")]
            let (pkt, _activity) = pkt;
            busy.dispatched(&pkt);
            self.dispatch_queued_item(pkt)?;
            if timeout_ms != 0 && self.clock.now_ms().wrapping_sub(start) >= timeout_ms as u64 {
                break;
            }
        }
        Ok(())
    }

    /// Process packets in the transmit queue for up to `timeout_ms` milliseconds.
    /// If `timeout_ms == 0`, drains the queue fully.
    pub fn process_tx_queue_with_timeout(&self, timeout_ms: u32) -> TelemetryResult<()> {
        #[cfg(feature = "timesync")]
        let _ = crate::memory_admission::allow_drain(self.poll_timesync())?;
        let _ = crate::memory_admission::allow_drain(self.poll_discovery())?;
        self.process_tx_queue_with_timeout_impl(timeout_ms)
    }

    /// Drain queued transmit work without generating periodic discovery/time-sync
    /// announcements. Reliable retries and queued discovery reception are still
    /// serviced. Applications using this between ingress bursts must also call
    /// `periodic` or the normal queue methods regularly for maintenance.
    /// A zero timeout drains the queue fully.
    pub fn dispatch_tx_queue_with_timeout(&self, timeout_ms: u32) -> TelemetryResult<()> {
        self.process_tx_queue_with_timeout_impl(timeout_ms)
    }

    /// Process a single queued receive item.
    #[inline]
    pub(super) fn process_rx_queue_item(&self, item: RouterRxItem) -> TelemetryResult<()> {
        self.rx_item(&item, true)
    }

    /// Process packets in the receive queue for up to `timeout_ms` milliseconds.
    /// If `timeout_ms == 0`, drains the queue fully.
    fn process_rx_queue_with_timeout_impl(&self, timeout_ms: u32) -> TelemetryResult<()> {
        self.expire_side_chunks();
        let start = self.clock.now_ms();
        loop {
            let isr_item = self
                .isr_rx_queue
                .as_ref()
                .and_then(|queue| queue.pop_front().unwrap_or(None));
            // Frames the ISR queued raw get their FEC ingest here, in task context.
            #[cfg(sedsnet_fec_rx)]
            if isr_item.as_ref().is_some_and(|item| self.fec_isr_rx(item)) {
                continue;
            }
            let item_opt = isr_item.or_else(|| {
                let mut st = self.state.lock();
                st.pop_received_fair()
            });
            let Some(item) = item_opt else { break };
            self.process_rx_queue_item(item)?;
            if timeout_ms != 0 && self.clock.now_ms().wrapping_sub(start) >= timeout_ms as u64 {
                break;
            }
        }
        Ok(())
    }

    /// Process packets in the receive queue for up to `timeout_ms` milliseconds.
    /// If `timeout_ms == 0`, drains the queue fully.
    pub fn process_rx_queue_with_timeout(&self, timeout_ms: u32) -> TelemetryResult<()> {
        #[cfg(feature = "timesync")]
        let _ = crate::memory_admission::allow_drain(self.poll_timesync())?;
        let _ = crate::memory_admission::allow_drain(self.poll_discovery())?;
        self.process_rx_queue_with_timeout_impl(timeout_ms)
    }

    /// Process both transmit and receive queues for up to `timeout_ms` milliseconds.
    /// If `timeout_ms == 0`, drains both queues fully.
    fn process_one_queued_rx(&self) -> TelemetryResult<bool> {
        let isr_item = self
            .isr_rx_queue
            .as_ref()
            .and_then(|queue| queue.pop_front().unwrap_or(None));
        // Frames the ISR queued raw get their FEC ingest here, in task context.
        #[cfg(sedsnet_fec_rx)]
        if isr_item.as_ref().is_some_and(|item| self.fec_isr_rx(item)) {
            return Ok(true);
        }
        let item = isr_item.or_else(|| self.state.lock().pop_received_fair());
        let Some(item) = item else {
            return Ok(false);
        };
        self.process_rx_queue_item(item)?;
        Ok(true)
    }

    pub(super) fn process_all_queues_with_timeout_impl(
        &self,
        timeout_ms: u32,
    ) -> TelemetryResult<()> {
        let result = self.process_all_queues_pass(timeout_ms);
        // After the pass's queued frames, as in the transmit-only pass.
        #[cfg(feature = "batch-delta")]
        self.batch_flush_due();
        result
    }

    fn process_all_queues_pass(&self, timeout_ms: u32) -> TelemetryResult<()> {
        // Share the deadline between directions. Splitting a 1 ms budget in
        // half rounded TX down to zero and serviced only one transmit item,
        // even when the remainder of the pass was idle. One TX/RX pair is
        // atomic for fairness; a slow handler may overrun the deadline.
        let receive_first = !self.cfg.role.local_services();
        let start = self.clock.now_ms();
        // One clock reading serves a pass's timeout and transmit decisions
        // until work that can run callbacks (received items) intervenes; the
        // pass's own deadline checks still read the clock.
        let mut pass_now = Some(start);
        // Abandoned chunk transfers expire first, under the first control
        // check's lock.
        let mut expire_at = Some(start);
        let mut busy = PassBusySides::default();
        loop {
            // Without std, a pass with no control item serves its idle timeouts
            // under the control check's lock, at the pass's clock reading.
            let prologue_now = (!cfg!(feature = "std"))
                .then(|| pass_now.take().unwrap_or_else(|| self.clock.now_ms()));
            let mut timeouts_done = false;
            let received_control =
                crate::memory_admission::allow_drain(self.drain_queued_control_rx_or_timeouts(
                    start,
                    timeout_ms,
                    expire_at.take(),
                    prologue_now,
                    &mut timeouts_done,
                ))?;
            let mut now = match prologue_now.or_else(|| pass_now.take()) {
                Some(now) if !received_control => now,
                _ => self.clock.now_ms(),
            };
            let mut did_any = received_control;
            let control_budget_used = received_control
                && timeout_ms != 0
                && now.wrapping_sub(start) >= u64::from(timeout_ms);
            if !control_budget_used && !timeouts_done {
                self.process_queue_pass_timeouts(now)?;
            }

            if receive_first && !control_budget_used && self.process_one_queued_rx()? {
                did_any = true;
                now = self.clock.now_ms();
            }

            if let Some(pkt) = {
                let mut st = self.state.lock();
                busy.take_failures(&mut st, now);
                // Complete one fair TX even after RX uses the deadline.
                // Priority burst limits still prefer and protect queued ACKs.
                #[cfg(feature = "std")]
                let work = if self
                    .active_queued_tx
                    .load(core::sync::atomic::Ordering::Acquire)
                    == usize::MAX
                {
                    None // Leave ownership queued; never wrap the active total.
                } else {
                    Self::pop_transmit_queue_skipping(&mut st, now, false, &mut busy)
                };
                #[cfg(not(feature = "std"))]
                let work = Self::pop_transmit_queue_skipping(&mut st, now, false, &mut busy);
                #[cfg(feature = "std")]
                let work = self.track_queued_tx(&mut st, work);
                work
            } {
                #[cfg(feature = "std")]
                let (pkt, _activity) = pkt;
                busy.dispatched(&pkt);
                self.dispatch_queued_item(pkt)?;
                did_any = true;
            }
            // Control reception must not starve queued ACKs/transmissions.
            if control_budget_used {
                return Ok(());
            }
            if !receive_first {
                did_any |= self.process_one_queued_rx()?;
            }
            if !did_any {
                break;
            }
            if timeout_ms != 0 {
                let now = self.clock.now_ms();
                if now.wrapping_sub(start) >= u64::from(timeout_ms) {
                    break;
                }
                pass_now = Some(now);
            }
            // Work emptied both queues: another pass would only repeat this
            // pass's timeout and control checks at the same time and find
            // nothing. With one frame per call that idle pass was a third of
            // the fixed per-call cost.
            if self.queues_empty() {
                break;
            }
        }

        Ok(())
    }

    /// Process both transmit and receive queues for up to `timeout_ms` milliseconds.
    /// If `timeout_ms == 0`, drains both queues fully.
    pub fn process_all_queues_with_timeout(&self, timeout_ms: u32) -> TelemetryResult<()> {
        #[cfg(feature = "timesync")]
        let _ = crate::memory_admission::allow_drain(self.poll_timesync())?;
        let _ = crate::memory_admission::allow_drain(self.poll_discovery())?;
        self.process_all_queues_with_timeout_impl(timeout_ms)
    }

    /// Drain queued RX/TX work without generating periodic announcements.
    /// Reliable retries and received discovery are still processed. Call
    /// `periodic` or poll discovery/time sync separately on a regular cadence.
    /// The deadline is cooperative: a single callback may exceed it.
    pub fn drain_queues_with_timeout(&self, timeout_ms: u32) -> TelemetryResult<()> {
        self.process_all_queues_with_timeout_impl(timeout_ms)
    }

    /// Runs one application-loop maintenance cycle.
    ///
    /// This polls built-in time sync and discovery when those features are compiled in, then
    /// drains queued TX/RX work for up to `timeout_ms` milliseconds.
    pub fn periodic(&self, timeout_ms: u32) -> TelemetryResult<()> {
        self.fec_flush_due();
        #[cfg(feature = "timesync")]
        let _ = crate::memory_admission::allow_drain(self.poll_timesync())?;

        {
            let _ = crate::memory_admission::allow_drain(self.poll_discovery())?;
        }

        self.process_all_queues_with_timeout_impl(timeout_ms)
    }

    /// Runs one application-loop maintenance cycle without polling built-in time sync.
    ///
    /// Discovery is still polled when that feature is compiled in, then queued TX/RX work is
    /// drained for up to `timeout_ms` milliseconds.
    pub fn periodic_no_timesync(&self, timeout_ms: u32) -> TelemetryResult<()> {
        self.fec_flush_due();
        {
            let _ = crate::memory_admission::allow_drain(self.poll_discovery())?;
        }

        self.process_all_queues_with_timeout_impl(timeout_ms)
    }
}
