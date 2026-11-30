//! TX queue items, ordered retries, claims and queued-item dispatch.

use super::*;

impl Router {
    /// Enqueue an item for later transmission with flags.
    #[inline]
    pub(super) fn tx_queue_item_with_flags(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
    ) -> TelemetryResult<()> {
        self.tx_queue_item_with_flags_at(item, ignore_local, 0)
    }

    pub(super) fn retry_codec_owner(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
        reservation: &mut Option<crate::payload_codec::QueueReservation<'_, RouterInner>>,
    ) -> TelemetryResult<()> {
        self.retry_codec_owner_at_priority(item, ignore_local, reservation, 0, 0, false)
    }

    pub(super) fn retry_codec_owner_at_priority(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
        reservation: &mut Option<crate::payload_codec::QueueReservation<'_, RouterInner>>,
        priority_floor: u8,
        _turn_flags: u8,
        immediate: bool,
    ) -> TelemetryResult<()> {
        let priority = priority_floor.max(match &item {
            RouterTxItem::ToSide { data, .. } => self.item_service_priority(data)?,
            _ => return Err(TelemetryError::BadArg),
        });
        let schema_owner = RouterInner::schema_response_owner(&item);
        let mut state = self.state.lock();
        if let Some(reservation) = reservation {
            reservation.release_locked(&mut state);
        }
        let result = state.push_transmit(TxQueued {
            disposable: TX_DISPOSABLE | _turn_flags,
            item,
            ignore_local,
            priority,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: 0,
            deferred_since_ms: 0,
            retry_after_ms: self.clock.now_ms().saturating_add(u64::from(!immediate)),
        });
        if result.is_err() {
            RouterInner::schema_response_owner_lost(
                &mut state.discovery_side_throttle,
                schema_owner,
            );
        }
        result
    }

    /// Queue side work `item` as a retry of Ordered type `ty` toward its side.
    /// `order` keeps a refused retry's place among that type's frames for the
    /// side; `None` places it behind every one already queued.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn queue_ordered_side_retry(
        &self,
        item: RouterTxItem,
        ty: u32,
        order: Option<u32>,
        priority_floor: u8,
        turn_flags: u8,
        immediate: bool,
        reservation: &mut Option<crate::payload_codec::QueueReservation<'_, RouterInner>>,
    ) -> TelemetryResult<()> {
        let priority = priority_floor.max(match &item {
            RouterTxItem::ToSide { data, .. } => self.item_service_priority(data)?,
            _ => return Err(TelemetryError::BadArg),
        });
        let schema_owner = RouterInner::schema_response_owner(&item);
        let mut state = self.state.lock();
        if let Some(reservation) = reservation {
            reservation.release_locked(&mut state);
        }
        let order = order.unwrap_or_else(|| {
            state.ordered_side_seq = state.ordered_side_seq.wrapping_add(1).max(1);
            state.ordered_side_seq
        });
        let result = state.push_transmit(TxQueued {
            disposable: TX_DISPOSABLE | turn_flags,
            item,
            ignore_local: true,
            priority,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: ty,
            deferred_since_ms: u64::from(order),
            retry_after_ms: self.clock.now_ms().saturating_add(u64::from(!immediate)),
        });
        if result.is_err() {
            RouterInner::schema_response_owner_lost(
                &mut state.discovery_side_throttle,
                schema_owner,
            );
        }
        result
    }

    pub(super) fn claim_schema_is_current(
        &self,
        ty: DataType,
        claim: Option<TxClaim>,
    ) -> TelemetryResult<bool> {
        let Some(claim) = claim else {
            return Ok(true);
        };
        let expected = if claim.ordered {
            crate::ReliableMode::Ordered
        } else {
            crate::ReliableMode::Unordered
        };
        let current = reliable_mode(ty);
        let mut st = self.state.lock();
        let owned = st.claim_index(claim.token).is_some();
        if !owned {
            return Ok(false);
        }
        if current == expected {
            return Ok(true);
        }
        st.cancel_accepted_type(ty.as_u32());
        st.refresh_retry_hint();
        Err(TelemetryError::HandlerError(
            "accepted reliable schema changed before dispatch",
        ))
    }

    pub(super) fn mark_claim_local_delivered(&self, claim: Option<TxClaim>) -> bool {
        let Some(claim) = claim else {
            return true;
        };
        let mut st = self.state.lock();
        let index = st.claim_index(claim.token);
        let Some(index) = index else {
            return false;
        };
        st.transmit_queue
            .update_metadata(index, |item| item.ignore_local = true);
        true
    }

    pub(super) fn dispatch_queued_item(&self, work: TxWork) -> TelemetryResult<()> {
        self.dispatch_queued_item_with_origin(work, true)
    }

    // Initial synchronous sends retain their legacy reporting/error contract;
    // queue workers alone may turn an already accepted refusal into deferral.
    pub(super) fn dispatch_queued_item_with_origin(
        &self,
        work: TxWork,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        #[cfg(test)]
        test_dispatch_counter::bump();
        #[cfg(all(test, feature = "std"))]
        managed_order_side_gate_causal::observe(
            self,
            "dispatch_queued",
            || serde_json::json!({"item":managed_order_side_gate_causal::item_meta(&work.queued.item),"delivery":format!("{:?}",work.queued.delivery_state),"claim":work.claim.map(|c|(c.token,c.ordered,c.side_retry))}),
        );
        let owed_turn = work.owed_turn;
        let queued = work.queued;
        let local_side_work = RouterInner::local_ordered_side(&queued);
        let parent = (queued.disposable & TX_E2E_CHILD != 0).then_some(queued.deferred_since_ms);
        let since = matches!(
            queued.delivery_state,
            QueuedDelivery::DeferredOrdered
                | QueuedDelivery::DeferredUnordered
                | QueuedDelivery::DeferredLocalOrderedSide
        )
        .then_some(queued.deferred_since_ms)
        .or_else(|| RouterInner::ordered_side_retry(&queued).map(|(_, _, order)| u64::from(order)));
        let mut context = DispatchContext {
            priority: queued.priority,
            claim: work.claim,
            since,
            completion_flags: queued.disposable & {
                #[cfg(feature = "latest-value-egress")]
                {
                    TX_CANONICAL_TURN | TX_LATEST_TURN
                }
                #[cfg(not(feature = "latest-value-egress"))]
                {
                    0
                }
            },
            admitted: false,
            #[cfg(feature = "latest-value-egress")]
            latest_service: work.service,
        };
        let schema = if work.claim.is_some_and(|claim| claim.side_retry) {
            Ok(true)
        } else {
            self.claim_schema_is_current(DataType(queued.accepted_type), work.claim)
        };
        if !matches!(schema, Ok(true)) {
            self.finish_dispatch_turn(owed_turn, &context);
            return if local_side_work && matches!(schema, Ok(false)) {
                Err(Self::local_ordered_retired())
            } else {
                schema.map(|_| ())
            };
        }
        let mut child_unwind = work.claim.filter(|claim| claim.side_retry).map(|claim| {
            e2e_backpressure::ChildUnwind {
                router: self,
                claim,
                armed: true,
            }
        });
        let mut local_unwind = local_ordered::ClaimUnwind {
            router: self,
            claim: work.claim,
            armed: true,
            cancel_original: false,
        };
        #[cfg(all(test, feature = "std"))]
        if local_side_work {
            managed_order_side_gate_causal::before_local_child_dispatch(
                self,
                work.claim.expect("actual local claim"),
            );
        }
        let mut result = if local_side_work {
            self.dispatch_local_side_work(queued.item, &mut context, called_from_queue)
        } else {
            self.tx_item_impl_with_retry(
                queued.item,
                queued.ignore_local,
                called_from_queue,
                &mut context,
            )
        };
        if local_side_work {
            local_unwind.armed = false;
            self.finish_dispatch_turn(owed_turn, &context);
            return result;
        }
        local_unwind.armed = false;
        if !called_from_queue && result.is_err() {
            // Only this exact, still-untransmitted original is retired. A
            // callback may have canceled it and admitted a newer same-type head.
            let mut st = self.state.lock();
            if let Some(claim) = work.claim
                && let Some(index) = st.claim_index(claim.token)
                && let Some(row) = st.transmit_queue.get(index)
                && row.delivery_state == QueuedDelivery::ClaimedOrdered
                && matches!(&row.item, RouterTxItem::Broadcast(_))
            {
                let ty = row.accepted_type;
                let _ = st.transmit_queue.remove_pos(index);
                st.promote_local_ordered_tail(ty);
                st.refresh_retry_hint();
            }
            drop(st);
            self.finish_dispatch_turn(owed_turn, &context);
            return result;
        }
        if let Some(claim) = work.claim {
            if claim.side_retry {
                self.finish_e2e_child_claim(
                    claim,
                    parent.expect("child parent"),
                    &context,
                    result.is_ok(),
                )?;
                if let Some(guard) = &mut child_unwind {
                    guard.armed = false;
                }
                self.finish_dispatch_turn(owed_turn, &context);
                return result;
            }
            let mut st = self.state.lock();
            if result.is_err() && !context.is_terminal() && !context.owner_transferred() {
                let Some(index) = st.claim_index(claim.token) else {
                    drop(st);
                    self.finish_dispatch_turn(owed_turn, &context);
                    return result;
                };
                let original = st.transmit_queue.get(index).expect("claimed owner");
                if !original.ignore_local
                    && let RouterTxItem::Broadcast(data) = &original.item
                {
                    let id = Self::get_hash(data);
                    st.forget_rx_id(id);
                }
                drop(st);
                result = self.defer_accepted_original(&mut context);
                if result.is_ok() {
                    self.finish_dispatch_turn(owed_turn, &context);
                    return Ok(());
                }
                st = self.state.lock();
            }
            if let Some(index) = st.claim_index(claim.token) {
                if context.is_terminal() && claim.ordered {
                    let ty = st
                        .transmit_queue
                        .get(index)
                        .expect("claimed owner")
                        .accepted_type;
                    st.cancel_accepted_type(ty);
                } else {
                    let ty = st
                        .transmit_queue
                        .get(index)
                        .expect("claimed owner")
                        .accepted_type;
                    let _ = st.transmit_queue.remove_pos(index);
                    if claim.ordered {
                        // Exactly one FIFO head per Ordered type can be eligible.
                        // Promotion changes metadata only, retaining the admitted payload.
                        let next = st.transmit_queue.iter().position(|item| {
                            item.delivery_state == QueuedDelivery::OrderedTail
                                && item.accepted_type == ty
                        });
                        if let Some(next) = next {
                            st.transmit_queue.update_metadata(next, |item| {
                                item.delivery_state = QueuedDelivery::Ordered
                            });
                        }
                    }
                }
            }
            st.refresh_retry_hint();
        }
        self.finish_dispatch_turn(owed_turn, &context);
        result
    }

    pub(super) fn current_egress_requeue(&self, context: &DispatchContext) -> (u8, bool) {
        #[cfg(feature = "latest-value-egress")]
        {
            let service = context.egress_service();
            let st = self.state.lock();
            if service.side == 0
                || service.token != st.latest_service_seq
                || st.latest_side() != Some(usize::from(service.side - 1))
            {
                return (0, false);
            }
        }
        (
            context.canonical_turn_flags(),
            context.yielded_canonical_turn(),
        )
    }

    pub(super) fn finish_dispatch_turn(&self, owed_turn: bool, context: &DispatchContext) {
        let mut guard = self.state.lock();
        let st = &mut *guard;
        #[cfg(feature = "latest-value-egress")]
        if context.latest_service.side != 0
            && context.latest_service.token == st.latest_service_seq
            && st.latest_side() == Some(usize::from(context.latest_service.side - 1))
        {
            let kind = if context.completion_flags & TX_CANONICAL_OWED != 0 {
                1
            } else if context.completion_flags & TX_LATEST_TURN != 0 {
                2
            } else {
                0
            };
            st.latest_turn_phase = match kind {
                1 if context.admitted => 2,
                1 if context.refused() => 1,
                1 => 0,
                2 if context.admitted => {
                    if st.latest_turn_credit > 0 {
                        2
                    } else {
                        0
                    }
                }
                2 if context.refused() => 2,
                2 => 0,
                _ => st.latest_turn_phase,
            };
        }
        st.transmit_queue.finish_deferred_turn(
            context.priority,
            owed_turn,
            context.admitted,
            context.refused(),
            &mut st.tx_priority_burst,
        );
    }

    pub(super) fn expire_deferred_original(
        &self,
        ty: DataType,
        since: u64,
        ordered: bool,
    ) -> TelemetryResult<()> {
        let lifetime = runtime_reliable_retransmit_ms()
            .saturating_mul(u64::from(runtime_reliable_max_retries()) + 1);
        let now = self.clock.now_ms();
        if now >= since && now - since < lifetime {
            return Ok(());
        }
        if ordered {
            let mut st = self.state.lock();
            st.cancel_accepted_type(ty.as_u32());
            st.refresh_retry_hint();
        }
        Err(TelemetryError::HandlerError(
            "accepted reliable delivery expired before dispatch",
        ))
    }

    pub(super) fn defer_accepted_original(
        &self,
        context: &mut DispatchContext,
    ) -> TelemetryResult<()> {
        self.defer_accepted_original_with(context, false)
    }

    /// Park an accepted original that no side can reach. Re-dispatching it
    /// every millisecond burned the whole queue budget while a destination
    /// stayed unreachable. It now waits until routing state changes (see
    /// `RouterInner::wake_unroutable_parked`), with a doubling, bounded
    /// re-check as a fallback. The re-check never passes the delivery
    /// lifetime, so expiry still fires on time.
    pub(super) fn park_unroutable_original(
        &self,
        context: &mut DispatchContext,
    ) -> TelemetryResult<()> {
        self.defer_accepted_original_with(context, true)
    }

    fn defer_accepted_original_with(
        &self,
        context: &mut DispatchContext,
        unroutable: bool,
    ) -> TelemetryResult<()> {
        context.mark_refused();
        let Some(claim) = context.claim else {
            return Err(TelemetryError::Io("reliable owner unavailable"));
        };
        let now = self.clock.now_ms();
        let Some(retry_after_ms) = now.checked_add(1) else {
            context.mark_terminal();
            return Err(TelemetryError::HandlerError(
                "accepted reliable clock exhausted",
            ));
        };
        let since = context.since.unwrap_or(now);
        let retry_after_ms = if unroutable {
            let lifetime = runtime_reliable_retransmit_ms()
                .saturating_mul(u64::from(runtime_reliable_max_retries()) + 1);
            let waited = now.saturating_sub(since);
            let recheck = now.saturating_add(waited.clamp(1, UNROUTABLE_RECHECK_MAX_MS));
            recheck
                .min(since.saturating_add(lifetime))
                .max(retry_after_ms)
        } else {
            retry_after_ms
        };
        let mut st = self.state.lock();
        let Some(index) = st.claim_index(claim.token) else {
            return Ok(());
        };
        st.transmit_queue.update_metadata(index, |item| {
            item.delivery_state = if claim.ordered {
                QueuedDelivery::DeferredOrdered
            } else {
                QueuedDelivery::DeferredUnordered
            };
            item.deferred_since_ms = since;
            item.retry_after_ms = retry_after_ms;
        });
        st.tx_policy_flags |= 1;
        st.unroutable_parked |= unroutable;
        Ok(())
    }

    #[allow(unused_mut)]
    pub(super) fn replace_claim_payload(
        &self,
        claim: TxClaim,
        mut data: RouterItem,
    ) -> TelemetryResult<()> {
        #[cfg(feature = "compact-packet-store")]
        data.park_for_queue()?;
        let payload_cost = match &data {
            RouterItem::Packet(packet) => packet.byte_cost(),
            RouterItem::Packed(bytes) => size_of::<crate::SharedBytes>() + bytes.len(),
        };
        let mut st = self.state.lock();
        let Some(index) = st.claim_index(claim.token) else {
            return Ok(());
        };
        let original = st.transmit_queue.get(index).expect("claimed owner");
        let old_cost = original.byte_cost();
        let new_cost = old_cost
            .saturating_sub(original.item.byte_cost())
            .saturating_add(payload_cost);
        let priority = original.priority;
        let growth = new_cost.saturating_sub(old_cost);
        if growth != 0 {
            st.make_shared_queue_room(growth, priority, None)?;
        }
        let Some(index) = st.claim_index(claim.token) else {
            return Ok(());
        };
        st.transmit_queue.update_admitted(index, new_cost, |item| {
            item.item = RouterTxItem::Broadcast(data)
        })
    }

    pub(super) fn tx_queue_item_for_retry(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
    ) -> TelemetryResult<()> {
        self.tx_queue_item_with_flags_at(item, ignore_local, self.clock.now_ms().saturating_add(1))
    }

    fn tx_queue_item_with_flags_at(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
        retry_after_ms: u64,
    ) -> TelemetryResult<()> {
        let priority = match &item {
            RouterTxItem::Broadcast(data) => self.item_service_priority(data)?,
            RouterTxItem::EndToEndReplay { .. } => {
                Self::router_item_priority_bumped(DataType::ReliableAck)
            }
            RouterTxItem::ToSide { data, .. } => self.item_service_priority(data)?,
            RouterTxItem::ReliableReplay { ty, .. } => Self::router_item_priority_bumped(*ty),
        };
        self.tx_queue_item_with_priority_at(item, ignore_local, priority, retry_after_ms)
    }

    #[inline]
    pub(super) fn tx_queue_item_with_priority(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
        priority: u8,
    ) -> TelemetryResult<()> {
        self.tx_queue_item_with_priority_at(item, ignore_local, priority, 0)
    }

    fn tx_queue_item_with_priority_at(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
        priority: u8,
        retry_after_ms: u64,
    ) -> TelemetryResult<()> {
        self.tx_queue_item_with_priority_and_turn_at(
            item,
            ignore_local,
            priority,
            retry_after_ms,
            0,
        )
    }
    fn tx_queue_item_with_priority_and_turn_at(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
        priority: u8,
        retry_after_ms: u64,
        turn_flags: u8,
    ) -> TelemetryResult<()> {
        let mut st = self.state.lock();
        st.push_transmit(TxQueued {
            disposable: TX_DISPOSABLE | turn_flags,
            item,
            ignore_local,
            priority,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: 0,
            deferred_since_ms: 0,
            retry_after_ms,
        })?;
        Ok(())
    }

    /// Enqueue an item for later transmission (default: local dispatch enabled).
    #[inline]
    pub(super) fn tx_queue_item(&self, item: RouterTxItem) -> TelemetryResult<()> {
        self.tx_queue_item_with_flags(item, false)
    }

    pub(super) fn admit_side_tx(&self, side: RouterSideId) -> TelemetryResult<SideTxAdmission<'_>> {
        #[cfg(feature = "std")]
        let (opts, handler, gate) = {
            let state = self.state.lock();
            let side_ref = Self::side_ref(&state, side)?;
            let gate = state
                .side_transport
                .get(&side)
                .map(|t| t.tx_callback_gate.clone());
            (side_ref.opts.clone(), side_ref.tx_handler.clone(), gate)
        };
        #[cfg(not(feature = "std"))]
        let (opts, handler) = {
            let state = self.state.lock();
            let side_ref = Self::side_ref(&state, side)?;
            (side_ref.opts.clone(), side_ref.tx_handler.clone())
        };
        #[cfg(feature = "std")]
        let guard = gate.and_then(|gate| self.try_enter_side_tx_gate(side, gate));
        #[cfg(not(feature = "std"))]
        let guard = self.try_enter_side_tx(side);
        let guard = guard.ok_or(TelemetryError::Io("side tx busy"))?;
        Ok(SideTxAdmission {
            side,
            opts,
            handler,
            _guard: guard,
        })
    }
}
