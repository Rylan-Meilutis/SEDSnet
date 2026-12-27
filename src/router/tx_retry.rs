//! TX item dispatch with handler retries.

use super::*;

impl Router {
    pub(super) fn tx_item_impl_with_retry(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
        called_from_queue: bool,
        context: &mut DispatchContext,
    ) -> TelemetryResult<()> {
        #[cfg(feature = "std")]
        let _clear_retry_intent = self.retry_queued_intent(context.claim);
        match item {
            RouterTxItem::Broadcast(data) => {
                let claim = context.claim;
                let deferred_since = context.since;
                let ty = Self::item_data_type(&data)?;

                if !called_from_queue
                    && context.claim.is_none()
                    && self.local_ordered_candidate(&data, ty)?
                {
                    return self.dispatch_direct_local_ordered(data, ignore_local);
                }

                if let Some(since) = deferred_since
                    && let Err(error) = self.expire_deferred_original(
                        ty,
                        since,
                        claim.is_some_and(|claim| claim.ordered),
                    )
                {
                    context.mark_terminal();
                    return Err(error);
                }
                // A new original of an Ordered type queues behind that type's
                // queued originals, also when it skips local delivery (P2P and
                // other router-originated frames): it keeps that flag.
                if !called_from_queue
                    && claim.is_none()
                    && matches!(
                        {
                            let mode = reliable_mode(ty);
                            #[cfg(all(test, feature = "std"))]
                            managed_order_side_gate_causal::observe(
                                self,
                                "original_reliability_decision",
                                || serde_json::json!({"type":ty.as_u32(),"mode":format!("{mode:?}")}),
                            );
                            mode
                        },
                        crate::ReliableMode::Ordered
                    )
                    && self
                        .state
                        .lock()
                        .transmit_queue
                        .iter()
                        .any(|queued| RouterInner::ordered_original_type(queued) == Some(ty))
                {
                    return self
                        .tx_queue_item_with_flags(RouterTxItem::Broadcast(data), ignore_local);
                }

                #[cfg(all(test, feature = "std"))]
                managed_order_side_gate_causal::after_tail_guard(
                    self,
                    &data,
                    called_from_queue,
                    ignore_local,
                );

                self.ensure_e2e_egress_supported(ty, &data)?;
                if let RouterItem::Packet(pkt) = &data
                    && !is_internal_control_type(pkt.data_type())
                {
                    self.remember_managed_variable_packet(pkt, true)?;
                }
                let is_discovery = discovery::is_discovery_type(ty);
                if !ignore_local {
                    if self.is_duplicate_local_pkt(&data)? {
                        return Ok(());
                    }
                    if !is_discovery
                        && !is_internal_control_type(ty)
                        && let Err(error) = self.dispatch_local_for_item(&data, called_from_queue)
                    {
                        // Never repeat a partially applied local side effect.
                        if claim.is_some() {
                            context.mark_terminal();
                            if called_from_queue {
                                return Err(TelemetryError::HandlerError(
                                    "accepted local delivery failed",
                                ));
                            }
                        }
                        return Err(error);
                    }
                }

                if !ignore_local && !self.mark_claim_local_delivered(claim) {
                    // An explicit queue clear cancelled the publication during its callback.
                    return Ok(());
                }

                if !self.claim_schema_is_current(ty, claim)? {
                    return Ok(());
                }

                match &data {
                    RouterItem::Packet(packet) => packet.validate()?,
                    // item_data_type already validated the same immutable packed bytes.
                    RouterItem::Packed(_) => {}
                }
                // Skipping local delivery does not waive a remote receipt
                // contract: a queued credit retry must still be registered.
                let freezes_contract = !is_internal_control_type(ty)
                    && self.item_requires_end_to_end_tracking(&data, ty)?;
                // The preliminary reachability check used to select a route,
                // allocate scratch, and advance weighted cursors, then repeat
                // all of it for dispatch. Reuse this per-dispatch plan when no
                // delivery contract can change its destination set. It is not
                // a persistent topology/schema cache.
                let cached_plan = if freezes_contract {
                    None
                } else {
                    Some(self.remote_side_plan(&data, None)?)
                };
                let send_remote = match &cached_plan {
                    Some(RemoteSidePlan::Target(sides)) => !sides.is_empty(),
                    None => self.should_route_remote(&data, None)?,
                };

                if !send_remote {
                    let (endpoints, ty) = self.item_route_info(&data)?;
                    if !is_internal_control_type(ty)
                        && is_reliable_type(ty)
                        && has_nonlocal_endpoint(&endpoints, &self.cfg)
                        && !self.state.lock().is_managed_variable(ty.as_u32())
                    {
                        // Nothing was queued or transmitted. Reporting success
                        // here loses application state during route expiry.
                        // Permit retry of the same packet after discovery heals.
                        self.remove_pkt_id(&data);
                        if called_from_queue {
                            return self.park_unroutable_original(context);
                        }
                        return Err(TelemetryError::Io("no discovered route"));
                    }
                    return Ok(());
                }
                let mut data = data;
                if freezes_contract {
                    {
                        let pending = {
                            let st = self.state.lock();
                            let mut pending = self.expected_end_to_end_destinations_locked(
                                &st, &data, None, false, false,
                            )?;
                            self.filter_trackable_end_to_end_destinations_locked(
                                &st,
                                ty,
                                &mut pending,
                                false,
                            );
                            pending
                        };
                        if !pending.is_empty() {
                            // RouterMap keys already form a sorted, unique frozen cohort.
                            let targets: Vec<u64> = pending.keys().copied().collect();
                            data = self.attach_wire_contract_to_item(data, &targets)?;
                            match self.register_end_to_end_reliable_tx(&data, Some(pending)) {
                                Ok(ready) => {
                                    context.mark_owner_transferred();
                                    if !ready {
                                        return Ok(());
                                    }
                                }
                                Err(error) => {
                                    // Freezing destinations preserves the logical packet ID.
                                    // Clear its dedupe mark without retaining/cloning the old item.
                                    self.remove_pkt_id(&data);
                                    if called_from_queue
                                        && matches!(
                                            error,
                                            TelemetryError::Io(
                                                "reliable window full" | "memory pressure"
                                            )
                                        )
                                    {
                                        // Acceptance transferred ownership to this queue. A full
                                        // receipt window is temporary credit pressure, not loss.
                                        // Retain the frozen identity and skip local delivery on retry.
                                        if let Some(claim) = claim {
                                            self.replace_claim_payload(claim, data)?;
                                        }
                                        self.defer_accepted_original(context)?;
                                        return Ok(());
                                    }
                                    return Err(error);
                                }
                            }
                        }
                    }
                }
                let plan = match cached_plan {
                    Some(plan) => plan,
                    None => self.remote_side_plan(&data, None)?,
                };
                let RemoteSidePlan::Target(sides) = plan;
                if context.claim.is_some_and(|claim| claim.ordered)
                    && !context.owner_transferred()
                    && self.local_ordered_candidate(&data, ty)?
                {
                    return self.dispatch_local_ordered_group(
                        data,
                        &sides,
                        context,
                        called_from_queue,
                    );
                }
                let e2e_parent = context.owner_transferred().then(|| Self::get_hash(&data));
                #[cfg(feature = "std")]
                let _retry_intent = self.retry_intent(e2e_parent, false);
                let _parent_lease = self.lease_e2e_send(e2e_parent);
                // Frames of an Ordered type without an end-to-end owner leave
                // toward each side in order: one a side refused waits in the
                // queue, and later ones for that side queue behind it.
                let ordered_side = (e2e_parent.is_none()
                    && matches!(reliable_mode(ty), crate::ReliableMode::Ordered))
                .then_some(ty.as_u32());
                for side in sides.iter().copied() {
                    #[cfg(feature = "latest-value-egress")]
                    if self.queue_latest_egress(side, None, &data)? {
                        continue;
                    }
                    if let Some(ordered) = ordered_side
                        && self.state.lock().ordered_side_retry_queued(side, ordered)
                    {
                        self.queue_ordered_side_retry(
                            RouterTxItem::ToSide {
                                src: None,
                                dst: side,
                                data: data.clone(),
                            },
                            ordered,
                            None,
                            0,
                            0,
                            true,
                            &mut None,
                        )?;
                        continue;
                    }
                    let mut side_data = data.clone();
                    let (send_result, mut reservation) = self.send_queued_to_side_with_progress(
                        side,
                        &mut side_data,
                        false,
                        &mut context.admitted,
                    );
                    if let Err(e) = send_result {
                        if Self::is_transient_tx_error(&e) {
                            context.mark_refused();
                            if let Some(parent) = e2e_parent {
                                self.enqueue_e2e_child(
                                    RouterTxItem::ToSide {
                                        src: None,
                                        dst: side,
                                        data: side_data,
                                    },
                                    Self::router_item_priority(&data)?,
                                    parent,
                                    &mut reservation,
                                )?;
                            } else if let Some(ordered) = ordered_side {
                                self.queue_ordered_side_retry(
                                    RouterTxItem::ToSide {
                                        src: None,
                                        dst: side,
                                        data: side_data,
                                    },
                                    ordered,
                                    None,
                                    0,
                                    0,
                                    false,
                                    &mut reservation,
                                )?;
                            } else {
                                self.retry_codec_owner(
                                    RouterTxItem::ToSide {
                                        src: None,
                                        dst: side,
                                        data: side_data,
                                    },
                                    true,
                                    &mut reservation,
                                )?;
                            }
                            #[cfg(all(test, feature = "std"))]
                            managed_order_side_gate_causal::observe(
                                self,
                                "broadcast_side_retry_enqueued",
                                || serde_json::json!({"data":managed_order_side_gate_causal::data_meta(&data),"e2e_parent":e2e_parent}),
                            );
                            continue;
                        }
                        match &data {
                            RouterItem::Packet(pkt) => {
                                let _ = self.handle_callback_error(pkt, None, e, called_from_queue);
                            }
                            RouterItem::Packed(bytes) => {
                                if let Ok(env) =
                                    wire_format::peek_envelope_unchecked(bytes.as_ref())
                                {
                                    let _ = self.handle_callback_error_from_env(
                                        &env,
                                        None,
                                        e,
                                        called_from_queue,
                                    );
                                }
                            }
                        }
                        return Err(TelemetryError::HandlerError("tx handler failed"));
                    }
                }
            }
            RouterTxItem::ToSide { src, dst, data } => {
                let egress_service = context.egress_service();
                let mut data = data;
                // Plain transit toward one side: routing facts parsed once.
                let plain = if ignore_local
                    && context.claim.is_none()
                    && let RouterItem::Packed(bytes) = &data
                {
                    self.plain_side_frame(bytes)
                        .map(|frame| (bytes.clone(), frame))
                } else {
                    None
                };
                let sent = if let Some((bytes, frame)) = plain {
                    self.send_plain_to_side(
                        src,
                        dst,
                        &data,
                        &bytes,
                        &frame,
                        &mut context.admitted,
                        egress_service,
                    )?
                    .map(|send_result| (send_result, Default::default()))
                } else {
                    self.send_general_to_side(
                        src,
                        dst,
                        &mut data,
                        ignore_local,
                        called_from_queue,
                        context,
                        egress_service,
                    )?
                };
                let Some((send_result, reservation)) = sent else {
                    return Ok(());
                };
                let mut reservation = reservation;
                if let Err(e) = send_result {
                    if Self::is_transient_tx_error(&e) {
                        context.mark_refused();
                        if let Some(claim) = context.claim.filter(|claim| claim.side_retry) {
                            self.restore_e2e_child_claim(claim)?;
                            return Ok(());
                        }
                        let retry_priority =
                            context.priority.max(self.item_service_priority(&data)?);
                        let (turn_flags, immediate) = self.current_egress_requeue(context);
                        if src.is_none()
                            && context.claim.is_none()
                            && let Some(order) = context.since
                        {
                            let ty = Self::item_data_type(&data)?.as_u32();
                            return self.queue_ordered_side_retry(
                                RouterTxItem::ToSide { src, dst, data },
                                ty,
                                Some(order as u32),
                                retry_priority,
                                turn_flags,
                                immediate,
                                &mut reservation,
                            );
                        }
                        self.retry_codec_owner_at_priority(
                            RouterTxItem::ToSide { src, dst, data },
                            true,
                            &mut reservation,
                            retry_priority,
                            turn_flags,
                            immediate,
                        )?;
                        return Ok(());
                    }
                    if !self.cfg.role.local_services() {
                        return Err(e);
                    }
                    match &data {
                        RouterItem::Packet(pkt) => {
                            let _ = self.handle_callback_error(pkt, None, e, called_from_queue);
                        }
                        RouterItem::Packed(bytes) => {
                            if let Ok(env) = wire_format::peek_envelope_unchecked(bytes.as_ref()) {
                                let _ = self.handle_callback_error_from_env(
                                    &env,
                                    None,
                                    e,
                                    called_from_queue,
                                );
                            }
                        }
                    }
                    return Err(TelemetryError::HandlerError("tx handler failed"));
                }
            }
            RouterTxItem::EndToEndReplay { packet_id } => {
                let Some((data, mut sides, plan)) = self.end_to_end_retransmit_sides(packet_id)
                else {
                    return Ok(());
                };
                if plan {
                    // At most the recorded side is already there (see
                    // `end_to_end_retransmit_sides`).
                    let RemoteSidePlan::Target(mut planned) = self.remote_side_plan(&data, None)?;
                    if let Some(&recorded) = sides.first()
                        && !planned.contains(&recorded)
                    {
                        planned.push(recorded);
                    }
                    sides = planned;
                }
                #[cfg(feature = "std")]
                let _retry_intent = self.retry_intent(Some(packet_id), true);
                let _parent_lease = self.lease_e2e_send(Some(packet_id));
                {
                    let st = self.state.lock();
                    sides.retain(|side| {
                        !Self::e2e_child_owned(&st.transmit_queue, *side, packet_id)
                    });
                }
                for side in sides.iter().copied() {
                    let mut side_data = data.clone();
                    let (send_result, mut reservation) = self.send_queued_to_side_with_progress(
                        side,
                        &mut side_data,
                        false,
                        &mut context.admitted,
                    );
                    if let Err(e) = send_result {
                        if Self::is_transient_tx_error(&e) {
                            context.mark_refused();
                            let retry_priority =
                                Self::router_item_priority_bumped(DataType::ReliableAck);
                            self.enqueue_e2e_child(
                                RouterTxItem::ToSide {
                                    src: None,
                                    dst: side,
                                    data: side_data,
                                },
                                retry_priority,
                                packet_id,
                                &mut reservation,
                            )?;
                            continue;
                        }
                        match &data {
                            RouterItem::Packet(pkt) => {
                                let _ = self.handle_callback_error(pkt, None, e, called_from_queue);
                            }
                            RouterItem::Packed(bytes) => {
                                if let Ok(env) =
                                    wire_format::peek_envelope_unchecked(bytes.as_ref())
                                {
                                    let _ = self.handle_callback_error_from_env(
                                        &env,
                                        None,
                                        e,
                                        called_from_queue,
                                    );
                                }
                            }
                        }
                        return Err(TelemetryError::HandlerError("tx handler failed"));
                    }
                }
            }
            RouterTxItem::ReliableReplay {
                dst,
                ty,
                seq,
                bytes,
            } => {
                {
                    let mut state = self.state.lock();
                    let Some(stream) = state.reliable_tx.get_mut(&Self::reliable_key(dst, ty))
                    else {
                        return Ok(());
                    };
                    if stream.next_seq == 0 {
                        return Err(TelemetryError::HandlerError("ordered hop stream failed"));
                    }
                    let Some(sent) = stream.sent.get_mut(&seq) else {
                        return Ok(());
                    };
                    if !crate::shared_bytes::same_owner(&sent.bytes, &bytes) {
                        return Ok(());
                    }
                    // Keep queued=true while the callback is outside Core;
                    // concurrent maintenance must not manufacture another replay.
                    sent.queued = true;
                }
                let admission = self.admit_side_tx(dst);
                let result = match &admission {
                    Ok(owner) => {
                        {
                            let mut state = self.state.lock();
                            let Some(sent) = state
                                .reliable_tx
                                .get_mut(&Self::reliable_key(dst, ty))
                                .and_then(|stream| stream.sent.get_mut(&seq))
                            else {
                                return Ok(());
                            };
                            if !crate::shared_bytes::same_owner(&sent.bytes, &bytes) {
                                return Ok(());
                            }
                            if sent.first_offer.pending() {
                                sent.first_offer = FirstHopOffer::Active;
                            }
                        }
                        self.send_reliable_raw_to_admitted_side(
                            owner,
                            bytes.clone(),
                            false,
                            &mut context.admitted,
                        )
                    }
                    Err(error) => Err(error.clone()),
                };
                let completion = self.complete_hop_offer(dst, ty, seq, &bytes, &result, true, 0);
                match result {
                    Err(error) if Self::is_transient_tx_error(&error) => {
                        completion?;
                        context.mark_refused();
                        self.tx_queue_item_for_retry(
                            RouterTxItem::ReliableReplay {
                                dst,
                                ty,
                                seq,
                                bytes,
                            },
                            true,
                        )?;
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                    Ok(()) => completion?,
                }
            }
        }

        Ok(())
    }
}
