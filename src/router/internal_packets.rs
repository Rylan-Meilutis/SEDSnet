//! Internal reliable control packets and managed observation forwarding.

use super::*;

impl Router {
    pub(super) fn handle_internal_reliable_packet(
        &self,
        pkt: &Packet,
        src: Option<RouterSideId>,
        called_from_queue: bool,
    ) -> TelemetryResult<bool> {
        if !matches!(
            pkt.data_type(),
            DataType::ReliableAck | DataType::ReliablePartialAck | DataType::ReliablePacketRequest
        ) {
            return Ok(false);
        }

        let Some(src) = src else {
            return Ok(false);
        };

        if Self::is_end_to_end_ack_packet(pkt)
            && let Ok(packet_id) = Self::decode_end_to_end_reliable_ack(pkt.payload())
        {
            #[cfg(feature = "std")]
            let explicit_completion_receipt = pkt.wire_target_senders().len() == 2
                && pkt.wire_target_senders()[1] == Self::sender_hash(self.sender_arc().as_ref());
            let targets_local_sender = self.cfg.role.local_services()
                && (pkt.wire_target_senders().is_empty()
                    || pkt
                        .wire_target_senders()
                        .contains(&Self::sender_hash(self.sender_arc().as_ref())));
            if !targets_local_sender && let Some(owner) = Self::end_to_end_ack_sender_hash(pkt) {
                Self::note_end_to_end_acked_destination_locked(
                    &mut self.state.lock(),
                    packet_id,
                    owner,
                );
            }
            let alias = {
                let st = self.state.lock();
                st.reliable_return_routes
                    .get(&packet_id)
                    .filter(|route| route.upstream_contract.is_some())
                    .cloned()
            };
            if let Some(alias) = alias {
                let (upstream_id, publisher_hash) = alias.upstream_contract.expect("checked alias");
                #[cfg(feature = "std")]
                if reliable_trace_enabled() {
                    eprintln!(
                        "[sedsnet-reliable] proxy receipt id={packet_id:#x} upstream={upstream_id:#x} owner={:?}",
                        Self::end_to_end_ack_sender_hash(pkt)
                    );
                }
                let completed = {
                    let mut st = self.state.lock();
                    if let Some(sent) = st.end_to_end_reliable_tx.get_mut(&packet_id) {
                        if let Some(owner) = Self::end_to_end_ack_sender_hash(pkt) {
                            sent.pending_destinations.remove(&owner);
                        }
                        if !sent.pending_destinations.is_empty() {
                            return Ok(true);
                        }
                        st.end_to_end_reliable_tx.remove(&packet_id);
                        true
                    } else {
                        // An expired replay record is not evidence that the
                        // whole child cohort completed. Let the parent retry.
                        return Ok(true);
                    }
                };
                // The segment receipt went upstream when the cohort was
                // accepted; a lost one is answered on the parent's retry.
                let mut already_acknowledged = false;
                if completed {
                    let mut st = self.state.lock();
                    already_acknowledged = st
                        .reliable_return_routes
                        .get(&upstream_id)
                        .is_some_and(|route| route.delivery_completed);
                    if Self::remember_reliable_return_route_locked(&mut st, upstream_id) {
                        st.reliable_return_routes
                            .entry(upstream_id)
                            .and_modify(|route| {
                                route.delivery_completed = true;
                                route.upstream_contract = Some((upstream_id, publisher_hash));
                            })
                            .or_insert(ReliableReturnRouteState {
                                side: alias.side,
                                delivery_completed: true,
                                local_admission_completed: true,
                                local_admission_token: 0,
                                admission_cancelled: false,
                                admission_committing: false,
                                last_replay_ms: alias.last_replay_ms,
                                upstream_contract: Some((upstream_id, publisher_hash)),
                            });
                    }
                }
                if !already_acknowledged {
                    self.queue_end_to_end_reliable_ack_for_sender_hash(
                        upstream_id,
                        publisher_hash,
                        called_from_queue,
                    )?;
                }
                self.release_ordered_successors()?;
                return Ok(true);
            }
            // Relays may also keep a retransmission record for the forwarded
            // packet. Clearing that local record must not consume an ACK whose
            // frozen wire contract targets the original sender beyond this
            // router; it still has to travel back along the learned return
            // route. This occurs when a router is itself one managed-variable
            // owner while additional owners sit behind another side.
            let mut st = self.state.lock();
            if let Some(sent) = st.end_to_end_reliable_tx.get_mut(&packet_id) {
                if sent.waiting_for_predecessor {
                    return Ok(targets_local_sender);
                }
                if let Some(sender_hash) = Self::end_to_end_ack_sender_hash(pkt) {
                    let _removed = sent.pending_destinations.remove(&sender_hash);
                    #[cfg(feature = "std")]
                    let receipt_round_trip = _removed
                        .filter(|_| sent.retries == 0)
                        .map(|side| (side, sent.last_send_ms));
                    #[cfg(feature = "std")]
                    if reliable_trace_enabled() {
                        eprintln!(
                            "[sedsnet-reliable] receipt time={} id={packet_id:#x} sender={sender_hash:#x} matched={} remaining={:?}",
                            self.clock.now_ms(),
                            _removed.is_some(),
                            sent.pending_destinations
                        );
                    }
                    #[cfg(feature = "std")]
                    let completion = if _removed.is_some()
                        && explicit_completion_receipt
                        && targets_local_sender
                        && sent.tracked_destinations
                        && sent.pending_destinations.is_empty()
                    {
                        st.end_to_end_reliable_tx.remove(&packet_id)
                    } else {
                        None
                    };
                    #[cfg(not(feature = "std"))]
                    if sent.pending_destinations.is_empty() {
                        st.end_to_end_reliable_tx.remove(&packet_id);
                    }
                    #[cfg(feature = "std")]
                    if completion.is_none()
                        && st
                            .end_to_end_reliable_tx
                            .get(&packet_id)
                            .is_some_and(|sent| sent.pending_destinations.is_empty())
                    {
                        st.end_to_end_reliable_tx.remove(&packet_id);
                    }
                    #[cfg(feature = "std")]
                    if let Some((side, sent_at)) = receipt_round_trip {
                        let now_ms = self.clock.now_ms();
                        Self::note_destination_round_trip_locked(
                            &mut st,
                            sender_hash,
                            None,
                            side,
                            now_ms.saturating_sub(sent_at).saturating_mul(1_000),
                            now_ms,
                            "receipt",
                        );
                    }
                    #[cfg(feature = "std")]
                    let completion_cutoff = completion.as_ref().map_or(0, |_| completion::serial());
                    drop(st);
                    #[cfg(feature = "std")]
                    let release_result = self.release_ordered_successors();
                    #[cfg(not(feature = "std"))]
                    self.release_ordered_successors()?;
                    #[cfg(feature = "std")]
                    {
                        if let Some(completed) = completion {
                            self.retire_completed_writes(packet_id, &completed, completion_cutoff);
                        }
                        release_result?;
                    }
                    return Ok(targets_local_sender);
                }
                st.end_to_end_reliable_tx.remove(&packet_id);
                drop(st);
                self.release_ordered_successors()?;
                return Ok(targets_local_sender);
            }
            // A late or duplicate receipt addressed to this publisher is
            // complete locally; it must not leak onto another network side.
            return Ok(targets_local_sender);
        }

        let vals = pkt.data_as_u32()?;
        if vals.len() != 2 {
            return Err(TelemetryError::Unpack("bad reliable control payload"));
        }
        let ty = DataType::try_from_u32(vals[0]).ok_or(TelemetryError::InvalidType)?;
        let seq = vals[1];

        match pkt.data_type() {
            DataType::ReliableAck => {
                self.handle_reliable_ack(src, ty, seq);
                Ok(true)
            }
            DataType::ReliablePartialAck => {
                self.handle_reliable_partial_ack(src, ty, seq);
                Ok(true)
            }
            DataType::ReliablePacketRequest => {
                self.queue_reliable_retransmit(src, ty, seq, called_from_queue)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Whether a GET for `ty` passed through this router without a cached
    /// value is still waiting for its answer (see
    /// `MANAGED_PASS_THROUGH_GRANT`).
    pub(super) fn has_managed_pass_through_locked(st: &RouterInner, ty: DataType) -> bool {
        st.discovery_routes.values().any(|route| {
            route.requested_network_variables.iter().any(|request| {
                request.ty == ty
                    && request.refresh_pending
                    && request.value_id == MANAGED_PASS_THROUGH_GRANT
            })
        })
    }

    /// Ends the pass-through grants for `ty` (a fresh value of it passed, so
    /// the replay they wait for is no longer the answer) and every
    /// pass-through grant past its lifetime, then refreshes the lock-free
    /// hint.
    pub(super) fn settle_managed_pass_through_locked(
        &self,
        st: &mut RouterInner,
        fresh: Option<DataType>,
        now: u64,
    ) {
        let mut pending = false;
        for route in st.discovery_routes.values_mut() {
            for request in &mut route.requested_network_variables {
                if request.value_id != MANAGED_PASS_THROUGH_GRANT || !request.refresh_pending {
                    continue;
                }
                if fresh == Some(request.ty)
                    || now < request.last_seen_ms
                    || now - request.last_seen_ms > DISCOVERY_ROUTE_TTL_MS
                {
                    request.refresh_pending = false;
                } else {
                    pending = true;
                }
            }
        }
        self.managed_pass_through.store(pending, Ordering::Relaxed);
    }

    /// Whether a frame comes from this router itself (an echo of this or an
    /// earlier boot): never an answer to a GET this router passed on.
    fn is_own_source_item(st: &RouterInner, item: &RouterItem) -> bool {
        let source = match item {
            RouterItem::Packet(pkt) => crate::packet::sender_address_u32(pkt.sender()),
            RouterItem::Packed(bytes) => {
                match wire_format::peek_routing_frame_info_unchecked(bytes.as_ref()) {
                    Ok(info) => info.envelope.source_address,
                    // Unparsable here: not passed through.
                    Err(_) => return true,
                }
            }
        };
        source == st.own_source
    }

    /// Explicit GET permits one unchanged observation to cross a completed
    /// proxy again. Queue admission owns only this hop, independently of old
    /// end-to-end ACKs. Source time and identity never change; this is not proof
    /// of a post-request writer revision. A lost response needs another GET.
    pub(super) fn forward_requested_managed_observation(
        &self,
        item: &RouterRxItem,
        duplicate: bool,
        ty: DataType,
    ) -> TelemetryResult<()> {
        let Some(src) = item.src else {
            return Ok(());
        };
        if is_internal_control_type(ty) {
            return Ok(());
        }
        // A router that does not manage the type only passes a replayed
        // value on (a duplicate) toward a GET it forwarded; it keeps no
        // cache. With no pass-through grant pending, that is nothing to do
        // (one atomic load on this path for every frame); a fresh value ends
        // the grants for its type.
        let managed = self.is_managed_variable_type(ty);
        if !managed {
            if !self.managed_pass_through.load(Ordering::Relaxed) {
                return Ok(());
            }
            let now = self.clock.now_ms();
            let mut st = self.state.lock();
            if !duplicate {
                self.settle_managed_pass_through_locked(&mut st, Some(ty), now);
                return Ok(());
            }
            if !Self::has_managed_pass_through_locked(&st, ty) {
                return Ok(());
            }
        }
        let id = Self::get_hash(&item.data);
        let untargeted = self.item_target_senders(&item.data)?.is_empty();
        let now = self.clock.now_ms();
        let priority = self.item_service_priority(&item.data)?;
        let mut state = self.state.lock();
        // Only a genuine replay from elsewhere answers a pass-through grant;
        // this router's own echo never does. (Stale frames never get here:
        // both receive paths drop them first.)
        let own_echo = duplicate && Self::is_own_source_item(&state, &item.data);
        let current = state
            .local_services
            .as_ref()
            .and_then(|local| local.managed_variable_latest.get(&ty.as_u32()))
            .map(|entry| (entry.packet.packet_id(), entry.sender_address));
        // A different revision cancels the grant, not completes a response.
        // Normal routing owns fresh updates; a backstep cannot extend a grant.
        for route in state.discovery_routes.values_mut() {
            for request in &mut route.requested_network_variables {
                let pass_through = request.value_id == MANAGED_PASS_THROUGH_GRANT;
                if request.ty == ty
                    && request.refresh_pending
                    && (now < request.last_seen_ms
                        || now - request.last_seen_ms > DISCOVERY_ROUTE_TTL_MS
                        || (managed
                            && !pass_through
                            && current != Some((request.value_id, request.writer)))
                        || (pass_through && !duplicate))
                {
                    request.refresh_pending = false;
                }
            }
        }
        if !duplicate || !untargeted {
            return Ok(());
        }
        loop {
            let candidate = state.discovery_routes.iter().find_map(|(&side, route)| {
                if side == src
                    || !Self::side_ref(&state, side).is_ok_and(|link| link.opts.egress_enabled)
                {
                    return None;
                }
                route
                    .requested_network_variables
                    .iter()
                    .find(|request| {
                        request.ty == ty
                            && request.refresh_pending
                            && ((request.upstream == src && request.value_id == id)
                                || (request.value_id == MANAGED_PASS_THROUGH_GRANT && !own_echo))
                    })
                    .map(|request| (side, *request))
            });
            let Some((side, owner)) = candidate else {
                break;
            };
            // Reuse an already admitted untracked hop for this exact source
            // observation. It cannot be retired by an old reader ACK. Never
            // alias a frozen child/replay owner or rewrite an active payload.
            let owned = state.transmit_queue.iter().any(|queued| {
                queued.ignore_local
                    && queued.delivery_state == QueuedDelivery::Untracked
                    && queued.disposable & TX_E2E_CHILD == 0
                    && matches!(&queued.item,
                        RouterTxItem::ToSide { src: queued_src, dst, data }
                        if *queued_src == Some(src) && *dst == side
                            && Self::get_hash(data) == id)
            });
            if !owned {
                // Ordinary ToSide work, not a new end-to-end reader cohort.
                // Refusal leaves the grant pending; admission and grant
                // consumption share this lock. No new priority or credit.
                state.push_transmit(TxQueued {
                    disposable: TX_FRESH,
                    item: RouterTxItem::ToSide {
                        src: Some(src),
                        dst: side,
                        data: item.data.clone(),
                    },
                    ignore_local: true,
                    priority,
                    delivery_state: QueuedDelivery::Untracked,
                    accepted_type: 0,
                    deferred_since_ms: 0,
                    retry_after_ms: 0,
                })?;
            }
            if let Some(request) = state.discovery_routes.get_mut(&side).and_then(|route| {
                route
                    .requested_network_variables
                    .iter_mut()
                    .find(|request| {
                        request.ty == ty
                            && request.request_id == owner.request_id
                            && request.requester == owner.requester
                    })
            }) {
                request.refresh_pending = false;
                request.next_refresh_ms = now.saturating_add(runtime_reliable_retransmit_ms());
            }
        }
        if self.managed_pass_through.load(Ordering::Relaxed) {
            self.settle_managed_pass_through_locked(&mut state, None, now);
        }
        Ok(())
    }
}
