//! Ordered successors and end-to-end reliable ACK/retransmit queueing.

use super::*;

impl Router {
    pub(super) fn release_ordered_successors(&self) -> TelemetryResult<()> {
        let ready = {
            let mut st = self.state.lock();
            let RouterInner {
                end_to_end_reliable_tx_order: order,
                end_to_end_reliable_tx: pending,
                ..
            } = &mut *st;
            let mut ready = Vec::new();
            for (index, id) in order.iter().copied().enumerate() {
                let Some(sent) = pending.get(&id) else {
                    continue;
                };
                if !sent.waiting_for_predecessor {
                    continue;
                }
                let Some(ty) = sent.ordered_type else {
                    continue;
                };
                // The retained window is bounded. Inspect earlier entries
                // instead of rebuilding an allocated active-type set on every
                // idle service pass. Only an actual release needs ready storage.
                if order.iter().take(index).any(|earlier| {
                    pending
                        .get(earlier)
                        .is_some_and(|sent| sent.ordered_type == Some(ty))
                }) {
                    continue;
                }
                let sent = pending.get_mut(&id).expect("retained ordered entry");
                sent.waiting_for_predecessor = false;
                sent.last_send_ms = self.clock.now_ms();
                ready.push(id);
            }
            ready
        };
        for id in ready {
            self.queue_end_to_end_reliable_retransmit(id)?;
        }
        Ok(())
    }

    pub(super) fn reconcile_end_to_end_reliable_destinations_locked(
        &self,
        st: &mut RouterInner,
    ) -> TelemetryResult<()> {
        self.reconcile_forwarded_receipts_locked(st);
        if st.end_to_end_reliable_tx.is_empty() {
            return Ok(());
        }
        let active_destinations = self.active_end_to_end_destinations_locked(st);
        let packet_ids: Vec<u64> = st.end_to_end_reliable_tx.keys().copied().collect();

        for packet_id in packet_ids {
            let Some(data) = st
                .end_to_end_reliable_tx
                .get(&packet_id)
                .map(|sent| sent.data.clone())
            else {
                continue;
            };
            let excluded = st
                .reliable_return_routes
                .get(&packet_id)
                .filter(|route| route.upstream_contract.is_some())
                .map(|route| route.side);
            let expected =
                self.expected_end_to_end_destinations_locked(st, &data, excluded, false, false)?;
            let Some(sent) = st.end_to_end_reliable_tx.get_mut(&packet_id) else {
                continue;
            };
            if !sent.tracked_destinations {
                continue;
            }
            // A topology withdrawal is not a destination receipt, for either
            // reliable mode. Keep the frozen cohort until a real ACK or the
            // bounded delivery timeout; only update a known owner's next hop.
            for (sender, side) in &mut sent.pending_destinations {
                if let Some(next_side) = expected.get(sender).or_else(|| {
                    active_destinations
                        .get(sender)
                        .filter(|side| Some(**side) != excluded)
                }) {
                    *side = *next_side;
                }
            }
        }

        Ok(())
    }

    fn active_end_to_end_destinations_locked(&self, st: &RouterInner) -> OrdMap<u64, RouterSideId> {
        let now_ms = self.clock.now_ms();
        let mut out = OrdMap::new();
        for (&side, route) in st.discovery_routes.iter() {
            if now_ms.saturating_sub(route.last_seen_ms) > DISCOVERY_ROUTE_TTL_MS {
                continue;
            }
            for (sender_name, sender_state) in &route.announcers {
                if now_ms.saturating_sub(sender_state.last_seen_ms) > DISCOVERY_ROUTE_TTL_MS {
                    continue;
                }
                if self.is_end_to_end_destination_sender(sender_name) {
                    out.insert(Self::sender_hash(sender_name), side);
                }
                for board in sender_state.topology_boards.iter() {
                    if !self.is_end_to_end_destination_sender(&board.sender_id) {
                        continue;
                    }
                    out.insert(Self::sender_hash(&board.sender_id), side);
                    if out.len() >= runtime_reliable_max_end_to_end_pending().max(1) {
                        return out;
                    }
                }
            }
        }
        out
    }

    fn side_supports_end_to_end_tracking_locked(st: &RouterInner, side: RouterSideId) -> bool {
        matches!(
            st.sides
                .get(side)
                .and_then(Option::as_ref)
                .map(|side| &side.tx_handler),
            Some(RouterTxHandlerFn::Packed(_) | RouterTxHandlerFn::PackedWithPriority(_))
        )
    }

    /// Owners a frame was frozen to (its wire target senders).
    pub(super) fn frozen_owner_count(data: &RouterItem) -> usize {
        match data {
            RouterItem::Packet(packet) => packet.wire_target_senders().len(),
            RouterItem::Packed(bytes) => wire_format::peek_routing_envelope_unchecked(bytes)
                .map_or(0, |envelope| envelope.target_senders().len()),
        }
    }

    pub(super) fn filter_trackable_end_to_end_destinations_locked(
        &self,
        st: &RouterInner,
        ty: DataType,
        pending: &mut OrdMap<u64, RouterSideId>,
        frozen: bool,
    ) {
        if frozen {
            return;
        }
        let now_ms = self.clock.now_ms();
        pending.retain(|_, side| {
            Self::side_supports_end_to_end_tracking_locked(st, *side)
                && (st.is_managed_variable(ty.as_u32())
                    || is_reliable_type(ty)
                    || !self.side_has_multiple_announcers_locked(st, *side, now_ms))
        });
    }

    pub(super) fn side_has_multiple_announcers_locked(
        &self,
        st: &RouterInner,
        side: RouterSideId,
        now_ms: u64,
    ) -> bool {
        st.discovery_routes
            .get(&side)
            .map(|route| {
                route
                    .announcers
                    .values()
                    .filter(|sender| sender.has_live_hop_local_evidence(now_ms))
                    .take(2)
                    .count()
                    > 1
            })
            .unwrap_or(false)
    }

    // Preserve the existing private route-fixture helper; production guarded
    // receives use the token-bound atomic handoff below.
    #[cfg(test)]
    pub(super) fn queue_end_to_end_reliable_ack(
        &self,
        pkt: &Packet,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        self.queue_end_to_end_reliable_ack_for_packet_id(
            pkt.packet_id(),
            pkt.sender(),
            called_from_queue,
        )
    }

    pub(super) fn queue_end_to_end_reliable_ack_for_packet_id(
        &self,
        packet_id: u64,
        original_sender: &str,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        if !self.cfg.reliable_enabled() {
            return Ok(());
        }
        let original_sender_hash = {
            let mut st = self.state.lock();
            // This helper is reached after local delivery succeeds, before
            // attempting its final receipt. Keep that fact in the existing
            // bounded reliable return-route cache: best-effort telemetry can
            // churn recent_rx thousands of times while this receipt retries.
            if let Some(route) = st.reliable_return_routes.get_mut(&packet_id) {
                route.delivery_completed = true;
            }
            Self::sender_hash(&Self::canonical_sender_locked(&st, original_sender))
        };
        self.queue_end_to_end_reliable_ack_for_sender_hash(
            packet_id,
            original_sender_hash,
            called_from_queue,
        )
    }

    pub(super) fn build_end_to_end_ack_data(
        &self,
        packet_id: u64,
        original_sender_hash: u64,
    ) -> TelemetryResult<RouterItem> {
        let ack_sender = self.encode_end_to_end_ack_sender();
        let ack = Packet::new_local(
            DataType::ReliableAck,
            message_meta(DataType::ReliableAck).endpoints_owned(),
            Arc::from(ack_sender),
            self.packet_timestamp_ms(),
            crate::config::StandardSmallPayload::new(&packet_id.to_le_bytes()),
        )?;
        let local_sender = self.sender_arc();
        // Keep the acknowledging owner first for compatibility. The second
        // identity is the original publisher: it lets a busy relay recover the
        // ACK route from discovery after its bounded packet-id cache expires.
        self.attach_wire_contract_to_item(
            RouterItem::Packet(ack),
            &[
                Self::sender_hash(local_sender.as_ref()),
                original_sender_hash,
            ],
        )
    }

    pub(super) fn queue_admitted_end_to_end_ack(
        &self,
        packet_id: u64,
        original_sender: &str,
        called_from_queue: bool,
        admission: Option<&ReliableLocalAdmissionGuard<'_>>,
    ) -> TelemetryResult<()> {
        let Some(guard) = admission else {
            return self.queue_end_to_end_reliable_ack_for_packet_id(
                packet_id,
                original_sender,
                called_from_queue,
            );
        };
        if !self.cfg.reliable_enabled() {
            return Ok(());
        }
        if guard.packet_id != packet_id || !core::ptr::eq(guard.router, self) {
            return Err(TelemetryError::BadArg);
        }
        let publisher_hash = {
            let state = self.state.lock();
            guard.check_locked(&state)?;
            let dst = state
                .reliable_return_routes
                .get(&packet_id)
                .expect("checked lease")
                .side;
            // Receive-only observers accept local state without originating a
            // receipt. A real mid-RX revocation still fails the lease check.
            if !Self::side_ref(&state, dst)?.opts.egress_enabled {
                return Ok(());
            }
            Self::sender_hash(&Self::canonical_sender_locked(&state, original_sender))
        };
        let data = self.build_end_to_end_ack_data(packet_id, publisher_hash)?;
        let priority = self.item_service_priority(&data)?;
        // Only this small newly built ACK is hashed for eager selection, never
        // the original data or unrelated queued payloads.
        let ack_id = Self::get_hash(&data);
        let mut state = self.state.lock();
        guard.check_locked(&state)?;
        let dst = state
            .reliable_return_routes
            .get(&packet_id)
            .expect("checked lease")
            .side;
        if !Self::side_ref(&state, dst)?.opts.egress_enabled {
            return Ok(());
        }
        if let Some(cross) = guard.cross_side
            && cross != dst
            && Self::side_ref(&state, cross).is_ok_and(|side| side.opts.egress_enabled)
            && !Self::receipt_queued_locked(&state, cross, packet_id)
        {
            state.push_transmit(TxQueued {
                disposable: TX_DISPOSABLE,
                item: RouterTxItem::ToSide {
                    src: None,
                    dst: cross,
                    data: data.clone(),
                },
                ignore_local: true,
                priority,
                delivery_state: QueuedDelivery::Untracked,
                accepted_type: DataType::ReliableAck.as_u32(),
                deferred_since_ms: 0,
                retry_after_ms: 0,
            })?;
        }
        state.push_transmit(TxQueued {
            disposable: TX_DISPOSABLE,
            item: RouterTxItem::ToSide {
                src: None,
                dst,
                data,
            },
            ignore_local: true,
            priority,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: DataType::ReliableAck.as_u32(),
            deferred_since_ms: 0,
            retry_after_ms: 0,
        })?;
        // Admission and completion have one state-locked linearization point.
        state
            .reliable_return_routes
            .get_mut(&packet_id)
            .expect("checked lease")
            .delivery_completed = true;
        // Preserve the immediate-RX API's eager receipt without dispatching an
        // unrelated application command. Admission/completion above stays
        // atomic; claiming this one ACK uses normal queued-TX tracking/retry.
        #[cfg(feature = "std")]
        let can_claim = self
            .active_queued_tx
            .load(core::sync::atomic::Ordering::Acquire)
            != usize::MAX;
        #[cfg(not(feature = "std"))]
        let can_claim = true;
        let work = if !called_from_queue && can_claim {
            let index = state.transmit_queue.iter().position(|queued| {
                if queued.accepted_type != DataType::ReliableAck.as_u32() {
                    return false;
                }
                let RouterTxItem::ToSide {
                    dst: side, data, ..
                } = &queued.item
                else {
                    return false;
                };
                if *side != dst {
                    return false;
                }
                match data {
                    RouterItem::Packet(packet) => packet.packet_id() == ack_id,
                    RouterItem::Packed(bytes) => crate::shared_bytes::with_slice(bytes, |view| {
                        wire_format::packet_id_from_wire_unchecked(view)
                            .is_ok_and(|id| id == ack_id)
                    })
                    .unwrap_or(false),
                }
            });
            index
                .and_then(|index| state.transmit_queue.remove_pos(index))
                .map(|queued| {
                    #[cfg(feature = "latest-value-egress")]
                    let service = EgressService {
                        token: state.latest_service_seq,
                        side: state.latest_dispatch_tag(&queued),
                        kind: 0,
                    };
                    TxWork {
                        queued,
                        claim: None,
                        owed_turn: false,
                        #[cfg(feature = "latest-value-egress")]
                        service,
                    }
                })
        } else {
            None
        };
        #[cfg(feature = "std")]
        let work = self.track_queued_tx(&mut state, work);
        drop(state);
        if let Some(work) = work {
            #[cfg(feature = "std")]
            let (work, _activity) = work;
            self.dispatch_queued_item(work)?;
        }
        Ok(())
    }

    pub(super) fn queue_end_to_end_reliable_ack_for_sender_hash(
        &self,
        packet_id: u64,
        original_sender_hash: u64,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        if !self.cfg.reliable_enabled() {
            return Ok(());
        }
        let ack = self.build_end_to_end_ack_data(packet_id, original_sender_hash)?;
        // Freeze a known return side in the queued receipt itself. Its bounded
        // packet-id cache can churn before dispatch; an echoed data frame must
        // not redirect an ACK which already has a valid destination.
        let return_side = {
            let st = self.state.lock();
            st.reliable_return_routes
                .get(&packet_id)
                .map(|route| route.side)
        };
        let item = match return_side {
            Some(dst) => RouterTxItem::ToSide {
                src: None,
                dst,
                data: ack,
            },
            None => RouterTxItem::Broadcast(ack),
        };
        self.emit_internal_tx(item, true, called_from_queue)
    }

    pub(super) fn emit_internal_tx(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        if called_from_queue {
            self.tx_queue_item_with_flags(item, ignore_local)
        } else {
            self.tx_item_impl(item, ignore_local, false)
        }
    }

    pub(super) fn emit_internal_tx_with_priority(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
        priority: u8,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        if called_from_queue {
            self.tx_queue_item_with_priority(item, ignore_local, priority)
        } else {
            self.tx_item_impl(item, ignore_local, false)
        }
    }

    pub(super) fn queue_end_to_end_reliable_retransmit(
        &self,
        packet_id: u64,
    ) -> TelemetryResult<()> {
        let now = self.clock.now_ms();
        let result = self.tx_queue_item_with_priority(
            RouterTxItem::EndToEndReplay { packet_id },
            true,
            Self::router_item_priority_bumped(DataType::ReliableAck),
        );
        // A reservation is one retry attempt. If control admission later evicts
        // its marker, wait a full interval instead of exhausting the budget in
        // successive maintenance polls before any transport can run.
        if result.is_ok()
            && let Some(sent) = self.state.lock().end_to_end_reliable_tx.get_mut(&packet_id)
        {
            sent.last_send_ms = sent.last_send_ms.max(now);
        }
        result
    }

    pub(super) fn end_to_end_retransmit_sides(
        &self,
        packet_id: u64,
    ) -> Option<(RouterItem, Vec<RouterSideId>, bool)> {
        let mut st = self.state.lock();
        let (data, tracked_destinations, mut sides, stuck_head) = {
            let sent = st.end_to_end_reliable_tx.get_mut(&packet_id)?;
            #[cfg(feature = "std")]
            if reliable_trace_enabled() {
                eprintln!(
                    "[sedsnet-reliable] replay time={} id={packet_id:#x} retries={} targets={:?}",
                    self.clock.now_ms(),
                    sent.retries,
                    sent.pending_destinations
                );
            }
            sent.last_send_ms = self.clock.now_ms();
            let data = sent.data.clone();
            let tracked_destinations = sent.tracked_destinations;
            let sides: Vec<RouterSideId> = sent.pending_destinations.values().copied().collect();
            // An Ordered frame re-sent for want of a receipt holds its stream.
            let stuck_head = sent.retries != 0 && sent.ordered_type.is_some();
            (data, tracked_destinations, sides, stuck_head)
        };
        if tracked_destinations && sides.is_empty() {
            st.end_to_end_reliable_tx.remove(&packet_id);
            return None;
        }
        // A frame frozen to one destination takes that destination's route
        // plan now (`plan`): over redundant paths, the one the scheduler
        // expects to deliver first, not the side the destination was first
        // recorded on (the last discovered one, which a replay or a released
        // Ordered successor used to be pinned to however slow or dead it
        // was). An Ordered replay keeps the recorded side too: a second path
        // when the plan picks another, so the head of the stream does not
        // spend its retry budget on one dead path and fail the queued tail.
        let plan = if let [_] = sides[..]
            && Self::frozen_owner_count(&data) == 1
        {
            if !stuck_head {
                sides.clear();
            }
            true
        } else {
            crate::small_sort::sort(&mut sides);
            sides.dedup();
            sides.is_empty()
        };
        Some((data, sides, plan))
    }
}
