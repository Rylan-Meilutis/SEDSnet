//! Proxy edge receipts, reliable return routes and local reliable admission.

use super::*;

impl Router {
    // Close a duplicate edge of a segment proxy. While it owns the downstream
    // subtree any edge is answered, the parent's too once its segment receipt
    // was sent (a retry there means that receipt was lost). After the subtree
    // completed, a non-parent edge (a cycle's back edge) is still answered;
    // the parent's retry is answered by the completed-contract path.
    pub(super) fn queue_duplicate_proxy_edge_receipt(
        &self,
        item: &RouterRxItem,
        packet_id: u64,
    ) -> TelemetryResult<()> {
        let Some(src) = item.src else { return Ok(()) };
        let eligible = |state: &RouterInner| Self::proxy_edge_receipt_state(state, packet_id, src);
        let Some(pending) = eligible(&self.state.lock()) else {
            return Ok(());
        };
        if !pending {
            return self.queue_completed_proxy_edge_receipt(item, src, packet_id);
        }
        let local_sender = self.sender_arc();
        let local_hash = Self::sender_hash(local_sender.as_ref());
        let source_address = match &item.data {
            RouterItem::Packet(packet) => {
                packet.validate()?;
                if !packet.wire_target_senders().contains(&local_hash) {
                    return Ok(());
                }
                sender_address_u32(packet.sender())
            }
            RouterItem::Packed(bytes) => {
                let address = crate::shared_bytes::with_slice(bytes, |view| {
                    let frame = wire_format::peek_routing_frame_info_unchecked(view)?;
                    Ok::<_, TelemetryError>(
                        frame
                            .envelope
                            .target_senders()
                            .any(|target| target == local_hash)
                            .then_some(frame.envelope.source_address),
                    )
                })??;
                let Some(address) = address else {
                    return Ok(());
                };
                address
            }
        };
        // Bind to the original retained observation, not a mutable discovery
        // alias or a newly decompressed payload. Its logical ID and source
        // address are unchanged across the proxy's frozen child contracts.
        let publisher_hash = {
            let state = self.state.lock();
            if eligible(&state) != Some(true) {
                return Ok(());
            }
            let retained = &state
                .end_to_end_reliable_tx
                .get(&packet_id)
                .expect("eligible owner")
                .data;
            let retained_address = match retained {
                RouterItem::Packet(packet) => sender_address_u32(packet.sender()),
                RouterItem::Packed(bytes) => crate::shared_bytes::with_slice(bytes, |view| {
                    wire_format::peek_routing_envelope_unchecked(view)
                        .map(|envelope| envelope.source_address)
                })??,
            };
            if retained_address != source_address {
                return Ok(());
            }
            let Some((original_id, publisher)) = state
                .reliable_return_routes
                .get(&packet_id)
                .and_then(|route| route.upstream_contract)
            else {
                return Ok(());
            };
            if original_id != packet_id {
                return Ok(());
            };
            publisher
        };
        self.push_proxy_edge_receipt(src, packet_id, local_hash, publisher_hash, true)
    }

    // A receipt for `packet_id` already queued toward `side`.
    pub(super) fn receipt_queued_locked(
        state: &RouterInner,
        side: RouterSideId,
        packet_id: u64,
    ) -> bool {
        state.transmit_queue.iter().any(|queued| {
            let RouterTxItem::ToSide { dst, data, .. } = &queued.item else {
                return false;
            };
            if *dst != side {
                return false;
            }
            match data {
                RouterItem::Packet(packet) => {
                    packet.data_type() == DataType::ReliableAck
                        && packet.payload() == packet_id.to_le_bytes()
                }
                RouterItem::Packed(bytes) => crate::shared_bytes::with_slice(bytes, |view| {
                    wire_format::scheduling_type(view) == Some(DataType::ReliableAck)
                        && wire_format::unpack_packet(view)
                            .is_ok_and(|packet| packet.payload() == packet_id.to_le_bytes())
                })
                .unwrap_or(false),
            }
        })
    }

    // Some(true): the proxy's downstream contract is pending; Some(false):
    // it completed. None: no receipt is owed on `src`.
    fn proxy_edge_receipt_state(
        state: &RouterInner,
        packet_id: u64,
        src: RouterSideId,
    ) -> Option<bool> {
        let route = state.reliable_return_routes.get(&packet_id)?;
        if !route.local_admission_completed
            || route.admission_cancelled
            || route.upstream_contract.map(|(id, _)| id) != Some(packet_id)
        {
            return None;
        }
        if state.end_to_end_reliable_tx.contains_key(&packet_id) {
            ((route.side != src || route.delivery_completed) && route.local_admission_token == 0)
                .then_some(true)
        } else {
            (route.delivery_completed && route.side != src).then_some(false)
        }
    }

    // No retained frame binds a completed proxy's duplicate: bind it to the
    // completed contract's publisher by the frame's own sender instead.
    fn queue_completed_proxy_edge_receipt(
        &self,
        item: &RouterRxItem,
        src: RouterSideId,
        packet_id: u64,
    ) -> TelemetryResult<()> {
        let local_hash = Self::sender_hash(self.sender_arc().as_ref());
        let packet = match &item.data {
            RouterItem::Packet(packet) => packet.clone(),
            RouterItem::Packed(bytes) => self.unpack_packet_for_role(bytes.as_ref())?,
        };
        packet.validate()?;
        if !packet.wire_target_senders().contains(&local_hash) {
            return Ok(());
        }
        let publisher_hash = {
            let state = self.state.lock();
            let sender = Self::sender_hash(&Self::canonical_sender_locked(&state, packet.sender()));
            match state
                .reliable_return_routes
                .get(&packet_id)
                .and_then(|route| route.upstream_contract)
            {
                Some((id, publisher)) if id == packet_id && publisher == sender => publisher,
                _ => return Ok(()),
            }
        };
        self.push_proxy_edge_receipt(src, packet_id, local_hash, publisher_hash, false)
    }

    fn push_proxy_edge_receipt(
        &self,
        src: RouterSideId,
        packet_id: u64,
        local_hash: u64,
        publisher_hash: u64,
        pending: bool,
    ) -> TelemetryResult<()> {
        let ack = Packet::new_local(
            DataType::ReliableAck,
            message_meta(DataType::ReliableAck).endpoints_owned(),
            Arc::from(self.encode_end_to_end_ack_sender()),
            self.packet_timestamp_ms(),
            crate::config::StandardSmallPayload::new(&packet_id.to_le_bytes()),
        )?;
        let ack = self
            .attach_wire_contract_to_item(RouterItem::Packet(ack), &[local_hash, publisher_hash])?;
        let priority = self.item_service_priority(&ack)?;
        let mut state = self.state.lock();
        if Self::proxy_edge_receipt_state(&state, packet_id, src) != Some(pending)
            || !Self::side_ref(&state, src).is_ok_and(|side| side.opts.egress_enabled)
            || state
                .reliable_return_routes
                .get(&packet_id)
                .and_then(|route| route.upstream_contract)
                != Some((packet_id, publisher_hash))
        {
            return Ok(());
        }
        if !Self::receipt_queued_locked(&state, src, packet_id) {
            state.push_transmit(TxQueued {
                disposable: TX_DISPOSABLE,
                item: RouterTxItem::ToSide {
                    src: None,
                    dst: src,
                    data: ack,
                },
                ignore_local: true,
                priority,
                delivery_state: QueuedDelivery::Untracked,
                accepted_type: DataType::ReliableAck.as_u32(),
                deferred_since_ms: 0,
                retry_after_ms: 0,
            })?;
        }
        Ok(())
    }

    // Existing private route-fixture helper acquires and immediately retires
    // the same admission lease; production retains it across actual RX work.
    #[cfg(test)]
    pub(super) fn note_reliable_return_route(&self, side: RouterSideId, packet_id: u64) -> bool {
        self.begin_reliable_local_admission(side, packet_id)
            .is_ok_and(|guard| guard.is_some())
    }

    /// Record the original live ingress for `packet_id`, preserving it across echoes.
    ///
    /// End-to-end reliable acknowledgements should return only toward the
    /// source-side that originated the data flow, not be flooded everywhere.
    /// This helper stores that learned return path in a bounded LRU-like cache.
    pub(super) fn begin_reliable_local_admission(
        &self,
        side: RouterSideId,
        packet_id: u64,
    ) -> TelemetryResult<Option<ReliableLocalAdmissionGuard<'_>>> {
        self.begin_reliable_local_admission_with_parent(side, packet_id, None)
    }

    pub(super) fn begin_reliable_local_admission_with_parent(
        &self,
        side: RouterSideId,
        packet_id: u64,
        parent: Option<&ReliableLocalAdmissionGuard<'_>>,
    ) -> TelemetryResult<Option<ReliableLocalAdmissionGuard<'_>>> {
        let mut st = self.state.lock();
        if let Some(parent) = parent {
            parent.check_locked(&st)?;
        }

        if !Self::side_ref(&st, side)?.opts.ingress_enabled {
            return Err(TelemetryError::HandlerError(
                "router: ingress disabled for side id",
            ));
        }

        if st
            .reliable_return_routes
            .get(&packet_id)
            .is_some_and(|route| route.local_admission_token != 0)
        {
            return Err(TelemetryError::Io("rx packet busy"));
        }
        // The retained proxy record owns retries until its child cohort
        // completes. Neither CAN reflections nor repeated upstream copies may
        // replace its return route or reapply the managed value meanwhile.
        if st.end_to_end_reliable_tx.contains_key(&packet_id)
            && st
                .reliable_return_routes
                .get(&packet_id)
                .is_some_and(|route| route.upstream_contract.is_some())
        {
            return Ok(None);
        }
        // A retry can remain in RX dedupe after its smaller return-path cache
        // entry was evicted. Relearning that path must not restart the replay
        // delay on every retry, or sustained cache churn suppresses it forever.
        let now = self.clock.now_ms();
        let retry_ms = runtime_reliable_retransmit_ms();
        let duplicate = st.recent_rx.contains(&packet_id)
            || st
                .reliable_return_routes
                .get(&packet_id)
                .is_some_and(|route| route.delivery_completed);
        let last_replay_ms = if duplicate {
            now.saturating_sub(retry_ms)
        } else {
            now
        };
        // A reflected copy is not evidence that the original publisher
        // moved. Keep the first live ingress during the current retry
        // window, otherwise an echo can redirect an already queued ACK into
        // the downstream bus. A retry-window expiry or disabled/removed side
        // still permits alternate-path recovery without explicit operator action.
        let replace_side = !duplicate
            || st
                .reliable_return_routes
                .get(&packet_id)
                .is_none_or(|route| {
                    now.saturating_sub(route.last_replay_ms) >= retry_ms
                        || !Self::side_ref(&st, route.side)
                            .is_ok_and(|side| side.opts.egress_enabled)
                });
        if !Self::can_admit_reliable_return_route_growth_locked(&st, packet_id) {
            return Err(TelemetryError::Io("memory pressure"));
        }
        let created_route = !st.reliable_return_routes.contains_key(&packet_id);
        let cross_side = st
            .reliable_return_routes
            .get(&packet_id)
            .filter(|route| duplicate && !replace_side && route.side != side)
            .map(|_| side);
        let token = st
            .local_admission_sequence
            .checked_add(1)
            .ok_or(TelemetryError::Io("local admission sequence exhausted"))?;
        if !Self::remember_reliable_return_route_locked(&mut st, packet_id) {
            return Err(TelemetryError::Io("reliable return route window full"));
        }
        st.local_admission_sequence = token;
        st.reliable_return_routes
            .entry(packet_id)
            .and_modify(|route| {
                if replace_side {
                    route.side = side;
                }
            })
            .or_insert(ReliableReturnRouteState {
                side,
                delivery_completed: false,
                local_admission_completed: false,
                local_admission_token: 0,
                admission_cancelled: false,
                admission_committing: false,
                last_replay_ms,
                upstream_contract: None,
            });
        st.reliable_return_routes
            .get_mut(&packet_id)
            .expect("reserved route")
            .local_admission_token = token;
        Ok(Some(ReliableLocalAdmissionGuard {
            router: self,
            packet_id,
            token,
            cross_side,
            created_route,
        }))
    }

    /// Ensure `packet_id` is retained in the bounded reliable return-route cache.
    ///
    /// Existing entries are refreshed to the back of the order list. When the
    /// cache is full, evict the oldest route not pinned by active delivery.
    /// Refuse a new entry if every retained route is still active.
    fn can_admit_reliable_return_route_growth_locked(st: &RouterInner, packet_id: u64) -> bool {
        if st.reliable_return_routes.contains_key(&packet_id)
            || st.reliable_return_routes.len() >= runtime_reliable_max_return_routes().max(1)
        {
            // Reusing a live row or evicting one bounded row adds no logical
            // record charge. The eventual window/pin checks remain unchanged.
            return true;
        }
        st.shared_queue_bytes_used()
            .checked_add(RELIABLE_RETURN_ROUTE_EXTRA_LOGICAL_BYTES)
            .is_some_and(|bytes| bytes <= st.memory.max_queue_budget)
    }

    pub(super) fn remember_reliable_return_route_locked(
        st: &mut RouterInner,
        packet_id: u64,
    ) -> bool {
        if !Self::can_admit_reliable_return_route_growth_locked(st, packet_id) {
            return false;
        }
        let cap = runtime_reliable_max_return_routes().max(1);
        st.reliable_return_route_order
            .retain(|id| st.reliable_return_routes.contains_key(id) && *id != packet_id);
        while st.reliable_return_route_order.len() >= cap {
            let Some(index) = st.reliable_return_route_order.iter().position(|id| {
                !st.end_to_end_reliable_tx.contains_key(id)
                    && !st
                        .reliable_return_routes
                        .get(id)
                        .is_some_and(|route| route.local_admission_token != 0)
            }) else {
                return false;
            };
            if let Some(oldest) = st.reliable_return_route_order.remove(index) {
                st.reliable_return_routes.remove(&oldest);
            }
        }
        st.reliable_return_route_order.push_back(packet_id);
        true
    }
}
