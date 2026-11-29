//! `RouterInner` discovery budget, ordered retries and RX/TX queue admission.

use super::*;

impl RouterInner {
    pub(super) fn schema_growth_budget(&self) -> usize {
        // Queued packets are reclaimable. Existing reachability and active
        // reliable reassembly remain protected when admitting a new schema.
        let protected = self
            .recent_rx
            .max_bytes()
            .saturating_add(self.discovery_bytes_used())
            .saturating_add(self.reliable_rx_buffered_bytes())
            .saturating_add(self.codec_reserved_bytes);
        self.memory.max_queue_budget.saturating_sub(protected)
    }

    pub(super) fn cancel_managed_refresh_side(&mut self, side: RouterSideId) {
        for (&ingress, route) in &mut self.discovery_routes {
            for request in &mut route.requested_network_variables {
                if ingress == side || request.upstream == side {
                    request.refresh_pending = false;
                }
            }
        }
        if let Some(local) = self.local_services.as_mut() {
            let mut cache_changed = false;
            for entry in local.managed_variable_latest.values_mut() {
                if entry
                    .upstream
                    .is_some_and(|upstream| upstream.get() - 1 == side)
                {
                    entry.upstream = None;
                    cache_changed = true;
                }
            }
            if cache_changed {
                local.note_managed_cache();
            }
        }
    }

    pub(super) fn commit_discovery_route(
        &mut self,
        side: RouterSideId,
        route: DiscoverySideState,
    ) -> TelemetryResult<()> {
        let previous = self
            .discovery_routes
            .get(&side)
            .map_or(0, |route| Self::discovery_route_byte_cost(side, route));
        let incoming = Self::discovery_route_byte_cost(side, &route);
        let growth = incoming.saturating_sub(previous);
        self.make_shared_queue_room(growth, 255, None)?;
        self.discovery_routes.insert(side, route);
        Ok(())
    }

    pub(super) fn fit_discovery_budget(&mut self) {
        while self.shared_queue_bytes_used() > self.memory.max_queue_budget {
            if self.reclaim_codec_metadata() {
                continue;
            }

            // Discovery growth must discard queued work before reachability.
            // Evicting a whole side here forgets every downstream command route.
            if let Some(victim) = self.lower_priority_shared_queue(255)
                && self.pop_shared_queue_item(victim)
            {
                continue;
            }
            // Live routes are protected. Growth is admitted transactionally;
            // external registry/config changes cannot justify erasing routes.
            break;
        }
    }

    pub(super) fn reliable_original_type(item: &TxQueued) -> Option<DataType> {
        let RouterTxItem::Broadcast(data) = &item.item else {
            return None;
        };
        let _ = data;
        let ty = DataType(item.accepted_type);
        (item.delivery_state != QueuedDelivery::Untracked).then_some(ty)
    }

    pub(super) fn ordered_original_type(item: &TxQueued) -> Option<DataType> {
        if Self::local_ordered_side(item) {
            return Some(DataType(item.accepted_type));
        }
        let RouterTxItem::Broadcast(_) = &item.item else {
            return None;
        };
        matches!(
            item.delivery_state,
            QueuedDelivery::Ordered
                | QueuedDelivery::OrderedTail
                | QueuedDelivery::DeferredOrdered
                | QueuedDelivery::ClaimedOrdered
        )
        .then_some(DataType(item.accepted_type))
    }

    /// A frame of an Ordered type that a side refused, queued to retry toward
    /// that side: `(side, type, order)`. Such retries carry an order number in
    /// `deferred_since_ms` (unused by untracked side work), so the frames of
    /// one Ordered type leave toward one side in the order they were sent,
    /// even though a refused retry is queued again behind newer work.
    pub(super) fn ordered_side_retry(item: &TxQueued) -> Option<(RouterSideId, u32, u32)> {
        match &item.item {
            RouterTxItem::ToSide { src: None, dst, .. }
                if item.disposable & TX_E2E_CHILD == 0
                    && item.delivery_state == QueuedDelivery::Untracked
                    && item.deferred_since_ms != 0 =>
            {
                Some((*dst, item.accepted_type, item.deferred_since_ms as u32))
            }
            _ => None,
        }
    }

    /// True when an older retry of the same Ordered type toward the same side
    /// is still queued: `item` must wait for it.
    pub(super) fn ordered_side_retry_waits(queue: &VecDeque<TxQueued>, item: &TxQueued) -> bool {
        let Some((side, ty, order)) = Self::ordered_side_retry(item) else {
            return false;
        };
        queue.iter().any(|queued| {
            Self::ordered_side_retry(queued)
                .is_some_and(|(s, t, o)| s == side && t == ty && (o.wrapping_sub(order) as i32) < 0)
        })
    }

    /// True when a retry of Ordered type `ty` toward `side` is queued.
    pub(super) fn ordered_side_retry_queued(&self, side: RouterSideId, ty: u32) -> bool {
        self.transmit_queue.iter().any(|queued| {
            Self::ordered_side_retry(queued).is_some_and(|(s, t, _)| s == side && t == ty)
        })
    }

    pub(super) fn pop_received_fair(&mut self) -> Option<RouterRxItem> {
        self.received_queue.pop_front_bulk_fair(
            &mut self.rx_priority_burst,
            MAX_PRIORITY_BURST,
            |item| item.priority,
        )
    }

    pub(super) fn push_received(&mut self, item: RouterRxItem) -> TelemetryResult<()> {
        // A full queue must pick a victim for this admission: classify each
        // queued item once (kept in its tag lane) instead of re-parsing every
        // queued frame for every admission while the queue stays full.
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        let generation = crate::config::schema_generation();
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        if self.received_queue.needs_victim_for(item.byte_cost()) {
            let _ = self
                .received_queue
                .tag_items(generation, true, Self::rx_fair_tag);
        }
        // During a saturation episode the item is classified once, here: the
        // class serves this admission's victim choice and becomes its tag.
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        let hint = self
            .received_queue
            .tagging()
            .then(|| (generation, Self::rx_fair_tag(&item)));
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        self.make_shared_queue_room_classified(
            item.byte_cost(),
            item.priority,
            Some(&item.data),
            hint.map(|(_, tag)| tag.owner()),
        )?;
        #[cfg(not(any(feature = "std", feature = "fair-admission")))]
        self.make_shared_queue_room(item.byte_cost(), item.priority, Some(&item.data))?;
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        if let Some((generation, tag)) = hint {
            self.received_queue.set_tag_hint(generation, tag);
        }
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        let result = {
            #[cfg(any(feature = "std", feature = "fair-admission"))]
            let mut fair_victim = None;
            self.received_queue.push_back_prioritized_select(
                item,
                |queued| queued.priority,
                |queue, _incoming| {
                    #[cfg(any(feature = "std", feature = "fair-admission"))]
                    {
                        if let Some((_, tag)) = hint
                            && let Some(tags) = queue.current_tags(generation)
                        {
                            return crate::admission_fairness::queue_victim_tagged(
                                tags,
                                tag,
                                &mut fair_victim,
                            );
                        }
                        crate::admission_fairness::queue_victim(
                            queue,
                            _incoming,
                            |item| Self::fair_bulk_owner(&item.data, item.priority),
                            |item| item.priority,
                            |item| Self::bulk_stream(&item.data),
                            &mut fair_victim,
                        )
                    }
                },
                core::mem::drop,
            )
        };
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        {
            self.received_queue.clear_tag_hint();
            result
        }
        #[cfg(not(any(feature = "std", feature = "fair-admission")))]
        {
            self.received_queue
                .push_back_prioritized(item, |queued| queued.priority)
        }
    }

    pub(super) fn push_transmit(&mut self, item: TxQueued) -> TelemetryResult<()> {
        self.push_transmit_classified(item, None)
    }

    /// `push_transmit` for an item whose `classify_transmit_disposable`
    /// result the caller already derived from the same frame.
    pub(super) fn push_transmit_classified(
        &mut self,
        mut item: TxQueued,
        disposable: Option<bool>,
    ) -> TelemetryResult<()> {
        debug_assert!(disposable.is_none_or(|d| d == Self::classify_transmit_disposable(&item)));
        let child = item.disposable & TX_E2E_CHILD != 0;
        #[cfg(feature = "latest-value-egress")]
        let turn_flags = if !child
            && item.delivery_state == QueuedDelivery::Untracked
            && self.canonical_catalog_owner(&item)
        {
            item.disposable & TX_CANONICAL_TURN
        } else if !child
            && item.delivery_state == QueuedDelivery::Untracked
            && matches!(&item.item, RouterTxItem::ToSide { dst, .. }
                if self.latest_side() == Some(*dst))
        {
            item.disposable & TX_LATEST_TURN
        } else {
            0
        };
        #[cfg(feature = "std")]
        let retry_origin = item.disposable & TX_E2E_RETRY;
        #[cfg(feature = "latest-value-egress")]
        if item.disposable & TX_LATEST_PENDING != 0 && !self.latest_entry_eligible(&item) {
            item.disposable &= !TX_LATEST_PENDING;
        }
        match &mut item.item {
            RouterTxItem::Broadcast(data) => self.prepare_codec_queue_owner(None, data),
            RouterTxItem::ToSide { dst, data, .. } => {
                self.prepare_codec_queue_owner(Some(*dst), data)
            }
            _ => {}
        }
        let type_source = match &item.item {
            RouterTxItem::Broadcast(data) => Some(data),
            // This cache does not grant application acceptance: ToSide stays
            // Untracked. Preserve explicit validated producer metadata (ACKs).
            #[cfg(feature = "std")]
            RouterTxItem::ToSide { data, .. } if item.accepted_type == 0 => Some(data),
            _ => None,
        };
        if let Some(data) = type_source {
            item.accepted_type = match data {
                RouterItem::Packet(packet) => packet.data_type().as_u32(),
                RouterItem::Packed(bytes) => crate::shared_bytes::with_slice(bytes, |view| {
                    wire_format::scheduling_type(view)
                })
                .ok()
                .flatten()
                .map_or(0, |ty| ty.as_u32()),
            };
        }
        if item.delivery_state == QueuedDelivery::Untracked
            && matches!(&item.item, RouterTxItem::Broadcast(_))
        {
            item.delivery_state = match reliable_mode(DataType(item.accepted_type)) {
                crate::ReliableMode::Ordered => QueuedDelivery::Ordered,
                crate::ReliableMode::Unordered => QueuedDelivery::Unordered,
                crate::ReliableMode::None => QueuedDelivery::Untracked,
            };
        }
        // A partial schema merge may raise priority while an Ordered stream
        // is queued. Preserve its original service band until its tail drains.
        if matches!(
            item.delivery_state,
            QueuedDelivery::Ordered | QueuedDelivery::DeferredOrdered
        ) && let Some(priority) = self.transmit_queue.iter().find_map(|queued| {
            (Self::ordered_original_type(queued).is_some()
                && queued.accepted_type == item.accepted_type)
                .then_some(queued.priority)
        }) {
            item.priority = priority;
            item.delivery_state = QueuedDelivery::OrderedTail;
        }
        #[cfg(not(feature = "latest-value-egress"))]
        {
            item.disposable = if item.delivery_state != QueuedDelivery::Untracked {
                0
            } else {
                u8::from(disposable.unwrap_or_else(|| Self::classify_transmit_disposable(&item)))
            };
        }
        #[cfg(feature = "latest-value-egress")]
        {
            let history_owned = item.disposable & TX_HISTORY_OWNED != 0
                || (item.retry_after_ms != 0
                    && matches!(&item.item,
                    RouterTxItem::ToSide { dst, .. } if self.latest_side() == Some(*dst)));
            item.disposable = if history_owned {
                TX_HISTORY_OWNED
            } else if item.delivery_state != QueuedDelivery::Untracked {
                0
            } else {
                u8::from(disposable.unwrap_or_else(|| Self::classify_transmit_disposable(&item)))
                    | (item.disposable & TX_LATEST_PENDING)
            };
            item.disposable |= turn_flags;
            if item.disposable & TX_LATEST_PENDING != 0 && self.replace_latest_pending(&mut item)? {
                return Ok(());
            }
        }
        if child {
            item.disposable = (item.disposable & !TX_DISPOSABLE) | TX_E2E_CHILD;
            #[cfg(feature = "std")]
            {
                item.disposable |= retry_origin;
            }
        }
        let ordered_retry = Self::ordered_original_type(&item).is_some()
            && item.delivery_state == QueuedDelivery::DeferredOrdered;
        let replay = item.item.replay_marker_key();
        // Admission, eviction and the reservation change share this state lock.
        // An acknowledged/orphan marker has no payload left to retransmit.
        if replay.is_some_and(|key| self.replay_is_queued(key).is_none_or(|queued| queued)) {
            return Ok(());
        }
        if let RouterTxItem::ToSide { dst, data, .. } = &item.item {
            // A new timestamp for the same catalog must not replace the
            // queued packet: a chunked side may already have sent its prefix.
            if let RouterItem::Packet(incoming) = data
                && self.transmit_queue.iter().any(|queued| {
                    matches!(&queued.item,
                        RouterTxItem::ToSide { dst: queued_dst, data: RouterItem::Packet(existing), .. }
                        if queued_dst == dst && discovery::same_schema_snapshot(existing, incoming))
                })
            {
                return Ok(());
            }
            let incoming = match data {
                RouterItem::Packet(pkt) if discovery::is_discovery_type(pkt.data_type()) => {
                    Some((pkt.data_type(), pkt.sender().to_owned()))
                }
                RouterItem::Packet(_) | RouterItem::Packed(_) => None,
            };
            if let Some((incoming_ty, incoming_sender)) = incoming {
                self.retain_transmit(|queued| {
                    let RouterTxItem::ToSide {
                        dst: queued_dst,
                        data: queued_data,
                        ..
                    } = &queued.item
                    else {
                        return true;
                    };
                    let same_snapshot = match queued_data {
                        RouterItem::Packet(pkt) => {
                            pkt.data_type() == incoming_ty && pkt.sender() == incoming_sender
                        }
                        RouterItem::Packed(_) => false,
                    };
                    *queued_dst != *dst || !same_snapshot
                });
            }
        }
        self.make_shared_queue_room(
            item.byte_cost(),
            item.priority,
            match &item.item {
                RouterTxItem::Broadcast(data) | RouterTxItem::ToSide { data, .. } => Some(data),
                _ => None,
            },
        )?;
        // A full queue must pick a victim: classify each queued item once
        // (kept in its tag lane) instead of re-parsing every queued frame for
        // every admission while the queue stays full.
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        let generation = crate::config::schema_generation();
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        let incoming_tag = (self.transmit_queue.needs_victim_for(item.byte_cost())
            && self
                .transmit_queue
                .tag_items(generation, true, Self::tx_fair_tag))
        .then(|| {
            let tag = Self::tx_fair_tag(&item);
            self.transmit_queue.set_tag_hint(generation, tag);
            tag
        });
        let reliable_tx = &mut self.reliable_tx;
        let end_to_end = &mut self.end_to_end_reliable_tx;
        let responses = &mut self.discovery_side_throttle;
        let result = {
            #[cfg(any(feature = "std", feature = "fair-admission"))]
            {
                #[cfg(any(feature = "std", feature = "fair-admission"))]
                let mut fair_victim = None;
                self.transmit_queue.push_back_prioritized_select(
                    item,
                    |queued| queued.priority,
                    |queue, _incoming| {
                        #[cfg(any(feature = "std", feature = "fair-admission"))]
                        {
                            if Self::tx_bulk_owner(_incoming).is_some() {
                                if let Some(tag) = incoming_tag
                                    && let Some(tags) = queue.current_tags(generation)
                                {
                                    return crate::admission_fairness::queue_victim_tagged(
                                        tags,
                                        tag,
                                        &mut fair_victim,
                                    );
                                }
                                crate::admission_fairness::queue_victim(
                                    queue,
                                    _incoming,
                                    Self::tx_bulk_owner,
                                    |item| item.priority,
                                    Self::tx_bulk_stream,
                                    &mut fair_victim,
                                )
                            } else {
                                Self::transmit_eviction_candidate(queue)
                            }
                        }
                    },
                    |evicted: TxQueued| {
                        Self::schema_response_owner_lost(
                            responses,
                            Self::schema_response_owner(&evicted.item),
                        );
                        if let Some(key) = evicted.item.replay_marker_key() {
                            Self::set_replay_queued(reliable_tx, end_to_end, key, false);
                        }
                    },
                )
            }
            #[cfg(not(any(feature = "std", feature = "fair-admission")))]
            {
                self.transmit_queue.push_back_prioritized_select(
                    item,
                    |queued| queued.priority,
                    |queue, _| Self::transmit_eviction_candidate(queue),
                    |evicted: TxQueued| {
                        Self::schema_response_owner_lost(
                            responses,
                            Self::schema_response_owner(&evicted.item),
                        );
                        if let Some(key) = evicted.item.replay_marker_key() {
                            Self::set_replay_queued(reliable_tx, end_to_end, key, false);
                        }
                    },
                )
            }
        };
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        if incoming_tag.is_some() {
            self.transmit_queue.clear_tag_hint();
        }
        if result.is_ok() && ordered_retry {
            self.tx_policy_flags |= 1;
        }
        if result.is_ok()
            && let Some(key) = replay
        {
            Self::set_replay_queued(reliable_tx, end_to_end, key, true);
        }
        result
    }

    /// Forget a received id everywhere dedupe remembers it, so a packet whose
    /// handling failed can be accepted when it is sent again.
    pub(super) fn forget_rx_id(&mut self, id: u64) {
        self.recent_rx.remove_value(&id);
        self.e2e_rx_seen.retain(|(seen, _)| *seen != id);
        for (_, ids) in self.ordered_rx_last.iter_mut() {
            for slot in ids.iter_mut().filter(|slot| **slot == id) {
                *slot = 0;
            }
        }
    }

    pub(super) fn push_recent_rx(&mut self, id: u64) -> TelemetryResult<()> {
        while self.recent_rx.len() >= self.memory.max_recent_rx_ids {
            let _ = self.recent_rx.pop_front();
        }
        self.make_shared_queue_room(0, 0, None)?;
        self.recent_rx.push_back(id)
    }

    #[allow(unused_mut)]
    pub(super) fn buffer_reliable_rx(
        &mut self,
        side: RouterSideId,
        ty: DataType,
        seq: u32,
        mut bytes: crate::SharedBytes,
    ) -> TelemetryResult<()> {
        let key = Router::reliable_key(side, ty);
        if self
            .reliable_rx
            .get(&key)
            .is_some_and(|state| state.buffered.contains_key(&seq))
        {
            return Ok(());
        }
        let cost = size_of::<crate::SharedBytes>() + bytes.len();
        self.make_shared_queue_room(cost, crate::transport_priority(ty), None)?;
        #[cfg(feature = "compact-packet-store")]
        bytes.park_for_queue()?;
        let rx_state = self
            .reliable_rx
            .entry(key)
            .or_insert_with(|| ReliableRxState {
                expected_seq: 1,
                buffered: Default::default(),
                control_mode: ControlRxMode::HopWindow,
                control_token: 0,
            });
        if rx_state.buffered.len() >= runtime_reliable_max_pending() {
            let _ = rx_state.buffered.pop_first();
        }
        rx_state.buffered.insert(seq, bytes);
        Ok(())
    }
}
