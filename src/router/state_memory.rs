//! `RouterInner` memory accounting: byte costs, side chunks and shared queue room.

use super::*;

impl RouterInner {
    fn topology_board_byte_cost(board: &TopologyBoardNode) -> usize {
        board
            .sender_id
            .len()
            .saturating_add(board.reachable_endpoints.len() * size_of::<DataEndpoint>())
            .saturating_add(
                board
                    .reachable_timesync_sources
                    .iter()
                    .map(|s| s.len())
                    .sum::<usize>(),
            )
            .saturating_add(board.connections.iter().map(|s| s.len()).sum::<usize>())
    }

    fn discovery_sender_byte_cost(sender: &str, state: &DiscoverySenderState) -> usize {
        sender
            .len()
            .saturating_add(state.reachable.len() * size_of::<DataEndpoint>())
            .saturating_add(state.advertised_reachable.len() * size_of::<DataEndpoint>())
            .saturating_add(state.reachable_network_variables.len() * size_of::<DataType>())
            .saturating_add(
                state
                    .reachable_timesync_sources
                    .iter()
                    .map(|s| s.len())
                    .sum::<usize>(),
            )
            .saturating_add(
                state
                    .advertised_reachable_timesync_sources
                    .iter()
                    .map(|s| s.len())
                    .sum::<usize>(),
            )
            .saturating_add(
                state
                    .topology_boards
                    .iter()
                    .map(Self::topology_board_byte_cost)
                    .sum::<usize>(),
            )
            .saturating_add(crate::peer_record::allocation_bytes::<DiscoverySenderState>())
    }

    pub(super) fn discovery_route_byte_cost(
        side: RouterSideId,
        route: &DiscoverySideState,
    ) -> usize {
        size_of::<RouterSideId>()
            .saturating_add(size_of::<DiscoverySideState>())
            .saturating_add(route.reachable.len() * size_of::<DataEndpoint>())
            .saturating_add(route.reachable_network_variables.len() * size_of::<DataType>())
            .saturating_add(
                route.requested_network_variables.len() * size_of::<ManagedVariableSubscription>(),
            )
            .saturating_add(
                route
                    .reachable_timesync_sources
                    .iter()
                    .map(|s| s.len())
                    .sum::<usize>(),
            )
            .saturating_add(
                route
                    .announcers
                    .iter()
                    .map(|(sender, state)| Self::discovery_sender_byte_cost(sender, state))
                    .sum::<usize>(),
            )
            .saturating_add(side.saturating_sub(side))
    }

    pub(super) fn discovery_bytes_used(&self) -> usize {
        self.discovery_routes.byte_cost()
    }

    #[inline]
    pub(super) fn reliable_rx_buffered_bytes(&self) -> usize {
        self.reliable_rx
            .iter()
            .map(|((_side, _ty), state)| {
                let bytes = state
                    .buffered
                    .values()
                    .map(|bytes| size_of::<crate::SharedBytes>() + bytes.len())
                    .sum::<usize>();
                {
                    // Charge the added tag/token on every RX row, including ordinary
                    // traffic, plus the finite reserved Schema protocol row.
                    bytes
                        .saturating_add(CONTROL_RX_TAG_LOGICAL_BYTES)
                        .saturating_add(
                            usize::from(
                                is_bound_network_control(DataType(*_ty))
                                    && state.control_mode != ControlRxMode::HopWindow,
                            )
                            .saturating_mul(CONTROL_RX_ROW_LOGICAL_BYTES),
                        )
                }
            })
            .sum()
    }

    pub(super) fn reliable_rx_buffer_len(&self) -> usize {
        self.reliable_rx
            .values()
            .map(|state| state.buffered.len())
            .sum()
    }

    #[inline(never)]
    fn side_chunk_bytes_used(&self) -> usize {
        self.side_transport
            .values()
            .map(|side| side.rx_chunk_bytes)
            .sum()
    }
    fn discard_side_chunk(&mut self, side: RouterSideId, id: u32) -> bool {
        self.side_transport
            .get_mut(&side)
            .is_some_and(|state| state.take_chunk(id, true).is_some())
    }
    pub(super) fn reclaim_oldest_side_chunk(&mut self, keep: Option<(RouterSideId, u32)>) -> bool {
        let mut victim = None;
        let mut time = u64::MAX;
        for (&side, state) in &self.side_transport {
            let preserved = match keep {
                Some((owner, id)) if owner == side => Some(id),
                _ => None,
            };
            if let Some((id, seen)) = SideChunkAssembly::oldest(&state.rx_chunks, preserved)
                && (victim.is_none() || seen < time)
            {
                time = seen;
                victim = Some((side, id));
            }
        }
        match victim {
            Some((side, id)) => self.discard_side_chunk(side, id),
            None => false,
        }
    }
    // A known peer's active catalog stays protected. Unknown-peer partial
    // transfers are retryable and must yield before accepted transit is evicted
    // merely to publish required network metadata. Inspect retained ownership
    // fields only: no partial-frame parser, clocks or registry access here.
    pub(super) fn reclaim_unannounced_incomplete_chunk(&mut self) -> bool {
        let mut victim = None;
        for (&side, state) in &self.side_transport {
            if self
                .discovery_routes
                .get(&side)
                .is_some_and(|route| !route.announcers.is_empty())
            {
                continue;
            }
            for (&id, assembly) in &state.rx_chunks {
                if assembly.total == 0
                    || assembly.received_count == 0
                    || assembly.received_count >= assembly.total
                {
                    continue;
                }
                let candidate = (assembly.last_seen_ms, side, id);
                if victim.is_none_or(|previous| candidate < previous) {
                    victim = Some(candidate);
                }
            }
        }
        match victim {
            Some((_, side, id)) => self.discard_side_chunk(side, id),
            None => false,
        }
    }
    // Incomplete ingress must share headroom with inline queue admission,
    // including forwarded work. Otherwise it can fill the shared budget for
    // its progress timeout while an empty egress queue refuses ordinary work.
    // Reuse the initial queue allowance without changing memory or priorities.
    // This does not grant application-origin permission to a forwarding role.
    fn side_chunk_admission_budget(&self, protected: usize) -> usize {
        let inline_credit = size_of::<TxQueued>()
            .saturating_add(crate::config::STACK_PAYLOAD_SIZE)
            .saturating_add(self.local_address.hostname.len())
            .saturating_add(size_of::<DataEndpoint>());
        // Do not reserve most of an already metadata-constrained budget:
        // an active assembly must retain its existing bounded progress path.
        let spendable = self.memory.max_queue_budget.saturating_sub(protected);
        let local_credit = if inline_credit <= spendable / 2 {
            inline_credit.min(self.memory.starting_queue_size)
        } else {
            0
        };
        self.memory.max_queue_budget.saturating_sub(local_credit)
    }

    pub(super) fn make_side_chunk_room(
        &mut self,
        side: RouterSideId,
        id: u32,
        index: u16,
        total: u16,
        payload_len: usize,
    ) -> TelemetryResult<()> {
        let protected = self.protected_metadata_bytes_used();
        let admission_budget = self.side_chunk_admission_budget(protected);
        let budget = admission_budget.saturating_sub(protected);
        let state = self
            .side_transport
            .get_mut(&side)
            .ok_or(TelemetryError::BadArg)?;
        let existing = state.rx_chunks.get(&id).map(|a| a.total);
        if existing.is_some_and(|old| old != 0 && old != total) {
            state.take_chunk(id, true);
            return Err(TelemetryError::Unpack("side chunk total mismatch"));
        }
        let before = state.rx_chunks.len();
        let room = SideChunkAssembly::make_room(
            &mut state.rx_chunks,
            &mut state.rx_chunk_bytes,
            id,
            index,
            total,
            payload_len,
            budget,
        );
        if before != state.rx_chunks.len() {
            state.rx_chunk_reclaims = state
                .rx_chunk_reclaims
                .saturating_add((before - state.rx_chunks.len()) as u32);
        }
        let cost = room?;
        if cost == 0 {
            return Ok(());
        }
        if existing.is_none()
            && state.rx_chunks.len() >= 4
            && let Some((oldest, _)) = SideChunkAssembly::oldest(&state.rx_chunks, None)
        {
            state.take_chunk(oldest, true);
        }
        while self.shared_queue_bytes_used().saturating_add(cost) > admission_budget {
            #[cfg(any(feature = "std", feature = "fair-admission"))]
            if let Some(owner) = self.bulk_loads(199).queue_victim(None)
                && self.reclaim_bulk_from(owner, 199, None)
            {
                continue;
            }
            if self.reclaim_oldest_side_chunk(Some((side, id))) {
                continue;
            }
            // The sender retries this fragment, not the earlier accepted ones.
            // Keep the bounded partial assembly while protected queues drain.
            return Err(TelemetryError::Io("memory pressure"));
        }
        Ok(())
    }

    pub(super) fn first_offer_bytes_used(&self) -> usize {
        let mut total = 0usize;
        for stream in self.reliable_tx.values() {
            for sent in stream.sent.values() {
                if sent.first_offer.pending() {
                    total = total
                        .saturating_add(sent.bytes.len())
                        .saturating_add(size_of::<ReliableSent>() + 3 * size_of::<usize>());
                }
            }
        }
        total
    }

    #[inline(never)]
    pub(super) fn protected_metadata_bytes_used(&self) -> usize {
        #[cfg(feature = "std")]
        {
            self.protected_metadata_bytes_with_schema(crate::config::schema_bytes_used)
        }
        #[cfg(not(feature = "std"))]
        {
            let codec_bytes = {
                {
                    self.side_transport
                        .values()
                        .map(|side| side.payload_codec.heap_bytes())
                        .sum::<usize>()
                }
            };
            let completion_bytes = {
                #[cfg(feature = "std")]
                {
                    self.end_to_end_reliable_tx
                        .values()
                        .map(|sent| {
                            PENDING_TYPE_METADATA_BYTES
                                + usize::from(sent.completion_epoch != 0) * size_of::<u64>()
                        })
                        .sum::<usize>()
                }
                #[cfg(not(feature = "std"))]
                {
                    0usize
                }
            };
            let return_route_growth = self
                .reliable_return_routes
                .len()
                .saturating_mul(RELIABLE_RETURN_ROUTE_EXTRA_LOGICAL_BYTES);
            codec_bytes
                .saturating_add(self.first_offer_bytes_used())
                .saturating_add(completion_bytes)
                .saturating_add(return_route_growth)
                .saturating_add(
                    self.recent_rx
                        .max_bytes()
                        .saturating_add(self.reliable_rx_buffered_bytes())
                        .saturating_add(crate::config::schema_bytes_used())
                        .saturating_add(self.discovery_bytes_used()),
                )
        }
    }
    #[cfg(feature = "std")]
    fn protected_metadata_bytes_with_schema(&self, schema_bytes: impl FnOnce() -> usize) -> usize {
        let codec_bytes = {
            {
                self.side_transport
                    .values()
                    .map(|side| side.payload_codec.heap_bytes())
                    .sum::<usize>()
            }
        };
        let completion_bytes = {
            #[cfg(feature = "std")]
            {
                self.end_to_end_reliable_tx
                    .values()
                    .map(|sent| {
                        PENDING_TYPE_METADATA_BYTES
                            + usize::from(sent.completion_epoch != 0) * size_of::<u64>()
                    })
                    .sum::<usize>()
            }
            #[cfg(not(feature = "std"))]
            {
                0usize
            }
        };
        let return_route_growth = self
            .reliable_return_routes
            .len()
            .saturating_mul(RELIABLE_RETURN_ROUTE_EXTRA_LOGICAL_BYTES);
        codec_bytes
            .saturating_add(self.first_offer_bytes_used())
            .saturating_add(completion_bytes)
            .saturating_add(return_route_growth)
            .saturating_add(
                self.recent_rx
                    .max_bytes()
                    .saturating_add(self.reliable_rx_buffered_bytes())
                    .saturating_add(schema_bytes())
                    .saturating_add(self.discovery_bytes_used()),
            )
    }
    #[cfg_attr(feature = "std", inline)]
    #[cfg_attr(not(feature = "std"), inline(never))]
    pub(super) fn shared_queue_bytes_used(&self) -> usize {
        self.received_queue
            .bytes_used()
            .saturating_add(self.transmit_queue.bytes_used())
            .saturating_add(self.side_chunk_bytes_used())
            .saturating_add(self.protected_metadata_bytes_used())
            .saturating_add(self.codec_reserved_bytes)
    }

    // A reliable original can be its payload's only owner before its first
    // dispatch. Only replay markers have a separately retained retry record.
    // Refuse new admission rather than silently discard an accepted original.
    pub(super) fn classify_transmit_disposable(item: &TxQueued) -> bool {
        let data = match &item.item {
            RouterTxItem::Broadcast(data) | RouterTxItem::ToSide { data, .. } => data,
            _ => return true,
        };
        match data {
            RouterItem::Packet(pkt) => {
                is_internal_control_type(pkt.data_type())
                    || (!is_reliable_type(pkt.data_type()) && pkt.wire_target_senders().is_empty())
            }
            RouterItem::Packed(bytes) => crate::shared_bytes::with_slice(bytes, |view| {
                wire_format::peek_routing_frame_info_unchecked(view).map_or(true, |frame| {
                    is_internal_control_type(frame.envelope.ty)
                        || (!is_reliable_type(frame.envelope.ty)
                            && frame.reliable.is_none()
                            && frame.envelope.target_senders().len() == 0)
                })
            })
            .unwrap_or(false),
        }
    }

    pub(super) fn transmit_eviction_candidate(queue: &BoundedDeque<TxQueued>) -> Option<usize> {
        queue
            .iter()
            .enumerate()
            .filter(|(_, queued)| queued.disposable & TX_DISPOSABLE != 0)
            .min_by_key(|(index, queued)| (queued.priority, core::cmp::Reverse(*index)))
            .map(|(index, _)| index)
    }

    pub(super) fn pop_shared_queue_item(&mut self, preferred: RouterQueueKind) -> bool {
        match preferred {
            // RX and TX queues are stored in descending priority order.  When
            // the shared byte budget is exhausted, evict from the tail so a
            // low-priority telemetry packet cannot displace discovery or a
            // managed-variable update at the head of the queue.
            RouterQueueKind::Received => self.received_queue.pop_lowest_priority().is_some(),
            RouterQueueKind::Transmit => {
                let Some(index) = Self::transmit_eviction_candidate(&self.transmit_queue) else {
                    return false;
                };
                let Some(item) = self.transmit_queue.remove_pos(index) else {
                    return false;
                };
                Self::schema_response_owner_lost(
                    &mut self.discovery_side_throttle,
                    Self::schema_response_owner(&item.item),
                );
                if let Some(key) = item.item.replay_marker_key() {
                    Self::set_replay_queued(
                        &mut self.reliable_tx,
                        &mut self.end_to_end_reliable_tx,
                        key,
                        false,
                    );
                }
                true
            }
        }
    }

    pub(super) fn lower_priority_shared_queue(
        &self,
        incoming_priority: u8,
    ) -> Option<RouterQueueKind> {
        let received = self
            .received_queue
            .lowest_priority(|queued| queued.priority)
            .map(|priority| (RouterQueueKind::Received, priority));
        let transmit = self
            .transmit_queue
            .iter()
            .filter(|queued| queued.disposable & TX_DISPOSABLE != 0)
            .map(|queued| queued.priority)
            .min()
            .map(|priority| (RouterQueueKind::Transmit, priority));
        [received, transmit]
            .into_iter()
            .flatten()
            .filter(|(_, priority)| {
                *priority < incoming_priority
                    || (incoming_priority != 254 && *priority == incoming_priority)
            })
            .min_by_key(|(kind, priority)| {
                (
                    *priority,
                    if *kind == RouterQueueKind::Received {
                        0
                    } else {
                        1
                    },
                )
            })
            .map(|(kind, _)| kind)
    }

    pub(super) fn make_shared_queue_room(
        &mut self,
        incoming_cost: usize,
        incoming_priority: u8,
        _incoming: Option<&RouterItem>,
    ) -> TelemetryResult<()> {
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        return self.make_shared_queue_room_classified(
            incoming_cost,
            incoming_priority,
            _incoming,
            None,
        );
        #[cfg(not(any(feature = "std", feature = "fair-admission")))]
        self.make_shared_queue_room_inner(incoming_cost, incoming_priority, _incoming)
    }

    /// `make_shared_queue_room` with the incoming item's bulk owner
    /// (`fair_bulk_owner`) when the caller already has it.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn make_shared_queue_room_classified(
        &mut self,
        incoming_cost: usize,
        incoming_priority: u8,
        _incoming: Option<&RouterItem>,
        incoming_owner: Option<Option<u32>>,
    ) -> TelemetryResult<()> {
        self.make_shared_queue_room_inner(
            incoming_cost,
            incoming_priority,
            _incoming,
            incoming_owner,
        )
    }

    fn make_shared_queue_room_inner(
        &mut self,
        incoming_cost: usize,
        incoming_priority: u8,
        _incoming: Option<&RouterItem>,
        #[cfg(any(feature = "std", feature = "fair-admission"))] incoming_owner: Option<
            Option<u32>,
        >,
    ) -> TelemetryResult<()> {
        if incoming_cost > self.memory.max_queue_budget {
            return Err(TelemetryError::PacketTooLarge(
                "Item exceeds maximum shared queue budget",
            ));
        }

        #[cfg(any(feature = "std", feature = "fair-admission"))]
        let mut fair_victim = None;
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        let mut incoming_class = None;
        while self.shared_queue_bytes_used().saturating_add(incoming_cost)
            > self.memory.max_queue_budget
        {
            if self.reclaim_codec_metadata() {
                continue;
            }

            if incoming_priority >= 200
                && _incoming.is_some_and(|data| match data {
                    // Only a positively known network-maintenance packet gets
                    // this preference. No registry/parser runs under Core;
                    // generic P2P payloads and opaque/metadata-only callers keep
                    // the original admission policy.
                    RouterItem::Packet(packet) => {
                        is_internal_control_type(packet.data_type())
                            && packet.data_type() != DataType::P2pMessage
                    }
                    RouterItem::Packed(_) => false,
                })
                && self.reclaim_unannounced_incomplete_chunk()
            {
                continue;
            }
            #[cfg(any(feature = "std", feature = "fair-admission"))]
            {
                // The incoming item's class cannot change during this call.
                let incoming = *incoming_class.get_or_insert_with(|| {
                    incoming_owner.unwrap_or_else(|| {
                        _incoming.and_then(|data| Self::fair_bulk_owner(data, incoming_priority))
                    })
                });
                let mut scan = None;
                let victim = *fair_victim.get_or_insert_with(|| {
                    let (victim, single) =
                        self.bulk_scan_victim(incoming_priority.min(199), incoming);
                    scan = single;
                    victim
                });
                let incoming_stream = (incoming == victim && victim.is_some())
                    .then(|| _incoming.and_then(Self::bulk_stream))
                    .flatten();
                // The summaries describe the unchanged queues: with one
                // owner's bulk per queue they already name the victim.
                let scanned = scan
                    .zip(victim)
                    .map(|(summaries, owner)| summary_victim_scan(owner, &summaries))
                    .and_then(|scan| {
                        Self::single_owner_stream(&scan, incoming_stream)
                            .and_then(|stream| scan.positions(stream))
                    })
                    .map(|[rx, tx]| Self::pick_bulk_victim(rx, tx));
                let reclaimed = match (victim, scanned) {
                    (Some(_), Some(selected)) => self.remove_bulk_victim(selected),
                    (Some(victim), None) => {
                        self.reclaim_bulk_from(victim, incoming_priority.min(199), incoming_stream)
                    }
                    (None, _) => false,
                };
                if reclaimed {
                    continue;
                }
                if incoming.is_some() {
                    return Err(TelemetryError::Io("shared priority queue saturated"));
                }
            }
            let Some(victim) = self.lower_priority_shared_queue(incoming_priority) else {
                if incoming_priority >= 200 && self.reclaim_oldest_side_chunk(None) {
                    continue;
                }
                return Err(TelemetryError::Io("shared priority queue saturated"));
            };
            if !self.pop_shared_queue_item(victim) {
                return Err(TelemetryError::PacketTooLarge(
                    "Item exceeds maximum shared queue budget",
                ));
            }
        }

        Ok(())
    }
}
