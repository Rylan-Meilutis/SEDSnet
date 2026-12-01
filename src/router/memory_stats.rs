//! Queue/memory counters, memory layout export and duplicate detection.

use super::replay_window::ReplayVerdict;
use super::*;

impl Router {
    /// Allocation-free memory counters, version 1. Values saturate at u32::MAX.
    /// Approximate retained costs exclude allocator headers and shared ownership;
    /// they are component diagnostics, not an independent heap-size estimate.
    /// Whether queued work remains. Bounded workers may yield to their peers
    /// instead of sleeping while a backlog waits. A busy ISR guard is treated
    /// as pending; callers must still enforce their own CPU-service bound.
    pub fn has_queued_work(&self) -> bool {
        if self
            .isr_rx_queue
            .as_ref()
            .is_some_and(|queue| queue.try_lock().map_or(true, |queue| !queue.is_empty()))
        {
            return true;
        }
        let state = self.state.lock();
        !state.received_queue.is_empty() || !state.transmit_queue.is_empty()
    }

    pub(super) fn queues_empty(&self) -> bool {
        if self
            .isr_rx_queue
            .as_ref()
            .is_some_and(|queue| queue.try_lock().map_or(true, |queue| !queue.is_empty()))
        {
            return false;
        }
        let state = self.state.lock();
        state.received_queue.is_empty() && state.transmit_queue.is_empty()
    }

    /// Allocation-free queue accounting for a caller-owned diagnostic buffer.
    /// Version, RX/TX counts, independently summed costs, front type/priority/
    /// wait, ACK/schema counts, minimum priority, reliable pending count/bytes,
    /// front variant and the monotonic clock words. Packed types remain unknown
    /// (0) so inspection never allocates/pins payloads, parses bytes or drains.
    pub fn queue_counters(&self) -> [u32; 16] {
        let now = self.clock.now_ms();
        let st = self.state.lock();
        let ty_of = |item: &RouterTxItem| match item {
            RouterTxItem::Broadcast(RouterItem::Packet(packet))
            | RouterTxItem::ToSide {
                data: RouterItem::Packet(packet),
                ..
            } => Some(packet.data_type()),
            RouterTxItem::Broadcast(RouterItem::Packed(_))
            | RouterTxItem::ToSide {
                data: RouterItem::Packed(_),
                ..
            }
            | RouterTxItem::ReliableReplay { .. } => None,
            RouterTxItem::EndToEndReplay { packet_id } => st
                .end_to_end_reliable_tx
                .get(packet_id)
                .and_then(|pending| match &pending.data {
                    RouterItem::Packet(packet) => Some(packet.data_type()),
                    RouterItem::Packed(_) => None,
                }),
        };
        let sum_cost = |total: usize, cost: usize| total.saturating_add(cost);
        let front = st.transmit_queue.iter().next();
        let ack_count = st
            .transmit_queue
            .iter()
            .filter(|q| {
                matches!(
                    ty_of(&q.item),
                    Some(
                        DataType::ReliableAck
                            | DataType::ReliablePartialAck
                            | DataType::ReliablePacketRequest
                    )
                )
            })
            .count();
        let schema_count = st
            .transmit_queue
            .iter()
            .filter(|q| ty_of(&q.item) == Some(DataType::DiscoverySchema))
            .count();
        [
            1,
            st.received_queue.len() as u32,
            st.transmit_queue.len() as u32,
            st.received_queue
                .iter()
                .map(ByteCost::byte_cost)
                .fold(0, sum_cost) as u32,
            st.transmit_queue
                .iter()
                .map(ByteCost::byte_cost)
                .fold(0, sum_cost) as u32,
            front
                .and_then(|q| ty_of(&q.item))
                .map_or(0, DataType::as_u32),
            front.map_or(0, |q| q.priority.into()),
            front.map_or(0, |q| {
                if q.delivery_state == QueuedDelivery::ClaimedAnchoredLocalOrderedSide {
                    0 // This tagged field is an anchor, not a retry deadline.
                } else {
                    q.retry_after_ms.saturating_sub(now).min(u32::MAX.into()) as u32
                }
            }),
            ack_count as u32,
            schema_count as u32,
            st.transmit_queue
                .iter()
                .map(|q| u32::from(q.priority))
                .min()
                .unwrap_or(0),
            st.end_to_end_reliable_tx.len() as u32,
            st.end_to_end_reliable_tx
                .values()
                .map(|entry| match &entry.data {
                    RouterItem::Packet(packet) => packet.byte_cost(),
                    RouterItem::Packed(bytes) => size_of::<crate::SharedBytes>() + bytes.len(),
                })
                .fold(0, sum_cost) as u32,
            front.map_or(0, |q| match q.item {
                RouterTxItem::Broadcast(_) => 1,
                RouterTxItem::ToSide { .. } => 2,
                RouterTxItem::ReliableReplay { .. } => 3,
                RouterTxItem::EndToEndReplay { .. } => 4,
            }),
            now as u32,
            (now >> 32) as u32,
        ]
    }

    pub fn memory_counters(&self) -> [u32; 16] {
        let st = self.state.lock();
        let discovery = st.discovery_bytes_used();
        let templates = st
            .side_transport
            .values()
            .map(|side| side.tx_templates.len() + side.rx_templates_by_id.len())
            .sum::<usize>();
        let template_bytes = st
            .side_transport
            .values()
            .flat_map(|side| {
                side.tx_templates
                    .values()
                    .chain(side.rx_templates_by_id.values())
            })
            .map(|t| size_of::<SideHeaderTemplate>() + t.header().len())
            .sum::<usize>();
        let chunks = st
            .side_transport
            .values()
            .flat_map(|side| side.rx_chunks.values())
            .flat_map(|assembly| assembly.received.iter().flatten())
            .map(|bytes| bytes.len())
            .sum::<usize>();
        let type_stats = st
            .side_runtime_stats
            .values()
            .map(|side| side.data_types.len())
            .sum::<usize>();
        let managed = st.local_cache_bytes();
        let pending = st
            .end_to_end_reliable_tx
            .values()
            .map(|entry| match &entry.data {
                RouterItem::Packet(packet) => packet.byte_cost(),
                RouterItem::Packed(bytes) => size_of::<crate::SharedBytes>() + bytes.len(),
            })
            .sum::<usize>();
        [
            1,
            st.memory.max_queue_budget,
            st.shared_queue_bytes_used(),
            st.received_queue.bytes_used(),
            st.transmit_queue.bytes_used(),
            st.received_queue.capacity() * size_of::<RouterRxItem>()
                + st.transmit_queue.capacity() * size_of::<TxQueued>()
                + st.recent_rx.capacity() * size_of::<u64>(),
            st.reliable_rx_buffered_bytes(),
            discovery,
            crate::config::schema_bytes_used(),
            managed,
            pending,
            templates,
            template_bytes,
            chunks,
            type_stats,
            st.side_runtime_stats
                .values()
                .flat_map(|side| side.data_types.values())
                .map(|stats| size_of::<TypeRuntimeStatsInner>() + stats.heap_bytes())
                .sum::<usize>(),
        ]
        .map(|value| u32::try_from(value).unwrap_or(u32::MAX))
    }

    /// Export current router memory usage/layout as JSON for profiling.
    pub fn export_memory_layout_json(&self) -> String {
        let isr_rx = self
            .isr_rx_queue
            .as_ref()
            .and_then(|queue| queue.snapshot())
            .unwrap_or((0, 0));
        let st = self.state.lock();
        let discovery_bytes = st.discovery_bytes_used();
        let schema_bytes = crate::config::schema_bytes_used();
        let network_variable_cache_bytes = st.local_cache_bytes();
        let (replay_len, replay_bytes) = if self.cfg.role.local_services() {
            (0, 0)
        } else {
            st.replay_counters()
        };
        let mut out = String::new();
        let memory = st.memory;
        let _ = fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "{{\"kind\":\"{}\",\
                 \"shared_queue_bytes_used\":{},\"shared_queue_bytes_allocated\":{},\
                 \"rx_queue_bytes_used\":{},\"rx_queue_bytes_allocated\":{},\"rx_queue_len\":{},\
                 \"isr_rx_queue_bytes_used\":{},\"isr_rx_queue_bytes_allocated\":{},\"isr_rx_queue_len\":{},\
                 \"tx_queue_bytes_used\":{},\"tx_queue_bytes_allocated\":{},\"tx_queue_len\":{},\
                 \"replay_queue_bytes_used\":{},\"replay_queue_bytes_allocated\":{},\"replay_queue_len\":{},\
                 \"recent_rx_bytes_used\":{},\"recent_rx_bytes_allocated\":{},\"recent_rx_len\":{},\
                 \"reliable_rx_buffer_bytes_used\":{},\"reliable_rx_buffer_bytes_allocated\":{},\"reliable_rx_buffer_len\":{},\
                 \"discovery_bytes_used\":{},\"discovery_bytes_allocated\":{},\
                 \"schema_bytes_used\":{},\"schema_bytes_allocated\":{},\
                 \"network_variable_cache_bytes_used\":{},\"network_variable_cache_bytes_allocated\":{},\"network_variable_cache_len\":{}}}",
                if self.cfg.role.local_services() {
                    "router"
                } else {
                    "relay"
                },
                st.shared_queue_bytes_used(),
                memory.max_queue_budget,
                st.received_queue.bytes_used(),
                st.received_queue.max_bytes(),
                st.received_queue.len(),
                isr_rx.1,
                memory.max_queue_budget,
                isr_rx.0,
                st.transmit_queue.bytes_used().saturating_sub(replay_bytes),
                st.transmit_queue.max_bytes(),
                st.transmit_queue.len().saturating_sub(replay_len),
                replay_bytes,
                memory.max_queue_budget,
                replay_len,
                st.recent_rx.bytes_used(),
                st.recent_rx.max_bytes(),
                st.recent_rx.len(),
                st.reliable_rx_buffered_bytes(),
                memory.max_queue_budget,
                st.reliable_rx_buffer_len(),
                discovery_bytes,
                memory.max_queue_budget,
                schema_bytes,
                memory.max_queue_budget,
                network_variable_cache_bytes,
                memory.max_queue_budget,
                st.local_cache_len(),
            ),
        );
        out
    }

    #[cfg(test)]
    pub(crate) fn debug_end_to_end_pending_destination_count(
        &self,
        packet_id: u64,
    ) -> Option<usize> {
        let st = self.state.lock();
        st.end_to_end_reliable_tx
            .get(&packet_id)
            .map(|sent| sent.pending_destinations.len())
    }

    #[cfg(test)]
    pub(crate) fn debug_end_to_end_tracked_count(&self) -> usize {
        let st = self.state.lock();
        st.end_to_end_reliable_tx.len()
    }

    #[cfg(test)]
    pub(crate) fn debug_reliable_return_route_count(&self) -> usize {
        let st = self.state.lock();
        st.reliable_return_routes.len()
    }

    #[cfg(test)]
    pub(crate) fn debug_side_storage(&self) -> (usize, usize) {
        let st = self.state.lock();
        (st.sides.len(), st.sides.capacity())
    }

    #[cfg(test)]
    pub(crate) fn debug_queue_lengths(&self) -> (usize, usize, usize) {
        let st = self.state.lock();
        (
            st.received_queue.len(),
            st.transmit_queue.len(),
            st.recent_rx.len(),
        )
    }

    #[cfg(test)]
    pub(crate) fn debug_shared_queue_bytes_used(&self) -> usize {
        let st = self.state.lock();
        st.shared_queue_bytes_used()
    }

    #[cfg(test)]
    pub(crate) fn debug_recent_rx_capacity(&self) -> (usize, usize) {
        let st = self.state.lock();
        (st.recent_rx.capacity(), st.recent_rx.max_bytes())
    }

    /// Compute a de-dupe hash for a RouterItem.
    /// Uses packet ID for Packet items, and attempts to extract packet ID from
    /// packed bytes. If extraction fails, hashes raw bytes as a fallback.
    pub(super) fn get_hash(item: &RouterItem) -> u64 {
        match item {
            RouterItem::Packet(pkt) => pkt.packet_id(),
            RouterItem::Packed(bytes) => {
                match wire_format::packet_id_from_wire_unchecked(bytes.as_ref()) {
                    Ok(id) => id,
                    Err(_e) => {
                        // Fallback: if bytes are malformed,
                        // hash raw bytes so we can still dedupe identical network duplicates.
                        let h: u64 = 0x9E37_79B9_7F4A_7C15;
                        hash_bytes_u64(h, bytes.as_ref())
                    }
                }
            }
        }
    }

    /// Remove a hash from the ring buffer of recent RX IDs.
    pub(super) fn remove_pkt_id(&self, item: &RouterItem) {
        let hash = Self::get_hash(item);
        let origin = self.item_remote_origin(item);
        let mut st = self.state.lock();
        st.forget_rx_id(hash);
        if let Some((source, origin)) = origin
            && source != st.own_source
        {
            st.rx_replay.forget(source, origin);
        }
    }

    /// The source address and origin of a reliable application frame (`None`
    /// for frames without an origin).
    pub(super) fn item_remote_origin(
        &self,
        item: &RouterItem,
    ) -> Option<(u32, wire_format::ReliableOrigin)> {
        Some(match item {
            RouterItem::Packet(pkt) => {
                let origin = pkt.reliable_origin()?;
                // This router's own packets (no hash of the name needed).
                if pkt.sender() == self.sender_arc().as_ref() {
                    return None;
                }
                (crate::packet::sender_address_u32(pkt.sender()), origin)
            }
            RouterItem::Packed(bytes) => {
                // Only a frame with a reliable header can carry an origin.
                if bytes.first().is_none_or(|flags| flags & 0x06 == 0) {
                    return None;
                }
                let info = wire_format::peek_routing_frame_info_unchecked(bytes.as_ref()).ok()?;
                (info.envelope.source_address, info.origin(bytes.as_ref())?)
            }
        })
    }

    /// Compute a de-dupe ID for a RouterItem and record it.
    /// Returns true if this item was seen recently (and should be skipped).
    pub(super) fn is_duplicate_pkt(&self, item: &RouterItem) -> TelemetryResult<bool> {
        let origin = self.item_remote_origin(item);
        Ok(self.rx_dedupe_with_origin(item, origin)? != ReplayVerdict::New)
    }

    /// `is_duplicate_pkt` for a frame this router is originating (its own:
    /// judged by packet ID, so its origin is not looked up).
    pub(super) fn is_duplicate_local_pkt(&self, item: &RouterItem) -> TelemetryResult<bool> {
        Ok(self.rx_dedupe_with_origin(item, None)? != ReplayVerdict::New)
    }

    /// `remote`: the item's source address and origin (`item_remote_origin`,
    /// or the caller's already-parsed header).
    ///
    /// Whether `item` is new, a duplicate (receipt it, do not deliver it), or
    /// to be dropped without a receipt (`Stale`, `Deferred`; see
    /// `ReplayVerdict`). A reliable application frame with an origin is
    /// judged by its source's anti-replay window; other frames by the recent
    /// packet-ID caches.
    pub(super) fn rx_dedupe_with_origin(
        &self,
        item: &RouterItem,
        remote: Option<(u32, wire_format::ReliableOrigin)>,
    ) -> TelemetryResult<ReplayVerdict> {
        let verdict = |duplicate: bool| {
            if duplicate {
                ReplayVerdict::Duplicate
            } else {
                ReplayVerdict::New
            }
        };
        let ty = Self::item_data_type(item)
            .ok()
            .filter(|ty| is_reliable_type(*ty) && !is_internal_control_type(*ty));
        let id = Self::get_hash(item);
        let Some(ty) = ty else {
            return self.is_duplicate_packet_id_windowed(id, false).map(verdict);
        };
        // A frame with an origin from another router: its source's window is
        // exact, so the packet-ID scans below are not needed. The ID is still
        // recorded for the receipt paths that look it up.
        if let Some((source, origin)) = remote {
            let now = self.clock.now_ms();
            let mut st = self.state.lock();
            if source != st.own_source {
                let verdict = st.rx_replay.check(source, origin, now);
                if verdict == ReplayVerdict::New {
                    st.push_recent_rx(id)?;
                }
                return Ok(verdict);
            }
        }
        // No origin, or this router's own frame (an echo): by packet ID.
        let key = ty.as_u32();
        {
            let st = self.state.lock();
            // 0 marks an empty or forgotten slot, never a match.
            if id != 0
                && st
                    .ordered_rx_last
                    .iter()
                    .any(|(t, ids)| *t == key && ids.contains(&id))
            {
                return Ok(ReplayVerdict::Duplicate);
            }
        }
        let duplicate = self.is_duplicate_packet_id_windowed(id, true)?;
        if !duplicate {
            let mut st = self.state.lock();
            if let Some(pos) = st.ordered_rx_last.iter().position(|(t, _)| *t == key) {
                let (t, mut ids) = st.ordered_rx_last.remove(pos).expect("found");
                ids.rotate_right(1);
                ids[0] = id;
                st.ordered_rx_last.push_back((t, ids));
            } else {
                // Least recently delivered stream forgotten first: its late
                // copies then fall back to the window (never a new packet
                // dropped: an id only ever matches the same packet).
                if st.ordered_rx_last.len() >= crate::config::ORDERED_RX_STREAMS {
                    st.ordered_rx_last.pop_front();
                }
                let mut ids = [0u64; crate::config::ORDERED_RX_HISTORY];
                ids[0] = id;
                st.ordered_rx_last.push_back((key, ids));
            }
        }
        Ok(verdict(duplicate))
    }

    pub(super) fn is_duplicate_packet_id(&self, id: u64) -> TelemetryResult<bool> {
        self.is_duplicate_packet_id_windowed(id, false)
    }

    /// The senders' whole re-send window (every retry plus a second of
    /// margin), over which a reliable end-to-end duplicate is recognised.
    fn e2e_rx_window_ms() -> u64 {
        // The sender's retry tuning is not known here: cover this node's own
        // and at least E2E_RX_WINDOW_MIN_MS (the GS retries 12 x 400 ms).
        runtime_reliable_retransmit_ms()
            .saturating_mul(u64::from(runtime_reliable_max_retries()).saturating_add(1))
            .saturating_add(1_000)
            .max(crate::config::E2E_RX_WINDOW_MIN_MS)
    }

    /// `windowed`: a reliable end-to-end packet, also remembered for the
    /// senders' re-send window in `E2E_RX_SEEN_SLOTS` entries. When those are
    /// all younger than the window the oldest is forgotten first: its late
    /// copy would then be delivered again (as before this window), never a
    /// new packet dropped.
    fn is_duplicate_packet_id_windowed(&self, id: u64, windowed: bool) -> TelemetryResult<bool> {
        let now = self.clock.now_ms();
        let window = Self::e2e_rx_window_ms();
        let mut st = self.state.lock();
        if windowed {
            while st
                .e2e_rx_seen
                .front()
                .is_some_and(|(_, at)| now.saturating_sub(*at) > window)
            {
                st.e2e_rx_seen.pop_front();
            }
        }
        if st.recent_rx.contains_id(id)
            || st
                .reliable_return_routes
                .get(&id)
                .is_some_and(|route| route.delivery_completed)
            || (windowed && st.e2e_rx_seen.iter().any(|(seen, _)| *seen == id))
        {
            Ok(true)
        } else {
            st.push_recent_rx(id)?;
            if windowed {
                if st.e2e_rx_seen.len() >= crate::config::E2E_RX_SEEN_SLOTS {
                    st.e2e_rx_seen.pop_front();
                }
                st.e2e_rx_seen.push_back((id, now));
            }
            Ok(false)
        }
    }
}
