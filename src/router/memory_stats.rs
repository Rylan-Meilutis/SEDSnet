//! Queue/memory counters, memory layout export and duplicate detection.

use super::replay_window::{RemoteOrigin, ReplayVerdict};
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
                        // A sealed frame this router cannot open: its sealed
                        // section, the same for every hop encoding.
                        #[cfg(feature = "cryptography")]
                        if let Some(id) = wire_format::sealed_payload_id(bytes.as_ref()) {
                            return id;
                        }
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
        let remote = self.item_remote_origin(item);
        let mut st = self.state.lock();
        match remote {
            // An own frame with an origin was never recorded (see
            // `is_duplicate_local_pkt`).
            Some(remote) if remote.source == st.own_source => {
                if remote.origin.epoch != self.origin_epoch {
                    st.forget_rx_id(Self::get_hash(item));
                }
            }
            Some(remote) => {
                st.rx_replay.forget(remote.source, remote.origin);
                st.forget_rx_id(Self::get_hash(item));
            }
            None => st.forget_rx_id(Self::get_hash(item)),
        }
    }

    /// The source address, origin and timestamp of an application frame
    /// (`None` for frames without an origin).
    pub(super) fn item_remote_origin(&self, item: &RouterItem) -> Option<RemoteOrigin> {
        Some(match item {
            RouterItem::Packet(pkt) => RemoteOrigin {
                origin: pkt.reliable_origin()?,
                source: crate::packet::sender_address_u32(pkt.sender()),
                timestamp_ms: pkt.timestamp(),
            },
            RouterItem::Packed(bytes) => {
                let info = wire_format::peek_routing_frame_info_unchecked(bytes.as_ref()).ok()?;
                RemoteOrigin::of_frame(&info)?
            }
        })
    }

    /// Compute a de-dupe ID for a RouterItem and record it.
    /// Returns true if this item was seen recently (and should be skipped).
    pub(super) fn is_duplicate_pkt(&self, item: &RouterItem) -> TelemetryResult<bool> {
        let origin = self.item_remote_origin(item);
        #[cfg(feature = "cryptography")]
        let trust = self.rx_trust(item, false);
        #[cfg(not(feature = "cryptography"))]
        let trust = super::replay_window::RxTrust::Plain;
        Ok(self.rx_dedupe_with_origin(item, origin, trust)? != ReplayVerdict::New)
    }

    /// `is_duplicate_pkt` for a frame this router is originating. A frame
    /// with this router's origin is new by construction (its sequence was
    /// just drawn) and is not recorded: an echo of it is recognised by the
    /// origin alone. Other frames are judged by packet ID.
    pub(super) fn is_duplicate_local_pkt(&self, item: &RouterItem) -> TelemetryResult<bool> {
        let own = match item {
            RouterItem::Packet(pkt) => pkt
                .reliable_origin()
                .is_some_and(|origin| origin.epoch == self.origin_epoch),
            RouterItem::Packed(bytes) => {
                wire_format::peek_routing_frame_info_unchecked(bytes.as_ref())
                    .ok()
                    .and_then(|info| info.origin(bytes.as_ref()))
                    .is_some_and(|origin| origin.epoch == self.origin_epoch)
            }
        };
        if own {
            return Ok(false);
        }
        Ok(
            self.rx_dedupe_with_origin(item, None, super::replay_window::RxTrust::Plain)?
                != ReplayVerdict::New,
        )
    }

    /// `remote`: the item's source address, origin and timestamp
    /// (`item_remote_origin`, or the caller's already-parsed header).
    ///
    /// Whether `item` is new or a duplicate (do not deliver or forward it; a
    /// reliable one is receipted); never `Stale` or `Deferred`. An
    /// application frame with an origin is judged by its source's
    /// anti-replay window, exactly, whatever its reliability class; an echo
    /// of this router's own frame (its source and boot epoch) is a
    /// duplicate. Frames without an origin, frames whose source finds no
    /// free window (`Deferred`) and frames the window calls `Stale` are
    /// judged by the recent packet-ID caches: the window's state is moved by
    /// unauthenticated frames, so it may say a frame is a copy only when the
    /// frame's own (epoch, sequence) is marked, never drop one for being
    /// behind it.
    ///
    /// `trust` (see `RxTrust`; always `Plain` in a build without
    /// `cryptography`): an `Untrusted` frame is judged by packet ID alone and
    /// moves no window; the first frame that opens from a source starts its
    /// window again (`ReplayTable::note_sealed`); a frame that would restart
    /// its source's window is first confirmed by packet ID; an `Unverified`
    /// duplicate is confirmed by its sealed section.
    pub(super) fn rx_dedupe_with_origin(
        &self,
        item: &RouterItem,
        remote: Option<RemoteOrigin>,
        trust: super::replay_window::RxTrust,
    ) -> TelemetryResult<ReplayVerdict> {
        use super::replay_window::RxTrust;
        let verdict = |duplicate: bool| {
            if duplicate {
                ReplayVerdict::Duplicate
            } else {
                ReplayVerdict::New
            }
        };
        let reliable_ty = Self::item_data_type(item)
            .ok()
            .filter(|ty| is_reliable_type(*ty) && !is_internal_control_type(*ty));
        // Only a build with `cryptography` tells frames apart by trust.
        let trust = if cfg!(feature = "cryptography") {
            trust
        } else {
            RxTrust::Plain
        };
        if let Some(remote) = remote.filter(|_| trust != RxTrust::Untrusted) {
            let now = self.clock.now_ms();
            let mut st = self.state.lock();
            if remote.source == st.own_source {
                if remote.origin.epoch == self.origin_epoch {
                    // This router's own frame come back (a loop or a
                    // reflection): it was delivered locally when sent.
                    st.rx_replay.stats.echoes += 1;
                    return Ok(ReplayVerdict::Duplicate);
                }
            } else {
                #[cfg(feature = "cryptography")]
                if trust == RxTrust::Opened {
                    st.rx_replay.note_sealed(remote.source);
                }
                // A frame that would start its source's window again (a new
                // epoch, or a restart with the same one) may be a recorded
                // frame of an earlier run: confirmed by packet ID first.
                #[cfg(feature = "cryptography")]
                if st.rx_replay.would_restart(remote) {
                    let id = Self::get_hash(item);
                    if Self::delivered_id_locked(&st, id, now, reliable_ty.is_some()) {
                        st.rx_replay.stats.duplicates += 1;
                        return Ok(ReplayVerdict::Duplicate);
                    }
                }
                match st.rx_replay.check(remote, now) {
                    ReplayVerdict::New => {
                        // Reliable receipts look delivered IDs up here, and so
                        // does the restart check above (over the senders'
                        // re-send window too).
                        if reliable_ty.is_some() {
                            let id = Self::get_hash(item);
                            st.push_recent_rx(id)?;
                            #[cfg(feature = "cryptography")]
                            Self::remember_e2e_rx_locked(&mut st, id, now);
                        }
                        // A keyless relay remembers what it forwarded by its
                        // sealed section, to confirm a later duplicate.
                        #[cfg(feature = "cryptography")]
                        if trust == RxTrust::Unverified
                            && let RouterItem::Packed(bytes) = item
                            && let Some(id) = wire_format::sealed_payload_id(bytes.as_ref())
                        {
                            st.push_recent_rx(id)?;
                        }
                        return Ok(ReplayVerdict::New);
                    }
                    // A copy by origin, unless this router could not open it:
                    // then the copy must also have the same sealed section
                    // (a frame played ahead with the next origin does not).
                    #[cfg(feature = "cryptography")]
                    ReplayVerdict::Duplicate
                        if trust == RxTrust::Unverified
                            && matches!(item, RouterItem::Packed(bytes)
                                if wire_format::sealed_payload_id(bytes.as_ref())
                                    .is_some_and(|id| !st.recent_rx.contains_id(id))) =>
                    {
                        if let RouterItem::Packed(bytes) = item
                            && let Some(id) = wire_format::sealed_payload_id(bytes.as_ref())
                        {
                            st.push_recent_rx(id)?;
                        }
                        return Ok(ReplayVerdict::New);
                    }
                    // No window free, or stale by a window that any
                    // unauthenticated frame can move (a forged boot epoch or
                    // sequence): judged by the packet-ID caches below, so
                    // no frame is ever dropped on window state alone.
                    ReplayVerdict::Deferred | ReplayVerdict::Stale => {}
                    ReplayVerdict::Duplicate => return Ok(ReplayVerdict::Duplicate),
                }
            }
        }
        // No origin, an echo of an earlier boot of this router, or no free
        // window: by packet ID (a reliable frame also over the senders'
        // re-send window).
        let id = Self::get_hash(item);
        let Some(ty) = reliable_ty else {
            return self.is_duplicate_packet_id_windowed(id, false).map(verdict);
        };
        let key = ty.as_u32();
        let seen = |st: &RouterInner| {
            // 0 marks an empty or forgotten slot, never a match.
            id != 0
                && st
                    .ordered_rx_last
                    .iter()
                    .any(|(t, ids)| *t == key && ids.contains(&id))
        };
        if seen(&self.state.lock()) {
            return Ok(ReplayVerdict::Duplicate);
        }
        let duplicate = self.is_duplicate_packet_id_windowed(id, true)?;
        if !duplicate {
            let mut st = self.state.lock();
            let last = &mut st.ordered_rx_last;
            match last.iter_mut().find(|(t, _)| *t == key) {
                Some((_, ids)) => {
                    ids.copy_within(..crate::config::ORDERED_RX_HISTORY - 1, 1);
                    ids[0] = id;
                }
                None => {
                    // The longest-known stream is forgotten first.
                    if last.len() >= crate::config::ORDERED_RX_STREAMS {
                        last.remove(0);
                    }
                    let mut ids = [0u64; crate::config::ORDERED_RX_HISTORY];
                    ids[0] = id;
                    last.push((key, ids));
                }
            }
        }
        Ok(verdict(duplicate))
    }

    /// Whether `id` was delivered recently (the caches `is_duplicate_packet_id`
    /// reads; `windowed`: also the senders' re-send window). Changes nothing.
    #[cfg(feature = "cryptography")]
    fn delivered_id_locked(st: &RouterInner, id: u64, now: u64, windowed: bool) -> bool {
        let window = Self::e2e_rx_window_ms();
        st.recent_rx.contains_id(id)
            || st
                .reliable_return_routes
                .get(&id)
                .is_some_and(|route| route.delivery_completed)
            || (windowed
                && st
                    .e2e_rx_seen
                    .iter()
                    .any(|(seen, at)| *seen == id && now.saturating_sub(*at) <= window))
    }

    /// Remember a reliable frame's ID over the senders' re-send window.
    #[cfg(feature = "cryptography")]
    fn remember_e2e_rx_locked(st: &mut RouterInner, id: u64, now: u64) {
        if st.e2e_rx_seen.len() >= crate::config::E2E_RX_SEEN_SLOTS {
            st.e2e_rx_seen.pop_front();
        }
        st.e2e_rx_seen.push_back((id, now));
    }

    pub(super) fn is_duplicate_packet_id(&self, id: u64) -> TelemetryResult<bool> {
        self.is_duplicate_packet_id_windowed(id, false)
    }

    /// The senders' whole re-send window (every retry plus a second of
    /// margin), over which a reliable end-to-end duplicate is recognised.
    fn e2e_rx_window_ms() -> u64 {
        // The sender's retry tuning is not known here: cover this node's own
        // and at least E2E_RX_WINDOW_MIN_MS (a base station retries 12 x 400 ms).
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
