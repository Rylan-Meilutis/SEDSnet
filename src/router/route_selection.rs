//! Route permission, control-RX draining and adaptive route selection.

use super::*;

impl Router {
    #[inline]
    pub(super) fn route_allowed_locked(
        &self,
        st: &RouterInner,
        src: Option<RouterSideId>,
        ty: Option<DataType>,
        dst: RouterSideId,
    ) -> bool {
        let Some(dst_side) = st.sides.get(dst).and_then(|side| side.as_ref()) else {
            return false;
        };
        if !dst_side.opts.egress_enabled {
            return false;
        }
        if let Some(src_id) = src {
            let Some(src_side) = st.sides.get(src_id).and_then(|side| side.as_ref()) else {
                return false;
            };
            if !src_side.opts.ingress_enabled {
                return false;
            }
        }
        let base_allowed = st
            .route_overrides
            .get(&(src, dst))
            .copied()
            .unwrap_or_else(|| self.default_route_enabled(src, dst));
        if !base_allowed {
            return false;
        }

        let Some(ty) = ty else {
            return true;
        };
        if st
            .typed_route_overrides
            .keys()
            .any(|(typed_src, typed_ty, _)| *typed_src == src && *typed_ty == ty.as_u32())
        {
            return st
                .typed_route_overrides
                .get(&(src, ty.as_u32(), dst))
                .copied()
                .unwrap_or(false);
        }
        true
    }

    pub(super) fn has_typed_route_overrides_locked(
        st: &RouterInner,
        src: Option<RouterSideId>,
        ty: DataType,
    ) -> bool {
        st.typed_route_overrides
            .keys()
            .any(|(typed_src, typed_ty, _)| *typed_src == src && *typed_ty == ty.as_u32())
    }

    pub(super) fn endpoint_overlap_count<I>(reachable: I, eps: &[DataEndpoint]) -> usize
    where
        I: IntoIterator<Item = DataEndpoint>,
    {
        let mut overlap = 0usize;
        for ep in reachable {
            if eps.contains(&ep) {
                overlap = overlap.saturating_add(1);
            }
        }
        overlap
    }

    #[inline]
    pub(super) fn preferred_scoring_endpoints<'a>(
        &self,
        eps: &'a [DataEndpoint],
        prefer_nonlocal: bool,
    ) -> ScoringEndpoints<'a> {
        if !prefer_nonlocal || eps.iter().all(|&ep| !self.cfg.is_local_endpoint(ep)) {
            return ScoringEndpoints::Borrowed(eps);
        }
        let nonlocal = crate::endpoint_list::EndpointList::collected(
            eps.iter()
                .copied()
                .filter(|&ep| !self.cfg.is_local_endpoint(ep)),
        );
        if nonlocal.is_empty() {
            ScoringEndpoints::Borrowed(eps)
        } else {
            ScoringEndpoints::Filtered(nonlocal)
        }
    }

    #[cfg(test)]
    pub(super) fn pop_next_queued_control_rx_item(&self) -> TelemetryResult<Option<RouterRxItem>> {
        self.pop_next_queued_control_rx_item_or_timeouts(None, None, &mut false)
    }

    /// Take the next queued control item (receipts; discovery with local
    /// services). With `timeouts_at`, when there is none, also serve the
    /// pass's reliable timeouts under the same lock if nothing is pending
    /// (see `process_queue_pass_timeouts`), setting `timeouts_done`.
    /// `expire_at`: first expire abandoned chunk transfers at that time,
    /// under the same lock (`expire_side_chunks`).
    fn pop_next_queued_control_rx_item_or_timeouts(
        &self,
        expire_at: Option<u64>,
        timeouts_at: Option<u64>,
        timeouts_done: &mut bool,
    ) -> TelemetryResult<Option<RouterRxItem>> {
        if let Some(queue) = self.isr_rx_queue.as_ref() {
            let mut isr_rx = queue.try_lock()?;
            let idx = isr_rx
                .iter()
                .position(|item| self.queued_rx_item_is_control(item));
            if let Some(idx) = idx {
                let item = isr_rx.remove_pos(idx);
                drop(isr_rx);
                if let Some(now) = expire_at {
                    Self::expire_side_chunks_locked(&mut self.state.lock(), now);
                }
                return Ok(item);
            }
        }

        let mut st = self.state.lock();
        if let Some(now) = expire_at {
            Self::expire_side_chunks_locked(&mut st, now);
        }
        // The queue is in descending priority order and control items are in
        // the network-control band or above: a lower head means none exists.
        let control_band = crate::transport_priority(DataType::ManagedVariableValue)
            .min(crate::transport_priority(DataType::ReliableAck));
        let idx = if st
            .received_queue
            .iter()
            .next()
            .is_none_or(|head| head.priority < control_band)
        {
            debug_assert!(
                !st.received_queue
                    .iter()
                    .any(|item| self.queued_rx_item_is_control(item))
            );
            None
        } else {
            st.received_queue
                .iter()
                .position(|item| self.queued_rx_item_is_control(item))
        };
        if let Some(idx) = idx {
            return Ok(st.received_queue.remove_pos(idx));
        }
        if let Some(now) = timeouts_at {
            *timeouts_done = self.idle_pass_timeouts_locked(&mut st, now)?;
        }
        Ok(None)
    }

    /// The pass's reliable timeout service when nothing is pending: only
    /// discovery route pruning remains. `false`: something is pending; run
    /// `process_queue_pass_timeouts`. Hosted builds also collect leased-write
    /// progress first, so they always take the full service.
    fn idle_pass_timeouts_locked(&self, st: &mut RouterInner, now: u64) -> TelemetryResult<bool> {
        if cfg!(feature = "std")
            || !st.reliable_tx.is_empty()
            || !st.end_to_end_reliable_tx.is_empty()
        {
            return Ok(false);
        }
        if Self::prune_discovery_routes_locked(st, now) {
            Self::note_discovery_topology_change_locked(st, now);
            crate::memory_admission::allow_drain(
                self.reconcile_end_to_end_reliable_destinations_locked(st),
            )?;
        }
        let _ = now;
        Ok(true)
    }

    fn queued_rx_item_is_control(&self, item: &RouterRxItem) -> bool {
        // The forwarding facade historically predrains only receipts. Other
        // ingress remains ordinary RX work, whose admission refusal must reach
        // the caller rather than be treated as background maintenance.
        if !self.cfg.role.local_services()
            && item.priority < crate::transport_priority(DataType::ReliableAck)
        {
            return false;
        }
        // Admission computes and retains the reserved service band once.
        // Bulk queues can contain hundreds of entries: do not reparse every
        // packed header just to rediscover that none is a control packet.
        if item.priority < crate::transport_priority(DataType::ManagedVariableValue) {
            return false;
        }
        // Registered managed values keep their application type on the wire,
        // but their queued service class must match their transmission class.
        if item.priority == crate::transport_priority(DataType::ManagedVariableValue) {
            return true;
        }
        let ty = match &item.data {
            RouterItem::Packet(pkt) => Some(pkt.data_type()),
            RouterItem::Packed(bytes) => {
                if bytes.len() <= 128
                    && wire_format::peek_routing_frame_info_unchecked(bytes)
                        .is_ok_and(|frame| frame.ack_only())
                {
                    return true;
                }
                wire_format::scheduling_type(bytes.as_ref())
            }
        };
        match ty {
            Some(
                DataType::ReliableAck
                | DataType::ReliablePartialAck
                | DataType::ReliablePacketRequest,
            ) => true,
            Some(ty) => self.cfg.role.local_services() && discovery::is_discovery_type(ty),
            _ => false,
        }
    }

    pub(super) fn drain_queued_control_rx_before_tx(
        &self,
        start: u64,
        timeout_ms: u32,
    ) -> TelemetryResult<bool> {
        self.drain_queued_control_rx_or_timeouts(start, timeout_ms, None, None, &mut false)
    }

    /// `drain_queued_control_rx_before_tx`; with `timeouts_at`, a pass that
    /// finds no control item at all serves its idle reliable timeouts under
    /// the same lock (`timeouts_done`).
    pub(super) fn drain_queued_control_rx_or_timeouts(
        &self,
        start: u64,
        timeout_ms: u32,
        mut expire_at: Option<u64>,
        timeouts_at: Option<u64>,
        timeouts_done: &mut bool,
    ) -> TelemetryResult<bool> {
        let mut did_any = false;
        while let Some(item) = self.pop_next_queued_control_rx_item_or_timeouts(
            expire_at.take(),
            timeouts_at.filter(|_| !did_any),
            timeouts_done,
        )? {
            self.process_rx_queue_item(item)?;
            did_any = true;
            // Receipts precede retry exhaustion; discovery precedes routing.
            // A control burst still shares the caller's bounded deadline.
            if timeout_ms != 0 && self.clock.now_ms().wrapping_sub(start) >= u64::from(timeout_ms) {
                break;
            }
        }
        Ok(did_any)
    }

    pub(super) fn eligible_side_ids_locked(
        &self,
        st: &RouterInner,
        src: Option<RouterSideId>,
        ty: Option<DataType>,
        restrict_link_local: bool,
    ) -> Vec<RouterSideId> {
        st.sides
            .iter()
            .enumerate()
            .filter_map(|(side_id, side)| {
                let side = side.as_ref()?;
                if restrict_link_local && !side.opts.link_local_enabled {
                    return None;
                }
                if self.route_allowed_locked(st, src, ty, side_id) {
                    Some(side_id)
                } else {
                    None
                }
            })
            .collect()
    }

    pub(super) fn apply_route_selection_locked(
        &self,
        st: &mut RouterInner,
        src: Option<RouterSideId>,
        mut sides: Vec<RouterSideId>,
        origin: RouteSelectionOrigin,
    ) -> Vec<RouterSideId> {
        if sides.len() <= 1 {
            return sides;
        }

        let selection_mode = st.source_route_modes.get(&src).copied();
        if selection_mode.is_none() && origin == RouteSelectionOrigin::Discovered {
            return self.apply_adaptive_discovery_selection_locked(st, src, sides);
        }

        match selection_mode.unwrap_or(RouteSelectionMode::Fanout) {
            RouteSelectionMode::Fanout => sides,
            RouteSelectionMode::Weighted => {
                crate::small_sort::sort(&mut sides);
                let total_weight = sides.iter().fold(0_u64, |acc, side| {
                    acc + u64::from(st.route_weights.get(&(src, *side)).copied().unwrap_or(1))
                });
                if total_weight == 0 {
                    return Vec::new();
                }
                let cursor = st.route_selection_cursors.entry(src).or_insert(0);
                let pick = *cursor % total_weight;
                *cursor = cursor.wrapping_add(1);
                let mut remaining = pick;
                for side in sides {
                    let weight =
                        u64::from(st.route_weights.get(&(src, side)).copied().unwrap_or(1));
                    if remaining < weight {
                        return vec![side];
                    }
                    remaining -= weight;
                }
                Vec::new()
            }
            RouteSelectionMode::Failover => {
                // Only the minimum survives. Preserve the exact priority/ID
                // key and the existing Vec allocation without sorting losers.
                let best = sides
                    .iter()
                    .copied()
                    .min_by_key(|side| {
                        (
                            st.route_priorities.get(&(src, *side)).copied().unwrap_or(0),
                            *side,
                        )
                    })
                    .expect("multiple candidate sides");
                sides[0] = best;
                sides.truncate(1);
                sides
            }
        }
    }

    fn apply_adaptive_discovery_selection_locked(
        &self,
        st: &mut RouterInner,
        src: Option<RouterSideId>,
        mut sides: Vec<RouterSideId>,
    ) -> Vec<RouterSideId> {
        crate::small_sort::sort(&mut sides);
        let mut unmeasured: Vec<_> = sides
            .iter()
            .copied()
            .filter(|side| !st.adaptive_route_stats.contains_key(side))
            .collect();
        if !unmeasured.is_empty() {
            let cursor = st.route_selection_cursors.entry(src).or_insert(0);
            let pick = (*cursor as usize) % unmeasured.len();
            *cursor = cursor.wrapping_add(1);
            return vec![unmeasured.swap_remove(pick)];
        }

        let now_ms = self.clock.now_ms();
        let total_weight = sides.iter().fold(0_u64, |acc, side| {
            acc + st
                .adaptive_route_stats
                .get(side)
                .map(|stats| stats.weight(now_ms))
                .unwrap_or(1)
        });
        if total_weight == 0 {
            sides.truncate(1);
            return sides;
        }

        let cursor = st.route_selection_cursors.entry(src).or_insert(0);
        let pick = *cursor % total_weight;
        *cursor = cursor.wrapping_add(1);
        let mut remaining = pick;
        for side in sides {
            let weight = st
                .adaptive_route_stats
                .get(&side)
                .map(|stats| stats.weight(now_ms))
                .unwrap_or(1);
            if remaining < weight {
                return vec![side];
            }
            remaining -= weight;
        }
        Vec::new()
    }

    fn record_side_tx_sample(
        &self,
        side: RouterSideId,
        bytes: usize,
        started_ms: u64,
        ended_ms: u64,
    ) {
        let mut st = self.state.lock();
        Self::record_side_tx_sample_locked(&mut st, side, bytes, started_ms, ended_ms);
    }

    pub(super) fn record_side_tx_sample_locked(
        st: &mut RouterInner,
        side: RouterSideId,
        bytes: usize,
        started_ms: u64,
        ended_ms: u64,
    ) {
        let sample_ms = ended_ms.saturating_sub(started_ms).max(1);
        let sample_bps = ((bytes as u128).saturating_mul(1000) / u128::from(sample_ms))
            .min(u128::from(u64::MAX)) as u64;
        st.adaptive_route_stats
            .entry(side)
            .or_default()
            .observe(bytes, sample_bps, ended_ms);
    }

    /// Seed adaptive route selection with a transport-measured link probe.
    ///
    /// Call this after a side-specific bring-up probe, or whenever the transport already knows the
    /// duration for a frame. The router does not emit synthetic probe frames by itself.
    pub fn note_side_link_probe_sample(
        &self,
        side: RouterSideId,
        bytes: usize,
        duration_ms: u64,
    ) -> TelemetryResult<()> {
        {
            let st = self.state.lock();
            let _ = Self::side_ref(&st, side).map_err(|_| TelemetryError::BadArg)?;
        }
        let ended_ms = self.clock.now_ms();
        self.record_side_tx_sample(side, bytes, ended_ms.saturating_sub(duration_ms), ended_ms);
        Ok(())
    }

    pub(super) fn router_item_wire_len(data: &RouterItem) -> TelemetryResult<usize> {
        match data {
            RouterItem::Packet(pkt) => Ok(wire_format::packet_wire_size(pkt)),
            RouterItem::Packed(bytes) => Ok(bytes.len()),
        }
    }

    /// Extract the logical packet ID targeted by an end-to-end reliable ACK item.
    ///
    /// Router TX and replay queues can carry either decoded `Packet` values or
    /// packed frames. This helper normalizes both forms so ACK-routing code
    /// can reason about them uniformly.
    ///
    /// Only router-generated end-to-end `ReliableAck` packets qualify here.
    /// Ordinary application traffic and hop-level reliable control frames return
    /// `Ok(None)`.
    #[inline]
    pub(super) fn reliable_control_target_packet_id(
        data: &RouterItem,
    ) -> TelemetryResult<Option<u64>> {
        match data {
            RouterItem::Packet(pkt) => {
                if !Self::is_end_to_end_ack_packet(pkt) {
                    return Ok(None);
                }
                Self::decode_end_to_end_reliable_ack(pkt.payload()).map(Some)
            }
            RouterItem::Packed(bytes) => {
                if wire_format::peek_routing_frame_info_unchecked(bytes.as_ref())
                    .ok()
                    .is_some_and(|frame| {
                        frame.envelope.ty != DataType::ReliableAck || frame.ack_only()
                    })
                {
                    return Ok(None);
                }
                let pkt = wire_format::unpack_packet(bytes.as_ref())?;
                if !Self::is_end_to_end_ack_packet(&pkt) {
                    return Ok(None);
                }
                Self::decode_end_to_end_reliable_ack(pkt.payload()).map(Some)
            }
        }
    }
}

/// A packet's endpoints for route scoring: all of them, or the non-local
/// ones kept in place (inline up to four, so the usual case allocates
/// nothing).
pub(super) enum ScoringEndpoints<'a> {
    Borrowed(&'a [DataEndpoint]),
    Filtered(crate::endpoint_list::EndpointList),
}

impl core::ops::Deref for ScoringEndpoints<'_> {
    type Target = [DataEndpoint];

    fn deref(&self) -> &[DataEndpoint] {
        match self {
            Self::Borrowed(eps) => eps,
            Self::Filtered(eps) => eps,
        }
    }
}
