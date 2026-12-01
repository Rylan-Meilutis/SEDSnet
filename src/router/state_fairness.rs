//! `RouterInner` codec queue owners, replay markers and fair bulk-victim selection.

use super::*;

impl RouterInner {
    pub(super) fn is_managed_variable(&self, ty: u32) -> bool {
        self.local_services
            .as_ref()
            .is_some_and(|local| local.managed_variable_types.contains(&ty))
    }

    pub(super) fn local_cache_bytes(&self) -> usize {
        self.local_services
            .iter()
            .flat_map(|local| local.managed_variable_latest.values())
            .map(|entry| entry.packet.byte_cost())
            .sum()
    }

    pub(super) fn replay_counters(&self) -> (usize, usize) {
        self.transmit_queue
            .iter()
            .filter(|q| q.item.replay_marker_key().is_some())
            .fold((0usize, 0usize), |(n, bytes), q| {
                (n + 1, bytes.saturating_add(q.byte_cost()))
            })
    }

    pub(super) fn local_cache_len(&self) -> usize {
        self.local_services
            .as_ref()
            .map_or(0, |local| local.managed_variable_latest.len())
    }

    pub(super) fn reclaim_codec_metadata(&mut self) -> bool {
        self.side_transport.values_mut().any(|transport| {
            transport
                .payload_codec
                .evict_for_budget(DISCOVERY_ROUTE_TTL_MS)
        })
    }

    /// Prepare required plaintext before publishing its queue owner. The state
    /// lock prevents another producer taking the checked expanded byte credit.
    /// A refused optional preparation leaves the original accepted work owned;
    /// dispatch will backpressure it until the required decoder scratch fits.
    pub(super) fn prepare_codec_queue_owner(&mut self, side: Option<usize>, data: &mut RouterItem) {
        let RouterItem::Packed(bytes) = data else {
            return;
        };
        if !bytes.first().is_some_and(|flags| flags & 0x11 == 1) {
            return;
        }
        let capable = {
            {
                side.and_then(|side| self.side_transport.get(&side))
                    .is_some_and(|transport| {
                        transport.payload_codec.retention_can_stay_compressed()
                    })
            }
        };
        if capable {
            return;
        }
        let Ok(required) = wire_format::decoded_frame_upper_bound(bytes.as_ref()) else {
            return;
        };
        if self
            .shared_queue_bytes_used()
            .checked_add(required)
            .and_then(|used| {
                used.checked_add(
                    size_of::<crate::SharedBytes>()
                        + size_of::<bool>()
                        + size_of::<u8>()
                        + size_of::<u64>(),
                )
            })
            .is_none_or(|used| used > self.memory.max_queue_budget)
        {
            return;
        }
        if let Ok(Some(raw)) = wire_format::payload_encoding_for_retention(
            bytes.as_ref(),
            self.memory.max_queue_budget,
        ) {
            *bytes = crate::shared_bytes::convert(raw);
        }
    }

    pub(super) fn schema_response_owner(item: &RouterTxItem) -> Option<(RouterSideId, u64)> {
        match item {
            RouterTxItem::ToSide { dst, data, .. }
                if Router::item_data_type(data).ok() == Some(DataType::DiscoverySchema) =>
            {
                Some((*dst, Router::get_hash(data)))
            }
            _ => None,
        }
    }

    pub(super) fn schema_response_owner_lost(
        responses: &mut RouterMap<RouterSideId, DiscoverySideThrottleState>,
        owner: Option<(RouterSideId, u64)>,
    ) {
        if let Some((side, id)) = owner
            && let Some(response) = responses.get_mut(&side)
            && response.schema_response_active()
            && response.schema_response_phase == SchemaResponsePhase::Owned
            && response.schema_response_packet_id == id
        {
            // The route prefix was accepted for this generation. Quota loss
            // may restart its self-describing catalog without replaying that
            // prefix and preempting another side's queued catalog forever.
            response.schema_response_packet_id = 0;
            response.set_schema_response_started(false);
            response.schema_response_phase = SchemaResponsePhase::CatalogWaiting;
        }
    }

    pub(super) fn retain_transmit<F>(&mut self, keep: F)
    where
        F: FnMut(&TxQueued) -> bool,
    {
        let hop = &mut self.reliable_tx;
        let end = &mut self.end_to_end_reliable_tx;
        let responses = &mut self.discovery_side_throttle;
        self.transmit_queue.retain_observed(keep, |evicted| {
            Self::schema_response_owner_lost(responses, Self::schema_response_owner(&evicted.item));
            if let Some(key) = evicted.item.replay_marker_key() {
                Self::set_replay_queued(hop, end, key, false);
            }
        });
    }

    #[inline(never)]
    pub(super) fn claim_index(&self, token: u32) -> Option<usize> {
        self.transmit_queue.iter().position(|item| {
            matches!(
                item.delivery_state,
                QueuedDelivery::ClaimedOrdered | QueuedDelivery::ClaimedUnordered
                    | QueuedDelivery::ClaimedLocalOrderedSide
                    | QueuedDelivery::ClaimedAnchoredLocalOrderedSide
            ) && if item.disposable & TX_E2E_CHILD != 0 {
                matches!(&item.item, RouterTxItem::ToSide { src: Some(value), .. } if *value == token as usize)
            } else { item.deferred_since_ms == u64::from(token) }
        })
    }

    #[inline(never)]
    /// Routing state changed: make every parked unroutable original eligible
    /// now, so a newly learned route or side is used immediately.
    pub(super) fn wake_unroutable_parked(&mut self) {
        if !core::mem::take(&mut self.unroutable_parked) {
            return;
        }
        for index in 0..self.transmit_queue.len() {
            let parked = self.transmit_queue.get(index).is_some_and(|item| {
                matches!(
                    item.delivery_state,
                    QueuedDelivery::DeferredOrdered | QueuedDelivery::DeferredUnordered
                ) && item.retry_after_ms > 1
            });
            if parked {
                // Deferred rows keep a non-zero `deferred_since_ms`; a retry
                // deadline of 1 is always due and stays distinct from 0.
                self.transmit_queue
                    .update_metadata(index, |item| item.retry_after_ms = 1);
            }
        }
    }

    pub(super) fn refresh_retry_hint(&mut self) {
        let pending = self.transmit_queue.iter().any(|item| {
            matches!(
                item.delivery_state,
                QueuedDelivery::ClaimedOrdered
                    | QueuedDelivery::ClaimedUnordered
                    | QueuedDelivery::DeferredOrdered
                    | QueuedDelivery::ClaimedLocalOrderedSide
                    | QueuedDelivery::ClaimedAnchoredLocalOrderedSide
                    | QueuedDelivery::DeferredLocalOrderedSide
            )
        });
        self.tx_policy_flags = (self.tx_policy_flags & !1) | u8::from(pending);
    }

    pub(super) fn cancel_accepted_type(&mut self, ty: u32) {
        self.retain_transmit(|item| {
            !(item.accepted_type == ty
                && (matches!(&item.item, RouterTxItem::Broadcast(_))
                    || Self::local_ordered_side(item)))
        });
    }

    pub(super) fn replay_is_queued(&self, key: ReplayMarkerKey) -> Option<bool> {
        match key {
            ReplayMarkerKey::EndToEnd(id) => self.end_to_end_reliable_tx.get(&id).map(|s| s.queued),
            ReplayMarkerKey::Hop(side, ty, seq) => self
                .reliable_tx
                .get(&(side, ty.as_u32()))
                .and_then(|tx| tx.sent.get(&seq))
                .map(|s| s.queued),
        }
    }
    pub(super) fn set_replay_queued(
        hop: &mut OrdMap<(RouterSideId, u32), ReliableTxState>,
        end: &mut OrdMap<u64, Box<EndToEndReliableSent>>,
        key: ReplayMarkerKey,
        queued: bool,
    ) {
        let flag = match key {
            ReplayMarkerKey::EndToEnd(id) => end.get_mut(&id).map(|s| &mut s.queued),
            ReplayMarkerKey::Hop(side, ty, seq) => hop
                .get_mut(&(side, ty.as_u32()))
                .and_then(|tx| tx.sent.get_mut(&seq))
                .map(|s| &mut s.queued),
        };
        if let Some(flag) = flag {
            *flag = queued;
        }
    }

    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn fair_bulk_owner(data: &RouterItem, priority: u8) -> Option<u32> {
        match data {
            RouterItem::Packet(packet) => crate::admission_fairness::packet_owner(packet, priority),
            RouterItem::Packed(bytes) => crate::shared_bytes::with_slice(bytes, |view| {
                crate::admission_fairness::packed_owner(view, priority)
            })
            .ok()
            .flatten(),
        }
    }
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn tx_bulk_owner(item: &TxQueued) -> Option<u32> {
        if item.disposable & TX_E2E_CHILD != 0 {
            return None;
        }
        #[cfg(feature = "latest-value-egress")]
        if item.disposable & TX_HISTORY_OWNED != 0 {
            return None;
        }
        match &item.item {
            RouterTxItem::Broadcast(data) | RouterTxItem::ToSide { data, .. } => {
                Self::fair_bulk_owner(data, item.priority)
            }
            _ => None,
        }
    }
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn bulk_stream(data: &RouterItem) -> Option<u32> {
        match data {
            RouterItem::Packet(packet) => Some(packet.data_type().as_u32()),
            RouterItem::Packed(bytes) => crate::shared_bytes::with_slice(bytes, |view| {
                wire_format::scheduling_type(view).map(|ty| ty.as_u32())
            })
            .ok()
            .flatten(),
        }
    }
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn tx_bulk_stream(item: &TxQueued) -> Option<u32> {
        match &item.item {
            RouterTxItem::Broadcast(data) | RouterTxItem::ToSide { data, .. } => {
                Self::bulk_stream(data)
            }
            _ => None,
        }
    }
    /// The fairness class of a queued receive item: its bulk owner and, for
    /// an owned item, its stream.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn rx_fair_tag(item: &RouterRxItem) -> crate::queue::ItemTag {
        let owner = Self::fair_bulk_owner(&item.data, item.priority);
        crate::queue::ItemTag::new(
            owner,
            owner.and_then(|_| Self::bulk_stream(&item.data)),
            item.priority,
            item.byte_cost(),
        )
    }

    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn tx_fair_tag(item: &TxQueued) -> crate::queue::ItemTag {
        let owner = Self::tx_bulk_owner(item);
        crate::queue::ItemTag::new(
            owner,
            owner.and_then(|_| Self::tx_bulk_stream(item)),
            item.priority,
            item.byte_cost(),
        )
    }

    /// Classify both queues' items for victim selection, each item once per
    /// schema generation (classes depend only on the item and the schema).
    /// `false`: a tag lane is unavailable and callers classify directly.
    ///
    /// Lanes are allocated only for queue-budget saturation (`allocate`);
    /// reclamation under heap pressure uses existing lanes or classifies
    /// directly, so it never takes heap for itself.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    fn tag_fair_queues(&mut self, allocate: bool) -> bool {
        let generation = crate::config::schema_generation();
        self.received_queue
            .tag_items(generation, allocate, Self::rx_fair_tag)
            && self
                .transmit_queue
                .tag_items(generation, allocate, Self::tx_fair_tag)
    }

    /// Byte load per bulk owner over items at or below `priority`.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn bulk_loads(&mut self, priority: u8) -> crate::admission_fairness::Loads {
        self.bulk_loads_with(priority, true)
    }

    #[cfg(any(feature = "std", feature = "fair-admission"))]
    fn bulk_loads_with(
        &mut self,
        priority: u8,
        allocate: bool,
    ) -> crate::admission_fairness::Loads {
        #[cfg(all(test, feature = "std"))]
        if fair_tag_test_switch::disabled() {
            return self.bulk_loads_untagged(priority);
        }
        if !self.tag_fair_queues(allocate) {
            return self.bulk_loads_untagged(priority);
        }
        let mut loads = crate::admission_fairness::Loads::new();
        let (rx_front, rx_back) = self.received_queue.tags();
        let (tx_front, tx_back) = self.transmit_queue.tags();
        for tag in [rx_front, rx_back, tx_front, tx_back].into_iter().flatten() {
            if tag.priority() <= priority
                && let Some(owner) = tag.owner()
            {
                loads.record(owner, tag.cost());
            }
        }
        loads
    }

    /// The bulk owner to shed for `incoming` at `priority` (see
    /// `Loads::queue_victim`) and both queues' bulk summaries (see
    /// `bulk_loads_scan`). Cold and out of line: the scan table stays off the
    /// publishing caller's stack frame.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    #[cold]
    #[inline(never)]
    pub(super) fn bulk_scan_victim(
        &mut self,
        priority: u8,
        incoming: Option<u32>,
    ) -> (Option<u32>, Option<QueueSummaries>) {
        let mut loads = crate::admission_fairness::Loads::new();
        let summaries = self.bulk_loads_scan(priority, &mut loads);
        (loads.queue_victim(incoming), summaries)
    }

    /// `bulk_loads` (recorded into `loads`, empty on entry), returning both
    /// queues' bulk summaries when each holds at most one owner's bulk
    /// (`None` otherwise). The summaries are kept current across queue
    /// changes, so a saturated queue is scanned only when one becomes unknown
    /// (see `BoundedDeque::summary`).
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn bulk_loads_scan(
        &mut self,
        priority: u8,
        loads: &mut crate::admission_fairness::Loads,
    ) -> Option<QueueSummaries> {
        #[cfg(all(test, feature = "std"))]
        if fair_tag_test_switch::disabled() {
            self.bulk_loads_untagged_into(priority, loads);
            return None;
        }
        if !self.tag_fair_queues(true) {
            self.bulk_loads_untagged_into(priority, loads);
            return None;
        }
        if let Some(rx) = self.received_queue.summary(priority)
            && let Some(tx) = self.transmit_queue.summary(priority)
        {
            let summaries = [rx, tx];
            #[cfg(test)]
            {
                // Tests check the kept summaries against a fresh scan.
                let (rx_front, rx_back) = self.received_queue.tags();
                let (tx_front, tx_back) = self.transmit_queue.tags();
                let mut fresh_loads = crate::admission_fairness::Loads::new();
                let scanned = scan_bulk_loads(
                    [rx_front, rx_back, tx_front, tx_back],
                    priority,
                    &mut fresh_loads,
                );
                let mut kept = crate::admission_fairness::Loads::new();
                summary_loads(&summaries, &mut kept);
                assert!(fresh_loads == kept, "kept bulk loads are stale");
                for (queue, (summary, best)) in summaries.iter().enumerate() {
                    let fresh = scanned[queue].expect("kept summary of one owner");
                    assert_eq!(
                        (summary.owner, summary.count, summary.bytes),
                        (fresh.owner, fresh.count, fresh.bytes),
                        "kept bulk summary is stale"
                    );
                    let mut fresh = fresh;
                    assert_eq!(
                        Some(*best),
                        fresh.best(core::iter::empty()),
                        "kept victim is stale"
                    );
                    assert!(!summary.uniform || fresh.uniform, "kept stream is stale");
                }
            }
            summary_loads(&summaries, loads);
            return Some(summaries);
        }
        let (rx_front, rx_back) = self.received_queue.tags();
        let (tx_front, tx_back) = self.transmit_queue.tags();
        let [rx, tx] = scan_bulk_loads([rx_front, rx_back, tx_front, tx_back], priority, loads);
        self.received_queue.set_summary(rx);
        self.transmit_queue.set_summary(tx);
        match (rx, tx) {
            (Some(mut rx), Some(mut tx)) => {
                let rx_best = rx.best(core::iter::empty()).flatten();
                let tx_best = tx.best(core::iter::empty()).flatten();
                Some([(rx, rx_best), (tx, tx_best)])
            }
            _ => None,
        }
    }

    /// The stream `bulk_victim` would select for a sole owner whose items all
    /// carry one stream (or none): its stream loads then have at most one
    /// entry. `None` when the owner has several streams.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn single_owner_stream(
        scan: &BulkVictimScan,
        incoming_stream: Option<u32>,
    ) -> Option<Option<u32>> {
        if !scan.one_stream {
            return None;
        }
        Some(match scan.first_stream.flatten() {
            // `Loads::queue_victim`: a repeated stream, else the incoming one.
            Some(stream) if scan.count > 1 || incoming_stream == Some(stream) => Some(stream),
            _ => None,
        })
    }

    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn remove_bulk_victim(
        &mut self,
        selected: Option<(RouterQueueKind, usize)>,
    ) -> bool {
        match selected {
            Some((RouterQueueKind::Received, index)) => {
                self.received_queue.remove_pos(index).is_some()
            }
            Some((RouterQueueKind::Transmit, index)) => {
                self.transmit_queue.remove_pos(index).is_some()
            }
            None => false,
        }
    }

    /// `bulk_loads`, classifying every item on the spot.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    // Cold (a queue over budget): kept out of line so its scan tables
    // never add to the frame of the publishing caller.
    #[cold]
    #[inline(never)]
    pub(super) fn bulk_loads_untagged(&self, priority: u8) -> crate::admission_fairness::Loads {
        let mut loads = crate::admission_fairness::Loads::new();
        self.bulk_loads_untagged_into(priority, &mut loads);
        loads
    }

    /// `bulk_loads_untagged`, recorded into `loads`.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    #[cold]
    #[inline(never)]
    pub(super) fn bulk_loads_untagged_into(
        &self,
        priority: u8,
        loads: &mut crate::admission_fairness::Loads,
    ) {
        for item in self.received_queue.iter() {
            if item.priority <= priority
                && let Some(owner) = Self::fair_bulk_owner(&item.data, item.priority)
            {
                loads.record(owner, item.byte_cost());
            }
        }
        for item in self.transmit_queue.iter() {
            if item.priority <= priority
                && let Some(owner) = Self::tx_bulk_owner(item)
            {
                loads.record(owner, item.byte_cost());
            }
        }
    }
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    /// Heap-pressure reclamation: see `tag_fair_queues`.
    pub(super) fn competing_bulk_owner(&mut self, incoming: u32, priority: u8) -> Option<u32> {
        self.bulk_loads_with(priority, false)
            .dominant_other(incoming)
    }
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn reclaim_bulk_from(
        &mut self,
        owner: u32,
        priority: u8,
        incoming_stream: Option<u32>,
    ) -> bool {
        self.reclaim_bulk_from_with(owner, priority, incoming_stream, true)
    }
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn reclaim_bulk_from_with(
        &mut self,
        owner: u32,
        priority: u8,
        incoming_stream: Option<u32>,
        allocate: bool,
    ) -> bool {
        let selected = self.bulk_victim_with(owner, priority, incoming_stream, allocate);
        self.remove_bulk_victim(selected)
    }

    /// The item `owner` yields: within its most repeated stream (else the
    /// incoming stream's previous value, else any), its lowest priority and
    /// then oldest item, receive queue first on a priority tie.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn bulk_victim(
        &mut self,
        owner: u32,
        priority: u8,
        incoming_stream: Option<u32>,
    ) -> Option<(RouterQueueKind, usize)> {
        self.bulk_victim_with(owner, priority, incoming_stream, true)
    }

    #[cfg(any(feature = "std", feature = "fair-admission"))]
    // Cold (a queue over budget): kept out of line so its scan tables
    // never add to the frame of the publishing caller.
    #[cold]
    #[inline(never)]
    fn bulk_victim_with(
        &mut self,
        owner: u32,
        priority: u8,
        incoming_stream: Option<u32>,
        allocate: bool,
    ) -> Option<(RouterQueueKind, usize)> {
        #[cfg(all(test, feature = "std"))]
        if fair_tag_test_switch::disabled() {
            return self.bulk_victim_untagged(owner, priority, incoming_stream);
        }
        if !self.tag_fair_queues(allocate) {
            return self.bulk_victim_untagged(owner, priority, incoming_stream);
        }
        self.bulk_victim_tagged(owner, priority, incoming_stream)
    }

    /// `bulk_victim` over the tag lanes (tags current). Its own frame, so
    /// the untagged fallback's tables never stack on top of this one's.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    #[cold]
    #[inline(never)]
    fn bulk_victim_tagged(
        &self,
        owner: u32,
        priority: u8,
        incoming_stream: Option<u32>,
    ) -> Option<(RouterQueueKind, usize)> {
        // One pass records each stream's load and, per queue, the position
        // of its lowest-priority, oldest item (and the same over all streams
        // for when no stream yields).
        let mut streams = crate::admission_fairness::Loads::new();
        let mut best = BulkVictimScan::default();
        for (queue, (front, back)) in [self.received_queue.tags(), self.transmit_queue.tags()]
            .into_iter()
            .enumerate()
        {
            for (index, tag) in front.iter().chain(back).enumerate() {
                if tag.priority() > priority || tag.owner() != Some(owner) {
                    continue;
                }
                let stream = tag.stream();
                if let Some(ty) = stream {
                    streams.record(ty, tag.cost());
                }
                best.note(queue, stream, tag.priority(), index);
            }
        }
        let stream = streams.queue_victim(incoming_stream);
        let [rx, tx] = best.positions(stream).unwrap_or_else(|| {
            // Several streams: a second pass over the selected one.
            let mut found = [None, None];
            for (queue, (front, back)) in [self.received_queue.tags(), self.transmit_queue.tags()]
                .into_iter()
                .enumerate()
            {
                for (index, tag) in front.iter().chain(back).enumerate() {
                    if tag.priority() <= priority
                        && tag.owner() == Some(owner)
                        && stream.is_none_or(|ty| tag.stream() == Some(ty))
                    {
                        BulkVictimScan::better(&mut found[queue], index, tag.priority());
                    }
                }
            }
            found
        });
        Self::pick_bulk_victim(rx, tx)
    }

    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn pick_bulk_victim(
        rx: Option<(usize, u8)>,
        tx: Option<(usize, u8)>,
    ) -> Option<(RouterQueueKind, usize)> {
        match (rx, tx) {
            (Some((index, rp)), Some((_, tp))) if rp <= tp => {
                Some((RouterQueueKind::Received, index))
            }
            (Some((index, _)), None) => Some((RouterQueueKind::Received, index)),
            (_, Some((index, _))) => Some((RouterQueueKind::Transmit, index)),
            _ => None,
        }
    }

    /// `bulk_victim`, classifying every item on the spot.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    // Cold (a queue over budget): kept out of line so its scan tables
    // never add to the frame of the publishing caller.
    #[cold]
    #[inline(never)]
    pub(super) fn bulk_victim_untagged(
        &self,
        owner: u32,
        priority: u8,
        incoming_stream: Option<u32>,
    ) -> Option<(RouterQueueKind, usize)> {
        let mut streams = crate::admission_fairness::Loads::new();
        for item in self.received_queue.iter() {
            if item.priority <= priority
                && Self::fair_bulk_owner(&item.data, item.priority) == Some(owner)
                && let Some(ty) = Self::bulk_stream(&item.data)
            {
                streams.record(ty, item.byte_cost());
            }
        }
        for item in self.transmit_queue.iter() {
            if item.priority <= priority
                && Self::tx_bulk_owner(item) == Some(owner)
                && let Some(ty) = Self::tx_bulk_stream(item)
            {
                streams.record(ty, item.byte_cost());
            }
        }
        let stream = streams.queue_victim(incoming_stream);
        let rx = self
            .received_queue
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                item.priority <= priority
                    && Self::fair_bulk_owner(&item.data, item.priority) == Some(owner)
                    && stream.is_none_or(|ty| Self::bulk_stream(&item.data) == Some(ty))
            })
            .min_by_key(|(index, item)| (item.priority, *index))
            .map(|(index, item)| (index, item.priority));
        let tx = self
            .transmit_queue
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                item.priority <= priority
                    && Self::tx_bulk_owner(item) == Some(owner)
                    && stream.is_none_or(|ty| Self::tx_bulk_stream(item) == Some(ty))
            })
            .min_by_key(|(index, item)| (item.priority, *index))
            .map(|(index, item)| (index, item.priority));
        Self::pick_bulk_victim(rx, tx)
    }
}
