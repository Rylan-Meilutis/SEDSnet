//! Schema request targets and schema response generation/admission.

use super::*;

impl Router {
    pub(super) fn missing_schema_request_targets(
        st: &RouterInner,
        side: RouterSideId,
        now: u64,
    ) -> ([u32; discovery::SCHEMA_REQUEST_MAX_TARGETS], usize, bool) {
        let mut targets = [0u32; discovery::SCHEMA_REQUEST_MAX_TARGETS];
        let mut count = 0;
        let mut legacy_broadcast = false;
        let cursor = st
            .discovery_side_throttle
            .get(&side)
            .map_or(0, |v| v.schema_request_cursor);
        let order = |address: u32| {
            let delta = address.wrapping_sub(cursor);
            if delta == 0 {
                1u64 << 32
            } else {
                u64::from(delta)
            }
        };
        if let Some(route) = st.discovery_routes.get(&side) {
            for (name, peer) in &route.announcers {
                if !peer.has_full_topology
                    || peer.has_schema
                    || now < peer.schema_retry_at_ms
                    || now.saturating_sub(peer.last_seen_ms) >= DISCOVERY_ROUTE_TTL_MS
                {
                    continue;
                }
                if st.side_transport.get(&side).is_some_and(|transport| {
                    transport.rx_chunks.values().any(|assembly| {
                        assembly.schema_progress_for(sender_address_u32(name), now)
                            || peer
                                .advertised_address
                                .is_some_and(|a| assembly.schema_progress_for(a, now))
                    })
                }) {
                    continue;
                }
                let address = peer
                    .advertised_address
                    .filter(|a| *a != 0)
                    .unwrap_or_else(|| sender_address_u32(name));
                if address == 0 {
                    // Numeric zero aliases have no safe scope. Preserve legacy
                    // recovery for them without poisoning addressable peers.
                    legacy_broadcast = true;
                    continue;
                }
                if targets[..count].contains(&address) {
                    continue;
                }
                let position = targets[..count]
                    .iter()
                    .position(|old| order(address) < order(*old))
                    .unwrap_or(count);
                if position >= targets.len() {
                    continue;
                }
                let next = (count + 1).min(targets.len());
                for i in ((position + 1)..next).rev() {
                    targets[i] = targets[i - 1];
                }
                targets[position] = address;
                count = next;
            }
        }
        (targets, count, legacy_broadcast)
    }

    /// This node's chunk receive budget refused a catalog from `address`
    /// arriving on `side`: it cannot be reassembled here, so asking for it
    /// again at the baseline retry only makes the peer resend it on the link
    /// for nothing. Back that peer off (doubling per refusal); a lost catalog
    /// on a lossy link is not a refusal and keeps the baseline retry.
    pub(super) fn note_schema_refused_locked(
        st: &mut RouterInner,
        side: RouterSideId,
        address: u32,
        now: u64,
    ) {
        let Some(route) = st.discovery_routes.get_mut(&side) else {
            return;
        };
        for (name, peer) in &mut route.announcers {
            if peer.advertised_address == Some(address) || sender_address_u32(name) == address {
                peer.schema_refusals = peer.schema_refusals.saturating_add(1);
                let delay = discovery::DISCOVERY_BASELINE_RETRY_MS
                    .saturating_mul(1u64 << u32::from(peer.schema_refusals.min(16)))
                    .min(discovery::DISCOVERY_SCHEMA_REFUSED_RETRY_MAX_MS);
                peer.schema_retry_at_ms = now.saturating_add(delay);
                break;
            }
        }
    }

    pub(super) fn note_schema_received(&self, side: RouterSideId, sender: &str) {
        let mut st = self.state.lock();
        // Schema snapshots can be forwarded. They must never introduce a new
        // link-local announcer or change shared-bus reliability semantics.
        // If schema precedes topology, bounded recovery will request it again.
        let address = sender
            .strip_prefix("@addr:")
            .and_then(|value| value.parse::<u32>().ok());
        if let Some(route) = st.discovery_routes.get_mut(&side) {
            for (name, peer) in &mut route.announcers {
                if name == sender
                    || address.is_some_and(|address| {
                        peer.advertised_address == Some(address)
                            || sender_address_u32(name) == address
                    })
                {
                    peer.has_schema = true;
                    break;
                }
            }
        }
    }

    /// Claim one generation before building either its prefix or catalog.
    /// The phase byte fits existing throttle padding; no payload lives here.
    pub(super) fn start_schema_response_generation(
        &self,
        side: RouterSideId,
        explicit: bool,
        called_from_queue: bool,
        include_topology: bool,
        skip_in_flight_sides: bool,
    ) -> TelemetryResult<bool> {
        let now = self.clock.now_ms();
        let claim = {
            let mut st = self.state.lock();
            let throttle = st.discovery_side_throttle.entry(side).or_default();
            if throttle.schema_response_active() {
                if explicit {
                    throttle.set_schema_response_pending(true);
                }
                return Ok(false);
            }
            if !explicit
                && (!throttle.schema_response_pending() || now < throttle.next_schema_response_ms)
            {
                return Ok(false);
            }
            let claim = st
                .schema_response_sequence
                .checked_add(1)
                .ok_or(TelemetryError::Io("schema generation exhausted"))?;
            st.schema_response_sequence = claim;
            let throttle = st
                .discovery_side_throttle
                .get_mut(&side)
                .expect("schema throttle");
            throttle.set_schema_response_pending(false);
            throttle.set_schema_response_active(true);
            throttle.schema_response_phase = SchemaResponsePhase::PrefixBuilding;
            throttle.schema_response_packet_id = claim;
            throttle.set_schema_response_started(false);
            throttle.next_schema_response_ms =
                now.saturating_add(discovery::DISCOVERY_FAST_INTERVAL_MS);
            throttle.set_has_sent_full(false);
            throttle.last_topology = Vec::new();
            if let Some(transport) = st.side_transport.get_mut(&side) {
                transport.refresh_transmit_header_templates();
            }
            claim
        };
        // Admit the route prefix exactly once before waiting for a catalog
        // descriptor. Refused prefixes retry as prefixes; catalog refusal must
        // never recreate accepted Address/Topology and fill the small ring.
        let prefix = self.emit_discovery_snapshot_on_side_claimed(
            called_from_queue,
            false,
            include_topology,
            skip_in_flight_sides,
            Some(side),
            Some(claim),
        );
        {
            let mut st = self.state.lock();
            let throttle = st
                .discovery_side_throttle
                .get_mut(&side)
                .ok_or(TelemetryError::BadArg)?;
            if !throttle.schema_response_active()
                || throttle.schema_response_phase != SchemaResponsePhase::PrefixBuilding
                || throttle.schema_response_packet_id != claim
            {
                return Ok(false);
            }
            if let Err(error) = prefix {
                throttle.set_schema_response_active(false);
                throttle.schema_response_phase = SchemaResponsePhase::Idle;
                throttle.set_schema_response_pending(true);
                return Err(error);
            }
            if !throttle.has_sent_full() {
                // Liveness-only links still do not acquire a schema owner.
                throttle.set_schema_response_active(false);
                throttle.schema_response_phase = SchemaResponsePhase::Idle;
                return Ok(true);
            }
            throttle.schema_response_packet_id = 0;
            throttle.schema_response_phase = SchemaResponsePhase::CatalogWaiting;
        }
        self.admit_schema_response_catalog(side)?;
        Ok(true)
    }

    pub(super) fn admit_schema_response_catalog(
        &self,
        side: RouterSideId,
    ) -> TelemetryResult<bool> {
        self.admit_schema_response_catalog_with(side, || {
            discovery::build_discovery_schema(self.sender_arc().as_ref(), self.clock.now_ms())
        })
    }

    pub(super) fn admit_schema_response_catalog_with(
        &self,
        side: RouterSideId,
        build: impl FnOnce() -> TelemetryResult<Packet>,
    ) -> TelemetryResult<bool> {
        let claim = {
            let mut st = self.state.lock();
            let throttle = st
                .discovery_side_throttle
                .get(&side)
                .ok_or(TelemetryError::BadArg)?;
            if !throttle.schema_response_active()
                || throttle.schema_response_phase != SchemaResponsePhase::CatalogWaiting
            {
                return Ok(false);
            }
            let protected_full = st.transmit_queue.len() >= st.transmit_queue.capacity()
                && !RouterInner::transmit_eviction_candidate(&st.transmit_queue)
                    .and_then(|index| st.transmit_queue.get(index))
                    .is_some_and(|queued| {
                        queued.priority < crate::transport_priority(DataType::DiscoverySchema)
                    });
            if protected_full
                || !self.route_allowed_locked(&st, None, Some(DataType::DiscoverySchema), side)
            {
                return Ok(false);
            }
            let claim = st
                .schema_response_sequence
                .checked_add(1)
                .ok_or(TelemetryError::Io("schema generation exhausted"))?;
            st.schema_response_sequence = claim;
            let throttle = st
                .discovery_side_throttle
                .get_mut(&side)
                .expect("schema throttle");
            throttle.schema_response_phase = SchemaResponsePhase::CatalogBuilding;
            throttle.schema_response_packet_id = claim;
            claim
        };
        // Keep the existing full-schema working-set guard; allocation and
        // probe callbacks run outside the state lock. Stale builders cannot
        // publish over a clear/restart, even if its phase has cycled back.
        let built = crate::memory_admission::check(8192, 2048).and_then(|_| build());
        let prepared = built.and_then(|packet| {
            let item = RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: RouterItem::Packet(packet),
            };
            let priority = match &item {
                RouterTxItem::ToSide { data, .. } => self.item_service_priority(data)?,
                _ => unreachable!(),
            };
            Ok((item, priority))
        });
        let mut st = self.state.lock();
        let throttle = st
            .discovery_side_throttle
            .get(&side)
            .ok_or(TelemetryError::BadArg)?;
        if !throttle.schema_response_active()
            || throttle.schema_response_phase != SchemaResponsePhase::CatalogBuilding
            || throttle.schema_response_packet_id != claim
        {
            return Ok(false);
        }
        // Ownership publication and existing bounded queue admission share one
        // lock. There is no clear-then-orphan gap between these operations.
        let result = prepared.and_then(|(item, priority)| {
            let packet_id = Self::get_hash(match &item {
                RouterTxItem::ToSide { data, .. } => data,
                _ => unreachable!(),
            });
            let throttle = st
                .discovery_side_throttle
                .get_mut(&side)
                .expect("schema throttle");
            throttle.schema_response_packet_id = packet_id;
            throttle.schema_response_phase = SchemaResponsePhase::Owned;
            st.push_transmit(TxQueued {
                disposable: TX_DISPOSABLE,
                item,
                ignore_local: true,
                priority,
                delivery_state: QueuedDelivery::Untracked,
                accepted_type: 0,
                deferred_since_ms: 0,
                retry_after_ms: 0,
            })
        });
        let throttle = st
            .discovery_side_throttle
            .get_mut(&side)
            .expect("schema throttle");
        match result {
            Ok(()) => Ok(true),
            Err(TelemetryError::Io(_)) => {
                throttle.schema_response_packet_id = 0;
                throttle.schema_response_phase = SchemaResponsePhase::CatalogWaiting;
                Ok(false)
            }
            Err(error) => {
                throttle.set_schema_response_active(false);
                throttle.schema_response_phase = SchemaResponsePhase::Idle;
                throttle.set_schema_response_pending(true);
                Err(error)
            }
        }
    }

    /// False when [`Self::poll_schema_response_on_side`] would return
    /// `Ok(false)` without acting (its early exits, minus the queue scan).
    pub(super) fn schema_response_may_be_due_locked(
        st: &RouterInner,
        side: RouterSideId,
        now_ms: impl FnOnce() -> u64,
    ) -> bool {
        let Some(throttle) = st.discovery_side_throttle.get(&side) else {
            return false;
        };
        if throttle.schema_response_active() {
            throttle.schema_response_phase == SchemaResponsePhase::CatalogWaiting
        } else {
            throttle.schema_response_pending() && now_ms() >= throttle.next_schema_response_ms
        }
    }

    pub(super) fn poll_schema_response_on_side(&self, side: RouterSideId) -> TelemetryResult<bool> {
        let waiting = {
            let st = self.state.lock();
            let Some(throttle) = st.discovery_side_throttle.get(&side) else {
                return Ok(false);
            };
            if throttle.schema_response_active() {
                if throttle.schema_response_phase != SchemaResponsePhase::CatalogWaiting {
                    return Ok(false);
                }
                true
            } else {
                if !throttle.schema_response_pending()
                    || self.clock.now_ms() < throttle.next_schema_response_ms
                {
                    return Ok(false);
                }
                // A pre-existing owner may be an explicit startup catalog.
                if st.transmit_queue.iter().any(|entry| {
                    matches!(&entry.item,
                    RouterTxItem::ToSide {dst, data, ..} if *dst == side
                    && Self::item_data_type(data).ok() == Some(DataType::DiscoverySchema))
                }) {
                    return Ok(false);
                }
                false
            }
        };
        if waiting {
            self.admit_schema_response_catalog(side)
        } else {
            self.start_schema_response_generation(side, false, true, true, false)
        }
    }

    /// Whether a fresh announcer on `side` is `name`, or describes it (a
    /// topology board with endpoints).
    #[inline(never)]
    pub(super) fn sender_described_locked(
        st: &RouterInner,
        side: RouterSideId,
        name: u64,
        now_ms: u64,
    ) -> bool {
        st.discovery_routes.get(&side).is_some_and(|route| {
            now_ms.saturating_sub(route.last_seen_ms) <= DISCOVERY_ROUTE_TTL_MS
                && route.announcers.iter().any(|(announcer, peer)| {
                    now_ms.saturating_sub(peer.last_seen_ms) <= DISCOVERY_ROUTE_TTL_MS
                        && (Self::sender_hash(announcer) == name
                            || peer.topology_boards.iter().any(|board| {
                                !board.reachable_endpoints.is_empty()
                                    && Self::sender_hash(&board.sender_id) == name
                            }))
                })
        })
    }
}
