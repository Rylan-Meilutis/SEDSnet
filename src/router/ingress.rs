//! Peer liveness, known packed topology/schema consumption and frame admission.

use super::*;

impl Router {
    // A validated frame from a previously discovered direct peer proves that
    // its link is alive, even when allocation admission refuses its payload.
    // Update existing timestamps only: no allocation, schema merge or new route.
    pub(super) fn refresh_ingress_peer_liveness<'a>(
        &self,
        side: RouterSideId,
        bytes: &'a [u8],
    ) -> Option<wire_format::RoutingFrameInfo<'a>> {
        let frame = wire_format::peek_routing_frame_info_unchecked(bytes).ok()?;
        self.refresh_peer_liveness(side, frame.envelope.source_address);
        if frame.envelope.ty == crate::DataType::DiscoveryAddress
            && let Ok(Some((_, payload))) = wire_format::peek_plain_discovery_payload_unchecked(
                bytes,
                crate::DataType::DiscoveryAddress,
            )
        {
            self.note_payload_codec_address(side, payload, false);
        }
        Some(frame)
    }

    #[cfg_attr(not(feature = "std"), inline(never))]
    pub(super) fn refresh_peer_liveness(&self, side: RouterSideId, address: u32) {
        let now = self.clock.now_ms();
        let mut st = self.state.lock();
        Self::refresh_peer_liveness_locked(&mut st, side, address, now);
    }

    pub(super) fn refresh_peer_liveness_locked(
        st: &mut RouterInner,
        side: RouterSideId,
        address: u32,
        now: u64,
    ) {
        if let Some(transport) = st.side_transport.get_mut(&side) {
            transport
                .payload_codec
                .observe(address, now, DISCOVERY_ROUTE_TTL_MS);
        }
        // A refresh that revives an expired peer or route (or moves a stamp
        // backwards) changes which routes count as live: retire cached plans.
        let changes_liveness =
            |last_seen_ms: u64| now < last_seen_ms || now - last_seen_ms > DISCOVERY_ROUTE_TTL_MS;
        let revived = st.discovery_routes.touch(side, |route| {
            let mut found = None;
            for (name, peer) in &mut route.announcers {
                if peer.advertised_address == Some(address) || sender_address_u32(name) == address {
                    // Ambiguous numeric identities must be resolved by discovery.
                    if found.is_some() {
                        return false;
                    }
                    found = Some(peer);
                }
            }
            let Some(peer) = found else {
                return false;
            };
            let revived = changes_liveness(peer.last_seen_ms)
                || (route.last_seen_ms < now && changes_liveness(route.last_seen_ms));
            peer.last_seen_ms = now;
            route.last_seen_ms = route.last_seen_ms.max(now);
            revived
        });
        if revived == Some(true) {
            st.discovery_routes.note_revival();
        }
        #[cfg(feature = "path-estimation")]
        if revived.is_some()
            && let Some(stats) = st.adaptive_route_stats.get_mut(&side)
        {
            stats.note_rx(now);
        }
    }

    /// Consume only an exact unsequenced topology retry on its ingress link.
    /// CRC, shape, payload length and reliable-header restrictions are checked
    /// before this path; it cannot bypass receipts, update a graph or allocate.
    pub(super) fn consume_known_packed_topology(
        &self,
        side: RouterSideId,
        bytes: &[u8],
    ) -> TelemetryResult<bool> {
        let Some((address, payload)) = wire_format::peek_plain_discovery_payload_unchecked(
            bytes,
            crate::DataType::DiscoveryTopology,
        )?
        else {
            return Ok(false);
        };
        let now = self.clock.now_ms();
        let mut st = self.state.lock();
        let Some(route) = st.discovery_routes.get_mut(&side) else {
            return Ok(false);
        };
        let mut found = None;
        for (name, peer) in &mut route.announcers {
            if peer.advertised_address == Some(address) || sender_address_u32(name) == address {
                if found.is_some() {
                    return Ok(false);
                }
                found = Some(peer);
            }
        }
        let Some(peer) = found else {
            return Ok(false);
        };
        let Some(full) =
            discovery::topology_payload_matches_retained(payload, &peer.topology_boards)
        else {
            return Ok(false);
        };
        peer.has_full_topology |= full;
        peer.observe_hop_local(now);
        peer.last_seen_ms = now;
        route.last_seen_ms = route.last_seen_ms.max(now);
        Ok(true)
    }

    #[cfg(not(feature = "std"))]
    fn consume_known_packed_schema(
        &self,
        side: RouterSideId,
        bytes: &[u8],
    ) -> TelemetryResult<bool> {
        let Some((address, payload)) = wire_format::peek_plain_discovery_payload_unchecked(
            bytes,
            crate::DataType::DiscoverySchema,
        )?
        else {
            return Ok(false);
        };
        self.refresh_peer_liveness(side, address);
        self.merge_schema_changes(payload)?;
        let mut st = self.state.lock();
        if let Some(route) = st.discovery_routes.get_mut(&side) {
            for (name, peer) in &mut route.announcers {
                if peer.advertised_address == Some(address) || sender_address_u32(name) == address {
                    peer.has_schema = true;
                    break;
                }
            }
        }
        Ok(true)
    }

    pub(super) fn decode_required_schema<T>(
        &self,
        mut decode: impl FnMut() -> TelemetryResult<T>,
    ) -> TelemetryResult<T> {
        loop {
            match decode() {
                Err(error @ TelemetryError::Io("memory pressure")) => {
                    if !self.state.lock().reclaim_codec_metadata() {
                        return Err(error);
                    }
                }
                result => return result,
            }
        }
    }

    #[cfg(not(feature = "std"))]
    #[inline(never)]
    pub(super) fn merge_schema_changes(&self, payload: &[u8]) -> TelemetryResult<()> {
        // Validate the entire catalog, then materialize only changed entries.
        // Packed and already-decoded ingress share one atomic budgeted merge.
        let snapshot = self.decode_required_schema(|| discovery::decode_schema_changes(payload))?;
        let mut st = self.state.lock();
        let budget = st.schema_growth_budget();
        let report = crate::config::merge_owned_schema_snapshot_with_budget(snapshot, budget)?;
        if report.changed() {
            st.fit_discovery_budget();
        }
        Ok(())
    }

    /// Ignore an overheard canonical frame only when every frozen holder is
    /// positively known behind its ingress. Unknown/stale routes, runtime
    /// schema changes, managed state, hop receipts and explicit policies keep
    /// the ordinary receive path. No payload copy, queue slot or ACK is owned.
    #[cfg(any(feature = "std", feature = "ingress-target-filter"))]
    pub(super) fn targets_only_ingress(
        &self,
        side: RouterSideId,
        frame: &wire_format::RoutingFrameInfo<'_>,
    ) -> bool {
        let ty = frame.envelope.ty;
        // Most packets are untargeted bulk data: do not add a schema lookup
        // or registry lock to that existing hot path.
        if is_internal_control_type(ty)
            || frame.envelope.target_senders().len() == 0
            || frame.reliable.is_some_and(|h| {
                h.flags != wire_format::RELIABLE_FLAG_UNSEQUENCED || h.seq != 0 || h.ack != 0
            })
        {
            return false;
        }
        let Some(meta) = crate::config::try_get_message_meta(ty) else {
            return false;
        };
        if frame
            .envelope
            .wire_shape
            .is_some_and(|shape| shape != meta.element)
        {
            return false;
        }
        let local_hash = Self::sender_hash(self.sender_arc().as_ref());
        let st = self.state.lock();
        if st.is_managed_variable(ty.as_u32())
            || Self::has_explicit_route_policy_locked(&st, Some(side), ty)
        {
            return false;
        }
        let now = self.clock.now_ms();
        frame.envelope.target_senders().all(|target| {
            target != local_hash
                && target != u64::from(st.local_address.address)
                && Self::side_matches_target_senders_locked(
                    &st,
                    side,
                    wire_format::TargetSenderSet::Hashes(&[target]),
                    now,
                )
                && !st.sides.iter().enumerate().any(|(other, entry)| {
                    other != side
                        && entry.as_ref().is_some_and(|e| e.opts.egress_enabled)
                        && Self::side_matches_target_senders_locked(
                            &st,
                            other,
                            wire_format::TargetSenderSet::Hashes(&[target]),
                            now,
                        )
                })
        })
    }

    // A two-sided, fully warmed packed bridge needs no new large metadata.
    // Re-check before dispatch: schemas/templates/routes can change while queued.
    fn cached_transit_ready(
        &self,
        side: RouterSideId,
        bytes: &[u8],
        view: Option<&wire_format::RoutingFrameInfo<'_>>,
    ) -> TelemetryResult<bool> {
        // Compressed payloads stay opaque on this fully warmed packed-only
        // path. No decompression workspace is needed unless the current schema,
        // route or local/managed role changes (all rechecked below).
        // Encrypted frames retain their independent conservative admission.
        if bytes.len() > 128 || bytes.first().is_none_or(|flags| flags & 0x10 != 0) {
            return Ok(false);
        }
        let parsed;
        let frame = match view {
            Some(frame) => frame,
            None => {
                parsed = wire_format::peek_routing_frame_info_unchecked(bytes)?;
                &parsed
            }
        };
        let ty = frame.envelope.ty;
        if is_internal_control_type(ty)
            || frame.envelope.is_reliable
            || frame.reliable.is_some()
            || frame.envelope.target_senders().len() != 0
            // A matching inline schema is immutable metadata on the existing
            // shared frame. It needs no owned decoder state. Unknown or changed
            // shapes still require full admission and payload decoding.
            || frame.envelope.wire_shape.is_some_and(|shape| {
                shape != crate::message_meta(ty).element
            })
            || !(1..=3).contains(&frame.envelope.endpoints().take(4).count())
        {
            return Ok(false);
        }
        if self.is_managed_variable_type(ty)
            || frame.envelope.endpoints().any(|ep| {
                self.endpoint_has_packet_handler(ep) || self.endpoint_has_packed_handler(ep)
            })
        {
            return Ok(false);
        }

        // A known peer's bounded canonical frame needs no optional dictionary
        // entry. Avoid parsing/hashing that header merely to rediscover this
        // fallback. Recheck peer/route state below before granting admission.
        let canonical_possible = {
            let st = self.state.lock();
            st.discovery_routes.get(&side).is_some_and(|route| {
                route.announcers.iter().any(|(name, peer)| {
                    peer.advertised_address == Some(frame.envelope.source_address)
                        || sender_address_u32(name) == frame.envelope.source_address
                })
            }) && st.sides.iter().flatten().all(|entry| {
                entry.opts.max_frame_bytes == 0 || bytes.len() <= entry.opts.max_frame_bytes
            })
        };
        let template_hash = if canonical_possible {
            None
        } else {
            extract_side_header_template_view(bytes)
                .ok()
                .map(|parts| parts.template.hash)
        };
        let st = self.state.lock();
        let active: usize = st.sides.iter().filter(|entry| entry.is_some()).count();
        if active != 2 {
            return Ok(false);
        }
        for (id, entry) in st
            .sides
            .iter()
            .enumerate()
            .filter_map(|(id, entry)| entry.as_ref().map(|e| (id, e)))
        {
            if entry.opts.reliable_enabled
                || !matches!(
                    entry.tx_handler,
                    RouterTxHandlerFn::Packed(_) | RouterTxHandlerFn::PackedWithPriority(_)
                )
                || !st
                    .side_runtime_stats
                    .get(&id)
                    .is_some_and(|stats| stats.data_types.contains_key(&ty.as_u32()))
            {
                return Ok(false);
            }
            if id == side {
                continue;
            }
            if !st.discovery_routes.get(&id).is_some_and(|route| {
                self.clock.now_ms().saturating_sub(route.last_seen_ms) <= DISCOVERY_ROUTE_TTL_MS
                    && frame
                        .envelope
                        .endpoints()
                        .any(|ep| route.reachable.contains(&ep))
            }) {
                return Ok(false);
            }
            if entry.opts.header_template_enabled
                && entry.opts.max_frame_bytes != 0
                && entry.opts.max_side_transport_templates != 0
                && !self.side_has_multiple_announcers_locked(&st, id, self.clock.now_ms())
                && !template_hash.is_some_and(|hash| {
                    st.side_transport.get(&id).is_some_and(|transport| {
                        transport.tx_template_ids.contains_key(&hash)
                            && transport.tx_templates.contains_key(&hash)
                    })
                })
            {
                // An optional compression entry may have been evicted while
                // routing/statistics remain warm. Canonical forwarding needs
                // no replacement entry, but must fit the transport and belong
                // to an already discovered ingress peer.
                if (entry.opts.max_frame_bytes == 0 || bytes.len() <= entry.opts.max_frame_bytes)
                    && st.discovery_routes.get(&side).is_some_and(|route| {
                        route.announcers.iter().any(|(name, peer)| {
                            peer.advertised_address == Some(frame.envelope.source_address)
                                || sender_address_u32(name) == frame.envelope.source_address
                        })
                    })
                {
                    continue;
                }
                return Ok(false);
            }
        }
        Ok(true)
    }
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    fn reclaim_for_receive(&self, bytes: &[u8], victim: &mut Option<(u32, u8)>) -> bool {
        let Some((incoming, priority)) = crate::admission_fairness::incoming(bytes) else {
            return false;
        };
        self.reclaim_for_incoming(incoming, priority, victim)
    }
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(super) fn reclaim_for_incoming(
        &self,
        incoming: u32,
        priority: u8,
        victim: &mut Option<(u32, u8)>,
    ) -> bool {
        let mut st = self.state.lock();
        let (owner, priority) = if let Some(selected) = *victim {
            selected
        } else {
            let Some(owner) = st.competing_bulk_owner(incoming, priority) else {
                return false;
            };
            *victim = Some((owner, priority));
            (owner, priority)
        };
        st.reclaim_bulk_from_with(owner, priority, None, false)
    }
    pub(super) fn admit_received_frame(
        &self,
        side: RouterSideId,
        bytes: &[u8],
    ) -> TelemetryResult<()> {
        self.admit_received_frame_with_view(side, bytes, None)
    }

    // Reuse only the view parsed in this ingress call. Queue dispatch still
    // re-parses the admitted bytes and current route/schema state.
    pub(super) fn admit_received_frame_with_view(
        &self,
        side: RouterSideId,
        bytes: &[u8],
        view: Option<&wire_format::RoutingFrameInfo<'_>>,
    ) -> TelemetryResult<()> {
        if !crate::memory_admission::has_probe() {
            return Ok(());
        }
        #[cfg(any(feature = "std", feature = "fair-admission"))]
        let mut fair_victim = None;
        if crate::memory_admission::supports_work_kinds()
            && self.cached_transit_ready(side, bytes, view)?
        {
            let result = crate::memory_admission::check_cached_transit(bytes.len());
            let result = {
                let mut result = result;
                while matches!(result, Err(TelemetryError::Io("memory pressure")))
                    && self.state.lock().reclaim_codec_metadata()
                {
                    result = crate::memory_admission::check_cached_transit(bytes.len());
                }
                result
            };

            #[cfg(any(feature = "std", feature = "fair-admission"))]
            let result = {
                let mut result = result;
                while matches!(result, Err(TelemetryError::Io("memory pressure"))) {
                    if !self.reclaim_for_receive(bytes, &mut fair_victim) {
                        break;
                    }
                    result = crate::memory_admission::check_cached_transit(bytes.len());
                }
                result
            };
            result
        } else {
            let managed = wire_format::scheduling_type(bytes)
                .is_some_and(|ty| self.is_managed_variable_type(ty));
            let mut protected = None;
            loop {
                match crate::memory_admission::check_receive_with_role(bytes, managed) {
                    Err(TelemetryError::Io("memory pressure")) => {
                        if self.state.lock().reclaim_codec_metadata() {
                            continue;
                        }

                        let protected = *protected.get_or_insert_with(|| {
                            wire_format::peek_routing_frame_info_unchecked(bytes)
                                .ok()
                                .is_some_and(|frame| {
                                    managed
                                        || message_priority(frame.envelope.ty) >= 200
                                        || crate::small_frozen_control(
                                            frame.envelope.ty,
                                            frame.envelope.target_senders().len(),
                                            frame.envelope.wire_shape,
                                        )
                                })
                        });
                        if !protected {
                            #[cfg(any(feature = "std", feature = "fair-admission"))]
                            if self.reclaim_for_receive(bytes, &mut fair_victim) {
                                continue;
                            }
                            return Err(TelemetryError::Io("memory pressure"));
                        }
                        // Queue priority cannot help before the wire copy is
                        // admitted. Reclaim bulk payloads, preserving control
                        // traffic and every learned route/schema.
                        let mut st = self.state.lock();
                        let reclaimed = st
                            .lower_priority_shared_queue(199)
                            .is_some_and(|queue| st.pop_shared_queue_item(queue));
                        if !reclaimed {
                            return Err(TelemetryError::Io("memory pressure"));
                        }
                    }
                    result => return result,
                }
            }
        }
    }

    pub(super) fn consume_known_packed_discovery(
        &self,
        side: RouterSideId,
        bytes: &[u8],
    ) -> TelemetryResult<bool> {
        // Ordinary telemetry pays one bounded type peek, not a parse for each
        // discovery subtype. Side ingress verified the CRC; the selected
        // consumer checks shape.
        let result = match wire_format::scheduling_type(bytes) {
            #[cfg(not(feature = "std"))]
            Some(crate::DataType::DiscoverySchema) => self.consume_known_packed_schema(side, bytes),
            Some(crate::DataType::DiscoveryTopology) => {
                self.consume_known_packed_topology(side, bytes)
            }
            Some(crate::DataType::DiscoveryAddress) => {
                match wire_format::peek_plain_discovery_payload_unchecked(
                    bytes,
                    crate::DataType::DiscoveryAddress,
                ) {
                    Ok(Some((address, payload))) => {
                        self.refresh_peer_liveness(side, address);
                        self.refresh_known_address_payload(payload, side, address)
                            .map(|known| known && self.cfg.role.local_services())
                    }
                    Ok(None) => Ok(false),
                    Err(error) => Err(error),
                }
            }
            _ => Ok(false),
        };
        if result.is_err() {
            // Preserve the existing header-level liveness behavior on rejected
            // payloads. A failed CRC never gets here: ingress rejects it first.
            let _ = self.refresh_ingress_peer_liveness(side, bytes);
        }
        result
    }
}
