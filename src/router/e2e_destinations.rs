//! End-to-end reliable TX tracking and discovered destination selection.

use super::*;

impl Router {
    pub(super) fn remember_end_to_end_reliable_tx_locked(st: &mut RouterInner, packet_id: u64) {
        let cap = runtime_reliable_max_end_to_end_pending().max(1);
        st.end_to_end_reliable_tx_order
            .retain(|id| st.end_to_end_reliable_tx.contains_key(id) && *id != packet_id);
        while st.end_to_end_reliable_tx_order.len() >= cap {
            if let Some(oldest) = st.end_to_end_reliable_tx_order.pop_front() {
                st.end_to_end_reliable_tx.remove(&oldest);
            } else {
                break;
            }
        }
        st.end_to_end_reliable_tx_order.push_back(packet_id);
    }

    pub(super) fn expected_end_to_end_destinations_locked(
        &self,
        st: &RouterInner,
        data: &RouterItem,
        exclude: Option<RouterSideId>,
        managed: bool,
        resolve_proxy_segment: bool,
    ) -> TelemetryResult<OrdMap<u64, RouterSideId>> {
        let (eps, ty) = self.item_route_info(data)?;
        // A newly resolved proxy subtree must not wait for its original
        // publisher: self-originated echoes are intentionally not delivered.
        // Existing frozen cohorts are never rewritten. Ambiguous/unresolved
        // compact senders remove no candidate; do not guess from a 32-bit hash.
        let original_publisher = if resolve_proxy_segment {
            match data {
                RouterItem::Packet(packet) => {
                    if let Some(address) = packet
                        .sender()
                        .strip_prefix("@addr:")
                        .and_then(|value| value.parse::<u32>().ok())
                    {
                        Self::hostname_for_address_borrowed_locked(st, address)
                            .map(Self::sender_hash)
                    } else {
                        Some(Self::sender_hash(packet.sender()))
                    }
                }
                RouterItem::Packed(bytes) => {
                    let address = crate::shared_bytes::with_slice(bytes, |view| {
                        wire_format::peek_routing_envelope_unchecked(view)
                            .map(|envelope| envelope.source_address)
                    })??;
                    Self::hostname_for_address_borrowed_locked(st, address).map(Self::sender_hash)
                }
            }
        } else {
            None
        };

        // A targeted proxy creates a separate downstream contract. All other
        // dispatch/retry planning must retain the existing frozen owner set.
        let frozen_targets = if resolve_proxy_segment {
            wire_format::TargetSenderSet::Hashes(&[])
        } else {
            match data {
                RouterItem::Packet(packet) => {
                    wire_format::TargetSenderSet::Hashes(packet.wire_target_senders())
                }
                RouterItem::Packed(bytes) => {
                    wire_format::peek_routing_envelope_unchecked(bytes)?.target_sender_set()
                }
            }
        };
        let now_ms = self.clock.now_ms();
        let restrict_link_local = Self::endpoints_are_link_local_only(&eps);
        /* Managed-variable ownership is advertised independently from normal
         * endpoint handlers.  Using topology-board endpoint overlap here can
         * silently narrow a variable update to one segment once detailed
         * topology arrives (for example a state type that is a conventional
         * endpoint on one segment but only a managed variable on another).
         * Freeze one destination contract per advertising segment instead;
         * its announcer is the segment router that can ACK and replicate the
         * value to the owners behind it. */
        if managed || st.is_managed_variable(ty.as_u32()) {
            let mut out = OrdMap::new();
            for (&side, route) in st.discovery_routes.iter() {
                if Some(side) == exclude {
                    continue;
                }
                if now_ms.saturating_sub(route.last_seen_ms) > DISCOVERY_ROUTE_TTL_MS {
                    continue;
                }
                let Some(side_ref) = st.sides.get(side).and_then(Option::as_ref) else {
                    continue;
                };
                if restrict_link_local && !side_ref.opts.link_local_enabled {
                    continue;
                }
                if !self.route_allowed_locked(st, exclude, Some(ty), side) {
                    continue;
                }
                for (sender_id, sender_state) in route.announcers.iter() {
                    if now_ms.saturating_sub(sender_state.last_seen_ms) > DISCOVERY_ROUTE_TTL_MS
                        || !sender_state.reachable_network_variables.contains(&ty)
                        || !self.is_end_to_end_destination_sender(sender_id)
                        || original_publisher == Some(Self::sender_hash(sender_id))
                    {
                        continue;
                    }
                    let owner = Self::sender_hash(sender_id);
                    if !frozen_targets.is_empty() && !frozen_targets.contains(owner) {
                        continue;
                    }
                    out.insert(owner, side);
                    if out.len() >= runtime_reliable_max_end_to_end_pending().max(1) {
                        return Ok(out);
                    }
                }
            }
            return Ok(out);
        }
        let prefer_best_overlap =
            is_reliable_type(ty) && Self::reliable_control_target_packet_id(data)?.is_none();
        let scoring_eps = self.preferred_scoring_endpoints(&eps, prefer_best_overlap);
        let mut best_overlap = 0usize;
        let limit = runtime_reliable_max_end_to_end_pending().max(1);
        let mut out = OrdMap::new();
        for (&side, route) in st.discovery_routes.iter() {
            if Some(side) == exclude {
                continue;
            }
            if now_ms.saturating_sub(route.last_seen_ms) > DISCOVERY_ROUTE_TTL_MS {
                continue;
            }
            let Some(side_ref) = st.sides.get(side).and_then(Option::as_ref) else {
                continue;
            };
            if restrict_link_local && !side_ref.opts.link_local_enabled {
                continue;
            }
            if !self.route_allowed_locked(st, exclude, Some(ty), side) {
                continue;
            }
            for sender_state in route.announcers.values() {
                if now_ms.saturating_sub(sender_state.last_seen_ms) > DISCOVERY_ROUTE_TTL_MS {
                    continue;
                }
                for board in sender_state.topology_boards.iter() {
                    if !self.is_end_to_end_destination_sender(&board.sender_id)
                        || original_publisher == Some(Self::sender_hash(&board.sender_id))
                    {
                        continue;
                    }
                    let owner = Self::sender_hash(&board.sender_id);
                    if !frozen_targets.is_empty() && !frozen_targets.contains(owner) {
                        continue;
                    }
                    let overlap = Self::endpoint_overlap_count(
                        board.reachable_endpoints.iter().copied(),
                        &scoring_eps,
                    );
                    if overlap > 0 {
                        if prefer_best_overlap {
                            if overlap < best_overlap {
                                continue;
                            }
                            if overlap > best_overlap {
                                out.clear();
                                best_overlap = overlap;
                            }
                            // Keep only the first bounded cohort at the best
                            // score. Later higher scores replace it; no second
                            // candidate vector or allocation pass is needed.
                            if out.len() >= limit {
                                continue;
                            }
                        }
                        out.insert(owner, side);
                        if !prefer_best_overlap && out.len() >= limit {
                            return Ok(out);
                        }
                    }
                }
            }
        }

        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn discovered_route_candidates_locked(
        &self,
        st: &RouterInner,
        exclude: Option<RouterSideId>,
        ty: DataType,
        eps: &[DataEndpoint],
        target_senders: wire_format::TargetSenderSet<'_>,
        prefer_nonlocal: bool,
        preferred_timesync_source: Option<&str>,
    ) -> Vec<DiscoveryCandidateMatch> {
        let restrict_link_local = Self::endpoints_are_link_local_only(eps);
        let now_ms = self.clock.now_ms();
        let scoring_eps = self.preferred_scoring_endpoints(eps, prefer_nonlocal);
        let has_variable_owner = st.discovery_routes.iter().any(|(&side, route)| {
            exclude != Some(side)
                && now_ms.saturating_sub(route.last_seen_ms) <= DISCOVERY_ROUTE_TTL_MS
                && route.reachable_network_variables.contains(&ty)
        });
        let mut out = Vec::new();
        let mut unique_endpoint_fallbacks = Vec::new();

        for (&side, route) in st.discovery_routes.iter() {
            if exclude == Some(side)
                || now_ms.saturating_sub(route.last_seen_ms) > DISCOVERY_ROUTE_TTL_MS
            {
                continue;
            }
            if restrict_link_local
                && st
                    .sides
                    .get(side)
                    .and_then(|s| s.as_ref())
                    .map(|s| !s.opts.link_local_enabled)
                    .unwrap_or(true)
            {
                continue;
            }
            if !self.route_allowed_locked(st, exclude, Some(ty), side) {
                continue;
            }
            if !target_senders.is_empty()
                && !Self::side_matches_target_senders_locked(st, side, target_senders, now_ms)
            {
                if scoring_eps
                    .iter()
                    .copied()
                    .any(|ep| route.reachable.contains(&ep))
                {
                    unique_endpoint_fallbacks.push(side);
                }
                continue;
            }
            if !target_senders.is_empty() {
                out.push(DiscoveryCandidateMatch {
                    side,
                    overlap: usize::MAX,
                });
                continue;
            }
            if has_variable_owner {
                if route.reachable_network_variables.contains(&ty) {
                    out.push(DiscoveryCandidateMatch {
                        side,
                        overlap: usize::MAX,
                    });
                }
                continue;
            }
            if preferred_timesync_source
                .is_some_and(|source| route.reachable_timesync_sources.iter().any(|s| s == source))
            {
                out.push(DiscoveryCandidateMatch {
                    side,
                    overlap: usize::MAX,
                });
                continue;
            }
            let overlap =
                Self::endpoint_overlap_count(route.reachable.iter().copied(), &scoring_eps);
            if overlap > 0 {
                out.push(DiscoveryCandidateMatch { side, overlap });
            }
        }
        if !target_senders.is_empty() && out.is_empty() && unique_endpoint_fallbacks.len() == 1 {
            out.push(DiscoveryCandidateMatch {
                side: unique_endpoint_fallbacks[0],
                overlap: usize::MAX,
            });
        }
        out
    }

    /// Remove reflected discovery routes when another side advertises a
    /// shorter topology path to the destination endpoint. A multi-side Router
    /// must make this choice before adaptive weighting; otherwise an endpoint
    /// learned directly and through a remote bridge can be sent down either
    /// side with equal probability.
    pub(super) fn retain_shortest_discovery_candidates_locked(
        st: &RouterInner,
        matches: &mut Vec<DiscoveryCandidateMatch>,
        endpoints: &[DataEndpoint],
        target_senders: wire_format::TargetSenderSet<'_>,
        now_ms: u64,
    ) {
        if matches.len() <= 1 || endpoints.is_empty() {
            return;
        }

        let route_distance = |side: RouterSideId, target_sender: Option<u64>| -> Option<usize> {
            let route = st.discovery_routes.get(&side)?;
            route
                .announcers
                .iter()
                .filter(|(_, state)| {
                    now_ms.saturating_sub(state.last_seen_ms) <= DISCOVERY_ROUTE_TTL_MS
                })
                .filter_map(|(announcer, state)| {
                    let is_target = |board: &TopologyBoardNode| {
                        target_sender
                            .map(|target| Self::sender_hash(&board.sender_id) == target)
                            .unwrap_or_else(|| {
                                endpoints
                                    .iter()
                                    .any(|endpoint| board.reachable_endpoints.contains(endpoint))
                            })
                    };
                    // Targets are already owned by the topology snapshot. Avoid
                    // allocating a second set of their borrowed names.
                    if !state.topology_boards.iter().any(is_target) {
                        return if let Some(target) = target_sender {
                            state
                                .topology_boards
                                .iter()
                                .any(|board| Self::sender_hash(&board.sender_id) == target)
                                .then_some(usize::MAX / 2)
                        } else {
                            state
                                .reachable
                                .iter()
                                .any(|endpoint| endpoints.contains(endpoint))
                                .then_some(usize::MAX / 2)
                        };
                    }

                    let mut visited: OrdSet<&str> = OrdSet::new();
                    let mut pending = VecDeque::from([(announcer.as_str(), 0usize)]);
                    while let Some((sender, distance)) = pending.pop_front() {
                        if !visited.insert(sender) {
                            continue;
                        }
                        for board in state.topology_boards.iter() {
                            if board.sender_id == sender {
                                if is_target(board) {
                                    return Some(distance);
                                }
                                for peer in &board.connections {
                                    if !visited.contains(peer.as_str()) {
                                        pending.push_back((peer.as_str(), distance + 1));
                                    }
                                }
                            } else if board.connections.iter().any(|peer| peer == sender)
                                && !visited.contains(board.sender_id.as_str())
                            {
                                pending.push_back((board.sender_id.as_str(), distance + 1));
                            }
                        }
                    }
                    None
                })
                .min()
        };

        let route_targets = target_senders
            .iter()
            .map(Some)
            .chain(core::iter::once(None).filter(|_| target_senders.is_empty()));
        let mut selected = OrdSet::new();
        for target in route_targets {
            let distances: Vec<(RouterSideId, usize)> = matches
                .iter()
                .filter_map(|candidate| {
                    route_distance(candidate.side, target)
                        .map(|distance| (candidate.side, distance))
                })
                .collect();
            let Some(best) = distances.iter().map(|(_, distance)| *distance).min() else {
                continue;
            };
            selected.extend(
                distances
                    .into_iter()
                    .filter(|(_, distance)| *distance == best)
                    .map(|(side, _)| side),
            );
        }
        if !selected.is_empty() {
            matches.retain(|candidate| selected.contains(&candidate.side));
        }
    }

    /// Distinct endpoint roles are multicast destinations, not interchangeable
    /// paths. Pick one shortest path per role and reuse an already selected side
    /// when it covers that role; adaptive choice remains within redundant paths.
    pub(super) fn select_endpoint_role_sides_locked(
        &self,
        st: &mut RouterInner,
        exclude: Option<RouterSideId>,
        endpoints: &[DataEndpoint],
        matches: &[DiscoveryCandidateMatch],
        now_ms: u64,
        hint: FrameHint<'_>,
    ) -> Vec<RouterSideId> {
        let mut selected = Vec::new();
        for endpoint in endpoints {
            let mut candidates: Vec<_> = matches
                .iter()
                .copied()
                .filter(|candidate| {
                    st.discovery_routes
                        .get(&candidate.side)
                        .is_some_and(|route| route.reachable.contains(endpoint))
                })
                .collect();
            Self::retain_shortest_discovery_candidates_locked(
                st,
                &mut candidates,
                core::slice::from_ref(endpoint),
                wire_format::TargetSenderSet::Hashes(&[]),
                now_ms,
            );
            if candidates
                .iter()
                .any(|candidate| selected.contains(&candidate.side))
            {
                continue;
            }
            let sides = self.apply_route_selection_locked(
                st,
                exclude,
                candidates
                    .into_iter()
                    .map(|candidate| candidate.side)
                    .collect(),
                RouteSelectionOrigin::Discovered(hint),
            );
            for side in sides {
                if !selected.contains(&side) {
                    selected.push(side);
                }
            }
        }
        selected
    }

    pub(super) fn select_discovered_candidate_sides_locked(
        &self,
        st: &mut RouterInner,
        packet: (&RouterItem, DataType),
        exclude: Option<RouterSideId>,
        target_senders: wire_format::TargetSenderSet<'_>,
        prefer_best_overlap: bool,
        matches: Vec<DiscoveryCandidateMatch>,
    ) -> Vec<RouterSideId> {
        let (data, ty) = packet;
        // A frame naming several destinations fans out to every candidate
        // side (each may lead to a different one). Every candidate reaches a
        // single named destination: they are redundant paths and the
        // scheduler picks (receipts and replays recover a loss; a copy per
        // path saturates the slower one).
        let discovered_origin = if Self::has_typed_route_overrides_locked(st, exclude, ty)
            || !target_senders.skip(1).is_empty()
            || (!self.cfg.role.local_services() && is_reliable_type(ty))
        {
            RouteSelectionOrigin::Flood
        } else {
            RouteSelectionOrigin::Discovered(FrameHint::of(data, ty))
        };

        let mut matches = matches;
        if matches.iter().any(|m| m.overlap == usize::MAX) {
            matches.retain(|m| m.overlap == usize::MAX);
        }

        let selected: Vec<RouterSideId> = if prefer_best_overlap {
            let best_overlap = matches.iter().map(|m| m.overlap).max().unwrap_or(0);
            matches
                .into_iter()
                .filter(|m| m.overlap == best_overlap)
                .map(|m| m.side)
                .collect()
        } else {
            matches.into_iter().map(|m| m.side).collect()
        };

        let selected = if st.forwarded_receipts.is_some() && is_reliable_type(ty) {
            self.filter_end_to_end_satisfied_sides_locked(
                st,
                data,
                selected,
                &self
                    .item_route_info(data)
                    .map(|info| info.0)
                    .unwrap_or_default(),
                ty,
            )
        } else {
            selected
        };

        // Replicated managed state follows its advertised owner contract.
        // Ordinary application types use the same route selection regardless
        // of their configured names.
        let has_distributed_variable_owners = selected.iter().any(|side| {
            st.discovery_routes
                .get(side)
                .is_some_and(|route| route.reachable_network_variables.contains(&ty))
        });
        if has_distributed_variable_owners {
            selected
        } else {
            self.apply_route_selection_locked(st, exclude, selected, discovered_origin)
        }
    }

    pub(super) fn note_end_to_end_acked_destination_locked(
        st: &mut RouterInner,
        packet_id: u64,
        sender_hash: u64,
    ) {
        let cache = st
            .forwarded_receipts
            .get_or_insert_with(|| Box::new(ForwardedReceiptCache::default()));
        let entry_cap = crate::config::runtime_reliable_max_end_to_end_ack_cache().max(1);
        cache
            .order
            .retain(|id| cache.destinations.contains_key(id) && *id != packet_id);
        while cache.order.len() >= entry_cap {
            if let Some(oldest) = cache.order.pop_front() {
                cache.destinations.remove(&oldest);
                cache.replays.remove(&oldest);
            } else {
                break;
            }
        }
        cache.order.push_back(packet_id);

        let acked = cache.destinations.entry(packet_id).or_default();
        let sender_cap = crate::config::runtime_reliable_max_end_to_end_pending().max(1);
        if acked.len() < sender_cap || acked.contains(&sender_hash) {
            acked.insert(sender_hash);
        }
    }
}
