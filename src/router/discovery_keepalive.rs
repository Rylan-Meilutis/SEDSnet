//! Discovery liveness refresh, hop alias reconciliation and pressure keepalives.

use super::*;

impl Router {
    pub(super) fn refresh_known_discovery_liveness(
        &self,
        pkt: &Packet,
        side: RouterSideId,
    ) -> TelemetryResult<bool> {
        if pkt.data_type() == crate::DataType::DiscoveryAddress {
            return self.refresh_known_address_payload(
                pkt.payload(),
                side,
                sender_address_u32(pkt.sender()),
            );
        }
        if pkt.data_type() == crate::DataType::DiscoveryTopology {
            // No decoded graph or retained-side clone is needed for a retry
            // whose payload already describes precisely the retained state.
            // Keep changed topology behind the full admission guard.
            crate::memory_admission::check(512, 128)?;
            let now = self.clock.now_ms();
            let mut st = self.state.lock();
            let canonical = Self::canonical_sender_locked(&st, pkt.sender());
            let Some(route) = st.discovery_routes.get_mut(&side) else {
                return Ok(false);
            };
            let Some(peer) = route.announcers.get_mut(canonical.as_str()) else {
                return Ok(false);
            };
            let Some(full) =
                discovery::topology_payload_matches_retained(pkt.payload(), &peer.topology_boards)
            else {
                return Ok(false);
            };
            peer.has_full_topology |= full;
            peer.observe_hop_local(now);
            peer.last_seen_ms = now;
            route.last_seen_ms = route.last_seen_ms.max(now);
            return Ok(true);
        }
        if pkt.data_type() != crate::DataType::DiscoveryAnnounce || !pkt.payload().is_empty() {
            return Ok(false);
        }
        crate::memory_admission::check(512, 128)?;
        let now = self.clock.now_ms();
        let mut st = self.state.lock();
        let canonical = Self::canonical_sender_locked(&st, pkt.sender());
        let Some(route) = st.discovery_routes.get_mut(&side) else {
            return Ok(false);
        };
        let Some(peer) = route.announcers.get_mut(canonical.as_str()) else {
            return Ok(false);
        };
        peer.observe_hop_local(now);
        peer.last_seen_ms = now;
        route.last_seen_ms = route.last_seen_ms.max(now);
        Ok(true)
    }

    pub(super) fn refresh_known_address_payload(
        &self,
        payload: &[u8],
        side: RouterSideId,
        observed_source: u32,
    ) -> TelemetryResult<bool> {
        let ad = discovery::decode_address_view(payload)?;
        let now = self.clock.now_ms();
        let mut st = self.state.lock();
        let link_local = st
            .sides
            .get(side)
            .and_then(|entry| entry.as_ref())
            .is_some_and(|entry| entry.opts.link_local_enabled);
        {
            let Some(entry) = st.address_book.get(ad.hostname) else {
                return Ok(false);
            };
            if entry.address != ad.address
                || entry.requested_address != ad.requested_address
                || entry.mode != Self::address_mode_from_code(ad.mode, ad.requested_address)
                || entry.owner_hash != ad.owner_hash
            {
                return Ok(false);
            }
            if entry.birth_ms != ad.birth_ms
                && st.address_book.iter().any(|(hostname, other)| {
                    hostname.as_str() != ad.hostname
                        && [ad.address, ad.requested_address].iter().any(|candidate| {
                            *candidate != 0
                                && (other.address == *candidate
                                    || other.requested_address == *candidate)
                        })
                })
            {
                // Birth time participates in collision arbitration. Reuse an
                // incarnation only when the unchanged owner has no contender;
                // contested addresses retain the transactional admission path.
                return Ok(false);
            }
        }
        let binding = Self::side_ref(&st, side)?.tx_handler.clone();
        let sender = ad.hostname;
        let Some(route) = st.discovery_routes.get_mut(&side) else {
            return Ok(false);
        };
        let Some(peer) = route.announcers.get_mut(sender) else {
            return Ok(false);
        };
        if peer.advertised_address != Some(ad.address)
            || !ad
                .endpoints()
                .filter(|ep| link_local || !ep.is_link_local_only())
                .eq(peer.advertised_reachable.iter().copied())
            || !ad.sources().eq(peer
                .advertised_reachable_timesync_sources
                .iter()
                .map(String::as_str))
            || !ad
                .variables()
                .eq(peer.reachable_network_variables.iter().copied())
            || peer.link_capabilities != Some(ad.link_capabilities)
        {
            return Ok(false);
        }
        // A liveness update cannot add ownership, change identity, or enlarge
        // discovery state. Leave new/changed summaries behind the full guard.
        peer.last_seen_ms = now;
        route.last_seen_ms = route.last_seen_ms.max(now);
        if let Some(entry) = st.address_book.get_mut(ad.hostname) {
            // A known, uncontested owner can restart without cloning its
            // unchanged route/schema snapshot. Record the new incarnation.
            entry.birth_ms = ad.birth_ms;
            entry.last_seen_ms = now;
        }
        Self::reconcile_unresolved_hop_alias_locked(
            &mut st,
            side,
            (ad.hostname, ad.address, ad.owner_hash),
            observed_source,
            now,
            &binding,
        );
        {
            drop(st);
            self.note_payload_codec_address(side, payload, true);
        }
        Ok(true)
    }

    pub(super) fn reconcile_unresolved_hop_alias_locked(
        st: &mut RouterInner,
        side: RouterSideId,
        identity: (&str, u32, u64),
        observed_source: u32,
        now: u64,
        binding: &RouterTxHandlerFn,
    ) {
        let (hostname, address, owner) = identity;
        if !Self::side_ref(st, side)
            .is_ok_and(|entry| Self::same_control_side_owner(&entry.tx_handler, binding))
        {
            return;
        }
        // Existing address protocol recognizes both assigned identities and
        // stable compact hashes, with assigned-address/collision precedence.
        if Self::hostname_for_address_borrowed_locked(st, observed_source) != Some(hostname) {
            return;
        }
        if !st.address_book.get(hostname).is_some_and(|entry| {
            entry.hostname.as_ref() == hostname
                && entry.address == address
                && entry.owner_hash == owner
        }) {
            return;
        }
        if st.address_book.values().any(|entry| {
            entry.address == address
                && (entry.hostname.as_ref() != hostname || entry.owner_hash != owner)
        }) || (st.local_address.address == address
            && (st.local_address.hostname.as_ref() != hostname
                || st.local_address.owner_hash != owner))
        {
            return;
        }
        // Decimal lookup key only; this is not a new wire encoding. At most
        // 6 prefix + 10 u32 digits, no allocator or registry/clock call.
        let mut key = [0u8; 16];
        key[..6].copy_from_slice(b"@addr:");
        let mut first = 16;
        let mut value = address;
        loop {
            first -= 1;
            key[first] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        let digits = 16 - first;
        key.copy_within(first..16, 6);
        let alias = core::str::from_utf8(&key[..6 + digits]).expect("ASCII numeric alias");
        if alias == hostname {
            return;
        }
        let Some(route) = st.discovery_routes.get_mut(&side) else {
            return;
        };
        let Some((valid, observed_at)) = route
            .announcers
            .get(alias)
            .map(|peer| (peer.has_hop_local_evidence, peer.last_hop_local_ms))
        else {
            return;
        };
        if !valid {
            return;
        }
        let Some(canonical) = route.announcers.get_mut(hostname) else {
            return;
        };
        let alias_age = now.wrapping_sub(observed_at);
        let canonical_age = now.wrapping_sub(canonical.last_hop_local_ms);
        // A real concurrent advertisement may be newer than the Address's
        // captured now; never replace that independent newer observation.
        let canonical_after_capture = canonical.last_hop_local_ms != now
            && canonical.last_hop_local_ms.wrapping_sub(now) <= DISCOVERY_ROUTE_TTL_MS;
        if !canonical.has_hop_local_evidence
            || (!canonical_after_capture && alias_age < canonical_age)
        {
            canonical.has_hop_local_evidence = true;
            canonical.last_hop_local_ms = observed_at;
        }
        // Keep every logical alias route/topology/schema field. Only physical
        // evidence moves to the exact identity which has now been validated.
        route
            .announcers
            .get_mut(alias)
            .expect("same owner retains alias")
            .has_hop_local_evidence = false;
    }

    pub(super) fn queue_pressure_keepalives(
        &self,
        requested_side: Option<RouterSideId>,
    ) -> TelemetryResult<()> {
        let now = self.clock.now_ms();
        let sender = self.sender_arc();
        crate::memory_admission::check(
            256 + sender.len().saturating_mul(4),
            sender.len().max(256),
        )?;
        let side_count = self.state.lock().sides.len();
        for side in 0..side_count {
            let due = {
                let st = self.state.lock();
                requested_side.is_none_or(|wanted| wanted == side)
                    && st.sides[side].is_some()
                    && self.route_allowed_locked(
                        &st,
                        None,
                        Some(crate::DataType::DiscoveryAnnounce),
                        side,
                    )
                    && st
                        .discovery_side_throttle
                        .get(&side)
                        .is_none_or(|throttle| now >= throttle.next_ping_ms)
            };
            if !due {
                continue;
            }
            // Propagate newly learned reachability even when the full topology
            // cannot fit. Build only a split-horizon summary, never a graph.
            let summary = {
                let st = self.state.lock();
                let extra = st
                    .discovery_routes
                    .iter()
                    .filter(|(id, _)| **id != side)
                    .fold(0usize, |total, (_, route)| {
                        total
                            .saturating_add(route.reachable.len().saturating_mul(32))
                            .saturating_add(
                                route.reachable_network_variables.len().saturating_mul(32),
                            )
                            .saturating_add(
                                route
                                    .reachable_timesync_sources
                                    .iter()
                                    .map(|source| source.len().saturating_add(32).saturating_mul(4))
                                    .sum::<usize>(),
                            )
                    });
                if crate::memory_admission::check(4096usize.saturating_add(extra), 2048).is_ok() {
                    let opts = st.sides[side].as_ref().expect("checked above").opts.clone();
                    let mut endpoints = self.local_discovery_endpoints(&st);
                    let mut variables =
                        self.advertised_network_variables_for_link_locked(&st, now, Some(side));
                    let mut sources = self.local_discovery_timesync_sources(now);
                    for (&route_side, route) in &st.discovery_routes {
                        if route_side == side {
                            continue;
                        }
                        for peer in route.announcers.values() {
                            if now.saturating_sub(peer.last_seen_ms) <= DISCOVERY_ROUTE_TTL_MS {
                                endpoints.extend(peer.reachable.iter().copied());
                                sources.extend(peer.reachable_timesync_sources.iter().cloned());
                            }
                        }
                    }
                    endpoints.retain(|ep| {
                        !discovery::is_discovery_endpoint(*ep)
                            && (opts.link_local_enabled || !ep.is_link_local_only())
                    });
                    crate::small_sort::sort(&mut endpoints);
                    endpoints.dedup();
                    crate::small_sort::sort(&mut variables);
                    variables.dedup();
                    crate::small_sort::sort(&mut sources);
                    sources.dedup();
                    Some((
                        endpoints,
                        variables,
                        sources,
                        self.side_link_capabilities(&opts),
                    ))
                } else {
                    None
                }
            };
            let pkt = if let Some((endpoints, variables, sources, capabilities)) = summary {
                let address = self.local_address_advertisement(
                    endpoints,
                    variables,
                    sources,
                    capabilities,
                    discovery::ADDRESS_STATE_REQUEST,
                );
                discovery::build_discovery_address(sender.as_ref(), now, &address)?
            } else {
                discovery::build_discovery_announce(sender.as_ref(), now, &[])?
            };
            self.emit_internal_tx(
                RouterTxItem::ToSide {
                    src: None,
                    dst: side,
                    data: RouterItem::Packet(pkt),
                },
                true,
                true,
            )?;
            self.state
                .lock()
                .discovery_side_throttle
                .entry(side)
                .or_default()
                .next_ping_ms = now.saturating_add(discovery::DISCOVERY_SLOW_INTERVAL_MS);
        }
        Ok(())
    }

    pub(super) fn emit_discovery_snapshot(
        &self,
        called_from_queue: bool,
        include_schema: bool,
        include_topology: bool,
        skip_in_flight_sides: bool,
    ) -> TelemetryResult<()> {
        self.emit_discovery_snapshot_on_side(
            called_from_queue,
            include_schema,
            include_topology,
            skip_in_flight_sides,
            None,
        )
    }

    pub(super) fn emit_discovery_snapshot_on_side(
        &self,
        called_from_queue: bool,
        include_schema: bool,
        include_topology: bool,
        skip_in_flight_sides: bool,
        requested_side: Option<RouterSideId>,
    ) -> TelemetryResult<()> {
        self.emit_discovery_snapshot_on_side_claimed(
            called_from_queue,
            include_schema,
            include_topology,
            skip_in_flight_sides,
            requested_side,
            None,
        )
    }
}
