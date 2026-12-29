//! Learning topology from received discovery packets.

use super::*;

impl Router {
    // `handled` reports a locally emitted authoritative value, not whether a
    // fully decoded GET was admitted as a bounded network subscription.
    pub(super) fn learn_discovery_packet_with_get_admission(
        &self,
        pkt: &Packet,
        src: Option<RouterSideId>,
        called_from_queue: bool,
        get_admitted: &mut bool,
    ) -> TelemetryResult<bool> {
        *get_admitted = false;
        if !discovery::is_discovery_type(pkt.data_type()) {
            return Ok(false);
        }
        let Some(side) = src else {
            return Ok(true);
        };
        self.note_payload_codec_packet(side, pkt, false);
        if self.refresh_known_discovery_liveness(pkt, side)? {
            return Ok(true);
        }
        #[cfg(not(feature = "std"))]
        if pkt.data_type() == crate::DataType::DiscoverySchema {
            self.merge_schema_changes(pkt.payload())?;
            self.note_schema_received(side, pkt.sender());
            return Ok(true);
        }
        if pkt.data_type() == DataType::DiscoverySchemaRequest {
            if let Some(targets) = discovery::schema_request_targets(pkt.payload()) {
                let assigned = self.state.lock().local_address.address;
                let legacy = sender_address_u32(self.sender_arc().as_ref());
                if !(0..targets.len() / 4).any(|index| {
                    let bytes = &targets[index * 4..index * 4 + 4];
                    let address =
                        u32::from_le_bytes(bytes.try_into().expect("validated address width"));
                    address == assigned || address == legacy
                }) {
                    // Exclusion only affects THIS request; an accepted pending/inflight
                    // generation and its retained owner are deliberately untouched.
                    return Ok(true);
                }
            }
            self.state
                .lock()
                .discovery_side_throttle
                .entry(side)
                .or_default()
                .set_schema_response_pending(true);
            self.poll_schema_response_on_side(side)?;
            return Ok(true);
        }
        // A compact address summary does not clone the complete topology or
        // schema. Account for its ingress-side aggregates instead; charging
        // every new peer for a full snapshot can prevent restart recovery.
        if matches!(
            pkt.data_type(),
            DataType::DiscoveryTopologyRequest | DataType::DiscoverySchemaRequest
        ) {
            crate::memory_admission::check(1024, 256)?;
            // A requesting peer may have restarted with an empty RX dictionary.
            // Its identity and routes need not change. Refresh only this link
            // so the next data/state report is immediately self-describing;
            // retain RX dictionaries and all learned topology.
            if let Some(transport) = self.state.lock().side_transport.get_mut(&side) {
                transport.refresh_transmit_header_templates();
            }
        }
        if matches!(
            pkt.data_type(),
            DataType::DiscoveryTopologyRequest | DataType::DiscoverySchemaRequest
        ) {
            let now_ms = self.clock.now_ms();
            {
                let mut st = self.state.lock();
                if Self::prune_discovery_routes_locked(&mut st, now_ms) {
                    self.reconcile_end_to_end_reliable_destinations_locked(&mut st)?;
                    Self::note_discovery_topology_change_locked(&mut st, now_ms);
                }
                let throttle = st.discovery_side_throttle.entry(side).or_default();
                throttle.set_has_sent_full(false);
                // A full reply cannot use the old incremental baseline. Drop
                // that derived copy before admitting its replacement scratch;
                // keep all learned routes, schemas and other links intact.
                throttle.last_topology = Vec::new();
            }
            // Do not depend on the elected master answering a forwarded request.
            // A recovering neighbor must get our retained downstream baseline
            // even before its identity is known. Reply only on its ingress link;
            // do not reset other links or broadcast application traffic.
            self.emit_discovery_snapshot_on_side(
                called_from_queue,
                pkt.data_type() == DataType::DiscoverySchemaRequest,
                true,
                false,
                Some(side),
            )?;
            return Ok(true);
        }
        let small_topology_scratch =
            if pkt.data_type() == DataType::DiscoveryTopology && pkt.payload().len() <= 128 {
                let st = self.state.lock();
                let sender = pkt
                    .sender()
                    .strip_prefix("@addr:")
                    .and_then(|value| value.parse::<u32>().ok())
                    .and_then(|address| Self::hostname_for_address_borrowed_locked(&st, address))
                    .unwrap_or(pkt.sender());
                st.discovery_routes.get(&side).and_then(|route| {
                    let peer = route.announcers.get(sender)?;
                    let mut shallow = discovery::CloneScratch::default();
                    shallow.buffer(route.reachable.len().saturating_mul(4));
                    shallow.buffer(route.reachable_network_variables.len().saturating_mul(4));
                    shallow.buffer(
                        route
                            .requested_network_variables
                            .len()
                            .saturating_mul(core::mem::size_of::<ManagedVariableSubscription>()),
                    );
                    shallow.strings(&route.reachable_timesync_sources);
                    for (name, value) in &route.announcers {
                        shallow.buffer(name.len());
                        shallow.buffer(value.reachable.len().saturating_mul(4));
                        shallow.buffer(value.advertised_reachable.len().saturating_mul(4));
                        shallow.strings(&value.reachable_timesync_sources);
                        shallow.strings(&value.advertised_reachable_timesync_sources);
                        shallow.buffer(value.reachable_network_variables.len().saturating_mul(4));
                    }
                    let entry = core::mem::size_of::<String>()
                        + crate::peer_record::allocation_bytes::<DiscoverySenderState>();
                    shallow.bytes = shallow
                        .bytes
                        .saturating_add(route.announcers.len().saturating_mul(entry));
                    shallow.largest = shallow
                        .largest
                        .max(entry.saturating_mul(11).saturating_add(128));
                    let mut deep = discovery::CloneScratch::default();
                    if discovery::topology_payload_is_incremental(pkt.payload()) {
                        deep.graph(&peer.topology_boards, pkt.payload().len() / 16);
                    }
                    Some((
                        2048usize
                            .saturating_add(shallow.bytes.saturating_mul(3))
                            .saturating_add(deep.bytes)
                            .saturating_add(pkt.payload().len().saturating_mul(4)),
                        shallow.largest.max(deep.largest).max(2048),
                    ))
                })
            } else {
                None
            };
        let retained_summary = if small_topology_scratch.is_none()
            && matches!(
                pkt.data_type(),
                DataType::DiscoveryAddress
                    | DataType::DiscoveryTopology
                    | DataType::DiscoveryAnnounce
                    | DataType::DiscoveryTimeSyncSources
                    | DataType::ManagedVariableRequest
            ) {
            self.state
                .lock()
                .discovery_routes
                .get(&side)
                .map_or(0, |route| {
                    RouterInner::discovery_route_byte_cost(side, route)
                })
        } else {
            0
        };
        let (decode_bytes, largest_block) = if let Some(scratch) = small_topology_scratch {
            scratch
        } else if pkt.data_type() == DataType::ManagedVariableRequest {
            let ty = discovery::decode_managed_variable_request(pkt)?;
            let existing = self
                .state
                .lock()
                .discovery_routes
                .get(&side)
                .is_some_and(|route| {
                    route
                        .requested_network_variables
                        .iter()
                        .any(|request| request.ty == ty)
                });
            if existing {
                (1024, 256)
            } else {
                // New subscriptions clone only this ingress summary; refreshing
                // an existing lease constructs no graph or schema definitions.
                (
                    2048usize.saturating_add(retained_summary.saturating_mul(2)),
                    retained_summary
                        .checked_next_power_of_two()
                        .unwrap_or(usize::MAX)
                        .max(1024),
                )
            }
        } else {
            let scratch = if pkt.data_type() == DataType::DiscoveryAddress {
                4096usize.saturating_add(retained_summary)
            } else {
                8192usize.saturating_add(retained_summary)
            };
            let decode_bytes = pkt
                .payload()
                .len()
                .saturating_mul(4)
                .saturating_add(scratch);
            let largest_block = pkt.payload().len().saturating_mul(2).max(2048);
            (decode_bytes, largest_block)
        };
        while let Err(err) = crate::memory_admission::check(decode_bytes, largest_block) {
            if !matches!(err, TelemetryError::Io("memory pressure")) {
                return Err(err);
            }
            let mut st = self.state.lock();
            if st.reclaim_codec_metadata() {
                continue;
            }

            let Some(victim) = st.lower_priority_shared_queue(255) else {
                return Err(err);
            };
            if !st.pop_shared_queue_item(victim) {
                return Err(err);
            }
        }
        if pkt.data_type() == DataType::DiscoveryAddress {
            let mut ad = discovery::decode_discovery_address(pkt)?;
            let identity = ad.clone();
            let mut changed = false;
            /* Packed no_std frames represent their source as @addr:N until
             * discovery resolves the address. DiscoveryAddress carries the
             * authoritative hostname in its payload, so key reachability by
             * that name immediately instead of permanently treating the
             * placeholder as a distinct router. */
            let sender_id = if ad.hostname.is_empty() {
                pkt.sender()
            } else {
                ad.hostname.as_str()
            };
            let observed_source = sender_address_u32(pkt.sender());
            let now_ms = self.clock.now_ms();
            let mut st = self.state.lock();
            let binding = Self::side_ref(&st, side)?.tx_handler.clone();
            let side_link_local_enabled = st
                .sides
                .get(side)
                .and_then(|entry| entry.as_ref())
                .map(|side_ref| side_ref.opts.link_local_enabled)
                .unwrap_or(false);
            if !side_link_local_enabled {
                ad.reachable_endpoints.retain(|ep| !ep.is_link_local_only());
            }
            let mut route = st
                .discovery_routes
                .get(&side)
                .map(DiscoverySideState::try_clone)
                .transpose()?
                .unwrap_or_default();
            let previously_reachable_network_variables = route.reachable_network_variables.clone();
            if pkt.sender() != sender_id {
                route.announcers.remove(pkt.sender());
            }
            let mut sender_state = match route.announcers.remove(sender_id) {
                Some(record) => record,
                None => crate::peer_record::try_box(DiscoverySenderState::default())?,
            };
            // DiscoveryAddress is a compact route summary. A multi-sided
            // router advertises endpoints reachable *through* it, so these
            // entries must not be attached to the announcer's topology node:
            // that would falsely claim ownership and freeze reliable packets
            // to the bridge before detailed topology arrives.
            if sender_state.advertised_address != Some(ad.address) {
                sender_state.advertised_address = Some(ad.address);
                changed = true;
            }
            if sender_state.advertised_reachable != ad.reachable_endpoints {
                sender_state.advertised_reachable = ad.reachable_endpoints;
                changed = true;
            }
            if sender_state.advertised_reachable_timesync_sources != ad.reachable_timesync_sources {
                sender_state.advertised_reachable_timesync_sources = ad.reachable_timesync_sources;
                changed = true;
            }
            if sender_state.reachable_network_variables != ad.reachable_network_variables {
                sender_state.reachable_network_variables = ad.reachable_network_variables;
                changed = true;
            }
            if sender_state.link_capabilities != Some(ad.link_capabilities) {
                self.fec_note_peer_capabilities(&mut st, side, ad.link_capabilities.flags);
                sender_state.link_capabilities = Some(ad.link_capabilities);
                changed = true;
            }
            Self::refresh_sender_topology_state(&mut sender_state);
            sender_state.last_seen_ms = now_ms;
            route.announcers.insert(sender_id.to_string(), sender_state);
            Self::recompute_discovery_side_state(&mut route);
            let newly_reachable_network_variables: Vec<DataType> = route
                .reachable_network_variables
                .iter()
                .copied()
                .filter(|ty| !previously_reachable_network_variables.contains(ty))
                .collect();
            let prepared_address = Self::prepare_address_record(&st, &identity, now_ms)?;
            st.commit_discovery_route(side, route)?;
            self.reconcile_end_to_end_reliable_destinations_locked(&mut st)?;
            if changed {
                Self::note_discovery_topology_change_locked(&mut st, self.clock.now_ms());
            }
            // A writer may have changed a managed variable while no remote
            // owner route was present. Local-only suppression correctly kept
            // that update off unrelated links, but the new owner still needs
            // the latest value. Replay only newly reachable variable types to
            // this advertising side; do not fan out or restart discovery.
            let replay: Vec<Packet> = newly_reachable_network_variables
                .iter()
                .filter(|ty| Self::managed_variable_permissions_locked(&st, **ty).write)
                .filter_map(|ty| {
                    st.local_services
                        .as_ref()?
                        .managed_variable_latest
                        .get(&ty.as_u32())
                        .and_then(|entry| entry.own_packet().cloned())
                })
                .collect();
            drop(st);
            self.ingest_prepared_address(identity, prepared_address)?;
            {
                let mut st = self.state.lock();
                Self::reconcile_unresolved_hop_alias_locked(
                    &mut st,
                    side,
                    (ad.hostname.as_str(), ad.address, ad.owner_hash),
                    observed_source,
                    now_ms,
                    &binding,
                );
            }
            self.note_payload_codec_packet(side, pkt, true);
            for value in replay {
                self.emit_internal_tx_with_priority(
                    RouterTxItem::ToSide {
                        src: None,
                        dst: side,
                        data: RouterItem::Packet(value),
                    },
                    true,
                    crate::transport_priority(DataType::ManagedVariableValue),
                    called_from_queue,
                )?;
            }
            return Ok(true);
        }
        let mut decoded_topology = if pkt.data_type() == DataType::DiscoveryTopology {
            Some(discovery::decode_discovery_topology_update(pkt)?)
        } else {
            None
        };
        let packet_sender = {
            let st = self.state.lock();
            let canonical = Self::canonical_sender_locked(&st, pkt.sender());
            if canonical != pkt.sender() {
                canonical
            } else if let Some(address) = pkt
                .sender()
                .strip_prefix("@addr:")
                .and_then(|value| value.parse::<u32>().ok())
            {
                // A compact topology frame may arrive before its reliable
                // DiscoveryAddress frame. Topology still carries stable board
                // names, so use the entry whose wire hash matches the compact
                // source address. This keeps autonomous routers keyed by name
                // even when the header omits that hostname.
                decoded_topology
                    .as_ref()
                    .and_then(|update| {
                        update
                            .boards
                            .iter()
                            .find(|board| sender_address_u32(&board.sender_id) == address)
                    })
                    .map(|board| board.sender_id.clone())
                    .unwrap_or(canonical)
            } else {
                canonical
            }
        };
        let local_sender = self.sender_arc();
        if packet_sender == local_sender.as_ref() {
            return Ok(true);
        }

        if pkt.data_type() == DataType::ManagedVariableRequest {
            let ty = discovery::decode_managed_variable_request(pkt)?;
            // A refresh request is direct evidence that this ingress segment
            // contains a subscriber for the variable. Track one bounded entry
            // per type and side rather than manufacturing a full discovery
            // announcer for every requester. This keeps later writes selective
            // without growing the topology graph or fragmenting embedded pools.
            {
                let now_ms = self.clock.now_ms();
                let mut st = self.state.lock();
                // Read-only replicas still forward GET toward a writer. The
                // grant names only the existing cached observation and its
                // actual upstream; it cannot manufacture a cached response.
                let grant = st.local_services.as_ref().and_then(|local| {
                    if Self::managed_variable_permissions_locked(&st, ty).write {
                        return None;
                    }
                    let entry = local.managed_variable_latest.get(&ty.as_u32())?;
                    let value_id = entry.packet.packet_id();
                    let upstream = entry.upstream?.get() - 1;
                    (upstream != side
                        && Self::side_ref(&st, upstream)
                            .is_ok_and(|link| link.opts.ingress_enabled))
                    .then_some((value_id, upstream, entry.sender_address))
                });
                let mut request = ManagedVariableSubscription {
                    last_seen_ms: now_ms,
                    next_refresh_ms: 0,
                    request_id: pkt.packet_id(),
                    value_id: 0,
                    upstream: side,
                    ty,
                    requester: sender_address_u32(pkt.sender()),
                    writer: 0,
                    refresh_pending: false,
                };
                if let Some((value_id, upstream, writer)) = grant {
                    request.value_id = value_id;
                    request.upstream = upstream;
                    request.writer = writer;
                    request.refresh_pending = true;
                } else if TRANSIT_REFRESH
                    && st.local_services.as_ref().is_none_or(|local| {
                        !local.managed_variable_latest.contains_key(&ty.as_u32())
                    })
                {
                    // No cached value here (a transit router, or a replica
                    // still empty): the GET moves on, and the answer is a
                    // replay of a value this router may already have
                    // forwarded, which its dedupe would drop. Let that one
                    // answer through toward the requester's side, once.
                    request.value_id = MANAGED_PASS_THROUGH_GRANT;
                    request.refresh_pending = true;
                    self.managed_pass_through.store(true, Ordering::Relaxed);
                }
                let existing = st.discovery_routes.get_mut(&side).and_then(|route| {
                    let previous = route
                        .requested_network_variables
                        .iter_mut()
                        .find(|previous| previous.ty == ty)?;
                    let repeated = previous.request_id == request.request_id
                        && previous.requester == request.requester;
                    let backstep = now_ms < previous.last_seen_ms;
                    let cooling =
                        previous.next_refresh_ms == u64::MAX || now_ms < previous.next_refresh_ms;
                    if backstep {
                        previous.refresh_pending = false;
                    } else if !repeated && !cooling && !previous.refresh_pending {
                        request.next_refresh_ms = previous.next_refresh_ms;
                        *previous = request;
                    } else {
                        // Same GET stays consumed even after recent-ID churn.
                        // New GETs cannot flood hop work during the independent
                        // cooldown; their lease renewals never slide it.
                        previous.last_seen_ms = now_ms;
                    }
                    route.last_seen_ms = route.last_seen_ms.max(now_ms);
                    Some(())
                });
                let newly_reachable = existing.is_none();
                if newly_reachable {
                    // Refuse before allocating the expanded row. Existing-row
                    // renewals above neither clone nor grow this vector.
                    st.make_shared_queue_room(size_of::<ManagedVariableSubscription>(), 255, None)?;
                    let mut route = st
                        .discovery_routes
                        .get(&side)
                        .map(DiscoverySideState::try_clone)
                        .transpose()?
                        .unwrap_or_default();
                    reserve_managed_subscriptions(&mut route.requested_network_variables, 1)?;
                    route.requested_network_variables.push(request);
                    Self::recompute_discovery_side_state(&mut route);
                    st.commit_discovery_route(side, route)?;
                }
                if newly_reachable {
                    self.reconcile_end_to_end_reliable_destinations_locked(&mut st)?;
                    Self::note_discovery_topology_change_locked(&mut st, now_ms);
                }
            }
            // Set only AFTER the actual bounded subscriber admission/renewal,
            // including all memory and route commit checks above, succeeded.
            *get_admitted = true;
            if !self.can_write_managed_variable(ty) {
                // Read-only caches are replicas, not authoritative owners.
                // Leave the request unhandled so normal discovery routing can
                // carry it toward a writer on another segment even when this
                // subscriber restored an older persisted value at boot.
                return Ok(false);
            }
            // Its own value only: a writer that cached another sender's
            // report of this type later (a board's state report) does not
            // answer with it. Without one, the request keeps moving.
            if let Some(value) = self.own_network_variable(ty) {
                self.emit_internal_tx(
                    RouterTxItem::ToSide {
                        src: None,
                        dst: side,
                        data: RouterItem::Packet(value),
                    },
                    true,
                    called_from_queue,
                )?;
                return Ok(true);
            }
            // A writer may not have produced its first value yet. Keep the
            // request moving in case another authoritative writer has one.
            return Ok(false);
        }
        #[cfg(feature = "std")]
        if pkt.data_type() == DataType::DiscoverySchema {
            let snapshot =
                self.decode_required_schema(|| discovery::decode_discovery_schema(pkt))?;
            // The decoded snapshot contains the sender's complete schema, but
            // embedded targets retain only definitions that are not already
            // compiled into their local schema. Charging the complete wire
            // snapshot here made heterogeneous boards reject small schema
            // deltas whenever the sender's full snapshot exceeded the shared
            // queue budget. The merge performs an atomic projected-retained-
            // bytes check; afterwards, reclaim queue/topology space using the
            // actual retained schema size included by shared_queue_bytes_used.
            let mut st = self.state.lock();
            let budget = st.schema_growth_budget();
            let report = crate::config::merge_owned_schema_snapshot_with_budget(snapshot, budget)?;
            if report.changed() {
                st.fit_discovery_budget();
            }
            drop(st);
            self.note_schema_received(side, &packet_sender);
            return Ok(true);
        }
        if pkt.data_type() == DataType::DiscoveryLinkCapabilities {
            let _caps = discovery::decode_discovery_link_capabilities(pkt)?;
            #[cfg(sedsnet_fec_rx)]
            self.fec_note_peer_capabilities(&mut self.state.lock(), side, _caps.flags);
            self.note_payload_codec_packet(side, pkt, true);
            return Ok(true);
        }
        let mut announce = if pkt.data_type() == DataType::DiscoveryAnnounce {
            Some(discovery::decode_discovery_announce(pkt)?)
        } else {
            None
        };
        let mut time_sources = if pkt.data_type() == DataType::DiscoveryTimeSyncSources {
            Some(discovery::decode_discovery_timesync_sources(pkt)?)
        } else {
            None
        };
        let mut st = self.state.lock();
        let now_ms = self.clock.now_ms();
        if pkt.data_type() == DataType::DiscoveryLeave {
            if Self::remove_discovery_peer_locked(&mut st, packet_sender.as_str())? {
                Self::note_discovery_topology_change_locked(&mut st, now_ms);
                self.reconcile_end_to_end_reliable_destinations_locked(&mut st)?;
            }
            {
                drop(st);
                self.note_payload_codec_packet(side, pkt, true);
            }
            return Ok(true);
        }
        // Resolve aliases while every retained route is still visible.
        if let Some(update) = decoded_topology.as_mut() {
            for board in update.boards.iter_mut() {
                board.sender_id = Self::canonical_sender_locked(&st, &board.sender_id);
                for peer in board.connections.iter_mut() {
                    *peer = Self::canonical_sender_locked(&st, peer);
                }
            }
        }
        let mut route = st
            .discovery_routes
            .get(&side)
            .map(DiscoverySideState::try_clone)
            .transpose()?
            .unwrap_or_default();
        let alias_state = if packet_sender != pkt.sender() {
            route.announcers.remove(pkt.sender())
        } else {
            None
        };
        let side_link_local_enabled = st
            .sides
            .get(side)
            .and_then(|entry| entry.as_ref())
            .map(|side_ref| side_ref.opts.link_local_enabled)
            .unwrap_or(false);
        let mut sender_state = match route.announcers.remove(&packet_sender).or(alias_state) {
            Some(record) => record,
            None => crate::peer_record::try_box(DiscoverySenderState::default())?,
        };
        let changed = match pkt.data_type() {
            DataType::DiscoveryAnnounce => {
                let mut reachable = announce.take().expect("decoded above");
                // Empty announcements are slow-link keepalives, not endpoint
                // withdrawals. Preserve ownership until an explicit topology
                // update, leave, or expiry removes it. The common receive tail
                // still refreshes last_seen_ms without scheduling rediscovery.
                if reachable.is_empty() {
                    false
                } else {
                    if !side_link_local_enabled {
                        reachable.retain(|ep| !ep.is_link_local_only());
                    }
                    let board = Self::sender_topology_board_mut(&mut sender_state, &packet_sender);
                    let changed = board.reachable_endpoints != reachable;
                    board.reachable_endpoints = reachable;
                    Self::refresh_sender_topology_state(&mut sender_state);
                    changed
                }
            }
            DataType::DiscoveryTimeSyncSources => {
                let sources = time_sources.take().expect("decoded above");
                let board = Self::sender_topology_board_mut(&mut sender_state, &packet_sender);
                let changed = board.reachable_timesync_sources != sources;
                board.reachable_timesync_sources = sources;
                Self::refresh_sender_topology_state(&mut sender_state);
                changed
            }
            DataType::DiscoveryTopology => {
                let mut update = decoded_topology
                    .take()
                    .expect("topology packet was decoded before route selection");
                if !side_link_local_enabled {
                    for board in update.boards.iter_mut() {
                        board
                            .reachable_endpoints
                            .retain(|ep| !ep.is_link_local_only());
                    }
                }
                if !update.incremental {
                    sender_state.has_full_topology = true;
                }
                let changed = discovery::apply_shared_topology_update(
                    &mut sender_state.topology_boards,
                    update,
                );
                Self::refresh_sender_topology_state(&mut sender_state);
                changed
            }
            DataType::DiscoverySchema => false,
            _ => false,
        };
        if matches!(
            pkt.data_type(),
            DataType::DiscoveryAnnounce
                | DataType::DiscoveryTimeSyncSources
                | DataType::DiscoveryTopology
        ) {
            sender_state.observe_hop_local(now_ms);
        }
        sender_state.last_seen_ms = now_ms;
        route.announcers.insert(packet_sender, sender_state);
        Self::recompute_discovery_side_state(&mut route);
        st.commit_discovery_route(side, route)?;
        self.reconcile_end_to_end_reliable_destinations_locked(&mut st)?;
        if changed {
            Self::note_discovery_topology_change_locked(&mut st, now_ms);
        }
        Ok(true)
    }
}
