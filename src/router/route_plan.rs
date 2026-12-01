//! Route plan cache, discovery route tables and remote side planning.

use super::*;

/// Everything a cacheable route plan depends on besides the frame and the
/// clock: the schema, discovered routes, sides and route policies.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct RoutePlanFingerprint {
    schema: u32,
    routes: u32,
    sides: u32,
    overrides: u32,
    typed_overrides: u32,
    /// Whether this router is one of a frame's owners depends on its name.
    sender: u64,
}

/// The frame facts a cacheable route plan is keyed by: an untargeted best
/// effort application frame with at most `ROUTE_PLAN_KEY_ENDPOINTS` distinct
/// endpoints.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct RoutePlanKey {
    ty: u32,
    exclude: Option<RouterSideId>,
    endpoints: RoutePlanEndpoints,
    /// The frozen owner contract, if any (at most `ROUTE_PLAN_KEY_TARGETS`).
    targets: [u64; ROUTE_PLAN_KEY_TARGETS],
    target_count: u8,
}

const ROUTE_PLAN_KEY_TARGETS: usize = 4;

/// A frame's endpoint set: its encoded ID list, or else its sorted distinct
/// endpoints. One set in two forms only misses the cache.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RoutePlanEndpoints {
    Encoded([u8; ROUTE_PLAN_KEY_LIST_BYTES], u8),
    List([u32; ROUTE_PLAN_KEY_ENDPOINTS], u8),
}

const ROUTE_PLAN_KEY_LIST_BYTES: usize = 16;

const ROUTE_PLAN_KEY_ENDPOINTS: usize = 4;
const ROUTE_PLAN_SLOTS: usize = 4;

#[derive(Clone, Copy)]
struct RoutePlanEntry {
    key: RoutePlanKey,
    fingerprint: RoutePlanFingerprint,
    /// The plan holds while `built_ms <= now <= valid_until_ms`: no route or
    /// announcer that was live when it was built can have expired, and none
    /// that had expired can have been revived (that advances `routes`).
    built_ms: u64,
    valid_until_ms: u64,
    side: Option<RouterSideId>,
}

/// Recent route plans for plain transit. Only a plan whose route selection
/// had at most one candidate is kept, so serving it again skips no cursor,
/// weight, or adaptive-statistics update. See
/// `Router::remote_side_plan_with_selection`.
#[derive(Default)]
pub(super) struct RoutePlanCache {
    entries: [Option<RoutePlanEntry>; ROUTE_PLAN_SLOTS],
    next: u8,
}

impl RoutePlanCache {
    fn lookup(
        &self,
        key: &RoutePlanKey,
        fingerprint: RoutePlanFingerprint,
        now_ms: u64,
    ) -> Option<Option<RouterSideId>> {
        self.entries.iter().flatten().find_map(|entry| {
            (entry.key == *key
                && entry.fingerprint == fingerprint
                && entry.built_ms <= now_ms
                && now_ms <= entry.valid_until_ms)
                .then_some(entry.side)
        })
    }

    fn insert(&mut self, entry: RoutePlanEntry) {
        let slot = self
            .entries
            .iter()
            .position(|existing| existing.is_some_and(|existing| existing.key == entry.key))
            .unwrap_or(usize::from(self.next));
        self.entries[slot] = Some(entry);
        if slot == usize::from(self.next) {
            self.next = ((slot + 1) % ROUTE_PLAN_SLOTS) as u8;
        }
    }
}

/// Discovered routes per side, with their memory charge cached.
///
/// The shared queue budget charges discovery state, and the charge was
/// recomputed by walking every route, announcer and topology board on each
/// admission: three times per forwarded frame, growing with network size.
/// Any mutable access invalidates the cached charge. The only exception is
/// [`DiscoveryRoutes::touch`], for liveness timestamps, which cannot change
/// it.
#[derive(Default)]
pub(super) struct DiscoveryRoutes {
    map: RouterMap<RouterSideId, DiscoverySideState>,
    cost: core::cell::Cell<Option<usize>>,
    /// Advanced by every mutable access except a liveness refresh of a peer
    /// that was still live (see `touch`). Cached route plans compare it.
    generation: u32,
}

impl core::ops::Deref for DiscoveryRoutes {
    type Target = RouterMap<RouterSideId, DiscoverySideState>;
    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl core::ops::DerefMut for DiscoveryRoutes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.cost.set(None);
        self.generation = self.generation.wrapping_add(1);
        &mut self.map
    }
}

impl<'a> IntoIterator for &'a DiscoveryRoutes {
    type Item = <&'a RouterMap<RouterSideId, DiscoverySideState> as IntoIterator>::Item;
    type IntoIter = <&'a RouterMap<RouterSideId, DiscoverySideState> as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

impl<'a> IntoIterator for &'a mut DiscoveryRoutes {
    type Item = <&'a mut RouterMap<RouterSideId, DiscoverySideState> as IntoIterator>::Item;
    type IntoIter = <&'a mut RouterMap<RouterSideId, DiscoverySideState> as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        self.cost.set(None);
        self.generation = self.generation.wrapping_add(1);
        self.map.iter_mut()
    }
}

impl DiscoveryRoutes {
    pub(super) fn byte_cost(&self) -> usize {
        if let Some(cost) = self.cost.get() {
            return cost;
        }
        let cost = self
            .map
            .iter()
            .map(|(side, route)| RouterInner::discovery_route_byte_cost(*side, route))
            .fold(0usize, usize::saturating_add);
        self.cost.set(Some(cost));
        cost
    }

    /// A refresh brought back a route or announcer that had already expired:
    /// plans computed without it are stale.
    pub(super) fn note_revival(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    /// The latest time at which every route and announcer that is live at
    /// `now_ms` is certainly still live. Expired ones stay expired until a
    /// mutation or a revival, both of which advance the generation.
    fn liveness_deadline(&self, now_ms: u64) -> u64 {
        let expiry = |last_seen_ms: u64| last_seen_ms.saturating_add(DISCOVERY_ROUTE_TTL_MS);
        let mut deadline = u64::MAX;
        for route in self.map.values() {
            let route_expiry = expiry(route.last_seen_ms);
            if route_expiry >= now_ms {
                deadline = deadline.min(route_expiry);
            }
            for sender in route.announcers.values() {
                let sender_expiry = expiry(sender.last_seen_ms);
                if sender_expiry >= now_ms {
                    deadline = deadline.min(sender_expiry);
                }
            }
        }
        deadline
    }

    /// Update liveness timestamps on one side's route without retiring the
    /// cached charge. `update` must not change anything the charge counts
    /// (collections, names); debug builds verify that.
    pub(super) fn touch<R>(
        &mut self,
        side: RouterSideId,
        update: impl FnOnce(&mut DiscoverySideState) -> R,
    ) -> Option<R> {
        let route = self.map.get_mut(&side)?;
        #[cfg(debug_assertions)]
        let before = RouterInner::discovery_route_byte_cost(side, route);
        let result = update(route);
        #[cfg(debug_assertions)]
        debug_assert_eq!(
            before,
            RouterInner::discovery_route_byte_cost(side, route),
            "DiscoveryRoutes::touch changed the memory charge"
        );
        Some(result)
    }
}

impl Router {
    /// The cache key of a frame's route plan, with the packet ID whose
    /// receipt state the plan of a reliable type depends on; `None` when the
    /// plan may depend on more than the frame's type, endpoints, owner
    /// contract and ingress side (see `remote_side_plan_with_selection`).
    fn route_plan_key(
        data: &RouterItem,
        exclude: Option<RouterSideId>,
    ) -> Option<(RoutePlanKey, Option<u64>)> {
        let RouterItem::Packed(bytes) = data else {
            return None;
        };
        let frame = wire_format::peek_routing_frame_info_unchecked(bytes.as_ref()).ok()?;
        let key = Self::route_plan_key_for(&frame.envelope, exclude)?;
        // Reliable plans skip owners that already acknowledged this packet.
        let receipt = if is_reliable_type(frame.envelope.ty) {
            Some(wire_format::framed_packet_id(bytes.as_ref(), &frame)?)
        } else {
            None
        };
        Some((key, receipt))
    }

    pub(super) fn route_plan_key_for(
        env: &wire_format::RoutingEnvelope<'_>,
        exclude: Option<RouterSideId>,
    ) -> Option<RoutePlanKey> {
        if is_internal_control_type(env.ty) || env.target_senders().len() > ROUTE_PLAN_KEY_TARGETS {
            return None;
        }
        let mut targets = [0u64; ROUTE_PLAN_KEY_TARGETS];
        for (slot, target) in targets.iter_mut().zip(env.target_senders()) {
            *slot = target;
        }
        let endpoints = if let Some(list) = env
            .endpoint_list_bytes()
            .filter(|list| list.len() <= ROUTE_PLAN_KEY_LIST_BYTES)
        {
            let mut encoded = [0u8; ROUTE_PLAN_KEY_LIST_BYTES];
            encoded[..list.len()].copy_from_slice(list);
            RoutePlanEndpoints::Encoded(encoded, list.len() as u8)
        } else {
            let mut endpoints = [0u32; ROUTE_PLAN_KEY_ENDPOINTS];
            let mut count = 0usize;
            for ep in env.endpoints() {
                if !endpoints[..count].contains(&ep.as_u32()) {
                    *endpoints.get_mut(count)? = ep.as_u32();
                    count += 1;
                }
            }
            endpoints[..count].sort_unstable();
            RoutePlanEndpoints::List(endpoints, count as u8)
        };
        Some(RoutePlanKey {
            ty: env.ty.as_u32(),
            exclude,
            endpoints,
            targets,
            target_count: env.target_senders().len() as u8,
        })
    }

    fn route_plan_fingerprint(st: &RouterInner) -> RoutePlanFingerprint {
        RoutePlanFingerprint {
            schema: crate::config::schema_generation(),
            routes: st.discovery_routes.generation,
            sides: st.sides.generation(),
            overrides: st.route_overrides.generation(),
            typed_overrides: st.typed_route_overrides.generation(),
            sender: st.local_sender_hash,
        }
    }

    /// Whether a reliable packet's plan is free of receipt filtering: no
    /// owner behind this router has acknowledged it yet.
    fn receipts_unfiltered(st: &RouterInner, receipt: Option<u64>) -> bool {
        receipt.is_none_or(|packet_id| {
            st.forwarded_receipts
                .as_ref()
                .is_none_or(|cache| !cache.destinations.contains_key(&packet_id))
        })
    }

    /// Serve a plain transit frame's plan from `route_plans` under a held
    /// lock. Managed variables keep their per-call owner checks.
    pub(super) fn cached_route_plan_locked(
        st: &RouterInner,
        key: &RoutePlanKey,
        receipt: Option<u64>,
        now_ms: u64,
    ) -> Option<Option<RouterSideId>> {
        if st.is_managed_variable(key.ty) || !Self::receipts_unfiltered(st, receipt) {
            return None;
        }
        st.route_plans
            .lookup(key, Self::route_plan_fingerprint(st), now_ms)
    }

    // Reachability is a query, not a transmission: it must not spend clock
    // allowances or advance weighted/adaptive cursors before actual dispatch.
    //
    // Plain transit (an untargeted best-effort application frame) reuses a
    // plan computed under the same schema, routes, sides and route policies,
    // within the time its live routes are certain to stay live. Only plans
    // whose selection had at most one candidate are cached, so a cached
    // answer never skips a weighted or adaptive selection step.
    #[inline(never)]
    pub(super) fn remote_side_plan_with_selection(
        &self,
        data: &RouterItem,
        exclude: Option<RouterSideId>,
        select_routes: bool,
    ) -> TelemetryResult<RemoteSidePlan> {
        if let Some((key, receipt)) = Self::route_plan_key(data, exclude) {
            let now_ms = self.clock.now_ms();
            let fingerprint = {
                let st = self.state.lock();
                if let Some(side) = Self::cached_route_plan_locked(&st, &key, receipt, now_ms) {
                    drop(st);
                    #[cfg(test)]
                    self.verify_cached_route_plan(data, exclude, select_routes, side);
                    return Ok(RemoteSidePlan::Target(side.into_iter().collect()));
                }
                (!st.is_managed_variable(key.ty) && Self::receipts_unfiltered(&st, receipt)).then(
                    || {
                        (
                            Self::route_plan_fingerprint(&st),
                            st.forwarded_receipts.generation(),
                        )
                    },
                )
            };
            let pure = core::cell::Cell::new(true);
            let plan = self.remote_side_plan_uncached(data, exclude, select_routes, &pure)?;
            let RemoteSidePlan::Target(sides) = &plan;
            if let Some((fingerprint, receipts)) = fingerprint
                && pure.get()
                && sides.len() <= 1
            {
                let mut st = self.state.lock();
                // Receipt state unchanged too: the plan saw no receipt filter.
                if Self::route_plan_fingerprint(&st) == fingerprint
                    && st.forwarded_receipts.generation() == receipts
                {
                    let valid_until_ms = st.discovery_routes.liveness_deadline(now_ms);
                    st.route_plans.insert(RoutePlanEntry {
                        key,
                        fingerprint,
                        built_ms: now_ms,
                        valid_until_ms,
                        side: sides.first().copied(),
                    });
                }
            }
            return Ok(plan);
        }
        self.remote_side_plan_uncached(data, exclude, select_routes, &core::cell::Cell::new(true))
    }

    /// `remote_side_plan`, returning with the core lock held. A cached plan
    /// is served under the same lock acquisition as the caller's next step.
    pub(super) fn remote_side_plan_locked(
        &self,
        data: &RouterItem,
        exclude: Option<RouterSideId>,
    ) -> TelemetryResult<(PlannedSides, crate::lock::RouterMutexGuard<'_, RouterInner>)> {
        if let Some((key, receipt)) = Self::route_plan_key(data, exclude) {
            let now_ms = self.clock.now_ms();
            let st = self.state.lock();
            if let Some(side) = Self::cached_route_plan_locked(&st, &key, receipt, now_ms) {
                #[cfg(test)]
                let st = {
                    drop(st);
                    self.verify_cached_route_plan(data, exclude, true, side);
                    self.state.lock()
                };
                return Ok((PlannedSides::One(side), st));
            }
        }
        let RemoteSidePlan::Target(sides) = self.remote_side_plan(data, exclude)?;
        Ok((PlannedSides::Many(sides), self.state.lock()))
    }

    /// Tests recompute every cached plan the full way and require the same
    /// answer: the existing suite then exercises the cache's invalidation.
    #[cfg(test)]
    pub(super) fn verify_cached_route_plan(
        &self,
        data: &RouterItem,
        exclude: Option<RouterSideId>,
        select_routes: bool,
        cached: Option<RouterSideId>,
    ) {
        route_plan_test_counter::note_verified();
        let pure = core::cell::Cell::new(true);
        let RemoteSidePlan::Target(sides) = self
            .remote_side_plan_uncached(data, exclude, select_routes, &pure)
            .expect("cached route plan has a full plan");
        assert!(pure.get(), "cached route plan required a selection step");
        assert_eq!(
            sides.first().copied(),
            cached,
            "cached route plan differs from the full plan"
        );
        assert!(sides.len() <= 1, "cached route plan lost a side");
    }

    fn remote_side_plan_uncached(
        &self,
        data: &RouterItem,
        exclude: Option<RouterSideId>,
        select_routes: bool,
        pure: &core::cell::Cell<bool>,
    ) -> TelemetryResult<RemoteSidePlan> {
        let (eps, ty) = self.item_route_info(data)?;
        let select_sides = |state: &mut RouterInner, sides: Vec<RouterSideId>, origin| {
            if sides.len() > 1 {
                pure.set(false);
            }
            let sides = self.filter_end_to_end_satisfied_sides_locked(state, data, sides, &eps, ty);
            if select_routes {
                self.apply_route_selection_locked(state, exclude, sides, origin)
            } else {
                sides
            }
        };
        {
            let target_senders = self.item_target_senders(data)?;
            let resolve_beyond_local_hop =
                self.item_targets_router_as_intermediate_hop(data, &eps)?;
            let preferred_packet_id = Self::reliable_control_target_packet_id(data)?;
            let routing_target_senders = if preferred_packet_id.is_some() {
                // ACK target[0] identifies the acknowledging owner, not the
                // destination. Never route an ACK back toward that owner.
                target_senders.skip(1)
            } else if resolve_beyond_local_hop {
                wire_format::TargetSenderSet::Hashes(&[])
            } else {
                target_senders
            };
            if discovery::is_discovery_type(ty) {
                let mut st = self.state.lock();
                let sides = self.eligible_side_ids_locked(&st, exclude, Some(ty), false);
                return Ok(RemoteSidePlan::Target(select_sides(
                    &mut st,
                    sides,
                    RouteSelectionOrigin::Flood,
                )));
            }
            #[cfg(feature = "timesync")]
            if ty == DataType::TimeSyncAnnounce {
                // A source announcement describes the source carried in the
                // packet; routing it *toward* that discovered source sends it
                // back where it came from and leaves downstream clocks blind.
                // Propagate it once away from the ingress side, like topology
                // discovery. Dedupe and split-horizon exclusion prevent echoes,
                // while requests still use the exact discovered source route.
                let mut st = self.state.lock();
                let sides = self.eligible_side_ids_locked(&st, exclude, Some(ty), false);
                let sides = if select_routes {
                    Self::filter_timesync_sides_locked(&st, ty, self.clock.now_ms(), sides)
                } else {
                    sides
                };
                return Ok(RemoteSidePlan::Target(select_sides(
                    &mut st,
                    sides,
                    RouteSelectionOrigin::Flood,
                )));
            }
            let mut st = self.state.lock();
            // Preserve the local-only traffic optimization unless discovery
            // has positively identified a remote owner of this network
            // variable. A router may own the same schema endpoint locally and
            // still need to replicate the value across an IPC/network boundary.
            let now_ms = self.clock.now_ms();
            let has_remote_variable_owner = st.is_managed_variable(ty.as_u32())
                && st.discovery_routes.iter().any(|(&side, route)| {
                    exclude != Some(side)
                        && now_ms.saturating_sub(route.last_seen_ms) <= DISCOVERY_ROUTE_TTL_MS
                        && route.reachable_network_variables.contains(&ty)
                });
            if !(has_nonlocal_endpoint(&eps, &self.cfg)
                || force_remote_for_type(ty)
                || !target_senders.is_empty()
                || has_remote_variable_owner)
            {
                return Ok(RemoteSidePlan::Target(Vec::new()));
            }

            #[cfg(feature = "timesync")]
            let preferred_timesync_source = self.preferred_timesync_route_source(data, ty)?;
            #[cfg(not(feature = "timesync"))]
            let preferred_timesync_source: Option<String> = None;

            if let Some(packet_id) = preferred_packet_id {
                let target_side = st
                    .reliable_return_routes
                    .get(&packet_id)
                    .map(|route| route.side);
                if let Some(side) = target_side
                    .filter(|side| self.route_allowed_locked(&st, exclude, Some(ty), *side))
                {
                    #[cfg(feature = "timesync")]
                    if select_routes
                        && !Self::timesync_allowed_for_side_locked(
                            &st,
                            side,
                            ty,
                            self.clock.now_ms(),
                        )
                    {
                        return Ok(RemoteSidePlan::Target(Vec::new()));
                    }
                    return Ok(RemoteSidePlan::Target(vec![side]));
                }
                // A receipt names its original publisher. Its internal
                // endpoint metadata does not restrict that return path.
                let eligible = self.eligible_side_ids_locked(&st, exclude, Some(ty), false);
                let exact: Vec<_> = eligible
                    .iter()
                    .copied()
                    .filter(|&side| {
                        !routing_target_senders.is_empty()
                            && Self::side_matches_target_senders_locked(
                                &st,
                                side,
                                routing_target_senders,
                                now_ms,
                            )
                    })
                    .collect();
                if !exact.is_empty() {
                    return Ok(RemoteSidePlan::Target(select_sides(
                        &mut st,
                        exact,
                        RouteSelectionOrigin::Discovered(FrameHint::of(data, ty)),
                    )));
                }
                // Known publisher routes which are excluded or denied remain
                // excluded. Sending same-segment CAN receipts onto the other
                // link creates an ACK flood. Reserve one-link recovery for
                // unknown/legacy publisher identities.
                let publisher_known = !routing_target_senders.is_empty()
                    && st.discovery_routes.keys().any(|&side| {
                        Self::side_matches_target_senders_locked(
                            &st,
                            side,
                            routing_target_senders,
                            now_ms,
                        )
                    });
                return Ok(RemoteSidePlan::Target(
                    if !publisher_known && exclude.is_some() && eligible.len() == 1 {
                        eligible
                    } else {
                        Vec::new()
                    },
                ));
            }
            let restrict_link_local = Self::endpoints_are_link_local_only(&eps);
            let prefer_best_overlap = is_reliable_type(ty)
                && routing_target_senders.is_empty()
                && preferred_packet_id.is_none();
            if st.discovery_routes.is_empty() {
                let fallback =
                    self.eligible_side_ids_locked(&st, exclude, Some(ty), restrict_link_local);
                #[cfg(feature = "timesync")]
                let fallback = if select_routes {
                    Self::filter_timesync_sides_locked(&st, ty, self.clock.now_ms(), fallback)
                } else {
                    fallback
                };
                return Ok(RemoteSidePlan::Target(if fallback.len() == 1 {
                    fallback
                } else {
                    Vec::new()
                }));
            }
            let mut matches = self.discovered_route_candidates_locked(
                &st,
                exclude,
                ty,
                &eps,
                routing_target_senders,
                prefer_best_overlap,
                preferred_timesync_source.as_deref(),
            );
            #[cfg(feature = "timesync")]
            {
                if select_routes {
                    matches =
                        Self::filter_timesync_matches_locked(&st, ty, self.clock.now_ms(), matches);
                }
            }
            // Replicated managed variables retain independent owner segments.
            // All ordinary application types retain shortest-path suppression.
            let has_distributed_variable_owners = matches.iter().any(|candidate| {
                st.discovery_routes
                    .get(&candidate.side)
                    .is_some_and(|route| route.reachable_network_variables.contains(&ty))
            });
            if !has_distributed_variable_owners {
                // A single eligible physical side has no role/path ambiguity.
                // Keep the allocation-bounded transit path instead of building
                // per-role candidate vectors for the same sole destination.
                if self.cfg.role.local_services()
                    && eps.len() > 1
                    && matches.len() > 1
                    && !is_reliable_type(ty)
                    && !st.is_managed_variable(ty.as_u32())
                    && routing_target_senders.is_empty()
                    && preferred_packet_id.is_none()
                    && preferred_timesync_source.is_none()
                    && !Self::has_explicit_route_policy_locked(&st, exclude, ty)
                    && !st.source_route_modes.contains_key(&exclude)
                {
                    pure.set(false);
                    if !select_routes {
                        return Ok(RemoteSidePlan::Target(vec![matches[0].side]));
                    }
                    let sides = self.select_endpoint_role_sides_locked(
                        &mut st,
                        exclude,
                        &eps,
                        &matches,
                        self.clock.now_ms(),
                        FrameHint::of(data, ty),
                    );
                    return Ok(RemoteSidePlan::Target(sides));
                }
                Self::retain_shortest_discovery_candidates_locked(
                    &st,
                    &mut matches,
                    &eps,
                    routing_target_senders,
                    self.clock.now_ms(),
                );
            }

            if !matches.is_empty() {
                if matches.len() > 1 {
                    pure.set(false);
                }
                if !select_routes {
                    // Only existence is queried. Shortest-path and side-policy
                    // validation already ran; do not select a weighted path.
                    return Ok(RemoteSidePlan::Target(vec![matches[0].side]));
                }
                Ok(RemoteSidePlan::Target(
                    self.select_discovered_candidate_sides_locked(
                        &mut st,
                        (data, ty),
                        exclude,
                        routing_target_senders,
                        prefer_best_overlap,
                        matches,
                    ),
                ))
            } else if !self.cfg.role.local_services() && exclude.is_some() {
                let fallback =
                    self.eligible_side_ids_locked(&st, exclude, Some(ty), restrict_link_local);
                let known_elsewhere = !routing_target_senders.is_empty()
                    && st.discovery_routes.keys().any(|&side| {
                        Self::side_matches_target_senders_locked(
                            &st,
                            side,
                            routing_target_senders,
                            self.clock.now_ms(),
                        )
                    });
                Ok(RemoteSidePlan::Target(
                    if fallback.len() == 1 && !known_elsewhere {
                        select_sides(&mut st, fallback, RouteSelectionOrigin::Flood)
                    } else {
                        Vec::new()
                    },
                ))
            } else if prefer_best_overlap {
                Ok(RemoteSidePlan::Target(Vec::new()))
            } else {
                if Self::has_explicit_route_policy_locked(&st, exclude, ty) {
                    let sides =
                        self.eligible_side_ids_locked(&st, exclude, Some(ty), restrict_link_local);
                    #[cfg(feature = "timesync")]
                    let sides = if select_routes {
                        Self::filter_timesync_sides_locked(&st, ty, self.clock.now_ms(), sides)
                    } else {
                        sides
                    };
                    Ok(RemoteSidePlan::Target(select_sides(
                        &mut st,
                        sides,
                        RouteSelectionOrigin::Flood,
                    )))
                } else {
                    Ok(RemoteSidePlan::Target(Vec::new()))
                }
            }
        }
    }
}
