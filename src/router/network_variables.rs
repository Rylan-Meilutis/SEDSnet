//! Network (managed) variable API.

use super::*;

impl Router {
    /// Mark a data type as a network variable with local read/write permissions.
    ///
    /// Users do not register a separate endpoint for network variables. Values are cached by
    /// data type and refreshed through SEDSnet's internal managed-variable control packets.
    pub fn enable_network_variable(
        &self,
        ty: DataType,
        permissions: NetworkVariablePermissions,
    ) -> TelemetryResult<()> {
        if is_internal_control_type(ty) {
            return Err(TelemetryError::InvalidType);
        }
        let mut st = self.state.lock();
        st.local_services
            .as_mut()
            .expect("local services enabled")
            .note_managed_registration();
        let newly_advertised = st
            .local_services
            .as_mut()
            .expect("local services enabled")
            .managed_variable_types
            .insert(ty.as_u32());
        st.local_services
            .as_mut()
            .expect("local services enabled")
            .managed_variable_permissions
            .insert(ty.as_u32(), permissions);
        if newly_advertised {
            Self::note_discovery_topology_change_locked(&mut st, self.clock.now_ms());
        }
        Ok(())
    }

    /// Register a callback that runs when an inbound network update changes this variable cache.
    ///
    /// The callback is invoked after the router state lock is released, so it may call back into
    /// the router. Local `set_network_variable` and `seed_managed_variable` calls update the cache
    /// without invoking this network-update callback.
    pub fn on_network_variable_update<F>(&self, ty: DataType, f: F) -> TelemetryResult<()>
    where
        F: Fn(&Packet) -> TelemetryResult<()> + Send + Sync + 'static,
    {
        if is_internal_control_type(ty) {
            return Err(TelemetryError::InvalidType);
        }
        let mut st = self.state.lock();
        st.local_services
            .as_mut()
            .expect("local services enabled")
            .note_managed_registration();
        let newly_advertised = st
            .local_services
            .as_mut()
            .expect("local services enabled")
            .managed_variable_types
            .insert(ty.as_u32());
        st.local_services
            .as_mut()
            .expect("local services enabled")
            .network_variable_update_handlers
            .entry(ty.as_u32())
            .or_default()
            .push(NetworkVariableUpdateHandler {
                handler: Arc::new(f),
            });
        if newly_advertised {
            Self::note_discovery_topology_change_locked(&mut st, self.clock.now_ms());
        }
        Ok(())
    }

    pub fn disable_managed_variable(&self, ty: DataType) {
        let mut st = self.state.lock();
        st.local_services
            .as_mut()
            .expect("local services enabled")
            .note_managed_registration();
        st.local_services
            .as_mut()
            .expect("local services enabled")
            .note_managed_cache();
        let was_advertised = st
            .local_services
            .as_mut()
            .expect("local services enabled")
            .managed_variable_types
            .remove(&ty.as_u32());
        st.local_services
            .as_mut()
            .expect("local services enabled")
            .managed_variable_permissions
            .remove(&ty.as_u32());
        st.local_services
            .as_mut()
            .expect("local services enabled")
            .managed_variable_latest
            .remove(&ty.as_u32());
        st.local_services
            .as_mut()
            .expect("local services enabled")
            .network_variable_update_handlers
            .remove(&ty.as_u32());
        if was_advertised {
            Self::note_discovery_topology_change_locked(&mut st, self.clock.now_ms());
        }
    }

    /// Forget the cached observation of one network variable.
    ///
    /// This retains its permissions, update callbacks and service advertisement.
    /// It neither publishes a replacement value nor disables the variable. A
    /// callback that rejects an inbound value may use this before returning an
    /// error so that the same value can be considered again on a later update.
    /// Returns whether a cached packet was removed. Routers without local
    /// services return `false` without creating local state.
    pub fn invalidate_network_variable_cache(&self, ty: DataType) -> bool {
        let mut st = self.state.lock();
        let Some(local) = st.local_services.as_mut() else {
            return false;
        };
        let removed = local.managed_variable_latest.remove(&ty.as_u32()).is_some();
        if removed {
            local.note_managed_cache();
        }
        removed
    }

    /// Forget all cached network-variable observations, retaining registrations.
    ///
    /// All cached types are affected, including types unrelated to the caller's
    /// current operation. Permissions, callbacks and advertised variable types
    /// are unchanged. No replacement values or refresh requests are sent.
    /// Returns the number of cached packets removed. Routers without local
    /// services return zero without allocating local state.
    pub fn clear_network_variable_caches(&self) -> usize {
        let mut state = self.state.lock();
        let Some(local) = state.local_services.as_mut() else {
            return 0;
        };
        let count = local.managed_variable_latest.len();
        if count != 0 {
            local.note_managed_cache();
        }
        local.managed_variable_latest.clear();
        count
    }

    pub fn seed_managed_variable(&self, pkt: Packet) -> TelemetryResult<()> {
        if is_internal_control_type(pkt.data_type()) {
            return Err(TelemetryError::InvalidType);
        }
        pkt.validate()?;
        {
            let mut st = self.state.lock();
            {
                let local = st.local_services.as_mut().expect("local services enabled");
                if !local
                    .managed_variable_types
                    .contains(&pkt.data_type().as_u32())
                {
                    local.note_managed_registration();
                }
            }
            let newly_advertised = st
                .local_services
                .as_mut()
                .expect("local services enabled")
                .managed_variable_types
                .insert(pkt.data_type().as_u32());
            if newly_advertised {
                Self::note_discovery_topology_change_locked(&mut st, self.clock.now_ms());
            }
        }
        self.cache_managed_variable_packet(&pkt, false, None, true)
    }

    pub fn cached_managed_variable(&self, ty: DataType) -> Option<Packet> {
        self.managed_variable_latest(ty)
    }

    /// Set a network variable for the whole network, permission policy allowing.
    ///
    /// The packet is cached locally and sent as normal user data. Routers that have seen or enabled
    /// this variable update their local cache internally; applications do not need to register a
    /// managed-variable endpoint.
    pub fn set_network_variable(&self, mut pkt: Packet) -> TelemetryResult<()> {
        if is_internal_control_type(pkt.data_type()) {
            return Err(TelemetryError::InvalidType);
        }
        self.stamp_origin_epoch(&mut pkt);
        pkt.validate()?;
        let ty = pkt.data_type();
        {
            let mut st = self.state.lock();
            {
                let local = st.local_services.as_mut().expect("local services enabled");
                if !local.managed_variable_types.contains(&ty.as_u32()) {
                    local.note_managed_registration();
                }
            }
            st.local_services
                .as_mut()
                .expect("local services enabled")
                .managed_variable_types
                .insert(ty.as_u32());
            let perms = Self::managed_variable_permissions_locked(&st, ty);
            if !perms.write {
                return Err(TelemetryError::PermissionDenied);
            }
        }
        self.cache_managed_variable_packet(&pkt, false, None, true)?;
        let _ = crate::memory_admission::allow_drain(self.poll_discovery())?;
        let item = RouterTxItem::Broadcast(RouterItem::Packet(pkt));
        let side_active = self.side_tx_active();
        #[cfg(all(test, feature = "std"))]
        managed_order_side_gate_causal::observe(
            self,
            "set_managed_side_active",
            || serde_json::json!({"active":side_active,"item":managed_order_side_gate_causal::item_meta(&item)}),
        );
        if side_active {
            return self.tx_queue_item_with_priority(
                item,
                false,
                crate::transport_priority(DataType::ManagedVariableValue),
            );
        }
        self.tx_item(item)
    }

    /// Read a cached network variable, requesting a refresh if missing or stale.
    ///
    /// Returns the cached value when present. If the value is missing, this queues an internal
    /// managed-variable request and returns `Ok(None)`. If the value is stale, this queues a refresh
    /// request and returns the stale cached value so callers can continue operating while the network
    /// catches up.
    ///
    /// Cache age is local observation age. A refresh reply preserves the
    /// original source timestamp and packet identity; it is not proof of a new
    /// source measurement or a request-correlated application readback.
    pub fn get_network_variable(
        &self,
        ty: DataType,
        stale_after_ms: Option<u64>,
    ) -> TelemetryResult<Option<Packet>> {
        if is_internal_control_type(ty) {
            return Err(TelemetryError::InvalidType);
        }
        {
            let mut st = self.state.lock();
            {
                let local = st.local_services.as_mut().expect("local services enabled");
                if !local.managed_variable_types.contains(&ty.as_u32()) {
                    local.note_managed_registration();
                }
            }
            st.local_services
                .as_mut()
                .expect("local services enabled")
                .managed_variable_types
                .insert(ty.as_u32());
            let perms = Self::managed_variable_permissions_locked(&st, ty);
            if !perms.read {
                return Err(TelemetryError::PermissionDenied);
            }
        }
        let cached = self.managed_variable_latest_with_age(ty);
        let needs_refresh = match (cached.as_ref(), stale_after_ms) {
            (None, _) => true,
            (Some((_pkt, age_ms)), Some(max_age_ms)) => *age_ms > max_age_ms,
            (Some(_), None) => false,
        };
        if needs_refresh {
            self.request_managed_variable(ty)?;
        }
        Ok(cached.map(|(pkt, _age_ms)| pkt))
    }

    /// Read a cached network variable without issuing a network refresh.
    pub fn get_cached_network_variable(&self, ty: DataType) -> TelemetryResult<Option<Packet>> {
        if is_internal_control_type(ty) {
            return Err(TelemetryError::InvalidType);
        }
        if !self.can_read_managed_variable(ty) {
            return Err(TelemetryError::PermissionDenied);
        }
        Ok(self.managed_variable_latest(ty))
    }

    pub fn request_managed_variable(&self, ty: DataType) -> TelemetryResult<()> {
        if is_internal_control_type(ty) {
            return Err(TelemetryError::InvalidType);
        }
        if !self.can_read_managed_variable(ty) {
            return Err(TelemetryError::PermissionDenied);
        }
        let sender = self.sender_arc();
        let pkt =
            discovery::build_managed_variable_request(sender.as_ref(), self.clock.now_ms(), ty)?;
        self.tx_item(RouterTxItem::Broadcast(RouterItem::Packet(pkt)))
    }

    pub fn request_managed_variable_by_name(&self, ty_name: &str) -> TelemetryResult<()> {
        let ty = DataType::try_named(ty_name).ok_or(TelemetryError::InvalidType)?;
        self.request_managed_variable(ty)
    }

    /// Export the current discovery-driven network topology view.
    pub fn export_topology(&self) -> TopologySnapshot {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        if Self::prune_discovery_routes_locked(&mut st, now_ms) {
            Self::note_discovery_topology_change_locked(&mut st, now_ms);
        }
        let routes = st
            .discovery_routes
            .iter()
            .filter_map(|(&side_id, route)| {
                let side = st.sides.get(side_id)?.as_ref()?;
                let announcers = route
                    .announcers
                    .iter()
                    .map(|(sender_id, sender_state)| TopologyAnnouncerRoute {
                        sender_id: sender_id.clone(),
                        reachable_endpoints: sender_state
                            .reachable
                            .iter()
                            .copied()
                            .filter(|ep| !discovery::is_router_control_endpoint(*ep))
                            .collect(),
                        reachable_network_variables: sender_state
                            .reachable_network_variables
                            .clone(),
                        reachable_timesync_sources: sender_state.reachable_timesync_sources.clone(),
                        routers: sender_state.topology_boards.as_ref().clone(),
                        last_seen_ms: sender_state.last_seen_ms,
                        age_ms: now_ms.saturating_sub(sender_state.last_seen_ms),
                    })
                    .collect();
                Some(TopologySideRoute {
                    side_id,
                    side_name: side.name.to_string(),
                    reachable_endpoints: route
                        .reachable
                        .iter()
                        .copied()
                        .filter(|ep| !discovery::is_router_control_endpoint(*ep))
                        .collect(),
                    reachable_network_variables: route.reachable_network_variables.clone(),
                    reachable_timesync_sources: route.reachable_timesync_sources.clone(),
                    announcers,
                    last_seen_ms: route.last_seen_ms,
                    age_ms: now_ms.saturating_sub(route.last_seen_ms),
                })
            })
            .collect();
        let routers = self.advertised_discovery_topology_for_link_locked(&st, now_ms, true, None);
        let advertised_endpoints =
            self.advertised_discovery_endpoints_for_link_locked(&st, now_ms, true, None);
        let advertised_timesync_sources =
            self.advertised_discovery_timesync_sources_for_link_locked(&st, now_ms, None);
        let links = discovery::topology_links_from_boards(&routers);
        TopologySnapshot {
            advertised_endpoints,
            advertised_timesync_sources,
            routers,
            links,
            routes,
            current_announce_interval_ms: st.discovery_cadence.current_interval_ms,
            next_announce_ms: st.discovery_cadence.next_announce_ms,
        }
    }
}
