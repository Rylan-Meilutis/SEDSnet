//! Side registration, removal and per-side settings.

use super::*;

impl Router {
    /// Register a side whose TX callback consumes packed packet bytes.
    ///
    /// `name` is exported in topology/debug views and does not affect routing semantics.
    /// `tx` is called whenever the router decides to send a packet toward this side.
    ///
    /// The default options disable the router's per-link reliable framing on this side. Use
    /// [`Router::add_side_packed_with_options`] when this hop should participate in router
    /// reliable ACK/retransmit behavior.
    pub fn add_side_packed<N, F>(&self, name: N, tx: F) -> RouterSideId
    where
        N: AsRef<str>,
        F: Fn(&[u8]) -> TelemetryResult<()> + Send + Sync + 'static,
    {
        self.add_side_packed_with_options(name, tx, RouterSideOptions::default())
    }

    /// Register a packed side with the compact small-packet transport preset enabled.
    ///
    /// `max_frame_bytes == 0` keeps header-template reuse enabled without chunking.
    pub fn add_side_packed_small_packets<N, F>(
        &self,
        name: N,
        tx: F,
        max_frame_bytes: usize,
    ) -> RouterSideId
    where
        N: AsRef<str>,
        F: Fn(&[u8]) -> TelemetryResult<()> + Send + Sync + 'static,
    {
        self.add_side_packed_with_options(
            name,
            tx,
            RouterSideOptions::default().with_small_packet_transport(max_frame_bytes),
        )
    }

    /// Register a packed-output side with explicit side options.
    ///
    /// `opts.reliable_enabled` enables the router's per-hop reliable framing on this side only.
    /// That means reliable schema traffic on this side uses router-managed ACKs, packet requests,
    /// and retransmits before the bytes reach `tx`.
    ///
    /// `opts.link_local_enabled` allows link-local-only endpoints and discovery routes to use this
    /// side. `ingress_enabled` and `egress_enabled` set the initial directional policy.
    pub fn add_side_packed_with_options<N, F>(
        &self,
        name: N,
        tx: F,
        opts: RouterSideOptions,
    ) -> RouterSideId
    where
        N: AsRef<str>,
        F: Fn(&[u8]) -> TelemetryResult<()> + Send + Sync + 'static,
    {
        let mut st = self.state.lock();
        let side = Some(RouterSide {
            name: Arc::from(name.as_ref()),
            tx_handler: RouterTxHandlerFn::Packed(Arc::new(tx)),
            opts,
        });
        let id = if let Some(id) = st.sides.iter().position(Option::is_none) {
            st.sides[id] = side;
            id
        } else {
            let id = st.sides.len();
            st.sides.push(side);
            id
        };
        st.side_runtime_stats
            .insert(id, Box::<SideRuntimeStatsInner>::default());
        self.fec_side_added(&mut st, id);
        st.side_transport
            .insert(id, Box::<SideTransportState>::default());
        Self::note_discovery_topology_change_locked(&mut st, self.clock.now_ms());
        id
    }

    /// Register a packed-output side whose callback also receives SEDSNet's
    /// logical scheduler priority for the frame.
    ///
    /// This is intended for asynchronous host transports that must queue the
    /// emitted bytes after this callback returns. Every compact/chunked frame
    /// belonging to a logical packet receives the same priority, so transport
    /// backpressure cannot erase discovery, shared-state, time-sync, or schema
    /// ordering.
    pub fn add_side_packed_with_priority_and_options<N, F>(
        &self,
        name: N,
        tx: F,
        opts: RouterSideOptions,
    ) -> RouterSideId
    where
        N: AsRef<str>,
        F: Fn(&[u8], u8) -> TelemetryResult<()> + Send + Sync + 'static,
    {
        let mut st = self.state.lock();
        let side = Some(RouterSide {
            name: Arc::from(name.as_ref()),
            tx_handler: RouterTxHandlerFn::PackedWithPriority(Arc::new(tx)),
            opts,
        });
        let id = if let Some(id) = st.sides.iter().position(Option::is_none) {
            st.sides[id] = side;
            id
        } else {
            let id = st.sides.len();
            st.sides.push(side);
            id
        };
        st.side_runtime_stats
            .insert(id, Box::<SideRuntimeStatsInner>::default());
        self.fec_side_added(&mut st, id);
        st.side_transport
            .insert(id, Box::<SideTransportState>::default());
        Self::note_discovery_topology_change_locked(&mut st, self.clock.now_ms());
        id
    }

    /// Register a side whose TX callback receives decoded [`Packet`] values.
    ///
    /// Packet-output sides do not preserve the packed reliable hop framing, so
    /// `RouterSideOptions::reliable_enabled` only has effect for packed sides.
    pub fn add_side_packet<N, F>(&self, name: N, tx: F) -> RouterSideId
    where
        N: AsRef<str>,
        F: Fn(&Packet) -> TelemetryResult<()> + Send + Sync + 'static,
    {
        self.add_side_packet_with_options(name, tx, RouterSideOptions::default())
    }

    /// Register a packet-output side with explicit side options.
    ///
    /// `opts.reliable_enabled` still records the operator's intent for this side, but packet-based
    /// callbacks receive decoded packets rather than the router's packed reliable hop framing.
    /// For router-managed per-link reliable sequencing and ACKs, use a packed side instead.
    pub fn add_side_packet_with_options<N, F>(
        &self,
        name: N,
        tx: F,
        opts: RouterSideOptions,
    ) -> RouterSideId
    where
        N: AsRef<str>,
        F: Fn(&Packet) -> TelemetryResult<()> + Send + Sync + 'static,
    {
        let mut st = self.state.lock();
        let side = Some(RouterSide {
            name: Arc::from(name.as_ref()),
            tx_handler: RouterTxHandlerFn::Packet(Arc::new(tx)),
            opts,
        });
        let id = if let Some(id) = st.sides.iter().position(Option::is_none) {
            st.sides[id] = side;
            id
        } else {
            let id = st.sides.len();
            st.sides.push(side);
            id
        };
        st.side_runtime_stats
            .insert(id, Box::<SideRuntimeStatsInner>::default());
        self.fec_side_added(&mut st, id);
        st.side_transport
            .insert(id, Box::<SideTransportState>::default());
        Self::note_discovery_topology_change_locked(&mut st, self.clock.now_ms());
        id
    }

    /// Remove a side while keeping existing side IDs stable.
    ///
    /// `side` must be an id returned earlier by one of the `add_side_*` calls. Removed side IDs
    /// are tombstoned rather than renumbered so cached IDs for the remaining sides stay valid.
    pub fn remove_side(&self, side: RouterSideId) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        {
            #[cfg(not(feature = "std"))]
            if self.side_tx_gate.is_active() {
                return Err(TelemetryError::Io("side tx busy"));
            }
            let mut st = self.state.lock();
            if st.reliable_return_routes.values().any(|route| {
                route.side == side && route.local_admission_token != 0 && route.admission_committing
            }) {
                return Err(TelemetryError::Io("side rx commit busy"));
            }

            #[cfg(feature = "std")]
            if st
                .side_transport
                .get(&side)
                .is_some_and(|state| state.tx_callback_gate.is_active())
            {
                return Err(TelemetryError::Io("side tx busy"));
            }
            let slot = st.sides.get_mut(side).ok_or(TelemetryError::BadArg)?;
            if slot.is_none() {
                return Err(TelemetryError::BadArg);
            }
            #[cfg(feature = "std")]
            self.invalidate_retry_side(side);
            *slot = None;
            #[cfg(feature = "latest-value-egress")]
            if st.latest_side() == Some(side) {
                st.latest_turn_phase = 0;
                st.latest_turn_credit = 0;
                st.tx_policy_flags &= 1;
            }
            while st.sides.last().is_some_and(Option::is_none) {
                st.sides.pop();
            }
            // Keep the small side table allocation for reuse. Embedded links can
            // disappear and return frequently; shrinking here turned every tail
            // remove/add cycle into a free/allocation pair. The retained capacity
            // remains owned by the router and is released when the router drops.
            st.route_overrides
                .retain(|(src_side, dst_side), _| *src_side != Some(side) && *dst_side != side);
            st.typed_route_overrides
                .retain(|(src_side, _, dst_side), _| *src_side != Some(side) && *dst_side != side);
            st.route_weights
                .retain(|(src_side, dst_side), _| *src_side != Some(side) && *dst_side != side);
            st.route_priorities
                .retain(|(src_side, dst_side), _| *src_side != Some(side) && *dst_side != side);
            st.source_route_modes.remove(&Some(side));
            st.route_selection_cursors.remove(&Some(side));
            st.adaptive_route_stats.remove(&side);
            #[cfg(feature = "path-estimation")]
            st.ordered_paths.retain(|_, path| *path != side);
            #[cfg(feature = "std")]
            st.destination_paths.retain(|(_, path), _| *path != side);
            st.discovery_side_throttle.remove(&side);
            #[cfg(feature = "timesync")]
            st.timesync_side_throttle.remove(&side);
            st.side_runtime_stats.remove(&side);
            st.side_transport.remove(&side);
            self.fec_side_removed(&mut st, side);
            #[cfg(feature = "batch-delta")]
            {
                st.batch_tx.remove(&side);
                self.batch_pending.store(
                    !st.batch_tx.is_empty(),
                    core::sync::atomic::Ordering::Relaxed,
                );
            }
            st.reliable_return_routes.retain(|_, route| {
                if route.side != side {
                    return true;
                }
                if route.local_admission_token != 0 {
                    route.admission_cancelled = true;
                    return true;
                }
                false
            });
            loop {
                let ty = st.transmit_queue.iter().find_map(|queued| {
                    (RouterInner::local_ordered_side(queued)
                        && matches!(&queued.item, RouterTxItem::ToSide { dst, .. } if *dst == side))
                    .then_some(queued.accepted_type)
                });
                let Some(ty) = ty else {
                    break;
                };
                st.cancel_accepted_type(ty);
            }
            st.refresh_retry_hint();
            st.retain_transmit(
                |queued| {
                    !matches!(&queued.item, RouterTxItem::ToSide { dst, .. } if *dst == side)
                        && !matches!(&queued.item, RouterTxItem::ReliableReplay { dst, .. } if *dst == side)
                },
            );
            st.received_queue.retain(|queued| queued.src != Some(side));
            st.reliable_tx.retain(|(side_id, _), _| *side_id != side);
            st.reliable_rx.retain(|(side_id, _), _| *side_id != side);
            {
                st.cancel_managed_refresh_side(side);
                st.discovery_routes.remove(&side);
                Self::note_discovery_topology_change_locked(&mut st, now_ms);
            }
        }
        if let Some(queue) = self.isr_rx_queue.as_ref() {
            let mut isr_rx = queue.try_lock()?;
            isr_rx.retain(|queued| queued.src != Some(side));
        }
        Ok(())
    }

    /// Opt one packed egress into newest-pending best-effort reports (default disabled).
    /// Local delivery and other sides are unchanged. Only never-attempted plaintext,
    /// non-contract, non-managed, unreliable data below priority200 may be replaced.
    /// One side per router, IDs0..126; None disables. Older source timestamps cannot
    /// replace newer pending values. Already attempted/partial owners always finish.
    #[cfg(feature = "latest-value-egress")]
    pub fn set_latest_value_side(&self, side: Option<RouterSideId>) -> TelemetryResult<()> {
        let mut st = self.state.lock();
        let encoded = if let Some(side) = side {
            if side >= 127 {
                return Err(TelemetryError::BadArg);
            }
            let entry = Self::side_ref(&st, side).map_err(|_| TelemetryError::BadArg)?;
            if matches!(entry.tx_handler, RouterTxHandlerFn::Packet(_)) {
                return Err(TelemetryError::BadArg);
            }
            ((side as u8) + 1) << 1
        } else {
            0
        };
        if encoded != 0 && st.latest_service_seq == u32::MAX {
            return Err(TelemetryError::BadArg);
        }
        st.latest_service_seq = st.latest_service_seq.saturating_add(1);
        st.tx_policy_flags = (st.tx_policy_flags & 1) | encoded;
        st.latest_turn_phase = 0;
        st.latest_turn_credit = 0;
        st.clear_canonical_turn_flags();
        Ok(())
    }

    /// Enable or disable ingress processing for a registered side.
    ///
    /// When disabled, ingress is rejected before local delivery, discovery learning, or forwarding.
    pub fn set_side_ingress_enabled(
        &self,
        side: RouterSideId,
        enabled: bool,
    ) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        if !enabled
            && st.reliable_return_routes.values().any(|route| {
                route.side == side && route.local_admission_token != 0 && route.admission_committing
            })
        {
            return Err(TelemetryError::Io("side rx commit busy"));
        }

        let side_ref = st
            .sides
            .get_mut(side)
            .and_then(|side| side.as_mut())
            .ok_or(TelemetryError::BadArg)?;
        side_ref.opts.ingress_enabled = enabled;
        if !enabled {
            for route in st.reliable_return_routes.values_mut() {
                if route.side == side && route.local_admission_token != 0 {
                    route.admission_cancelled = true;
                }
            }
        }
        if !enabled {
            st.cancel_managed_refresh_side(side);
        }
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }

    /// Declare a registered side point to point (or not): see
    /// [`crate::routing_config::SideOptions::point_to_point`].
    pub fn set_side_point_to_point(
        &self,
        side: RouterSideId,
        enabled: bool,
    ) -> TelemetryResult<()> {
        let mut st = self.state.lock();
        let side_ref = st
            .sides
            .get_mut(side)
            .and_then(|side| side.as_mut())
            .ok_or(TelemetryError::BadArg)?;
        side_ref.opts.point_to_point = enabled;
        Ok(())
    }

    /// Switch a registered side to (or from) compact bundles.
    #[cfg(feature = "compact-bundle")]
    pub fn set_side_compact_bundle(
        &self,
        side: RouterSideId,
        enabled: bool,
    ) -> TelemetryResult<()> {
        let mut st = self.state.lock();
        let side_ref = st
            .sides
            .get_mut(side)
            .and_then(|side| side.as_mut())
            .ok_or(TelemetryError::BadArg)?;
        side_ref.opts.compact_bundle = enabled;
        Ok(())
    }

    /// Whether the writer for `side` sends compact bundles: the side was
    /// opened (or switched) with [`crate::routing_config::SideOptions::compact_bundle`].
    /// Every node on such a link runs a bundle-capable build, so there is no
    /// negotiation and no legacy fallback on it.
    #[cfg(feature = "compact-bundle")]
    pub fn side_compact_bundle_active(&self, side: RouterSideId) -> bool {
        self.state
            .lock()
            .sides
            .get(side)
            .and_then(|side| side.as_ref())
            .is_some_and(|side| side.opts.compact_bundle)
    }

    /// Enable or disable egress toward a registered side.
    ///
    /// When `enabled` is `false`, the router keeps the side but stops routing packets toward it.
    pub fn set_side_egress_enabled(
        &self,
        side: RouterSideId,
        enabled: bool,
    ) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        let changed = st
            .sides
            .get(side)
            .and_then(|side| side.as_ref())
            .ok_or(TelemetryError::BadArg)?
            .opts
            .egress_enabled
            != enabled;
        if !enabled
            && changed
            && st.reliable_return_routes.values().any(|route| {
                route.side == side && route.local_admission_token != 0 && route.admission_committing
            })
        {
            return Err(TelemetryError::Io("side rx commit busy"));
        }

        let side_ref = st
            .sides
            .get_mut(side)
            .and_then(|side| side.as_mut())
            .ok_or(TelemetryError::BadArg)?;
        side_ref.opts.egress_enabled = enabled;
        if !enabled {
            st.cancel_managed_refresh_side(side);
            // Reasserting an unchanged receive-only policy is not a side
            // lifecycle event. Preserve revocation for an actual transition.
            if changed {
                for route in st.reliable_return_routes.values_mut() {
                    if route.side == side && route.local_admission_token != 0 {
                        route.admission_cancelled = true;
                    }
                }
            }
        }
        #[cfg(feature = "latest-value-egress")]
        if changed && st.latest_side() == Some(side) {
            if let Some(next) = st.latest_service_seq.checked_add(1) {
                st.latest_service_seq = next;
            } else {
                st.tx_policy_flags &= 1;
            }
            st.latest_turn_phase = 0;
            st.latest_turn_credit = 0;
            st.clear_canonical_turn_flags();
        }
        if !enabled {
            st.retain_transmit(
                |queued| {
                    !matches!(&queued.item, RouterTxItem::ToSide { dst, .. } if *dst == side)
                        && !matches!(&queued.item, RouterTxItem::ReliableReplay { dst, .. } if *dst == side)
                },
            );
        }
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }
}
