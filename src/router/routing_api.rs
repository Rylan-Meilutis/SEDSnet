//! Route mode/weight/priority/override API, peer leave/forget and discovery polling.

use super::*;

impl Router {
    /// Set the route-selection policy for traffic originating from `src`.
    ///
    /// `src == None` targets locally-originated router TX. `src == Some(side)` targets traffic
    /// that was received from a specific ingress side. `mode` only matters when more than one
    /// destination side is currently eligible.
    pub fn set_source_route_mode(
        &self,
        src: Option<RouterSideId>,
        mode: RouteSelectionMode,
    ) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        if let Some(src) = src {
            let _ = Self::side_ref(&st, src).map_err(|_| TelemetryError::BadArg)?;
        }
        // Keep an explicitly selected Fanout mode distinct from the absence
        // of a policy. With discovery enabled, no policy intentionally uses
        // adaptive single-path selection; explicit Fanout must override that.
        st.source_route_modes.insert(src, mode);
        st.route_selection_cursors.remove(&src);
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }

    /// Clear any source-specific route-selection override for `src`.
    pub fn clear_source_route_mode(&self, src: Option<RouterSideId>) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        if let Some(src) = src {
            let _ = Self::side_ref(&st, src).map_err(|_| TelemetryError::BadArg)?;
        }
        st.source_route_modes.remove(&src);
        st.route_selection_cursors.remove(&src);
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }

    /// Set the weighted-routing weight from `src` toward `dst`.
    ///
    /// Higher `weight` values make `dst` more likely to be chosen when the source route mode is
    /// [`RouteSelectionMode::Weighted`]. `src == None` applies to locally-originated TX.
    pub fn set_route_weight(
        &self,
        src: Option<RouterSideId>,
        dst: RouterSideId,
        weight: u32,
    ) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        let _ = Self::side_ref(&st, dst).map_err(|_| TelemetryError::BadArg)?;
        if let Some(src) = src {
            let _ = Self::side_ref(&st, src).map_err(|_| TelemetryError::BadArg)?;
        }
        st.route_weights.insert((src, dst), weight);
        st.route_selection_cursors.remove(&src);
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }

    /// Clear a previously configured weighted-routing weight override.
    pub fn clear_route_weight(
        &self,
        src: Option<RouterSideId>,
        dst: RouterSideId,
    ) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        let _ = Self::side_ref(&st, dst).map_err(|_| TelemetryError::BadArg)?;
        if let Some(src) = src {
            let _ = Self::side_ref(&st, src).map_err(|_| TelemetryError::BadArg)?;
        }
        st.route_weights.remove(&(src, dst));
        st.route_selection_cursors.remove(&src);
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }

    /// Set the failover priority from `src` toward `dst`.
    ///
    /// Lower numeric `priority` wins when the source route mode is
    /// [`RouteSelectionMode::Failover`]. `src == None` applies to locally-originated TX.
    pub fn set_route_priority(
        &self,
        src: Option<RouterSideId>,
        dst: RouterSideId,
        priority: u32,
    ) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        let _ = Self::side_ref(&st, dst).map_err(|_| TelemetryError::BadArg)?;
        if let Some(src) = src {
            let _ = Self::side_ref(&st, src).map_err(|_| TelemetryError::BadArg)?;
        }
        st.route_priorities.insert((src, dst), priority);
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }

    /// Clear a previously configured failover priority override.
    pub fn clear_route_priority(
        &self,
        src: Option<RouterSideId>,
        dst: RouterSideId,
    ) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        let _ = Self::side_ref(&st, dst).map_err(|_| TelemetryError::BadArg)?;
        if let Some(src) = src {
            let _ = Self::side_ref(&st, src).map_err(|_| TelemetryError::BadArg)?;
        }
        st.route_priorities.remove(&(src, dst));
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }

    /// Allow or block routing from `src` toward `dst`.
    ///
    /// `src == None` controls locally-originated router TX. `enabled == false` is the sink-like
    /// building block for disabling specific directions without changing router construction mode.
    pub fn set_route(
        &self,
        src: Option<RouterSideId>,
        dst: RouterSideId,
        enabled: bool,
    ) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        let _ = Self::side_ref(&st, dst).map_err(|_| TelemetryError::BadArg)?;
        if let Some(src) = src {
            let _ = Self::side_ref(&st, src).map_err(|_| TelemetryError::BadArg)?;
        }
        st.route_overrides.insert((src, dst), enabled);
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }

    /// Allow or block routing for a specific `DataType` from `src` toward `dst`.
    ///
    /// Typed route rules act as allowlists once any rule exists for the `(src, ty)` pair.
    /// `src == None` targets locally-originated router TX.
    pub fn set_typed_route(
        &self,
        src: Option<RouterSideId>,
        ty: DataType,
        dst: RouterSideId,
        enabled: bool,
    ) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        let _ = Self::side_ref(&st, dst).map_err(|_| TelemetryError::BadArg)?;
        if let Some(src) = src {
            let _ = Self::side_ref(&st, src).map_err(|_| TelemetryError::BadArg)?;
        }
        st.typed_route_overrides
            .insert((src, ty.as_u32(), dst), enabled);
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }

    /// Clear a typed route override for the `(src, ty, dst)` triple.
    pub fn clear_typed_route(
        &self,
        src: Option<RouterSideId>,
        ty: DataType,
        dst: RouterSideId,
    ) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        let _ = Self::side_ref(&st, dst).map_err(|_| TelemetryError::BadArg)?;
        if let Some(src) = src {
            let _ = Self::side_ref(&st, src).map_err(|_| TelemetryError::BadArg)?;
        }
        st.typed_route_overrides.remove(&(src, ty.as_u32(), dst));
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }

    /// Clear a non-typed route override so the router falls back to default behavior.
    pub fn clear_route(&self, src: Option<RouterSideId>, dst: RouterSideId) -> TelemetryResult<()> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        let _ = Self::side_ref(&st, dst).map_err(|_| TelemetryError::BadArg)?;
        if let Some(src) = src {
            let _ = Self::side_ref(&st, src).map_err(|_| TelemetryError::BadArg)?;
        }
        st.route_overrides.remove(&(src, dst));
        Self::note_discovery_topology_change_locked(&mut st, now_ms);
        Ok(())
    }

    /// Queue a built-in discovery advertisement describing this router's local endpoints.
    pub fn announce_discovery(&self) -> TelemetryResult<()> {
        self.queue_discovery_announce(true, false)
    }

    /// Broadcast that this router is leaving so peers can prune topology immediately.
    pub fn announce_leave(&self) -> TelemetryResult<()> {
        let sender = self.sender_arc();
        let pkt = discovery::build_discovery_leave(sender.as_ref(), self.clock.now_ms())?;
        self.tx_item(RouterTxItem::Broadcast(RouterItem::Packet(pkt)))
    }

    /// Forget `hostname` as a reachable peer now, for an application that has
    /// established by its own means that the peer is out of range (for
    /// example a link-loss or takeover decision), instead of waiting for its
    /// discovery routes to expire (`DISCOVERY_ROUTE_TTL_MS`).
    ///
    /// Its routes go as if it had sent a discovery leave, so no new reliable
    /// frame is owed to it. It is also retired from the destinations of every
    /// pending end-to-end reliable frame: a frame then completes once its
    /// remaining destinations acknowledge it, and a frame owed to no one else
    /// completes now. This is the caller's decision, not a receipt from the
    /// peer, which is why topology expiry alone never does it. The peer
    /// returns with its next discovery announcement.
    ///
    /// Returns the number of pending frames it was retired from.
    pub fn forget_peer(&self, hostname: &str) -> TelemetryResult<usize> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        let leaving = Self::canonical_sender_locked(&st, hostname);
        if Self::remove_discovery_peer_locked(&mut st, &leaving)? {
            Self::note_discovery_topology_change_locked(&mut st, now_ms);
            self.reconcile_end_to_end_reliable_destinations_locked(&mut st)?;
        }
        let mut owners = vec![Self::sender_hash(&leaving)];
        if let Some(entry) = st.address_book.get(leaving.as_str()) {
            owners.push(u64::from(entry.address));
        }
        drop(st);
        self.retire_owners_from_pending(&owners, false)
    }

    /// After a segment proxy's Ordered frame exhausted: remove the owners that
    /// missed it from the later frames of the same stream it still holds, and
    /// drop a frame owed to those owners alone. The remaining frames are
    /// released in order by `release_ordered_successors`.
    pub(super) fn retire_ordered_gap_owners_locked(st: &mut RouterInner, gaps: &[(u32, Vec<u64>)]) {
        let RouterInner {
            end_to_end_reliable_tx,
            reliable_exhausted,
            ..
        } = st;
        end_to_end_reliable_tx.retain(|_, sent| {
            let Some(owners) = sent
                .ordered_type
                .and_then(|ty| gaps.iter().find(|(gap_ty, _)| *gap_ty == ty))
                .map(|(_, owners)| owners)
            else {
                return true;
            };
            let before = sent.pending_destinations.len();
            for owner in owners {
                sent.pending_destinations.remove(owner);
            }
            let removed = (before - sent.pending_destinations.len()) as u64;
            if removed == 0 {
                return true;
            }
            let c = &mut *reliable_exhausted;
            c.silent_owner_retired_ordered = c.silent_owner_retired_ordered.saturating_add(removed);
            if !sent.pending_destinations.is_empty() {
                return true;
            }
            if Self::frozen_owner_count(&sent.data) as u64 > removed {
                c.silent_owner_completed_ordered =
                    c.silent_owner_completed_ordered.saturating_add(1);
            }
            false
        });
    }

    /// Retires `owners` from every pending end-to-end frame: a frame then
    /// completes once its remaining owners acknowledge it, and one owed to no
    /// one else completes now. An ABORT or urgent frame is never completed
    /// this way (as with complete_reliable): it keeps such an owner while no
    /// one else still owes it, and retries out its own span. Returns the
    /// number of frames retired from.
    pub(super) fn retire_owners_from_pending(
        &self,
        owners: &[u64],
        silent: bool,
    ) -> TelemetryResult<usize> {
        let mut st = self.state.lock();
        let mut retired = 0;
        let mut completed = Vec::new();
        let RouterInner {
            end_to_end_reliable_tx,
            reliable_exhausted,
            ..
        } = &mut *st;
        for (packet_id, sent) in end_to_end_reliable_tx.iter_mut() {
            let protected = Self::item_data_type(&sent.data)
                .is_ok_and(|ty| crate::type_is_urgent(ty) || *ty.as_str() == *"ABORT");
            // A silent owner stays owed every Ordered, ABORT and urgent frame:
            // only the application decides to forget a peer from those.
            if silent && (protected || sent.ordered_type.is_some()) {
                continue;
            }
            if protected
                && sent
                    .pending_destinations
                    .keys()
                    .all(|owner| owners.contains(owner))
            {
                continue;
            }
            let before = sent.pending_destinations.len();
            for owner in owners {
                sent.pending_destinations.remove(owner);
            }
            let removed = (before - sent.pending_destinations.len()) as u64;
            if removed != 0 {
                retired += 1;
                let done = sent.pending_destinations.is_empty();
                if done {
                    completed.push(*packet_id);
                }
                if silent {
                    let c = &mut *reliable_exhausted;
                    let ordered = sent.ordered_type.is_some();
                    let (owners_n, frames_n) = if ordered {
                        (
                            &mut c.silent_owner_retired_ordered,
                            &mut c.silent_owner_completed_ordered,
                        )
                    } else {
                        (
                            &mut c.silent_owner_retired_unordered,
                            &mut c.silent_owner_completed_unordered,
                        )
                    };
                    *owners_n = owners_n.saturating_add(removed);
                    // Completed for owners that acknowledged it, not a frame
                    // owed to the silent owner alone.
                    if done && Self::frozen_owner_count(&sent.data) as u64 > removed {
                        *frames_n = frames_n.saturating_add(1);
                    }
                }
            }
        }
        #[cfg(feature = "std")]
        let mut finished = Vec::new();
        for packet_id in completed {
            #[cfg(feature = "std")]
            if let Some(sent) = st.end_to_end_reliable_tx.remove(&packet_id) {
                finished.push((packet_id, sent, completion::serial()));
            }
            #[cfg(not(feature = "std"))]
            st.end_to_end_reliable_tx.remove(&packet_id);
        }
        drop(st);
        self.release_ordered_successors()?;
        #[cfg(feature = "std")]
        for (packet_id, sent, cutoff) in finished {
            self.retire_completed_writes(packet_id, &sent, cutoff);
        }
        Ok(retired)
    }

    /// Queue a discovery advertisement if the adaptive cadence says one is due.
    pub fn poll_discovery(&self) -> TelemetryResult<bool> {
        // Keep ordinary route/liveness cadence independent of schema pressure.
        let mut emitted = self.poll_discovery_announce()?;
        // Find the sides whose schema response may be due under one lock;
        // only those take poll_schema_response_on_side (which re-checks).
        // Idle, this is one lock per poll instead of two per side.
        let mut next = 0;
        loop {
            let due = {
                let st = self.state.lock();
                let mut now = None;
                (next..st.sides.len()).find(|&side| {
                    st.sides[side].is_some()
                        && Self::schema_response_may_be_due_locked(&st, side, || {
                            *now.get_or_insert_with(|| self.clock.now_ms())
                        })
                })
            };
            let Some(side) = due else { break };
            emitted |= self.poll_schema_response_on_side(side)?;
            next = side + 1;
        }
        Ok(emitted)
    }

    pub fn request_topology(&self) -> TelemetryResult<()> {
        let sender = self.sender_arc();
        let pkt =
            discovery::build_discovery_topology_request(sender.as_ref(), self.clock.now_ms())?;
        self.tx_item(RouterTxItem::Broadcast(RouterItem::Packet(pkt)))
    }

    pub fn request_schema(&self) -> TelemetryResult<()> {
        let sender = self.sender_arc();
        let pkt = discovery::build_discovery_schema_request(sender.as_ref(), self.clock.now_ms())?;
        self.tx_item(RouterTxItem::Broadcast(RouterItem::Packet(pkt)))
    }

    /// Mark a data type as a network-managed variable.
    ///
    /// The router caches the latest packet for this type when it is locally transmitted or
    /// received from the network. Peers can request the latest cached value and the router will
    /// replay the original value packet, so user endpoint handlers see the same API shape as a
    /// normal update.
    pub fn enable_managed_variable(&self, ty: DataType) -> TelemetryResult<()> {
        self.enable_network_variable(ty, NetworkVariablePermissions::READ_WRITE)
    }
}
