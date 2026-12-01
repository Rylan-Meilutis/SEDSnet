//! Side TX/RX outcome notes and the managed-variable packet cache.

use super::*;

impl Router {
    pub(super) const END_TO_END_ACK_SENDER: &'static str = "E2EACK";
    pub(super) const END_TO_END_ACK_PREFIX: &'static str = "E2EACK:";

    #[inline]
    pub(super) fn side_ref(st: &RouterInner, side: RouterSideId) -> TelemetryResult<&RouterSide> {
        st.sides
            .get(side)
            .and_then(|side| side.as_ref())
            .ok_or(TelemetryError::HandlerError("router: invalid side id"))
    }

    /// A completed side handoff: the adaptive-route throughput sample and the
    /// success statistics, under one lock and one clock read.
    pub(super) fn note_side_tx_complete(
        &self,
        side: RouterSideId,
        ty: DataType,
        bytes: usize,
        relayed: bool,
        attempts: usize,
        started_ms: u64,
    ) {
        let ended_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        Self::record_side_tx_sample_locked(&mut st, side, bytes, started_ms, ended_ms);
        self.note_side_tx_success_locked(&mut st, side, ty, bytes, relayed, attempts, ended_ms);
    }

    #[allow(clippy::too_many_arguments)]
    fn note_side_tx_success_locked(
        &self,
        st: &mut RouterInner,
        side: RouterSideId,
        ty: DataType,
        bytes: usize,
        relayed: bool,
        attempts: usize,
        now_ms: u64,
    ) {
        if ty == crate::DataType::DiscoveryAnnounce
            && !relayed
            && let Some(throttle) = st.discovery_side_throttle.get_mut(&side)
        {
            throttle.last_liveness_tx_ms = now_ms;
        }
        #[cfg(feature = "timesync")]
        if Self::is_timesync_type(ty) {
            let now = now_ms;
            if Self::side_is_slow_control_link_locked(st, side, now) {
                st.timesync_side_throttle
                    .entry(side)
                    .or_default()
                    .next_allowed_ms = now.saturating_add(TIMESYNC_SLOW_LINK_MIN_INTERVAL_MS);
            } else {
                st.timesync_side_throttle.remove(&side);
            }
        }
        let entry = st.side_runtime_stats.entry(side).or_default();
        entry.note_tx(ty, bytes, relayed, attempts.saturating_sub(1));
    }

    pub(super) fn note_side_tx_failure(&self, side: RouterSideId, ty: DataType, attempts: usize) {
        let mut st = self.state.lock();
        if side < 64 {
            st.tx_failed_sides |= 1 << side;
        }
        st.total_handler_failures = st.total_handler_failures.saturating_add(1);
        st.total_handler_retries = st.total_handler_retries.saturating_add(attempts as u64);
        let entry = st.side_runtime_stats.entry(side).or_default();
        entry.note_tx_failure(ty, attempts);
        // A refusal is backpressure: the side's driver is full.
        #[cfg(feature = "path-estimation")]
        if let Some(stats) = st.adaptive_route_stats.get_mut(&side) {
            stats.note_refusal(self.clock.now_ms());
        }
    }

    pub(super) fn note_side_rx(
        &self,
        side: RouterSideId,
        ty: DataType,
        bytes: usize,
        relayed: bool,
    ) {
        let mut st = self.state.lock();
        let entry = st.side_runtime_stats.entry(side).or_default();
        entry.note_rx(ty, bytes, relayed);
    }

    pub(super) fn note_side_local_delivery(&self, side: RouterSideId, ty: DataType) {
        let mut st = self.state.lock();
        let entry = st.side_runtime_stats.entry(side).or_default();
        entry.note_local_delivery(ty);
    }

    pub(super) fn note_side_local_handler_failure(
        &self,
        side: RouterSideId,
        ty: DataType,
        retries: usize,
    ) {
        let mut st = self.state.lock();
        let entry = st.side_runtime_stats.entry(side).or_default();
        entry.note_local_handler_failure(ty, retries);
    }

    /// `local`: written, seeded or sent by this router, not received.
    pub(super) fn cache_managed_variable_packet(
        &self,
        pkt: &Packet,
        notify_handlers: bool,
        source_side: Option<RouterSideId>,
        local: bool,
    ) -> TelemetryResult<()> {
        let sender_address = pkt
            .sender()
            .strip_prefix("@addr:")
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or_else(|| sender_address_u32(pkt.sender()));
        let handlers = {
            let mut st = self.state.lock();
            if !st.is_managed_variable(pkt.data_type().as_u32()) {
                return Ok(());
            }
            let existing = st
                .local_services
                .as_ref()
                .expect("local services enabled")
                .managed_variable_latest
                .get(&pkt.data_type().as_u32());
            // Sender-local timestamps can order updates from one authoritative
            // writer even before network time is available. They cannot order
            // a restored local seed against a remote writer, and packet nonces
            // are deliberately pseudo-random deduplication keys rather than
            // revisions. Accept equal-timestamp updates in arrival order so
            // rapid toggles made during one clock tick are not discarded.
            // The time-base epoch orders first: a write made after a network
            // time step back supersedes the writer's earlier ones, and a late
            // copy stamped before the step never supersedes it.
            if existing.is_some_and(|entry| {
                sender_address == entry.sender_address && managed_stamp_is_older(pkt, &entry.packet)
            }) {
                return Ok(());
            }
            let (packet_is_own, own) =
                existing.map_or((local, None), |entry| entry.own_after(pkt, local));
            // A proxy may change only the frozen transport recipients when
            // returning this exact source observation. That is not a new
            // application revision and must not replay update side effects.
            let changed = existing.is_none_or(|entry| entry.packet.packet_id() != pkt.packet_id());
            let upstream = existing
                .filter(|_| !changed)
                .and_then(|entry| entry.upstream)
                .or_else(|| {
                    source_side
                        .and_then(|side| side.checked_add(1))
                        .and_then(core::num::NonZeroUsize::new)
                });
            // A B-tree leaf reserves eleven values, even for one variable.
            // Keep that sparse root small; reuse each box on later updates so
            // frequent state changes introduce no allocator churn.
            let updated = ManagedVariableCacheEntry {
                packet: pkt.clone(),
                sender_address,
                packet_is_own,
                own,
                cached_at_ms: self.clock.now_ms(),
                upstream,
            };
            st.local_services
                .as_mut()
                .expect("local services enabled")
                .note_managed_cache();
            if let Some(entry) = st
                .local_services
                .as_mut()
                .expect("local services enabled")
                .managed_variable_latest
                .get_mut(&pkt.data_type().as_u32())
            {
                **entry = updated;
            } else {
                st.local_services
                    .as_mut()
                    .expect("local services enabled")
                    .managed_variable_latest
                    .insert(pkt.data_type().as_u32(), Box::new(updated));
            }
            if notify_handlers && changed {
                st.local_services
                    .as_ref()
                    .expect("local services enabled")
                    .network_variable_update_handlers
                    .get(&pkt.data_type().as_u32())
                    .cloned()
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        };
        for handler in handlers {
            (handler.handler)(pkt)?;
        }
        Ok(())
    }

    /// `local`: this router originated the packet (not forwarding one it received).
    pub(super) fn remember_managed_variable_packet(
        &self,
        pkt: &Packet,
        local: bool,
    ) -> TelemetryResult<()> {
        self.cache_managed_variable_packet(pkt, true, None, local)
    }

    /// This router's own latest value of a network variable: the last packet
    /// it wrote, seeded or sent for this type, even after a value received
    /// from the network (another sender's report of the same type) became the
    /// newest cached observation. A writer answers requests with this value.
    /// None when it has written none, or the cache was invalidated or cleared
    /// since.
    pub fn own_network_variable(&self, ty: DataType) -> Option<Packet> {
        let st = self.state.lock();
        st.local_services
            .as_ref()?
            .managed_variable_latest
            .get(&ty.as_u32())
            .and_then(|entry| entry.own_packet())
            .cloned()
    }

    pub(super) fn managed_variable_latest(&self, ty: DataType) -> Option<Packet> {
        let st = self.state.lock();
        st.local_services
            .as_ref()?
            .managed_variable_latest
            .get(&ty.as_u32())
            .map(|entry| entry.packet.clone())
    }

    pub(super) fn managed_variable_latest_with_age(&self, ty: DataType) -> Option<(Packet, u64)> {
        let now_ms = self.clock.now_ms();
        let st = self.state.lock();
        st.local_services
            .as_ref()?
            .managed_variable_latest
            .get(&ty.as_u32())
            .map(|entry| {
                (
                    entry.packet.clone(),
                    now_ms.saturating_sub(entry.cached_at_ms),
                )
            })
    }

    pub(super) fn is_managed_variable_type(&self, ty: DataType) -> bool {
        if self.managed_filter.load(Ordering::Acquire) & ManagedTypes::filter_bit(ty.as_u32()) == 0
        {
            return false;
        }
        let st = self.state.lock();
        st.is_managed_variable(ty.as_u32())
    }

    pub(super) fn managed_variable_permissions_locked(
        st: &RouterInner,
        ty: DataType,
    ) -> NetworkVariablePermissions {
        let Some(local) = st.local_services.as_ref() else {
            return NetworkVariablePermissions::NONE;
        };
        local
            .managed_variable_permissions
            .get(&ty.as_u32())
            .copied()
            .unwrap_or(NetworkVariablePermissions::READ_WRITE)
    }

    pub(super) fn can_read_managed_variable(&self, ty: DataType) -> bool {
        let st = self.state.lock();
        Self::managed_variable_permissions_locked(&st, ty).read
    }

    pub(super) fn can_write_managed_variable(&self, ty: DataType) -> bool {
        let st = self.state.lock();
        Self::managed_variable_permissions_locked(&st, ty).write
    }

    #[inline]
    pub(super) fn ensure_side_ingress_enabled(&self, side: RouterSideId) -> TelemetryResult<()> {
        let st = self.state.lock();
        let side_ref = Self::side_ref(&st, side)?;
        if side_ref.opts.ingress_enabled {
            Ok(())
        } else {
            Err(TelemetryError::HandlerError(
                "router: ingress disabled for side id",
            ))
        }
    }

    #[inline]
    pub(super) fn default_route_enabled(
        &self,
        src: Option<RouterSideId>,
        dst: RouterSideId,
    ) -> bool {
        src != Some(dst)
    }
}
