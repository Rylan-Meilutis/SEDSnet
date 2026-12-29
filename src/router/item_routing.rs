//! Item priorities, E2E sealing policy, target senders and wire contracts.

use super::*;

impl Router {
    pub(super) fn item_type_priority(data: &RouterItem) -> TelemetryResult<(DataType, u8)> {
        let (ty, control) = match data {
            RouterItem::Packet(pkt) => (
                pkt.data_type(),
                pkt.payload().len() <= 16
                    && pkt.endpoints().len() <= 3
                    && crate::small_frozen_control(
                        pkt.data_type(),
                        pkt.wire_target_senders().len(),
                        pkt.wire_shape(),
                    ),
            ),
            RouterItem::Packed(bytes) => {
                let frame = wire_format::peek_routing_frame_info_unchecked(bytes.as_ref())?;
                return Ok(Self::packed_type_priority(bytes.as_ref(), &frame));
            }
        };
        let priority = crate::scheduler_priority(ty);
        Ok((ty, if control { priority.max(254) } else { priority }))
    }

    /// `item_type_priority` for packed bytes whose routing frame is parsed.
    pub(super) fn packed_type_priority(
        bytes: &[u8],
        frame: &wire_format::RoutingFrameInfo<'_>,
    ) -> (DataType, u8) {
        let env = &frame.envelope;
        // Hop ACKs carry the original data type. Their validated
        // control header, not that type's bulk priority, releases credit.
        if bytes.len() <= 128 && frame.ack_only() {
            return (
                env.ty,
                crate::transport_priority(crate::DataType::ReliableAck),
            );
        }
        let control = bytes.len() <= 128
            && bytes.first().is_some_and(|flags| flags & 0x11 == 0)
            && env.endpoints().take(4).count() <= 3
            && crate::small_frozen_control(env.ty, env.target_senders().len(), env.wire_shape);
        let priority = crate::scheduler_priority(env.ty);
        (env.ty, if control { priority.max(254) } else { priority })
    }

    pub(super) fn router_item_priority(data: &RouterItem) -> TelemetryResult<u8> {
        Self::item_type_priority(data).map(|(_, priority)| priority)
    }

    pub(super) fn item_service_type_priority(
        &self,
        data: &RouterItem,
    ) -> TelemetryResult<(DataType, u8)> {
        let (ty, priority) = Self::item_type_priority(data)?;
        let priority = if self.is_managed_variable_type(ty) {
            crate::transport_priority(DataType::ManagedVariableValue)
        } else {
            priority
        };
        Ok((ty, priority))
    }

    pub(super) fn item_service_priority(&self, data: &RouterItem) -> TelemetryResult<u8> {
        self.item_service_type_priority(data)
            .map(|(_, priority)| priority)
    }

    #[inline]
    pub(super) fn router_item_priority_bumped(ty: DataType) -> u8 {
        crate::scheduler_priority(ty).saturating_add(16)
    }

    #[inline]
    pub(super) fn is_transient_tx_error(err: &TelemetryError) -> bool {
        matches!(
            err,
            TelemetryError::Io(
                "side tx busy"
                    | "memory pressure"
                    | "reliable window full"
                    | "shared priority queue saturated"
            )
        )
    }

    #[cfg(feature = "timesync")]
    pub(super) fn timesync_has_usable_time_locked(st: &TimeSyncRuntime, now_mono_ns: u64) -> bool {
        st.disciplined_clock.has_unix_time(now_mono_ns)
            || st
                .clock
                .current_time(now_mono_ns)
                .and_then(|reading| reading.unix_time_ms)
                .is_some()
    }

    pub(super) fn relay_send(
        &self,
        data: RouterItem,
        src: Option<RouterSideId>,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        if called_from_queue {
            return self.enqueue_to_sides(data, src, true);
        }

        let Some(data) = self.clear_intermediate_hop_targets(data, false)? else {
            return Ok(());
        };
        let RemoteSidePlan::Target(sides) = self.remote_side_plan(&data, src)?;
        for side in sides {
            #[cfg(feature = "latest-value-egress")]
            if self.queue_latest_egress(side, src, &data)? {
                continue;
            }
            self.tx_item_impl(
                RouterTxItem::ToSide {
                    src,
                    dst: side,
                    data: data.clone(),
                },
                true,
                false,
            )?;
        }

        Ok(())
    }

    pub(super) fn item_route_info(
        &self,
        data: &RouterItem,
    ) -> TelemetryResult<(crate::endpoint_list::EndpointList, DataType)> {
        use crate::endpoint_list::EndpointList;
        match data {
            RouterItem::Packet(pkt) => {
                pkt.validate()?;
                Ok((
                    EndpointList::sorted_unique(pkt.endpoints().iter().copied()),
                    pkt.data_type(),
                ))
            }
            RouterItem::Packed(bytes) => {
                let env = wire_format::peek_routing_envelope_unchecked(bytes.as_ref())?;
                Ok((EndpointList::sorted_unique(env.endpoints()), env.ty))
            }
        }
    }

    pub(super) fn unpack_packet_for_role(&self, bytes: &[u8]) -> TelemetryResult<Packet> {
        let managed = crate::memory_admission::supports_work_kinds()
            && wire_format::scheduling_type(bytes).is_some_and(|ty| {
                !is_internal_control_type(ty) && self.is_managed_variable_type(ty)
            });
        wire_format::unpack_packet_with_role_unchecked(bytes, managed)
    }

    pub(super) fn item_data_type(data: &RouterItem) -> TelemetryResult<DataType> {
        match data {
            RouterItem::Packet(pkt) => Ok(pkt.data_type()),
            RouterItem::Packed(bytes) => {
                Ok(wire_format::peek_routing_envelope_unchecked(bytes.as_ref())?.ty)
            }
        }
    }

    /// Whether this router can seal and open end-to-end frames: never in a
    /// build without the `cryptography` feature (none of that code links).
    pub(super) fn e2e_crypto_supported(&self) -> bool {
        cfg!(feature = "cryptography")
            && self.cfg.e2e_encryption() != RouterE2eEncryptionMode::Disabled
            && crate::crypto::registered_crypto_available()
    }

    pub(super) fn should_require_e2e_for_type(&self, ty: DataType) -> bool {
        if is_internal_control_type(ty) {
            return false;
        }
        match self.cfg.e2e_encryption() {
            RouterE2eEncryptionMode::Disabled => {
                message_e2e_encryption_policy(ty) == E2eEncryptionPolicy::RequireOn
            }
            RouterE2eEncryptionMode::RequiredOnly => {
                message_e2e_encryption_policy(ty) == E2eEncryptionPolicy::RequireOn
            }
            RouterE2eEncryptionMode::Preferred => matches!(
                message_e2e_encryption_policy(ty),
                E2eEncryptionPolicy::PreferOn | E2eEncryptionPolicy::RequireOn
            ),
            RouterE2eEncryptionMode::ForceAll => true,
        }
    }

    /// Whether a plaintext frame of `ty` is refused for local consumption
    /// (still relayed): `RequireOn` types, and every type under `ForceAll`.
    /// Never in a build without `cryptography`, which cannot open sealed
    /// frames and takes plaintext of every type (see `Router::new`'s
    /// start-up warning); the check costs nothing there.
    // Without `cryptography` this is `false`, folded at every call site.
    #[cfg_attr(not(feature = "cryptography"), inline(always))]
    pub(super) fn plaintext_refused(&self, ty: DataType) -> bool {
        if !cfg!(feature = "cryptography") || is_internal_control_type(ty) {
            return false;
        }
        self.cfg.e2e_encryption() == RouterE2eEncryptionMode::ForceAll
            || message_e2e_encryption_policy(ty) == E2eEncryptionPolicy::RequireOn
    }

    /// How far a received application frame is trusted with its source's
    /// window (see `RxTrust`). A sealed frame is opened here unless
    /// `known_opened` (its packet ID was taken, which opens it).
    #[cfg(feature = "cryptography")]
    pub(super) fn rx_trust(
        &self,
        data: &RouterItem,
        known_opened: bool,
    ) -> super::replay_window::RxTrust {
        self.rx_trust_opening(data, known_opened).0
    }

    /// [`Self::rx_trust`], also returning the packet a sealed frame opened
    /// to when it was opened here (the receive path hands it on, so a frame
    /// is not opened twice).
    #[cfg(feature = "cryptography")]
    pub(super) fn rx_trust_opening(
        &self,
        data: &RouterItem,
        known_opened: bool,
    ) -> (super::replay_window::RxTrust, Option<Packet>) {
        use super::replay_window::RxTrust;
        let (ty, source) = match data {
            RouterItem::Packet(pkt) => (pkt.data_type(), sender_address_u32(pkt.sender())),
            RouterItem::Packed(bytes) => {
                if wire_format::frame_is_sealed(bytes.as_ref()) {
                    if !self.e2e_crypto_supported() {
                        return (RxTrust::Unverified, None);
                    }
                    if known_opened {
                        return (RxTrust::Opened, None);
                    }
                    return match self.unpack_packet_for_role(bytes.as_ref()) {
                        Ok(pkt) => (RxTrust::Opened, Some(pkt)),
                        Err(_) => (RxTrust::Untrusted, None),
                    };
                }
                match wire_format::peek_routing_envelope_unchecked(bytes.as_ref()) {
                    Ok(env) => (env.ty, env.source_address),
                    Err(_) => return (RxTrust::Plain, None),
                }
            }
        };
        let trust = if is_internal_control_type(ty) {
            RxTrust::Plain
        } else if self.plaintext_refused(ty) || self.state.lock().rx_replay.sealed_seen(source) {
            RxTrust::Untrusted
        } else {
            RxTrust::Plain
        };
        (trust, None)
    }

    /// A plaintext frame of `ty` from `source` delivered although `source`
    /// seals (a preferred-sealed type under `Preferred`): counted as a
    /// downgrade, the alarm an application can read in
    /// `AntiReplayStats::plaintext_downgrades`. Authenticate and alarm,
    /// never drop.
    #[cfg(feature = "cryptography")]
    pub(super) fn note_plaintext_delivery(&self, ty: DataType, source: u32) {
        if is_internal_control_type(ty)
            || self.cfg.e2e_encryption() != RouterE2eEncryptionMode::Preferred
            || message_e2e_encryption_policy(ty) != E2eEncryptionPolicy::PreferOn
        {
            return;
        }
        let mut st = self.state.lock();
        if st.rx_replay.sealed_seen(source) {
            st.rx_replay.stats.plaintext_downgrades += 1;
        }
    }

    pub(super) fn ensure_e2e_policy_supported_for_type(&self, ty: DataType) -> TelemetryResult<()> {
        if self.should_require_e2e_for_type(ty) && !self.e2e_crypto_supported() {
            return Err(TelemetryError::BadArg);
        }
        Ok(())
    }

    /// [`Self::ensure_e2e_policy_supported_for_type`] for egress: an already
    /// sealed frame is forwarded unchanged, so it needs no local cryptography.
    pub(super) fn ensure_e2e_egress_supported(
        &self,
        ty: DataType,
        data: &RouterItem,
    ) -> TelemetryResult<()> {
        match self.ensure_e2e_policy_supported_for_type(ty) {
            Err(_) if matches!(data, RouterItem::Packed(b) if wire_format::frame_is_sealed(b)) => {
                Ok(())
            }
            other => other,
        }
    }

    pub(super) fn e2e_seal_config_for_type(
        &self,
        ty: DataType,
    ) -> Option<wire_format::E2eSealConfig> {
        if self.should_require_e2e_for_type(ty) && self.e2e_crypto_supported() {
            Some(self.e2e_seal_config())
        } else {
            None
        }
    }

    /// [`Self::e2e_seal_config_for_type`] for a frame whose source address
    /// `source` gives: only a frame this router originates is sealed here.
    /// Another origin's plaintext is forwarded as it came, never sealed by a
    /// relay (that would vouch for a frame the relay cannot authenticate),
    /// and a receiver opens only a seal whose sealer is the frame's source.
    #[inline]
    fn e2e_seal_config_for_source(
        &self,
        ty: DataType,
        source: impl FnOnce() -> u32,
    ) -> Option<wire_format::E2eSealConfig> {
        let seal = self.e2e_seal_config_for_type(ty)?;
        #[cfg(feature = "cryptography")]
        if seal.sealer != source() {
            return None;
        }
        #[cfg(not(feature = "cryptography"))]
        let _ = source;
        Some(seal)
    }

    /// This router as a sealer: its key, source address, boot epoch and
    /// nonce salt (see `wire_format`'s seal nonce).
    pub(super) fn e2e_seal_config(&self) -> wire_format::E2eSealConfig {
        wire_format::E2eSealConfig {
            key_id: self.cfg.e2e_key_id(),
            #[cfg(feature = "cryptography")]
            sealer: self.e2e_sealer.load(Ordering::Relaxed),
            #[cfg(feature = "cryptography")]
            epoch: self.origin_epoch,
            #[cfg(feature = "cryptography")]
            salt: self.e2e_salt,
        }
    }

    #[inline]
    pub(crate) fn pack_packet_for_router(
        &self,
        pkt: &Packet,
        reliable: Option<wire_format::ReliableHeader>,
    ) -> TelemetryResult<crate::SharedBytes> {
        {
            let e2e = self
                .e2e_seal_config_for_source(pkt.data_type(), || sender_address_u32(pkt.sender()));
            let reliable = reliable.or_else(|| {
                is_reliable_type(pkt.data_type()).then_some(wire_format::ReliableHeader {
                    flags: wire_format::RELIABLE_FLAG_UNSEQUENCED,
                    seq: 0,
                    ack: 0,
                })
            });
            wire_format::pack_routed_packet(
                pkt,
                reliable,
                pkt.wire_shape(),
                pkt.wire_target_senders(),
                e2e,
            )
            .map(crate::shared_bytes::convert)
        }
    }

    #[inline]
    fn pack_packet_for_contract(
        &self,
        pkt: &Packet,
        reliable: Option<wire_format::ReliableHeader>,
        shape: Option<MessageElement>,
        target_senders: &[u64],
    ) -> TelemetryResult<crate::SharedBytes> {
        {
            let e2e = self
                .e2e_seal_config_for_source(pkt.data_type(), || sender_address_u32(pkt.sender()));
            wire_format::pack_routed_packet(pkt, reliable, shape, target_senders, e2e)
                .map(crate::shared_bytes::convert)
        }
    }

    #[inline]
    pub(super) fn prepare_packed_for_remote(
        &self,
        bytes: crate::SharedBytes,
        reliable_override: Option<Option<wire_format::ReliableHeader>>,
    ) -> TelemetryResult<crate::SharedBytes> {
        // Both peeks parse the same admitted routing and reliable header.
        // Only sealing needs owned endpoint/target arrays.
        let routing = wire_format::peek_routing_frame_info_unchecked(bytes.as_ref())?;
        if routing.ack_only() || self.e2e_seal_config_for_type(routing.envelope.ty).is_none() {
            return Ok(bytes);
        }
        // Sealed once, by its origin: never opened and sealed again here (a
        // second seal could reuse the origin's nonce over other bytes). Only
        // the hop's reliable header changes, which is not authenticated.
        // Another origin's plaintext is forwarded as it came, the same way:
        // a relay never seals a frame it did not originate.
        if wire_format::frame_is_sealed(bytes.as_ref())
            || self
                .e2e_seal_config_for_source(routing.envelope.ty, || routing.envelope.source_address)
                .is_none()
        {
            return match reliable_override {
                Some(Some(hdr)) if routing.reliable != Some(hdr) => {
                    Ok(wire_format::rewrite_reliable_header_owned(
                        bytes.as_ref(),
                        hdr.flags,
                        hdr.seq,
                        hdr.ack,
                    )?
                    .map_or(bytes, crate::shared_bytes::convert))
                }
                _ => Ok(bytes),
            };
        }
        let frame = wire_format::peek_frame_info_unchecked(bytes.as_ref())?;
        let reliable = reliable_override.unwrap_or(frame.reliable);
        let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
        self.pack_packet_for_contract(
            &pkt,
            reliable,
            frame.envelope.wire_shape,
            &frame.envelope.target_senders,
        )
    }

    // Best-effort telemetry does not become reliable merely because discovery
    // currently sees one peer. Preserve explicit frozen receipt contracts and
    // managed-variable delivery even when the current schema is best effort.
    pub(super) fn item_requires_end_to_end_tracking(
        &self,
        data: &RouterItem,
        ty: DataType,
    ) -> TelemetryResult<bool> {
        if is_reliable_type(ty) || self.is_managed_variable_type(ty) {
            return Ok(true);
        }
        match data {
            RouterItem::Packet(packet) => Ok(!packet.wire_target_senders().is_empty()),
            RouterItem::Packed(bytes) => {
                let frame = wire_format::peek_routing_frame_info_unchecked(bytes.as_ref())?;
                Ok(frame.reliable.is_some() || frame.envelope.target_senders().len() != 0)
            }
        }
    }

    pub(super) fn item_target_senders<'a>(
        &self,
        data: &'a RouterItem,
    ) -> TelemetryResult<wire_format::TargetSenderSet<'a>> {
        match data {
            RouterItem::Packet(pkt) => Ok(wire_format::TargetSenderSet::Hashes(
                pkt.wire_target_senders(),
            )),
            RouterItem::Packed(bytes) => Ok(wire_format::peek_routing_envelope_unchecked(
                bytes.as_ref(),
            )?
            .target_sender_set()),
        }
    }

    pub(super) fn item_targets_another_sender(&self, data: &RouterItem) -> TelemetryResult<bool> {
        let local_hash = Self::sender_hash(self.sender_arc().as_ref());
        match data {
            RouterItem::Packet(pkt) => {
                Ok(pkt.wire_target_senders().iter().any(|v| *v != local_hash))
            }
            RouterItem::Packed(bytes) => {
                let env = wire_format::peek_routing_envelope_unchecked(bytes.as_ref())?;
                Ok(env.target_senders().any(|target| target != local_hash))
            }
        }
    }

    pub(super) fn item_targets_local_sender(&self, data: &RouterItem) -> TelemetryResult<bool> {
        let local_hash = Self::sender_hash(self.sender_arc().as_ref());
        match data {
            RouterItem::Packet(pkt) => Ok(pkt.wire_target_senders().is_empty()
                || pkt.wire_target_senders().contains(&local_hash)),
            RouterItem::Packed(bytes) => {
                let env = wire_format::peek_routing_envelope_unchecked(bytes.as_ref())?;
                Ok(env.target_senders().len() == 0
                    || env.target_senders().any(|target| target == local_hash))
            }
        }
    }

    pub(super) fn item_targets_router_as_intermediate_hop(
        &self,
        data: &RouterItem,
        endpoints: &[DataEndpoint],
    ) -> TelemetryResult<bool> {
        // Inspect borrowed owners once. ACK contracts identify receipt owners,
        // not managed-value proxies; unaddressed transit remains byte-identical.
        let local_target = match data {
            RouterItem::Packet(pkt) => {
                if pkt.wire_target_senders().is_empty() || is_internal_control_type(pkt.data_type())
                {
                    return Ok(false);
                }
                pkt.wire_target_senders()
                    .contains(&Self::sender_hash(self.sender_arc().as_ref()))
            }
            RouterItem::Packed(bytes) => {
                let env = wire_format::peek_routing_envelope_unchecked(bytes)?;
                if env.target_senders().len() == 0 || is_internal_control_type(env.ty) {
                    return Ok(false);
                }
                let local = Self::sender_hash(self.sender_arc().as_ref());
                env.target_senders().any(|owner| owner == local)
            }
        };
        Ok(local_target
            && !endpoints.iter().copied().any(|endpoint| {
                self.endpoint_has_packet_handler(endpoint)
                    || self.endpoint_has_packed_handler(endpoint)
            }))
    }

    pub(super) fn clear_intermediate_hop_targets(
        &self,
        data: RouterItem,
        called_from_queue: bool,
    ) -> TelemetryResult<Option<RouterItem>> {
        // Every explicitly targeted proxy resolves its own downstream segment,
        // including a publisher contract naming several independent bridges.
        // Ordinary broadcasts need no owned endpoint or target scratch.
        let has_targets = match &data {
            RouterItem::Packet(pkt) => !pkt.wire_target_senders().is_empty(),
            RouterItem::Packed(bytes) => {
                wire_format::peek_routing_envelope_unchecked(bytes)?
                    .target_senders()
                    .len()
                    != 0
            }
        };
        if !has_targets {
            return Ok(Some(data));
        }
        let (endpoints, _) = self.item_route_info(&data)?;
        if !self.item_targets_router_as_intermediate_hop(&data, &endpoints)? {
            return Ok(Some(data));
        }
        let pkt = match &data {
            RouterItem::Packet(pkt) => pkt.clone(),
            RouterItem::Packed(bytes) => self.unpack_packet_for_role(bytes.as_ref())?,
        };
        let reliable = match &data {
            RouterItem::Packet(_) => None,
            RouterItem::Packed(bytes) => {
                wire_format::peek_frame_info_unchecked(bytes.as_ref())?.reliable
            }
        };
        let shape = match &data {
            RouterItem::Packet(pkt) => pkt.wire_shape(),
            RouterItem::Packed(bytes) => {
                wire_format::peek_routing_envelope_unchecked(bytes.as_ref())?.wire_shape
            }
        };
        let upstream_id = Self::get_hash(&data);
        // A completed proxy still owns the aggregate receipt. A delayed parent
        // retry must not recreate an ordered child cohort and block successors.
        // Keep the alias too, so late child receipts remain consumed locally.
        // A receipt still queued toward the parent (say, physically refused)
        // already answers this retry; never stack a second one behind it.
        let completed_contract = {
            let st = self.state.lock();
            st.reliable_return_routes
                .get(&upstream_id)
                .filter(|route| route.delivery_completed)
                .and_then(|route| {
                    let queued = Self::receipt_queued_locked(&st, route.side, upstream_id);
                    route.upstream_contract.map(|contract| (contract, queued))
                })
        };
        if let Some(((_, _), true)) = completed_contract {
            return Ok(None);
        }
        if let Some(((packet_id, publisher_hash), _)) = completed_contract {
            self.queue_end_to_end_reliable_ack_for_sender_hash(
                packet_id,
                publisher_hash,
                called_from_queue,
            )?;
            return Ok(None);
        }
        let destinations = {
            let st = self.state.lock();
            let upstream = st
                .reliable_return_routes
                .get(&upstream_id)
                .map(|route| route.side);
            let mut pending =
                self.expected_end_to_end_destinations_locked(&st, &data, upstream, true, true)?;
            if pending.is_empty() {
                pending = self
                    .expected_end_to_end_destinations_locked(&st, &data, upstream, false, true)?;
            }
            pending
        };
        let targets: Vec<u64> = destinations.keys().copied().collect();
        if targets.is_empty() {
            if self.packet_has_local_delivery(&pkt) {
                self.queue_end_to_end_reliable_ack_for_packet_id(
                    upstream_id,
                    pkt.sender(),
                    called_from_queue,
                )?;
                return Ok(Some(data));
            }
            if !is_reliable_type(pkt.data_type()) && reliable.is_none() {
                return Err(TelemetryError::Io("no discovered route"));
            }
        }
        // Preserve the publisher's packet identity across proxy hops. The
        // alias and frozen reader cohort distinguish downstream receipts;
        // changing the nonce here would defeat deduplication around cycles.
        let forwarded = self.pack_packet_for_contract(&pkt, reliable, shape, &targets)?;
        let downstream_id = wire_format::packet_id_from_wire_unchecked(forwarded.as_ref())?;
        let forwarded = RouterItem::Packed(forwarded);
        let already_pending = self
            .state
            .lock()
            .end_to_end_reliable_tx
            .contains_key(&downstream_id);
        let ready = self.register_end_to_end_reliable_tx(&forwarded, Some(destinations))?;
        #[cfg(feature = "std")]
        if reliable_trace_enabled() {
            eprintln!(
                "[sedsnet-reliable] proxy retain upstream={upstream_id:#x} downstream={downstream_id:#x} existing={already_pending} ready={ready}"
            );
        }
        let publisher_hash = {
            let mut st = self.state.lock();
            let Some(mut route) = st.reliable_return_routes.get(&upstream_id).cloned() else {
                st.end_to_end_reliable_tx.remove(&downstream_id);
                return Err(TelemetryError::Io("no reliable return route"));
            };
            let publisher_hash =
                Self::sender_hash(&Self::canonical_sender_locked(&st, pkt.sender()));
            route.upstream_contract = Some((upstream_id, publisher_hash));
            if !Self::remember_reliable_return_route_locked(&mut st, downstream_id) {
                st.end_to_end_reliable_tx.remove(&downstream_id);
                return Err(TelemetryError::Io("reliable return route window full"));
            }
            st.reliable_return_routes.insert(downstream_id, route);
            // Accepted and queued downstream: this segment's receipt is due
            // now. The downstream cohort is this router's own contract, with
            // its own retries and exhaustion; a dead owner behind it must not
            // exhaust the publisher's write. Completion also turns a delayed
            // parent retry into a re-receipt (completed_contract above).
            if let Some(upstream) = st.reliable_return_routes.get_mut(&upstream_id) {
                upstream.delivery_completed = true;
                upstream.upstream_contract = Some((upstream_id, publisher_hash));
            }
            publisher_hash
        };
        self.queue_end_to_end_reliable_ack_for_sender_hash(
            upstream_id,
            publisher_hash,
            called_from_queue,
        )?;
        Ok((ready && !already_pending).then_some(forwarded))
    }

    pub(super) fn side_matches_target_senders_locked(
        st: &RouterInner,
        side: RouterSideId,
        target_senders: wire_format::TargetSenderSet<'_>,
        now_ms: u64,
    ) -> bool {
        st.discovery_routes
            .get(&side)
            .map(|route| {
                if now_ms.saturating_sub(route.last_seen_ms) > DISCOVERY_ROUTE_TTL_MS {
                    return false;
                }
                route.announcers.iter().any(|(announcer, sender_state)| {
                    if now_ms.saturating_sub(sender_state.last_seen_ms) > DISCOVERY_ROUTE_TTL_MS {
                        return false;
                    }
                    target_senders.contains(Self::sender_hash(announcer))
                        || sender_state
                            .advertised_address
                            .is_some_and(|address| target_senders.contains(u64::from(address)))
                        || sender_state.topology_boards.iter().any(|board| {
                            target_senders.contains(Self::sender_hash(&board.sender_id))
                        })
                })
            })
            .unwrap_or(false)
    }

    pub(super) fn attach_wire_contract_to_item(
        &self,
        data: RouterItem,
        target_senders: &[u64],
    ) -> TelemetryResult<RouterItem> {
        let pkt = match data {
            RouterItem::Packet(packet) => packet,
            RouterItem::Packed(bytes) => {
                // Preserve an existing frozen cohort. A locally queued plain
                // packed frame needs the same contract as a Packet source.
                if wire_format::peek_routing_envelope_unchecked(&bytes)?
                    .target_senders()
                    .len()
                    != 0
                {
                    return Ok(RouterItem::Packed(bytes));
                }
                self.unpack_packet_for_role(&bytes)?
            }
        };
        let reliable = if is_reliable_type(pkt.data_type()) {
            Some(wire_format::ReliableHeader {
                flags: wire_format::RELIABLE_FLAG_UNSEQUENCED,
                seq: 0,
                ack: 0,
            })
        } else {
            None
        };
        // A previously frozen Packet has the same immutable cohort as packed
        // input. New discovery may change routes, never its receipt owners.
        let targets = if pkt.wire_target_senders().is_empty() {
            target_senders
        } else {
            pkt.wire_target_senders()
        };
        let bytes = self.pack_packet_for_contract(
            &pkt,
            reliable,
            pkt.wire_shape()
                .or_else(|| Some(message_meta(pkt.data_type()).element)),
            targets,
        )?;
        Ok(RouterItem::Packed(bytes))
    }

    pub(super) fn endpoints_are_link_local_only(eps: &[DataEndpoint]) -> bool {
        !eps.is_empty() && eps.iter().all(|ep| ep.is_link_local_only())
    }

    pub(super) fn should_route_remote(
        &self,
        data: &RouterItem,
        exclude: Option<RouterSideId>,
    ) -> TelemetryResult<bool> {
        {
            let RemoteSidePlan::Target(sides) =
                self.remote_side_plan_with_selection(data, exclude, false)?;
            Ok(!sides.is_empty())
        }
    }

    pub(super) fn has_explicit_route_policy_locked(
        st: &RouterInner,
        src: Option<RouterSideId>,
        ty: DataType,
    ) -> bool {
        st.route_overrides
            .keys()
            .any(|(route_src, _)| *route_src == src)
            || Self::has_typed_route_overrides_locked(st, src, ty)
    }

    pub(super) fn remote_side_plan(
        &self,
        data: &RouterItem,
        exclude: Option<RouterSideId>,
    ) -> TelemetryResult<RemoteSidePlan> {
        self.remote_side_plan_with_selection(data, exclude, true)
    }
}
