//! Received item processing.

use super::*;

impl Router {
    /// Core receive function handling both Packet and Packed items.
    ///
    /// Relay mode: if a destination endpoint has no matching local handler and the packet has
    /// any remotely-forwardable endpoints, the router will rebroadcast the packet ONCE, excluding
    /// the ingress side.
    pub(super) fn rx_item(
        &self,
        item: &RouterRxItem,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        // Reuse this borrowed envelope for accounting and role/return-route
        // checks in this invocation. Dispatch still re-parses current routing
        // metadata; only the CRC, verified once at ingress on immutable bytes,
        // survives queueing.
        let mut _local_admission_guard = None;
        let packed_frame = match &item.data {
            RouterItem::Packed(bytes) => Some(wire_format::peek_routing_frame_info_unchecked(
                bytes.as_ref(),
            )),
            RouterItem::Packet(_) => None,
        };
        if crate::memory_admission::supports_work_kinds()
            && let (Some(side), RouterItem::Packed(bytes)) = (item.src, &item.data)
        {
            self.admit_received_frame_with_view(
                side,
                bytes,
                packed_frame.as_ref().and_then(|frame| frame.as_ref().ok()),
            )?;
        }
        if called_from_queue
            && let (Some(src), RouterItem::Packed(bytes), Some(Ok(frame))) =
                (item.src, &item.data, packed_frame.as_ref())
            && self.try_plain_transit(item, src, bytes, frame)?
        {
            return Ok(());
        }
        let packed_routing = packed_frame
            .as_ref()
            .and_then(|frame| frame.as_ref().ok())
            .map(|frame| &frame.envelope);
        if let Some(src) = item.src {
            self.ensure_side_ingress_enabled(src)?;
            match &item.data {
                RouterItem::Packet(pkt) => {
                    let bytes = wire_format::packet_wire_size(pkt);
                    self.note_side_rx(src, pkt.data_type(), bytes, true);
                }
                RouterItem::Packed(bytes) => {
                    if let Some(env) = packed_routing.as_ref() {
                        self.note_side_rx(src, env.ty, bytes.len(), true);
                    }
                }
            }
            // A packet from a newer time-base epoch: re-anchor promptly.
            #[cfg(feature = "timesync")]
            match &item.data {
                RouterItem::Packet(pkt) => {
                    self.timesync_note_rx_epoch(pkt.time_epoch(), pkt.timestamp())
                }
                RouterItem::Packed(_) => {
                    if let Some(env) = packed_routing.as_ref() {
                        self.timesync_note_rx_epoch(env.time_epoch, env.timestamp_ms);
                    }
                }
            }
            match &item.data {
                RouterItem::Packet(pkt) => {
                    if (is_reliable_type(pkt.data_type()) || !pkt.wire_target_senders().is_empty())
                        && !is_internal_control_type(pkt.data_type())
                    {
                        match self.begin_reliable_local_admission(src, pkt.packet_id())? {
                            Some(guard) => _local_admission_guard = Some(guard),
                            None => {
                                self.queue_duplicate_proxy_edge_receipt(item, pkt.packet_id())?;
                                return Ok(());
                            }
                        }
                    }
                }
                RouterItem::Packed(bytes) => {
                    if let Some(env) = packed_routing.as_ref()
                        && (is_reliable_type(env.ty) || env.target_senders().len() != 0)
                        && !is_internal_control_type(env.ty)
                        && let Ok(packet_id) =
                            wire_format::packet_id_from_wire_unchecked(bytes.as_ref())
                    {
                        match self.begin_reliable_local_admission(src, packet_id)? {
                            Some(guard) => _local_admission_guard = Some(guard),
                            None => {
                                self.queue_duplicate_proxy_edge_receipt(item, packet_id)?;
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }
        // Plaintext refused here (see `plaintext_refused`) updates no
        // network variable and notifies no handler; it is still relayed.
        match &item.data {
            RouterItem::Packet(pkt) => {
                if !is_internal_control_type(pkt.data_type())
                    && !(item.src.is_some() && self.plaintext_refused(pkt.data_type()))
                {
                    self.cache_managed_variable_packet(pkt, true, item.src, false)?;
                }
            }
            RouterItem::Packed(bytes) => {
                if let Some(env) = packed_routing.as_ref()
                    && !is_internal_control_type(env.ty)
                    && self.is_managed_variable_type(env.ty)
                    && !(self.plaintext_refused(env.ty)
                        && !wire_format::frame_is_sealed(bytes.as_ref()))
                {
                    let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
                    pkt.validate()?;
                    self.cache_managed_variable_packet(&pkt, true, item.src, false)?;
                }
            }
        }
        if let Some(guard) = _local_admission_guard.as_ref() {
            guard.check()?;
        }
        let mut released_buffered: Vec<crate::SharedBytes> = Vec::new();
        if let (Some(src), RouterItem::Packed(bytes)) = (item.src, &item.data) {
            let (_opts, handler_is_packed, hop_reliable_enabled, _control_binding) = {
                let st = self.state.lock();
                let side_ref = Self::side_ref(&st, src)?;
                let opts = side_ref.opts.clone();
                (
                    opts.clone(),
                    matches!(
                        side_ref.tx_handler,
                        RouterTxHandlerFn::Packed(_) | RouterTxHandlerFn::PackedWithPriority(_)
                    ),
                    opts.reliable_enabled
                        && self.cfg.reliable_enabled()
                        && !self.side_has_multiple_announcers_locked(&st, src, self.clock.now_ms()),
                    {
                        {
                            if packed_frame
                                .as_ref()
                                .and_then(|frame| frame.as_ref().ok())
                                .is_some_and(|frame| is_bound_network_control(frame.envelope.ty))
                            {
                                Some(side_ref.tx_handler.clone())
                            } else {
                                None
                            }
                        }
                    },
                )
            };

            if _opts.reliable_enabled
                && self.cfg.reliable_enabled()
                && handler_is_packed
                && packed_frame
                    .as_ref()
                    .and_then(|frame| frame.as_ref().ok())
                    .is_some_and(|frame| {
                        is_bound_network_control(frame.envelope.ty)
                            && frame
                                .reliable
                                .is_some_and(|header| header.seq != 0 && header.flags == 0)
                    })
            {
                let ty = packed_frame
                    .as_ref()
                    .expect("packed frame")
                    .as_ref()
                    .map_err(Clone::clone)?
                    .envelope
                    .ty;
                let sticky = self
                    .state
                    .lock()
                    .reliable_rx
                    .get(&Self::reliable_key(src, ty))
                    .is_some_and(|state| state.control_mode == ControlRxMode::BoundReceipt);
                if !hop_reliable_enabled || sticky {
                    return self.receive_bound_control(
                        src,
                        ty,
                        bytes,
                        called_from_queue,
                        _control_binding.as_ref().expect("Schema side owner"),
                    );
                }
            }

            if hop_reliable_enabled && handler_is_packed {
                let frame = match packed_frame
                    .as_ref()
                    .expect("packed frame")
                    .as_ref()
                    .map_err(Clone::clone)
                {
                    Ok(frame) => frame,
                    Err(e) => {
                        if matches!(e, TelemetryError::Unpack(msg) if msg == "crc32 mismatch") {
                            if let Ok(frame) =
                                wire_format::peek_frame_info_unchecked(bytes.as_ref())
                                && is_reliable_type(frame.envelope.ty)
                                && let Some(hdr) = frame.reliable
                            {
                                let unordered =
                                    (hdr.flags & wire_format::RELIABLE_FLAG_UNORDERED) != 0;
                                let unsequenced =
                                    (hdr.flags & wire_format::RELIABLE_FLAG_UNSEQUENCED) != 0;

                                if !unsequenced {
                                    let requested = if unordered {
                                        hdr.seq
                                    } else {
                                        let mut st = self.state.lock();
                                        let rx_state = self.reliable_rx_state_mut(
                                            &mut st,
                                            src,
                                            frame.envelope.ty,
                                        );
                                        rx_state.expected_seq.min(hdr.seq)
                                    };
                                    self.queue_reliable_packet_request(
                                        src,
                                        frame.envelope.ty,
                                        requested,
                                        called_from_queue,
                                    )?;
                                }
                            }
                            return Ok(());
                        }
                        return Err(e);
                    }
                };
                if is_reliable_type(frame.envelope.ty)
                    && let Some(hdr) = frame.reliable
                {
                    if frame.ack_only() {
                        self.handle_reliable_ack(src, frame.envelope.ty, hdr.ack);
                        return Ok(());
                    }
                    let unordered = (hdr.flags & wire_format::RELIABLE_FLAG_UNORDERED) != 0;
                    let unsequenced = (hdr.flags & wire_format::RELIABLE_FLAG_UNSEQUENCED) != 0;

                    if !unsequenced {
                        if unordered {
                            self.queue_reliable_ack(
                                src,
                                frame.envelope.ty,
                                hdr.seq,
                                called_from_queue,
                            )?;
                        } else {
                            let mut release: Vec<crate::SharedBytes> = Vec::new();
                            let mut last_delivered = None;
                            let mut ack_old = None;
                            let mut request_missing = None;
                            let mut partial_ack = None;
                            {
                                let mut st = self.state.lock();
                                let rx_state =
                                    self.reliable_rx_state_mut(&mut st, src, frame.envelope.ty);
                                let expected_seq = rx_state.expected_seq;
                                if hdr.seq < expected_seq {
                                    ack_old = Some(expected_seq.saturating_sub(1));
                                } else if hdr.seq > expected_seq {
                                    request_missing = Some(expected_seq);
                                    partial_ack = Some(hdr.seq);
                                    st.buffer_reliable_rx(
                                        src,
                                        frame.envelope.ty,
                                        hdr.seq,
                                        bytes.clone(),
                                    )?;
                                } else {
                                    release.push(bytes.clone());
                                    last_delivered = Some(hdr.seq);
                                    let mut next_expected = hdr.seq.wrapping_add(1);
                                    while let Some(buf) = rx_state.buffered.remove(&next_expected) {
                                        release.push(buf);
                                        last_delivered = Some(next_expected);
                                        let next = next_expected.wrapping_add(1);
                                        next_expected = if next == 0 { 1 } else { next };
                                    }
                                    rx_state.expected_seq = next_expected;
                                }
                            }

                            if let Some(ack_seq) = ack_old {
                                #[cfg(all(test, feature = "std"))]
                                discovery_bootstrap_causal::observe_ack_old(
                                    self,
                                    src,
                                    frame.envelope.ty,
                                    frame.envelope.source_address,
                                    hdr.seq,
                                    ack_seq,
                                );
                                self.queue_reliable_ack(
                                    src,
                                    frame.envelope.ty,
                                    ack_seq,
                                    called_from_queue,
                                )?;
                                return Ok(());
                            }
                            if let Some(request_seq) = request_missing {
                                if let Some(partial_seq) = partial_ack {
                                    self.queue_reliable_partial_ack(
                                        src,
                                        frame.envelope.ty,
                                        partial_seq,
                                        called_from_queue,
                                    )?;
                                }
                                self.queue_reliable_packet_request(
                                    src,
                                    frame.envelope.ty,
                                    request_seq,
                                    called_from_queue,
                                )?;
                                return Ok(());
                            }

                            if let Some(ack_seq) = last_delivered {
                                self.queue_reliable_ack(
                                    src,
                                    frame.envelope.ty,
                                    ack_seq,
                                    called_from_queue,
                                )?;
                            }

                            released_buffered.extend(release.into_iter().skip(1));
                        }
                    }
                }
            } else {
                match packed_frame
                    .as_ref()
                    .expect("packed frame")
                    .as_ref()
                    .map_err(Clone::clone)
                {
                    Ok(frame) => {
                        if frame.ack_only() {
                            return Ok(());
                        }
                    }
                    Err(e) => {
                        if matches!(e, TelemetryError::Unpack(msg) if msg == "crc32 mismatch") {
                            return Ok(());
                        }
                        return Err(e);
                    }
                }
            }
        }

        // Exact Schema-hop receipts precede the generic recent-ID cache: an
        // overheard receipt on another side cannot poison its real ingress.
        if let Some(side) = item.src {
            let receipt = match &item.data {
                RouterItem::Packet(packet)
                    if packet.data_type() == DataType::ReliableAck
                        && packet.wire_target_senders().len() == 2 =>
                {
                    Some(packet.clone())
                }
                RouterItem::Packed(bytes)
                    if packed_routing.as_ref().is_some_and(|env| {
                        env.ty == DataType::ReliableAck && env.target_senders().len() == 2
                    }) =>
                {
                    Some(self.unpack_packet_for_role(bytes.as_ref())?)
                }
                _ => None,
            };
            if let Some(receipt) = receipt
                && Self::is_end_to_end_ack_packet(&receipt)
            {
                let packet_id = Self::decode_end_to_end_reliable_ack(receipt.payload())?;
                if self.retire_bound_control_hop_receipt(side, &receipt, packet_id)? {
                    return Ok(());
                }
            }
        }

        // The origin from the header parsed above (no second parse).
        let remote = match (&item.data, packed_frame.as_ref()) {
            (RouterItem::Packed(_), Some(Ok(frame))) => {
                super::replay_window::RemoteOrigin::of_frame(frame)
            }
            _ => self.item_remote_origin(&item.data),
        };
        // Only frames that are authenticated, or come from a source not known
        // to seal, move its window: a sealed frame is opened first (its
        // packet ID was taken at admission if it is receipted), and refused
        // plaintext or plaintext from a source that seals is judged by
        // packet ID alone (see `RxTrust`). A build without `cryptography`
        // judges every frame by its window, as before.
        #[cfg(feature = "cryptography")]
        let (trust, opened) = self.rx_trust_opening(&item.data, _local_admission_guard.is_some());
        #[cfg(not(feature = "cryptography"))]
        let trust = super::replay_window::RxTrust::Plain;
        let duplicate = match self.rx_dedupe_with_origin(&item.data, remote, trust)? {
            super::replay_window::ReplayVerdict::New => false,
            super::replay_window::ReplayVerdict::Duplicate => true,
            // (`Stale` and `Deferred` are judged by packet ID and never
            // returned.)
            super::replay_window::ReplayVerdict::Stale
            | super::replay_window::ReplayVerdict::Deferred => return Ok(()),
        };
        if duplicate && let Some(guard) = _local_admission_guard.as_ref() {
            guard.begin_commit(true)?;
        }
        {
            // Reuse the already CRC-validated header. Ordinary telemetry must
            // not pay another full-frame CRC pass for the managed GET path.
            let ty = match &item.data {
                RouterItem::Packet(packet) => packet.data_type(),
                RouterItem::Packed(_) => {
                    packed_frame
                        .as_ref()
                        .expect("packed frame")
                        .as_ref()
                        .map_err(Clone::clone)?
                        .envelope
                        .ty
                }
            };
            self.forward_requested_managed_observation(item, duplicate, ty, remote)?;
        }
        if duplicate {
            let shared_pending = if item.src.is_some()
                // SDK protocols use reliable transport too, but their echoed
                // identities are not outstanding application-owner retries.
                // Re-forwarding catalogs here lets parallel bridges amplify
                // the same packet without bound.
                && Self::item_data_type(&item.data).is_ok_and(|ty| {
                    is_reliable_type(ty) && !is_internal_control_type(ty)
                })
                && self.item_target_senders(&item.data)?.is_empty()
            {
                let RemoteSidePlan::Target(sides) =
                    self.remote_side_plan_with_selection(&item.data, item.src, false)?;
                let st = self.state.lock();
                sides.into_iter().any(|side| {
                    self.side_has_multiple_announcers_locked(&st, side, self.clock.now_ms())
                })
            } else {
                false
            };
            if shared_pending {
                self.relay_send(item.data.clone(), item.src, called_from_queue)?;
            }
            // Every owner behind this relay already acknowledged: the sender
            // missed the receipt, so answer with the cached one instead of
            // dropping its copy (bounded, rate-limited).
            if !shared_pending && let Some(src) = item.src {
                self.replay_forwarded_receipts(&item.data, src, called_from_queue)?;
            }
            // A completed segment proxy still answers a back edge's copy.
            if let Some(guard) = _local_admission_guard.as_ref() {
                self.queue_duplicate_proxy_edge_receipt(item, guard.packet_id)?;
            }

            // A final-ACK retry must cross a router again. Do not redeliver it
            // locally, and rate-limit repeated forwarding to avoid echo loops.
            if !shared_pending
                && ((item.src.is_some() && self.item_targets_another_sender(&item.data)?)
                    || (item.src.is_some() && self.should_route_remote(&item.data, item.src)? && {
                        let (endpoints, _) = self.item_route_info(&item.data)?;
                        self.item_targets_router_as_intermediate_hop(&item.data, &endpoints)?
                    }))
            {
                let id = Self::get_hash(&item.data);
                // A duplicate (per its source's anti-replay window) whose return
                // route was evicted and is relearned by this very copy is the
                // sender's retry: forward it now. Rate-limiting it against the
                // route's own relearning time dropped every retry while other
                // traffic kept evicting the route (recent_rx no longer holds
                // frames that carry an origin, so admission cannot tell).
                let relearned = _local_admission_guard
                    .as_ref()
                    .is_some_and(|guard| guard.created_route && guard.packet_id == id);
                let replay = {
                    let mut st = self.state.lock();
                    st.reliable_return_routes.get_mut(&id).is_some_and(|route| {
                        let now = self.clock.now_ms();
                        if relearned {
                            route.last_replay_ms = now;
                            return true;
                        }
                        if now.saturating_sub(route.last_replay_ms)
                            < runtime_reliable_retransmit_ms()
                        {
                            return false;
                        }
                        route.last_replay_ms = now;
                        true
                    })
                };
                if replay {
                    self.relay_send(item.data.clone(), item.src, called_from_queue)?;
                }
            }
            if item.src.is_some() {
                let local_sender = self.sender_arc();
                match &item.data {
                    RouterItem::Packet(pkt)
                        if (is_reliable_type(pkt.data_type())
                            || !pkt.wire_target_senders().is_empty())
                            && !self.plaintext_refused(pkt.data_type())
                            && pkt.sender() != local_sender.as_ref()
                            && self.item_targets_local_sender(&item.data)?
                            && self.packet_has_local_delivery(pkt)
                            && !(self.should_route_remote(&item.data, item.src)?
                                && self.item_targets_router_as_intermediate_hop(
                                    &item.data,
                                    pkt.endpoints(),
                                )?) =>
                    {
                        self.queue_admitted_end_to_end_ack(
                            pkt.packet_id(),
                            pkt.sender(),
                            called_from_queue,
                            _local_admission_guard.as_ref(),
                        )?;
                    }
                    RouterItem::Packed(bytes) => {
                        if let Ok(pkt) = self.unpack_packet_for_role(bytes.as_ref())
                            && (is_reliable_type(pkt.data_type())
                                || !pkt.wire_target_senders().is_empty())
                            && (!self.plaintext_refused(pkt.data_type())
                                || wire_format::frame_is_sealed(bytes.as_ref()))
                            && pkt.sender() != local_sender.as_ref()
                            && self.item_targets_local_sender(&item.data)?
                            && self.packet_has_local_delivery(&pkt)
                            && !(self.should_route_remote(&item.data, item.src)?
                                && self.item_targets_router_as_intermediate_hop(
                                    &item.data,
                                    pkt.endpoints(),
                                )?)
                        {
                            let packet_id = _local_admission_guard
                                .as_ref()
                                .map(|guard| guard.packet_id)
                                .unwrap_or_else(|| {
                                    wire_format::packet_id_from_wire_unchecked(bytes.as_ref())
                                        .unwrap_or_else(|_| pkt.packet_id())
                                });
                            self.queue_admitted_end_to_end_ack(
                                packet_id,
                                pkt.sender(),
                                called_from_queue,
                                _local_admission_guard.as_ref(),
                            )?;
                        }
                    }
                    _ => {}
                }
            }
            return Ok(());
        }

        #[cfg(feature = "cryptography")]
        self.dispatch_rx_data(
            item,
            called_from_queue,
            _local_admission_guard.as_ref(),
            opened,
        )?;
        #[cfg(not(feature = "cryptography"))]
        self.dispatch_rx_data(item, called_from_queue, _local_admission_guard.as_ref())?;
        if let Some(guard) = _local_admission_guard.as_ref() {
            guard.end_commit();
        }

        for release_bytes in released_buffered {
            let release_data = RouterItem::Packed(release_bytes.clone());
            if let Some(guard) = _local_admission_guard.as_ref() {
                guard.check()?;
            }
            let release_id = Self::get_hash(&release_data);
            let release_type = wire_format::scheduling_type(release_bytes.as_ref())
                .ok_or(TelemetryError::InvalidType)?;
            let release_guard = if !is_internal_control_type(release_type)
                && let Some(src) = item.src
            {
                self.begin_reliable_local_admission_with_parent(
                    src,
                    release_id,
                    _local_admission_guard.as_ref(),
                )?
            } else {
                None
            };
            // Released frames pass the same duplicate checks as any other
            // (their source's anti-replay window included).
            if self.is_duplicate_pkt(&release_data)? {
                continue;
            }
            let release_item = RouterRxItem {
                src: item.src,
                priority: Self::router_item_priority(&release_data)?,
                data: release_data,
            };
            #[cfg(feature = "cryptography")]
            self.dispatch_rx_data(
                &release_item,
                called_from_queue,
                release_guard.as_ref(),
                None,
            )?;
            #[cfg(not(feature = "cryptography"))]
            self.dispatch_rx_data(&release_item, called_from_queue, release_guard.as_ref())?;
        }

        Ok(())
    }

    /// Whether a queued, received frame is plain transit: a best-effort
    /// application frame with no receipt contract, no managed variable and
    /// no local handler, which this router only forwards.
    pub(super) fn is_plain_transit(&self, frame: &wire_format::RoutingFrameInfo<'_>) -> bool {
        let env = &frame.envelope;
        !crate::memory_admission::supports_work_kinds()
            && !is_internal_control_type(env.ty)
            && !env.is_reliable
            && frame.reliable.is_none()
            && env.target_senders().len() == 0
            && !is_reliable_type(env.ty)
            && !self.is_managed_variable_type(env.ty)
            && !env.endpoints().any(|ep| {
                self.endpoint_has_packet_handler(ep) || self.endpoint_has_packed_handler(ep)
            })
    }
}
