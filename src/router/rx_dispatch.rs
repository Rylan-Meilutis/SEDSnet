//! Plain transit and RX data/local dispatch.

use super::*;

impl Router {
    /// Forward plain transit (see `is_plain_transit`) without the general
    /// receive path's per-step locking. Returns `false`, having changed
    /// nothing, when the frame is not plain transit.
    ///
    /// The general path's work for such a frame reduces to: the ingress
    /// check, the receive statistics, the time sync epoch note, duplicate
    /// suppression and queueing one transmission per planned side. Here the
    /// state changes keep that order under one core lock; the epoch note
    /// touches only time sync state and follows it. A cached route plan is
    /// used in place; without one the general transit enqueue plans it.
    pub(super) fn try_plain_transit(
        &self,
        item: &RouterRxItem,
        src: RouterSideId,
        bytes: &crate::SharedBytes,
        frame: &wire_format::RoutingFrameInfo<'_>,
    ) -> TelemetryResult<bool> {
        #[cfg(all(test, feature = "std"))]
        if plain_transit_test_switch::disabled() {
            return Ok(false);
        }
        // While a GET this router passed on without a cached value waits for
        // its answer (see `MANAGED_PASS_THROUGH_GRANT`), every frame takes the
        // general path, which lets the answer through and ends the grants.
        // One atomic load while no grant is pending.
        if (TRANSIT_REFRESH && self.managed_pass_through.load(Ordering::Relaxed))
            || !self.is_plain_transit(frame)
        {
            return Ok(false);
        }
        // Frames that must not move a window here unauthenticated (sealed
        // frames, refused plaintext, plaintext from a source that seals; see
        // `RxTrust`) take the general path. Only a build with `cryptography`
        // tells them apart.
        #[cfg(feature = "cryptography")]
        if wire_format::frame_is_sealed(bytes.as_ref()) || self.plaintext_refused(frame.envelope.ty)
        {
            return Ok(false);
        }
        #[cfg(all(test, feature = "std"))]
        plain_transit_test_switch::note_taken(0);
        let env = &frame.envelope;
        let ty = env.ty;
        let remote = super::replay_window::RemoteOrigin::of_frame(frame);
        let now_ms = self.clock.now_ms();
        let plan_key =
            Self::route_plan_key_for(env, Some(src)).map(|key| (key, self.clock.now_ms()));
        let note_epoch = || {
            #[cfg(feature = "timesync")]
            self.timesync_note_rx_epoch(env.time_epoch, env.timestamp_ms);
        };
        let mut st = self.state.lock();
        #[cfg(feature = "cryptography")]
        if remote.is_some_and(|r| st.rx_replay.sealed_seen(r.source)) {
            return Ok(false);
        }
        let side_ref = Self::side_ref(&st, src)?;
        if !side_ref.opts.ingress_enabled {
            return Err(TelemetryError::HandlerError(
                "router: ingress disabled for side id",
            ));
        }
        st.side_runtime_stats
            .entry(src)
            .or_default()
            .note_rx(ty, bytes.len(), true);
        // An origin is judged by its source's window (no packet ID needed);
        // a frame without one, or whose source finds no free window, by ID.
        let by_origin = match remote {
            Some(remote) if remote.source == st.own_source => {
                (remote.origin.epoch == self.origin_epoch).then(|| {
                    st.rx_replay.stats.echoes += 1;
                    true
                })
            }
            Some(remote) => match st.rx_replay.check(remote, now_ms) {
                super::replay_window::ReplayVerdict::New => Some(false),
                // Stale: by packet ID, as in `rx_dedupe_with_origin`.
                super::replay_window::ReplayVerdict::Deferred
                | super::replay_window::ReplayVerdict::Stale => None,
                super::replay_window::ReplayVerdict::Duplicate => Some(true),
            },
            None => None,
        };
        let duplicate = match by_origin {
            Some(duplicate) => duplicate,
            None => {
                let id = wire_format::plain_packet_id(bytes.as_ref(), frame)
                    .unwrap_or_else(|| Self::get_hash(&item.data));
                let duplicate = st.recent_rx.contains_id(id)
                    || st
                        .reliable_return_routes
                        .get(&id)
                        .is_some_and(|route| route.delivery_completed);
                if !duplicate && let Err(error) = st.push_recent_rx(id) {
                    drop(st);
                    note_epoch();
                    return Err(error);
                }
                duplicate
            }
        };
        let cached = if duplicate {
            None
        } else {
            plan_key
                .and_then(|(key, now_ms)| Self::cached_route_plan_locked(&st, &key, None, now_ms))
        };
        let queued = match cached {
            Some(side) => {
                let priority = if st.is_managed_variable(ty.as_u32()) {
                    crate::transport_priority(DataType::ManagedVariableValue)
                } else {
                    Self::packed_type_priority(bytes.as_ref(), frame).1
                };
                // Plain transit is always disposable bulk.
                side.map_or(Ok(()), |dst| {
                    st.push_transmit_classified(
                        TxQueued {
                            disposable: TX_FRESH,
                            item: RouterTxItem::ToSide {
                                src: Some(src),
                                dst,
                                data: item.data.clone(),
                            },
                            ignore_local: true,
                            priority,
                            delivery_state: QueuedDelivery::Untracked,
                            accepted_type: 0,
                            deferred_since_ms: 0,
                            retry_after_ms: 0,
                        },
                        Some(true),
                    )
                })
            }
            None => Ok(()),
        };
        drop(st);
        note_epoch();
        #[cfg(test)]
        if let (Some(side), Some((key, _))) = (cached, plan_key) {
            let _ = key;
            self.verify_cached_route_plan(&item.data, Some(src), true, side);
        }
        if duplicate || cached.is_some() {
            return queued.map(|()| true);
        }
        self.enqueue_to_sides(item.data.clone(), Some(src), true)?;
        Ok(true)
    }

    pub(super) fn dispatch_rx_data(
        &self,
        item: &RouterRxItem,
        called_from_queue: bool,
        admission: Option<&ReliableLocalAdmissionGuard<'_>>,
        // The packet a sealed frame opened to while its trust was judged.
        #[cfg(feature = "cryptography")] opened: Option<Packet>,
    ) -> TelemetryResult<()> {
        match &item.data {
            RouterItem::Packet(pkt) => {
                pkt.validate()?;
                if let Some(side) = item.src {
                    self.refresh_peer_liveness(side, sender_address_u32(pkt.sender()));
                }

                if self.handle_internal_reliable_packet(pkt, item.src, called_from_queue)? {
                    return Ok(());
                }

                if pkt.data_type() == DataType::P2pMessage {
                    if self.item_targets_local_sender(&item.data)? {
                        self.dispatch_p2p_packet(pkt)?;
                        if item.src.is_some() {
                            self.queue_admitted_end_to_end_ack(
                                pkt.packet_id(),
                                pkt.sender(),
                                called_from_queue,
                                admission,
                            )?;
                        }
                    }
                    if self.should_route_remote(&item.data, item.src)? {
                        self.relay_send(
                            RouterItem::Packet(pkt.to_owned()),
                            item.src,
                            called_from_queue,
                        )?;
                    }
                    return Ok(());
                }

                #[cfg(feature = "timesync")]
                if matches!(
                    pkt.data_type(),
                    DataType::TimeSyncAnnounce
                        | DataType::TimeSyncRequest
                        | DataType::TimeSyncResponse
                ) {
                    self.handle_internal_timesync_packet(pkt, item.src, called_from_queue)?;
                    return Ok(());
                }

                if self.learn_discovery_packet(pkt, item.src, called_from_queue)? {
                    // Reachability advertisements are hop-local. Learning one
                    // schedules this Router's own aggregated, split-horizon
                    // snapshot; transparently relaying the original packet
                    // would make a distant sender look physically adjacent.
                    if !discovery_is_hop_local_advertisement(
                        pkt.data_type(),
                        !self.cfg.role.local_services(),
                    ) && self.should_route_remote(&item.data, item.src)?
                    {
                        self.relay_send(
                            RouterItem::Packet(pkt.to_owned()),
                            item.src,
                            called_from_queue,
                        )?;
                    }
                    return Ok(());
                }

                self.note_heard_sender(pkt.sender(), item.src);
                // A decoded packet from another router is plaintext: refused
                // here as a packed frame is (see the packed branch below).
                let refused = item.src.is_some() && self.plaintext_refused(pkt.data_type());
                let eps = crate::endpoint_list::EndpointList::sorted_unique(
                    pkt.endpoints().iter().copied(),
                );
                let had_local_handler = eps.iter().copied().any(|ep| {
                    self.endpoint_has_packet_handler(ep) || self.endpoint_has_packed_handler(ep)
                });
                let had_local_delivery =
                    had_local_handler || self.is_managed_variable_type(pkt.data_type());

                let targets_local = self.item_targets_local_sender(&item.data)?;
                // A frame addressed to this router alone, which handles it,
                // has arrived (see the packed branch below).
                let has_remote =
                    !(targets_local && had_local_handler && pkt.wire_target_senders().len() == 1)
                        && self.should_route_remote(&item.data, item.src)?;

                let has_packed_local = !refused
                    && eps
                        .iter()
                        .copied()
                        .any(|ep| self.endpoint_has_packed_handler(ep));
                let bytes_opt = if has_packed_local {
                    Some(wire_format::pack_packet(pkt))
                } else {
                    None
                };

                let mut local_delivery_error = None;
                if refused && had_local_delivery {
                    #[cfg(feature = "cryptography")]
                    {
                        self.state.lock().rx_replay.stats.plaintext_refused += 1;
                    }
                    local_delivery_error = Some(TelemetryError::PermissionDenied);
                }
                #[cfg(feature = "cryptography")]
                if item.src.is_some() && !refused && targets_local && had_local_handler {
                    self.note_plaintext_delivery(pkt.data_type(), sender_address_u32(pkt.sender()));
                }
                if targets_local && !refused {
                    for dest in eps.iter().copied() {
                        for h in self.cfg.handlers().iter().filter(|h| h.endpoint == dest) {
                            let result = match (&h.handler, &bytes_opt) {
                                (EndpointHandlerFn::Packed(_), Some(bytes)) => self
                                    .call_handler_with_retries(
                                        dest,
                                        h,
                                        Some(bytes.as_ref()),
                                        Some(pkt),
                                        None,
                                        called_from_queue,
                                    ),
                                (EndpointHandlerFn::Packed(_), None) => {
                                    let bytes = wire_format::pack_packet(pkt);
                                    self.call_handler_with_retries(
                                        dest,
                                        h,
                                        Some(bytes.as_ref()),
                                        Some(pkt),
                                        None,
                                        called_from_queue,
                                    )
                                }
                                (EndpointHandlerFn::Packet(_), _) => self
                                    .call_handler_with_retries(
                                        dest,
                                        h,
                                        None,
                                        Some(pkt),
                                        None,
                                        called_from_queue,
                                    ),
                            };
                            if let Err(error) = result {
                                if let Some(src) = item.src {
                                    self.note_side_local_handler_failure(
                                        src,
                                        pkt.data_type(),
                                        runtime_max_handler_retries(),
                                    );
                                }
                                local_delivery_error.get_or_insert(error);
                            }
                        }
                    }
                }

                if let Some(guard) = admission {
                    guard.begin_commit(local_delivery_error.is_none())?;
                }

                if let Some(src) = item.src
                    && had_local_delivery
                    && local_delivery_error.is_none()
                    && targets_local
                {
                    self.note_side_local_delivery(src, pkt.data_type());
                }

                if item.src.is_some()
                    && had_local_delivery
                    && local_delivery_error.is_none()
                    && targets_local
                    && (is_reliable_type(pkt.data_type()) || !pkt.wire_target_senders().is_empty())
                    && !(has_remote
                        && self
                            .item_targets_router_as_intermediate_hop(&item.data, pkt.endpoints())?)
                {
                    self.queue_admitted_end_to_end_ack(
                        pkt.packet_id(),
                        pkt.sender(),
                        called_from_queue,
                        admission,
                    )?;
                }

                if let Some(guard) = admission {
                    guard.check()?;
                }
                if has_remote {
                    let relay_item = RouterItem::Packet(pkt.to_owned());
                    self.relay_send(relay_item, item.src, called_from_queue)?;
                }

                // Do not ACK or retain successful-delivery dedupe after a
                // refused local handoff. Other destinations still receive their
                // forwarding attempt; the origin can retry this same identity.
                local_delivery_error.map_or(Ok(()), Err)
            }
            RouterItem::Packed(bytes) => {
                // Pure best-effort transit needs routing metadata, not an owned
                // sender string or endpoint array. Commands, local handlers,
                // managed variables and internal protocols retain their normal path.
                let routing = wire_format::peek_routing_envelope_unchecked(bytes.as_ref())?;
                if !is_internal_control_type(routing.ty)
                    && !routing.is_reliable
                    && routing.target_senders().len() == 0
                    && !self.is_managed_variable_type(routing.ty)
                    && !routing.endpoints().any(|ep| {
                        self.endpoint_has_packet_handler(ep) || self.endpoint_has_packed_handler(ep)
                    })
                {
                    // relay_send already resolves the eligible sides, including
                    // an empty plan. A preliminary selection duplicates scratch
                    // allocations and advances weighted cursors twice.
                    return self.relay_send(item.data.clone(), item.src, called_from_queue);
                }

                let env = wire_format::peek_envelope_unchecked(bytes.as_ref())?;

                if matches!(
                    env.ty,
                    DataType::ReliableAck
                        | DataType::ReliablePartialAck
                        | DataType::ReliablePacketRequest
                ) {
                    let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
                    pkt.validate()?;
                    let handled =
                        self.handle_internal_reliable_packet(&pkt, item.src, called_from_queue)?;
                    // Hop-level ACKs terminate here. End-to-end ACKs for a packet originated
                    // farther upstream continue along the learned packet return route.
                    if !handled && self.should_route_remote(&item.data, item.src)? {
                        self.relay_send(RouterItem::Packet(pkt), item.src, called_from_queue)?;
                    }
                    return Ok(());
                }

                if env.ty == DataType::P2pMessage {
                    let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
                    pkt.validate()?;
                    if self.item_targets_local_sender(&item.data)? {
                        self.dispatch_p2p_packet(&pkt)?;
                        if item.src.is_some() {
                            let packet_id =
                                wire_format::packet_id_from_wire_unchecked(bytes.as_ref())
                                    .unwrap_or_else(|_| pkt.packet_id());
                            self.queue_end_to_end_reliable_ack_for_packet_id(
                                packet_id,
                                pkt.sender(),
                                called_from_queue,
                            )?;
                        }
                    }
                    if self.should_route_remote(&item.data, item.src)? {
                        self.relay_send(RouterItem::Packet(pkt), item.src, called_from_queue)?;
                    }
                    return Ok(());
                }

                #[cfg(feature = "timesync")]
                if matches!(
                    env.ty,
                    DataType::TimeSyncAnnounce
                        | DataType::TimeSyncRequest
                        | DataType::TimeSyncResponse
                ) {
                    let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
                    pkt.validate()?;
                    self.handle_internal_timesync_packet(&pkt, item.src, called_from_queue)?;
                    return Ok(());
                }

                if discovery::is_discovery_type(env.ty) {
                    let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
                    pkt.validate()?;
                    let _ = self.learn_discovery_packet(&pkt, item.src, called_from_queue)?;
                    if !discovery_is_hop_local_advertisement(
                        env.ty,
                        !self.cfg.role.local_services(),
                    ) && self.should_route_remote(&item.data, item.src)?
                    {
                        self.relay_send(RouterItem::Packet(pkt), item.src, called_from_queue)?;
                    }
                    return Ok(());
                }

                self.note_heard_address(env.source_address, item.src);
                // Sealed frames are opened (and plaintext refused) only in a
                // build with `cryptography`; without it all of this folds away.
                let sealed =
                    cfg!(feature = "cryptography") && wire_format::frame_is_sealed(bytes.as_ref());
                // Refused plaintext reaches no local handler and is not
                // receipted; it is still relayed as it came.
                let refused = !sealed && self.plaintext_refused(env.ty);
                // A sealed frame is opened before any local handler sees it,
                // a packed one too: one that does not open is delivered to
                // none.
                let any_packet_needed = !refused
                    && env.endpoints.iter().copied().any(|ep| {
                        self.endpoint_has_packet_handler(ep)
                            || (sealed && self.endpoint_has_packed_handler(ep))
                    });

                let mut pkt_opt = if any_packet_needed {
                    #[cfg(feature = "cryptography")]
                    let pkt = match opened {
                        Some(pkt) => pkt,
                        None => self.unpack_packet_for_role(bytes.as_ref())?,
                    };
                    #[cfg(not(feature = "cryptography"))]
                    let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
                    pkt.validate()?;
                    Some(pkt)
                } else {
                    None
                };

                let eps = crate::endpoint_list::EndpointList::sorted_unique(
                    env.endpoints.iter().copied(),
                );
                let had_local_handler = eps.iter().copied().any(|ep| {
                    self.endpoint_has_packet_handler(ep) || self.endpoint_has_packed_handler(ep)
                });
                let had_local_delivery = had_local_handler || self.is_managed_variable_type(env.ty);

                let targets_local = self.item_targets_local_sender(&item.data)?;
                // A frame addressed to this router alone, which handles it,
                // has arrived. A side that "reaches" this router does so
                // through another router on a redundant path: forwarding it
                // there loops it between the paths until the duplicate filter
                // has forgotten it, and it is delivered again.
                let has_remote =
                    !(targets_local && had_local_handler && env.target_senders.len() == 1)
                        && self.should_route_remote(&item.data, item.src)?;

                let mut local_delivery_error = None;
                if refused && had_local_delivery {
                    #[cfg(feature = "cryptography")]
                    {
                        self.state.lock().rx_replay.stats.plaintext_refused += 1;
                    }
                    local_delivery_error = Some(TelemetryError::PermissionDenied);
                }
                #[cfg(feature = "cryptography")]
                if !sealed && !refused && targets_local && had_local_handler {
                    self.note_plaintext_delivery(env.ty, env.source_address);
                }
                if targets_local && !refused {
                    for dest in eps.iter().copied() {
                        for h in self.cfg.handlers().iter().filter(|h| h.endpoint == dest) {
                            let result = match &h.handler {
                                EndpointHandlerFn::Packed(_) => self.call_handler_with_retries(
                                    dest,
                                    h,
                                    Some(bytes.as_ref()),
                                    pkt_opt.as_ref(),
                                    Some(&env),
                                    called_from_queue,
                                ),
                                EndpointHandlerFn::Packet(_) => {
                                    if pkt_opt.is_none() {
                                        let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
                                        pkt.validate()?;
                                        pkt_opt = Some(pkt);
                                    }
                                    let pkt_ref = pkt_opt.as_ref().expect("just set");
                                    self.call_handler_with_retries(
                                        dest,
                                        h,
                                        None,
                                        Some(pkt_ref),
                                        Some(&env),
                                        called_from_queue,
                                    )
                                }
                            };
                            if let Err(error) = result {
                                if let Some(src) = item.src {
                                    self.note_side_local_handler_failure(
                                        src,
                                        env.ty,
                                        runtime_max_handler_retries(),
                                    );
                                }
                                local_delivery_error.get_or_insert(error);
                            }
                        }
                    }
                }

                if let Some(guard) = admission {
                    guard.begin_commit(local_delivery_error.is_none())?;
                }
                if item.src.is_some()
                    && had_local_delivery
                    && local_delivery_error.is_none()
                    && targets_local
                    && (is_reliable_type(env.ty) || !env.target_senders.is_empty())
                    && !(has_remote
                        && self
                            .item_targets_router_as_intermediate_hop(&item.data, &env.endpoints)?)
                {
                    let packet_id = if let Some(guard) = admission {
                        guard.packet_id
                    } else {
                        wire_format::packet_id_from_wire_unchecked(bytes.as_ref()).or_else(
                            |_| {
                                pkt_opt
                                    .as_ref()
                                    .map(Packet::packet_id)
                                    .ok_or(TelemetryError::Unpack("missing packet id"))
                            },
                        )?
                    };
                    self.queue_admitted_end_to_end_ack(
                        packet_id,
                        &env.sender,
                        called_from_queue,
                        admission,
                    )?;
                }

                if let Some(guard) = admission {
                    guard.check()?;
                }
                if has_remote {
                    // A sealed frame travels on as its origin sealed it.
                    let relay_item = match pkt_opt {
                        Some(ref p) if !sealed => RouterItem::Packet(p.clone()),
                        _ => RouterItem::Packed(bytes.clone()),
                    };
                    self.relay_send(relay_item, item.src, called_from_queue)?;
                }

                // Do not ACK or retain successful-delivery dedupe after a
                // refused local handoff. Other destinations still receive their
                // forwarding attempt; the origin can retry this same identity.
                local_delivery_error.map_or(Ok(()), Err)
            }
        }
    }

    pub(super) fn dispatch_local_for_item(
        &self,
        item: &RouterItem,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        match item {
            RouterItem::Packet(pkt) => {
                pkt.validate()?;
                if is_internal_control_type(pkt.data_type()) {
                    return Ok(());
                }
                self.ensure_e2e_policy_supported_for_type(pkt.data_type())?;
                if !self.item_targets_local_sender(item)? {
                    return Ok(());
                }

                let eps = crate::endpoint_list::EndpointList::sorted_unique(
                    pkt.endpoints().iter().copied(),
                );

                let has_packed_local = eps
                    .iter()
                    .copied()
                    .any(|ep| self.endpoint_has_packed_handler(ep));
                let bytes_opt = if has_packed_local {
                    Some(wire_format::pack_packet(pkt))
                } else {
                    None
                };

                for dest in eps.iter().copied() {
                    for h in self.cfg.handlers().iter().filter(|h| h.endpoint == dest) {
                        match (&h.handler, &bytes_opt) {
                            (EndpointHandlerFn::Packed(_), Some(bytes)) => {
                                self.call_handler_with_retries(
                                    dest,
                                    h,
                                    Some(bytes.as_ref()),
                                    Some(pkt),
                                    None,
                                    called_from_queue,
                                )?;
                            }
                            (EndpointHandlerFn::Packed(_), None) => {
                                let bytes = wire_format::pack_packet(pkt);
                                self.call_handler_with_retries(
                                    dest,
                                    h,
                                    Some(bytes.as_ref()),
                                    Some(pkt),
                                    None,
                                    called_from_queue,
                                )?;
                            }
                            (EndpointHandlerFn::Packet(_), _) => {
                                self.call_handler_with_retries(
                                    dest,
                                    h,
                                    None,
                                    Some(pkt),
                                    None,
                                    called_from_queue,
                                )?;
                            }
                        }
                    }
                }
            }
            RouterItem::Packed(bytes) => {
                let env = wire_format::peek_envelope_unchecked(bytes.as_ref())?;
                if is_internal_control_type(env.ty) {
                    return Ok(());
                }
                // Crypto is needed only to consume the payload here. A node
                // with no handler for these endpoints (a relay) forwards the
                // sealed bytes unchanged without holding the key.
                if let Err(e) = self.ensure_e2e_policy_supported_for_type(env.ty)
                    && env.endpoints.iter().copied().any(|ep| {
                        self.endpoint_has_packet_handler(ep) || self.endpoint_has_packed_handler(ep)
                    })
                {
                    return Err(e);
                }
                if !self.item_targets_local_sender(item)? {
                    return Ok(());
                }

                let any_packet_needed = env
                    .endpoints
                    .iter()
                    .copied()
                    .any(|ep| self.endpoint_has_packet_handler(ep));

                let mut pkt_opt = if any_packet_needed {
                    let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
                    pkt.validate()?;
                    Some(pkt)
                } else {
                    None
                };

                let eps = crate::endpoint_list::EndpointList::sorted_unique(
                    env.endpoints.iter().copied(),
                );

                for dest in eps.iter().copied() {
                    for h in self.cfg.handlers().iter().filter(|h| h.endpoint == dest) {
                        match &h.handler {
                            EndpointHandlerFn::Packed(_) => {
                                self.call_handler_with_retries(
                                    dest,
                                    h,
                                    Some(bytes.as_ref()),
                                    pkt_opt.as_ref(),
                                    Some(&env),
                                    called_from_queue,
                                )?;
                            }
                            EndpointHandlerFn::Packet(_) => {
                                if pkt_opt.is_none() {
                                    let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
                                    pkt.validate()?;
                                    pkt_opt = Some(pkt);
                                }
                                let pkt_ref = pkt_opt.as_ref().expect("just set");
                                self.call_handler_with_retries(
                                    dest,
                                    h,
                                    None,
                                    Some(pkt_ref),
                                    Some(&env),
                                    called_from_queue,
                                )?;
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }
}
