//! Hop ownership, first-hop offers and packed side frame offers.

use super::*;

impl Router {
    fn encode_hop_owner(
        &self,
        data: RouterItem,
        ty: DataType,
        flags: u8,
        seq: u32,
    ) -> TelemetryResult<Option<crate::SharedBytes>> {
        match data {
            RouterItem::Packet(packet) => self
                .pack_packet_for_router(
                    &packet,
                    Some(wire_format::ReliableHeader { flags, seq, ack: 0 }),
                )
                .map(Some),
            RouterItem::Packed(bytes) => {
                if self.e2e_seal_config_for_type(ty).is_some() {
                    return self
                        .prepare_packed_for_remote(
                            bytes,
                            Some(Some(wire_format::ReliableHeader { flags, seq, ack: 0 })),
                        )
                        .map(Some);
                }
                let _ = ty;
                Ok(
                    wire_format::rewrite_reliable_header_owned(bytes.as_ref(), flags, seq, 0)?
                        .map(crate::shared_bytes::convert),
                )
            }
        }
    }

    // Finalize only the exact retained immutable owner. Callback reentrance,
    // ACK retirement or side removal can never create/reinsert a history row.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn complete_hop_offer(
        &self,
        side: RouterSideId,
        ty: DataType,
        seq: u32,
        bytes: &crate::SharedBytes,
        result: &TelemetryResult<()>,
        replay: bool,
        wait_ms: u64,
    ) -> TelemetryResult<()> {
        let ordered = matches!(reliable_mode(ty), crate::ReliableMode::Ordered);
        // `wait_ms`: the frame waits in a batch at most this long first.
        let completed_at = result.is_ok().then(|| self.clock.now_ms() + wait_ms);
        let mut state = self.state.lock();
        // The retry timer and the round-trip sample start when the frame is
        // expected to leave the wire, not when the driver queued it: behind
        // a modelled backlog on a slow link, a handoff-based timer re-sends
        // frames still waiting to go out (a retransmit storm) and counts the
        // queueing as latency.
        #[cfg(feature = "path-estimation")]
        let completed_at = completed_at.map(|now| {
            state
                .adaptive_route_stats
                .get(&side)
                .map_or(now, |stats| stats.departure_ms(bytes.len() as u64, now))
        });
        let Some(stream) = state.reliable_tx.get_mut(&Self::reliable_key(side, ty)) else {
            return Ok(());
        };
        if ordered && stream.next_seq == 0 {
            return Err(TelemetryError::HandlerError("ordered hop stream failed"));
        }
        let Some(sent) = stream.sent.get_mut(&seq) else {
            return Ok(());
        };
        if !crate::shared_bytes::same_owner(&sent.bytes, bytes) {
            return Ok(());
        }
        match result {
            Ok(()) => {
                if sent.first_offer == FirstHopOffer::AckedActive {
                    stream.sent.remove(&seq);
                    stream.sent_order.retain(|candidate| *candidate != seq);
                    return Ok(());
                }
                if replay && !sent.first_offer.pending() {
                    sent.retries = sent.retries.saturating_add(1);
                }
                sent.first_offer = FirstHopOffer::Complete;
                sent.offer_stamp = completed_at.unwrap();
                sent.queued = false;
            }
            Err(error) if Self::is_transient_tx_error(error) => {
                if sent.first_offer.pending() {
                    sent.first_offer = FirstHopOffer::Pending;
                }
                sent.queued = false;
            }
            Err(_) => {
                if ordered {
                    stream.next_seq = 0;
                    stream.resync = None;
                    stream.sent.clear();
                    stream.sent_order.clear();
                } else {
                    stream.sent.remove(&seq);
                    stream.sent_order.retain(|candidate| *candidate != seq);
                }
            }
        }
        Ok(())
    }

    pub(super) fn send_reliable_to_admitted_side_impl(
        &self,
        admission: &SideTxAdmission<'_>,
        data: RouterItem,
        relayed: bool,
        admitted: &mut bool,
        service: EgressService,
    ) -> TelemetryResult<()> {
        let side = admission.side;
        // Reliability needs only the type and frozen-owner presence; endpoint
        // normalization and an owned wire-owner array are unnecessary here.
        let (ty, addressed) = match &data {
            RouterItem::Packet(pkt) => (pkt.data_type(), !pkt.wire_target_senders().is_empty()),
            RouterItem::Packed(bytes) => {
                let env = wire_format::peek_routing_envelope_unchecked(bytes.as_ref())?;
                (env.ty, env.target_senders().len() != 0)
            }
        };
        let end_to_end_ordered =
            addressed && matches!(reliable_mode(ty), crate::ReliableMode::Ordered);
        let announcer_bootstrap = discovery::is_announcer_bootstrap_type(ty)
            || discovery::is_periodic_discovery_request_type(ty);
        let handler = admission.handler.clone();
        let opts = admission.opts.clone();
        let hop_reliable_enabled = opts.reliable_enabled
            && !announcer_bootstrap
            && !end_to_end_ordered
            && self.cfg.reliable_enabled()
            && {
                let st = self.state.lock();
                !self.side_has_multiple_announcers_locked(&st, side, self.clock.now_ms())
            };

        #[cfg(all(test, feature = "std"))]
        managed_order_side_gate_causal::observe(
            self,
            "hop_decision",
            || serde_json::json!({"side":side,"data":managed_order_side_gate_causal::data_meta(&data),"addressed":addressed,"end_to_end_ordered":end_to_end_ordered,"hop_reliable":hop_reliable_enabled}),
        );

        if !matches!(
            &handler,
            RouterTxHandlerFn::Packed(_) | RouterTxHandlerFn::PackedWithPriority(_)
        ) {
            return self.call_side_tx_handler_admitted_with_service(
                admission, &handler, &data, relayed, admitted, service,
            );
        }

        if !hop_reliable_enabled {
            let mut adjusted_opts = opts;
            adjusted_opts.reliable_enabled = false;
            // End-to-end ACKs are ordinary routed control packets and must cross best-effort
            // segments. `reliable_enabled` controls only this side's hop sequencing/replay; using
            // it to discard an ACK prevents a reliable origin from ever confirming destinations
            // behind Pico-Fi, UDP, radio, or another transport with its own reliability layer.
            let preserve_end_to_end_ack = true;
            if let Some(adjusted) =
                self.adjust_reliable_for_side(adjusted_opts, data, preserve_end_to_end_ack)?
            {
                return self.call_side_tx_handler_admitted_with_service(
                    admission, &handler, &adjusted, relayed, admitted, service,
                );
            }
            return Ok(());
        }

        if let RouterItem::Packed(bytes) = &data {
            wire_format::peek_routing_frame_info_unchecked(bytes.as_ref())?;
        }
        let priority = self.item_service_priority(&data)?;

        if !is_reliable_type(ty) {
            if let Some(adjusted) = self.adjust_reliable_for_side(opts, data, true)? {
                self.call_side_tx_handler_admitted_with_service(
                    admission, &handler, &adjusted, relayed, admitted, service,
                )?;
            }
            return Ok(());
        }

        let data = match data {
            RouterItem::Packed(bytes) => {
                let budget = self.state.lock().memory.max_queue_budget;
                let normalized =
                    wire_format::payload_encoding_for_retention(bytes.as_ref(), budget)?;
                RouterItem::Packed(
                    normalized
                        .map(crate::shared_bytes::convert)
                        .unwrap_or(bytes),
                )
            }
            packet => packet,
        };
        let origin_key = Self::get_hash(&data);
        let flags = match reliable_mode(ty) {
            crate::ReliableMode::Unordered => wire_format::RELIABLE_FLAG_UNORDERED,
            _ => 0,
        };
        let key = Self::reliable_key(side, ty);
        // The key is only a bounded filter. Compare the entire canonical wire
        // (including frozen recipients/payload/source/type/UTC) outside Core.
        let mut cursor = None;
        loop {
            let pending = {
                let state = self.state.lock();
                state.reliable_tx.get(&key).and_then(|stream| {
                    stream
                        .sent
                        .iter()
                        .find(|(seq, sent)| {
                            cursor.is_none_or(|last| **seq > last)
                                && sent.first_offer.pending()
                                && sent.offer_stamp == origin_key
                        })
                        .map(|(seq, sent)| (*seq, sent.bytes.clone()))
                })
            };
            let Some((seq, owner)) = pending else { break };
            cursor = Some(seq);
            if let Some(candidate) = self.encode_hop_owner(data.clone(), ty, flags, seq)?
                && crate::shared_bytes::equal_bytes(&owner, &candidate)?
            {
                let state = self.state.lock();
                if state
                    .reliable_tx
                    .get(&key)
                    .and_then(|stream| stream.sent.get(&seq))
                    .is_some_and(|sent| {
                        sent.first_offer.pending()
                            && sent.offer_stamp == origin_key
                            && crate::shared_bytes::same_owner(&sent.bytes, &owner)
                    })
                {
                    // Already retained, not a new callback/wire admission.
                    return Ok(());
                }
            }
        }
        let (seq, rows) = {
            let state = self.state.lock();
            match state.reliable_tx.get(&key) {
                Some(stream) => {
                    if stream.next_seq == 0 {
                        return Err(TelemetryError::HandlerError("ordered hop stream failed"));
                    }
                    // A resynchronising stream takes nothing new until it
                    // knows where the receiver stands; the frame waits.
                    if stream.resync.is_some() {
                        return Err(TelemetryError::Io("reliable window full"));
                    }
                    if stream.sent.len() >= runtime_reliable_max_pending() {
                        return Err(TelemetryError::Io("reliable window full"));
                    }
                    (stream.next_seq, stream.sent.len())
                }
                None => (1, 0),
            }
        };
        let Some(mut bytes) = self.encode_hop_owner(data.clone(), ty, flags, seq)? else {
            return self.call_side_tx_handler_admitted_with_service(
                admission, &handler, &data, relayed, admitted, service,
            );
        };
        #[cfg(feature = "compact-packet-store")]
        {
            let _ = bytes.park_for_queue();
        }
        #[cfg(not(feature = "compact-packet-store"))]
        let _ = &mut bytes;
        // Encode any transport envelope before committing a sequence. Failure
        // at this stage owns no work and cannot leave a numeric hole.
        // A batched frame is encoded when its batch leaves, not here.
        #[cfg(feature = "batch-delta")]
        let batched = self.batch_wanted(admission, ty, priority, service);
        #[cfg(not(feature = "batch-delta"))]
        let batched = false;
        let frames = if batched {
            None
        } else {
            Some(self.encode_side_transport_frames(side, opts, bytes.clone())?)
        };
        let node = size_of::<(u32, ReliableSent)>()
            .saturating_mul(11)
            .saturating_add(24 * size_of::<usize>());
        let levels = (usize::BITS - rows.saturating_add(1).leading_zeros()) as usize + 2;
        crate::memory_admission::check(
            node.saturating_mul(levels).saturating_add(bytes.len()),
            node,
        )?;
        {
            let mut state = self.state.lock();
            let current = Self::side_ref(&state, side)?;
            if !Self::same_hop_side_owner(&current.tx_handler, &handler) {
                return Err(TelemetryError::Io("side tx owner changed"));
            }
            let cost = bytes
                .len()
                .saturating_add(size_of::<ReliableSent>() + 3 * size_of::<usize>());
            if state.shared_queue_bytes_used().saturating_add(cost) > state.memory.max_queue_budget
            {
                return Err(TelemetryError::Io("memory pressure"));
            }
            let stream = self.reliable_tx_state_mut(&mut state, side, ty);
            if stream.resync.is_some() {
                return Err(TelemetryError::Io("reliable window full"));
            }
            if stream.next_seq != seq || stream.sent.contains_key(&seq) {
                return Err(TelemetryError::Io("reliable owner changed"));
            }
            if stream.sent.len() >= runtime_reliable_max_pending() {
                return Err(TelemetryError::Io("reliable window full"));
            }
            stream.sent.insert(
                seq,
                ReliableSent {
                    bytes: bytes.clone(),
                    offer_stamp: origin_key,
                    first_offer: FirstHopOffer::Active,
                    retries: 0,
                    queued: true,
                    partial_acked: false,
                },
            );
            stream.sent_order.push_back(seq);
            let next = seq.wrapping_add(1);
            stream.next_seq = if next == 0 { 1 } else { next };
        }
        let started_ms = self.clock.now_ms();
        #[cfg_attr(not(feature = "batch-delta"), allow(unused_mut))]
        let mut wait_ms = 0u64;
        let PackedFrameOutcome {
            result,
            attempts_total,
            sent_bytes,
        } = match frames {
            Some(frames) => self.offer_packed_side_frames(
                admission,
                &handler,
                frames,
                PackedFrameOffer {
                    ty,
                    priority,
                    service,
                },
                admitted,
            ),
            #[cfg(feature = "batch-delta")]
            None => {
                let (outcome, joined) = self.batch_or_offer_flagged(
                    admission,
                    &handler,
                    bytes.clone(),
                    PackedFrameOffer {
                        ty,
                        priority,
                        service,
                    },
                    admitted,
                );
                // Its retry timer starts when its batch may leave at the latest.
                if joined {
                    wait_ms = u64::from(crate::config::runtime_batch_max_delay_ms());
                }
                outcome
            }
            #[cfg(not(feature = "batch-delta"))]
            None => unreachable!(),
        };
        let completion = self.complete_hop_offer(side, ty, seq, &bytes, &result, false, wait_ms);
        match result {
            Ok(()) => {
                self.note_side_tx_complete(
                    side,
                    ty,
                    sent_bytes,
                    relayed,
                    attempts_total,
                    started_ms,
                );
                completion
            }
            // Success here means the SDK retained the exact owner. The caller
            // must not requeue/re-encode it under another hop sequence.
            Err(error) if Self::is_transient_tx_error(&error) => completion,
            Err(error) => Err(error),
        }
    }

    fn same_hop_side_owner(left: &RouterTxHandlerFn, right: &RouterTxHandlerFn) -> bool {
        match (left, right) {
            (RouterTxHandlerFn::Packed(a), RouterTxHandlerFn::Packed(b)) => Arc::ptr_eq(a, b),
            (
                RouterTxHandlerFn::PackedWithPriority(a),
                RouterTxHandlerFn::PackedWithPriority(b),
            ) => Arc::ptr_eq(a, b),
            (RouterTxHandlerFn::Packet(a), RouterTxHandlerFn::Packet(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    pub(super) fn run_side_chunk_transfer<T>(
        &self,
        side: RouterSideId,
        key: u64,
        history_dependent: bool,
        service: EgressService,
        send: impl FnOnce(&mut usize) -> TelemetryResult<T>,
    ) -> TelemetryResult<T> {
        let mut next = {
            let mut st = self.state.lock();
            #[cfg(feature = "latest-value-egress")]
            let defer_capacity = st.latest_side() == Some(side);
            #[cfg(feature = "latest-value-egress")]
            let latest_owner = defer_capacity
                && service.token != 0
                && service.side != 0
                && side == usize::from(service.side - 1)
                && service.token == st.latest_service_seq
                && service.kind == 2
                && st.latest_turn_phase == 4;
            let transport = st
                .side_transport
                .get_mut(&side)
                .ok_or(TelemetryError::BadArg)?;
            if transport.tx_chunk_progress.is_none() {
                crate::memory_admission::check(
                    512,
                    core::mem::size_of::<crate::side_transport::SideTxProgress>(),
                )?;
                transport.tx_chunk_progress =
                    Some(Box::new(crate::side_transport::SideTxProgress::default()));
            }
            let progress = transport.tx_chunk_progress.as_mut().expect("initialized");
            #[cfg(feature = "latest-value-egress")]
            if defer_capacity
                && !progress.has_available_slot(self.clock.now_ms())
                && !progress.has_live_key(key, self.clock.now_ms())
            {
                // This is a known bounded admission refusal before any bytes
                // are sent, not a reinterpretation of an arbitrary IO error.
                return Err(TelemetryError::Io("side tx busy"));
            }
            #[cfg(feature = "latest-value-egress")]
            {
                progress.begin_classified(
                    key,
                    self.clock.now_ms(),
                    history_dependent,
                    latest_owner,
                )?
            }
            #[cfg(not(feature = "latest-value-egress"))]
            {
                let _ = service;
                progress.begin(key, self.clock.now_ms(), history_dependent)?
            }
        };
        let result = send(&mut next);
        if let Some(progress) = self
            .state
            .lock()
            .side_transport
            .get_mut(&side)
            .and_then(|transport| transport.tx_chunk_progress.as_mut())
        {
            progress.finish(key, next, self.clock.now_ms(), &result);
        }
        result
    }

    /// Offer exactly the already-encoded frames under the caller's existing
    /// side gate. Retry limits, per-frame callbacks and refusal statistics stay
    /// in their original order; caller clocks and retained owners stay outside.
    #[cfg_attr(not(feature = "std"), inline(never))]
    pub(super) fn offer_packed_side_frames(
        &self,
        admission: &SideTxAdmission<'_>,
        handler: &RouterTxHandlerFn,
        frames: SideTransportFrames,
        offer: PackedFrameOffer,
        admitted: &mut bool,
    ) -> PackedFrameOutcome {
        let side = admission.side;
        let PackedFrameOffer {
            ty,
            priority,
            service,
        } = offer;
        let mut attempts_total = 0usize;
        let mut sent_bytes = 0usize;
        let result =
            self.send_side_frames_resumable_with_service(side, frames, service, |frame| match self
                .retry_with_attempts(runtime_max_handler_retries(), &|| {
                    self.packed_handler_call(side, handler, frame, priority, service)
                }) {
                Ok((_, attempts)) => {
                    *admitted = true;
                    attempts_total = attempts_total.saturating_add(attempts);
                    sent_bytes = sent_bytes.saturating_add(frame.len());
                    Ok(())
                }
                Err((error, attempts)) => {
                    self.note_side_tx_failure(side, ty, attempts_total.saturating_add(attempts));
                    Err(error)
                }
            });
        PackedFrameOutcome {
            result,
            attempts_total,
            sent_bytes,
        }
    }
}
