//! Resumable side frames, payload codec notes and side transport frame encoding.

use super::*;

impl Router {
    // Remaining direct callers exercise the generic frame primitive in tests.
    #[cfg(test)]
    pub(super) fn send_side_frames_resumable(
        &self,
        side: RouterSideId,
        frames: SideTransportFrames,
        send: impl FnMut(&[u8]) -> TelemetryResult<()>,
    ) -> TelemetryResult<()> {
        self.send_side_frames_resumable_with_service(side, frames, EgressService::default(), send)
    }

    pub(super) fn send_side_frames_resumable_with_service(
        &self,
        side: RouterSideId,
        mut frames: SideTransportFrames,
        service: EgressService,
        mut send: impl FnMut(&[u8]) -> TelemetryResult<()>,
    ) -> TelemetryResult<()> {
        let bootstraps_template = frames.bootstraps_template();
        let result = if frames.len() == 1 {
            frames.send_resuming(&mut 0, send)
        } else {
            let key = frames.progress_key();
            let history_dependent = frames.history_dependent();
            self.run_side_chunk_transfer(side, key, history_dependent, service, |next| {
                frames.send_resuming(next, &mut send)
            })
        };
        if result.is_err() && bootstraps_template {
            // Encoding has already inserted the TX template, but a busy or
            // failed handler did not accept its bootstrap. Keep dictionary
            // eviction history and force a full refresh on the next attempt.
            // Never clear RX templates or allocate during this recovery.
            if let Some(state) = self.state.lock().side_transport.get_mut(&side) {
                state.refresh_transmit_header_templates();
            }
        }
        result
    }

    pub(super) fn split_side_transport_frame(
        &self,
        _side: RouterSideId,
        frame: crate::SharedBytes,
        max_frame_bytes: usize,
    ) -> TelemetryResult<SideTransportFrames> {
        SideTransportFrames::split(frame, max_frame_bytes, self.sender_arc().as_bytes())
    }

    pub(super) fn note_payload_codec_packet(
        &self,
        side: RouterSideId,
        pkt: &Packet,
        accepted: bool,
    ) {
        let now = self.clock.now_ms();
        let mut st = self.state.lock();
        if !st
            .sides
            .get(side)
            .and_then(|entry| entry.as_ref())
            .is_some_and(|entry| {
                matches!(
                    entry.tx_handler,
                    RouterTxHandlerFn::Packed(_) | RouterTxHandlerFn::PackedWithPriority(_)
                )
            })
        {
            return;
        }
        if accepted && pkt.data_type() == crate::DataType::DiscoveryLeave {
            for transport in st.side_transport.values_mut() {
                let _ = transport.payload_codec.discovery_packet(
                    pkt,
                    true,
                    now,
                    DISCOVERY_ROUTE_TTL_MS,
                );
            }
        } else if let Some(transport) = st.side_transport.get_mut(&side) {
            let _ = transport.payload_codec.discovery_packet(
                pkt,
                accepted,
                now,
                DISCOVERY_ROUTE_TTL_MS,
            );
        }
        if st.shared_queue_bytes_used() > st.memory.max_queue_budget
            && let Some(transport) = st.side_transport.get_mut(&side)
        {
            transport.payload_codec.evict(now, DISCOVERY_ROUTE_TTL_MS);
        }
    }
    pub(super) fn note_payload_codec_address(
        &self,
        side: RouterSideId,
        payload: &[u8],
        accepted: bool,
    ) {
        let now = self.clock.now_ms();
        let mut st = self.state.lock();
        if !st
            .sides
            .get(side)
            .and_then(|entry| entry.as_ref())
            .is_some_and(|entry| {
                matches!(
                    entry.tx_handler,
                    RouterTxHandlerFn::Packed(_) | RouterTxHandlerFn::PackedWithPriority(_)
                )
            })
        {
            return;
        }
        if let Some(transport) = st.side_transport.get_mut(&side) {
            let _ = transport.payload_codec.address_payload(
                payload,
                accepted,
                now,
                DISCOVERY_ROUTE_TTL_MS,
            );
        }
        if st.shared_queue_bytes_used() > st.memory.max_queue_budget
            && let Some(transport) = st.side_transport.get_mut(&side)
        {
            transport.payload_codec.evict(now, DISCOVERY_ROUTE_TTL_MS);
        }
    }

    fn payload_for_transport_side(
        &self,
        side: RouterSideId,
        raw: crate::SharedBytes,
    ) -> TelemetryResult<crate::SharedBytes> {
        self.payload_for_transport_side_at(side, raw, self.clock.now_ms())
    }

    pub(super) fn payload_for_transport_side_at(
        &self,
        side: RouterSideId,
        raw: crate::SharedBytes,
        now_ms: u64,
    ) -> TelemetryResult<crate::SharedBytes> {
        let (allowed, budget) = {
            let mut st = self.state.lock();
            let budget = st.memory.max_queue_budget;
            let allowed = {
                let transport = st
                    .side_transport
                    .get_mut(&side)
                    .ok_or(TelemetryError::BadArg)?;
                let generation = transport.payload_codec.generation();
                if transport.payload_codec_choice != generation {
                    transport.payload_codec_choice = generation;
                    transport.tx_chunk_progress = None;
                    transport.refresh_transmit_header_templates();
                }
                transport.payload_codec.allowed(now_ms)
            };
            (allowed, budget)
        };
        Ok(
            match wire_format::payload_encoding_for_side(raw.as_ref(), allowed, budget)? {
                Some(frame) => crate::shared_bytes::convert(frame),
                None => raw,
            },
        )
    }

    /// Persist an admitted downgrade in the queue owner before a handler can
    /// backpressure it. Retrying retained traffic must not need fresh decoder
    /// scratch merely to reproduce the same already-admitted plaintext frame.
    pub(super) fn prepare_queued_payload(
        &self,
        side: RouterSideId,
        data: &mut RouterItem,
    ) -> TelemetryResult<Option<crate::payload_codec::QueueReservation<'_, RouterInner>>> {
        let RouterItem::Packed(bytes) = data else {
            return Ok(None);
        };
        if !bytes.first().is_some_and(|flags| flags & 0x11 == 1) {
            return Ok(None);
        }
        let capable = {
            {
                self.state
                    .lock()
                    .side_transport
                    .get(&side)
                    .is_some_and(|transport| transport.payload_codec.allowed(self.clock.now_ms()))
            }
        };
        if capable {
            return Ok(None);
        }
        let required = wire_format::decoded_frame_upper_bound(bytes.as_ref())?
            .checked_add(
                size_of::<crate::SharedBytes>()
                    + size_of::<bool>()
                    + size_of::<u8>()
                    + size_of::<u64>(),
            )
            .ok_or(TelemetryError::Io("memory pressure"))?;
        let reservation = crate::payload_codec::QueueReservation::acquire(&self.state, required)?;
        *bytes = self.payload_for_transport_side(side, bytes.clone())?;
        Ok(Some(reservation))
    }

    /// Encode one canonical frame for a side: payload codec, then either the
    /// canonical frame, a full template frame or a compact frame, split into
    /// chunks when the side's frame limit requires it.
    ///
    /// One clock read serves the whole encode, and the dictionary decision,
    /// template bookkeeping and (unless the frame must be split) statistics
    /// share one core lock. The template is extracted once, and the frame is
    /// written straight into its final allocation.
    pub(super) fn encode_side_transport_frames(
        &self,
        side: RouterSideId,
        opts: RouterSideOptions,
        raw: crate::SharedBytes,
    ) -> TelemetryResult<SideTransportFrames> {
        self.encode_side_transport_frames_known(side, opts, raw, None)
    }

    /// `encode_side_transport_frames` for a frame whose need for a lossless
    /// (dictionary-free) encoding the caller already knows: reliability,
    /// a receipt contract or a reliable control type.
    pub(super) fn encode_side_transport_frames_known(
        &self,
        side: RouterSideId,
        opts: RouterSideOptions,
        raw: crate::SharedBytes,
        known_reliable: Option<bool>,
    ) -> TelemetryResult<SideTransportFrames> {
        let now_ms = self.clock.now_ms();
        let raw = self.payload_for_transport_side_at(side, raw, now_ms)?;
        if !opts.header_template_enabled && opts.max_frame_bytes == 0 {
            return Ok(SideTransportFrames::single(raw));
        }

        let raw_len = raw.len();
        if opts.max_frame_bytes != 0 && raw_len > opts.max_frame_bytes {
            // Canonical bytes keep a partially accepted transfer independent
            // of dictionary churn while other traffic is serviced.
            let frames = self.split_side_transport_frame(side, raw, opts.max_frame_bytes)?;
            let mut st = self.state.lock();
            let stats = st.side_runtime_stats.entry(side).or_default();
            stats.note_side_transport_full(raw_len, frames.wire_len());
            stats.note_side_transport_chunks(frames.len());
            return Ok(frames);
        }
        // A bundling writer packs canonical frames itself; templates or a
        // side wrapper would only hide them from it.
        #[cfg(feature = "compact-bundle")]
        if self.side_compact_bundle_active(side) {
            let mut st = self.state.lock();
            st.side_runtime_stats
                .entry(side)
                .or_default()
                .note_side_transport_full(raw_len, raw_len);
            return Ok(SideTransportFrames::single(raw));
        }

        if !opts.header_template_enabled {
            // Canonical frames identify themselves by their first byte; a
            // side without templates sends them bare.
            self.state
                .lock()
                .side_runtime_stats
                .entry(side)
                .or_default()
                .note_side_transport_full(raw_len, raw_len);
            return Ok(SideTransportFrames::single(raw));
        }

        let reliable = match known_reliable {
            Some(reliable) => reliable,
            None => {
                let frame = wire_format::peek_routing_frame_info_unchecked(raw.as_ref())?;
                is_reliable_type(frame.envelope.ty)
                    || frame.reliable.is_some()
                    // Managed-variable delivery freezes destination owners even
                    // when the application schema itself is best effort. Its
                    // end-to-end receipt must not depend on a lossy dictionary
                    // bootstrap, and transports must be able to prioritize it
                    // independently of queued schema/template frames.
                    || frame.envelope.target_senders().len() != 0
                    || matches!(
                        frame.envelope.ty,
                        crate::DataType::ReliableAck
                            | crate::DataType::ReliablePartialAck
                            | crate::DataType::ReliablePacketRequest
                    )
            }
        };
        // Parsed once; only a frame that will use the dictionary needs it.
        // Frames that carry a reliable header have no template.
        let extracted = (!reliable)
            .then(|| extract_side_header_template_view(raw.as_ref()).ok())
            .flatten();
        let reliable = reliable || extracted.is_none();

        let mut st = self.state.lock();
        // Shared buses cannot retain one coherent dictionary across
        // independent producers. Do not build owned templates or wrap
        // canonical bytes when no dictionary can be used.
        let without_dictionary = opts.max_side_transport_templates == 0 || {
            self.side_has_multiple_announcers_locked(&st, side, now_ms)
        };
        if without_dictionary || reliable {
            if without_dictionary {
                let removed = st
                    .side_transport
                    .get_mut(&side)
                    .ok_or(TelemetryError::BadArg)?
                    .trim_tx_templates_to(0);
                for _ in 0..removed {
                    st.side_runtime_stats
                        .entry(side)
                        .or_default()
                        .note_side_transport_template_eviction();
                }
            }
            st.side_runtime_stats
                .entry(side)
                .or_default()
                .note_side_transport_full(raw_len, raw_len);
            return Ok(SideTransportFrames::single(raw));
        }
        let parts = extracted.expect("dictionary frames are extracted");
        let template = parts.template;
        let _ty = parts.ty;
        let timestamp = parts.timestamp;

        if crate::memory_admission::supports_work_kinds() {
            let cached = st.side_transport.get(&side).is_some_and(|transport| {
                transport.tx_template_ids.contains_key(&template.hash)
                    && transport.tx_templates.contains_key(&template.hash)
            });
            if !cached {
                // The probe is application code: never call it under the lock.
                drop(st);
                if matches!(
                    crate::memory_admission::check_receive(raw.as_ref()),
                    Err(TelemetryError::Io("memory pressure"))
                ) {
                    // Compression is optional. Retain the canonical shared frame
                    // instead of allocating a dictionary entry under pressure.
                    // Oversized frames returned through the normal chunker above.
                    self.state
                        .lock()
                        .side_runtime_stats
                        .entry(side)
                        .or_default()
                        .note_side_transport_full(raw_len, raw_len);
                    return Ok(SideTransportFrames::single(raw));
                }
                st = self.state.lock();
            }
        }

        // Reliable and frozen-owner packets already returned above.
        // Classify once per encode rather than repeating a schema lookup.
        /* Keep the sender's compact dictionary within the smallest
         * capacity advertised by a live peer on this side. Template
         * IDs otherwise outlive entries on a smaller receiver and
         * later compact values are silently undecodable. */
        let mut effective_template_limit = opts.max_side_transport_templates;
        {
            /* Template ids are small and side-local, so a receiver cannot
             * tell two producers' templates apart. Use templates only once
             * discovery shows exactly one live hop-local peer on the side, or
             * the application declared the side point to point; until then,
             * and on shared buses, frames are self-describing. Discovery
             * still overrides a declaration once it sees a second hop-local
             * peer. Before that, a mistaken declaration (a second producer
             * on the side) is guarded only by the 3-bit template generation,
             * so declare only links that really have one producer. */
            let hop_local_peers = st.discovery_routes.get(&side).map_or(0, |route| {
                route
                    .announcers
                    .values()
                    .filter(|sender| sender.has_live_hop_local_evidence(now_ms))
                    .take(2)
                    .count()
            });
            if hop_local_peers > 1 || (hop_local_peers == 0 && !opts.point_to_point) {
                effective_template_limit = 0;
            }
            if let Some(route) = st.discovery_routes.get(&side) {
                let active_peers = route
                    .announcers
                    .values()
                    .filter(|sender| {
                        now_ms.saturating_sub(sender.last_seen_ms) <= DISCOVERY_ROUTE_TTL_MS
                    })
                    .count();
                /* Compact template state is intentionally side-local.
                 * On a shared bus, independent producers cannot divide
                 * a receiver's bounded dictionary between themselves,
                 * so their compact frames can evict one another. Keep
                 * compression for point-to-point links and
                 * automatically use self-describing full frames once
                 * discovery proves a side is multi-producer. */
                if active_peers > 1 {
                    effective_template_limit = 0;
                } else {
                    effective_template_limit = route
                        .announcers
                        .values()
                        .filter_map(|sender| sender.link_capabilities)
                        .filter(|caps| {
                            caps.flags & discovery::LINK_CAPABILITY_HEADER_TEMPLATES != 0
                                && caps.max_side_transport_templates > 0
                        })
                        .map(|caps| caps.max_side_transport_templates as usize)
                        .fold(effective_template_limit, core::cmp::min);
                }
            }
        }
        let trimmed = st
            .side_transport
            .get_mut(&side)
            .ok_or(TelemetryError::BadArg)?
            .trim_tx_templates_to(effective_template_limit);
        for _ in 0..trimmed {
            st.side_runtime_stats
                .entry(side)
                .or_default()
                .note_side_transport_template_eviction();
        }
        if effective_template_limit == 0 {
            // No dictionary this side can share: the canonical frame.
            st.side_runtime_stats
                .entry(side)
                .or_default()
                .note_side_transport_full(raw_len, raw_len);
            return Ok(SideTransportFrames::single(raw));
        }
        let side_state = st
            .side_transport
            .get_mut(&side)
            .ok_or(TelemetryError::BadArg)?;
        let (template_id, base, use_compact) = if let Some(id) =
            side_state.tx_template_ids.get(&template.hash).copied()
        {
            /* A full refresh makes compact transport self-healing when
             * the receiver missed the original template frame. */
            const FULL_REFRESH_AFTER_COMPACT_FRAMES: u8 = 8;
            let mut base = side_state
                .tx_last_timestamps
                .get(&id)
                .copied()
                .unwrap_or(timestamp);
            let compact_uses = side_state.tx_compact_uses.entry(id).or_default();
            // Discovery must bootstrap even when a receiver lost its dictionary.
            let discovery_refresh = discovery::is_discovery_type(_ty);
            // Compact timestamps are deltas from the template's base,
            // which only a FULL frame sets; a delta that no longer fits
            // moves the base, in a new generation, with the next (now
            // forced) FULL frame.
            let in_range = crate::side_transport::zigzag(timestamp.wrapping_sub(base) as i64)
                <= crate::side_transport::SIDE_TRANSPORT_MAX_TS_DELTA;
            let use_compact =
                *compact_uses < FULL_REFRESH_AFTER_COMPACT_FRAMES && !discovery_refresh && in_range;
            if use_compact {
                *compact_uses = compact_uses.saturating_add(1);
            } else {
                *compact_uses = 0;
                if !in_range {
                    base = timestamp;
                    side_state.tx_last_timestamps.insert(id, base);
                    let generation = side_state.tx_template_gens.entry(id).or_default();
                    *generation =
                        generation.wrapping_add(1) & crate::side_transport::TEMPLATE_GEN_MASK;
                }
            }
            (id, base, use_compact)
        } else {
            /* Template ids are small (one ULEB128 byte for up to 15
             * templates): the lowest id this side is not using. A
             * redefined id starts a new generation, so a receiver still
             * holding its previous template drops compact frames until
             * the new FULL frame arrives. A receiver that holds another
             * producer's template under the same id (a shared bus before
             * discovery shows it is shared) cannot be told apart, which
             * is why templates need a single peer (see above). */
            let template_id = (1u32..)
                .find(|id| !side_state.tx_template_ids.values().any(|used| used == id))
                .expect("fewer templates than ids");
            let generation = side_state
                .tx_template_gens
                .entry(template_id)
                .or_insert(u8::MAX);
            *generation = generation.wrapping_add(1) & crate::side_transport::TEMPLATE_GEN_MASK;
            let evicted = side_state.insert_tx_template(
                template.into_owned(),
                template_id,
                effective_template_limit,
            );
            if evicted {
                st.side_runtime_stats
                    .entry(side)
                    .or_default()
                    .note_side_transport_template_eviction();
            }
            if let Some(side_state) = st.side_transport.get_mut(&side)
                && effective_template_limit > 0
            {
                side_state.tx_last_timestamps.insert(template_id, timestamp);
            }
            (template_id, timestamp, false)
        };
        let generation = st
            .side_transport
            .get(&side)
            .and_then(|state| state.tx_template_gens.get(&template_id).copied())
            .unwrap_or(0);

        let compact_payload_len = use_compact.then_some(parts.payload.len());
        let frame = if use_compact {
            let head =
                crate::side_transport::compact_frame_head(&parts, template_id, generation, base);
            crate::shared_bytes::convert(crate::side_transport::frame_with_crc_from_parts(&[
                head.as_slice(),
                parts.payload,
            ]))
        } else {
            crate::side_transport::encode_full_frame(
                raw.as_ref(),
                template_id,
                generation,
                base.wrapping_sub(timestamp) as i64,
            )
        };
        let wrapped_len = frame.len();
        if opts.max_frame_bytes != 0 && wrapped_len > opts.max_frame_bytes {
            drop(st);
            return self.finish_side_transport_frames(
                side,
                &opts,
                frame,
                raw_len,
                compact_payload_len,
            );
        }
        // One frame: its statistics are known before it is written.
        Self::note_side_transport_frames_locked(
            &mut st,
            side,
            &opts,
            raw_len,
            wrapped_len,
            1,
            compact_payload_len,
        );
        drop(st);
        Ok(SideTransportFrames::single(frame))
    }

    /// Split a wrapped side frame when needed and record its statistics.
    fn finish_side_transport_frames(
        &self,
        side: RouterSideId,
        opts: &RouterSideOptions,
        wrapped: crate::SharedBytes,
        raw_len: usize,
        compact_payload_len: Option<usize>,
    ) -> TelemetryResult<SideTransportFrames> {
        let frames = if opts.max_frame_bytes != 0 && wrapped.len() > opts.max_frame_bytes {
            self.split_side_transport_frame(side, wrapped, opts.max_frame_bytes)
        } else {
            Ok(SideTransportFrames::single(wrapped))
        }?;
        let mut st = self.state.lock();
        Self::note_side_transport_frames_locked(
            &mut st,
            side,
            opts,
            raw_len,
            frames.wire_len(),
            frames.len(),
            compact_payload_len,
        );
        Ok(frames)
    }

    fn note_side_transport_frames_locked(
        st: &mut RouterInner,
        side: RouterSideId,
        opts: &RouterSideOptions,
        raw_len: usize,
        wire_len: usize,
        frame_count: usize,
        compact_payload_len: Option<usize>,
    ) {
        let stats = st.side_runtime_stats.entry(side).or_default();
        if let Some(payload_len) = compact_payload_len {
            let overhead = wire_len.saturating_sub(payload_len);
            stats.note_side_transport_compact(raw_len, wire_len, overhead, false, false);
            if opts.compact_header_target_bytes != 0 && overhead > opts.compact_header_target_bytes
            {
                stats.note_side_transport_compact_target_miss();
            }
        } else {
            stats.note_side_transport_full(raw_len, wire_len);
        }
        if frame_count > 1 {
            stats.note_side_transport_chunks(frame_count);
        }
    }

    pub(super) fn expire_side_chunks(&self) {
        let now = self.clock.now_ms();
        let mut st = self.state.lock();
        Self::expire_side_chunks_locked(&mut st, now);
    }

    pub(super) fn expire_side_chunks_locked(st: &mut RouterInner, now: u64) {
        for side in st.side_transport.values_mut() {
            let side = side.as_mut();
            side.payload_codec.expire(now, DISCOVERY_ROUTE_TTL_MS);
            let reclaimed =
                SideChunkAssembly::expire(&mut side.rx_chunks, &mut side.rx_chunk_bytes, now);
            side.rx_chunk_reclaims = side.rx_chunk_reclaims.saturating_add(reclaimed);
        }
    }
}
