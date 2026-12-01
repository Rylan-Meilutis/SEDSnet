//! Side transport frame decoding and packed handler calls.

use super::*;

impl Router {
    pub(super) fn decode_side_transport_frame(
        &self,
        side: RouterSideId,
        bytes: &[u8],
    ) -> TelemetryResult<Option<crate::SharedBytes>> {
        self.decode_side_transport_frame_inner(side, bytes, false)
    }

    /// Side ingress. This is where a received frame's CRC is checked, once:
    /// a canonical frame (bare, or inside a FULL side frame) is verified
    /// before anything reads it, unless `crc_verified` says the caller just
    /// rebuilt it from a verified container. FULL and COMPACT frames are
    /// checked by their own CRC32 and rebuilt (with a fresh canonical CRC)
    /// from their template, and a reassembled chunk transfer re-enters as a
    /// whole frame. Nothing later re-hashes the admitted bytes.
    pub(super) fn decode_side_transport_frame_inner(
        &self,
        side: RouterSideId,
        bytes: &[u8],
        crc_verified: bool,
    ) -> TelemetryResult<Option<crate::SharedBytes>> {
        self.decode_side_transport_frame_with(side, bytes, crc_verified, false)
    }

    /// `decode_side_transport_frame_inner`, optionally doing the side's
    /// ingress check (`ensure_side_ingress_enabled`) under its first lock.
    pub(super) fn decode_side_transport_frame_with(
        &self,
        side: RouterSideId,
        bytes: &[u8],
        crc_verified: bool,
        check_ingress: bool,
    ) -> TelemetryResult<Option<crate::SharedBytes>> {
        // Reclaim abandoned transfers before admission, even when new work is refused.
        let now_ms = self.clock.now_ms();
        let wrapper = parse_side_transport_wrapper(bytes);
        // A compact frame's template lookup shares the expiry's lock and
        // clock reading.
        // A compact frame is checked (its own CRC32) before anything reads
        // it; a damaged frame never evicts or refreshes anything.
        let compact_template = match &wrapper {
            Ok(Some((SIDE_TRANSPORT_KIND_COMPACT, _))) => Some(
                crate::side_transport::check_frame_crc(bytes)
                    .and_then(|()| crate::side_transport::template_id_and_gen(bytes)),
            ),
            _ => None,
        };
        let mut st = self.state.lock();
        if check_ingress && !Self::side_ref(&st, side)?.opts.ingress_enabled {
            return Err(TelemetryError::HandlerError(
                "router: ingress disabled for side id",
            ));
        }
        Self::expire_side_chunks_locked(&mut st, now_ms);
        let compact = match compact_template {
            Some(found) => {
                let (template_id, generation, off) = found?;
                let state = st.side_transport.get(&side);
                let template = state
                    .and_then(|state| state.rx_templates_by_id.get(&template_id))
                    .cloned();
                // Another generation of this id (a FULL frame redefined it
                // or moved its base, and was lost here) is an unknown template.
                let base = state
                    .and_then(|state| state.rx_last_timestamps.get(&template_id))
                    .map(|packed| crate::side_transport::unpack_template_base(*packed))
                    .filter(|(_, known)| *known == generation)
                    .map(|(base, _)| base);
                Some((off, template.zip(base)))
            }
            None => None,
        };
        drop(st);
        let Some((kind, _)) = wrapper? else {
            if !crc_verified {
                wire_format::verify_frame_crc(bytes)?;
            }
            if self.consume_known_packed_discovery(side, bytes)? {
                return Ok(None);
            }
            let view = self.refresh_ingress_peer_liveness(side, bytes);
            #[cfg(any(feature = "std", feature = "ingress-target-filter"))]
            if bytes.first().is_some_and(|flags| flags & 0x10 == 0)
                && view
                    .as_ref()
                    .is_some_and(|frame| self.targets_only_ingress(side, frame))
            {
                return Ok(None);
            }
            self.admit_received_frame_with_view(side, bytes, view.as_ref())?;
            return Ok(Some(crate::shared_bytes::convert(Arc::<[u8]>::from(bytes))));
        };
        match kind {
            SIDE_TRANSPORT_KIND_FULL => {
                // One check covers the prefix and the canonical frame, whose
                // own CRC32 is recovered exactly.
                // Discovery and admission read the verified view in place;
                // the canonical frame is built only once it is admitted.
                let (template_id, generation, base_delta, view_bytes) =
                    crate::side_transport::decode_full_frame_view(bytes)?;
                let header_templates_enabled = self
                    .state
                    .lock()
                    .sides
                    .get(side)
                    .and_then(|entry| entry.as_ref())
                    .map(|side| side.opts.header_template_enabled)
                    .unwrap_or(false);
                if self.consume_known_packed_discovery(side, view_bytes)? {
                    return Ok(None);
                }
                let view = self.refresh_ingress_peer_liveness(side, view_bytes);
                self.admit_received_frame_with_view(side, view_bytes, view.as_ref())?;
                let raw = crate::side_transport::canonical_from_full_view(view_bytes);
                if header_templates_enabled
                    && let Ok(extracted) = extract_side_header_template(raw.as_ref())
                {
                    let base = extracted.timestamp.wrapping_add(base_delta as u64);
                    let mut st = self.state.lock();
                    let max_templates = st
                        .sides
                        .get(side)
                        .and_then(|side| side.as_ref())
                        .map(|side| side.opts.max_side_transport_templates)
                        .unwrap_or(DEFAULT_SIDE_TRANSPORT_TEMPLATE_LIMIT);
                    let evicted = st.side_transport.get_mut(&side).is_some_and(|side_state| {
                        let evicted = side_state.insert_rx_template(
                            template_id,
                            extracted.template,
                            max_templates,
                        );
                        if max_templates > 0 {
                            side_state.rx_last_timestamps.insert(
                                template_id,
                                crate::side_transport::pack_template_base(base, generation),
                            );
                        }
                        evicted
                    });
                    if evicted {
                        st.side_runtime_stats
                            .entry(side)
                            .or_default()
                            .note_side_transport_template_eviction();
                    }
                }
                Ok(Some(crate::shared_bytes::convert(raw)))
            }
            SIDE_TRANSPORT_KIND_COMPACT => {
                let Some((off, template)) = compact else {
                    return Err(TelemetryError::Unpack("short side compact frame"));
                };
                /* A full template frame can be lost on a datagram/radio side.
                 * Drop this compact frame without tearing down the transport;
                 * the sender periodically emits a full refresh. */
                let Some((template, base)) = template else {
                    if !self.cfg.role.local_services() {
                        return Err(TelemetryError::Unpack("unknown side compact template"));
                    }
                    return Ok(None);
                };
                let reconstructed_bound = bytes
                    .len()
                    .saturating_add(template.header().len())
                    .saturating_add(32);
                // The retained full template is validated before compact
                // reconstruction. Preserve the same control priority as
                // canonical ingress while reclaiming only bulk.
                // Only memory pressure needs the class; decided once, when asked.
                let mut protected = None::<bool>;
                let mut is_protected = || {
                    *protected.get_or_insert_with(|| {
                        template.data_type().is_some_and(|ty| {
                            message_priority(ty) >= 200 || self.is_managed_variable_type(ty)
                        })
                    })
                };
                let ack = template.is_ack();
                #[cfg(any(feature = "std", feature = "fair-admission"))]
                let mut fair_incoming = None;
                #[cfg(any(feature = "std", feature = "fair-admission"))]
                let mut fair_victim = None;
                let admitted: TelemetryResult<()> = loop {
                    match crate::memory_admission::check_compact_reconstruction(
                        reconstructed_bound,
                        ack,
                    ) {
                        Err(TelemetryError::Io("memory pressure")) if is_protected() => {
                            let mut st = self.state.lock();
                            let reclaimed = st
                                .lower_priority_shared_queue(199)
                                .is_some_and(|queue| st.pop_shared_queue_item(queue));
                            if !reclaimed {
                                break Err(TelemetryError::Io("memory pressure"));
                            }
                        }
                        Err(TelemetryError::Io("memory pressure")) => {
                            // Compact reports need the same fairness before
                            // allocation as canonical ingress. Otherwise they
                            // never reach the canonical admission/reclaim path.
                            #[cfg(any(feature = "std", feature = "fair-admission"))]
                            if let Some((incoming, priority)) =
                                *fair_incoming.get_or_insert_with(|| {
                                    crate::admission_fairness::compact_incoming(&template)
                                })
                                && self.reclaim_for_incoming(incoming, priority, &mut fair_victim)
                            {
                                continue;
                            }
                            break Err(TelemetryError::Io("memory pressure"));
                        }
                        result => break result,
                    }
                };
                // The frame was checked at ingress; a refused allocation still
                // keeps its known peer alive.
                let frame = admitted
                    .and_then(|()| reconstruct_side_compact_frame(&template, bytes, off, base));
                if !matches!(frame, Err(TelemetryError::Unpack(_)))
                    && let Some(address) = template.source_address()
                {
                    let mut st = self.state.lock();
                    Self::refresh_peer_liveness_locked(&mut st, side, address, now_ms);
                }
                let frame = frame?;
                // Byte reconstruction is not decoder/forwarding admission.
                // Check the canonical frame before queueing, and recheck at
                // dispatch if routes, schemas or available memory have changed.
                if crate::memory_admission::supports_work_kinds() {
                    self.admit_received_frame(side, frame.as_ref())?;
                }
                Ok(Some(frame))
            }
            SIDE_TRANSPORT_KIND_CHUNK => {
                let body = crate::side_transport::checked_chunk_body(bytes)?;
                let (transfer_id, index, total, header_len) =
                    crate::side_transport::parse_chunk_header(body)?;
                let payload = &body[header_len..];
                let assembled = {
                    let mut st = self.state.lock();
                    let now_ms = self.clock.now_ms();
                    // A refusal discards the assembly; name a refused catalog's
                    // sender from its first chunk (this one or the retained one).
                    let refused_schema = if index == 0 {
                        wire_format::chunked_schema_source(payload)
                    } else {
                        st.side_transport
                            .get(&side)
                            .and_then(|state| state.rx_chunks.get(&transfer_id))
                            .and_then(|assembly| assembly.received.first()?.as_deref())
                            .and_then(wire_format::chunked_schema_source)
                    };
                    let room =
                        st.make_side_chunk_room(side, transfer_id, index, total, payload.len());
                    if let (Err(TelemetryError::PacketTooLarge(_)), Some(address)) =
                        (&room, refused_schema)
                    {
                        Self::note_schema_refused_locked(&mut st, side, address, now_ms);
                    }
                    room?;
                    // A CRC-validated retry of a retained fragment needs no
                    // allocation. Do not discard other traffic or reject the
                    // retry because unrelated work consumed the idle reserve.
                    if let Some(entry) = st
                        .side_transport
                        .get_mut(&side)
                        .and_then(|state| state.rx_chunks.get_mut(&transfer_id))
                        && entry.contains_index(index)
                    {
                        // Retries are not progress: only new fragments extend
                        // the timeout of a retained, incomplete transfer.
                        return Ok(None);
                    }
                    // Budget only insertion into an existing bounded tree.
                    // The full packet has independent assembly/decode guards.
                    let retained = st
                        .side_transport
                        .get(&side)
                        .and_then(|state| state.rx_chunks.get(&transfer_id))
                        .map(|entry| entry.received_len());
                    loop {
                        match crate::memory_admission::check_retained_fragment(bytes, retained) {
                            Err(TelemetryError::Io("memory pressure")) => {
                                if st
                                    .lower_priority_shared_queue(199)
                                    .is_some_and(|queue| st.pop_shared_queue_item(queue))
                                    || st.reclaim_oldest_side_chunk(Some((side, transfer_id)))
                                {
                                    continue;
                                }
                                return Err(TelemetryError::Io("memory pressure"));
                            }
                            result => {
                                result?;
                                break;
                            }
                        }
                    }
                    let side_state = st
                        .side_transport
                        .get_mut(&side)
                        .ok_or(TelemetryError::BadArg)?;
                    let entry = side_state.rx_chunks.entry(transfer_id).or_default();
                    entry.total = total;
                    let added = entry.insert_with(index, now_ms, || Arc::<[u8]>::from(payload))?;
                    side_state.rx_chunk_bytes = side_state.rx_chunk_bytes.saturating_add(added);
                    if entry.received_len() == usize::from(total) {
                        let entry = side_state
                            .take_chunk(transfer_id, false)
                            .ok_or(TelemetryError::Unpack("side chunk missing"))?;
                        Some(entry.assemble().inspect_err(|_| {
                            side_state.rx_chunk_reclaims =
                                side_state.rx_chunk_reclaims.saturating_add(1);
                        })?)
                    } else {
                        None
                    }
                };
                match assembled {
                    // The reassembled frame is verified as it re-enters.
                    Some(frame) => {
                        self.decode_side_transport_frame_inner(side, frame.as_ref(), false)
                    }
                    None => Ok(None),
                }
            }
            _ => Err(TelemetryError::Unpack("unknown side transport frame")),
        }
    }

    pub(super) fn packed_handler_call(
        &self,
        side: RouterSideId,
        handler: &RouterTxHandlerFn,
        bytes: &[u8],
        priority: u8,
        _service: EgressService,
    ) -> TelemetryResult<()> {
        let result = match handler {
            RouterTxHandlerFn::Packed(handler) => handler(bytes),
            RouterTxHandlerFn::PackedWithPriority(handler) => handler(bytes, priority),
            RouterTxHandlerFn::Packet(_) => Err(TelemetryError::BadArg),
        };
        #[cfg(feature = "timesync")]
        if result.is_ok() {
            self.timesync_note_handed_frame(side, bytes);
        }
        #[cfg(feature = "fec")]
        if result.is_ok() {
            self.fec_after_tx(side, handler, bytes, priority);
        }
        #[cfg(feature = "latest-value-egress")]
        if result.is_ok() && _service.token != 0 && _service.side != 0 {
            let mut st = self.state.lock();
            if st.latest_service_seq == _service.token
                && st.latest_side() == Some(side)
                && side == usize::from(_service.side - 1)
                && matches!((_service.kind, st.latest_turn_phase), (1, 3) | (2, 4))
            {
                let bytes = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
                match _service.kind {
                    1 => {
                        let cap = st
                            .sides
                            .get(side)
                            .and_then(Option::as_ref)
                            .map_or(0, |side| {
                                side.opts
                                    .max_frame_bytes
                                    .saturating_mul(usize::from(MAX_PRIORITY_BURST))
                                    .min(i32::MAX as usize) as i32
                            });
                        st.latest_turn_credit =
                            st.latest_turn_credit.saturating_add(bytes).min(cap);
                    }
                    2 => {
                        st.latest_turn_credit = st
                            .latest_turn_credit
                            .saturating_sub(bytes.saturating_mul(2))
                    }
                    _ => {}
                }
            }
        }
        #[cfg(not(feature = "latest-value-egress"))]
        let _ = side;
        result
    }
}
