//! Side TX handler calls, reliable adjustment and exhausted-reliable tracking.

use super::*;

impl Router {
    pub(super) fn effective_transport_priority(&self, ty: DataType) -> u8 {
        if self.is_managed_variable_type(ty) {
            crate::transport_priority(DataType::ManagedVariableValue)
        } else {
            crate::transport_priority(ty)
        }
    }

    #[cfg(all(test, feature = "std"))]
    pub(super) fn call_side_tx_handler(
        &self,
        side: RouterSideId,
        handler: &RouterTxHandlerFn,
        data: &RouterItem,
        relayed: bool,
    ) -> TelemetryResult<()> {
        self.call_side_tx_handler_with_progress(side, handler, data, relayed, &mut false)
    }

    // This branch streams canonical plaintext parts directly; no payload/header
    // dictionary, encryption origin, or side template is advanced by an offer.
    pub(super) fn canonical_catalog_stream(packet: &Packet, max_frame_bytes: usize) -> bool {
        packet.data_type() == DataType::DiscoverySchema
            && max_frame_bytes != 0
            && packet.data_size() > max_frame_bytes
    }

    #[cfg(all(test, feature = "std"))]
    pub(super) fn call_side_tx_handler_with_progress(
        &self,
        side: RouterSideId,
        handler: &RouterTxHandlerFn,
        data: &RouterItem,
        relayed: bool,
        admitted: &mut bool,
    ) -> TelemetryResult<()> {
        self.call_side_tx_handler_with_service(
            side,
            handler,
            data,
            relayed,
            admitted,
            EgressService::default(),
        )
    }
    #[cfg(all(test, feature = "std"))]
    fn call_side_tx_handler_with_service(
        &self,
        side: RouterSideId,
        handler: &RouterTxHandlerFn,
        data: &RouterItem,
        relayed: bool,
        admitted: &mut bool,
        service: EgressService,
    ) -> TelemetryResult<()> {
        let admission = self.admit_side_tx(side)?;
        self.call_side_tx_handler_admitted_with_service(
            &admission, handler, data, relayed, admitted, service,
        )
    }
    pub(super) fn call_side_tx_handler_admitted_with_service(
        &self,
        admission: &SideTxAdmission<'_>,
        handler: &RouterTxHandlerFn,
        data: &RouterItem,
        relayed: bool,
        admitted: &mut bool,
        service: EgressService,
    ) -> TelemetryResult<()> {
        let side = admission.side;
        let opts = admission.opts.clone();
        let started_ms = self.clock.now_ms();
        // Type and priority share one CRC-validated envelope in this call.
        let (ty, priority) = self.item_service_type_priority(data)?;
        // Only time sync frames are throttled per side; others skip the lock.
        #[cfg(feature = "timesync")]
        if Self::is_timesync_type(ty)
            && !Self::timesync_allowed_for_side_locked(
                &self.state.lock(),
                side,
                ty,
                self.clock.now_ms(),
            )
        {
            return Ok(());
        }
        #[cfg(feature = "timesync")]
        let timesync_frame = matches!(ty, DataType::TimeSyncRequest | DataType::TimeSyncResponse);
        #[cfg(feature = "timesync")]
        if timesync_frame {
            self.timesync_note_handoff(side, data);
        }
        #[cfg(feature = "timesync")]
        struct Disarm<'a>(&'a Router, bool);
        #[cfg(feature = "timesync")]
        impl Drop for Disarm<'_> {
            fn drop(&mut self) {
                if self.1 {
                    self.0.timesync_disarm();
                }
            }
        }
        #[cfg(feature = "timesync")]
        let _disarm = Disarm(self, timesync_frame);
        let result = match (handler, data) {
            (
                packed @ (RouterTxHandlerFn::Packed(_) | RouterTxHandlerFn::PackedWithPriority(_)),
                RouterItem::Packed(bytes),
            ) => {
                let send_bytes = self.prepare_packed_for_remote(bytes.clone(), None)?;
                #[cfg(feature = "batch-delta")]
                if self.batch_wanted(admission, ty, priority, service) {
                    let offer = PackedFrameOffer {
                        ty,
                        priority,
                        service,
                    };
                    let PackedFrameOutcome {
                        result,
                        attempts_total,
                        sent_bytes,
                    } = self.batch_or_offer(admission, packed, send_bytes, offer, admitted);
                    result?;
                    self.note_side_tx_complete(
                        side,
                        ty,
                        sent_bytes,
                        relayed,
                        attempts_total,
                        started_ms,
                    );
                    return Ok(());
                }
                #[cfg(feature = "batch-delta")]
                self.batch_before_direct(admission, packed, ty)?;
                let frames = self.encode_side_transport_frames(side, opts, send_bytes)?;
                let PackedFrameOutcome {
                    result,
                    attempts_total,
                    sent_bytes,
                } = self.offer_packed_side_frames(
                    admission,
                    packed,
                    frames,
                    PackedFrameOffer {
                        ty,
                        priority,
                        service,
                    },
                    admitted,
                );
                result?;
                self.note_side_tx_complete(
                    side,
                    ty,
                    sent_bytes,
                    relayed,
                    attempts_total,
                    started_ms,
                );
                return Ok(());
            }
            (RouterTxHandlerFn::Packet(f), RouterItem::Packet(pkt)) => {
                self.retry_with_attempts(runtime_max_handler_retries(), &|| f(pkt))
            }
            (
                packed @ (RouterTxHandlerFn::Packed(_) | RouterTxHandlerFn::PackedWithPriority(_)),
                RouterItem::Packet(pkt),
            ) => {
                // Internal schemas are plaintext and use self-describing frames.
                // This path is reached after hop-reliable handling; no replay
                // buffer is needed here. Stream fragments from the payload.
                if Self::canonical_catalog_stream(pkt, opts.max_frame_bytes) {
                    let mut attempts_total = 0usize;
                    let mut sent_bytes = 0usize;
                    let key = crate::side_transport::canonical_packet_progress_key(
                        pkt.packet_id(),
                        opts.max_frame_bytes,
                    );
                    #[cfg(feature = "latest-value-egress")]
                    let bounded_turn = {
                        let st = self.state.lock();
                        service.kind == 1
                            && service.side != 0
                            && usize::from(service.side - 1) == side
                            && service.token == st.latest_service_seq
                            && st.latest_side() == Some(side)
                    };
                    #[cfg(not(feature = "latest-value-egress"))]
                    let bounded_turn = false;
                    let mut admitted_chunks = 0usize;
                    let mut yielded = false;
                    let result = self.run_side_chunk_transfer(side, key, false, service, |next| {
                        crate::side_transport::send_packet_chunks(
                            pkt,
                            opts.max_frame_bytes,
                            self.sender_arc().as_bytes(),
                            next,
                            |frame| {
                                #[cfg(feature = "latest-value-egress")]
                                let fresh_waiting = if bounded_turn && admitted_chunks != 0 {
                                    let st = self.state.lock();
                                    st.latest_side() == Some(side) && st.transmit_queue.iter().any(|queued|
                                        queued.disposable & (TX_LATEST_PENDING | TX_LATEST_TURN) != 0
                                            && matches!(&queued.item, RouterTxItem::ToSide { dst, .. } if *dst == side))
                                } else { false };
                                #[cfg(not(feature = "latest-value-egress"))]
                                let fresh_waiting = bounded_turn && admitted_chunks != 0;
                                if fresh_waiting {
                                    yielded = true;
                                    return Err(TelemetryError::Io("side tx busy"));
                                }
                                match self.retry_with_attempts(
                                    runtime_max_handler_retries(),
                                    &|| {
                                        self.packed_handler_call(
                                            side, packed, frame, priority, service,
                                        )
                                    },
                                ) {
                                    Ok((_, attempts)) => {
                                        *admitted = true;
                                        attempts_total += attempts;
                                        sent_bytes += frame.len();
                                        admitted_chunks += 1;
                                        Ok(())
                                    }
                                    Err((err, attempts)) => {
                                        attempts_total += attempts;
                                        Err(err)
                                    }
                                }
                            },
                        )
                    });
                    let (raw_len, wire_len, chunks) = match result {
                        Ok(stats) => stats,
                        Err(err) => {
                            if !yielded {
                                self.note_side_tx_failure(side, ty, attempts_total);
                            }
                            return Err(err);
                        }
                    };
                    {
                        let mut st = self.state.lock();
                        let stats = st.side_runtime_stats.entry(side).or_default();
                        stats.note_side_transport_full(raw_len, wire_len);
                        if chunks > 1 {
                            stats.note_side_transport_chunks(chunks);
                        }
                    }
                    self.note_side_tx_complete(
                        side,
                        ty,
                        sent_bytes,
                        relayed,
                        attempts_total,
                        started_ms,
                    );
                    return Ok(());
                }
                let owned = self.pack_packet_for_router(pkt, None)?;
                #[cfg(feature = "batch-delta")]
                if self.batch_wanted(admission, ty, priority, service) {
                    let offer = PackedFrameOffer {
                        ty,
                        priority,
                        service,
                    };
                    let PackedFrameOutcome {
                        result,
                        attempts_total,
                        sent_bytes,
                    } = self.batch_or_offer(admission, packed, owned, offer, admitted);
                    result?;
                    self.note_side_tx_complete(
                        side,
                        ty,
                        sent_bytes,
                        relayed,
                        attempts_total,
                        started_ms,
                    );
                    return Ok(());
                }
                #[cfg(feature = "batch-delta")]
                self.batch_before_direct(admission, packed, ty)?;
                let frames = self.encode_side_transport_frames(side, opts, owned)?;
                let PackedFrameOutcome {
                    result,
                    attempts_total,
                    sent_bytes,
                } = self.offer_packed_side_frames(
                    admission,
                    packed,
                    frames,
                    PackedFrameOffer {
                        ty,
                        priority,
                        service,
                    },
                    admitted,
                );
                result?;
                self.note_side_tx_complete(
                    side,
                    ty,
                    sent_bytes,
                    relayed,
                    attempts_total,
                    started_ms,
                );
                return Ok(());
            }
            (RouterTxHandlerFn::Packet(f), RouterItem::Packed(bytes)) => {
                let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
                self.retry_with_attempts(runtime_max_handler_retries(), &|| f(&pkt))
            }
        };
        match result {
            Ok((_, attempts)) => {
                *admitted = true;
                if let Ok(bytes) = Self::router_item_wire_len(data) {
                    self.note_side_tx_complete(side, ty, bytes, relayed, attempts, started_ms);
                }
                Ok(())
            }
            Err((err, attempts)) => {
                self.note_side_tx_failure(side, ty, attempts);
                Err(err)
            }
        }
    }

    pub(super) fn adjust_reliable_for_side(
        &self,
        opts: RouterSideOptions,
        data: RouterItem,
        preserve_end_to_end_ack: bool,
    ) -> TelemetryResult<Option<RouterItem>> {
        if opts.reliable_enabled {
            return Ok(Some(data));
        }

        match data {
            RouterItem::Packed(bytes) => {
                let frame = wire_format::peek_routing_frame_info_unchecked(bytes.as_ref())?;
                if is_reliable_type(frame.envelope.ty)
                    && let Some(hdr) = frame.reliable
                {
                    if (hdr.flags & wire_format::RELIABLE_FLAG_ACK_ONLY) != 0 {
                        return Ok(None);
                    }
                    if (hdr.flags & wire_format::RELIABLE_FLAG_UNSEQUENCED) == 0 {
                        let Some(rewritten) = wire_format::rewrite_reliable_header_owned(
                            bytes.as_ref(),
                            wire_format::RELIABLE_FLAG_UNSEQUENCED,
                            hdr.seq,
                            0,
                        )?
                        else {
                            return Ok(Some(RouterItem::Packed(bytes)));
                        };
                        return Ok(Some(RouterItem::Packed(crate::shared_bytes::convert(
                            rewritten,
                        ))));
                    }
                }
                Ok(Some(RouterItem::Packed(bytes)))
            }
            RouterItem::Packet(pkt) => {
                if matches!(
                    pkt.data_type(),
                    DataType::ReliableAck
                        | DataType::ReliablePartialAck
                        | DataType::ReliablePacketRequest
                ) {
                    if preserve_end_to_end_ack && Self::is_end_to_end_ack_packet(&pkt) {
                        return Ok(Some(RouterItem::Packet(pkt)));
                    }
                    return Ok(None);
                }
                Ok(Some(RouterItem::Packet(pkt)))
            }
        }
    }

    /// Count a reliable delivery given up after its last retry; std builds
    /// also keep it (the most recent EXHAUSTED_RECENT) for the application.
    pub(super) fn note_exhausted(
        counts: &mut crate::diagnostics::ReliableExhaustionCounts,
        #[cfg(feature = "std")] recent: &mut VecDeque<crate::diagnostics::ExhaustedReliable>,
        exhausted: crate::diagnostics::ExhaustedReliable,
    ) {
        let counter = match (exhausted.end_to_end, exhausted.ordered) {
            (true, true) => &mut counts.end_to_end_ordered,
            (true, false) => &mut counts.end_to_end_unordered,
            (false, true) => &mut counts.hop_ordered,
            (false, false) => &mut counts.hop_unordered,
        };
        *counter = counter.saturating_add(1);
        #[cfg(feature = "std")]
        {
            if recent.len() >= EXHAUSTED_RECENT {
                recent.pop_front();
            }
            recent.push_back(exhausted);
        }
    }

    /// The reliable deliveries given up after their last retry since the
    /// last call, oldest first (at most the most recent EXHAUSTED_RECENT;
    /// the counters in `export_runtime_stats` count them all). An Unordered
    /// delivery is dropped without any other notice.
    #[cfg(feature = "std")]
    pub fn take_exhausted_reliable(&self) -> Vec<crate::diagnostics::ExhaustedReliable> {
        self.state.lock().exhausted_recent.drain(..).collect()
    }

    /// Store the resync probe for an Ordered hop that just gave up: `first`
    /// (its first given-up frame) renumbered to `probe`. A frame that cannot
    /// be renumbered here (an end-to-end sealed payload) leaves the stream
    /// failed, as before.
    pub(super) fn install_hop_probe(
        &self,
        side: RouterSideId,
        ty: DataType,
        probe: u32,
        first: &crate::SharedBytes,
        now: u64,
    ) {
        // Only the frame itself says whether it is sealed: a relay forwards
        // another origin's plaintext of a sealed type as it came.
        let sealed = self.e2e_seal_config_for_type(ty).is_some()
            && crate::shared_bytes::with_slice(first, wire_format::frame_is_sealed).unwrap_or(true);
        let renumbered = if sealed {
            None
        } else {
            crate::shared_bytes::with_slice(first, |wire| {
                wire_format::rewrite_reliable_header_owned(wire, 0, probe, 0)
            })
            .ok()
            .and_then(Result::ok)
            .flatten()
            .map(crate::shared_bytes::convert::<_, crate::SharedBytes>)
        };
        #[cfg(feature = "compact-packet-store")]
        let renumbered = renumbered.map(|mut bytes| {
            let _ = bytes.park_for_queue();
            bytes
        });
        let mut state = self.state.lock();
        let Some(stream) = state.reliable_tx.get_mut(&Self::reliable_key(side, ty)) else {
            return;
        };
        if stream.resync.is_none_or(|resync| resync.probe != probe) || !stream.sent.is_empty() {
            return;
        }
        match renumbered {
            Some(bytes) => {
                // Sent at the next retransmit interval.
                stream.sent.insert(
                    probe,
                    ReliableSent {
                        bytes,
                        offer_stamp: now,
                        first_offer: FirstHopOffer::Complete,
                        retries: 0,
                        queued: false,
                        partial_acked: false,
                    },
                );
                stream.sent_order.push_back(probe);
            }
            None => {
                stream.resync = None;
                stream.next_seq = 0;
            }
        }
    }
}
