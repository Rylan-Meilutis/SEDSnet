//! Hop-by-hop reliable ACK/retransmit and reliable sends to sides.

use super::*;

impl Router {
    #[inline]
    pub(super) fn reliable_key(side: RouterSideId, ty: DataType) -> (RouterSideId, u32) {
        (side, ty.as_u32())
    }

    pub(super) fn reliable_tx_state_mut<'a>(
        &'a self,
        st: &'a mut RouterInner,
        side: RouterSideId,
        ty: DataType,
    ) -> &'a mut ReliableTxState {
        let key = Self::reliable_key(side, ty);
        st.reliable_tx
            .entry(key)
            .or_insert_with(|| ReliableTxState {
                next_seq: 1,
                sent_order: VecDeque::new(),
                sent: Default::default(),
                resync: None,
            })
    }

    pub(super) fn reliable_rx_state_mut<'a>(
        &'a self,
        st: &'a mut RouterInner,
        side: RouterSideId,
        ty: DataType,
    ) -> &'a mut ReliableRxState {
        let key = Self::reliable_key(side, ty);
        st.reliable_rx
            .entry(key)
            .or_insert_with(|| ReliableRxState {
                expected_seq: 1,
                buffered: Default::default(),
                control_mode: ControlRxMode::HopWindow,
                control_token: 0,
            })
    }

    pub(super) fn reliable_control_packet(
        &self,
        control_ty: DataType,
        ty: DataType,
        seq: u32,
    ) -> TelemetryResult<Packet> {
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&ty.as_u32().to_le_bytes());
        bytes[4..].copy_from_slice(&seq.to_le_bytes());
        Packet::new_local(
            control_ty,
            message_meta(control_ty).endpoints_owned(),
            self.sender_arc(),
            self.packet_timestamp_ms(),
            crate::config::StandardSmallPayload::new(&bytes),
        )
    }

    pub(super) fn queue_reliable_ack(
        &self,
        side: RouterSideId,
        ty: DataType,
        seq: u32,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        let pkt = self.reliable_control_packet(DataType::ReliableAck, ty, seq)?;
        self.emit_internal_tx_with_priority(
            RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: RouterItem::Packet(pkt),
            },
            true,
            message_priority(DataType::ReliableAck),
            called_from_queue,
        )
    }

    pub(super) fn queue_reliable_packet_request(
        &self,
        side: RouterSideId,
        ty: DataType,
        seq: u32,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        let pkt = self.reliable_control_packet(DataType::ReliablePacketRequest, ty, seq)?;
        self.emit_internal_tx_with_priority(
            RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: RouterItem::Packet(pkt),
            },
            true,
            message_priority(DataType::ReliablePacketRequest),
            called_from_queue,
        )
    }

    pub(super) fn queue_reliable_partial_ack(
        &self,
        side: RouterSideId,
        ty: DataType,
        seq: u32,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        let pkt = self.reliable_control_packet(DataType::ReliablePartialAck, ty, seq)?;
        self.emit_internal_tx_with_priority(
            RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: RouterItem::Packet(pkt),
            },
            true,
            message_priority(DataType::ReliablePartialAck),
            called_from_queue,
        )
    }

    pub(super) fn handle_reliable_ack(&self, side: RouterSideId, ty: DataType, ack: u32) {
        let unordered = matches!(reliable_mode(ty), crate::ReliableMode::Unordered);
        #[cfg(feature = "path-estimation")]
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        let Some(stream) = st.reliable_tx.get_mut(&Self::reliable_key(side, ty)) else {
            return;
        };
        // Round trip of a frame acknowledged on its first complete offer
        // (Karn: a retransmitted frame's ACK is ambiguous).
        let mut sent_at: Option<u64> = None;
        if unordered {
            let Some(sent) = stream.sent.get_mut(&ack) else {
                return;
            };
            if sent.first_offer.pending() {
                if sent.first_offer.active() {
                    sent.first_offer = FirstHopOffer::AckedActive;
                }
            } else {
                if sent.retries == 0 {
                    sent_at = Some(sent.offer_stamp);
                }
                stream.sent.remove(&ack);
                stream.sent_order.retain(|seq| *seq != ack);
            }
        } else {
            if let Some(resync) = stream.resync.as_mut() {
                // The receiver's cumulative ACK: where the stream resumes once
                // late ACKs from before the outage have drained.
                if ack >= resync.probe {
                    resync.ack = Some(resync.ack.map_or(ack, |seen| seen.max(ack)));
                    resync.ack_at_ms = self.clock.now_ms();
                }
                return;
            }
            while let Some(seq) = stream.sent_order.front().copied() {
                if seq > ack {
                    break;
                }
                if let Some(sent) = stream.sent.get_mut(&seq) {
                    if sent.first_offer.pending() {
                        if sent.first_offer.active() {
                            sent.first_offer = FirstHopOffer::AckedActive;
                        }
                        break;
                    }
                    if seq == ack && sent.retries == 0 {
                        sent_at = Some(sent.offer_stamp);
                    }
                }
                stream.sent_order.pop_front();
                stream.sent.remove(&seq);
            }
        }
        #[cfg(not(feature = "path-estimation"))]
        let _ = sent_at;
        #[cfg(feature = "path-estimation")]
        if let Some(sent_at) = sent_at
            && let Some(stats) = st.adaptive_route_stats.get_mut(&side)
        {
            stats.note_round_trip(now_ms.saturating_sub(sent_at).saturating_mul(1_000), now_ms);
        }
    }

    pub(super) fn handle_reliable_partial_ack(&self, side: RouterSideId, ty: DataType, seq: u32) {
        let mut st = self.state.lock();
        if let Some(sent) = st
            .reliable_tx
            .get_mut(&Self::reliable_key(side, ty))
            .and_then(|stream| stream.sent.get_mut(&seq))
            && !sent.first_offer.pending()
        {
            sent.partial_acked = true;
        }
    }

    pub(super) fn queue_reliable_retransmit(
        &self,
        side: RouterSideId,
        ty: DataType,
        seq: u32,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        let mut queued = None;
        {
            let mut st = self.state.lock();
            let tx_state = self.reliable_tx_state_mut(&mut st, side, ty);
            if tx_state.next_seq == 0 {
                return Err(TelemetryError::HandlerError("ordered hop stream failed"));
            }
            if let Some(sent) = tx_state.sent.get_mut(&seq)
                && !sent.queued
            {
                sent.partial_acked = false;
                queued = Some(sent.bytes.clone());
            }
        }

        if let Some(bytes) = queued {
            if called_from_queue {
                self.tx_queue_item_with_priority(
                    RouterTxItem::ReliableReplay {
                        dst: side,
                        ty,
                        seq,
                        bytes,
                    },
                    true,
                    Self::router_item_priority_bumped(ty),
                )?;
            } else {
                self.tx_item_impl(
                    RouterTxItem::ReliableReplay {
                        dst: side,
                        ty,
                        seq,
                        bytes,
                    },
                    true,
                    false,
                )?;
            }
        }

        Ok(())
    }

    pub(super) fn send_reliable_raw_to_admitted_side(
        &self,
        admission: &SideTxAdmission<'_>,
        bytes: crate::SharedBytes,
        relayed: bool,
        admitted: &mut bool,
    ) -> TelemetryResult<()> {
        let side = admission.side;
        // Hop-reliable replays are not FEC-protected (see fec_side.rs).
        let _fec_replay = self.fec_replay_guard(side);
        let handler = {
            let st = self.state.lock();
            let side_ref = Self::side_ref(&st, side)?;
            if !side_ref.opts.egress_enabled {
                return Ok(());
            }
            (side_ref.tx_handler.clone(), side_ref.opts.clone())
        };

        let (handler, opts) = handler;
        let started_ms = self.clock.now_ms();
        let (ty, priority) = Self::item_type_priority(&RouterItem::Packed(bytes.clone()))?;
        let priority = priority.max(self.effective_transport_priority(ty));
        let result = match handler {
            packed @ (RouterTxHandlerFn::Packed(_) | RouterTxHandlerFn::PackedWithPriority(_)) => {
                let frames = self.encode_side_transport_frames(side, opts, bytes.clone())?;
                let PackedFrameOutcome {
                    result,
                    attempts_total,
                    sent_bytes,
                } = self.offer_packed_side_frames(
                    admission,
                    &packed,
                    frames,
                    PackedFrameOffer {
                        ty,
                        priority,
                        service: EgressService::default(),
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
            RouterTxHandlerFn::Packet(f) => {
                let pkt = self.unpack_packet_for_role(bytes.as_ref())?;
                self.retry_with_attempts(runtime_max_handler_retries(), &|| f(&pkt))
            }
        };
        match result {
            Ok((_, attempts)) => {
                *admitted = true;
                self.note_side_tx_complete(side, ty, bytes.len(), relayed, attempts, started_ms);
                Ok(())
            }
            Err((err, attempts)) => {
                self.note_side_tx_failure(side, ty, attempts);
                Err(err)
            }
        }
    }

    #[cfg(test)]
    pub(super) fn send_queued_to_side(
        &self,
        side: RouterSideId,
        data: &mut RouterItem,
        relayed: bool,
    ) -> (
        TelemetryResult<()>,
        Option<crate::payload_codec::QueueReservation<'_, RouterInner>>,
    ) {
        self.send_queued_to_side_with_progress(side, data, relayed, &mut false)
    }

    pub(super) fn send_queued_to_side_with_progress(
        &self,
        side: RouterSideId,
        data: &mut RouterItem,
        relayed: bool,
        admitted: &mut bool,
    ) -> (
        TelemetryResult<()>,
        Option<crate::payload_codec::QueueReservation<'_, RouterInner>>,
    ) {
        self.send_queued_to_side_with_service(
            side,
            data,
            relayed,
            admitted,
            EgressService::default(),
        )
    }
    pub(super) fn send_queued_to_side_with_service(
        &self,
        side: RouterSideId,
        data: &mut RouterItem,
        relayed: bool,
        admitted: &mut bool,
        service: EgressService,
    ) -> (
        TelemetryResult<()>,
        Option<crate::payload_codec::QueueReservation<'_, RouterInner>>,
    ) {
        let admission = match self.admit_side_tx(side) {
            Ok(admission) => admission,
            Err(error) => return (Err(error), None),
        };
        let reservation = match self.prepare_queued_payload(side, data) {
            Ok(reservation) => reservation,
            Err(error) => return (Err(error), None),
        };
        (
            self.send_reliable_to_admitted_side_with_service(
                &admission,
                data.clone(),
                relayed,
                admitted,
                service,
            ),
            reservation,
        )
    }

    /// Fixture-only: real valid schema packet and real transport retention.
    #[cfg(test)]
    pub(crate) fn test_hold_schema_owner(
        &self,
        side: RouterSideId,
        at: u64,
    ) -> TelemetryResult<(u32, crate::SharedBytes)> {
        let packet = discovery::build_discovery_schema(self.sender_arc().as_ref(), at)?;
        self.send_reliable_to_side(side, RouterItem::Packet(packet), false)?;
        let retained = {
            let state = self.state.lock();
            let stream = state
                .reliable_tx
                .get(&(side, DataType::DiscoverySchema.as_u32()))
                .ok_or(TelemetryError::HandlerError("fixture schema stream absent"))?;
            let seq = *stream
                .sent_order
                .back()
                .ok_or(TelemetryError::HandlerError("fixture schema owner absent"))?;
            let bytes = stream
                .sent
                .get(&seq)
                .ok_or(TelemetryError::HandlerError(
                    "fixture schema history absent",
                ))?
                .bytes
                .clone();
            (seq, bytes)
        };
        let frame = wire_format::peek_frame_info_unchecked(retained.1.as_ref())?;
        if frame.envelope.ty != DataType::DiscoverySchema
            || frame.envelope.timestamp_ms != at
            || !frame
                .reliable
                .is_some_and(|h| h.seq == retained.0 && h.seq > 0 && h.flags == 0)
        {
            return Err(TelemetryError::HandlerError(
                "fixture schema is not sequenced original",
            ));
        }
        Ok(retained)
    }

    #[cfg(test)]
    pub(crate) fn test_schema_owner_current(
        &self,
        side: RouterSideId,
        original: &(u32, crate::SharedBytes),
    ) -> bool {
        self.state
            .lock()
            .reliable_tx
            .get(&(side, DataType::DiscoverySchema.as_u32()))
            .and_then(|stream| stream.sent.get(&original.0))
            .is_some_and(|sent| sent.bytes.as_ref() == original.1.as_ref())
    }

    #[cfg(test)]
    pub(super) fn send_reliable_to_side(
        &self,
        side: RouterSideId,
        data: RouterItem,
        relayed: bool,
    ) -> TelemetryResult<()> {
        self.send_reliable_to_side_with_progress(side, data, relayed, &mut false)
    }

    #[cfg(test)]
    pub(super) fn send_reliable_to_side_with_progress(
        &self,
        side: RouterSideId,
        data: RouterItem,
        relayed: bool,
        admitted: &mut bool,
    ) -> TelemetryResult<()> {
        self.send_reliable_to_side_with_service(
            side,
            data,
            relayed,
            admitted,
            EgressService::default(),
        )
    }
    #[cfg(test)]
    fn send_reliable_to_side_with_service(
        &self,
        side: RouterSideId,
        data: RouterItem,
        relayed: bool,
        admitted: &mut bool,
        service: EgressService,
    ) -> TelemetryResult<()> {
        let admission = self.admit_side_tx(side)?;
        self.send_reliable_to_admitted_side_with_service(
            &admission, data, relayed, admitted, service,
        )
    }
    pub(super) fn send_reliable_to_admitted_side_with_service(
        &self,
        admission: &SideTxAdmission<'_>,
        data: RouterItem,
        relayed: bool,
        admitted: &mut bool,
        service: EgressService,
    ) -> TelemetryResult<()> {
        let side = admission.side;
        let schema_id = (Self::item_data_type(&data).ok() == Some(DataType::DiscoverySchema))
            .then(|| Self::get_hash(&data));
        if let Some(id) = schema_id {
            let mut st = self.state.lock();
            if let Some(throttle) = st.discovery_side_throttle.get_mut(&side)
                && throttle.schema_response_active()
                && throttle.schema_response_phase == SchemaResponsePhase::Owned
                && throttle.schema_response_packet_id == id
                && !throttle.schema_response_started()
            {
                throttle.set_schema_response_started(true);
                throttle.next_schema_response_ms = self
                    .clock
                    .now_ms()
                    .saturating_add(discovery::DISCOVERY_FAST_INTERVAL_MS);
                // Another peer can restart after this generation was queued
                // and after an application packet consumed its initial full
                // header. Cover those coalesced requests at actual dispatch,
                // once only; partial retries retain their existing templates.
                if let Some(transport) = st.side_transport.get_mut(&side) {
                    transport.refresh_transmit_header_templates();
                }
            }
        }
        let result =
            self.send_reliable_to_admitted_side_impl(admission, data, relayed, admitted, service);
        if let Some(id) = schema_id {
            let mut st = self.state.lock();
            if let Some(throttle) = st.discovery_side_throttle.get_mut(&side)
                && throttle.schema_response_active()
                && throttle.schema_response_phase == SchemaResponsePhase::Owned
                && throttle.schema_response_packet_id == id
            {
                // Transient partial IO retains this exact owner in the outer
                // queue path. It is not a new request for another catalog.
                if !result.as_ref().is_err_and(Self::is_transient_tx_error) {
                    throttle.set_schema_response_active(false);
                    throttle.schema_response_phase = SchemaResponsePhase::Idle;
                    throttle.set_schema_response_pending(
                        throttle.schema_response_pending() || result.is_err(),
                    );
                }
            }
        }
        result
    }
}
