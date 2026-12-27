//! Plain and general side transmission.

use super::*;

impl Router {
    /// Internal TX implementation used by `tx*()`, `tx_queue*()`, and relay-mode rebroadcast.
    ///
    /// - Broadcast items are sent to all sides when remote forwarding is required.
    /// - ToSide items are sent only to the specified side.
    /// - If `ignore_local` is false, local handlers are invoked once.
    pub(super) fn tx_item_impl(
        &self,
        item: RouterTxItem,
        ignore_local: bool,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        self.tx_item_impl_with_retry(
            item,
            ignore_local,
            called_from_queue,
            &mut DispatchContext::default(),
        )
    }

    /// The routing facts of a queued frame that can take the plain transit
    /// send (`send_plain_to_side`): a best-effort application frame with no
    /// receipt contract and no payload-codec preparation pending.
    pub(super) fn plain_side_frame<'a>(
        &self,
        bytes: &'a crate::SharedBytes,
    ) -> Option<wire_format::RoutingFrameInfo<'a>> {
        #[cfg(all(test, feature = "std"))]
        if plain_transit_test_switch::disabled() {
            return None;
        }
        // A pending codec preparation (0x01 without 0x10) or a reliable header
        // (0x02) rules plain transit out without parsing.
        if bytes
            .first()
            .is_some_and(|flags| flags & 0x11 == 1 || flags & 0x02 != 0)
        {
            return None;
        }
        let frame = wire_format::peek_routing_frame_info_unchecked(bytes.as_ref()).ok()?;
        let env = &frame.envelope;
        let plain = !is_internal_control_type(env.ty)
            && !is_reliable_type(env.ty)
            && frame.reliable.is_none()
            && env.target_senders().len() == 0;
        #[cfg(all(test, feature = "std"))]
        if plain {
            plain_transit_test_switch::note_taken(1);
        }
        plain.then_some(frame)
    }

    /// The queued send of plain transit (see `plain_side_frame`) toward one
    /// side, equivalent to the general path for such a frame: the e2e policy
    /// check, the route and time sync check, side admission, then the side
    /// handler. Hop reliability, receipt contracts, schema responses and
    /// codec reservations cannot apply, so their bookkeeping is skipped and
    /// the frame is parsed once. `None`: the side is not allowed.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_plain_to_side(
        &self,
        src: Option<RouterSideId>,
        dst: RouterSideId,
        data: &RouterItem,
        bytes: &crate::SharedBytes,
        frame: &wire_format::RoutingFrameInfo<'_>,
        admitted: &mut bool,
        service: EgressService,
    ) -> TelemetryResult<Option<TelemetryResult<()>>> {
        let ty = frame.envelope.ty;
        // `ensure_e2e_policy_supported_for_type`, keeping the sealing decision.
        let require_e2e = self.should_require_e2e_for_type(ty);
        let crypto_supported = require_e2e && self.e2e_crypto_supported();
        if require_e2e && !crypto_supported && !wire_format::frame_is_sealed(bytes) {
            return Err(TelemetryError::BadArg);
        }
        // Route permission and the side snapshot share one lock.
        #[cfg(feature = "std")]
        let (opts, handler, gate) = {
            let st = self.state.lock();
            if !self.route_allowed_locked(&st, src, Some(ty), dst) {
                return Ok(None);
            }
            let side_ref = Self::side_ref(&st, dst)?;
            let gate = st
                .side_transport
                .get(&dst)
                .map(|t| t.tx_callback_gate.clone());
            (side_ref.opts.clone(), side_ref.tx_handler.clone(), gate)
        };
        #[cfg(not(feature = "std"))]
        let (opts, handler) = {
            let st = self.state.lock();
            if !self.route_allowed_locked(&st, src, Some(ty), dst) {
                return Ok(None);
            }
            let side_ref = Self::side_ref(&st, dst)?;
            (side_ref.opts.clone(), side_ref.tx_handler.clone())
        };
        #[cfg(feature = "std")]
        let guard = gate.and_then(|gate| self.try_enter_side_tx_gate(dst, gate));
        #[cfg(not(feature = "std"))]
        let guard = self.try_enter_side_tx(dst);
        let Some(guard) = guard else {
            return Ok(Some(Err(TelemetryError::Io("side tx busy"))));
        };
        let admission = SideTxAdmission {
            side: dst,
            opts,
            handler,
            _guard: guard,
        };
        let relayed = src.is_some();
        let packed = matches!(
            admission.handler,
            RouterTxHandlerFn::Packed(_) | RouterTxHandlerFn::PackedWithPriority(_)
        );
        if !packed {
            let handler = admission.handler.clone();
            return Ok(Some(self.call_side_tx_handler_admitted_with_service(
                &admission, &handler, data, relayed, admitted, service,
            )));
        }
        Ok(Some(self.call_plain_side_handler(
            &admission,
            bytes,
            frame,
            crypto_supported,
            relayed,
            admitted,
            service,
        )))
    }

    /// `call_side_tx_handler_admitted_with_service` for plain transit to a
    /// packed side handler.
    #[allow(clippy::too_many_arguments)]
    fn call_plain_side_handler(
        &self,
        admission: &SideTxAdmission<'_>,
        bytes: &crate::SharedBytes,
        frame: &wire_format::RoutingFrameInfo<'_>,
        seal: bool,
        relayed: bool,
        admitted: &mut bool,
        service: EgressService,
    ) -> TelemetryResult<()> {
        let side = admission.side;
        let started_ms = self.clock.now_ms();
        let (ty, priority) = Self::packed_type_priority(bytes.as_ref(), frame);
        let priority = if self.is_managed_variable_type(ty) {
            crate::transport_priority(DataType::ManagedVariableValue)
        } else {
            priority
        };
        // `prepare_packed_for_remote`: plain frames are sealed only when the
        // type requires it and cryptography is available.
        let send_bytes = if seal {
            self.prepare_packed_for_remote(bytes.clone(), None)?
        } else {
            bytes.clone()
        };
        // A relay batches transit frames per egress side too.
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
            } = self.batch_or_offer(admission, &admission.handler, send_bytes, offer, admitted);
            result?;
            self.note_side_tx_complete(side, ty, sent_bytes, relayed, attempts_total, started_ms);
            return Ok(());
        }
        #[cfg(feature = "batch-delta")]
        self.batch_before_direct(admission, &admission.handler, ty)?;
        let frames = self.encode_side_transport_frames_known(
            side,
            admission.opts.clone(),
            send_bytes,
            Some(false),
        )?;
        let PackedFrameOutcome {
            result,
            attempts_total,
            sent_bytes,
        } = self.offer_packed_side_frames(
            admission,
            &admission.handler,
            frames,
            PackedFrameOffer {
                ty,
                priority,
                service,
            },
            admitted,
        );
        result?;
        self.note_side_tx_complete(side, ty, sent_bytes, relayed, attempts_total, started_ms);
        Ok(())
    }

    /// The general queued send toward one side. `None`: nothing to send
    /// (the route or time sync policy refuses this side).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_general_to_side(
        &self,
        src: Option<RouterSideId>,
        dst: RouterSideId,
        data: &mut RouterItem,
        ignore_local: bool,
        called_from_queue: bool,
        context: &mut DispatchContext,
        egress_service: EgressService,
    ) -> TelemetryResult<Option<(TelemetryResult<()>, SideReservation<'_>)>> {
        let ty = Self::item_data_type(data)?;
        self.ensure_e2e_egress_supported(ty, data)?;
        if let RouterItem::Packet(pkt) = &*data
            && !is_internal_control_type(pkt.data_type())
        {
            self.remember_managed_variable_packet(pkt, src.is_none())?;
        }
        if !ignore_local {
            let duplicate = if src.is_none() {
                self.is_duplicate_local_pkt(data)?
            } else {
                self.is_duplicate_pkt(data)?
            };
            if duplicate {
                return Ok(None);
            }
            let suppress_local = is_internal_control_type(ty);
            if !suppress_local {
                self.dispatch_local_for_item(data, called_from_queue)?;
            }
        }
        let allowed = {
            let st = self.state.lock();
            let ty = Some(ty);
            let route_allowed = self.route_allowed_locked(&st, src, ty, dst);
            #[cfg(feature = "timesync")]
            let timesync_allowed = ty
                .map(|ty| {
                    !Self::is_timesync_type(ty)
                        || Self::timesync_allowed_for_side_locked(&st, dst, ty, self.clock.now_ms())
                })
                .unwrap_or(true);
            #[cfg(not(feature = "timesync"))]
            let timesync_allowed = true;
            route_allowed && timesync_allowed
        };
        if !allowed {
            if ty == DataType::DiscoverySchema {
                RouterInner::schema_response_owner_lost(
                    &mut self.state.lock().discovery_side_throttle,
                    Some((dst, Self::get_hash(data))),
                );
            }
            return Ok(None);
        }
        let (send_result, reservation) =
            if let Some(claim) = context.claim.filter(|claim| claim.side_retry) {
                let send_result = self.admit_side_tx(dst).and_then(|admission| {
                    self.prepare_e2e_child_for_send(claim, dst, data)?;
                    self.send_reliable_to_admitted_side_with_service(
                        &admission,
                        data.clone(),
                        src.is_some(),
                        &mut context.admitted,
                        egress_service,
                    )
                });
                (send_result, None)
            } else {
                self.send_queued_to_side_with_service(
                    dst,
                    data,
                    src.is_some(),
                    &mut context.admitted,
                    egress_service,
                )
            };
        Ok(Some((send_result, reservation)))
    }
}
