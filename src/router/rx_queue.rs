//! Side TX gate, RX queue ingress (incl. ISR variants) and local handler checks.

use super::*;

impl Router {
    #[cfg(feature = "std")]
    #[inline]
    pub(super) fn try_enter_side_tx_gate(
        &self,
        side: usize,
        gate: Arc<crate::lock::ReentryGate>,
    ) -> Option<crate::lock::ActiveSideTxGuard<'_>> {
        let _ = side;
        let result = self.side_tx_activity.try_enter(gate);
        #[cfg(all(test, feature = "std"))]
        managed_order_side_gate_causal::observe(
            self,
            "side_gate",
            || serde_json::json!({"side":side,"entered":result.is_some()}),
        );
        result
    }
    #[cfg(not(feature = "std"))]
    #[inline]
    pub(super) fn try_enter_side_tx(&self, _side: usize) -> Option<crate::lock::ReentryGuard<'_>> {
        self.side_tx_gate.try_enter()
    }
    #[inline]
    pub(super) fn side_tx_active(&self) -> bool {
        #[cfg(feature = "std")]
        {
            self.side_tx_activity.is_active()
        }
        #[cfg(not(feature = "std"))]
        {
            self.side_tx_gate.is_active()
        }
    }

    // ---------- PUBLIC API: RX queue ----------

    /// Drain the receive queue fully.
    #[inline]
    pub fn process_rx_queue(&self) -> TelemetryResult<()> {
        self.process_rx_queue_with_timeout(0)
    }

    /// Enqueue packed bytes for RX processing as locally-originated input.
    #[inline]
    pub fn rx_packed_queue(&self, bytes: &[u8]) -> TelemetryResult<()> {
        wire_format::verify_frame_crc(bytes)?;
        crate::memory_admission::check_receive(bytes)?;
        let data = RouterItem::Packed(crate::shared_bytes::convert(Arc::<[u8]>::from(bytes)));
        let priority = self.item_service_priority(&data)?;
        let mut st = self.state.lock();
        st.push_received(RouterRxItem {
            src: None,
            data,
            priority,
        })?;
        Ok(())
    }

    /// ISR-safe, non-blocking enqueue of packed bytes for RX processing.
    ///
    /// Returns `TelemetryError::Io("rx queue busy")` if another context is
    /// currently mutating the ISR RX queue.
    #[inline]
    pub fn rx_packed_queue_isr(&self, bytes: &[u8]) -> TelemetryResult<()> {
        wire_format::verify_frame_crc(bytes)?;
        crate::memory_admission::check_receive(bytes)?;
        let data = RouterItem::Packed(crate::shared_bytes::convert(Arc::<[u8]>::from(bytes)));
        let priority = Self::router_item_priority(&data)?;
        self.isr_rx_queue
            .as_ref()
            .ok_or(TelemetryError::PermissionDenied)?
            .push_back_prioritized(RouterRxItem {
                src: None,
                data,
                priority,
            })
    }

    /// Enqueue a decoded packet for RX processing as locally-originated input.
    #[inline]
    pub fn rx_queue(&self, pkt: Packet) -> TelemetryResult<()> {
        pkt.validate()?;
        let data = RouterItem::Packet(pkt);
        let priority = self.item_service_priority(&data)?;
        let mut st = self.state.lock();
        st.push_received(RouterRxItem {
            src: None,
            data,
            priority,
        })?;
        Ok(())
    }

    /// ISR-safe, non-blocking enqueue of a packet for RX processing.
    ///
    /// Returns `TelemetryError::Io("rx queue busy")` if another context is
    /// currently mutating the ISR RX queue.
    #[inline]
    pub fn rx_queue_isr(&self, pkt: Packet) -> TelemetryResult<()> {
        pkt.validate()?;
        let data = RouterItem::Packet(pkt);
        let priority = Self::router_item_priority(&data)?;
        self.isr_rx_queue
            .as_ref()
            .ok_or(TelemetryError::PermissionDenied)?
            .push_back_prioritized(RouterRxItem {
                src: None,
                data,
                priority,
            })
    }

    /// Enqueue a decoded packet for RX processing with an explicit ingress side.
    #[inline]
    pub fn rx_queue_from_side(&self, pkt: Packet, side: RouterSideId) -> TelemetryResult<()> {
        self.ensure_side_ingress_enabled(side)?;
        pkt.validate()?;
        let data = RouterItem::Packet(pkt);
        let priority = self.item_service_priority(&data)?;
        let mut st = self.state.lock();
        st.push_received(RouterRxItem {
            src: Some(side),
            data,
            priority,
        })?;
        Ok(())
    }

    /// ISR-safe, non-blocking enqueue of a packet with explicit source side.
    ///
    /// Returns `TelemetryError::Io("rx queue busy")` if another context is
    /// currently mutating the ISR RX queue.
    #[inline]
    pub fn rx_queue_from_side_isr(&self, pkt: Packet, side: RouterSideId) -> TelemetryResult<()> {
        self.ensure_side_ingress_enabled(side)?;
        pkt.validate()?;
        let data = RouterItem::Packet(pkt);
        let priority = Self::router_item_priority(&data)?;
        self.isr_rx_queue
            .as_ref()
            .ok_or(TelemetryError::PermissionDenied)?
            .push_back_prioritized(RouterRxItem {
                src: Some(side),
                data,
                priority,
            })
    }

    /// Receive each canonical frame of a compact bundle. The whole bundle is
    /// verified first; one record's routing refusal does not drop the rest.
    #[cfg(feature = "compact-bundle")]
    #[inline(never)]
    pub(super) fn rx_compact_bundle(
        &self,
        bytes: &[u8],
        side: RouterSideId,
        queued: bool,
    ) -> TelemetryResult<()> {
        // Each canonical frame is rebuilt, with a fresh CRC, from the verified
        // bundle; it needs no second check.
        crate::wire_bundle::unpack_bundle(bytes, &mut |frame| {
            let _ = if queued {
                self.rx_packed_queue_from_side_frame(frame, side, true)
            } else {
                self.rx_packed_from_side_frame(frame, side, true)
            };
            Ok(())
        })?;
        Ok(())
    }

    /// Receive each canonical frame of a delta batch (feature `batch-delta`),
    /// like [`Self::rx_compact_bundle`].
    #[cfg(feature = "batch-delta")]
    #[inline(never)]
    pub(super) fn rx_delta_batch(
        &self,
        bytes: &[u8],
        side: RouterSideId,
        queued: bool,
    ) -> TelemetryResult<()> {
        // No router writes group-check batches, and delivering the intact
        // groups of a damaged one would buffer rebuilt frames: refuse them.
        if bytes
            .get(1)
            .is_some_and(|f| f & crate::wire_bundle::batch::BATCH_GROUP_CRC != 0)
        {
            return Err(TelemetryError::Unpack("group-check batch"));
        }
        crate::wire_bundle::batch::unpack_batch(bytes, &mut |frame| {
            let _ = if queued {
                self.rx_packed_queue_from_side_frame(frame, side, true)
            } else {
                self.rx_packed_from_side_frame(frame, side, true)
            };
            Ok(())
        })?;
        Ok(())
    }

    /// Enqueue packed bytes for RX processing with an explicit ingress side.
    #[inline]
    pub fn rx_packed_queue_from_side(
        &self,
        bytes: &[u8],
        side: RouterSideId,
    ) -> TelemetryResult<()> {
        self.rx_packed_queue_from_side_frame(bytes, side, false)
    }

    pub(super) fn rx_packed_queue_from_side_frame(
        &self,
        bytes: &[u8],
        side: RouterSideId,
        crc_verified: bool,
    ) -> TelemetryResult<()> {
        #[cfg(sedsnet_fec_rx)]
        if !crc_verified && self.fec_rx(side, bytes, true) {
            return Ok(());
        }
        #[cfg(feature = "compact-bundle")]
        if !crc_verified && crate::wire_bundle::is_bundle(bytes) {
            self.ensure_side_ingress_enabled(side)?;
            return self.rx_compact_bundle(bytes, side, true);
        }
        #[cfg(feature = "batch-delta")]
        if !crc_verified && crate::wire_bundle::batch::is_batch(bytes) {
            self.ensure_side_ingress_enabled(side)?;
            return self.rx_delta_batch(bytes, side, true);
        }
        // The ingress check rides on the decoder's first lock.
        let decoded = self.decode_side_transport_frame_with(side, bytes, crc_verified, true);
        let data = match decoded {
            Ok(Some(decoded)) => RouterItem::Packed(decoded),
            other => return other.map(|_| ()),
        };
        let priority = self.item_service_priority(&data)?;
        #[cfg(feature = "timesync")]
        self.timesync_note_rx(&data, self.monotonic_now_ns());
        let mut st = self.state.lock();
        st.push_received(RouterRxItem {
            src: Some(side),
            data,
            priority,
        })?;
        Ok(())
    }

    /// ISR-safe, non-blocking enqueue of packed bytes with source side.
    ///
    /// Returns `TelemetryError::Io("rx queue busy")` if another context is
    /// currently mutating the ISR RX queue.
    #[inline]
    pub fn rx_packed_queue_from_side_isr(
        &self,
        bytes: &[u8],
        side: RouterSideId,
    ) -> TelemetryResult<()> {
        self.ensure_side_ingress_enabled(side)?;
        wire_format::verify_frame_crc(bytes)?;
        crate::memory_admission::check_receive(bytes)?;
        let data = RouterItem::Packed(crate::shared_bytes::convert(Arc::<[u8]>::from(bytes)));
        #[cfg(not(sedsnet_fec_rx))]
        let priority = Self::router_item_priority(&data)?;
        // FEC repairs are not canonical frames: queue them last (after the
        // block's frames) and leave all FEC work to the task-context drain.
        #[cfg(sedsnet_fec_rx)]
        let priority = match Self::router_item_priority(&data) {
            Ok(priority) => priority,
            Err(_) if crate::fec::is_repair(bytes) => 0,
            Err(error) => return Err(error),
        };
        self.isr_rx_queue
            .as_ref()
            .ok_or(TelemetryError::PermissionDenied)?
            .push_back_prioritized(RouterRxItem {
                src: Some(side),
                data,
                priority,
            })
    }

    #[cfg_attr(not(feature = "std"), inline(never))]
    pub(super) fn retry_with_attempts(
        &self,
        times: usize,
        f: &dyn Fn() -> TelemetryResult<()>,
    ) -> Result<((), usize), (TelemetryError, usize)> {
        let times = if self.cfg.role.local_services() {
            times
        } else {
            times.min(1)
        };
        let mut last_err = None;
        for attempt in 0..times {
            match f() {
                Ok(v) => return Ok((v, attempt + 1)),
                // Transport or allocator pressure needs another service pass;
                // repeating the same callback synchronously cannot clear it.
                Err(e) if Self::is_transient_tx_error(&e) => return Err((e, attempt + 1)),
                Err(e) => last_err = Some((e, attempt + 1)),
            }
        }
        Err(last_err.expect("times > 0"))
    }

    /// Check if the specified endpoint has a packet handler registered.
    #[inline]
    pub(super) fn endpoint_has_packet_handler(&self, ep: DataEndpoint) -> bool {
        self.cfg
            .handlers()
            .iter()
            .any(|h| h.endpoint == ep && matches!(h.handler, EndpointHandlerFn::Packet(_)))
    }

    /// Check if the specified endpoint has a packed handler registered.
    #[inline]
    pub(super) fn endpoint_has_packed_handler(&self, ep: DataEndpoint) -> bool {
        self.cfg
            .handlers()
            .iter()
            .any(|h| h.endpoint == ep && matches!(h.handler, EndpointHandlerFn::Packed(_)))
    }

    fn packet_has_local_handler(&self, pkt: &Packet) -> bool {
        pkt.endpoints()
            .iter()
            .copied()
            .any(|ep| self.endpoint_has_packet_handler(ep) || self.endpoint_has_packed_handler(ep))
    }

    /// Whether receiving this packet constitutes delivery at this router.
    ///
    /// Network variables deliberately use their cache/update callback instead of a conventional
    /// endpoint handler. Treat that successful cache delivery as local for end-to-end ACKs;
    /// otherwise a reliable writer waits forever for every variable owner that does not also
    /// happen to register an unrelated packet handler for the variable's endpoint.
    pub(super) fn packet_has_local_delivery(&self, pkt: &Packet) -> bool {
        self.packet_has_local_handler(pkt) || self.is_managed_variable_type(pkt.data_type())
    }

    /// Call the specified endpoint handler with retries on failure.
    ///
    /// - `data` is present when called from RX processing (queue or immediate).
    /// - `pkt_for_ctx` is required for Packet handlers.
    /// - `env_for_ctx` provides header-only context when we haven't unpacked.
    pub(super) fn call_handler_with_retries(
        &self,
        dest: DataEndpoint,
        handler: &EndpointHandler,
        data: Option<&[u8]>,
        pkt_for_ctx: Option<&Packet>,
        env_for_ctx: Option<&wire_format::TelemetryEnvelope>,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        let owned_tmp: Option<RouterItem>;

        let item_for_ctx: &RouterItem = match (data, pkt_for_ctx) {
            (Some(d), _) => {
                owned_tmp = Some(RouterItem::Packed(crate::shared_bytes::convert(
                    Arc::<[u8]>::from(d),
                )));
                owned_tmp.as_ref().unwrap()
            }
            (None, Some(pkt)) => {
                owned_tmp = Some(RouterItem::Packet(pkt.clone()));
                owned_tmp.as_ref().unwrap()
            }
            (None, None) => {
                debug_assert!(
                    false,
                    "call_handler_with_retries called without data or packet context"
                );
                return Ok(());
            }
        };

        match (&handler.handler, data) {
            (EndpointHandlerFn::Packet(f), _) => {
                let pkt = pkt_for_ctx.expect("Packet handler requires Packet context");
                with_retries(
                    self,
                    dest,
                    item_for_ctx,
                    pkt_for_ctx,
                    env_for_ctx,
                    called_from_queue,
                    &|| f(pkt),
                )
            }

            (EndpointHandlerFn::Packed(f), Some(bytes)) => with_retries(
                self,
                dest,
                item_for_ctx,
                pkt_for_ctx,
                env_for_ctx,
                called_from_queue,
                &|| f(bytes),
            ),

            (EndpointHandlerFn::Packed(_), None) => Ok(()),
        }
    }

    /// Error helper when we only have an envelope (no full packet).
    ///
    /// Sends a TelemetryError packet to all local endpoints except the failed one (if any).
    /// If no local endpoints remain, falls back to `fallback_stdout`.
    pub(super) fn handle_callback_error_from_env(
        &self,
        env: &wire_format::TelemetryEnvelope,
        dest: Option<DataEndpoint>,
        e: TelemetryError,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        if !self.cfg.role.local_services() {
            return Err(e);
        }

        // Allocator refusal is backpressure, not a diagnostic packet. Even
        // formatting an error string can exhaust the remaining small blocks.
        if matches!(&e, TelemetryError::Io("memory pressure")) {
            return Err(e);
        }

        let mut recipients: Vec<DataEndpoint> = env
            .endpoints
            .iter()
            .copied()
            .filter(|&ep| self.cfg.is_local_endpoint(ep))
            .collect();
        crate::small_sort::sort(&mut recipients);
        recipients.dedup();
        if let Some(failed) = dest {
            recipients.retain(|&ep| ep != failed);
        }

        let device = self.sender_arc();
        let error_msg = crate::diag_text::handler_failed(dest, true, &device, &e);

        if recipients.is_empty() && dest.is_none() {
            fallback_stdout(&error_msg);
            return Ok(());
        }

        if recipients.is_empty() {
            recipients = env.endpoints.to_vec();
            crate::small_sort::sort(&mut recipients);
            recipients.dedup();
            if let Some(failed) = dest {
                recipients.retain(|&ep| ep != failed);
            }
        }

        if recipients.is_empty() {
            fallback_stdout(&error_msg);
            return Ok(());
        }

        let payload = make_error_payload(&error_msg);

        let error_pkt = Packet::new(
            DataType::TelemetryError,
            &recipients,
            &env.sender.clone(),
            env.timestamp_ms,
            crate::shared_bytes::convert(payload),
        )?;
        self.emit_internal_tx(
            RouterTxItem::Broadcast(RouterItem::Packet(error_pkt)),
            false,
            called_from_queue,
        )
    }
}
