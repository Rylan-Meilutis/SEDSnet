//! Public RX/TX/log entry points.

use super::*;

impl Router {
    /// Transmit a telemetry item immediately (remote + local).
    #[inline]
    pub(super) fn tx_item(&self, item: RouterTxItem) -> TelemetryResult<()> {
        self.tx_item_impl(item, false, false)
    }

    // ---------- PUBLIC API: RX immediate ----------

    /// Process packed bytes immediately as locally-originated input.
    ///
    /// If this call occurs while a side TX callback is already on the stack, the bytes are queued
    /// instead of being processed re-entrantly.
    #[inline]
    pub fn rx_packed(&self, bytes: &[u8]) -> TelemetryResult<()> {
        if self.side_tx_active() {
            return self.rx_packed_queue(bytes);
        }
        wire_format::verify_frame_crc(bytes)?;
        crate::memory_admission::check_receive(bytes)?;
        let data = RouterItem::Packed(crate::shared_bytes::convert(Arc::<[u8]>::from(bytes)));
        let item = RouterRxItem {
            src: None,
            priority: Self::router_item_priority(&data)?,
            data,
        };
        self.rx_item(&item, false)
    }

    /// Process a decoded packet immediately as locally-originated input.
    ///
    /// If this call occurs while a side TX callback is already on the stack, the packet is queued
    /// instead of being processed re-entrantly.
    #[inline]
    pub fn rx(&self, pkt: &Packet) -> TelemetryResult<()> {
        if self.side_tx_active() {
            return self.rx_queue(pkt.clone());
        }
        let data = RouterItem::Packet(pkt.clone());
        let item = RouterRxItem {
            src: None,
            priority: Self::router_item_priority(&data)?,
            data,
        };
        self.rx_item(&item, false)
    }

    /// Process a decoded packet immediately with an explicit ingress side id.
    ///
    /// If this call occurs while a side TX callback is already on the stack, the packet is queued
    /// instead of being processed re-entrantly.
    #[inline]
    pub fn rx_from_side(&self, pkt: &Packet, side: RouterSideId) -> TelemetryResult<()> {
        if self.side_tx_active() {
            return self.rx_queue_from_side(pkt.clone(), side);
        }
        self.ensure_side_ingress_enabled(side)?;
        let data = RouterItem::Packet(pkt.clone());
        let item = RouterRxItem {
            src: Some(side),
            priority: Self::router_item_priority(&data)?,
            data,
        };
        self.rx_item(&item, false)
    }

    /// Process packed bytes immediately with an explicit ingress side id.
    ///
    /// If this call occurs while a side TX callback is already on the stack, the bytes are queued
    /// instead of being processed re-entrantly.
    #[inline]
    pub fn rx_packed_from_side(&self, bytes: &[u8], side: RouterSideId) -> TelemetryResult<()> {
        self.rx_packed_from_side_frame(bytes, side, false)
    }

    pub(super) fn rx_packed_from_side_frame(
        &self,
        bytes: &[u8],
        side: RouterSideId,
        crc_verified: bool,
    ) -> TelemetryResult<()> {
        if self.side_tx_active() {
            return self.rx_packed_queue_from_side_frame(bytes, side, crc_verified);
        }
        self.ensure_side_ingress_enabled(side)?;
        #[cfg(sedsnet_fec_rx)]
        if !crc_verified && self.fec_rx(side, bytes, false) {
            return Ok(());
        }
        #[cfg(feature = "compact-bundle")]
        if !crc_verified && crate::wire_bundle::is_bundle(bytes) {
            return self.rx_compact_bundle(bytes, side, false);
        }
        #[cfg(feature = "batch-delta")]
        if !crc_verified && crate::wire_bundle::batch::is_batch(bytes) {
            return self.rx_delta_batch(bytes, side, false);
        }
        let Some(decoded) = self.decode_side_transport_frame_inner(side, bytes, crc_verified)?
        else {
            return Ok(());
        };
        let data = RouterItem::Packed(decoded);
        #[cfg(feature = "timesync")]
        self.timesync_note_rx(&data, self.monotonic_now_ns());
        let item = RouterRxItem {
            src: Some(side),
            priority: Self::router_item_priority(&data)?,
            data,
        };
        self.rx_item(&item, false)
    }

    /// Stamps this router's network time-base epoch on a packet it originates
    /// (its own sender, epoch never stated), so receivers order its stamps
    /// across steps. Packets carrying another sender or a stated epoch (0
    /// included, see [`Packet::with_time_epoch`]) keep theirs.
    ///
    /// An application packet of its own sender also gets this router's next
    /// origin (`stamp_reliable_origin`).
    #[inline]
    pub(crate) fn stamp_origin_epoch(&self, pkt: &mut Packet) {
        #[cfg(feature = "timesync")]
        {
            if !pkt.time_epoch_stated() && pkt.sender() == self.sender_arc().as_ref() {
                pkt.set_time_epoch(self.network_time_epoch());
            }
        }
        self.stamp_reliable_origin(pkt);
    }

    /// Whether frames of `ty` carry an origin: every application type,
    /// best-effort and reliable (not the built-in control types).
    #[inline(always)]
    pub(crate) fn type_carries_origin(ty: DataType) -> bool {
        wire_format::type_carries_origin(ty.as_u32())
    }

    /// The next origin of a frame this router originates:
    /// sequences 1..=65535, then 1 again.
    pub(crate) fn next_reliable_origin(&self) -> wire_format::ReliableOrigin {
        let n = self.origin_seq.fetch_add(1, Ordering::Relaxed);
        wire_format::ReliableOrigin {
            epoch: self.origin_epoch,
            seq: (n % 65_535) as u16 + 1,
        }
    }

    /// Test only: set the origin counter (the next sequence is
    /// `counter % 65535 + 1`).
    #[cfg(test)]
    pub(crate) fn debug_set_origin_counter(&self, counter: u32) {
        self.origin_seq.store(counter, Ordering::Relaxed);
    }

    /// Give an application packet this router originates (its own sender, no
    /// origin yet) the next origin, so every copy of it, on any path and in
    /// any retransmit, relay or replay, carries the same one.
    #[inline]
    pub(crate) fn stamp_reliable_origin(&self, pkt: &mut Packet) {
        if pkt.reliable_origin().is_none()
            && Self::type_carries_origin(pkt.data_type())
            && pkt.sender() == self.sender_arc().as_ref()
        {
            pkt.set_reliable_origin(Some(self.next_reliable_origin()));
        }
    }

    /// The origin of a `ty` packet `log` built (this router's sender).
    #[inline]
    fn logged_origin(&self, ty: DataType) -> Option<wire_format::ReliableOrigin> {
        Self::type_carries_origin(ty).then(|| self.next_reliable_origin())
    }

    /// `stamp_reliable_origin` for an application's packed frame.
    pub(crate) fn stamp_reliable_origin_packed(
        &self,
        bytes: Arc<[u8]>,
    ) -> TelemetryResult<Arc<[u8]>> {
        let info = wire_format::peek_routing_frame_info_unchecked(&bytes)?;
        if info.origin(&bytes).is_some()
            || info.ack_only()
            || !Self::type_carries_origin(info.envelope.ty)
            // A sealed frame's origin field is authenticated data: it keeps
            // the one it was sealed with.
            || bytes.first().is_some_and(|flags| flags & 0x10 != 0)
            || info.envelope.source_address
                != crate::packet::sender_address_u32(self.sender_arc().as_ref())
        {
            return Ok(bytes);
        }
        Ok(
            wire_format::with_reliable_origin(&bytes, self.next_reliable_origin())?
                .unwrap_or(bytes),
        )
    }

    pub(super) fn ensure_application_origin_allowed(&self) -> TelemetryResult<()> {
        if self.cfg.role.local_services() {
            Ok(())
        } else {
            Err(TelemetryError::PermissionDenied)
        }
    }

    #[cfg(test)]
    pub(crate) fn debug_end_to_end_acked_destination_count(&self, id: u64) -> Option<usize> {
        self.state
            .lock()
            .forwarded_receipts
            .as_ref()?
            .destinations
            .get(&id)
            .map(OrdSet::len)
    }
    #[cfg(test)]
    pub(crate) fn debug_end_to_end_acked_packet_count(&self) -> usize {
        self.state
            .lock()
            .forwarded_receipts
            .as_ref()
            .map_or(0, |cache| cache.destinations.len())
    }

    // ---------- PUBLIC API: TX immediate ----------

    /// Transmit a decoded packet immediately.
    ///
    /// The router delivers locally where appropriate and forwards toward eligible sides. If called
    /// from inside a side TX callback, the packet is queued instead of being sent re-entrantly.
    #[inline]
    pub fn tx(&self, mut pkt: Packet) -> TelemetryResult<()> {
        self.ensure_application_origin_allowed()?;
        self.stamp_origin_epoch(&mut pkt);
        let _ = crate::memory_admission::allow_drain(self.poll_discovery())?;
        if self.side_tx_active() {
            return self.tx_queue_item(RouterTxItem::Broadcast(RouterItem::Packet(pkt)));
        }
        self.tx_item(RouterTxItem::Broadcast(RouterItem::Packet(pkt)))
    }

    /// Transmit packed bytes immediately.
    ///
    /// If called from inside a side TX callback, the bytes are queued instead of being sent
    /// re-entrantly.
    #[inline]
    pub fn tx_packed(&self, pkt: Arc<[u8]>) -> TelemetryResult<()> {
        self.ensure_application_origin_allowed()?;
        wire_format::verify_frame_crc(&pkt)?;
        let pkt = self.stamp_reliable_origin_packed(pkt)?;
        let _ = crate::memory_admission::allow_drain(self.poll_discovery())?;
        if self.side_tx_active() {
            return self.tx_queue_item(RouterTxItem::Broadcast(RouterItem::Packed(
                crate::shared_bytes::convert(pkt),
            )));
        }
        self.tx_item(RouterTxItem::Broadcast(RouterItem::Packed(
            crate::shared_bytes::convert(pkt),
        )))
    }

    // ---------- PUBLIC API: TX queue ----------

    /// Queue a decoded packet for later transmission.
    /// Discovery/time-sync maintenance stays on the worker calling `periodic`.
    /// Enqueueing must not serialize topology on a producer's small stack.
    #[inline]
    pub fn tx_queue(&self, mut pkt: Packet) -> TelemetryResult<()> {
        self.ensure_application_origin_allowed()?;
        self.stamp_origin_epoch(&mut pkt);
        self.tx_queue_item(RouterTxItem::Broadcast(RouterItem::Packet(pkt)))
    }

    /// Attempt to queue a decoded packet without waiting for the router-core mutex.
    ///
    /// Returns `Io("router core busy")` without admitting the packet to an SDK
    /// queue when another thread holds that mutex. Validation, allocation and queue-budget
    /// checks still apply; this is not a general lock-free or real-time API.
    /// Local handlers and transport callbacks run later on a queue worker.
    /// A caller that needs to retry must retain its own packet copy.
    #[cfg(feature = "std")]
    pub fn try_tx_queue(&self, mut pkt: Packet) -> TelemetryResult<()> {
        self.ensure_application_origin_allowed()?;
        self.stamp_origin_epoch(&mut pkt);
        let data = RouterItem::Packet(pkt);
        let (ty, priority) = Self::item_type_priority(&data)?;
        let mut state = self
            .state
            .try_lock()
            .ok_or(TelemetryError::Io("router core busy"))?;
        let priority = if state.is_managed_variable(ty.as_u32()) {
            crate::transport_priority(DataType::ManagedVariableValue)
        } else {
            priority
        };
        state.push_transmit(TxQueued {
            disposable: TX_DISPOSABLE,
            item: RouterTxItem::Broadcast(data),
            ignore_local: false,
            priority,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: 0,
            deferred_since_ms: 0,
            retry_after_ms: 0,
        })
    }

    /// Queue packed bytes for later transmission.
    #[inline]
    pub fn tx_packed_queue(&self, data: Arc<[u8]>) -> TelemetryResult<()> {
        self.ensure_application_origin_allowed()?;
        wire_format::verify_frame_crc(&data)?;
        let data = self.stamp_reliable_origin_packed(data)?;
        self.tx_queue_item(RouterTxItem::Broadcast(RouterItem::Packed(
            crate::shared_bytes::convert(data),
        )))
    }

    // ---------- PUBLIC API: logging ----------

    // Keep one encoder/dispatch closure per representation, rather than four
    // copies for direct/queued and implicit/explicit timestamp entry points.
    // Queued producers never perform discovery work on their small stacks.
    #[inline(never)]
    fn log_dispatch<T: LeBytes>(
        &self,
        ty: DataType,
        data: &[T],
        timestamp: Option<u64>,
        mut queued: bool,
    ) -> TelemetryResult<()> {
        self.ensure_application_origin_allowed()?;
        if !queued {
            let _ = crate::memory_admission::allow_drain(self.poll_discovery())?;
            queued = self.side_tx_active();
        }
        let (timestamp, epoch) = match timestamp {
            Some(timestamp) => (timestamp, self.packet_epoch()),
            None => self.packet_stamp(),
        };
        // A logged packet is this router's own: only its type decides, so
        // every application packet gets the next origin here.
        let origin = || self.logged_origin(ty);
        log_raw_with_origin(self.sender_arc(), ty, data, timestamp, &origin, |pkt| {
            let item = RouterTxItem::Broadcast(RouterItem::Packet(pkt.with_time_epoch(epoch)));
            if queued {
                self.tx_queue_item(item)
            } else {
                self.tx_item(item)
            }
        })
    }

    /// Build a packet from typed elements and send it immediately.
    /// Calls from an active transport callback are deferred to the TX queue.
    #[inline]
    pub fn log<T: LeBytes>(&self, ty: DataType, data: &[T]) -> TelemetryResult<()> {
        self.log_dispatch(ty, data, None, false)
    }

    /// Build a packet from typed elements and queue it for later transmission.
    #[inline]
    pub fn log_queue<T: LeBytes>(&self, ty: DataType, data: &[T]) -> TelemetryResult<()> {
        self.log_dispatch(ty, data, None, true)
    }

    /// Build a packet with an explicit timestamp and send it immediately.
    #[inline]
    pub fn log_ts<T: LeBytes>(
        &self,
        ty: DataType,
        timestamp: u64,
        data: &[T],
    ) -> TelemetryResult<()> {
        self.log_dispatch(ty, data, Some(timestamp), false)
    }

    /// Build a packet with an explicit timestamp and queue it for transmission.
    #[inline]
    pub fn log_queue_ts<T: LeBytes>(
        &self,
        ty: DataType,
        timestamp: u64,
        data: &[T],
    ) -> TelemetryResult<()> {
        self.log_dispatch(ty, data, Some(timestamp), true)
    }
}
