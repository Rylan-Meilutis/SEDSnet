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
        #[cfg(feature = "fec")]
        if !crc_verified {
            let mut recovered = Vec::new();
            let repair = self.fec_before_rx(side, bytes, &mut recovered);
            for frame in &recovered {
                let _ = self.rx_packed_from_side_frame(frame, side, false);
            }
            if repair {
                return Ok(());
            }
        }
        #[cfg(feature = "compact-bundle")]
        if !crc_verified && crate::wire_bundle::is_bundle(bytes) {
            return self.rx_compact_bundle(bytes, side, false);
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
    #[inline]
    pub(crate) fn stamp_origin_epoch(&self, pkt: &mut Packet) {
        #[cfg(feature = "timesync")]
        {
            if !pkt.time_epoch_stated() && pkt.sender() == self.sender_arc().as_ref() {
                pkt.set_time_epoch(self.network_time_epoch());
            }
        }
        #[cfg(not(feature = "timesync"))]
        let _ = pkt;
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
        log_raw(self.sender_arc(), ty, data, timestamp, |pkt| {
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
