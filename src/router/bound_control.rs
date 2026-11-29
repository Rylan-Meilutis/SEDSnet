//! Schema-bound network control receipts and bound hop control state.

use super::*;

// Explicit Schema receipt state has a finite, charged lifetime. This is a
// memory-admission estimate, not an allocator reservation/OOM guarantee.
pub(super) const CONTROL_RX_TAG_LOGICAL_BYTES: usize =
    size_of::<u64>() + size_of::<ControlRxMode>() + core::mem::align_of::<u64>() - 1;
pub(super) const CONTROL_RX_ROW_LOGICAL_BYTES: usize =
    size_of::<ReliableRxState>() + size_of::<(RouterSideId, u32)>() + 2 * size_of::<usize>();

impl Router {
    pub(super) fn same_control_side_owner(
        left: &RouterTxHandlerFn,
        right: &RouterTxHandlerFn,
    ) -> bool {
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
    fn bound_schema_publisher_hash(&self, sender: &str) -> u64 {
        let numeric = sender
            .strip_prefix("@addr:")
            .and_then(|value| value.parse::<u32>().ok());
        match numeric {
            Some(address) => {
                let state = self.state.lock();
                Self::hostname_for_address_borrowed_locked(&state, address)
                    .map(Self::sender_hash)
                    .unwrap_or(u64::from(address))
            }
            None => Self::sender_hash(sender),
        }
    }
    pub(super) fn reserve_bound_control_mode(
        &self,
        side: RouterSideId,
        ty: DataType,
        binding: &RouterTxHandlerFn,
    ) -> TelemetryResult<u64> {
        let limit = runtime_reliable_max_pending().max(1);
        if !is_bound_network_control(ty) {
            return Err(TelemetryError::InvalidType);
        }
        let key = Self::reliable_key(side, ty);
        let (cold, rows) = {
            let state = self.state.lock();
            if !Self::same_control_side_owner(&Self::side_ref(&state, side)?.tx_handler, binding) {
                return Err(TelemetryError::Io("network control receipt owner changed"));
            }
            if let Some(row) = state.reliable_rx.get(&key)
                && row.control_mode != ControlRxMode::HopWindow
            {
                return Ok(row.control_token);
            }
            (
                !state.reliable_rx.contains_key(&key),
                state.reliable_rx.len(),
            )
        };
        if cold {
            // Conservatively allow split propagation through a balanced tree;
            // probe outside Core, without changing any allocator/provider.
            let node = size_of::<((RouterSideId, u32), ReliableRxState)>()
                .saturating_mul(11)
                .saturating_add(size_of::<usize>().saturating_mul(24));
            let levels = (usize::BITS - rows.saturating_add(1).leading_zeros()) as usize + 2;
            crate::memory_admission::check(node.saturating_mul(levels), node)?;
        }
        let mut state = self.state.lock();
        if !Self::same_control_side_owner(&Self::side_ref(&state, side)?.tx_handler, binding) {
            return Err(TelemetryError::Io("network control receipt owner changed"));
        }
        if let Some(row) = state.reliable_rx.get(&key)
            && row.control_mode != ControlRxMode::HopWindow
        {
            return Ok(row.control_token);
        }
        let reserved = state
            .reliable_rx
            .iter()
            .filter(|((_, ty), row)| {
                is_bound_network_control(DataType(*ty))
                    && row.control_mode != ControlRxMode::HopWindow
            })
            .count();
        let live = state.sides.iter().filter(|side| side.is_some()).count();
        if reserved >= limit.min(live.saturating_mul(2)) {
            return Err(TelemetryError::Io("network control receipt state full"));
        }
        let cold = !state.reliable_rx.contains_key(&key);
        let cost = CONTROL_RX_ROW_LOGICAL_BYTES
            .saturating_add(usize::from(cold).saturating_mul(CONTROL_RX_TAG_LOGICAL_BYTES));
        if state.shared_queue_bytes_used().saturating_add(cost) > state.memory.max_queue_budget {
            return Err(TelemetryError::Io("memory pressure"));
        }
        let token = state
            .local_admission_sequence
            .checked_add(1)
            .ok_or(TelemetryError::Io("local admission sequence exhausted"))?;
        state.local_admission_sequence = token;
        let row = self.reliable_rx_state_mut(&mut state, side, ty);
        row.control_mode = ControlRxMode::Reserved;
        row.control_token = token;
        Ok(token)
    }
    pub(super) fn receive_bound_control(
        &self,
        side: RouterSideId,
        ty: DataType,
        bytes: &crate::SharedBytes,
        called_from_queue: bool,
        binding: &RouterTxHandlerFn,
    ) -> TelemetryResult<()> {
        let token = self.reserve_bound_control_mode(side, ty, binding)?;
        let packet_id = crate::shared_bytes::with_slice(bytes, wire_format::packet_id_from_wire)??;
        let packet = self.unpack_packet_for_role(bytes.as_ref())?;
        packet.validate()?;
        // The full real Schema parser/merge runs on every replay. Invalid data
        // cannot receive a receipt merely because another Schema succeeded.
        if packet.data_type() != ty || !is_bound_network_control(ty) {
            return Err(TelemetryError::InvalidType);
        }
        if ty == DataType::DiscoverySchema
            && sender_address_u32(packet.sender()) == sender_address_u32(self.sender_arc().as_ref())
        {
            // A valid self-echo is normally ignored by learn. Validate the
            // payload first so that shortcut cannot receipt malformed Schema.
            #[cfg(feature = "std")]
            let _ = discovery::decode_discovery_schema(&packet)?;
            #[cfg(not(feature = "std"))]
            let _ = discovery::decode_schema_changes(packet.payload())?;
        }
        if ty == DataType::ManagedVariableRequest {
            // Validate before learn's self-sender fast path; a malformed GET
            // cannot acquire a processing receipt through that shortcut.
            let _ = discovery::decode_managed_variable_request(&packet)?;
        }
        let mut get_admitted = false;
        let handled = self.learn_discovery_packet_with_get_admission(
            &packet,
            Some(side),
            called_from_queue,
            &mut get_admitted,
        )?;
        if !handled && ty != DataType::ManagedVariableRequest {
            return Err(TelemetryError::InvalidType);
        }
        {
            let state = self.state.lock();
            if !Self::same_control_side_owner(&Self::side_ref(&state, side)?.tx_handler, binding)
                || !state
                    .reliable_rx
                    .get(&Self::reliable_key(side, ty))
                    .is_some_and(|row| {
                        row.control_token == token && row.control_mode != ControlRxMode::HopWindow
                    })
            {
                return Err(TelemetryError::Io("network control receipt owner changed"));
            }
        }
        let duplicate = self.state.lock().recent_rx.contains(&packet_id);
        let mut record_processed = true;
        if !duplicate {
            let data = RouterItem::Packet(packet.clone());
            let forwards = self.should_route_remote(&data, Some(side))?;
            if !handled && !forwards {
                // The exact receipt acknowledges ONLY successful network GET
                // subscription admission, never a value or application action.
                if !get_admitted {
                    return Ok(());
                }
                // Do not suppress this original if a real writer route appears
                // before a lost-receipt retry; subscription cooldown stays intact.
                record_processed = false;
            }
            if forwards {
                self.relay_send(data, Some(side), called_from_queue)?;
            }
        }
        if record_processed {
            self.is_duplicate_packet_id(packet_id)?;
        }
        let publisher = self.bound_schema_publisher_hash(packet.sender());
        let ack = self.build_end_to_end_ack_data(packet_id, publisher)?;
        let priority = Self::router_item_priority(&ack)?;
        self.commit_bound_control_receipt(side, ty, token, binding, ack, priority)
    }
    pub(super) fn commit_bound_control_receipt(
        &self,
        side: RouterSideId,
        ty: DataType,
        token: u64,
        binding: &RouterTxHandlerFn,
        ack: RouterItem,
        priority: u8,
    ) -> TelemetryResult<()> {
        let mut state = self.state.lock();
        if !Self::same_control_side_owner(&Self::side_ref(&state, side)?.tx_handler, binding)
            || !state
                .reliable_rx
                .get(&Self::reliable_key(side, ty))
                .is_some_and(|row| {
                    row.control_token == token && row.control_mode != ControlRxMode::HopWindow
                })
        {
            return Err(TelemetryError::Io("network control receipt owner changed"));
        }
        let row = state
            .reliable_rx
            .get_mut(&Self::reliable_key(side, ty))
            .expect("checked row");
        if row.control_mode != ControlRxMode::BoundReceipt {
            // Only this unACKed network-control buffering retires at this explicit mode
            // transition. Numeric expected_seq and all application rows stay intact.
            row.buffered.clear();
            row.control_mode = ControlRxMode::BoundReceipt;
        }
        // Exact token validation and queue ownership publication are atomic.
        // Successful queue admission is not a remote delivery claim.
        state.push_transmit(TxQueued {
            disposable: TX_DISPOSABLE,
            item: RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: ack,
            },
            ignore_local: true,
            priority,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: 0,
            deferred_since_ms: 0,
            retry_after_ms: 0,
        })
    }
    pub(super) fn retire_bound_control_hop_receipt(
        &self,
        side: RouterSideId,
        receipt: &Packet,
        packet_id: u64,
    ) -> TelemetryResult<bool> {
        if receipt.data_type() != DataType::ReliableAck
            || receipt.payload().len() != 8
            || receipt.wire_target_senders().len() != 2
        {
            return Ok(false);
        }
        let publisher = receipt.wire_target_senders()[1];
        for ty in [DataType::DiscoverySchema, DataType::ManagedVariableRequest] {
            if self.retire_bound_control_hop_type(side, ty, publisher, packet_id)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(super) fn retire_bound_control_hop_type(
        &self,
        side: RouterSideId,
        ty: DataType,
        publisher: u64,
        packet_id: u64,
    ) -> TelemetryResult<bool> {
        let key = Self::reliable_key(side, ty);
        let mut cursor = None;
        loop {
            let next = {
                let state = self.state.lock();
                let mut next = None;
                if let Some(stream) = state.reliable_tx.get(&key) {
                    // BTree keys are unique and ascending: the first eligible
                    // owner is exactly the former minimum eligible sequence.
                    for (seq, row) in &stream.sent {
                        if cursor.is_none_or(|last| *seq > last)
                            && (!row.first_offer.pending() || row.first_offer.active())
                        {
                            next = Some((*seq, row.bytes.clone()));
                            break;
                        }
                    }
                }
                next
            };
            let Some((seq, bytes)) = next else {
                return Ok(false);
            };
            cursor = Some(seq);
            // CRC/identity/parser and optional arena inspection are OUTSIDE Core.
            let candidate = crate::shared_bytes::with_slice(&bytes, |wire| {
                let envelope = wire_format::peek_envelope_unchecked(wire)?;
                if envelope.ty != ty
                    || wire_format::packet_id_from_wire_unchecked(wire)? != packet_id
                {
                    return Ok::<_, TelemetryError>(None);
                }
                Ok(Some(envelope.sender))
            })??;
            let Some(original_sender) = candidate else {
                continue;
            };
            if self.bound_schema_publisher_hash(original_sender.as_ref()) != publisher {
                continue;
            }
            let mut state = self.state.lock();
            let Some(stream) = state.reliable_tx.get_mut(&key) else {
                return Ok(false);
            };
            let Some(row) = stream.sent.get_mut(&seq) else {
                return Ok(false);
            };
            if !crate::shared_bytes::same_owner(&row.bytes, &bytes) {
                return Ok(false);
            }
            if row.first_offer.pending() {
                if !row.first_offer.active() {
                    return Ok(false);
                }
                row.first_offer = FirstHopOffer::AckedActive;
                return Ok(true);
            }
            stream.sent.remove(&seq);
            stream.sent_order.retain(|candidate| *candidate != seq);
            if stream.resync.is_some() && stream.sent.is_empty() {
                // The receiver confirmed the probe by receipt; it does not
                // track hop sequences, so the stream resumes where it was.
                stream.resync = None;
            }
            return Ok(true);
        }
    }
}

pub(super) const fn is_bound_network_control(ty: DataType) -> bool {
    matches!(
        ty,
        DataType::DiscoverySchema | DataType::ManagedVariableRequest
    )
}
