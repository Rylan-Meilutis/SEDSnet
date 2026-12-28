//! Forwarded receipt replay and end-to-end satisfied-side filtering.

use super::*;

impl Router {
    /// A duplicate of a reliable frame arrived from `src` and every
    /// destination owner behind this relay has already acknowledged it (the
    /// forwarded-receipt cache): the receipt on its way back was lost. Send the
    /// cached receipts back toward the sender, at most once per reliable
    /// retransmit interval and `reliable_max_retries` times per packet: one
    /// answer per publisher retry at most, never traffic of its own. (A fixed
    /// cap of four replays left a publisher whose replays were all lost, an
    /// outage of more than four retry intervals behind this router, with
    /// later retries neither answered nor forwarded, so the frame was
    /// exhausted after the retry limit.)
    pub(super) fn replay_forwarded_receipts(
        &self,
        data: &RouterItem,
        src: RouterSideId,
        called_from_queue: bool,
    ) -> TelemetryResult<()> {
        if !self.cfg.reliable_enabled() {
            return Ok(());
        }
        let Ok(ty) = Self::item_data_type(data) else {
            return Ok(());
        };
        if !is_reliable_type(ty) || is_internal_control_type(ty) {
            return Ok(());
        }
        let (packet_id, sender) = match data {
            RouterItem::Packet(pkt) => (pkt.packet_id(), pkt.sender().to_owned()),
            RouterItem::Packed(bytes) => {
                let Ok(packet_id) = wire_format::packet_id_from_wire_unchecked(bytes.as_ref())
                else {
                    return Ok(());
                };
                let Ok(pkt) = self.unpack_packet_for_role(bytes.as_ref()) else {
                    return Ok(());
                };
                (packet_id, pkt.sender().to_owned())
            }
        };
        let Ok((eps, _)) = self.item_route_info(data) else {
            return Ok(());
        };
        let (owners, publisher_hash) = {
            let mut st = self.state.lock();
            let Some(owners) = st
                .forwarded_receipts
                .as_ref()
                .and_then(|cache| cache.destinations.get(&packet_id))
                .filter(|owners| !owners.is_empty())
                .map(|owners| {
                    owners
                        .iter()
                        .copied()
                        .take(FORWARDED_RECEIPT_REPLAY_OWNERS)
                        .collect::<Vec<u64>>()
                })
            else {
                return Ok(());
            };
            let others: Vec<RouterSideId> = st
                .discovery_routes
                .keys()
                .copied()
                .filter(|side| *side != src)
                .collect();
            if others.is_empty()
                || !self
                    .filter_end_to_end_satisfied_sides_locked(&st, data, others, &eps, ty)
                    .is_empty()
            {
                return Ok(());
            }
            let now = self.clock.now_ms();
            let cache = st.forwarded_receipts.as_mut().expect("checked cache");
            let (last, count) = cache.replays.get(&packet_id).copied().unwrap_or((0, 0));
            if count >= runtime_reliable_max_retries()
                || (count > 0 && now.saturating_sub(last) < runtime_reliable_retransmit_ms())
            {
                return Ok(());
            }
            cache
                .replays
                .insert(packet_id, (now, count.saturating_add(1)));
            (
                owners,
                Self::sender_hash(&Self::canonical_sender_locked(&st, &sender)),
            )
        };
        for owner in owners {
            let ack = Packet::new_local(
                DataType::ReliableAck,
                message_meta(DataType::ReliableAck).endpoints_owned(),
                Arc::from(self.encode_end_to_end_ack_sender()),
                self.packet_timestamp_ms(),
                crate::config::StandardSmallPayload::new(&packet_id.to_le_bytes()),
            )?;
            // The owner's identity first, as in the receipt it sent; the
            // publisher second, as `build_end_to_end_ack_data` does.
            let ack = self
                .attach_wire_contract_to_item(RouterItem::Packet(ack), &[owner, publisher_hash])?;
            self.emit_internal_tx(
                RouterTxItem::ToSide {
                    src: None,
                    dst: src,
                    data: ack,
                },
                true,
                called_from_queue,
            )?;
        }
        Ok(())
    }

    /// For a transport that queues frames itself (a radio or CAN driver
    /// queue): `true` when `frame`, a reliable end-to-end copy this router
    /// handed to `side`, no longer needs sending because every destination
    /// owner behind that side has acknowledged it meanwhile. Call just before
    /// the physical write and drop the frame when `true`. Frames that are not
    /// reliable end-to-end copies, or cannot be parsed, return `false`.
    pub fn relayed_frame_satisfied(&self, side: RouterSideId, frame: &[u8]) -> bool {
        let Ok(Some(decoded)) = self.decode_side_transport_frame(side, frame) else {
            return false;
        };
        let data = RouterItem::Packed(decoded);
        let Ok(ty) = Self::item_data_type(&data) else {
            return false;
        };
        is_reliable_type(ty) && self.relayed_copy_satisfied(side, &data, ty)
    }

    fn relayed_copy_satisfied(&self, side: RouterSideId, data: &RouterItem, ty: DataType) -> bool {
        let Ok((eps, _)) = self.item_route_info(data) else {
            return false;
        };
        let st = self.state.lock();
        if st.forwarded_receipts.is_none() {
            return false;
        }
        self.filter_end_to_end_satisfied_sides_locked(&st, data, alloc::vec![side], &eps, ty)
            .is_empty()
    }

    pub(super) fn filter_end_to_end_satisfied_sides_locked(
        &self,
        st: &RouterInner,
        data: &RouterItem,
        sides: Vec<RouterSideId>,
        eps: &[crate::DataEndpoint],
        ty: crate::DataType,
    ) -> Vec<RouterSideId> {
        if !is_reliable_type(ty)
            || Self::reliable_control_target_packet_id(data)
                .ok()
                .flatten()
                .is_some()
        {
            return sides;
        }
        let packet_id = match data {
            RouterItem::Packet(pkt) => pkt.packet_id(),
            RouterItem::Packed(bytes) => {
                match wire_format::packet_id_from_wire_unchecked(bytes.as_ref()) {
                    Ok(packet_id) => packet_id,
                    Err(TelemetryError::Unpack("reliable control frame")) => return sides,
                    Err(_) => return sides,
                }
            }
        };
        let Some(acked) = st
            .forwarded_receipts
            .as_ref()
            .and_then(|cache| cache.destinations.get(&packet_id))
        else {
            return sides;
        };
        let now_ms = self.clock.now_ms();
        let mut filtered = Vec::new();
        for side in sides {
            let Some(route) = st.discovery_routes.get(&side) else {
                filtered.push(side);
                continue;
            };
            let mut still_pending = false;
            let mut had_destination_board = false;
            for sender_state in route.announcers.values() {
                if now_ms.saturating_sub(sender_state.last_seen_ms) > DISCOVERY_ROUTE_TTL_MS {
                    continue;
                }
                for board in sender_state.topology_boards.iter() {
                    if !self.is_end_to_end_destination_sender(&board.sender_id) {
                        continue;
                    }
                    had_destination_board = true;
                    let sender_hash = Self::sender_hash(&board.sender_id);
                    if acked.contains(&sender_hash) {
                        continue;
                    }
                    if eps
                        .iter()
                        .copied()
                        .any(|ep| board.reachable_endpoints.contains(&ep))
                    {
                        still_pending = true;
                        break;
                    }
                    // Keep forwarding while any discovered destination sender for this packet
                    // remains unacked, even if topology/schema metadata changed for new packets.
                    still_pending = true;
                    break;
                }
                if still_pending {
                    break;
                }
            }
            if still_pending || !had_destination_board {
                filtered.push(side);
            }
        }
        filtered
    }

    pub(super) fn reconcile_forwarded_receipts_locked(&self, st: &mut RouterInner) {
        if st.forwarded_receipts.is_none() {
            return;
        }
        let mut active_senders = OrdSet::new();
        for route in st.discovery_routes.values() {
            for sender_state in route.announcers.values() {
                for board in sender_state.topology_boards.iter() {
                    if self.is_end_to_end_destination_sender(&board.sender_id) {
                        active_senders.insert(Self::sender_hash(&board.sender_id));
                    }
                }
            }
        }
        let cache = st.forwarded_receipts.as_mut().expect("checked cache");
        cache.destinations.retain(|_, acked| {
            acked.retain(|sender_hash| active_senders.contains(sender_hash));
            !acked.is_empty()
        });
        let ForwardedReceiptCache {
            destinations,
            replays,
            ..
        } = &mut **cache;
        replays.retain(|id, _| destinations.contains_key(id));
    }

    pub(super) fn register_end_to_end_reliable_tx(
        &self,
        data: &RouterItem,
        destinations: Option<OrdMap<u64, RouterSideId>>,
    ) -> TelemetryResult<bool> {
        let packet_id = Self::get_hash(data);
        #[cfg(feature = "std")]
        let completion_epoch = self.retry_birth();
        let now_ms = self.clock.now_ms();
        let ty = match data {
            RouterItem::Packet(pkt) => pkt.data_type(),
            RouterItem::Packed(bytes) => {
                wire_format::peek_routing_envelope_unchecked(bytes.as_ref())?.ty
            }
        };
        let mut st = self.state.lock();
        let mut pending_destinations = match destinations {
            Some(destinations) => destinations,
            None => self.expected_end_to_end_destinations_locked(&st, data, None, false, false)?,
        };
        // Callers pass the destination map used to construct this frozen
        // contract. Re-filtering the same map allocates owner scratch and
        // instantiates a second tree-extraction path on small MCUs.
        let frozen = match data {
            RouterItem::Packet(pkt) => !pkt.wire_target_senders().is_empty(),
            RouterItem::Packed(bytes) => {
                wire_format::peek_routing_envelope_unchecked(bytes)?
                    .target_senders()
                    .len()
                    != 0
            }
        };
        self.filter_trackable_end_to_end_destinations_locked(
            &st,
            ty,
            &mut pending_destinations,
            frozen,
        );
        let tracked_destinations = !pending_destinations.is_empty();
        if let Some(existing) = st.end_to_end_reliable_tx.get(&packet_id) {
            return Ok(!existing.waiting_for_predecessor);
        }
        // Never evict an unacknowledged predecessor to admit a newer message.
        if st.end_to_end_reliable_tx.len() >= runtime_reliable_max_end_to_end_pending().max(1) {
            return Err(TelemetryError::Io("reliable window full"));
        }
        #[cfg(feature = "std")]
        if st
            .shared_queue_bytes_used()
            .saturating_add(PENDING_TYPE_METADATA_BYTES)
            .saturating_add(usize::from(completion_epoch != 0) * size_of::<u64>())
            > st.memory.max_queue_budget
        {
            return Err(TelemetryError::Io("memory pressure"));
        }
        let ordered_type =
            matches!(reliable_mode(ty), crate::ReliableMode::Ordered).then_some(ty.as_u32());
        let waiting_for_predecessor = ordered_type.is_some()
            && st
                .end_to_end_reliable_tx
                .values()
                .any(|sent| sent.ordered_type == ordered_type);
        #[cfg(feature = "std")]
        if reliable_trace_enabled() {
            eprintln!(
                "[sedsnet-reliable] register time={now_ms} type={} id={packet_id:#x} waiting={waiting_for_predecessor} targets={pending_destinations:?}",
                ty.as_u32()
            );
        }
        let retained = match data {
            RouterItem::Packed(bytes) => RouterItem::Packed(
                wire_format::payload_encoding_for_retention(
                    bytes.as_ref(),
                    st.memory.max_queue_budget,
                )?
                .map(crate::shared_bytes::convert)
                .unwrap_or_else(|| bytes.clone()),
            ),
            packet => packet.clone(),
        };
        #[cfg(feature = "compact-packet-store")]
        let mut retained = retained;
        #[cfg(feature = "compact-packet-store")]
        retained.park_for_queue()?;
        let sent = EndToEndReliableSent {
            #[cfg(feature = "std")]
            completion_epoch,
            #[cfg(feature = "std")]
            pending_type: ty.as_u32(),
            ordered_type,
            waiting_for_predecessor,
            data: retained,
            pending_destinations,
            tracked_destinations,
            last_send_ms: now_ms,
            retries: 0,
            queued: false,
        }
        .try_box()?;
        Self::remember_end_to_end_reliable_tx_locked(&mut st, packet_id);
        st.end_to_end_reliable_tx.insert(packet_id, sent);
        Ok(!waiting_for_predecessor)
    }

    #[cfg(feature = "std")]
    /// An urgent-class item (see [`crate::set_type_scheduling_class`]) or any
    /// type named `ABORT`.
    pub(super) fn is_urgent_item(data: &RouterItem) -> bool {
        Self::item_data_type(data)
            .is_ok_and(|ty| crate::type_is_urgent(ty) || *ty.as_str() == *"ABORT")
    }

    // Select at most one in-flight packet per ordered type. Waiting messages
    // share the existing bounded pending window, not an unbounded extra queue.
    /// Completes one pending end-to-end reliable send this router originated
    /// when the application holds other proof of delivery (a board's
    /// BOARD_STATE_STATUS reply to a BOARD_RECOVERY_REQUEST). Its retries stop
    /// and ordered successors are released; copies already handed to a
    /// transport still go out. Urgent types (ABORT, see
    /// [`crate::set_type_scheduling_class`]) and any type named `ABORT` are
    /// never completed this way: `Err(PermissionDenied)`, nothing changes.
    /// `Ok(false)` when nothing was pending under that id.
    pub fn complete_reliable(&self, packet_id: u64) -> TelemetryResult<bool> {
        let ty = {
            let st = self.state.lock();
            match st.end_to_end_reliable_tx.get(&packet_id) {
                None => return Ok(false),
                Some(sent) => Self::item_data_type(&sent.data)?,
            }
        };
        if crate::type_is_urgent(ty) || *ty.as_str() == *"ABORT" {
            return Err(TelemetryError::PermissionDenied);
        }
        let removed = self
            .state
            .lock()
            .end_to_end_reliable_tx
            .remove(&packet_id)
            .is_some();
        if removed {
            self.release_ordered_successors()?;
        }
        Ok(removed)
    }
}
