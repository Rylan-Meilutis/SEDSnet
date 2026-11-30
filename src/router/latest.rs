//! Opt-in replacement of never-encoded canonical egress samples.
use super::*;
use core::cmp::Ordering;
pub(super) fn managed_turn_item(
    queued: &TxQueued,
    side: Option<RouterSideId>,
    max_frame_bytes: usize,
) -> bool {
    let RouterTxItem::ToSide { dst, data, .. } = &queued.item else {
        return false;
    };
    Some(*dst) == side
        && (matches!(data, RouterItem::Packet(packet)
        if packet.wire_shape().is_none() && packet.wire_target_senders().is_empty()
                && Router::canonical_catalog_stream(packet, max_frame_bytes))
            || queued.disposable & (TX_LATEST_PENDING | TX_LATEST_TURN) != 0)
}

#[derive(Clone)]
enum Endpoints<'a> {
    Packet(core::iter::Copied<core::slice::Iter<'a, DataEndpoint>>),
    Packed(wire_format::RoutingEndpointIter<'a>),
}
impl Iterator for Endpoints<'_> {
    type Item = DataEndpoint;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Packet(iter) => iter.next(),
            Self::Packed(iter) => iter.next(),
        }
    }
}
enum View<'a> {
    Packet(&'a Packet),
    Packed(wire_format::RoutingFrameInfo<'a>),
}
impl View<'_> {
    fn ty(&self) -> DataType {
        match self {
            Self::Packet(p) => p.data_type(),
            Self::Packed(p) => p.envelope.ty,
        }
    }
    fn source(&self) -> u32 {
        match self {
            Self::Packet(p) => sender_address_u32(p.sender()),
            Self::Packed(p) => p.envelope.source_address,
        }
    }
    #[cfg(test)]
    fn timestamp(&self) -> u64 {
        match self {
            Self::Packet(p) => p.timestamp(),
            Self::Packed(p) => p.envelope.timestamp_ms,
        }
    }
    /// Source order across network time steps: the time epoch first.
    fn stamp(&self) -> (u16, u64) {
        match self {
            Self::Packet(p) => (p.time_epoch(), p.timestamp()),
            Self::Packed(p) => (p.envelope.time_epoch, p.envelope.timestamp_ms),
        }
    }
    fn endpoints(&self) -> Endpoints<'_> {
        match self {
            Self::Packet(p) => Endpoints::Packet(p.endpoints().iter().copied()),
            Self::Packed(p) => Endpoints::Packed(p.envelope.endpoints()),
        }
    }
}
fn with_view<R>(data: &RouterItem, inspect: impl FnOnce(View<'_>) -> R) -> Option<R> {
    match data {
        RouterItem::Packet(packet) => {
            if packet.validate().is_err()
                || packet.wire_shape().is_some()
                || !packet.wire_target_senders().is_empty()
            {
                return None;
            }
            Some(inspect(View::Packet(packet)))
        }
        RouterItem::Packed(bytes) => crate::shared_bytes::with_slice(bytes, |raw| {
            // Compressed/encrypted or contract-bearing owners may already have
            // codec/receipt obligations; they are deliberately never replaceable.
            // A contract carrying only the time epoch is checked by the peek.
            if raw.first().is_none_or(|flags| flags & 0x11 != 0) {
                return None;
            }
            let frame = wire_format::peek_latest_plain_frame_info(raw).ok()?;
            if frame.envelope.is_reliable || frame.reliable.is_some() {
                return None;
            }
            Some(inspect(View::Packed(frame)))
        })
        .ok()
        .flatten(),
    }
}
fn same_endpoints(a: Endpoints<'_>, b: Endpoints<'_>) -> bool {
    a.clone().count() == b.clone().count()
        && a.clone().all(|endpoint| {
            a.clone().filter(|value| *value == endpoint).count()
                == b.clone().filter(|value| *value == endpoint).count()
        })
}
impl RouterInner {
    pub(super) fn latest_side(&self) -> Option<RouterSideId> {
        let encoded = self.tx_policy_flags >> 1;
        (encoded != 0).then(|| usize::from(encoded - 1))
    }
    pub(super) fn latest_data_eligible(&self, data: &RouterItem, priority: u8) -> bool {
        if priority >= 200 {
            return false;
        }
        with_view(data, |view| {
            let ty = view.ty();
            !is_internal_control_type(ty)
                && ty != DataType::P2pMessage
                && !self.is_managed_variable(ty.as_u32())
                && crate::config::try_get_message_meta(ty).is_some_and(|meta| {
                    meta.reliable == crate::ReliableMode::None
                        && meta.element.message_type() == crate::MessageClass::Data
                        && crate::transport_priority(ty) < 200
                })
        })
        .unwrap_or(false)
    }
    pub(super) fn latest_entry_eligible(&self, item: &TxQueued) -> bool {
        if item.delivery_state != QueuedDelivery::Untracked
            || item.retry_after_ms != 0
            || item.deferred_since_ms != 0
            || !item.ignore_local
        {
            return false;
        }
        let RouterTxItem::ToSide { dst, data, .. } = &item.item else {
            return false;
        };
        self.latest_side() == Some(*dst) && self.latest_data_eligible(data, item.priority)
    }
    pub(super) fn canonical_catalog_owner(&self, queued: &TxQueued) -> bool {
        let RouterTxItem::ToSide {
            dst,
            data: RouterItem::Packet(packet),
            ..
        } = &queued.item
        else {
            return false;
        };
        let Some(side) = self.sides.get(*dst).and_then(Option::as_ref) else {
            return false;
        };
        !side.opts.reliable_enabled
            && side.opts.max_frame_bytes > crate::side_transport::SIDE_TRANSPORT_CHUNK_OVERHEAD
            && matches!(
                side.tx_handler,
                RouterTxHandlerFn::Packed(_) | RouterTxHandlerFn::PackedWithPriority(_)
            )
            && packet.wire_shape().is_none()
            && packet.wire_target_senders().is_empty()
            && Router::canonical_catalog_stream(packet, side.opts.max_frame_bytes)
    }
    fn independently_streaming_catalog(&self, queued: &TxQueued, _now_ms: u64) -> bool {
        self.canonical_catalog_owner(queued)
    }
    pub(super) fn clear_canonical_turn_flags(&mut self) {
        for i in 0..self.transmit_queue.len() {
            self.transmit_queue
                .update_metadata(i, |q| q.disposable &= !(TX_CANONICAL_TURN | TX_LATEST_TURN));
        }
        for side in self.side_transport.values_mut() {
            if let Some(progress) = side.tx_chunk_progress.as_mut() {
                progress.clear_latest_owner();
            }
        }
    }
    pub(super) fn latest_dispatch_tag(&self, queued: &TxQueued) -> u8 {
        let Some(side) = self.latest_side() else {
            return 0;
        };
        if !matches!(&queued.item, RouterTxItem::ToSide { dst, .. } if *dst == side) {
            return 0;
        }
        let kind = match self.latest_turn_phase {
            3 if queued.disposable & TX_CANONICAL_OWED != 0
                && self.canonical_catalog_owner(queued) =>
            {
                1
            }
            4 if queued.disposable & TX_LATEST_TURN != 0 => 2,
            _ => 0,
        };
        if kind == 0 { 0 } else { side as u8 + 1 }
    }
    fn canonical_cursor_available(&self, queued: &TxQueued, now_ms: u64) -> bool {
        let RouterTxItem::ToSide {
            dst,
            data: RouterItem::Packet(packet),
            ..
        } = &queued.item
        else {
            return false;
        };
        let Some(progress) = self
            .side_transport
            .get(dst)
            .and_then(|side| side.tx_chunk_progress.as_ref())
        else {
            return true;
        };
        // Keep one of the existing cursors available for late fragmented
        // reports or protected control. Existing catalog cursors still resume.
        if progress.available_slots(now_ms) >= 2 {
            return true;
        }
        let Some(side) = self.sides.get(*dst).and_then(Option::as_ref) else {
            return false;
        };
        packet.scoped_packet_id().is_ok_and(|id| {
            progress.has_live_key(
                crate::side_transport::canonical_packet_progress_key(id, side.opts.max_frame_bytes),
                now_ms,
            )
        })
    }

    pub(super) fn latest_turn_selection(
        &mut self,
        fresh_allowed: bool,
        now_ms: u64,
    ) -> Option<usize> {
        let side = self.latest_side()?;
        // Callback ownership is still outside the queue; a nested dispatcher
        // cannot transfer its reserved turn to a different owned item.
        if self.latest_turn_phase >= 3 {
            return Some(usize::MAX);
        }
        // A report that has already entered encoding is one immutable history
        // owner, including every remaining fragment after partial admission.
        let owned_latest = self.transmit_queue.iter().position(|q| {
            q.disposable & TX_LATEST_TURN != 0
                && matches!(&q.item, RouterTxItem::ToSide { dst, .. } if *dst == side)
        });
        let latest_capacity_blocked = self
            .side_transport
            .get(&side)
            .and_then(|state| state.tx_chunk_progress.as_ref())
            .is_some_and(|progress| {
                !progress.has_available_slot(now_ms) && !progress.has_live_latest_owner(now_ms)
            });
        if let Some(owner) = owned_latest
            && !latest_capacity_blocked
        {
            return Some(owner);
        }
        // Retain a report waiting for its first cursor while live
        // independent or protected continuations make space available.
        let is_side =
            |q: &TxQueued| matches!(&q.item, RouterTxItem::ToSide { dst, .. } if *dst == side);
        let first = self
            .transmit_queue
            .iter()
            .position(|q| is_side(q) && self.canonical_catalog_owner(q));
        let Some(_first) = first else {
            self.latest_turn_phase = 0;
            self.latest_turn_credit = 0;
            return None;
        };
        if self.latest_turn_credit > 0
            && let Some(fresh) = self
                .transmit_queue
                .iter()
                .enumerate()
                .find_map(|(index, q)| {
                    let RouterTxItem::ToSide { dst, data, .. } = &q.item else {
                        return None;
                    };
                    (Some(index) != owned_latest
                        && *dst == side
                        && self.latest_data_eligible(data, q.priority)
                        && (fresh_allowed || q.disposable & TX_HISTORY_OWNED != 0))
                        .then_some(index)
                })
        {
            return Some(fresh);
        }
        let Some(first_ready) = self.transmit_queue.iter().position(|q| {
            is_side(q)
                && self.canonical_catalog_owner(q)
                && self.canonical_cursor_available(q, now_ms)
        }) else {
            // Every physical cursor belongs to other live work. Keep the new
            // owner queued; controls and non-managed continuations may proceed.
            return Some(usize::MAX);
        };
        let owed = self.transmit_queue.iter().position(|q| {
            is_side(q)
                && self.canonical_catalog_owner(q)
                && q.disposable & TX_CANONICAL_OWED != 0
                && self.canonical_cursor_available(q, now_ms)
        });
        let selected = if let Some(owed) = owed {
            owed
        } else {
            if let Some(index) = self.transmit_queue.iter().position(|q| {
                is_side(q)
                    && self.canonical_catalog_owner(q)
                    && q.disposable & TX_CANONICAL_SERVED == 0
                    && self.canonical_cursor_available(q, now_ms)
            }) {
                index
            } else {
                for i in 0..self.transmit_queue.len() {
                    self.transmit_queue
                        .update_metadata(i, |q| q.disposable &= !TX_CANONICAL_SERVED);
                }
                first_ready
            }
        };
        self.transmit_queue
            .update_metadata(selected, |q| q.disposable |= TX_CANONICAL_OWED);
        self.latest_turn_phase = 1;
        Some(selected)
    }

    // A refused/partial owner must finish before another fresh report can
    // advance this side's encoding history. Controls and other sides bypass it.
    pub(super) fn latest_blocked_side(&self, now_ms: u64) -> Option<RouterSideId> {
        let side = self.latest_side()?;
        let partial = self.side_transport.get(&side).is_some_and(|state| {
            state
                .tx_chunk_progress
                .as_ref()
                .is_some_and(|progress| progress.blocks_latest())
        });
        (partial
            || self.transmit_queue.iter().any(|queued| {
                queued.disposable & TX_HISTORY_OWNED != 0
                    && matches!(&queued.item, RouterTxItem::ToSide { dst, .. } if *dst == side)
                    && !self.independently_streaming_catalog(queued, now_ms)
            }))
        .then_some(side)
    }

    #[inline(never)]
    pub(super) fn replace_latest_pending(
        &mut self,
        incoming: &mut TxQueued,
    ) -> TelemetryResult<bool> {
        if !self.latest_entry_eligible(incoming) {
            return Ok(false);
        }
        let RouterTxItem::ToSide {
            dst,
            data: new_data,
            ..
        } = &incoming.item
        else {
            return Ok(false);
        };
        let found = self
            .transmit_queue
            .iter()
            .enumerate()
            .find_map(|(index, old)| {
                if old.disposable & (TX_DISPOSABLE | TX_LATEST_PENDING)
                    != (TX_DISPOSABLE | TX_LATEST_PENDING)
                    || old.priority != incoming.priority
                    || !self.latest_entry_eligible(old)
                {
                    return None;
                }
                let RouterTxItem::ToSide {
                    dst: old_dst,
                    data: old_data,
                    ..
                } = &old.item
                else {
                    return None;
                };
                if old_dst != dst {
                    return None;
                }
                with_view(new_data, |new_view| {
                    with_view(old_data, |old_view| {
                        (new_view.ty() == old_view.ty()
                            && new_view.source() == old_view.source()
                            && same_endpoints(new_view.endpoints(), old_view.endpoints()))
                        .then(|| (index, new_view.stamp().cmp(&old_view.stamp())))
                    })
                    .flatten()
                })
                .flatten()
            });
        let Some((index, order)) = found else {
            return Ok(false);
        };
        if order == Ordering::Less {
            return Ok(true);
        }
        // Fallible parking and both byte-budget checks precede replacement.
        // Failure preserves the old accepted sample and all control owners.
        #[cfg(feature = "compact-packet-store")]
        incoming.park_for_queue()?;
        let old_cost = self
            .transmit_queue
            .get(index)
            .ok_or(TelemetryError::BadArg)?
            .byte_cost();
        let cost = incoming.byte_cost();
        if self
            .shared_queue_bytes_used()
            .saturating_sub(old_cost)
            .saturating_add(cost)
            > self.memory.max_queue_budget
        {
            return Err(TelemetryError::Io("latest sample exceeds shared budget"));
        }
        self.transmit_queue
            .update_admitted(index, cost, |old| core::mem::swap(old, incoming))?;
        Ok(true)
    }
}

impl Router {
    #[inline(never)]
    pub(super) fn queue_latest_egress(
        &self,
        side: RouterSideId,
        src: Option<RouterSideId>,
        data: &RouterItem,
    ) -> TelemetryResult<bool> {
        if self.state.lock().latest_side() != Some(side) {
            return Ok(false);
        }
        self.enqueue_latest_egress(side, src, data)
    }
    #[inline(never)]
    fn enqueue_latest_egress(
        &self,
        side: RouterSideId,
        src: Option<RouterSideId>,
        data: &RouterItem,
    ) -> TelemetryResult<bool> {
        let mut st = self.state.lock();
        if st.latest_side() != Some(side) {
            return Ok(false);
        }
        let priority = Self::router_item_priority(data)?;
        if !st.latest_data_eligible(data, priority) {
            return Ok(false);
        }
        st.push_transmit(TxQueued {
            disposable: TX_DISPOSABLE | TX_LATEST_PENDING,
            item: RouterTxItem::ToSide {
                src,
                dst: side,
                data: data.clone(),
            },
            ignore_local: true,
            priority,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: 0,
            deferred_since_ms: 0,
            retry_after_ms: 0,
        })?;
        Ok(true)
    }
}

#[cfg(all(test, feature = "std"))]
mod tests;
