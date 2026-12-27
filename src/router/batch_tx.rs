//! Delta batching on side egress (`batch-delta`).
//!
//! The router, not the application, batches: a data frame bound for a side
//! whose every live peer advertises `LINK_CAPABILITY_BATCH_DELTA` joins that
//! side's pending batch instead of going out alone. The batch goes out when
//! the next frame would not fit (`batch_max_bytes`, the side's
//! `max_frame_bytes`, 64 items), when its oldest frame has waited
//! `batch_max_delay_ms` (after the queued frames of the same service pass),
//! or when the application calls [`Router::flush_side_batches`]. A batch of
//! one frame goes out as that frame, through the side's usual encoding.
//!
//! Never batched, so never delayed, whatever the application configured:
//! frames of reliable types (ordered or unordered), frames of `Error`-class
//! types or of a type named `ABORT`, frames of command types (schema
//! priority at least [`crate::config::COMMAND_SCHEMA_PRIORITY`] or a name
//! ending in `_COMMAND`), frames of urgent types
//! ([`crate::set_type_scheduling_class`]), frames at or above
//! `batch_bypass_priority` (acks, discovery, time sync), frames carrying a
//! reliable header, frames of a latest-value turn, sealed frames and frames
//! too large for a batch. Those go out at once; the pending batch keeps
//! waiting, except that a frame whose type already waits in the batch
//! flushes the batch first, so a type's frames keep their order.
//!
//! Items stay complete canonical frames, so a receiver's duplicate
//! suppression works per item. A relay unpacks a received batch into its
//! frames and batches again on each egress side under that side's
//! negotiation. Batches never use the node table, which is not negotiated.
//! A router dropped with batches pending drops them: call
//! [`Router::flush_side_batches`] before shutting down.

use super::*;
use crate::wire_bundle::batch::{
    BatchOptions, BatchWriter, MAX_BATCH_ITEMS, MAX_BATCH_RAW, OuterCodec,
};
use core::sync::atomic::Ordering;

/// The refusal a frame gets when it must wait for a batch the side has not
/// taken yet: transient, so the frame is retried like any refused frame.
const BATCH_BUSY: TelemetryError = TelemetryError::Io("side tx busy");

/// Smallest useful room left for one more item; below it a batch goes out
/// without waiting for its delay.
const MIN_ITEM_ROOM: usize = 6;

/// One side's batch waiting to go out.
pub(super) struct PendingBatch {
    writer: BatchWriter,
    /// When the oldest item joined.
    first_ms: u64,
    /// The items in order, sent alone when only one joined or when the
    /// side's peers no longer take batches.
    frames: Vec<(crate::SharedBytes, DataType)>,
    /// Highest item priority, handed to priority-aware side callbacks.
    priority: u8,
    budget: usize,
}

impl PendingBatch {
    fn new(budget: usize, now: u64) -> Self {
        Self {
            writer: BatchWriter::new(BatchOptions {
                codec: OuterCodec::None,
                group_crc: false,
                max_raw_bytes: budget,
                // The node table is not negotiated between peers.
                node_table: false,
                // Reliable types never batch (`batch_exempt_type`); the
                // writer refuses any reliable frame that got this far.
                refuse_reliable: true,
            }),
            first_ms: now,
            frames: Vec::new(),
            priority: 0,
            budget,
        }
    }

    /// The items from `from` on, as a batch of their own.
    fn rest(&self, from: usize) -> Self {
        let mut rest = Self::new(self.budget, self.first_ms);
        rest.priority = self.priority;
        for (frame, ty) in &self.frames[from..] {
            // Items of a batch that fitted fit again; one that does not is
            // still sent alone from `frames`.
            let _ = rest.writer.try_push(frame);
            rest.frames.push((frame.clone(), *ty));
        }
        rest
    }
}

/// A type whose frames never wait in a batch, whatever the configuration:
/// SEDSnet's own control types (acks, discovery, time sync, managed
/// variables), reliable types (their acks, retransmission timers and
/// round-trip samples assume the frame left when it was offered), safety
/// and command types by schema ([`crate::config::message_never_batches`])
/// and urgent types.
fn batch_exempt_type_uncached(ty: DataType) -> bool {
    is_internal_control_type(ty)
        || matches!(
            ty,
            DataType::ManagedVariableRequest
                | DataType::ManagedVariableValue
                | DataType::DiscoverySchema
                | DataType::DiscoverySchemaRequest
        )
        || crate::is_reliable_type(ty)
        || crate::type_is_urgent(ty)
        || crate::config::message_never_batches(ty)
}

/// The schema checks a cached "not exempt" answer is confirmed with, so a
/// stale entry (the cache keeps 15 bits of the schema generation) can only
/// err toward sending a frame at once: reliable and command types.
#[inline]
fn batch_exempt_by_delivery_meta(ty: DataType) -> bool {
    let (reliable, priority) = crate::config::message_delivery_meta(ty);
    !matches!(reliable, crate::ReliableMode::None)
        || priority >= crate::config::COMMAND_SCHEMA_PRIORITY
}

/// Exempt flags by type, so a frame costs one atomic load instead of a
/// schema lookup and a name compare. Slot word: `id << 16 | generation << 1
/// | exempt` for type ids below 65536 (others are looked up each time);
/// the schema generation (low 15 bits) retires entries when the schema or
/// the urgent table changes. A cached "exempt" is trusted; a cached "not
/// exempt" is confirmed against the type's delivery fields (one cached
/// lookup), so 32768 schema changes cannot make a reliable or command type
/// batch.
static EXEMPT_CACHE: [core::sync::atomic::AtomicU32; 32] =
    [const { core::sync::atomic::AtomicU32::new(u32::MAX) }; 32];

#[inline]
pub(super) fn batch_exempt_type(ty: DataType) -> bool {
    let Ok(id) = u16::try_from(ty.0) else {
        return batch_exempt_type_uncached(ty);
    };
    let generation = crate::config::schema_generation() & 0x7FFF;
    let tag = (u32::from(id) << 16) | (generation << 1);
    let slot = &EXEMPT_CACHE[usize::from(id) % EXEMPT_CACHE.len()];
    let word = slot.load(Ordering::Relaxed);
    if word != u32::MAX && word & !1 == tag {
        return word & 1 != 0 || batch_exempt_by_delivery_meta(ty);
    }
    let exempt = batch_exempt_type_uncached(ty);
    slot.store(tag | u32::from(exempt), Ordering::Relaxed);
    exempt
}

/// Store a cached "not exempt" for `ty` under the current generation, as
/// a stale entry 32768 schema changes old would look.
#[cfg(test)]
pub(super) fn cache_not_exempt_for_test(ty: DataType) {
    let id = u16::try_from(ty.0).expect("small test type id");
    let generation = crate::config::schema_generation() & 0x7FFF;
    EXEMPT_CACHE[usize::from(id) % EXEMPT_CACHE.len()]
        .store((u32::from(id) << 16) | (generation << 1), Ordering::Relaxed);
}

/// A type's bit in `Router::batch_types` (32 bits: no 64-bit atomics on
/// Cortex-M4).
#[inline]
fn type_bit(ty: DataType) -> u32 {
    1 << (ty.0 % 32)
}

/// Which outer codecs every live peer of a side decodes, or `None` when
/// a live peer cannot take batches (or the side has no known peer).
fn batch_link_locked(st: &RouterInner, side: RouterSideId, now: u64) -> Option<(bool, bool)> {
    let route = st.discovery_routes.get(&side)?;
    let (mut any, mut lz, mut zstd) = (false, true, true);
    for peer in route
        .announcers
        .values()
        .filter(|peer| peer.has_live_hop_local_evidence(now))
    {
        let flags = peer.link_capabilities?.flags;
        if flags & discovery::LINK_CAPABILITY_BATCH_DELTA == 0 {
            return None;
        }
        lz &= flags & discovery::LINK_CAPABILITY_BATCH_LZ != 0;
        zstd &= flags & discovery::LINK_CAPABILITY_BATCH_ZSTD != 0;
        any = true;
    }
    any.then_some((
        lz,
        zstd && cfg!(feature = "batch-zstd") && crate::zstd_codec::zstd_encode_capable(),
    ))
}

/// Largest batch frame for a side.
fn batch_budget(opts: &RouterSideOptions) -> usize {
    let cap = crate::config::runtime_batch_max_bytes();
    let side = opts.max_frame_bytes;
    let budget = match (cap, side) {
        // Neither limits it: the build default, not the 4 KiB maximum.
        (0, 0) => crate::config::BATCH_MAX_BYTES.max(MIN_ITEM_ROOM * 8),
        (0, s) => s,
        (c, 0) => c,
        (c, s) => c.min(s),
    };
    budget.min(MAX_BATCH_RAW)
}

impl Router {
    /// Whether a frame of `priority` bound for this side may wait in its
    /// batch: batching is on, neither the frame nor its type is exempt, and
    /// every live peer of the side decodes batches (or a batch already
    /// waits). Cheap; decided before the frame is encoded for the side.
    pub(super) fn batch_wanted(
        &self,
        admission: &SideTxAdmission<'_>,
        ty: DataType,
        priority: u8,
        service: EgressService,
    ) -> bool {
        if crate::config::runtime_batch_max_delay_ms() == 0
            // 255 and 254 (acks, discovery, time sync, boosted small
            // controls) never wait, whatever the setting.
            || u32::from(priority) >= crate::config::runtime_batch_bypass_priority().min(254)
            || batch_exempt_type(ty)
        {
            return false;
        }
        #[cfg(feature = "latest-value-egress")]
        if service.kind != 0 {
            return false;
        }
        let _ = service;
        #[cfg(feature = "compact-bundle")]
        if self.side_compact_bundle_active(admission.side) {
            return false;
        }
        let st = self.state.lock();
        st.batch_tx.contains_key(&admission.side)
            || batch_link_locked(&st, admission.side, self.clock.now_ms()).is_some()
    }

    /// Before a frame that does not join goes out alone: when frames of its
    /// type wait in the side's batch, send the batch first, so the type's
    /// frames keep their order (a per-frame priority boost or a
    /// latest-value turn can make one frame of a batched type skip the
    /// batch). A batch the side refuses makes the frame wait too.
    #[inline]
    pub(super) fn batch_before_direct(
        &self,
        admission: &SideTxAdmission<'_>,
        handler: &RouterTxHandlerFn,
        ty: DataType,
    ) -> TelemetryResult<()> {
        // One load when no frame of this type can be waiting.
        if self.batch_types.load(Ordering::Relaxed) & type_bit(ty) == 0 {
            return Ok(());
        }
        self.batch_flush_for_type(admission, handler, ty)
    }

    #[inline(never)]
    fn batch_flush_for_type(
        &self,
        admission: &SideTxAdmission<'_>,
        handler: &RouterTxHandlerFn,
        ty: DataType,
    ) -> TelemetryResult<()> {
        let waiting = self
            .state
            .lock()
            .batch_tx
            .get(&admission.side)
            .is_some_and(|p| p.frames.iter().any(|(_, t)| *t == ty));
        if waiting {
            self.batch_flush_side(admission, handler)
                .map_err(|_| BATCH_BUSY)?;
        }
        Ok(())
    }

    /// Put a canonical frame in its side's batch when it can join, else
    /// send it as usual: the outcome of either.
    pub(super) fn batch_or_offer(
        &self,
        admission: &SideTxAdmission<'_>,
        handler: &RouterTxHandlerFn,
        frame: crate::SharedBytes,
        offer: PackedFrameOffer,
        admitted: &mut bool,
    ) -> PackedFrameOutcome {
        let len = frame.len();
        match self.batch_offer(admission, handler, &frame, offer.ty, offer.priority) {
            Ok(true) => {
                *admitted = true;
                PackedFrameOutcome {
                    result: Ok(()),
                    attempts_total: 1,
                    sent_bytes: len,
                }
            }
            Ok(false) => {
                match self.encode_side_transport_frames(
                    admission.side,
                    admission.opts.clone(),
                    frame,
                ) {
                    Ok(frames) => {
                        self.offer_packed_side_frames(admission, handler, frames, offer, admitted)
                    }
                    Err(err) => PackedFrameOutcome {
                        result: Err(err),
                        attempts_total: 0,
                        sent_bytes: 0,
                    },
                }
            }
            Err(err) => PackedFrameOutcome {
                result: Err(err),
                attempts_total: 0,
                sent_bytes: 0,
            },
        }
    }

    /// Offer a canonical frame to `side`'s batch. `Ok(true)`: it joined (it
    /// counts as handed to the side). `Ok(false)`: send it as usual now.
    /// An error is transient: the batch ahead of the frame was refused, the
    /// frame was not taken and the caller retries it like any refused frame.
    fn batch_offer(
        &self,
        admission: &SideTxAdmission<'_>,
        handler: &RouterTxHandlerFn,
        frame: &crate::SharedBytes,
        ty: DataType,
        priority: u8,
    ) -> TelemetryResult<bool> {
        let side = admission.side;
        let budget = batch_budget(&admission.opts);
        // Items carry the payload encoding this side negotiated, as frames
        // sent alone do (applying it again later changes nothing).
        let frame =
            &self.payload_for_transport_side_at(side, frame.clone(), self.clock.now_ms())?;
        // Two rounds at most: a full batch is flushed once, then the frame
        // starts the next one or goes out alone.
        for _ in 0..2 {
            let now = self.clock.now_ms();
            let mut st = self.state.lock();
            if batch_link_locked(&st, side, now).is_none() {
                let pending = st.batch_tx.contains_key(&side);
                drop(st);
                if pending {
                    self.batch_flush_side(admission, handler)
                        .map_err(|_| BATCH_BUSY)?;
                }
                return Ok(false);
            }
            let pending = st
                .batch_tx
                .entry(side)
                .or_insert_with(|| PendingBatch::new(budget, now));
            match pending.writer.try_push(frame) {
                Ok(true) => {
                    if pending.frames.is_empty() {
                        pending.first_ms = now;
                    }
                    pending.frames.push((frame.clone(), ty));
                    pending.priority = pending.priority.max(priority);
                    self.batch_types.fetch_or(type_bit(ty), Ordering::Relaxed);
                    let full = pending.writer.count() >= MAX_BATCH_ITEMS
                        || pending.writer.raw_len() + MIN_ITEM_ROOM > pending.budget;
                    self.batch_pending.store(true, Ordering::Relaxed);
                    drop(st);
                    if full {
                        // The frame is in; a refused flush keeps the batch
                        // for the next service pass.
                        let _ = self.batch_flush_side(admission, handler);
                    }
                    return Ok(true);
                }
                Ok(false) if pending.writer.is_empty() => {
                    // Too large for any batch on this side.
                    st.batch_tx.remove(&side);
                    return Ok(false);
                }
                Ok(false) => {
                    drop(st);
                    self.batch_flush_side(admission, handler)
                        .map_err(|_| BATCH_BUSY)?;
                }
                Err(_) => {
                    // Sealed or otherwise not batchable: keep its type's
                    // order behind what is already waiting.
                    let empty = pending.writer.is_empty();
                    if empty {
                        st.batch_tx.remove(&side);
                    }
                    drop(st);
                    if !empty {
                        self.batch_flush_side(admission, handler)
                            .map_err(|_| BATCH_BUSY)?;
                    }
                    return Ok(false);
                }
            }
        }
        Ok(false)
    }

    /// Send `side`'s pending batch now. A transient refusal keeps what was
    /// not sent pending; any other error drops the batch and counts a
    /// handler failure per unsent item, as for frames sent alone.
    fn batch_flush_side(
        &self,
        admission: &SideTxAdmission<'_>,
        handler: &RouterTxHandlerFn,
    ) -> TelemetryResult<()> {
        let side = admission.side;
        let Some(pending) = self.state.lock().batch_tx.remove(&side) else {
            return Ok(());
        };
        let result = self.batch_send(admission, handler, &pending);
        if let Err((err, sent)) = &result {
            if Self::is_transient_tx_error(err) {
                let mut st = self.state.lock();
                // A batch that formed meanwhile is newer: keep this one only
                // when the slot is free.
                st.batch_tx.entry(side).or_insert_with(|| {
                    if *sent == 0 {
                        pending
                    } else {
                        pending.rest(*sent)
                    }
                });
            } else {
                for (_, ty) in &pending.frames[*sent..] {
                    self.note_side_tx_failure(side, *ty, 1);
                }
            }
        }
        let st = self.state.lock();
        self.batch_note_waiting_locked(&st);
        drop(st);
        result.map_err(|(err, _)| err)
    }

    /// Recompute the waiting flags from the batches left (under the lock).
    pub(super) fn batch_note_waiting_locked(&self, st: &RouterInner) {
        let types = st
            .batch_tx
            .values()
            .flat_map(|p| p.frames.iter())
            .fold(0u32, |bits, (_, ty)| bits | type_bit(*ty));
        self.batch_types.store(types, Ordering::Relaxed);
        self.batch_pending
            .store(!st.batch_tx.is_empty(), Ordering::Relaxed);
    }

    /// Send a batch: as one batch frame when every live peer still decodes
    /// batches, else its items one by one. The error says how many items
    /// left before it.
    fn batch_send(
        &self,
        admission: &SideTxAdmission<'_>,
        handler: &RouterTxHandlerFn,
        pending: &PendingBatch,
    ) -> Result<(), (TelemetryError, usize)> {
        let side = admission.side;
        let count = pending.frames.len();
        // Peers can change while a batch waits: decide at departure.
        let link = {
            let st = self.state.lock();
            batch_link_locked(&st, side, self.clock.now_ms())
        };
        let Some((lz, zstd)) = link.filter(|_| count > 1 && pending.writer.count() == count) else {
            for (i, (frame, ty)) in pending.frames.iter().enumerate() {
                let frames = self
                    .encode_side_transport_frames(side, admission.opts.clone(), frame.clone())
                    .map_err(|err| (err, i))?;
                let mut admitted = false;
                self.offer_packed_side_frames(
                    admission,
                    handler,
                    frames,
                    PackedFrameOffer {
                        ty: *ty,
                        priority: pending.priority,
                        service: EgressService::default(),
                    },
                    &mut admitted,
                )
                .result
                .map_err(|err| (err, i))?;
            }
            return Ok(());
        };
        let zstd_min = crate::config::runtime_batch_zstd_min_items();
        let codec = if zstd && zstd_min != 0 && count >= zstd_min {
            OuterCodec::Zstd
        } else if lz {
            OuterCodec::LzLite
        } else {
            OuterCodec::None
        };
        let bytes = pending
            .writer
            .encode(codec)
            .ok_or((TelemetryError::BadArg, 0))?;
        self.retry_with_attempts(runtime_max_handler_retries(), &|| {
            self.packed_handler_call(
                side,
                handler,
                &bytes,
                pending.priority,
                EgressService::default(),
            )
        })
        .map(|_| ())
        .map_err(|(err, _)| (err, 0))
    }

    /// Send batches whose oldest frame has waited the configured delay
    /// (called on every queue service pass; one load when none waits).
    #[inline(always)]
    pub(super) fn batch_flush_due(&self) {
        if self.batch_pending.load(Ordering::Relaxed) {
            self.batch_flush_matching(false);
        }
    }

    #[inline(never)]
    fn batch_flush_matching(&self, all: bool) {
        let now = self.clock.now_ms();
        let delay = u64::from(crate::config::runtime_batch_max_delay_ms());
        let due: Vec<RouterSideId> = {
            let st = self.state.lock();
            st.batch_tx
                .iter()
                .filter(|(_, p)| all || delay == 0 || now.saturating_sub(p.first_ms) >= delay)
                .map(|(side, _)| *side)
                .collect()
        };
        for side in due {
            // A side busy in another context keeps its batch for the next pass.
            if let Ok(admission) = self.admit_side_tx(side) {
                let handler = admission.handler.clone();
                let _ = self.batch_flush_side(&admission, &handler);
            }
        }
    }

    /// Send every side's pending delta batch now, whatever its age (for
    /// example before sleeping or shutting a link down). Batches a side
    /// callback refuses stay pending.
    pub fn flush_side_batches(&self) {
        if self.batch_pending.load(Ordering::Relaxed) {
            self.batch_flush_matching(true);
        }
    }

    /// Frames waiting in `side`'s delta batch.
    pub fn side_batch_pending(&self, side: RouterSideId) -> usize {
        self.state
            .lock()
            .batch_tx
            .get(&side)
            .map_or(0, |p| p.writer.count())
    }

    /// Milliseconds until the next pending batch is due (0 when one is due
    /// now), or `None` when no batch waits: how long a service loop may
    /// sleep before its next `process_*` call without delaying a batch.
    pub fn next_batch_deadline_ms(&self) -> Option<u64> {
        if !self.batch_pending.load(Ordering::Relaxed) {
            return None;
        }
        let now = self.clock.now_ms();
        let delay = u64::from(crate::config::runtime_batch_max_delay_ms());
        self.state
            .lock()
            .batch_tx
            .values()
            .map(|p| p.first_ms.saturating_add(delay).saturating_sub(now))
            .min()
    }
}
