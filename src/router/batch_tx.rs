//! Delta batching on side egress (`batch-delta`).
//!
//! The router, not the application, batches: a data frame bound for a side
//! whose every live peer advertises `LINK_CAPABILITY_BATCH_DELTA` joins that
//! side's pending batch instead of going out alone. The batch goes out when
//! the next frame would not fit (`batch_max_bytes`, the side's
//! `max_frame_bytes`, 64 items), when its oldest frame has waited
//! `batch_max_delay_ms`, or when the application calls
//! [`Router::flush_side_batches`]. A batch of one frame goes out as that
//! frame, through the side's usual encoding.
//!
//! Never batched, so never delayed: frames at or above
//! `batch_bypass_priority` (acks, discovery, time sync, urgent types such as
//! ABORT, and commands with a high schema priority), frames of ordered
//! reliable types, frames of a latest-value turn, sealed frames and frames
//! too large for a batch. Those
//! go out at once; the pending batch keeps waiting, except that a frame of a
//! batched type that cannot join flushes the batch first so that its type's
//! order is kept.
//!
//! Every item stays a complete canonical frame: hop sequences, acks,
//! retransmissions and duplicate suppression work per item exactly as for
//! frames sent alone. A relay unpacks a received batch into its frames and
//! batches again on each egress side under that side's negotiation.

use super::*;
use crate::wire_bundle::batch::{
    BatchOptions, BatchWriter, MAX_BATCH_ITEMS, MAX_BATCH_RAW, OuterCodec,
};
use core::sync::atomic::Ordering;

/// Smallest useful room left for one more item; below it a batch goes out
/// without waiting for its delay.
const MIN_ITEM_ROOM: usize = 6;

/// One side's batch waiting to go out.
pub(super) struct PendingBatch {
    writer: BatchWriter,
    /// When the oldest item joined.
    first_ms: u64,
    /// The first item and its type, sent alone when nothing else joined.
    single: Option<(crate::SharedBytes, DataType)>,
    /// Highest item priority, handed to priority-aware side callbacks.
    priority: u8,
    budget: usize,
    lz: bool,
    zstd: bool,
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
        (0, 0) => MAX_BATCH_RAW,
        (0, s) => s,
        (c, 0) => c,
        (c, s) => c.min(s),
    };
    budget.min(MAX_BATCH_RAW)
}

impl Router {
    /// Whether a frame of `priority` bound for this side may wait in its
    /// batch: batching is on, the frame is not a bypass frame, and every
    /// live peer of the side decodes batches (or a batch already waits).
    /// Cheap; decided before the frame is encoded for the side.
    pub(super) fn batch_wanted(
        &self,
        admission: &SideTxAdmission<'_>,
        ty: DataType,
        priority: u8,
        service: EgressService,
    ) -> bool {
        if crate::config::runtime_batch_max_delay_ms() == 0
            || u32::from(priority) >= crate::config::runtime_batch_bypass_priority()
            // Ordered streams (commands among them) never wait: their
            // order and pacing stay exactly as without batching.
            || matches!(reliable_mode(ty), crate::ReliableMode::Ordered)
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
        self.batch_or_offer_flagged(admission, handler, frame, offer, admitted)
            .0
    }

    /// [`Self::batch_or_offer`], also telling whether the frame joined a
    /// batch (it then leaves up to `batch_max_delay_ms` later).
    pub(super) fn batch_or_offer_flagged(
        &self,
        admission: &SideTxAdmission<'_>,
        handler: &RouterTxHandlerFn,
        frame: crate::SharedBytes,
        offer: PackedFrameOffer,
        admitted: &mut bool,
    ) -> (PackedFrameOutcome, bool) {
        let len = frame.len();
        let outcome = match self.batch_offer(admission, handler, &frame, offer.ty, offer.priority) {
            Ok(true) => {
                *admitted = true;
                return (
                    PackedFrameOutcome {
                        result: Ok(()),
                        attempts_total: 1,
                        sent_bytes: len,
                    },
                    true,
                );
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
        };
        (outcome, false)
    }

    /// Offer a canonical frame to `side`'s batch. `Ok(true)`: it joined (it
    /// counts as handed to the side). `Ok(false)`: send it as usual now.
    /// An error is the side callback's refusal while flushing; the frame
    /// was not taken and the caller retries it like any refused frame.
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
            let Some((lz, zstd)) = batch_link_locked(&st, side, now) else {
                let pending = st.batch_tx.contains_key(&side);
                drop(st);
                if pending {
                    self.batch_flush_side(admission, handler)?;
                }
                return Ok(false);
            };
            let pending = st.batch_tx.entry(side).or_insert_with(|| PendingBatch {
                writer: BatchWriter::new(BatchOptions {
                    codec: OuterCodec::None,
                    group_crc: false,
                    max_raw_bytes: budget,
                }),
                first_ms: now,
                single: None,
                priority: 0,
                budget,
                lz,
                zstd,
            });
            pending.lz = lz;
            pending.zstd = zstd;
            match pending.writer.try_push(frame) {
                Ok(true) => {
                    if pending.writer.count() == 1 {
                        pending.first_ms = now;
                        pending.single = Some((frame.clone(), ty));
                    }
                    pending.priority = pending.priority.max(priority);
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
                    self.batch_flush_side(admission, handler)?;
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
                        self.batch_flush_side(admission, handler)?;
                    }
                    return Ok(false);
                }
            }
        }
        Ok(false)
    }

    /// Send `side`'s pending batch now. A refusal keeps it pending.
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
        let mut st = self.state.lock();
        if result.is_err() && !st.batch_tx.contains_key(&side) {
            st.batch_tx.insert(side, pending);
        }
        self.batch_pending
            .store(!st.batch_tx.is_empty(), Ordering::Relaxed);
        result
    }

    fn batch_send(
        &self,
        admission: &SideTxAdmission<'_>,
        handler: &RouterTxHandlerFn,
        pending: &PendingBatch,
    ) -> TelemetryResult<()> {
        let side = admission.side;
        let count = pending.writer.count();
        if count == 1
            && let Some((frame, ty)) = &pending.single
        {
            let frames =
                self.encode_side_transport_frames(side, admission.opts.clone(), frame.clone())?;
            let mut admitted = false;
            return self
                .offer_packed_side_frames(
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
                .result;
        }
        let zstd_min = crate::config::runtime_batch_zstd_min_items();
        let codec = if pending.zstd && zstd_min != 0 && count >= zstd_min {
            OuterCodec::Zstd
        } else if pending.lz {
            OuterCodec::LzLite
        } else {
            OuterCodec::None
        };
        let bytes = pending.writer.encode(codec).ok_or(TelemetryError::BadArg)?;
        match self.retry_with_attempts(runtime_max_handler_retries(), &|| {
            self.packed_handler_call(
                side,
                handler,
                &bytes,
                pending.priority,
                EgressService::default(),
            )
        }) {
            Ok(_) => Ok(()),
            Err((err, _)) => Err(err),
        }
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
}
