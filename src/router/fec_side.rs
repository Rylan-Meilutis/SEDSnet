//! Per-side packet-level FEC (see [`crate::fec`]): repair frames after each
//! block a side sends, and recovery of lost frames from received repairs.
//!
//! FEC is hop by hop. Each side protects the frames it sends with its own
//! [`RouterSideOptions::fec`] parameters; a receiver rebuilds lost frames
//! before side decoding, so a relay forwards the rebuilt frame (re-protected
//! with the egress side's own parameters) and never forwards a repair.
//!
//! Sending: the TX hook adds each frame a packed side hands to its callback
//! to the side's open block and sends the block's repairs once it is full;
//! `periodic()` closes blocks past `flush_ms`. Hop-reliable retransmissions
//! are not protected (see `fec_replay_guard`). On a compact-bundle side the
//! air unit is the application's bundle, so the router does not protect the
//! canonical frames it hands the writer: the writer calls
//! [`Router::fec_protect_frame`] per written frame and
//! [`Router::fec_flush_side`] at the end of its turn.
//!
//! Receiving needs no configuration: a side keeps recent frames once its peer
//! sent a repair or advertised [`crate::discovery::LINK_CAPABILITY_FEC`]. A
//! side whose peers send neither costs one byte compare and one atomic load
//! per received frame.

use super::*;
#[cfg(feature = "fec")]
use crate::fec::{FecDecoder, FecEncoder, FecParams, FecStats, adapt_repairs, is_repair};
#[cfg(feature = "fec")]
use core::sync::atomic::{AtomicU32, Ordering};

/// Without the `fec` feature: nothing to clear.
#[cfg(not(feature = "fec"))]
pub(super) struct FecReplayGuard;

// Without the `fec` feature every hook is an inline no-op: no code, no state.
#[cfg(not(feature = "fec"))]
impl Router {
    #[inline(always)]
    pub(super) fn fec_side_added(&self, _st: &mut RouterInner, _side: RouterSideId) {}
    #[inline(always)]
    pub(super) fn fec_side_removed(&self, _st: &mut RouterInner, _side: RouterSideId) {}
    #[inline(always)]
    pub(super) fn fec_flush_due(&self) {}
    #[inline(always)]
    pub(super) fn fec_replay_guard(&self, _side: RouterSideId) -> FecReplayGuard {
        FecReplayGuard
    }
    #[inline(always)]
    pub(super) fn fec_note_peer_capabilities(
        &self,
        _st: &mut RouterInner,
        _side: RouterSideId,
        _flags: u32,
    ) {
    }
}

/// Which sides send or receive repairs, one bit per side id below 31; bit 31
/// stands for every side id from 31 up (the slow path then checks the side).
#[cfg(feature = "fec")]
#[derive(Debug, Default)]
pub(super) struct FecSideFlags {
    tx: AtomicU32,
    rx: AtomicU32,
}

#[cfg(feature = "fec")]
#[derive(Debug, Default)]
pub(super) struct FecSideState {
    enc: Option<FecEncoder>,
    dec: Option<FecDecoder>,
    loss_hint: Option<u16>,
    replaying: bool,
}

#[cfg(feature = "fec")]
#[inline(always)]
fn side_bit(side: RouterSideId) -> u32 {
    1u32 << side.min(31)
}

/// Clears the side's "hop-reliable replay in progress" mark when dropped.
#[cfg(feature = "fec")]
pub(super) struct FecReplayGuard<'a> {
    router: &'a Router,
    side: RouterSideId,
}

#[cfg(feature = "fec")]
impl Drop for FecReplayGuard<'_> {
    #[inline(never)]
    fn drop(&mut self) {
        if let Some(state) = self.router.state.lock().fec.get_mut(&self.side) {
            state.replaying = false;
        }
    }
}

/// Repairs collected under the router lock and sent after it is released.
#[cfg(feature = "fec")]
type Repairs = Vec<Vec<u8>>;

#[cfg(feature = "fec")]
impl FecSideState {
    fn decoder(&mut self, window: u8) -> &mut FecDecoder {
        self.dec.get_or_insert_with(|| FecDecoder::new(window))
    }

    /// Add `frame` to the open block; repairs of a full or overdue block go
    /// to `out`.
    fn protect(
        &mut self,
        params: FecParams,
        frame: &[u8],
        now: u64,
        max_frame: usize,
        out: &mut Repairs,
    ) {
        let loss = self
            .loss_hint
            .or_else(|| self.dec.as_ref().and_then(FecDecoder::loss_permille));
        let enc = self.enc.get_or_insert_with(|| FecEncoder::new(params));
        let mut emit = |enc: &mut FecEncoder| {
            let _ = enc.emit_repairs_split(max_frame, |b| {
                out.push(b.to_vec());
                Ok::<(), ()>(())
            });
        };
        if enc.due(now) {
            emit(enc);
        }
        if params.adaptive && enc.pending() == 0 {
            enc.set_active_repairs(adapt_repairs(params.r, enc.active_repairs(), loss));
        }
        if enc.protect(frame, now) {
            emit(enc);
        }
    }

    fn flush(&mut self, now: u64, force: bool, max_frame: usize, out: &mut Repairs) {
        if let Some(enc) = self.enc.as_mut()
            && (force || enc.due(now))
        {
            let _ = enc.emit_repairs_split(max_frame, |b| {
                out.push(b.to_vec());
                Ok::<(), ()>(())
            });
        }
    }

    fn stats(&self) -> FecStats {
        let tx = self.enc.as_ref().map(FecEncoder::stats).unwrap_or_default();
        let rx = self.dec.as_ref().map(FecDecoder::stats).unwrap_or_default();
        FecStats {
            repair_frames_received: rx.repair_frames_received,
            recovered_frames: rx.recovered_frames,
            unrecoverable_blocks: rx.unrecoverable_blocks,
            loss_permille: self.loss_hint.unwrap_or(rx.loss_permille),
            ..tx
        }
    }
}

#[cfg(feature = "fec")]
impl Router {
    #[inline(never)]
    fn fec_refresh_flags(&self, st: &RouterInner, side: RouterSideId) {
        let high = |pred: &dyn Fn(RouterSideId) -> bool| (31..st.sides.len()).any(pred);
        let sends = |id: RouterSideId| {
            st.sides
                .get(id)
                .and_then(Option::as_ref)
                .is_some_and(|s| s.opts.fec.sends_repairs() && s.opts.fec.validate())
        };
        let receives = |id: RouterSideId| st.fec.get(&id).is_some_and(|s| s.dec.is_some());
        let bit = side_bit(side);
        let (tx, rx) = if side >= 31 {
            (high(&sends), high(&receives))
        } else {
            (sends(side), receives(side))
        };
        let set = |flags: &AtomicU32, on: bool| {
            if on {
                flags.fetch_or(bit, Ordering::Relaxed);
            } else {
                flags.fetch_and(!bit, Ordering::Relaxed);
            }
        };
        set(&self.fec_flags.tx, tx);
        set(&self.fec_flags.rx, rx);
    }

    /// A side was registered (its id may be reused): fresh FEC state.
    #[inline(never)]
    pub(super) fn fec_side_added(&self, st: &mut RouterInner, side: RouterSideId) {
        st.fec.remove(&side);
        self.fec_refresh_flags(st, side);
    }

    /// A side was removed: drop its FEC state.
    #[inline(never)]
    pub(super) fn fec_side_removed(&self, st: &mut RouterInner, side: RouterSideId) {
        st.fec.remove(&side);
        self.fec_refresh_flags(st, side);
    }

    /// Discovery heard a peer on `side`: arm the receiver before the first
    /// repair when the peer sends repairs.
    #[inline(always)]
    pub(super) fn fec_note_peer_capabilities(
        &self,
        st: &mut RouterInner,
        side: RouterSideId,
        flags: u32,
    ) {
        if flags & crate::discovery::LINK_CAPABILITY_FEC != 0 {
            self.fec_arm_rx(st, side);
        }
    }

    #[inline(never)]
    fn fec_arm_rx(&self, st: &mut RouterInner, side: RouterSideId) {
        if st.fec.get(&side).is_some_and(|s| s.dec.is_some()) {
            return;
        }
        let Ok(window) = Self::side_ref(st, side).map(|s| s.opts.fec.window) else {
            return;
        };
        st.fec.entry(side).or_default().decoder(window);
        self.fec_refresh_flags(st, side);
    }

    /// Mark the hop-reliable replay about to be sent on `side`: its frames
    /// are not protected. The side's TX admission is held for the replay, so
    /// no other frame is sent on the side meanwhile.
    ///
    /// Policy: retransmissions are not protected. In the loss simulation
    /// (`examples/fec_sim.rs`, radio k = 2, r = 1) protecting them raised p95
    /// latency at 5 % loss (98 -> 141 ms) for no fewer retransmissions, and
    /// at 50 % loss the extra airtime saturated the link (p50 0.4 -> 103 s).
    #[inline(always)]
    pub(super) fn fec_replay_guard(&self, side: RouterSideId) -> Option<FecReplayGuard<'_>> {
        if self.fec_flags.tx.load(Ordering::Relaxed) & side_bit(side) == 0 {
            return None;
        }
        self.fec_replay_mark(side)
    }

    #[inline(never)]
    fn fec_replay_mark(&self, side: RouterSideId) -> Option<FecReplayGuard<'_>> {
        self.state.lock().fec.entry(side).or_default().replaying = true;
        Some(FecReplayGuard { router: self, side })
    }

    /// A frame left on `side`: add it to the side's open block and send the
    /// block's repairs once it is full.
    #[inline(always)]
    pub(super) fn fec_after_tx(
        &self,
        side: RouterSideId,
        handler: &RouterTxHandlerFn,
        bytes: &[u8],
        priority: u8,
    ) {
        if self.fec_flags.tx.load(Ordering::Relaxed) & side_bit(side) != 0 {
            self.fec_after_tx_slow(side, handler, bytes, priority);
        }
    }

    #[inline(never)]
    fn fec_after_tx_slow(
        &self,
        side: RouterSideId,
        handler: &RouterTxHandlerFn,
        bytes: &[u8],
        priority: u8,
    ) {
        if is_repair(bytes) {
            return;
        }
        let now = self.clock.now_ms();
        let mut repairs = Repairs::new();
        {
            let mut st = self.state.lock();
            let Ok(opts) = Self::side_ref(&st, side).map(|s| &s.opts) else {
                return;
            };
            // Bundle sides: the application's writer protects what it sends.
            if !opts.fec.sends_repairs() || opts.compact_bundle {
                return;
            }
            let (params, max_frame) = (opts.fec, opts.max_frame_bytes);
            let state = st.fec.entry(side).or_default();
            if state.replaying {
                return;
            }
            state.protect(params, bytes, now, max_frame, &mut repairs);
        }
        for repair in &repairs {
            if Self::fec_send_raw(handler, repair, priority).is_ok() {
                self.fec_note_repair_sent(side, repair.len());
            }
        }
    }

    /// A repair left on `side`: it occupies the link like any frame, so the
    /// multipath scheduler's model of the side's backlog includes it.
    fn fec_note_repair_sent(&self, side: RouterSideId, bytes: usize) {
        let now = self.clock.now_ms();
        let mut st = self.state.lock();
        Self::record_side_tx_sample_locked(&mut st, side, bytes, now, now);
    }

    fn fec_send_raw(
        handler: &RouterTxHandlerFn,
        bytes: &[u8],
        priority: u8,
    ) -> TelemetryResult<()> {
        match handler {
            RouterTxHandlerFn::Packed(handler) => handler(bytes),
            RouterTxHandlerFn::PackedWithPriority(handler) => handler(bytes, priority),
            RouterTxHandlerFn::Packet(_) => Err(TelemetryError::BadArg),
        }
    }

    /// Close blocks past their flush deadline (called from `periodic`).
    #[inline(always)]
    pub(super) fn fec_flush_due(&self) {
        if self.fec_flags.tx.load(Ordering::Relaxed) != 0 {
            self.fec_flush_due_slow();
        }
    }

    #[inline(never)]
    fn fec_flush_due_slow(&self) {
        let now = self.clock.now_ms();
        let mut sends: Vec<(RouterSideId, RouterTxHandlerFn, Repairs)> = Vec::new();
        {
            let mut guard = self.state.lock();
            let st = &mut *guard;
            for (side_id, state) in st.fec.iter_mut() {
                let side_id = *side_id;
                let Some(Some(side)) = st.sides.get(side_id) else {
                    continue;
                };
                if side.opts.compact_bundle {
                    continue;
                }
                let mut repairs = Repairs::new();
                state.flush(now, false, side.opts.max_frame_bytes, &mut repairs);
                if !repairs.is_empty() {
                    sends.push((side_id, side.tx_handler.clone(), repairs));
                }
            }
        }
        for (side, handler, repairs) in &sends {
            for repair in repairs {
                if Self::fec_send_raw(handler, repair, 0).is_ok() {
                    self.fec_note_repair_sent(*side, repair.len());
                }
            }
        }
    }

    /// An item the ISR entry (`rx_packed_queue_from_side_isr`) queued raw,
    /// now dequeued in task context: sides whose peer sends repairs record
    /// the frame, and a repair is consumed (rebuilt frames re-enter the
    /// queued RX path). The ISR itself does no FEC work. Returns `true` when
    /// the item was a repair.
    #[inline(always)]
    pub(super) fn fec_isr_rx(&self, item: &RouterRxItem) -> bool {
        match (&item.src, &item.data) {
            (Some(side), RouterItem::Packed(bytes)) => self.fec_rx(*side, bytes.as_ref(), true),
            _ => false,
        }
    }

    /// Received side bytes before decoding. Returns `true` when `bytes` was a
    /// repair (consumed); rebuilt frames re-enter RX first (`queued` picks
    /// the queued RX path).
    #[inline(always)]
    pub(super) fn fec_rx(&self, side: RouterSideId, bytes: &[u8], queued: bool) -> bool {
        if !is_repair(bytes) && self.fec_flags.rx.load(Ordering::Relaxed) & side_bit(side) == 0 {
            return false;
        }
        self.fec_rx_slow(side, bytes, queued)
    }

    #[inline(never)]
    fn fec_rx_slow(&self, side: RouterSideId, bytes: &[u8], queued: bool) -> bool {
        let repair = is_repair(bytes);
        let mut recovered = Repairs::new();
        {
            let mut st = self.state.lock();
            let Ok(window) = Self::side_ref(&st, side).map(|s| s.opts.fec.window) else {
                return repair;
            };
            if repair {
                let armed = st.fec.get(&side).is_some_and(|s| s.dec.is_some());
                st.fec
                    .entry(side)
                    .or_default()
                    .decoder(window)
                    .accept_repair(bytes, |f| recovered.push(f.to_vec()));
                if !armed {
                    self.fec_refresh_flags(&st, side);
                }
            } else if let Some(dec) = st.fec.get_mut(&side).and_then(|s| s.dec.as_mut()) {
                dec.accept_source(bytes);
            }
        }
        for frame in &recovered {
            let _ = if queued {
                self.rx_packed_queue_from_side_frame(frame, side, false)
            } else {
                self.rx_packed_from_side_frame(frame, side, false)
            };
        }
        repair
    }

    fn fec_side_locked<T>(
        &self,
        side: RouterSideId,
        f: impl FnOnce(&mut RouterInner, &RouterSideOptions) -> T,
    ) -> TelemetryResult<T> {
        let mut st = self.state.lock();
        let opts = st
            .sides
            .get(side)
            .and_then(Option::as_ref)
            .map(|s| s.opts.clone())
            .ok_or(TelemetryError::BadArg)?;
        Ok(f(&mut st, &opts))
    }

    /// Set the FEC repairs `side` sends (see [`crate::fec`]). The open block
    /// is dropped without repairs; receiving is unaffected.
    ///
    /// Returns [`TelemetryError::BadArg`] for an unknown side or parameters
    /// this build cannot send (see [`FecParams::validate`]).
    pub fn set_side_fec(&self, side: RouterSideId, params: FecParams) -> TelemetryResult<()> {
        if !params.validate() {
            return Err(TelemetryError::BadArg);
        }
        let mut st = self.state.lock();
        let side_ref = st
            .sides
            .get_mut(side)
            .and_then(Option::as_mut)
            .ok_or(TelemetryError::BadArg)?;
        side_ref.opts.fec = params;
        if let Some(state) = st.fec.get_mut(&side) {
            state.enc = None;
        }
        self.fec_refresh_flags(&st, side);
        Ok(())
    }

    /// The FEC repairs `side` sends.
    pub fn side_fec(&self, side: RouterSideId) -> TelemetryResult<FecParams> {
        self.fec_side_locked(side, |_, opts| opts.fec)
    }

    /// FEC counters of `side`: repairs sent and received, frames rebuilt and
    /// the measured loss of the peer's frames.
    pub fn fec_side_stats(&self, side: RouterSideId) -> TelemetryResult<FecStats> {
        self.fec_side_locked(side, |st, opts| {
            st.fec.get(&side).map_or(
                FecStats {
                    active_repairs: opts.fec.r,
                    ..FecStats::default()
                },
                |s| {
                    let mut stats = s.stats();
                    if s.enc.is_none() {
                        stats.active_repairs = opts.fec.r;
                    }
                    stats
                },
            )
        })
    }

    /// Give an adaptive side ([`FecParams::adaptive`]) a loss measurement
    /// (per mille), for example the radio's own error counters. It replaces
    /// the receiver's estimate (the loss of the peer's repaired blocks) until
    /// cleared with `None`.
    pub fn set_side_fec_loss_hint(
        &self,
        side: RouterSideId,
        loss_permille: Option<u16>,
    ) -> TelemetryResult<()> {
        self.fec_side_locked(side, |st, _| {
            st.fec.entry(side).or_default().loss_hint = loss_permille.map(|l| l.min(1000));
        })
    }

    /// Protect a frame the application wrote to `side` itself (a compact
    /// bundle, or any frame that bypassed the side's TX callback) with the
    /// side's FEC parameters. Repairs of a full or overdue block go to `emit`,
    /// split to the side's `max_frame_bytes`; send them right after `frame`.
    pub fn fec_protect_frame(
        &self,
        side: RouterSideId,
        frame: &[u8],
        mut emit: impl FnMut(&[u8]) -> TelemetryResult<()>,
    ) -> TelemetryResult<()> {
        let now = self.clock.now_ms();
        let repairs = self.fec_side_locked(side, |st, opts| {
            let mut repairs = Repairs::new();
            if opts.fec.sends_repairs() && opts.fec.validate() && !is_repair(frame) {
                st.fec.entry(side).or_default().protect(
                    opts.fec,
                    frame,
                    now,
                    opts.max_frame_bytes,
                    &mut repairs,
                );
            }
            repairs
        })?;
        repairs.iter().try_for_each(|r| emit(r))
    }

    /// Close `side`'s open block when it is past `flush_ms` (or always, with
    /// `force`) and hand its repairs to `emit`. Writers that send in turns
    /// call this at the end of their turn so repairs stay inside it.
    pub fn fec_flush_side(
        &self,
        side: RouterSideId,
        force: bool,
        mut emit: impl FnMut(&[u8]) -> TelemetryResult<()>,
    ) -> TelemetryResult<()> {
        let now = self.clock.now_ms();
        let repairs = self.fec_side_locked(side, |st, opts| {
            let mut repairs = Repairs::new();
            if let Some(state) = st.fec.get_mut(&side) {
                state.flush(now, force, opts.max_frame_bytes, &mut repairs);
            }
            repairs
        })?;
        repairs.iter().try_for_each(|r| emit(r))
    }
}
