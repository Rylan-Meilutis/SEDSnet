//! Per-side packet-level FEC (see [`crate::fec`]): repair frames after each
//! block a side sends, and recovery of lost frames from received repairs.
//!
//! Sending is configured per side ([`RouterSideOptions::fec`]). Receiving
//! needs no configuration: a side starts keeping recent frames once its peer
//! sends a repair, so a link whose peers send none pays nothing.

use super::*;
#[cfg(feature = "fec")]
use crate::fec::{FEC_MAX_K, FecDecoder, FecEncoder, frame_crc_ok, is_repair};
#[cfg(feature = "fec")]
use core::sync::atomic::Ordering;

// Without the `fec` feature every hook is an inline no-op: no code, no state.
#[cfg(not(feature = "fec"))]
impl Router {
    #[inline(always)]
    pub(super) fn fec_configure_side(&self, _side: RouterSideId, _opts: &RouterSideOptions) {}
    #[inline(always)]
    pub(super) fn fec_flush_due(&self) {}
}

#[cfg(feature = "fec")]
#[derive(Debug, Default)]
pub(super) struct FecSideState {
    enc: Option<FecEncoder>,
    dec: Option<FecDecoder>,
}

#[cfg(feature = "fec")]
#[inline]
fn side_bit(side: RouterSideId) -> u32 {
    // Sides 32 and above cannot use FEC in this prototype.
    if side < 32 { 1u32 << side } else { 0 }
}

#[cfg(feature = "fec")]
impl Router {
    /// Mark `side` as sending repairs (or not) after its options change.
    pub(super) fn fec_configure_side(&self, side: RouterSideId, opts: &RouterSideOptions) {
        if opts.fec.sends_repairs() && opts.fec.validate() {
            self.fec_tx_sides
                .fetch_or(side_bit(side), Ordering::Relaxed);
        } else {
            self.fec_tx_sides
                .fetch_and(!side_bit(side), Ordering::Relaxed);
        }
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
        if self.fec_tx_sides.load(Ordering::Relaxed) & side_bit(side) != 0 {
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
        let mut repairs: Vec<Vec<u8>> = Vec::new();
        {
            let mut st = self.state.lock();
            let Some(params) = Self::side_ref(&st, side).ok().map(|s| s.opts.fec) else {
                return;
            };
            let state = st.fec.entry(side).or_default();
            let enc = state.enc.get_or_insert_with(|| FecEncoder::new(params));
            if enc.due(now) {
                let _ = enc.emit_repairs(|b| {
                    repairs.push(b.to_vec());
                    Ok::<(), ()>(())
                });
            }
            if enc.protect(bytes, now) {
                let _ = enc.emit_repairs(|b| {
                    repairs.push(b.to_vec());
                    Ok::<(), ()>(())
                });
            }
        }
        for repair in &repairs {
            let _ = self.send_raw_side_frame(side, handler, repair, priority);
        }
    }

    fn send_raw_side_frame(
        &self,
        _side: RouterSideId,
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

    /// Close blocks past their flush deadline (called from the queue pump).
    #[inline(never)]
    pub(super) fn fec_flush_due(&self) {
        let sides = self.fec_tx_sides.load(Ordering::Relaxed);
        if sides == 0 {
            return;
        }
        let now = self.clock.now_ms();
        for side in 0..32usize {
            if sides & side_bit(side) == 0 {
                continue;
            }
            let mut repairs: Vec<Vec<u8>> = Vec::new();
            let handler = {
                let mut st = self.state.lock();
                let Some(handler) = Self::side_ref(&st, side).ok().map(|s| s.tx_handler.clone())
                else {
                    continue;
                };
                if let Some(enc) = st.fec.get_mut(&side).and_then(|s| s.enc.as_mut())
                    && enc.due(now)
                {
                    let _ = enc.emit_repairs(|b| {
                        repairs.push(b.to_vec());
                        Ok::<(), ()>(())
                    });
                }
                handler
            };
            for bytes in &repairs {
                let _ = self.send_raw_side_frame(side, &handler, bytes, 0);
            }
        }
    }

    /// Received side bytes before decoding. Returns `true` when `bytes` was a
    /// repair frame (consumed); rebuilt frames go to `recovered`.
    #[inline(always)]
    pub(super) fn fec_before_rx(
        &self,
        side: RouterSideId,
        bytes: &[u8],
        recovered: &mut Vec<Vec<u8>>,
    ) -> bool {
        if !is_repair(bytes) && self.fec_rx_sides.load(Ordering::Relaxed) & side_bit(side) == 0 {
            return false;
        }
        self.fec_before_rx_slow(side, bytes, recovered)
    }

    #[inline(never)]
    fn fec_before_rx_slow(
        &self,
        side: RouterSideId,
        bytes: &[u8],
        recovered: &mut Vec<Vec<u8>>,
    ) -> bool {
        if is_repair(bytes) {
            let mut st = self.state.lock();
            {
                let state = st.fec.entry(side).or_default();
                let k = bytes.get(2).copied().unwrap_or(0).min(FEC_MAX_K);
                let dec = state
                    .dec
                    .get_or_insert_with(|| FecDecoder::new(k.saturating_add(4)));
                dec.accept_repair(bytes, |f| recovered.push(f.to_vec()));
            }
            self.fec_rx_sides
                .fetch_or(side_bit(side), Ordering::Relaxed);
            return true;
        }
        if self.fec_rx_sides.load(Ordering::Relaxed) & side_bit(side) != 0 && frame_crc_ok(bytes) {
            let mut st = self.state.lock();
            if let Some(dec) = st.fec.get_mut(&side).and_then(|s| s.dec.as_mut()) {
                dec.accept_source(bytes);
            }
        }
        false
    }

    /// `(recovered, unrecoverable)` frame counts of a side's FEC receiver.
    pub fn fec_rx_stats(&self, side: RouterSideId) -> (u32, u32) {
        let st = self.state.lock();
        st.fec
            .get(&side)
            .and_then(|s| s.dec.as_ref())
            .map_or((0, 0), |d| (d.recovered, d.unrecoverable))
    }
}
