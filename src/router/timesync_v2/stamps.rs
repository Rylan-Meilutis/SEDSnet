//! Receive/handoff stamps, TX stamp application and per-side time-sync link settings.

use super::*;

impl Router {
    /// Records the receive instant of a time sync request/response at the
    /// transport boundary. Ordinary frames return after a type peek.
    #[cfg(not(feature = "std"))]
    #[inline(always)]
    pub(in crate::router) fn timesync_note_rx(&self, _: &RouterItem, _: u64) {}

    #[cfg(feature = "std")]
    pub(in crate::router) fn timesync_note_rx(&self, data: &RouterItem, rx_mono_ns: u64) {
        let Some(runtime) = self.timesync.as_ref() else {
            return;
        };
        let Some((ty, tag, word0, word1)) = exchange_words(data) else {
            return;
        };
        let len = match data {
            RouterItem::Packed(bytes) => bytes.len(),
            RouterItem::Packet(pkt) => wire_format::packet_wire_size(pkt),
        }
        .min(usize::from(u16::MAX)) as u16;
        let mut st = runtime.lock();
        let v2 = &mut st.v2;
        let rx_mono_ns = if v2.rx_override != 0 {
            v2.rx_override
        } else {
            rx_mono_ns
        };
        let slot = v2.rx_marks.iter().position(|m| !m.used).unwrap_or_else(|| {
            let head = usize::from(v2.rx_head);
            v2.rx_head = ((head + 1) % RX_MARKS) as u8;
            head
        });
        v2.rx_marks[slot] = RxMark {
            used: true,
            response: ty == DataType::TimeSyncResponse,
            tag,
            word0,
            word1,
            rx_ns: rx_mono_ns,
            len,
        };
    }

    /// Called when a time sync frame is handed to a side's transport. The
    /// handoff instant is the transmit stamp unless the transport later
    /// reports the real completion through [`Router::note_frame_sent`].
    pub(in crate::router) fn timesync_note_handoff(&self, side: RouterSideId, data: &RouterItem) {
        let Some(runtime) = self.timesync.as_ref() else {
            return;
        };
        let Some((ty, _, word0, word1)) = exchange_words(data) else {
            return;
        };
        let response = ty == DataType::TimeSyncResponse;
        let now_ns = self.monotonic_now_ns();
        let mut st = runtime.lock();
        let Some(idx) = st.v2.tx_marks.iter().position(|m| {
            m.state == MarkState::Queued
                && m.response == response
                && m.word0 == word0
                && m.word1 == word1
        }) else {
            return;
        };
        st.v2.tx_marks[idx].state = MarkState::Handed;
        st.v2.tx_marks[idx].side = side;
        Self::timesync_apply_tx_stamp_locked(&mut st, idx, now_ns);
        self.timesync_tx_arm.store(
            (side << 8) | (idx + 1),
            core::sync::atomic::Ordering::Release,
        );
    }

    /// Keys the armed handoff to the exact transport frame bytes.
    pub(in crate::router) fn timesync_note_handed_frame(&self, side: RouterSideId, bytes: &[u8]) {
        let arm = self
            .timesync_tx_arm
            .load(core::sync::atomic::Ordering::Acquire);
        if arm == 0 || arm >> 8 != side {
            return;
        }
        let Some(runtime) = self.timesync.as_ref() else {
            return;
        };
        let idx = (arm & 0xFF) - 1;
        let now_ns = self.monotonic_now_ns();
        let mut st = runtime.lock();
        if let Some(mark) = st.v2.tx_marks.get_mut(idx)
            && mark.state == MarkState::Handed
        {
            mark.len = bytes.len() as u32;
            mark.hash = frame_hash(bytes);
            Self::timesync_apply_tx_stamp_locked(&mut st, idx, now_ns);
        }
    }

    pub(in crate::router) fn timesync_disarm(&self) {
        self.timesync_tx_arm
            .store(0, core::sync::atomic::Ordering::Release);
    }

    fn timesync_apply_tx_stamp_locked(st: &mut TimeSyncRuntime, idx: usize, mono_ns: u64) {
        let mark = st.v2.tx_marks[idx];
        if mark.response {
            let Some(net_ns) = st.disciplined_clock.read_unix_ns_at(mono_ns) else {
                return;
            };
            let t3_us = (net_ns.max(0) / 1_000) as u64;
            st.v2
                .note_served(mark.requester_tag, (mark.word0 & 0xFF) as u8, t3_us);
        } else {
            let counter = (mark.word0 & TIMESYNC_SEQ_COUNTER_MASK) as u32;
            if let Some(ex) = st
                .v2
                .exchanges
                .iter_mut()
                .find(|e| e.used && e.counter == counter && e.cookie == mark.word1)
                && (!ex.answered || mono_ns <= ex.t4_ns)
            {
                ex.t1_ns = mono_ns;
                if mark.len != 0 {
                    ex.request_len = mark.len.min(u32::from(u16::MAX)) as u16;
                }
            }
        }
    }

    /// Reports that a transport finished sending `frame` (the exact bytes the
    /// side callback was given) on `side` at router-monotonic `sent_mono_ns`,
    /// e.g. from a UART/CAN transmit-complete interrupt. Frames that are not
    /// time sync frames cost one lock and a length compare.
    pub fn note_frame_sent(&self, side: RouterSideId, frame: &[u8], sent_mono_ns: u64) {
        let Some(runtime) = self.timesync.as_ref() else {
            return;
        };
        let mut st = runtime.lock();
        let len = frame.len() as u32;
        if !st
            .v2
            .tx_marks
            .iter()
            .any(|m| m.state == MarkState::Handed && m.side == side && m.len == len)
        {
            return;
        }
        let hash = frame_hash(frame);
        if let Some(idx) = st.v2.tx_marks.iter().position(|m| {
            m.state == MarkState::Handed && m.side == side && m.len == len && m.hash == hash
        }) {
            Self::timesync_apply_tx_stamp_locked(&mut st, idx, sent_mono_ns);
            st.v2.tx_marks[idx].state = MarkState::Empty;
        }
    }

    /// Describes a side's path for time sync exchanges so the requester can
    /// remove the one-way delay difference between request and response
    /// frames: `byte_ns` is the delay per frame byte that falls between the
    /// transmit stamp and the receive stamp (radio: air time + receiving UART
    /// time per byte; add the sending UART time when the transport does not
    /// report transmit completion), `fixed_asymmetry_ns` any constant
    /// (response - request) / 2 difference such as a wrapper only one direction
    /// adds. Sides without a description are treated as symmetric.
    /// Describes a side's physical minimum one-way delay between the transmit
    /// and receive stamps, excluding the per-byte part given to
    /// [`Self::set_side_timesync_path`] (radio: modem packet close and TX
    /// setup and air framing). It must be a true lower bound: a sample whose
    /// round trip exceeds the minimum by `x` is off by at most `x / 2`, and
    /// the reported error bound rests on it. Without it every sample counts
    /// as off by up to its whole half round trip.
    pub fn set_side_timesync_min_delay(&self, side: RouterSideId, min_one_way_ns: u32) {
        let Some(runtime) = self.timesync.as_ref() else {
            return;
        };
        if let Some(entry) = runtime.lock().v2.path_entry_mut(side) {
            entry.1 = min_one_way_ns;
        }
    }

    /// Describes how far each end's time sync stamp on a side may be from the
    /// instant it stands for (UART/DMA/ISR latency, tick resolution), ns. The
    /// reported error bound carries it, and a round trip may measure up to
    /// twice it (plus a small tolerance) below the physical minimum before the
    /// exchange is rejected as proof of a wrong stamp.
    pub fn set_side_timesync_stamp_uncertainty(&self, side: RouterSideId, stamp_ns: u32) {
        let Some(runtime) = self.timesync.as_ref() else {
            return;
        };
        if let Some(entry) = runtime.lock().v2.path_entry_mut(side) {
            entry.2 = stamp_ns;
        }
    }

    pub fn set_side_timesync_path(
        &self,
        side: RouterSideId,
        byte_ns: u32,
        fixed_asymmetry_ns: i32,
    ) {
        let Some(runtime) = self.timesync.as_ref() else {
            return;
        };
        let mut st = runtime.lock();
        let v2 = &mut st.v2;
        let len = usize::from(v2.asymmetry_len);
        if let Some(entry) = v2.asymmetry[..len].iter_mut().find(|(s, _, _)| *s == side) {
            *entry = (side, byte_ns, fixed_asymmetry_ns);
        } else if len < ASYMMETRY_SIDES {
            v2.asymmetry[len] = (side, byte_ns, fixed_asymmetry_ns);
            v2.asymmetry_len += 1;
        }
    }
}
