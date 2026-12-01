//! Adaptive route statistics and per-side runtime counters.

use super::*;

/// One side's link model for path scheduling: serialization rate, one-way
/// latency, the virtual backlog of frames already handed to it and, with
/// `path-estimation`, measured latency, loss and RX liveness. All updates are
/// integer and O(1); selection reads them to pick the path with the earliest
/// expected delivery (see `route_selection.rs`).
#[derive(Debug, Clone, Default)]
pub(super) struct AdaptiveRouteStats {
    /// Serialization rate estimate, bytes/s (0: unknown).
    pub(super) estimated_bandwidth_bps: u64,
    peak_bandwidth_bps: u64,
    last_observed_ms: u64,
    pub(super) last_slow_observed_ms: u64,
    window_started_ms: u64,
    peak_usage_bps: u64,
    /// When the frames already handed to this side finish serializing, us.
    free_at_us: u64,
    /// Bytes in the current one-second usage window (u32 keeps the record
    /// at its previous size on 32-bit targets with the fields below).
    window_bytes: u32,
    /// One-way latency estimate, us (0: unknown).
    latency_us: u32,
    pub(super) sample_count: u32,
    /// Rate provenance: 0 none, 1 non-blocking handler floor, 2 measured, 3 configured.
    rate_source: u8,
    #[cfg(feature = "path-estimation")]
    est: PathEstimate,
}

/// Measured path state (`path-estimation`).
#[cfg(feature = "path-estimation")]
#[derive(Debug, Clone, Default)]
struct PathEstimate {
    /// Bytes handed over in the current refusal window (refusal-clocked rate).
    accepted_since_refusal: u64,
    refusal_window_ms: u64,
    last_refusal_ms: u64,
    last_rx_ms: u64,
    /// After a down link is heard again, a backup copy continues until here.
    recovering_until_ms: u64,
    last_probe_ms: u64,
    latency_window_ms: u64,
    /// Windowed minimum of one-way samples: this window's (the estimate is
    /// the minimum of it and the last window's).
    latency_window_min: u32,
    latency_samples: u32,
    /// Smoothed gap between received frames, ms (0: unknown).
    rx_gap_ms: u32,
    /// Loss estimate, 1/1024 units, as of `loss_at_ms` (it halves every
    /// `LOSS_HALF_LIFE_MS` without new evidence).
    loss: u16,
    loss_at_ms: u64,
    /// Smoothed handed-over frame size, bytes.
    frame_bytes: u16,
    /// Consecutive hop retransmit timeouts without an ACK.
    hop_timeouts: u8,
}

#[cfg(feature = "path-estimation")]
impl PathEstimate {
    /// The loss estimate at `now_ms`, decayed since its last evidence.
    #[inline]
    fn loss_at(&self, now_ms: u64) -> u16 {
        let halvings = now_ms.saturating_sub(self.loss_at_ms) / LOSS_HALF_LIFE_MS;
        self.loss >> halvings.min(15)
    }
}

/// Link health for selection. `Suspect` sides still carry traffic but each
/// frame is also offered on the best other path; `Down` sides get only a
/// periodic probe copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LinkHealth {
    Healthy,
    #[cfg_attr(not(feature = "path-estimation"), allow(dead_code))]
    Suspect,
    #[cfg_attr(not(feature = "path-estimation"), allow(dead_code))]
    Down,
}

/// Silence longer than this many smoothed RX gaps makes a chatty link suspect.
#[cfg(feature = "path-estimation")]
const SUSPECT_GAPS: u64 = 4;
/// ... and longer than this many makes it down.
#[cfg(feature = "path-estimation")]
const DOWN_GAPS: u64 = 16;
#[cfg(feature = "path-estimation")]
const SUSPECT_MIN_MS: u64 = 250;
#[cfg(feature = "path-estimation")]
const DOWN_MIN_MS: u64 = 1_500;
/// Links whose peers talk less often than this are judged by leases only.
#[cfg(feature = "path-estimation")]
const CHATTY_GAP_MS: u32 = 1_000;
/// A link back from down keeps a backup copy on another path this long.
#[cfg(feature = "path-estimation")]
const RECOVERY_HOLD_MS: u64 = 500;
/// A down link gets one probe copy this often.
#[cfg(feature = "path-estimation")]
pub(super) const DOWN_PROBE_INTERVAL_MS: u64 = 1_000;
/// Backlog beyond this is not modelled (a driver that never refuses).
const MAX_BACKLOG_US: u64 = 30_000_000;
/// A hop retry timer starts at most this long after the handoff, however
/// deep the modelled backlog (a rate estimated too low cannot hold a lost
/// frame's retransmit for long).
#[cfg(feature = "path-estimation")]
const MAX_DEPARTURE_WAIT_MS: u64 = 5_000;
/// Loss evidence halves this often without new evidence: a link that stops
/// carrying reliable traffic gets no ACKs to clear an old estimate with.
#[cfg(feature = "path-estimation")]
const LOSS_HALF_LIFE_MS: u64 = 5_000;
/// Refusals further apart than this end a saturation episode.
#[cfg(feature = "path-estimation")]
const REFUSAL_CLOCK_MS: u64 = 500;
/// Latency minimum window (see `note_round_trip`).
#[cfg(feature = "path-estimation")]
const LATENCY_WINDOW_MS: u64 = 10_000;
/// A refusal-clocked rate sample spans at least this long.
#[cfg(feature = "path-estimation")]
const REFUSAL_WINDOW_MS: u64 = 200;
/// Hop timeouts in a row that make a link suspect.
#[cfg(feature = "path-estimation")]
const SUSPECT_HOP_TIMEOUTS: u8 = 2;

/// `bytes * 1000 / ms` (saturating at u64::MAX), the rate of `bytes` sent
/// over `ms` milliseconds. It runs for every frame sent: 64-bit division
/// unless the scaled count overflows u64 (over 18 PB), which takes the
/// shared out-of-line wide division instead of an inline 128-bit one.
#[inline]
pub(super) fn bytes_per_second(bytes: u64, ms: u64) -> u64 {
    match bytes.checked_mul(1000) {
        Some(scaled) => scaled / ms,
        None => {
            let scaled = u128::from(bytes) * 1000;
            crate::wide_div::div_wide((scaled >> 64) as u64, scaled as u64, ms)
                .map_or(u64::MAX, |(rate, _)| rate)
        }
    }
}

impl AdaptiveRouteStats {
    /// A completed handoff of `bytes` whose handler call took `duration_ms`.
    #[inline]
    pub(super) fn observe(&mut self, bytes: usize, duration_ms: u64, now_ms: u64) {
        let bytes = bytes as u64;
        // A call shorter than the clock tick only bounds the rate from
        // below (a queueing driver): it seeds an unknown link for the stats
        // and nothing more, so embedded builds skip that per-frame division.
        let source = if duration_ms >= 2 { 2 } else { 1 };
        if source >= self.rate_source && (source == 2 || cfg!(feature = "std")) {
            self.rate_sample(bytes_per_second(bytes, duration_ms.max(1)), now_ms, source);
        }
        self.last_observed_ms = now_ms;
        self.sample_count = self.sample_count.saturating_add(1);
        #[cfg(feature = "path-estimation")]
        {
            let est = &mut self.est;
            est.accepted_since_refusal = est.accepted_since_refusal.saturating_add(bytes);
            let size = bytes.min(u64::from(u16::MAX)) as u16;
            est.frame_bytes = if est.frame_bytes == 0 {
                size
            } else {
                ((u32::from(est.frame_bytes) * 7 + u32::from(size)) / 8) as u16
            };
        }
        // A rate known only as a non-blocking call's lower bound models no
        // backlog: it would be about one clock tick per frame, all noise.
        if self.rate_source >= 2 {
            self.queue_bytes(bytes, now_ms);
        }
        if self.window_started_ms == 0 || now_ms.saturating_sub(self.window_started_ms) > 1_000 {
            // Peak usage is taken once per window, not per frame.
            self.peak_usage_bps = self.peak_usage_bps.max(self.current_usage_bps(now_ms));
            self.window_started_ms = now_ms;
            self.window_bytes = 0;
        }
        self.window_bytes = self
            .window_bytes
            .saturating_add(bytes.min(u64::from(u32::MAX)) as u32);
    }

    #[cfg_attr(not(feature = "std"), inline(never))]
    fn rate_sample(&mut self, sample_bps: u64, now_ms: u64, source: u8) {
        let current = self.estimated_bandwidth_bps;
        // A better-sourced sample replaces the estimate; same-source samples
        // are smoothed, rising faster than falling (overflow-free: each term
        // is divided first).
        self.estimated_bandwidth_bps = if current == 0 || source > self.rate_source {
            sample_bps
        } else if sample_bps >= current {
            current / 8 * 3 + sample_bps / 8 * 5
        } else {
            current / 8 * 7 + sample_bps / 8
        };
        self.rate_source = self.rate_source.max(source);
        self.peak_bandwidth_bps = self.peak_bandwidth_bps.max(sample_bps);
        if sample_bps > 0 && sample_bps <= CONTROL_SLOW_LINK_CAPACITY_BPS {
            self.last_slow_observed_ms = now_ms;
        }
    }

    /// A transport-measured probe (`note_side_link_probe_sample`).
    pub(super) fn probe_sample(&mut self, bytes: usize, duration_ms: u64, now_ms: u64) {
        let sample = bytes_per_second(bytes as u64, duration_ms.max(1));
        self.rate_sample(sample, now_ms, 2);
        self.last_observed_ms = now_ms;
        self.sample_count = self.sample_count.saturating_add(1);
    }

    /// Application-declared link estimate; zero leaves a field to learning.
    pub(super) fn configure(&mut self, rate_bps: u64, latency_us: u32, now_ms: u64) {
        if rate_bps != 0 {
            self.rate_source = 0;
            self.rate_sample(rate_bps, now_ms, 3);
            self.sample_count = self.sample_count.max(1);
            self.last_observed_ms = now_ms;
        }
        if latency_us != 0 {
            self.latency_us = latency_us;
            #[cfg(feature = "path-estimation")]
            {
                self.est.latency_window_min = latency_us;
                self.est.latency_window_ms = now_ms;
                self.est.latency_samples = self.est.latency_samples.max(1);
            }
        }
    }

    // Model arithmetic wraps rather than saturates: every operand is a
    // millisecond clock times 1000 or a frame-sized byte count, far from u64
    // limits, and the checks cost flash on every path.
    #[inline]
    fn queue_bytes(&mut self, bytes: u64, now_ms: u64) {
        let now_us = now_ms.wrapping_mul(1_000);
        let ser = self.serialization_us(bytes);
        self.free_at_us = self
            .free_at_us
            .max(now_us)
            .wrapping_add(ser)
            .min(now_us.wrapping_add(MAX_BACKLOG_US));
    }

    #[inline]
    fn serialization_us(&self, bytes: u64) -> u64 {
        match self.estimated_bandwidth_bps {
            0 => 0,
            rate => bytes.wrapping_mul(1_000_000) / rate,
        }
    }

    /// The side refused a frame: its driver queue is full. While refusals
    /// keep coming the driver is never idle, so the bytes it accepted over a
    /// window of them is its real drain rate (the queue is full at both ends).
    #[cfg(feature = "path-estimation")]
    pub(super) fn note_refusal(&mut self, now_ms: u64) {
        let est = &mut self.est;
        let mut sample = 0;
        if est.last_refusal_ms == 0 || now_ms.saturating_sub(est.last_refusal_ms) > REFUSAL_CLOCK_MS
        {
            // A new saturation episode.
            est.refusal_window_ms = now_ms;
            est.accepted_since_refusal = 0;
        } else {
            let window = now_ms.saturating_sub(est.refusal_window_ms);
            if window >= REFUSAL_WINDOW_MS {
                sample = bytes_per_second(est.accepted_since_refusal, window);
                est.refusal_window_ms = now_ms;
                est.accepted_since_refusal = 0;
            }
        }
        est.last_refusal_ms = now_ms;
        let frame = u64::from(est.frame_bytes.max(16));
        // The router does not offer frames back to back (queue passes,
        // pacing, other sides), so a window's accepted bytes can only
        // under-read the drain rate: it never lowers a declared rate and,
        // below the estimate, moves it slowly; it never marks a slow link.
        if sample > 0 && self.rate_source < 3 {
            let current = self.estimated_bandwidth_bps;
            self.estimated_bandwidth_bps = if current == 0 || self.rate_source < 2 {
                sample
            } else if sample >= current {
                current / 8 * 3 + sample / 8 * 5
            } else {
                current / 8 * 7 + sample / 8
            };
            self.rate_source = 2;
        }
        // Full now: at least one more frame's wait. Frames the router holds
        // for this side are counted at selection (`pinned` in
        // `expected_arrival_us`).
        let now_us = now_ms.saturating_mul(1_000);
        self.free_at_us = self
            .free_at_us
            .max(now_us.saturating_add(self.serialization_us(frame)));
    }

    /// A round trip over this side (hop ACK, time sync, receipt), us, at
    /// `now_ms`. Queueing only ever adds to a round trip, so the estimate is
    /// the minimum over the current and previous window (`LATENCY_WINDOW_MS`
    /// each): it follows a lasting increase within two windows, a decrease
    /// at once, and ignores backlog, which the scheduler models separately.
    #[cfg(feature = "path-estimation")]
    #[cfg_attr(not(feature = "std"), inline(never))]
    pub(super) fn note_round_trip(&mut self, rtt_us: u64, now_ms: u64) {
        let sample = (rtt_us / 2).clamp(1, u64::from(u32::MAX)) as u32;
        let est = &mut self.est;
        if est.latency_samples == 0 {
            est.latency_window_min = sample;
            est.latency_window_ms = now_ms;
            self.latency_us = sample;
        } else {
            if now_ms.saturating_sub(est.latency_window_ms) >= LATENCY_WINDOW_MS {
                // The finished window's minimum becomes the floor of the next.
                self.latency_us = est.latency_window_min;
                est.latency_window_min = sample;
                est.latency_window_ms = now_ms;
            } else {
                est.latency_window_min = est.latency_window_min.min(sample);
            }
            self.latency_us = self.latency_us.min(est.latency_window_min);
        }
        est.latency_samples = est.latency_samples.saturating_add(1);
        est.hop_timeouts = 0;
        est.loss = est.loss_at(now_ms);
        est.loss -= est.loss / 16;
        est.loss_at_ms = now_ms;
    }

    /// A hop retransmit timeout on this side. While modelled frames are
    /// still draining it is queueing, not loss.
    #[cfg(feature = "path-estimation")]
    pub(super) fn note_hop_loss(&mut self, now_ms: u64) {
        if self.in_flight(now_ms) {
            return;
        }
        let est = &mut self.est;
        est.loss = est.loss_at(now_ms);
        est.loss += (1024 - est.loss) / 16;
        est.loss_at_ms = now_ms;
        est.hop_timeouts = est.hop_timeouts.saturating_add(1);
    }

    /// A frame received from a known peer on this side.
    #[cfg(feature = "path-estimation")]
    #[inline]
    pub(super) fn note_rx(&mut self, now_ms: u64) {
        if self.est.last_rx_ms != 0 {
            if self.health(now_ms) == LinkHealth::Down {
                // Back from down: keep a backup copy elsewhere for a while.
                self.est.recovering_until_ms = now_ms.saturating_add(RECOVERY_HOLD_MS);
            }
            let est = &mut self.est;
            let gap = now_ms.saturating_sub(est.last_rx_ms);
            est.rx_gap_ms = if est.rx_gap_ms == 0 {
                gap.clamp(1, 60_000) as u32
            } else {
                // One outage must not make the link look quiet.
                let gap = gap.min(2 * u64::from(est.rx_gap_ms) + 50) as u32;
                ((est.rx_gap_ms * 7 + gap) / 8).max(1)
            };
        }
        self.est.last_rx_ms = now_ms;
    }

    #[cfg(not(feature = "path-estimation"))]
    #[inline(always)]
    pub(super) fn health(&self, _now_ms: u64) -> LinkHealth {
        LinkHealth::Healthy
    }

    #[cfg(feature = "path-estimation")]
    #[cfg_attr(not(feature = "std"), inline(never))]
    pub(super) fn health(&self, now_ms: u64) -> LinkHealth {
        let est = &self.est;
        let quiet = now_ms.saturating_sub(est.last_rx_ms);
        let chatty = est.last_rx_ms != 0 && est.rx_gap_ms != 0 && est.rx_gap_ms < CHATTY_GAP_MS;
        let gap = u64::from(est.rx_gap_ms);
        if chatty && quiet > (DOWN_GAPS * gap).max(DOWN_MIN_MS) {
            return LinkHealth::Down;
        }
        if (chatty && quiet > (SUSPECT_GAPS * gap).max(SUSPECT_MIN_MS))
            || est.hop_timeouts >= SUSPECT_HOP_TIMEOUTS
            || now_ms < est.recovering_until_ms
        {
            return LinkHealth::Suspect;
        }
        LinkHealth::Healthy
    }

    /// When a `bytes` frame handed over now finishes serializing, ms: after
    /// the modelled backlog (bounded to `MAX_DEPARTURE_WAIT_MS`).
    #[cfg(feature = "path-estimation")]
    pub(super) fn departure_ms(&self, bytes: u64, now_ms: u64) -> u64 {
        let now_us = now_ms.wrapping_mul(1_000);
        let done_us = self
            .free_at_us
            .max(now_us)
            .wrapping_add(self.serialization_us(bytes));
        now_ms + (done_us.wrapping_sub(now_us) / 1_000).min(MAX_DEPARTURE_WAIT_MS)
    }

    /// How long frames already handed to the side take to serialize, us.
    #[cfg(feature = "path-estimation")]
    pub(super) fn backlog_us(&self, now_ms: u64) -> u64 {
        self.free_at_us.saturating_sub(now_ms.saturating_mul(1_000))
    }

    /// Frames handed to the side may still be on their way.
    #[cfg(feature = "path-estimation")]
    pub(super) fn in_flight(&self, now_ms: u64) -> bool {
        self.free_at_us.saturating_add(u64::from(self.latency_us)) > now_ms.saturating_mul(1_000)
    }

    /// `true` once per probe interval for a down link.
    #[cfg(feature = "path-estimation")]
    pub(super) fn take_probe(&mut self, now_ms: u64) -> bool {
        if now_ms.saturating_sub(self.est.last_probe_ms) >= DOWN_PROBE_INTERVAL_MS {
            self.est.last_probe_ms = now_ms;
            return true;
        }
        false
    }

    #[cfg(not(feature = "path-estimation"))]
    #[inline(always)]
    pub(super) fn take_probe(&mut self, _now_ms: u64) -> bool {
        false
    }

    #[inline]
    fn loss(&self, _now_ms: u64) -> u16 {
        #[cfg(feature = "path-estimation")]
        return self.est.loss_at(_now_ms);
        #[cfg(not(feature = "path-estimation"))]
        0
    }

    /// Expected delivery of a `bytes` frame handed over now, us since the
    /// clock's epoch: wait for the backlog (the driver's, then `pinned` bytes
    /// the router already holds for this side), serialize, propagate; loss
    /// adds its expected recovery cost.
    #[inline]
    pub(super) fn expected_arrival_us(&self, bytes: u64, pinned: u64, now_ms: u64) -> u64 {
        let now_us = now_ms.wrapping_mul(1_000);
        let eta = self
            .free_at_us
            .max(now_us)
            .wrapping_add(self.serialization_us(bytes.wrapping_add(pinned)))
            .wrapping_add(u64::from(self.latency_us));
        eta.wrapping_add((u64::from(self.loss(now_ms)) * 1_000_000) >> 10)
    }

    #[inline]
    fn current_usage_bps(&self, now_ms: u64) -> u64 {
        if self.window_started_ms == 0 {
            return 0;
        }
        let elapsed_ms = now_ms.saturating_sub(self.window_started_ms).max(1);
        bytes_per_second(u64::from(self.window_bytes), elapsed_ms)
    }

    #[inline]
    pub(super) fn snapshot(&self, now_ms: u64, auto_balancing_enabled: bool) -> AdaptiveLinkStats {
        let current_usage_bps = self.current_usage_bps(now_ms);
        let estimated_capacity_bps = self.estimated_bandwidth_bps.max(1);
        let peak_capacity_bps = self.peak_bandwidth_bps.max(estimated_capacity_bps);
        let available_headroom_bps = estimated_capacity_bps.saturating_sub(current_usage_bps);
        #[cfg(feature = "path-estimation")]
        let (latency_samples, rx_gap_ms, last_rx_ms) = (
            u64::from(self.est.latency_samples),
            u64::from(self.est.rx_gap_ms),
            self.est.last_rx_ms,
        );
        #[cfg(not(feature = "path-estimation"))]
        let (latency_samples, rx_gap_ms, last_rx_ms) = (u64::from(self.latency_us != 0), 0, 0);
        AdaptiveLinkStats {
            auto_balancing_enabled,
            estimated_capacity_bps,
            peak_capacity_bps,
            current_usage_bps,
            peak_usage_bps: self.peak_usage_bps.max(current_usage_bps),
            available_headroom_bps,
            effective_weight: available_headroom_bps.max(1),
            last_observed_ms: self.last_observed_ms,
            sample_count: u64::from(self.sample_count),
            capacity_source: self.rate_source,
            latency_us: u64::from(self.latency_us),
            latency_samples,
            loss_per_1024: self.loss(now_ms),
            backlog_us: self.free_at_us.saturating_sub(now_ms.saturating_mul(1_000)),
            rx_gap_ms,
            last_rx_ms,
            health: match self.health(now_ms) {
                LinkHealth::Healthy => "healthy",
                LinkHealth::Suspect => "suspect",
                LinkHealth::Down => "down",
            },
        }
    }
}

/// Latency to one board over one first-hop side (hosted builds).
#[cfg(feature = "std")]
#[derive(Debug, Clone, Default)]
pub(super) struct DestinationPathState {
    pub(super) sender: Option<String>,
    pub(super) latency_us: u32,
    pub(super) samples: u32,
    pub(super) last_sample_ms: u64,
    pub(super) source: &'static str,
}

#[cfg(feature = "std")]
pub(super) const MAX_DESTINATION_PATHS: usize = 64;

#[cfg(feature = "std")]
impl Router {
    /// One round trip to the board `dest` over `side`.
    pub(super) fn note_destination_round_trip_locked(
        st: &mut RouterInner,
        dest: u64,
        sender: Option<&str>,
        side: RouterSideId,
        rtt_us: u64,
        now_ms: u64,
        source: &'static str,
    ) {
        if !st.destination_paths.contains_key(&(dest, side))
            && st.destination_paths.len() >= MAX_DESTINATION_PATHS
            && let Some(oldest) = st
                .destination_paths
                .iter()
                .min_by_key(|(_, row)| row.last_sample_ms)
                .map(|(key, _)| *key)
        {
            st.destination_paths.remove(&oldest);
        }
        let row = st.destination_paths.entry((dest, side)).or_default();
        let sample = (rtt_us / 2).min(u64::from(u32::MAX)) as u32;
        row.latency_us = if row.samples == 0 || sample <= row.latency_us {
            if row.samples == 0 {
                sample
            } else {
                ((u64::from(row.latency_us) + u64::from(sample)) / 2) as u32
            }
        } else {
            row.latency_us + (sample - row.latency_us) / 16
        };
        row.samples = row.samples.saturating_add(1);
        row.last_sample_ms = now_ms;
        row.source = source;
        if row.sender.is_none()
            && let Some(sender) = sender
        {
            row.sender = Some(String::from(sender));
        }
    }

    /// Per-board path estimates: for each board heard from through receipts
    /// or time sync, its one-way latency over each first-hop side, with that
    /// side's capacity estimate (the first hop bounds the path's bandwidth).
    pub fn export_destination_paths(&self) -> Vec<crate::diagnostics::DestinationPathStats> {
        let st = self.state.lock();
        st.destination_paths
            .iter()
            .map(
                |(&(destination, side_id), row)| crate::diagnostics::DestinationPathStats {
                    destination,
                    sender_id: row.sender.clone(),
                    side_id,
                    side_name: st
                        .sides
                        .get(side_id)
                        .and_then(|side| side.as_ref())
                        .map(|side| side.name.to_string())
                        .unwrap_or_default(),
                    latency_us: u64::from(row.latency_us),
                    samples: u64::from(row.samples),
                    last_sample_ms: row.last_sample_ms,
                    first_hop_capacity_bps: st
                        .adaptive_route_stats
                        .get(&side_id)
                        .map_or(0, |stats| stats.estimated_bandwidth_bps),
                    source: row.source,
                },
            )
            .collect()
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct SideRuntimeStatsInner {
    pub(super) tx_packets: u64,
    pub(super) tx_bytes: u64,
    pub(super) rx_packets: u64,
    pub(super) rx_bytes: u64,
    pub(super) relayed_tx_packets: u64,
    pub(super) relayed_tx_bytes: u64,
    pub(super) relayed_rx_packets: u64,
    pub(super) relayed_rx_bytes: u64,
    pub(super) local_delivery_packets: u64,
    pub(super) tx_retries: u64,
    pub(super) tx_handler_failures: u64,
    pub(super) local_handler_failures: u64,
    pub(super) total_handler_retries: u64,
    pub(super) side_transport_full_frames: u64,
    pub(super) side_transport_compact_frames: u64,
    pub(super) side_transport_compact_delta_frames: u64,
    pub(super) side_transport_compact_omitted_timestamp_frames: u64,
    pub(super) side_transport_chunk_frames: u64,
    pub(super) side_transport_raw_bytes: u64,
    pub(super) side_transport_wire_bytes: u64,
    pub(super) side_transport_bytes_saved: u64,
    pub(super) side_transport_min_compact_overhead_bytes: Option<usize>,
    pub(super) side_transport_max_compact_overhead_bytes: Option<usize>,
    pub(super) side_transport_compact_target_misses: u64,
    pub(super) side_transport_template_evictions: u64,
    pub(super) data_types: OrdMap<u32, TypeRuntimeStatsInner>,
}

impl SideRuntimeStatsInner {
    fn type_stats_mut(&mut self, ty: DataType) -> &mut TypeRuntimeStatsInner {
        self.data_types.entry(ty.as_u32()).or_default()
    }

    pub(super) fn note_tx(&mut self, ty: DataType, bytes: usize, relayed: bool, retries: usize) {
        self.tx_packets = self.tx_packets.saturating_add(1);
        self.tx_bytes = self.tx_bytes.saturating_add(bytes as u64);
        self.tx_retries = self.tx_retries.saturating_add(retries as u64);
        self.total_handler_retries = self.total_handler_retries.saturating_add(retries as u64);
        if relayed {
            self.relayed_tx_packets = self.relayed_tx_packets.saturating_add(1);
            self.relayed_tx_bytes = self.relayed_tx_bytes.saturating_add(bytes as u64);
        }
        self.type_stats_mut(ty)
            .tx(bytes as u64, relayed, retries as u64);
    }

    pub(super) fn note_rx(&mut self, ty: DataType, bytes: usize, relayed: bool) {
        self.rx_packets = self.rx_packets.saturating_add(1);
        self.rx_bytes = self.rx_bytes.saturating_add(bytes as u64);
        if relayed {
            self.relayed_rx_packets = self.relayed_rx_packets.saturating_add(1);
            self.relayed_rx_bytes = self.relayed_rx_bytes.saturating_add(bytes as u64);
        }
        self.type_stats_mut(ty).rx(bytes as u64, relayed);
    }

    pub(super) fn note_local_delivery(&mut self, ty: DataType) {
        self.local_delivery_packets = self.local_delivery_packets.saturating_add(1);
        self.type_stats_mut(ty).rx(0, false);
    }

    pub(super) fn note_local_handler_failure(&mut self, ty: DataType, retries: usize) {
        self.local_handler_failures = self.local_handler_failures.saturating_add(1);
        self.total_handler_retries = self.total_handler_retries.saturating_add(retries as u64);
        self.type_stats_mut(ty).failure(0);
    }

    pub(super) fn note_tx_failure(&mut self, ty: DataType, retries: usize) {
        self.tx_handler_failures = self.tx_handler_failures.saturating_add(1);
        self.total_handler_retries = self.total_handler_retries.saturating_add(retries as u64);
        self.tx_retries = self.tx_retries.saturating_add(retries as u64);
        self.type_stats_mut(ty).failure(retries as u64);
    }

    pub(super) fn note_side_transport_full(&mut self, raw_bytes: usize, wire_bytes: usize) {
        self.side_transport_full_frames = self.side_transport_full_frames.saturating_add(1);
        self.note_side_transport_bytes(raw_bytes, wire_bytes);
    }

    pub(super) fn note_side_transport_compact(
        &mut self,
        raw_bytes: usize,
        wire_bytes: usize,
        compact_overhead_bytes: usize,
        used_timestamp_delta: bool,
        omitted_timestamp: bool,
    ) {
        self.side_transport_compact_frames = self.side_transport_compact_frames.saturating_add(1);
        if used_timestamp_delta {
            self.side_transport_compact_delta_frames =
                self.side_transport_compact_delta_frames.saturating_add(1);
        }
        if omitted_timestamp {
            self.side_transport_compact_omitted_timestamp_frames = self
                .side_transport_compact_omitted_timestamp_frames
                .saturating_add(1);
        }
        self.note_side_transport_bytes(raw_bytes, wire_bytes);
        self.side_transport_min_compact_overhead_bytes = Some(
            self.side_transport_min_compact_overhead_bytes
                .map_or(compact_overhead_bytes, |v| v.min(compact_overhead_bytes)),
        );
        self.side_transport_max_compact_overhead_bytes = Some(
            self.side_transport_max_compact_overhead_bytes
                .map_or(compact_overhead_bytes, |v| v.max(compact_overhead_bytes)),
        );
    }

    pub(super) fn note_side_transport_chunks(&mut self, chunks: usize) {
        self.side_transport_chunk_frames = self
            .side_transport_chunk_frames
            .saturating_add(chunks as u64);
    }

    fn note_side_transport_bytes(&mut self, raw_bytes: usize, wire_bytes: usize) {
        self.side_transport_raw_bytes = self
            .side_transport_raw_bytes
            .saturating_add(raw_bytes as u64);
        self.side_transport_wire_bytes = self
            .side_transport_wire_bytes
            .saturating_add(wire_bytes as u64);
        if raw_bytes > wire_bytes {
            self.side_transport_bytes_saved = self
                .side_transport_bytes_saved
                .saturating_add((raw_bytes - wire_bytes) as u64);
        }
    }

    pub(super) fn note_side_transport_compact_target_miss(&mut self) {
        self.side_transport_compact_target_misses =
            self.side_transport_compact_target_misses.saturating_add(1);
    }

    pub(super) fn note_side_transport_template_eviction(&mut self) {
        self.side_transport_template_evictions =
            self.side_transport_template_evictions.saturating_add(1);
    }
}

#[cfg(test)]
mod rate_tests {
    use super::bytes_per_second;

    #[test]
    fn bytes_per_second_matches_the_128_bit_formula() {
        let reference = |bytes: u64, ms: u64| {
            (u128::from(bytes) * 1000 / u128::from(ms)).min(u128::from(u64::MAX)) as u64
        };
        let limit = u64::MAX / 1000;
        for bytes in [0, 1, 999, 1_000_000, limit - 1, limit, limit + 1, u64::MAX] {
            for ms in [1, 2, 3, 999, 1000, 1001, u64::MAX] {
                assert_eq!(
                    bytes_per_second(bytes, ms),
                    reference(bytes, ms),
                    "{bytes} {ms}"
                );
            }
        }
    }
}
