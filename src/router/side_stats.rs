//! Adaptive route statistics and per-side runtime counters.

use super::*;

#[derive(Debug, Clone, Default)]
pub(super) struct AdaptiveRouteStats {
    pub(super) estimated_bandwidth_bps: u64,
    peak_bandwidth_bps: u64,
    last_observed_ms: u64,
    pub(super) last_slow_observed_ms: u64,
    pub(super) sample_count: u64,
    window_started_ms: u64,
    window_bytes: u64,
    peak_usage_bps: u64,
}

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
    #[inline]
    pub(super) fn observe(&mut self, bytes: usize, sample_bps: u64, now_ms: u64) {
        self.estimated_bandwidth_bps = if self.estimated_bandwidth_bps == 0 {
            sample_bps
        } else if sample_bps >= self.estimated_bandwidth_bps {
            self.estimated_bandwidth_bps
                .saturating_mul(3)
                .saturating_add(sample_bps.saturating_mul(5))
                / 8
        } else {
            self.estimated_bandwidth_bps
                .saturating_mul(7)
                .saturating_add(sample_bps)
                / 8
        };
        self.peak_bandwidth_bps = self.peak_bandwidth_bps.max(sample_bps);
        self.last_observed_ms = now_ms;
        if sample_bps > 0 && sample_bps <= CONTROL_SLOW_LINK_CAPACITY_BPS {
            self.last_slow_observed_ms = now_ms;
        }
        self.sample_count = self.sample_count.saturating_add(1);
        if self.window_started_ms == 0 || now_ms.saturating_sub(self.window_started_ms) > 1_000 {
            self.window_started_ms = now_ms;
            self.window_bytes = 0;
        }
        self.window_bytes = self.window_bytes.saturating_add(bytes as u64);
        self.peak_usage_bps = self.peak_usage_bps.max(self.current_usage_bps(now_ms));
    }

    #[inline]
    fn current_usage_bps(&self, now_ms: u64) -> u64 {
        if self.window_started_ms == 0 {
            return 0;
        }
        let elapsed_ms = now_ms.saturating_sub(self.window_started_ms).max(1);
        bytes_per_second(self.window_bytes, elapsed_ms)
    }

    #[inline]
    fn available_headroom_bps(&self, now_ms: u64) -> u64 {
        let capacity = self
            .estimated_bandwidth_bps
            .max(self.peak_bandwidth_bps)
            .max(1);
        capacity.saturating_sub(self.current_usage_bps(now_ms))
    }

    #[inline]
    pub(super) fn weight(&self, now_ms: u64) -> u64 {
        self.available_headroom_bps(now_ms).max(1)
    }

    #[inline]
    pub(super) fn snapshot(&self, now_ms: u64, auto_balancing_enabled: bool) -> AdaptiveLinkStats {
        let current_usage_bps = self.current_usage_bps(now_ms);
        let estimated_capacity_bps = self.estimated_bandwidth_bps.max(1);
        let peak_capacity_bps = self.peak_bandwidth_bps.max(estimated_capacity_bps);
        let available_headroom_bps = peak_capacity_bps.saturating_sub(current_usage_bps);
        AdaptiveLinkStats {
            auto_balancing_enabled,
            estimated_capacity_bps,
            peak_capacity_bps,
            current_usage_bps,
            peak_usage_bps: self.peak_usage_bps.max(current_usage_bps),
            available_headroom_bps,
            effective_weight: available_headroom_bps.max(1),
            last_observed_ms: self.last_observed_ms,
            sample_count: self.sample_count,
        }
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
