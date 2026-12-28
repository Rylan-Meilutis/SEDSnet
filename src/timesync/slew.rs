//! Slewed network clock that converges on sampled time without hard jumps.

/// Monotonic-anchor clock that slews toward target Unix time instead of stepping immediately.
///
/// Internally 64-bit (Unix ns fits until 2262); one shared multiply-divide
/// helper does the scaling, which keeps 128-bit code off small targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlewedNetworkClock {
    anchor_mono_ns: u64,
    pub(super) anchor_unix_ns: i64,
    pub(super) pending_adjust_ns: i64,
    max_slew_ppm: u32,
    /// Rate of the pending correction (`max_slew_ppm` unless a slower
    /// reference slew was requested), ppm.
    slew_ppm: u32,
    initialized: bool,
    /// Learned frequency correction of the local oscillator, ppb.
    rate_ppb: i64,
}

impl Default for SlewedNetworkClock {
    fn default() -> Self {
        Self {
            anchor_mono_ns: 0,
            anchor_unix_ns: 0,
            pending_adjust_ns: 0,
            max_slew_ppm: 50_000,
            slew_ppm: 50_000,
            initialized: false,
            rate_ppb: 0,
        }
    }
}

fn clamp_unix_ns(ns: i128) -> i64 {
    ns.clamp(0, i128::from(i64::MAX)) as i64
}

impl SlewedNetworkClock {
    /// Creates a new slewed clock with the given slew-rate cap in parts per million.
    pub fn new(max_slew_ppm: u32) -> Self {
        let max_slew_ppm = max_slew_ppm.min(999_999);
        Self {
            max_slew_ppm,
            slew_ppm: max_slew_ppm,
            ..Default::default()
        }
    }

    /// Returns `true` once the clock has received an initial anchor time.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Slew applied after `elapsed_ns` since the anchor, ns.
    fn applied_slew(&self, elapsed_ns: i64) -> i64 {
        let pending = self.pending_adjust_ns;
        if pending == 0 {
            return 0;
        }
        // Once the slew has run its course (the common case between
        // exchanges) the whole correction applies: floor(e*ppm/1e6) >= |p|
        // exactly when e*ppm >= |p|*1e6, so two multiplies replace the
        // software 64-bit division.
        if let (Some(budget), Some(needed)) = (
            elapsed_ns.checked_mul(i64::from(self.slew_ppm)),
            pending.checked_abs().and_then(|p| p.checked_mul(1_000_000)),
        ) && elapsed_ns >= 0
            && budget >= needed
        {
            return pending;
        }
        let max_adjust = crate::timesync_discipline::mul_div_pow10(
            elapsed_ns,
            i64::from(self.slew_ppm),
            1_000_000,
        );
        pending.clamp(-max_adjust, max_adjust)
    }

    fn read_ns(&self, now_mono_ns: u64) -> Option<i64> {
        if !self.initialized {
            return None;
        }
        let elapsed = now_mono_ns
            .saturating_sub(self.anchor_mono_ns)
            .min(i64::MAX as u64) as i64;
        let rate = if self.rate_ppb == 0 {
            0
        } else {
            crate::timesync_discipline::mul_div_pow10(elapsed, self.rate_ppb, 1_000_000_000)
        };
        Some(
            self.anchor_unix_ns
                .saturating_add(elapsed)
                .saturating_add(rate)
                .saturating_add(self.applied_slew(elapsed)),
        )
    }

    /// Reads the current estimated Unix time in nanoseconds from a monotonic timestamp.
    pub fn read_unix_ns(&self, now_mono_ns: u64) -> Option<i128> {
        self.read_ns(now_mono_ns).map(i128::from)
    }

    /// Reads the current estimated Unix time in milliseconds from a monotonic timestamp.
    pub fn read_unix_ms(&self, now_mono_ns: u64) -> Option<u64> {
        let unix_ns = self.read_ns(now_mono_ns)?;
        (unix_ns >= 0).then(|| crate::timesync_discipline::div_u64_1e6(unix_ns as u64))
    }

    /// `read_unix_ms(now_mono_ns).is_some()` without the millisecond division.
    pub(crate) fn has_unix_time(&self, now_mono_ns: u64) -> bool {
        self.read_ns(now_mono_ns)
            .is_some_and(|unix_ns| unix_ns >= 0)
    }

    /// Reads the clock at a monotonic instant that may precede the current
    /// anchor (a stamp taken before the last steering update), Unix ns.
    pub fn read_unix_ns_at(&self, mono_ns: u64) -> Option<i64> {
        if mono_ns >= self.anchor_mono_ns {
            return self.read_ns(mono_ns);
        }
        let before = (self.anchor_mono_ns - mono_ns).min(i64::MAX as u64) as i64;
        let anchor = self.read_ns(self.anchor_mono_ns)?;
        Some(
            anchor
                .saturating_sub(before)
                .saturating_sub(crate::timesync_discipline::mul_div(
                    before,
                    self.rate_ppb,
                    1_000_000_000,
                )),
        )
    }

    /// Correction still to be slewed out at `now_mono_ns`, ns (signed:
    /// positive when the clock reads behind its target).
    pub fn pending_signed_ns(&self, now_mono_ns: u64) -> i64 {
        if !self.initialized {
            return 0;
        }
        let elapsed = now_mono_ns
            .saturating_sub(self.anchor_mono_ns)
            .min(i64::MAX as u64) as i64;
        self.pending_adjust_ns
            .saturating_sub(self.applied_slew(elapsed))
    }

    /// Correction still to be slewed out at `now_mono_ns`, ns (absolute).
    pub fn pending_ns(&self, now_mono_ns: u64) -> u64 {
        self.pending_signed_ns(now_mono_ns).unsigned_abs()
    }

    /// Learned frequency correction, ppb.
    pub fn rate_ppb(&self) -> i64 {
        self.rate_ppb
    }

    /// Disciplines the clock toward a two-way-exchange target: sets the
    /// learned frequency and slews the remaining phase error. `allow_step`
    /// re-anchors directly (only before the follower first locks).
    pub(crate) fn discipline_ns(
        &mut self,
        now_mono_ns: u64,
        target_unix_ns: i64,
        rate_ppb: i64,
        allow_step: bool,
    ) {
        let current = self.read_ns(now_mono_ns);
        self.rate_ppb = rate_ppb;
        self.anchor_mono_ns = now_mono_ns;
        self.slew_ppm = self.max_slew_ppm;
        match current {
            Some(current) if !allow_step => {
                self.anchor_unix_ns = current;
                self.pending_adjust_ns = target_unix_ns.saturating_sub(current);
            }
            _ => {
                self.anchor_unix_ns = target_unix_ns;
                self.pending_adjust_ns = 0;
            }
        }
        self.initialized = true;
    }

    /// Steers toward an absolute reading with nanosecond resolution.
    pub fn steer_unix_ns(&mut self, now_mono_ns: u64, target_unix_ns: i64) {
        self.steer_unix_ns_at_rate(now_mono_ns, target_unix_ns, self.max_slew_ppm);
    }

    /// Steers toward an absolute reading, slewing the difference at no more
    /// than `slew_ppm` (capped by the clock's own maximum).
    pub fn steer_unix_ns_at_rate(&mut self, now_mono_ns: u64, target_unix_ns: i64, slew_ppm: u32) {
        let current = self.read_ns(now_mono_ns);
        self.anchor_mono_ns = now_mono_ns;
        self.slew_ppm = slew_ppm.clamp(1, self.max_slew_ppm.max(1));
        match current {
            Some(current) => {
                self.anchor_unix_ns = current;
                // The target is an absolute observation at `now`, not an
                // incremental correction: it replaces the residual error.
                self.pending_adjust_ns = target_unix_ns.saturating_sub(current);
            }
            None => {
                self.anchor_unix_ns = target_unix_ns;
                self.pending_adjust_ns = 0;
                self.initialized = true;
            }
        }
    }

    /// Re-anchors the clock at a target reading in either direction. Callers use
    /// this only when replacing unanchored time with time traceable to UTC.
    pub(crate) fn step_unix_ms(&mut self, now_mono_ns: u64, target_unix_ms: u64) {
        self.anchor_mono_ns = now_mono_ns;
        self.anchor_unix_ns = clamp_unix_ns(i128::from(target_unix_ms) * 1_000_000);
        self.pending_adjust_ns = 0;
        self.initialized = true;
    }

    /// Steers the clock toward a target Unix millisecond reading at the configured slew rate.
    pub fn steer_unix_ms(&mut self, now_mono_ns: u64, target_unix_ms: u64) {
        self.steer_unix_ns(
            now_mono_ns,
            clamp_unix_ns(i128::from(target_unix_ms) * 1_000_000),
        );
    }
}
