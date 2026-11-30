//! Time sync status, step reasons, stamp ages and health byte decoding.

/// Per-node time sync quality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncStatus {
    /// Lock state.
    pub state: crate::timesync_discipline::SyncState,
    /// Hops from the reference: 0 for the reference itself.
    pub stratum: u8,
    /// Estimated error bound of network time, ns (`u64::MAX` when unknown).
    pub error_bound_ns: u64,
    /// Correction still being slewed out, ns (positive: clock is behind).
    pub offset_ns: i64,
    /// Learned oscillator frequency correction, ppb.
    pub rate_ppb: i64,
    /// Age of the newest accepted exchange sample, ms (`u64::MAX` when none).
    pub last_sample_age_ms: u64,
    /// The node is the reference others follow.
    pub is_reference: bool,
    /// Network time-base epoch of this node's clock (see
    /// [`crate::packet::Packet::time_epoch`]). Advances on every step.
    pub epoch: u16,
    /// Newest epoch seen on any received packet. Above `epoch`, this node's
    /// time base is behind the network's and it is re-anchoring.
    pub newest_seen_epoch: u16,
    /// The elected source is in an older epoch than this node: this node keeps
    /// its clock until the source adopts a newer epoch (it learns of this node's
    /// epoch from its requests).
    pub holding: bool,
    /// Steps (and epoch changes) since start.
    pub steps: u32,
    /// The most recent step or epoch change, if any.
    pub last_step: Option<TimeSyncLastStep>,
    /// A local time source may step this node's clock (see
    /// [`crate::router::Router::set_timesync_steps_allowed`]).
    pub steps_allowed: bool,
}

/// Why a node's network time was stepped or its epoch changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TimeSyncStepReason {
    /// A local time source (operator, host or GPS time) disagreed with the
    /// leading node's clock by more than the step threshold.
    LocalSource = 1,
    /// [`crate::router::Router::step_local_network_time_ns`].
    Explicit = 2,
    /// Unanchored (uptime) time was replaced by UTC.
    UtcAnchor = 3,
    /// The elected source moved to a newer epoch; this node followed it.
    SourceEpoch = 4,
    /// Following in the same epoch, the error exceeded the step threshold:
    /// re-anchored forward (or either way before the node first locked in the
    /// epoch, while its stamps are still marked unsynced).
    Resync = 5,
    /// Following in the same epoch, the clock was ahead of its source by more
    /// than the step threshold: a newer epoch was announced to the source
    /// (no time change yet; the source adopts it and this node steps back).
    Diverged = 6,
    /// The epoch number advanced without a time change: a follower carried a
    /// newer epoch, which this leading node adopted.
    Renamed = 7,
    /// A leading node whose steps are inhibited heard a follower in a newer
    /// epoch on another time base (a leader restarted while steps are inhibited): it joined
    /// the network's time base instead of making the network step to its own.
    Joined = 8,
    /// [`crate::router::Router::raise_network_time_epoch`] advanced the epoch
    /// (a persisted epoch restored at boot); no time change.
    Raised = 9,
}

impl TimeSyncStepReason {
    /// Numeric code for C and Python.
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Short lowercase name.
    pub fn name(self) -> &'static str {
        match self {
            Self::LocalSource => "local_source",
            Self::Explicit => "explicit",
            Self::UtcAnchor => "utc_anchor",
            Self::SourceEpoch => "source_epoch",
            Self::Resync => "resync",
            Self::Diverged => "diverged",
            Self::Renamed => "renamed",
            Self::Joined => "joined",
            Self::Raised => "raised",
        }
    }
}

/// The most recent step or epoch change of a node's network time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncLastStep {
    /// New reading minus old reading at the step, ns (0 for a rename).
    pub delta_ns: i64,
    /// Why it happened.
    pub reason: TimeSyncStepReason,
    /// Epoch before.
    pub from_epoch: u16,
    /// Epoch after (equal to `from_epoch` for a forward re-anchor that kept it).
    pub to_epoch: u16,
    /// Age of the event, ms.
    pub age_ms: u64,
}

/// How a `(time_epoch, timestamp)` stamp relates to this node's network time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkStampAge {
    /// The stamp's epoch is this node's or one it can translate (a recent
    /// step): current network time minus the stamp, translated into the
    /// current time base, ms (negative: the stamp is in the future).
    Age(i64),
    /// The stamp is from a newer epoch than this node's clock: this node has
    /// not re-anchored yet (it is doing so, normally within one exchange); its
    /// clock cannot translate the stamp. `since_ms` is how long ago this node
    /// first heard of an epoch newer than its own (0 when this stamp is the
    /// first): a stamp from that epoch was taken after the network entered
    /// it, so its age is about `since_ms` at most (plus its transit).
    NewerEpoch {
        /// Milliseconds since this node first heard of a newer epoch.
        since_ms: u64,
    },
    /// The stamp is from an older epoch this node cannot translate: it was
    /// taken before a step that is no longer remembered, or by a node whose
    /// time base was never adopted. Treat it as stale.
    OlderEpoch,
    /// This node has no network time.
    NoTime,
}

impl NetworkStampAge {
    /// Freshness verdict for a validity window: the stamp is at most
    /// `max_age_ms` old and at most `max_ahead_ms` in the future. A stamp
    /// from a newer epoch than this node's clock passes while this node has
    /// known of that epoch for at most `max_age_ms` (it is re-anchoring and
    /// the stamp cannot be older than the epoch); an untranslatable older
    /// epoch, and no network time, never pass.
    pub fn is_fresh(self, max_age_ms: u64, max_ahead_ms: u64) -> bool {
        match self {
            Self::Age(age) => {
                age >= -(max_ahead_ms.min(i64::MAX as u64) as i64)
                    && age <= max_age_ms.min(i64::MAX as u64) as i64
            }
            Self::NewerEpoch { since_ms } => since_ms <= max_age_ms,
            Self::OlderEpoch | Self::NoTime => false,
        }
    }
}

/// Orders two `(time_epoch, timestamp_ms)` stamps of one network: epoch
/// first, then timestamp. Every node's epoch only grows and a node never steps
/// back inside an epoch, so this orders one sender's stamps across steps in
/// either direction, and stamps of different senders that share the
/// network's epochs.
#[inline]
pub fn compare_network_stamps(a: (u16, u64), b: (u16, u64)) -> core::cmp::Ordering {
    a.cmp(&b)
}

impl TimeSyncStatus {
    /// One-byte health summary for spare BOARD_HEALTH bits.
    ///
    /// Bit 7: synced (locked or holdover). Bits 0..7: 0 = not reported (a
    /// board without this firmware leaves the bits zero), 1..=126 = error
    /// bound code + 1 (see [`crate::timesync_discipline::encode_error_code`],
    /// codes above 125 saturate), 127 = bound unknown.
    pub fn health_byte(&self) -> u8 {
        let low = if self.error_bound_ns == u64::MAX {
            127
        } else {
            crate::timesync_discipline::encode_error_code(self.error_bound_ns).min(125) + 1
        };
        low | if self.state.is_synced() { 0x80 } else { 0 }
    }
}

/// Decodes [`TimeSyncStatus::health_byte`]: `None` when not reported, else
/// (synced, error bound ns or `u64::MAX` when unknown).
pub fn decode_health_byte(byte: u8) -> Option<(bool, u64)> {
    let low = byte & 0x7F;
    if low == 0 {
        return None;
    }
    let bound = if low == 127 {
        u64::MAX
    } else {
        crate::timesync_discipline::decode_error_code(low - 1)
    };
    Some((byte & 0x80 != 0, bound))
}
