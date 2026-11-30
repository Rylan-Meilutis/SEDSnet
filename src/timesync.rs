//! Time synchronization primitives, packet helpers, and network-clock utilities.
//!
//! This module:
//! - Defines the public time sync configuration and role-selection types.
//! - Encodes and decodes time sync announce/request/response packets.
//! - Tracks remote time sources and elects the current synchronization leader.
//! - Maintains partial or complete network time assembled from one or more sources.
//! - Provides a slewed clock that converges toward sampled network time without hard jumps.

use crate::OrdMap;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

use crate::router::{Router, encode_slice_le};
use crate::{
    DataEndpoint, DataType, TelemetryError, TelemetryResult, config::runtime_device_identifier,
    message_meta, packet::Packet,
};

mod clock;
mod network_time;
mod protocol;
mod slew;
mod status;
mod tracker;

pub use self::clock::*;
pub use self::network_time::*;
pub use self::protocol::*;
pub use self::slew::*;
pub use self::status::*;
pub use self::tracker::*;

/// Number of `u64` words carried by a time sync announce payload.
pub const TIMESYNC_ANNOUNCE_WORDS: usize = 2;
/// Number of `u64` words carried by a time sync request payload.
pub const TIMESYNC_REQUEST_WORDS: usize = 2;
/// Number of `u64` words carried by a time sync response payload.
pub const TIMESYNC_RESPONSE_WORDS: usize = 4;
/// Synthetic source identifier used for a remotely learned full-network-time source.
pub const INTERNAL_TIMESYNC_SOURCE_ID: &str = "__timesync_remote__";
/// Synthetic source identifier used for a locally supplied complete date+time source.
pub const LOCAL_TIMESYNC_FULL_SOURCE_ID: &str = "__timesync_local_full__";
/// Synthetic source identifier used for a locally supplied date-only source.
pub const LOCAL_TIMESYNC_DATE_SOURCE_ID: &str = "__timesync_local_date__";
/// Synthetic source identifier used for a locally supplied time-of-day source.
pub const LOCAL_TIMESYNC_TOD_SOURCE_ID: &str = "__timesync_local_tod__";
/// Synthetic source identifier used for a locally supplied sub-second source.
pub const LOCAL_TIMESYNC_SUBSEC_SOURCE_ID: &str = "__timesync_local_subsec__";
/// Earliest Unix millisecond (2020-01-01T00:00:00Z) accepted as real UTC.
/// Earlier readings are uptime or otherwise unanchored time.
pub const TIMESYNC_UTC_FLOOR_MS: u64 = 1_577_836_800_000;
/// Largest stratum that may be followed. A node re-serves at its source's stratum plus one.
pub const TIMESYNC_MAX_STRATUM: u8 = 15;
/// Stratum assumed for a legacy (unqualified) announce carrying plausible UTC.
pub const TIMESYNC_LEGACY_STRATUM: u8 = 8;
/// Forward error, in milliseconds, above which a verified exchange steps an anchored
/// clock; unanchored clocks step onto UTC whenever their error exceeds it.
pub(crate) const TIMESYNC_STEP_THRESHOLD_MS: u64 = 5_000;
/// Default [`TimeSyncConfig::step_threshold_ms`].
pub const TIMESYNC_DEFAULT_STEP_THRESHOLD_MS: u64 = 1_000;
/// Default [`TimeSyncConfig::reference_slew_ppm`]: a leading clock slews at
/// most 20 ppm, inside the frequency wander followers' disciplines allow for
/// (50 ppm), so they track it without losing lock or bound honesty.
pub const TIMESYNC_DEFAULT_REFERENCE_SLEW_PPM: u32 = 20;
const QUALITY_MARKER: u64 = 1 << 63;
const QUALITY_UNANCHORED: u64 = 1 << 62;
const QUALITY_PRIORITY_SHIFT: u32 = 36;
const QUALITY_PRIORITY_MAX: u64 = (1 << 26) - 1;
const QUALITY_STRATUM_SHIFT: u32 = 32;

/// Declares how a node participates in time synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSyncRole {
    /// Never originates time unless promoted by consumer fallback rules.
    Consumer,
    /// Always advertises itself as a time source.
    Source,
    /// Advertises itself only when it has usable time and no better source is active.
    Auto,
}

/// Configures time sync behavior for a router or tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncConfig {
    /// Local participation mode used for leader election and serving behavior.
    pub role: TimeSyncRole,
    /// Lower values are preferred during source selection.
    pub priority: u64,
    /// Maximum age before an announced source is considered inactive.
    pub source_timeout_ms: u64,
    /// Interval between local announce packets while acting as leader.
    pub announce_interval_ms: u64,
    /// Interval between request packets while following a remote source.
    pub request_interval_ms: u64,
    /// Allows a consumer with usable local time to promote itself when no remote source exists.
    pub consumer_promotion_enabled: bool,
    /// Largest rate, in parts per million, at which a follower slews out the
    /// phase error of its exchange discipline (small, measured corrections).
    pub max_slew_ppm: u32,
    /// Error, in milliseconds, above which network time is stepped instead of
    /// slewed: a local time source that disagrees with a leading node's clock
    /// by more than this steps it (unless steps are inhibited, see
    /// [`crate::router::Router::set_timesync_steps_allowed`]) and starts a new
    /// time-base epoch; a follower whose error exceeds it re-anchors at once.
    /// Smaller errors are slewed. Default 1000 ms.
    pub step_threshold_ms: u64,
    /// Largest rate, in parts per million, at which a leading node slews its
    /// own clock toward a local time source (operator/host time, GPS). Its
    /// followers see the slew as a change of the reference's frequency, which
    /// their exchange discipline tracks (and bounds honestly) only within its
    /// drift allowance ([`crate::timesync_discipline::TIMESYNC_DRIFT_ALLOWANCE_PPB`],
    /// 50 ppm): keep it below that. Default 20 ppm (72 ms per hour).
    pub reference_slew_ppm: u32,
}

impl Default for TimeSyncConfig {
    fn default() -> Self {
        Self {
            role: TimeSyncRole::Consumer,
            priority: 100,
            source_timeout_ms: 5_000,
            announce_interval_ms: 1_000,
            request_interval_ms: 1_000,
            consumer_promotion_enabled: true,
            max_slew_ppm: 50_000,
            step_threshold_ms: TIMESYNC_DEFAULT_STEP_THRESHOLD_MS,
            reference_slew_ppm: TIMESYNC_DEFAULT_REFERENCE_SLEW_PPM,
        }
    }
}

impl TimeSyncConfig {
    /// [`TimeSyncConfig::step_threshold_ms`] in nanoseconds (at least 1 ms).
    pub(crate) fn step_threshold_ns(&self) -> u64 {
        self.step_threshold_ms.max(1).saturating_mul(1_000_000)
    }
}

/// Describes the currently elected time sync leader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeSyncLeader {
    /// The local node is the current leader at the given effective priority.
    Local { priority: u64 },
    /// A remote node is the current leader.
    Remote(TimeSyncSource),
}

/// Snapshot of a remote time source learned from announce traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeSyncSource {
    /// Sender identifier for the remote source.
    pub sender: String,
    /// Advertised announce priority word. Lower is better. Qualified announces
    /// also carry time quality; see [`TimeSyncSource::quality`].
    pub priority: u64,
    /// Monotonic receive time, in milliseconds, of the last announce.
    pub last_announce_ms: u64,
    /// Network time value carried by the last announce, in Unix milliseconds.
    pub last_time_ms: u64,
}

impl TimeSyncSource {
    /// Decodes the time quality carried by the last announce.
    pub fn quality(&self) -> TimeSyncQuality {
        decode_timesync_quality(self.priority, self.last_time_ms)
    }
}

/// Time quality carried in the announce priority word.
///
/// Qualified announces set bit 63, set bit 62 for unanchored (non-UTC) time,
/// and carry a 26-bit priority in bits 36..62, the stratum in bits 32..36 and
/// the sender tag of the announcer's own source in bits 0..32 (0 for a
/// reference). Numeric order therefore still ranks anchored before unanchored,
/// then priority, then stratum, for decoders that only compare the word.
/// Legacy announces carry a plain priority and are anchored only when their
/// time is at or after [`TIMESYNC_UTC_FLOOR_MS`], at [`TIMESYNC_LEGACY_STRATUM`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncQuality {
    /// Time is traceable to a real UTC reference.
    pub anchored: bool,
    /// Hops from the reference. A reference announces stratum 0.
    pub stratum: u8,
    /// Configured priority of the reference. Lower is better.
    pub priority: u64,
    /// [`timesync_sender_tag`] of the source the announcer follows, or 0.
    pub upstream: u32,
}

impl TimeSyncQuality {
    fn rank(&self) -> (bool, u64, u8) {
        (!self.anchored, self.priority, self.stratum)
    }
}

/// Encodes a qualified announce priority word.
pub fn encode_timesync_priority(quality: TimeSyncQuality) -> u64 {
    QUALITY_MARKER
        | if quality.anchored {
            0
        } else {
            QUALITY_UNANCHORED
        }
        | (quality.priority.min(QUALITY_PRIORITY_MAX) << QUALITY_PRIORITY_SHIFT)
        | (u64::from(quality.stratum.min(TIMESYNC_MAX_STRATUM)) << QUALITY_STRATUM_SHIFT)
        | u64::from(quality.upstream)
}

/// Decodes the time quality of an announce priority word and its time.
/// Times before [`TIMESYNC_UTC_FLOOR_MS`] are never anchored.
pub fn decode_timesync_quality(priority: u64, time_ms: u64) -> TimeSyncQuality {
    let plausible = time_ms >= TIMESYNC_UTC_FLOOR_MS;
    if priority & QUALITY_MARKER == 0 {
        return TimeSyncQuality {
            anchored: plausible,
            stratum: if plausible {
                TIMESYNC_LEGACY_STRATUM
            } else {
                0
            },
            priority,
            upstream: 0,
        };
    }
    TimeSyncQuality {
        anchored: plausible && priority & QUALITY_UNANCHORED == 0,
        stratum: ((priority >> QUALITY_STRATUM_SHIFT) & 0xF) as u8,
        priority: (priority >> QUALITY_PRIORITY_SHIFT) & QUALITY_PRIORITY_MAX,
        upstream: priority as u32,
    }
}

/// Stable nonzero tag identifying a sender in qualified announces and targeted requests.
pub fn timesync_sender_tag(sender: &str) -> u32 {
    crate::packet::sender_address_u32(sender)
}

/// Reports whether tracker state changed after processing or pruning sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSyncUpdate {
    /// The active source selection stayed the same.
    NoChange,
    /// The active source selection changed.
    SourceChanged,
}

/// Decoded fields from a time sync request packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncRequestFields {
    /// Request sequence number chosen by the requester.
    pub seq: u64,
    /// Requester transmit timestamp in monotonic milliseconds.
    pub t1_ms: u64,
}

/// Decoded fields from a time sync response packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncResponseFields {
    /// Sequence number copied from the corresponding request.
    pub seq: u64,
    /// Original requester transmit timestamp in monotonic milliseconds.
    pub t1_ms: u64,
    /// Responder receive timestamp in network milliseconds.
    pub t2_ms: u64,
    /// Responder transmit timestamp in network milliseconds.
    pub t3_ms: u64,
}

/// Decoded fields from a time sync announce packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncAnnounceFields {
    /// Advertised source priority. Lower is better.
    pub priority: u64,
    /// Advertised network time in Unix milliseconds.
    pub time_ms: u64,
}

/// Result of a four-timestamp offset/delay computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncSample {
    /// Estimated clock offset in milliseconds from requester to responder.
    pub offset_ms: i64,
    /// Estimated round-trip path delay in milliseconds.
    pub delay_ms: u64,
}

#[cfg(test)]
mod calendar_tests;

#[cfg(test)]
mod slew_absolute_target_tests;

/// The Cortex-M fast paths (no 64/128-bit software division) give exactly
/// the results of the straightforward formulas they replaced.
#[cfg(test)]
mod fast_path_equivalence_tests;
