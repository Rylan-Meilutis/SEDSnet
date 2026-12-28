//! Interleaved (v2) time sync exchange, transport stamps and clock discipline.
//!
//! The wire format is unchanged: see the v2 notes in `timesync.rs`. Everything
//! here is local bookkeeping keyed by the exchange words (seq, t1) and, for
//! transmit-complete reports, by the transport frame's length and hash.

use super::*;
use crate::timesync::{
    NetworkStampAge, TIMESYNC_SEQ_COUNTER_MASK, TIMESYNC_UTC_REPORT, TimeSyncLastStep,
    TimeSyncStatus, TimeSyncStepReason, decode_v2_receive_word, decode_v2_transmit_word,
    encode_utc_report_word, encode_v2_receive_word, encode_v2_transmit_word,
};
#[cfg(feature = "std")]
use crate::timesync::{UtcReferenceReport, decode_utc_report_word};
use crate::timesync_discipline::{
    ClockDiscipline, SyncState, TIMESYNC_MIN_DELAY_TOLERANCE_NS, decode_error_code,
    encode_error_code, exchange_path_delay, exchange_sample,
};

mod epoch_status;
mod exchange;
mod follow;
mod stamps;

/// Requests a follower keeps open for interleaved answers.
const EXCHANGES: usize = 4;
/// Requesters a responder remembers transmit stamps for (one per CAN peer).
const SERVED: usize = 6;
/// Time sync frames awaiting a transmit-complete report.
const TX_MARKS: usize = 4;
/// Received time sync frames awaiting processing.
#[cfg(feature = "std")]
const RX_MARKS: usize = 4;
/// Sides with a configured path asymmetry.
const ASYMMETRY_SIDES: usize = 2;
/// Locked followers exchange this many times less often (air budget).
pub(super) const LOCKED_REQUEST_DIVISOR: u64 = 4;
/// Bound at or below which a locked follower relaxes to the slow request rate.
pub(super) const RELAXED_REQUEST_BOUND_NS: u64 = 5_000_000;
/// Fastest request interval while acquiring.
pub(super) const FAST_REQUEST_MIN_MS: u64 = 250;
/// Before first lock a follower steps instead of slewing beyond this error.
const ACQUIRE_STEP_NS: u64 = 50_000_000;
/// Source error assumed for a responder that reports an unknown bound.
const UNKNOWN_SOURCE_ERROR_NS: u64 = 1_000_000_000;
/// Epoch transitions remembered for translating older stamps.
const EPOCH_LINKS: usize = 4;
/// Announces sent at [`EPOCH_ANNOUNCE_BURST_MS`] after an epoch change.
const EPOCH_ANNOUNCE_BURST: u8 = 4;
/// Interval of the announce burst after an epoch change, ms.
pub(super) const EPOCH_ANNOUNCE_BURST_MS: u64 = 150;

/// One remembered epoch transition: a stamp taken in `from` reads `delta_ns`
/// later in `to`'s time base.
#[derive(Debug, Clone, Copy, Default)]
struct EpochLink {
    from: u16,
    to: u16,
    delta_ns: i64,
}

#[derive(Debug, Clone, Copy)]
struct StepRecord {
    delta_ns: i64,
    reason: TimeSyncStepReason,
    from_epoch: u16,
    to_epoch: u16,
    at_mono_ns: u64,
}

/// Network time-base epoch of this node.
///
/// An epoch names one continuous time base. A node never steps its clock
/// backward without moving to a newer epoch, and never moves to an older one,
/// so one sender's `(epoch, timestamp)` stamps order its packets across every
/// step. A leading node starts a new epoch on each step of its own clock; a
/// follower adopts its source's epoch (stepping to the source at once) and
/// holds its clock while the source is in an older epoch; the leader adopts
/// a newer epoch its followers carry in their requests.
#[derive(Debug, Clone)]
pub(super) struct EpochState {
    pub(super) epoch: u16,
    /// Newest epoch seen on any received packet.
    pub(super) newest_seen: u16,
    /// Monotonic ns at which this node first heard of an epoch newer than its
    /// own (cleared once it reaches it): bounds the age of newer-epoch stamps.
    newer_since_ns: Option<u64>,
    /// Newest epoch carried by requests this node served (its followers).
    subtree: u16,
    /// This node served a request carrying its own current epoch: followers
    /// share its time base (a leader that has never been followed in its
    /// epoch, e.g. a restarted station, may join the network's instead).
    followed: bool,
    links: [EpochLink; EPOCH_LINKS],
    links_head: u8,
    last_step: Option<StepRecord>,
    steps: u32,
    /// The elected source is in an older epoch: the clock is held.
    pub(super) holding: bool,
    /// A local source may step a leading clock.
    pub(super) steps_allowed: bool,
    /// Announces still to send at the short burst interval after an epoch
    /// change, so lossy links learn of it within a fraction of a second.
    pub(super) announce_burst: u8,
    /// Mirror of `epoch` read without the runtime lock when stamping packets.
    shared: Arc<core::sync::atomic::AtomicU16>,
}

impl EpochState {
    pub(super) fn new(shared: Arc<core::sync::atomic::AtomicU16>) -> Self {
        Self {
            epoch: shared.load(core::sync::atomic::Ordering::Acquire),
            newest_seen: 0,
            newer_since_ns: None,
            subtree: 0,
            followed: false,
            links: [EpochLink::default(); EPOCH_LINKS],
            links_head: 0,
            last_step: None,
            steps: 0,
            holding: false,
            steps_allowed: true,
            announce_burst: 0,
            shared,
        }
    }

    /// Epoch this node's requests carry: its own, or a newer one a follower
    /// carried (so the leader learns of it through relays).
    fn request_epoch(&self) -> u16 {
        self.epoch.max(self.subtree)
    }

    /// Notes an epoch heard from the network (`true` when it is newer than
    /// every epoch heard before).
    pub(super) fn see(&mut self, epoch: u16, now_ns: u64) -> bool {
        if epoch > self.epoch && self.newer_since_ns.is_none() {
            self.newer_since_ns = Some(now_ns);
        }
        let newer = epoch > self.newest_seen;
        self.newest_seen = self.newest_seen.max(epoch);
        newer
    }

    /// Milliseconds since this node first heard of an epoch newer than its own.
    fn newer_since_ms(&self, now_ns: u64) -> u64 {
        self.newer_since_ns
            .map_or(0, |at| now_ns.saturating_sub(at) / 1_000_000)
    }

    fn record(&mut self, to: u16, delta_ns: i64, reason: TimeSyncStepReason, now_ns: u64) {
        let from = self.epoch;
        if to != from {
            self.announce_burst = EPOCH_ANNOUNCE_BURST;
            let head = usize::from(self.links_head);
            self.links[head] = EpochLink { from, to, delta_ns };
            self.links_head = ((head + 1) % EPOCH_LINKS) as u8;
            self.epoch = to;
            self.followed = false;
            self.newest_seen = self.newest_seen.max(to);
            self.shared.store(to, core::sync::atomic::Ordering::Release);
            if self.newest_seen <= to {
                self.newer_since_ns = None;
            }
        }
        self.steps = self.steps.saturating_add(1);
        self.last_step = Some(StepRecord {
            delta_ns,
            reason,
            from_epoch: from,
            to_epoch: to,
            at_mono_ns: now_ns,
        });
    }

    /// Next epoch for a step of this node's own clock: newer than every epoch
    /// it has seen, so no other time base can already carry the number.
    fn next_epoch(&self) -> u16 {
        self.epoch
            .max(self.newest_seen)
            .max(self.subtree)
            .saturating_add(1)
            .min(crate::packet::MAX_TIME_EPOCH)
    }

    /// Translates a stamp taken in `epoch` into this node's current time base:
    /// the sum of remembered step deltas from that epoch to now.
    fn translate(&self, epoch: u16) -> Option<i64> {
        let mut at = epoch;
        let mut total = 0i64;
        for _ in 0..=EPOCH_LINKS {
            if at == self.epoch {
                return Some(total);
            }
            let link = self
                .links
                .iter()
                .find(|l| l.from == at && l.to != l.from && l.to > at)?;
            total = total.saturating_add(link.delta_ns);
            at = link.to;
        }
        None
    }

    fn last_step(&self, now_ns: u64) -> Option<TimeSyncLastStep> {
        self.last_step.map(|r| TimeSyncLastStep {
            delta_ns: r.delta_ns,
            reason: r.reason,
            from_epoch: r.from_epoch,
            to_epoch: r.to_epoch,
            age_ms: now_ns.saturating_sub(r.at_mono_ns) / 1_000_000,
        })
    }
}

/// The newest plausible-UTC `(epoch, timestamp)` heard on any received
/// packet and the local monotonic instant it was heard, kept under its own small
/// lock, never the time sync runtime's. It stands in for network time only while this node has none of
/// its own (it cannot sync: no reachable source, a broken exchange), so command
/// windows stay judgeable from the stamps the station sends: a lower bound of
/// network time advanced by local elapsed time, re-anchored (either direction)
/// by a newer epoch and never moved back inside one.
pub(super) struct HeardStamp(RouterMutex<Option<(u16, u64, u64)>>);

impl core::fmt::Debug for HeardStamp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HeardStamp")
    }
}

impl Default for HeardStamp {
    fn default() -> Self {
        Self(RouterMutex::new(None))
    }
}

impl HeardStamp {
    fn read(&self, now_mono_ms: u64) -> Option<(u16, u64)> {
        self.0
            .lock()
            .map(|(epoch, ms, at)| (epoch, ms.saturating_add(now_mono_ms.saturating_sub(at))))
    }

    fn note(&self, epoch: u16, ms: u64, now_mono_ms: u64) {
        if ms < TIMESYNC_UTC_FLOOR_MS {
            return;
        }
        let mut heard = self.0.lock();
        let current = heard.map(|(e, m, at)| (e, m.saturating_add(now_mono_ms.saturating_sub(at))));
        if current.is_none_or(|cur| (epoch, ms) > cur) {
            *heard = Some((epoch, ms, now_mono_ms));
        }
    }
}

/// Nonces of time sync packets: a counter cycling through 128..=16383 (always
/// two ULEB128 bytes on the wire), unique across 16256 consecutive packets.
/// (Never one byte: one byte shorter time sync frames change which of an
/// announce and a response reaches a relay first over a radio, and a relay
/// that adopts a step from the announce lands a transit behind; see the
/// seeded radio sweeps in the radio sim tests.)
static TIMESYNC_NONCE: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);

/// Test only: restart the time sync nonce sequence at `seed`.
#[cfg(test)]
pub(crate) fn seed_timesync_nonce(seed: u16) {
    TIMESYNC_NONCE.store(seed, core::sync::atomic::Ordering::Relaxed);
}

pub(super) fn next_timesync_nonce() -> u16 {
    TIMESYNC_NONCE.fetch_add(1, core::sync::atomic::Ordering::Relaxed) % 16_256 + 128
}

/// What a follower did with a target from its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Follow {
    /// Disciplined or slewed as usual.
    Steered,
    /// Stepped (new epoch, or re-anchored forward).
    Stepped,
    /// Clock left alone (source in an older epoch, or diverged ahead).
    Held,
}

#[derive(Debug, Clone, Copy, Default)]
struct Exchange {
    used: bool,
    answered: bool,
    counter: u32,
    cookie: u64,
    t1_ns: u64,
    t4_ns: u64,
    t2_net_us: u64,
    source_error_ns: u64,
    request_len: u16,
    response_len: u16,
}

#[derive(Debug, Clone, Copy, Default)]
struct Served {
    used: bool,
    counter: u8,
    tag: u32,
    t3_net_us: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum MarkState {
    #[default]
    Empty,
    Queued,
    Handed,
}

#[derive(Debug, Clone, Copy, Default)]
struct TxMark {
    state: MarkState,
    response: bool,
    side: RouterSideId,
    word0: u64,
    word1: u64,
    requester_tag: u32,
    len: u32,
    hash: u32,
}

#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, Default)]
struct RxMark {
    used: bool,
    response: bool,
    tag: u32,
    word0: u64,
    word1: u64,
    rx_ns: u64,
    len: u16,
}

/// v2 exchange state held inside the router's time sync runtime.
#[derive(Debug, Clone, Default)]
pub(super) struct TimeSyncV2 {
    discipline: ClockDiscipline,
    source: Option<String>,
    exchanges: [Exchange; EXCHANGES],
    exchange_head: u8,
    served: [Served; SERVED],
    served_head: u8,
    tx_marks: [TxMark; TX_MARKS],
    tx_head: u8,
    #[cfg(feature = "std")]
    rx_marks: [RxMark; RX_MARKS],
    #[cfg(feature = "std")]
    rx_head: u8,
    /// (side, delay per frame byte after the stamps in ns, fixed asymmetry ns).
    asymmetry: [(RouterSideId, u32, i32); ASYMMETRY_SIDES],
    /// (side, physical minimum one-way delay after the stamps excluding the
    /// per-byte part, ns, stamping uncertainty of each end ns): a sample's
    /// error is bounded by how far its round trip exceeds the physical
    /// minimum, plus the stamping uncertainty.
    min_delay: [(RouterSideId, u32, u32); ASYMMETRY_SIDES],
    min_delay_len: u8,
    /// Exchanges rejected because their round trip measured below the
    /// path's physical minimum (a stamp was wrong).
    sub_minimum_rejects: u32,
    asymmetry_len: u8,
    ever_locked: bool,
    locked: bool,
    stratum: u8,
    /// Round trip of the newest answered request, ms (a responder that queues
    /// for seconds must not have more requests outstanding than slots).
    last_round_trip_ms: u32,
    rx_override: u64,
    /// A local reference (host clock, GPS) feeds this node's time; set by
    /// `timesync_local_quality_locked`.
    pub(super) local_reference: bool,
    /// Local UTC reference report to send: (offset ns, error ns, set at mono ns).
    utc_report: Option<(i64, u64, u64)>,
    /// Reports received from followers (newest last, at most 4).
    #[cfg(feature = "std")]
    utc_reports: [Option<UtcReferenceReport>; 4],
    #[cfg(feature = "std")]
    utc_reports_head: u8,
}

impl TimeSyncV2 {
    /// Clears everything except configured link asymmetries.
    pub(super) fn reset(&mut self) {
        let asymmetry = self.asymmetry;
        let asymmetry_len = self.asymmetry_len;
        let min_delay = self.min_delay;
        let min_delay_len = self.min_delay_len;
        let sub_minimum_rejects = self.sub_minimum_rejects;
        *self = Self::default();
        self.asymmetry = asymmetry;
        self.asymmetry_len = asymmetry_len;
        self.min_delay = min_delay;
        self.min_delay_len = min_delay_len;
        self.sub_minimum_rejects = sub_minimum_rejects;
    }

    /// Exchanges rejected for a round trip below the physical minimum.
    pub(super) fn sub_minimum_rejects(&self) -> u32 {
        self.sub_minimum_rejects
    }

    fn path_entry(&self, side: Option<RouterSideId>) -> Option<(u32, u32)> {
        let side = side?;
        self.min_delay[..usize::from(self.min_delay_len)]
            .iter()
            .find(|(s, _, _)| *s == side)
            .map(|(_, min, stamp)| (*min, *stamp))
    }

    /// Mutable (min delay, stamp uncertainty) entry of a side, added when
    /// absent (`None` when every slot is taken).
    fn path_entry_mut(&mut self, side: RouterSideId) -> Option<&mut (RouterSideId, u32, u32)> {
        let len = usize::from(self.min_delay_len);
        if let Some(i) = self.min_delay[..len]
            .iter()
            .position(|(s, _, _)| *s == side)
        {
            return Some(&mut self.min_delay[i]);
        }
        if len >= ASYMMETRY_SIDES {
            return None;
        }
        self.min_delay[len] = (side, 0, 0);
        self.min_delay_len += 1;
        Some(&mut self.min_delay[len])
    }

    pub(super) fn has_samples_from(&self, sender: &str) -> bool {
        !self.discipline.is_empty() && self.source.as_deref() == Some(sender)
    }

    /// Receive instant of the frame being processed synchronously: the
    /// transport's stamp when given, else `now`.
    fn rx_instant(&self, now_mono_ns: u64) -> u64 {
        if self.rx_override != 0 {
            self.rx_override
        } else {
            now_mono_ns
        }
    }

    pub(super) fn discipline_is_empty(&self) -> bool {
        self.discipline.is_empty()
    }

    pub(super) fn is_locked(&self) -> bool {
        self.locked
    }

    /// Error bound of the discipline at `now_mono_ns` (no pending slew).
    pub(super) fn bound_ns(&self, now_mono_ns: u64) -> Option<u64> {
        self.discipline.error_bound_ns(now_mono_ns)
    }

    /// Round trip of the newest answered request, ms.
    pub(super) fn last_round_trip_ms(&self) -> u64 {
        u64::from(self.last_round_trip_ms)
    }

    /// Physical minimum round trip of one exchange (both one-way minima at
    /// their frame sizes), ns; 0 when the side's minimum is not described.
    fn min_round_trip_ns(&self, side: Option<RouterSideId>, ex: &Exchange) -> u64 {
        let Some(fixed) = self
            .path_entry(side)
            .map(|(min, _)| u64::from(min))
            .filter(|&m| m != 0)
        else {
            return 0;
        };
        let byte_ns = self.asymmetry[..usize::from(self.asymmetry_len)]
            .iter()
            .find(|(s, _, _)| Some(*s) == side)
            .map_or(0, |(_, b, _)| u64::from(*b));
        2 * fixed + byte_ns * (u64::from(ex.request_len) + u64::from(ex.response_len))
    }

    /// (response one-way delay - request one-way delay) / 2 for one exchange.
    fn asymmetry_ns(&self, side: Option<RouterSideId>, ex: &Exchange) -> i64 {
        side.and_then(|side| {
            self.asymmetry[..usize::from(self.asymmetry_len)]
                .iter()
                .find(|(s, _, _)| *s == side)
                .map(|(_, byte_ns, fixed)| {
                    let bytes = i64::from(ex.response_len) - i64::from(ex.request_len);
                    let sized = if ex.request_len == 0 || ex.response_len == 0 {
                        0
                    } else {
                        bytes * i64::from(*byte_ns) / 2
                    };
                    sized + i64::from(*fixed)
                })
        })
        .unwrap_or(0)
    }

    fn push_tx_mark(&mut self, mark: TxMark) {
        let slot = self
            .tx_marks
            .iter()
            .position(|m| m.state == MarkState::Empty)
            .unwrap_or_else(|| {
                let head = usize::from(self.tx_head);
                self.tx_head = ((head + 1) % TX_MARKS) as u8;
                head
            });
        self.tx_marks[slot] = mark;
    }

    #[cfg(not(feature = "std"))]
    fn take_rx(&mut self, _: u32, _: bool, _: u64, _: u64) -> Option<(u64, u16)> {
        None
    }

    #[cfg(feature = "std")]
    fn take_rx(&mut self, tag: u32, response: bool, word0: u64, word1: u64) -> Option<(u64, u16)> {
        let mark = self.rx_marks.iter_mut().find(|m| {
            m.used && m.response == response && m.tag == tag && m.word0 == word0 && m.word1 == word1
        })?;
        mark.used = false;
        Some((mark.rx_ns, mark.len))
    }

    fn served_for(&self, tag: u32) -> Option<&Served> {
        self.served.iter().find(|s| s.used && s.tag == tag)
    }

    fn note_served(&mut self, tag: u32, counter: u8, t3_net_us: u64) {
        let slot = self
            .served
            .iter()
            .position(|s| s.used && s.tag == tag)
            .or_else(|| self.served.iter().position(|s| !s.used))
            .unwrap_or_else(|| {
                let head = usize::from(self.served_head);
                self.served_head = ((head + 1) % SERVED) as u8;
                head
            });
        self.served[slot] = Served {
            used: true,
            counter,
            tag,
            t3_net_us,
        };
    }

    /// Forgets every exchange and transmit stamp: they were taken in a time
    /// base that just changed (a step or a new epoch on either end).
    pub(super) fn clear_exchanges(&mut self) {
        self.exchanges = Default::default();
        self.served = Default::default();
        self.tx_marks = Default::default();
        #[cfg(feature = "std")]
        {
            self.rx_marks = Default::default();
        }
    }

    /// Restarts acquisition after this node's time base changed: the samples
    /// describe the old base and lock must be proven again.
    pub(super) fn restart_acquisition(&mut self) {
        self.discipline.restart_keep_frequency();
        self.clear_exchanges();
        self.locked = false;
        self.ever_locked = false;
    }

    fn push_exchange(&mut self, exchange: Exchange) {
        let head = usize::from(self.exchange_head);
        self.exchanges[head] = exchange;
        self.exchange_head = ((head + 1) % EXCHANGES) as u8;
    }
}

fn frame_hash(bytes: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for &b in bytes {
        hash = (hash ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    hash
}

fn exchange_words(data: &RouterItem) -> Option<(DataType, u32, u64, u64)> {
    #[cfg(feature = "std")]
    let owned;
    let pkt = match data {
        RouterItem::Packet(p) => p,
        // Hosts queue received frames as packed bytes; decode only time sync
        // frames. Embedded receive paths process synchronously and take the
        // receive instant from the override instead (no decode, less flash).
        #[cfg(feature = "std")]
        RouterItem::Packed(bytes) => {
            let ty = crate::shared_bytes::with_slice(bytes, wire_format::scheduling_type)
                .ok()
                .flatten()?;
            if !matches!(ty, DataType::TimeSyncRequest | DataType::TimeSyncResponse) {
                return None;
            }
            owned = crate::shared_bytes::with_slice(bytes, |raw| {
                wire_format::unpack_packet_with_role_unchecked(raw, false)
            })
            .ok()?
            .ok()?;
            &owned
        }
        #[cfg(not(feature = "std"))]
        RouterItem::Packed(_) => return None,
    };
    let ty = pkt.data_type();
    if !matches!(ty, DataType::TimeSyncRequest | DataType::TimeSyncResponse) {
        return None;
    }
    let payload = pkt.payload();
    if payload.len() < 16 {
        return None;
    }
    let word = |i: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&payload[i * 8..i * 8 + 8]);
        u64::from_le_bytes(b)
    };
    Some((ty, timesync_sender_tag(pkt.sender()), word(0), word(1)))
}
