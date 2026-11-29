//! Time sync tracker: request/response exchange state and sample filtering.

use super::*;

/// Tracks remote time sources and performs leader/source selection decisions.
#[derive(Debug, Clone)]
pub struct TimeSyncTracker {
    cfg: TimeSyncConfig,
    local_id: String,
    sources: OrdMap<String, Box<TimeSyncSource>>,
    current_source: Option<String>,
    local_anchored: bool,
    local_tag: u32,
}

impl TimeSyncTracker {
    /// Creates a tracker with the supplied time sync configuration.
    pub fn new(cfg: TimeSyncConfig) -> Self {
        let local_id = runtime_device_identifier();
        Self {
            cfg,
            local_tag: timesync_sender_tag(&local_id),
            local_id,
            sources: OrdMap::new(),
            current_source: None,
            local_anchored: false,
        }
    }

    /// Declares whether local candidate time is traceable to UTC. Defaults to
    /// `false`; anchored remote sources then outrank the local candidate.
    pub fn set_local_time_anchored(&mut self, anchored: bool) {
        self.local_anchored = anchored;
    }

    /// Sets the sender name downstream announces use to name this node as their source.
    pub(crate) fn set_local_sender(&mut self, sender: &str) {
        self.local_tag = timesync_sender_tag(sender);
    }

    /// Returns the tracker's active configuration.
    pub fn config(&self) -> TimeSyncConfig {
        self.cfg
    }

    pub(crate) fn set_step_policy(
        &mut self,
        step_threshold_ms: Option<u64>,
        reference_slew_ppm: Option<u32>,
    ) {
        if let Some(ms) = step_threshold_ms {
            self.cfg.step_threshold_ms = ms;
        }
        if let Some(ppm) = reference_slew_ppm {
            self.cfg.reference_slew_ppm = ppm;
        }
    }

    /// Returns the currently selected remote source, if any.
    pub fn current_source(&self) -> Option<&TimeSyncSource> {
        self.current_source
            .as_ref()
            .and_then(|sender| self.sources.get(sender).map(AsRef::as_ref))
    }

    /// Removes stale sources and re-runs source selection.
    pub fn refresh(&mut self, now_ms: u64) -> TimeSyncUpdate {
        self.sources
            .retain(|_, src| Self::source_is_active(src, now_ms, self.cfg.source_timeout_ms));
        self.reselect_source(now_ms)
    }

    /// Returns the best currently active remote source: anchored time first, then
    /// priority, stratum and sender ID. Sources that follow this node, or exceed
    /// [`TIMESYNC_MAX_STRATUM`], are never selected.
    pub fn best_active_source(&self, now_ms: u64) -> Option<&TimeSyncSource> {
        self.sources
            .values()
            .filter(|src| self.is_candidate(src, now_ms))
            .min_by(|a, b| {
                a.quality()
                    .rank()
                    .cmp(&b.quality().rank())
                    .then_with(|| a.sender.cmp(&b.sender))
            })
            .map(AsRef::as_ref)
    }

    fn is_candidate(&self, src: &TimeSyncSource, now_ms: u64) -> bool {
        let quality = src.quality();
        Self::source_is_active(src, now_ms, self.cfg.source_timeout_ms)
            && quality.upstream != self.local_tag
            && quality.stratum <= TIMESYNC_MAX_STRATUM
    }

    fn remote_may_lead(&self, now_ms: u64) -> bool {
        // Local UTC also outranks an unanchored remote for opportunistic roles.
        self.best_active_source(now_ms)
            .is_some_and(|src| !self.local_anchored || src.quality().anchored)
    }

    /// Returns the effective local candidate priority if the node may lead at `now_ms`.
    pub fn local_candidate_priority(&self, now_ms: u64, has_usable_time: bool) -> Option<u64> {
        match self.cfg.role {
            TimeSyncRole::Consumer => {
                if has_usable_time
                    && self.cfg.consumer_promotion_enabled
                    && !self.remote_may_lead(now_ms)
                {
                    Some(self.cfg.priority)
                } else {
                    None
                }
            }
            TimeSyncRole::Source => Some(self.cfg.priority),
            TimeSyncRole::Auto => {
                if has_usable_time && !self.remote_may_lead(now_ms) {
                    Some(self.cfg.priority)
                } else {
                    None
                }
            }
        }
    }

    /// Returns the elected leader between the local node and active remote sources.
    pub fn leader(&self, now_ms: u64, has_usable_time: bool) -> Option<TimeSyncLeader> {
        self.leader_ref(now_ms, has_usable_time).map(|leader| match leader {
            LeaderRef::Local { priority } => TimeSyncLeader::Local { priority },
            LeaderRef::Remote(remote) => TimeSyncLeader::Remote(remote.clone()),
        })
    }

    /// [`Self::leader`] into `out`, reusing its sender buffer: no allocation
    /// while the same remote stays elected.
    pub(crate) fn leader_into(
        &self,
        now_ms: u64,
        has_usable_time: bool,
        out: &mut Option<TimeSyncLeader>,
    ) {
        match self.leader_ref(now_ms, has_usable_time) {
            None => *out = None,
            Some(LeaderRef::Local { priority }) => *out = Some(TimeSyncLeader::Local { priority }),
            Some(LeaderRef::Remote(src)) => match out {
                Some(TimeSyncLeader::Remote(dst)) => {
                    dst.sender.clone_from(&src.sender);
                    dst.priority = src.priority;
                    dst.last_announce_ms = src.last_announce_ms;
                    dst.last_time_ms = src.last_time_ms;
                }
                _ => *out = Some(TimeSyncLeader::Remote(src.clone())),
            },
        }
    }

    /// Whether [`Self::leader`] is a remote source (no allocation).
    pub(crate) fn leader_is_remote(&self, now_ms: u64, has_usable_time: bool) -> bool {
        matches!(self.leader_ref(now_ms, has_usable_time), Some(LeaderRef::Remote(_)))
    }

    /// [`Self::leader`] without copying the remote source (no allocation).
    fn leader_ref(&self, now_ms: u64, has_usable_time: bool) -> Option<LeaderRef<'_>> {
        let local_priority = self.local_candidate_priority(now_ms, has_usable_time);
        let remote = self.best_active_source(now_ms);
        match (local_priority, remote) {
            (Some(priority), Some(remote)) => {
                let local = (!self.local_anchored, priority, 0);
                let remote_rank = remote.quality().rank();
                if local < remote_rank
                    || (local == remote_rank && self.local_id.as_str() < remote.sender.as_str())
                {
                    Some(LeaderRef::Local { priority })
                } else {
                    Some(LeaderRef::Remote(remote))
                }
            }
            (Some(priority), None) => Some(LeaderRef::Local { priority }),
            (None, Some(remote)) => Some(LeaderRef::Remote(remote)),
            (None, None) => None,
        }
    }

    /// Returns the priority to advertise in local announce packets when leading.
    pub fn local_announce_priority(&self, now_ms: u64, has_usable_time: bool) -> Option<u64> {
        let Some(LeaderRef::Local { priority }) = self.leader_ref(now_ms, has_usable_time) else {
            return None;
        };
        let tie_exists = self
            .sources
            .values()
            .filter(|src| self.is_candidate(src, now_ms))
            .map(|src| src.quality())
            .any(|q| q.priority == priority && q.stratum == 0 && q.anchored == self.local_anchored);
        Some(if tie_exists {
            priority.saturating_sub(1)
        } else {
            priority
        })
    }

    /// Returns `true` when the local node should currently emit announce packets.
    pub fn should_announce(&self, now_ms: u64, has_usable_time: bool) -> bool {
        self.local_announce_priority(now_ms, has_usable_time)
            .is_some()
    }

    /// Returns `true` when the local node should currently answer incoming requests.
    pub fn should_serve(&self, now_ms: u64, has_usable_time: bool) -> bool {
        self.should_announce(now_ms, has_usable_time)
    }

    /// Updates tracker state from an incoming announce packet.
    pub fn handle_announce(
        &mut self,
        pkt: &Packet,
        recv_ms: u64,
    ) -> TelemetryResult<TimeSyncUpdate> {
        let ann = decode_timesync_announce(pkt)?;
        if pkt.sender() == self.local_id.as_str() {
            return Ok(TimeSyncUpdate::NoChange);
        }

        let update = self.prepare_source(pkt.sender(), ann, recv_ms)?;
        Ok(self.commit_source(update))
    }

    pub(crate) fn prepare_source<'a>(
        &self,
        sender: &'a str,
        ann: TimeSyncAnnounceFields,
        recv_ms: u64,
    ) -> TelemetryResult<PreparedTrackerSource<'a>> {
        let ignore = sender == self.local_id.as_str();
        let insert = if ignore || self.sources.contains_key(sender) {
            None
        } else {
            let incoming = TimeSyncSource {
                sender: crate::peer_record::try_string(sender)?,
                priority: ann.priority,
                last_announce_ms: recv_ms,
                last_time_ms: ann.time_ms,
            };
            Some(crate::peer_record::prepare(
                &self.sources,
                sender,
                incoming,
            )?)
        };
        Ok(PreparedTrackerSource {
            ignore,
            sender,
            priority: ann.priority,
            recv_ms,
            time_ms: ann.time_ms,
            insert,
        })
    }

    pub(crate) fn commit_source(&mut self, update: PreparedTrackerSource<'_>) -> TimeSyncUpdate {
        if update.ignore {
            return TimeSyncUpdate::NoChange;
        }
        if let Some(insert) = update.insert {
            insert.commit(&mut self.sources);
        } else {
            let source = self
                .sources
                .get_mut(update.sender)
                .expect("prepared source remains present");
            source.priority = update.priority;
            source.last_announce_ms = update.recv_ms;
            source.last_time_ms = update.time_ms;
        }
        self.reselect_source(update.recv_ms)
    }

    /// Returns `true` when the current remote source is still within the active timeout window.
    pub fn is_source_active(&self, now_ms: u64) -> bool {
        self.current_source()
            .map(|s| Self::source_is_active(s, now_ms, self.cfg.source_timeout_ms))
            .unwrap_or(false)
    }

    fn source_is_active(src: &TimeSyncSource, now_ms: u64, timeout_ms: u64) -> bool {
        now_ms.saturating_sub(src.last_announce_ms) <= timeout_ms
    }

    fn reselect_source(&mut self, now_ms: u64) -> TimeSyncUpdate {
        // Compare in place: the selection rarely changes, and copying the
        // sender names allocated on every time sync poll.
        let best = self.best_active_source(now_ms).map(|src| src.sender.as_str());
        if best == self.current_source.as_deref() {
            return TimeSyncUpdate::NoChange;
        }
        self.current_source = best.map(String::from);
        TimeSyncUpdate::SourceChanged
    }
}

/// A borrowed [`TimeSyncLeader`].
enum LeaderRef<'a> {
    Local { priority: u64 },
    Remote(&'a TimeSyncSource),
}
