//! Network clock source table and leader election.

use super::*;

#[derive(Debug, Clone)]
struct NetworkTimeSourceState {
    pub(super) priority: u64,
    updated_mono_ms: u64,
    anchor_mono_ns: u64,
    ttl_ms: Option<u64>,
    time: PartialNetworkTime,
}

pub(crate) struct PreparedClockSource<'a>(crate::peer_record::Prepared<'a, NetworkTimeSourceState>);

pub(crate) struct PreparedTrackerSource<'a> {
    pub(super) ignore: bool,
    pub(super) sender: &'a str,
    pub(super) priority: u64,
    pub(super) recv_ms: u64,
    pub(super) time_ms: u64,
    pub(super) insert: Option<crate::peer_record::Prepared<'a, TimeSyncSource>>,
}

/// Aggregates multiple partial or complete time sources into a current network-time reading.
#[derive(Debug, Clone, Default)]
pub struct NetworkClock {
    sources: OrdMap<String, Box<NetworkTimeSourceState>>,
}

impl NetworkClock {
    /// Inserts or replaces a named source used when assembling current network time.
    pub fn update_source(
        &mut self,
        source: &str,
        priority: u64,
        time: PartialNetworkTime,
        updated_mono_ms: u64,
        anchor_mono_ns: u64,
        ttl_ms: Option<u64>,
    ) {
        // Keep the historical infallible signature. Failure preserves the
        // previous reading instead of publishing a partially replaced source.
        let _ = self.try_update_source(
            source,
            priority,
            time,
            updated_mono_ms,
            anchor_mono_ns,
            ttl_ms,
        );
    }

    /// Fallible source update. Allocation refusal preserves the prior reading.
    pub fn try_update_source(
        &mut self,
        source: &str,
        priority: u64,
        time: PartialNetworkTime,
        updated_mono_ms: u64,
        anchor_mono_ns: u64,
        ttl_ms: Option<u64>,
    ) -> TelemetryResult<()> {
        let update = self.prepare_source(
            source,
            priority,
            time,
            updated_mono_ms,
            anchor_mono_ns,
            ttl_ms,
        )?;
        self.commit_source(update);
        Ok(())
    }

    pub(crate) fn prepare_source<'a>(
        &self,
        source: &'a str,
        priority: u64,
        time: PartialNetworkTime,
        updated_mono_ms: u64,
        anchor_mono_ns: u64,
        ttl_ms: Option<u64>,
    ) -> TelemetryResult<PreparedClockSource<'a>> {
        crate::peer_record::prepare(
            &self.sources,
            source,
            NetworkTimeSourceState {
                priority,
                updated_mono_ms,
                anchor_mono_ns,
                ttl_ms,
                time,
            },
        )
        .map(PreparedClockSource)
    }

    pub(crate) fn commit_source(&mut self, update: PreparedClockSource<'_>) {
        update.0.commit(&mut self.sources);
    }

    /// Removes a previously registered source by identifier.
    pub fn remove_source(&mut self, source: &str) {
        self.sources.remove(source);
    }

    /// Drops sources whose optional TTL has expired relative to `now_mono_ms`.
    pub fn prune_expired(&mut self, now_mono_ms: u64) {
        self.sources.retain(|_, src| {
            src.ttl_ms
                .map(|ttl| now_mono_ms.saturating_sub(src.updated_mono_ms) <= ttl)
                .unwrap_or(true)
        });
    }

    /// Returns the best current reading by preferring complete sources, then merging partial ones.
    pub fn current_time(&self, now_mono_ns: u64) -> Option<NetworkTimeReading> {
        self.current_time_filtered(now_mono_ns, |_| true)
    }

    /// Sources whose identifier passes `keep`, in identifier order.
    fn filtered_sources(
        &self,
        keep: impl Fn(&str) -> bool,
    ) -> Vec<(&str, &NetworkTimeSourceState)> {
        self.sources
            .iter()
            .filter(|(name, _)| keep(name.as_str()))
            .map(|(name, src)| (name.as_str(), src.as_ref()))
            .collect()
    }

    /// Like [`Self::current_time`], using only sources whose identifier passes `keep`.
    /// `current_time_filtered(..).unix_time_ms` without building the calendar
    /// reading in the usual case (a complete source and a time before 2262).
    pub(crate) fn current_unix_ms_filtered(
        &self,
        now_mono_ns: u64,
        keep: impl Fn(&str) -> bool,
    ) -> Option<u64> {
        let sources = self.filtered_sources(keep);
        if sources.is_empty() {
            return None;
        }
        let full = best_source(&sources, |src| src.time.to_network_time().is_some());
        if let Some((_, src)) = full
            && let Some(base_ns) = src
                .time
                .to_network_time()
                .and_then(|base| base.as_unix_ns())
        {
            let elapsed_ns = now_mono_ns.saturating_sub(src.anchor_mono_ns);
            // In [0, i64::MAX] the calendar round trip is exact and lands
            // on floor(ns / 1e6); anything else takes the full path.
            if let Ok(ns) = u64::try_from(base_ns + elapsed_ns as i128)
                && ns <= i64::MAX as u64
            {
                return Some(crate::timesync_discipline::div_u64_1e6(ns));
            }
        }
        reading_from_sources(&sources, now_mono_ns).and_then(|reading| reading.unix_time_ms)
    }

    pub(crate) fn current_time_filtered(
        &self,
        now_mono_ns: u64,
        keep: impl Fn(&str) -> bool,
    ) -> Option<NetworkTimeReading> {
        let sources = self.filtered_sources(keep);
        if sources.is_empty() {
            return None;
        }
        reading_from_sources(&sources, now_mono_ns)
    }
}

/// The reading from non-empty filtered `sources`. One copy serves every
/// `keep` filter: the filter only decides which sources are collected.
fn reading_from_sources(
    sources: &[(&str, &NetworkTimeSourceState)],
    now_mono_ns: u64,
) -> Option<NetworkTimeReading> {
    let full = best_source(sources, |src| src.time.to_network_time().is_some());
    if let Some((_, src)) = full
        && let Some(base) = src.time.to_network_time()
    {
        let elapsed_ns = now_mono_ns.saturating_sub(src.anchor_mono_ns);
        if let Some(advanced) = advance_network_time(base, elapsed_ns) {
            return Some(NetworkTimeReading {
                unix_time_ms: advanced.as_unix_ms(),
                time: PartialNetworkTime::from(advanced),
            });
        }
    }

    // The best source of each field (year, month, day, hour, minute, second,
    // nanosecond) in one pass, with best_source's preference order.
    let mut best: [Option<(&str, &NetworkTimeSourceState)>; 7] = [None; 7];
    for &(name, src) in sources {
        let t = &src.time;
        let present = [
            t.year.is_some(),
            t.month.is_some(),
            t.day.is_some(),
            t.hour.is_some(),
            t.minute.is_some(),
            t.second.is_some(),
            t.nanosecond.is_some(),
        ];
        for (slot, present) in best.iter_mut().zip(present) {
            if present && slot.is_none_or(|current| prefers(name, src, current)) {
                *slot = Some((name, src));
            }
        }
    }
    let [year, month, day, hour, minute, second, subsec] = best.map(|b| b.map(|(_, src)| src));

    let mut merged = PartialNetworkTime {
        year: year.and_then(|src| src.time.year),
        month: month.and_then(|src| src.time.month),
        day: day.and_then(|src| src.time.day),
        hour: hour.and_then(|src| src.time.hour),
        minute: minute.and_then(|src| src.time.minute),
        second: second.and_then(|src| src.time.second),
        ..Default::default()
    };
    if let Some(src) = subsec {
        merged.nanosecond = src.time.nanosecond;
    }

    if let Some(time_src) = second.or(minute).or(hour)
        && merged.is_complete_date()
        && merged.is_complete_time()
    {
        merged.nanosecond = merged.nanosecond.or(Some(0));
        let base = merged.to_network_time()?;
        let elapsed_ns = now_mono_ns.saturating_sub(time_src.anchor_mono_ns);
        if let Some(advanced) = advance_network_time(base, elapsed_ns) {
            return Some(NetworkTimeReading {
                unix_time_ms: advanced.as_unix_ms(),
                time: PartialNetworkTime::from(advanced),
            });
        }
    }

    Some(NetworkTimeReading {
        unix_time_ms: None,
        time: merged,
    })
}

/// Whether source `name`/`src` is preferred over `current`: lower priority
/// value first, then the lower identifier.
fn prefers(
    name: &str,
    src: &NetworkTimeSourceState,
    (best_name, best_src): (&str, &NetworkTimeSourceState),
) -> bool {
    src.priority < best_src.priority || (src.priority == best_src.priority && name < best_name)
}

fn best_source<'a, F>(
    sources: &'a [(&'a str, &'a NetworkTimeSourceState)],
    predicate: F,
) -> Option<(&'a str, &'a NetworkTimeSourceState)>
where
    F: Fn(&NetworkTimeSourceState) -> bool,
{
    let mut best: Option<(&str, &NetworkTimeSourceState)> = None;
    for (name, src) in sources.iter().copied() {
        if predicate(src) && best.is_none_or(|current| prefers(name, src, current)) {
            best = Some((name, src));
        }
    }
    best
}
