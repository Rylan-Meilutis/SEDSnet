//! Side TX admission, bulk victim scans and tracked allocations.

use super::*;

// A send leaf borrows proof of the existing side gate; it never re-enters it.
// The side's options and handler are read with the side check, under the
// same lock: the send leaf reads them before any callback runs, so a later
// re-read could only observe a change made after this admission.
pub(super) struct SideTxAdmission<'a> {
    pub(super) side: RouterSideId,
    pub(super) opts: RouterSideOptions,
    pub(super) handler: RouterTxHandlerFn,
    #[cfg(feature = "std")]
    pub(super) _guard: crate::lock::ActiveSideTxGuard<'a>,
    #[cfg(not(feature = "std"))]
    pub(super) _guard: crate::lock::ReentryGuard<'a>,
}

/// Reliable deliveries given up kept for `take_exhausted_reliable` (std).
#[cfg(feature = "std")]
pub(super) const EXHAUSTED_RECENT: usize = 8;

/// Both queues' bulk summaries at one threshold, with their victim
/// candidates: (receive, transmit).
#[cfg(any(feature = "std", feature = "fair-admission"))]
pub(super) type QueueSummaries = [(crate::queue::BulkSummary, Option<(usize, u8)>); 2];

/// The bulk loads of both queues from their summaries: the receive queue's
/// owner first, as a scan in queue order would record them.
#[cfg(any(feature = "std", feature = "fair-admission"))]
pub(super) fn summary_loads(summaries: &QueueSummaries) -> crate::admission_fairness::Loads {
    let mut loads = crate::admission_fairness::Loads::new();
    for (summary, _) in summaries {
        if let Some(owner) = summary.owner {
            loads.record_run(owner, summary.bytes, summary.count);
        }
    }
    loads
}

/// `bulk_victim`'s candidates for `owner` from the summaries.
#[cfg(any(feature = "std", feature = "fair-admission"))]
pub(super) fn summary_victim_scan(owner: u32, summaries: &QueueSummaries) -> BulkVictimScan {
    let mut scan = BulkVictimScan::default();
    for (queue, (summary, best)) in summaries.iter().enumerate() {
        if summary.owner != Some(owner) {
            continue;
        }
        scan.any[queue] = *best;
        scan.count += summary.count;
        let stream = (summary.stream != u64::MAX).then_some(summary.stream as u32);
        match scan.first_stream {
            None => scan.first_stream = Some(stream),
            Some(first) => scan.one_stream &= first == stream,
        }
        scan.one_stream &= summary.uniform;
    }
    scan
}

/// `bulk_loads_scan` over the tag lanes (`runs`: the receive queue's two
/// contiguous tag runs, then the transmit queue's): the loads (consecutive
/// items of one owner recorded as one run; `Loads` keeps first-occurrence
/// order, so the result is unchanged) and each queue's bulk summary, `None`
/// for a queue holding several owners' bulk.
#[cfg(any(feature = "std", feature = "fair-admission"))]
#[inline(never)]
pub(super) fn scan_bulk_loads(
    runs: [&[crate::queue::ItemTag]; 4],
    priority: u8,
) -> (
    crate::admission_fairness::Loads,
    [Option<crate::queue::BulkSummary>; 2],
) {
    let mut loads = crate::admission_fairness::Loads::new();
    let (mut run_owner, mut run_bytes, mut run_count) = (0u32, 0usize, 0usize);
    let mut summaries = [Some(crate::queue::BulkSummary::empty(priority)); 2];
    for (run, tags) in runs.into_iter().enumerate() {
        let base = if run % 2 == 0 { 0 } else { runs[run - 1].len() };
        let summary = &mut summaries[run / 2];
        for (offset, tag) in tags.iter().enumerate() {
            let (owner, _, cost, item_priority, has_owner, _) = tag.raw();
            if item_priority > priority || !has_owner {
                continue;
            }
            if let Some(current) = summary.as_mut()
                && !current.add(base + offset, *tag)
            {
                *summary = None;
            }
            if owner == run_owner && run_count != 0 {
                run_bytes = run_bytes.saturating_add(cost as usize);
                run_count += 1;
                continue;
            }
            if run_count != 0 {
                loads.record_run(run_owner, run_bytes, run_count);
            }
            (run_owner, run_bytes, run_count) = (owner, cost as usize, 1);
        }
    }
    if run_count != 0 {
        loads.record_run(run_owner, run_bytes, run_count);
    }
    (loads, summaries)
}

/// Per-queue candidates of one owner's bulk victim scan: the lowest-priority,
/// oldest item over all of the owner's streams, and whether every one of
/// its items carries the same stream (the usual case), which then makes the
/// candidates of that stream the same.
#[cfg(any(feature = "std", feature = "fair-admission"))]
pub(super) struct BulkVictimScan {
    any: [Option<(usize, u8)>; 2],
    pub(super) first_stream: Option<Option<u32>>,
    pub(super) one_stream: bool,
    pub(super) count: usize,
}

#[cfg(any(feature = "std", feature = "fair-admission"))]
impl Default for BulkVictimScan {
    fn default() -> Self {
        Self {
            any: [None, None],
            first_stream: None,
            one_stream: true,
            count: 0,
        }
    }
}

#[cfg(any(feature = "std", feature = "fair-admission"))]
impl BulkVictimScan {
    #[inline]
    pub(super) fn better(slot: &mut Option<(usize, u8)>, index: usize, priority: u8) {
        // Items arrive in queue order: only a strictly lower priority wins.
        if slot.is_none_or(|(_, best)| priority < best) {
            *slot = Some((index, priority));
        }
    }

    #[inline]
    pub(super) fn note(&mut self, queue: usize, stream: Option<u32>, priority: u8, index: usize) {
        Self::better(&mut self.any[queue], index, priority);
        if self.count == 0 {
            self.first_stream = Some(stream);
            self.one_stream = true;
        } else if self.one_stream && self.first_stream != Some(stream) {
            self.one_stream = false;
        }
        self.count += 1;
    }

    /// Candidates for the selected stream when they are known from the scan.
    pub(super) fn positions(&self, stream: Option<u32>) -> Option<[Option<(usize, u8)>; 2]> {
        match stream {
            None => Some(self.any),
            Some(ty) if self.one_stream && self.first_stream == Some(Some(ty)) => Some(self.any),
            Some(_) => None,
        }
    }
}

/// Routing state whose every mutable access advances a generation. A cached
/// route plan records the generations it was computed from, so no mutation
/// path, present or future, can leave a stale plan current.
#[derive(Default)]
pub(super) struct Tracked<T> {
    value: T,
    generation: u32,
}

impl<T> Tracked<T> {
    #[inline]
    pub(super) fn generation(&self) -> u32 {
        self.generation
    }
}

impl<T> Deref for Tracked<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> DerefMut for Tracked<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        self.generation = self.generation.wrapping_add(1);
        &mut self.value
    }
}

/// A queued send's payload-codec reservation, if it holds one.
pub(super) type SideReservation<'a> =
    Option<crate::payload_codec::QueueReservation<'a, RouterInner>>;

/// A route plan's sides; a cached plan needs no allocation.
pub(super) enum PlannedSides {
    One(Option<RouterSideId>),
    Many(Vec<RouterSideId>),
}

impl PlannedSides {
    pub(super) fn as_slice(&self) -> &[RouterSideId] {
        match self {
            Self::One(side) => side.as_slice(),
            Self::Many(sides) => sides,
        }
    }
}

/// Route permissions by (source side, destination side).
pub(super) type RouteOverrides = RouterMap<(Option<RouterSideId>, RouterSideId), bool>;
/// Route permissions by (source side, data type, destination side).
pub(super) type TypedRouteOverrides = RouterMap<(Option<RouterSideId>, u32, RouterSideId), bool>;
