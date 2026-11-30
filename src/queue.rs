use crate::{TelemetryError, TelemetryResult};
#[cfg(any(feature = "std", feature = "fair-admission"))]
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

// `BoundedDeque` behaviour, split by concern: fair-lane bookkeeping, removal and
// fair selection, and admission (push) paths.
mod lanes;
mod pop;
mod push;

/// Items stored in the queue must report (approximately) how much memory they
/// account for.
pub trait ByteCost {
    /// Approximate heap+payload memory attributable to this queued item.
    fn byte_cost(&self) -> usize;
    #[cfg(feature = "compact-packet-store")]
    fn park_for_queue(&mut self) -> TelemetryResult<()> {
        Ok(())
    }
}

/// Convert float multiplier to ratio (num, den).
#[inline]
fn float_to_ratio(mult: f64) -> (usize, usize) {
    const DEN: usize = 1024;
    // Multiplication by 1024 changes only the binary exponent. Decode the
    // bounded positive range directly instead of linking software f64 math
    // on Cortex-M. Preserve the former clamp/truncation and NaN behavior.
    if mult.is_nan() {
        return (DEN + 1, DEN);
    }
    let bits = mult.to_bits();
    let num = if bits >> 63 != 0 || bits < 1.01f64.to_bits() {
        1034
    } else if bits >= 16.0f64.to_bits() {
        16 * DEN
    } else {
        let exponent = ((bits >> 52) & 0x7ff) as u32 - 1023;
        let significand = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
        (significand >> (42 - exponent)) as usize
    };
    (num, DEN)
}

const PRIORITY_TURN_PENDING: u8 = 1;
const PRIORITY_TURN_ACTIVE: u8 = 2;
const PRIORITY_TURN_NESTED_ADMISSION: u8 = 4;

/// A double-ended queue with a maximum byte budget.
///
/// Policy:
/// - Byte budget is enforced by evicting from the front until the new item fits.
/// - `max_elems` is a hard cap. Fixed queues keep their initial allocation;
///   dynamic queues grow fallibly and reuse a slot if growth is refused.
/// - When the ring is full, we evict one item from the front before pushing.
/// - `cur_bytes` is kept consistent for *all* removal paths.
#[derive(Debug)]
#[cfg_attr(not(feature = "compact-packet-store"), derive(Clone))]
pub struct BoundedDeque<T> {
    q: VecDeque<T>,
    max_bytes: usize,
    cur_bytes: usize,
    max_elems: usize,
    grow_num: usize,
    grow_den: usize,
    fixed_capacity: bool,
    // Rotate bounded service opportunities through waiting lower bands.
    fair_priority_cursor: u8,
    // Deferred router fairness lives in existing queue padding, not entries.
    fair_owed_priority: u8,
    fair_owed_flags: u8,
    // Arbitration tags, allocated only while a full queue needs a victim.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    lane: Option<Box<TagLane>>,
}

// Hint bytes occupy the old queue padding on hosted and ARM targets; the
// optional tag lane adds one pointer where fair admission is built.
#[cfg(any(feature = "std", feature = "fair-admission"))]
const _: () = assert!(
    core::mem::size_of::<BoundedDeque<u8>>()
        == core::mem::size_of::<(
            VecDeque<u8>,
            usize,
            usize,
            usize,
            usize,
            usize,
            bool,
            u8,
            usize
        )>()
);
#[cfg(not(any(feature = "std", feature = "fair-admission")))]
const _: () = assert!(
    core::mem::size_of::<BoundedDeque<u8>>()
        == core::mem::size_of::<(VecDeque<u8>, usize, usize, usize, usize, usize, bool, u8)>()
);

#[cfg(any(feature = "std", feature = "fair-admission"))]
/// A queued item's arbitration class, as computed by the queue's owner:
/// an optional owner and, for owned items, an optional stream, with the
/// item's priority and byte cost so arbitration scans only the tags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ItemTag {
    owner: u32,
    stream: u32,
    cost: u32,
    priority: u8,
    flags: u8,
}

#[cfg(any(feature = "std", feature = "fair-admission"))]
impl ItemTag {
    const TAGGED: u8 = 1;
    const OWNER: u8 = 2;
    const STREAM: u8 = 4;

    pub(crate) fn new(owner: Option<u32>, stream: Option<u32>, priority: u8, cost: usize) -> Self {
        Self {
            owner: owner.unwrap_or(0),
            stream: stream.unwrap_or(0),
            // Queue costs are bounded by the queue budget; saturate anyway.
            cost: u32::try_from(cost).unwrap_or(u32::MAX),
            priority,
            flags: Self::TAGGED
                | if owner.is_some() { Self::OWNER } else { 0 }
                | if stream.is_some() { Self::STREAM } else { 0 },
        }
    }
    /// The packed form for tight scans: `owner` and `stream` are meaningful
    /// only under the `has_owner` / `has_stream` flags.
    #[inline(always)]
    pub(crate) fn raw(&self) -> (u32, u32, u32, u8, bool, bool) {
        (
            self.owner,
            self.stream,
            self.cost,
            self.priority,
            self.flags & Self::OWNER != 0,
            self.flags & Self::STREAM != 0,
        )
    }
    #[inline]
    pub(crate) fn priority(self) -> u8 {
        self.priority
    }
    #[inline]
    pub(crate) fn cost(self) -> usize {
        self.cost as usize
    }
    #[inline]
    pub(crate) fn owner(self) -> Option<u32> {
        (self.flags & Self::OWNER != 0).then_some(self.owner)
    }
    #[inline]
    pub(crate) fn stream(self) -> Option<u32> {
        (self.flags & Self::STREAM != 0).then_some(self.stream)
    }
    #[inline]
    fn is_tagged(self) -> bool {
        self.flags & Self::TAGGED != 0
    }
}

#[cfg(any(feature = "std", feature = "fair-admission"))]
/// One queue's owned items at or below a priority threshold, kept current
/// across every queue change while all of them have one owner. With it, the
/// bulk loads and the victim of a saturated queue need no scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BulkSummary {
    pub(crate) threshold: u8,
    /// `None`: no owned item at or below the threshold.
    pub(crate) owner: Option<u32>,
    pub(crate) count: usize,
    pub(crate) bytes: usize,
    /// The first item of the lowest priority among them: (index, priority).
    best: Option<(usize, u8)>,
    /// After that item left: look from this index for the next item of the
    /// same priority before trusting `best` again.
    resume: Option<(usize, u8)>,
    /// The first item's stream (`u64::MAX`: none), and whether all share it.
    pub(crate) stream: u64,
    pub(crate) uniform: bool,
}

#[cfg(any(feature = "std", feature = "fair-admission"))]
impl BulkSummary {
    const NO_STREAM: u64 = u64::MAX;

    pub(crate) fn empty(threshold: u8) -> Self {
        Self {
            threshold,
            owner: None,
            count: 0,
            bytes: 0,
            best: None,
            resume: None,
            stream: Self::NO_STREAM,
            uniform: true,
        }
    }

    fn counts(&self, tag: ItemTag) -> bool {
        tag.priority <= self.threshold && tag.owner().is_some()
    }

    /// Record an owned item at `index` (in queue order during a scan, or a
    /// newly added one). `false`: a second owner; the summary is unusable.
    #[must_use]
    pub(crate) fn add(&mut self, index: usize, tag: ItemTag) -> bool {
        if let Some((best, _)) = self.best.as_mut()
            && index <= *best
        {
            *best += 1;
        }
        if let Some((resume, _)) = self.resume.as_mut()
            && index < *resume
        {
            *resume += 1;
        }
        if !self.counts(tag) {
            return true;
        }
        let owner = tag.owner;
        let stream = tag.stream().map_or(Self::NO_STREAM, u64::from);
        match self.owner {
            Some(current) if current != owner => return false,
            Some(_) => self.uniform &= stream == self.stream,
            None => {
                self.owner = Some(owner);
                self.stream = stream;
                self.uniform = true;
            }
        }
        self.count += 1;
        self.bytes = self.bytes.saturating_add(tag.cost());
        let priority = tag.priority;
        match (self.best, self.resume) {
            // Earlier than every remaining candidate of its priority, or lower.
            (Some((best, lowest)), _)
                if priority < lowest || (priority == lowest && index < best) =>
            {
                self.best = Some((index, priority));
            }
            (None, Some((resume, lowest)))
                if priority < lowest || (priority == lowest && index < resume) =>
            {
                self.best = Some((index, priority));
                self.resume = None;
            }
            (None, None) if self.count == 1 => self.best = Some((index, priority)),
            _ => {}
        }
        true
    }

    /// Account for removing `tag` at `index`.
    fn remove(&mut self, index: usize, tag: ItemTag) {
        if self.counts(tag) && self.owner == Some(tag.owner) {
            self.count -= 1;
            self.bytes = self.bytes.saturating_sub(tag.cost());
            if self.count == 0 {
                *self = Self::empty(self.threshold);
                return;
            }
        }
        match self.best {
            Some((best, lowest)) if best == index => {
                self.best = None;
                self.resume = Some((index, lowest));
            }
            Some((best, lowest)) if index < best => self.best = Some((best - 1, lowest)),
            _ => {}
        }
        if let Some((resume, _)) = self.resume.as_mut()
            && index < *resume
        {
            *resume -= 1;
        }
    }

    /// The victim candidate: the first item of the lowest priority. Resolves
    /// a pending search over `tags` (queue order); `None` when it is unknown
    /// and the caller must rescan.
    pub(crate) fn best<'a>(
        &mut self,
        mut tags: impl Iterator<Item = &'a ItemTag>,
    ) -> Option<Option<(usize, u8)>> {
        if self.count == 0 {
            return Some(None);
        }
        if let Some(best) = self.best {
            return Some(Some(best));
        }
        let (resume, lowest) = self.resume?;
        let owner = self.owner?;
        let found = tags
            .by_ref()
            .skip(resume)
            .position(|tag| self.counts(*tag) && tag.owner == owner && tag.priority == lowest)?;
        self.best = Some((resume + found, lowest));
        self.resume = None;
        Some(self.best)
    }
}

/// One `ItemTag` per queued item, kept in step with every queue mutation.
/// An item enters untagged and is classified at most once per generation;
/// replacing or updating an item clears its tag. The lane is freed when the
/// queue empties, so its memory is held only through a saturation episode.
#[cfg(any(feature = "std", feature = "fair-admission"))]
#[derive(Clone, Debug)]
struct TagLane {
    tags: VecDeque<ItemTag>,
    generation: u32,
    summary: Option<BulkSummary>,
    // Untagged entries: classification visits the lane only while some exist.
    untagged: usize,
    // The tag of the item about to be added, when its owner already has it.
    hint: Option<ItemTag>,
}

#[cfg(feature = "compact-packet-store")]
impl<T: Clone> Clone for BoundedDeque<T> {
    fn clone(&self) -> Self {
        let mut q = VecDeque::with_capacity(self.q.capacity());
        q.extend(self.q.iter().cloned());
        Self {
            q,
            max_bytes: self.max_bytes,
            cur_bytes: self.cur_bytes,
            max_elems: self.max_elems,
            grow_num: self.grow_num,
            grow_den: self.grow_den,
            fixed_capacity: self.fixed_capacity,
            fair_priority_cursor: self.fair_priority_cursor,
            fair_owed_priority: self.fair_owed_priority,
            fair_owed_flags: self.fair_owed_flags,
            #[cfg(any(feature = "std", feature = "fair-admission"))]
            lane: self.lane.clone(),
        }
    }
}

// Admit queue storage before allocation. Fragmented board startup may fit a
// smaller fixed ring even when the requested full compact ring cannot fit.
#[inline(never)]
fn admitted_initial_capacity(mut capacity: usize, item_bytes: usize) -> usize {
    while capacity != 0 {
        // The constructor bounds capacity by max_bytes / item_bytes;
        // retry only halves it, so multiplication cannot overflow.
        let bytes = (capacity * item_bytes).saturating_add(64);
        if crate::memory_admission::check(bytes, bytes).is_ok() {
            return capacity;
        }
        capacity /= 2;
    }
    0
}

fn allocate_initial_ring<T>(mut capacity: usize, item_bytes: usize) -> VecDeque<T> {
    let mut ring = VecDeque::new();
    loop {
        capacity = admitted_initial_capacity(capacity, item_bytes);
        if capacity == 0 || ring.try_reserve_exact(capacity).is_ok() {
            break;
        }
        capacity /= 2;
    }
    ring
}

impl BoundedDeque<u64> {
    /// `contains` for an ID window: four comparisons per step, so the scan
    /// also stays short where the compiler does not unroll or vectorize.
    pub(crate) fn contains_id(&self, id: u64) -> bool {
        let (front, back) = self.q.as_slices();
        [front, back].into_iter().any(|ids| {
            let (chunks, rest) = ids.as_chunks::<4>();
            chunks.iter().any(|chunk| {
                (chunk[0] == id) | (chunk[1] == id) | (chunk[2] == id) | (chunk[3] == id)
            }) || rest.contains(&id)
        })
    }
}

impl<T: ByteCost> BoundedDeque<T> {
    /// Create new bounded deque with byte budget and element cap.
    ///
    /// `starting_elems` controls the initial allocation but will be clamped
    /// to `max_elems`.
    ///
    /// Notes:
    /// - `max_elems` is derived conservatively from `size_of::<T>()` because
    ///   `ByteCost` is dynamic. This prevents runaway element counts even if
    ///   `byte_cost()` is small.
    pub fn new(max_bytes: usize, starting_bytes: usize, grow_mult: f64) -> Self {
        if starting_bytes > max_bytes {
            panic!(
                "starting_bytes ({}) must be less than max_bytes ({}) to avoid conflicts",
                starting_bytes, max_bytes
            );
        }
        if max_bytes == 0 {
            panic!("max_bytes must be greater than 0");
        }
        if grow_mult < 1.0 {
            panic!("grow_mult must be at least 1.0");
        }
        let min_cost = size_of::<T>().max(1);
        let max_elems = (max_bytes / min_cost).max(1);
        let starting_elems = starting_bytes / min_cost;
        let start_cap = if cfg!(feature = "compact-packet-store") && grow_mult > 1.0 {
            max_elems
        } else {
            starting_elems.clamp(1, max_elems)
        };

        let (grow_num, grow_den) = float_to_ratio(grow_mult);

        Self {
            q: allocate_initial_ring(start_cap, min_cost),
            max_bytes,
            cur_bytes: 0,
            max_elems,
            grow_num,
            grow_den,
            fixed_capacity: grow_mult == 1.0 || cfg!(feature = "compact-packet-store"),
            fair_priority_cursor: u8::MAX,
            fair_owed_priority: 0,
            fair_owed_flags: 0,
            #[cfg(any(feature = "std", feature = "fair-admission"))]
            lane: None,
        }
    }

    /// Current length.
    #[inline]
    pub fn len(&self) -> usize {
        self.q.len()
    }

    /// Check if empty.
    #[allow(dead_code)]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.q.is_empty()
    }

    /// Get iterator over items.
    #[allow(dead_code)]
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.q.iter()
    }

    /// Check if item is contained in the queue.
    #[inline]
    pub fn contains(&self, v: &T) -> bool
    where
        T: PartialEq,
    {
        self.q.contains(v)
    }

    /// Clear all items.
    #[inline]
    pub fn clear(&mut self) {
        self.q.clear();
        self.lane_cleared();
        self.cur_bytes = 0;
        self.fair_priority_cursor = u8::MAX;
        // Invalidate the debt, but keep an active owner reserved until its
        // callback returns; a reentrant clear cannot create a stale completion.
        self.fair_owed_flags &= PRIORITY_TURN_ACTIVE;
    }

    /// Current used bytes (according to `ByteCost`).
    #[allow(dead_code)]
    #[inline]
    pub fn bytes_used(&self) -> usize {
        self.cur_bytes
    }

    /// Maximum allowed bytes.
    #[allow(dead_code)]
    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Maximum allowed elements (hard cap).
    #[allow(dead_code)]
    #[inline]
    pub fn max_elems(&self) -> usize {
        self.max_elems
    }

    /// Underlying `VecDeque` capacity, bounded by `max_elems`.
    #[allow(dead_code)]
    #[inline]
    pub fn capacity(&self) -> usize {
        self.q.capacity()
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "compact-packet-store"))]
mod arena_queue_tests;

#[cfg(all(test, not(feature = "compact-packet-store")))]
mod growth_tests;

#[cfg(test)]
mod startup_admission_tests;

#[cfg(test)]
mod growth_ratio_tests;

#[cfg(test)]
mod fair_selector_tests;
