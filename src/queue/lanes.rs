//! Arbitration tag lanes kept beside the ring while fair admission is enabled.

use super::*;

#[cfg(any(feature = "std", feature = "fair-admission"))]
impl<T: ByteCost> BoundedDeque<T> {
    // ---- tag lane bookkeeping (no-ops while no lane is allocated) ----

    #[inline]
    pub(super) fn lane_added(&mut self, index: usize) {
        let Some(lane) = self.lane.as_mut() else {
            return;
        };
        let len = lane.tags.len();
        let grows = len == lane.tags.capacity();
        let room = !grows
            || (crate::memory_admission::check(
                (len + 1).saturating_mul(2 * size_of::<ItemTag>()),
                (len + 1).saturating_mul(2 * size_of::<ItemTag>()),
            )
            .is_ok()
                && lane.tags.try_reserve(1).is_ok());
        if room {
            match lane.hint.take() {
                Some(tag) => {
                    lane.tags.insert(index, tag);
                    if let Some(summary) = lane.summary.as_mut()
                        && !summary.add(index, tag)
                    {
                        lane.summary = None;
                    }
                }
                None => {
                    lane.tags.insert(index, ItemTag::default());
                    lane.untagged += 1;
                    // An unclassified item: the summary cannot know its class.
                    lane.summary = None;
                }
            }
        } else {
            self.lane = None;
        }
    }

    /// Whether adding an item of `cost` must first evict one (the limits
    /// `push_back_prioritized_select` checks, before any ring growth).
    pub(crate) fn needs_victim_for(&self, cost: usize) -> bool {
        self.cur_bytes.saturating_add(cost) > self.max_bytes
            || self.q.len() >= self.max_elems
            || (self.fixed_capacity && self.q.len() >= self.q.capacity())
    }

    /// The tags in queue order, when every item is tagged under schema
    /// `generation` (else `None`: classify directly).
    pub(crate) fn current_tags(&self, generation: u32) -> Option<(&[ItemTag], &[ItemTag])> {
        let lane = self.lane.as_ref()?;
        (lane.generation == generation && lane.untagged == 0 && lane.tags.len() == self.q.len())
            .then_some(lane.tags.as_slices())
    }

    /// Whether arbitration tags are being kept (a saturation episode).
    pub(crate) fn tagging(&self) -> bool {
        self.lane.is_some()
    }

    /// Offer the tag of the next item to be added, computed under schema
    /// `generation` by the same classifier `tag_items` uses. Clear it with
    /// `clear_tag_hint` whether or not the item was added.
    pub(crate) fn set_tag_hint(&mut self, generation: u32, tag: ItemTag) {
        if let Some(lane) = self.lane.as_mut()
            && lane.generation == generation
        {
            lane.hint = Some(tag);
        }
    }

    pub(crate) fn clear_tag_hint(&mut self) {
        if let Some(lane) = self.lane.as_mut() {
            lane.hint = None;
        }
    }

    #[inline]
    pub(super) fn lane_cleared(&mut self) {
        self.lane = None;
    }

    #[inline]
    pub(super) fn lane_removed(&mut self, index: usize) {
        if let Some(lane) = self.lane.as_mut() {
            if let Some(tag) = lane.tags.remove(index) {
                if !tag.is_tagged() {
                    lane.untagged -= 1;
                    lane.summary = None;
                } else if let Some(summary) = lane.summary.as_mut() {
                    summary.remove(index, tag);
                }
            }
            if self.q.is_empty() {
                self.lane = None;
            }
        }
    }

    #[inline]
    pub(super) fn lane_changed(&mut self, index: usize) {
        if let Some(lane) = self.lane.as_mut()
            && let Some(tag) = lane.tags.get_mut(index)
            && tag.is_tagged()
        {
            *tag = ItemTag::default();
            lane.untagged += 1;
            lane.summary = None;
        }
    }

    /// Classify every untagged item (all of them after a generation change).
    /// `false`: there is no lane and `allocate` is false, or none could be
    /// allocated; the caller classifies directly.
    pub(crate) fn tag_items<C>(&mut self, generation: u32, allocate: bool, mut classify: C) -> bool
    where
        C: FnMut(&T) -> ItemTag,
    {
        if self.lane.is_none() {
            if !allocate {
                return false;
            }
            let len = self.q.len();
            let bytes = len
                .saturating_mul(size_of::<ItemTag>())
                .saturating_add(size_of::<TagLane>() + 16);
            if crate::memory_admission::check(bytes, bytes).is_err() {
                return false;
            }
            let mut tags = VecDeque::new();
            if tags.try_reserve_exact(len).is_err() {
                return false;
            }
            tags.resize(len, ItemTag::default());
            self.lane = Some(Box::new(TagLane {
                tags,
                generation,
                summary: None,
                untagged: len,
                hint: None,
            }));
        }
        let lane = self.lane.as_mut().expect("lane allocated above");
        debug_assert_eq!(lane.tags.len(), self.q.len());
        lane.hint = None;
        if lane.generation != generation {
            lane.tags
                .iter_mut()
                .for_each(|tag| *tag = ItemTag::default());
            lane.generation = generation;
            lane.untagged = lane.tags.len();
            lane.summary = None;
        }
        // New entries are usually the newest: look from the back, and stop
        // once none is left untagged.
        for (item, tag) in self.q.iter().zip(lane.tags.iter_mut()).rev() {
            if lane.untagged == 0 {
                break;
            }
            if !tag.is_tagged() {
                *tag = classify(item);
                debug_assert!(tag.is_tagged());
                lane.untagged -= 1;
            }
        }
        true
    }

    /// The queue's current bulk summary for `threshold`, with its victim
    /// candidate resolved, after `tag_items` succeeded. `None`: unknown (no
    /// summary, another threshold, several owners); rescan and `set_summary`.
    pub(crate) fn summary(&mut self, threshold: u8) -> Option<(BulkSummary, Option<(usize, u8)>)> {
        let lane = self.lane.as_mut()?;
        let summary = lane
            .summary
            .as_mut()
            .filter(|summary| summary.threshold == threshold)?;
        match summary.best(lane.tags.iter()) {
            Some(best) => Some((*summary, best)),
            None => {
                lane.summary = None;
                None
            }
        }
    }

    /// Install a summary built by scanning the current tags.
    pub(crate) fn set_summary(&mut self, summary: Option<BulkSummary>) {
        if let Some(lane) = self.lane.as_mut() {
            lane.summary = summary;
        }
    }

    /// The tags, in queue order (two contiguous runs), after `tag_items`
    /// succeeded.
    pub(crate) fn tags(&self) -> (&[ItemTag], &[ItemTag]) {
        let lane = self.lane.as_ref().expect("tag_items succeeded");
        debug_assert_eq!(lane.tags.len(), self.q.len());
        lane.tags.as_slices()
    }
}

/// Without fair admission no queue keeps arbitration tags.
#[cfg(not(any(feature = "std", feature = "fair-admission")))]
impl<T: ByteCost> BoundedDeque<T> {
    #[inline(always)]
    pub(super) fn lane_added(&mut self, _index: usize) {}
    #[inline(always)]
    pub(super) fn lane_removed(&mut self, _index: usize) {}
    #[inline(always)]
    pub(super) fn lane_changed(&mut self, _index: usize) {}
    #[inline(always)]
    pub(super) fn lane_cleared(&mut self) {}
}
