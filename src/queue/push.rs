//! Admission paths: growth, prepared batches, replacement and prioritized insertion.

use super::*;

impl<T: ByteCost> BoundedDeque<T> {
    fn prepare_push_fifo(&mut self, cost: usize) -> TelemetryResult<()> {
        if self.q.capacity() == 0 {
            return Err(TelemetryError::Io("queue unavailable"));
        }
        if cost > self.max_bytes {
            return Err(TelemetryError::PacketTooLarge(
                "Item exceeds maximum byte budget",
            ));
        }

        while !self.q.is_empty() && self.cur_bytes + cost > self.max_bytes {
            let _ = self.pop_front();
        }

        if self.q.len() >= self.max_elems {
            let _ = self.pop_front();
        }

        if !self.ensure_room_for_one() {
            // Reuse existing storage when allocator headroom refuses growth.
            let _ = self.pop_front();
        }
        Ok(())
    }

    /// Ensure there is room for one more element *without* `push_back` triggering growth.
    ///
    /// Multiplicative growth: new_cap = ceil(cap * grow_num / grow_den), capped at max_elems.
    /// Always guarantees progress by forcing target_cap >= cap + 1 when growing.
    fn ensure_room_for_one(&mut self) -> bool {
        let len = self.q.len();
        let cap = self.q.capacity();

        if len < cap {
            return true;
        }

        // A multiplier of exactly 1.0 deliberately disables live queue
        // reallocations. The bounded queue retains its startup capacity and
        // applies the existing priority/FIFO eviction policy when full.
        if self.fixed_capacity {
            let _ = self.pop_front();
            return true;
        }

        // Hard length cap: ring eviction.
        if len >= self.max_elems {
            let _ = self.pop_front();
            return true;
        }

        // If we've reached the cap (or allocator rounded capacity above it), don't grow.
        if cap >= self.max_elems {
            let _ = self.pop_front();
            return true;
        }

        // ---- multiplicative growth ----
        // Example: 2x => grow_num=2, grow_den=1
        // Example: 1.5x => grow_num=3, grow_den=2
        let grow_num: usize = self.grow_num; // must be >= 1
        let grow_den: usize = self.grow_den; // must be >= 1

        // ceil(cap * grow_num / grow_den) without floats:
        // (cap*grow_num + grow_den - 1) / grow_den
        let scaled = cap.saturating_mul(grow_num).saturating_add(grow_den - 1);
        let mut target_cap = scaled / grow_den;

        // Ensure we actually grow (avoid target_cap == cap).
        target_cap = target_cap.max(cap + 1);

        // Cap growth at max_elems.
        target_cap = target_cap.min(self.max_elems);

        // Reserve exactly the delta from current capacity to requested capacity.
        let add = target_cap.saturating_sub(cap);
        if add > 0 {
            // Reallocation temporarily holds both old and new buffers. Probe
            // the complete new allocation before touching the allocator, then
            // use fallible reservation so fragmentation cannot trigger OOM.
            let bytes = target_cap.saturating_mul(size_of::<T>()).saturating_add(32);
            if crate::memory_admission::check(bytes, bytes).is_err()
                || self.q.try_reserve_exact(add).is_err()
            {
                return false;
            }
        } else {
            // Shouldn't happen due to max(cap+1), but keep it safe.
            let _ = self.pop_front();
        }

        debug_assert!(self.q.len() < self.q.capacity());
        true
    }

    /// Pure, conservative reservation check: no growth, parking or eviction.
    /// The caller must keep exclusive queue ownership through commit.
    #[cfg(feature = "std")]
    pub(crate) fn fits_prepared_batch(&self, costs: &[usize]) -> bool {
        let Some(len) = self.q.len().checked_add(costs.len()) else {
            return false;
        };
        let Some(bytes) = costs
            .iter()
            .try_fold(self.cur_bytes, |n, cost| n.checked_add(*cost))
        else {
            return false;
        };
        len <= self.max_elems && len <= self.q.capacity() && bytes <= self.max_bytes
    }

    /// Infallible only after fits_prepared_batch under the same exclusive owner.
    /// Cached cost/priority were obtained before publication. No trait callbacks
    /// or allocator growth are introduced at this commit boundary.
    #[cfg(feature = "std")]
    pub(crate) fn push_prepared_batch_item<F>(
        &mut self,
        value: T,
        cost: usize,
        priority: u8,
        priority_of: F,
    ) where
        F: FnMut(&T) -> u8,
    {
        assert!(self.fits_prepared_batch(&[cost]));
        self.insert_prioritized_prepared(value, cost, priority, priority_of);
    }

    /// Replace one retained owner with a fully charged group under one owner.
    /// No allocation, growth, parking or eviction; costs are queue metadata.
    pub(crate) fn fits_replacement_group(&self, index: usize, costs: &[usize]) -> bool {
        let Some(old) = self.q.get(index) else {
            return false;
        };
        let Some(extra) = costs.len().checked_sub(1) else {
            return false;
        };
        let Some(len) = self.q.len().checked_add(extra) else {
            return false;
        };
        let Some(bytes) = self
            .cur_bytes
            .checked_sub(old.byte_cost())
            .and_then(|used| {
                costs
                    .iter()
                    .try_fold(used, |used, cost| used.checked_add(*cost))
            })
        else {
            return false;
        };
        len <= self.max_elems && len <= self.q.capacity() && bytes <= self.max_bytes
    }

    /// Caller already checked the single replacement under the same owner.
    pub(crate) fn replace_prepared_item(&mut self, index: usize, item: T, cost: usize) {
        let old = self
            .q
            .get(index)
            .expect("checked retained owner")
            .byte_cost();
        self.cur_bytes = self
            .cur_bytes
            .checked_sub(old)
            .unwrap()
            .checked_add(cost)
            .unwrap();
        self.q[index] = item;
        self.lane_changed(index);
    }

    /// Caller keeps the same exclusive owner between preflight and replacement.
    pub(crate) fn replace_prepared_group<F>(
        &mut self,
        index: usize,
        values: Vec<(T, usize)>,
        mut priority_of: F,
    ) where
        F: FnMut(&T) -> u8,
    {
        // Costs and values were checked as one transaction by the caller.
        assert!(!values.is_empty());
        let mut values = values.into_iter();
        let (first, cost) = values.next().expect("checked nonempty group");
        self.replace_prepared_item(index, first, cost);
        for (item, cost) in values {
            let priority = priority_of(&item);
            self.insert_prioritized_prepared(item, cost, priority, &mut priority_of);
        }
    }

    /// Push to back, evicting from front as needed to stay within byte budget.
    ///
    /// Guarantees:
    /// - Never grows allocation beyond `max_elems`; refused growth reuses a slot.
    /// - Maintains `cur_bytes` consistency.
    #[allow(unused_mut)]
    pub fn push_back(&mut self, mut v: T) -> TelemetryResult<()> {
        #[cfg(feature = "compact-packet-store")]
        v.park_for_queue()?;
        let cost = v.byte_cost();
        self.prepare_push_fifo(cost)?;

        // The growth/eviction pass has already made a slot available.
        self.q.push_back(v);
        self.lane_added(self.q.len() - 1);
        self.cur_bytes = self.cur_bytes.saturating_add(cost);
        Ok(())
    }

    /// Push while preserving descending priority order.
    ///
    /// `priority_of` must return a larger value for higher-priority items.
    /// Items with equal priority preserve FIFO order.
    pub fn push_back_prioritized<F>(&mut self, v: T, priority_of: F) -> TelemetryResult<()>
    where
        F: FnMut(&T) -> u8,
    {
        self.push_back_prioritized_observed(v, priority_of, core::mem::drop)
    }

    /// Observe removed entries so queue owners can release replay reservations.
    /// Refusing the incoming entry never reports it as an earlier eviction.
    pub(crate) fn push_back_prioritized_observed<F, E>(
        &mut self,
        v: T,
        mut priority_of: F,
        mut evicted: E,
    ) -> TelemetryResult<()>
    where
        F: FnMut(&T) -> u8,
        E: FnMut(T),
    {
        #[cfg(feature = "compact-packet-store")]
        let mut v = v;
        #[cfg(feature = "compact-packet-store")]
        v.park_for_queue()?;
        if self.q.capacity() == 0 {
            return Err(TelemetryError::Io("queue unavailable"));
        }
        let cost = v.byte_cost();
        if cost > self.max_bytes {
            return Err(TelemetryError::PacketTooLarge(
                "Item exceeds maximum byte budget",
            ));
        }

        let new_priority = priority_of(&v);
        // All admission limits share one eviction point. Besides avoiding
        // repeated priority checks, this guarantees every removed entry has
        // its reservation released exactly once.
        loop {
            let limit = self.cur_bytes.saturating_add(cost) > self.max_bytes
                || self.q.len() >= self.max_elems
                || (self.fixed_capacity && self.q.len() >= self.q.capacity());
            if !limit && self.ensure_room_for_one() {
                break;
            }
            let tail_priority = self.q.back().map(&mut priority_of).unwrap_or(0);
            if tail_priority > new_priority
                || (new_priority == 254 && tail_priority == new_priority)
            {
                return Err(TelemetryError::Io("priority queue saturated"));
            }
            let old = self
                .pop_back()
                .ok_or(TelemetryError::Io("queue unavailable"))?;
            evicted(old);
        }

        self.insert_prioritized_prepared(v, cost, new_priority, priority_of);
        Ok(())
    }

    // Call only after parking and all capacity/byte/element limits succeeded.
    // A selected victim must not be followed by a second admission pass that
    // can park again or choose a different entry to evict.
    fn insert_prioritized_prepared<F>(
        &mut self,
        v: T,
        cost: usize,
        new_priority: u8,
        mut priority_of: F,
    ) where
        F: FnMut(&T) -> u8,
    {
        // Priority insertion maintains descending order. Most sensor traffic
        // appends to its existing priority band; do not scan the whole backlog
        // just to discover that its insertion point is the tail.
        if self
            .q
            .back()
            .is_none_or(|tail| priority_of(tail) >= new_priority)
        {
            self.q.push_back(v);
            self.lane_added(self.q.len() - 1);
        } else if self
            .q
            .front()
            .is_some_and(|head| priority_of(head) < new_priority)
        {
            self.q.push_front(v);
            self.lane_added(0);
        } else {
            // Keep equal-priority FIFO order while locating a band boundary
            // in logarithmic work, including a wrapped backing ring.
            let index = self
                .q
                .partition_point(|existing| priority_of(existing) >= new_priority);
            self.q.insert(index, v);
            self.lane_added(index);
        }
        self.cur_bytes = self.cur_bytes.saturating_add(cost);
    }
    /// Apply a bounded cold-path selector before normal priority insertion.
    /// Preparing all limits first prevents the insertion fallback from evicting
    /// a different peer. Builds without fairness keep the original insertion.
    pub(crate) fn push_back_prioritized_select<F, V, E>(
        &mut self,
        v: T,
        mut priority_of: F,
        mut victim: V,
        mut evicted: E,
    ) -> TelemetryResult<()>
    where
        F: FnMut(&T) -> u8,
        V: FnMut(&Self, &T) -> Option<usize>,
        E: FnMut(T),
    {
        #[cfg(feature = "compact-packet-store")]
        let mut v = v;
        #[cfg(feature = "compact-packet-store")]
        v.park_for_queue()?;
        if self.q.capacity() == 0 {
            return Err(TelemetryError::Io("queue unavailable"));
        }
        let cost = v.byte_cost();
        if cost > self.max_bytes {
            return Err(TelemetryError::PacketTooLarge(
                "Item exceeds maximum byte budget",
            ));
        }
        let new_priority = priority_of(&v);
        loop {
            let limit = self.cur_bytes.saturating_add(cost) > self.max_bytes
                || self.q.len() >= self.max_elems
                || (self.fixed_capacity && self.q.len() >= self.q.capacity());
            if !limit && self.ensure_room_for_one() {
                break;
            }
            let index = victim(self, &v).ok_or(TelemetryError::Io("priority queue saturated"))?;
            let old_priority = self
                .q
                .get(index)
                .map(&mut priority_of)
                .ok_or(TelemetryError::Io("priority queue saturated"))?;
            if old_priority > new_priority || (new_priority == 254 && old_priority == new_priority)
            {
                return Err(TelemetryError::Io("priority queue saturated"));
            }
            if let Some(old) = self.remove_pos(index) {
                evicted(old);
            }
        }
        self.insert_prioritized_prepared(v, cost, new_priority, priority_of);
        Ok(())
    }
}
