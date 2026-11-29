//! Removal paths: FIFO and fair-priority selection, deferred turns and retention.

use super::*;

impl<T: ByteCost> BoundedDeque<T> {
    /// Pop from front, updating byte count.
    pub fn pop_front(&mut self) -> Option<T> {
        let v = self.q.pop_front()?;
        self.lane_removed(0);
        self.cur_bytes = self.cur_bytes.saturating_sub(v.byte_cost());
        Some(v)
    }

    /// Pop in priority order while guaranteeing bounded service for an item
    /// already waiting at the lowest queued priority.
    #[cfg(test)]
    pub fn pop_front_fair<F>(
        &mut self,
        priority_burst: &mut u8,
        max_priority_burst: u8,
        priority_of: F,
    ) -> Option<T>
    where
        F: FnMut(&T) -> u8,
    {
        self.pop_front_fair_if(priority_burst, max_priority_burst, priority_of, |_| true)
    }

    /// Bounded fairness for a ready RX queue sorted by descending priority.
    /// Protected control never yields. The usual path checks only its ends;
    /// scan for the first low-priority item only once per bounded bulk burst.
    pub(crate) fn pop_front_bulk_fair<F>(
        &mut self,
        priority_burst: &mut u8,
        max_priority_burst: u8,
        priority_of: F,
    ) -> Option<T>
    where
        F: Fn(&T) -> u8,
    {
        let Some(front) = self.q.front().map(&priority_of) else {
            *priority_burst = 0;
            return None;
        };
        let lowest = self.q.back().map(&priority_of).unwrap_or(front);
        if front >= 200 || front == lowest {
            *priority_burst = 0;
            return self.pop_front();
        }
        if *priority_burst < max_priority_burst {
            *priority_burst += 1;
            return self.pop_front();
        }
        *priority_burst = 0;
        // Explicit indexing avoids a second generic iterator traversal on
        // small MCUs. The first match retains FIFO within the lowest priority.
        let mut index = 0;
        while self
            .q
            .get(index)
            .is_some_and(|item| priority_of(item) != lowest)
        {
            index += 1;
        }
        self.remove_pos(index)
    }

    /// Preserve priority fairness while leaving deferred work in owned storage.
    #[cfg(test)]
    pub(crate) fn pop_front_fair_if<F, G>(
        &mut self,
        priority_burst: &mut u8,
        max_priority_burst: u8,
        priority_of: F,
        mut eligible: G,
    ) -> Option<T>
    where
        F: FnMut(&T) -> u8,
        G: FnMut(&T) -> bool,
    {
        self.pop_front_fair_with_context(
            priority_burst,
            max_priority_burst,
            priority_of,
            |_, item| eligible(item),
        )
    }

    pub(crate) fn update_metadata<F>(&mut self, index: usize, update: F)
    where
        F: FnOnce(&mut T),
    {
        if let Some(item) = self.q.get_mut(index) {
            #[cfg(debug_assertions)]
            let before = item.byte_cost();
            update(item);
            #[cfg(debug_assertions)]
            debug_assert_eq!(before, item.byte_cost());
            self.lane_changed(index);
        }
    }

    #[cfg(test)]
    pub(crate) fn pop_front_fair_with_context<F, G>(
        &mut self,
        priority_burst: &mut u8,
        max_priority_burst: u8,
        priority_of: F,
        eligible: G,
    ) -> Option<T>
    where
        F: FnMut(&T) -> u8,
        G: FnMut(&VecDeque<T>, &T) -> bool,
    {
        let selected = self.select_front_fair_with_context(
            priority_burst,
            max_priority_burst,
            priority_of,
            eligible,
        )?;
        self.remove_pos(selected)
    }

    pub(crate) fn select_front_fair_deferred<F, G>(
        &mut self,
        priority_burst: &mut u8,
        max_priority_burst: u8,
        mut priority_of: F,
        mut eligible: G,
    ) -> Option<(usize, bool)>
    where
        F: FnMut(&T) -> u8,
        G: FnMut(&VecDeque<T>, &T) -> bool,
    {
        // A lone eligible item with no turn owed: the general selection picks
        // it, resets the burst and owes no turn (nothing ranks above it).
        if self.fair_owed_flags == 0 && self.q.len() == 1 && eligible(&self.q, &self.q[0]) {
            *priority_burst = 0;
            return Some((0, false));
        }
        if self.fair_owed_flags & PRIORITY_TURN_PENDING != 0
            && self.fair_owed_flags & PRIORITY_TURN_ACTIVE == 0
        {
            // A newly queued receipt/replay retains its existing control band,
            // but cannot postpone the owed lower band beyond the same bound.
            if *priority_burst < max_priority_burst
                && let Some(index) = self
                    .q
                    .iter()
                    .position(|item| priority_of(item) == u8::MAX && eligible(&self.q, item))
            {
                *priority_burst = priority_burst.saturating_add(1);
                return Some((index, false));
            }
            if let Some(index) = self.q.iter().position(|item| {
                priority_of(item) == self.fair_owed_priority && eligible(&self.q, item)
            }) {
                self.fair_owed_flags |= PRIORITY_TURN_ACTIVE;
                return Some((index, true));
            }
            if !self
                .q
                .iter()
                .any(|item| priority_of(item) == self.fair_owed_priority)
            {
                self.fair_owed_flags = 0;
            }
        }
        let before = (*priority_burst, self.fair_priority_cursor);
        let index = self.select_front_fair_with_context(
            priority_burst,
            max_priority_burst,
            &mut priority_of,
            &mut eligible,
        )?;
        let priority = priority_of(&self.q[index]);
        if self.fair_owed_flags & PRIORITY_TURN_PENDING != 0 {
            // Fallback work while the owner is temporarily absent/inflight
            // cannot spend or reset that owner's bounded control allowance.
            *priority_burst = before.0.max(*priority_burst).min(max_priority_burst);
        }

        // A temporarily ineligible/inflight owed band may not block other
        // bands, or lose its reservation to one of their selections.
        if self.fair_owed_flags == 0 && self.q.iter().any(|item| priority_of(item) > priority) {
            self.fair_owed_priority = priority;
            self.fair_owed_flags = PRIORITY_TURN_PENDING | PRIORITY_TURN_ACTIVE;
            *priority_burst = before.0;
            self.fair_priority_cursor = before.1;
            return Some((index, true));
        }
        Some((index, false))
    }

    /// The fairness rotation state (cursor, owed band, owed flags), so a
    /// selection that must not count as a service turn can be undone.
    pub(crate) fn fair_state(&self) -> (u8, u8, u8) {
        (
            self.fair_priority_cursor,
            self.fair_owed_priority,
            self.fair_owed_flags,
        )
    }

    pub(crate) fn restore_fair_state(&mut self, (cursor, owed_priority, owed_flags): (u8, u8, u8)) {
        self.fair_priority_cursor = cursor;
        self.fair_owed_priority = owed_priority;
        self.fair_owed_flags = owed_flags;
    }

    pub(crate) fn cancel_deferred_turn(&mut self) {
        self.fair_owed_flags &= PRIORITY_TURN_ACTIVE;
    }

    pub(crate) fn finish_deferred_turn(
        &mut self,
        priority: u8,
        owns: bool,
        admitted: bool,
        retained: bool,
        priority_burst: &mut u8,
    ) {
        if !owns && admitted && self.fair_owed_flags & PRIORITY_TURN_ACTIVE != 0 {
            self.fair_owed_flags |= PRIORITY_TURN_NESTED_ADMISSION;
        }
        if !owns
            || self.fair_owed_flags & PRIORITY_TURN_ACTIVE == 0
            || self.fair_owed_priority != priority
        {
            return;
        }
        if admitted || !retained {
            if self.fair_owed_flags & PRIORITY_TURN_PENDING != 0 {
                self.fair_priority_cursor = priority;
                *priority_burst = 0;
            }
            self.fair_owed_flags = 0;
        } else {
            // The owed band had its opportunity, but its transport capacity
            // can be independent of the control reserve. Keep its reservation
            // and permit another bounded control burst before retrying it.
            // Bound attempts, including refused urgent work, so independent
            // lower-band capacity also gets retried while controls are blocked.
            // A reentrant admission has already used that opportunity; do not
            // grant a second burst over its updated fairness accounting.
            if self.fair_owed_flags & PRIORITY_TURN_NESTED_ADMISSION == 0 {
                *priority_burst = 0;
            }
            self.fair_owed_flags &= !(PRIORITY_TURN_ACTIVE | PRIORITY_TURN_NESTED_ADMISSION);
        }
    }

    #[cfg(all(test, feature = "std"))]
    pub(crate) fn priority_fair_cursor(&self) -> u8 {
        self.fair_priority_cursor
    }
    /// Select a service slot without copying/removing its owned payload.
    /// Fairness cursor/burst updates match a normal pop; caller decides ownership.
    pub(crate) fn select_front_fair_with_context<F, G>(
        &mut self,
        priority_burst: &mut u8,
        max_priority_burst: u8,
        mut priority_of: F,
        mut eligible: G,
    ) -> Option<usize>
    where
        F: FnMut(&T) -> u8,
        G: FnMut(&VecDeque<T>, &T) -> bool,
    {
        let selected = {
            let mut first_ready = None;
            for (index, item) in self.q.iter().enumerate() {
                if eligible(&self.q, item) {
                    first_ready = Some((index, priority_of(item)));
                    break;
                }
            }
            let (front, front_priority) = first_ready?;
            let mut lower = front;
            let mut lower_priority = front_priority;
            let mut best_distance = u8::MAX;
            for (index, item) in self.q.iter().enumerate().skip(front + 1) {
                if !eligible(&self.q, item) {
                    continue;
                }
                let priority = priority_of(item);
                if priority >= front_priority {
                    continue;
                }
                let distance = self
                    .fair_priority_cursor
                    .wrapping_sub(priority)
                    .wrapping_sub(1);
                if lower == front || distance < best_distance {
                    lower = index;
                    lower_priority = priority;
                    best_distance = distance;
                }
            }
            if lower != front && *priority_burst >= max_priority_burst {
                *priority_burst = 0;
                self.fair_priority_cursor = lower_priority;
                lower
            } else {
                if lower != front {
                    *priority_burst = priority_burst.saturating_add(1);
                } else {
                    *priority_burst = 0;
                }
                front
            }
        };
        Some(selected)
    }

    #[inline]
    pub(crate) fn update_admitted<F>(
        &mut self,
        index: usize,
        new_cost: usize,
        update: F,
    ) -> TelemetryResult<()>
    where
        F: FnOnce(&mut T),
    {
        let old_cost = self.q.get(index).ok_or(TelemetryError::BadArg)?.byte_cost();
        let used = self
            .cur_bytes
            .saturating_sub(old_cost)
            .saturating_add(new_cost);
        if used > self.max_bytes {
            return Err(TelemetryError::Io("queue full"));
        }
        let item = self.q.get_mut(index).expect("admitted queue entry");
        update(item);
        debug_assert_eq!(item.byte_cost(), new_cost);
        self.cur_bytes = used;
        self.lane_changed(index);
        Ok(())
    }

    pub(crate) fn get(&self, index: usize) -> Option<&T> {
        self.q.get(index)
    }

    /// Pop from back, updating byte count.
    #[allow(dead_code)]
    pub fn pop_back(&mut self) -> Option<T> {
        let v = self.q.pop_back()?;
        self.lane_removed(self.q.len());
        self.cur_bytes = self.cur_bytes.saturating_sub(v.byte_cost());
        Some(v)
    }

    /// Remove the lowest-priority item from a deque populated with
    /// [`Self::push_back_prioritized`].
    pub(crate) fn pop_lowest_priority(&mut self) -> Option<T> {
        self.pop_back()
    }

    /// Return the priority of the lowest-priority queued item.
    ///
    /// Queues populated by [`Self::push_back_prioritized`] keep that item at
    /// the back, so shared-budget arbitration can compare queues without
    /// scanning or removing anything first.
    pub(crate) fn lowest_priority<F>(&self, mut priority_of: F) -> Option<u8>
    where
        F: FnMut(&T) -> u8,
    {
        self.q.back().map(&mut priority_of)
    }

    /// Remove item at position, updating byte count.
    pub fn remove_pos(&mut self, idx: usize) -> Option<T> {
        if idx == 0 {
            // The usual case (FIFO service): no general removal needed.
            return self.pop_front();
        }
        let v = self.q.remove(idx)?;
        self.lane_removed(idx);
        self.cur_bytes = self.cur_bytes.saturating_sub(v.byte_cost());
        Some(v)
    }

    /// Remove first occurrence of value, updating byte count.
    pub fn remove_value(&mut self, needle: &T)
    where
        T: PartialEq,
    {
        if let Some(idx) = self.q.iter().position(|x| x == needle) {
            let _ = self.remove_pos(idx);
        }
    }

    /// Retain only the elements specified by the predicate, updating byte count.
    pub fn retain<F>(&mut self, keep: F)
    where
        F: FnMut(&T) -> bool,
    {
        self.retain_observed(keep, core::mem::drop)
    }

    pub(crate) fn retain_observed<F, E>(&mut self, mut keep: F, mut evicted: E)
    where
        F: FnMut(&T) -> bool,
        E: FnMut(T),
    {
        let mut idx = 0;
        while idx < self.q.len() {
            let keep_item = self.q.get(idx).is_some_and(&mut keep);
            if keep_item {
                idx += 1;
            } else {
                if let Some(old) = self.remove_pos(idx) {
                    evicted(old);
                }
            }
        }
    }
}
