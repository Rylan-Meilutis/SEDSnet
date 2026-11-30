//! Sorted, deduplicated endpoint lists for routing decisions.
//!
//! Packets name a handful of endpoints; routing copies them, sorts and
//! dedups them several times per packet. Up to [`INLINE`] endpoints live on
//! the stack, so the common case allocates nothing.

use crate::DataEndpoint;
use alloc::vec::Vec;

const INLINE: usize = 4;

pub(crate) enum EndpointList {
    Inline {
        len: u8,
        eps: [DataEndpoint; INLINE],
    },
    Heap(Vec<DataEndpoint>),
}

impl Default for EndpointList {
    fn default() -> Self {
        Self::Inline {
            len: 0,
            eps: [DataEndpoint(0); INLINE],
        }
    }
}

impl EndpointList {
    /// The endpoints of `iter`, in order, duplicates kept.
    pub(crate) fn collected(iter: impl IntoIterator<Item = DataEndpoint>) -> Self {
        let mut list = Self::default();
        for ep in iter {
            list.push(ep);
        }
        list
    }

    /// The endpoints of `iter`, sorted ascending with duplicates removed.
    pub(crate) fn sorted_unique(iter: impl IntoIterator<Item = DataEndpoint>) -> Self {
        let mut list = Self::collected(iter);
        let values = list.as_mut_slice();
        crate::small_sort::sort(values);
        let mut kept = 0usize;
        for i in 0..values.len() {
            if kept == 0 || values[i] != values[kept - 1] {
                values[kept] = values[i];
                kept += 1;
            }
        }
        list.truncate(kept);
        list
    }

    fn push(&mut self, ep: DataEndpoint) {
        match self {
            Self::Inline { len, eps } if usize::from(*len) < INLINE => {
                eps[usize::from(*len)] = ep;
                *len += 1;
            }
            Self::Inline { len, eps } => {
                let mut heap = Vec::with_capacity(INLINE * 2);
                heap.extend_from_slice(&eps[..usize::from(*len)]);
                heap.push(ep);
                *self = Self::Heap(heap);
            }
            Self::Heap(heap) => heap.push(ep),
        }
    }

    fn truncate(&mut self, keep: usize) {
        match self {
            Self::Inline { len, .. } => *len = (*len).min(keep as u8),
            Self::Heap(heap) => heap.truncate(keep),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [DataEndpoint] {
        match self {
            Self::Inline { len, eps } => &mut eps[..usize::from(*len)],
            Self::Heap(heap) => heap,
        }
    }
}

impl core::ops::Deref for EndpointList {
    type Target = [DataEndpoint];

    fn deref(&self) -> &[DataEndpoint] {
        match self {
            Self::Inline { len, eps } => &eps[..usize::from(*len)],
            Self::Heap(heap) => heap,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(values: &[u32]) -> Vec<u32> {
        EndpointList::sorted_unique(values.iter().copied().map(DataEndpoint))
            .iter()
            .map(|ep| ep.0)
            .collect()
    }

    #[test]
    fn sorts_and_dedups_inline_and_spilled_lists() {
        assert_eq!(list(&[]), Vec::<u32>::new());
        assert_eq!(list(&[7]), [7]);
        assert_eq!(list(&[9, 3, 9, 3]), [3, 9]);
        assert_eq!(list(&[5, 1, 4, 1, 3, 2, 5, 9]), [1, 2, 3, 4, 5, 9]);
        let mut expected: Vec<u32> = (0..20).collect();
        expected.reverse();
        let input: Vec<u32> = expected.iter().chain(expected.iter()).copied().collect();
        expected.reverse();
        assert_eq!(list(&input), expected);
    }

    #[test]
    fn collected_keeps_order_and_duplicates() {
        let collected = |values: &[u32]| -> Vec<u32> {
            EndpointList::collected(values.iter().copied().map(DataEndpoint))
                .iter()
                .map(|ep| ep.0)
                .collect()
        };
        assert_eq!(collected(&[]), Vec::<u32>::new());
        assert_eq!(collected(&[9, 3, 9]), [9, 3, 9]);
        assert_eq!(collected(&[5, 1, 4, 1, 3, 2]), [5, 1, 4, 1, 3, 2]);
    }
}
