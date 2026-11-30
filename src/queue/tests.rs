use super::*;

#[test]
fn refused_control_band_does_not_block_available_general_capacity() {
    let capacity = 16 * core::mem::size_of::<Item>();
    let mut queue = BoundedDeque::new(capacity, capacity, 1.0);
    for priority in [255, 254] {
        queue
            .push_back_prioritized(
                Item {
                    id: priority,
                    cost: 1,
                    priority,
                },
                |v| v.priority,
            )
            .unwrap();
    }
    let mut burst = 8;
    let mut delivered = None;
    for turn in 0..32 {
        let (index, owns) = queue
            .select_front_fair_deferred(&mut burst, 8, |v| v.priority, |_, _| true)
            .unwrap();
        let priority = queue.get(index).unwrap().priority;
        // The urgent partition stays blocked throughout. The ordinary
        // partition becomes usable independently at turn 12.
        let admitted = priority == 254 && turn >= 12;
        queue.finish_deferred_turn(priority, owns, admitted, !admitted, &mut burst);
        if admitted {
            delivered = Some(turn);
            break;
        }
    }
    assert!(
        delivered.is_some_and(|turn| turn <= 20),
        "refused urgent attempts starved ready general capacity: {delivered:?}"
    );
}

#[test]
fn refused_general_band_does_not_block_available_control_reserve() {
    // Match the RF transport's independent capacities: general traffic can
    // remain full after one of its two control-reserved slots opens.
    let capacity = 16 * core::mem::size_of::<Item>();
    let mut queue = BoundedDeque::new(capacity, capacity, 1.0);
    for priority in [255, 254] {
        queue
            .push_back_prioritized(
                Item {
                    id: priority,
                    cost: 1,
                    priority,
                },
                |v| v.priority,
            )
            .unwrap();
    }
    let mut burst = 8;
    let mut controls = 0;
    let mut first_control = None;
    let mut general_admitted = None;
    for turn in 0..64 {
        let (index, owns) = queue
            .select_front_fair_deferred(&mut burst, 8, |v| v.priority, |_, _| true)
            .unwrap();
        let priority = queue.get(index).unwrap().priority;
        // Both reserved slots start full, then one frees at turn 12.
        // The general partition stays full until turn 40.
        let admitted = if priority == 255 {
            turn >= 12
        } else {
            turn >= 40
        };
        queue.finish_deferred_turn(priority, owns, admitted, !admitted, &mut burst);
        if admitted && priority == 255 {
            first_control.get_or_insert(turn);
            controls += 1;
        }
        if admitted && priority == 254 {
            general_admitted = Some(turn);
            break;
        }
    }
    assert!(
        first_control.is_some_and(|turn| turn <= 13),
        "a refused general frame blocked free control capacity: {first_control:?}"
    );
    assert!(
        controls > 8,
        "control reserve should remain usable during general backpressure"
    );
    assert!(
        general_admitted.is_some_and(|turn| turn <= 48),
        "general traffic lost its bounded service opportunity: {general_admitted:?}"
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Item {
    id: u8,
    cost: usize,
    priority: u8,
}

impl ByteCost for Item {
    fn byte_cost(&self) -> usize {
        self.cost
    }
}

#[cfg(feature = "compact-packet-store")]
#[test]
fn selected_admission_parks_a_compact_payload_only_once() {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};
    struct Counted(Arc<AtomicUsize>);
    impl ByteCost for Counted {
        fn byte_cost(&self) -> usize {
            8
        }
        fn park_for_queue(&mut self) -> TelemetryResult<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }
    let count = Arc::new(AtomicUsize::new(0));
    let mut queue = BoundedDeque::new(128, 16, 1.25);
    queue
        .push_back_prioritized_select(Counted(count.clone()), |_| 1, |_, _| None, core::mem::drop)
        .unwrap();
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "prepared insertion must not park or admit an accepted payload a second time"
    );
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.bytes_used(), 8);
}

#[test]
fn equal_priority_append_classifies_constant_work_under_backlog() {
    let mut queue = BoundedDeque::new(16384, 16384, 1.25);
    for id in 0..=255 {
        queue
            .push_back(Item {
                id,
                cost: 1,
                priority: 16,
            })
            .unwrap();
    }
    let mut classifications = 0;
    queue
        .push_back_prioritized(
            Item {
                id: 0,
                cost: 1,
                priority: 16,
            },
            |item| {
                classifications += 1;
                item.priority
            },
        )
        .unwrap();
    assert!(
        classifications <= 3,
        "equal-priority append scanned a 256-entry backlog: {classifications} classifications"
    );
    assert_eq!(queue.len(), 257);
    for id in 0..=255 {
        assert_eq!(queue.pop_front().unwrap().id, id);
    }
    assert_eq!(queue.pop_front().unwrap().id, 0);
}

#[test]
fn middle_priority_insertion_avoids_a_linear_backlog_scan() {
    let mut queue = BoundedDeque::new(16384, 16384, 1.25);
    for id in 0..=255 {
        queue
            .push_back(Item {
                id,
                cost: 1,
                priority: 16,
            })
            .unwrap();
    }
    queue
        .push_back(Item {
            id: 0,
            cost: 1,
            priority: 0,
        })
        .unwrap();
    let mut classifications = 0;
    queue
        .push_back_prioritized(
            Item {
                id: 99,
                cost: 2,
                priority: 16,
            },
            |item| {
                classifications += 1;
                item.priority
            },
        )
        .unwrap();
    assert!(
        classifications <= 16,
        "one low-priority peer restored a linear scan: {classifications} classifications"
    );
    for id in 0..=255 {
        let item = queue.pop_front().unwrap();
        assert_eq!((item.id, item.cost, item.priority), (id, 1, 16));
    }
    let new_item = queue.pop_front().unwrap();
    assert_eq!((new_item.id, new_item.cost, new_item.priority), (99, 2, 16));
    assert_eq!(queue.pop_front().unwrap().priority, 0);
}

#[test]
fn priority_band_boundaries_preserve_fifo_after_ring_wrap() {
    let mut queue = BoundedDeque::new(4096, 32 * core::mem::size_of::<Item>(), 1.0);
    let mut expected = alloc::vec::Vec::new();
    let mut wrapped = false;
    for step in 0..1024usize {
        if queue.len() >= 24 {
            assert_eq!(queue.pop_front().unwrap(), expected.remove(0));
        } else {
            let item = Item {
                id: step as u8,
                cost: 1,
                priority: (step * 37 % 7) as u8,
            };
            queue
                .push_back_prioritized(item.clone(), |v| v.priority)
                .unwrap();
            expected.push(item);
            expected.sort_by_key(|v| core::cmp::Reverse(v.priority));
        }
        wrapped |= !queue.q.as_slices().1.is_empty();
        assert_eq!(
            queue.iter().cloned().collect::<alloc::vec::Vec<_>>(),
            expected
        );
    }
    assert!(
        wrapped,
        "the regression must exercise the split backing ring"
    );
}

#[test]
fn prioritized_queue_preserves_fifo_within_same_priority() {
    let mut q = BoundedDeque::new(64, 16, 2.0);
    q.push_back_prioritized(
        Item {
            id: 1,
            cost: 1,
            priority: 10,
        },
        |item| item.priority,
    )
    .unwrap();
    q.push_back_prioritized(
        Item {
            id: 2,
            cost: 1,
            priority: 10,
        },
        |item| item.priority,
    )
    .unwrap();
    q.push_back_prioritized(
        Item {
            id: 3,
            cost: 1,
            priority: 20,
        },
        |item| item.priority,
    )
    .unwrap();

    assert_eq!(q.pop_front().unwrap().id, 3);
    assert_eq!(q.pop_front().unwrap().id, 1);
    assert_eq!(q.pop_front().unwrap().id, 2);
}

#[test]
fn prioritized_queue_evicts_the_lowest_priority_item() {
    let mut q = BoundedDeque::new(4096, 4096, 1.0);
    q.push_back_prioritized(
        Item {
            id: 1,
            cost: 1,
            priority: 10,
        },
        |item| item.priority,
    )
    .unwrap();
    q.push_back_prioritized(
        Item {
            id: 2,
            cost: 1,
            priority: 200,
        },
        |item| item.priority,
    )
    .unwrap();
    q.push_back_prioritized(
        Item {
            id: 3,
            cost: 1,
            priority: 100,
        },
        |item| item.priority,
    )
    .unwrap();

    assert_eq!(q.pop_lowest_priority().map(|item| item.id), Some(1));
    assert_eq!(q.pop_front().map(|item| item.id), Some(2));
    assert_eq!(q.pop_front().map(|item| item.id), Some(3));
}

#[test]
fn every_lower_priority_band_gets_a_turn_before_rotation_wraps() {
    let mut q = BoundedDeque::new(8192, 8192, 1.0);
    for priority in 0..255 {
        q.push_back_prioritized(
            Item {
                id: priority,
                cost: 1,
                priority,
            },
            |i| i.priority,
        )
        .unwrap();
    }
    let mut burst = 0;
    let mut seen = alloc::vec::Vec::new();
    for _ in 0..9 * 256 {
        q.push_back_prioritized(
            Item {
                id: 255,
                cost: 1,
                priority: 255,
            },
            |i| i.priority,
        )
        .unwrap();
        let item = q.pop_front_fair(&mut burst, 8, |i| i.priority).unwrap();
        if item.priority != 255 {
            seen.push(item.priority);
            q.push_back_prioritized(item, |i| i.priority).unwrap();
        }
    }
    let mut expected: alloc::vec::Vec<u8> = (0..255).rev().collect();
    expected.push(254);
    assert_eq!(seen, expected);
}

#[test]
fn band_rotation_preserves_fifo_and_skips_deferred_items() {
    let mut q = BoundedDeque::new(4096, 4096, 1.0);
    for (id, priority) in [(1, 254), (2, 254), (3, 16)] {
        q.push_back_prioritized(
            Item {
                id,
                cost: 1,
                priority,
            },
            |i| i.priority,
        )
        .unwrap();
    }
    let mut burst = 8;
    let first = q
        .pop_front_fair_if(&mut burst, 8, |i| i.priority, |i| i.id != 1 && i.id != 2)
        .unwrap();
    assert_eq!(first.id, 3);
    let mut seen = alloc::vec::Vec::new();
    for _ in 0..27 {
        q.push_back_prioritized(
            Item {
                id: 255,
                cost: 1,
                priority: 255,
            },
            |i| i.priority,
        )
        .unwrap();
        let item = q
            .pop_front_fair_if(&mut burst, 8, |i| i.priority, |_| true)
            .unwrap();
        if item.id != 255 {
            seen.push(item.id);
        }
    }
    assert_eq!(seen, alloc::vec![1, 2]);
    // The cursor occupies existing tail padding on the supported layouts;
    // the optional arbitration tag lane adds one pointer.
    assert_eq!(
        core::mem::size_of::<BoundedDeque<Item>>(),
        if cfg!(any(feature = "std", feature = "fair-admission")) {
            11
        } else {
            10
        } * core::mem::size_of::<usize>()
    );
}

#[test]
fn sustained_receipts_and_bulk_cannot_starve_managed_updates_between_them() {
    let mut q = BoundedDeque::new(4096, 4096, 1.0);
    for priority in [16, 254] {
        q.push_back_prioritized(
            Item {
                id: priority,
                cost: 1,
                priority,
            },
            |i| i.priority,
        )
        .unwrap();
    }
    let mut burst = 0;
    let mut seen = alloc::vec::Vec::new();
    for _ in 0..18 {
        // A live receipt stream keeps the highest band continuously ready.
        q.push_back_prioritized(
            Item {
                id: 255,
                cost: 1,
                priority: 255,
            },
            |i| i.priority,
        )
        .unwrap();
        let item = q.pop_front_fair(&mut burst, 8, |i| i.priority).unwrap();
        if item.priority != 255 {
            seen.push(item.priority);
            q.push_back_prioritized(item, |i| i.priority).unwrap();
        }
    }
    assert_eq!(
        seen,
        alloc::vec![254, 16],
        "every waiting band needs a bounded service turn"
    );
}

#[test]
fn prioritized_queue_eventually_services_waiting_low_priority_item() {
    let mut q = BoundedDeque::new(512, 128, 2.0);
    q.push_back_prioritized(
        Item {
            id: 1,
            cost: 1,
            priority: 1,
        },
        |item| item.priority,
    )
    .unwrap();
    for id in 2..=20 {
        q.push_back_prioritized(
            Item {
                id,
                cost: 1,
                priority: 250,
            },
            |item| item.priority,
        )
        .unwrap();
    }

    let mut burst = 0;
    for _ in 0..8 {
        assert_ne!(
            q.pop_front_fair(&mut burst, 8, |item| item.priority)
                .unwrap()
                .id,
            1
        );
    }
    assert_eq!(
        q.pop_front_fair(&mut burst, 8, |item| item.priority)
            .unwrap()
            .id,
        1
    );
    assert_eq!(burst, 0);
}

#[test]
fn one_x_growth_keeps_startup_capacity_and_evicts() {
    let item_size = size_of::<Item>();
    let mut q = BoundedDeque::new(item_size * 8, item_size * 2, 1.0);
    let startup_capacity = q.capacity();

    for id in 0..(startup_capacity + 4) {
        q.push_back(Item {
            id: id as u8,
            cost: 1,
            priority: 0,
        })
        .unwrap();
        assert_eq!(q.capacity(), startup_capacity);
    }

    assert_eq!(q.len(), startup_capacity);
    assert_eq!(q.pop_front().unwrap().id, 4);
}

#[test]
fn prioritized_queue_drops_lower_priority_when_saturated() {
    let mut q = BoundedDeque::new(64, 32, 2.0);
    q.push_back_prioritized(
        Item {
            id: 1,
            cost: 32,
            priority: 20,
        },
        |item| item.priority,
    )
    .unwrap();
    q.push_back_prioritized(
        Item {
            id: 2,
            cost: 32,
            priority: 20,
        },
        |item| item.priority,
    )
    .unwrap();

    let err = q
        .push_back_prioritized(
            Item {
                id: 3,
                cost: 32,
                priority: 10,
            },
            |item| item.priority,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        TelemetryError::Io("priority queue saturated")
    ));
    assert_eq!(q.pop_front().unwrap().id, 1);
    assert_eq!(q.pop_front().unwrap().id, 2);
}

#[test]
fn saturated_control_queue_never_replaces_an_equal_priority_update() {
    let mut q = BoundedDeque::new(64, 64, 1.0);
    for id in [1, 2] {
        q.push_back_prioritized(
            Item {
                id,
                cost: 32,
                priority: 254,
            },
            |item| item.priority,
        )
        .unwrap();
    }

    assert_eq!(
        q.push_back_prioritized(
            Item {
                id: 3,
                cost: 32,
                priority: 254,
            },
            |item| item.priority,
        ),
        Err(TelemetryError::Io("priority queue saturated"))
    );
    assert_eq!(q.pop_front().unwrap().id, 1);
    assert_eq!(q.pop_front().unwrap().id, 2);
}

#[test]
fn bounded_queue_never_exceeds_element_cap_or_capacity() {
    let mut q = BoundedDeque::new(256, 8, 2.0);
    let max_elems = q.max_elems();
    let max_bytes = q.max_bytes();

    for id in 0..(max_elems * 4) {
        q.push_back(Item {
            id: id as u8,
            cost: 1,
            priority: 0,
        })
        .unwrap();
        assert!(q.len() <= max_elems);
        assert!(q.capacity() <= max_elems);
        assert!(q.bytes_used() <= max_bytes);
    }

    assert_eq!(q.len(), max_elems);
}

#[test]
fn bounded_queue_never_exceeds_byte_budget_under_eviction() {
    let mut q = BoundedDeque::new(48, 8, 2.0);
    let max_elems = q.max_elems();
    let max_bytes = q.max_bytes();

    for id in 0..32u8 {
        q.push_back(Item {
            id,
            cost: 17,
            priority: 0,
        })
        .unwrap();
        assert!(q.len() <= max_elems);
        assert!(q.capacity() <= max_elems);
        assert!(q.bytes_used() <= max_bytes);
    }

    let retained_bytes: usize = q.iter().map(ByteCost::byte_cost).sum();
    assert_eq!(q.bytes_used(), retained_bytes);
}
