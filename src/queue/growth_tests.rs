use super::*;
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
extern "C" fn refuse_growth(_: usize, _: usize) -> bool {
    false
}
struct ProbeReset;
impl Drop for ProbeReset {
    fn drop(&mut self) {
        crate::memory_admission::set_probe(None);
    }
}
#[test]
fn refused_growth_reuses_storage_without_evicting_protected_acks() {
    let mut q = BoundedDeque::new(1024, size_of::<Item>(), 1.25);
    assert_eq!(q.q.capacity(), 1);
    q.push_back_prioritized(
        Item {
            id: 1,
            cost: 17,
            priority: 10,
        },
        |i| i.priority,
    )
    .unwrap();
    crate::memory_admission::set_probe(Some(refuse_growth));
    let _reset = ProbeReset;
    q.push_back_prioritized(
        Item {
            id: 2,
            cost: 19,
            priority: 254,
        },
        |i| i.priority,
    )
    .unwrap();
    assert_eq!(q.q.capacity(), 1);
    assert_eq!(q.bytes_used(), 19);
    assert_eq!(q.q.front().unwrap().id, 2);
    assert!(
        q.push_back_prioritized(
            Item {
                id: 3,
                cost: 23,
                priority: 254
            },
            |i| i.priority
        )
        .is_err()
    );
    assert_eq!(q.bytes_used(), 19);
    assert_eq!(q.q.front().unwrap().id, 2);
    assert!(
        q.push_back_prioritized(
            Item {
                id: 4,
                cost: 23,
                priority: 10
            },
            |i| i.priority
        )
        .is_err()
    );
    assert_eq!(q.q.front().unwrap().id, 2);
    crate::memory_admission::set_probe(None);
    q.push_back_prioritized(
        Item {
            id: 5,
            cost: 23,
            priority: 254,
        },
        |i| i.priority,
    )
    .unwrap();
    assert!(q.q.capacity() > 1);
    assert_eq!(q.bytes_used(), 42);
    assert_eq!(q.pop_front().unwrap().id, 2);
    assert_eq!(q.pop_front().unwrap().id, 5);
}
#[test]
fn refused_fifo_growth_remains_bounded_and_recovers() {
    let mut q = BoundedDeque::new(1024, size_of::<Item>(), 1.25);
    q.push_back(Item {
        id: 1,
        cost: 17,
        priority: 10,
    })
    .unwrap();
    crate::memory_admission::set_probe(Some(refuse_growth));
    let _reset = ProbeReset;
    q.push_back(Item {
        id: 2,
        cost: 23,
        priority: 10,
    })
    .unwrap();
    assert_eq!(q.q.capacity(), 1);
    assert_eq!(q.len(), 1);
    assert_eq!(q.bytes_used(), 23);
    assert_eq!(q.q.front().unwrap().id, 2);
    crate::memory_admission::set_probe(None);
    q.push_back(Item {
        id: 3,
        cost: 29,
        priority: 10,
    })
    .unwrap();
    assert_eq!(q.len(), 2);
    assert_eq!(q.bytes_used(), 52);
}
