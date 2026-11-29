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
#[test]
fn custom_reclamation_cannot_override_priority_or_remove_invalid_indices() {
    for selected in [None, Some(0), Some(999)] {
        let mut queue = BoundedDeque::new(200, 200, 1.0);
        queue
            .push_back_prioritized(
                Item {
                    id: 1,
                    cost: 100,
                    priority: 250,
                },
                |item| item.priority,
            )
            .unwrap();
        queue
            .push_back_prioritized(
                Item {
                    id: 2,
                    cost: 100,
                    priority: 0,
                },
                |item| item.priority,
            )
            .unwrap();
        assert!(
            queue
                .push_back_prioritized_select(
                    Item {
                        id: 3,
                        cost: 100,
                        priority: 0
                    },
                    |item| item.priority,
                    |_, _| selected,
                    core::mem::drop,
                )
                .is_err()
        );
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.bytes_used(), 200);
        assert_eq!(
            queue
                .iter()
                .map(|item| item.id)
                .collect::<alloc::vec::Vec<_>>(),
            [1, 2]
        );
    }
}
