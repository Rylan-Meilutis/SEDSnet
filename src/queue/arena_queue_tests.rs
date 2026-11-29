use super::*;
use crate::packet_store::PacketStore;
use crate::small_payload::SmallPayload;
impl ByteCost for TestPayload {
    fn byte_cost(&self) -> usize {
        self.0.len()
    }
    fn park_for_queue(&mut self) -> TelemetryResult<()> {
        self.0.park_in_store(&self.1)
    }
}
#[derive(Clone)]
struct TestPayload(SmallPayload<4>, alloc::sync::Arc<PacketStore>);
#[test]
fn parking_releases_slice_pins_and_fixed_queue_clones_keep_capacity() {
    let store = PacketStore::new(256, 8, 256).unwrap();
    let mut q = BoundedDeque::new(256, 64, 2.0);
    q.push_back(TestPayload(SmallPayload::new(&[4; 24]), store.clone()))
        .unwrap();
    assert_eq!(q.iter().next().unwrap().0.as_slice(), &[4; 24]);
    assert_eq!(store.stats().pinned_bytes, 24);
    let value = q.pop_front().unwrap();
    q.push_back(value).unwrap();
    assert_eq!(store.stats().pinned_bytes, 0);
    let capacity = q.capacity();
    let mut clone = q.clone();
    for _ in 0..100 {
        clone
            .push_back(TestPayload(SmallPayload::new(&[5; 24]), store.clone()))
            .ok();
    }
    assert_eq!(clone.capacity(), capacity);
    drop(clone);
    drop(q);
    assert_eq!(store.stats().live_bytes, 0);
}
