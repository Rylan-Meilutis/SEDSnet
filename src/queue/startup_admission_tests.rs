use super::*;

#[cfg(feature = "compact-packet-store")]
extern "C" fn fragmented_startup(additional: usize, largest: usize) -> bool {
    additional <= 8192 && largest <= 8192
}
extern "C" fn deny_storage(_: usize, _: usize) -> bool {
    false
}
struct ProbeReset;
impl Drop for ProbeReset {
    fn drop(&mut self) {
        crate::memory_admission::set_probe(None);
    }
}

#[test]
#[cfg(feature = "compact-packet-store")]
fn compact_startup_ring_respects_fragmented_heap_admission() {
    crate::memory_admission::set_probe(Some(fragmented_startup));
    let _reset = ProbeReset;
    let mut queue = BoundedDeque::<u64>::new(12288, 1024, 1.25);
    assert!(queue.capacity() > 0);
    assert!(queue.capacity() * size_of::<u64>() + 64 <= 8192);
    let capacity = queue.capacity();
    crate::memory_admission::set_probe(Some(deny_storage));
    for value in 0..capacity * 2 {
        queue.push_back(value as u64).unwrap();
    }
    assert_eq!(queue.capacity(), capacity);
    assert_eq!(queue.len(), capacity);
    assert_eq!(queue.bytes_used(), capacity * size_of::<u64>());
}

#[test]
fn denied_startup_storage_rejects_fifo_and_priority_without_growth() {
    crate::memory_admission::set_probe(Some(deny_storage));
    let _reset = ProbeReset;
    let mut queue = BoundedDeque::<u64>::new(4096, 512, 1.25);
    assert_eq!(queue.capacity(), 0);
    assert!(queue.push_back(1).is_err());
    assert!(queue.push_back_prioritized(2, |_| 254).is_err());
    assert!(queue.is_empty());
    assert_eq!(queue.bytes_used(), 0);
}
