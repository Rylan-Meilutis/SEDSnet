use super::*;
#[test]
fn forty_reordered_fragments_reuse_one_bounded_descriptor_buffer() {
    let mut assembly = SideChunkAssembly {
        last_seen_ms: 42,
        total: 40,
        ..Default::default()
    };
    let mut cost = 0;
    for index in (0u16..40).rev() {
        cost += assembly
            .insert_with(index, 0, || Arc::<[u8]>::from([index as u8; 84]))
            .unwrap();
        assert_eq!(assembly.received.capacity(), 40);
        assert_eq!(assembly.byte_cost(), cost);
        assert_eq!(
            assembly
                .insert_with(index, 0, || panic!("duplicate allocated"))
                .unwrap(),
            0
        );
    }
    assert_eq!(assembly.received_len(), 40);
    let bytes = assembly.assemble().unwrap();
    assert_eq!(bytes.len(), 40 * 84);
    for (index, chunk) in bytes.as_chunks::<84>().0.iter().enumerate() {
        assert!(chunk.iter().all(|b| usize::from(*b) == index));
    }
}
#[test]
fn only_newly_accepted_fragments_extend_assembly_lifetime() {
    let mut assembly = SideChunkAssembly {
        total: 2,
        last_seen_ms: 10,
        ..Default::default()
    };
    assembly
        .insert_with(0, 100, || Arc::<[u8]>::from([1]))
        .unwrap();
    assert_eq!(assembly.last_seen_ms, 100);
    assert_eq!(
        assembly
            .insert_with(0, 1800, || panic!("duplicate allocated"))
            .unwrap(),
        0
    );
    assert!(
        assembly
            .insert_with(2, 1900, || panic!("invalid allocated"))
            .is_err()
    );
    assert_eq!(assembly.last_seen_ms, 100);
    let mut chunks = OrdMap::from([(1, assembly)]);
    let mut buffered = chunks[&1].byte_cost();
    // A repeated fragment cannot extend the original two-second expiry.
    SideChunkAssembly::expire(&mut chunks, &mut buffered, 2101);
    assert!(chunks.is_empty());
    assert_eq!(buffered, 0);
}
#[test]
fn descriptor_admission_precedes_payload_allocation_and_invalid_indices_are_rejected() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
        }
    }
    let mut assembly = SideChunkAssembly {
        last_seen_ms: 42,
        total: 40,
        ..Default::default()
    };
    let _reset = Reset;
    extern "C" fn deny(_: usize, _: usize) -> bool {
        false
    }
    crate::memory_admission::set_probe(Some(deny));
    assert!(
        assembly
            .insert_with(0, 1000, || panic!(
                "unadmitted descriptors allocated payload"
            ))
            .is_err()
    );
    assert!(assembly.received.is_empty());
    assert_eq!(assembly.received_len(), 0);
    assert_eq!(assembly.last_seen_ms, 42);
    assert!(
        assembly
            .insert_with(40, 0, || panic!("invalid index allocated payload"))
            .is_err()
    );
}
