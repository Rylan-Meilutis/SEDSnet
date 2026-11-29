use super::*;
#[test]
fn large_assemblies_keep_exact_cost_after_small_cache_saturates() {
    let mut assembly = SideChunkAssembly {
        total: 2,
        ..Default::default()
    };
    let left = vec![3u8; 60000];
    let right = vec![7u8; 20000];
    assert_eq!(
        assembly
            .insert_with(0, 0, || crate::shared_bytes::convert(Arc::<[u8]>::from(
                left
            )))
            .unwrap(),
        60048 + SideChunkAssembly::descriptor_bytes(2)
    );
    assert_eq!(
        assembly
            .insert_with(1, 0, || crate::shared_bytes::convert(Arc::<[u8]>::from(
                right
            )))
            .unwrap(),
        20048
    );
    assert_eq!(assembly.received_len(), 2);
    assert_eq!(
        assembly.byte_cost(),
        80096 + SideChunkAssembly::descriptor_bytes(2)
    );
    let out = assembly.assemble().unwrap();
    assert_eq!(out.len(), 80000);
    assert!(out[..60000].iter().all(|b| *b == 3));
    assert!(out[60000..].iter().all(|b| *b == 7));
}
#[test]
fn duplicate_does_not_allocate_or_change_cached_cost() {
    let mut assembly = SideChunkAssembly {
        total: 2,
        ..Default::default()
    };
    assembly
        .insert_with(0, 0, || {
            crate::shared_bytes::convert(Arc::<[u8]>::from([9u8; 112]))
        })
        .unwrap();
    assert_eq!(
        assembly
            .insert_with(0, 0, || panic!("duplicate called payload factory"))
            .unwrap(),
        0
    );
    assert_eq!(
        assembly.byte_cost(),
        160 + SideChunkAssembly::descriptor_bytes(2)
    );
}
