use super::*;

fn fixture(entries: &[(u32, u64, usize)]) -> (OrdMap<u32, SideChunkAssembly>, usize) {
    let mut chunks = OrdMap::new();
    let mut buffered = 0usize;
    for &(id, last_seen_ms, length) in entries {
        let mut assembly = SideChunkAssembly {
            total: 2,
            last_seen_ms,
            ..Default::default()
        };
        buffered += assembly
            .insert_with(0, last_seen_ms, || {
                crate::shared_bytes::convert(Arc::<[u8]>::from(vec![id as u8; length]))
            })
            .unwrap();
        chunks.insert(id, assembly);
    }
    (chunks, buffered)
}

#[test]
fn chunk_expiry_keeps_exact_boundary_and_future_clock_entries() {
    let (mut chunks, mut buffered) =
        fixture(&[(1, 0, 3), (2, 2000, 4), (3, u64::MAX, 5), (4, 1, 1)]);
    let original = buffered;
    assert_eq!(
        SideChunkAssembly::expire(&mut chunks, &mut buffered, 2000),
        0
    );
    assert_eq!(buffered, original);
    assert_eq!(
        SideChunkAssembly::expire(&mut chunks, &mut buffered, 2001),
        1
    );
    assert_eq!(
        buffered,
        original - 51 - SideChunkAssembly::descriptor_bytes(2)
    );
    assert!(!chunks.contains_key(&1));
    assert_eq!(
        SideChunkAssembly::expire(&mut chunks, &mut buffered, 2001),
        0
    );
    assert_eq!(SideChunkAssembly::expire(&mut chunks, &mut buffered, 0), 0);
    assert_eq!(
        SideChunkAssembly::expire(&mut chunks, &mut buffered, 4001),
        2
    );
    assert_eq!(chunks.keys().copied().collect::<Vec<_>>(), vec![3]);
    assert_eq!(buffered, 53 + SideChunkAssembly::descriptor_bytes(2));
}

#[test]
fn chunk_expiry_matches_retention_model_for_every_four_entry_subset() {
    for expired_mask in 0u32..16 {
        let entries = [0, 1, 7, u32::MAX]
            .into_iter()
            .enumerate()
            .map(|(index, id)| {
                (
                    id,
                    if expired_mask & (1 << index) != 0 {
                        0
                    } else {
                        1001
                    },
                    1 + index * 112,
                )
            })
            .collect::<Vec<_>>();
        let (mut chunks, mut buffered) = fixture(&entries);
        let mut expected = chunks.clone();
        expected.retain(|_, assembly| 3001u64.saturating_sub(assembly.last_seen_ms) <= 2000);
        let expected_bytes = expected
            .values()
            .map(SideChunkAssembly::byte_cost)
            .sum::<usize>();
        assert_eq!(
            SideChunkAssembly::expire(&mut chunks, &mut buffered, 3001),
            expired_mask.count_ones()
        );
        assert_eq!(chunks, expected);
        assert_eq!(buffered, expected_bytes);
    }
}

#[test]
fn chunk_expiry_releases_full_cost_after_small_payload_cache_saturates() {
    let (mut chunks, mut buffered) = fixture(&[(1, 0, 80000), (2, 2001, 20)]);
    assert_eq!(chunks[&1].received_len(), 1);
    assert_eq!(
        buffered,
        80048 + 68 + 2 * SideChunkAssembly::descriptor_bytes(2)
    );
    assert_eq!(
        SideChunkAssembly::expire(&mut chunks, &mut buffered, 2001),
        1
    );
    assert_eq!(buffered, 68 + SideChunkAssembly::descriptor_bytes(2));
    assert_eq!(chunks.keys().copied().collect::<Vec<_>>(), vec![2]);
}
