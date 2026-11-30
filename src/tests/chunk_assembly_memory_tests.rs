use super::*;
#[test]
fn full_chunk_budget_reclaims_other_partial_transfers_before_active_schema() {
    let mut state = SideTransportState::default();
    for id in 1..=4 {
        let mut assembly = SideChunkAssembly {
            total: 28,
            last_seen_ms: id as u64,
            ..Default::default()
        };
        for index in 0..23 {
            assembly.insert(
                index,
                crate::shared_bytes::convert(Arc::<[u8]>::from([id as u8; 112])),
            );
        }
        state.rx_chunks.insert(id, assembly);
    }
    state.rx_chunks.get_mut(&1).unwrap().insert(
        23,
        crate::shared_bytes::convert(Arc::<[u8]>::from([1u8; 56])),
    );
    // 16192 + (56 + 64) = 16312 bytes, as in the Gateway capture.
    state.refresh_rx_chunk_bytes();
    SideChunkAssembly::make_room(
        &mut state.rx_chunks,
        &mut state.rx_chunk_bytes,
        4,
        23,
        28,
        112,
        16384,
    )
    .unwrap();
    assert!(!state.rx_chunks.contains_key(&1));
    assert_eq!(state.rx_chunks[&4].received_len(), 23);
    for index in 23..28 {
        state.refresh_rx_chunk_bytes();
        SideChunkAssembly::make_room(
            &mut state.rx_chunks,
            &mut state.rx_chunk_bytes,
            4,
            index,
            28,
            112,
            16384,
        )
        .unwrap();
        state.rx_chunks.get_mut(&4).unwrap().insert(
            index,
            crate::shared_bytes::convert(Arc::<[u8]>::from([4u8; 112])),
        );
    }
    assert_eq!(
        state.rx_chunks.remove(&4).unwrap().assemble().unwrap(),
        vec![4u8; 28 * 112]
    );
    assert!(
        state
            .rx_chunks
            .values()
            .flat_map(|a| a.received.iter().flatten())
            .map(|p| p.len() + 64)
            .sum::<usize>()
            <= 16384
    );
}

#[test]
fn duplicate_chunk_keeps_partial_transfers_but_oversize_transfer_is_rejected() {
    let mut state = SideTransportState::default();
    let mut assembly = SideChunkAssembly {
        total: 2,
        ..Default::default()
    };
    assembly.insert(
        0,
        crate::shared_bytes::convert(Arc::<[u8]>::from([1u8; 112])),
    );
    state.rx_chunks.insert(1, assembly.clone());
    state.rx_chunks.insert(2, assembly);
    state.refresh_rx_chunk_bytes();
    SideChunkAssembly::make_room(
        &mut state.rx_chunks,
        &mut state.rx_chunk_bytes,
        1,
        0,
        2,
        112,
        352,
    )
    .unwrap();
    assert_eq!(state.rx_chunks.len(), 2);
    state.refresh_rx_chunk_bytes();
    assert!(
        SideChunkAssembly::make_room(
            &mut state.rx_chunks,
            &mut state.rx_chunk_bytes,
            1,
            1,
            2,
            400,
            352
        )
        .is_err()
    );
    assert!(!state.rx_chunks.contains_key(&1));
    assert!(state.rx_chunks.contains_key(&2));
}

#[test]
fn schema_sized_reassembly_allocates_exactly_and_preserves_order() {
    let payload: Vec<u8> = (0..3652).map(|i| (i % 251) as u8).collect();
    let mut assembly = SideChunkAssembly {
        total: payload.len().div_ceil(56) as u16,
        ..Default::default()
    };
    for (index, chunk) in payload.chunks(56).enumerate().rev() {
        assembly.insert(
            index as u16,
            crate::shared_bytes::convert(Arc::<[u8]>::from(chunk)),
        );
    }
    assert_eq!(assembly.received_len(), usize::from(assembly.total));
    let out = assembly.assemble().unwrap();
    assert_eq!(out, payload);
    assert_eq!(
        out.capacity(),
        payload.len(),
        "do not double discovery reassembly capacity"
    );
}
#[test]
fn incomplete_or_noncontiguous_chunks_are_rejected() {
    let mut assembly = SideChunkAssembly {
        total: 2,
        ..Default::default()
    };
    assembly.insert(0, crate::shared_bytes::convert(Arc::<[u8]>::from([1u8])));
    assert!(assembly.clone().assemble().is_err());
    assert!(
        assembly
            .insert_with(2, 0, || Arc::<[u8]>::from([2u8]))
            .is_err()
    );
    assert!(assembly.assemble().is_err());
}
