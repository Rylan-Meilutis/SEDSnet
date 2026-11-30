use super::*;
#[test]
#[cfg(feature = "latest-value-egress")]
fn cursor_history_classification_never_weakens_a_retained_owner() {
    let mut progress = SideTxProgress::default();
    assert_eq!(progress.begin(1, 0, false).unwrap(), 0);
    progress.finish(1, 1, 0, &Err::<(), _>(TelemetryError::Io("busy")));
    assert!(!progress.blocks_latest());
    assert_eq!(progress.begin(1, 1, true).unwrap(), 1);
    assert!(progress.blocks_latest());
    assert_eq!(progress.begin(1, 2, false).unwrap(), 1);
    assert!(
        progress.blocks_latest(),
        "matching keys cannot weaken history protection"
    );
    progress.finish(1, 2, 2, &Ok(()));
    assert!(!progress.blocks_latest());
}

#[test]
fn lazy_chunks_recheck_fragmentation_and_resume_without_skipping() {
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    static ALLOW: AtomicBool = AtomicBool::new(true);
    static LARGEST: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn probe(_: usize, largest: usize) -> bool {
        LARGEST.store(largest, Ordering::Relaxed);
        ALLOW.load(Ordering::Relaxed)
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
        }
    }
    let source: crate::SharedBytes =
        crate::shared_bytes::convert(Arc::<[u8]>::from(vec![0x55; 3000]));
    let expected = SideTransportFrames::split(source.clone(), 1024, b"GB")
        .unwrap()
        .collect::<Vec<_>>();
    let mut frames = SideTransportFrames::split(source, 1024, b"GB").unwrap();
    let mut actual = Vec::new();
    let mut next = 0;
    ALLOW.store(true, Ordering::Relaxed);
    crate::memory_admission::set_probe(Some(probe));
    let _reset = Reset;
    let result = frames.send_resuming(&mut next, |bytes| {
        actual.push(Arc::<[u8]>::from(bytes));
        // Retained TX data leaves only small holes before the next chunk.
        ALLOW.store(false, Ordering::Relaxed);
        Ok(())
    });
    assert!(matches!(result, Err(TelemetryError::Io("memory pressure"))));
    assert_eq!(next, 1);
    assert_eq!(actual.len(), 1);
    assert_eq!(LARGEST.load(Ordering::Relaxed), 1056);
    ALLOW.store(true, Ordering::Relaxed);
    frames
        .send_resuming(&mut next, |bytes| {
            actual.push(Arc::<[u8]>::from(bytes));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        actual.iter().map(|b| b.as_ref()).collect::<Vec<_>>(),
        expected.iter().map(|b| b.as_ref()).collect::<Vec<_>>()
    );
    assert_eq!(next, expected.len());
}

#[test]
fn chunk_position_round_trips_and_stays_as_short_as_two_fields() {
    let uleb = |v: u64| uleb128_len(v);
    for total in (1u16..=300).chain([1000, 16384, 40000, u16::MAX]) {
        for index in
            (0..total).filter(|i| *i < 4 || u32::from(*i) + 4 > u32::from(total) || i % 97 == 0)
        {
            let position = chunk_position(index, total);
            assert_eq!(decode_chunk_position(position), Some((index, total)));
            // At most one byte longer than separate fields, and never
            // longer below 23171 chunks.
            let separate = uleb(index.into()) + uleb(total.into());
            assert!(uleb(position) <= separate + usize::from(total > 23170));
        }
    }
    assert_eq!(uleb(chunk_position(14, 15)), 1);
    assert_eq!(
        decode_chunk_position(chunk_position(u16::MAX - 1, u16::MAX) + 1),
        None
    );
    // Every chunk fits the frame, including multi-byte positions.
    for (len, max) in [
        (1, 12),
        (3000, 1024),
        (2000, 64),
        (100_000, 64),
        (1053, 192),
    ] {
        let (budget, total) = chunk_layout(len, max).unwrap();
        let longest = SIDE_TRANSPORT_CHUNK_FIXED_BYTES + uleb(chunk_position(total - 1, total));
        assert!(budget + longest <= max, "{len} {max}");
        assert_eq!(usize::from(total), len.div_ceil(budget));
    }
    assert_eq!(chunk_layout(1053, 192).unwrap(), (184, 6));
    assert!(chunk_layout(10, SIDE_TRANSPORT_CHUNK_OVERHEAD).is_err());
}

#[test]
fn streamed_chunks_match_canonical_frame_and_stop_on_callback_error() {
    let packet = crate::packet::Packet::new(
        DataType::DiscoverySchema,
        &[crate::DataEndpoint::Discovery],
        "GB",
        u64::MAX,
        Arc::from((0..3600).map(|i| (i % 251) as u8).collect::<Vec<_>>()),
    )
    .unwrap();
    let raw = wire_format::pack_packet(&packet);
    for max_bytes in [32, 128, 1024, 4096] {
        let expected =
            SideTransportFrames::split(crate::shared_bytes::convert(raw.clone()), max_bytes, b"GB")
                .unwrap()
                .collect::<Vec<_>>();
        let mut actual = Vec::new();
        send_packet_chunks(&packet, max_bytes, b"GB", &mut 0, |chunk| {
            actual.push(Arc::<[u8]>::from(chunk));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            actual.iter().map(|b| b.as_ref()).collect::<Vec<_>>(),
            expected.iter().map(|b| b.as_ref()).collect::<Vec<_>>()
        );
    }
    let mut calls = 0;
    let result = send_packet_chunks(&packet, 32, b"GB", &mut 0, |_| {
        calls += 1;
        Err(TelemetryError::Io("test stop"))
    });
    assert!(result.is_err());
    assert_eq!(calls, 1);
}
