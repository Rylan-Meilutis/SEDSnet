//! Delta batches (feature `batch-delta`): round trips, grouping, damage,
//! fuzzing, honest capability bits and router ingress.
use crate::config::DataEndpoint;
use crate::packet::Packet;
use crate::wire_bundle::batch::{
    BATCH_GROUP_CRC, BATCH_MARKER, BatchOptions, BatchWriter, MAX_BATCH_ITEMS, OuterCodec,
    is_batch, pack_batch, unpack_batch, unpack_batch_frames,
};
use crate::wire_format::{self, ReliableHeader, ReliableOrigin};
use crate::{DataType, MessageClass, MessageDataType, MessageElement, ReliableMode};
use alloc::sync::Arc;
use alloc::vec::Vec;

pub(crate) fn bd_type(name: &str, element: MessageElement, reliable: ReliableMode) -> DataType {
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    DataType::try_named(name).unwrap_or_else(|| {
        crate::config::register_data_type(name, element, &[ep], reliable, 10).unwrap()
    })
}

fn f32s(n: usize) -> MessageElement {
    MessageElement::Static(n, MessageDataType::Float32, MessageClass::Data)
}

fn imu() -> DataType {
    bd_type("BD_TEST_IMU", f32s(6), ReliableMode::None)
}
fn baro() -> DataType {
    bd_type("BD_TEST_BARO", f32s(3), ReliableMode::None)
}
fn gps() -> DataType {
    bd_type("BD_TEST_GPS", f32s(3), ReliableMode::Ordered)
}
fn blob() -> DataType {
    bd_type(
        "BD_TEST_BLOB",
        MessageElement::Dynamic(MessageDataType::Binary, MessageClass::Data),
        ReliableMode::None,
    )
}

fn frame(
    t: DataType,
    src: &str,
    ts: u64,
    payload: Vec<u8>,
    origin: u16,
    rel: Option<u32>,
) -> Vec<u8> {
    let mut p = Packet::new(
        t,
        &[DataEndpoint::named("RADIO")],
        src,
        ts,
        Arc::<[u8]>::from(payload),
    )
    .unwrap();
    if origin != 0 {
        p.set_reliable_origin(Some(ReliableOrigin {
            epoch: 0x1234,
            seq: origin,
        }));
    }
    match rel {
        Some(seq) => wire_format::pack_packet_with_reliable(
            &p,
            ReliableHeader {
                flags: 0,
                seq,
                ack: 0,
            },
        )
        .to_vec(),
        None => wire_format::pack_packet(&p).to_vec(),
    }
}

fn f32_payload(vals: &[f32]) -> Vec<u8> {
    vals.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// Interleaved streams, reliable headers, origins (stamped and not), an
/// ACK, equal and backwards timestamps, payload repeats and length changes.
fn mixed() -> Vec<Vec<u8>> {
    let ts0 = 1_767_225_607_518u64;
    let mut out = Vec::new();
    for i in 0..6u64 {
        let v = i as f32 * 0.01;
        out.push(frame(
            imu(),
            "N1",
            ts0 + i * 10,
            f32_payload(&[v, 1.0, 9.81, 0.0, v, 0.5]),
            100 + i as u16,
            None,
        ));
        if i % 2 == 0 {
            out.push(frame(
                baro(),
                "N1",
                ts0 + i * 10,
                f32_payload(&[101_325.0 + v, 21.5, 3.0]),
                200 + i as u16,
                None,
            ));
        }
        if i % 3 == 0 {
            out.push(frame(
                gps(),
                "N1",
                ts0 + i * 10,
                f32_payload(&[42.9, -78.8, 180.0 + v]),
                300 + i as u16,
                Some(7 + i as u32),
            ));
        }
    }
    // Same millisecond twice (a nonce), an older stamp, an unstamped origin.
    out.push(frame(
        imu(),
        "N1",
        ts0 + 60,
        f32_payload(&[0.0; 6]),
        0,
        None,
    ));
    out.push(frame(
        imu(),
        "N1",
        ts0 + 60,
        f32_payload(&[0.0; 6]),
        0,
        None,
    ));
    out.push(frame(
        imu(),
        "N1",
        ts0 + 5,
        f32_payload(&[1.0; 6]),
        999,
        None,
    ));
    // Another source, a dynamic payload that changes length, an empty one.
    out.push(frame(blob(), "N2", ts0 + 1, b"open".to_vec(), 1, None));
    out.push(frame(blob(), "N2", ts0 + 2, b"closed".to_vec(), 2, None));
    out.push(frame(blob(), "N2", ts0 + 3, Vec::new(), 3, None));
    out.push(wire_format::pack_reliable_ack("N0", gps(), ts0 + 1, 77).to_vec());
    out.push(wire_format::pack_reliable_ack("N0", gps(), ts0 + 2, 78).to_vec());
    // Origin wrap.
    out.push(frame(
        baro(),
        "N4",
        ts0,
        f32_payload(&[1.0, 2.0, 3.0]),
        u16::MAX,
        None,
    ));
    out.push(frame(
        baro(),
        "N4",
        ts0 + 20,
        f32_payload(&[1.0, 2.0, 3.0]),
        1,
        None,
    ));
    out
}

/// The batch must rebuild every frame, grouped by stream, each stream in order.
fn assert_same_streams(input: &[Vec<u8>], output: &[Vec<u8>]) {
    assert_eq!(input.len(), output.len());
    let mut a: Vec<&Vec<u8>> = input.iter().collect();
    let mut b: Vec<&Vec<u8>> = output.iter().collect();
    a.sort();
    b.sort();
    assert_eq!(a, b, "same multiset of frames");
    let key = |f: &[u8]| {
        let info = wire_format::peek_frame_info(f).unwrap();
        (info.envelope.ty, info.envelope.source_address)
    };
    for k in input.iter().map(|f| key(f)) {
        let x: Vec<_> = input.iter().filter(|f| key(f) == k).collect();
        let y: Vec<_> = output.iter().filter(|f| key(f) == k).collect();
        assert_eq!(x, y, "stream order kept");
    }
}

fn all_opts() -> Vec<BatchOptions> {
    let mut v = Vec::new();
    for codec in [OuterCodec::None, OuterCodec::LzLite, OuterCodec::Zstd] {
        for group_crc in [false, true] {
            v.push(BatchOptions {
                codec,
                group_crc,
                ..BatchOptions::default()
            });
        }
    }
    v
}

#[test]
fn round_trip_every_prefix_and_option() {
    let frames = mixed();
    for opts in all_opts() {
        for n in 1..=frames.len() {
            let refs: Vec<&[u8]> = frames[..n].iter().map(Vec::as_slice).collect();
            let batch = pack_batch(&refs, opts).unwrap();
            assert!(is_batch(&batch));
            let out = unpack_batch_frames(&batch).unwrap();
            assert_same_streams(&frames[..n], &out);
            for f in &out {
                wire_format::unpack_packet(f).ok();
                wire_format::packet_id_from_wire(f).ok();
            }
        }
    }
}

#[test]
fn same_stream_items_are_small() {
    // 16 IMU samples, 10 ms apart, slowly changing: after the head each
    // item costs a few bytes, well below a canonical frame.
    let ts0 = 1_767_225_607_518u64;
    let frames: Vec<Vec<u8>> = (0..16u64)
        .map(|i| {
            let v = 9.81 + (i % 3) as f32 * 0.001;
            frame(
                imu(),
                "N1",
                ts0 + i * 10,
                f32_payload(&[0.01, -0.02, v, 0.1, 0.0, 0.0]),
                50 + i as u16,
                None,
            )
        })
        .collect();
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    let canonical: usize = frames.iter().map(Vec::len).sum();
    let batch = pack_batch(&refs, BatchOptions::default()).unwrap();
    let bundle = crate::wire_bundle::pack_bundle(&refs).unwrap();
    assert!(batch.len() < bundle.len());
    assert!(
        batch.len() * 3 < canonical,
        "{} vs {}",
        batch.len(),
        canonical
    );
    assert_eq!(unpack_batch_frames(&batch).unwrap(), frames);
}

#[test]
fn reliable_sequences_and_acks_survive() {
    let ts0 = 1_767_225_607_518u64;
    let mut frames = Vec::new();
    for i in 0..5u32 {
        frames.push(frame(
            gps(),
            "N1",
            ts0 + u64::from(i) * 100,
            f32_payload(&[42.9, -78.8, i as f32]),
            10 + i as u16,
            Some(40 + i),
        ));
    }
    // A sequence gap and a repeat (retransmit) must not be "derived".
    frames.push(frame(
        gps(),
        "N1",
        ts0 + 600,
        f32_payload(&[0.0; 3]),
        20,
        Some(50),
    ));
    frames.push(frame(
        gps(),
        "N1",
        ts0 + 600,
        f32_payload(&[0.0; 3]),
        20,
        Some(50),
    ));
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    for opts in all_opts() {
        let batch = pack_batch(&refs, opts).unwrap();
        assert_eq!(unpack_batch_frames(&batch).unwrap(), frames);
    }
}

#[test]
fn hop_sequences_of_one_type_stay_in_order_across_sources() {
    // One reliable type from two sources through one hop: one sequence
    // counter. Grouping by source must not reorder the sequences.
    let ts0 = 1_767_225_607_518u64;
    let mut frames = Vec::new();
    for i in 0..6u32 {
        let src = if i % 2 == 0 { "N1" } else { "N2" };
        frames.push(frame(
            gps(),
            src,
            ts0 + u64::from(i),
            f32_payload(&[i as f32; 3]),
            1 + i as u16,
            Some(1 + i),
        ));
        frames.push(frame(
            imu(),
            "N1",
            ts0 + u64::from(i),
            f32_payload(&[0.0; 6]),
            100 + i as u16,
            None,
        ));
    }
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    let out = unpack_batch_frames(&pack_batch(&refs, BatchOptions::default()).unwrap()).unwrap();
    assert_same_streams(&frames, &out);
    let seqs: Vec<u32> = out
        .iter()
        .filter_map(|f| {
            wire_format::peek_frame_info(f)
                .unwrap()
                .reliable
                .map(|r| r.seq)
        })
        .collect();
    assert_eq!(seqs, (1..=6).collect::<Vec<_>>());
}

#[test]
fn budget_and_item_limit_refuse_without_change() {
    let frames = mixed();
    let mut w = BatchWriter::new(BatchOptions {
        max_raw_bytes: 120,
        ..BatchOptions::default()
    });
    let mut pushed = Vec::new();
    for f in &frames {
        if w.try_push(f).unwrap() {
            pushed.push(f.clone());
        }
        assert!(w.raw_len() <= 120);
    }
    assert!(!pushed.is_empty() && pushed.len() < frames.len());
    let batch = w.finish().unwrap();
    assert!(batch.len() <= 120);
    assert_same_streams(&pushed, &unpack_batch_frames(&batch).unwrap());

    let f = &frames[0];
    let mut w = BatchWriter::new(BatchOptions::default());
    for _ in 0..MAX_BATCH_ITEMS {
        assert!(w.try_push(f).unwrap());
    }
    assert!(!w.try_push(f).unwrap());
    assert_eq!(
        unpack_batch_frames(&w.finish().unwrap()).unwrap().len(),
        MAX_BATCH_ITEMS
    );
}

#[test]
fn rejects_side_frames_and_damage() {
    let frames = mixed();
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    let bundle = crate::wire_bundle::pack_bundle(&refs[..3]).unwrap();
    assert!(
        BatchWriter::new(BatchOptions::default())
            .try_push(&bundle)
            .is_err()
    );
    let mut bad = frames[0].clone();
    bad[3] ^= 1;
    assert!(
        BatchWriter::new(BatchOptions::default())
            .try_push(&bad)
            .is_err()
    );

    for opts in all_opts() {
        let batch = pack_batch(&refs, opts).unwrap();
        for i in 0..batch.len() {
            let mut b = batch.clone();
            b[i] ^= 0x20;
            let mut got = Vec::new();
            let r = unpack_batch(&b, &mut |f| {
                got.push(f.to_vec());
                Ok(())
            });
            if b[1] & BATCH_GROUP_CRC == 0 || b[0] != BATCH_MARKER {
                assert!(r.is_err(), "damaged batch must deliver nothing");
                assert!(got.is_empty());
            }
            // With group checks, whatever is delivered is genuine.
            for f in &got {
                assert!(frames.contains(f), "delivered a frame that was never sent");
            }
        }
    }
}

#[test]
fn group_checks_deliver_intact_groups_of_a_damaged_batch() {
    let frames = mixed();
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    let opts = BatchOptions {
        group_crc: true,
        ..BatchOptions::default()
    };
    let mut batch = pack_batch(&refs, opts).unwrap();
    let n = batch.len();
    // Damage the last group's bytes (before the batch CRC).
    batch[n - 6] ^= 0x01;
    let mut got = 0;
    unpack_batch(&batch, &mut |f| {
        assert!(frames.iter().any(|x| x == f));
        got += 1;
        Ok(())
    })
    .unwrap();
    assert!(got > 0 && got < frames.len(), "{got}");
}

#[test]
fn fuzz_never_panics() {
    let frames = mixed();
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    let mut seed = 0x9E37_79B9u32;
    let mut rnd = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for opts in all_opts() {
        let batch = pack_batch(&refs, opts).unwrap();
        for _ in 0..3000 {
            let mut b = batch.clone();
            for _ in 0..(rnd() % 4 + 1) {
                let i = rnd() as usize % b.len();
                b[i] = rnd() as u8;
            }
            if rnd() % 5 == 0 {
                b.truncate(rnd() as usize % b.len());
            }
            // Fix the batch CRC half the time so the body parser is reached.
            if rnd() % 2 == 0 && b.len() > 4 {
                let n = b.len() - 4;
                let crc = crate::crc32::crc32(&b[..n]).to_le_bytes();
                b[n..].copy_from_slice(&crc);
            }
            let _ = unpack_batch_frames(&b);
        }
    }
}

#[test]
fn honest_capability_bits() {
    use crate::discovery::{
        LINK_CAPABILITY_BATCH_DELTA, LINK_CAPABILITY_BATCH_LZ, LINK_CAPABILITY_BATCH_ZSTD,
        LINK_CAPABILITY_PAYLOAD_COMPRESSION,
    };
    use crate::routing_config::{set_zstd_decode_capable, zstd_decode_capable};
    let opts = crate::router::RouterSideOptions::default();
    let was = zstd_decode_capable();
    assert!(was, "hosted builds can decode zstd");
    let caps = opts.link_capabilities().flags;
    assert_ne!(caps & LINK_CAPABILITY_PAYLOAD_COMPRESSION, 0);
    assert_ne!(caps & LINK_CAPABILITY_BATCH_DELTA, 0);
    assert_ne!(caps & LINK_CAPABILITY_BATCH_LZ, 0);
    assert_eq!(
        caps & LINK_CAPABILITY_BATCH_ZSTD != 0,
        cfg!(feature = "batch-zstd")
    );
    set_zstd_decode_capable(false);
    let caps = opts.link_capabilities().flags;
    set_zstd_decode_capable(was);
    assert_eq!(caps & LINK_CAPABILITY_PAYLOAD_COMPRESSION, 0);
    assert_eq!(caps & LINK_CAPABILITY_BATCH_ZSTD, 0);
    assert_ne!(caps & LINK_CAPABILITY_BATCH_DELTA, 0);
    assert_ne!(caps & LINK_CAPABILITY_BATCH_LZ, 0);
}

#[test]
fn router_receives_every_frame_of_a_batch() {
    use crate::router::{EndpointHandler, Router, RouterConfig, RouterSideOptions};
    use std::sync::Mutex;
    crate::tests::ensure_common_test_schema();
    let seen: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let cfg = RouterConfig::new([EndpointHandler::new_packet_handler(
        DataEndpoint::named("RADIO"),
        move |pkt: &Packet| {
            s.lock().unwrap().push(pkt.timestamp());
            Ok(())
        },
    )])
    .with_sender("N0");
    let router = Router::new_with_clock(cfg, Box::new(|| 100));
    let side = router.add_side_packed_with_options(
        "radio",
        |_| Ok(()),
        RouterSideOptions::default().with_point_to_point(),
    );
    let ts0 = 1_767_225_607_518u64;
    let frames: Vec<Vec<u8>> = (0..8u64)
        .map(|i| {
            frame(
                imu(),
                "N1",
                ts0 + i * 10,
                f32_payload(&[i as f32; 6]),
                1 + i as u16,
                None,
            )
        })
        .collect();
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    for codec in [OuterCodec::None, OuterCodec::LzLite, OuterCodec::Zstd] {
        seen.lock().unwrap().clear();
        let batch = pack_batch(
            &refs,
            BatchOptions {
                codec,
                ..BatchOptions::default()
            },
        )
        .unwrap();
        router.rx_packed_from_side(&batch, side).unwrap();
        router.process_all_queues().unwrap();
        let got = seen.lock().unwrap().clone();
        // The first batch delivers all 8; later ones carry the same frames
        // (same origins) and are suppressed: batching is transparent to dedupe.
        if codec == OuterCodec::None {
            assert_eq!(got, (0..8u64).map(|i| ts0 + i * 10).collect::<Vec<_>>());
        } else {
            assert!(got.is_empty(), "duplicates suppressed: {got:?}");
        }
    }
}

/// Routers never write group-check batches, and a damaged one would make
/// the receiver buffer rebuilt frames: router ingress refuses them whole.
#[test]
fn router_ingress_refuses_group_check_batches() {
    use crate::router::{EndpointHandler, Router, RouterConfig, RouterSideOptions};
    use std::sync::Mutex;
    crate::tests::ensure_common_test_schema();
    let seen: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let cfg = RouterConfig::new([EndpointHandler::new_packet_handler(
        DataEndpoint::named("RADIO"),
        move |pkt: &Packet| {
            s.lock().unwrap().push(pkt.timestamp());
            Ok(())
        },
    )])
    .with_sender("N0");
    let router = Router::new_with_clock(cfg, Box::new(|| 100));
    let side = router.add_side_packed_with_options(
        "radio",
        |_| Ok(()),
        RouterSideOptions::default().with_point_to_point(),
    );
    let ts0 = 1_767_225_607_518u64;
    let frames: Vec<Vec<u8>> = (0..4u64)
        .map(|i| {
            frame(
                imu(),
                "N1",
                ts0 + i * 10,
                f32_payload(&[i as f32; 6]),
                0,
                None,
            )
        })
        .collect();
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    let batch = pack_batch(
        &refs,
        BatchOptions {
            group_crc: true,
            node_table: false,
            ..BatchOptions::default()
        },
    )
    .unwrap();
    assert_ne!(batch[1] & BATCH_GROUP_CRC, 0);
    assert!(router.rx_packed_from_side(&batch, side).is_err());
    let _ = router.rx_packed_queue_from_side(&batch, side);
    router.process_all_queues().unwrap();
    // Damaged too: still refused, nothing buffered or delivered.
    let mut damaged = batch.clone();
    let mid = damaged.len() / 2;
    damaged[mid] ^= 0xFF;
    assert!(router.rx_packed_from_side(&damaged, side).is_err());
    router.process_all_queues().unwrap();
    assert!(seen.lock().unwrap().is_empty());
}

/// Large frames with one incompressible payload and a steady step.
fn large_repeats(n: usize, size: usize) -> Vec<Vec<u8>> {
    let ts0 = 1_767_225_607_518u64;
    let mut x = 0x2545_F491u32;
    let payload: Vec<u8> = (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect();
    (0..n as u64)
        .map(|i| frame(blob(), "N1", ts0 + i * 10, payload.clone(), 0, None))
        .collect()
}

#[test]
fn the_writer_bounds_the_payload_a_batch_rebuilds() {
    use crate::wire_bundle::batch::MAX_BATCH_PAYLOAD;
    let frames = large_repeats(5, 2_000);
    let mut w = BatchWriter::new(BatchOptions {
        node_table: false,
        ..BatchOptions::default()
    });
    let pushed = frames.iter().take_while(|f| w.try_push(f).unwrap()).count();
    assert_eq!(pushed, MAX_BATCH_PAYLOAD / 2_000);
    let batch = w.finish().unwrap();
    assert!(batch.len() < 2_200, "repeats cost almost nothing");
    assert_eq!(unpack_batch_frames(&batch).unwrap(), frames[..pushed]);
}

/// A batch whose repeated items would rebuild 64 frames of 2 KB each
/// (128 KB from about 3 KB; built by a writer without the bound) is
/// refused whole.
#[test]
fn a_batch_rebuilding_too_much_payload_is_refused() {
    let frames = large_repeats(MAX_BATCH_ITEMS, 2_000);
    let mut w = BatchWriter::new(BatchOptions {
        node_table: false,
        ..BatchOptions::default()
    })
    .unbounded();
    for f in &frames {
        assert!(w.try_push(f).unwrap(), "fits the 4 KiB raw budget");
    }
    let bomb = w.finish().unwrap();
    assert!(bomb.len() <= crate::wire_bundle::batch::MAX_BATCH_RAW);
    let mut rebuilt = 0usize;
    let result = unpack_batch(&bomb, &mut |f| {
        rebuilt += f.len();
        Ok(())
    });
    assert!(result.is_err(), "refused");
    assert_eq!(rebuilt, 0, "nothing delivered");
}

/// Defence in depth for the router, which never batches reliable types: a
/// writer with `refuse_reliable` refuses a frame with a reliable header and
/// stays usable; the default writer still takes it.
#[test]
fn a_writer_refusing_reliable_frames_refuses_them() {
    use crate::wire_bundle::batch::RELIABLE_REFUSED;
    let ts = 1_767_225_607_518u64;
    let reliable = frame(gps(), "N1", ts, f32_payload(&[1.0, 2.0, 3.0]), 0, Some(7));
    let plain = frame(imu(), "N1", ts, f32_payload(&[0.0; 6]), 0, None);
    let mut w = BatchWriter::new(BatchOptions {
        refuse_reliable: true,
        ..BatchOptions::default()
    });
    assert_eq!(w.try_push(&reliable), Err(RELIABLE_REFUSED));
    assert!(w.is_empty());
    assert!(w.try_push(&plain).unwrap());
    assert_eq!(w.try_push(&reliable), Err(RELIABLE_REFUSED));
    assert_eq!(w.count(), 1);
    let mut open = BatchWriter::new(BatchOptions::default());
    assert!(open.try_push(&reliable).unwrap());
}
