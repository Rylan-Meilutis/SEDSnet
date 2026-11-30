//! Router-level packet FEC: repairs follow each block, a receiver rebuilds a
//! lost frame without a retransmission, relays repair hop by hop, and a side
//! without FEC is unchanged.

use crate::config::{DataEndpoint, DataType};
use crate::discovery::LINK_CAPABILITY_FEC;
use crate::fec::{FEC_REPAIR_MARKER, FEC_REPAIR_PIECE_MARKER, FecParams, FecStats, is_repair};
use crate::relay::Relay;
use crate::router::{Clock, EndpointHandler, Router, RouterConfig, RouterSideOptions};
use crate::{TelemetryError, TelemetryResult, packet::Packet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

type Wire = Arc<Mutex<Vec<Vec<u8>>>>;

fn clock(now: &Arc<AtomicU64>) -> Box<dyn Clock + Send + Sync> {
    let now = now.clone();
    Box::new(move || now.load(Ordering::SeqCst))
}

fn sink(hits: &Arc<AtomicUsize>) -> EndpointHandler {
    let hits = hits.clone();
    EndpointHandler::new_packet_handler(DataEndpoint::named("SD_CARD"), move |_p: &Packet| {
        hits.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
}

struct Pair {
    sender: Arc<Router>,
    receiver: Arc<Router>,
    hits: Arc<AtomicUsize>,
    wire: Wire,
    now: Arc<AtomicU64>,
    side: usize,
    rx_side: usize,
}

/// Sender side `opts` -> receiver; `drop(n, bytes)` loses the n-th frame.
fn pair(
    opts: RouterSideOptions,
    drop: impl Fn(usize, &[u8]) -> bool + Send + Sync + 'static,
) -> Pair {
    crate::tests::ensure_common_test_schema();
    let hits = Arc::new(AtomicUsize::new(0));
    let now = Arc::new(AtomicU64::new(0));
    let sender = Arc::new(Router::new_with_clock(
        RouterConfig::new(Vec::new()),
        clock(&now),
    ));
    let receiver = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![sink(&hits)]),
        clock(&now),
    ));
    let rx_side = receiver.add_side_packed_with_options(
        "IN",
        |_b: &[u8]| Ok(()),
        RouterSideOptions::default(),
    );
    let wire: Wire = Arc::default();
    let (rx, wire_c) = (receiver.clone(), wire.clone());
    let count = AtomicUsize::new(0);
    let side = sender.add_side_packed_with_options(
        "OUT",
        move |bytes: &[u8]| -> TelemetryResult<()> {
            wire_c.lock().unwrap().push(bytes.to_vec());
            let n = count.fetch_add(1, Ordering::SeqCst);
            if !drop(n, bytes) {
                let _ = rx.rx_packed_from_side(bytes, rx_side);
            }
            Ok(())
        },
        opts,
    );
    Pair {
        sender,
        receiver,
        hits,
        wire,
        now,
        side,
        rx_side,
    }
}

fn gps(i: u32) -> Packet {
    Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[i as f32, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD")],
        u64::from(i),
    )
    .unwrap()
}

fn send(sender: &Router, i: u32) {
    sender.tx(gps(i)).unwrap();
}

fn repairs(wire: &Wire) -> usize {
    wire.lock().unwrap().iter().filter(|f| is_repair(f)).count()
}

/// Lose the `nth` (0-based) non-repair frame.
fn lose_source(nth: usize) -> impl Fn(usize, &[u8]) -> bool + Send + Sync + 'static {
    let seen = AtomicUsize::new(0);
    move |_n, b| !is_repair(b) && seen.fetch_add(1, Ordering::SeqCst) == nth
}

#[test]
fn lost_frame_is_rebuilt_from_the_blocks_repair() {
    // The first block arms the receiver (it keeps frames once it has seen a
    // repair); then drop the second frame of the next block.
    let p = pair(
        RouterSideOptions::default().with_fec(FecParams::new(4, 1, 50)),
        lose_source(5),
    );
    for i in 0..8 {
        send(&p.sender, i);
    }
    assert_eq!(repairs(&p.wire), 2, "one repair per block");
    assert_eq!(p.hits.load(Ordering::SeqCst), 8, "every packet delivered");
    let rx = p.receiver.fec_side_stats(p.rx_side).unwrap();
    assert_eq!(rx.recovered_frames, 1);
    assert_eq!(rx.repair_frames_received, 2);
    let tx = p.sender.fec_side_stats(p.side).unwrap();
    assert_eq!((tx.protected_frames, tx.repair_frames_sent), (8, 2));
}

#[test]
fn unarmed_receiver_cannot_repair_the_first_block() {
    let p = pair(
        RouterSideOptions::default().with_fec(FecParams::new(4, 1, 0)),
        lose_source(1),
    );
    for i in 0..4 {
        send(&p.sender, i);
    }
    assert_eq!(p.hits.load(Ordering::SeqCst), 3);
    let rx = p.receiver.fec_side_stats(p.rx_side).unwrap();
    assert_eq!((rx.recovered_frames, rx.unrecoverable_blocks), (0, 1));
}

#[test]
fn discovery_capability_arms_the_receiver_before_the_first_block() {
    let opts = RouterSideOptions::default().with_fec(FecParams::new(4, 1, 0));
    assert_ne!(opts.link_capabilities().flags & LINK_CAPABILITY_FEC, 0);
    assert_eq!(
        RouterSideOptions::default().link_capabilities().flags & LINK_CAPABILITY_FEC,
        0
    );
    // Discovery frames are protected too: lose the first data frame after
    // the announcement went through.
    let announced = Arc::new(AtomicUsize::new(usize::MAX));
    let gate = announced.clone();
    let p = pair(opts, move |n, b| {
        !is_repair(b) && n == gate.load(Ordering::SeqCst)
    });
    p.sender.announce_discovery().unwrap();
    p.sender.process_all_queues().unwrap();
    p.receiver.process_all_queues().unwrap();
    // Close the discovery frames' block so the data starts a new one.
    p.sender
        .fec_flush_side(p.side, true, |b| {
            p.wire.lock().unwrap().push(b.to_vec());
            p.receiver.rx_packed_from_side(b, p.rx_side)
        })
        .unwrap();
    let before = p.wire.lock().unwrap().len();
    announced.store(before + 1, Ordering::SeqCst);
    let rx0 = p.receiver.fec_side_stats(p.rx_side).unwrap();
    for i in 0..4 {
        send(&p.sender, i);
    }
    assert_eq!(
        p.hits.load(Ordering::SeqCst),
        4,
        "first data block repaired"
    );
    let rx = p.receiver.fec_side_stats(p.rx_side).unwrap();
    assert_eq!(rx.recovered_frames, rx0.recovered_frames + 1);
}

#[test]
fn partial_block_flushes_on_deadline() {
    let p = pair(
        RouterSideOptions::default().with_fec(FecParams::new(8, 1, 40)),
        |_n, _b| false,
    );
    send(&p.sender, 1);
    send(&p.sender, 2);
    p.sender.periodic_no_timesync(0).unwrap();
    assert_eq!(repairs(&p.wire), 0);
    p.now.store(60, Ordering::SeqCst);
    p.sender.periodic_no_timesync(0).unwrap();
    assert_eq!(repairs(&p.wire), 1);
}

#[test]
fn side_without_fec_sends_no_repairs() {
    let p = pair(RouterSideOptions::default(), |_n, _b| false);
    for i in 0..10 {
        send(&p.sender, i);
    }
    assert_eq!(repairs(&p.wire), 0);
    assert_eq!(p.hits.load(Ordering::SeqCst), 10);
    assert_eq!(
        p.sender.fec_side_stats(p.side).unwrap(),
        FecStats::default()
    );
}

#[test]
fn small_mtu_side_sends_split_repairs_and_recovers_a_chunk() {
    let mtu = 32;
    let opts = RouterSideOptions::default()
        .with_small_packet_transport(mtu)
        .with_fec(FecParams::new(3, 1, 0));
    // Lose the 5th frame (a chunk of the second block): the first block arms.
    let p = pair(opts, lose_source(4));
    for i in 0..6 {
        send(&p.sender, i);
    }
    let wire = p.wire.lock().unwrap().clone();
    assert!(wire.iter().all(|f| f.len() <= mtu), "every frame fits");
    assert!(wire.iter().any(|f| f[0] == FEC_REPAIR_PIECE_MARKER));
    assert!(!wire.iter().any(|f| f[0] == FEC_REPAIR_MARKER));
    assert_eq!(p.hits.load(Ordering::SeqCst), 6);
    assert!(
        p.receiver
            .fec_side_stats(p.rx_side)
            .unwrap()
            .recovered_frames
            >= 1
    );
}

#[test]
fn set_side_fec_validates_and_resets() {
    let p = pair(RouterSideOptions::default(), |_n, _b| false);
    assert_eq!(
        p.sender.set_side_fec(p.side, FecParams::new(40, 1, 0)),
        Err(TelemetryError::BadArg)
    );
    assert_eq!(
        p.sender.set_side_fec(99, FecParams::new(2, 1, 0)),
        Err(TelemetryError::BadArg)
    );
    p.sender
        .set_side_fec(p.side, FecParams::new(2, 1, 0))
        .unwrap();
    assert_eq!(p.sender.side_fec(p.side).unwrap(), FecParams::new(2, 1, 0));
    send(&p.sender, 1);
    send(&p.sender, 2);
    assert_eq!(repairs(&p.wire), 1);
    p.sender.set_side_fec(p.side, FecParams::OFF).unwrap();
    for i in 0..4 {
        send(&p.sender, i);
    }
    assert_eq!(repairs(&p.wire), 1);
}

#[test]
fn adaptive_side_follows_the_loss_hint() {
    let p = pair(
        RouterSideOptions::default().with_fec(FecParams::RADIO),
        |_n, _b| false,
    );
    // Unknown loss: the configured k = 2, r = 1.
    for i in 0..4 {
        send(&p.sender, i);
    }
    assert_eq!(repairs(&p.wire), 2);
    // Clean link: no repairs except one probe every FEC_PROBE_BLOCKS blocks.
    p.sender.set_side_fec_loss_hint(p.side, Some(5)).unwrap();
    let before = repairs(&p.wire);
    for i in 0..32 {
        send(&p.sender, i);
    }
    let probes = repairs(&p.wire) - before;
    assert!((1..=3).contains(&probes), "{probes}");
    assert_eq!(p.sender.fec_side_stats(p.side).unwrap().active_repairs, 0);
    assert_eq!(p.sender.fec_side_stats(p.side).unwrap().loss_permille, 5);
    // Heavy loss: one more repair when the build has full Reed-Solomon.
    p.sender.set_side_fec_loss_hint(p.side, Some(250)).unwrap();
    let before = repairs(&p.wire);
    for i in 0..4 {
        send(&p.sender, i);
    }
    let per_block = (repairs(&p.wire) - before) / 2;
    assert_eq!(per_block, usize::from(crate::fec::FEC_MAX_R.min(2)));
}

#[test]
fn receiver_loss_estimate_drives_the_reverse_direction() {
    // A receiver measures the peer's loss from repaired blocks.
    let drops = AtomicUsize::new(0);
    let p = pair(
        RouterSideOptions::default().with_fec(FecParams::new(2, 1, 0)),
        move |_n, b| !is_repair(b) && drops.fetch_add(1, Ordering::SeqCst) % 5 == 4,
    );
    for i in 0..80 {
        send(&p.sender, i);
    }
    let loss = p.receiver.fec_side_stats(p.rx_side).unwrap().loss_permille;
    assert!((100..=300).contains(&loss), "{loss}");
}

#[test]
fn hop_reliable_retransmissions_are_not_protected() {
    use crate::tests::timeout_tests::StepClock;
    crate::tests::ensure_common_test_schema();
    let hits = Arc::new(AtomicUsize::new(0));
    let sender = Arc::new(Router::new_with_clock(
        RouterConfig::new(Vec::new()).with_reliable_enabled(true),
        StepClock::new_box(0, 250),
    ));
    let receiver = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![sink(&hits)]).with_reliable_enabled(true),
        Box::new(|| 0u64),
    ));
    let reliable = RouterSideOptions {
        reliable_enabled: true,
        ..RouterSideOptions::default()
    };
    let sender_side: Arc<Mutex<Option<usize>>> = Arc::default();
    let (s, sid) = (sender.clone(), sender_side.clone());
    let rx_side = receiver.add_side_packed_with_options(
        "TO_SENDER",
        move |b: &[u8]| {
            if let Some(side) = *sid.lock().unwrap() {
                s.rx_packed_from_side(b, side)?;
            }
            Ok(())
        },
        reliable.clone(),
    );
    let wire: Wire = Arc::default();
    let (r, w) = (receiver.clone(), wire.clone());
    let side = sender.add_side_packed_with_options(
        "TO_RECEIVER",
        move |b: &[u8]| {
            let first = w.lock().unwrap().is_empty();
            w.lock().unwrap().push(b.to_vec());
            if !first {
                r.rx_packed_from_side(b, rx_side)?;
            }
            Ok(())
        },
        reliable.with_fec(FecParams::new(8, 1, 0)),
    );
    *sender_side.lock().unwrap() = Some(side);
    send(&sender, 1);
    for _ in 0..3 {
        sender.process_tx_queue_with_timeout(0).unwrap();
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let wire = wire.lock().unwrap().clone();
    let sources: Vec<&Vec<u8>> = wire.iter().filter(|f| !is_repair(f)).collect();
    let replays = sources
        .iter()
        .enumerate()
        .filter(|(i, f)| sources[..*i].contains(f))
        .count();
    assert!(replays >= 1, "the dropped frame was retransmitted");
    let tx = sender.fec_side_stats(side).unwrap();
    assert_eq!(tx.protected_frames as usize, sources.len() - replays);
}

#[test]
fn relay_repairs_on_ingress_and_reprotects_on_egress() {
    crate::tests::ensure_common_test_schema();
    let hits = Arc::new(AtomicUsize::new(0));
    let now = Arc::new(AtomicU64::new(0));
    let receiver = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![sink(&hits)]),
        clock(&now),
    ));
    let relay = Arc::new(Relay::new(clock(&now)));
    let sender = Arc::new(Router::new_with_clock(
        RouterConfig::new(Vec::new()),
        clock(&now),
    ));
    let rx_side = receiver.add_side_packed_with_options(
        "IN",
        |_b: &[u8]| Ok(()),
        RouterSideOptions::default(),
    );
    let hop2: Wire = Arc::default();
    let (r, h2) = (receiver.clone(), hop2.clone());
    relay.add_side_packed_with_options(
        "DOWN",
        move |b: &[u8]| {
            h2.lock().unwrap().push(b.to_vec());
            let _ = r.rx_packed_from_side(b, rx_side);
            Ok(())
        },
        RouterSideOptions::default().with_fec(FecParams::new(2, 1, 0)),
    );
    let ingress = relay.add_side_packed("UP", |_b: &[u8]| Ok(()));
    let hop1: Wire = Arc::default();
    let (rl, h1) = (relay.clone(), hop1.clone());
    let seen = AtomicUsize::new(0);
    sender.add_side_packed_with_options(
        "OUT",
        move |b: &[u8]| {
            h1.lock().unwrap().push(b.to_vec());
            // Lose the 6th data frame on hop 1 (the first block armed the relay).
            if !is_repair(b) && seen.fetch_add(1, Ordering::SeqCst) == 5 {
                return Ok(());
            }
            rl.rx_packed_from_side(ingress, b)
        },
        RouterSideOptions::default().with_fec(FecParams::new(4, 1, 0)),
    );
    for i in 0..8 {
        send(&sender, i);
        for _ in 0..4 {
            relay.process_all_queues().unwrap();
            receiver.process_all_queues().unwrap();
        }
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        8,
        "the relay rebuilt the lost frame"
    );
    assert_eq!(relay.fec_side_stats(ingress).unwrap().recovered_frames, 1);
    let hop1 = hop1.lock().unwrap().clone();
    let hop2 = hop2.lock().unwrap().clone();
    for repair in hop2.iter().filter(|f| is_repair(f)) {
        assert!(!hop1.contains(repair), "a repair was forwarded");
        assert_eq!(repair[2], 2, "egress repairs use the egress k");
    }
    // The relay's own control frames are protected too: k = 2 over all.
    let sources = hop2.iter().filter(|f| !is_repair(f)).count();
    assert_eq!(hop2.iter().filter(|f| is_repair(f)).count(), sources / 2);
}

#[cfg(feature = "compact-bundle")]
#[test]
fn bundle_writer_protects_its_bundles() {
    use crate::wire_bundle::pack_bundle;
    crate::tests::ensure_common_test_schema();
    let hits = Arc::new(AtomicUsize::new(0));
    let now = Arc::new(AtomicU64::new(0));
    let receiver = Router::new_with_clock(RouterConfig::new(vec![sink(&hits)]), clock(&now));
    let rx_side = receiver.add_side_packed_with_options(
        "IN",
        |_b: &[u8]| Ok(()),
        RouterSideOptions::default(),
    );
    let sender = Router::new_with_clock(RouterConfig::new(Vec::new()), clock(&now));
    // The writer collects canonical frames; the router must not protect them.
    let pending: Wire = Arc::default();
    let p = pending.clone();
    let side = sender.add_side_packed_with_options(
        "RADIO",
        move |b: &[u8]| {
            p.lock().unwrap().push(b.to_vec());
            Ok(())
        },
        RouterSideOptions::default()
            .with_compact_bundle()
            .with_fec(FecParams::new(2, 1, 400)),
    );
    let mut air: Vec<Vec<u8>> = Vec::new();
    for turn in 0..4u32 {
        for i in 0..2 {
            send(&sender, turn * 2 + i);
        }
        let frames = std::mem::take(&mut *pending.lock().unwrap());
        assert!(frames.iter().all(|f| !is_repair(f)));
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        let bundle = pack_bundle(&refs).unwrap();
        air.push(bundle.clone());
        sender
            .fec_protect_frame(side, &bundle, |r| {
                air.push(r.to_vec());
                Ok(())
            })
            .unwrap();
        sender
            .fec_flush_side(side, false, |r| {
                air.push(r.to_vec());
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(air.iter().filter(|f| is_repair(f)).count(), 2);
    // Lose the third bundle: its block's repair rebuilds it.
    for (n, f) in air.iter().enumerate() {
        if n != 3 {
            receiver.rx_packed_from_side(f, rx_side).unwrap();
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 8);
}

#[test]
fn high_side_ids_use_fec() {
    let p = pair(RouterSideOptions::default(), |_n, _b| false);
    let mut last = p.side;
    for i in 0..34 {
        last = p.sender.add_side_packed_with_options(
            format!("X{i}"),
            |_b: &[u8]| Ok(()),
            RouterSideOptions::default(),
        );
    }
    assert!(last >= 32);
    let wire: Wire = Arc::default();
    let w = wire.clone();
    p.sender.remove_side(last).unwrap();
    let high = p.sender.add_side_packed_with_options(
        "HIGH",
        move |b: &[u8]| {
            w.lock().unwrap().push(b.to_vec());
            Ok(())
        },
        RouterSideOptions::default().with_fec(FecParams::new(2, 1, 0)),
    );
    assert_eq!(high, last);
    for id in 0..high {
        p.sender.set_side_egress_enabled(id, false).unwrap();
    }
    for i in 0..4 {
        send(&p.sender, i);
    }
    assert_eq!(repairs(&wire), 2);
    assert_eq!(p.sender.fec_side_stats(high).unwrap().repair_frames_sent, 2);
}

/// Receiver fed through the ISR entry: frames and repairs are queued raw in
/// the ISR; the task-context drain records frames and rebuilds the lost one.
fn isr_pair(lost_source: usize) -> (Arc<Router>, Arc<Router>, Arc<AtomicUsize>, Wire, usize) {
    crate::tests::ensure_common_test_schema();
    let hits = Arc::new(AtomicUsize::new(0));
    let now = Arc::new(AtomicU64::new(0));
    let sender = Arc::new(Router::new_with_clock(
        RouterConfig::new(Vec::new()),
        clock(&now),
    ));
    let receiver = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![sink(&hits)]),
        clock(&now),
    ));
    let rx_side = receiver.add_side_packed_with_options(
        "IN",
        |_b: &[u8]| Ok(()),
        RouterSideOptions::default(),
    );
    let wire: Wire = Arc::default();
    let (rx, w) = (receiver.clone(), wire.clone());
    let drop = lose_source(lost_source);
    let count = AtomicUsize::new(0);
    sender.add_side_packed_with_options(
        "OUT",
        move |b: &[u8]| {
            w.lock().unwrap().push(b.to_vec());
            let n = count.fetch_add(1, Ordering::SeqCst);
            if !drop(n, b) {
                rx.rx_packed_queue_from_side_isr(b, rx_side)?;
            }
            Ok(())
        },
        RouterSideOptions::default().with_fec(FecParams::new(4, 1, 0)),
    );
    (sender, receiver, hits, wire, rx_side)
}

#[test]
fn isr_queued_frames_get_fec_in_task_context() {
    // Lose the 6th frame (second block); the first block's repair arms the side.
    let (sender, receiver, hits, wire, rx_side) = isr_pair(5);
    for i in 0..8 {
        send(&sender, i);
        // Drain in task context after each packet, as a board's task loop does.
        receiver.process_rx_queue_with_timeout(0).unwrap();
    }
    assert_eq!(repairs(&wire), 2);
    assert_eq!(hits.load(Ordering::SeqCst), 8, "the lost frame was rebuilt");
    let rx = receiver.fec_side_stats(rx_side).unwrap();
    assert_eq!((rx.repair_frames_received, rx.recovered_frames), (2, 1));
}

#[test]
fn isr_queue_drained_in_one_pass_still_recovers() {
    // Everything sits in the ISR queue before one drain: repairs are queued at
    // the lowest priority, so the block's frames are recorded first.
    let (sender, receiver, hits, _wire, rx_side) = isr_pair(5);
    for i in 0..4 {
        send(&sender, i);
    }
    receiver.process_all_queues().unwrap();
    for i in 4..8 {
        send(&sender, i);
    }
    receiver.process_all_queues().unwrap();
    receiver.process_all_queues().unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 8);
    assert_eq!(
        receiver.fec_side_stats(rx_side).unwrap().recovered_frames,
        1
    );
}
