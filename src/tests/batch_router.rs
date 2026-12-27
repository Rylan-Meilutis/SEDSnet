//! Router-owned delta batching end to end: two (or three) routers wired
//! side to side, real discovery, a manual clock.
use crate::config::{DataEndpoint, DataType};
use crate::router::{EndpointHandler, Router, RouterConfig, RouterSideId, RouterSideOptions};
use crate::tests::batch_delta::bd_type;
use crate::wire_bundle::batch::is_batch;
use crate::{MessageClass, MessageDataType, MessageElement, ReliableMode, TelemetryError};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

type Wire = Arc<Mutex<VecDeque<Vec<u8>>>>;

fn data_ty() -> DataType {
    bd_type(
        "BR_TEST_DATA",
        MessageElement::Static(6, MessageDataType::Float32, MessageClass::Data),
        ReliableMode::None,
    )
}
fn ordered_ty() -> DataType {
    bd_type(
        "BR_TEST_ORDERED",
        MessageElement::Static(3, MessageDataType::Float32, MessageClass::Data),
        ReliableMode::Ordered,
    )
}
fn unordered_ty() -> DataType {
    bd_type(
        "BR_TEST_UNORDERED",
        MessageElement::Static(3, MessageDataType::Float32, MessageClass::Data),
        ReliableMode::Unordered,
    )
}
/// A command-like type: schema priority above the bypass threshold.
fn command_ty() -> DataType {
    crate::tests::ensure_common_test_schema();
    DataType::try_named("BR_TEST_COMMAND").unwrap_or_else(|| {
        crate::config::register_data_type(
            "BR_TEST_COMMAND",
            MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
            &[DataEndpoint::named("RADIO")],
            ReliableMode::Ordered,
            200,
        )
        .unwrap()
    })
}

struct Node {
    router: Router,
    side: RouterSideId,
    out: Wire,
    seen: Arc<Mutex<Vec<(u32, u64)>>>,
}

/// A router named `name` whose one side writes to `out`; `refuse` makes its
/// side callback refuse every frame.
fn node(name: &str, clock: &Arc<AtomicU64>, max_frame: usize, refuse: Arc<AtomicBool>) -> Node {
    let _ = (data_ty(), ordered_ty(), unordered_ty(), command_ty());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    // Senders (names ending in A) have no endpoint of their own, like a
    // board whose telemetry is for the station.
    let handlers = if name.ends_with('A') {
        Vec::new()
    } else {
        vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            move |pkt: &crate::packet::Packet| {
                s.lock()
                    .unwrap()
                    .push((pkt.data_type().as_u32(), pkt.timestamp()));
                Ok(())
            },
        )]
    };
    let cfg = RouterConfig::new(handlers).with_sender(name);
    let c = clock.clone();
    let router = Router::new_with_clock(cfg, Box::new(move || c.load(Ordering::Relaxed)));
    let out: Wire = Arc::new(Mutex::new(VecDeque::new()));
    let o = out.clone();
    let mut opts = RouterSideOptions::default().with_point_to_point();
    opts.max_frame_bytes = max_frame;
    let side = router.add_side_packed_with_options(
        "link",
        move |frame| {
            if refuse.load(Ordering::Relaxed) {
                return Err(TelemetryError::Io("side tx busy"));
            }
            o.lock().unwrap().push_back(frame.to_vec());
            Ok(())
        },
        opts,
    );
    Node {
        router,
        side,
        out,
        seen,
    }
}

/// Deliver everything on the wires until both sides are quiet.
fn pump(a: &Node, b: &Node, log: &mut Vec<Vec<u8>>) {
    for _ in 0..64 {
        let mut moved = false;
        for (from, to) in [(a, b), (b, a)] {
            let frames: Vec<Vec<u8>> = from.out.lock().unwrap().drain(..).collect();
            for f in frames {
                moved = true;
                if std::ptr::eq(from, a) {
                    log.push(f.clone());
                }
                let _ = to.router.rx_packed_from_side(&f, to.side);
            }
        }
        a.router.process_all_queues().unwrap();
        b.router.process_all_queues().unwrap();
        if !moved && a.out.lock().unwrap().is_empty() && b.out.lock().unwrap().is_empty() {
            return;
        }
    }
}

fn pair(clock: &Arc<AtomicU64>, max_frame: usize) -> (Node, Node) {
    let a = node("BR_A", clock, max_frame, Arc::new(AtomicBool::new(false)));
    let b = node("BR_B", clock, max_frame, Arc::new(AtomicBool::new(false)));
    let mut log = Vec::new();
    for _ in 0..3 {
        a.router.announce_discovery().unwrap();
        b.router.announce_discovery().unwrap();
        pump(&a, &b, &mut log);
        clock.fetch_add(100, Ordering::Relaxed);
        a.router.flush_side_batches();
        b.router.flush_side_batches();
        pump(&a, &b, &mut log);
    }
    (a, b)
}

fn send(n: &Node, ty: DataType, ts: u64, v: f32) {
    let len = match ty.as_u32() {
        x if x == command_ty().as_u32() => 0,
        x if x == ordered_ty().as_u32() || x == unordered_ty().as_u32() => 3,
        _ => 6,
    };
    if len == 0 {
        n.router.log_queue_ts(ty, ts, &[v as u8]).unwrap();
    } else {
        n.router.log_queue_ts(ty, ts, &vec![v; len]).unwrap();
    }
}

fn received(n: &Node, ty: DataType) -> Vec<u64> {
    n.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, _)| *t == ty.as_u32())
        .map(|(_, ts)| *ts)
        .collect()
}

const T0: u64 = 1_767_225_607_000;

/// Batching is off by default: turn it on with the radio budget (each test
/// runs in its own process under nextest).
fn enable() {
    let mut tuning = crate::config::runtime_tuning_config();
    tuning.batch_max_delay_ms = 50;
    crate::config::set_runtime_tuning_config(tuning).unwrap();
}

#[test]
fn data_waits_for_the_delay_then_arrives_in_one_batch() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    for i in 0..4 {
        send(&a, data_ty(), T0 + i * 10, i as f32);
    }
    pump(&a, &b, &mut log);
    assert!(
        log.iter().all(|f| !is_batch(f)),
        "nothing goes out before the delay"
    );
    assert_eq!(a.router.side_batch_pending(a.side), 4);
    assert!(received(&b, data_ty()).is_empty());
    clock.fetch_add(
        u64::from(crate::config::runtime_batch_max_delay_ms()),
        Ordering::Relaxed,
    );
    pump(&a, &b, &mut log);
    let batches: Vec<_> = log.iter().filter(|f| is_batch(f)).collect();
    assert_eq!(batches.len(), 1, "one batch frame");
    assert!(batches[0].len() <= 160);
    assert_eq!(a.router.side_batch_pending(a.side), 0);
    assert_eq!(
        received(&b, data_ty()),
        (0..4).map(|i| T0 + i * 10).collect::<Vec<_>>()
    );
}

#[test]
fn commands_never_wait_behind_a_batch() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    send(&a, data_ty(), T0, 1.0);
    send(&a, data_ty(), T0 + 10, 2.0);
    pump(&a, &b, &mut log);
    assert_eq!(a.router.side_batch_pending(a.side), 2);
    send(&a, command_ty(), T0 + 20, 7.0);
    pump(&a, &b, &mut log);
    // The command arrived at once, alone; the data still waits.
    assert_eq!(received(&b, command_ty()), vec![T0 + 20]);
    assert!(received(&b, data_ty()).is_empty());
    assert_eq!(a.router.side_batch_pending(a.side), 2);
    clock.fetch_add(60, Ordering::Relaxed);
    pump(&a, &b, &mut log);
    assert_eq!(received(&b, data_ty()), vec![T0, T0 + 10]);
}

#[test]
fn full_batches_go_out_at_once_within_the_frame_budget() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    for i in 0..40 {
        send(&a, data_ty(), T0 + i * 10, (i % 7) as f32);
    }
    pump(&a, &b, &mut log);
    let batches: Vec<_> = log.iter().filter(|f| is_batch(f)).collect();
    assert!(batches.len() >= 2, "full batches leave without waiting");
    let cap = crate::config::runtime_batch_max_bytes().min(192);
    assert!(batches.iter().all(|f| f.len() <= cap));
    clock.fetch_add(60, Ordering::Relaxed);
    pump(&a, &b, &mut log);
    assert_eq!(
        received(&b, data_ty()),
        (0..40).map(|i| T0 + i * 10).collect::<Vec<_>>()
    );
}

#[test]
fn reliable_items_in_a_lost_batch_are_retransmitted_acked_and_delivered_once() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    for i in 0..6 {
        send(&a, unordered_ty(), T0 + i * 10, i as f32);
        send(&a, data_ty(), T0 + i * 10 + 5, i as f32);
    }
    // The whole first batch is lost on the wire.
    a.router.process_all_queues().unwrap();
    assert!(
        a.router.side_batch_pending(a.side) >= 2,
        "reliable items joined"
    );
    clock.fetch_add(60, Ordering::Relaxed);
    a.router.process_all_queues().unwrap();
    let lost: Vec<Vec<u8>> = a.out.lock().unwrap().drain(..).collect();
    assert!(lost.iter().any(|f| is_batch(f)));
    for _ in 0..30 {
        clock.fetch_add(100, Ordering::Relaxed);
        pump(&a, &b, &mut log);
    }
    let mut got = received(&b, unordered_ty());
    got.sort_unstable();
    assert_eq!(
        got,
        (0..6).map(|i| T0 + i * 10).collect::<Vec<_>>(),
        "every reliable item exactly once"
    );
    let st = a.router.state.lock();
    assert!(
        st.reliable_tx
            .get(&(a.side, unordered_ty().as_u32()))
            .is_none_or(|s| s.sent.is_empty()),
        "every item acked"
    );
}

#[test]
fn ordered_streams_never_wait() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    send(&a, data_ty(), T0, 1.0);
    for i in 0..4 {
        send(&a, ordered_ty(), T0 + 1 + i, i as f32);
    }
    pump(&a, &b, &mut log);
    assert_eq!(
        received(&b, ordered_ty()),
        (0..4).map(|i| T0 + 1 + i).collect::<Vec<_>>(),
        "ordered frames go out at once, in order"
    );
    assert_eq!(
        a.router.side_batch_pending(a.side),
        1,
        "the data frame waits"
    );
    assert!(received(&b, data_ty()).is_empty());
}

#[test]
fn duplicate_batches_are_suppressed_per_item() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    for i in 0..3 {
        send(&a, data_ty(), T0 + i, i as f32);
    }
    a.router.process_all_queues().unwrap();
    a.router.flush_side_batches();
    let frames: Vec<Vec<u8>> = a.out.lock().unwrap().drain(..).collect();
    let batch = frames.iter().find(|f| is_batch(f)).unwrap().clone();
    for _ in 0..3 {
        b.router.rx_packed_from_side(&batch, b.side).unwrap();
        pump(&a, &b, &mut log);
    }
    assert_eq!(received(&b, data_ty()), vec![T0, T0 + 1, T0 + 2]);
}

#[test]
fn a_refused_batch_stays_pending_until_the_side_takes_it() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let refuse = Arc::new(AtomicBool::new(false));
    let a = node("BR_RA", &clock, 192, refuse.clone());
    let b = node("BR_RB", &clock, 192, Arc::new(AtomicBool::new(false)));
    let mut log = Vec::new();
    for _ in 0..3 {
        a.router.announce_discovery().unwrap();
        b.router.announce_discovery().unwrap();
        pump(&a, &b, &mut log);
        clock.fetch_add(100, Ordering::Relaxed);
        a.router.flush_side_batches();
        pump(&a, &b, &mut log);
    }
    send(&a, data_ty(), T0, 1.0);
    send(&a, data_ty(), T0 + 1, 2.0);
    a.router.process_all_queues().unwrap();
    refuse.store(true, Ordering::Relaxed);
    clock.fetch_add(60, Ordering::Relaxed);
    a.router.process_all_queues().unwrap();
    assert_eq!(a.router.side_batch_pending(a.side), 2, "kept after refusal");
    refuse.store(false, Ordering::Relaxed);
    pump(&a, &b, &mut log);
    assert_eq!(received(&b, data_ty()), vec![T0, T0 + 1]);
}

#[test]
fn a_relay_unpacks_and_batches_again_per_side() {
    enable();
    // A -> R (two sides) -> B; every hop negotiates batching.
    let clock = Arc::new(AtomicU64::new(1_000));
    let a = node("BR_XA", &clock, 192, Arc::new(AtomicBool::new(false)));
    let b = node("BR_XB", &clock, 192, Arc::new(AtomicBool::new(false)));
    let c = clock.clone();
    let relay = Router::new_with_clock(
        RouterConfig::new([]).with_sender("BR_XR"),
        Box::new(move || c.load(Ordering::Relaxed)),
    );
    let to_a: Wire = Arc::new(Mutex::new(VecDeque::new()));
    let to_b: Wire = Arc::new(Mutex::new(VecDeque::new()));
    let (ta, tb) = (to_a.clone(), to_b.clone());
    let mut opts = RouterSideOptions::default().with_point_to_point();
    opts.max_frame_bytes = 192;
    let ra = relay.add_side_packed_with_options(
        "a",
        move |f| {
            ta.lock().unwrap().push_back(f.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    let rb = relay.add_side_packed_with_options(
        "b",
        move |f| {
            tb.lock().unwrap().push_back(f.to_vec());
            Ok(())
        },
        opts,
    );
    let mut b_in = Vec::new();
    let run = |clock_step: u64, b_in: &mut Vec<Vec<u8>>| {
        for _ in 0..32 {
            for f in a.out.lock().unwrap().drain(..).collect::<Vec<_>>() {
                let _ = relay.rx_packed_from_side(&f, ra);
            }
            for f in b.out.lock().unwrap().drain(..).collect::<Vec<_>>() {
                let _ = relay.rx_packed_from_side(&f, rb);
            }
            relay.process_all_queues().unwrap();
            for f in to_a.lock().unwrap().drain(..).collect::<Vec<_>>() {
                let _ = a.router.rx_packed_from_side(&f, a.side);
            }
            for f in to_b.lock().unwrap().drain(..).collect::<Vec<_>>() {
                b_in.push(f.clone());
                let _ = b.router.rx_packed_from_side(&f, b.side);
            }
            a.router.process_all_queues().unwrap();
            b.router.process_all_queues().unwrap();
        }
        clock.fetch_add(clock_step, Ordering::Relaxed);
    };
    for _ in 0..4 {
        a.router.announce_discovery().unwrap();
        b.router.announce_discovery().unwrap();
        relay.announce_discovery().unwrap();
        run(100, &mut b_in);
    }
    b_in.clear();
    for i in 0..5 {
        send(&a, data_ty(), T0 + i * 10, i as f32);
    }
    for _ in 0..4 {
        run(60, &mut b_in);
    }
    assert_eq!(
        received(&b, data_ty()),
        (0..5).map(|i| T0 + i * 10).collect::<Vec<_>>()
    );
    assert!(
        b_in.iter().any(|f| is_batch(f)),
        "the relay batched its egress too"
    );
}

#[test]
fn peers_without_the_capability_get_single_frames() {
    enable();
    // A peer that does not advertise BATCH_DELTA: frames go out alone.
    use crate::discovery;
    let clock = Arc::new(AtomicU64::new(1_000));
    let a = node("BR_NA", &clock, 192, Arc::new(AtomicBool::new(false)));
    let mut caps = RouterSideOptions::default().link_capabilities();
    caps.flags &= !(discovery::LINK_CAPABILITY_BATCH_DELTA
        | discovery::LINK_CAPABILITY_BATCH_LZ
        | discovery::LINK_CAPABILITY_BATCH_ZSTD);
    let ad = discovery::build_discovery_address(
        "BR_OLD",
        1_000,
        &discovery::AddressAdvertisement {
            hostname: "BR_OLD".into(),
            address: crate::packet::sender_address_u32("BR_OLD"),
            requested_address: 0,
            mode: discovery::ADDRESS_MODE_STATIC,
            state: discovery::ADDRESS_STATE_APPROVED,
            birth_ms: 1,
            owner_hash: 7,
            reachable_endpoints: vec![DataEndpoint::named("RADIO")],
            reachable_network_variables: vec![],
            reachable_timesync_sources: vec![],
            link_capabilities: caps,
        },
    )
    .unwrap();
    a.router.rx_from_side(&ad, a.side).unwrap();
    a.router.process_all_queues().unwrap();
    a.out.lock().unwrap().clear();
    for i in 0..3 {
        send(&a, data_ty(), T0 + i, 1.0);
    }
    a.router.process_all_queues().unwrap();
    assert_eq!(a.router.side_batch_pending(a.side), 0);
    let frames: Vec<Vec<u8>> = a.out.lock().unwrap().drain(..).collect();
    assert!(frames.len() >= 3 && frames.iter().all(|f| !is_batch(f)));
}
