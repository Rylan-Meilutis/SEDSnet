//! Router-owned delta batching end to end: two (or three) routers wired
//! side to side, real discovery, a manual clock.
use crate::config::{DataEndpoint, DataType};
use crate::router::{EndpointHandler, Router, RouterConfig, RouterSideId, RouterSideOptions};
use crate::tests::batch_delta::bd_type;
use crate::wire_bundle::batch::is_batch;
use crate::{MessageClass, MessageDataType, MessageElement, ReliableMode, TelemetryError};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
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
/// ABORT-shaped without any scheduling class: unordered reliable, schema
/// priority 0, `Error` class.
fn fault_ty() -> DataType {
    bd_fault("BR_TEST_FAULT", ReliableMode::Unordered)
}
/// An `Error`-class type that is not even reliable.
fn fault_plain_ty() -> DataType {
    bd_fault("BR_TEST_FAULT_PLAIN", ReliableMode::None)
}
fn bd_fault(name: &str, reliable: ReliableMode) -> DataType {
    crate::tests::ensure_common_test_schema();
    DataType::try_named(name).unwrap_or_else(|| {
        crate::config::register_data_type(
            name,
            MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Error),
            &[DataEndpoint::named("RADIO")],
            reliable,
            0,
        )
        .unwrap()
    })
}
/// A small byte type: an addressed frame of it is a "small frozen control"
/// and gets a priority boost that a broadcast frame of it does not.
fn small_ty() -> DataType {
    bd_type(
        "BR_TEST_SMALL",
        MessageElement::Static(4, MessageDataType::UInt8, MessageClass::Data),
        ReliableMode::None,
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

thread_local! {
    /// Nodes built on this thread seal every frame end to end (relays stay
    /// keyless).
    static CRYPTO: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct Node {
    router: Router,
    side: RouterSideId,
    out: Wire,
    seen: Arc<Mutex<Vec<(u32, u64)>>>,
}

/// A router named `name` whose one side writes to `out`. `refuse`: 0 takes
/// every frame, 1 refuses as busy (transient), 2 fails for good.
fn node(name: &str, clock: &Arc<AtomicU64>, max_frame: usize, refuse: Arc<AtomicU8>) -> Node {
    let _ = (data_ty(), ordered_ty(), unordered_ty(), command_ty());
    let _ = (fault_ty(), fault_plain_ty(), small_ty());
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
    let mut cfg = RouterConfig::new(handlers).with_sender(name);
    if CRYPTO.with(|c| c.get()) {
        cfg = cfg
            .with_e2e_encryption(crate::router::RouterE2eEncryptionMode::ForceAll)
            .with_e2e_key_id(crate::tests::e2e_transit_crypto::ORIGIN_KEY);
    }
    let c = clock.clone();
    let router = Router::new_with_clock(cfg, Box::new(move || c.load(Ordering::Relaxed)));
    let out: Wire = Arc::new(Mutex::new(VecDeque::new()));
    let o = out.clone();
    let mut opts = RouterSideOptions::default().with_point_to_point();
    opts.max_frame_bytes = max_frame;
    let side = router.add_side_packed_with_options(
        "link",
        move |frame| {
            match refuse.load(Ordering::Relaxed) {
                1 => return Err(TelemetryError::Io("side tx busy")),
                2 => return Err(TelemetryError::HandlerError("link broken")),
                _ => {}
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
    let a = node("BR_A", clock, max_frame, Arc::new(AtomicU8::new(0)));
    let b = node("BR_B", clock, max_frame, Arc::new(AtomicU8::new(0)));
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
        x if x == command_ty().as_u32()
            || x == fault_ty().as_u32()
            || x == fault_plain_ty().as_u32() =>
        {
            0
        }
        x if x == small_ty().as_u32() => {
            n.router.log_queue_ts(ty, ts, &[v as u8; 4]).unwrap();
            return;
        }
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

/// Batching is off by default: turn it on with the radio budget for this
/// test's thread only (plain `cargo test` runs tests side by side in one
/// process, and the other tests expect frames to leave at once).
fn enable() {
    crate::config::set_test_batch_max_delay_ms(Some(50));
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
fn reliable_types_never_wait() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    send(&a, data_ty(), T0, 1.0);
    for i in 0..3 {
        send(&a, unordered_ty(), T0 + 1 + i, i as f32);
    }
    pump(&a, &b, &mut log);
    let mut got = received(&b, unordered_ty());
    got.sort_unstable();
    assert_eq!(got, vec![T0 + 1, T0 + 2, T0 + 3], "sent at once");
    assert_eq!(
        a.router.side_batch_pending(a.side),
        1,
        "only the data waits"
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
    let refuse = Arc::new(AtomicU8::new(0));
    let a = node("BR_RA", &clock, 192, refuse.clone());
    let b = node("BR_RB", &clock, 192, Arc::new(AtomicU8::new(0)));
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
    refuse.store(1, Ordering::Relaxed);
    clock.fetch_add(60, Ordering::Relaxed);
    a.router.process_all_queues().unwrap();
    assert_eq!(a.router.side_batch_pending(a.side), 2, "kept after refusal");
    refuse.store(0, Ordering::Relaxed);
    pump(&a, &b, &mut log);
    assert_eq!(received(&b, data_ty()), vec![T0, T0 + 1]);
}

/// A -> R (two sides) -> B; every hop negotiates batching.
struct Chain {
    a: Node,
    b: Node,
    relay: Router,
    ra: RouterSideId,
    rb: RouterSideId,
    to_a: Wire,
    to_b: Wire,
    /// Every frame the relay sent B.
    b_in: Vec<Vec<u8>>,
}

impl Chain {
    fn new(clock: &Arc<AtomicU64>) -> Self {
        let a = node("BR_XA", clock, 192, Arc::new(AtomicU8::new(0)));
        let b = node("BR_XB", clock, 192, Arc::new(AtomicU8::new(0)));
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
        let mut chain = Self {
            a,
            b,
            relay,
            ra,
            rb,
            to_a,
            to_b,
            b_in: Vec::new(),
        };
        for _ in 0..4 {
            chain.a.router.announce_discovery().unwrap();
            chain.b.router.announce_discovery().unwrap();
            chain.relay.announce_discovery().unwrap();
            chain.run(clock, 100);
        }
        chain.b_in.clear();
        chain
    }

    /// Move frames until quiet, then advance the clock by `step`.
    fn run(&mut self, clock: &Arc<AtomicU64>, step: u64) {
        for _ in 0..32 {
            for f in self.a.out.lock().unwrap().drain(..).collect::<Vec<_>>() {
                let _ = self.relay.rx_packed_from_side(&f, self.ra);
            }
            for f in self.b.out.lock().unwrap().drain(..).collect::<Vec<_>>() {
                let _ = self.relay.rx_packed_from_side(&f, self.rb);
            }
            self.relay.process_all_queues().unwrap();
            for f in self.to_a.lock().unwrap().drain(..).collect::<Vec<_>>() {
                let _ = self.a.router.rx_packed_from_side(&f, self.a.side);
            }
            for f in self.to_b.lock().unwrap().drain(..).collect::<Vec<_>>() {
                self.b_in.push(f.clone());
                let _ = self.b.router.rx_packed_from_side(&f, self.b.side);
            }
            self.a.router.process_all_queues().unwrap();
            self.b.router.process_all_queues().unwrap();
        }
        clock.fetch_add(step, Ordering::Relaxed);
    }
}

#[test]
fn a_relay_unpacks_and_batches_again_per_side() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut chain = Chain::new(&clock);
    for i in 0..5 {
        send(&chain.a, data_ty(), T0 + i * 10, i as f32);
    }
    for _ in 0..4 {
        chain.run(&clock, 60);
    }
    assert_eq!(
        received(&chain.b, data_ty()),
        (0..5).map(|i| T0 + i * 10).collect::<Vec<_>>()
    );
    assert!(
        chain.b_in.iter().any(|f| is_batch(f)),
        "the relay batched its egress too"
    );
}

/// ABORT-shaped traffic never waits, on the sender or on a relay, though
/// no application called `set_type_scheduling_class` for it.
#[test]
fn fault_types_never_wait_even_without_a_scheduling_class() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    send(&a, data_ty(), T0, 1.0);
    send(&a, fault_ty(), T0 + 1, 1.0);
    send(&a, fault_plain_ty(), T0 + 2, 1.0);
    pump(&a, &b, &mut log);
    assert_eq!(received(&b, fault_ty()), vec![T0 + 1]);
    assert_eq!(received(&b, fault_plain_ty()), vec![T0 + 2]);
    assert_eq!(
        a.router.side_batch_pending(a.side),
        1,
        "only the data waits"
    );

    let mut chain = Chain::new(&clock);
    // The relay holds a data batch for B when the faults pass through it.
    // A batches it first; once A's delay passes the relay holds it.
    send(&chain.a, data_ty(), T0 + 10, 1.0);
    chain.run(&clock, 60);
    chain.run(&clock, 0);
    assert_eq!(chain.relay.side_batch_pending(chain.rb), 1);
    send(&chain.a, fault_ty(), T0 + 11, 1.0);
    send(&chain.a, fault_plain_ty(), T0 + 12, 1.0);
    chain.run(&clock, 0);
    assert_eq!(received(&chain.b, fault_ty()), vec![T0 + 11]);
    assert_eq!(received(&chain.b, fault_plain_ty()), vec![T0 + 12]);
    assert!(
        received(&chain.b, data_ty()).is_empty(),
        "the data still waits"
    );
}

#[test]
fn a_due_batch_leaves_after_the_queued_commands() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    send(&a, data_ty(), T0, 1.0);
    send(&a, data_ty(), T0 + 1, 2.0);
    pump(&a, &b, &mut log);
    assert_eq!(a.router.side_batch_pending(a.side), 2);
    clock.fetch_add(60, Ordering::Relaxed);
    // The batch is due and a command waits in the queue: the command first.
    send(&a, command_ty(), T0 + 2, 7.0);
    a.router.process_all_queues().unwrap();
    let frames: Vec<Vec<u8>> = a.out.lock().unwrap().drain(..).collect();
    assert!(frames.len() >= 2, "{} frames", frames.len());
    assert!(!is_batch(&frames[0]), "the command leaves first");
    assert!(is_batch(frames.last().unwrap()), "then the batch");
}

/// An addressed frame of a small byte type is boosted past the bypass
/// line; broadcast frames of that type wait in the batch. The boosted
/// frame sends the batch first, so the type's frames keep their order.
#[test]
fn a_frame_skipping_the_batch_sends_its_type_first() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    send(&a, small_ty(), T0, 1.0);
    send(&a, small_ty(), T0 + 1, 2.0);
    pump(&a, &b, &mut log);
    assert_eq!(a.router.side_batch_pending(a.side), 2);
    let pkt = crate::packet::Packet::new(
        small_ty(),
        &[DataEndpoint::named("RADIO")],
        "BR_A",
        T0 + 2,
        Arc::<[u8]>::from([3u8; 4]),
    )
    .unwrap();
    let pkt = a
        .router
        .prepare_targeted_packet(pkt, &["BR_B"])
        .unwrap()
        .into_packet();
    a.router.tx_queue(pkt).unwrap();
    pump(&a, &b, &mut log);
    assert_eq!(received(&b, small_ty()), vec![T0, T0 + 1, T0 + 2]);
    assert_eq!(a.router.side_batch_pending(a.side), 0);
}

#[test]
fn a_batch_the_side_fails_for_good_is_dropped_and_counted() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let refuse = Arc::new(AtomicU8::new(0));
    let a = node("BR_FA", &clock, 192, refuse.clone());
    let b = node("BR_FB", &clock, 192, Arc::new(AtomicU8::new(0)));
    let mut log = Vec::new();
    for _ in 0..3 {
        a.router.announce_discovery().unwrap();
        b.router.announce_discovery().unwrap();
        pump(&a, &b, &mut log);
        clock.fetch_add(100, Ordering::Relaxed);
        pump(&a, &b, &mut log);
    }
    send(&a, data_ty(), T0, 1.0);
    send(&a, data_ty(), T0 + 1, 2.0);
    a.router.process_all_queues().unwrap();
    assert_eq!(a.router.side_batch_pending(a.side), 2);
    let failures = a.router.state.lock().total_handler_failures;
    refuse.store(2, Ordering::Relaxed);
    clock.fetch_add(60, Ordering::Relaxed);
    a.router.process_all_queues().unwrap();
    assert_eq!(a.router.side_batch_pending(a.side), 0, "not kept forever");
    assert!(a.router.state.lock().total_handler_failures >= failures + 2);
    // The side works again: new data goes through.
    refuse.store(0, Ordering::Relaxed);
    send(&a, data_ty(), T0 + 2, 3.0);
    a.router.process_all_queues().unwrap();
    clock.fetch_add(60, Ordering::Relaxed);
    pump(&a, &b, &mut log);
    assert_eq!(received(&b, data_ty()), vec![T0 + 2]);
}

/// The node table is not negotiated: a batch using it is undecodable for a
/// peer whose table differs, so the router's batches never use it.
#[test]
fn router_batches_never_use_the_node_table() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    // The table every SEDS build shares (as the compact-bundle tests set
    // it, so tests sharing a process see the same one); never cleared.
    static NODES: [&str; 9] = ["N0", "N7", "N5", "N1", "N4", "N3", "N2", "N8", "N6"];
    crate::wire_bundle::set_node_table(&NODES);
    for i in 0..3 {
        send(&a, data_ty(), T0 + i, i as f32);
    }
    a.router.process_all_queues().unwrap();
    a.router.flush_side_batches();
    let frames: Vec<Vec<u8>> = a.out.lock().unwrap().iter().cloned().collect();
    let batch = frames.iter().find(|f| is_batch(f)).unwrap();
    assert_eq!(
        batch[1] & crate::wire_bundle::batch::BATCH_TABLE,
        0,
        "no node table"
    );
    pump(&a, &b, &mut log);
    assert_eq!(received(&b, data_ty()), vec![T0, T0 + 1, T0 + 2]);
}

#[test]
fn the_next_batch_deadline_tells_a_loop_how_long_it_may_sleep() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, _b) = pair(&clock, 192);
    assert_eq!(a.router.next_batch_deadline_ms(), None);
    send(&a, data_ty(), T0, 1.0);
    a.router.process_all_queues().unwrap();
    assert_eq!(a.router.next_batch_deadline_ms(), Some(50));
    clock.fetch_add(20, Ordering::Relaxed);
    assert_eq!(a.router.next_batch_deadline_ms(), Some(30));
    clock.fetch_add(40, Ordering::Relaxed);
    assert_eq!(a.router.next_batch_deadline_ms(), Some(0));
    a.router.process_all_queues().unwrap();
    assert_eq!(a.router.next_batch_deadline_ms(), None);
}

#[test]
fn removing_a_side_forgets_its_batch() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, _b) = pair(&clock, 192);
    send(&a, data_ty(), T0, 1.0);
    a.router.process_all_queues().unwrap();
    assert_eq!(a.router.side_batch_pending(a.side), 1);
    a.router.remove_side(a.side).unwrap();
    assert!(!a.router.batch_pending.load(Ordering::Relaxed));
    assert_eq!(a.router.next_batch_deadline_ms(), None);
}

#[test]
fn peers_without_the_capability_get_single_frames() {
    enable();
    // A peer that does not advertise BATCH_DELTA: frames go out alone.
    use crate::discovery;
    let clock = Arc::new(AtomicU64::new(1_000));
    let a = node("BR_NA", &clock, 192, Arc::new(AtomicU8::new(0)));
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

/// Peers can change while a batch waits: with no live peer that takes
/// batches at departure, the waiting frames go out one by one.
#[test]
fn a_batch_whose_peers_went_away_leaves_as_single_frames() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, _b) = pair(&clock, 192);
    send(&a, data_ty(), T0, 1.0);
    send(&a, data_ty(), T0 + 1, 2.0);
    a.router.process_all_queues().unwrap();
    assert_eq!(a.router.side_batch_pending(a.side), 2);
    a.out.lock().unwrap().clear();
    // B falls silent for an hour.
    clock.fetch_add(3_600_000, Ordering::Relaxed);
    a.router.flush_side_batches();
    let frames: Vec<Vec<u8>> = a.out.lock().unwrap().drain(..).collect();
    assert_eq!(frames.len(), 2);
    assert!(frames.iter().all(|f| !is_batch(f)));
    assert_eq!(a.router.side_batch_pending(a.side), 0);
}

/// Exemption by type, not only by priority: SEDSnet's control types never
/// wait whatever `batch_bypass_priority` says; an urgent class set later
/// takes effect at once through the per-type cache.
#[test]
fn control_and_urgent_types_are_exempt_by_type() {
    use super::batch_tx::batch_exempt_type;
    let _ = (data_ty(), fault_plain_ty());
    for ty in [
        DataType::ReliableAck,
        DataType::DiscoveryAnnounce,
        DataType::ManagedVariableValue,
        fault_plain_ty(),
        unordered_ty(),
    ] {
        assert!(batch_exempt_type(ty), "{ty:?}");
    }
    let ty = bd_type(
        "BR_TEST_LATER_URGENT",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        ReliableMode::None,
    );
    assert!(!batch_exempt_type(data_ty()));
    assert!(!batch_exempt_type(ty));
    assert!(!batch_exempt_type(ty), "cached answer");
    assert!(crate::set_type_scheduling_class(ty, -1));
    assert!(batch_exempt_type(ty), "urgent now");
    assert!(crate::set_type_scheduling_class(ty, 1));
    assert!(!batch_exempt_type(ty));
}

#[test]
fn the_waiting_type_bits_follow_the_batches() {
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, _b) = pair(&clock, 192);
    assert_eq!(a.router.batch_types.load(Ordering::Relaxed), 0);
    send(&a, data_ty(), T0, 1.0);
    a.router.process_all_queues().unwrap();
    let bit = 1u32 << (data_ty().as_u32() % 32);
    assert_ne!(a.router.batch_types.load(Ordering::Relaxed) & bit, 0);
    a.router.flush_side_batches();
    assert_eq!(a.router.batch_types.load(Ordering::Relaxed), 0);
}

fn plain_type(name: &str, reliable: ReliableMode, priority: u8) -> DataType {
    crate::tests::ensure_common_test_schema();
    DataType::try_named(name).unwrap_or_else(|| {
        crate::config::register_data_type(
            name,
            MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
            &[DataEndpoint::named("RADIO")],
            reliable,
            priority,
        )
        .unwrap()
    })
}

/// Commands never batch by their type, not only by the priority a frame
/// carries against `batch_bypass_priority`: an unreliable type with a
/// command's schema priority (a DAC command, say) is exempt; ordinary data
/// is not, and neither is a type merely named as a command (names never
/// count since 11.1.0).
#[test]
fn command_types_are_exempt_by_type() {
    use super::batch_tx::batch_exempt_type;
    let dac = plain_type("BR_TEST_DAC_SET", ReliableMode::None, 200);
    let named = plain_type("BR_TEST_SET_COMMAND", ReliableMode::None, 10);
    let line = plain_type("BR_TEST_PRIORITY_LINE", ReliableMode::None, 128);
    let below = plain_type("BR_TEST_PRIORITY_BELOW", ReliableMode::None, 127);
    let commanded = plain_type("BR_TEST_COMMANDED", ReliableMode::None, 10);
    for ty in [dac, line] {
        assert!(batch_exempt_type(ty), "{ty:?}");
    }
    for ty in [below, commanded, named, data_ty()] {
        assert!(!batch_exempt_type(ty), "{ty:?}");
    }
}

/// A type with a small fixed id, which the exempt cache keeps (named
/// types get hashed ids above its range).
fn small_id_type(id: u32, name: &str, reliable: ReliableMode, priority: u8) -> DataType {
    crate::tests::ensure_common_test_schema();
    DataType::try_named(name).unwrap_or_else(|| {
        crate::config::register_data_type_id(
            DataType(id),
            name,
            MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
            &[DataEndpoint::named("RADIO")],
            reliable,
            priority,
        )
        .unwrap()
    })
}

/// A cached "not exempt" (as a stale entry would read once the 15-bit
/// generation in the cache wrapped) cannot make a reliable or command type
/// batch: the cached answer is confirmed against the type's schema.
#[test]
fn a_stale_cached_answer_fails_toward_exempt() {
    use super::batch_tx::{batch_exempt_type, cache_not_exempt_for_test};
    let ordered = small_id_type(0x7A31, "BR_TEST_SMALL_ORDERED", ReliableMode::Ordered, 10);
    let unordered = small_id_type(
        0x7A32,
        "BR_TEST_SMALL_UNORDERED",
        ReliableMode::Unordered,
        10,
    );
    let dac = small_id_type(0x7A33, "BR_TEST_SMALL_DAC_SET", ReliableMode::None, 200);
    let data = small_id_type(0x7A34, "BR_TEST_SMALL_DATA", ReliableMode::None, 10);
    for ty in [ordered, unordered, dac] {
        cache_not_exempt_for_test(ty);
        assert!(batch_exempt_type(ty), "{ty:?}");
    }
    cache_not_exempt_for_test(data);
    assert!(!batch_exempt_type(data));
}

/// Batching with every frame sealed end to end, directly and through a
/// keyless relay: everything arrives once, and no seal nonce is used under
/// two associated data.
#[test]
fn crypto_on_batched_data_arrives_directly_and_through_a_relay() {
    let _guard = crate::tests::e2e_transit_crypto::recorder_guard();
    CRYPTO.with(|c| c.set(true));
    enable();
    let clock = Arc::new(AtomicU64::new(1_000));
    let (a, b) = pair(&clock, 192);
    let mut log = Vec::new();
    for i in 0..4 {
        send(&a, data_ty(), T0 + i * 10, i as f32);
        send(&a, ordered_ty(), T0 + i * 10, i as f32);
    }
    for _ in 0..4 {
        clock.fetch_add(60, Ordering::Relaxed);
        a.router.flush_side_batches();
        pump(&a, &b, &mut log);
    }
    let want: Vec<u64> = (0..4).map(|i| T0 + i * 10).collect();
    assert_eq!(received(&b, data_ty()), want);
    assert_eq!(received(&b, ordered_ty()), want);
    assert!(
        !crate::tests::e2e_transit_crypto::seals().is_empty(),
        "nothing was sealed"
    );

    let mut chain = Chain::new(&clock);
    for i in 0..5 {
        send(&chain.a, data_ty(), T0 + i * 10, i as f32);
        send(&chain.a, unordered_ty(), T0 + i * 10, i as f32);
    }
    for _ in 0..4 {
        chain.run(&clock, 60);
    }
    let want: Vec<u64> = (0..5).map(|i| T0 + i * 10).collect();
    assert_eq!(received(&chain.b, data_ty()), want);
    let mut got = received(&chain.b, unordered_ty());
    got.sort_unstable();
    assert_eq!(got, want);
    CRYPTO.with(|c| c.set(false));
    crate::tests::e2e_transit_crypto::assert_no_nonce_reuse("batching");
}
