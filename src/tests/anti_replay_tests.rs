//! Duplicate suppression by origin (anti-replay windows), end to end through
//! two routers: copies, a source restart, sequence wraparound and frames
//! below the window floor.

use crate::config::{DataEndpoint, DataType};
use crate::router::{EndpointHandler, Router, RouterConfig, RouterSideOptions};
use crate::{MessageClass, MessageDataType, MessageElement, ReliableMode, packet::Packet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

const WINDOW: usize = crate::config::RX_REPLAY_WINDOW;

fn schema() -> (DataType, DataEndpoint) {
    static IDS: OnceLock<(DataType, DataEndpoint)> = OnceLock::new();
    *IDS.get_or_init(|| {
        crate::tests::ensure_common_test_schema();
        let ep = crate::config::register_endpoint("ANTI_REPLAY_EP", false).unwrap();
        let ty = crate::config::register_data_type_with_description(
            "ANTI_REPLAY_DATA",
            "anti-replay test stream",
            MessageElement::Static(1, MessageDataType::UInt32, MessageClass::Data),
            &[ep],
            ReliableMode::Unordered,
            50,
        )
        .unwrap();
        (ty, ep)
    })
}

fn side_opts() -> RouterSideOptions {
    // No hop sequencing: every copy reaches the receiver's duplicate check.
    RouterSideOptions {
        reliable_enabled: false,
        link_local_enabled: false,
        ..RouterSideOptions::default()
    }
}

/// A router named `name` whose frames land in the returned list.
fn source(name: &str, now: Arc<AtomicU64>) -> (Router, Arc<Mutex<Vec<Vec<u8>>>>) {
    let wire = Arc::new(Mutex::new(Vec::new()));
    let router = Router::new_with_clock(
        RouterConfig::default().with_sender(name),
        Box::new(move || now.load(Ordering::SeqCst)),
    );
    let out = wire.clone();
    router.add_side_packed_with_options(
        "out",
        move |bytes: &[u8]| {
            out.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        side_opts(),
    );
    (router, wire)
}

struct Sink {
    router: Router,
    side: usize,
    hits: Arc<Mutex<Vec<u32>>>,
    /// Frames the sink sent back toward the source.
    out: Arc<Mutex<Vec<Vec<u8>>>>,
}

fn sink(now: Arc<AtomicU64>) -> Sink {
    let (_, ep) = schema();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen = hits.clone();
    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, move |pkt| {
            let value = u32::from_le_bytes(pkt.payload()[..4].try_into().unwrap());
            seen.lock().unwrap().push(value);
            Ok(())
        })])
        .with_sender("AR_SINK"),
        Box::new(move || now.load(Ordering::SeqCst)),
    );
    let out = Arc::new(Mutex::new(Vec::new()));
    let sent = out.clone();
    let side = router.add_side_packed_with_options(
        "in",
        move |bytes: &[u8]| {
            sent.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        side_opts(),
    );
    Sink {
        router,
        side,
        hits,
        out,
    }
}

impl Sink {
    fn rx(&self, frame: &[u8]) {
        self.router.rx_packed_from_side(frame, self.side).unwrap();
    }
    fn delivered(&self, value: u32) -> usize {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|v| **v == value)
            .count()
    }
    fn stats(&self) -> crate::diagnostics::AntiReplayStats {
        self.router.export_runtime_stats().reliable.anti_replay
    }
}

fn origin_of(frame: &[u8]) -> crate::wire_format::ReliableOrigin {
    crate::wire_format::peek_routing_frame_info(frame)
        .unwrap()
        .origin(frame)
        .expect("reliable application frames carry an origin")
}

/// Send `value` from `router` and return its frame.
fn send(router: &Router, wire: &Mutex<Vec<Vec<u8>>>, name: &str, value: u32) -> Vec<u8> {
    let (ty, ep) = schema();
    let pkt = Packet::new(
        ty,
        &[ep],
        name,
        u64::from(value),
        Arc::from(value.to_le_bytes()),
    )
    .unwrap();
    router.tx(pkt).unwrap();
    wire.lock().unwrap().pop().expect("frame sent")
}

#[test]
fn every_copy_of_a_frame_is_delivered_once_however_late() {
    let now = Arc::new(AtomicU64::new(1_000));
    let (src, wire) = source("AR_SRC_COPIES", now.clone());
    let sink = sink(now.clone());
    let first = send(&src, &wire, "AR_SRC_COPIES", 1);
    let origin = origin_of(&first);
    assert_ne!(origin.epoch, 0);
    sink.rx(&first);
    sink.rx(&first);
    // Far more later frames than the old 32-entry recently-seen window and
    // the 128-entry recent-ID cache, then late copies of the first.
    let mut frames = vec![first.clone()];
    for value in 2..=(WINDOW as u32 - 64) {
        let frame = send(&src, &wire, "AR_SRC_COPIES", value);
        sink.rx(&frame);
        frames.push(frame);
        now.fetch_add(10, Ordering::SeqCst);
    }
    sink.rx(&first);
    sink.rx(&frames[200]);
    assert_eq!(sink.delivered(1), 1);
    assert_eq!(sink.delivered(201), 1);
    // (An immediate re-copy of one of a type's last few frames is caught by
    // the per-type exact cache before the window, and not counted here.)
    let stats = sink.stats();
    assert_eq!(stats.sources, 1);
    assert!(stats.duplicates >= 2, "{stats:?}");
    assert_eq!(stats.stale, 0);
    // Reordered copies inside the window: all already delivered.
    for frame in frames.iter().rev().take(100) {
        sink.rx(frame);
    }
    assert!(sink.hits.lock().unwrap().len() == WINDOW - 64);
}

#[test]
fn frames_below_the_window_are_judged_by_packet_id() {
    let now = Arc::new(AtomicU64::new(1_000));
    let (src, wire) = source("AR_SRC_FLOOR", now.clone());
    let sink = sink(now);
    // A frame the sink never received, then a full window of later ones.
    let missed = send(&src, &wire, "AR_SRC_FLOOR", 1);
    for value in 2..=(WINDOW as u32 + 64) {
        sink.rx(&send(&src, &wire, "AR_SRC_FLOOR", value));
    }
    // Arriving after the window passed it: stale, so judged by packet ID
    // (a window any injected frame can move never drops a frame alone).
    // Never seen, so delivered once; its copy is a duplicate.
    sink.rx(&missed);
    assert_eq!(sink.delivered(1), 1);
    assert_eq!(sink.stats().stale, 1);
    sink.out.lock().unwrap().clear();
    sink.rx(&missed);
    assert_eq!(sink.delivered(1), 1);
    assert_eq!(sink.stats().stale, 2);
    // The copy is not forwarded anywhere (at most receipted).
    let ty = crate::wire_format::peek_routing_frame_info(&missed)
        .unwrap()
        .envelope
        .ty;
    assert!(
        !sink
            .out
            .lock()
            .unwrap()
            .iter()
            .any(|f| crate::wire_format::peek_routing_frame_info(f)
                .is_ok_and(|i| i.envelope.ty == ty)),
        "a stale copy was forwarded"
    );
}

#[test]
fn a_restarted_source_is_delivered_and_its_old_copies_are_not() {
    let now = Arc::new(AtomicU64::new(1_000));
    let sink = sink(now.clone());
    let (before, wire) = source("AR_SRC_REBOOT", now.clone());
    let mut old = Vec::new();
    for value in 1..=300 {
        let frame = send(&before, &wire, "AR_SRC_REBOOT", value);
        sink.rx(&frame);
        old.push(frame);
    }
    drop(before);
    // Restart: same name, a new boot epoch, sequences from 1 again. Values
    // differ so deliveries can be told apart.
    let (after, wire) = source("AR_SRC_REBOOT", now);
    let first = send(&after, &wire, "AR_SRC_REBOOT", 1_001);
    let old_origin = origin_of(&old[0]);
    let new_origin = origin_of(&first);
    assert_eq!((old_origin.seq, new_origin.seq), (1, 1));
    assert_ne!(old_origin.epoch, new_origin.epoch);
    sink.rx(&first);
    for value in 1_002..=1_050 {
        sink.rx(&send(&after, &wire, "AR_SRC_REBOOT", value));
    }
    assert!((1_001..=1_050).all(|v| sink.delivered(v) == 1));
    // Late copies from before the restart: duplicates by the previous
    // epoch's window, not a new boot.
    for frame in old.iter().rev().take(20) {
        sink.rx(frame);
    }
    assert!((281..=300).all(|v| sink.delivered(v) == 1));
    let stats = sink.stats();
    assert_eq!((stats.restarts, stats.duplicates, stats.stale), (1, 20, 0));
    // The new boot keeps flowing.
    sink.rx(&send(&after, &wire, "AR_SRC_REBOOT", 2_000));
    assert_eq!(sink.delivered(2_000), 1);
}

#[test]
fn origin_sequence_wraps_without_loss_or_duplicates() {
    let now = Arc::new(AtomicU64::new(1_000));
    let (src, wire) = source("AR_SRC_WRAP", now.clone());
    let sink = sink(now);
    // Start just before the 16-bit sequence wraps (65535 -> 1).
    src.debug_set_origin_counter(65_535 - 40);
    let mut frames = Vec::new();
    for value in 1..=100u32 {
        let frame = send(&src, &wire, "AR_SRC_WRAP", value);
        sink.rx(&frame);
        frames.push(frame);
    }
    let seqs: Vec<u16> = frames.iter().map(|f| origin_of(f).seq).collect();
    assert!(seqs.contains(&65_535) && seqs.contains(&1) && !seqs.contains(&0));
    for frame in &frames {
        sink.rx(frame);
    }
    assert!((1..=100).all(|v| sink.delivered(v) == 1));
    assert!(sink.stats().duplicates >= 96);
    assert_eq!(sink.stats().stale, 0);
}

#[test]
fn a_frame_whose_handling_failed_is_accepted_again() {
    let now = Arc::new(AtomicU64::new(1_000));
    let (src, wire) = source("AR_SRC_RETRY", now.clone());
    let (_, ep) = schema();
    let attempts = Arc::new(AtomicUsize::new(0));
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (seen, failing) = (attempts.clone(), fail.clone());
    let router = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            if failing.load(Ordering::SeqCst) {
                Err(crate::TelemetryError::HandlerError("not now"))
            } else {
                Ok(())
            }
        })])
        .with_sender("AR_SINK_RETRY"),
        Box::new(move || now.load(Ordering::SeqCst)),
    );
    let side = router.add_side_packed_with_options("in", |_| Ok(()), side_opts());
    let frame = send(&src, &wire, "AR_SRC_RETRY", 7);
    let _ = router.rx_packed_from_side(&frame, side);
    let failed = attempts.load(Ordering::SeqCst);
    assert!(failed >= 1);
    // The re-send is not a duplicate: it is handled again, once.
    fail.store(false, Ordering::SeqCst);
    let _ = router.rx_packed_from_side(&frame, side);
    assert_eq!(attempts.load(Ordering::SeqCst), failed + 1);
    let _ = router.rx_packed_from_side(&frame, side);
    assert_eq!(attempts.load(Ordering::SeqCst), failed + 1);
}
