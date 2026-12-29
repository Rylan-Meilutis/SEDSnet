//! Exactly-once delivery of best-effort application frames by origin: every
//! copy (a second path, a relay, a station or N7 re-transmission of the same
//! bytes, a bundle, a side-transport template) is dropped by the receiver's
//! per-source anti-replay window, at high rate and across restarts, sequence
//! wraparound and forgotten sources.

use crate::config::{DataEndpoint, DataType};
use crate::router::{EndpointHandler, Router, RouterConfig, RouterSideOptions};
use crate::{MessageClass, MessageDataType, MessageElement, ReliableMode, packet::Packet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

fn schema() -> (DataType, DataEndpoint) {
    static IDS: OnceLock<(DataType, DataEndpoint)> = OnceLock::new();
    *IDS.get_or_init(|| {
        crate::tests::ensure_common_test_schema();
        let ep = crate::config::register_endpoint("BE_DEDUP_EP", false).unwrap();
        let ty = crate::config::register_data_type_with_description(
            "BE_DEDUP_DATA",
            "best-effort duplicate suppression test stream",
            MessageElement::Static(1, MessageDataType::UInt32, MessageClass::Data),
            &[ep],
            ReliableMode::None,
            50,
        )
        .unwrap();
        (ty, ep)
    })
}

fn side_opts() -> RouterSideOptions {
    RouterSideOptions {
        reliable_enabled: false,
        link_local_enabled: false,
        ..RouterSideOptions::default()
    }
}

type Wire = Arc<Mutex<Vec<Vec<u8>>>>;

fn clocked(cfg: RouterConfig, now: &Arc<AtomicU64>) -> Router {
    let now = now.clone();
    Router::new_with_clock(cfg, Box::new(move || now.load(Ordering::SeqCst)))
}

fn capture(router: &Router, name: &str) -> (usize, Wire) {
    let wire: Wire = Arc::new(Mutex::new(Vec::new()));
    let out = wire.clone();
    let side = router.add_side_packed_with_options(
        name,
        move |bytes: &[u8]| {
            out.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        side_opts(),
    );
    (side, wire)
}

/// A source router named `name`; its frames land in the returned list.
fn source(name: &str, now: &Arc<AtomicU64>) -> (Router, Wire) {
    let router = clocked(RouterConfig::default().with_sender(name), now);
    let (_, wire) = capture(&router, "out");
    (router, wire)
}

struct Sink {
    router: Router,
    sides: [usize; 2],
    hits: Arc<Mutex<Vec<u32>>>,
}

fn new_sink(name: &str, now: &Arc<AtomicU64>) -> Sink {
    let (_, ep) = schema();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen = hits.clone();
    let router = clocked(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, move |pkt| {
            seen.lock()
                .unwrap()
                .push(u32::from_le_bytes(pkt.payload()[..4].try_into().unwrap()));
            Ok(())
        })])
        .with_sender(name),
        now,
    );
    let a = router.add_side_packed_with_options("path_a", |_| Ok(()), side_opts());
    let b = router.add_side_packed_with_options("path_b", |_| Ok(()), side_opts());
    Sink {
        router,
        sides: [a, b],
        hits,
    }
}

impl Sink {
    fn rx(&self, path: usize, frame: &[u8]) {
        self.router
            .rx_packed_from_side(frame, self.sides[path])
            .unwrap();
    }
    fn delivered(&self, value: u32) -> usize {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|v| **v == value)
            .count()
    }
    fn total(&self) -> usize {
        self.hits.lock().unwrap().len()
    }
    fn stats(&self) -> crate::diagnostics::AntiReplayStats {
        self.router.export_runtime_stats().reliable.anti_replay
    }
}

fn origin_of(frame: &[u8]) -> Option<crate::wire_format::ReliableOrigin> {
    crate::wire_format::peek_routing_frame_info(frame)
        .unwrap()
        .origin(frame)
}

/// Log `value` (best-effort) from `router` and return its frame.
fn send(router: &Router, wire: &Wire, value: u32) -> Vec<u8> {
    let (ty, _) = schema();
    router
        .log_ts(ty, u64::from(value) + 10_000, &[value])
        .unwrap();
    wire.lock().unwrap().pop().expect("frame sent")
}

#[test]
fn best_effort_frames_carry_an_origin() {
    let now = Arc::new(AtomicU64::new(1_000));
    let (src, wire) = source("BE_SRC_ORIGIN", &now);
    let a = send(&src, &wire, 1);
    let b = send(&src, &wire, 2);
    let (oa, ob) = (origin_of(&a).unwrap(), origin_of(&b).unwrap());
    assert_eq!(oa.epoch, ob.epoch);
    assert_eq!(ob.seq, oa.seq + 1);
    // Decoded packets keep it.
    let pkt = crate::wire_format::unpack_packet(&a).unwrap();
    assert_eq!(pkt.origin(), Some(oa));
    // Re-packing a decoded packet keeps the frame byte for byte.
    assert_eq!(&*crate::wire_format::pack_packet(&pkt), &a[..]);
    // A packet no router stamped carries the 2-byte unstamped field.
    let (ty, ep) = schema();
    let bare = Packet::new(ty, &[ep], "BE_SRC_ORIGIN", 5, Arc::from(5u32.to_le_bytes())).unwrap();
    let frame = crate::wire_format::pack_packet(&bare);
    assert_eq!(origin_of(&frame), None);
    let mut stamped = bare.clone();
    stamped.set_reliable_origin(Some(oa));
    assert_eq!(
        crate::wire_format::pack_packet(&stamped).len(),
        frame.len() + 2
    );
    assert_eq!(
        crate::wire_format::packet_wire_size(&stamped),
        crate::wire_format::pack_packet(&stamped).len()
    );
}

#[test]
fn two_paths_at_high_rate_deliver_every_frame_exactly_once() {
    let now = Arc::new(AtomicU64::new(1_000));
    let (src, wire) = source("BE_SRC_TWO_PATH", &now);
    let sink = new_sink("BE_SINK_TWO_PATH", &now);
    // 4000 frames (about 40 s at 100 frames/s, far past the 128-entry
    // recent-ID cache). Path B lags path A by up to 300 frames and
    // reorders within bursts of 8.
    const N: u32 = 4_000;
    const LAG: usize = 300;
    let frames: Vec<Vec<u8>> = (1..=N).map(|v| send(&src, &wire, v)).collect();
    let mut b_queue: Vec<&Vec<u8>> = Vec::new();
    for (i, frame) in frames.iter().enumerate() {
        sink.rx(0, frame);
        b_queue.push(frame);
        if i >= LAG && i % 8 == 7 {
            let burst: Vec<_> = b_queue.drain(..8).collect();
            for f in burst.iter().rev() {
                sink.rx(1, f);
            }
        }
        now.fetch_add(10, Ordering::SeqCst);
    }
    for f in b_queue {
        sink.rx(1, f);
    }
    assert_eq!(sink.total(), N as usize);
    assert!((1..=N).all(|v| sink.delivered(v) == 1));
    let stats = sink.stats();
    assert_eq!(stats.duplicates, u64::from(N), "{stats:?}");
    assert_eq!(stats.stale, 0);
    // Path B first, then A: the same.
    let (src, wire) = source("BE_SRC_TWO_PATH_B", &now);
    let sink = new_sink("BE_SINK_TWO_PATH_B", &now);
    for v in 1..=500 {
        let f = send(&src, &wire, v);
        sink.rx(1, &f);
        sink.rx(0, &f);
        sink.rx(1, &f);
    }
    assert_eq!(sink.total(), 500);
}

#[test]
fn a_relay_suppresses_duplicates_before_forwarding() {
    // Source -> two parallel links -> relay -> sink. The relay hears every
    // frame twice and forwards it once; the sink sees no copy at all.
    let now = Arc::new(AtomicU64::new(1_000));
    let (src, wire) = source("BE_SRC_RELAY", &now);
    let relay = clocked(RouterConfig::relay().with_sender("BE_RELAY"), &now);
    let in_a = relay.add_side_packed_with_options("in_a", |_| Ok(()), side_opts());
    let in_b = relay.add_side_packed_with_options("in_b", |_| Ok(()), side_opts());
    let (to_sink, forwarded) = capture(&relay, "to_sink");
    // The sink side announces the stream's endpoint.
    let announce =
        crate::discovery::build_discovery_announce("BE_SINK_RELAY", 0, &[schema().1]).unwrap();
    relay.rx_from_side(&announce, to_sink).unwrap();
    relay.process_all_queues().unwrap();
    forwarded.lock().unwrap().clear();
    let sink = new_sink("BE_SINK_RELAY", &now);
    const N: u32 = 1_000;
    let frames: Vec<Vec<u8>> = (1..=N).map(|v| send(&src, &wire, v)).collect();
    for (i, frame) in frames.iter().enumerate() {
        relay.rx_packed_from_side(frame, in_a).unwrap();
        if i >= 50 {
            relay.rx_packed_from_side(&frames[i - 50], in_b).unwrap();
        }
    }
    for frame in &frames[frames.len() - 50..] {
        relay.rx_packed_from_side(frame, in_b).unwrap();
    }
    relay.process_all_queues().unwrap();
    let out: Vec<Vec<u8>> = forwarded.lock().unwrap().drain(..).collect();
    let data: Vec<&Vec<u8>> = out
        .iter()
        .filter(|f| {
            crate::wire_format::peek_routing_frame_info(f)
                .is_ok_and(|i| i.envelope.ty == schema().0)
        })
        .collect();
    assert_eq!(data.len(), N as usize, "the relay forwarded a copy");
    // Origins forwarded unchanged.
    for (sent, fwd) in frames.iter().zip(&data) {
        assert_eq!(origin_of(sent), origin_of(fwd));
    }
    for f in &data {
        sink.rx(0, f);
    }
    // A late re-transmission of the same bytes (an N7 repeat) reaching
    // the sink directly on another path.
    for f in frames.iter().step_by(7) {
        sink.rx(1, f);
    }
    assert_eq!(sink.total(), N as usize);
    assert!(relay.export_runtime_stats().reliable.anti_replay.duplicates >= u64::from(N));
}

#[test]
fn repeated_copies_of_one_frame_are_dropped_however_late() {
    // A station re-sends the same bytes (for example an urgent command's
    // gap copies and an N7 repeat) while the source keeps streaming.
    let now = Arc::new(AtomicU64::new(1_000));
    let (src, wire) = source("BE_SRC_REPEAT", &now);
    let sink = new_sink("BE_SINK_REPEAT", &now);
    let command = send(&src, &wire, 1);
    sink.rx(0, &command);
    for v in 2..=900 {
        sink.rx(0, &send(&src, &wire, v));
        if v % 30 == 0 {
            sink.rx(1, &command);
        }
        now.fetch_add(5, Ordering::SeqCst);
    }
    assert_eq!(sink.delivered(1), 1);
    assert_eq!(sink.total(), 900);
}

#[test]
fn restarts_new_epoch_and_reused_epoch() {
    let now = Arc::new(AtomicU64::new(1_000));
    let sink = new_sink("BE_SINK_REBOOT", &now);
    let (before, wire) = source("BE_SRC_REBOOT", &now);
    let mut old = Vec::new();
    for v in 1..=200 {
        let f = send(&before, &wire, v);
        sink.rx(0, &f);
        old.push(f);
    }
    drop(before);
    // New boot epoch: delivered at once; old copies are duplicates by the
    // previous epoch's window.
    let (after, wire) = source("BE_SRC_REBOOT", &now);
    let mut run = Vec::new();
    for v in 1_001..=1_100 {
        let f = send(&after, &wire, v);
        sink.rx(0, &f);
        run.push(f);
    }
    for f in old.iter().rev().take(10) {
        sink.rx(1, f);
    }
    assert!((1_001..=1_100).all(|v| sink.delivered(v) == 1));
    assert!((191..=200).all(|v| sink.delivered(v) == 1));
    let epoch = origin_of(&run[0]).unwrap().epoch;
    drop(after);
    // A board without boot entropy restarting with the epoch it had: its
    // new frames reuse sequences 1.. the window holds, but are stamped later
    // than anything accepted, so they are recognised as a restart.
    let (again, wire) = source("BE_SRC_REBOOT", &now);
    let reuse = |f: Vec<u8>| -> Vec<u8> {
        let o = origin_of(&f).unwrap();
        crate::wire_format::with_reliable_origin(
            &f,
            crate::wire_format::ReliableOrigin { epoch, seq: o.seq },
        )
        .unwrap()
        .unwrap()
        .to_vec()
    };
    let first = reuse(send(&again, &wire, 2_001));
    assert_eq!(origin_of(&first).unwrap().seq, 1);
    sink.rx(0, &first);
    for v in 2_002..=2_050 {
        sink.rx(0, &reuse(send(&again, &wire, v)));
    }
    assert!(
        (2_001..=2_050).all(|v| sink.delivered(v) == 1),
        "{:?}",
        sink.stats()
    );
    assert_eq!(sink.stats().epoch_reuses, 1);
    // Late copies of the previous run (sequences now ahead of the window)
    // are recognised by their older stamps as stale, and stale frames are
    // judged by packet ID (a moved window never drops a frame alone): a
    // best-effort copy the ID caches never held is delivered once more,
    // and only once.
    for f in run.iter().skip(60) {
        sink.rx(1, f);
        sink.rx(0, f);
    }
    assert!((1_061..=1_100).all(|v| sink.delivered(v) == 2));
    // Copies of the reused-epoch frames remain duplicates.
    sink.rx(1, &first);
    assert_eq!(sink.delivered(2_001), 1);
}

#[test]
fn wraparound_and_echoes() {
    let now = Arc::new(AtomicU64::new(1_000));
    let (src, wire) = source("BE_SRC_WRAP", &now);
    let sink = new_sink("BE_SINK_WRAP", &now);
    src.debug_set_origin_counter(65_535 - 100);
    let mut frames = Vec::new();
    for v in 1..=300 {
        let f = send(&src, &wire, v);
        sink.rx(0, &f);
        frames.push(f);
    }
    let seqs: Vec<u16> = frames.iter().map(|f| origin_of(f).unwrap().seq).collect();
    assert!(seqs.contains(&65_535) && seqs.contains(&1) && !seqs.contains(&0));
    for f in &frames {
        sink.rx(1, f);
    }
    assert!((1..=300).all(|v| sink.delivered(v) == 1));
    // The source's own frames reflected back to it are echoes.
    let in_side = src.add_side_packed_with_options("loop", |_| Ok(()), side_opts());
    for f in frames.iter().take(20) {
        src.rx_packed_from_side(f, in_side).unwrap();
    }
    src.process_all_queues().unwrap();
    assert_eq!(src.export_runtime_stats().reliable.anti_replay.echoes, 20);
}

#[test]
fn sources_beyond_the_window_table_fall_back_to_packet_ids() {
    let now = Arc::new(AtomicU64::new(1_000));
    let sink = new_sink("BE_SINK_MANY", &now);
    let n = crate::config::RX_REPLAY_PEERS + 2;
    let sources: Vec<(Router, Wire)> = (0..n)
        .map(|i| source(&format!("BE_SRC_MANY_{i}"), &now))
        .collect();
    for round in 0..20u32 {
        for (i, (src, wire)) in sources.iter().enumerate() {
            let v = (i as u32) * 1_000 + round;
            let f = send(src, wire, v);
            sink.rx(0, &f);
            sink.rx(1, &f);
        }
    }
    assert_eq!(sink.total(), n * 20);
    let stats = sink.stats();
    assert_eq!(stats.sources, crate::config::RX_REPLAY_PEERS);
    assert!(stats.deferred > 0);
    // After the idle time a window is handed over.
    now.fetch_add(crate::config::RX_REPLAY_IDLE_MS + 1, Ordering::SeqCst);
    let (src, wire) = &sources[n - 1];
    let f = send(src, wire, 99_999);
    sink.rx(0, &f);
    sink.rx(1, &f);
    assert_eq!(sink.delivered(99_999), 1);
    assert!(sink.stats().forgotten >= 1);
}

#[cfg(feature = "compact-bundle")]
#[test]
fn bundles_carry_origins_as_deltas_and_rebuild_frames_exactly() {
    let now = Arc::new(AtomicU64::new(1_000));
    let (src, wire) = source("BE_SRC_BUNDLE", &now);
    let frames: Vec<Vec<u8>> = (1..=12).map(|v| send(&src, &wire, v)).collect();
    let mut writer = crate::wire_bundle::BundleWriter::new(4096, false);
    for f in &frames {
        assert!(writer.try_push(f).unwrap());
    }
    let bundle = writer.finish().unwrap();
    // Records after the first carry one origin byte, not four.
    let standalone: usize = frames.iter().map(Vec::len).sum();
    assert!(
        bundle.len() + 3 * 11 < standalone,
        "{} vs {standalone}",
        bundle.len()
    );
    let rebuilt = crate::wire_bundle::unpack_bundle_frames(&bundle).unwrap();
    assert_eq!(rebuilt, frames);
    // Bundled copies of frames already delivered are duplicates.
    let sink = new_sink("BE_SINK_BUNDLE", &now);
    for f in &frames {
        sink.rx(0, f);
    }
    for f in &rebuilt {
        sink.rx(1, f);
    }
    assert_eq!(sink.total(), 12);
}
