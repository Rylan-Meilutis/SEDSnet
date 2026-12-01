//! Earliest-expected-delivery path scheduling among redundant discovered
//! paths: bandwidth/latency-aware splitting, urgent duplication, ordered
//! stickiness, liveness failover and the link-estimate diagnostics.
use super::*;
use crate::MessageElement;
use crate::router::RouterSideId;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

type Capture = Arc<Mutex<Vec<(usize, DataType, u64)>>>;

struct Fixture {
    router: Router,
    now: Arc<AtomicU64>,
    sides: Vec<RouterSideId>,
    capture: Capture,
    busy: Arc<Vec<AtomicBool>>,
    ty: DataType,
    ep: DataEndpoint,
    peer_ty: DataType,
    peer_ep: DataEndpoint,
    seq: u64,
}

fn register(
    tag: &str,
    mode: crate::ReliableMode,
    bytes: usize,
) -> (DataType, DataEndpoint, DataType, DataEndpoint) {
    crate::tests::ensure_common_test_schema();
    let ep = crate::config::register_endpoint(&format!("MPS_EP_{tag}"), false).unwrap();
    let ty = crate::config::register_data_type_with_description(
        &format!("MPS_TY_{tag}"),
        "multipath scheduling test stream",
        MessageElement::Static(
            bytes,
            crate::MessageDataType::UInt8,
            crate::MessageClass::Data,
        ),
        &[ep],
        mode,
        100,
    )
    .unwrap();
    let peer_ep = crate::config::register_endpoint(&format!("MPS_PEER_EP_{tag}"), false).unwrap();
    let peer_ty = crate::config::register_data_type_with_description(
        &format!("MPS_PEER_TY_{tag}"),
        "multipath scheduling peer chatter",
        MessageElement::Static(8, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[peer_ep],
        crate::ReliableMode::None,
        100,
    )
    .unwrap();
    (ty, ep, peer_ty, peer_ep)
}

impl Fixture {
    /// One router whose `links` sides all reach the peer board `PEER` that
    /// owns the test endpoint. `links`: (rate bytes/s, one-way latency us).
    fn new(tag: &str, mode: crate::ReliableMode, bytes: usize, links: &[(u64, u32)]) -> Self {
        let (ty, ep, peer_ty, peer_ep) = register(tag, mode, bytes);
        let now = Arc::new(AtomicU64::new(10_000));
        let clock = now.clone();
        let router = Router::new_with_clock(
            RouterConfig::new([EndpointHandler::new_packet_handler(peer_ep, |_| Ok(()))])
                .with_sender("MPS_LOCAL"),
            Box::new(move || clock.load(Ordering::SeqCst)),
        );
        let capture: Capture = Arc::default();
        let busy = Arc::new(
            links
                .iter()
                .map(|_| AtomicBool::new(false))
                .collect::<Vec<_>>(),
        );
        let mut sides = Vec::new();
        for (index, (rate, latency)) in links.iter().enumerate() {
            let sink = capture.clone();
            let refuse = busy.clone();
            let side = router.add_side_packed(format!("PATH{index}"), move |frame| {
                if let Ok(info) = crate::wire_format::peek_frame_info(frame)
                    && !crate::discovery::is_discovery_type(info.envelope.ty)
                {
                    if refuse[index].load(Ordering::SeqCst) {
                        return Err(TelemetryError::Io("side tx busy"));
                    }
                    let pkt = crate::wire_format::unpack_packet(frame)?;
                    let seq = pkt
                        .payload()
                        .get(..8)
                        .map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
                    sink.lock().unwrap().push((index, pkt.data_type(), seq));
                }
                Ok(())
            });
            router
                .set_side_link_estimate(side, *rate, *latency)
                .unwrap();
            sides.push(side);
        }
        let fixture = Self {
            router,
            now,
            sides,
            capture,
            busy,
            ty,
            ep,
            peer_ty,
            peer_ep,
            seq: 0,
        };
        fixture.announce();
        fixture
    }

    fn announce(&self) {
        for &side in &self.sides {
            self.router
                .rx_from_side(
                    &crate::discovery::build_discovery_announce("MPS_PEER", 1, &[self.ep]).unwrap(),
                    side,
                )
                .unwrap();
        }
        self.router.process_all_queues_with_timeout(0).unwrap();
        self.capture.lock().unwrap().clear();
    }

    fn advance(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    fn send(&mut self, ty: DataType, bytes: usize) {
        self.seq += 1;
        let mut payload = vec![0u8; bytes];
        payload[..8].copy_from_slice(&self.seq.to_le_bytes());
        let pkt = Packet::new(
            ty,
            &[self.ep],
            "MPS_LOCAL",
            self.now.load(Ordering::SeqCst),
            Arc::<[u8]>::from(payload),
        )
        .unwrap();
        self.router.tx(pkt).unwrap();
    }

    /// A frame from the peer on `path` (liveness evidence for that link).
    fn peer_frame(&self, path: usize) {
        let pkt = Packet::new(
            self.peer_ty,
            &[self.peer_ep],
            "MPS_PEER",
            self.now.load(Ordering::SeqCst),
            Arc::<[u8]>::from(vec![0u8; 8]),
        )
        .unwrap();
        let _ = self
            .router
            .rx_packed_from_side(&crate::wire_format::pack_packet(&pkt), self.sides[path]);
        let _ = self.router.process_all_queues_with_timeout(0);
    }

    fn paths(&self) -> Vec<(usize, u64)> {
        self.capture
            .lock()
            .unwrap()
            .iter()
            .filter(|row| row.1 == self.ty)
            .map(|row| (row.0, row.2))
            .collect()
    }

    fn side_stats(&self, path: usize) -> crate::diagnostics::AdaptiveLinkStats {
        self.router
            .export_runtime_stats()
            .sides
            .into_iter()
            .find(|side| side.side_id == self.sides[path])
            .unwrap()
            .adaptive
    }
}

/// The umbilical: low latency, modest rate. The radio: high latency, more rate.
const UMBILICAL: (u64, u32) = (11_520, 2_000);
const RADIO: (u64, u32) = (25_000, 75_000);

#[test]
fn four_frame_burst_spills_only_the_frame_that_arrives_as_soon_over_the_slow_path() {
    let mut f = Fixture::new(
        "BURST4",
        crate::ReliableMode::None,
        240,
        &[UMBILICAL, RADIO],
    );
    for _ in 0..4 {
        f.send(f.ty, 240);
    }
    // ~250-byte frames: over the umbilical they land at about 24, 46, 68 and
    // 90 ms; over the radio the first would land at about 85 ms. Only the
    // fourth goes to the radio, so the first three are not held behind it.
    assert_eq!(f.paths(), [(0, 1), (0, 2), (0, 3), (1, 4)]);
}

#[test]
fn light_traffic_stays_on_the_low_latency_path() {
    let mut f = Fixture::new("LIGHT", crate::ReliableMode::None, 40, &[RADIO, UMBILICAL]);
    for _ in 0..20 {
        f.send(f.ty, 40);
        f.advance(50);
    }
    assert!(
        f.paths().iter().all(|(path, _)| *path == 1),
        "{:?}",
        f.paths()
    );
}

#[test]
fn sustained_load_uses_both_paths_in_proportion_to_expected_delivery() {
    let mut f = Fixture::new("SPLIT", crate::ReliableMode::None, 240, &[UMBILICAL, RADIO]);
    // 250-byte frames every 10 ms (25 kB/s): more than either path alone.
    for _ in 0..200 {
        f.send(f.ty, 240);
        f.advance(10);
    }
    let paths = f.paths();
    let radio = paths.iter().filter(|(path, _)| *path == 1).count();
    let umbilical = paths.len() - radio;
    assert_eq!(paths.len(), 200);
    // Capacity is 11.5k + 25k: the radio carries roughly two thirds, and
    // neither path's modelled backlog runs away.
    assert!(radio > umbilical && umbilical > 40, "{umbilical} {radio}");
    assert!(f.side_stats(0).backlog_us < 200_000);
    assert!(f.side_stats(1).backlog_us < 200_000);
}

#[test]
fn urgent_frames_go_on_every_live_path_fastest_first() {
    let mut f = Fixture::new("URGENT", crate::ReliableMode::None, 16, &[RADIO, UMBILICAL]);
    assert!(crate::message_meta::set_type_scheduling_class(f.ty, -1));
    f.send(f.ty, 16);
    assert!(crate::message_meta::set_type_scheduling_class(f.ty, 1));
    assert_eq!(f.paths(), [(1, 1), (0, 1)]);
}

#[test]
fn a_quiet_link_gets_backup_copies_then_only_probes_then_recovers() {
    let mut f = Fixture::new(
        "FAILOVER",
        crate::ReliableMode::None,
        40,
        &[UMBILICAL, RADIO],
    );
    // The peer talks on both links every 20 ms.
    for _ in 0..50 {
        f.peer_frame(0);
        f.peer_frame(1);
        f.advance(20);
    }
    f.send(f.ty, 40);
    assert_eq!(f.paths(), [(0, 1)]);
    assert_eq!(f.side_stats(0).health, "healthy");
    // The umbilical goes quiet; the radio keeps talking.
    for _ in 0..20 {
        f.peer_frame(1);
        f.advance(20);
    }
    assert_eq!(f.side_stats(0).health, "suspect");
    f.capture.lock().unwrap().clear();
    f.send(f.ty, 40);
    assert_eq!(
        f.paths(),
        [(0, 2), (1, 2)],
        "suspect: kept, plus a backup copy"
    );
    for _ in 0..100 {
        f.peer_frame(1);
        f.advance(20);
    }
    assert_eq!(f.side_stats(0).health, "down");
    f.capture.lock().unwrap().clear();
    f.send(f.ty, 40); // probe copy due
    f.send(f.ty, 40);
    assert_eq!(
        f.paths(),
        [(1, 3), (0, 3), (1, 4)],
        "down: radio, one probe copy"
    );
    // The umbilical is heard again: a short hold with backup copies, then
    // traffic returns to it alone.
    f.peer_frame(0);
    assert_eq!(f.side_stats(0).health, "suspect");
    for _ in 0..30 {
        f.peer_frame(0);
        f.peer_frame(1);
        f.advance(20);
    }
    assert_eq!(f.side_stats(0).health, "healthy");
    f.capture.lock().unwrap().clear();
    f.send(f.ty, 40);
    assert_eq!(f.paths(), [(0, 5)]);
}

#[test]
fn failover_mode_skips_a_down_side_before_its_lease_expires() {
    let mut f = Fixture::new(
        "FAILMODE",
        crate::ReliableMode::None,
        40,
        &[UMBILICAL, RADIO],
    );
    f.router
        .set_source_route_mode(None, crate::RouteSelectionMode::Failover)
        .unwrap();
    f.router.set_route_priority(None, f.sides[0], 0).unwrap();
    f.router.set_route_priority(None, f.sides[1], 1).unwrap();
    for _ in 0..50 {
        f.peer_frame(0);
        f.peer_frame(1);
        f.advance(20);
    }
    f.send(f.ty, 40);
    for _ in 0..120 {
        f.peer_frame(1);
        f.advance(20);
    }
    f.send(f.ty, 40);
    assert_eq!(f.paths(), [(0, 1), (1, 2)]);
}

#[test]
fn ordered_streams_keep_one_path_while_frames_are_in_flight() {
    let f = Fixture::new(
        "ORDERED",
        crate::ReliableMode::Ordered,
        240,
        &[UMBILICAL, RADIO],
    );
    let frame = |ty: DataType| {
        let payload: Vec<u8> = (0..240u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let pkt = Packet::new(ty, &[f.ep], "MPS_LOCAL", 1, Arc::<[u8]>::from(payload)).unwrap();
        let packed = crate::wire_format::pack_packet(&pkt);
        assert!((240..=290).contains(&packed.len()), "{}", packed.len());
        RouterItem::Packed(crate::shared_bytes::convert(packed))
    };
    let ordered_frame = frame(f.ty);
    let hint = FrameHint::of(&ordered_frame, f.ty);
    let pick = |f: &Fixture| {
        let mut st = f.router.state.lock();
        let picked = f.router.apply_route_selection_locked(
            &mut st,
            None,
            f.sides.clone(),
            RouteSelectionOrigin::Discovered(hint),
        );
        // The frame is handed over: the chosen side's backlog grows.
        let now = f.now.load(Ordering::SeqCst);
        Router::record_side_tx_sample_locked(&mut st, picked[0], 250, now, now);
        picked
    };
    // Unordered frames of this size would spill the fourth to the radio
    // (see the burst test); an Ordered type keeps its path while its frames
    // are in flight, because the receiver orders per link.
    for _ in 0..6 {
        assert_eq!(pick(&f), [f.sides[0]]);
    }
    // The same frames unordered: the fourth spills to the radio.
    let (plain_ty, ..) = register("ORDERED_PLAIN", crate::ReliableMode::None, 240);
    let plain_frame = frame(plain_ty);
    let unordered = FrameHint::of(&plain_frame, plain_ty);
    {
        let mut st = f.router.state.lock();
        let picked = f.router.apply_route_selection_locked(
            &mut st,
            None,
            f.sides.clone(),
            RouteSelectionOrigin::Discovered(unordered),
        );
        assert_eq!(picked, [f.sides[1]]);
    }
    // Once the umbilical has drained, the stream may move; it stays where
    // expected delivery is best.
    f.advance(1_000);
    assert_eq!(pick(&f), [f.sides[0]]);
}

#[test]
fn refusals_clock_the_drain_rate_of_an_undeclared_link() {
    // Path 0 is undeclared; path 1 declares 100 kB/s.
    let mut f = Fixture::new(
        "REFUSE",
        crate::ReliableMode::None,
        240,
        &[(0, 1_000), (100_000, 1_000)],
    );
    // Both drivers take 2 frames per 100 ms (~5 kB/s) and refuse the rest.
    for _ in 0..40 {
        for i in 0..6 {
            f.busy[0].store(i >= 2, Ordering::SeqCst);
            f.busy[1].store(i >= 2, Ordering::SeqCst);
            f.send(f.ty, 240);
        }
        f.advance(100);
    }
    let learned = f.side_stats(0);
    assert_eq!(learned.capacity_source, 2, "{learned:?}");
    assert!(
        (2_000..20_000).contains(&learned.estimated_capacity_bps),
        "drained ~5 kB/s: {learned:?}"
    );
    // A refusal window can only under-read the drain rate: a declared rate
    // stays.
    let declared = f.side_stats(1);
    assert_eq!(declared.estimated_capacity_bps, 100_000, "{declared:?}");
}

#[test]
fn link_estimates_are_declared_and_reported() {
    let f = Fixture::new(
        "DECLARE",
        crate::ReliableMode::None,
        40,
        &[UMBILICAL, RADIO],
    );
    let radio = f.side_stats(1);
    assert_eq!(radio.estimated_capacity_bps, 25_000);
    assert_eq!(radio.latency_us, 75_000);
    assert_eq!(radio.capacity_source, 3);
    assert_eq!(radio.health, "healthy");
    assert_eq!(
        f.router.set_side_link_estimate(99, 1, 1),
        Err(TelemetryError::BadArg)
    );
    assert!(f.router.export_destination_paths().is_empty());
}
