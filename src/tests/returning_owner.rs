use super::*;
use core::sync::atomic::{AtomicU64, Ordering};

/// R2-C (combined round): after an N7 takeover the primary station came
/// back, announced itself and sent its Abort, yet N5 addressed every
/// BOARD_STATE_STATUS (its Abort push and the reply to the station's own
/// readback query) to the N7 alone for 5.4 s. Two GROUND_STATION hosts
/// share N5's one radio side; a host re-heard after its route aged must be an
/// owner of the next frame queued.
fn fixture() -> (
    Router,
    RouterSideId,
    DataType,
    DataEndpoint,
    std::sync::Arc<AtomicU64>,
) {
    crate::tests::ensure_common_test_schema();
    let ep = crate::config::register_endpoint("RETURNING_OWNER_STATION", false).unwrap();
    let ty = crate::config::register_data_type_with_description(
        "RETURNING_OWNER_STATUS",
        "",
        MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::Unordered,
        16,
    )
    .unwrap();
    let clock = std::sync::Arc::new(AtomicU64::new(1_000));
    let now = clock.clone();
    let n5 = Router::new_with_clock(
        RouterConfig::new([]).with_sender("N5"),
        Box::new(move || now.load(Ordering::SeqCst)),
    );
    let radio = n5.add_side_packed("radio", |_| Ok(()));
    (n5, radio, ty, ep, clock)
}
fn announce(n5: &Router, radio: RouterSideId, who: &str, ep: DataEndpoint, at: u64) {
    n5.rx_from_side(
        &crate::discovery::build_discovery_announce(who, at, &[ep]).unwrap(),
        radio,
    )
    .unwrap();
    n5.process_all_queues_with_timeout(0).unwrap();
}
fn queue_status(n5: &Router, ty: DataType, ep: DataEndpoint, at: u64) -> Vec<u64> {
    let packet = Packet::new(ty, &[ep], "N5", at, Arc::<[u8]>::from([1u8])).unwrap();
    let id = packet.packet_id();
    n5.tx_packed_queue(wire_format::pack_packet(&packet))
        .unwrap();
    let _ = n5.process_all_queues_with_timeout(0);
    let st = n5.state.lock();
    st.end_to_end_reliable_tx
        .get(&id)
        .map(|sent| sent.pending_destinations.keys().copied().collect())
        .unwrap_or_default()
}

#[test]
fn a_station_reheard_after_its_route_aged_owns_the_next_frame() {
    let (n5, radio, ty, ep, clock) = fixture();
    let (n0, n7) = (Router::sender_hash("N0"), Router::sender_hash("N7"));
    announce(&n5, radio, "N0", ep, 1_000);
    announce(&n5, radio, "N7", ep, 1_000);
    let both = queue_status(&n5, ty, ep, 1_100);
    assert!(
        both.contains(&n0) && both.contains(&n7),
        "both stations own a status: {both:?}"
    );
    // The primary is cut for 45 s while the N7 keeps announcing.
    for t in (6_000..=46_000).step_by(5_000) {
        clock.store(t, Ordering::SeqCst);
        announce(&n5, radio, "N7", ep, t);
    }
    let n7_only = queue_status(&n5, ty, ep, 46_100);
    assert_eq!(n7_only, vec![n7], "the silent primary's route aged out");
    // The primary returns and announces itself.
    clock.store(47_000, Ordering::SeqCst);
    announce(&n5, radio, "N0", ep, 47_000);
    let back = queue_status(&n5, ty, ep, 47_100);
    assert!(
        back.contains(&n0),
        "the returning primary owns the next status: {back:?}"
    );
}

/// The R2-C mechanism: the N7 (full topology) lists the primary as a board
/// with no endpoints while it is cut; the primary returns with an empty
/// keepalive announce. N5 counted it as described by the N7's topology and
/// never asked for the primary's own, so the primary owned no status until its
/// next full topology (5.4 s). A peer heard again that no topology describes
/// with endpoints is asked for its topology at once (one request per side),
/// and owns the next status once that arrives.
#[test]
fn a_returning_peer_that_no_topology_describes_is_asked_for_its_topology() {
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let (n5, radio, ty, ep, clock) = {
        crate::tests::ensure_common_test_schema();
        let ep = crate::config::register_endpoint("RETURNING_OWNER_STATION", false).unwrap();
        let ty = crate::config::register_data_type_with_description(
            "RETURNING_OWNER_STATUS",
            "",
            MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
            &[ep],
            crate::ReliableMode::Unordered,
            16,
        )
        .unwrap();
        let clock = std::sync::Arc::new(AtomicU64::new(1_000));
        let now = clock.clone();
        let n5 = Router::new_with_clock(
            RouterConfig::new([]).with_sender("N5"),
            Box::new(move || now.load(Ordering::SeqCst)),
        );
        let out = sent.clone();
        let radio = n5.add_side_packed("radio", move |bytes| {
            out.lock().unwrap().push(bytes.to_vec());
            Ok(())
        });
        (n5, radio, ty, ep, clock)
    };
    let (n0, n7) = (Router::sender_hash("N0"), Router::sender_hash("N7"));
    let board =
        |id: &str, eps: &[DataEndpoint], peers: &[&str]| crate::discovery::TopologyBoardNode {
            sender_id: id.to_string(),
            reachable_endpoints: eps.to_vec(),
            reachable_timesync_sources: Vec::new(),
            connections: peers.iter().map(|p| p.to_string()).collect(),
        };
    let topology =
        |n5: &Router, who: &str, at: u64, boards: &[crate::discovery::TopologyBoardNode]| {
            n5.rx_from_side(
                &crate::discovery::build_discovery_topology(who, at, boards).unwrap(),
                radio,
            )
            .unwrap();
            n5.process_all_queues_with_timeout(0).unwrap();
        };
    // Cut: the N7 describes itself and lists the primary with no endpoints.
    clock.store(50_000, Ordering::SeqCst);
    topology(
        &n5,
        "N7",
        50_000,
        &[board("N7", &[ep], &["N0", "N5"]), board("N0", &[], &["N7"])],
    );
    assert_eq!(queue_status(&n5, ty, ep, 50_100), vec![n7]);
    // The primary returns with an empty keepalive announce.
    clock.store(56_000, Ordering::SeqCst);
    n5.rx_from_side(
        &crate::discovery::build_discovery_announce("N0", 56_000, &[]).unwrap(),
        radio,
    )
    .unwrap();
    n5.process_all_queues_with_timeout(0).unwrap();
    sent.lock().unwrap().clear();
    let requested = |sent: &std::sync::Mutex<Vec<Vec<u8>>>| {
        sent.lock().unwrap().iter().any(|b| {
            wire_format::peek_frame_info(b)
                .is_ok_and(|f| f.envelope.ty == DataType::DiscoveryTopologyRequest)
        })
    };
    let mut asked_at = None;
    for t in (56_000..=62_000).step_by(100) {
        clock.store(t, Ordering::SeqCst);
        n5.poll_discovery().unwrap();
        n5.process_all_queues_with_timeout(0).unwrap();
        if requested(&sent) {
            asked_at = Some(t);
            break;
        }
    }
    let asked_at = asked_at.expect("the returning primary is asked for its topology");
    assert!(
        asked_at - 56_000 <= discovery::DISCOVERY_BASELINE_GRACE_MS,
        "asked {} ms after it was heard",
        asked_at - 56_000
    );
    // Its topology arrives: it owns the next status; a frame already queued keeps its owners.
    let earlier = {
        let packet = Packet::new(ty, &[ep], "N5", asked_at, Arc::<[u8]>::from([1u8])).unwrap();
        let id = packet.packet_id();
        n5.tx_packed_queue(wire_format::pack_packet(&packet))
            .unwrap();
        let _ = n5.process_all_queues_with_timeout(0);
        id
    };
    topology(
        &n5,
        "N0",
        asked_at + 50,
        &[board("N0", &[ep], &["N5", "N7"])],
    );
    let next = queue_status(&n5, ty, ep, asked_at + 100);
    assert!(
        next.contains(&n0) && next.contains(&n7),
        "the primary owns the next status: {next:?}"
    );
    let kept: Vec<u64> = n5
        .state
        .lock()
        .end_to_end_reliable_tx
        .get(&earlier)
        .map(|s| s.pending_destinations.keys().copied().collect())
        .unwrap_or_default();
    assert_eq!(kept, vec![n7], "a frame already queued keeps its owners");
}

/// A silent, departed owner still ages out as before.
#[test]
fn a_departed_owner_still_ages_out() {
    let (n5, radio, ty, ep, clock) = fixture();
    let (n0, n7) = (Router::sender_hash("N0"), Router::sender_hash("N7"));
    announce(&n5, radio, "N0", ep, 1_000);
    announce(&n5, radio, "N7", ep, 1_000);
    for t in (6_000..=36_000).step_by(5_000) {
        clock.store(t, Ordering::SeqCst);
        announce(&n5, radio, "N7", ep, t);
        n5.poll_discovery().unwrap();
    }
    let owners = queue_status(&n5, ty, ep, 36_100);
    assert_eq!(owners, vec![n7], "the silent N0 aged out");
    assert!(!owners.contains(&n0));
}

type Sent = std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

fn station_fixture() -> (
    Router,
    RouterSideId,
    DataType,
    DataEndpoint,
    std::sync::Arc<AtomicU64>,
    Sent,
) {
    crate::tests::ensure_common_test_schema();
    let ep = crate::config::register_endpoint("RETURNING_OWNER_STATION", false).unwrap();
    let ty = crate::config::register_data_type_with_description(
        "RETURNING_OWNER_STATUS",
        "",
        MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::Unordered,
        16,
    )
    .unwrap();
    let clock = std::sync::Arc::new(AtomicU64::new(1_000));
    let now = clock.clone();
    let n0 = Router::new_with_clock(
        RouterConfig::new([]).with_sender("N0"),
        Box::new(move || now.load(Ordering::SeqCst)),
    );
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let out = sent.clone();
    let radio = n0.add_side_packed("radio", move |bytes| {
        out.lock().unwrap().push(bytes.to_vec());
        Ok(())
    });
    (n0, radio, ty, ep, clock, sent)
}
fn topology_requests(sent: &std::sync::Mutex<Vec<Vec<u8>>>) -> usize {
    sent.lock()
        .unwrap()
        .iter()
        .filter(|b| {
            wire_format::peek_frame_info(b)
                .is_ok_and(|f| f.envelope.ty == DataType::DiscoveryTopologyRequest)
        })
        .count()
}

/// R3-C: after a 45 s cut (longer than the 30 s route TTL) the station heard
/// N5's data from 350 s but re-learned the AV bay only from N5's next
/// discovery packet (~354.7 s); its topology request was then lost and retried
/// 5 s later, so the operator's ABORT to N1 had no route until 361.5 s and
/// N4's latch push was rejected as unverified. Data from a sender that no
/// fresh announcer or topology describes asks that side for topology within
/// the baseline grace; while it stays undescribed the request repeats every
/// DISCOVERY_TOPOLOGY_RETRY_MS (1 s), not 5 s.
#[test]
fn data_from_an_undescribed_sender_asks_for_topology_and_retries_quickly() {
    let (n0, radio, ty, ep, clock, sent) = station_fixture();
    // N5 was known, then the cut aged it out.
    n0.rx_from_side(
        &crate::discovery::build_discovery_announce("N5", 1_000, &[ep]).unwrap(),
        radio,
    )
    .unwrap();
    n0.process_all_queues_with_timeout(0).unwrap();
    for t in (2_000..=40_000).step_by(1_000) {
        clock.store(t, Ordering::SeqCst);
        n0.poll_discovery().unwrap();
        n0.process_all_queues_with_timeout(0).unwrap();
    }
    sent.lock().unwrap().clear();
    // N5's data is heard again; no discovery packet from it yet.
    let mut asked = Vec::new();
    for t in (40_000..=44_000).step_by(100) {
        clock.store(t, Ordering::SeqCst);
        let data = Packet::new(ty, &[ep], "N5", t, Arc::<[u8]>::from([1u8])).unwrap();
        n0.rx_from_side(&data, radio).unwrap();
        n0.poll_discovery().unwrap();
        n0.process_all_queues_with_timeout(0).unwrap();
        let n = topology_requests(&sent);
        if n > asked.len() {
            asked.push(t);
        }
    }
    assert!(
        !asked.is_empty(),
        "data from the undescribed N5 asks for topology"
    );
    assert!(
        asked[0] - 40_000 <= discovery::DISCOVERY_BASELINE_GRACE_MS + 100,
        "first request {} ms after N5 was heard",
        asked[0] - 40_000
    );
    assert!(
        asked.len() >= 2 && asked[1] - asked[0] <= discovery::DISCOVERY_TOPOLOGY_RETRY_MS + 100,
        "an unanswered request is repeated within 1 s: {asked:?}"
    );
    // Still undescribed: the retry backs off (1, 2, 4, then 5 s), never storms.
    for t in (44_100..=80_000).step_by(100) {
        clock.store(t, Ordering::SeqCst);
        let data = Packet::new(ty, &[ep], "N5", t, Arc::<[u8]>::from([1u8])).unwrap();
        n0.rx_from_side(&data, radio).unwrap();
        n0.poll_discovery().unwrap();
        n0.process_all_queues_with_timeout(0).unwrap();
        let n = topology_requests(&sent);
        if n > asked.len() {
            asked.push(t);
        }
    }
    // A sender that stays undescribed is asked a bounded number of times
    // (backing off 1 s, 2 s), never at the retry floor for the whole outage.
    let gaps: Vec<u64> = asked.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(
        gaps.iter()
            .all(|g| *g + 100 >= discovery::DISCOVERY_TOPOLOGY_RETRY_MS),
        "backs off: {gaps:?}"
    );
    assert!(
        asked.len() <= 4,
        "no storm over 40 s: {} requests at {asked:?}",
        asked.len()
    );
    // N5's topology arrives: no further requests.
    let board = crate::discovery::TopologyBoardNode {
        sender_id: "N5".into(),
        reachable_endpoints: vec![ep],
        reachable_timesync_sources: Vec::new(),
        connections: vec!["N0".into()],
    };
    n0.rx_from_side(
        &crate::discovery::build_discovery_topology("N5", 80_000, &[board]).unwrap(),
        radio,
    )
    .unwrap();
    n0.process_all_queues_with_timeout(0).unwrap();
    sent.lock().unwrap().clear();
    for t in (80_100..=86_000).step_by(100) {
        clock.store(t, Ordering::SeqCst);
        let data = Packet::new(ty, &[ep], "N5", t, Arc::<[u8]>::from([1u8])).unwrap();
        n0.rx_from_side(&data, radio).unwrap();
        n0.poll_discovery().unwrap();
        n0.process_all_queues_with_timeout(0).unwrap();
    }
    assert_eq!(
        topology_requests(&sent),
        0,
        "a described sender asks for nothing"
    );
}

/// Replay of N5's radio receive in R2-C (frames extracted from the radio
/// trace): which owners N5 gives a BOARD_STATE_STATUS around the hand-back.
#[test]
#[ignore]
fn replay_r2c_n5_status_owners() {
    let (Ok(fixture), Ok(schema)) = (std::env::var("R2C_N5_RX"), std::env::var("R2C_N5_SCHEMA"))
    else {
        return;
    };
    crate::config::register_schema_json_file(&schema).unwrap();
    let frames: Vec<(u64, u8, Vec<u8>)> = {
        let text = std::fs::read_to_string(fixture).unwrap();
        let mut out = Vec::new();
        for row in text
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split("},")
        {
            let field = |k: &str| -> String {
                let at = row.find(&format!("\"{k}\":")).unwrap() + k.len() + 3;
                row[at..]
                    .trim_start()
                    .trim_start_matches('"')
                    .split(['"', ',', '}'])
                    .next()
                    .unwrap()
                    .to_string()
            };
            let hex = field("hex");
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            out.push((
                field("t").parse().unwrap(),
                field("kind").parse().unwrap(),
                bytes,
            ));
        }
        out
    };
    let clock = std::sync::Arc::new(AtomicU64::new(frames[0].0));
    let now = clock.clone();
    let n5 = Router::new_with_clock(
        RouterConfig::new([]).with_sender("N5"),
        Box::new(move || now.load(Ordering::SeqCst)),
    );
    let radio = n5.add_side_packed("radio", |_| Ok(()));
    let status = DataType::named("BOARD_STATE_STATUS");
    let n0_ep = DataEndpoint::named("GROUND_STATION");
    let probes = [
        356_000u64, 358_000, 359_300, 359_700, 360_500, 361_500, 362_500, 363_500, 364_100,
        364_300, 365_000,
    ];
    let mut next = 0;
    let names: Vec<(u64, &str)> = ["N0", "N7", "N1", "N4", "N8"]
        .iter()
        .map(|n| (Router::sender_hash(n), *n))
        .collect();
    for (t, kind, bytes) in frames {
        while next < probes.len() && probes[next] <= t {
            clock.store(probes[next], Ordering::SeqCst);
            let packet = Packet::new(
                status,
                &[n0_ep],
                "N5",
                probes[next],
                Arc::<[u8]>::from([0u8; 40]),
            )
            .unwrap();
            let id = packet.packet_id();
            let _ = n5.tx_packed_queue(wire_format::pack_packet(&packet));
            let _ = n5.process_all_queues_with_timeout(0);
            let owners: Vec<&str> = n5
                .state
                .lock()
                .end_to_end_reliable_tx
                .get(&id)
                .map(|s| {
                    s.pending_destinations
                        .keys()
                        .map(|k| names.iter().find(|(h, _)| h == k).map_or("?", |(_, n)| *n))
                        .collect()
                })
                .unwrap_or_default();
            eprintln!("R2C t={} status owners {:?}", probes[next], owners);
            next += 1;
        }
        clock.store(t, Ordering::SeqCst);
        if kind == 5 {
            let _ = n5.rx_packed_from_side(&bytes, radio);
            let _ = n5.process_all_queues_with_timeout(0);
        }
    }
}
