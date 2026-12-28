#![cfg(feature = "std")]
use sedsnet::discovery::{DISCOVERY_ROUTE_TTL_MS, TopologyBoardNode, build_discovery_topology};
use sedsnet::router::{Router, RouterConfig};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[test]
fn stream_data_and_response_cross_hub_without_leaf_address_advertisement() {
    run_topology_stream_roundtrip(false);
}
#[test]
fn prepared_stream_data_and_response_cross_hub_without_leaf_address_advertisement() {
    run_topology_stream_roundtrip(true);
}
fn run_topology_stream_roundtrip(prepared: bool) {
    use sedsnet::router::{P2pStreamEventKind, P2pStreamOperation, P2pTarget};
    use std::{collections::VecDeque, sync::Mutex};
    let n0 = Arc::new(Router::new_with_clock(
        RouterConfig::new([]).with_sender("N0"),
        Box::new(|| 0),
    ));
    let n8 = Arc::new(Router::new_with_clock(
        RouterConfig::new([]).with_sender("N8"),
        Box::new(|| 0),
    ));
    let n3 = Arc::new(Router::new_with_clock(
        RouterConfig::new([]).with_sender("N3"),
        Box::new(|| 0),
    ));
    let frames = (0..4)
        .map(|_| Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new())))
        .collect::<Vec<_>>();
    let add = |router: &Router, name, i: usize| {
        let queue = frames[i].clone();
        router.add_side_packed(name, move |bytes| {
            queue.lock().unwrap().push_back(bytes.to_vec());
            Ok(())
        })
    };
    let n0_side = add(&n0, "n8", 0);
    let n8_n0 = add(&n8, "n0", 1);
    let n8_n3 = add(&n8, "n3", 2);
    let n3_side = add(&n3, "n8", 3);
    let node = |sender: &str, connections: Vec<String>| TopologyBoardNode {
        sender_id: sender.into(),
        reachable_endpoints: vec![],
        reachable_timesync_sources: vec![],
        connections,
    };
    for (router, side, sender, boards) in [
        (&n0, n0_side, "N8", vec![node("N8", vec!["N3".into()])]),
        (&n8, n8_n0, "N0", vec![node("N0", vec![])]),
        (&n8, n8_n3, "N3", vec![node("N3", vec![])]),
        (&n3, n3_side, "N8", vec![node("N8", vec!["N0".into()])]),
    ] {
        router
            .rx_from_side(&build_discovery_topology(sender, 0, &boards).unwrap(), side)
            .unwrap();
    }
    let pump = || {
        for _ in 0..100 {
            for r in [&n0, &n8, &n3] {
                r.process_all_queues().unwrap();
            }
            let mut delivered = false;
            for (i, router, side) in [
                (0, &n8, n8_n0),
                (1, &n0, n0_side),
                (2, &n3, n3_side),
                (3, &n8, n8_n3),
            ] {
                for _ in 0..1000 {
                    let frame = frames[i].lock().unwrap().pop_front();
                    let Some(frame) = frame else {
                        break;
                    };
                    router.rx_packed_from_side(&frame, side).unwrap();
                    delivered = true;
                }
            }
            if !delivered {
                return;
            }
        }
        panic!("P2P routing did not quiesce");
    };
    pump();
    assert!(
        !n0.address_book()
            .iter()
            .any(|e| e.hostname.as_ref() == "N3")
    );
    let replies = Arc::new(Mutex::new(Vec::new()));
    let events = replies.clone();
    n0.bind_p2p_stream_port(49152, move |event| {
        events
            .lock()
            .unwrap()
            .push((event.kind, event.payload.to_vec()));
        Ok(())
    })
    .unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let commands = received.clone();
    let weak = Arc::downgrade(&n3);
    n3.bind_p2p_stream_port(4510, move |event| {
        if event.kind == P2pStreamEventKind::Data {
            commands.lock().unwrap().push(event.payload.to_vec());
            weak.upgrade()
                .unwrap()
                .send_p2p_stream(event.stream_id, b"state-response")?;
        }
        Ok(())
    })
    .unwrap();
    let stream = if prepared {
        let mut plan = n0
            .prepare_p2p_stream_open(P2pTarget::Hostname("N3"), 4510, 49152, Some(0))
            .unwrap();
        n0.try_queue_prepared_p2p(&mut plan).unwrap().stream_id
    } else {
        n0.open_p2p_stream_to_hostname("N3", 4510, 49152).unwrap()
    };
    pump();
    assert!(
        replies
            .lock()
            .unwrap()
            .iter()
            .any(|(kind, _)| *kind == P2pStreamEventKind::Connected)
    );
    if prepared {
        let mut plan = n0
            .prepare_p2p_stream_control(stream, P2pStreamOperation::Data(b"ota-chunk"), Some(0))
            .unwrap();
        n0.try_queue_prepared_p2p(&mut plan).unwrap();
    } else {
        n0.send_p2p_stream(stream, b"ota-chunk").unwrap();
    }
    pump();
    assert_eq!(*received.lock().unwrap(), vec![b"ota-chunk".to_vec()]);
    assert!(
        replies.lock().unwrap().iter().any(
            |(kind, payload)| *kind == P2pStreamEventKind::Data && payload == b"state-response"
        )
    );
}

#[test]
fn topology_only_hostname_is_a_valid_stream_target_and_expires() {
    let clock = Arc::new(AtomicU64::new(0));
    let c = clock.clone();
    let router = Router::new_with_clock(
        RouterConfig::new([]).with_sender("N0"),
        Box::new(move || c.load(Ordering::Relaxed)),
    );
    let side = router.add_side_packet("hub", |_| Ok(()));
    let boards = vec![TopologyBoardNode {
        sender_id: "N8".into(),
        reachable_endpoints: vec![],
        reachable_timesync_sources: vec![],
        connections: vec!["N3".into(), "N2".into(), "N6".into()],
    }];
    router
        .rx_from_side(&build_discovery_topology("N8", 0, &boards).unwrap(), side)
        .unwrap();
    router.process_all_queues().unwrap();
    assert!(
        !router
            .address_book()
            .iter()
            .any(|e| e.hostname.as_ref() == "N3"),
        "test requires no link-local N3 address advertisement"
    );
    for hostname in ["N3", "N2", "N6"] {
        let entry = router
            .resolve_hostname(hostname)
            .expect("retained downstream topology must resolve by hostname");
        assert_eq!(entry.hostname.as_ref(), hostname);
        assert_eq!(
            router
                .resolve_address(entry.address)
                .unwrap()
                .hostname
                .as_ref(),
            hostname
        );
        let stream = router
            .open_p2p_stream_to_hostname(hostname, 4510, 49152)
            .expect("topology-only OTA target must allow stream establishment");
        router.close_p2p_stream(stream).unwrap();
    }
    assert!(router.resolve_hostname("UNSEEN").is_none());
    clock.store(DISCOVERY_ROUTE_TTL_MS + 1, Ordering::Relaxed);
    assert!(
        router.resolve_hostname("N3").is_none(),
        "expired topology must not keep a board online"
    );
}
