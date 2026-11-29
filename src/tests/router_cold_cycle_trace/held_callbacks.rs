//! Held endpoint cancellation and commit reservations.

use super::*;

fn held_endpoint_cancellation(replace: bool) {
    let ep = sedsnet::config::register_endpoint("GENERIC_CANCEL_ENDPOINT", false).unwrap();
    let ty = sedsnet::config::register_data_type_with_description(
        "GENERIC_CANCEL_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        16,
    )
    .unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let release_rx = Mutex::new(release_rx);
    let config = RouterConfig::new([super::super::EndpointHandler::new_packet_handler(
        ep,
        move |_| {
            entered_tx.send(()).unwrap();
            release_rx.lock().unwrap().recv().unwrap();
            Ok(())
        },
    )])
    .with_sender("cancel-reader");
    let node = Arc::new(Router::new_with_clock(config, Box::new(|| 99u64)));
    let old_wire: Wire = Arc::default();
    let old = old_wire.clone();
    let side = node.add_side_packed_with_options(
        "old",
        move |bytes| {
            old.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions::default().with_small_packet_transport(192),
    );
    let packet =
        sedsnet::packet::Packet::new(ty, &[ep], "cancel-writer", 99, Arc::<[u8]>::from([1]))
            .unwrap()
            .with_nonce(51);
    let id = packet.packet_id();
    let data = node
        .attach_wire_contract_to_item(
            super::super::RouterItem::Packet(packet),
            &[Router::sender_hash(node.sender().as_ref())],
        )
        .unwrap();
    let wire = match data {
        super::super::RouterItem::Packed(b) => b.to_vec(),
        super::super::RouterItem::Packet(p) => sedsnet::wire_format::pack_packet(&p).to_vec(),
    };
    let worker = node.clone();
    let join = std::thread::spawn(move || worker.rx_packed_from_side(&wire, side));
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let new_wire: Wire = Arc::default();
    let completed = Arc::new(AtomicBool::new(false));
    if replace {
        node.remove_side(side).unwrap();
        let out = new_wire.clone();
        let weak = Arc::downgrade(&node);
        let seen = completed.clone();
        let new_side = node.add_side_packed_with_options(
            "replacement",
            move |bytes| {
                seen.store(
                    weak.upgrade()
                        .unwrap()
                        .state
                        .lock()
                        .reliable_return_routes
                        .get(&id)
                        .is_some_and(|route| route.delivery_completed),
                    Ordering::Relaxed,
                );
                out.lock().unwrap().push(bytes.to_vec());
                Ok(())
            },
            RouterSideOptions::default().with_small_packet_transport(192),
        );
        assert_eq!(new_side, side);
    } else {
        node.set_side_ingress_enabled(side, false).unwrap();
    }
    release_tx.send(()).unwrap();
    let result = join.join().unwrap();
    assert!(result.is_err());
    let receipts = |wire: &Wire| {
        wire.lock()
            .unwrap()
            .iter()
            .filter(|bytes| {
                sedsnet::wire_format::unpack_packet(bytes).is_ok_and(|p| {
                    p.data_type() == DataType::ReliableAck && p.payload() == id.to_le_bytes()
                })
            })
            .count()
    };
    // A deferred stale receipt would be just as wrong as an immediate one.
    node.dispatch_tx_queue_with_timeout(0).unwrap();
    node.process_rx_queue().unwrap();
    node.dispatch_tx_queue_with_timeout(0).unwrap();
    let escaped = receipts(&old_wire) + receipts(&new_wire);
    eprintln!(
        "HELD_ENDPOINT_CANCEL replace={replace} escaped_receipts={escaped} completion_observed={} result={result:?}",
        completed.load(Ordering::Relaxed)
    );
    assert_eq!(
        escaped, 0,
        "cancelled endpoint admission cannot emit a final receipt"
    );
    assert!(!completed.load(Ordering::Relaxed));
    assert!(!node.state.lock().reliable_return_routes.contains_key(&id));
}

#[test]
fn cycle_held_endpoint_remove_readd_cannot_ack_after_cancellation() {
    held_endpoint_cancellation(true)
}

#[test]
fn cycle_held_endpoint_ingress_disable_cannot_ack_after_cancellation() {
    held_endpoint_cancellation(false)
}

#[test]
fn cycle_unreliable_packed_fast_path_never_checks_admission_or_creates_tokens() {
    let ep = sedsnet::config::register_endpoint("GENERIC_UNRELIABLE_ENDPOINT", false).unwrap();
    let ty = sedsnet::config::register_data_type_with_description(
        "GENERIC_UNRELIABLE_VALUE",
        "",
        MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        16,
    )
    .unwrap();
    let received = Arc::new(AtomicU64::new(0));
    let count = received.clone();
    let node = Router::new(
        RouterConfig::new([super::super::EndpointHandler::new_packet_handler(
            ep,
            move |_| {
                count.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
        )])
        .with_sender("fast-reader"),
    );
    let side = node.add_side_packed("input", |_| Ok(()));
    let before = super::super::LOCAL_ADMISSION_CHECKS.with(|v| v.get());
    for i in 0..100 {
        let packet = sedsnet::packet::Packet::new(
            ty,
            &[ep],
            "fast-writer",
            i,
            Arc::<[u8]>::from(vec![i as u8; 1024]),
        )
        .unwrap()
        .with_nonce(i as u16);
        let wire = sedsnet::wire_format::pack_packet(&packet);
        node.rx_packed_from_side(&wire, side).unwrap();
    }
    assert_eq!(received.load(Ordering::Relaxed), 100);
    assert_eq!(
        super::super::LOCAL_ADMISSION_CHECKS.with(|v| v.get()),
        before
    );
    let state = node.state.lock();
    assert_eq!(state.local_admission_sequence, 0);
    assert!(state.reliable_return_routes.is_empty());
}

fn held_commit_transport(outcome: u8) {
    let ep = sedsnet::config::register_endpoint("GENERIC_COMMIT_ENDPOINT", false).unwrap();
    let ty = sedsnet::config::register_data_type_with_description(
        "GENERIC_COMMIT_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        16,
    )
    .unwrap();
    let node = Arc::new(Router::new_with_clock(
        RouterConfig::new([super::super::EndpointHandler::new_packet_handler(
            ep,
            |_| Ok(()),
        )])
        .with_sender("commit-reader"),
        Box::new(|| 99u64),
    ));
    node.enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();
    let parent = node.add_side_packed_with_options(
        "parent",
        |_| Ok(()),
        RouterSideOptions::default().with_small_packet_transport(192),
    );
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let release_rx = Mutex::new(release_rx);
    let child = node.add_side_packed_with_options(
        "child",
        move |bytes| {
            if sedsnet::wire_format::peek_envelope(bytes).is_ok_and(|e| e.ty == ty) {
                entered_tx.send(()).unwrap();
                release_rx.lock().unwrap().recv().unwrap();
                match outcome {
                    1 => return Err(sedsnet::TelemetryError::Io("side tx busy")),
                    2 => panic!("expected transport unwind"),
                    _ => {}
                }
            }
            Ok(())
        },
        RouterSideOptions::default().with_small_packet_transport(192),
    );
    let unrelated = node.add_side_packed("unrelated", |_| Ok(()));
    let ad = sedsnet::discovery::AddressAdvertisement {
        hostname: "commit-child".to_owned(),
        address: 0x777,
        requested_address: 0x777,
        mode: 2,
        state: 1,
        birth_ms: 1,
        owner_hash: 0x777,
        reachable_endpoints: vec![ep],
        reachable_network_variables: vec![ty],
        reachable_timesync_sources: vec![],
        link_capabilities: RouterSideOptions::default()
            .with_small_packet_transport(192)
            .link_capabilities(),
    };
    node.rx_from_side(
        &sedsnet::discovery::build_discovery_address("commit-child", 1, &ad).unwrap(),
        child,
    )
    .unwrap();
    let packet =
        sedsnet::packet::Packet::new(ty, &[ep], "commit-writer", 99, Arc::<[u8]>::from([1]))
            .unwrap()
            .with_nonce(52);
    let id = packet.packet_id();
    let data = node
        .attach_wire_contract_to_item(
            super::super::RouterItem::Packet(packet),
            &[
                Router::sender_hash(node.sender().as_ref()),
                Router::sender_hash("commit-child"),
            ],
        )
        .unwrap();
    let wire = match data {
        super::super::RouterItem::Packed(b) => b.to_vec(),
        super::super::RouterItem::Packet(p) => sedsnet::wire_format::pack_packet(&p).to_vec(),
    };
    let worker = node.clone();
    let join = std::thread::spawn(move || worker.rx_packed_from_side(&wire, parent));
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    {
        let state = node.state.lock();
        let route = state.reliable_return_routes.get(&id).unwrap();
        assert!(route.admission_committing);
        assert_ne!(route.local_admission_token, 0);
    }
    assert!(node.remove_side(parent).is_err());
    assert!(node.set_side_ingress_enabled(parent, false).is_err());
    assert!(node.set_side_egress_enabled(parent, false).is_err());
    node.remove_side(unrelated).unwrap();
    // A different priority200 logical Stop is accepted while the first transport
    // callback is held; the commit lease is not a Router mutex/global RX gate.
    let stop_ep =
        sedsnet::config::register_endpoint("GENERIC_COMMIT_STOP_ENDPOINT", false).unwrap();
    let stop_ty = sedsnet::config::register_data_type_with_description(
        "GENERIC_COMMIT_STOP",
        "",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[stop_ep],
        ReliableMode::Ordered,
        200,
    )
    .unwrap();
    node.enable_network_variable(stop_ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();
    let stops = Arc::new(AtomicU64::new(0));
    let count = stops.clone();
    node.on_network_variable_update(stop_ty, move |_| {
        count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    })
    .unwrap();
    let stop = sedsnet::packet::Packet::new(
        stop_ty,
        &[stop_ep],
        "stop-writer",
        99,
        Arc::<[u8]>::from([1]),
    )
    .unwrap()
    .with_nonce(53);
    node.rx_from_side(&stop, parent).unwrap();
    node.process_rx_queue().unwrap();
    assert_eq!(stops.load(Ordering::Relaxed), 1);
    release_tx.send(()).unwrap();
    let result = join.join();
    if outcome == 2 {
        assert!(result.is_err());
    } else {
        let result = result.unwrap();
        eprintln!("COMMIT_TRANSPORT outcome={outcome} result={result:?}");
    }
    {
        let state = node.state.lock();
        assert!(
            state
                .reliable_return_routes
                .values()
                .all(|route| route.local_admission_token == 0 && !route.admission_committing)
        );
    }
    node.set_side_ingress_enabled(parent, false).unwrap();
    node.set_side_egress_enabled(parent, false).unwrap();
    node.remove_side(parent).unwrap();
}

#[test]
fn cycle_commit_reservation_releases_after_success() {
    held_commit_transport(0)
}

#[test]
fn cycle_commit_reservation_releases_after_transport_refusal() {
    held_commit_transport(1)
}

#[test]
fn cycle_commit_reservation_releases_after_unwind() {
    held_commit_transport(2)
}

#[test]
fn cycle_commit_reservation_releases_after_ack_budget_refusal() {
    let ep = sedsnet::config::register_endpoint("GENERIC_ACK_REFUSAL_ENDPOINT", false).unwrap();
    let ty = sedsnet::config::register_data_type_with_description(
        "GENERIC_ACK_REFUSAL_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        16,
    )
    .unwrap();
    let weak = Arc::new(Mutex::new(None::<std::sync::Weak<Router>>));
    let callback = weak.clone();
    let node = Arc::new(Router::new_with_clock(
        RouterConfig::new([super::super::EndpointHandler::new_packet_handler(
            ep,
            move |_| {
                let node = callback
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .upgrade()
                    .unwrap();
                let mut state = node.state.lock();
                state.memory.max_queue_budget = state.shared_queue_bytes_used();
                Ok(())
            },
        )])
        .with_sender("ack-refusal-reader"),
        Box::new(|| 99u64),
    ));
    *weak.lock().unwrap() = Some(Arc::downgrade(&node));
    let side = node.add_side_packed("parent", |_| Ok(()));
    let packet =
        sedsnet::packet::Packet::new(ty, &[ep], "ack-refusal-writer", 99, Arc::<[u8]>::from([1]))
            .unwrap()
            .with_nonce(54);
    let id = packet.packet_id();
    assert!(node.rx_from_side(&packet, side).is_err());
    {
        let state = node.state.lock();
        let route = state.reliable_return_routes.get(&id).unwrap();
        assert_eq!(route.local_admission_token, 0);
        assert!(!route.admission_committing);
        assert!(!route.delivery_completed);
        assert!(state.transmit_queue.is_empty());
    }
    node.set_side_ingress_enabled(side, false).unwrap();
    node.set_side_egress_enabled(side, false).unwrap();
    node.remove_side(side).unwrap();
}
