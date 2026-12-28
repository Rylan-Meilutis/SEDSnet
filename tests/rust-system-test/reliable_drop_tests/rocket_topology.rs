//! Reliable delivery across the rocket topology and multidrop buses.

use super::*;

#[test]
fn reliable_rocket_topology_exports_missing_boards_and_reaches_actuator() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let n0 = Router::new_with_clock(
        RouterConfig::default().with_sender("N0"),
        shared_clock(now.clone()),
    );
    let gw = Relay::new(shared_clock(now.clone()));

    let actuator_hits: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let actuator_seen = actuator_hits.clone();
    let actuator = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            move |pkt| {
                let vals = pkt.data_as_f32()?;
                if let Some(first) = vals.first() {
                    actuator_seen.lock().unwrap().push(*first as u32);
                }
                Ok(())
            },
        )])
        .with_sender("N3"),
        shared_clock(now.clone()),
    );
    let n6 = Router::new_with_clock(
        RouterConfig::default().with_sender("N6"),
        shared_clock(now.clone()),
    );
    let flight = Router::new_with_clock(
        RouterConfig::default().with_sender("N1"),
        shared_clock(now.clone()),
    );

    let n0_to_gw: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let gw_to_n0: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let gw_to_n3: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let n3_to_gw: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let gw_to_n6: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let n6_to_gw: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let gw_to_n1: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let n1_to_gw: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

    let reliable_side_opts = RouterSideOptions {
        reliable_enabled: false,
        link_local_enabled: false,
        ..RouterSideOptions::default()
    };
    let reliable_relay_opts = RelaySideOptions {
        reliable_enabled: false,
        link_local_enabled: false,
        ..RelaySideOptions::default()
    };
    let topo_side_opts = RouterSideOptions {
        reliable_enabled: false,
        link_local_enabled: false,
        ..RouterSideOptions::default()
    };
    let topo_relay_opts = RelaySideOptions {
        reliable_enabled: false,
        link_local_enabled: false,
        ..RelaySideOptions::default()
    };

    let n0_side = n0.add_side_packed_with_options(
        "gw",
        {
            let q = n0_to_gw.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        reliable_side_opts.clone(),
    );
    let gw_n0_side = gw.add_side_packed_with_options(
        "n0",
        {
            let q = gw_to_n0.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        reliable_relay_opts.clone(),
    );
    let gw_n3_side = gw.add_side_packed_with_options(
        "n3",
        {
            let q = gw_to_n3.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        reliable_relay_opts,
    );
    let n3_side = actuator.add_side_packed_with_options(
        "gw",
        {
            let q = n3_to_gw.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        reliable_side_opts,
    );
    let gw_n6_side = gw.add_side_packed_with_options(
        "n6",
        {
            let q = gw_to_n6.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        topo_relay_opts.clone(),
    );
    let n6_side = n6.add_side_packed_with_options(
        "gw",
        {
            let q = n6_to_gw.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        topo_side_opts.clone(),
    );
    let gw_n1_side = gw.add_side_packed_with_options(
        "n1",
        {
            let q = gw_to_n1.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        topo_relay_opts,
    );
    let n1_side = flight.add_side_packed_with_options(
        "gw",
        {
            let q = n1_to_gw.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        topo_side_opts,
    );

    let pump_once = || {
        n0.process_all_queues_with_timeout(0).unwrap();
        gw.process_all_queues_with_timeout(0).unwrap();
        actuator.process_all_queues_with_timeout(0).unwrap();
        n6.process_all_queues_with_timeout(0).unwrap();
        flight.process_all_queues_with_timeout(0).unwrap();

        for frame in drain_queue(&n0_to_gw) {
            gw.rx_packed_from_side(gw_n0_side, &frame).unwrap();
        }
        for frame in drain_queue(&gw_to_n0) {
            n0.rx_packed_queue_from_side(&frame, n0_side).unwrap();
        }
        for frame in drain_queue(&gw_to_n3) {
            actuator.rx_packed_queue_from_side(&frame, n3_side).unwrap();
        }
        for frame in drain_queue(&n3_to_gw) {
            gw.rx_packed_from_side(gw_n3_side, &frame).unwrap();
        }
        for frame in drain_queue(&gw_to_n6) {
            n6.rx_packed_queue_from_side(&frame, n6_side).unwrap();
        }
        for frame in drain_queue(&n6_to_gw) {
            gw.rx_packed_from_side(gw_n6_side, &frame).unwrap();
        }
        for frame in drain_queue(&gw_to_n1) {
            flight.rx_packed_queue_from_side(&frame, n1_side).unwrap();
        }
        for frame in drain_queue(&n1_to_gw) {
            gw.rx_packed_from_side(gw_n1_side, &frame).unwrap();
        }

        n0.process_all_queues_with_timeout(0).unwrap();
        actuator.process_all_queues_with_timeout(0).unwrap();
        n6.process_all_queues_with_timeout(0).unwrap();
        flight.process_all_queues_with_timeout(0).unwrap();

        for frame in drain_queue(&n0_to_gw) {
            gw.rx_packed_from_side(gw_n0_side, &frame).unwrap();
        }
        for frame in drain_queue(&n3_to_gw) {
            gw.rx_packed_from_side(gw_n3_side, &frame).unwrap();
        }
        for frame in drain_queue(&n6_to_gw) {
            gw.rx_packed_from_side(gw_n6_side, &frame).unwrap();
        }
        for frame in drain_queue(&n1_to_gw) {
            gw.rx_packed_from_side(gw_n1_side, &frame).unwrap();
        }
        for frame in drain_queue(&gw_to_n0) {
            n0.rx_packed_queue_from_side(&frame, n0_side).unwrap();
        }
    };

    n0.rx_from_side(
        &build_discovery_announce("N3", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        n0_side,
    )
    .unwrap();
    n0.rx_from_side(&build_discovery_announce("N6", 0, &[]).unwrap(), n0_side)
        .unwrap();
    n0.rx_from_side(&build_discovery_announce("N1", 0, &[]).unwrap(), n0_side)
        .unwrap();

    gw.rx_from_side(
        gw_n3_side,
        build_discovery_announce("N3", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
    )
    .unwrap();
    gw.rx_from_side(gw_n6_side, build_discovery_announce("N6", 0, &[]).unwrap())
        .unwrap();
    gw.rx_from_side(gw_n1_side, build_discovery_announce("N1", 0, &[]).unwrap())
        .unwrap();

    for _ in 0..4 {
        pump_once();
    }

    let n0_topology = n0.export_topology();
    assert!(
        n0_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "N6"),
        "N6 should appear in N0 topology export"
    );
    assert!(
        n0_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "N1"),
        "N1 should appear in N0 topology export"
    );
    assert!(
        n0_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "N3"),
        "N3 should appear in N0 topology export"
    );

    n0.tx(Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[42.0, 1.0, 0.0],
        &[DataEndpoint::named("RADIO")],
        42,
    )
    .unwrap())
        .unwrap();

    for _ in 0..8 {
        pump_once();
        if actuator_hits.lock().unwrap().as_slice() == [42] {
            break;
        }
        now.fetch_add(10, Ordering::SeqCst);
    }

    assert_eq!(actuator_hits.lock().unwrap().as_slice(), &[42]);
}

#[test]
fn reliable_multidrop_rocket_bus_reaches_actuator_and_exports_full_topology() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let trunk_bus = SharedBus::new();
    let gw_bus = SharedBus::new();
    let n5_bus = SharedBus::new();

    let actuator_hits: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let actuator_seen = actuator_hits.clone();

    let n0 = Router::new_with_clock(
        RouterConfig::default().with_sender("N0"),
        shared_clock(now.clone()),
    );
    let gw = Relay::new(shared_clock(now.clone()));
    let n5 = Relay::new(shared_clock(now.clone()));
    gw.set_sender("N8");
    n5.set_sender("N5");
    let actuator = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            move |pkt| {
                let vals = pkt.data_as_f32()?;
                if let Some(first) = vals.first() {
                    actuator_seen.lock().unwrap().push(*first as u32);
                }
                Ok(())
            },
        )])
        .with_sender("N3"),
        shared_clock(now.clone()),
    );
    let valve = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            |_pkt| Ok(()),
        )])
        .with_sender("N2"),
        shared_clock(now.clone()),
    );
    let n6 = Router::new_with_clock(
        RouterConfig::default().with_sender("N6"),
        shared_clock(now.clone()),
    );
    let power = Router::new_with_clock(
        RouterConfig::default().with_sender("N4"),
        shared_clock(now.clone()),
    );
    let flight = Router::new_with_clock(
        RouterConfig::default().with_sender("N1"),
        shared_clock(now.clone()),
    );

    let side_opts = RouterSideOptions {
        reliable_enabled: true,
        link_local_enabled: false,
        ..RouterSideOptions::default()
    };
    let relay_side_opts = RelaySideOptions {
        reliable_enabled: true,
        link_local_enabled: false,
        ..RelaySideOptions::default()
    };

    let n0_trunk =
        n0.add_side_packed_with_options("trunk", trunk_bus.tx_handler(0), side_opts.clone());
    let gw_trunk =
        gw.add_side_packed_with_options("trunk", trunk_bus.tx_handler(1), relay_side_opts.clone());
    let n5_trunk =
        n5.add_side_packed_with_options("trunk", trunk_bus.tx_handler(2), relay_side_opts.clone());

    let gw_child =
        gw.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(0), relay_side_opts.clone());
    let actuator_side =
        actuator.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(1), side_opts.clone());
    let valve_side =
        valve.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(2), side_opts.clone());
    let n6_side =
        n6.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(3), side_opts.clone());

    let n5_child = n5.add_side_packed_with_options("n5_bus", n5_bus.tx_handler(0), relay_side_opts);
    let power_side =
        power.add_side_packed_with_options("n5_bus", n5_bus.tx_handler(1), side_opts.clone());
    let flight_side =
        flight.add_side_packed_with_options("n5_bus", n5_bus.tx_handler(2), side_opts);

    n0.announce_discovery().unwrap();
    gw.announce_discovery().unwrap();
    n5.announce_discovery().unwrap();
    actuator.announce_discovery().unwrap();
    valve.announce_discovery().unwrap();
    n6.announce_discovery().unwrap();
    power.announce_discovery().unwrap();
    flight.announce_discovery().unwrap();

    for _ in 0..32 {
        n0.process_all_queues_with_timeout(0).unwrap();
        gw.process_all_queues_with_timeout(0).unwrap();
        n5.process_all_queues_with_timeout(0).unwrap();
        actuator.process_all_queues_with_timeout(0).unwrap();
        valve.process_all_queues_with_timeout(0).unwrap();
        n6.process_all_queues_with_timeout(0).unwrap();
        power.process_all_queues_with_timeout(0).unwrap();
        flight.process_all_queues_with_timeout(0).unwrap();

        for (src, frame) in trunk_bus.drain() {
            if src != 0 {
                n0.rx_packed_queue_from_side(&frame, n0_trunk).unwrap();
            }
            if src != 1 {
                gw.rx_packed_from_side(gw_trunk, &frame).unwrap();
            }
            if src != 2 {
                n5.rx_packed_from_side(n5_trunk, &frame).unwrap();
            }
        }

        for (src, frame) in gw_bus.drain() {
            if src != 0 {
                gw.rx_packed_from_side(gw_child, &frame).unwrap();
            }
            if src != 1 {
                actuator
                    .rx_packed_queue_from_side(&frame, actuator_side)
                    .unwrap();
            }
            if src != 2 {
                valve.rx_packed_queue_from_side(&frame, valve_side).unwrap();
            }
            if src != 3 {
                n6.rx_packed_queue_from_side(&frame, n6_side).unwrap();
            }
        }

        for (src, frame) in n5_bus.drain() {
            if src != 0 {
                n5.rx_packed_from_side(n5_child, &frame).unwrap();
            }
            if src != 1 {
                power.rx_packed_queue_from_side(&frame, power_side).unwrap();
            }
            if src != 2 {
                flight
                    .rx_packed_queue_from_side(&frame, flight_side)
                    .unwrap();
            }
        }

        now.fetch_add(25, Ordering::SeqCst);
        n0.poll_discovery().unwrap();
        gw.poll_discovery().unwrap();
        n5.poll_discovery().unwrap();
        actuator.poll_discovery().unwrap();
        valve.poll_discovery().unwrap();
        n6.poll_discovery().unwrap();
        power.poll_discovery().unwrap();
        flight.poll_discovery().unwrap();
    }

    let n0_topology = n0.export_topology();
    assert!(
        n0_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "N6"),
        "N6 should appear in N0 topology export"
    );
    assert!(
        n0_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "N1"),
        "N1 should appear in N0 topology export"
    );

    n0.tx(Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[99.0, 0.0, 0.0],
        &[DataEndpoint::named("RADIO")],
        99,
    )
    .unwrap())
        .unwrap();

    for _ in 0..96 {
        n0.process_all_queues_with_timeout(0).unwrap();
        gw.process_all_queues_with_timeout(0).unwrap();
        n5.process_all_queues_with_timeout(0).unwrap();
        actuator.process_all_queues_with_timeout(0).unwrap();
        valve.process_all_queues_with_timeout(0).unwrap();
        n6.process_all_queues_with_timeout(0).unwrap();
        power.process_all_queues_with_timeout(0).unwrap();
        flight.process_all_queues_with_timeout(0).unwrap();

        for (src, frame) in trunk_bus.drain() {
            if src != 0 {
                n0.rx_packed_queue_from_side(&frame, n0_trunk).unwrap();
            }
            if src != 1 {
                gw.rx_packed_from_side(gw_trunk, &frame).unwrap();
            }
            if src != 2 {
                n5.rx_packed_from_side(n5_trunk, &frame).unwrap();
            }
        }
        for (src, frame) in gw_bus.drain() {
            if src != 0 {
                gw.rx_packed_from_side(gw_child, &frame).unwrap();
            }
            if src != 1 {
                actuator
                    .rx_packed_queue_from_side(&frame, actuator_side)
                    .unwrap();
            }
            if src != 2 {
                valve.rx_packed_queue_from_side(&frame, valve_side).unwrap();
            }
            if src != 3 {
                n6.rx_packed_queue_from_side(&frame, n6_side).unwrap();
            }
        }
        for (src, frame) in n5_bus.drain() {
            if src != 0 {
                n5.rx_packed_from_side(n5_child, &frame).unwrap();
            }
            if src != 1 {
                power.rx_packed_queue_from_side(&frame, power_side).unwrap();
            }
            if src != 2 {
                flight
                    .rx_packed_queue_from_side(&frame, flight_side)
                    .unwrap();
            }
        }

        if actuator_hits.lock().unwrap().as_slice() == [99] {
            break;
        }

        now.fetch_add(RELIABLE_RETRANSMIT_MS / 2, Ordering::SeqCst);
    }

    assert_eq!(actuator_hits.lock().unwrap().as_slice(), &[99]);
}

#[test]
fn reliable_multidrop_bus_retries_until_missed_listener_receives_frame() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let gw_bus = SharedBus::new();
    let src_to_gw: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let gw_to_src: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

    let actuator_hits: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let actuator_seen = actuator_hits.clone();

    let source = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("GROUND_STATION"),
            |_pkt| Ok(()),
        )])
        .with_sender("N0"),
        shared_clock(now.clone()),
    );
    let hub = Relay::new(shared_clock(now.clone()));
    let actuator = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            move |pkt| {
                let vals = pkt.data_as_f32()?;
                if let Some(first) = vals.first() {
                    actuator_seen.lock().unwrap().push(*first as u32);
                }
                Ok(())
            },
        )])
        .with_sender("N3"),
        shared_clock(now.clone()),
    );
    let valve = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            |_pkt| Ok(()),
        )])
        .with_sender("N2"),
        shared_clock(now.clone()),
    );
    let n6 = Router::new_with_clock(
        RouterConfig::default().with_sender("N6"),
        shared_clock(now.clone()),
    );

    let relay_side_opts = RelaySideOptions {
        reliable_enabled: true,
        link_local_enabled: false,
        ..RelaySideOptions::default()
    };
    let side_opts = RouterSideOptions {
        reliable_enabled: true,
        link_local_enabled: false,
        ..RouterSideOptions::default()
    };

    let source_uplink = source.add_side_packed_with_options(
        "gw",
        {
            let q = src_to_gw.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            max_frame_bytes: 96,
            ..RouterSideOptions::default().with_ipv6_like_compact_header_target()
        },
    );
    let uplink = hub.add_side_packed_with_options(
        "uplink",
        {
            let q = gw_to_src.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        RelaySideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            max_frame_bytes: 96,
            ..RelaySideOptions::default().with_ipv6_like_compact_header_target()
        },
    );
    let gw_child =
        hub.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(0), relay_side_opts);
    let actuator_side =
        actuator.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(1), side_opts.clone());
    let valve_side =
        valve.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(2), side_opts.clone());
    let n6_side = n6.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(3), side_opts);

    hub.rx_from_side(
        gw_child,
        build_discovery_announce("N3", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
    )
    .unwrap();
    hub.rx_from_side(
        gw_child,
        build_discovery_announce("N2", 0, &[DataEndpoint::named("SD_CARD")]).unwrap(),
    )
    .unwrap();
    hub.rx_from_side(gw_child, build_discovery_announce("N6", 0, &[]).unwrap())
        .unwrap();
    hub.process_all_queues().unwrap();
    hub.announce_discovery().unwrap();
    for _ in 0..4 {
        hub.process_all_queues().unwrap();
        for frame in drain_queue(&gw_to_src) {
            source
                .rx_packed_queue_from_side(&frame, source_uplink)
                .unwrap();
        }
        source.process_all_queues_with_timeout(0).unwrap();
        if source
            .export_topology()
            .routers
            .iter()
            .any(|board| board.sender_id == "N3")
        {
            break;
        }
        now.fetch_add(25, Ordering::SeqCst);
    }
    assert!(
        source
            .export_topology()
            .routers
            .iter()
            .any(|board| board.sender_id == "N3"),
        "source should learn that N3 is reachable behind GW before the command is sent"
    );

    source
        .tx(Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[7.0, 0.0, 0.0],
            &[
                DataEndpoint::named("GROUND_STATION"),
                DataEndpoint::named("RADIO"),
            ],
            7,
        )
        .unwrap())
        .unwrap();

    let mut dropped_actuator_first_delivery = false;
    let mut source_to_hub_data_frames = 0usize;
    let mut hub_to_bus_data_frames = 0usize;
    let mut source_to_hub_seqs = BTreeSet::new();
    for _ in 0..12 {
        source.process_all_queues_with_timeout(0).unwrap();
        hub.process_all_queues().unwrap();
        actuator.process_all_queues_with_timeout(0).unwrap();
        valve.process_all_queues_with_timeout(0).unwrap();
        n6.process_all_queues_with_timeout(0).unwrap();

        for frame in drain_queue(&src_to_gw) {
            if let Ok(info) = wire_format::peek_frame_info(&frame)
                && info.envelope.ty == DataType::named("GPS_DATA")
                && !info.ack_only()
            {
                source_to_hub_data_frames += 1;
                if let Some(hdr) = info.reliable {
                    source_to_hub_seqs.insert(hdr.seq);
                }
            }
            hub.rx_packed_from_side(uplink, &frame).unwrap();
        }
        for frame in drain_queue(&gw_to_src) {
            source
                .rx_packed_queue_from_side(&frame, source_uplink)
                .unwrap();
        }

        for (src, frame) in gw_bus.drain() {
            let info = wire_format::peek_frame_info(&frame).unwrap();
            if src == 0 && info.envelope.ty == DataType::named("GPS_DATA") && !info.ack_only() {
                hub_to_bus_data_frames += 1;
            }
            if src != 0 {
                hub.rx_packed_from_side(gw_child, &frame).unwrap();
            }

            let drop_for_actuator = src == 0
                && info.envelope.ty == DataType::named("GPS_DATA")
                && !info.ack_only()
                && !dropped_actuator_first_delivery;

            if src != 1 && !drop_for_actuator {
                actuator
                    .rx_packed_queue_from_side(&frame, actuator_side)
                    .unwrap();
            }
            if src != 2 {
                valve.rx_packed_queue_from_side(&frame, valve_side).unwrap();
            }
            if src != 3 {
                n6.rx_packed_queue_from_side(&frame, n6_side).unwrap();
            }
            if drop_for_actuator {
                dropped_actuator_first_delivery = true;
            }
        }

        actuator.process_all_queues_with_timeout(0).unwrap();
        valve.process_all_queues_with_timeout(0).unwrap();
        n6.process_all_queues_with_timeout(0).unwrap();

        for (src, frame) in gw_bus.drain() {
            if src != 0 {
                hub.rx_packed_from_side(gw_child, &frame).unwrap();
            }
            if src != 1 {
                actuator
                    .rx_packed_queue_from_side(&frame, actuator_side)
                    .unwrap();
            }
            if src != 2 {
                valve.rx_packed_queue_from_side(&frame, valve_side).unwrap();
            }
            if src != 3 {
                n6.rx_packed_queue_from_side(&frame, n6_side).unwrap();
            }
        }

        hub.process_all_queues().unwrap();
        source.process_all_queues_with_timeout(0).unwrap();

        for frame in drain_queue(&gw_to_src) {
            source
                .rx_packed_queue_from_side(&frame, source_uplink)
                .unwrap();
        }
        source.process_all_queues_with_timeout(0).unwrap();

        if actuator_hits.lock().unwrap().as_slice() == [7] {
            break;
        }

        now.fetch_add(RELIABLE_RETRANSMIT_MS, Ordering::SeqCst);
    }

    assert!(
        dropped_actuator_first_delivery,
        "test never dropped the first actuator-bound frame"
    );
    assert_eq!(
        actuator_hits.lock().unwrap().as_slice(),
        &[7],
        "shared-bus reliable forwarding should retry until the missed listener receives the frame; src->gw data frames={source_to_hub_data_frames}, src->gw seqs={source_to_hub_seqs:?}, gw->bus data frames={hub_to_bus_data_frames}"
    );
}
