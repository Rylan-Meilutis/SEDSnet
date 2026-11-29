//! Reliable delivery across the rocket topology and multidrop buses.

use super::*;

#[test]
fn reliable_rocket_topology_exports_missing_boards_and_reaches_actuator() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let gs = Router::new_with_clock(
        RouterConfig::default().with_sender("GS"),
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
        .with_sender("AB"),
        shared_clock(now.clone()),
    );
    let daq = Router::new_with_clock(
        RouterConfig::default().with_sender("DAQ"),
        shared_clock(now.clone()),
    );
    let flight = Router::new_with_clock(
        RouterConfig::default().with_sender("FC"),
        shared_clock(now.clone()),
    );

    let gs_to_gw: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let gw_to_gs: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let gw_to_ab: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let ab_to_gw: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let gw_to_daq: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let daq_to_gw: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let gw_to_fc: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let fc_to_gw: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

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

    let gs_side = gs.add_side_packed_with_options(
        "gw",
        {
            let q = gs_to_gw.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        reliable_side_opts.clone(),
    );
    let gw_gs_side = gw.add_side_packed_with_options(
        "gs",
        {
            let q = gw_to_gs.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        reliable_relay_opts.clone(),
    );
    let gw_ab_side = gw.add_side_packed_with_options(
        "ab",
        {
            let q = gw_to_ab.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        reliable_relay_opts,
    );
    let ab_side = actuator.add_side_packed_with_options(
        "gw",
        {
            let q = ab_to_gw.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        reliable_side_opts,
    );
    let gw_daq_side = gw.add_side_packed_with_options(
        "daq",
        {
            let q = gw_to_daq.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        topo_relay_opts.clone(),
    );
    let daq_side = daq.add_side_packed_with_options(
        "gw",
        {
            let q = daq_to_gw.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        topo_side_opts.clone(),
    );
    let gw_fc_side = gw.add_side_packed_with_options(
        "fc",
        {
            let q = gw_to_fc.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        topo_relay_opts,
    );
    let fc_side = flight.add_side_packed_with_options(
        "gw",
        {
            let q = fc_to_gw.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        topo_side_opts,
    );

    let pump_once = || {
        gs.process_all_queues_with_timeout(0).unwrap();
        gw.process_all_queues_with_timeout(0).unwrap();
        actuator.process_all_queues_with_timeout(0).unwrap();
        daq.process_all_queues_with_timeout(0).unwrap();
        flight.process_all_queues_with_timeout(0).unwrap();

        for frame in drain_queue(&gs_to_gw) {
            gw.rx_packed_from_side(gw_gs_side, &frame).unwrap();
        }
        for frame in drain_queue(&gw_to_gs) {
            gs.rx_packed_queue_from_side(&frame, gs_side).unwrap();
        }
        for frame in drain_queue(&gw_to_ab) {
            actuator.rx_packed_queue_from_side(&frame, ab_side).unwrap();
        }
        for frame in drain_queue(&ab_to_gw) {
            gw.rx_packed_from_side(gw_ab_side, &frame).unwrap();
        }
        for frame in drain_queue(&gw_to_daq) {
            daq.rx_packed_queue_from_side(&frame, daq_side).unwrap();
        }
        for frame in drain_queue(&daq_to_gw) {
            gw.rx_packed_from_side(gw_daq_side, &frame).unwrap();
        }
        for frame in drain_queue(&gw_to_fc) {
            flight.rx_packed_queue_from_side(&frame, fc_side).unwrap();
        }
        for frame in drain_queue(&fc_to_gw) {
            gw.rx_packed_from_side(gw_fc_side, &frame).unwrap();
        }

        gs.process_all_queues_with_timeout(0).unwrap();
        actuator.process_all_queues_with_timeout(0).unwrap();
        daq.process_all_queues_with_timeout(0).unwrap();
        flight.process_all_queues_with_timeout(0).unwrap();

        for frame in drain_queue(&gs_to_gw) {
            gw.rx_packed_from_side(gw_gs_side, &frame).unwrap();
        }
        for frame in drain_queue(&ab_to_gw) {
            gw.rx_packed_from_side(gw_ab_side, &frame).unwrap();
        }
        for frame in drain_queue(&daq_to_gw) {
            gw.rx_packed_from_side(gw_daq_side, &frame).unwrap();
        }
        for frame in drain_queue(&fc_to_gw) {
            gw.rx_packed_from_side(gw_fc_side, &frame).unwrap();
        }
        for frame in drain_queue(&gw_to_gs) {
            gs.rx_packed_queue_from_side(&frame, gs_side).unwrap();
        }
    };

    gs.rx_from_side(
        &build_discovery_announce("AB", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        gs_side,
    )
    .unwrap();
    gs.rx_from_side(&build_discovery_announce("DAQ", 0, &[]).unwrap(), gs_side)
        .unwrap();
    gs.rx_from_side(&build_discovery_announce("FC", 0, &[]).unwrap(), gs_side)
        .unwrap();

    gw.rx_from_side(
        gw_ab_side,
        build_discovery_announce("AB", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
    )
    .unwrap();
    gw.rx_from_side(
        gw_daq_side,
        build_discovery_announce("DAQ", 0, &[]).unwrap(),
    )
    .unwrap();
    gw.rx_from_side(gw_fc_side, build_discovery_announce("FC", 0, &[]).unwrap())
        .unwrap();

    for _ in 0..4 {
        pump_once();
    }

    let gs_topology = gs.export_topology();
    assert!(
        gs_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "DAQ"),
        "DAQ should appear in GS topology export"
    );
    assert!(
        gs_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "FC"),
        "FC should appear in GS topology export"
    );
    assert!(
        gs_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "AB"),
        "AB should appear in GS topology export"
    );

    gs.tx(Packet::from_f32_slice(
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
    let rf_bus = SharedBus::new();

    let actuator_hits: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let actuator_seen = actuator_hits.clone();

    let gs = Router::new_with_clock(
        RouterConfig::default().with_sender("GS"),
        shared_clock(now.clone()),
    );
    let gw = Relay::new(shared_clock(now.clone()));
    let rf = Relay::new(shared_clock(now.clone()));
    gw.set_sender("GB");
    rf.set_sender("RF");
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
        .with_sender("AB"),
        shared_clock(now.clone()),
    );
    let valve = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            |_pkt| Ok(()),
        )])
        .with_sender("VB"),
        shared_clock(now.clone()),
    );
    let daq = Router::new_with_clock(
        RouterConfig::default().with_sender("DAQ"),
        shared_clock(now.clone()),
    );
    let power = Router::new_with_clock(
        RouterConfig::default().with_sender("PB"),
        shared_clock(now.clone()),
    );
    let flight = Router::new_with_clock(
        RouterConfig::default().with_sender("FC"),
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

    let gs_trunk =
        gs.add_side_packed_with_options("trunk", trunk_bus.tx_handler(0), side_opts.clone());
    let gw_trunk =
        gw.add_side_packed_with_options("trunk", trunk_bus.tx_handler(1), relay_side_opts.clone());
    let rf_trunk =
        rf.add_side_packed_with_options("trunk", trunk_bus.tx_handler(2), relay_side_opts.clone());

    let gw_child =
        gw.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(0), relay_side_opts.clone());
    let actuator_side =
        actuator.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(1), side_opts.clone());
    let valve_side =
        valve.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(2), side_opts.clone());
    let daq_side =
        daq.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(3), side_opts.clone());

    let rf_child = rf.add_side_packed_with_options("rf_bus", rf_bus.tx_handler(0), relay_side_opts);
    let power_side =
        power.add_side_packed_with_options("rf_bus", rf_bus.tx_handler(1), side_opts.clone());
    let flight_side =
        flight.add_side_packed_with_options("rf_bus", rf_bus.tx_handler(2), side_opts);

    gs.announce_discovery().unwrap();
    gw.announce_discovery().unwrap();
    rf.announce_discovery().unwrap();
    actuator.announce_discovery().unwrap();
    valve.announce_discovery().unwrap();
    daq.announce_discovery().unwrap();
    power.announce_discovery().unwrap();
    flight.announce_discovery().unwrap();

    for _ in 0..32 {
        gs.process_all_queues_with_timeout(0).unwrap();
        gw.process_all_queues_with_timeout(0).unwrap();
        rf.process_all_queues_with_timeout(0).unwrap();
        actuator.process_all_queues_with_timeout(0).unwrap();
        valve.process_all_queues_with_timeout(0).unwrap();
        daq.process_all_queues_with_timeout(0).unwrap();
        power.process_all_queues_with_timeout(0).unwrap();
        flight.process_all_queues_with_timeout(0).unwrap();

        for (src, frame) in trunk_bus.drain() {
            if src != 0 {
                gs.rx_packed_queue_from_side(&frame, gs_trunk).unwrap();
            }
            if src != 1 {
                gw.rx_packed_from_side(gw_trunk, &frame).unwrap();
            }
            if src != 2 {
                rf.rx_packed_from_side(rf_trunk, &frame).unwrap();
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
                daq.rx_packed_queue_from_side(&frame, daq_side).unwrap();
            }
        }

        for (src, frame) in rf_bus.drain() {
            if src != 0 {
                rf.rx_packed_from_side(rf_child, &frame).unwrap();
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
        gs.poll_discovery().unwrap();
        gw.poll_discovery().unwrap();
        rf.poll_discovery().unwrap();
        actuator.poll_discovery().unwrap();
        valve.poll_discovery().unwrap();
        daq.poll_discovery().unwrap();
        power.poll_discovery().unwrap();
        flight.poll_discovery().unwrap();
    }

    let gs_topology = gs.export_topology();
    assert!(
        gs_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "DAQ"),
        "DAQ should appear in GS topology export"
    );
    assert!(
        gs_topology
            .routers
            .iter()
            .any(|board| board.sender_id == "FC"),
        "FC should appear in GS topology export"
    );

    gs.tx(Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[99.0, 0.0, 0.0],
        &[DataEndpoint::named("RADIO")],
        99,
    )
    .unwrap())
        .unwrap();

    for _ in 0..96 {
        gs.process_all_queues_with_timeout(0).unwrap();
        gw.process_all_queues_with_timeout(0).unwrap();
        rf.process_all_queues_with_timeout(0).unwrap();
        actuator.process_all_queues_with_timeout(0).unwrap();
        valve.process_all_queues_with_timeout(0).unwrap();
        daq.process_all_queues_with_timeout(0).unwrap();
        power.process_all_queues_with_timeout(0).unwrap();
        flight.process_all_queues_with_timeout(0).unwrap();

        for (src, frame) in trunk_bus.drain() {
            if src != 0 {
                gs.rx_packed_queue_from_side(&frame, gs_trunk).unwrap();
            }
            if src != 1 {
                gw.rx_packed_from_side(gw_trunk, &frame).unwrap();
            }
            if src != 2 {
                rf.rx_packed_from_side(rf_trunk, &frame).unwrap();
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
                daq.rx_packed_queue_from_side(&frame, daq_side).unwrap();
            }
        }
        for (src, frame) in rf_bus.drain() {
            if src != 0 {
                rf.rx_packed_from_side(rf_child, &frame).unwrap();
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
        .with_sender("GS"),
        shared_clock(now.clone()),
    );
    let gateway = Relay::new(shared_clock(now.clone()));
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
        .with_sender("AB"),
        shared_clock(now.clone()),
    );
    let valve = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("SD_CARD"),
            |_pkt| Ok(()),
        )])
        .with_sender("VB"),
        shared_clock(now.clone()),
    );
    let daq = Router::new_with_clock(
        RouterConfig::default().with_sender("DAQ"),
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
    let uplink = gateway.add_side_packed_with_options(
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
        gateway.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(0), relay_side_opts);
    let actuator_side =
        actuator.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(1), side_opts.clone());
    let valve_side =
        valve.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(2), side_opts.clone());
    let daq_side = daq.add_side_packed_with_options("gw_bus", gw_bus.tx_handler(3), side_opts);

    gateway
        .rx_from_side(
            gw_child,
            build_discovery_announce("AB", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        )
        .unwrap();
    gateway
        .rx_from_side(
            gw_child,
            build_discovery_announce("VB", 0, &[DataEndpoint::named("SD_CARD")]).unwrap(),
        )
        .unwrap();
    gateway
        .rx_from_side(gw_child, build_discovery_announce("DAQ", 0, &[]).unwrap())
        .unwrap();
    gateway.process_all_queues().unwrap();
    gateway.announce_discovery().unwrap();
    for _ in 0..4 {
        gateway.process_all_queues().unwrap();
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
            .any(|board| board.sender_id == "AB")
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
            .any(|board| board.sender_id == "AB"),
        "source should learn that AB is reachable behind GW before the command is sent"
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
    let mut source_to_gateway_data_frames = 0usize;
    let mut gateway_to_bus_data_frames = 0usize;
    let mut source_to_gateway_seqs = BTreeSet::new();
    for _ in 0..12 {
        source.process_all_queues_with_timeout(0).unwrap();
        gateway.process_all_queues().unwrap();
        actuator.process_all_queues_with_timeout(0).unwrap();
        valve.process_all_queues_with_timeout(0).unwrap();
        daq.process_all_queues_with_timeout(0).unwrap();

        for frame in drain_queue(&src_to_gw) {
            if let Ok(info) = wire_format::peek_frame_info(&frame)
                && info.envelope.ty == DataType::named("GPS_DATA")
                && !info.ack_only()
            {
                source_to_gateway_data_frames += 1;
                if let Some(hdr) = info.reliable {
                    source_to_gateway_seqs.insert(hdr.seq);
                }
            }
            gateway.rx_packed_from_side(uplink, &frame).unwrap();
        }
        for frame in drain_queue(&gw_to_src) {
            source
                .rx_packed_queue_from_side(&frame, source_uplink)
                .unwrap();
        }

        for (src, frame) in gw_bus.drain() {
            let info = wire_format::peek_frame_info(&frame).unwrap();
            if src == 0 && info.envelope.ty == DataType::named("GPS_DATA") && !info.ack_only() {
                gateway_to_bus_data_frames += 1;
            }
            if src != 0 {
                gateway.rx_packed_from_side(gw_child, &frame).unwrap();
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
                daq.rx_packed_queue_from_side(&frame, daq_side).unwrap();
            }
            if drop_for_actuator {
                dropped_actuator_first_delivery = true;
            }
        }

        actuator.process_all_queues_with_timeout(0).unwrap();
        valve.process_all_queues_with_timeout(0).unwrap();
        daq.process_all_queues_with_timeout(0).unwrap();

        for (src, frame) in gw_bus.drain() {
            if src != 0 {
                gateway.rx_packed_from_side(gw_child, &frame).unwrap();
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
                daq.rx_packed_queue_from_side(&frame, daq_side).unwrap();
            }
        }

        gateway.process_all_queues().unwrap();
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
        "shared-bus reliable forwarding should retry until the missed listener receives the frame; src->gw data frames={source_to_gateway_data_frames}, src->gw seqs={source_to_gateway_seqs:?}, gw->bus data frames={gateway_to_bus_data_frames}"
    );
}
