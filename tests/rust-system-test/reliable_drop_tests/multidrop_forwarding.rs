//! Shared-side forwarding, mixed hop modes, delayed and reflected frames.

use super::*;

#[test]
fn reliable_multidrop_forwarding_disables_hop_reliable_on_shared_side() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let gw_bus = SharedBus::new();
    let src_to_gw: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let gw_to_src: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

    let actuator_hits: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let actuator_seen = actuator_hits.clone();

    let source = Router::new_with_clock(
        RouterConfig::default().with_sender("GS"),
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
        side_opts.clone(),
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
        relay_side_opts.clone(),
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
    for _ in 0..6 {
        gateway.process_all_queues().unwrap();
        gateway.announce_discovery().unwrap();
        gateway.process_all_queues().unwrap();
        for frame in drain_queue(&gw_to_src) {
            source
                .rx_packed_queue_from_side(&frame, source_uplink)
                .unwrap();
        }
        source.process_all_queues_with_timeout(0).unwrap();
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
            &[11.0, 0.0, 0.0],
            &[DataEndpoint::named("RADIO")],
            11,
        )
        .unwrap())
        .unwrap();

    let mut saw_reliable_source_frame = false;
    let mut saw_shared_side_data_frame = false;
    let mut shared_side_frame_flags = None;
    let mut saw_shared_side_control_frame = false;
    for _ in 0..24 {
        source.process_all_queues_with_timeout(0).unwrap();
        gateway.process_all_queues().unwrap();
        actuator.process_all_queues_with_timeout(0).unwrap();
        valve.process_all_queues_with_timeout(0).unwrap();
        daq.process_all_queues_with_timeout(0).unwrap();

        for frame in drain_queue(&src_to_gw) {
            let info = wire_format::peek_frame_info(&frame).unwrap();
            if info.envelope.ty == DataType::named("GPS_DATA") && !info.ack_only() {
                saw_reliable_source_frame = info.reliable.is_some();
            }
            gateway.rx_packed_from_side(uplink, &frame).unwrap();
        }

        for (src, frame) in gw_bus.drain() {
            let info = wire_format::peek_frame_info(&frame).unwrap();
            if src == 0
                && matches!(
                    info.envelope.ty,
                    DataType::ReliableAck | DataType::ReliablePacketRequest
                )
            {
                saw_shared_side_control_frame = true;
            }
            if src == 0 && info.envelope.ty == DataType::named("GPS_DATA") && !info.ack_only() {
                saw_shared_side_data_frame = true;
                shared_side_frame_flags = info.reliable.map(|hdr| hdr.flags);
            }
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

        actuator.process_all_queues_with_timeout(0).unwrap();
        valve.process_all_queues_with_timeout(0).unwrap();
        daq.process_all_queues_with_timeout(0).unwrap();

        if actuator_hits.lock().unwrap().as_slice() == [11] {
            break;
        }

        now.fetch_add(RELIABLE_RETRANSMIT_MS / 2, Ordering::SeqCst);
    }

    assert!(
        saw_reliable_source_frame,
        "source->gateway hop should still use reliable framing"
    );
    assert!(
        saw_shared_side_data_frame,
        "gateway never forwarded the application packet onto the shared child side"
    );
    assert!(
        !saw_shared_side_control_frame,
        "gateway should not emit hop-level reliable control frames onto a shared packed side with multiple announcers"
    );
    assert_eq!(
        shared_side_frame_flags,
        Some(wire_format::RELIABLE_FLAG_UNSEQUENCED),
        "gateway should rewrite the forwarded shared-side application frame as unsequenced instead of using hop-level ACK sequencing"
    );
    assert_eq!(actuator_hits.lock().unwrap().as_slice(), &[11]);
}

#[test]
fn mixed_first_hop_reliable_modes_still_reach_final_node() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let delivered: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let delivered_sink = delivered.clone();

    let source = Router::new_with_clock(
        RouterConfig::default().with_sender("GS"),
        shared_clock(now.clone()),
    );
    let relay = Relay::new(shared_clock(now.clone()));
    let dest = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            move |pkt| {
                let vals = pkt.data_as_f32()?;
                if let Some(first) = vals.first() {
                    delivered_sink.lock().unwrap().push(*first as u32);
                }
                Ok(())
            },
        )])
        .with_sender("AB"),
        shared_clock(now.clone()),
    );

    let s_to_r: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let r_to_s: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let r_to_d: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let d_to_r: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

    let source_side = source.add_side_packed_with_options(
        "relay",
        {
            let q = s_to_r.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
    );
    let relay_source_side = relay.add_side_packed_with_options(
        "source_old_fw",
        {
            let q = r_to_s.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        RelaySideOptions {
            reliable_enabled: false,
            link_local_enabled: false,
            ..RelaySideOptions::default()
        },
    );
    let relay_dest_side = relay.add_side_packed_with_options(
        "dest",
        {
            let q = r_to_d.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        RelaySideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RelaySideOptions::default()
        },
    );
    let dest_side = dest.add_side_packed_with_options(
        "relay",
        {
            let q = d_to_r.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
    );

    relay
        .rx_from_side(
            relay_dest_side,
            build_discovery_announce("AB", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        )
        .unwrap();
    // Process queued discovery before taking the relay's aggregate
    // snapshot. Far-side announcements are not direct-neighbor adverts.
    relay.process_all_queues().unwrap();
    relay.announce_discovery().unwrap();
    relay.process_all_queues().unwrap();
    for frame in drain_queue(&r_to_s) {
        source
            .rx_packed_queue_from_side(&frame, source_side)
            .unwrap();
    }
    source.process_all_queues_with_timeout(0).unwrap();

    source
        .tx(Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[21.0, 0.0, 0.0],
            &[DataEndpoint::named("RADIO")],
            21,
        )
        .unwrap())
        .unwrap();

    for _ in 0..32 {
        source.process_all_queues_with_timeout(0).unwrap();
        relay.process_all_queues().unwrap();
        dest.process_all_queues_with_timeout(0).unwrap();

        for frame in drain_queue(&s_to_r) {
            relay
                .rx_packed_from_side(relay_source_side, &frame)
                .unwrap();
        }
        for frame in drain_queue(&r_to_d) {
            dest.rx_packed_queue_from_side(&frame, dest_side).unwrap();
        }
        for frame in drain_queue(&d_to_r) {
            relay.rx_packed_from_side(relay_dest_side, &frame).unwrap();
        }
        for frame in drain_queue(&r_to_s) {
            source
                .rx_packed_queue_from_side(&frame, source_side)
                .unwrap();
        }

        if delivered.lock().unwrap().as_slice() == [21] {
            break;
        }
        now.fetch_add(RELIABLE_RETRANSMIT_MS, Ordering::SeqCst);
    }

    assert_eq!(
        delivered.lock().unwrap().as_slice(),
        &[21],
        "mixed reliable/non-reliable first hop should still deliver the command"
    );
}

#[test]
fn delayed_intermediate_rx_processing_only_delays_reliable_delivery() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let delivered: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let delivered_sink = delivered.clone();

    let source = Router::new_with_clock(
        RouterConfig::default().with_sender("GS"),
        shared_clock(now.clone()),
    );
    let relay = Relay::new(shared_clock(now.clone()));
    let dest = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            move |pkt| {
                let vals = pkt.data_as_f32()?;
                if let Some(first) = vals.first() {
                    delivered_sink.lock().unwrap().push(*first as u32);
                }
                Ok(())
            },
        )])
        .with_sender("AB"),
        shared_clock(now.clone()),
    );

    let s_to_r: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let r_to_s: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let r_to_d: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let d_to_r: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

    let source_side = source.add_side_packed_with_options(
        "relay",
        {
            let q = s_to_r.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
    );
    let relay_source_side = relay.add_side_packed_with_options(
        "source",
        {
            let q = r_to_s.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        RelaySideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RelaySideOptions::default()
        },
    );
    let relay_dest_side = relay.add_side_packed_with_options(
        "dest",
        {
            let q = r_to_d.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        RelaySideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RelaySideOptions::default()
        },
    );
    let dest_side = dest.add_side_packed_with_options(
        "relay",
        {
            let q = d_to_r.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
    );

    relay
        .rx_from_side(
            relay_dest_side,
            build_discovery_announce("AB", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        )
        .unwrap();
    relay.process_all_queues().unwrap();
    relay.announce_discovery().unwrap();
    relay.process_all_queues().unwrap();
    for frame in drain_queue(&r_to_s) {
        source
            .rx_packed_queue_from_side(&frame, source_side)
            .unwrap();
    }
    source.process_all_queues_with_timeout(0).unwrap();

    source
        .tx(Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[33.0, 0.0, 0.0],
            &[DataEndpoint::named("RADIO")],
            33,
        )
        .unwrap())
        .unwrap();

    let mut delayed_first_hop_frames = Vec::new();
    for tick in 0..40 {
        source.process_all_queues_with_timeout(0).unwrap();
        relay.process_all_queues().unwrap();
        dest.process_all_queues_with_timeout(0).unwrap();

        delayed_first_hop_frames.extend(drain_queue(&s_to_r));

        if tick >= 4 {
            for frame in delayed_first_hop_frames.drain(..) {
                relay
                    .rx_packed_from_side(relay_source_side, &frame)
                    .unwrap();
            }
        }

        for frame in drain_queue(&r_to_d) {
            dest.rx_packed_queue_from_side(&frame, dest_side).unwrap();
        }
        for frame in drain_queue(&d_to_r) {
            relay.rx_packed_from_side(relay_dest_side, &frame).unwrap();
        }
        for frame in drain_queue(&r_to_s) {
            source
                .rx_packed_queue_from_side(&frame, source_side)
                .unwrap();
        }

        if delivered.lock().unwrap().as_slice() == [33] {
            break;
        }
        now.fetch_add(RELIABLE_RETRANSMIT_MS, Ordering::SeqCst);
    }

    assert_eq!(
        delivered.lock().unwrap().as_slice(),
        &[33],
        "slow intermediate RX processing should delay but not prevent delivery"
    );
}

#[test]
fn reflected_duplicate_ordered_frames_do_not_confuse_final_receiver() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let received: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_sink = received.clone();

    let receiver = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            move |pkt| {
                let vals = pkt.data_as_f32()?;
                if let Some(first) = vals.first() {
                    recv_sink.lock().unwrap().push(*first as u32);
                }
                Ok(())
            },
        )])
        .with_sender("AB"),
        shared_clock(now.clone()),
    );
    let echoed_frames: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let side = receiver.add_side_packed_with_options(
        "echoed_bus",
        {
            let q = echoed_frames.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back(bytes.to_vec());
                Ok(())
            }
        },
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
    );

    let pkt1 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 0.0, 0.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .unwrap();
    let pkt2 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[2.0, 0.0, 0.0],
        &[DataEndpoint::named("RADIO")],
        2,
    )
    .unwrap();
    let seq1 = wire_format::pack_packet_with_reliable(
        &pkt1,
        wire_format::ReliableHeader {
            flags: 0,
            seq: 1,
            ack: 0,
        },
    );
    let seq2 = wire_format::pack_packet_with_reliable(
        &pkt2,
        wire_format::ReliableHeader {
            flags: 0,
            seq: 2,
            ack: 0,
        },
    );

    receiver.rx_packed_queue_from_side(&seq1, side).unwrap();
    receiver.process_all_queues_with_timeout(0).unwrap();
    receiver.rx_packed_queue_from_side(&seq1, side).unwrap();
    receiver.process_all_queues_with_timeout(0).unwrap();
    receiver.rx_packed_queue_from_side(&seq2, side).unwrap();
    receiver.process_all_queues_with_timeout(0).unwrap();
    receiver.rx_packed_queue_from_side(&seq1, side).unwrap();
    receiver.process_all_queues_with_timeout(0).unwrap();
    receiver.rx_packed_queue_from_side(&seq2, side).unwrap();
    receiver.process_all_queues_with_timeout(0).unwrap();

    assert_eq!(
        received.lock().unwrap().as_slice(),
        &[1, 2],
        "reflected duplicates should not break ordered reliable delivery"
    );
    assert!(
        !drain_queue(&echoed_frames).is_empty(),
        "receiver should still emit ACK/control traffic for the ordered stream"
    );
}
