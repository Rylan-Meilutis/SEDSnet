//! End-to-end reliable acknowledgements across discovered holders.

use super::*;

#[test]
fn end_to_end_reliable_ack_routes_back_without_flooding() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));

    let delivered: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let delivered_c = delivered.clone();
    let handler = EndpointHandler::new_packet_handler(DataEndpoint::named("RADIO"), move |pkt| {
        let vals = pkt.data_as_f32()?;
        if let Some(first) = vals.first() {
            delivered_c
                .lock()
                .expect("delivered lock poisoned")
                .push(*first as u32);
        }
        Ok(())
    });

    let source = Router::new_with_clock(
        RouterConfig::default().with_hostname("SOURCE"),
        shared_clock(now.clone()),
    );
    let relay = Relay::new(shared_clock(now.clone()));
    let dest = Router::new_with_clock(
        RouterConfig::new(vec![handler]).with_hostname("DEST"),
        shared_clock(now.clone()),
    );

    let s_to_r: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let r_to_s: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let r_to_d: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let d_to_r: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let r_to_spur: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

    let s_to_r_tx = s_to_r.clone();
    let source_side = source.add_side_packed_with_options(
        "relay",
        move |bytes: &[u8]| -> TelemetryResult<()> {
            s_to_r_tx
                .lock()
                .expect("s_to_r lock poisoned")
                .push_back(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
    );

    let r_to_s_tx = r_to_s.clone();
    let relay_source_side = relay.add_side_packed_with_options(
        "source",
        move |bytes: &[u8]| -> TelemetryResult<()> {
            r_to_s_tx
                .lock()
                .expect("r_to_s lock poisoned")
                .push_back(bytes.to_vec());
            Ok(())
        },
        RelaySideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RelaySideOptions::default()
        },
    );

    let r_to_d_tx = r_to_d.clone();
    let relay_dest_side = relay.add_side_packed_with_options(
        "dest",
        move |bytes: &[u8]| -> TelemetryResult<()> {
            r_to_d_tx
                .lock()
                .expect("r_to_d lock poisoned")
                .push_back(bytes.to_vec());
            Ok(())
        },
        RelaySideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RelaySideOptions::default()
        },
    );

    let d_to_r_tx = d_to_r.clone();
    let dest_side = dest.add_side_packed_with_options(
        "relay",
        move |bytes: &[u8]| -> TelemetryResult<()> {
            d_to_r_tx
                .lock()
                .expect("d_to_r lock poisoned")
                .push_back(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
    );

    let r_to_spur_tx = r_to_spur.clone();
    relay.add_side_packed_with_options(
        "spur",
        move |bytes: &[u8]| -> TelemetryResult<()> {
            r_to_spur_tx
                .lock()
                .expect("r_to_spur lock poisoned")
                .push_back(bytes.to_vec());
            Ok(())
        },
        RelaySideOptions::default(),
    );

    let discovery = build_discovery_announce("DEST", 0, &[DataEndpoint::named("RADIO")]).unwrap();
    relay.rx_from_side(relay_dest_side, discovery).unwrap();
    relay.process_all_queues().unwrap();
    let _ = drain_queue(&r_to_s);
    let _ = drain_queue(&r_to_spur);

    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[42.0, 0.0, 0.0],
        &[DataEndpoint::named("RADIO")],
        42,
    )
    .expect("failed to build packet");
    source.tx(pkt).expect("source tx failed");

    let mut dropped_end_to_end_ack = false;
    let mut forwarded_data_frames = 0usize;
    let mut spur_ack_frames = 0usize;

    for _ in 0..200 {
        source.process_all_queues_with_timeout(0).unwrap();
        relay.process_all_queues().unwrap();
        dest.process_all_queues_with_timeout(0).unwrap();

        for frame in drain_queue(&s_to_r) {
            let info = wire_format::peek_frame_info(&frame).expect("source->relay peek failed");
            if info.envelope.ty == DataType::named("GPS_DATA") && !info.ack_only() {
                forwarded_data_frames += 1;
            }
            relay
                .rx_packed_from_side(relay_source_side, &frame)
                .unwrap();
        }

        for frame in drain_queue(&r_to_d) {
            dest.rx_packed_queue_from_side(&frame, dest_side).unwrap();
        }

        for frame in drain_queue(&d_to_r) {
            let info = wire_format::peek_frame_info(&frame).expect("dest->relay peek failed");
            if info.envelope.ty == DataType::ReliableAck {
                let pkt = wire_format::unpack_packet(&frame).expect("decode ack failed");
                if pkt.sender().starts_with("E2EACK:")
                    && pkt.payload().len() == 8
                    && !dropped_end_to_end_ack
                {
                    dropped_end_to_end_ack = true;
                    continue;
                }
            }
            relay.rx_packed_from_side(relay_dest_side, &frame).unwrap();
        }

        for frame in drain_queue(&r_to_s) {
            source
                .rx_packed_queue_from_side(&frame, source_side)
                .unwrap();
        }

        for frame in drain_queue(&r_to_spur) {
            let info = wire_format::peek_frame_info(&frame).expect("spur peek failed");
            if info.envelope.ty == DataType::ReliableAck {
                spur_ack_frames += 1;
            }
        }

        source.process_all_queues_with_timeout(0).unwrap();
        relay.process_all_queues().unwrap();
        dest.process_all_queues_with_timeout(0).unwrap();

        if dropped_end_to_end_ack
            && forwarded_data_frames >= 2
            && delivered.lock().expect("delivered lock poisoned").len() == 1
        {
            break;
        }

        now.fetch_add(RELIABLE_RETRANSMIT_MS, Ordering::SeqCst);
    }

    assert!(
        dropped_end_to_end_ack,
        "test never dropped an end-to-end ACK"
    );
    assert!(
        forwarded_data_frames >= 2,
        "source should retransmit when the end-to-end ACK is lost"
    );
    assert_eq!(
        delivered
            .lock()
            .expect("delivered lock poisoned")
            .as_slice(),
        &[42],
        "destination should only consume the packet once"
    );
    assert_eq!(
        spur_ack_frames, 0,
        "reliable ACKs should not flood to unrelated sides"
    );
}

#[test]
fn end_to_end_reliable_waits_for_all_discovered_holders() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));
    let delivered_a: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let delivered_b: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));

    let handler_a = {
        let delivered = delivered_a.clone();
        EndpointHandler::new_packet_handler(DataEndpoint::named("RADIO"), move |pkt| {
            let vals = pkt.data_as_f32()?;
            if let Some(first) = vals.first() {
                delivered.lock().unwrap().push(*first as u32);
            }
            Ok(())
        })
    };
    let handler_b = {
        let delivered = delivered_b.clone();
        EndpointHandler::new_packet_handler(DataEndpoint::named("RADIO"), move |pkt| {
            let vals = pkt.data_as_f32()?;
            if let Some(first) = vals.first() {
                delivered.lock().unwrap().push(*first as u32);
            }
            Ok(())
        })
    };

    let source = Router::new_with_clock(
        RouterConfig::default().with_sender("SRC"),
        shared_clock(now.clone()),
    );
    let relay = Relay::new(shared_clock(now.clone()));
    let dest_a = Router::new_with_clock(
        RouterConfig::new(vec![handler_a]).with_sender("DEST_A"),
        shared_clock(now.clone()),
    );
    let dest_b = Router::new_with_clock(
        RouterConfig::new(vec![handler_b]).with_sender("DEST_B"),
        shared_clock(now.clone()),
    );

    let s_to_r: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let r_to_s: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let r_to_a: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let a_to_r: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let r_to_b: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let b_to_r: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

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
    let relay_a_side = relay.add_side_packed_with_options(
        "dest_a",
        {
            let q = r_to_a.clone();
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
    let dest_a_side = dest_a.add_side_packed_with_options(
        "relay",
        {
            let q = a_to_r.clone();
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
    let relay_b_side = relay.add_side_packed_with_options(
        "dest_b",
        {
            let q = r_to_b.clone();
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
    let dest_b_side = dest_b.add_side_packed_with_options(
        "relay",
        {
            let q = b_to_r.clone();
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
            relay_a_side,
            build_discovery_announce("DEST_A", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        )
        .unwrap();
    relay
        .rx_from_side(
            relay_b_side,
            build_discovery_announce("DEST_B", 0, &[DataEndpoint::named("RADIO")]).unwrap(),
        )
        .unwrap();
    relay.process_all_queues().unwrap();
    relay.announce_discovery().unwrap();
    for _ in 0..8 {
        relay.process_all_queues().unwrap();
        for frame in drain_queue(&r_to_s) {
            source
                .rx_packed_queue_from_side(&frame, source_side)
                .unwrap();
        }
        source.process_all_queues_with_timeout(0).unwrap();
    }

    source
        .tx(Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[7.0, 0.0, 0.0],
            &[DataEndpoint::named("RADIO")],
            7,
        )
        .unwrap())
        .unwrap();
    source.process_all_queues_with_timeout(0).unwrap();

    let mut dropped_b_first_delivery = false;
    let mut forwarded_b_frames = 0usize;
    for _ in 0..4 {
        relay.process_all_queues().unwrap();
        dest_a.process_all_queues_with_timeout(0).unwrap();
        dest_b.process_all_queues_with_timeout(0).unwrap();

        for frame in drain_queue(&s_to_r) {
            relay
                .rx_packed_from_side(relay_source_side, &frame)
                .unwrap();
        }

        for frame in drain_queue(&r_to_a) {
            dest_a
                .rx_packed_queue_from_side(&frame, dest_a_side)
                .unwrap();
        }

        for frame in drain_queue(&r_to_b) {
            let info = wire_format::peek_frame_info(&frame).unwrap();
            if info.envelope.ty == DataType::named("GPS_DATA") && !info.ack_only() {
                forwarded_b_frames += 1;
                if !dropped_b_first_delivery {
                    dropped_b_first_delivery = true;
                    continue;
                }
            }
            dest_b
                .rx_packed_queue_from_side(&frame, dest_b_side)
                .unwrap();
        }

        for frame in drain_queue(&a_to_r) {
            relay.rx_packed_from_side(relay_a_side, &frame).unwrap();
        }

        for frame in drain_queue(&b_to_r) {
            relay.rx_packed_from_side(relay_b_side, &frame).unwrap();
        }

        for frame in drain_queue(&r_to_s) {
            source
                .rx_packed_queue_from_side(&frame, source_side)
                .unwrap();
        }

        source.process_all_queues_with_timeout(0).unwrap();
        relay.process_all_queues().unwrap();
        dest_a.process_all_queues_with_timeout(0).unwrap();
        dest_b.process_all_queues_with_timeout(0).unwrap();

        if dropped_b_first_delivery
            && delivered_a.lock().unwrap().len() == 1
            && delivered_b.lock().unwrap().len() == 1
            && forwarded_b_frames >= 2
        {
            break;
        }

        now.fetch_add(RELIABLE_RETRANSMIT_MS, Ordering::SeqCst);
    }

    assert!(
        dropped_b_first_delivery,
        "test never dropped DEST_B's first delivery"
    );
    assert_eq!(delivered_a.lock().unwrap().as_slice(), &[7]);
    assert_eq!(delivered_b.lock().unwrap().as_slice(), &[7]);
    assert!(
        forwarded_b_frames >= 2,
        "unacknowledged destination should keep receiving end-to-end retransmits"
    );
}
