//! Hop-reliable recovery, ordered delivery and receipt handoff under pressure.

use super::*;

#[test]
fn reliable_link_recovers_from_dropped_frames() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));

    let received: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_sink = received.clone();
    let handler = EndpointHandler::new_packet_handler(DataEndpoint::named("RADIO"), move |pkt| {
        let vals = pkt.data_as_f32()?;
        if let Some(first) = vals.first() {
            recv_sink
                .lock()
                .expect("received lock poisoned")
                .push(*first as u32);
        }
        Ok(())
    });

    let router_a = Router::new_with_clock(RouterConfig::default(), shared_clock(now.clone()));
    let router_b =
        Router::new_with_clock(RouterConfig::new(vec![handler]), shared_clock(now.clone()));

    let a_to_b: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let b_to_a: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

    let a_to_b_tx = a_to_b.clone();
    let a_side = router_a.add_side_packed_with_options(
        "link",
        move |bytes: &[u8]| -> TelemetryResult<()> {
            a_to_b_tx
                .lock()
                .expect("a_to_b lock poisoned")
                .push_back(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
    );

    let b_to_a_tx = b_to_a.clone();
    let b_side = router_b.add_side_packed_with_options(
        "link",
        move |bytes: &[u8]| -> TelemetryResult<()> {
            b_to_a_tx
                .lock()
                .expect("b_to_a lock poisoned")
                .push_back(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
    );

    const TOTAL: u32 = 6;
    for i in 0..TOTAL {
        let pkt = Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[i as f32, 0.0, 0.0],
            &[DataEndpoint::named("RADIO")],
            i as u64,
        )
        .expect("failed to build packet");
        router_a.tx(pkt).expect("tx failed");
    }

    let mut dropped_data_once = false;
    let mut dropped_control_once = false;

    for _ in 0..200 {
        router_a
            .process_all_queues_with_timeout(0)
            .expect("router_a process failed");
        router_b
            .process_all_queues_with_timeout(0)
            .expect("router_b process failed");

        for frame in drain_queue(&a_to_b) {
            let info = wire_format::peek_frame_info(&frame).expect("peek frame failed");
            if info.envelope.ty == DataType::named("GPS_DATA")
                && !info.ack_only()
                && let Some(hdr) = info.reliable
                && hdr.seq == 1
                && !dropped_data_once
            {
                dropped_data_once = true;
                continue; // drop first data frame for seq=1
            }
            router_b
                .rx_packed_queue_from_side(&frame, b_side)
                .expect("router_b rx failed");
        }

        for frame in drain_queue(&b_to_a) {
            let info = wire_format::peek_frame_info(&frame).expect("peek ack failed");
            if matches!(
                info.envelope.ty,
                DataType::ReliableAck | DataType::ReliablePacketRequest
            ) && !dropped_control_once
            {
                let pkt = wire_format::unpack_packet(&frame).expect("decode control failed");
                let vals = pkt.data_as_u32().expect("control payload decode failed");
                if vals.first().copied() == Some(DataType::named("GPS_DATA").as_u32()) {
                    dropped_control_once = true;
                    continue; // drop first control packet for the reliable stream
                }
            }
            router_a
                .rx_packed_queue_from_side(&frame, a_side)
                .expect("router_a rx failed");
        }

        router_a
            .process_all_queues_with_timeout(0)
            .expect("router_a process failed");
        router_b
            .process_all_queues_with_timeout(0)
            .expect("router_b process failed");

        if received.lock().expect("received lock poisoned").len() == TOTAL as usize {
            break;
        }

        now.fetch_add(RELIABLE_RETRANSMIT_MS, Ordering::SeqCst);
    }

    let got = received.lock().expect("received lock poisoned").clone();
    let expected: Vec<u32> = (0..TOTAL).collect();

    assert!(dropped_data_once, "test did not drop a data frame");
    assert!(
        dropped_control_once,
        "test did not drop a reliable control frame"
    );
    assert_eq!(got, expected, "reliable delivery should recover from drops");
}

#[test]
fn reliable_ordered_delivers_in_order() {
    ensure_common_test_schema();
    let now = Arc::new(AtomicU64::new(0));

    let received: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_sink = received.clone();
    let handler = EndpointHandler::new_packet_handler(DataEndpoint::named("RADIO"), move |pkt| {
        let vals = pkt.data_as_f32()?;
        if let Some(first) = vals.first() {
            recv_sink
                .lock()
                .expect("received lock poisoned")
                .push(*first as u32);
        }
        Ok(())
    });

    let router =
        Router::new_with_clock(RouterConfig::new(vec![handler]), shared_clock(now.clone()));

    let side = router.add_side_packed_with_options(
        "SRC",
        |_b| Ok(()),
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
    );

    let pkt1 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0_f32, 0.0, 0.0],
        &[DataEndpoint::named("RADIO")],
        1,
    )
    .expect("failed to build packet");
    let pkt2 = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[2.0_f32, 0.0, 0.0],
        &[DataEndpoint::named("RADIO")],
        2,
    )
    .expect("failed to build packet");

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

    router
        .rx_packed_from_side(seq2.as_ref(), side)
        .expect("rx seq2 failed");
    assert!(
        received.lock().unwrap().is_empty(),
        "ordered status must be held until the missing earlier packet arrives"
    );
    router
        .rx_packed_from_side(seq1.as_ref(), side)
        .expect("rx seq1 failed");
    assert_eq!(
        *received.lock().unwrap(),
        vec![1, 2],
        "arrival of the missing packet must immediately release both in order"
    );
    router
        .rx_packed_from_side(seq2.as_ref(), side)
        .expect("rx seq2 retransmit failed");

    let got = received.lock().expect("received lock poisoned").clone();
    assert_eq!(got, vec![1, 2], "ordered reliable delivery must reorder");
}

#[test]
fn ordered_end_to_end_waits_for_ack_across_unsequenced_gateway() {
    ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = register_data_type_with_description(
        "ORDERED_VALVE_REGRESSION",
        "ordered valve transitions",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        200,
    )
    .unwrap();
    let now = Arc::new(AtomicU64::new(0));
    let received = Arc::new(Mutex::new(Vec::new()));
    let sink = received.clone();
    let dest = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, move |pkt| {
            if pkt.data_type() == ty {
                sink.lock().unwrap().push(pkt.payload()[0]);
            }
            Ok(())
        })])
        .with_sender("DEST"),
        shared_clock(now.clone()),
    );
    let source = Router::new_with_clock(
        RouterConfig::new([]).with_sender("SOURCE"),
        shared_clock(now.clone()),
    );
    let gateway = Router::new_with_clock(
        RouterConfig::new([]).with_sender("GATEWAY"),
        shared_clock(now.clone()),
    );
    let up = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let down = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let back = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let ack = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let opts = RouterSideOptions {
        reliable_enabled: false,
        link_local_enabled: false,
        ..Default::default()
    };
    let q = up.clone();
    let ss = source.add_side_packed_with_options(
        "can",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    let q = back.clone();
    let gs = gateway.add_side_packed_with_options(
        "can",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    let q = down.clone();
    let gd = gateway.add_side_packed_with_options(
        "uart",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    let q = ack.clone();
    let ds = dest.add_side_packed_with_options(
        "uart",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts,
    );
    let announce = build_discovery_announce("DEST", 0, &[ep]).unwrap();
    source.rx_from_side(&announce, ss).unwrap();
    gateway.rx_from_side(&announce, gd).unwrap();
    for q in [&up, &down, &back, &ack] {
        drain_queue(q);
    }
    for (index, value) in [1u8, 0, 1].into_iter().enumerate() {
        source
            .tx(Packet::new(
                ty,
                &[ep],
                "SOURCE",
                index as u64 + 1,
                Arc::<[u8]>::from([value]),
            )
            .unwrap())
            .unwrap();
    }
    let initial = drain_queue(&up);
    assert_eq!(
        initial
            .iter()
            .filter(|b| wire_format::peek_envelope(b).unwrap().ty == ty)
            .count(),
        1,
        "later ordered transitions must not leave the source before the first final ACK"
    );
    for b in initial {
        gateway.rx_packed_from_side(&b, gs).unwrap();
    }
    let mut dropped_ack = false;
    let mut wire_transitions = Vec::new();
    for _ in 0..40 {
        source.process_all_queues().unwrap();
        gateway.process_all_queues().unwrap();
        dest.process_all_queues().unwrap();
        for b in drain_queue(&up) {
            gateway.rx_packed_from_side(&b, gs).unwrap();
        }
        for b in drain_queue(&down) {
            if wire_format::peek_envelope(&b).unwrap().ty == ty {
                wire_transitions.push(wire_format::unpack_packet(&b).unwrap().payload()[0]);
            }
            dest.rx_packed_from_side(&b, ds).unwrap();
        }
        for b in drain_queue(&ack) {
            if wire_format::peek_envelope(&b).unwrap().ty == DataType::ReliableAck && !dropped_ack {
                dropped_ack = true;
                assert_eq!(*received.lock().unwrap(), vec![1]);
                continue;
            }
            gateway.rx_packed_from_side(&b, gd).unwrap();
        }
        for b in drain_queue(&back) {
            source.rx_packed_from_side(&b, ss).unwrap();
        }
        now.fetch_add(RELIABLE_RETRANSMIT_MS, Ordering::SeqCst);
        if received.lock().unwrap().len() == 3 {
            break;
        }
    }
    assert!(dropped_ack);
    assert_eq!(*received.lock().unwrap(), vec![1, 0, 1]);
    assert!(
        wire_transitions.starts_with(&[1, 1]),
        "lost ACK must retransmit the predecessor, not advance to close"
    );
}

#[test]
fn unordered_pressure_batches_recover_lost_data_and_receipt_without_duplicates() {
    ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = register_data_type_with_description(
        "UNORDERED_PRESSURE_SD_REGRESSION",
        "44-byte source-timed pressure batches",
        MessageElement::Static(44, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Unordered,
        200,
    )
    .unwrap();
    let now = Arc::new(AtomicU64::new(0));
    let received = Arc::new(Mutex::new(Vec::new()));
    let sink = received.clone();
    let dest = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, move |pkt| {
            if pkt.data_type() == ty {
                assert_eq!(pkt.payload().len(), 44);
                assert!(pkt.payload().iter().all(|byte| *byte == pkt.payload()[0]));
                sink.lock().unwrap().push(pkt.payload()[0]);
            }
            Ok(())
        })])
        .with_sender("DEST"),
        shared_clock(now.clone()),
    );
    let source = Router::new_with_clock(
        RouterConfig::new([]).with_sender("SOURCE"),
        shared_clock(now.clone()),
    );
    let gateway = Router::new_with_clock(
        RouterConfig::new([]).with_sender("GATEWAY"),
        shared_clock(now.clone()),
    );
    let up = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let down = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let back = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let ack = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let opts = RouterSideOptions {
        reliable_enabled: false,
        link_local_enabled: false,
        ..Default::default()
    };
    let q = up.clone();
    let ss = source.add_side_packed_with_options(
        "can",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    let q = back.clone();
    let gs = gateway.add_side_packed_with_options(
        "can",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    let q = down.clone();
    let gd = gateway.add_side_packed_with_options(
        "uart",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    let q = ack.clone();
    let ds = dest.add_side_packed_with_options(
        "uart",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts,
    );
    let announce = build_discovery_announce("DEST", 0, &[ep]).unwrap();
    source.rx_from_side(&announce, ss).unwrap();
    gateway.rx_from_side(&announce, gd).unwrap();
    for q in [&up, &down, &back, &ack] {
        drain_queue(q);
    }
    for (index, value) in [1u8, 2, 3].into_iter().enumerate() {
        source
            .tx(Packet::new(
                ty,
                &[ep],
                "SOURCE",
                index as u64 + 1,
                Arc::<[u8]>::from([value; 44]),
            )
            .unwrap())
            .unwrap();
    }
    let initial = drain_queue(&up);
    for b in initial {
        gateway.rx_packed_from_side(&b, gs).unwrap();
    }
    let mut dropped_ack = false;
    let mut dropped_data = false;
    let mut wire_transitions = Vec::new();
    for _ in 0..40 {
        source.process_all_queues().unwrap();
        gateway.process_all_queues().unwrap();
        dest.process_all_queues().unwrap();
        for b in drain_queue(&up) {
            gateway.rx_packed_from_side(&b, gs).unwrap();
        }
        for b in drain_queue(&down) {
            if wire_format::peek_envelope(&b).unwrap().ty == ty {
                let value = wire_format::unpack_packet(&b).unwrap().payload()[0];
                wire_transitions.push(value);
                if value == 1 && !dropped_data {
                    dropped_data = true;
                    continue;
                }
            }
            dest.rx_packed_from_side(&b, ds).unwrap();
        }
        for b in drain_queue(&ack) {
            if wire_format::peek_envelope(&b).unwrap().ty == DataType::ReliableAck && !dropped_ack {
                dropped_ack = true;
                continue;
            }
            gateway.rx_packed_from_side(&b, gd).unwrap();
        }
        for b in drain_queue(&back) {
            source.rx_packed_from_side(&b, ss).unwrap();
        }
        now.fetch_add(RELIABLE_RETRANSMIT_MS, Ordering::SeqCst);
        if received.lock().unwrap().len() == 3
            && source
                .export_runtime_stats()
                .reliable
                .end_to_end_pending_count
                == 0
        {
            break;
        }
    }
    assert!(dropped_data && dropped_ack);
    let mut values = received.lock().unwrap().clone();
    values.sort_unstable();
    assert_eq!(
        values,
        vec![1, 2, 3],
        "each accepted batch must reach the SD handler exactly once"
    );
    assert!(wire_transitions.iter().filter(|value| **value == 1).count() >= 2);
    assert_eq!(
        source
            .export_runtime_stats()
            .reliable
            .end_to_end_pending_count,
        0
    );
}

#[test]
fn pressure_sd_busy_handler_withholds_receipt_until_atomic_handoff_succeeds() {
    for decoded in [false, true] {
        for packed_handler in [false, true] {
            pressure_sd_busy_case(decoded, packed_handler);
        }
    }
}

fn pressure_sd_busy_case(decoded: bool, packed_handler: bool) {
    ensure_common_test_schema();
    let ep = DataEndpoint::named("RADIO");
    let ty = register_data_type_with_description(
        "PRESSURE_SD_BUSY_HANDOFF_REGRESSION",
        "44-byte source-timed pressure batches",
        MessageElement::Static(44, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Unordered,
        200,
    )
    .unwrap();
    let now = Arc::new(AtomicU64::new(0));
    let received = Arc::new(Mutex::new(Vec::new()));
    let sink = received.clone();
    let handler_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempts = handler_calls.clone();
    let handle_packet = move |pkt: &Packet| {
        if pkt.data_type() == ty {
            if attempts.fetch_add(1, Ordering::SeqCst) < 3 {
                return Err(sedsnet::TelemetryError::Io("SD batch queue full"));
            }
            assert_eq!(pkt.payload().len(), 44);
            assert!(pkt.payload().iter().all(|byte| *byte == pkt.payload()[0]));
            sink.lock().unwrap().push(pkt.payload()[0]);
        }
        Ok(())
    };
    let handler = if packed_handler {
        EndpointHandler::new_packed_handler(ep, move |bytes| {
            handle_packet(&wire_format::unpack_packet(bytes)?)
        })
    } else {
        EndpointHandler::new_packet_handler(ep, handle_packet)
    };
    let dest = Router::new_with_clock(
        RouterConfig::new(vec![handler]).with_sender("DEST"),
        shared_clock(now.clone()),
    );
    let source = Router::new_with_clock(
        RouterConfig::new([]).with_sender("SOURCE"),
        shared_clock(now.clone()),
    );
    let gateway = Router::new_with_clock(
        RouterConfig::new([]).with_sender("GATEWAY"),
        shared_clock(now.clone()),
    );
    let up = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let down = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let back = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let ack = Arc::new(Mutex::new(VecDeque::<Vec<u8>>::new()));
    let opts = RouterSideOptions {
        reliable_enabled: false,
        link_local_enabled: false,
        ..Default::default()
    };
    let q = up.clone();
    let ss = source.add_side_packed_with_options(
        "can",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    let q = back.clone();
    let gs = gateway.add_side_packed_with_options(
        "can",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    let q = down.clone();
    let gd = gateway.add_side_packed_with_options(
        "uart",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    let q = ack.clone();
    let ds = dest.add_side_packed_with_options(
        "uart",
        move |b| {
            q.lock().unwrap().push_back(b.to_vec());
            Ok(())
        },
        opts,
    );
    let announce = build_discovery_announce("DEST", 0, &[ep]).unwrap();
    source.rx_from_side(&announce, ss).unwrap();
    gateway.rx_from_side(&announce, gd).unwrap();
    for q in [&up, &down, &back, &ack] {
        drain_queue(q);
    }
    for (index, value) in [1u8, 2, 3].into_iter().enumerate() {
        source
            .tx(Packet::new(
                ty,
                &[ep],
                "SOURCE",
                index as u64 + 1,
                Arc::<[u8]>::from([value; 44]),
            )
            .unwrap())
            .unwrap();
    }
    let initial = drain_queue(&up);
    for b in initial {
        gateway.rx_packed_from_side(&b, gs).unwrap();
    }
    let mut dropped_ack = false;
    let mut dropped_data = false;
    let mut wire_transitions = Vec::new();
    for _ in 0..40 {
        source.process_all_queues().unwrap();
        gateway.process_all_queues().unwrap();
        dest.process_all_queues().unwrap();
        for b in drain_queue(&up) {
            gateway.rx_packed_from_side(&b, gs).unwrap();
        }
        for b in drain_queue(&down) {
            if wire_format::peek_envelope(&b).unwrap().ty == ty {
                let value = wire_format::unpack_packet(&b).unwrap().payload()[0];
                wire_transitions.push(value);
                if value == 1 && !dropped_data {
                    dropped_data = true;
                    continue;
                }
            }
            let outcome = if decoded {
                dest.rx_from_side(&wire_format::unpack_packet(&b).unwrap(), ds)
            } else {
                dest.rx_packed_from_side(&b, ds)
            };
            if let Err(error) = outcome {
                assert!(matches!(
                    error,
                    sedsnet::TelemetryError::HandlerError("local handler failed")
                ));
            }
        }
        for b in drain_queue(&ack) {
            if wire_format::peek_envelope(&b).unwrap().ty == DataType::ReliableAck && !dropped_ack {
                dropped_ack = true;
                continue;
            }
            gateway.rx_packed_from_side(&b, gd).unwrap();
        }
        for b in drain_queue(&back) {
            source.rx_packed_from_side(&b, ss).unwrap();
        }
        now.fetch_add(RELIABLE_RETRANSMIT_MS, Ordering::SeqCst);
        if received.lock().unwrap().len() == 3
            && source
                .export_runtime_stats()
                .reliable
                .end_to_end_pending_count
                == 0
        {
            break;
        }
    }
    assert!(dropped_data && dropped_ack);
    assert!(handler_calls.load(Ordering::SeqCst) > 3);
    let mut values = received.lock().unwrap().clone();
    values.sort_unstable();
    assert_eq!(
        values,
        vec![1, 2, 3],
        "each accepted batch must reach the SD handler exactly once"
    );
    assert!(wire_transitions.iter().filter(|value| **value == 1).count() >= 2);
    assert_eq!(
        source
            .export_runtime_stats()
            .reliable
            .end_to_end_pending_count,
        0
    );
}
