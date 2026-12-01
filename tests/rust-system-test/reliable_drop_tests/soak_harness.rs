//! Soak link policy and compact side-transport soak harness.

use super::*;

#[derive(Debug)]
pub(super) struct SoakLinkPolicy {
    pub(super) inject_loss: bool,
    /// Frame loss. A separate stream from `outage_rng`, so a change in how
    /// many frames cross a link cannot move where the outages fall.
    rng: u64,
    /// Outage placement and length.
    outage_rng: u64,
    pub(super) down_until_tick: [usize; 14],
    pub(super) delivered: usize,
    pub(super) dropped: usize,
    pub(super) random_disconnects: usize,
    pub(super) planned_disconnects: usize,
}

impl SoakLinkPolicy {
    pub(super) fn new() -> Self {
        Self {
            inject_loss: true,
            rng: 0x5ED5_2026_CAFE_BABE,
            outage_rng: 0x0A7A_6E5E_ED5D_2026,
            down_until_tick: [0; 14],
            delivered: 0,
            dropped: 0,
            random_disconnects: 0,
            planned_disconnects: 0,
        }
    }

    fn lcg(state: &mut u64) -> u32 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (*state >> 32) as u32
    }

    fn next_u32(&mut self) -> u32 {
        Self::lcg(&mut self.rng)
    }

    fn next_outage_u32(&mut self) -> u32 {
        Self::lcg(&mut self.outage_rng)
    }

    fn budget(&self, link: usize) -> usize {
        original_link_quantum(link)
    }

    pub(super) fn maybe_churn(&mut self, tick: usize) {
        if tick == 90 {
            self.down_until_tick[0] = tick + 20;
            self.down_until_tick[1] = tick + 20;
            self.planned_disconnects += 1;
        }
        if tick == 180 {
            self.down_until_tick[4] = tick + 15;
            self.down_until_tick[5] = tick + 15;
            self.planned_disconnects += 1;
        }
        if tick == 320 {
            self.down_until_tick[2] = tick + 45;
            self.down_until_tick[3] = tick + 45;
            self.planned_disconnects += 1;
        }
        // Only the Gateway's replies to the station are lost, for longer
        // than the hop retry window: the station's Ordered Schema frames
        // reach the Gateway but their ACKs do not, so that stream gives up
        // on its frames and must resynchronise once the link returns. The
        // window is 8 retries 200 ms apart, each timer started when the
        // frame is modelled to have left the wire (path-estimation): about
        // 3 s for a 2.8 KB Schema frame, 4 s at this 250 ms tick. 6 s
        // clears it with margin.
        if tick == SOAK_REPLY_OUTAGE_TICK {
            self.down_until_tick[1] = tick + 24;
            self.planned_disconnects += 1;
        }
        // Random outages last 3-11 ticks (0.75-2.75 s): some outlast the
        // hop retry window too.
        if tick.is_multiple_of(37) {
            let link = (self.next_outage_u32() as usize) % self.down_until_tick.len();
            self.down_until_tick[link] = tick + 3 + ((self.next_outage_u32() as usize) % 9);
            self.random_disconnects += 1;
        }
    }

    fn is_up(&self, link: usize, tick: usize) -> bool {
        tick >= self.down_until_tick[link]
    }

    fn should_drop(&mut self, link: usize, frame: &[u8]) -> bool {
        if !self.inject_loss {
            return false;
        }
        let divisor = match link {
            2 | 3 => 5,
            8..=13 => 11,
            _ => 29,
        };
        let control_bias = wire_format::peek_envelope(frame)
            .map(|env| {
                matches!(
                    env.ty,
                    DataType::ReliableAck
                        | DataType::ReliablePacketRequest
                        | DataType::ReliablePartialAck
                )
            })
            .unwrap_or(false);
        let threshold = if control_bias { divisor * 2 } else { divisor };
        self.next_u32().is_multiple_of(threshold)
    }

    fn account_delivered(&mut self) {
        self.delivered += 1;
    }

    fn account_dropped(&mut self) {
        self.dropped += 1;
    }
}

pub(super) fn deliver_soak_link<F>(
    q: &Arc<Mutex<VecDeque<Vec<u8>>>>,
    link: usize,
    tick: usize,
    policy: &mut SoakLinkPolicy,
    mut deliver: F,
) where
    F: FnMut(Vec<u8>),
{
    if !policy.is_up(link, tick) {
        return;
    }
    for frame in drain_queue_limited(q, policy.budget(link)) {
        if policy.should_drop(link, &frame) {
            policy.account_dropped();
            continue;
        }
        policy.account_delivered();
        deliver(frame);
    }
}

pub(super) static SOAK_ORDERED_FAILURES: AtomicU64 = AtomicU64::new(0);

pub(super) static SOAK_HOP_EXHAUSTED: AtomicU64 = AtomicU64::new(0);

pub(super) const SOAK_REPLY_OUTAGE_TICK: usize = 200;

pub(super) fn tolerate_soak_backpressure(result: TelemetryResult<()>) {
    match result {
        Ok(()) => {}
        Err(sedsnet::TelemetryError::PacketTooLarge(msg))
            if msg.contains("reliable history full") => {}
        Err(sedsnet::TelemetryError::HandlerError(msg)) if msg.contains("ingress disabled") => {}
        Err(sedsnet::TelemetryError::HandlerError(
            "ordered end-to-end delivery exhausted retries",
        )) => {
            SOAK_ORDERED_FAILURES.fetch_add(1, Ordering::SeqCst);
        }
        // An outage longer than a hop's retry window gives up on the
        // frames in flight (reported once). The stream must resume: a
        // later "ordered hop stream failed" / "tx handler failed" is not
        // tolerated, and the recovery checks below require it to flow.
        Err(sedsnet::TelemetryError::HandlerError("ordered hop delivery exhausted retries")) => {
            SOAK_HOP_EXHAUSTED.fetch_add(1, Ordering::SeqCst);
        }
        Err(err) => panic!("unexpected soak processing error: {err:?}"),
    }
}

pub(super) fn pump_soak_topology(
    topology: &RocketTopology,
    tick: usize,
    policy: &mut SoakLinkPolicy,
) {
    tolerate_soak_backpressure(topology.gs.process_all_queues_with_timeout(0));
    tolerate_soak_backpressure(topology.gw.process_all_queues_with_timeout(0));
    tolerate_soak_backpressure(topology.rf.process_all_queues_with_timeout(0));
    tolerate_soak_backpressure(topology.actuator.process_all_queues_with_timeout(0));
    tolerate_soak_backpressure(topology.valve.process_all_queues_with_timeout(0));
    tolerate_soak_backpressure(topology.daq.process_all_queues_with_timeout(0));
    tolerate_soak_backpressure(topology.power.process_all_queues_with_timeout(0));
    tolerate_soak_backpressure(topology.flight.process_all_queues_with_timeout(0));

    deliver_soak_link(&topology.gs_gw_tx, 0, tick, policy, |frame| {
        tolerate_soak_backpressure(topology.gw.rx_packed_from_side(topology.gw_gs_side, &frame));
    });
    deliver_soak_link(&topology.gw_gs_tx, 1, tick, policy, |frame| {
        tolerate_soak_backpressure(
            topology
                .gs
                .rx_packed_queue_from_side(&frame, topology.gs_gw_side),
        );
    });
    deliver_soak_link(&topology.gs_rf_tx, 2, tick, policy, |frame| {
        tolerate_soak_backpressure(topology.rf.rx_packed_from_side(topology.rf_gs_side, &frame));
    });
    deliver_soak_link(&topology.rf_gs_tx, 3, tick, policy, |frame| {
        tolerate_soak_backpressure(
            topology
                .gs
                .rx_packed_queue_from_side(&frame, topology.gs_rf_side),
        );
    });
    deliver_soak_link(&topology.gw_ab_tx, 4, tick, policy, |frame| {
        tolerate_soak_backpressure(
            topology
                .actuator
                .rx_packed_queue_from_side(&frame, topology.actuator_side),
        );
    });
    deliver_soak_link(&topology.ab_gw_tx, 5, tick, policy, |frame| {
        tolerate_soak_backpressure(topology.gw.rx_packed_from_side(topology.gw_ab_side, &frame));
    });
    deliver_soak_link(&topology.gw_vb_tx, 6, tick, policy, |frame| {
        tolerate_soak_backpressure(
            topology
                .valve
                .rx_packed_queue_from_side(&frame, topology.valve_side),
        );
    });
    deliver_soak_link(&topology.vb_gw_tx, 7, tick, policy, |frame| {
        tolerate_soak_backpressure(topology.gw.rx_packed_from_side(topology.gw_vb_side, &frame));
    });
    deliver_soak_link(&topology.gw_daq_tx, 8, tick, policy, |frame| {
        tolerate_soak_backpressure(
            topology
                .daq
                .rx_packed_queue_from_side(&frame, topology.daq_side),
        );
    });
    deliver_soak_link(&topology.daq_gw_tx, 9, tick, policy, |frame| {
        tolerate_soak_backpressure(
            topology
                .gw
                .rx_packed_from_side(topology.gw_daq_side, &frame),
        );
    });
    deliver_soak_link(&topology.rf_pb_tx, 10, tick, policy, |frame| {
        tolerate_soak_backpressure(
            topology
                .power
                .rx_packed_queue_from_side(&frame, topology.power_side),
        );
    });
    deliver_soak_link(&topology.pb_rf_tx, 11, tick, policy, |frame| {
        tolerate_soak_backpressure(topology.rf.rx_packed_from_side(topology.rf_pb_side, &frame));
    });
    deliver_soak_link(&topology.rf_fc_tx, 12, tick, policy, |frame| {
        tolerate_soak_backpressure(
            topology
                .flight
                .rx_packed_queue_from_side(&frame, topology.flight_side),
        );
    });
    deliver_soak_link(&topology.fc_rf_tx, 13, tick, policy, |frame| {
        tolerate_soak_backpressure(topology.rf.rx_packed_from_side(topology.rf_fc_side, &frame));
    });
}

#[test]
fn template_enabled_ordered_stream_uses_self_describing_headers() {
    ensure_common_test_schema();
    exercise_compact_side_transport_in_soak(Arc::new(AtomicU64::new(0)));
}

pub(super) fn exercise_compact_side_transport_in_soak(now: Arc<AtomicU64>) {
    let received: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let received_c = received.clone();
    let receiver = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            move |pkt| {
                let vals = pkt.data_as_f32()?;
                if let Some(first) = vals.first() {
                    received_c.lock().unwrap().push(*first as u32);
                }
                Ok(())
            },
        )])
        .with_sender("COMPACT_RX"),
        shared_clock(now.clone()),
    );

    let link: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let tx_link = link.clone();
    let ack_link: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let rx_ack_link = ack_link.clone();
    let sender = Router::new_with_clock(
        RouterConfig::default().with_sender("COMPACT_TX"),
        shared_clock(now),
    );
    let tx_side = sender.add_side_packed_with_options(
        "compact-can-fd",
        move |bytes| {
            tx_link.lock().unwrap().push_back(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: true,
            max_frame_bytes: 48,
            max_side_transport_templates: 4,
            ..RouterSideOptions::default()
                .with_ipv4_like_compact_header_target()
                .with_omitted_unchanged_compact_timestamps_for_type(DataType::named("GPS_DATA"))
        },
    );
    let rx_side = receiver.add_side_packed_with_options(
        "compact-can-fd",
        move |bytes| {
            rx_ack_link.lock().unwrap().push_back(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: true,
            max_frame_bytes: 48,
            max_side_transport_templates: 4,
            ..RouterSideOptions::default()
                .with_ipv4_like_compact_header_target()
                .with_omitted_unchanged_compact_timestamps_for_type(DataType::named("GPS_DATA"))
        },
    );
    sender
        .set_source_route_mode(None, RouteSelectionMode::Weighted)
        .unwrap();
    sender.set_route_weight(None, tx_side, 3).unwrap();
    sender.set_route_priority(None, tx_side, 1).unwrap();

    for seq in 0..12u32 {
        let pkt = Packet::new(
            DataType::named("GPS_DATA"),
            &[DataEndpoint::named("RADIO")],
            "COMPACT_TX",
            77_000,
            Arc::<[u8]>::from(
                [seq as f32, 1.0, 2.0]
                    .into_iter()
                    .flat_map(f32::to_le_bytes)
                    .collect::<Vec<_>>(),
            ),
        )
        .unwrap()
        .with_nonce(seq as u16 + 1);
        sender.tx(pkt).unwrap();
        sender.process_all_queues_with_timeout(0).unwrap();
        for frame in drain_queue(&link) {
            receiver.rx_packed_queue_from_side(&frame, rx_side).unwrap();
        }
        receiver.process_all_queues_with_timeout(0).unwrap();
        for frame in drain_queue(&ack_link) {
            sender.rx_packed_queue_from_side(&frame, tx_side).unwrap();
        }
        sender.process_all_queues_with_timeout(0).unwrap();
    }

    // ACK-gated sending may release the next queued message at the end of
    // a pump round; drain both directions after the final producer call.
    for _ in 0..100 {
        sender.process_all_queues_with_timeout(0).unwrap();
        for frame in drain_queue(&link) {
            receiver.rx_packed_queue_from_side(&frame, rx_side).unwrap();
        }
        receiver.process_all_queues_with_timeout(0).unwrap();
        for frame in drain_queue(&ack_link) {
            sender.rx_packed_queue_from_side(&frame, tx_side).unwrap();
        }
        if received.lock().unwrap().len() == 12 {
            break;
        }
    }
    let stats = sender.export_runtime_stats();
    let side = stats
        .sides
        .iter()
        .find(|side| side.side_name == "compact-can-fd")
        .expect("missing compact side stats");
    assert_eq!(
        side.side_transport_compact_frames,
        0,
        "compact={}, omitted={}, full={}, received={}",
        side.side_transport_compact_frames,
        side.side_transport_compact_omitted_timestamp_frames,
        side.side_transport_full_frames,
        received.lock().unwrap().len()
    );
    // Template support stays enabled on the link, but reliable messages
    // must decode without prior dictionary state (including retransmits).
    assert!(side.side_transport_full_frames >= 12);
    assert_eq!(side.side_transport_compact_omitted_timestamp_frames, 0);
    assert_eq!(side.side_transport_compact_delta_frames, 0);
    assert!(side.side_transport_chunk_frames > 0);
    assert_eq!(*received.lock().unwrap(), (0..12u32).collect::<Vec<_>>());
}
