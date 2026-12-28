#[cfg(test)]
mod reliable_drop_tests {
    use sedsnet::TelemetryResult;
    use sedsnet::config::{
        DataEndpoint, DataType, RELIABLE_RETRANSMIT_MS, data_type_definition_by_name,
        endpoint_definition_by_name, register_data_type_with_description,
        register_endpoint_with_description,
    };
    use sedsnet::discovery::build_discovery_announce;
    use sedsnet::packet::Packet;
    use sedsnet::relay::{Relay, RelaySideOptions};
    use sedsnet::router::{
        Clock, EndpointHandler, NetworkVariablePermissions, Router, RouterConfig,
        RouterE2eEncryptionMode, RouterSideOptions,
    };
    use sedsnet::timesync::{TimeSyncConfig, TimeSyncRole};
    use sedsnet::wire_format;
    use sedsnet::{
        MessageClass, MessageDataType, MessageElement, ReliableMode, RouteSelectionMode,
    };

    use std::collections::{BTreeSet, VecDeque};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, Once};

    type SharedBusFrameQueue = Arc<Mutex<VecDeque<(usize, Vec<u8>)>>>;

    fn shared_clock(now: Arc<AtomicU64>) -> Box<dyn Clock + Send + Sync> {
        Box::new(move || now.load(Ordering::SeqCst))
    }

    fn drain_queue(q: &Arc<Mutex<VecDeque<Vec<u8>>>>) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut guard = q.lock().expect("queue lock poisoned");
        while let Some(frame) = guard.pop_front() {
            out.push(frame);
        }
        out
    }

    fn drain_queue_limited(q: &Arc<Mutex<VecDeque<Vec<u8>>>>, limit: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut guard = q.lock().expect("queue lock poisoned");
        for _ in 0..limit {
            let Some(frame) = guard.pop_front() else {
                break;
            };
            out.push(frame);
        }
        out
    }

    fn ensure_common_test_schema() {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            if endpoint_definition_by_name("RADIO").is_none() {
                register_endpoint_with_description(
                    "RADIO",
                    "Radio or external link (telemetry uplink/downlink).",
                    false,
                )
                .unwrap();
            }
            if endpoint_definition_by_name("SD_CARD").is_none() {
                register_endpoint_with_description(
                    "SD_CARD",
                    "On-board storage (e.g. SD card / flash).",
                    false,
                )
                .unwrap();
            }
            if endpoint_definition_by_name("GROUND_STATION").is_none() {
                register_endpoint_with_description(
                    "GROUND_STATION",
                    "Ground-station command and telemetry endpoint.",
                    false,
                )
                .unwrap();
            }
            if data_type_definition_by_name("GPS_DATA").is_none() {
                register_data_type_with_description(
                    "GPS_DATA",
                    "GPS data (typically 3x f32: latitude, longitude, altitude).",
                    MessageElement::Static(3, MessageDataType::Float32, MessageClass::Data),
                    &[DataEndpoint::named("RADIO"), DataEndpoint::named("SD_CARD")],
                    ReliableMode::Ordered,
                    80,
                )
                .unwrap();
            }
        });
    }

    // One unchanged ORIGINAL global-round drain quantum. The bounded profile
    // refuses before accept; it does not evict accepted frames or accelerate a link.
    fn original_link_quantum(link: usize) -> usize {
        match link {
            0 | 1 => 12,
            2 | 3 => 3,
            4..=7 => 6,
            _ => 4,
        }
    }
    #[derive(Default)]
    struct CallbackAdmissionFacts {
        accepted: [AtomicU64; 14],
        refused: [AtomicU64; 14],
        max_queued: [AtomicU64; 14],
    }
    fn accept_callback_frame(
        q: &Arc<Mutex<VecDeque<Vec<u8>>>>,
        facts: &CallbackAdmissionFacts,
        link: usize,
        bounded: bool,
        bytes: &[u8],
    ) -> TelemetryResult<()> {
        let mut queue = q.lock().unwrap();
        if bounded && queue.len() >= original_link_quantum(link) {
            facts.refused[link].fetch_add(1, Ordering::Relaxed);
            return Err(sedsnet::TelemetryError::Io("side tx busy"));
        }
        queue.push_back(bytes.to_vec());
        facts.accepted[link].fetch_add(1, Ordering::Relaxed);
        facts.max_queued[link].fetch_max(queue.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    #[allow(dead_code)]
    struct RocketTopology {
        now: Arc<AtomicU64>,
        callback_admission: Arc<CallbackAdmissionFacts>,
        n0: Router,
        gw: Relay,
        n5: Relay,
        actuator_hits: Arc<Mutex<Vec<u32>>>,
        n0_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        gw_n0_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        n0_n5_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        n5_n0_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        gw_n3_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        n3_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        gw_n2_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        n2_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        gw_n6_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        n6_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        n5_n4_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        n4_n5_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        n5_n1_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        n1_n5_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        n0_gw_side: usize,
        n0_n5_side: usize,
        gw_n0_side: usize,
        gw_n3_side: usize,
        gw_n2_side: usize,
        gw_n6_side: usize,
        n5_n0_side: usize,
        n5_n4_side: usize,
        n5_n1_side: usize,
        actuator: Router,
        actuator_side: usize,
        valve: Router,
        valve_side: usize,
        n6: Router,
        n6_side: usize,
        power: Router,
        power_side: usize,
        flight: Router,
        flight_side: usize,
    }

    #[allow(dead_code)]
    impl RocketTopology {
        fn new() -> Self {
            Self::with_callback_backpressure(false)
        }
        fn with_callback_backpressure(bounded: bool) -> Self {
            ensure_common_test_schema();
            let callback_admission = Arc::new(CallbackAdmissionFacts::default());
            let now = Arc::new(AtomicU64::new(0));
            let n0 = Router::new_with_clock(
                RouterConfig::default()
                    .with_sender("N0")
                    .with_static_address(0x1001),
                shared_clock(now.clone()),
            );
            let gw = Relay::new(shared_clock(now.clone()));
            let n5 = Relay::new(shared_clock(now.clone()));
            gw.set_sender("N8");
            n5.set_sender("N5");

            let actuator_hits: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
            let actuator_handler_hits = actuator_hits.clone();
            let actuator = Router::new_with_clock(
                RouterConfig::new(vec![EndpointHandler::new_packet_handler(
                    DataEndpoint::named("RADIO"),
                    move |pkt| {
                        let vals = pkt.data_as_f32()?;
                        if let Some(first) = vals.first() {
                            actuator_handler_hits.lock().unwrap().push(*first as u32);
                        }
                        Ok(())
                    },
                )])
                .with_sender("N3")
                .with_static_address(0x2001),
                shared_clock(now.clone()),
            );
            let valve = Router::new_with_clock(
                RouterConfig::new(vec![EndpointHandler::new_packet_handler(
                    DataEndpoint::named("SD_CARD"),
                    |_pkt| Ok(()),
                )])
                .with_sender("N2")
                .with_requested_address(0x2001),
                shared_clock(now.clone()),
            );
            let n6 = Router::new_with_clock(
                RouterConfig::default()
                    .with_sender("N6")
                    .with_dynamic_address(),
                shared_clock(now.clone()),
            );
            let power = Router::new_with_clock(
                RouterConfig::default()
                    .with_sender("N4")
                    .with_requested_address(0x3001),
                shared_clock(now.clone()),
            );
            let flight = Router::new_with_clock(
                RouterConfig::default()
                    .with_sender("N1")
                    .with_dynamic_address(),
                shared_clock(now.clone()),
            );

            let n0_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let gw_n0_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let n0_n5_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let n5_n0_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let gw_n3_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let n3_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let gw_n2_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let n2_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let gw_n6_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let n6_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let n5_n4_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let n4_n5_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let n5_n1_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let n1_n5_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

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
            let leaf_side_opts = RouterSideOptions {
                reliable_enabled: false,
                link_local_enabled: false,
                ..RouterSideOptions::default()
            };
            let leaf_relay_side_opts = RelaySideOptions {
                reliable_enabled: false,
                link_local_enabled: false,
                ..RelaySideOptions::default()
            };
            let topology_side_opts = RouterSideOptions {
                reliable_enabled: false,
                link_local_enabled: false,
                ..RouterSideOptions::default()
            };
            let topology_relay_side_opts = RelaySideOptions {
                reliable_enabled: false,
                link_local_enabled: false,
                ..RelaySideOptions::default()
            };

            let n0_gw_side = n0.add_side_packed_with_options(
                "gw",
                {
                    let q = n0_gw_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 0, bounded, bytes)
                    }
                },
                side_opts.clone(),
            );
            let n0_n5_side = n0.add_side_packed_with_options(
                "n5",
                {
                    let q = n0_n5_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 2, bounded, bytes)
                    }
                },
                topology_side_opts,
            );

            let gw_n0_side = gw.add_side_packed_with_options(
                "n0",
                {
                    let q = gw_n0_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 1, bounded, bytes)
                    }
                },
                relay_side_opts.clone(),
            );
            let gw_n3_side = gw.add_side_packed_with_options(
                "n3",
                {
                    let q = gw_n3_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 4, bounded, bytes)
                    }
                },
                relay_side_opts,
            );
            let gw_n2_side = gw.add_side_packed_with_options(
                "n2",
                {
                    let q = gw_n2_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 6, bounded, bytes)
                    }
                },
                leaf_relay_side_opts.clone(),
            );
            let gw_n6_side = gw.add_side_packed_with_options(
                "n6",
                {
                    let q = gw_n6_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 8, bounded, bytes)
                    }
                },
                leaf_relay_side_opts.clone(),
            );

            let n5_n0_side = n5.add_side_packed_with_options(
                "n0",
                {
                    let q = n5_n0_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 3, bounded, bytes)
                    }
                },
                topology_relay_side_opts,
            );
            let n5_n4_side = n5.add_side_packed_with_options(
                "n4",
                {
                    let q = n5_n4_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 10, bounded, bytes)
                    }
                },
                leaf_relay_side_opts.clone(),
            );
            let n5_n1_side = n5.add_side_packed_with_options(
                "n1",
                {
                    let q = n5_n1_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 12, bounded, bytes)
                    }
                },
                leaf_relay_side_opts,
            );

            let actuator_side = actuator.add_side_packed_with_options(
                "gw",
                {
                    let q = n3_gw_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 5, bounded, bytes)
                    }
                },
                side_opts,
            );
            let valve_side = valve.add_side_packed_with_options(
                "gw",
                {
                    let q = n2_gw_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 7, bounded, bytes)
                    }
                },
                leaf_side_opts.clone(),
            );
            let n6_side = n6.add_side_packed_with_options(
                "gw",
                {
                    let q = n6_gw_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 9, bounded, bytes)
                    }
                },
                leaf_side_opts.clone(),
            );
            let power_side = power.add_side_packed_with_options(
                "n5",
                {
                    let q = n4_n5_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 11, bounded, bytes)
                    }
                },
                leaf_side_opts.clone(),
            );
            let flight_side = flight.add_side_packed_with_options(
                "n5",
                {
                    let q = n1_n5_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 13, bounded, bytes)
                    }
                },
                leaf_side_opts,
            );

            Self {
                now,
                callback_admission,
                n0,
                gw,
                n5,
                actuator_hits,
                n0_gw_tx,
                gw_n0_tx,
                n0_n5_tx,
                n5_n0_tx,
                gw_n3_tx,
                n3_gw_tx,
                gw_n2_tx,
                n2_gw_tx,
                gw_n6_tx,
                n6_gw_tx,
                n5_n4_tx,
                n4_n5_tx,
                n5_n1_tx,
                n1_n5_tx,
                n0_gw_side,
                n0_n5_side,
                gw_n0_side,
                gw_n3_side,
                gw_n2_side,
                gw_n6_side,
                n5_n0_side,
                n5_n4_side,
                n5_n1_side,
                actuator,
                actuator_side,
                valve,
                valve_side,
                n6,
                n6_side,
                power,
                power_side,
                flight,
                flight_side,
            }
        }

        fn pump_once(&self) {
            self.n0.process_all_queues_with_timeout(0).unwrap();
            self.gw.process_all_queues_with_timeout(0).unwrap();
            self.n5.process_all_queues_with_timeout(0).unwrap();
            self.actuator.process_all_queues_with_timeout(0).unwrap();
            self.valve.process_all_queues_with_timeout(0).unwrap();
            self.n6.process_all_queues_with_timeout(0).unwrap();
            self.power.process_all_queues_with_timeout(0).unwrap();
            self.flight.process_all_queues_with_timeout(0).unwrap();

            for frame in drain_queue(&self.n0_gw_tx) {
                self.gw
                    .rx_packed_from_side(self.gw_n0_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.gw_n0_tx) {
                self.n0
                    .rx_packed_queue_from_side(&frame, self.n0_gw_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.n0_n5_tx) {
                self.n5
                    .rx_packed_from_side(self.n5_n0_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.n5_n0_tx) {
                self.n0
                    .rx_packed_queue_from_side(&frame, self.n0_n5_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.gw_n3_tx) {
                self.actuator
                    .rx_packed_queue_from_side(&frame, self.actuator_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.n3_gw_tx) {
                self.gw
                    .rx_packed_from_side(self.gw_n3_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.gw_n2_tx) {
                self.valve
                    .rx_packed_queue_from_side(&frame, self.valve_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.n2_gw_tx) {
                self.gw
                    .rx_packed_from_side(self.gw_n2_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.gw_n6_tx) {
                self.n6
                    .rx_packed_queue_from_side(&frame, self.n6_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.n6_gw_tx) {
                self.gw
                    .rx_packed_from_side(self.gw_n6_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.n5_n4_tx) {
                self.power
                    .rx_packed_queue_from_side(&frame, self.power_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.n4_n5_tx) {
                self.n5
                    .rx_packed_from_side(self.n5_n4_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.n5_n1_tx) {
                self.flight
                    .rx_packed_queue_from_side(&frame, self.flight_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.n1_n5_tx) {
                self.n5
                    .rx_packed_from_side(self.n5_n1_side, &frame)
                    .unwrap();
            }
        }

        fn advance(&self, delta_ms: u64) {
            self.now.fetch_add(delta_ms, Ordering::SeqCst);
        }

        fn settle(&self, rounds: usize) {
            for _ in 0..rounds {
                self.pump_once();
            }
        }
    }

    struct SharedBus {
        frames: SharedBusFrameQueue,
    }

    impl SharedBus {
        fn new() -> Self {
            Self {
                frames: Arc::new(Mutex::new(VecDeque::new())),
            }
        }

        fn tx_handler(
            &self,
            node_id: usize,
        ) -> impl Fn(&[u8]) -> TelemetryResult<()> + Send + Sync + 'static {
            let q = self.frames.clone();
            move |bytes: &[u8]| -> TelemetryResult<()> {
                q.lock().unwrap().push_back((node_id, bytes.to_vec()));
                Ok(())
            }
        }

        fn drain(&self) -> Vec<(usize, Vec<u8>)> {
            let mut out = Vec::new();
            let mut guard = self.frames.lock().unwrap();
            while let Some(frame) = guard.pop_front() {
                out.push(frame);
            }
            out
        }
    }

    mod churn_soak;
    mod end_to_end;
    mod link_recovery;
    mod multidrop_forwarding;
    mod rocket_topology;
    mod soak_harness;
}
