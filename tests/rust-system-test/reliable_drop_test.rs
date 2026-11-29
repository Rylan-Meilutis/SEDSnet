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
        gs: Router,
        gw: Relay,
        rf: Relay,
        actuator_hits: Arc<Mutex<Vec<u32>>>,
        gs_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        gw_gs_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        gs_rf_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        rf_gs_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        gw_ab_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        ab_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        gw_vb_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        vb_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        gw_daq_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        daq_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        rf_pb_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        pb_rf_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        rf_fc_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        fc_rf_tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
        gs_gw_side: usize,
        gs_rf_side: usize,
        gw_gs_side: usize,
        gw_ab_side: usize,
        gw_vb_side: usize,
        gw_daq_side: usize,
        rf_gs_side: usize,
        rf_pb_side: usize,
        rf_fc_side: usize,
        actuator: Router,
        actuator_side: usize,
        valve: Router,
        valve_side: usize,
        daq: Router,
        daq_side: usize,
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
            let gs = Router::new_with_clock(
                RouterConfig::default()
                    .with_sender("GS")
                    .with_static_address(0x1001),
                shared_clock(now.clone()),
            );
            let gw = Relay::new(shared_clock(now.clone()));
            let rf = Relay::new(shared_clock(now.clone()));
            gw.set_sender("GB");
            rf.set_sender("RF");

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
                .with_sender("AB")
                .with_static_address(0x2001),
                shared_clock(now.clone()),
            );
            let valve = Router::new_with_clock(
                RouterConfig::new(vec![EndpointHandler::new_packet_handler(
                    DataEndpoint::named("SD_CARD"),
                    |_pkt| Ok(()),
                )])
                .with_sender("VB")
                .with_requested_address(0x2001),
                shared_clock(now.clone()),
            );
            let daq = Router::new_with_clock(
                RouterConfig::default()
                    .with_sender("DAQ")
                    .with_dynamic_address(),
                shared_clock(now.clone()),
            );
            let power = Router::new_with_clock(
                RouterConfig::default()
                    .with_sender("PB")
                    .with_requested_address(0x3001),
                shared_clock(now.clone()),
            );
            let flight = Router::new_with_clock(
                RouterConfig::default()
                    .with_sender("FC")
                    .with_dynamic_address(),
                shared_clock(now.clone()),
            );

            let gs_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let gw_gs_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let gs_rf_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let rf_gs_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let gw_ab_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let ab_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let gw_vb_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let vb_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let gw_daq_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let daq_gw_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let rf_pb_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let pb_rf_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let rf_fc_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let fc_rf_tx: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));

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

            let gs_gw_side = gs.add_side_packed_with_options(
                "gw",
                {
                    let q = gs_gw_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 0, bounded, bytes)
                    }
                },
                side_opts.clone(),
            );
            let gs_rf_side = gs.add_side_packed_with_options(
                "rf",
                {
                    let q = gs_rf_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 2, bounded, bytes)
                    }
                },
                topology_side_opts,
            );

            let gw_gs_side = gw.add_side_packed_with_options(
                "gs",
                {
                    let q = gw_gs_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 1, bounded, bytes)
                    }
                },
                relay_side_opts.clone(),
            );
            let gw_ab_side = gw.add_side_packed_with_options(
                "ab",
                {
                    let q = gw_ab_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 4, bounded, bytes)
                    }
                },
                relay_side_opts,
            );
            let gw_vb_side = gw.add_side_packed_with_options(
                "vb",
                {
                    let q = gw_vb_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 6, bounded, bytes)
                    }
                },
                leaf_relay_side_opts.clone(),
            );
            let gw_daq_side = gw.add_side_packed_with_options(
                "daq",
                {
                    let q = gw_daq_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 8, bounded, bytes)
                    }
                },
                leaf_relay_side_opts.clone(),
            );

            let rf_gs_side = rf.add_side_packed_with_options(
                "gs",
                {
                    let q = rf_gs_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 3, bounded, bytes)
                    }
                },
                topology_relay_side_opts,
            );
            let rf_pb_side = rf.add_side_packed_with_options(
                "pb",
                {
                    let q = rf_pb_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 10, bounded, bytes)
                    }
                },
                leaf_relay_side_opts.clone(),
            );
            let rf_fc_side = rf.add_side_packed_with_options(
                "fc",
                {
                    let q = rf_fc_tx.clone();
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
                    let q = ab_gw_tx.clone();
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
                    let q = vb_gw_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 7, bounded, bytes)
                    }
                },
                leaf_side_opts.clone(),
            );
            let daq_side = daq.add_side_packed_with_options(
                "gw",
                {
                    let q = daq_gw_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 9, bounded, bytes)
                    }
                },
                leaf_side_opts.clone(),
            );
            let power_side = power.add_side_packed_with_options(
                "rf",
                {
                    let q = pb_rf_tx.clone();
                    let facts = callback_admission.clone();
                    move |bytes: &[u8]| -> TelemetryResult<()> {
                        accept_callback_frame(&q, &facts, 11, bounded, bytes)
                    }
                },
                leaf_side_opts.clone(),
            );
            let flight_side = flight.add_side_packed_with_options(
                "rf",
                {
                    let q = fc_rf_tx.clone();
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
                gs,
                gw,
                rf,
                actuator_hits,
                gs_gw_tx,
                gw_gs_tx,
                gs_rf_tx,
                rf_gs_tx,
                gw_ab_tx,
                ab_gw_tx,
                gw_vb_tx,
                vb_gw_tx,
                gw_daq_tx,
                daq_gw_tx,
                rf_pb_tx,
                pb_rf_tx,
                rf_fc_tx,
                fc_rf_tx,
                gs_gw_side,
                gs_rf_side,
                gw_gs_side,
                gw_ab_side,
                gw_vb_side,
                gw_daq_side,
                rf_gs_side,
                rf_pb_side,
                rf_fc_side,
                actuator,
                actuator_side,
                valve,
                valve_side,
                daq,
                daq_side,
                power,
                power_side,
                flight,
                flight_side,
            }
        }

        fn pump_once(&self) {
            self.gs.process_all_queues_with_timeout(0).unwrap();
            self.gw.process_all_queues_with_timeout(0).unwrap();
            self.rf.process_all_queues_with_timeout(0).unwrap();
            self.actuator.process_all_queues_with_timeout(0).unwrap();
            self.valve.process_all_queues_with_timeout(0).unwrap();
            self.daq.process_all_queues_with_timeout(0).unwrap();
            self.power.process_all_queues_with_timeout(0).unwrap();
            self.flight.process_all_queues_with_timeout(0).unwrap();

            for frame in drain_queue(&self.gs_gw_tx) {
                self.gw
                    .rx_packed_from_side(self.gw_gs_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.gw_gs_tx) {
                self.gs
                    .rx_packed_queue_from_side(&frame, self.gs_gw_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.gs_rf_tx) {
                self.rf
                    .rx_packed_from_side(self.rf_gs_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.rf_gs_tx) {
                self.gs
                    .rx_packed_queue_from_side(&frame, self.gs_rf_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.gw_ab_tx) {
                self.actuator
                    .rx_packed_queue_from_side(&frame, self.actuator_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.ab_gw_tx) {
                self.gw
                    .rx_packed_from_side(self.gw_ab_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.gw_vb_tx) {
                self.valve
                    .rx_packed_queue_from_side(&frame, self.valve_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.vb_gw_tx) {
                self.gw
                    .rx_packed_from_side(self.gw_vb_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.gw_daq_tx) {
                self.daq
                    .rx_packed_queue_from_side(&frame, self.daq_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.daq_gw_tx) {
                self.gw
                    .rx_packed_from_side(self.gw_daq_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.rf_pb_tx) {
                self.power
                    .rx_packed_queue_from_side(&frame, self.power_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.pb_rf_tx) {
                self.rf
                    .rx_packed_from_side(self.rf_pb_side, &frame)
                    .unwrap();
            }
            for frame in drain_queue(&self.rf_fc_tx) {
                self.flight
                    .rx_packed_queue_from_side(&frame, self.flight_side)
                    .unwrap();
            }
            for frame in drain_queue(&self.fc_rf_tx) {
                self.rf
                    .rx_packed_from_side(self.rf_fc_side, &frame)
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
