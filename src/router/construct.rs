//! Router construction.

use super::*;

impl Router {
    /// Create a new Router with an internal monotonic clock.
    #[cfg(feature = "std")]
    pub fn new(cfg: RouterConfig) -> Self {
        Self::new_with_clock(cfg, Box::new(StdMonotonicClock::default()))
    }

    /// Create a new Router with the specified router configuration and clock.
    pub fn new_with_clock(cfg: RouterConfig, clock: Box<dyn Clock + Send + Sync>) -> Self {
        #[cfg(all(not(feature = "std"), not(feature = "cryptography")))]
        crate::config::check_compiled_schema_sealing();
        #[cfg(feature = "timesync")]
        let timesync_cfg = cfg.timesync_config();
        #[cfg(feature = "timesync")]
        let timesync_epoch = Arc::new(core::sync::atomic::AtomicU16::new(0));
        let preferred_discovery_master = cfg.preferred_discovery_master.clone();
        let memory = cfg.memory_config();
        let local_services_enabled = cfg.role.local_services();
        let hostname: Arc<str> = cfg.configured_sender();
        let address_mode = cfg.address_mode();
        let instance_seq = u64::from(ROUTER_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed));
        let owner_hash = Self::sender_hash(hostname.as_ref()) ^ instance_seq;
        let fallback = Self::fallback_address_for_hostname(hostname.as_ref());
        let requested = address_mode.requested_address();
        let address = if requested == 0 { fallback } else { requested };
        let local_address = AddressBookEntry {
            hostname: hostname.clone(),
            address,
            requested_address: requested,
            mode: address_mode,
            birth_ms: next_address_birth(clock.now_ms(), instance_seq),
            owner_hash,
            last_seen_ms: clock.now_ms(),
        };
        let mut address_book = OrdMap::new();
        if local_services_enabled {
            address_book.insert(String::from(&*hostname), Box::new(local_address.clone()));
        }
        let mut address_by_value = OrdMap::new();
        if local_services_enabled {
            address_by_value.insert(address, String::from(&*hostname));
        }
        let managed_filter = Arc::new(AtomicU32::new(0));
        let local_sender_hash = Self::sender_hash(hostname.as_ref());
        let own_source = crate::packet::sender_address_u32(hostname.as_ref());
        let origin_epoch = replay_window::boot_epoch(clock.now_ms(), instance_seq);
        #[cfg(feature = "cryptography")]
        let e2e_salt = replay_window::e2e_salt(clock.now_ms(), instance_seq);
        Self {
            #[cfg(feature = "std")]
            retry_trackers: RouterMutex::new(Vec::new()),
            sender: RouterMutex::new(hostname),
            cfg: ActiveRoutingConfig::new(cfg),
            state: RouterMutex::new(RouterInner {
                #[cfg(feature = "std")]
                p2p_revision: 1,
                codec_reserved_bytes: 0,
                memory,
                sides: Default::default(),
                route_overrides: Default::default(),
                typed_route_overrides: Default::default(),
                route_weights: Default::default(),
                route_priorities: Default::default(),
                source_route_modes: Default::default(),
                route_selection_cursors: Default::default(),
                adaptive_route_stats: Default::default(),
                #[cfg(feature = "path-estimation")]
                ordered_paths: Default::default(),
                #[cfg(feature = "std")]
                destination_paths: Default::default(),
                side_runtime_stats: Default::default(),
                side_transport: Default::default(),
                #[cfg(sedsnet_fec_rx)]
                fec: Default::default(),
                #[cfg(feature = "batch-delta")]
                batch_tx: Default::default(),
                local_services: local_services_enabled.then(|| {
                    Box::new(LocalServicesState {
                        #[cfg(feature = "std")]
                        managed_registration_epoch: 0,
                        #[cfg(feature = "std")]
                        managed_cache_epoch: 0,
                        #[cfg(feature = "std")]
                        managed_registration_dirty: false,
                        managed_variable_types: ManagedTypes::new(managed_filter.clone()),
                        managed_variable_permissions: Default::default(),
                        managed_variable_latest: Default::default(),
                        network_variable_update_handlers: Default::default(),
                        p2p_port_handlers: Default::default(),
                        p2p_stream_handlers: Default::default(),
                        p2p_stream_sessions: Default::default(),
                        next_p2p_stream_id: 1,
                    })
                }),
                local_address,
                address_book,
                address_by_value,
                received_queue: BoundedDeque::new(
                    memory.max_queue_budget,
                    memory.starting_queue_size,
                    memory.queue_grow_step,
                ),
                transmit_queue: BoundedDeque::new(
                    memory.max_queue_budget,
                    memory.starting_queue_size,
                    memory.queue_grow_step,
                ),
                #[cfg(feature = "std")]
                active_queued_types: [(0, 0); ACTIVE_QUEUED_TYPE_SLOTS],
                tx_priority_burst: 0,
                tx_policy_flags: 0,
                unroutable_parked: false,
                #[cfg(feature = "honest-codec-caps")]
                unadvertised_zstd_next_ms: 0,
                #[cfg(feature = "honest-codec-caps")]
                unadvertised_zstd_step_ms: 0,
                tx_failed_sides: 0,
                #[cfg(feature = "latest-value-egress")]
                latest_turn_phase: 0,
                #[cfg(feature = "latest-value-egress")]
                latest_turn_credit: 0,
                #[cfg(feature = "latest-value-egress")]
                latest_service_seq: 0,
                ordered_claim_seq: 0,
                ordered_side_seq: 0,
                rx_priority_burst: 0,
                // With `cryptography` every delivered reliable frame is
                // remembered here too: allocated once, not while it fills.
                #[cfg(feature = "cryptography")]
                e2e_rx_seen: VecDeque::with_capacity(crate::config::E2E_RX_SEEN_SLOTS),
                #[cfg(not(feature = "cryptography"))]
                e2e_rx_seen: VecDeque::new(),
                rx_replay: Default::default(),
                ordered_rx_last: Vec::new(),

                recent_rx: BoundedDeque::new(
                    memory.recent_rx_queue_bytes(),
                    memory.recent_rx_queue_bytes(),
                    memory.queue_grow_step,
                ),
                reliable_tx: Default::default(),
                reliable_rx: Default::default(),
                reliable_return_routes: Default::default(),
                local_admission_sequence: 0,
                reliable_return_route_order: VecDeque::new(),
                forwarded_receipts: Default::default(),
                local_sender_hash,
                own_source,
                end_to_end_reliable_tx: Default::default(),
                end_to_end_reliable_tx_order: VecDeque::new(),
                total_handler_failures: 0,
                total_handler_retries: 0,
                reliable_exhausted: Default::default(),
                #[cfg(feature = "std")]
                exhausted_recent: VecDeque::new(),
                discovery_routes: Default::default(),
                route_plans: Default::default(),
                discovery_cadence: DiscoveryCadenceState::default(),
                discovery_side_throttle: Default::default(),
                discovery_heard: Vec::new(),
                schema_response_sequence: 0,
                preferred_discovery_master,
                #[cfg(feature = "timesync")]
                timesync_side_throttle: Default::default(),
            }),
            isr_rx_queue: local_services_enabled.then(|| {
                Box::new(IsrRxQueue::new(
                    memory.max_queue_budget,
                    memory.starting_queue_size,
                    memory.queue_grow_step,
                ))
            }),
            #[cfg(not(feature = "std"))]
            side_tx_gate: ReentryGate::new(),
            #[cfg(feature = "std")]
            side_tx_activity: crate::lock::SideTxActivity::default(),
            #[cfg(feature = "std")]
            active_queued_tx: core::sync::atomic::AtomicUsize::new(0),
            clock: Arc::from(clock),
            managed_filter,
            #[cfg(feature = "timesync")]
            timesync: local_services_enabled.then(|| {
                Box::new(RouterMutex::new(TimeSyncRuntime::new(
                    timesync_cfg,
                    timesync_epoch.clone(),
                )))
            }),
            #[cfg(feature = "timesync")]
            timesync_tx_arm: core::sync::atomic::AtomicUsize::new(0),
            #[cfg(feature = "timesync")]
            timesync_epoch,
            #[cfg(feature = "timesync")]
            timesync_heard: Default::default(),
            #[cfg(sedsnet_fec_rx)]
            fec_flags: Default::default(),
            #[cfg(feature = "batch-delta")]
            batch_pending: core::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "batch-delta")]
            batch_types: core::sync::atomic::AtomicU32::new(0),
            managed_pass_through: AtomicBool::new(false),
            origin_epoch,
            #[cfg(feature = "cryptography")]
            e2e_salt,
            #[cfg(feature = "cryptography")]
            e2e_sealer: AtomicU32::new(own_source),
            origin_seq: AtomicU32::new(0),
        }
    }
}
