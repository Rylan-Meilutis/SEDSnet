//! Shared router state (`RouterInner`) and managed-variable cache entries.

use super::*;

pub(super) struct RouterInner {
    #[cfg(feature = "std")]
    pub(super) p2p_revision: u64,

    pub(super) codec_reserved_bytes: usize,
    pub(super) memory: RuntimeMemoryConfig,
    pub(super) sides: Tracked<Vec<Option<RouterSide>>>,
    pub(super) route_overrides: Tracked<RouteOverrides>,
    pub(super) typed_route_overrides: Tracked<TypedRouteOverrides>,
    pub(super) route_weights: RouterMap<(Option<RouterSideId>, RouterSideId), u32>,
    pub(super) route_priorities: RouterMap<(Option<RouterSideId>, RouterSideId), u32>,
    pub(super) source_route_modes: RouterMap<Option<RouterSideId>, RouteSelectionMode>,
    pub(super) route_selection_cursors: RouterMap<Option<RouterSideId>, u64>,
    pub(super) adaptive_route_stats: RouterMap<RouterSideId, AdaptiveRouteStats>,
    /// The path each Ordered type currently keeps among redundant paths.
    #[cfg(feature = "path-estimation")]
    pub(super) ordered_paths: RouterMap<u32, RouterSideId>,
    /// Hosted builds: one-way latency to individual boards per first-hop
    /// side, from receipts and time-sync exchanges (bounded).
    #[cfg(feature = "std")]
    pub(super) destination_paths: RouterMap<(u64, RouterSideId), side_stats::DestinationPathState>,
    // Own each large side value once and keep sparse index entries pointer-sized.
    // Embedded side indexes use compact sorted vectors; desktop indexes use B-trees.
    pub(super) side_runtime_stats: RouterMap<RouterSideId, Box<SideRuntimeStatsInner>>,
    pub(super) side_transport: RouterMap<RouterSideId, Box<SideTransportState>>,
    #[cfg(sedsnet_fec_rx)]
    pub(super) fec: RouterMap<RouterSideId, Box<super::fec_side::FecSideState>>,
    /// Delta batches waiting per side (`batch-delta`).
    #[cfg(feature = "batch-delta")]
    pub(super) batch_tx: RouterMap<RouterSideId, super::batch_tx::PendingBatch>,
    pub(super) local_services: Option<Box<LocalServicesState>>,
    pub(super) local_address: AddressBookEntry,
    pub(super) address_book: OrdMap<String, Box<AddressBookEntry>>,
    pub(super) address_by_value: OrdMap<NodeAddress, String>,
    pub(super) received_queue: BoundedDeque<RouterRxItem>,
    pub(super) transmit_queue: BoundedDeque<TxQueued>,
    #[cfg(feature = "std")]
    pub(super) active_queued_types: [(u32, u32); ACTIVE_QUEUED_TYPE_SLOTS],
    pub(super) tx_priority_burst: u8,
    pub(super) tx_policy_flags: u8,
    /// Some accepted original is parked because no side could reach it.
    pub(super) unroutable_parked: bool,
    /// Earliest time of the next announcement drawn by zstd this node does
    /// not advertise decoding (see `routing_config::note_zstd_received`).
    #[cfg(feature = "honest-codec-caps")]
    pub(super) unadvertised_zstd_next_ms: u64,
    /// Step that `unadvertised_zstd_next_ms` was set with (0 = none yet);
    /// see `discovery_announce::unadvertised_zstd_step`.
    #[cfg(feature = "honest-codec-caps")]
    pub(super) unadvertised_zstd_step_ms: u32,
    /// Sides (bit per id below 64) whose handler failed a frame since a TX
    /// pass last looked; see `PassBusySides`.
    pub(super) tx_failed_sides: u64,
    #[cfg(feature = "latest-value-egress")]
    pub(super) latest_turn_phase: u8,
    #[cfg(feature = "latest-value-egress")]
    pub(super) latest_turn_credit: i32,
    #[cfg(feature = "latest-value-egress")]
    pub(super) latest_service_seq: u32,
    pub(super) ordered_claim_seq: u32,
    /// Last order number given to a side retry of an Ordered type
    /// (see `RouterInner::ordered_side_retry`); never zero once used.
    pub(super) ordered_side_seq: u32,
    pub(super) rx_priority_burst: u8,
    pub(super) recent_rx: BoundedDeque<u64>,
    /// Reliable end-to-end packets delivered within the senders' retry
    /// window: (id, receive ms). The recent-RX ring alone rolls over within
    /// a second on a busy board (16 ids on one measured board), so a sender's late
    /// re-send would reach the application again.
    pub(super) e2e_rx_seen: VecDeque<(u64, u64)>,

    /// Reliable end-to-end types without an origin (frames an application
    /// packed under another sender's name): the last `ORDERED_RX_HISTORY`
    /// packet ids delivered per type. An ordered sender re-sends only its
    /// head, so its late copy is always one of the stream's newest ids,
    /// however much other traffic arrived. Allocated only when such frames
    /// arrive.
    pub(super) ordered_rx_last: Vec<(u32, [u64; crate::config::ORDERED_RX_HISTORY])>,
    /// Per-source anti-replay windows over application frame origins.
    pub(super) rx_replay: super::replay_window::ReplayTable,
    pub(super) reliable_tx: OrdMap<(RouterSideId, u32), ReliableTxState>,
    pub(super) reliable_rx: OrdMap<(RouterSideId, u32), ReliableRxState>,
    pub(super) reliable_return_routes: OrdMap<u64, ReliableReturnRouteState>,
    pub(super) local_admission_sequence: u64,
    pub(super) reliable_return_route_order: VecDeque<u64>,
    pub(super) forwarded_receipts: Tracked<Option<Box<ForwardedReceiptCache>>>,
    /// `Router::sender_hash` of the current sender, kept with the core state
    /// so route plans can depend on it.
    pub(super) local_sender_hash: u64,
    /// Wire source address of this router's sender (its own frames are not
    /// judged by an anti-replay window).
    pub(super) own_source: u32,
    pub(super) end_to_end_reliable_tx: OrdMap<u64, Box<EndToEndReliableSent>>,
    pub(super) end_to_end_reliable_tx_order: VecDeque<u64>,
    pub(super) total_handler_failures: u64,
    pub(super) total_handler_retries: u64,
    pub(super) reliable_exhausted: crate::diagnostics::ReliableExhaustionCounts,
    #[cfg(feature = "std")]
    pub(super) exhausted_recent: VecDeque<crate::diagnostics::ExhaustedReliable>,
    pub(super) discovery_routes: DiscoveryRoutes,
    pub(super) route_plans: RoutePlanCache,
    pub(super) discovery_cadence: DiscoveryCadenceState,
    pub(super) discovery_side_throttle: RouterMap<RouterSideId, DiscoverySideThrottleState>,
    /// Per side, filled only once data is heard there: a sender no fresh
    /// discovery describes (its name hash and when), so baseline recovery asks
    /// that side for topology; and the last compact sender found described (so
    /// the same sender is not re-checked for a second).
    pub(super) discovery_heard: Vec<(RouterSideId, HeardSenderState)>,
    pub(super) schema_response_sequence: u64,
    pub(super) preferred_discovery_master: Option<Arc<str>>,
    #[cfg(feature = "timesync")]
    pub(super) timesync_side_throttle: RouterMap<RouterSideId, TimeSyncSideThrottleState>,
}
#[derive(Debug, Clone)]
pub(super) struct ManagedVariableCacheEntry {
    pub(super) packet: Packet,
    pub(super) sender_address: u32,
    // `packet` was written, seeded or sent by this router (not received).
    pub(super) packet_is_own: bool,
    // This router's own latest value while `packet` is a received one (a
    // board's report cached after the station's write). None when `packet`
    // is its own or it never wrote one. A writer answers requests with its
    // own value, never with a value it received.
    pub(super) own: Option<Box<Packet>>,
    pub(super) cached_at_ms: u64,
    // First actual ingress for this logical observation. Unlike the bounded
    // ACK return cache, this remains with a quiet stable value. Zero is only
    // the Option niche; a side index is represented by checked index + 1.
    pub(super) upstream: Option<core::num::NonZeroUsize>,
}

impl ManagedVariableCacheEntry {
    #[inline]
    pub(super) fn own_packet(&self) -> Option<&Packet> {
        if self.packet_is_own {
            Some(&self.packet)
        } else {
            self.own.as_deref()
        }
    }
    /// (packet_is_own, own) once `packet` replaces this entry's packet. The
    /// same packet seen again keeps its provenance either way (a received
    /// copy of the router's own value, or a received value it sends on).
    pub(super) fn own_after(&self, packet: &Packet, local: bool) -> (bool, Option<Box<Packet>>) {
        if self.packet.packet_id() == packet.packet_id() {
            (self.packet_is_own, self.own.clone())
        } else if local {
            (true, None)
        } else if self.packet_is_own {
            (false, Some(Box::new(self.packet.clone())))
        } else {
            (false, self.own.clone())
        }
    }
}

/// One writer's managed-variable update `new` is older than `current`: by
/// time-base epoch first, then timestamp (see [`Packet::time_epoch`]).
#[inline]
pub(crate) fn managed_stamp_is_older(new: &Packet, current: &Packet) -> bool {
    (new.time_epoch(), new.timestamp()) < (current.time_epoch(), current.timestamp())
}

type NetworkVariableUpdateFn = dyn Fn(&Packet) -> TelemetryResult<()> + Send + Sync + 'static;

#[derive(Clone)]
pub(super) struct NetworkVariableUpdateHandler {
    pub(super) handler: Arc<NetworkVariableUpdateFn>,
}

impl Debug for NetworkVariableUpdateHandler {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("NetworkVariableUpdateHandler(<handler>)")
    }
}

/// Local permission policy for a network-managed variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkVariablePermissions {
    pub read: bool,
    pub write: bool,
}

impl NetworkVariablePermissions {
    pub const NONE: Self = Self {
        read: false,
        write: false,
    };
    pub const READ_ONLY: Self = Self {
        read: true,
        write: false,
    };
    pub const WRITE_ONLY: Self = Self {
        read: false,
        write: true,
    };
    pub const READ_WRITE: Self = Self {
        read: true,
        write: true,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RouterQueueKind {
    Received,
    Transmit,
}

impl crate::payload_codec::QueueBudget for RouterInner {
    fn codec_reserved(&mut self) -> &mut usize {
        &mut self.codec_reserved_bytes
    }
    fn codec_used(&self) -> usize {
        self.shared_queue_bytes_used()
    }
    fn codec_limit(&self) -> usize {
        self.memory.max_queue_budget
    }
}
