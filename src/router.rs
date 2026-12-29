//! Telemetry Router
//!
//! Router with internal named sides (like Relay), plus local processing.
//!
//! Design:
//! - Sides are registered with per-side TX handlers (packed or packet).
//! - RX is tagged by source side; route rules decide whether it is forwarded.
//! - Local endpoint handlers process packets as before (no side parameter).
//! - De-duplication remains packet-id based and side-agnostic.

use crate::config::RuntimeMemoryConfig;
use crate::config::runtime_reliable_max_end_to_end_pending;
use crate::diagnostics::{
    AdaptiveLinkStats, DiscoveryRuntimeStats, QueueRuntimeStats, ReliableRuntimeStats,
    RouteModeStats, RouteOverrideStats, RoutePriorityStats, RouteWeightStats, RuntimeSideStats,
    RuntimeStatsSnapshot, RuntimeTypeStats, TypedRouteOverrideStats,
};
#[cfg(feature = "timesync")]
use crate::discovery::TIMESYNC_SLOW_LINK_MIN_INTERVAL_MS;
use crate::discovery::{
    self, ClientStatsSnapshot, DISCOVERY_INCREMENTAL_RETRY_COUNT, DISCOVERY_ROUTE_TTL_MS,
    DISCOVERY_SLOW_LINK_PING_INTERVAL_MS, DiscoveryCadenceState, TopologyAnnouncerRoute,
    TopologyBoardNode, TopologySideRoute, TopologySnapshot,
};
use crate::packet::{hash_bytes_u64, sender_address_u32};
use crate::queue::{BoundedDeque, ByteCost};
#[cfg(all(not(feature = "std"), target_os = "none"))]
use crate::seds_error_msg;
#[cfg(test)]
use crate::side_transport::wrap_side_transport_frame;
use crate::side_transport::{
    SIDE_TRANSPORT_KIND_CHUNK, SIDE_TRANSPORT_KIND_COMPACT, SIDE_TRANSPORT_KIND_FULL,
    SideChunkAssembly, SideHeaderTemplate, SideTransportFrames, extract_side_header_template,
    extract_side_header_template_view, parse_side_transport_wrapper, read_uleb128_local,
    reconstruct_side_compact_frame, write_uleb128_local,
};
#[cfg(feature = "timesync")]
use crate::timesync::{
    INTERNAL_TIMESYNC_SOURCE_ID, LOCAL_TIMESYNC_DATE_SOURCE_ID, LOCAL_TIMESYNC_FULL_SOURCE_ID,
    LOCAL_TIMESYNC_SUBSEC_SOURCE_ID, LOCAL_TIMESYNC_TOD_SOURCE_ID, NetworkClock,
    NetworkTimeReading, PartialNetworkTime, SlewedNetworkClock, TIMESYNC_MAX_STRATUM,
    TIMESYNC_STEP_THRESHOLD_MS, TIMESYNC_UTC_FLOOR_MS, TimeSyncConfig, TimeSyncLeader,
    TimeSyncQuality, TimeSyncSource, TimeSyncTracker, advance_network_time,
    decode_timesync_announce, decode_timesync_quality, decode_timesync_request,
    decode_timesync_response, encode_timesync_priority, timesync_sender_tag,
};
use crate::type_stats::TypeRuntimeStatsInner;
use crate::{
    E2eEncryptionPolicy, MessageElement, RouteSelectionMode, TelemetryError, TelemetryResult,
    config::{
        DataEndpoint, DataType, runtime_device_identifier, runtime_max_handler_retries,
        runtime_reliable_max_pending, runtime_reliable_max_retries,
        runtime_reliable_max_return_routes, runtime_reliable_retransmit_ms,
    },
    get_needed_message_size, impl_letype_num, is_reliable_type,
    lock::{ReentryGate, RouterMutex},
    message_e2e_encryption_policy, message_meta, message_priority,
    packet::Packet,
    reliable_mode, wire_format,
};
use crate::{OrdMap, OrdMap as RouterMap, OrdSet};
use alloc::string::{String, ToString};
use alloc::{borrow::ToOwned, boxed::Box, collections::VecDeque, sync::Arc, vec, vec::Vec};
use core::cell::UnsafeCell;
use core::fmt;
use core::fmt::{Debug, Formatter};
use core::mem::size_of;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[cfg(feature = "std")]
use std::time::Instant;

// Shared state, queued items and memory accounting.
mod admission;
mod discovery_state;
mod isr_queue;
mod queue_items;
mod reliable_state;
mod services_state;
mod side_stats;
mod side_transport;
mod state;
mod state_fairness;
mod state_memory;
mod state_queues;

// Configuration, handler and public value types.
mod config;
mod handlers;
mod logging;
mod p2p_types;

// Construction, side registration and the public control/statistics API.
mod construct;
mod memory_stats;
mod network_variables;
mod p2p_api;
mod public_io;
mod routing_api;
mod sides;
mod stats;

// Discovery, schema synchronisation, addressing and route selection.
mod addressing;
mod discovery_announce;
mod discovery_keepalive;
mod discovery_learn;
mod discovery_snapshot;
mod discovery_topology;
mod route_plan;
mod route_selection;
mod schema_sync;

// Reliable delivery, hop ownership and receipts.
mod bound_control;
mod e2e_ack;
mod e2e_destinations;
mod forwarded_receipts;
mod hop_offer;
mod receipts;
mod reliable_timeouts;
mod reliable_tx;

// Side transport framing and side TX/RX.
#[cfg(feature = "batch-delta")]
mod batch_tx;
mod fec_side;
mod plain_tx;
mod side_events;
mod side_frames;
mod side_rx_decode;
mod side_tx;

// Queue processing, ingress and RX/TX dispatch.
mod ingress;
mod internal_packets;
mod item_routing;
mod queue_processing;
mod replay_window;
mod rx_dispatch;
mod rx_item;
mod rx_queue;
mod tx_dispatch;
mod tx_retry;
#[cfg(feature = "cryptography")]
pub(crate) use replay_window::E2E_SALT_ENTROPY;
pub use replay_window::{set_boot_entropy, set_boot_epoch};

// P2P and time synchronisation.
mod network_time;
mod p2p;
mod timesync_service;
#[cfg(feature = "timesync")]
mod timesync_v2;

// Opt-in lease, prepared-packet and specialised egress paths.
#[cfg(feature = "std")]
mod completion;
mod e2e_backpressure;
#[cfg(feature = "latest-value-egress")]
mod latest;
mod local_ordered;
#[cfg(feature = "std")]
mod prepared_managed;
#[cfg(feature = "std")]
mod prepared_p2p;
#[cfg(feature = "std")]
mod prepared_queue;
mod targeted_packet;

use self::admission::*;
use self::bound_control::*;
pub use self::config::RouterConfig;
use self::config::*;
use self::discovery_state::*;
pub(crate) use self::handlers::endpoint_is_router_internal;
use self::handlers::*;
pub use self::handlers::{
    Clock, EndpointHandler, EndpointHandlerFn, RouterSide, RouterTxHandlerFn,
};
use self::isr_queue::*;
pub use self::logging::LeBytes;
pub(crate) use self::logging::encode_slice_le;
use self::logging::*;
use self::p2p_types::*;
pub use self::p2p_types::{
    AddressAssignmentMode, AddressBookEntry, AddressChange, AddressChangeReason, NodeAddress,
    P2pMessage, P2pPort, P2pStreamEvent, P2pStreamEventKind, P2pStreamId, RouterE2eEncryptionMode,
};
pub use self::queue_items::RouterItem;
pub(crate) use self::queue_items::UNROUTABLE_RECHECK_MAX_MS;
use self::queue_items::*;
use self::reliable_state::*;
use self::route_plan::*;
use self::services_state::*;
use self::side_stats::*;
use self::side_transport::*;
pub use self::side_transport::{CompactTimestampOmissionPolicy, SideTransportProfile};
pub use self::state::NetworkVariablePermissions;
pub(crate) use self::state::managed_stamp_is_older;
use self::state::*;
#[cfg(feature = "timesync")]
use self::timesync_service::*;
pub use crate::routing_config::SideOptions as RouterSideOptions;
#[cfg(feature = "std")]
pub use completion::{PackedWriteLease, RetryTracker, RetryTrackerLimits, WriteStart};
#[cfg(feature = "std")]
pub use prepared_managed::{
    ManagedBatchAccepted, ManagedBatchPreparationLimits, PrepareManagedBatchFailure,
    PreparedManagedBatch, TryManagedBatchError,
};
#[cfg(feature = "std")]
pub use prepared_p2p::{P2pAdmission, P2pStreamOperation, P2pTarget, PreparedP2p, TryP2pError};
#[cfg(feature = "std")]
pub use prepared_queue::{
    PrepareQueuedPacketFailure, PreparedQueuedPacket, TryPendingTypeError, TryQueuedPacketError,
};
pub use targeted_packet::{
    FrozenRecipient, FrozenTargetPacket, MAX_PREPARED_TARGET_RECIPIENTS,
    PrepareTargetedPacketError, PrepareTargetedPacketErrorKind,
};
#[cfg(all(test, feature = "timesync"))]
pub(crate) use timesync_v2::seed_timesync_nonce;

/// Logical side index (CAN, UART, RADIO, etc.)
pub type RouterSideId = usize;

const CONTROL_SLOW_LINK_CAPACITY_BPS: u64 = 512;

pub const IPV4_LIKE_COMPACT_HEADER_TARGET_BYTES: usize = 20;

pub const IPV6_LIKE_COMPACT_HEADER_TARGET_BYTES: usize = 40;

pub const DEFAULT_SIDE_TRANSPORT_TEMPLATE_LIMIT: usize = 64;

static ROUTER_INSTANCE_SEQ: AtomicU32 = AtomicU32::new(1);

/// The newest address birth stamp a router of this process took.
#[cfg(feature = "std")]
static LAST_ADDRESS_BIRTH: RouterMutex<u64> = RouterMutex::constant(0);

/// Birth stamp of a new router's address ("older wins" arbitration): the
/// clock in ms scaled by 10^6 plus the router's instance sequence, as on the
/// wire, but never at or below the stamp of a router created earlier in this
/// process. Without that floor, a router preempted between taking its
/// instance sequence and reading the clock could read a later millisecond
/// than a router created after it, and the two swapped seniority. Hosted
/// builds only: a board runs one router, and the floor would cost its image
/// eight bytes of static RAM.
#[cfg(feature = "std")]
fn next_address_birth(now_ms: u64, instance_seq: u64) -> u64 {
    let stamp = address_birth_stamp(now_ms, instance_seq);
    let mut last = LAST_ADDRESS_BIRTH.lock();
    let birth = stamp.max(last.saturating_add(1));
    *last = birth;
    birth
}

#[cfg(not(feature = "std"))]
fn next_address_birth(now_ms: u64, instance_seq: u64) -> u64 {
    address_birth_stamp(now_ms, instance_seq)
}

/// The wire form of a birth stamp: clock ms * 10^6 + instance sequence.
fn address_birth_stamp(now_ms: u64, instance_seq: u64) -> u64 {
    now_ms
        .saturating_mul(1_000_000)
        .saturating_add(instance_seq)
}

/// Telemetry Router for handling incoming and outgoing telemetry packets.
/// Supports queuing, processing, and dispatching to local endpoint handlers.
/// Thread-safe via internal locking.
pub struct Router {
    #[cfg(feature = "std")]
    retry_trackers: RouterMutex<Vec<std::sync::Weak<completion::TrackerInner>>>,
    sender: RouterMutex<Arc<str>>,
    cfg: ActiveRoutingConfig,
    state: RouterMutex<RouterInner>,
    isr_rx_queue: Option<Box<IsrRxQueue>>,
    #[cfg(not(feature = "std"))]
    side_tx_gate: ReentryGate,
    #[cfg(feature = "std")]
    side_tx_activity: crate::lock::SideTxActivity,
    #[cfg(feature = "std")]
    active_queued_tx: core::sync::atomic::AtomicUsize,
    clock: Arc<dyn Clock + Send + Sync>,
    /// Lock-free view of the managed-variable registry (see `ManagedTypes`).
    managed_filter: Arc<AtomicU32>,
    #[cfg(feature = "timesync")]
    timesync: Option<Box<RouterMutex<TimeSyncRuntime>>>,
    /// Side and transmit-mark slot of a time sync frame being handed to a
    /// side callback (`side << 8 | slot + 1`), 0 when none.
    #[cfg(feature = "timesync")]
    timesync_tx_arm: core::sync::atomic::AtomicUsize,
    /// Network time-base epoch, mirrored from the time sync runtime for
    /// stamping packets without its lock.
    #[cfg(feature = "timesync")]
    timesync_epoch: Arc<core::sync::atomic::AtomicU16>,
    /// Newest plausible-UTC stamp heard on any received packet, for judging
    /// stamps while this node has no network time of its own.
    #[cfg(feature = "timesync")]
    timesync_heard: timesync_v2::HeardStamp,
    /// Sides sending FEC repairs and sides receiving them.
    #[cfg(sedsnet_fec_rx)]
    fec_flags: fec_side::FecSideFlags,
    /// Whether any side has a delta batch waiting (one load per pass).
    #[cfg(feature = "batch-delta")]
    batch_pending: core::sync::atomic::AtomicBool,
    /// Bit `type id % 32` set while a frame of that type may wait in some
    /// side's batch (false positives only cost a look under the lock).
    #[cfg(feature = "batch-delta")]
    batch_types: core::sync::atomic::AtomicU32,
    /// Set while a managed-variable pass-through grant may be pending (see
    /// `MANAGED_PASS_THROUGH_GRANT`): a false positive only costs a look
    /// under the lock, and the receive paths skip that look while it is clear.
    managed_pass_through: AtomicBool,
    /// Boot epoch stamped on every reliable frame this router originates.
    origin_epoch: u16,
    /// Where this router's end-to-end seal nonces start (48 bits, drawn at
    /// construction), with `E2E_SALT_ENTROPY` set when the boot epoch and
    /// this value came from real entropy (see `replay_window::e2e_salt`).
    #[cfg(feature = "cryptography")]
    e2e_salt: u64,
    /// `RouterInner::own_source`, readable without the state lock (the
    /// sealer address of the seal nonce).
    #[cfg(feature = "cryptography")]
    e2e_sealer: AtomicU32,
    /// Last origin sequence stamped (see `wire_format::ReliableOrigin`).
    origin_seq: AtomicU32,
}

enum RemoteSidePlan {
    Target(Vec<RouterSideId>),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DiscoveryCandidateMatch {
    side: RouterSideId,
    overlap: usize,
}

#[inline]
const fn discovery_is_hop_local_advertisement(ty: DataType, transparent: bool) -> bool {
    matches!(
        ty,
        DataType::DiscoveryAnnounce
            | DataType::DiscoveryTimeSyncSources
            | DataType::DiscoveryTopology
            | DataType::DiscoveryLinkCapabilities
    ) || (matches!(ty, DataType::DiscoveryAddress) && !transparent)
}

impl Debug for Router {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let sender = self.sender();
        f.debug_struct("Router")
            .field("sender", &sender)
            .field("cfg", &self.cfg)
            .field("state", &"<mutex>")
            .field("clock", &"Clock")
            .finish()
    }
}

/// Check if any of the provided endpoints require remote forwarding when
/// discovery is unavailable and routing falls back to local-vs-remote schema.
#[inline]
fn has_nonlocal_endpoint(eps: &[DataEndpoint], cfg: &ActiveRoutingConfig) -> bool {
    eps.iter().copied().any(|ep| !cfg.is_local_endpoint(ep))
}

#[inline]
fn force_remote_for_type(ty: DataType) -> bool {
    matches!(
        ty,
        DataType::ReliableAck
            | DataType::ReliablePartialAck
            | DataType::ReliablePacketRequest
            | DataType::P2pMessage
    ) || {
        #[cfg(feature = "timesync")]
        {
            matches!(
                ty,
                DataType::TimeSyncAnnounce | DataType::TimeSyncRequest | DataType::TimeSyncResponse
            )
        }
        #[cfg(not(feature = "timesync"))]
        {
            false
        }
    }
}

#[inline]
fn is_internal_control_type(ty: DataType) -> bool {
    if matches!(
        ty,
        DataType::ReliableAck
            | DataType::ReliablePartialAck
            | DataType::ReliablePacketRequest
            | DataType::P2pMessage
    ) {
        return true;
    }

    #[cfg(feature = "timesync")]
    if matches!(
        ty,
        DataType::TimeSyncAnnounce | DataType::TimeSyncRequest | DataType::TimeSyncResponse
    ) {
        return true;
    }

    if discovery::is_discovery_type(ty) {
        return true;
    }

    let _ = ty;
    false
}

/// Helper function to call a handler with retries and error handling.
#[cfg_attr(not(feature = "std"), inline(never))]
fn with_retries(
    this: &Router,
    dest: DataEndpoint,
    data: &RouterItem,
    pkt_for_ctx: Option<&Packet>,
    env_for_ctx: Option<&wire_format::TelemetryEnvelope>,
    called_from_queue: bool,
    run: &dyn Fn() -> TelemetryResult<()>,
) -> TelemetryResult<()> {
    match this.retry_with_attempts(runtime_max_handler_retries(), run) {
        Ok(((), attempts)) => {
            if attempts > 1 {
                let mut st = this.state.lock();
                st.total_handler_retries = st
                    .total_handler_retries
                    .saturating_add(attempts.saturating_sub(1) as u64);
            }
            Ok(())
        }
        Err((e, attempts)) => {
            {
                let mut st = this.state.lock();
                st.total_handler_failures = st.total_handler_failures.saturating_add(1);
                st.total_handler_retries = st.total_handler_retries.saturating_add(attempts as u64);
            }

            // If handler fails, remove from dedupe so it can be retried later if resent.
            this.remove_pkt_id(data);

            // Emit error packet (to local endpoints).
            if let Some(pkt) = pkt_for_ctx {
                let _ = this.handle_callback_error(pkt, Some(dest), e, called_from_queue);
            } else if let Some(env) = env_for_ctx {
                let _ = this.handle_callback_error_from_env(env, Some(dest), e, called_from_queue);
            }

            Err(TelemetryError::HandlerError("local handler failed"))
        }
    }
}

// ---- Test-only hooks and fixtures ----

/// Test-only switch that makes victim selection on this thread classify
/// every queued item on the spot, for differential tests of the tagged
/// selection.
#[cfg(all(test, feature = "std"))]
pub(crate) mod fair_tag_test_switch {
    use core::cell::Cell;
    std::thread_local! {
        static DISABLED: Cell<bool> = const { Cell::new(false) };
    }
    pub(crate) fn disabled() -> bool {
        DISABLED.with(Cell::get)
    }
    pub(crate) fn set_disabled(disabled: bool) {
        DISABLED.with(|cell| cell.set(disabled));
    }
}

/// Counts cached route plans that tests re-derived and confirmed.
#[cfg(test)]
pub(crate) mod route_plan_test_counter {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static VERIFIED: AtomicUsize = AtomicUsize::new(0);
    pub(crate) fn note_verified() {
        VERIFIED.fetch_add(1, Ordering::Relaxed);
    }
    #[cfg(feature = "std")]
    pub(crate) fn verified() -> usize {
        VERIFIED.load(Ordering::Relaxed)
    }
}

/// Test-only switch that sends plain transit down the general receive path,
/// for differential tests of `Router::try_plain_transit`.
#[cfg(all(test, feature = "std"))]
pub(crate) mod plain_transit_test_switch {
    use core::cell::Cell;
    std::thread_local! {
        static DISABLED: Cell<bool> = const { Cell::new(false) };
        static TAKEN: Cell<[usize; 2]> = const { Cell::new([0; 2]) };
    }
    pub(crate) fn disabled() -> bool {
        DISABLED.with(Cell::get)
    }
    /// Count a frame that took a plain transit path (0: receive, 1: send).
    pub(crate) fn note_taken(path: usize) {
        TAKEN.with(|taken| {
            let mut counts = taken.get();
            counts[path] += 1;
            taken.set(counts);
        });
    }
    /// Frames that took the plain receive and send paths on this thread.
    pub(crate) fn taken() -> [usize; 2] {
        TAKEN.with(Cell::get)
    }
    pub(crate) fn set_disabled(disabled: bool) {
        DISABLED.with(|cell| cell.set(disabled));
    }
}

/// Test-only count of queued transmit items handed to dispatch on this thread.
#[cfg(test)]
pub(crate) mod test_dispatch_counter {
    use core::cell::Cell;
    std::thread_local!(static COUNT: Cell<u64> = const { Cell::new(0) });
    pub(crate) fn bump() {
        COUNT.with(|count| count.set(count.get() + 1));
    }
    pub(crate) fn take() -> u64 {
        COUNT.with(|count| count.replace(0))
    }
}

#[cfg(all(test, feature = "std"))]
fn untemplated_test_node() -> Router {
    Router::new_with_clock(RouterConfig::default(), Box::new(|| 0))
}

#[cfg(all(test, feature = "std"))]
fn untemplated_test_options() -> RouterSideOptions {
    RouterSideOptions::default()
        .with_small_packet_transport(64)
        .with_point_to_point()
}

// Both actual-wire regression modules share their schema/fixture admission.
#[cfg(all(test, feature = "std"))]
static HOP_FAILURE_FIXTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(all(test, feature = "std"))]
impl Router {
    pub(crate) fn test_hop_history_retired(&self, side: RouterSideId, ty: DataType) -> bool {
        let st = self.state.lock();
        st.reliable_tx
            .get(&Self::reliable_key(side, ty))
            .is_some_and(|tx| tx.next_seq != 0 && tx.sent.is_empty() && tx.sent_order.is_empty())
    }
}

// ---- Unit and regression test modules ----

#[cfg(all(test, feature = "std"))]
#[path = "tests/scoped_schema_recovery_audit.rs"]
mod scoped_schema_recovery_audit;

#[cfg(test)]
#[path = "tests/relay_legacy_contracts.rs"]
mod relay_legacy_contracts;

#[cfg(all(test, feature = "std"))]
#[path = "tests/shared_routing_roles.rs"]
mod shared_routing_roles;

#[cfg(all(test, feature = "std"))]
#[path = "tests/schema_prefix_admission.rs"]
mod schema_prefix_admission;

#[cfg(all(test, feature = "std"))]
#[path = "tests/schema_receive_progress.rs"]
mod schema_receive_progress;

#[cfg(all(test, feature = "std"))]
#[path = "tests/radio_trace_decoder.rs"]
mod radio_trace_decoder;

#[cfg(all(test, feature = "std"))]
#[path = "tests/schema_response_admission.rs"]
mod schema_response_admission_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/accepted_route_ownership.rs"]
mod accepted_route_ownership;

#[cfg(all(test, feature = "std"))]
#[path = "tests/fair_victim_differential.rs"]
mod fair_victim_differential;

#[cfg(all(test, feature = "std"))]
#[path = "tests/plain_transit_differential.rs"]
mod plain_transit_differential;

#[cfg(all(test, feature = "std"))]
#[path = "tests/route_plan_cache.rs"]
mod route_plan_cache;

#[cfg(all(test, feature = "std"))]
#[path = "tests/side_busy_skip.rs"]
mod side_busy_skip;

#[cfg(all(test, feature = "std"))]
#[path = "tests/unroutable_backoff.rs"]
mod unroutable_backoff;

#[cfg(all(test, feature = "std", feature = "batch-delta"))]
#[path = "tests/batch_router.rs"]
mod batch_router_tests;

#[cfg(all(test, feature = "std", feature = "compact-bundle"))]
#[path = "tests/compact_bundle.rs"]
mod compact_bundle_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/crc_once.rs"]
mod crc_once_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/independent_side_tx_router.rs"]
mod independent_side_tx;

#[cfg(all(test, feature = "std"))]
#[path = "tests/ingress_target_filter.rs"]
mod ingress_target_filter_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/payload_codec_negotiation.rs"]
mod payload_codec_negotiation;

#[cfg(all(test, feature = "std"))]
#[path = "tests/reliable_tx_window_backpressure.rs"]
mod reliable_tx_window_backpressure_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/shared_chunk_budget_router.rs"]
mod shared_chunk_budget_tests;

#[cfg(all(test, feature = "std", feature = "timesync"))]
#[path = "tests/timesync_nonce_e2e.rs"]
mod timesync_nonce_e2e_tests;

// Apply the same cache contract independently to router and relay state.
#[cfg(test)]
#[allow(clippy::duplicate_mod)]
#[path = "tests/side_template_index.rs"]
mod side_template_index_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/replay_ownership_router.rs"]
mod replay_ownership_tests;

#[cfg(test)]
#[path = "tests/ack_return_identity.rs"]
mod ack_return_identity;

#[cfg(test)]
#[path = "tests/ack_split_horizon.rs"]
mod ack_split_horizon;

#[cfg(test)]
#[path = "tests/forget_peer.rs"]
mod forget_peer;

#[cfg(test)]
#[path = "tests/own_network_variable.rs"]
mod own_network_variable;

#[cfg(all(test, feature = "std"))]
#[path = "tests/proxy_upstream_receipt.rs"]
mod proxy_upstream_receipt;

#[cfg(all(test, feature = "std"))]
#[path = "tests/relay_managed_burst.rs"]
mod relay_managed_burst;

#[cfg(all(test, feature = "std"))]
#[path = "tests/returning_owner.rs"]
mod returning_owner;

#[cfg(test)]
#[path = "tests/side_peek.rs"]
mod side_peek_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/silent_station_sim.rs"]
mod silent_station_sim;

#[cfg(test)]
#[path = "tests/discovery_liveness.rs"]
mod discovery_liveness;

#[cfg(test)]
#[path = "tests/compact_summary_tests.rs"]
mod compact_summary_tests;

#[cfg(test)]
#[path = "tests/chunk_assembly_memory_tests.rs"]
mod chunk_assembly_memory_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/queued_schema_identity_tests.rs"]
mod queued_schema_identity_tests;

#[cfg(all(test, feature = "std"))]
#[allow(clippy::duplicate_mod)]
#[path = "tests/untemplated_transport.rs"]
mod untemplated_transport_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/queued_producer_maintenance_tests.rs"]
mod queued_producer_maintenance_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/bounded_fair_queue_tests.rs"]
mod bounded_fair_queue_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/bounded_rx_priority_tests.rs"]
mod bounded_rx_priority_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/accepted_tx_ownership.rs"]
mod accepted_tx_ownership;

#[cfg(all(test, feature = "std"))]
#[path = "tests/retry_backpressure_native.rs"]
mod retry_backpressure_native;

#[cfg(all(test, feature = "std", feature = "timesync"))]
#[path = "tests/peer_record_footprint.rs"]
mod peer_record_footprint;

#[cfg(all(test, feature = "std"))]
#[path = "tests/actual_bootstrap_arbitration.rs"]
mod actual_bootstrap_arbitration;

#[cfg(all(test, feature = "std"))]
#[path = "tests/router_managed_refresh.rs"]
mod managed_refresh_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/pending_type_metadata.rs"]
mod pending_type_metadata;

#[cfg(all(test, feature = "std"))]
#[path = "tests/sender_identity_match.rs"]
mod sender_identity_match;

#[cfg(all(test, feature = "std"))]
#[path = "tests/router_cold_cycle_trace.rs"]
mod router_cold_cycle_trace;

#[cfg(all(test, feature = "std"))]
#[path = "tests/toside_inspection_metadata.rs"]
mod toside_inspection_metadata;

#[cfg(all(test, feature = "std"))]
#[path = "tests/active_queued_types.rs"]
mod active_queued_types;

#[cfg(all(test, feature = "std"))]
#[path = "tests/try_tx_queue_role_tests.rs"]
mod try_tx_queue_role_tests;

#[cfg(all(test, feature = "std"))]
mod published_p2p_tuple_causal;

#[cfg(all(test, feature = "std"))]
mod topology_binding_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/discovery_bootstrap_causal.rs"]
mod discovery_bootstrap_causal;

#[cfg(all(test, feature = "std"))]
mod hop_timeout_causal_tests;

// Contract-specific hop controls need actual hop sequencing; discovery's
// addressed E2E bypass is covered by the unchanged default delivery cases.
#[cfg(all(test, feature = "std"))]
#[path = "tests/managed_order_side_gate_causal.rs"]
mod managed_order_side_gate_causal;

#[cfg(all(test, feature = "std"))]
#[path = "tests/schema_bound_receipt_relay.rs"]
mod schema_bound_receipt_relay;

#[cfg(all(test, feature = "std"))]
#[path = "tests/schema_bound_receipt_tests.rs"]
mod schema_bound_receipt_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/network_control_receipt_tests.rs"]
mod network_control_receipt_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/network_request_periodic_loss.rs"]
mod network_request_periodic_loss;

#[cfg(all(test, feature = "std"))]
#[path = "tests/physical_hop_witness.rs"]
mod physical_hop_witness;

#[cfg(all(test, feature = "std"))]
#[path = "tests/hop_first_offer_ownership.rs"]
mod hop_first_offer_ownership;

#[cfg(all(test, feature = "std"))]
#[path = "tests/router_unit_tests.rs"]
mod unit_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/failover_min_selection.rs"]
mod failover_min_selection;

#[cfg(all(test, feature = "std"))]
#[path = "tests/multipath_scheduling.rs"]
mod multipath_scheduling;

#[cfg(all(test, feature = "std"))]
#[path = "tests/hop_outage_resync.rs"]
mod hop_outage_resync;

#[cfg(all(test, feature = "std"))]
#[path = "tests/packed_offer_sharing_trace.rs"]
mod packed_offer_sharing_trace;

#[cfg(all(test, feature = "std"))]
#[path = "tests/cold_control_codegen_equivalence.rs"]
mod cold_control_codegen_equivalence;

#[cfg(all(test, feature = "std"))]
#[path = "tests/unit_retry_sharing_equivalence.rs"]
mod unit_retry_sharing_equivalence;
