//! Telemetry Router
//!
//! Router with internal named sides (like Relay), plus local processing.
//!
//! Design:
//! - Sides are registered with per-side TX handlers (packed or packet).
//! - RX is tagged by source side; route rules decide whether it is forwarded.
//! - Local endpoint handlers process packets as before (no side parameter).
//! - De-duplication remains packet-id based and side-agnostic.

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
#[path = "router_local_ordered.rs"]
mod local_ordered;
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
use crate::config::runtime_reliable_max_end_to_end_pending;
#[cfg(all(test, feature = "std"))]
#[path = "tests/replay_ownership_router.rs"]
mod replay_ownership_tests;
#[cfg(test)]
use crate::side_transport::wrap_side_transport_frame;
use crate::side_transport::{
    SIDE_TRANSPORT_KIND_CHUNK, SIDE_TRANSPORT_KIND_COMPACT, SIDE_TRANSPORT_KIND_FULL,
    SideChunkAssembly, SideHeaderTemplate, SideTransportFrames, extract_side_header_template,
    extract_side_header_template_view, parse_side_transport_wrapper, read_uleb128_local,
    reconstruct_side_compact_frame, write_uleb128_local,
};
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
mod compact_summary_tests {
    use super::*;

    #[test]
    fn ordered_pending_window_is_bounded_and_exhaustion_cancels_the_tail() {
        crate::tests::ensure_common_test_schema();
        let ep = DataEndpoint::named("RADIO");
        let ty = crate::config::register_data_type_with_description(
            "ORDERED_WINDOW_REGRESSION",
            "bounded ordered window",
            MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
            &[ep],
            crate::ReliableMode::Ordered,
            200,
        )
        .unwrap();
        let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let clock = now.clone();
        let router = Router::new_with_clock(
            RouterConfig::new([]),
            Box::new(move || clock.load(Ordering::Relaxed)),
        );
        let capacity = runtime_reliable_max_end_to_end_pending().max(1);
        for index in 0..capacity {
            let item = RouterItem::Packet(
                Packet::new(
                    ty,
                    &[ep],
                    "SOURCE",
                    index as u64 + 1,
                    Arc::<[u8]>::from([index as u8]),
                )
                .unwrap(),
            );
            assert_eq!(
                router.register_end_to_end_reliable_tx(&item, None).unwrap(),
                index == 0
            );
        }
        let rejected = RouterItem::Packet(
            Packet::new(
                ty,
                &[ep],
                "SOURCE",
                capacity as u64 + 1,
                Arc::<[u8]>::from([0]),
            )
            .unwrap(),
        );
        assert!(
            router
                .register_end_to_end_reliable_tx(&rejected, None)
                .is_err()
        );
        {
            let mut state = router.state.lock();
            assert_eq!(state.end_to_end_reliable_tx.len(), capacity);
            let first = state.end_to_end_reliable_tx_order[0];
            state
                .end_to_end_reliable_tx
                .get_mut(&first)
                .unwrap()
                .retries = runtime_reliable_max_retries();
        }
        now.store(runtime_reliable_retransmit_ms(), Ordering::Relaxed);
        assert!(router.process_end_to_end_reliable_timeouts().is_err());
        assert!(router.state.lock().end_to_end_reliable_tx.is_empty());
        let exhausted = router.export_runtime_stats().reliable.exhausted;
        assert_eq!(
            (exhausted.end_to_end_ordered, exhausted.end_to_end_unordered),
            (1, 0),
            "only the head ran out of retries"
        );
    }
    /// An Unordered end-to-end delivery that runs out of retries is dropped
    /// alone and with no error, but counted, and kept (the most recent
    /// eight) for the application to log.
    #[test]
    #[cfg(feature = "std")]
    fn unordered_end_to_end_exhaustion_is_counted_and_kept() {
        crate::tests::ensure_common_test_schema();
        let ep = DataEndpoint::named("RADIO");
        let ty = crate::config::register_data_type_with_description(
            "UNORDERED_EXHAUSTION_COUNT",
            "unordered exhaustion",
            MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
            &[ep],
            crate::ReliableMode::Unordered,
            200,
        )
        .unwrap();
        let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let clock = now.clone();
        let router = Router::new_with_clock(
            RouterConfig::new([]),
            Box::new(move || clock.load(Ordering::Relaxed)),
        );
        let mut ids = Vec::new();
        for index in 0..10u8 {
            let packet = Packet::new(
                ty,
                &[ep],
                "SOURCE",
                u64::from(index) + 1,
                Arc::<[u8]>::from([index]),
            )
            .unwrap();
            ids.push(packet.packet_id());
            router
                .register_end_to_end_reliable_tx(&RouterItem::Packet(packet), None)
                .unwrap();
        }
        // One left with retries to spare stays pending.
        let spared = ids[9];
        {
            let mut state = router.state.lock();
            for (id, sent) in state.end_to_end_reliable_tx.iter_mut() {
                sent.queued = false;
                if *id != spared {
                    sent.retries = runtime_reliable_max_retries();
                }
            }
        }
        now.store(runtime_reliable_retransmit_ms(), Ordering::Relaxed);
        router.process_end_to_end_reliable_timeouts().unwrap();
        assert_eq!(
            router.state.lock().end_to_end_reliable_tx.len(),
            1,
            "an Unordered one is dropped alone"
        );
        let exhausted = router.export_runtime_stats().reliable.exhausted;
        assert_eq!(
            exhausted,
            crate::diagnostics::ReliableExhaustionCounts {
                end_to_end_unordered: 9,
                ..Default::default()
            }
        );
        let taken = router.take_exhausted_reliable();
        assert_eq!(taken.len(), 8, "the most recent eight are kept");
        assert!(
            taken.iter().all(|e| e.end_to_end
                && !e.ordered
                && e.data_type == Some(ty)
                && ids[..9].contains(&e.packet_id)),
            "{taken:?}"
        );
        assert!(router.take_exhausted_reliable().is_empty());
    }
    /// End-to-end duplicates: a sender re-sends a reliable frame for up to its
    /// retry window (4.8 s at the GS). A copy that arrives after 64 other
    /// packets (the 16-entry recent-RX ring long rolled over) must not reach
    /// the application again, ordered or not; the receiver still ACKs it so
    /// the sender stops; a new frame from the same sender is delivered.
    #[test]
    fn late_reliable_duplicates_are_not_delivered_twice_but_are_acked() {
        crate::tests::ensure_common_test_schema();
        let ep = DataEndpoint::named("RADIO");
        for (name, mode) in [
            ("LATE_DUP_ORDERED", crate::ReliableMode::Ordered),
            ("LATE_DUP_UNORDERED", crate::ReliableMode::Unordered),
        ] {
            let ty = crate::config::register_data_type_with_description(
                name,
                "late duplicate",
                MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
                &[ep],
                mode,
                200,
            )
            .unwrap();
            let delivered = Arc::new(core::sync::atomic::AtomicUsize::new(0));
            let count = delivered.clone();
            let now = Arc::new(core::sync::atomic::AtomicU64::new(10_000));
            let clock = now.clone();
            let router = Router::new_with_clock(
                RouterConfig::new([EndpointHandler::new_packet_handler(
                    ep,
                    move |pkt: &Packet| {
                        if pkt.data_type() == ty {
                            count.fetch_add(1, Ordering::SeqCst);
                        }
                        Ok(())
                    },
                )])
                .with_sender("FC")
                // The FC firmware's ring (MAX_RECENT_RX_IDS = 16).
                .with_memory_config(
                    crate::config::RuntimeMemoryConfig::new(
                        crate::config::MAX_QUEUE_BUDGET,
                        16,
                        crate::config::STARTING_QUEUE_SIZE,
                        crate::config::QUEUE_GROW_STEP,
                    )
                    .unwrap(),
                )
                .unwrap(),
                Box::new(move || clock.load(Ordering::Relaxed)),
            );
            let acks = Arc::new(std::sync::Mutex::new(0usize));
            let seen = acks.clone();
            let side =
                router.add_side_packed("RADIO", move |bytes: &[u8]| -> TelemetryResult<()> {
                    if crate::wire_format::unpack_packet(bytes)
                        .is_ok_and(|p| p.data_type() == DataType::ReliableAck)
                    {
                        *seen.lock().unwrap() += 1;
                    }
                    Ok(())
                });
            let deploy =
                Packet::new(ty, &[ep], "GS", 1_767_225_600_000, Arc::<[u8]>::from([7u8])).unwrap();
            router.rx_from_side(&deploy, side).unwrap();
            let _ = router.process_all_queues();
            assert_eq!(delivered.load(Ordering::SeqCst), 1, "{name}");
            // 64 other reliable packets (like the repro's FLIGHT_BUZZER writes)
            // roll the recent-RX ring over many times.
            let other = crate::config::DataType::try_named("LATE_DUP_FILL").unwrap_or_else(|| {
                crate::config::register_data_type_with_description(
                    "LATE_DUP_FILL",
                    "telemetry",
                    MessageElement::Static(
                        1,
                        crate::MessageDataType::UInt8,
                        crate::MessageClass::Data,
                    ),
                    &[ep],
                    crate::ReliableMode::Unordered,
                    10,
                )
                .unwrap()
            });
            for i in 0..64u64 {
                now.fetch_add(20, Ordering::Relaxed);
                let pkt = Packet::new(
                    other,
                    &[ep],
                    "GS",
                    1_767_225_600_100 + i,
                    Arc::<[u8]>::from([i as u8]),
                )
                .unwrap();
                router.rx_from_side(&pkt, side).unwrap();
                let _ = router.process_all_queues();
            }
            // The sender's re-send, 1.3 s later, inside its retry window.
            let acks_before = *acks.lock().unwrap();
            router.rx_from_side(&deploy, side).unwrap();
            let _ = router.process_all_queues();
            assert_eq!(
                delivered.load(Ordering::SeqCst),
                1,
                "{name}: the late duplicate was delivered again"
            );
            assert!(
                *acks.lock().unwrap() > acks_before,
                "{name}: the duplicate is still acknowledged"
            );
            // A new frame from the same sender is delivered.
            let next =
                Packet::new(ty, &[ep], "GS", 1_767_225_601_500, Arc::<[u8]>::from([8u8])).unwrap();
            router.rx_from_side(&next, side).unwrap();
            let _ = router.process_all_queues();
            assert_eq!(
                delivered.load(Ordering::SeqCst),
                2,
                "{name}: a new frame is delivered"
            );
        }
    }

    /// A newer status superseding older pending ones (the boards' Abort
    /// push): completing the older sends works the same whether the type is
    /// Ordered or Unordered. Ordered releases the newer send at once;
    /// Unordered leaves the newer send pending and untouched. Either way the
    /// completed sends are gone and never retransmitted.
    #[test]
    fn completing_older_sends_supersedes_them_for_ordered_and_unordered_types() {
        crate::tests::ensure_common_test_schema();
        let ep = DataEndpoint::named("RADIO");
        for (name, mode) in [
            ("SUPERSEDE_ORDERED", crate::ReliableMode::Ordered),
            ("SUPERSEDE_UNORDERED", crate::ReliableMode::Unordered),
        ] {
            let ty = crate::config::register_data_type_with_description(
                name,
                "superseded by a newer send",
                MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
                &[ep],
                mode,
                200,
            )
            .unwrap();
            let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
            let clock = now.clone();
            let router = Router::new_with_clock(
                RouterConfig::new([]),
                Box::new(move || clock.load(Ordering::Relaxed)),
            );
            let item = |seq: u64| {
                RouterItem::Packet(
                    Packet::new(ty, &[ep], "SOURCE", seq, Arc::<[u8]>::from([seq as u8])).unwrap(),
                )
            };
            let ordered = mode == crate::ReliableMode::Ordered;
            // Two older sends and the newer one that supersedes them.
            for seq in 1..=3u64 {
                assert_eq!(
                    router
                        .register_end_to_end_reliable_tx(&item(seq), None)
                        .unwrap(),
                    !ordered || seq == 1,
                    "{name}: send {seq} goes out now unless it waits behind an older one"
                );
            }
            let ids: Vec<u64> = router
                .state
                .lock()
                .end_to_end_reliable_tx_order
                .iter()
                .copied()
                .collect();
            assert_eq!(ids.len(), 3, "{name}");
            let newest = ids[2];
            for &older in &ids[..2] {
                assert_eq!(router.complete_reliable(older), Ok(true), "{name}");
            }
            {
                let state = router.state.lock();
                assert_eq!(state.end_to_end_reliable_tx.len(), 1, "{name}");
                let sent = state
                    .end_to_end_reliable_tx
                    .get(&newest)
                    .expect("newer send stays pending");
                assert!(
                    !sent.waiting_for_predecessor,
                    "{name}: the newer send is free to go"
                );
            }
            for &older in &ids[..2] {
                assert_eq!(router.complete_reliable(older), Ok(false), "{name}");
            }
            // Retries continue only for the newer send.
            now.store(runtime_reliable_retransmit_ms(), Ordering::Relaxed);
            let _ = router.process_end_to_end_reliable_timeouts();
            let state = router.state.lock();
            assert!(
                state.end_to_end_reliable_tx.keys().all(|id| *id == newest),
                "{name}"
            );
        }
    }
    #[test]
    fn compact_reachability_survives_incomplete_detailed_topology() {
        crate::tests::ensure_common_test_schema();
        let router = Router::new(RouterConfig::new([]).with_sender("GB"));
        let endpoint = DataEndpoint::try_named("GROUND_STATION")
            .or_else(|| DataEndpoint::try_named("RADIO"))
            .unwrap();
        router.compact_summary_fixture(endpoint);
        let state = router.state.lock();
        let now = router.clock.now_ms();
        let advertised =
            router.advertised_discovery_endpoints_for_link_locked(&state, now, true, Some(1));
        assert!(
            advertised.contains(&endpoint),
            "compact subscriber route was lost at the bridge"
        );
        let reflected =
            router.advertised_discovery_endpoints_for_link_locked(&state, now, true, Some(0));
        assert!(
            !reflected.contains(&endpoint),
            "split horizon must still exclude ingress"
        );
        assert_eq!(
            router.advertised_discovery_timesync_sources_for_link_locked(&state, now, Some(1)),
            vec!["clock-behind-bridge".to_string()]
        );
        assert!(
            router
                .advertised_discovery_timesync_sources_for_link_locked(&state, now, Some(0))
                .is_empty()
        );
        assert!(
            !router
                .advertised_discovery_endpoints_for_link_locked(
                    &state,
                    now + DISCOVERY_ROUTE_TTL_MS + 1,
                    true,
                    Some(1)
                )
                .contains(&endpoint)
        );
        assert!(
            router
                .advertised_discovery_timesync_sources_for_link_locked(
                    &state,
                    now + DISCOVERY_ROUTE_TTL_MS + 1,
                    Some(1)
                )
                .is_empty()
        );
    }
}

use crate::config::RuntimeMemoryConfig;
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
use alloc::string::{String, ToString};

use crate::{OrdMap, OrdMap as RouterMap, OrdSet};

use alloc::{borrow::ToOwned, boxed::Box, collections::VecDeque, sync::Arc, vec, vec::Vec};
use core::cell::UnsafeCell;
use core::fmt;
use core::fmt::{Debug, Formatter};
use core::mem::size_of;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[cfg(feature = "std")]
use std::time::Instant;

mod addressing;
mod admission;
mod config;
mod construct;
mod discovery_announce;
mod discovery_keepalive;
mod discovery_learn;
mod discovery_snapshot;
mod discovery_state;
mod discovery_topology;
mod e2e_ack;
mod e2e_destinations;
mod forwarded_receipts;
mod handlers;
mod hop_offer;
mod ingress;
mod internal_packets;
mod isr_queue;
mod item_routing;
mod logging;
mod memory_stats;
mod network_time;
mod network_variables;
mod p2p;
mod p2p_api;
mod p2p_types;
mod plain_tx;
mod public_io;
mod queue_items;
mod queue_processing;
mod receipts;
mod reliable_state;
mod reliable_timeouts;
mod reliable_tx;
mod route_plan;
mod route_selection;
mod routing_api;
mod rx_dispatch;
mod rx_item;
mod rx_queue;
mod schema_sync;
mod services_state;
mod side_events;
mod side_frames;
mod side_rx_decode;
mod side_stats;
mod side_transport;
mod side_tx;
mod sides;
mod state;
mod state_fairness;
mod state_memory;
mod state_queues;
mod stats;
mod timesync_service;
mod tx_dispatch;
mod tx_retry;

use self::admission::*;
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

/// Logical side index (CAN, UART, RADIO, etc.)
pub type RouterSideId = usize;

const CONTROL_SLOW_LINK_CAPACITY_BPS: u64 = 512;
pub const IPV4_LIKE_COMPACT_HEADER_TARGET_BYTES: usize = 20;
pub const IPV6_LIKE_COMPACT_HEADER_TARGET_BYTES: usize = 40;
pub const DEFAULT_SIDE_TRANSPORT_TEMPLATE_LIMIT: usize = 64;
static ROUTER_INSTANCE_SEQ: AtomicU32 = AtomicU32::new(1);

#[cfg(test)]
mod chunk_assembly_memory_tests {
    use super::*;
    #[test]
    fn full_chunk_budget_reclaims_other_partial_transfers_before_active_schema() {
        let mut state = SideTransportState::default();
        for id in 1..=4 {
            let mut assembly = SideChunkAssembly {
                total: 28,
                last_seen_ms: id as u64,
                ..Default::default()
            };
            for index in 0..23 {
                assembly.insert(
                    index,
                    crate::shared_bytes::convert(Arc::<[u8]>::from([id as u8; 112])),
                );
            }
            state.rx_chunks.insert(id, assembly);
        }
        state.rx_chunks.get_mut(&1).unwrap().insert(
            23,
            crate::shared_bytes::convert(Arc::<[u8]>::from([1u8; 56])),
        );
        // 16192 + (56 + 64) = 16312 bytes, as in the Gateway capture.
        state.refresh_rx_chunk_bytes();
        SideChunkAssembly::make_room(
            &mut state.rx_chunks,
            &mut state.rx_chunk_bytes,
            4,
            23,
            28,
            112,
            16384,
        )
        .unwrap();
        assert!(!state.rx_chunks.contains_key(&1));
        assert_eq!(state.rx_chunks[&4].received_len(), 23);
        for index in 23..28 {
            state.refresh_rx_chunk_bytes();
            SideChunkAssembly::make_room(
                &mut state.rx_chunks,
                &mut state.rx_chunk_bytes,
                4,
                index,
                28,
                112,
                16384,
            )
            .unwrap();
            state.rx_chunks.get_mut(&4).unwrap().insert(
                index,
                crate::shared_bytes::convert(Arc::<[u8]>::from([4u8; 112])),
            );
        }
        assert_eq!(
            state.rx_chunks.remove(&4).unwrap().assemble().unwrap(),
            vec![4u8; 28 * 112]
        );
        assert!(
            state
                .rx_chunks
                .values()
                .flat_map(|a| a.received.iter().flatten())
                .map(|p| p.len() + 64)
                .sum::<usize>()
                <= 16384
        );
    }

    #[test]
    fn duplicate_chunk_keeps_partial_transfers_but_oversize_transfer_is_rejected() {
        let mut state = SideTransportState::default();
        let mut assembly = SideChunkAssembly {
            total: 2,
            ..Default::default()
        };
        assembly.insert(
            0,
            crate::shared_bytes::convert(Arc::<[u8]>::from([1u8; 112])),
        );
        state.rx_chunks.insert(1, assembly.clone());
        state.rx_chunks.insert(2, assembly);
        state.refresh_rx_chunk_bytes();
        SideChunkAssembly::make_room(
            &mut state.rx_chunks,
            &mut state.rx_chunk_bytes,
            1,
            0,
            2,
            112,
            352,
        )
        .unwrap();
        assert_eq!(state.rx_chunks.len(), 2);
        state.refresh_rx_chunk_bytes();
        assert!(
            SideChunkAssembly::make_room(
                &mut state.rx_chunks,
                &mut state.rx_chunk_bytes,
                1,
                1,
                2,
                400,
                352
            )
            .is_err()
        );
        assert!(!state.rx_chunks.contains_key(&1));
        assert!(state.rx_chunks.contains_key(&2));
    }

    #[test]
    fn schema_sized_reassembly_allocates_exactly_and_preserves_order() {
        let payload: Vec<u8> = (0..3652).map(|i| (i % 251) as u8).collect();
        let mut assembly = SideChunkAssembly {
            total: payload.len().div_ceil(56) as u16,
            ..Default::default()
        };
        for (index, chunk) in payload.chunks(56).enumerate().rev() {
            assembly.insert(
                index as u16,
                crate::shared_bytes::convert(Arc::<[u8]>::from(chunk)),
            );
        }
        assert_eq!(assembly.received_len(), usize::from(assembly.total));
        let out = assembly.assemble().unwrap();
        assert_eq!(out, payload);
        assert_eq!(
            out.capacity(),
            payload.len(),
            "do not double discovery reassembly capacity"
        );
    }
    #[test]
    fn incomplete_or_noncontiguous_chunks_are_rejected() {
        let mut assembly = SideChunkAssembly {
            total: 2,
            ..Default::default()
        };
        assembly.insert(0, crate::shared_bytes::convert(Arc::<[u8]>::from([1u8])));
        assert!(assembly.clone().assemble().is_err());
        assert!(
            assembly
                .insert_with(2, 0, || Arc::<[u8]>::from([2u8]))
                .is_err()
        );
        assert!(assembly.assemble().is_err());
    }
}

use crate::type_stats::TypeRuntimeStatsInner;

pub use crate::routing_config::SideOptions as RouterSideOptions;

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

#[cfg(all(test, feature = "std"))]
mod queued_schema_identity_tests {
    use super::*;

    fn catalog(timestamp: u64, byte: u8) -> Packet {
        Packet::new(
            crate::DataType::DiscoverySchema,
            &[DataEndpoint::Discovery],
            "SCHEMA_PEER",
            timestamp,
            crate::shared_bytes::convert(Arc::<[u8]>::from(vec![byte; 1024])),
        )
        .unwrap()
    }

    #[test]
    fn inline_and_large_typed_publications_share_headers_and_keep_le_bytes() {
        crate::tests::ensure_common_test_schema();
        let endpoint = DataEndpoint::named("SD_CARD");
        let ty = crate::config::register_data_type_with_description(
            "INLINE_TYPED_BOUNDARY",
            "",
            MessageElement::Dynamic(crate::MessageDataType::UInt32, crate::MessageClass::Data),
            &[endpoint],
            crate::ReliableMode::None,
            16,
        )
        .unwrap();
        let sender: Arc<str> = Arc::from("DAQ_SOURCE");
        let endpoints = message_meta(ty);
        for count in [
            0,
            1,
            crate::config::STACK_PAYLOAD_SIZE / 4,
            crate::config::STACK_PAYLOAD_SIZE / 4 + 1,
            64,
        ] {
            let values = (0..count)
                .map(|i| 0x1234_5678u32.wrapping_add(i as u32))
                .collect::<Vec<_>>();
            log_raw(sender.clone(), ty, &values, 42, |packet| {
                let bytes = values
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect::<Vec<_>>();
                assert_eq!(packet.payload(), bytes);
                assert_eq!(packet.sender().as_ptr(), sender.as_ptr());
                assert_eq!(
                    packet.endpoints().as_ptr(),
                    endpoints.endpoints_ref().as_ptr()
                );
                packet.validate().unwrap();
                Ok(())
            })
            .unwrap();
        }
        #[derive(Clone, Copy)]
        struct BadWidth;
        impl LeBytes for BadWidth {
            const WIDTH: usize = 0;
            fn write_le(self, _: &mut [u8]) {
                unreachable!()
            }
            fn from_le_slice(_: &[u8]) -> Self {
                Self
            }
        }
        assert!(matches!(
            log_raw(sender.clone(), ty, &[BadWidth], 42, |_| Ok(())),
            Err(TelemetryError::BadArg)
        ));
        #[derive(Clone, Copy)]
        struct HugeWidth;
        impl LeBytes for HugeWidth {
            const WIDTH: usize = usize::MAX;
            fn write_le(self, _: &mut [u8]) {
                unreachable!()
            }
            fn from_le_slice(_: &[u8]) -> Self {
                Self
            }
        }
        assert!(matches!(
            log_raw(sender, ty, &[HugeWidth, HugeWidth], 42, |_| Ok(())),
            Err(TelemetryError::PacketTooLarge(_))
        ));
    }

    #[test]
    fn queue_accounting_reports_live_cost_without_draining_or_pinning() {
        crate::tests::ensure_common_test_schema();
        let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 42u64));
        let packet = Packet::new(
            crate::DataType::named("IMU_DATA"),
            &[DataEndpoint::named("SD_CARD")],
            "SOURCE",
            1,
            crate::shared_bytes::convert(Arc::<[u8]>::from([0u8; 24])),
        )
        .unwrap();
        router.tx_queue(packet).unwrap();
        assert!(router.has_queued_work());
        let expected = router.memory_counters();
        let a = router.queue_counters();
        assert_eq!(a[0], 1);
        assert_eq!(a[1], 0);
        assert_eq!(a[2], 1);
        assert_eq!(a[3], expected[3]);
        assert_eq!(a[4], expected[4]);
        assert_eq!(a[5], crate::DataType::named("IMU_DATA").as_u32());
        assert_eq!(a[14], 42);
        assert_eq!(a[15], 0);
        assert_eq!(router.queue_counters(), a);
        assert_eq!(router.memory_counters(), expected);
        router.drain_queues_with_timeout(0).unwrap();
        let empty = router.queue_counters();
        assert_eq!(empty[2], 0);
        assert_eq!(empty[4], 0);
        assert_eq!(router.memory_counters()[4], 0);
        assert!(!router.has_queued_work());
    }

    #[test]
    fn repeated_schema_preserves_partial_transfer_but_updates_and_other_sides_do_not_coalesce() {
        let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0u64));
        let side = router.add_side_packed("A", |_| Ok(()));
        let other_side = router.add_side_packed("B", |_| Ok(()));
        let original = catalog(1, 42);
        let duplicate = catalog(2, 42);
        assert_ne!(original.packet_id(), duplicate.packet_id());
        let mut st = router.state.lock();
        st.transmit_queue.clear();
        let queued = |dst, pkt| TxQueued {
            disposable: TX_DISPOSABLE,
            item: RouterTxItem::ToSide {
                src: None,
                dst,
                data: RouterItem::Packet(pkt),
            },
            ignore_local: true,
            priority: 255,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: 0,
            deferred_since_ms: 0,
            retry_after_ms: 123,
        };
        st.push_transmit(queued(side, original.clone())).unwrap();
        st.push_transmit(queued(side, duplicate.clone())).unwrap();
        assert_eq!(st.transmit_queue.len(), 1);
        let pending = st.transmit_queue.iter().next().unwrap();
        assert_eq!(pending.retry_after_ms, 123);
        assert!(
            matches!(&pending.item, RouterTxItem::ToSide { data: RouterItem::Packet(pkt), .. }
            if pkt.packet_id() == original.packet_id())
        );
        st.push_transmit(queued(other_side, duplicate)).unwrap();
        assert_eq!(st.transmit_queue.len(), 2);
        let changed = catalog(3, 43);
        st.push_transmit(queued(side, changed.clone())).unwrap();
        assert_eq!(st.transmit_queue.len(), 2);
        assert!(st.transmit_queue.iter().any(|queued| matches!(&queued.item,
            RouterTxItem::ToSide { dst, data: RouterItem::Packet(pkt), .. }
            if *dst == side && pkt.packet_id() == changed.packet_id())));
    }

    #[test]
    fn repeated_announcements_complete_one_fragment_per_dispatch() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        let allowance = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(std::sync::Mutex::new(Vec::<Arc<[u8]>>::new()));
        let available = allowance.clone();
        let frames = accepted.clone();
        let node = Router::new_with_clock(RouterConfig::default(), Box::new(|| 1u64));
        let side = node.add_side_packed_with_options(
            "bounded CAN",
            move |bytes| {
                if available
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                        count.checked_sub(1)
                    })
                    .is_err()
                {
                    return Err(TelemetryError::Io("side tx busy"));
                }
                frames.lock().unwrap().push(Arc::<[u8]>::from(bytes));
                Ok(())
            },
            RouterSideOptions::default().with_small_packet_transport(128),
        );
        let handler = node.state.lock().sides[side]
            .as_ref()
            .unwrap()
            .tx_handler
            .clone();
        let mut complete = false;
        for timestamp in 1..100 {
            // Incompressible bytes ensure this really uses several chunks.
            let mut state = 0x517cc1b7u32;
            let payload: Vec<u8> = (0..3600)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    state as u8
                })
                .collect();
            let packet = Packet::new(
                crate::DataType::DiscoverySchema,
                &[crate::DataEndpoint::Discovery],
                "SCHEMA_PEER",
                timestamp,
                crate::shared_bytes::convert(Arc::<[u8]>::from(payload)),
            )
            .unwrap();
            node.state
                .lock()
                .push_transmit(TxQueued {
                    disposable: TX_DISPOSABLE,
                    item: RouterTxItem::ToSide {
                        src: None,
                        dst: side,
                        data: RouterItem::Packet(packet),
                    },
                    ignore_local: true,
                    priority: 255,
                    delivery_state: QueuedDelivery::Untracked,
                    accepted_type: 0,
                    deferred_since_ms: 0,
                    retry_after_ms: 0,
                })
                .unwrap();
            let data = match &node.state.lock().transmit_queue.iter().next().unwrap().item {
                RouterTxItem::ToSide { data, .. } => data.clone(),
                _ => panic!("unexpected item"),
            };
            allowance.store(1, Ordering::Relaxed);
            match node.call_side_tx_handler(side, &handler, &data, false) {
                Ok(()) => {
                    complete = true;
                    break;
                }
                Err(TelemetryError::Io(_)) => {}
                other => panic!("unexpected result: {other:?}"),
            }
        }
        assert!(
            complete,
            "new announcement timestamps must not replay the prefix forever"
        );
        let received = accepted.lock().unwrap();
        // One transfer ID and consecutive fragment indices prove prefix reuse
        // did not create incomplete transfers or duplicate accepted fragments.
        assert!(
            received.len() > 1,
            "fixture must exercise fragmentation, not a compressed single frame"
        );
        let parse = crate::side_transport::test_parse_chunk_frame;
        let (transfer_id, _, total, _) = parse(&received[0]).unwrap();
        assert_eq!(usize::from(total), received.len());
        for (index, frame) in received.iter().enumerate() {
            let (transfer, chunk_index, _, _) = parse(frame).unwrap();
            assert_eq!(transfer, transfer_id);
            assert_eq!(usize::from(chunk_index), index);
        }
    }
    #[test]
    fn schema_receipt_resolves_assigned_numeric_address_without_adding_peers() {
        let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0u64));
        let side = router.add_side_packed("A", |_| Ok(()));
        let assigned = 0x1234u32;
        assert_ne!(sender_address_u32("SCHEMA_PEER"), assigned);
        {
            let mut st = router.state.lock();
            st.discovery_routes
                .entry(side)
                .or_default()
                .announcers
                .insert(
                    "SCHEMA_PEER".into(),
                    Box::new(DiscoverySenderState {
                        advertised_address: Some(assigned),
                        ..DiscoverySenderState::default()
                    }),
                );
        }
        router.note_schema_received(side, "@addr:4660");
        router.note_schema_received(side, "@addr:4661");
        let st = router.state.lock();
        let peers = &st.discovery_routes.get(&side).unwrap().announcers;
        assert_eq!(peers.len(), 1);
        assert!(peers["SCHEMA_PEER"].has_schema);
    }
    #[test]
    fn busy_handler_returns_after_one_attempt_and_other_errors_keep_retry_budget() {
        let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0u64));
        let attempts = core::cell::Cell::new(0);
        let result: Result<((), usize), _> = router.retry_with_attempts(8, &|| {
            attempts.set(attempts.get() + 1);
            Err(TelemetryError::Io("side tx busy"))
        });
        assert!(matches!(
            result,
            Err((TelemetryError::Io("side tx busy"), 1))
        ));
        assert_eq!(attempts.get(), 1);
        attempts.set(0);
        let result: Result<((), usize), _> = router.retry_with_attempts(3, &|| {
            attempts.set(attempts.get() + 1);
            Err(TelemetryError::Io("permanent handler failure"))
        });
        assert!(matches!(
            result,
            Err((TelemetryError::Io("permanent handler failure"), 3))
        ));
        assert_eq!(attempts.get(), 3);
    }
    #[test]
    fn rejected_first_template_frame_is_retried_self_describing() {
        crate::tests::ensure_common_test_schema();
        let ty = crate::config::register_data_type_with_description(
            "ROUTER_BUSY_FIRST_TEMPLATE",
            "",
            crate::MessageElement::Static(
                1,
                crate::MessageDataType::UInt8,
                crate::MessageClass::Data,
            ),
            &[crate::DataEndpoint::named("RADIO")],
            crate::ReliableMode::None,
            1,
        )
        .unwrap();
        let tx = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0u64));
        let rx = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0u64));
        let opts = RouterSideOptions::default()
            .with_small_packet_transport(0)
            .with_point_to_point();
        let a = tx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
        let b = rx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
        let packet = Packet::new(
            ty,
            &[crate::DataEndpoint::named("RADIO")],
            "BUSY_PEER",
            1,
            crate::shared_bytes::convert(Arc::<[u8]>::from([42u8])),
        )
        .unwrap();
        let raw = wire_format::pack_packet(&packet);
        // No byte of the dictionary bootstrap reaches the receiver.
        let first = tx
            .encode_side_transport_frames(
                a,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap();
        assert!(
            tx.send_side_frames_resumable(a, first, |_| Err(TelemetryError::Io("side tx busy")))
                .is_err()
        );
        let retry = tx
            .encode_side_transport_frames(
                a,
                opts.clone(),
                crate::shared_bytes::convert(raw.clone()),
            )
            .unwrap();
        let mut received = None;
        tx.send_side_frames_resumable(a, retry, |frame| {
            assert_eq!(
                frame[0], SIDE_TRANSPORT_KIND_FULL,
                "retry requires the unaccepted dictionary bootstrap"
            );
            received = rx.decode_side_transport_frame(b, frame)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(received, Some(crate::shared_bytes::convert(raw.clone())));
        // Compression resumes once a full frame has actually been accepted.
        let next = tx
            .encode_side_transport_frames(a, opts, crate::shared_bytes::convert(raw.clone()))
            .unwrap();
        tx.send_side_frames_resumable(a, next, |frame| {
            assert_eq!(frame[0] & 0xFC, SIDE_TRANSPORT_KIND_COMPACT);
            assert_eq!(
                rx.decode_side_transport_frame(b, frame)?,
                Some(crate::shared_bytes::convert(raw.clone()))
            );
            Ok(())
        })
        .unwrap();
    }
    #[test]
    fn already_queued_receipt_precedes_ordered_retry_exhaustion() {
        crate::tests::ensure_common_test_schema();
        let ep = DataEndpoint::named("RADIO");
        let ty = crate::config::register_data_type_with_description(
            "QUEUED_RECEIPT_DEADLINE",
            "",
            MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
            &[ep],
            crate::ReliableMode::Ordered,
            1,
        )
        .unwrap();
        for isr in [false, true] {
            let now = Arc::new(core::sync::atomic::AtomicU64::new(0));
            let clock = now.clone();
            let router = Router::new_with_clock(
                RouterConfig::new([]).with_hostname("FC"),
                Box::new(move || clock.load(Ordering::Relaxed)),
            );
            let side = router.add_side_packed("CAN", |_| Ok(()));
            let packet = Packet::new(ty, &[ep], "FC", 1, Arc::<[u8]>::from([42u8])).unwrap();
            let id = packet.packet_id();
            let owner = Router::sender_hash("GS");
            let mut destinations = OrdMap::new();
            destinations.insert(owner, side);
            router.state.lock().end_to_end_reliable_tx.insert(
                id,
                EndToEndReliableSent {
                    #[cfg(feature = "std")]
                    completion_epoch: 0,
                    #[cfg(feature = "std")]
                    pending_type: ty.as_u32(),
                    ordered_type: Some(ty.as_u32()),
                    waiting_for_predecessor: false,
                    data: RouterItem::Packet(packet),
                    pending_destinations: destinations,
                    tracked_destinations: true,
                    last_send_ms: 0,
                    retries: runtime_reliable_max_retries(),
                    queued: false,
                }
                .try_box()
                .unwrap(),
            );
            let snapshot = router.export_reliable_pending_stats();
            assert_eq!(snapshot.len(), 1);
            assert_eq!(snapshot[0].packet_id, id);
            assert_eq!(snapshot[0].data_type, ty);
            assert_eq!(snapshot[0].pending_destinations, vec![owner]);
            assert_eq!(snapshot[0].retries, runtime_reliable_max_retries());
            assert!(!snapshot[0].queued);
            assert!(!snapshot[0].waiting_for_predecessor);
            let ack = Packet::new_with_wire_contract(
                DataType::ReliableAck,
                message_meta(DataType::ReliableAck).endpoints_ref(),
                "E2EACK:GS",
                1,
                1,
                Arc::<[u8]>::from(id.to_le_bytes()),
                None,
                Arc::from([owner, Router::sender_hash("FC")]),
            )
            .unwrap();
            let packed = wire_format::pack_packet(&ack);
            if isr {
                router.rx_packed_queue_from_side_isr(&packed, side).unwrap();
            } else {
                router.rx_packed_queue_from_side(&packed, side).unwrap();
            }
            now.store(runtime_reliable_retransmit_ms(), Ordering::Relaxed);
            router
                .drain_queues_with_timeout(1)
                .expect("a received ACK must be processed before cancelling its ordered delivery");
            assert!(!router.state.lock().end_to_end_reliable_tx.contains_key(&id));
            assert!(router.export_reliable_pending_stats().is_empty());
        }
    }
    #[test]
    fn embedded_gateway_receipt_with_numeric_sender_clears_host_pending_owner() {
        crate::tests::ensure_common_test_schema();
        // Captured after the actual gateway UART and Pico mailbox. The owner
        // hash is carried in the contract, because the ACK sender is numeric.
        // (Re-encoded in the SEDSnet 7 layout by tools/wire_v6_to_v7.py.)
        let bytes = [
            0x0c, 0x01, 0xb4, 0xe6, 0xdd, 0x94, 0x07, 0x14, 0x03, 0x44, 0x02, 0x02, 0x06, 0x25,
            0xd2, 0x59, 0x1b, 0xbb, 0xfc, 0xa7, 0x5f, 0x43, 0x92, 0x9e, 0x12, 0xbb, 0xfc, 0xa7,
            0xd4, 0xe5, 0xea, 0xb6, 0xb7, 0x33, 0xff, 0x90, 0x02, 0x26, 0xa2, 0xa0, 0xbe, 0x39,
            0x65, 0xe2, 0xd8, 0x31, 0xd8, 0x14, 0xfc,
        ];
        let ack = wire_format::unpack_packet(&bytes).unwrap();
        let owner = Router::sender_hash("GB");
        assert_eq!(Router::end_to_end_ack_sender_hash(&ack), Some(owner));
        let id = Router::decode_end_to_end_reliable_ack(ack.payload()).unwrap();
        let router = Router::new(RouterConfig::new([]).with_hostname("GS"));
        let side = router.add_side_packed("Pico", |_| Ok(()));
        let data = ack.clone();
        router.state.lock().end_to_end_reliable_tx.insert(
            id,
            EndToEndReliableSent {
                #[cfg(feature = "std")]
                completion_epoch: 0,
                #[cfg(feature = "std")]
                pending_type: data.data_type().as_u32(),
                ordered_type: None,
                waiting_for_predecessor: false,
                data: RouterItem::Packet(data),
                pending_destinations: OrdMap::from([(owner, side)]),
                tracked_destinations: true,
                last_send_ms: 0,
                retries: 0,
                queued: false,
            }
            .try_box()
            .unwrap(),
        );
        router.rx_packed_queue_from_side(&bytes, side).unwrap();
        router.drain_queues_with_timeout(1).unwrap();
        assert!(router.export_reliable_pending_stats().is_empty());
    }

    #[test]
    fn frozen_delivery_contract_bypasses_dictionary_even_for_best_effort_schema() {
        crate::tests::ensure_common_test_schema();
        let ep = DataEndpoint::named("RADIO");
        let ty = crate::config::register_data_type_with_description(
            "MANAGED_CONTROL_WITH_FROZEN_OWNERS",
            "",
            MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
            &[ep],
            crate::ReliableMode::None,
            16,
        )
        .unwrap();
        let router = Router::new(RouterConfig::new([]).with_hostname("GS"));
        let opts = RouterSideOptions::default().with_template_transport();
        let side = router.add_side_packed_with_options("radio", |_| Ok(()), opts.clone());
        let packet = Packet::new_with_wire_contract(
            ty,
            &[ep],
            "GS",
            1,
            1,
            Arc::<[u8]>::from([1u8]),
            None,
            Arc::from([Router::sender_hash("RF")]),
        )
        .unwrap();
        let raw = wire_format::pack_packet(&packet);
        assert_eq!(
            router
                .item_service_priority(&RouterItem::Packet(packet.clone()))
                .unwrap(),
            254
        );
        assert_eq!(
            router
                .item_service_priority(&RouterItem::Packed(crate::shared_bytes::convert(
                    raw.clone()
                )))
                .unwrap(),
            254
        );
        assert!(
            !wire_format::peek_routing_frame_info_unchecked(&raw)
                .unwrap()
                .envelope
                .is_reliable
        );
        for _ in 0..3 {
            let frames = router
                .encode_side_transport_frames(
                    side,
                    opts.clone(),
                    crate::shared_bytes::convert(raw.clone()),
                )
                .unwrap();
            let mut count = 0;
            router
                .send_side_frames_resumable(side, frames, |bytes| {
                    assert_eq!(
                        bytes,
                        raw.as_ref(),
                        "delivery contract must remain independently decodable"
                    );
                    count += 1;
                    Ok(())
                })
                .unwrap();
            assert_eq!(count, 1);
        }
    }

    #[test]
    fn managed_receive_queues_keep_service_priority_with_low_schema_priority() {
        crate::tests::ensure_common_test_schema();
        let ep = DataEndpoint::named("RADIO");
        let ty = crate::config::register_data_type_with_description(
            "MANAGED_RX_SERVICE_PRIORITY",
            "",
            MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
            &[ep],
            crate::ReliableMode::None,
            16,
        )
        .unwrap();
        let router = Router::new(RouterConfig::new([]).with_hostname("RF"));
        router
            .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
            .unwrap();
        let side = router.add_side_packed("radio", |_| Ok(()));
        router.clear_queues();
        let packet = Packet::new(ty, &[ep], "GS", 1, Arc::<[u8]>::from([1])).unwrap();
        let wire = wire_format::pack_packet(&packet);
        router.rx_queue(packet.clone()).unwrap();
        router.rx_queue_from_side(packet.clone(), side).unwrap();
        router.rx_packed_queue(&wire).unwrap();
        router.rx_packed_queue_from_side(&wire, side).unwrap();
        for _ in 0..4 {
            let queued = router
                .pop_next_queued_control_rx_item()
                .unwrap()
                .expect("registered managed controls must precede queued bulk work");
            assert_eq!(
                queued.priority,
                crate::transport_priority(DataType::ManagedVariableValue)
            );
        }
        assert!(router.pop_next_queued_control_rx_item().unwrap().is_none());
    }

    #[test]
    fn managed_value_keeps_service_priority_after_side_backpressure() {
        crate::tests::ensure_common_test_schema();
        let ep = DataEndpoint::named("RADIO");
        let ty = crate::config::register_data_type_with_description(
            "MANAGED_RETRY_SERVICE_PRIORITY",
            "",
            MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
            &[ep],
            crate::ReliableMode::None,
            16,
        )
        .unwrap();
        let router = Router::new(RouterConfig::new([]).with_hostname("GS"));
        router
            .enable_network_variable(ty, NetworkVariablePermissions::READ_WRITE)
            .unwrap();
        let side = router.add_side_packed("radio", |_| Err(TelemetryError::Io("side tx busy")));
        let packet = Packet::new(ty, &[ep], "GS", 1, Arc::<[u8]>::from([1])).unwrap();
        let item = RouterItem::Packet(packet);
        for queued in [
            RouterTxItem::Broadcast(item.clone()),
            RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: item.clone(),
            },
        ] {
            router.tx_queue_item_for_retry(queued, true).unwrap();
            let queued = router.state.lock().transmit_queue.pop_front().unwrap();
            assert_eq!(
                queued.priority,
                crate::transport_priority(DataType::ManagedVariableValue),
                "a busy side must not demote managed controls to bulk application priority"
            );
            assert!(queued.retry_after_ms > 0);
        }
    }
    #[test]
    fn receipt_budget_does_not_starve_transmit() {
        use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        crate::tests::ensure_common_test_schema();
        let now = Arc::new(AtomicU64::new(0));
        let clock = now.clone();
        let count = Arc::new(AtomicUsize::new(0));
        let accepted = count.clone();
        let node = Router::new_with_clock(
            RouterConfig::default(),
            Box::new(move || clock.fetch_add(1, Ordering::Relaxed)),
        );
        let side = node.add_side_packed("wire", move |_| {
            accepted.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });
        node.clear_queues();
        let packet = Packet::new(
            crate::DataType::ReliableAck,
            &[crate::DataEndpoint::TelemetryError],
            "E2EACK:PEER",
            1,
            Arc::<[u8]>::from([0u8; 8]),
        )
        .unwrap();
        node.state
            .lock()
            .push_transmit(TxQueued {
                disposable: TX_DISPOSABLE,
                item: RouterTxItem::ToSide {
                    src: None,
                    dst: side,
                    data: RouterItem::Packet(packet.clone()),
                },
                ignore_local: true,
                priority: 250,
                delivery_state: QueuedDelivery::Untracked,
                accepted_type: 0,
                deferred_since_ms: 0,
                retry_after_ms: 0,
            })
            .unwrap();
        node.rx_packed_queue_from_side(
            &wire_format::pack_packet(
                &Packet::new(
                    crate::DataType::ReliableAck,
                    &[crate::DataEndpoint::TelemetryError],
                    "RX_PEER",
                    2,
                    Arc::<[u8]>::from([0u8; 8]),
                )
                .unwrap(),
            ),
            side,
        )
        .unwrap();
        node.drain_queues_with_timeout(1).unwrap();
        assert_eq!(
            count.load(Ordering::Relaxed),
            1,
            "control RX exhausting its cooperative budget must still allow one queued TX"
        );
    }
    #[test]
    fn receipt_budget_does_not_starve_bulk_transmit() {
        use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        crate::tests::ensure_common_test_schema();
        let now = Arc::new(AtomicU64::new(0));
        let clock = now.clone();
        let count = Arc::new(AtomicUsize::new(0));
        let accepted = count.clone();
        let node = Router::new_with_clock(
            RouterConfig::default(),
            Box::new(move || clock.fetch_add(1, Ordering::Relaxed)),
        );
        let side = node.add_side_packed("wire", move |_| {
            accepted.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });
        node.clear_queues();
        let packet = Packet::new(
            crate::DataType::ReliableAck,
            &[crate::DataEndpoint::TelemetryError],
            "E2EACK:PEER",
            1,
            Arc::<[u8]>::from([0u8; 8]),
        )
        .unwrap();
        node.state
            .lock()
            .push_transmit(TxQueued {
                disposable: TX_DISPOSABLE,
                item: RouterTxItem::ToSide {
                    src: None,
                    dst: side,
                    data: RouterItem::Packet(packet.clone()),
                },
                ignore_local: true,
                priority: 1,
                delivery_state: QueuedDelivery::Untracked,
                accepted_type: 0,
                deferred_since_ms: 0,
                retry_after_ms: 0,
            })
            .unwrap();
        node.rx_packed_queue_from_side(
            &wire_format::pack_packet(
                &Packet::new(
                    crate::DataType::ReliableAck,
                    &[crate::DataEndpoint::TelemetryError],
                    "RX_PEER",
                    2,
                    Arc::<[u8]>::from([0u8; 8]),
                )
                .unwrap(),
            ),
            side,
        )
        .unwrap();
        node.process_all_queues_with_timeout_impl(1).unwrap();
        assert_eq!(
            count.load(Ordering::Relaxed),
            1,
            "control RX exhausting its cooperative budget must still allow one queued bulk TX"
        );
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
#[cfg(all(test, feature = "std"))]
#[allow(clippy::duplicate_mod)]
#[path = "tests/untemplated_transport.rs"]
mod untemplated_transport_tests;

#[cfg(all(test, feature = "std"))]
mod queued_producer_maintenance_tests {
    use super::*;
    #[test]
    fn queued_publication_defers_discovery_to_worker_maintenance() {
        crate::tests::ensure_common_test_schema();
        let ty = DataType::named("GPS_DATA");
        for variant in 0..4 {
            let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
            let output = sent.clone();
            let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
            router.add_side_packed("wire", move |bytes| {
                output
                    .lock()
                    .unwrap()
                    .push(wire_format::unpack_packet(bytes)?.data_type());
                Ok(())
            });
            router.clear_queues();
            let packet =
                Packet::from_f32_slice(ty, &[1.0, 2.0, 3.0], message_meta(ty).endpoints_ref(), 42)
                    .unwrap();
            match variant {
                0 => router.tx_queue(packet).unwrap(),
                1 => router
                    .tx_packed_queue(wire_format::pack_packet(&packet))
                    .unwrap(),
                2 => router.log_queue(ty, &[1.0f32, 2.0, 3.0]).unwrap(),
                _ => router.log_queue_ts(ty, 42, &[1.0f32, 2.0, 3.0]).unwrap(),
            }
            assert!(
                sent.lock().unwrap().is_empty(),
                "producer invoked a transport"
            );
            assert_eq!(
                router.state.lock().transmit_queue.len(),
                1,
                "queued API performed discovery on the producer stack (variant {variant})"
            );
            router.periodic(0).unwrap();
            let sent = sent.lock().unwrap();
            assert!(sent.contains(&ty));
            assert!(
                sent.iter().copied().any(discovery::is_discovery_type),
                "worker maintenance must still announce the board"
            );
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod bounded_fair_queue_tests {
    use super::*;
    #[test]
    fn small_canonical_reports_survive_fast_senders_fixed_ring_bursts() {
        let ep = crate::config::register_endpoint("ROUTER_SMALL_QUEUE_DEST", false).unwrap();
        let ty = crate::config::register_data_type_with_description(
            "ROUTER_SMALL_QUEUE_REPORT",
            "",
            crate::MessageElement::Static(
                4,
                crate::MessageDataType::UInt8,
                crate::MessageClass::Data,
            ),
            &[ep],
            crate::ReliableMode::None,
            0,
        )
        .unwrap();
        for tx in [false, true] {
            for slow_last in [false, true] {
                let node = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
                let make = |sender| {
                    RouterItem::Packed(crate::shared_bytes::convert(wire_format::pack_packet(
                        &Packet::new(ty, &[ep], sender, 1, Arc::<[u8]>::from([1; 4])).unwrap(),
                    )))
                };
                let rx = |data| RouterRxItem {
                    src: None,
                    data,
                    priority: 0,
                };
                let tx_item = |data| TxQueued {
                    disposable: TX_DISPOSABLE,
                    item: RouterTxItem::Broadcast(data),
                    ignore_local: true,
                    priority: 0,
                    delivery_state: QueuedDelivery::Untracked,
                    accepted_type: 0,
                    deferred_since_ms: 0,
                    retry_after_ms: 0,
                };
                let mut st = node.state.lock();
                st.memory.max_queue_budget = usize::MAX;
                if tx {
                    st.transmit_queue = BoundedDeque::new(8192, 3 * size_of::<TxQueued>(), 1.0);
                } else {
                    st.received_queue = BoundedDeque::new(8192, 3 * size_of::<RouterRxItem>(), 1.0);
                }
                let order = if slow_last {
                    ["FAST", "FAST", "SLOW"]
                } else {
                    ["SLOW", "FAST", "FAST"]
                };
                for sender in order.into_iter().chain(core::iter::repeat_n("FAST", 32)) {
                    if tx {
                        st.push_transmit(tx_item(make(sender))).unwrap();
                    } else {
                        st.push_received(rx(make(sender))).unwrap();
                    }
                }
                let slow = wire_format::source_address_for_sender("SLOW");
                let retained = if tx {
                    st.transmit_queue
                        .iter()
                        .any(|item| RouterInner::tx_bulk_owner(item) == Some(slow))
                } else {
                    st.received_queue.iter().any(|item| {
                        RouterInner::fair_bulk_owner(&item.data, item.priority) == Some(slow)
                    })
                };
                assert!(
                    retained,
                    "small report was displaced: tx={tx}, slow_last={slow_last}"
                );
            }
        }
    }

    #[test]
    fn slow_stream_survives_same_board_fast_stream_bursts() {
        let ep = crate::config::register_endpoint("ROUTER_STREAM_QUEUE_DEST", false).unwrap();
        let ty = crate::config::register_data_type_with_description(
            "ROUTER_STREAM_QUEUE_FAST",
            "",
            crate::MessageElement::Static(
                64,
                crate::MessageDataType::UInt8,
                crate::MessageClass::Data,
            ),
            &[ep],
            crate::ReliableMode::None,
            0,
        )
        .unwrap();
        let slow_ty = crate::config::register_data_type_with_description(
            "ROUTER_STREAM_QUEUE_SLOW",
            "",
            crate::MessageElement::Static(
                64,
                crate::MessageDataType::UInt8,
                crate::MessageClass::Data,
            ),
            &[ep],
            crate::ReliableMode::None,
            0,
        )
        .unwrap();
        for mode in 0..3 {
            for tx in [false, true] {
                for slow_last in [false, true] {
                    let node = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
                    let make = |sender| {
                        let packet = Packet::new(
                            if sender == "SLOW" { slow_ty } else { ty },
                            &[ep],
                            "SAME_BOARD",
                            1,
                            Arc::<[u8]>::from([1; 64]),
                        )
                        .unwrap();
                        if mode == 1 {
                            RouterItem::Packet(packet)
                        } else {
                            RouterItem::Packed(crate::shared_bytes::convert(
                                wire_format::pack_packet(&packet),
                            ))
                        }
                    };
                    let rx = |data| RouterRxItem {
                        src: None,
                        data,
                        priority: 0,
                    };
                    let tx_item = |data| TxQueued {
                        disposable: TX_DISPOSABLE,
                        item: RouterTxItem::Broadcast(data),
                        ignore_local: true,
                        priority: 0,
                        delivery_state: QueuedDelivery::Untracked,
                        accepted_type: 0,
                        deferred_since_ms: 0,
                        retry_after_ms: 0,
                    };
                    let mut st = node.state.lock();
                    st.memory.max_queue_budget = usize::MAX;
                    if mode == 0 {
                        if tx {
                            st.transmit_queue =
                                BoundedDeque::new(8192, 3 * size_of::<TxQueued>(), 1.0);
                        } else {
                            st.received_queue =
                                BoundedDeque::new(8192, 3 * size_of::<RouterRxItem>(), 1.0);
                        }
                    } else if mode == 1 {
                        let cost = if tx {
                            tx_item(make("SLOW")).byte_cost()
                                + 2 * tx_item(make("FAST")).byte_cost()
                        } else {
                            rx(make("SLOW")).byte_cost() + 2 * rx(make("FAST")).byte_cost()
                        };
                        if tx {
                            st.transmit_queue = BoundedDeque::new(cost, cost, 2.0);
                        } else {
                            st.received_queue = BoundedDeque::new(cost, cost, 2.0);
                        }
                    }
                    let order = if slow_last {
                        ["FAST", "FAST", "SLOW"]
                    } else {
                        ["SLOW", "FAST", "FAST"]
                    };
                    for (index, sender) in order
                        .into_iter()
                        .chain(core::iter::repeat_n("FAST", 32))
                        .enumerate()
                    {
                        if mode == 2 && index == 3 {
                            st.memory.max_queue_budget = st.shared_queue_bytes_used();
                        }
                        if tx {
                            st.push_transmit(tx_item(make(sender))).unwrap();
                        } else {
                            st.push_received(rx(make(sender))).unwrap();
                        }
                    }
                    let is_slow = |data: &RouterItem| match data {
                        RouterItem::Packet(p) => p.data_type() == slow_ty,
                        RouterItem::Packed(b) => {
                            wire_format::scheduling_type(b.as_ref()) == Some(slow_ty)
                        }
                    };
                    let retained = if tx {
                        st.transmit_queue.iter().any(|item| {
                            let data = match &item.item {
                                RouterTxItem::Broadcast(data)
                                | RouterTxItem::ToSide { data, .. } => data,
                                _ => return false,
                            };
                            is_slow(data)
                        })
                    } else {
                        st.received_queue.iter().any(|item| is_slow(&item.data))
                    };
                    assert!(
                        retained,
                        "slow stream displaced: mode={mode}, tx={tx}, slow_last={slow_last}"
                    );
                }
            }
        }
    }

    #[test]
    fn fast_producer_preserves_slow_reports_at_each_queue_boundary() {
        let ep = crate::config::register_endpoint("QUEUE_FAIR_DEST", false).unwrap();
        let ty = crate::config::register_data_type_with_description(
            "QUEUE_FAIR_REPORT",
            "",
            MessageElement::Static(64, crate::MessageDataType::UInt8, crate::MessageClass::Data),
            &[ep],
            crate::ReliableMode::None,
            0,
        )
        .unwrap();
        for mode in 0..3 {
            for tx in [false, true] {
                for slow_last in [false, true] {
                    for next_sender in ["FAST", "NEW_SLOW"] {
                        let router =
                            Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
                        let make = |sender| {
                            RouterItem::Packet(
                                Packet::new(ty, &[ep], sender, 1, Arc::<[u8]>::from([1; 64]))
                                    .unwrap(),
                            )
                        };
                        let rx = |data| RouterRxItem {
                            src: None,
                            data,
                            priority: 0,
                        };
                        let tx_item = |data| TxQueued {
                            disposable: TX_DISPOSABLE,
                            item: RouterTxItem::Broadcast(data),
                            ignore_local: true,
                            priority: 0,
                            delivery_state: QueuedDelivery::Untracked,
                            accepted_type: 0,
                            deferred_since_ms: 0,
                            retry_after_ms: 0,
                        };
                        let order = if slow_last {
                            ["FAST", "FAST", "SLOW"]
                        } else {
                            ["SLOW", "FAST", "FAST"]
                        };
                        let mut st = router.state.lock();
                        st.memory.max_queue_budget = usize::MAX;
                        let cost = if tx {
                            order.iter().map(|s| tx_item(make(s)).byte_cost()).sum()
                        } else {
                            order.iter().map(|s| rx(make(s)).byte_cost()).sum()
                        };
                        if mode == 0 {
                            if tx {
                                st.transmit_queue = BoundedDeque::new(cost, cost, 2.0);
                            } else {
                                st.received_queue = BoundedDeque::new(cost, cost, 2.0);
                            }
                        } else if mode == 1 {
                            if tx {
                                st.transmit_queue =
                                    BoundedDeque::new(cost * 10, 3 * size_of::<TxQueued>(), 1.0);
                            } else {
                                st.received_queue = BoundedDeque::new(
                                    cost * 10,
                                    3 * size_of::<RouterRxItem>(),
                                    1.0,
                                );
                            }
                        }
                        for sender in order {
                            if tx {
                                st.push_transmit(tx_item(make(sender))).unwrap();
                            } else {
                                st.push_received(rx(make(sender))).unwrap();
                            }
                        }
                        if mode == 2 {
                            st.memory.max_queue_budget = st.shared_queue_bytes_used();
                        }
                        if tx {
                            st.push_transmit(tx_item(make(next_sender))).unwrap_or_else(|error| panic!("admit error {error:?}: mode={mode} tx={tx} slow_last={slow_last} incoming={next_sender}"));
                        } else {
                            st.push_received(rx(make(next_sender))).unwrap_or_else(|error| panic!("admit error {error:?}: mode={mode} tx={tx} slow_last={slow_last} incoming={next_sender}"));
                        }
                        let slow = wire_format::source_address_for_sender("SLOW");
                        let retained = if tx {
                            st.transmit_queue
                                .iter()
                                .any(|item| RouterInner::tx_bulk_owner(item) == Some(slow))
                        } else {
                            st.received_queue.iter().any(|item| {
                                RouterInner::fair_bulk_owner(&item.data, item.priority)
                                    == Some(slow)
                            })
                        };
                        assert!(
                            retained,
                            "slow report evicted: mode={mode} tx={tx} slow_last={slow_last} incoming={next_sender}"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[test]
fn cow_discovery_rejected_growth_keeps_original_graph_and_routes() {
    crate::tests::ensure_common_test_schema();
    let node = Router::new_with_clock(RouterConfig::default().with_sender("GB"), Box::new(|| 0));
    let side = node.add_side_packed("can", |_| Ok(()));
    let baseline = discovery::build_discovery_topology(
        "PEER",
        0,
        &[TopologyBoardNode {
            sender_id: "PEER".into(),
            reachable_endpoints: Vec::new(),
            reachable_timesync_sources: Vec::new(),
            connections: Vec::new(),
        }],
    )
    .unwrap();
    node.rx_from_side(&baseline, side).unwrap();
    node.process_all_queues().unwrap();
    node.clear_queues();
    let before = node.export_topology();
    let original = {
        let mut st = node.state.lock();
        let graph = st.discovery_routes[&side].announcers["PEER"]
            .topology_boards
            .clone();
        st.memory.max_queue_budget = st.shared_queue_bytes_used();
        graph
    };
    let update = discovery::build_discovery_topology_delta(
        "PEER",
        1,
        &[TopologyBoardNode {
            sender_id: "PEER".into(),
            reachable_endpoints: Vec::new(),
            reachable_timesync_sources: vec!["NEW_CLOCK".into()],
            connections: vec!["NEW_NEIGHBOR".into()],
        }],
        &[],
    )
    .unwrap();
    assert!(
        node.rx_from_side(&update, side)
            .and_then(|_| node.process_all_queues())
            .is_err(),
        "growth must fail when no queue budget can be reclaimed"
    );
    assert_eq!(node.export_topology().routes, before.routes);
    let st = node.state.lock();
    assert!(Arc::ptr_eq(
        &original,
        &st.discovery_routes[&side].announcers["PEER"].topology_boards
    ));
    assert!(original[0].connections.is_empty());
    assert!(original[0].reachable_timesync_sources.is_empty());
}

#[cfg(all(test, feature = "std"))]
mod bounded_rx_priority_tests {
    use super::*;
    #[test]
    fn retained_slow_report_cannot_starve_behind_continuous_fast_data() {
        let ep =
            crate::config::register_endpoint("RouterRxItem_FAIR_EP_RouterInner", false).unwrap();
        let ty = crate::config::register_data_type_with_description(
            "RouterRxItem_FAIR_DATA_RouterInner",
            "",
            crate::MessageElement::Static(
                1,
                crate::MessageDataType::Float32,
                crate::MessageClass::Data,
            ),
            &[ep],
            crate::ReliableMode::None,
            0,
        )
        .unwrap();
        let node = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
        let mut st = node.state.lock();
        st.memory.max_queue_budget = 65536;
        st.received_queue = BoundedDeque::new(32768, 16 * size_of::<RouterRxItem>(), 1.0);
        let make = |sender: &str, stamp, priority| {
            let packet = Packet::new(ty, &[ep], sender, stamp, Arc::<[u8]>::from([0; 4])).unwrap();
            RouterRxItem {
                src: None,
                data: RouterItem::Packet(packet),
                priority,
            }
        };
        st.push_received(make("VALVE", 0, 0)).unwrap();
        let mut delivered = false;
        for tick in 1..=32u64 {
            for index in 0..3 {
                st.push_received(make("DAQ", tick * 3 + index, 16)).unwrap();
            }
            let item = st.pop_received_fair().unwrap();
            let sender = match &item.data {
                RouterItem::Packet(packet) => packet.sender(),
                _ => panic!("expected packet"),
            };
            if sender == "VALVE" {
                delivered = true;
                assert!(tick <= u64::from(MAX_PRIORITY_BURST) + 1);
                break;
            }
        }
        assert!(
            delivered,
            "retention alone does not deliver low-rate reports under a continuous higher-priority source"
        );
        st.received_queue.clear();
        st.rx_priority_burst = MAX_PRIORITY_BURST;
        st.push_received(make("VALVE", 100, 0)).unwrap();
        st.push_received(make("VALVE", 101, 0)).unwrap();
        st.push_received(make("DAQ", 102, 16)).unwrap();
        st.push_received(make("COMMAND", 103, 254)).unwrap();
        assert_eq!(
            st.pop_received_fair().unwrap().priority,
            254,
            "a fairness turn must never delay protected control"
        );
        let mut first_slow = None;
        for tick in 0..=MAX_PRIORITY_BURST {
            st.push_received(make("DAQ", 200 + u64::from(tick), 16))
                .unwrap();
            let item = st.pop_received_fair().unwrap();
            if let RouterItem::Packet(packet) = &item.data
                && packet.sender() == "VALVE"
            {
                first_slow = Some(packet.timestamp());
                break;
            }
        }
        assert_eq!(
            first_slow,
            Some(100),
            "fairness preserves same-priority FIFO order"
        );
        st.rx_priority_burst = MAX_PRIORITY_BURST;
        drop(st);
        node.clear_rx_queue();
        assert_eq!(node.state.lock().rx_priority_burst, 0);
    }
}

#[cfg(all(test, feature = "std"))]
#[path = "tests/accepted_tx_ownership.rs"]
mod accepted_tx_ownership;

#[cfg(feature = "latest-value-egress")]
#[path = "router_latest.rs"]
mod latest;

#[cfg(all(test, feature = "std"))]
#[path = "tests/retry_backpressure_native.rs"]
mod retry_backpressure_native;

#[path = "router_e2e_backpressure.rs"]
mod e2e_backpressure;
#[cfg(feature = "timesync")]
#[path = "router_timesync.rs"]
mod timesync_v2;
#[cfg(all(test, feature = "timesync"))]
pub(crate) use timesync_v2::seed_timesync_nonce;
#[cfg(all(test, feature = "std", feature = "timesync"))]
#[path = "tests/peer_record_footprint.rs"]
mod peer_record_footprint;

#[cfg(feature = "std")]
#[path = "router_completion.rs"]
mod completion;
#[cfg(feature = "std")]
pub use completion::{PackedWriteLease, RetryTracker, RetryTrackerLimits, WriteStart};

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
mod try_tx_queue_role_tests {
    use super::*;

    #[test]
    fn relay_role_refuses_application_origin_before_core_admission() {
        let endpoint = crate::config::register_endpoint("TRY_TX_ROLE", false).unwrap();
        let ty = crate::config::register_data_type(
            "TRY_TX_ROLE",
            crate::MessageElement::Static(
                1,
                crate::MessageDataType::UInt8,
                crate::MessageClass::Data,
            ),
            &[endpoint],
            crate::ReliableMode::Unordered,
            128,
        )
        .unwrap();
        let packet = Packet::new(ty, &[endpoint], "producer", 10, Arc::from([1])).unwrap();
        let relay = Router::new(RouterConfig::relay());
        let held = relay.state.lock();
        assert!(matches!(
            relay.try_tx_queue(packet.clone()),
            Err(TelemetryError::PermissionDenied)
        ));
        assert!(matches!(
            relay.tx_queue(packet),
            Err(TelemetryError::PermissionDenied)
        ));
        drop(held);
        assert!(!relay.has_queued_work());
    }
}

#[cfg(feature = "std")]
#[path = "router_prepared_p2p.rs"]
mod prepared_p2p;
#[cfg(feature = "std")]
pub use prepared_p2p::{P2pAdmission, P2pStreamOperation, P2pTarget, PreparedP2p, TryP2pError};

#[cfg(all(test, feature = "std"))]
#[path = "published_p2p_tuple_causal.rs"]
mod published_p2p_tuple_causal;

#[cfg(feature = "std")]
#[path = "router_prepared_queue.rs"]
mod prepared_queue;
#[cfg(feature = "std")]
pub use prepared_queue::{
    PrepareQueuedPacketFailure, PreparedQueuedPacket, TryPendingTypeError, TryQueuedPacketError,
};

#[cfg(all(test, feature = "std"))]
#[path = "router_topology_binding_tests.rs"]
mod topology_binding_tests;

#[cfg(feature = "std")]
#[path = "router_prepared_managed.rs"]
mod prepared_managed;
#[cfg(feature = "std")]
pub use prepared_managed::{
    ManagedBatchAccepted, ManagedBatchPreparationLimits, PrepareManagedBatchFailure,
    PreparedManagedBatch, TryManagedBatchError,
};

#[cfg(all(test, feature = "std"))]
#[path = "tests/discovery_bootstrap_causal.rs"]
mod discovery_bootstrap_causal;

// Both actual-wire regression modules share their schema/fixture admission.
#[cfg(all(test, feature = "std"))]
static HOP_FAILURE_FIXTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[cfg(all(test, feature = "std"))]
#[path = "router_hop_timeout_causal_tests.rs"]
mod hop_timeout_causal_tests;
// Contract-specific hop controls need actual hop sequencing; discovery's
// addressed E2E bypass is covered by the unchanged default delivery cases.
#[cfg(all(test, feature = "std"))]
#[path = "tests/managed_order_side_gate_causal.rs"]
mod managed_order_side_gate_causal;

// Explicit Schema receipt state has a finite, charged lifetime. This is a
// memory-admission estimate, not an allocator reservation/OOM guarantee.
const CONTROL_RX_TAG_LOGICAL_BYTES: usize =
    size_of::<u64>() + size_of::<ControlRxMode>() + core::mem::align_of::<u64>() - 1;
const CONTROL_RX_ROW_LOGICAL_BYTES: usize =
    size_of::<ReliableRxState>() + size_of::<(RouterSideId, u32)>() + 2 * size_of::<usize>();

impl Router {
    fn same_control_side_owner(left: &RouterTxHandlerFn, right: &RouterTxHandlerFn) -> bool {
        match (left, right) {
            (RouterTxHandlerFn::Packed(a), RouterTxHandlerFn::Packed(b)) => Arc::ptr_eq(a, b),
            (
                RouterTxHandlerFn::PackedWithPriority(a),
                RouterTxHandlerFn::PackedWithPriority(b),
            ) => Arc::ptr_eq(a, b),
            (RouterTxHandlerFn::Packet(a), RouterTxHandlerFn::Packet(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
    fn bound_schema_publisher_hash(&self, sender: &str) -> u64 {
        let numeric = sender
            .strip_prefix("@addr:")
            .and_then(|value| value.parse::<u32>().ok());
        match numeric {
            Some(address) => {
                let state = self.state.lock();
                Self::hostname_for_address_borrowed_locked(&state, address)
                    .map(Self::sender_hash)
                    .unwrap_or(u64::from(address))
            }
            None => Self::sender_hash(sender),
        }
    }
    fn reserve_bound_control_mode(
        &self,
        side: RouterSideId,
        ty: DataType,
        binding: &RouterTxHandlerFn,
    ) -> TelemetryResult<u64> {
        let limit = runtime_reliable_max_pending().max(1);
        if !is_bound_network_control(ty) {
            return Err(TelemetryError::InvalidType);
        }
        let key = Self::reliable_key(side, ty);
        let (cold, rows) = {
            let state = self.state.lock();
            if !Self::same_control_side_owner(&Self::side_ref(&state, side)?.tx_handler, binding) {
                return Err(TelemetryError::Io("network control receipt owner changed"));
            }
            if let Some(row) = state.reliable_rx.get(&key)
                && row.control_mode != ControlRxMode::HopWindow
            {
                return Ok(row.control_token);
            }
            (
                !state.reliable_rx.contains_key(&key),
                state.reliable_rx.len(),
            )
        };
        if cold {
            // Conservatively allow split propagation through a balanced tree;
            // probe outside Core, without changing any allocator/provider.
            let node = size_of::<((RouterSideId, u32), ReliableRxState)>()
                .saturating_mul(11)
                .saturating_add(size_of::<usize>().saturating_mul(24));
            let levels = (usize::BITS - rows.saturating_add(1).leading_zeros()) as usize + 2;
            crate::memory_admission::check(node.saturating_mul(levels), node)?;
        }
        let mut state = self.state.lock();
        if !Self::same_control_side_owner(&Self::side_ref(&state, side)?.tx_handler, binding) {
            return Err(TelemetryError::Io("network control receipt owner changed"));
        }
        if let Some(row) = state.reliable_rx.get(&key)
            && row.control_mode != ControlRxMode::HopWindow
        {
            return Ok(row.control_token);
        }
        let reserved = state
            .reliable_rx
            .iter()
            .filter(|((_, ty), row)| {
                is_bound_network_control(DataType(*ty))
                    && row.control_mode != ControlRxMode::HopWindow
            })
            .count();
        let live = state.sides.iter().filter(|side| side.is_some()).count();
        if reserved >= limit.min(live.saturating_mul(2)) {
            return Err(TelemetryError::Io("network control receipt state full"));
        }
        let cold = !state.reliable_rx.contains_key(&key);
        let cost = CONTROL_RX_ROW_LOGICAL_BYTES
            .saturating_add(usize::from(cold).saturating_mul(CONTROL_RX_TAG_LOGICAL_BYTES));
        if state.shared_queue_bytes_used().saturating_add(cost) > state.memory.max_queue_budget {
            return Err(TelemetryError::Io("memory pressure"));
        }
        let token = state
            .local_admission_sequence
            .checked_add(1)
            .ok_or(TelemetryError::Io("local admission sequence exhausted"))?;
        state.local_admission_sequence = token;
        let row = self.reliable_rx_state_mut(&mut state, side, ty);
        row.control_mode = ControlRxMode::Reserved;
        row.control_token = token;
        Ok(token)
    }
    fn receive_bound_control(
        &self,
        side: RouterSideId,
        ty: DataType,
        bytes: &crate::SharedBytes,
        called_from_queue: bool,
        binding: &RouterTxHandlerFn,
    ) -> TelemetryResult<()> {
        let token = self.reserve_bound_control_mode(side, ty, binding)?;
        let packet_id = crate::shared_bytes::with_slice(bytes, wire_format::packet_id_from_wire)??;
        let packet = self.unpack_packet_for_role(bytes.as_ref())?;
        packet.validate()?;
        // The full real Schema parser/merge runs on every replay. Invalid data
        // cannot receive a receipt merely because another Schema succeeded.
        if packet.data_type() != ty || !is_bound_network_control(ty) {
            return Err(TelemetryError::InvalidType);
        }
        if ty == DataType::DiscoverySchema
            && sender_address_u32(packet.sender()) == sender_address_u32(self.sender_arc().as_ref())
        {
            // A valid self-echo is normally ignored by learn. Validate the
            // payload first so that shortcut cannot receipt malformed Schema.
            #[cfg(feature = "std")]
            let _ = discovery::decode_discovery_schema(&packet)?;
            #[cfg(not(feature = "std"))]
            let _ = discovery::decode_schema_changes(packet.payload())?;
        }
        if ty == DataType::ManagedVariableRequest {
            // Validate before learn's self-sender fast path; a malformed GET
            // cannot acquire a processing receipt through that shortcut.
            let _ = discovery::decode_managed_variable_request(&packet)?;
        }
        let mut get_admitted = false;
        let handled = self.learn_discovery_packet_with_get_admission(
            &packet,
            Some(side),
            called_from_queue,
            &mut get_admitted,
        )?;
        if !handled && ty != DataType::ManagedVariableRequest {
            return Err(TelemetryError::InvalidType);
        }
        {
            let state = self.state.lock();
            if !Self::same_control_side_owner(&Self::side_ref(&state, side)?.tx_handler, binding)
                || !state
                    .reliable_rx
                    .get(&Self::reliable_key(side, ty))
                    .is_some_and(|row| {
                        row.control_token == token && row.control_mode != ControlRxMode::HopWindow
                    })
            {
                return Err(TelemetryError::Io("network control receipt owner changed"));
            }
        }
        let duplicate = self.state.lock().recent_rx.contains(&packet_id);
        let mut record_processed = true;
        if !duplicate {
            let data = RouterItem::Packet(packet.clone());
            let forwards = self.should_route_remote(&data, Some(side))?;
            if !handled && !forwards {
                // The exact receipt acknowledges ONLY successful network GET
                // subscription admission, never a value or application action.
                if !get_admitted {
                    return Ok(());
                }
                // Do not suppress this original if a real writer route appears
                // before a lost-receipt retry; subscription cooldown stays intact.
                record_processed = false;
            }
            if forwards {
                self.relay_send(data, Some(side), called_from_queue)?;
            }
        }
        if record_processed {
            self.is_duplicate_packet_id(packet_id)?;
        }
        let publisher = self.bound_schema_publisher_hash(packet.sender());
        let ack = self.build_end_to_end_ack_data(packet_id, publisher)?;
        let priority = Self::router_item_priority(&ack)?;
        self.commit_bound_control_receipt(side, ty, token, binding, ack, priority)
    }
    fn commit_bound_control_receipt(
        &self,
        side: RouterSideId,
        ty: DataType,
        token: u64,
        binding: &RouterTxHandlerFn,
        ack: RouterItem,
        priority: u8,
    ) -> TelemetryResult<()> {
        let mut state = self.state.lock();
        if !Self::same_control_side_owner(&Self::side_ref(&state, side)?.tx_handler, binding)
            || !state
                .reliable_rx
                .get(&Self::reliable_key(side, ty))
                .is_some_and(|row| {
                    row.control_token == token && row.control_mode != ControlRxMode::HopWindow
                })
        {
            return Err(TelemetryError::Io("network control receipt owner changed"));
        }
        let row = state
            .reliable_rx
            .get_mut(&Self::reliable_key(side, ty))
            .expect("checked row");
        if row.control_mode != ControlRxMode::BoundReceipt {
            // Only this unACKed network-control buffering retires at this explicit mode
            // transition. Numeric expected_seq and all application rows stay intact.
            row.buffered.clear();
            row.control_mode = ControlRxMode::BoundReceipt;
        }
        // Exact token validation and queue ownership publication are atomic.
        // Successful queue admission is not a remote delivery claim.
        state.push_transmit(TxQueued {
            disposable: TX_DISPOSABLE,
            item: RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: ack,
            },
            ignore_local: true,
            priority,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: 0,
            deferred_since_ms: 0,
            retry_after_ms: 0,
        })
    }
    fn retire_bound_control_hop_receipt(
        &self,
        side: RouterSideId,
        receipt: &Packet,
        packet_id: u64,
    ) -> TelemetryResult<bool> {
        if receipt.data_type() != DataType::ReliableAck
            || receipt.payload().len() != 8
            || receipt.wire_target_senders().len() != 2
        {
            return Ok(false);
        }
        let publisher = receipt.wire_target_senders()[1];
        for ty in [DataType::DiscoverySchema, DataType::ManagedVariableRequest] {
            if self.retire_bound_control_hop_type(side, ty, publisher, packet_id)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn retire_bound_control_hop_type(
        &self,
        side: RouterSideId,
        ty: DataType,
        publisher: u64,
        packet_id: u64,
    ) -> TelemetryResult<bool> {
        let key = Self::reliable_key(side, ty);
        let mut cursor = None;
        loop {
            let next = {
                let state = self.state.lock();
                let mut next = None;
                if let Some(stream) = state.reliable_tx.get(&key) {
                    // BTree keys are unique and ascending: the first eligible
                    // owner is exactly the former minimum eligible sequence.
                    for (seq, row) in &stream.sent {
                        if cursor.is_none_or(|last| *seq > last)
                            && (!row.first_offer.pending() || row.first_offer.active())
                        {
                            next = Some((*seq, row.bytes.clone()));
                            break;
                        }
                    }
                }
                next
            };
            let Some((seq, bytes)) = next else {
                return Ok(false);
            };
            cursor = Some(seq);
            // CRC/identity/parser and optional arena inspection are OUTSIDE Core.
            let candidate = crate::shared_bytes::with_slice(&bytes, |wire| {
                let envelope = wire_format::peek_envelope_unchecked(wire)?;
                if envelope.ty != ty
                    || wire_format::packet_id_from_wire_unchecked(wire)? != packet_id
                {
                    return Ok::<_, TelemetryError>(None);
                }
                Ok(Some(envelope.sender))
            })??;
            let Some(original_sender) = candidate else {
                continue;
            };
            if self.bound_schema_publisher_hash(original_sender.as_ref()) != publisher {
                continue;
            }
            let mut state = self.state.lock();
            let Some(stream) = state.reliable_tx.get_mut(&key) else {
                return Ok(false);
            };
            let Some(row) = stream.sent.get_mut(&seq) else {
                return Ok(false);
            };
            if !crate::shared_bytes::same_owner(&row.bytes, &bytes) {
                return Ok(false);
            }
            if row.first_offer.pending() {
                if !row.first_offer.active() {
                    return Ok(false);
                }
                row.first_offer = FirstHopOffer::AckedActive;
                return Ok(true);
            }
            stream.sent.remove(&seq);
            stream.sent_order.retain(|candidate| *candidate != seq);
            if stream.resync.is_some() && stream.sent.is_empty() {
                // The receiver confirmed the probe by receipt; it does not
                // track hop sequences, so the stream resumes where it was.
                stream.resync = None;
            }
            return Ok(true);
        }
    }
}

#[cfg(all(test, feature = "std"))]
#[path = "tests/schema_bound_receipt_relay.rs"]
mod schema_bound_receipt_relay;
#[cfg(all(test, feature = "std"))]
#[path = "tests/schema_bound_receipt_tests.rs"]
mod schema_bound_receipt_tests;

const fn is_bound_network_control(ty: DataType) -> bool {
    matches!(
        ty,
        DataType::DiscoverySchema | DataType::ManagedVariableRequest
    )
}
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
#[test]
fn canonical_queued_cost_propagates_max_without_outer_wrap() {
    let overhead = size_of::<bool>() + size_of::<u8>() + 2 * size_of::<u64>();
    assert_eq!(TxQueued::cost_with_item(0), overhead);
    assert_eq!(TxQueued::cost_with_item(512), 512 + overhead);
    assert_eq!(TxQueued::cost_with_item(usize::MAX), usize::MAX);
    assert_eq!(TxQueued::cost_with_item(usize::MAX - overhead), usize::MAX);
    assert_eq!(
        TxQueued::cost_with_item(usize::MAX - overhead + 1),
        usize::MAX
    );
    assert_eq!(
        TxQueued::cost_with_item(usize::MAX - overhead - 1),
        usize::MAX - 1
    );
}

#[cfg(all(test, feature = "std"))]
#[test]
fn string_sort_capacity_duplicates_preserve_tracked_budget_and_release() {
    fn text(value: &str, capacity: usize) -> String {
        let mut out = String::with_capacity(capacity);
        out.push_str(value);
        out
    }
    fn boards() -> Vec<TopologyBoardNode> {
        vec![TopologyBoardNode {
            sender_id: "sort-owner".to_string(),
            reachable_endpoints: Vec::new(),
            reachable_timesync_sources: vec![
                text("same", 4096),
                text("é", 32),
                text("same", 4),
                text("", 128),
                text("a", 1),
            ],
            connections: vec![
                text("peer", 8192),
                text("peer", 4),
                text("sort-owner", 32),
                text("λ", 2),
            ],
        }]
    }
    crate::tests::ensure_common_test_schema();
    let mut actual = boards();
    let mut reference = boards();
    // Exact old pure-value behavior; record-key sorting remains untouched.
    reference[0].reachable_timesync_sources.sort_unstable();
    reference[0].reachable_timesync_sources.dedup();
    reference[0].connections.retain(|p| p != "sort-owner");
    reference[0].connections.sort_unstable();
    reference[0].connections.dedup();
    discovery::normalize_topology_boards(&mut actual);
    assert_eq!(actual, reference);
    let expected_state = DiscoverySenderState {
        topology_boards: Arc::new(reference),
        ..Default::default()
    };
    let state = DiscoverySenderState {
        topology_boards: Arc::new(actual),
        ..Default::default()
    };
    let weak = Arc::downgrade(&state.topology_boards);
    let mut route = DiscoverySideState::default();
    route
        .announcers
        .insert("sort-peer".to_string(), Box::new(state));
    let mut expected_route = DiscoverySideState::default();
    expected_route
        .announcers
        .insert("sort-peer".to_string(), Box::new(expected_state));
    let expected_charge = RouterInner::discovery_route_byte_cost(0, &expected_route);
    let r = Router::new_with_clock(
        RouterConfig::new([]).with_sender("sort-budget"),
        Box::new(|| 0),
    );
    let mut st = r.state.lock();
    let schema = crate::config::ordinary_schema_guard().unwrap();
    let baseline = st.queued_packet_budget_used(&schema);
    assert!(st.discovery_routes.is_empty());
    st.discovery_routes.insert(0, route);
    assert_eq!(
        st.queued_packet_budget_used(&schema),
        baseline + expected_charge
    );
    assert_eq!(st.discovery_bytes_used(), expected_charge);
    println!(
        "STRING_CAPACITY tracked_charge={expected_charge} retained_caps={:?}",
        st.discovery_routes[&0].announcers["sort-peer"].topology_boards[0]
            .reachable_timesync_sources
            .iter()
            .map(String::capacity)
            .collect::<Vec<_>>()
    );
    drop(st.discovery_routes.remove(&0));
    assert!(
        weak.upgrade().is_none(),
        "actual retained topology owner and its Strings released"
    );
    assert_eq!(st.queued_packet_budget_used(&schema), baseline);
}

#[cfg(all(test, feature = "std"))]
#[path = "tests/failover_min_selection.rs"]
mod failover_min_selection;

#[cfg(all(test, feature = "std"))]
#[path = "tests/hop_outage_resync.rs"]
mod hop_outage_resync;

#[cfg(all(test, feature = "std"))]
impl Router {
    pub(crate) fn test_hop_history_retired(&self, side: RouterSideId, ty: DataType) -> bool {
        let st = self.state.lock();
        st.reliable_tx
            .get(&Self::reliable_key(side, ty))
            .is_some_and(|tx| tx.next_seq != 0 && tx.sent.is_empty() && tx.sent_order.is_empty())
    }
}

#[cfg(all(test, feature = "std"))]
#[path = "tests/packed_offer_sharing_trace.rs"]
mod packed_offer_sharing_trace;

#[cfg(all(test, feature = "std"))]
#[path = "tests/cold_control_codegen_equivalence.rs"]
mod cold_control_codegen_equivalence;

#[cfg(all(test, feature = "std"))]
#[path = "tests/unit_retry_sharing_equivalence.rs"]
mod unit_retry_sharing_equivalence;

#[path = "router_targeted_packet.rs"]
mod targeted_packet;
pub use targeted_packet::{
    FrozenRecipient, FrozenTargetPacket, MAX_PREPARED_TARGET_RECIPIENTS,
    PrepareTargetedPacketError, PrepareTargetedPacketErrorKind,
};
