//! C FFI bindings for the SEDS telemetry router.
//!
//! This module exposes a stable C ABI for:
//! - Router lifecycle (create / free)
//! - Logging (typed, bytes, strings)
//! - RX / TX queue processing
//! - Packet packing / unpacking
//! - Fixed-size schema queries
//! - Typed payload extraction
//!
//! Router sides are registered explicitly (like the Relay), and RX can specify
//! an ingress side for relay-style behavior.

#[cfg(all(test, feature = "std"))]
#[path = "tests/c_api_cache_invalidation.rs"]
mod cache_invalidation_tests;

use crate::OrdMap;
use crate::binding_options::{relay_side_options_for_profile, router_side_options_for_profile};
use crate::config::known_endpoints;
#[cfg(target_endian = "big")]
use crate::do_vec_log_typed;
#[cfg(feature = "timesync")]
use crate::timesync::{NetworkTimeReading, PartialNetworkTime, TimeSyncConfig};
use crate::{
    DataType, MessageElement, RouteSelectionMode, TelemetryError, TelemetryErrorCode,
    TelemetryResult,
    config::{
        DataEndpoint, RuntimeMemoryConfig, RuntimeTuningConfig, data_type_exists,
        e2e_encryption_policy_code, e2e_encryption_policy_from_code, endpoint_definition,
        endpoint_definition_by_name, endpoint_exists, get_endpoint_meta, message_class_code,
        message_class_from_code, message_data_type_code, message_data_type_from_code,
        register_data_type_id_with_description_and_e2e_encryption, register_endpoint_id,
        register_endpoint_id_with_description, register_schema_json_bytes, reliable_code,
        reliable_from_code, remove_data_type, remove_data_type_by_name, remove_endpoint,
        remove_endpoint_by_name, runtime_device_identifier, runtime_tuning_config,
        set_data_type_e2e_encryption_policy, set_runtime_device_identifier,
        set_runtime_tuning_config,
    },
    get_needed_message_size, message_meta,
    packet::Packet,
    router::{
        AddressAssignmentMode, Clock, LeBytes, RouterE2eEncryptionMode, RouterSideOptions,
        SideTransportProfile, endpoint_is_router_internal,
    },
    router::{EndpointHandler, Router, RouterConfig},
    wire_format::{pack_packet, packet_wire_size, peek_envelope, unpack_packet},
};
#[cfg(target_endian = "big")]
use crate::{MessageDataType::NoData, get_data_type};
use alloc::format;
use alloc::{boxed::Box, string::String, sync::Arc, vec, vec::Vec};
use core::{ffi::c_char, ffi::c_void, mem::size_of, ptr, slice, str::from_utf8};

use crate::crypto::{
    CCryptographyProvider, MANAGED_CREDENTIAL_LEN, ManagedCredential,
    clear_c_cryptography_provider, clear_software_keys, issue_managed_credential,
    open_with_registered_crypto, register_c_cryptography_provider, register_software_key,
    seal_with_registered_crypto, verify_managed_credential,
};
use crate::relay::{Relay, RelayConfig, RelaySideId, RelaySideOptions};

#[cfg(feature = "compact-bundle")]
mod compact_bundle;
mod crypto;
mod json;
mod logging;
mod managed;
mod p2p;
mod packet;
mod queues;
mod relay;
mod router;
mod runtime;
mod schema;
mod sides;
mod stats;
#[cfg(feature = "timesync")]
mod timesync;
mod types;
mod util;

use self::json::*;
use self::router::*;
use self::runtime::*;
use self::sides::*;
#[cfg(all(test, feature = "timesync"))]
use self::timesync::*;
use self::types::*;
use self::util::*;
#[cfg(test)]
use self::{logging::*, managed::*, queues::*, relay::*, schema::*, stats::*};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{DISCOVERY_FAST_INTERVAL_MS, build_discovery_announce};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use serde_json::Value;
    use std::ffi::CStr;
    use std::sync::Mutex;

    #[cfg(feature = "latest-value-egress")]
    #[test]
    fn latest_value_setters_validate_handles_sides_and_disable() {
        let bad = status_from_err(TelemetryError::BadArg);
        assert_eq!(seds_router_set_latest_value_side(ptr::null_mut(), -1), bad);
        assert_eq!(seds_relay_set_latest_value_side(ptr::null_mut(), 0), bad);
        let router = Router::new_with_clock(RouterConfig::new([]), Box::new(|| 0));
        let side = router.add_side_packed("radio", |_| Ok(()));
        let mut handle = SedsRouter {
            inner: Arc::new(router),
        };
        assert_eq!(seds_router_set_latest_value_side(&mut handle, -2), bad);
        assert_eq!(seds_router_set_latest_value_side(&mut handle, 127), bad);
        assert_eq!(seds_router_set_latest_value_side(&mut handle, 126), bad);
        assert_eq!(
            seds_router_set_latest_value_side(&mut handle, side as i32),
            0
        );
        assert_eq!(seds_router_set_latest_value_side(&mut handle, -1), 0);
        let relay = Relay::new(Box::new(|| 0));
        let radio = relay.add_side_packed("radio", |_| Ok(()));
        let mut relay_handle = SedsRelay {
            inner: Arc::new(relay),
        };
        assert_eq!(
            seds_relay_set_latest_value_side(&mut relay_handle, radio as i32),
            0
        );
        assert_eq!(seds_relay_set_latest_value_side(&mut relay_handle, -1), 0);
    }

    #[test]
    fn fixed_unsigned_bytes_preserve_all_bits_through_queue_and_wire() {
        crate::tests::ensure_common_test_schema();
        let endpoint =
            crate::config::register_endpoint("C_ABI_UNSIGNED_BYTES_SINK", false).unwrap();
        let ty = crate::config::register_data_type_with_description(
            "C_ABI_UNSIGNED_BYTES",
            "",
            crate::MessageElement::Static(
                24,
                crate::MessageDataType::UInt32,
                crate::MessageClass::Data,
            ),
            &[endpoint],
            crate::ReliableMode::None,
            0,
        )
        .unwrap();
        let captured = Arc::new(Mutex::new(Vec::<u32>::new()));
        let output = captured.clone();
        let router = Router::new_with_clock(
            RouterConfig::new(vec![EndpointHandler::new_packet_handler(
                endpoint,
                move |packet| {
                    let frame = pack_packet(packet);
                    *output.lock().unwrap() = unpack_packet(&frame)?.data_as_u32()?;
                    Ok(())
                },
            )]),
            Box::new(|| 0u64),
        );
        let mut handle = SedsRouter {
            inner: Arc::new(router),
        };
        let mut words = [0u32; 24];
        for (index, word) in words.iter_mut().enumerate() {
            *word = (index as u32).wrapping_mul(0x9e3779b1) ^ 0xf00d1234;
        }
        words[0] = u32::MAX;
        let mut bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(
            seds_router_log_bytes_ex(
                &mut handle,
                ty.as_u32(),
                bytes.as_ptr(),
                bytes.len(),
                ptr::null(),
                true
            ),
            0
        );
        bytes.fill(0); // The caller may immediately reuse its stack/output buffer.
        handle.inner.process_all_queues().unwrap();
        assert_eq!(*captured.lock().unwrap(), words);
    }

    struct BackpressureProbe {
        busy: core::sync::atomic::AtomicBool,
        delivered: AtomicUsize,
    }
    extern "C" fn busy_packed(_bytes: *const u8, _len: usize, user: *mut c_void) -> i32 {
        let probe = unsafe { &*(user as *const BackpressureProbe) };
        if probe.busy.load(Ordering::SeqCst) {
            status_from_err(TelemetryError::Io("busy"))
        } else {
            probe.delivered.fetch_add(1, Ordering::SeqCst);
            0
        }
    }
    extern "C" fn busy_priority(
        bytes: *const u8,
        len: usize,
        _priority: u8,
        user: *mut c_void,
    ) -> i32 {
        busy_packed(bytes, len, user)
    }
    extern "C" fn busy_packet(_packet: *const SedsPacketView, user: *mut c_void) -> i32 {
        busy_packed(core::ptr::null(), 0, user)
    }

    #[test]
    fn c_side_backpressure_retains_router_packet_until_transport_accepts() {
        crate::tests::ensure_common_test_schema();
        extern "C" fn clock(user: *mut c_void) -> u64 {
            unsafe { (*(user as *const AtomicU64)).load(Ordering::SeqCst) }
        }
        let now = AtomicU64::new(0);
        for kind in 0..3 {
            now.store(0, Ordering::SeqCst);
            let probe = BackpressureProbe {
                busy: core::sync::atomic::AtomicBool::new(true),
                delivered: AtomicUsize::new(0),
            };
            let user = &probe as *const _ as *mut c_void;
            let mut handle = SedsRouter {
                inner: Arc::new(Router::new_with_clock(
                    RouterConfig::default(),
                    Box::new(FfiClock {
                        cb: Some(clock),
                        user_addr: &now as *const _ as usize,
                    }),
                )),
            };
            let r = &mut handle as *mut SedsRouter;
            let side = match kind {
                0 => seds_router_add_side_packed(
                    r,
                    core::ptr::null(),
                    0,
                    Some(busy_packed),
                    user,
                    false,
                ),
                1 => seds_router_add_side_packet(
                    r,
                    core::ptr::null(),
                    0,
                    Some(busy_packet),
                    user,
                    false,
                ),
                _ => seds_router_add_side_packed_profile_with_priority(
                    r,
                    core::ptr::null(),
                    0,
                    Some(busy_priority),
                    user,
                    false,
                    SEDS_SIDE_TRANSPORT_PROFILE_CANONICAL,
                    0,
                    0,
                    0,
                ),
            };
            assert!(side >= 0);
            let packet = build_discovery_announce("BUSY_TEST", 0, &[]).unwrap();
            assert!(
                handle.inner.tx(packet).is_ok(),
                "kind {kind}: busy must retain ownership"
            );
            assert_eq!(probe.delivered.load(Ordering::SeqCst), 0);
            probe.busy.store(false, Ordering::SeqCst);
            now.store(1, Ordering::SeqCst);
            handle.inner.process_tx_queue().unwrap();
            assert!(
                probe.delivered.load(Ordering::SeqCst) > 0,
                "kind {kind}: retained frame must drain"
            );
        }
    }

    #[test]
    fn c_side_backpressure_retains_relay_packet_until_transport_accepts() {
        crate::tests::ensure_common_test_schema();
        extern "C" fn clock(user: *mut c_void) -> u64 {
            unsafe { (*(user as *const AtomicU64)).load(Ordering::SeqCst) }
        }
        let now = AtomicU64::new(0);
        for kind in 0..2 {
            let ingress = BackpressureProbe {
                busy: core::sync::atomic::AtomicBool::new(false),
                delivered: AtomicUsize::new(0),
            };
            let egress = BackpressureProbe {
                busy: core::sync::atomic::AtomicBool::new(false),
                delivered: AtomicUsize::new(0),
            };
            now.store(0, Ordering::SeqCst);
            let r = seds_relay_new(Some(clock), &now as *const _ as *mut c_void);
            let a = seds_relay_add_side_packed(
                r,
                core::ptr::null(),
                0,
                Some(busy_packed),
                &ingress as *const _ as *mut c_void,
                false,
            );
            let b = if kind == 0 {
                seds_relay_add_side_packed(
                    r,
                    core::ptr::null(),
                    0,
                    Some(busy_packed),
                    &egress as *const _ as *mut c_void,
                    false,
                )
            } else {
                seds_relay_add_side_packet(
                    r,
                    core::ptr::null(),
                    0,
                    Some(busy_packet),
                    &egress as *const _ as *mut c_void,
                    false,
                )
            };
            assert!(a >= 0 && b >= 0);
            let ad = build_discovery_announce("DEST", 0, &[DataEndpoint(101)]).unwrap();
            unsafe {
                (*r).inner.rx_from_side(b as RelaySideId, ad).unwrap();
            }
            assert_eq!(seds_relay_process_all_queues(r), 0);
            egress.delivered.store(0, Ordering::SeqCst);
            egress.busy.store(true, Ordering::SeqCst);
            let packet =
                Packet::from_f32_slice(DataType(100), &[1.0, 2.0, 3.0], &[DataEndpoint(101)], 10)
                    .unwrap();
            unsafe {
                (*r).inner.rx_from_side(a as RelaySideId, packet).unwrap();
            }
            assert_eq!(
                seds_relay_process_all_queues(r),
                0,
                "kind {kind}: retain on busy"
            );
            assert_eq!(egress.delivered.load(Ordering::SeqCst), 0);
            egress.busy.store(false, Ordering::SeqCst);
            now.store(1, Ordering::SeqCst);
            assert_eq!(seds_relay_process_all_queues(r), 0);
            assert!(
                egress.delivered.load(Ordering::SeqCst) > 0,
                "kind {kind}: drain retained frame"
            );
            seds_relay_free(r);
        }
    }

    #[test]
    fn side_callback_permanent_errors_are_not_backpressure() {
        assert!(matches!(
            side_callback_result(-14, "failed"),
            Err(TelemetryError::Io("side tx busy"))
        ));
        assert!(matches!(
            side_callback_result(-1, "failed"),
            Err(TelemetryError::Io("failed"))
        ));
        assert!(side_callback_result(0, "failed").is_ok());
    }

    #[test]
    fn packet_view_preserves_fields_across_endpoint_storage_boundary() {
        crate::tests::ensure_common_test_schema();
        for count in [1, STACK_EPS, STACK_EPS + 1] {
            let endpoints: Vec<_> = (0..count as u32).map(DataEndpoint).collect();
            let pkt = Packet::from_f32_slice(
                DataType::named("GPS_DATA"),
                &[4.0, 5.0, 6.0],
                &endpoints,
                42,
            )
            .unwrap();
            with_packet_view(&pkt, |view| {
                assert_eq!(view.ty, pkt.data_type().as_u32());
                assert_eq!(view.data_size, pkt.data_size());
                assert_eq!(view.timestamp, 42);
                assert_eq!(view.num_endpoints, count);
                // All borrowed buffers must remain valid during the callback.
                unsafe {
                    assert_eq!(
                        slice::from_raw_parts(view.endpoints, view.num_endpoints),
                        (0..count as u32).collect::<Vec<_>>()
                    );
                    assert_eq!(
                        slice::from_raw_parts(view.sender.cast::<u8>(), view.sender_len),
                        pkt.sender().as_bytes()
                    );
                    assert_eq!(
                        slice::from_raw_parts(view.payload, view.payload_len),
                        pkt.payload()
                    );
                }
            });
        }
    }

    struct TestClock {
        now_ms: Arc<AtomicU64>,
    }

    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.now_ms.load(Ordering::SeqCst)
        }
    }

    extern "C" fn pkt_counter_cb(pkt: *const SedsPacketView, user: *mut c_void) -> i32 {
        if pkt.is_null() || user.is_null() {
            return status_from_result_code(SedsResult::SedsErr);
        }
        let hits = unsafe { &*(user as *const AtomicUsize) };
        hits.fetch_add(1, Ordering::SeqCst);
        status_from_result_code(SedsResult::SedsOk)
    }

    struct PacketTypeCounter {
        hits: AtomicUsize,
        ty: DataType,
    }

    extern "C" fn pkt_type_counter_cb(pkt: *const SedsPacketView, user: *mut c_void) -> i32 {
        if pkt.is_null() || user.is_null() {
            return status_from_result_code(SedsResult::SedsErr);
        }
        let counter = unsafe { &*(user as *const PacketTypeCounter) };
        let pkt = unsafe { &*pkt };
        if pkt.ty == counter.ty.as_u32() {
            counter.hits.fetch_add(1, Ordering::SeqCst);
        }
        status_from_result_code(SedsResult::SedsOk)
    }

    #[derive(Default)]
    struct PackedTxState {
        attempts: AtomicUsize,
        delivered: Mutex<Vec<Vec<u8>>>,
    }

    fn count_packed_frames_of_type(frames: &[Vec<u8>], ty: DataType) -> usize {
        frames
            .iter()
            .filter(|bytes| peek_envelope(bytes.as_slice()).ok().map(|env| env.ty) == Some(ty))
            .count()
    }

    extern "C" fn packed_retry_once_cb(bytes: *const u8, len: usize, user: *mut c_void) -> i32 {
        if bytes.is_null() || user.is_null() {
            return status_from_result_code(SedsResult::SedsErr);
        }
        let state = unsafe { &*(user as *const PackedTxState) };
        let attempt = state.attempts.fetch_add(1, Ordering::SeqCst);
        if attempt == 0 {
            return status_from_result_code(SedsResult::SedsErr);
        }
        let slice = unsafe { slice::from_raw_parts(bytes, len) };
        state.delivered.lock().unwrap().push(slice.to_vec());
        status_from_result_code(SedsResult::SedsOk)
    }

    extern "C" fn packed_ok_cb(bytes: *const u8, _len: usize, _user: *mut c_void) -> i32 {
        if bytes.is_null() {
            return status_from_result_code(SedsResult::SedsErr);
        }
        status_from_result_code(SedsResult::SedsOk)
    }

    extern "C" fn packed_priority_cb(
        bytes: *const u8,
        _len: usize,
        priority: u8,
        user: *mut c_void,
    ) -> i32 {
        if bytes.is_null() || user.is_null() {
            return status_from_result_code(SedsResult::SedsErr);
        }
        let priorities = unsafe { &*(user as *const Mutex<Vec<u8>>) };
        priorities.lock().unwrap().push(priority);
        status_from_result_code(SedsResult::SedsOk)
    }

    fn export_router_json(
        router: *mut SedsRouter,
        len_fn: extern "C" fn(*mut SedsRouter) -> i32,
        export_fn: extern "C" fn(*mut SedsRouter, *mut c_char, usize) -> i32,
    ) -> String {
        let len = len_fn(router);
        assert!(len > 0);
        let mut buf = vec![0u8; len as usize];
        assert_eq!(export_fn(router, buf.as_mut_ptr().cast(), buf.len()), 0);
        let nul = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        String::from_utf8(buf[..nul].to_vec()).unwrap()
    }

    fn export_relay_json(
        relay: *mut SedsRelay,
        len_fn: extern "C" fn(*mut SedsRelay) -> i32,
        export_fn: extern "C" fn(*mut SedsRelay, *mut c_char, usize) -> i32,
    ) -> String {
        let len = len_fn(relay);
        assert!(len > 0);
        let mut buf = vec![0u8; len as usize];
        assert_eq!(export_fn(relay, buf.as_mut_ptr().cast(), buf.len()), 0);
        let nul = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        String::from_utf8(buf[..nul].to_vec()).unwrap()
    }

    fn assert_runtime_json_shape(doc: &Value, expected_side_name: &str) {
        assert!(doc.get("sides").unwrap().is_array());
        assert!(doc.get("route_modes").unwrap().is_array());
        assert!(doc.get("route_overrides").unwrap().is_array());
        assert!(doc.get("typed_route_overrides").unwrap().is_array());
        assert!(doc.get("route_weights").unwrap().is_array());
        assert!(doc.get("route_priorities").unwrap().is_array());
        assert!(doc.get("queues").unwrap().is_object());
        assert!(doc.get("reliable").unwrap().is_object());
        assert!(doc.get("discovery").unwrap().is_object());
        assert!(doc.get("total_handler_failures").unwrap().is_u64());
        assert!(doc.get("total_handler_retries").unwrap().is_u64());

        let sides = doc.get("sides").unwrap().as_array().unwrap();
        let side = sides
            .iter()
            .find(|side| side.get("side_name").and_then(Value::as_str) == Some(expected_side_name))
            .unwrap();
        assert!(side.get("side_id").unwrap().is_u64());
        assert!(side.get("reliable_enabled").unwrap().is_boolean());
        assert!(side.get("link_local_enabled").unwrap().is_boolean());
        assert!(side.get("ingress_enabled").unwrap().is_boolean());
        assert!(side.get("egress_enabled").unwrap().is_boolean());
        assert!(side.get("tx_packets").unwrap().is_u64());
        assert!(side.get("tx_bytes").unwrap().is_u64());
        assert!(side.get("rx_packets").unwrap().is_u64());
        assert!(side.get("rx_bytes").unwrap().is_u64());
        assert!(side.get("relayed_tx_packets").unwrap().is_u64());
        assert!(side.get("relayed_rx_packets").unwrap().is_u64());
        assert!(side.get("tx_retries").unwrap().is_u64());
        assert!(side.get("data_types").unwrap().is_array());
        assert!(side.get("header_template_enabled").unwrap().is_boolean());
        assert!(side.get("max_frame_bytes").unwrap().is_u64());
        assert!(side.get("compact_header_target_bytes").unwrap().is_u64());
        assert!(side.get("side_transport_profile").unwrap().is_string());
        assert!(side.get("max_side_transport_templates").unwrap().is_u64());
        assert!(side.get("side_transport_full_frames").unwrap().is_u64());
        assert!(side.get("side_transport_compact_frames").unwrap().is_u64());
        assert!(
            side.get("side_transport_compact_delta_frames")
                .unwrap()
                .is_u64()
        );
        assert!(
            side.get("side_transport_compact_omitted_timestamp_frames")
                .unwrap()
                .is_u64()
        );
        assert!(side.get("side_transport_chunk_frames").unwrap().is_u64());
        assert!(side.get("side_transport_chunk_reclaims").unwrap().is_u64());
        assert!(side.get("side_transport_raw_bytes").unwrap().is_u64());
        assert!(side.get("side_transport_wire_bytes").unwrap().is_u64());
        assert!(side.get("side_transport_bytes_saved").unwrap().is_u64());
        let min_compact_overhead = side
            .get("side_transport_min_compact_overhead_bytes")
            .unwrap();
        assert!(min_compact_overhead.is_u64() || min_compact_overhead.is_null());
        let max_compact_overhead = side
            .get("side_transport_max_compact_overhead_bytes")
            .unwrap();
        assert!(max_compact_overhead.is_u64() || max_compact_overhead.is_null());
        assert!(
            side.get("side_transport_compact_target_misses")
                .unwrap()
                .is_u64()
        );
        assert!(
            side.get("side_transport_template_evictions")
                .unwrap()
                .is_u64()
        );
        assert!(
            side.get("side_transport_tx_template_count")
                .unwrap()
                .is_u64()
        );
        assert!(
            side.get("side_transport_rx_template_count")
                .unwrap()
                .is_u64()
        );

        let adaptive = side.get("adaptive").unwrap();
        assert!(adaptive.get("auto_balancing_enabled").unwrap().is_boolean());
        assert!(adaptive.get("estimated_capacity_bps").unwrap().is_u64());
        assert!(adaptive.get("peak_capacity_bps").unwrap().is_u64());
        assert!(adaptive.get("current_usage_bps").unwrap().is_u64());
        assert!(adaptive.get("peak_usage_bps").unwrap().is_u64());
        assert!(adaptive.get("available_headroom_bps").unwrap().is_u64());
        assert!(adaptive.get("effective_weight").unwrap().is_u64());
        assert!(adaptive.get("last_observed_ms").unwrap().is_u64());
        assert!(adaptive.get("sample_count").unwrap().is_u64());

        let queues = doc.get("queues").unwrap();
        assert!(queues.get("rx_len").unwrap().is_u64());
        assert!(queues.get("tx_len").unwrap().is_u64());
        assert!(queues.get("shared_queue_bytes_used").unwrap().is_u64());

        let reliable = doc.get("reliable").unwrap();
        assert!(
            reliable
                .get("reliable_return_route_count")
                .unwrap()
                .is_u64()
        );
        assert!(reliable.get("end_to_end_pending_count").unwrap().is_u64());

        let discovery = doc.get("discovery").unwrap();
        assert!(discovery.get("route_count").unwrap().is_u64());
        assert!(discovery.get("announcer_count").unwrap().is_u64());
        assert!(discovery.get("current_announce_interval_ms").is_some());
        assert!(discovery.get("next_announce_ms").is_some());
    }

    fn assert_topology_json_shape(doc: &Value, local_sender: &str) {
        assert!(doc.get("advertised_endpoints").unwrap().is_array());
        assert!(doc.get("advertised_endpoint_ids").unwrap().is_array());
        assert!(doc.get("advertised_timesync_sources").unwrap().is_array());
        assert!(doc.get("routers").unwrap().is_array());
        assert!(doc.get("links").unwrap().is_array());
        assert!(doc.get("routes").unwrap().is_array());

        let local = doc
            .get("routers")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .find(|router| router.get("sender_id").and_then(Value::as_str) == Some(local_sender))
            .unwrap();
        assert!(local.get("connections").unwrap().is_array());
        assert!(local.get("reachable_endpoints").unwrap().is_array());
        assert!(local.get("reachable_endpoint_ids").unwrap().is_array());
        assert!(local.get("reachable_timesync_sources").unwrap().is_array());

        let route = doc
            .get("routes")
            .unwrap()
            .as_array()
            .unwrap()
            .first()
            .unwrap();
        assert!(route.get("side_id").unwrap().is_u64());
        assert!(route.get("side_name").unwrap().is_string());
        assert!(route.get("reachable_endpoints").unwrap().is_array());
        assert!(route.get("reachable_endpoint_ids").unwrap().is_array());
        assert!(route.get("announcers").unwrap().is_array());

        let announcer = route
            .get("announcers")
            .unwrap()
            .as_array()
            .unwrap()
            .first()
            .unwrap();
        assert!(
            announcer
                .get("reachable_endpoints")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .all(Value::is_string)
        );
        assert!(
            announcer
                .get("reachable_endpoint_ids")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .all(Value::is_u64)
        );
    }

    #[test]
    fn router_c_abi_rejects_reserved_discovery_endpoint_handler() {
        let desc = SedsLocalEndpointDesc {
            endpoint: DataEndpoint::Discovery.as_u32(),
            packet_handler: Some(pkt_counter_cb),
            packed_handler: None,
            user: ptr::null_mut(),
        };

        let router = seds_router_new(None, ptr::null_mut(), &desc, 1);
        assert!(router.is_null());
    }

    #[cfg(feature = "timesync")]
    #[test]
    fn router_c_abi_rejects_reserved_timesync_endpoint_handler() {
        let desc = SedsLocalEndpointDesc {
            endpoint: DataEndpoint::TimeSync.as_u32(),
            packet_handler: Some(pkt_counter_cb),
            packed_handler: None,
            user: ptr::null_mut(),
        };

        let router = seds_router_new(None, ptr::null_mut(), &desc, 1);
        assert!(router.is_null());
    }

    #[test]
    fn c_abi_router_and_relay_accept_runtime_memory_limits() {
        let memory = SedsRuntimeMemoryConfig {
            max_queue_budget: 4096,
            max_recent_rx_ids: 8,
            starting_queue_size: 512,
            queue_grow_step: 2.0,
        };
        let router =
            seds_router_new_with_memory(None, ptr::null_mut(), ptr::null(), 0, 2, 0, &memory);
        assert!(!router.is_null());
        let router_json: Value = serde_json::from_str(&export_router_json(
            router,
            seds_router_export_memory_layout_len,
            seds_router_export_memory_layout,
        ))
        .unwrap();
        assert_eq!(router_json["shared_queue_bytes_allocated"], 4096);
        assert_eq!(router_json["recent_rx_bytes_allocated"], 64);
        seds_router_free(router);

        let relay = seds_relay_new_with_memory(None, ptr::null_mut(), &memory);
        assert!(!relay.is_null());
        let relay_json: Value = serde_json::from_str(&export_relay_json(
            relay,
            seds_relay_export_memory_layout_len,
            seds_relay_export_memory_layout,
        ))
        .unwrap();
        assert_eq!(relay_json["shared_queue_bytes_allocated"], 4096);
        assert_eq!(relay_json["recent_rx_bytes_allocated"], 64);
        seds_relay_free(relay);

        let bad = SedsRuntimeMemoryConfig {
            max_queue_budget: 0,
            ..memory
        };
        assert!(seds_relay_new_with_memory(None, ptr::null_mut(), &bad).is_null());
        assert!(
            seds_router_new_with_memory(None, ptr::null_mut(), ptr::null(), 0, 2, 0, &bad)
                .is_null()
        );
    }

    #[test]
    fn c_abi_runtime_tuning_config_roundtrips_current_values() {
        let mut cfg = SedsRuntimeTuningConfig {
            payload_compress_threshold: 0,
            static_string_length: 0,
            static_hex_length: 0,
            string_precision: 0,
            max_handler_retries: 0,
            reliable_retransmit_ms: 0,
            reliable_max_retries: 0,
            reliable_max_pending: 0,
            reliable_max_return_routes: 0,
            reliable_max_end_to_end_pending: 0,
            reliable_max_end_to_end_ack_cache: 0,
        };
        assert_eq!(seds_get_runtime_tuning_config(&mut cfg), 0);
        assert!(cfg.static_string_length > 0);
        assert!(cfg.reliable_max_pending > 0);
        assert_eq!(seds_set_runtime_tuning_config(&cfg), 0);
        assert_eq!(seds_get_runtime_tuning_config(ptr::null_mut()), -10);
        assert_eq!(seds_set_runtime_tuning_config(ptr::null()), -10);
    }

    #[test]
    fn c_abi_runtime_device_identifier_roundtrips() {
        let before = runtime_device_identifier();
        let value = b"C_ABI_RUNTIME_NODE";
        assert_eq!(
            seds_set_runtime_device_identifier(value.as_ptr() as *const c_char, value.len()),
            0
        );
        let mut buf = [0 as c_char; 64];
        assert_eq!(
            seds_runtime_device_identifier(buf.as_mut_ptr(), buf.len()),
            0
        );
        let got = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_str()
            .expect("runtime device identifier is utf8");
        assert_eq!(got, "C_ABI_RUNTIME_NODE");
        assert_eq!(
            seds_set_runtime_device_identifier(before.as_ptr() as *const c_char, before.len()),
            0
        );
        assert_eq!(seds_set_runtime_device_identifier(ptr::null(), 0), -10);
    }

    #[test]
    fn c_abi_dtype_info_allows_metadata_only_lookup_for_endpoint_types() {
        let ep_name = b"C_ABI_META_ONLY_EP";
        let ty_name = b"C_ABI_META_ONLY_TYPE";
        let ep = 224_u32;
        let ty = 225_u32;

        let _ = seds_dtype_remove_by_name(ty_name.as_ptr().cast(), ty_name.len());
        let _ = seds_endpoint_remove_by_name(ep_name.as_ptr().cast(), ep_name.len());

        assert_eq!(
            seds_endpoint_register(ep, ep_name.as_ptr().cast(), ep_name.len(), false),
            0
        );
        assert_eq!(
            seds_dtype_register(
                ty,
                ty_name.as_ptr().cast(),
                ty_name.len(),
                true,
                4,
                2,
                1,
                0,
                12,
                &ep,
                1,
            ),
            0
        );

        let mut info = SedsDataTypeInfo {
            exists: false,
            id: 0,
            is_static: false,
            element_count: 0,
            message_data_type: 0,
            message_class: 0,
            reliable: 0,
            priority: 0,
            e2e_encryption: 0,
            fixed_size: 0,
            endpoints: ptr::null(),
            num_endpoints: 0,
            name: ptr::null(),
            name_len: 0,
            description: ptr::null(),
            description_len: 0,
        };
        assert_eq!(
            seds_dtype_get_info_by_name(
                ty_name.as_ptr().cast(),
                ty_name.len(),
                ptr::null_mut(),
                0,
                &mut info,
            ),
            0
        );
        assert!(info.exists);
        assert_eq!(info.id, ty);
        assert_eq!(info.num_endpoints, 1);

        let mut endpoints = [0_u32; 1];
        assert_eq!(
            seds_dtype_get_info_by_name(
                ty_name.as_ptr().cast(),
                ty_name.len(),
                endpoints.as_mut_ptr(),
                endpoints.len(),
                &mut info,
            ),
            0
        );
        assert_eq!(endpoints[0], ep);

        assert_eq!(seds_dtype_remove(ty), 0);
        assert_eq!(seds_endpoint_remove(ep), 0);
    }

    #[test]
    fn router_c_abi_managed_variable_cache_roundtrips_packed_value() {
        crate::tests::ensure_common_test_schema();
        let ty = DataType::named("GPS_DATA");
        let endpoints = [DataEndpoint::named("RADIO")];
        let router = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
        assert!(!router.is_null());

        assert_eq!(seds_router_enable_managed_variable(router, ty), 0);
        let pkt = Packet::from_f32_slice(ty, &[4.0, 5.0, 6.0], &endpoints, 42).unwrap();
        let bytes = pack_packet(&pkt);
        assert_eq!(
            seds_router_seed_managed_variable_packed(router, bytes.as_ptr(), bytes.len()),
            0
        );
        let need = seds_router_cached_managed_variable_packed_len(router, ty);
        assert!(need > 0);
        let mut out = vec![0u8; need as usize];
        let got =
            seds_router_cached_managed_variable_packed(router, ty, out.as_mut_ptr(), out.len());
        assert_eq!(got, need);
        let decoded = unpack_packet(&out).unwrap();
        assert_eq!(decoded.data_type(), ty);
        assert_eq!(decoded.data_as_f32().unwrap(), vec![4.0, 5.0, 6.0]);

        seds_router_free(router);
    }

    #[test]
    fn router_c_abi_can_announce_and_poll_discovery() {
        let now_ms = Arc::new(AtomicU64::new(0));
        let hits = AtomicUsize::new(0);
        let side_name = b"NET";
        let mut did_queue = false;

        let router = Router::new_with_clock(
            RouterConfig::new(vec![EndpointHandler::new_packet_handler(
                DataEndpoint(101),
                |_pkt| Ok(()),
            )]),
            Box::new(TestClock {
                now_ms: now_ms.clone(),
            }),
        );
        let router = Box::into_raw(Box::new(SedsRouter {
            inner: Arc::from(router),
        }));

        let side_id = seds_router_add_side_packet(
            router,
            side_name.as_ptr() as *const c_char,
            side_name.len(),
            Some(pkt_counter_cb),
            (&hits as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        assert!(side_id >= 0);

        assert_eq!(seds_router_announce_discovery(router), 0);
        assert_eq!(seds_router_process_tx_queue(router), 0);
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        now_ms.store(DISCOVERY_FAST_INTERVAL_MS, Ordering::SeqCst);
        assert_eq!(seds_router_poll_discovery(router, &mut did_queue), 0);
        assert!(!did_queue);
        assert_eq!(seds_router_process_tx_queue(router), 0);
        // Stable cadence does not resend addresses/topology/schema.
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        now_ms.store(
            crate::discovery::DISCOVERY_SLOW_LINK_PING_INTERVAL_MS,
            Ordering::SeqCst,
        );
        assert_eq!(seds_router_poll_discovery(router, &mut did_queue), 0);
        assert_eq!(seds_router_process_tx_queue(router), 0);
        assert_eq!(hits.load(Ordering::SeqCst), 4);

        seds_router_free(router);
    }

    #[test]
    fn router_c_abi_queued_packed_ingress_retries_side_tx_and_relays() {
        let side_name_a = b"can";
        let side_name_b = b"uart";
        let tx_state = PackedTxState::default();

        let router = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
        assert!(!router.is_null());

        let side_a = seds_router_add_side_packed(
            router,
            side_name_a.as_ptr() as *const c_char,
            side_name_a.len(),
            Some(packed_ok_cb),
            ptr::null_mut(),
            true,
        );
        assert!(side_a >= 0);

        let side_b = seds_router_add_side_packed(
            router,
            side_name_b.as_ptr() as *const c_char,
            side_name_b.len(),
            Some(packed_retry_once_cb),
            (&tx_state as *const PackedTxState).cast_mut().cast(),
            true,
        );
        assert!(side_b >= 0);

        let pkt = Packet::from_f32_slice(DataType(100), &[1.0, 2.0, 3.0], &[DataEndpoint(101)], 33)
            .unwrap();
        let wire = pack_packet(&pkt);

        assert_eq!(
            seds_router_rx_packed_packet_to_queue_from_side(
                router,
                side_a as u32,
                wire.as_ptr(),
                wire.len(),
            ),
            0
        );
        assert_eq!(seds_router_process_all_queues_with_timeout(router, 0), 0);

        assert!(tx_state.attempts.load(Ordering::SeqCst) >= 2);
        let delivered = tx_state.delivered.lock().unwrap().clone();
        assert_eq!(count_packed_frames_of_type(&delivered, DataType(100)), 1);
        assert!(!delivered[0].is_empty());

        seds_router_free(router);
    }

    #[test]
    fn router_c_abi_remove_side_stops_discovery_tx() {
        let hits_a = AtomicUsize::new(0);
        let hits_b = AtomicUsize::new(0);
        let side_name_a = b"A";
        let side_name_b = b"B";

        let router = Router::new_with_clock(
            RouterConfig::new(vec![EndpointHandler::new_packet_handler(
                DataEndpoint(101),
                |_pkt| Ok(()),
            )]),
            Box::new(TestClock {
                now_ms: Arc::new(AtomicU64::new(0)),
            }),
        );
        let router = Box::into_raw(Box::new(SedsRouter {
            inner: Arc::from(router),
        }));

        let side_a = seds_router_add_side_packet(
            router,
            side_name_a.as_ptr() as *const c_char,
            side_name_a.len(),
            Some(pkt_counter_cb),
            (&hits_a as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        let side_b = seds_router_add_side_packet(
            router,
            side_name_b.as_ptr() as *const c_char,
            side_name_b.len(),
            Some(pkt_counter_cb),
            (&hits_b as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        assert!(side_a >= 0);
        assert!(side_b >= 0);
        assert_eq!(seds_router_remove_side(router, side_a), 0);
        assert_eq!(
            seds_router_remove_side(router, side_a),
            status_from_err(TelemetryError::BadArg)
        );

        assert_eq!(seds_router_announce_discovery(router), 0);
        assert_eq!(seds_router_process_tx_queue(router), 0);
        assert_eq!(hits_a.load(Ordering::SeqCst), 0);
        assert!(hits_b.load(Ordering::SeqCst) > 0);

        seds_router_free(router);
    }

    #[test]
    fn relay_c_abi_remove_side_stops_discovery_tx() {
        let hits_a = AtomicUsize::new(0);
        let hits_b = AtomicUsize::new(0);
        let side_name_a = b"A";
        let side_name_b = b"B";

        let relay = Relay::new(Box::new(TestClock {
            now_ms: Arc::new(AtomicU64::new(0)),
        }));
        let relay = Box::into_raw(Box::new(SedsRelay {
            inner: Arc::new(relay),
        }));

        let side_a = seds_relay_add_side_packet(
            relay,
            side_name_a.as_ptr() as *const c_char,
            side_name_a.len(),
            Some(pkt_counter_cb),
            (&hits_a as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        let side_b = seds_relay_add_side_packet(
            relay,
            side_name_b.as_ptr() as *const c_char,
            side_name_b.len(),
            Some(pkt_counter_cb),
            (&hits_b as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        assert!(side_a >= 0);
        assert!(side_b >= 0);
        assert_eq!(seds_relay_remove_side(relay, side_a), 0);
        assert_eq!(
            seds_relay_remove_side(relay, side_a),
            status_from_err(TelemetryError::BadArg)
        );

        let discovery_pkt = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
        unsafe {
            (*relay)
                .inner
                .rx_from_side(side_b as RelaySideId, discovery_pkt)
                .unwrap();
        }
        assert_eq!(seds_relay_process_rx_queue(relay), 0);
        hits_a.store(0, Ordering::SeqCst);
        hits_b.store(0, Ordering::SeqCst);

        assert_eq!(seds_relay_announce_discovery(relay), 0);
        assert_eq!(seds_relay_process_tx_queue(relay), 0);
        assert_eq!(hits_a.load(Ordering::SeqCst), 0);
        assert!(hits_b.load(Ordering::SeqCst) > 0);

        seds_relay_free(relay);
    }

    #[test]
    fn router_c_abi_runtime_routes_can_limit_local_tx_to_one_side() {
        let hits = AtomicUsize::new(0);
        let side_name_a = b"A";
        let side_name_b = b"B";

        let router = Router::new_with_clock(
            RouterConfig::new(vec![EndpointHandler::new_packet_handler(
                DataEndpoint(101),
                |_pkt| Ok(()),
            )]),
            Box::new(TestClock {
                now_ms: Arc::new(AtomicU64::new(0)),
            }),
        );
        let router = Box::into_raw(Box::new(SedsRouter {
            inner: Arc::from(router),
        }));

        let side_a = seds_router_add_side_packet(
            router,
            side_name_a.as_ptr() as *const c_char,
            side_name_a.len(),
            Some(pkt_counter_cb),
            (&hits as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        let side_b = seds_router_add_side_packet(
            router,
            side_name_b.as_ptr() as *const c_char,
            side_name_b.len(),
            Some(pkt_counter_cb),
            (&hits as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        assert!(side_a >= 0);
        assert!(side_b >= 0);
        assert_eq!(seds_router_set_route(router, -1, side_b, false), 0);

        assert_eq!(seds_router_announce_discovery(router), 0);
        assert_eq!(seds_router_process_tx_queue(router), 0);
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        seds_router_free(router);
    }

    #[test]
    fn router_c_abi_weighted_route_mode_splits_local_tx() {
        let hits_a = AtomicUsize::new(0);
        let hits_b = AtomicUsize::new(0);
        let side_name_a = b"A";
        let side_name_b = b"B";

        let router = Router::new_with_clock(
            RouterConfig::default(),
            Box::new(TestClock {
                now_ms: Arc::new(AtomicU64::new(0)),
            }),
        );
        let router = Box::into_raw(Box::new(SedsRouter {
            inner: Arc::from(router),
        }));

        let side_a = seds_router_add_side_packet(
            router,
            side_name_a.as_ptr() as *const c_char,
            side_name_a.len(),
            Some(pkt_counter_cb),
            (&hits_a as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        let side_b = seds_router_add_side_packet(
            router,
            side_name_b.as_ptr() as *const c_char,
            side_name_b.len(),
            Some(pkt_counter_cb),
            (&hits_b as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        let discovery_pkt_a =
            build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
        let discovery_pkt_b =
            build_discovery_announce("REMOTE_B", 1, &[DataEndpoint(101)]).unwrap();
        unsafe {
            (*router)
                .inner
                .rx_from_side(&discovery_pkt_a, side_a as usize)
                .unwrap();
            (*router)
                .inner
                .rx_from_side(&discovery_pkt_b, side_b as usize)
                .unwrap();
        }
        hits_a.store(0, Ordering::SeqCst);
        hits_b.store(0, Ordering::SeqCst);

        assert_eq!(seds_router_set_source_route_mode(router, -1, 1), 0);
        assert_eq!(seds_router_set_route_weight(router, -1, side_a, 2), 0);
        assert_eq!(seds_router_set_route_weight(router, -1, side_b, 1), 0);

        for seq in 0..6 {
            let pkt = Packet::from_f32_slice(
                DataType(100),
                &[seq as f32, seq as f32 + 1.0, seq as f32 + 2.0],
                &[DataEndpoint(101)],
                seq as u64,
            )
            .unwrap();
            unsafe {
                (*router).inner.tx(pkt).unwrap();
            }
        }

        assert_eq!(hits_a.load(Ordering::SeqCst), 4);
        assert_eq!(hits_b.load(Ordering::SeqCst), 2);

        seds_router_free(router);
    }

    #[test]
    fn router_c_abi_typed_routes_can_target_selected_sides() {
        let hits_a = PacketTypeCounter {
            hits: AtomicUsize::new(0),
            ty: DataType(100),
        };
        let hits_b = PacketTypeCounter {
            hits: AtomicUsize::new(0),
            ty: DataType(100),
        };
        let hits_c = PacketTypeCounter {
            hits: AtomicUsize::new(0),
            ty: DataType(100),
        };
        let side_name_a = b"A";
        let side_name_b = b"B";
        let side_name_c = b"C";

        let router = Router::new_with_clock(
            RouterConfig::default(),
            Box::new(TestClock {
                now_ms: Arc::new(AtomicU64::new(0)),
            }),
        );
        let router = Box::into_raw(Box::new(SedsRouter {
            inner: Arc::from(router),
        }));

        let side_a = seds_router_add_side_packet(
            router,
            side_name_a.as_ptr() as *const c_char,
            side_name_a.len(),
            Some(pkt_type_counter_cb),
            (&hits_a as *const PacketTypeCounter).cast_mut().cast(),
            false,
        );
        let side_b = seds_router_add_side_packet(
            router,
            side_name_b.as_ptr() as *const c_char,
            side_name_b.len(),
            Some(pkt_type_counter_cb),
            (&hits_b as *const PacketTypeCounter).cast_mut().cast(),
            false,
        );
        let side_c = seds_router_add_side_packet(
            router,
            side_name_c.as_ptr() as *const c_char,
            side_name_c.len(),
            Some(pkt_type_counter_cb),
            (&hits_c as *const PacketTypeCounter).cast_mut().cast(),
            false,
        );
        assert!(side_a >= 0);
        assert!(side_b >= 0);
        assert!(side_c >= 0);

        let discovery_b = build_discovery_announce("REMOTE_B", 0, &[DataEndpoint(101)]).unwrap();
        let discovery_c = build_discovery_announce("REMOTE_C", 1, &[DataEndpoint(101)]).unwrap();
        unsafe {
            assert_eq!(
                ok_or_status((*router).inner.rx_from_side(&discovery_b, side_b as usize)),
                0
            );
            assert_eq!(
                ok_or_status((*router).inner.rx_from_side(&discovery_c, side_c as usize)),
                0
            );
        }

        assert_eq!(
            seds_router_set_typed_route(router, -1, DataType(100).as_u32(), side_b, true),
            0
        );
        assert_eq!(
            seds_router_set_typed_route(router, -1, DataType(100).as_u32(), side_c, true),
            0
        );
        assert_eq!(seds_router_set_source_route_mode(router, -1, 0), 0);

        let pkt = Packet::from_f32_slice(DataType(100), &[1.0, 2.0, 3.0], &[DataEndpoint(101)], 1)
            .unwrap();
        unsafe {
            assert_eq!(ok_or_status((*router).inner.tx(pkt)), 0);
        }
        assert_eq!(hits_a.hits.load(Ordering::SeqCst), 0);
        assert_eq!(hits_b.hits.load(Ordering::SeqCst), 1);
        assert_eq!(hits_c.hits.load(Ordering::SeqCst), 1);

        assert_eq!(
            seds_router_clear_typed_route(router, -1, DataType(100).as_u32(), side_b),
            0
        );
        assert_eq!(
            seds_router_clear_typed_route(router, -1, DataType(100).as_u32(), side_c),
            0
        );

        let pkt = Packet::from_f32_slice(DataType(100), &[4.0, 5.0, 6.0], &[DataEndpoint(101)], 2)
            .unwrap();
        unsafe {
            assert_eq!(ok_or_status((*router).inner.tx(pkt)), 0);
        }
        assert_eq!(hits_a.hits.load(Ordering::SeqCst), 0);
        assert_eq!(
            hits_b.hits.load(Ordering::SeqCst) + hits_c.hits.load(Ordering::SeqCst),
            4
        );

        seds_router_free(router);
    }

    #[test]
    fn router_c_abi_periodic_runs_discovery_and_queue_processing() {
        let hits = AtomicUsize::new(0);
        let side_name = b"NET";

        let router = Router::new_with_clock(
            RouterConfig::new(vec![EndpointHandler::new_packet_handler(
                DataEndpoint(101),
                |_pkt| Ok(()),
            )]),
            Box::new(TestClock {
                now_ms: Arc::new(AtomicU64::new(0)),
            }),
        );
        let router = Box::into_raw(Box::new(SedsRouter {
            inner: Arc::from(router),
        }));

        let side_id = seds_router_add_side_packet(
            router,
            side_name.as_ptr() as *const c_char,
            side_name.len(),
            Some(pkt_counter_cb),
            (&hits as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        assert!(side_id >= 0);

        assert_eq!(seds_router_periodic_no_timesync(router, 0), 0);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        seds_router_free(router);
    }

    #[test]
    fn relay_c_abi_can_announce_and_poll_discovery() {
        let now_ms = Arc::new(AtomicU64::new(0));
        let hits = AtomicUsize::new(0);
        let side_name_a = b"A";
        let side_name_b = b"B";
        let mut did_queue = false;

        let relay = Relay::new(Box::new(TestClock {
            now_ms: now_ms.clone(),
        }));
        let relay = Box::into_raw(Box::new(SedsRelay {
            inner: Arc::new(relay),
        }));

        let side_a = seds_relay_add_side_packet(
            relay,
            side_name_a.as_ptr() as *const c_char,
            side_name_a.len(),
            Some(pkt_counter_cb),
            (&hits as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        let side_b = seds_relay_add_side_packet(
            relay,
            side_name_b.as_ptr() as *const c_char,
            side_name_b.len(),
            Some(pkt_counter_cb),
            (&hits as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        assert!(side_a >= 0);
        assert!(side_b >= 0);
        assert_eq!(seds_relay_set_route(relay, side_a, side_b, false), 0);

        let discovery_pkt = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
        unsafe {
            (*relay)
                .inner
                .rx_from_side(side_a as RelaySideId, discovery_pkt)
                .unwrap();
        }
        assert_eq!(seds_relay_process_rx_queue(relay), 0);
        assert_eq!(seds_relay_process_tx_queue(relay), 0);
        let hits_after_learning = hits.load(Ordering::SeqCst);

        assert_eq!(seds_relay_announce_discovery(relay), 0);
        assert_eq!(seds_relay_process_tx_queue(relay), 0);
        assert!(hits.load(Ordering::SeqCst) > hits_after_learning);

        now_ms.store(DISCOVERY_FAST_INTERVAL_MS, Ordering::SeqCst);
        assert_eq!(seds_relay_poll_discovery(relay, &mut did_queue), 0);
        if did_queue {
            assert_eq!(seds_relay_process_tx_queue(relay), 0);
            assert!(hits.load(Ordering::SeqCst) > hits_after_learning);
        }

        seds_relay_free(relay);
    }

    #[test]
    fn relay_c_abi_periodic_runs_discovery_and_queue_processing() {
        let hits = AtomicUsize::new(0);
        let side_name_a = b"A";
        let side_name_b = b"B";

        let relay = Relay::new(Box::new(TestClock {
            now_ms: Arc::new(AtomicU64::new(0)),
        }));
        let relay = Box::into_raw(Box::new(SedsRelay {
            inner: Arc::new(relay),
        }));

        let side_a = seds_relay_add_side_packet(
            relay,
            side_name_a.as_ptr() as *const c_char,
            side_name_a.len(),
            Some(pkt_counter_cb),
            (&hits as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        let side_b = seds_relay_add_side_packet(
            relay,
            side_name_b.as_ptr() as *const c_char,
            side_name_b.len(),
            Some(pkt_counter_cb),
            (&hits as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        assert!(side_a >= 0);
        assert!(side_b >= 0);

        let discovery_pkt = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
        unsafe {
            (*relay)
                .inner
                .rx_from_side(side_a as RelaySideId, discovery_pkt)
                .unwrap();
        }

        assert_eq!(seds_relay_periodic(relay, 0), 0);
        let hits_after_learning = hits.load(Ordering::SeqCst);
        assert_eq!(seds_relay_periodic(relay, 0), 0);
        // Each healthy side receives a compact reachability summary plus the
        // changed topology nodes, not a complete topology restart.
        assert_eq!(hits.load(Ordering::SeqCst), hits_after_learning + 4);

        seds_relay_free(relay);
    }

    #[test]
    fn router_c_abi_runtime_stats_json_has_expected_schema() {
        let router = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
        assert!(!router.is_null());

        let side_name = b"UPLINK";
        let side_id = seds_router_add_side_packed(
            router,
            side_name.as_ptr() as *const c_char,
            side_name.len(),
            Some(packed_ok_cb),
            ptr::null_mut(),
            false,
        );
        assert!(side_id >= 0);

        let discovery = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
        unsafe {
            assert_eq!(
                ok_or_status((*router).inner.rx_from_side(&discovery, side_id as usize)),
                0
            );
        }

        let topology: Value = serde_json::from_str(&export_router_json(
            router,
            seds_router_export_topology_len,
            seds_router_export_topology,
        ))
        .unwrap();
        assert_topology_json_shape(&topology, "TEST_PLATFORM");

        let runtime: Value = serde_json::from_str(&export_router_json(
            router,
            seds_router_export_runtime_stats_len,
            seds_router_export_runtime_stats,
        ))
        .unwrap();
        assert_runtime_json_shape(&runtime, "UPLINK");

        seds_router_free(router);
    }

    #[test]
    fn router_c_abi_packed_profile_sets_compact_side_options() {
        let router = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
        assert!(!router.is_null());

        let side_name = b"PROFILE_UPLINK";
        let side_id = seds_router_add_side_packed_profile(
            router,
            side_name.as_ptr() as *const c_char,
            side_name.len(),
            Some(packed_ok_cb),
            ptr::null_mut(),
            false,
            SEDS_SIDE_TRANSPORT_PROFILE_IPV4_LIKE,
            0,
            0,
            2,
        );
        assert!(side_id >= 0);
        assert_eq!(
            seds_router_add_side_packed_profile(
                router,
                side_name.as_ptr() as *const c_char,
                side_name.len(),
                Some(packed_ok_cb),
                ptr::null_mut(),
                false,
                99,
                0,
                0,
                2,
            ),
            status_from_err(TelemetryError::BadArg)
        );

        let runtime: Value = serde_json::from_str(&export_router_json(
            router,
            seds_router_export_runtime_stats_len,
            seds_router_export_runtime_stats,
        ))
        .unwrap();
        let side = runtime
            .get("sides")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .find(|side| side.get("side_name").and_then(Value::as_str) == Some("PROFILE_UPLINK"))
            .unwrap();
        assert_eq!(
            side.get("side_transport_profile").and_then(Value::as_str),
            Some("ipv4_like")
        );
        assert_eq!(
            side.get("compact_header_target_bytes")
                .and_then(Value::as_u64),
            Some(crate::router::IPV4_LIKE_COMPACT_HEADER_TARGET_BYTES as u64)
        );
        assert_eq!(
            side.get("max_side_transport_templates")
                .and_then(Value::as_u64),
            Some(2)
        );
        assert_eq!(
            side.get("header_template_enabled").and_then(Value::as_bool),
            Some(true)
        );

        seds_router_free(router);
    }

    #[test]
    fn router_c_abi_profile_callback_preserves_priority_through_chunks() {
        let router = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
        assert!(!router.is_null());
        let priorities = Mutex::new(Vec::<u8>::new());
        let side_name = b"PRIORITY_UPLINK";
        let side_id = seds_router_add_side_packed_profile_with_priority(
            router,
            side_name.as_ptr().cast(),
            side_name.len(),
            Some(packed_priority_cb),
            (&priorities as *const Mutex<Vec<u8>>).cast_mut().cast(),
            false,
            SEDS_SIDE_TRANSPORT_PROFILE_IPV6_LIKE,
            24,
            0,
            8,
        );
        assert!(side_id >= 0);
        assert_eq!(seds_router_announce_discovery(router), 0);
        assert_eq!(seds_router_process_tx_queue(router), 0);
        let priorities = priorities.lock().unwrap();
        assert!(priorities.len() > 1, "discovery should be chunked");
        assert_eq!(priorities.first(), Some(&255));
        assert!(priorities.iter().all(|priority| *priority >= 254));
        assert!(
            priorities.contains(&254),
            "chunked schema transfer should yield to route discovery"
        );
        drop(priorities);
        seds_router_free(router);
    }

    #[test]
    fn relay_c_abi_runtime_stats_json_has_expected_schema() {
        let relay = seds_relay_new(None, ptr::null_mut());
        assert!(!relay.is_null());

        let side_name = b"UPLINK";
        let side_id = seds_relay_add_side_packed(
            relay,
            side_name.as_ptr() as *const c_char,
            side_name.len(),
            Some(packed_ok_cb),
            ptr::null_mut(),
            false,
        );
        assert!(side_id >= 0);

        let discovery = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
        unsafe {
            (*relay)
                .inner
                .rx_from_side(side_id as RelaySideId, discovery)
                .unwrap();
        }
        assert_eq!(seds_relay_process_rx_queue(relay), 0);

        let topology: Value = serde_json::from_str(&export_relay_json(
            relay,
            seds_relay_export_topology_len,
            seds_relay_export_topology,
        ))
        .unwrap();
        assert_topology_json_shape(&topology, "RELAY");

        let runtime: Value = serde_json::from_str(&export_relay_json(
            relay,
            seds_relay_export_runtime_stats_len,
            seds_relay_export_runtime_stats,
        ))
        .unwrap();
        assert_runtime_json_shape(&runtime, "UPLINK");

        seds_relay_free(relay);
    }

    #[test]
    fn relay_c_abi_packed_profile_sets_compact_side_options() {
        let relay = seds_relay_new(None, ptr::null_mut());
        assert!(!relay.is_null());

        let side_name = b"PROFILE_UPLINK";
        let side_id = seds_relay_add_side_packed_profile(
            relay,
            side_name.as_ptr() as *const c_char,
            side_name.len(),
            Some(packed_ok_cb),
            ptr::null_mut(),
            false,
            SEDS_SIDE_TRANSPORT_PROFILE_IPV4_LIKE,
            0,
            0,
            3,
        );
        assert!(side_id >= 0);
        assert_eq!(
            seds_relay_add_side_packed_profile(
                relay,
                side_name.as_ptr() as *const c_char,
                side_name.len(),
                Some(packed_ok_cb),
                ptr::null_mut(),
                false,
                99,
                0,
                0,
                3,
            ),
            status_from_err(TelemetryError::BadArg)
        );

        let runtime: Value = serde_json::from_str(&export_relay_json(
            relay,
            seds_relay_export_runtime_stats_len,
            seds_relay_export_runtime_stats,
        ))
        .unwrap();
        let side = runtime
            .get("sides")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .find(|side| side.get("side_name").and_then(Value::as_str) == Some("PROFILE_UPLINK"))
            .unwrap();
        assert_eq!(
            side.get("side_transport_profile").and_then(Value::as_str),
            Some("ipv4_like")
        );
        assert_eq!(
            side.get("compact_header_target_bytes")
                .and_then(Value::as_u64),
            Some(crate::relay::IPV4_LIKE_COMPACT_HEADER_TARGET_BYTES as u64)
        );
        assert_eq!(
            side.get("max_side_transport_templates")
                .and_then(Value::as_u64),
            Some(3)
        );
        assert_eq!(
            side.get("header_template_enabled").and_then(Value::as_bool),
            Some(true)
        );

        seds_relay_free(relay);
    }

    #[test]
    fn c_abi_memory_counters_validate_buffers_and_keep_output_bounds() {
        let router = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
        assert!(!router.is_null());
        assert_eq!(
            seds_router_copy_memory_counters(router, ptr::null_mut(), 0),
            16
        );
        assert!(seds_router_copy_memory_counters(ptr::null_mut(), ptr::null_mut(), 0) < 0);
        assert!(seds_router_copy_memory_counters(router, ptr::null_mut(), 1) < 0);
        let mut words = [u32::MAX; 18];
        assert_eq!(
            seds_router_copy_memory_counters(router, words.as_mut_ptr(), 2),
            16
        );
        assert_eq!(words[0], 1);
        assert_ne!(words[1], u32::MAX);
        assert!(words[2..].iter().all(|word| *word == u32::MAX));
        assert_eq!(
            seds_router_copy_memory_counters(router, words.as_mut_ptr(), 18),
            16
        );
        assert_eq!(&words[16..], &[u32::MAX, u32::MAX]);
        let misaligned = (words.as_mut_ptr() as *mut u8)
            .wrapping_add(1)
            .cast::<u32>();
        assert!(seds_router_copy_memory_counters(router, misaligned, 1) < 0);
        seds_router_free(router);
    }

    #[test]
    fn typed_native_logging_keeps_bytes_padding_unaligned_inputs_and_queue_ownership() {
        use std::sync::Mutex;
        let endpoint =
            crate::config::register_endpoint_with_description("TYPED_NATIVE_SINK", "", false)
                .unwrap();
        let register = |name, count, kind| {
            crate::config::register_data_type_with_description(
                name,
                "",
                MessageElement::Static(count, kind, crate::MessageClass::Data),
                &[endpoint],
                crate::ReliableMode::None,
                16,
            )
            .unwrap()
        };
        let ty = register("TYPED_NATIVE_16", 16, crate::MessageDataType::UInt8);
        let odd = register("TYPED_NATIVE_ODD", 3, crate::MessageDataType::UInt8);
        let empty = register("TYPED_NATIVE_EMPTY", 0, crate::MessageDataType::NoData);
        let dynamic = crate::config::register_data_type_with_description(
            "TYPED_NATIVE_DYNAMIC",
            "",
            MessageElement::Dynamic(crate::MessageDataType::UInt8, crate::MessageClass::Data),
            &[endpoint],
            crate::ReliableMode::None,
            16,
        )
        .unwrap();
        for queued in [false, true] {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let sink = seen.clone();
            let router = Router::new_with_clock(
                RouterConfig::new([EndpointHandler::new_packet_handler(
                    endpoint,
                    move |packet| {
                        sink.lock()
                            .unwrap()
                            .push((packet.data_type(), packet.payload().to_vec()));
                        Ok(())
                    },
                )]),
                Box::new(|| 0u64),
            );
            let mut handle = SedsRouter {
                inner: Arc::new(router),
            };
            let mut stamp = 0u64;
            for (kind, width) in [
                (0, 1),
                (0, 2),
                (0, 4),
                (0, 8),
                (0, 16),
                (1, 1),
                (1, 2),
                (1, 4),
                (1, 8),
                (1, 16),
                (2, 4),
                (2, 8),
            ] {
                let mut input = vec![0x55u8];
                input.extend(0u8..24);
                stamp += 1;
                assert_eq!(
                    seds_router_log_typed_ex(
                        &mut handle,
                        ty.as_u32(),
                        input[1..].as_ptr().cast(),
                        16 / width,
                        width,
                        kind,
                        &stamp,
                        queued
                    ),
                    0
                );
                input.fill(0xff);
                handle.inner.drain_queues_with_timeout(0).unwrap();
                assert_eq!(
                    seen.lock().unwrap().last().unwrap().1,
                    (0u8..16).collect::<Vec<_>>()
                );
            }
            for count in [0usize, 8, 24] {
                let input = (0u8..24).collect::<Vec<_>>();
                stamp += 1;
                let pointer = if count == 0 {
                    ptr::null()
                } else {
                    input.as_ptr().cast()
                };
                assert_eq!(
                    seds_router_log_typed_ex(
                        &mut handle,
                        ty.as_u32(),
                        pointer,
                        count,
                        1,
                        0,
                        &stamp,
                        queued
                    ),
                    0
                );
                handle.inner.drain_queues_with_timeout(0).unwrap();
                let mut expected = vec![0; 16];
                let copied = count.min(16);
                expected[..copied].copy_from_slice(&input[..copied]);
                assert_eq!(seen.lock().unwrap().last().unwrap().1, expected);
            }
            stamp += 1;
            assert_eq!(
                seds_router_log_typed_ex(
                    &mut handle,
                    empty.as_u32(),
                    ptr::null(),
                    0,
                    4,
                    2,
                    &stamp,
                    queued
                ),
                0
            );
            handle.inner.drain_queues_with_timeout(0).unwrap();
            assert_eq!(seen.lock().unwrap().last().unwrap(), &(empty, vec![]));
            assert!(
                seds_router_log_typed_ex(
                    &mut handle,
                    dynamic.as_u32(),
                    ptr::null(),
                    0,
                    1,
                    0,
                    &stamp,
                    queued
                ) < 0
            );
            let input = [0u8; 32];
            for (message, count, width, kind) in [
                (odd, 1, 4, 0),
                (ty, usize::MAX, 16, 0),
                (ty, 4, 4, 3),
                (ty, 16, 1, 2),
            ] {
                assert!(
                    seds_router_log_typed_ex(
                        &mut handle,
                        message.as_u32(),
                        input.as_ptr().cast(),
                        count,
                        width,
                        kind,
                        &stamp,
                        queued
                    ) < 0
                );
            }
        }
    }

    #[test]
    fn c_abi_queue_counters_validate_buffers_and_keep_output_bounds() {
        let router = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
        assert!(!router.is_null());
        assert_eq!(
            seds_router_copy_queue_counters(router, ptr::null_mut(), 0),
            16
        );
        assert!(seds_router_copy_queue_counters(ptr::null_mut(), ptr::null_mut(), 0) < 0);
        assert!(seds_router_copy_queue_counters(router, ptr::null_mut(), 1) < 0);
        let mut words = [u32::MAX; 18];
        assert_eq!(
            seds_router_copy_queue_counters(router, words.as_mut_ptr(), 2),
            16
        );
        assert_eq!(words[0], 1);
        assert_ne!(words[1], u32::MAX);
        assert!(words[2..].iter().all(|word| *word == u32::MAX));
        assert_eq!(
            seds_router_copy_queue_counters(router, words.as_mut_ptr(), 18),
            16
        );
        assert_eq!(&words[16..], &[u32::MAX, u32::MAX]);
        let misaligned = (words.as_mut_ptr() as *mut u8)
            .wrapping_add(1)
            .cast::<u32>();
        assert!(seds_router_copy_queue_counters(router, misaligned, 1) < 0);
        seds_router_free(router);
    }

    #[test]
    fn c_abi_sender_id_setters_update_exported_topology() {
        let router = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
        assert!(!router.is_null());
        let side_name = b"UPLINK";
        let side_id = seds_router_add_side_packed(
            router,
            side_name.as_ptr() as *const c_char,
            side_name.len(),
            Some(packed_ok_cb),
            ptr::null_mut(),
            false,
        );
        assert!(side_id >= 0);
        let discovery = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
        unsafe {
            assert_eq!(
                ok_or_status((*router).inner.rx_from_side(&discovery, side_id as usize)),
                0
            );
        }
        let router_sender = b"ROUTER_RUNTIME";
        assert_eq!(
            seds_router_set_sender_id(
                router,
                router_sender.as_ptr() as *const c_char,
                router_sender.len(),
            ),
            0
        );
        let router_topology: Value = serde_json::from_str(&export_router_json(
            router,
            seds_router_export_topology_len,
            seds_router_export_topology,
        ))
        .unwrap();
        assert_topology_json_shape(&router_topology, "ROUTER_RUNTIME");
        assert_eq!(seds_router_configure_address(router, 2, 0x1020_3040), 0);
        let mut address = 0;
        assert_eq!(seds_router_current_address(router, &mut address), 0);
        assert_eq!(address, 0x1020_3040);
        assert_eq!(seds_router_configure_address(router, 9, 0), -10);
        let preferred_master = b"GS";
        assert_eq!(
            seds_router_set_preferred_discovery_master(
                router,
                preferred_master.as_ptr() as *const c_char,
                preferred_master.len(),
            ),
            0
        );
        unsafe {
            assert_eq!(
                (*router).inner.preferred_discovery_master().as_deref(),
                Some("GS")
            );
        }
        assert_eq!(
            seds_router_set_preferred_discovery_master(router, ptr::null(), 0),
            0
        );
        unsafe {
            assert_eq!((*router).inner.preferred_discovery_master(), None);
        }
        seds_router_free(router);

        let relay = seds_relay_new(None, ptr::null_mut());
        assert!(!relay.is_null());
        let relay_side_id = seds_relay_add_side_packed(
            relay,
            side_name.as_ptr() as *const c_char,
            side_name.len(),
            Some(packed_ok_cb),
            ptr::null_mut(),
            false,
        );
        assert!(relay_side_id >= 0);
        let relay_discovery =
            build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
        unsafe {
            (*relay)
                .inner
                .rx_from_side(relay_side_id as RelaySideId, relay_discovery)
                .unwrap();
        }
        assert_eq!(seds_relay_process_rx_queue(relay), 0);
        let relay_sender = b"RELAY_RUNTIME";
        assert_eq!(
            seds_relay_set_sender_id(
                relay,
                relay_sender.as_ptr() as *const c_char,
                relay_sender.len(),
            ),
            0
        );
        let relay_topology: Value = serde_json::from_str(&export_relay_json(
            relay,
            seds_relay_export_topology_len,
            seds_relay_export_topology,
        ))
        .unwrap();
        assert_topology_json_shape(&relay_topology, "RELAY_RUNTIME");
        seds_relay_free(relay);
    }

    #[test]
    fn relay_c_abi_runtime_routes_can_limit_discovery_to_one_side() {
        let hits_a = AtomicUsize::new(0);
        let hits_b = AtomicUsize::new(0);
        let side_name_a = b"A";
        let side_name_b = b"B";

        let relay = Relay::new(Box::new(TestClock {
            now_ms: Arc::new(AtomicU64::new(0)),
        }));
        let relay = Box::into_raw(Box::new(SedsRelay {
            inner: Arc::new(relay),
        }));

        let side_a = seds_relay_add_side_packet(
            relay,
            side_name_a.as_ptr() as *const c_char,
            side_name_a.len(),
            Some(pkt_counter_cb),
            (&hits_a as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        let side_b = seds_relay_add_side_packet(
            relay,
            side_name_b.as_ptr() as *const c_char,
            side_name_b.len(),
            Some(pkt_counter_cb),
            (&hits_b as *const AtomicUsize).cast_mut().cast(),
            false,
        );
        assert!(side_a >= 0);
        assert!(side_b >= 0);

        let discovery_pkt = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
        unsafe {
            (*relay)
                .inner
                .rx_from_side(side_a as RelaySideId, discovery_pkt)
                .unwrap();
        }
        assert_eq!(seds_relay_process_rx_queue(relay), 0);
        assert_eq!(seds_relay_process_tx_queue(relay), 0);
        hits_a.store(0, Ordering::SeqCst);
        hits_b.store(0, Ordering::SeqCst);

        assert_eq!(seds_relay_set_route(relay, -1, side_b, false), 0);
        assert_eq!(seds_relay_announce_discovery(relay), 0);
        assert_eq!(seds_relay_process_tx_queue(relay), 0);
        assert!(hits_a.load(Ordering::SeqCst) > 0);
        assert_eq!(hits_b.load(Ordering::SeqCst), 0);

        seds_relay_free(relay);
    }

    #[test]
    fn relay_c_abi_typed_routes_can_target_selected_sides() {
        let hits_a = PacketTypeCounter {
            hits: AtomicUsize::new(0),
            ty: DataType(100),
        };
        let hits_b = PacketTypeCounter {
            hits: AtomicUsize::new(0),
            ty: DataType(100),
        };
        let hits_c = PacketTypeCounter {
            hits: AtomicUsize::new(0),
            ty: DataType(100),
        };
        let hits_d = PacketTypeCounter {
            hits: AtomicUsize::new(0),
            ty: DataType(100),
        };
        let side_name_a = b"A";
        let side_name_b = b"B";
        let side_name_c = b"C";
        let side_name_d = b"D";

        let relay = Relay::new(Box::new(TestClock {
            now_ms: Arc::new(AtomicU64::new(0)),
        }));
        let relay = Box::into_raw(Box::new(SedsRelay {
            inner: Arc::new(relay),
        }));

        let side_a = seds_relay_add_side_packet(
            relay,
            side_name_a.as_ptr() as *const c_char,
            side_name_a.len(),
            Some(pkt_type_counter_cb),
            (&hits_a as *const PacketTypeCounter).cast_mut().cast(),
            false,
        );
        let side_b = seds_relay_add_side_packet(
            relay,
            side_name_b.as_ptr() as *const c_char,
            side_name_b.len(),
            Some(pkt_type_counter_cb),
            (&hits_b as *const PacketTypeCounter).cast_mut().cast(),
            false,
        );
        let side_c = seds_relay_add_side_packet(
            relay,
            side_name_c.as_ptr() as *const c_char,
            side_name_c.len(),
            Some(pkt_type_counter_cb),
            (&hits_c as *const PacketTypeCounter).cast_mut().cast(),
            false,
        );
        let side_d = seds_relay_add_side_packet(
            relay,
            side_name_d.as_ptr() as *const c_char,
            side_name_d.len(),
            Some(pkt_type_counter_cb),
            (&hits_d as *const PacketTypeCounter).cast_mut().cast(),
            false,
        );
        assert!(side_a >= 0);
        assert!(side_b >= 0);
        assert!(side_c >= 0);
        assert!(side_d >= 0);
        let discovery_b = build_discovery_announce("REMOTE_B", 0, &[DataEndpoint(101)]).unwrap();
        let discovery_d = build_discovery_announce("REMOTE_D", 1, &[DataEndpoint(101)]).unwrap();
        unsafe {
            (*relay)
                .inner
                .rx_from_side(side_b as RelaySideId, discovery_b)
                .unwrap();
            (*relay)
                .inner
                .rx_from_side(side_d as RelaySideId, discovery_d)
                .unwrap();
        }
        assert_eq!(seds_relay_process_all_queues(relay), 0);
        hits_a.hits.store(0, Ordering::SeqCst);
        hits_b.hits.store(0, Ordering::SeqCst);
        hits_c.hits.store(0, Ordering::SeqCst);
        hits_d.hits.store(0, Ordering::SeqCst);

        assert_eq!(
            seds_relay_set_typed_route(relay, side_a, DataType(100).as_u32(), side_b, true),
            0
        );
        assert_eq!(
            seds_relay_set_typed_route(relay, side_a, DataType(100).as_u32(), side_d, true),
            0
        );
        assert_eq!(seds_relay_set_source_route_mode(relay, side_a, 0), 0);

        let pkt = Packet::from_f32_slice(DataType(100), &[1.0, 2.0, 3.0], &[DataEndpoint(101)], 1)
            .unwrap();
        unsafe {
            (*relay)
                .inner
                .rx_from_side(side_a as RelaySideId, pkt)
                .unwrap();
        }
        assert_eq!(seds_relay_process_all_queues(relay), 0);
        assert_eq!(hits_a.hits.load(Ordering::SeqCst), 0);
        assert_eq!(hits_b.hits.load(Ordering::SeqCst), 1);
        assert_eq!(hits_c.hits.load(Ordering::SeqCst), 0);
        assert_eq!(hits_d.hits.load(Ordering::SeqCst), 1);

        seds_relay_free(relay);
    }
}

#[cfg(all(test, feature = "std"))]
mod pending_copy_contract_tests {
    use super::*;
    #[test]
    fn caller_storage_contract_rejects_null_misaligned_and_oversized_arrays() {
        use crate::diagnostics::ReliablePendingRow;
        assert_eq!(core::mem::size_of::<ReliablePendingRow>(), 64);
        let mut handle = SedsRouter {
            inner: Arc::new(Router::new(RouterConfig::new([]))),
        };
        let r = &mut handle as *mut SedsRouter;
        let mut row = ReliablePendingRow {
            packet_id: 42,
            ..Default::default()
        };
        let bad = status_from_err(TelemetryError::BadArg);
        assert_eq!(
            seds_router_copy_reliable_pending(ptr::null_mut(), 0, &mut row, 1),
            bad
        );
        assert_eq!(
            seds_router_copy_reliable_pending(r, 0, ptr::null_mut(), 1),
            bad
        );
        let misaligned = (&mut row as *mut ReliablePendingRow)
            .cast::<u8>()
            .wrapping_add(1)
            .cast();
        assert_eq!(seds_router_copy_reliable_pending(r, 0, misaligned, 1), bad);
        assert_eq!(
            seds_router_copy_reliable_pending(r, 0, &mut row, isize::MAX as usize / 64 + 1),
            bad
        );
        assert_eq!(
            seds_router_copy_reliable_pending(r, 0, ptr::null_mut(), 0),
            0
        );
        assert_eq!(
            seds_router_copy_reliable_pending(r, usize::MAX, &mut row, 1),
            0
        );
        assert_eq!(row, ReliablePendingRow::default());
    }
}

#[cfg(all(test, feature = "std"))]
#[path = "tests/best_effort_endpoint_fanout.rs"]
mod best_effort_endpoint_fanout;

#[cfg(all(test, feature = "std"))]
#[path = "tests/c_api_sender_identity_match.rs"]
mod sender_identity_match_tests;

#[cfg(all(test, feature = "std", feature = "timesync"))]
#[path = "tests/c_api_timesync_epoch.rs"]
mod timesync_epoch_tests;
