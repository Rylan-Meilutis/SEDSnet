//! C ABI unit tests and the shared callbacks and JSON shape checks they use.

use super::*;
use crate::discovery::{DISCOVERY_FAST_INTERVAL_MS, build_discovery_announce};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use serde_json::Value;
use std::ffi::CStr;
use std::sync::Mutex;

mod buffer_args;
mod config;
mod discovery_routes;
#[cfg(feature = "fec")]
mod fec_reentry;
mod logging_topology;
mod stats_profiles;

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
    let endpoint = crate::config::register_endpoint("C_ABI_UNSIGNED_BYTES_SINK", false).unwrap();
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
            // The queue flag is a C `int`: any non-zero value queues.
            2
        ),
        0
    );
    assert!(captured.lock().unwrap().is_empty(), "queued, not delivered");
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
extern "C" fn busy_priority(bytes: *const u8, len: usize, _priority: u8, user: *mut c_void) -> i32 {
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
            0 => {
                seds_router_add_side_packed(r, core::ptr::null(), 0, Some(busy_packed), user, false)
            }
            1 => {
                seds_router_add_side_packet(r, core::ptr::null(), 0, Some(busy_packet), user, false)
            }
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
    assert!(adaptive.get("capacity_source").unwrap().is_u64());
    assert!(adaptive.get("latency_us").unwrap().is_u64());
    assert!(adaptive.get("latency_samples").unwrap().is_u64());
    assert!(adaptive.get("loss_per_1024").unwrap().is_u64());
    assert!(adaptive.get("backlog_us").unwrap().is_u64());
    assert!(adaptive.get("rx_gap_ms").unwrap().is_u64());
    assert!(adaptive.get("last_rx_ms").unwrap().is_u64());
    assert!(adaptive.get("health").unwrap().is_string());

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

/// The zstd workspace C functions are built whenever `zstd-workspace` is,
/// also without `compact-bundle` and `batch-delta` (they were once gated on
/// `compact-bundle` too, leaving the header's declarations unresolved).
#[cfg(feature = "zstd-workspace")]
#[test]
fn zstd_workspace_c_functions_build_without_compact_bundle() {
    let (mut dec, mut enc) = (0usize, 0usize);
    assert_eq!(
        super::batch::seds_zstd_workspace_sizes(true, true, 11, &mut dec, &mut enc),
        0
    );
    assert!(dec > 0 && enc > 0);
    let _: extern "C" fn(bool, bool, u32) -> i32 = super::batch::seds_init_zstd_workspace;
    let _: extern "C" fn() = super::batch::seds_release_zstd_workspace;
}
