//! Runtime statistics JSON, side transport profiles and memory counters.

use super::*;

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
fn c_abi_link_estimates_and_destination_paths() {
    let router = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
    let relay = seds_relay_new(None, ptr::null_mut());
    let name = b"LINK";
    let side = seds_router_add_side_packed(
        router,
        name.as_ptr() as *const c_char,
        name.len(),
        Some(packed_ok_cb),
        ptr::null_mut(),
        false,
    );
    let relay_side = seds_relay_add_side_packed(
        relay,
        name.as_ptr() as *const c_char,
        name.len(),
        Some(packed_ok_cb),
        ptr::null_mut(),
        false,
    );
    assert_eq!(
        seds_router_set_side_link_estimate(router, side, 2_400, 60_000),
        0
    );
    assert_eq!(
        seds_relay_set_side_link_estimate(relay, relay_side, 11_520, 2_000),
        0
    );
    assert!(seds_router_set_side_link_estimate(router, 99, 1, 1) < 0);
    assert!(seds_router_set_side_link_estimate(router, -1, 1, 1) < 0);
    assert!(seds_router_set_side_link_estimate(ptr::null_mut(), 0, 1, 1) < 0);
    assert!(seds_relay_set_side_link_estimate(relay, 99, 1, 1) < 0);

    let runtime: Value = serde_json::from_str(&export_router_json(
        router,
        seds_router_export_runtime_stats_len,
        seds_router_export_runtime_stats,
    ))
    .unwrap();
    let adaptive = &runtime["sides"][0]["adaptive"];
    assert_eq!(adaptive["estimated_capacity_bps"], 2_400);
    assert_eq!(adaptive["latency_us"], 60_000);
    assert_eq!(adaptive["capacity_source"], 3);
    assert_eq!(adaptive["health"], "healthy");
    let relay_runtime: Value = serde_json::from_str(&export_relay_json(
        relay,
        seds_relay_export_runtime_stats_len,
        seds_relay_export_runtime_stats,
    ))
    .unwrap();
    assert_eq!(relay_runtime["sides"][0]["adaptive"]["latency_us"], 2_000);

    // Nothing measured to a board yet: an empty array.
    let paths: Value = serde_json::from_str(&export_router_json(
        router,
        seds_router_export_destination_paths_len,
        seds_router_export_destination_paths,
    ))
    .unwrap();
    assert_eq!(paths, Value::Array(Vec::new()));
    let relay_paths: Value = serde_json::from_str(&export_relay_json(
        relay,
        seds_relay_export_destination_paths_len,
        seds_relay_export_destination_paths,
    ))
    .unwrap();
    assert_eq!(relay_paths, Value::Array(Vec::new()));
    assert!(seds_router_export_destination_paths_len(ptr::null_mut()) < 0);

    seds_router_free(router);
    seds_relay_free(relay);
}

#[test]
fn destination_paths_json_rows_have_every_field() {
    let rows = [crate::diagnostics::DestinationPathStats {
        destination: 7,
        sender_id: Some("BOARD \"A\"".into()),
        side_id: 1,
        side_name: "RADIO".into(),
        latency_us: 30_000,
        samples: 3,
        last_sample_ms: 1234,
        first_hop_capacity_bps: 2_400,
        source: "timesync",
    }];
    let doc: Value = serde_json::from_str(&destination_paths_to_json(&rows)).unwrap();
    let row = &doc[0];
    assert_eq!(row["destination"], 7);
    assert_eq!(row["sender_id"], "BOARD \"A\"");
    assert_eq!(row["side_id"], 1);
    assert_eq!(row["side_name"], "RADIO");
    assert_eq!(row["latency_us"], 30_000);
    assert_eq!(row["samples"], 3);
    assert_eq!(row["last_sample_ms"], 1234);
    assert_eq!(row["first_hop_capacity_bps"], 2_400);
    assert_eq!(row["source"], "timesync");
}
