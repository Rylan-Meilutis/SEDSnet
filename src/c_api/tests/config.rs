//! Reserved handlers, runtime memory/tuning settings, device identifier and schema info.

use super::*;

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
    let router = seds_router_new_with_memory(None, ptr::null_mut(), ptr::null(), 0, 2, 0, &memory);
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
        seds_router_new_with_memory(None, ptr::null_mut(), ptr::null(), 0, 2, 0, &bad).is_null()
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
        batch_max_delay_ms: 0,
        batch_bypass_priority: 0,
        batch_max_bytes: 0,
        batch_zstd_min_items: 0,
    };
    assert_eq!(seds_get_runtime_tuning_config(&mut cfg), 0);
    assert!(cfg.static_string_length > 0);
    assert!(cfg.reliable_max_pending > 0);
    assert_eq!(cfg.batch_max_bytes, crate::config::BATCH_MAX_BYTES);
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
    let got = seds_router_cached_managed_variable_packed(router, ty, out.as_mut_ptr(), out.len());
    assert_eq!(got, need);
    let decoded = unpack_packet(&out).unwrap();
    assert_eq!(decoded.data_type(), ty);
    assert_eq!(decoded.data_as_f32().unwrap(), vec![4.0, 5.0, 6.0]);

    seds_router_free(router);
}
