//! Typed logging, queue counters and sender identity in exported topology.

use super::*;

#[test]
fn typed_native_logging_keeps_bytes_padding_unaligned_inputs_and_queue_ownership() {
    use std::sync::Mutex;
    let endpoint =
        crate::config::register_endpoint_with_description("TYPED_NATIVE_SINK", "", false).unwrap();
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
    // The C flag is an `int`: any non-zero value queues.
    for queued in [0, 1, 2, -1] {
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
    let preferred_master = b"N0";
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
            Some("N0")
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
    let relay_discovery = build_discovery_announce("REMOTE_A", 0, &[DataEndpoint(101)]).unwrap();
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
