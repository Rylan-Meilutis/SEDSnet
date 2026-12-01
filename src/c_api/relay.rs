//! Relay lifecycle, sides, routes and queues.

use super::*;

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_new(now_ms_cb: CNowMs, user: *mut c_void) -> *mut SedsRelay {
    seds_relay_new_with_memory(now_ms_cb, user, ptr::null())
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_new_with_memory(
    now_ms_cb: CNowMs,
    user: *mut c_void,
    memory: *const SedsRuntimeMemoryConfig,
) -> *mut SedsRelay {
    let clock: Box<dyn Clock + Send + Sync> = if now_ms_cb.is_some() {
        Box::new(FfiClock {
            cb: now_ms_cb,
            user_addr: user as usize,
        })
    } else {
        #[cfg(feature = "std")]
        {
            let start = std::time::Instant::now();
            Box::new(move || start.elapsed().as_millis() as u64)
        }
        #[cfg(not(feature = "std"))]
        {
            Box::new(FfiClock {
                cb: None,
                user_addr: user as usize,
            })
        }
    };
    let Ok(memory) = runtime_memory_from_ffi(memory) else {
        return ptr::null_mut();
    };

    let Ok(cfg) = RelayConfig::default().with_memory_config(memory) else {
        return ptr::null_mut();
    };
    let relay = Relay::new_with_config(cfg, clock);
    Box::into_raw(Box::new(SedsRelay {
        inner: Arc::new(relay),
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_free(r: *mut SedsRelay) {
    if r.is_null() {
        return;
    }
    {
        let relay = unsafe { &(*r).inner };
        let _ = relay.announce_leave();
        let _ = relay.process_tx_queue();
    }
    unsafe {
        drop(Box::from_raw(r));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_sender_id(
    r: *mut SedsRelay,
    sender: *const c_char,
    sender_len: usize,
) -> i32 {
    if r.is_null() || (sender_len > 0 && sender.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let sender_id = if sender_len == 0 {
        ""
    } else {
        let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(sender), sender_len) };
        match from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => return status_from_err(TelemetryError::BadArg),
        }
    };
    let relay = unsafe { &mut *r };
    relay.inner.set_sender(sender_id);
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_announce_discovery(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.announce_discovery())
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_announce_leave(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.announce_leave())
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_poll_discovery(r: *mut SedsRelay, out_did_queue: *mut bool) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    match relay.poll_discovery() {
        Ok(did_queue) => {
            if !out_did_queue.is_null() {
                unsafe { *out_did_queue = did_queue };
            }
            status_from_result_code(SedsResult::SedsOk)
        }
        Err(e) => status_from_err(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_periodic(r: *mut SedsRelay, timeout_ms: u32) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.periodic(timeout_ms))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_add_side_packed(
    r: *mut SedsRelay,
    name: *const c_char,
    name_len: usize,
    tx: CTransmit,
    tx_user: *mut c_void,
    reliable_enabled: bool,
) -> i32 {
    seds_relay_add_side_packed_impl(
        r,
        name,
        name_len,
        tx,
        tx_user,
        reliable_enabled,
        PackedSideMode::Normal,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_add_side_packed_small_packets(
    r: *mut SedsRelay,
    name: *const c_char,
    name_len: usize,
    tx: CTransmit,
    tx_user: *mut c_void,
    reliable_enabled: bool,
    max_frame_bytes: usize,
) -> i32 {
    seds_relay_add_side_packed_impl(
        r,
        name,
        name_len,
        tx,
        tx_user,
        reliable_enabled,
        PackedSideMode::SmallPackets { max_frame_bytes },
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_add_side_packed_profile(
    r: *mut SedsRelay,
    name: *const c_char,
    name_len: usize,
    tx: CTransmit,
    tx_user: *mut c_void,
    reliable_enabled: bool,
    profile: u32,
    max_frame_bytes: usize,
    compact_header_target_bytes: usize,
    max_side_transport_templates: usize,
) -> i32 {
    let profile = match side_transport_profile_from_code(profile) {
        Ok(profile) => profile,
        Err(err) => return status_from_err(err),
    };
    seds_relay_add_side_packed_impl(
        r,
        name,
        name_len,
        tx,
        tx_user,
        reliable_enabled,
        PackedSideMode::Profile {
            profile,
            max_frame_bytes,
            compact_header_target_bytes,
            max_side_transport_templates,
        },
    )
}

fn seds_relay_add_side_packed_impl(
    r: *mut SedsRelay,
    name: *const c_char,
    name_len: usize,
    tx: CTransmit,
    tx_user: *mut c_void,
    reliable_enabled: bool,
    mode: PackedSideMode,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }

    let side_name = if name.is_null() || name_len == 0 {
        String::new()
    } else {
        let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
        match from_utf8(bytes) {
            Ok(s) => String::from(s),
            Err(_) => String::new(),
        }
    };

    let relay = unsafe { &(*r).inner };

    let tx_closure = tx.map(|f| {
        let user_addr = tx_user as usize;
        move |bytes: &[u8]| -> TelemetryResult<()> {
            let code = f(bytes.as_ptr(), bytes.len(), user_addr as *mut c_void);
            side_callback_result(code, "relay tx error")
        }
    });

    let Some(tx_fn) = tx_closure else {
        return status_from_err(TelemetryError::BadArg);
    };

    let opts = match mode {
        PackedSideMode::Normal => RelaySideOptions {
            reliable_enabled,
            link_local_enabled: false,
            ..RelaySideOptions::default()
        },
        PackedSideMode::SmallPackets { max_frame_bytes } => RelaySideOptions {
            reliable_enabled,
            link_local_enabled: false,
            header_template_enabled: max_frame_bytes != 0,
            max_frame_bytes,
            ..RelaySideOptions::default()
        },
        PackedSideMode::Profile {
            profile,
            max_frame_bytes,
            compact_header_target_bytes,
            max_side_transport_templates,
        } => {
            let mut opts = relay_side_options_for_profile(
                reliable_enabled,
                profile,
                max_frame_bytes,
                compact_header_target_bytes,
                max_side_transport_templates,
            );
            opts.link_local_enabled = false;
            opts
        }
    };
    let side_id: RelaySideId = relay.add_side_packed_with_options(side_name, tx_fn, opts);
    side_id as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_add_side_packet(
    r: *mut SedsRelay,
    name: *const c_char,
    name_len: usize,
    tx: CEndpointHandler,
    tx_user: *mut c_void,
    reliable_enabled: bool,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }

    let side_name = if name.is_null() || name_len == 0 {
        String::new()
    } else {
        let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
        match from_utf8(bytes) {
            Ok(s) => String::from(s),
            Err(_) => String::new(),
        }
    };

    let relay = unsafe { &(*r).inner };

    let Some(cb_fn) = tx else {
        return status_from_err(TelemetryError::BadArg);
    };

    let user_addr = tx_user as usize;

    let tx_closure = move |pkt: &Packet| -> TelemetryResult<()> {
        let code = with_packet_view(pkt, |view| {
            cb_fn(view as *const _, user_addr as *mut c_void)
        });
        side_callback_result(code, "relay packet tx error")
    };

    let opts = RelaySideOptions {
        reliable_enabled,
        link_local_enabled: false,
        ..RelaySideOptions::default()
    };
    let side_id: RelaySideId = relay.add_side_packet_with_options(side_name, tx_closure, opts);
    side_id as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_remove_side(r: *mut SedsRelay, side_id: i32) -> i32 {
    if r.is_null() || side_id < 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.remove_side(side_id as usize))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_side_ingress_enabled(
    r: *mut SedsRelay,
    side_id: i32,
    enabled: bool,
) -> i32 {
    if r.is_null() || side_id < 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.set_side_ingress_enabled(side_id as usize, enabled))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_side_egress_enabled(
    r: *mut SedsRelay,
    side_id: i32,
    enabled: bool,
) -> i32 {
    if r.is_null() || side_id < 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.set_side_egress_enabled(side_id as usize, enabled))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_side_link_estimate(
    r: *mut SedsRelay,
    side_id: i32,
    rate_bps: u64,
    latency_us: u32,
) -> i32 {
    if r.is_null() || side_id < 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.set_side_link_estimate(side_id as usize, rate_bps, latency_us))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_note_side_link_probe_sample(
    r: *mut SedsRelay,
    side_id: i32,
    bytes: usize,
    duration_ms: u64,
) -> i32 {
    if r.is_null() || side_id < 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.note_side_link_probe_sample(side_id as usize, bytes, duration_ms))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_route(
    r: *mut SedsRelay,
    src_side_id: i32,
    dst_side_id: i32,
    enabled: bool,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(relay.set_route(src, dst_side_id as usize, enabled))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_clear_route(
    r: *mut SedsRelay,
    src_side_id: i32,
    dst_side_id: i32,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(relay.clear_route(src, dst_side_id as usize))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_typed_route(
    r: *mut SedsRelay,
    src_side_id: i32,
    ty: u32,
    dst_side_id: i32,
    enabled: bool,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let ty = match dtype_from_u32(ty) {
        Ok(ty) => ty,
        Err(err) => return status_from_err(err),
    };
    let relay = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(relay.set_typed_route(src, ty, dst_side_id as usize, enabled))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_clear_typed_route(
    r: *mut SedsRelay,
    src_side_id: i32,
    ty: u32,
    dst_side_id: i32,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let ty = match dtype_from_u32(ty) {
        Ok(ty) => ty,
        Err(err) => return status_from_err(err),
    };
    let relay = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(relay.clear_typed_route(src, ty, dst_side_id as usize))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_source_route_mode(
    r: *mut SedsRelay,
    src_side_id: i32,
    mode: i32,
) -> i32 {
    if r.is_null() || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let mode = match route_selection_mode_from_i32(mode) {
        Ok(mode) => mode,
        Err(err) => return status_from_err(err),
    };
    let relay = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(relay.set_source_route_mode(src, mode))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_clear_source_route_mode(r: *mut SedsRelay, src_side_id: i32) -> i32 {
    if r.is_null() || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(relay.clear_source_route_mode(src))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_route_weight(
    r: *mut SedsRelay,
    src_side_id: i32,
    dst_side_id: i32,
    weight: u32,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(relay.set_route_weight(src, dst_side_id as usize, weight))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_clear_route_weight(
    r: *mut SedsRelay,
    src_side_id: i32,
    dst_side_id: i32,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(relay.clear_route_weight(src, dst_side_id as usize))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_route_priority(
    r: *mut SedsRelay,
    src_side_id: i32,
    dst_side_id: i32,
    priority: u32,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(relay.set_route_priority(src, dst_side_id as usize, priority))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_clear_route_priority(
    r: *mut SedsRelay,
    src_side_id: i32,
    dst_side_id: i32,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(relay.clear_route_priority(src, dst_side_id as usize))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_rx_packed_from_side(
    r: *mut SedsRelay,
    side_id: u32,
    bytes: *const u8,
    len: usize,
) -> i32 {
    if r.is_null() || (len > 0 && bytes.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }

    let relay = unsafe { &(*r).inner };
    let slice = unsafe { slice::from_raw_parts(bytes, len) };

    ok_or_status(relay.rx_packed_from_side(side_id as usize, slice))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_rx_packet_from_side(
    r: *mut SedsRelay,
    side_id: u32,
    view: *const SedsPacketView,
) -> i32 {
    if r.is_null() || view.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }

    let relay = unsafe { &(*r).inner };

    let pkt = match view_to_packet(unsafe { &*view }) {
        Ok(p) => p,
        Err(_) => return status_from_err(TelemetryError::InvalidType),
    };

    ok_or_status(relay.rx_from_side(side_id as usize, pkt))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_process_rx_queue(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.process_rx_queue())
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_process_tx_queue(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.process_tx_queue())
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_process_all_queues(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.process_all_queues())
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_clear_queues(r: *mut SedsRelay) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    relay.clear_queues();
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_process_rx_queue_with_timeout(
    r: *mut SedsRelay,
    timeout_ms: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.process_rx_queue_with_timeout(timeout_ms))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_process_tx_queue_with_timeout(
    r: *mut SedsRelay,
    timeout_ms: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.process_tx_queue_with_timeout(timeout_ms))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_process_all_queues_with_timeout(
    r: *mut SedsRelay,
    timeout_ms: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.process_all_queues_with_timeout(timeout_ms))
}

/// Drain queued work; the application must poll periodic maintenance separately.
#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_drain_queues_with_timeout(r: *mut SedsRelay, timeout_ms: u32) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let relay = unsafe { &(*r).inner };
    ok_or_status(relay.drain_queues_with_timeout(timeout_ms))
}
