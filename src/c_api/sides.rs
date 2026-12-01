//! Router side registration, side flags and route policy.

use super::*;

pub(super) enum PackedSideMode {
    Normal,
    SmallPackets {
        max_frame_bytes: usize,
    },
    Profile {
        profile: SideTransportProfile,
        max_frame_bytes: usize,
        compact_header_target_bytes: usize,
        max_side_transport_templates: usize,
    },
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_add_side_packed(
    r: *mut SedsRouter,
    name: *const c_char,
    name_len: usize,
    tx: CTransmit,
    tx_user: *mut c_void,
    reliable_enabled: bool,
) -> i32 {
    seds_router_add_side_packed_impl(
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
pub extern "C" fn seds_router_add_side_packed_small_packets(
    r: *mut SedsRouter,
    name: *const c_char,
    name_len: usize,
    tx: CTransmit,
    tx_user: *mut c_void,
    reliable_enabled: bool,
    max_frame_bytes: usize,
) -> i32 {
    seds_router_add_side_packed_impl(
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
pub extern "C" fn seds_router_add_side_packed_profile(
    r: *mut SedsRouter,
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
    seds_router_add_side_packed_impl(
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

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_add_side_packed_profile_with_priority(
    r: *mut SedsRouter,
    name: *const c_char,
    name_len: usize,
    tx: CPrioritizedTransmit,
    tx_user: *mut c_void,
    reliable_enabled: bool,
    profile: u32,
    max_frame_bytes: usize,
    compact_header_target_bytes: usize,
    max_side_transport_templates: usize,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let profile = match side_transport_profile_from_code(profile) {
        Ok(profile) => profile,
        Err(err) => return status_from_err(err),
    };
    let side_name = if name.is_null() || name_len == 0 {
        String::new()
    } else {
        let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
        match from_utf8(bytes) {
            Ok(s) => String::from(s),
            Err(_) => String::new(),
        }
    };
    let Some(callback) = tx else {
        return status_from_err(TelemetryError::BadArg);
    };
    let user_addr = tx_user as usize;
    let tx_fn = move |bytes: &[u8], priority: u8| -> TelemetryResult<()> {
        let code = callback(
            bytes.as_ptr(),
            bytes.len(),
            priority,
            user_addr as *mut c_void,
        );
        side_callback_result(code, "router side tx error")
    };
    let mut opts = router_side_options_for_profile(
        reliable_enabled,
        profile,
        max_frame_bytes,
        compact_header_target_bytes,
        max_side_transport_templates,
    );
    opts.link_local_enabled = false;
    let router = unsafe { &(*r).inner };
    router.add_side_packed_with_priority_and_options(side_name, tx_fn, opts) as i32
}

fn seds_router_add_side_packed_impl(
    r: *mut SedsRouter,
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

    let router = unsafe { &(*r).inner };

    let tx_closure = tx.map(|f| {
        let user_addr = tx_user as usize;
        move |bytes: &[u8]| -> TelemetryResult<()> {
            let code = f(bytes.as_ptr(), bytes.len(), user_addr as *mut c_void);
            side_callback_result(code, "router side tx error")
        }
    });

    let Some(tx_fn) = tx_closure else {
        return status_from_err(TelemetryError::BadArg);
    };

    let opts = match mode {
        PackedSideMode::Normal => RouterSideOptions {
            reliable_enabled,
            link_local_enabled: false,
            ..RouterSideOptions::default()
        },
        PackedSideMode::SmallPackets { max_frame_bytes } => RouterSideOptions {
            reliable_enabled,
            link_local_enabled: false,
            header_template_enabled: true,
            max_frame_bytes,
            ..RouterSideOptions::default()
        },
        PackedSideMode::Profile {
            profile,
            max_frame_bytes,
            compact_header_target_bytes,
            max_side_transport_templates,
        } => {
            let mut opts = router_side_options_for_profile(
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

    let side_id = router.add_side_packed_with_options(side_name, tx_fn, opts);
    side_id as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_add_side_packet(
    r: *mut SedsRouter,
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

    let router = unsafe { &(*r).inner };

    let Some(cb_fn) = tx else {
        return status_from_err(TelemetryError::BadArg);
    };

    let user_addr = tx_user as usize;

    let tx_closure = move |pkt: &Packet| -> TelemetryResult<()> {
        let code = with_packet_view(pkt, |view| {
            cb_fn(view as *const _, user_addr as *mut c_void)
        });
        side_callback_result(code, "router side tx error")
    };

    let opts = RouterSideOptions {
        reliable_enabled,
        link_local_enabled: false,
        ..RouterSideOptions::default()
    };

    let side_id = router.add_side_packet_with_options(side_name, tx_closure, opts);
    side_id as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_remove_side(r: *mut SedsRouter, side_id: i32) -> i32 {
    if r.is_null() || side_id < 0 {
        return status_from_err(TelemetryError::BadArg);
    }

    let router = unsafe { &(*r).inner };
    ok_or_status(router.remove_side(side_id as usize))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_side_ingress_enabled(
    r: *mut SedsRouter,
    side_id: i32,
    enabled: bool,
) -> i32 {
    if r.is_null() || side_id < 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.set_side_ingress_enabled(side_id as usize, enabled))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_side_egress_enabled(
    r: *mut SedsRouter,
    side_id: i32,
    enabled: bool,
) -> i32 {
    if r.is_null() || side_id < 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.set_side_egress_enabled(side_id as usize, enabled))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_note_side_link_probe_sample(
    r: *mut SedsRouter,
    side_id: i32,
    bytes: usize,
    duration_ms: u64,
) -> i32 {
    if r.is_null() || side_id < 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.note_side_link_probe_sample(side_id as usize, bytes, duration_ms))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_side_link_estimate(
    r: *mut SedsRouter,
    side_id: i32,
    rate_bps: u64,
    latency_us: u32,
) -> i32 {
    if r.is_null() || side_id < 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.set_side_link_estimate(side_id as usize, rate_bps, latency_us))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_route(
    r: *mut SedsRouter,
    src_side_id: i32,
    dst_side_id: i32,
    enabled: bool,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(router.set_route(src, dst_side_id as usize, enabled))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_clear_route(
    r: *mut SedsRouter,
    src_side_id: i32,
    dst_side_id: i32,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(router.clear_route(src, dst_side_id as usize))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_typed_route(
    r: *mut SedsRouter,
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
    let router = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(router.set_typed_route(src, ty, dst_side_id as usize, enabled))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_clear_typed_route(
    r: *mut SedsRouter,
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
    let router = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(router.clear_typed_route(src, ty, dst_side_id as usize))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_source_route_mode(
    r: *mut SedsRouter,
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
    let router = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(router.set_source_route_mode(src, mode))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_clear_source_route_mode(r: *mut SedsRouter, src_side_id: i32) -> i32 {
    if r.is_null() || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(router.clear_source_route_mode(src))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_route_weight(
    r: *mut SedsRouter,
    src_side_id: i32,
    dst_side_id: i32,
    weight: u32,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(router.set_route_weight(src, dst_side_id as usize, weight))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_clear_route_weight(
    r: *mut SedsRouter,
    src_side_id: i32,
    dst_side_id: i32,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(router.clear_route_weight(src, dst_side_id as usize))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_route_priority(
    r: *mut SedsRouter,
    src_side_id: i32,
    dst_side_id: i32,
    priority: u32,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(router.set_route_priority(src, dst_side_id as usize, priority))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_clear_route_priority(
    r: *mut SedsRouter,
    src_side_id: i32,
    dst_side_id: i32,
) -> i32 {
    if r.is_null() || dst_side_id < 0 || src_side_id < -1 {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    let src = if src_side_id < 0 {
        None
    } else {
        Some(src_side_id as usize)
    };
    ok_or_status(router.clear_route_priority(src, dst_side_id as usize))
}

/// Opt one packed egress into latest pending reports. -1 disables; IDs0..126.
#[cfg(feature = "latest-value-egress")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_latest_value_side(r: *mut SedsRouter, side: i32) -> i32 {
    if r.is_null() || !(-1..127).contains(&side) {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(unsafe { &(*r).inner }.set_latest_value_side((side >= 0).then_some(side as usize)))
}

/// Opt one relay packed egress into latest pending reports. -1 disables; IDs0..126.
#[cfg(feature = "latest-value-egress")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_relay_set_latest_value_side(r: *mut SedsRelay, side: i32) -> i32 {
    if r.is_null() || !(-1..127).contains(&side) {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(unsafe { &(*r).inner }.set_latest_value_side((side >= 0).then_some(side as usize)))
}

/// Declare a side point to point (one peer): header templates are used
/// before discovery has heard that peer. See `SideOptions::point_to_point`.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_side_point_to_point(
    r: *mut SedsRouter,
    side_id: u32,
    enabled: bool,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(unsafe { &(*r).inner }.set_side_point_to_point(side_id as usize, enabled))
}
