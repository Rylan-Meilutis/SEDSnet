//! Router lifecycle, identity and addressing.

use super::*;

/// Router constructor (no TX callback; sides are added separately).
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_new(
    now_ms_cb: CNowMs,
    user: *mut c_void,
    handlers: *const SedsLocalEndpointDesc,
    n_handlers: usize,
) -> *mut SedsRouter {
    seds_router_new_impl(SedsRouterNewOptions {
        now_ms_cb,
        user,
        handlers,
        n_handlers,
        e2e_mode: RouterConfig::default_e2e_encryption_mode(),
        e2e_key_id: 0,
        memory: RuntimeMemoryConfig::default(),
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_new_ex(
    now_ms_cb: CNowMs,
    user: *mut c_void,
    handlers: *const SedsLocalEndpointDesc,
    n_handlers: usize,
    e2e_mode: u8,
    e2e_key_id: u32,
) -> *mut SedsRouter {
    let Some(e2e_mode) = router_e2e_mode_from_code(e2e_mode) else {
        return ptr::null_mut();
    };
    seds_router_new_impl(SedsRouterNewOptions {
        now_ms_cb,
        user,
        handlers,
        n_handlers,
        e2e_mode,
        e2e_key_id,
        memory: RuntimeMemoryConfig::default(),
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_new_with_memory(
    now_ms_cb: CNowMs,
    user: *mut c_void,
    handlers: *const SedsLocalEndpointDesc,
    n_handlers: usize,
    e2e_mode: u8,
    e2e_key_id: u32,
    memory: *const SedsRuntimeMemoryConfig,
) -> *mut SedsRouter {
    let Some(e2e_mode) = router_e2e_mode_from_code(e2e_mode) else {
        return ptr::null_mut();
    };
    let Ok(memory) = runtime_memory_from_ffi(memory) else {
        return ptr::null_mut();
    };
    seds_router_new_impl(SedsRouterNewOptions {
        now_ms_cb,
        user,
        handlers,
        n_handlers,
        e2e_mode,
        e2e_key_id,
        memory,
    })
}

fn router_e2e_mode_from_code(code: u8) -> Option<RouterE2eEncryptionMode> {
    match code {
        0 => Some(RouterE2eEncryptionMode::Disabled),
        1 => Some(RouterE2eEncryptionMode::RequiredOnly),
        2 => Some(RouterE2eEncryptionMode::Preferred),
        3 => Some(RouterE2eEncryptionMode::ForceAll),
        _ => None,
    }
}

struct SedsRouterNewOptions {
    now_ms_cb: CNowMs,
    user: *mut c_void,
    handlers: *const SedsLocalEndpointDesc,
    n_handlers: usize,
    e2e_mode: RouterE2eEncryptionMode,
    e2e_key_id: u32,
    memory: RuntimeMemoryConfig,
}

/// Keeps endpoint storage alive for the entire callback, including the heap fallback.
pub(super) fn with_packet_view<T>(pkt: &Packet, callback: impl FnOnce(&SedsPacketView) -> T) -> T {
    let mut stack_eps: [u32; STACK_EPS] = [0; STACK_EPS];
    let (endpoints_ptr, num_endpoints, _owned_vec): (*const u32, usize, Option<Vec<u32>>) =
        if pkt.endpoints().len() <= STACK_EPS {
            for (i, e) in pkt.endpoints().iter().enumerate() {
                stack_eps[i] = e.as_u32();
            }
            (stack_eps.as_ptr(), pkt.endpoints().len(), None)
        } else {
            let mut eps_u32 = Vec::with_capacity(pkt.endpoints().len());
            for e in pkt.endpoints().iter() {
                eps_u32.push(e.as_u32());
            }
            let ptr = eps_u32.as_ptr();
            let len = eps_u32.len();
            (ptr, len, Some(eps_u32))
        };

    let sender_bytes = pkt.sender().as_bytes();
    let view = SedsPacketView {
        ty: pkt.data_type().as_u32(),
        data_size: pkt.data_size(),
        sender: sender_bytes.as_ptr() as *const c_char,
        sender_len: sender_bytes.len(),
        endpoints: endpoints_ptr,
        num_endpoints,
        timestamp: pkt.timestamp(),
        payload: pkt.payload().as_ptr(),
        payload_len: pkt.payload().len(),
        time_epoch: pkt.time_epoch(),
    };

    callback(&view)
}

fn seds_router_new_impl(opts: SedsRouterNewOptions) -> *mut SedsRouter {
    // Build handler vector
    let mut v: Vec<EndpointHandler> = Vec::new();
    if opts.n_handlers > 0 && !opts.handlers.is_null() {
        v.reserve(opts.n_handlers.saturating_mul(2));
        let slice = unsafe { slice::from_raw_parts(opts.handlers, opts.n_handlers) };
        for desc in slice {
            let endpoint = DataEndpoint(desc.endpoint);
            if endpoint_is_router_internal(endpoint) {
                return ptr::null_mut();
            }

            // Common user ctx for either callback kind
            let user_addr = desc.user as usize;

            // If a PACKET handler is provided, register it
            if let Some(cb_fn) = desc.packet_handler {
                let eh = EndpointHandler::new_packet_handler(endpoint, move |pkt: &Packet| {
                    let code = with_packet_view(pkt, |view| {
                        cb_fn(view as *const _, user_addr as *mut c_void)
                    });
                    if code == status_from_result_code(SedsResult::SedsOk) {
                        Ok(())
                    } else {
                        Err(TelemetryError::Io("handler error"))
                    }
                });

                v.push(eh);
            }

            // If a PACKED handler is provided, register it
            if let Some(cb_fn) = desc.packed_handler {
                let eh = EndpointHandler::new_packed_handler(endpoint, move |bytes: &[u8]| {
                    let code = cb_fn(bytes.as_ptr(), bytes.len(), user_addr as *mut c_void);
                    if code == status_from_result_code(SedsResult::SedsOk) {
                        Ok(())
                    } else {
                        Err(TelemetryError::Io("handler error"))
                    }
                });

                v.push(eh);
            }
        }
    }

    let cfg = {
        let cfg = RouterConfig::new(v)
            .with_e2e_encryption(opts.e2e_mode)
            .with_e2e_key_id(opts.e2e_key_id);
        let Ok(cfg) = cfg.with_memory_config(opts.memory) else {
            return ptr::null_mut();
        };
        #[cfg(feature = "timesync")]
        let cfg = cfg.with_timesync(TimeSyncConfig::default());
        cfg
    };

    #[cfg(feature = "std")]
    let router = if opts.now_ms_cb.is_some() {
        Router::new_with_clock(
            cfg,
            Box::new(FfiClock {
                cb: opts.now_ms_cb,
                user_addr: opts.user as usize,
            }),
        )
    } else {
        Router::new(cfg)
    };

    #[cfg(not(feature = "std"))]
    let router = Router::new_with_clock(
        cfg,
        Box::new(FfiClock {
            cb: opts.now_ms_cb,
            user_addr: opts.user as usize,
        }),
    );

    Box::into_raw(Box::new(SedsRouter {
        inner: Arc::from(router),
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_free(r: *mut SedsRouter) {
    if r.is_null() {
        return;
    }
    {
        let router = unsafe { &(*r).inner };
        let _ = router.announce_leave();
        let _ = router.process_tx_queue();
    }
    unsafe {
        drop(Box::from_raw(r));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_sender_id(
    r: *mut SedsRouter,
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
    let router = unsafe { &mut *r };
    router.inner.set_sender(sender_id);
    status_from_result_code(SedsResult::SedsOk)
}

/// Prefer a named discovery master, independently of time-sync leadership.
/// Passing a zero-length hostname restores topology-based election.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_preferred_discovery_master(
    r: *mut SedsRouter,
    hostname: *const c_char,
    hostname_len: usize,
) -> i32 {
    if r.is_null() || (hostname_len > 0 && hostname.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let hostname = if hostname_len == 0 {
        None
    } else {
        let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(hostname), hostname_len) };
        match from_utf8(bytes) {
            Ok(value) => Some(value),
            Err(_) => return status_from_err(TelemetryError::BadArg),
        }
    };
    let router = unsafe { &(*r).inner };
    router.set_preferred_discovery_master(hostname);
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_current_address(r: *mut SedsRouter, out_address: *mut u32) -> i32 {
    if r.is_null() || out_address.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    unsafe { *out_address = router.current_address() };
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_configure_address(
    r: *mut SedsRouter,
    address_mode: u8,
    requested_address: u32,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let address = if requested_address == 0 {
        1
    } else {
        requested_address
    };
    let mode = match address_mode {
        0 => AddressAssignmentMode::Dynamic,
        1 => AddressAssignmentMode::Requested(address),
        2 => AddressAssignmentMode::Static(address),
        _ => return status_from_err(TelemetryError::BadArg),
    };
    let router = unsafe { &(*r).inner };
    ok_or_status(router.set_address_assignment(mode).map(|_| ()))
}

/// Match a counted UTF-8 sender identity to a fixed station name (see
/// `Router::sender_matches_station`): as `seds_router_sender_matches_hostname`,
/// plus the station name's own compact identity when the receiver knows no
/// other identity for that address. Returns false for null/empty/invalid
/// inputs and compact collisions. Does not allocate.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_sender_matches_station(
    r: *const SedsRouter,
    sender: *const c_char,
    sender_len: usize,
    station: *const c_char,
    station_len: usize,
) -> bool {
    if r.is_null()
        || sender.is_null()
        || station.is_null()
        || sender_len == 0
        || station_len == 0
        || sender_len > isize::MAX as usize
        || station_len > isize::MAX as usize
    {
        return false;
    }
    let sender = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(sender), sender_len) };
    let station = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(station), station_len) };
    let (Ok(sender), Ok(station)) = (from_utf8(sender), from_utf8(station)) else {
        return false;
    };
    unsafe { &(*r).inner }.sender_matches_station(sender, station)
}

/// Match a counted UTF-8 sender identity to a literal expected hostname.
/// Returns false for null/empty/invalid inputs or unknown/ambiguous aliases.
/// Input spans must be readable for their lengths; no output storage is needed.
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_sender_matches_hostname(
    r: *const SedsRouter,
    sender: *const c_char,
    sender_len: usize,
    expected_hostname: *const c_char,
    hostname_len: usize,
) -> bool {
    if r.is_null()
        || sender.is_null()
        || expected_hostname.is_null()
        || sender_len == 0
        || hostname_len == 0
        || sender_len > isize::MAX as usize
        || hostname_len > isize::MAX as usize
    {
        return false;
    }
    let sender = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(sender), sender_len) };
    let hostname =
        unsafe { slice::from_raw_parts(c_char_ptr_as_u8(expected_hostname), hostname_len) };
    let (Ok(sender), Ok(hostname)) = (from_utf8(sender), from_utf8(hostname)) else {
        return false;
    };
    unsafe { &(*r).inner }.sender_matches_hostname(sender, hostname)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_resolve_hostname_address(
    r: *mut SedsRouter,
    hostname: *const c_char,
    hostname_len: usize,
    out_address: *mut u32,
) -> i32 {
    if r.is_null() || out_address.is_null() || (hostname_len > 0 && hostname.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let hostname = if hostname_len == 0 {
        ""
    } else {
        let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(hostname), hostname_len) };
        match from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => return status_from_err(TelemetryError::BadArg),
        }
    };
    let router = unsafe { &(*r).inner };
    let Some(entry) = router.resolve_hostname(hostname) else {
        return status_from_err(TelemetryError::BadArg);
    };
    unsafe { *out_address = entry.address };
    status_from_result_code(SedsResult::SedsOk)
}
