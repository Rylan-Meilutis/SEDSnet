//! P2P service ports, messages and streams.

use super::*;

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_bind_p2p_port(
    r: *mut SedsRouter,
    port: u16,
    cb: CP2pHandler,
    user: *mut c_void,
) -> i32 {
    if r.is_null() || cb.is_none() {
        return status_from_err(TelemetryError::BadArg);
    }
    let cb_fn = cb.unwrap();
    let user_addr = user as usize;
    let router = unsafe { &(*r).inner };
    ok_or_status(router.bind_p2p_port(port, move |msg| {
        let view = SedsP2pMessageView {
            source_hostname: msg.source_hostname.as_ptr() as *const c_char,
            source_hostname_len: msg.source_hostname.len(),
            source_address: msg.source_address,
            source_port: msg.source_port,
            destination_port: msg.destination_port,
            payload: msg.payload.as_ptr(),
            payload_len: msg.payload.len(),
        };
        let code = cb_fn(&view as *const _, user_addr as *mut c_void);
        if code == status_from_result_code(SedsResult::SedsOk) {
            Ok(())
        } else {
            Err(TelemetryError::Io("p2p handler error"))
        }
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_clear_p2p_port(r: *mut SedsRouter, port: u16) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    router.clear_p2p_port(port);
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_send_p2p_to_hostname(
    r: *mut SedsRouter,
    hostname: *const c_char,
    hostname_len: usize,
    dst_port: u16,
    src_port: u16,
    payload: *const u8,
    payload_len: usize,
) -> i32 {
    if r.is_null()
        || (hostname_len > 0 && hostname.is_null())
        || (payload_len > 0 && payload.is_null())
    {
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
    let payload = if payload_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(payload, payload_len) }
    };
    let router = unsafe { &(*r).inner };
    ok_or_status(router.send_p2p_to_hostname(hostname, dst_port, src_port, payload))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_send_p2p_to_address(
    r: *mut SedsRouter,
    address: u32,
    dst_port: u16,
    src_port: u16,
    payload: *const u8,
    payload_len: usize,
) -> i32 {
    if r.is_null() || (payload_len > 0 && payload.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let payload = if payload_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(payload, payload_len) }
    };
    let router = unsafe { &(*r).inner };
    ok_or_status(router.send_p2p_to_address(address, dst_port, src_port, payload))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_bind_p2p_stream_port(
    r: *mut SedsRouter,
    port: u16,
    cb: CP2pStreamHandler,
    user: *mut c_void,
) -> i32 {
    if r.is_null() || cb.is_none() {
        return status_from_err(TelemetryError::BadArg);
    }
    let cb_fn = cb.unwrap();
    let user_addr = user as usize;
    let router = unsafe { &(*r).inner };
    ok_or_status(router.bind_p2p_stream_port(port, move |event| {
        let kind = match event.kind {
            crate::router::P2pStreamEventKind::Accepted => 1,
            crate::router::P2pStreamEventKind::Connected => 2,
            crate::router::P2pStreamEventKind::Data => 3,
            crate::router::P2pStreamEventKind::Closed => 4,
            crate::router::P2pStreamEventKind::Reset => 5,
        };
        let view = SedsP2pStreamEventView {
            kind,
            stream_id: event.stream_id,
            peer_stream_id: event.peer_stream_id,
            sequence: event.sequence,
            peer_hostname: event.peer_hostname.as_ptr() as *const c_char,
            peer_hostname_len: event.peer_hostname.len(),
            peer_address: event.peer_address,
            local_port: event.local_port,
            peer_port: event.peer_port,
            payload: event.payload.as_ptr(),
            payload_len: event.payload.len(),
        };
        let code = cb_fn(&view as *const _, user_addr as *mut c_void);
        if code == status_from_result_code(SedsResult::SedsOk) {
            Ok(())
        } else {
            Err(TelemetryError::Io("p2p stream handler error"))
        }
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_clear_p2p_stream_port(r: *mut SedsRouter, port: u16) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    router.clear_p2p_stream_port(port);
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_open_p2p_stream_to_hostname(
    r: *mut SedsRouter,
    hostname: *const c_char,
    hostname_len: usize,
    dst_port: u16,
    src_port: u16,
    out_stream_id: *mut u32,
) -> i32 {
    if r.is_null() || out_stream_id.is_null() || (hostname_len > 0 && hostname.is_null()) {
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
    match router.open_p2p_stream_to_hostname(hostname, dst_port, src_port) {
        Ok(stream_id) => {
            unsafe { *out_stream_id = stream_id };
            status_from_result_code(SedsResult::SedsOk)
        }
        Err(err) => status_from_err(err),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_open_p2p_stream_to_address(
    r: *mut SedsRouter,
    address: u32,
    dst_port: u16,
    src_port: u16,
    out_stream_id: *mut u32,
) -> i32 {
    if r.is_null() || out_stream_id.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    match router.open_p2p_stream_to_address(address, dst_port, src_port) {
        Ok(stream_id) => {
            unsafe { *out_stream_id = stream_id };
            status_from_result_code(SedsResult::SedsOk)
        }
        Err(err) => status_from_err(err),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_send_p2p_stream(
    r: *mut SedsRouter,
    stream_id: u32,
    payload: *const u8,
    payload_len: usize,
) -> i32 {
    if r.is_null() || (payload_len > 0 && payload.is_null()) {
        return status_from_err(TelemetryError::BadArg);
    }
    let payload = if payload_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(payload, payload_len) }
    };
    let router = unsafe { &(*r).inner };
    ok_or_status(router.send_p2p_stream(stream_id, payload))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_close_p2p_stream(r: *mut SedsRouter, stream_id: u32) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.close_p2p_stream(stream_id))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_router_reset_p2p_stream(r: *mut SedsRouter, stream_id: u32) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let router = unsafe { &(*r).inner };
    ok_or_status(router.reset_p2p_stream(stream_id))
}
