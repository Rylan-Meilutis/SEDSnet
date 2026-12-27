//! C-facing constants, `#[repr(C)]` types, handler typedefs and status helpers.

use super::*;

/// Element-kind tags for typed logging / extraction.
pub(super) const SEDS_EK_UNSIGNED: u32 = 0;
pub(super) const SEDS_EK_SIGNED: u32 = 1;
pub(super) const SEDS_EK_FLOAT: u32 = 2;

/// Small stack buffer size for endpoint lists in callbacks.
pub(super) const STACK_EPS: usize = 16; // number of endpoints to store on stack for callback

pub(super) const SEDS_SIDE_TRANSPORT_PROFILE_CANONICAL: u32 = 0;
const SEDS_SIDE_TRANSPORT_PROFILE_TEMPLATE: u32 = 1;
pub(super) const SEDS_SIDE_TRANSPORT_PROFILE_IPV6_LIKE: u32 = 2;
pub(super) const SEDS_SIDE_TRANSPORT_PROFILE_IPV4_LIKE: u32 = 3;

/// Generic "OK/ERR" status returned for simple FFI entry points.
#[repr(i32)]
pub(super) enum SedsResult {
    SedsOk = 0,
    SedsErr = 1,
}

/// Opaque owned packet for C. Keeps Rust allocations alive across calls.
#[repr(C)]
pub struct SedsOwnedPacket {
    pub(super) inner: Packet,
    // cache endpoints.as_u32() so the view can point at stable memory
    pub(super) endpoints_u32: Vec<u32>,
}

/// Opaque owned header/envelope for C.
/// Owns only header pieces (no payload and no size).
#[repr(C)]
pub struct SedsOwnedHeader {
    pub(super) ty: u32,
    pub(super) sender: Arc<str>, // own the sender so view can borrow it
    pub(super) endpoints_u32: Vec<u32>, // own endpoints.as_u32() for stable pointers
    pub(super) timestamp: u64,
    pub(super) time_epoch: u16,
}

/// Opaque relay handle exposed to C.
#[repr(C)]
pub struct SedsRelay {
    pub(super) inner: Arc<Relay>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SedsRuntimeMemoryConfig {
    pub max_queue_budget: usize,
    pub max_recent_rx_ids: usize,
    pub starting_queue_size: usize,
    pub queue_grow_step: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SedsRuntimeTuningConfig {
    pub payload_compress_threshold: usize,
    pub static_string_length: usize,
    pub static_hex_length: usize,
    pub string_precision: usize,
    pub max_handler_retries: usize,
    pub reliable_retransmit_ms: u32,
    pub reliable_max_retries: u32,
    pub reliable_max_pending: usize,
    pub reliable_max_return_routes: usize,
    pub reliable_max_end_to_end_pending: usize,
    pub reliable_max_end_to_end_ack_cache: usize,
    pub batch_max_delay_ms: u32,
    pub batch_bypass_priority: u32,
    pub batch_max_bytes: usize,
    pub batch_zstd_min_items: usize,
}

impl From<RuntimeTuningConfig> for SedsRuntimeTuningConfig {
    fn from(cfg: RuntimeTuningConfig) -> Self {
        Self {
            payload_compress_threshold: cfg.payload_compress_threshold,
            static_string_length: cfg.static_string_length,
            static_hex_length: cfg.static_hex_length,
            string_precision: cfg.string_precision,
            max_handler_retries: cfg.max_handler_retries,
            reliable_retransmit_ms: cfg.reliable_retransmit_ms,
            reliable_max_retries: cfg.reliable_max_retries,
            reliable_max_pending: cfg.reliable_max_pending,
            reliable_max_return_routes: cfg.reliable_max_return_routes,
            reliable_max_end_to_end_pending: cfg.reliable_max_end_to_end_pending,
            reliable_max_end_to_end_ack_cache: cfg.reliable_max_end_to_end_ack_cache,
            batch_max_delay_ms: cfg.batch_max_delay_ms,
            batch_bypass_priority: cfg.batch_bypass_priority,
            batch_max_bytes: cfg.batch_max_bytes,
            batch_zstd_min_items: cfg.batch_zstd_min_items,
        }
    }
}

impl From<SedsRuntimeTuningConfig> for RuntimeTuningConfig {
    fn from(cfg: SedsRuntimeTuningConfig) -> Self {
        Self {
            payload_compress_threshold: cfg.payload_compress_threshold,
            static_string_length: cfg.static_string_length,
            static_hex_length: cfg.static_hex_length,
            string_precision: cfg.string_precision,
            max_handler_retries: cfg.max_handler_retries,
            reliable_retransmit_ms: cfg.reliable_retransmit_ms,
            reliable_max_retries: cfg.reliable_max_retries,
            reliable_max_pending: cfg.reliable_max_pending,
            reliable_max_return_routes: cfg.reliable_max_return_routes,
            reliable_max_end_to_end_pending: cfg.reliable_max_end_to_end_pending,
            reliable_max_end_to_end_ack_cache: cfg.reliable_max_end_to_end_ack_cache,
            batch_max_delay_ms: cfg.batch_max_delay_ms,
            batch_bypass_priority: cfg.batch_bypass_priority,
            batch_max_bytes: cfg.batch_max_bytes,
            batch_zstd_min_items: cfg.batch_zstd_min_items,
        }
    }
}

pub(super) fn runtime_memory_from_ffi(
    ptr: *const SedsRuntimeMemoryConfig,
) -> Result<RuntimeMemoryConfig, TelemetryError> {
    if ptr.is_null() {
        return Ok(RuntimeMemoryConfig::default());
    }
    let cfg = unsafe { *ptr };
    RuntimeMemoryConfig::new(
        cfg.max_queue_budget,
        cfg.max_recent_rx_ids,
        cfg.starting_queue_size,
        cfg.queue_grow_step,
    )
}

#[cfg(feature = "timesync")]
#[repr(C)]
pub struct SedsNetworkTime {
    pub has_unix_time_ms: bool,
    pub unix_time_ms: u64,
    pub has_year: bool,
    pub year: i32,
    pub has_month: bool,
    pub month: u8,
    pub has_day: bool,
    pub day: u8,
    pub has_hour: bool,
    pub hour: u8,
    pub has_minute: bool,
    pub minute: u8,
    pub has_second: bool,
    pub second: u8,
    pub has_nanosecond: bool,
    pub nanosecond: u32,
}

#[inline]
pub(super) fn status_from_result_code(e: SedsResult) -> i32 {
    match e {
        SedsResult::SedsOk => 0,
        SedsResult::SedsErr => 1,
    }
}

#[inline]
pub(super) fn status_from_err(e: TelemetryError) -> i32 {
    e.to_error_code() as i32
}

// A side callback returning SEDS_IO has not accepted the frame. Preserve
// ownership in the router/relay queue rather than treating backpressure as
// a permanent handler failure. Other failures retain their existing behavior.
pub(super) fn side_callback_result(code: i32, error: &'static str) -> TelemetryResult<()> {
    if code == status_from_result_code(SedsResult::SedsOk) {
        Ok(())
    } else if code == status_from_err(TelemetryError::Io("side tx busy")) {
        Err(TelemetryError::Io("side tx busy"))
    } else {
        Err(TelemetryError::Io(error))
    }
}

#[inline]
pub(super) fn ok_or_status(r: TelemetryResult<()>) -> i32 {
    match r {
        Ok(()) => status_from_result_code(SedsResult::SedsOk),
        Err(e) => status_from_err(e),
    }
}

#[inline]
#[allow(clippy::unnecessary_cast)]
pub(super) fn c_char_ptr_as_u8(ptr: *const c_char) -> *const u8 {
    ptr as *const u8
}

#[inline]
#[allow(clippy::unnecessary_cast)]
pub(super) fn c_char_mut_ptr_as_u8(ptr: *mut c_char) -> *mut u8 {
    ptr as *mut u8
}

/// Convert an optional pointer to an `Option<u64>` timestamp.
#[inline]
pub(super) fn opt_ts(ts_ptr: *const u64) -> Option<u64> {
    if ts_ptr.is_null() {
        None
    } else {
        Some(unsafe { *ts_ptr })
    }
}

#[cfg(feature = "timesync")]
pub(super) fn write_network_time(out: *mut SedsNetworkTime, reading: NetworkTimeReading) {
    unsafe {
        (*out).has_unix_time_ms = reading.unix_time_ms.is_some();
        (*out).unix_time_ms = reading.unix_time_ms.unwrap_or(0);
        (*out).has_year = reading.time.year.is_some();
        (*out).year = reading.time.year.unwrap_or(0);
        (*out).has_month = reading.time.month.is_some();
        (*out).month = reading.time.month.unwrap_or(0);
        (*out).has_day = reading.time.day.is_some();
        (*out).day = reading.time.day.unwrap_or(0);
        (*out).has_hour = reading.time.hour.is_some();
        (*out).hour = reading.time.hour.unwrap_or(0);
        (*out).has_minute = reading.time.minute.is_some();
        (*out).minute = reading.time.minute.unwrap_or(0);
        (*out).has_second = reading.time.second.is_some();
        (*out).second = reading.time.second.unwrap_or(0);
        (*out).has_nanosecond = reading.time.nanosecond.is_some();
        (*out).nanosecond = reading.time.nanosecond.unwrap_or(0);
    }
}

/// Convert a C-side `u32` type tag into a Rust `DataType`.
#[inline]
pub(super) fn dtype_from_u32(x: u32) -> TelemetryResult<DataType> {
    DataType::try_from_u32(x).ok_or(TelemetryError::InvalidType)
}

#[inline]
pub(super) fn route_selection_mode_from_i32(x: i32) -> TelemetryResult<RouteSelectionMode> {
    match x {
        0 => Ok(RouteSelectionMode::Fanout),
        1 => Ok(RouteSelectionMode::Weighted),
        2 => Ok(RouteSelectionMode::Failover),
        _ => Err(TelemetryError::BadArg),
    }
}

#[inline]
pub(super) fn side_transport_profile_from_code(code: u32) -> TelemetryResult<SideTransportProfile> {
    match code {
        SEDS_SIDE_TRANSPORT_PROFILE_CANONICAL => Ok(SideTransportProfile::Canonical),
        SEDS_SIDE_TRANSPORT_PROFILE_TEMPLATE => Ok(SideTransportProfile::Template),
        SEDS_SIDE_TRANSPORT_PROFILE_IPV6_LIKE => Ok(SideTransportProfile::Ipv6Like),
        SEDS_SIDE_TRANSPORT_PROFILE_IPV4_LIKE => Ok(SideTransportProfile::Ipv4Like),
        _ => Err(TelemetryError::BadArg),
    }
}

/// Opaque router handle exposed to C.
#[repr(C)]
pub struct SedsRouter {
    pub(super) inner: Arc<Router>,
}

/// Must match the C header layout for `SedsPacketView`.
#[repr(C)]
pub struct SedsPacketView {
    pub(super) ty: u32,
    pub(super) data_size: usize,
    pub(super) sender: *const c_char, // pointer
    pub(super) sender_len: usize,     // length
    pub(super) endpoints: *const u32,
    pub(super) num_endpoints: usize,
    pub(super) timestamp: u64,
    pub(super) payload: *const u8,
    pub(super) payload_len: usize,
    /// Network time-base epoch of `timestamp` (SEDSnet 6). Filled on views
    /// the library hands out. On a view passed in, nonzero states the epoch
    /// the timestamp was taken in; 0 lets the router fill in its current one.
    pub(super) time_epoch: u16,
}

#[repr(C)]
pub struct SedsEndpointInfo {
    pub(super) exists: bool,
    pub(super) id: u32,
    pub(super) link_local_only: bool,
    pub(super) name: *const c_char,
    pub(super) name_len: usize,
    pub(super) description: *const c_char,
    pub(super) description_len: usize,
}

#[repr(C)]
pub struct SedsDataTypeInfo {
    pub(super) exists: bool,
    pub(super) id: u32,
    pub(super) is_static: bool,
    pub(super) element_count: usize,
    pub(super) message_data_type: u8,
    pub(super) message_class: u8,
    pub(super) reliable: u8,
    pub(super) priority: u8,
    pub(super) e2e_encryption: u8,
    pub(super) fixed_size: usize,
    pub(super) endpoints: *const u32,
    pub(super) num_endpoints: usize,
    pub(super) name: *const c_char,
    pub(super) name_len: usize,
    pub(super) description: *const c_char,
    pub(super) description_len: usize,
}

#[repr(C)]
pub struct SedsP2pMessageView {
    pub(super) source_hostname: *const c_char,
    pub(super) source_hostname_len: usize,
    pub(super) source_address: u32,
    pub(super) source_port: u16,
    pub(super) destination_port: u16,
    pub(super) payload: *const u8,
    pub(super) payload_len: usize,
}

#[repr(C)]
pub struct SedsP2pStreamEventView {
    pub(super) kind: u8,
    pub(super) stream_id: u32,
    pub(super) peer_stream_id: u32,
    pub(super) sequence: u32,
    pub(super) peer_hostname: *const c_char,
    pub(super) peer_hostname_len: usize,
    pub(super) peer_address: u32,
    pub(super) local_port: u16,
    pub(super) peer_port: u16,
    pub(super) payload: *const u8,
    pub(super) payload_len: usize,
}

#[repr(C)]
pub struct SedsManagedCredentialInfo {
    pub(super) subject_id: u64,
    pub(super) key_id: u32,
    pub(super) epoch: u64,
    pub(super) not_before_ms: u64,
    pub(super) not_after_ms: u64,
    pub(super) permissions: u32,
}

/// Transmit callback signature used from C.
pub(super) type CTransmit =
    Option<extern "C" fn(bytes: *const u8, len: usize, user: *mut c_void) -> i32>;

/// Transmit callback that receives the router's authoritative logical priority.
pub(super) type CPrioritizedTransmit =
    Option<extern "C" fn(bytes: *const u8, len: usize, priority: u8, user: *mut c_void) -> i32>;

/// Endpoint handler callback (packet view).
pub(super) type CEndpointHandler =
    Option<extern "C" fn(pkt: *const SedsPacketView, user: *mut c_void) -> i32>;

/// Endpoint handler callback (packed bytes).
type CPackedHandler = Option<extern "C" fn(bytes: *const u8, len: usize, user: *mut c_void) -> i32>;

pub(super) type CP2pHandler =
    Option<extern "C" fn(msg: *const SedsP2pMessageView, user: *mut c_void) -> i32>;
pub(super) type CP2pStreamHandler =
    Option<extern "C" fn(event: *const SedsP2pStreamEventView, user: *mut c_void) -> i32>;

/// C-facing endpoint descriptor (must match the C header).
#[repr(C)]
pub struct SedsLocalEndpointDesc {
    pub(super) endpoint: u32,                    // DataEndpoint.as_u32()
    pub(super) packet_handler: CEndpointHandler, // optional
    pub(super) packed_handler: CPackedHandler,   // optional
    pub(super) user: *mut c_void,
}
