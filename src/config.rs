//! Runtime telemetry configuration and schema registry.
//!
//! v4 removes compile-time schema generation. `DataType` and `DataEndpoint`
//! are stable runtime IDs, and metadata is looked up through the process-local
//! registry. Applications may seed the registry from JSON at startup, or add
//! endpoints/types as the network announces them.

#[path = "schema_identity.rs"]
mod schema_identity;

use crate::{
    E2eEncryptionPolicy, EndpointMeta, MessageClass, MessageDataType, MessageElement, MessageMeta,
    ReliableMode, TelemetryError, TelemetryResult, parse_f64, parse_strings, parse_usize,
};
#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::mem::size_of;
#[cfg(not(feature = "std"))]
use core::sync::atomic::AtomicPtr;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

#[cfg(feature = "std")]
use std::sync::OnceLock;
#[cfg(feature = "std")]
use std::sync::RwLock;

// -----------------------------------------------------------------------------
// Device-/build-time constants
// -----------------------------------------------------------------------------

pub const DEVICE_IDENTIFIER: &str = match option_env!("DEVICE_IDENTIFIER") {
    Some(val) => parse_strings(val),
    None => "TEST_PLATFORM",
};

#[cfg(feature = "std")]
static RUNTIME_DEVICE_IDENTIFIER: OnceLock<RwLock<String>> = OnceLock::new();

pub fn runtime_device_identifier() -> String {
    #[cfg(feature = "std")]
    {
        RUNTIME_DEVICE_IDENTIFIER
            .get_or_init(|| RwLock::new(DEVICE_IDENTIFIER.to_string()))
            .read()
            .map(|value| value.clone())
            .unwrap_or_else(|_| DEVICE_IDENTIFIER.to_string())
    }
    #[cfg(not(feature = "std"))]
    {
        DEVICE_IDENTIFIER.to_string()
    }
}

pub fn set_runtime_device_identifier(value: &str) -> TelemetryResult<()> {
    if value.is_empty() {
        return Err(TelemetryError::BadArg);
    }
    #[cfg(feature = "std")]
    {
        let lock =
            RUNTIME_DEVICE_IDENTIFIER.get_or_init(|| RwLock::new(DEVICE_IDENTIFIER.to_string()));
        let mut guard = lock
            .write()
            .map_err(|_| TelemetryError::Io("device id lock"))?;
        *guard = value.to_string();
        Ok(())
    }
    #[cfg(not(feature = "std"))]
    {
        let _ = value;
        Err(TelemetryError::BadArg)
    }
}

pub const MAX_RECENT_RX_IDS: usize = match option_env!("MAX_RECENT_RX_IDS") {
    Some(val) => parse_usize(val),
    None => 128,
};

/// Shortest window a reliable end-to-end duplicate is recognised over, ms:
/// the GS re-sends for 12 x 400 ms = 4.8 s, plus margin.
pub const E2E_RX_WINDOW_MIN_MS: u64 = match option_env!("E2E_RX_WINDOW_MIN_MS") {
    Some(val) => parse_usize(val) as u64,
    None => 6_000,
};

/// Ordered end-to-end types whose newest delivered ids are kept, and how
/// many ids each (8 bytes each): exact duplicate rejection for the stream.
pub const ORDERED_RX_STREAMS: usize = match option_env!("ORDERED_RX_STREAMS") {
    Some(val) => parse_usize(val),
    None => 16,
};
pub const ORDERED_RX_HISTORY: usize = 4;

/// Reliable end-to-end packets remembered for the senders' re-send window
/// (16 bytes each), so a late re-send is not delivered twice.
pub const E2E_RX_SEEN_SLOTS: usize = match option_env!("E2E_RX_SEEN_SLOTS") {
    Some(val) => parse_usize(val),
    None => 32,
};

pub const STARTING_QUEUE_SIZE: usize = match option_env!("STARTING_QUEUE_SIZE") {
    Some(val) => parse_usize(val),
    None => 128,
};

pub const MAX_QUEUE_BUDGET: usize = match option_env!("MAX_QUEUE_BUDGET") {
    Some(val) => parse_usize(val),
    None => match option_env!("MAX_QUEUE_SIZE") {
        Some(val) => parse_usize(val),
        None => 1024 * 100,
    },
};

/// Read buffer used by bounded JSON schema loading. Embedded `std` builds can
/// lower or raise it with `SCHEMA_JSON_CHUNK_BYTES`; `no_std` builds do not use
/// a file-read buffer.
#[cfg(feature = "std")]
pub const SCHEMA_JSON_CHUNK_BYTES: usize = match option_env!("SCHEMA_JSON_CHUNK_BYTES") {
    Some(value) => {
        let parsed = parse_usize(value);
        if parsed == 0 { 1 } else { parsed }
    }
    None => 512,
};

/// Maximum JSON input size relative to the retained schema budget. This permits
/// normal formatting overhead without allowing an attacker-controlled document
/// to drive an unbounded parser allocation.
#[cfg(feature = "std")]
const SCHEMA_JSON_INPUT_MULTIPLIER: usize = 8;

pub const RECENT_RX_QUEUE_BYTES: usize = {
    let requested = MAX_RECENT_RX_IDS.saturating_mul(size_of::<u64>());
    if requested < MAX_QUEUE_BUDGET {
        requested
    } else {
        MAX_QUEUE_BUDGET
    }
};

pub const QUEUE_GROW_STEP: f64 = match option_env!("QUEUE_GROW_STEP") {
    Some(val) => parse_f64(val),
    None => 3.2,
};

pub const PAYLOAD_COMPRESS_THRESHOLD: usize = match option_env!("PAYLOAD_COMPRESS_THRESHOLD") {
    Some(val) => parse_usize(val),
    None => 128,
};

pub const STATIC_STRING_LENGTH: usize = match option_env!("STATIC_STRING_LENGTH") {
    Some(val) => parse_usize(val),
    None => 1024,
};

pub const STATIC_HEX_LENGTH: usize = match option_env!("STATIC_HEX_LENGTH") {
    Some(val) => parse_usize(val),
    None => 1024,
};

pub const STRING_PRECISION: usize = match option_env!("STRING_PRECISION") {
    Some(val) => parse_usize(val),
    None => 8,
};

#[cfg(not(feature = "compact-packet-store"))]
sedsnet_macros::define_stack_payload!(env = "MAX_STACK_PAYLOAD", default = 64);
#[cfg(feature = "compact-packet-store")]
#[allow(dead_code)]
mod compact_inline_limit {
    sedsnet_macros::define_stack_payload!(env = "MAX_STACK_PAYLOAD", default = 64);
}
#[cfg(feature = "compact-packet-store")]
pub use compact_inline_limit::STACK_PAYLOAD_SIZE;
#[cfg(feature = "compact-packet-store")]
pub type StandardSmallPayload = crate::small_payload::SmallPayload<STACK_PAYLOAD_SIZE>;

pub const MAX_HANDLER_RETRIES: usize = match option_env!("MAX_HANDLER_RETRIES") {
    Some(val) => parse_usize(val),
    None => 3,
};

pub const RELIABLE_RETRANSMIT_MS: u64 = match option_env!("RELIABLE_RETRANSMIT_MS") {
    Some(val) => parse_usize(val) as u64,
    None => 200,
};

pub const RELIABLE_MAX_RETRIES: u32 = match option_env!("RELIABLE_MAX_RETRIES") {
    Some(val) => parse_usize(val) as u32,
    None => 8,
};

pub const RELIABLE_MAX_PENDING: usize = match option_env!("RELIABLE_MAX_PENDING") {
    Some(val) => parse_usize(val),
    None => 32,
};

pub const RELIABLE_MAX_RETURN_ROUTES: usize = match option_env!("RELIABLE_MAX_RETURN_ROUTES") {
    Some(val) => parse_usize(val),
    // Return routes protect ACKs for packets that are still in the reliable
    // pending window. Tying this to the unrelated RX de-duplication cache can
    // evict a live ACK path when memory-constrained targets reduce
    // MAX_RECENT_RX_IDS below RELIABLE_MAX_PENDING.
    None => RELIABLE_MAX_PENDING,
};

pub const RELIABLE_MAX_END_TO_END_PENDING: usize =
    match option_env!("RELIABLE_MAX_END_TO_END_PENDING") {
        Some(val) => parse_usize(val),
        None => RELIABLE_MAX_PENDING,
    };

pub const RELIABLE_MAX_END_TO_END_ACK_CACHE: usize =
    match option_env!("RELIABLE_MAX_END_TO_END_ACK_CACHE") {
        Some(val) => parse_usize(val),
        None => MAX_RECENT_RX_IDS,
    };

static RUNTIME_PAYLOAD_COMPRESS_THRESHOLD: AtomicUsize =
    AtomicUsize::new(PAYLOAD_COMPRESS_THRESHOLD);
static RUNTIME_STATIC_STRING_LENGTH: AtomicUsize = AtomicUsize::new(STATIC_STRING_LENGTH);
static RUNTIME_STATIC_HEX_LENGTH: AtomicUsize = AtomicUsize::new(STATIC_HEX_LENGTH);
static RUNTIME_STRING_PRECISION: AtomicUsize = AtomicUsize::new(STRING_PRECISION);
static RUNTIME_MAX_HANDLER_RETRIES: AtomicUsize = AtomicUsize::new(MAX_HANDLER_RETRIES);
static RUNTIME_RELIABLE_RETRANSMIT_MS: AtomicU32 = AtomicU32::new(RELIABLE_RETRANSMIT_MS as u32);
static RUNTIME_RELIABLE_MAX_RETRIES: AtomicU32 = AtomicU32::new(RELIABLE_MAX_RETRIES);
static RUNTIME_RELIABLE_MAX_PENDING: AtomicUsize = AtomicUsize::new(RELIABLE_MAX_PENDING);
static RUNTIME_RELIABLE_MAX_RETURN_ROUTES: AtomicUsize =
    AtomicUsize::new(RELIABLE_MAX_RETURN_ROUTES);
static RUNTIME_RELIABLE_MAX_END_TO_END_PENDING: AtomicUsize =
    AtomicUsize::new(RELIABLE_MAX_END_TO_END_PENDING);
static RUNTIME_RELIABLE_MAX_END_TO_END_ACK_CACHE: AtomicUsize =
    AtomicUsize::new(RELIABLE_MAX_END_TO_END_ACK_CACHE);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeTuningConfig {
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
}

impl Default for RuntimeTuningConfig {
    fn default() -> Self {
        Self {
            payload_compress_threshold: PAYLOAD_COMPRESS_THRESHOLD,
            static_string_length: STATIC_STRING_LENGTH,
            static_hex_length: STATIC_HEX_LENGTH,
            string_precision: STRING_PRECISION,
            max_handler_retries: MAX_HANDLER_RETRIES,
            reliable_retransmit_ms: RELIABLE_RETRANSMIT_MS as u32,
            reliable_max_retries: RELIABLE_MAX_RETRIES,
            reliable_max_pending: RELIABLE_MAX_PENDING,
            reliable_max_return_routes: RELIABLE_MAX_RETURN_ROUTES,
            reliable_max_end_to_end_pending: RELIABLE_MAX_END_TO_END_PENDING,
            reliable_max_end_to_end_ack_cache: RELIABLE_MAX_END_TO_END_ACK_CACHE,
        }
    }
}

impl RuntimeTuningConfig {
    pub fn validate(self) -> TelemetryResult<()> {
        if self.static_string_length == 0
            || self.static_hex_length == 0
            || self.max_handler_retries == 0
            || self.reliable_retransmit_ms == 0
            || self.reliable_max_retries == 0
            || self.reliable_max_pending == 0
            || self.reliable_max_return_routes == 0
            || self.reliable_max_end_to_end_pending == 0
            || self.reliable_max_end_to_end_ack_cache == 0
        {
            return Err(TelemetryError::BadArg);
        }
        Ok(())
    }
}

pub fn set_runtime_tuning_config(cfg: RuntimeTuningConfig) -> TelemetryResult<()> {
    cfg.validate()?;
    RUNTIME_PAYLOAD_COMPRESS_THRESHOLD.store(cfg.payload_compress_threshold, Ordering::Relaxed);
    RUNTIME_STATIC_STRING_LENGTH.store(cfg.static_string_length, Ordering::Relaxed);
    RUNTIME_STATIC_HEX_LENGTH.store(cfg.static_hex_length, Ordering::Relaxed);
    RUNTIME_STRING_PRECISION.store(cfg.string_precision, Ordering::Relaxed);
    RUNTIME_MAX_HANDLER_RETRIES.store(cfg.max_handler_retries, Ordering::Relaxed);
    RUNTIME_RELIABLE_RETRANSMIT_MS.store(cfg.reliable_retransmit_ms, Ordering::Relaxed);
    RUNTIME_RELIABLE_MAX_RETRIES.store(cfg.reliable_max_retries, Ordering::Relaxed);
    RUNTIME_RELIABLE_MAX_PENDING.store(cfg.reliable_max_pending, Ordering::Relaxed);
    RUNTIME_RELIABLE_MAX_RETURN_ROUTES.store(cfg.reliable_max_return_routes, Ordering::Relaxed);
    RUNTIME_RELIABLE_MAX_END_TO_END_PENDING
        .store(cfg.reliable_max_end_to_end_pending, Ordering::Relaxed);
    RUNTIME_RELIABLE_MAX_END_TO_END_ACK_CACHE
        .store(cfg.reliable_max_end_to_end_ack_cache, Ordering::Relaxed);
    Ok(())
}

pub fn runtime_tuning_config() -> RuntimeTuningConfig {
    RuntimeTuningConfig {
        payload_compress_threshold: runtime_payload_compress_threshold(),
        static_string_length: runtime_static_string_length(),
        static_hex_length: runtime_static_hex_length(),
        string_precision: runtime_string_precision(),
        max_handler_retries: runtime_max_handler_retries(),
        reliable_retransmit_ms: runtime_reliable_retransmit_ms() as u32,
        reliable_max_retries: runtime_reliable_max_retries(),
        reliable_max_pending: runtime_reliable_max_pending(),
        reliable_max_return_routes: runtime_reliable_max_return_routes(),
        reliable_max_end_to_end_pending: runtime_reliable_max_end_to_end_pending(),
        reliable_max_end_to_end_ack_cache: runtime_reliable_max_end_to_end_ack_cache(),
    }
}

#[inline]
pub fn runtime_payload_compress_threshold() -> usize {
    RUNTIME_PAYLOAD_COMPRESS_THRESHOLD.load(Ordering::Relaxed)
}

#[inline]
pub fn runtime_static_string_length() -> usize {
    RUNTIME_STATIC_STRING_LENGTH.load(Ordering::Relaxed)
}

#[inline]
pub fn runtime_static_hex_length() -> usize {
    RUNTIME_STATIC_HEX_LENGTH.load(Ordering::Relaxed)
}

#[inline]
pub fn runtime_string_precision() -> usize {
    RUNTIME_STRING_PRECISION.load(Ordering::Relaxed)
}

#[inline]
pub fn runtime_max_handler_retries() -> usize {
    RUNTIME_MAX_HANDLER_RETRIES.load(Ordering::Relaxed)
}

#[inline]
pub fn runtime_reliable_retransmit_ms() -> u64 {
    u64::from(RUNTIME_RELIABLE_RETRANSMIT_MS.load(Ordering::Relaxed))
}

#[inline]
pub fn runtime_reliable_max_retries() -> u32 {
    RUNTIME_RELIABLE_MAX_RETRIES.load(Ordering::Relaxed)
}

#[inline]
pub fn runtime_reliable_max_pending() -> usize {
    RUNTIME_RELIABLE_MAX_PENDING.load(Ordering::Relaxed)
}

#[inline]
pub fn runtime_reliable_max_return_routes() -> usize {
    RUNTIME_RELIABLE_MAX_RETURN_ROUTES.load(Ordering::Relaxed)
}

#[inline]
pub fn runtime_reliable_max_end_to_end_pending() -> usize {
    RUNTIME_RELIABLE_MAX_END_TO_END_PENDING.load(Ordering::Relaxed)
}

#[inline]
pub fn runtime_reliable_max_end_to_end_ack_cache() -> usize {
    RUNTIME_RELIABLE_MAX_END_TO_END_ACK_CACHE.load(Ordering::Relaxed)
}

/// Runtime memory limits for router/relay queue-backed state.
///
/// Compile-time environment values remain the defaults for embedded builds, but applications using
/// prebuilt binaries can now choose per-instance budgets at construction time.
#[derive(Debug, Clone, Copy, PartialEq)]
/// Memory limits shared by receive, transmit, and incomplete side transfers.
///
/// Reassembly leaves a bounded inline enqueue allowance within the existing
/// `max_queue_budget`, capped by `starting_queue_size`. The allowance applies
/// when the budget left after protected metadata can fit two full inline queue
/// items; tighter configurations retain their active-transfer progress path.
///
/// This supports bounded inline/one-endpoint queue admission, including transit.
/// It does not increase allocator capacity, guarantee arbitrary payload/fanout
/// admission, or grant application-origin permission to forwarding-only roles.
pub struct RuntimeMemoryConfig {
    pub max_queue_budget: usize,
    pub max_recent_rx_ids: usize,
    pub starting_queue_size: usize,
    pub queue_grow_step: f64,
}

impl RuntimeMemoryConfig {
    pub const fn default_const() -> Self {
        Self {
            max_queue_budget: MAX_QUEUE_BUDGET,
            max_recent_rx_ids: MAX_RECENT_RX_IDS,
            starting_queue_size: STARTING_QUEUE_SIZE,
            queue_grow_step: QUEUE_GROW_STEP,
        }
    }

    pub fn new(
        max_queue_budget: usize,
        max_recent_rx_ids: usize,
        starting_queue_size: usize,
        queue_grow_step: f64,
    ) -> TelemetryResult<Self> {
        let cfg = Self {
            max_queue_budget,
            max_recent_rx_ids,
            starting_queue_size,
            queue_grow_step,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(self) -> TelemetryResult<()> {
        if self.max_queue_budget == 0 {
            return Err(TelemetryError::BadArg);
        }
        if self.max_recent_rx_ids == 0 {
            return Err(TelemetryError::BadArg);
        }
        if self.starting_queue_size == 0 || self.starting_queue_size > self.max_queue_budget {
            return Err(TelemetryError::BadArg);
        }
        if !self.queue_grow_step.is_finite() || self.queue_grow_step < 1.0 {
            return Err(TelemetryError::BadArg);
        }
        Ok(())
    }

    pub fn recent_rx_queue_bytes(self) -> usize {
        self.max_recent_rx_ids
            .saturating_mul(size_of::<u64>())
            .min(self.max_queue_budget)
            .max(1)
    }
}

impl Default for RuntimeMemoryConfig {
    fn default() -> Self {
        Self::default_const()
    }
}

// -----------------------------------------------------------------------------
// Runtime IDs
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
#[repr(transparent)]
pub struct DataEndpoint(pub u32);

impl DataEndpoint {
    /// Stable identity for a name, including a definition supplied later by another node.
    pub const fn identity(name: &str) -> Self {
        Self(schema_identity::endpoint_id(name))
    }

    pub const TIME_SYNC: Self = Self(200);
    pub const DISCOVERY: Self = Self(201);
    pub const TELEMETRY_ERROR: Self = Self(202);

    #[allow(non_upper_case_globals)]
    pub const TelemetryError: Self = Self::TELEMETRY_ERROR;
    #[allow(non_upper_case_globals)]
    pub const TimeSync: Self = Self::TIME_SYNC;
    #[allow(non_upper_case_globals)]
    pub const Discovery: Self = Self::DISCOVERY;

    #[inline]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    #[inline]
    pub fn try_from_u32(x: u32) -> Option<Self> {
        if endpoint_exists(Self(x)) {
            Some(Self(x))
        } else {
            None
        }
    }

    #[cfg_attr(feature = "std", inline)]
    #[cfg_attr(not(feature = "std"), inline(never))]
    pub fn try_named(name: &str) -> Option<Self> {
        #[cfg(feature = "std")]
        {
            registry()
                .lock()
                .expect("schema registry poisoned")
                .endpoints
                .iter()
                .find(|(_, meta)| meta.name.as_ref() == name)
                .map(|(id, _)| *id)
        }
        #[cfg(not(feature = "std"))]
        {
            embedded_overlay_endpoint_by_name(name)
                .or_else(|| {
                    EMBEDDED_BUILTIN_ENDPOINTS
                        .iter()
                        .chain(EMBEDDED_SCHEMA_ENDPOINTS.iter())
                        .find(|def| {
                            def.name == name
                                && endpoint_visible_at(
                                    **def,
                                    EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire),
                                )
                        })
                        .copied()
                })
                .map(|def| def.id)
        }
    }

    #[inline]
    pub fn named(name: &str) -> Self {
        Self::try_named(name).unwrap_or_else(|| panic!("unknown data endpoint: {name}"))
    }
}

impl DataEndpoint {
    /// Calls `f` with the name `Debug` prints, or `None` when it prints
    /// `DataEndpoint(<id>)`.
    pub(crate) fn with_debug_name<R>(self, f: impl FnOnce(Option<&str>) -> R) -> R {
        match self {
            Self::TelemetryError => f(Some("SEDSNET_ERROR")),
            Self::TimeSync => f(Some("SEDSNET_TIME_SYNC")),
            Self::Discovery => f(Some("SEDSNET_DISCOVERY")),
            _ => {
                let meta = get_endpoint_meta(self);
                let meta_name = meta.name_ref();
                f((meta_name != "UNKNOWN_ENDPOINT").then_some(meta_name))
            }
        }
    }
}

impl core::fmt::Debug for DataEndpoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.with_debug_name(|name| match name {
            Some(name) => f.write_str(name),
            None => write!(f, "DataEndpoint({})", self.0),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
#[repr(transparent)]
pub struct DataType(pub u32);

impl DataType {
    /// Stable identity for a name, including a definition supplied later by another node.
    pub const fn identity(name: &str) -> Self {
        Self(schema_identity::type_id(name))
    }

    pub const TELEMETRY_ERROR: Self = Self(0);
    pub const RELIABLE_ACK: Self = Self(1);
    pub const RELIABLE_PACKET_REQUEST: Self = Self(2);
    pub const RELIABLE_PARTIAL_ACK: Self = Self(3);
    pub const TIME_SYNC_ANNOUNCE: Self = Self(4);
    pub const TIME_SYNC_REQUEST: Self = Self(5);
    pub const TIME_SYNC_RESPONSE: Self = Self(6);
    pub const DISCOVERY_ANNOUNCE: Self = Self(7);
    pub const DISCOVERY_TIMESYNC_SOURCES: Self = Self(8);
    pub const DISCOVERY_TOPOLOGY: Self = Self(9);
    pub const DISCOVERY_SCHEMA: Self = Self(10);
    pub const DISCOVERY_TOPOLOGY_REQUEST: Self = Self(11);
    pub const DISCOVERY_SCHEMA_REQUEST: Self = Self(12);
    pub const MANAGED_VARIABLE_REQUEST: Self = Self(13);
    pub const MANAGED_VARIABLE_VALUE: Self = Self(14);
    pub const DISCOVERY_LEAVE: Self = Self(15);
    pub const DISCOVERY_LINK_CAPABILITIES: Self = Self(16);
    pub const DISCOVERY_ADDRESS: Self = Self(17);
    pub const P2P_MESSAGE: Self = Self(18);

    #[allow(non_upper_case_globals)]
    pub const TelemetryError: Self = Self::TELEMETRY_ERROR;
    #[allow(non_upper_case_globals)]
    pub const ReliableAck: Self = Self::RELIABLE_ACK;
    #[allow(non_upper_case_globals)]
    pub const ReliablePacketRequest: Self = Self::RELIABLE_PACKET_REQUEST;
    #[allow(non_upper_case_globals)]
    pub const ReliablePartialAck: Self = Self::RELIABLE_PARTIAL_ACK;
    #[allow(non_upper_case_globals)]
    pub const TimeSyncAnnounce: Self = Self::TIME_SYNC_ANNOUNCE;
    #[allow(non_upper_case_globals)]
    pub const TimeSyncRequest: Self = Self::TIME_SYNC_REQUEST;
    #[allow(non_upper_case_globals)]
    pub const TimeSyncResponse: Self = Self::TIME_SYNC_RESPONSE;
    #[allow(non_upper_case_globals)]
    pub const DiscoveryAnnounce: Self = Self::DISCOVERY_ANNOUNCE;
    #[allow(non_upper_case_globals)]
    pub const DiscoveryTimeSyncSources: Self = Self::DISCOVERY_TIMESYNC_SOURCES;
    #[allow(non_upper_case_globals)]
    pub const DiscoveryTopology: Self = Self::DISCOVERY_TOPOLOGY;
    #[allow(non_upper_case_globals)]
    pub const DiscoverySchema: Self = Self::DISCOVERY_SCHEMA;
    #[allow(non_upper_case_globals)]
    pub const DiscoveryTopologyRequest: Self = Self::DISCOVERY_TOPOLOGY_REQUEST;
    #[allow(non_upper_case_globals)]
    pub const DiscoverySchemaRequest: Self = Self::DISCOVERY_SCHEMA_REQUEST;
    #[allow(non_upper_case_globals)]
    pub const ManagedVariableRequest: Self = Self::MANAGED_VARIABLE_REQUEST;
    #[allow(non_upper_case_globals)]
    pub const ManagedVariableValue: Self = Self::MANAGED_VARIABLE_VALUE;
    #[allow(non_upper_case_globals)]
    pub const DiscoveryLeave: Self = Self::DISCOVERY_LEAVE;
    #[allow(non_upper_case_globals)]
    pub const DiscoveryLinkCapabilities: Self = Self::DISCOVERY_LINK_CAPABILITIES;
    #[allow(non_upper_case_globals)]
    pub const DiscoveryAddress: Self = Self::DISCOVERY_ADDRESS;
    #[allow(non_upper_case_globals)]
    pub const P2pMessage: Self = Self::P2P_MESSAGE;

    #[inline]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    #[inline]
    pub fn try_from_u32(x: u32) -> Option<Self> {
        if data_type_exists(Self(x)) {
            Some(Self(x))
        } else {
            None
        }
    }

    #[cfg_attr(feature = "std", inline)]
    #[cfg_attr(not(feature = "std"), inline(never))]
    pub fn try_named(name: &str) -> Option<Self> {
        #[cfg(feature = "std")]
        {
            registry()
                .lock()
                .expect("schema registry poisoned")
                .types
                .iter()
                .find(|(_, meta)| meta.name.as_ref() == name)
                .map(|(id, _)| *id)
        }
        #[cfg(not(feature = "std"))]
        {
            embedded_overlay_type_by_name(name)
                .or_else(|| {
                    EMBEDDED_BUILTIN_TYPES
                        .iter()
                        .chain(EMBEDDED_SCHEMA_TYPES.iter())
                        .find(|def| {
                            def.name == name
                                && type_visible_at(def, EMBEDDED_TYPE_HEAD.load(Ordering::Acquire))
                        })
                        .copied()
                })
                .map(|def| def.id)
        }
    }

    #[inline]
    pub fn named(name: &str) -> Self {
        Self::try_named(name).unwrap_or_else(|| panic!("unknown data type: {name}"))
    }
}

impl core::fmt::Debug for DataType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match *self {
            Self::TelemetryError => "SEDSNET_ERROR",
            Self::ReliableAck => "ReliableAck",
            Self::ReliablePacketRequest => "ReliablePacketRequest",
            Self::ReliablePartialAck => "ReliablePartialAck",
            Self::TimeSyncAnnounce => "SedsnetTimeSyncAnnounce",
            Self::TimeSyncRequest => "SedsnetTimeSyncRequest",
            Self::TimeSyncResponse => "SedsnetTimeSyncResponse",
            Self::DiscoveryAnnounce => "SedsnetDiscoveryAnnounce",
            Self::DiscoveryTimeSyncSources => "SedsnetDiscoveryTimeSyncSources",
            Self::DiscoveryTopology => "SedsnetDiscoveryTopology",
            Self::DiscoverySchema => "SedsnetDiscoverySchema",
            Self::DiscoveryTopologyRequest => "SedsnetDiscoveryTopologyRequest",
            Self::DiscoverySchemaRequest => "SedsnetDiscoverySchemaRequest",
            Self::ManagedVariableRequest => "SedsnetManagedVariableRequest",
            Self::ManagedVariableValue => "SedsnetManagedVariableValue",
            Self::DiscoveryLeave => "SedsnetDiscoveryLeave",
            Self::DiscoveryLinkCapabilities => "SedsnetDiscoveryLinkCapabilities",
            Self::DiscoveryAddress => "SedsnetDiscoveryAddress",
            Self::P2pMessage => "SedsnetP2pMessage",
            _ => {
                let meta = get_message_meta(*self);
                let meta_name = meta.name_ref();
                if meta_name != "UNKNOWN_TYPE" {
                    return f.write_str(meta_name);
                }
                return write!(f, "DataType({})", self.0);
            }
        };
        f.write_str(name)
    }
}

// -----------------------------------------------------------------------------
// Runtime registry
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointDefinition {
    pub id: DataEndpoint,
    pub name: &'static str,
    pub description: &'static str,
    pub link_local_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataTypeDefinition {
    pub id: DataType,
    pub name: &'static str,
    pub description: &'static str,
    pub element: MessageElement,
    pub endpoints: &'static [DataEndpoint],
    pub reliable: ReliableMode,
    pub priority: u8,
    pub e2e_encryption: E2eEncryptionPolicy,
}

#[cfg(not(feature = "std"))]
include!(concat!(env!("OUT_DIR"), "/embedded_schema.rs"));

#[derive(Debug, Clone)]
pub struct RuntimeSchemaSnapshot {
    pub endpoints: Vec<EndpointDefinition>,
    pub types: Vec<DataTypeDefinition>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedEndpointDefinition {
    pub id: DataEndpoint,
    pub name: String,
    pub description: String,
    pub link_local_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedDataTypeDefinition {
    pub id: DataType,
    pub name: String,
    pub description: String,
    pub element: MessageElement,
    pub endpoints: Vec<DataEndpoint>,
    pub reliable: ReliableMode,
    pub priority: u8,
    pub e2e_encryption: E2eEncryptionPolicy,
}

#[derive(Debug, Clone)]
pub struct OwnedRuntimeSchemaSnapshot {
    pub endpoints: Vec<OwnedEndpointDefinition>,
    pub types: Vec<OwnedDataTypeDefinition>,
}

// Schema catalogs are small, and embedded builds value flash more than the
// asymptotic speed of Rust's generic unstable sort. These concrete insertion
// sorts avoid pulling several independently monomorphized quicksort engines
// into constrained firmware images.
#[cfg(feature = "std")]
pub(crate) fn sort_owned_schema(snapshot: &mut OwnedRuntimeSchemaSnapshot) {
    for index in 1..snapshot.endpoints.len() {
        let mut cursor = index;
        while cursor > 0 && snapshot.endpoints[cursor - 1].id.0 > snapshot.endpoints[cursor].id.0 {
            snapshot.endpoints.swap(cursor - 1, cursor);
            cursor -= 1;
        }
    }
    for index in 1..snapshot.types.len() {
        let mut cursor = index;
        while cursor > 0 && snapshot.types[cursor - 1].id.0 > snapshot.types[cursor].id.0 {
            snapshot.types.swap(cursor - 1, cursor);
            cursor -= 1;
        }
    }
}

impl PartialEq<EndpointDefinition> for OwnedEndpointDefinition {
    fn eq(&self, other: &EndpointDefinition) -> bool {
        self.id == other.id
            && self.name == other.name
            && self.description == other.description
            && self.link_local_only == other.link_local_only
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaMergeDecision {
    Added,
    Unchanged,
    ReplacedLocal,
    KeptLocal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaMergeReport {
    pub endpoints_added: usize,
    pub endpoints_replaced: usize,
    pub endpoints_kept: usize,
    pub types_added: usize,
    pub types_replaced: usize,
    pub types_kept: usize,
}

impl SchemaMergeReport {
    #[inline]
    pub const fn changed(&self) -> bool {
        self.endpoints_added != 0
            || self.endpoints_replaced != 0
            || self.types_added != 0
            || self.types_replaced != 0
    }
}

#[cfg(feature = "std")]
#[derive(Debug, Clone)]
struct Registry {
    endpoints: Vec<(DataEndpoint, EndpointMeta)>,
    types: Vec<(DataType, MessageMeta)>,
    next_endpoint_id: u32,
    next_type_id: u32,
}

#[cfg(feature = "std")]
impl Registry {
    fn new() -> Self {
        let mut reg = Self {
            endpoints: Vec::new(),
            types: Vec::new(),
            next_endpoint_id: 0,
            next_type_id: 0,
        };
        reg.register_endpoint_definition(EndpointDefinition {
            id: DataEndpoint::TelemetryError,
            name: "SEDSNET_ERROR",
            description: "",
            link_local_only: false,
        })
        .expect("built-in endpoint");
        reg.register_endpoint_definition(EndpointDefinition {
            id: DataEndpoint::TimeSync,
            name: "SEDSNET_TIME_SYNC",
            description: "",
            link_local_only: false,
        })
        .expect("built-in endpoint");
        reg.register_endpoint_definition(EndpointDefinition {
            id: DataEndpoint::Discovery,
            name: "SEDSNET_DISCOVERY",
            description: "",
            link_local_only: false,
        })
        .expect("built-in endpoint");

        reg.register_type_definition(DataTypeDefinition {
            id: DataType::TelemetryError,
            name: "SEDSNET_ERROR",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::String, MessageClass::Error),
            endpoints: &[DataEndpoint::TelemetryError],
            reliable: ReliableMode::None,
            priority: 255,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::ReliableAck,
            name: "SEDSNET_RELIABLE_ACK",
            description: "",
            element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
            endpoints: &[DataEndpoint::TelemetryError],
            reliable: ReliableMode::None,
            priority: 250,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::ReliablePacketRequest,
            name: "SEDSNET_RELIABLE_PACKET_REQUEST",
            description: "",
            element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
            endpoints: &[DataEndpoint::TelemetryError],
            reliable: ReliableMode::None,
            priority: 250,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::ReliablePartialAck,
            name: "SEDSNET_RELIABLE_PARTIAL_ACK",
            description: "",
            element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
            endpoints: &[DataEndpoint::TelemetryError],
            reliable: ReliableMode::None,
            priority: 250,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::TimeSyncAnnounce,
            name: "SEDSNET_TIME_SYNC_ANNOUNCE",
            description: "",
            element: MessageElement::Static(2, MessageDataType::UInt64, MessageClass::Data),
            endpoints: &[DataEndpoint::TimeSync],
            reliable: ReliableMode::None,
            priority: 245,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::TimeSyncRequest,
            name: "SEDSNET_TIME_SYNC_REQUEST",
            description: "",
            element: MessageElement::Static(2, MessageDataType::UInt64, MessageClass::Data),
            endpoints: &[DataEndpoint::TimeSync],
            reliable: ReliableMode::None,
            priority: 245,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::TimeSyncResponse,
            name: "SEDSNET_TIME_SYNC_RESPONSE",
            description: "",
            element: MessageElement::Static(4, MessageDataType::UInt64, MessageClass::Data),
            endpoints: &[DataEndpoint::TimeSync],
            reliable: ReliableMode::None,
            priority: 245,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryAnnounce,
            name: "SEDSNET_DISCOVERY_ANNOUNCE",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt32, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::None,
            priority: 240,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryTimeSyncSources,
            name: "SEDSNET_DISCOVERY_TIMESYNC_SOURCES",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::None,
            priority: 240,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryTopology,
            name: "SEDSNET_DISCOVERY_TOPOLOGY",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 240,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoverySchema,
            name: "SEDSNET_DISCOVERY_SCHEMA",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 241,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryTopologyRequest,
            name: "SEDSNET_DISCOVERY_TOPOLOGY_REQUEST",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 242,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoverySchemaRequest,
            name: "SEDSNET_DISCOVERY_SCHEMA_REQUEST",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 242,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::ManagedVariableRequest,
            name: "SEDSNET_MANAGED_VARIABLE_REQUEST",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 243,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::ManagedVariableValue,
            name: "SEDSNET_MANAGED_VARIABLE_VALUE",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 243,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryLeave,
            name: "SEDSNET_DISCOVERY_LEAVE",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::None,
            priority: 244,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryLinkCapabilities,
            name: "SEDSNET_DISCOVERY_LINK_CAPABILITIES",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::None,
            priority: 240,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryAddress,
            name: "SEDSNET_DISCOVERY_ADDRESS",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 244,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::P2pMessage,
            name: "SEDSNET_P2P_MESSAGE",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 246,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        #[cfg(all(feature = "embedded", sedsnet_has_telemetry_config_json))]
        if let Ok(snapshot) = bundled_schema_snapshot() {
            let _ = register_owned_schema_snapshot_into(&mut reg, snapshot);
        }
        let _ = register_runtime_json_config(
            &mut reg,
            "SEDSNET_STATIC_SCHEMA_PATH",
            false,
            MAX_QUEUE_BUDGET,
        );
        let _ = register_runtime_json_config(
            &mut reg,
            "SEDSNET_STATIC_IPC_SCHEMA_PATH",
            true,
            MAX_QUEUE_BUDGET,
        );
        reg
    }

    fn register_endpoint_definition(&mut self, def: EndpointDefinition) -> TelemetryResult<()> {
        self.register_owned_endpoint(OwnedEndpointDefinition {
            id: def.id,
            name: def.name.to_string(),
            description: def.description.to_string(),
            link_local_only: def.link_local_only,
        })
    }

    fn register_owned_endpoint(&mut self, def: OwnedEndpointDefinition) -> TelemetryResult<()> {
        schema_identity::resolve_endpoint(&def.name, Some(def.id.0))
            .map_err(|_| TelemetryError::BadArg)?;
        if let Some((_, existing)) = self.endpoints.iter().find(|(id, _)| *id == def.id) {
            if existing.name.as_ref() == def.name
                && existing.description.as_ref() == def.description
                && existing.link_local_only == def.link_local_only
            {
                return Ok(());
            }
            return Err(TelemetryError::BadArg);
        }
        if self
            .endpoints
            .iter()
            .any(|(_, meta)| meta.name.as_ref() == def.name)
        {
            return Err(TelemetryError::BadArg);
        }
        self.next_endpoint_id = self.next_endpoint_id.max(def.id.0.saturating_add(1));
        self.endpoints.push((
            def.id,
            EndpointMeta {
                name: Arc::from(def.name),
                description: Arc::from(def.description),
                link_local_only: def.link_local_only,
            },
        ));
        self.endpoints.sort_unstable_by_key(|(id, _)| id.0);
        Ok(())
    }

    fn register_type_definition(&mut self, def: DataTypeDefinition) -> TelemetryResult<()> {
        self.register_owned_type(OwnedDataTypeDefinition {
            id: def.id,
            name: def.name.to_string(),
            description: def.description.to_string(),
            element: def.element,
            endpoints: def.endpoints.to_vec(),
            reliable: def.reliable,
            priority: def.priority,
            e2e_encryption: def.e2e_encryption,
        })
    }

    fn register_owned_type(&mut self, def: OwnedDataTypeDefinition) -> TelemetryResult<()> {
        schema_identity::resolve_type(&def.name, Some(def.id.0))
            .map_err(|_| TelemetryError::BadArg)?;
        if let Some((_, existing)) = self.types.iter().find(|(id, _)| *id == def.id) {
            if existing.name.as_ref() == def.name
                && existing.description.as_ref() == def.description
                && existing.element == def.element
                && existing.endpoints.as_ref() == def.endpoints
                && existing.reliable == def.reliable
                && existing.priority == def.priority
                && existing.e2e_encryption == def.e2e_encryption
            {
                return Ok(());
            }
            return Err(TelemetryError::BadArg);
        }
        if self
            .types
            .iter()
            .any(|(_, meta)| meta.name.as_ref() == def.name)
        {
            return Err(TelemetryError::BadArg);
        }
        self.next_type_id = self.next_type_id.max(def.id.0.saturating_add(1));
        self.types.push((
            def.id,
            MessageMeta {
                name: Arc::from(def.name),
                description: Arc::from(def.description),
                element: def.element,
                endpoints: Arc::from(def.endpoints),
                reliable: def.reliable,
                priority: def.priority,
                e2e_encryption: def.e2e_encryption,
            },
        ));
        self.types.sort_unstable_by_key(|(id, _)| id.0);
        Ok(())
    }

    fn schema_byte_cost(&self) -> usize {
        self.endpoints
            .iter()
            .map(|(_, meta)| endpoint_schema_byte_cost(meta.name.len(), meta.description.len()))
            .sum::<usize>()
            .saturating_add(
                self.types
                    .iter()
                    .map(|(_, meta)| {
                        type_schema_byte_cost(
                            meta.name.len(),
                            meta.description.len(),
                            meta.endpoints.len(),
                        )
                    })
                    .sum::<usize>(),
            )
    }

    fn merge_endpoint_definition(&mut self, def: OwnedEndpointDefinition) -> SchemaMergeDecision {
        let id_match = self.endpoints.iter().position(|(id, _)| *id == def.id);
        let name_match = self
            .endpoints
            .iter()
            .position(|(_, meta)| meta.name.as_ref() == def.name);
        let conflict = match (id_match, name_match) {
            (Some(a), Some(b)) if a != b => Some(a.min(b)),
            (Some(a), _) | (_, Some(a)) => Some(a),
            (None, None) => None,
        };

        let Some(idx) = conflict else {
            self.next_endpoint_id = self.next_endpoint_id.max(def.id.0.saturating_add(1));
            self.endpoints.push((
                def.id,
                EndpointMeta {
                    name: Arc::from(def.name),
                    description: Arc::from(def.description),
                    link_local_only: def.link_local_only,
                },
            ));
            self.endpoints.sort_unstable_by_key(|(id, _)| id.0);
            return SchemaMergeDecision::Added;
        };

        let existing = self.endpoints[idx].clone();
        let existing_def = OwnedEndpointDefinition {
            id: existing.0,
            name: existing.1.name.to_string(),
            description: existing.1.description.to_string(),
            link_local_only: existing.1.link_local_only,
        };
        if endpoint_def_equivalent(&existing_def, &def) {
            return SchemaMergeDecision::Unchanged;
        }
        let def = merge_endpoint_metadata(&existing_def, &def);
        if !endpoint_def_equivalent(&existing_def, &def) {
            self.endpoints[idx] = (
                def.id,
                EndpointMeta {
                    name: Arc::from(def.name),
                    description: Arc::from(def.description),
                    link_local_only: def.link_local_only,
                },
            );
            self.endpoints.sort_unstable_by_key(|(id, _)| id.0);
            self.next_endpoint_id = self.next_endpoint_id.max(def.id.0.saturating_add(1));
            SchemaMergeDecision::ReplacedLocal
        } else {
            SchemaMergeDecision::KeptLocal
        }
    }

    fn merge_type_definition(&mut self, def: OwnedDataTypeDefinition) -> SchemaMergeDecision {
        let id_match = self.types.iter().position(|(id, _)| *id == def.id);
        let name_match = self
            .types
            .iter()
            .position(|(_, meta)| meta.name.as_ref() == def.name);
        let conflict = match (id_match, name_match) {
            (Some(a), Some(b)) if a != b => Some(a.min(b)),
            (Some(a), _) | (_, Some(a)) => Some(a),
            (None, None) => None,
        };

        let Some(idx) = conflict else {
            self.next_type_id = self.next_type_id.max(def.id.0.saturating_add(1));
            self.types.push((
                def.id,
                MessageMeta {
                    name: Arc::from(def.name),
                    description: Arc::from(def.description),
                    element: def.element,
                    endpoints: Arc::from(def.endpoints),
                    reliable: def.reliable,
                    priority: def.priority,
                    e2e_encryption: def.e2e_encryption,
                },
            ));
            self.types.sort_unstable_by_key(|(id, _)| id.0);
            return SchemaMergeDecision::Added;
        };

        let existing = self.types[idx].clone();
        let existing_def = OwnedDataTypeDefinition {
            id: existing.0,
            name: existing.1.name.to_string(),
            description: existing.1.description.to_string(),
            element: existing.1.element,
            endpoints: existing.1.endpoints.to_vec(),
            reliable: existing.1.reliable,
            priority: existing.1.priority,
            e2e_encryption: existing.1.e2e_encryption,
        };
        if type_def_equivalent(&existing_def, &def) {
            return SchemaMergeDecision::Unchanged;
        }
        let def = merge_type_metadata(&existing_def, &def);
        if !type_def_equivalent(&existing_def, &def) {
            self.types[idx] = (
                def.id,
                MessageMeta {
                    name: Arc::from(def.name),
                    description: Arc::from(def.description),
                    element: def.element,
                    endpoints: Arc::from(def.endpoints),
                    reliable: def.reliable,
                    priority: def.priority,
                    e2e_encryption: def.e2e_encryption,
                },
            );
            self.types.sort_unstable_by_key(|(id, _)| id.0);
            self.next_type_id = self.next_type_id.max(def.id.0.saturating_add(1));
            SchemaMergeDecision::ReplacedLocal
        } else {
            SchemaMergeDecision::KeptLocal
        }
    }
}

const fn endpoint_schema_byte_cost(name_len: usize, description_len: usize) -> usize {
    size_of::<(DataEndpoint, EndpointMeta)>()
        .saturating_add(name_len)
        .saturating_add(description_len)
}

const fn type_schema_byte_cost(
    name_len: usize,
    description_len: usize,
    endpoint_count: usize,
) -> usize {
    size_of::<(DataType, MessageMeta)>()
        .saturating_add(name_len)
        .saturating_add(description_len)
        .saturating_add(endpoint_count.saturating_mul(size_of::<DataEndpoint>()))
}

pub fn owned_schema_byte_cost(snapshot: &OwnedRuntimeSchemaSnapshot) -> usize {
    snapshot
        .endpoints
        .iter()
        .map(|def| endpoint_schema_byte_cost(def.name.len(), def.description.len()))
        .sum::<usize>()
        .saturating_add(
            snapshot
                .types
                .iter()
                .map(|def| {
                    type_schema_byte_cost(
                        def.name.len(),
                        def.description.len(),
                        def.endpoints.len(),
                    )
                })
                .sum::<usize>(),
        )
}

#[cfg(feature = "std")]
static REGISTRY: OnceLock<std::sync::Mutex<Registry>> = OnceLock::new();

/// Private prepared-publication validation. Never initializes or waits for
/// the global registry, and retains its guard through the caller's commit.
#[cfg(feature = "std")]
pub(crate) struct PreparedSchemaGuard(std::sync::MutexGuard<'static, Registry>);
#[cfg(feature = "std")]
impl PreparedSchemaGuard {
    pub(crate) fn bytes_used_saturated(&self) -> usize {
        self.0
            .endpoints
            .iter()
            .map(|(_, meta)| endpoint_schema_byte_cost(meta.name.len(), meta.description.len()))
            .chain(self.0.types.iter().map(|(_, meta)| {
                type_schema_byte_cost(
                    meta.name.len(),
                    meta.description.len(),
                    meta.endpoints.len(),
                )
            }))
            .fold(0usize, usize::saturating_add)
    }

    pub(crate) fn matches_managed_endpoint(&self, expected: &OwnedEndpointDefinition) -> bool {
        self.0.endpoints.iter().any(|(id, meta)| {
            *id == expected.id
                && meta.name.as_ref() == expected.name.as_str()
                && meta.description.as_ref() == expected.description.as_str()
                && meta.link_local_only == expected.link_local_only
        })
    }

    pub(crate) fn matches(&self, ty: DataType, expected: &MessageMeta) -> bool {
        self.0
            .types
            .iter()
            .find(|(id, _)| *id == ty)
            .is_some_and(|(_, meta)| meta == expected)
    }
}
#[cfg(feature = "std")]
pub(crate) fn try_prepared_schema_guard() -> Option<PreparedSchemaGuard> {
    match REGISTRY.get()?.try_lock() {
        Ok(guard) => Some(PreparedSchemaGuard(guard)),
        Err(std::sync::TryLockError::WouldBlock) => None,
        Err(std::sync::TryLockError::Poisoned(_)) => panic!("schema registry poisoned"),
    }
}

/// Ordinary FIFO dispatch preserves the legacy blocking Core-to-schema order.
/// Never use this accessor in prepared/try APIs: those must retain no-wait
/// publication and honest SchemaBusy. Unknown registry is not initialized here.
#[cfg(feature = "std")]
pub(crate) fn ordinary_schema_guard() -> Option<PreparedSchemaGuard> {
    Some(PreparedSchemaGuard(
        REGISTRY.get()?.lock().expect("schema registry poisoned"),
    ))
}

/// Schema generation: changes whenever the runtime schema may have changed.
/// Caches derived from schema lookups compare it before reusing a result.
static SCHEMA_GENERATION: AtomicU32 = AtomicU32::new(0);

/// Current schema generation. Read it *before* deriving anything from the
/// schema, and tag the derived value with it.
#[inline]
pub(crate) fn schema_generation() -> u32 {
    SCHEMA_GENERATION.load(Ordering::Acquire)
}

#[inline]
fn bump_schema_generation() {
    SCHEMA_GENERATION.fetch_add(1, Ordering::AcqRel);
}

/// Policy outside the registry that schema-derived values depend on (the
/// urgent scheduling table) changed: advance the generation as a schema
/// change would.
pub(crate) fn note_derived_schema_change() {
    bump_schema_generation();
}

/// The std registry lock. Any mutable access through its guard advances the
/// schema generation, so no mutation path can leave a derived cache current.
#[cfg(feature = "std")]
struct RegistryLock(&'static std::sync::Mutex<Registry>);

#[cfg(feature = "std")]
struct RegistryGuard(std::sync::MutexGuard<'static, Registry>);

#[cfg(feature = "std")]
impl RegistryLock {
    fn lock(&self) -> std::sync::LockResult<RegistryGuard> {
        self.0
            .lock()
            .map(RegistryGuard)
            .map_err(|poisoned| std::sync::PoisonError::new(RegistryGuard(poisoned.into_inner())))
    }
}

#[cfg(feature = "std")]
impl core::ops::Deref for RegistryGuard {
    type Target = Registry;
    fn deref(&self) -> &Registry {
        &self.0
    }
}

#[cfg(feature = "std")]
impl core::ops::DerefMut for RegistryGuard {
    fn deref_mut(&mut self) -> &mut Registry {
        // The lock is held: readers that derive from the schema block on it,
        // so advancing before the mutation cannot tag a stale result as new.
        bump_schema_generation();
        &mut self.0
    }
}

#[cfg(feature = "std")]
fn registry() -> RegistryLock {
    RegistryLock(REGISTRY.get_or_init(|| std::sync::Mutex::new(Registry::new())))
}

#[cfg(all(
    feature = "std",
    feature = "serde",
    feature = "embedded",
    sedsnet_has_telemetry_config_json
))]
fn bundled_schema_snapshot() -> TelemetryResult<OwnedRuntimeSchemaSnapshot> {
    schema_snapshot_from_json_bytes(include_bytes!(env!("SEDSNET_BUNDLED_SCHEMA_PATH")))
}

#[cfg(feature = "std")]
fn register_runtime_json_config(
    reg: &mut Registry,
    env_key: &str,
    link_local_overlay: bool,
    max_schema_bytes: usize,
) -> TelemetryResult<()> {
    let path = std::env::var(env_key).map_err(|_| TelemetryError::Io("schema json path"))?;
    register_schema_json_file_into(
        reg,
        std::path::Path::new(&path),
        link_local_overlay,
        max_schema_bytes,
        SCHEMA_JSON_CHUNK_BYTES,
    )
}

#[cfg(feature = "std")]
pub fn register_endpoint(name: &str, link_local_only: bool) -> TelemetryResult<DataEndpoint> {
    register_endpoint_with_description(name, "", link_local_only)
}

#[cfg(feature = "std")]
pub fn register_endpoint_with_description(
    name: &str,
    description: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    let mut reg = registry().lock().expect("schema registry poisoned");
    let id = DataEndpoint(schema_identity::endpoint_id(name));
    reg.register_owned_endpoint(OwnedEndpointDefinition {
        id,
        name: name.to_string(),
        description: description.to_string(),
        link_local_only,
    })?;
    Ok(id)
}

#[cfg(feature = "std")]
pub fn register_endpoint_id(
    id: DataEndpoint,
    name: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    register_endpoint_id_with_description(id, name, "", link_local_only)
}

#[cfg(feature = "std")]
pub fn register_endpoint_id_with_description(
    id: DataEndpoint,
    name: &str,
    description: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .register_owned_endpoint(OwnedEndpointDefinition {
            id,
            name: name.to_string(),
            description: description.to_string(),
            link_local_only,
        })?;
    Ok(id)
}

#[cfg(feature = "std")]
pub fn ensure_endpoint_id(
    id: DataEndpoint,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    if endpoint_exists(id) {
        return Ok(id);
    }
    register_endpoint_id(id, &format!("ENDPOINT_{}", id.0), link_local_only)
}

#[cfg(feature = "std")]
pub fn register_endpoint_definition(def: EndpointDefinition) -> TelemetryResult<()> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .register_endpoint_definition(def)
}

#[cfg(feature = "std")]
pub fn register_data_type(
    name: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_with_description(name, "", element, endpoints, reliable, priority)
}

#[cfg(feature = "std")]
pub fn register_data_type_with_description(
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_with_description_and_e2e_encryption(
        name,
        description,
        element,
        endpoints,
        reliable,
        priority,
        E2eEncryptionPolicy::PreferOff,
    )
}

#[cfg(feature = "std")]
#[allow(clippy::too_many_arguments)]
pub fn register_data_type_with_description_and_e2e_encryption(
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
    e2e_encryption: E2eEncryptionPolicy,
) -> TelemetryResult<DataType> {
    let mut reg = registry().lock().expect("schema registry poisoned");
    let id = DataType(schema_identity::type_id(name));
    reg.register_owned_type(OwnedDataTypeDefinition {
        id,
        name: name.to_string(),
        description: description.to_string(),
        element,
        endpoints: endpoints.to_vec(),
        reliable,
        priority,
        e2e_encryption,
    })?;
    Ok(id)
}

#[cfg(feature = "std")]
pub fn register_data_type_definition(def: DataTypeDefinition) -> TelemetryResult<()> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .register_type_definition(def)
}

#[cfg(feature = "std")]
pub fn set_data_type_e2e_encryption_policy(
    ty: DataType,
    policy: E2eEncryptionPolicy,
) -> TelemetryResult<()> {
    let mut reg = registry().lock().expect("schema registry poisoned");
    let Some((_, meta)) = reg.types.iter_mut().find(|(id, _)| *id == ty) else {
        return Err(TelemetryError::InvalidType);
    };
    meta.e2e_encryption = policy;
    Ok(())
}

#[cfg(feature = "std")]
pub fn register_data_type_id(
    id: DataType,
    name: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_id_with_description(id, name, "", element, endpoints, reliable, priority)
}

#[cfg(feature = "std")]
pub fn register_data_type_id_with_description(
    id: DataType,
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_id_with_description_and_e2e_encryption(
        id,
        name,
        description,
        element,
        endpoints,
        reliable,
        priority,
        E2eEncryptionPolicy::PreferOff,
    )
}

#[cfg(feature = "std")]
#[allow(clippy::too_many_arguments)]
pub fn register_data_type_id_with_description_and_e2e_encryption(
    id: DataType,
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
    e2e_encryption: E2eEncryptionPolicy,
) -> TelemetryResult<DataType> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .register_owned_type(OwnedDataTypeDefinition {
            id,
            name: name.to_string(),
            description: description.to_string(),
            element,
            endpoints: endpoints.to_vec(),
            reliable,
            priority,
            e2e_encryption,
        })?;
    Ok(id)
}

#[cfg(feature = "std")]
pub fn merge_schema_snapshot(snapshot: RuntimeSchemaSnapshot) -> SchemaMergeReport {
    merge_owned_schema_snapshot(OwnedRuntimeSchemaSnapshot {
        endpoints: snapshot
            .endpoints
            .into_iter()
            .map(|def| OwnedEndpointDefinition {
                id: def.id,
                name: def.name.to_string(),
                description: def.description.to_string(),
                link_local_only: def.link_local_only,
            })
            .collect(),
        types: snapshot
            .types
            .into_iter()
            .map(|def| OwnedDataTypeDefinition {
                id: def.id,
                name: def.name.to_string(),
                description: def.description.to_string(),
                element: def.element,
                endpoints: def.endpoints.to_vec(),
                reliable: def.reliable,
                priority: def.priority,
                e2e_encryption: def.e2e_encryption,
            })
            .collect(),
    })
}

#[cfg(feature = "std")]
pub fn merge_owned_schema_snapshot(snapshot: OwnedRuntimeSchemaSnapshot) -> SchemaMergeReport {
    merge_owned_schema_snapshot_with_budget(snapshot, usize::MAX)
        .expect("unbounded schema merge should not fail budget")
}

#[cfg(feature = "std")]
pub fn merge_owned_schema_snapshot_with_budget(
    mut snapshot: OwnedRuntimeSchemaSnapshot,
    max_schema_bytes: usize,
) -> TelemetryResult<SchemaMergeReport> {
    validate_schema_identities(&snapshot, true)?;
    sort_owned_schema(&mut snapshot);
    snapshot.endpoints.dedup_by_key(|def| def.id.0);
    snapshot.types.dedup_by_key(|def| def.id.0);

    let reg = registry().lock().expect("schema registry poisoned");
    if reg
        .schema_byte_cost()
        .saturating_add(owned_schema_byte_cost(&snapshot))
        > max_schema_bytes
    {
        return Err(TelemetryError::PacketTooLarge(
            "Schema exceeds maximum shared queue budget",
        ));
    }
    drop(reg);

    let mut reg = registry().lock().expect("schema registry poisoned");
    if snapshot.endpoints.iter().any(|def| {
        reg.endpoints.iter().any(|(id, meta)| {
            endpoint_identity_conflicts(*id, meta.name.as_ref(), def.id, &def.name)
        })
    }) || snapshot.types.iter().any(|def| {
        reg.types.iter().any(|(id, meta)| {
            (*id == def.id || meta.name.as_ref() == def.name)
                && (*id != def.id || meta.name.as_ref() != def.name)
        })
    }) {
        return Err(TelemetryError::BadArg);
    }
    let mut preview = reg.clone();
    let report = merge_owned_schema_snapshot_locked(&mut preview, snapshot);
    if preview.schema_byte_cost() > max_schema_bytes {
        return Err(TelemetryError::PacketTooLarge(
            "Schema exceeds maximum shared queue budget",
        ));
    }
    *reg = preview;
    Ok(report)
}

#[cfg(feature = "std")]
fn merge_owned_schema_snapshot_locked(
    reg: &mut Registry,
    mut snapshot: OwnedRuntimeSchemaSnapshot,
) -> SchemaMergeReport {
    sort_owned_schema(&mut snapshot);
    snapshot.endpoints.dedup_by_key(|def| def.id.0);
    snapshot.types.dedup_by_key(|def| def.id.0);

    let mut report = SchemaMergeReport {
        endpoints_added: 0,
        endpoints_replaced: 0,
        endpoints_kept: 0,
        types_added: 0,
        types_replaced: 0,
        types_kept: 0,
    };
    for endpoint in snapshot.endpoints {
        match reg.merge_endpoint_definition(endpoint) {
            SchemaMergeDecision::Added => report.endpoints_added += 1,
            SchemaMergeDecision::ReplacedLocal => report.endpoints_replaced += 1,
            SchemaMergeDecision::KeptLocal => report.endpoints_kept += 1,
            SchemaMergeDecision::Unchanged => {}
        }
    }
    for ty in snapshot.types {
        match reg.merge_type_definition(ty) {
            SchemaMergeDecision::Added => report.types_added += 1,
            SchemaMergeDecision::ReplacedLocal => report.types_replaced += 1,
            SchemaMergeDecision::KeptLocal => report.types_kept += 1,
            SchemaMergeDecision::Unchanged => {}
        }
    }
    report
}

#[cfg(feature = "std")]
pub fn export_schema() -> OwnedRuntimeSchemaSnapshot {
    let reg = registry().lock().expect("schema registry poisoned");
    OwnedRuntimeSchemaSnapshot {
        endpoints: reg
            .endpoints
            .iter()
            .map(|(id, meta)| OwnedEndpointDefinition {
                id: *id,
                name: meta.name.to_string(),
                description: meta.description.to_string(),
                link_local_only: meta.link_local_only,
            })
            .collect(),
        types: reg
            .types
            .iter()
            .map(|(id, meta)| OwnedDataTypeDefinition {
                id: *id,
                name: meta.name.to_string(),
                description: meta.description.to_string(),
                element: meta.element,
                endpoints: meta.endpoints.to_vec(),
                reliable: meta.reliable,
                priority: meta.priority,
                e2e_encryption: meta.e2e_encryption,
            })
            .collect(),
    }
}

#[cfg(feature = "std")]
pub fn known_endpoints() -> Vec<OwnedEndpointDefinition> {
    export_schema().endpoints
}

#[cfg(feature = "std")]
pub fn known_data_types() -> Vec<OwnedDataTypeDefinition> {
    export_schema().types
}

#[cfg(feature = "std")]
pub fn schema_fingerprint() -> u64 {
    let snapshot = export_schema();
    let mut h = 0x5E_D5_50_4F_52_49_4E_54u64;
    for ep in snapshot.endpoints {
        h = hash_u32(h, ep.id.0);
        h = hash_bytes(h, ep.name.as_bytes());
        h = hash_bytes(h, ep.description.as_bytes());
        h = hash_u8(h, ep.link_local_only as u8);
    }
    for ty in snapshot.types {
        h = hash_u32(h, ty.id.0);
        h = hash_bytes(h, ty.name.as_bytes());
        h = hash_bytes(h, ty.description.as_bytes());
        h = hash_message_element(h, ty.element);
        h = hash_u8(h, reliable_code(ty.reliable));
        h = hash_u8(h, ty.priority);
        for ep in ty.endpoints {
            h = hash_u32(h, ep.0);
        }
    }
    h
}

#[cfg(feature = "std")]
pub fn schema_bytes_used() -> usize {
    // Queue admission asks on every push: answer from the last computation
    // while the schema generation is unchanged (read before the registry).
    static CACHED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);
    let generation = schema_generation();
    let cached = CACHED.load(Ordering::Acquire);
    if cached != u64::MAX && (cached >> 32) as u32 == generation {
        return (cached & u64::from(u32::MAX)) as usize;
    }
    // A memory query must not initialize/allocate the hosted registry. Until
    // the first schema operation, no registry heap storage is retained.
    let bytes = REGISTRY.get().map_or(0, |registry| {
        registry
            .lock()
            .expect("schema registry poisoned")
            .schema_byte_cost()
    });
    if let Ok(small) = u32::try_from(bytes)
        && small != u32::MAX
    {
        CACHED.store(
            (u64::from(generation) << 32) | u64::from(small),
            Ordering::Release,
        );
    }
    bytes
}

#[cfg(feature = "std")]
pub fn endpoint_exists(ep: DataEndpoint) -> bool {
    #[cfg(all(test, feature = "std"))]
    seed_test_schema();
    registry()
        .lock()
        .expect("schema registry poisoned")
        .endpoints
        .iter()
        .any(|(id, _)| *id == ep)
}

#[cfg(feature = "std")]
pub fn data_type_exists(ty: DataType) -> bool {
    #[cfg(all(test, feature = "std"))]
    seed_test_schema();
    registry()
        .lock()
        .expect("schema registry poisoned")
        .types
        .iter()
        .any(|(id, _)| *id == ty)
}

#[cfg(feature = "std")]
pub fn get_endpoint_meta(endpoint_type: DataEndpoint) -> EndpointMeta {
    #[cfg(all(test, feature = "std"))]
    seed_test_schema();
    registry()
        .lock()
        .expect("schema registry poisoned")
        .endpoints
        .iter()
        .find(|(id, _)| *id == endpoint_type)
        .map(|(_, meta)| meta.clone())
        .unwrap_or_else(|| EndpointMeta {
            name: Arc::from("UNKNOWN_ENDPOINT"),
            description: Arc::from(""),
            link_local_only: false,
        })
}

/// Scheduling only needs two small fields. Do not clone hosted metadata or
/// copy the entire embedded definition for every queue/reliability decision.
/// Look up current runtime definitions on every call; no stale schema cache.
pub(crate) fn message_delivery_meta(data_type: DataType) -> (ReliableMode, u8) {
    #[cfg(feature = "std")]
    {
        let meta = delivery_meta_cache::get(data_type);
        (meta.reliable, meta.priority)
    }
    #[cfg(not(feature = "std"))]
    {
        embedded_type_definition(data_type)
            .map(|def| (def.reliable, def.priority))
            .unwrap_or((ReliableMode::None, 0))
    }
}

/// A type's end-to-end cryptography policy (`PreferOff` when unknown).
pub(crate) fn message_e2e_policy(data_type: DataType) -> E2eEncryptionPolicy {
    #[cfg(feature = "std")]
    {
        delivery_meta_cache::get(data_type).e2e_encryption
    }
    #[cfg(not(feature = "std"))]
    {
        get_message_meta(data_type).e2e_encryption
    }
}

/// The per-frame scheduling fields of a type, cached per thread and schema
/// generation. A forwarded frame asks for them about ten times, and each
/// uncached answer locked the registry and scanned its type list.
#[cfg(feature = "std")]
mod delivery_meta_cache {
    use super::{DataType, E2eEncryptionPolicy, ReliableMode, registry, schema_generation};
    use core::cell::Cell;

    #[derive(Clone, Copy)]
    pub(super) struct DeliveryMeta {
        pub(super) reliable: ReliableMode,
        pub(super) priority: u8,
        pub(super) e2e_encryption: E2eEncryptionPolicy,
    }

    #[derive(Clone, Copy)]
    struct Slot {
        id: u32,
        generation: u32,
        meta: Option<DeliveryMeta>,
    }

    const SLOTS: usize = 16;
    const EMPTY: Slot = Slot {
        id: 0,
        generation: 0,
        meta: None,
    };

    std::thread_local! {
        static CACHE: Cell<[Slot; SLOTS]> = const { Cell::new([EMPTY; SLOTS]) };
    }

    pub(super) fn get(data_type: DataType) -> DeliveryMeta {
        #[cfg(test)]
        super::seed_test_schema();
        // Read before the registry: a change after this read retires the entry.
        let generation = schema_generation();
        let index = data_type.0 as usize % SLOTS;
        let cached = CACHE
            .try_with(|cache| {
                let slot = cache.get()[index];
                slot.meta
                    .filter(|_| slot.id == data_type.0 && slot.generation == generation)
            })
            .ok()
            .flatten();
        if let Some(meta) = cached {
            return meta;
        }
        let meta = registry()
            .lock()
            .expect("schema registry poisoned")
            .types
            .iter()
            .find(|(id, _)| *id == data_type)
            .map(|(_, meta)| DeliveryMeta {
                reliable: meta.reliable,
                priority: meta.priority,
                e2e_encryption: meta.e2e_encryption,
            })
            .unwrap_or(DeliveryMeta {
                reliable: ReliableMode::None,
                priority: 0,
                e2e_encryption: E2eEncryptionPolicy::PreferOff,
            });
        let _ = CACHE.try_with(|cache| {
            let mut slots = cache.get();
            slots[index] = Slot {
                id: data_type.0,
                generation,
                meta: Some(meta),
            };
            cache.set(slots);
        });
        meta
    }
}

#[cfg(feature = "std")]
pub(crate) fn try_get_message_meta(data_type: DataType) -> Option<MessageMeta> {
    #[cfg(all(test, feature = "std"))]
    seed_test_schema();
    registry()
        .lock()
        .expect("schema registry poisoned")
        .types
        .iter()
        .find(|(id, _)| *id == data_type)
        .map(|(_, meta)| meta.clone())
}

#[cfg(feature = "std")]
pub fn get_message_meta(data_type: DataType) -> MessageMeta {
    try_get_message_meta(data_type).unwrap_or_else(|| MessageMeta {
        name: Arc::from("UNKNOWN_TYPE"),
        description: Arc::from(""),
        element: MessageElement::Dynamic(MessageDataType::Binary, MessageClass::Data),
        endpoints: Arc::from([]),
        reliable: ReliableMode::None,
        priority: 0,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    })
}

#[cfg(feature = "std")]
pub fn max_endpoint_id() -> u32 {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .endpoints
        .iter()
        .map(|(id, _)| id.0)
        .max()
        .unwrap_or(0)
}

#[cfg(feature = "std")]
pub fn max_data_type_id() -> u32 {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .types
        .iter()
        .map(|(id, _)| id.0)
        .max()
        .unwrap_or(0)
}

fn hash_u8(h: u64, v: u8) -> u64 {
    hash_bytes(h, &[v])
}

fn hash_u32(h: u64, v: u32) -> u64 {
    hash_bytes(h, &v.to_le_bytes())
}

fn hash_usize(h: u64, v: usize) -> u64 {
    hash_bytes(h, &(v as u64).to_le_bytes())
}

fn hash_bytes(mut h: u64, bytes: &[u8]) -> u64 {
    const PRIME: u64 = 0x0000_0100_0000_01B3;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    h
}

fn endpoint_fingerprint(def: &OwnedEndpointDefinition) -> u64 {
    let mut h = 0x4550_4445_4600_0001;
    h = hash_u32(h, def.id.0);
    h = hash_bytes(h, def.name.as_bytes());
    hash_u8(h, def.link_local_only as u8)
}

fn type_fingerprint(def: &OwnedDataTypeDefinition) -> u64 {
    let mut h = 0x5459_4445_4600_0001;
    h = hash_u32(h, def.id.0);
    h = hash_bytes(h, def.name.as_bytes());
    h = hash_message_element(h, def.element);
    h = hash_u8(h, reliable_code(def.reliable));
    h = hash_u8(h, def.priority);
    h = hash_u8(h, e2e_encryption_policy_code(def.e2e_encryption));
    for ep in &def.endpoints {
        h = hash_u32(h, ep.0);
    }
    h
}

fn hash_message_element(mut h: u64, element: MessageElement) -> u64 {
    match element {
        MessageElement::Static(count, data_type, class) => {
            h = hash_u8(h, 0);
            h = hash_usize(h, count);
            h = hash_u8(h, message_data_type_code(data_type));
            hash_u8(h, message_class_code(class))
        }
        MessageElement::Dynamic(data_type, class) => {
            h = hash_u8(h, 1);
            h = hash_u8(h, message_data_type_code(data_type));
            hash_u8(h, message_class_code(class))
        }
    }
}

#[cfg(feature = "std")]
pub fn endpoint_definition(ep: DataEndpoint) -> Option<OwnedEndpointDefinition> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .endpoints
        .iter()
        .find(|(id, _)| *id == ep)
        .map(|(id, meta)| OwnedEndpointDefinition {
            id: *id,
            name: meta.name.to_string(),
            description: meta.description.to_string(),
            link_local_only: meta.link_local_only,
        })
}

#[cfg(feature = "std")]
pub fn data_type_definition(ty: DataType) -> Option<OwnedDataTypeDefinition> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .types
        .iter()
        .find(|(id, _)| *id == ty)
        .map(|(id, meta)| OwnedDataTypeDefinition {
            id: *id,
            name: meta.name.to_string(),
            description: meta.description.to_string(),
            element: meta.element,
            endpoints: meta.endpoints.to_vec(),
            reliable: meta.reliable,
            priority: meta.priority,
            e2e_encryption: meta.e2e_encryption,
        })
}

#[cfg(feature = "std")]
pub fn endpoint_definition_by_name(name: &str) -> Option<OwnedEndpointDefinition> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .endpoints
        .iter()
        .find(|(_, meta)| meta.name.as_ref() == name)
        .map(|(id, meta)| OwnedEndpointDefinition {
            id: *id,
            name: meta.name.to_string(),
            description: meta.description.to_string(),
            link_local_only: meta.link_local_only,
        })
}

#[cfg(feature = "std")]
pub fn data_type_definition_by_name(name: &str) -> Option<OwnedDataTypeDefinition> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .types
        .iter()
        .find(|(_, meta)| meta.name.as_ref() == name)
        .map(|(id, meta)| OwnedDataTypeDefinition {
            id: *id,
            name: meta.name.to_string(),
            description: meta.description.to_string(),
            element: meta.element,
            endpoints: meta.endpoints.to_vec(),
            reliable: meta.reliable,
            priority: meta.priority,
            e2e_encryption: meta.e2e_encryption,
        })
}

fn is_internal_endpoint(ep: DataEndpoint) -> bool {
    matches!(
        ep,
        DataEndpoint::TelemetryError | DataEndpoint::TimeSync | DataEndpoint::Discovery
    )
}

fn is_internal_data_type(ty: DataType) -> bool {
    matches!(
        ty,
        DataType::TelemetryError
            | DataType::ReliableAck
            | DataType::ReliablePacketRequest
            | DataType::ReliablePartialAck
            | DataType::TimeSyncAnnounce
            | DataType::TimeSyncRequest
            | DataType::TimeSyncResponse
            | DataType::DiscoveryAnnounce
            | DataType::DiscoveryTimeSyncSources
            | DataType::DiscoveryTopology
            | DataType::DiscoverySchema
            | DataType::DiscoveryTopologyRequest
            | DataType::DiscoverySchemaRequest
            | DataType::ManagedVariableRequest
            | DataType::ManagedVariableValue
            | DataType::DiscoveryLeave
            | DataType::DiscoveryLinkCapabilities
            | DataType::DiscoveryAddress
            | DataType::P2pMessage
    )
}

#[cfg(feature = "std")]
pub fn remove_endpoint(ep: DataEndpoint) -> TelemetryResult<bool> {
    if is_internal_endpoint(ep) {
        return Err(TelemetryError::BadArg);
    }
    let mut reg = registry().lock().expect("schema registry poisoned");
    let before = reg.endpoints.len();
    reg.endpoints.retain(|(id, _)| *id != ep);
    if reg.endpoints.len() == before {
        return Ok(false);
    }
    reg.types.retain(|(_, meta)| !meta.endpoints.contains(&ep));
    Ok(true)
}

#[cfg(feature = "std")]
pub fn remove_endpoint_by_name(name: &str) -> TelemetryResult<bool> {
    if let Some(def) = endpoint_definition_by_name(name) {
        remove_endpoint(def.id)
    } else {
        Ok(false)
    }
}

#[cfg(feature = "std")]
pub fn remove_data_type(ty: DataType) -> TelemetryResult<bool> {
    if is_internal_data_type(ty) {
        return Err(TelemetryError::BadArg);
    }
    let mut reg = registry().lock().expect("schema registry poisoned");
    let before = reg.types.len();
    reg.types.retain(|(id, _)| *id != ty);
    Ok(reg.types.len() != before)
}

#[cfg(feature = "std")]
pub fn remove_data_type_by_name(name: &str) -> TelemetryResult<bool> {
    if let Some(def) = data_type_definition_by_name(name) {
        remove_data_type(def.id)
    } else {
        Ok(false)
    }
}

fn endpoint_def_equivalent(a: &OwnedEndpointDefinition, b: &OwnedEndpointDefinition) -> bool {
    a.id == b.id
        && a.name == b.name
        && (a.description == b.description || a.description.is_empty() || b.description.is_empty())
        && a.link_local_only == b.link_local_only
}

fn type_def_equivalent(a: &OwnedDataTypeDefinition, b: &OwnedDataTypeDefinition) -> bool {
    a.id == b.id
        && a.name == b.name
        && (a.description == b.description || a.description.is_empty() || b.description.is_empty())
        && a.element == b.element
        && a.endpoints == b.endpoints
        && a.reliable == b.reliable
        && a.priority == b.priority
        && a.e2e_encryption == b.e2e_encryption
}

fn endpoint_winner(
    a: &OwnedEndpointDefinition,
    b: &OwnedEndpointDefinition,
) -> OwnedEndpointDefinition {
    let a_key = (endpoint_fingerprint(a), a.id.0, a.name.as_str());
    let b_key = (endpoint_fingerprint(b), b.id.0, b.name.as_str());
    if a_key <= b_key { a.clone() } else { b.clone() }
}

fn type_winner(
    a: &OwnedDataTypeDefinition,
    b: &OwnedDataTypeDefinition,
) -> OwnedDataTypeDefinition {
    let a_key = (type_fingerprint(a), a.id.0, a.name.as_str());
    let b_key = (type_fingerprint(b), b.id.0, b.name.as_str());
    if a_key <= b_key { a.clone() } else { b.clone() }
}

// Compatible partial catalogs contribute destinations rather than choosing
// one node's incomplete list. Wire layouts/reliability remain a single
// deterministic definition when incompatible declarations conflict.
fn endpoint_placeholder(id: DataEndpoint, name: &str) -> bool {
    name.strip_prefix("ENDPOINT_")
        .and_then(|suffix| suffix.parse::<u32>().ok())
        == Some(id.0)
}
fn endpoint_identity_conflicts(
    a: DataEndpoint,
    a_name: &str,
    b: DataEndpoint,
    b_name: &str,
) -> bool {
    if a == b {
        a_name != b_name && !endpoint_placeholder(a, a_name) && !endpoint_placeholder(b, b_name)
    } else {
        a_name == b_name
    }
}

fn merge_endpoint_metadata(
    a: &OwnedEndpointDefinition,
    b: &OwnedEndpointDefinition,
) -> OwnedEndpointDefinition {
    if is_internal_endpoint(a.id) {
        return a.clone();
    }
    if a.id == b.id && a.name != b.name {
        if endpoint_placeholder(a.id, &a.name) && !endpoint_placeholder(b.id, &b.name) {
            return b.clone();
        }
        if endpoint_placeholder(b.id, &b.name) && !endpoint_placeholder(a.id, &a.name) {
            return a.clone();
        }
    }
    if a.id != b.id || a.name != b.name {
        return endpoint_winner(a, b);
    }
    let mut merged = a.clone();
    merged.link_local_only |= b.link_local_only;
    merged
}
fn merge_type_metadata(
    a: &OwnedDataTypeDefinition,
    b: &OwnedDataTypeDefinition,
) -> OwnedDataTypeDefinition {
    if is_internal_data_type(a.id) {
        return a.clone();
    }
    if a.id != b.id
        || a.name != b.name
        || a.element != b.element
        || a.reliable != b.reliable
        || a.e2e_encryption != b.e2e_encryption
    {
        return type_winner(a, b);
    }
    let mut merged = a.clone();
    for endpoint in &b.endpoints {
        if !merged.endpoints.contains(endpoint) {
            merged.endpoints.push(*endpoint);
        }
    }
    for index in 1..merged.endpoints.len() {
        let mut cursor = index;
        while cursor > 0 && merged.endpoints[cursor - 1] > merged.endpoints[cursor] {
            merged.endpoints.swap(cursor - 1, cursor);
            cursor -= 1;
        }
    }
    merged.endpoints.dedup();
    merged.priority = merged.priority.max(b.priority);
    merged
}

pub(crate) fn message_data_type_code(dt: MessageDataType) -> u8 {
    match dt {
        MessageDataType::Float64 => 0,
        MessageDataType::Float32 => 1,
        MessageDataType::UInt8 => 2,
        MessageDataType::UInt16 => 3,
        MessageDataType::UInt32 => 4,
        MessageDataType::UInt64 => 5,
        MessageDataType::UInt128 => 6,
        MessageDataType::Int8 => 7,
        MessageDataType::Int16 => 8,
        MessageDataType::Int32 => 9,
        MessageDataType::Int64 => 10,
        MessageDataType::Int128 => 11,
        MessageDataType::Bool => 12,
        MessageDataType::String => 13,
        MessageDataType::Binary => 14,
        MessageDataType::NoData => 15,
    }
}

pub(crate) fn message_data_type_from_code(code: u8) -> Option<MessageDataType> {
    match code {
        0 => Some(MessageDataType::Float64),
        1 => Some(MessageDataType::Float32),
        2 => Some(MessageDataType::UInt8),
        3 => Some(MessageDataType::UInt16),
        4 => Some(MessageDataType::UInt32),
        5 => Some(MessageDataType::UInt64),
        6 => Some(MessageDataType::UInt128),
        7 => Some(MessageDataType::Int8),
        8 => Some(MessageDataType::Int16),
        9 => Some(MessageDataType::Int32),
        10 => Some(MessageDataType::Int64),
        11 => Some(MessageDataType::Int128),
        12 => Some(MessageDataType::Bool),
        13 => Some(MessageDataType::String),
        14 => Some(MessageDataType::Binary),
        15 => Some(MessageDataType::NoData),
        _ => None,
    }
}

pub(crate) fn message_class_code(class: MessageClass) -> u8 {
    match class {
        MessageClass::Data => 0,
        MessageClass::Error => 1,
        MessageClass::Warning => 2,
    }
}

pub(crate) fn message_class_from_code(code: u8) -> Option<MessageClass> {
    match code {
        0 => Some(MessageClass::Data),
        1 => Some(MessageClass::Error),
        2 => Some(MessageClass::Warning),
        _ => None,
    }
}

pub(crate) fn reliable_code(mode: ReliableMode) -> u8 {
    match mode {
        ReliableMode::None => 0,
        ReliableMode::Ordered => 1,
        ReliableMode::Unordered => 2,
    }
}

pub(crate) fn reliable_from_code(code: u8) -> Option<ReliableMode> {
    match code {
        0 => Some(ReliableMode::None),
        1 => Some(ReliableMode::Ordered),
        2 => Some(ReliableMode::Unordered),
        _ => None,
    }
}

pub(crate) fn e2e_encryption_policy_code(policy: E2eEncryptionPolicy) -> u8 {
    match policy {
        E2eEncryptionPolicy::PreferOff => 0,
        E2eEncryptionPolicy::PreferOn => 1,
        E2eEncryptionPolicy::RequireOn => 2,
    }
}

pub(crate) fn e2e_encryption_policy_from_code(code: u8) -> Option<E2eEncryptionPolicy> {
    match code {
        0 => Some(E2eEncryptionPolicy::PreferOff),
        1 => Some(E2eEncryptionPolicy::PreferOn),
        2 => Some(E2eEncryptionPolicy::RequireOn),
        _ => None,
    }
}

#[cfg(not(feature = "std"))]
pub fn register_endpoint(name: &str, link_local_only: bool) -> TelemetryResult<DataEndpoint> {
    register_endpoint_with_description(name, "", link_local_only)
}

#[cfg(not(feature = "std"))]
pub fn register_data_type(
    name: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_with_description(name, "", element, endpoints, reliable, priority)
}

#[cfg(not(feature = "std"))]
pub fn register_data_type_with_description(
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_with_description_and_e2e_encryption(
        name,
        description,
        element,
        endpoints,
        reliable,
        priority,
        E2eEncryptionPolicy::PreferOff,
    )
}

#[cfg(not(feature = "std"))]
pub fn register_data_type_id(
    id: DataType,
    name: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_id_with_description(id, name, "", element, endpoints, reliable, priority)
}

#[cfg(not(feature = "std"))]
pub fn register_data_type_id_with_description(
    id: DataType,
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_id_with_description_and_e2e_encryption(
        id,
        name,
        description,
        element,
        endpoints,
        reliable,
        priority,
        E2eEncryptionPolicy::PreferOff,
    )
}

#[cfg(not(feature = "std"))]
pub fn register_endpoint_with_description(
    name: &str,
    description: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    register_endpoint_id_with_description(
        DataEndpoint(schema_identity::endpoint_id(name)),
        name,
        description,
        link_local_only,
    )
}
#[cfg(not(feature = "std"))]
pub fn register_endpoint_id(
    id: DataEndpoint,
    name: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    register_endpoint_id_with_description(id, name, "", link_local_only)
}
#[cfg(not(feature = "std"))]
pub fn register_endpoint_definition(def: EndpointDefinition) -> TelemetryResult<()> {
    register_endpoint_id_with_description(def.id, def.name, def.description, def.link_local_only)
        .map(|_| ())
}
#[cfg(not(feature = "std"))]
pub fn register_endpoint_id_with_description(
    id: DataEndpoint,
    name: &str,
    description: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    schema_identity::resolve_endpoint(name, Some(id.0)).map_err(|_| TelemetryError::BadArg)?;
    let def = OwnedEndpointDefinition {
        id,
        name: name.into(),
        description: description.into(),
        link_local_only,
    };
    unsafe { telemetry_lock() };
    let result = (|| {
        if let Some(existing) = endpoint_definition(id) {
            return if existing == def {
                Ok(id)
            } else {
                Err(TelemetryError::BadArg)
            };
        }
        if embedded_endpoint_name_exists(name) {
            return Err(TelemetryError::BadArg);
        }
        let cost = embedded_endpoint_allocation_cost(&def);
        if schema_bytes_used().saturating_add(cost) > MAX_QUEUE_BUDGET {
            return Err(TelemetryError::PacketTooLarge(
                "Schema exceeds maximum shared queue budget",
            ));
        }
        crate::memory_admission::check(cost.saturating_add(512), cost)?;
        push_embedded_endpoint(def);
        EMBEDDED_SCHEMA_OWNED_BYTES.fetch_add(cost, Ordering::Relaxed);
        Ok(id)
    })();
    unsafe { telemetry_unlock() };
    result
}
#[cfg(not(feature = "std"))]
pub fn ensure_endpoint_id(
    id: DataEndpoint,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    if endpoint_exists(id) {
        Ok(id)
    } else {
        register_endpoint_id(id, &alloc::format!("ENDPOINT_{}", id.0), link_local_only)
    }
}
#[cfg(not(feature = "std"))]
#[allow(clippy::too_many_arguments)]
pub fn register_data_type_with_description_and_e2e_encryption(
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
    e2e_encryption: E2eEncryptionPolicy,
) -> TelemetryResult<DataType> {
    register_data_type_id_with_description_and_e2e_encryption(
        DataType(schema_identity::type_id(name)),
        name,
        description,
        element,
        endpoints,
        reliable,
        priority,
        e2e_encryption,
    )
}
#[cfg(not(feature = "std"))]
pub fn register_data_type_definition(def: DataTypeDefinition) -> TelemetryResult<()> {
    register_data_type_id_with_description_and_e2e_encryption(
        def.id,
        def.name,
        def.description,
        def.element,
        def.endpoints,
        def.reliable,
        def.priority,
        def.e2e_encryption,
    )
    .map(|_| ())
}
#[cfg(not(feature = "std"))]
pub fn set_data_type_e2e_encryption_policy(
    _ty: DataType,
    _policy: E2eEncryptionPolicy,
) -> TelemetryResult<()> {
    Err(TelemetryError::BadArg)
}
#[cfg(not(feature = "std"))]
#[allow(clippy::too_many_arguments)]
pub fn register_data_type_id_with_description_and_e2e_encryption(
    id: DataType,
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
    e2e_encryption: E2eEncryptionPolicy,
) -> TelemetryResult<DataType> {
    schema_identity::resolve_type(name, Some(id.0)).map_err(|_| TelemetryError::BadArg)?;
    let def = OwnedDataTypeDefinition {
        id,
        name: name.into(),
        description: description.into(),
        element,
        endpoints: endpoints.to_vec(),
        reliable,
        priority,
        e2e_encryption,
    };
    unsafe { telemetry_lock() };
    let result = (|| {
        if let Some(existing) = data_type_definition(id) {
            return if existing == def {
                Ok(id)
            } else {
                Err(TelemetryError::BadArg)
            };
        }
        if embedded_type_name_exists(name) {
            return Err(TelemetryError::BadArg);
        }
        let cost = embedded_type_allocation_cost(&def);
        if schema_bytes_used().saturating_add(cost) > MAX_QUEUE_BUDGET {
            return Err(TelemetryError::PacketTooLarge(
                "Schema exceeds maximum shared queue budget",
            ));
        }
        crate::memory_admission::check(cost.saturating_add(512), cost)?;
        push_embedded_type(def);
        EMBEDDED_SCHEMA_OWNED_BYTES.fetch_add(cost, Ordering::Relaxed);
        Ok(id)
    })();
    unsafe { telemetry_unlock() };
    result
}

#[cfg(not(feature = "std"))]
const EMBEDDED_BUILTIN_ENDPOINTS: &[EndpointDefinition] = &[
    EndpointDefinition {
        id: DataEndpoint::TelemetryError,
        name: "SEDSNET_ERROR",
        description: "",
        link_local_only: false,
    },
    EndpointDefinition {
        id: DataEndpoint::TimeSync,
        name: "SEDSNET_TIME_SYNC",
        description: "",
        link_local_only: false,
    },
    EndpointDefinition {
        id: DataEndpoint::Discovery,
        name: "SEDSNET_DISCOVERY",
        description: "",
        link_local_only: false,
    },
];

#[cfg(not(feature = "std"))]
fn embedded_static_endpoints() -> Vec<EndpointDefinition> {
    let mut endpoints = EMBEDDED_BUILTIN_ENDPOINTS.to_vec();
    endpoints.extend_from_slice(EMBEDDED_SCHEMA_ENDPOINTS);
    endpoints
}

#[cfg(not(feature = "std"))]
const EMBEDDED_BUILTIN_TYPES: &[DataTypeDefinition] = &[
    DataTypeDefinition {
        id: DataType::TelemetryError,
        name: "SEDSNET_ERROR",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::String, MessageClass::Error),
        endpoints: &[DataEndpoint::TelemetryError],
        reliable: ReliableMode::None,
        priority: 255,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::ReliableAck,
        name: "SEDSNET_RELIABLE_ACK",
        description: "",
        element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
        endpoints: &[DataEndpoint::TelemetryError],
        reliable: ReliableMode::None,
        priority: 250,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::ReliablePacketRequest,
        name: "SEDSNET_RELIABLE_PACKET_REQUEST",
        description: "",
        element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
        endpoints: &[DataEndpoint::TelemetryError],
        reliable: ReliableMode::None,
        priority: 250,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::ReliablePartialAck,
        name: "SEDSNET_RELIABLE_PARTIAL_ACK",
        description: "",
        element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
        endpoints: &[DataEndpoint::TelemetryError],
        reliable: ReliableMode::None,
        priority: 250,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::TimeSyncAnnounce,
        name: "SEDSNET_TIME_SYNC_ANNOUNCE",
        description: "",
        element: MessageElement::Static(2, MessageDataType::UInt64, MessageClass::Data),
        endpoints: &[DataEndpoint::TimeSync],
        reliable: ReliableMode::None,
        priority: 245,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::TimeSyncRequest,
        name: "SEDSNET_TIME_SYNC_REQUEST",
        description: "",
        element: MessageElement::Static(2, MessageDataType::UInt64, MessageClass::Data),
        endpoints: &[DataEndpoint::TimeSync],
        reliable: ReliableMode::None,
        priority: 245,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::TimeSyncResponse,
        name: "SEDSNET_TIME_SYNC_RESPONSE",
        description: "",
        element: MessageElement::Static(4, MessageDataType::UInt64, MessageClass::Data),
        endpoints: &[DataEndpoint::TimeSync],
        reliable: ReliableMode::None,
        priority: 245,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryAnnounce,
        name: "SEDSNET_DISCOVERY_ANNOUNCE",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt32, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::None,
        priority: 240,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryTimeSyncSources,
        name: "SEDSNET_DISCOVERY_TIMESYNC_SOURCES",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::None,
        priority: 240,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryTopology,
        name: "SEDSNET_DISCOVERY_TOPOLOGY",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 240,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoverySchema,
        name: "SEDSNET_DISCOVERY_SCHEMA",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 241,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryTopologyRequest,
        name: "SEDSNET_DISCOVERY_TOPOLOGY_REQUEST",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 242,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoverySchemaRequest,
        name: "SEDSNET_DISCOVERY_SCHEMA_REQUEST",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 242,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::ManagedVariableRequest,
        name: "SEDSNET_MANAGED_VARIABLE_REQUEST",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 243,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::ManagedVariableValue,
        name: "SEDSNET_MANAGED_VARIABLE_VALUE",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 243,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryLeave,
        name: "SEDSNET_DISCOVERY_LEAVE",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::None,
        priority: 244,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryLinkCapabilities,
        name: "SEDSNET_DISCOVERY_LINK_CAPABILITIES",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::None,
        priority: 240,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryAddress,
        name: "SEDSNET_DISCOVERY_ADDRESS",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 244,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::P2pMessage,
        name: "SEDSNET_P2P_MESSAGE",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 246,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
];

#[cfg(not(feature = "std"))]
fn embedded_static_data_types() -> Vec<DataTypeDefinition> {
    let mut types = EMBEDDED_BUILTIN_TYPES.to_vec();
    types.extend_from_slice(EMBEDDED_SCHEMA_TYPES);
    types
}

#[cfg(not(feature = "std"))]
struct EmbeddedEndpointNode {
    def: EndpointDefinition,
    next: *mut EmbeddedEndpointNode,
}

#[cfg(not(feature = "std"))]
struct EmbeddedTypeNode {
    def: DataTypeDefinition,
    next: *mut EmbeddedTypeNode,
}

// Learned definitions are immutable append-only nodes. Readers never lock and
// normal packet metadata lookup never allocates. Superseded definitions remain
// accounted against the schema budget, which makes both memory use and update
// count bounded even under repeated conflicting advertisements.
#[cfg(not(feature = "std"))]
static EMBEDDED_ENDPOINT_HEAD: AtomicPtr<EmbeddedEndpointNode> =
    AtomicPtr::new(core::ptr::null_mut());
#[cfg(not(feature = "std"))]
static EMBEDDED_TYPE_HEAD: AtomicPtr<EmbeddedTypeNode> = AtomicPtr::new(core::ptr::null_mut());
#[cfg(not(feature = "std"))]
static EMBEDDED_SCHEMA_OWNED_BYTES: AtomicUsize = AtomicUsize::new(0);

#[cfg(not(feature = "std"))]
unsafe extern "C" {
    fn telemetry_lock();
    fn telemetry_unlock();
}

#[cfg(not(feature = "std"))]
fn embedded_overlay_endpoint(id: DataEndpoint) -> Option<EndpointDefinition> {
    let mut node = EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire);
    while !node.is_null() {
        // SAFETY: published nodes and their referenced fields are immutable
        // and intentionally live until reboot.
        let current = unsafe { &*node };
        if current.def.id == id
            && endpoint_visible_at(current.def, EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire))
        {
            return Some(current.def);
        }
        node = current.next;
    }
    None
}

/// Effective definition of `id`: the runtime overlay first, then flash.
///
/// Every lookup used to walk the whole overlay list (twice, for visibility),
/// and a forwarded frame looks types up about ten times. A node that learned
/// many peer types through discovery paid that on every frame. Resolved
/// definitions are now cached per schema generation. Both overlay nodes and
/// flash definitions are immutable and `'static`, so a cached pointer stays
/// valid; any overlay change advances the generation and retires the cache.
#[cfg(not(feature = "std"))]
fn embedded_type_definition(id: DataType) -> Option<&'static DataTypeDefinition> {
    let generation = schema_generation();
    if let Some(hit) = embedded_type_cache::lookup(id, generation) {
        return Some(hit);
    }
    let found = embedded_overlay_type(id).or_else(|| compiled_type_definition(id));
    if let Some(definition) = found {
        embedded_type_cache::store(id, generation, definition);
    }
    found
}

#[cfg(not(feature = "std"))]
mod embedded_type_cache {
    use super::{DataType, DataTypeDefinition};
    use alloc::vec::Vec;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    const SLOTS: usize = 8;

    #[derive(Clone, Copy)]
    struct Slot {
        generation: u32,
        definition: Option<&'static DataTypeDefinition>,
    }

    // Heap-allocated on first use; taken with a try-lock. A busy cache (an
    // interrupt preempting a holder) or a failed allocation falls back to the
    // uncached lookup. Targets without compare-and-swap never cache.
    struct Shared {
        busy: AtomicBool,
        slots: UnsafeCell<Vec<Slot>>,
    }
    // SAFETY: `slots` is only accessed while `busy` is held.
    unsafe impl Sync for Shared {}

    static SHARED: Shared = Shared {
        busy: AtomicBool::new(false),
        slots: UnsafeCell::new(Vec::new()),
    };

    #[cfg(target_has_atomic = "8")]
    fn with<R>(f: impl FnOnce(&mut [Slot]) -> R) -> Option<R> {
        SHARED
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        // SAFETY: the try-lock above grants exclusive access.
        let slots = unsafe { &mut *SHARED.slots.get() };
        if slots.is_empty() && slots.try_reserve_exact(SLOTS).is_ok() {
            slots.resize(
                SLOTS,
                Slot {
                    generation: 0,
                    definition: None,
                },
            );
        }
        let result = (!slots.is_empty()).then(|| f(slots));
        SHARED.busy.store(false, Ordering::Release);
        result
    }

    #[cfg(not(target_has_atomic = "8"))]
    fn with<R>(_f: impl FnOnce(&mut [Slot]) -> R) -> Option<R> {
        None
    }

    pub(super) fn lookup(id: DataType, generation: u32) -> Option<&'static DataTypeDefinition> {
        with(|slots| {
            let slot = slots[id.0 as usize % SLOTS];
            slot.definition
                .filter(|def| slot.generation == generation && def.id == id)
        })
        .flatten()
    }

    pub(super) fn store(id: DataType, generation: u32, definition: &'static DataTypeDefinition) {
        let _ = with(|slots| {
            slots[id.0 as usize % SLOTS] = Slot {
                generation,
                definition: Some(definition),
            };
        });
    }
}

#[cfg(not(feature = "std"))]
fn embedded_overlay_type(id: DataType) -> Option<&'static DataTypeDefinition> {
    let mut node = EMBEDDED_TYPE_HEAD.load(Ordering::Acquire);
    while !node.is_null() {
        // SAFETY: published nodes and their referenced fields are immutable
        // and intentionally live until reboot.
        let current = unsafe { &*node };
        if current.def.id == id
            && type_visible_at(&current.def, EMBEDDED_TYPE_HEAD.load(Ordering::Acquire))
        {
            return Some(&current.def);
        }
        node = current.next;
    }
    None
}

#[cfg(not(feature = "std"))]
fn embedded_overlay_endpoint_by_name(name: &str) -> Option<EndpointDefinition> {
    let mut node = EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire);
    while !node.is_null() {
        let current = unsafe { &*node };
        if current.def.name == name
            && endpoint_visible_at(current.def, EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire))
        {
            return Some(current.def);
        }
        node = current.next;
    }
    None
}

#[cfg(not(feature = "std"))]
fn embedded_overlay_type_by_name(name: &str) -> Option<DataTypeDefinition> {
    let mut node = EMBEDDED_TYPE_HEAD.load(Ordering::Acquire);
    while !node.is_null() {
        let current = unsafe { &*node };
        if current.def.name == name
            && type_visible_at(&current.def, EMBEDDED_TYPE_HEAD.load(Ordering::Acquire))
        {
            return Some(current.def);
        }
        node = current.next;
    }
    None
}

#[cfg(not(feature = "std"))]
fn embedded_endpoint_name_exists(name: &str) -> bool {
    DataEndpoint::try_named(name).is_some()
}

#[cfg(not(feature = "std"))]
fn embedded_type_name_exists(name: &str) -> bool {
    DataType::try_named(name).is_some()
}

#[cfg(not(feature = "std"))]
fn endpoint_visible_at(def: EndpointDefinition, mut head: *mut EmbeddedEndpointNode) -> bool {
    while !head.is_null() {
        let current = unsafe { &*head };
        if current.def.id == def.id || current.def.name == def.name {
            return current.def == def;
        }
        head = current.next;
    }
    true
}
#[cfg(not(feature = "std"))]
fn type_visible_at(def: &DataTypeDefinition, mut head: *mut EmbeddedTypeNode) -> bool {
    while !head.is_null() {
        let current = unsafe { &*head };
        if current.def.id == def.id || current.def.name == def.name {
            return &current.def == def;
        }
        head = current.next;
    }
    true
}

#[cfg(not(feature = "std"))]
fn own_embedded_endpoint(def: EndpointDefinition) -> OwnedEndpointDefinition {
    OwnedEndpointDefinition {
        id: def.id,
        name: def.name.to_string(),
        description: def.description.to_string(),
        link_local_only: def.link_local_only,
    }
}

#[cfg(not(feature = "std"))]
fn own_embedded_type(def: DataTypeDefinition) -> OwnedDataTypeDefinition {
    OwnedDataTypeDefinition {
        id: def.id,
        name: def.name.to_string(),
        description: def.description.to_string(),
        element: def.element,
        endpoints: def.endpoints.to_vec(),
        reliable: def.reliable,
        priority: def.priority,
        e2e_encryption: def.e2e_encryption,
    }
}

#[cfg(not(feature = "std"))]
fn effective_embedded_schema() -> OwnedRuntimeSchemaSnapshot {
    let endpoint_head = EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire);
    let type_head = EMBEDDED_TYPE_HEAD.load(Ordering::Acquire);
    let mut endpoints = Vec::new();
    for def in embedded_static_endpoints() {
        if endpoint_visible_at(def, endpoint_head) {
            endpoints.push(own_embedded_endpoint(def));
        }
    }
    let mut node = endpoint_head;
    while !node.is_null() {
        let current = unsafe { &*node };
        if endpoint_visible_at(current.def, endpoint_head) {
            endpoints.push(own_embedded_endpoint(current.def));
        }
        node = current.next;
    }
    let mut types = Vec::new();
    for def in embedded_static_data_types() {
        if type_visible_at(&def, type_head) {
            types.push(own_embedded_type(def));
        }
    }
    let mut node = type_head;
    while !node.is_null() {
        let current = unsafe { &*node };
        if type_visible_at(&current.def, type_head) {
            types.push(own_embedded_type(current.def));
        }
        node = current.next;
    }
    OwnedRuntimeSchemaSnapshot { endpoints, types }
}

#[cfg(not(feature = "std"))]
pub(crate) fn encode_embedded_schema_payload() -> TelemetryResult<Arc<[u8]>> {
    struct SchemaWriter<'a> {
        bytes: Option<&'a mut [core::mem::MaybeUninit<u8>]>,
        len: usize,
    }
    impl SchemaWriter<'_> {
        fn extend_from_slice(&mut self, values: &[u8]) {
            let end = self
                .len
                .checked_add(values.len())
                .expect("schema length overflow");
            if let Some(bytes) = &mut self.bytes {
                for (slot, value) in bytes[self.len..end].iter_mut().zip(values) {
                    slot.write(*value);
                }
            }
            self.len = end;
        }
        fn push(&mut self, value: u8) {
            self.extend_from_slice(&[value]);
        }
    }
    fn push_string(payload: &mut SchemaWriter<'_>, value: &str) {
        payload.extend_from_slice(&(value.len() as u32).to_le_bytes());
        payload.extend_from_slice(value.as_bytes());
    }

    fn push_endpoint(payload: &mut SchemaWriter<'_>, def: EndpointDefinition) {
        payload.extend_from_slice(&def.id.0.to_le_bytes());
        payload.push(def.link_local_only as u8);
        push_string(payload, def.name);
        push_string(payload, "");
    }

    fn push_type(payload: &mut SchemaWriter<'_>, def: DataTypeDefinition) {
        payload.extend_from_slice(&def.id.0.to_le_bytes());
        push_string(payload, def.name);
        push_string(payload, "");
        match def.element {
            MessageElement::Static(count, data_type, class) => {
                payload.push(0);
                payload.extend_from_slice(&(count as u32).to_le_bytes());
                payload.push(message_data_type_code(data_type));
                payload.push(message_class_code(class));
            }
            MessageElement::Dynamic(data_type, class) => {
                payload.push(1);
                payload.extend_from_slice(&0u32.to_le_bytes());
                payload.push(message_data_type_code(data_type));
                payload.push(message_class_code(class));
            }
        }
        payload.push(reliable_code(def.reliable));
        payload.push(def.priority);
        payload.push(e2e_encryption_policy_code(def.e2e_encryption));
        payload.extend_from_slice(&(def.endpoints.len() as u32).to_le_bytes());
        for endpoint in def.endpoints {
            payload.extend_from_slice(&endpoint.0.to_le_bytes());
        }
    }

    let endpoint_head = EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire);
    let type_head = EMBEDDED_TYPE_HEAD.load(Ordering::Acquire);
    let endpoints = |visit: &mut dyn FnMut(EndpointDefinition)| {
        for def in EMBEDDED_BUILTIN_ENDPOINTS
            .iter()
            .chain(EMBEDDED_SCHEMA_ENDPOINTS.iter())
        {
            if endpoint_visible_at(*def, endpoint_head) {
                visit(*def);
            }
        }
        let mut node = endpoint_head;
        while !node.is_null() {
            let current = unsafe { &*node };
            if endpoint_visible_at(current.def, endpoint_head) {
                visit(current.def);
            }
            node = current.next;
        }
    };
    let types = |visit: &mut dyn FnMut(DataTypeDefinition)| {
        for def in EMBEDDED_BUILTIN_TYPES
            .iter()
            .chain(EMBEDDED_SCHEMA_TYPES.iter())
        {
            if type_visible_at(def, type_head) {
                visit(*def);
            }
        }
        let mut node = type_head;
        while !node.is_null() {
            let current = unsafe { &*node };
            if type_visible_at(&current.def, type_head) {
                visit(current.def);
            }
            node = current.next;
        }
    };
    let mut endpoint_count = 0u32;
    endpoints(&mut |_| endpoint_count += 1);
    let mut type_count = 0u32;
    types(&mut |_| type_count += 1);
    let encode = |payload: &mut SchemaWriter<'_>| {
        payload.extend_from_slice(&3u32.to_le_bytes());
        payload.extend_from_slice(&endpoint_count.to_le_bytes());
        endpoints(&mut |def| push_endpoint(payload, def));
        payload.extend_from_slice(&type_count.to_le_bytes());
        types(&mut |def| push_type(payload, def));
    };
    let mut count = SchemaWriter {
        bytes: None,
        len: 0,
    };
    encode(&mut count);
    crate::memory_admission::check(count.len.saturating_add(512), count.len.saturating_add(32))?;
    let mut payload = Arc::<[u8]>::new_uninit_slice(count.len);
    let bytes = Arc::get_mut(&mut payload).unwrap();
    let mut writer = SchemaWriter {
        bytes: Some(bytes),
        len: 0,
    };
    encode(&mut writer);
    assert_eq!(writer.len, count.len);
    // SAFETY: the writer initialized every byte of the counted allocation.
    Ok(unsafe { payload.assume_init() })
}

#[cfg(not(feature = "std"))]
fn materialize_embedded_endpoint(def: OwnedEndpointDefinition) -> EndpointDefinition {
    EndpointDefinition {
        id: def.id,
        name: Box::leak(def.name.into_boxed_str()),
        description: Box::leak(def.description.into_boxed_str()),
        link_local_only: def.link_local_only,
    }
}

#[cfg(not(feature = "std"))]
fn materialize_embedded_type(def: OwnedDataTypeDefinition) -> DataTypeDefinition {
    DataTypeDefinition {
        id: def.id,
        name: Box::leak(def.name.into_boxed_str()),
        description: Box::leak(def.description.into_boxed_str()),
        element: def.element,
        endpoints: Box::leak(def.endpoints.into_boxed_slice()),
        reliable: def.reliable,
        priority: def.priority,
        e2e_encryption: def.e2e_encryption,
    }
}

#[cfg(not(feature = "std"))]
fn embedded_endpoint_allocation_cost(def: &OwnedEndpointDefinition) -> usize {
    size_of::<EmbeddedEndpointNode>()
        .saturating_add(def.name.len())
        .saturating_add(def.description.len())
}

#[cfg(not(feature = "std"))]
fn embedded_type_allocation_cost(def: &OwnedDataTypeDefinition) -> usize {
    size_of::<EmbeddedTypeNode>()
        .saturating_add(def.name.len())
        .saturating_add(def.description.len())
        .saturating_add(
            def.endpoints
                .len()
                .saturating_mul(size_of::<DataEndpoint>()),
        )
}

// Reserved definitions are dense by protocol identity. Keep this invariant
// checked at compile time so normal application IDs never scan the control list.
#[cfg(not(feature = "std"))]
const _: () = {
    let mut i = 0;
    while i < EMBEDDED_BUILTIN_TYPES.len() {
        assert!(EMBEDDED_BUILTIN_TYPES[i].id.0 == i as u32);
        i += 1;
    }
};

// Runtime and generated schemas use the same name-based wire identities.
// A schema subset or reordered file cannot change another definition's ID.
#[cfg(not(feature = "std"))]
#[inline(never)]
fn compiled_type_definition(id: DataType) -> Option<&'static DataTypeDefinition> {
    // Cache only immutable flash definitions. The ID lives in the pointed-to
    // definition, so concurrent replacement of a slot cannot mismatch key/value.
    // Every hit still checks the current overlay: schema updates and name/ID
    // shadowing retain exactly the uncached behavior. No allocation is retained.
    static CACHE: [AtomicPtr<DataTypeDefinition>; 4] =
        [const { AtomicPtr::new(core::ptr::null_mut()) }; 4];
    let slot = &CACHE[id.0 as usize & 3];
    let cached = slot.load(Ordering::Acquire);
    let definition = if !cached.is_null() && unsafe { (*cached).id == id } {
        // SAFETY: only immutable 'static flash definitions are published below.
        Some(unsafe { &*cached })
    } else {
        let found = EMBEDDED_BUILTIN_TYPES.get(id.0 as usize).or_else(|| {
            EMBEDDED_SCHEMA_TYPES
                .binary_search_by_key(&id.0, |def| def.id.0)
                .ok()
                .map(|index| &EMBEDDED_SCHEMA_TYPES[index])
        });
        if let Some(definition) = found {
            slot.store(
                core::ptr::from_ref(definition).cast_mut(),
                Ordering::Release,
            );
        }
        found
    };
    definition.filter(|def| type_visible_at(def, EMBEDDED_TYPE_HEAD.load(Ordering::Acquire)))
}
#[cfg(not(feature = "std"))]
#[inline(never)]
fn compiled_endpoint_definition(id: DataEndpoint) -> Option<EndpointDefinition> {
    EMBEDDED_BUILTIN_ENDPOINTS
        .iter()
        .find(|def| def.id == id)
        .copied()
        .or_else(|| {
            EMBEDDED_SCHEMA_ENDPOINTS
                .binary_search_by_key(&id.0, |def| def.id.0)
                .ok()
                .map(|index| EMBEDDED_SCHEMA_ENDPOINTS[index])
        })
        .filter(|def| endpoint_visible_at(*def, EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire)))
}

#[cfg(not(feature = "std"))]
fn push_embedded_endpoint(def: OwnedEndpointDefinition) {
    let node = Box::new(EmbeddedEndpointNode {
        def: materialize_embedded_endpoint(def),
        next: EMBEDDED_ENDPOINT_HEAD.load(Ordering::Relaxed),
    });
    EMBEDDED_ENDPOINT_HEAD.store(Box::into_raw(node), Ordering::Release);
    // After publication: a reader that sees the new generation sees the node.
    bump_schema_generation();
}

#[cfg(not(feature = "std"))]
fn push_embedded_type(def: OwnedDataTypeDefinition) {
    let node = Box::new(EmbeddedTypeNode {
        def: materialize_embedded_type(def),
        next: EMBEDDED_TYPE_HEAD.load(Ordering::Relaxed),
    });
    EMBEDDED_TYPE_HEAD.store(Box::into_raw(node), Ordering::Release);
    bump_schema_generation();
}

#[cfg(not(feature = "std"))]
pub fn export_schema() -> OwnedRuntimeSchemaSnapshot {
    effective_embedded_schema()
}

#[cfg(not(feature = "std"))]
pub fn known_endpoints() -> Vec<OwnedEndpointDefinition> {
    export_schema().endpoints
}

#[cfg(not(feature = "std"))]
pub fn known_data_types() -> Vec<OwnedDataTypeDefinition> {
    export_schema().types
}

#[cfg(not(feature = "std"))]
pub fn merge_schema_snapshot(snapshot: RuntimeSchemaSnapshot) -> SchemaMergeReport {
    merge_owned_schema_snapshot_with_budget(
        OwnedRuntimeSchemaSnapshot {
            endpoints: snapshot
                .endpoints
                .into_iter()
                .map(|def| OwnedEndpointDefinition {
                    id: def.id,
                    name: def.name.to_string(),
                    description: def.description.to_string(),
                    link_local_only: def.link_local_only,
                })
                .collect(),
            types: snapshot
                .types
                .into_iter()
                .map(|def| OwnedDataTypeDefinition {
                    id: def.id,
                    name: def.name.to_string(),
                    description: def.description.to_string(),
                    element: def.element,
                    endpoints: def.endpoints.to_vec(),
                    reliable: def.reliable,
                    priority: def.priority,
                    e2e_encryption: def.e2e_encryption,
                })
                .collect(),
        },
        usize::MAX,
    )
    .expect("unbounded embedded schema merge")
}

#[cfg(not(feature = "std"))]
pub fn merge_owned_schema_snapshot_with_budget(
    snapshot: OwnedRuntimeSchemaSnapshot,
    max_schema_bytes: usize,
) -> TelemetryResult<SchemaMergeReport> {
    validate_schema_identities(&snapshot, true)?;
    unsafe { telemetry_lock() };
    let result = (|| {
        for def in &snapshot.endpoints {
            if endpoint_definition(def.id).is_some_and(|known| {
                endpoint_identity_conflicts(known.id, &known.name, def.id, &def.name)
            }) || endpoint_definition_by_name(&def.name).is_some_and(|known| known.id != def.id)
            {
                return Err(TelemetryError::BadArg);
            }
        }
        for def in &snapshot.types {
            if data_type_definition(def.id).is_some_and(|known| known.name != def.name)
                || data_type_definition_by_name(&def.name).is_some_and(|known| known.id != def.id)
            {
                return Err(TelemetryError::BadArg);
            }
        }
        let mut report = SchemaMergeReport {
            endpoints_added: 0,
            endpoints_replaced: 0,
            endpoints_kept: 0,
            types_added: 0,
            types_replaced: 0,
            types_kept: 0,
        };
        let mut endpoints = Vec::new();
        let mut types = Vec::new();
        let mut added_bytes = 0usize;
        for incoming in snapshot.endpoints {
            if endpoints
                .iter()
                .any(|pending: &OwnedEndpointDefinition| pending.id == incoming.id)
            {
                continue;
            }
            let existing = endpoint_definition(incoming.id)
                .or_else(|| endpoint_definition_by_name(&incoming.name));
            let merged = if let Some(existing) = &existing {
                merge_endpoint_metadata(existing, &incoming)
            } else {
                incoming
            };
            if existing
                .as_ref()
                .is_some_and(|existing| endpoint_def_equivalent(existing, &merged))
            {
                continue;
            }
            if existing.is_some() {
                report.endpoints_replaced += 1;
            } else {
                report.endpoints_added += 1;
            }
            added_bytes = added_bytes.saturating_add(embedded_endpoint_allocation_cost(&merged));
            endpoints.push(merged);
        }
        for incoming in snapshot.types {
            if types
                .iter()
                .any(|pending: &OwnedDataTypeDefinition| pending.id == incoming.id)
            {
                continue;
            }
            let existing = data_type_definition(incoming.id)
                .or_else(|| data_type_definition_by_name(&incoming.name));
            let merged = if let Some(existing) = &existing {
                merge_type_metadata(existing, &incoming)
            } else {
                incoming
            };
            if existing
                .as_ref()
                .is_some_and(|existing| type_def_equivalent(existing, &merged))
            {
                continue;
            }
            if existing.is_some() {
                report.types_replaced += 1;
            } else {
                report.types_added += 1;
            }
            added_bytes = added_bytes.saturating_add(embedded_type_allocation_cost(&merged));
            types.push(merged);
        }
        if schema_bytes_used().saturating_add(added_bytes) > max_schema_bytes {
            return Err(TelemetryError::PacketTooLarge(
                "Schema exceeds maximum shared queue budget",
            ));
        }
        for definition in endpoints {
            push_embedded_endpoint(definition);
        }
        for definition in types {
            push_embedded_type(definition);
        }
        EMBEDDED_SCHEMA_OWNED_BYTES.fetch_add(added_bytes, Ordering::Relaxed);
        Ok(report)
    })();
    unsafe { telemetry_unlock() };
    result
}

#[cfg(not(feature = "std"))]
pub fn schema_fingerprint() -> u64 {
    let snapshot = export_schema();
    let mut h = 0x5E_D5_50_4F_52_49_4E_54u64;
    for ep in snapshot.endpoints {
        h = hash_u32(h, ep.id.0);
        h = hash_bytes(h, ep.name.as_bytes());
        h = hash_bytes(h, ep.description.as_bytes());
        h = hash_u8(h, ep.link_local_only as u8);
    }
    for ty in snapshot.types {
        h = hash_u32(h, ty.id.0);
        h = hash_bytes(h, ty.name.as_bytes());
        h = hash_bytes(h, ty.description.as_bytes());
        h = hash_message_element(h, ty.element);
        h = hash_u8(h, reliable_code(ty.reliable));
        h = hash_u8(h, ty.priority);
        h = hash_u8(h, e2e_encryption_policy_code(ty.e2e_encryption));
        for ep in ty.endpoints {
            h = hash_u32(h, ep.0);
        }
    }
    h
}

#[cfg(not(feature = "std"))]
pub fn schema_bytes_used() -> usize {
    // Report RAM retained by learned definitions, excluding flash tables.
    EMBEDDED_SCHEMA_OWNED_BYTES.load(Ordering::Relaxed)
}

#[cfg(not(feature = "std"))]
pub fn endpoint_exists(ep: DataEndpoint) -> bool {
    embedded_overlay_endpoint(ep).is_some() || compiled_endpoint_definition(ep).is_some()
}

#[cfg(not(feature = "std"))]
pub fn data_type_exists(ty: DataType) -> bool {
    embedded_type_definition(ty).is_some()
}

#[cfg(not(feature = "std"))]
pub fn endpoint_definition(ep: DataEndpoint) -> Option<OwnedEndpointDefinition> {
    embedded_overlay_endpoint(ep)
        .or_else(|| compiled_endpoint_definition(ep))
        .map(own_embedded_endpoint)
}

#[cfg(not(feature = "std"))]
pub fn data_type_definition(ty: DataType) -> Option<OwnedDataTypeDefinition> {
    embedded_type_definition(ty).map(|def| own_embedded_type(*def))
}

#[cfg(not(feature = "std"))]
pub fn endpoint_definition_by_name(name: &str) -> Option<OwnedEndpointDefinition> {
    DataEndpoint::try_named(name).and_then(endpoint_definition)
}

#[cfg(not(feature = "std"))]
pub fn data_type_definition_by_name(name: &str) -> Option<OwnedDataTypeDefinition> {
    DataType::try_named(name).and_then(data_type_definition)
}

#[cfg(not(feature = "std"))]
pub fn remove_endpoint(_ep: DataEndpoint) -> TelemetryResult<bool> {
    Err(TelemetryError::BadArg)
}

#[cfg(not(feature = "std"))]
pub fn remove_endpoint_by_name(_name: &str) -> TelemetryResult<bool> {
    Err(TelemetryError::BadArg)
}

#[cfg(not(feature = "std"))]
pub fn remove_data_type(_ty: DataType) -> TelemetryResult<bool> {
    Err(TelemetryError::BadArg)
}

#[cfg(not(feature = "std"))]
pub fn remove_data_type_by_name(_name: &str) -> TelemetryResult<bool> {
    Err(TelemetryError::BadArg)
}

#[cfg(not(feature = "std"))]
#[inline(never)]
pub fn get_endpoint_meta(endpoint_type: DataEndpoint) -> EndpointMeta {
    embedded_overlay_endpoint(endpoint_type)
        .or_else(|| compiled_endpoint_definition(endpoint_type))
        .map(|def| EndpointMeta {
            name: def.name,
            description: def.description,
            link_local_only: def.link_local_only,
        })
        .unwrap_or_else(|| EndpointMeta {
            name: "UNKNOWN_ENDPOINT",
            description: "",
            link_local_only: false,
        })
}

#[cfg(not(feature = "std"))]
#[inline(never)]
pub(crate) fn try_get_message_meta(data_type: DataType) -> Option<MessageMeta> {
    embedded_type_definition(data_type).map(|def| MessageMeta {
        name: def.name,
        description: def.description,
        element: def.element,
        endpoints: def.endpoints,
        reliable: def.reliable,
        priority: def.priority,
        e2e_encryption: def.e2e_encryption,
    })
}

#[cfg(not(feature = "std"))]
#[inline(never)]
pub fn get_message_meta(data_type: DataType) -> MessageMeta {
    try_get_message_meta(data_type).unwrap_or(MessageMeta {
        name: "UNKNOWN_TYPE",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::Binary, MessageClass::Data),
        endpoints: &[],
        reliable: ReliableMode::None,
        priority: 0,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    })
}

#[cfg(not(feature = "std"))]
pub fn max_endpoint_id() -> u32 {
    known_endpoints()
        .iter()
        .map(|def| def.id.as_u32())
        .max()
        .unwrap_or(DataEndpoint::TelemetryError.as_u32())
}

#[cfg(not(feature = "std"))]
pub fn max_data_type_id() -> u32 {
    known_data_types()
        .iter()
        .map(|def| def.id.as_u32())
        .max()
        .unwrap_or(DataType::DiscoverySchema.as_u32())
}

// -----------------------------------------------------------------------------
// Optional JSON seeding for std builds
// -----------------------------------------------------------------------------

#[cfg(feature = "std")]
pub fn register_schema_json_str(json: &str) -> TelemetryResult<()> {
    register_schema_json_bytes(json.as_bytes())
}

#[cfg(feature = "std")]
pub fn register_schema_json_bytes(json: &[u8]) -> TelemetryResult<()> {
    register_schema_json_bytes_with_budget(json, MAX_QUEUE_BUDGET)
}

/// Stream a schema document from an existing byte slice while limiting the
/// total retained schema memory. The caller owns the input slice; this function
/// never creates a second full-document allocation.
#[cfg(feature = "std")]
pub fn register_schema_json_bytes_with_budget(
    json: &[u8],
    max_schema_bytes: usize,
) -> TelemetryResult<()> {
    let max_input_bytes = schema_json_max_input_bytes(max_schema_bytes);
    if json.len() > max_input_bytes {
        return Err(TelemetryError::PacketTooLarge(
            "Schema JSON exceeds bounded input size",
        ));
    }
    let mut reg = registry().lock().expect("schema registry poisoned");
    register_schema_json_reader_into(&mut reg, json, false, max_schema_bytes)
}

#[cfg(feature = "std")]
pub fn register_schema_json_file(path: impl AsRef<std::path::Path>) -> TelemetryResult<()> {
    register_schema_json_file_with_budget(path, MAX_QUEUE_BUDGET)
}

/// Load a JSON schema using a fixed-size read buffer and a hard retained-memory
/// budget. Entries are decoded and validated individually, and a failed load is
/// rolled back completely.
#[cfg(feature = "std")]
pub fn register_schema_json_file_with_budget(
    path: impl AsRef<std::path::Path>,
    max_schema_bytes: usize,
) -> TelemetryResult<()> {
    let mut reg = registry().lock().expect("schema registry poisoned");
    register_schema_json_file_into(
        &mut reg,
        path.as_ref(),
        false,
        max_schema_bytes,
        SCHEMA_JSON_CHUNK_BYTES,
    )
}

#[cfg(feature = "std")]
pub fn register_schema_json_path(path: &str) -> TelemetryResult<()> {
    register_schema_json_file(path)
}

#[cfg(not(feature = "std"))]
pub fn register_schema_json_bytes(_json: &[u8]) -> TelemetryResult<()> {
    Err(TelemetryError::BadArg)
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct JsonConfig {
    endpoints: Vec<JsonEndpoint>,
    types: Vec<JsonType>,
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct JsonEndpoint {
    #[serde(default)]
    id: Option<u32>,
    rust: Option<String>,
    name: String,
    #[serde(default, alias = "doc")]
    description: Option<String>,
    #[serde(default, alias = "link_local_only")]
    link_local_only: Option<bool>,
    #[serde(default, alias = "broadcast_mode")]
    broadcast_mode: Option<String>,
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonType {
    #[serde(default)]
    id: Option<u32>,
    #[serde(rename = "rust")]
    _rust: Option<String>,
    name: String,
    #[serde(default, alias = "doc")]
    description: Option<String>,
    class: String,
    element: JsonElement,
    endpoints: Vec<String>,
    reliable: ReliableMode,
    #[serde(default)]
    priority: Option<u8>,
    #[serde(default)]
    e2e_encryption: Option<String>,
}

#[cfg(feature = "serde")]
fn parse_e2e_encryption_policy(raw: Option<&str>) -> TelemetryResult<E2eEncryptionPolicy> {
    match raw.unwrap_or("PreferOff") {
        "PreferOff" | "prefer_off" | "off" | "false" => Ok(E2eEncryptionPolicy::PreferOff),
        "PreferOn" | "prefer_on" | "preferred" | "true" => Ok(E2eEncryptionPolicy::PreferOn),
        "RequireOn" | "require_on" | "required" => Ok(E2eEncryptionPolicy::RequireOn),
        _ => Err(TelemetryError::BadArg),
    }
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
#[serde(tag = "kind")]
enum JsonElement {
    Static {
        data_type: String,
        count: Option<usize>,
    },
    Dynamic {
        data_type: String,
    },
}

fn validate_schema_identities(
    snapshot: &OwnedRuntimeSchemaSnapshot,
    allow_identical_wire_repeats: bool,
) -> TelemetryResult<()> {
    for (index, def) in snapshot.endpoints.iter().enumerate() {
        schema_identity::resolve_endpoint(&def.name, Some(def.id.0))
            .map_err(|_| TelemetryError::BadArg)?;
        if snapshot.endpoints[..index].iter().any(|other| {
            (other.id == def.id || other.name == def.name)
                && (!allow_identical_wire_repeats || other != def)
        }) {
            return Err(TelemetryError::BadArg);
        }
    }
    for (index, def) in snapshot.types.iter().enumerate() {
        schema_identity::resolve_type(&def.name, Some(def.id.0))
            .map_err(|_| TelemetryError::BadArg)?;
        if snapshot.types[..index].iter().any(|other| {
            (other.id == def.id || other.name == def.name)
                && (!allow_identical_wire_repeats || other != def)
        }) {
            return Err(TelemetryError::BadArg);
        }
    }
    Ok(())
}

#[cfg(feature = "std")]
fn schema_json_max_input_bytes(max_schema_bytes: usize) -> usize {
    max_schema_bytes
        .saturating_mul(SCHEMA_JSON_INPUT_MULTIPLIER)
        .max(SCHEMA_JSON_CHUNK_BYTES)
}

#[cfg(feature = "std")]
struct StreamingSchemaState<'a> {
    reg: &'a mut Registry,
    aliases: Vec<(String, DataEndpoint)>,
    alias_bytes: usize,
    added_endpoints: Vec<DataEndpoint>,
    added_types: Vec<DataType>,
    seen_types: Vec<DataType>,
    initial_next_endpoint_id: u32,
    initial_next_type_id: u32,
    link_local_overlay: bool,
    max_schema_bytes: usize,
    saw_endpoints: bool,
    saw_types: bool,
    error: Option<TelemetryError>,
}

#[cfg(feature = "std")]
impl StreamingSchemaState<'_> {
    fn ensure_budget(&self, additional: usize) -> TelemetryResult<()> {
        if self
            .reg
            .schema_byte_cost()
            .saturating_add(self.alias_bytes)
            .saturating_add(additional)
            > self.max_schema_bytes
        {
            Err(TelemetryError::PacketTooLarge(
                "Schema exceeds maximum shared queue budget",
            ))
        } else {
            Ok(())
        }
    }

    fn add_endpoint(&mut self, ep: JsonEndpoint) -> TelemetryResult<()> {
        let rust_name = ep.rust.unwrap_or_else(|| ep.name.clone());
        if self
            .aliases
            .iter()
            .any(|(alias, _)| alias == &rust_name || alias == &ep.name)
        {
            return Err(TelemetryError::BadArg);
        }
        let id = DataEndpoint(
            schema_identity::resolve_endpoint(&ep.name, ep.id)
                .map_err(|_| TelemetryError::BadArg)?,
        );
        let existed = self.reg.endpoints.iter().any(|(known, _)| *known == id);
        let description = ep.description.unwrap_or_default();
        let retained = if existed {
            0
        } else {
            endpoint_schema_byte_cost(ep.name.len(), description.len())
        };
        self.ensure_budget(retained.saturating_add(rust_name.len()))?;
        self.reg.register_owned_endpoint(OwnedEndpointDefinition {
            id,
            name: ep.name,
            description,
            link_local_only: self.link_local_overlay
                || ep.link_local_only.unwrap_or(false)
                || matches!(ep.broadcast_mode.as_deref(), Some("Never")),
        })?;
        if !existed {
            self.added_endpoints.push(id);
        }
        let canonical_name = self
            .reg
            .endpoints
            .iter()
            .find(|(known, _)| *known == id)
            .expect("registered endpoint")
            .1
            .name
            .to_string();
        for alias in [rust_name, canonical_name] {
            if self
                .aliases
                .iter()
                .any(|(known, known_id)| known == &alias && *known_id != id)
            {
                return Err(TelemetryError::BadArg);
            }
            if !self.aliases.iter().any(|(known, _)| known == &alias) {
                self.ensure_budget(alias.len())?;
                self.alias_bytes = self.alias_bytes.saturating_add(alias.len());
                self.aliases.push((alias, id));
            }
        }
        Ok(())
    }

    fn add_type(&mut self, ty: JsonType) -> TelemetryResult<()> {
        let endpoints = ty
            .endpoints
            .iter()
            .map(|name| {
                self.aliases
                    .iter()
                    .find(|(alias, _)| alias == name)
                    .map(|(_, id)| *id)
                    .or_else(|| {
                        self.reg
                            .endpoints
                            .iter()
                            .find(|(_, meta)| meta.name.as_ref() == name.as_str())
                            .map(|(id, _)| *id)
                    })
                    .unwrap_or_else(|| DataEndpoint::identity(name))
            })
            .collect::<Vec<_>>();
        let id = DataType(
            schema_identity::resolve_type(&ty.name, ty.id).map_err(|_| TelemetryError::BadArg)?,
        );
        if self.seen_types.contains(&id) {
            return Err(TelemetryError::BadArg);
        }
        self.ensure_budget(size_of::<DataType>())?;
        self.alias_bytes = self.alias_bytes.saturating_add(size_of::<DataType>());
        self.seen_types.push(id);
        let existed = self.reg.types.iter().any(|(known, _)| *known == id);
        let description = ty.description.unwrap_or_default();
        if !existed {
            self.ensure_budget(type_schema_byte_cost(
                ty.name.len(),
                description.len(),
                endpoints.len(),
            ))?;
        }
        let class = parse_message_class(&ty.class)?;
        let element = match ty.element {
            JsonElement::Static { data_type, count } => MessageElement::Static(
                count.unwrap_or(1),
                parse_message_data_type(&data_type)?,
                class,
            ),
            JsonElement::Dynamic { data_type } => {
                MessageElement::Dynamic(parse_message_data_type(&data_type)?, class)
            }
        };
        let reliable = ty.reliable;
        self.reg.register_owned_type(OwnedDataTypeDefinition {
            id,
            name: ty.name,
            description,
            element,
            endpoints,
            reliable,
            priority: ty.priority.unwrap_or(0),
            e2e_encryption: parse_e2e_encryption_policy(ty.e2e_encryption.as_deref())?,
        })?;
        if !existed {
            self.added_types.push(id);
        }
        Ok(())
    }

    fn rollback(&mut self) {
        self.reg
            .types
            .retain(|(id, _)| !self.added_types.contains(id));
        self.reg
            .endpoints
            .retain(|(id, _)| !self.added_endpoints.contains(id));
        self.reg.next_endpoint_id = self.initial_next_endpoint_id;
        self.reg.next_type_id = self.initial_next_type_id;
    }
}

#[cfg(feature = "std")]
struct StreamingSchemaSeed<'a, 'r>(&'a mut StreamingSchemaState<'r>);

#[cfg(feature = "std")]
impl<'de> serde::de::DeserializeSeed<'de> for StreamingSchemaSeed<'_, '_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(StreamingSchemaVisitor(self.0))
    }
}

#[cfg(feature = "std")]
struct StreamingSchemaVisitor<'a, 'r>(&'a mut StreamingSchemaState<'r>);

#[cfg(feature = "std")]
impl<'de> serde::de::Visitor<'de> for StreamingSchemaVisitor<'_, '_> {
    type Value = ();

    fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("a schema object containing endpoints followed by types")
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "endpoints" => {
                    self.0.saw_endpoints = true;
                    map.next_value_seed(JsonEndpointSequence(self.0))?;
                }
                "types" => {
                    if !self.0.saw_endpoints {
                        self.0.error = Some(TelemetryError::BadArg);
                        return Err(<A::Error as serde::de::Error>::custom(
                            "endpoints must precede types for bounded loading",
                        ));
                    }
                    self.0.saw_types = true;
                    map.next_value_seed(JsonTypeSequence(self.0))?;
                }
                _ => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "std")]
struct JsonEndpointSequence<'a, 'r>(&'a mut StreamingSchemaState<'r>);

#[cfg(feature = "std")]
impl<'de> serde::de::DeserializeSeed<'de> for JsonEndpointSequence<'_, '_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor<'a, 'r>(&'a mut StreamingSchemaState<'r>);
        impl<'de> serde::de::Visitor<'de> for Visitor<'_, '_> {
            type Value = ();
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("an endpoint array")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while let Some(endpoint) = seq.next_element::<JsonEndpoint>()? {
                    if let Err(err) = self.0.add_endpoint(endpoint) {
                        self.0.error = Some(err);
                        return Err(<A::Error as serde::de::Error>::custom("schema endpoint"));
                    }
                }
                Ok(())
            }
        }
        deserializer.deserialize_seq(Visitor(self.0))
    }
}

#[cfg(feature = "std")]
struct JsonTypeSequence<'a, 'r>(&'a mut StreamingSchemaState<'r>);

#[cfg(feature = "std")]
impl<'de> serde::de::DeserializeSeed<'de> for JsonTypeSequence<'_, '_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor<'a, 'r>(&'a mut StreamingSchemaState<'r>);
        impl<'de> serde::de::Visitor<'de> for Visitor<'_, '_> {
            type Value = ();
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a data type array")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while let Some(ty) = seq.next_element::<JsonType>()? {
                    if let Err(err) = self.0.add_type(ty) {
                        self.0.error = Some(err);
                        return Err(<A::Error as serde::de::Error>::custom("schema type"));
                    }
                }
                Ok(())
            }
        }
        deserializer.deserialize_seq(Visitor(self.0))
    }
}

#[cfg(feature = "std")]
fn register_schema_json_reader_into<R: std::io::Read>(
    reg: &mut Registry,
    reader: R,
    link_local_overlay: bool,
    max_schema_bytes: usize,
) -> TelemetryResult<()> {
    let initial_next_endpoint_id = reg.next_endpoint_id;
    let initial_next_type_id = reg.next_type_id;
    let mut state = StreamingSchemaState {
        reg,
        aliases: Vec::new(),
        alias_bytes: 0,
        added_endpoints: Vec::new(),
        added_types: Vec::new(),
        seen_types: Vec::new(),
        initial_next_endpoint_id,
        initial_next_type_id,
        link_local_overlay,
        max_schema_bytes,
        saw_endpoints: false,
        saw_types: false,
        error: None,
    };
    let mut deserializer = serde_json::Deserializer::from_reader(reader);
    let parsed =
        serde::de::DeserializeSeed::deserialize(StreamingSchemaSeed(&mut state), &mut deserializer)
            .and_then(|()| deserializer.end());
    if parsed.is_err() || !state.saw_endpoints || !state.saw_types {
        let err = state
            .error
            .take()
            .unwrap_or(TelemetryError::Unpack("schema json"));
        state.rollback();
        return Err(err);
    }
    Ok(())
}

#[cfg(feature = "std")]
fn register_schema_json_file_into(
    reg: &mut Registry,
    path: &std::path::Path,
    link_local_overlay: bool,
    max_schema_bytes: usize,
    chunk_bytes: usize,
) -> TelemetryResult<()> {
    let file = std::fs::File::open(path).map_err(|_| TelemetryError::Io("schema json file"))?;
    let max_input_bytes = schema_json_max_input_bytes(max_schema_bytes);
    if file
        .metadata()
        .map_err(|_| TelemetryError::Io("schema json metadata"))?
        .len()
        > max_input_bytes as u64
    {
        return Err(TelemetryError::PacketTooLarge(
            "Schema JSON exceeds bounded input size",
        ));
    }
    let bounded = std::io::Read::take(file, max_input_bytes.saturating_add(1) as u64);
    let reader = std::io::BufReader::with_capacity(chunk_bytes.max(1), bounded);
    register_schema_json_reader_into(reg, reader, link_local_overlay, max_schema_bytes)
}

#[cfg(feature = "serde")]
fn json_config_to_snapshot(
    cfg: JsonConfig,
    link_local_overlay: bool,
) -> TelemetryResult<OwnedRuntimeSchemaSnapshot> {
    let mut endpoint_ids: Vec<(String, DataEndpoint)> = Vec::new();
    let mut endpoints = Vec::with_capacity(cfg.endpoints.len());
    for ep in cfg.endpoints {
        let rust_name = ep.rust.clone().unwrap_or_else(|| ep.name.clone());
        let link_local = link_local_overlay
            || ep.link_local_only.unwrap_or(false)
            || matches!(ep.broadcast_mode.as_deref(), Some("Never"));
        let id = DataEndpoint(
            schema_identity::resolve_endpoint(&ep.name, ep.id)
                .map_err(|_| TelemetryError::BadArg)?,
        );
        endpoints.push(OwnedEndpointDefinition {
            id,
            name: ep.name,
            description: ep.description.unwrap_or_default(),
            link_local_only: link_local,
        });
        for alias in [
            rust_name,
            endpoints.last().expect("new endpoint").name.clone(),
        ] {
            if endpoint_ids
                .iter()
                .any(|(known, known_id)| known == &alias && *known_id != id)
            {
                return Err(TelemetryError::BadArg);
            }
            endpoint_ids.push((alias, id));
        }
    }

    let mut types = Vec::with_capacity(cfg.types.len());
    for ty in cfg.types {
        let endpoints_for_type: Vec<DataEndpoint> = ty
            .endpoints
            .iter()
            .map(|name| {
                endpoint_ids
                    .iter()
                    .find(|(ep_name, _)| ep_name == name)
                    .map(|(_, id)| *id)
                    .unwrap_or_else(|| DataEndpoint::identity(name))
            })
            .collect::<Vec<_>>();
        let id = DataType(
            schema_identity::resolve_type(&ty.name, ty.id).map_err(|_| TelemetryError::BadArg)?,
        );
        let class = parse_message_class(&ty.class)?;
        let element = match ty.element {
            JsonElement::Static { data_type, count } => MessageElement::Static(
                count.unwrap_or(1),
                parse_message_data_type(&data_type)?,
                class,
            ),
            JsonElement::Dynamic { data_type } => {
                MessageElement::Dynamic(parse_message_data_type(&data_type)?, class)
            }
        };
        let reliable = ty.reliable;
        types.push(OwnedDataTypeDefinition {
            id,
            name: ty.name,
            description: ty.description.unwrap_or_default(),
            element,
            endpoints: endpoints_for_type,
            reliable,
            priority: ty.priority.unwrap_or(0),
            e2e_encryption: parse_e2e_encryption_policy(ty.e2e_encryption.as_deref())?,
        });
    }
    let snapshot = OwnedRuntimeSchemaSnapshot { endpoints, types };
    validate_schema_identities(&snapshot, false)?;
    Ok(snapshot)
}

#[cfg(feature = "serde")]
pub fn schema_snapshot_from_json_bytes(json: &[u8]) -> TelemetryResult<OwnedRuntimeSchemaSnapshot> {
    let cfg: JsonConfig =
        serde_json::from_slice(json).map_err(|_| TelemetryError::Unpack("schema json"))?;
    json_config_to_snapshot(cfg, false)
}

#[cfg(feature = "std")]
#[allow(dead_code)]
fn register_owned_schema_snapshot_into(
    reg: &mut Registry,
    snapshot: OwnedRuntimeSchemaSnapshot,
) -> TelemetryResult<()> {
    for endpoint in snapshot.endpoints {
        reg.register_owned_endpoint(endpoint)?;
    }
    for ty in snapshot.types {
        reg.register_owned_type(ty)?;
    }
    Ok(())
}

#[cfg(feature = "serde")]
fn parse_message_class(s: &str) -> TelemetryResult<MessageClass> {
    match s {
        "Data" => Ok(MessageClass::Data),
        "Error" => Ok(MessageClass::Error),
        "Warning" => Ok(MessageClass::Warning),
        _ => Err(TelemetryError::BadArg),
    }
}

#[cfg(feature = "serde")]
fn parse_message_data_type(s: &str) -> TelemetryResult<MessageDataType> {
    match s {
        "Float64" => Ok(MessageDataType::Float64),
        "Float32" => Ok(MessageDataType::Float32),
        "UInt8" => Ok(MessageDataType::UInt8),
        "UInt16" => Ok(MessageDataType::UInt16),
        "UInt32" => Ok(MessageDataType::UInt32),
        "UInt64" => Ok(MessageDataType::UInt64),
        "UInt128" => Ok(MessageDataType::UInt128),
        "Int8" => Ok(MessageDataType::Int8),
        "Int16" => Ok(MessageDataType::Int16),
        "Int32" => Ok(MessageDataType::Int32),
        "Int64" => Ok(MessageDataType::Int64),
        "Int128" => Ok(MessageDataType::Int128),
        "Bool" => Ok(MessageDataType::Bool),
        "String" => Ok(MessageDataType::String),
        "Binary" => Ok(MessageDataType::Binary),
        "NoData" => Ok(MessageDataType::NoData),
        _ => Err(TelemetryError::BadArg),
    }
}

#[cfg(all(test, feature = "std"))]
pub(crate) fn seed_test_schema() {
    static SEEDED: OnceLock<()> = OnceLock::new();
    SEEDED.get_or_init(|| {
        let _ = register_schema_json_str(include_str!("../telemetry_config.test.json"));
        let ipc = include_str!("../telemetry_config.ipc.test.json");
        let mut reg = registry().lock().expect("schema registry poisoned");
        let _ = register_schema_json_reader_into(&mut reg, ipc.as_bytes(), true, MAX_QUEUE_BUDGET);
    });
}

#[cfg(all(test, feature = "std"))]
mod memory_regression_tests {
    use super::*;

    struct OneByteReader<'a> {
        remaining: &'a [u8],
    }

    impl std::io::Read for OneByteReader<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if out.is_empty() || self.remaining.is_empty() {
                return Ok(0);
            }
            out[0] = self.remaining[0];
            self.remaining = &self.remaining[1..];
            Ok(1)
        }
    }

    #[test]
    fn runtime_schema_storage_is_owned_and_reclaimable() {
        let mut reg = Registry::new();
        let baseline_cost = reg.schema_byte_cost();
        let baseline_count = reg.endpoints.len();

        for index in 0..256u32 {
            let id = DataEndpoint(50_000 + index);
            reg.register_owned_endpoint(OwnedEndpointDefinition {
                id,
                name: format!("MEMORY_RECLAIM_ENDPOINT_{index}"),
                description: "x".repeat(1024),
                link_local_only: false,
            })
            .unwrap();
            let name_handle = reg.endpoints.last().unwrap().1.name.clone();
            assert_eq!(Arc::strong_count(&name_handle), 2);
            drop(name_handle);
            reg.endpoints.retain(|(known, _)| *known != id);
        }

        assert_eq!(reg.endpoints.len(), baseline_count);
        assert_eq!(reg.schema_byte_cost(), baseline_cost);
    }

    #[test]
    fn streaming_schema_budget_failure_rolls_back_every_entry() {
        let mut reg = Registry::new();
        let baseline_cost = reg.schema_byte_cost();
        let baseline_endpoints = reg.endpoints.len();
        let baseline_types = reg.types.len();
        let next_endpoint_id = reg.next_endpoint_id;
        let next_type_id = reg.next_type_id;
        let json = br#"{
            "endpoints": [{
                "rust": "MemoryBudgetEndpoint",
                "name": "MEMORY_BUDGET_ENDPOINT",
                "description": "this entry must be rolled back"
            }],
            "types": []
        }"#;

        let err = register_schema_json_reader_into(&mut reg, &json[..], false, baseline_cost)
            .expect_err("schema must exceed its unchanged baseline budget");
        assert!(matches!(err, TelemetryError::PacketTooLarge(_)));
        assert_eq!(reg.schema_byte_cost(), baseline_cost);
        assert_eq!(reg.endpoints.len(), baseline_endpoints);
        assert_eq!(reg.types.len(), baseline_types);
        assert_eq!(reg.next_endpoint_id, next_endpoint_id);
        assert_eq!(reg.next_type_id, next_type_id);
    }

    #[test]
    fn streaming_schema_parse_failure_rolls_back_prior_chunks() {
        let mut reg = Registry::new();
        let baseline_cost = reg.schema_byte_cost();
        let baseline_endpoints = reg.endpoints.len();
        let next_endpoint_id = reg.next_endpoint_id;
        let json = br#"{
            "endpoints": [{
                "rust": "MemoryRollbackEndpoint",
                "name": "MEMORY_ROLLBACK_ENDPOINT"
            }],
            "types": [{
                "rust": "MemoryRollbackType",
                "name": "MEMORY_ROLLBACK_TYPE",
                "class": "NotAClass",
                "element": {"kind": "Dynamic", "data_type": "UInt8"},
                "endpoints": ["MemoryRollbackEndpoint"],
                "reliable": "Off"
            }]
        }"#;

        assert!(register_schema_json_reader_into(
            &mut reg,
            &json[..],
            false,
            baseline_cost + 16 * 1024,
        )
        .is_err());
        assert_eq!(reg.schema_byte_cost(), baseline_cost);
        assert_eq!(reg.endpoints.len(), baseline_endpoints);
        assert_eq!(reg.next_endpoint_id, next_endpoint_id);
    }

    #[test]
    fn streaming_schema_loads_through_single_byte_reads() {
        let mut reg = Registry::new();
        let baseline_cost = reg.schema_byte_cost();
        let json = br#"{
            "endpoints": [{
                "rust": "SingleByteReaderEndpoint",
                "name": "SINGLE_BYTE_READER_ENDPOINT",
                "description": "streamed one byte at a time"
            }],
            "types": [{
                "rust": "SingleByteReaderType",
                "name": "SINGLE_BYTE_READER_TYPE",
                "class": "Data",
                "element": {"kind": "Dynamic", "data_type": "Binary"},
                "endpoints": ["SingleByteReaderEndpoint"],
                "reliable": "Off"
            }]
        }"#;

        register_schema_json_reader_into(
            &mut reg,
            OneByteReader { remaining: json },
            false,
            baseline_cost + 16 * 1024,
        )
        .unwrap();

        assert!(
            reg.endpoints
                .iter()
                .any(|(_, meta)| meta.name.as_ref() == "SINGLE_BYTE_READER_ENDPOINT")
        );
        assert!(
            reg.types
                .iter()
                .any(|(_, meta)| meta.name.as_ref() == "SINGLE_BYTE_READER_TYPE")
        );
        assert!(reg.schema_byte_cost() > baseline_cost);
    }
}

#[cfg(all(test, feature = "std"))]
mod generic_schema_identity_tests {
    use super::*;
    fn protocol_registry() -> Registry {
        let mut registry = Registry::new();
        registry
            .endpoints
            .retain(|(id, _)| is_internal_endpoint(*id));
        registry.types.retain(|(id, _)| is_internal_data_type(*id));
        registry
    }

    #[test]
    fn macro_resolver_is_generated_from_the_same_authority() {
        let expected = concat!(
            "// Generated mirror of src/schema_identity.rs; run scripts/sync-schema-identity.py.\n",
            include_str!("schema_identity.rs")
        );
        assert_eq!(
            expected,
            include_str!("../sedsnet_macros/src/schema_identity.rs")
        );
    }

    #[test]
    fn arbitrary_names_can_preserve_explicit_legacy_ids_in_all_json_loaders() {
        let bytes = br#"{"endpoints":[{"rust":"Destination","name":"CUSTOM_DESTINATION","id":100}],"types":[{"name":"CUSTOM_SAMPLE","id":101,"class":"Data","element":{"kind":"Dynamic","data_type":"Binary"},"endpoints":["CUSTOM_DESTINATION"],"reliable":"Off"}]}"#;
        let snapshot = schema_snapshot_from_json_bytes(bytes).unwrap();
        assert_eq!(snapshot.endpoints[0].id, DataEndpoint(100));
        assert_eq!(snapshot.types[0].id, DataType(101));
        assert_eq!(snapshot.types[0].endpoints, [DataEndpoint(100)]);
        let mut registry = protocol_registry();
        register_schema_json_reader_into(&mut registry, &bytes[..], false, usize::MAX).unwrap();
        assert_eq!(
            registry
                .types
                .iter()
                .find(|(id, _)| id.0 == 101)
                .unwrap()
                .1
                .endpoints
                .as_ref(),
            &[DataEndpoint(100)]
        );
    }

    #[test]
    fn protocol_metadata_cannot_be_overridden_by_remote_schema() {
        let registry = protocol_registry();
        let (_, meta) = registry
            .types
            .iter()
            .find(|(id, _)| *id == DataType::ReliableAck)
            .unwrap();
        let original = OwnedDataTypeDefinition {
            id: DataType::ReliableAck,
            name: meta.name.to_string(),
            description: meta.description.to_string(),
            element: meta.element,
            endpoints: meta.endpoints.to_vec(),
            reliable: meta.reliable,
            priority: meta.priority,
            e2e_encryption: meta.e2e_encryption,
        };
        let mut incoming = original.clone();
        incoming.priority = 0;
        incoming.reliable = ReliableMode::Ordered;
        assert_eq!(merge_type_metadata(&original, &incoming), original);
        let (_, meta) = registry
            .endpoints
            .iter()
            .find(|(id, _)| *id == DataEndpoint::Discovery)
            .unwrap();
        let original = OwnedEndpointDefinition {
            id: DataEndpoint::Discovery,
            name: meta.name.to_string(),
            description: meta.description.to_string(),
            link_local_only: false,
        };
        let mut incoming = original.clone();
        incoming.link_local_only = true;
        assert_eq!(merge_endpoint_metadata(&original, &incoming), original);
    }

    #[test]
    fn configured_duplicate_rows_are_rejected_even_when_identical() {
        let bytes = br#"{"endpoints":[{"name":"REPEATED_CONFIG_DESTINATION","id":50},{"name":"REPEATED_CONFIG_DESTINATION","id":50}],"types":[]}"#;
        assert!(schema_snapshot_from_json_bytes(bytes).is_err());
        let mut registry = protocol_registry();
        let before = registry.schema_byte_cost();
        assert!(
            register_schema_json_reader_into(&mut registry, &bytes[..], false, usize::MAX).is_err()
        );
        assert_eq!(registry.schema_byte_cost(), before);
    }

    #[test]
    fn explicit_collision_and_reserved_id_fail_atomically() {
        for id in ["0", "1", "18", "101"] {
            let bytes = alloc::format!(
                r#"{{"endpoints":[{{"name":"NEW_GENERIC_DESTINATION","id":100}}],"types":[{{"name":"FIRST_APPLICATION","id":101,"class":"Data","element":{{"kind":"Dynamic","data_type":"Binary"}},"endpoints":[],"reliable":"Off"}},{{"name":"SECOND_APPLICATION","id":{id},"class":"Data","element":{{"kind":"Dynamic","data_type":"Binary"}},"endpoints":[],"reliable":"Off"}}]}}"#
            );
            assert!(schema_snapshot_from_json_bytes(bytes.as_bytes()).is_err());
            let mut registry = protocol_registry();
            let before = (
                registry.schema_byte_cost(),
                registry.endpoints.len(),
                registry.types.len(),
                registry.next_endpoint_id,
                registry.next_type_id,
            );
            assert!(
                register_schema_json_reader_into(
                    &mut registry,
                    bytes.as_bytes(),
                    false,
                    usize::MAX
                )
                .is_err()
            );
            assert_eq!(
                before,
                (
                    registry.schema_byte_cost(),
                    registry.endpoints.len(),
                    registry.types.len(),
                    registry.next_endpoint_id,
                    registry.next_type_id
                )
            );
        }
    }
}
