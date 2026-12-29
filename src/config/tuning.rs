//! Build-time constants, runtime tuning and memory budget configuration.

use super::*;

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

/// Packet IDs the recent-ID cache keeps (8 bytes each, allocated when the
/// router is created). Since SEDSnet 10 it only judges frames without an
/// origin (built-in control frames, frames an application packed under
/// another sender's name or sealed itself, sources beyond `RX_REPLAY_PEERS`)
/// and keeps delivered reliable IDs for receipts: every application frame
/// with an origin is judged by its source's anti-replay window instead. 32
/// on embedded (was 128, when every frame passed through it), 128 on host.
pub const MAX_RECENT_RX_IDS: usize = match option_env!("MAX_RECENT_RX_IDS") {
    Some(val) => parse_usize(val),
    None => {
        if cfg!(feature = "std") {
            128
        } else {
            32
        }
    }
};

/// Shortest window a reliable end-to-end duplicate is recognised over, ms:
/// a base station re-sends for 12 x 400 ms = 4.8 s, plus margin.
pub const E2E_RX_WINDOW_MIN_MS: u64 = match option_env!("E2E_RX_WINDOW_MIN_MS") {
    Some(val) => parse_usize(val) as u64,
    None => 6_000,
};

/// Reliable types without an origin whose newest delivered ids are kept,
/// and how many ids each (8 bytes each): exact duplicate rejection for an
/// Ordered stream an application packs under another sender's name (frames
/// with an origin are judged by their source's anti-replay window).
pub const ORDERED_RX_STREAMS: usize = match option_env!("ORDERED_RX_STREAMS") {
    Some(val) => parse_usize(val),
    None => 16,
};
pub const ORDERED_RX_HISTORY: usize = 4;

/// Sources whose application frames are tracked by an anti-replay window
/// (see `ReliableOrigin`), each `RX_REPLAY_WINDOW / 8 + 48` bytes, allocated
/// as sources appear (exactly: no spare capacity), plus
/// `RX_REPLAY_WINDOW / 8 + 2` for the previous epoch's window once a source
/// has changed epoch. Every router that originates data is a source. A further source is judged by packet ID (the
/// recent-ID caches) until a tracked one has been silent for
/// `RX_REPLAY_IDLE_MS`. 12 on embedded covers a nine-router vehicle network
/// with margin; 64 on host.
pub const RX_REPLAY_PEERS: usize = match option_env!("RX_REPLAY_PEERS") {
    Some(val) => parse_usize(val),
    None => {
        if cfg!(feature = "std") {
            64
        } else {
            12
        }
    }
};

/// Origin sequences per source an anti-replay window covers (a power of two
/// from 128 to 16384; one bit each). The sequence is shared by all of a
/// source's application frames, best-effort and reliable, so size it for
/// the source's combined origination rate times the longest a copy can lag
/// (the reliable re-send window, about 6 s; relay, backup-station and multipath copies
/// lag far less). A copy is recognised until the source has originated
/// `RX_REPLAY_WINDOW - 64` to `RX_REPLAY_WINDOW` newer frames (the window
/// moves in 64-frame blocks); older ones are judged by packet ID. 512
/// covers 75 frames/s for 6 s (embedded), 4096 covers 680 frames/s (host).
/// An embedded node that receives or relays a faster source (a 100 frame/s
/// sensor node) should build with 1024 (64 more bytes per tracked source).
pub const RX_REPLAY_WINDOW: usize = match option_env!("RX_REPLAY_WINDOW") {
    Some(val) => parse_usize(val),
    None => {
        if cfg!(feature = "std") {
            4096
        } else {
            512
        }
    }
};

/// How long a tracked source must have been silent before its window may be
/// given to a new source, ms: longer than any copy of its frames can stay
/// in flight.
pub const RX_REPLAY_IDLE_MS: u64 = match option_env!("RX_REPLAY_IDLE_MS") {
    Some(val) => parse_usize(val) as u64,
    None => 30_000,
};

/// Reliable end-to-end packets without an origin (built and packed by an
/// application rather than originated by a router) remembered for the
/// senders' re-send window (16 bytes each), so a late re-send is not
/// delivered twice. 8 on embedded (such packets are rare there), 32 on host.
pub const E2E_RX_SEEN_SLOTS: usize = match option_env!("E2E_RX_SEEN_SLOTS") {
    Some(val) => parse_usize(val),
    None => {
        if cfg!(feature = "std") {
            32
        } else {
            8
        }
    }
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
pub(super) const SCHEMA_JSON_INPUT_MULTIPLIER: usize = 8;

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

/// Longest a data frame waits in a side's delta batch (`batch-delta`); 0, the
/// default, turns batching off, so a node batches only once it sets a delay
/// (50 ms is the radio downlink budget). Acks, discovery, time sync and every
/// frame at or above [`BATCH_BYPASS_PRIORITY`] never wait.
pub const BATCH_MAX_DELAY_MS: u32 = match option_env!("BATCH_MAX_DELAY_MS") {
    Some(val) => parse_usize(val) as u32,
    None => 0,
};

/// Largest batch frame in bytes, before the side's own `max_frame_bytes`
/// (the smaller wins; 0 = only the side's limit).
pub const BATCH_MAX_BYTES: usize = match option_env!("BATCH_MAX_BYTES") {
    Some(val) => parse_usize(val),
    None => 160,
};

/// Frames whose transport priority is at least this are sent at once, never
/// batched (commands, receipts, urgent types, acks).
pub const BATCH_BYPASS_PRIORITY: u32 = match option_env!("BATCH_BYPASS_PRIORITY") {
    Some(val) => parse_usize(val) as u32,
    None => 128,
};

/// Smallest batch (items) given the zstd outer codec when every peer and
/// this node can use it; smaller batches use lz-lite. 0 = never zstd.
pub const BATCH_ZSTD_MIN_ITEMS: usize = match option_env!("BATCH_ZSTD_MIN_ITEMS") {
    Some(val) => parse_usize(val),
    None => 32,
};

// The batch settings take RAM only in builds that batch: elsewhere the
// runtime fields are accepted, ignored and read back as the build defaults.
#[cfg(feature = "batch-delta")]
static RUNTIME_BATCH_MAX_DELAY_MS: AtomicU32 = AtomicU32::new(BATCH_MAX_DELAY_MS);
#[cfg(feature = "batch-delta")]
static RUNTIME_BATCH_MAX_BYTES: AtomicUsize = AtomicUsize::new(BATCH_MAX_BYTES);
#[cfg(feature = "batch-delta")]
static RUNTIME_BATCH_BYPASS_PRIORITY: AtomicU32 = AtomicU32::new(BATCH_BYPASS_PRIORITY);
#[cfg(feature = "batch-delta")]
static RUNTIME_BATCH_ZSTD_MIN_ITEMS: AtomicUsize = AtomicUsize::new(BATCH_ZSTD_MIN_ITEMS);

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
    /// See [`BATCH_MAX_DELAY_MS`]; 0 = no batching. This and the other
    /// `batch_*` fields take effect only with `batch-delta`; other builds
    /// ignore them and read them back as the build defaults.
    pub batch_max_delay_ms: u32,
    /// See [`BATCH_BYPASS_PRIORITY`].
    pub batch_bypass_priority: u32,
    /// See [`BATCH_MAX_BYTES`].
    pub batch_max_bytes: usize,
    /// See [`BATCH_ZSTD_MIN_ITEMS`].
    pub batch_zstd_min_items: usize,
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
            batch_max_delay_ms: BATCH_MAX_DELAY_MS,
            batch_bypass_priority: BATCH_BYPASS_PRIORITY,
            batch_max_bytes: BATCH_MAX_BYTES,
            batch_zstd_min_items: BATCH_ZSTD_MIN_ITEMS,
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
    #[cfg(feature = "batch-delta")]
    {
        RUNTIME_BATCH_MAX_DELAY_MS.store(cfg.batch_max_delay_ms, Ordering::Relaxed);
        RUNTIME_BATCH_BYPASS_PRIORITY.store(cfg.batch_bypass_priority, Ordering::Relaxed);
        RUNTIME_BATCH_MAX_BYTES.store(cfg.batch_max_bytes, Ordering::Relaxed);
        RUNTIME_BATCH_ZSTD_MIN_ITEMS.store(cfg.batch_zstd_min_items, Ordering::Relaxed);
    }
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
        batch_max_delay_ms: runtime_batch_max_delay_ms(),
        batch_bypass_priority: runtime_batch_bypass_priority(),
        batch_max_bytes: runtime_batch_max_bytes(),
        batch_zstd_min_items: runtime_batch_zstd_min_items(),
    }
}

#[inline]
pub fn runtime_batch_max_delay_ms() -> u32 {
    #[cfg(all(test, feature = "std", feature = "batch-delta"))]
    if let Some(ms) = TEST_BATCH_MAX_DELAY_MS.with(|v| v.get()) {
        return ms;
    }
    #[cfg(feature = "batch-delta")]
    return RUNTIME_BATCH_MAX_DELAY_MS.load(Ordering::Relaxed);
    #[cfg(not(feature = "batch-delta"))]
    BATCH_MAX_DELAY_MS
}

#[cfg(all(test, feature = "std", feature = "batch-delta"))]
std::thread_local! {
    /// A batching delay for the current test thread only, so a test that
    /// turns batching on never changes the routers of tests running beside
    /// it in the same process.
    static TEST_BATCH_MAX_DELAY_MS: core::cell::Cell<Option<u32>> =
        const { core::cell::Cell::new(None) };
}

/// Sets (or with `None` clears) the current test thread's batching delay.
#[cfg(all(test, feature = "std", feature = "batch-delta"))]
pub(crate) fn set_test_batch_max_delay_ms(ms: Option<u32>) {
    TEST_BATCH_MAX_DELAY_MS.with(|v| v.set(ms));
}

#[inline]
pub fn runtime_batch_bypass_priority() -> u32 {
    #[cfg(feature = "batch-delta")]
    return RUNTIME_BATCH_BYPASS_PRIORITY.load(Ordering::Relaxed);
    #[cfg(not(feature = "batch-delta"))]
    BATCH_BYPASS_PRIORITY
}

#[inline]
pub fn runtime_batch_max_bytes() -> usize {
    #[cfg(feature = "batch-delta")]
    return RUNTIME_BATCH_MAX_BYTES.load(Ordering::Relaxed);
    #[cfg(not(feature = "batch-delta"))]
    BATCH_MAX_BYTES
}

#[inline]
pub fn runtime_batch_zstd_min_items() -> usize {
    #[cfg(feature = "batch-delta")]
    return RUNTIME_BATCH_ZSTD_MIN_ITEMS.load(Ordering::Relaxed);
    #[cfg(not(feature = "batch-delta"))]
    BATCH_ZSTD_MIN_ITEMS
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
