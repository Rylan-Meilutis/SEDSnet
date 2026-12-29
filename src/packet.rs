//! Telemetry packet core type and formatting helpers.
//!
//! [`Packet`] is the main payload-bearing type. It:
//! - holds sender, endpoints, timestamp and raw payload bytes,
//! - validates payload sizes and encodings against the schema from `message_meta`,
//! - supports pretty printing (header + decoded values) for debugging/logging,
//! - uses [`SmallPayload`] internally to keep small messages on the stack.

use crate::config::{StandardSmallPayload, runtime_device_identifier, runtime_string_precision};
use crate::queue::ByteCost;
use crate::{
    MessageClass, MessageDataType, MessageElement, TelemetryError, TelemetryResult,
    config::{DataEndpoint, DataType},
    data_type_size, get_data_type, get_message_name, message_meta,
    router::LeBytes,
};
use crate::{impl_data_as_prim, impl_from_prim_slices, impl_ledecode_auto};
use alloc::{string::String, string::ToString, sync::Arc, vec, vec::Vec};
use core::any::TypeId;
use core::fmt::{Formatter, Write};
use core::sync::atomic::{AtomicU32, Ordering};

mod build;
mod decode;
mod display;

// ============================================================================
// Constants
// ============================================================================

/// Threshold (in ms since boot/epoch) above which timestamps are treated as
/// Unix epoch time rather than an uptime counter.
///
/// Anything smaller is formatted as an uptime-style duration; larger values
/// are formatted as a UTC date-time.
const EPOCH_MS_THRESHOLD: u64 = 1_000_000_000_000; // clearly not an uptime counter

/// Default starting capacity for human-readable strings.
const DEFAULT_STRING_CAPACITY: usize = 96;

/// Process-local packet nonce sequence used to keep same-timestamp packets
/// distinct for recent-ID dedupe even when their logical payload matches.
static PACKET_NONCE_COUNTER: AtomicU32 = AtomicU32::new(0xA5C3_1F27);
/// Newest timestamp a packet of this process was created with, in two
/// 32-bit halves (no 64-bit atomics needed). Bit 31 of the high half is a
/// try-lock: timestamps stay below 2^63 ms.
static NEWEST_TS_HI: AtomicU32 = AtomicU32::new(0);
static NEWEST_TS_LO: AtomicU32 = AtomicU32::new(0);
const NEWEST_TS_LOCK: u32 = 1 << 31;
/// Largest sequenced nonce: 1..=16383 fits two ULEB128 bytes.
pub(crate) const MAX_SEQUENCED_NONCE: u32 = 16_383;

/// Test only: restart the packet nonce sequence from `seed`, so a test can
/// replay a scenario under the nonce sequences other test orders produce.
/// (Also used to boot a source twice identically.)
#[cfg(all(test, feature = "timesync", feature = "std"))]
pub(crate) fn seed_packet_nonce(seed: u32) {
    PACKET_NONCE_COUNTER.store(seed, Ordering::Relaxed);
}

/// A nonzero nonce from the process sequence: consecutive values differ, so
/// two packets get the same one only 16383 packets apart.
#[inline]
pub(crate) fn next_packet_nonce() -> u16 {
    let x = PACKET_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    (x % MAX_SEQUENCED_NONCE + 1) as u16
}

/// The nonce of a new packet stamped `timestamp`: none (0, not carried on the
/// wire) when the timestamp is newer than every packet this process made
/// before, whose identity its timestamp alone already keeps apart; otherwise
/// (the same millisecond, or an older stamp) the next sequenced nonce.
#[inline]
pub(crate) fn next_packet_nonce_for(timestamp: u64) -> u16 {
    let hi = NEWEST_TS_HI.fetch_or(NEWEST_TS_LOCK, Ordering::Acquire);
    if hi & NEWEST_TS_LOCK != 0 {
        // Another context holds the newest stamp: a sequenced nonce is
        // always safe.
        return next_packet_nonce();
    }
    let newest = (u64::from(hi) << 32) | u64::from(NEWEST_TS_LO.load(Ordering::Relaxed));
    let fresh = timestamp > newest && timestamp >> 63 == 0;
    let hi = if fresh {
        NEWEST_TS_LO.store(timestamp as u32, Ordering::Relaxed);
        (timestamp >> 32) as u32
    } else {
        hi
    };
    NEWEST_TS_HI.store(hi, Ordering::Release);
    if fresh { 0 } else { next_packet_nonce() }
}

// ============================================================================
// Packet
// ============================================================================

/// Payload-bearing packet (safe, validated, shareable).
///
/// This is the primary data structure passed around inside the crate and
/// across FFI boundaries (via views / wrappers).
/// Largest network time-base epoch (65535 is never used, so a stated epoch
/// fits beside its flag in 16 bits).
pub const MAX_TIME_EPOCH: u16 = u16::MAX - 1;

/// A packet's time epoch and whether it was stated, in 16 bits: 0 is epoch 0
/// not stated (the originating router fills in its own), `e + 1` is epoch `e`
/// stated. Equality compares the epoch only. A stated epoch is at most 65534.
#[derive(Clone, Copy, Debug, Default)]
struct TimeEpoch(u16);

impl TimeEpoch {
    #[inline]
    fn stated(epoch: u16) -> Self {
        Self(epoch.min(MAX_TIME_EPOCH) + 1)
    }
    #[inline]
    fn epoch(self) -> u16 {
        self.0.saturating_sub(1)
    }
    #[inline]
    fn is_stated(self) -> bool {
        self.0 != 0
    }
}

impl PartialEq for TimeEpoch {
    fn eq(&self, other: &Self) -> bool {
        self.epoch() == other.epoch()
    }
}

impl Eq for TimeEpoch {}

/// An application frame's origin (zeros: none), stamped by the
/// originating router and decoded from the wire. Transport state like the
/// reliable header it rides in: not part of identity or equality.
#[derive(Clone, Copy, Debug, Default)]
struct OriginTag {
    epoch: u16,
    seq: u16,
}

impl PartialEq for OriginTag {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for OriginTag {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Logical message type (schema selector).
    ty: DataType,

    /// Origin of an application frame (see [`crate::wire_format::ReliableOrigin`]).
    /// It takes the place of the payload size this struct used to cache, so
    /// the packet stays the same size.
    origin: OriginTag,

    /// Logical sender identifier (e.g. device or subsystem name).
    sender: Arc<str>,

    /// Destination endpoints for this message.
    endpoints: Arc<[DataEndpoint]>,

    /// Timestamp in milliseconds.
    ///
    /// - If `< EPOCH_MS_THRESHOLD`, treated as an uptime counter and formatted
    ///   like `12m 34s 567ms`.
    /// - If `>= EPOCH_MS_THRESHOLD`, treated as Unix epoch ms and formatted
    ///   as `YYYY-MM-DD HH:MM:SS.mmmZ`.
    timestamp: u64,

    /// Small per-packet nonce carried on the wire and folded into packet ID
    /// calculation so otherwise-identical packets emitted in the same
    /// millisecond do not collapse in recent-ID dedupe.
    nonce: u16,

    /// Network time-base epoch the timestamp was taken in (0: the sender has
    /// not seen a step). Routers advance the epoch whenever network time is
    /// stepped, so `(time_epoch, timestamp)` orders one sender's packets across
    /// a step in either direction. Carried in the wire contract when nonzero.
    /// Whether the epoch was stated (by the application, or decoded from the
    /// wire) rather than left for the originating router to fill in rides in
    /// the same 16 bits; it is not on the wire and not part of identity or
    /// equality.
    time_epoch: TimeEpoch,

    /// Raw payload bytes, stored via [`SmallPayload`] for small/large optimization.
    payload: StandardSmallPayload,

    /// Inline wire-format shape used when this packet came from a migration-safe frame.
    wire_shape: Option<MessageElement>,

    /// Explicit destination sender hashes frozen into the wire-format contract.
    wire_target_senders: Option<Arc<[u64]>>,
}

// ============================================================================
// Internal helpers for validation / formatting
// ============================================================================

/// Effective element width (in bytes) for the given message data type.
///
/// For numeric/bool types this is the true width of one element.
/// For string/hex we return 1 to treat the payload as a byte stream when
/// checking dynamic length multiples.
#[inline]
const fn element_width(dt: MessageDataType) -> usize {
    match dt {
        MessageDataType::UInt8 | MessageDataType::Int8 | MessageDataType::Bool => 1,
        MessageDataType::UInt16 | MessageDataType::Int16 => 2,
        MessageDataType::UInt32 | MessageDataType::Int32 | MessageDataType::Float32 => 4,
        MessageDataType::UInt64 | MessageDataType::Int64 | MessageDataType::Float64 => 8,
        MessageDataType::UInt128 | MessageDataType::Int128 => 16,
        // For String/Hex we treat width as 1 (byte granularity) when checking dynamic multiples.
        MessageDataType::String | MessageDataType::Binary => 1,
        MessageDataType::NoData => 0,
    }
}

// Simple 64-bit hash used for packet IDs (no_std friendly).
/// Not cryptographic; just a decent mix for deduplication.
/// Takes an initial hash value and a byte slice, returns the updated hash.
#[inline]
pub fn hash_bytes_u64(mut h: u64, bytes: &[u8]) -> u64 {
    // Arbitrary odd constant (not FNV, but good enough for dedupe).
    const PRIME: u64 = 0x9E37_79B1;
    #[inline(always)]
    fn step(h: u64, b: u8) -> u64 {
        let h = (h ^ b as u64).wrapping_mul(PRIME);
        // a tiny extra mix
        h ^ (h >> 27)
    }
    // Four bytes per iteration: the same byte-serial hash with a quarter of
    // the loop overhead where the compiler does not unroll (opt-level z).
    let (chunks, rest) = bytes.as_chunks::<4>();
    for chunk in chunks {
        h = step(step(step(step(h, chunk[0]), chunk[1]), chunk[2]), chunk[3]);
    }
    for &b in rest {
        h = step(h, b);
    }
    h
}

/// Return the deterministic compact-wire source identity for a sender string.
///
/// This is the numeric source used by the canonical packet header and packet
/// receipt identity. It is **not** a router's assigned/discovered node address:
/// address assignment is a separate namespace and requires the original router.
/// Pass the exact logical sender text whose wire identity is being compared.
///
/// A sender beginning with `@addr:` whose suffix parses as a `u32` preserves
/// that numeric identity, including zero. Other strings (including malformed
/// aliases) use the existing name hash, with a zero hash mapped to one. Distinct
/// names can collide: this non-cryptographic 32-bit identity is neither sender
/// authentication nor proof that a name, route, node or peer is known.
///
/// This function only reads its argument. It allocates nothing and changes no
/// wire-name cache, router/address table, nonce, clock, provider or IO state.
/// Packing a packet is different: hosted packing may remember its sender name.
/// No name lookup, collision resolution or assigned-address substitution occurs.
#[inline]
pub fn sender_address_u32(sender: &str) -> u32 {
    // Unresolved wire senders retain their numeric identity through repacking
    // and receipts. Hashing the alias text would invent a different sender.
    if let Some(address) = sender
        .strip_prefix("@addr:")
        .and_then(|s| s.parse::<u32>().ok())
    {
        return address;
    }
    let raw = hash_bytes_u64(0xA6D3_8C21_4B7F_19E5, sender.as_bytes()) as u32;
    if raw == 0 { 1 } else { raw }
}

/// Validate the payload of a dynamic-length message.
///
/// - For `String`: trims trailing NULs for validation and ensures UTF-8 (if non-empty).
/// - For `Hex`: no additional validation.
/// - For numerics/bool: ensures the length is a multiple of the element width.
#[inline]
fn validate_dynamic_len_and_content_for_element(
    element: MessageElement,
    bytes: &[u8],
) -> TelemetryResult<()> {
    match element.data_type() {
        MessageDataType::String => {
            let end = bytes
                .iter()
                .rposition(|&b| b != 0)
                .map(|i| i + 1)
                .unwrap_or(0);
            if end > 0 {
                core::str::from_utf8(&bytes[..end]).map_err(|_| TelemetryError::InvalidUtf8)?;
            }
            Ok(())
        }
        MessageDataType::Binary => Ok(()),
        dt => {
            let w = element_width(dt);
            if w == 0 || !bytes.len().is_multiple_of(w) {
                return Err(TelemetryError::SizeMismatch {
                    expected: w,
                    got: bytes.len(),
                });
            }
            Ok(())
        }
    }
}

// ============================================================================
// Packet impl
// ============================================================================

impl Packet {
    /// Resolve the schema element this packet should use for validation,
    /// formatting, and typed payload access.
    ///
    /// Normal locally-built packets use the current runtime schema entry for
    /// `self.ty`. Packets decoded from migration-safe frames may instead carry
    /// `self.wire_shape`, which takes precedence so an in-flight payload can
    /// still be interpreted after runtime schema churn.
    #[inline]
    fn effective_element(&self) -> MessageElement {
        self.wire_shape
            .unwrap_or_else(|| message_meta(self.ty).element)
    }

    /// Return the effective primitive payload kind for this packet.
    ///
    /// This is derived from `effective_element()` so typed decode helpers keep
    /// following any inline wire shape when one is present.
    #[inline]
    fn effective_data_type(&self) -> MessageDataType {
        self.effective_element().data_type()
    }

    /// Return the effective message class for this packet.
    ///
    /// Like `effective_data_type()`, this honors inline wire-shape metadata so
    /// formatting remains consistent for in-flight packets across schema
    /// changes.
    #[inline]
    fn effective_message_class(&self) -> MessageClass {
        self.effective_element().message_type()
    }

    /// Compute a stable 64-bit identifier for this packet.
    ///
    /// This is *not* packed – it is derived locally from:
    /// - sender
    /// - logical type (DataType)
    /// - endpoints
    /// - timestamp
    /// - payload bytes
    ///
    /// Identical packets on different boards/links will compute the same ID,
    /// so the Router/Relay can use it to drop duplicates.
    #[inline]
    pub fn packet_id(&self) -> u64 {
        hash_bytes_u64(self.packet_id_header(), self.payload())
    }

    #[cfg(feature = "latest-value-egress")]
    pub(crate) fn scoped_packet_id(&self) -> TelemetryResult<u64> {
        let header = self.packet_id_header();
        #[cfg(feature = "compact-packet-store")]
        {
            self.payload
                .with_slice(|bytes| hash_bytes_u64(header, bytes))
        }
        #[cfg(not(feature = "compact-packet-store"))]
        {
            Ok(hash_bytes_u64(header, self.payload()))
        }
    }

    #[inline]
    fn packet_id_header(&self) -> u64 {
        // Seed with an arbitrary non-zero constant.
        let mut h: u64 = 0x9E37_79B9_7F4A_7C15;

        // Compact source address. Sender names are discovery/config metadata,
        // not packet-header identity.
        h = hash_bytes_u64(h, &sender_address_u32(self.sender.as_ref()).to_le_bytes());

        // Wire identity must not change when an incomplete schema is learned.
        h = hash_bytes_u64(h, &self.ty.0.to_le_bytes());

        // The wire carries an endpoint set, in ascending ID order. Input
        // declaration order and duplicate destinations must not change the
        // receipt ID. The common decoded/sorted path needs no normalization.
        if self
            .endpoints
            .windows(2)
            .all(|pair| pair[0].as_u32() < pair[1].as_u32())
        {
            for ep in self.endpoints.iter() {
                h = hash_bytes_u64(h, &ep.0.to_le_bytes());
            }
        } else {
            for ep in crate::wire_format::unique_sorted_endpoints(&self.endpoints) {
                h = hash_bytes_u64(h, &ep.0.to_le_bytes());
            }
        }

        // Timestamp + data_size as bytes
        h = hash_bytes_u64(h, &self.timestamp.to_le_bytes());
        h = hash_bytes_u64(h, &self.nonce.to_le_bytes());
        h = hash_bytes_u64(h, &(self.payload.len() as u64).to_le_bytes());
        // Epoch 0 (never stepped) keeps the historical identity.
        if self.time_epoch.epoch() != 0 {
            h = hash_bytes_u64(h, &self.time_epoch.epoch().to_le_bytes());
        }

        h
    }

    /// Validate basic invariants:
    ///
    /// - `endpoints` is non-empty.
    /// - For static element count:
    ///   - `payload.len() == element_count * data_type_size(get_data_type(ty))`.
    /// - For dynamic:
    ///   - Length and encoding are validated by [`validate_dynamic_len_and_content`].
    /// # Returns
    /// - `Ok(())` if validation passes.
    /// - `Err(TelemetryError)` if validation fails.
    pub fn validate(&self) -> TelemetryResult<()> {
        if self.endpoints.is_empty() {
            return Err(TelemetryError::EmptyEndpoints);
        }

        Self::validate_payload_against_element(self.effective_element(), &self.payload)
    }

    /* ---- Getters ---- */
    /// Get the message data type.
    /// This is the logical schema selector.
    #[inline]
    pub fn data_type(&self) -> DataType {
        self.ty
    }

    /// Get the sender identifier.
    /// This is typically a device or subsystem name.
    #[inline]
    pub fn sender(&self) -> &str {
        &self.sender
    }

    /// Get the destination endpoints for this message.
    #[inline]
    pub fn endpoints(&self) -> &[DataEndpoint] {
        &self.endpoints
    }

    /// Get the timestamp in milliseconds.
    #[inline]
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Network time-base epoch of [`Packet::timestamp`]: 0 until the sender
    /// has seen network time stepped, then advanced on every step. Compare
    /// one sender's packets by `(time_epoch, timestamp)`.
    #[inline]
    pub fn time_epoch(&self) -> u16 {
        self.time_epoch.epoch()
    }

    /// Returns this packet with its network time-base epoch stated (see
    /// [`Packet::time_epoch`]), 0 included. A packet whose epoch was never
    /// stated is stamped with the originating router's current epoch when it
    /// is sent; state it only when the timestamp was taken in a known earlier
    /// epoch (for example a stamp saved before a step).
    #[inline]
    pub fn with_time_epoch(mut self, epoch: u16) -> Self {
        self.time_epoch = TimeEpoch::stated(epoch);
        self
    }

    /// The epoch was stated with [`Packet::with_time_epoch`] or decoded from
    /// the wire; otherwise the originating router fills in its own.
    #[inline]
    pub fn time_epoch_stated(&self) -> bool {
        self.time_epoch.is_stated()
    }

    #[inline]
    #[cfg_attr(not(feature = "timesync"), allow(dead_code))]
    pub(crate) fn set_time_epoch(&mut self, epoch: u16) {
        self.time_epoch = TimeEpoch::stated(epoch);
    }

    /// Returns the per-packet nonce.
    #[inline]
    pub fn nonce(&self) -> u16 {
        self.nonce
    }

    /// Get the payload size in bytes.
    #[inline]
    pub fn data_size(&self) -> usize {
        self.payload.len()
    }

    /// Get the raw payload bytes.
    #[inline]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Read one payload field/range without caching or retaining a full slice.
    pub fn read_payload_range(&self, offset: usize, out: &mut [u8]) -> TelemetryResult<()> {
        #[cfg(feature = "compact-packet-store")]
        {
            self.payload.read_range(offset, out)
        }
        #[cfg(not(feature = "compact-packet-store"))]
        {
            let end = offset
                .checked_add(out.len())
                .filter(|&n| n <= self.payload.len())
                .ok_or(TelemetryError::Unpack("payload range out of bounds"))?;
            out.copy_from_slice(&self.payload()[offset..end]);
            Ok(())
        }
    }

    /// Return the optional inline wire shape preserved from unpacking.
    ///
    /// This is crate-visible because packing and routing need to keep the
    /// contract intact when a packet is forwarded again.
    #[inline]
    pub(crate) fn wire_shape(&self) -> Option<MessageElement> {
        self.wire_shape
    }

    // Preparation reads payload storage without packing or learning sender names.
    // Check multiplication before the existing shape validator can evaluate it.
    pub(crate) fn validate_target_contract_shape(
        &self,
        shape: MessageElement,
    ) -> TelemetryResult<()> {
        if self.endpoints.is_empty() {
            return Err(TelemetryError::BadArg);
        }
        if let MessageElement::Static(count, kind, _) = shape {
            count
                .checked_mul(data_type_size(kind))
                .ok_or(TelemetryError::BadArg)?;
        }
        #[cfg(feature = "compact-packet-store")]
        {
            self.payload
                .with_slice(|bytes| Self::validate_payload_against_element(shape, bytes))?
        }
        #[cfg(not(feature = "compact-packet-store"))]
        {
            Self::validate_payload_against_element(shape, &self.payload)
        }
    }

    // Caller has validated shape and conflicting cohorts before this infallible
    // mutation. Every header/payload field remains untouched.
    pub(crate) fn set_prepared_target_contract(
        &mut self,
        shape: MessageElement,
        targets: Arc<[u64]>,
    ) {
        self.wire_shape = Some(shape);
        self.wire_target_senders = Some(targets);
    }

    /// Return the frozen destination-holder hashes preserved from the wire contract.
    ///
    /// Routers and relays use this list to avoid delivering an in-flight packet
    /// to newly-learned holders that were not part of the original delivery
    /// contract when the packet was packed.
    #[inline]
    pub(crate) fn wire_target_senders(&self) -> &[u64] {
        self.wire_target_senders.as_deref().unwrap_or(&[])
    }

    /// Override the packet nonce while keeping the rest of the packet intact.
    #[inline]
    pub fn with_nonce(mut self, nonce: u16) -> Self {
        self.nonce = nonce;
        self
    }

    /// Where this application packet was first sent (its originating
    /// router's boot epoch and origin sequence), when a router has stamped it
    /// or it was decoded from a frame carrying one. Receivers use it to
    /// recognise every later copy of a frame they accepted. `None` for
    /// control packets and for packets an application built and has not sent
    /// yet.
    #[inline]
    pub fn origin(&self) -> Option<crate::wire_format::FrameOrigin> {
        self.reliable_origin()
    }

    /// [`Packet::origin`] (the SEDSnet 9 name, when only reliable packets
    /// carried one).
    #[inline]
    pub fn reliable_origin(&self) -> Option<crate::wire_format::ReliableOrigin> {
        let OriginTag { seq, epoch } = self.origin;
        (epoch != 0 && seq != 0).then_some(crate::wire_format::ReliableOrigin { epoch, seq })
    }

    #[inline]
    pub(crate) fn set_reliable_origin(
        &mut self,
        origin: Option<crate::wire_format::ReliableOrigin>,
    ) {
        self.origin = origin.map_or(OriginTag::default(), |o| OriginTag {
            seq: o.seq,
            epoch: o.epoch,
        });
    }
}

impl Packet {
    #[cfg_attr(not(feature = "std"), inline(never))]
    pub(crate) fn queue_byte_cost_saturated(&self) -> usize {
        #[cfg(feature = "compact-packet-store")]
        let payload = self.payload.byte_cost_saturated();
        #[cfg(not(feature = "compact-packet-store"))]
        let payload = match &self.payload {
            StandardSmallPayload::Heap(a) => {
                size_of::<StandardSmallPayload>().saturating_add(a.len())
            }
            // Generated inline variants contain bounded u8-sized payloads.
            _ => self.payload.byte_cost(),
        };
        size_of::<Self>()
            .saturating_add(self.sender.len())
            .saturating_add(
                self.endpoints
                    .len()
                    .saturating_mul(size_of::<DataEndpoint>()),
            )
            .saturating_add(payload)
    }
}

impl ByteCost for Packet {
    #[cfg(feature = "compact-packet-store")]
    fn park_for_queue(&mut self) -> TelemetryResult<()> {
        self.payload.park_for_queue()
    }
    #[inline]
    fn byte_cost(&self) -> usize {
        self.queue_byte_cost_saturated()
    }
}

/// A consumed packet with separately stored payload. No original full payload or
/// decompressed cache remains. Legacy full-slice APIs are deliberately unavailable.
#[cfg(feature = "compact-packet-store")]
pub struct StoredPacket {
    header: Packet,
    payload: crate::packet_store::StoredBytes,
}
#[cfg(feature = "compact-packet-store")]
impl StoredPacket {
    pub fn data_type(&self) -> DataType {
        self.header.data_type()
    }
    pub fn sender(&self) -> &str {
        self.header.sender()
    }
    pub fn data_size(&self) -> usize {
        self.payload.len()
    }
    pub fn stored_payload_size(&self) -> usize {
        self.payload.stored_len()
    }
    pub fn payload_is_compressed(&self) -> bool {
        self.payload.is_compressed()
    }
    pub fn pin_payload(&self) -> TelemetryResult<crate::packet_store::PinnedBytes> {
        self.payload.pin()
    }
    pub fn read_payload_range(&self, offset: usize, out: &mut [u8]) -> TelemetryResult<()> {
        self.payload.read_range(offset, out)
    }
    #[cfg(feature = "compact-packet-compression")]
    pub fn read_payload_range_bounded(
        &self,
        codec: &mut crate::packet_store::BoundedPacketCodec,
        offset: usize,
        out: &mut [u8],
    ) -> TelemetryResult<()> {
        codec.read_range(&self.payload, offset, out)
    }
    #[cfg(feature = "compact-packet-compression")]
    pub fn read_payload_range_with_codec(
        &self,
        codec: &mut crate::packet_store::PacketCodec,
        offset: usize,
        out: &mut [u8],
        scratch: &mut [u8],
    ) -> TelemetryResult<()> {
        codec.read_range(&self.payload, offset, out, scratch)
    }
}
#[cfg(feature = "compact-packet-store")]
impl Packet {
    pub fn into_stored(
        mut self,
        store: &Arc<crate::packet_store::PacketStore>,
    ) -> TelemetryResult<StoredPacket> {
        let payload = store.store(self.payload())?;
        self.payload = StandardSmallPayload::new(&[]);
        Ok(StoredPacket {
            header: self,
            payload,
        })
    }
    #[cfg(feature = "compact-packet-compression")]
    pub fn into_stored_bounded(
        mut self,
        store: &Arc<crate::packet_store::PacketStore>,
        codec: &mut crate::packet_store::BoundedPacketCodec,
    ) -> TelemetryResult<StoredPacket> {
        let payload = codec.store(store, self.payload())?;
        self.payload = StandardSmallPayload::new(&[]);
        Ok(StoredPacket {
            header: self,
            payload,
        })
    }
    #[cfg(feature = "compact-packet-compression")]
    pub fn into_stored_compressed(
        mut self,
        store: &Arc<crate::packet_store::PacketStore>,
        codec: &mut crate::packet_store::PacketCodec,
        scratch: &mut [u8],
    ) -> TelemetryResult<StoredPacket> {
        let payload = codec.store(store, self.payload(), scratch)?;
        self.payload = StandardSmallPayload::new(&[]);
        Ok(StoredPacket {
            header: self,
            payload,
        })
    }
}

#[cfg(all(test, feature = "std"))]
mod accounting_cost_equivalence;
