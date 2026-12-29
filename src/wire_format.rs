//! Wire-format packing and unpacking of telemetry packets.
//!
//! This module defines the compact v2 wire format used to send and receive
//! [`Packet`]s, along with:
//! - [`pack_packet`] / [`unpack_packet`] for full packets.
//! - [`peek_envelope`] for header-only inspection without touching the payload.
//! - Size helpers like [`header_size_bytes`] and [`packet_wire_size`].
//!
//! The core public type here is [`TelemetryEnvelope`], a lightweight view of
//! the header fields used by `peek_envelope`.

use crate::MessageElement;
use crate::{
    DataEndpoint, TelemetryError, TelemetryResult, config::DataType, is_reliable_type,
    message_meta, packet::Packet,
};

use crate::config::StandardSmallPayload;
use crate::packet::{hash_bytes_u64, sender_address_u32};
#[cfg(feature = "std")]
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::{sync::Arc, vec::Vec};
#[cfg(feature = "std")]
use std::sync::{Mutex, OnceLock};

mod codec;
mod envelope;
mod header;
mod pack;
mod peek;
mod size;
mod unpack;

pub(crate) use self::codec::*;
pub use self::envelope::*;
pub(crate) use self::header::*;
pub use self::pack::*;
pub use self::peek::*;
pub use self::size::*;
pub use self::unpack::*;

/// Lightweight header-only view of a packed [`Packet`].
///
/// Produced by [`peek_envelope`] without allocating or copying the payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetryEnvelope {
    /// Telemetry [`DataType`] discriminant.
    pub ty: DataType,
    /// All endpoints this packet is destined for (set bits in the bitmap).
    pub endpoints: Arc<[DataEndpoint]>,
    /// Sender identity resolved from discovery/config address state.
    pub sender: Arc<str>,
    /// Compact source address carried by the packet header.
    pub source_address: u32,
    /// Timestamp in milliseconds (as stored on the wire).
    pub timestamp_ms: u64,
    /// Network time-base epoch of the timestamp (0 when not carried).
    pub time_epoch: u16,
    /// Inline wire-format payload shape, if present.
    pub wire_shape: Option<MessageElement>,
    /// Frozen destination sender hashes, if present.
    pub target_senders: Arc<[u64]>,
}

/// Reliable header included for data types marked `reliable` in the schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReliableHeader {
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
}

/// Where an application frame was first sent: its originating router's boot
/// epoch and that router's origin sequence number (one counter per router,
/// shared by every type, destination and reliability class it originates).
/// Every application frame carries one (see the frame layout below), kept
/// unchanged across hops, relays, retransmits, end-to-end replays, bundles,
/// FEC recovery and multipath copies, so a receiver recognises every later
/// copy of a frame it accepted (see `Router` anti-replay windows). Not part of
/// the packet ID.
///
/// The name predates best-effort origins (SEDSnet 9 stamped reliable frames
/// only); [`FrameOrigin`] is the same type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReliableOrigin {
    /// Nonzero; chosen when the originating router starts.
    pub epoch: u16,
    /// Nonzero; the next value after 65535 is 1. Receivers compare
    /// sequences with serial-number arithmetic (a copy is never 32768 of
    /// its source's frames late).
    pub seq: u16,
}

/// The origin of an application frame (see [`ReliableOrigin`]).
pub type FrameOrigin = ReliableOrigin;

/// Highest built-in control type ID (reliable receipts, time sync, discovery,
/// managed variables, P2P). Frames of these types carry no origin field;
/// every other type (application types and `TelemetryError`, ID 0) does.
pub(crate) const LAST_CONTROL_TYPE_ID: u32 = 18;

/// Whether frames of wire type `ty` carry the origin field (every type but
/// the built-in control types 1..=18). A function of the type ID alone, so
/// every node parses it the same way whatever its schema or features.
#[inline(always)]
pub(crate) const fn type_carries_origin(ty: u32) -> bool {
    ty == 0 || ty > LAST_CONTROL_TYPE_ID
}

/// Reliable header flag: frame is ACK-only control (no payload).
pub const RELIABLE_FLAG_ACK_ONLY: u8 = 0x01;

/// Reliable header flag: frame is reliable but unordered (ACK/retransmit without ordering).
pub const RELIABLE_FLAG_UNORDERED: u8 = 0x02;

/// Reliable header flag: frame is unsequenced best-effort (no ordering/ack).
pub const RELIABLE_FLAG_UNSEQUENCED: u8 = 0x80;

/// Size of the legacy fixed-form reliable header (flags, u32 seq, u32 ack).
///
/// SEDSnet 7 always writes the compact form (a flags byte plus the ULEB128
/// sequence and ACK when nonzero); this constant remains for API
/// compatibility and bounds that form for sequence/ACK values below 2^28.
pub const RELIABLE_HEADER_BYTES: usize = 1 + 4 + 4;
/// Fixed size of the CRC32 trailer on the wire.
pub const CRC32_BYTES: usize = 4;

// Canonical frame layout (SEDSnet 10):
//
//   [FLAGS: u8]
//       0x01 payload compressed            (logical size field present)
//       0x02 reliable header present
//       0x04 wire contract present         (inline shape / frozen targets)
//       0x08 packet nonce present
//       0x10 E2E-sealed payload            (logical size field present)
//       0x60 endpoint encoding:
//            0x00 schema default, 0x20 exactly one ID, 0x40 counted list;
//            0x60 never starts a canonical frame (side-transport markers)
//       0x80 time-base epoch present
//   VARINT(type)
//   VARINT(source address)
//   [VARINT(time epoch)]                   1..=65534, flag 0x80
//   [VARINT(endpoint count)]               encoding 0x40
//   [VARINT(endpoint ID)...]               encodings 0x20 / 0x40, sorted, unique
//   [VARINT(contract length), CONTRACT]    flag 0x04
//   VARINT(timestamp ms)
//   [VARINT(logical payload size)]         flags 0x01 / 0x10
//   [VARINT(nonce)]                        flag 0x08
//   [RELIABLE HEADER]                      flag 0x02 or the contract declares it:
//       [FLAGS: u8] 0x01 ACK-only, 0x02 unordered, 0x80 unsequenced,
//                   0x04 hop seq present, 0x08 ACK present
//       [VARINT(hop seq)] [VARINT(ack)]
//   [ORIGIN]                               every type but 1..=18, not ACK-only:
//       [epoch: u16 LE] [seq: u16 LE, only when the epoch is nonzero]
//       (epoch 0: no origin, a frame no router has stamped)
//   PAYLOAD                                runs to the CRC
//   CRC32 (LE)                             over every prior byte
//
// Everything before the timestamp is the frame's static header: it is equal
// for every packet of one stream, which side-transport templates and bundles
// rely on. The timestamp and the fields after it change per packet; the
// origin directly precedes the payload, so a frame without a reliable header
// carries it in the bytes that follow its per-packet varints.
const FLAG_COMPRESSED_PAYLOAD: u8 = 0x01;
const FLAG_RELIABLE_HEADER_PRESENT: u8 = 0x02;
const FLAG_WIRE_CONTRACT: u8 = 0x04;
const FLAG_PACKET_NONCE: u8 = 0x08;
const FLAG_E2E_ENCRYPTED_PAYLOAD: u8 = 0x10;
const FLAG_ENDPOINTS_MASK: u8 = 0x60;
const ENDPOINTS_ONE: u8 = 0x20;
const ENDPOINTS_LIST: u8 = 0x40;
const FLAG_TIME_EPOCH: u8 = 0x80;
/// Flags whose payload is preceded by an explicit logical size.
const FLAGS_SIZED_PAYLOAD: u8 = FLAG_COMPRESSED_PAYLOAD | FLAG_E2E_ENCRYPTED_PAYLOAD;
/// A first byte with both endpoint-encoding bits set is never a canonical
/// frame; side transports use these values for their own frame kinds.
pub(crate) const NON_CANONICAL_MARKER: u8 = 0x60;
/// Whether `first` (a frame's first byte) marks a side-transport frame.
#[inline]
pub(crate) fn is_marker_byte(first: u8) -> bool {
    first & NON_CANONICAL_MARKER == NON_CANONICAL_MARKER
}
const CONTRACT_FLAG_TARGETS: u8 = 0x01;
const CONTRACT_FLAG_SHAPE: u8 = 0x02;
const CONTRACT_FLAG_RELIABLE_HEADER: u8 = 0x04;
const RELIABLE_WIRE_FLAG_SEQ_PRESENT: u8 = 0x04;
const RELIABLE_WIRE_FLAG_ACK_PRESENT: u8 = 0x08;
const RELIABLE_PUBLIC_FLAGS_MASK: u8 =
    RELIABLE_FLAG_ACK_ONLY | RELIABLE_FLAG_UNORDERED | RELIABLE_FLAG_UNSEQUENCED;
const E2E_NONCE_LEN: usize = 12;
const E2E_TAG_CAP: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
struct WireContract {
    shape: Option<MessageElement>,
    target_senders: Option<Arc<[u64]>>,
}

/// Writes a frame header into a stack buffer when its computed size fits,
/// else into a `Vec` reserved for that size. A header that outgrows the
/// stack buffer moves to a `Vec` and continues, as a plain `Vec` would.
pub(crate) struct HeaderWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
    spill: Option<Vec<u8>>,
}

impl<'a> HeaderWriter<'a> {
    fn new(stack: &'a mut [u8], capacity: usize) -> Self {
        Self {
            spill: (capacity > stack.len()).then(|| Vec::with_capacity(capacity)),
            buf: stack,
            len: 0,
        }
    }
    fn written(&self) -> &[u8] {
        self.spill.as_deref().unwrap_or(&self.buf[..self.len])
    }
    /// `written().len()`, inlined (the per-packet pack path asks twice).
    #[inline]
    fn written_len(&self) -> usize {
        self.spill.as_ref().map_or(self.len, Vec::len)
    }
    #[cold]
    #[inline(never)]
    fn spill(&mut self, bytes: &[u8]) {
        let mut spill = Vec::with_capacity((self.len + bytes.len()) * 2);
        spill.extend_from_slice(&self.buf[..self.len]);
        spill.extend_from_slice(bytes);
        self.spill = Some(spill);
    }
    #[inline]
    fn push(&mut self, byte: u8) {
        match (&mut self.spill, self.buf.get_mut(self.len)) {
            (None, Some(slot)) => {
                *slot = byte;
                self.len += 1;
            }
            (Some(spill), _) => spill.push(byte),
            (None, None) => self.spill(&[byte]),
        }
    }
    #[inline]
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        if let Some(spill) = &mut self.spill {
            spill.extend_from_slice(bytes);
        } else if let Some(slots) = self.buf.get_mut(self.len..self.len + bytes.len()) {
            slots.copy_from_slice(bytes);
            self.len += bytes.len();
        } else {
            self.spill(bytes);
        }
    }
}

/// Encode a `u64` as ULEB128 and append it to `out`.
#[inline]
fn write_uleb128(mut v: u64, out: &mut HeaderWriter<'_>) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

/// Decode a ULEB128-encoded `u64` from the given reader.
#[inline]
fn read_uleb128(r: &mut ByteReader) -> Result<u64, TelemetryError> {
    crate::varint::read_u64(r.buf, &mut r.off)
}

/// Compute the encoded length (in bytes) of a ULEB128-encoded `u64`.
#[inline]
pub(crate) fn uleb128_size(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

#[cfg(test)]
mod endpoint_decode_tests;

#[cfg(test)]
mod bootstrap_compression_tests;

#[cfg(test)]
mod hostile_length_tests;
