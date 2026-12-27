//! Shared wire codec for router and relay side transports.
//!
//! A side frame is either a canonical frame or a side-transport frame. The
//! first byte tells them apart: a canonical frame never has both
//! endpoint-encoding bits (`0x60`) set in its flags byte, so every first byte
//! with those bits set is a side-transport kind:
//!
//! ```text
//! 0x60          FULL     template id+generation | base delta | canonical data | CRC32
//! 0x61          CHUNK    transfer id u16 LE | position | chunk bytes | CRC32
//! 0x62/63/66/67 BUNDLE   see `wire_bundle`
//! 0x68          REPAIR   FEC repair: block | k | r,j | tags | parity | CRC32 (see `fec`)
//! 0x69          PIECE    split FEC repair: block | k | r,j | offset | [length] | slice | CRC32
//! 0x6A          BATCH    delta batch (feature `batch-delta`, prototype), see `wire_bundle::batch`
//! 0x70..=0x73   COMPACT  template id+generation | ts delta | [size] | [nonce] | payload | CRC32
//! ```
//!
//! FEC repairs are consumed before side decoding (a build without the `fec`
//! feature drops them as unknown kinds).
//!
//! Integrity: every frame a side emits ends in a CRC32 of all its own prior
//! bytes, so any hop (including a relay that keeps no SEDSnet state) can
//! check it, and SEDSnet checks it before using any byte. A COMPACT frame
//! also names its template's generation (three bits beside the template id):
//! a FULL frame that redefines an id, or moves its base timestamp, starts a
//! new generation, so a receiver holding a stale template or base (a lost
//! FULL frame) drops the compact frame instead of misreading it. A chunk's
//! CRC32 covers the chunk, and the reassembled frame is checked again.
//! First bytes `0xE0..=0xFF` are never used by SEDSnet (link layers may use
//! them as their own markers).

use crate::OrdMap;
use crate::crc32::Crc32 as Crc32Hasher;
use crate::{DataType, TelemetryError, TelemetryResult, packet::hash_bytes_u64, wire_format};
use alloc::{sync::Arc, vec::Vec};

mod assembly;
mod frame;
mod template;
mod tx_progress;

pub(crate) use self::assembly::*;
pub(crate) use self::frame::*;
pub(crate) use self::template::*;
pub(crate) use self::tx_progress::*;

const SIDE_TX_PROGRESS_TIMEOUT_MS: u64 = 2000;
/// Template definition: a canonical frame plus its template id.
pub(crate) const SIDE_TRANSPORT_KIND_FULL: u8 = 0x60;
/// Fragment of a larger side frame.
pub(crate) const SIDE_TRANSPORT_KIND_CHUNK: u8 = 0x61;
/// Compact frame base value; bits 0x01 (compressed) and 0x02 (nonce) vary.
pub(crate) const SIDE_TRANSPORT_KIND_COMPACT: u8 = 0x70;
pub(crate) const SIDE_TRANSPORT_COMPACT_COMPRESSED: u8 = 0x01;
pub(crate) const SIDE_TRANSPORT_COMPACT_NONCE: u8 = 0x02;
pub(crate) const SIDE_TRANSPORT_FLAG_PAYLOAD_COMPRESSED: u8 = 0x01;
pub(crate) const SIDE_TRANSPORT_FLAG_PACKET_NONCE: u8 = 0x08;
/// Canonical flags carrying an explicit logical payload size.
const SIDE_TRANSPORT_FLAGS_SIZED: u8 = 0x11;
/// Chunk bytes besides the ULEB128 position: kind, a 16-bit transfer id and
/// the chunk's CRC32.
pub(crate) const SIDE_TRANSPORT_CHUNK_FIXED_BYTES: usize = 1 + 2 + wire_format::CRC32_BYTES;
/// Smallest chunk overhead (a one-byte position, up to 15 chunks).
pub(crate) const SIDE_TRANSPORT_CHUNK_OVERHEAD: usize = SIDE_TRANSPORT_CHUNK_FIXED_BYTES + 1;
/// A template's base timestamp moves (with a FULL frame) once a compact
/// delta would no longer fit three ULEB128 bytes (about 17 minutes).
pub(crate) const SIDE_TRANSPORT_MAX_TS_DELTA: u64 = (1 << 21) - 1;
/// Bits of the template generation beside the template id.
pub(crate) const TEMPLATE_GEN_BITS: u32 = 3;
pub(crate) const TEMPLATE_GEN_MASK: u8 = (1 << TEMPLATE_GEN_BITS) - 1;

/// A template's base timestamp and generation, as the side state keeps them.
#[inline]
pub(crate) fn pack_template_base(base: u64, generation: u8) -> u64 {
    (base << TEMPLATE_GEN_BITS) | u64::from(generation & TEMPLATE_GEN_MASK)
}

#[inline]
pub(crate) fn unpack_template_base(packed: u64) -> (u64, u8) {
    (
        packed >> TEMPLATE_GEN_BITS,
        (packed as u8) & TEMPLATE_GEN_MASK,
    )
}

/// The kind of a side frame's first byte: a side-transport kind, or `None`
/// for a canonical frame.
#[inline]
pub(crate) fn side_frame_kind(bytes: &[u8]) -> Option<u8> {
    let first = *bytes.first()?;
    if !wire_format::is_marker_byte(first) {
        return None;
    }
    Some(if first & 0xFC == SIDE_TRANSPORT_KIND_COMPACT {
        SIDE_TRANSPORT_KIND_COMPACT
    } else {
        first
    })
}

#[inline]
pub(crate) fn zigzag(delta: i64) -> u64 {
    ((delta << 1) ^ (delta >> 63)) as u64
}

#[inline]
pub(crate) fn unzigzag(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

#[inline]
fn chunk_triangle(n: u64) -> u64 {
    n * (n + 1) / 2
}

/// One ULEB128 value names both a chunk's index and the transfer's chunk
/// count: `total * (total - 1) / 2 + index`. Up to 15 chunks fit one byte;
/// below 23171 chunks the value is never longer than two separate ULEB128
/// fields would be.
#[inline]
pub(crate) fn chunk_position(index: u16, total: u16) -> u64 {
    chunk_triangle(u64::from(total) - 1) + u64::from(index)
}

/// Inverse of [`chunk_position`]: `(index, total)`, or `None` when the value
/// names more than 65535 chunks.
pub(crate) fn decode_chunk_position(position: u64) -> Option<(u16, u16)> {
    // Largest n with T(n) <= position, n + 1 being the chunk count.
    let (mut lo, mut hi) = (0u64, u64::from(u16::MAX) - 1);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if chunk_triangle(mid) <= position {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let index = position - chunk_triangle(lo);
    let total = lo + 1;
    (index < total).then_some((index as u16, total as u16))
}

/// `(transfer id, index, total, header bytes)` of a chunk body (the kind
/// byte and CRC32 already removed and checked).
pub(crate) fn parse_chunk_header(body: &[u8]) -> TelemetryResult<(u32, u16, u16, usize)> {
    const SHORT: TelemetryError = TelemetryError::Unpack("short side chunk frame");
    if body.len() < 4 {
        return Err(SHORT);
    }
    let transfer = u32::from(u16::from_le_bytes([body[0], body[1]]));
    let mut off = 2;
    let position = read_uleb128_local(body, &mut off).map_err(|_| SHORT)?;
    let (index, total) = decode_chunk_position(position)
        .ok_or(TelemetryError::Unpack("invalid side chunk index"))?;
    if off == body.len() {
        return Err(TelemetryError::Unpack("invalid side chunk index"));
    }
    Ok((transfer, index, total, off))
}

/// The body of a chunk frame (after its kind byte, before its CRC32), when
/// its CRC32 is intact.
pub(crate) fn checked_chunk_body(frame: &[u8]) -> TelemetryResult<&[u8]> {
    if frame.first() != Some(&SIDE_TRANSPORT_KIND_CHUNK)
        || frame.len() < 1 + wire_format::CRC32_BYTES + 4
    {
        return Err(TelemetryError::Unpack("short side chunk frame"));
    }
    let data_len = frame.len() - wire_format::CRC32_BYTES;
    if crc32_bytes(&frame[..data_len]).to_le_bytes() != frame[data_len..] {
        return Err(TelemetryError::Unpack("side chunk crc32 mismatch"));
    }
    Ok(&frame[1..data_len])
}

/// Payload bytes per chunk and chunk count for a `len`-byte frame split into
/// frames of at most `max_frame_bytes`.
pub(crate) fn chunk_layout(len: usize, max_frame_bytes: usize) -> TelemetryResult<(usize, u16)> {
    for position_bytes in 1..=5 {
        let overhead = SIDE_TRANSPORT_CHUNK_FIXED_BYTES + position_bytes;
        if max_frame_bytes <= overhead {
            return Err(TelemetryError::BadArg);
        }
        let budget = max_frame_bytes - overhead;
        let total = u16::try_from(len.div_ceil(budget).max(1))
            .map_err(|_| TelemetryError::PacketTooLarge("too many chunks"))?;
        if uleb128_len(chunk_position(total - 1, total)) <= position_bytes {
            return Ok((budget, total));
        }
    }
    Err(TelemetryError::PacketTooLarge("too many chunks"))
}

/// Bytes the chunk headers of a `total`-chunk transfer add on the wire.
pub(crate) fn chunk_wire_overhead(total: u16) -> usize {
    (0..total)
        .map(|index| SIDE_TRANSPORT_CHUNK_FIXED_BYTES + uleb128_len(chunk_position(index, total)))
        .sum()
}

#[inline]
fn uleb128_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// A chunk frame (tests build fragments by hand).
#[cfg(test)]
pub(crate) fn test_chunk_frame(transfer: u32, index: u16, total: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![SIDE_TRANSPORT_KIND_CHUNK];
    frame.extend_from_slice(&(transfer as u16).to_le_bytes());
    write_uleb128_local(chunk_position(index, total), &mut frame);
    frame.extend_from_slice(payload);
    let crc = crc32_bytes(&frame);
    frame.extend_from_slice(&crc.to_le_bytes());
    frame
}

/// Tests that wrapped frames by hand: a whole canonical frame stays bare (a
/// side without templates sends it so); otherwise the body is a one-byte
/// template id followed by a frame, built as a FULL frame.
#[cfg(test)]
pub(crate) fn wrap_side_transport_frame(kind: u8, body: &[u8]) -> crate::SharedBytes {
    assert_eq!(
        kind, SIDE_TRANSPORT_KIND_FULL,
        "only FULL frames are built from a body"
    );
    if wire_format::verify_frame_crc(body).is_ok() && !wire_format::is_marker_byte(body[0]) {
        return crate::shared_bytes::convert(Arc::<[u8]>::from(body));
    }
    encode_full_frame(&body[1..], u32::from(body[0]), 0, 0)
}

/// A COMPACT frame for canonical `raw` under template `id` with base `base`.
#[cfg(test)]
pub(crate) fn test_compact_frame(raw: &[u8], id: u32, base: u64) -> crate::SharedBytes {
    let parts = extract_side_header_template_view(raw).expect("templated frame");
    let head = compact_frame_head(&parts, id, 0, base);
    crate::shared_bytes::convert(frame_with_crc_from_parts(&[head.as_slice(), parts.payload]))
}

/// `(transfer, index, total, payload)` of a chunk frame.
#[cfg(test)]
pub(crate) fn test_parse_chunk_frame(frame: &[u8]) -> Option<(u32, u16, u16, &[u8])> {
    if frame.first() != Some(&SIDE_TRANSPORT_KIND_CHUNK) {
        return None;
    }
    let body = &frame[1..frame.len() - wire_format::CRC32_BYTES];
    let (transfer, index, total, header) = parse_chunk_header(body).ok()?;
    Some((transfer, index, total, &body[header..]))
}

/// The 16-bit transfer id of a chunked frame: a stable content id, including
/// the sender, never zero.
fn chunk_transfer_id(hash: u64) -> [u8; 2] {
    let folded = (hash >> 48) ^ (hash >> 32) ^ (hash >> 16) ^ hash;
    (folded as u16).max(1).to_le_bytes()
}

#[cfg(test)]
mod streamed_chunk_tests;

#[cfg(test)]
mod template_storage_tests;

#[cfg(all(test, feature = "std"))]
mod template_codec_tests;

#[cfg(all(test, feature = "std"))]
mod incremental_chunk_cache_tests;

#[cfg(test)]
mod expiry_chunk_cache_tests;

#[cfg(all(test, feature = "std"))]
mod chunk_slot_tests;
