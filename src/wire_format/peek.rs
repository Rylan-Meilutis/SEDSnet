//! Header-only peeks, target sender sets and in-place header rewrites.

use super::*;

/// The packet ID hash: exactly as `Packet::packet_id()` computes it.
pub(super) fn packet_identity_hash(
    envelope: &RoutingEnvelope<'_>,
    nonce: u16,
    dsz: usize,
    payload: &[u8],
) -> u64 {
    let mut h: u64 = 0x9E37_79B9_7F4A_7C15;

    // Compact source address.
    h = hash_bytes_u64(h, &envelope.source_address.to_le_bytes());

    // Stable numeric identity is independent of when schema names are learned.
    h = hash_bytes_u64(h, &envelope.ty.0.to_le_bytes());

    // Endpoints as string bytes, in ascending discriminant order.
    for ep in envelope.endpoints() {
        h = hash_bytes_u64(h, &ep.0.to_le_bytes());
    }

    // Timestamp + data_size as bytes
    h = hash_bytes_u64(h, &envelope.timestamp_ms.to_le_bytes());
    h = hash_bytes_u64(h, &nonce.to_le_bytes());
    h = hash_bytes_u64(h, &(dsz as u64).to_le_bytes());
    if envelope.time_epoch != 0 {
        h = hash_bytes_u64(h, &envelope.time_epoch.to_le_bytes());
    }

    // Payload bytes (logical payload)
    hash_bytes_u64(h, payload)
}

/// Type and source address from the first bytes of a frame, without
/// validating the rest of it.
fn prefix_type_and_source(buf: &[u8]) -> Option<(u32, u32)> {
    let mut reader = ByteReader::new(buf);
    if is_marker_byte(reader.read_bytes(1).ok()?[0]) {
        return None;
    }
    let ty = data_type_id_from_wire(read_uleb128(&mut reader).ok()?).ok()?;
    let source = u32::try_from(read_uleb128(&mut reader).ok()?).ok()?;
    Some((ty, source))
}

/// Whether a canonical frame carries an E2E-sealed payload. Forwarding such a
/// frame unchanged needs no local cryptography.
#[inline]
pub(crate) fn frame_is_sealed(buf: &[u8]) -> bool {
    buf.first()
        .is_some_and(|&flags| !is_marker_byte(flags) && flags & FLAG_E2E_ENCRYPTED_PAYLOAD != 0)
}

/// Read only the bounded type prefix for queue scheduling. This is deliberately
/// not frame validation: ingress verifies the CRC and dispatch the envelope.
/// Scanning an RX queue must not checksum every retained payload on each pass.
pub(crate) fn scheduling_type(buf: &[u8]) -> Option<DataType> {
    let mut reader = ByteReader::new(buf.get(..buf.len().min(12))?);
    if is_marker_byte(reader.read_bytes(1).ok()?[0]) {
        return None;
    }
    let id = data_type_id_from_wire(read_uleb128(&mut reader).ok()?).ok()?;
    // Scheduling reads identity, not registry membership. Dynamic/frozen wire
    // contracts may precede their schema, and authoritative parsing follows.
    // Avoid a redundant schema lookup for every retained queue item.
    Some(DataType(id))
}

/// Identify only a schema sender in a retained first chunk of a canonical
/// frame. This borrowed prefix inspection neither validates a complete
/// canonical CRC nor admits a packet, route, or schema.
pub(crate) fn chunked_schema_source(prefix: &[u8]) -> Option<u32> {
    let (ty, source) = prefix_type_and_source(prefix)?;
    (ty == DataType::DiscoverySchema.as_u32()).then_some(source)
}

pub(crate) fn peek_routing_envelope(buf: &[u8]) -> TelemetryResult<RoutingEnvelope<'_>> {
    Ok(routing_parts(verify_crc32(buf)?)?.0)
}

/// [`peek_routing_envelope`] for an admitted frame (CRC already verified).
pub(crate) fn peek_routing_envelope_unchecked(buf: &[u8]) -> TelemetryResult<RoutingEnvelope<'_>> {
    Ok(routing_parts(admitted_data(buf)?)?.0)
}

/// Decode the header/envelope and optional reliable header without touching the payload.
pub struct TelemetryFrameInfo {
    pub envelope: TelemetryEnvelope,
    pub reliable: Option<ReliableHeader>,
}

impl TelemetryFrameInfo {
    #[inline]
    /// Returns `true` when the frame carries only a reliable-delivery acknowledgment.
    pub fn ack_only(&self) -> bool {
        self.reliable
            .map(|h| (h.flags & RELIABLE_FLAG_ACK_ONLY) != 0)
            .unwrap_or(false)
    }
}

/// Borrow frozen target hashes from a Packet or its little-endian wire header.
/// Membership never allocates an owner array or changes the frozen cohort.
#[derive(Clone, Copy)]
pub(crate) enum TargetSenderSet<'a> {
    Hashes(&'a [u64]),
    Encoded(&'a [u8]),
}
impl<'a> TargetSenderSet<'a> {
    pub(crate) fn skip(self, count: usize) -> Self {
        match self {
            Self::Hashes(v) => Self::Hashes(v.get(count..).unwrap_or(&[])),
            Self::Encoded(v) => Self::Encoded(v.get(count.saturating_mul(8)..).unwrap_or(&[])),
        }
    }
    pub(crate) fn iter(self) -> impl Iterator<Item = u64> + 'a {
        let (hashes, encoded) = match self {
            Self::Hashes(v) => (v, &[][..]),
            Self::Encoded(v) => (&[][..], v),
        };
        hashes.iter().copied().chain(
            encoded
                .as_chunks::<8>()
                .0
                .iter()
                .map(|v| u64::from_le_bytes(*v)),
        )
    }
    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::Hashes(v) => v.is_empty(),
            Self::Encoded(v) => v.is_empty(),
        }
    }
    pub(crate) fn contains(&self, target: u64) -> bool {
        match self {
            Self::Hashes(v) => v.contains(&target),
            Self::Encoded(v) => v
                .as_chunks::<8>()
                .0
                .iter()
                .any(|bytes| u64::from_le_bytes(*bytes) == target),
        }
    }
}
impl<'a> RoutingEnvelope<'a> {
    pub(crate) fn target_sender_set(&self) -> TargetSenderSet<'a> {
        TargetSenderSet::Encoded(self.targets)
    }
}

pub(crate) struct RoutingFrameInfo<'a> {
    pub envelope: RoutingEnvelope<'a>,
    pub reliable: Option<ReliableHeader>,
    /// The reliable header ends with an origin (`RoutingFrameInfo::origin`).
    pub(super) has_origin: bool,
    pub empty_payload: bool,
    /// Where the payload starts (after the envelope and any reliable header).
    pub(super) payload_offset: usize,
    pub(super) nonce: u16,
}
impl RoutingFrameInfo<'_> {
    /// The origin of `frame` (the bytes this info was peeked from).
    #[inline]
    pub fn origin(&self, frame: &[u8]) -> Option<ReliableOrigin> {
        if self.has_origin {
            origin_before(frame, self.payload_offset)
        } else {
            None
        }
    }
    pub fn ack_only(&self) -> bool {
        self.reliable
            .is_some_and(|header| header.flags & RELIABLE_FLAG_ACK_ONLY != 0)
    }
}

fn frame_info_from_parts<'a>(
    data: &'a [u8],
    envelope: RoutingEnvelope<'a>,
    header: &FrameHeader<'a>,
) -> RoutingFrameInfo<'a> {
    RoutingFrameInfo {
        envelope,
        reliable: header.reliable,
        has_origin: header.has_origin,
        empty_payload: header.size.unwrap_or(0) == 0 && data.len() == header.payload_off,
        payload_offset: header.payload_off,
        nonce: header.nonce,
    }
}

/// Borrow an uncompressed discovery payload without owning its envelope or bytes.
/// Sequenced, piggyback-ACK, compressed, targeted and encrypted frames retain normal processing.
/// The frame must be admitted: its CRC was verified at router ingress.
pub(crate) fn peek_plain_discovery_payload_unchecked(
    buf: &[u8],
    expected: DataType,
) -> TelemetryResult<Option<(u32, &[u8])>> {
    // Ordinary telemetry pays only this type peek. Its normal decode path
    // remains responsible for complete frame validation.
    if prefix_type_and_source(buf).is_none_or(|(ty, _)| ty != expected.as_u32()) {
        return Ok(None);
    }
    let data = admitted_data(buf)?;
    let (envelope, header) = routing_parts(data)?;
    if envelope.ty != expected
        || header.flags & FLAGS_SIZED_PAYLOAD != 0
        || envelope.target_senders().len() != 0
        || envelope
            .wire_shape
            .is_some_and(|shape| shape != crate::message_meta(expected).element)
    {
        return Ok(None);
    }
    if let Some(reliable) = header.reliable {
        // Only the normal unsequenced broadcast snapshot is a no-op. A
        // sequenced snapshot or piggyback ACK still needs reliable processing.
        if reliable.flags != RELIABLE_FLAG_UNSEQUENCED || reliable.seq != 0 || reliable.ack != 0 {
            return Ok(None);
        }
    }
    Ok(Some((envelope.source_address, &data[header.payload_off..])))
}

/// Fully validate a replaceable plaintext sample without owning its payload.
/// Contract/codec/reliable frames never enter freshness coalescing.
#[cfg(feature = "latest-value-egress")]
/// Latest-value candidates are router-held frames, verified at ingress.
pub(crate) fn peek_latest_plain_frame_info(buf: &[u8]) -> TelemetryResult<RoutingFrameInfo<'_>> {
    if buf.first().is_none_or(|flags| {
        flags & (FLAGS_SIZED_PAYLOAD | FLAG_RELIABLE_HEADER_PRESENT) != 0 || is_marker_byte(*flags)
    }) {
        return Err(TelemetryError::BadArg);
    }
    let data = admitted_data(buf)?;
    let (envelope, header) = routing_parts(data)?;
    // A shape or frozen targets are delivery obligations.
    if envelope.has_reliable_header
        || envelope.wire_shape.is_some()
        || !envelope.targets.is_empty()
        || envelope.endpoints().next().is_none()
    {
        return Err(TelemetryError::BadArg);
    }
    let meta =
        crate::config::try_get_message_meta(envelope.ty).ok_or(TelemetryError::InvalidType)?;
    Packet::validate_payload_against_element(meta.element, &data[header.payload_off..])?;
    Ok(frame_info_from_parts(data, envelope, &header))
}

/// Verifying variant, for tests that inspect raw frames. The router itself
/// verifies at ingress and then uses [`peek_routing_frame_info_unchecked`].
#[cfg(test)]
pub(crate) fn peek_routing_frame_info(buf: &[u8]) -> TelemetryResult<RoutingFrameInfo<'_>> {
    routing_frame_info(verify_crc32(buf)?)
}

/// [`peek_routing_frame_info`] for an admitted frame (CRC already verified).
pub(crate) fn peek_routing_frame_info_unchecked(
    buf: &[u8],
) -> TelemetryResult<RoutingFrameInfo<'_>> {
    routing_frame_info(admitted_data(buf)?)
}

fn routing_frame_info(data: &[u8]) -> TelemetryResult<RoutingFrameInfo<'_>> {
    let (envelope, header) = routing_parts(data)?;
    Ok(frame_info_from_parts(data, envelope, &header))
}

pub(crate) fn peek_frame_info_inner(data: &[u8]) -> TelemetryResult<TelemetryFrameInfo> {
    let (envelope, header) = routing_parts(data)?;
    Ok(TelemetryFrameInfo {
        envelope: envelope.into_owned(),
        reliable: header.reliable,
    })
}

/// Peek the envelope plus reliable header (if present) without decoding payload bytes.
///
/// This is the primary router/relay fast path for reliable-layer decisions on
/// packed traffic. It still validates the frame CRC before exposing any
/// information.
pub fn peek_frame_info(buf: &[u8]) -> TelemetryResult<TelemetryFrameInfo> {
    let data = verify_crc32(buf)?;
    peek_frame_info_inner(data)
}

/// Peek the envelope plus reliable header (if present) without validating CRC32.
///
/// This is intended only for internal call sites that have already validated
/// frame integrity or intentionally want best-effort inspection of partially
/// trusted bytes.
pub fn peek_frame_info_unchecked(buf: &[u8]) -> TelemetryResult<TelemetryFrameInfo> {
    let (data, _crc) = split_crc32(buf)?;
    peek_frame_info_inner(data)
}

/// Locate the reliable-header byte offset within a packed frame.
///
/// The offset is computed after walking the static header and the per-packet
/// fields. This matters because the contract can explicitly state that a
/// reliable header is present even if the current runtime schema no longer
/// marks the type as reliable.
///
/// # Parameters
/// - `buf`: Packed frame bytes, including the CRC32 trailer.
///
/// # Returns
/// - `Ok(Some(offset))` when a reliable header is present.
/// - `Ok(None)` when the frame carries no reliable header.
/// - `Err(TelemetryError)` when the frame is malformed.
#[cfg(feature = "std")]
pub fn reliable_header_offset(buf: &[u8]) -> TelemetryResult<Option<usize>> {
    Ok(reliable_header_span(buf)?.map(|(off, _, _, _)| off))
}

/// A frame's reliable header: offset, encoded length, header and origin.
pub(crate) type ReliableSpan = (usize, usize, ReliableHeader, Option<ReliableOrigin>);

pub(crate) fn reliable_header_span(buf: &[u8]) -> TelemetryResult<Option<ReliableSpan>> {
    if buf.len() < CRC32_BYTES + 1 {
        return Err(TelemetryError::Unpack("short prelude"));
    }
    let header = parse_frame_header(&buf[..buf.len() - CRC32_BYTES])?;
    Ok(header.reliable.map(|hdr| {
        (
            header.reliable_off,
            header.payload_off - header.reliable_off,
            hdr,
            header.origin(&buf[..buf.len() - CRC32_BYTES]),
        )
    }))
}

/// Rewrite the reliable header in-place and refresh the frame CRC32.
///
/// This avoids reserializing the entire packet when reliable transport code
/// only needs to change sequence/ACK state in an already-built frame. The
/// frame's origin ([`ReliableOrigin`]), if any, is kept.
///
/// # Parameters
/// - `buf`: Mutable packed frame bytes.
/// - `flags`: Replacement reliable-header flags byte.
/// - `seq`: Replacement sequence number.
/// - `ack`: Replacement cumulative ACK value.
///
/// # Returns
/// - `Ok(true)` if the frame carried a reliable header and it was rewritten.
/// - `Ok(false)` if no reliable header is present.
/// - `Err(TelemetryError)` if the frame is malformed or the new header has a
///   different encoded size (use an owned rewrite then).
pub fn rewrite_reliable_header(
    buf: &mut [u8],
    flags: u8,
    seq: u32,
    ack: u32,
) -> TelemetryResult<bool> {
    let Some((off, old_len, _, origin)) = reliable_header_span(buf)? else {
        return Ok(false);
    };
    let hdr = ReliableHeader { flags, seq, ack };
    if reliable_wire_size(hdr, origin) != old_len {
        return Err(TelemetryError::Unpack(
            "reliable header rewrite changes wire size",
        ));
    }
    let data_len = buf.len() - CRC32_BYTES;
    let mut scratch = [0u8; 24];
    let mut encoded = HeaderWriter::new(&mut scratch, old_len);
    write_reliable_header_encoded(hdr, origin, &mut encoded);
    buf[off..off + old_len].copy_from_slice(encoded.written());
    let crc = crc32_bytes(&buf[..data_len]);
    buf[data_len..data_len + CRC32_BYTES].copy_from_slice(&crc.to_le_bytes());
    Ok(true)
}

/// `buf` with `origin` added to its reliable header (CRC refreshed); `None`
/// when it has no reliable header.
pub(crate) fn with_reliable_origin(
    buf: &[u8],
    origin: ReliableOrigin,
) -> TelemetryResult<Option<Arc<[u8]>>> {
    let Some((off, old_len, hdr, _)) = reliable_header_span(buf)? else {
        return Ok(None);
    };
    let data_len = buf.len() - CRC32_BYTES;
    let mut scratch = [0u8; 24];
    let mut encoded = HeaderWriter::new(&mut scratch, reliable_wire_size(hdr, Some(origin)));
    write_reliable_header_encoded(hdr, Some(origin), &mut encoded);
    Ok(Some(join_frame_parts_with_crc(&[
        &buf[..off],
        encoded.written(),
        &buf[off + old_len..data_len],
    ])))
}

pub(crate) fn rewrite_reliable_header_owned(
    buf: &[u8],
    flags: u8,
    seq: u32,
    ack: u32,
) -> TelemetryResult<Option<Arc<[u8]>>> {
    let Some((off, old_len, _, origin)) = reliable_header_span(buf)? else {
        return Ok(None);
    };
    let data_len = buf.len() - CRC32_BYTES;
    let hdr = ReliableHeader { flags, seq, ack };
    let mut scratch = [0u8; 24];
    let mut encoded = HeaderWriter::new(&mut scratch, reliable_wire_size(hdr, origin));
    write_reliable_header_encoded(hdr, origin, &mut encoded);
    Ok(Some(join_frame_parts_with_crc(&[
        &buf[..off],
        encoded.written(),
        &buf[off + old_len..data_len],
    ])))
}
