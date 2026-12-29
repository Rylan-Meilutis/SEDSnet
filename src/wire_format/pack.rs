//! Packet packing (encode) paths.

use super::*;

// ===========================================================================
// Packing
// ===========================================================================

/// Pack a [`Packet`] into the compact v2 wire format.
///
/// The returned `Arc<[u8]>` owns the packed bytes and can be shared cheaply.
/// # Arguments
/// - `pkt`: Telemetry packet to pack.
///
/// # Returns
/// - `Arc<[u8]>`: Packed packet in compact v2 wire format.
pub fn pack_packet(pkt: &Packet) -> Arc<[u8]> {
    if is_reliable_type(pkt.data_type()) {
        // Default to an unsequenced reliable header to keep the wire format consistent.
        // Use `pack_packet_with_reliable` for ordered/retransmitted delivery.
        let hdr = ReliableHeader {
            flags: RELIABLE_FLAG_UNSEQUENCED,
            seq: 0,
            ack: 0,
        };
        return pack_packet_with_reliable(pkt, hdr);
    }
    pack_packet_inner(pkt, None)
}

/// Pack a [`Packet`] with an explicit reliable header.
///
/// This should be used for data types configured as `reliable` in the schema.
pub fn pack_packet_with_reliable(pkt: &Packet, header: ReliableHeader) -> Arc<[u8]> {
    pack_packet_inner(pkt, Some(header))
}

/// Pack a reliable ACK-only control frame for the given data type.
///
/// The resulting bytes are not a valid `Packet` and should be handled
/// by the router's reliable layer.
pub fn pack_reliable_ack(sender: &str, ty: DataType, timestamp_ms: u64, ack: u32) -> Arc<[u8]> {
    let source_address = source_address_for_sender(sender);

    // No payload and no endpoints for ACK-only control frames.
    let mut scratch = [0u8; 48];
    let mut out = HeaderWriter::new(&mut scratch, 0);
    out.push(ENDPOINTS_LIST | FLAG_RELIABLE_HEADER_PRESENT);
    write_uleb128(ty.as_u32() as u64, &mut out);
    write_uleb128(source_address as u64, &mut out);
    write_uleb128(0, &mut out); // endpoint count
    write_uleb128(timestamp_ms, &mut out);
    write_reliable_header_encoded(
        ReliableHeader {
            flags: RELIABLE_FLAG_ACK_ONLY,
            seq: 0,
            ack,
        },
        &mut out,
    );
    join_frame_with_crc(out.written(), &[])
}

// Discovery must bootstrap across peers before optional codec support is known.
// A host with compression enabled must still seed an empty no-compression MCU.
pub(super) fn payload_for_wire(pkt: &Packet) -> (bool, alloc::borrow::Cow<'_, [u8]>) {
    payload_for_encoding(pkt, true)
}

fn payload_for_encoding(
    pkt: &Packet,
    compression_allowed: bool,
) -> (bool, alloc::borrow::Cow<'_, [u8]>) {
    if !compression_allowed {
        return (false, alloc::borrow::Cow::Borrowed(pkt.payload()));
    }
    if crate::discovery::is_discovery_type(pkt.data_type()) {
        return (false, alloc::borrow::Cow::Borrowed(pkt.payload()));
    }
    payload_compression::compress_if_beneficial(pkt.payload())
}

fn pack_packet_inner(pkt: &Packet, reliable: Option<ReliableHeader>) -> Arc<[u8]> {
    pack_packet_inner_with_contract(
        pkt,
        reliable,
        pkt.wire_shape(),
        pkt.wire_target_senders(),
        None,
    )
    .expect("plaintext packet packing failed")
}

/// Pack `pkt` while explicitly controlling the wire-contract metadata.
///
/// Router and relay forwarding paths use this helper when they need to attach
/// or preserve a migration-safe contract instead of simply serializing the
/// packet against the current runtime schema/topology view.
///
/// # Parameters
/// - `pkt`: Logical packet to pack.
/// - `reliable`: Optional hop-level reliable header to append after the
///   contract.
/// - `shape`: Optional inline payload shape to encode into the contract so
///   downstream unpackers can validate/decode the payload against the
///   original shape.
/// - `target_senders`: Frozen destination-holder sender hashes that keep
///   in-flight routing bound to the intended holders.
///
/// # Returns
/// - `Ok(Arc<[u8]>)` containing the packed frame bytes.
/// - `Err(TelemetryError)` if contract encoding fails.
#[cfg(test)]
pub(crate) fn pack_packet_with_wire_contract(
    pkt: &Packet,
    reliable: Option<ReliableHeader>,
    shape: Option<MessageElement>,
    target_senders: &[u64],
) -> TelemetryResult<Arc<[u8]>> {
    pack_packet_inner_with_contract(pkt, reliable, shape, target_senders, None)
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct E2eSealConfig {
    pub key_id: u32,
    /// Source address of the router that seals: always the frame's own
    /// source address (a router seals only frames it originates, and a
    /// receiver opens only a seal whose sealer is the frame's source).
    #[cfg(feature = "cryptography")]
    pub sealer: u32,
    /// The sealing router's boot epoch.
    #[cfg(feature = "cryptography")]
    pub epoch: u16,
    /// Its nonce counter start, with `E2E_SALT_ENTROPY` (see
    /// `seal_nonce`): without that bit sealing is refused. (A build without
    /// `cryptography` keeps only the key id: it never seals.)
    #[cfg(feature = "cryptography")]
    pub salt: u64,
}

#[cfg(test)]
impl E2eSealConfig {
    /// A sealer with a fixed identity, for tests that seal without a router.
    /// A seal by the router whose sender name is `sender`.
    pub(crate) fn for_test(key_id: u32, sender: &str) -> Self {
        Self {
            key_id,
            sealer: crate::packet::sender_address_u32(sender),
            epoch: 7,
            salt: crate::router::E2E_SALT_ENTROPY | 0x1234_5678,
        }
    }
}

fn pack_packet_inner_with_contract(
    pkt: &Packet,
    reliable: Option<ReliableHeader>,
    shape: Option<MessageElement>,
    target_senders: &[u64],
    e2e: Option<E2eSealConfig>,
) -> TelemetryResult<Arc<[u8]>> {
    with_packet_frame_parts(
        pkt,
        reliable,
        shape,
        target_senders,
        e2e,
        true,
        |header, payload| Ok(join_frame_with_crc(header, payload)),
    )
}

/// Router/relay replay basis is independent of the current outgoing peer set.
/// Sealed packets also keep their inner payload codec-free: transit nodes cannot
/// rewrite authenticated ciphertext without the recipient's key.
pub(crate) fn pack_routed_packet(
    pkt: &Packet,
    reliable: Option<ReliableHeader>,
    shape: Option<MessageElement>,
    target_senders: &[u64],
    e2e: Option<E2eSealConfig>,
) -> TelemetryResult<Arc<[u8]>> {
    with_packet_frame_parts(
        pkt,
        reliable,
        shape,
        target_senders,
        e2e,
        false,
        |header, payload| Ok(join_frame_with_crc(header, payload)),
    )
}

/// Re-encode only an ordinary plaintext payload, preserving its complete header,
/// frozen delivery contract, nonce and reliable sequence. No schema registration
/// or application decoding is needed. `None` retains the existing shared frame.
pub(crate) fn payload_encoding_for_side(
    raw: &[u8],
    allowed: bool,
    max_decoded_bytes: usize,
) -> TelemetryResult<Option<Arc<[u8]>>> {
    let flags = *raw.first().ok_or(TelemetryError::Unpack("short prelude"))?;
    let compressed = flags & FLAG_COMPRESSED_PAYLOAD != 0;
    if flags & FLAG_E2E_ENCRYPTED_PAYLOAD != 0 {
        if compressed && !allowed {
            return Err(TelemetryError::Io(
                "opaque compressed payload requires codec-capable peers",
            ));
        }
        return Ok(None);
    }
    if !compressed && !allowed {
        return Ok(None);
    }
    // Small plaintext samples need neither a second CRC pass nor codec scratch.
    // This is an optional transformation; ordinary ingress validation remains
    // authoritative when the original shared bytes are retained unchanged.
    if !compressed && raw.len() < crate::config::runtime_payload_compress_threshold() {
        return Ok(None);
    }
    // Only router-held (admitted) frames are re-encoded for a side.
    let data = admitted_data(raw)?;
    let (envelope, header) = routing_parts(data)?;
    let allowed = allowed && !crate::discovery::is_discovery_type(envelope.ty);
    let payload = &data[header.payload_off..];
    if compressed == allowed {
        return Ok(None);
    }
    let logical = header.size.unwrap_or(payload.len());
    if !compressed && logical < crate::config::runtime_payload_compress_threshold() {
        return Ok(None);
    }
    let header_len = header.payload_off;
    if logical > max_decoded_bytes || logical > isize::MAX as usize - header_len - CRC32_BYTES - 10
    {
        if !compressed {
            return Ok(None);
        }
        return Err(TelemetryError::Io("payload exceeds routing memory budget"));
    }
    let bytes = logical
        .saturating_mul(2)
        .saturating_add(header_len.saturating_mul(2))
        .saturating_add(64);
    let largest = logical
        .saturating_add(header_len)
        .saturating_add(CRC32_BYTES)
        .saturating_add(32);
    if let Err(error) = crate::memory_admission::check(bytes, largest) {
        // Compression is optional; required decompression must retain ownership
        // and backpressure rather than emitting an undecodable frame.
        if !compressed {
            return Ok(None);
        }
        return Err(error);
    }
    let (new_flags, new_payload) = if compressed {
        (
            flags & !FLAG_COMPRESSED_PAYLOAD,
            alloc::borrow::Cow::Owned(payload_compression::decompress(payload, logical)?),
        )
    } else {
        let (beneficial, value) = payload_compression::compress_if_beneficial(payload);
        if !beneficial {
            return Ok(None);
        }
        (flags | FLAG_COMPRESSED_PAYLOAD, value)
    };
    // The logical size field follows the timestamp exactly when the payload
    // is compressed: rebuild the per-packet fields around it.
    let mut scratch = [0u8; HEADER_STACK_BYTES];
    let mut prefix = HeaderWriter::new(&mut scratch, header_len + 10);
    prefix.push(new_flags);
    prefix.extend_from_slice(&data[1..header.static_end]);
    write_uleb128(header.timestamp_ms, &mut prefix);
    if new_flags & FLAGS_SIZED_PAYLOAD != 0 {
        write_uleb128(logical as u64, &mut prefix);
    }
    if header.nonce != 0 {
        write_uleb128(u64::from(header.nonce), &mut prefix);
    }
    prefix.extend_from_slice(&data[header.reliable_off..header.payload_off]);
    Ok(Some(join_frame_with_crc(prefix.written(), &new_payload)))
}

/// Conservative size credit before retaining a compressed-to-raw conversion.
/// Includes the complete original header/CRC and the logical payload, so the
/// bounded queue reservation never depends on optimistic compression ratios.
pub(crate) fn decoded_frame_upper_bound(raw: &[u8]) -> TelemetryResult<usize> {
    let header = parse_frame_header(admitted_data(raw)?)?;
    let logical = header.size.unwrap_or(0);
    raw.len()
        .checked_add(logical)
        .ok_or(TelemetryError::Io("memory pressure"))
}

/// Keep replay ownership independent of a transient side codec choice. Sealed
/// frames cannot be rewritten without their key; their side compatibility is
/// checked before dispatch instead.
pub(crate) fn payload_encoding_for_retention(
    raw: &[u8],
    budget: usize,
) -> TelemetryResult<Option<Arc<[u8]>>> {
    if raw.first().is_some_and(|flags| flags & 0x10 != 0) {
        return Ok(None);
    }
    payload_encoding_for_side(raw, false, budget)
}

/// Serialize the normal plaintext header while retaining the existing payload.
/// Used by chunked internal discovery to avoid a second schema-sized buffer.
pub(crate) fn with_plain_packet_parts<T>(
    pkt: &Packet,
    consume: impl FnOnce(&[u8], &[u8]) -> TelemetryResult<T>,
) -> TelemetryResult<T> {
    let reliable = is_reliable_type(pkt.data_type()).then_some(ReliableHeader {
        flags: RELIABLE_FLAG_UNSEQUENCED,
        seq: 0,
        ack: 0,
    });
    with_packet_frame_parts(
        pkt,
        reliable,
        pkt.wire_shape(),
        pkt.wire_target_senders(),
        None,
        true,
        consume,
    )
}

/// Whether the frame carries its endpoint IDs rather than the schema default.
pub(super) fn packet_endpoints_explicit(
    pkt: &Packet,
    shape: Option<MessageElement>,
    target_senders: &[u64],
) -> bool {
    let carries_wire_contract = shape.is_some() || !target_senders.is_empty();
    let endpoints_are_schema_default = endpoints_match_schema(pkt.data_type(), pkt.endpoints());
    // Reliability controls and P2P messages have a protocol-defined endpoint
    // on every peer; their delivery contract does not require a copy of it.
    // Runtime application types retain explicit endpoints with a frozen
    // contract, since their schemas may differ during discovery/rejoin.
    let fixed_control_endpoints = matches!(
        pkt.data_type(),
        DataType::ReliableAck
            | DataType::ReliablePartialAck
            | DataType::ReliablePacketRequest
            | DataType::P2pMessage
    );
    // Application catalogs may be complementary or still converging. A short
    // explicit list preserves this packet's actual destinations in that case.
    pkt.data_type().0 > DataType::P2pMessage.0
        || !endpoints_are_schema_default
        || (carries_wire_contract && !fixed_control_endpoints)
}

/// Encoded size of the endpoint field (count and IDs) for `eps`.
pub(super) fn endpoint_field_size(eps: &[DataEndpoint]) -> usize {
    let count = unique_sorted_endpoints(eps).count();
    endpoint_list_size(eps)
        + if count == 1 {
            0
        } else {
            uleb128_size(count as u64)
        }
}

fn with_packet_frame_parts<T>(
    pkt: &Packet,
    reliable: Option<ReliableHeader>,
    shape: Option<MessageElement>,
    target_senders: &[u64],
    e2e: Option<E2eSealConfig>,
    compression_allowed: bool,
    consume: impl FnOnce(&[u8], &[u8]) -> TelemetryResult<T>,
) -> TelemetryResult<T> {
    // Time sync packets are never sealed end to end: their nonce comes from a
    // short counter (see the router's time sync packets), which must never
    // feed an AEAD nonce.
    if e2e.is_some()
        && matches!(
            pkt.data_type(),
            DataType::TimeSyncAnnounce | DataType::TimeSyncRequest | DataType::TimeSyncResponse
        )
    {
        return Err(TelemetryError::BadArg);
    }
    let carries_wire_contract = shape.is_some() || !target_senders.is_empty();
    let endpoints_explicit = packet_endpoints_explicit(pkt, shape, target_senders);
    let nep_unique = unique_sorted_endpoints(pkt.endpoints()).count();
    assert!(
        nep_unique <= u8::MAX as usize,
        "too many endpoints selected to fit the endpoint count"
    );
    let endpoint_bytes = if endpoints_explicit {
        endpoint_field_size(pkt.endpoints())
    } else {
        0
    };

    let source_address = source_address_for_sender(pkt.sender());

    // Decide whether to compress the payload.
    let (payload_compressed, payload_wire) = payload_for_encoding(pkt, compression_allowed);
    let encrypted = e2e.is_some();
    let sized = payload_compressed || encrypted;

    // Size the variable-length prefix exactly. A 16-byte estimate can be
    // too small for real timestamps/nonces, doubling a multi-KiB schema
    // buffer while its payload and the old allocation are still retained.
    // Every application frame carries the origin field (ACK-only control
    // frames never do).
    let origin_field = type_carries_origin(pkt.data_type().as_u32())
        && reliable.is_none_or(|hdr| hdr.flags & RELIABLE_FLAG_ACK_ONLY == 0);
    let origin = pkt.reliable_origin();
    let reliable_len = reliable.map_or(0, reliable_wire_size)
        + if origin_field {
            origin_wire_size(origin)
        } else {
            0
        };
    let contract_len = if carries_wire_contract {
        contract_field_size(shape, target_senders)
    } else {
        0
    };
    let header_capacity = header_size_bytes(pkt)
        + endpoint_bytes
        + contract_len
        + reliable_len
        + if sized {
            uleb128_size(pkt.data_size() as u64)
        } else {
            0
        };
    // The header is written into a scratch buffer of its exact size: on the
    // stack when it fits HEADER_STACK_BYTES, which ordinary headers do. Plain
    // frames then join header and payload straight into the final Arc
    // (Vec -> Arc would hold two frame-sized allocations at once).
    let mut stack_scratch = [0u8; HEADER_STACK_BYTES];
    let mut out = HeaderWriter::new(&mut stack_scratch, header_capacity);

    // FLAGS byte
    let mut flags: u8 = 0;
    if payload_compressed {
        flags |= FLAG_COMPRESSED_PAYLOAD;
    }
    if carries_wire_contract {
        flags |= FLAG_WIRE_CONTRACT;
    }
    if pkt.nonce() != 0 {
        flags |= FLAG_PACKET_NONCE;
    }
    if endpoints_explicit {
        flags |= if nep_unique == 1 {
            ENDPOINTS_ONE
        } else {
            ENDPOINTS_LIST
        };
    }
    if reliable.is_some() {
        flags |= FLAG_RELIABLE_HEADER_PRESENT;
    }
    if encrypted {
        flags |= FLAG_E2E_ENCRYPTED_PAYLOAD;
    }
    if pkt.time_epoch() != 0 {
        flags |= FLAG_TIME_EPOCH;
    }
    out.push(flags);

    // Static header: equal for every packet of one stream.
    write_uleb128(pkt.data_type().as_u32() as u64, &mut out);
    write_uleb128(source_address as u64, &mut out);
    if pkt.time_epoch() != 0 {
        write_uleb128(u64::from(pkt.time_epoch()), &mut out);
    }
    if endpoints_explicit {
        if nep_unique != 1 {
            write_uleb128(nep_unique as u64, &mut out);
        }
        for endpoint in unique_sorted_endpoints(pkt.endpoints()) {
            write_uleb128(u64::from(endpoint.0), &mut out);
        }
    }
    if carries_wire_contract {
        // The contract precedes the reliable header because it may carry the
        // "reliable header present" bit for packets whose current runtime
        // schema lookup no longer reflects the original wire semantics.
        write_uleb128(wire_contract_size(shape, target_senders) as u64, &mut out);
        write_wire_contract(shape, target_senders, reliable.is_some(), &mut out)?;
    }
    // Per-packet fields. The logical size is written only when the payload
    // bytes do not state it (compressed or sealed).
    write_uleb128(pkt.timestamp(), &mut out);
    if sized {
        write_uleb128(pkt.data_size() as u64, &mut out);
    }
    if pkt.nonce() != 0 {
        write_uleb128(pkt.nonce() as u64, &mut out);
    }
    // The reliable header's place, which sealing leaves out of the
    // associated data (only a build with `cryptography` seals).
    let crypto = cfg!(feature = "cryptography");
    let reliable_start = if crypto { out.written_len() } else { 0 };
    if let Some(hdr) = reliable {
        write_reliable_header_encoded(hdr, &mut out);
    }
    let reliable_span = reliable_start..if crypto { out.written_len() } else { 0 };
    if origin_field {
        write_origin(origin, &mut out);
    }
    let header = out.written();
    debug_assert!(
        header.len() <= header_capacity,
        "packet header outgrew its computed size"
    );
    if let Some(e2e) = e2e {
        if !crypto {
            // Never plaintext where a seal was asked for.
            return Err(TelemetryError::Pack("built without cryptography"));
        }
        #[cfg(feature = "cryptography")]
        if e2e.sealer != source_address {
            return Err(TelemetryError::Pack(
                "e2e seals only the sealer's own frames",
            ));
        }
        let capacity = header.len()
            + uleb128_size(u64::from(e2e.key_id))
            + uleb128_size(payload_wire.len() as u64)
            + uleb128_size(E2E_NONCE_LEN as u64)
            + E2E_NONCE_LEN
            + uleb128_size(E2E_TAG_CAP as u64)
            + E2E_TAG_CAP
            + payload_wire.len()
            + CRC32_BYTES;
        let mut frame = Vec::with_capacity(capacity);
        frame.extend_from_slice(header);
        write_encrypted_payload(e2e, &payload_wire, &mut frame, reliable_span)?;
        return consume(&frame, &[]);
    }
    consume(header, &payload_wire)
}

/// Frame headers up to this size are assembled on the stack.
const HEADER_STACK_BYTES: usize = 64;
