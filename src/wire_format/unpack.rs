//! Full packet unpacking (decode).

use super::*;

// ===========================================================================
// Unpacking (full packet)
// ===========================================================================

/// Unpack a full [`Packet`] from a packed v2 wire frame.
///
/// This validates the frame CRC, resolves the endpoint set, decodes the
/// optional migration-safe wire contract, parses the optional reliable header,
/// and reconstructs the logical `Packet`. When the frame carries an inline wire
/// shape, the returned packet preserves that shape so payload validation and
/// formatting remain stable even if the local runtime schema has changed since
/// the packet was originally packed.
///
/// # Parameters
/// - `buf`: Complete packed frame bytes, including the CRC32 trailer.
///
/// # Returns
/// - `Ok(Packet)` when the frame is well-formed and contains a payload-bearing
///   telemetry packet.
///
/// # Errors
/// - [`TelemetryError::Unpack`] if the frame is malformed, truncated, or
///   fails CRC validation.
/// - [`TelemetryError::InvalidType`] if the type ID is not valid and the frame
///   does not carry enough inline shape information to keep decoding it.
pub fn unpack_packet(buf: &[u8]) -> Result<Packet, TelemetryError> {
    unpack_packet_with_role(buf, false)
}

pub(crate) fn unpack_packet_with_role(buf: &[u8], managed: bool) -> Result<Packet, TelemetryError> {
    unpack_packet_frame(buf, managed, true)
}

/// [`unpack_packet_with_role`] for an admitted frame (CRC already verified).
pub(crate) fn unpack_packet_with_role_unchecked(
    buf: &[u8],
    managed: bool,
) -> Result<Packet, TelemetryError> {
    unpack_packet_frame(buf, managed, false)
}

fn unpack_packet_frame(buf: &[u8], managed: bool, verify: bool) -> Result<Packet, TelemetryError> {
    let data = frame_data(buf, verify)?;
    if data.is_empty() {
        return Err(TelemetryError::Unpack("short prelude"));
    }
    let header = parse_frame_header(data)?;
    let flags = header.flags;
    let payload_is_compressed = (flags & FLAG_COMPRESSED_PAYLOAD) != 0;
    let payload_is_encrypted = (flags & FLAG_E2E_ENCRYPTED_PAYLOAD) != 0;
    if let Some(reliable) = header.reliable
        && (reliable.flags & RELIABLE_FLAG_ACK_ONLY) != 0
    {
        return Err(TelemetryError::Unpack("reliable control frame"));
    }
    let payload_region = &data[header.payload_off..];
    // Logical (uncompressed) payload size.
    let dsz = header.size.unwrap_or(payload_region.len());
    if payload_is_compressed && payload_region.is_empty() {
        return Err(TelemetryError::Unpack("short buffer"));
    }
    let sender_str = sender_name_for_address(header.source_address);
    let known_ty = DataType::try_from_u32(header.ty);
    let eps = endpoints_of_header(&header, known_ty)?;
    let nep = eps.len();

    let contract = decode_wire_contract(header.contract)?;
    let ty = known_ty
        .or_else(|| contract.shape.map(|_| DataType(header.ty)))
        .ok_or(TelemetryError::InvalidType)?;
    let reliable_hdr = header.reliable;

    // Reassembled side frames bypass the small-fragment ingress estimate.
    // Check again immediately before allocating their logical payload, including
    // decompression/decryption scratch when enabled.
    let payload_copies = if payload_is_compressed { 3 } else { 1 };
    let payload_copies = payload_copies + usize::from(payload_is_encrypted);
    let small_ack = matches!(ty, DataType::ReliableAck | DataType::ReliablePartialAck)
        && dsz <= 32
        && payload_copies == 1;
    if crate::memory_admission::supports_work_kinds()
        && !small_ack
        && buf.len() <= 128
        && flags & FLAGS_SIZED_PAYLOAD == 0
        && (crate::memory_admission::protected_discovery_request_shape(
            ty,
            dsz == 0,
            eps.as_ref() == [DataEndpoint::Discovery],
            contract
                .target_senders
                .as_ref()
                .map_or(0, |owners| owners.len()),
            contract.shape,
        ) || crate::memory_admission::protected_control_shape(
            ty,
            nep,
            contract
                .target_senders
                .as_ref()
                .map_or(0, |owners| owners.len()),
            contract.shape,
            reliable_hdr.is_some(),
            managed,
        ))
    {
        crate::memory_admission::check_small_protected_decode(buf.len())?;
    } else {
        crate::memory_admission::check(
            if small_ack {
                512
            } else {
                dsz.saturating_mul(payload_copies).saturating_add(512)
            },
            dsz.saturating_add(32),
        )?;
    }
    // ----- Payload handling -----
    let payload: StandardSmallPayload = {
        let payload_wire_owned;
        let payload_wire: &[u8] = if payload_is_encrypted {
            let mut r = ByteReader::new(data);
            r.off = header.payload_off;
            payload_wire_owned = read_encrypted_payload(
                &mut r,
                &data[..header.payload_off],
                header.reliable_off..header.origin_off,
                dsz,
                header.source_address,
            )?;
            &payload_wire_owned
        } else {
            payload_region
        };

        if payload_is_compressed {
            let decompressed = payload_compression::decompress(payload_wire, dsz)?;
            crate::memory_admission::check(dsz.saturating_add(512), dsz.saturating_add(32))?;
            StandardSmallPayload::new(&decompressed)
        } else {
            if payload_wire.len() != dsz {
                return Err(TelemetryError::Unpack("payload length mismatch"));
            }
            StandardSmallPayload::new(payload_wire)
        }
    };

    // `Packet` preserves logical payload data plus wire-contract metadata, but
    // not hop-level reliable transport state. The router/relay reliable layer
    // consumes that header before handing the logical packet onward.
    let _ = reliable_hdr;
    let origin = header.origin;
    Packet::new_with_owned_wire_contract(
        ty,
        eps,
        sender_str,
        header.timestamp_ms,
        header.nonce,
        payload,
        contract.shape,
        contract.target_senders,
    )
    .map(|pkt| {
        let mut pkt = pkt.with_time_epoch(header.time_epoch);
        pkt.set_reliable_origin(origin);
        pkt
    })
}
