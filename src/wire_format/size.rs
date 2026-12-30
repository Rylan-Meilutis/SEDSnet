//! Wire size helpers, packet ID extraction and payload compression.

use super::*;

// ===========================================================================
// Size helpers
// ===========================================================================

/// Compute the encoded metadata-prefix size for `pkt`.
///
/// This includes the flags byte and the type, source, epoch, timestamp and
/// nonce fields, but excludes the endpoint IDs, wire contract, logical size
/// (only carried for compressed or sealed payloads), reliable header, payload
/// bytes and CRC32 trailer.
///
/// # Parameters
/// - `pkt`: Packet to size.
///
/// # Returns
/// - Byte count of the packed metadata prefix.
pub fn header_size_bytes(pkt: &Packet) -> usize {
    let source_address = sender_address_u32(pkt.sender());
    1 + uleb128_size(pkt.data_type().as_u32() as u64)
        + uleb128_size(source_address as u64)
        + if pkt.time_epoch() != 0 {
            uleb128_size(u64::from(pkt.time_epoch()))
        } else {
            0
        }
        + uleb128_size(pkt.timestamp())
        + if pkt.nonce() != 0 {
            uleb128_size(pkt.nonce() as u64)
        } else {
            0
        }
}

/// Compute the full packed wire size for `pkt`.
///
/// This applies the same sender/payload compression heuristics as normal
/// packing, then sums the metadata prefix, optional endpoint IDs and frozen
/// wire contract, payload bytes, and CRC32 trailer. It matches [`pack_packet`];
/// its default unsequenced reliable header is included.
///
/// # Parameters
/// - `pkt`: Packet to size.
///
/// # Returns
/// - Total encoded frame size in bytes.
pub fn packet_wire_size(pkt: &Packet) -> usize {
    let shape = pkt.wire_shape();
    let targets = pkt.wire_target_senders();
    let contract_len = if shape.is_some() || !targets.is_empty() {
        contract_field_size(shape, targets)
    } else {
        0
    };
    let endpoint_len = if packet_endpoints_explicit(pkt, shape, targets) {
        endpoint_field_size(pkt.endpoints())
    } else {
        0
    };
    let (compressed, payload_wire) = payload_for_wire(pkt);
    let reliable_len = if is_reliable_type(pkt.data_type()) {
        reliable_wire_size(ReliableHeader {
            flags: RELIABLE_FLAG_UNSEQUENCED,
            seq: 0,
            ack: 0,
        })
    } else {
        0
    } + if type_carries_origin(pkt.data_type().as_u32()) {
        origin_wire_size(pkt.reliable_origin())
    } else {
        0
    };
    // Match pack_packet, including its default unsequenced reliable header.
    // No frame/header allocation, payload copy or CRC scan is needed for sizing.
    header_size_bytes(pkt)
        + endpoint_len
        + contract_len
        + reliable_len
        + if compressed {
            uleb128_size(pkt.data_size() as u64)
        } else {
            0
        }
        + payload_wire.len()
        + CRC32_BYTES
}

#[inline]
/// Computes the same packet ID as [`Packet::packet_id`] directly from a packed wire frame.
pub fn packet_id_from_wire(buf: &[u8]) -> Result<u64, TelemetryError> {
    packet_id_from_data(verify_crc32(buf)?)
}

/// [`packet_id_from_wire`] for an admitted frame (CRC already verified).
#[inline]
pub(crate) fn packet_id_from_wire_unchecked(buf: &[u8]) -> Result<u64, TelemetryError> {
    packet_id_from_data(admitted_data(buf)?)
}

/// An ID for a sealed frame taken without opening it: a hash of its sealed
/// section (key id, nonce, tag and ciphertext). The same for every hop
/// encoding of one seal (the reliable header is not part of it), and not
/// known to anyone before the frame is sent (the tag needs the key). `None`
/// for a frame that is not sealed.
#[cfg(feature = "cryptography")]
pub(crate) fn sealed_payload_id(buf: &[u8]) -> Option<u64> {
    let data = admitted_data(buf).ok()?;
    let (_, header) = routing_parts(data).ok()?;
    if header.flags & FLAG_E2E_ENCRYPTED_PAYLOAD == 0 {
        return None;
    }
    Some(crate::packet::hash_bytes_u64(
        0x5EA1_ED00_0000_0001,
        &data[header.payload_off..],
    ))
}

fn packet_id_from_data(data: &[u8]) -> Result<u64, TelemetryError> {
    // Reuse the validated borrowed envelope. Computing an ID must not build
    // owned endpoint/target arrays merely to hash or inspect their contents.
    let (envelope, header) = routing_parts(data)?;
    let flags = header.flags;
    let payload_is_compressed = (flags & FLAG_COMPRESSED_PAYLOAD) != 0;
    if header
        .reliable
        .is_some_and(|hdr| (hdr.flags & RELIABLE_FLAG_ACK_ONLY) != 0)
    {
        return Err(TelemetryError::Unpack("reliable control frame"));
    }
    let region = &data[header.payload_off..];
    let dsz = header.size.unwrap_or(region.len());

    // ---- payload bytes (must hash *logical* payload bytes) ----
    let payload_wire_owned;
    let payload_wire: &[u8] = if (flags & FLAG_E2E_ENCRYPTED_PAYLOAD) != 0 {
        let mut r = ByteReader::new(data);
        r.off = header.payload_off;
        payload_wire_owned = read_encrypted_payload(
            &mut r,
            &data[..header.payload_off],
            header.reliable_off..header.origin_off,
            dsz,
            envelope.source_address,
        )?;
        &payload_wire_owned
    } else {
        region
    };
    if payload_is_compressed && payload_wire.is_empty() {
        return Err(TelemetryError::Unpack("short buffer"));
    }
    let payload_decompressed;
    let payload_bytes: &[u8] = if payload_is_compressed {
        payload_decompressed = payload_compression::decompress(payload_wire, dsz)?;
        &payload_decompressed
    } else {
        if payload_wire.len() != dsz {
            return Err(TelemetryError::Unpack("payload length mismatch"));
        }
        payload_wire
    };
    Ok(packet_identity_hash(
        &envelope,
        header.nonce,
        dsz,
        payload_bytes,
    ))
}

pub(super) mod payload_compression {
    use crate::TelemetryError;
    use alloc::borrow::Cow;
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::config::runtime_payload_compress_threshold;
    use zstd_safe::CompressionLevel;

    /// Compress the given payload if it is beneficial to do so.
    /// # Arguments
    /// - `payload`: Original uncompressed payload bytes.
    /// # Returns
    /// - `(bool, Cow<[u8]>)`: Tuple where the first element indicates whether
    ///   compression was applied, and the second element is the resulting
    ///   payload bytes (compressed or original).
    pub fn compress_if_beneficial(payload: &'_ [u8]) -> (bool, Cow<'_, [u8]>) {
        if payload.len() < runtime_payload_compress_threshold() {
            return (false, Cow::Borrowed(payload));
        }

        // Bound output and avoid growth beyond useful threshold.
        let Some(compressed) = compress_to_vec_bounded(payload, payload.len().saturating_sub(2))
        else {
            return (false, Cow::Borrowed(payload));
        };

        // Only use compressed form if it actually saves space.
        if compressed.len() + 1 >= payload.len() {
            (false, Cow::Borrowed(payload))
        } else {
            (true, Cow::Owned(compressed))
        }
    }

    fn compress_to_vec_bounded(input: &[u8], max_output: usize) -> Option<Vec<u8>> {
        if input.is_empty() || max_output == 0 {
            return None;
        }

        let mut out = vec![0u8; max_output];
        // Use default-level behavior for better compression ratio on typical telemetry payloads.
        let level: CompressionLevel = 1;
        let written = crate::zstd_codec::compress(input, &mut out[..], level)?;
        out.truncate(written);
        Some(out)
    }

    /// Decompress the given compressed payload.
    /// # Arguments
    /// - `compressed`: Compressed payload bytes.
    /// - `expected_len`: Expected length of the decompressed payload.
    /// # Returns
    /// - `Vec<u8>`: Decompressed payload bytes.
    /// # Errors
    /// - `TelemetryError::Unpack` if decompression fails or the size
    ///   does not match `expected_len`.
    pub fn decompress(compressed: &[u8], expected_len: usize) -> Result<Vec<u8>, TelemetryError> {
        if expected_len > max_decompressed_len(compressed.len()) {
            return Err(TelemetryError::Unpack("decompressed size mismatch"));
        }
        #[cfg(feature = "honest-codec-caps")]
        crate::routing_config::note_zstd_received();
        let mut out = vec![0u8; expected_len];
        let written = crate::zstd_codec::decompress(compressed, &mut out[..])
            .ok_or(TelemetryError::Unpack("decompression failed"))?;
        if written != expected_len {
            return Err(TelemetryError::Unpack("decompressed size mismatch"));
        }
        Ok(out)
    }

    /// The most a zstd input of `compressed_len` bytes can decode to: every
    /// block has a 3-byte header and yields at most 128 KiB. The logical
    /// size is a wire field, so it is checked against this before the
    /// output buffer is allocated.
    pub(super) fn max_decompressed_len(compressed_len: usize) -> usize {
        const ZSTD_BLOCK_HEADER: usize = 3;
        const ZSTD_BLOCK_MAX: usize = 128 * 1024;
        (compressed_len / ZSTD_BLOCK_HEADER).saturating_mul(ZSTD_BLOCK_MAX)
    }
}
