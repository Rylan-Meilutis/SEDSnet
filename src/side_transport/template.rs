//! Header templates: extraction, storage views and COMPACT frame reconstruction.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SideHeaderTemplate {
    pub(crate) hash: u64,
    /// Canonical flags without the per-packet bits (compressed, nonce).
    pub(crate) base_flags: u8,
    // Tiny immutable codec metadata never enters the movable packet arena.
    /// The canonical static header after the flags byte: type, source,
    /// epoch, endpoints and contract.
    pub(super) header: Arc<[u8]>,
}

impl SideHeaderTemplate {
    pub(crate) fn header(&self) -> &[u8] {
        &self.header
    }

    /// Sender identity belongs to the retained, validated full header. Reading
    /// it requires no payload expansion, new cached fields or CRC pass.
    pub(crate) fn source_address(&self) -> Option<u32> {
        let mut off = 0;
        read_uleb128_local(&self.header, &mut off).ok()?;
        u32::try_from(read_uleb128_local(&self.header, &mut off).ok()?).ok()
    }

    /// The retained header froze explicit destination holders (contract
    /// targets). A contract that only carries a shape does not freeze
    /// delivery.
    #[cfg(any(feature = "std", feature = "fair-admission"))]
    pub(crate) fn has_target_contract(&self) -> bool {
        let mut frame = Vec::with_capacity(1 + self.header.len() + 3);
        frame.push(self.base_flags);
        frame.extend_from_slice(&self.header);
        frame.push(0); // timestamp
        frame.extend_from_slice(&[0, 0]); // an unstamped origin field
        wire_format::parse_frame_header(&frame).map_or(true, |header| {
            header
                .contract
                .and_then(|contract| contract.first())
                .is_some_and(|flags| flags & 0x01 != 0)
        })
    }

    pub(crate) fn data_type(&self) -> Option<DataType> {
        let mut off = 0;
        let id = u32::try_from(read_uleb128_local(&self.header, &mut off).ok()?).ok()?;
        DataType::try_from_u32(id)
    }

    /// Templates never carry a reliable header; an ACK is known by its type.
    pub(crate) fn is_ack(&self) -> bool {
        let mut off = 0;
        read_uleb128_local(&self.header, &mut off)
            .ok()
            .is_some_and(|ty| {
                ty == u64::from(DataType::ReliableAck.as_u32())
                    || ty == u64::from(DataType::ReliablePartialAck.as_u32())
            })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SideHeaderTemplateView<'a> {
    pub(crate) hash: u64,
    pub(crate) base_flags: u8,
    pub(crate) header: &'a [u8],
}
impl SideHeaderTemplateView<'_> {
    pub(crate) fn into_owned(self) -> SideHeaderTemplate {
        SideHeaderTemplate {
            hash: self.hash,
            base_flags: self.base_flags,
            header: Arc::from(self.header),
        }
    }
}

/// A canonical frame split into its template and per-packet fields.
#[derive(Clone, Copy)]
pub(crate) struct SideFrameParts<'a> {
    pub(crate) template: SideHeaderTemplateView<'a>,
    pub(crate) ty: DataType,
    pub(crate) flags: u8,
    pub(crate) timestamp: u64,
    pub(crate) size: Option<usize>,
    pub(crate) nonce: u16,
    pub(crate) payload: &'a [u8],
}

pub(crate) struct SideFramePartsOwned<'a> {
    pub(crate) template: SideHeaderTemplate,
    pub(crate) timestamp: u64,
    #[allow(dead_code)]
    pub(crate) parts: SideFrameParts<'a>,
}

#[inline]
pub(crate) fn crc32_bytes(data: &[u8]) -> u32 {
    crate::crc32::crc32(data)
}

pub(crate) fn read_uleb128_local(buf: &[u8], off: &mut usize) -> TelemetryResult<u64> {
    crate::varint::read_u64(buf, off)
}

pub(crate) fn write_uleb128_local(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// The variable header of a side frame, built on the stack: a kind byte and
/// at most six ULEB128 fields.
pub(crate) struct SideHeaderBytes {
    bytes: [u8; 64],
    pub(crate) len: usize,
}

impl Default for SideHeaderBytes {
    fn default() -> Self {
        Self {
            bytes: [0; 64],
            len: 0,
        }
    }
}

impl SideHeaderBytes {
    #[inline(always)]
    pub(crate) fn push(&mut self, byte: u8) {
        self.bytes[self.len] = byte;
        self.len += 1;
    }
    /// Same encoding as `write_uleb128_local`.
    #[inline(always)]
    pub(crate) fn uleb128(&mut self, mut value: u64) {
        loop {
            let mut byte = (value & 0x7F) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            self.push(byte);
            if value == 0 {
                break;
            }
        }
    }
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

pub(crate) fn extract_side_header_template(
    bytes: &[u8],
) -> TelemetryResult<SideFramePartsOwned<'_>> {
    let parts = extract_side_header_template_view(bytes)?;
    Ok(SideFramePartsOwned {
        template: parts.template.into_owned(),
        timestamp: parts.timestamp,
        parts,
    })
}

/// Split an admitted canonical frame (CRC included, not re-verified) into its
/// template and per-packet fields. Frames with a reliable header have no
/// template.
pub(crate) fn extract_side_header_template_view(
    bytes: &[u8],
) -> TelemetryResult<SideFrameParts<'_>> {
    if bytes.len() < wire_format::CRC32_BYTES + 3 {
        return Err(TelemetryError::Unpack("short buffer"));
    }
    let data_len = bytes.len() - wire_format::CRC32_BYTES;
    let data = &bytes[..data_len];
    let header = wire_format::parse_frame_header(data)?;
    if header.reliable.is_some() {
        return Err(TelemetryError::Unpack(
            "reliable frames have no side template",
        ));
    }
    let flags = header.flags;
    let base_flags =
        flags & !(SIDE_TRANSPORT_FLAG_PAYLOAD_COMPRESSED | SIDE_TRANSPORT_FLAG_PACKET_NONCE);
    let static_header = &data[1..header.static_end];
    let mut hash = 0xD1B5_4A32_9C7E_01F3u64;
    hash = hash_bytes_u64(hash, &[base_flags]);
    hash = hash_bytes_u64(hash, static_header);
    Ok(SideFrameParts {
        template: SideHeaderTemplateView {
            hash,
            base_flags,
            header: static_header,
        },
        ty: DataType(header.ty),
        flags,
        timestamp: header.timestamp_ms,
        size: header.size,
        nonce: header.nonce,
        // The origin field (no reliable header here: it directly follows
        // the nonce) travels with the payload bytes, unchanged.
        payload: &data[header.origin_off..],
    })
}

/// The per-packet head of a COMPACT frame (kind, template id and
/// generation, timestamp delta, size, nonce); the payload and the frame's
/// CRC32 follow it.
pub(crate) fn compact_frame_head(
    parts: &SideFrameParts<'_>,
    template_id: u32,
    generation: u8,
    base: u64,
) -> SideHeaderBytes {
    let mut head = SideHeaderBytes::default();
    let mut kind = SIDE_TRANSPORT_KIND_COMPACT;
    if parts.flags & SIDE_TRANSPORT_FLAG_PAYLOAD_COMPRESSED != 0 {
        kind |= SIDE_TRANSPORT_COMPACT_COMPRESSED;
    }
    if parts.flags & SIDE_TRANSPORT_FLAG_PACKET_NONCE != 0 {
        kind |= SIDE_TRANSPORT_COMPACT_NONCE;
    }
    head.push(kind);
    head.uleb128(
        (u64::from(template_id) << TEMPLATE_GEN_BITS) | u64::from(generation & TEMPLATE_GEN_MASK),
    );
    head.uleb128(zigzag(parts.timestamp.wrapping_sub(base) as i64));
    if let Some(size) = parts.size {
        head.uleb128(size as u64);
    }
    if parts.flags & SIDE_TRANSPORT_FLAG_PACKET_NONCE != 0 {
        head.uleb128(u64::from(parts.nonce));
    }
    head
}

/// Per-packet fields of a COMPACT frame as the canonical frame encodes them:
/// (canonical flags, timestamp/size/nonce bytes, payload offset).
fn compact_fields(
    template: &SideHeaderTemplate,
    bytes: &[u8],
    off: usize,
    base: u64,
) -> TelemetryResult<(u8, SideHeaderBytes, usize)> {
    let kind = *bytes
        .first()
        .ok_or(TelemetryError::Unpack("short side compact frame"))?;
    let mut off = off;
    let delta = unzigzag(read_uleb128_local(bytes, &mut off)?);
    let timestamp = base.wrapping_add(delta as u64);
    let mut flags = template.base_flags;
    if kind & SIDE_TRANSPORT_COMPACT_COMPRESSED != 0 {
        flags |= SIDE_TRANSPORT_FLAG_PAYLOAD_COMPRESSED;
    }
    if kind & SIDE_TRANSPORT_COMPACT_NONCE != 0 {
        flags |= SIDE_TRANSPORT_FLAG_PACKET_NONCE;
    }
    let mut fields = SideHeaderBytes::default();
    fields.uleb128(timestamp);
    if flags & SIDE_TRANSPORT_FLAGS_SIZED != 0 {
        fields.uleb128(read_uleb128_local(bytes, &mut off)?);
    }
    if flags & SIDE_TRANSPORT_FLAG_PACKET_NONCE != 0 {
        fields.uleb128(read_uleb128_local(bytes, &mut off)?);
    }
    if bytes.len() < off + wire_format::CRC32_BYTES {
        return Err(TelemetryError::Unpack("short side compact frame"));
    }
    Ok((flags, fields, off))
}

/// Rebuild the canonical frame a COMPACT frame (CRC32 already checked)
/// stands for. `off` is the offset after the template id; `base` the
/// template's base timestamp.
pub(crate) fn reconstruct_side_compact_frame(
    template: &SideHeaderTemplate,
    bytes: &[u8],
    off: usize,
    base: u64,
) -> TelemetryResult<crate::SharedBytes> {
    let (flags, fields, off) = compact_fields(template, bytes, off, base)?;
    let crc_at = bytes.len() - wire_format::CRC32_BYTES;
    Ok(crate::shared_bytes::convert(frame_with_crc_from_parts(&[
        &[flags],
        template.header(),
        fields.as_slice(),
        &bytes[off..crc_at],
    ])))
}
