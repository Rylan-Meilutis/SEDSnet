//! FULL frame encode/decode, CRC framing and the outgoing frame iterator.

use super::*;

/// An outgoing frame or lazily encoded chunks. Retains the source plus at most
/// the current chunk instead of allocating every fragment before the first TX.
#[derive(Clone, Debug)]
pub(crate) struct SideTransportFrames {
    frame: crate::SharedBytes,
    payload_budget: usize,
    transfer_id: [u8; 2],
    index: usize,
    total: usize,
}
impl SideTransportFrames {
    pub fn single(frame: crate::SharedBytes) -> Self {
        Self {
            frame,
            payload_budget: 0,
            transfer_id: [0; 2],
            index: 0,
            total: 1,
        }
    }
    pub fn split(
        frame: crate::SharedBytes,
        max_frame_bytes: usize,
        sender: &[u8],
    ) -> TelemetryResult<Self> {
        let (payload_budget, total) = chunk_layout(frame.len(), max_frame_bytes)?;
        // Stable content ID, including sender; CRC(frame || CRC) is constant.
        let seed = hash_bytes_u64(0x517C_C1B7_2722_0A95, sender);
        let transfer_id = chunk_transfer_id(hash_bytes_u64(seed, &frame));
        Ok(Self {
            frame,
            payload_budget,
            transfer_id,
            index: 0,
            total: usize::from(total),
        })
    }
    pub(crate) fn bootstraps_template(&self) -> bool {
        self.frame.first() == Some(&SIDE_TRANSPORT_KIND_FULL)
    }
    // Canonical chunks do not mutate the side dictionary. Full or compact
    // frames must retain their encoding-history serialization barrier.
    pub(crate) fn history_dependent(&self) -> bool {
        matches!(
            side_frame_kind(&self.frame),
            Some(SIDE_TRANSPORT_KIND_FULL | SIDE_TRANSPORT_KIND_COMPACT)
        )
    }
    pub(crate) fn progress_key(&self) -> u64 {
        hash_bytes_u64(
            hash_bytes_u64(0xB618_6A85_7329_4811, &self.payload_budget.to_le_bytes()),
            &self.frame,
        )
    }
    pub(crate) fn send_resuming(
        &mut self,
        next: &mut usize,
        mut send: impl FnMut(&[u8]) -> TelemetryResult<()>,
    ) -> TelemetryResult<()> {
        if *next > self.total {
            return Err(TelemetryError::BadArg);
        }
        self.index = *next;
        loop {
            if !self.admits_next() {
                return Err(TelemetryError::Io("memory pressure"));
            }
            let Some(frame) = self.next() else { break };
            send(frame.as_ref())?;
            *next = self.index;
        }
        Ok(())
    }
    // Keep one non-generic allocation boundary shared by router and relay
    // handlers, instead of duplicating this preflight in every TX callback.
    #[inline(never)]
    fn admits_next(&self) -> bool {
        if self.index < self.total && self.payload_budget != 0 {
            // A TX callback may retain its chunk and exhaust contiguous space.
            // Retry must leave the next index unchanged when admission fails.
            let remaining = self.frame.len() - self.index * self.payload_budget;
            let bytes = remaining
                .min(self.payload_budget)
                .saturating_add(SIDE_TRANSPORT_CHUNK_FIXED_BYTES)
                .saturating_add(uleb128_len(chunk_position(
                    self.index as u16,
                    self.total as u16,
                )));
            return crate::memory_admission::check(
                bytes.saturating_add(256),
                bytes.saturating_add(32),
            )
            .is_ok();
        }
        true
    }
    pub fn wire_len(&self) -> usize {
        self.frame.len()
            + if self.payload_budget == 0 {
                0
            } else {
                chunk_wire_overhead(self.total as u16)
            }
    }
}
impl Iterator for SideTransportFrames {
    type Item = crate::SharedBytes;
    fn next(&mut self) -> Option<Self::Item> {
        if self.index == self.total {
            return None;
        }
        let index = self.index;
        self.index += 1;
        if self.payload_budget == 0 {
            return Some(self.frame.clone());
        }
        let start = index * self.payload_budget;
        let end = (start + self.payload_budget).min(self.frame.len());
        let mut header = SideHeaderBytes::default();
        header.push(SIDE_TRANSPORT_KIND_CHUNK);
        header.push(self.transfer_id[0]);
        header.push(self.transfer_id[1]);
        header.uleb128(chunk_position(index as u16, self.total as u16));
        Some(crate::shared_bytes::convert(frame_with_crc_from_parts(&[
            header.as_slice(),
            &self.frame[start..end],
        ])))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.total - self.index;
        (remaining, Some(remaining))
    }
}
impl ExactSizeIterator for SideTransportFrames {}

/// One allocation holding `parts` back to back, followed by the little-endian
/// CRC-32 of all of them.
pub(crate) fn frame_with_crc_from_parts(parts: &[&[u8]]) -> Arc<[u8]> {
    let body_len: usize = parts.iter().map(|part| part.len()).sum();
    let mut frame = Arc::<[u8]>::new_uninit_slice(body_len + wire_format::CRC32_BYTES);
    let bytes = Arc::get_mut(&mut frame).expect("new frame is exclusively owned");
    let mut off = 0;
    for part in parts {
        let dst = &mut bytes[off..off + part.len()];
        // SAFETY: `dst` and `part` have the same length and cannot overlap.
        unsafe {
            core::ptr::copy_nonoverlapping(
                part.as_ptr(),
                dst.as_mut_ptr().cast::<u8>(),
                part.len(),
            );
        }
        off += part.len();
    }
    // One CRC pass over the assembled body rather than one per part.
    // SAFETY: the first `body_len` bytes were all written above.
    let body = unsafe { core::slice::from_raw_parts(bytes.as_ptr().cast::<u8>(), body_len) };
    let mut hasher = Crc32Hasher::new();
    hasher.update(body);
    let crc = hasher.finalize().to_le_bytes();
    for (slot, byte) in bytes[body_len..].iter_mut().zip(crc) {
        slot.write(byte);
    }
    // SAFETY: the parts and the CRC fill the entire allocation.
    unsafe { frame.assume_init() }
}

/// A side-transport frame's kind and the bytes after its kind byte, or `None`
/// for a canonical frame. Nothing is verified here: each kind carries its
/// own check (see the module documentation).
pub(crate) fn parse_side_transport_wrapper(bytes: &[u8]) -> TelemetryResult<Option<(u8, &[u8])>> {
    match side_frame_kind(bytes) {
        None => Ok(None),
        Some(kind) => Ok(Some((kind, &bytes[1..]))),
    }
}

/// Prefix of a FULL frame: kind, template id and generation, and the zigzag
/// delta from the frame's timestamp to the template's base timestamp.
pub(crate) fn full_frame_prefix(
    template_id: u32,
    generation: u8,
    base_delta: i64,
) -> SideHeaderBytes {
    let mut prefix = SideHeaderBytes::default();
    prefix.push(SIDE_TRANSPORT_KIND_FULL);
    prefix.uleb128(
        (u64::from(template_id) << TEMPLATE_GEN_BITS) | u64::from(generation & TEMPLATE_GEN_MASK),
    );
    prefix.uleb128(zigzag(base_delta));
    prefix
}

/// A FULL frame for canonical `raw`: its prefix and the canonical data, then
/// the CRC32 of the whole frame.
pub(crate) fn encode_full_frame(
    raw: &[u8],
    template_id: u32,
    generation: u8,
    base_delta: i64,
) -> crate::SharedBytes {
    let prefix = full_frame_prefix(template_id, generation, base_delta);
    let data_len = raw.len() - wire_format::CRC32_BYTES;
    crate::shared_bytes::convert(frame_with_crc_from_parts(&[
        prefix.as_slice(),
        &raw[..data_len],
    ]))
}

/// The CRC32 trailer of a side frame matches all its prior bytes.
pub(crate) fn check_frame_crc(bytes: &[u8]) -> TelemetryResult<()> {
    let data_len = bytes
        .len()
        .checked_sub(wire_format::CRC32_BYTES)
        .ok_or(TelemetryError::Unpack("short side frame"))?;
    if crc32_bytes(&bytes[..data_len]).to_le_bytes() != bytes[data_len..] {
        return Err(TelemetryError::Unpack("side frame crc32 mismatch"));
    }
    Ok(())
}

/// Template id and generation of a FULL or COMPACT frame, and the offset
/// after them.
pub(crate) fn template_id_and_gen(bytes: &[u8]) -> TelemetryResult<(u32, u8, usize)> {
    let mut off = 1;
    let field = read_uleb128_local(bytes, &mut off)?;
    let id = u32::try_from(field >> TEMPLATE_GEN_BITS)
        .map_err(|_| TelemetryError::Unpack("side template id too large"))?;
    Ok((id, (field as u8) & TEMPLATE_GEN_MASK, off))
}

/// A decoded FULL frame (its CRC32 checked here): template id, generation,
/// base delta and the canonical frame with its own CRC32.
pub(crate) fn decode_full_frame(bytes: &[u8]) -> TelemetryResult<(u32, u8, i64, Arc<[u8]>)> {
    let (template_id, generation, base_delta, view) = decode_full_frame_view(bytes)?;
    Ok((
        template_id,
        generation,
        base_delta,
        canonical_from_full_view(view),
    ))
}

/// A FULL frame's template id, generation and base delta, and a borrowed
/// view of the canonical frame it carries: the canonical bytes followed by
/// the FULL frame's own CRC32 in place of the canonical CRC. The FULL CRC is
/// checked here, so the view is verified data for unchecked readers (type,
/// discovery and admission peeks) without allocating;
/// [`canonical_from_full_view`] builds the canonical frame itself.
pub(crate) fn decode_full_frame_view(bytes: &[u8]) -> TelemetryResult<(u32, u8, i64, &[u8])> {
    const SHORT: TelemetryError = TelemetryError::Unpack("short side full frame");
    if bytes.first() != Some(&SIDE_TRANSPORT_KIND_FULL) {
        return Err(SHORT);
    }
    check_frame_crc(bytes)?;
    let (template_id, generation, mut off) = template_id_and_gen(bytes)?;
    let base_delta = unzigzag(read_uleb128_local(bytes, &mut off)?);
    if template_id == 0 || bytes.len() < off + 1 + wire_format::CRC32_BYTES {
        return Err(SHORT);
    }
    Ok((template_id, generation, base_delta, &bytes[off..]))
}

/// The canonical frame (with its own CRC32) of a [`decode_full_frame_view`] view.
pub(crate) fn canonical_from_full_view(view: &[u8]) -> Arc<[u8]> {
    frame_with_crc_from_parts(&[&view[..view.len() - wire_format::CRC32_BYTES]])
}

pub(crate) fn canonical_packet_progress_key(packet_id: u64, max_frame_bytes: usize) -> u64 {
    hash_bytes_u64(packet_id, &max_frame_bytes.to_le_bytes())
}
