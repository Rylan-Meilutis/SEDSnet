//! Byte cursor plus the wire contract, encrypted payload and reliable header codecs.

use super::*;

// ===========================================================================
// ByteReader: tiny cursor over a byte slice
// ===========================================================================

#[derive(Clone, Copy)]
pub(super) struct ByteReader<'a> {
    pub(super) buf: &'a [u8],
    pub(super) off: usize,
}

impl<'a> ByteReader<'a> {
    /// Create a new reader over the given buffer starting at offset 0.
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }

    /// Remaining bytes that can still be read.
    pub(super) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.off)
    }

    /// Read exactly `n` bytes, advancing the internal offset.
    #[inline(always)]
    pub(super) fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], TelemetryError> {
        if self.remaining() < n {
            return Err(TelemetryError::Unpack("short read"));
        }
        let s = &self.buf[self.off..self.off + n];
        self.off += n;
        Ok(s)
    }
}

#[inline]
fn write_wire_shape(
    shape: MessageElement,
    out: &mut HeaderWriter<'_>,
) -> Result<(), TelemetryError> {
    let dt = crate::config::message_data_type_code(shape.data_type());
    let class = crate::config::message_class_code(shape.message_type());
    let mut packed = dt | (class << 4);
    if matches!(shape, MessageElement::Static(_, _, _)) {
        packed |= 1 << 6;
    }
    out.push(packed);
    if let MessageElement::Static(count, _, _) = shape {
        let count = u64::try_from(count).map_err(|_| TelemetryError::Pack("wire shape count"))?;
        write_uleb128(count, out);
    }
    Ok(())
}

#[inline]
fn decode_wire_shape(r: &mut ByteReader) -> Result<MessageElement, TelemetryError> {
    let packed = r.read_bytes(1)?[0];
    let dt = crate::config::message_data_type_from_code(packed & 0x0F)
        .ok_or(TelemetryError::Unpack("wire shape type"))?;
    let class = crate::config::message_class_from_code((packed >> 4) & 0x03)
        .ok_or(TelemetryError::Unpack("wire shape class"))?;
    if (packed & (1 << 6)) != 0 {
        let count = usize::try_from(read_uleb128(r)?)
            .map_err(|_| TelemetryError::Unpack("wire shape count"))?;
        Ok(MessageElement::Static(count, dt, class))
    } else {
        Ok(MessageElement::Dynamic(dt, class))
    }
}

#[inline]
pub(super) fn write_wire_contract(
    shape: Option<MessageElement>,
    target_senders: &[u64],
    has_reliable_header: bool,
    out: &mut HeaderWriter<'_>,
) -> Result<(), TelemetryError> {
    // Keep the contract self-contained and compact. It exists only to preserve
    // delivery/decode intent for packets that are already in flight while
    // schema or topology updates are still converging.
    let mut flags = 0u8;
    if !target_senders.is_empty() {
        flags |= CONTRACT_FLAG_TARGETS;
    }
    if shape.is_some() {
        flags |= CONTRACT_FLAG_SHAPE;
    }
    if has_reliable_header {
        flags |= CONTRACT_FLAG_RELIABLE_HEADER;
    }
    out.push(flags);
    if let Some(shape) = shape {
        write_wire_shape(shape, out)?;
    }
    if !target_senders.is_empty() {
        write_uleb128(target_senders.len() as u64, out);
        for hash in target_senders {
            out.extend_from_slice(&hash.to_le_bytes());
        }
    }
    Ok(())
}

/// Size the frozen contract without constructing temporary shape/target buffers.
pub(super) fn wire_contract_size(shape: Option<MessageElement>, target_senders: &[u64]) -> usize {
    1 + shape.map_or(0, |shape| match shape {
        MessageElement::Static(count, _, _) => 1 + uleb128_size(count as u64),
        _ => 1,
    }) + if target_senders.is_empty() {
        0
    } else {
        uleb128_size(target_senders.len() as u64) + target_senders.len() * 8
    }
}

/// Bytes of the contract field (length included).
#[inline]
pub(super) fn contract_field_size(shape: Option<MessageElement>, targets: &[u64]) -> usize {
    let body = wire_contract_size(shape, targets);
    uleb128_size(body as u64) + body
}

/// Decode a contract body (the bytes after its length).
pub(super) fn decode_wire_contract(
    contract: Option<&[u8]>,
) -> Result<WireContract, TelemetryError> {
    let Some(contract_bytes) = contract else {
        return Ok(WireContract {
            shape: None,
            target_senders: None,
        });
    };
    let (shape, targets) = split_contract(contract_bytes)?;
    let target_senders: Option<Arc<[u64]>> = if targets.is_empty() {
        None
    } else {
        Some(
            targets
                .as_chunks::<8>()
                .0
                .iter()
                .map(|bytes| u64::from_le_bytes(*bytes))
                .collect(),
        )
    };
    Ok(WireContract {
        shape,
        target_senders,
    })
}

/// Parse a contract body into its shape and encoded target hashes, rejecting
/// trailing bytes.
pub(super) fn split_contract(
    body: &[u8],
) -> Result<(Option<MessageElement>, &[u8]), TelemetryError> {
    let mut cr = ByteReader::new(body);
    // Parsing through a bounded sub-reader lets us reject trailing garbage in
    // the contract cleanly instead of accidentally treating it as payload or
    // reliable-header bytes.
    let flags = cr.read_bytes(1)?[0];
    if flags & !(CONTRACT_FLAG_TARGETS | CONTRACT_FLAG_SHAPE | CONTRACT_FLAG_RELIABLE_HEADER) != 0 {
        return Err(TelemetryError::Unpack("wire contract flags"));
    }
    let shape = if (flags & CONTRACT_FLAG_SHAPE) != 0 {
        Some(decode_wire_shape(&mut cr)?)
    } else {
        None
    };
    let mut targets: &[u8] = &[];
    if (flags & CONTRACT_FLAG_TARGETS) != 0 {
        let count = usize::try_from(read_uleb128(&mut cr)?)
            .map_err(|_| TelemetryError::Unpack("wire contract target count"))?;
        if count == 0 || count > cr.remaining() / 8 {
            return Err(TelemetryError::Unpack("wire contract target count"));
        }
        targets = cr.read_bytes(count * 8)?;
    }
    if cr.remaining() != 0 {
        return Err(TelemetryError::Unpack("wire contract trailing bytes"));
    }
    Ok((shape, targets))
}

#[inline]
pub(super) fn crc32_bytes(data: &[u8]) -> u32 {
    crate::crc32::crc32(data)
}

#[cfg(test)]
#[inline]
pub(super) fn append_crc32(out: &mut Vec<u8>) {
    let crc = crc32_bytes(out);
    out.extend_from_slice(&crc.to_le_bytes());
}

// Initialize every byte before publishing the shared frame. Keeping the
// payload separate avoids a second full-size allocation during Arc creation.
pub(super) fn join_frame_with_crc(header: &[u8], payload: &[u8]) -> Arc<[u8]> {
    join_frame_parts_with_crc(&[header, payload])
}

/// The concatenated `parts` plus their CRC32 trailer, in one allocation.
/// Side transport frames use the same layout and CRC.
#[inline]
pub(super) fn join_frame_parts_with_crc(parts: &[&[u8]]) -> Arc<[u8]> {
    crate::side_transport::frame_with_crc_from_parts(parts)
}

#[inline]
pub(super) fn split_crc32(buf: &[u8]) -> Result<(&[u8], u32), TelemetryError> {
    if buf.len() < CRC32_BYTES {
        return Err(TelemetryError::Unpack("short buffer"));
    }
    let data_len = buf.len() - CRC32_BYTES;
    let crc = u32::from_le_bytes([
        buf[data_len],
        buf[data_len + 1],
        buf[data_len + 2],
        buf[data_len + 3],
    ]);
    Ok((&buf[..data_len], crc))
}

#[cfg(all(test, feature = "std"))]
std::thread_local! {
    static CRC_VERIFICATIONS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}
#[cfg(all(test, feature = "std"))]
pub(crate) fn crc_verification_count() -> usize {
    CRC_VERIFICATIONS.with(core::cell::Cell::get)
}

#[inline]
pub(super) fn verify_crc32(buf: &[u8]) -> Result<&[u8], TelemetryError> {
    #[cfg(all(test, feature = "std"))]
    CRC_VERIFICATIONS.with(|count| count.set(count.get().wrapping_add(1)));
    let (data, expected) = split_crc32(buf)?;
    let actual = crc32_bytes(data);
    if actual != expected {
        return Err(TelemetryError::Unpack("crc32 mismatch"));
    }
    Ok(data)
}

/// Data bytes of an admitted frame without re-hashing them.
///
/// Router-held frames are immutable and their CRC was verified once where
/// they entered the router (or computed when the router built them); see
/// [`verify_frame_crc`]. Internal lookups on such frames still parse and
/// bound-check every field, they only skip the checksum.
#[inline]
pub(super) fn admitted_data(buf: &[u8]) -> Result<&[u8], TelemetryError> {
    split_crc32(buf).map(|(data, _)| data)
}

#[inline]
pub(super) fn frame_data(buf: &[u8], verify: bool) -> Result<&[u8], TelemetryError> {
    if verify {
        verify_crc32(buf)
    } else {
        admitted_data(buf)
    }
}

/// Verify a canonical frame's CRC32 trailer. The router calls this once where
/// bytes enter it; everything it later does with the frame uses the
/// `_unchecked` peeks.
#[inline]
pub(crate) fn verify_frame_crc(buf: &[u8]) -> TelemetryResult<()> {
    verify_crc32(buf).map(|_| ())
}

/// Seals this process has made (every router): the nonce counter.
#[cfg(feature = "cryptography")]
static E2E_SEALS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Test only: continue the seal counter from `count`.
#[cfg(all(test, feature = "cryptography"))]
pub(crate) fn set_e2e_seal_count(count: u32) {
    E2E_SEALS.store(count, core::sync::atomic::Ordering::Relaxed);
}

/// A fresh nonce for one seal: the sealing router's source address (4 bytes
/// LE), its boot epoch (2) and a 48-bit counter (6) that starts at the
/// router's salt and advances once per seal in this process.
///
/// Never repeated under one key, whatever the clock does: within a process
/// the counter never repeats (sealing is refused after 2^32 - 1 seals, 49
/// days at 1000 seals/s); routers have distinct source addresses; a reboot
/// draws another epoch and salt. Time is not an input, so backward clock
/// steps, unsynchronised clocks and application-chosen timestamps cannot
/// repeat a nonce. A reboot reuses one only if it draws the same epoch and
/// a salt within the previous run's seal count (about count / 2^63 with
/// random epochs, 0 with a boot counter, see `set_boot_epoch`). An embedded
/// build given neither `set_boot_epoch` nor `set_boot_entropy` would draw
/// the same values at every identical boot, so it refuses to seal.
#[cfg(not(feature = "cryptography"))]
fn seal_nonce(_: E2eSealConfig) -> TelemetryResult<[u8; E2E_NONCE_LEN]> {
    Err(TelemetryError::Pack("built without cryptography"))
}

#[cfg(feature = "cryptography")]
fn seal_nonce(seal: E2eSealConfig) -> TelemetryResult<[u8; E2E_NONCE_LEN]> {
    if seal.salt & crate::router::E2E_SALT_ENTROPY == 0 {
        return Err(TelemetryError::Pack(
            "e2e sealing needs set_boot_epoch or set_boot_entropy first",
        ));
    }
    let relaxed = core::sync::atomic::Ordering::Relaxed;
    let mut count = E2E_SEALS.load(relaxed);
    loop {
        let next = count
            .checked_add(1)
            .ok_or(TelemetryError::Pack("e2e nonce counter exhausted"))?;
        match E2E_SEALS.compare_exchange_weak(count, next, relaxed, relaxed) {
            Ok(_) => break,
            Err(now) => count = now,
        }
    }
    let counter = seal.salt.wrapping_add(u64::from(count)) & 0xFFFF_FFFF_FFFF;
    let mut nonce = [0u8; E2E_NONCE_LEN];
    nonce[..4].copy_from_slice(&seal.sealer.to_le_bytes());
    nonce[4..6].copy_from_slice(&seal.epoch.to_le_bytes());
    nonce[6..].copy_from_slice(&counter.to_le_bytes()[..6]);
    Ok(nonce)
}

// The tag length is written as a single ULEB128 byte.
const _: () = assert!(E2E_TAG_CAP < 0x80);

/// Call `f` with a sealed frame's associated data: its header (`header`,
/// everything before the payload) without the reliable header at
/// `reliable` (an empty range when there is none).
///
/// The reliable header (flags, hop sequence, ACK) is per-hop transport
/// state: the origin writes a new one for each side and retransmission and
/// every relay rewrites it, while the nonce stays the frame's. Were it
/// authenticated, one nonce would be sealed under many associated data (with
/// AES-GCM that reveals the authentication key, with ChaCha20-Poly1305 it
/// allows forgeries), and a relay without the key that rewrote it would
/// make the frame fail to open. Everything else in the header, the origin
/// included, is authenticated; the flags byte still says whether a reliable
/// header is present, so the remaining bytes parse one way only.
pub(super) fn with_e2e_aad<T>(
    header: &[u8],
    reliable: core::ops::Range<usize>,
    f: impl FnOnce(&[u8]) -> T,
) -> T {
    if reliable.is_empty() {
        return f(header);
    }
    const STACK: usize = 96;
    let len = header.len() - reliable.len();
    let mut stack = [0u8; STACK];
    let mut heap;
    let aad: &mut [u8] = if len <= STACK {
        &mut stack[..len]
    } else {
        heap = vec![0u8; len];
        &mut heap
    };
    aad[..reliable.start].copy_from_slice(&header[..reliable.start]);
    aad[reliable.start..].copy_from_slice(&header[reliable.end..]);
    f(aad)
}

/// `out` holds the frame header, whose reliable header (if any) spans
/// `reliable`.
pub(super) fn write_encrypted_payload(
    seal: E2eSealConfig,
    plaintext_wire_payload: &[u8],
    out: &mut Vec<u8>,
    reliable: core::ops::Range<usize>,
) -> TelemetryResult<()> {
    if !cfg!(feature = "cryptography") {
        return Err(TelemetryError::Pack("built without cryptography"));
    }
    let key_id = seal.key_id;
    let aad_end = out.len();
    let nonce = seal_nonce(seal)?;
    let mut fields = [0u8; 3 * 10];
    let mut writer = HeaderWriter::new(&mut fields, 0);
    write_uleb128(u64::from(key_id), &mut writer);
    write_uleb128(plaintext_wire_payload.len() as u64, &mut writer);
    write_uleb128(nonce.len() as u64, &mut writer);
    out.extend_from_slice(writer.written());
    out.extend_from_slice(&nonce);
    // Seal in place: the tag length byte, a full-size tag slot and the
    // ciphertext go straight into `out` (sized by the caller for the whole
    // frame), and a shorter tag closes the gap with one move. No separate
    // ciphertext or tag buffer.
    let tag_len_at = out.len();
    let ciphertext_at = tag_len_at + 1 + E2E_TAG_CAP;
    out.resize(ciphertext_at + plaintext_wire_payload.len(), 0);
    let (head, ciphertext) = out.split_at_mut(ciphertext_at);
    let (head, tag) = head.split_at_mut(tag_len_at + 1);
    let (ciphertext_len, tag_len) = with_e2e_aad(&head[..aad_end], reliable, |aad| {
        crate::crypto::seal_with_registered_crypto(
            key_id,
            &nonce,
            aad,
            plaintext_wire_payload,
            ciphertext,
            tag,
        )
    })?;
    if ciphertext_len > plaintext_wire_payload.len() || tag_len > E2E_TAG_CAP {
        return Err(TelemetryError::SizeMismatchError);
    }
    // E2E_TAG_CAP < 0x80: the length is a one-byte ULEB128.
    out[tag_len_at] = tag_len as u8;
    let gap = E2E_TAG_CAP - tag_len;
    if gap != 0 {
        out.copy_within(
            ciphertext_at..ciphertext_at + ciphertext_len,
            ciphertext_at - gap,
        );
    }
    out.truncate(ciphertext_at - gap + ciphertext_len);
    Ok(())
}

/// `header`: the frame data before the payload, whose reliable header (if
/// any) spans `reliable` (see [`with_e2e_aad`]); `source`: the frame's source
/// address, which must be the sealer named in the nonce.
#[inline(always)]
pub(super) fn read_encrypted_payload(
    r: &mut ByteReader,
    header: &[u8],
    reliable: core::ops::Range<usize>,
    plaintext_len: usize,
    source: u32,
) -> TelemetryResult<Vec<u8>> {
    // Decided here, where it is inlined: a build without `cryptography`
    // passes nothing to a call that cannot open.
    if !cfg!(feature = "cryptography") {
        return Err(TelemetryError::Unpack("built without cryptography"));
    }
    open_encrypted_payload(r, header, reliable, plaintext_len, source)
}

#[inline(never)]
fn open_encrypted_payload(
    r: &mut ByteReader,
    header: &[u8],
    reliable: core::ops::Range<usize>,
    plaintext_len: usize,
    source: u32,
) -> TelemetryResult<Vec<u8>> {
    let key_id = u32::try_from(read_uleb128(r)?)
        .map_err(|_| TelemetryError::Unpack("e2e key id too large"))?;
    let wire_payload_len = usize::try_from(read_uleb128(r)?)
        .map_err(|_| TelemetryError::Unpack("e2e payload length"))?;
    if wire_payload_len > plaintext_len {
        return Err(TelemetryError::Unpack("bad e2e payload length"));
    }
    let nonce_len = usize::try_from(read_uleb128(r)?)
        .map_err(|_| TelemetryError::Unpack("e2e nonce length"))?;
    // Exactly the nonce this codec seals with: a receiver never lets the
    // wire choose another nonce size for the provider.
    if nonce_len != E2E_NONCE_LEN {
        return Err(TelemetryError::Unpack("bad e2e nonce length"));
    }
    let nonce = r.read_bytes(nonce_len)?;
    // Only the frame's own source seals it (see `seal_nonce`): a seal by
    // another router, such as a relay vouching for plaintext it forwarded,
    // is refused before the provider sees it.
    if nonce[..4] != source.to_le_bytes() {
        return Err(TelemetryError::Unpack(
            "e2e sealer is not the frame's source",
        ));
    }
    let tag_len =
        usize::try_from(read_uleb128(r)?).map_err(|_| TelemetryError::Unpack("e2e tag length"))?;
    if tag_len == 0 || tag_len > E2E_TAG_CAP {
        return Err(TelemetryError::Unpack("bad e2e tag length"));
    }
    let tag = r.read_bytes(tag_len)?;
    let ciphertext_len = r.remaining();
    let ciphertext = r.read_bytes(ciphertext_len)?;
    // A cipher never yields more plaintext than ciphertext; checked before
    // the wire length sizes an allocation.
    if wire_payload_len > ciphertext_len {
        return Err(TelemetryError::Unpack("bad e2e payload length"));
    }
    let mut plaintext = vec![0u8; wire_payload_len];
    let opened_len = with_e2e_aad(header, reliable, |aad| {
        crate::crypto::open_with_registered_crypto(
            key_id,
            nonce,
            aad,
            ciphertext,
            tag,
            &mut plaintext,
        )
    })?;
    if opened_len != wire_payload_len {
        return Err(TelemetryError::SizeMismatchError);
    }
    Ok(plaintext)
}

/// Encoded size of a reliable header: a flags byte, then the ULEB128 sequence
/// and ACK when present. A zero sequence (unsequenced wrappers, ACK-only
/// frames) is implied; an ACK-only frame always carries its ACK.
#[inline]
pub(super) fn reliable_wire_size(h: ReliableHeader) -> usize {
    let seq_present = h.seq != 0;
    let ack_present = h.ack != 0 || (h.flags & RELIABLE_FLAG_ACK_ONLY) != 0;
    1 + if seq_present {
        uleb128_size(h.seq as u64)
    } else {
        0
    } + if ack_present {
        uleb128_size(h.ack as u64)
    } else {
        0
    }
}

pub(crate) fn write_reliable_header_encoded(h: ReliableHeader, out: &mut HeaderWriter<'_>) {
    let seq_present = h.seq != 0;
    let ack_present = h.ack != 0 || (h.flags & RELIABLE_FLAG_ACK_ONLY) != 0;
    let mut wire_flags = h.flags & RELIABLE_PUBLIC_FLAGS_MASK;
    if seq_present {
        wire_flags |= RELIABLE_WIRE_FLAG_SEQ_PRESENT;
    }
    if ack_present {
        wire_flags |= RELIABLE_WIRE_FLAG_ACK_PRESENT;
    }
    out.push(wire_flags);
    if seq_present {
        write_uleb128(h.seq as u64, out);
    }
    if ack_present {
        write_uleb128(h.ack as u64, out);
    }
}

/// Encoded size of the origin field: the epoch, then the sequence when the
/// epoch is nonzero (u16 LE each, fixed width so parses need no varint scan).
#[inline]
pub(crate) const fn origin_wire_size(origin: Option<ReliableOrigin>) -> usize {
    if origin.is_some() { 4 } else { 2 }
}

/// Write the origin field (see the frame layout).
#[inline]
pub(crate) fn write_origin(origin: Option<ReliableOrigin>, out: &mut HeaderWriter<'_>) {
    match origin {
        Some(origin) => {
            let e = origin.epoch.to_le_bytes();
            let s = origin.seq.to_le_bytes();
            out.extend_from_slice(&[e[0], e[1], s[0], s[1]]);
        }
        None => out.extend_from_slice(&[0, 0]),
    }
}

/// Read the origin field. An epoch of 0 is no origin; a nonzero epoch with a
/// zero sequence is malformed.
#[inline]
pub(super) fn read_origin(r: &mut ByteReader) -> Result<Option<ReliableOrigin>, TelemetryError> {
    let e = r.read_bytes(2)?;
    let epoch = u16::from_le_bytes([e[0], e[1]]);
    if epoch == 0 {
        return Ok(None);
    }
    let s = r.read_bytes(2)?;
    let seq = u16::from_le_bytes([s[0], s[1]]);
    if seq == 0 {
        return Err(TelemetryError::Unpack("frame origin"));
    }
    Ok(Some(ReliableOrigin { epoch, seq }))
}

pub(super) fn read_reliable_header_encoded(
    r: &mut ByteReader,
) -> Result<ReliableHeader, TelemetryError> {
    let wire_flags = r.read_bytes(1)?[0];
    if wire_flags
        & !(RELIABLE_PUBLIC_FLAGS_MASK
            | RELIABLE_WIRE_FLAG_SEQ_PRESENT
            | RELIABLE_WIRE_FLAG_ACK_PRESENT)
        != 0
    {
        return Err(TelemetryError::Unpack("reliable header flags"));
    }
    let seq = if (wire_flags & RELIABLE_WIRE_FLAG_SEQ_PRESENT) != 0 {
        u32::try_from(read_uleb128(r)?)
            .map_err(|_| TelemetryError::Unpack("reliable seq too large"))?
    } else {
        0
    };
    let ack = if (wire_flags & RELIABLE_WIRE_FLAG_ACK_PRESENT) != 0 {
        u32::try_from(read_uleb128(r)?)
            .map_err(|_| TelemetryError::Unpack("reliable ack too large"))?
    } else {
        0
    };
    Ok(ReliableHeader {
        flags: wire_flags & RELIABLE_PUBLIC_FLAGS_MASK,
        seq,
        ack,
    })
}

#[cfg(feature = "std")]
static ADDRESS_BOOK: OnceLock<Mutex<BTreeMap<u32, Arc<str>>>> = OnceLock::new();

#[cfg(feature = "std")]
fn address_book() -> &'static Mutex<BTreeMap<u32, Arc<str>>> {
    ADDRESS_BOOK.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[inline]
pub(crate) fn source_address_for_sender(sender: &str) -> u32 {
    let addr = sender_address_u32(sender);
    remember_source_address(addr, sender);
    addr
}

#[cfg(feature = "std")]
pub(crate) fn remember_source_address(addr: u32, sender: &str) {
    address_book()
        .lock()
        .expect("wire address book poisoned")
        .entry(addr)
        .or_insert_with(|| Arc::<str>::from(sender));
}

#[cfg(not(feature = "std"))]
pub(crate) fn remember_source_address(_addr: u32, _sender: &str) {}

#[cfg(feature = "std")]
pub(super) fn sender_name_for_address(addr: u32) -> Arc<str> {
    address_book()
        .lock()
        .expect("wire address book poisoned")
        .get(&addr)
        .cloned()
        .unwrap_or_else(|| format_sender_address(addr))
}

#[cfg(not(feature = "std"))]
pub(super) fn sender_name_for_address(addr: u32) -> Arc<str> {
    format_sender_address(addr)
}

fn format_sender_address(addr: u32) -> Arc<str> {
    // Format the numeric alias on the stack; only the retained Arc allocates.
    let mut bytes = [0u8; 16];
    let mut start = bytes.len();
    let mut remaining = addr;
    loop {
        start -= 1;
        bytes[start] = b'0' + (remaining % 10) as u8;
        remaining /= 10;
        if remaining == 0 {
            break;
        }
    }
    start -= 6;
    bytes[start..start + 6].copy_from_slice(b"@addr:");
    Arc::from(core::str::from_utf8(&bytes[start..]).expect("numeric alias is ASCII"))
}
