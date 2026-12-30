//! Delta batches (feature `batch-delta`, prototype): several canonical
//! frames in one side frame, grouped by stream, with the per-packet fields
//! and payload of each frame sent as a difference from the previous frame of
//! the same stream, and an optional outer codec over the whole body.
//!
//! A compact bundle ([`super`]) elides header fields equal to the *previous
//! record*, so interleaved streams (IMU, baro, IMU, baro) lose most of it and
//! every payload is sent whole. A batch first groups the waiting frames by
//! stream (same flags, type, source, epoch, endpoints and contract, in the
//! order they were pushed within each stream), writes each group's first
//! frame as a bundle record (relative to the previous group's first frame)
//! and every later frame as a small delta item:
//!
//! ```text
//! batch = 0x6A | bflags | [table check u16 LE, BATCH_TABLE]
//!         | [ULEB128(body length), codec != 0] | body or codec(body) | CRC32-LE
//! bflags = 0x01 node table | 0x02 per-group check | 0x0C codec
//!          (0x00 none, 0x04 lz-lite, 0x08 zstd)
//! body  = ULEB128(base ts) | group+
//! group = ULEB128(items - 1) | ULEB128(head length) | head | item*
//!         | [CRC32-LE over the group's canonical frame CRCs, BATCH_GROUP_CRC]
//! head  = a compact-bundle record, relative to the previous group's head
//! item  = dflags | [canonical flags, D_FLAGS] | [zigzag ts delta, unless D_TS_STEP] | [logical size]
//!         | [zigzag nonce delta, F_NONCE] | [reliable header, unless D_REL_NEXT]
//!         | [origin as canonical, unless D_ORIGIN_NEXT] | payload part
//! dflags = 0x01 D_TS_STEP     ts = previous ts + the previous item's step
//!        | 0x02 D_ORIGIN_NEXT origin = previous origin's next sequence
//!        | 0x80 D_FLAGS       the item's canonical flags differ from the previous
//!                             item's (nonce, compression, reliable header); the
//!                             static bits (epoch, endpoints, contract) never do
//!        | 0x40 D_ORIGIN_DELTA same origin epoch; zigzag ULEB128 of
//!                             (sequence - previous - 1) follows the reliable header
//!        | 0x04 D_REL_NEXT    reliable header = previous with seq + 1
//!        | 0x30 payload: 0x00 raw (ULEB128 length | bytes)
//!                        0x10 same as the previous payload
//!                        0x20 XOR: same length; bitmap of changed bytes
//!                             (ceil(len / 8) bytes) | XOR of each changed byte
//! ```
//!
//! The receiver rebuilds every canonical frame byte for byte (same packet
//! ID and CRC), so routing, hop and end-to-end reliability, dedupe and
//! forwarding are unchanged. Frames come out grouped: each stream keeps its
//! order; frames of different streams may come out in a different order than
//! they were pushed (a group goes where its stream first appeared).
//!
//! Integrity: one CRC32 covers the whole batch. With [`BATCH_GROUP_CRC`]
//! (only without an outer codec) a damaged batch still delivers each group
//! whose rebuilt frames match the group check. Urgent frames are the
//! writer's caller's business, as for bundles: they never join a batch.

use super::{
    BAD, Fields, MAX_BUNDLE_RECORDS, Reader, checked, nodes, put, put_uleb, read_fields,
    table_check, unzigzag, unzigzag32, write_fields, zigzag, zigzag32,
};
use super::{F_E2E, F_NONCE, F_RELIABLE, F_SIZED, F_STATIC};
use crate::TelemetryResult;
use crate::side_transport::crc32_bytes;
use alloc::vec::Vec;

/// [`BatchWriter::try_push`]'s refusal of a reliable frame under
/// [`BatchOptions::refuse_reliable`].
pub const RELIABLE_REFUSED: crate::TelemetryError =
    crate::TelemetryError::Io("reliable frame not batched");

/// First byte of a delta batch.
pub const BATCH_MARKER: u8 = 0x6A;
/// `bflags`: records may use the node table (a 16-bit check follows).
pub const BATCH_TABLE: u8 = 0x01;
/// `bflags`: every group ends in a check of its rebuilt frames.
pub const BATCH_GROUP_CRC: u8 = 0x02;
const CODEC_MASK: u8 = 0x0C;
const BFLAGS_KNOWN: u8 = BATCH_TABLE | BATCH_GROUP_CRC | CODEC_MASK;
/// Largest batch body (before the outer codec) a receiver accepts.
pub const MAX_BATCH_RAW: usize = 4096;
/// Most frames in one batch.
pub const MAX_BATCH_ITEMS: usize = MAX_BUNDLE_RECORDS;
/// Most payload bytes, summed over its rebuilt frames, one batch carries.
/// Repeated payloads cost a byte each in a batch: without this bound a
/// 4 KiB batch could make a receiver rebuild a quarter of a megabyte.
pub const MAX_BATCH_PAYLOAD: usize = 2 * MAX_BATCH_RAW;

const D_TS_STEP: u8 = 0x01;
const D_ORIGIN_NEXT: u8 = 0x02;
const D_REL_NEXT: u8 = 0x04;
const D_PAYLOAD: u8 = 0x30;
const D_ORIGIN_DELTA: u8 = 0x40;
const D_FLAGS: u8 = 0x80;
const P_RAW: u8 = 0x00;
const P_SAME: u8 = 0x10;
const P_XOR: u8 = 0x20;

/// Outer codec over a batch body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OuterCodec {
    /// No outer codec.
    None,
    /// [`super::lz_lite`]: no decoder memory beyond the body, 512 B encoder table.
    LzLite,
    /// zstd level 1 (needs zstd contexts: tens of KiB on both ends).
    Zstd,
}

impl OuterCodec {
    const fn bits(self) -> u8 {
        match self {
            Self::None => 0x00,
            Self::LzLite => 0x04,
            Self::Zstd => 0x08,
        }
    }
}

/// How a [`BatchWriter`] builds a batch.
#[derive(Clone, Copy, Debug)]
pub struct BatchOptions {
    /// Outer codec to try at [`BatchWriter::finish`]; it is used only when
    /// the result is smaller.
    pub codec: OuterCodec,
    /// Per-group checks (ignored with an outer codec, which loses the whole
    /// body on any damage).
    pub group_crc: bool,
    /// Largest batch, before the outer codec, [`BatchWriter::try_push`] builds.
    pub max_raw_bytes: usize,
    /// Use the node table ([`super::set_node_table`]) when one is set. The
    /// table is not negotiated: a receiver whose table differs rejects the
    /// batch, so the router's own batches never use it.
    pub node_table: bool,
    /// Refuse frames carrying a reliable header ([`BatchWriter::try_push`]
    /// returns an error). The router sets it: it never batches reliable
    /// types, and this keeps a frame that slipped past its type checks from
    /// waiting behind its own retransmission timer.
    pub refuse_reliable: bool,
}

impl Default for BatchOptions {
    fn default() -> Self {
        Self {
            codec: OuterCodec::None,
            group_crc: false,
            max_raw_bytes: MAX_BATCH_RAW,
            node_table: true,
            refuse_reliable: false,
        }
    }
}

/// Is `bytes` a delta batch (by its first byte)?
#[inline]
pub fn is_batch(bytes: &[u8]) -> bool {
    bytes.first() == Some(&BATCH_MARKER)
}

/// The frame fields that make a stream (a group shares all of them). The
/// per-packet flag bits (nonce, compression, reliable header) may change
/// from item to item, so a stream is never split (or reordered) by them.
fn same_stream(a: &Fields<'_>, b: &Fields<'_>) -> bool {
    a.flags & F_STATIC == b.flags & F_STATIC
        && a.ty == b.ty
        && a.src == b.src
        && a.rest == b.rest
        && a.origin_field == b.origin_field
}

fn next_origin(o: (u16, u16)) -> (u16, u16) {
    if o.0 == 0 {
        return o;
    }
    let s = o.1.wrapping_add(1);
    (o.0, if s == 0 { 1 } else { s })
}

/// The reliable header after `prev`: the same flags and ACK, the sequence
/// plus one (an unsequenced header repeats unchanged).
fn next_rel(prev: &[u8], out: &mut Vec<u8>) -> Option<()> {
    out.clear();
    let mut r = Reader { buf: prev, off: 0 };
    let wire = r.byte()?;
    put(out, &[wire]);
    if wire & 0x04 != 0 {
        put_uleb(out, r.uleb()?.checked_add(1)?);
    }
    if wire & 0x08 != 0 {
        put_uleb(out, r.uleb()?);
    }
    (r.off == prev.len()).then_some(())
}

/// Parse a canonical frame already known to be valid (CRC not re-checked).
fn fields_of(frame: &[u8]) -> Option<Fields<'_>> {
    let mut f = Fields::default();
    read_fields(
        frame.get(..frame.len().checked_sub(4)?)?,
        false,
        true,
        false,
        &mut f,
    )?;
    Some(f)
}

/// Write item `c` relative to the previous frame `p` of its stream.
fn write_item(c: &Fields<'_>, p: &Fields<'_>, step: &mut u64, out: &mut Vec<u8>) {
    let mut d = 0u8;
    let delta = c.ts.wrapping_sub(p.ts);
    if delta == *step {
        d |= D_TS_STEP;
    }
    *step = delta;
    if c.origin_field && c.origin == next_origin(p.origin) {
        d |= D_ORIGIN_NEXT;
    } else if c.origin_field && c.origin.0 != 0 && c.origin.0 == p.origin.0 {
        // One origin counter per router across every type: a stream's
        // consecutive frames skip the other streams' sequences.
        d |= D_ORIGIN_DELTA;
    }
    let mut rel = Vec::new();
    if c.flags & F_RELIABLE != 0 && next_rel(p.rel, &mut rel).is_some() && rel == c.rel {
        d |= D_REL_NEXT;
    }
    let (pc, pp) = (c.payload, p.payload);
    let mode = if pc == pp {
        P_SAME
    } else if pc.len() == pp.len() {
        let changed = pc.iter().zip(pp).filter(|(a, b)| a != b).count();
        if pc.len().div_ceil(8) + changed
            < crate::wire_format::uleb128_size(pc.len() as u64) + pc.len()
        {
            P_XOR
        } else {
            P_RAW
        }
    } else {
        P_RAW
    };
    d |= mode;
    if c.flags != p.flags {
        d |= D_FLAGS;
    }
    put(out, &[d]);
    if d & D_FLAGS != 0 {
        put(out, &[c.flags]);
    }
    if d & D_TS_STEP == 0 {
        put_uleb(out, zigzag(delta));
    }
    if c.flags & F_SIZED != 0 {
        put_uleb(out, u64::from(c.size));
    }
    if c.flags & F_NONCE != 0 {
        put_uleb(
            out,
            u64::from(zigzag32(
                u32::from(c.nonce).wrapping_sub(u32::from(p.nonce)),
            )),
        );
    }
    if c.flags & F_RELIABLE != 0 && d & D_REL_NEXT == 0 {
        put(out, c.rel);
    }
    if d & D_ORIGIN_DELTA != 0 {
        let gap = c.origin.1.wrapping_sub(p.origin.1).wrapping_sub(1) as i16;
        put_uleb(out, u64::from(zigzag32(gap as i32 as u32)));
    } else if c.origin_field && d & D_ORIGIN_NEXT == 0 {
        put(out, &c.origin.0.to_le_bytes());
        if c.origin.0 != 0 {
            put(out, &c.origin.1.to_le_bytes());
        }
    }
    match mode {
        P_RAW => {
            put_uleb(out, pc.len() as u64);
            put(out, pc);
        }
        P_XOR => {
            let at = out.len();
            out.resize(at + pc.len().div_ceil(8), 0);
            for (i, (a, b)) in pc.iter().zip(pp).enumerate() {
                if a != b {
                    out[at + i / 8] |= 1 << (i % 8);
                }
            }
            for (a, b) in pc.iter().zip(pp) {
                if a != b {
                    put(out, &[a ^ b]);
                }
            }
        }
        _ => {}
    }
}

struct Group {
    /// The group's first frame, as a record relative to the previous head.
    head: Vec<u8>,
    /// Its canonical frame (the stream key and the next head's reference).
    head_frame: Vec<u8>,
    /// The stream's latest frame (the next item's reference).
    last: Vec<u8>,
    items: Vec<u8>,
    count: usize,
    step: u64,
    /// The canonical CRC32s of the group's frames, in order.
    crcs: Vec<u8>,
    /// The writer's frame count when this group last grew.
    last_push: usize,
    /// The type of the group's frames, and whether they carry a reliable header.
    ty: u32,
    reliable: bool,
}

impl Group {
    fn wire_len(&self, group_crc: bool) -> usize {
        let uleb = crate::wire_format::uleb128_size;
        uleb((self.count - 1) as u64)
            + uleb(self.head.len() as u64)
            + self.head.len()
            + self.items.len()
            + if group_crc { 4 } else { 0 }
    }
}

/// Builds one delta batch from canonical frames (see the module docs).
///
/// Push frames in the caller's priority order; frames of one stream keep
/// their order. A frame that cannot join (not canonical, sealed, damaged)
/// is an error; one that would pass `max_raw_bytes` or [`MAX_BATCH_ITEMS`]
/// is refused with `Ok(false)` and the batch is unchanged.
pub struct BatchWriter {
    opts: BatchOptions,
    groups: Vec<Group>,
    count: usize,
    base_ts: u64,
    /// Payload bytes of the frames pushed so far.
    payload: usize,
    /// Tests build over-bound batches to check the reader's bound.
    #[cfg(test)]
    unbounded: bool,
}

impl BatchWriter {
    /// An empty writer.
    pub fn new(opts: BatchOptions) -> Self {
        Self {
            opts,
            groups: Vec::new(),
            count: 0,
            base_ts: 0,
            payload: 0,
            #[cfg(test)]
            unbounded: false,
        }
    }

    /// A writer without the payload bound (tests of the reader's bound).
    #[cfg(test)]
    pub(crate) fn unbounded(mut self) -> Self {
        self.unbounded = true;
        self
    }

    fn table(&self) -> bool {
        self.opts.node_table && !nodes().is_empty()
    }

    fn group_crc(&self) -> bool {
        self.opts.group_crc && self.opts.codec == OuterCodec::None
    }

    /// Frames in the batch so far.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Whether nothing was pushed yet.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Heap bytes the writer holds now (its buffers' capacities), for
    /// memory budgeting.
    pub fn heap_bytes(&self) -> usize {
        self.groups.capacity() * core::mem::size_of::<Group>()
            + self
                .groups
                .iter()
                .map(|g| {
                    g.head.capacity()
                        + g.head_frame.capacity()
                        + g.last.capacity()
                        + g.items.capacity()
                        + g.crcs.capacity()
                })
                .sum::<usize>()
    }

    /// Bytes the batch would have if finished now without an outer codec.
    pub fn raw_len(&self) -> usize {
        self.head_len() + self.body_len() + 4
    }

    fn head_len(&self) -> usize {
        2 + if self.table() { 2 } else { 0 }
    }

    fn body_len(&self) -> usize {
        if self.count == 0 {
            return 0;
        }
        let gc = self.group_crc();
        crate::wire_format::uleb128_size(self.base_ts)
            + self.groups.iter().map(|g| g.wire_len(gc)).sum::<usize>()
    }

    /// Append `frame` when it fits: `Ok(true)` when added, `Ok(false)` when
    /// it would not fit. An error: not a canonical frame, or a reliable one
    /// under [`BatchOptions::refuse_reliable`].
    pub fn try_push(&mut self, frame: &[u8]) -> TelemetryResult<bool> {
        let c = super::parse_canonical(frame).ok_or(BAD)?;
        let reliable = c.flags & F_RELIABLE != 0;
        if reliable && self.opts.refuse_reliable {
            return Err(RELIABLE_REFUSED);
        }
        let payload = self.payload + c.payload.len();
        let over = payload > MAX_BATCH_PAYLOAD;
        #[cfg(test)]
        let over = over && !self.unbounded;
        if self.count == MAX_BATCH_ITEMS || over {
            return Ok(false);
        }
        let before = self.raw_len();
        let gc = self.group_crc();
        // Hop sequences are per side and type: a frame with a reliable
        // header joins its stream's latest group only when no frame of its
        // type with a reliable header went to another group since, so the
        // receiver sees each type's sequences in order.
        let found = self
            .groups
            .iter()
            .rposition(|g| fields_of(&g.last).is_some_and(|p| same_stream(&p, &c)))
            .filter(|&i| {
                !reliable
                    || !self.groups.iter().enumerate().any(|(k, o)| {
                        k != i
                            && o.reliable
                            && o.ty == c.ty
                            && o.last_push > self.groups[i].last_push
                    })
            });
        let crc = &frame[frame.len() - 4..];
        if let Some(i) = found {
            let g = &mut self.groups[i];
            let p = fields_of(&g.last).ok_or(BAD)?;
            let mut item = Vec::new();
            let mut step = g.step;
            write_item(&c, &p, &mut step, &mut item);
            let grown = before + item.len() + crate::wire_format::uleb128_size(g.count as u64)
                - crate::wire_format::uleb128_size((g.count - 1) as u64);
            if grown > self.opts.max_raw_bytes.min(MAX_BATCH_RAW) {
                return Ok(false);
            }
            g.step = step;
            put(&mut g.items, &item);
            g.count += 1;
            g.last_push = self.count;
            g.reliable |= reliable;
            g.last.clear();
            put(&mut g.last, frame);
            put(&mut g.crcs, crc);
        } else {
            let prev = match self.groups.last() {
                Some(g) => Some(fields_of(&g.head_frame).ok_or(BAD)?),
                None => None,
            };
            let mut head = Vec::new();
            write_fields(&c, true, self.table(), prev.as_ref(), &mut head);
            let g = Group {
                head,
                head_frame: frame.to_vec(),
                last: frame.to_vec(),
                items: Vec::new(),
                count: 1,
                step: 0,
                crcs: crc.to_vec(),
                last_push: self.count,
                ty: c.ty,
                reliable,
            };
            let base = if self.count == 0 { c.ts } else { self.base_ts };
            let grown = before
                + g.wire_len(gc)
                + if self.count == 0 {
                    crate::wire_format::uleb128_size(base)
                } else {
                    0
                };
            if grown > self.opts.max_raw_bytes.min(MAX_BATCH_RAW) {
                return Ok(false);
            }
            self.base_ts = base;
            self.groups.push(g);
        }
        self.count += 1;
        self.payload = payload;
        Ok(true)
    }

    /// The finished batch, or `None` when nothing was pushed.
    pub fn finish(self) -> Option<Vec<u8>> {
        self.encode(self.opts.codec)
    }

    /// The batch as it stands, with `codec` as the outer codec (used only
    /// when smaller), leaving the writer unchanged. A writer built with
    /// group checks keeps its codec choice from [`BatchOptions`].
    pub fn encode(&self, codec: OuterCodec) -> Option<Vec<u8>> {
        if self.count == 0 {
            return None;
        }
        let codec = if self.opts.group_crc {
            self.opts.codec
        } else {
            codec
        };
        let gc = self.group_crc();
        let mut body = Vec::with_capacity(self.body_len());
        put_uleb(&mut body, self.base_ts);
        for g in &self.groups {
            put_uleb(&mut body, (g.count - 1) as u64);
            put_uleb(&mut body, g.head.len() as u64);
            put(&mut body, &g.head);
            put(&mut body, &g.items);
            if gc {
                put(&mut body, &crc32_bytes(&g.crcs).to_le_bytes());
            }
        }
        let table = self.table();
        let mut bflags = if table { BATCH_TABLE } else { 0 } | if gc { BATCH_GROUP_CRC } else { 0 };
        let mut packed = Vec::new();
        match codec {
            OuterCodec::None => {}
            OuterCodec::LzLite => super::lz_lite::compress(&body, &mut packed),
            #[cfg(not(feature = "batch-zstd"))]
            OuterCodec::Zstd => {}
            #[cfg(feature = "batch-zstd")]
            OuterCodec::Zstd => {
                packed.resize(body.len(), 0);
                match crate::zstd_codec::compress(&body, &mut packed[..], 1) {
                    Some(n) => packed.truncate(n),
                    None => packed.clear(),
                }
            }
        }
        let use_codec = !packed.is_empty()
            && packed.len() + crate::wire_format::uleb128_size(body.len() as u64) < body.len();
        let mut out = Vec::with_capacity(body.len() + 8);
        if use_codec {
            bflags |= codec.bits();
        }
        put(&mut out, &[BATCH_MARKER, bflags]);
        if table {
            put(&mut out, &table_check());
        }
        if use_codec {
            put_uleb(&mut out, body.len() as u64);
            put(&mut out, &packed);
        } else {
            put(&mut out, &body);
        }
        let crc = crc32_bytes(&out);
        put(&mut out, &crc.to_le_bytes());
        Some(out)
    }
}

/// Pack canonical frames, in the given order, into one batch.
pub fn pack_batch(frames: &[&[u8]], opts: BatchOptions) -> TelemetryResult<Vec<u8>> {
    let mut w = BatchWriter::new(opts);
    for f in frames {
        if !w.try_push(f)? {
            return Err(BAD);
        }
    }
    w.finish().ok_or(BAD)
}

type Visitor<'v> = &'v mut dyn FnMut(&[u8]) -> TelemetryResult<()>;

/// Decode one group's items after its head (`cur`), handing each rebuilt
/// canonical frame to `emit`.
fn walk_items<'a>(
    r: &mut Reader<'a>,
    head: &Fields<'a>,
    n: usize,
    rebuild: bool,
    canonical: &mut Vec<u8>,
    payload_total: &mut usize,
    emit: &mut dyn FnMut(&[u8]),
) -> Option<()> {
    let mut flags = head.flags;
    let mut ts = head.ts;
    let mut step = 0u64;
    let mut nonce = head.nonce;
    let mut rel: Vec<u8> = head.rel.to_vec();
    let mut origin = head.origin;
    let mut payload: Vec<u8> = head.payload.to_vec();
    let mut scratch = Vec::new();
    for _ in 0..n {
        let d = r.byte()?;
        if d & (D_ORIGIN_NEXT | D_ORIGIN_DELTA) == D_ORIGIN_NEXT | D_ORIGIN_DELTA {
            return None;
        }
        if d & D_FLAGS != 0 {
            flags = r.byte()?;
            // Same static header; never sealed; a contract that declares a
            // reliable header keeps it.
            if flags & F_STATIC != head.flags & F_STATIC
                || flags & F_E2E != 0
                || (flags & F_RELIABLE == 0 && super::contract_declares_reliable(head.rest, flags))
            {
                return None;
            }
        }
        let delta = if d & D_TS_STEP != 0 {
            step
        } else {
            unzigzag(r.uleb()?)
        };
        step = delta;
        ts = ts.wrapping_add(delta);
        let size = if flags & F_SIZED != 0 {
            Some(r.u32()?)
        } else {
            None
        };
        if flags & F_NONCE != 0 {
            let v = u32::from(nonce).wrapping_add(unzigzag32(r.u32()?));
            nonce = u16::try_from(v).ok()?;
        } else {
            nonce = 0;
        }
        if flags & F_RELIABLE != 0 {
            if d & D_REL_NEXT != 0 {
                next_rel(&rel, &mut scratch)?;
                core::mem::swap(&mut rel, &mut scratch);
            } else {
                let raw = r.reliable(flags)?;
                rel.clear();
                rel.extend_from_slice(raw);
            }
        } else if d & D_REL_NEXT != 0 {
            return None;
        } else {
            rel.clear();
        }
        if head.origin_field {
            if d & D_ORIGIN_NEXT != 0 {
                origin = next_origin(origin);
            } else if d & D_ORIGIN_DELTA != 0 {
                if origin.0 == 0 {
                    return None;
                }
                let gap = unzigzag32(r.u32()?);
                let seq = (u32::from(origin.1).wrapping_add(1).wrapping_add(gap)) as u16;
                if seq == 0 {
                    return None;
                }
                origin.1 = seq;
            } else {
                let e = r.take(2)?;
                let epoch = u16::from_le_bytes([e[0], e[1]]);
                let seq = if epoch != 0 {
                    let q = r.take(2)?;
                    u16::from_le_bytes([q[0], q[1]])
                } else {
                    0
                };
                if epoch != 0 && seq == 0 {
                    return None;
                }
                origin = (epoch, seq);
            }
        } else if d & (D_ORIGIN_NEXT | D_ORIGIN_DELTA) != 0 {
            return None;
        }
        match d & D_PAYLOAD {
            P_RAW => {
                let len = r.len()?;
                let bytes = r.take(len)?;
                payload.clear();
                payload.extend_from_slice(bytes);
            }
            P_SAME => {}
            P_XOR => {
                let mask = r.take(payload.len().div_ceil(8))?;
                for i in 0..payload.len() {
                    if mask[i / 8] & (1 << (i % 8)) != 0 {
                        payload[i] ^= r.byte()?;
                    }
                }
            }
            _ => return None,
        }
        *payload_total = payload_total
            .checked_add(payload.len())
            .filter(|t| *t <= MAX_BATCH_PAYLOAD)?;
        // ACK-only frames carry no payload; the rebuilt frame must parse
        // like any other.
        let f = Fields {
            flags,
            ts,
            nonce,
            rel: &rel,
            origin,
            payload: &payload,
            size: size.unwrap_or(u32::try_from(payload.len()).ok()?),
            ..*head
        };
        if rebuild {
            write_fields(&f, false, false, None, canonical);
            emit(canonical);
        }
    }
    Some(())
}

/// Walk every group; with `each`, hand over rebuilt frames. `damaged`: the
/// batch CRC failed and only groups passing their own check are delivered.
fn walk(
    body: &[u8],
    table: bool,
    group_crc: bool,
    damaged: bool,
    mut each: Option<Visitor<'_>>,
) -> TelemetryResult<usize> {
    let mut r = Reader { buf: body, off: 0 };
    let mut head = Fields {
        ts: r.uleb().ok_or(BAD)?,
        ..Fields::default()
    };
    let mut total = 0usize;
    let mut payload_total = 0usize;
    let mut delivered = 0usize;
    let mut canonical = Vec::new();
    let mut held: Vec<Vec<u8>> = Vec::new();
    let mut first = true;
    while r.off < r.buf.len() {
        let n = r.len().ok_or(BAD)?;
        let hlen = r.len().ok_or(BAD)?;
        let rec = r.take(hlen).ok_or(BAD)?;
        total = n
            .checked_add(1)
            .and_then(|g| total.checked_add(g))
            .filter(|t| *t <= MAX_BATCH_ITEMS)
            .ok_or(BAD)?;
        let parsed = read_fields(rec, true, first, table, &mut head);
        first = false;
        if parsed.is_none() {
            return Err(BAD);
        }
        payload_total = payload_total
            .checked_add(head.payload.len())
            .filter(|t| *t <= MAX_BATCH_PAYLOAD)
            .ok_or(BAD)?;
        let mut crcs: Vec<u8> = Vec::new();
        held.clear();
        // The validation pass rebuilds frames only for the group checks.
        let rebuild = each.is_some() || group_crc;
        let buffer = damaged;
        let mut emit_one = |frame: &[u8], held: &mut Vec<Vec<u8>>| {
            crcs.extend_from_slice(&frame[frame.len() - 4..]);
            if buffer {
                held.push(frame.to_vec());
            } else if let Some(each) = each.as_mut()
                && each(frame).is_ok()
            {
                delivered += 1;
            }
        };
        if rebuild {
            write_fields(&head, false, false, None, &mut canonical);
            emit_one(&canonical, &mut held);
        }
        let mut items_ok = walk_items(
            &mut r,
            &head,
            n,
            rebuild,
            &mut canonical,
            &mut payload_total,
            &mut |f| emit_one(f, &mut held),
        );
        if group_crc {
            let ok = r
                .take(4)
                .is_some_and(|c| c == crc32_bytes(&crcs).to_le_bytes());
            if !ok {
                if !damaged {
                    return Err(BAD);
                }
                items_ok = None;
            }
        }
        if items_ok.is_none() {
            // An intact batch holds what its writer wrote: malformed. A
            // damaged one cannot be resynchronised past a bad group.
            if damaged {
                break;
            }
            return Err(BAD);
        }
        if buffer && let Some(each) = each.as_mut() {
            for f in held.iter() {
                if each(f).is_ok() {
                    delivered += 1;
                }
            }
        }
    }
    if total == 0 {
        return Err(BAD);
    }
    Ok(if each.is_some() { delivered } else { total })
}

/// Verify a batch and hand each rebuilt canonical frame to `each`. A frame
/// `each` refuses does not stop the rest. Returns the frames accepted.
pub fn unpack_batch(
    bytes: &[u8],
    each: &mut dyn FnMut(&[u8]) -> TelemetryResult<()>,
) -> TelemetryResult<usize> {
    if !is_batch(bytes) || bytes.len() < 6 {
        return Err(BAD);
    }
    let bflags = bytes[1];
    if bflags & !BFLAGS_KNOWN != 0 {
        return Err(BAD);
    }
    let table = bflags & BATCH_TABLE != 0;
    let codec = bflags & CODEC_MASK;
    let group_crc = bflags & BATCH_GROUP_CRC != 0;
    let intact = checked(bytes).is_some();
    if !intact && !(group_crc && codec == 0) {
        return Err(BAD);
    }
    let data = &bytes[..bytes.len() - 4];
    let mut r = Reader { buf: data, off: 2 };
    if table && (nodes().is_empty() || r.take(2) != Some(&table_check()[..])) {
        return Err(BAD);
    }
    let mut owned = Vec::new();
    let body: &[u8] = match codec {
        0 => r.rest(),
        0x04 | 0x08 => {
            if group_crc {
                return Err(BAD);
            }
            let raw = r.len().filter(|n| *n <= MAX_BATCH_RAW).ok_or(BAD)?;
            let src = r.rest();
            if codec == 0x04 {
                super::lz_lite::decompress(src, raw, &mut owned).ok_or(BAD)?;
            } else {
                #[cfg(not(feature = "batch-zstd"))]
                {
                    crate::routing_config::note_unadvertised_zstd();
                    return Err(BAD);
                }
                #[cfg(feature = "batch-zstd")]
                {
                    crate::routing_config::note_zstd_received();
                    owned.resize(raw, 0);
                    let n = crate::zstd_codec::decompress(src, &mut owned[..]).ok_or(BAD)?;
                    if n != raw {
                        return Err(BAD);
                    }
                }
            }
            &owned
        }
        _ => return Err(BAD),
    };
    if body.len() > MAX_BATCH_RAW {
        return Err(BAD);
    }
    if intact {
        // Parse everything first: a malformed batch delivers nothing.
        walk(body, table, group_crc, false, None)?;
        walk(body, table, group_crc, false, Some(each))
    } else {
        walk(body, table, group_crc, true, Some(each))
    }
}

/// Verify a batch and return its rebuilt canonical frames.
pub fn unpack_batch_frames(bytes: &[u8]) -> TelemetryResult<Vec<Vec<u8>>> {
    let mut frames = Vec::new();
    unpack_batch(bytes, &mut |f| {
        frames.push(f.to_vec());
        Ok(())
    })?;
    Ok(frames)
}
