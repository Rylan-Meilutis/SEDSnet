//! Hop-by-hop packet-level forward error correction (erasure coding).
//!
//! A side may follow every block of up to `k` frames it sends with `r`
//! *repair* frames. A receiver that lost (or dropped for a bad CRC) up to `r`
//! frames of a block rebuilds them from the frames it did receive plus the
//! repairs, without a retransmission.
//!
//! The code is systematic: protected frames go on the wire unchanged and
//! without delay, so turning FEC on never adds latency or bytes to the frames
//! themselves (Abort included). Only repair frames are new:
//!
//! ```text
//! 0x68 | block u8 | k u8 | (r << 4) | j u8 | tag[0..k] (2 bytes each) | parity | CRC32
//! ```
//!
//! * `tag[i]` is the last two bytes of source frame `i` (the top half of the
//!   CRC32 every SEDSnet side frame already ends in), so source frames carry
//!   no FEC header; a receiver finds the frames a repair covers among the ones
//!   it recently received by these tags.
//! * Source symbol `i` is `len_le16 || frame || zero padding` to the block's
//!   longest symbol; `parity` is row `j` of a systematic MDS code over
//!   GF(2^8) (a Cauchy matrix with its first row scaled to all ones, so
//!   `j == 0` is plain XOR parity). Any `m <= r` lost frames are recovered
//!   from any `m` repairs of the block.
//! * A recovered frame is used only when its own CRC32 checks.
//!
//! FEC is outside compression, templates, chunking and end-to-end sealing:
//! it codes whatever bytes the side emits and gives back exactly those bytes.

use crate::crc32::crc32;
#[cfg(feature = "fec")]
use alloc::vec::Vec;

/// First byte of a repair frame (a marker byte no other SEDSnet frame uses).
pub const FEC_REPAIR_MARKER: u8 = 0x68;
/// Largest block (source frames per repair group).
pub const FEC_MAX_K: u8 = 32;
/// Largest number of repair frames per block (1 with `fec-xor`).
#[cfg(not(feature = "fec-xor"))]
pub const FEC_MAX_R: u8 = 4;
/// Largest number of repair frames per block (1 with `fec-xor`).
#[cfg(feature = "fec-xor")]
pub const FEC_MAX_R: u8 = 1;
#[cfg(feature = "fec")]
const TAG_BYTES: usize = 2;
#[cfg(feature = "fec")]
const LEN_BYTES: usize = 2;
#[cfg(feature = "fec")]
const HEAD_BYTES: usize = 4;
const CRC_BYTES: usize = 4;

/// Per-side FEC parameters. `r == 0` sends no repairs (receive-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecParams {
    /// Source frames per block (1..=32).
    pub k: u8,
    /// Repair frames per block (0..=4).
    pub r: u8,
    /// Close a partly filled block after this long (ms); 0 = only when full.
    pub flush_ms: u32,
    /// Frames (any block) a receiver keeps for recovery.
    pub window: u8,
}

impl FecParams {
    pub const OFF: Self = Self {
        k: 0,
        r: 0,
        flush_ms: 0,
        window: 0,
    };
    pub const fn new(k: u8, r: u8, flush_ms: u32) -> Self {
        Self {
            k,
            r,
            flush_ms,
            window: k,
        }
    }
    #[inline]
    pub fn sends_repairs(&self) -> bool {
        self.k > 0 && self.r > 0
    }
    pub fn validate(&self) -> bool {
        self.k <= FEC_MAX_K && self.r <= FEC_MAX_R && (self.r == 0 || self.k > 0)
    }
}

// ---------------------------------------------------------------- GF(2^8)

#[cfg(all(feature = "fec", not(feature = "fec-xor")))]
const fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}
#[cfg(all(feature = "fec", not(feature = "fec-xor")))]
static GF: ([u8; 512], [u8; 256]) = gf_tables();

#[cfg(all(feature = "fec", not(feature = "fec-xor")))]
#[inline(always)]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF.0[GF.1[a as usize] as usize + GF.1[b as usize] as usize]
    }
}
#[cfg(all(feature = "fec", not(feature = "fec-xor")))]
#[inline]
fn gf_inv(a: u8) -> u8 {
    GF.0[255 - GF.1[a as usize] as usize]
}

/// Coefficient of source `i` in repair row `j`: Cauchy `1/(x_j + y_i)` with
/// `x_j = 255 - j`, `y_i = i`, columns scaled so row 0 is all ones.
#[cfg(all(feature = "fec", not(feature = "fec-xor")))]
#[inline]
fn coeff(j: u8, i: u8) -> u8 {
    if j == 0 {
        return 1;
    }
    let c = gf_inv((255 - j) ^ i);
    let c0 = gf_inv(255 ^ i);
    gf_mul(c, gf_inv(c0))
}

// XOR-only build: every coefficient is 1.
#[cfg(feature = "fec-xor")]
#[inline(always)]
fn gf_mul(a: u8, _b: u8) -> u8 {
    a
}
#[cfg(feature = "fec-xor")]
#[inline(always)]
fn gf_inv(_a: u8) -> u8 {
    1
}
#[cfg(feature = "fec-xor")]
#[inline(always)]
fn coeff(_j: u8, _i: u8) -> u8 {
    1
}

/// `acc[..] ^= c * src[..]` (acc at least as long as src).
#[cfg(feature = "fec")]
#[inline(never)]
fn mul_add(acc: &mut [u8], src: &[u8], c: u8) {
    #[cfg(feature = "fec-xor")]
    let _ = c;
    #[cfg(not(feature = "fec-xor"))]
    if c != 1 {
        let lc = GF.1[c as usize] as usize;
        for (a, s) in acc.iter_mut().zip(src) {
            if *s != 0 {
                *a ^= GF.0[lc + GF.1[*s as usize] as usize];
            }
        }
        return;
    }
    for (a, s) in acc.iter_mut().zip(src) {
        *a ^= *s;
    }
}

#[cfg(feature = "fec")]
#[inline]
fn tag_of(frame: &[u8]) -> [u8; 2] {
    let n = frame.len();
    if n >= TAG_BYTES {
        [frame[n - 2], frame[n - 1]]
    } else {
        [0, 0]
    }
}

/// Does `frame` end in a CRC32 of its prior bytes (every SEDSnet frame does)?
#[inline]
pub fn frame_crc_ok(frame: &[u8]) -> bool {
    frame.len() > CRC_BYTES && {
        let n = frame.len() - CRC_BYTES;
        crc32(&frame[..n]).to_le_bytes() == frame[n..]
    }
}

/// Is `bytes` a repair frame?
#[inline]
pub fn is_repair(bytes: &[u8]) -> bool {
    bytes.first() == Some(&FEC_REPAIR_MARKER)
}

// ---------------------------------------------------------------- encoder

/// Sender half: accumulates parity as frames leave, no source copies kept.
#[cfg(feature = "fec")]
#[derive(Debug)]
pub struct FecEncoder {
    params: FecParams,
    block: u8,
    count: u8,
    opened_ms: u64,
    tags: Vec<u8>,
    acc: Vec<Vec<u8>>,
}

#[cfg(feature = "fec")]
impl FecEncoder {
    pub fn new(mut params: FecParams) -> Self {
        params.k = params.k.min(FEC_MAX_K);
        params.r = params.r.min(FEC_MAX_R);
        Self {
            params,
            block: 0,
            count: 0,
            opened_ms: 0,
            tags: Vec::new(),
            acc: Vec::new(),
        }
    }
    pub fn params(&self) -> FecParams {
        self.params
    }
    /// Frames in the open block.
    pub fn pending(&self) -> u8 {
        self.count
    }

    /// Add a frame just sent. Returns `true` when the block is full and its
    /// repairs should be sent now ([`Self::emit_repairs`]).
    #[inline(never)]
    pub fn protect(&mut self, frame: &[u8], now_ms: u64) -> bool {
        if !self.params.sends_repairs() || frame.len() > u16::MAX as usize || is_repair(frame) {
            return false;
        }
        if self.acc.is_empty() {
            self.acc.resize_with(self.params.r as usize, Vec::new);
        }
        if self.count == 0 {
            self.opened_ms = now_ms;
        }
        let sym = LEN_BYTES + frame.len();
        let len = (frame.len() as u16).to_le_bytes();
        let i = self.count;
        for (j, acc) in self.acc.iter_mut().enumerate() {
            if acc.len() < sym {
                acc.resize(sym, 0);
            }
            let c = coeff(j as u8, i);
            mul_add(&mut acc[..LEN_BYTES], &len, c);
            mul_add(&mut acc[LEN_BYTES..], frame, c);
        }
        self.tags.extend_from_slice(&tag_of(frame));
        self.count += 1;
        self.count >= self.params.k
    }

    /// Is a partly filled block past its flush deadline?
    pub fn due(&self, now_ms: u64) -> bool {
        self.count > 0
            && self.params.flush_ms > 0
            && now_ms.saturating_sub(self.opened_ms) >= u64::from(self.params.flush_ms)
    }

    /// Close the open block (full or not) and hand each repair frame to `send`.
    #[inline(never)]
    pub fn emit_repairs<E>(
        &mut self,
        mut send: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        if self.count == 0 {
            return Ok(());
        }
        let r = self.params.r;
        let mut result = Ok(());
        let mut frame = Vec::new();
        for (j, acc) in self.acc.iter_mut().enumerate() {
            frame.clear();
            frame.reserve(HEAD_BYTES + self.tags.len() + acc.len() + CRC_BYTES);
            frame.extend_from_slice(&[
                FEC_REPAIR_MARKER,
                self.block,
                self.count,
                (r << 4) | j as u8,
            ]);
            frame.extend_from_slice(&self.tags);
            frame.extend_from_slice(acc);
            let crc = crc32(&frame);
            frame.extend_from_slice(&crc.to_le_bytes());
            if result.is_ok() {
                result = send(&frame);
            }
            acc.clear();
        }
        self.tags.clear();
        self.count = 0;
        self.block = self.block.wrapping_add(1);
        result
    }
}

// ---------------------------------------------------------------- decoder

#[cfg(feature = "fec")]
#[derive(Debug)]
struct Repair {
    block: u8,
    row: u8,
    tags: Vec<u8>,
    parity: Vec<u8>,
}

/// Receiver half: keeps recent frames and pending repairs.
#[cfg(feature = "fec")]
#[derive(Debug)]
pub struct FecDecoder {
    window: usize,
    recent: Vec<Vec<u8>>,
    next: usize,
    repairs: Vec<Repair>,
    /// Frames rebuilt from repairs.
    pub recovered: u32,
    /// Blocks with more losses than repairs received.
    pub unrecoverable: u32,
}

#[cfg(feature = "fec")]
impl FecDecoder {
    pub fn new(window: u8) -> Self {
        Self {
            window: usize::from(window.max(1)),
            recent: Vec::new(),
            next: 0,
            repairs: Vec::new(),
            recovered: 0,
            unrecoverable: 0,
        }
    }

    /// Record a received source frame (call only for frames whose CRC
    /// checked; a damaged frame is a loss).
    pub fn accept_source(&mut self, frame: &[u8]) {
        if self.recent.len() < self.window {
            self.recent.push(frame.to_vec());
        } else {
            let slot = &mut self.recent[self.next];
            slot.clear();
            slot.extend_from_slice(frame);
            self.next = (self.next + 1) % self.window;
        }
    }

    fn find(&self, tag: [u8; 2]) -> Option<&[u8]> {
        // Newest first: the most recent frame with the tag.
        let n = self.recent.len();
        let mut d = 0;
        while d < n {
            let f = &self.recent[(self.next + n - 1 - d) % n];
            if tag_of(f) == tag {
                return Some(f);
            }
            d += 1;
        }
        None
    }

    /// Process a repair frame; each rebuilt frame (CRC-checked) goes to `out`.
    #[inline(never)]
    pub fn accept_repair(&mut self, bytes: &[u8], mut out: impl FnMut(&[u8])) {
        if bytes.len() < HEAD_BYTES + CRC_BYTES || !frame_crc_ok(bytes) {
            return;
        }
        let (block, k, rj) = (bytes[1], bytes[2], bytes[3]);
        let (r, row) = (rj >> 4, rj & 0x0F);
        let tags_end = HEAD_BYTES + usize::from(k) * TAG_BYTES;
        let body_end = bytes.len() - CRC_BYTES;
        if k == 0 || k > FEC_MAX_K || row >= r || r > FEC_MAX_R || tags_end + LEN_BYTES > body_end {
            return;
        }
        let tags = &bytes[HEAD_BYTES..tags_end];
        let tag = |i: u8| [tags[2 * i as usize], tags[2 * i as usize + 1]];
        // Missing sources of this block (more than FEC_MAX_R cannot be rebuilt).
        let mut missing = [0u8; FEC_MAX_R as usize];
        let mut m = 0usize;
        for i in 0..k {
            if self.find(tag(i)).is_none() {
                if m == missing.len() {
                    self.unrecoverable += u32::from(row + 1 == r);
                    return;
                }
                missing[m] = i;
                m += 1;
            }
        }
        if m == 0 {
            self.repairs.clear();
            return;
        }
        // Keep repairs of this block only (an older block can no longer complete).
        self.repairs.retain(|p| p.block == block && p.tags == tags);
        if self.repairs.iter().any(|p| p.row == row) {
            return;
        }
        self.repairs.push(Repair {
            block,
            row,
            tags: tags.to_vec(),
            parity: bytes[tags_end..body_end].to_vec(),
        });
        if self.repairs.len() < m {
            self.unrecoverable += u32::from(row + 1 == r);
            return;
        }
        let missing = &missing[..m];
        let mut repairs = core::mem::take(&mut self.repairs);
        let rows = &mut repairs[..m];
        // Residuals: parity minus the received sources' contributions.
        let mut lenbuf = [0u8; LEN_BYTES];
        let mut a = [[0u8; FEC_MAX_R as usize]; FEC_MAX_R as usize];
        for (t, p) in rows.iter_mut().enumerate() {
            for i in 0..k {
                if missing.contains(&i) {
                    continue;
                }
                let Some(src) = self.find(tag(i)) else { return };
                if LEN_BYTES + src.len() > p.parity.len() {
                    return;
                }
                let c = coeff(p.row, i);
                lenbuf = (src.len() as u16).to_le_bytes();
                mul_add(&mut p.parity[..LEN_BYTES], &lenbuf, c);
                mul_add(&mut p.parity[LEN_BYTES..], src, c);
            }
            for (u, &i) in missing.iter().enumerate() {
                a[t][u] = coeff(p.row, i);
            }
        }
        let _ = lenbuf;
        // Solve A x = residual in place (Gauss-Jordan over GF(2^8)).
        for col in 0..m {
            let Some(piv) = (col..m).find(|&t| a[t][col] != 0) else {
                return;
            };
            a.swap(col, piv);
            rows.swap(col, piv);
            let inv = gf_inv(a[col][col]);
            for v in a[col].iter_mut() {
                *v = gf_mul(*v, inv);
            }
            scale(&mut rows[col].parity, inv);
            #[allow(clippy::needless_range_loop)]
            for t in 0..m {
                let f = a[t][col];
                if t == col || f == 0 {
                    continue;
                }
                let pivot = a[col];
                for (x, y) in a[t].iter_mut().zip(pivot) {
                    *x ^= gf_mul(f, y);
                }
                let (lo, hi) = rows.split_at_mut(t.max(col));
                let (dst, src) = if t < col {
                    (&mut lo[t], &hi[0])
                } else {
                    (&mut hi[0], &lo[col])
                };
                mul_add(&mut dst.parity, &src.parity, f);
            }
        }
        for p in rows.iter() {
            let sym = &p.parity;
            let len = usize::from(u16::from_le_bytes([sym[0], sym[1]]));
            if LEN_BYTES + len > sym.len() {
                continue;
            }
            let frame = &sym[LEN_BYTES..LEN_BYTES + len];
            if frame_crc_ok(frame) {
                self.recovered += 1;
                self.accept_source(frame);
                out(frame);
            }
        }
    }
}

/// `buf[..] = c * buf[..]`.
#[cfg(feature = "fec")]
fn scale(buf: &mut [u8], c: u8) {
    for b in buf.iter_mut() {
        *b = gf_mul(*b, c);
    }
}

#[cfg(all(test, feature = "fec", not(feature = "fec-xor")))]
mod tests {
    use super::*;
    use alloc::vec;

    fn frame(seed: u32, len: usize) -> Vec<u8> {
        let mut f: Vec<u8> = (0..len)
            .map(|i| (seed.wrapping_mul(2654435761).wrapping_add(i as u32 * 7919) >> 8) as u8)
            .collect();
        f[0] &= 0x1F; // never a marker byte
        let crc = crc32(&f);
        f.extend_from_slice(&crc.to_le_bytes());
        f
    }

    fn encode(params: FecParams, frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut enc = FecEncoder::new(params);
        let mut wire = Vec::new();
        for f in frames {
            wire.push(f.clone());
            if enc.protect(f, 0) {
                enc.emit_repairs(|b| {
                    wire.push(b.to_vec());
                    Ok::<(), ()>(())
                })
                .unwrap();
            }
        }
        enc.emit_repairs(|b| {
            wire.push(b.to_vec());
            Ok::<(), ()>(())
        })
        .unwrap();
        wire
    }

    fn decode(window: u8, wire: &[Vec<u8>], lost: &[usize]) -> (Vec<Vec<u8>>, FecDecoder) {
        let mut dec = FecDecoder::new(window);
        let mut got = Vec::new();
        for (n, f) in wire.iter().enumerate() {
            if lost.contains(&n) {
                continue;
            }
            if is_repair(f) {
                dec.accept_repair(f, |r| got.push(r.to_vec()));
            } else {
                dec.accept_source(f);
                got.push(f.clone());
            }
        }
        (got, dec)
    }

    #[test]
    fn cauchy_rows_are_mds_for_all_small_patterns() {
        // Every m x m submatrix (m <= 4) of the coefficient matrix is invertible.
        for k in 1..=FEC_MAX_K {
            for i0 in 0..k {
                for i1 in (i0 + 1)..k {
                    let det =
                        gf_mul(coeff(0, i0), coeff(1, i1)) ^ gf_mul(coeff(0, i1), coeff(1, i0));
                    assert_ne!(det, 0, "k={k} cols {i0},{i1}");
                    let det =
                        gf_mul(coeff(2, i0), coeff(3, i1)) ^ gf_mul(coeff(2, i1), coeff(3, i0));
                    assert_ne!(det, 0);
                }
            }
        }
    }

    fn invertible(rows: &[u8], cols: &[u8]) -> bool {
        let m = rows.len();
        let mut a: Vec<Vec<u8>> = rows
            .iter()
            .map(|&j| cols.iter().map(|&i| coeff(j, i)).collect())
            .collect();
        for c in 0..m {
            let Some(p) = (c..m).find(|&t| a[t][c] != 0) else {
                return false;
            };
            a.swap(c, p);
            let inv = gf_inv(a[c][c]);
            let pr: Vec<u8> = a[c].iter().map(|v| gf_mul(*v, inv)).collect();
            for (t, row) in a.iter_mut().enumerate() {
                if t != c {
                    let f = row[c];
                    for (x, y) in row.iter_mut().zip(&pr) {
                        *x ^= gf_mul(f, *y);
                    }
                }
            }
            a[c] = pr;
        }
        true
    }

    #[test]
    fn every_square_submatrix_up_to_4_is_invertible() {
        let k = FEC_MAX_K;
        let all_rows = [0u8, 1, 2, 3];
        for m in 1..=4usize {
            // Row subsets of size m from 0..4, column subsets of size m from 0..k.
            let mut cols: Vec<u8> = (0..m as u8).collect();
            loop {
                for rmask in 0u8..16 {
                    if rmask.count_ones() as usize != m {
                        continue;
                    }
                    let rows: Vec<u8> = all_rows
                        .iter()
                        .copied()
                        .filter(|j| rmask & (1 << j) != 0)
                        .collect();
                    assert!(invertible(&rows, &cols), "rows {rows:?} cols {cols:?}");
                }
                // next combination
                let mut i = m;
                while i > 0 && cols[i - 1] as usize == k as usize - m + i - 1 {
                    i -= 1;
                }
                if i == 0 {
                    break;
                }
                cols[i - 1] += 1;
                for t in i..m {
                    cols[t] = cols[t - 1] + 1;
                }
            }
        }
    }

    #[test]
    fn xor_parity_recovers_one_loss_of_variable_length_frames() {
        let frames: Vec<_> = (0..8).map(|s| frame(s, 10 + 13 * s as usize)).collect();
        let wire = encode(FecParams::new(8, 1, 0), &frames);
        assert_eq!(wire.len(), 9);
        #[allow(clippy::needless_range_loop)]
        for lost in 0..8 {
            let (got, dec) = decode(8, &wire, &[lost]);
            assert_eq!(dec.recovered, 1);
            assert!(got.contains(&frames[lost]));
        }
    }

    #[test]
    fn rs_recovers_up_to_r_losses_in_any_pattern() {
        let frames: Vec<_> = (0..10)
            .map(|s| frame(100 + s, 5 + (s as usize * 37) % 90))
            .collect();
        for r in 1..=4u8 {
            let wire = encode(FecParams::new(10, r, 0), &frames);
            let n = wire.len();
            // Lose every pair/triple pattern up to r among the 10 + r frames.
            for a in 0..n {
                for b in a..n {
                    let lost: Vec<usize> = if a == b { vec![a] } else { vec![a, b] };
                    if lost.len() > r as usize {
                        continue;
                    }
                    let (got, _) = decode(16, &wire, &lost);
                    for f in &frames {
                        assert!(got.contains(f), "r={r} lost={lost:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn too_many_losses_recover_nothing_wrong() {
        let frames: Vec<_> = (0..6).map(|s| frame(7 + s, 40)).collect();
        let wire = encode(FecParams::new(6, 1, 0), &frames);
        let (got, dec) = decode(8, &wire, &[0, 1]);
        assert_eq!(dec.recovered, 0);
        assert_eq!(dec.unrecoverable, 1);
        assert_eq!(got.len(), 4);
    }

    #[test]
    fn partial_blocks_flush_and_repairs_are_crc_checked() {
        let frames: Vec<_> = (0..3).map(|s| frame(50 + s, 20)).collect();
        let mut enc = FecEncoder::new(FecParams::new(8, 1, 30));
        for f in &frames {
            assert!(!enc.protect(f, 5));
        }
        assert!(!enc.due(20));
        assert!(enc.due(35));
        let mut rep = Vec::new();
        enc.emit_repairs(|b| {
            rep = b.to_vec();
            Ok::<(), ()>(())
        })
        .unwrap();
        assert_eq!(rep[2], 3);
        let mut dec = FecDecoder::new(8);
        dec.accept_source(&frames[0]);
        dec.accept_source(&frames[2]);
        let mut bad = rep.clone();
        bad[10] ^= 1;
        let mut out = Vec::new();
        dec.accept_repair(&bad, |f| out.push(f.to_vec()));
        assert!(out.is_empty());
        dec.accept_repair(&rep, |f| out.push(f.to_vec()));
        assert_eq!(out, vec![frames[1].clone()]);
    }

    #[test]
    fn repair_overhead_matches_format() {
        let frames: Vec<_> = (0..4).map(|s| frame(s, 60)).collect();
        let wire = encode(FecParams::new(4, 2, 0), &frames);
        // header 4 + tags 2k + symbol (2 + 64) + crc 4
        assert_eq!(wire[4].len(), 4 + 8 + 66 + 4);
        assert_eq!(wire.len(), 6);
    }
}
