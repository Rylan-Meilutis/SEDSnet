//! `lz-lite`: a small LZ77 codec for batch bodies on microcontrollers.
//!
//! Built for the few hundred bytes of a delta batch, not for files. The
//! decoder needs no memory beyond its output (matches copy from bytes it
//! already wrote) and no tables; the encoder keeps one 256-entry table of
//! 16-bit positions (512 bytes, on the stack). Inputs are at most
//! [`super::batch::MAX_BATCH_RAW`] bytes, so every offset fits 16 bits.
//!
//! ```text
//! stream   = sequence*
//! sequence = token | [ULEB128(lit - 15), lit >= 15] | literal bytes
//!            | [ULEB128(offset - 1) | [ULEB128(match - 3 - 15), match - 3 >= 15]]
//! token    = min(lit, 15) << 4 | min(match - 3, 15)
//! ```
//!
//! The decoder is told the raw length: a sequence whose literals end the
//! output has no match part (its low nibble is 0). Matches are at least
//! 3 bytes and may overlap their own output (runs).

use super::{put, put_uleb};
use alloc::vec::Vec;

const MIN_MATCH: usize = 3;
const HASH_BITS: u32 = 8;

#[inline]
fn hash3(b: &[u8]) -> usize {
    let v = u32::from(b[0]) | u32::from(b[1]) << 8 | u32::from(b[2]) << 16;
    (v.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize
}

#[inline(never)]
fn put_len(out: &mut Vec<u8>, n: usize) {
    if n >= 15 {
        put_uleb(out, (n - 15) as u64);
    }
}

/// Compress `input` (at most 65535 bytes) into `out` (appended).
pub fn compress(input: &[u8], out: &mut Vec<u8>) {
    debug_assert!(input.len() <= u16::MAX as usize);
    let mut table = [u16::MAX; 1 << HASH_BITS];
    let mut lit_start = 0usize;
    let mut i = 0usize;
    while i + MIN_MATCH <= input.len() {
        let h = hash3(&input[i..]);
        let cand = table[h] as usize;
        table[h] = i as u16;
        if cand != u16::MAX as usize
            && cand < i
            && input[cand..cand + MIN_MATCH] == input[i..i + MIN_MATCH]
        {
            let mut len = MIN_MATCH;
            while i + len < input.len() && input[cand + len] == input[i + len] {
                len += 1;
            }
            let lit = i - lit_start;
            let m = len - MIN_MATCH;
            put(out, &[(lit.min(15) as u8) << 4 | m.min(15) as u8]);
            put_len(out, lit);
            put(out, &input[lit_start..i]);
            put_uleb(out, (i - cand - 1) as u64);
            put_len(out, m);
            // Index the matched bytes too (cheap, helps the next match).
            let end = i + len;
            i += 1;
            while i < end && i + MIN_MATCH <= input.len() {
                table[hash3(&input[i..])] = i as u16;
                i += 1;
            }
            i = end;
            lit_start = i;
        } else {
            i += 1;
        }
    }
    let lit = input.len() - lit_start;
    if lit > 0 {
        put(out, &[(lit.min(15) as u8) << 4]);
        put_len(out, lit);
        put(out, &input[lit_start..]);
    }
}

/// Decompress exactly `raw_len` bytes from `input` into `out` (cleared
/// first). `None` when the stream is malformed, short, or has bytes left.
pub fn decompress(input: &[u8], raw_len: usize, out: &mut Vec<u8>) -> Option<()> {
    out.clear();
    out.try_reserve_exact(raw_len).ok()?;
    let mut off = 0usize;
    let ext = |off: &mut usize, nibble: usize| -> Option<usize> {
        if nibble < 15 {
            return Some(nibble);
        }
        let v = crate::side_transport::read_uleb128_local(input, off).ok()?;
        usize::try_from(v).ok()?.checked_add(15)
    };
    while out.len() < raw_len {
        let token = *input.get(off)?;
        off += 1;
        let lit = ext(&mut off, usize::from(token >> 4))?;
        let end = off.checked_add(lit)?;
        if out.len().checked_add(lit)? > raw_len {
            return None;
        }
        out.extend_from_slice(input.get(off..end)?);
        off = end;
        if out.len() == raw_len {
            break;
        }
        let dist =
            usize::try_from(crate::side_transport::read_uleb128_local(input, &mut off).ok()?)
                .ok()?
                .checked_add(1)?;
        let len = ext(&mut off, usize::from(token & 0x0F))?.checked_add(MIN_MATCH)?;
        if dist > out.len() || out.len().checked_add(len)? > raw_len {
            return None;
        }
        let from = out.len() - dist;
        for k in 0..len {
            let b = out[from + k];
            out.push(b);
        }
    }
    (off == input.len()).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(input: &[u8]) -> usize {
        let mut c = Vec::new();
        compress(input, &mut c);
        let mut d = Vec::new();
        decompress(&c, input.len(), &mut d).unwrap();
        assert_eq!(d, input);
        c.len()
    }

    #[test]
    fn round_trips() {
        assert_eq!(round(&[]), 0);
        round(&[1]);
        round(&[1, 2]);
        round(b"abcabcabcabcabcabc");
        assert!(round(&[7u8; 300]) < 10);
        let mut x = 0x1234_5678u32;
        let noise: Vec<u8> = (0..1000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        round(&noise);
        let mixed: Vec<u8> = noise
            .iter()
            .take(64)
            .chain(noise.iter().take(64))
            .copied()
            .collect();
        assert!(round(&mixed) < 100);
    }

    #[test]
    fn rejects_malformed_without_panicking() {
        let mut d = Vec::new();
        let mut c = Vec::new();
        compress(b"hello hello hello hello", &mut c);
        for cut in 0..c.len() {
            let _ = decompress(&c[..cut], 23, &mut d);
        }
        let mut x = 99u32;
        for _ in 0..2000 {
            let junk: Vec<u8> = (0..(x % 40) as usize)
                .map(|_| {
                    x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                    (x >> 16) as u8
                })
                .collect();
            let _ = decompress(&junk, (x % 200) as usize, &mut d);
        }
        // Offset past the start of the output.
        assert!(decompress(&[0x10, b'a', 5], 5, &mut d).is_none());
        // Trailing bytes.
        assert!(decompress(&[0x10, b'a', 0], 1, &mut d).is_none());
    }

    #[test]
    fn huge_lengths_are_refused_without_overflow() {
        fn uleb(mut v: u64, out: &mut Vec<u8>) {
            loop {
                let b = (v & 0x7F) as u8;
                v >>= 7;
                if v == 0 {
                    out.push(b);
                    return;
                }
                out.push(b | 0x80);
            }
        }
        // One literal and a 100-byte match grow the output past the input
        // offset; then a literal length near usize::MAX, and a match length
        // near it.
        let mut lit = vec![0x1F, b'a', 0];
        uleb((100 - MIN_MATCH - 15) as u64, &mut lit);
        let mut mat = lit.clone();
        lit.push(0xF0);
        uleb(usize::MAX as u64 - 50 - 15, &mut lit);
        let mut d = Vec::new();
        assert!(decompress(&lit, 1000, &mut d).is_none());
        mat.push(0x0F);
        mat.push(0);
        uleb(usize::MAX as u64 - MIN_MATCH as u64 - 15 - 50, &mut mat);
        assert!(decompress(&mat, 1000, &mut d).is_none());
    }
}
