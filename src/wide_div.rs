//! 128-by-64-bit division without 128-bit `/`.

/// `(hi * 2^64 + lo) / d` and the remainder, or `None` when the quotient
/// does not fit 64 bits (`hi >= d`, including `d == 0`). Bitwise long
/// division in a few dozen bytes: 128-bit `/` expands inline to hundreds of
/// bytes on 32-bit targets. Only for paths unreachable in practice (beyond
/// 64-bit nanoseconds or byte rates), where its speed does not matter.
#[cold]
#[inline(never)]
pub(crate) fn div_wide(hi: u64, mut lo: u64, d: u64) -> Option<(u64, u64)> {
    if hi >= d {
        return None;
    }
    let mut rem = hi;
    let mut q = 0u64;
    for _ in 0..64 {
        // rem < d, so 2 * rem + bit < 2d: one subtraction restores rem < d,
        // wrapping when the doubled value carried out of 64 bits.
        let carry = rem >> 63 != 0;
        rem = (rem << 1) | (lo >> 63);
        lo <<= 1;
        q <<= 1;
        if carry || rem >= d {
            rem = rem.wrapping_sub(d);
            q |= 1;
        }
    }
    Some((q, rem))
}

#[cfg(test)]
mod tests {
    use super::div_wide;

    #[test]
    fn div_wide_matches_128_bit_division() {
        let values = [
            0u64,
            1,
            2,
            999,
            1_000_000_000,
            u32::MAX as u64,
            1 << 63,
            u64::MAX - 1,
            u64::MAX,
        ];
        for d in [1u64, 2, 3, 1000, 1_000_000_000, (1 << 63) + 5, u64::MAX] {
            for hi in values {
                for lo in values {
                    let n = (u128::from(hi) << 64) | u128::from(lo);
                    let expected =
                        (hi < d).then(|| ((n / u128::from(d)) as u64, (n % u128::from(d)) as u64));
                    assert_eq!(div_wide(hi, lo, d), expected, "{hi} {lo} {d}");
                }
            }
        }
        assert_eq!(div_wide(0, 5, 0), None);
    }
}
