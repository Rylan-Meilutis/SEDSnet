use super::{NetworkClock, NetworkTime, PartialNetworkTime, SlewedNetworkClock, civil_from_days};
use crate::timesync_discipline::{div_u64_1e6, div_u64_1e9, div_u64_small, mul_div, mul_div_pow10};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    /// Values of every magnitude, not only huge ones.
    fn wide(&mut self) -> u64 {
        let bits = self.next() % 65;
        if bits == 0 {
            0
        } else {
            self.next() >> (64 - bits)
        }
    }
}

fn reference_from_unix_ns(unix_ns: i128) -> Option<NetworkTime> {
    if unix_ns < 0 {
        return None;
    }
    let secs = u64::try_from(unix_ns / 1_000_000_000).ok()?;
    let nanos = unix_ns.rem_euclid(1_000_000_000) as u32;
    let (year, month, day) = civil_from_days(secs / 86_400)?;
    let sod = (secs % 86_400) as u32;
    Some(NetworkTime {
        year,
        month: month as u8,
        day: day as u8,
        hour: (sod / 3_600) as u8,
        minute: ((sod % 3_600) / 60) as u8,
        second: (sod % 60) as u8,
        nanosecond: nanos,
    })
}

fn reference_as_unix_ms(t: &NetworkTime) -> Option<u64> {
    let ns = t.as_unix_ns()?;
    if ns < 0 {
        return None;
    }
    u64::try_from(ns / 1_000_000).ok()
}

fn reference_read_ns(anchor_unix: i64, pending: i64, ppm: u32, rate: i64, elapsed: i64) -> i64 {
    let max_adjust = mul_div(elapsed, i64::from(ppm), 1_000_000);
    let slew = pending.clamp(-max_adjust, max_adjust);
    anchor_unix
        .saturating_add(elapsed)
        .saturating_add(mul_div(elapsed, rate, 1_000_000_000))
        .saturating_add(slew)
}

#[test]
fn small_divisor_division_is_exact() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let edges = [
        0,
        1,
        999_999,
        1_000_000,
        1_000_000_000,
        u64::MAX,
        u64::MAX - 1,
        1 << 63,
        (1 << 63) - 1,
    ];
    let randoms: Vec<u64> = (0..200_000).map(|_| rng.wide()).collect();
    for x in edges.into_iter().chain(randoms) {
        assert_eq!(div_u64_1e6(x), x / 1_000_000, "{x}");
        assert_eq!(div_u64_1e9(x), x / 1_000_000_000, "{x}");
        let d = (rng.next() % ((1 << 21) - 1)) as u32 + 1;
        assert_eq!(div_u64_small(x, d), x / u64::from(d), "{x}/{d}");
    }
}

#[test]
fn pow10_scaling_matches_mul_div_including_overflow_and_signs() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    for _ in 0..200_000 {
        let a = rng.wide() as i64;
        let b = (rng.wide() >> 33) as i64 * if rng.next() & 1 == 0 { 1 } else { -1 };
        for c in [1_000_000, 1_000_000_000] {
            assert_eq!(mul_div_pow10(a, b, c), mul_div(a, b, c), "{a}*{b}/{c}");
        }
    }
    for (a, b) in [
        (i64::MIN, 1),
        (i64::MAX, 1),
        (i64::MIN, -1),
        (i64::MAX, 999_999),
        (-1, 1),
    ] {
        for c in [1_000_000, 1_000_000_000] {
            assert_eq!(mul_div_pow10(a, b, c), mul_div(a, b, c), "{a}*{b}/{c}");
        }
    }
}

#[test]
fn calendar_conversions_match_the_128_bit_formulas() {
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let edges: [i128; 8] = [
        -1,
        0,
        1_767_225_600_123_456_789,
        i128::from(u32::MAX) * 1_000_000_000,
        i128::from(u32::MAX) * 1_000_000_000 + 999_999_999,
        i128::from(u64::MAX),
        i128::from(u64::MAX) + 1,
        i128::MAX,
    ];
    let randoms: Vec<i128> = (0..100_000)
        .map(|_| {
            let scale = if rng.next().is_multiple_of(4) {
                i128::from(rng.wide() % 1_000)
            } else {
                1
            };
            let v = i128::from(rng.wide()) * scale;
            if rng.next().is_multiple_of(16) { -v } else { v }
        })
        .collect();
    for ns in edges.into_iter().chain(randoms) {
        let fast = NetworkTime::from_unix_ns(ns);
        assert_eq!(fast, reference_from_unix_ns(ns), "{ns}");
        if let Some(t) = fast {
            assert_eq!(t.as_unix_ms(), reference_as_unix_ms(&t), "{t:?}");
        }
    }
    for year in [
        i32::MIN,
        -1,
        0,
        1969,
        1970,
        2026,
        2106,
        2262,
        2263,
        2554,
        i32::MAX,
    ] {
        let t = NetworkTime {
            year,
            month: 7,
            day: 4,
            hour: 23,
            minute: 59,
            second: 59,
            nanosecond: 999_999_999,
        };
        assert_eq!(t.as_unix_ms(), reference_as_unix_ms(&t), "{year}");
    }
}

#[test]
fn slewed_clock_reads_match_the_reference_formula() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    for _ in 0..50_000 {
        let ppm = [0u32, 1, 50, 500, 50_000, 999_999][(rng.next() % 6) as usize];
        let mut clock = SlewedNetworkClock::new(ppm);
        let anchor_mono = rng.next() % (1 << 50);
        let target = (rng.next() % (1 << 62)) as i64;
        let rate = (rng.next() % 40_000_001) as i64 - 20_000_000;
        clock.discipline_ns(anchor_mono, target, rate, true);
        // A second steer leaves a pending correction to slew out.
        let later = anchor_mono + rng.next() % (1 << 40);
        let offset =
            (rng.wide() >> 1) as i64 % 10_000_000_000 * if rng.next() & 1 == 0 { 1 } else { -1 };
        let before = clock.read_unix_ns(later).unwrap() as i64;
        clock.discipline_ns(later, before.saturating_add(offset), rate, false);
        for _ in 0..4 {
            let now = later + rng.wide() % (1 << 46);
            let elapsed = (now - later).min(i64::MAX as u64) as i64;
            let expect = reference_read_ns(
                clock.anchor_unix_ns,
                clock.pending_adjust_ns,
                ppm,
                rate,
                elapsed,
            );
            assert_eq!(clock.read_unix_ns(now), Some(i128::from(expect)));
            let ms = (expect >= 0).then_some(expect as u64 / 1_000_000);
            assert_eq!(clock.read_unix_ms(now), ms);
            assert_eq!(clock.has_unix_time(now), ms.is_some());
        }
    }
}

#[test]
fn source_clock_millisecond_read_matches_the_calendar_reading() {
    let mut rng = Rng(0x0F1E_2D3C_4B5A_6978);
    for _ in 0..5_000 {
        let mut clock = NetworkClock::default();
        let base_ms = rng.next() % 9_000_000_000_000;
        let anchor = rng.next() % (1 << 40);
        if rng.next().is_multiple_of(3) {
            // Date and time from separate sources (the merged path).
            let full = PartialNetworkTime::from_unix_ms(base_ms);
            clock.update_source(
                "date",
                1,
                PartialNetworkTime {
                    hour: None,
                    minute: None,
                    second: None,
                    nanosecond: None,
                    ..full
                },
                0,
                anchor,
                None,
            );
            clock.update_source(
                "tod",
                2,
                PartialNetworkTime {
                    year: None,
                    month: None,
                    day: None,
                    ..full
                },
                0,
                anchor,
                None,
            );
        } else {
            clock.update_source(
                "gps",
                1,
                PartialNetworkTime::from_unix_ms(base_ms),
                0,
                anchor,
                None,
            );
        }
        let now = anchor + rng.wide() % (1 << 50);
        assert_eq!(
            clock.current_unix_ms_filtered(now, |_| true),
            clock
                .current_time_filtered(now, |_| true)
                .and_then(|r| r.unix_time_ms)
        );
        assert_eq!(clock.current_unix_ms_filtered(now, |_| false), None);
    }
}
