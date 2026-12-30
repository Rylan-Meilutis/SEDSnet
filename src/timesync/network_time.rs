//! Partial and complete network time values and civil calendar conversion.

/// Partial calendar/time-of-day reading assembled from one or more sources.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PartialNetworkTime {
    /// Calendar year, if known.
    pub year: Option<i32>,
    /// Calendar month in the range `1..=12`, if known.
    pub month: Option<u8>,
    /// Day of month in the range `1..=31`, if known.
    pub day: Option<u8>,
    /// Hour of day in the range `0..=23`, if known.
    pub hour: Option<u8>,
    /// Minute in the range `0..=59`, if known.
    pub minute: Option<u8>,
    /// Second in the range `0..=59`, if known.
    pub second: Option<u8>,
    /// Nanosecond within the current second, if known.
    pub nanosecond: Option<u32>,
}

impl PartialNetworkTime {
    /// Builds a complete partial-time value from Unix milliseconds when conversion succeeds.
    pub fn from_unix_ms(unix_ms: u64) -> Self {
        let unix_ns = (unix_ms as i128) * 1_000_000;
        if let Some(full) = NetworkTime::from_unix_ns(unix_ns) {
            Self::from(full)
        } else {
            Self::default()
        }
    }

    /// Returns `true` when year, month, and day are all present.
    pub fn is_complete_date(&self) -> bool {
        self.year.is_some() && self.month.is_some() && self.day.is_some()
    }

    /// Returns `true` when hour, minute, and second are all present.
    pub fn is_complete_time(&self) -> bool {
        self.hour.is_some() && self.minute.is_some() && self.second.is_some()
    }

    /// `true` when every present field is in range: month `1..=12`, day
    /// `1..=` the month's length (February 29 only in a leap year of the
    /// Gregorian calendar; with no year or no month, up to 29 or 31), hour
    /// `0..=23`, minute and second `0..=59`, nanosecond below one second.
    pub fn fields_in_range(&self) -> bool {
        let month_ok = self.month.is_none_or(|m| (1..=12).contains(&m));
        let max_day = match (self.year, self.month) {
            (Some(year), Some(month)) => days_in_month(Some(year), month),
            (None, Some(month)) => days_in_month(None, month),
            _ => 31,
        };
        month_ok
            && self.day.is_none_or(|d| (1..=max_day).contains(&d))
            && self.hour.is_none_or(|h| h <= 23)
            && self.minute.is_none_or(|m| m <= 59)
            && self.second.is_none_or(|s| s <= 59)
            && self.nanosecond.is_none_or(|ns| ns < 1_000_000_000)
    }

    /// Converts this value into a full [`NetworkTime`] when all required fields are present.
    pub fn to_network_time(&self) -> Option<NetworkTime> {
        Some(NetworkTime {
            year: self.year?,
            month: self.month?,
            day: self.day?,
            hour: self.hour?,
            minute: self.minute?,
            second: self.second?,
            nanosecond: self.nanosecond.unwrap_or(0),
        })
    }
}

impl From<NetworkTime> for PartialNetworkTime {
    fn from(value: NetworkTime) -> Self {
        Self {
            year: Some(value.year),
            month: Some(value.month),
            day: Some(value.day),
            hour: Some(value.hour),
            minute: Some(value.minute),
            second: Some(value.second),
            nanosecond: Some(value.nanosecond),
        }
    }
}

/// Fully specified calendar and time-of-day in UTC-like Unix time representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkTime {
    /// Calendar year.
    pub year: i32,
    /// Calendar month in the range `1..=12`.
    pub month: u8,
    /// Day of month in the range `1..=31`.
    pub day: u8,
    /// Hour of day in the range `0..=23`.
    pub hour: u8,
    /// Minute in the range `0..=59`.
    pub minute: u8,
    /// Second in the range `0..=59`.
    pub second: u8,
    /// Nanosecond within the current second.
    pub nanosecond: u32,
}

impl NetworkTime {
    /// Converts a non-negative Unix nanosecond timestamp into calendar/time fields.
    pub fn from_unix_ns(unix_ns: i128) -> Option<Self> {
        if unix_ns < 0 {
            return None;
        }

        // Every Unix time before 2554 fits u64 nanoseconds: one 64-bit
        // division instead of 128-bit ones (software division on Cortex-M).
        let (secs, nanos) = match u64::try_from(unix_ns) {
            Ok(ns) => {
                let secs = crate::timesync_discipline::div_u64_1e9(ns);
                (secs, (ns - secs * 1_000_000_000) as u32)
            }
            Err(_) => {
                // At least 2^64 here: the quotient fits u64 until year ~5.8e11.
                let ns = unix_ns as u128;
                let (secs, nanos) =
                    crate::wide_div::div_wide((ns >> 64) as u64, ns as u64, 1_000_000_000)?;
                (secs, nanos as u32)
            }
        };
        // Before 2106 the seconds fit 32 bits and divide in hardware.
        let (days, sod) = match u32::try_from(secs) {
            Ok(secs) => (u64::from(secs / 86_400), secs % 86_400),
            Err(_) => (secs / 86_400, (secs % 86_400) as u32),
        };
        let (year, month, day) = civil_from_days(days)?;

        Some(Self {
            year,
            month: month as u8,
            day: day as u8,
            hour: (sod / 3_600) as u8,
            minute: ((sod % 3_600) / 60) as u8,
            second: (sod % 60) as u8,
            nanosecond: nanos,
        })
    }

    /// Whole Unix seconds of valid fields (fits i64 for every i32 year).
    fn unix_secs(&self) -> Option<i64> {
        if !(1..=12).contains(&self.month)
            || !(1..=31).contains(&self.day)
            || self.hour > 23
            || self.minute > 59
            || self.second > 59
            || self.nanosecond >= 1_000_000_000
        {
            return None;
        }
        let days = days_from_civil(self.year, self.month as u32, self.day as u32);
        Some(
            days * 86_400
                + i64::from(self.hour) * 3_600
                + i64::from(self.minute) * 60
                + i64::from(self.second),
        )
    }

    /// Converts this calendar/time value into Unix nanoseconds if the fields are valid.
    pub fn as_unix_ns(&self) -> Option<i128> {
        Some(i128::from(self.unix_secs()?) * 1_000_000_000 + self.nanosecond as i128)
    }

    /// Converts this calendar/time value into non-negative Unix milliseconds.
    pub fn as_unix_ms(&self) -> Option<u64> {
        // ns = secs * 1e9 + nanosecond with 0 <= nanosecond < 1e9, so ns < 0
        // exactly when secs < 0, and ns / 1e6 = secs * 1000 + nanosecond / 1e6:
        // no 128-bit division (a long software routine on Cortex-M).
        let secs = self.unix_secs()?;
        if secs < 0 {
            return None;
        }
        (secs as u64)
            .checked_mul(1_000)?
            .checked_add(u64::from(self.nanosecond / 1_000_000))
    }
}

/// Best-effort current network-time reading from the assembled clock state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkTimeReading {
    /// Partial or complete calendar/time-of-day reading.
    pub time: PartialNetworkTime,
    /// Absolute Unix milliseconds when the reading is complete enough to derive them.
    pub unix_time_ms: Option<u64>,
}

/// Advances a complete [`NetworkTime`] forward by an elapsed monotonic duration.
pub(crate) fn advance_network_time(base: NetworkTime, elapsed_ns: u64) -> Option<NetworkTime> {
    let unix_ns = base.as_unix_ns()?;
    NetworkTime::from_unix_ns(unix_ns + elapsed_ns as i128)
}

/// Length of `month` (`1..=12`) in days; an unknown year allows February 29.
fn days_in_month(year: Option<i32>, month: u8) -> u8 {
    match month {
        2 => match year {
            Some(y)
                if y.rem_euclid(4) != 0 || (y.rem_euclid(100) == 0 && y.rem_euclid(400) != 0) =>
            {
                28
            }
            _ => 29,
        },
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let mut era = year.div_euclid(400);
    let mut yoe = year.rem_euclid(400) - (month <= 2) as i32;
    if yoe < 0 {
        era -= 1;
        yoe += 400;
    }
    let mp = month as i32 + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day as i32 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era as i64 * 146_097 + doe as i64 - 719_468
}

pub(super) fn civil_from_days(mut z: u64) -> Option<(i32, u32, u32)> {
    z += 719_468;
    // Days fit 32 bits for 11 million years: divide in hardware then.
    let era = match u32::try_from(z) {
        Ok(z) => u64::from(z / 146_097),
        Err(_) => z / 146_097,
    };
    // A Gregorian era contains exactly 146097 days. Its remaining
    // arithmetic fits in 32 bits, avoiding repeated software i64 divisions
    // on Cortex-M while retaining the full representable year range.
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as u64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = i32::try_from(y + (m <= 2) as u64).ok()?;
    Some((y, m, d))
}
