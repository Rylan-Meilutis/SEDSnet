use super::NetworkTime;

#[test]
fn calendar_roundtrips_era_and_year_boundaries() {
    for year in [1970, 1999, 2000, 2024, 2100, 2400, 9999, i32::MAX] {
        for (month, day) in [(1, 1), (2, 28), (3, 1), (12, 31)] {
            let expected = NetworkTime {
                year,
                month,
                day,
                hour: 23,
                minute: 59,
                second: 59,
                nanosecond: 999_999_999,
            };
            assert_eq!(
                NetworkTime::from_unix_ns(expected.as_unix_ns().unwrap()),
                Some(expected)
            );
        }
    }
    let leap = NetworkTime {
        year: 2024,
        month: 2,
        day: 29,
        hour: 0,
        minute: 0,
        second: 0,
        nanosecond: 123,
    };
    assert_eq!(
        NetworkTime::from_unix_ns(leap.as_unix_ns().unwrap()),
        Some(leap)
    );
    assert_eq!(NetworkTime::from_unix_ns(0).unwrap().year, 1970);
}

#[test]
fn out_of_range_calendar_timestamps_are_rejected_without_wraparound() {
    assert_eq!(NetworkTime::from_unix_ns(-1), None);
    assert_eq!(NetworkTime::from_unix_ns(i128::MAX), None);
    let last = NetworkTime {
        year: i32::MAX,
        month: 12,
        day: 31,
        hour: 23,
        minute: 59,
        second: 59,
        nanosecond: 999_999_999,
    }
    .as_unix_ns()
    .unwrap();
    assert_eq!(NetworkTime::from_unix_ns(last + 1), None);
}
