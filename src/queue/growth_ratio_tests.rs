#[test]
fn integer_ratio_matches_float_clamp_and_truncation() {
    let check = |value: f64| {
        let previous = ((value.clamp(1.01, 16.0) * 1024.0) as usize).max(1025);
        assert_eq!(super::float_to_ratio(value), (previous, 1024), "{value:?}");
    };
    for value in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -1.0,
        -0.0,
        0.0,
        1.0,
        1.01,
        1.25,
        2.0,
        16.0,
        17.0,
    ] {
        check(value);
    }
    for index in 0..10000 {
        check(index as f64 / 500.0);
    }
    for value in [1.01f64, 1.25, 2.0, 4.0, 8.0, 16.0] {
        for adjustment in [-1i64, 0, 1] {
            check(f64::from_bits(
                value.to_bits().wrapping_add_signed(adjustment),
            ));
        }
    }
}
