use super::SlewedNetworkClock;

#[test]
fn remote_source_projection_survives_embedded_polling_and_source_updates() {
    use super::{TimeSyncConfig, TimeSyncRole, build_timesync_announce_with_sender};
    use crate::router::{Router, RouterConfig};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, Ordering};
    const EPOCH: u64 = 1_767_225_600_000;
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let router = Router::new_with_clock(
        RouterConfig::default().with_timesync(TimeSyncConfig {
            role: TimeSyncRole::Consumer,
            priority: 50,
            source_timeout_ms: 10_000,
            consumer_promotion_enabled: false,
            ..Default::default()
        }),
        alloc::boxed::Box::new(move || clock.load(Ordering::SeqCst)),
    );
    for elapsed_ms in (0..=20_000).step_by(10) {
        now.store(elapsed_ms, Ordering::SeqCst);
        if elapsed_ms % 5_000 == 0 {
            // Exercise a replacement leader as well as repeated updates.
            let (source, priority) = if elapsed_ms < 10_000 {
                ("SOURCE_A", 2)
            } else {
                ("SOURCE_B", 1)
            };
            router
                .rx(
                    &build_timesync_announce_with_sender(source, priority, EPOCH + elapsed_ms)
                        .unwrap(),
                )
                .unwrap();
        }
        for _ in 0..5 {
            router.poll_timesync().unwrap();
            assert_eq!(router.network_time_ms(), Some(EPOCH + elapsed_ms));
        }
    }
}

#[test]
fn repeated_absolute_target_does_not_accumulate_phase_error() {
    for target in [9_900, 10_100] {
        let mut once = SlewedNetworkClock::new(50_000);
        once.steer_unix_ms(0, 10_000);
        once.steer_unix_ms(0, target);
        let mut repeated = once;
        for _ in 0..100 {
            repeated.steer_unix_ms(0, target);
        }
        for elapsed_ms in [1, 100, 1_000, 2_000, 3_000, 10_000] {
            assert_eq!(
                repeated.read_unix_ms(elapsed_ms * 1_000_000),
                once.read_unix_ms(elapsed_ms * 1_000_000)
            );
        }
    }
}

#[test]
fn advancing_absolute_targets_converge_with_bounded_monotonic_slew() {
    for offset_ms in [-100i64, 100] {
        let mut clock = SlewedNetworkClock::new(50_000);
        clock.steer_unix_ms(0, 10_000);
        let mut previous = 10_000_000_000i128;
        for elapsed_ms in 1..=5_000u64 {
            let now_ns = elapsed_ms * 1_000_000;
            let target_ms = (10_000 + elapsed_ms as i64 + offset_ms) as u64;
            clock.steer_unix_ms(now_ns, target_ms);
            let current = clock.read_unix_ns(now_ns).unwrap();
            assert!((950_000..=1_050_000).contains(&(current - previous)));
            previous = current;
        }
        assert_eq!(
            clock.read_unix_ms(5_000_000_000),
            Some((15_000 + offset_ms) as u64)
        );
    }
}

/// Readings near the ends of the Unix ns range, before the anchor or after
/// a huge pending correction, wrap (as release builds always did) instead of
/// panicking on overflow in debug builds.
#[test]
fn extreme_readings_before_the_anchor_do_not_overflow() {
    let mut clock = SlewedNetworkClock::new(500);
    clock.discipline_ns(1_000_000_000, i64::MIN + 5, -1_000_000, true);
    let _ = clock.read_unix_ns_at(0);
    clock.discipline_ns(2_000_000_000, i64::MAX - 5, 1_000_000, false);
    let _ = clock.pending_signed_ns(u64::MAX);
    let _ = clock.read_unix_ns_at(0);
    let _ = clock.read_unix_ns(u64::MAX);
}
