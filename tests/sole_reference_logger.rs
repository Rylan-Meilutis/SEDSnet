//! An in-memory reference and data logger. Only the test knows the correct UTC.

use sedsnet::router::{Router, RouterConfig, RouterSideId};
use sedsnet::timesync::{PartialNetworkTime, TimeSyncConfig, TimeSyncRole};
use sedsnet::timesync_discipline::SyncState;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const START_UTC_MS: u64 = 1_700_000_000_000;
const HOST_STEP_MS: u64 = 35_820_000;
const TICK_MS: u64 = 10;

type Frames = Arc<Mutex<Vec<Vec<u8>>>>;

fn outgoing(router: &Router) -> (RouterSideId, Frames) {
    let frames = Frames::default();
    let queue = Arc::clone(&frames);
    let side = router.add_side_packed("desk", move |bytes: &[u8]| {
        queue.lock().unwrap().push(bytes.to_vec());
        Ok(())
    });
    (side, frames)
}

#[test]
fn logger_lock_tracks_its_only_reference_before_and_after_utc_is_corrected() {
    let elapsed = Arc::new(AtomicU64::new(0));
    let router = |name, role| {
        let clock = Arc::clone(&elapsed);
        Router::new_with_clock(
            RouterConfig::default()
                .with_sender(name)
                .with_timesync(TimeSyncConfig {
                    role,
                    ..Default::default()
                }),
            Box::new(move || clock.load(Ordering::Relaxed)),
        )
    };
    let host = router("DESK", TimeSyncRole::Source);
    let logger = router("LOGGER", TimeSyncRole::Consumer);
    let (host_side, to_logger) = outgoing(&host);
    let (logger_side, to_host) = outgoing(&logger);
    let advance = |duration_ms| {
        for _ in 0..duration_ms / TICK_MS {
            host.periodic(0).unwrap();
            logger.periodic(0).unwrap();
            host.drain_queues_with_timeout(0).unwrap();
            logger.drain_queues_with_timeout(0).unwrap();
            for (queue, receiver, side) in [
                (&to_logger, &logger, logger_side),
                (&to_host, &host, host_side),
            ] {
                for frame in std::mem::take(&mut *queue.lock().unwrap()) {
                    receiver.rx_packed_from_side(&frame, side).unwrap();
                }
            }
            elapsed.fetch_add(TICK_MS, Ordering::Relaxed);
        }
    };
    let true_utc = || START_UTC_MS + elapsed.load(Ordering::Relaxed);
    let sample = || {
        let reference = host.timesync_status().expect("host reports status");
        assert!(reference.is_reference);
        let observed = logger.network_time_ms().expect("logger has reference time");
        let status = logger.timesync_status().expect("logger reports status");
        assert!(!status.is_reference, "only the host supplies time");
        (observed, status)
    };

    host.try_set_local_network_time(PartialNetworkTime::from_unix_ms(true_utc() - HOST_STEP_MS))
        .unwrap();
    advance(60_000);
    for _ in 0..1800 {
        advance(1000);
        let (observed, status) = sample();
        assert_eq!(status.state, SyncState::Locked);
        assert!((true_utc() - HOST_STEP_MS).abs_diff(observed) < 1000);
    }
    let (before, old_status) = sample();
    println!(
        "Before correction: logger UTC {before}, fixture UTC {}, state {:?}, epoch {}",
        true_utc(),
        old_status.state,
        old_status.epoch
    );

    // Model an external clock service correcting the sole host. Neither
    // router is reconstructed. The logger never sees the fixture's oracle.
    host.try_set_local_network_time(PartialNetworkTime::from_unix_ms(true_utc()))
        .unwrap();
    advance(60_000);
    let (after, new_status) = sample();
    println!(
        "At the next one-minute observation: logger UTC {after}, fixture UTC {}, state {:?}, epoch {}",
        true_utc(),
        new_status.state,
        new_status.epoch
    );
    assert_eq!(new_status.state, SyncState::Locked);
    assert!(
        true_utc().abs_diff(after) < 1000,
        "logger still reports the old wall date"
    );
}
