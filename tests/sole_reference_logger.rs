//! An in-memory reference and data logger. Only the test knows the correct UTC.

use sedsnet::router::{Router, RouterConfig, RouterSideId};
use sedsnet::timesync::{PartialNetworkTime, TimeSyncConfig, TimeSyncRole, TimeSyncStatus};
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

struct LoggerPair {
    host: Router,
    logger: Router,
    elapsed: Arc<AtomicU64>,
    host_side: RouterSideId,
    logger_side: RouterSideId,
    to_logger: Frames,
    to_host: Frames,
}

impl LoggerPair {
    fn new() -> Self {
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
        Self {
            host,
            logger,
            elapsed,
            host_side,
            logger_side,
            to_logger,
            to_host,
        }
    }

    fn true_utc(&self) -> u64 {
        START_UTC_MS + self.elapsed.load(Ordering::Relaxed)
    }

    fn advance(&self, duration_ms: u64) {
        assert_eq!(duration_ms % TICK_MS, 0);
        for _ in 0..duration_ms / TICK_MS {
            self.host.periodic(0).unwrap();
            self.logger.periodic(0).unwrap();
            self.host.drain_queues_with_timeout(0).unwrap();
            self.logger.drain_queues_with_timeout(0).unwrap();
            for (queue, receiver, side) in [
                (&self.to_logger, &self.logger, self.logger_side),
                (&self.to_host, &self.host, self.host_side),
            ] {
                for frame in std::mem::take(&mut *queue.lock().unwrap()) {
                    receiver.rx_packed_from_side(&frame, side).unwrap();
                }
            }
            self.elapsed.fetch_add(TICK_MS, Ordering::Relaxed);
        }
    }

    fn sample(&self) -> (u64, TimeSyncStatus) {
        assert!(self.host.timesync_status().unwrap().is_reference);
        let observed = self
            .logger
            .network_time_ms()
            .expect("logger has reference time");
        let status = self
            .logger
            .timesync_status()
            .expect("logger reports status");
        assert!(!status.is_reference, "only the host supplies time");
        (observed, status)
    }
}

#[test]
fn logger_lock_tracks_its_only_reference_before_and_after_utc_is_corrected() {
    let pair = LoggerPair::new();
    pair.host
        .try_set_local_network_time(PartialNetworkTime::from_unix_ms(
            pair.true_utc() - HOST_STEP_MS,
        ))
        .unwrap();
    pair.advance(60_000);
    for _ in 0..1800 {
        pair.advance(1000);
        let (observed, status) = pair.sample();
        assert_eq!(status.state, SyncState::Locked);
        assert!((pair.true_utc() - HOST_STEP_MS).abs_diff(observed) < 1000);
    }
    let (before, old_status) = pair.sample();
    println!(
        "Before correction: logger UTC {before}, fixture UTC {}, state {:?}, epoch {}",
        pair.true_utc(),
        old_status.state,
        old_status.epoch
    );

    // Model an external clock service correcting the sole host. Neither
    // router is reconstructed. The logger never sees the fixture's oracle.
    pair.host
        .try_set_local_network_time(PartialNetworkTime::from_unix_ms(pair.true_utc()))
        .unwrap();
    pair.advance(60_000);
    let (after, new_status) = pair.sample();
    println!(
        "At the next one-minute observation: logger UTC {after}, fixture UTC {}, state {:?}, epoch {}",
        pair.true_utc(),
        new_status.state,
        new_status.epoch
    );
    assert_eq!(new_status.state, SyncState::Locked);
    assert!(
        pair.true_utc().abs_diff(after) < 1000,
        "logger still reports the old wall date"
    );
}

#[path = "sole_reference_logger/queued_observations.rs"]
mod queued_observations;
