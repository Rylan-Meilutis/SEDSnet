//! Compare the same passive clock observations with immediate and queued delivery.
use super::{HOST_STEP_MS, LoggerPair, PartialNetworkTime, SyncState};
use std::collections::VecDeque;

const SAMPLE_MS: u64 = 100;
const SEEDS: [u32; 2] = [17, 541];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    sequence: usize,
    logger_ms: u64,
    capture_ms: u64,
    epoch: u16,
}

fn observed_age(received_ms: u64, record_ms: u64) -> i64 {
    i64::try_from(i128::from(received_ms) - i128::from(record_ms)).unwrap()
}

fn range(values: &[i64]) -> (i64, i64) {
    (*values.iter().min().unwrap(), *values.iter().max().unwrap())
}

fn trial(correction: i64, seed: u32) {
    let pair = LoggerPair::new();
    let old_time = pair.true_utc().checked_add_signed(-correction).unwrap();
    pair.host
        .try_set_local_network_time(PartialNetworkTime::from_unix_ms(old_time))
        .unwrap();
    pair.advance(60_000);
    let (initial, status) = pair.sample();
    assert_eq!(status.state, SyncState::Locked);
    assert!((old_time + 60_000).abs_diff(initial) < 1000);

    let mut rng = seed;
    let mut pending = VecDeque::new();
    let mut immediate = Vec::new();
    let mut delivered = Vec::new();
    let mut quiet = Vec::new();
    let mut queued = Vec::new();
    let mut drained = Vec::new();
    let mut crossed_correction = false;
    let mut last_outside_tolerance = None;
    // Observe the same records with both readers. Only the archive reader's
    // FIFO acquires a delay; it cannot affect the SDK reference or logger.
    for index in 0..900 {
        if index == 100 {
            pair.host
                .try_set_local_network_time(PartialNetworkTime::from_unix_ms(pair.true_utc()))
                .unwrap();
        }
        pair.advance(SAMPLE_MS);
        let now = pair.true_utc();
        let (logger_ms, status) = pair.sample();
        let record = Record {
            sequence: index,
            logger_ms,
            capture_ms: now,
            epoch: status.epoch,
        };
        immediate.push(record);
        if index >= 100
            && (status.state != SyncState::Locked || observed_age(now, logger_ms).abs() > 50)
        {
            last_outside_tolerance = Some(index);
        }
        let delay = if index < 700 {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            200 + u64::from(rng % 201)
        } else {
            0
        };
        pending.push_back((now + delay, record));
        while pending.front().is_some_and(|(due, _)| *due <= now) {
            let (_, archived) = pending.pop_front().unwrap();
            delivered.push(archived);
            crossed_correction |= archived.sequence < 100 && index >= 100;
            if (500..700).contains(&index) {
                quiet.push(observed_age(archived.capture_ms, archived.logger_ms));
                queued.push(observed_age(now, archived.logger_ms));
            }
            if index >= 800 {
                drained.push(observed_age(now, archived.logger_ms));
                assert_eq!(now, archived.capture_ms);
            }
        }
    }
    assert_eq!(
        immediate, delivered,
        "the delayed reader must preserve each original record"
    );
    assert!(
        crossed_correction,
        "old observations must cross the correction boundary"
    );
    let (quiet_min, quiet_max) = range(&quiet);
    let (queued_min, queued_max) = range(&queued);
    let (drained_min, drained_max) = range(&drained);
    assert!(queued_min >= quiet_min + 200 && queued_max <= quiet_max + 400);
    assert!(
        quiet_min >= -50 && quiet_max <= 50,
        "observed late clock disagreement {quiet_min}..{quiet_max}"
    );
    assert!(drained_min >= -50 && drained_max <= 50);
    let settled_ms =
        last_outside_tolerance.map_or(SAMPLE_MS, |index| (index as u64 + 2 - 100) * SAMPLE_MS);
    assert!(
        settled_ms <= 40_000,
        "logger did not settle before the late comparison window"
    );
    println!(
        "correction_ms={correction} seed={seed} sample_period_ms={SAMPLE_MS} records={} quiet_late_age_ms={quiet_min}..{quiet_max} queued_late_age_ms={queued_min}..{queued_max} drained_age_ms={drained_min}..{drained_max} sustained_agreement_from_ms={settled_ms}",
        delivered.len()
    );
}

#[test]
fn archived_observations_survive_forward_calendar_correction() {
    for seed in SEEDS {
        trial(HOST_STEP_MS as i64, seed);
    }
}

#[test]
fn archived_observations_survive_backward_calendar_correction() {
    for seed in SEEDS {
        trial(-(HOST_STEP_MS as i64), seed);
    }
}
