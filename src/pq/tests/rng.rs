//! The TRNG health handling: error flags, repetition test, re-init, retry
//! limit, recovery, reseed interval and the C callback path.

use super::global;
use crate::pq::rng::{self, MAX_ATTEMPTS, RESEED_INTERVAL, RngError, RngStats, TrngStatus};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// What the fake TRNG does on each call.
static MODE: AtomicU32 = AtomicU32::new(GOOD);
static CALLS: AtomicU32 = AtomicU32::new(0);
static REINITS: AtomicU32 = AtomicU32::new(0);
static COUNTER: AtomicU32 = AtomicU32::new(1);

const GOOD: u32 = 0;
const SEED_ERROR: u32 = 1;
const CLOCK_ERROR_ONCE: u32 = 2;
const STUCK: u32 = 3;
const STUCK_ONCE: u32 = 4;
const FAILED: u32 = 5;
const STUCK_WITH_GOOD_FLAG_ONCE_THEN_SEED_ERROR: u32 = 6;

fn good_bytes(out: &mut [u8]) {
    for word in out.chunks_mut(4) {
        let mut x = COUNTER.fetch_add(0x9e37_79b9, Ordering::Relaxed);
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        word.copy_from_slice(&x.to_le_bytes()[..word.len()]);
    }
}

fn fake_fill(out: &mut [u8]) -> TrngStatus {
    let call = CALLS.fetch_add(1, Ordering::SeqCst);
    // Whatever the outcome, the fake writes something: the RNG must discard
    // it on failure.
    out.fill(0x5a);
    match MODE.load(Ordering::SeqCst) {
        GOOD => {
            good_bytes(out);
            TrngStatus::Ok
        }
        SEED_ERROR => TrngStatus::SeedError,
        CLOCK_ERROR_ONCE if call == 0 => TrngStatus::ClockError,
        STUCK => TrngStatus::Ok,
        STUCK_ONCE if call == 0 => TrngStatus::Ok,
        FAILED => TrngStatus::Failed,
        STUCK_WITH_GOOD_FLAG_ONCE_THEN_SEED_ERROR if call == 0 => TrngStatus::Ok,
        STUCK_WITH_GOOD_FLAG_ONCE_THEN_SEED_ERROR => TrngStatus::SeedError,
        _ => {
            good_bytes(out);
            TrngStatus::Ok
        }
    }
}

fn fake_reinit() -> bool {
    REINITS.fetch_add(1, Ordering::SeqCst);
    true
}

fn failing_reinit() -> bool {
    REINITS.fetch_add(1, Ordering::SeqCst);
    false
}

fn install(mode: u32) {
    MODE.store(mode, Ordering::SeqCst);
    CALLS.store(0, Ordering::SeqCst);
    REINITS.store(0, Ordering::SeqCst);
    rng::register_trng(fake_fill, Some(fake_reinit));
}

fn delta(before: RngStats, after: RngStats) -> RngStats {
    RngStats {
        seed_errors: after.seed_errors - before.seed_errors,
        clock_errors: after.clock_errors - before.clock_errors,
        other_failures: after.other_failures - before.other_failures,
        health_failures: after.health_failures - before.health_failures,
        reinits: after.reinits - before.reinits,
        reseeds: after.reseeds - before.reseeds,
        failed_requests: after.failed_requests - before.failed_requests,
    }
}

#[test]
fn no_source_fails_and_writes_nothing() {
    let _g = global();
    rng::clear_trng();
    let mut out = [0xaau8; 32];
    assert_eq!(rng::fill(&mut out), Err(RngError::NoSource));
    assert_eq!(out, [0; 32]);
}

/// A std build has no operating-system fallback: without a registered
/// source the back end's randomness fails clearly instead of quietly using
/// some other generator.
#[test]
fn std_build_without_a_source_fails_instead_of_falling_back() {
    use crate::pq::{BoardBackend, PqError, SymmetricBackend};
    let _g = global();
    rng::clear_trng();
    let mut out = [0x55u8; 48];
    assert_eq!(
        BoardBackend::new().random(&mut out),
        Err(PqError::Rng(RngError::NoSource))
    );
    assert_eq!(out, [0; 48]);
}

/// The host seeding pattern documented in `rng.rs`: the operating system's
/// generator registered as the entropy source.
#[test]
fn host_os_entropy_source_seeds_the_drbg() {
    fn os_entropy(out: &mut [u8]) -> TrngStatus {
        match getrandom::fill(out) {
            Ok(()) => TrngStatus::Ok,
            Err(_) => TrngStatus::Failed,
        }
    }
    let _g = global();
    rng::register_trng(os_entropy, None);
    let before = rng::stats();
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    rng::fill(&mut a).unwrap();
    rng::fill(&mut b).unwrap();
    assert_ne!(a, b);
    let d = delta(before, rng::stats());
    assert_eq!((d.reseeds, d.health_failures, d.failed_requests), (1, 0, 0));
    rng::clear_trng();
}

#[test]
fn good_source_gives_distinct_output() {
    let _g = global();
    install(GOOD);
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    rng::fill(&mut a).unwrap();
    rng::fill(&mut b).unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0; 64]);
    // DRBG output, not TRNG bytes: one seed draw served both requests.
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
}

#[test]
fn persistent_seed_error_fails_after_three_attempts_with_reinit() {
    let _g = global();
    install(SEED_ERROR);
    let before = rng::stats();
    let mut out = [0xaau8; 32];
    assert_eq!(rng::fill(&mut out), Err(RngError::SourceFailed));
    assert_eq!(out, [0; 32], "no output after a failed seed");
    let d = delta(before, rng::stats());
    assert_eq!(d.seed_errors, MAX_ATTEMPTS);
    assert_eq!(d.reinits, MAX_ATTEMPTS - 1);
    assert_eq!(d.failed_requests, 1);
    assert_eq!(d.reseeds, 0);
    assert_eq!(CALLS.load(Ordering::SeqCst), MAX_ATTEMPTS);
}

#[test]
fn persistent_peripheral_failure_fails() {
    let _g = global();
    install(FAILED);
    let before = rng::stats();
    let mut out = [0u8; 16];
    assert_eq!(rng::fill(&mut out), Err(RngError::SourceFailed));
    assert_eq!(delta(before, rng::stats()).other_failures, MAX_ATTEMPTS);
}

#[test]
fn one_clock_error_is_discarded_and_retried() {
    let _g = global();
    install(CLOCK_ERROR_ONCE);
    let before = rng::stats();
    let mut out = [0u8; 32];
    rng::fill(&mut out).unwrap();
    let d = delta(before, rng::stats());
    assert_eq!(d.clock_errors, 1);
    assert_eq!(d.reinits, 1);
    assert_eq!(d.reseeds, 1);
    assert_eq!(REINITS.load(Ordering::SeqCst), 1);
}

#[test]
fn stuck_source_fails_the_repetition_test() {
    let _g = global();
    install(STUCK);
    let before = rng::stats();
    let mut out = [0xaau8; 32];
    assert_eq!(rng::fill(&mut out), Err(RngError::HealthTest));
    assert_eq!(out, [0; 32]);
    assert_eq!(delta(before, rng::stats()).health_failures, MAX_ATTEMPTS);
}

#[test]
fn one_stuck_draw_is_discarded() {
    let _g = global();
    install(STUCK_ONCE);
    let before = rng::stats();
    let mut out = [0u8; 32];
    rng::fill(&mut out).unwrap();
    assert_eq!(delta(before, rng::stats()).health_failures, 1);
}

#[test]
fn last_failure_kind_is_reported() {
    let _g = global();
    install(STUCK_WITH_GOOD_FLAG_ONCE_THEN_SEED_ERROR);
    let mut out = [0u8; 8];
    assert_eq!(rng::fill(&mut out), Err(RngError::SourceFailed));
}

#[test]
fn failed_reinit_still_retries_but_is_not_counted() {
    let _g = global();
    MODE.store(SEED_ERROR, Ordering::SeqCst);
    CALLS.store(0, Ordering::SeqCst);
    REINITS.store(0, Ordering::SeqCst);
    rng::register_trng(fake_fill, Some(failing_reinit));
    let before = rng::stats();
    let mut out = [0u8; 8];
    assert_eq!(rng::fill(&mut out), Err(RngError::SourceFailed));
    assert_eq!(CALLS.load(Ordering::SeqCst), MAX_ATTEMPTS);
    assert_eq!(REINITS.load(Ordering::SeqCst), MAX_ATTEMPTS - 1);
    assert_eq!(delta(before, rng::stats()).reinits, 0);
}

#[test]
fn failed_reseed_wipes_the_drbg_until_the_source_recovers() {
    let _g = global();
    install(GOOD);
    let mut out = [0u8; 32];
    rng::fill(&mut out).unwrap();
    // The source breaks: a forced reseed fails, and the old DRBG state is
    // not used for further output.
    MODE.store(SEED_ERROR, Ordering::SeqCst);
    assert_eq!(rng::reseed(), Err(RngError::SourceFailed));
    assert_eq!(rng::fill(&mut out), Err(RngError::SourceFailed));
    assert_eq!(out, [0; 32]);
    // It recovers: output resumes from a fresh seed.
    MODE.store(GOOD, Ordering::SeqCst);
    rng::fill(&mut out).unwrap();
    assert_ne!(out, [0; 32]);
}

#[test]
fn drbg_reseeds_after_the_interval() {
    let _g = global();
    install(GOOD);
    let mut out = [0u8; 4];
    rng::fill(&mut out).unwrap();
    let before = rng::stats();
    for _ in 0..RESEED_INTERVAL {
        rng::fill(&mut out).unwrap();
    }
    assert_eq!(delta(before, rng::stats()).reseeds, 1);
}

#[test]
fn oversized_request_is_refused() {
    let _g = global();
    install(GOOD);
    let mut big = vec![0u8; 65_537];
    assert_eq!(rng::fill(&mut big), Err(RngError::TooLarge));
    let mut max = vec![0u8; 65_536];
    rng::fill(&mut max).unwrap();
}

static C_USER_SEEN: AtomicUsize = AtomicUsize::new(0);
static C_CALLS: AtomicU32 = AtomicU32::new(0);

unsafe extern "C" fn c_fill(out: *mut u8, len: usize, user: *mut core::ffi::c_void) -> i32 {
    C_USER_SEEN.store(user as usize, Ordering::SeqCst);
    let call = C_CALLS.fetch_add(1, Ordering::SeqCst);
    // SAFETY: SEDSnet passes a writable buffer of `len` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(out, len) };
    good_bytes(out);
    match call {
        0 => 1, // seed error
        1 => 7, // unknown code: failure
        _ => 0,
    }
}

unsafe extern "C" fn c_reinit(_user: *mut core::ffi::c_void) -> i32 {
    0
}

#[test]
fn c_callbacks_map_status_codes_and_pass_user_back() {
    let _g = global();
    let mut marker = 0u8;
    let user = (&mut marker as *mut u8).cast::<core::ffi::c_void>();
    C_CALLS.store(0, Ordering::SeqCst);
    // SAFETY: the callbacks above honour the contract.
    unsafe { rng::register_c_trng(c_fill, Some(c_reinit), user) };
    let before = rng::stats();
    let mut out = [0u8; 32];
    rng::fill(&mut out).unwrap();
    let d = delta(before, rng::stats());
    assert_eq!((d.seed_errors, d.other_failures, d.reinits), (1, 1, 2));
    assert_eq!(C_USER_SEEN.load(Ordering::SeqCst), user as usize);
    rng::clear_trng();
}

#[cfg(any(feature = "pq-kem", feature = "pq-dsa", feature = "pq-dsa-verify"))]
#[test]
fn c_library_hook_reports_rng_failure() {
    let _g = global();
    install(SEED_ERROR);
    let mut out = [0u8; 16];
    assert_eq!(rng::seds_pq_randombytes(out.as_mut_ptr(), out.len()), -1);
    install(GOOD);
    assert_eq!(rng::seds_pq_randombytes(out.as_mut_ptr(), out.len()), 0);
    assert_eq!(rng::seds_pq_randombytes(core::ptr::null_mut(), 0), 0);
    assert_eq!(rng::seds_pq_randombytes(core::ptr::null_mut(), 1), -1);
}
