//! Review fixes of the TRNG handling: callbacks run without the RNG lock,
//! health tests across draws (repetition carry, stale buffer), the adaptive
//! proportion test, and the per-device personalisation.

use super::global;
use crate::pq::rng::{self, MAX_PERSONALIZATION, RngError, TrngStatus};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(7);

fn fresh(out: &mut [u8]) {
    for word in out.chunks_mut(4) {
        let mut x = COUNTER.fetch_add(0x9e37_79b9, Ordering::Relaxed);
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        word.copy_from_slice(&x.to_le_bytes()[..word.len()]);
    }
}

// --- callbacks run unlocked -------------------------------------------------

static SAW_LOCK_HELD: AtomicBool = AtomicBool::new(false);
static UNLOCKED_CALLS: AtomicU32 = AtomicU32::new(0);

fn lock_probe_fill(out: &mut [u8]) -> TrngStatus {
    if rng::testing::state_locked() {
        SAW_LOCK_HELD.store(true, Ordering::SeqCst);
    }
    fresh(out);
    // Fail the first call so the re-init callback runs too.
    if UNLOCKED_CALLS.fetch_add(1, Ordering::SeqCst) == 0 {
        TrngStatus::SeedError
    } else {
        TrngStatus::Ok
    }
}

fn lock_probe_reinit() -> bool {
    if rng::testing::state_locked() {
        SAW_LOCK_HELD.store(true, Ordering::SeqCst);
    }
    true
}

#[test]
fn trng_callbacks_run_without_the_rng_lock() {
    let _g = global();
    SAW_LOCK_HELD.store(false, Ordering::SeqCst);
    UNLOCKED_CALLS.store(0, Ordering::SeqCst);
    rng::register_trng(lock_probe_fill, Some(lock_probe_reinit));
    let mut out = [0u8; 32];
    rng::fill(&mut out).unwrap();
    assert_eq!(UNLOCKED_CALLS.load(Ordering::SeqCst), 2);
    assert!(
        !SAW_LOCK_HELD.load(Ordering::SeqCst),
        "a TRNG callback ran under the RNG lock"
    );
}

#[cfg(not(feature = "crypto-aws-lc"))]
fn replacing_fill(out: &mut [u8]) -> TrngStatus {
    fresh(out);
    // The source is replaced while this draw is in progress (another task
    // re-registering). Must not deadlock, and this seed must be discarded.
    std::thread::spawn(rng::clear_trng).join().unwrap();
    TrngStatus::Ok
}

#[cfg(not(feature = "crypto-aws-lc"))]
#[test]
fn a_seed_from_a_source_replaced_meanwhile_is_discarded() {
    let _g = global();
    rng::register_trng(replacing_fill, None);
    let mut out = [0xaau8; 32];
    assert!(rng::fill(&mut out).is_err());
    assert_eq!(out, [0; 32]);
    // The cleared source stays cleared: nothing was seeded from the old one.
    assert_eq!(rng::fill(&mut out), Err(RngError::NoSource));
}

// --- stale buffer -------------------------------------------------------------

fn stale_fill(out: &mut [u8]) -> TrngStatus {
    // A peripheral that hands back the same (good-looking) buffer each time.
    for (i, b) in out.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    TrngStatus::Ok
}

#[test]
fn a_repeated_seed_fails_the_next_reseed() {
    let _g = global();
    rng::register_trng(stale_fill, None);
    let mut out = [0u8; 32];
    rng::fill(&mut out).unwrap();
    let before = rng::stats();
    assert_eq!(rng::reseed(), Err(RngError::HealthTest));
    assert_eq!(
        rng::stats().health_failures - before.health_failures,
        rng::MAX_ATTEMPTS
    );
    // The DRBG was wiped: no output from it until the source recovers.
    assert_eq!(rng::fill(&mut out), Err(RngError::HealthTest));
    assert_eq!(out, [0; 32]);
}

// --- repetition test across draws ----------------------------------------------

static LAST_WORD: AtomicU32 = AtomicU32::new(0);

fn carry_fill(out: &mut [u8]) -> TrngStatus {
    fresh(out);
    // Each draw starts with the previous draw's last word.
    out[..4].copy_from_slice(&LAST_WORD.load(Ordering::SeqCst).to_le_bytes());
    let n = out.len();
    LAST_WORD.store(
        u32::from_le_bytes(out[n - 4..].try_into().unwrap()),
        Ordering::SeqCst,
    );
    TrngStatus::Ok
}

#[test]
fn the_repetition_test_spans_consecutive_draws() {
    let _g = global();
    LAST_WORD.store(0x1234_5678, Ordering::SeqCst);
    rng::register_trng(carry_fill, None);
    rng::reseed().unwrap();
    let before = rng::stats();
    // The first attempt repeats the last word of the accepted seed and is
    // discarded; the retry starts with the discarded draw's word, which is
    // not the accepted seed's, and passes.
    rng::reseed().unwrap();
    assert_eq!(rng::stats().health_failures - before.health_failures, 1);
}

// --- adaptive proportion -----------------------------------------------------

fn biased_fill(out: &mut [u8]) -> TrngStatus {
    // No two equal words, but 3 of every 4 bytes take one value (48 of 64).
    fresh(out);
    for (i, word) in out.chunks_mut(4).enumerate() {
        word[..3].fill(0xc3);
        word[3] = i as u8;
    }
    TrngStatus::Ok
}

#[test]
fn a_biased_source_fails_the_proportion_test() {
    let _g = global();
    rng::register_trng(biased_fill, None);
    let mut out = [0u8; 32];
    assert_eq!(rng::fill(&mut out), Err(RngError::HealthTest));
}

#[test]
fn a_good_source_passes_the_proportion_test_every_time() {
    let _g = global();
    rng::register_trng(
        |out| {
            fresh(out);
            TrngStatus::Ok
        },
        None,
    );
    let before = rng::stats();
    for _ in 0..200 {
        rng::reseed().unwrap();
    }
    assert_eq!(rng::stats().health_failures, before.health_failures);
}

// --- personalisation -------------------------------------------------------------

fn fixed_counter_fill(out: &mut [u8]) -> TrngStatus {
    fresh(out);
    TrngStatus::Ok
}

fn output_with(personalization: &[u8]) -> [u8; 32] {
    rng::register_trng(fixed_counter_fill, None);
    COUNTER.store(0x5555, Ordering::SeqCst);
    rng::set_personalization(personalization).unwrap();
    let mut out = [0u8; 32];
    rng::fill(&mut out).unwrap();
    out
}

#[test]
fn personalisation_separates_streams_from_equal_trng_bytes() {
    let _g = global();
    let a = output_with(b"device-a boot 1");
    let a_again = output_with(b"device-a boot 1");
    let b = output_with(b"device-a boot 2");
    let none = output_with(b"");
    assert_eq!(
        a, a_again,
        "same TRNG bytes and personalisation, same stream"
    );
    assert_ne!(a, b);
    assert_ne!(a, none);
    let too_long = [0u8; MAX_PERSONALIZATION + 1];
    assert_eq!(rng::set_personalization(&too_long), Err(RngError::TooLarge));
    rng::set_personalization(b"").unwrap();
}

unsafe extern "C" {
    fn seds_pq_set_personalization(data: *const u8, len: usize) -> i32;
}

#[test]
fn c_personalisation_checks_the_length_before_reading() {
    let _g = global();
    let one = [0x11u8; 1];
    let max = [0x22u8; MAX_PERSONALIZATION + 1];
    // SAFETY: the length is refused before any byte is read; the other
    // calls pass buffers of the stated length.
    unsafe {
        assert_ne!(seds_pq_set_personalization(one.as_ptr(), 1 << 20), 0);
        assert_ne!(seds_pq_set_personalization(max.as_ptr(), max.len()), 0);
        assert_eq!(
            seds_pq_set_personalization(max.as_ptr(), MAX_PERSONALIZATION),
            0
        );
        assert_eq!(seds_pq_set_personalization(core::ptr::null(), 0), 0);
    }
}
