//! Known-answer, error-path and interoperability tests for the
//! post-quantum back ends.
//!
//! Vectors: RFC 4231 / 5869 / 8439, FIPS 180-4 examples and the GCM
//! specification examples are written inline; the HMAC-DRBG, ML-KEM, ML-DSA
//! and SLH-DSA vectors are extracted from NIST CAVP / ACVP files into
//! `src/pq/vectors/` (each file names its source).

mod aws_lc;
mod rng;
mod rng_health;
mod symmetric;
mod vectors;

#[cfg(any(feature = "crypto-hw-hash", feature = "crypto-hw-aes"))]
mod hw;

#[cfg(any(
    feature = "pq-kem",
    feature = "pq-dsa",
    feature = "pq-dsa-verify",
    feature = "pq-slh-verify"
))]
mod schemes;

pub(super) use aws_lc::AwsLcBackend;

use std::sync::{Mutex, MutexGuard};

/// The RNG and the hardware callbacks are process-wide; every test that
/// registers or uses them holds this lock.
static GLOBAL: Mutex<()> = Mutex::new(());

pub(super) fn global() -> MutexGuard<'static, ()> {
    GLOBAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(super) fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

pub(super) fn arr<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("expected {N} bytes, got {}", bytes.len()))
}
