//! Health-checked random numbers (design section 4.3).
//!
//! Output comes from an HMAC-DRBG (SHA-256, NIST SP 800-90A section 10.1.2)
//! seeded from the hardware TRNG that the firmware registers. The TRNG is
//! never used directly:
//! - The firmware's fill callback reports the peripheral's seed and clock
//!   error flags (`SECS`/`CECS` on STM32) as [`TrngStatus`]. On an error the
//!   bytes are discarded, the optional re-initialise callback runs, and the
//!   request is retried, up to [`MAX_ATTEMPTS`] times.
//! - Every seed passes health tests, and a failure is handled like an error
//!   flag:
//!   - a continuous repetition test over 32-bit words, carried across draws
//!     (the first word of a draw is compared with the last word of the
//!     previous one);
//!   - an adaptive proportion test in the style of NIST SP 800-90B 4.4.2
//!     over the 64 bytes of one draw (a window of 64 samples, much smaller
//!     than the standard's 512 for non-binary sources, tuned so a source
//!     with at least 2 bits per byte passes);
//!   - a stale-buffer test: a draw equal to the previous seed fails. Only a
//!     16-byte tag of the previous seed is kept, HMAC-SHA-256 under a
//!     per-boot key drawn from the DRBG, not the seed or a plain hash of it.
//!
//!   These tests catch gross failures (a stuck, repeating, heavily biased or
//!   stale source); they do not measure entropy. The entropy itself is an
//!   assumption about the part, stated below.
//!
//!   The repetition and stale-buffer tests use the previous draw within one
//!   boot. A source that returns the same bytes on every boot is caught by
//!   none of them; firmware passes per-boot data (a boot counter with the
//!   device UID) through [`set_personalization`] so the DRBG streams of two
//!   boots still differ.
//! - Seed entropy: each (re)seed draws [`SEED_BYTES`] = 64 raw TRNG bytes for
//!   a 256-bit security strength (SP 800-90A wants 256 bits of entropy input
//!   plus a 128-bit nonce, 48 bytes at full entropy). **The source must
//!   deliver at least 4 bits of min-entropy per byte**; 64 bytes then carry
//!   256 bits. The STM32 RNGs of the G4 and H7 are not specified as full
//!   entropy per output bit but are well above that; parts with an
//!   SP 800-90B-validated source (U5, H5) are near full entropy. The health
//!   tests are tuned more loosely (2 bits per byte) so that a good source
//!   never trips them: a source between 2 and 4 bits per byte passes them
//!   and is not detected, which is why the 4-bit requirement is a stated
//!   assumption about the part, not something the tests enforce.
//! - The TRNG callbacks run without any SEDSnet lock held: a slow TRNG
//!   stalls only the caller that needs a seed, never the router. The
//!   callbacks must not call into SEDSnet (a fill callback that asked
//!   SEDSnet for random bytes would recurse). Because they run unlocked, a
//!   callback of the old source may still be running in another caller when
//!   [`register_trng`], [`register_c_trng`] or [`clear_trng`] returns (its
//!   seed is then discarded). Firmware must not free or reuse the old
//!   `user` context until it knows no draw is in progress (for example by
//!   replacing the source only at start-up, or from the only task that asks
//!   for random bytes).
//! - When no attempt succeeds the DRBG stays (or becomes) unseeded and every
//!   request fails with [`RngError`] until a later seed succeeds. Nothing is
//!   ever generated from an unseeded or failed state; key generation fails
//!   instead.
//!
//! The DRBG reseeds at first use and after every [`RESEED_INTERVAL`]
//! requests.
//!
//! # Hosts
//!
//! There is no built-in operating-system fallback: a host seeds the DRBG
//! exactly like a board, by registering an entropy source at start-up,
//! before anything asks for random bytes. Until one is registered every
//! request (and so every key generation, encapsulation or hedged signature)
//! fails with [`RngError::NoSource`]; nothing is ever produced from a
//! missing source. On a std host the operating system's generator is the
//! source, for example through the `getrandom` crate (a dependency of the
//! host application, not of SEDSnet):
//!
//! ```
//! use sedsnet::pq::rng::{self, TrngStatus};
//!
//! fn os_entropy(out: &mut [u8]) -> TrngStatus {
//!     match getrandom::fill(out) {
//!         Ok(()) => TrngStatus::Ok,
//!         Err(_) => TrngStatus::Failed,
//!     }
//! }
//!
//! // Once, at start-up.
//! rng::register_trng(os_entropy, None);
//!
//! let mut nonce = [0u8; 32];
//! rng::fill(&mut nonce).expect("OS entropy source registered");
//! ```
//!
//! The operating system's generator is already conditioned, so it passes
//! the health tests; a per-host personalisation ([`set_personalization`])
//! is optional there.

use crate::lock::RouterMutex;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

/// Attempts per seed before the request fails.
pub const MAX_ATTEMPTS: u32 = 3;
/// Requests between reseeds.
pub const RESEED_INTERVAL: u32 = 1024;
/// TRNG bytes per (re)seed: 256 bits of entropy input plus a 128-bit nonce,
/// with margin for a source below full entropy (module documentation).
pub const SEED_BYTES: usize = 64;
/// Longest per-device personalisation string ([`set_personalization`]).
pub const MAX_PERSONALIZATION: usize = 64;
/// Adaptive proportion cutoff for one 64-byte draw, in the style of
/// SP 800-90B 4.4.2 with a 64-sample window:
/// `C = 1 + CRITBINOM(64, 2^-H, 1 - 2^-20)` with H = 2 bits per byte, so a
/// source with at least 2 bits per byte fails with probability below 2^-20
/// per draw. It catches gross bias only; the seed's 256-bit claim rests on
/// the source delivering at least 4 bits per byte (module documentation).
const APT_CUTOFF: usize = 35;
/// Largest single request (SP 800-90A limit for HMAC-DRBG is 2^19 bits).
const MAX_REQUEST: usize = 65_536;

/// What the firmware's TRNG callback reports for one fill.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrngStatus {
    /// The bytes are good.
    Ok = 0,
    /// Seed error flag (for example STM32 `SECS`).
    SeedError = 1,
    /// Clock error flag (for example STM32 `CECS`).
    ClockError = 2,
    /// Any other failure (timeout, peripheral not ready).
    Failed = 3,
}

/// Why no random bytes were produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RngError {
    /// No entropy source is registered. Boards and hosts alike must call
    /// [`register_trng`] (or `seds_pq_register_trng`) first; there is no
    /// built-in fallback.
    NoSource,
    /// Every attempt reported an error flag or failure.
    SourceFailed,
    /// Every attempt failed a health test (repetition, proportion, or a
    /// draw equal to the previous seed).
    HealthTest,
    /// The request is larger than one DRBG call allows.
    TooLarge,
}

/// Counters for diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RngStats {
    pub seed_errors: u32,
    pub clock_errors: u32,
    pub other_failures: u32,
    pub health_failures: u32,
    pub reinits: u32,
    pub reseeds: u32,
    pub failed_requests: u32,
}

/// Rust TRNG fill callback.
pub type TrngFill = fn(&mut [u8]) -> TrngStatus;
/// Rust TRNG re-initialise callback; `true` when the peripheral restarted.
pub type TrngReinit = fn() -> bool;
/// C TRNG fill callback: returns a [`TrngStatus`] value.
pub type CTrngFill =
    unsafe extern "C" fn(out: *mut u8, len: usize, user: *mut core::ffi::c_void) -> i32;
/// C TRNG re-initialise callback: returns 0 when the peripheral restarted.
pub type CTrngReinit = unsafe extern "C" fn(user: *mut core::ffi::c_void) -> i32;

#[derive(Clone, Copy)]
enum Source {
    None,
    Rust(TrngFill, Option<TrngReinit>),
    C(CTrngFill, Option<CTrngReinit>, *mut core::ffi::c_void),
}

// SAFETY: the C user pointer is the firmware's; it is only passed back to its
// own callbacks. The firmware's registration contract makes the callbacks
// callable from any context SEDSnet runs in.
unsafe impl Send for Source {}

impl Source {
    fn fill(&self, out: &mut [u8]) -> Option<TrngStatus> {
        match *self {
            Source::None => None,
            Source::Rust(fill, _) => Some(fill(out)),
            Source::C(fill, _, user) => {
                // SAFETY: registered by the firmware with this contract.
                let raw = unsafe { fill(out.as_mut_ptr(), out.len(), user) };
                Some(match raw {
                    0 => TrngStatus::Ok,
                    1 => TrngStatus::SeedError,
                    2 => TrngStatus::ClockError,
                    _ => TrngStatus::Failed,
                })
            }
        }
    }

    fn reinit(&self) -> bool {
        match *self {
            Source::Rust(_, Some(reinit)) => reinit(),
            // SAFETY: registered by the firmware with this contract.
            Source::C(_, Some(reinit), user) => unsafe { reinit(user) == 0 },
            _ => false,
        }
    }
}

struct Drbg {
    k: [u8; 32],
    v: [u8; 32],
    seeded: bool,
    since_reseed: u32,
}

impl Drbg {
    const fn new() -> Self {
        Self {
            k: [0; 32],
            v: [0; 32],
            seeded: false,
            since_reseed: 0,
        }
    }

    fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("32-byte key");
        for part in parts {
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    /// HMAC_DRBG_Update.
    fn update(&mut self, provided: &[&[u8]]) {
        let nonempty = provided.iter().any(|p| !p.is_empty());
        let mut parts: [&[u8]; 6] = [&[]; 6];
        parts[0] = &self.v;
        parts[1] = &[0x00];
        for (slot, part) in parts[2..].iter_mut().zip(provided) {
            *slot = part;
        }
        let mut k = Self::hmac(&self.k, &parts[..2 + provided.len().min(4)]);
        self.k = k;
        k.zeroize();
        self.v = Self::hmac(&self.k, &[&self.v]);
        if nonempty {
            let mut parts: [&[u8]; 6] = [&[]; 6];
            parts[0] = &self.v;
            parts[1] = &[0x01];
            for (slot, part) in parts[2..].iter_mut().zip(provided) {
                *slot = part;
            }
            let mut k = Self::hmac(&self.k, &parts[..2 + provided.len().min(4)]);
            self.k = k;
            k.zeroize();
            self.v = Self::hmac(&self.k, &[&self.v]);
        }
    }

    /// HMAC_DRBG_Instantiate (entropy || nonce already concatenated).
    fn instantiate(&mut self, seed: &[u8], personalization: &[u8]) {
        self.k = [0x00; 32];
        self.v = [0x01; 32];
        self.update(&[seed, personalization]);
        self.seeded = true;
        self.since_reseed = 0;
    }

    /// HMAC_DRBG_Reseed.
    fn reseed(&mut self, entropy: &[u8], additional: &[u8]) {
        self.update(&[entropy, additional]);
        self.seeded = true;
        self.since_reseed = 0;
    }

    /// HMAC_DRBG_Generate.
    fn generate(&mut self, out: &mut [u8], additional: &[u8]) {
        if !additional.is_empty() {
            self.update(&[additional]);
        }
        for chunk in out.chunks_mut(32) {
            self.v = Self::hmac(&self.k, &[&self.v]);
            chunk.copy_from_slice(&self.v[..chunk.len()]);
        }
        self.update(&[additional]);
        self.since_reseed += 1;
    }

    fn wipe(&mut self) {
        self.k.zeroize();
        self.v.zeroize();
        self.seeded = false;
    }
}

struct State {
    source: Source,
    /// Bumped whenever the source or personalisation changes, so a seed
    /// drawn from a source that was replaced meanwhile is discarded.
    epoch: u32,
    drbg: Drbg,
    stats: RngStats,
    /// Health state carried from the previous successful draw.
    health: Carry,
    personalization: [u8; MAX_PERSONALIZATION],
    personalization_len: usize,
}

/// What the health tests remember of the previous successful draw: its
/// last word and a 16-byte tag (HMAC-SHA-256 under `key`, truncated), not
/// the seed. `key` is drawn from the DRBG after the first instantiation of
/// each source and lives until the source changes.
#[derive(Clone, Copy)]
struct Carry {
    last_word: Option<[u8; 4]>,
    key: Option<[u8; 32]>,
    last_tag: Option<[u8; 16]>,
}

impl Carry {
    const fn new() -> Self {
        Self {
            last_word: None,
            key: None,
            last_tag: None,
        }
    }

    fn wipe(&mut self) {
        if let Some(key) = &mut self.key {
            key.zeroize();
        }
        *self = Self::new();
    }
}

const ZERO_STATS: RngStats = RngStats {
    seed_errors: 0,
    clock_errors: 0,
    other_failures: 0,
    health_failures: 0,
    reinits: 0,
    reseeds: 0,
    failed_requests: 0,
};

static STATE: RouterMutex<State> = RouterMutex::constant(State {
    source: Source::None,
    epoch: 0,
    drbg: Drbg::new(),
    stats: ZERO_STATS,
    health: Carry::new(),
    personalization: [0; MAX_PERSONALIZATION],
    personalization_len: 0,
});

impl State {
    /// A new source or personalisation: wipe, forget the health carry, and
    /// invalidate seeds being drawn.
    fn reset(&mut self) {
        self.drbg.wipe();
        self.health.wipe();
        self.epoch = self.epoch.wrapping_add(1);
    }
}

impl RngStats {
    fn add(&mut self, other: &RngStats) {
        self.seed_errors += other.seed_errors;
        self.clock_errors += other.clock_errors;
        self.other_failures += other.other_failures;
        self.health_failures += other.health_failures;
        self.reinits += other.reinits;
        self.reseeds += other.reseeds;
        self.failed_requests += other.failed_requests;
    }
}

/// Registers the firmware's TRNG (Rust). Replaces any earlier source and
/// forces a reseed before the next output. The callbacks must not call into
/// SEDSnet; the old source's callbacks may still be running in another
/// caller when this returns.
pub fn register_trng(fill: TrngFill, reinit: Option<TrngReinit>) {
    let mut st = STATE.lock();
    st.source = Source::Rust(fill, reinit);
    st.reset();
}

/// Registers the firmware's TRNG (C callbacks; see `seds_pq_register_trng`).
///
/// # Safety
/// The callbacks must be callable from any context SEDSnet runs in, must
/// write at most `len` bytes and must not call into SEDSnet; `user` is
/// passed back unchanged. A callback of the previous source may still be
/// running in another caller when this returns: free or reuse the previous
/// `user` context only once no draw is in progress.
pub unsafe fn register_c_trng(
    fill: CTrngFill,
    reinit: Option<CTrngReinit>,
    user: *mut core::ffi::c_void,
) {
    let mut st = STATE.lock();
    st.source = Source::C(fill, reinit, user);
    st.reset();
}

/// Removes the TRNG and wipes the DRBG. A callback of the old source may
/// still be running in another caller when this returns (module
/// documentation); do not free its context until no draw is in progress.
pub fn clear_trng() {
    let mut st = STATE.lock();
    st.source = Source::None;
    st.reset();
}

/// Sets the per-device personalisation string mixed into every
/// instantiation (SP 800-90A section 8.7.1), for example the device UID
/// followed by a boot counter. It need not be secret; it makes the DRBG
/// streams of two devices, or of two boots of one device, differ even if the
/// TRNG returned the same bytes. Forces a fresh instantiation before the next
/// output. At most [`MAX_PERSONALIZATION`] bytes.
pub fn set_personalization(data: &[u8]) -> Result<(), RngError> {
    if data.len() > MAX_PERSONALIZATION {
        return Err(RngError::TooLarge);
    }
    let mut st = STATE.lock();
    st.personalization = [0; MAX_PERSONALIZATION];
    st.personalization[..data.len()].copy_from_slice(data);
    st.personalization_len = data.len();
    st.reset();
    Ok(())
}

/// Diagnostic counters.
pub fn stats() -> RngStats {
    STATE.lock().stats
}

/// Continuous repetition test over 32-bit words, starting from the last word
/// of the previous draw.
fn passes_repetition_test(bytes: &[u8], last_word: Option<[u8; 4]>) -> bool {
    let (words, _) = bytes.as_chunks::<4>();
    if let (Some(last), Some(first)) = (last_word, words.first())
        && last == *first
    {
        return false;
    }
    !words.windows(2).any(|pair| pair[0] == pair[1])
}

/// Adaptive proportion test over one draw: the first byte value must not
/// occur [`APT_CUTOFF`] or more times.
fn passes_proportion_test(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return true;
    };
    bytes.iter().filter(|&&b| b == first).count() < APT_CUTOFF
}

/// The stale-buffer tag of a seed: HMAC-SHA-256 under the carry key,
/// truncated to 16 bytes.
fn seed_tag(key: &[u8; 32], seed: &[u8]) -> [u8; 16] {
    let mut full = Drbg::hmac(key, &[seed]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    full.zeroize();
    tag
}

/// All health tests of one draw against the carry of the previous one.
fn passes_health_tests(seed: &[u8; SEED_BYTES], carry: &Carry) -> bool {
    let stale = match (&carry.key, &carry.last_tag) {
        (Some(key), Some(last)) => seed_tag(key, seed) == *last,
        _ => false,
    };
    passes_repetition_test(seed, carry.last_word) && passes_proportion_test(seed) && !stale
}

/// Draws one health-checked seed into `seed`. Runs without the module lock:
/// `source` and `carry` are copies, and the counters go to `stats` for the
/// caller to merge.
fn draw_seed(
    source: &Source,
    carry: &Carry,
    stats: &mut RngStats,
    seed: &mut [u8; SEED_BYTES],
) -> Result<(), RngError> {
    let mut last = RngError::SourceFailed;
    for attempt in 0..MAX_ATTEMPTS {
        if attempt > 0 && source.reinit() {
            stats.reinits += 1;
        }
        let Some(status) = source.fill(seed) else {
            return Err(RngError::NoSource);
        };
        match status {
            TrngStatus::Ok if passes_health_tests(seed, carry) => return Ok(()),
            TrngStatus::Ok => {
                stats.health_failures += 1;
                last = RngError::HealthTest;
            }
            TrngStatus::SeedError => {
                stats.seed_errors += 1;
                last = RngError::SourceFailed;
            }
            TrngStatus::ClockError => {
                stats.clock_errors += 1;
                last = RngError::SourceFailed;
            }
            TrngStatus::Failed => {
                stats.other_failures += 1;
                last = RngError::SourceFailed;
            }
        }
        // Discard whatever the failed attempt wrote.
        seed.zeroize();
    }
    Err(last)
}

/// Draws a seed with the lock released and applies it with the lock held
/// again. Returns the relocked state and the outcome.
fn reseed_unlocked<'a>(
    st: crate::lock::RouterMutexGuard<'a, State>,
) -> (
    crate::lock::RouterMutexGuard<'a, State>,
    Result<(), RngError>,
) {
    let source = st.source;
    let mut carry = st.health;
    let epoch = st.epoch;
    drop(st);

    let mut seed = [0u8; SEED_BYTES];
    let mut stats = ZERO_STATS;
    let drawn = draw_seed(&source, &carry, &mut stats, &mut seed);
    carry.wipe();

    let mut st = STATE.lock();
    st.stats.add(&stats);
    let result = if st.epoch != epoch {
        // The source or personalisation changed while drawing: the seed
        // belongs to the old configuration. The reset already wiped.
        Err(drawn.err().unwrap_or(RngError::SourceFailed))
    } else {
        // Another caller may have reseeded meanwhile: test against the
        // newest carry too.
        let drawn = drawn.and_then(|()| {
            if passes_health_tests(&seed, &st.health) {
                Ok(())
            } else {
                st.stats.health_failures += 1;
                Err(RngError::HealthTest)
            }
        });
        match drawn {
            Ok(()) => {
                if st.drbg.seeded {
                    st.drbg.reseed(&seed, b"");
                } else {
                    let mut pers = [0u8; 15 + MAX_PERSONALIZATION];
                    pers[..15].copy_from_slice(b"SEDSnet pq rng\0");
                    let n = st.personalization_len;
                    pers[15..15 + n].copy_from_slice(&st.personalization[..n]);
                    st.drbg.instantiate(&seed, &pers[..15 + n]);
                }
                if st.health.key.is_none() {
                    let mut key = [0u8; 32];
                    st.drbg.generate(&mut key, b"");
                    st.health.key = Some(key);
                    key.zeroize();
                }
                let (tail, _) = seed.as_chunks::<4>();
                st.health.last_word = tail.last().copied();
                st.health.last_tag = st.health.key.as_ref().map(|key| seed_tag(key, &seed));
                st.stats.reseeds += 1;
            }
            Err(_) => st.drbg.wipe(),
        }
        drawn
    };
    seed.zeroize();
    (st, result)
}

/// Forces a reseed from the TRNG now.
pub fn reseed() -> Result<(), RngError> {
    let (_st, result) = reseed_unlocked(STATE.lock());
    result
}

/// Fills `out` with DRBG output, reseeding first when due.
pub fn fill(out: &mut [u8]) -> Result<(), RngError> {
    if out.len() > MAX_REQUEST {
        return Err(RngError::TooLarge);
    }
    let mut st = STATE.lock();
    if !st.drbg.seeded || st.drbg.since_reseed >= RESEED_INTERVAL {
        let (relocked, result) = reseed_unlocked(st);
        st = relocked;
        if let Err(error) = result {
            st.stats.failed_requests += 1;
            out.zeroize();
            return Err(error);
        }
    }
    st.drbg.generate(out, b"");
    Ok(())
}

/// The randomness hook of the vendored C libraries.
#[cfg(any(feature = "pq-kem", feature = "pq-dsa", feature = "pq-dsa-verify"))]
#[unsafe(no_mangle)]
#[allow(clippy::not_unsafe_ptr_arg_deref)] // C ABI hook; the C libraries pass valid buffers
pub extern "C" fn seds_pq_randombytes(out: *mut u8, len: usize) -> i32 {
    if out.is_null() && len != 0 {
        return -1;
    }
    if len == 0 {
        return 0;
    }
    // SAFETY: the C libraries pass a writable buffer of `len` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(out, len) };
    match fill(out) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

#[cfg(all(test, feature = "std"))]
pub(crate) mod testing {
    //! Direct access to the DRBG construction for the CAVP vectors, and a
    //! probe of the module lock.

    /// True when the RNG state lock is held (by anyone).
    pub fn state_locked() -> bool {
        super::STATE.try_lock().is_none()
    }

    pub fn drbg_kat(
        entropy: &[u8],
        nonce: &[u8],
        personalization: &[u8],
        reseed_entropy: Option<&[u8]>,
        out: &mut [u8],
    ) {
        let mut drbg = super::Drbg::new();
        let mut seed = [0u8; 128];
        seed[..entropy.len()].copy_from_slice(entropy);
        seed[entropy.len()..entropy.len() + nonce.len()].copy_from_slice(nonce);
        drbg.instantiate(&seed[..entropy.len() + nonce.len()], personalization);
        if let Some(entropy) = reseed_entropy {
            drbg.reseed(entropy, b"");
        }
        let mut scratch = [0u8; 256];
        drbg.generate(&mut scratch[..out.len()], b"");
        drbg.generate(out, b"");
    }
}
