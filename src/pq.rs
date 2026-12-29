//! Post-quantum crypto back ends (design: `docs/design/pq-crypto.md`,
//! implementation plan stage 1).
//!
//! This module only provides primitives behind one interface; nothing in the
//! router uses it yet, and it changes no frame on the wire. Every part is
//! behind a Cargo feature that is off by default, so a build that enables
//! none of them links none of it:
//!
//! | Feature | Provides |
//! |---|---|
//! | `pq-symmetric` | SHA-256, HMAC-SHA-256, HKDF-SHA-256, ChaCha20-Poly1305, the health-checked RNG |
//! | `pq-aes-gcm-soft` | software AES-256-GCM (hosts, tests) |
//! | `pq-kem` | ML-KEM-768 (vendored mlkem-native) |
//! | `pq-dsa` / `pq-dsa-verify` | ML-DSA-44 sign and verify / verify only (vendored mldsa-native) |
//! | `pq-slh-verify` | SLH-DSA-SHA2-128s verify (vendored slhdsa-c) |
//! | `crypto-hw-hash`, `crypto-hw-aes` (`crypto-hw-cryp`) | SHA-256 / AES-256-GCM through firmware callbacks to the HASH, AES, SAES or CRYP peripheral |
//!
//! [`BoardBackend`] implements [`CryptoBackend`] on boards and hosts alike:
//! RustCrypto for the symmetric primitives (or the firmware's hardware
//! callbacks where registered), the vendored C libraries for ML-KEM, ML-DSA
//! and SLH-DSA, and the RNG of [`rng`]. Hosts seed that RNG the same way
//! boards do, by registering an entropy source (see [`rng`] for a std
//! example); there is no built-in operating-system fallback.
//!
//! The unit tests also cross-check it against aws-lc-rs. aws-lc-rs is a
//! dev-dependency only: AWS-LC's Apache-2.0-only and OpenSSL-licensed parts
//! cannot ship in a GPL-2.0-only build, so it is never linked into the
//! library.
//!
//! No primitive is written here: SHA-2, HMAC, the AEADs and the
//! post-quantum schemes come from the libraries above, and HKDF ([`kdf`])
//! and the HMAC-DRBG ([`rng`]) are thin compositions of HMAC, checked
//! against the RFC 5869 and NIST CAVP vectors.

pub mod kdf;
pub mod rng;

mod board;
pub use board::BoardBackend;

#[cfg(any(feature = "crypto-hw-hash", feature = "crypto-hw-aes"))]
pub mod hw;

#[cfg(any(
    feature = "pq-kem",
    feature = "pq-dsa",
    feature = "pq-dsa-verify",
    feature = "pq-slh-verify"
))]
mod native;

#[cfg(all(test, feature = "std"))]
mod tests;

/// ML-KEM-768 encapsulation (public) key size.
pub const MLKEM768_EK_BYTES: usize = 1184;
/// ML-KEM-768 decapsulation (secret) key size.
pub const MLKEM768_DK_BYTES: usize = 2400;
/// ML-KEM-768 ciphertext size.
pub const MLKEM768_CT_BYTES: usize = 1088;
/// ML-KEM shared secret size.
pub const MLKEM_SS_BYTES: usize = 32;
/// ML-DSA-44 public key size.
pub const MLDSA44_PK_BYTES: usize = 1312;
/// ML-DSA-44 secret key size.
pub const MLDSA44_SK_BYTES: usize = 2560;
/// ML-DSA-44 signature size.
pub const MLDSA44_SIG_BYTES: usize = 2420;
/// SLH-DSA-SHA2-128s public key size.
pub const SLHDSA128S_PK_BYTES: usize = 32;
/// SLH-DSA-SHA2-128s signature size.
pub const SLHDSA128S_SIG_BYTES: usize = 7856;
/// AEAD key size (both AEADs).
pub const AEAD_KEY_BYTES: usize = 32;
/// AEAD nonce size (both AEADs).
pub const AEAD_NONCE_BYTES: usize = 12;
/// AEAD tag size (both AEADs).
pub const AEAD_TAG_BYTES: usize = 16;

/// Why a primitive failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqError {
    /// This back end, or this build's features, does not provide the
    /// operation.
    Unsupported,
    /// The RNG could not produce output that passed its health checks
    /// (see [`rng::RngError`]); nothing was generated.
    Rng(rng::RngError),
    /// An input had the wrong length or form (for example a context
    /// string longer than 255 bytes).
    BadInput,
    /// A tag, signature or key check failed.
    AuthFailed,
    /// A hardware callback reported an error.
    Hardware,
    /// ML-DSA signing gave up after its rejection-sampling attempt limit
    /// (`MLD_ERR_SIGN_ATTEMPTS_EXHAUSTED`); nothing is wrong with the key
    /// or message, and signing again (with fresh randomness) may succeed.
    SignAttemptsExhausted,
}

/// The two payload AEADs of the design (section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlg {
    /// ChaCha20-Poly1305 (RFC 8439): boards without AES hardware.
    ChaCha20Poly1305,
    /// AES-256-GCM: hardware AES on boards that have it, and hosts.
    Aes256Gcm,
}

/// SHA-256, HMAC, the AEADs and the RNG.
pub trait SymmetricBackend {
    /// SHA-256 over the concatenation of `chunks`.
    fn sha256(&self, chunks: &[&[u8]]) -> Result<[u8; 32], PqError>;
    /// HMAC-SHA-256 under `key` over the concatenation of `chunks`.
    fn hmac_sha256(&self, key: &[u8], chunks: &[&[u8]]) -> Result<[u8; 32], PqError>;
    /// Encrypts `buf` in place and returns the tag.
    fn aead_seal(
        &self,
        alg: AeadAlg,
        key: &[u8; AEAD_KEY_BYTES],
        nonce: &[u8; AEAD_NONCE_BYTES],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_BYTES], PqError>;
    /// Decrypts `buf` in place if `tag` verifies; on failure `buf` holds no
    /// plaintext (it is zeroed) and the result is [`PqError::AuthFailed`].
    fn aead_open(
        &self,
        alg: AeadAlg,
        key: &[u8; AEAD_KEY_BYTES],
        nonce: &[u8; AEAD_NONCE_BYTES],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) -> Result<(), PqError>;
    /// Fills `out` from the back end's RNG.
    fn random(&self, out: &mut [u8]) -> Result<(), PqError>;
}

/// ML-KEM-768 (FIPS 203).
pub trait KemBackend {
    /// A fresh key pair from the RNG.
    fn mlkem768_keypair(
        &self,
        ek: &mut [u8; MLKEM768_EK_BYTES],
        dk: &mut [u8; MLKEM768_DK_BYTES],
    ) -> Result<(), PqError>;
    /// The key pair for the seed `d || z` (FIPS 203 ML-KEM.KeyGen_internal);
    /// for known-answer tests.
    fn mlkem768_keypair_derand(
        &self,
        _seed: &[u8; 64],
        _ek: &mut [u8; MLKEM768_EK_BYTES],
        _dk: &mut [u8; MLKEM768_DK_BYTES],
    ) -> Result<(), PqError> {
        Err(PqError::Unsupported)
    }
    /// Encapsulates to `ek` with fresh randomness.
    fn mlkem768_encaps(
        &self,
        ek: &[u8; MLKEM768_EK_BYTES],
        ct: &mut [u8; MLKEM768_CT_BYTES],
        ss: &mut [u8; MLKEM_SS_BYTES],
    ) -> Result<(), PqError>;
    /// Encapsulates with the given message `m` (ML-KEM.Encaps_internal); for
    /// known-answer tests.
    fn mlkem768_encaps_derand(
        &self,
        _ek: &[u8; MLKEM768_EK_BYTES],
        _m: &[u8; 32],
        _ct: &mut [u8; MLKEM768_CT_BYTES],
        _ss: &mut [u8; MLKEM_SS_BYTES],
    ) -> Result<(), PqError> {
        Err(PqError::Unsupported)
    }
    /// Decapsulates `ct` (implicit rejection: a bad ciphertext yields a
    /// pseudorandom secret, not an error).
    fn mlkem768_decaps(
        &self,
        dk: &[u8; MLKEM768_DK_BYTES],
        ct: &[u8; MLKEM768_CT_BYTES],
        ss: &mut [u8; MLKEM_SS_BYTES],
    ) -> Result<(), PqError>;
}

/// ML-DSA-44 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205) verification.
pub trait SignatureBackend {
    /// The key pair for `seed` (ML-DSA.KeyGen_internal).
    fn mldsa44_keypair_derand(
        &self,
        _seed: &[u8; 32],
        _pk: &mut [u8; MLDSA44_PK_BYTES],
        _sk: &mut [u8; MLDSA44_SK_BYTES],
    ) -> Result<(), PqError> {
        Err(PqError::Unsupported)
    }
    /// Signs `msg` under context `ctx` (at most 255 bytes), hedged with
    /// fresh randomness.
    fn mldsa44_sign(
        &self,
        _sk: &[u8; MLDSA44_SK_BYTES],
        _msg: &[u8],
        _ctx: &[u8],
        _sig: &mut [u8; MLDSA44_SIG_BYTES],
    ) -> Result<(), PqError> {
        Err(PqError::Unsupported)
    }
    /// Signs with the given `rnd` (ML-DSA.Sign_internal over the pure
    /// message encoding); for known-answer tests.
    fn mldsa44_sign_derand(
        &self,
        _sk: &[u8; MLDSA44_SK_BYTES],
        _msg: &[u8],
        _ctx: &[u8],
        _rnd: &[u8; 32],
        _sig: &mut [u8; MLDSA44_SIG_BYTES],
    ) -> Result<(), PqError> {
        Err(PqError::Unsupported)
    }
    /// Verifies `sig` over `msg` under context `ctx`.
    fn mldsa44_verify(
        &self,
        _pk: &[u8; MLDSA44_PK_BYTES],
        _msg: &[u8],
        _ctx: &[u8],
        _sig: &[u8; MLDSA44_SIG_BYTES],
    ) -> Result<(), PqError> {
        Err(PqError::Unsupported)
    }
    /// Verifies an SLH-DSA-SHA2-128s signature (pure, context `ctx`).
    fn slhdsa128s_verify(
        &self,
        _pk: &[u8; SLHDSA128S_PK_BYTES],
        _msg: &[u8],
        _ctx: &[u8],
        _sig: &[u8; SLHDSA128S_SIG_BYTES],
    ) -> Result<(), PqError> {
        Err(PqError::Unsupported)
    }
}

/// Everything the design needs from a crypto back end.
pub trait CryptoBackend: SymmetricBackend + KemBackend + SignatureBackend {}
impl<T: SymmetricBackend + KemBackend + SignatureBackend> CryptoBackend for T {}
