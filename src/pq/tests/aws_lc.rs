//! A reference back end on aws-lc-rs, for tests only.
//!
//! It exists so the test suite can cross-check `BoardBackend` against an
//! independent implementation. aws-lc-rs provides SHA-256, HMAC, both AEADs, the operating-system RNG,
//! ML-KEM-768 and ML-DSA-44. It does not expose SLH-DSA, so verification of
//! the provisioning root's signatures uses the vendored slhdsa-c here too
//! (`pq-slh-verify`). Of the deterministic entry points only ML-DSA-44 key
//! generation from a seed is public (`mldsa44_keypair_derand`, checked
//! against the ACVP keyGen vectors); deterministic ML-KEM key generation and
//! encapsulation and deterministic or hedged-with-given-randomness signing
//! are not, so those `*_derand` methods keep their `Unsupported` defaults.
//! Known-answer tests for them run on [`BoardBackend`], and this back end is
//! checked against the verify, decapsulation and keyGen vectors and by
//! interoperating with it.
//!
//! Licence note: AWS-LC contains Apache-2.0-only code and code under the
//! OpenSSL licence, which GPL-2.0-only SEDSnet cannot ship with. aws-lc-rs
//! is therefore only a dev-dependency: this module is compiled into the unit
//! tests and never into the library (see vendor/pq/README.md).
//!
//! [`BoardBackend`]: crate::pq::BoardBackend

use crate::pq::{
    AEAD_KEY_BYTES, AEAD_NONCE_BYTES, AEAD_TAG_BYTES, AeadAlg, KemBackend, MLDSA44_PK_BYTES,
    MLDSA44_SIG_BYTES, MLDSA44_SK_BYTES, MLKEM_SS_BYTES, MLKEM768_CT_BYTES, MLKEM768_DK_BYTES,
    MLKEM768_EK_BYTES, PqError, SignatureBackend, SymmetricBackend,
};
#[cfg(feature = "pq-slh-verify")]
use crate::pq::{SLHDSA128S_PK_BYTES, SLHDSA128S_SIG_BYTES};
use aws_lc_rs::{aead, digest, hmac, kem, signature};

/// The aws-lc-rs reference back end (tests only).
#[derive(Debug, Clone, Copy, Default)]
pub struct AwsLcBackend;

impl AwsLcBackend {
    /// The back end; it has no state of its own.
    pub const fn new() -> Self {
        Self
    }
}

fn aead_key(alg: AeadAlg, key: &[u8; AEAD_KEY_BYTES]) -> Result<aead::LessSafeKey, PqError> {
    let algorithm = match alg {
        AeadAlg::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        AeadAlg::Aes256Gcm => &aead::AES_256_GCM,
    };
    aead::UnboundKey::new(algorithm, key)
        .map(aead::LessSafeKey::new)
        .map_err(|_| PqError::BadInput)
}

impl SymmetricBackend for AwsLcBackend {
    fn sha256(&self, chunks: &[&[u8]]) -> Result<[u8; 32], PqError> {
        let mut ctx = digest::Context::new(&digest::SHA256);
        for c in chunks {
            ctx.update(c);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.finish().as_ref());
        Ok(out)
    }

    fn hmac_sha256(&self, key: &[u8], chunks: &[&[u8]]) -> Result<[u8; 32], PqError> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        let mut ctx = hmac::Context::with_key(&key);
        for c in chunks {
            ctx.update(c);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.sign().as_ref());
        Ok(out)
    }

    fn aead_seal(
        &self,
        alg: AeadAlg,
        key: &[u8; AEAD_KEY_BYTES],
        nonce: &[u8; AEAD_NONCE_BYTES],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_BYTES], PqError> {
        let key = aead_key(alg, key)?;
        let tag = key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(*nonce),
                aead::Aad::from(aad),
                buf,
            )
            .map_err(|_| PqError::BadInput)?;
        let mut out = [0u8; AEAD_TAG_BYTES];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    fn aead_open(
        &self,
        alg: AeadAlg,
        key: &[u8; AEAD_KEY_BYTES],
        nonce: &[u8; AEAD_NONCE_BYTES],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) -> Result<(), PqError> {
        let key = aead_key(alg, key)?;
        match key.open_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(*nonce),
            aead::Aad::from(aad),
            tag,
            buf,
        ) {
            Ok(_) => Ok(()),
            Err(_) => {
                crate::pq::kdf::wipe(buf);
                Err(PqError::AuthFailed)
            }
        }
    }

    fn random(&self, out: &mut [u8]) -> Result<(), PqError> {
        aws_lc_rs::rand::fill(out).map_err(|_| PqError::Rng(crate::pq::rng::RngError::SourceFailed))
    }
}

impl KemBackend for AwsLcBackend {
    fn mlkem768_keypair(
        &self,
        ek: &mut [u8; MLKEM768_EK_BYTES],
        dk: &mut [u8; MLKEM768_DK_BYTES],
    ) -> Result<(), PqError> {
        let key = kem::DecapsulationKey::generate(&kem::ML_KEM_768)
            .map_err(|_| PqError::Rng(crate::pq::rng::RngError::SourceFailed))?;
        let public = key.encapsulation_key().map_err(|_| PqError::BadInput)?;
        ek.copy_from_slice(public.key_bytes().map_err(|_| PqError::BadInput)?.as_ref());
        dk.copy_from_slice(key.key_bytes().map_err(|_| PqError::BadInput)?.as_ref());
        Ok(())
    }

    fn mlkem768_encaps(
        &self,
        ek: &[u8; MLKEM768_EK_BYTES],
        ct: &mut [u8; MLKEM768_CT_BYTES],
        ss: &mut [u8; MLKEM_SS_BYTES],
    ) -> Result<(), PqError> {
        let key =
            kem::EncapsulationKey::new(&kem::ML_KEM_768, ek).map_err(|_| PqError::BadInput)?;
        let (ciphertext, secret) = key.encapsulate().map_err(|_| PqError::BadInput)?;
        ct.copy_from_slice(ciphertext.as_ref());
        ss.copy_from_slice(secret.as_ref());
        Ok(())
    }

    fn mlkem768_decaps(
        &self,
        dk: &[u8; MLKEM768_DK_BYTES],
        ct: &[u8; MLKEM768_CT_BYTES],
        ss: &mut [u8; MLKEM_SS_BYTES],
    ) -> Result<(), PqError> {
        let key =
            kem::DecapsulationKey::new(&kem::ML_KEM_768, dk).map_err(|_| PqError::BadInput)?;
        let secret = key
            .decapsulate(kem::Ciphertext::from(&ct[..]))
            .map_err(|_| PqError::BadInput)?;
        ss.copy_from_slice(secret.as_ref());
        Ok(())
    }
}

impl SignatureBackend for AwsLcBackend {
    fn mldsa44_keypair_derand(
        &self,
        seed: &[u8; 32],
        pk: &mut [u8; MLDSA44_PK_BYTES],
        sk: &mut [u8; MLDSA44_SK_BYTES],
    ) -> Result<(), PqError> {
        let pair = signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_44_SIGNING, seed)
            .map_err(|_| PqError::BadInput)?;
        use aws_lc_rs::encoding::AsRawBytes;
        use signature::KeyPair;
        pk.copy_from_slice(pair.public_key().as_ref());
        sk.copy_from_slice(
            pair.private_key()
                .as_raw_bytes()
                .map_err(|_| PqError::BadInput)?
                .as_ref(),
        );
        Ok(())
    }

    fn mldsa44_sign(
        &self,
        sk: &[u8; MLDSA44_SK_BYTES],
        msg: &[u8],
        ctx: &[u8],
        sig: &mut [u8; MLDSA44_SIG_BYTES],
    ) -> Result<(), PqError> {
        let pair = signature::PqdsaKeyPair::from_raw_private_key(&signature::ML_DSA_44_SIGNING, sk)
            .map_err(|_| PqError::BadInput)?;
        let len = pair
            .sign_with_context(msg, ctx, sig)
            .map_err(|_| PqError::BadInput)?;
        if len == MLDSA44_SIG_BYTES {
            Ok(())
        } else {
            Err(PqError::BadInput)
        }
    }

    fn mldsa44_verify(
        &self,
        pk: &[u8; MLDSA44_PK_BYTES],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8; MLDSA44_SIG_BYTES],
    ) -> Result<(), PqError> {
        let parsed = signature::UnparsedPublicKey::new(&signature::ML_DSA_44, pk)
            .parse()
            .map_err(|_| PqError::BadInput)?;
        let verifier = signature::PqdsaVerifier::new(&parsed).map_err(|_| PqError::BadInput)?;
        verifier
            .verify_with_context(msg, ctx, sig)
            .map_err(|_| PqError::AuthFailed)
    }

    #[cfg(feature = "pq-slh-verify")]
    fn slhdsa128s_verify(
        &self,
        pk: &[u8; SLHDSA128S_PK_BYTES],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8; SLHDSA128S_SIG_BYTES],
    ) -> Result<(), PqError> {
        crate::pq::native::slhdsa128s_verify(pk, msg, ctx, sig)
    }
}
