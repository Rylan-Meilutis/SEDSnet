//! The portable back end: RustCrypto symmetric primitives (or the firmware's
//! hardware callbacks, `crypto-hw-*`), the vendored C libraries for the
//! post-quantum schemes, and the health-checked RNG.

use super::{
    AEAD_KEY_BYTES, AEAD_NONCE_BYTES, AEAD_TAG_BYTES, AeadAlg, KemBackend, PqError,
    SignatureBackend, SymmetricBackend,
};
#[allow(unused_imports)]
use super::{
    MLDSA44_PK_BYTES, MLDSA44_SIG_BYTES, MLDSA44_SK_BYTES, MLKEM_SS_BYTES, MLKEM768_CT_BYTES,
    MLKEM768_DK_BYTES, MLKEM768_EK_BYTES, SLHDSA128S_PK_BYTES, SLHDSA128S_SIG_BYTES,
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

/// The board and portable back end (see the module documentation of
/// [`crate::pq`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct BoardBackend;

impl BoardBackend {
    /// The back end; it has no state of its own.
    pub const fn new() -> Self {
        Self
    }
}

fn soft_sha256(chunks: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for c in chunks {
        h.update(c);
    }
    h.finalize().into()
}

fn soft_hmac(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    for c in chunks {
        mac.update(c);
    }
    mac.finalize().into_bytes().into()
}

fn chacha_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; 16], PqError> {
    use chacha20poly1305::aead::AeadInOut;
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(key.into());
    let tag = cipher
        .encrypt_inout_detached(nonce.into(), aad, buf.into())
        .map_err(|_| PqError::BadInput)?;
    Ok(tag.into())
}

fn chacha_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), PqError> {
    use chacha20poly1305::aead::AeadInOut;
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt_inout_detached(nonce.into(), aad, buf.into(), tag.into())
        .map_err(|_| {
            super::kdf::wipe(buf);
            PqError::AuthFailed
        })
}

#[cfg(feature = "pq-aes-gcm-soft")]
fn gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; 16], PqError> {
    use aes_gcm::aead::AeadInOut;
    let cipher = aes_gcm::Aes256Gcm::new(key.into());
    let tag = cipher
        .encrypt_inout_detached(nonce.into(), aad, buf.into())
        .map_err(|_| PqError::BadInput)?;
    Ok(tag.into())
}

#[cfg(feature = "pq-aes-gcm-soft")]
fn gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), PqError> {
    use aes_gcm::aead::AeadInOut;
    let cipher = aes_gcm::Aes256Gcm::new(key.into());
    cipher
        .decrypt_inout_detached(nonce.into(), aad, buf.into(), tag.into())
        .map_err(|_| {
            super::kdf::wipe(buf);
            PqError::AuthFailed
        })
}

impl SymmetricBackend for BoardBackend {
    fn sha256(&self, chunks: &[&[u8]]) -> Result<[u8; 32], PqError> {
        #[cfg(feature = "crypto-hw-hash")]
        if let Some(result) = super::hw::sha256(chunks) {
            return result;
        }
        Ok(soft_sha256(chunks))
    }

    fn hmac_sha256(&self, key: &[u8], chunks: &[&[u8]]) -> Result<[u8; 32], PqError> {
        #[cfg(feature = "crypto-hw-hash")]
        if let Some(result) = super::hw::hmac_sha256(key, chunks) {
            return result;
        }
        Ok(soft_hmac(key, chunks))
    }

    fn aead_seal(
        &self,
        alg: AeadAlg,
        key: &[u8; AEAD_KEY_BYTES],
        nonce: &[u8; AEAD_NONCE_BYTES],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_BYTES], PqError> {
        match alg {
            AeadAlg::ChaCha20Poly1305 => chacha_seal(key, nonce, aad, buf),
            AeadAlg::Aes256Gcm => {
                #[cfg(feature = "crypto-hw-aes")]
                if let Some(result) = super::hw::gcm_seal(key, nonce, aad, buf) {
                    return result;
                }
                #[cfg(feature = "pq-aes-gcm-soft")]
                return gcm_seal(key, nonce, aad, buf);
                #[cfg(not(feature = "pq-aes-gcm-soft"))]
                Err(PqError::Unsupported)
            }
        }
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
        match alg {
            AeadAlg::ChaCha20Poly1305 => chacha_open(key, nonce, aad, buf, tag),
            AeadAlg::Aes256Gcm => {
                #[cfg(feature = "crypto-hw-aes")]
                if let Some(result) = super::hw::gcm_open(key, nonce, aad, buf, tag) {
                    return result;
                }
                #[cfg(feature = "pq-aes-gcm-soft")]
                return gcm_open(key, nonce, aad, buf, tag);
                #[cfg(not(feature = "pq-aes-gcm-soft"))]
                Err(PqError::Unsupported)
            }
        }
    }

    fn random(&self, out: &mut [u8]) -> Result<(), PqError> {
        super::rng::fill(out).map_err(PqError::Rng)
    }
}

impl KemBackend for BoardBackend {
    fn mlkem768_keypair(
        &self,
        ek: &mut [u8; MLKEM768_EK_BYTES],
        dk: &mut [u8; MLKEM768_DK_BYTES],
    ) -> Result<(), PqError> {
        #[cfg(feature = "pq-kem")]
        return super::native::mlkem768_keypair(ek, dk);
        #[cfg(not(feature = "pq-kem"))]
        {
            let _ = (ek, dk);
            Err(PqError::Unsupported)
        }
    }

    #[cfg(feature = "pq-kem")]
    fn mlkem768_keypair_derand(
        &self,
        seed: &[u8; 64],
        ek: &mut [u8; MLKEM768_EK_BYTES],
        dk: &mut [u8; MLKEM768_DK_BYTES],
    ) -> Result<(), PqError> {
        super::native::mlkem768_keypair_derand(seed, ek, dk)
    }

    fn mlkem768_encaps(
        &self,
        ek: &[u8; MLKEM768_EK_BYTES],
        ct: &mut [u8; MLKEM768_CT_BYTES],
        ss: &mut [u8; MLKEM_SS_BYTES],
    ) -> Result<(), PqError> {
        #[cfg(feature = "pq-kem")]
        return super::native::mlkem768_encaps(ek, ct, ss);
        #[cfg(not(feature = "pq-kem"))]
        {
            let _ = (ek, ct, ss);
            Err(PqError::Unsupported)
        }
    }

    #[cfg(feature = "pq-kem")]
    fn mlkem768_encaps_derand(
        &self,
        ek: &[u8; MLKEM768_EK_BYTES],
        m: &[u8; 32],
        ct: &mut [u8; MLKEM768_CT_BYTES],
        ss: &mut [u8; MLKEM_SS_BYTES],
    ) -> Result<(), PqError> {
        super::native::mlkem768_encaps_derand(ek, m, ct, ss)
    }

    fn mlkem768_decaps(
        &self,
        dk: &[u8; MLKEM768_DK_BYTES],
        ct: &[u8; MLKEM768_CT_BYTES],
        ss: &mut [u8; MLKEM_SS_BYTES],
    ) -> Result<(), PqError> {
        #[cfg(feature = "pq-kem")]
        return super::native::mlkem768_decaps(dk, ct, ss);
        #[cfg(not(feature = "pq-kem"))]
        {
            let _ = (dk, ct, ss);
            Err(PqError::Unsupported)
        }
    }
}

impl SignatureBackend for BoardBackend {
    #[cfg(feature = "pq-dsa")]
    fn mldsa44_keypair_derand(
        &self,
        seed: &[u8; 32],
        pk: &mut [u8; MLDSA44_PK_BYTES],
        sk: &mut [u8; MLDSA44_SK_BYTES],
    ) -> Result<(), PqError> {
        super::native::mldsa44_keypair_derand(seed, pk, sk)
    }

    #[cfg(feature = "pq-dsa")]
    fn mldsa44_sign(
        &self,
        sk: &[u8; MLDSA44_SK_BYTES],
        msg: &[u8],
        ctx: &[u8],
        sig: &mut [u8; MLDSA44_SIG_BYTES],
    ) -> Result<(), PqError> {
        super::native::mldsa44_sign(sk, msg, ctx, sig)
    }

    #[cfg(feature = "pq-dsa")]
    fn mldsa44_sign_derand(
        &self,
        sk: &[u8; MLDSA44_SK_BYTES],
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
        sig: &mut [u8; MLDSA44_SIG_BYTES],
    ) -> Result<(), PqError> {
        super::native::mldsa44_sign_derand(sk, msg, ctx, rnd, sig)
    }

    #[cfg(any(feature = "pq-dsa", feature = "pq-dsa-verify"))]
    fn mldsa44_verify(
        &self,
        pk: &[u8; MLDSA44_PK_BYTES],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8; MLDSA44_SIG_BYTES],
    ) -> Result<(), PqError> {
        super::native::mldsa44_verify(pk, msg, ctx, sig)
    }

    #[cfg(feature = "pq-slh-verify")]
    fn slhdsa128s_verify(
        &self,
        pk: &[u8; SLHDSA128S_PK_BYTES],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8; SLHDSA128S_SIG_BYTES],
    ) -> Result<(), PqError> {
        super::native::slhdsa128s_verify(pk, msg, ctx, sig)
    }
}
