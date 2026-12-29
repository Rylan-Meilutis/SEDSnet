//! HKDF-SHA-256 (RFC 5869) over a back end's HMAC.
//!
//! Composed from [`SymmetricBackend::hmac_sha256`], so it uses the hardware
//! HASH peripheral wherever the back end does. The design's labels and
//! length-prefixed `info` encoding (section 5.1) are built by callers in
//! later stages; this layer is the plain RFC construction.

use super::{PqError, SymmetricBackend};

/// HKDF-Extract: `PRK = HMAC(salt, ikm)`; an empty salt means 32 zero bytes.
pub fn hkdf_extract<B: SymmetricBackend + ?Sized>(
    backend: &B,
    salt: &[u8],
    ikm: &[u8],
) -> Result<[u8; 32], PqError> {
    const ZERO: [u8; 32] = [0; 32];
    let salt = if salt.is_empty() { &ZERO[..] } else { salt };
    backend.hmac_sha256(salt, &[ikm])
}

/// HKDF-Expand: fills `out` (at most 255 * 32 bytes) from `prk` and `info`.
pub fn hkdf_expand<B: SymmetricBackend + ?Sized>(
    backend: &B,
    prk: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), PqError> {
    if out.len() > 255 * 32 || prk.len() < 32 {
        return Err(PqError::BadInput);
    }
    let mut t = [0u8; 32];
    let mut t_len = 0usize;
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let counter = [(i + 1) as u8];
        match backend.hmac_sha256(prk, &[&t[..t_len], info, &counter]) {
            Ok(next) => t = next,
            Err(error) => {
                // No partial key material: wipe what was written so far.
                wipe(&mut t);
                wipe(out);
                return Err(error);
            }
        }
        t_len = 32;
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    wipe(&mut t);
    Ok(())
}

/// Extract then expand.
pub fn hkdf<B: SymmetricBackend + ?Sized>(
    backend: &B,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), PqError> {
    let mut prk = hkdf_extract(backend, salt, ikm)?;
    let result = hkdf_expand(backend, &prk, info, out);
    wipe(&mut prk);
    result
}

pub(crate) fn wipe(bytes: &mut [u8]) {
    use zeroize::Zeroize;
    bytes.zeroize();
}
