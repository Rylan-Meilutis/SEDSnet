//! Hardware SHA-256 and AES-256-GCM through firmware callbacks
//! (`crypto-hw-hash`, `crypto-hw-aes` / `crypto-hw-cryp`).
//!
//! The firmware drives its own peripheral (HASH, AES, SAES, CRYP) with the
//! vendor HAL and registers the callbacks below. While none is registered,
//! [`crate::pq::BoardBackend`] uses the software primitives, so a board can
//! enable the feature before its driver exists. A callback error is reported
//! as [`PqError::Hardware`]; there is no silent fallback once a callback is
//! registered, so a failing peripheral is visible.

use super::PqError;
use crate::lock::RouterMutex;

#[cfg(feature = "crypto-hw-hash")]
/// SHA-256 over `count` chunks (`chunks[i]`, `lens[i]` bytes each) into
/// `out`; returns 0 on success.
pub type CSha256Fn = unsafe extern "C" fn(
    chunks: *const *const u8,
    lens: *const usize,
    count: usize,
    out: *mut u8,
    user: *mut core::ffi::c_void,
) -> i32;

#[cfg(feature = "crypto-hw-hash")]
/// HMAC-SHA-256 with the peripheral's HMAC mode; optional (without it HMAC
/// is composed from [`CSha256Fn`]).
pub type CHmacSha256Fn = unsafe extern "C" fn(
    key: *const u8,
    key_len: usize,
    chunks: *const *const u8,
    lens: *const usize,
    count: usize,
    out: *mut u8,
    user: *mut core::ffi::c_void,
) -> i32;

#[cfg(feature = "crypto-hw-aes")]
/// AES-256-GCM seal in place: 32-byte key, 12-byte nonce, 16-byte tag out;
/// returns 0 on success.
pub type CGcmSealFn = unsafe extern "C" fn(
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_len: usize,
    buf: *mut u8,
    len: usize,
    tag_out: *mut u8,
    user: *mut core::ffi::c_void,
) -> i32;

#[cfg(feature = "crypto-hw-aes")]
/// AES-256-GCM open in place: returns 0 when the tag verifies, 1 when it
/// does not, anything else on a peripheral error. The callback must compare
/// the computed tag with `tag` in constant time (every byte, no early exit;
/// the peripherals compute the tag but leave the comparison to software) and
/// return 0 only after that comparison. On any non-zero return SEDSnet wipes
/// the buffer before the caller sees it, so unverified plaintext is never
/// released.
pub type CGcmOpenFn = unsafe extern "C" fn(
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_len: usize,
    buf: *mut u8,
    len: usize,
    tag: *const u8,
    user: *mut core::ffi::c_void,
) -> i32;

#[cfg(feature = "crypto-hw-hash")]
#[derive(Clone, Copy)]
struct Hash {
    sha256: CSha256Fn,
    hmac: Option<CHmacSha256Fn>,
    user: *mut core::ffi::c_void,
}

#[cfg(feature = "crypto-hw-aes")]
#[derive(Clone, Copy)]
struct Aes {
    seal: CGcmSealFn,
    open: CGcmOpenFn,
    user: *mut core::ffi::c_void,
}

struct Callbacks {
    #[cfg(feature = "crypto-hw-hash")]
    hash: Option<Hash>,
    #[cfg(feature = "crypto-hw-aes")]
    aes: Option<Aes>,
}

// SAFETY: user pointers are only passed back to the firmware's callbacks.
unsafe impl Send for Callbacks {}

static CALLBACKS: RouterMutex<Callbacks> = RouterMutex::constant(Callbacks {
    #[cfg(feature = "crypto-hw-hash")]
    hash: None,
    #[cfg(feature = "crypto-hw-aes")]
    aes: None,
});

#[cfg(feature = "crypto-hw-hash")]
/// Most chunks one hash call takes (HMAC composition adds two).
const MAX_CHUNKS: usize = 8;

#[cfg(feature = "crypto-hw-hash")]
/// Registers the hardware SHA-256 (and optionally HMAC) callbacks.
///
/// # Safety
/// The callbacks must honour the contracts of [`CSha256Fn`] and
/// [`CHmacSha256Fn`] and be callable from any context SEDSnet runs in.
pub unsafe fn register_hash(
    sha256: CSha256Fn,
    hmac: Option<CHmacSha256Fn>,
    user: *mut core::ffi::c_void,
) {
    CALLBACKS.lock().hash = Some(Hash { sha256, hmac, user });
}

#[cfg(feature = "crypto-hw-aes")]
/// Registers the hardware AES-256-GCM callbacks.
///
/// # Safety
/// As for [`register_hash`], with the contracts of [`CGcmSealFn`] and
/// [`CGcmOpenFn`].
pub unsafe fn register_aes(seal: CGcmSealFn, open: CGcmOpenFn, user: *mut core::ffi::c_void) {
    CALLBACKS.lock().aes = Some(Aes { seal, open, user });
}

/// Removes every hardware callback (software from then on).
pub fn clear() {
    let mut cb = CALLBACKS.lock();
    #[cfg(feature = "crypto-hw-hash")]
    {
        cb.hash = None;
    }
    #[cfg(feature = "crypto-hw-aes")]
    {
        cb.aes = None;
    }
}

#[cfg(feature = "crypto-hw-hash")]
fn call_sha256(hash: &Hash, chunks: &[&[u8]]) -> Result<[u8; 32], PqError> {
    if chunks.len() > MAX_CHUNKS + 2 {
        return Err(PqError::BadInput);
    }
    let mut ptrs = [core::ptr::null::<u8>(); MAX_CHUNKS + 2];
    let mut lens = [0usize; MAX_CHUNKS + 2];
    for (i, c) in chunks.iter().enumerate() {
        ptrs[i] = c.as_ptr();
        lens[i] = c.len();
    }
    let mut out = [0u8; 32];
    // SAFETY: arrays of `chunks.len()` valid pointer/length pairs and a
    // 32-byte output, per the registered contract.
    let code = unsafe {
        (hash.sha256)(
            ptrs.as_ptr(),
            lens.as_ptr(),
            chunks.len(),
            out.as_mut_ptr(),
            hash.user,
        )
    };
    if code == 0 {
        Ok(out)
    } else {
        Err(PqError::Hardware)
    }
}

#[cfg(feature = "crypto-hw-hash")]
/// `None` when no hash callback is registered.
pub(super) fn sha256(chunks: &[&[u8]]) -> Option<Result<[u8; 32], PqError>> {
    let hash = CALLBACKS.lock().hash?;
    if chunks.len() > MAX_CHUNKS {
        return Some(Err(PqError::BadInput));
    }
    Some(call_sha256(&hash, chunks))
}

#[cfg(feature = "crypto-hw-hash")]
/// `None` when no hash callback is registered.
pub(super) fn hmac_sha256(key: &[u8], chunks: &[&[u8]]) -> Option<Result<[u8; 32], PqError>> {
    let hash = CALLBACKS.lock().hash?;
    if chunks.len() > MAX_CHUNKS {
        return Some(Err(PqError::BadInput));
    }
    if let Some(hmac) = hash.hmac {
        let mut ptrs = [core::ptr::null::<u8>(); MAX_CHUNKS];
        let mut lens = [0usize; MAX_CHUNKS];
        for (i, c) in chunks.iter().enumerate() {
            ptrs[i] = c.as_ptr();
            lens[i] = c.len();
        }
        let mut out = [0u8; 32];
        // SAFETY: as in `call_sha256`, plus the key with its length.
        let code = unsafe {
            hmac(
                key.as_ptr(),
                key.len(),
                ptrs.as_ptr(),
                lens.as_ptr(),
                chunks.len(),
                out.as_mut_ptr(),
                hash.user,
            )
        };
        return Some(if code == 0 {
            Ok(out)
        } else {
            Err(PqError::Hardware)
        });
    }
    // RFC 2104 over the hardware hash: H((K ^ opad) || H((K ^ ipad) || m)).
    Some((|| {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&call_sha256(&hash, &[key])?);
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0u8; 64];
        let mut opad = [0u8; 64];
        for i in 0..64 {
            ipad[i] = k[i] ^ 0x36;
            opad[i] = k[i] ^ 0x5c;
        }
        let mut inner_chunks: [&[u8]; MAX_CHUNKS + 1] = [&[]; MAX_CHUNKS + 1];
        inner_chunks[0] = &ipad;
        inner_chunks[1..=chunks.len()].copy_from_slice(chunks);
        let mut inner = call_sha256(&hash, &inner_chunks[..=chunks.len()]);
        let outer = match &inner {
            Ok(inner) => call_sha256(&hash, &[&opad, inner]),
            Err(error) => Err(*error),
        };
        if let Ok(inner) = &mut inner {
            super::kdf::wipe(inner);
        }
        super::kdf::wipe(&mut k);
        super::kdf::wipe(&mut ipad);
        super::kdf::wipe(&mut opad);
        outer
    })())
}

#[cfg(feature = "crypto-hw-aes")]
/// `None` when no AES callback is registered.
pub(super) fn gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> Option<Result<[u8; 16], PqError>> {
    let aes = CALLBACKS.lock().aes?;
    let mut tag = [0u8; 16];
    // SAFETY: fixed-size key, nonce and tag; `aad` and `buf` with lengths.
    let code = unsafe {
        (aes.seal)(
            key.as_ptr(),
            nonce.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            buf.as_mut_ptr(),
            buf.len(),
            tag.as_mut_ptr(),
            aes.user,
        )
    };
    Some(if code == 0 {
        Ok(tag)
    } else {
        Err(PqError::Hardware)
    })
}

#[cfg(feature = "crypto-hw-aes")]
/// `None` when no AES callback is registered.
pub(super) fn gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> Option<Result<(), PqError>> {
    let aes = CALLBACKS.lock().aes?;
    // SAFETY: as in `gcm_seal`.
    let code = unsafe {
        (aes.open)(
            key.as_ptr(),
            nonce.as_ptr(),
            aad.as_ptr(),
            aad.len(),
            buf.as_mut_ptr(),
            buf.len(),
            tag.as_ptr(),
            aes.user,
        )
    };
    Some(match code {
        0 => Ok(()),
        1 => {
            super::kdf::wipe(buf);
            Err(PqError::AuthFailed)
        }
        _ => {
            super::kdf::wipe(buf);
            Err(PqError::Hardware)
        }
    })
}
