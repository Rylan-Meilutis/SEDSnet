//! Dispatch to the firmware's HASH / AES callbacks (fakes here).

use super::global;
#[cfg(feature = "crypto-hw-hash")]
use super::hex;
#[cfg(feature = "crypto-hw-aes")]
use crate::pq::AeadAlg;
use crate::pq::{BoardBackend, PqError, SymmetricBackend, hw};
use std::sync::atomic::{AtomicI32, Ordering};

#[cfg(feature = "crypto-hw-hash")]
static HASH_CALLS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "crypto-hw-hash")]
static HASH_RESULT: AtomicI32 = AtomicI32::new(0);

#[cfg(feature = "crypto-hw-hash")]
unsafe extern "C" fn fake_sha256(
    chunks: *const *const u8,
    lens: *const usize,
    count: usize,
    out: *mut u8,
    _user: *mut core::ffi::c_void,
) -> i32 {
    use sha2::{Digest, Sha256};
    HASH_CALLS.fetch_add(1, Ordering::SeqCst);
    let mut h = Sha256::new();
    for i in 0..count {
        // SAFETY: SEDSnet passes `count` valid chunk pointers and lengths.
        let chunk = unsafe { core::slice::from_raw_parts(*chunks.add(i), *lens.add(i)) };
        h.update(chunk);
    }
    let digest: [u8; 32] = h.finalize().into();
    // SAFETY: `out` holds 32 bytes.
    unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), out, 32) };
    HASH_RESULT.load(Ordering::SeqCst)
}

#[cfg(feature = "crypto-hw-hash")]
#[test]
fn hardware_hash_is_used_and_hmac_is_composed_on_it() {
    let _g = global();
    HASH_RESULT.store(0, Ordering::SeqCst);
    // SAFETY: the fake honours the contract.
    unsafe { hw::register_hash(fake_sha256, None, core::ptr::null_mut()) };
    let b = BoardBackend::new();
    let before = HASH_CALLS.load(Ordering::SeqCst);
    assert_eq!(
        b.sha256(&[b"ab", b"c"]).unwrap().to_vec(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(HASH_CALLS.load(Ordering::SeqCst), before + 1);
    // RFC 4231 cases 1 and 6 (long key: hashed first, through the callback).
    assert_eq!(
        b.hmac_sha256(&[0x0b; 20], &[b"Hi ", b"There"])
            .unwrap()
            .to_vec(),
        hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    assert_eq!(
        b.hmac_sha256(
            &[0xaa; 131],
            &[b"Test Using Larger Than Block-Size Key - Hash Key First"]
        )
        .unwrap()
        .to_vec(),
        hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );
    assert_eq!(HASH_CALLS.load(Ordering::SeqCst), before + 1 + 2 + 3);

    // A peripheral error is reported, never silently replaced by software.
    HASH_RESULT.store(-1, Ordering::SeqCst);
    assert_eq!(b.sha256(&[b"abc"]), Err(PqError::Hardware));
    assert_eq!(b.hmac_sha256(b"k", &[b"abc"]), Err(PqError::Hardware));
    HASH_RESULT.store(0, Ordering::SeqCst);

    // Too many chunks for one callback is an input error.
    let many: Vec<&[u8]> = vec![b"x"; 11];
    assert_eq!(b.sha256(&many), Err(PqError::BadInput));

    hw::clear();
    let before = HASH_CALLS.load(Ordering::SeqCst);
    b.sha256(&[b"abc"]).unwrap();
    assert_eq!(
        HASH_CALLS.load(Ordering::SeqCst),
        before,
        "cleared: software again"
    );
}

#[cfg(feature = "crypto-hw-aes")]
static OPEN_RESULT: AtomicI32 = AtomicI32::new(0);

/// A stand-in "cipher": XOR with the first key byte, tag = 16 copies of the
/// nonce's first byte. Only the dispatch and the result mapping are under
/// test here.
#[cfg(feature = "crypto-hw-aes")]
unsafe extern "C" fn fake_seal(
    key: *const u8,
    nonce: *const u8,
    _aad: *const u8,
    _aad_len: usize,
    buf: *mut u8,
    len: usize,
    tag_out: *mut u8,
    _user: *mut core::ffi::c_void,
) -> i32 {
    // SAFETY: lengths per the contract.
    unsafe {
        for i in 0..len {
            *buf.add(i) ^= *key;
        }
        core::ptr::write_bytes(tag_out, *nonce, 16);
    }
    0
}

#[cfg(feature = "crypto-hw-aes")]
unsafe extern "C" fn fake_open(
    key: *const u8,
    _nonce: *const u8,
    _aad: *const u8,
    _aad_len: usize,
    buf: *mut u8,
    len: usize,
    _tag: *const u8,
    _user: *mut core::ffi::c_void,
) -> i32 {
    // SAFETY: lengths per the contract.
    unsafe {
        for i in 0..len {
            *buf.add(i) ^= *key;
        }
    }
    OPEN_RESULT.load(Ordering::SeqCst)
}

#[cfg(feature = "crypto-hw-aes")]
#[test]
fn hardware_gcm_is_used_and_failures_wipe() {
    let _g = global();
    // SAFETY: the fakes honour the contract.
    unsafe { hw::register_aes(fake_seal, fake_open, core::ptr::null_mut()) };
    let b = BoardBackend::new();
    let key = [0x0f; 32];
    let nonce = [0x33; 12];
    let mut buf = *b"payload";
    let tag = b
        .aead_seal(AeadAlg::Aes256Gcm, &key, &nonce, b"", &mut buf)
        .unwrap();
    assert_eq!(tag, [0x33; 16]);
    assert_ne!(&buf, b"payload");
    OPEN_RESULT.store(0, Ordering::SeqCst);
    b.aead_open(AeadAlg::Aes256Gcm, &key, &nonce, b"", &mut buf, &tag)
        .unwrap();
    assert_eq!(&buf, b"payload");
    for (code, want) in [(1, PqError::AuthFailed), (-5, PqError::Hardware)] {
        OPEN_RESULT.store(code, Ordering::SeqCst);
        let mut work = buf;
        assert_eq!(
            b.aead_open(AeadAlg::Aes256Gcm, &key, &nonce, b"", &mut work, &tag),
            Err(want)
        );
        assert_eq!(work, [0; 7], "no plaintext after a failed open");
    }
    // ChaCha20-Poly1305 never goes to the AES callbacks.
    let mut buf = *b"payload";
    let tag = b
        .aead_seal(AeadAlg::ChaCha20Poly1305, &key, &nonce, b"", &mut buf)
        .unwrap();
    assert_ne!(tag, [0x33; 16]);
    hw::clear();
}
