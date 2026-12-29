//! Bindings to the vendored C libraries (vendor/pq): mlkem-native v2.1.0
//! (ML-KEM-768), mldsa-native v2.1.0 (ML-DSA-44) and slhdsa-c
//! (SLH-DSA-SHA2-128s verification). Built by build.rs for the enabled
//! features only; their randomness comes from `rng::fill` through
//! `seds_pq_randombytes`.

use super::PqError;
#[allow(unused_imports)]
use super::{
    MLDSA44_PK_BYTES, MLDSA44_SIG_BYTES, MLDSA44_SK_BYTES, MLKEM_SS_BYTES, MLKEM768_CT_BYTES,
    MLKEM768_DK_BYTES, MLKEM768_EK_BYTES, SLHDSA128S_PK_BYTES, SLHDSA128S_SIG_BYTES,
};

/// mlkem-native result codes: 0 success, -3 `MLK_ERR_RNG_FAIL`, -4/-5 a
/// rejected public/secret key, anything else a failure.
#[cfg(feature = "pq-kem")]
fn rc_kem(code: i32) -> Result<(), PqError> {
    match code {
        0 => Ok(()),
        -3 => Err(PqError::Rng(super::rng::RngError::SourceFailed)),
        -4 | -5 => Err(PqError::BadInput),
        _ => Err(PqError::AuthFailed),
    }
}

/// mldsa-native result codes: 0 success, -3 `MLD_ERR_RNG_FAIL`, -4
/// `MLD_ERR_SIGN_ATTEMPTS_EXHAUSTED`, -7 `MLD_ERR_INVALID_KEY`, -9
/// `MLD_ERR_INVALID_ARG`, anything else a failure.
#[cfg(feature = "pq-dsa")]
pub(super) fn rc_dsa(code: i32) -> Result<(), PqError> {
    match code {
        0 => Ok(()),
        -3 => Err(PqError::Rng(super::rng::RngError::SourceFailed)),
        -4 => Err(PqError::SignAttemptsExhausted),
        -7 | -9 => Err(PqError::BadInput),
        _ => Err(PqError::AuthFailed),
    }
}

#[cfg(feature = "pq-kem")]
unsafe extern "C" {
    fn seds_mlkem768_keypair(pk: *mut u8, sk: *mut u8) -> i32;
    fn seds_mlkem768_keypair_derand(pk: *mut u8, sk: *mut u8, coins: *const u8) -> i32;
    fn seds_mlkem768_enc(ct: *mut u8, ss: *mut u8, pk: *const u8) -> i32;
    fn seds_mlkem768_enc_derand(ct: *mut u8, ss: *mut u8, pk: *const u8, coins: *const u8) -> i32;
    fn seds_mlkem768_dec(ss: *mut u8, ct: *const u8, sk: *const u8) -> i32;
}

#[cfg(feature = "pq-kem")]
pub(super) fn mlkem768_keypair(
    ek: &mut [u8; MLKEM768_EK_BYTES],
    dk: &mut [u8; MLKEM768_DK_BYTES],
) -> Result<(), PqError> {
    // SAFETY: fixed-size buffers of the sizes the C prototypes declare.
    rc_kem(unsafe { seds_mlkem768_keypair(ek.as_mut_ptr(), dk.as_mut_ptr()) })
}

#[cfg(feature = "pq-kem")]
pub(super) fn mlkem768_keypair_derand(
    seed: &[u8; 64],
    ek: &mut [u8; MLKEM768_EK_BYTES],
    dk: &mut [u8; MLKEM768_DK_BYTES],
) -> Result<(), PqError> {
    // SAFETY: as above.
    rc_kem(unsafe { seds_mlkem768_keypair_derand(ek.as_mut_ptr(), dk.as_mut_ptr(), seed.as_ptr()) })
}

#[cfg(feature = "pq-kem")]
pub(super) fn mlkem768_encaps(
    ek: &[u8; MLKEM768_EK_BYTES],
    ct: &mut [u8; MLKEM768_CT_BYTES],
    ss: &mut [u8; MLKEM_SS_BYTES],
) -> Result<(), PqError> {
    // SAFETY: as above. A malformed key (failed modulus check) returns
    // non-zero and is reported as a failed key check.
    rc_kem(unsafe { seds_mlkem768_enc(ct.as_mut_ptr(), ss.as_mut_ptr(), ek.as_ptr()) })
}

#[cfg(feature = "pq-kem")]
pub(super) fn mlkem768_encaps_derand(
    ek: &[u8; MLKEM768_EK_BYTES],
    m: &[u8; 32],
    ct: &mut [u8; MLKEM768_CT_BYTES],
    ss: &mut [u8; MLKEM_SS_BYTES],
) -> Result<(), PqError> {
    // SAFETY: as above.
    rc_kem(unsafe {
        seds_mlkem768_enc_derand(ct.as_mut_ptr(), ss.as_mut_ptr(), ek.as_ptr(), m.as_ptr())
    })
}

#[cfg(feature = "pq-kem")]
pub(super) fn mlkem768_decaps(
    dk: &[u8; MLKEM768_DK_BYTES],
    ct: &[u8; MLKEM768_CT_BYTES],
    ss: &mut [u8; MLKEM_SS_BYTES],
) -> Result<(), PqError> {
    // SAFETY: as above.
    rc_kem(unsafe { seds_mlkem768_dec(ss.as_mut_ptr(), ct.as_ptr(), dk.as_ptr()) })
}

#[cfg(any(feature = "pq-dsa", feature = "pq-dsa-verify"))]
unsafe extern "C" {
    #[cfg(feature = "pq-dsa")]
    fn seds_mldsa44_keypair_internal(pk: *mut u8, sk: *mut u8, seed: *const u8) -> i32;
    #[cfg(feature = "pq-dsa")]
    fn seds_mldsa44_signature(
        sig: *mut u8,
        m: *const u8,
        mlen: usize,
        ctx: *const u8,
        ctxlen: usize,
        sk: *const u8,
    ) -> i32;
    #[cfg(feature = "pq-dsa")]
    fn seds_mldsa44_signature_internal(
        sig: *mut u8,
        m: *const u8,
        mlen: usize,
        pre: *const u8,
        prelen: usize,
        rnd: *const u8,
        sk: *const u8,
        externalmu: i32,
    ) -> i32;
    fn seds_mldsa44_verify(
        sig: *const u8,
        m: *const u8,
        mlen: usize,
        ctx: *const u8,
        ctxlen: usize,
        pk: *const u8,
    ) -> i32;
}

#[cfg(feature = "pq-dsa")]
pub(super) fn mldsa44_keypair_derand(
    seed: &[u8; 32],
    pk: &mut [u8; MLDSA44_PK_BYTES],
    sk: &mut [u8; MLDSA44_SK_BYTES],
) -> Result<(), PqError> {
    // SAFETY: fixed-size buffers of the sizes the C prototypes declare.
    rc_dsa(unsafe {
        seds_mldsa44_keypair_internal(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_ptr())
    })
}

#[cfg(feature = "pq-dsa")]
pub(super) fn mldsa44_sign(
    sk: &[u8; MLDSA44_SK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    sig: &mut [u8; MLDSA44_SIG_BYTES],
) -> Result<(), PqError> {
    if ctx.len() > 255 {
        return Err(PqError::BadInput);
    }
    // SAFETY: `msg` and `ctx` are passed with their lengths.
    rc_dsa(unsafe {
        seds_mldsa44_signature(
            sig.as_mut_ptr(),
            msg.as_ptr(),
            msg.len(),
            ctx.as_ptr(),
            ctx.len(),
            sk.as_ptr(),
        )
    })
}

#[cfg(feature = "pq-dsa")]
pub(super) fn mldsa44_sign_derand(
    sk: &[u8; MLDSA44_SK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
    sig: &mut [u8; MLDSA44_SIG_BYTES],
) -> Result<(), PqError> {
    if ctx.len() > 255 {
        return Err(PqError::BadInput);
    }
    // Pure ML-DSA message prefix (FIPS 204 Algorithm 2): 0, |ctx|, ctx.
    let mut pre = [0u8; 257];
    pre[1] = ctx.len() as u8;
    pre[2..2 + ctx.len()].copy_from_slice(ctx);
    // SAFETY: as above.
    rc_dsa(unsafe {
        seds_mldsa44_signature_internal(
            sig.as_mut_ptr(),
            msg.as_ptr(),
            msg.len(),
            pre.as_ptr(),
            2 + ctx.len(),
            rnd.as_ptr(),
            sk.as_ptr(),
            0,
        )
    })
}

#[cfg(any(feature = "pq-dsa", feature = "pq-dsa-verify"))]
pub(super) fn mldsa44_verify(
    pk: &[u8; MLDSA44_PK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; MLDSA44_SIG_BYTES],
) -> Result<(), PqError> {
    if ctx.len() > 255 {
        return Err(PqError::BadInput);
    }
    // SAFETY: as above.
    let code = unsafe {
        seds_mldsa44_verify(
            sig.as_ptr(),
            msg.as_ptr(),
            msg.len(),
            ctx.as_ptr(),
            ctx.len(),
            pk.as_ptr(),
        )
    };
    if code == 0 {
        Ok(())
    } else {
        Err(PqError::AuthFailed)
    }
}

/// slhdsa-c's parameter-set struct (`slh_param_t`), only ever used by
/// address: opaque, unsized in practice, not `Send`/`Sync`/`Unpin`.
#[cfg(feature = "pq-slh-verify")]
#[repr(C)]
struct SlhParam {
    _data: [u8; 0],
    _marker: core::marker::PhantomData<(*mut u8, core::marker::PhantomPinned)>,
}

// build.rs renames slhdsa-c's globals to seds_slh_<name>
// (vendor/pq/seds_slhdsa_symbols.txt).
#[cfg(feature = "pq-slh-verify")]
unsafe extern "C" {
    #[link_name = "seds_slh_slh_dsa_sha2_128s"]
    static slh_dsa_sha2_128s: SlhParam;
    #[link_name = "seds_slh_slh_verify"]
    fn slh_verify(
        m: *const u8,
        m_sz: usize,
        sig: *const u8,
        sig_sz: usize,
        ctx: *const u8,
        ctx_sz: usize,
        pk: *const u8,
        prm: *const SlhParam,
    ) -> i32;
}

#[cfg(feature = "pq-slh-verify")]
pub(super) fn slhdsa128s_verify(
    pk: &[u8; SLHDSA128S_PK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; SLHDSA128S_SIG_BYTES],
) -> Result<(), PqError> {
    if ctx.len() > 255 {
        return Err(PqError::BadInput);
    }
    // SAFETY: the parameter set is an opaque C struct passed by address;
    // buffers are passed with their lengths. slh_verify returns 1 on success.
    let ok = unsafe {
        slh_verify(
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
            ctx.as_ptr(),
            ctx.len(),
            pk.as_ptr(),
            &raw const slh_dsa_sha2_128s,
        )
    };
    if ok == 1 {
        Ok(())
    } else {
        Err(PqError::AuthFailed)
    }
}
