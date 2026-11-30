//! Cryptography provider, software keys, managed credentials and sealing.

use super::*;

#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_register_provider(
    seal: Option<crate::crypto::CSealFn>,
    open: Option<crate::crypto::COpenFn>,
    user: *mut c_void,
) -> i32 {
    if seal.is_none() || open.is_none() {
        return status_from_err(TelemetryError::BadArg);
    }
    register_c_cryptography_provider(CCryptographyProvider { seal, open, user });
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_clear_provider() {
    clear_c_cryptography_provider();
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_register_software_key(
    key_id: u32,
    key: *const u8,
    key_len: usize,
) -> i32 {
    if key_len == 0 || key.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let key = unsafe { slice::from_raw_parts(key, key_len) };
    ok_or_status(register_software_key(key_id, key))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_clear_software_keys() {
    clear_software_keys();
}

/// Remove and wipe the software key for `key_id`; true when one was registered.
#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_remove_software_key(key_id: u32) -> bool {
    crate::crypto::remove_software_key(key_id)
}

/// True when a software key is registered for `key_id`.
#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_software_key_registered(key_id: u32) -> bool {
    crate::crypto::software_key_registered(key_id)
}

/// True when at least one software key is registered.
#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_software_available() -> bool {
    crate::crypto::software_crypto_available()
}

/// True when a C provider (seal and open) is registered.
#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_provider_registered() -> bool {
    crate::crypto::c_cryptography_provider_registered()
}

/// True when any cryptography source can seal: a C provider, a Rust (or
/// Python) provider, or at least one software key.
#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_available() -> bool {
    crate::crypto::registered_crypto_available()
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_issue_managed_credential(
    root_key: *const u8,
    root_key_len: usize,
    subject_id: u64,
    key_id: u32,
    epoch: u64,
    not_before_ms: u64,
    not_after_ms: u64,
    permissions: u32,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if (root_key_len > 0 && root_key.is_null()) || out.is_null() || out_len.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let root_key = unsafe { slice::from_raw_parts(root_key, root_key_len) };
    let out = unsafe { slice::from_raw_parts_mut(out, out_cap) };
    let credential = ManagedCredential {
        subject_id,
        key_id,
        epoch,
        not_before_ms,
        not_after_ms,
        permissions,
    };
    match issue_managed_credential(root_key, credential, out) {
        Ok(len) => unsafe {
            *out_len = len;
            status_from_result_code(SedsResult::SedsOk)
        },
        Err(e) => status_from_err(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_verify_managed_credential(
    root_key: *const u8,
    root_key_len: usize,
    credential: *const u8,
    credential_len: usize,
    now_ms: u64,
    out_info: *mut SedsManagedCredentialInfo,
) -> i32 {
    if (root_key_len > 0 && root_key.is_null())
        || credential.is_null()
        || credential_len != MANAGED_CREDENTIAL_LEN
        || out_info.is_null()
    {
        return status_from_err(TelemetryError::BadArg);
    }
    let root_key = unsafe { slice::from_raw_parts(root_key, root_key_len) };
    let credential = unsafe { slice::from_raw_parts(credential, credential_len) };
    match verify_managed_credential(root_key, credential, now_ms) {
        Ok(info) => unsafe {
            *out_info = SedsManagedCredentialInfo {
                subject_id: info.subject_id,
                key_id: info.key_id,
                epoch: info.epoch,
                not_before_ms: info.not_before_ms,
                not_after_ms: info.not_after_ms,
                permissions: info.permissions,
            };
            status_from_result_code(SedsResult::SedsOk)
        },
        Err(e) => status_from_err(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_seal(
    key_id: u32,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    ciphertext_out: *mut u8,
    ciphertext_cap: usize,
    ciphertext_len_out: *mut usize,
    tag_out: *mut u8,
    tag_cap: usize,
    tag_len_out: *mut usize,
) -> i32 {
    if (nonce_len > 0 && nonce.is_null())
        || (aad_len > 0 && aad.is_null())
        || (plaintext_len > 0 && plaintext.is_null())
        || ciphertext_out.is_null()
        || ciphertext_len_out.is_null()
        || tag_out.is_null()
        || tag_len_out.is_null()
    {
        return status_from_err(TelemetryError::BadArg);
    }
    let nonce = unsafe { slice::from_raw_parts(nonce, nonce_len) };
    let aad = unsafe { slice::from_raw_parts(aad, aad_len) };
    let plaintext = unsafe { slice::from_raw_parts(plaintext, plaintext_len) };
    let ciphertext_out = unsafe { slice::from_raw_parts_mut(ciphertext_out, ciphertext_cap) };
    let tag_out = unsafe { slice::from_raw_parts_mut(tag_out, tag_cap) };
    match seal_with_registered_crypto(key_id, nonce, aad, plaintext, ciphertext_out, tag_out) {
        Ok((ciphertext_len, tag_len)) => unsafe {
            *ciphertext_len_out = ciphertext_len;
            *tag_len_out = tag_len;
            status_from_result_code(SedsResult::SedsOk)
        },
        Err(e) => status_from_err(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_crypto_open(
    key_id: u32,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    tag: *const u8,
    tag_len: usize,
    plaintext_out: *mut u8,
    plaintext_cap: usize,
    plaintext_len_out: *mut usize,
) -> i32 {
    if (nonce_len > 0 && nonce.is_null())
        || (aad_len > 0 && aad.is_null())
        || (ciphertext_len > 0 && ciphertext.is_null())
        || (tag_len > 0 && tag.is_null())
        || plaintext_out.is_null()
        || plaintext_len_out.is_null()
    {
        return status_from_err(TelemetryError::BadArg);
    }
    let nonce = unsafe { slice::from_raw_parts(nonce, nonce_len) };
    let aad = unsafe { slice::from_raw_parts(aad, aad_len) };
    let ciphertext = unsafe { slice::from_raw_parts(ciphertext, ciphertext_len) };
    let tag = unsafe { slice::from_raw_parts(tag, tag_len) };
    let plaintext_out = unsafe { slice::from_raw_parts_mut(plaintext_out, plaintext_cap) };
    match open_with_registered_crypto(key_id, nonce, aad, ciphertext, tag, plaintext_out) {
        Ok(plaintext_len) => unsafe {
            *plaintext_len_out = plaintext_len;
            status_from_result_code(SedsResult::SedsOk)
        },
        Err(e) => status_from_err(e),
    }
}
