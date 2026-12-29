//! E2E cryptography: software keys, a Python provider, managed credentials and
//! direct seal/open, mirroring `crate::crypto` and the C `seds_crypto_*` calls.
//!
//! Key material is accepted only as `bytes` or `bytearray` (never `str`), is
//! never logged or included in error messages, and any copy the binding makes
//! is wiped before it is freed.

use super::*;
use crate::crypto::{
    CryptographyProvider, MANAGED_CREDENTIAL_LEN, ManagedCredential, SOFTWARE_KEY_MIN_LEN,
    SOFTWARE_KEY_SLOTS, SOFTWARE_TAG_LEN,
};
use pyo3::exceptions::PyTypeError;
use pyo3::types::PyByteArray;
use std::sync::Mutex;

/// Largest tag a provider may return; equals the wire format's E2E tag cap.
pub(super) const CRYPTO_TAG_CAP: usize = 32;

/// Run `f` over the bytes of a `bytes` or `bytearray` key without exposing
/// them anywhere else. A `bytearray` is copied first (so a provider callback
/// cannot resize it underneath) and that copy is wiped afterwards.
fn with_key_bytes<T>(
    key: &Bound<'_, PyAny>,
    what: &str,
    f: impl FnOnce(&[u8]) -> PyResult<T>,
) -> PyResult<T> {
    if let Ok(bytes) = key.cast::<PyBytes>() {
        return f(bytes.as_bytes());
    }
    if let Ok(array) = key.cast::<PyByteArray>() {
        let mut copy = array.to_vec();
        let result = f(&copy);
        wipe(&mut copy);
        return result;
    }
    Err(PyTypeError::new_err(format!(
        "{what} must be bytes or bytearray, not {}",
        key.get_type()
            .name()
            .map(|n| n.to_string())
            .unwrap_or_default()
    )))
}

fn wipe(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Register a software fallback key for `key_id` (rotates an existing id).
///
/// Same rules as Rust `crypto::register_software_key` and C
/// `seds_crypto_register_software_key`: at least 16 bytes, 32-byte keys are used
/// as is, other lengths are SHA-256 hashed, at most 8 distinct ids.
#[pyfunction(name = "crypto_register_software_key")]
pub fn crypto_register_software_key_py(key_id: u32, key: &Bound<'_, PyAny>) -> PyResult<()> {
    with_key_bytes(key, "key", |key| {
        crate::crypto::register_software_key(key_id, key).map_err(py_err_from)
    })
}

/// Remove and wipe the software key for `key_id`; True when one was registered.
#[pyfunction(name = "crypto_remove_software_key")]
pub fn crypto_remove_software_key_py(key_id: u32) -> bool {
    crate::crypto::remove_software_key(key_id)
}

#[pyfunction(name = "crypto_software_key_registered")]
pub fn crypto_software_key_registered_py(key_id: u32) -> bool {
    crate::crypto::software_key_registered(key_id)
}

/// Remove and wipe every software key.
#[pyfunction(name = "crypto_clear_software_keys")]
pub fn crypto_clear_software_keys_py() {
    crate::crypto::clear_software_keys();
}

/// True when at least one software key is registered.
#[pyfunction(name = "crypto_software_available")]
pub fn crypto_software_available_py() -> bool {
    crate::crypto::software_crypto_available()
}

/// True when any source can seal: a provider or at least one software key.
#[pyfunction(name = "crypto_available")]
pub fn crypto_available_py() -> bool {
    crate::crypto::registered_crypto_available()
}

// ---------------------------------------------------------------------------
// Python provider
// ---------------------------------------------------------------------------

type ProviderCallbacks = (Py<PyAny>, Py<PyAny>);

static PY_PROVIDER: Mutex<Option<ProviderCallbacks>> = Mutex::new(None);
static PY_PROVIDER_SHIM: PyCryptoProvider = PyCryptoProvider;

/// Forwards router/relay seal and open calls to the registered Python callables.
struct PyCryptoProvider;

fn provider_callbacks(py: Python<'_>) -> Option<ProviderCallbacks> {
    let guard = PY_PROVIDER.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .as_ref()
        .map(|(seal, open)| (seal.clone_ref(py), open.clone_ref(py)))
}

fn copy_out(src: &[u8], dst: &mut [u8]) -> TelemetryResult<usize> {
    let out = dst
        .get_mut(..src.len())
        .ok_or(TelemetryError::SizeMismatchError)?;
    out.copy_from_slice(src);
    Ok(src.len())
}

impl CryptographyProvider for PyCryptoProvider {
    fn seal(
        &self,
        key_id: u32,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext_out: &mut [u8],
        tag_out: &mut [u8],
    ) -> TelemetryResult<(usize, usize)> {
        Python::attach(|py| {
            let (seal, _) = provider_callbacks(py).ok_or(TelemetryError::BadArg)?;
            let sealed = seal
                .call1(
                    py,
                    (
                        key_id,
                        PyBytes::new(py, nonce),
                        PyBytes::new(py, aad),
                        PyBytes::new(py, plaintext),
                    ),
                )
                .and_then(|v| v.extract::<(Vec<u8>, Vec<u8>)>(py))
                .map_err(|_| TelemetryError::HandlerError("crypto seal"))?;
            let (ciphertext, tag) = sealed;
            Ok((
                copy_out(&ciphertext, ciphertext_out)?,
                copy_out(&tag, tag_out)?,
            ))
        })
    }

    fn open(
        &self,
        key_id: u32,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
        plaintext_out: &mut [u8],
    ) -> TelemetryResult<usize> {
        Python::attach(|py| {
            let (_, open) = provider_callbacks(py).ok_or(TelemetryError::BadArg)?;
            let mut plaintext = open
                .call1(
                    py,
                    (
                        key_id,
                        PyBytes::new(py, nonce),
                        PyBytes::new(py, aad),
                        PyBytes::new(py, ciphertext),
                        PyBytes::new(py, tag),
                    ),
                )
                .and_then(|v| v.extract::<Vec<u8>>(py))
                .map_err(|_| TelemetryError::HandlerError("crypto open"))?;
            let copied = copy_out(&plaintext, plaintext_out);
            wipe(&mut plaintext);
            copied
        })
    }
}

/// Register Python seal/open callables as the process-wide provider.
///
/// `seal(key_id, nonce, aad, plaintext) -> (ciphertext, tag)` and
/// `open(key_id, nonce, aad, ciphertext, tag) -> plaintext`, all `bytes`. A
/// callable that raises or returns the wrong shape fails the operation exactly
/// like a C provider returning non-zero. A registered C provider still takes
/// precedence; the Python provider takes precedence over software keys.
#[pyfunction(name = "crypto_register_provider")]
pub fn crypto_register_provider_py(seal: Py<PyAny>, open: Py<PyAny>) -> PyResult<()> {
    Python::attach(|py| {
        if !seal.bind(py).is_callable() || !open.bind(py).is_callable() {
            return Err(PyTypeError::new_err("seal and open must be callable"));
        }
        Ok(())
    })?;
    // Old callables are released after the lock: their finalizers may call back in.
    let old = PY_PROVIDER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .replace((seal, open));
    drop(old);
    crate::crypto::register_rust_cryptography_provider(&PY_PROVIDER_SHIM);
    Ok(())
}

/// Remove the Python provider; software keys stay registered.
#[pyfunction(name = "crypto_clear_provider")]
pub fn crypto_clear_provider_py() {
    crate::crypto::clear_rust_cryptography_provider();
    let old = PY_PROVIDER.lock().unwrap_or_else(|e| e.into_inner()).take();
    drop(old);
}

/// True when a Python provider is registered.
#[pyfunction(name = "crypto_provider_registered")]
pub fn crypto_provider_registered_py() -> bool {
    crate::crypto::rust_cryptography_provider_registered()
        && PY_PROVIDER
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
}

// ---------------------------------------------------------------------------
// Direct seal/open and managed credentials
// ---------------------------------------------------------------------------

/// Seal with the active source (C provider, Python provider, software key) the
/// way the router seals an E2E payload. Returns `(ciphertext, tag)`.
#[pyfunction(name = "crypto_seal")]
pub fn crypto_seal_py<'py>(
    py: Python<'py>,
    key_id: u32,
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let mut ciphertext = vec![0u8; plaintext.len()];
    let mut tag = [0u8; CRYPTO_TAG_CAP];
    let (ciphertext_len, tag_len) = crate::crypto::seal_with_registered_crypto(
        key_id,
        nonce,
        aad,
        plaintext,
        &mut ciphertext,
        &mut tag,
    )
    .map_err(py_err_from)?;
    Ok((
        PyBytes::new(py, &ciphertext[..ciphertext_len]),
        PyBytes::new(py, &tag[..tag_len]),
    ))
}

/// Authenticate and decrypt with the active source. Returns the plaintext.
#[pyfunction(name = "crypto_open")]
pub fn crypto_open_py<'py>(
    py: Python<'py>,
    key_id: u32,
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let mut plaintext = vec![0u8; ciphertext.len()];
    let len = crate::crypto::open_with_registered_crypto(
        key_id,
        nonce,
        aad,
        ciphertext,
        tag,
        &mut plaintext,
    )
    .map_err(py_err_from)?;
    let out = PyBytes::new(py, &plaintext[..len]);
    wipe(&mut plaintext);
    Ok(out)
}

/// Issue an 80-byte managed credential (see Rust `issue_managed_credential`).
/// Its tag is an HMAC: whoever holds `root_key` can verify and also forge
/// credentials (a group MAC, not a signature).
#[pyfunction(name = "crypto_issue_managed_credential")]
#[pyo3(signature = (root_key, subject_id, key_id, epoch, not_before_ms, not_after_ms, permissions))]
#[allow(clippy::too_many_arguments)]
pub fn crypto_issue_managed_credential_py<'py>(
    py: Python<'py>,
    root_key: &Bound<'py, PyAny>,
    subject_id: u64,
    key_id: u32,
    epoch: u64,
    not_before_ms: u64,
    not_after_ms: u64,
    permissions: u32,
) -> PyResult<Bound<'py, PyBytes>> {
    let credential = ManagedCredential {
        subject_id,
        key_id,
        epoch,
        not_before_ms,
        not_after_ms,
        permissions,
    };
    let mut out = [0u8; MANAGED_CREDENTIAL_LEN];
    let len = with_key_bytes(root_key, "root_key", |root| {
        crate::crypto::issue_managed_credential(root, credential, &mut out).map_err(py_err_from)
    })?;
    Ok(PyBytes::new(py, &out[..len]))
}

/// Verify a credential's signature and validity window at `now_ms`; returns its
/// fields as a dict.
#[pyfunction(name = "crypto_verify_managed_credential")]
pub fn crypto_verify_managed_credential_py<'py>(
    py: Python<'py>,
    root_key: &Bound<'py, PyAny>,
    credential: &[u8],
    now_ms: u64,
) -> PyResult<Bound<'py, PyDict>> {
    let info = with_key_bytes(root_key, "root_key", |root| {
        crate::crypto::verify_managed_credential(root, credential, now_ms).map_err(py_err_from)
    })?;
    let out = PyDict::new(py);
    out.set_item("subject_id", info.subject_id)?;
    out.set_item("key_id", info.key_id)?;
    out.set_item("epoch", info.epoch)?;
    out.set_item("not_before_ms", info.not_before_ms)?;
    out.set_item("not_after_ms", info.not_after_ms)?;
    out.set_item("permissions", info.permissions)?;
    Ok(out)
}

pub(super) fn add_crypto_api(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(crypto_register_software_key_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_remove_software_key_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_software_key_registered_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_clear_software_keys_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_software_available_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_available_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_register_provider_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_clear_provider_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_provider_registered_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_seal_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_open_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_issue_managed_credential_py, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_verify_managed_credential_py, m)?)?;
    m.add("CRYPTO_SOFTWARE_KEY_MIN_LEN", SOFTWARE_KEY_MIN_LEN)?;
    m.add("CRYPTO_SOFTWARE_KEY_SLOTS", SOFTWARE_KEY_SLOTS)?;
    m.add("CRYPTO_SOFTWARE_TAG_LEN", SOFTWARE_TAG_LEN)?;
    m.add("CRYPTO_TAG_CAP", CRYPTO_TAG_CAP)?;
    m.add("MANAGED_CREDENTIAL_LEN", MANAGED_CREDENTIAL_LEN)?;
    // Same codes as C SEDS_E2E_* / SEDS_ROUTER_E2E_* and the Rust enums.
    m.add("E2E_PREFER_OFF", 0u8)?;
    m.add("E2E_PREFER_ON", 1u8)?;
    m.add("E2E_REQUIRE_ON", 2u8)?;
    m.add("ROUTER_E2E_DISABLED", 0u8)?;
    m.add("ROUTER_E2E_REQUIRED_ONLY", 1u8)?;
    m.add("ROUTER_E2E_PREFERRED", 2u8)?;
    m.add("ROUTER_E2E_FORCE_ALL", 3u8)?;
    m.add("ROUTER_E2E_DEFAULT", 255u8)?;
    Ok(())
}
