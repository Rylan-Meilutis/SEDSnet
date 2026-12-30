//! Delta batching and zstd workspace controls.

use super::*;

/// Send every side's waiting delta batch now (for example before sleeping).
#[cfg(feature = "batch-delta")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_flush_side_batches(r: *mut SedsRouter) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    unsafe { &(*r).inner }.flush_side_batches();
    0
}

/// Frames waiting in a side's delta batch, or a negative status.
#[cfg(feature = "batch-delta")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_side_batch_pending(r: *mut SedsRouter, side_id: u32) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let n = unsafe { &(*r).inner }.side_batch_pending(side_id as usize);
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// Milliseconds until the next waiting batch is due (0 when one is due
/// now), -1 when no batch waits, or another negative status. A service loop
/// may sleep this long before its next `seds_router_process_*` call.
#[cfg(feature = "batch-delta")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_next_batch_deadline_ms(r: *mut SedsRouter) -> i64 {
    if r.is_null() {
        return i64::from(status_from_err(TelemetryError::BadArg));
    }
    match unsafe { &(*r).inner }.next_batch_deadline_ms() {
        Some(ms) => i64::try_from(ms).unwrap_or(i64::MAX),
        None => -1,
    }
}

#[cfg(feature = "zstd-workspace")]
fn workspace_config(
    decode: bool,
    encode: bool,
    window_log: u32,
) -> crate::zstd_codec::ZstdWorkspaceConfig {
    crate::zstd_codec::ZstdWorkspaceConfig {
        decode,
        encode,
        window_log,
        ..Default::default()
    }
}

/// Bytes the zstd contexts would take (decoder, encoder) without reserving
/// them. Either out pointer may be NULL.
#[cfg(feature = "zstd-workspace")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_zstd_workspace_sizes(
    decode: bool,
    encode: bool,
    window_log: u32,
    decoder_bytes: *mut usize,
    encoder_bytes: *mut usize,
) -> i32 {
    match crate::zstd_codec::zstd_workspace_sizes(&workspace_config(decode, encode, window_log)) {
        Ok(sizes) => {
            unsafe {
                if !decoder_bytes.is_null() {
                    *decoder_bytes = sizes.decoder_bytes;
                }
                if !encoder_bytes.is_null() {
                    *encoder_bytes = sizes.encoder_bytes;
                }
            }
            0
        }
        Err(e) => status_from_err(e),
    }
}

/// Reserve zstd contexts from SEDSnet's allocator (replacing earlier ones).
/// The node advertises zstd decoding only after this succeeded with
/// `decode`, and compresses with zstd only with `encode`.
#[cfg(feature = "zstd-workspace")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_init_zstd_workspace(decode: bool, encode: bool, window_log: u32) -> i32 {
    ok_or_status(
        crate::zstd_codec::init_zstd_workspace(&workspace_config(decode, encode, window_log))
            .map(|_| ()),
    )
}

/// Free the zstd contexts; the node stops advertising zstd decoding.
#[cfg(feature = "zstd-workspace")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_release_zstd_workspace() {
    crate::zstd_codec::release_zstd_workspace();
}

/// Declare whether this node can decode zstd (honest codec capabilities:
/// every embedded build, and host builds with `SEDSNET_HONEST_CODEC_CAPS`).
/// Discovery advertises payload compression (and, with batching, zstd
/// batches) only while this is true, and peers send compressed payloads only
/// to nodes that advertise it. Embedded builds start false; call it with
/// true only after giving the C heap room for the ~31 KB decoder context
/// (or use `seds_init_zstd_workspace`, which sets it). Call it at start-up,
/// before sides are added.
#[cfg(feature = "honest-codec-caps")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_set_zstd_decode_capable(capable: bool) {
    crate::routing_config::set_zstd_decode_capable(capable);
}

/// Whether this node advertises zstd decoding now.
#[cfg(feature = "honest-codec-caps")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_zstd_decode_capable() -> bool {
    crate::routing_config::zstd_decode_capable()
}
