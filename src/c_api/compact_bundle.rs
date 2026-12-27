//! Compact bundle links, frame helpers and the node table.

#[cfg(feature = "compact-bundle")]
use super::*;

/// Switch a side to (1) or from (0) compact bundles.
#[cfg(feature = "compact-bundle")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_set_side_compact_bundle(
    r: *mut SedsRouter,
    side_id: u32,
    enabled: bool,
) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    ok_or_status(unsafe { &(*r).inner }.set_side_compact_bundle(side_id as usize, enabled))
}

/// 1 when the side uses compact bundles, 0 when not, negative status for a
/// bad router.
#[cfg(feature = "compact-bundle")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_router_side_compact_bundle_active(r: *mut SedsRouter, side_id: u32) -> i32 {
    if r.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    i32::from(unsafe { &(*r).inner }.side_compact_bundle_active(side_id as usize))
}

/// 1 when `frame` may join a bundle (canonical, CRC-valid, unsealed), else 0.
/// The caller keeps urgent frames out before asking.
#[cfg(feature = "compact-bundle")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_compact_bundle_frame_ok(frame: *const u8, len: usize) -> i32 {
    if frame.is_null() || len == 0 {
        return 0;
    }
    i32::from(crate::wire_bundle::frame_bundleable(unsafe {
        slice::from_raw_parts(frame, len)
    }))
}

/// Pack `count` frames (frame i at `base + offsets[i]`, `lengths[i]` bytes),
/// in order, into one bundle written to `out` (capacity `cap`). `out` may
/// overlap the input. Returns the bundle length, or a negative status:
/// SEDS_BAD_ARG for bad arguments or a frame that cannot join a bundle,
/// SEDS_SIZE_MISMATCH when the bundle does not fit `cap`.
#[cfg(feature = "compact-bundle")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_compact_bundle_pack(
    base: *const u8,
    offsets: *const u16,
    lengths: *const u16,
    count: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    if base.is_null()
        || offsets.is_null()
        || lengths.is_null()
        || out.is_null()
        || count == 0
        || count > crate::wire_bundle::MAX_BUNDLE_RECORDS
    {
        return status_from_err(TelemetryError::BadArg);
    }
    let offsets = unsafe { slice::from_raw_parts(offsets, count) };
    let lengths = unsafe { slice::from_raw_parts(lengths, count) };
    let frame = |i: usize| unsafe {
        slice::from_raw_parts(base.add(usize::from(offsets[i])), usize::from(lengths[i]))
    };
    let Ok(bundle) = crate::wire_bundle::pack_bundle_with(count, &frame) else {
        return status_from_err(TelemetryError::BadArg);
    };
    if bundle.len() > cap || bundle.len() > i32::MAX as usize {
        return status_from_err(TelemetryError::SizeMismatch {
            expected: cap,
            got: bundle.len(),
        });
    }
    // The input is no longer read: `out` may alias it.
    unsafe { core::ptr::copy(bundle.as_ptr(), out, bundle.len()) };
    bundle.len() as i32
}

/// Pack frames (frame i at `base + offsets[i]`, `lengths[i]` bytes), in
/// order, into one bundle of at most `budget` bytes written to `out`
/// (capacity `cap`; may overlap the input). Packing stops at the first frame
/// that does not fit; `*packed` receives how many frames the bundle holds
/// (send the rest in a later bundle). `record_crc` gives every record its
/// own CRC32 so a damaged record is dropped alone. Returns the bundle
/// length, 0 when not even the first frame fits, or a negative status
/// (SEDS_BAD_ARG for bad arguments or a frame that cannot join a bundle).
#[cfg(feature = "compact-bundle")]
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn seds_compact_bundle_pack_budget(
    base: *const u8,
    offsets: *const u16,
    lengths: *const u16,
    count: usize,
    budget: usize,
    record_crc: bool,
    out: *mut u8,
    cap: usize,
    packed: *mut usize,
) -> i32 {
    if base.is_null() || offsets.is_null() || lengths.is_null() || out.is_null() || packed.is_null()
    {
        return status_from_err(TelemetryError::BadArg);
    }
    let offsets = unsafe { slice::from_raw_parts(offsets, count) };
    let lengths = unsafe { slice::from_raw_parts(lengths, count) };
    let mut writer = crate::wire_bundle::BundleWriter::new(budget.min(cap), record_crc);
    for i in 0..count {
        let frame = unsafe {
            slice::from_raw_parts(base.add(usize::from(offsets[i])), usize::from(lengths[i]))
        };
        match writer.try_push(frame) {
            Ok(true) => {}
            Ok(false) => break,
            Err(error) => return status_from_err(error),
        }
    }
    unsafe { *packed = writer.count() };
    let Some(bundle) = writer.finish() else {
        return 0;
    };
    if bundle.len() > i32::MAX as usize {
        return status_from_err(TelemetryError::SizeMismatch {
            expected: cap,
            got: bundle.len(),
        });
    }
    // The input is no longer read: `out` may alias it.
    unsafe { core::ptr::copy(bundle.as_ptr(), out, bundle.len()) };
    bundle.len() as i32
}

/// Verify a bundle and hand each rebuilt canonical frame to `each`, in order
/// (a non-SEDS_OK return refuses that frame only). Returns how many frames
/// `each` accepted, or a negative status for a malformed bundle.
#[cfg(feature = "compact-bundle")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_compact_bundle_unpack(
    bundle: *const u8,
    len: usize,
    each: CTransmit,
    user: *mut c_void,
) -> i32 {
    let Some(each) = each else {
        return status_from_err(TelemetryError::BadArg);
    };
    if bundle.is_null() || len == 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let bytes = unsafe { slice::from_raw_parts(bundle, len) };
    let user_addr = user as usize;
    let mut deliver = |frame: &[u8]| -> TelemetryResult<()> {
        let code = each(frame.as_ptr(), frame.len(), user_addr as *mut c_void);
        side_callback_result(code, "bundle frame refused")
    };
    match crate::wire_bundle::unpack_bundle(bytes, &mut deliver) {
        Ok(count) => count.min(i32::MAX as usize) as i32,
        Err(e) => status_from_err(e),
    }
}

/// Transport priority of a canonical frame (0..=255, higher is more urgent),
/// for ordering frames before bundling; negative when the frame is not a
/// canonical frame of a known type.
#[cfg(feature = "compact-bundle")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_frame_priority(frame: *const u8, len: usize) -> i32 {
    if frame.is_null() || len == 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    match crate::wire_bundle::frame_priority(unsafe { slice::from_raw_parts(frame, len) }) {
        Some(priority) => i32::from(priority),
        None => status_from_err(TelemetryError::InvalidType),
    }
}

/// Set the shared ordered node-name table for compact bundles (see
/// `wire_bundle::set_node_table`). `names` and every string must stay valid
/// for the program's lifetime (string literals). Call once at start-up.
#[cfg(feature = "compact-bundle")]
#[unsafe(no_mangle)]
pub extern "C" fn seds_set_node_table(names: *const *const core::ffi::c_char, count: usize) -> i32 {
    if names.is_null() || count == 0 || count > 64 {
        return status_from_err(TelemetryError::BadArg);
    }
    let mut table: Vec<&'static str> = Vec::with_capacity(count);
    for i in 0..count {
        let name = unsafe { *names.add(i) };
        if name.is_null() {
            return status_from_err(TelemetryError::BadArg);
        }
        // SAFETY: the caller passes NUL-terminated strings that live forever.
        let Ok(name) = unsafe { core::ffi::CStr::from_ptr(name) }.to_str() else {
            return status_from_err(TelemetryError::BadArg);
        };
        table.push(name);
    }
    crate::wire_bundle::set_node_table(alloc::boxed::Box::leak(table.into_boxed_slice()));
    0
}
