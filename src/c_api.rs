//! C FFI bindings for the SEDS telemetry router.
//!
//! This module exposes a stable C ABI for:
//! - Router lifecycle (create / free)
//! - Logging (typed, bytes, strings)
//! - RX / TX queue processing
//! - Packet packing / unpacking
//! - Fixed-size schema queries
//! - Typed payload extraction
//!
//! Router sides are registered explicitly (like the Relay), and RX can specify
//! an ingress side for relay-style behavior.

#[cfg(all(test, feature = "std"))]
#[path = "tests/c_api_cache_invalidation.rs"]
mod cache_invalidation_tests;

use crate::OrdMap;
use crate::binding_options::{
    fixed_payload_size_if_static, relay_side_options_for_profile, route_selection_mode_name,
    router_side_options_for_profile,
};
use crate::config::known_endpoints;
#[cfg(target_endian = "big")]
use crate::do_vec_log_typed;
#[cfg(feature = "timesync")]
use crate::timesync::{NetworkTimeReading, PartialNetworkTime, TimeSyncConfig};
use crate::{
    DataType, MessageElement, RouteSelectionMode, TelemetryError, TelemetryErrorCode,
    TelemetryResult,
    config::{
        DataEndpoint, RuntimeMemoryConfig, RuntimeTuningConfig, data_type_exists,
        e2e_encryption_policy_code, e2e_encryption_policy_from_code, endpoint_definition,
        endpoint_definition_by_name, endpoint_exists, get_endpoint_meta, message_class_code,
        message_class_from_code, message_data_type_code, message_data_type_from_code,
        register_data_type_id_with_description_and_e2e_encryption, register_endpoint_id,
        register_endpoint_id_with_description, register_schema_json_bytes, reliable_code,
        reliable_from_code, remove_data_type, remove_data_type_by_name, remove_endpoint,
        remove_endpoint_by_name, runtime_device_identifier, runtime_tuning_config,
        set_data_type_e2e_encryption_policy, set_runtime_device_identifier,
        set_runtime_tuning_config,
    },
    packet::Packet,
    router::{
        AddressAssignmentMode, Clock, LeBytes, RouterE2eEncryptionMode, RouterSideOptions,
        SideTransportProfile, endpoint_is_router_internal,
    },
    router::{EndpointHandler, Router, RouterConfig},
    wire_format::{pack_packet, packet_wire_size, peek_envelope, unpack_packet},
};
#[cfg(target_endian = "big")]
use crate::{MessageDataType::NoData, get_data_type};
use alloc::format;
use alloc::{boxed::Box, string::String, sync::Arc, vec, vec::Vec};
use core::{ffi::c_char, ffi::c_void, mem::size_of, ptr, slice, str::from_utf8};

use crate::crypto::{
    CCryptographyProvider, MANAGED_CREDENTIAL_LEN, ManagedCredential,
    clear_c_cryptography_provider, clear_software_keys, issue_managed_credential,
    open_with_registered_crypto, register_c_cryptography_provider, register_software_key,
    seal_with_registered_crypto, verify_managed_credential,
};
use crate::relay::{Relay, RelayConfig, RelaySideId, RelaySideOptions};

/// `slice::from_raw_parts` for a caller's `(pointer, length)` argument. An
/// empty buffer may be passed as NULL, which `from_raw_parts` does not allow
/// even for length 0; it becomes an empty slice here.
///
/// # Safety
/// For `len > 0`, the `from_raw_parts` contract.
#[inline(always)]
unsafe fn c_slice<'a, T>(ptr: *const T, len: usize) -> &'a [T] {
    if len == 0 {
        &[]
    } else {
        // SAFETY: the caller's contract for a non-empty buffer.
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

/// `slice::from_raw_parts_mut` with [`c_slice`]'s rule for empty buffers.
///
/// # Safety
/// For `len > 0`, the `from_raw_parts_mut` contract.
#[inline(always)]
unsafe fn c_slice_mut<'a, T>(ptr: *mut T, len: usize) -> &'a mut [T] {
    if len == 0 {
        &mut []
    } else {
        // SAFETY: the caller's contract for a non-empty buffer.
        unsafe { slice::from_raw_parts_mut(ptr, len) }
    }
}

#[cfg(any(feature = "batch-delta", feature = "zstd-workspace"))]
mod batch;
#[cfg(feature = "compact-bundle")]
mod compact_bundle;
mod crypto;
#[cfg(sedsnet_fec_rx)]
mod fec;
mod identity;
mod json;
mod logging;
mod managed;
mod p2p;
mod packet;
#[cfg(feature = "pq-symmetric")]
mod pq;
mod queues;
mod relay;
mod router;
mod runtime;
mod schema;
mod sides;
mod stats;
#[cfg(feature = "timesync")]
mod timesync;
#[cfg(feature = "timesync")]
mod timesync_sources;
mod types;
mod util;

use self::json::*;
use self::router::*;
use self::runtime::*;
use self::sides::*;
#[cfg(all(test, feature = "timesync"))]
use self::timesync::*;
use self::types::*;
use self::util::*;
#[cfg(test)]
use self::{logging::*, managed::*, queues::*, relay::*, schema::*, stats::*};

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "std"))]
mod pending_copy_contract_tests {
    use super::*;
    #[test]
    fn caller_storage_contract_rejects_null_misaligned_and_oversized_arrays() {
        use crate::diagnostics::ReliablePendingRow;
        assert_eq!(core::mem::size_of::<ReliablePendingRow>(), 64);
        let mut handle = SedsRouter {
            inner: Arc::new(Router::new(RouterConfig::new([]))),
        };
        let r = &mut handle as *mut SedsRouter;
        let mut row = ReliablePendingRow {
            packet_id: 42,
            ..Default::default()
        };
        let bad = status_from_err(TelemetryError::BadArg);
        assert_eq!(
            seds_router_copy_reliable_pending(ptr::null_mut(), 0, &mut row, 1),
            bad
        );
        assert_eq!(
            seds_router_copy_reliable_pending(r, 0, ptr::null_mut(), 1),
            bad
        );
        let misaligned = (&mut row as *mut ReliablePendingRow)
            .cast::<u8>()
            .wrapping_add(1)
            .cast();
        assert_eq!(seds_router_copy_reliable_pending(r, 0, misaligned, 1), bad);
        assert_eq!(
            seds_router_copy_reliable_pending(r, 0, &mut row, isize::MAX as usize / 64 + 1),
            bad
        );
        assert_eq!(
            seds_router_copy_reliable_pending(r, 0, ptr::null_mut(), 0),
            0
        );
        assert_eq!(
            seds_router_copy_reliable_pending(r, usize::MAX, &mut row, 1),
            0
        );
        assert_eq!(row, ReliablePendingRow::default());
    }
}

#[cfg(all(test, feature = "std"))]
#[path = "tests/best_effort_endpoint_fanout.rs"]
mod best_effort_endpoint_fanout;

#[cfg(all(test, feature = "std"))]
#[path = "tests/c_api_pack_len.rs"]
mod pack_len_tests;

#[cfg(all(test, feature = "std"))]
#[path = "tests/c_api_sender_identity_match.rs"]
mod sender_identity_match_tests;

#[cfg(all(test, feature = "std", feature = "timesync"))]
#[path = "tests/c_api_timesync_epoch.rs"]
mod timesync_epoch_tests;
