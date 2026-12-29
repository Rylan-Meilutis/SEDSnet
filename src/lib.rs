// std on host/tests; no_std when the `std` feature is OFF

// Dear programmer:
// When I wrote this code, only god and I knew how it worked.
// Now, only god knows it!
// Therefore, if you are trying to optimize
// this routine, and it fails (it most surely will),
// please increase this counter as a warning for the next person:
// total hours wasted on this project = 12458

#![cfg_attr(not(feature = "std"), no_std)]
#![allow(unused_doc_comments)]
//! SEDSnet is a compact networking stack for embedded and host telemetry systems.
//!
//! It provides runtime schema registration, compact packet packing, discovery-driven routing,
//! reliable delivery, managed state synchronization, time synchronization, P2P service ports and
//! streams, optional E2E payload cryptography, and C/Python bindings.
//!
//! Most user-facing APIs live in:
//! - [`config`]: schema + data type/endpoint configuration.
//! - [`router`]: routers, relays, sides, discovery, routing policy, P2P, and managed variables.
//! - [`packet`]: `Packet` and friends.
//! - [`wire_format`]: packet packing, unpacking, and wire inspection helpers.
//!
//! Version 4.0.0 highlights:
//! - Telemetry endpoints and data types are runtime IDs with process-local registry metadata.
//! - The build no longer reads `telemetry_config.json` or generates schema-specific Rust enums.
//! - A JSON schema can still seed the runtime registry with `SEDSNET_STATIC_SCHEMA_PATH`.
//! - Nodes can export known endpoints/types, sync schemas through discovery, and register new
//!   schema entries over time.
//! - Discovery assigns compact node addresses and hostnames for P2P service traffic while
//!   broadcast endpoint telemetry continues to use endpoint subscriptions.

extern crate alloc;

extern crate core;
#[cfg(feature = "std")]
extern crate std;
#[cfg(feature = "std")]
use std::io::Error;

use crate::config::{
    DataEndpoint, DataType, get_endpoint_meta, get_message_meta, max_data_type_id, max_endpoint_id,
    runtime_static_hex_length, runtime_static_string_length,
};
use crate::macros::{ReprI32Enum, ReprU32Enum};
use alloc::sync::Arc;
use core::fmt::Formatter;
use core::mem::size_of;
use core::ops::Mul;

// ============================================================================
//  Test / Python FFI modules (std-only)
// ============================================================================

#[cfg(all(test, feature = "std"))]
mod tests;

#[cfg(feature = "python")]
#[cfg(feature = "std")]
mod python_api;

// ============================================================================
//  Allocator & panic handlers (embedded no_std)
// ============================================================================
//
// For EMBEDDED builds (no_std + bare-metal target), provide Telemetry allocator
// + panic handler. Host builds rely on the system allocator / default panic.

#[cfg(all(not(feature = "std"), target_os = "none"))]
unsafe extern "C" {
    fn seds_error_msg(msg: *const u8, len: usize);
}

#[cfg(all(not(feature = "std"), target_os = "none"))]
mod embedded_alloc;

// For HOST builds (std is ON), the system allocator is used automatically.
// No custom panic handler needed.

// ============================================================================
//  Portable core logic: modules
// ============================================================================

#[cfg(any(feature = "std", feature = "fair-admission"))]
mod admission_fairness;
mod binding_options;
mod c_api;
pub mod config;
mod const_parse;
pub mod crc32;
pub mod crypto;
mod diag_text;
pub mod diagnostics;
pub mod discovery;
mod endpoint_list;
mod error;
pub mod fec;
mod lock;
mod macros;
pub mod memory_admission;
mod message_meta;
pub mod packet;
mod payload_codec;
mod peer_record;
#[cfg(feature = "pq-symmetric")]
pub mod pq;
mod shared_bytes;
// zstd internals SEDSnet never enables; see the module for the contract.
#[cfg(feature = "zstd-lean")]
#[allow(non_snake_case)]
mod zstd_lean;
pub use shared_bytes::SharedBytes;
#[cfg(feature = "compact-packet-store")]
pub mod packet_store;
mod queue;
pub mod relay;
pub mod router;
pub mod routing_config;
pub mod side_peek;
mod side_transport;
#[cfg(any(test, all(feature = "embedded", not(feature = "std"))))]
mod small_map;
// Crate-internal ordered tables. Embedded no_std builds use one sorted-`Vec`
// implementation instead of monomorphizing B-tree code per key/value pair (a
// large flash cost); desktop/std production builds keep `BTreeMap`/`BTreeSet`.
// Tests use the embedded variant so its behavior is exercised on the host.
#[cfg(not(any(test, all(feature = "embedded", not(feature = "std")))))]
pub(crate) use alloc::collections::{BTreeMap as OrdMap, BTreeSet as OrdSet};
#[cfg(any(test, all(feature = "embedded", not(feature = "std"))))]
pub(crate) use small_map::{SmallMap as OrdMap, SmallSet as OrdSet};
mod small_payload;
mod small_sort;
#[cfg(feature = "timesync")]
pub mod timesync;
#[cfg(feature = "timesync")]
pub mod timesync_discipline;
mod type_stats;
mod varint;
mod wide_div;
#[cfg(feature = "compact-bundle")]
pub mod wire_bundle;
pub mod wire_format;
pub mod zstd_codec;

pub use const_parse::*;
pub use error::*;
pub use message_meta::*;

// ============================================================================
//  Schema-derived global constants
// ============================================================================

/// Maximum enum value for `DataEndpoint` (inclusive), derived from the schema.
pub const MAX_VALUE_DATA_ENDPOINT: u32 = 255;

/// Maximum enum value for `DataType` (inclusive), derived from the schema.
pub const MAX_VALUE_DATA_TYPE: u32 = 4095;

/// Maximum enum value for `RouteSelectionMode` (inclusive).
pub const MAX_VALUE_ROUTE_SELECTION_MODE: i32 = 2;

impl ReprU32Enum for DataType {
    const MAX: u32 = u32::MAX;

    #[inline]
    fn from_u32(x: u32) -> Option<Self> {
        DataType::try_from_u32(x)
    }
}

impl ReprU32Enum for DataEndpoint {
    const MAX: u32 = u32::MAX;

    #[inline]
    fn from_u32(x: u32) -> Option<Self> {
        DataEndpoint::try_from_u32(x)
    }
}

#[inline]
pub fn current_max_endpoint_id() -> u32 {
    max_endpoint_id()
}

#[inline]
pub fn current_max_data_type_id() -> u32 {
    max_data_type_id()
}

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum RouteSelectionMode {
    Fanout = 0,
    Weighted = 1,
    Failover = 2,
}

// Arguments are (type, max, min).
impl_repr_i32_enum!(
    RouteSelectionMode,
    RouteSelectionMode::Failover as i32,
    RouteSelectionMode::Fanout as i32
);

// ============================================================================
//  Generic enum helpers (repr(u32) / repr(i32))
// ============================================================================

/// Try to convert a `u32` into a `#[repr(u32)]` enum `E`.
///
/// Returns `None` if the value is out of range (greater than `E::MAX`).
/// # Arguments
/// - `x`: Raw u32 value to convert.
/// # Returns
/// - `Some(E)` if valid, `None` if invalid.
#[inline]
pub fn try_enum_from_u32<E: ReprU32Enum>(x: u32) -> Option<E> {
    if x > E::MAX {
        return None;
    }
    E::from_u32(x)
}

/// Try to convert an `i32` into a `#[repr(i32)]` enum `E`.
///
/// Returns `None` if the value is outside the `[E::MIN, E::MAX]` range.
/// # Arguments
/// - `x`: Raw i32 value to convert.
/// # Returns
/// - `Some(E)` if valid, `None` if invalid.
#[inline]
pub fn try_enum_from_i32<E: ReprI32Enum>(x: i32) -> Option<E> {
    if x < E::MIN || x > E::MAX {
        return None;
    }

    // SAFETY: `E` is promised to be a fieldless #[repr(i32)] enum (thus 4 bytes, Copy).
    let e = unsafe { (&x as *const i32 as *const E).read() };
    Some(e)
}
