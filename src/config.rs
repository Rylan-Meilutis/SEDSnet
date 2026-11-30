//! Runtime telemetry configuration and schema registry.
//!
//! v4 removes compile-time schema generation. `DataType` and `DataEndpoint`
//! are stable runtime IDs, and metadata is looked up through the process-local
//! registry. Applications may seed the registry from JSON at startup, or add
//! endpoints/types as the network announces them.

#[path = "schema_identity.rs"]
mod schema_identity;

use crate::{
    E2eEncryptionPolicy, EndpointMeta, MessageClass, MessageDataType, MessageElement, MessageMeta,
    ReliableMode, TelemetryError, TelemetryResult, parse_f64, parse_strings, parse_usize,
};
#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::mem::size_of;
#[cfg(not(feature = "std"))]
use core::sync::atomic::AtomicPtr;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

#[cfg(feature = "std")]
use std::sync::OnceLock;
#[cfg(feature = "std")]
use std::sync::RwLock;

// Shared by both registries: identity rules, merge policy, fingerprints and
// the wire codes used by schema payloads.
mod ids;
mod shared;
mod tuning;
mod wire_codes;

// Hosted builds keep a mutable, lock-protected registry.
#[cfg(feature = "std")]
mod registry;
#[cfg(feature = "std")]
mod registry_api;
#[cfg(feature = "std")]
mod registry_query;

// no_std builds layer runtime additions over the flash catalog.
#[cfg(not(feature = "std"))]
mod embedded_query;
#[cfg(not(feature = "std"))]
mod embedded_register;
#[cfg(not(feature = "std"))]
mod embedded_store;

mod json;

pub use self::ids::*;
pub use self::shared::*;
pub use self::tuning::*;
pub(crate) use self::wire_codes::*;

#[cfg(feature = "std")]
use self::registry::*;
#[cfg(feature = "std")]
pub use self::registry_api::*;
#[cfg(feature = "std")]
pub use self::registry_query::*;

#[cfg(not(feature = "std"))]
pub use self::embedded_query::*;
#[cfg(not(feature = "std"))]
pub use self::embedded_register::*;
#[cfg(not(feature = "std"))]
pub(crate) use self::embedded_store::*;

pub use self::json::*;

// -----------------------------------------------------------------------------
// Schema definitions
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointDefinition {
    pub id: DataEndpoint,
    pub name: &'static str,
    pub description: &'static str,
    pub link_local_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataTypeDefinition {
    pub id: DataType,
    pub name: &'static str,
    pub description: &'static str,
    pub element: MessageElement,
    pub endpoints: &'static [DataEndpoint],
    pub reliable: ReliableMode,
    pub priority: u8,
    pub e2e_encryption: E2eEncryptionPolicy,
}

#[cfg(not(feature = "std"))]
include!(concat!(env!("OUT_DIR"), "/embedded_schema.rs"));

#[derive(Debug, Clone)]
pub struct RuntimeSchemaSnapshot {
    pub endpoints: Vec<EndpointDefinition>,
    pub types: Vec<DataTypeDefinition>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedEndpointDefinition {
    pub id: DataEndpoint,
    pub name: String,
    pub description: String,
    pub link_local_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedDataTypeDefinition {
    pub id: DataType,
    pub name: String,
    pub description: String,
    pub element: MessageElement,
    pub endpoints: Vec<DataEndpoint>,
    pub reliable: ReliableMode,
    pub priority: u8,
    pub e2e_encryption: E2eEncryptionPolicy,
}

#[derive(Debug, Clone)]
pub struct OwnedRuntimeSchemaSnapshot {
    pub endpoints: Vec<OwnedEndpointDefinition>,
    pub types: Vec<OwnedDataTypeDefinition>,
}

// Schema catalogs are small, and embedded builds value flash more than the
// asymptotic speed of Rust's generic unstable sort. These concrete insertion
// sorts avoid pulling several independently monomorphized quicksort engines
// into constrained firmware images.
#[cfg(feature = "std")]
pub(crate) fn sort_owned_schema(snapshot: &mut OwnedRuntimeSchemaSnapshot) {
    for index in 1..snapshot.endpoints.len() {
        let mut cursor = index;
        while cursor > 0 && snapshot.endpoints[cursor - 1].id.0 > snapshot.endpoints[cursor].id.0 {
            snapshot.endpoints.swap(cursor - 1, cursor);
            cursor -= 1;
        }
    }
    for index in 1..snapshot.types.len() {
        let mut cursor = index;
        while cursor > 0 && snapshot.types[cursor - 1].id.0 > snapshot.types[cursor].id.0 {
            snapshot.types.swap(cursor - 1, cursor);
            cursor -= 1;
        }
    }
}

impl PartialEq<EndpointDefinition> for OwnedEndpointDefinition {
    fn eq(&self, other: &EndpointDefinition) -> bool {
        self.id == other.id
            && self.name == other.name
            && self.description == other.description
            && self.link_local_only == other.link_local_only
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaMergeDecision {
    Added,
    Unchanged,
    ReplacedLocal,
    KeptLocal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaMergeReport {
    pub endpoints_added: usize,
    pub endpoints_replaced: usize,
    pub endpoints_kept: usize,
    pub types_added: usize,
    pub types_replaced: usize,
    pub types_kept: usize,
}

impl SchemaMergeReport {
    #[inline]
    pub const fn changed(&self) -> bool {
        self.endpoints_added != 0
            || self.endpoints_replaced != 0
            || self.types_added != 0
            || self.types_replaced != 0
    }
}

#[cfg(all(test, feature = "std"))]
pub(crate) fn seed_test_schema() {
    static SEEDED: OnceLock<()> = OnceLock::new();
    SEEDED.get_or_init(|| {
        let _ = register_schema_json_str(include_str!("../telemetry_config.test.json"));
        let ipc = include_str!("../telemetry_config.ipc.test.json");
        let mut reg = registry().lock().expect("schema registry poisoned");
        let _ = register_schema_json_reader_into(&mut reg, ipc.as_bytes(), true, MAX_QUEUE_BUDGET);
    });
}

#[cfg(all(test, feature = "std"))]
mod memory_regression_tests;

#[cfg(all(test, feature = "std"))]
mod generic_schema_identity_tests;
