//! Schema rules shared by the hosted and embedded registries: generation
//! tracking, delivery metadata caching, byte costs, merge policy and fingerprints.

use super::*;

/// Schema generation: changes whenever the runtime schema may have changed.
/// Caches derived from schema lookups compare it before reusing a result.
static SCHEMA_GENERATION: AtomicU32 = AtomicU32::new(0);

/// Current schema generation. Read it *before* deriving anything from the
/// schema, and tag the derived value with it.
#[inline]
pub(crate) fn schema_generation() -> u32 {
    SCHEMA_GENERATION.load(Ordering::Acquire)
}

#[inline]
pub(super) fn bump_schema_generation() {
    SCHEMA_GENERATION.fetch_add(1, Ordering::AcqRel);
}

/// Policy outside the registry that schema-derived values depend on (the
/// urgent scheduling table) changed: advance the generation as a schema
/// change would.
pub(crate) fn note_derived_schema_change() {
    bump_schema_generation();
}

/// Scheduling only needs two small fields. Do not clone hosted metadata or
/// copy the entire embedded definition for every queue/reliability decision.
/// Look up current runtime definitions on every call; no stale schema cache.
pub(crate) fn message_delivery_meta(data_type: DataType) -> (ReliableMode, u8) {
    #[cfg(feature = "std")]
    {
        let meta = delivery_meta_cache::get(data_type);
        (meta.reliable, meta.priority)
    }
    #[cfg(not(feature = "std"))]
    {
        embedded_type_definition(data_type)
            .map(|def| (def.reliable, def.priority))
            .unwrap_or((ReliableMode::None, 0))
    }
}

/// Schema priority from which a type is a command: its frames never wait
/// in a delta batch, whatever `batch_bypass_priority` the application set
/// and whatever priority a single frame was sent with.
pub const COMMAND_SCHEMA_PRIORITY: u8 = 128;

/// Whether a type's schema keeps its frames out of delta batches: safety
/// traffic (an `Error`-class type or a type named `ABORT`) or a command
/// (schema priority at least [`COMMAND_SCHEMA_PRIORITY`], or a name ending
/// in `_COMMAND`). Applies whatever scheduling class the application set.
#[cfg(feature = "batch-delta")]
pub(crate) fn message_never_batches(data_type: DataType) -> bool {
    #[cfg(feature = "std")]
    {
        delivery_meta_cache::get(data_type).never_batch
    }
    #[cfg(not(feature = "std"))]
    {
        embedded_type_definition(data_type).is_some_and(|def| {
            schema_never_batches(def.element.message_type(), def.name, def.priority)
        })
    }
}

/// See [`message_never_batches`].
#[cfg_attr(not(feature = "batch-delta"), allow(dead_code))]
fn schema_never_batches(class: MessageClass, name: &str, priority: u8) -> bool {
    matches!(class, MessageClass::Error)
        || name == "ABORT"
        || priority >= COMMAND_SCHEMA_PRIORITY
        || name == "COMMAND"
        || name.ends_with("_COMMAND")
}

/// A type's end-to-end cryptography policy (`PreferOff` when unknown).
pub(crate) fn message_e2e_policy(data_type: DataType) -> E2eEncryptionPolicy {
    #[cfg(feature = "std")]
    {
        delivery_meta_cache::get(data_type).e2e_encryption
    }
    // The definition's field only: building the whole `MessageMeta` cost
    // about a hundred instructions on every received frame.
    #[cfg(not(feature = "std"))]
    {
        super::embedded_store::embedded_type_definition(data_type)
            .map_or(E2eEncryptionPolicy::PreferOff, |def| def.e2e_encryption)
    }
}

/// The per-frame scheduling fields of a type, cached per thread and schema
/// generation. A forwarded frame asks for them about ten times, and each
/// uncached answer locked the registry and scanned its type list.
#[cfg(feature = "std")]
mod delivery_meta_cache {
    use super::{
        DataType, E2eEncryptionPolicy, ReliableMode, registry, schema_generation,
        schema_never_batches,
    };
    use core::cell::Cell;

    #[derive(Clone, Copy)]
    pub(super) struct DeliveryMeta {
        pub(super) reliable: ReliableMode,
        pub(super) priority: u8,
        pub(super) e2e_encryption: E2eEncryptionPolicy,
        /// See [`super::message_never_batches`].
        #[cfg_attr(not(feature = "batch-delta"), allow(dead_code))]
        pub(super) never_batch: bool,
    }

    #[derive(Clone, Copy)]
    struct Slot {
        id: u32,
        generation: u32,
        meta: Option<DeliveryMeta>,
    }

    const SLOTS: usize = 16;
    const EMPTY: Slot = Slot {
        id: 0,
        generation: 0,
        meta: None,
    };

    std::thread_local! {
        static CACHE: Cell<[Slot; SLOTS]> = const { Cell::new([EMPTY; SLOTS]) };
    }

    pub(super) fn get(data_type: DataType) -> DeliveryMeta {
        #[cfg(test)]
        super::seed_test_schema();
        // Read before the registry: a change after this read retires the entry.
        let generation = schema_generation();
        let index = data_type.0 as usize % SLOTS;
        let cached = CACHE
            .try_with(|cache| {
                let slot = cache.get()[index];
                slot.meta
                    .filter(|_| slot.id == data_type.0 && slot.generation == generation)
            })
            .ok()
            .flatten();
        if let Some(meta) = cached {
            return meta;
        }
        let meta = registry()
            .lock()
            .expect("schema registry poisoned")
            .types
            .iter()
            .find(|(id, _)| *id == data_type)
            .map(|(_, meta)| DeliveryMeta {
                reliable: meta.reliable,
                priority: meta.priority,
                e2e_encryption: meta.e2e_encryption,
                never_batch: schema_never_batches(
                    meta.element.message_type(),
                    &meta.name,
                    meta.priority,
                ),
            })
            .unwrap_or(DeliveryMeta {
                reliable: ReliableMode::None,
                priority: 0,
                e2e_encryption: E2eEncryptionPolicy::PreferOff,
                never_batch: false,
            });
        let _ = CACHE.try_with(|cache| {
            let mut slots = cache.get();
            slots[index] = Slot {
                id: data_type.0,
                generation,
                meta: Some(meta),
            };
            cache.set(slots);
        });
        meta
    }
}

pub(super) fn hash_u8(h: u64, v: u8) -> u64 {
    hash_bytes(h, &[v])
}

pub(super) fn hash_u32(h: u64, v: u32) -> u64 {
    hash_bytes(h, &v.to_le_bytes())
}

fn hash_usize(h: u64, v: usize) -> u64 {
    hash_bytes(h, &(v as u64).to_le_bytes())
}

pub(super) fn hash_bytes(mut h: u64, bytes: &[u8]) -> u64 {
    const PRIME: u64 = 0x0000_0100_0000_01B3;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    h
}

pub(super) fn endpoint_fingerprint(def: &OwnedEndpointDefinition) -> u64 {
    let mut h = 0x4550_4445_4600_0001;
    h = hash_u32(h, def.id.0);
    h = hash_bytes(h, def.name.as_bytes());
    hash_u8(h, def.link_local_only as u8)
}

pub(super) fn type_fingerprint(def: &OwnedDataTypeDefinition) -> u64 {
    let mut h = 0x5459_4445_4600_0001;
    h = hash_u32(h, def.id.0);
    h = hash_bytes(h, def.name.as_bytes());
    h = hash_message_element(h, def.element);
    h = hash_u8(h, reliable_code(def.reliable));
    h = hash_u8(h, def.priority);
    h = hash_u8(h, e2e_encryption_policy_code(def.e2e_encryption));
    for ep in &def.endpoints {
        h = hash_u32(h, ep.0);
    }
    h
}

pub(super) fn hash_message_element(mut h: u64, element: MessageElement) -> u64 {
    match element {
        MessageElement::Static(count, data_type, class) => {
            h = hash_u8(h, 0);
            h = hash_usize(h, count);
            h = hash_u8(h, message_data_type_code(data_type));
            hash_u8(h, message_class_code(class))
        }
        MessageElement::Dynamic(data_type, class) => {
            h = hash_u8(h, 1);
            h = hash_u8(h, message_data_type_code(data_type));
            hash_u8(h, message_class_code(class))
        }
    }
}

pub(super) fn is_internal_endpoint(ep: DataEndpoint) -> bool {
    matches!(
        ep,
        DataEndpoint::TelemetryError | DataEndpoint::TimeSync | DataEndpoint::Discovery
    )
}

pub(super) fn is_internal_data_type(ty: DataType) -> bool {
    matches!(
        ty,
        DataType::TelemetryError
            | DataType::ReliableAck
            | DataType::ReliablePacketRequest
            | DataType::ReliablePartialAck
            | DataType::TimeSyncAnnounce
            | DataType::TimeSyncRequest
            | DataType::TimeSyncResponse
            | DataType::DiscoveryAnnounce
            | DataType::DiscoveryTimeSyncSources
            | DataType::DiscoveryTopology
            | DataType::DiscoverySchema
            | DataType::DiscoveryTopologyRequest
            | DataType::DiscoverySchemaRequest
            | DataType::ManagedVariableRequest
            | DataType::ManagedVariableValue
            | DataType::DiscoveryLeave
            | DataType::DiscoveryLinkCapabilities
            | DataType::DiscoveryAddress
            | DataType::P2pMessage
    )
}

pub(super) const fn endpoint_schema_byte_cost(name_len: usize, description_len: usize) -> usize {
    size_of::<(DataEndpoint, EndpointMeta)>()
        .saturating_add(name_len)
        .saturating_add(description_len)
}

pub(super) const fn type_schema_byte_cost(
    name_len: usize,
    description_len: usize,
    endpoint_count: usize,
) -> usize {
    size_of::<(DataType, MessageMeta)>()
        .saturating_add(name_len)
        .saturating_add(description_len)
        .saturating_add(endpoint_count.saturating_mul(size_of::<DataEndpoint>()))
}

pub fn owned_schema_byte_cost(snapshot: &OwnedRuntimeSchemaSnapshot) -> usize {
    snapshot
        .endpoints
        .iter()
        .map(|def| endpoint_schema_byte_cost(def.name.len(), def.description.len()))
        .sum::<usize>()
        .saturating_add(
            snapshot
                .types
                .iter()
                .map(|def| {
                    type_schema_byte_cost(
                        def.name.len(),
                        def.description.len(),
                        def.endpoints.len(),
                    )
                })
                .sum::<usize>(),
        )
}

pub(super) fn endpoint_def_equivalent(
    a: &OwnedEndpointDefinition,
    b: &OwnedEndpointDefinition,
) -> bool {
    a.id == b.id
        && a.name == b.name
        && (a.description == b.description || a.description.is_empty() || b.description.is_empty())
        && a.link_local_only == b.link_local_only
}

pub(super) fn type_def_equivalent(
    a: &OwnedDataTypeDefinition,
    b: &OwnedDataTypeDefinition,
) -> bool {
    a.id == b.id
        && a.name == b.name
        && (a.description == b.description || a.description.is_empty() || b.description.is_empty())
        && a.element == b.element
        && a.endpoints == b.endpoints
        && a.reliable == b.reliable
        && a.priority == b.priority
        && a.e2e_encryption == b.e2e_encryption
}

fn endpoint_winner(
    a: &OwnedEndpointDefinition,
    b: &OwnedEndpointDefinition,
) -> OwnedEndpointDefinition {
    let a_key = (endpoint_fingerprint(a), a.id.0, a.name.as_str());
    let b_key = (endpoint_fingerprint(b), b.id.0, b.name.as_str());
    if a_key <= b_key { a.clone() } else { b.clone() }
}

fn type_winner(
    a: &OwnedDataTypeDefinition,
    b: &OwnedDataTypeDefinition,
) -> OwnedDataTypeDefinition {
    let a_key = (type_fingerprint(a), a.id.0, a.name.as_str());
    let b_key = (type_fingerprint(b), b.id.0, b.name.as_str());
    if a_key <= b_key { a.clone() } else { b.clone() }
}

// Compatible partial catalogs contribute destinations rather than choosing
// one node's incomplete list. Wire layouts/reliability remain a single
// deterministic definition when incompatible declarations conflict.
fn endpoint_placeholder(id: DataEndpoint, name: &str) -> bool {
    name.strip_prefix("ENDPOINT_")
        .and_then(|suffix| suffix.parse::<u32>().ok())
        == Some(id.0)
}
pub(super) fn endpoint_identity_conflicts(
    a: DataEndpoint,
    a_name: &str,
    b: DataEndpoint,
    b_name: &str,
) -> bool {
    if a == b {
        a_name != b_name && !endpoint_placeholder(a, a_name) && !endpoint_placeholder(b, b_name)
    } else {
        a_name == b_name
    }
}

pub(super) fn merge_endpoint_metadata(
    a: &OwnedEndpointDefinition,
    b: &OwnedEndpointDefinition,
) -> OwnedEndpointDefinition {
    if is_internal_endpoint(a.id) {
        return a.clone();
    }
    if a.id == b.id && a.name != b.name {
        if endpoint_placeholder(a.id, &a.name) && !endpoint_placeholder(b.id, &b.name) {
            return b.clone();
        }
        if endpoint_placeholder(b.id, &b.name) && !endpoint_placeholder(a.id, &a.name) {
            return a.clone();
        }
    }
    if a.id != b.id || a.name != b.name {
        return endpoint_winner(a, b);
    }
    let mut merged = a.clone();
    merged.link_local_only |= b.link_local_only;
    merged
}
pub(super) fn merge_type_metadata(
    a: &OwnedDataTypeDefinition,
    b: &OwnedDataTypeDefinition,
) -> OwnedDataTypeDefinition {
    if is_internal_data_type(a.id) {
        return a.clone();
    }
    if a.id != b.id
        || a.name != b.name
        || a.element != b.element
        || a.reliable != b.reliable
        || a.e2e_encryption != b.e2e_encryption
    {
        return type_winner(a, b);
    }
    let mut merged = a.clone();
    for endpoint in &b.endpoints {
        if !merged.endpoints.contains(endpoint) {
            merged.endpoints.push(*endpoint);
        }
    }
    for index in 1..merged.endpoints.len() {
        let mut cursor = index;
        while cursor > 0 && merged.endpoints[cursor - 1] > merged.endpoints[cursor] {
            merged.endpoints.swap(cursor - 1, cursor);
            cursor -= 1;
        }
    }
    merged.endpoints.dedup();
    merged.priority = merged.priority.max(b.priority);
    merged
}

pub(super) fn validate_schema_identities(
    snapshot: &OwnedRuntimeSchemaSnapshot,
    allow_identical_wire_repeats: bool,
) -> TelemetryResult<()> {
    for (index, def) in snapshot.endpoints.iter().enumerate() {
        schema_identity::resolve_endpoint(&def.name, Some(def.id.0))
            .map_err(|_| TelemetryError::BadArg)?;
        if snapshot.endpoints[..index].iter().any(|other| {
            (other.id == def.id || other.name == def.name)
                && (!allow_identical_wire_repeats || other != def)
        }) {
            return Err(TelemetryError::BadArg);
        }
    }
    for (index, def) in snapshot.types.iter().enumerate() {
        schema_identity::resolve_type(&def.name, Some(def.id.0))
            .map_err(|_| TelemetryError::BadArg)?;
        if snapshot.types[..index].iter().any(|other| {
            (other.id == def.id || other.name == def.name)
                && (!allow_identical_wire_repeats || other != def)
        }) {
            return Err(TelemetryError::BadArg);
        }
    }
    Ok(())
}
