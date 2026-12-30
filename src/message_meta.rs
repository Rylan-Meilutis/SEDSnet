//! Message metadata: element counts, data types, sizes and scheduling classes.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct EndpointMeta {
    /// Static name of the endpoint
    #[cfg(feature = "std")]
    pub(super) name: Arc<str>,
    #[cfg(not(feature = "std"))]
    pub(super) name: &'static str,
    /// Human-readable description used by schema lookup APIs.
    #[cfg(feature = "std")]
    pub(super) description: Arc<str>,
    #[cfg(not(feature = "std"))]
    pub(super) description: &'static str,
    /// Restrict remote forwarding to link-local/software-bus sides only.
    pub(super) link_local_only: bool,
}

impl EndpointMeta {
    #[cfg(feature = "std")]
    pub(crate) fn name_ref(&self) -> &str {
        self.name.as_ref()
    }

    #[cfg(not(feature = "std"))]
    pub(crate) fn name_ref(&self) -> &str {
        self.name
    }

    #[cfg(feature = "std")]
    pub(crate) fn description_ref(&self) -> &str {
        self.description.as_ref()
    }

    #[cfg(not(feature = "std"))]
    pub(crate) fn description_ref(&self) -> &str {
        self.description
    }

    /// Return a stable string representation used in logs and in
    /// `Packet::to_string()` output.
    ///
    /// This should remain stable over time for compatibility with tests and
    /// external tooling.
    #[cfg(feature = "std")]
    pub fn as_str(&self) -> Arc<str> {
        self.name.clone()
    }

    #[cfg(not(feature = "std"))]
    pub fn as_str(&self) -> &'static str {
        self.name
    }

    /// Return the human-readable endpoint description.
    #[inline]
    #[cfg(feature = "std")]
    pub fn description(&self) -> Arc<str> {
        self.description.clone()
    }

    #[cfg(not(feature = "std"))]
    pub fn description(&self) -> &'static str {
        self.description
    }

    /// Return whether this endpoint is restricted to link-local/software-bus sides.
    #[inline]
    pub fn is_link_local_only(&self) -> bool {
        self.link_local_only
    }
}

impl DataEndpoint {
    /// Return a stable string representation used in logs and in
    /// `Packet::to_string()` output.
    ///
    /// This should remain stable over time for compatibility with tests and
    /// external tooling.
    #[cfg(feature = "std")]
    pub fn as_str(&self) -> Arc<str> {
        get_endpoint_meta(*self).name
    }

    #[cfg(not(feature = "std"))]
    pub fn as_str(&self) -> &'static str {
        get_endpoint_meta(*self).name
    }

    /// Return the human-readable endpoint description.
    #[cfg(feature = "std")]
    pub fn description(&self) -> Arc<str> {
        get_endpoint_meta(*self).description
    }

    #[cfg(not(feature = "std"))]
    pub fn description(&self) -> &'static str {
        get_endpoint_meta(*self).description
    }

    /// Return whether this endpoint is restricted to link-local/software-bus sides.
    #[inline]
    pub fn is_link_local_only(&self) -> bool {
        get_endpoint_meta(*self).link_local_only
    }
}

/// Describes how many elements are present for a given message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum MessageElement {
    /// Fixed number of elements.
    ///
    /// (count, MessageDataType, MessageClass)
    Static(usize, MessageDataType, MessageClass),
    /// Variable number of elements (payload size can vary).
    ///
    /// (MessageDataType, MessageClass)
    Dynamic(MessageDataType, MessageClass),
}

impl MessageElement {
    /// Get the `MessageDataType` for this element count.
    #[inline]
    pub const fn data_type(&self) -> MessageDataType {
        match self {
            MessageElement::Static(_, dt, _) => *dt,
            MessageElement::Dynamic(dt, _) => *dt,
        }
    }

    /// Get the `MessageType` for this element count.
    #[inline]
    pub const fn message_type(&self) -> MessageClass {
        match self {
            MessageElement::Static(_, _, mt) => *mt,
            MessageElement::Dynamic(_, mt) => *mt,
        }
    }
}

/// Reliable delivery mode for a data type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum ReliableMode {
    /// No reliable delivery/acknowledgement on the wire.
    #[cfg_attr(feature = "serde", serde(rename = "Off"))]
    None,
    /// Reliable delivery with strict ordering.
    Ordered,
    /// Reliable delivery without ordering guarantees.
    Unordered,
}

/// End-to-end cryptography preference for a data type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum E2eEncryptionPolicy {
    /// Send unencrypted unless a router-level policy forces cryptography.
    PreferOff,
    /// Encrypt when the local router supports E2E cryptography, but allow plaintext fallback.
    PreferOn,
    /// Require E2E cryptography support before sending or locally consuming this type.
    RequireOn,
}

/// Static metadata for a message type: element count and valid endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct MessageMeta {
    #[cfg(feature = "std")]
    pub(super) name: Arc<str>,
    #[cfg(not(feature = "std"))]
    pub(super) name: &'static str,
    /// Human-readable description used by schema lookup APIs.
    #[cfg(feature = "std")]
    pub(super) description: Arc<str>,
    #[cfg(not(feature = "std"))]
    pub(super) description: &'static str,
    /// How many elements are present (fixed vs dynamic).
    pub(super) element: MessageElement,
    /// Allowed endpoints for this message type.
    #[cfg(feature = "std")]
    pub(super) endpoints: Arc<[DataEndpoint]>,
    #[cfg(not(feature = "std"))]
    pub(super) endpoints: &'static [DataEndpoint],
    /// Reliable delivery mode for this type.
    pub(super) reliable: ReliableMode,
    /// Queue priority for this type. Higher values are serviced first.
    pub(super) priority: u8,
    /// End-to-end cryptography policy for this type.
    pub(super) e2e_encryption: E2eEncryptionPolicy,
}

impl MessageMeta {
    pub(crate) fn endpoints_owned(&self) -> Arc<[DataEndpoint]> {
        #[cfg(feature = "std")]
        {
            self.endpoints.clone()
        }
        #[cfg(not(feature = "std"))]
        {
            Arc::from(self.endpoints)
        }
    }

    #[cfg(feature = "std")]
    pub(crate) fn name_ref(&self) -> &str {
        self.name.as_ref()
    }

    #[cfg(not(feature = "std"))]
    pub(crate) fn name_ref(&self) -> &str {
        self.name
    }

    #[cfg(feature = "std")]
    pub(crate) fn description_ref(&self) -> &str {
        self.description.as_ref()
    }

    #[cfg(not(feature = "std"))]
    pub(crate) fn description_ref(&self) -> &str {
        self.description
    }

    #[cfg(feature = "std")]
    pub(crate) fn endpoints_ref(&self) -> &[DataEndpoint] {
        self.endpoints.as_ref()
    }

    #[cfg(not(feature = "std"))]
    pub(crate) fn endpoints_ref(&self) -> &[DataEndpoint] {
        self.endpoints
    }
}

impl DataType {
    /// Get the string representation of the DataType
    #[cfg(feature = "std")]
    pub fn as_str(&self) -> Arc<str> {
        get_message_meta(*self).name
    }

    #[cfg(not(feature = "std"))]
    pub fn as_str(&self) -> &'static str {
        get_message_meta(*self).name
    }

    /// Return the human-readable data type description.
    #[cfg(feature = "std")]
    pub fn description(&self) -> Arc<str> {
        get_message_meta(*self).description
    }

    #[cfg(not(feature = "std"))]
    pub fn description(&self) -> &'static str {
        get_message_meta(*self).description
    }
}
/// Lookup `MessageMeta` for a given [`DataType`] using the generated config.
/// # Arguments
/// - `ty`: Logical data type to query.
/// # Returns
/// - `MessageMeta` struct with element count and allowed endpoints.
#[inline]
pub fn message_meta(ty: DataType) -> MessageMeta {
    get_message_meta(ty)
}

/// Return whether the given [`DataType`] is configured for reliable delivery.
#[inline]
pub fn is_reliable_type(ty: DataType) -> bool {
    !matches!(reliable_mode(ty), ReliableMode::None)
}

/// Return the reliable delivery mode for the given [`DataType`].
#[inline]
pub fn reliable_mode(ty: DataType) -> ReliableMode {
    config::message_delivery_meta(ty).0
}

/// Return the queue priority for the given [`DataType`].
#[inline]
pub fn message_priority(ty: DataType) -> u8 {
    config::message_delivery_meta(ty).1
}

/// Types an application has placed above SEDSnet's own network control
/// (signed scheduling priority < 0), e.g. an emergency stop. Stored as `type id + 1`;
/// local scheduling policy only: it is not part of the schema identity and
/// never travels on the wire, so old and new nodes interoperate.
static URGENT_TYPES: [core::sync::atomic::AtomicU32; 8] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 8];

/// Sets a type's signed scheduling class.
///
/// SEDSnet schedules in three bands:
/// - `class < 0`: urgent safety traffic (declared by the application), served before
///   everything except reliable-delivery control, which must stay first so
///   full queues can drain;
/// - `0`: SEDSnet network control (discovery, time sync, schema, managed
///   variables) -- the application cannot place its own types here;
/// - `class > 0` (the default for every application type): ordinary data in
///   its schema priority order.
///
/// Returns `false` when the urgent table (8 types) is full.
pub fn set_type_scheduling_class(ty: DataType, class: i8) -> bool {
    use core::sync::atomic::Ordering;
    let key = ty.0.wrapping_add(1);
    if class >= 0 {
        let mut changed = false;
        for slot in &URGENT_TYPES {
            changed |= slot
                .compare_exchange(key, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok();
        }
        if changed {
            // Scheduling priorities derive from this table: retire caches.
            config::note_derived_schema_change();
        }
        return true;
    }
    if type_is_urgent(ty) {
        return true;
    }
    // Sequentially consistent (declarations run at start-up, never on the
    // hot path): two callers that declare the same type at once may both
    // take a slot. Each then removes any copy above the lowest one it sees.
    // In the single total order one of them scans after both inserts, so
    // exactly one copy (the lowest) remains.
    let Some(at) = URGENT_TYPES.iter().position(|slot| {
        slot.compare_exchange(0, key, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }) else {
        return false;
    };
    let mut lowest = at;
    for (i, slot) in URGENT_TYPES.iter().enumerate() {
        if i == lowest || slot.load(Ordering::SeqCst) != key {
            continue;
        }
        let higher = i.max(lowest);
        lowest = i.min(lowest);
        let _ = URGENT_TYPES[higher].compare_exchange(key, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
    config::note_derived_schema_change();
    true
}

/// `true` when the application placed `ty` in the urgent band.
#[inline]
pub fn type_is_urgent(ty: DataType) -> bool {
    let key = ty.0.wrapping_add(1);
    URGENT_TYPES
        .iter()
        .any(|slot| slot.load(core::sync::atomic::Ordering::Relaxed) == key)
}

/// Internal scheduling value of SEDSnet network control (signed class 0).
pub const NETWORK_CONTROL_PRIORITY: u8 = 254;

/// Priority used by the router/relay schedulers (higher is served first).
///
/// - 255: reliable-delivery control (acks must release full queues), route
///   establishment (discovery announce/topology/address) and the urgent types
///   the application set with [`set_type_scheduling_class`];
/// - 254: the rest of SEDSnet network control: time sync, schema transfer and
///   managed variables;
/// - 0..=253: application data in schema priority order.
#[inline]
pub fn transport_priority(ty: DataType) -> u8 {
    match ty {
        DataType::ReliableAck | DataType::ReliablePartialAck | DataType::ReliablePacketRequest => {
            255
        }
        // Route establishment stays in the top band: bootstrap, reclaim and
        // relay admission depend on it (a usable route precedes every service).
        DataType::DiscoveryAnnounce
        | DataType::DiscoveryTimeSyncSources
        | DataType::DiscoveryTopology
        | DataType::DiscoveryTopologyRequest
        | DataType::DiscoveryLeave
        | DataType::DiscoveryLinkCapabilities
        | DataType::DiscoveryAddress => 255,
        DataType::DiscoverySchema
        | DataType::DiscoverySchemaRequest
        | DataType::ManagedVariableRequest
        | DataType::ManagedVariableValue
        | DataType::TimeSyncAnnounce
        | DataType::TimeSyncRequest
        | DataType::TimeSyncResponse => NETWORK_CONTROL_PRIORITY,
        _ if type_is_urgent(ty) => 255,
        _ => message_priority(ty).min(253),
    }
}

/// Small frozen byte controls retain their delivery class across relays that
/// are not local readers. Ordinary telemetry keeps its schema priority.
#[inline]
pub(crate) fn small_frozen_control(
    ty: DataType,
    owners: usize,
    shape: Option<MessageElement>,
) -> bool {
    if !(1..=3).contains(&owners) {
        return false;
    }
    config::try_get_message_meta(ty).is_some_and(|meta| {
        matches!(
            meta.element,
            MessageElement::Static(0..=16, MessageDataType::UInt8, _)
        ) && matches!(
            shape,
            None | Some(MessageElement::Static(0..=16, MessageDataType::UInt8, _))
        )
    })
}

// Internal scheduler name emphasizes where this priority is applied.
#[inline]
pub(crate) fn scheduler_priority(ty: DataType) -> u8 {
    transport_priority(ty)
}

/// Return the end-to-end cryptography policy for a data type.
#[inline]
pub fn message_e2e_encryption_policy(ty: DataType) -> E2eEncryptionPolicy {
    config::message_e2e_policy(ty)
}

// ---- Convenience multiplication helpers ----

impl Mul<MessageElement> for usize {
    type Output = usize;

    #[inline]
    fn mul(self, rhs: MessageElement) -> usize {
        self * rhs.into()
    }
}

impl Mul<usize> for MessageElement {
    type Output = usize;

    #[inline]
    fn mul(self, rhs: usize) -> usize {
        self.into() * rhs
    }
}

impl MessageElement {
    /// Convert the element count to a `usize`.
    ///
    /// - `Static(n)` → `n`
    /// - `Dynamic`   → `0` (caller must handle dynamic sizing separately)
    #[inline]
    pub(super) fn into(self) -> usize {
        match self {
            MessageElement::Static(a, _, _) => a,
            _ => 0,
        }
    }
}

/// Return the total payload size (in bytes) required for a given `DataType`
/// under the *static* schema.
///
/// This is `element_size * element_count`. For dynamic types, the
/// configuration ensures we only call this where it makes sense.
/// # Arguments
/// - `ty`: Logical data type to query.
/// # Returns
/// - Total static payload size in bytes.
#[inline]
pub fn get_needed_message_size(ty: DataType) -> usize {
    let element = get_message_meta(ty).element;
    data_type_size(element.data_type()) * element
}

/// Return the logical "info" type (Info/Error) for a given `DataType`.
/// # Arguments
/// - `ty`: Logical data type to query.
/// # Returns
/// - `MessageType` enum value.
#[inline]
pub fn get_info_type(ty: DataType) -> MessageClass {
    get_message_meta(ty).element.message_type()
}

/// Return the *element* data type (e.g., `Float32`, `Int16`, `String`) for a
/// given `DataType`.
/// # Arguments
/// - `ty`: Logical data type to query.
/// # Returns
/// - `MessageDataType` enum value.
#[inline]
pub fn get_data_type(ty: DataType) -> MessageDataType {
    get_message_meta(ty).element.data_type()
}

/// Return the message name for a given `DataType`.
/// # Arguments
/// - `ty`: Logical data type to query.
/// # Returns
/// - Static string name of the message type.
#[inline]
#[cfg(feature = "std")]
pub fn get_message_name(ty: DataType) -> Arc<str> {
    get_message_meta(ty).name
}

#[cfg(not(feature = "std"))]
pub fn get_message_name(ty: DataType) -> &'static str {
    get_message_meta(ty).name
}

/// Return the default endpoints for a given `DataType`.
/// # Arguments
/// - `ty`: Logical data type to query.
/// # Returns
/// - Slice of allowed `DataEndpoint` values.
#[inline]
#[cfg(feature = "std")]
pub fn endpoints_from_datatype(ty: DataType) -> Arc<[DataEndpoint]> {
    get_message_meta(ty).endpoints
}

#[cfg(not(feature = "std"))]
pub fn endpoints_from_datatype(ty: DataType) -> &'static [DataEndpoint] {
    get_message_meta(ty).endpoints
}

/// Primitive element type used by a message.
///
/// This is the underlying "slot" type, not the high-level `DataType`
/// (which is the logical schema type).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum MessageDataType {
    Float64,
    Float32,
    UInt8,
    UInt16,
    UInt32,
    UInt64,
    UInt128,
    Int8,
    Int16,
    Int32,
    Int64,
    Int128,
    Bool,
    String,
    Binary,
    NoData,
}

/// Size in bytes of a single element for the given [`MessageDataType`].
///
/// For `String` / `Hex`, this returns the fixed maximum static length
/// configured by the schema (`MAX_STATIC_STRING_LENGTH`, `MAX_STATIC_HEX_LENGTH`).
/// # Arguments
/// - `dt`: Logical data type to query.
/// # Returns
/// - Size in bytes of a single element of that type.
#[inline]
pub fn data_type_size(dt: MessageDataType) -> usize {
    match dt {
        MessageDataType::Float64 => size_of::<f64>(),
        MessageDataType::Float32 => size_of::<f32>(),
        MessageDataType::UInt8 => size_of::<u8>(),
        MessageDataType::UInt16 => size_of::<u16>(),
        MessageDataType::UInt32 => size_of::<u32>(),
        MessageDataType::UInt64 => size_of::<u64>(),
        MessageDataType::UInt128 => size_of::<u128>(),
        MessageDataType::Int8 => size_of::<i8>(),
        MessageDataType::Int16 => size_of::<i16>(),
        MessageDataType::Int32 => size_of::<i32>(),
        MessageDataType::Int64 => size_of::<i64>(),
        MessageDataType::Int128 => size_of::<i128>(),
        MessageDataType::Bool => size_of::<bool>(),
        MessageDataType::String => runtime_static_string_length(),
        MessageDataType::Binary => runtime_static_hex_length(),
        MessageDataType::NoData => 0,
    }
}

/// High-level classification of message kind.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum MessageClass {
    /// Informational telemetry.
    Data,
    /// Error / fault telemetry.
    Error,
    /// Warning telemetry.
    Warning,
}

#[cfg(all(test, feature = "std"))]
mod urgent_table_tests {
    use super::*;

    /// Threads that declare the same type at once leave one copy in the
    /// urgent table, so undeclaring it frees exactly one slot.
    #[test]
    fn racing_declarations_of_one_type_leave_one_slot() {
        let key = 0xFFFF_FF00u32;
        let ty = DataType(key - 1);
        for _ in 0..200 {
            let barrier = std::sync::Barrier::new(4);
            let declared: std::vec::Vec<bool> = std::thread::scope(|s| {
                let handles: std::vec::Vec<_> = (0..4)
                    .map(|_| {
                        s.spawn(|| {
                            barrier.wait();
                            set_type_scheduling_class(ty, -1)
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let copies = URGENT_TYPES
                .iter()
                .filter(|slot| slot.load(core::sync::atomic::Ordering::SeqCst) == key)
                .count();
            if declared.iter().any(|&ok| ok) {
                assert_eq!(copies, 1, "one copy per declared type");
            } else {
                assert_eq!(copies, 0);
            }
            assert!(set_type_scheduling_class(ty, 1));
        }
    }
}
