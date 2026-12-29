//! no_std registration entry points and the compiled built-in catalog.

use super::*;

#[cfg(not(feature = "std"))]
pub fn register_endpoint(name: &str, link_local_only: bool) -> TelemetryResult<DataEndpoint> {
    register_endpoint_with_description(name, "", link_local_only)
}

#[cfg(not(feature = "std"))]
pub fn register_data_type(
    name: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_with_description(name, "", element, endpoints, reliable, priority)
}

#[cfg(not(feature = "std"))]
pub fn register_data_type_with_description(
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_with_description_and_e2e_encryption(
        name,
        description,
        element,
        endpoints,
        reliable,
        priority,
        E2eEncryptionPolicy::PreferOff,
    )
}

#[cfg(not(feature = "std"))]
pub fn register_data_type_id(
    id: DataType,
    name: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_id_with_description(id, name, "", element, endpoints, reliable, priority)
}

#[cfg(not(feature = "std"))]
pub fn register_data_type_id_with_description(
    id: DataType,
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_id_with_description_and_e2e_encryption(
        id,
        name,
        description,
        element,
        endpoints,
        reliable,
        priority,
        E2eEncryptionPolicy::PreferOff,
    )
}

#[cfg(not(feature = "std"))]
pub fn register_endpoint_with_description(
    name: &str,
    description: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    register_endpoint_id_with_description(
        DataEndpoint(schema_identity::endpoint_id(name)),
        name,
        description,
        link_local_only,
    )
}
#[cfg(not(feature = "std"))]
pub fn register_endpoint_id(
    id: DataEndpoint,
    name: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    register_endpoint_id_with_description(id, name, "", link_local_only)
}
#[cfg(not(feature = "std"))]
pub fn register_endpoint_definition(def: EndpointDefinition) -> TelemetryResult<()> {
    register_endpoint_id_with_description(def.id, def.name, def.description, def.link_local_only)
        .map(|_| ())
}
#[cfg(not(feature = "std"))]
pub fn register_endpoint_id_with_description(
    id: DataEndpoint,
    name: &str,
    description: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    schema_identity::resolve_endpoint(name, Some(id.0)).map_err(|_| TelemetryError::BadArg)?;
    let def = OwnedEndpointDefinition {
        id,
        name: name.into(),
        description: description.into(),
        link_local_only,
    };
    unsafe { telemetry_lock() };
    let result = (|| {
        if let Some(existing) = endpoint_definition(id) {
            return if existing == def {
                Ok(id)
            } else {
                Err(TelemetryError::BadArg)
            };
        }
        if embedded_endpoint_name_exists(name) {
            return Err(TelemetryError::BadArg);
        }
        let cost = embedded_endpoint_allocation_cost(&def);
        if schema_bytes_used().saturating_add(cost) > MAX_QUEUE_BUDGET {
            return Err(TelemetryError::PacketTooLarge(
                "Schema exceeds maximum shared queue budget",
            ));
        }
        crate::memory_admission::check(cost.saturating_add(512), cost)?;
        push_embedded_endpoint(def);
        EMBEDDED_SCHEMA_OWNED_BYTES.fetch_add(cost, Ordering::Relaxed);
        Ok(id)
    })();
    unsafe { telemetry_unlock() };
    result
}
#[cfg(not(feature = "std"))]
pub fn ensure_endpoint_id(
    id: DataEndpoint,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    if endpoint_exists(id) {
        Ok(id)
    } else {
        register_endpoint_id(id, &alloc::format!("ENDPOINT_{}", id.0), link_local_only)
    }
}
#[cfg(not(feature = "std"))]
#[allow(clippy::too_many_arguments)]
pub fn register_data_type_with_description_and_e2e_encryption(
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
    e2e_encryption: E2eEncryptionPolicy,
) -> TelemetryResult<DataType> {
    register_data_type_id_with_description_and_e2e_encryption(
        DataType(schema_identity::type_id(name)),
        name,
        description,
        element,
        endpoints,
        reliable,
        priority,
        e2e_encryption,
    )
}
#[cfg(not(feature = "std"))]
pub fn register_data_type_definition(def: DataTypeDefinition) -> TelemetryResult<()> {
    register_data_type_id_with_description_and_e2e_encryption(
        def.id,
        def.name,
        def.description,
        def.element,
        def.endpoints,
        def.reliable,
        def.priority,
        def.e2e_encryption,
    )
    .map(|_| ())
}
#[cfg(not(feature = "std"))]
pub fn set_data_type_e2e_encryption_policy(
    _ty: DataType,
    _policy: E2eEncryptionPolicy,
) -> TelemetryResult<()> {
    Err(TelemetryError::BadArg)
}
#[cfg(not(feature = "std"))]
#[allow(clippy::too_many_arguments)]
pub fn register_data_type_id_with_description_and_e2e_encryption(
    id: DataType,
    name: &str,
    description: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
    e2e_encryption: E2eEncryptionPolicy,
) -> TelemetryResult<DataType> {
    schema_identity::resolve_type(name, Some(id.0)).map_err(|_| TelemetryError::BadArg)?;
    #[cfg(not(feature = "cryptography"))]
    if e2e_encryption == E2eEncryptionPolicy::RequireOn {
        super::warn_sealed_only_without_cryptography();
    }
    let def = OwnedDataTypeDefinition {
        id,
        name: name.into(),
        description: description.into(),
        element,
        endpoints: endpoints.to_vec(),
        reliable,
        priority,
        e2e_encryption,
    };
    unsafe { telemetry_lock() };
    let result = (|| {
        if let Some(existing) = data_type_definition(id) {
            return if existing == def {
                Ok(id)
            } else {
                Err(TelemetryError::BadArg)
            };
        }
        if embedded_type_name_exists(name) {
            return Err(TelemetryError::BadArg);
        }
        let cost = embedded_type_allocation_cost(&def);
        if schema_bytes_used().saturating_add(cost) > MAX_QUEUE_BUDGET {
            return Err(TelemetryError::PacketTooLarge(
                "Schema exceeds maximum shared queue budget",
            ));
        }
        crate::memory_admission::check(cost.saturating_add(512), cost)?;
        push_embedded_type(def);
        EMBEDDED_SCHEMA_OWNED_BYTES.fetch_add(cost, Ordering::Relaxed);
        Ok(id)
    })();
    unsafe { telemetry_unlock() };
    result
}

#[cfg(not(feature = "std"))]
pub(super) const EMBEDDED_BUILTIN_ENDPOINTS: &[EndpointDefinition] = &[
    EndpointDefinition {
        id: DataEndpoint::TelemetryError,
        name: "SEDSNET_ERROR",
        description: "",
        link_local_only: false,
    },
    EndpointDefinition {
        id: DataEndpoint::TimeSync,
        name: "SEDSNET_TIME_SYNC",
        description: "",
        link_local_only: false,
    },
    EndpointDefinition {
        id: DataEndpoint::Discovery,
        name: "SEDSNET_DISCOVERY",
        description: "",
        link_local_only: false,
    },
];

#[cfg(not(feature = "std"))]
pub(super) fn embedded_static_endpoints() -> Vec<EndpointDefinition> {
    let mut endpoints = EMBEDDED_BUILTIN_ENDPOINTS.to_vec();
    endpoints.extend_from_slice(EMBEDDED_SCHEMA_ENDPOINTS);
    endpoints
}

#[cfg(not(feature = "std"))]
pub(super) const EMBEDDED_BUILTIN_TYPES: &[DataTypeDefinition] = &[
    DataTypeDefinition {
        id: DataType::TelemetryError,
        name: "SEDSNET_ERROR",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::String, MessageClass::Error),
        endpoints: &[DataEndpoint::TelemetryError],
        reliable: ReliableMode::None,
        priority: 255,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::ReliableAck,
        name: "SEDSNET_RELIABLE_ACK",
        description: "",
        element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
        endpoints: &[DataEndpoint::TelemetryError],
        reliable: ReliableMode::None,
        priority: 250,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::ReliablePacketRequest,
        name: "SEDSNET_RELIABLE_PACKET_REQUEST",
        description: "",
        element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
        endpoints: &[DataEndpoint::TelemetryError],
        reliable: ReliableMode::None,
        priority: 250,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::ReliablePartialAck,
        name: "SEDSNET_RELIABLE_PARTIAL_ACK",
        description: "",
        element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
        endpoints: &[DataEndpoint::TelemetryError],
        reliable: ReliableMode::None,
        priority: 250,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::TimeSyncAnnounce,
        name: "SEDSNET_TIME_SYNC_ANNOUNCE",
        description: "",
        element: MessageElement::Static(2, MessageDataType::UInt64, MessageClass::Data),
        endpoints: &[DataEndpoint::TimeSync],
        reliable: ReliableMode::None,
        priority: 245,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::TimeSyncRequest,
        name: "SEDSNET_TIME_SYNC_REQUEST",
        description: "",
        element: MessageElement::Static(2, MessageDataType::UInt64, MessageClass::Data),
        endpoints: &[DataEndpoint::TimeSync],
        reliable: ReliableMode::None,
        priority: 245,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::TimeSyncResponse,
        name: "SEDSNET_TIME_SYNC_RESPONSE",
        description: "",
        element: MessageElement::Static(4, MessageDataType::UInt64, MessageClass::Data),
        endpoints: &[DataEndpoint::TimeSync],
        reliable: ReliableMode::None,
        priority: 245,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryAnnounce,
        name: "SEDSNET_DISCOVERY_ANNOUNCE",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt32, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::None,
        priority: 240,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryTimeSyncSources,
        name: "SEDSNET_DISCOVERY_TIMESYNC_SOURCES",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::None,
        priority: 240,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryTopology,
        name: "SEDSNET_DISCOVERY_TOPOLOGY",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 240,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoverySchema,
        name: "SEDSNET_DISCOVERY_SCHEMA",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 241,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryTopologyRequest,
        name: "SEDSNET_DISCOVERY_TOPOLOGY_REQUEST",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 242,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoverySchemaRequest,
        name: "SEDSNET_DISCOVERY_SCHEMA_REQUEST",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 242,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::ManagedVariableRequest,
        name: "SEDSNET_MANAGED_VARIABLE_REQUEST",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 243,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::ManagedVariableValue,
        name: "SEDSNET_MANAGED_VARIABLE_VALUE",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 243,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryLeave,
        name: "SEDSNET_DISCOVERY_LEAVE",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::None,
        priority: 244,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryLinkCapabilities,
        name: "SEDSNET_DISCOVERY_LINK_CAPABILITIES",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::None,
        priority: 240,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::DiscoveryAddress,
        name: "SEDSNET_DISCOVERY_ADDRESS",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 244,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
    DataTypeDefinition {
        id: DataType::P2pMessage,
        name: "SEDSNET_P2P_MESSAGE",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        endpoints: &[DataEndpoint::Discovery],
        reliable: ReliableMode::Ordered,
        priority: 246,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    },
];

#[cfg(not(feature = "std"))]
pub(super) fn embedded_static_data_types() -> Vec<DataTypeDefinition> {
    let mut types = EMBEDDED_BUILTIN_TYPES.to_vec();
    types.extend_from_slice(EMBEDDED_SCHEMA_TYPES);
    types
}

#[cfg(not(feature = "std"))]
pub(super) struct EmbeddedEndpointNode {
    pub(super) def: EndpointDefinition,
    pub(super) next: *mut EmbeddedEndpointNode,
}

#[cfg(not(feature = "std"))]
pub(super) struct EmbeddedTypeNode {
    pub(super) def: DataTypeDefinition,
    pub(super) next: *mut EmbeddedTypeNode,
}

// Learned definitions are immutable append-only nodes. Readers never lock and
// normal packet metadata lookup never allocates. Superseded definitions remain
// accounted against the schema budget, which makes both memory use and update
// count bounded even under repeated conflicting advertisements.
#[cfg(not(feature = "std"))]
pub(super) static EMBEDDED_ENDPOINT_HEAD: AtomicPtr<EmbeddedEndpointNode> =
    AtomicPtr::new(core::ptr::null_mut());
#[cfg(not(feature = "std"))]
pub(super) static EMBEDDED_TYPE_HEAD: AtomicPtr<EmbeddedTypeNode> =
    AtomicPtr::new(core::ptr::null_mut());
#[cfg(not(feature = "std"))]
pub(super) static EMBEDDED_SCHEMA_OWNED_BYTES: AtomicUsize = AtomicUsize::new(0);
