//! Hosted (std) schema registry storage.

use super::*;

#[cfg(feature = "std")]
#[derive(Debug, Clone)]
pub(super) struct Registry {
    pub(super) endpoints: Vec<(DataEndpoint, EndpointMeta)>,
    pub(super) types: Vec<(DataType, MessageMeta)>,
    pub(super) next_endpoint_id: u32,
    pub(super) next_type_id: u32,
}

#[cfg(feature = "std")]
impl Registry {
    pub(super) fn new() -> Self {
        let mut reg = Self {
            endpoints: Vec::new(),
            types: Vec::new(),
            next_endpoint_id: 0,
            next_type_id: 0,
        };
        reg.register_endpoint_definition(EndpointDefinition {
            id: DataEndpoint::TelemetryError,
            name: "SEDSNET_ERROR",
            description: "",
            link_local_only: false,
        })
        .expect("built-in endpoint");
        reg.register_endpoint_definition(EndpointDefinition {
            id: DataEndpoint::TimeSync,
            name: "SEDSNET_TIME_SYNC",
            description: "",
            link_local_only: false,
        })
        .expect("built-in endpoint");
        reg.register_endpoint_definition(EndpointDefinition {
            id: DataEndpoint::Discovery,
            name: "SEDSNET_DISCOVERY",
            description: "",
            link_local_only: false,
        })
        .expect("built-in endpoint");

        reg.register_type_definition(DataTypeDefinition {
            id: DataType::TelemetryError,
            name: "SEDSNET_ERROR",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::String, MessageClass::Error),
            endpoints: &[DataEndpoint::TelemetryError],
            reliable: ReliableMode::None,
            priority: 255,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::ReliableAck,
            name: "SEDSNET_RELIABLE_ACK",
            description: "",
            element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
            endpoints: &[DataEndpoint::TelemetryError],
            reliable: ReliableMode::None,
            priority: 250,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::ReliablePacketRequest,
            name: "SEDSNET_RELIABLE_PACKET_REQUEST",
            description: "",
            element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
            endpoints: &[DataEndpoint::TelemetryError],
            reliable: ReliableMode::None,
            priority: 250,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::ReliablePartialAck,
            name: "SEDSNET_RELIABLE_PARTIAL_ACK",
            description: "",
            element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
            endpoints: &[DataEndpoint::TelemetryError],
            reliable: ReliableMode::None,
            priority: 250,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::TimeSyncAnnounce,
            name: "SEDSNET_TIME_SYNC_ANNOUNCE",
            description: "",
            element: MessageElement::Static(2, MessageDataType::UInt64, MessageClass::Data),
            endpoints: &[DataEndpoint::TimeSync],
            reliable: ReliableMode::None,
            priority: 245,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::TimeSyncRequest,
            name: "SEDSNET_TIME_SYNC_REQUEST",
            description: "",
            element: MessageElement::Static(2, MessageDataType::UInt64, MessageClass::Data),
            endpoints: &[DataEndpoint::TimeSync],
            reliable: ReliableMode::None,
            priority: 245,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::TimeSyncResponse,
            name: "SEDSNET_TIME_SYNC_RESPONSE",
            description: "",
            element: MessageElement::Static(4, MessageDataType::UInt64, MessageClass::Data),
            endpoints: &[DataEndpoint::TimeSync],
            reliable: ReliableMode::None,
            priority: 245,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryAnnounce,
            name: "SEDSNET_DISCOVERY_ANNOUNCE",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt32, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::None,
            priority: 240,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryTimeSyncSources,
            name: "SEDSNET_DISCOVERY_TIMESYNC_SOURCES",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::None,
            priority: 240,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryTopology,
            name: "SEDSNET_DISCOVERY_TOPOLOGY",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 240,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoverySchema,
            name: "SEDSNET_DISCOVERY_SCHEMA",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 241,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryTopologyRequest,
            name: "SEDSNET_DISCOVERY_TOPOLOGY_REQUEST",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 242,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoverySchemaRequest,
            name: "SEDSNET_DISCOVERY_SCHEMA_REQUEST",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 242,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::ManagedVariableRequest,
            name: "SEDSNET_MANAGED_VARIABLE_REQUEST",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 243,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::ManagedVariableValue,
            name: "SEDSNET_MANAGED_VARIABLE_VALUE",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 243,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryLeave,
            name: "SEDSNET_DISCOVERY_LEAVE",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::None,
            priority: 244,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryLinkCapabilities,
            name: "SEDSNET_DISCOVERY_LINK_CAPABILITIES",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::None,
            priority: 240,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::DiscoveryAddress,
            name: "SEDSNET_DISCOVERY_ADDRESS",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 244,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        reg.register_type_definition(DataTypeDefinition {
            id: DataType::P2pMessage,
            name: "SEDSNET_P2P_MESSAGE",
            description: "",
            element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[DataEndpoint::Discovery],
            reliable: ReliableMode::Ordered,
            priority: 246,
            e2e_encryption: E2eEncryptionPolicy::PreferOff,
        })
        .expect("built-in type");
        #[cfg(all(feature = "embedded", sedsnet_has_telemetry_config_json))]
        if let Ok(snapshot) = bundled_schema_snapshot() {
            let _ = register_owned_schema_snapshot_into(&mut reg, snapshot);
        }
        let _ = register_runtime_json_config(
            &mut reg,
            "SEDSNET_STATIC_SCHEMA_PATH",
            false,
            MAX_QUEUE_BUDGET,
        );
        let _ = register_runtime_json_config(
            &mut reg,
            "SEDSNET_STATIC_IPC_SCHEMA_PATH",
            true,
            MAX_QUEUE_BUDGET,
        );
        reg
    }

    pub(super) fn register_endpoint_definition(
        &mut self,
        def: EndpointDefinition,
    ) -> TelemetryResult<()> {
        self.register_owned_endpoint(OwnedEndpointDefinition {
            id: def.id,
            name: def.name.to_string(),
            description: def.description.to_string(),
            link_local_only: def.link_local_only,
        })
    }

    pub(super) fn register_owned_endpoint(
        &mut self,
        def: OwnedEndpointDefinition,
    ) -> TelemetryResult<()> {
        schema_identity::resolve_endpoint(&def.name, Some(def.id.0))
            .map_err(|_| TelemetryError::BadArg)?;
        if let Some((_, existing)) = self.endpoints.iter().find(|(id, _)| *id == def.id) {
            if existing.name.as_ref() == def.name
                && existing.description.as_ref() == def.description
                && existing.link_local_only == def.link_local_only
            {
                return Ok(());
            }
            return Err(TelemetryError::BadArg);
        }
        if self
            .endpoints
            .iter()
            .any(|(_, meta)| meta.name.as_ref() == def.name)
        {
            return Err(TelemetryError::BadArg);
        }
        self.next_endpoint_id = self.next_endpoint_id.max(def.id.0.saturating_add(1));
        self.endpoints.push((
            def.id,
            EndpointMeta {
                name: Arc::from(def.name),
                description: Arc::from(def.description),
                link_local_only: def.link_local_only,
            },
        ));
        self.endpoints.sort_unstable_by_key(|(id, _)| id.0);
        Ok(())
    }

    pub(super) fn register_type_definition(
        &mut self,
        def: DataTypeDefinition,
    ) -> TelemetryResult<()> {
        self.register_owned_type(OwnedDataTypeDefinition {
            id: def.id,
            name: def.name.to_string(),
            description: def.description.to_string(),
            element: def.element,
            endpoints: def.endpoints.to_vec(),
            reliable: def.reliable,
            priority: def.priority,
            e2e_encryption: def.e2e_encryption,
        })
    }

    pub(super) fn register_owned_type(
        &mut self,
        def: OwnedDataTypeDefinition,
    ) -> TelemetryResult<()> {
        schema_identity::resolve_type(&def.name, Some(def.id.0))
            .map_err(|_| TelemetryError::BadArg)?;
        if let Some((_, existing)) = self.types.iter().find(|(id, _)| *id == def.id) {
            if existing.name.as_ref() == def.name
                && existing.description.as_ref() == def.description
                && existing.element == def.element
                && existing.endpoints.as_ref() == def.endpoints
                && existing.reliable == def.reliable
                && existing.priority == def.priority
                && existing.e2e_encryption == def.e2e_encryption
            {
                return Ok(());
            }
            return Err(TelemetryError::BadArg);
        }
        if self
            .types
            .iter()
            .any(|(_, meta)| meta.name.as_ref() == def.name)
        {
            return Err(TelemetryError::BadArg);
        }
        self.next_type_id = self.next_type_id.max(def.id.0.saturating_add(1));
        self.types.push((
            def.id,
            MessageMeta {
                name: Arc::from(def.name),
                description: Arc::from(def.description),
                element: def.element,
                endpoints: Arc::from(def.endpoints),
                reliable: def.reliable,
                priority: def.priority,
                e2e_encryption: def.e2e_encryption,
            },
        ));
        self.types.sort_unstable_by_key(|(id, _)| id.0);
        Ok(())
    }

    pub(super) fn schema_byte_cost(&self) -> usize {
        self.endpoints
            .iter()
            .map(|(_, meta)| endpoint_schema_byte_cost(meta.name.len(), meta.description.len()))
            .sum::<usize>()
            .saturating_add(
                self.types
                    .iter()
                    .map(|(_, meta)| {
                        type_schema_byte_cost(
                            meta.name.len(),
                            meta.description.len(),
                            meta.endpoints.len(),
                        )
                    })
                    .sum::<usize>(),
            )
    }

    pub(super) fn merge_endpoint_definition(
        &mut self,
        def: OwnedEndpointDefinition,
    ) -> SchemaMergeDecision {
        let id_match = self.endpoints.iter().position(|(id, _)| *id == def.id);
        let name_match = self
            .endpoints
            .iter()
            .position(|(_, meta)| meta.name.as_ref() == def.name);
        let conflict = match (id_match, name_match) {
            (Some(a), Some(b)) if a != b => Some(a.min(b)),
            (Some(a), _) | (_, Some(a)) => Some(a),
            (None, None) => None,
        };

        let Some(idx) = conflict else {
            self.next_endpoint_id = self.next_endpoint_id.max(def.id.0.saturating_add(1));
            self.endpoints.push((
                def.id,
                EndpointMeta {
                    name: Arc::from(def.name),
                    description: Arc::from(def.description),
                    link_local_only: def.link_local_only,
                },
            ));
            self.endpoints.sort_unstable_by_key(|(id, _)| id.0);
            return SchemaMergeDecision::Added;
        };

        let existing = self.endpoints[idx].clone();
        let existing_def = OwnedEndpointDefinition {
            id: existing.0,
            name: existing.1.name.to_string(),
            description: existing.1.description.to_string(),
            link_local_only: existing.1.link_local_only,
        };
        if endpoint_def_equivalent(&existing_def, &def) {
            return SchemaMergeDecision::Unchanged;
        }
        let def = merge_endpoint_metadata(&existing_def, &def);
        if !endpoint_def_equivalent(&existing_def, &def) {
            self.endpoints[idx] = (
                def.id,
                EndpointMeta {
                    name: Arc::from(def.name),
                    description: Arc::from(def.description),
                    link_local_only: def.link_local_only,
                },
            );
            self.endpoints.sort_unstable_by_key(|(id, _)| id.0);
            self.next_endpoint_id = self.next_endpoint_id.max(def.id.0.saturating_add(1));
            SchemaMergeDecision::ReplacedLocal
        } else {
            SchemaMergeDecision::KeptLocal
        }
    }

    pub(super) fn merge_type_definition(
        &mut self,
        def: OwnedDataTypeDefinition,
    ) -> SchemaMergeDecision {
        let id_match = self.types.iter().position(|(id, _)| *id == def.id);
        let name_match = self
            .types
            .iter()
            .position(|(_, meta)| meta.name.as_ref() == def.name);
        let conflict = match (id_match, name_match) {
            (Some(a), Some(b)) if a != b => Some(a.min(b)),
            (Some(a), _) | (_, Some(a)) => Some(a),
            (None, None) => None,
        };

        let Some(idx) = conflict else {
            self.next_type_id = self.next_type_id.max(def.id.0.saturating_add(1));
            self.types.push((
                def.id,
                MessageMeta {
                    name: Arc::from(def.name),
                    description: Arc::from(def.description),
                    element: def.element,
                    endpoints: Arc::from(def.endpoints),
                    reliable: def.reliable,
                    priority: def.priority,
                    e2e_encryption: def.e2e_encryption,
                },
            ));
            self.types.sort_unstable_by_key(|(id, _)| id.0);
            return SchemaMergeDecision::Added;
        };

        let existing = self.types[idx].clone();
        let existing_def = OwnedDataTypeDefinition {
            id: existing.0,
            name: existing.1.name.to_string(),
            description: existing.1.description.to_string(),
            element: existing.1.element,
            endpoints: existing.1.endpoints.to_vec(),
            reliable: existing.1.reliable,
            priority: existing.1.priority,
            e2e_encryption: existing.1.e2e_encryption,
        };
        if type_def_equivalent(&existing_def, &def) {
            return SchemaMergeDecision::Unchanged;
        }
        let def = merge_type_metadata(&existing_def, &def);
        if !type_def_equivalent(&existing_def, &def) {
            self.types[idx] = (
                def.id,
                MessageMeta {
                    name: Arc::from(def.name),
                    description: Arc::from(def.description),
                    element: def.element,
                    endpoints: Arc::from(def.endpoints),
                    reliable: def.reliable,
                    priority: def.priority,
                    e2e_encryption: def.e2e_encryption,
                },
            );
            self.types.sort_unstable_by_key(|(id, _)| id.0);
            self.next_type_id = self.next_type_id.max(def.id.0.saturating_add(1));
            SchemaMergeDecision::ReplacedLocal
        } else {
            SchemaMergeDecision::KeptLocal
        }
    }
}
