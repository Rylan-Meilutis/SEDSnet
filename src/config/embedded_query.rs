//! no_std registry lookups, export and snapshot merge.

use super::*;

#[cfg(not(feature = "std"))]
pub fn export_schema() -> OwnedRuntimeSchemaSnapshot {
    effective_embedded_schema()
}

#[cfg(not(feature = "std"))]
pub fn known_endpoints() -> Vec<OwnedEndpointDefinition> {
    export_schema().endpoints
}

#[cfg(not(feature = "std"))]
pub fn known_data_types() -> Vec<OwnedDataTypeDefinition> {
    export_schema().types
}

#[cfg(not(feature = "std"))]
pub fn merge_schema_snapshot(snapshot: RuntimeSchemaSnapshot) -> SchemaMergeReport {
    merge_owned_schema_snapshot_with_budget(
        OwnedRuntimeSchemaSnapshot {
            endpoints: snapshot
                .endpoints
                .into_iter()
                .map(|def| OwnedEndpointDefinition {
                    id: def.id,
                    name: def.name.to_string(),
                    description: def.description.to_string(),
                    link_local_only: def.link_local_only,
                })
                .collect(),
            types: snapshot
                .types
                .into_iter()
                .map(|def| OwnedDataTypeDefinition {
                    id: def.id,
                    name: def.name.to_string(),
                    description: def.description.to_string(),
                    element: def.element,
                    endpoints: def.endpoints.to_vec(),
                    reliable: def.reliable,
                    priority: def.priority,
                    e2e_encryption: def.e2e_encryption,
                })
                .collect(),
        },
        usize::MAX,
    )
    .expect("unbounded embedded schema merge")
}

#[cfg(not(feature = "std"))]
pub fn merge_owned_schema_snapshot_with_budget(
    snapshot: OwnedRuntimeSchemaSnapshot,
    max_schema_bytes: usize,
) -> TelemetryResult<SchemaMergeReport> {
    validate_schema_identities(&snapshot, true)?;
    unsafe { telemetry_lock() };
    let result = (|| {
        for def in &snapshot.endpoints {
            if endpoint_definition(def.id).is_some_and(|known| {
                endpoint_identity_conflicts(known.id, &known.name, def.id, &def.name)
            }) || endpoint_definition_by_name(&def.name).is_some_and(|known| known.id != def.id)
            {
                return Err(TelemetryError::BadArg);
            }
        }
        for def in &snapshot.types {
            if data_type_definition(def.id).is_some_and(|known| known.name != def.name)
                || data_type_definition_by_name(&def.name).is_some_and(|known| known.id != def.id)
            {
                return Err(TelemetryError::BadArg);
            }
        }
        let mut report = SchemaMergeReport {
            endpoints_added: 0,
            endpoints_replaced: 0,
            endpoints_kept: 0,
            types_added: 0,
            types_replaced: 0,
            types_kept: 0,
        };
        let mut endpoints = Vec::new();
        let mut types = Vec::new();
        let mut added_bytes = 0usize;
        for incoming in snapshot.endpoints {
            if endpoints
                .iter()
                .any(|pending: &OwnedEndpointDefinition| pending.id == incoming.id)
            {
                continue;
            }
            let existing = endpoint_definition(incoming.id)
                .or_else(|| endpoint_definition_by_name(&incoming.name));
            let merged = if let Some(existing) = &existing {
                merge_endpoint_metadata(existing, &incoming)
            } else {
                incoming
            };
            if existing
                .as_ref()
                .is_some_and(|existing| endpoint_def_equivalent(existing, &merged))
            {
                continue;
            }
            if existing.is_some() {
                report.endpoints_replaced += 1;
            } else {
                report.endpoints_added += 1;
            }
            added_bytes = added_bytes.saturating_add(embedded_endpoint_allocation_cost(&merged));
            endpoints.push(merged);
        }
        for incoming in snapshot.types {
            if types
                .iter()
                .any(|pending: &OwnedDataTypeDefinition| pending.id == incoming.id)
            {
                continue;
            }
            let existing = data_type_definition(incoming.id)
                .or_else(|| data_type_definition_by_name(&incoming.name));
            let merged = if let Some(existing) = &existing {
                merge_type_metadata(existing, &incoming)
            } else {
                incoming
            };
            if existing
                .as_ref()
                .is_some_and(|existing| type_def_equivalent(existing, &merged))
            {
                continue;
            }
            if existing.is_some() {
                report.types_replaced += 1;
            } else {
                report.types_added += 1;
            }
            added_bytes = added_bytes.saturating_add(embedded_type_allocation_cost(&merged));
            types.push(merged);
        }
        if schema_bytes_used().saturating_add(added_bytes) > max_schema_bytes {
            return Err(TelemetryError::PacketTooLarge(
                "Schema exceeds maximum shared queue budget",
            ));
        }
        for definition in endpoints {
            push_embedded_endpoint(definition);
        }
        for definition in types {
            push_embedded_type(definition);
        }
        EMBEDDED_SCHEMA_OWNED_BYTES.fetch_add(added_bytes, Ordering::Relaxed);
        Ok(report)
    })();
    unsafe { telemetry_unlock() };
    result
}

#[cfg(not(feature = "std"))]
pub fn schema_fingerprint() -> u64 {
    let snapshot = export_schema();
    let mut h = 0x5E_D5_50_4F_52_49_4E_54u64;
    for ep in snapshot.endpoints {
        h = hash_u32(h, ep.id.0);
        h = hash_bytes(h, ep.name.as_bytes());
        h = hash_bytes(h, ep.description.as_bytes());
        h = hash_u8(h, ep.link_local_only as u8);
    }
    for ty in snapshot.types {
        h = hash_u32(h, ty.id.0);
        h = hash_bytes(h, ty.name.as_bytes());
        h = hash_bytes(h, ty.description.as_bytes());
        h = hash_message_element(h, ty.element);
        h = hash_u8(h, reliable_code(ty.reliable));
        h = hash_u8(h, ty.priority);
        h = hash_u8(h, e2e_encryption_policy_code(ty.e2e_encryption));
        for ep in ty.endpoints {
            h = hash_u32(h, ep.0);
        }
    }
    h
}

#[cfg(not(feature = "std"))]
pub fn schema_bytes_used() -> usize {
    // Report RAM retained by learned definitions, excluding flash tables.
    EMBEDDED_SCHEMA_OWNED_BYTES.load(Ordering::Relaxed)
}

#[cfg(not(feature = "std"))]
pub fn endpoint_exists(ep: DataEndpoint) -> bool {
    embedded_overlay_endpoint(ep).is_some() || compiled_endpoint_definition(ep).is_some()
}

#[cfg(not(feature = "std"))]
pub fn data_type_exists(ty: DataType) -> bool {
    embedded_type_definition(ty).is_some()
}

#[cfg(not(feature = "std"))]
pub fn endpoint_definition(ep: DataEndpoint) -> Option<OwnedEndpointDefinition> {
    embedded_overlay_endpoint(ep)
        .or_else(|| compiled_endpoint_definition(ep))
        .map(own_embedded_endpoint)
}

#[cfg(not(feature = "std"))]
pub fn data_type_definition(ty: DataType) -> Option<OwnedDataTypeDefinition> {
    embedded_type_definition(ty).map(|def| own_embedded_type(*def))
}

#[cfg(not(feature = "std"))]
pub fn endpoint_definition_by_name(name: &str) -> Option<OwnedEndpointDefinition> {
    DataEndpoint::try_named(name).and_then(endpoint_definition)
}

#[cfg(not(feature = "std"))]
pub fn data_type_definition_by_name(name: &str) -> Option<OwnedDataTypeDefinition> {
    DataType::try_named(name).and_then(data_type_definition)
}

#[cfg(not(feature = "std"))]
pub fn remove_endpoint(_ep: DataEndpoint) -> TelemetryResult<bool> {
    Err(TelemetryError::BadArg)
}

#[cfg(not(feature = "std"))]
pub fn remove_endpoint_by_name(_name: &str) -> TelemetryResult<bool> {
    Err(TelemetryError::BadArg)
}

#[cfg(not(feature = "std"))]
pub fn remove_data_type(_ty: DataType) -> TelemetryResult<bool> {
    Err(TelemetryError::BadArg)
}

#[cfg(not(feature = "std"))]
pub fn remove_data_type_by_name(_name: &str) -> TelemetryResult<bool> {
    Err(TelemetryError::BadArg)
}

#[cfg(not(feature = "std"))]
#[inline(never)]
pub fn get_endpoint_meta(endpoint_type: DataEndpoint) -> EndpointMeta {
    embedded_overlay_endpoint(endpoint_type)
        .or_else(|| compiled_endpoint_definition(endpoint_type))
        .map(|def| EndpointMeta {
            name: def.name,
            description: def.description,
            link_local_only: def.link_local_only,
        })
        .unwrap_or_else(|| EndpointMeta {
            name: "UNKNOWN_ENDPOINT",
            description: "",
            link_local_only: false,
        })
}

#[cfg(not(feature = "std"))]
#[inline(never)]
pub(crate) fn try_get_message_meta(data_type: DataType) -> Option<MessageMeta> {
    embedded_type_definition(data_type).map(|def| MessageMeta {
        name: def.name,
        description: def.description,
        element: def.element,
        endpoints: def.endpoints,
        reliable: def.reliable,
        priority: def.priority,
        e2e_encryption: def.e2e_encryption,
    })
}

#[cfg(not(feature = "std"))]
#[inline(never)]
pub fn get_message_meta(data_type: DataType) -> MessageMeta {
    try_get_message_meta(data_type).unwrap_or(MessageMeta {
        name: "UNKNOWN_TYPE",
        description: "",
        element: MessageElement::Dynamic(MessageDataType::Binary, MessageClass::Data),
        endpoints: &[],
        reliable: ReliableMode::None,
        priority: 0,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    })
}

#[cfg(not(feature = "std"))]
pub fn max_endpoint_id() -> u32 {
    known_endpoints()
        .iter()
        .map(|def| def.id.as_u32())
        .max()
        .unwrap_or(DataEndpoint::TelemetryError.as_u32())
}

#[cfg(not(feature = "std"))]
pub fn max_data_type_id() -> u32 {
    known_data_types()
        .iter()
        .map(|def| def.id.as_u32())
        .max()
        .unwrap_or(DataType::DiscoverySchema.as_u32())
}
