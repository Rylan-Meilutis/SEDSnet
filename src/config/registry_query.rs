//! Hosted registry lookups, export, fingerprinting and removal.

use super::*;

#[cfg(feature = "std")]
pub fn export_schema() -> OwnedRuntimeSchemaSnapshot {
    let reg = registry().lock().expect("schema registry poisoned");
    OwnedRuntimeSchemaSnapshot {
        endpoints: reg
            .endpoints
            .iter()
            .map(|(id, meta)| OwnedEndpointDefinition {
                id: *id,
                name: meta.name.to_string(),
                description: meta.description.to_string(),
                link_local_only: meta.link_local_only,
            })
            .collect(),
        types: reg
            .types
            .iter()
            .map(|(id, meta)| OwnedDataTypeDefinition {
                id: *id,
                name: meta.name.to_string(),
                description: meta.description.to_string(),
                element: meta.element,
                endpoints: meta.endpoints.to_vec(),
                reliable: meta.reliable,
                priority: meta.priority,
                e2e_encryption: meta.e2e_encryption,
            })
            .collect(),
    }
}

#[cfg(feature = "std")]
pub fn known_endpoints() -> Vec<OwnedEndpointDefinition> {
    export_schema().endpoints
}

#[cfg(feature = "std")]
pub fn known_data_types() -> Vec<OwnedDataTypeDefinition> {
    export_schema().types
}

#[cfg(feature = "std")]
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
        for ep in ty.endpoints {
            h = hash_u32(h, ep.0);
        }
    }
    h
}

#[cfg(feature = "std")]
pub fn schema_bytes_used() -> usize {
    // Queue admission asks on every push: answer from the last computation
    // while the schema generation is unchanged (read before the registry).
    static CACHED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);
    let generation = schema_generation();
    let cached = CACHED.load(Ordering::Acquire);
    if cached != u64::MAX && (cached >> 32) as u32 == generation {
        return (cached & u64::from(u32::MAX)) as usize;
    }
    // A memory query must not initialize/allocate the hosted registry. Until
    // the first schema operation, no registry heap storage is retained.
    let bytes = REGISTRY.get().map_or(0, |registry| {
        registry
            .lock()
            .expect("schema registry poisoned")
            .schema_byte_cost()
    });
    if let Ok(small) = u32::try_from(bytes)
        && small != u32::MAX
    {
        CACHED.store(
            (u64::from(generation) << 32) | u64::from(small),
            Ordering::Release,
        );
    }
    bytes
}

#[cfg(feature = "std")]
pub fn endpoint_exists(ep: DataEndpoint) -> bool {
    #[cfg(all(test, feature = "std"))]
    seed_test_schema();
    registry()
        .lock()
        .expect("schema registry poisoned")
        .endpoints
        .iter()
        .any(|(id, _)| *id == ep)
}

#[cfg(feature = "std")]
pub fn data_type_exists(ty: DataType) -> bool {
    #[cfg(all(test, feature = "std"))]
    seed_test_schema();
    registry()
        .lock()
        .expect("schema registry poisoned")
        .types
        .iter()
        .any(|(id, _)| *id == ty)
}

#[cfg(feature = "std")]
pub fn get_endpoint_meta(endpoint_type: DataEndpoint) -> EndpointMeta {
    #[cfg(all(test, feature = "std"))]
    seed_test_schema();
    registry()
        .lock()
        .expect("schema registry poisoned")
        .endpoints
        .iter()
        .find(|(id, _)| *id == endpoint_type)
        .map(|(_, meta)| meta.clone())
        .unwrap_or_else(|| EndpointMeta {
            name: Arc::from("UNKNOWN_ENDPOINT"),
            description: Arc::from(""),
            link_local_only: false,
        })
}

#[cfg(feature = "std")]
pub(crate) fn try_get_message_meta(data_type: DataType) -> Option<MessageMeta> {
    #[cfg(all(test, feature = "std"))]
    seed_test_schema();
    registry()
        .lock()
        .expect("schema registry poisoned")
        .types
        .iter()
        .find(|(id, _)| *id == data_type)
        .map(|(_, meta)| meta.clone())
}

#[cfg(feature = "std")]
pub fn get_message_meta(data_type: DataType) -> MessageMeta {
    try_get_message_meta(data_type).unwrap_or_else(|| MessageMeta {
        name: Arc::from("UNKNOWN_TYPE"),
        description: Arc::from(""),
        element: MessageElement::Dynamic(MessageDataType::Binary, MessageClass::Data),
        endpoints: Arc::from([]),
        reliable: ReliableMode::None,
        priority: 0,
        e2e_encryption: E2eEncryptionPolicy::PreferOff,
    })
}

#[cfg(feature = "std")]
pub fn max_endpoint_id() -> u32 {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .endpoints
        .iter()
        .map(|(id, _)| id.0)
        .max()
        .unwrap_or(0)
}

#[cfg(feature = "std")]
pub fn max_data_type_id() -> u32 {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .types
        .iter()
        .map(|(id, _)| id.0)
        .max()
        .unwrap_or(0)
}

#[cfg(feature = "std")]
pub fn endpoint_definition(ep: DataEndpoint) -> Option<OwnedEndpointDefinition> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .endpoints
        .iter()
        .find(|(id, _)| *id == ep)
        .map(|(id, meta)| OwnedEndpointDefinition {
            id: *id,
            name: meta.name.to_string(),
            description: meta.description.to_string(),
            link_local_only: meta.link_local_only,
        })
}

#[cfg(feature = "std")]
pub fn data_type_definition(ty: DataType) -> Option<OwnedDataTypeDefinition> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .types
        .iter()
        .find(|(id, _)| *id == ty)
        .map(|(id, meta)| OwnedDataTypeDefinition {
            id: *id,
            name: meta.name.to_string(),
            description: meta.description.to_string(),
            element: meta.element,
            endpoints: meta.endpoints.to_vec(),
            reliable: meta.reliable,
            priority: meta.priority,
            e2e_encryption: meta.e2e_encryption,
        })
}

#[cfg(feature = "std")]
pub fn endpoint_definition_by_name(name: &str) -> Option<OwnedEndpointDefinition> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .endpoints
        .iter()
        .find(|(_, meta)| meta.name.as_ref() == name)
        .map(|(id, meta)| OwnedEndpointDefinition {
            id: *id,
            name: meta.name.to_string(),
            description: meta.description.to_string(),
            link_local_only: meta.link_local_only,
        })
}

#[cfg(feature = "std")]
pub fn data_type_definition_by_name(name: &str) -> Option<OwnedDataTypeDefinition> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .types
        .iter()
        .find(|(_, meta)| meta.name.as_ref() == name)
        .map(|(id, meta)| OwnedDataTypeDefinition {
            id: *id,
            name: meta.name.to_string(),
            description: meta.description.to_string(),
            element: meta.element,
            endpoints: meta.endpoints.to_vec(),
            reliable: meta.reliable,
            priority: meta.priority,
            e2e_encryption: meta.e2e_encryption,
        })
}

#[cfg(feature = "std")]
pub fn remove_endpoint(ep: DataEndpoint) -> TelemetryResult<bool> {
    if is_internal_endpoint(ep) {
        return Err(TelemetryError::BadArg);
    }
    let mut reg = registry().lock().expect("schema registry poisoned");
    let before = reg.endpoints.len();
    reg.endpoints.retain(|(id, _)| *id != ep);
    if reg.endpoints.len() == before {
        return Ok(false);
    }
    reg.types.retain(|(_, meta)| !meta.endpoints.contains(&ep));
    Ok(true)
}

#[cfg(feature = "std")]
pub fn remove_endpoint_by_name(name: &str) -> TelemetryResult<bool> {
    if let Some(def) = endpoint_definition_by_name(name) {
        remove_endpoint(def.id)
    } else {
        Ok(false)
    }
}

#[cfg(feature = "std")]
pub fn remove_data_type(ty: DataType) -> TelemetryResult<bool> {
    if is_internal_data_type(ty) {
        return Err(TelemetryError::BadArg);
    }
    let mut reg = registry().lock().expect("schema registry poisoned");
    let before = reg.types.len();
    reg.types.retain(|(id, _)| *id != ty);
    Ok(reg.types.len() != before)
}

#[cfg(feature = "std")]
pub fn remove_data_type_by_name(name: &str) -> TelemetryResult<bool> {
    if let Some(def) = data_type_definition_by_name(name) {
        remove_data_type(def.id)
    } else {
        Ok(false)
    }
}
