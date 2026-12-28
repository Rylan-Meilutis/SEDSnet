//! Hosted registry locking, registration and snapshot merge entry points.

use super::*;

#[cfg(feature = "std")]
pub(super) static REGISTRY: OnceLock<std::sync::Mutex<Registry>> = OnceLock::new();

/// Private prepared-publication validation. Never initializes or waits for
/// the global registry, and retains its guard through the caller's commit.
#[cfg(feature = "std")]
pub(crate) struct PreparedSchemaGuard(std::sync::MutexGuard<'static, Registry>);
#[cfg(feature = "std")]
impl PreparedSchemaGuard {
    pub(crate) fn bytes_used_saturated(&self) -> usize {
        self.0
            .endpoints
            .iter()
            .map(|(_, meta)| endpoint_schema_byte_cost(meta.name.len(), meta.description.len()))
            .chain(self.0.types.iter().map(|(_, meta)| {
                type_schema_byte_cost(
                    meta.name.len(),
                    meta.description.len(),
                    meta.endpoints.len(),
                )
            }))
            .fold(0usize, usize::saturating_add)
    }

    pub(crate) fn matches_managed_endpoint(&self, expected: &OwnedEndpointDefinition) -> bool {
        self.0.endpoints.iter().any(|(id, meta)| {
            *id == expected.id
                && meta.name.as_ref() == expected.name.as_str()
                && meta.description.as_ref() == expected.description.as_str()
                && meta.link_local_only == expected.link_local_only
        })
    }

    pub(crate) fn matches(&self, ty: DataType, expected: &MessageMeta) -> bool {
        self.0
            .types
            .iter()
            .find(|(id, _)| *id == ty)
            .is_some_and(|(_, meta)| meta == expected)
    }
}
#[cfg(feature = "std")]
pub(crate) fn try_prepared_schema_guard() -> Option<PreparedSchemaGuard> {
    match REGISTRY.get()?.try_lock() {
        Ok(guard) => Some(PreparedSchemaGuard(guard)),
        Err(std::sync::TryLockError::WouldBlock) => None,
        Err(std::sync::TryLockError::Poisoned(_)) => panic!("schema registry poisoned"),
    }
}

/// Ordinary FIFO dispatch preserves the legacy blocking Core-to-schema order.
/// Never use this accessor in prepared/try APIs: those must retain no-wait
/// publication and honest SchemaBusy. Unknown registry is not initialized here.
#[cfg(feature = "std")]
pub(crate) fn ordinary_schema_guard() -> Option<PreparedSchemaGuard> {
    Some(PreparedSchemaGuard(
        REGISTRY.get()?.lock().expect("schema registry poisoned"),
    ))
}

/// The std registry lock. Any mutable access through its guard advances the
/// schema generation, so no mutation path can leave a derived cache current.
#[cfg(feature = "std")]
pub(super) struct RegistryLock(&'static std::sync::Mutex<Registry>);

#[cfg(feature = "std")]
pub(super) struct RegistryGuard(std::sync::MutexGuard<'static, Registry>);

#[cfg(feature = "std")]
impl RegistryLock {
    pub(super) fn lock(&self) -> std::sync::LockResult<RegistryGuard> {
        self.0
            .lock()
            .map(RegistryGuard)
            .map_err(|poisoned| std::sync::PoisonError::new(RegistryGuard(poisoned.into_inner())))
    }
}

#[cfg(feature = "std")]
impl core::ops::Deref for RegistryGuard {
    type Target = Registry;
    fn deref(&self) -> &Registry {
        &self.0
    }
}

#[cfg(feature = "std")]
impl core::ops::DerefMut for RegistryGuard {
    fn deref_mut(&mut self) -> &mut Registry {
        // The lock is held: readers that derive from the schema block on it,
        // so advancing before the mutation cannot tag a stale result as new.
        bump_schema_generation();
        &mut self.0
    }
}

#[cfg(feature = "std")]
pub(super) fn registry() -> RegistryLock {
    RegistryLock(REGISTRY.get_or_init(|| {
        #[allow(unused_mut)]
        let mut reg = Registry::new();
        #[cfg(test)]
        seed_test_registry(&mut reg);
        std::sync::Mutex::new(reg)
    }))
}

/// Unit tests: the registry starts with the test schemas, loaded as it is
/// created, before any test can register or query anything, so no test
/// order can change what they define; a schema that does not load fails
/// loudly instead of being dropped. (Test fixtures that add types later,
/// such as `ensure_common_test_schema`, add only names not defined here.)
#[cfg(test)]
fn seed_test_registry(reg: &mut Registry) {
    register_schema_json_reader_into(
        reg,
        include_bytes!("../../telemetry_config.test.json").as_slice(),
        false,
        MAX_QUEUE_BUDGET,
    )
    .expect("telemetry_config.test.json must load into the test registry");
    register_schema_json_reader_into(
        reg,
        include_bytes!("../../telemetry_config.ipc.test.json").as_slice(),
        true,
        MAX_QUEUE_BUDGET,
    )
    .expect("telemetry_config.ipc.test.json must load into the test registry");
}

#[cfg(all(
    feature = "std",
    feature = "serde",
    feature = "embedded",
    sedsnet_has_telemetry_config_json
))]
pub(super) fn bundled_schema_snapshot() -> TelemetryResult<OwnedRuntimeSchemaSnapshot> {
    schema_snapshot_from_json_bytes(include_bytes!(env!("SEDSNET_BUNDLED_SCHEMA_PATH")))
}

#[cfg(feature = "std")]
pub(super) fn register_runtime_json_config(
    reg: &mut Registry,
    env_key: &str,
    link_local_overlay: bool,
    max_schema_bytes: usize,
) -> TelemetryResult<()> {
    let path = std::env::var(env_key).map_err(|_| TelemetryError::Io("schema json path"))?;
    register_schema_json_file_into(
        reg,
        std::path::Path::new(&path),
        link_local_overlay,
        max_schema_bytes,
        SCHEMA_JSON_CHUNK_BYTES,
    )
}

#[cfg(feature = "std")]
pub fn register_endpoint(name: &str, link_local_only: bool) -> TelemetryResult<DataEndpoint> {
    register_endpoint_with_description(name, "", link_local_only)
}

#[cfg(feature = "std")]
pub fn register_endpoint_with_description(
    name: &str,
    description: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    let mut reg = registry().lock().expect("schema registry poisoned");
    let id = DataEndpoint(schema_identity::endpoint_id(name));
    reg.register_owned_endpoint(OwnedEndpointDefinition {
        id,
        name: name.to_string(),
        description: description.to_string(),
        link_local_only,
    })?;
    Ok(id)
}

#[cfg(feature = "std")]
pub fn register_endpoint_id(
    id: DataEndpoint,
    name: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    register_endpoint_id_with_description(id, name, "", link_local_only)
}

#[cfg(feature = "std")]
pub fn register_endpoint_id_with_description(
    id: DataEndpoint,
    name: &str,
    description: &str,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .register_owned_endpoint(OwnedEndpointDefinition {
            id,
            name: name.to_string(),
            description: description.to_string(),
            link_local_only,
        })?;
    Ok(id)
}

#[cfg(feature = "std")]
pub fn ensure_endpoint_id(
    id: DataEndpoint,
    link_local_only: bool,
) -> TelemetryResult<DataEndpoint> {
    if endpoint_exists(id) {
        return Ok(id);
    }
    register_endpoint_id(id, &format!("ENDPOINT_{}", id.0), link_local_only)
}

#[cfg(feature = "std")]
pub fn register_endpoint_definition(def: EndpointDefinition) -> TelemetryResult<()> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .register_endpoint_definition(def)
}

#[cfg(feature = "std")]
pub fn register_data_type(
    name: &str,
    element: MessageElement,
    endpoints: &[DataEndpoint],
    reliable: ReliableMode,
    priority: u8,
) -> TelemetryResult<DataType> {
    register_data_type_with_description(name, "", element, endpoints, reliable, priority)
}

#[cfg(feature = "std")]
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

#[cfg(feature = "std")]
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
    let mut reg = registry().lock().expect("schema registry poisoned");
    let id = DataType(schema_identity::type_id(name));
    reg.register_owned_type(OwnedDataTypeDefinition {
        id,
        name: name.to_string(),
        description: description.to_string(),
        element,
        endpoints: endpoints.to_vec(),
        reliable,
        priority,
        e2e_encryption,
    })?;
    Ok(id)
}

#[cfg(feature = "std")]
pub fn register_data_type_definition(def: DataTypeDefinition) -> TelemetryResult<()> {
    registry()
        .lock()
        .expect("schema registry poisoned")
        .register_type_definition(def)
}

#[cfg(feature = "std")]
pub fn set_data_type_e2e_encryption_policy(
    ty: DataType,
    policy: E2eEncryptionPolicy,
) -> TelemetryResult<()> {
    let mut reg = registry().lock().expect("schema registry poisoned");
    let Some((_, meta)) = reg.types.iter_mut().find(|(id, _)| *id == ty) else {
        return Err(TelemetryError::InvalidType);
    };
    meta.e2e_encryption = policy;
    Ok(())
}

#[cfg(feature = "std")]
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

#[cfg(feature = "std")]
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

#[cfg(feature = "std")]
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
    registry()
        .lock()
        .expect("schema registry poisoned")
        .register_owned_type(OwnedDataTypeDefinition {
            id,
            name: name.to_string(),
            description: description.to_string(),
            element,
            endpoints: endpoints.to_vec(),
            reliable,
            priority,
            e2e_encryption,
        })?;
    Ok(id)
}

#[cfg(feature = "std")]
pub fn merge_schema_snapshot(snapshot: RuntimeSchemaSnapshot) -> SchemaMergeReport {
    merge_owned_schema_snapshot(OwnedRuntimeSchemaSnapshot {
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
    })
}

#[cfg(feature = "std")]
pub fn merge_owned_schema_snapshot(snapshot: OwnedRuntimeSchemaSnapshot) -> SchemaMergeReport {
    merge_owned_schema_snapshot_with_budget(snapshot, usize::MAX)
        .expect("unbounded schema merge should not fail budget")
}

#[cfg(feature = "std")]
pub fn merge_owned_schema_snapshot_with_budget(
    mut snapshot: OwnedRuntimeSchemaSnapshot,
    max_schema_bytes: usize,
) -> TelemetryResult<SchemaMergeReport> {
    validate_schema_identities(&snapshot, true)?;
    sort_owned_schema(&mut snapshot);
    snapshot.endpoints.dedup_by_key(|def| def.id.0);
    snapshot.types.dedup_by_key(|def| def.id.0);

    let reg = registry().lock().expect("schema registry poisoned");
    if reg
        .schema_byte_cost()
        .saturating_add(owned_schema_byte_cost(&snapshot))
        > max_schema_bytes
    {
        return Err(TelemetryError::PacketTooLarge(
            "Schema exceeds maximum shared queue budget",
        ));
    }
    drop(reg);

    let mut reg = registry().lock().expect("schema registry poisoned");
    if snapshot.endpoints.iter().any(|def| {
        reg.endpoints.iter().any(|(id, meta)| {
            endpoint_identity_conflicts(*id, meta.name.as_ref(), def.id, &def.name)
        })
    }) || snapshot.types.iter().any(|def| {
        reg.types.iter().any(|(id, meta)| {
            (*id == def.id || meta.name.as_ref() == def.name)
                && (*id != def.id || meta.name.as_ref() != def.name)
        })
    }) {
        return Err(TelemetryError::BadArg);
    }
    let mut preview = reg.clone();
    let report = merge_owned_schema_snapshot_locked(&mut preview, snapshot);
    if preview.schema_byte_cost() > max_schema_bytes {
        return Err(TelemetryError::PacketTooLarge(
            "Schema exceeds maximum shared queue budget",
        ));
    }
    *reg = preview;
    Ok(report)
}

#[cfg(feature = "std")]
fn merge_owned_schema_snapshot_locked(
    reg: &mut Registry,
    mut snapshot: OwnedRuntimeSchemaSnapshot,
) -> SchemaMergeReport {
    sort_owned_schema(&mut snapshot);
    snapshot.endpoints.dedup_by_key(|def| def.id.0);
    snapshot.types.dedup_by_key(|def| def.id.0);

    let mut report = SchemaMergeReport {
        endpoints_added: 0,
        endpoints_replaced: 0,
        endpoints_kept: 0,
        types_added: 0,
        types_replaced: 0,
        types_kept: 0,
    };
    for endpoint in snapshot.endpoints {
        match reg.merge_endpoint_definition(endpoint) {
            SchemaMergeDecision::Added => report.endpoints_added += 1,
            SchemaMergeDecision::ReplacedLocal => report.endpoints_replaced += 1,
            SchemaMergeDecision::KeptLocal => report.endpoints_kept += 1,
            SchemaMergeDecision::Unchanged => {}
        }
    }
    for ty in snapshot.types {
        match reg.merge_type_definition(ty) {
            SchemaMergeDecision::Added => report.types_added += 1,
            SchemaMergeDecision::ReplacedLocal => report.types_replaced += 1,
            SchemaMergeDecision::KeptLocal => report.types_kept += 1,
            SchemaMergeDecision::Unchanged => {}
        }
    }
    report
}
