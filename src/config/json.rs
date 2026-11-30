//! JSON schema seeding (streaming parser on std builds).

use super::*;

// -----------------------------------------------------------------------------
// Optional JSON seeding for std builds
// -----------------------------------------------------------------------------

#[cfg(feature = "std")]
pub fn register_schema_json_str(json: &str) -> TelemetryResult<()> {
    register_schema_json_bytes(json.as_bytes())
}

#[cfg(feature = "std")]
pub fn register_schema_json_bytes(json: &[u8]) -> TelemetryResult<()> {
    register_schema_json_bytes_with_budget(json, MAX_QUEUE_BUDGET)
}

/// Stream a schema document from an existing byte slice while limiting the
/// total retained schema memory. The caller owns the input slice; this function
/// never creates a second full-document allocation.
#[cfg(feature = "std")]
pub fn register_schema_json_bytes_with_budget(
    json: &[u8],
    max_schema_bytes: usize,
) -> TelemetryResult<()> {
    let max_input_bytes = schema_json_max_input_bytes(max_schema_bytes);
    if json.len() > max_input_bytes {
        return Err(TelemetryError::PacketTooLarge(
            "Schema JSON exceeds bounded input size",
        ));
    }
    let mut reg = registry().lock().expect("schema registry poisoned");
    register_schema_json_reader_into(&mut reg, json, false, max_schema_bytes)
}

#[cfg(feature = "std")]
pub fn register_schema_json_file(path: impl AsRef<std::path::Path>) -> TelemetryResult<()> {
    register_schema_json_file_with_budget(path, MAX_QUEUE_BUDGET)
}

/// Load a JSON schema using a fixed-size read buffer and a hard retained-memory
/// budget. Entries are decoded and validated individually, and a failed load is
/// rolled back completely.
#[cfg(feature = "std")]
pub fn register_schema_json_file_with_budget(
    path: impl AsRef<std::path::Path>,
    max_schema_bytes: usize,
) -> TelemetryResult<()> {
    let mut reg = registry().lock().expect("schema registry poisoned");
    register_schema_json_file_into(
        &mut reg,
        path.as_ref(),
        false,
        max_schema_bytes,
        SCHEMA_JSON_CHUNK_BYTES,
    )
}

#[cfg(feature = "std")]
pub fn register_schema_json_path(path: &str) -> TelemetryResult<()> {
    register_schema_json_file(path)
}

#[cfg(not(feature = "std"))]
pub fn register_schema_json_bytes(_json: &[u8]) -> TelemetryResult<()> {
    Err(TelemetryError::BadArg)
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct JsonConfig {
    pub(super) endpoints: Vec<JsonEndpoint>,
    pub(super) types: Vec<JsonType>,
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct JsonEndpoint {
    #[serde(default)]
    id: Option<u32>,
    rust: Option<String>,
    name: String,
    #[serde(default, alias = "doc")]
    description: Option<String>,
    #[serde(default, alias = "link_local_only")]
    link_local_only: Option<bool>,
    #[serde(default, alias = "broadcast_mode")]
    broadcast_mode: Option<String>,
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonType {
    #[serde(default)]
    id: Option<u32>,
    #[serde(rename = "rust")]
    _rust: Option<String>,
    name: String,
    #[serde(default, alias = "doc")]
    description: Option<String>,
    class: String,
    element: JsonElement,
    pub(super) endpoints: Vec<String>,
    reliable: ReliableMode,
    #[serde(default)]
    priority: Option<u8>,
    #[serde(default)]
    e2e_encryption: Option<String>,
}

#[cfg(feature = "serde")]
fn parse_e2e_encryption_policy(raw: Option<&str>) -> TelemetryResult<E2eEncryptionPolicy> {
    match raw.unwrap_or("PreferOff") {
        "PreferOff" | "prefer_off" | "off" | "false" => Ok(E2eEncryptionPolicy::PreferOff),
        "PreferOn" | "prefer_on" | "preferred" | "true" => Ok(E2eEncryptionPolicy::PreferOn),
        "RequireOn" | "require_on" | "required" => Ok(E2eEncryptionPolicy::RequireOn),
        _ => Err(TelemetryError::BadArg),
    }
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
#[serde(tag = "kind")]
enum JsonElement {
    Static {
        data_type: String,
        count: Option<usize>,
    },
    Dynamic {
        data_type: String,
    },
}

#[cfg(feature = "std")]
fn schema_json_max_input_bytes(max_schema_bytes: usize) -> usize {
    max_schema_bytes
        .saturating_mul(SCHEMA_JSON_INPUT_MULTIPLIER)
        .max(SCHEMA_JSON_CHUNK_BYTES)
}

#[cfg(feature = "std")]
struct StreamingSchemaState<'a> {
    reg: &'a mut Registry,
    aliases: Vec<(String, DataEndpoint)>,
    alias_bytes: usize,
    added_endpoints: Vec<DataEndpoint>,
    added_types: Vec<DataType>,
    seen_types: Vec<DataType>,
    initial_next_endpoint_id: u32,
    initial_next_type_id: u32,
    link_local_overlay: bool,
    max_schema_bytes: usize,
    saw_endpoints: bool,
    saw_types: bool,
    error: Option<TelemetryError>,
}

#[cfg(feature = "std")]
impl StreamingSchemaState<'_> {
    fn ensure_budget(&self, additional: usize) -> TelemetryResult<()> {
        if self
            .reg
            .schema_byte_cost()
            .saturating_add(self.alias_bytes)
            .saturating_add(additional)
            > self.max_schema_bytes
        {
            Err(TelemetryError::PacketTooLarge(
                "Schema exceeds maximum shared queue budget",
            ))
        } else {
            Ok(())
        }
    }

    fn add_endpoint(&mut self, ep: JsonEndpoint) -> TelemetryResult<()> {
        let rust_name = ep.rust.unwrap_or_else(|| ep.name.clone());
        if self
            .aliases
            .iter()
            .any(|(alias, _)| alias == &rust_name || alias == &ep.name)
        {
            return Err(TelemetryError::BadArg);
        }
        let id = DataEndpoint(
            schema_identity::resolve_endpoint(&ep.name, ep.id)
                .map_err(|_| TelemetryError::BadArg)?,
        );
        let existed = self.reg.endpoints.iter().any(|(known, _)| *known == id);
        let description = ep.description.unwrap_or_default();
        let retained = if existed {
            0
        } else {
            endpoint_schema_byte_cost(ep.name.len(), description.len())
        };
        self.ensure_budget(retained.saturating_add(rust_name.len()))?;
        self.reg.register_owned_endpoint(OwnedEndpointDefinition {
            id,
            name: ep.name,
            description,
            link_local_only: self.link_local_overlay
                || ep.link_local_only.unwrap_or(false)
                || matches!(ep.broadcast_mode.as_deref(), Some("Never")),
        })?;
        if !existed {
            self.added_endpoints.push(id);
        }
        let canonical_name = self
            .reg
            .endpoints
            .iter()
            .find(|(known, _)| *known == id)
            .expect("registered endpoint")
            .1
            .name
            .to_string();
        for alias in [rust_name, canonical_name] {
            if self
                .aliases
                .iter()
                .any(|(known, known_id)| known == &alias && *known_id != id)
            {
                return Err(TelemetryError::BadArg);
            }
            if !self.aliases.iter().any(|(known, _)| known == &alias) {
                self.ensure_budget(alias.len())?;
                self.alias_bytes = self.alias_bytes.saturating_add(alias.len());
                self.aliases.push((alias, id));
            }
        }
        Ok(())
    }

    fn add_type(&mut self, ty: JsonType) -> TelemetryResult<()> {
        let endpoints = ty
            .endpoints
            .iter()
            .map(|name| {
                self.aliases
                    .iter()
                    .find(|(alias, _)| alias == name)
                    .map(|(_, id)| *id)
                    .or_else(|| {
                        self.reg
                            .endpoints
                            .iter()
                            .find(|(_, meta)| meta.name.as_ref() == name.as_str())
                            .map(|(id, _)| *id)
                    })
                    .unwrap_or_else(|| DataEndpoint::identity(name))
            })
            .collect::<Vec<_>>();
        let id = DataType(
            schema_identity::resolve_type(&ty.name, ty.id).map_err(|_| TelemetryError::BadArg)?,
        );
        if self.seen_types.contains(&id) {
            return Err(TelemetryError::BadArg);
        }
        self.ensure_budget(size_of::<DataType>())?;
        self.alias_bytes = self.alias_bytes.saturating_add(size_of::<DataType>());
        self.seen_types.push(id);
        let existed = self.reg.types.iter().any(|(known, _)| *known == id);
        let description = ty.description.unwrap_or_default();
        if !existed {
            self.ensure_budget(type_schema_byte_cost(
                ty.name.len(),
                description.len(),
                endpoints.len(),
            ))?;
        }
        let class = parse_message_class(&ty.class)?;
        let element = match ty.element {
            JsonElement::Static { data_type, count } => MessageElement::Static(
                count.unwrap_or(1),
                parse_message_data_type(&data_type)?,
                class,
            ),
            JsonElement::Dynamic { data_type } => {
                MessageElement::Dynamic(parse_message_data_type(&data_type)?, class)
            }
        };
        let reliable = ty.reliable;
        self.reg.register_owned_type(OwnedDataTypeDefinition {
            id,
            name: ty.name,
            description,
            element,
            endpoints,
            reliable,
            priority: ty.priority.unwrap_or(0),
            e2e_encryption: parse_e2e_encryption_policy(ty.e2e_encryption.as_deref())?,
        })?;
        if !existed {
            self.added_types.push(id);
        }
        Ok(())
    }

    fn rollback(&mut self) {
        self.reg
            .types
            .retain(|(id, _)| !self.added_types.contains(id));
        self.reg
            .endpoints
            .retain(|(id, _)| !self.added_endpoints.contains(id));
        self.reg.next_endpoint_id = self.initial_next_endpoint_id;
        self.reg.next_type_id = self.initial_next_type_id;
    }
}

#[cfg(feature = "std")]
struct StreamingSchemaSeed<'a, 'r>(&'a mut StreamingSchemaState<'r>);

#[cfg(feature = "std")]
impl<'de> serde::de::DeserializeSeed<'de> for StreamingSchemaSeed<'_, '_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(StreamingSchemaVisitor(self.0))
    }
}

#[cfg(feature = "std")]
struct StreamingSchemaVisitor<'a, 'r>(&'a mut StreamingSchemaState<'r>);

#[cfg(feature = "std")]
impl<'de> serde::de::Visitor<'de> for StreamingSchemaVisitor<'_, '_> {
    type Value = ();

    fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("a schema object containing endpoints followed by types")
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "endpoints" => {
                    self.0.saw_endpoints = true;
                    map.next_value_seed(JsonEndpointSequence(self.0))?;
                }
                "types" => {
                    if !self.0.saw_endpoints {
                        self.0.error = Some(TelemetryError::BadArg);
                        return Err(<A::Error as serde::de::Error>::custom(
                            "endpoints must precede types for bounded loading",
                        ));
                    }
                    self.0.saw_types = true;
                    map.next_value_seed(JsonTypeSequence(self.0))?;
                }
                _ => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "std")]
struct JsonEndpointSequence<'a, 'r>(&'a mut StreamingSchemaState<'r>);

#[cfg(feature = "std")]
impl<'de> serde::de::DeserializeSeed<'de> for JsonEndpointSequence<'_, '_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor<'a, 'r>(&'a mut StreamingSchemaState<'r>);
        impl<'de> serde::de::Visitor<'de> for Visitor<'_, '_> {
            type Value = ();
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("an endpoint array")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while let Some(endpoint) = seq.next_element::<JsonEndpoint>()? {
                    if let Err(err) = self.0.add_endpoint(endpoint) {
                        self.0.error = Some(err);
                        return Err(<A::Error as serde::de::Error>::custom("schema endpoint"));
                    }
                }
                Ok(())
            }
        }
        deserializer.deserialize_seq(Visitor(self.0))
    }
}

#[cfg(feature = "std")]
struct JsonTypeSequence<'a, 'r>(&'a mut StreamingSchemaState<'r>);

#[cfg(feature = "std")]
impl<'de> serde::de::DeserializeSeed<'de> for JsonTypeSequence<'_, '_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor<'a, 'r>(&'a mut StreamingSchemaState<'r>);
        impl<'de> serde::de::Visitor<'de> for Visitor<'_, '_> {
            type Value = ();
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a data type array")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while let Some(ty) = seq.next_element::<JsonType>()? {
                    if let Err(err) = self.0.add_type(ty) {
                        self.0.error = Some(err);
                        return Err(<A::Error as serde::de::Error>::custom("schema type"));
                    }
                }
                Ok(())
            }
        }
        deserializer.deserialize_seq(Visitor(self.0))
    }
}

#[cfg(feature = "std")]
pub(super) fn register_schema_json_reader_into<R: std::io::Read>(
    reg: &mut Registry,
    reader: R,
    link_local_overlay: bool,
    max_schema_bytes: usize,
) -> TelemetryResult<()> {
    let initial_next_endpoint_id = reg.next_endpoint_id;
    let initial_next_type_id = reg.next_type_id;
    let mut state = StreamingSchemaState {
        reg,
        aliases: Vec::new(),
        alias_bytes: 0,
        added_endpoints: Vec::new(),
        added_types: Vec::new(),
        seen_types: Vec::new(),
        initial_next_endpoint_id,
        initial_next_type_id,
        link_local_overlay,
        max_schema_bytes,
        saw_endpoints: false,
        saw_types: false,
        error: None,
    };
    let mut deserializer = serde_json::Deserializer::from_reader(reader);
    let parsed =
        serde::de::DeserializeSeed::deserialize(StreamingSchemaSeed(&mut state), &mut deserializer)
            .and_then(|()| deserializer.end());
    if parsed.is_err() || !state.saw_endpoints || !state.saw_types {
        let err = state
            .error
            .take()
            .unwrap_or(TelemetryError::Unpack("schema json"));
        state.rollback();
        return Err(err);
    }
    Ok(())
}

#[cfg(feature = "std")]
pub(super) fn register_schema_json_file_into(
    reg: &mut Registry,
    path: &std::path::Path,
    link_local_overlay: bool,
    max_schema_bytes: usize,
    chunk_bytes: usize,
) -> TelemetryResult<()> {
    let file = std::fs::File::open(path).map_err(|_| TelemetryError::Io("schema json file"))?;
    let max_input_bytes = schema_json_max_input_bytes(max_schema_bytes);
    if file
        .metadata()
        .map_err(|_| TelemetryError::Io("schema json metadata"))?
        .len()
        > max_input_bytes as u64
    {
        return Err(TelemetryError::PacketTooLarge(
            "Schema JSON exceeds bounded input size",
        ));
    }
    let bounded = std::io::Read::take(file, max_input_bytes.saturating_add(1) as u64);
    let reader = std::io::BufReader::with_capacity(chunk_bytes.max(1), bounded);
    register_schema_json_reader_into(reg, reader, link_local_overlay, max_schema_bytes)
}

#[cfg(feature = "serde")]
fn json_config_to_snapshot(
    cfg: JsonConfig,
    link_local_overlay: bool,
) -> TelemetryResult<OwnedRuntimeSchemaSnapshot> {
    let mut endpoint_ids: Vec<(String, DataEndpoint)> = Vec::new();
    let mut endpoints = Vec::with_capacity(cfg.endpoints.len());
    for ep in cfg.endpoints {
        let rust_name = ep.rust.clone().unwrap_or_else(|| ep.name.clone());
        let link_local = link_local_overlay
            || ep.link_local_only.unwrap_or(false)
            || matches!(ep.broadcast_mode.as_deref(), Some("Never"));
        let id = DataEndpoint(
            schema_identity::resolve_endpoint(&ep.name, ep.id)
                .map_err(|_| TelemetryError::BadArg)?,
        );
        endpoints.push(OwnedEndpointDefinition {
            id,
            name: ep.name,
            description: ep.description.unwrap_or_default(),
            link_local_only: link_local,
        });
        for alias in [
            rust_name,
            endpoints.last().expect("new endpoint").name.clone(),
        ] {
            if endpoint_ids
                .iter()
                .any(|(known, known_id)| known == &alias && *known_id != id)
            {
                return Err(TelemetryError::BadArg);
            }
            endpoint_ids.push((alias, id));
        }
    }

    let mut types = Vec::with_capacity(cfg.types.len());
    for ty in cfg.types {
        let endpoints_for_type: Vec<DataEndpoint> = ty
            .endpoints
            .iter()
            .map(|name| {
                endpoint_ids
                    .iter()
                    .find(|(ep_name, _)| ep_name == name)
                    .map(|(_, id)| *id)
                    .unwrap_or_else(|| DataEndpoint::identity(name))
            })
            .collect::<Vec<_>>();
        let id = DataType(
            schema_identity::resolve_type(&ty.name, ty.id).map_err(|_| TelemetryError::BadArg)?,
        );
        let class = parse_message_class(&ty.class)?;
        let element = match ty.element {
            JsonElement::Static { data_type, count } => MessageElement::Static(
                count.unwrap_or(1),
                parse_message_data_type(&data_type)?,
                class,
            ),
            JsonElement::Dynamic { data_type } => {
                MessageElement::Dynamic(parse_message_data_type(&data_type)?, class)
            }
        };
        let reliable = ty.reliable;
        types.push(OwnedDataTypeDefinition {
            id,
            name: ty.name,
            description: ty.description.unwrap_or_default(),
            element,
            endpoints: endpoints_for_type,
            reliable,
            priority: ty.priority.unwrap_or(0),
            e2e_encryption: parse_e2e_encryption_policy(ty.e2e_encryption.as_deref())?,
        });
    }
    let snapshot = OwnedRuntimeSchemaSnapshot { endpoints, types };
    validate_schema_identities(&snapshot, false)?;
    Ok(snapshot)
}

#[cfg(feature = "serde")]
pub fn schema_snapshot_from_json_bytes(json: &[u8]) -> TelemetryResult<OwnedRuntimeSchemaSnapshot> {
    let cfg: JsonConfig =
        serde_json::from_slice(json).map_err(|_| TelemetryError::Unpack("schema json"))?;
    json_config_to_snapshot(cfg, false)
}

#[cfg(feature = "std")]
#[allow(dead_code)]
pub(super) fn register_owned_schema_snapshot_into(
    reg: &mut Registry,
    snapshot: OwnedRuntimeSchemaSnapshot,
) -> TelemetryResult<()> {
    for endpoint in snapshot.endpoints {
        reg.register_owned_endpoint(endpoint)?;
    }
    for ty in snapshot.types {
        reg.register_owned_type(ty)?;
    }
    Ok(())
}

#[cfg(feature = "serde")]
fn parse_message_class(s: &str) -> TelemetryResult<MessageClass> {
    match s {
        "Data" => Ok(MessageClass::Data),
        "Error" => Ok(MessageClass::Error),
        "Warning" => Ok(MessageClass::Warning),
        _ => Err(TelemetryError::BadArg),
    }
}

#[cfg(feature = "serde")]
fn parse_message_data_type(s: &str) -> TelemetryResult<MessageDataType> {
    match s {
        "Float64" => Ok(MessageDataType::Float64),
        "Float32" => Ok(MessageDataType::Float32),
        "UInt8" => Ok(MessageDataType::UInt8),
        "UInt16" => Ok(MessageDataType::UInt16),
        "UInt32" => Ok(MessageDataType::UInt32),
        "UInt64" => Ok(MessageDataType::UInt64),
        "UInt128" => Ok(MessageDataType::UInt128),
        "Int8" => Ok(MessageDataType::Int8),
        "Int16" => Ok(MessageDataType::Int16),
        "Int32" => Ok(MessageDataType::Int32),
        "Int64" => Ok(MessageDataType::Int64),
        "Int128" => Ok(MessageDataType::Int128),
        "Bool" => Ok(MessageDataType::Bool),
        "String" => Ok(MessageDataType::String),
        "Binary" => Ok(MessageDataType::Binary),
        "NoData" => Ok(MessageDataType::NoData),
        _ => Err(TelemetryError::BadArg),
    }
}
