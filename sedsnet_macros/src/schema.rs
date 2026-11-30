//! Schema JSON model, loading, validation and token helpers for `define_telemetry_schema!`.

use super::*;

#[derive(Debug, serde::Deserialize)]
pub(super) struct TelemetryConfig {
    pub(super) endpoints: Vec<JsonEndpoint>,
    pub(super) types: Vec<JsonType>,
}

#[derive(Debug, serde::Deserialize)]
pub(super) struct JsonEndpoint {
    #[serde(default)]
    pub(super) id: Option<u32>,
    /// Rust enum variant, e.g. "Radio"
    pub(super) rust: String,
    /// Schema string name, e.g. "RADIO" (MUST be all caps)
    pub(super) name: String,
    /// Optional docstring for the enum variant
    #[serde(default)]
    pub(super) doc: Option<String>,
    /// Deprecated legacy field; normalized into `link_local_only`.
    #[serde(default, alias = "broadcast_mode")]
    pub(super) deprecated_broadcast_mode: Option<String>,
    #[serde(default)]
    pub(super) link_local_only: Option<bool>,
}

#[derive(Debug, serde::Deserialize)]
pub(super) enum JsonReliability {
    Off,
    Ordered,
    Unordered,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JsonType {
    #[serde(default)]
    pub(super) id: Option<u32>,
    /// Rust enum variant, e.g. "GpsData"
    pub(super) rust: String,
    /// Schema string name, e.g. "GPS_DATA" (MUST be all caps)
    pub(super) name: String,
    #[serde(default)]
    pub(super) doc: Option<String>,

    pub(super) reliable: JsonReliability,
    #[serde(default)]
    pub(super) priority: Option<u8>,

    pub(super) element: JsonElement,
    pub(super) class: String,

    /// list of DataEndpoint rust variants, e.g. ["SdCard","Radio"]
    pub(super) endpoints: Vec<String>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(tag = "kind")]
pub(super) enum JsonElement {
    Static { count: usize, data_type: String },
    Dynamic { data_type: String },
}

pub(super) struct SchemaArgs {
    pub(super) path: String,
    pub(super) timesync: bool,
    pub(super) discovery: bool,
}

impl Parse for SchemaArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut path: Option<String> = None;
        let mut timesync = false;
        let mut discovery = false;

        while !input.is_empty() {
            let k: Ident = input.parse()?;
            input.parse::<Token![=]>()?;

            if k == "path" {
                let path_lit: LitStr = input.parse()?;
                path = Some(path_lit.value());
            } else if k == "timesync" {
                let ts_lit: LitBool = input.parse()?;
                timesync = ts_lit.value();
            } else if k == "discovery" {
                let disc_lit: LitBool = input.parse()?;
                discovery = disc_lit.value();
            } else {
                return Err(syn::Error::new_spanned(
                    k,
                    "expected `path`, `timesync`, or `discovery`",
                ));
            }

            if input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
            }
        }

        let path = path.ok_or_else(|| syn::Error::new(Span::call_site(), "missing `path`"))?;
        Ok(Self {
            path,
            timesync,
            discovery,
        })
    }
}

fn ensure_valid_ident(s: &str) -> Result<syn::Ident, String> {
    syn::parse_str::<syn::Ident>(s).map_err(|_| format!("invalid Rust identifier: {s:?}"))
}

pub(super) fn ensure_caps_name(kind: &str, s: &str) -> Result<(), String> {
    if s.is_empty() {
        return Err(format!("{kind}.name is empty"));
    }
    let ok = s
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if !ok {
        return Err(format!(
            "{kind}.name must be ALL CAPS/underscore (e.g. \"RADIO\", \"GPS_DATA\"); got {s:?}"
        ));
    }
    Ok(())
}

pub(super) fn valid_ident_or_compile_error(s: &str) -> Result<syn::Ident, TokenStream> {
    ensure_valid_ident(s).map_err(|e| {
        syn::Error::new(Span::call_site(), e)
            .to_compile_error()
            .into()
    })
}

pub(super) fn validate_schema_ids(cfg: &TelemetryConfig) -> Result<(), String> {
    let mut endpoints = std::collections::HashMap::new();
    let mut endpoint_names = std::collections::HashMap::new();
    let mut aliases = std::collections::HashMap::new();
    let mut types = std::collections::HashMap::new();
    let mut type_names = std::collections::HashMap::new();
    for ep in &cfg.endpoints {
        let id = schema_identity::resolve_endpoint(&ep.name, ep.id).map_err(str::to_owned)?;
        if (200..=202).contains(&id) {
            return Err("SDK protocol endpoints are built in".into());
        }
        if endpoints.insert(id, &ep.name).is_some() || endpoint_names.insert(&ep.name, id).is_some()
        {
            return Err("endpoint identity collision".into());
        }
        for alias in [&ep.name, &ep.rust] {
            if aliases
                .insert(alias, id)
                .is_some_and(|previous| previous != id)
            {
                return Err("endpoint alias collision".into());
            }
        }
    }
    for ty in &cfg.types {
        let id = schema_identity::resolve_type(&ty.name, ty.id).map_err(str::to_owned)?;
        if id <= 18 {
            return Err("SDK protocol types are built in".into());
        }
        if types.insert(id, &ty.name).is_some() || type_names.insert(&ty.name, id).is_some() {
            return Err("type identity collision".into());
        }
    }
    Ok(())
}

fn caller_manifest_dir() -> Result<std::path::PathBuf, String> {
    let m = std::env::var("CARGO_MANIFEST_DIR")
        .map_err(|_| "CARGO_MANIFEST_DIR not set; define_telemetry_schema! must be built via Cargo (or switch to an include_str!-based macro)".to_string())?;
    Ok(std::path::PathBuf::from(m))
}

fn resolve_schema_path(path_rel: &str) -> Result<std::path::PathBuf, String> {
    let root = caller_manifest_dir()?;
    if let Ok(override_path) = std::env::var("SEDSNET_SCHEMA_PATH") {
        if override_path.trim().is_empty() {
            return Err("SEDSNET_SCHEMA_PATH is set but empty".to_string());
        }
        let p = std::path::PathBuf::from(override_path);
        if p.is_absolute() {
            return Ok(p);
        }
        return Ok(root.join(p));
    }
    Ok(root.join(path_rel))
}

fn resolve_optional_ipc_schema_path() -> Result<Option<std::path::PathBuf>, String> {
    let root = caller_manifest_dir()?;
    let Ok(override_path) = std::env::var("SEDSNET_IPC_SCHEMA_PATH") else {
        return Ok(None);
    };
    if override_path.trim().is_empty() {
        return Err("SEDSNET_IPC_SCHEMA_PATH is set but empty".to_string());
    }
    let path = std::path::PathBuf::from(override_path);
    Ok(Some(if path.is_absolute() {
        path
    } else {
        root.join(path)
    }))
}

fn load_schema(path_rel: &str) -> Result<TelemetryConfig, String> {
    let root = caller_manifest_dir()?;
    let path = resolve_schema_path(path_rel)?;

    let bytes = std::fs::read(&path).map_err(|e| {
        format!(
            "failed to read telemetry schema at {}: {e}\n\
             note: path is resolved as CARGO_MANIFEST_DIR ({}) + {:?} (override with SEDSNET_SCHEMA_PATH)",
            path.display(),
            root.display(),
            path_rel
        )
    })?;

    serde_json::from_slice::<TelemetryConfig>(&bytes)
        .map_err(|e| format!("failed to parse {} as JSON: {e}", path.display()))
}

pub(super) fn normalize_base_schema(cfg: &mut TelemetryConfig) {
    for ep in &mut cfg.endpoints {
        normalize_endpoint_legacy_fields(ep);
        if ep.deprecated_broadcast_mode.as_deref() != Some("Never") {
            ep.link_local_only = Some(false);
        }
    }
}

fn normalize_endpoint_legacy_fields(ep: &mut JsonEndpoint) {
    let Some(mode) = ep.deprecated_broadcast_mode.as_deref() else {
        return;
    };

    if mode == "Never" {
        ep.link_local_only = Some(true);
    }
}

pub(super) fn load_merged_schema(path_rel: &str) -> Result<TelemetryConfig, String> {
    let mut cfg = load_schema(path_rel)?;
    normalize_base_schema(&mut cfg);
    let Some(overlay_path) = resolve_optional_ipc_schema_path()? else {
        return Ok(cfg);
    };

    let bytes = std::fs::read(&overlay_path).map_err(|e| {
        format!(
            "failed to read IPC overlay schema at {}: {e}\n\
             note: set SEDSNET_IPC_SCHEMA_PATH to a JSON file containing only board-local link-local endpoints/types",
            overlay_path.display()
        )
    })?;

    let overlay = serde_json::from_slice::<TelemetryConfig>(&bytes)
        .map_err(|e| format!("failed to parse {} as JSON: {e}", overlay_path.display()))?;
    merge_ipc_overlay(&mut cfg, overlay, &overlay_path)?;
    Ok(cfg)
}

pub(super) fn merge_ipc_overlay(
    base: &mut TelemetryConfig,
    overlay: TelemetryConfig,
    overlay_path: &std::path::Path,
) -> Result<(), String> {
    let mut overlay = overlay;
    let mut endpoint_rust = std::collections::HashSet::<&str>::new();
    let mut endpoint_name = std::collections::HashSet::<&str>::new();
    let mut type_rust = std::collections::HashSet::<&str>::new();
    let mut type_name = std::collections::HashSet::<&str>::new();

    for ep in &base.endpoints {
        endpoint_rust.insert(ep.rust.as_str());
        endpoint_name.insert(ep.name.as_str());
    }
    for ty in &base.types {
        type_rust.insert(ty.rust.as_str());
        type_name.insert(ty.name.as_str());
    }

    for ep in &mut overlay.endpoints {
        ep.link_local_only = Some(true);
    }

    for ep in &overlay.endpoints {
        if !endpoint_rust.insert(ep.rust.as_str()) {
            return Err(format!(
                "{}: IPC overlay endpoint rust variant {:?} collides with the base schema",
                overlay_path.display(),
                ep.rust
            ));
        }
        if !endpoint_name.insert(ep.name.as_str()) {
            return Err(format!(
                "{}: IPC overlay endpoint name {:?} collides with the base schema",
                overlay_path.display(),
                ep.name
            ));
        }
    }

    for ty in &overlay.types {
        if !type_rust.insert(ty.rust.as_str()) {
            return Err(format!(
                "{}: IPC overlay type rust variant {:?} collides with the base schema",
                overlay_path.display(),
                ty.rust
            ));
        }
        if !type_name.insert(ty.name.as_str()) {
            return Err(format!(
                "{}: IPC overlay type name {:?} collides with the base schema",
                overlay_path.display(),
                ty.name
            ));
        }
    }

    base.endpoints.extend(overlay.endpoints);
    base.types.extend(overlay.types);
    Ok(())
}

pub(super) fn msg_datatype_token(name: &str) -> proc_macro2::TokenStream {
    // Must match caller crate's MessageDataType variant names exactly.
    let id = syn::Ident::new(name, Span::call_site());
    quote!(MessageDataType::#id)
}

pub(super) fn msg_class_token(name: &str) -> proc_macro2::TokenStream {
    // Must match caller crate's MessageClass variant names exactly.
    let id = syn::Ident::new(name, Span::call_site());
    quote!(MessageClass::#id)
}

pub(super) fn reliable_token(mode: &JsonReliability) -> proc_macro2::TokenStream {
    match mode {
        JsonReliability::Off => quote!(crate::ReliableMode::None),
        JsonReliability::Ordered => quote!(crate::ReliableMode::Ordered),
        JsonReliability::Unordered => quote!(crate::ReliableMode::Unordered),
    }
}
