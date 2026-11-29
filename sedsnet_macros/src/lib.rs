mod schema;
mod schema_identity;
use proc_macro::TokenStream;
use proc_macro2::Span;
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::{Ident, LitBool, LitInt, LitStr, Token, parse_macro_input};

use schema::*;

// ============================================================
// define_stack_payload!
// ============================================================

/// define_stack_payload!(env = "MAX_STACK_PAYLOAD", default = 64);
///
/// Reads the *build-time* environment variable while the proc-macro runs.
/// - If missing or invalid, falls back to `default`.
///
/// Expands to:
/// - `pub const STACK_PAYLOAD_SIZE: usize = <resolved>;`
/// - `pub enum StandardSmallPayload { Inline1(SmallPayload<1>), ..., InlineN(...), Heap(Arc<[u8]>) }`
/// - impls with `new()`, `as_slice()`, `len()`, `to_arc()`, `is_inline()`, `Deref`, `Debug`.
struct StackArgs {
    env_name: String,
    default: usize,
}

impl Parse for StackArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        // env = "..."
        let k1: Ident = input.parse()?;
        if k1 != "env" {
            return Err(syn::Error::new_spanned(k1, "expected `env`"));
        }
        input.parse::<Token![=]>()?;
        let env_lit: LitStr = input.parse()?;

        input.parse::<Token![,]>()?;

        // default = 8
        let k2: Ident = input.parse()?;
        if k2 != "default" {
            return Err(syn::Error::new_spanned(k2, "expected `default`"));
        }
        input.parse::<Token![=]>()?;
        let default_lit: LitInt = input.parse()?;
        let default = default_lit.base10_parse::<usize>()?;

        Ok(Self {
            env_name: env_lit.value(),
            default,
        })
    }
}

fn read_max_from_env(env_key: &str, default: usize) -> usize {
    match std::env::var(env_key) {
        Ok(v) => match v.trim().parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => default, // invalid -> default
        },
        Err(_) => default, // missing -> default
    }
}

#[proc_macro]
pub fn define_stack_payload(input: TokenStream) -> TokenStream {
    let StackArgs { env_name, default } = parse_macro_input!(input as StackArgs);

    let max = read_max_from_env(&env_name, default);

    // Compute powers of two up to `max`
    let mut caps = Vec::new();
    let mut cap = 1usize;
    while cap <= max {
        caps.push(cap);
        cap *= 2;
    }

    // Variants like `Inline1(SmallPayload<1>), Inline2(...), ...`
    let variants = caps.iter().map(|c| {
        let vname = syn::Ident::new(&format!("Inline{}", c), Span::call_site());
        quote! {
            #vname(crate::small_payload::SmallPayload<#c>)
        }
    });

    // new() selection arms
    let new_arms = caps.iter().map(|c| {
        let vname = syn::Ident::new(&format!("Inline{}", c), Span::call_site());
        quote! {
            if len <= #c {
                return StandardSmallPayload::#vname(
                    crate::small_payload::SmallPayload::<#c>::new(data)
                );
            }
        }
    });

    // from_arc() selection arms. Small payloads retain the inline layout;
    // larger payloads preserve the caller's allocation instead of copying it.
    let from_arc_arms = caps.iter().map(|c| {
        let vname = syn::Ident::new(&format!("Inline{}", c), Span::call_site());
        quote! {
            if len <= #c {
                return StandardSmallPayload::#vname(
                    crate::small_payload::SmallPayload::<#c>::from_arc(data)
                );
            }
        }
    });

    // match arms for as_slice()
    let as_slice_arms = caps.iter().map(|c| {
        let vname = syn::Ident::new(&format!("Inline{}", c), Span::call_site());
        quote! {
            StandardSmallPayload::#vname(inner) => inner.as_slice(),
        }
    });

    // match arms for len()
    let len_arms = caps.iter().map(|c| {
        let vname = syn::Ident::new(&format!("Inline{}", c), Span::call_site());
        quote! {
            StandardSmallPayload::#vname(inner) => inner.len(),
        }
    });

    // match arms for is_empty()
    let is_empty_arms = caps.iter().map(|c| {
        let vname = syn::Ident::new(&format!("Inline{}", c), Span::call_site());
        quote! {
            StandardSmallPayload::#vname(inner) => inner.is_empty(),
        }
    });

    // match arms for to_arc()
    let to_arc_arms = caps.iter().map(|c| {
        let vname = syn::Ident::new(&format!("Inline{}", c), Span::call_site());
        quote! {
            StandardSmallPayload::#vname(inner) => inner.to_arc(),
        }
    });

    // match arms for is_inline()
    let is_inline_arms = caps.iter().map(|c| {
        let vname = syn::Ident::new(&format!("Inline{}", c), Span::call_site());
        quote! {
            StandardSmallPayload::#vname(inner) => inner.is_inline(),
        }
    });

    // Debug arms
    let debug_arms = caps.iter().map(|c| {
        let vname = syn::Ident::new(&format!("Inline{}", c), Span::call_site());
        quote! {
            StandardSmallPayload::#vname(inner) => core::fmt::Debug::fmt(inner, f),
        }
    });

    // match arms for byte_cost()
    let byte_cost_arms = caps.iter().map(|c| {
        let vname = syn::Ident::new(&format!("Inline{}", c), Span::call_site());
        quote! {
            StandardSmallPayload::#vname(inner) => crate::queue::ByteCost::byte_cost(inner),
        }
    });

    let expanded = quote! {
        /// Max stack payload size generated by `define_stack_payload!`.
        ///
        /// This value is resolved at compile time by the proc-macro by reading
        /// the build environment variable specified in the macro invocation.
        pub const STACK_PAYLOAD_SIZE: usize = #max;

        #[derive(Clone)]
        pub enum StandardSmallPayload {
            #(#variants),*,
            Heap(alloc::sync::Arc<[u8]>),
        }

        impl StandardSmallPayload {
            #[inline]
            pub fn new(data: &[u8]) -> Self {
                let len = data.len();
                #(#new_arms)*
                StandardSmallPayload::Heap(alloc::sync::Arc::from(data))
            }

            #[inline]
            pub fn from_arc(data: alloc::sync::Arc<[u8]>) -> Self {
                let len = data.len();
                #(#from_arc_arms)*
                StandardSmallPayload::Heap(data)
            }

            #[inline]
            pub fn as_slice(&self) -> &[u8] {
                match self {
                    #(#as_slice_arms)*
                    StandardSmallPayload::Heap(arc) => arc,
                }
            }

            #[inline]
            pub fn len(&self) -> usize {
                match self {
                    #(#len_arms)*
                    StandardSmallPayload::Heap(arc) => arc.len(),
                }
            }

            #[inline]
            pub fn is_empty(&self) -> bool {
                match self {
                    #(#is_empty_arms)*
                    StandardSmallPayload::Heap(arc) => arc.is_empty(),
                }
            }

            #[inline]
            pub fn to_arc(&self) -> alloc::sync::Arc<[u8]> {
                match self {
                    #(#to_arc_arms)*
                    StandardSmallPayload::Heap(arc) => arc.clone(),
                }
            }

            #[inline]
            pub fn is_inline(&self) -> bool {
                match self {
                    #(#is_inline_arms)*
                    StandardSmallPayload::Heap(_) => false,
                }
            }
        }

        impl crate::queue::ByteCost for StandardSmallPayload {
            #[inline]
            fn byte_cost(&self) -> usize {
                match self {
                    #(#byte_cost_arms)*
                    StandardSmallPayload::Heap(arc) => {
                        core::mem::size_of::<StandardSmallPayload>() + arc.len()
                    }
                }
            }
        }

        impl core::cmp::PartialEq for StandardSmallPayload {
            #[inline]
            fn eq(&self, other: &Self) -> bool {
                self.as_slice() == other.as_slice()
            }
        }
        impl core::cmp::Eq for StandardSmallPayload {}

        impl core::cmp::PartialEq<[u8]> for StandardSmallPayload {
            #[inline]
            fn eq(&self, other: &[u8]) -> bool {
                self.as_slice() == other
            }
        }

        impl core::cmp::PartialEq<StandardSmallPayload> for [u8] {
            #[inline]
            fn eq(&self, other: &StandardSmallPayload) -> bool {
                self == other.as_slice()
            }
        }

        impl core::cmp::PartialEq<alloc::sync::Arc<[u8]>> for StandardSmallPayload {
            #[inline]
            fn eq(&self, other: &alloc::sync::Arc<[u8]>) -> bool {
                self.as_slice() == other.as_ref()
            }
        }

        impl core::ops::Deref for StandardSmallPayload {
            type Target = [u8];
            #[inline]
            fn deref(&self) -> &[u8] {
                self.as_slice()
            }
        }

        impl core::fmt::Debug for StandardSmallPayload {
            #[inline]
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self {
                    #(#debug_arms)*
                    StandardSmallPayload::Heap(arc) => write!(
                        f,
                        "{}::Heap({} bytes)",
                        stringify!(StandardSmallPayload),
                        arc.len()
                    ),
                }
            }
        }
    };

    expanded.into()
}

// ============================================================
// define_telemetry_schema!
// ============================================================
//
// Usage (in caller crate):
//   define_telemetry_schema!(path = "telemetry_config.json");
//
// Path resolution:
// - First tries: <caller crate>/CARGO_MANIFEST_DIR + path
// - If that env var is missing (non-Cargo builds), errors with a helpful message.
//
// Naming requirements:
// - JsonEndpoint.name and JsonType.name MUST be ALL CAPS / underscores (e.g. "RADIO", "GPS_DATA")
// - JsonEndpoint.rust and JsonType.rust MUST be valid Rust PascalCase identifiers (e.g. "Radio", "GpsData")

#[proc_macro]
pub fn define_telemetry_schema(input: TokenStream) -> TokenStream {
    let SchemaArgs {
        path,
        timesync,
        discovery,
    } = parse_macro_input!(input as SchemaArgs);

    let cfg = match load_merged_schema(&path) {
        Ok(v) => v,
        Err(e) => {
            return syn::Error::new(Span::call_site(), e)
                .to_compile_error()
                .into();
        }
    };
    if let Err(error) = validate_schema_ids(&cfg) {
        return syn::Error::new(Span::call_site(), error)
            .to_compile_error()
            .into();
    }
    let timesync_enabled = timesync;
    let discovery_enabled = discovery;

    // Rust aliases share the generated enum namespace, but do not assign
    // wire semantics to an application's schema name.
    for ty in &cfg.types {
        let reserved_alias = matches!(
            ty.rust.as_str(),
            "TelemetryError" | "ReliableAck" | "ReliablePartialAck" | "ReliablePacketRequest"
        ) || (timesync_enabled
            && matches!(
                ty.rust.as_str(),
                "TimeSyncAnnounce" | "TimeSyncRequest" | "TimeSyncResponse"
            ))
            || (discovery_enabled
                && matches!(
                    ty.rust.as_str(),
                    "DiscoveryAnnounce" | "DiscoveryTimeSyncSources" | "DiscoveryTopology"
                ));
        if reserved_alias {
            return syn::Error::new(
                Span::call_site(),
                "application Rust alias collides with a generated SDK variant",
            )
            .to_compile_error()
            .into();
        }
    }
    for ep in &cfg.endpoints {
        if ep.rust == "TelemetryError"
            || (timesync_enabled && ep.rust == "TimeSync")
            || (discovery_enabled && ep.rust == "Discovery")
        {
            return syn::Error::new(
                Span::call_site(),
                "application Rust alias collides with a generated SDK variant",
            )
            .to_compile_error()
            .into();
        }
    }

    // ----------------------------
    // Validate + prep endpoints
    // ----------------------------
    let mut ep_idents = Vec::<syn::Ident>::new();
    let mut ep_docs = Vec::<String>::new();
    let mut ep_names = Vec::<String>::new();
    let mut ep_link_local = Vec::<bool>::new();

    for ep in &cfg.endpoints {
        if let Err(e) = ensure_caps_name("endpoint", &ep.name) {
            return syn::Error::new(Span::call_site(), e)
                .to_compile_error()
                .into();
        }

        let id = match valid_ident_or_compile_error(&ep.rust) {
            Ok(id) => id,
            Err(tokens) => return tokens,
        };

        ep_idents.push(id);
        ep_docs.push(ep.doc.clone().unwrap_or_default());
        ep_names.push(ep.name.clone());
        ep_link_local.push(ep.link_local_only.unwrap_or(false));
    }

    if timesync_enabled {
        ep_idents.push(syn::Ident::new("TimeSync", Span::call_site()));
        ep_docs.push("Time sync routing endpoint (always forwarded).".to_string());
        ep_names.push("SEDSNET_TIME_SYNC".to_string());
        ep_link_local.push(false);
    }
    if discovery_enabled {
        ep_idents.push(syn::Ident::new("Discovery", Span::call_site()));
        ep_docs.push("Discovery control endpoint for internal route advertisements.".to_string());
        ep_names.push("SEDSNET_DISCOVERY".to_string());
        ep_link_local.push(false);
    }

    ep_idents.push(syn::Ident::new("TelemetryError", Span::call_site()));
    ep_docs.push(
        "Encoded telemetry error text (string payload) (CRITICAL FOR SYSTEM FUNCTIONALITY, DO NOT REMOVE)"
            .to_string(),
    );
    ep_names.push("SEDSNET_ERROR".to_string());
    ep_link_local.push(false);

    let ep_values = ep_idents
        .iter()
        .zip(&ep_names)
        .map(|(rust, name)| {
            let explicit = cfg
                .endpoints
                .iter()
                .find(|ep| ep.rust == rust.to_string())
                .and_then(|ep| ep.id);
            schema_identity::resolve_endpoint(name, explicit).expect("validated endpoint identity")
        })
        .collect::<Vec<_>>();
    let max_ep_value = ep_values.iter().copied().max().unwrap_or(0);
    let ep_variants = ep_idents
        .iter()
        .zip(&ep_docs)
        .zip(&ep_values)
        .map(|((id, doc), value)| {
            // Emit an explicit discriminant; list order is never a wire identity.
            quote!(#[doc = #doc] #id = #value,)
        });

    // DataEndpoint::as_str() uses JSON "name" (RADIO, SD_CARD, ...)
    let ep_meta_arms = ep_idents
        .iter()
        .zip(ep_names.iter())
        .zip(ep_link_local.iter())
        .map(|((id, name), link_local_only)| {
            let link_local_only = *link_local_only;
            quote! {
                DataEndpoint::#id => EndpointMeta {
                    name: #name,
                    link_local_only: #link_local_only,
                },
            }
        });

    // ----------------------------
    // Validate + prep types
    // ----------------------------
    let mut ty_entries: Vec<(syn::Ident, String)> = Vec::new();

    for ty in &cfg.types {
        if let Err(e) = ensure_caps_name("type", &ty.name) {
            return syn::Error::new(Span::call_site(), e)
                .to_compile_error()
                .into();
        }

        let mut saw_link_local = false;
        let mut saw_non_link_local = false;
        for eprust in &ty.endpoints {
            if let Some(ep) = cfg.endpoints.iter().find(|ep| ep.rust == *eprust) {
                if ep.link_local_only.unwrap_or(false) {
                    saw_link_local = true;
                } else {
                    saw_non_link_local = true;
                }
            }
        }
        if saw_link_local && saw_non_link_local {
            return syn::Error::new(
                Span::call_site(),
                format!(
                    "telemetry_config.json: type {} ({}) mixes link-local-only and normal endpoints; split it into separate types",
                    ty.rust, ty.name
                ),
            )
                .to_compile_error()
                .into();
        }

        let id = match valid_ident_or_compile_error(&ty.rust) {
            Ok(id) => id,
            Err(tokens) => return tokens,
        };

        ty_entries.push((id, ty.doc.clone().unwrap_or_default()));
    }

    if timesync_enabled {
        ty_entries.push((
            syn::Ident::new("TimeSyncAnnounce", Span::call_site()),
            "Time source announce (priority, time_ms).".to_string(),
        ));
        ty_entries.push((
            syn::Ident::new("TimeSyncRequest", Span::call_site()),
            "Time sync request (seq, t1_ms).".to_string(),
        ));
        ty_entries.push((
            syn::Ident::new("TimeSyncResponse", Span::call_site()),
            "Time sync response (seq, t1_ms, t2_ms, t3_ms).".to_string(),
        ));
    }
    if discovery_enabled {
        ty_entries.push((
            syn::Ident::new("DiscoveryAnnounce", Span::call_site()),
            "Endpoint discovery advertisement (dynamic list of endpoint IDs).".to_string(),
        ));
        ty_entries.push((
            syn::Ident::new("DiscoveryTimeSyncSources", Span::call_site()),
            "Time sync source discovery advertisement (dynamic list of sender IDs).".to_string(),
        ));
        ty_entries.push((
            syn::Ident::new("DiscoveryTopology", Span::call_site()),
            "Full board-topology discovery advertisement (boards, endpoints, and connections)."
                .to_string(),
        ));
    }
    ty_entries.push((
        syn::Ident::new("ReliableAck", Span::call_site()),
        "Internal reliable-delivery acknowledgement (type, seq).".to_string(),
    ));
    ty_entries.push((
        syn::Ident::new("ReliablePartialAck", Span::call_site()),
        "Internal reliable-delivery selective acknowledgement (type, seq).".to_string(),
    ));
    ty_entries.push((
        syn::Ident::new("ReliablePacketRequest", Span::call_site()),
        "Internal reliable-delivery retransmit request (type, seq).".to_string(),
    ));

    ty_entries.push((
        syn::Ident::new("TelemetryError", Span::call_site()),
        "SDK error text".to_string(),
    ));
    let ty_values = ty_entries
        .iter()
        .map(|(rust, _)| {
            if let Some(ty) = cfg.types.iter().find(|ty| ty.rust == rust.to_string()) {
                return schema_identity::resolve_type(&ty.name, ty.id)
                    .expect("validated type identity");
            }
            let name = match rust.to_string().as_str() {
                "TelemetryError" => "SEDSNET_ERROR",
                "ReliableAck" => "SEDSNET_RELIABLE_ACK",
                "ReliablePacketRequest" => "SEDSNET_RELIABLE_PACKET_REQUEST",
                "ReliablePartialAck" => "SEDSNET_RELIABLE_PARTIAL_ACK",
                "TimeSyncAnnounce" => "SEDSNET_TIME_SYNC_ANNOUNCE",
                "TimeSyncRequest" => "SEDSNET_TIME_SYNC_REQUEST",
                "TimeSyncResponse" => "SEDSNET_TIME_SYNC_RESPONSE",
                "DiscoveryAnnounce" => "SEDSNET_DISCOVERY_ANNOUNCE",
                "DiscoveryTimeSyncSources" => "SEDSNET_DISCOVERY_TIMESYNC_SOURCES",
                "DiscoveryTopology" => "SEDSNET_DISCOVERY_TOPOLOGY",
                _ => unreachable!("generated SDK protocol variant"),
            };
            schema_identity::type_id(name)
        })
        .collect::<Vec<_>>();
    let max_ty_value = ty_values.iter().copied().max().unwrap_or(0);
    let ty_variants = ty_entries
        .iter()
        .zip(&ty_values)
        .map(|((id, doc), value)| quote!(#[doc = #doc] #id = #value,));

    let builtin_ty_meta = {
        let endpoints_tokens: Vec<proc_macro2::TokenStream> =
            vec![quote!(DataEndpoint::TelemetryError)];
        quote! {
            DataType::ReliableAck => MessageMeta {
                name: "SEDSNET_RELIABLE_ACK",
                element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
                endpoints: &[#(#endpoints_tokens),*],
                reliable: crate::ReliableMode::None,
                priority: 250,
            },
            DataType::ReliablePacketRequest => MessageMeta {
                name: "SEDSNET_RELIABLE_PACKET_REQUEST",
                element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
                endpoints: &[#(#endpoints_tokens),*],
                reliable: crate::ReliableMode::None,
                priority: 250,
            },
            DataType::ReliablePartialAck => MessageMeta {
                name: "SEDSNET_RELIABLE_PARTIAL_ACK",
                element: MessageElement::Static(2, MessageDataType::UInt32, MessageClass::Data),
                endpoints: &[#(#endpoints_tokens),*],
                reliable: crate::ReliableMode::None,
                priority: 250,
            },
            DataType::TelemetryError => MessageMeta {
                name: "SEDSNET_ERROR",
                element: MessageElement::Dynamic(MessageDataType::String, MessageClass::Error),
                endpoints: &[#(#endpoints_tokens),*],
                reliable: crate::ReliableMode::None,
                priority: 255,
            },
        }
    };

    let ty_meta_arms = cfg.types.iter().map(|ty| {
        let rust_id = syn::Ident::new(&ty.rust, Span::call_site());
        let name = &ty.name;
        let reliable_mode = reliable_token(&ty.reliable);

        let class_ts = msg_class_token(&ty.class);
        let priority = ty.priority.unwrap_or(0);

        let endpoints_tokens: Vec<proc_macro2::TokenStream> = ty
            .endpoints
            .iter()
            .map(|eprust| {
                let e = syn::Ident::new(eprust, Span::call_site());
                quote!(DataEndpoint::#e)
            })
            .collect();

        let element_ts = match &ty.element {
            JsonElement::Static { count, data_type } => {
                let dt = msg_datatype_token(data_type);
                quote!(MessageElement::Static(#count, #dt, #class_ts))
            }
            JsonElement::Dynamic { data_type } => {
                let dt = msg_datatype_token(data_type);
                quote!(MessageElement::Dynamic(#dt, #class_ts))
            }
        };

        quote! {
            DataType::#rust_id => MessageMeta {
                name: #name,
                element: #element_ts,
                endpoints: &[#(#endpoints_tokens),*],
                reliable: #reliable_mode,
                priority: #priority,
            },
        }
    });

    let timesync_ty_meta = if timesync_enabled {
        quote! {
            DataType::TimeSyncAnnounce => MessageMeta {
                name: "SEDSNET_TIME_SYNC_ANNOUNCE",
                element: MessageElement::Static(2, MessageDataType::UInt64, MessageClass::Data),
                endpoints: &[DataEndpoint::TimeSync],
                reliable: crate::ReliableMode::None,
                priority: 245,
            },
            DataType::TimeSyncRequest => MessageMeta {
                name: "SEDSNET_TIME_SYNC_REQUEST",
                element: MessageElement::Static(2, MessageDataType::UInt64, MessageClass::Data),
                endpoints: &[DataEndpoint::TimeSync],
                reliable: crate::ReliableMode::None,
                priority: 245,
            },
            DataType::TimeSyncResponse => MessageMeta {
                name: "SEDSNET_TIME_SYNC_RESPONSE",
                element: MessageElement::Static(4, MessageDataType::UInt64, MessageClass::Data),
                endpoints: &[DataEndpoint::TimeSync],
                reliable: crate::ReliableMode::None,
                priority: 245,
            },
        }
    } else {
        quote! {}
    };

    let discovery_ty_meta = if discovery_enabled {
        quote! {
            DataType::DiscoveryAnnounce => MessageMeta {
                name: "SEDSNET_DISCOVERY_ANNOUNCE",
                element: MessageElement::Dynamic(MessageDataType::UInt32, MessageClass::Data),
                endpoints: &[DataEndpoint::Discovery],
                reliable: crate::ReliableMode::None,
                priority: 240,
            },
            DataType::DiscoveryTimeSyncSources => MessageMeta {
                name: "SEDSNET_DISCOVERY_TIMESYNC_SOURCES",
                element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
                endpoints: &[DataEndpoint::Discovery],
                reliable: crate::ReliableMode::None,
                priority: 240,
            },
            DataType::DiscoveryTopology => MessageMeta {
                name: "SEDSNET_DISCOVERY_TOPOLOGY",
                element: MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
                endpoints: &[DataEndpoint::Discovery],
                reliable: crate::ReliableMode::Ordered,
                priority: 240,
            },
        }
    } else {
        quote! {}
    };

    let expanded = quote! {
        // Auto-generated by `define_telemetry_schema!`.
        // Source: telemetry schema JSON.

        pub const MAX_VALUE_DATA_ENDPOINT: u32 = #max_ep_value;
        pub const MAX_VALUE_DATA_TYPE: u32 = #max_ty_value;

        // -----------------------------------------------------------------------------
        // Endpoints
        // -----------------------------------------------------------------------------

        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, EnumCount)]
        #[repr(u32)]
        pub enum DataEndpoint {
            #(#ep_variants)*
        }

        pub const fn get_endpoint_meta(endpoint_type: DataEndpoint) -> EndpointMeta {
            match endpoint_type {
                #(#ep_meta_arms)*
            }
        }

        // -----------------------------------------------------------------------------
        // Data types
        // -----------------------------------------------------------------------------

        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, EnumCount)]
        #[repr(u32)]
        pub enum DataType {
            #(#ty_variants)*
        }

        pub const fn get_message_meta(data_type: DataType) -> MessageMeta {
            match data_type {
                #builtin_ty_meta
                #timesync_ty_meta
                #discovery_ty_meta
                #(#ty_meta_arms)*
            }
        }
    };

    expanded.into()
}

#[cfg(test)]
mod tests;
