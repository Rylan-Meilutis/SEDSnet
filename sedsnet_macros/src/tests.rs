use super::*;
use std::path::Path;

fn endpoint(rust: &str, name: &str, link_local_only: bool) -> JsonEndpoint {
    JsonEndpoint {
        id: None,
        rust: rust.to_string(),
        name: name.to_string(),
        doc: None,
        deprecated_broadcast_mode: None,
        link_local_only: Some(link_local_only),
    }
}

fn datatype(rust: &str, name: &str, endpoints: &[&str]) -> JsonType {
    JsonType {
        id: None,
        rust: rust.to_string(),
        name: name.to_string(),
        doc: None,
        reliable: JsonReliability::Off,
        priority: Some(0),
        element: JsonElement::Dynamic {
            data_type: "String".to_string(),
        },
        class: "Data".to_string(),
        endpoints: endpoints.iter().map(|ep| ep.to_string()).collect(),
    }
}

fn base_schema() -> TelemetryConfig {
    TelemetryConfig {
        endpoints: vec![
            endpoint("Radio", "RADIO", false),
            endpoint("SdCard", "SD_CARD", false),
        ],
        types: vec![datatype(
            "MessageData",
            "MESSAGE_DATA",
            &["Radio", "SdCard"],
        )],
    }
}

#[test]
fn merge_ipc_overlay_appends_valid_entries() {
    let mut base = base_schema();
    let overlay = TelemetryConfig {
        endpoints: vec![endpoint("SoftwareBus", "SOFTWARE_BUS", true)],
        types: vec![datatype("IpcMessage", "IPC_MESSAGE", &["SoftwareBus"])],
    };

    merge_ipc_overlay(&mut base, overlay, Path::new("ipc.json")).unwrap();

    assert_eq!(base.endpoints.len(), 3);
    assert_eq!(base.types.len(), 2);
    assert_eq!(base.endpoints[2].rust, "SoftwareBus");
    assert_eq!(base.types[1].name, "IPC_MESSAGE");
}

#[test]
fn merge_ipc_overlay_coerces_overlay_endpoints_to_link_local() {
    let mut base = base_schema();
    let overlay = TelemetryConfig {
        endpoints: vec![endpoint("SoftwareBus", "SOFTWARE_BUS", false)],
        types: vec![datatype("IpcMessage", "IPC_MESSAGE", &["SoftwareBus"])],
    };

    merge_ipc_overlay(&mut base, overlay, Path::new("ipc.json")).unwrap();
    assert_eq!(base.endpoints[2].link_local_only, Some(true));
}

#[test]
fn normalize_base_schema_forces_non_link_local_endpoints() {
    let mut base = TelemetryConfig {
        endpoints: vec![endpoint("Radio", "RADIO", true)],
        types: vec![datatype("MessageData", "MESSAGE_DATA", &["Radio"])],
    };

    normalize_base_schema(&mut base);
    assert_eq!(base.endpoints[0].link_local_only, Some(false));
}

#[test]
fn normalize_base_schema_upgrades_legacy_broadcast_mode_never() {
    let mut base = TelemetryConfig {
        endpoints: vec![JsonEndpoint {
            id: None,
            rust: "SoftwareBus".to_string(),
            name: "SOFTWARE_BUS".to_string(),
            doc: None,
            deprecated_broadcast_mode: Some("Never".to_string()),
            link_local_only: None,
        }],
        types: vec![datatype("IpcMessage", "IPC_MESSAGE", &["SoftwareBus"])],
    };

    normalize_base_schema(&mut base);
    assert_eq!(base.endpoints[0].link_local_only, Some(true));
}

#[test]
fn merge_ipc_overlay_rejects_endpoint_collisions() {
    let mut base = base_schema();
    let overlay = TelemetryConfig {
        endpoints: vec![endpoint("Radio", "SOFTWARE_BUS", true)],
        types: vec![datatype("IpcMessage", "IPC_MESSAGE", &["Radio"])],
    };

    let err = merge_ipc_overlay(&mut base, overlay, Path::new("ipc.json")).unwrap_err();
    assert!(err.contains("endpoint rust variant"));
    assert!(err.contains("collides"));
}

#[test]
fn merge_ipc_overlay_rejects_type_name_collisions() {
    let mut base = base_schema();
    let overlay = TelemetryConfig {
        endpoints: vec![endpoint("SoftwareBus", "SOFTWARE_BUS", true)],
        types: vec![datatype("IpcMessage", "MESSAGE_DATA", &["SoftwareBus"])],
    };

    let err = merge_ipc_overlay(&mut base, overlay, Path::new("ipc.json")).unwrap_err();
    assert!(err.contains("type name"));
    assert!(err.contains("collides"));
}
