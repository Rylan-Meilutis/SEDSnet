use super::*;
fn protocol_registry() -> Registry {
    let mut registry = Registry::new();
    registry
        .endpoints
        .retain(|(id, _)| is_internal_endpoint(*id));
    registry.types.retain(|(id, _)| is_internal_data_type(*id));
    registry
}

#[test]
fn macro_resolver_is_generated_from_the_same_authority() {
    let expected = concat!(
        "// Generated mirror of src/schema_identity.rs; run scripts/sync-schema-identity.py.\n",
        include_str!("../schema_identity.rs")
    );
    assert_eq!(
        expected,
        include_str!("../../sedsnet_macros/src/schema_identity.rs")
    );
}

#[test]
fn arbitrary_names_can_preserve_explicit_legacy_ids_in_all_json_loaders() {
    let bytes = br#"{"endpoints":[{"rust":"Destination","name":"CUSTOM_DESTINATION","id":100}],"types":[{"name":"CUSTOM_SAMPLE","id":101,"class":"Data","element":{"kind":"Dynamic","data_type":"Binary"},"endpoints":["CUSTOM_DESTINATION"],"reliable":"Off"}]}"#;
    let snapshot = schema_snapshot_from_json_bytes(bytes).unwrap();
    assert_eq!(snapshot.endpoints[0].id, DataEndpoint(100));
    assert_eq!(snapshot.types[0].id, DataType(101));
    assert_eq!(snapshot.types[0].endpoints, [DataEndpoint(100)]);
    let mut registry = protocol_registry();
    register_schema_json_reader_into(&mut registry, &bytes[..], false, usize::MAX).unwrap();
    assert_eq!(
        registry
            .types
            .iter()
            .find(|(id, _)| id.0 == 101)
            .unwrap()
            .1
            .endpoints
            .as_ref(),
        &[DataEndpoint(100)]
    );
}

#[test]
fn protocol_metadata_cannot_be_overridden_by_remote_schema() {
    let registry = protocol_registry();
    let (_, meta) = registry
        .types
        .iter()
        .find(|(id, _)| *id == DataType::ReliableAck)
        .unwrap();
    let original = OwnedDataTypeDefinition {
        id: DataType::ReliableAck,
        name: meta.name.to_string(),
        description: meta.description.to_string(),
        element: meta.element,
        endpoints: meta.endpoints.to_vec(),
        reliable: meta.reliable,
        priority: meta.priority,
        e2e_encryption: meta.e2e_encryption,
    };
    let mut incoming = original.clone();
    incoming.priority = 0;
    incoming.reliable = ReliableMode::Ordered;
    assert_eq!(merge_type_metadata(&original, &incoming), original);
    let (_, meta) = registry
        .endpoints
        .iter()
        .find(|(id, _)| *id == DataEndpoint::Discovery)
        .unwrap();
    let original = OwnedEndpointDefinition {
        id: DataEndpoint::Discovery,
        name: meta.name.to_string(),
        description: meta.description.to_string(),
        link_local_only: false,
    };
    let mut incoming = original.clone();
    incoming.link_local_only = true;
    assert_eq!(merge_endpoint_metadata(&original, &incoming), original);
}

#[test]
fn configured_duplicate_rows_are_rejected_even_when_identical() {
    let bytes = br#"{"endpoints":[{"name":"REPEATED_CONFIG_DESTINATION","id":50},{"name":"REPEATED_CONFIG_DESTINATION","id":50}],"types":[]}"#;
    assert!(schema_snapshot_from_json_bytes(bytes).is_err());
    let mut registry = protocol_registry();
    let before = registry.schema_byte_cost();
    assert!(
        register_schema_json_reader_into(&mut registry, &bytes[..], false, usize::MAX).is_err()
    );
    assert_eq!(registry.schema_byte_cost(), before);
}

#[test]
fn explicit_collision_and_reserved_id_fail_atomically() {
    for id in ["0", "1", "18", "101"] {
        let bytes = alloc::format!(
            r#"{{"endpoints":[{{"name":"NEW_GENERIC_DESTINATION","id":100}}],"types":[{{"name":"FIRST_APPLICATION","id":101,"class":"Data","element":{{"kind":"Dynamic","data_type":"Binary"}},"endpoints":[],"reliable":"Off"}},{{"name":"SECOND_APPLICATION","id":{id},"class":"Data","element":{{"kind":"Dynamic","data_type":"Binary"}},"endpoints":[],"reliable":"Off"}}]}}"#
        );
        assert!(schema_snapshot_from_json_bytes(bytes.as_bytes()).is_err());
        let mut registry = protocol_registry();
        let before = (
            registry.schema_byte_cost(),
            registry.endpoints.len(),
            registry.types.len(),
            registry.next_endpoint_id,
            registry.next_type_id,
        );
        assert!(
            register_schema_json_reader_into(&mut registry, bytes.as_bytes(), false, usize::MAX)
                .is_err()
        );
        assert_eq!(
            before,
            (
                registry.schema_byte_cost(),
                registry.endpoints.len(),
                registry.types.len(),
                registry.next_endpoint_id,
                registry.next_type_id
            )
        );
    }
}
