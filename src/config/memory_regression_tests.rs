use super::*;

struct OneByteReader<'a> {
    remaining: &'a [u8],
}

impl std::io::Read for OneByteReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() || self.remaining.is_empty() {
            return Ok(0);
        }
        out[0] = self.remaining[0];
        self.remaining = &self.remaining[1..];
        Ok(1)
    }
}

#[test]
fn runtime_schema_storage_is_owned_and_reclaimable() {
    let mut reg = Registry::new();
    let baseline_cost = reg.schema_byte_cost();
    let baseline_count = reg.endpoints.len();

    for index in 0..256u32 {
        let id = DataEndpoint(50_000 + index);
        reg.register_owned_endpoint(OwnedEndpointDefinition {
            id,
            name: format!("MEMORY_RECLAIM_ENDPOINT_{index}"),
            description: "x".repeat(1024),
            link_local_only: false,
        })
        .unwrap();
        let name_handle = reg.endpoints.last().unwrap().1.name.clone();
        assert_eq!(Arc::strong_count(&name_handle), 2);
        drop(name_handle);
        reg.endpoints.retain(|(known, _)| *known != id);
    }

    assert_eq!(reg.endpoints.len(), baseline_count);
    assert_eq!(reg.schema_byte_cost(), baseline_cost);
}

#[test]
fn streaming_schema_budget_failure_rolls_back_every_entry() {
    let mut reg = Registry::new();
    let baseline_cost = reg.schema_byte_cost();
    let baseline_endpoints = reg.endpoints.len();
    let baseline_types = reg.types.len();
    let next_endpoint_id = reg.next_endpoint_id;
    let next_type_id = reg.next_type_id;
    let json = br#"{
            "endpoints": [{
                "rust": "MemoryBudgetEndpoint",
                "name": "MEMORY_BUDGET_ENDPOINT",
                "description": "this entry must be rolled back"
            }],
            "types": []
        }"#;

    let err = register_schema_json_reader_into(&mut reg, &json[..], false, baseline_cost)
        .expect_err("schema must exceed its unchanged baseline budget");
    assert!(matches!(err, TelemetryError::PacketTooLarge(_)));
    assert_eq!(reg.schema_byte_cost(), baseline_cost);
    assert_eq!(reg.endpoints.len(), baseline_endpoints);
    assert_eq!(reg.types.len(), baseline_types);
    assert_eq!(reg.next_endpoint_id, next_endpoint_id);
    assert_eq!(reg.next_type_id, next_type_id);
}

#[test]
fn streaming_schema_parse_failure_rolls_back_prior_chunks() {
    let mut reg = Registry::new();
    let baseline_cost = reg.schema_byte_cost();
    let baseline_endpoints = reg.endpoints.len();
    let next_endpoint_id = reg.next_endpoint_id;
    let json = br#"{
            "endpoints": [{
                "rust": "MemoryRollbackEndpoint",
                "name": "MEMORY_ROLLBACK_ENDPOINT"
            }],
            "types": [{
                "rust": "MemoryRollbackType",
                "name": "MEMORY_ROLLBACK_TYPE",
                "class": "NotAClass",
                "element": {"kind": "Dynamic", "data_type": "UInt8"},
                "endpoints": ["MemoryRollbackEndpoint"],
                "reliable": "Off"
            }]
        }"#;

    assert!(
        register_schema_json_reader_into(&mut reg, &json[..], false, baseline_cost + 16 * 1024,)
            .is_err()
    );
    assert_eq!(reg.schema_byte_cost(), baseline_cost);
    assert_eq!(reg.endpoints.len(), baseline_endpoints);
    assert_eq!(reg.next_endpoint_id, next_endpoint_id);
}

#[test]
fn streaming_schema_loads_through_single_byte_reads() {
    let mut reg = Registry::new();
    let baseline_cost = reg.schema_byte_cost();
    let json = br#"{
            "endpoints": [{
                "rust": "SingleByteReaderEndpoint",
                "name": "SINGLE_BYTE_READER_ENDPOINT",
                "description": "streamed one byte at a time"
            }],
            "types": [{
                "rust": "SingleByteReaderType",
                "name": "SINGLE_BYTE_READER_TYPE",
                "class": "Data",
                "element": {"kind": "Dynamic", "data_type": "Binary"},
                "endpoints": ["SingleByteReaderEndpoint"],
                "reliable": "Off"
            }]
        }"#;

    register_schema_json_reader_into(
        &mut reg,
        OneByteReader { remaining: json },
        false,
        baseline_cost + 16 * 1024,
    )
    .unwrap();

    assert!(
        reg.endpoints
            .iter()
            .any(|(_, meta)| meta.name.as_ref() == "SINGLE_BYTE_READER_ENDPOINT")
    );
    assert!(
        reg.types
            .iter()
            .any(|(_, meta)| meta.name.as_ref() == "SINGLE_BYTE_READER_TYPE")
    );
    assert!(reg.schema_byte_cost() > baseline_cost);
}
