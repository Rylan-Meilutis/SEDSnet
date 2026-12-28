//! The unit-test registry holds the test schemas whatever test runs first.

#[test]
fn the_test_schema_is_loaded_whatever_runs_first() {
    // The shared fixture defines some of the same names differently; it may
    // run first in this process. The test schema must win regardless.
    crate::tests::ensure_common_test_schema();
    let expected =
        super::schema_snapshot_from_json_bytes(include_bytes!("../../telemetry_config.test.json"))
            .unwrap();
    for ty in &expected.types {
        let found = super::data_type_definition_by_name(&ty.name)
            .unwrap_or_else(|| panic!("{} missing from the test registry", ty.name));
        assert_eq!(found.priority, ty.priority, "{}", ty.name);
        assert_eq!(found.reliable, ty.reliable, "{}", ty.name);
    }
}
