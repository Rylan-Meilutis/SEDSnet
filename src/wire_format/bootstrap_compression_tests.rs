use super::*;

#[test]
fn bootstrap_payloads_remain_decodable_without_optional_compression() {
    let payload: Arc<[u8]> = Arc::from(alloc::vec![b'A'; 4096]);
    assert!(payload_compression::compress_if_beneficial(&payload).0);
    for ty in [
        DataType::DiscoverySchema,
        DataType::DiscoveryTopology,
        DataType::ManagedVariableValue,
    ] {
        let packet =
            Packet::new(ty, &[DataEndpoint::Discovery], "HOST", 123, payload.clone()).unwrap();
        let wire = pack_packet(&packet);
        assert_eq!(wire[0] & FLAG_COMPRESSED_PAYLOAD, 0, "{ty:?}");
        assert_eq!(packet_wire_size(&packet), wire.len());
        assert_eq!(unpack_packet(&wire).unwrap().payload(), payload.as_ref());
    }
}

#[test]
fn ordinary_data_keeps_optional_payload_compression() {
    let payload: Arc<[u8]> = Arc::from(alloc::vec![b'A'; 4096]);
    let packet = Packet::new(
        DataType::TelemetryError,
        &[DataEndpoint::TelemetryError],
        "HOST",
        123,
        payload.clone(),
    )
    .unwrap();
    let wire = pack_packet(&packet);
    assert_ne!(wire[0] & FLAG_COMPRESSED_PAYLOAD, 0);
    assert_eq!(packet_wire_size(&packet), wire.len());
    assert_eq!(unpack_packet(&wire).unwrap().payload(), payload.as_ref());
}
