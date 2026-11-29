use super::*;
use crate::config::{
    register_data_type_id_with_description, register_endpoint_with_description, remove_data_type,
};

fn endpoint(name: &str) -> DataEndpoint {
    DataEndpoint::try_named(name).unwrap_or_else(|| {
        register_endpoint_with_description(name, "memo test endpoint", false).unwrap()
    })
}

fn owned(bytes: &[u8]) -> TelemetryEnvelope {
    peek_routing_envelope_unchecked(bytes).unwrap().into_owned()
}

/// Repeated parses of one header are served by the memo, and match an
/// uncached parse field for field, over any buffer holding those bytes.
#[test]
fn memoized_envelopes_match_uncached_parses() {
    crate::tests::ensure_common_test_schema();
    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[1.0, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD"), DataEndpoint::named("RADIO")],
        1_234,
    )
    .unwrap();
    let first = pack_packet(&pkt);
    let copy: Vec<u8> = first.to_vec();
    let uncached = {
        let data = admitted_data(&first).unwrap();
        let header = parse_frame_header(data).unwrap();
        let derived = static_envelope(data, &header).unwrap();
        assert!(derived.schema_endpoints.is_none() && derived.wire_shape.is_none());
        routing_parts(data).unwrap().0.into_owned()
    };
    assert_eq!(owned(&first), uncached);
    assert_eq!(owned(&first), uncached, "second parse is a memo hit");
    assert_eq!(
        owned(&copy),
        uncached,
        "content, not buffer identity, is the key"
    );
    let info = peek_routing_frame_info_unchecked(&copy).unwrap();
    assert_eq!(info.envelope.into_owned(), uncached);
    assert_eq!(packet_id_from_wire(&copy).unwrap(), pkt.packet_id());
    // A different timestamp shares the static header (and its memo).
    let later = pack_packet(
        &Packet::from_f32_slice(
            DataType::named("GPS_DATA"),
            &[1.0, 2.0, 3.0],
            &[DataEndpoint::named("SD_CARD"), DataEndpoint::named("RADIO")],
            1_235,
        )
        .unwrap(),
    );
    assert_eq!(owned(&later).timestamp_ms, 1_235);
    assert_eq!(owned(&first).timestamp_ms, 1_234);
}

/// Any schema change retires memoized envelopes, even for byte-identical
/// frames: parse results depend on schema lookups (schema-derived
/// endpoints, bitmap validation).
#[test]
fn schema_changes_retire_memoized_envelopes() {
    crate::tests::ensure_common_test_schema();
    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[4.0, 5.0, 6.0],
        &[DataEndpoint::named("SD_CARD")],
        9_876,
    )
    .unwrap();
    let bytes = pack_packet(&pkt);
    let full = admitted_data(&bytes).unwrap();
    let data = &full[..parse_frame_header(full).unwrap().static_end];
    // Tests in other threads may change the schema concurrently; retry
    // until a parse and its lookup share one generation.
    let before = (0..1000)
        .find_map(|_| {
            let _ = owned(&bytes);
            let generation = crate::config::schema_generation();
            envelope_memo::lookup(data, generation).map(|_| generation)
        })
        .expect("parse was memoized");
    let id = DataType(0x7a11);
    let _ = remove_data_type(id);
    register_data_type_id_with_description(
        id,
        "MEMO_TEST_TYPE",
        "memo test type",
        MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[endpoint("MEMO_TEST_ENDPOINT")],
        crate::ReliableMode::None,
        1,
    )
    .unwrap();
    let after = crate::config::schema_generation();
    assert!(
        after.wrapping_sub(before) >= 1,
        "registration advances the schema generation"
    );
    assert!(
        envelope_memo::lookup(data, after).is_none(),
        "a stale entry was reused"
    );
    assert_eq!(owned(&bytes).timestamp_ms, 9_876);
    let removed = crate::config::schema_generation();
    assert!(remove_data_type(id).unwrap());
    assert_ne!(
        crate::config::schema_generation(),
        removed,
        "removal advances it too"
    );
}
