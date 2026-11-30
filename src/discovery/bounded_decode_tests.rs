use super::{
    ADDRESS_MODE_STATIC, ADDRESS_STATE_APPROVED, AddressAdvertisement, LinkCapabilities,
    build_discovery_address, build_managed_variable_request, decode_discovery_address,
    decode_discovery_schema_payload, decode_discovery_timesync_sources_payload,
    decode_discovery_topology_payload, decode_managed_variable_request,
    discovery_schema_payload_is_fully_known,
};
use crate::{DataEndpoint, DataType};

#[test]
fn schema_delta_owns_only_changed_definitions_and_validates_the_whole_payload() {
    let original = crate::config::export_schema();
    let mut updated = original.clone();
    let id = updated.types[0].id;
    updated.types[0].priority = 255;
    updated.types[0].endpoints.push(DataEndpoint(u32::MAX - 11));
    let packet = super::build_discovery_schema_from_owned_snapshot("rf", 1, updated).unwrap();
    let delta = super::decode_schema_changes(packet.payload()).unwrap();
    assert!(delta.endpoints.is_empty());
    assert_eq!(delta.types.len(), 1);
    assert_eq!(delta.types[0].id, id);
    assert_eq!(delta.types[0].priority, 255);
    assert!(
        delta.types[0]
            .endpoints
            .contains(&DataEndpoint(u32::MAX - 11))
    );
    let mut malformed = packet.payload().to_vec();
    malformed.push(0);
    assert!(super::decode_schema_changes(&malformed).is_err());
    let unchanged = super::build_discovery_schema_from_owned_snapshot("rf", 1, original).unwrap();
    let delta = super::decode_schema_changes(unchanged.payload()).unwrap();
    assert!(delta.types.is_empty() && delta.endpoints.is_empty());
}

#[test]
fn schema_delta_retains_unknown_endpoints_and_runtime_types() {
    let mut updated = crate::config::export_schema();
    let mut endpoint = updated.endpoints[0].clone();
    endpoint.id = DataEndpoint(u32::MAX - 13);
    endpoint.name = "runtime_delta_endpoint".into();
    updated.endpoints.push(endpoint.clone());
    let mut ty = updated.types[0].clone();
    ty.id = DataType(u32::MAX - 13);
    ty.name = "runtime_delta_type".into();
    ty.endpoints = vec![endpoint.id];
    updated.types.push(ty.clone());
    let packet = super::build_discovery_schema_from_owned_snapshot("rf", 1, updated).unwrap();
    let delta = super::decode_schema_changes(packet.payload()).unwrap();
    assert_eq!(delta.types.len(), 1);
    assert_eq!(delta.endpoints.len(), 1);
    assert_eq!(delta.types[0].id, ty.id);
    assert_eq!(delta.types[0].endpoints, ty.endpoints);
    assert_eq!(delta.endpoints[0].id, endpoint.id);
}

#[test]
fn borrowed_address_requires_complete_counts_strings_and_link_contract() {
    let advertisement = AddressAdvertisement {
        hostname: "borrowed-peer".into(),
        address: 42,
        requested_address: 42,
        mode: ADDRESS_MODE_STATIC,
        state: ADDRESS_STATE_APPROVED,
        birth_ms: 123,
        owner_hash: 456,
        reachable_endpoints: vec![DataEndpoint(4001)],
        reachable_network_variables: vec![DataType(4002)],
        reachable_timesync_sources: vec!["peer-clock".into()],
        link_capabilities: LinkCapabilities {
            version: 1,
            flags: 3,
            profile: 2,
            max_frame_bytes: 64,
            compact_header_target_bytes: 40,
            max_side_transport_templates: 8,
        },
    };
    let pkt = build_discovery_address("borrowed-peer", 1, &advertisement).unwrap();
    let view = super::decode_address_view(pkt.payload()).unwrap();
    assert_eq!(view.hostname, advertisement.hostname);
    assert_eq!(view.birth_ms, 123);
    assert_eq!(view.owner_hash, 456);
    assert_eq!(view.link_capabilities, advertisement.link_capabilities);
    assert_eq!(
        view.endpoints().collect::<Vec<_>>(),
        advertisement.reachable_endpoints
    );
    assert_eq!(
        view.variables().collect::<Vec<_>>(),
        advertisement.reachable_network_variables
    );
    assert_eq!(view.sources().collect::<Vec<_>>(), vec!["peer-clock"]);
    assert_eq!(decode_discovery_address(&pkt).unwrap(), advertisement);
    for end in 0..pkt.payload().len() {
        assert!(
            super::decode_address_view(&pkt.payload()[..end]).is_err(),
            "truncation {end}"
        );
    }
    let mut trailing = pkt.payload().to_vec();
    trailing.push(0);
    assert!(super::decode_address_view(&trailing).is_err());
    let mut bad_count = pkt.payload().to_vec();
    let offset = 27 + 4 + advertisement.hostname.len();
    bad_count[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(super::decode_address_view(&bad_count).is_err());
    let mut invalid_utf8 = pkt.payload().to_vec();
    invalid_utf8[31] = 255;
    assert!(super::decode_address_view(&invalid_utf8).is_err());
}

#[test]
fn equivalent_schema_definitions_are_detected_without_owned_decode() {
    fn one_endpoint(id: DataEndpoint) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&3u32.to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&id.0.to_le_bytes());
        payload.push(0);
        let meta = crate::config::get_endpoint_meta(id);
        payload.extend_from_slice(&(meta.name.len() as u32).to_le_bytes());
        payload.extend_from_slice(meta.name.as_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload
    }

    assert!(
        discovery_schema_payload_is_fully_known(&one_endpoint(DataEndpoint::Discovery,)).unwrap()
    );
    assert!(
        !discovery_schema_payload_is_fully_known(&one_endpoint(DataEndpoint(u32::MAX - 7),))
            .unwrap()
    );
}

#[test]
fn reused_ids_with_changed_schema_are_not_treated_as_known() {
    let schema = crate::config::export_schema();
    let original =
        super::build_discovery_schema_from_owned_snapshot("test", 1, schema.clone()).unwrap();
    assert!(discovery_schema_payload_is_fully_known(original.payload()).unwrap());
    for change in 0..4 {
        let mut updated = schema.clone();
        match change {
            0 => updated.endpoints[0].name.push_str("_CHANGED"),
            1 => updated.endpoints[0].link_local_only = !updated.endpoints[0].link_local_only,
            2 => updated.types[0].name.push_str("_CHANGED"),
            _ => updated.types[0].endpoints.push(DataEndpoint(u32::MAX - 7)),
        }
        let packet = super::build_discovery_schema_from_owned_snapshot("test", 2, updated).unwrap();
        assert!(
            !discovery_schema_payload_is_fully_known(packet.payload()).unwrap(),
            "change {change} was silently ignored"
        );
    }
}

#[test]
fn unknown_managed_variable_ids_survive_discovery_before_schema_merge() {
    let unknown = DataType(4090);
    let unknown_endpoint = DataEndpoint(4090);
    let advertisement = AddressAdvertisement {
        hostname: "flight".into(),
        address: 42,
        requested_address: 42,
        mode: ADDRESS_MODE_STATIC,
        state: ADDRESS_STATE_APPROVED,
        birth_ms: 10,
        owner_hash: 20,
        reachable_endpoints: vec![unknown_endpoint],
        reachable_network_variables: vec![unknown],
        reachable_timesync_sources: Vec::new(),
        link_capabilities: LinkCapabilities {
            version: 1,
            flags: 0,
            profile: 0,
            max_frame_bytes: 128,
            compact_header_target_bytes: 40,
            max_side_transport_templates: 4,
        },
    };
    let packet = build_discovery_address("FC", 1, &advertisement).unwrap();
    let decoded = decode_discovery_address(&packet).unwrap();
    assert_eq!(decoded.reachable_endpoints, vec![unknown_endpoint]);
    assert_eq!(decoded.reachable_network_variables, vec![unknown]);

    let request = build_managed_variable_request("GS", 2, unknown).unwrap();
    assert_eq!(decode_managed_variable_request(&request).unwrap(), unknown);
}

#[test]
fn corrupt_timesync_count_is_rejected_without_reserving() {
    assert!(decode_discovery_timesync_sources_payload(&u32::MAX.to_le_bytes()).is_err());
}

#[test]
fn corrupt_topology_count_is_rejected_without_reserving() {
    assert!(decode_discovery_topology_payload(&u32::MAX.to_le_bytes()).is_err());
}

#[test]
fn corrupt_schema_counts_are_rejected_without_reserving() {
    let mut endpoints = 3u32.to_le_bytes().to_vec();
    endpoints.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode_discovery_schema_payload(&endpoints).is_err());

    let mut types = 3u32.to_le_bytes().to_vec();
    types.extend_from_slice(&0u32.to_le_bytes());
    types.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode_discovery_schema_payload(&types).is_err());
}
#[test]
fn borrowed_topology_comparison_requires_exact_unchanged_semantics() {
    use super::{
        TopologyBoardNode, apply_topology_update, build_discovery_topology,
        build_discovery_topology_delta, decode_discovery_topology_update,
        topology_payload_matches_retained,
    };
    use crate::packet::Packet;
    let nodes = vec![
        TopologyBoardNode {
            sender_id: "AB".into(),
            reachable_endpoints: vec![DataEndpoint(400)],
            reachable_timesync_sources: vec!["UTC".into()],
            connections: vec!["GS".into()],
        },
        TopologyBoardNode {
            sender_id: "VB".into(),
            reachable_endpoints: vec![DataEndpoint(401)],
            reachable_timesync_sources: vec![],
            connections: vec!["AB".into(), "GS".into()],
        },
    ];
    let full = build_discovery_topology("GS", 0, &nodes).unwrap();
    let delta = build_discovery_topology_delta("GS", 0, &nodes[1..], &["ABSENT".into()]).unwrap();
    assert_eq!(
        topology_payload_matches_retained(full.payload(), &nodes),
        Some(true)
    );
    assert_eq!(
        topology_payload_matches_retained(delta.payload(), &nodes),
        Some(false)
    );
    let removal = build_discovery_topology_delta("GS", 0, &[], &["VB".into()]).unwrap();
    assert_eq!(
        topology_payload_matches_retained(removal.payload(), &nodes),
        None
    );
    assert_eq!(
        topology_payload_matches_retained(full.payload(), &nodes[..1]),
        None
    );
    // Every truncation and trailing garbage must leave the shortcut.
    for packet in [&full, &delta] {
        for end in 0..packet.payload().len() {
            assert_eq!(
                topology_payload_matches_retained(&packet.payload()[..end], &nodes),
                None
            );
        }
        let mut trailing = packet.payload().to_vec();
        trailing.push(0);
        assert_eq!(topology_payload_matches_retained(&trailing, &nodes), None);
        // A shortcut acceptance must agree with the normal decoder and
        // full/delta application, even for adversarial byte mutations.
        for index in 0..packet.payload().len() {
            for bit in 0..8 {
                let mut payload = packet.payload().to_vec();
                payload[index] ^= 1 << bit;
                if let Some(is_full) = topology_payload_matches_retained(&payload, &nodes) {
                    let mutated = Packet::new(
                        DataType::DiscoveryTopology,
                        &[DataEndpoint::Discovery],
                        "GS",
                        0,
                        payload.into(),
                    )
                    .unwrap();
                    let update = decode_discovery_topology_update(&mutated).unwrap();
                    assert_eq!(is_full, !update.incremental);
                    let mut retained = nodes.clone();
                    assert!(!apply_topology_update(&mut retained, update));
                    assert_eq!(retained, nodes);
                }
            }
        }
    }
}
