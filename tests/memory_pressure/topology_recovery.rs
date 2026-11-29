//! Topology-request recovery without schema scratch.

use super::*;

extern "C" fn topology_only_headroom(additional: usize, largest: usize) -> bool {
    additional <= 7000 && largest <= 1024
}

#[test]
fn topology_request_recovers_named_baseline_without_schema_scratch() {
    check_topology_request_recovery(true);
}

#[test]
fn topology_recovery_without_preferred_master_uses_phase_peak() {
    check_topology_request_recovery(false);
}

#[test]
fn topology_recovery_with_overlapping_peer_views_uses_unique_union() {
    check_topology_request_views(true, true);
}

fn check_topology_request_recovery(preferred: bool) {
    check_topology_request_views(preferred, false);
}

fn check_topology_request_views(preferred: bool, overlapping: bool) {
    use sedsnet::discovery::{
        TopologyBoardNode, build_discovery_topology, build_discovery_topology_request,
        decode_discovery_topology,
    };
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep = register_endpoint_with_description(
        if overlapping {
            "TOPOLOGY_UNION_RECOVERY_SINK"
        } else if preferred {
            "TOPOLOGY_RECOVERY_SINK"
        } else {
            "TOPOLOGY_ELECTION_RECOVERY_SINK"
        },
        "",
        false,
    )
    .unwrap();
    let cfg = RouterConfig::default().with_sender("GB");
    let cfg = if preferred {
        cfg.with_preferred_discovery_master("GS")
    } else {
        cfg
    };
    let router = Router::new_with_clock(cfg, Box::new(|| 0));
    let ingress = router.add_side_packed("can", |_| Ok(()));
    let names = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let output = names.clone();
    let egress = router.add_side_packet("uart", move |packet| {
        if packet.data_type() == sedsnet::config::DataType::DiscoveryTopology {
            output.lock().unwrap().extend(
                decode_discovery_topology(packet)?
                    .into_iter()
                    .map(|board| board.sender_id),
            );
        }
        Ok(())
    });
    for name in ["AB", "DAQ", "VB"] {
        router
            .rx_from_side(
                &build_discovery_topology(
                    name,
                    0,
                    &(if overlapping {
                        vec!["AB", "DAQ", "VB"]
                    } else {
                        vec![name]
                    })
                    .into_iter()
                    .map(|name| TopologyBoardNode {
                        sender_id: name.into(),
                        reachable_endpoints: vec![ep],
                        reachable_timesync_sources: vec![],
                        connections: vec!["GB".into()],
                    })
                    .collect::<Vec<_>>(),
                )
                .unwrap(),
                ingress,
            )
            .unwrap();
    }
    // The requester advertises its other network. None of those nodes belong
    // in the split-horizon response, or in its working-memory estimate.
    let near_graph = (0..12)
        .map(|index| TopologyBoardNode {
            sender_id: format!("AV_{index}"),
            reachable_endpoints: vec![ep],
            reachable_timesync_sources: vec![],
            connections: vec!["GS".into()],
        })
        .collect::<Vec<_>>();
    router
        .rx_from_side(
            &build_discovery_topology("GS", 0, &near_graph).unwrap(),
            egress,
        )
        .unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    names.lock().unwrap().clear();
    extern "C" fn election_headroom(additional: usize, largest: usize) -> bool {
        additional <= 9000 && largest <= 2048
    }
    sedsnet::memory_admission::set_probe(Some(if preferred {
        topology_only_headroom
    } else {
        election_headroom
    }));
    // A restarted GS has no graph/dictionary. Its empty request must not
    // require an 8 KiB schema decode before the retained topology is returned.
    router
        .rx_from_side(&build_discovery_topology_request("GS", 1).unwrap(), egress)
        .unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    let got = names.lock().unwrap();
    for name in ["AB", "DAQ", "GB", "VB"] {
        assert!(
            got.iter().any(|item| item == name),
            "missing {name}: {got:?}"
        );
    }
}

#[test]
fn relay_topology_request_recovers_named_baseline_without_schema_scratch() {
    use sedsnet::discovery::{
        TopologyBoardNode, build_discovery_topology, build_discovery_topology_request,
        decode_discovery_topology,
    };
    use sedsnet::relay::{Relay, RelayConfig};
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let ep = register_endpoint_with_description("RELAY_TOPOLOGY_RECOVERY_SINK", "", false).unwrap();
    let relay = Relay::new_with_config(RelayConfig::default().with_sender("GB"), Box::new(|| 0));
    let ingress = relay.add_side_packed("can", |_| Ok(()));
    let names = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let output = names.clone();
    let egress = relay.add_side_packed("uart", move |bytes| {
        let packet = sedsnet::wire_format::unpack_packet(bytes)?;
        if packet.data_type() == sedsnet::config::DataType::DiscoveryTopology {
            output.lock().unwrap().extend(
                decode_discovery_topology(&packet)?
                    .into_iter()
                    .map(|board| board.sender_id),
            );
        }
        Ok(())
    });
    for name in ["AB", "DAQ", "VB"] {
        relay
            .rx_from_side(
                ingress,
                build_discovery_topology(
                    name,
                    0,
                    &[TopologyBoardNode {
                        sender_id: name.into(),
                        reachable_endpoints: vec![ep],
                        reachable_timesync_sources: vec![],
                        connections: vec!["GB".into()],
                    }],
                )
                .unwrap(),
            )
            .unwrap();
    }
    // The requester advertises its other network. None of those nodes belong
    // in the split-horizon response, or in its working-memory estimate.
    let near_graph = (0..12)
        .map(|index| TopologyBoardNode {
            sender_id: format!("AV_{index}"),
            reachable_endpoints: vec![ep],
            reachable_timesync_sources: vec![],
            connections: vec!["GS".into()],
        })
        .collect::<Vec<_>>();
    relay
        .rx_from_side(
            egress,
            build_discovery_topology("GS", 0, &near_graph).unwrap(),
        )
        .unwrap();
    relay.drain_queues_with_timeout(0).unwrap();
    names.lock().unwrap().clear();
    sedsnet::memory_admission::set_probe(Some(topology_only_headroom));
    relay
        .rx_from_side(egress, build_discovery_topology_request("GS", 1).unwrap())
        .unwrap();
    relay.drain_queues_with_timeout(0).unwrap();
    let got = names.lock().unwrap();
    for name in ["AB", "DAQ", "GB", "VB"] {
        assert!(
            got.iter().any(|item| item == name),
            "missing {name}: {got:?}"
        );
    }
}

#[test]
fn named_id_lookup_does_not_clone_schema_definitions() {
    let _lock = TEST_LOCK.lock().unwrap();
    let ep = register_endpoint_with_description(
        "ID_LOOKUP_SINK",
        "A retained endpoint description",
        false,
    )
    .unwrap();
    let ty = register_data_type_with_description(
        "ID_LOOKUP_VALUE",
        "A retained type description",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        0,
    )
    .unwrap();
    ALLOCATION_COUNT.with(|n| n.set(Some(0)));
    for _ in 0..1000 {
        assert_eq!(
            sedsnet::config::DataEndpoint::try_named("ID_LOOKUP_SINK"),
            Some(ep)
        );
        assert_eq!(
            sedsnet::config::DataType::try_named("ID_LOOKUP_VALUE"),
            Some(ty)
        );
        assert_eq!(
            sedsnet::config::DataType::try_named("ID_LOOKUP_MISSING"),
            None
        );
    }
    let allocations = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
    assert_eq!(
        allocations, 0,
        "ID-only lookup copied names, descriptions or endpoint arrays"
    );
}
