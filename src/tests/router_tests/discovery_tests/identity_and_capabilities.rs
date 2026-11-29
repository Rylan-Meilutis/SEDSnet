//! Compact sender identity and side link-capability advertisement.

use super::*;

#[test]
fn compact_discovery_sender_reuses_hostname_learned_from_address_packet() {
    ensure_topology_test_schema();
    let emitted: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let emitted_tx = emitted.clone();
    let source = Router::new_with_clock(
        RouterConfig::new([EndpointHandler::new_packet_handler(
            DataEndpoint::named("RADIO"),
            |_pkt| Ok(()),
        )])
        .with_hostname("GB"),
        zero_clock(),
    );
    source.add_side_packet("wire", move |pkt: &Packet| {
        emitted_tx.lock().unwrap().push(pkt.clone());
        Ok(())
    });
    source.announce_discovery().unwrap();
    source.process_all_queues().unwrap();

    let address = emitted
        .lock()
        .unwrap()
        .iter()
        .find(|pkt| pkt.data_type() == DataType::DiscoveryAddress)
        .cloned()
        .expect("source did not emit an address advertisement");
    let wire_sender = format!("@addr:{}", crate::packet::sender_address_u32("GB"));
    let compact_address = Packet::new(
        address.data_type(),
        address.endpoints(),
        &wire_sender,
        address.timestamp(),
        address.payload().to_vec().into(),
    )
    .unwrap();

    let relay = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let ingress = relay.add_side_packet("ingress", |_pkt: &Packet| Ok(()));
    relay.rx_from_side(&compact_address, ingress).unwrap();
    relay.process_all_queues().unwrap();
    let resolved = relay
        .resolve_address(crate::packet::sender_address_u32("GB"))
        .expect("compact wire address should resolve through the learned hostname");
    assert_eq!(resolved.hostname.as_ref(), "GB");
    let compact_announce =
        build_discovery_announce(&wire_sender, 1, &[DataEndpoint::named("RADIO")]).unwrap();
    relay.rx_from_side(&compact_announce, ingress).unwrap();
    relay.process_all_queues().unwrap();

    let topology = relay.export_topology();
    let route = topology
        .routes
        .iter()
        .find(|route| route.side_id == ingress)
        .unwrap();
    assert_eq!(route.announcers.len(), 1);
    assert_eq!(route.announcers[0].sender_id, "GB");
    assert!(
        route
            .reachable_endpoints
            .contains(&DataEndpoint::named("RADIO"))
    );
}

#[test]
fn compact_topology_identifies_sender_by_embedded_board_name() {
    ensure_topology_test_schema();
    let wire_sender = format!("@addr:{}", crate::packet::sender_address_u32("RF"));
    let topology_packet = build_discovery_topology(
        &wire_sender,
        1,
        &[
            TopologyBoardNode {
                sender_id: "RF".to_owned(),
                reachable_endpoints: vec![DataEndpoint::named("RADIO")],
                reachable_timesync_sources: Vec::new(),
                connections: vec!["PB".to_owned(), "FC".to_owned()],
            },
            TopologyBoardNode {
                sender_id: "PB".to_owned(),
                reachable_endpoints: vec![DataEndpoint::named("RADIO")],
                reachable_timesync_sources: Vec::new(),
                connections: vec!["RF".to_owned()],
            },
        ],
    )
    .unwrap();

    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    let ingress = router.add_side_packet("radio", |_pkt: &Packet| Ok(()));
    router.rx_from_side(&topology_packet, ingress).unwrap();
    router.process_all_queues().unwrap();

    let topology = router.export_topology();
    let route = topology
        .routes
        .iter()
        .find(|route| route.side_id == ingress)
        .unwrap();
    assert_eq!(route.announcers.len(), 1);
    assert_eq!(route.announcers[0].sender_id, "RF");
    assert!(
        route.announcers[0]
            .routers
            .iter()
            .any(|board| board.sender_id == "RF")
    );
    let remote = router
        .resolve_address(crate::packet::sender_address_u32("PB"))
        .expect("topology-only compact sender should resolve");
    assert_eq!(remote.hostname.as_ref(), "PB");
}

#[test]
fn discovery_link_capabilities_roundtrip() {
    let caps = LinkCapabilities {
        version: 1,
        flags: LINK_CAPABILITY_HEADER_TEMPLATES
            | LINK_CAPABILITY_CHUNKING
            | LINK_CAPABILITY_RELIABILITY
            | LINK_CAPABILITY_END_TO_END_RELIABILITY
            | LINK_CAPABILITY_OMIT_UNCHANGED_TIMESTAMPS,
        profile: LINK_PROFILE_IPV4_LIKE,
        max_frame_bytes: 64,
        compact_header_target_bytes: 20,
        max_side_transport_templates: 8,
    };
    let pkt = build_discovery_link_capabilities("NODE_A", 42, caps).unwrap();
    assert_eq!(pkt.data_type(), DataType::DiscoveryLinkCapabilities);
    let decoded = decode_discovery_link_capabilities(&pkt).unwrap();
    assert_eq!(decoded, caps);
}

#[test]
fn router_discovery_advertises_side_link_capabilities() {
    let seen: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_cb = seen.clone();
    let router = Router::new_with_clock(RouterConfig::default(), zero_clock());
    router.add_side_packet_with_options(
        "RADIO",
        move |pkt| {
            seen_cb.lock().unwrap().push(pkt.clone());
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: true,
            max_frame_bytes: 64,
            max_side_transport_templates: 8,
            ..RouterSideOptions::default().with_ipv4_like_compact_header_target()
        },
    );

    router.announce_discovery().unwrap();
    router.process_all_queues().unwrap();

    let packets = seen.lock().unwrap();
    let caps_pkt = packets
        .iter()
        .find(|pkt| pkt.data_type() == DataType::DiscoveryAddress)
        .expect("missing unified address discovery packet");
    let caps = crate::discovery::decode_discovery_address(caps_pkt)
        .unwrap()
        .link_capabilities;
    assert_eq!(caps.version, 1);
    assert_eq!(caps.profile, LINK_PROFILE_IPV4_LIKE);
    assert_eq!(caps.max_frame_bytes, 64);
    assert_eq!(caps.compact_header_target_bytes, 20);
    assert_eq!(caps.max_side_transport_templates, 8);
    assert_ne!(caps.flags & LINK_CAPABILITY_HEADER_TEMPLATES, 0);
    assert_ne!(caps.flags & LINK_CAPABILITY_CHUNKING, 0);
    assert_ne!(caps.flags & LINK_CAPABILITY_RELIABILITY, 0);
    assert_ne!(caps.flags & LINK_CAPABILITY_END_TO_END_RELIABILITY, 0);
    assert_ne!(caps.flags & LINK_CAPABILITY_OMIT_UNCHANGED_TIMESTAMPS, 0);
}
