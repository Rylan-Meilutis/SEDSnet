//! Fragment insertion accounting and metadata/scheduling queries.

use super::*;

static FRAGMENT_WORK: AtomicUsize = AtomicUsize::new(0);

static FRAGMENT_LARGEST: AtomicUsize = AtomicUsize::new(0);

extern "C" fn bounded_fragment_probe(additional: usize, largest: usize, _: u32) -> bool {
    FRAGMENT_WORK.store(additional, Ordering::Relaxed);
    FRAGMENT_LARGEST.store(largest, Ordering::Relaxed);
    additional <= 1600 && largest <= 1024
}

#[test]
fn retained_fragment_insertion_does_not_charge_complete_packet_decoder() {
    use sedsnet::relay::Relay;
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    for use_relay in [false, true] {
        sedsnet::memory_admission::set_probe(None);
        let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
        let ri = router.add_side_packed("can", |_| Ok(()));
        let relay = Relay::new(Box::new(|| 0));
        let li = relay.add_side_packed("can", |_| Ok(()));
        let mut fragment;
        for index in 0..64u16 {
            // Alternating ends exercises out-of-order B-tree node splits.
            let index = if index % 2 == 0 {
                index / 2
            } else {
                63 - index / 2
            };
            fragment = side_chunk::chunk_frame(12345, index, 65, &[7u8; 94]);
            LIVE_ALLOCATION_DELTA.with(|v| v.set(Some(0)));
            PEAK_ALLOCATION_DELTA.with(|v| v.set(0));
            MAX_ALLOCATION.with(|v| v.set(Some(0)));
            let result = if use_relay {
                relay.rx_packed_from_side(li, &fragment)
            } else {
                router.rx_packed_queue_from_side(&fragment, ri)
            };
            let peak = PEAK_ALLOCATION_DELTA.with(|v| v.get());
            LIVE_ALLOCATION_DELTA.with(|v| v.set(None));
            let largest = MAX_ALLOCATION.with(|v| v.replace(None).unwrap());
            result.unwrap();
            if index == 0 {
                sedsnet::memory_admission::set_probe_v2(Some(bounded_fragment_probe));
            } else {
                assert!(
                    peak <= FRAGMENT_WORK.load(Ordering::Relaxed) as isize,
                    "relay={use_relay} index={index} peak={peak} largest={largest} shared={}",
                    core::mem::size_of::<sedsnet::SharedBytes>()
                );
                assert!(
                    largest <= FRAGMENT_LARGEST.load(Ordering::Relaxed),
                    "relay={use_relay} index={index} largest={largest}"
                );
            }
        }
        // Exceeding the bounded tree requires the original full guard too.
        fragment = side_chunk::chunk_frame(12345, 64, 65, &[7u8; 94]);
        let result = if use_relay {
            relay.rx_packed_from_side(li, &fragment)
        } else {
            router.rx_packed_queue_from_side(&fragment, ri)
        };
        assert!(matches!(result, Err(TelemetryError::Io("memory pressure"))));
        // A new transfer still needs the full initial allocation guard.
        fragment = side_chunk::chunk_frame(54321, 64, 65, &[7u8; 94]);
        let result = if use_relay {
            relay.rx_packed_from_side(li, &fragment)
        } else {
            router.rx_packed_queue_from_side(&fragment, ri)
        };
        assert!(matches!(result, Err(TelemetryError::Io("memory pressure"))));
    }
}

#[test]
fn scheduling_metadata_queries_do_not_allocate_for_known_or_unknown_types() {
    let _lock = TEST_LOCK.lock().unwrap();
    let ep = register_endpoint_with_description("DELIVERY_META_SINK", "", false).unwrap();
    let ty = register_data_type_with_description(
        "DELIVERY_META_DATA",
        "",
        MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
        &[ep],
        ReliableMode::Unordered,
        123,
    )
    .unwrap();
    let unknown = sedsnet::config::DataType(u32::MAX);
    assert!(!sedsnet::config::data_type_exists(unknown));
    ALLOCATION_COUNT.with(|v| v.set(Some(0)));
    for _ in 0..64 {
        assert!(sedsnet::is_reliable_type(ty));
        assert_eq!(sedsnet::reliable_mode(ty), ReliableMode::Unordered);
        assert_eq!(sedsnet::message_priority(ty), 123);
        assert!(!sedsnet::is_reliable_type(unknown));
        assert_eq!(sedsnet::reliable_mode(unknown), ReliableMode::None);
        assert_eq!(sedsnet::message_priority(unknown), 0);
    }
    let allocations = ALLOCATION_COUNT.with(|v| v.replace(None).unwrap());
    assert_eq!(allocations, 0);
    for (mode, priority) in [
        (sedsnet::ReliableMode::Unordered, 231),
        (sedsnet::ReliableMode::Ordered, 241),
        (sedsnet::ReliableMode::None, 0),
    ] {
        let mut definition = sedsnet::config::data_type_definition(ty).unwrap();
        definition.reliable = mode;
        definition.priority = priority;
        sedsnet::config::merge_owned_schema_snapshot_with_budget(
            sedsnet::config::OwnedRuntimeSchemaSnapshot {
                endpoints: vec![],
                types: vec![definition],
            },
            usize::MAX,
        )
        .unwrap();
        // Conflicting wire contracts use the deterministic merge winner.
        // The fast accessors must reflect that current winner, never a cache.
        let current = sedsnet::config::data_type_definition(ty).unwrap();
        assert_eq!(sedsnet::reliable_mode(ty), current.reliable);
        assert_eq!(
            sedsnet::is_reliable_type(ty),
            current.reliable != sedsnet::ReliableMode::None
        );
        assert_eq!(sedsnet::message_priority(ty), current.priority);
        if mode == sedsnet::ReliableMode::Unordered && priority == 231 {
            assert_eq!(current.priority, 231);
        }
    }
}

#[test]
fn full_topology_response_has_bounded_snapshot_allocation_peak() {
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let router = Router::new_with_clock(
        RouterConfig::default()
            .with_sender("GB")
            .with_preferred_discovery_master("GS"),
        Box::new(|| 0),
    );
    let ingress = router.add_side_packed("can", |_| Ok(()));
    let packets = Arc::new(AtomicUsize::new(0));
    let count = packets.clone();
    let requester = router.add_side_packet("uart", move |packet| {
        if packet.data_type() == sedsnet::config::DataType::DiscoveryTopology {
            count.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    });
    router
        .rx_from_side(
            &sedsnet::discovery::build_discovery_topology("PEER", 0, &large_snapshot_graph())
                .unwrap(),
            ingress,
        )
        .unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    let request = sedsnet::discovery::build_discovery_topology_request("GS", 0).unwrap();
    let before = packets.load(Ordering::Relaxed);
    LIVE_ALLOCATION_DELTA.with(|n| n.set(Some(0)));
    PEAK_ALLOCATION_DELTA.with(|n| n.set(0));
    ALLOCATION_COUNT.with(|n| n.set(Some(0)));
    router.rx_from_side(&request, requester).unwrap();
    router.drain_queues_with_timeout(0).unwrap();
    let allocations = ALLOCATION_COUNT.with(|n| n.replace(None).unwrap());
    let peak = PEAK_ALLOCATION_DELTA.with(|n| n.get());
    LIVE_ALLOCATION_DELTA.with(|n| n.set(None));
    assert!(packets.load(Ordering::Relaxed) > before);
    println!("full topology response: allocations={allocations} peak_bytes={peak}");
    assert!(
        allocations <= 500,
        "discovery election cloned graph names: {allocations} allocations"
    );
    assert!(
        peak <= 17500,
        "discovery response retained excess graph scratch: {peak} bytes"
    );
}

#[test]
fn codec_metadata_yields_before_physical_route_scratch_admission() {
    use sedsnet::discovery::{self, AddressAdvertisement};
    use sedsnet::relay::Relay;
    use sedsnet::router::RouterSideOptions;
    static RELEASED: AtomicBool = AtomicBool::new(false);
    static REFUSALS: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn after_cache_free(_additional: usize, _largest: usize) -> bool {
        if RELEASED.load(Ordering::Relaxed) {
            return true;
        }
        if LIVE_ALLOCATION_DELTA.with(|delta| delta.get().is_some_and(|bytes| bytes <= -256)) {
            RELEASED.store(true, Ordering::Relaxed);
            true
        } else {
            REFUSALS.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
    struct TrackingReset;
    impl Drop for TrackingReset {
        fn drop(&mut self) {
            LIVE_ALLOCATION_DELTA.with(|delta| delta.set(None));
            sedsnet::memory_admission::set_probe(None);
        }
    }
    let _lock = TEST_LOCK.lock().unwrap();
    let _reset = Reset;
    let _tracking = TrackingReset;
    let endpoint = register_endpoint_with_description("CODEC_PHYSICAL_ROUTE", "", false).unwrap();
    let mut caps = RouterSideOptions::default().link_capabilities();
    caps.flags |= discovery::LINK_CAPABILITY_PAYLOAD_COMPRESSION;
    let address = |name: &str, index| {
        discovery::build_discovery_address(
            name,
            100,
            &AddressAdvertisement {
                hostname: name.into(),
                address: index,
                requested_address: 0,
                mode: discovery::ADDRESS_MODE_STATIC,
                state: discovery::ADDRESS_STATE_APPROVED,
                birth_ms: 1,
                owner_hash: u64::from(index),
                reachable_endpoints: vec![endpoint],
                reachable_network_variables: vec![],
                reachable_timesync_sources: vec![],
                link_capabilities: caps,
            },
        )
        .unwrap()
    };
    for relay_mode in [false, true] {
        let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 100));
        let relay = Relay::new(Box::new(|| 100));
        let side = if relay_mode {
            relay.add_side_packed("wire", |_| Ok(()))
        } else {
            router.add_side_packed("wire", |_| Ok(()))
        };
        for index in 1..=16 {
            let packet = address(&format!("PHYSICAL_CODEC_PEER_{index}"), index);
            if relay_mode {
                relay.rx_from_side(side, packet).unwrap();
                relay.drain_queues_with_timeout(0).unwrap();
            } else {
                router.rx_from_side(&packet, side).unwrap();
                router.drain_queues_with_timeout(0).unwrap();
            }
        }
        if relay_mode {
            relay.clear_queues()
        } else {
            router.clear_queues()
        }
        let packet = address("PHYSICAL_NEW_REQUIRED_ROUTE", 1000);
        let wire = sedsnet::wire_format::pack_packet(&packet);
        RELEASED.store(false, Ordering::Relaxed);
        REFUSALS.store(0, Ordering::Relaxed);
        LIVE_ALLOCATION_DELTA.with(|delta| delta.set(Some(0)));
        sedsnet::memory_admission::set_probe(Some(after_cache_free));
        if relay_mode {
            relay.rx_packed_from_side(side, &wire).unwrap();
            relay.drain_queues_with_timeout(0).unwrap();
        } else {
            router.rx_packed_from_side(&wire, side).unwrap();
            router.drain_queues_with_timeout(0).unwrap();
        }
        sedsnet::memory_admission::set_probe(None);
        LIVE_ALLOCATION_DELTA.with(|delta| delta.set(None));
        assert!(REFUSALS.load(Ordering::Relaxed) >= 1);
        assert!(RELEASED.load(Ordering::Relaxed));
        let topology = if relay_mode {
            relay.export_topology()
        } else {
            router.export_topology()
        };
        let names: Vec<_> = topology
            .routes
            .iter()
            .flat_map(|route| &route.announcers)
            .map(|announcer| announcer.sender_id.as_str())
            .collect();
        assert_eq!(
            names.len(),
            17,
            "existing routes were discarded to admit metadata"
        );
        assert!(names.contains(&"PHYSICAL_NEW_REQUIRED_ROUTE"));
    }
}
