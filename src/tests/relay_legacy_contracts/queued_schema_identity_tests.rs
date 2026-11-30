use super::*;

fn catalog(timestamp: u64, byte: u8) -> Packet {
    Packet::new(
        crate::DataType::DiscoverySchema,
        &[crate::DataEndpoint::Discovery],
        "SCHEMA_PEER",
        timestamp,
        crate::shared_bytes::convert(Arc::<[u8]>::from(vec![byte; 1024])),
    )
    .unwrap()
}

#[test]
fn repeated_schema_preserves_partial_transfer_but_updates_and_other_sides_do_not_coalesce() {
    let relay = Relay::new(Box::new(|| 0u64));
    let side = relay.add_side_packed("A", |_| Ok(()));
    let other_side = relay.add_side_packed("B", |_| Ok(()));
    let original = catalog(1, 42);
    let duplicate = catalog(2, 42);
    assert_ne!(original.packet_id(), duplicate.packet_id());
    let mut st = relay.state.lock();
    st.transmit_queue.clear();
    let queued = |dst, pkt| RelayTxItem {
        src: None,
        dst,
        data: RouterItem::Packet(pkt),
        priority: 255,
        retry_after_ms: 123,
    };
    st.push_tx(queued(side, original.clone())).unwrap();
    st.push_tx(queued(side, duplicate.clone())).unwrap();
    assert_eq!(st.transmit_queue.len(), 1);
    let pending = st.transmit_queue.iter().next().unwrap();
    assert_eq!(pending.retry_after_ms, 123);
    assert!(matches!(queued_data(pending), RouterItem::Packet(pkt)
        if pkt.packet_id() == original.packet_id()));
    st.push_tx(queued(other_side, duplicate)).unwrap();
    assert_eq!(st.transmit_queue.len(), 2);
    let changed = catalog(3, 43);
    st.push_tx(queued(side, changed.clone())).unwrap();
    assert_eq!(st.transmit_queue.len(), 2);
    assert!(
        st.transmit_queue
            .iter()
            .any(|queued| queued_destination(queued) == side
                && matches!(queued_data(queued),
        RouterItem::Packet(pkt) if pkt.packet_id() == changed.packet_id()))
    );
}

#[test]
fn repeated_announcements_complete_one_fragment_per_dispatch() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    let allowance = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::new(std::sync::Mutex::new(Vec::<Arc<[u8]>>::new()));
    let available = allowance.clone();
    let frames = accepted.clone();
    let node = Relay::new(Box::new(|| 1u64));
    let side = node.add_side_packed_with_options(
        "bounded CAN",
        move |bytes| {
            if available
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                    count.checked_sub(1)
                })
                .is_err()
            {
                return Err(TelemetryError::Io("side tx busy"));
            }
            frames.lock().unwrap().push(Arc::<[u8]>::from(bytes));
            Ok(())
        },
        RelaySideOptions::default().with_small_packet_transport(128),
    );
    let handler = node.state.lock().sides[side]
        .as_ref()
        .unwrap()
        .tx_handler
        .clone();
    let mut complete = false;
    for timestamp in 1..100 {
        // Incompressible bytes ensure this really uses several chunks.
        let mut state = 0x517cc1b7u32;
        let payload: Vec<u8> = (0..3600)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        let packet = Packet::new(
            crate::DataType::DiscoverySchema,
            &[crate::DataEndpoint::Discovery],
            "SCHEMA_PEER",
            timestamp,
            crate::shared_bytes::convert(Arc::<[u8]>::from(payload)),
        )
        .unwrap();
        node.state
            .lock()
            .push_tx(RelayTxItem {
                src: None,
                dst: side,
                data: RouterItem::Packet(packet),
                priority: 255,
                retry_after_ms: 0,
            })
            .unwrap();
        let data = queued_data(node.state.lock().transmit_queue.iter().next().unwrap()).clone();
        allowance.store(1, Ordering::Relaxed);
        match node.call_side_tx_handler(side, &handler, &data, true) {
            Ok(()) => {
                complete = true;
                break;
            }
            Err(TelemetryError::Io(_)) => {}
            other => panic!("unexpected result: {other:?}"),
        }
    }
    assert!(
        complete,
        "new announcement timestamps must not replay the prefix forever"
    );
    let received = accepted.lock().unwrap();
    // One transfer ID and consecutive fragment indices prove prefix reuse
    // did not create incomplete transfers or duplicate accepted fragments.
    assert!(
        received.len() > 1,
        "fixture must exercise fragmentation, not a compressed single frame"
    );
    let parse = crate::side_transport::test_parse_chunk_frame;
    let (transfer_id, _, total, _) = parse(&received[0]).unwrap();
    assert_eq!(usize::from(total), received.len());
    for (index, frame) in received.iter().enumerate() {
        let (transfer, chunk_index, _, _) = parse(frame).unwrap();
        assert_eq!(transfer, transfer_id);
        assert_eq!(usize::from(chunk_index), index);
    }
}
#[test]
fn schema_receipt_resolves_assigned_numeric_address_without_adding_peers() {
    let relay = Relay::new(Box::new(|| 0u64));
    let side = relay.add_side_packed("A", |_| Ok(()));
    let assigned = 0x1234u32;
    assert_ne!(sender_address_u32("SCHEMA_PEER"), assigned);
    {
        let mut st = relay.state.lock();
        st.discovery_routes
            .entry(side)
            .or_default()
            .announcers
            .insert(
                "SCHEMA_PEER".into(),
                Box::new(DiscoverySenderState {
                    advertised_address: Some(assigned),
                    ..DiscoverySenderState::default()
                }),
            );
    }
    relay.note_schema_received(side, "@addr:4660");
    relay.note_schema_received(side, "@addr:4661");
    let st = relay.state.lock();
    let peers = &st.discovery_routes.get(&side).unwrap().announcers;
    assert_eq!(peers.len(), 1);
    assert!(peers["SCHEMA_PEER"].has_schema);
}
