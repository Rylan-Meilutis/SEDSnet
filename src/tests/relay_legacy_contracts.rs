//! Existing Relay contracts, exercised against the shared routing engine.
use super::*;
use crate::relay::RelayConfig;
use crate::relay::{Relay, RelaySideId, RelaySideOptions};

#[cfg(all(test, feature = "std"))]
#[path = "independent_side_tx_relay.rs"]
mod independent_side_tx;
#[cfg(all(test, feature = "std"))]
#[path = "payload_codec_relay.rs"]
mod payload_codec_negotiation;
#[cfg(all(test, feature = "std"))]
#[path = "reliable_tx_window_backpressure_relay.rs"]
mod reliable_tx_window_backpressure_tests;
#[cfg(all(test, feature = "std"))]
#[path = "shared_chunk_budget_relay.rs"]
mod shared_chunk_budget_tests;
// Apply the same cache contract independently to router and relay state.
#[cfg(test)]
#[path = "relay_ack_recovery.rs"]
mod ack_recovery_tests;
#[cfg(test)]
#[path = "relay_ack_split_horizon.rs"]
mod ack_split_horizon;
#[cfg(all(test, feature = "std"))]
#[path = "relay_control_priority.rs"]
mod control_priority_tests;
#[cfg(all(test, feature = "std"))]
#[path = "replay_ownership_relay.rs"]
mod replay_ownership_tests;
#[cfg(test)]
#[path = "relay_restart_transport.rs"]
mod restart_transport_tests;
#[cfg(test)]
#[allow(clippy::duplicate_mod)]
#[path = "side_template_index.rs"]
mod side_template_index_tests;

#[cfg(test)]
mod compact_summary_tests {
    use super::*;

    #[test]
    fn compact_loss_and_reordering_preserve_packet_identity() {
        crate::tests::ensure_common_test_schema();
        let tx = Relay::new(Box::new(|| 0));
        let rx = Relay::new(Box::new(|| 0));
        let opts = RelaySideOptions::default().with_small_packet_transport(0);
        let a = tx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
        let b = rx.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
        let mut encoded = Vec::new();
        for timestamp in [10000, 10010, 10020, 10030] {
            let pkt = Packet::new(
                crate::DataType::named("GPS_DATA"),
                &[crate::DataEndpoint::named("RADIO")],
                "VB",
                timestamp,
                Arc::<[u8]>::from([0u8; 12]),
            )
            .unwrap();
            let raw = wire_format::pack_packet(&pkt);
            let frames = tx
                .encode_side_transport_frames(
                    a,
                    opts.clone(),
                    crate::shared_bytes::convert(raw.clone()),
                )
                .unwrap();
            assert_eq!(frames.len(), 1);
            encoded.push((raw, frames.into_iter().next().unwrap()));
        }
        // Establish template, lose frame 1, reorder and duplicate later frames.
        for index in [0, 3, 2, 3] {
            let (raw, frame) = &encoded[index];
            let received = rx.decode_side_transport_frame(b, frame).unwrap().unwrap();
            assert_eq!(&received, raw);
        }
    }

    #[test]
    fn relay_preserves_compact_routes_without_inventing_endpoint_ownership() {
        crate::tests::ensure_common_test_schema();
        let endpoint = crate::DataEndpoint::named("RADIO");
        let relay = Relay::new(Box::new(|| 0));
        let mut sender = DiscoverySenderState {
            advertised_reachable: vec![endpoint],
            advertised_reachable_timesync_sources: vec!["clock-behind-bridge".into()],
            topology_boards: Arc::new(vec![TopologyBoardNode {
                sender_id: "bridge".into(),
                reachable_endpoints: vec![],
                reachable_timesync_sources: vec![],
                connections: vec![],
            }]),
            ..Default::default()
        };
        Router::refresh_sender_topology_state(&mut sender);
        let mut route = DiscoverySideState::default();
        route.announcers.insert("bridge".into(), Box::new(sender));
        Router::recompute_discovery_side_state(&mut route);
        let mut state = relay.state.lock();
        state.discovery_routes.insert(0, route);
        assert!(
            relay
                .advertised_discovery_endpoints_for_link_locked(&state, 0, true, Some(1))
                .contains(&endpoint)
        );
        assert!(
            !relay
                .advertised_discovery_endpoints_for_link_locked(&state, 0, true, Some(0))
                .contains(&endpoint)
        );
        assert!(
            !relay
                .advertised_discovery_endpoints_for_link_locked(
                    &state,
                    DISCOVERY_ROUTE_TTL_MS + 1,
                    true,
                    Some(1)
                )
                .contains(&endpoint)
        );
        assert_eq!(
            relay.advertised_discovery_timesync_sources_for_link_locked(&state, 0, Some(1)),
            vec!["clock-behind-bridge".to_string()]
        );
        assert!(
            relay
                .advertised_discovery_timesync_sources_for_link_locked(&state, 0, Some(0))
                .is_empty()
        );
        assert!(
            relay
                .advertised_discovery_timesync_sources_for_link_locked(
                    &state,
                    DISCOVERY_ROUTE_TTL_MS + 1,
                    Some(1)
                )
                .is_empty()
        );
        let topology =
            relay.advertised_discovery_topology_for_link_locked(&state, 0, true, Some(1));
        assert!(
            topology
                .iter()
                .find(|node| node.sender_id == "bridge")
                .unwrap()
                .reachable_endpoints
                .is_empty()
        );
    }
}

#[cfg(all(test, feature = "std"))]
mod discovery_reclaim_tests {
    use super::*;
    use crate::DataType;
    use core::sync::atomic::{AtomicUsize, Ordering};
    #[test]
    fn relay_discovery_reclaims_telemetry_without_discarding_controls() {
        crate::tests::ensure_common_test_schema();
        static REFUSALS: AtomicUsize = AtomicUsize::new(0);
        extern "C" fn scratch_after_reclaim(additional: usize, _: usize) -> bool {
            additional < 2048 || REFUSALS.fetch_add(1, Ordering::SeqCst) >= 2
        }
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                crate::memory_admission::set_probe(None);
            }
        }
        let relay = Relay::new(Box::new(|| 1));
        let side = relay.add_side_packet("CAN", |_| Ok(()));
        for priority in [1, 2, 200, 254, 255] {
            relay
                .state
                .lock()
                .push_tx(RelayTxItem {
                    src: None,
                    dst: side,
                    data: RouterItem::Packed(crate::shared_bytes::convert(Arc::<[u8]>::from(
                        [0; 32],
                    ))),
                    priority,
                    retry_after_ms: 0,
                })
                .unwrap();
        }
        REFUSALS.store(0, Ordering::SeqCst);
        let _reset = Reset;
        crate::memory_admission::set_probe(Some(scratch_after_reclaim));
        relay
            .emit_discovery_snapshot_on_side(true, false, true, true, None)
            .unwrap();
        let st = relay.state.lock();
        assert_eq!(
            st.transmit_queue.lowest_priority(|item| item.priority),
            Some(200)
        );
        for priority in [200, 254] {
            assert_eq!(
                st.transmit_queue
                    .iter()
                    .filter(|item| item.priority == priority)
                    .count(),
                1
            );
        }
        assert!(
            st.transmit_queue
                .iter()
                .any(|item| matches!(queued_data(item), RouterItem::Packet(pkt)
            if pkt.data_type() == DataType::DiscoveryLinkCapabilities))
        );
    }
}

#[cfg(all(test, feature = "std"))]
#[path = "relay_legacy_contracts/queued_schema_identity_tests.rs"]
mod queued_schema_identity_tests;

#[cfg(all(test, feature = "std"))]
fn untemplated_test_node() -> Relay {
    Relay::new(Box::new(|| 0))
}
#[cfg(all(test, feature = "std"))]
fn untemplated_test_options() -> RelaySideOptions {
    RelaySideOptions::default()
        .with_small_packet_transport(64)
        .with_point_to_point()
}
#[cfg(all(test, feature = "std"))]
#[allow(clippy::duplicate_mod)]
#[path = "untemplated_transport.rs"]
mod untemplated_transport_tests;

#[cfg(all(test, feature = "std"))]
#[path = "relay_legacy_contracts/frozen_control_delivery_tests.rs"]
mod frozen_control_delivery_tests;

#[cfg(all(test, feature = "std"))]
#[path = "relay_legacy_contracts/bounded_fair_queue_tests.rs"]
mod bounded_fair_queue_tests;

#[cfg(test)]
#[test]
fn cow_discovery_rejected_growth_keeps_original_graph_and_routes() {
    crate::tests::ensure_common_test_schema();
    let node = Relay::new_with_config(RelayConfig::default().with_sender("GB"), Box::new(|| 0));
    let side = node.add_side_packed("can", |_| Ok(()));
    let baseline = discovery::build_discovery_topology(
        "PEER",
        0,
        &[TopologyBoardNode {
            sender_id: "PEER".into(),
            reachable_endpoints: Vec::new(),
            reachable_timesync_sources: Vec::new(),
            connections: Vec::new(),
        }],
    )
    .unwrap();
    node.rx_from_side(side, baseline).unwrap();
    node.process_all_queues().unwrap();
    node.clear_queues();
    let before = node.export_topology();
    let original = {
        let mut st = node.state.lock();
        let graph = st.discovery_routes[&side].announcers["PEER"]
            .topology_boards
            .clone();
        st.memory.max_queue_budget = st.shared_queue_bytes_used();
        graph
    };
    let update = discovery::build_discovery_topology_delta(
        "PEER",
        1,
        &[TopologyBoardNode {
            sender_id: "PEER".into(),
            reachable_endpoints: Vec::new(),
            reachable_timesync_sources: vec!["NEW_CLOCK".into()],
            connections: vec!["NEW_NEIGHBOR".into()],
        }],
        &[],
    )
    .unwrap();
    assert!(
        node.rx_from_side(side, update)
            .and_then(|_| node.process_all_queues())
            .is_err(),
        "growth must fail when no queue budget can be reclaimed"
    );
    assert_eq!(node.export_topology().routes, before.routes);
    let st = node.state.lock();
    assert!(Arc::ptr_eq(
        &original,
        &st.discovery_routes[&side].announcers["PEER"].topology_boards
    ));
    assert!(original[0].connections.is_empty());
    assert!(original[0].reachable_timesync_sources.is_empty());
}

#[cfg(all(test, feature = "std"))]
mod bounded_rx_priority_tests {
    use super::*;
    #[test]
    fn retained_slow_report_cannot_starve_behind_continuous_fast_data() {
        let ep =
            crate::config::register_endpoint("RouterRxItem_FAIR_EP_RouterInner", false).unwrap();
        let ty = crate::config::register_data_type_with_description(
            "RouterRxItem_FAIR_DATA_RouterInner",
            "",
            crate::MessageElement::Static(
                1,
                crate::MessageDataType::Float32,
                crate::MessageClass::Data,
            ),
            &[ep],
            crate::ReliableMode::None,
            0,
        )
        .unwrap();
        let node = Relay::new(Box::new(|| 0));
        let mut st = node.state.lock();
        st.memory.max_queue_budget = 65536;
        st.received_queue = BoundedDeque::new(32768, 16 * size_of::<RouterRxItem>(), 1.0);
        let make = |sender: &str, stamp, priority| {
            let packet = Packet::new(ty, &[ep], sender, stamp, Arc::<[u8]>::from([0; 4])).unwrap();
            RouterRxItem {
                src: Some(0),
                data: RouterItem::Packet(packet),
                priority,
            }
        };
        st.push_rx(make("VALVE", 0, 0)).unwrap();
        let mut delivered = false;
        for tick in 1..=32u64 {
            for index in 0..3 {
                st.push_rx(make("DAQ", tick * 3 + index, 16)).unwrap();
            }
            let item = st.pop_received_fair().unwrap();
            let sender = match &item.data {
                RouterItem::Packet(packet) => packet.sender(),
                _ => panic!("expected packet"),
            };
            if sender == "VALVE" {
                delivered = true;
                assert!(tick <= u64::from(MAX_PRIORITY_BURST) + 1);
                break;
            }
        }
        assert!(
            delivered,
            "retention alone does not deliver low-rate reports under a continuous higher-priority source"
        );
        st.received_queue.clear();
        st.rx_priority_burst = MAX_PRIORITY_BURST;
        st.push_rx(make("VALVE", 100, 0)).unwrap();
        st.push_rx(make("VALVE", 101, 0)).unwrap();
        st.push_rx(make("DAQ", 102, 16)).unwrap();
        st.push_rx(make("COMMAND", 103, 254)).unwrap();
        assert_eq!(
            st.pop_received_fair().unwrap().priority,
            254,
            "a fairness turn must never delay protected control"
        );
        let mut first_slow = None;
        for tick in 0..=MAX_PRIORITY_BURST {
            st.push_rx(make("DAQ", 200 + u64::from(tick), 16)).unwrap();
            let item = st.pop_received_fair().unwrap();
            if let RouterItem::Packet(packet) = &item.data
                && packet.sender() == "VALVE"
            {
                first_slow = Some(packet.timestamp());
                break;
            }
        }
        assert_eq!(
            first_slow,
            Some(100),
            "fairness preserves same-priority FIFO order"
        );
        st.rx_priority_burst = MAX_PRIORITY_BURST;
        drop(st);
        node.clear_rx_queue();
        assert_eq!(node.state.lock().rx_priority_burst, 0);
    }
}

#[derive(Clone)]
struct RelayTxItem {
    src: Option<usize>,
    dst: usize,
    data: RouterItem,
    priority: u8,
    retry_after_ms: u64,
}
impl RelayTxItem {
    fn into_shared(self) -> TxQueued {
        TxQueued {
            disposable: TX_DISPOSABLE,
            item: RouterTxItem::ToSide {
                src: self.src,
                dst: self.dst,
                data: self.data,
            },
            ignore_local: true,
            priority: self.priority,
            delivery_state: QueuedDelivery::Untracked,
            accepted_type: 0,
            deferred_since_ms: 0,
            retry_after_ms: self.retry_after_ms,
        }
    }
}
impl ByteCost for RelayTxItem {
    fn byte_cost(&self) -> usize {
        self.clone().into_shared().byte_cost()
    }
}
impl RouterInner {
    fn push_tx(&mut self, item: RelayTxItem) -> TelemetryResult<()> {
        self.push_transmit(item.into_shared())
    }
    fn push_rx(&mut self, item: RouterRxItem) -> TelemetryResult<()> {
        self.push_received(item)
    }
}
impl Relay {
    fn learn_discovery_item(&self, side: usize, data: &RouterItem) -> TelemetryResult<()> {
        match data {
            RouterItem::Packet(packet) => {
                self.core.learn_discovery_packet(packet, Some(side), true)?;
            }
            RouterItem::Packed(bytes) => {
                self.core.learn_discovery_packet(
                    &wire_format::unpack_packet(bytes.as_ref())?,
                    Some(side),
                    true,
                )?;
            }
        }
        Ok(())
    }
}

fn queued_data(queued: &TxQueued) -> &RouterItem {
    match &queued.item {
        RouterTxItem::ToSide { data, .. } | RouterTxItem::Broadcast(data) => data,
        _ => panic!("expected original publication, found replay marker"),
    }
}
fn queued_destination(queued: &TxQueued) -> usize {
    match &queued.item {
        RouterTxItem::ToSide { dst, .. } => *dst,
        _ => panic!("expected side-owned original publication"),
    }
}
/// Keep the baseline ACK outstanding: dispatch actual queued originals but do
/// not generate retries or consume shared replay markers in this cadence test.
fn drain_originals_without_reliable_timeouts(relay: &Relay) -> TelemetryResult<()> {
    loop {
        let queued = {
            let mut state = relay.state.lock();
            let at = state.transmit_queue.iter().position(|queued| {
                matches!(queued.item, RouterTxItem::ToSide { .. })
                    && queued.retry_after_ms <= relay.clock.now_ms()
            });
            at.and_then(|at| state.transmit_queue.remove_pos(at))
        };
        let Some(queued) = queued else {
            return Ok(());
        };
        relay.core.dispatch_queued_item(TxWork {
            queued,
            claim: None,
            owed_turn: false,
            #[cfg(feature = "latest-value-egress")]
            service: EgressService::default(),
        })?;
    }
}
