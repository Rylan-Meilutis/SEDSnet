//! Router-level unit tests of queued costs and copy-on-write discovery growth.

use super::*;

#[cfg(test)]
#[test]
fn cow_discovery_rejected_growth_keeps_original_graph_and_routes() {
    crate::tests::ensure_common_test_schema();
    let node = Router::new_with_clock(RouterConfig::default().with_sender("GB"), Box::new(|| 0));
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
    node.rx_from_side(&baseline, side).unwrap();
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
        node.rx_from_side(&update, side)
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
#[test]
fn canonical_queued_cost_propagates_max_without_outer_wrap() {
    let overhead = size_of::<bool>() + size_of::<u8>() + 2 * size_of::<u64>();
    assert_eq!(TxQueued::cost_with_item(0), overhead);
    assert_eq!(TxQueued::cost_with_item(512), 512 + overhead);
    assert_eq!(TxQueued::cost_with_item(usize::MAX), usize::MAX);
    assert_eq!(TxQueued::cost_with_item(usize::MAX - overhead), usize::MAX);
    assert_eq!(
        TxQueued::cost_with_item(usize::MAX - overhead + 1),
        usize::MAX
    );
    assert_eq!(
        TxQueued::cost_with_item(usize::MAX - overhead - 1),
        usize::MAX - 1
    );
}

#[cfg(all(test, feature = "std"))]
#[test]
fn string_sort_capacity_duplicates_preserve_tracked_budget_and_release() {
    fn text(value: &str, capacity: usize) -> String {
        let mut out = String::with_capacity(capacity);
        out.push_str(value);
        out
    }
    fn boards() -> Vec<TopologyBoardNode> {
        vec![TopologyBoardNode {
            sender_id: "sort-owner".to_string(),
            reachable_endpoints: Vec::new(),
            reachable_timesync_sources: vec![
                text("same", 4096),
                text("é", 32),
                text("same", 4),
                text("", 128),
                text("a", 1),
            ],
            connections: vec![
                text("peer", 8192),
                text("peer", 4),
                text("sort-owner", 32),
                text("λ", 2),
            ],
        }]
    }
    crate::tests::ensure_common_test_schema();
    let mut actual = boards();
    let mut reference = boards();
    // Exact old pure-value behavior; record-key sorting remains untouched.
    reference[0].reachable_timesync_sources.sort_unstable();
    reference[0].reachable_timesync_sources.dedup();
    reference[0].connections.retain(|p| p != "sort-owner");
    reference[0].connections.sort_unstable();
    reference[0].connections.dedup();
    discovery::normalize_topology_boards(&mut actual);
    assert_eq!(actual, reference);
    let expected_state = DiscoverySenderState {
        topology_boards: Arc::new(reference),
        ..Default::default()
    };
    let state = DiscoverySenderState {
        topology_boards: Arc::new(actual),
        ..Default::default()
    };
    let weak = Arc::downgrade(&state.topology_boards);
    let mut route = DiscoverySideState::default();
    route
        .announcers
        .insert("sort-peer".to_string(), Box::new(state));
    let mut expected_route = DiscoverySideState::default();
    expected_route
        .announcers
        .insert("sort-peer".to_string(), Box::new(expected_state));
    let expected_charge = RouterInner::discovery_route_byte_cost(0, &expected_route);
    let r = Router::new_with_clock(
        RouterConfig::new([]).with_sender("sort-budget"),
        Box::new(|| 0),
    );
    let mut st = r.state.lock();
    let schema = crate::config::ordinary_schema_guard().unwrap();
    let baseline = st.queued_packet_budget_used(&schema);
    assert!(st.discovery_routes.is_empty());
    st.discovery_routes.insert(0, route);
    assert_eq!(
        st.queued_packet_budget_used(&schema),
        baseline + expected_charge
    );
    assert_eq!(st.discovery_bytes_used(), expected_charge);
    println!(
        "STRING_CAPACITY tracked_charge={expected_charge} retained_caps={:?}",
        st.discovery_routes[&0].announcers["sort-peer"].topology_boards[0]
            .reachable_timesync_sources
            .iter()
            .map(String::capacity)
            .collect::<Vec<_>>()
    );
    drop(st.discovery_routes.remove(&0));
    assert!(
        weak.upgrade().is_none(),
        "actual retained topology owner and its Strings released"
    );
    assert_eq!(st.queued_packet_budget_used(&schema), baseline);
}
