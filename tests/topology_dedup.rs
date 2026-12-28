#![cfg(feature = "std")]
//! Topology normalisation keeps one board per sender ID, chosen by an
//! explicit rule rather than by the sort's internals.

use sedsnet::config::DataEndpoint;
use sedsnet::discovery::{TopologyBoardNode, normalize_topology_boards};

fn board(sender: &str, endpoints: &[u32], connections: &[&str]) -> TopologyBoardNode {
    TopologyBoardNode {
        sender_id: sender.into(),
        reachable_endpoints: endpoints.iter().map(|&e| DataEndpoint(e)).collect(),
        reachable_timesync_sources: Vec::new(),
        connections: connections.iter().map(|&c| c.into()).collect(),
    }
}

#[test]
fn a_duplicate_sender_keeps_the_same_entry_whatever_the_input_order() {
    let small = board("NODE_DUP", &[40], &["NODE_A"]);
    let large = board("NODE_DUP", &[40, 41], &["NODE_A", "NODE_B"]);
    let other = board("NODE_OTHER", &[42], &[]);
    let orders = [
        vec![small.clone(), large.clone(), other.clone()],
        vec![large.clone(), small.clone(), other.clone()],
        vec![other.clone(), small.clone(), large.clone()],
        vec![other.clone(), large.clone(), small.clone()],
    ];
    for mut boards in orders {
        normalize_topology_boards(&mut boards);
        // The greatest entry (endpoints, then sources, then connections) wins.
        assert_eq!(boards, vec![large.clone(), other.clone()]);
    }
}
