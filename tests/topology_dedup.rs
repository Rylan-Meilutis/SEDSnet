#![cfg(feature = "std")]
//! Topology normalisation keeps one board per sender ID: the union of its
//! entries, whatever their order.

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
fn a_duplicate_sender_is_merged_whatever_the_input_order() {
    let small = board("NODE_DUP", &[40, 43], &["NODE_A", "NODE_C"]);
    let large = board("NODE_DUP", &[40, 41], &["NODE_A", "NODE_B"]);
    let merged = board("NODE_DUP", &[40, 41, 43], &["NODE_A", "NODE_B", "NODE_C"]);
    let other = board("NODE_OTHER", &[42], &[]);
    let orders = [
        vec![small.clone(), large.clone(), other.clone()],
        vec![large.clone(), small.clone(), other.clone()],
        vec![other.clone(), small.clone(), large.clone()],
        vec![other.clone(), large.clone(), small.clone()],
    ];
    for mut boards in orders {
        normalize_topology_boards(&mut boards);
        assert_eq!(boards, vec![merged.clone(), other.clone()]);
    }
}
