#![cfg(feature = "std")]
//! Pins routing behaviour that is intended and documented (see
//! docs/wiki/Concepts.md, "Routing rules worth knowing"): local consumption,
//! delivery to every endpoint holder, hostname resolution beyond
//! one hop, reliable sends with no route, and client stats scope.
#[path = "support/sim_net.rs"]
mod sim_net;

use sedsnet::config::{
    DataEndpoint, DataType, register_data_type_with_description, register_endpoint_with_description,
};
use sedsnet::packet::sender_address_u32;
use sedsnet::{MessageClass, MessageDataType, MessageElement, ReliableMode};
use sedsnet::{TelemetryError, router::P2pMessage};
use sim_net::Net;
use std::sync::{Arc, Mutex};

fn endpoint(name: &str) -> DataEndpoint {
    register_endpoint_with_description(name, "", false).unwrap()
}

fn data_type(name: &str, eps: &[DataEndpoint], mode: ReliableMode) -> DataType {
    register_data_type_with_description(
        name,
        "",
        MessageElement::Static(1, MessageDataType::UInt32, MessageClass::Data),
        eps,
        mode,
        50,
    )
    .unwrap()
}

fn converge(net: &mut Net) {
    for _ in 0..4 {
        net.announce_all(500);
    }
}

/// A router whose own handlers serve every endpoint of a type consumes that
/// type locally: other holders of the endpoint get nothing from it. A type
/// with one endpoint the router does not serve does cross the link.
#[test]
fn a_router_serving_every_endpoint_of_a_type_keeps_it_local() {
    let shared = endpoint("SEM_LOCAL_SHARED");
    let remote_only = endpoint("SEM_LOCAL_REMOTE");
    let local = data_type("SEM_LOCAL_ONLY", &[shared], ReliableMode::None);
    let mixed = data_type(
        "SEM_LOCAL_MIXED",
        &[shared, remote_only],
        ReliableMode::None,
    );
    let mut net = Net::new();
    let x = net.router("X", &[shared]);
    let y = net.router("Y", &[shared, remote_only]);
    net.link(x, y, false);
    converge(&mut net);
    net.nodes[x].log(local, &[1u32]).unwrap();
    net.nodes[x].log(mixed, &[2u32]).unwrap();
    net.run(200);
    assert_eq!(net.got(x, local).len(), 1, "served locally");
    assert!(
        net.got(y, local).is_empty(),
        "a fully local type stays local"
    );
    // Y serves both endpoints of `mixed`: one delivery per endpoint handler.
    assert_eq!(
        net.got(y, mixed).len(),
        2,
        "a type with a remote endpoint crosses"
    );
}

/// With one endpoint held behind two different sides (two holders, directly
/// or behind a transit router), every holder gets every frame, best-effort
/// and reliable alike: discovery routes a type to all known holders of its
/// endpoints.
#[test]
fn two_holders_on_two_sides_each_get_every_frame() {
    let ep = endpoint("SEM_TWO_HOLDERS");
    let other = endpoint("SEM_TWO_HOLDERS_OTHER");
    let src_ep = endpoint("SEM_TWO_HOLDERS_SRC");
    let cases = [
        data_type("SEM_TWO_HOLDERS_OFF", &[ep], ReliableMode::None),
        data_type("SEM_TWO_HOLDERS_ORDERED", &[ep], ReliableMode::Ordered),
        data_type("SEM_TWO_HOLDERS_UNORDERED", &[ep], ReliableMode::Unordered),
        data_type("SEM_TWO_HOLDERS_TWO_EPS", &[ep, other], ReliableMode::None),
    ];
    for transit in [false, true] {
        let mut net = Net::new();
        let x = net.router("SEM_TH_X", &[src_ep]);
        let y1 = net.router("SEM_TH_Y1", &[ep]);
        let y2 = net.router("SEM_TH_Y2", &[ep]);
        if transit {
            let m = net.router("SEM_TH_M", &[]);
            net.link(x, m, false);
            net.link(m, y1, false);
            net.link(m, y2, false);
        } else {
            net.link(x, y1, false);
            net.link(x, y2, false);
        }
        converge(&mut net);
        for ty in cases {
            for i in 0..4u32 {
                net.nodes[x].log(ty, &[i]).unwrap();
                net.run(50);
            }
            net.run(1000);
            let (a, b) = (net.got(y1, ty).len(), net.got(y2, ty).len());
            assert_eq!((a, b), (4, 4), "{} transit={transit}", ty.as_str());
        }
        assert_eq!(net.pending(x), 0);
    }
}

/// Address records are hop-local: a neighbour resolves a host to the address
/// the host reports; a router two hops away resolves it to its compact
/// identity address, which P2P accepts and routes to the same host.
#[test]
fn hostnames_beyond_one_hop_resolve_to_the_compact_identity_address() {
    let mut net = Net::new();
    let a = net.router("SEM_ADDR_A", &[]);
    let r = net.router("SEM_ADDR_R", &[]);
    let b = net.router_with("SEM_ADDR_B", &[], |cfg| {
        cfg.with_static_address(0x0A00_0042)
    });
    net.link(a, r, false);
    net.link(r, b, false);
    converge(&mut net);
    let reported = net.nodes[b].current_address();
    assert_eq!(reported, 0x0A00_0042);
    let near = net.nodes[r]
        .resolve_hostname("SEM_ADDR_B")
        .expect("neighbour");
    assert_eq!(near.address, reported);
    let far = net.nodes[a]
        .resolve_hostname("SEM_ADDR_B")
        .expect("two hops");
    assert_eq!(far.address, sender_address_u32("SEM_ADDR_B"));
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = got.clone();
    net.nodes[b]
        .bind_p2p_port(77, move |msg: P2pMessage<'_>| {
            sink.lock().unwrap().push(msg.payload.to_vec());
            Ok(())
        })
        .unwrap();
    net.nodes[a]
        .send_p2p_to_address(far.address, 77, 5, b"hi")
        .unwrap();
    net.run(200);
    assert_eq!(*got.lock().unwrap(), vec![b"hi".to_vec()]);
}

/// A reliable send whose destination no known node holds fails at once with
/// `Io` (nothing would ever acknowledge it); client stats exist for hop
/// neighbours only (they are per-link counters).
#[test]
fn reliable_send_without_route_fails_and_client_stats_are_per_neighbour() {
    let nowhere = endpoint("SEM_NOWHERE");
    let src_ep = endpoint("SEM_NOWHERE_SRC");
    let ty = data_type("SEM_NOWHERE_DATA", &[nowhere], ReliableMode::Ordered);
    let mut net = Net::new();
    let a = net.router("SEM_STATS_A", &[src_ep]);
    let r = net.router("SEM_STATS_R", &[]);
    let b = net.router("SEM_STATS_B", &[]);
    net.link(a, r, false);
    net.link(r, b, false);
    converge(&mut net);
    assert!(
        matches!(net.nodes[a].log(ty, &[1u32]), Err(TelemetryError::Io(_))),
        "reliable send with no route"
    );
    assert_eq!(net.pending(a), 0);
    assert!(
        net.nodes[a].client_stats("SEM_STATS_R").is_some(),
        "neighbour"
    );
    assert!(
        net.nodes[a].client_stats("SEM_STATS_B").is_none(),
        "two hops away"
    );
    assert!(
        net.nodes[a]
            .export_topology()
            .routers
            .iter()
            .any(|node| node.sender_id == "SEM_STATS_B"),
        "the far node is still in the topology"
    );
}
