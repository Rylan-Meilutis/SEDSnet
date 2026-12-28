#![cfg(feature = "std")]
//! A late joiner's refresh of a network variable crosses a transit router
//! that forwarded the original value (and keeps no cache of the variable).
#[path = "support/sim_net.rs"]
mod sim_net;

use sedsnet::config::{register_data_type_with_description, register_endpoint_with_description};
use sedsnet::packet::Packet;
use sedsnet::router::NetworkVariablePermissions;
use sedsnet::{MessageClass, MessageDataType, MessageElement, ReliableMode};
use sim_net::Net;
use std::sync::{Arc, Mutex};

/// W (writer) - T (plain transit) - R (first reader); L joins T later and
/// asks for the value. W answers with a replay of the value T already
/// forwarded to R; before 11.0.1 T dropped it as a duplicate and L never got
/// the value.
#[test]
fn late_joiner_refresh_crosses_a_transit_router_that_forwarded_the_original() {
    let ep = register_endpoint_with_description("MV_TRANSIT_GROUND", "", false).unwrap();
    let writer_ep = register_endpoint_with_description("MV_TRANSIT_W", "", false).unwrap();
    let ty = register_data_type_with_description(
        "MV_TRANSIT_MODE",
        "",
        MessageElement::Static(4, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        60,
    )
    .unwrap();
    let mut net = Net::new();
    let w = net.router("MVT_W", &[writer_ep]);
    let t = net.router("MVT_T", &[]);
    let r = net.router("MVT_R", &[ep]);
    net.link(w, t, false);
    net.link(t, r, false);
    let rw = NetworkVariablePermissions {
        read: true,
        write: true,
    };
    let ro = NetworkVariablePermissions {
        read: true,
        write: false,
    };
    net.nodes[w].enable_network_variable(ty, rw).unwrap();
    net.nodes[r].enable_network_variable(ty, ro).unwrap();
    for _ in 0..4 {
        net.announce_all(500);
    }
    let now = net.now.load(std::sync::atomic::Ordering::Relaxed);
    net.nodes[w]
        .set_network_variable(
            Packet::new(ty, &[ep], "MVT_W", now, Arc::<[u8]>::from([5u8, 6, 7, 8])).unwrap(),
        )
        .unwrap();
    net.run(500);
    let first = net.nodes[r].get_cached_network_variable(ty).unwrap();
    assert_eq!(first.map(|p| p.payload().to_vec()), Some(vec![5, 6, 7, 8]));

    let l = net.router("MVT_L", &[ep]);
    net.link(t, l, false);
    net.nodes[l].enable_network_variable(ty, ro).unwrap();
    let updates = Arc::new(Mutex::new(Vec::new()));
    let sink = updates.clone();
    net.nodes[l]
        .on_network_variable_update(ty, move |pkt| {
            sink.lock().unwrap().push(pkt.payload().to_vec());
            Ok(())
        })
        .unwrap();
    for _ in 0..4 {
        net.announce_all(500);
    }
    assert!(
        net.nodes[l]
            .get_cached_network_variable(ty)
            .unwrap()
            .is_none()
    );
    let mark = net.sent.lock().unwrap().len();
    net.nodes[l].request_managed_variable(ty).unwrap();
    net.run(2000);
    let _ = mark;
    if std::env::var_os("SIM_DUMP").is_some() {
        net.dump(0, &[ty, sedsnet::config::DataType::ManagedVariableRequest]);
    }
    assert_eq!(
        *updates.lock().unwrap(),
        vec![vec![5u8, 6, 7, 8]],
        "late joiner refresh"
    );
    // The replay went only toward the requester: R got no second copy.
    let sent = net.sent.lock().unwrap();
    let to_r = sent
        .iter()
        .filter(|(f, to, k)| (*f, *to, *k) == (t, r, ty))
        .count();
    assert_eq!(to_r, 1, "T sent R {to_r} copies");
}
