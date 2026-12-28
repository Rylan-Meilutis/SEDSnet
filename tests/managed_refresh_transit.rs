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

struct Setup {
    net: Net,
    w: usize,
    t: usize,
    ty: sedsnet::config::DataType,
    ep: sedsnet::config::DataEndpoint,
    /// W's answer to a GET for the first value (for replaying it at T).
    first_frame: Vec<u8>,
}

const RW: NetworkVariablePermissions = NetworkVariablePermissions {
    read: true,
    write: true,
};
const RO: NetworkVariablePermissions = NetworkVariablePermissions {
    read: true,
    write: false,
};

/// W - T - R as above, the first value [5, 6, 7, 8] delivered to R.
fn setup(tag: &str) -> Setup {
    let ep = register_endpoint_with_description(&format!("MVS_{tag}_GROUND"), "", false).unwrap();
    let writer_ep = register_endpoint_with_description(&format!("MVS_{tag}_W"), "", false).unwrap();
    let ty = register_data_type_with_description(
        &format!("MVS_{tag}_MODE"),
        "",
        MessageElement::Static(4, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        60,
    )
    .unwrap();
    let mut net = Net::new();
    let w = net.router(&format!("MVS_{tag}_WRITER"), &[writer_ep]);
    let t = net.router(&format!("MVS_{tag}_T"), &[]);
    let r = net.router(&format!("MVS_{tag}_R"), &[ep]);
    net.link(w, t, false);
    net.link(t, r, false);
    net.nodes[w].enable_network_variable(ty, RW).unwrap();
    net.nodes[r].enable_network_variable(ty, RO).unwrap();
    for _ in 0..4 {
        net.announce_all(500);
    }
    set_value(
        &mut net,
        w,
        ty,
        ep,
        &format!("MVS_{tag}_WRITER"),
        [5, 6, 7, 8],
    );
    // R asks once: W's answer is an untargeted replay of the value, the kind
    // of frame T passes through for a GET.
    let sent = frames(&net, w, t, ty).len();
    net.nodes[r].request_managed_variable(ty).unwrap();
    net.run(1000);
    let mut sent_now = frames(&net, w, t, ty);
    assert_eq!(sent_now.len(), sent + 1, "W answered R's GET once");
    let first_frame = sent_now.pop().unwrap();
    assert!(
        sedsnet::wire_format::peek_envelope(&first_frame)
            .unwrap()
            .target_senders
            .is_empty(),
        "the answer is untargeted"
    );
    Setup {
        net,
        w,
        t,
        ty,
        ep,
        first_frame,
    }
}

fn set_value(
    net: &mut Net,
    n: usize,
    ty: sedsnet::config::DataType,
    ep: sedsnet::config::DataEndpoint,
    sender: &str,
    value: [u8; 4],
) {
    let now = net.now.load(std::sync::atomic::Ordering::Relaxed);
    net.nodes[n]
        .set_network_variable(
            Packet::new(ty, &[ep], sender, now, Arc::<[u8]>::from(value)).unwrap(),
        )
        .unwrap();
    net.run(500);
}

fn frames(net: &Net, from: usize, to: usize, ty: sedsnet::config::DataType) -> Vec<Vec<u8>> {
    net.wire
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, f, t, bytes)| {
            (*f, *t) == (from, to)
                && sedsnet::wire_format::peek_envelope(bytes).is_ok_and(|env| env.ty == ty)
        })
        .map(|(_, _, _, bytes)| bytes.clone())
        .collect()
}

/// A late joiner L at T with an update recorder.
fn join(
    net: &mut Net,
    t: usize,
    ty: sedsnet::config::DataType,
    ep: sedsnet::config::DataEndpoint,
    name: &str,
) -> (usize, Arc<Mutex<Vec<Vec<u8>>>>) {
    let l = net.router(name, &[ep]);
    net.link(t, l, false);
    net.nodes[l].enable_network_variable(ty, RO).unwrap();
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
    (l, updates)
}

/// The writer reboots (same name, a new boot epoch) and writes a new value.
/// While a late joiner's GET waits at T, a frame of the writer's previous
/// boot reaches T (stale there): it must not be passed through as the
/// answer, and the real answer, the new boot's value, still arrives.
#[test]
fn a_previous_boot_frame_is_not_passed_through_as_the_answer() {
    let Setup {
        mut net,
        w,
        t,
        ty,
        ep,
        first_frame,
    } = setup("STALE");
    // The old boot is gone; its node stays only so side numbers hold.
    let dead = w;
    net.set_drop(Some(Arc::new(move |from, to, _bytes, _now| {
        from == dead || to == dead
    })));
    let w2 = net.router("MVS_STALE_WRITER", &[]);
    net.link(t, w2, false);
    net.nodes[w2].enable_network_variable(ty, RW).unwrap();
    for _ in 0..4 {
        net.announce_all(500);
    }
    set_value(&mut net, w2, ty, ep, "MVS_STALE_WRITER", [9, 9, 9, 9]);
    let (l, updates) = join(&mut net, t, ty, ep, "MVS_STALE_L");

    // Hold L's first GET at T (it does not reach the writer), and meanwhile
    // replay the previous boot's frame into T from the old writer's side.
    let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = held.clone();
    net.set_drop(Some(Arc::new(move |from, to, bytes, _now| {
        from == dead
            || to == dead
            || ((from, to) == (t, w2)
                && sedsnet::wire_format::peek_envelope(bytes)
                    .is_ok_and(|env| env.ty == sedsnet::config::DataType::ManagedVariableRequest)
                && !flag.swap(true, std::sync::atomic::Ordering::Relaxed))
    })));
    net.nodes[l].request_managed_variable(ty).unwrap();
    net.run(100);
    assert!(
        held.load(std::sync::atomic::Ordering::Relaxed),
        "first GET held"
    );
    // Through the receive queue, so T may take its plain-transit path.
    net.nodes[t]
        .rx_packed_queue_from_side(&first_frame, 0)
        .unwrap();
    net.run(500);
    // L asks again; the writer answers with its current value.
    net.nodes[l].request_managed_variable(ty).unwrap();
    net.run(2000);
    if std::env::var_os("SIM_DUMP").is_some() {
        net.dump(0, &[ty, sedsnet::config::DataType::ManagedVariableRequest]);
    }
    assert_eq!(
        *updates.lock().unwrap(),
        vec![vec![9u8, 9, 9, 9]],
        "late joiner"
    );
}

/// A fresh value passing a non-managing transit router ends the
/// pass-through grant there: a later replay of the old value is not passed
/// on to the joiner (no second copy).
#[test]
fn a_fresh_value_ends_the_pass_through_grant() {
    let Setup {
        mut net,
        w,
        t,
        ty,
        ep,
        first_frame,
    } = setup("FRESH");
    let (l, _updates) = join(&mut net, t, ty, ep, "MVS_FRESH_L");
    // L's GET never reaches W, so W never answers it.
    net.set_drop(Some(Arc::new(move |from, to, bytes, _now| {
        (from, to) == (t, w)
            && sedsnet::wire_format::peek_envelope(bytes)
                .is_ok_and(|env| env.ty == sedsnet::config::DataType::ManagedVariableRequest)
    })));
    net.nodes[l].request_managed_variable(ty).unwrap();
    net.run(100);
    let mark = net.sent.lock().unwrap().len();
    set_value(&mut net, w, ty, ep, "MVS_FRESH_WRITER", [1, 2, 3, 4]);
    // A replay of the first value (a genuine duplicate at T) after the fresh
    // one: not an answer any more.
    net.nodes[t].rx_packed_from_side(&first_frame, 0).unwrap();
    net.run(1000);
    if std::env::var_os("SIM_DUMP").is_some() {
        net.dump(0, &[ty, sedsnet::config::DataType::ManagedVariableRequest]);
    }
    let to_l = net.sent.lock().unwrap()[mark..]
        .iter()
        .filter(|(f, to, k)| (*f, *to, *k) == (t, l, ty))
        .count();
    assert_eq!(to_l, 1, "T sent L {to_l} copies after the fresh value");
}
