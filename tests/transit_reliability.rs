#![cfg(feature = "std")]
//! End-to-end reliable recovery across transit routers (multi-hop loss).
#[path = "support/sim_net.rs"]
mod sim_net;

use sedsnet::config::{
    DataEndpoint, DataType, RuntimeTuningConfig, register_data_type_with_description,
    register_endpoint_with_description, runtime_tuning_config, set_runtime_tuning_config,
};
use sedsnet::{MessageClass, MessageDataType, MessageElement, ReliableMode};
use sim_net::Net;
use std::sync::{Arc, Mutex, MutexGuard};

/// Runtime tuning is process wide: one scenario at a time.
static SERIAL: Mutex<()> = Mutex::new(());

struct Tuned {
    saved: RuntimeTuningConfig,
    _serial: MutexGuard<'static, ()>,
}

impl Drop for Tuned {
    fn drop(&mut self) {
        set_runtime_tuning_config(self.saved).unwrap();
    }
}

fn tuned(retransmit_ms: u32, max_retries: u32) -> Tuned {
    let serial = SERIAL.lock().unwrap_or_else(|poison| poison.into_inner());
    let saved = runtime_tuning_config();
    let mut tuning = saved;
    tuning.reliable_retransmit_ms = retransmit_ms;
    tuning.reliable_max_retries = max_retries;
    set_runtime_tuning_config(tuning).unwrap();
    Tuned {
        saved,
        _serial: serial,
    }
}

fn schema(name: &str, mode: ReliableMode) -> (DataType, DataEndpoint, DataEndpoint) {
    let sink = register_endpoint_with_description(&format!("{name}_SINK"), "", false).unwrap();
    let other = register_endpoint_with_description(&format!("{name}_OTHER"), "", false).unwrap();
    let ty = register_data_type_with_description(
        name,
        "",
        MessageElement::Static(1, MessageDataType::UInt32, MessageClass::Data),
        &[sink],
        mode,
        100,
    )
    .unwrap();
    (ty, sink, other)
}

fn u32s(payloads: Vec<Vec<u8>>) -> Vec<u32> {
    payloads
        .into_iter()
        .map(|p| u32::from_le_bytes(p[..4].try_into().unwrap()))
        .collect()
}

/// A - R1 - R2 - B over plain (not hop-reliable) links.
fn chain4(ty_name: &str, mode: ReliableMode) -> (Net, DataType) {
    let (ty, sink, other) = schema(ty_name, mode);
    let mut net = Net::new();
    let a = net.router("A", &[sink]);
    let r1 = net.router("R1", &[]);
    let r2 = net.router("R2", &[]);
    let b = net.router("B", &[other]);
    net.link(a, r1, false);
    net.link(r1, r2, false);
    net.link(r2, b, false);
    for _ in 0..4 {
        net.announce_all(500);
    }
    (net, ty)
}

/// The receipt of B's first frame is lost between R1 and R2 (after R1
/// forwarded it) for longer than four retry intervals. B's retries reach R1
/// through R2, and R1, which forwarded the receipt, answers each from its
/// receipt cache, once per retry interval. Before 11.0.1 R1 answered at most
/// four retries; with all four answers lost, B's later retries were neither
/// answered nor forwarded, so the frame was exhausted after the retry limit
/// and the ordered stream lost it.
#[test]
fn receipt_lost_behind_a_transit_router_recovers() {
    let _tuning = tuned(100, 60);
    for mode in [ReliableMode::Ordered, ReliableMode::Unordered] {
        let (mut net, ty) = chain4(&format!("TRANSIT_RECEIPT_{mode:?}"), mode);
        let heal = net.now.load(std::sync::atomic::Ordering::Relaxed) + 2000;
        net.set_drop(Some(Arc::new(move |from, to, bytes, now| {
            from == 1
                && to == 2
                && now < heal
                && sedsnet::wire_format::peek_envelope(bytes)
                    .is_ok_and(|env| env.ty == DataType::ReliableAck)
        })));
        net.nodes[3].log(ty, &[1u32]).unwrap();
        net.run(6000);
        net.nodes[3].log(ty, &[2u32]).unwrap();
        net.run(4000);
        if std::env::var_os("SIM_DUMP").is_some() {
            net.dump(0, &[ty, DataType::ReliableAck]);
            eprintln!("errors {:?}", net.errors);
        }
        assert_eq!(u32s(net.got(0, ty)), vec![1, 2], "{mode:?}: A's deliveries");
        assert_eq!(net.pending(3), 0, "{mode:?}: B still has pending sends");
        // Only B's own retries crossed R2: it forwards no copy B did not send.
        let sent = net.sent.lock().unwrap();
        let from_b = sent
            .iter()
            .filter(|(f, t, k)| (*f, *t, *k) == (3, 2, ty))
            .count();
        let from_r2 = sent
            .iter()
            .filter(|(f, t, k)| (*f, *t, *k) == (2, 1, ty))
            .count();
        assert!(
            from_r2 <= from_b,
            "{mode:?}: R2 sent {from_r2} copies, B sent {from_b}"
        );
        assert!(from_b < 60, "{mode:?}: B retried {from_b} times");
    }
}

/// The data frame itself is lost beyond a transit router (R1 -> A) for a
/// while: B's retries must reach A through R2 and R1.
#[test]
fn data_lost_beyond_a_transit_router_recovers() {
    let _tuning = tuned(100, 60);
    let (mut net, ty) = chain4("TRANSIT_DATA_LOSS", ReliableMode::Ordered);
    let heal = net.now.load(std::sync::atomic::Ordering::Relaxed) + 1500;
    net.set_drop(Some(Arc::new(move |from, to, bytes, now| {
        from == 1
            && to == 0
            && now < heal
            && sedsnet::wire_format::peek_envelope(bytes).is_ok_and(|env| env.ty == ty)
    })));
    net.nodes[3].log(ty, &[7u32]).unwrap();
    net.run(5000);
    net.nodes[3].log(ty, &[8u32]).unwrap();
    net.run(3000);
    assert_eq!(u32s(net.got(0, ty)), vec![7, 8]);
    assert_eq!(net.pending(3), 0);
}

/// Without loss a transit router forwards each reliable frame exactly once:
/// the retry forwarding adds no traffic when the receipt comes back.
#[test]
fn transit_router_forwards_once_without_loss() {
    let _tuning = tuned(100, 60);
    let (mut net, ty) = chain4("TRANSIT_NO_LOSS", ReliableMode::Ordered);
    for i in 0..5u32 {
        net.nodes[3].log(ty, &[i]).unwrap();
        net.run(50);
    }
    net.run(2000);
    assert_eq!(u32s(net.got(0, ty)), vec![0, 1, 2, 3, 4]);
    let sent = net.sent.lock().unwrap();
    for (from, to) in [(3, 2), (2, 1), (1, 0)] {
        let n = sent
            .iter()
            .filter(|(f, t, k)| (*f, *t, *k) == (from, to, ty))
            .count();
        assert_eq!(n, 5, "{from}->{to} carried {n} copies");
    }
}
