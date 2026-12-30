//! SEDSnet takes urgency and batching behaviour from declarations only
//! (scheduling class, schema priority, reliability, message class), never
//! from a type's name. Its own process, so it can register types named like
//! an application's safety types without meeting other tests' definitions.
#![cfg(all(feature = "std", feature = "batch-delta"))]

use sedsnet::config::DataType;
use sedsnet::config::{
    RuntimeTuningConfig, register_data_type, register_endpoint, runtime_tuning_config,
    set_runtime_tuning_config,
};
use sedsnet::packet::Packet;
use sedsnet::router::{EndpointHandler, Router, RouterConfig, RouterSideId, RouterSideOptions};
use sedsnet::{MessageClass, MessageDataType, MessageElement, ReliableMode};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

type Wire = Arc<Mutex<VecDeque<Vec<u8>>>>;

struct Node {
    router: Router,
    side: RouterSideId,
    out: Wire,
    seen: Arc<Mutex<Vec<u32>>>,
}

fn node(
    name: &str,
    clock: &Arc<AtomicU64>,
    endpoint: Option<sedsnet::config::DataEndpoint>,
) -> Node {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let handlers = endpoint.map_or_else(Vec::new, |ep| {
        vec![EndpointHandler::new_packet_handler(
            ep,
            move |pkt: &Packet| {
                s.lock().unwrap().push(pkt.data_type().as_u32());
                Ok(())
            },
        )]
    });
    let c = clock.clone();
    let router = Router::new_with_clock(
        RouterConfig::new(handlers).with_sender(name),
        Box::new(move || c.load(Ordering::Relaxed)),
    );
    let out: Wire = Arc::new(Mutex::new(VecDeque::new()));
    let o = out.clone();
    let mut opts = RouterSideOptions::default().with_point_to_point();
    opts.max_frame_bytes = 192;
    let side = router.add_side_packed_with_options(
        "link",
        move |frame| {
            o.lock().unwrap().push_back(frame.to_vec());
            Ok(())
        },
        opts,
    );
    Node {
        router,
        side,
        out,
        seen,
    }
}

fn pump(a: &Node, b: &Node) {
    for _ in 0..64 {
        let mut moved = false;
        for (from, to) in [(a, b), (b, a)] {
            let frames: Vec<Vec<u8>> = from.out.lock().unwrap().drain(..).collect();
            for f in frames {
                moved = true;
                let _ = to.router.rx_packed_from_side(&f, to.side);
            }
        }
        a.router.process_all_queues().unwrap();
        b.router.process_all_queues().unwrap();
        if !moved && a.out.lock().unwrap().is_empty() && b.out.lock().unwrap().is_empty() {
            return;
        }
    }
}

fn plain(name: &str, ep: sedsnet::config::DataEndpoint, priority: u8) -> DataType {
    register_data_type(
        name,
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        priority,
    )
    .unwrap()
}

/// Types named `ABORT`, `COMMAND` and `*_COMMAND` but declared as ordinary
/// unreliable data wait in a delta batch like any other data; a type the
/// application declared urgent never waits.
#[test]
fn names_never_exempt_a_type_from_batching_only_declarations_do() {
    set_runtime_tuning_config(RuntimeTuningConfig {
        batch_max_delay_ms: 50,
        ..runtime_tuning_config()
    })
    .unwrap();
    let ep = register_endpoint("NAME_RULES_SINK", false).unwrap();
    let named = [
        plain("ABORT", ep, 0),
        plain("COMMAND", ep, 0),
        plain("VALVE_COMMAND", ep, 10),
        plain("FLIGHT_COMMAND", ep, 10),
        plain("ACTUATOR_COMMAND", ep, 10),
    ];
    let urgent = plain("NAME_RULES_EMERGENCY_STOP", ep, 0);
    assert!(sedsnet::set_type_scheduling_class(urgent, -1));

    let clock = Arc::new(AtomicU64::new(1_000));
    let a = node("NAME_RULES_A", &clock, None);
    let b = node("NAME_RULES_B", &clock, Some(ep));
    for _ in 0..3 {
        a.router.announce_discovery().unwrap();
        b.router.announce_discovery().unwrap();
        pump(&a, &b);
        clock.fetch_add(100, Ordering::Relaxed);
        a.router.flush_side_batches();
        b.router.flush_side_batches();
        pump(&a, &b);
    }
    b.seen.lock().unwrap().clear();

    let t0 = clock.load(Ordering::Relaxed);
    for (i, ty) in named.iter().enumerate() {
        a.router.log_queue_ts(*ty, t0 + i as u64, &[1u8]).unwrap();
    }
    pump(&a, &b);
    assert_eq!(
        a.router.side_batch_pending(a.side),
        named.len(),
        "every name-only type waits in the batch"
    );
    assert!(b.seen.lock().unwrap().is_empty());

    a.router.log_queue_ts(urgent, t0 + 10, &[1u8]).unwrap();
    pump(&a, &b);
    assert_eq!(
        *b.seen.lock().unwrap(),
        vec![urgent.as_u32()],
        "the declared-urgent type goes out at once"
    );
    assert_eq!(a.router.side_batch_pending(a.side), named.len());

    clock.fetch_add(100, Ordering::Relaxed);
    pump(&a, &b);
    assert_eq!(a.router.side_batch_pending(a.side), 0);
    let mut got = b.seen.lock().unwrap().clone();
    got.sort_unstable();
    let mut want: Vec<u32> = named.iter().map(|t| t.as_u32()).collect();
    want.push(urgent.as_u32());
    want.sort_unstable();
    assert_eq!(
        got, want,
        "the batch delivers the name-only types after its delay"
    );
    assert!(sedsnet::set_type_scheduling_class(urgent, 0));
}
