use super::*;
use crate::discovery::{TopologyBoardNode, build_discovery_topology};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
struct Fixture {
    router: Router,
    side: usize,
    ty: DataType,
    ep: DataEndpoint,
    now: Arc<AtomicU64>,
    mode: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
    frames: Arc<Mutex<Vec<Arc<[u8]>>>>,
}
// A bounded shared catalog avoids growing global schema accounting per test case.
fn schema(large: bool) -> (DataEndpoint, DataType) {
    static SMALL: std::sync::OnceLock<(DataEndpoint, DataType)> = std::sync::OnceLock::new();
    static LARGE: std::sync::OnceLock<(DataEndpoint, DataType)> = std::sync::OnceLock::new();
    *if large { &LARGE } else { &SMALL }.get_or_init(|| {
        let ep = crate::config::register_endpoint("RETRY_NATIVE", false).unwrap();
        let ty = crate::config::register_data_type(
            if large {
                "RETRY_NATIVE_LARGE"
            } else {
                "RETRY_NATIVE_BYTE"
            },
            MessageElement::Static(
                if large { 512 } else { 1 },
                crate::MessageDataType::UInt8,
                crate::MessageClass::Data,
            ),
            &[ep],
            crate::ReliableMode::Ordered,
            255,
        )
        .unwrap();
        (ep, ty)
    })
}
fn setup(name: &str) -> Fixture {
    setup_element(
        name,
        MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
    )
}
fn setup_element(_name: &str, element: MessageElement) -> Fixture {
    let (ep, ty) = schema(matches!(element, MessageElement::Static(512, _, _)));
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let router = Router::new_with_clock(
        RouterConfig::new([]).with_sender("GS"),
        Box::new(move || clock.load(Ordering::SeqCst)),
    );
    let mode = Arc::new(AtomicUsize::new(1));
    let behavior = mode.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let output = frames.clone();
    let side = router.add_side_packed_with_options(
        "radio",
        move |raw| {
            if wire_format::peek_frame_info(raw).is_ok_and(|f| f.envelope.ty == ty && !f.ack_only())
            {
                seen.fetch_add(1, Ordering::SeqCst);
                if behavior.load(Ordering::SeqCst) == 0 {
                    return Err(TelemetryError::Io("side tx busy"));
                }
                if behavior.load(Ordering::SeqCst) == 1 {
                    output.lock().unwrap().push(Arc::from(raw));
                }
            }
            Ok(())
        },
        RouterSideOptions {
            reliable_enabled: false,
            header_template_enabled: false,
            ..Default::default()
        },
    );
    let topology = build_discovery_topology(
        "FC",
        0,
        &[TopologyBoardNode {
            sender_id: "FC".into(),
            reachable_endpoints: vec![ep],
            reachable_timesync_sources: vec![],
            connections: vec!["GS".into()],
        }],
    )
    .unwrap();
    router.rx_from_side(&topology, side).unwrap();
    router.clear_tx_queue();
    Fixture {
        router,
        side,
        ty,
        ep,
        now,
        mode,
        calls,
        frames,
    }
}
fn publish(f: &Fixture) {
    f.router
        .tx(Packet::new(f.ty, &[f.ep], "GS", 1, Arc::from([1u8])).unwrap())
        .unwrap();
    assert_eq!(f.router.state.lock().end_to_end_reliable_tx.len(), 1);
}
fn owned_count(f: &Fixture) -> usize {
    f.router.state.lock().transmit_queue.iter().filter(|q|matches!(&q.item,RouterTxItem::ToSide{data,..} if Router::item_data_type(data).ok()==Some(f.ty))).count()
}

#[path = "retry_backpressure_native/completion_tracker.rs"]
mod completion_tracker;
#[path = "retry_backpressure_native/owner_retries.rs"]
mod owner_retries;
