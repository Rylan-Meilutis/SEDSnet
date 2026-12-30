#![cfg(not(feature = "std"))]
//! A node that does not advertise zstd decoding but receives a compressed
//! payload (a sender on a shared bus that has not heard it yet, or a lost
//! announcement) announces itself at its next discovery poll, at most once
//! per `UNADVERTISED_ZSTD_ANNOUNCE_MS`, so senders learn it and send plain
//! payloads. A node that advertises decoding announces nothing extra.
use sedsnet::config::{
    DataType, register_data_type_with_description, register_endpoint_with_description,
};
use sedsnet::packet::Packet;
use sedsnet::router::{EndpointHandler, Router, RouterConfig, RouterSideOptions};
use sedsnet::routing_config::{
    UNADVERTISED_ZSTD_ANNOUNCE_MS, set_zstd_decode_capable, zstd_decode_capable,
};
use sedsnet::wire_format::{pack_packet, unpack_packet};
use sedsnet::{MessageClass, MessageDataType, MessageElement, ReliableMode};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

// Single threaded harness; boards supply recursive RTOS locks.
#[unsafe(no_mangle)]
pub extern "C" fn telemetry_lock() {}
#[unsafe(no_mangle)]
pub extern "C" fn telemetry_unlock() {}

fn discovery_frames(out: &Mutex<Vec<Vec<u8>>>) -> usize {
    out.lock()
        .unwrap()
        .drain(..)
        .filter(|f| {
            unpack_packet(f).is_ok_and(|p| {
                matches!(
                    p.data_type(),
                    DataType::DiscoveryAddress | DataType::DiscoveryAnnounce
                )
            })
        })
        .count()
}

/// A service pass: a discovery poll queues its announcement, the next pass
/// sends it.
fn poll(node: &Router) {
    node.process_all_queues().unwrap();
    node.process_all_queues().unwrap();
}

#[test]
fn unadvertised_zstd_draws_one_announcement_per_interval() {
    assert!(
        !zstd_decode_capable(),
        "embedded builds start without a decoder"
    );
    // With the zstd workspace, a board reserves only what it declares: an
    // encoder (to build the test's compressed frames) and no decoder, like a
    // board that cannot decode. Without it, zstd's one-shot calls decode.
    #[cfg(feature = "zstd-workspace")]
    sedsnet::zstd_codec::init_zstd_workspace(&sedsnet::zstd_codec::ZstdWorkspaceConfig {
        decode: false,
        encode: true,
        window_log: 11,
        ..Default::default()
    })
    .unwrap();
    assert!(!zstd_decode_capable());
    let decodes = usize::from(!cfg!(feature = "zstd-workspace"));
    let ep = register_endpoint_with_description("UNADVERTISED_ZSTD_SINK", "", false).unwrap();
    let ty = register_data_type_with_description(
        "UNADVERTISED_ZSTD_VALUE",
        "",
        MessageElement::Dynamic(MessageDataType::Binary, MessageClass::Data),
        &[ep],
        ReliableMode::None,
        10,
    )
    .unwrap();
    let delivered = Arc::new(AtomicUsize::new(0));
    let d = delivered.clone();
    let now = Arc::new(AtomicU64::new(1_000));
    let clock = now.clone();
    let node = Router::new_with_clock(
        RouterConfig::new([EndpointHandler::new_packet_handler(ep, move |_| {
            d.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })])
        .with_sender("UNADVERTISED_ZSTD_NODE"),
        Box::new(move || clock.load(Ordering::Relaxed)),
    );
    let out = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let o = out.clone();
    let side = node.add_side_packed_with_options(
        "bus",
        move |frame| {
            o.lock().unwrap().push(frame.to_vec());
            Ok(())
        },
        RouterSideOptions::default(),
    );
    // Start-up announcements, then a quiet baseline at the same instant.
    for _ in 0..4 {
        poll(&node);
    }
    out.lock().unwrap().clear();
    poll(&node);
    assert_eq!(discovery_frames(&out), 0, "baseline: nothing is due");

    let compressed = |ts: u64| {
        let frame = pack_packet(
            &Packet::new(
                ty,
                &[ep],
                "UNADVERTISED_ZSTD_PEER",
                ts,
                Arc::<[u8]>::from(vec![0u8; 600]),
            )
            .unwrap(),
        );
        assert!(frame.len() < 300, "the payload went out compressed");
        frame
    };
    // Refused (decoding fails) where the node has no decoder.
    let _ = node.rx_packed_from_side(&compressed(1), side);
    poll(&node);
    assert_eq!(
        delivered.load(Ordering::Relaxed),
        decodes,
        "still decoded when possible"
    );
    assert!(discovery_frames(&out) > 0, "announced at the next poll");

    // Within the interval: no second announcement, the next one waits.
    // Refused (decoding fails) where the node has no decoder.
    let _ = node.rx_packed_from_side(&compressed(2), side);
    poll(&node);
    assert_eq!(discovery_frames(&out), 0, "at most one per interval");
    now.fetch_add(u64::from(UNADVERTISED_ZSTD_ANNOUNCE_MS), Ordering::Relaxed);
    poll(&node);
    assert!(
        discovery_frames(&out) > 0,
        "the pending one goes out after the interval"
    );
    poll(&node);
    out.lock().unwrap().clear();

    // A node that advertises decoding announces nothing extra.
    set_zstd_decode_capable(true);
    now.fetch_add(u64::from(UNADVERTISED_ZSTD_ANNOUNCE_MS), Ordering::Relaxed);
    poll(&node);
    out.lock().unwrap().clear();
    // Refused (decoding fails) where the node has no decoder.
    let _ = node.rx_packed_from_side(&compressed(3), side);
    poll(&node);
    set_zstd_decode_capable(false);
    assert_eq!(delivered.load(Ordering::Relaxed), 3 * decodes);
    assert_eq!(discovery_frames(&out), 0, "advertised: no announcement");
}
