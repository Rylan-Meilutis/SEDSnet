//! Router-level packet FEC: repairs follow each block, a receiver rebuilds a
//! lost frame without a retransmission, and a side without FEC is unchanged.

use crate::config::{DataEndpoint, DataType};
use crate::fec::{FecParams, is_repair};
use crate::router::{Clock, EndpointHandler, Router, RouterConfig, RouterSideOptions};
use crate::{TelemetryResult, packet::Packet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct Link {
    sent: Mutex<Vec<Vec<u8>>>,
}

type Pair = (
    Arc<Router>,
    Arc<Router>,
    Arc<AtomicUsize>,
    Arc<Link>,
    Arc<AtomicU64>,
    usize,
);

fn pair(
    opts: RouterSideOptions,
    drop: impl Fn(usize, &[u8]) -> bool + Send + Sync + 'static,
) -> Pair {
    crate::tests::ensure_common_test_schema();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();
    let handler =
        EndpointHandler::new_packet_handler(DataEndpoint::named("SD_CARD"), move |_p: &Packet| {
            hits_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
    let now = Arc::new(AtomicU64::new(0));
    let clock = |now: &Arc<AtomicU64>| -> Box<dyn Clock + Send + Sync> {
        let now = now.clone();
        Box::new(move || now.load(Ordering::SeqCst))
    };
    let sender = Arc::new(Router::new_with_clock(
        RouterConfig::new(Vec::new()),
        clock(&now),
    ));
    let receiver = Arc::new(Router::new_with_clock(
        RouterConfig::new(vec![handler]),
        clock(&now),
    ));
    let rx_side = receiver.add_side_packed_with_options(
        "IN",
        |_b: &[u8]| Ok(()),
        RouterSideOptions::default(),
    );
    let link = Arc::new(Link {
        sent: Mutex::new(Vec::new()),
    });
    let (rx, link_c) = (receiver.clone(), link.clone());
    let count = AtomicUsize::new(0);
    let side = sender.add_side_packed_with_options(
        "OUT",
        move |bytes: &[u8]| -> TelemetryResult<()> {
            link_c.sent.lock().unwrap().push(bytes.to_vec());
            let n = count.fetch_add(1, Ordering::SeqCst);
            if !drop(n, bytes) {
                let _ = rx.rx_packed_from_side(bytes, rx_side);
            }
            Ok(())
        },
        opts,
    );
    (sender, receiver, hits, link, now, side)
}

fn send(sender: &Router, i: u32) {
    let pkt = Packet::from_f32_slice(
        DataType::named("GPS_DATA"),
        &[i as f32, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD")],
        u64::from(i),
    )
    .unwrap();
    sender.tx(pkt).unwrap();
}

#[test]
fn lost_frame_is_rebuilt_from_the_blocks_repair() {
    // The first block arms the receiver (it keeps frames once it has seen a
    // repair); then drop the second frame of the next block.
    let seen = Arc::new(AtomicUsize::new(0));
    let seen_c = seen.clone();
    let (sender, receiver, hits, link, _now, _) = pair(
        RouterSideOptions::default().with_fec(FecParams::new(4, 1, 50)),
        move |_n, b| !is_repair(b) && seen_c.fetch_add(1, Ordering::SeqCst) == 5,
    );
    for i in 0..8 {
        send(&sender, i);
    }
    let wire = link.sent.lock().unwrap().clone();
    assert_eq!(
        wire.iter().filter(|f| is_repair(f)).count(),
        2,
        "one repair per block"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 8, "every packet delivered");
    // The first (unarmed) block counts as unrecoverable.
    assert_eq!(receiver.fec_rx_stats(0).0, 1);
}

#[test]
fn partial_block_flushes_on_deadline() {
    let (sender, _receiver, _hits, link, now, _) = pair(
        RouterSideOptions::default().with_fec(FecParams::new(8, 1, 40)),
        |_n, _b| false,
    );
    send(&sender, 1);
    send(&sender, 2);
    sender.periodic_no_timesync(0).unwrap();
    assert!(!link.sent.lock().unwrap().iter().any(|f| is_repair(f)));
    now.store(60, Ordering::SeqCst);
    sender.periodic_no_timesync(0).unwrap();
    assert_eq!(
        link.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|f| is_repair(f))
            .count(),
        1
    );
}

#[test]
fn side_without_fec_sends_no_repairs() {
    let (sender, _r, hits, link, _now, _) = pair(RouterSideOptions::default(), |_n, _b| false);
    for i in 0..10 {
        send(&sender, i);
    }
    assert!(!link.sent.lock().unwrap().iter().any(|f| is_repair(f)));
    assert_eq!(hits.load(Ordering::SeqCst), 10);
}
