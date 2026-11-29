use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn local(inside: &Arc<AtomicBool>) -> Router {
    // Nextest starts each test with a fresh process. Establish the ordinary
    // P2P schema before budget baselines or try-only registry inspection.
    let _ = crate::message_meta(DataType::P2pMessage);
    let observed = inside.clone();
    let router = Router::new_with_clock(
        RouterConfig::new([])
            .with_sender("LOCAL")
            .with_static_address(11),
        Box::new(move || {
            assert!(
                !observed.load(Ordering::SeqCst),
                "clock under admission guard"
            );
            10000
        }),
    );
    router.clear_queues();
    router
}
type P2pSnapshot = (u64, u32, Vec<(u32, u32, u32)>, usize, usize, usize);
fn snapshot(router: &Router) -> P2pSnapshot {
    let st = router.state.lock();
    let s = st.local_services.as_ref().unwrap();
    (
        st.p2p_revision,
        s.next_p2p_stream_id,
        s.p2p_stream_sessions
            .iter()
            .map(|(id, s)| (*id, s.next_sequence, s.peer_stream_id))
            .collect(),
        st.transmit_queue.len(),
        st.received_queue.len(),
        st.shared_queue_bytes_used(),
    )
}
fn bytes(plan: &PreparedP2p<'_>) -> Vec<Vec<u8>> {
    plan.frames
        .iter()
        .flatten()
        .map(|item| match item {
            RouterItem::Packed(bytes) => bytes.as_ref().to_vec(),
            _ => panic!("frozen packed frames required"),
        })
        .collect()
}

mod controls;
mod lifecycle;

struct Pair {
    a: Router,
    b: Router,
    ab: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    ba: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    aside: usize,
    bside: usize,
}
impl Pair {
    fn new() -> Self {
        let a = Router::new_with_clock(
            RouterConfig::new([])
                .with_sender("A")
                .with_static_address(21),
            Box::new(|| 10000),
        );
        let b = Router::new_with_clock(
            RouterConfig::new([])
                .with_sender("B")
                .with_static_address(22),
            Box::new(|| 10000),
        );
        let ab = Arc::new(std::sync::Mutex::new(Vec::new()));
        let ba = Arc::new(std::sync::Mutex::new(Vec::new()));
        let send = ab.clone();
        let aside = a.add_side_packed("ab", move |bytes| {
            send.lock().unwrap().push(bytes.to_vec());
            Ok(())
        });
        let send = ba.clone();
        let bside = b.add_side_packed("ba", move |bytes| {
            send.lock().unwrap().push(bytes.to_vec());
            Ok(())
        });
        let pair = Self {
            a,
            b,
            ab,
            ba,
            aside,
            bside,
        };
        pair.a.announce_discovery().unwrap();
        pair.b.announce_discovery().unwrap();
        pair.pump();
        pair.a.clear_queues();
        pair.b.clear_queues();
        pair
    }
    fn pump(&self) {
        for _ in 0..20 {
            self.a.process_all_queues_with_timeout(0).unwrap();
            self.b.process_all_queues_with_timeout(0).unwrap();
            for wire in std::mem::take(&mut *self.ab.lock().unwrap()) {
                self.b.rx_packed_from_side(&wire, self.bside).unwrap();
            }
            for wire in std::mem::take(&mut *self.ba.lock().unwrap()) {
                self.a.rx_packed_from_side(&wire, self.aside).unwrap();
            }
        }
    }
}
