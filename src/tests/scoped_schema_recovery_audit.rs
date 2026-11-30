//! Regression coverage for bounded, peer-scoped missing-catalog recovery.
use super::*;
use core::sync::atomic::{AtomicU64, Ordering};

fn capture_node(
    name: &str,
    clock: Arc<AtomicU64>,
) -> (Router, RouterSideId, Arc<RouterMutex<Vec<Packet>>>) {
    let node = Router::new_with_clock(
        RouterConfig::new([]).with_sender(name),
        Box::new(move || clock.load(Ordering::Relaxed)),
    );
    let sent = Arc::new(RouterMutex::new(Vec::new()));
    let capture = sent.clone();
    let side = node.add_side_packet("shared-medium", move |packet| {
        capture.lock().push(packet.clone());
        Ok(())
    });
    (node, side, sent)
}
fn peers(node: &Router, side: RouterSideId) -> serde_json::Value {
    let st = node.state.lock();
    serde_json::Value::Array(st.discovery_routes[&side].announcers.iter().map(|(name,p)| serde_json::json!({"name":name,"has_schema":p.has_schema,"full_topology":p.has_full_topology,"last_seen_ms":p.last_seen_ms})).collect())
}

fn seed_missing(node: &Router, side: RouterSideId, addresses: &[u32], now: u64) {
    let mut st = node.state.lock();
    for (i, address) in addresses.iter().enumerate() {
        st.discovery_routes
            .entry(side)
            .or_default()
            .announcers
            .insert(
                format!("PEER_{i}"),
                Box::new(DiscoverySenderState {
                    advertised_address: Some(*address),
                    has_full_topology: true,
                    last_seen_ms: now,
                    ..DiscoverySenderState::default()
                }),
            );
    }
    st.discovery_side_throttle
        .entry(side)
        .or_default()
        .next_schema_request_ms = now;
}

fn scope_addresses(bytes: &[u8]) -> Vec<u32> {
    (0..bytes.len() / 4)
        .map(|i| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap()))
        .collect()
}

#[path = "scoped_schema_recovery_audit/recovery_transport.rs"]
mod recovery_transport;
#[path = "scoped_schema_recovery_audit/scoped_queries.rs"]
mod scoped_queries;
