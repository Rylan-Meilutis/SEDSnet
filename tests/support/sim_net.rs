//! A small deterministic network of routers on a virtual clock: point-to-point
//! links, one tick per 10 ms, frames delivered on the next tick and an
//! optional drop rule per link direction. Integration tests use it to replay
//! multi-hop loss scenarios.
#![allow(dead_code)]

use sedsnet::config::{DataEndpoint, DataType};
use sedsnet::router::{EndpointHandler, Router, RouterConfig, RouterSideId, RouterSideOptions};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// (from node, to node, frame bytes, now ms) -> drop the frame?
pub type DropRule = dyn Fn(usize, usize, &[u8], u64) -> bool + Send + Sync;

struct Wire {
    to: usize,
    side: RouterSideId,
    bytes: Vec<u8>,
}

/// Deliveries to a node's handlers: (type, payload, sender).
pub type Inbox = Arc<Mutex<Vec<(DataType, Vec<u8>, String)>>>;

pub struct Net {
    pub now: Arc<AtomicU64>,
    pub nodes: Vec<Router>,
    pub names: Vec<String>,
    pub inbox: Vec<Inbox>,
    /// Errors `periodic` returned per node (e.g. exhausted reliable sends).
    pub errors: Vec<Vec<String>>,
    side_count: Vec<usize>,
    in_flight: Arc<Mutex<Vec<Wire>>>,
    drop: Arc<Mutex<Option<Arc<DropRule>>>>,
    /// Frames each node transmitted: (from, to, type).
    pub sent: Arc<Mutex<Vec<(usize, usize, DataType)>>>,
    /// Every transmitted frame: (ms, from, to, bytes), for diagnostics.
    pub wire: Arc<Mutex<Vec<WireLog>>>,
}

/// One transmitted frame: (ms, from, to, bytes).
pub type WireLog = (u64, usize, usize, Vec<u8>);

impl Net {
    pub fn new() -> Self {
        Self {
            now: Arc::new(AtomicU64::new(0)),
            nodes: Vec::new(),
            names: Vec::new(),
            inbox: Vec::new(),
            errors: Vec::new(),
            side_count: Vec::new(),
            in_flight: Arc::new(Mutex::new(Vec::new())),
            drop: Arc::new(Mutex::new(None)),
            sent: Arc::new(Mutex::new(Vec::new())),
            wire: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Add a router named `name` whose handlers serve `endpoints`.
    pub fn router(&mut self, name: &str, endpoints: &[DataEndpoint]) -> usize {
        self.router_with(name, endpoints, |cfg| cfg)
    }

    /// `router` with extra configuration (addresses, options).
    pub fn router_with(
        &mut self,
        name: &str,
        endpoints: &[DataEndpoint],
        configure: impl FnOnce(RouterConfig) -> RouterConfig,
    ) -> usize {
        let inbox: Inbox = Arc::new(Mutex::new(Vec::new()));
        let handlers = endpoints
            .iter()
            .map(|&ep| {
                let inbox = inbox.clone();
                EndpointHandler::new_packet_handler(ep, move |pkt| {
                    inbox.lock().unwrap().push((
                        pkt.data_type(),
                        pkt.payload().to_vec(),
                        pkt.sender().to_string(),
                    ));
                    Ok(())
                })
            })
            .collect::<Vec<_>>();
        let tick = self.now.clone();
        let router = Router::new_with_clock(
            configure(RouterConfig::new(handlers).with_sender(name)),
            Box::new(move || tick.load(Ordering::Relaxed)),
        );
        self.nodes.push(router);
        self.names.push(name.to_string());
        self.inbox.push(inbox);
        self.errors.push(Vec::new());
        self.side_count.push(0);
        self.nodes.len() - 1
    }

    fn side(
        &self,
        from: usize,
        to: usize,
        to_side: RouterSideId,
        hop_reliable: bool,
    ) -> RouterSideId {
        let queue = self.in_flight.clone();
        let drop = self.drop.clone();
        let tick = self.now.clone();
        let sent = self.sent.clone();
        let wire = self.wire.clone();
        self.nodes[from].add_side_packed_with_options(
            format!("to-{to}"),
            move |bytes| {
                if let Ok(env) = sedsnet::wire_format::peek_envelope(bytes) {
                    sent.lock().unwrap().push((from, to, env.ty));
                }
                wire.lock()
                    .unwrap()
                    .push((tick.load(Ordering::Relaxed), from, to, bytes.to_vec()));
                let rule = drop.lock().unwrap().clone();
                if rule.is_some_and(|rule| rule(from, to, bytes, tick.load(Ordering::Relaxed))) {
                    return Ok(());
                }
                queue.lock().unwrap().push(Wire {
                    to,
                    side: to_side,
                    bytes: bytes.to_vec(),
                });
                Ok(())
            },
            RouterSideOptions {
                reliable_enabled: hop_reliable,
                ..Default::default()
            },
        )
    }

    /// Connect `a` and `b` with a point-to-point link. Side IDs are assigned
    /// in order, so each node's sides are numbered by the links it joins.
    pub fn link(&mut self, a: usize, b: usize, hop_reliable: bool) {
        let (a_side, b_side) = (self.side_count[a], self.side_count[b]);
        self.side_count[a] += 1;
        self.side_count[b] += 1;
        let got_a = self.side(a, b, b_side, hop_reliable);
        let got_b = self.side(b, a, a_side, hop_reliable);
        assert_eq!(
            (got_a, got_b),
            (a_side, b_side),
            "side ids follow link order"
        );
    }

    pub fn set_drop(&self, rule: Option<Arc<DropRule>>) {
        *self.drop.lock().unwrap() = rule;
    }

    /// Advance virtual time by `ms` in 10 ms ticks.
    pub fn run(&mut self, ms: u64) {
        let end = self.now.load(Ordering::Relaxed) + ms;
        while self.now.load(Ordering::Relaxed) < end {
            self.now.fetch_add(10, Ordering::Relaxed);
            for _ in 0..64 {
                let due: Vec<Wire> = std::mem::take(&mut *self.in_flight.lock().unwrap());
                if due.is_empty() {
                    break;
                }
                for wire in due {
                    let _ = self.nodes[wire.to].rx_packed_from_side(&wire.bytes, wire.side);
                }
                for node in &self.nodes {
                    let _ = node.process_all_queues_with_timeout(0);
                }
            }
            for (index, node) in self.nodes.iter().enumerate() {
                if let Err(error) = node.periodic(0) {
                    self.errors[index].push(format!("{error:?}"));
                }
            }
        }
    }

    pub fn announce_all(&mut self, ms: u64) {
        for node in &self.nodes {
            node.announce_discovery().unwrap();
        }
        self.run(ms);
    }

    /// Payloads of type `ty` delivered to node `n`, in delivery order.
    pub fn got(&self, n: usize, ty: DataType) -> Vec<Vec<u8>> {
        self.inbox[n]
            .lock()
            .unwrap()
            .iter()
            .filter(|(t, _, _)| *t == ty)
            .map(|(_, p, _)| p.clone())
            .collect()
    }

    /// Print the frames of the given types sent since `from_ms` (diagnostics).
    pub fn dump(&self, from_ms: u64, types: &[DataType]) {
        for (at, from, to, bytes) in self.wire.lock().unwrap().iter() {
            if *at < from_ms {
                continue;
            }
            if let Ok(env) = sedsnet::wire_format::peek_envelope(bytes)
                && types.contains(&env.ty)
            {
                eprintln!(
                    "{at:>6} {}->{} {} targets={} len={}",
                    self.names[*from],
                    self.names[*to],
                    env.ty.as_str(),
                    env.target_senders.len(),
                    bytes.len()
                );
            }
        }
    }

    pub fn pending(&self, n: usize) -> usize {
        self.nodes[n].export_reliable_pending_stats().len()
    }
}
