use crate as sedsnet;
use sedsnet::config::{DataEndpoint, DataType};
use sedsnet::router::{
    NetworkVariablePermissions, Router, RouterConfig, RouterSideId, RouterSideOptions,
};
use sedsnet::{MessageClass, MessageDataType, MessageElement, ReliableMode};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
type Wire = Arc<Mutex<Vec<Vec<u8>>>>;
struct Link {
    from: usize,
    to: usize,
    side: RouterSideId,
    wire: Wire,
    blocked: Arc<AtomicBool>,
}
struct Fixture {
    routers: Vec<Arc<Router>>,
    links: Vec<Link>,
    clock: Arc<AtomicU64>,
    rejected: Arc<AtomicBool>,
    callbacks: Arc<AtomicU64>,
    ty: DataType,
    ep: DataEndpoint,
    name: &'static str,
    errors: u32,
    frames: Vec<(usize, usize, Vec<u8>)>,
    observer_callbacks: Vec<Arc<AtomicU64>>,
    endpoint_reject: Arc<AtomicBool>,
}
fn describe(ty: DataType, case: &str, event: &str, at: u64, from: usize, to: usize, bytes: &[u8]) {
    if let Ok(info) = sedsnet::wire_format::peek_frame_info(bytes)
        && (info.envelope.ty == ty || info.envelope.ty == DataType::ManagedVariableRequest)
    {
        let p = sedsnet::wire_format::unpack_packet(bytes).unwrap();
        println!(
            "{{\"case\":\"{case}\",\"event\":\"{event}\",\"clock\":{at},\"from\":{from},\"to\":{to},\"type\":{},\"sender\":\"{}\",\"packet_id\":{},\"timestamp\":{},\"endpoints\":{:?},\"targets\":{:?},\"payload\":{:?},\"reliable\":\"{:?}\"}}",
            p.data_type().as_u32(),
            p.sender(),
            p.packet_id(),
            p.timestamp(),
            info.envelope
                .endpoints
                .iter()
                .map(|x| x.as_u32())
                .collect::<Vec<_>>(),
            info.envelope.target_senders,
            p.payload(),
            info.reliable
        );
    }
}
impl Fixture {
    fn new(
        name: &'static str,
        edges: &[(usize, usize)],
        reject_initial: bool,
        ty: DataType,
        ep: DataEndpoint,
    ) -> Self {
        Self::new_with_endpoint_failure(name, edges, reject_initial, ty, ep, false)
    }

    fn new_with_endpoint_failure(
        name: &'static str,
        edges: &[(usize, usize)],
        reject_initial: bool,
        ty: DataType,
        ep: DataEndpoint,
        endpoint_failure: bool,
    ) -> Self {
        let clock = Arc::new(AtomicU64::new(0));
        let endpoint_reject = Arc::new(AtomicBool::new(endpoint_failure));
        let routers: Vec<_> = (0..(edges.iter().flat_map(|(a, b)| [*a, *b]).max().unwrap() + 1))
            .map(|i| {
                let c = clock.clone();
                Arc::new(Router::new_with_clock(
                    RouterConfig::new(if endpoint_failure && i == 1 {
                        let reject = endpoint_reject.clone();
                        vec![super::EndpointHandler::new_packet_handler(ep, move |_| {
                            if reject.load(Ordering::Relaxed) {
                                Err(sedsnet::TelemetryError::Io("endpoint refused"))
                            } else {
                                Ok(())
                            }
                        })]
                    } else {
                        vec![]
                    })
                    .with_sender(if i == 0 {
                        "writer".to_owned()
                    } else {
                        format!("refresh-node-{i}")
                    }),
                    Box::new(move || c.load(Ordering::Relaxed)),
                ))
            })
            .collect();
        for (i, r) in routers.iter().enumerate() {
            r.enable_network_variable(
                ty,
                if i == 0 {
                    NetworkVariablePermissions::READ_WRITE
                } else {
                    NetworkVariablePermissions::READ_ONLY
                },
            )
            .unwrap();
        }
        let rejected = Arc::new(AtomicBool::new(reject_initial));
        let callbacks = Arc::new(AtomicU64::new(0));
        let weak = Arc::downgrade(routers.last().unwrap());
        let reject = rejected.clone();
        let count = callbacks.clone();
        routers
            .last()
            .unwrap()
            .on_network_variable_update(ty, move |_packet| {
                count.fetch_add(1, Ordering::Relaxed);
                if reject.swap(false, Ordering::SeqCst) {
                    assert!(
                        weak.upgrade()
                            .unwrap()
                            .invalidate_network_variable_cache(ty)
                    );
                    return Err(sedsnet::TelemetryError::Io("expected callback rejection"));
                }
                Ok(())
            })
            .unwrap();
        let observer_callbacks: Vec<_> = (0..routers.len())
            .map(|_| Arc::new(AtomicU64::new(0)))
            .collect();
        for (i, r) in routers.iter().enumerate().take(routers.len() - 1) {
            let count = observer_callbacks[i].clone();
            r.on_network_variable_update(ty, move |_| {
                count.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
            .unwrap();
        }
        let opts = RouterSideOptions::default().with_small_packet_transport(192);
        let mut links = Vec::new();
        let mut adjacent = Vec::new();
        for &(left, right) in edges {
            let a: Wire = Arc::default();
            let b: Wire = Arc::default();
            let a_busy = Arc::new(AtomicBool::new(false));
            let b_busy = Arc::new(AtomicBool::new(false));
            let busy = a_busy.clone();
            let out = a.clone();
            let ls = routers[left].add_side_packed_with_options(
                "forward",
                move |bytes| {
                    if busy.load(Ordering::Relaxed)
                        && sedsnet::wire_format::peek_envelope(bytes)
                            .is_ok_and(|e| e.ty == ty || e.ty == DataType::ReliableAck)
                    {
                        return Err(sedsnet::TelemetryError::Io("side tx busy"));
                    }
                    out.lock().unwrap().push(bytes.to_vec());
                    Ok(())
                },
                opts.clone(),
            );
            let busy = b_busy.clone();
            let out = b.clone();
            let rs = routers[right].add_side_packed_with_options(
                "return",
                move |bytes| {
                    if busy.load(Ordering::Relaxed)
                        && sedsnet::wire_format::peek_envelope(bytes)
                            .is_ok_and(|e| e.ty == ty || e.ty == DataType::ReliableAck)
                    {
                        return Err(sedsnet::TelemetryError::Io("side tx busy"));
                    }
                    out.lock().unwrap().push(bytes.to_vec());
                    Ok(())
                },
                opts.clone(),
            );
            links.push(Link {
                from: left,
                to: right,
                side: rs,
                wire: a,
                blocked: a_busy,
            });
            links.push(Link {
                from: right,
                to: left,
                side: ls,
                wire: b,
                blocked: b_busy,
            });
            adjacent.push((left, right, ls, rs));
        }
        for (left, right, ls, rs) in adjacent {
            for (src, dst, side) in [(left, right, rs), (right, left, ls)] {
                let address = routers[src].current_address();
                let hostname = routers[src].sender();
                let ad = sedsnet::discovery::AddressAdvertisement {
                    hostname: hostname.to_string(),
                    address,
                    requested_address: address,
                    mode: 2,
                    state: 1,
                    birth_ms: 1,
                    owner_hash: u64::from(address),
                    reachable_endpoints: vec![],
                    reachable_network_variables: vec![ty],
                    reachable_timesync_sources: vec![],
                    link_capabilities: opts.link_capabilities(),
                };
                routers[dst]
                    .rx_from_side(
                        &sedsnet::discovery::build_discovery_address(hostname.as_ref(), 1, &ad)
                            .unwrap(),
                        side,
                    )
                    .unwrap();
            }
        }
        let mut f = Self {
            routers,
            links,
            clock,
            rejected,
            callbacks,
            ty,
            ep,
            name,
            errors: 0,
            frames: Vec::new(),
            observer_callbacks,
            endpoint_reject,
        };
        f.pump(0, 100);
        f
    }
    fn pump(&mut self, start: u64, count: u64) {
        for now in start..start + count {
            self.clock.store(now, Ordering::Relaxed);
            for (i, r) in self.routers.iter().enumerate() {
                if let Err(e) = r.process_all_queues_with_timeout(0) {
                    self.errors += 1;
                    eprintln!("{} process_error router{i} at{now}: {e:?}", self.name);
                }
            }
            for l in &self.links {
                for bytes in std::mem::take(&mut *l.wire.lock().unwrap()) {
                    describe(self.ty, self.name, "wire", now, l.from, l.to, &bytes);
                    if sedsnet::wire_format::peek_envelope(&bytes).is_ok_and(|e| {
                        e.ty == self.ty
                            || e.ty == DataType::ManagedVariableRequest
                            || e.ty == DataType::ReliableAck
                    }) {
                        self.frames.push((l.from, l.to, bytes.clone()));
                    }
                    if let Err(e) = self.routers[l.to].rx_packed_from_side(&bytes, l.side) {
                        self.errors += 1;
                        eprintln!("{} RX_error {}->{} at{now}: {e:?}", self.name, l.from, l.to);
                    }
                }
            }
        }
    }
    fn publish(&self, revision: u16, value: u8) {
        let now = self.clock.load(Ordering::Relaxed);
        let packet = sedsnet::packet::Packet::new(
            self.ty,
            &[self.ep],
            "writer",
            now,
            Arc::<[u8]>::from([value]),
        )
        .unwrap()
        .with_nonce(revision);
        println!(
            "{{\"case\":\"{}\",\"event\":\"publish\",\"packet_id\":{},\"timestamp\":{now},\"revision_nonce\":{revision},\"value\":{value}}}",
            self.name,
            packet.packet_id()
        );
        self.routers[0].set_network_variable(packet).unwrap();
    }

    fn audit(&self, now: u64, label: &str) {
        for (i, r) in self.routers.iter().enumerate() {
            let st = r.state.lock();
            for (id, owner) in &st.end_to_end_reliable_tx {
                eprintln!(
                    "OWNERS at={now} label={label} node={i} id={id} pending={:?} waiting={} retries={} route={:?}",
                    owner.pending_destinations,
                    owner.waiting_for_predecessor,
                    owner.retries,
                    st.reliable_return_routes.get(id)
                );
            }
        }
        eprintln!(
            "CALLBACKS at={now} observer={:?} target={}",
            self.observer_callbacks
                .iter()
                .map(|x| x.load(Ordering::Relaxed))
                .collect::<Vec<_>>(),
            self.callbacks.load(Ordering::Relaxed)
        );
    }
    fn snapshots(&self, event: &str) {
        for (i, r) in self.routers.iter().enumerate() {
            match r.cached_managed_variable(self.ty) {
                Some(p) => println!(
                    "{{\"case\":\"{}\",\"event\":\"{event}\",\"router\":{i},\"value\":{:?},\"sender\":\"{}\",\"timestamp\":{},\"packet_id\":{},\"pending_owner\":{}}}",
                    self.name,
                    p.payload(),
                    p.sender(),
                    p.timestamp(),
                    p.packet_id(),
                    r.has_pending_reliable_tx_type(self.ty)
                ),
                None => println!(
                    "{{\"case\":\"{}\",\"event\":\"{event}\",\"router\":{i},\"value\":null,\"pending_owner\":{}}}",
                    self.name,
                    r.has_pending_reliable_tx_type(self.ty)
                ),
            }
        }
    }
}

fn cycle_fixture(edges: &[(usize, usize)]) -> Fixture {
    let ep = sedsnet::config::register_endpoint("GENERIC_CYCLE_ENDPOINT", false).unwrap();
    let ty = sedsnet::config::register_data_type_with_description(
        "GENERIC_CYCLE_VALUE",
        "",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        16,
    )
    .unwrap();
    Fixture::new("cycle_control", edges, false, ty, ep)
}
fn owner_id(f: &Fixture) -> u64 {
    f.routers[0]
        .cached_managed_variable(f.ty)
        .unwrap()
        .packet_id()
}
fn ack_count(f: &Fixture, node: usize, id: u64) -> usize {
    f.routers[node]
        .state
        .lock()
        .transmit_queue
        .iter()
        .filter(|q| match &q.item {
            super::RouterTxItem::ToSide { data, .. } => match data {
                super::RouterItem::Packet(p) => {
                    p.data_type() == DataType::ReliableAck && p.payload() == id.to_le_bytes()
                }
                super::RouterItem::Packed(b) => {
                    sedsnet::wire_format::unpack_packet(b).is_ok_and(|p| {
                        p.data_type() == DataType::ReliableAck && p.payload() == id.to_le_bytes()
                    })
                }
            },
            _ => false,
        })
        .count()
}

#[path = "router_cold_cycle_trace/admission_and_layout.rs"]
mod admission_and_layout;
#[path = "router_cold_cycle_trace/held_callbacks.rs"]
mod held_callbacks;
#[path = "router_cold_cycle_trace/observer_policy.rs"]
mod observer_policy;
#[path = "router_cold_cycle_trace/publishers_and_budgets.rs"]
mod publishers_and_budgets;
#[path = "router_cold_cycle_trace/receipts_and_backedges.rs"]
mod receipts_and_backedges;
