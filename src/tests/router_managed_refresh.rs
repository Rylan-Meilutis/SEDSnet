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
#[derive(Clone, Debug)]
struct PriorityFrame {
    from: usize,
    to: usize,
    priority: u8,
    len: usize,
    sdt: bool,
}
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
    priorities: Arc<Mutex<Vec<PriorityFrame>>>,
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
            &p.payload()[..p.payload().len().min(16)],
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
        let clock = Arc::new(AtomicU64::new(0));
        let routers: Vec<_> = (0..(edges.iter().flat_map(|(a, b)| [*a, *b]).max().unwrap() + 1))
            .map(|i| {
                let c = clock.clone();
                Arc::new(Router::new_with_clock(
                    RouterConfig::new([sedsnet::router::EndpointHandler::new_packet_handler(
                        churn_schema().0,
                        |_| Ok(()),
                    )])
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
        let opts = RouterSideOptions::default()
            .with_small_packet_transport(192)
            .with_point_to_point();
        let priorities = Arc::new(Mutex::new(Vec::new()));
        let mut links = Vec::new();
        let mut adjacent = Vec::new();
        for &(left, right) in edges {
            let a: Wire = Arc::default();
            let b: Wire = Arc::default();
            let a_busy = Arc::new(AtomicBool::new(false));
            let b_busy = Arc::new(AtomicBool::new(false));
            let busy = a_busy.clone();
            let record = priorities.clone();
            let out = a.clone();
            let ls = routers[left].add_side_packed_with_priority_and_options(
                "forward",
                move |bytes, priority| {
                    record.lock().unwrap().push(PriorityFrame {
                        from: left,
                        to: right,
                        priority,
                        len: bytes.len(),
                        sdt: crate::side_transport::side_frame_kind(bytes).is_some(),
                    });
                    if busy.load(Ordering::Relaxed)
                        && (crate::side_transport::side_frame_kind(bytes).is_some()
                            || sedsnet::wire_format::peek_envelope(bytes).is_ok_and(|e| e.ty == ty))
                    {
                        return Err(sedsnet::TelemetryError::Io("side tx busy"));
                    }
                    out.lock().unwrap().push(bytes.to_vec());
                    Ok(())
                },
                opts.clone(),
            );
            let busy = b_busy.clone();
            let record = priorities.clone();
            let out = b.clone();
            let rs = routers[right].add_side_packed_with_priority_and_options(
                "return",
                move |bytes, priority| {
                    record.lock().unwrap().push(PriorityFrame {
                        from: right,
                        to: left,
                        priority,
                        len: bytes.len(),
                        sdt: crate::side_transport::side_frame_kind(bytes).is_some(),
                    });
                    if busy.load(Ordering::Relaxed)
                        && (crate::side_transport::side_frame_kind(bytes).is_some()
                            || sedsnet::wire_format::peek_envelope(bytes).is_ok_and(|e| e.ty == ty))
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
                    reachable_endpoints: vec![churn_schema().0],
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
            priorities,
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

fn schema() -> (DataType, DataEndpoint) {
    static SCHEMA: std::sync::OnceLock<(DataType, DataEndpoint)> = std::sync::OnceLock::new();
    *SCHEMA.get_or_init(|| {
        crate::tests::ensure_common_test_schema();
        let ep = crate::config::register_endpoint("GENERIC_REFRESH_TEST_ENDPOINT", false).unwrap();
        let ty = crate::config::register_data_type_with_description(
            "GENERIC_REFRESH_TEST_VALUE",
            "Generic managed-cache refresh regression",
            MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
            &[ep],
            ReliableMode::Ordered,
            16,
        )
        .unwrap();
        (ty, ep)
    })
}
fn committed(name: &'static str, edges: &[(usize, usize)], reject: bool) -> Fixture {
    let (ty, ep) = schema();
    let mut f = Fixture::new(name, edges, reject, ty, ep);
    f.publish(1, 1);
    f.pump(100, 300);
    f.snapshots("committed");
    let original = f.routers[0].cached_managed_variable(ty).unwrap();
    for r in &f.routers {
        let value = r.cached_managed_variable(ty).unwrap();
        assert_eq!(value.packet_id(), original.packet_id());
        assert_eq!(value.timestamp(), 99);
        assert_eq!(value.payload(), [1]);
        assert!(!r.has_pending_reliable_tx_type(ty));
    }
    assert!(!f.rejected.load(Ordering::Relaxed));
    f
}
fn invalidate_request_and_assert(f: &mut Fixture) {
    let target = f.routers.len() - 1;
    let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
    assert!(f.routers[target].invalidate_network_variable_cache(f.ty));
    assert!(
        f.routers[target]
            .get_network_variable(f.ty, None)
            .unwrap()
            .is_none()
    );
    let now = f.clock.load(Ordering::Relaxed) + 1;
    f.pump(now, 5000);
    f.snapshots("after_request");
    let value = f.routers[target].cached_managed_variable(f.ty).expect(
        "an explicit refresh must restore a committed generic managed value through proxies",
    );
    assert_eq!(
        value.packet_id(),
        original.packet_id(),
        "source identity/revision preserved"
    );
    assert_eq!(value.timestamp(), original.timestamp());
    assert_eq!(value.sender(), original.sender());
    assert_eq!(value.payload(), original.payload());
}

fn hops(f: &Fixture, packet_id: u64) -> usize {
    let state = f.routers[1].state.lock();
    state
        .transmit_queue
        .iter()
        .filter(|queued| {
            matches!(&queued.item, super::RouterTxItem::ToSide { data, .. }
            if Router::item_data_type(data).ok()==Some(f.ty) && Router::get_hash(data)==packet_id)
        })
        .count()
}
fn pending_grants(f: &Fixture) -> usize {
    f.routers[1]
        .state
        .lock()
        .discovery_routes
        .values()
        .flat_map(|route| &route.requested_network_variables)
        .filter(|request| request.ty == f.ty && request.refresh_pending)
        .count()
}

fn churn_schema() -> (DataEndpoint, DataType, DataType) {
    static SCHEMA: std::sync::OnceLock<(DataEndpoint, DataType, DataType)> =
        std::sync::OnceLock::new();
    *SCHEMA.get_or_init(|| {
        crate::tests::ensure_common_test_schema();
        let ep = crate::config::register_endpoint("GENERIC_REFRESH_CHURN_ENDPOINT", false).unwrap();
        let make = |name, mode| {
            crate::config::register_data_type_with_description(
                name,
                "Distinct unrelated traffic for real bounded-cache eviction",
                MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
                &[ep],
                mode,
                1,
            )
            .unwrap()
        };
        (
            ep,
            make("GENERIC_REFRESH_CHURN_BEST_EFFORT", ReliableMode::None),
            make("GENERIC_REFRESH_CHURN_RELIABLE", ReliableMode::Ordered),
        )
    })
}

#[path = "router_managed_refresh/lifecycle_and_eviction.rs"]
mod lifecycle_and_eviction;
#[path = "router_managed_refresh/priority_and_layout.rs"]
mod priority_and_layout;
#[path = "router_managed_refresh/refresh_paths.rs"]
mod refresh_paths;
