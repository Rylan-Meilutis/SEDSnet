//! Synthetic two-router chronology. No application IDs or production policy.
use super::*;
use std::sync::{
    Arc, Mutex, OnceLock, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};
const LIMIT: usize = 512;
// The audit selector and schema are process-wide test state. Hold this through
// the full case, including worker teardown. Expected RED panics poison only this
// test mutex; recovering that poison never recovers a production lock.
static CASE: Mutex<()> = Mutex::new(());
struct Worker(Option<std::thread::JoinHandle<TelemetryResult<()>>>);
impl Worker {
    fn spawn(f: impl FnOnce() -> TelemetryResult<()> + Send + 'static) -> Self {
        Self(Some(std::thread::spawn(f)))
    }
    fn join(mut self) -> std::thread::Result<TelemetryResult<()>> {
        self.0.take().unwrap().join()
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        if let Some(worker) = self.0.take() {
            // Every fixture barrier has its unchanged three-second timeout.
            // Locals are declared after Fixture, so joins precede CASE release,
            // even if a fixture assertion unwinds before an explicit join.
            let _ = worker.join();
        }
    }
}
struct Pause {
    id: u64,
    reached: mpsc::Sender<()>,
    resume: mpsc::Receiver<()>,
}
struct Audit {
    router: usize,
    started: Instant,
    events: Mutex<Vec<serde_json::Value>>,
    lost: AtomicU64,
    pause: Mutex<Option<Pause>>,
}
static ACTIVE: OnceLock<Mutex<Option<Arc<Audit>>>> = OnceLock::new();
fn active(r: &Router) -> Option<Arc<Audit>> {
    ACTIVE
        .get()?
        .lock()
        .unwrap()
        .as_ref()
        .filter(|a| a.router == r as *const _ as usize)
        .cloned()
}
pub(super) fn data_meta(data: &RouterItem) -> serde_json::Value {
    match data {
        RouterItem::Packet(p) => {
            serde_json::json!({"kind":"Packet","id":p.packet_id(),"utc":p.timestamp(),"type":p.data_type().as_u32(),"payload":&p.payload()[..p.payload().len().min(64)],"payload_len":p.payload().len()})
        }
        RouterItem::Packed(b) => {
            serde_json::json!({"kind":"Packed","id":Router::get_hash(data),"bytes":&b[..b.len().min(2048)],"full_len":b.len()})
        }
    }
}
pub(super) fn item_meta(item: &RouterTxItem) -> serde_json::Value {
    match item {
        RouterTxItem::Broadcast(d) => serde_json::json!({"kind":"Broadcast","data":data_meta(d)}),
        RouterTxItem::ToSide { src, dst, data } => {
            serde_json::json!({"kind":"ToSide","src":src,"dst":dst,"data":data_meta(data)})
        }
        _ => serde_json::json!({"kind":"ReplayOrOther","debug":format!("{item:?}")}),
    }
}
fn queue(r: &Router) -> Vec<serde_json::Value> {
    // Clone at most 32 actual queue records under Core; decode only after drop.
    let rows = {
        let st = r.state.lock();
        st.transmit_queue
            .iter()
            .take(32)
            .cloned()
            .collect::<Vec<_>>()
    };
    rows.iter().map(|q|serde_json::json!({"item":item_meta(&q.item),"delivery":format!("{:?}",q.delivery_state),"accepted_type":q.accepted_type,"ignore_local":q.ignore_local,"flags":q.disposable,"priority":q.priority,"since":q.deferred_since_ms,"retry_after":q.retry_after_ms})).collect()
}
impl Audit {
    fn event(&self, phase: &str, value: serde_json::Value) {
        let row = serde_json::json!({"phase":phase,"us":self.started.elapsed().as_micros(),"thread":format!("{:?}",std::thread::current().id()),"value":value});
        let mut e = self.events.lock().unwrap();
        if e.len() == LIMIT {
            self.lost.fetch_add(1, Ordering::Relaxed);
        } else {
            e.push(row);
        }
    }
}
pub(super) fn observe(r: &Router, phase: &str, value: impl FnOnce() -> serde_json::Value) {
    if let Some(a) = active(r) {
        let value = value();
        let q = queue(r);
        a.event(phase, serde_json::json!({"detail":value,"queue":q}));
    }
}
pub(super) fn after_tail_guard(
    r: &Router,
    data: &RouterItem,
    from_queue: bool,
    ignore_local: bool,
) {
    let Some(a) = active(r) else { return };
    let id = match data {
        RouterItem::Packet(p) => p.packet_id(),
        _ => 0,
    };
    observe(
        r,
        "after_tail_guard",
        || serde_json::json!({"data":data_meta(data),"from_queue":from_queue,"ignore_local":ignore_local}),
    );
    let pause = {
        let mut p = a.pause.lock().unwrap();
        if p.as_ref().is_some_and(|p| p.id == id) && !from_queue && !ignore_local {
            p.take()
        } else {
            None
        }
    };
    if let Some(p) = pause {
        assert!(r.state.try_lock().is_some(), "barrier must be outside Core");
        assert!(
            crate::config::try_prepared_schema_guard().is_some(),
            "barrier must be outside schema"
        );
        p.reached.send(()).unwrap();
        p.resume
            .recv_timeout(Duration::from_secs(3))
            .expect("bounded producer barrier");
    }
}
struct Fixture {
    _case: std::sync::MutexGuard<'static, ()>,
    _schema: crate::tests::CommonSchemaOnly,
    writer: Arc<Router>,
    peer: Arc<Router>,
    third: Option<Arc<Router>>,
    third_seen: Arc<Mutex<Vec<(u64, u8)>>>,
    clock: Arc<AtomicU64>,
    ep: DataEndpoint,
    ty: DataType,
    audit: Arc<Audit>,
    seen: Arc<Mutex<Vec<(u64, u8)>>>,
    wire: Arc<Mutex<Vec<serde_json::Value>>>,
    armed: Arc<AtomicBool>,
    entered: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
    nonce: u16,
}
impl Fixture {
    fn new() -> Self {
        Self::with_shared_sender(false)
    }
    fn with_shared_sender(shared: bool) -> Self {
        Self::with_peer_layout(shared, false)
    }
    fn with_peer_layout(shared: bool, three: bool) -> Self {
        Self::with_bus_profile(shared, three, true)
    }
    fn with_bus_profile(shared: bool, three: bool, hop: bool) -> Self {
        let case = CASE.lock().unwrap_or_else(|poison| poison.into_inner());
        // The bounded setup capture holds discovery catalogs of the whole
        // registry; keep it what it is when the case runs alone.
        let schema = crate::tests::common_test_schema_only();
        let ep = crate::config::register_endpoint("ORDER_AUDIT_ENDPOINT", false).unwrap();
        let ty = crate::config::register_data_type_with_description(
            "ORDER_AUDIT_VALUE",
            "Generic ordered publication chronology",
            crate::MessageElement::Static(
                1,
                crate::MessageDataType::UInt8,
                crate::MessageClass::Data,
            ),
            &[ep],
            crate::ReliableMode::Ordered,
            16,
        )
        .unwrap();
        let clock = Arc::new(AtomicU64::new(10000));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let wire = Arc::new(Mutex::new(Vec::new()));
        let c = clock.clone();
        let writer = Arc::new(Router::new_with_clock(
            if shared {
                RouterConfig::new([])
            } else {
                RouterConfig::new([]).with_sender("audit-writer")
            },
            Box::new(move || c.load(Ordering::Relaxed)),
        ));
        let c = clock.clone();
        let got = seen.clone();
        let peer_config = RouterConfig::new([EndpointHandler::new_packet_handler(
            ep,
            move |p: &Packet| {
                got.lock().unwrap().push((p.packet_id(), p.payload()[0]));
                Ok(())
            },
        )]);
        let peer_config = if shared {
            peer_config
        } else {
            peer_config.with_sender("audit-peer")
        };
        let peer = Arc::new(Router::new_with_clock(
            peer_config,
            Box::new(move || c.load(Ordering::Relaxed)),
        ));
        let audit = Arc::new(Audit {
            router: Arc::as_ptr(&writer) as usize,
            started: Instant::now(),
            events: Mutex::new(Vec::with_capacity(LIMIT)),
            lost: AtomicU64::new(0),
            pause: Mutex::new(None),
        });
        let bus = Arc::new(Mutex::new(Vec::<(Weak<Router>, RouterSideId)>::new()));
        let third_seen = Arc::new(Mutex::new(Vec::new()));
        let armed = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        let rx = Arc::new(Mutex::new(release_rx));
        let dest = bus.clone();
        let w = wire.clone();
        let hold = armed.clone();
        let a = audit.clone();
        let rw = Arc::downgrade(&writer);
        let side=writer.add_side_packed_with_options("peer-link",move|bytes|{
            let info=crate::wire_format::peek_frame_info(bytes)?;
            if hold.load(Ordering::Acquire)&&discovery::is_discovery_type(info.envelope.ty)&&hold.swap(false,Ordering::AcqRel){
                let r=rw.upgrade().unwrap();assert!(r.state.try_lock().is_some(),"discovery callback Core unlocked");assert!(crate::config::try_prepared_schema_guard().is_some(),"discovery callback schema unlocked");
                a.event("discovery_gate_held",serde_json::json!({"type":info.envelope.ty.as_u32()}));entered_tx.send(()).unwrap();rx.lock().unwrap().recv_timeout(Duration::from_secs(3)).expect("bounded real discovery callback hold");
            }
            let p=crate::wire_format::unpack_packet(bytes)?;
            capacity_callback_probe(rw.as_ptr() as usize, &p)?;
            let row=serde_json::json!({"direction":"writer_to_peer","id":p.packet_id(),"type":p.data_type().as_u32(),"utc":p.timestamp(),"payload":&p.payload()[..p.payload().len().min(64)],"payload_len":p.payload().len(),"reliable":info.reliable.map(|h|serde_json::json!({"flags":h.flags,"seq":h.seq,"ack":h.ack})),"raw":if bytes.len()<=2048 {Some(bytes)}else{a.lost.fetch_add(1,Ordering::Relaxed);None}});let mut wire = w.lock().unwrap(); if wire.len() < LIMIT { wire.push(row.clone()); } else { a.lost.fetch_add(1, Ordering::Relaxed); } drop(wire);a.event("wire",row);
            let destinations=dest.lock().unwrap().clone();
            for (index,(d,s)) in destinations.into_iter().enumerate() {
                if index!=0 { d.upgrade().unwrap().rx_packed_from_side(bytes,s)?; }
            }
            Ok(())
        },RouterSideOptions{reliable_enabled:hop,link_local_enabled:true,..Default::default()});
        let dest = bus.clone();
        let a = audit.clone();
        let peer_side=peer.add_side_packed_with_options("writer-link",move|bytes|{
            let p=crate::wire_format::unpack_packet(bytes)?;a.event("peer_to_writer",serde_json::json!({"id":p.packet_id(),"type":p.data_type().as_u32(),"raw":if bytes.len()<=2048 {Some(bytes)}else{a.lost.fetch_add(1,Ordering::Relaxed);None}}));let destinations=dest.lock().unwrap().clone();for(index,(d,s))in destinations.into_iter().enumerate(){if index!=1 {d.upgrade().unwrap().rx_packed_from_side(bytes,s)?;}}Ok(())
        },RouterSideOptions{reliable_enabled:hop,link_local_enabled:true,..Default::default()});
        bus.lock().unwrap().push((Arc::downgrade(&writer), side));
        bus.lock().unwrap().push((Arc::downgrade(&peer), peer_side));
        let third = if three {
            let observed = third_seen.clone();
            let c = clock.clone();
            let node = Arc::new(Router::new_with_clock(
                RouterConfig::new([EndpointHandler::new_packet_handler(
                    ep,
                    move |p: &Packet| {
                        observed
                            .lock()
                            .unwrap()
                            .push((p.packet_id(), p.payload()[0]));
                        Ok(())
                    },
                )])
                .with_sender("audit-third"),
                Box::new(move || c.load(Ordering::Relaxed)),
            ));
            let dest = bus.clone();
            let a = audit.clone();
            let bus_side = node.add_side_packed_with_options(
                "shared-bus",
                move |bytes| {
                    let p = crate::wire_format::unpack_packet(bytes)?;
                    a.event(
                        "third_to_bus",
                        serde_json::json!({"id":p.packet_id(),"type":p.data_type().as_u32()}),
                    );
                    let destinations = dest.lock().unwrap().clone();
                    for (index, (d, s)) in destinations.into_iter().enumerate() {
                        if index != 2 {
                            d.upgrade().unwrap().rx_packed_from_side(bytes, s)?;
                        }
                    }
                    Ok(())
                },
                RouterSideOptions {
                    reliable_enabled: hop,
                    link_local_enabled: true,
                    ..Default::default()
                },
            );
            bus.lock().unwrap().push((Arc::downgrade(&node), bus_side));
            Some(node)
        } else {
            None
        };
        writer.announce_discovery().unwrap();
        peer.announce_discovery().unwrap();
        if let Some(third) = &third {
            third.announce_discovery().unwrap();
        }
        let mut f = Self {
            _case: case,
            _schema: schema,
            writer,
            peer,
            third,
            third_seen,
            clock,
            ep,
            ty,
            audit,
            seen,
            wire,
            armed,
            entered,
            release,
            nonce: 0,
        };
        f.drain();
        if three {
            capture_shared_setup(
                &f,
                if hop {
                    "generic-default-initial8"
                } else {
                    "rfd-initial8"
                },
            );
        }
        for value in [1, 2, 3, 4, 3, 2, 1, 0, 1, 2] {
            let p = f.packet(value);
            f.writer.set_network_variable(p).unwrap();
            f.drain();
        }
        if three {
            capture_shared_setup(
                &f,
                if hop {
                    "generic-default-warmup"
                } else {
                    "rfd-warmup"
                },
            );
        }
        f.seen.lock().unwrap().clear();
        f.third_seen.lock().unwrap().clear();
        f.wire.lock().unwrap().clear();
        f.audit.events.lock().unwrap().clear();
        *ACTIVE.get_or_init(|| Mutex::new(None)).lock().unwrap() = Some(f.audit.clone());
        f
    }
    fn packet(&mut self, value: u8) -> Packet {
        self.nonce += 1;
        let now = self.clock.fetch_add(1, Ordering::Relaxed) + 1;
        Packet::new(
            self.ty,
            &[self.ep],
            self.writer.sender_arc().as_ref(),
            now,
            Arc::<[u8]>::from([value]),
        )
        .unwrap()
        .with_nonce(self.nonce)
    }
    fn drain(&mut self) {
        for _ in 0..8 {
            self.writer.process_all_queues().unwrap();
            self.peer.process_all_queues().unwrap();
            if let Some(third) = &self.third {
                third.process_all_queues().unwrap();
            }
            self.clock.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn submit(&self, p: Packet) {
        let id = p.packet_id();
        self.audit.event(
            "submit_begin",
            serde_json::json!({"id":id,"utc":p.timestamp(),"value":p.payload()}),
        );
        let r = self.writer.set_network_variable(p);
        self.audit.event(
            "submit_end",
            serde_json::json!({"id":id,"result":format!("{r:?}")}),
        );
        r.unwrap();
    }
    fn finish(&self, name: &str, ids: &[u64]) -> Vec<u64> {
        let all = self.seen.lock().unwrap().clone();
        let ordered = all
            .iter()
            .filter(|(id, _)| ids.contains(id))
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        let report = serde_json::json!({"writer_sender":self.writer.sender_arc().as_ref(),"peer_sender":self.peer.sender_arc().as_ref(),"case":name,"schema_mode":format!("{:?}",reliable_mode(self.ty)),"expected_original_ids":ids,"all_peer_callbacks":all,"observed_original_ids":ordered,"queue_end":queue(&self.writer),"lost":self.audit.lost.load(Ordering::Relaxed),"events":*self.audit.events.lock().unwrap(),"wire":*self.wire.lock().unwrap()});
        if let Some(root) = std::env::var_os("SEDSNET_ORDER_CAUSAL_DIR") {
            use std::io::Write;
            let path = std::path::PathBuf::from(root).join(format!("{name}.json"));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .unwrap();
            serde_json::to_writer(&mut file, &report).unwrap();
            file.write_all(b"\n").unwrap();
        }
        println!(
            "ORDER_CAUSAL case={name} expected={ids:?} actual={ordered:?} lost={}",
            self.audit.lost.load(Ordering::Relaxed)
        );
        ordered
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let (Some(root), Ok(events)) = (
                std::env::var_os("SEDSNET_ORDER_CAUSAL_DIR"),
                self.audit.events.try_lock(),
            )
        {
            let name = std::thread::current()
                .name()
                .unwrap_or("unnamed")
                .replace(':', "_");
            let path = std::path::PathBuf::from(root).join(format!("panic-{name}.json"));
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                let _ = serde_json::to_writer(
                    &mut f,
                    &serde_json::json!({"panic_trace_only":true,"lost":self.audit.lost.load(Ordering::Relaxed),"events":*events}),
                );
            }
        }
        *ACTIVE.get_or_init(|| Mutex::new(None)).lock().unwrap() = None;
    }
}

// Focused metadata controls complement the real two-router collision above.
// The original claim uses the actual queue admission and N-conversion helpers;
// no application callback/delivery proof is inferred from these helper cases.
fn two_claimed_siblings(f: &mut Fixture, since: Option<u64>) -> (TxClaim, TxClaim) {
    let second = f
        .writer
        .add_side_packet("anchor-second", |_packet: &Packet| Ok(()));
    let data = RouterItem::Packet(f.packet(3));
    let claim = {
        let mut st = f.writer.state.lock();
        assert_eq!(st.transmit_queue.len(), 0);
        let token = st.ordered_claim_seq.wrapping_add(1).max(1);
        st.ordered_claim_seq = token;
        st.push_transmit(TxQueued {
            disposable: 0,
            item: RouterTxItem::Broadcast(data.clone()),
            ignore_local: true,
            priority: 254,
            delivery_state: QueuedDelivery::ClaimedOrdered,
            accepted_type: f.ty.as_u32(),
            deferred_since_ms: u64::from(token),
            retry_after_ms: 0,
        })
        .unwrap();
        TxClaim {
            token,
            ordered: true,
            side_retry: false,
        }
    };
    let work = f
        .writer
        .admit_local_ordered_group(&data, &[0, second], claim, since)
        .unwrap()
        .unwrap();
    assert_eq!(work.len(), 2);
    let st = f.writer.state.lock();
    assert_eq!(st.transmit_queue.len(), 2, "N rows, not N+1");
    for (_, owner) in &work {
        let row = st
            .transmit_queue
            .get(st.claim_index(owner.token).unwrap())
            .unwrap();
        assert_eq!(RouterInner::local_side_anchor(row), since);
    }
    let other = work[1].1;
    assert_eq!(work[0].1.token, claim.token);
    assert_ne!(claim.token, other.token);
    (claim, other)
}

// Establish two real, distinct endpoint interests. A bare transport callback is
// not a discovered application destination and must not be assumed routable.
fn attach_second_actual_peer(f: &mut Fixture) -> (Arc<Router>, Arc<Mutex<Vec<u64>>>, DataEndpoint) {
    let ep = crate::config::register_endpoint("ORDER_AUDIT_SECOND_ENDPOINT", false).unwrap();
    let ty = crate::config::register_data_type_with_description(
        "ORDER_AUDIT_MULTI_VALUE",
        "Generic two-side Ordered control",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[f.ep, ep],
        crate::ReliableMode::Ordered,
        16,
    )
    .unwrap();
    f.ty = ty;
    f.writer.enable_managed_variable(ty).unwrap();
    // Explicit supported Fanout test profile; production default remains adaptive.
    f.writer
        .set_source_route_mode(None, crate::RouteSelectionMode::Fanout)
        .unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let observed = got.clone();
    let clock = f.clock.clone();
    let second = Arc::new(Router::new_with_clock(
        RouterConfig::new([EndpointHandler::new_packet_handler(
            ep,
            move |p: &Packet| {
                observed.lock().unwrap().push(p.packet_id());
                Ok(())
            },
        )])
        .with_sender("audit-second-peer"),
        Box::new(move || clock.load(Ordering::Relaxed)),
    ));
    let onward = Arc::new(Mutex::new(None::<(Weak<Router>, RouterSideId)>));
    let destination = onward.clone();
    let side = f.writer.add_side_packed_with_options(
        "second-actual-side",
        move |bytes| {
            let (r, s) = destination.lock().unwrap().clone().unwrap();
            r.upgrade().unwrap().rx_packed_from_side(bytes, s)
        },
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: true,
            ..Default::default()
        },
    );
    let writer = Arc::downgrade(&f.writer);
    let back = second.add_side_packed_with_options(
        "writer-actual-side",
        move |bytes| writer.upgrade().unwrap().rx_packed_from_side(bytes, side),
        RouterSideOptions {
            reliable_enabled: true,
            link_local_enabled: true,
            ..Default::default()
        },
    );
    *onward.lock().unwrap() = Some((Arc::downgrade(&second), back));
    f.writer.announce_discovery().unwrap();
    second.announce_discovery().unwrap();
    for _ in 0..12 {
        f.writer.process_all_queues().unwrap();
        f.peer.process_all_queues().unwrap();
        second.process_all_queues().unwrap();
        f.clock.fetch_add(1, Ordering::Relaxed);
    }
    f.seen.lock().unwrap().clear();
    f.wire.lock().unwrap().clear();
    f.audit.events.lock().unwrap().clear();
    assert_eq!(
        f.audit.lost.load(Ordering::Relaxed),
        0,
        "bounded setup capture must not overflow"
    );
    (second, got, ep)
}
fn multi_packet(f: &mut Fixture, second: DataEndpoint, value: u8) -> Packet {
    f.nonce += 1;
    let now = f.clock.fetch_add(1, Ordering::Relaxed) + 1;
    Packet::new(
        f.ty,
        &[f.ep, second],
        f.writer.sender_arc().as_ref(),
        now,
        Arc::<[u8]>::from([value]),
    )
    .unwrap()
    .with_nonce(f.nonce)
}

fn assert_two_selected_no_managed_cohort(f: &Fixture, p: &Packet) {
    let data = RouterItem::Packet(p.clone());
    let RemoteSidePlan::Target(sides) = f.writer.remote_side_plan(&data, None).unwrap();
    assert_eq!(
        sides.len(),
        2,
        "fixture must create two real selected application sides"
    );
    let pending = {
        let st = f.writer.state.lock();
        f.writer
            .expected_end_to_end_destinations_locked(&st, &data, None, false, false)
            .unwrap()
    };
    assert!(
        pending.is_empty(),
        "this control covers local-side ownership, not E2E transfer"
    );
}

fn capture_shared_setup(f: &Fixture, stage: &str) {
    let Some(root) = std::env::var_os("SEDSNET_ORDER_CAUSAL_DIR") else {
        return;
    };
    let node = |r: &Router| {
        let sender = r.sender_arc();
        let st = r.state.lock();
        serde_json::json!({"sender":sender.as_ref(),"address":st.local_address.address,"requested":st.local_address.requested_address,"mode":format!("{:?}",st.local_address.mode),"owner_hash":st.local_address.owner_hash,"budget":st.memory.max_queue_budget,"queue_bytes":st.shared_queue_bytes_used(),
            "routes":st.discovery_routes.iter().map(|(side,route)|serde_json::json!({"side":side,"last_seen":route.last_seen_ms,"announcers":route.announcers.iter().map(|(name,a)|serde_json::json!({"name":name,"last_seen":a.last_seen_ms})).collect::<Vec<_>>()})).collect::<Vec<_>>(),
            "rx":st.reliable_rx.iter().map(|((side,ty),rx)|serde_json::json!({"side":side,"type":ty,"expected":rx.expected_seq,"buffered":rx.buffered.keys().copied().collect::<Vec<_>>()})).collect::<Vec<_>>(),
            "tx":st.reliable_tx.iter().map(|((side,ty),tx)|serde_json::json!({"side":side,"type":ty,"next":tx.next_seq,"sent":tx.sent.keys().copied().collect::<Vec<_>>()})).collect::<Vec<_>>()})
    };
    let writer = node(&f.writer);
    let peer = node(&f.peer);
    let third = node(f.third.as_ref().unwrap());
    let events = f.audit.events.lock().unwrap().clone();
    let wire = f.wire.lock().unwrap().clone();
    let report = serde_json::json!({"stage":stage,"clock":f.clock.load(Ordering::Relaxed),"lost":f.audit.lost.load(Ordering::Relaxed),"writer":writer,"peer":peer,"third":third,"events":events,"writer_wire":wire});
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(std::path::PathBuf::from(root).join(format!("shared-setup-{stage}.json")))
        .unwrap();
    serde_json::to_writer(file, &report).unwrap();
}

struct ExpiryPause {
    router: usize,
    token: u32,
    reached: mpsc::Sender<()>,
    resume: mpsc::Receiver<()>,
}
static EXPIRY_PAUSE: OnceLock<Mutex<Option<ExpiryPause>>> = OnceLock::new();
pub(super) fn before_local_expiry(r: &Router, claim: TxClaim) {
    let pause = {
        let mut slot = EXPIRY_PAUSE
            .get_or_init(|| Mutex::new(None))
            .lock()
            .unwrap();
        if slot
            .as_ref()
            .is_some_and(|p| p.router == r as *const _ as usize && p.token == claim.token)
        {
            slot.take()
        } else {
            None
        }
    };
    if let Some(p) = pause {
        assert!(r.state.try_lock().is_some(), "expiry pause is outside Core");
        p.reached.send(()).unwrap();
        p.resume
            .recv_timeout(Duration::from_secs(3))
            .expect("bounded expiry owner barrier");
    }
}
fn write_case_artifact(name: &str, value: &serde_json::Value) {
    if let Some(root) = std::env::var_os("SEDSNET_ORDER_CAUSAL_DIR") {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(std::path::PathBuf::from(root).join(format!("{name}.json")))
            .unwrap();
        serde_json::to_writer(file, value).unwrap();
    }
}

static CHILD_DISPATCH_PAUSE: OnceLock<Mutex<Option<ExpiryPause>>> = OnceLock::new();
pub(super) fn before_local_child_dispatch(r: &Router, claim: TxClaim) {
    let pause = {
        let mut slot = CHILD_DISPATCH_PAUSE
            .get_or_init(|| Mutex::new(None))
            .lock()
            .unwrap();
        if slot
            .as_ref()
            .is_some_and(|p| p.router == r as *const _ as usize && p.token == claim.token)
        {
            slot.take()
        } else {
            None
        }
    };
    if let Some(p) = pause {
        assert!(
            r.state.try_lock().is_some(),
            "child dispatch pause outside Core"
        );
        p.reached.send(()).unwrap();
        p.resume
            .recv_timeout(Duration::from_secs(3))
            .expect("bounded child dispatch barrier");
    }
}

static CODEC_PROBE_ROUTER: OnceLock<Mutex<Weak<Router>>> = OnceLock::new();
static CODEC_PROBE_CALLS: AtomicU64 = AtomicU64::new(0);
static CODEC_PROBE_HELD: AtomicU64 = AtomicU64::new(0);
static CODEC_PROBE_REFUSE: AtomicBool = AtomicBool::new(false);
extern "C" fn codec_owner_probe(additional: usize, _largest: usize) -> bool {
    if additional >= 2000 {
        let router = CODEC_PROBE_ROUTER
            .get_or_init(|| Mutex::new(Weak::new()))
            .lock()
            .unwrap()
            .upgrade();
        if let Some(router) = router {
            CODEC_PROBE_CALLS.fetch_add(1, Ordering::SeqCst);
            if router.state.try_lock().is_none() {
                CODEC_PROBE_HELD.fetch_add(1, Ordering::SeqCst);
            }
            return !CODEC_PROBE_REFUSE.load(Ordering::SeqCst);
        }
    }
    true
}
struct CodecProbeReset;

static GROUP_ACCOUNTING_PAUSE: OnceLock<Mutex<Option<ExpiryPause>>> = OnceLock::new();
pub(super) fn before_local_group_accounting(r: &Router, claim: TxClaim) {
    let pause = {
        let mut slot = GROUP_ACCOUNTING_PAUSE
            .get_or_init(|| Mutex::new(None))
            .lock()
            .unwrap();
        if slot
            .as_ref()
            .is_some_and(|p| p.router == r as *const _ as usize && p.token == claim.token)
        {
            slot.take()
        } else {
            None
        }
    };
    if let Some(p) = pause {
        assert!(
            r.state.try_lock().is_some(),
            "schema witness staging pause outside Core"
        );
        p.reached.send(()).unwrap();
        p.resume
            .recv_timeout(Duration::from_secs(3))
            .expect("bounded accounting-stage pause");
    }
}

struct CapacityCallbackProbe {
    router: usize,
    ty: DataType,
    refusing: Arc<AtomicBool>,
    attempts: Arc<Mutex<Vec<(u64, u64)>>>,
}
static CAPACITY_CALLBACK_PROBE: OnceLock<Mutex<Option<CapacityCallbackProbe>>> = OnceLock::new();
fn capacity_callback_probe(router: usize, packet: &Packet) -> TelemetryResult<()> {
    let probe = CAPACITY_CALLBACK_PROBE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap();
    if let Some(probe) = probe.as_ref()
        && probe.router == router
        && probe.ty == packet.data_type()
    {
        probe
            .attempts
            .lock()
            .unwrap()
            .push((packet.packet_id(), packet.timestamp()));
        if probe.refusing.load(Ordering::Acquire) {
            return Err(TelemetryError::Io("shared priority queue saturated"));
        }
    }
    Ok(())
}

#[path = "managed_order_side_gate_causal/direct_dispatch.rs"]
mod direct_dispatch;
#[path = "managed_order_side_gate_causal/local_expiry.rs"]
mod local_expiry;
#[path = "managed_order_side_gate_causal/original_order.rs"]
mod original_order;
