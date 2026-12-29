//! End-to-end sealed frames across hops: one nonce is never sealed under two
//! associated data, relays never seal again, and the reliable header a
//! relay rewrites (with or without the key) never breaks authentication.
//!
//! A recording provider stands in for an AEAD: it keeps every
//! (key, nonce, associated data) it seals under, so a test can check the
//! rule an AEAD such as AES-GCM or ChaCha20-Poly1305 depends on.

use crate::config::{
    DataEndpoint, DataType, register_data_type_id_with_description_and_e2e_encryption,
};
use crate::crypto::CryptographyProvider;
use crate::router::{
    EndpointHandler, Router, RouterConfig, RouterE2eEncryptionMode, RouterSideOptions,
};
use crate::wire_format::{self, ReliableHeader};
use crate::{
    E2eEncryptionPolicy, MessageClass, MessageDataType, MessageElement, ReliableMode,
    TelemetryError, TelemetryResult, packet::Packet,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

pub(crate) const ORIGIN_KEY: u32 = 0x66;
pub(crate) const RELAY_KEY: u32 = 0x77;

/// (key, nonce, associated data) of one seal.
pub(crate) type Seal = (u32, Vec<u8>, Vec<u8>);

/// Every seal since the last `recorder_guard`.
pub(crate) static SEALS: Mutex<Vec<Seal>> = Mutex::new(Vec::new());

pub(crate) fn seals() -> MutexGuard<'static, Vec<Seal>> {
    SEALS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Nonce lengths the provider was asked to open with.
static OPEN_NONCE_LENS: Mutex<Vec<usize>> = Mutex::new(Vec::new());

/// A deterministic stand-in AEAD: keystream and 16-byte tag from the key,
/// nonce and (for the tag) associated data and ciphertext.
pub(crate) struct Recorder;

fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn absorb(mut h: u64, bytes: &[u8]) -> u64 {
    h = mix(h ^ bytes.len() as u64);
    for b in bytes {
        h = mix(h ^ u64::from(*b));
    }
    h
}

pub(crate) fn keystream(key: u32, nonce: &[u8], i: usize) -> u8 {
    (mix(absorb(u64::from(key), nonce) ^ i as u64) >> 24) as u8
}

pub(crate) fn tag(key: u32, nonce: &[u8], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let h = absorb(absorb(absorb(u64::from(key) ^ 0x7A67, nonce), aad), ct);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&h.to_le_bytes());
    out[8..].copy_from_slice(&mix(h ^ 0x55).to_le_bytes());
    out
}

fn known(key: u32) -> TelemetryResult<()> {
    if key == ORIGIN_KEY || key == RELAY_KEY {
        Ok(())
    } else {
        Err(TelemetryError::BadArg)
    }
}

impl CryptographyProvider for Recorder {
    fn seal(
        &self,
        key_id: u32,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext_out: &mut [u8],
        tag_out: &mut [u8],
    ) -> TelemetryResult<(usize, usize)> {
        known(key_id)?;
        seals().push((key_id, nonce.to_vec(), aad.to_vec()));
        for (i, b) in plaintext.iter().enumerate() {
            ciphertext_out[i] = b ^ keystream(key_id, nonce, i);
        }
        let t = tag(key_id, nonce, aad, &ciphertext_out[..plaintext.len()]);
        tag_out[..16].copy_from_slice(&t);
        Ok((plaintext.len(), 16))
    }

    fn open(
        &self,
        key_id: u32,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag_in: &[u8],
        plaintext_out: &mut [u8],
    ) -> TelemetryResult<usize> {
        known(key_id)?;
        OPEN_NONCE_LENS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(nonce.len());
        if tag_in != tag(key_id, nonce, aad, ciphertext) {
            return Err(TelemetryError::HandlerError("crypto open"));
        }
        for (i, b) in ciphertext.iter().enumerate() {
            plaintext_out[i] = b ^ keystream(key_id, nonce, i);
        }
        Ok(ciphertext.len())
    }
}

static RECORDER: Recorder = Recorder;

/// Holds the process-wide provider for one test; unregisters it when
/// dropped, so tests that run beside it see no cryptography.
pub(crate) struct RecorderGuard {
    _lock: MutexGuard<'static, ()>,
}

impl Drop for RecorderGuard {
    fn drop(&mut self) {
        crate::crypto::clear_rust_cryptography_provider();
    }
}

/// Serialise the tests that install the process-wide provider.
pub(crate) fn recorder_guard() -> RecorderGuard {
    static LOCK: Mutex<()> = Mutex::new(());
    let lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    crate::crypto::clear_c_cryptography_provider();
    crate::crypto::clear_software_keys();
    crate::crypto::register_rust_cryptography_provider(&RECORDER);
    seals().clear();
    RecorderGuard { _lock: lock }
}

/// No (key, nonce) was sealed under two different associated data.
pub(crate) fn assert_no_nonce_reuse(what: &str) {
    let seals = seals();
    for (i, (key, nonce, aad)) in seals.iter().enumerate() {
        for (other_key, other_nonce, other_aad) in &seals[..i] {
            assert!(
                !(key == other_key && nonce == other_nonce && aad != other_aad),
                "{what}: key {key:#x} nonce {nonce:02x?} sealed under two associated data"
            );
        }
    }
}

fn seal_count(key: u32) -> usize {
    seals().iter().filter(|s| s.0 == key).count()
}

/// Test types sealed when the router prefers it, one per reliability mode.
pub(crate) fn sealed_type(mode: ReliableMode) -> (DataType, DataEndpoint) {
    crate::tests::ensure_common_test_schema();
    let ep = DataEndpoint::try_named("E2E_HOP_EP")
        .unwrap_or_else(|| crate::config::register_endpoint("E2E_HOP_EP", false).unwrap());
    let (id, name) = match mode {
        ReliableMode::None => (3_921, "E2E_HOP_PLAIN"),
        ReliableMode::Unordered => (3_922, "E2E_HOP_UNORDERED"),
        ReliableMode::Ordered => (3_923, "E2E_HOP_ORDERED"),
    };
    let ty = DataType(id);
    if DataType::try_named(name).is_none() {
        register_data_type_id_with_description_and_e2e_encryption(
            ty,
            name,
            "sealed hop test stream",
            MessageElement::Static(4, MessageDataType::UInt8, MessageClass::Data),
            &[ep],
            mode,
            10,
            E2eEncryptionPolicy::PreferOn,
        )
        .unwrap();
    }
    (ty, ep)
}

#[test]
fn hop_encodings_of_one_sealed_frame_never_reuse_a_nonce_under_other_data() {
    let _guard = recorder_guard();
    let (ty, ep) = sealed_type(ReliableMode::Unordered);
    let mut pkt = Packet::new(ty, &[ep], "E2E_HOP_SRC", 1_000, Arc::from([1u8, 2, 3, 4])).unwrap();
    pkt.set_reliable_origin(Some(wire_format::ReliableOrigin { epoch: 9, seq: 3 }));
    let seal = Some(wire_format::E2eSealConfig::for_test(
        ORIGIN_KEY,
        "E2E_HOP_SRC",
    ));
    let hop = |flags, seq| ReliableHeader { flags, seq, ack: 0 };
    // The origin encodes the frame once per side and hop sequence.
    let first = wire_format::pack_routed_packet(&pkt, Some(hop(0, 1)), None, &[], seal).unwrap();
    let encodings = [
        first.clone(),
        wire_format::pack_routed_packet(&pkt, Some(hop(0, 2)), None, &[], seal).unwrap(),
        wire_format::pack_routed_packet(&pkt, Some(hop(0, 300)), None, &[], seal).unwrap(),
        wire_format::pack_routed_packet(
            &pkt,
            Some(hop(wire_format::RELIABLE_FLAG_UNSEQUENCED, 0)),
            None,
            &[],
            seal,
        )
        .unwrap(),
    ];
    assert_no_nonce_reuse("origin hop encodings");
    // A relay (with or without the key) rewrites only the hop header.
    let rewritten = wire_format::rewrite_reliable_header_owned(&first, 0, 70_000, 5)
        .unwrap()
        .unwrap();
    for frame in encodings.iter().chain([&rewritten]) {
        let opened = wire_format::unpack_packet(frame).expect("every hop encoding opens");
        assert_eq!(opened.payload(), &[1, 2, 3, 4]);
    }
    // The rest of the header stays authenticated.
    let mut tampered = rewritten.to_vec();
    tampered[1] ^= 1;
    let n = tampered.len() - 4;
    let crc = crc32fast::hash(&tampered[..n]);
    tampered[n..].copy_from_slice(&crc.to_le_bytes());
    assert!(wire_format::unpack_packet(&tampered).is_err());
}

/// A wire nonce of another length is refused before the provider sees it.
#[test]
fn a_wire_nonce_of_another_length_is_refused() {
    let _guard = recorder_guard();
    let (ty, ep) = sealed_type(ReliableMode::None);
    let pkt = Packet::new(ty, &[ep], "E2E_HOP_SRC", 1_000, Arc::from([5u8, 6, 7, 8])).unwrap();
    let seal = Some(wire_format::E2eSealConfig::for_test(
        ORIGIN_KEY,
        "E2E_HOP_SRC",
    ));
    let frame = wire_format::pack_routed_packet(&pkt, None, None, &[], seal).unwrap();
    // The sealed section starts with the key id, the payload length and the
    // nonce length (12): find that run and declare 13.
    let at = frame
        .windows(3)
        .position(|w| w == [ORIGIN_KEY as u8, 4, 12])
        .expect("sealed section");
    let mut bad = frame[..at + 2].to_vec();
    bad.push(13);
    bad.extend_from_slice(&frame[at + 3..at + 3 + 12]);
    bad.push(0);
    bad.extend_from_slice(&frame[at + 3 + 12..frame.len() - 4]);
    let crc = crc32fast::hash(&bad);
    bad.extend_from_slice(&crc.to_le_bytes());
    OPEN_NONCE_LENS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    assert!(wire_format::unpack_packet(&bad).is_err());
    assert!(
        OPEN_NONCE_LENS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty(),
        "the provider was handed a nonce of the wire's choosing"
    );
    assert_eq!(
        wire_format::unpack_packet(&frame).unwrap().payload(),
        &[5, 6, 7, 8]
    );
}

// ---------------------------------------------------------------------------
// A small network of routers on a shared clock.
// ---------------------------------------------------------------------------

type Wire = Arc<Mutex<VecDeque<(usize, usize, Vec<u8>)>>>;

pub(crate) struct Net {
    pub now: Arc<AtomicU64>,
    pub nodes: Vec<Router>,
    wire: Wire,
    /// Frames lost per call to `lossy`: drop every n-th frame (0: none).
    pub drop_every: Arc<AtomicU64>,
    sent: Arc<AtomicU64>,
    pub errors: Arc<Mutex<Vec<TelemetryError>>>,
}

impl Net {
    pub(crate) fn new() -> Self {
        Self {
            now: Arc::new(AtomicU64::new(10_000)),
            nodes: Vec::new(),
            wire: Arc::new(Mutex::new(VecDeque::new())),
            drop_every: Arc::new(AtomicU64::new(0)),
            sent: Arc::new(AtomicU64::new(0)),
            errors: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(crate) fn add(&mut self, cfg: RouterConfig) -> usize {
        let now = self.now.clone();
        self.nodes.push(Router::new_with_clock(
            cfg,
            Box::new(move || now.load(Ordering::SeqCst)),
        ));
        self.nodes.len() - 1
    }

    fn half(&self, from: usize, to: usize, peer: Arc<Mutex<Option<usize>>>) -> usize {
        let wire = self.wire.clone();
        let drop_every = self.drop_every.clone();
        let sent = self.sent.clone();
        self.nodes[from].add_side_packed_with_options(
            format!("link_{from}_{to}"),
            move |bytes: &[u8]| {
                let n = sent.fetch_add(1, Ordering::SeqCst) + 1;
                let every = drop_every.load(Ordering::SeqCst);
                if every != 0 && n.is_multiple_of(every) {
                    return Ok(());
                }
                let side = peer.lock().unwrap().expect("linked");
                wire.lock().unwrap().push_back((to, side, bytes.to_vec()));
                Ok(())
            },
            // Hop-by-hop reliability on: every hop writes its own reliable
            // header (sequence and ACK) into the frames it forwards.
            RouterSideOptions {
                reliable_enabled: true,
                ..RouterSideOptions::default()
            },
        )
    }

    /// A bidirectional link between `a` and `b`.
    pub(crate) fn link(&mut self, a: usize, b: usize) {
        let at_a = Arc::new(Mutex::new(None));
        let at_b = Arc::new(Mutex::new(None));
        let side_a = self.half(a, b, at_b.clone());
        let side_b = self.half(b, a, at_a.clone());
        *at_a.lock().unwrap() = Some(side_a);
        *at_b.lock().unwrap() = Some(side_b);
    }

    /// Deliver queued frames and run every router until nothing moves.
    pub(crate) fn pump(&self) {
        for _ in 0..500 {
            let mut moved = false;
            loop {
                let next = self.wire.lock().unwrap().pop_front();
                let Some((node, side, bytes)) = next else {
                    break;
                };
                moved = true;
                if let Err(e) = self.nodes[node].rx_packed_from_side(&bytes, side) {
                    self.errors.lock().unwrap().push(e);
                }
            }
            for node in &self.nodes {
                if let Err(e) = node.process_all_queues() {
                    self.errors.lock().unwrap().push(e);
                }
            }
            if !moved && self.wire.lock().unwrap().is_empty() {
                return;
            }
        }
    }

    /// Advance the clock `ms` in `step` steps, pumping after each.
    pub(crate) fn run(&self, ms: u64, step: u64) {
        let mut t = 0;
        while t < ms {
            self.now.fetch_add(step, Ordering::SeqCst);
            self.pump();
            t += step;
        }
    }
}

pub(crate) type Hits = Arc<Mutex<Vec<Vec<u8>>>>;

pub(crate) fn endpoint_cfg(name: &str, ep: DataEndpoint, hits: &Hits) -> RouterConfig {
    let hits = hits.clone();
    RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, move |pkt| {
        hits.lock().unwrap().push(pkt.payload().to_vec());
        Ok(())
    })])
    .with_sender(name)
    .with_e2e_encryption(RouterE2eEncryptionMode::Preferred)
    .with_e2e_key_id(ORIGIN_KEY)
}

pub(crate) fn origin_cfg(name: &str) -> RouterConfig {
    RouterConfig::default()
        .with_sender(name)
        .with_e2e_encryption(RouterE2eEncryptionMode::Preferred)
        .with_e2e_key_id(ORIGIN_KEY)
}

/// A transit router: no handler for the stream; `keyed` relays could seal.
pub(crate) fn relay_cfg(name: &str, keyed: bool) -> RouterConfig {
    let cfg = RouterConfig::default().with_sender(name);
    if keyed {
        cfg.with_e2e_encryption(RouterE2eEncryptionMode::Preferred)
            .with_e2e_key_id(RELAY_KEY)
    } else {
        cfg.with_e2e_encryption(RouterE2eEncryptionMode::Disabled)
    }
}

/// origin -> `relays` transit routers in a chain -> endpoint; `n` sealed
/// frames of `mode`, with every `drop_every`-th frame on the wire lost.
fn chain(tag: &str, mode: ReliableMode, relays: usize, keyed: bool, drop_every: u64) -> Net {
    let (ty, ep) = sealed_type(mode);
    let hits: Hits = Arc::new(Mutex::new(Vec::new()));
    let mut net = Net::new();
    let origin = net.add(origin_cfg(&format!("E2E_{tag}_ORIGIN")));
    let mut prev = origin;
    for i in 0..relays {
        let relay = net.add(relay_cfg(&format!("E2E_{tag}_RELAY_{i}"), keyed));
        net.link(prev, relay);
        prev = relay;
    }
    let end = net.add(endpoint_cfg(&format!("E2E_{tag}_END"), ep, &hits));
    net.link(prev, end);
    net.run(3_000, 100);
    net.drop_every.store(drop_every, Ordering::SeqCst);
    seals().clear();
    const N: u8 = 12;
    for v in 0..N {
        net.nodes[origin].log(ty, &[v, 1, 2, 3]).unwrap();
        net.run(50, 10);
    }
    net.run(30_000, 100);
    let mut got: Vec<u8> = hits.lock().unwrap().iter().map(|p| p[0]).collect();
    got.sort_unstable();
    let auth: Vec<_> = net
        .errors
        .lock()
        .unwrap()
        .iter()
        .filter(|e| matches!(e, TelemetryError::HandlerError("crypto open")))
        .cloned()
        .collect();
    assert!(auth.is_empty(), "{tag}: frames failed to open: {auth:?}");
    if mode != ReliableMode::None || drop_every == 0 {
        assert_eq!(
            got,
            (0..N).collect::<Vec<_>>(),
            "{tag}: every sealed frame delivered once"
        );
    } else {
        assert!(
            got.windows(2).all(|w| w[0] < w[1]),
            "{tag}: delivered twice"
        );
    }
    assert_no_nonce_reuse(tag);
    net
}

#[test]
fn sealed_frames_open_after_keyless_relays_rewrite_the_hop_header() {
    let _guard = recorder_guard();
    for (mode, tag) in [
        (ReliableMode::None, "PLAIN"),
        (ReliableMode::Unordered, "UNORD"),
        (ReliableMode::Ordered, "ORD"),
    ] {
        for relays in [1, 2] {
            chain(&format!("KL{relays}_{tag}"), mode, relays, false, 0);
        }
    }
}

#[test]
fn sealed_reliable_frames_survive_loss_and_retransmission_through_relays() {
    let _guard = recorder_guard();
    for (mode, tag) in [
        (ReliableMode::None, "PLAIN"),
        (ReliableMode::Unordered, "UNORD"),
        (ReliableMode::Ordered, "ORD"),
    ] {
        chain(&format!("LOSS_{tag}"), mode, 2, false, 5);
    }
}

#[test]
fn a_keyed_relay_forwards_sealed_frames_without_sealing_again() {
    let _guard = recorder_guard();
    for (mode, tag) in [
        (ReliableMode::None, "PLAIN"),
        (ReliableMode::Ordered, "ORD"),
    ] {
        chain(&format!("KEYED_{tag}"), mode, 2, true, 0);
        assert_eq!(
            seal_count(RELAY_KEY),
            0,
            "{tag}: a keyed relay sealed a frame its origin had sealed"
        );
        assert!(seal_count(ORIGIN_KEY) > 0);
    }
}

// ---------------------------------------------------------------------------
// Seal nonces across reboots and clock steps.
// ---------------------------------------------------------------------------

fn sealing_router(name: &str) -> Router {
    Router::new_with_clock(origin_cfg(name), Box::new(|| 0))
}

/// The nonce of every seal since the last `recorder_guard`, in order.
fn sealed_nonces() -> Vec<Vec<u8>> {
    seals().iter().map(|s| s.1.clone()).collect()
}

fn assert_distinct(what: &str, nonces: &[Vec<u8>]) {
    for (i, n) in nonces.iter().enumerate() {
        assert!(
            !nonces[..i].contains(n),
            "{what}: nonce {n:02x?} sealed twice"
        );
    }
}

#[test]
fn a_rebooted_node_with_the_same_clock_never_repeats_a_seal_nonce() {
    // An embedded board's clock restarts from zero at every boot, so its
    // packets reuse timestamps (and packet nonces) of its previous run.
    let _guard = recorder_guard();
    let (ty, ep) = sealed_type(ReliableMode::None);
    for boot in 0..3u8 {
        let node = sealing_router("E2E_REBOOT_NODE");
        for i in 0..4u8 {
            let pkt = Packet::new(ty, &[ep], "E2E_REBOOT_NODE", 5, Arc::from([boot, i, 0, 0]))
                .unwrap()
                .with_nonce(42);
            node.pack_packet_for_router(&pkt, None).unwrap();
        }
    }
    let nonces = sealed_nonces();
    assert_eq!(nonces.len(), 12);
    assert_distinct("reboots", &nonces);
}

#[test]
fn a_backward_clock_step_never_repeats_a_seal_nonce() {
    // Time sync steps the clock back, or the application stamps two packets
    // alike: same type, sender, timestamp and packet nonce.
    let _guard = recorder_guard();
    let (ty, ep) = sealed_type(ReliableMode::None);
    let node = sealing_router("E2E_STEP_NODE");
    for ts in [2_000u64, 1_000, 2_000, 1_000] {
        for i in 0..3u8 {
            let pkt = Packet::new(ty, &[ep], "E2E_STEP_NODE", ts, Arc::from([i, 9, 9, 9]))
                .unwrap()
                .with_nonce(7);
            node.pack_packet_for_router(&pkt, None).unwrap();
        }
    }
    let nonces = sealed_nonces();
    assert_eq!(nonces.len(), 12);
    assert_distinct("clock steps", &nonces);
}

#[test]
fn sealing_is_refused_without_boot_entropy_or_when_the_counter_runs_out() {
    let _guard = recorder_guard();
    let (ty, ep) = sealed_type(ReliableMode::None);
    let pkt = Packet::new(ty, &[ep], "E2E_REFUSE", 1, Arc::from([1u8, 2, 3, 4])).unwrap();
    // An embedded board given neither a boot counter nor entropy.
    let mut seal = wire_format::E2eSealConfig::for_test(ORIGIN_KEY, "E2E_REFUSE");
    seal.salt &= !crate::router::E2E_SALT_ENTROPY;
    assert!(wire_format::pack_routed_packet(&pkt, None, None, &[], Some(seal)).is_err());
    // The last nonce of a process.
    let seal = wire_format::E2eSealConfig::for_test(ORIGIN_KEY, "E2E_REFUSE");
    wire_format::set_e2e_seal_count(u32::MAX - 1);
    assert!(wire_format::pack_routed_packet(&pkt, None, None, &[], Some(seal)).is_ok());
    assert!(wire_format::pack_routed_packet(&pkt, None, None, &[], Some(seal)).is_err());
    wire_format::set_e2e_seal_count(0);
    assert!(seals().len() == 1, "no seal without a fresh nonce");
}

#[test]
fn a_relayed_frame_keeps_its_packet_nonce() {
    // The packet nonce field belongs to the frame's origin; relays (keyed,
    // keyless, sealed or plaintext frames) never assign or rewrite it.
    let _guard = recorder_guard();
    let (ty, ep) = sealed_type(ReliableMode::Unordered);
    for (keyed_origin, keyed_relay) in [(true, true), (true, false), (false, true), (false, false)]
    {
        let origin = Router::new_with_clock(
            origin_cfg("E2E_PN_ORIGIN").with_e2e_encryption(if keyed_origin {
                RouterE2eEncryptionMode::Preferred
            } else {
                RouterE2eEncryptionMode::RequiredOnly
            }),
            Box::new(|| 0),
        );
        let relay = Router::new_with_clock(relay_cfg("E2E_PN_RELAY", keyed_relay), Box::new(|| 0));
        let input =
            relay.add_side_packed_with_options("in", |_| Ok(()), RouterSideOptions::default());
        let out = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let tap = out.clone();
        let to_end = relay.add_side_packed_with_options(
            "out",
            move |b: &[u8]| {
                tap.lock().unwrap().push(b.to_vec());
                Ok(())
            },
            RouterSideOptions::default(),
        );
        let announce = crate::discovery::build_discovery_announce("E2E_PN_END", 0, &[ep]).unwrap();
        relay.rx_from_side(&announce, to_end).unwrap();
        relay.process_all_queues().unwrap();
        let mut pkt = Packet::new(ty, &[ep], "E2E_PN_ORIGIN", 4_000, Arc::from([1u8, 2, 3, 4]))
            .unwrap()
            .with_nonce(1_234);
        pkt.set_reliable_origin(Some(wire_format::ReliableOrigin { epoch: 3, seq: 9 }));
        let frame = origin.pack_packet_for_router(&pkt, None).unwrap();
        assert_eq!(wire_format::frame_is_sealed(&frame), keyed_origin);
        relay.rx_packed_from_side(&frame, input).unwrap();
        relay.process_all_queues().unwrap();
        let nonce_of = |f: &[u8]| {
            crate::wire_format::parse_frame_header(&f[..f.len() - 4])
                .unwrap()
                .nonce
        };
        let forwarded: Vec<Vec<u8>> = out
            .lock()
            .unwrap()
            .iter()
            .filter(|f| wire_format::peek_routing_frame_info(f).is_ok_and(|i| i.envelope.ty == ty))
            .cloned()
            .collect();
        assert!(
            !forwarded.is_empty(),
            "{keyed_origin}/{keyed_relay}: not forwarded"
        );
        for f in &forwarded {
            assert_eq!(nonce_of(f), 1_234, "{keyed_origin}/{keyed_relay}");
            // A relay never seals: a sealed frame stays as its origin sealed
            // it, and plaintext stays plaintext (a keyed relay sealing
            // another origin's plaintext would vouch for a frame it cannot
            // authenticate).
            assert_eq!(wire_format::frame_is_sealed(f), keyed_origin);
            if keyed_origin {
                let sealed_part = |f: &[u8]| {
                    let h = crate::wire_format::parse_frame_header(&f[..f.len() - 4]).unwrap();
                    f[h.payload_off..f.len() - 4].to_vec()
                };
                assert_eq!(sealed_part(f), sealed_part(&frame), "sealed again");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Duplicate suppression only after authentication.
// ---------------------------------------------------------------------------

#[test]
fn a_sealed_frame_that_fails_to_open_moves_no_window() {
    let _guard = recorder_guard();
    let (ty, ep) = sealed_type(ReliableMode::None);
    let hits: Hits = Arc::new(Mutex::new(Vec::new()));
    let mut net = Net::new();
    let origin = net.add(origin_cfg("E2E_AUTH_ORIGIN"));
    let end = net.add(endpoint_cfg("E2E_AUTH_END", ep, &hits));
    let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let tap = captured.clone();
    net.nodes[origin].add_side_packed_with_options(
        "tap",
        move |bytes: &[u8]| {
            tap.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions::default(),
    );
    let side =
        net.nodes[end].add_side_packed_with_options("in", |_| Ok(()), RouterSideOptions::default());
    let send = |v: u8| -> Vec<u8> {
        net.nodes[origin].log(ty, &[v, 0, 0, 0]).unwrap();
        captured
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|f| wire_format::peek_routing_frame_info(f).is_ok_and(|i| i.envelope.ty == ty))
            .unwrap()
            .clone()
    };
    let rx = |frame: &[u8]| {
        net.nodes[end]
            .rx_packed_from_side(frame, side)
            .and_then(|()| net.nodes[end].process_all_queues())
    };
    let first = send(1);
    rx(&first).unwrap();
    let origin_of = |f: &[u8]| {
        wire_format::peek_routing_frame_info(f)
            .unwrap()
            .origin(f)
            .unwrap()
    };
    let o = origin_of(&first);
    // Forged frames that cannot open: the next sequence (to make the
    // genuine frame look like a copy), a sequence far ahead, a new epoch.
    for forged in [
        wire_format::ReliableOrigin {
            epoch: o.epoch,
            seq: o.seq + 1,
        },
        wire_format::ReliableOrigin {
            epoch: o.epoch,
            seq: o.seq.wrapping_add(30_000),
        },
        wire_format::ReliableOrigin {
            epoch: o.epoch ^ 0x0F0F,
            seq: 1,
        },
    ] {
        let bad = wire_format::with_reliable_origin(&first, forged)
            .unwrap()
            .unwrap();
        // Refused, or a copy (by its sealed section) of one refused before.
        let _ = rx(&bad);
        assert_eq!(
            hits.lock().unwrap().len(),
            1,
            "a forged sealed frame opened"
        );
    }
    let stats = net.nodes[end].export_runtime_stats().reliable.anti_replay;
    let second = send(2);
    assert_eq!(origin_of(&second).seq, o.seq + 1);
    rx(&second).unwrap();
    assert_eq!(
        hits.lock()
            .unwrap()
            .iter()
            .map(|p| p[0])
            .collect::<Vec<_>>(),
        [1, 2],
        "the genuine frame after the forged ones was dropped ({stats:?})"
    );
    // Judged by the window exactly, as if the forged frames never came: no
    // packet-ID fallback was needed and a copy is a duplicate.
    let after = net.nodes[end].export_runtime_stats().reliable.anti_replay;
    assert_eq!(after.stale, 0);
    let _ = rx(&second);
    assert_eq!(hits.lock().unwrap().len(), 2);
}

#[test]
fn a_tampered_copy_of_a_sealed_frame_arriving_first_does_not_mark_it_seen() {
    // The genuine frame's exact header and origin with its ciphertext
    // altered: it fails to open, and neither the window nor the packet-ID
    // caches (a sealed frame's ID is taken from its opened payload) keep a
    // mark that would make the genuine frame a duplicate.
    let _guard = recorder_guard();
    for mode in [
        ReliableMode::None,
        ReliableMode::Unordered,
        ReliableMode::Ordered,
    ] {
        let (ty, ep) = sealed_type(mode);
        let hits: Hits = Arc::new(Mutex::new(Vec::new()));
        let origin = Router::new_with_clock(origin_cfg("E2E_TAMPER_ORIGIN"), Box::new(|| 0));
        let wire = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let tap = wire.clone();
        origin.add_side_packed_with_options(
            "out",
            move |b: &[u8]| {
                tap.lock().unwrap().push(b.to_vec());
                Ok(())
            },
            RouterSideOptions::default(),
        );
        let end = Router::new_with_clock(endpoint_cfg("E2E_TAMPER_END", ep, &hits), Box::new(|| 0));
        let side = end.add_side_packed_with_options("in", |_| Ok(()), RouterSideOptions::default());
        origin.log(ty, &[7u8, 0, 0, 0]).unwrap();
        origin.process_all_queues().unwrap();
        let genuine = wire
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|f| wire_format::peek_routing_frame_info(f).is_ok_and(|i| i.envelope.ty == ty))
            .unwrap()
            .clone();
        let mut tampered = genuine.clone();
        let n = tampered.len() - 4;
        tampered[n - 1] ^= 0x01;
        let crc = crc32fast::hash(&tampered[..n]);
        tampered[n..].copy_from_slice(&crc.to_le_bytes());
        let rx = |f: &[u8]| {
            end.rx_packed_from_side(f, side)
                .and_then(|()| end.process_all_queues())
        };
        assert!(rx(&tampered).is_err(), "{mode:?}: tampered frame opened");
        // A copy of a frame that did not open is dropped as such.
        let _ = rx(&tampered);
        assert!(
            hits.lock().unwrap().is_empty(),
            "{mode:?}: tampered frame opened"
        );
        rx(&genuine).unwrap();
        assert_eq!(
            hits.lock().unwrap().len(),
            1,
            "{mode:?}: genuine frame dropped"
        );
        let _ = rx(&genuine);
        assert_eq!(hits.lock().unwrap().len(), 1, "{mode:?}: copy redelivered");
    }
}

// ---------------------------------------------------------------------------
// Plaintext where a sealed frame is due.
// ---------------------------------------------------------------------------

pub(crate) fn required_type() -> (DataType, DataEndpoint) {
    let (_, ep) = sealed_type(ReliableMode::None);
    let ty = DataType(3_924);
    if DataType::try_named("E2E_HOP_REQUIRED").is_none() {
        register_data_type_id_with_description_and_e2e_encryption(
            ty,
            "E2E_HOP_REQUIRED",
            "sealed-only test stream",
            MessageElement::Static(4, MessageDataType::UInt8, MessageClass::Data),
            &[ep],
            ReliableMode::None,
            10,
            E2eEncryptionPolicy::RequireOn,
        )
        .unwrap();
    }
    (ty, ep)
}

/// A plaintext frame of `ty` from `sender` with a fresh origin.
fn plaintext(ty: DataType, ep: DataEndpoint, sender: &str, seq: u16, v: u8) -> Vec<u8> {
    let mut pkt = Packet::new(
        ty,
        &[ep],
        sender,
        1_000 + u64::from(seq),
        Arc::from([v, 0, 0, 0]),
    )
    .unwrap();
    pkt.set_reliable_origin(Some(wire_format::ReliableOrigin { epoch: 77, seq }));
    wire_format::pack_routed_packet(&pkt, None, None, &[], None)
        .unwrap()
        .to_vec()
}

#[test]
fn plaintext_of_a_sealed_only_type_is_never_consumed() {
    let _guard = recorder_guard();
    let (ty, ep) = required_type();
    let hits: Hits = Arc::new(Mutex::new(Vec::new()));
    for mode in [
        RouterE2eEncryptionMode::RequiredOnly,
        RouterE2eEncryptionMode::Preferred,
        RouterE2eEncryptionMode::ForceAll,
    ] {
        let end = Router::new_with_clock(
            endpoint_cfg("E2E_REQ_END", ep, &hits).with_e2e_encryption(mode),
            Box::new(|| 0),
        );
        let side = end.add_side_packed_with_options("in", |_| Ok(()), RouterSideOptions::default());
        let frame = plaintext(ty, ep, "E2E_REQ_FORGER", 1, 9);
        let result = end
            .rx_packed_from_side(&frame, side)
            .and_then(|()| end.process_all_queues());
        assert!(result.is_err(), "{mode:?}: plaintext accepted");
        assert!(
            hits.lock().unwrap().is_empty(),
            "{mode:?}: plaintext delivered"
        );
    }
}

#[test]
fn plaintext_from_a_source_that_sealed_before_is_a_counted_downgrade() {
    let _guard = recorder_guard();
    let (ty, ep) = sealed_type(ReliableMode::None);
    let hits: Hits = Arc::new(Mutex::new(Vec::new()));
    let end = Router::new_with_clock(endpoint_cfg("E2E_DG_END", ep, &hits), Box::new(|| 0));
    let side = end.add_side_packed_with_options("in", |_| Ok(()), RouterSideOptions::default());
    let rx = |frame: &[u8]| {
        end.rx_packed_from_side(frame, side)
            .and_then(|()| end.process_all_queues())
    };
    let wire = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let tap = wire.clone();
    let sealer = Router::new_with_clock(origin_cfg("E2E_DG_SEALER"), Box::new(|| 0));
    sealer.add_side_packed_with_options(
        "out",
        move |b: &[u8]| {
            tap.lock().unwrap().push(b.to_vec());
            Ok(())
        },
        RouterSideOptions::default(),
    );
    sealer.log(ty, &[1u8, 0, 0, 0]).unwrap();
    let sealed = wire
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|f| wire_format::peek_routing_frame_info(f).is_ok_and(|i| i.envelope.ty == ty))
        .unwrap()
        .clone();
    assert!(wire_format::frame_is_sealed(&sealed));
    // A source never seen sealing may send plaintext (the type prefers
    // sealing, it does not require it).
    rx(&plaintext(ty, ep, "E2E_DG_PLAIN", 1, 2)).unwrap();
    // An unopenable sealed frame claiming the sealer proves nothing: its
    // plaintext is still taken.
    let mut forged = sealed.clone();
    let n = forged.len() - 4;
    forged[n - 1] ^= 0x40;
    let crc = crc32fast::hash(&forged[..n]);
    forged[n..].copy_from_slice(&crc.to_le_bytes());
    assert!(rx(&forged).is_err());
    rx(&plaintext(ty, ep, "E2E_DG_SEALER", 40, 3)).unwrap();
    let downgrades = |r: &Router| {
        r.export_runtime_stats()
            .reliable
            .anti_replay
            .plaintext_downgrades
    };
    assert_eq!(downgrades(&end), 0);
    // The sealer's frame opens; plaintext claiming the sealer is then a
    // downgrade: delivered (authenticate and alarm, never drop) and counted.
    rx(&sealed).unwrap();
    rx(&plaintext(ty, ep, "E2E_DG_SEALER", 50, 4)).unwrap();
    assert_eq!(
        hits.lock()
            .unwrap()
            .iter()
            .map(|p| p[0])
            .collect::<Vec<_>>(),
        [2, 3, 1, 4]
    );
    assert_eq!(downgrades(&end), 1);
    // A router that takes such plaintext as ordinary runs RequiredOnly.
    let lax_hits: Hits = Arc::new(Mutex::new(Vec::new()));
    let lax = Router::new_with_clock(
        endpoint_cfg("E2E_DG_LAX", ep, &lax_hits)
            .with_e2e_encryption(RouterE2eEncryptionMode::RequiredOnly),
        Box::new(|| 0),
    );
    let lax_side = lax.add_side_packed_with_options("in", |_| Ok(()), RouterSideOptions::default());
    lax.rx_packed_from_side(&sealed, lax_side).unwrap();
    lax.rx_packed_from_side(&plaintext(ty, ep, "E2E_DG_SEALER", 51, 5), lax_side)
        .unwrap();
    lax.process_all_queues().unwrap();
    assert_eq!(lax_hits.lock().unwrap().len(), 2);
    assert_eq!(downgrades(&lax), 0);
}
