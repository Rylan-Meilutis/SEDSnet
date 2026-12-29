//! One injected frame must not silence a source, plaintext or sealed. The
//! anti-replay window is judged before any authentication (a sealed frame
//! before it is opened), so a frame carrying a victim's source address and a
//! forged origin (a new boot epoch, a sequence far ahead; plaintext, which
//! needs no key, or a sealed frame that will not open) moves the victim's
//! window. The victim's genuine frames that follow, an urgent reliable
//! command among them, are still delivered exactly once, and a genuine
//! restart is still heard at its first frame.

use crate::config::{DataEndpoint, DataType};
use crate::router::RouterE2eEncryptionMode;
use crate::router::{EndpointHandler, Router, RouterConfig, RouterSideOptions};
use crate::tests::e2e_transit_crypto::{ORIGIN_KEY, recorder_guard};
use crate::wire_format::{ReliableOrigin, with_reliable_origin};
use crate::{E2eEncryptionPolicy, MessageClass, MessageDataType, MessageElement, ReliableMode};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// An urgent reliable command (Unordered, like a typical abort) and a
/// best-effort liveness stream, both to one endpoint, sealed by routers in
/// `Preferred` mode and plaintext from routers with E2E disabled.
fn schema() -> (DataType, DataType, DataEndpoint) {
    static IDS: OnceLock<(DataType, DataType, DataEndpoint)> = OnceLock::new();
    *IDS.get_or_init(|| {
        crate::tests::ensure_common_test_schema();
        let ep = crate::config::register_endpoint("FORGE_EP", false).unwrap();
        let element = MessageElement::Static(1, MessageDataType::UInt32, MessageClass::Data);
        let urgent = crate::config::register_data_type_with_description_and_e2e_encryption(
            "FORGE_URGENT_COMMAND",
            "forged-origin test: urgent reliable command",
            element,
            &[ep],
            ReliableMode::Unordered,
            0,
            E2eEncryptionPolicy::PreferOn,
        )
        .unwrap();
        let liveness = crate::config::register_data_type_with_description_and_e2e_encryption(
            "FORGE_LIVENESS",
            "forged-origin test: best-effort liveness",
            element,
            &[ep],
            ReliableMode::None,
            50,
            E2eEncryptionPolicy::PreferOn,
        )
        .unwrap();
        (urgent, liveness, ep)
    })
}

fn side_opts() -> RouterSideOptions {
    RouterSideOptions {
        reliable_enabled: false,
        link_local_enabled: false,
        ..RouterSideOptions::default()
    }
}

type Wire = Arc<Mutex<Vec<Vec<u8>>>>;

/// E2E for a router of a sealed (`true`) or plaintext network.
fn e2e(cfg: RouterConfig, sealed: bool) -> RouterConfig {
    if sealed {
        cfg.with_e2e_encryption(RouterE2eEncryptionMode::Preferred)
            .with_e2e_key_id(ORIGIN_KEY)
    } else {
        cfg.with_e2e_encryption(RouterE2eEncryptionMode::Disabled)
    }
}

fn clocked(cfg: RouterConfig, now: &Arc<AtomicU64>) -> Router {
    let now = now.clone();
    Router::new_with_clock(cfg, Box::new(move || now.load(Ordering::SeqCst)))
}

struct Source {
    router: Router,
    wire: Wire,
}

impl Source {
    fn new(name: &str, now: &Arc<AtomicU64>, sealed: bool) -> Self {
        let router = clocked(e2e(RouterConfig::default().with_sender(name), sealed), now);
        let wire: Wire = Arc::new(Mutex::new(Vec::new()));
        let out = wire.clone();
        router.add_side_packed_with_options(
            "out",
            move |bytes: &[u8]| {
                out.lock().unwrap().push(bytes.to_vec());
                Ok(())
            },
            side_opts(),
        );
        Self { router, wire }
    }

    fn send(&self, ty: DataType, value: u32) -> Vec<u8> {
        self.router
            .log_ts(ty, u64::from(value) + 10_000, &[value])
            .unwrap();
        self.router.process_all_queues().unwrap();
        let wire = self.wire.lock().unwrap();
        wire.iter()
            .rev()
            .find(|frame| {
                crate::wire_format::peek_routing_frame_info(frame)
                    .is_ok_and(|info| info.envelope.ty == ty)
            })
            .expect("frame sent")
            .clone()
    }
}

struct Sink {
    router: Router,
    side: usize,
    hits: Arc<Mutex<Vec<(DataType, u32)>>>,
}

impl Sink {
    fn new(name: &str, now: &Arc<AtomicU64>, sealed: bool) -> Self {
        let (_, _, ep) = schema();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let seen = hits.clone();
        let router = clocked(
            e2e(
                RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, move |pkt| {
                    seen.lock().unwrap().push((
                        pkt.data_type(),
                        u32::from_le_bytes(pkt.payload()[..4].try_into().unwrap()),
                    ));
                    Ok(())
                })])
                .with_sender(name),
                sealed,
            ),
            now,
        );
        let side = router.add_side_packed_with_options("radio", |_| Ok(()), side_opts());
        Self { router, side, hits }
    }

    /// Receive `frame`; a frame the router refuses (one that does not
    /// open, or plaintext where sealing is due) is simply not delivered.
    fn rx(&self, frame: &[u8]) {
        let _ = self
            .router
            .rx_packed_from_side(frame, self.side)
            .and_then(|()| self.router.process_all_queues());
    }

    fn delivered(&self, ty: DataType, value: u32) -> usize {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|hit| **hit == (ty, value))
            .count()
    }
}

fn origin_of(frame: &[u8]) -> ReliableOrigin {
    crate::wire_format::peek_routing_frame_info(frame)
        .unwrap()
        .origin(frame)
        .expect("application frames carry an origin")
}

/// `frame` re-stamped with `origin` (CRC refreshed): what an attacker who
/// heard one of the victim's frames can put on the air.
fn forge(frame: &[u8], origin: ReliableOrigin) -> Vec<u8> {
    with_reliable_origin(frame, origin)
        .unwrap()
        .unwrap()
        .to_vec()
}

fn other_epoch(epoch: u16, n: u16) -> u16 {
    let forged = epoch ^ (0x5A5A_u16.wrapping_add(n));
    if forged == 0 { 1 } else { forged }
}

/// What the attacker heard: one of the victim's sealed frames and a
/// plaintext frame under the victim's name (anyone can build one).
struct Heard {
    sealed: Vec<u8>,
    plain: Vec<u8>,
}

/// Both kinds of forgery of `origin`: plaintext, and a sealed frame
/// re-stamped (it will not open).
fn forge_both(heard: &Heard, origin: ReliableOrigin) -> Vec<Vec<u8>> {
    vec![forge(&heard.plain, origin), forge(&heard.sealed, origin)]
}

/// A victim (sealed, then plaintext) streams, the attacker injects
/// `forged` frames, the victim's genuine traffic (liveness and an urgent
/// command) must still arrive once.
fn assert_victim_still_heard(name: &str, forged: impl Fn(&Heard) -> Vec<Vec<u8>>) {
    for sealed in [true, false] {
        victim_still_heard(&format!("{name}_{sealed}"), sealed, &forged);
    }
}

fn victim_still_heard(name: &str, sealed: bool, forged: &impl Fn(&Heard) -> Vec<Vec<u8>>) {
    let _guard = recorder_guard();
    let (urgent, liveness, _) = schema();
    let now = Arc::new(AtomicU64::new(1_000));
    let victim = Source::new(&format!("FORGE_SRC_{name}"), &now, sealed);
    let impostor = Source::new(&format!("FORGE_SRC_{name}"), &now, false);
    let sink = Sink::new(&format!("FORGE_SINK_{name}"), &now, sealed);
    let mut last = Vec::new();
    for v in 1..=40 {
        last = victim.send(liveness, v);
        assert_eq!(crate::wire_format::frame_is_sealed(&last), sealed);
        sink.rx(&last);
        now.fetch_add(10, Ordering::SeqCst);
    }
    let heard = Heard {
        sealed: last,
        plain: impostor.send(liveness, 999),
    };
    for frame in forged(&heard) {
        sink.rx(&frame);
    }
    if sealed {
        // Plaintext claiming a source that seals is delivered (authenticate
        // and alarm, never drop), and every such delivery is counted.
        let delivered = sink.delivered(liveness, 999) as u64;
        let counted = sink
            .router
            .export_runtime_stats()
            .reliable
            .anti_replay
            .plaintext_downgrades;
        assert_eq!(delivered, counted, "{name}: a downgrade went uncounted");
    }
    now.fetch_add(10, Ordering::SeqCst);
    let command = victim.send(urgent, 7);
    sink.rx(&command);
    for v in 41..=80 {
        sink.rx(&victim.send(liveness, v));
        now.fetch_add(10, Ordering::SeqCst);
    }
    assert_eq!(
        sink.delivered(urgent, 7),
        1,
        "{name}: the urgent command after the forged frame was dropped ({:?})",
        sink.router.export_runtime_stats().reliable.anti_replay
    );
    assert!(
        (41..=80).all(|v| sink.delivered(liveness, v) == 1),
        "{name}: liveness after the forged frame was dropped"
    );
    // Copies are still recognised.
    sink.rx(&command);
    assert_eq!(sink.delivered(urgent, 7), 1, "{name}: copy redelivered");
}

#[test]
fn a_forged_new_boot_epoch_does_not_silence_the_source() {
    assert_victim_still_heard("EPOCH", |seen| {
        let o = origin_of(&seen.sealed);
        forge_both(
            seen,
            ReliableOrigin {
                epoch: other_epoch(o.epoch, 0),
                seq: 1,
            },
        )
    });
}

#[test]
fn forged_epochs_in_turn_do_not_silence_the_source() {
    assert_victim_still_heard("EPOCHS", |seen| {
        let o = origin_of(&seen.sealed);
        (0..3)
            .flat_map(|n| {
                forge_both(
                    seen,
                    ReliableOrigin {
                        epoch: other_epoch(o.epoch, n),
                        seq: 1 + n,
                    },
                )
            })
            .collect()
    });
}

#[test]
fn a_forged_sequence_far_ahead_does_not_silence_the_source() {
    assert_victim_still_heard("AHEAD", |seen| {
        let o = origin_of(&seen.sealed);
        forge_both(
            seen,
            ReliableOrigin {
                epoch: o.epoch,
                seq: o.seq.wrapping_add(30_000),
            },
        )
    });
}

#[test]
fn a_genuine_restart_is_still_heard_at_its_first_frame() {
    let _guard = recorder_guard();
    let (urgent, liveness, _) = schema();
    let now = Arc::new(AtomicU64::new(1_000));
    let sink = Sink::new("FORGE_SINK_REBOOT", &now, true);
    let before = Source::new("FORGE_SRC_REBOOT", &now, true);
    for v in 1..=50 {
        sink.rx(&before.send(liveness, v));
        now.fetch_add(10, Ordering::SeqCst);
    }
    let epoch = origin_of(&before.send(liveness, 51)).epoch;
    drop(before);
    let after = Source::new("FORGE_SRC_REBOOT", &now, true);
    let command = after.send(urgent, 9);
    assert_ne!(origin_of(&command).epoch, epoch, "a new boot epoch");
    sink.rx(&command);
    assert_eq!(sink.delivered(urgent, 9), 1, "heard at its first frame");
    sink.rx(&command);
    assert_eq!(sink.delivered(urgent, 9), 1);
    assert_eq!(
        sink.router
            .export_runtime_stats()
            .reliable
            .anti_replay
            .restarts,
        1
    );
}

#[test]
fn a_relay_keeps_forwarding_the_source_after_a_forged_frame() {
    relay_keeps_forwarding(true);
    relay_keeps_forwarding(false);
}

fn relay_keeps_forwarding(sealed: bool) {
    // Source -> keyless relay -> sink; the attacker is heard by the relay.
    // The relay judges transit frames by the same window before forwarding.
    let _guard = recorder_guard();
    let (urgent, liveness, ep) = schema();
    let now = Arc::new(AtomicU64::new(1_000));
    let name = format!("FORGE_SRC_RELAY_{sealed}");
    let victim = Source::new(&name, &now, sealed);
    let impostor = Source::new(&name, &now, false);
    let relay = clocked(
        e2e(RouterConfig::relay().with_sender("FORGE_RELAY"), false),
        &now,
    );
    let radio = relay.add_side_packed_with_options("radio", |_| Ok(()), side_opts());
    let forwarded: Wire = Arc::new(Mutex::new(Vec::new()));
    let out = forwarded.clone();
    let to_sink = relay.add_side_packed_with_options(
        "to_sink",
        move |bytes: &[u8]| {
            out.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        side_opts(),
    );
    let announce =
        crate::discovery::build_discovery_announce(&format!("FORGE_SINK_RELAY_{sealed}"), 0, &[ep])
            .unwrap();
    relay.rx_from_side(&announce, to_sink).unwrap();
    relay.process_all_queues().unwrap();
    let sink = Sink::new(&format!("FORGE_SINK_RELAY_{sealed}"), &now, sealed);
    let pass = |frame: &[u8]| {
        forwarded.lock().unwrap().clear();
        let _ = relay
            .rx_packed_from_side(frame, radio)
            .and_then(|()| relay.process_all_queues());
        for f in forwarded.lock().unwrap().drain(..) {
            sink.rx(&f);
        }
    };
    let mut last = Vec::new();
    for v in 1..=20 {
        last = victim.send(liveness, v);
        pass(&last);
        now.fetch_add(10, Ordering::SeqCst);
    }
    let o = origin_of(&last);
    let plain = impostor.send(liveness, 999);
    for template in [&plain, &last] {
        pass(&forge(
            template,
            ReliableOrigin {
                epoch: other_epoch(o.epoch, 0),
                seq: 1,
            },
        ));
        pass(&forge(
            template,
            ReliableOrigin {
                epoch: o.epoch,
                seq: o.seq.wrapping_add(30_000),
            },
        ));
    }
    let command = victim.send(urgent, 5);
    pass(&command);
    for v in 21..=40 {
        pass(&victim.send(liveness, v));
        now.fetch_add(10, Ordering::SeqCst);
    }
    assert_eq!(sink.delivered(urgent, 5), 1, "relay dropped the command");
    assert!((21..=40).all(|v| sink.delivered(liveness, v) == 1));
    pass(&command);
    assert_eq!(sink.delivered(urgent, 5), 1);
}
