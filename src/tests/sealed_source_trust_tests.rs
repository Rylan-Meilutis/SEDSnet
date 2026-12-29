//! What an unauthenticated frame may change at a receiver of sealed traffic.
//!
//! Plaintext can be sent by anyone claiming any source address, and a sealed
//! frame that does not open proves nothing. Neither may make a later genuine
//! sealed frame look like a copy, roll its source's window, clear what the
//! receiver knows about that source, or be laundered into a sealed frame by
//! a relay. A refused frame is still relayed, and a preferred-sealed type
//! arriving in plaintext from a source that seals is delivered and counted.

use super::e2e_transit_crypto::{
    Hits, ORIGIN_KEY, endpoint_cfg, keystream, origin_cfg, recorder_guard, relay_cfg,
    required_type, sealed_type, tag,
};
use crate::config::{DataType, register_data_type_id_with_description_and_e2e_encryption};
use crate::router::{
    EndpointHandler, NetworkVariablePermissions, Router, RouterConfig, RouterE2eEncryptionMode,
    RouterSideOptions,
};
use crate::wire_format::{self, ReliableOrigin};
use crate::{
    E2eEncryptionPolicy, MessageClass, MessageDataType, MessageElement, ReliableMode,
    TelemetryError, TelemetryResult, packet::Packet,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

type Wire = Arc<Mutex<Vec<Vec<u8>>>>;

fn hits() -> Hits {
    Arc::new(Mutex::new(Vec::new()))
}

fn values(hits: &Hits) -> Vec<u8> {
    hits.lock().unwrap().iter().map(|p| p[0]).collect()
}

/// A test type on the sealed-hop endpoint with `policy` and `mode`.
fn typed(id: u32, name: &str, mode: ReliableMode, policy: E2eEncryptionPolicy) -> DataType {
    let (_, ep) = sealed_type(ReliableMode::None);
    let ty = DataType(id);
    if DataType::try_named(name).is_none() {
        register_data_type_id_with_description_and_e2e_encryption(
            ty,
            name,
            "sealed source trust test stream",
            MessageElement::Static(4, MessageDataType::UInt8, MessageClass::Data),
            &[ep],
            mode,
            10,
            policy,
        )
        .unwrap();
    }
    ty
}

/// Preferred off: plaintext of it is always taken.
fn open_type() -> DataType {
    typed(
        3_931,
        "TRUST_OPEN",
        ReliableMode::None,
        E2eEncryptionPolicy::PreferOff,
    )
}

/// Sealed-only and reliable (receipted end to end).
fn required_reliable_type() -> DataType {
    typed(
        3_932,
        "TRUST_REQUIRED_RELIABLE",
        ReliableMode::Unordered,
        E2eEncryptionPolicy::RequireOn,
    )
}

/// An endpoint only other boards handle (announced on a side by
/// `announce_far`).
fn far_endpoint() -> crate::config::DataEndpoint {
    sealed_type(ReliableMode::None);
    crate::config::DataEndpoint::try_named("TRUST_FAR_EP")
        .unwrap_or_else(|| crate::config::register_endpoint("TRUST_FAR_EP", false).unwrap())
}

/// A type for this board's endpoint and the far one, with `policy`.
fn shared_type(id: u32, name: &str, policy: E2eEncryptionPolicy) -> DataType {
    let (_, ep) = sealed_type(ReliableMode::None);
    let far = far_endpoint();
    let ty = DataType(id);
    if DataType::try_named(name).is_none() {
        register_data_type_id_with_description_and_e2e_encryption(
            ty,
            name,
            "sealed source trust test stream, also for another board",
            MessageElement::Static(4, MessageDataType::UInt8, MessageClass::Data),
            &[ep, far],
            ReliableMode::None,
            10,
            policy,
        )
        .unwrap();
    }
    ty
}

/// A side of `router` toward a board that handles the far endpoint; its
/// transmissions go to `send`.
fn announce_far(
    router: &Router,
    name: &str,
    send: impl Fn(&[u8]) -> TelemetryResult<()> + Send + Sync + 'static,
) -> usize {
    let side = router.add_side_packed_with_options("onward", send, RouterSideOptions::default());
    let announce = crate::discovery::build_discovery_announce(name, 0, &[far_endpoint()]).unwrap();
    router.rx_from_side(&announce, side).unwrap();
    let _ = router.process_all_queues();
    side
}

/// A sealing router named `name` with a side that records what it sends.
fn sealer_with_clock(
    name: &str,
    clock: Box<dyn crate::router::Clock + Send + Sync>,
) -> (Router, Wire) {
    let router = Router::new_with_clock(origin_cfg(name), clock);
    let wire: Wire = Arc::new(Mutex::new(Vec::new()));
    let tap = wire.clone();
    router.add_side_packed_with_options(
        "out",
        move |b: &[u8]| {
            tap.lock().unwrap().push(b.to_vec());
            Ok(())
        },
        RouterSideOptions::default(),
    );
    (router, wire)
}

fn sealer(name: &str) -> (Router, Wire) {
    sealer_with_clock(name, Box::new(|| 0))
}

/// `router` logs `v` as `ty`; the frame it put on the wire.
fn send(router: &Router, wire: &Wire, ty: DataType, v: u8) -> Vec<u8> {
    router.log(ty, &[v, 0, 0, 0]).unwrap();
    router.process_all_queues().unwrap();
    last_of(wire, ty)
}

fn last_of(wire: &Wire, ty: DataType) -> Vec<u8> {
    wire.lock()
        .unwrap()
        .iter()
        .rev()
        .find(|f| wire_format::peek_routing_frame_info(f).is_ok_and(|i| i.envelope.ty == ty))
        .expect("frame of type on the wire")
        .clone()
}

fn origin_of(frame: &[u8]) -> ReliableOrigin {
    wire_format::peek_routing_frame_info(frame)
        .unwrap()
        .origin(frame)
        .unwrap()
}

/// A plaintext frame of `ty` claiming `sender`, with `origin`.
fn plaintext_at(ty: DataType, sender: &str, origin: ReliableOrigin, ts: u64, v: u8) -> Vec<u8> {
    let (_, ep) = sealed_type(ReliableMode::None);
    let mut pkt = Packet::new(ty, &[ep], sender, ts, Arc::from([v, 0, 0, 0])).unwrap();
    pkt.set_reliable_origin(Some(origin));
    wire_format::pack_routed_packet(&pkt, None, None, &[], None)
        .unwrap()
        .to_vec()
}

/// `frame` with its last ciphertext byte changed (and a valid CRC): it no
/// longer opens.
fn tampered(frame: &[u8]) -> Vec<u8> {
    let mut f = frame.to_vec();
    let n = f.len() - 4;
    f[n - 1] ^= 0x01;
    fix_crc(&mut f);
    f
}

fn fix_crc(f: &mut [u8]) {
    let n = f.len() - 4;
    let crc = crc32fast::hash(&f[..n]);
    f[n..].copy_from_slice(&crc.to_le_bytes());
}

/// An endpoint router: deliveries into `hits`, one input side whose
/// transmissions (receipts) are recorded.
struct End {
    router: Router,
    side: usize,
    out: Wire,
}

impl End {
    fn with(cfg: RouterConfig, clock: Box<dyn crate::router::Clock + Send + Sync>) -> Self {
        let router = Router::new_with_clock(cfg, clock);
        let out: Wire = Arc::new(Mutex::new(Vec::new()));
        let tap = out.clone();
        let side = router.add_side_packed_with_options(
            "in",
            move |b: &[u8]| {
                tap.lock().unwrap().push(b.to_vec());
                Ok(())
            },
            RouterSideOptions::default(),
        );
        Self { router, side, out }
    }

    fn new(name: &str, hits: &Hits) -> Self {
        let (_, ep) = sealed_type(ReliableMode::None);
        Self::with(endpoint_cfg(name, ep, hits), Box::new(|| 0))
    }

    fn rx(&self, frame: &[u8]) -> TelemetryResult<()> {
        let received = self.router.rx_packed_from_side(frame, self.side);
        let processed = self.router.process_all_queues();
        received.and(processed)
    }

    fn receipts(&self) -> usize {
        self.out
            .lock()
            .unwrap()
            .iter()
            .filter(|f| {
                wire_format::peek_routing_frame_info(f)
                    .is_ok_and(|i| i.envelope.ty == DataType::ReliableAck)
            })
            .count()
    }
}

// ---------------------------------------------------------------------------
// H1: refused plaintext never marks a window or earns a receipt.
// ---------------------------------------------------------------------------

#[test]
fn a_refused_plaintext_forgery_does_not_silence_the_sealed_frame_it_imitates() {
    let _guard = recorder_guard();
    let (ty, _) = required_type();
    let hits = hits();
    let (origin, wire) = sealer("TRUST_H1_ORIGIN");
    let end = End::new("TRUST_H1_END", &hits);
    end.rx(&send(&origin, &wire, ty, 1)).unwrap();
    let genuine = send(&origin, &wire, ty, 2);
    // A forger who knows the next (epoch, sequence) sends it first, in
    // plaintext: refused (the type is sealed-only).
    let forged = plaintext_at(ty, "TRUST_H1_ORIGIN", origin_of(&genuine), 0, 9);
    assert!(end.rx(&forged).is_err());
    end.rx(&genuine).unwrap();
    assert_eq!(values(&hits), [1, 2], "the genuine frame was silenced");
}

#[test]
fn a_refused_plaintext_retry_is_not_receipted() {
    let _guard = recorder_guard();
    let ty = required_reliable_type();
    let hits = hits();
    let end = End::new("TRUST_H1_ACK_END", &hits);
    let forged = plaintext_at(
        ty,
        "TRUST_H1_ACK_FORGER",
        ReliableOrigin { epoch: 5, seq: 1 },
        0,
        3,
    );
    assert!(end.rx(&forged).is_err());
    // The sender retries; the copy is no more acceptable than the first.
    let _ = end.rx(&forged);
    assert!(hits.lock().unwrap().is_empty());
    assert_eq!(end.receipts(), 0, "a refused frame was receipted");
}

// ---------------------------------------------------------------------------
// H2: forged or replayed epochs never make a recorded frame new.
// ---------------------------------------------------------------------------

#[test]
fn forged_epochs_do_not_make_a_recorded_sealed_frame_new() {
    let _guard = recorder_guard();
    let (ty, _) = sealed_type(ReliableMode::None);
    let open = open_type();
    let hits = hits();
    let (origin, wire) = sealer("TRUST_H2_ORIGIN");
    let end = End::new("TRUST_H2_END", &hits);
    let recorded = send(&origin, &wire, ty, 1);
    end.rx(&recorded).unwrap();
    end.rx(&send(&origin, &wire, ty, 2)).unwrap();
    let epoch = origin_of(&recorded).epoch;
    for (i, forged_epoch) in [epoch ^ 0x0101, epoch ^ 0x0202].into_iter().enumerate() {
        let forged = plaintext_at(
            open,
            "TRUST_H2_ORIGIN",
            ReliableOrigin {
                epoch: forged_epoch,
                seq: 1,
            },
            0,
            10 + i as u8,
        );
        let _ = end.rx(&forged);
    }
    let before = hits.lock().unwrap().len();
    let _ = end.rx(&recorded);
    assert_eq!(
        hits.lock().unwrap().len(),
        before,
        "a recorded sealed frame was delivered again"
    );
}

/// Three boots of one source, then its first boot's frame replayed.
fn replay_after_restarts(flush_recent_ids: bool) {
    let _guard = recorder_guard();
    let (ty, _) = sealed_type(ReliableMode::Unordered);
    let open = open_type();
    let hits = hits();
    let end = End::new("TRUST_H2R_END", &hits);
    let mut recorded = None;
    let mut epochs = Vec::new();
    for boot in 0..3u8 {
        let (origin, wire) = sealer("TRUST_H2R_ORIGIN");
        let frame = send(&origin, &wire, ty, boot);
        epochs.push(origin_of(&frame).epoch);
        end.rx(&frame).unwrap();
        recorded.get_or_insert(frame);
    }
    epochs.dedup();
    assert_eq!(epochs.len(), 3, "boots drew one epoch twice");
    if flush_recent_ids {
        // Frames without an origin are judged by the recent-ID cache alone:
        // enough of them push every earlier ID out of it.
        let (_, ep) = sealed_type(ReliableMode::None);
        for i in 0..300u32 {
            let pkt = Packet::new(
                open,
                &[ep],
                "TRUST_H2R_FILLER",
                0,
                Arc::from([0xFF, i as u8, (i >> 8) as u8, 0]),
            )
            .unwrap();
            let frame = wire_format::pack_routed_packet(&pkt, None, None, &[], None).unwrap();
            let _ = end.rx(&frame);
        }
    }
    let before: Vec<u8> = values(&hits)
        .into_iter()
        .filter(|v| *v < 3)
        .collect::<Vec<_>>();
    assert_eq!(before, [0, 1, 2]);
    let _ = end.rx(recorded.as_ref().unwrap());
    let after: Vec<u8> = values(&hits).into_iter().filter(|v| *v < 3).collect();
    assert_eq!(after, [0, 1, 2], "a frame of an earlier boot was new again");
}

#[test]
fn a_frame_of_an_earlier_boot_replayed_after_restarts_is_not_new() {
    replay_after_restarts(false);
}

#[test]
fn a_replayed_reliable_frame_is_recognised_after_the_recent_ids_turn_over() {
    replay_after_restarts(true);
}

// ---------------------------------------------------------------------------
// H3: a relay never seals another origin's frame; the sealer is the source.
// ---------------------------------------------------------------------------

#[test]
fn a_keyed_relay_does_not_launder_forged_plaintext() {
    let _guard = recorder_guard();
    let (ty, ep) = sealed_type(ReliableMode::None);
    let hits = hits();
    // A keyed relay holding the endpoint's key.
    let relay = Router::new_with_clock(
        relay_cfg("TRUST_H3_RELAY", true).with_e2e_key_id(ORIGIN_KEY),
        Box::new(|| 0),
    );
    let input = relay.add_side_packed_with_options("in", |_| Ok(()), RouterSideOptions::default());
    let out: Wire = Arc::new(Mutex::new(Vec::new()));
    let tap = out.clone();
    let to_end = relay.add_side_packed_with_options(
        "out",
        move |b: &[u8]| {
            tap.lock().unwrap().push(b.to_vec());
            Ok(())
        },
        RouterSideOptions::default(),
    );
    let announce = crate::discovery::build_discovery_announce("TRUST_H3_END", 0, &[ep]).unwrap();
    relay.rx_from_side(&announce, to_end).unwrap();
    relay.process_all_queues().unwrap();
    let end = End::new("TRUST_H3_END", &hits);
    let source = "TRUST_H3_SOURCE";
    let forged = plaintext_at(ty, source, ReliableOrigin { epoch: 9, seq: 1 }, 0, 1);
    relay.rx_packed_from_side(&forged, input).unwrap();
    relay.process_all_queues().unwrap();
    let forwarded = last_of(&out, ty);
    assert!(
        !wire_format::frame_is_sealed(&forwarded),
        "the relay sealed a frame it did not originate"
    );
    end.rx(&forwarded).unwrap();
    // The source never sealed: its own plaintext is still plaintext from a
    // source that does not seal.
    end.rx(&plaintext_at(
        ty,
        source,
        ReliableOrigin { epoch: 9, seq: 2 },
        0,
        2,
    ))
    .unwrap();
    assert_eq!(values(&hits), [1, 2]);
}

#[test]
fn a_frame_sealed_under_another_address_than_its_source_does_not_open() {
    let _guard = recorder_guard();
    let (ty, _) = sealed_type(ReliableMode::None);
    let hits = hits();
    let (origin, wire) = sealer("TRUST_H3N_ORIGIN");
    let end = End::new("TRUST_H3N_END", &hits);
    let genuine = send(&origin, &wire, ty, 1);
    // Re-seal the same frame with another router's address in the nonce:
    // a valid seal, but not by the frame's source.
    let n = genuine.len() - 4;
    let header = wire_format::parse_frame_header(&genuine[..n]).unwrap();
    let at = header.payload_off;
    // key id, payload length and nonce length are one byte each here.
    assert_eq!(genuine[at], ORIGIN_KEY as u8);
    assert_eq!(genuine[at + 2], 12);
    let nonce_at = at + 3;
    let tag_at = nonce_at + 12 + 1;
    let ct_at = tag_at + 16;
    let old_nonce = genuine[nonce_at..nonce_at + 12].to_vec();
    let mut new_nonce = old_nonce.clone();
    new_nonce[..4]
        .copy_from_slice(&crate::packet::sender_address_u32("TRUST_H3N_OTHER").to_le_bytes());
    let mut forged = genuine.clone();
    forged[nonce_at..nonce_at + 12].copy_from_slice(&new_nonce);
    for i in 0..n - ct_at {
        let pt = genuine[ct_at + i] ^ keystream(ORIGIN_KEY, &old_nonce, i);
        forged[ct_at + i] = pt ^ keystream(ORIGIN_KEY, &new_nonce, i);
    }
    let t = tag(ORIGIN_KEY, &new_nonce, &forged[..at], &forged[ct_at..n]);
    forged[tag_at..tag_at + 16].copy_from_slice(&t);
    fix_crc(&mut forged);
    assert!(end.rx(&forged).is_err(), "a seal by another address opened");
    assert!(hits.lock().unwrap().is_empty());
    end.rx(&genuine).unwrap();
    assert_eq!(values(&hits), [1]);
}

// ---------------------------------------------------------------------------
// M1, M2: a window moves only for a frame that opened, exactly once.
// ---------------------------------------------------------------------------

#[test]
fn a_sealed_frame_delivered_before_a_later_error_is_not_delivered_again() {
    // Delivered here, then forwarding it onward fails: the frame opened and
    // was consumed, so a copy is a duplicate. (A failed local handler is
    // different: it un-marks the frame so a resend reaches it again.)
    let _guard = recorder_guard();
    let ty = shared_type(3_934, "TRUST_SHARED", E2eEncryptionPolicy::PreferOn);
    let hits = hits();
    let end = End::new("TRUST_M1_END", &hits);
    announce_far(&end.router, "TRUST_M1_FAR", |_| {
        Err(TelemetryError::Io("link down"))
    });
    let (origin, wire) = sealer("TRUST_M1_ORIGIN");
    let frame = send(&origin, &wire, ty, 4);
    assert!(wire_format::frame_is_sealed(&frame));
    let first = end.rx(&frame);
    let _ = end.rx(&frame);
    assert!(first.is_err(), "the onward failure was not reported");
    // (The endpoint also gets the router's error report.)
    let copies = values(&hits).into_iter().filter(|v| *v == 4).count();
    assert_eq!(copies, 1, "a copy was delivered again");
}

#[test]
fn a_sealed_frame_that_does_not_open_reaches_no_packed_handler() {
    let _guard = recorder_guard();
    let (ty, ep) = sealed_type(ReliableMode::None);
    let got = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let record = got.clone();
    let cfg = RouterConfig::new(vec![EndpointHandler::new_packed_handler(
        ep,
        move |bytes: &[u8]| {
            record.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
    )])
    .with_sender("TRUST_M2_END")
    .with_e2e_encryption(RouterE2eEncryptionMode::Preferred)
    .with_e2e_key_id(ORIGIN_KEY);
    let end = End::with(cfg, Box::new(|| 0));
    let (origin, wire) = sealer("TRUST_M2_ORIGIN");
    let genuine = send(&origin, &wire, ty, 6);
    assert!(end.rx(&tampered(&genuine)).is_err());
    assert!(
        got.lock().unwrap().is_empty(),
        "an unopened frame was delivered"
    );
    end.rx(&genuine).unwrap();
    assert_eq!(
        got.lock().unwrap().len(),
        1,
        "the genuine frame was dropped"
    );
    let _ = end.rx(&genuine);
    assert_eq!(got.lock().unwrap().len(), 1, "a copy was delivered again");
}

// ---------------------------------------------------------------------------
// M3: refusal covers decoded packets and network variables.
// ---------------------------------------------------------------------------

#[test]
fn a_decoded_plaintext_packet_of_a_sealed_only_type_is_refused() {
    let _guard = recorder_guard();
    let (ty, ep) = required_type();
    let hits = hits();
    let end = End::new("TRUST_M3_END", &hits);
    let mut pkt = Packet::new(ty, &[ep], "TRUST_M3_FORGER", 0, Arc::from([5u8, 0, 0, 0])).unwrap();
    pkt.set_reliable_origin(Some(ReliableOrigin { epoch: 3, seq: 1 }));
    let result = end
        .router
        .rx_from_side(&pkt, end.side)
        .and_then(|()| end.router.process_all_queues());
    assert!(result.is_err(), "plaintext accepted");
    assert!(hits.lock().unwrap().is_empty(), "plaintext delivered");
}

#[test]
fn plaintext_of_a_sealed_only_network_variable_does_not_update_it() {
    let _guard = recorder_guard();
    let (ty, _) = required_type();
    let end = End::with(
        RouterConfig::default()
            .with_sender("TRUST_M3V_END")
            .with_e2e_encryption(RouterE2eEncryptionMode::Preferred)
            .with_e2e_key_id(ORIGIN_KEY),
        Box::new(|| 0),
    );
    end.router
        .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
        .unwrap();
    let updates = Arc::new(AtomicU64::new(0));
    let count = updates.clone();
    end.router
        .on_network_variable_update(ty, move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
    let forged = plaintext_at(
        ty,
        "TRUST_M3V_FORGER",
        ReliableOrigin { epoch: 4, seq: 1 },
        0,
        7,
    );
    let _ = end.rx(&forged);
    assert_eq!(updates.load(Ordering::SeqCst), 0, "update handler ran");
    assert!(
        end.router
            .get_cached_network_variable(ty)
            .unwrap()
            .is_none(),
        "plaintext cached"
    );
}

// ---------------------------------------------------------------------------
// M4: authenticate and alarm; a refusal is local only.
// ---------------------------------------------------------------------------

#[test]
fn a_preferred_sealed_type_in_plaintext_from_a_sealing_source_is_delivered() {
    let _guard = recorder_guard();
    let (ty, _) = sealed_type(ReliableMode::None);
    let hits = hits();
    let (origin, wire) = sealer("TRUST_M4_ORIGIN");
    let end = End::new("TRUST_M4_END", &hits);
    end.rx(&send(&origin, &wire, ty, 1)).unwrap();
    end.rx(&plaintext_at(
        ty,
        "TRUST_M4_ORIGIN",
        ReliableOrigin { epoch: 1, seq: 900 },
        0,
        2,
    ))
    .unwrap();
    assert_eq!(values(&hits), [1, 2], "the downgraded frame was dropped");
}

#[test]
fn a_frame_refused_here_is_still_relayed_to_other_boards() {
    let _guard = recorder_guard();
    let ty = shared_type(
        3_933,
        "TRUST_REQUIRED_SHARED",
        E2eEncryptionPolicy::RequireOn,
    );
    let (_, ep) = sealed_type(ReliableMode::None);
    let hits = hits();
    let end = End::new("TRUST_M4R_END", &hits);
    let far: Wire = Arc::new(Mutex::new(Vec::new()));
    let tap = far.clone();
    announce_far(&end.router, "TRUST_M4R_FAR", move |b: &[u8]| {
        tap.lock().unwrap().push(b.to_vec());
        Ok(())
    });
    let mut pkt = Packet::new(
        ty,
        &[ep, far_endpoint()],
        "TRUST_M4R_SOURCE",
        0,
        Arc::from([8u8, 0, 0, 0]),
    )
    .unwrap();
    pkt.set_reliable_origin(Some(ReliableOrigin { epoch: 2, seq: 1 }));
    let frame = wire_format::pack_routed_packet(&pkt, None, None, &[], None)
        .unwrap()
        .to_vec();
    assert!(end.rx(&frame).is_err(), "plaintext accepted here");
    assert!(hits.lock().unwrap().is_empty());
    let relayed: Vec<Vec<u8>> = far
        .lock()
        .unwrap()
        .iter()
        .filter(|f| wire_format::peek_routing_frame_info(f).is_ok_and(|i| i.envelope.ty == ty))
        .cloned()
        .collect();
    assert_eq!(relayed.len(), 1, "the refusal stopped the relay");
    assert!(
        !wire_format::frame_is_sealed(&relayed[0]),
        "sealed on the way"
    );
}

#[test]
fn a_source_forgotten_to_make_room_is_still_known_to_seal() {
    let _guard = recorder_guard();
    let (ty, _) = sealed_type(ReliableMode::None);
    let open = open_type();
    let hits = hits();
    let now = Arc::new(AtomicU64::new(1_000));
    let clock = now.clone();
    let (_, ep) = sealed_type(ReliableMode::None);
    let end = End::with(
        endpoint_cfg("TRUST_M4E_END", ep, &hits),
        Box::new(move || clock.load(Ordering::SeqCst)),
    );
    let (origin, wire) = sealer("TRUST_M4E_ORIGIN");
    end.rx(&send(&origin, &wire, ty, 1)).unwrap();
    let genuine = send(&origin, &wire, ty, 2);
    // The source falls silent; a flood of new sources takes every window.
    now.fetch_add(crate::config::RX_REPLAY_IDLE_MS + 1_000, Ordering::SeqCst);
    for i in 0..crate::config::RX_REPLAY_PEERS as u32 {
        let _ = end.rx(&plaintext_at(
            open,
            &format!("TRUST_M4E_FLOOD_{i}"),
            ReliableOrigin { epoch: 1, seq: 1 },
            0,
            100,
        ));
    }
    // Later, with every window idle again, plaintext claiming the sealing
    // source and its next sequence.
    now.fetch_add(crate::config::RX_REPLAY_IDLE_MS + 1_000, Ordering::SeqCst);
    let _ = end.rx(&plaintext_at(
        open,
        "TRUST_M4E_ORIGIN",
        origin_of(&genuine),
        0,
        101,
    ));
    end.rx(&genuine).unwrap();
    assert!(
        values(&hits).contains(&2),
        "the genuine frame was silenced after its source was forgotten"
    );
}

// ---------------------------------------------------------------------------
// M5: a copy at a relay is confirmed before the original is dropped.
// ---------------------------------------------------------------------------

#[test]
fn a_frame_played_ahead_at_a_keyless_relay_does_not_silence_the_source() {
    let _guard = recorder_guard();
    let (ty, ep) = sealed_type(ReliableMode::None);
    let hits = hits();
    let relay = Router::new_with_clock(relay_cfg("TRUST_M5_RELAY", false), Box::new(|| 0));
    let input = relay.add_side_packed_with_options("in", |_| Ok(()), RouterSideOptions::default());
    let out: Wire = Arc::new(Mutex::new(Vec::new()));
    let tap = out.clone();
    let to_end = relay.add_side_packed_with_options(
        "out",
        move |b: &[u8]| {
            tap.lock().unwrap().push(b.to_vec());
            Ok(())
        },
        RouterSideOptions::default(),
    );
    let announce = crate::discovery::build_discovery_announce("TRUST_M5_END", 0, &[ep]).unwrap();
    relay.rx_from_side(&announce, to_end).unwrap();
    relay.process_all_queues().unwrap();
    let end = End::new("TRUST_M5_END", &hits);
    let forward = |frame: &[u8]| {
        let before = out.lock().unwrap().len();
        relay.rx_packed_from_side(frame, input).unwrap();
        relay.process_all_queues().unwrap();
        let sent: Vec<Vec<u8>> = out.lock().unwrap()[before..].to_vec();
        for f in sent {
            let _ = end.rx(&f);
        }
    };
    let (origin, wire) = sealer("TRUST_M5_ORIGIN");
    let first = send(&origin, &wire, ty, 1);
    forward(&first);
    let genuine = send(&origin, &wire, ty, 2);
    // A copy of the first frame carrying the next origin, played ahead.
    let ahead = wire_format::with_reliable_origin(&first, origin_of(&genuine))
        .unwrap()
        .unwrap();
    forward(&ahead);
    forward(&genuine);
    assert_eq!(values(&hits), [1, 2], "the relay dropped the genuine frame");
}

// ---------------------------------------------------------------------------
// Seal salts on hosted builds.
// ---------------------------------------------------------------------------

/// The counter part of the first seal nonce of each of two routers created
/// with the same fixed boot epoch, in a child process (the epoch and the
/// seal counter are process-wide).
#[test]
fn hosted_seal_salts_are_random_unless_deterministic_seals_are_asked_for() {
    const CHILD: &str = "SEDSNET_SALT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let _guard = recorder_guard();
        crate::router::set_boot_epoch(0x2345);
        let (ty, _) = sealed_type(ReliableMode::None);
        let mut counters = Vec::new();
        for _ in 0..2 {
            let (router, wire) = sealer("TRUST_SALT_NODE");
            let frame = send(&router, &wire, ty, 1);
            let n = frame.len() - 4;
            let at = wire_format::parse_frame_header(&frame[..n])
                .unwrap()
                .payload_off;
            let mut c = [0u8; 8];
            c[..6].copy_from_slice(&frame[at + 3 + 6..at + 3 + 12]);
            counters.push(u64::from_le_bytes(c));
        }
        crate::router::set_boot_epoch(0);
        println!(
            "STEP {}",
            counters[1].wrapping_sub(counters[0]) & 0xFFFF_FFFF_FFFF
        );
        return;
    }
    let step = |deterministic: bool| -> u64 {
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "tests::sealed_source_trust_tests::hosted_seal_salts_are_random_unless_deterministic_seals_are_asked_for",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .env_remove("SEDSNET_DETERMINISTIC_SEALS");
        if deterministic {
            cmd.env("SEDSNET_DETERMINISTIC_SEALS", "1");
        }
        let output = cmd.output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(output.status.success(), "{text}");
        text.lines()
            .find_map(|l| l.split("STEP ").nth(1))
            .unwrap_or_else(|| {
                panic!(
                    "child output: {text}{}",
                    String::from_utf8_lossy(&output.stderr)
                )
            })
            .trim()
            .parse()
            .unwrap()
    };
    assert_eq!(step(true), 1, "deterministic salts differ");
    assert_ne!(step(false), 1, "a fixed epoch made the salt predictable");
}

// ---------------------------------------------------------------------------
// A build without cryptography warns about sealed-only types at start-up.
// ---------------------------------------------------------------------------

#[test]
fn a_schema_with_a_sealed_only_type_is_recognised_at_compile_time() {
    use crate::config::{DataTypeDefinition, any_requires_sealing};
    const fn def(id: u32, e2e_encryption: E2eEncryptionPolicy) -> DataTypeDefinition {
        DataTypeDefinition {
            id: DataType(id),
            name: "TRUST_SCHEMA",
            description: "",
            element: MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
            endpoints: &[],
            reliable: ReliableMode::None,
            priority: 0,
            e2e_encryption,
        }
    }
    const OPEN: &[DataTypeDefinition] = &[
        def(1, E2eEncryptionPolicy::PreferOff),
        def(2, E2eEncryptionPolicy::PreferOn),
    ];
    const SEALED: &[DataTypeDefinition] = &[
        def(1, E2eEncryptionPolicy::PreferOff),
        def(2, E2eEncryptionPolicy::RequireOn),
    ];
    const _: () = assert!(!any_requires_sealing(OPEN) && any_requires_sealing(SEALED));
    assert!(!any_requires_sealing(&[]));
}

// ---------------------------------------------------------------------------
// N5: a frame whose local handler failed is delivered when it comes again.
// ---------------------------------------------------------------------------

/// Reliable, preferred off (plaintext).
fn plain_reliable_type() -> DataType {
    typed(
        3_935,
        "TRUST_PLAIN_RELIABLE",
        ReliableMode::Unordered,
        E2eEncryptionPolicy::PreferOff,
    )
}

/// An endpoint whose handler fails while `failing` is set.
fn failing_end(name: &str, hits: &Hits, failing: &Arc<std::sync::atomic::AtomicBool>) -> End {
    let (_, ep) = sealed_type(ReliableMode::None);
    let hits = hits.clone();
    let failing = failing.clone();
    let cfg = RouterConfig::new(vec![EndpointHandler::new_packet_handler(ep, move |pkt| {
        if failing.load(Ordering::SeqCst) {
            return Err(TelemetryError::Io("handler busy"));
        }
        hits.lock().unwrap().push(pkt.payload().to_vec());
        Ok(())
    })])
    .with_sender(name)
    .with_e2e_encryption(RouterE2eEncryptionMode::Preferred)
    .with_e2e_key_id(ORIGIN_KEY);
    End::with(cfg, Box::new(|| 0))
}

fn resend_after_a_failed_handler(sealed: bool) {
    let _guard = recorder_guard();
    let hits = hits();
    let failing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let end = failing_end(
        if sealed {
            "TRUST_N5S_END"
        } else {
            "TRUST_N5P_END"
        },
        &hits,
        &failing,
    );
    let frame = if sealed {
        let (origin, wire) = sealer("TRUST_N5S_ORIGIN");
        let f = send(&origin, &wire, required_reliable_type(), 5);
        assert!(wire_format::frame_is_sealed(&f));
        f
    } else {
        plaintext_at(
            plain_reliable_type(),
            "TRUST_N5P_ORIGIN",
            ReliableOrigin { epoch: 3, seq: 1 },
            0,
            5,
        )
    };
    let _ = end.rx(&frame);
    assert!(hits.lock().unwrap().is_empty());
    // Not receipted: the sender keeps it and sends it again.
    assert_eq!(end.receipts(), 0, "a frame not delivered was receipted");
    failing.store(false, Ordering::SeqCst);
    let _ = end.rx(&frame);
    assert_eq!(values(&hits), [5], "the frame sent again was not delivered");
    assert!(end.receipts() > 0, "the delivered frame was not receipted");
}

#[test]
fn a_plaintext_frame_whose_handler_failed_is_delivered_when_sent_again() {
    resend_after_a_failed_handler(false);
}

#[test]
fn a_sealed_frame_whose_handler_failed_is_delivered_when_sent_again() {
    resend_after_a_failed_handler(true);
}

// ---------------------------------------------------------------------------
// N1: recorded frames of earlier boots never discard the current run's window.
// N2: a genuine first frame after a reboot is new, whatever its packet ID.
// ---------------------------------------------------------------------------

/// Pushes every earlier ID out of the recent-ID cache (frames without an
/// origin are judged by it alone).
fn flush_recent_ids(end: &End) {
    let open = open_type();
    let (_, ep) = sealed_type(ReliableMode::None);
    for i in 0..300u32 {
        let pkt = Packet::new(
            open,
            &[ep],
            "TRUST_N1_FILLER",
            0,
            Arc::from([0xFF, i as u8, (i >> 8) as u8, 0]),
        )
        .unwrap();
        let frame = wire_format::pack_routed_packet(&pkt, None, None, &[], None).unwrap();
        let _ = end.rx(&frame);
    }
}

/// A source's boots E-2, E-1 and E with clocks reading `stamps`; whether
/// `end` hears the first two. Then a frame of E-2 and one of E-1 replayed,
/// and E's first frame replayed once the recent IDs have turned over.
fn replay_two_earlier_boots(name: &str, end_name: &str, heard_before: bool, stamps: [u64; 3]) {
    let _guard = recorder_guard();
    let (ty, _) = sealed_type(ReliableMode::None);
    let hits = hits();
    let end = End::new(end_name, &hits);
    let mut recorded = Vec::new();
    for (boot, stamp) in stamps.into_iter().enumerate() {
        let (origin, wire) = sealer_with_clock(name, Box::new(move || stamp));
        let frame = send(&origin, &wire, ty, 10 * boot as u8 + 1);
        if heard_before || boot == 2 {
            end.rx(&frame).unwrap();
        }
        if boot == 2 {
            for v in 22..26 {
                end.rx(&send(&origin, &wire, ty, v)).unwrap();
            }
        }
        recorded.push(frame);
    }
    let epochs: Vec<u16> = recorded.iter().map(|f| origin_of(f).epoch).collect();
    assert!(
        epochs[0] != epochs[1] && epochs[1] != epochs[2] && epochs[0] != epochs[2],
        "boots drew one epoch twice"
    );
    flush_recent_ids(&end);
    let _ = end.rx(&recorded[0]);
    let _ = end.rx(&recorded[1]);
    let before = values(&hits).into_iter().filter(|v| *v == 21).count();
    assert_eq!(before, 1);
    let _ = end.rx(&recorded[2]);
    let after = values(&hits).into_iter().filter(|v| *v == 21).count();
    assert_eq!(after, 1, "a frame of the current run was delivered again");
}

#[test]
fn frames_of_two_earlier_boots_replayed_do_not_reopen_the_current_run() {
    replay_two_earlier_boots("TRUST_N1_ORIGIN", "TRUST_N1_END", true, [0, 0, 0]);
}

#[test]
fn frames_of_boots_never_heard_replayed_do_not_reopen_the_current_run() {
    // Recorded before this receiver heard the source; the source stamps
    // network time, so its current run is the newest.
    replay_two_earlier_boots(
        "TRUST_N1U_ORIGIN",
        "TRUST_N1U_END",
        false,
        [1_000, 2_000, 3_000],
    );
}

#[cfg(feature = "timesync")]
#[test]
fn a_first_frame_after_a_reboot_matching_an_earlier_one_is_delivered() {
    // A board that boots identically sends the same value at the same
    // stamp with the same packet nonce (its sequence starts again at boot):
    // the same packet ID as the frame of its run before, but a new boot
    // epoch. It is new, not a copy.
    let _guard = recorder_guard();
    let (ty, _) = sealed_type(ReliableMode::Unordered);
    let hits = hits();
    let end = End::new("TRUST_N2_END", &hits);
    let mut ids = Vec::new();
    for _ in 0..2 {
        let (origin, wire) = sealer("TRUST_N2_ORIGIN");
        crate::packet::seed_packet_nonce(0x0B00_7000);
        let frame = send(&origin, &wire, ty, 7);
        ids.push(wire_format::packet_id_from_wire_unchecked(&frame).unwrap());
        end.rx(&frame).unwrap();
    }
    assert_eq!(ids[0], ids[1], "the two boots' frames differ in packet ID");
    assert_eq!(
        values(&hits),
        [7, 7],
        "the rebooted source's frame was taken for a copy"
    );
}

#[test]
fn a_sealing_source_forgotten_to_make_room_does_not_reopen_its_earlier_frames() {
    // The source falls silent, forged plaintext from new sources takes
    // every window, and the source is heard again: its window starts again,
    // but its frames from before are judged by packet ID (reliable frames
    // are kept there over the senders' re-send window), so still copies.
    let _guard = recorder_guard();
    let (ty, _) = sealed_type(ReliableMode::Unordered);
    let open = open_type();
    let hits = hits();
    let now = Arc::new(AtomicU64::new(1_000));
    let clock = now.clone();
    let (_, ep) = sealed_type(ReliableMode::None);
    let end = End::with(
        endpoint_cfg("TRUST_N1E_END", ep, &hits),
        Box::new(move || clock.load(Ordering::SeqCst)),
    );
    let stamp = Arc::new(AtomicU64::new(100));
    let source_clock = stamp.clone();
    let (origin, wire) = sealer_with_clock(
        "TRUST_N1E_ORIGIN",
        Box::new(move || source_clock.load(Ordering::SeqCst)),
    );
    let mut recorded = Vec::new();
    for v in 1..=4 {
        let frame = send(&origin, &wire, ty, v);
        end.rx(&frame).unwrap();
        recorded.push(frame);
    }
    now.fetch_add(crate::config::RX_REPLAY_IDLE_MS + 1_000, Ordering::SeqCst);
    for i in 0..crate::config::RX_REPLAY_PEERS as u32 {
        let _ = end.rx(&plaintext_at(
            open,
            &format!("TRUST_N1E_FLOOD_{i}"),
            ReliableOrigin { epoch: 1, seq: 1 },
            0,
            100,
        ));
    }
    stamp.store(200, Ordering::SeqCst);
    end.rx(&send(&origin, &wire, ty, 5)).unwrap();
    for frame in &recorded {
        let _ = end.rx(frame);
    }
    let delivered: Vec<u8> = values(&hits).into_iter().filter(|v| *v <= 5).collect();
    assert_eq!(
        delivered,
        [1, 2, 3, 4, 5],
        "an earlier frame was delivered again"
    );
}
