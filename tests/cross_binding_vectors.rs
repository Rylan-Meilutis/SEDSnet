//! Rust side of the cross-binding wire test: the reference generator for
//! `tests/fixtures/cross_binding_vectors.txt`, which the C
//! (`c-system-test/src/cross_binding_test.c`) and Python
//! (`tests/cross_binding/python_node.py`) tests consume the same way.
//!
//! One test function only: packet nonces and discovery stamps depend on what
//! the process sent before, so the scenario must run first in its process.
//! Set `SEDSNET_REGEN_CROSS_BINDING_VECTORS=1` to rewrite the output columns.
#![cfg(all(feature = "std", feature = "timesync"))]

use sedsnet::{
    E2eEncryptionPolicy, MessageClass, MessageDataType, MessageElement, ReliableMode,
    TelemetryResult,
    config::{
        DataEndpoint, DataType, data_type_definition_by_name,
        register_data_type_id_with_description_and_e2e_encryption,
        register_endpoint_id_with_description,
    },
    crypto::{self, ManagedCredential},
    packet::Packet,
    relay::Relay,
    router::{EndpointHandler, Router, RouterConfig, RouterE2eEncryptionMode},
    timesync::TimeSyncConfig,
    wire_format::peek_envelope,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const CLOCK_MS: u64 = 1000;
const TX_HOSTNAME: &str = "XB_TX";
const RX_HOSTNAME: &str = "XB_RX";
const TAG_CAP: usize = 32;

type Frames = Arc<Mutex<Vec<Vec<u8>>>>;
type Delivered = Arc<Mutex<Vec<(u32, String, Vec<u8>)>>>;

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cross_binding_vectors.txt")
}

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_owned();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn policy(code: &str) -> E2eEncryptionPolicy {
    match code {
        "0" => E2eEncryptionPolicy::PreferOff,
        "1" => E2eEncryptionPolicy::PreferOn,
        "2" => E2eEncryptionPolicy::RequireOn,
        other => panic!("bad e2e policy {other}"),
    }
}

/// Same construction as C `seds_router_new_ex` and the Python `Router`
/// defaults: default memory and time sync, explicit E2E mode and key id.
fn router(handlers: Vec<EndpointHandler>, key_id: u32) -> Router {
    let cfg = RouterConfig::new(handlers)
        .with_e2e_encryption(RouterE2eEncryptionMode::RequiredOnly)
        .with_e2e_key_id(key_id)
        .with_timesync(TimeSyncConfig::default());
    Router::new_with_clock(cfg, Box::new(|| CLOCK_MS))
}

/// Boot epoch every binding's vector routers use (see the fixture).
const VECTOR_BOOT_EPOCH: u16 = 0x5EED;

fn sender_router(key_id: u32) -> (Router, Frames) {
    let frames: Frames = Arc::default();
    let r = router(Vec::new(), key_id);
    r.set_sender(TX_HOSTNAME);
    let sink = frames.clone();
    r.add_side_packed("wire", move |bytes: &[u8]| -> TelemetryResult<()> {
        sink.lock().unwrap().push(bytes.to_vec());
        Ok(())
    });
    (r, frames)
}

fn first_of_type(frames: &Frames, ty: DataType) -> Option<Vec<u8>> {
    frames
        .lock()
        .unwrap()
        .iter()
        .find(|frame| peek_envelope(frame).is_ok_and(|env| env.ty == ty))
        .cloned()
}

fn receiver(sink: DataEndpoint, key_id: u32) -> (Router, usize, Delivered) {
    let delivered: Delivered = Arc::default();
    let out = delivered.clone();
    let handler = EndpointHandler::new_packet_handler(sink, move |pkt: &Packet| {
        out.lock().unwrap().push((
            pkt.data_type().as_u32(),
            pkt.sender().to_string(),
            pkt.payload().to_vec(),
        ));
        Ok(())
    });
    let r = router(vec![handler], key_id);
    r.set_sender(RX_HOSTNAME);
    let side = r.add_side_packed("wire", |_bytes: &[u8]| -> TelemetryResult<()> { Ok(()) });
    (r, side, delivered)
}

fn try_receive(r: &Router, side: usize, frame: &[u8]) -> bool {
    r.rx_packed_from_side(frame, side).is_ok() && r.process_all_queues().is_ok()
}

/// The repairs the standalone encoder emits for a `fec` row's sources.
#[cfg(feature = "fec")]
fn fec_repairs(row: &[String]) -> String {
    use sedsnet::fec::{FecEncoder, FecParams};
    let (k, r, mtu): (u8, u8, usize) = (
        row[1].parse().unwrap(),
        row[2].parse().unwrap(),
        row[3].parse().unwrap(),
    );
    let mut enc = FecEncoder::new(FecParams::new(k, r, 0));
    let mut out = Vec::new();
    for frame in row[4].split(',') {
        enc.protect(&unhex(frame), 0);
    }
    enc.emit_repairs_split(mtu, |b| {
        out.push(hex(b));
        Ok::<(), ()>(())
    })
    .unwrap();
    out.join(",")
}

/// Lose every single source (and, with r >= 2, every pair) and require the
/// standalone decoder to rebuild exactly the lost frames.
#[cfg(feature = "fec")]
fn fec_check_recovery(row: &[String], check: &mut Check) {
    use sedsnet::fec::FecDecoder;
    let sources: Vec<Vec<u8>> = row[4].split(',').map(unhex).collect();
    let repairs: Vec<Vec<u8>> = row[5].split(',').map(unhex).collect();
    let r: usize = row[2].parse().unwrap();
    let n = sources.len();
    let mut patterns: Vec<Vec<usize>> = (0..n).map(|i| vec![i]).collect();
    if r >= 2 {
        for a in 0..n {
            for b in a + 1..n {
                patterns.push(vec![a, b]);
            }
        }
    }
    for lost in patterns {
        let mut dec = FecDecoder::new(0);
        for (i, frame) in sources.iter().enumerate() {
            if !lost.contains(&i) {
                dec.accept_source(frame);
            }
        }
        let mut rebuilt = Vec::new();
        for repair in &repairs {
            dec.accept_repair(repair, |f| rebuilt.push(f.to_vec()));
        }
        rebuilt.sort();
        let mut expected: Vec<Vec<u8>> = lost.iter().map(|&i| sources[i].clone()).collect();
        expected.sort();
        check.eq(
            &format!("fec {} {} {} lost {lost:?}", row[1], row[2], row[3]),
            rebuilt,
            expected,
        );
    }
}

#[derive(Default)]
struct Check {
    failures: Vec<String>,
}

impl Check {
    fn eq<T: PartialEq + std::fmt::Debug>(&mut self, what: &str, got: T, expected: T) {
        if got != expected {
            self.failures
                .push(format!("{what}: got {got:?}, expected {expected:?}"));
        }
    }

    fn truth(&mut self, what: &str, value: bool) {
        if !value {
            self.failures.push(what.to_owned());
        }
    }
}

#[test]
fn cross_binding_vectors() {
    let regen = std::env::var_os("SEDSNET_REGEN_CROSS_BINDING_VECTORS").is_some();
    let text = std::fs::read_to_string(vectors_path()).expect("read vectors");
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let rows: Vec<(usize, Vec<String>)> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(|(i, l)| (i, l.split_whitespace().map(str::to_owned).collect()))
        .collect();
    let mut check = Check::default();
    // Output column per row index, filled in during generation.
    let mut outputs: BTreeMap<usize, Vec<(usize, String)>> = BTreeMap::new();

    // Sealed frames are part of the vectors: reproducible seal salts. (This
    // file's only test, so nothing reads the environment beside it.)
    unsafe { std::env::set_var("SEDSNET_DETERMINISTIC_SEALS", "1") };
    // A fixed boot epoch: frame origins are part of the vectors.
    sedsnet::router::set_boot_epoch(VECTOR_BOOT_EPOCH);
    crypto::clear_c_cryptography_provider();
    crypto::clear_rust_cryptography_provider();
    crypto::clear_software_keys();

    // Schema.
    let mut sink = DataEndpoint(0);
    for (_, row) in rows.iter().filter(|(_, r)| r[0] == "endpoint") {
        sink = register_endpoint_id_with_description(
            DataEndpoint::identity(&row[1]),
            &row[1],
            "",
            false,
        )
        .expect("register endpoint");
    }
    let mut types: BTreeMap<String, DataType> = BTreeMap::new();
    for (_, row) in rows.iter().filter(|(_, r)| r[0] == "type") {
        let count: usize = row[2].parse().unwrap();
        let ty = register_data_type_id_with_description_and_e2e_encryption(
            DataType::identity(&row[1]),
            &row[1],
            "",
            MessageElement::Static(count, MessageDataType::UInt8, MessageClass::Data),
            &[sink],
            ReliableMode::None,
            0,
            policy(&row[3]),
        )
        .expect("register type");
        types.insert(row[1].clone(), ty);
    }
    for (index, row) in rows.iter().filter(|(_, r)| r[0] == "identity") {
        let got = if row[1] == "endpoint" {
            sink.as_u32()
        } else {
            types[&row[2]].as_u32()
        };
        outputs
            .entry(*index)
            .or_default()
            .push((3, got.to_string()));
        check.eq(
            &format!("identity {} {}", row[1], row[2]),
            got.to_string(),
            row[3].clone(),
        );
    }

    // Keys.
    let mut keys: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for (_, row) in rows.iter().filter(|(_, r)| r[0] == "key") {
        let key_id: u32 = row[1].parse().unwrap();
        keys.insert(key_id, unhex(&row[2]));
        crypto::register_software_key(key_id, &keys[&key_id]).expect("register key");
    }

    // Generation. Discovery first: its stamps depend on what the process sent before.
    for (index, row) in rows.iter().filter(|(_, r)| r[0] == "discovery") {
        let (r, frames) = sender_router(0);
        r.set_sender(&row[1]);
        frames.lock().unwrap().clear();
        r.announce_discovery().unwrap();
        r.process_all_queues().unwrap();
        // The schema advertisement lists the build's seed schema, which
        // differs between test environments; the other frames do not.
        let schema_ty = data_type_definition_by_name("SEDSNET_DISCOVERY_SCHEMA")
            .expect("built-in schema type")
            .id;
        let got = frames
            .lock()
            .unwrap()
            .iter()
            .filter(|f| peek_envelope(f).is_ok_and(|env| env.ty != schema_ty))
            .map(|f| hex(f))
            .collect::<Vec<_>>()
            .join(",");
        outputs.entry(*index).or_default().push((2, got.clone()));
        // The vectors carry the default build's link capability flags; builds
        // with honest codec bits (batching, zstd workspaces) advertise others.
        if !cfg!(feature = "honest-codec-caps") {
            check.eq(&format!("discovery {}", row[1]), got, row[2].clone());
        }
    }
    for (index, row) in &rows {
        match row[0].as_str() {
            "crypto" => {
                let key_id: u32 = row[1].parse().unwrap();
                let (nonce, aad, plain) = (unhex(&row[2]), unhex(&row[3]), unhex(&row[4]));
                let mut ciphertext = vec![0u8; plain.len()];
                let mut tag = [0u8; TAG_CAP];
                let (clen, tlen) = crypto::seal_with_registered_crypto(
                    key_id,
                    &nonce,
                    &aad,
                    &plain,
                    &mut ciphertext,
                    &mut tag,
                )
                .expect("seal");
                let (c, t) = (hex(&ciphertext[..clen]), hex(&tag[..tlen]));
                outputs
                    .entry(*index)
                    .or_default()
                    .extend([(5, c.clone()), (6, t.clone())]);
                check.eq(&format!("crypto {key_id} ciphertext"), c, row[5].clone());
                check.eq(&format!("crypto {key_id} tag"), t, row[6].clone());
                let mut opened = vec![0u8; clen];
                let olen = crypto::open_with_registered_crypto(
                    key_id,
                    &nonce,
                    &aad,
                    &ciphertext[..clen],
                    &tag[..tlen],
                    &mut opened,
                )
                .expect("open");
                check.eq(
                    &format!("crypto {key_id} open"),
                    &opened[..olen],
                    &plain[..],
                );
            }
            "credential" => {
                let root = unhex(&row[1]);
                let f: Vec<u64> = row[2..8].iter().map(|v| v.parse().unwrap()).collect();
                let credential = ManagedCredential {
                    subject_id: f[0],
                    key_id: f[1] as u32,
                    epoch: f[2],
                    not_before_ms: f[3],
                    not_after_ms: f[4],
                    permissions: f[5] as u32,
                };
                let mut out = [0u8; crypto::MANAGED_CREDENTIAL_LEN];
                let len = crypto::issue_managed_credential(&root, credential, &mut out).unwrap();
                outputs
                    .entry(*index)
                    .or_default()
                    .push((9, hex(&out[..len])));
                check.eq("credential", hex(&out[..len]), row[9].clone());
                let now: u64 = row[8].parse().unwrap();
                check.eq(
                    "credential fields",
                    crypto::verify_managed_credential(&root, &out[..len], now).ok(),
                    Some(credential),
                );
            }
            #[cfg(feature = "fec")]
            "fec" => {
                let got = fec_repairs(row);
                outputs.entry(*index).or_default().push((5, got.clone()));
                check.eq(
                    &format!("fec {} {} {}", row[1], row[2], row[3]),
                    got,
                    row[5].clone(),
                );
            }
            "frame" => {
                let (r, frames) = sender_router(row[2].parse().unwrap());
                let ty = types[&row[1]];
                let pkt = Packet::new(
                    ty,
                    &[sink],
                    TX_HOSTNAME,
                    row[3].parse().unwrap(),
                    Arc::from(unhex(&row[4])),
                )
                .unwrap();
                r.tx(pkt).unwrap();
                r.process_all_queues().unwrap();
                let got = first_of_type(&frames, ty).map(|f| hex(&f));
                outputs
                    .entry(*index)
                    .or_default()
                    .push((5, got.clone().unwrap_or_default()));
                check.eq(
                    &format!("frame {} {}", row[1], row[3]),
                    got,
                    Some(row[5].clone()),
                );
            }
            _ => {}
        }
    }

    if regen {
        for (index, columns) in &outputs {
            let mut fields: Vec<String> = lines[*index]
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            for (column, value) in columns {
                fields[*column] = value.clone();
            }
            lines[*index] = fields.join(" ");
        }
        std::fs::write(vectors_path(), lines.join("\n") + "\n").expect("write vectors");
        eprintln!("regenerated {}", vectors_path().display());
        return;
    }

    // Consumption: decode every vector frame with this binding's routers.
    let frames: Vec<&Vec<String>> = rows
        .iter()
        .map(|(_, r)| r)
        .filter(|r| r[0] == "frame")
        .collect();
    let first_key: u32 = frames[0][2].parse().unwrap();
    let (r, side, delivered) = receiver(sink, first_key);
    for (_, row) in rows.iter().filter(|(_, r)| r[0] == "discovery") {
        for frame in row[2].split(',') {
            check.truth(
                "discovery frame accepted",
                try_receive(&r, side, &unhex(frame)),
            );
        }
        check.truth(
            &format!("discovery learned {}", row[1]),
            r.resolve_hostname(&row[1]).is_some(),
        );
    }
    for row in &frames {
        check.truth(
            &format!("frame {} {} accepted", row[1], row[3]),
            try_receive(&r, side, &unhex(&row[5])),
        );
    }
    let expected: Vec<(u32, String, Vec<u8>)> = frames
        .iter()
        .map(|row| {
            (
                types[&row[1]].as_u32(),
                TX_HOSTNAME.to_owned(),
                unhex(&row[4]),
            )
        })
        .collect();
    check.eq(
        "decoded frames",
        delivered.lock().unwrap().clone(),
        expected,
    );

    // FEC: every pattern of up to r lost sources is rebuilt from the repairs.
    #[cfg(feature = "fec")]
    for (_, row) in rows.iter().filter(|(_, r)| r[0] == "fec") {
        fec_check_recovery(row, &mut check);
    }

    // A relay forwards sealed frames unchanged; it never needs the key.
    let forwarded: Frames = Arc::default();
    let relay = Relay::new(Box::new(|| CLOCK_MS));
    let ingress = relay.add_side_packed("in", |_bytes: &[u8]| -> TelemetryResult<()> { Ok(()) });
    let out = forwarded.clone();
    relay.add_side_packed("out", move |bytes: &[u8]| -> TelemetryResult<()> {
        out.lock().unwrap().push(bytes.to_vec());
        Ok(())
    });
    relay
        .rx_packed_from_side(ingress, &unhex(&frames[0][5]))
        .unwrap();
    relay.process_all_queues().unwrap();
    check.eq(
        "relay forwarded sealed frame",
        first_of_type(&forwarded, types[&frames[0][1]]),
        Some(unhex(&frames[0][5])),
    );

    // Removing a key stops decryption; registering it again restores it.
    let sealed = frames
        .iter()
        .find(|row| row[1] == frames[0][1] && row[2].parse::<u32>().unwrap() != first_key)
        .expect("a frame sealed with a second key");
    let key_id: u32 = sealed[2].parse().unwrap();
    check.truth("remove key", crypto::remove_software_key(key_id));
    let (r, side, delivered) = receiver(sink, first_key);
    check.truth(
        "frame rejected without its key",
        !try_receive(&r, side, &unhex(&sealed[5])),
    );
    check.eq(
        "nothing delivered without key",
        delivered.lock().unwrap().len(),
        0,
    );
    crypto::register_software_key(key_id, &keys[&key_id]).unwrap();
    let (r, side, delivered) = receiver(sink, first_key);
    check.truth(
        "frame accepted after re-registering",
        try_receive(&r, side, &unhex(&sealed[5])),
    );
    check.eq(
        "delivered after re-registering",
        delivered.lock().unwrap().len(),
        1,
    );

    // A rotated (different) key under the same id fails authentication.
    crypto::register_software_key(key_id, &[0u8; 32]).unwrap();
    let (r, side, _delivered) = receiver(sink, first_key);
    check.truth(
        "frame rejected after rotation",
        !try_receive(&r, side, &unhex(&sealed[5])),
    );
    crypto::clear_software_keys();

    assert!(
        check.failures.is_empty(),
        "cross-binding vector mismatches:\n{}",
        check.failures.join("\n")
    );
}
