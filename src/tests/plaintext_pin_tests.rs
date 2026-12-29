//! Plaintext command traffic is unchanged from 11.0: the bytes a router
//! puts on the wire for an urgent reliable command (Unordered, like an
//! abort), an ordered command (like a launch) and its ordered acceptance,
//! and a best-effort heartbeat, and how a receiver judges them (what it
//! delivers and what it sends back), are pinned to the values SEDSnet 11.0
//! produced. The boot epoch is random, so frames are compared with their
//! origin re-stamped to a fixed one.

use crate::config::{DataEndpoint, DataType};
use crate::router::{EndpointHandler, Router, RouterConfig, RouterSideOptions};
use crate::wire_format::{ReliableOrigin, with_reliable_origin};
use crate::{MessageClass, MessageDataType, MessageElement, ReliableMode};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

struct Types {
    urgent: DataType,
    ordered: DataType,
    acceptance: DataType,
    heartbeat: DataType,
    ep: DataEndpoint,
}

fn types() -> &'static Types {
    static T: OnceLock<Types> = OnceLock::new();
    T.get_or_init(|| {
        crate::tests::ensure_common_test_schema();
        let ep = crate::config::register_endpoint("PIN_EP", false).unwrap();
        let reg = |name: &str, class: MessageClass, mode: ReliableMode, prio: u8| {
            crate::config::register_data_type_with_description(
                name,
                "plaintext pin test",
                MessageElement::Static(1, MessageDataType::UInt32, class),
                &[ep],
                mode,
                prio,
            )
            .unwrap()
        };
        Types {
            urgent: reg(
                "PIN_URGENT_COMMAND",
                MessageClass::Error,
                ReliableMode::Unordered,
                0,
            ),
            ordered: reg(
                "PIN_ORDERED_COMMAND",
                MessageClass::Data,
                ReliableMode::Ordered,
                200,
            ),
            acceptance: reg(
                "PIN_ACCEPTANCE",
                MessageClass::Data,
                ReliableMode::Ordered,
                200,
            ),
            heartbeat: reg("PIN_HEARTBEAT", MessageClass::Data, ReliableMode::None, 50),
            ep,
        }
    })
}

type Wire = Arc<Mutex<Vec<Vec<u8>>>>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ty_of(frame: &[u8]) -> Option<u32> {
    crate::wire_format::peek_routing_frame_info(frame)
        .ok()
        .map(|i| i.envelope.ty.as_u32())
}

/// `frame` with its origin (if any) re-stamped to a fixed one.
fn normalised(frame: &[u8]) -> Vec<u8> {
    with_reliable_origin(
        frame,
        ReliableOrigin {
            epoch: 0x1234,
            seq: 1,
        },
    )
    .ok()
    .flatten()
    .map_or_else(|| frame.to_vec(), |f| f.to_vec())
}

/// Runs in its own process: the packet nonce depends on process-wide
/// state (the newest stamp so far), and this test's far-future stamps must
/// not change the frames of tests running beside it.
#[test]
fn plaintext_command_frames_and_their_judgement_are_as_in_11_0() {
    const CHILD: &str = "SEDSNET_PLAINTEXT_PIN_CHILD";
    if std::env::var_os(CHILD).is_some() {
        pinned_case();
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::plaintext_pin_tests::plaintext_command_frames_and_their_judgement_are_as_in_11_0",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn pinned_case() {
    let t = types();
    let mine = [t.urgent, t.ordered, t.acceptance, t.heartbeat].map(|d| d.as_u32());
    let now = Arc::new(AtomicU64::new(1_000));
    let c = now.clone();
    let a = Router::new_with_clock(
        RouterConfig::default().with_sender("PIN_SENDER"),
        Box::new(move || c.load(Ordering::SeqCst)),
    );
    let hits = Arc::new(Mutex::new(Vec::<(u32, u32)>::new()));
    let h = hits.clone();
    let c = now.clone();
    let b = Router::new_with_clock(
        RouterConfig::new(vec![EndpointHandler::new_packet_handler(t.ep, move |p| {
            h.lock().unwrap().push((
                p.data_type().as_u32(),
                u32::from_le_bytes(p.payload()[..4].try_into().unwrap()),
            ));
            Ok(())
        })])
        .with_sender("PIN_RECEIVER"),
        Box::new(move || c.load(Ordering::SeqCst)),
    );
    let (to_b, to_a): (Wire, Wire) = Default::default();
    let (tb, ta) = (to_b.clone(), to_a.clone());
    let a_side = a.add_side_packed_with_options(
        "link",
        move |f: &[u8]| {
            tb.lock().unwrap().push(f.to_vec());
            Ok(())
        },
        RouterSideOptions::default(),
    );
    let b_side = b.add_side_packed_with_options(
        "link",
        move |f: &[u8]| {
            ta.lock().unwrap().push(f.to_vec());
            Ok(())
        },
        RouterSideOptions::default(),
    );
    let announce = crate::discovery::build_discovery_announce("PIN_RECEIVER", 0, &[t.ep]).unwrap();
    a.rx_from_side(&announce, a_side).unwrap();
    a.process_all_queues().unwrap();
    to_b.lock().unwrap().clear();

    let mut sent = Vec::new();
    let mut returned = Vec::new();
    let mut deliver = |a_to_b: Vec<Vec<u8>>, extra: Option<&[u8]>| {
        for f in a_to_b.iter().map(Vec::as_slice).chain(extra) {
            if ty_of(f).is_some_and(|ty| mine.contains(&ty)) {
                sent.push(hex(&normalised(f)));
                let _ = b.rx_packed_from_side(f, b_side);
            }
        }
        let _ = b.process_all_queues();
        for f in to_a.lock().unwrap().drain(..) {
            // A reply's type and payload (its packet nonce comes from a
            // process-wide counter that other tests also advance).
            if ty_of(&f).is_some_and(|ty| (1..=3).contains(&ty) || mine.contains(&ty)) {
                returned.push(match crate::wire_format::unpack_packet(&f) {
                    Ok(p) => format!("{}:{}", p.data_type().as_u32(), hex(p.payload())),
                    Err(_) => format!("unpackable:{}", f.len()),
                });
            }
        }
    };
    let script: [(DataType, u32); 6] = [
        (t.heartbeat, 1),
        (t.ordered, 2),
        (t.acceptance, 3),
        (t.urgent, 4),
        (t.heartbeat, 5),
        (t.ordered, 6),
    ];
    let mut copies = Vec::new();
    for (i, (ty, v)) in script.into_iter().enumerate() {
        // Newer than every earlier stamp, so the packet nonce (left out for
        // such a stamp) is deterministic.
        a.log_ts(ty, 0xB000_0000_0000 + i as u64 * 10, &[v])
            .unwrap();
        a.process_all_queues().unwrap();
        let frames: Vec<Vec<u8>> = to_b.lock().unwrap().drain(..).collect();
        copies.extend(
            frames
                .iter()
                .filter(|f| ty_of(f) == Some(ty.as_u32()))
                .cloned(),
        );
        deliver(frames, None);
        now.fetch_add(10, Ordering::SeqCst);
    }
    // Every copy again (a late duplicate of each): judged as duplicates.
    for f in &copies {
        deliver(Vec::new(), Some(f));
    }
    let delivered = hits.lock().unwrap().clone();
    let stats = b.export_runtime_stats().reliable.anti_replay;
    let judged = format!(
        "delivered={delivered:?} duplicates={} stale={} restarts={}",
        stats.duplicates, stats.stale, stats.restarts
    );
    println!("PIN sent={sent:?}\nPIN returned={returned:?}\nPIN judged={judged}");
    assert_eq!(sent, PINNED_SENT, "plaintext frame bytes changed");
    assert_eq!(returned, PINNED_RETURNED, "receiver replies changed");
    assert_eq!(judged, PINNED_JUDGED, "receive judgement changed");
}

// Captured from SEDSnet 11.0 (origin/dev before these changes).
const PINNED_SENT: &[&str] = &[
    "20c4c9f766bfe6dfac07d4b0b71f8080808080802c3412010001000000c064a2fb",
    "26af90cd43bfe6dfac07d4b0b71f0c07440101f2c2652ec9caa0138a80808080802c8034120100020000009aafc445",
    "26ff95d714bfe6dfac07d4b0b71f0c07440101f2c2652ec9caa0139480808080802c8034120100030000002595575e",
    "2683a3ff7bbfe6dfac07d4b0b71f0c07540101f2c2652ec9caa0139e80808080802c803412010004000000adafb5c8",
    "20c4c9f766bfe6dfac07d4b0b71fa880808080802c34120100050000008e018c33",
    "20c4c9f766bfe6dfac07d4b0b71f8080808080802c3412010001000000c064a2fb",
    "26af90cd43bfe6dfac07d4b0b71f0c07440101f2c2652ec9caa0138a80808080802c8034120100020000009aafc445",
    "26ff95d714bfe6dfac07d4b0b71f0c07440101f2c2652ec9caa0139480808080802c8034120100030000002595575e",
    "2683a3ff7bbfe6dfac07d4b0b71f0c07540101f2c2652ec9caa0139e80808080802c803412010004000000adafb5c8",
    "20c4c9f766bfe6dfac07d4b0b71fa880808080802c34120100050000008e018c33",
];
const PINNED_RETURNED: &[&str] = &[
    "1:4495b6e89b070959",
    "1:0b142e8d9b7eb8d0",
    "1:532cb2656d48daf3",
    "1:4495b6e89b070959",
    "1:0b142e8d9b7eb8d0",
    "1:532cb2656d48daf3",
];
const PINNED_JUDGED: &str = "delivered=[(215868612, 1), (141772847, 2), (43371263, 3), (260034947, 4), (215868612, 5)] duplicates=5 stale=0 restarts=0";
