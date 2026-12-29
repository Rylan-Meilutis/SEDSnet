//! Replays the minimized fuzz inputs in `fuzz/regressions/<target>/` through
//! the same harness bodies the cargo-fuzz targets run (`fuzz/src/lib.rs`).
//! Each input once panicked, aborted or allocated without bound.
#![cfg(feature = "std")]

#[path = "../fuzz/src/lib.rs"]
#[allow(dead_code)]
mod harness;

use std::path::Path;

fn replay(target: &str, body: fn(&[u8])) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/regressions")
        .join(target);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "md") {
            continue;
        }
        let input = std::fs::read(&path).unwrap();
        body(&input);
    }
}

#[test]
fn frame_decode_regressions() {
    replay("frame_decode", harness::frame_decode);
}

#[test]
fn bundle_decode_regressions() {
    replay("bundle_decode", harness::bundle_decode);
}

#[test]
fn discovery_decode_regressions() {
    replay("discovery_decode", harness::discovery_decode);
}

#[test]
fn c_abi_regressions() {
    replay("c_abi", harness::c_abi);
}

#[test]
fn router_rx_regressions() {
    replay("router_rx", harness::router_rx);
}
