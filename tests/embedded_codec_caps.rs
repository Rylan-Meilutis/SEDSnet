#![cfg(not(feature = "std"))]
//! An embedded build advertises zstd payload decoding
//! (`LINK_CAPABILITY_PAYLOAD_COMPRESSION`) only after it declares a decoder:
//! a board without a zstd workspace cannot allocate the ~31 KB decoder
//! context, so peers must send it plain payloads (they do for any peer
//! without the bit; see `payload_codec_negotiation`).
use sedsnet::discovery::LINK_CAPABILITY_PAYLOAD_COMPRESSION;
use sedsnet::router::RouterSideOptions;
use sedsnet::routing_config::{set_zstd_decode_capable, zstd_decode_capable};

#[unsafe(no_mangle)]
pub extern "C" fn telemetry_lock() {}
#[unsafe(no_mangle)]
pub extern "C" fn telemetry_unlock() {}

#[test]
fn embedded_build_without_a_zstd_decoder_does_not_advertise_payload_compression() {
    assert!(
        !zstd_decode_capable(),
        "embedded builds start without a decoder"
    );
    let flags = RouterSideOptions::default().link_capabilities().flags;
    assert_eq!(flags & LINK_CAPABILITY_PAYLOAD_COMPRESSION, 0);
    set_zstd_decode_capable(true);
    let flags = RouterSideOptions::default().link_capabilities().flags;
    set_zstd_decode_capable(false);
    assert_ne!(
        flags & LINK_CAPABILITY_PAYLOAD_COMPRESSION,
        0,
        "declared decoder"
    );
}
