//! Tests specifically for RX/relay deduplication behavior.

use crate::config::{DataEndpoint, DataType};
use crate::discovery::build_discovery_announce;
use crate::relay::Relay;
use crate::router::{Clock, EndpointHandler, Router, RouterConfig, RouterSideOptions};
use crate::tests::packed_frame_type;
use crate::tests::timeout_tests::StepClock;
use crate::{TelemetryResult, packet::Packet, wire_format};

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Simple clock that always returns 0.
fn zero_clock() -> Box<dyn Clock + Send + Sync> {
    Box::new(|| 0u64)
}

// Compression tests need explicitly best-effort traffic. The loaded runtime
// schema may mark GPS_DATA reliable, which now intentionally uses full headers.
fn best_effort_type() -> DataType {
    static TYPE: std::sync::OnceLock<DataType> = std::sync::OnceLock::new();
    *TYPE.get_or_init(|| {
        crate::tests::ensure_common_test_schema();
        crate::config::register_data_type_with_description(
            "DEDUPE_BEST_EFFORT_DATA",
            "compact transport regression fixture",
            crate::MessageElement::Static(
                3,
                crate::MessageDataType::Float32,
                crate::MessageClass::Data,
            ),
            &[DataEndpoint::named("RADIO"), DataEndpoint::named("SD_CARD")],
            crate::ReliableMode::None,
            1,
        )
        .unwrap()
    })
}

fn wire_for_value(v: u64) -> Arc<[u8]> {
    let pkt = Packet::from_f32_slice(
        best_effort_type(),
        &[v as f32, 0.0, 0.0],
        &[DataEndpoint::named("SD_CARD")],
        v,
    )
    .unwrap();
    wire_format::pack_packet(&pkt)
}

fn advertise_side(relay: &Relay, side: usize, sender: &str) {
    crate::tests::ensure_common_test_schema();
    let pkt = build_discovery_announce(sender, 0, &[DataEndpoint::named("SD_CARD")]).unwrap();
    relay.rx_from_side(side, pkt).unwrap();
}

mod header_templates;
mod relay_dedupe;
mod router_dedupe;
mod template_recovery;
