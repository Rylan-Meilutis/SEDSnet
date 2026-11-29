use std::sync::Once;

use crate::config::{
    MAX_HANDLER_RETRIES, RELIABLE_MAX_END_TO_END_ACK_CACHE, RELIABLE_MAX_END_TO_END_PENDING,
    RELIABLE_MAX_RETURN_ROUTES, RuntimeMemoryConfig,
    register_data_type_id_with_description_and_e2e_encryption, register_data_type_with_description,
    register_endpoint_with_description, remove_data_type, remove_data_type_by_name,
    remove_endpoint_by_name,
};

use crate::discovery::{
    DISCOVERY_FAST_INTERVAL_MS, DISCOVERY_ROUTE_TTL_MS, DISCOVERY_SLOW_LINK_PING_INTERVAL_MS,
    LINK_CAPABILITY_CHUNKING, LINK_CAPABILITY_END_TO_END_RELIABILITY,
    LINK_CAPABILITY_HEADER_TEMPLATES, LINK_CAPABILITY_OMIT_UNCHANGED_TIMESTAMPS,
    LINK_CAPABILITY_RELIABILITY, LINK_PROFILE_IPV4_LIKE, LinkCapabilities, TopologyBoardNode,
    build_discovery_announce, build_discovery_link_capabilities, build_discovery_timesync_sources,
    build_discovery_topology, decode_discovery_link_capabilities,
};

use crate::relay::{Relay, RelaySideOptions};

use crate::router::{
    Clock, EndpointHandler, NetworkVariablePermissions, RouterConfig, RouterE2eEncryptionMode,
    RouterSideOptions,
};

use crate::tests::count_packets_of_type;

use crate::tests::timeout_tests::StepClock;

use crate::{
    DataEndpoint, DataType, E2eEncryptionPolicy, MessageClass, MessageDataType, MessageElement,
    ReliableMode, RouteSelectionMode, TelemetryError, TelemetryResult,
};

use crate::{packet::Packet, router::Router, wire_format};

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use std::sync::{Arc, Mutex};

fn zero_clock() -> Box<dyn Clock + Send + Sync> {
    StepClock::new_box(0, 0)
}

fn crypto_test_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    let guard = LOCK.lock().unwrap();
    crate::crypto::clear_c_cryptography_provider();
    crate::crypto::clear_rust_cryptography_provider();
    crate::crypto::clear_software_keys();
    guard
}

fn ensure_topology_test_schema() {
    static INIT: Once = Once::new();

    INIT.call_once(|| {
        let radio = DataEndpoint::try_named("RADIO").unwrap_or_else(|| {
            register_endpoint_with_description("RADIO", "test radio endpoint", false)
                .expect("register RADIO")
        });
        let sd_card = DataEndpoint::try_named("SD_CARD").unwrap_or_else(|| {
            register_endpoint_with_description("SD_CARD", "test sd endpoint", false)
                .expect("register SD_CARD")
        });
        if DataType::try_named("GPS_DATA").is_none() {
            register_data_type_with_description(
                "GPS_DATA",
                "test gps data type",
                MessageElement::Static(3, MessageDataType::Float32, MessageClass::Data),
                &[radio, sd_card],
                ReliableMode::None,
                1,
            )
            .expect("register GPS_DATA");
        }
    });
}

fn ensure_reliable_overlap_test_schema() -> DataType {
    static INIT: Once = Once::new();

    INIT.call_once(|| {
        let gs = DataEndpoint::try_named("GROUND_STATION").unwrap_or_else(|| {
            register_endpoint_with_description(
                "GROUND_STATION",
                "test ground station endpoint",
                false,
            )
            .expect("register GROUND_STATION")
        });
        let actuator = DataEndpoint::try_named("ACTUATOR_BOARD").unwrap_or_else(|| {
            register_endpoint_with_description("ACTUATOR_BOARD", "test actuator endpoint", false)
                .expect("register ACTUATOR_BOARD")
        });
        if DataType::try_named("RELIABLE_COMMAND_TEST").is_none() {
            register_data_type_with_description(
                "RELIABLE_COMMAND_TEST",
                "test reliable command type",
                MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
                &[gs, actuator],
                ReliableMode::Ordered,
                1,
            )
            .expect("register RELIABLE_COMMAND_TEST");
        }
    });

    DataType::named("RELIABLE_COMMAND_TEST")
}

fn ensure_managed_variable_test_schema() -> DataType {
    ensure_reliable_overlap_test_schema();
    let actuator = DataEndpoint::named("ACTUATOR_BOARD");
    if DataType::try_named("MANAGED_VARIABLE_TEST").is_none() {
        register_data_type_with_description(
            "MANAGED_VARIABLE_TEST",
            "non-hop-reliable managed variable used to verify end-to-end ACK routing",
            MessageElement::Static(1, MessageDataType::Float32, MessageClass::Data),
            &[actuator],
            ReliableMode::None,
            1,
        )
        .expect("register MANAGED_VARIABLE_TEST");
    }
    DataType::named("MANAGED_VARIABLE_TEST")
}

#[derive(Clone)]
struct SharedClock {
    now_ms: Arc<AtomicU64>,
}

impl Clock for SharedClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

fn endpoint_by_name(name: &str) -> Option<DataEndpoint> {
    for i in 0..=crate::MAX_VALUE_DATA_ENDPOINT {
        if let Some(ep) = DataEndpoint::try_from_u32(i)
            && ep.as_str().as_ref() == name
        {
            return Some(ep);
        }
    }
    None
}

fn datatype_by_name(name: &str) -> Option<DataType> {
    for i in 0..=crate::MAX_VALUE_DATA_TYPE {
        if let Some(ty) = DataType::try_from_u32(i)
            && crate::get_message_name(ty).as_ref() == name
        {
            return Some(ty);
        }
    }
    None
}

fn pump_routers(routers: &[&Router], rounds: usize) {
    for _ in 0..rounds {
        for router in routers {
            router.process_all_queues().unwrap();
        }
    }
}

fn side_stats(
    stats: &crate::diagnostics::RuntimeStatsSnapshot,
    side_id: usize,
) -> &crate::diagnostics::RuntimeSideStats {
    stats
        .sides
        .iter()
        .find(|side| side.side_id == side_id)
        .unwrap()
}

fn type_stats(
    side: &crate::diagnostics::RuntimeSideStats,
    ty: DataType,
) -> &crate::diagnostics::RuntimeTypeStats {
    side.data_types
        .iter()
        .find(|item| item.data_type == ty)
        .unwrap()
}

mod e2e_crypto;
mod election_and_recovery;
mod failover_and_periodic;
mod identity_and_capabilities;
mod link_local_and_timesync;
mod network_variables;
mod ownership;
mod queue_service;
mod relay_routes;
mod relayed_receipts;
mod reliable_tracking;
mod route_selection;
mod runtime_routes;
mod runtime_stats;
mod slow_links;
mod snapshots;
