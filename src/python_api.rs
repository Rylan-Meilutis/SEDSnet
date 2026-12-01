//! Python bindings for the SEDS telemetry router.
//!
//! Exposes a small, opinionated API to Python via `pyo3`:
//!
//! - `Packet`
//!   - Immutable view of a `Packet`
//!   - Header fields + payload access
//!   - Packing to wire bytes
//!
//! - `Router`
//!   - Logging (bytes, f32, generic typed)
//!   - RX/TX queue processing (with optional timeouts)
//!   - Python callbacks for TX, packet handlers, and packed handlers
//!   - Side-aware RX entry points and RX queueing variants
//!
//! - `Relay`
//!   - Fans packets out between sides
//!
//! - Top-level helpers
//!   - `unpack_packet_py(data)` → `Packet`
//!   - `peek_header_py(data)` → dict with header fields
//!   - `make_packet(...)` → `Packet`
//!
//! - Dynamic enums
//!   - `DataType`, `DataEndpoint`, `ElemKind`
//!
//! The Python module name is `sedsnet`.

use crate::binding_options::{
    fixed_payload_size_if_static, relay_side_options_for_profile, route_selection_mode_name,
    router_side_options_for_profile,
};
use alloc::{boxed::Box, string::String, sync::Arc as AArc, vec::Vec};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyModule, PyTuple};
use std::collections::BTreeMap;
use std::sync::{Arc as SArc, OnceLock};

#[cfg(feature = "timesync")]
use crate::timesync::{TimeSyncConfig, TimeSyncRole};
use crate::{
    MAX_VALUE_ROUTE_SELECTION_MODE, MessageElement, RouteSelectionMode, TelemetryError,
    TelemetryResult,
    config::{
        DataEndpoint, DataType, RuntimeMemoryConfig, RuntimeTuningConfig, data_type_definition,
        data_type_definition_by_name, data_type_exists, e2e_encryption_policy_from_code,
        endpoint_definition, endpoint_definition_by_name, endpoint_exists, known_endpoints,
        message_class_code, message_class_from_code, message_data_type_code,
        message_data_type_from_code, register_data_type_id_with_description_and_e2e_encryption,
        register_endpoint_id_with_description, register_schema_json_bytes, reliable_code,
        reliable_from_code, remove_data_type, remove_data_type_by_name, remove_endpoint,
        remove_endpoint_by_name, runtime_device_identifier, runtime_tuning_config,
        set_runtime_device_identifier, set_runtime_tuning_config,
    },
    get_needed_message_size,
    packet::Packet,
    relay::{Relay, RelayConfig, RelaySideOptions},
    router::{
        AddressAssignmentMode, Clock, EndpointHandler, LeBytes, NetworkVariablePermissions, Router,
        RouterConfig, RouterE2eEncryptionMode, RouterSideOptions, SideTransportProfile,
    },
    try_enum_from_i32,
    wire_format::{pack_packet, packet_wire_size, peek_envelope, unpack_packet},
};

static GLOBAL_ROUTER_SINGLETON: OnceLock<SArc<Router>> = OnceLock::new();
type EndpointHandlerBundle = (Vec<EndpointHandler>, Vec<Py<PyAny>>, Vec<Py<PyAny>>);

macro_rules! impl_py_vec_accessors {
    ($( $name:ident -> $ty:ty ; $doc:expr );+ $(;)?) => {
        #[pymethods]
        impl PyPacket {
            $(
                #[doc = $doc]
                fn $name(&self) -> PyResult<Vec<$ty>> {
                    self.inner
                        .$name()
                        .map(|v| v.to_vec())
                        .map_err(py_err_from)
                }
            )+
        }
    };
}

mod crypto;
mod dicts;
#[cfg(feature = "fec")]
mod fec;
mod helpers;
mod packet;
mod relay;
mod router;
mod router_extras;
mod router_managed;
mod router_p2p;
mod router_sides;
mod router_timesync;
mod router_traffic;
mod runtime;
mod schema;
mod wire;

use self::dicts::*;
use self::helpers::*;
use self::packet::*;
use self::relay::*;
use self::router::*;
use self::router_extras::call_packed_tx;
use self::runtime::*;
use self::schema::*;

#[pymodule]
/// Initializes the `sedsnet` Python extension module.
pub fn sedsnet(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyRouter>()?;
    m.add_class::<PyPacket>()?;
    m.add_class::<PyRelay>()?;

    m.add_function(wrap_pyfunction!(unpack_packet_py, m)?)?;
    m.add_function(wrap_pyfunction!(peek_header_py, m)?)?;
    m.add_function(wrap_pyfunction!(make_packet, m)?)?;
    m.add_function(wrap_pyfunction!(runtime_device_identifier_py, m)?)?;
    m.add_function(wrap_pyfunction!(set_runtime_device_identifier_py, m)?)?;
    m.add_function(wrap_pyfunction!(set_boot_entropy_py, m)?)?;
    m.add_function(wrap_pyfunction!(set_boot_epoch_py, m)?)?;
    m.add_function(wrap_pyfunction!(runtime_tuning_config_py, m)?)?;
    m.add_function(wrap_pyfunction!(set_runtime_tuning_config_py, m)?)?;
    m.add_function(wrap_pyfunction!(endpoint_identity_py, m)?)?;
    m.add_function(wrap_pyfunction!(data_type_identity_py, m)?)?;
    m.add_function(wrap_pyfunction!(endpoint_exists_py, m)?)?;
    m.add_function(wrap_pyfunction!(data_type_exists_py, m)?)?;
    m.add_function(wrap_pyfunction!(register_endpoint_py, m)?)?;
    m.add_function(wrap_pyfunction!(register_data_type_py, m)?)?;
    m.add_function(wrap_pyfunction!(register_schema_json_bytes_py, m)?)?;
    m.add_function(wrap_pyfunction!(register_schema_json_file_py, m)?)?;
    m.add_function(wrap_pyfunction!(endpoint_info_py, m)?)?;
    m.add_function(wrap_pyfunction!(data_type_info_py, m)?)?;
    m.add_function(wrap_pyfunction!(endpoint_info_by_name_py, m)?)?;
    m.add_function(wrap_pyfunction!(data_type_info_by_name_py, m)?)?;
    m.add_function(wrap_pyfunction!(remove_endpoint_py, m)?)?;
    m.add_function(wrap_pyfunction!(remove_endpoint_by_name_py, m)?)?;
    m.add_function(wrap_pyfunction!(remove_data_type_py, m)?)?;
    m.add_function(wrap_pyfunction!(remove_data_type_by_name_py, m)?)?;
    crypto::add_crypto_api(m)?;
    wire::add_wire_api(m)?;
    #[cfg(feature = "fec")]
    fec::add_fec_api(m)?;

    let enum_mod = PyModule::import(py, "enum")?;
    let int_enum = enum_mod.getattr("IntEnum")?;

    let mod_name: String = m.getattr("__name__")?.extract()?;

    // ------------------ DataType ------------------
    {
        let dt_dict = PyDict::new(py);
        dt_dict.set_item("__module__", &mod_name)?;

        for definition in crate::config::known_data_types() {
            dt_dict.set_item(&definition.name, definition.id.0)?;
            m.add(&definition.name, definition.id.0)?;
        }
        let dt_enum = int_enum.call1(("DataType", dt_dict))?;
        m.add("DataType", dt_enum)?;
    }

    // ------------------ DataEndpoint ------------------
    {
        let ep_dict = PyDict::new(py);
        ep_dict.set_item("__module__", &mod_name)?;
        for definition in crate::config::known_endpoints() {
            ep_dict.set_item(&definition.name, definition.id.0)?;
            m.add(&definition.name, definition.id.0)?;
        }
        let ep_enum = int_enum.call1(("DataEndpoint", ep_dict))?;
        m.add("DataEndpoint", ep_enum)?;
    }

    // ------------------ ElemKind ------------------
    {
        let ek_dict = PyDict::new(py);
        ek_dict.set_item("__module__", &mod_name)?;
        ek_dict.set_item("UNSIGNED", EK_UNSIGNED)?;
        ek_dict.set_item("SIGNED", EK_SIGNED)?;
        ek_dict.set_item("FLOAT", EK_FLOAT)?;
        let ek_enum = int_enum.call1(("ElemKind", ek_dict))?;
        m.add("ElemKind", ek_enum)?;
    }

    // ------------------ RouteSelectionMode ------------------
    {
        let rsm_dict = PyDict::new(py);
        rsm_dict.set_item("__module__", &mod_name)?;
        for v in 0..=MAX_VALUE_ROUTE_SELECTION_MODE {
            if let Some(e) = try_enum_from_i32::<RouteSelectionMode>(v) {
                let name = match e {
                    RouteSelectionMode::Fanout => "Fanout",
                    RouteSelectionMode::Weighted => "Weighted",
                    RouteSelectionMode::Failover => "Failover",
                };
                rsm_dict.set_item(name, v)?;
                m.add(name, v)?;
            }
        }
        let rsm_enum = int_enum.call1(("RouteSelectionMode", rsm_dict))?;
        m.add("RouteSelectionMode", rsm_enum)?;
    }

    Ok(())
}
