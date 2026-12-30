"""Every C API function has a Python counterpart (or a stated reason it cannot),
and the Python type stubs list exactly what the extension exports.

Both bindings wrap the same Rust API, so C <-> Python coverage plus the Rust
cross-binding wire vectors keep all three at feature parity. See
docs/binding-parity.md for the human-readable matrix.
"""
from __future__ import annotations

import ast
import pathlib
import re
import unittest

try:
    import sedsnet as seds
except Exception as exc:  # pragma: no cover - environment dependent
    seds = None
    IMPORT_ERROR = exc
else:
    IMPORT_ERROR = None

ROOT = pathlib.Path(__file__).resolve().parents[1]

# Default mapping: seds_router_X -> Router.X, seds_relay_X -> Relay.X,
# seds_X -> module X. These differ by name (idiomatic Python shape).
RENAMED = {
    "seds_router_new": "Router",
    "seds_router_new_ex": "Router",
    "seds_router_new_with_memory": "Router",
    "seds_relay_new": "Relay",
    "seds_relay_new_with_memory": "Relay",
    "seds_router_receive": "Router.receive_packet",
    "seds_router_receive_from_side": "Router.receive_packet_from_side",
    "seds_router_rx_packet_to_queue": "Router.receive_packet_queue",
    "seds_router_rx_packet_to_queue_from_side": "Router.receive_packet_queue_from_side",
    "seds_router_rx_packed_packet_to_queue": "Router.receive_packed_queue",
    "seds_router_rx_packed_packet_to_queue_from_side": "Router.receive_packed_queue_from_side",
    "seds_router_log_typed": "Router.log",
    "seds_router_log_typed_ex": "Router.log",
    "seds_router_log_queue_typed": "Router.log",
    "seds_router_log_bytes_ex": "Router.log_bytes",
    "seds_router_log_f32_ex": "Router.log_f32",
    "seds_router_log_string_ex": "Router.log_string",
    "seds_router_export_client_stats": "Router.client_stats",
    "seds_relay_export_client_stats": "Relay.client_stats",
    "seds_router_export_memory_layout": "Router.export_memory_layout_json",
    "seds_relay_export_memory_layout": "Relay.export_memory_layout_json",
    "seds_router_copy_memory_counters": "Router.memory_counters",
    "seds_router_copy_queue_counters": "Router.queue_counters",
    "seds_router_copy_reliable_pending": "Router.reliable_pending",
    "seds_router_cached_managed_variable_packed": "Router.cached_network_variable",
    "seds_router_get_network_variable_packed": "Router.get_network_variable",
    "seds_router_set_network_variable_packed": "Router.set_network_variable",
    "seds_router_seed_managed_variable_packed": "Router.seed_managed_variable",
    "seds_router_get_network_time": "Router.network_time",
    "seds_router_get_network_time_ms": "Router.network_time_ms",
    "seds_router_get_network_time_ms_with_epoch": "Router.network_time_ms_with_epoch",
    "seds_router_get_network_time_us": "Router.network_time_us",
    "seds_router_get_timesync_status": "Router.timesync_status",
    "seds_router_network_stamp_fresh": "Router.network_stamp_is_fresh",
    "seds_router_raise_time_epoch": "Router.raise_network_time_epoch",
    "seds_router_configure_timesync_ex": "Router.configure_timesync",
    "seds_router_resolve_hostname_address": "Router.resolve_hostname",
    "seds_router_resolve_address_hostname": "Router.resolve_address",
    "seds_get_runtime_tuning_config": "runtime_tuning_config",
    "seds_schema_register_json_bytes": "register_schema_json_bytes",
    "seds_schema_register_json_file": "register_schema_json_file",
    "seds_endpoint_register": "register_endpoint",
    "seds_endpoint_register_ex": "register_endpoint",
    "seds_endpoint_get_info": "endpoint_info",
    "seds_endpoint_get_info_by_name": "endpoint_info_by_name",
    "seds_endpoint_remove": "remove_endpoint",
    "seds_endpoint_remove_by_name": "remove_endpoint_by_name",
    "seds_dtype_register": "register_data_type",
    "seds_dtype_register_ex": "register_data_type",
    "seds_dtype_exists": "data_type_exists",
    "seds_dtype_identity": "data_type_identity",
    "seds_dtype_expected_size": "data_type_expected_size",
    "seds_dtype_get_info": "data_type_info",
    "seds_dtype_get_info_by_name": "data_type_info_by_name",
    "seds_dtype_remove": "remove_data_type",
    "seds_dtype_remove_by_name": "remove_data_type_by_name",
    "seds_dtype_set_e2e_encryption_policy": "set_data_type_e2e_encryption_policy",
    "seds_dtype_set_scheduling_class": "set_data_type_scheduling_class",
    "seds_pkt_unpack_owned": "unpack_packet_py",
    "seds_pkt_unpack_header_owned": "peek_header_py",
    "seds_pkt_validate_packed": "validate_packed",
    "seds_pkt_pack": "Packet.pack",
    "seds_pkt_header_string": "Packet.header_string",
    "seds_pkt_to_string": "Packet.__str__",
    "seds_pkt_bytes_ptr": "Packet.payload",
    "seds_pkt_data_ptr": "Packet.payload",
    "seds_pkt_copy_bytes": "Packet.payload",
    "seds_pkt_copy_data": "Packet.payload",
    "seds_pkt_get_typed": "Packet.payload",
    "seds_pkt_get_string": "Packet.data_as_string",
    "seds_pkt_get_bool": "Packet.data_as_bool",
    "seds_pkt_get_u8": "Packet.data_as_u8",
    "seds_pkt_get_u16": "Packet.data_as_u16",
    "seds_pkt_get_u32": "Packet.data_as_u32",
    "seds_pkt_get_u64": "Packet.data_as_u64",
    "seds_pkt_get_i8": "Packet.data_as_i8",
    "seds_pkt_get_i16": "Packet.data_as_i16",
    "seds_pkt_get_i32": "Packet.data_as_i32",
    "seds_pkt_get_i64": "Packet.data_as_i64",
    "seds_pkt_get_f32": "Packet.data_as_f32",
    "seds_pkt_get_f64": "Packet.data_as_f64",
    "seds_fec_encoder_new": "FecEncoder",
    "seds_fec_encoder_protect": "FecEncoder.protect",
    "seds_fec_encoder_due": "FecEncoder.due",
    "seds_fec_encoder_emit_repairs": "FecEncoder.emit_repairs",
    "seds_fec_encoder_set_active_repairs": "FecEncoder.set_active_repairs",
    "seds_fec_encoder_stats": "FecEncoder.stats",
    "seds_fec_decoder_new": "FecDecoder",
    "seds_fec_decoder_accept_source": "FecDecoder.accept_source",
    "seds_fec_decoder_accept_repair": "FecDecoder.accept_repair",
    "seds_fec_decoder_stats": "FecDecoder.stats",
}

# C calls with no Python counterpart, and why.
C_ONLY = {
    "seds_router_free": "Python objects are garbage collected",
    "seds_relay_free": "Python objects are garbage collected",
    "seds_owned_pkt_free": "Python objects are garbage collected",
    "seds_owned_pkt_view": "C borrowed view of an owned packet; Python returns Packet objects",
    "seds_owned_header_free": "Python objects are garbage collected",
    "seds_owned_header_view": "C borrowed view of an owned header; peek_header_py returns a dict",
    "seds_name_cstr": "static inline C string helper",
    "seds_side_is_valid": "static inline C side-handle helper; Python raises instead of returning -1",
    "seds_error_to_string": "Python raises exceptions that carry the error text",
    "seds_error_to_string_len": "Python raises exceptions that carry the error text",
    "seds_set_clock_us": "embedded monotonic clock hook; Python routers take a now_ms callable",
    "seds_set_crc32_fn": "embedded hardware CRC hook (function pointer)",
    "seds_set_memory_admission_probe": "embedded allocator probe (function pointer)",
    "seds_set_memory_admission_probe_v2": "embedded allocator probe (function pointer)",
    "seds_packet_store_configure": "compact-packet-store arena is an embedded feature not built into Python wheels",
    "seds_packet_store_compact": "compact-packet-store arena is an embedded feature not built into Python wheels",
    "seds_packet_store_stats": "compact-packet-store arena is an embedded feature not built into Python wheels",
    "seds_router_rx_packed_packet_to_queue_isr": "interrupt-context enqueue; Python has no ISRs (use receive_packed_queue)",
    "seds_router_rx_packed_packet_to_queue_from_side_isr": "interrupt-context enqueue; Python has no ISRs (use receive_packed_queue_from_side)",
    "seds_fec_encoder_free": "Python objects are garbage collected",
    "seds_fec_decoder_free": "Python objects are garbage collected",
    "seds_pq_register_trng": "firmware hardware TRNG hook (function pointers); not built into Python wheels",
    "seds_pq_clear_trng": "firmware hardware TRNG hook; not built into Python wheels",
    "seds_pq_random": "post-quantum back end is not built into Python wheels in stage 1",
    "seds_pq_set_personalization": "firmware DRBG personalisation (device UID, boot counter); not built into Python wheels",
    "seds_pq_register_hw_hash": "firmware HASH peripheral hook (function pointers)",
    "seds_pq_register_hw_aes": "firmware AES/CRYP peripheral hook (function pointers)",
    "seds_pq_clear_hw": "firmware peripheral hooks",
    "seds_set_zstd_decode_capable": "honest codec capabilities (embedded and opt-in C builds); Python wheels are hosted and always decode",
    "seds_zstd_decode_capable": "honest codec capabilities (embedded and opt-in C builds); Python wheels are hosted and always decode",
}

# Present in Python only when the extension is built with the named feature.
FEATURE_GATED = {
    "Router.set_latest_value_side": "latest-value-egress",
    "Relay.set_latest_value_side": "latest-value-egress",
    "Router.flush_side_batches": "batch-delta",
    "Router.side_batch_pending": "batch-delta",
    "Router.next_batch_deadline_ms": "batch-delta",
    "init_zstd_workspace": "zstd-workspace",
    "release_zstd_workspace": "zstd-workspace",
    "zstd_workspace_sizes": "zstd-workspace",
}


def header_functions() -> set[str]:
    text = (ROOT / "C-Headers" / "sedsnet.h").read_text(encoding="utf-8")
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return set(re.findall(r"\b(seds_[a-z0-9_]+)\s*\(", text))


def python_target(c_name: str) -> str | None:
    if c_name in C_ONLY:
        return None
    if c_name in RENAMED:
        return RENAMED[c_name]
    if c_name.endswith("_len") and c_name.removesuffix("_len") in header_functions():
        return python_target(c_name.removesuffix("_len"))  # C buffer sizing
    if c_name.startswith("seds_router_"):
        return "Router." + c_name.removeprefix("seds_router_")
    if c_name.startswith("seds_relay_"):
        return "Relay." + c_name.removeprefix("seds_relay_")
    return c_name.removeprefix("seds_")


def stub_tree() -> ast.Module:
    return ast.parse((ROOT / "python-files" / "sedsnet" / "sedsnet.pyi").read_text(encoding="utf-8"))


def stub_names() -> set[str]:
    names = set()
    for node in stub_tree().body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, ast.FunctionDef):
                    names.add(f"{node.name}.{item.name}")
    return names


class BindingParityTests(unittest.TestCase):
    def test_every_c_function_is_classified(self) -> None:
        for name in sorted(header_functions()):
            with self.subTest(c=name):
                if name in C_ONLY:
                    self.assertTrue(C_ONLY[name])
                else:
                    self.assertIsNotNone(python_target(name))
        for name in [*RENAMED, *C_ONLY]:
            with self.subTest(stale=name):
                self.assertIn(name, header_functions(), "table entry for a removed C function")

    @unittest.skipIf(seds is None, f"sedsnet binding unavailable: {IMPORT_ERROR}")
    def test_every_c_function_has_a_python_counterpart(self) -> None:
        missing = []
        for name in sorted(header_functions()):
            target = python_target(name)
            if target is None or target in FEATURE_GATED:
                continue
            obj = seds
            for part in target.split("."):
                obj = getattr(obj, part, None)
            if obj is None:
                missing.append(f"{name} -> {target}")
        self.assertEqual(missing, [])

    @unittest.skipIf(seds is None, f"sedsnet binding unavailable: {IMPORT_ERROR}")
    def test_stubs_match_the_extension(self) -> None:
        stubs = stub_names()
        exported = set()
        enums = {"DataType", "DataEndpoint", "ElemKind", "RouteSelectionMode"}
        enum_members = set()
        for enum in enums:
            enum_members |= {m.name for m in getattr(seds, enum)}
        for name in dir(seds.sedsnet):
            if name.startswith("_") or name in enum_members or name == "sedsnet":
                continue
            exported.add(name)
            obj = getattr(seds.sedsnet, name)
            if name in {"Router", "Relay", "Packet", "FecEncoder", "FecDecoder"}:
                exported |= {f"{name}.{m}" for m in vars(obj) if not m.startswith("_")}
        exported -= set(FEATURE_GATED)
        self.assertEqual(sorted(exported - stubs), [], "exported but missing from sedsnet.pyi")
        stale = {n for n in stubs - exported if n not in FEATURE_GATED and n not in enum_members
                 and not n.endswith(".__init__") and not n.endswith(".__str__")}
        self.assertEqual(sorted(stale), [], "in sedsnet.pyi but not exported")


if __name__ == "__main__":
    unittest.main()
