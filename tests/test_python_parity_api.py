"""Smoke tests for Python methods added to match the Rust and C APIs."""
from __future__ import annotations

import unittest

try:
    import sedsnet as seds
except Exception as exc:  # pragma: no cover - environment dependent
    seds = None
    IMPORT_ERROR = exc
else:
    IMPORT_ERROR = None


@unittest.skipIf(seds is None, f"sedsnet binding unavailable: {IMPORT_ERROR}")
class PythonParityApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ep = seds.register_endpoint(seds.endpoint_identity("PY_PARITY_EP"), "PY_PARITY_EP")
        cls.ty = seds.register_data_type(seds.data_type_identity("PY_PARITY_TY"), "PY_PARITY_TY",
                                         True, 4, 2, 0, [cls.ep])

    def router(self, frames: list[bytes] | None = None):
        r = seds.Router(now_ms=lambda: 5000, timesync_enabled=False)
        r.set_sender_id("PY_PARITY_NODE")
        side = r.add_side_packed("wire", lambda f: frames.append(bytes(f)) if frames is not None else None)
        return r, side

    def test_route_selection_mode_enum_has_members(self) -> None:
        self.assertEqual([m.name for m in seds.RouteSelectionMode], ["Fanout", "Weighted", "Failover"])
        self.assertEqual((seds.Fanout, seds.Weighted, seds.Failover), (0, 1, 2))

    def test_schema_policy_helpers(self) -> None:
        self.assertEqual(seds.data_type_expected_size(self.ty), 4)
        self.assertTrue(seds.set_data_type_scheduling_class(self.ty, 5))
        with self.assertRaises(RuntimeError):
            seds.data_type_expected_size(0xFFFF_FFF0)

    def test_frames_bundles_and_validation(self) -> None:
        frames: list[bytes] = []
        r, side = self.router(frames)
        r.log_bytes(self.ty, b"\x01\x02\x03\x04")
        r.log_string(self.ty, "ab", timestamp_ms=6000)
        r.process_all_queues()
        data = [f for f in frames if seds.peek_header_py(f)["ty"] == self.ty]
        self.assertEqual(len(data), 2)
        self.assertEqual(seds.unpack_packet_py(data[1]).payload, b"ab\x00\x00")
        seds.validate_packed(data[0])
        with self.assertRaises(RuntimeError):
            seds.validate_packed(data[0][:-1])
        self.assertTrue(seds.compact_bundle_frame_ok(data[0]))
        self.assertIsInstance(seds.frame_priority(data[0]), int)
        bundle = seds.compact_bundle_pack(data)
        self.assertEqual(seds.compact_bundle_unpack(bundle), data)
        packed, count = seds.compact_bundle_pack_budget(data, 4096, record_crc=True)
        self.assertEqual(count, 2)
        self.assertEqual(seds.compact_bundle_unpack(packed), data)
        self.assertEqual(seds.compact_bundle_pack_budget(data, 1), (None, 0))

    def test_router_side_queue_and_peer_helpers(self) -> None:
        r, side = self.router()
        r.set_side_point_to_point(side, True)
        r.set_side_compact_bundle(side, True)
        self.assertTrue(r.side_compact_bundle_active(side))
        r.note_side_link_probe_sample(side, 64, 3)
        r.set_side_link_estimate(side, 2400, 60000)
        adaptive = r.export_runtime_stats()["sides"][0]["adaptive"]
        self.assertEqual(adaptive["estimated_capacity_bps"], 2400)
        self.assertEqual(adaptive["latency_us"], 60000)
        self.assertEqual(adaptive["capacity_source"], 3)
        self.assertEqual(adaptive["health"], "healthy")
        for key in ("latency_samples", "loss_per_1024", "backlog_us", "rx_gap_ms", "last_rx_ms"):
            self.assertIsInstance(adaptive[key], int)
        self.assertEqual(r.export_destination_paths(), [])
        with self.assertRaises(RuntimeError):
            r.set_side_link_estimate(99, 1, 1)
        with self.assertRaises(RuntimeError):
            r.set_side_point_to_point(99, True)
        self.assertFalse(r.has_queued_work())
        self.assertEqual(len(r.queue_counters()), 16)
        self.assertEqual(len(r.memory_counters()), 16)
        self.assertEqual(r.reliable_pending(), [])
        self.assertEqual(r.take_exhausted_reliable(), [])
        self.assertFalse(r.complete_reliable(12345))
        self.assertIsNone(r.preferred_discovery_master())
        r.set_preferred_discovery_master("GS")
        self.assertEqual(r.preferred_discovery_master(), "GS")
        self.assertIsNone(r.resolve_address(0xDEAD))
        self.assertIsInstance(r.address_book(), list)
        self.assertEqual(r.forget_peer("NOBODY"), 0)
        with self.assertRaises(RuntimeError):
            r.forget_peer("")
        r.request_topology()
        r.request_schema()
        r.drain_queues_with_timeout(0)
        r.dispatch_tx_queue_with_timeout(0)
        r.process_tx_queue()
        r.process_rx_queue()
        r.enable_managed_variable(self.ty)
        r.disable_managed_variable(self.ty)
        self.assertFalse(r.relayed_frame_satisfied(side, b""))

    def test_time_helpers(self) -> None:
        self.assertEqual(seds.stamp_cmp(1, 5, 1, 5), 0)
        self.assertEqual(seds.stamp_cmp(0, 9, 1, 0), -1)
        self.assertEqual(seds.stamp_cmp(2, 0, 1, 9), 1)
        self.assertIsNone(seds.timesync_error_code_us(127))
        self.assertIsInstance(seds.timesync_error_code_us(1), int)
        r = seds.Router(now_ms=lambda: 5000)
        self.assertIsNone(r.network_time_us())
        r.update_network_time_source("gps", 200, year=2026, month=11, day=29, hour=1, minute=2,
                                     second=3, ttl_ms=10_000)
        self.assertIsNotNone(r.network_time_ms())
        r.clear_network_time_source("gps")
        r.set_utc_reference_offset(1_000, 10)
        r.set_utc_reference_offset(None)
        r.set_side_timesync_path(0, 100, -5)
        r.set_side_timesync_min_delay(0, 1000)
        r.set_side_timesync_stamp_uncertainty(0, 500)
        r.set_local_network_date(2026, 11, 29)
        r.clear_local_network_time()
        with self.assertRaises(RuntimeError):
            seds.Router().update_network_time_source("", 1)

    def test_relay_parity_methods(self) -> None:
        relay = seds.Relay(now_ms=lambda: 0)
        a = relay.add_side_packed_small_packets("a", lambda f: None, max_frame_bytes=64)
        relay.note_side_link_probe_sample(a, 32, 2)
        relay.set_side_link_estimate(a, 11520, 2000)
        self.assertEqual(relay.export_runtime_stats()["sides"][0]["adaptive"]["latency_us"], 2000)
        self.assertEqual(relay.export_destination_paths(), [])
        relay.drain_queues_with_timeout(0)


if __name__ == "__main__":
    unittest.main()
