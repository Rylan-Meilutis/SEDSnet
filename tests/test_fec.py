"""Python packet FEC API: side settings, counters, bundle-writer hooks and the
standalone codec. Wire parity with Rust and C is in the cross-binding vectors."""
from __future__ import annotations

import unittest
import zlib

try:
    import sedsnet as seds
except Exception as exc:  # pragma: no cover - environment dependent
    seds = None
    IMPORT_ERROR = exc
else:
    IMPORT_ERROR = None


def frame(seed: int, length: int) -> bytes:
    body = bytes([(seed * 7 + i * 13) & 0x1F if i == 0 else (seed * 7 + i * 13) & 0xFF
                  for i in range(length)])
    return body + zlib.crc32(body).to_bytes(4, "little")


@unittest.skipIf(seds is None, f"sedsnet binding unavailable: {IMPORT_ERROR}")
class FecTests(unittest.TestCase):
    def test_codec_round_trip(self) -> None:
        sources = [frame(i, 12 + i) for i in range(3)]
        enc = seds.FecEncoder(3, 1)
        full = [enc.protect(f) for f in sources]
        self.assertEqual(full, [False, False, True])
        repairs = enc.emit_repairs()
        self.assertEqual(len(repairs), 1)
        self.assertTrue(seds.fec_is_repair(repairs[0]))
        self.assertEqual(repairs[0][0], seds.FEC_REPAIR_MARKER)
        self.assertEqual(enc.stats()["repair_frames_sent"], 1)
        dec = seds.FecDecoder()
        dec.accept_source(sources[0])
        dec.accept_source(sources[2])
        self.assertEqual(dec.accept_repair(repairs[0]), [sources[1]])
        self.assertEqual(dec.stats()["recovered_frames"], 1)
        self.assertIsNone(dec.loss_permille)
        with self.assertRaises(RuntimeError):
            seds.FecEncoder(99, 1)

    def test_split_repairs(self) -> None:
        sources = [frame(i, 40) for i in range(2)]
        enc = seds.FecEncoder(2, 1)
        for f in sources:
            enc.protect(f)
        pieces = enc.emit_repairs(24)
        self.assertGreater(len(pieces), 1)
        self.assertTrue(all(p[0] == seds.FEC_REPAIR_PIECE_MARKER and len(p) <= 24 for p in pieces))
        dec = seds.FecDecoder()
        dec.accept_source(sources[1])
        rebuilt = [f for p in pieces for f in dec.accept_repair(p)]
        self.assertEqual(rebuilt, [sources[0]])

    def test_adaptive_policy(self) -> None:
        self.assertEqual(seds.fec_adapt_repairs(1, 1), 1)
        self.assertEqual(seds.fec_adapt_repairs(1, 1, 5), 0)
        self.assertIn(seds.fec_max_repairs(), (1, 4))

    def test_router_side_settings(self) -> None:
        sent: list[bytes] = []
        router = seds.Router(now_ms=lambda: 0)
        side = router.add_side_packed("radio", lambda b: sent.append(bytes(b)))
        router.set_side_fec(side, 2, 1, flush_ms=400, adaptive=True)
        self.assertEqual(router.side_fec(side),
                         {"k": 2, "r": 1, "flush_ms": 400, "window": 0, "adaptive": True})
        stats = router.fec_side_stats(side)
        self.assertIsNone(stats["loss_permille"])
        router.set_side_fec_loss_hint(side, 40)
        self.assertEqual(router.fec_side_stats(side)["loss_permille"], 40)
        router.set_side_fec_loss_hint(side)
        repairs = []
        for i in range(2):
            repairs += router.fec_protect_frame(side, frame(i, 30))
        self.assertEqual(len(repairs), 1)
        self.assertEqual(router.fec_flush_side(side, True), [])
        with self.assertRaises(RuntimeError):
            router.set_side_fec(side, 40, 1)
        router.set_side_fec(side, 0, 0)
        self.assertEqual(router.side_fec(side)["r"], 0)

    def test_relay_side_settings(self) -> None:
        relay = seds.Relay(now_ms=lambda: 0)
        side = relay.add_side_packed("radio", lambda b: None)
        relay.set_side_fec(side, 4, 1)
        self.assertEqual(relay.side_fec(side)["k"], 4)
        self.assertEqual(relay.fec_side_stats(side)["recovered_frames"], 0)
        relay.set_side_fec_loss_hint(side, None)
        self.assertEqual(relay.fec_flush_side(side), [])
        self.assertEqual(len(relay.fec_protect_frame(side, frame(1, 20))), 0)

    def test_auto_default_and_off_switches(self) -> None:
        # Every side starts on AUTO, the same default as Rust and C.
        router = seds.Router(now_ms=lambda: 0)
        side = router.add_side_packed("can", lambda b: None)
        self.assertEqual(router.side_fec(side), seds.FEC_PARAMS_AUTO)
        self.assertEqual(seds.FEC_PARAMS_AUTO,
                         {"k": 0, "r": 1, "flush_ms": 0, "window": 0, "adaptive": True})
        self.assertEqual(router.fec_side_stats(side)["active_repairs"], 0)
        # Explicit per-side off, and back to the default.
        router.set_side_fec(side, **seds.FEC_PARAMS_OFF)
        self.assertEqual(router.side_fec(side)["r"], 0)
        router.set_side_fec(side, **seds.FEC_PARAMS_AUTO)
        self.assertEqual(router.side_fec(side), seds.FEC_PARAMS_AUTO)
        # Router-wide switch.
        self.assertTrue(router.fec_enabled())
        router.set_fec_enabled(False)
        self.assertFalse(router.fec_enabled())
        router.set_side_fec(side, **seds.FEC_PARAMS_RADIO)
        self.assertEqual(router.fec_protect_frame(side, frame(1, 30)), [])
        self.assertEqual(router.fec_protect_frame(side, frame(2, 30)), [])
        router.set_fec_enabled(True)
        relay = seds.Relay(now_ms=lambda: 0)
        relay.set_fec_enabled(False)
        self.assertFalse(relay.fec_enabled())

    def test_link_defaults(self) -> None:
        self.assertEqual(seds.fec_params_for_link(0, True), seds.FEC_PARAMS_RADIO)
        self.assertEqual(seds.fec_params_for_link(0),
                         {"k": 16, "r": 1, "flush_ms": 100, "window": 0, "adaptive": True})
        self.assertEqual(seds.fec_params_for_link(64)["k"], 16)
        self.assertEqual(seds.fec_params_for_link(8), seds.FEC_PARAMS_OFF)
        self.assertEqual(seds.FEC_PROBE_BLOCKS, 8)
        self.assertEqual(seds.FEC_PROBE_INTERVAL_MS, 1000)
        self.assertEqual(seds.LINK_CAPABILITY_FEC_DECODE, 0x100)


if __name__ == "__main__":
    unittest.main()
