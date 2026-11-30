"""Gate logic of the performance smoke (tools/perf-smoke/perf_smoke.py)."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location("perf_smoke", ROOT / "tools/perf-smoke/perf_smoke.py")
perf_smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(perf_smoke)


def record(insns=1000.0, allocs=0.0, peak=0, locks=2.0):
    return {"ops": 10, "insns_per_op": insns, "allocs_per_op": allocs, "bytes_per_op": 0.0,
            "peak": peak, "locks_per_op": locks, "clock_per_op": 1.0, "max_insns": 0}


class PerfSmokeGateTests(unittest.TestCase):
    def compare(self, current, baseline, limits=None, gate_insns=True):
        return perf_smoke.compare("mcu", current, baseline, limits or {}, 0.10, gate_insns)

    def test_within_tolerance_passes(self):
        failures, _ = self.compare({"a": record(insns=1099)}, {"a": record()})
        self.assertEqual(failures, [])

    def test_instruction_regression_fails(self):
        failures, _ = self.compare({"a": record(insns=1101)}, {"a": record()})
        self.assertEqual(len(failures), 1)
        self.assertIn("insns_per_op", failures[0])

    def test_host_instructions_are_informational(self):
        failures, _ = self.compare({"a": record(insns=5000)}, {"a": record()}, gate_insns=False)
        self.assertEqual(failures, [])

    def test_any_new_allocation_fails(self):
        failures, _ = self.compare({"a": record(allocs=0.01)}, {"a": record()})
        self.assertEqual(len(failures), 1)
        self.assertIn("allocs_per_op", failures[0])

    def test_heap_peak_has_tolerance_and_slack(self):
        self.assertEqual(self.compare({"a": record(peak=1000 + 100 + 64)}, {"a": record(peak=1000)})[0], [])
        self.assertEqual(len(self.compare({"a": record(peak=1000 + 100 + 65)}, {"a": record(peak=1000)})[0]), 1)

    def test_missing_scenario_fails_and_new_one_is_noted(self):
        failures, notes = self.compare({"b": record()}, {"a": record()})
        self.assertTrue(any("missing" in f for f in failures))
        self.assertTrue(any("new scenario" in n for n in notes))

    def test_hard_limit_fails_even_when_baseline_allows(self):
        failures, _ = self.compare({"a": record(insns=1000)}, {"a": record()},
                                   limits={"a": {"insns_per_op": 900}})
        self.assertTrue(any("hard limit" in f for f in failures))

    def test_parse_reads_records_and_platform(self):
        meta, scenarios = perf_smoke.parse(
            "noise\nPERF platform=mcu counter=icount\n"
            "PERF name=idle.tick ops=4 insns=400 allocs=0 bytes=0 peak=12 locks=8 clock=4 max=150 busy_ticks=1\n"
            "PERF name=footprint ops=1 insns=- allocs=3 bytes=99 peak=99 locks=0 clock=0 max=-\nPERF done\n")
        self.assertEqual(meta["counter"], "icount")
        self.assertEqual(scenarios["idle.tick"]["insns_per_op"], 100)
        self.assertEqual(scenarios["idle.tick"]["locks_per_op"], 2)
        self.assertEqual(scenarios["idle.tick"]["busy_ticks"], 1)
        self.assertIsNone(scenarios["footprint"]["insns_per_op"])

    def test_committed_baseline_covers_both_platforms(self):
        baseline = json.loads((ROOT / "tools/perf-smoke/baseline.json").read_text())
        self.assertIn("toolchain", baseline)
        for platform in ("mcu", "host"):
            self.assertIn("idle.leaf_tick", baseline[platform]["scenarios"])

    def test_ci_runs_the_smoke_as_its_own_job(self):
        workflow = (ROOT / ".github/workflows/perf-smoke.yml").read_text()
        self.assertIn("python3 tools/perf-smoke/perf_smoke.py", workflow)
        self.assertIn("qemu-system-arm", workflow)
        # The image gate measures zstd's C code: the compiler is pinned and
        # checked, never whatever apt ships.
        self.assertIn("arm-gnu-toolchain-14.3.rel1-x86_64-arm-none-eabi.tar.xz", workflow)
        self.assertIn("sha256sum -c", workflow)
        self.assertIn("GITHUB_PATH", workflow)
        self.assertNotIn("secrets.", workflow)


if __name__ == "__main__":
    unittest.main()
