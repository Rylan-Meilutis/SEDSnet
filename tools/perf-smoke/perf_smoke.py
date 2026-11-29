#!/usr/bin/env python3
"""SEDSnet performance smoke: deterministic per-scenario costs against a baseline.

Two builds run the same scenarios (src/scenarios.rs):

* mcu  - the `embedded` (no_std) build for Cortex-M4 with the firmware
         profile (opt-level "z", fat LTO), run under
         `qemu-system-arm -M mps2-an386 -icount`. Instruction counts are exact
         and identical on every host, so they are gated.
* host - the std build with the full feature set, release profile.
         Instruction counts come from the CPU's counter when the kernel
         exposes it (most CI virtual machines do not) and are informational;
         allocation counts are deterministic and gated.

Gates (per scenario, against baseline.json):
  instructions/op (mcu)        > baseline * (1 + tolerance)   -> fail
  allocations/op (mcu, host)   > baseline (any increase)      -> fail
  heap high-water (mcu, host)  > baseline * (1 + tolerance) + 64 B -> fail
  lock calls/op (mcu)          > baseline * (1 + tolerance)   -> fail
  hand-set absolute limits in baseline.json "limits"          -> fail

Usage:
  python3 tools/perf-smoke/perf_smoke.py            # build, run, compare
  python3 tools/perf-smoke/perf_smoke.py --update   # rewrite the baseline
  python3 tools/perf-smoke/perf_smoke.py --profile idle.leaf_tick
      # per-function instruction profile of one mcu scenario (QEMU exec trace)
  python3 tools/perf-smoke/perf_smoke.py --trace-allocs leaf.log_immediate
      # call stacks of one host scenario's allocations

Needs: rustup with the baseline's toolchain and its thumbv7em-none-eabihf
target, qemu-system-arm.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
BASELINE = HERE / "baseline.json"
SCHEMA = REPO / "telemetry_config.test.json"
MCU_TARGET = "thumbv7em-none-eabihf"
ICOUNT_SHIFT = 7  # must match ICOUNT_SHIFT in src/bin/mcu.rs
HOST_FEATURES = "host,sedsnet/compact-packet-compression,sedsnet/fair-admission,sedsnet/latest-value-egress"
GATED_FIELDS = ("insns_per_op", "allocs_per_op", "peak", "locks_per_op")
PEAK_SLACK_BYTES = 64


def log(msg: str) -> None:
    print(msg, flush=True)


def cargo_cmd(toolchain: str | None) -> list[str]:
    if toolchain and shutil.which("rustup"):
        installed = subprocess.run(["rustup", "toolchain", "list"], capture_output=True, text=True).stdout
        if any(line.split()[0].startswith(toolchain) for line in installed.splitlines() if line.strip()):
            return ["cargo", f"+{toolchain}"]
        log(f"warning: toolchain {toolchain} is not installed; using the default toolchain "
            "(instruction counts may differ from the baseline)")
    return ["cargo"]


def rustc_version(toolchain: str | None) -> str:
    cmd = ["rustc", f"+{toolchain}", "-V"] if toolchain and cargo_cmd(toolchain) != ["cargo"] else ["rustc", "-V"]
    return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()


MCU_EXTRA_FEATURES: list[str] = []


def build(platform: str, toolchain: str | None, offline: bool) -> Path:
    env = os.environ.copy()
    env["SEDSNET_EMBEDDED_SCHEMA_PATH"] = str(SCHEMA)
    target_dir = HERE / "target"
    cmd = [*cargo_cmd(toolchain), "build", "--manifest-path", str(HERE / "Cargo.toml"),
           "--target-dir", str(target_dir)]
    if offline:
        cmd.append("--offline")
    if platform == "mcu":
        features = ",".join(["mcu", *(f"sedsnet/{f}" for f in MCU_EXTRA_FEATURES)])
        cmd += ["--profile", "mcu", "--target", MCU_TARGET, "--features", features]
        out = target_dir / MCU_TARGET / "mcu" / "perf-smoke-mcu"
    else:
        cmd += ["--release", "--features", HOST_FEATURES]
        out = target_dir / "release" / "perf-smoke-host"
    log("+ " + " ".join(cmd))
    # Build from outside the repository: its .cargo/config.toml carries
    # firmware link arguments that the harness binary must not get.
    subprocess.run(cmd, cwd=tempfile.gettempdir(), env=env, check=True)
    return out


def qemu_cmd(elf: Path, extra: list[str] | None = None) -> list[str]:
    return ["qemu-system-arm", "-M", "mps2-an386", "-nographic", "-monitor", "none",
            "-semihosting-config", "enable=on,target=native",
            "-icount", f"shift={ICOUNT_SHIFT}", *(extra or []), "-kernel", str(elf)]


def run(platform: str, binary: Path) -> str:
    if platform == "mcu":
        cmd = qemu_cmd(binary)
        env = None
    else:
        cmd = [str(binary)]
        env = os.environ.copy()
        env["SEDSNET_STATIC_SCHEMA_PATH"] = str(SCHEMA)
    log("+ " + " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=1800)
    if proc.returncode != 0 or "PERF done" not in proc.stdout:
        sys.stdout.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"error: {platform} perf smoke run failed (exit {proc.returncode})")
    return proc.stdout


def parse(output: str) -> tuple[dict[str, str], dict[str, dict]]:
    meta: dict[str, str] = {}
    scenarios: dict[str, dict] = {}
    for line in output.splitlines():
        if not line.startswith("PERF ") or line.startswith("PERF info "):
            continue
        fields = dict(kv.split("=", 1) for kv in line[5:].split() if "=" in kv)
        name = fields.pop("name", None)
        if name is None:
            meta.update(fields)
            continue
        ops = max(int(fields["ops"]), 1)

        def per_op(key: str) -> float | None:
            value = fields.get(key, "-")
            return None if value == "-" else round(int(value) / ops, 2)

        record = {
            "ops": ops,
            "insns_per_op": per_op("insns"),
            "allocs_per_op": per_op("allocs"),
            "bytes_per_op": per_op("bytes"),
            "peak": int(fields["peak"]),
            "locks_per_op": per_op("locks"),
            "clock_per_op": per_op("clock"),
            "max_insns": None if fields.get("max", "-") == "-" else int(fields["max"]),
        }
        for key, value in fields.items():
            if key not in ("ops", "insns", "allocs", "bytes", "peak", "locks", "clock", "max"):
                record[key] = int(value) if value.isdigit() else value
        scenarios[name] = record
    return meta, scenarios


def compare(platform: str, current: dict[str, dict], baseline: dict[str, dict],
            limits: dict[str, dict], tolerance: float, gate_insns: bool) -> tuple[list[str], list[str]]:
    """Returns (failures, notes)."""
    failures: list[str] = []
    notes: list[str] = []
    for name in sorted(set(baseline) - set(current)):
        failures.append(f"{platform}/{name}: scenario missing from the run")
    for name, cur in current.items():
        base = baseline.get(name)
        if base is None:
            notes.append(f"{platform}/{name}: new scenario (not in baseline; run --update)")
            continue
        for field in GATED_FIELDS:
            b, c = base.get(field), cur.get(field)
            if b is None or c is None:
                continue
            if field == "insns_per_op" and not gate_insns:
                continue
            if field == "allocs_per_op":
                bad = c > b
                allowed = b
            elif field == "peak":
                allowed = b * (1 + tolerance) + PEAK_SLACK_BYTES
                bad = c > allowed
            else:
                allowed = b * (1 + tolerance)
                bad = c > allowed
            if bad:
                failures.append(f"{platform}/{name}: {field} {c:g} > allowed {allowed:g} (baseline {b:g})")
            elif b and c < b * (1 - tolerance):
                notes.append(f"{platform}/{name}: {field} improved {b:g} -> {c:g}; "
                             "consider --update to lock it in")
        for field, cap in limits.get(name, {}).items():
            c = cur.get(field)
            if c is not None and c > cap:
                failures.append(f"{platform}/{name}: {field} {c:g} exceeds the hard limit {cap:g}")
    return failures, notes


def table(platform: str, current: dict[str, dict], baseline: dict[str, dict]) -> None:
    log(f"\n{platform}: per-operation costs (baseline in parentheses when different)")
    log(f"  {'scenario':<28} {'insns/op':>18} {'allocs/op':>14} {'bytes/op':>16} "
        f"{'peak B':>14} {'locks/op':>12} {'max insns':>10}")

    def cell(cur, base, width):
        if cur is None:
            return f"{'-':>{width}}"
        text = f"{cur:g}"
        if base is not None and base != cur:
            text += f" ({base:g})"
        return f"{text:>{width}}"

    for name, cur in current.items():
        base = baseline.get(name, {})
        log(f"  {name:<28} {cell(cur['insns_per_op'], base.get('insns_per_op'), 18)} "
            f"{cell(cur['allocs_per_op'], base.get('allocs_per_op'), 14)} "
            f"{cell(cur['bytes_per_op'], base.get('bytes_per_op'), 16)} "
            f"{cell(cur['peak'], base.get('peak'), 14)} "
            f"{cell(cur['locks_per_op'], base.get('locks_per_op'), 12)} "
            f"{cell(cur['max_insns'], None, 10)}")


def profile(toolchain: str | None, offline: bool, scenario: str, top: int) -> None:
    """Per-function instruction profile of one mcu scenario.

    The binary is rebuilt with only the scenario's group (and shortened
    loops). QEMU logs every executed translation block (-d exec,nochain)
    and each block's instructions once (-d in_asm); instructions executed
    between perf_region_begin/perf_region_end of the scenario are attributed
    to the function containing each block.
    """
    import bisect
    nm = shutil.which("arm-none-eabi-nm") or shutil.which("llvm-nm")
    if nm is None:
        raise SystemExit("error: --profile needs arm-none-eabi-nm or llvm-nm")
    os.environ["SEDSNET_PERF_ONLY"] = scenario
    binary = build("mcu", toolchain, offline)
    syms = []
    for line in subprocess.run([nm, "-C", "-n", str(binary)], capture_output=True, text=True).stdout.splitlines():
        parts = line.split(maxsplit=2)
        if len(parts) == 3 and parts[1] in "tTwW":
            syms.append((int(parts[0], 16) & ~1, parts[2]))
    syms.sort()
    starts = [s[0] for s in syms]
    addr = {name: a for a, name in syms}
    begin, end = addr.get("perf_region_begin"), addr.get("perf_region_end")
    if begin is None or end is None:
        raise SystemExit("error: region markers not found in the binary")
    # "Trace 0: 0x7f.. [flags/pc/cs_base/...] symbol"; the pc width varies.
    exec_re = re.compile(r"^Trace [^\[]*\[[0-9a-f]+/([0-9a-f]+)/")
    in_asm_re = re.compile(r"^0x([0-9a-f]{8}):")
    sizes: dict[int, int] = {}
    counts: Counter[int] = Counter()
    with tempfile.TemporaryDirectory(prefix="sedsnet-perf-") as tmp:
        fifo = Path(tmp) / "trace.fifo"
        os.mkfifo(fifo)
        cmd = qemu_cmd(binary, ["-d", "exec,nochain,in_asm", "-D", str(fifo)])
        log("+ " + " ".join(cmd))
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
        inside = False
        tb = None
        with open(fifo, errors="replace") as fh:
            for line in fh:
                if line.startswith("Trace"):
                    m = exec_re.search(line)
                    if not m:
                        continue
                    pc = int(m.group(1), 16)
                    if pc == begin:
                        inside = True
                    elif pc == end:
                        inside = False
                    elif inside:
                        counts[pc] += 1
                    tb = None
                elif line.startswith("IN:"):
                    tb = -1
                elif tb is not None:
                    m = in_asm_re.match(line)
                    if m:
                        pc = int(m.group(1), 16)
                        if tb == -1:
                            tb = pc
                            sizes[pc] = 0
                        sizes[tb] += 1
        out = proc.communicate()[0]
    per_fn: Counter[str] = Counter()
    total = 0
    for pc, n in counts.items():
        insns = n * sizes.get(pc, 1)
        total += insns
        i = bisect.bisect_right(starts, pc) - 1
        per_fn[syms[i][1] if i >= 0 else f"0x{pc:08x}"] += insns
    log(out)
    log(f"profile of {scenario}: {total} instructions in measured regions (shortened loops)")
    for name, insns in per_fn.most_common(top):
        log(f"  {insns:>12} {100 * insns / max(total, 1):5.1f}%  {name[:160]}")


def trace_allocs(toolchain: str | None, offline: bool, scenario: str, top: int) -> None:
    """Host only: where a scenario's measured regions allocate.

    Builds the host binary with line tables (no LTO, for readable stacks) and
    prints each distinct allocation call stack (SEDSnet frames) with counts.
    """
    env = os.environ.copy()
    env.update(SEDSNET_EMBEDDED_SCHEMA_PATH=str(SCHEMA), CARGO_PROFILE_RELEASE_DEBUG="line-tables-only",
               CARGO_PROFILE_RELEASE_LTO="off", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
    target_dir = HERE / "target" / "trace"
    cmd = [*cargo_cmd(toolchain), "build", "--manifest-path", str(HERE / "Cargo.toml"),
           "--target-dir", str(target_dir), "--release", "--features", HOST_FEATURES,
           *(["--offline"] if offline else [])]
    log("+ " + " ".join(cmd))
    subprocess.run(cmd, cwd=tempfile.gettempdir(), env=env, check=True)
    env = os.environ.copy()
    env.update(SEDSNET_STATIC_SCHEMA_PATH=str(SCHEMA), SEDSNET_PERF_TRACE_ALLOCS=scenario)
    proc = subprocess.run([str(target_dir / "release" / "perf-smoke-host")], capture_output=True,
                          text=True, env=env, timeout=3600)
    stacks: Counter[str] = Counter()
    current: list[str] = []
    for line in proc.stderr.splitlines() + ["ALLOC end"]:
        if line.startswith("ALLOC"):
            if current:
                stacks["\n".join(current)] += 1
            current = [line.split(" ", 1)[1]]
        elif current:
            current.append(line)
    for line in proc.stdout.splitlines():
        if f"name={scenario}" in line:
            log(line)
    for stack, n in stacks.most_common(top):
        log(f"{n} x {stack}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--platform", choices=("all", "mcu", "host"), default="all")
    parser.add_argument("--update", action="store_true", help="rewrite baseline.json from this run")
    parser.add_argument("--tolerance", type=float, default=None,
                        help="relative regression allowed (default: baseline's, 0.10)")
    parser.add_argument("--toolchain", default=None,
                        help="rustup toolchain (default: the baseline's)")
    parser.add_argument("--offline", action="store_true", help="pass --offline to cargo")
    parser.add_argument("--gate-host-instructions", action="store_true",
                        help="also gate host instruction counts (same machine as the baseline only)")
    parser.add_argument("--profile", metavar="SCENARIO",
                        help="mcu: per-function instruction profile of one scenario (or name prefix)")
    parser.add_argument("--trace-allocs", metavar="SCENARIO",
                        help="host: call stacks of the allocations in one scenario (or name prefix)")
    parser.add_argument("--mcu-features", default="",
                        help="extra SEDSnet features for the mcu build (e.g. fair-admission); "
                             "the baseline describes the default embedded build")
    parser.add_argument("--top", type=int, default=40)
    args = parser.parse_args(argv)

    MCU_EXTRA_FEATURES[:] = [f for f in re.split(r"[,\s]+", args.mcu_features) if f]
    if MCU_EXTRA_FEATURES and args.update:
        raise SystemExit("error: --update describes the default embedded build; drop --mcu-features")
    baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    tolerance = args.tolerance if args.tolerance is not None else baseline.get("tolerance", 0.10)
    toolchain = args.toolchain or baseline.get("toolchain")
    platforms = ("mcu", "host") if args.platform == "all" else (args.platform,)

    if args.trace_allocs:
        trace_allocs(toolchain, args.offline, args.trace_allocs, args.top)
        return 0

    if args.profile:
        profile(toolchain, args.offline, args.profile, args.top)
        return 0

    results: dict[str, dict] = {}
    metas: dict[str, dict] = {}
    infos: dict[str, list[str]] = {}
    for platform in platforms:
        binary = build(platform, toolchain, args.offline)
        output = run(platform, binary)
        meta, scenarios = parse(output)
        infos[platform] = [line[len("PERF info "):] for line in output.splitlines()
                           if line.startswith("PERF info ")]
        metas[platform] = meta
        results[platform] = scenarios

    failures: list[str] = []
    notes: list[str] = []
    for platform in platforms:
        base = baseline.get(platform, {}).get("scenarios", {})
        table(platform, results[platform], base)
        for line in infos[platform]:
            log("  " + line)
        gate_insns = platform == "mcu" or (args.gate_host_instructions and metas[platform].get("counter") != "none")
        f, n = compare(platform, results[platform], base,
                       baseline.get("limits", {}).get(platform, {}), tolerance, gate_insns)
        failures += f
        notes += n

    version = rustc_version(toolchain)
    if baseline.get("rustc") and baseline.get("rustc") != version:
        notes.append(f"compiler differs from the baseline's ({version} vs {baseline['rustc']}); "
                     "instruction counts may shift")

    if args.update:
        updated = dict(baseline)
        updated.setdefault("tolerance", 0.10)
        updated["toolchain"] = toolchain or baseline.get("toolchain")
        updated["rustc"] = version
        updated.setdefault("limits", {})
        for platform in platforms:
            updated[platform] = {"counter": metas[platform].get("counter"), "scenarios": results[platform]}
        BASELINE.write_text(json.dumps(updated, indent=2, sort_keys=False) + "\n")
        log(f"\nwrote {BASELINE.relative_to(REPO)}")
        hard = [f for f in failures if "hard limit" in f]
        for f in hard:
            log(f"FAIL {f}")
        return 1 if hard else 0

    for n in notes:
        log(f"note: {n}")
    for f in failures:
        log(f"FAIL {f}")
    if failures:
        log("\nperf smoke failed. If the change is intended, run "
            "`python3 tools/perf-smoke/perf_smoke.py --update` and commit baseline.json.")
        return 1
    log("\nperf smoke passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
