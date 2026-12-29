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
  mcu image flash or RAM       > baseline * (1 + image tolerance) -> fail

The mcu image is the harness ELF: SEDSnet as the scenarios link it, with
zstd compiled using build.py's firmware C flags. Flash counts the loaded
sections (vector table, code, read-only data, .data initialisers); RAM counts
static .data, .bss and .uninit (the heap and stack are measured per scenario).

Usage:
  python3 tools/perf-smoke/perf_smoke.py            # build, run, compare
  python3 tools/perf-smoke/perf_smoke.py --update   # rewrite the baseline
  python3 tools/perf-smoke/perf_smoke.py --profile idle.leaf_tick
      # per-function instruction profile of one mcu scenario (QEMU exec trace)
  python3 tools/perf-smoke/perf_smoke.py --trace-allocs leaf.log_immediate
      # call stacks of one host scenario's allocations
  python3 tools/perf-smoke/perf_smoke.py --sizes
      # build the mcu image only and compare its flash/RAM with the baseline
  python3 tools/perf-smoke/perf_smoke.py --mcu-features fec-xor
  python3 tools/perf-smoke/perf_smoke.py --mcu-features fec
      # mcu profiles with packet FEC (radio-relay board / host-class builds): their own
      # baseline sections ("mcu[fec-xor]", "mcu[fec]") gate the image and the
      # fec.* scenarios; --update with --mcu-features rewrites only that section
  python3 tools/perf-smoke/perf_smoke.py --mcu-features fec-decode-xor
      # receive-only FEC (boards that only rebuild a peer's repairs); no
      # baseline section: scenarios against the default one, image reported
  python3 tools/perf-smoke/perf_smoke.py --mcu-features cryptography
      # router end-to-end sealing (boards that seal): its own baseline section
      # ("mcu[cryptography]") gates its image and the crypto.* scenarios, which
      # the default image (no cryptography) does not run
  python3 tools/perf-smoke/perf_smoke.py --platform host --update
      # rewrite only the host section (the mcu image depends on the C
      # toolchain; see the workflow)

Profiles: the default mcu image is the `embedded` build every board starts
from (FEC compiled out, as on the flight computer and CAN-only boards). A
profile adds SEDSnet features to the mcu build and is gated against its own
baseline section when one exists; without one its scenarios are compared with
the default section and the image is only reported.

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
IMAGE_TOLERANCE = 0.01
IMAGE_FIELDS = ("flash", "ram", "text", "rodata", "data", "bss")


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
        # Boards build SEDSnet through build.py, which compiles zstd with
        # size-oriented C flags; measure the same zstd.
        sys.path.insert(0, str(REPO))
        from build import apply_embedded_cflags_defaults
        apply_embedded_cflags_defaults(MCU_TARGET, env)
        # The harness's own `fec`/`fec-xor`/`cryptography` features add their
        # scenarios.
        local = [f for f in MCU_EXTRA_FEATURES if f in ("fec", "fec-xor", "cryptography")]
        features = ",".join(["mcu", *local, *(f"sedsnet/{f}" for f in MCU_EXTRA_FEATURES)])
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


def elf_image(path: Path) -> dict[str, int]:
    """Flash and static RAM of a little-endian ELF32 image, from its section headers."""
    import struct
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        raise SystemExit(f"error: {path} is not a little-endian ELF32 image")
    shoff, = struct.unpack_from("<I", data, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x2E)
    headers = [struct.unpack_from("<IIIIII", data, shoff + i * shentsize) for i in range(shnum)]
    names_off = headers[shstrndx][4]

    def name(offset: int) -> str:
        end = data.index(b"\0", names_off + offset)
        return data[names_off + offset:end].decode()

    sht_nobits, shf_write, shf_alloc = 8, 1, 2
    image = dict.fromkeys(IMAGE_FIELDS, 0)
    for sh_name, sh_type, sh_flags, _addr, _offset, size in headers:
        if not sh_flags & shf_alloc:
            continue
        if sh_type != sht_nobits:
            image["flash"] += size
        if sh_flags & shf_write:
            image["ram"] += size
        key = name(sh_name).lstrip(".")
        if key in ("text", "rodata", "data", "bss"):
            image[key] += size
    return image


def compare_image(current: dict[str, int], baseline: dict[str, int] | None,
                  tolerance: float) -> tuple[list[str], list[str]]:
    failures: list[str] = []
    notes: list[str] = []
    log("\nmcu image (bytes; baseline in parentheses when different)")
    for field in IMAGE_FIELDS:
        cur = current[field]
        base = (baseline or {}).get(field)
        delta = "" if base is None or base == cur else f" ({base}, {cur - base:+d})"
        log(f"  {field:<8} {cur:>9}{delta}")
    if baseline is None:
        notes.append("mcu image: not in baseline (run --update)")
        return failures, notes
    for field in ("flash", "ram"):
        b, c = baseline.get(field), current[field]
        if b is None:
            continue
        allowed = b * (1 + tolerance)
        if c > allowed:
            failures.append(f"mcu image: {field} {c} > allowed {allowed:.0f} (baseline {b})")
        elif c < b * (1 - tolerance):
            notes.append(f"mcu image: {field} improved {b} -> {c}; consider --update to lock it in")
    return failures, notes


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


def mcu_section() -> str:
    """Baseline section of the mcu build: "mcu", or "mcu[<features>]" for a profile."""
    return "mcu" if not MCU_EXTRA_FEATURES else "mcu[" + ",".join(MCU_EXTRA_FEATURES) + "]"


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
    parser.add_argument("--sizes", action="store_true",
                        help="build the mcu image only and compare its flash/RAM with the baseline")
    parser.add_argument("--top", type=int, default=40)
    args = parser.parse_args(argv)

    MCU_EXTRA_FEATURES[:] = sorted({f for f in re.split(r"[,\s]+", args.mcu_features) if f})
    baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    tolerance = args.tolerance if args.tolerance is not None else baseline.get("tolerance", 0.10)
    toolchain = args.toolchain or baseline.get("toolchain")
    platforms = ("mcu", "host") if args.platform == "all" else (args.platform,)
    if MCU_EXTRA_FEATURES:
        # A profile changes only the mcu build; the host run is the default one.
        platforms = ("mcu",)
    section = {"mcu": mcu_section(), "host": "host"}
    if MCU_EXTRA_FEATURES and section["mcu"] not in baseline and not args.update:
        log(f"note: no {section['mcu']} baseline section; comparing with the default mcu "
            "section (the image is reported only)")

    if args.trace_allocs:
        trace_allocs(toolchain, args.offline, args.trace_allocs, args.top)
        return 0

    if args.profile:
        profile(toolchain, args.offline, args.profile, args.top)
        return 0

    image_tolerance = baseline.get("image_tolerance", IMAGE_TOLERANCE)
    if args.sizes:
        image = elf_image(build("mcu", toolchain, args.offline))
        failures, notes = compare_image(image, baseline.get(section["mcu"], {}).get("image"),
                                        image_tolerance)
        for n in notes:
            log(f"note: {n}")
        for f in failures:
            log(f"FAIL {f}")
        return 1 if failures else 0

    results: dict[str, dict] = {}
    images: dict[str, dict[str, int]] = {}
    metas: dict[str, dict] = {}
    infos: dict[str, list[str]] = {}
    for platform in platforms:
        binary = build(platform, toolchain, args.offline)
        if platform == "mcu":
            images[platform] = elf_image(binary)
        output = run(platform, binary)
        meta, scenarios = parse(output)
        infos[platform] = [line[len("PERF info "):] for line in output.splitlines()
                           if line.startswith("PERF info ")]
        metas[platform] = meta
        results[platform] = scenarios

    failures: list[str] = []
    notes: list[str] = []
    for platform in platforms:
        profile_base = baseline.get(section[platform])
        base = (profile_base or baseline.get(platform, {})).get("scenarios", {})
        table(platform, results[platform], base)
        for line in infos[platform]:
            log("  " + line)
        gate_insns = platform == "mcu" or (args.gate_host_instructions and metas[platform].get("counter") != "none")
        f, n = compare(platform, results[platform], base,
                       baseline.get("limits", {}).get(platform, {}), tolerance, gate_insns)
        failures += f
        notes += n
        if platform in images:
            image_base = (profile_base or {}).get("image")
            f, n = compare_image(images[platform], image_base, image_tolerance)
            failures += f
            notes += n

    version = rustc_version(toolchain)
    if baseline.get("rustc") and baseline.get("rustc") != version:
        notes.append(f"compiler differs from the baseline's ({version} vs {baseline['rustc']}); "
                     "instruction counts may shift")

    if args.update:
        updated = dict(baseline)
        updated.setdefault("tolerance", 0.10)
        updated.setdefault("image_tolerance", IMAGE_TOLERANCE)
        updated["toolchain"] = toolchain or baseline.get("toolchain")
        updated["rustc"] = version
        updated.setdefault("limits", {})
        for platform in platforms:
            key = section[platform]
            updated[key] = {"counter": metas[platform].get("counter"), "scenarios": results[platform]}
            if platform in images:
                updated[key]["image"] = images[platform]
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
