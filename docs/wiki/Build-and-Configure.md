# Build and Configure

This page explains how to build the library and how build-time/runtime configuration works across Rust, C/C++, and
Python.

## Build tooling (build.py)

The repo includes
build.py ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/build.py)),
a wrapper around Cargo and Maturin that:

- Sets packaged default environment variables (e.g., `DEVICE_IDENTIFIER`).
- Enables feature flags (`embedded`, `python`).
- Optionally installs missing Rust targets via `rustup`.
- Produces consistent output for CI and local builds.

Examples:

```
./build.py build --release
./build.py check
./build.py check --release
./build.py build --release --target thumbv7em-none-eabihf --device-id=NODE_A --features embedded
./build.py build --features python
./build.py test --release
./build.py maturin-install --max-recent-rx-ids=256 --env MAX_STACK_PAYLOAD=128
```

Useful options:

- `check` runs `cargo clippy -D warnings` for the default, python, and embedded builds.
- `test` runs the same clippy checks, then:
    - `cargo nextest run --features timesync` when cargo-nextest is installed, otherwise
      `cargo test --features timesync -- --test-threads=1`
    - `cargo test --doc --features timesync` when nextest is used, since nextest does not run doctests
    - a stable Criterion smoke pass for `packet_paths` and `router_system_paths`
    - `cargo build --features python`
    - `cargo build --no-default-features --target <embedded-target> --features embedded` when a matching cross C
      toolchain is available
- `--device-id <id>` sets the packaged `DEVICE_IDENTIFIER` default for the build.
- `--static-schema-path <path>` sets `SEDSNET_STATIC_SCHEMA_PATH` for runtime registry seeding.
- `--static-ipc-schema-path <path>` sets `SEDSNET_STATIC_IPC_SCHEMA_PATH` for a runtime IPC/link-local seed.
- `--max-stack-payload <n>` sets `MAX_STACK_PAYLOAD` for inline payload storage.
- `--env SCHEMA_JSON_CHUNK_BYTES=<n>` selects the fixed host/std JSON file read buffer (512 bytes by
  default). It does not apply to `no_std` builds, which allocate no file-read buffer.
- `--env KEY=VALUE` passes any compile-time env var used by
  src/config.rs ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/src/config.rs)).
- `--target <triple>` sets the Rust target triple for embedded builds.

## Local publication credentials

Use `python3 publish_crates.py --credential-status` to check credential availability.
It prints only configuration status and never validates or uploads a package.
Use `python3 build.py maturin-login` to save a PyPI token locally through a hidden
prompt. Do not print the ignored credential file. Cargo can use its saved local
login. Publishing commands pass credentials through the child environment;
command displays, child logs and failure/timeout reports redact tokens.
On Linux, a configured keyring chain automatically selects its first supported
OS store (Secret Service, KWallet or libsecret). No `PYTHON_KEYRING_BACKEND`
override is needed. Existing tokens in that selected store remain usable.

## Cargo features

From
Cargo.toml ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/Cargo.toml)):

- `std` (default): host build with std.
- `embedded`: enables embedded defaults, `timesync`, and no_std-friendly behavior.
- `python`: enables pyo3 bindings.
- `timesync`: enables time sync helpers and built-in time sync packet types.
- `zstd-lean` (opt-in): leaves zstd's long-distance matcher and
  target-block-size compressor out of the link (see "Embedded flash size").
- `path-estimation` (implied by `std`; opt-in on embedded, CMake `SEDSNET_PATH_ESTIMATION=ON`):
  measured one-way latency (hop ACK and time-sync round trips), refusal-clocked drain rate,
  hop loss, RX-liveness failover and Ordered-type path stickiness for multipath scheduling.
  Without it an embedded build schedules redundant paths from declared rates/latencies
  (`set_side_link_estimate`), probe samples and the modelled driver backlog only, and the
  per-frame cost and flash stay below the previous adaptive balancer.
- `transit-refresh` (implied by `std`; opt-in on embedded, CMake `SEDSNET_TRANSIT_REFRESH=ON`):
  a router that forwarded a late joiner's GET for a network variable it does not cache lets
  the answer (a replay of a value it already forwarded, which its dedupe would drop) through
  once toward the requester. Boards that forward between sides enable it; a single-side
  board never forwards and saves the code (about 240 bytes of flash).
- `cryptography` (implied by `std`; opt-in on embedded, CMake `SEDSNET_ENABLE_CRYPTOGRAPHY=ON`):
  router end-to-end sealing: sealing and opening frames, the seal nonce counter, refusing
  plaintext where a sealed frame is due (and counting preferred-sealed plaintext from a source
  that seals), and keeping a sealing source's replay window for frames that open. Boards that
  seal or open frames enable it. Without it none of that code links: the router takes plaintext
  of every type, forwards sealed frames unchanged (relays need no key), refuses to send
  `RequireOn` types (`BadArg`, as with `Disabled`), and judges every frame by its source's
  window as 11.0 did. A build without it whose compiled schema has a `RequireOn` type (or that
  registers one) says so at start-up through `seds_error_msg`. The crypto API itself (keys,
  providers, the direct seal/open functions, managed credentials) is always built.
- `fec` (in `default` and `python`; opt-in on `embedded`): packet FEC, Reed-Solomon repairs
  up to 4 per block (see [Packet-FEC](Packet-FEC)). Every side then defaults to
  `FecParams::AUTO`: adaptive repairs sized for the link, off until the measured loss reaches
  3 %. Without it a node sends no repairs, drops received ones and `SideOptions` has no `fec`
  field: leaving the feature out is the build-level off switch.
- `fec-xor` (implies `fec`): FEC limited to one XOR repair per block, without the GF(2^8)
  tables; for boards with a lossy side and little flash (the radio-relay board).
- `fec-decode-xor`: receive-only FEC. Rebuilds one lost frame per block from any peer's
  repairs, never sends; about 3.9 KB of flash on the Cortex-M4 image.

Discovery, payload compression (implemented with `zstd-safe`) and end-to-end cryptography
(Rust provider helpers plus C callback registration APIs) are always built in; they are not
Cargo features. Every relay computes packet IDs over the logical payload (decompressed and
decrypted), so a node without them could not de-duplicate or route compressed or end-to-end
encrypted frames from its peers.

Compression notes:

- Compression is opportunistic (only used when it reduces size).
- Backend is fixed to `zstd-safe` for simplicity/consistency across builds.
- There is no compression-level build option.
- Cross-target embedded builds require a usable target C toolchain
  (for `zstd-sys`, e.g. `arm-none-eabi-gcc` or `CC_<target>` override).

When `timesync` is enabled, the build adds the `SEDSNET_TIME_SYNC` endpoint and
`SEDSNET_TIME_SYNC_*` packet types directly in code (like `SEDSNET_ERROR`), plus the router-managed
internal network clock and FFI accessors for current network time. See [Time-Sync](Time-Sync)
for roles, packet fields, internal clock behavior, and master-side setter APIs.

Python builds via `maturin` in this repo enable `timesync` by default (see
pyproject.toml ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/pyproject.toml))).

## Test coverage and what runs

`./build.py test` is the intended top-level validation command for local development and CI-style checks in this repo.
It covers four layers:

- Static analysis: strict `cargo clippy -D warnings` for default, `python`, and embedded variants.
- Rust unit and integration tests: `cargo nextest run --features timesync` when available, otherwise
  `cargo test --features timesync`, including the suites in `src/tests/`, Rust system tests in `tests/rust-system-test/`,
  and the Rust harness that configures and runs the C system tests in `tests/c-system-test/c_system_test.rs`.
- Benchmark smoke: run Criterion benchmarks into a dedicated `sedsnet_smoke` baseline, with plot generation
  disabled, longer timing than the old fast path, and a wider smoke-test noise threshold so validation exercises
  benchmark code without treating normal workstation variance as a regression.
- Build validation: host `python` feature build and embedded-feature build when an embedded cross C toolchain is
  present.

For release qualification, run `python3 build.py test --all --full` once. `--all` means
the qualification matrix, not Cargo `--all-features`: normal storage and experimental
compact compression/fair admission run separately. Both include cryptography, including
explicit embedded checks. Common selected features remain enabled in both profiles;
the matrix controls the compact/fair selectors. `--full` includes ignored long-duration
tests in both profiles without shortening the compact memory-pressure test.

Feature-dependent lint, Rust, embedded-memory, native Python API and embedded cross-build
checks run for each profile. Identical uncompressed-memory tests, fixed benchmark smoke,
and Python tooling contracts run once. Additional-profile Python checks omit only named
binding-independent script modules; unknown modules remain included. The publisher uses
this single command; `--quick-tests` retains the matrix but omits ignored long tests.
`publish_crates.py --docker-all-wheels` selects wheel builds separately. Publisher `--all`
is invalid and cannot abbreviate `--allow-dirty`; all flags require exact spelling.

The C system tests exercise the static C ABI, multi-endpoint routing, relay forwarding, discovery, and time-sync
behavior through compiled executables in `c-system-test/`. The main multi-node C test now waits for every asserted
endpoint count before shutdown so it does not fail early when one simulated board drains slightly slower than another.

All five C executables retain assertions in Release mode, including setup calls.
A compile-time guard rejects accidentally disabled checks. Run the standalone suite with:

```sh
cmake -S c-system-test -B build/c-system -DCMAKE_BUILD_TYPE=Release
cmake --build build/c-system
ctest --test-dir build/c-system --output-on-failure
```

The Rust test gate uses Release for these programs too. On macOS, pass a matching
`MACOSX_DEPLOYMENT_TARGET` for C and Rust when selecting a deployment baseline.

The Rust system tests under `tests/rust-system-test/` cover the higher-level multi-node behaviors that matter most for
regressions:

- router-to-router and router-to-relay forwarding
- discovery route learning and selective forwarding
- adaptive multi-path routing
- reliable dropped-frame recovery
- end-to-end reliable verification and directed ACK return-path routing
- time-sync election, failover, and multi-node convergence

`src/tests/router_tests/discovery_tests/reliable_tracking.rs` also includes a combined multi-node memory exhaustion regression. It constructs
multiple routers with small `RuntimeMemoryConfig` pools, injects large discovery topology updates,
queues telemetry RX/TX work, and asserts each router's exported memory layout remains within its
configured shared queue budget throughout the pressure run.

`memory_lifecycle_test` tracks the process allocator while schemas, packets, routers, relays, and
failure rollbacks are repeatedly created and destroyed. Live allocation counts and bytes must
return to the warmed baseline after every cycle. `embedded_memory_behavior_test` runs the library's
`no_std` path on the host and verifies that embedded routers merge received definitions into a
bounded runtime overlay and advertise the resulting network schema.

This repo does not currently publish or gate on a single required coverage percentage in `build.py test`. Coverage is
tracked primarily through regression tests across unit, Rust system, and C system layers. If you want a local
percentage/HTML report, use `cargo-llvm-cov`:

```bash
cargo llvm-cov --features timesync --workspace --html
```

That produces a local report under `target/llvm-cov/html/`.

For a fuller description of the test layers and recommended commands, see [Testing](Testing).

## Device identifier

Every build embeds a default `DEVICE_IDENTIFIER`. In v4 that name is discovery/config metadata; packed frames route by
compact address and do not repeat the hostname on every packet. Runtime APIs can override the active default or an
individual router/relay identity.

Recommended (Rust):

```
# .cargo/config.toml
[env]
DEVICE_IDENTIFIER = "BASE_STATION_1"
```

CMake:

```
set(SEDSNET_DEVICE_IDENTIFIER "NODE_MAIN" CACHE STRING "" FORCE)
```

build.py ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/build.py)):

```
./build.py build --release --device-id=GROUND_STATION
```

Runtime overrides:

- Rust: `set_runtime_device_identifier("GROUND_STATION")`, `RouterConfig::with_sender(...)`, and
  `RelayConfig::with_sender(...)`.
- C: `seds_set_runtime_device_identifier(...)`, `seds_router_set_sender_id(...)`,
  `seds_relay_set_sender_id(...)`, and `seds_router_configure_address(...)`.
- Python: `sedsnet.set_runtime_device_identifier(...)`, `Router(hostname=..., address_mode=...,
  requested_address=...)`, `router.set_sender_id(...)`, and `router.configure_address(...)`.

## Runtime and compile-time configuration

Configuration values are read via `option_env!` in
src/config.rs ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/src/config.rs)).
You can set them via `.cargo/config.toml`,
`build.py build --env KEY=VALUE`, or CMake `SEDSNET_ENV_<KEY>` variables.

These values are packaged defaults, not fixed board behavior for host/prebuilt builds. The active node can change
identity, time-sync role, memory pool limits, retry/reliable queue limits, string/binary static sizing, float string
precision, and compression threshold at runtime. `MAX_STACK_PAYLOAD` is the exception: it defines the compiled inline
payload capacity used by the stack-backed payload type, so runtime configuration can choose behavior up to that compiled
capacity but cannot enlarge the type layout after compilation.

Supported keys (defaults shown):

- `DEVICE_IDENTIFIER` (TEST_PLATFORM)
- `MAX_RECENT_RX_IDS` (128 on std builds, 32 on embedded): packet IDs for frames without an
  origin (control frames) and reliable receipts
- `RX_REPLAY_PEERS` (64 on std builds, 12 on embedded): sources with an anti-replay window
- `RX_REPLAY_WINDOW` (4096 on std builds, 512 on embedded; a power of two from 128 to
  16384): origin sequences each window covers, one bit each; size it for a source's combined
  (best-effort plus reliable) frame rate times about 6 s
- `RX_REPLAY_IDLE_MS` (30000): silence after which a source's window may be reused
- `STARTING_QUEUE_SIZE` (128 bytes)
- `MAX_QUEUE_BUDGET` (102400 bytes)
- `QUEUE_GROW_STEP` (3.2)
- `PAYLOAD_COMPRESS_THRESHOLD` (16 bytes)
- `STATIC_STRING_LENGTH` (1024)
- `STATIC_HEX_LENGTH` (1024)
- `STRING_PRECISION` (8)
- `MAX_STACK_PAYLOAD` (64, via `define_stack_payload!`)
- `MAX_HANDLER_RETRIES` (3)
- `RELIABLE_RETRANSMIT_MS` (250)
- `RELIABLE_MAX_RETRIES` (8)
- `RELIABLE_MAX_PENDING` (64)
- `RELIABLE_MAX_RETURN_ROUTES` (`RELIABLE_MAX_PENDING`; 32 by default)
- `RELIABLE_MAX_END_TO_END_PENDING` (`RELIABLE_MAX_PENDING`)
- `RELIABLE_MAX_END_TO_END_ACK_CACHE` (`MAX_RECENT_RX_IDS`)

`QUEUE_GROW_STEP=1.0` selects fixed-capacity queues: they allocate
`STARTING_QUEUE_SIZE` at router construction and use their bounded eviction
policy instead of growing the backing allocation while traffic is live.

`MAX_QUEUE_BUDGET`, `MAX_RECENT_RX_IDS`, `STARTING_QUEUE_SIZE`, and `QUEUE_GROW_STEP` are defaults,
not the only way to size a node. Rust can pass `RuntimeMemoryConfig` through
`RouterConfig::with_memory_config(...)` or `RelayConfig::with_memory_config(...)`. C can use
`seds_router_new_with_memory(...)` and `seds_relay_new_with_memory(...)`. Python can pass
`max_queue_budget`, `max_recent_rx_ids`, `starting_queue_size`, and `queue_grow_step` to
`Router(...)` or `Relay(...)`.

The remaining active tuning values are process-wide runtime settings:

- Rust: `runtime_tuning_config()` and `set_runtime_tuning_config(RuntimeTuningConfig { ... })`.
- C: `seds_get_runtime_tuning_config(...)` and `seds_set_runtime_tuning_config(...)`.
- Python: `sedsnet.runtime_tuning_config()` and `sedsnet.set_runtime_tuning_config(...)`.

The active queue budget is the shared queue-owned memory budget for each router or relay. RX queues,
TX queues, reliable replay/out-of-order buffers, and discovery topology state draw from this budget
dynamically. The recent packet ID cache preallocates
`min(max_recent_rx_ids * sizeof(u64), max_queue_budget)` bytes at construction and reserves that
amount from the same budget.

`MAX_QUEUE_SIZE` is still accepted as a legacy environment alias for the default budget, but new
builds should use `MAX_QUEUE_BUDGET`, `build.py build --max-queue-budget=<n>`, or CMake
`SEDSNET_MAX_QUEUE_BUDGET` only when they want to change the packaged default.

## Runtime telemetry schema

v4 removes compile-time user schema generation. `build.rs` no longer turns
`telemetry_config.json` into application-specific Rust enum variants or binding constants.

Default builds start with only built-in internal entries:

- telemetry error endpoint/type
- reliable-control packet types
- discovery endpoint/types
- time-sync endpoint/types when `timesync` is enabled

Applications add user endpoints and data types at runtime:

- Rust registration APIs in `config`
- C ABI registration APIs
- Python registration APIs
- JSON seeding through env, path, or bytes
- discovery schema sync from peers

Runtime JSON seeding options:

- `SEDSNET_STATIC_SCHEMA_PATH=/path/to/telemetry_config.json`
- `SEDSNET_STATIC_IPC_SCHEMA_PATH=/path/to/ipc_config.json`
- Rust `register_schema_json_path(...)` / `register_schema_json_bytes(...)`
- C `seds_schema_register_json_file(...)` / `seds_schema_register_json_bytes(...)`
- Python `register_schema_json_file(...)` / `register_schema_json_bytes(...)`

Host/std builds stream JSON files through a fixed 512-byte default buffer and enforce both input
and retained-schema limits. A failed load is rolled back atomically. Applications that need a
different I/O tradeoff can set `SCHEMA_JSON_CHUNK_BYTES`, including values below 512 bytes for
constrained std targets.

For `no_std` embedded builds, an application-provided `telemetry_config.json` is converted into
static endpoint and data-type definitions at build time. The generated metadata remains in flash
and needs no runtime JSON parser or file-read buffer. The default crate build does not require or
include application JSON.

## CMake integration

CMakeLists.txt ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/CMakeLists.txt))
invokes
build.py ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/build.py))
and exposes variables for embedded builds.

Common CMake variables:

- `SEDSNET_EMBEDDED_BUILD` (ON/OFF)
- `SEDSNET_FORCE_RELEASE` (ON/OFF, forces Cargo release profile even under a Debug parent build)
- `SEDSNET_TARGET` (Rust target triple)
- `SEDSNET_DEVICE_IDENTIFIER`
- `SEDSNET_MAX_STACK_PAYLOAD`
- `SEDSNET_ENABLE_C_WRAPPER` (ON/OFF, builds `sedsnet::c_wrapper`)
- `SEDSNET_ENABLE_CPP_WRAPPER` (ON/OFF, exposes `sedsnet::cpp_wrapper`)
- `SEDSNET_ENV_<KEY>` for any config env var
- `SEDSNET_FEC` / `SEDSNET_FEC_XOR` (ON/OFF, embedded builds): packet FEC (host builds always
  have it); defines `SEDS_ENABLE_FEC` and `SEDS_ENABLE_FEC_DECODE` for the header
- `SEDSNET_FEC_DECODE_XOR` (ON/OFF, embedded builds): receive-only FEC; defines
  `SEDS_ENABLE_FEC_DECODE` only
- `SEDSNET_COMPACT_BUNDLE` (ON/OFF, embedded builds): compact-bundle radio framing (host builds
  always have it); defines `SEDS_ENABLE_COMPACT_BUNDLE` for the header
- `SEDSNET_ENABLE_CRYPTOGRAPHY` (ON/OFF, embedded builds): feature `cryptography`, for boards
  that seal or open end-to-end frames. Host builds always have it
- `SEDSNET_TRANSIT_REFRESH` (ON/OFF, embedded builds): feature `transit-refresh`, for boards
  that forward between sides (radio relays, gateways): a late joiner's network variable
  refresh passes through the board when it forwarded the GET without a cached value. Host
  builds always have it; a single-side board never forwards and leaves it off

After `add_subdirectory`, link the target:

```
target_link_libraries(${CMAKE_PROJECT_NAME} PRIVATE sedsnet::sedsnet)
```

Projects that do not want a git submodule can fetch SEDSnet directly from GitHub with CMake
`FetchContent`:

```cmake
include(FetchContent)

set(SEDSNET_EMBEDDED_BUILD ON CACHE BOOL "" FORCE)
set(SEDSNET_TARGET "thumbv7em-none-eabihf" CACHE STRING "" FORCE)
set(SEDSNET_FORCE_RELEASE ON CACHE BOOL "" FORCE)
set(SEDSNET_ENABLE_C_WRAPPER ON CACHE BOOL "" FORCE)

FetchContent_Declare(
    sedsnet
    GIT_REPOSITORY https://github.com/Rylan-Meilutis/SEDSnet.git
    GIT_TAG main
)
FetchContent_MakeAvailable(sedsnet)

target_link_libraries(${CMAKE_PROJECT_NAME} PRIVATE sedsnet::sedsnet)
```

Set all `SEDSNET_*` cache variables before `FetchContent_MakeAvailable(sedsnet)`. Pin
`GIT_TAG` to a release tag or commit SHA for repeatable builds.

## Python builds

Python bindings are built with `maturin`.

Options:

- `./build.py build --features python` (develop build)
- `./build.py maturin-build` (wheel)
- `./build.py maturin-install` (build + install)

If you use `maturin develop` directly, ensure you are in the correct virtualenv.

## Build.rs behavior (advanced)

build.rs ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/build.rs))
is intentionally minimal in v4. It tracks build environment keys and whether optional embedded
JSON bytes are available. It does not generate user schema constants.

Use runtime JSON seeding for schema paths instead of build-script schema overrides.

## Embedded allocator hooks

Bare-metal builds expect the following symbols to be provided by the host environment:

- `void *telemetryMalloc(size_t)`
- `void telemetryFree(void *)`
- `void telemetry_lock(void)`
- `void telemetry_unlock(void)`
- `void seds_error_msg(const char *, size_t)`
- `void telemetry_panic_hook(const char *, size_t)`

See [Usage-C-Cpp](Usage-C-Cpp) for an example stub implementation.

### Packet FEC profiles

Packet FEC ([Packet-FEC](Packet-FEC)) is on by default (`FecParams::AUTO` on every side)
wherever the `fec` feature is built, and compiled out of the default `embedded` build so
every existing board image still fits. Boards choose:

| Board | Build | Why |
|---|---|---|
| Controller board | `embedded` (no FEC) | about 5.9 KB of flash free on the ground-test image: `fec-xor` (+11 KB) and `fec` (+13 KB) do not fit. `fec-decode-xor` (+3.9 KB) would fit but buys little: the radio-relay board's AUTO side toward a decode-only board cannot measure the loss toward it (the board sends no repairs to measure), so it would need explicit parameters there, and the CAN link rarely loses frames |
| Other CAN-only boards | `embedded` (no FEC); `fec-decode-xor` only with flash to spare | as above |
| radio-relay board | `embedded,fec-xor` (CMake `SEDSNET_FEC_XOR=ON`) | `FecParams::RADIO` on the radio (one XOR repair per block covers k = 2, r = 1); its other sides are AUTO and send probes only toward a peer that decodes repairs |
| Ground station, hosts | default / `python` (full `fec`) | Reed-Solomon, up to 4 repairs per block; AUTO on every side |

Measured on the perf-smoke Cortex-M4 image (QEMU icount, `opt-level = "z"`, fat LTO, Rust
1.99.1, SEDSnet 9.0.0, zstd's C sources built with GNU Tools for STM32 14.3.rel1; CI's Arm
GNU Toolchain 14.3.rel1 builds them 544 B smaller, and `baseline.json` holds the images on
CI's toolchain; the flash column below is on the local toolchain). The default image is the
gate every board starts from; `--mcu-features fec-xor` and `--mcu-features fec` are profiles
with their own baseline sections, `--mcu-features fec-decode-xor` is compared with the default
section:

| | `embedded` (no FEC) | `+fec-decode-xor` | `+fec-xor` | `+fec` |
|---|---|---|---|---|
| Flash, perf image (with the `fec.*` scenarios for `fec-xor` / `fec`) | 382,616 B | 386,480 B (+3.9 KB) | 393,816 B (+11.2 KB) | 395,408 B (+12.8 KB, 768 B GF tables) |
| Static RAM | 708 B | 708 B | 708 B | 708 B (FEC state is heap, per side, on first use) |
| Stack high water | 9,872 B | 9,872 B | 9,912 B | 9,912 B |
| `leaf.log_immediate`, no peer that decodes repairs | 25,594 insns | 25,593 | 25,637 | 25,761 |
| `leaf.rx_deliver` | 27,575.5 | 27,592.5 | 27,605.3 | 27,665.6 |
| `fec.leaf_log_k2r1` (radio default over a serial side) | - | - | 28,323.8 | 28,484.3 |
| `fec.leaf_log_k8r2` (k = 8, r = 2, split to 64-byte frames) | - | - | 27,418.4 (k8 r1) | 28,591.9 |
| `fec.encode48_r1` / `_r2`, per 48-byte frame | - | - | 864 / - | 899 / 1,780 |
| `fec.rx48_k8_one_loss`, per frame | - | - | 1,585 | 1,646 |

The AUTO default (with the probe schedule, the short-term loss estimate and the
`LINK_CAPABILITY_FEC_DECODE` bit) costs about 1.5 KB of flash in the `fec-xor` / `fec`
images over the earlier opt-in FEC and leaves the per-frame cost of a side without a decoding
peer unchanged: an AUTO side calls the TX hook only once discovery has heard a peer that
decodes repairs, and `periodic()` takes the router lock for FEC only while a block's repairs
wait for their flush deadline.

Without the feature `SideOptions::fec` does not exist and every FEC hook compiles to nothing, so
the no-FEC build's instruction counts carry no FEC cost. With the feature, each repair the router
sends also counts in the side's multipath backlog model.

Heap per FEC side: TX `r x (longest frame + 2) + 2k`, RX about `k + 4` recent frames.

### Embedded flash size

Embedded builds through `build.py` (and therefore CMake) compile zstd with only the
level-1 `fast` compressor and its smaller decoder variants; set
`SEDSNET_EMBEDDED_CFLAGS_AUTO=0` to supply your own `CFLAGS` instead. Crate-internal
ordered tables use one sorted-`Vec` map/set on embedded no_std builds.

For extra headroom, `SEDSNET_EMBEDDED_BUILD_STD=1` (or CMake
`SEDSNET_EMBEDDED_BUILD_STD=ON`) rebuilds `core`/`alloc` with `optimize_for_size` and
`panic = "immediate-abort"` for bare-metal `--release` builds. It needs a nightly
toolchain with `rust-src` (`SEDSNET_EMBEDDED_BUILD_STD_TOOLCHAIN`, default `nightly`)
and is off by default. Panics then trap without calling `telemetry_panic_hook`.

Two opt-in zstd size options leave compressed frames byte-for-byte unchanged:

- `zstd-lean` (CMake `SEDSNET_ZSTD_LEAN=ON`): SEDSnet only compresses at level 1
  without long-distance matching (LDM) or a target compressed-block size. With this
  feature SEDSnet defines zstd's internal LDM and superblock entry points itself, so
  the static link never pulls `zstd_ldm.o` or `zstd_compress_superblock.o` (about 8.6
  KB on Cortex-M, 7.6 KB together with `SEDSNET_ZSTD_LTO`). The definitions behave
  exactly like zstd's with LDM off and an empty external sequence store; anything that
  would need the omitted code (an application enabling LDM, `ZSTD_c_targetCBlockSize`
  or external sequences through the same zstd library) panics instead. It is verified
  against zstd 1.5.7 (zstd-sys 2.1) and 1.6.0 (zstd-sys 2.2) internals, which emit
  identical level-1 frames, and stops compiling on another zstd version until re-verified.
- `SEDSNET_ZSTD_LTO=ON` (CMake; `build.py --env SEDSNET_EMBEDDED_ZSTD_LTO=1`): compile
  zstd as fat GCC LTO objects with the parent project's `CMAKE_C_COMPILER`. A firmware
  linked with `-flto` then optimises zstd together with its callers (8.7-9.7 KB on the
  STM32 Cortex-M firmware). GCC's linker plugin also LTO-optimises the fat objects when
  the firmware link does not pass `-flto` (measured: the same ~8.7 KB saving); with
  the plugin disabled, the link uses their ordinary machine code. LTO bytecode only
  links with the same GCC version.

### Fair admission under pressure

Hosted builds use bounded stack-only arbitration when an application memory probe
refuses best-effort ingress. Embedded bridges enable it with
`python3 build.py build --release --features embedded,fair-admission`, or CMake
`SEDSNET_FAIR_ADMISSION=ON`. Flash-constrained leaf builds may leave it off.
It reclaims queued bulk from a dominant competing sender and retries the complete
admission estimate; it does not grow pools, lower safety reserves or evict routes,
schema, reliable replay or protected controls. Arbitration scans queues only on
refusal and keeps no resident per-peer catalog. More than 32 queued bulk origins
falls back to refusal rather than guessing an eviction victim.


### Cargo artifact directories

The Python builder and CMake integration resolve Cargo's effective target
directory through `cargo metadata`. Both respect `.cargo/config.toml` and
`CARGO_TARGET_DIR`; CMake's explicit `SEDSNET_ENV_CARGO_TARGET_DIR` overrides the
inherited environment. Library and wheel lookup use the same resolved directory.
The CMake source package includes `cargo_paths.py`; keep it with `build.py`.

`ingress-target-filter` is enabled by hosted builds. Embedded builds can opt in
with `--features embedded,ingress-target-filter` when receiving targeted traffic
that belongs entirely to their ingress segment. Validation, current discovery
and route policy must prove the packet irrelevant before filtering; cold/unknown
routes, managed variables and internal control traffic take the ordinary path.
