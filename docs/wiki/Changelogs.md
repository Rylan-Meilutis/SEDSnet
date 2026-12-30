# Changelogs

## Version 11.1.0 highlights

- **Breaking (applications): no behaviour by type name.** Types named
  `ABORT`, `COMMAND` or `*_COMMAND` are no longer special; urgency and batch
  exemption come only from declarations (urgent scheduling class, schema
  priority >= 128, `Error` class, reliable mode). Every node must declare
  its safety-critical types urgent and check the results; until 11.0 a type
  named `ABORT`, `COMMAND` or `*_COMMAND` got some of these protections
  automatically.
- Honest zstd capability for C builds: CMake `SEDSNET_HONEST_CODEC_CAPS`,
  `seds_set_zstd_decode_capable` / `seds_zstd_decode_capable`; a node that
  receives zstd it does not advertise announces itself at once (then at most
  once a second, backing off to 120 s while zstd keeps arriving), narrowing the silent-newcomer window on shared buses.
- Stability audit: hostile lengths (compressed, sealed, inline shapes, FEC
  repairs) are bounded before allocating; C entry points accept NULL empty
  buffers; FEC repair callbacks and sender renames no longer alias; a moved
  peer releases its old address; schema catalogs are charged only for what
  they add. cargo-fuzz targets in `fuzz/`.
- Post-quantum crypto back ends, stage 1 (`pq-*`, `crypto-hw-*`; off by
  default, 0 B when unused).
- Fix: a receipt lost behind a transit router is recovered; the router
  answers the publisher's retries from its receipt cache up to
  `reliable_max_retries` times (was a fixed four), once per retry interval.
- Fix: a late joiner's network variable refresh crosses a router that
  forwarded the original value without managing the variable (feature
  `transit-refresh`: implied by `std`, CMake `SEDSNET_TRANSIT_REFRESH=ON` on
  embedded boards that forward between sides).
- Security: end-to-end sealing seals each frame once, by its source, with a
  nonce that never repeats and leaves the hop header out of its associated
  data; relays never seal another router's frame; plaintext of a sealed-only
  type is refused locally (still relayed), and preferred-sealed plaintext from
  a source that seals is delivered and counted (`plaintext_downgrades`); only
  frames that open move a sealing source's replay window, so a forged frame
  can no longer silence a source. Router sealing is feature `cryptography`
  (implied by `std`, CMake `SEDSNET_ENABLE_CRYPTOGRAPHY=ON` on embedded boards
  that seal); sealed frames of 11.0 and 11.1 do not open each other.
- Fix: `seds_pkt_pack_len` is an upper bound that counts the packet nonce;
  `seds_pkt_pack` returns `SEDS_SIZE_MISMATCH` for a short buffer.
- Fix: embedded builds advertise zstd payload decoding (`0x40`) only after
  declaring a decoder (`embedded` enables `honest-codec-caps`).
- Header (ABI unchanged): size-returning functions are declared `int32_t`,
  the `_ex` log functions' queue flag is an `int`, enum arguments use their
  integer types, and host CMake builds declare the compact-bundle functions.
  C++ code storing those returns as `SedsResult` needs `int32_t`.
- Fix: time sync wraps explicitly on extreme remote stamps instead of
  panicking in debug builds; topology normalisation (duplicates merged)
  and same-process address seniority no longer depend on order or timing.
- Documented and pinned: local consumption, every-holder delivery, compact
  identity addresses beyond one hop, `SEDS_IO` for a reliable send with no
  route, per-neighbour client stats.

## Version 11.0.0 highlights

- Breaking: rebuild every board and the station together. The C
  `SedsRuntimeTuningConfig` and the Rust `RuntimeTuningConfig` gain four
  batching fields (C callers must be rebuilt against the new header; Rust
  struct literals need `..Default::default()`; builds without `batch-delta`
  ignore the fields and read back the build defaults). Frames that existed in
  10.0.x keep their wire format.
- Router-owned delta batching (`batch-delta`): data frames wait up to
  `batch_max_delay_ms` (off by default; 50 ms is the radio budget) and leave
  in one frame per side, delta-coded per stream with an lz-lite or zstd
  outer codec, only to peers that advertise batch decoding. Reliable,
  safety, command, urgent and SEDSnet control types never wait.
- zstd from fixed contexts (`zstd-workspace`): boards reserve the decoder
  and encoder once from SEDSnet's allocator and advertise exactly what they
  can decode (`honest-codec-caps`).
- Router ingress refuses group-check batches.

## Version 10.0.1 highlights

- Fix: relays forward a reliable end-to-end retry whose return route was
  evicted by other traffic since the previous copy. A busy hub
  (about 80 or more targeted/reliable frames a second against 32 routes)
  dropped every retry of such a query; echoes of a retained route stay
  rate-limited.

## Version 10.0.0 highlights

- Breaking: every application frame, best-effort as well as reliable,
  carries an origin (the router's boot epoch and a per-router sequence;
  4 bytes, reliable frames keep their size), so receivers and relays drop
  every later copy of a frame they accepted: telemetry and urgent commands
  are delivered once, whichever path, relay or re-transmission they come
  from. 9.x and 10.0 nodes cannot exchange data frames.
- Boards call `set_boot_epoch` (`seds_set_boot_epoch`, with a boot counter)
  or `set_boot_entropy` before creating routers, and size
  `RX_REPLAY_WINDOW` for the fastest source they hear (256 on leaf boards,
  default 512, 1024 on a node relaying a 100 frame/s source).
- Embedded defaults: `MAX_RECENT_RX_IDS` 32, `E2E_RX_SEEN_SLOTS` 8,
  `RX_REPLAY_PEERS` 12; a new router uses 768 B less heap. Logging,
  receive and forwarding take 6-10 % fewer instructions than 9.0.0, the
  image is about 450 B smaller, and the worst-case eviction stack is
  1.5 KB smaller.
- `AntiReplayStats` gains `epoch_reuses` and `echoes` (Rust, C JSON,
  Python).

## Version 9.0.0 highlights

- Breaking: packet FEC joins the wire standard. A side can send repair
  frames (kinds `0x68`/`0x69`) after each block of frames so the receiver
  rebuilds lost frames without a retransmission; discovery advertises it
  with `LINK_CAPABILITY_FEC`. FEC is per side and off by default; turn it
  on for lossy links (`FecParams::RADIO`). Cargo features `fec` (in
  `default` and `python`) and `fec-xor` (one XOR repair, smallest); Rust,
  C and Python APIs and cross-binding wire vectors.
- Breaking: `SideOptions` gains a `fec` field when `fec` is built, and
  `AdaptiveLinkStats` gains link-estimate fields; exhaustive struct
  literals must add them.
- Redundant paths to one node are scheduled per frame by earliest expected
  delivery instead of a weighted round robin: light traffic stays on the
  fastest path, bursts spill onto a slower one only when it delivers no
  later, urgent frames go on every path, and Ordered streams, replays and
  failover stay on working paths without duplicates.
- `path-estimation` (implied by `std`, opt-in on embedded) measures link
  latency, drain rate, loss and liveness; embedded nodes with two paths
  enable it and declare their links with `set_side_link_estimate`.
- Embedded builds without the new features are smaller and use fewer
  instructions per frame than 8.1.0.

## Version 8.1.0 highlights

- Wire format unchanged; Rust, C and Python API additions only.
- Python can register, rotate and remove end-to-end encryption keys, install
  a seal/open provider and seal or open payloads directly; removed and cleared
  software keys are wiped from memory.
- The C and Python bindings gain the functions the other bindings already
  had (see `docs/binding-parity.md`); `sedsnet.pyi` lists every export, and
  cross-binding wire vectors are checked by the Rust, C and Python tests.
- Relays, and routers with no handler for a frame's endpoints, forward
  E2E-sealed frames unchanged without holding the key.
- Lower RAM and CPU per frame: embedded zstd decoder context shrinks from
  about 94 KiB to 31 KiB, and frames take fewer allocations and instructions.

## Version 8.0.0 highlights

- Breaking build change: the `discovery`, `compression` and `cryptography`
  Cargo features are removed; all three are always built in. Manifests that
  list them must drop those entries. Wire format, Rust API and C ABI are
  unchanged for builds that already enabled all three (every default,
  `embedded` and `python` build).
- Relays compute packet IDs over the decompressed, decrypted payload, so
  every node needs all three to route; the discovery-off code paths and their
  tests are gone.
- CMake's `SEDSNET_ENABLE_CRYPTOGRAPHY` option is removed; `sedsnet.h` always
  declares the crypto API, and the C wrapper's default E2E mode is
  `SEDS_ROUTER_E2E_PREFERRED`.
- CI clippy now covers `std` with each optional feature on its own; memory
  bounds are tested for incompressible payloads.

## Version 7.0.3 highlights

- Patch release, no wire, API or C ABI change: frames of one P2P stream
  keep their send order when a side refuses one ("side tx busy") and the
  next is sent from another thread.
- Ordered hop streams (Schema, managed variables, Ordered data on hop-only
  links) resume after an outage longer than their retry window instead of
  failing for good with one error per later frame.
- `zstd-lean` is verified against zstd 1.6.0 too; zstd-sys 2.2 is allowed
  again.

## Version 7.0.2 highlights

- Patch release, no code or wire change: holds zstd-sys below 2.2 (zstd 1.6)
  so builds with `zstd-lean`, the embedded boards' configuration, compile
  again; zstd-sys 2.2.0 was published on 2026-11-24.
- Release workflow: wheels without sccache; i686 wheel cross-linked with zig.

## Version 7.0.1 highlights

- Patch release, no wire, API or C ABI change: mixed 7.0.0/7.0.1 networks work.
- A relay that has already acknowledged an Ordered stream upstream no longer
  drops the stream's later frames for every owner when one owner misses all
  retries of an earlier frame; only the silent owner is retired from them.
  Bursts of managed-variable writes relayed onto a bus with one silent board
  now reach every other board, in order.
- Router transmission gives other sides a turn once one side's refusals run
  long, so a refused backlog on one link no longer starves another link on
  a slow or loaded CPU. Unchanged while refusals are cheap.
- Release workflow and test-suite fixes.

## Version 7.0.0 highlights

- Breaking wire change (every node updates together): wire format 7 shrinks
  headers for all traffic. Canonical telemetry `f32 x3` frames 42 to 37 bytes,
  a hop-sequenced reliable command 36 to 29; on a point-to-point templated
  UART/radio link telemetry costs 22.3 bytes per packet instead of 37.8; a
  compact-bundle record 15 bytes instead of 18.75, so one 691-byte radio turn
  carries 44 telemetry packets instead of 35 (30 instead of 18 as templated
  frames).
- Canonical frame: no endpoint count byte or bitmap, logical size only for
  compressed or sealed payloads, a one-byte time-base epoch field, an
  always-compact reliable header, static header first, and no nonce for
  packets with a fresh timestamp (a sequenced one otherwise).
- Side transports: no `SDT` magic (first-byte kinds), small template ids with
  a generation, timestamp deltas from a template base, 8-byte chunk headers,
  and a CRC32 of all its own bytes ending every frame so any hop can check it.
  Templates are used only on point-to-point sides (one discovered hop-local
  peer, or `SideOptions::point_to_point`).
- Compact bundles: `BundleWriter` fills a bundle to a byte budget in priority
  order, optional per-record CRCs, v7 record elision; C
  `seds_compact_bundle_pack_budget` and `seds_frame_priority`.
- P2P stream framing (41 to 18 bytes per message) and other 6.x stream work.
- `tools/wire_v6_to_v7.py` re-encodes captured SEDSnet 6 frames.

## Version 6.0.3 highlights

- Unroutable reliable packets no longer spin the queue. A packet whose
  destination had no route was retried every 1 ms with a full dispatch, so a
  node holding a few of them spent its whole queue budget idle (about 41,000
  instructions per ms for 16 packets, now about 1,100). They are now parked
  until any routing change, with a fallback re-check doubling from 1 ms to
  256 ms; expiry, memory charge and priority are unchanged.
- About 2.5x fewer instructions per forwarded frame (embedded features,
  `opt-level = "z"`: 44,500 to 17,600 best effort; reliable 82,200 to
  41,100): routing envelopes memoized per header and schema generation, a
  direct path for plain transit frames, cached route plans, one clock read per
  queue pass, fewer locks (49 to 19 per best-effort frame) and allocation-free
  side encoding. Results are identical to the general path (differential
  tests).
- Bounded cost when the queue budget is full: choosing a victim no longer
  re-parses every queued frame, so a saturated admission costs about 7,800
  instructions instead of 340,000 (`opt-level = "z"`) and forwarding no longer
  collapses under overload. Victim choice is unchanged.
- New `dispatch_instructions` bench for per-frame instruction counts.
- Linked Cortex-M flash grows by about 10.4 KB over 6.0.2 (about 17.7 KB with
  `fair-admission`); static RAM is unchanged.
- No wire, schema or API change; 6.0.3 interoperates with 6.0.0-6.0.2.

## Version 6.0.2 highlights

- Missing-schema recovery backs off a peer whose discovery catalog this node's
  chunk receive budget refused, instead of naming it every 5 s forever. A node
  with a small `MAX_QUEUE_BUDGET` (e.g. 8192) cannot reassemble a peer's larger
  catalog (4-5 KiB), so each request made that peer, and any peer named with it,
  resend its whole catalog on the shared link; in a measured four-node CAN
  network this was 18% of all bus bytes, now 3%, almost all at startup. The next
  request waits 10 s, doubled per refusal, up to 160 s, and is never abandoned.
  A catalog that is only lost (nothing refused here) keeps the 5 s retry, which
  also prompts re-announcement on lossy links.
- Opt-in embedded size options; defaults are unchanged:
  - Feature `zstd-lean` (CMake `SEDSNET_ZSTD_LEAN`): SEDSnet supplies zstd's
    long-distance-matching and target-block-size entry points, which its
    level-1 calls never reach, so `zstd_ldm.o` and `zstd_compress_superblock.o`
    stay out of the link (about 7.6-8.6 KB on Cortex-M firmware). Frames are
    byte-identical (golden test with and without the feature); requesting LDM, a
    target block size or external sequences panics instead. Pinned to zstd
    1.5.7 internals.
  - `SEDSNET_ZSTD_LTO` (build.py `SEDSNET_EMBEDDED_ZSTD_LTO=1`): zstd compiled as
    fat LTO objects with the firmware's GCC joins an `-flto` firmware link,
    about 8.7-9.7 KB smaller with identical frames and level-1
    compress/decompress time within 2% on Cortex-M33. With GCC's linker plugin
    the fat objects are LTO-optimised even when the firmware link itself does
    not use `-flto` (measured: the same ~8.7 KB saving).
- No wire, schema or API change; 6.0.2 interoperates with 6.0.0 and 6.0.1.

## Version 6.0.1 highlights

- `seds_set_crc32_fn` (Rust: `crc32::set_crc32_fn`) installs an application CRC-32
  (zlib-compatible, incremental), such as a CRC peripheral, for computing and
  verifying frame, side-transport and bundle CRCs. Software `crc32fast` stays
  the default; dispatch is one atomic load and one indirect call per frame.
- Every frame is CRC-checked exactly once, where it enters the router
  (receive, ISR enqueue, side decode, relay ingress and `tx_packed*`); frames
  the router holds or builds are read with non-verifying, still bounds-checked
  peeks. Four relayed frames held by a busy egress went from 1056 CRC checks
  over 25 polls to 4. The public peek functions keep verifying.
- Wire format, schemas and the time sync of 6.0.0 are unchanged; 6.0.0 and
  6.0.1 nodes interoperate.

## Version 6.0.0 highlights

- Breaking wire change (once network time has been stepped): frames carry their network time-base epoch in the wire contract; update the whole stack. Frames from a network that never stepped are unchanged.
- Large clock corrections step instead of slew (above `step_threshold_ms`, default 1 s; inhibitable by the application with `set_timesync_steps_allowed`); smaller ones slew at `reference_slew_ppm` (20 ppm), which followers track. A 4 h step reaches every node, through relays and lossy radio, within 50 ms in under a second and within 2 ms in seconds.
- Epochs order one sender's packets across steps: managed network variables accept writes made after a step back and refuse late pre-step copies; `network_stamp_age_ms` judges command freshness across steps.
- Time sync status reports epoch, holding, steps and the last step (size, reason, age) in Rust, C and Python.
- `network_stamp_is_fresh` is the command-validity-window check across steps; `raise_network_time_epoch` restores a persisted epoch at boot; a leader restarted with steps inhibited joins the network's time base instead of stepping it.

## Version 5.0.0 highlights

- Breaking time sync wire change (4.x and 5.x nodes do not keep time together; update the whole stack): NTP interleaved exchange in the existing request/response words, transport transmit/receive stamps, and a least-squares phase/frequency discipline with holdover. No frame grows.
- Per-node sync quality (state, error bound, offset, learned rate) with a one-byte BOARD_HEALTH summary; UTC reference reports from GPS followers; coarse UTC set for RTC-less stations.
- Application scheduling classes put ABORT and operator commands above SEDSnet network control.
- Reliability: retries count from the physical drain; `complete_reliable` (never ABORT); drivers can drop relayed copies every owner acknowledged.
- Breaking radio wire change: compact bundles (`SideOptions::compact_bundle`, feature `compact-bundle`) carry several frames in one side frame with one CRC, per-record header elision and a shared 1-byte node table; no negotiation or fallback, and ABORT stays a self-contained standalone frame.
- Honest time sync error bound: exchanges whose round trip is below the side's physical minimum are rejected, per-side stamping uncertainty is carried in the bound, and frequency uncertainty follows the learned rate; the bound covers the real error in every state.
- Reliability over lossy relays: segment proxies acknowledge upstream and own downstream delivery, duplicates are receipted on the side they arrived from, late duplicates are never delivered twice, silent Unordered owners are retired, and `forget_peer` drops an out-of-range peer (never completing ABORT).
- Discovery recovers fast after a link cut: returning or undescribed senders are asked for topology within about a second, with a capped retry.
- `sender_matches_station`, `own_network_variable`, `SideFramePeeker`, and exhaustion counters for Ordered and Unordered deliveries.

## Version 4.3.14 highlights

- Fit the full `embedded` feature set (compression, cryptography, time sync, discovery, JSON schemas) on 512 KiB STM32G4 boards: zstd keeps only its level-1 compressor and small decoders, and embedded tables share one sorted-`Vec` map instead of per-type B-trees.
- Add opt-in `SEDSNET_EMBEDDED_BUILD_STD` nightly builds that rebuild `core`/`alloc` for size with immediate-abort panics.
- Wire framing, schemas, C/Python APIs, desktop behavior and macro crate 2.2.0 are unchanged.

## Version 4.3.13 highlights

- Elect UTC ahead of uptime regardless of priority or arrival order, and step unanchored clocks onto UTC.
- Synchronize hop by hop through any number of relays: each node re-serves its source at the next stratum on its downstream sides and exchanges only with its nearest upstream neighbor.
- Prevent source loops between relays; quality travels in the existing announce priority word, with 4.3.12 schemas and macro crate 2.2.0 unchanged.

## Version 4.3.12 highlights

- Expose `packet::sender_address_u32` for existing 32-bit compact source identities without packet packing or wire-name cache changes.
- Add `Router::prepare_targeted_packet` to prepare an owned application packet for an explicit frozen logical recipient cohort without enqueueing or sending.
- Keep 64-bit wire-target symbols, 32-bit compact source identities and assigned node addresses distinct. Recipient metadata is not authentication, freshness or physical-incarnation evidence.
- Return the original packet for unknown, ambiguous, duplicate, empty or conflicting recipients; preserve an identical existing wire cohort without rewriting it.
- Keep supported build and publisher entrypoints while moving internal release helpers under `scripts`; wire framing, schemas, default features and macro crate 2.2.0 remain unchanged.

## Version 4.3.11 highlights

- Recover a network clock more than five seconds behind from a fresh, matched response by the elected time source.
- Reject consumed, stale, malformed and retired-source responses; retry expired time requests.
- Preserve configured slew behavior for backward and smaller forward corrections, with 4.3.10 wire representations and macro crate 2.2.0 unchanged.

## Version 4.3.10 highlights

- Retain ordered frames and their sequence across transport backpressure, and bind inline acknowledgements to the exact active offer.
- Bind schema and managed-request receipts to the original publisher, side and packet.
- Distinguish physical-hop neighbors from relayed addresses, including compact numeric aliases.
- Add std-only prepared managed-variable batches with atomic cache and queue admission.
- Reduce embedded routing and accounting overhead without reducing precision or configured limits.
- Keep wire encoding, C event ABI, application message identities and macro crate 2.2.0 unchanged.

Use matching 4.3.10 peers for publisher-bound schema and managed-request receipt exchanges. Legacy 4.3.9 control receipts do not satisfy those new bound exchanges.

## Version 4.3.9 highlights

- Add hosted prepared decoded-packet admission with an atomic pending-reliable-type fence and nonwaiting conservative inspection.
- Add hosted prepared queued P2P stream operations with all-or-nothing refresh-SYN/data admission and retained unadmitted buffers.
- Validate stream sender/peer tuples while preserving topology-only address binding and legitimate early data.
- Keep wire format, C event ABI, application message identities and macro crate 2.2.0 unchanged.

## Version 4.3.8 highlights

- Attempt decoded-packet admission with std-only `Router::try_tx_queue` without
  waiting for the router-core mutex. A busy core admits no owner; retain a packet
  copy for retry. Validation, allocation, role checks and queue budgets still apply.
- Preserve bounded inline enqueue headroom while incomplete side transfers occupy
  the existing shared budget, including forwarded work, without changing limits
  or scheduling priorities.
- Keep wire format, application identities, schemas and packet layouts compatible
  with 4.3.7; the macro crate remains at 2.2.0.

## Version 4.3.7 highlights

- Preserve reliable ownership and required downstream receipts across routing
  cycles and concurrent duplicate ingress.
- Recover unchanged managed observations after an explicit GET with bounded
  forwarding, preserving the original publisher, packet identity and source time.
- Inspect known packed queued work and retained owners by cached type without
  allocations or retained payload pins. Track known active queued work by type
  with bounded std metadata; unknown work or tracking exhaustion stay conservative.
- Match literal or discovered compact/assigned senders to hostnames from Rust,
  C and Python, with collision-aware lookup and no authentication claim.
- Support builds without time sync and charge new retained reliability metadata
  to the existing shared budget without changing queue limits.
- Tighten publication flag and credential guards, reuse package verification,
  and align i686 toolchain and Windows wheel linker setup.
- Keep wire format, application identities, schemas and packet layouts compatible
  with 4.3.6; the macro crate remains at 2.2.0.

## Version 4.3.6 highlights

- Invalidate rejected cached network-variable observations without changing
  permissions, callbacks or service advertisements, with Rust, C and Python APIs.
- Select static-library-only output for C clients through build.py or CMake,
  retaining the default artifact set and the selected profile's LTO policy.
- Keep wire format, application identities and packet layouts compatible with 4.3.5.

## Version 4.3.5 highlights

- Scope automatic missing-catalog requests to bounded network-address sets while
  retaining empty broadcast requests, legacy peers and admitted response owners.
- Preserve routing, ACK ownership and recovery cadence.

## Version 4.3.4 highlights

Wire format and application identities remain compatible with 4.3.3.

- Share byte-counted transmit service between overlapping canonical discovery
  catalogs and fresh latest-value reports on the same packed side.
- Reserve one existing fragment cursor for late fragmented reports or controls,
  retaining accepted owners when bounded cursor capacity is temporarily busy.
- Preserve admitted continuation, dictionary-dependent serialization, protected
  control priority, reliable ownership, and existing transfer deadlines.
- Keep bulk catalog transmission when no fresh report is waiting. Packet and queue
  item sizes and the four-cursor allocation are unchanged; optional latest-value router metadata
  adds eight bytes on the measured 32-bit and 64-bit targets.

## Version 4.3.3 highlights

Wire format and application identities remain compatible with 4.3.2.

- Reduce contiguous peer-metadata allocations while preserving discovery and
  clock identity handling and existing memory budgets.
- Keep accepted reliable retries owned through side backpressure, including
  partial child delivery and delayed receipts.
- Add optional side-scoped transport retry tracking. Retire never-started
  canonical SDK retries internally after every frozen owner acknowledges,
  preserving physical write progress and transport-generation boundaries.
- Add an explicit opt-in latest-value policy for one packed egress per router or
  relay. Keep the newest pending best-effort sample for each source, type, and
  endpoint flow before that egress encodes it, preserving its queue position.
- Preserve local delivery and other egress traffic, reliable and managed data,
  frozen contracts, protected control bands, and attempted or partial transport
  owners. Keep existing queue budgets.
- Defer fresh reports before encoding while that side has a refused or partial
  owner, retaining attempted history under fair and priority queue pressure.
- Gate the implementation and Rust/C setters behind the optional
  `latest-value-egress` Cargo feature, omitted from default feature bundles;
  CMake exports the matching C declaration macro when enabled.
- Compile discovery-owned tracking helpers only with discovery, keeping minimal
  `std` builds warning-free.

## Version 4.3.2 highlights

Wire format and application identities remain compatible with 4.3.1.

- Reduce contiguous reliable-tracking allocations on fragmented embedded heaps.
- Keep accepted commands retryable when a reliable record allocation encounters
  memory pressure, preserving ACK ownership and ordered delivery.
- Retain existing queue limits and packet-store budgets.

## Version 4.3.1 highlights

Wire format and application identities remain compatible with 4.3.0.

- Keep receipt-reserved transport capacity usable during general backpressure.
  Retry refused lower-band service without blocking reserved receipt capacity.
  Bound attempted control service so independently ready lower bands also make
  progress, including across reentrant callbacks.
- Preserve allocator and queue sizes, source rates, and wire identities.
- Retain completed proxy receipts across delayed retries without recreating an
  ordered child cohort. Require every child receipt before completing delivery.
- Fix i686 dispatch layout and check Python cross compilation in full runs.
  Accept supported OS stores inside Linux keyring chains for local PyPI login.

## Version 4.3.0 highlights

Version 4.3.0 is published. Its artifacts remain unchanged.

- Reserve only network protocol IDs and use canonical `SEDSNET_` protocol names.
  Application identities use ordinary hashes or explicit configuration IDs.
- Share Router/Relay routing and side configuration, with role capabilities
  restricting relay application origination and local services.
- Validate identities across runtime schemas, embedded generation, macros and
  Python tooling, retaining idempotent wire definitions and atomic conflict refusal.

See [the migration guide](../migration-4.3.md) before upgrading existing nodes.

## Version 4.2.7 highlights

Version 4.2.7 is published on crates.io and PyPI. Published artifacts remain
unchanged; newer source changes are being qualified for 4.3.0.

- Route best-effort packets to every distinct destination endpoint role across
  independent sides. GPS addressed to a controller, SD logging and the base station
  must reach both CAN and radio. Preserve a single selected path among redundant
  routes for the same role, with reliable, managed-variable and explicit routing
  policies unchanged.
- Fix direct macOS Python test-extension linking and align Rust/C dependency
  deployment targets while preserving an explicitly configured minimum OS version.
- Track queued host transmissions through active callbacks and expose a conservative
  reliable-type ownership check for coordinated abort recovery. Keep packed queue
  inspection free of payload pins; embedded layout and wire format stay unchanged.

Full release history: [CHANGELOG.md](https://github.com/Rylan-Meilutis/SEDSnet/blob/main/CHANGELOG.md).

## Version 4.2.6 highlights

The maintainer published the 4.2.6 crate on 2026-10-25. Its immutable version is
preserved; macOS package completion and physical hardware acceptance are separate.

- Retain accepted ordered and unordered reliable destinations, receipt identities
  and replay ownership through route withdrawal and rediscovery. A topology change
  cannot complete delivery without an actual receipt or the bounded timeout.
- Negotiate optional payload compression with every live peer on a shared side.
  Unknown, legacy and codec-free receivers get raw payloads; discovery/bootstrap
  remains raw. Account for the selected wire size and reserve admitted raw retry
  fallbacks without changing reliable identities or sequence numbers.
- Advance remote UTC samples by elapsed monotonic time and replace residual
  absolute phase corrections instead of accumulating them. Cover repeated polling,
  source replacement and matched-board holdover/recovery behavior.
- Reduce embedded router FLASH use with sorted-vector indexes for small tables,
  while keeping dynamic schema, address, clock-source and reliable replay maps on
  B-trees. Preserve ordered lookup/entry behavior and reclaim empty allocations.
- Build and load the current host Python extension during test campaigns rather
  than silently skipping binding tests. Respect Cargo's configured target directory,
  isolate the loaded library from later builds and reject unavailable-binding skips
  in full qualification. Include complete CI fixtures and headless schema validation.
- Store local PyPI credentials in the OS credential store and redact build/release
  commands, environment overrides and child diagnostics, including quoted headers
  and encoded credential URLs. Credential files are excluded from source packages.
- Pass both complete full campaigns: 715/741 Rust main-matrix tests and 80 native
  Python/script tests per campaign, zero skipped; the codec pressure soak runs for
  its full 600 seconds. Matched two/three-radio simulator source/SD and restart
  evidence is recorded separately and does not claim physical RFD or Mac testing.

## Version 4.2.5 highlights

Source qualification passed on 2026-10-23; publication is pending.


- Keep final delivery receipts on the publisher's return path. A publisher known
  on the ingress segment or excluded by route policy no longer triggers the
  unknown-publisher sole-link fallback in Router or Relay. This prevents local
  CAN receipts from flooding unrelated Ethernet/radio segments.
- Preserve reliable-window backpressure and replay ownership across queue churn,
  and allow independent hosted side callbacks to progress without serializing
  unrelated links. Keep one fair transmit opportunity when RX exhausts its
  cooperative deadline; protected controls retain priority.
- Elect transmit work using borrowed metadata and avoid payload/shape copies in
  warmed forwarding. Hosted ingress can discard validated targeted traffic that
  belongs entirely to the ingress segment; embedded builds opt in with
  `ingress-target-filter`. Cold, managed, explicitly routed and internal control
  traffic retains ordinary processing.
- Add allocation-free C queue counters and a queued-work query for bounded
  firmware workers. Resolve CMake/build/wheel artifacts using Cargo's actual
  target directory, including configuration, environment and cache overrides.


- Reduce repeated receive parsing, copies and metadata-query allocations;
  accelerate short ULEB128 decoding on32-bit targets.
- Admit warm embedded forwarding after optional codec-cache eviction and retain
  canonical frames under pressure. Preserve CRC, cold-peer and route checks.
- Bound bulk receive-priority bursts on routers and relays while keeping protected
  control first and same-priority FIFO ordering.
- Merge only changed schema definitions, borrow unchanged address summaries, and
  reclaim bounded partial transfers without discarding learned routes.
- Share queue scheduling code to fit constrained N1 images; exercise the observed
  pressure, stale-report and codec-cache failures in regression tests.

## Version 4.2.4 highlights

- Keep C integration assertions and setup active in Release builds; reject disabled checks, register all five CTest programs, and exercise Release through the existing Rust test gate.

- Redact publishing credentials from command displays, subprocess logs and errors; add a secret-free local credential-status command.

- Include incomplete transport transfers in the router/relay shared byte budget
  across all links. Preserve active-transfer progress and learned routes; reclaim
  dominant best-effort backlog before unrelated partial transfers. Validate chunk
  metadata before reclamation and report incomplete-transfer reclamation counts
  in Rust runtime statistics, C JSON and Python. Regressions cover heap and active
  arena storage, duplicate/CRC handling, expiry and slow-report/control survival.
- Preserve accepted RX fragments when temporary shared-budget pressure refuses
  a later fragment. The existing retryable pressure result lets Router and Relay
  resume without silently losing earlier payloads. Maintain per-link costs
  incrementally without enlarging the 32-bit assembly layout; reuse ordinary
  map removal for two-second expiry to reduce embedded code size.

- Resume partially transmitted packets after temporary allocator refusal, preserving
  fragment progress on Router and Relay without formatting pressure diagnostics.

- Preserve frozen-control admission through foreign proxies under pressure.
- Avoid heap allocation for single-side discovery plans and include learned
  graphs in full-schema working-memory admission for routers and relays.

- Share retained discovery graphs and admit transactional workspace accurately.
- Recover topology/schema requests using bounded control admission; keep full
  reply checks and reject malformed or misaddressed requests normally.
- Avoid copying unchanged topology retries, header templates and idle counters.
- Bound compact reconstruction before canonical queue/dispatch admission.
- Expose allocation-free memory counters and rebuild CMake outputs after schema
  or proc-macro edits.
- Use Cargo-style SDK commands and current PyO3 with Python 3.9+ ABI wheels.

## Version 4.2.3 highlights

- Serialize normalized topology graphs by borrowing their nodes and strings;
  reserve the encoded payload once. Encode deltas directly instead of creating
  an intermediate full packet. Preserve legacy normalization for other callers
  and the existing wire layout. This removes the extra graph clone captured in
  a hub allocation-panic stack; allocation regressions hold full/delta
  encoding to four allocations for normalized graphs with 4–128 nodes.

- Release a link's obsolete incremental-topology copy when its peer requests a
  full baseline, before admitting replacement snapshot scratch. Preserve learned
  routes, schemas and other links. Router and Relay allocation-ledger regressions
  reproduce a cold receiver getting no named baseline under constrained headroom
  and verify full recovery without exceeding the measured memory ceiling.

- Within the selected bulk sender, reclaim repeated message types before its
  slower types' only queued report, and replace that type's older value when
  possible. Apply this to RX, TX and shared-byte pressure in Router and Relay;
  use bounded temporary catalogs without retained stream reservations. Native
  regressions reproduce same-board pressure bursts displacing battery reports.

- Apply dominant-sender fairness at bounded RX/TX byte, slot and refused-growth
  limits, as well as heap admission. A fast producer replaces its own queued
  backlog before another peer's sole report. Keep priority checks, reliable/frozen
  controls and metadata protection. Router and standalone Relay regressions cover
  small canonical frames, mixed producer bursts and shared-budget boundaries;
  no per-peer retained state is added. Arena queue inspection uses scoped pins
  so classification cannot strand movable payloads or invalidate consumer views.

- PyPI release uploads use an optional `PYPI_API_TOKEN` (or `MATURIN_PYPI_TOKEN`).
  With neither secret configured, the job reports a notice and succeeds while
  retaining built artifacts. Token-authenticated upload failures remain visible.

- Retain bounded child delivery state across intermediate Router hops and ACK the
  parent only after the complete downstream cohort, including shared contracts
  targeting independent bridges. Consume late locally addressed receipts.
  Preserve active aliases,
  publisher identity and duplicate suppression under cache churn and CAN echoes.
- Forward Off-schema frozen-contract retries through standalone Relay. Small
  frozen byte controls keep their scheduling and full protected-admission class
  through foreign relays, without registering them as local variable readers.
- Select bounded best-overlap cohorts without a temporary candidate vector.

- Keep warm Router/Relay transit eligible after an optional TX header entry is evicted. Under memory pressure, forward the existing canonical shared frame instead of allocating replacement compression state. Require known ingress peers, warm type statistics, existing routes and a frame that fits the transport; cold work retains full admission checks.

- Reclaim queued bulk from the dominant competing sender before refusing low-rate
  reports under memory pressure; preserve controls and metadata. Hosted builds
  include this cold path; embedded bridges enable `fair-admission`.

- Queued receipts retain their selected destination even after return-cache
  eviction; Router and standalone Relay have cache-churn regressions.

- Preserve queued ACK return paths against reflected packets during the retry window,
  while retaining alternate-path learning after expiry or side disablement.
- Preserve registered managed-control scheduling and bounded protected admission
  through threaded receive queues and transport retries.

- Retain service/control scheduling priority when Router or Relay retries a busy
  transport, including managed values with low application-schema priority.

- Keep frozen-owner delivery contracts independent of header dictionaries,
  including best-effort-schema managed values. Add payload-free pending-delivery
  diagnostics and regressions for captured numeric-sender embedded ACKs.

## Version 4.2.2 highlights

- Stop periodic route-summary and full-topology broadcasts on stable Router and Relay links. Retain small liveness announcements, known-sender application activity, topology-change updates, and requested baseline/schema recovery.

## Version 4.2.1 highlights

- Refresh CRC32, JSON, Zstd and Python bindings to current compatible versions; use Syn 3 and macro crate 2.1.1. PyO3 stays on 0.29.3 to retain Python 3.8 support. Wire format and application APIs are unchanged.

## Version 4.2.0 highlights

- Use one reliability enum (`Off`, `Ordered`, `Unordered`) throughout schema loading, code generation, bindings and the editor; macros update to 2.1.0.
- Merge compatible runtime and compiled schema fragments using canonical name-based IDs. Registration works without a schema file, including on embedded nodes; destinations may be declared before their endpoint definitions.
- Retain sparse destination lists and reliable-header presence on the wire so partial-schema convergence cannot reinterpret queued packets or acknowledgements. Use fixed 32-bit C identity types, including on toolchains with short enums. This migration requires a coordinated rebuild; subsequent compatible schema additions do not require hub reflashing.
- Admit compact queue backing storage fallibly at startup and retain a smaller fixed ring when fragmented memory cannot fit the requested ring. Defer queued-producer discovery work to network maintenance and reduce embedded calendar and queue-ratio overhead.
- Preserve known ingress routes and ACK/control ownership under pressure in both Router and standalone Relay. Add allocation, reconnect, schema-convergence and C ABI regressions. Packet arenas remain opt-in and do not replace the application allocator or scheduler.
- Decode variable integers with native-width shifts on Cortex-M, reject overflowing encodings, and distinguish bounded small reliable byte controls in optional application memory admission without lowering their working estimate.
- Allow Python Router callbacks to inspect the originating router or return a reply without an outer-lock deadlock; expose canonical identity helpers in the bindings.


## Version 4.1.3 highlights

- Recover end-to-end ACKs on a two-sided bridge after bounded return-route cache churn, including older ACKs without an original-publisher identity. Ambiguous paths remain refused and disabled routes remain disabled.
- Recognize compact ACK identities in standalone Relay, preserve final ACKs on links without hop reliability, and use the frozen publisher identity after return-cache eviction.
- Keep an already-owned heap payload when optional queue parking cannot fit it in the arena. No extra allocation or payload copy is made; normal queue/admission limits still apply. Explicit PacketStore insertion remains strict and bounded.
- Add router/relay cache-churn, selective return-path, and arena-exhaustion ownership regressions. Wire format and scheduler/allocator defaults are unchanged.

## Version 4.1.2 highlights

- Protect retained routes from queue pressure. Admit new peer/topology changes transactionally, leaving existing reachability unchanged if metadata cannot fit.
- Give schema admission first claim on reclaimable RX/TX/replay queues, dropping lowest-priority packets first. Heap decode admission also reclaims queued work before refusing an update. Existing routes, schema, and active reliable receive buffers remain bounded and protected.
- Resume partially accepted chunked side sends at the first refused fragment in Router and Relay, instead of flooding a bounded CAN/serial queue with repeated prefixes. Use four bounded transfer cursors per active chunked side; no duplicate payload storage is retained.
- Keep large fragmented frames self-describing so dictionary changes cannot change their identity during retry. Genuine pauses past the receiver assembly timeout restart the transfer.
- Add Router/Relay regressions for schema queue reclamation, transactional metadata refusal, and one-fragment-per-dispatch transport backpressure. Wire format and allocator/scheduler defaults are unchanged.

## Version 4.1.1 highlights

- Drop queued telemetry before evicting learned routes when discovery metadata grows; apply the policy to Router and Relay.
- Refuse incoming Relay work rather than erase the routes required to deliver it; discard lower-priority queued work first.
- Refresh existing unchanged discovery summaries without cloning topology. During allocator pressure, bounded small keepalives preserve established routes while full snapshots remain guarded.
- Relearn compact address summaries with an ingress-side scratch estimate, and advertise bounded split-horizon summaries when full topology snapshots cannot fit.
- Keep new peers, changed endpoint/identity claims, metadata growth, and silent-peer expiry subject to normal bounds.
- Add Router/Relay regressions for route eviction, five-minute memory-pressure liveness, unknown/changed claim refusal, and genuine peer expiry. Wire format and allocator/scheduler defaults are unchanged.

## Version 4.1.0 highlights

- Experimental opt-in packet/frame arena supports pin-aware compaction and fixed queue slabs.
- Optional indexed Zstd storage reads individual field ranges with fixed contexts and bounded reusable scratch; compression is retained only when it saves space.
- Existing default allocation, ThreadX scheduling, and wire format are unchanged. Application heap allocations remain outside the arena.
- Initial native pressure and churn tests passed. Current linked-firmware qualification and remaining hardware limits are tracked in [validation and limits](../compact-packet-validation.md).

## Version 4.0.38 highlights

- Treat `SEDS_IO` from C side-transmit callbacks as temporary backpressure in
  both Router and Relay. Refused frames remain queued for retry instead of being
  treated as permanent failures.
- Keep refused frames in Relay's combined RX/TX service loop, matching its
  TX-only retry behavior.
- Document transport ownership: `SEDS_OK` means the transport accepted the frame;
  it must preserve that accepted work. A full transport queue must refuse new
  work with `SEDS_IO`, rather than discard an earlier accepted frame.
- Add regressions for all five C side-callback variants, relay combined-loop
  retries, and permanent-error handling. No wire-format change.

## Version 4.0.37 highlights

- Fix memory-pressure recovery in both Router and Relay: expire incomplete side
  transfers during queue service and before ingress admission, so rejected new
  fragments cannot leave old buffers retained indefinitely.
- Preserve reserved headroom for small canonical ACK payloads and legacy full/
  compact wrapped ACKs. Oversized ACKs retain ordinary allocation checks.
- Share exact-size, checked fragment reassembly between Router and Relay; relay
  reassembly no longer grows a second buffer while retaining every fragment.
- Apply router route-learning allocation fixes to Relay, parsing fallible updates
  and resolving aliases before moving retained route state instead of cloning it.
- Give Relay TX/RX a shared service deadline so short budgets cannot starve TX.
- Add matching pressure, idle cleanup, malformed discovery, and short-budget
  regressions. Admission remains a headroom estimate, not an OOM guarantee.

## Versions 4.0.35–4.0.36 highlights

- Route packed transit traffic using borrowed metadata and reduce temporary schema
  and fragment buffers in Router and Relay.
- Add optional allocator-headroom admission and TX dispatch without fresh periodic
  announcements; retained work can drain while new allocations are refused.
- Recheck headroom before decoded payload allocation, including fragment reassembly
  and decompression scratch space.
- 4.0.35 remains a prerelease after a hardware soak exposed the missing decoded
  allocation check; 4.0.36 includes that check and the earlier performance fixes.

## Version 4.0.34 highlights

- Sender-seeded chunk content IDs prevent stale fragments from corrupting later packets.
- Router and relay incomplete assemblies are bounded by count, inactivity, and bytes.
- Discovery keepalives continue while topology ACKs are outstanding, without application fanout.
- Hostname-addressed P2P/OTA targets can resolve through retained downstream topology.
- Full built-in tests include the lost-chunk regression observed during N1 debugging. Short hardware validation is not a guarantee of long-term operation.

## Version 4.0.33 highlights

- Idle discovery expiry checks no longer clone route tables or rebuild unchanged summaries.
- The optimization covers both routers and relays without changing discovery cadence or route expiry.
- An allocation-counted regression requires zero allocations over 1,000 unchanged polls and verifies stale-peer removal.
- Seven-board/base-station 600-second service-only and mixed-restart simulations pass without relaxing memory or command-response bounds. Hardware validation remains separate.

## Version 4.0.32 highlights

- Bounded missing-baseline recovery restores downstream names after receiver restart or discovery packet loss.
- Routers and relays answer explicit recovery requests on the requesting link without waiting for master election.
- Relay split-horizon topology preserves downstream ownership while global address allocation still propagates.
- Full built-in tests cover dropped recovery replies and restored downstream identities; hardware qualification remains separate.

## Version 4.0.31 highlights

- Reliable application frames and ACK controls remain self-describing after packet loss or peer restart.
- Routers and relays refresh headers on discovery requests without clearing learned routes or unrelated links.
- Bounded dictionary refresh preserves eviction history; disabled compression retains no timestamp cache entries.
- Full built-in tests cover router and relay recovery, ordered delivery, and cache retention.

## Version 4.0.30 highlights

- Router and relay keepalives preserve discovered endpoint ownership.
- Self-describing discovery and absolute compact timestamps recover after loss and reordering without corrupting ACK identity.
- Reliable sends without a discovered route report failure instead of silently losing application state.
- Error formatting no longer recursively overflows the stack.
- Full library tests and short seven-board recovery tests pass; ten-minute qualification remains a separate gate.

## Version 4.0.29 highlights

- End-to-end ACKs retain both the acknowledging owner and original publisher.
- Selective discovery routing recovers ACK delivery after packet return-cache
  eviction, including compact firmware source addresses.
- Regression tests cover bounded-cache pressure without weakening ordered delivery.


## Version 4.0.26 highlights

- Embedded routers preflight runtime-schema advertisements without allocating an owned decoded
  copy when every advertised definition is already known.
- New schema definitions continue through the normal bounded merge path, retaining dynamic
  topology support without paying repeated allocation costs for unchanged schemas.
- Large packed payloads retain their existing reference-counted storage when forwarded, reducing
  peak heap demand and fragmentation on constrained multi-sided routers.

## Version 4.0.25 highlights

- Discovery keeps stable raw endpoint and managed-variable identifiers while a newly learned
  runtime schema is still propagating, so intermediate routers do not discard new board routes.
- Managed-variable requests can cross relays that have not compiled the requested type, allowing
  incremental schema growth without network-wide firmware replacement.

## Version 4.0.24 highlights

- Reliable managed-variable destination contracts are derived from advertised variable owners on
  every discovered segment, independently of ordinary endpoint topology.
- A fully converged heterogeneous topology can no longer route the final value in a rapid state
  sequence to only the segment that happens to advertise a same-named endpoint.
- Shared CAN producers use collision-safe compact/chunk transport identities, and compact template
  dictionaries automatically fall back to self-describing frames on multi-producer sides.

## Version 4.0.23 highlights

- Router address resolution includes compact sender identities retained in multi-hop topology
  summaries, so edge applications can identify telemetry from boards behind another router.
- Relay and router canonicalization use the same collision-safe topology lookup behavior.

## Version 4.0.21 highlights

- Discovery decoders bound every untrusted collection count by the remaining packet bytes before
  reserving storage, preventing malformed frames from causing embedded capacity-overflow panics.
- Collection reservation in these decode paths is fallible and returns a normal unpack error when
  memory is unavailable.
- Regression tests cover corrupt time-source, topology, and runtime-schema counts.

## Version 4.0.20 highlights

- Superseded discovery snapshots are coalesced per destination, data type, and sender before queue
  admission, preventing topology churn from exhausting constrained embedded transmit pools.
- Distinct boards retain independent queued advertisements, so coalescing does not hide downstream
  devices during multi-hop discovery.
- The reliable compact-link soak now exchanges hop acknowledgements and validates sustained traffic.
- GitHub and GitLab use the publish script as their full pre-release validation gate.
- The full build test discovers all Python test modules, including release-automation regressions.
- C-system tests use an isolated build directory per harness process, avoiding stale-build races.

## Version 4.0.19 highlights

- Embedded schema synchronization charges only definitions retained in RAM, so a large overlapping
  snapshot can contribute a small missing schema delta without exhausting an 8 KiB router pool.

## Version 4.0.18 highlights

- Topology changes propagate as incremental named-node upserts and removal tombstones; complete
  snapshots remain available for bootstrap, explicit recovery, and periodic repair.
- Received runtime schemas merge into the network schema instead of being discarded.
- Managed-variable refresh requests teach routers selective subscriber ownership with compact,
  bounded per-side state rather than static fanout or synthetic topology nodes.
- Autonomous named discovery routes commands, ACKs, normal endpoint data, managed variables, and
  time sync across multi-hop bridges, including constrained radio and serial links.
- Discovery has the highest reserved priority; network variables and time sync share the next band;
  application traffic retains its configured ordering and cannot be starved indefinitely.
- Embedded schema merging and fixed-capacity queues reduce peak allocation pressure and fragmentation.
- Discovery link capabilities now negotiate compact-template capacity per side.
- A sender with a larger configured dictionary limits itself to the smallest live peer capacity,
  preventing later compact network variables or commands from referencing evicted receiver state.
- Regression coverage exercises six interleaved flows across an 8-entry sender and 4-entry receiver.

## Version 4.0.17 highlights

- Managed-variable ordering now compares timestamps only for updates from the same sender.
- Equal-timestamp rapid toggles remain in arrival order instead of being misordered by pseudo-random
  packet nonces.
- An authoritative remote value can replace a locally restored seed even when the devices' uptime
  clocks are not synchronized yet.
- Regression coverage exercises both delayed older packets and same-tick toggles whose nonce values
  run in the opposite numerical order.

## Version 4.0.16 highlights

- Managed network variables now reject updates older than the value already cached.
- Timestamp and nonce preserve write order across queued and multi-hop transports, with packet ID as
  a deterministic final tie-break for redundant paths.
- Read-only persisted replicas continue to relay refresh requests to an authoritative writer, so a
  restarting board cannot publish stale local state as the network value.
- Regression coverage delivers a newer value followed by an older value and verifies that both the
  cache and application callback remain on the newer state.

## Version 4.0.15 highlights

- The C ABI exposes priority-aware packed-side callbacks, including every compact and chunked frame,
  so firmware UART/radio transports can preserve SEDSNet's scheduler ordering on the wire.
- Discovery remains the highest-priority traffic class; network variables and time sync share the
  next band before application-configured priorities.

## Version 4.0.14 highlights

- Priority-aware packed-side callbacks carry the logical packet priority with every compact or
  chunked transport frame, allowing queued serial transports to retain SEDSNet scheduling order.

## Version 4.0.13 highlights

- Isolated CAN nodes no longer recursively report a failed transport through that same failed
  side, preventing stack exhaustion and startup hard faults when no peer acknowledges the bus.
- Real network-variable values now share the reserved time-sync priority band, below discovery and
  delivery control but above application-defined traffic.
- Host transports can use the exported transport-priority mapping to preserve router ordering.

## Version 4.0.12 highlights

- Autonomous named discovery:
    - Compact topology advertisements are associated with canonical embedded board names from
      their wire addresses, even before a separate address advertisement arrives.
    - Reliable destinations are re-resolved through current discovery state, so commands,
      acknowledgements, and network variables cross multi-sided routers without static fanout.
- Congestion-resistant scheduling:
    - Reliable discovery has the highest built-in priority; network variables and time sync share
      the next priority; application traffic retains its configured ordering below control traffic.
    - Fair servicing prevents sustained control traffic from starving queued application data.
- Full-system validation covers seven firmware nodes plus the base station across CAN, radio, and
  Pico-Fi I2C/UART framing with canonical discovery and bidirectional command/status traffic.

## Version 4.0.11 highlights

- Discovery-routed bridges:
    - Discovery advertisements use split horizon, so a router does not reflect learned endpoint,
      time-source, or network-variable reachability back onto the link that supplied it.
    - Address advertisements carry the enabled network-variable data types reachable through each
      side. Variables sharing a broad endpoint therefore follow their discovered owners instead of
      requiring static fanout rules.
    - Version 2 discovery addresses remain compatible with received version 1 advertisements.
- Regression coverage proves both split-horizon behavior and single-path network-variable routing
  when the same schema endpoint exists on multiple links.

## Version 4.0.10 highlights

- Self-healing router compact side transport:
    - A router receiver drops an unknown-template compact frame without treating the link as failed.
    - After eight compact frames using one active template, the router sender emits the next frame in full
      to restore receiver state if the original template frame was lost.
    - A lossy-link regression verifies that delivery resumes at the periodic full refresh.

## Version 4.0.9 highlights

- Synchronized bounded router template dictionaries:
    - Router transmit and receive dictionaries both evict the entry with the lowest template hash.
    - Deterministic eviction prevents the peers from retaining different two-entry dictionaries
      after several packet shapes cycle over a constrained link.

## Version 4.0.8 highlights

- Allocation-aware discovery routing:
    - A disabled per-side `DiscoveryTopology` typed route is checked before the detailed router
      graph is cloned or encoded.
    - The same side can continue carrying the compact address and endpoint reachability summaries
      needed for hierarchical routing.

## Version 4.0.7 highlights

- Reliable discovered routing:
    - Explicit router and relay `Fanout` overrides remain active after discovery rather than
      reverting to adaptive single-path selection.
    - Two-sided bridge nodes can forward discovery, network variables, and commands across every
      intended transport while reliable point-to-point traffic still prefers the best discovered
      endpoint holder.
    - Regression tests cover router ingress fanout, relay fanout, network-variable propagation,
      and reliable command route selection.
- Complete local releases:
    - The publishing helper prunes stale artifacts and uploads all Docker-built wheels plus the
      source distribution as one version-consistent PyPI release.

## Version 4.0.6 highlights

- Predictable embedded queue allocation:
    - A queue growth multiplier of `1.0` selects fixed-capacity mode and preallocates the queue's
      configured element capacity.
    - Fixed-capacity queues do not reallocate as traffic fills them, keeping runtime heap behavior
      predictable on constrained targets.
- Leaner embedded discovery:
    - Immutable embedded routers and relays skip schema advertisement generation when the schema
      cannot be used by the peer.
    - Regression coverage verifies fixed queue capacity and omitted schema advertisements.

## Version 4.0.5 highlights

- Embedded memory safety:
    - Immutable `no_std` routers discard remote discovery schemas without allocating a decoded
      snapshot that cannot be merged.
    - Hosted `no_std` validation exercises the behavior with a 128 KiB remote schema packet as
      part of the normal test route.
- Allocation and leak regression coverage:
    - An allocator-instrumented lifecycle test repeatedly churns schemas, packets, routers, relays,
      queues, sides, and failed schema loads.
    - Every completed cycle must return live heap allocation counts and bytes to a stable warmed
      baseline, while transient heap use remains bounded.
    - Single-byte JSON reader coverage validates schema streaming below the 512-byte default buffer.
- Link-churn performance:
    - Router and relay side-table capacity is reused across removal/re-addition cycles and remains
      fully owned and reclaimable when the instance is dropped.

## Version 4.0.4 highlights

- CI compatibility:
    - Rust 1.98's new Clippy diagnostics are handled without disabling the repository's
      `-D warnings` policy.
    - Fixed-width decoding remains compatible with the locally supported Rust 1.96 toolchain.
- C schema views:
    - Endpoint and data-type info names/descriptions remain backed by registry storage after the C
      query returns, until the corresponding entry is removed or replaced.

## Version 4.0.3 highlights

- Bounded schema memory:
    - Runtime schema metadata and C/Python router and relay side names now have explicit ownership;
      removing or replacing them releases their strings and endpoint lists.
    - Host JSON files are decoded incrementally through a configurable 512-byte read buffer and
      rejected when their input or retained schema exceeds the configured budget. A failed load is
      rolled back atomically.
    - `no_std` builds generate static endpoint and data-type definitions at build time. The
      definitions remain in flash, require no JSON read buffer or startup parse, and omit
      documentation-only descriptions from embedded discovery snapshots.
- CI validation:
    - Ubuntu merge tests install the Tkinter system package required by the telemetry config editor
      tests.
    - Release publishing waits for the full test route and crate package dry-runs to pass.
- Release artifact cleanup:
    - `publish_crates.py` removes stale `sedsnet` wheels and source distributions before builds or
      uploads while preserving current-version and unrelated artifacts.
    - GitHub PyPI aggregation runs the same cleanup before trusted publishing.

## Version 4.0.2 highlights

- Release metadata:
    - `pyproject.toml` now uses maturin dynamic version metadata, so the Python package version is
      read from the root Cargo package version.
- Release automation:
    - `publish_crates.py` now distinguishes newly-published crates from already-existing crates.
    - Already-published macro crate versions skip the crates.io index wait path, avoiding release
      job failures when a retry sees `sedsnet_macros` already uploaded.
    - When `--ignore-publish-errors` is passed, crates.io index lag after a successful macro upload
      is reported as a warning instead of failing the release pipeline.
- Test coverage:
    - Added a combined multi-node memory exhaustion regression that gives each router a small
      runtime pool, injects large discovery topology updates, queues heavy telemetry RX/TX work, and
      asserts exported memory usage remains within the configured pool throughout the pressure run.

## Version 4.0.1 highlights

- Runtime configurability:
    - Device identity, compression threshold, static string/binary sizing, float string precision,
      handler retries, reliable retransmit timing, and reliable cache limits can be changed through
      Rust, C, and Python APIs after using a prebuilt package.
    - Router address assignment can be changed at runtime across bindings with dynamic, requested,
      and static address modes.
    - Build-time values are now documented as packaged defaults. `MAX_STACK_PAYLOAD` remains the
      compile-time inline payload capacity because it changes type layout.
- Binding and release polish:
    - The checked-in C ABI header and Python `.pyi` include the runtime memory, tuning, default
      device identifier, and router address APIs.
    - README and wiki usage pages were updated for the v4.0.1 release path.
- Memory-budget validation:
    - Added router and relay regression tests that use small runtime memory budgets, queue enough
      work to force eviction, and assert exported memory usage stays within the configured shared
      queue budget.

## Version 4.0.0 highlights

- Migration-safe wire contract:
    - In-flight packets can now carry a compact internal contract with inline payload shape and frozen destination sender hashes.
    - This keeps already-packed packets decodable and correctly targeted while runtime schema and topology changes are still propagating.
    - New packets immediately use the latest schema/topology view, while old packets continue under their original delivery/decode contract.
- Runtime-only schema:
    - User `DataEndpoint` and `DataType` entries are no longer generated at compile time.
    - `build.rs` no longer compiles application schema JSON into Rust enum variants or binding
      constants.
    - The crate can be built/published without a local application `telemetry_config.json`.
- Runtime schema APIs:
    - Rust now supports endpoint/type registration, lookup by ID, lookup by name, export, and
      removal.
    - `DataEndpoint::named("RADIO")` and `DataType::named("GPS_DATA")` provide readable runtime
      references for application code and tests.
    - C and Python expose matching register/info/info-by-name/remove APIs.
- JSON seeding:
    - Static JSON is optional runtime input, not compile-time codegen.
    - Host builds can seed via `SEDSNET_STATIC_SCHEMA_PATH`,
      `SEDSNET_STATIC_IPC_SCHEMA_PATH`, explicit path APIs, or explicit bytes APIs.
    - Embedded builds include `telemetry_config.json` bytes only when an application provides that
      file locally before building, then decode them through the same runtime parser.
    - The repo no longer carries a default user schema, but downstream applications can still add
      and package their own schema files intentionally.
- Network schema sync:
    - Discovery advertises the current endpoint/type schema.
    - Nodes merge compatible schemas and resolve ID/name conflicts deterministically.
    - Direct registration still rejects a data type name/ID that already exists with a different
      shape.
- P2P service ports:
    - Discovery carries compact node address and hostname advertisements.
    - Routers deconflict duplicate dynamic/requested/static addresses and duplicate hostnames after
      segmented networks reunite, notifying local code when local identity changes.
    - Applications can bind service ports and send opaque byte payloads by hostname or address,
      allowing protocols such as HTTP to ride over SEDSnet instead of IP.
    - Service ports also support lightweight stream sessions with connect/accept/data/close/reset
      events.
- Metadata and memory:
    - Endpoints and data types now carry human-readable descriptions.
    - Runtime JSON accepts both `description` and legacy `doc`.
    - Schema registry memory counts against the same shared router/relay queue budget as RX/TX
      queues, reliable state, dedupe caches, and discovery topology.
- Network variables:
    - Routers can cache the latest value packet for selected data types with local read/write
      permissions.
    - Applications use a setter and getter; stale or missing getters queue an internal refresh
      request without requiring a user endpoint.
    - Refreshes can be answered by any nearby router that has enabled or seen the variable, and
      update callbacks run when inbound updates change the local cache.
- E2E payload security:
    - Data types can declare `PreferOff`, `PreferOn`, or `RequireOn` cryptography policy.
    - Routers can run with cryptography `Disabled`, `RequiredOnly`, `Preferred`, or `ForceAll`.
    - Builds without `cryptography` reject required encrypted traffic instead of silently falling
      back to plaintext.
    - The `cryptography` provider chain supports C callbacks, Rust providers, and a registered software
      fallback key so host builds can wrap OS crypto and embedded builds can wrap hardware crypto or
      secure elements.
    - Compact managed credential helpers support master-root deployments without requiring users to
      manage full certificate files.
- Low-bandwidth routing and link behavior:
    - Once topology exists, unknown user-data routes are no longer blindly flooded across every
      eligible side; discovery/control traffic still propagates and explicit route policy can still
      select a side.
    - Recent slow link-probe or driver timing samples throttle built-in discovery output across
      constrained sides to minimal reachability pings between infrequent full refreshes. Time sync
      is throttled per measured slow egress, while fast sides keep the configured normal cadence.
    - Fixed-size packed sides can split and reassemble messages for CAN, I2C, and fixed-frame
      radio transports without changing the user API.
    - Link-probe sample APIs let measured bring-up or driver throughput seed adaptive route
      selection.
    - Runtime sender IDs and packed header templates reduce repeated header overhead after
      initial contact. Canonical packet frames now carry a compact source address instead of
      repeating sender hostnames; sender names are learned through discovery/config state.
- Runtime configuration:
    - Time-sync source/grandmaster role selection is runtime configuration, not a compile-time board
      role. Rust, C, and Python can configure consumer/source/auto behavior and update router time
      sync settings after construction.
    - Host/prebuilt defaults for device identity, compression threshold, static string/binary
      sizing, float string precision, handler retries, reliable retransmit timing, and reliable
      cache limits are runtime configurable across Rust, C, and Python.
    - Router hostname/address assignment is runtime configurable across bindings, including
      dynamic, requested, and static address modes.
    - Router and relay memory limits are runtime constructor options across Rust, C, and Python, so
      prebuilt Python wheels are no longer locked to the packaged queue-budget defaults.
- Topology and diagnostics:
    - Topology exports now include named endpoint fields, side names, filtered SEDSnet control
      endpoints, and a top-level `links` list for graph rendering.
    - Routers and relays can announce `SEDSNET_DISCOVERY_LEAVE` during planned shutdown so peers
      prune topology and client stats immediately.
    - Routers and relays expose memory-layout snapshots and per-client stats. Client packet/byte
      counters are aggregated from the side(s) currently reaching that sender.
- C/C++ and wrapper integration:
    - The checked-in C header is static for the runtime-schema ABI.
    - Optional C and C++ convenience wrappers can be selected from CMake without requiring users of
      the raw ABI to include wrapper files.
    - Global router/relay wrapper helpers cover the common embedded case where application code
      should not carry router handles everywhere.
    - C/Python/C++ surfaces include network-variable update callbacks, leave announcements,
      memory-layout exports, and per-client stats exports.
- Test and release tooling:
    - `./build.py test` auto-detects `cargo-nextest` when installed, falls back to Cargo's built-in
      test runner when it is not, and keeps doctests covered.
    - `publish_crates.py` can dry-run or publish the ordered `sedsnet_macros`/`SEDSnet` crates,
      build Python wheels and sdists, and build Linux/macOS/Windows wheels through Docker or local
      macOS tooling.
    - PyPI uploads use Twine instead of maturin's deprecated upload/publish commands. The helper
      supports validated ignored local credentials, skip-existing uploads, and the same upload path
      in CI and local release runs.
    - GitHub and GitLab tag release workflows build crates, wheels, and sdists. GitLab uses Docker
      for Linux, Windows, and macOS cross-wheel jobs so Linux-only self-hosted runners can produce
      the release artifacts.
    - Package metadata was expanded for crates.io and PyPI, including README-backed long
      descriptions, keywords, project URLs, license metadata, and release checklist guidance.
    - Criterion benchmark smoke runs still execute, but use a dedicated `sedsnet_smoke`
      baseline, longer timing, disabled plots, and a wider smoke noise threshold.
- Tests and examples:
    - Rust tests and benches now use readable string-backed lookups instead of raw legacy IDs.
    - Added regression coverage for schema sync, conflict resolution, budget accounting, string
      lookup, metadata, removal, network variables, crypto credentials/providers, topology graph
      exports, leave pruning, client stats, memory layout, link probing, fixed-size splitting, and
      nextest-aware test execution.

## Version 3.12.0 highlights

- Shared queue budgeting:
    - Router and relay internals now share one dynamic `MAX_QUEUE_BUDGET` instead of using
      isolated caps for each internal queue.
    - RX queues, TX queues, recent packet IDs, reliable replay/out-of-order buffers, and discovery
      topology state all count against the same budget.
    - Recent packet ID caches now preallocate their final storage and reserve their byte cost from
      the shared budget immediately.
    - Discovery topology state is now bounded by that budget, with warnings emitted in `std` builds
      when topology entries must be evicted because the queue budget is exhausted.
- Reliable recovery traffic reduction:
    - Ordered reliable RX now partial-ACKs out-of-order packets.
    - A partial ACK suppresses timeout retransmission for that packet, while still allowing an
      explicit packet request to retransmit it later if needed.
    - Buffered packets after a missing sequence are released immediately when the gap is filled.
- Runtime robustness:
    - Router and relay side-TX contention is now handled as transient backpressure by requeueing
      pending work for retry instead of returning an intermittent handler failure.
- Regression coverage:
    - Added tests for shared queue-budget accounting, discovery topology budget pressure, partial
      ACK behavior, side-TX busy retry handling, and the threaded system flow that previously
      failed intermittently.

## Version 3.11.1 highlights

- Discovery topology fidelity:
    - Added built-in `DISCOVERY_TOPOLOGY` advertisements so routers and relays can propagate
      router identity, endpoint ownership, time-sync source ownership, and inter-router
      connections.
    - Discovery no longer loses router-level attribution after one hop by collapsing everything
      into only side-level endpoint sets.
- Topology export parity:
    - `export_topology()` now includes a top-level `routers` graph plus per-side announcer detail.
    - Python now exposes `Router.export_topology()` and `Relay.export_topology()` directly.
    - C now exposes `seds_router_export_topology[_len]` and
      `seds_relay_export_topology[_len]`, returning JSON snapshots.
- Documentation refresh:
    - Updated the README plus Rust, Python, C/C++, router-detail, and time-sync docs to describe
      the richer exported topology model.

## Version 3.11.0 highlights

- Router model cleanup:
    - Removed `RouterMode` from the active router API and forwarding logic.
    - Routers now use the same runtime route-rule model as relays.
    - With no explicit route rules, routers default to a full forwarding mesh.
- Discovery and path selection:
    - Discovery-driven multi-path routing now defaults to adaptive load balancing for normal
      traffic.
    - Reliable traffic still fans out across all discovered candidates so a single weak path does
      not suppress successful remote delivery.
- End-to-end reliability:
    - Reliable delivery is now end-to-end verified instead of stopping at per-link ACKs.
    - Destination routers emit directed end-to-end acknowledgements after local delivery.
    - Source routers keep reliable packets in flight until every currently discovered holder has
      acknowledged.
    - Routers and relays learn reliable return paths from ingress traffic and route those ACKs only
      where needed instead of flooding unrelated sides.
    - Retries are narrowed to only the holders that are still outstanding instead of replaying to
      holders that already acknowledged.
    - If discovery ages out a holder, that holder is removed from the in-flight obligation set so
      the transaction completes instead of replaying forever toward a disappeared board.
    - Relay-side learned holder-ACK state is also pruned against discovery expiry so stale
      confirmations do not linger after topology changes.
    - This still uses the non-blocking reliable send path introduced in `3.10.0`; waiting for
      end-to-end ACKs does not stall newer reliable packets on that side/type lane.
- Test and docs coverage:
    - Added regression coverage for the new routing defaults, sink-style route disabling, adaptive
      discovery balancing, and end-to-end reliable acknowledgement loss/retry behavior, including a
      multi-holder system test plus holder-expiry cleanup unit coverage for both routers and relays.
    - Added dedicated testing documentation covering unit tests, Rust system tests, C system
      tests, and local coverage reporting with `cargo llvm-cov`.

## Version 3.10.0 highlights

- Reliable delivery in both `Router` and `Relay` now uses built-in internal
  `RELIABLE_ACK` and `RELIABLE_PACKET_REQUEST` packet types instead of wire-only ACK-only frames.
- Reliable senders no longer stall a side/type stream on one inflight packet. New reliable packets
  can keep flowing while ordered gaps are requested and retransmitted.
- Ordered reliable RX now buffers out-of-order frames, requests the exact missing sequence, and
  releases buffered packets once the gap is filled.
- Retransmits are requeued with elevated priority rather than monopolizing the stream, improving
  mixed-traffic behavior and multi-board fanout recovery.
- Added router, relay, and system-style regression coverage for non-blocking reliable send and the
  new internal reliable control flow.

## Version 3.9.1 highlights

- Router-internal control endpoints:
    - Reserved `DISCOVERY` and `TIME_SYNC` for built-in router control traffic.
    - `RouterConfig`, `EndpointHandler`, and `seds_router_new(...)` now reject attempts to
      register user handlers on those endpoints.
- Queue maintenance reliability:
    - Nonzero `process_all_queues_with_timeout(...)` budgets are now split between TX and RX so
      slow TX work cannot starve queued RX discovery processing.
    - Zero-timeout queue processing still drains both queues completely.
- Discovery regression coverage:
    - Added tests proving queued discovery updates the exported route table, queued time-sync
      discovery sources are learned correctly, and reserved-endpoint registration is rejected in
      both Rust and the C ABI.
- Documentation refresh:
    - Updated Rust and C/C++ usage docs to state that discovery and time sync are router-owned
      internals rather than user-registerable endpoints.
- Full
  changelog: [v3.9.0...v3.9.1](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.9.0...v3.9.1)

## Version 3.9.0 highlights

- Manual typed-link routing:
    - Added `set_typed_route(...)` / `clear_typed_route(...)` for both routers and relays.
    - Typed route rules let one `DataType` use one or many explicitly selected sides for a given
      local-TX or ingress-side source.
    - This supports dedicated links for commands, aborts, or other special traffic classes
      without rebuilding the router or relay.
- Routing precedence and compatibility:
    - Typed route rules act as allowlists layered on top of the existing side-level route policy,
      ingress/egress policy, and discovery/path-selection logic.
    - Existing routing behavior is unchanged for traffic that does not have a typed route rule.
- ABI and binding parity:
    - Added matching Rust, C ABI, and Python APIs for typed routing on both `Router` and `Relay`.
- Regression coverage and docs:
    - Added Rust and C ABI tests for typed-route selection, multi-side fanout, fallback after
      clearing typed rules, and precedence against base route disables.
    - Updated Rust, Python, C/C++, and technical router documentation to describe typed-route
      behavior and precedence.
- Full
  changelog: [v3.8.0...v3.9.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.8.0...v3.9.0)

## Version 3.8.0 highlights

- Multi-path traffic steering:
    - Added `RouteSelectionMode` with `Fanout`, `Weighted`, and `Failover` modes for both routers
      and relays.
    - Added runtime per-route weights and priorities so traffic can be split unevenly or pinned to
      a preferred primary path with ordered backups.
    - Discovery reachability now acts as the liveness signal for failover, so expired paths stop
      receiving traffic automatically.
- ABI and binding parity:
    - Added matching Rust, C ABI, and Python controls for source route mode, route weight, and
      route priority configuration.
- Regression coverage:
    - Added router and relay tests for weighted split and failover behavior, plus C ABI coverage
      for weighted local routing.
- Full
  changelog: [v3.7.0...v3.8.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.7.0...v3.8.0)

## Version 3.7.0 highlights

- Runtime router and relay routing tables:
    - `Relay` now supports `remove_side(...)` too, so router and relay side lifecycle controls
      match across Rust, C ABI, and Python.
    - Added per-side ingress and egress controls so routers and relays can accept traffic from
      many links while transmitting only on the links you allow.
    - Added runtime route overrides for both local TX (`None` / `-1`) and side-to-side relay
      paths, enabling asymmetric policies like `A -> B` but not `B -> A`.
- Default behavior stays familiar:
    - `RouterMode::Relay` still seeds a full mesh between sides by default.
    - `RouterMode::Sink` still disables side-to-side forwarding by default, but routing can now be
      enabled selectively at runtime without rebuilding the router.
- Topology and ABI updates:
    - Discovery announcements now follow the active egress and local-route policy for both routers
      and relays.
    - Added matching Rust, C ABI, and Python APIs for runtime side policy and routing changes.
- Regression coverage:
    - Added tests for asymmetric router and relay paths, ingress-disabled sides, and C ABI
      local-route overrides.
- Full
  changelog: [v3.6.0...v3.7.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.6.0...v3.7.0)

## Version 3.6.0 highlights

- Router side lifecycle management:
    - Added `remove_side(...)` for routers in Rust, C, and Python so TCP-style peer-per-side
      topologies can drop disconnected peers without rebuilding the router.
    - Removed sides keep existing side IDs stable for the rest of the router and are no longer
      eligible for transmit, ingress, reliable state, or topology export.
- Discovery convergence after topology changes:
    - Router side add/remove continues to trigger the adaptive discovery fast path, and removal now
      also clears learned reachability for that side before announcing the remaining topology.
    - Discovery exports and announces now omit removed sides while continuing to advertise the
      local plus still-reachable endpoint set on the surviving links.
- Regression coverage:
    - Added Rust tests for router side removal, discovery topology shrinkage, and invalid ingress
      rejection for removed side IDs.
    - Added C ABI coverage for removing a router side and verifying discovery only transmits on
      the remaining side.
- Full
  changelog: [v3.5.2...v3.6.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.5.2...v3.6.0)

## Version 3.5.2 highlights

- Time sync failover recovery:
    - Fixed router-managed time sync so a consumer drops stale pending requests when the selected
      remote source times out or leadership changes.
    - Consumers now re-issue `TIME_SYNC_REQUEST` traffic toward the newly elected replacement
      source instead of remaining stuck on holdover until restart.
    - Added Rust system-test coverage for the disconnect/reconnect failover path where a
      replacement source must be requested and accepted after timeout-driven re-election.
- Full
  changelog: [v3.5.1...v3.5.2](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.5.1...v3.5.2)

## Version 3.5.1 highlights

- Main-loop maintenance API cleanup:
    - Added `Router::periodic(timeout_ms)` and `Router::periodic_no_timesync(timeout_ms)` so
      applications can drive discovery, optional time sync, and queue draining through one call.
    - Added `Relay::periodic(timeout_ms)` so relays can drive discovery plus queue draining through
      one call as well.
    - Added matching C ABI and Python binding entry points for the new periodic helpers.
- Documentation refresh:
    - Updated Rust, Python, C/C++, and time-sync usage docs to recommend the periodic helpers for
      normal application loops.
    - Kept the lower-level `poll_timesync()` and `poll_discovery()` APIs documented for advanced
      callers that want explicit control over maintenance phases.
- Full
  changelog: [v3.5.0...v3.5.1](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.5.0...v3.5.1)

## Version 3.4.2 highlights

- Time sync election and continuity:
    - `Source` routers now participate in producer election instead of always acting as masters.
    - Routers keep per-remote-source time state instead of collapsing all remotes into one shared
      internal source slot.
    - Non-winning producers now follow the elected leader rather than continuing to serve
      independently.
    - Failover now uses monotonic holdover plus slew so network time does not jump backward during
      source changes.
- Tie breaking and consumer promotion:
    - Same-priority producers now resolve leadership by selecting one winner and advertising a
      temporary boosted priority while the standby producers keep their configured priorities.
    - Consumers with a non-uptime-based clock can optionally self-promote when no producers remain,
      allowing the network to stay aligned during complete producer loss.
- Docs and tooling updates:
    - Added C ABI discovery maintenance hooks so C callers can force a discovery announce or poll
      for due discovery traffic on both routers and relays.
    - Added Rust system-test coverage for election, priority ties, consumer promotion, and failover
      monotonicity.
    - Wiki source links now default to GitHub in-repo, while the wiki sync script rewrites them to
      the target GitLab repo path when publishing to GitLab.
- Full
  changelog: [v3.4.1...v3.4.2](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.4.1...v3.4.2)

## Version 3.4.1 highlights

- Discovery and time sync routing integration:
    - Added built-in `DISCOVERY_TIMESYNC_SOURCES` advertisements so routers and relays can learn
      concrete reachable time source sender IDs instead of only generic `TIME_SYNC` endpoint
      reachability.
    - `TIME_SYNC` requests now prefer exact discovered source paths when the current selected
      source is known through discovery.
    - `export_topology()` now includes advertised and reachable time source IDs alongside endpoint
      reachability.
- Time sync failover and traffic reduction:
    - `TimeSyncTracker` now keeps the active source set and can fail over immediately to a
      same-priority or lower-priority standby source that is still active.
    - Source-generated `TIME_SYNC_RESPONSE` traffic now returns to the requesting ingress side
      instead of being broadcast to every side.
    - Fixed an internal request-serving deadlock by avoiding timesync mutex re-entry while
      sampling source-side timestamps.
    - Full
      changelog: [v3.4.0...v3.4.1](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.4.0...v3.4.1)

## Version 3.4.0 highlights

- Router-managed time sync and network clock:
    - Time sync is now handled internally by the router instead of through normal local `TIME_SYNC`
      endpoint handlers.
    - Routers maintain an internal non-monotonic network clock separate from their monotonic timing
      source.
    - Packet timestamps now prefer the internal network clock when one is available.
- Partial time-source merging and master clock injection:
    - The internal network clock can merge partial sources, such as date from one source and
      time-of-day or subsecond precision from another.
    - Added master/local time setter APIs for complete or partial network time, including
      date-only, hour/minute, hour/minute/second, millisecond, and nanosecond variants.
    - Local time setters are anchored at commit time so short context switches during updates do
      not leave complete absolute times stale.
- Constructor and FFI clock model updates:
    - On `std` builds, `Router::new(...)` now uses an internal monotonic clock by default.
    - Added `Router::new_with_clock(...)` for tests, simulation, and `no_std` / embedded clock
      injection.
    - C and Python router constructors now treat the monotonic clock callback as optional on
      `std` builds and fall back to the internal router clock when it is omitted.
- C system-test and harness improvements:
    - Fixed a relay timing issue in the C system-test path that could cause shutdown to stall.
    - Updated C time-sync tests to follow the internal router-managed time-sync model.
    - Added bounded timeout handling in the Rust C-test harness so future regressions fail fast
      instead of hanging indefinitely.
- Documentation refresh:
    - Updated Rust, C, and Python usage docs to reflect the new router constructor model.
    - Expanded time-sync documentation to cover the internal network clock, merged partial
      sources, current network time accessors, and master-side setter APIs.
- Full
  changelog: [v3.3.0...v3.4.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.3.0...v3.4.0)

## Version 3.3.0 highlights

- Discovery/routing control plane:
    - Added built-in discovery advertisements for routers and relays under the `discovery` feature.
    - Routers and relays now learn endpoint reachability, export topology snapshots, and use adaptive announce
      intervals that speed up after topology changes and back off when stable.
    - Selective forwarding now uses discovered reachability first and falls back to ordinary flooding when routes are
      unknown.
- Reliability and forwarding integration:
    - Reliable packets are now fanned out to all discovered candidate sides instead of relying only on blind flooding.
    - Added additional routing tests to ensure discovery does not cause link-local traffic to leak onto normal network
      sides.
- Link-local/software-bus IPC support:
    - Added link-local-only endpoint support for software-bus / IPC traffic.
    - Discovery advertisements are filtered per-side so IPC endpoints are not exposed on non-link-local links.
    - Routers and relays now enforce link-local routing boundaries even when discovery data is overly broad.
- Split schema support for per-board IPC:
    - Added `SEDSNET_IPC_SCHEMA_PATH` for board-local IPC overlays that merge with the shared base schema.
    - IPC overlay endpoints are treated as link-local automatically; base-schema endpoints are treated as non-link-local
      automatically.
    - Added proc-macro/build-script tests for overlay merging, collision rejection, and link-local normalization.
- Telemetry config editor updates:
    - The GUI editor can now open, edit, and save the base schema and IPC overlay as separate files.
    - IPC overlay paths can live outside the repository and be supplied by environment-driven build systems such as
      CMake or `.cargo/config.toml`.
    - Link-local scope is now derived from which file is being edited rather than being a user-editable checkbox.
- Full
  changelog: [v3.2.3...v3.3.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.2.3...v3.3.0)

## Version 3.2.3 highlights

- Compression backend consolidation:
    - Switched to a single backend (`zstd-safe`) for sender/payload compression.
    - Removed compression-level configuration knobs from build/docs/examples.
    - Kept bounded compression behavior and added constrained-memory regression tests.
- Router/FFI queueing and re-entrancy hardening:
    - RX queue paths and lock behavior were tightened to avoid deadlocks under RTOS-like concurrency.
    - Added tests for handler re-entry into router APIs and mixed ingress/processing concurrency.
- Time sync validation expansion:
    - Added C system tests for multi-node time sync and board-topology scenarios (grandmaster + consumers).
    - Added failover coverage where backup sources are selected after source timeout.
- C/C++ integration updates:
    - Expanded C header template function descriptions.
    - macOS C system-test builds now align deployment target settings with Rust staticlib builds to avoid linker
      mismatch warnings.
- Full
  changelog: [v3.2.2...v3.2.3](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.2.2...v3.2.3)

## Version 3.2.2 highlights

- Script reliability and UX improvements: better error handling with actionable failure hints across update/build/docs
  helper scripts.
- Formatting cleanup across scripts and docs for more consistent output.
- Additional wiki documentation updates and wording cleanup.
- Full
  changelog: [v3.2.1...v3.2.2](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.2.1...v3.2.2)

## Version 3.2.1 highlights

- Wiki overhaul: broad documentation refresh, structure cleanup, and improved navigation/discoverability.
- GUI updates to the telemetry config editor.
- Full
  changelog: [v3.2.0...v3.2.1](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.2.0...v3.2.1)

## Version 3.2.0 highlights

- Time Sync feature: built-in `TIME_SYNC` endpoint and `TIME_SYNC_*` packet types (enabled via `timesync` feature).
- New Time Sync helpers and improved failover handling in `TimeSyncTracker`.
- New Rust, C, and Python time sync examples plus additional Rust examples for relay, reliability, timeouts, and
  multi-node simulation.
- RTOS time sync example code for FreeRTOS and ThreadX.
- Updated wiki docs to surface new examples and feature behavior.
- Full
  changelog: [v3.1.0...v3.2.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.1.0...v3.2.0)

What's included:

- Feature: `timesync` adds `TIME_SYNC` endpoint and `TIME_SYNC_ANNOUNCE/REQUEST/RESPONSE` types (built-in like
  `TelemetryError`).
- Examples:
  rust-example-code/timesync_example.rs ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/rust-example-code/timesync_example.rs)),
  rust-example-code/relay_example.rs ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/rust-example-code/relay_example.rs)),
  rust-example-code/reliable_example.rs ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/rust-example-code/reliable_example.rs)),
  rust-example-code/queue_timeout_example.rs ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/rust-example-code/queue_timeout_example.rs)),
  rust-example-code/multinode_sim_example.rs ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/rust-example-code/multinode_sim_example.rs)),
  c-example-code/src/timesync_example.c ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/c-example-code/src/timesync_example.c)),
  python-example/timesync_example.py ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/python-example/timesync_example.py)),
  rtos-example-code/freertos_timesync.c ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/rtos-example-code/freertos_timesync.c)),
  rtos-example-code/threadx_timesync.c ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/rtos-example-code/threadx_timesync.c)).
- C system test and examples demonstrate Time Sync announce/request/response flows.
- Python example handles Time Sync without re-entering the router from handlers.

## Version 3.1.0 highlights

- CRC support for packets to ensure validity; in reliable mode, CRC failures trigger retransmits.
- Fixes to the config editor GUI.
- Full
  changelog: [v3.0.0...v3.1.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v3.0.0...v3.1.0)

## Version 3.0.0 highlights

- Router side tracking is internal. Most applications should call the plain RX APIs (`rx_packed` / `rx`) and only
  use side-aware variants when explicitly overriding ingress (custom relays, multi-link bridges, etc.).
- TCP-like reliability is now available for schema types marked `reliable` / `reliable_mode`, with ACKs, retransmits,
  and optional ordering. Enable per side and disable when the transport is already reliable.
- Full
  changelog: [v2.4.0...v3.0.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v2.4.0...v3.0.0)

## Version 2.4.0 highlights

- Moved config to environment + JSON schema used at compile time.
- Added a simple GUI tool for building the config.
- Full
  changelog: [v2.3.2...v2.4.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v2.3.2...v2.4.0)

## Version 2.3.2 highlights

- Added a new unsafe API for creating link IDs.
- Fixed existing bugs.
- Full
  changelog: [v2.3.1...v2.3.2](https://github.com/Rylan-Meilutis/sedsnet/compare/v2.3.1...v2.3.2)

## Version 2.3.1 highlights

- Simplified config format is now live and in production.
- Full
  changelog: [v2.2.3...v2.3.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v2.2.3...v2.3.0)

## Version 2.2.3 highlights

- Build script fixes and more repo details.
- Final fix for bounded ring buffers used in routers and relays.
- Full
  changelog: [v2.2.1...v2.2.3](https://github.com/Rylan-Meilutis/sedsnet/compare/v2.2.1...v2.2.3)

## Version 2.2.1 highlights

- Link-aware router for relay mode, reducing reliance on dedupe to prevent loops.
- Full
  changelog: [v2.2.0...v2.2.1](https://github.com/Rylan-Meilutis/sedsnet/compare/v2.2.0...v2.2.1)

## Version 2.1.0 highlights

- Improved relay handling with side-aware routing and transmit callbacks.
- Added a new full system test.
- Full
  changelog: [v2.0.0...v2.1.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v2.0.0...v2.1.0)

## Version 2.0.0 highlights

- Added `RouterMode` (Relay vs Sink) behavior.
- Fixed a bug where packet hashes were not saved, causing double processing.
- Full
  changelog: [v1.5.2...v2.0.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v1.5.2...v2.0.0)

## Version 1.5.2 highlights

- Added max queue size controls plus ring buffer behavior to prevent unbounded growth and heap overruns.
- Full
  changelog: [v1.5.1...v1.5.2](https://github.com/Rylan-Meilutis/sedsnet/compare/v1.5.1...v1.5.2)

## Version 1.5.1 highlights

- Reduced memory usage for stack-stored packet payloads and overall memory footprint.
- Full
  changelog: [v1.5.0...v1.5.1](https://github.com/Rylan-Meilutis/sedsnet/compare/v1.5.0...v1.5.1)

## Version 1.5.0 highlights

- Added payload and sender string compression with configurable thresholds.
- Full
  changelog: [v1.4.0...v1.5.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v1.4.0...v1.5.0)

## Version 1.4.0 highlights

- Added packet dedupe prevention.
- Improved README and added scripts for submodule usage and compile-time sender string setting.
- Full
  changelog: [v1.2.0...v1.4.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v1.2.0...v1.4.0)

## Version 1.2.0 highlights

- Added relay support for transporting packets across protocols (e.g., CAN to UART).
- Full
  changelog: [v1.1.1...v1.2.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v1.1.1...v1.2.0)

## Version 1.1.1 highlights

- Fixed broadcast behavior when all consumers have handlers or endpoints.
- Added support for packets containing no data.
- Full
  changelog: [v1.1.0...v1.1.1](https://github.com/Rylan-Meilutis/sedsnet/compare/v1.1.0...v1.1.1)

## Version 1.0.6 highlights

- Renamed hex data type to binary data.
- Fixed C API handling for 128-bit integers.

## Version 1.0.5 highlights

- Improved build script and update subtree script.
- Updated documentation.

## Version 1.0.1 highlights

- Performance optimizations and documentation improvements.
- Added error logging in no_std builds (requires external function hook).

## Version 1.0.0 highlights

- First stable release with routing, packet packing, and packet creation across C, Rust, and Python.
- Marked API as stable.
