# SEDSnet

A Rust networking stack with compact packets, runtime schema, discovery, routing, reliability,
managed state sync, P2P service ports/streams, optional E2E payload cryptography, and C/Python
bindings for distributed embedded and host systems.

Crate API docs are published on [docs.rs](https://docs.rs/SEDSnet). The implementation-level wiki,
including wire/discovery formats and binding guides, is mirrored in
[docs/wiki](./docs/wiki/Home.md) and on the project wiki.

---

## Authors

- [@Rylan-Meilutis](https://github.com/rylan-meilutis) (Original Author, Maintainer, and co-creator of the protocol)
- [@origami-yoda](https://github.com/origami-yoda) (Co-creator of the V1 protocol and co-author of the original C++
  implementation)

---

## About

This library started out as a Rust rewrite of an earlier C++ telemetry implementation.

After the initial rewrite, many improvements were made to the rust implementation including better safety, easier
extension, and improved performance.
This caused the C++ implementation to be rewritten to keep feature parity with the rust version.
After about of month of this, we decided that we were no longer going to use the C++ version, and thus the project was
archived and is no longer being maintained.
With the Rust version being the sole implementation, we have continued to improve it and add new features like python
bindings, packet compression, and compact headers, header templates and bundles to further reduce packet size.
This library is now being used in multiple projects including embedded code on the rocket and on the rust based ground
station. SEDSnet is now capable of acting as a new network, passing telemetry data to endpoints across hardware
and software networks (uart, can ethernet, etc.) and across differing platforms and protocols (tcp, udp, etc.).

---

## Overview

This library provides a safe and efficient way to handle telemetry data including serializing, routing, and converting
into strings for logging. The purpose of this library is to provide an easy and consistent way to create and transport
any data to any destination without needing to implement the core routing on every platform, the library handles the
creation and routing of the data while allowing for easy extension to support new data types and destinations. The user
of the library is responsible for implementing 2 core functions and one function per local data endpoint.
The core functions are as follows:

- A function to send raw bytes to the all other nodes (e.g. UART, SPI, I2C, CAN, etc.)
- A function to receive raw bytes from all other nodes and passes the packet to the router
  (e.g. UART, SPI, I2C, CAN, etc.)
- A function to handle local data endpoints (e.g. logging to console, writing to file, sending over radio, etc.)
  (Note: each local endpoint needs its own function)

SEDSnet also provides helpers to convert the telemetry data into strings for logging purposes.
The library also handles packing telemetry packets to wire frames and unpacking received frames.

SEDSnet is platform-agnostic and can be used on any platform that supports Rust. The library is primarily designed
to be used in embedded systems and used by a C program, but can also be used in desktop applications and other rust
codebases.

SEDSnet provides Python bindings for Python 3.9 and newer through PyO3. Install maturin to build the package. Wheels use the Python 3.9 stable ABI (`cp39-abi3`), retaining Python 3.9 and 3.10 compatibility while dropping Python 3.8.

The Rust API, the C ABI (`C-Headers/sedsnet.h`) and the Python module expose the same features,
including end-to-end encryption keys: Python registers, rotates and removes keys with
`crypto_register_software_key(key_id, key_bytes)`, `crypto_remove_software_key(key_id)` and
`crypto_clear_software_keys()` (or plugs in its own `crypto_register_provider(seal, open)`), with
the same limits and errors as `sedsnet::crypto` and `seds_crypto_*`. Shared wire vectors in
`tests/fixtures/cross_binding_vectors.txt` prove that sealed and plain frames, discovery
announcements and relayed traffic produced by any binding are byte-identical and decode in the
others. The full name-by-name matrix is in [docs/binding-parity.md](docs/binding-parity.md); see
`python-example/e2e_keys_example.py` for a Python key walk-through.

Packet FEC (SEDSnet 9.0, features `fec` / `fec-xor`): a side can follow every block of `k`
frames it sends with `r` repair frames, so a receiver rebuilds up to `r` lost frames per block
without a retransmission. It is a systematic Cauchy Reed-Solomon erasure code across frames (XOR
for one repair), hop by hop, outside compression, chunking, bundles and sealing; protected frames
are unchanged and never delayed. Clean links (CAN, wired UART, TCP) default to no repairs; the
radio default `FecParams::RADIO` is `k = 2, r = 1`, flushed within 400 ms and adapted to the
measured loss. See [docs/wiki/Packet-FEC.md](docs/wiki/Packet-FEC.md) for usage, defaults, the
wire format and the loss simulation.

Routers and relays always exchange built-in discovery packets, learn which
endpoints are reachable through which sides, adapt the announce rate as the topology changes, and export a live topology
snapshot for inspection. When `timesync` is also enabled, discovery can advertise concrete time source sender IDs so
`SEDSNET_TIME_SYNC` requests prefer exact source paths instead of generic endpoint flooding. Once discovery topology exists,
unknown user-data routes are not blindly flooded across low-bandwidth links; discovery/control traffic still propagates,
and explicit route policy can intentionally select a side. `SEDSNET_DISCOVERY` and `SEDSNET_TIME_SYNC` are reserved internal router
endpoints: applications can use the discovery and time-sync APIs, but must not register local endpoint handlers for
those endpoints or try to override their built-in handling.

Discovery and time-sync maintenance also throttle themselves across measured slow links. Link-probe
or driver timing samples mark constrained sides, after which routers and relays send mostly minimal
reachability pings across those sides and reserve full schema/topology/time-source refreshes for a
much slower cadence. Router-managed time sync keeps its normal cadence on fast sides while each
measured slow side independently receives sparse time-sync traffic, keeping asymmetric or
time-sliced radio links available for user payloads. A learned topology change schedules an
immediate split-horizon address update plus a topology delta containing only added, changed, and
removed nodes. The idempotent delta is repeated three times with discovery backoff so one lost
control frame does not delay convergence. Full topology snapshots remain on the slow repair
cadence or are sent in response to an explicit bootstrap/recovery request.
The same topology-change event resets compact-header dictionaries, so the first data frame after a
peer joins or restarts is self-describing instead of depending on a template that peer may have missed.
Registering or removing a network variable schedules the same immediate compact address update, so
ownership converges without restarting discovery or waiting for the repair interval.

Detailed topology advertisements also honor typed route policy before the graph is cloned or
encoded. A bridge can disable `SEDSNET_DISCOVERY_TOPOLOGY` on a constrained side while continuing
to send the smaller address/reachability advertisements required for hierarchical routing.

Discovery also assigns and advertises compact node addresses and hostnames for point-to-point
service traffic. A router can bind a SEDSnet service port and receive opaque byte payloads targeted
by hostname or address, or open a P2P stream with connect/accept/data/close events. Protocols such
as HTTP can be carried over SEDSnet links without IP being the underlying transport. Broadcast
endpoint delivery remains available for telemetry data types; P2P service frames use discovery
identity and ports for board-to-board traffic.

`Router::resolve_address` accepts both an assigned discovery address and the deterministic compact
wire address derived from a discovered hostname. Applications can therefore attribute compact
telemetry senders to their board identity without requiring repeated hostnames in every frame.

Queue memory is bounded per router/relay instance. Packaged values such as `MAX_QUEUE_BUDGET`
provide defaults, and Rust, C, and Python constructors can override the active budget at runtime.
Router and relay internals share that budget dynamically across RX work, TX work, reliable
replay/out-of-order buffers, incomplete transport transfers across all links, recent packet ID
tracking, and learned discovery topology state. The
recent packet ID cache preallocates its final storage because it is expected to fill during normal
operation, so its reserved bytes come out of the shared budget immediately. If one active queue area
is idle, another can use more of the remaining budget. Under pressure, reclaimable queued
packets yield before admitting new work. Learned routes remain intact. Unrelated incomplete transfers may be reclaimed
so bounded active work can finish; transfers that cannot fit are refused. Temporary receive pressure returns the retryable
`Io("memory pressure")` error and preserves already accepted fragments, so the sender
can resume at the refused fragment after protected queues drain. Per-link retained-byte
counters update incrementally; expiry reuses ordinary map removal without extra
allocations or a second retention iterator.

Experimental, opt-in [compact packet storage](docs/compact-packet-store.md) gives queued
payloads and raw frames a private handle-managed arena. Unpinned small buffers
can move; larger buffers and active views remain stable. Indexed Zstd buffers
support bounded field reads without retaining a full decompressed copy. Both
features are opt-in and leave ThreadX scheduling and allocation unchanged.

Embedded applications can additionally register `memory_admission::set_probe` (C:
`seds_set_memory_admission_probe`) to reject incoming packed work and large schema
operations before transient allocations. The allocation-free callback receives estimated
additional bytes and the largest required contiguous block; inspect both total headroom
and fragmentation, reserving space for dispatch and ACKs. Refusal returns `Io("memory pressure")`
(`SEDS_IO`) and increments `seds_memory_admission_rejected`. Memory-pressure refusals from
background maintenance do not prevent queue dispatch. Continue servicing TX under overload;
do not turn each refusal into a newly allocated log packet. Routers can call
`dispatch_tx_queue_with_timeout` (C: `seds_router_dispatch_tx_queue_with_timeout`)
between ingress bursts without creating new periodic announcements; continue calling
normal queue/periodic maintenance regularly. NULL/`None` disables the probe.
This admission estimate supplements queue bounds; it cannot guarantee arbitrary user callbacks
or concurrent allocations will never exhaust the allocator.

The test route includes an allocator-instrumented lifecycle regression that repeatedly creates,
fills, clears, and drops routers, relays, runtime schemas, and packets. Each cycle must return live
allocation counts and bytes to the warmed baseline. A separate hosted `no_std` regression verifies
that embedded routers merge remote definitions into a bounded RAM overlay without duplicating their
compiled flash schema. Link side-table capacity is reused during remove/add churn and released when the
owning router or relay is dropped.

Reliable delivery uses internal ACK/request control packets. Ordered reliable receivers buffer out-of-order packets,
partial-ACK packets that arrived after a gap, request the missing sequence, and then release the buffered run as soon as
the gap is filled. A partial ACK suppresses timeout retransmission for that exact packet, but an explicit packet request
can still retransmit it later.

For discovery-contracted `ReliableMode::Ordered` traffic, the originating Router
also gates transmission by **end-to-end** acknowledgements. Only one message of
each ordered data type is in flight from that router; later messages of that
type wait until all contracted recipients acknowledge the predecessor. This
works across shared CAN with hop reliability disabled and across Router/Relay
bridges, without changing the wire format or the Rust/C/Python API. Unordered
types and other data types are not held behind that stream. This is asynchronous
stop-and-wait, so an ordered stream's throughput is limited by its slowest
recipient's round-trip time; use unordered telemetry where transition order is
not required.

Waiting messages use the existing bounded end-to-end pending window. A full
window returns an error instead of evicting unacknowledged data. Retry exhaustion
fails the ordered stream's queued tail and returns an error from queue/periodic
processing, rather than releasing later transitions past the unconfirmed gap.
A segment proxy (a bridge that acknowledged the publisher when it accepted the
frame for owners behind it) cannot hand that error back, so there the gap is
kept per owner: the owners that missed the exhausted frame are retired from the
queued frames of that stream, which continue in order to the owners that
confirmed it.
Topology disappearance is not treated as an ACK. Pending traffic is in RAM and
does not survive source restart; this is not a durable transaction protocol or
a guarantee of physical actuator completion. Applications must still report
actual actuator state. All participating intermediaries need the retry-forwarding
fix for recovery from a lost final ACK.

Routers can also cache selected data types as managed network variables. A board that restarts can request the current
cached value and receive it through the normal endpoint handler path instead of waiting for the next publisher update.
Discovery advertises enabled variable types with split-horizon propagation, allowing multi-link routers to select the
learned owner path without static fanout or reflecting reachability back toward its source.
Successive values from the same authoritative sender are ordered by that sender's wire timestamp. Equal-timestamp
updates retain arrival order, so rapid toggles made within one clock tick are not discarded. Read-only caches relay refresh
requests toward an authoritative writer instead of answering with potentially stale persisted state.
For sensitive state or commands, built-in end-to-end cryptography lets data types prefer or require end-to-end payload
cryptography while the application supplies a C provider, Rust provider, OS/hardware crypto wrapper, or registered software key.

When topology or schema changes are propagating, packets already on the wire now carry a compact frozen delivery and
decode contract. New packets immediately use the latest schema-default endpoint view, while in-flight packets continue to
route only to their original intended holders and remain decodable against the shape they were packed with. The
contract is encoded compactly with packed shape metadata and sender hashes so header growth stays small.

Packed packets use compact varint fields, schema-derived endpoints, a compact source address instead of a repeated
sender hostname, and optional per-side header templates. Hostnames and endpoint holders are learned through discovery
and network configuration; the packet header carries only the source address needed for identity/routing. Per-side
templates can then replace repeated header fields with a compact template ID on small-packet transports, keeping the
header-to-payload ratio reasonable for small payloads such as three floats or a few `u8` values. On router packed sides,
template dictionaries use the same deterministic eviction rule at both ends. Discovery also negotiates the active
dictionary down to the smallest capacity advertised by a live peer on that side, so a constrained receiver is never
sent a compact reference to a template it has already evicted. The router sender emits a full refresh
after every eight compact uses, and the router receiver treats a compact frame whose template is unknown as a dropped
frame rather than a fatal link error, so loss of the initial template frame heals automatically.

---

## Recent changelog milestones

### Version 11.1.0 highlights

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

### Version 11.0.0 highlights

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

### Version 10.0.1 highlights

- Fix: relays forward a reliable end-to-end retry whose return route was
  evicted by other traffic since the previous copy. A busy hub
  (about 80 or more targeted/reliable frames a second against 32 routes)
  dropped every retry of such a query; echoes of a retained route stay
  rate-limited.

### Version 10.0.0 highlights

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

### Version 9.0.0 highlights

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

### Version 8.1.0 highlights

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

### Version 8.0.0 highlights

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

### Version 7.0.3 highlights

- Patch release, no wire, API or C ABI change: frames of one P2P stream
  keep their send order when a side refuses one ("side tx busy") and the
  next is sent from another thread.
- Ordered hop streams (Schema, managed variables, Ordered data on hop-only
  links) resume after an outage longer than their retry window instead of
  failing for good with one error per later frame.
- `zstd-lean` is verified against zstd 1.6.0 too; zstd-sys 2.2 is allowed
  again.

### Version 7.0.2 highlights

- Patch release, no code or wire change: holds zstd-sys below 2.2 (zstd 1.6)
  so builds with `zstd-lean`, the embedded boards' configuration, compile
  again; zstd-sys 2.2.0 was published on 2026-11-24.
- Release workflow: wheels without sccache; i686 wheel cross-linked with zig.

### Version 7.0.1 highlights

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

### Version 7.0.0 highlights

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

### Version 6.0.3 highlights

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

### Version 6.0.2 highlights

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

### Version 6.0.1 highlights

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

### Version 6.0.0 highlights

- Breaking wire change (once network time has been stepped): frames carry their network time-base epoch in the wire contract; update the whole stack. Frames from a network that never stepped are unchanged.
- Large clock corrections step instead of slew (above `step_threshold_ms`, default 1 s; inhibitable by the application with `set_timesync_steps_allowed`); smaller ones slew at `reference_slew_ppm` (20 ppm), which followers track. A 4 h step reaches every node, through relays and lossy radio, within 50 ms in under a second and within 2 ms in seconds.
- Epochs order one sender's packets across steps: managed network variables accept writes made after a step back and refuse late pre-step copies; `network_stamp_age_ms` judges command freshness across steps.
- Time sync status reports epoch, holding, steps and the last step (size, reason, age) in Rust, C and Python.
- `network_stamp_is_fresh` is the command-validity-window check across steps; `raise_network_time_epoch` restores a persisted epoch at boot; a leader restarted with steps inhibited joins the network's time base instead of stepping it.

### Version 5.0.0 highlights

- Breaking time sync wire change (4.x and 5.x nodes do not keep time together; update the whole stack): NTP interleaved exchange in the existing request/response words, transport transmit/receive stamps, and a least-squares phase/frequency discipline with holdover. No frame grows.
- Per-node sync quality (state, error bound, offset, learned rate) with a one-byte BOARD_HEALTH summary; UTC reference reports from GPS followers; coarse UTC set for RTC-less stations.
- Application scheduling classes put urgent and operator commands above SEDSnet network control.
- Reliability: retries count from the physical drain; `complete_reliable` (never urgent types); drivers can drop relayed copies every owner acknowledged.
- Breaking radio wire change: compact bundles (`SideOptions::compact_bundle`, feature `compact-bundle`) carry several frames in one side frame with one CRC, per-record header elision and a shared 1-byte node table; no negotiation or fallback, and urgent frames stay self-contained standalone frames.

### Version 4.3.14 highlights

- Fit the full `embedded` feature set (compression, cryptography, time sync, discovery, JSON schemas) on 512 KiB STM32G4 boards: zstd keeps only its level-1 compressor and small decoders, and embedded tables share one sorted-`Vec` map instead of per-type B-trees.
- Add opt-in `SEDSNET_EMBEDDED_BUILD_STD` nightly builds that rebuild `core`/`alloc` for size with immediate-abort panics.
- Wire framing, schemas, C/Python APIs, desktop behavior and macro crate 2.2.0 are unchanged.

### Version 4.3.13 highlights

- Elect UTC ahead of uptime regardless of priority or arrival order, and step unanchored clocks onto UTC.
- Synchronize hop by hop through any number of relays: each node re-serves its source at the next stratum on its downstream sides and exchanges only with its nearest upstream neighbor.
- Prevent source loops between relays; quality travels in the existing announce priority word, with 4.3.12 schemas and macro crate 2.2.0 unchanged.

### Version 4.3.12 highlights

- Expose `packet::sender_address_u32` for existing 32-bit compact source identities without packet packing or wire-name cache changes.
- Add `Router::prepare_targeted_packet` to prepare an owned application packet for an explicit frozen logical recipient cohort without enqueueing or sending.
- Keep 64-bit wire-target symbols, 32-bit compact source identities and assigned node addresses distinct. Recipient metadata is not authentication, freshness or physical-incarnation evidence.
- Return the original packet for unknown, ambiguous, duplicate, empty or conflicting recipients; preserve an identical existing wire cohort without rewriting it.
- Keep supported build and publisher entrypoints while moving internal release helpers under `scripts`; wire framing, schemas, default features and macro crate 2.2.0 remain unchanged.

### Version 4.3.11 highlights

- Recover a network clock more than five seconds behind from a fresh, matched response by the elected time source.
- Reject consumed, stale, malformed and retired-source responses; retry expired time requests.
- Preserve configured slew behavior for backward and smaller forward corrections, with 4.3.10 wire representations and macro crate 2.2.0 unchanged.

### Version 4.3.10 highlights

- Retain ordered frames and their sequence across transport backpressure, and bind inline acknowledgements to the exact active offer.
- Bind schema and managed-request receipts to the original publisher, side and packet.
- Distinguish physical-hop neighbors from relayed addresses, including compact numeric aliases.
- Add std-only prepared managed-variable batches with atomic cache and queue admission.
- Reduce embedded routing and accounting overhead without reducing precision or configured limits.
- Keep wire encoding, C event ABI, application message identities and macro crate 2.2.0 unchanged.

Use matching 4.3.10 peers for publisher-bound schema and managed-request receipt exchanges. Legacy 4.3.9 control receipts do not satisfy those new bound exchanges.

### Version 4.3.9 highlights

- Add std-only caller-owned decoded-packet preparation and atomic queued admission with a pending-reliable-type fence, plus a nonwaiting conservative ownership inspector.
- Add std-only prepared queued P2P stream operations. A refresh SYN and DATA are admitted together; refusal retains the unadmitted plan and its original bytes/timestamp.
- Validate stream sender attribution and bound hostname, ports, stream IDs and assigned address. Preserve topology-only routing by distinguishing compact routing identity from assigned-address binding during the handshake.
- Keep the wire format, C event ABI, application message identities and macro crate 2.2.0 unchanged.

See [queued admission](docs/queued-admission.md) for ownership, scheduling and retry semantics.

### Version 4.3.8 highlights

- Attempt decoded-packet admission with std-only `Router::try_tx_queue` without
  waiting for the router-core mutex. A busy core admits no owner; retain a packet
  copy for retry. Validation, allocation, role checks and queue budgets still apply.
- Preserve bounded inline enqueue headroom while incomplete side transfers occupy
  the existing shared budget, including forwarded work, without changing limits
  or scheduling priorities.
- Keep wire format, application identities, schemas and packet layouts compatible
  with 4.3.7; the macro crate remains at 2.2.0.

### Version 4.3.7 highlights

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

### Version 4.3.6 highlights

- Invalidate rejected cached network-variable observations without changing
  permissions, callbacks or service advertisements, with Rust, C and Python APIs.
- Select static-library-only output for C clients through build.py or CMake,
  retaining the default artifact set and the selected profile's LTO policy.
- Keep wire format, application identities and packet layouts compatible with 4.3.5.

### Version 4.3.5 highlights

- Request missing peer catalogs with bounded network-address scopes, preserving
  legacy broadcast requests and already-admitted response ownership.
- Keep mixed-version discovery interoperable; see
  [scoped recovery](docs/discovery-liveness.md#scoped-missing-catalog-recovery).

### Version 4.3.4 highlights

- Keep fresh reports moving during SDK-owned canonical schema transfers without
  discarding accepted catalogs or advancing protected encoding history.
- Preserve the optional, default-disabled latest-value policy and compatibility
  with 4.3.3; see [latest-value egress](docs/latest-value-egress.md).

### Version 4.3.3 highlights

- Opt one packed egress into bounded newest-pending best-effort reports before
  encoding, preserving other destinations and protected delivery owners.
- Enable the optional `latest-value-egress` feature, then configure the
  default-disabled policy through Rust or C; see
  [latest-value egress](docs/latest-value-egress.md) for eligibility and limits.

### Version 4.3.2 highlights

- Reduce contiguous reliable-tracking allocations on fragmented embedded heaps.
- Keep accepted commands retryable when record allocation encounters memory
  pressure, while preserving delivery ownership and existing memory budgets.
- Retain wire compatibility with 4.3.1.

### Version 4.3.1 highlights

Wire format and application identities remain compatible with 4.3.0.

- Allow receipt traffic to use reserved transport capacity while general traffic
  is backpressured. Retain bounded service opportunities for lower bands and
  preserve fairness accounting across reentrant callbacks.
- Keep queue and allocator sizes, wire contracts, and source rates unchanged.
- Replay a completed proxy's aggregate receipt without reopening its ordered
  child cohort. Incomplete or expired cohorts still cannot acknowledge delivery.
- Keep dispatch metadata compact on i686 and check that Python release target
  during full qualification. Support secure Linux keyring chains for PyPI login.

### Version 4.3.0 highlights

Version 4.3.0 is published. Its artifacts remain unchanged.

- Keep only network protocol identities reserved, with canonical `SEDSNET_`
  message names. Application IDs belong to configuration, including IDs retained
  for compatibility with existing firmware.
- Use the shared routing engine and side configuration for Router and Relay,
  with relay capabilities disabling local application origination and services.
- Resolve schema identities consistently across hosted/embedded registration,
  macro generation and Python tooling; reject conflicting definitions atomically.

Read [the 4.3 migration guide](docs/migration-4.3.md) before upgrading a network.

### Version 4.2.7 highlights

Version 4.2.7 is published on crates.io and PyPI. Its published artifacts remain
unchanged; newer source changes are being qualified for 4.3.0.

- Preserve every distinct destination role for best-effort multicast, including
  GPS sent to a controller, SD logging and the base station across CAN and radio.
- Keep one route among redundant alternatives, preserve accepted retry ownership,
  and retain the existing single-egress allocation budget.
- Fix direct macOS Python test-extension linking and deployment-target consistency.

### Version 4.2.6 highlights

Version 4.2.6 is published. macOS package completion and physical hardware
acceptance are separate; see the [release notes](CHANGELOG.md#426).

- Preserve reliable receipt owners through route changes; topology withdrawal is
  not successful delivery.
- Negotiate optional compression across mixed peers, retain raw bootstrap/retry
  paths and account for actual encoded size.
- Correct remote UTC steering and repeated phase updates; retain embedded index
  FLASH savings and dynamic schema behavior.
- Exercise the actual current Python extension in both full campaigns: 715/741
  Rust main-matrix tests and 80 Python/script tests each, zero skipped; retain the
  full 600-second codec soak. Harden credential storage and build/release logging.

### Version 4.2.5 highlights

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

### Version 4.2.4 highlights

- Count partial transport transfers against the shared RX/TX budget across all
  links, reclaim dominant best-effort backlog first, and expose reclamation counts.
- Share unchanged discovery graphs and account for transactional working memory;
  retain prior routes when a growth request cannot fit.
- Preserve bounded topology/schema recovery requests under pressure without
  changing their wire schema or skipping reply admission.
- Avoid allocations for identical canonical topology retries; keep full checks
  for changed, malformed, sequenced and targeted frames.
- Reduce retained header/statistics metadata and bound compact reconstruction,
  with canonical admission before enqueueing and dispatch.
- Add allocation-free memory counters and schema-aware CMake rebuild checks.
- Align SDK build commands with Cargo and support current PyO3 with Python 3.9+
  stable-ABI wheels.

### Version 4.2.3 highlights

- Borrow normalized topology graphs during full/delta serialization instead of
  cloning their strings or creating a temporary full packet for a delta.

- Reclaim redundant message types within a busy sender's backlog before its
  slower report types. Keep temporary arbitration bounded and preserve protected
  controls in both routers and standalone relays.
- Release an obsolete per-link incremental-topology copy before rebuilding a
  requested full baseline. Recover cold receivers with less working memory while
  preserving learned routes and schemas.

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

- Intermediate routers retain the resolved downstream reader cohort and wait
  for every receipt before acknowledging a frozen parent contract, including
  contracts naming multiple independent bridges. Active aliases
  survive cache churn; reflected packets retain their publisher identity and do
  not reapply a delivered managed value. Standalone relays retry frozen controls
  even when the application schema marks the value best effort.
- Small frozen byte controls keep their scheduling/admission class through
  foreign relays without registering a local managed reader. Existing memory
  estimates, queue limits and CRC checks remain in force.

- Reclaim queued bulk from the dominant competing sender before refusing low-rate
  reports under memory pressure; preserve controls and metadata. Hosted builds
  include this cold path; embedded bridges enable `fair-admission`.
  Warm bridge forwarding also survives optional header-cache eviction: under
  pressure it sends canonical shared bytes without allocating a replacement
  compression entry. Cold peers/types retain full admission checks.

- Queued receipts retain their selected destination even after return-cache
  eviction; Router and standalone Relay have cache-churn regressions.

- Preserve queued ACK return paths against reflected packets during the retry window,
  while retaining alternate-path learning after expiry or side disablement.
- Preserve registered managed-control scheduling and bounded protected admission
  through threaded receive queues and transport retries.

- Frozen delivery contracts remain independently decodable, including managed
  values declared best effort in the schema. Transport priority no longer depends
  on delivering a header-template bootstrap first.
- On-demand pending-delivery diagnostics expose owner hashes and retry/queue
  state without copying packet payloads.
- Regressions cover numeric embedded ACK senders and frozen-owner controls.

### Version 4.2.2 highlights

- Make Router and Relay discovery change driven: stable links carry only empty liveness announcements, with no periodic route or full-topology rebroadcasts. Validated application traffic renews only its known sender; silent peers still expire. Bootstrap, topology changes and explicit recovery retain their existing delivery and retry behavior.

### Version 4.2.1 highlights

- Refresh CRC32, JSON, Zstd and Python bindings to current compatible versions; use Syn 3 and macro crate 2.1.1. PyO3 stays on 0.29.3 to retain Python 3.8 support. Wire format and application APIs are unchanged.

### Version 4.2.0 highlights

- Use one reliability enum (`Off`, `Ordered`, `Unordered`) throughout schema loading, code generation, bindings and the editor; macros update to 2.1.0.
- Merge compatible runtime and compiled schema fragments using canonical name-based IDs. Registration works without a schema file, including on embedded nodes; destinations may be declared before their endpoint definitions.
- Retain sparse destination lists and reliable-header presence on the wire so partial-schema convergence cannot reinterpret queued packets or acknowledgements. Use fixed 32-bit C identity types, including on toolchains with short enums. This migration requires a coordinated rebuild; subsequent compatible schema additions do not require hub reflashing.
- Admit compact queue backing storage fallibly at startup and retain a smaller fixed ring when fragmented memory cannot fit the requested ring. Defer queued-producer discovery work to network maintenance and reduce embedded calendar and queue-ratio overhead.
- Preserve known ingress routes and ACK/control ownership under pressure in both Router and standalone Relay. Add allocation, reconnect, schema-convergence and C ABI regressions. Packet arenas remain opt-in and do not replace the application allocator or scheduler.
- Decode variable integers with native-width shifts on Cortex-M, reject overflowing encodings, and distinguish bounded small reliable byte controls in optional application memory admission without lowering their working estimate.
- Allow Python Router callbacks to inspect the originating router or return a reply without an outer-lock deadlock; expose canonical identity helpers in the bindings.


### Version 4.1.3 highlights

- Recover end-to-end ACKs on a two-sided bridge after bounded return-route cache churn, including older ACKs without an original-publisher identity. Ambiguous paths remain refused and disabled routes remain disabled.
- Recognize compact ACK identities in standalone Relay, preserve final ACKs on links without hop reliability, and use the frozen publisher identity after return-cache eviction.
- Keep an already-owned heap payload when optional queue parking cannot fit it in the arena. No extra allocation or payload copy is made; normal queue/admission limits still apply. Explicit PacketStore insertion remains strict and bounded.
- Add router/relay cache-churn, selective return-path, and arena-exhaustion ownership regressions. Wire format and scheduler/allocator defaults are unchanged.

### Version 4.1.2 highlights

- Protect retained routes from queue pressure. Admit new peer/topology changes transactionally, leaving existing reachability unchanged if metadata cannot fit.
- Give schema admission first claim on reclaimable RX/TX/replay queues, dropping lowest-priority packets first. Heap decode admission also reclaims queued work before refusing an update. Existing routes, schema, and active reliable receive buffers remain bounded and protected.
- Resume partially accepted chunked side sends at the first refused fragment in Router and Relay, instead of flooding a bounded CAN/serial queue with repeated prefixes. Use four bounded transfer cursors per active chunked side; no duplicate payload storage is retained.
- Keep large fragmented frames self-describing so dictionary changes cannot change their identity during retry. Genuine pauses past the receiver assembly timeout restart the transfer.
- Add Router/Relay regressions for schema queue reclamation, transactional metadata refusal, and one-fragment-per-dispatch transport backpressure. Wire format and allocator/scheduler defaults are unchanged.

### Version 4.1.1 highlights

- Drop queued telemetry before evicting learned routes when discovery metadata grows; apply the policy to Router and Relay.
- Refuse incoming Relay work rather than erase the routes required to deliver it; discard lower-priority queued work first.
- Refresh existing unchanged discovery summaries without cloning topology. During allocator pressure, bounded small keepalives preserve established routes while full snapshots remain guarded.
- Relearn compact address summaries with an ingress-side scratch estimate, and advertise bounded split-horizon summaries when full topology snapshots cannot fit.
- Keep new peers, changed endpoint/identity claims, metadata growth, and silent-peer expiry subject to normal bounds.
- Add Router/Relay regressions for route eviction, five-minute memory-pressure liveness, unknown/changed claim refusal, and genuine peer expiry. Wire format and allocator/scheduler defaults are unchanged.

### Version 4.1.0 highlights

- Experimental opt-in packet/frame arena supports pin-aware compaction and fixed queue slabs.
- Optional indexed Zstd storage reads individual field ranges with fixed contexts and bounded reusable scratch; compression is retained only when it saves space.
- Existing default allocation, ThreadX scheduling, and wire format are unchanged. Application heap allocations remain outside the arena.
- Initial native pressure and churn tests passed. Current linked-firmware qualification and remaining hardware limits are tracked in [validation and limits](docs/compact-packet-validation.md).

### Version 4.0.38 highlights

- C side-transmit callbacks now preserve temporary backpressure: `SEDS_IO` keeps
  refused work queued for retry in routers and relays.
- Relay's combined RX/TX loop retains refused frames, matching TX-only service.
- Transport ownership and permanent-error handling are documented and regression-tested.

### Versions 4.0.35–4.0.37 highlights

- Transit routing avoids unnecessary payload decoding and copies; embedded schema
  and fragment encoding reduce temporary allocations.
- Optional allocator-headroom admission checks reject work before payload allocation.
  Queue service continues dispatching retained work during memory pressure.
- Routers and relays reclaim expired incomplete transfers, share checked reassembly,
  and reserve headroom for small ACKs. These checks do not guarantee OOM immunity.
- 4.0.35 remains a prerelease; its fixes and the additional allocation checks are in 4.0.36.

### Versions 4.0.29–4.0.34 highlights

- ACK routing retains publisher and recipient identity; discovery recovers missing
  schemas and downstream routes after restart or packet loss.
- Sender-seeded fragment IDs prevent stale fragments from corrupting later packets.
- Idle discovery checks avoid allocations; keepalives continue while topology ACKs
  are outstanding without flooding application traffic.

Full release history: [CHANGELOG.md](./CHANGELOG.md).

### Versions 4.0.8–4.0.10 highlights

- Router side-template dictionaries now evict the same lowest-hash entry on transmit and receive,
  keeping bounded dictionaries synchronized as packet shapes cycle.
- Router compact transport is self-healing after loss: unknown-template compact frames are dropped
  nonfatally and an active router template is resent in full after every eight compact frames.
- Per-side `DiscoveryTopology` route disables are checked before allocating or encoding a detailed
  graph, while compact address/reachability discovery continues on that side.
- Full changelog: [CHANGELOG.md](./CHANGELOG.md)

### Version 4.0.1 highlights

- Prebuilt/host packages can configure active device identity, runtime tuning, time sync, address
  assignment, and memory budgets without rebuilding the crate.
- C and Python bindings now expose the runtime tuning, default device identifier, memory, and
  router address APIs documented for v4.
- Added router and relay regression tests that stress small runtime memory budgets and assert
  memory-layout exports stay within the configured shared queue budget.

### Version 4.0.0 highlights

- User telemetry schema is now runtime-only. `build.rs` no longer generates Rust enum variants or
  binding constants from `telemetry_config.json`.
- Endpoints and data types can be registered, looked up by name, exported, synced through
  discovery, and removed at runtime.
- Rust code can use readable runtime references such as `DataEndpoint::named("RADIO")` and
  `DataType::named("GPS_DATA")` instead of raw numeric IDs.
- C and Python expose matching schema register/info/info-by-name/remove APIs.
- Managed network variables let restarted boards request the latest cached state through normal
  endpoint handlers, and update callbacks can run when an inbound network update changes the cache.
- Discovery-backed P2P service ports support datagrams and lightweight stream sessions with
  connect/accept/data/close/reset events for byte protocols that need board-to-board sessions.
- End-to-end payload cryptography is enabled by default and can be preferred or required per data type;
  routers choose whether to encrypt required, preferred, or all user data.
- Crypto providers can be supplied as C callbacks, Rust providers, or registered software fallback
  keys, and compact managed credentials support master-root deployments without user-managed cert
  files.
- Fixed-size packed sides transparently split/reassemble packets for CAN, I2C, and fixed-frame
  radios, while link-probe samples seed adaptive routing for asymmetric or time-sliced links.
- Redundant discovered paths (for example an umbilical and a radio to the same board) are
  scheduled per frame by earliest expected delivery from each side's backlog, rate and one-way
  latency (`set_side_link_estimate` declares a link; hosted builds also measure latency, drain
  rate, loss and liveness), so bursts spill to a slow path only what arrives as soon over it.
- Discovery-aware forwarding avoids blind unknown-route user-data flooding once topology exists,
  protecting low-bandwidth sides unless explicit route policy selects them.
- Discovery and time-sync control traffic is dynamically throttled per measured slow link, using
  minimal reachability pings between infrequent full topology/schema refreshes.
- Routers and relays export topology as a board graph with named endpoint fields, side names,
  deduplicated `links`, and filtered SEDSnet control endpoints. They also expose memory-layout and
  per-client stats snapshots for profiling and diagnostics.
- Routers and relays announce `SEDSNET_DISCOVERY_LEAVE` during explicit leave/shutdown so peers can
  prune topology immediately instead of waiting for expiry.
- Optional JSON config is applied at runtime through env/path/bytes APIs. The repo does not carry a
  default user schema. Embedded users that want compiled-in seed bytes must provide their own local
  `telemetry_config.json` before building.
- Schema registry memory counts against the same shared `MAX_QUEUE_BUDGET` as other router/relay
  queue-backed state.
- Optional C and C++ convenience wrappers can be enabled from CMake, while raw-ABI users can keep
  the static runtime-schema header only.
- Full changelog: [CHANGELOG.md](./CHANGELOG.md)

### Version 3.12.0 highlights

- Router and relay queue-backed state now shares one dynamic `MAX_QUEUE_BUDGET` instead of using
  isolated per-queue caps.
- `MAX_QUEUE_SIZE` has been renamed to `MAX_QUEUE_BUDGET`; the old environment name remains
  accepted as a legacy alias.
- Recent packet ID caches, reliable replay/out-of-order buffers, and discovery topology state now
  count against the same shared budget, with topology eviction warnings in `std` builds.
- Ordered reliable receive paths now partial-ACK out-of-order packets to reduce timeout
  retransmission traffic while still allowing explicit packet requests.
- Router and relay side-TX contention is now retried as transient backpressure instead of surfacing
  intermittent handler failures.
- Full changelog: [CHANGELOG.md](./CHANGELOG.md)

### Version 3.11.1 highlights

- Discovery now propagates a full router graph with `SEDSNET_DISCOVERY_TOPOLOGY`, so routers and relays
  keep track of which sender IDs own which endpoints and how remote routers connect to each other.
- `export_topology()` now includes router-level topology plus per-side announcer detail instead of
  only aggregated reachable endpoint lists.
- Topology export is now available to clients across all supported surfaces:
  Rust `export_topology()`, Python `Router.export_topology()` / `Relay.export_topology()`, and C
  JSON exports via `seds_router_export_topology*` / `seds_relay_export_topology*`.
- Full changelog: [CHANGELOG.md](./CHANGELOG.md)

### Version 3.11.0 highlights

- Removed `RouterMode` from the active router model. Routers now use the same runtime routing-rule
  model as relays, and with no explicit route rules they default to a full forwarding mesh.
- Discovery-driven multi-path routing now defaults to adaptive load balancing for normal traffic,
  while reliable discovered traffic still fans out across all known candidate paths.
- Reliable delivery is now end-to-end verified in addition to the existing per-link ACK/retransmit
  layer. Destination routers emit directed end-to-end acknowledgements, and discovery-informed
  return-path learning routes those ACKs only toward the source instead of flooding them.
- When a discovered destination holder disappears from topology, the source retires that holder
  from the in-flight obligation set instead of replaying forever toward a vanished board.
- Relays also prune their learned holder-ACK state against discovery expiry so stale confirmations
  do not keep affecting later discovered routing choices.
- Reliable streams still stay non-blocking while those end-to-end acknowledgements are outstanding.
- Added expanded testing documentation covering unit tests, Rust system tests, C system tests,
  local coverage reporting, and the new end-to-end reliability regression tests.
- Full changelog: [CHANGELOG.md](./CHANGELOG.md)

### Version 3.10.0 highlights

- Reliable delivery in both `Router` and `Relay` now uses built-in internal
  `RELIABLE_ACK` and `RELIABLE_PACKET_REQUEST` packet types instead of wire-only ACK-only frames.
- Reliable streams no longer block on one missing reliable packet. Ordered gaps are requested
  explicitly, out-of-order packets are buffered, and retransmits are requeued with elevated
  priority.
- This improves recovery on asymmetric links and multi-destination fanout where different boards
  progress at different rates.
- Full changelog: [CHANGELOG.md](./CHANGELOG.md)

### Version 3.9.1 highlights

- Reserved the built-in `SEDSNET_DISCOVERY` and `SEDSNET_TIME_SYNC` endpoints for router-owned control traffic.
- User handlers can no longer shadow internal discovery or time-sync behavior through Rust or C
  configuration APIs.
- Queue timeout handling was tightened so TX/RX work shares nonzero budgets more predictably.
- Full changelog: [CHANGELOG.md](./CHANGELOG.md)

### Version 3.0.0 highlights

- Introduced internal router-side tracking so most applications can use the plain RX APIs and only
  opt into side-aware ingress when they actually need it.
- Added TCP-like reliable delivery for schema types declaring `reliable: Ordered` or `reliable: Unordered`, with
  ACKs, retransmits, and optional ordering.
- This established the modern router/reliability model that later releases expanded.
- Full changelog: [v2.4.0...v3.0.0](https://github.com/Rylan-Meilutis/sedsnet/compare/v2.4.0...v3.0.0)

### Version 1.0.0 highlights

- First stable release with routing, packet packing, and packet creation across Rust, C, and Python.
- Marked the API as stable and established the base wire-format and packet model the later versions
  built on.

---

## Building

To build the library in a C project, just include the library as a submodule or subtree and link it in your
cmakelists.txt as shown below.
For other build systems, `build.py build` produces the Rust `rlib` and static library, plus a host
`cdylib` for a normal native build. Link the artifact appropriate for your project.

C-only clients can select `build.py build --crate-type staticlib`, including with `--features embedded`.
This emits only the static library and lets Cargo apply the selected profile's LTO without combining
Rust and C library outputs. It does not force an LTO setting or change the default output set. Use a
separate output directory when comparing configurations so an older `rlib` or shared library is not
mistaken for a newly emitted artifact. The selector is rejected for Python, check, test and wheel
commands; Python packaging retains its existing build path. The CMake target links only the static
library, so embedded CMake builds (`SEDSNET_EMBEDDED_BUILD=ON`) default `SEDSNET_CRATE_TYPE` to
`staticlib`: with an `rlib` among the outputs rustc skips the `release-embedded` profile's fat LTO.
Host CMake builds keep the empty default (the normal output set) and can opt in with
`-DSEDSNET_CRATE_TYPE=staticlib`; an embedded build can opt out with `-DSEDSNET_CRATE_TYPE=` (empty).
Other values are rejected during configuration.

Building with python bindings can be done with the build script on posix systems:

```
./build.py maturin-develop --release
```

Embedded builds produce a static library that can be linked to C code. Final flash use depends on
the enabled features, target, linker, and application-level dead-code elimination, so measure the
linked firmware image for the configuration you ship. Bare-metal integrations must provide the
allocator hooks documented below.


## Embedded hooks

For embedded integrations, treat the router or relay as a single owner context. The normal application loop should call
`periodic(...)` and feed ingress bytes into the queued RX APIs.

Rules that matter in practice:

- Do not call router, relay, or packet-to-string APIs from an ISR. Queue the bytes and hand them to a task or worker.
- If you wrap router calls with a lock, that lock must be recursive-safe because side TX callbacks can trigger deferred
  queue work in the same logical call chain.
- `SEDSNET_DISCOVERY` and `SEDSNET_TIME_SYNC` are reserved internal endpoints. Do not register local handlers for them and do not emit
  those packets manually from application code. Use the time-sync and discovery APIs instead.
- When the `timesync` feature is enabled, `periodic(...)` is the expected maintenance entry point. Only use
  `poll_timesync(...)` / `poll_discovery(...)` directly when you intentionally need manual phase control.

### build.py usage

```
./build.py build [OPTIONS]

Options:
  --release               Build in release mode.
  check                   Run cargo clippy with -D warnings for default, python, and embedded builds.
  test                    Run the clippy checks, nextest/cargo tests, a stable Criterion benchmark smoke pass, and also validate python plus embedded builds when the cross C toolchain exists.
  --features embedded     Build for the embedded target (enables embedded feature).
  --features python       Build with Python bindings (enables python feature).
  --features timesync     Build with time sync helpers (enables timesync feature).
  maturin-build           Run maturin build.
  maturin-develop         Run maturin develop.
  maturin-install         Build wheel and install it with uv pip install.
  --target <triple>         Set Rust compilation target (e.g. --target thumbv7em-none-eabihf).
  --crate-type staticlib   Emit only the C static library (build only; excludes Python).
  --device-id <id>          Set the packaged DEVICE_IDENTIFIER default for the build.
  --static-schema-path <path>      Set SEDSNET_STATIC_SCHEMA_PATH for runtime registry seeding.
  --static-ipc-schema-path <path>  Set SEDSNET_STATIC_IPC_SCHEMA_PATH for a runtime IPC/link-local seed.
  --max-queue-budget <n>    Set MAX_QUEUE_BUDGET for the shared router/relay queue budget.
  --max-recent-rx-ids <n>   Set MAX_RECENT_RX_IDS for the preallocated recent-ID cache.
  --max-stack-payload <n>   Set MAX_STACK_PAYLOAD for define_stack_payload!(env="MAX_STACK_PAYLOAD", ...).
  --env KEY=VALUE           Set arbitrary environment variable(s) for the build (repeatable).
```

Examples:

```
./build.py build --release
./build.py check
./build.py check --release
./build.py build --release --target thumbv7em-none-eabihf --device-id=NODE_A --features embedded
# C-only embedded client: allow the release profile to use static-library LTO
./build.py build --release --target thumbv7em-none-eabihf --features embedded --crate-type staticlib
./build.py build --features python
./build.py test --release
./build.py maturin-install --max-recent-rx-ids=256 --env MAX_STACK_PAYLOAD=128
```

## Dependencies

- Rust → https://rustup.rs/
- CMake
- A C++ compiler
- A C compiler

## Performance benchmarking

Criterion benchmarks are available through Cargo benches. The current benchmark targets exercise packet construction,
packing, header peeking, unpacking, and router/relay flows that mirror the Rust system-test path under the
default host feature set.

Run:

```bash
cargo bench --bench packet_paths
cargo bench --bench router_system_paths
```

If you want profiler-friendly output while iterating locally:

```bash
cargo bench --bench packet_paths -- --profile-time=5
```

### Performance smoke (instructions, allocations, flash and RAM)

`tools/perf-smoke` runs fixed scenarios on a Cortex-M4 firmware build under QEMU (exact instruction
counts) and on the host, and compares them with `tools/perf-smoke/baseline.json`. It gates
instructions, allocations, heap peak and lock calls per scenario, and the firmware image's flash
(loaded sections) and static RAM (`.data`, `.bss`, `.uninit`). zstd is compiled with the same
embedded C flags `build.py` uses for boards. Needs `qemu-system-arm` and the baseline's toolchain with
the `thumbv7em-none-eabihf` target.

```bash
python3 tools/perf-smoke/perf_smoke.py                  # build, run, compare
python3 tools/perf-smoke/perf_smoke.py --sizes          # firmware flash/RAM only (no QEMU)
python3 tools/perf-smoke/perf_smoke.py --profile leaf.log_immediate      # per-function instructions
python3 tools/perf-smoke/perf_smoke.py --trace-allocs leaf.log_immediate # allocation call stacks
python3 tools/perf-smoke/perf_smoke.py --update         # accept an intended change
python3 tools/perf-smoke/perf_smoke.py --mcu-features fec-xor   # radio-relay board profile (XOR FEC)
python3 tools/perf-smoke/perf_smoke.py --mcu-features fec       # host-class profile (Reed-Solomon FEC)
```

The default firmware image is the plain `embedded` build (no FEC, as on the flight computer and
CAN-only boards). `--mcu-features fec-xor` and `--mcu-features fec` build profiles with packet FEC
and the `fec.*` scenarios and gate them against their own baseline sections (`mcu[fec-xor]`,
`mcu[fec]`); `--update` together with `--mcu-features` rewrites only that profile's section.

`./build.py test` now starts with the same strict clippy checks as `./build.py check`, then runs:

- `cargo nextest run --features timesync` when `cargo-nextest` is installed, otherwise
  `cargo test --features timesync -- --test-threads=1`, covering the unit suites registered by `src/tests/mod.rs`, the Rust system tests under
  `tests/rust-system-test/`, and the C integration tests under `tests/c-system-test/`
- `cargo test --doc --features timesync` when nextest is used, since nextest does not run doctests
- a stable Criterion smoke pass for `packet_paths` and `router_system_paths`
- a `cargo build` validation for the `python` feature
- Python unittest coverage for the current bindings, topology export, config editor, and manual
  system-suite scenario
- a `cargo build` validation for the `embedded` feature when a matching cross C toolchain is available

Use `python3 build.py test --all --full` for the release qualification matrix.
`--all` selects two profiles: normal packet storage, then experimental compact compression
with fair admission, including the explicit embedded checks. Common `--features` choices apply to both; the matrix selects
the storage/fair flags. This is not Cargo `--all-features`, which would combine incompatible
embedded and Python builds. `--full` also runs ignored long-duration tests in both profiles,
including the full compact memory-pressure campaign.
The full run also compile-checks the i686 Python release target in both profiles.
Its compression dependency needs a 32-bit x86 C toolchain and headers (on
Debian/Ubuntu, `gcc-multilib`, or configure a suitable cross compiler). The check
does not require a target Python interpreter. CI installs this prerequisite.

Each profile keeps its own strict lint, Rust, hosted embedded-memory, native Python API,
and embedded cross-build checks. The unchanged uncompressed-memory regression, fixed
benchmark smoke, and Python build/release/editor script contracts run once. New or unknown
Python test modules still run in both profiles. `publish_crates.py` invokes this combined
matrix once; `--quick-tests` omits ignored long-duration cases while retaining both profiles.
Publisher `--docker-all-wheels` selects wheel platforms, independently of test coverage.
Publisher `--all` is rejected; flags require their full spelling, including `--allow-dirty`.

The benchmark smoke pass uses Cargo `--profile release`, saves into a dedicated `sedsnet_smoke` baseline, disables
plot generation, and uses a longer timing window plus a wider smoke-test noise threshold so host variance does not print
alternating regression/improvement noise. The C system-test harness waits for all asserted endpoint hits before exiting,
so it does not fail early while one side is still draining forwarded traffic.

Coverage is regression-oriented rather than percentage-gated in CI today. If you want a local line/branch coverage
number, the supported path is:

```bash
cargo llvm-cov --features timesync --workspace --html
```

That writes an HTML report under `target/llvm-cov/html/` when `cargo-llvm-cov` is installed.

More detail on the test layers, what each suite covers, and the intended commands is in
[docs/wiki/Testing.md](./docs/wiki/Testing.md).

## Usage

### Linking from a C/C++ CMake project

```
# Example: building for an embedded target
set(SEDSNET_TARGET "thumbv7m-none-eabi" CACHE STRING "" FORCE)
set(SEDSNET_EMBEDDED_BUILD ON CACHE BOOL "" FORCE)

# Optional: always build the Rust crate in release mode, even if the parent CMake
# configuration is Debug. Useful when your top-level project stays Debug but you
# want an optimized telemetry library.
# set(SEDSNET_FORCE_RELEASE ON CACHE BOOL "" FORCE)

# set the packaged default sender name
set(SEDSNET_DEVICE_IDENTIFIER "NODE_MAIN" CACHE STRING "" FORCE)

# optional compile-time env overrides
set(SEDSNET_MAX_STACK_PAYLOAD "256" CACHE STRING "" FORCE)
set(SEDSNET_MAX_QUEUE_BUDGET "65536" CACHE STRING "" FORCE)
set(SEDSNET_MAX_RECENT_RX_IDS "256" CACHE STRING "" FORCE)

# optional wrapper targets; leave both OFF to use only the raw static ABI header
set(SEDSNET_ENABLE_C_WRAPPER ON CACHE BOOL "" FORCE)
set(SEDSNET_ENABLE_CPP_WRAPPER OFF CACHE BOOL "" FORCE)

# Use the provided CMake glue
add_subdirectory(${CMAKE_SOURCE_DIR}/sedsnet sedsnet_build)

# Optional: prefer static linking even on host builds
# set(SEDSNET_PREFER_DYNAMIC OFF CACHE BOOL "" FORCE)

# Link against the imported target
target_link_libraries(${CMAKE_PROJECT_NAME} PRIVATE sedsnet::sedsnet)

# Optional convenience wrappers when enabled above:
# target_link_libraries(${CMAKE_PROJECT_NAME} PRIVATE sedsnet::c_wrapper)
# target_link_libraries(${CMAKE_PROJECT_NAME} PRIVATE sedsnet::cpp_wrapper)
```

### Pulling SEDSnet from GitHub without a submodule

CMake projects can use `FetchContent` to download SEDSnet during configure instead of storing it
as a submodule or subtree. Set SEDSnet options before `FetchContent_MakeAvailable(...)`; they are
CMake cache variables consumed by the fetched project.

```cmake
cmake_minimum_required(VERSION 3.20)
project(my_board C)

include(FetchContent)

set(SEDSNET_EMBEDDED_BUILD ON CACHE BOOL "" FORCE)
set(SEDSNET_TARGET "thumbv7em-none-eabihf" CACHE STRING "" FORCE)
set(SEDSNET_FORCE_RELEASE ON CACHE BOOL "" FORCE)
set(SEDSNET_DEVICE_IDENTIFIER "NODE_MAIN" CACHE STRING "" FORCE)
set(SEDSNET_MAX_STACK_PAYLOAD "256" CACHE STRING "" FORCE)
set(SEDSNET_ENABLE_C_WRAPPER ON CACHE BOOL "" FORCE)

FetchContent_Declare(
    sedsnet
    GIT_REPOSITORY https://github.com/Rylan-Meilutis/SEDSnet.git
    GIT_TAG main
)
FetchContent_MakeAvailable(sedsnet)

add_executable(my_board src/main.c)
target_link_libraries(my_board PRIVATE sedsnet::sedsnet)

# Optional when SEDSNET_ENABLE_C_WRAPPER is ON:
# target_link_libraries(my_board PRIVATE sedsnet::c_wrapper)
```

Pin `GIT_TAG` to a release tag or commit SHA for reproducible builds. Use `main` or `dev` only
when you intentionally want the parent project to track a moving branch.

Host CMake builds now prefer the shared Rust library when supported. Embedded builds still use the static library.
If you want the Rust crate to use the release profile regardless of the parent CMake config,
set `SEDSNET_FORCE_RELEASE=ON` before `add_subdirectory(...)`. Otherwise the wrapper follows
`CMAKE_BUILD_TYPE` for single-config generators and defaults to debug for Debug builds.

- Configure telemetry schema at runtime. The default build contains only built-in internal
  endpoints/types for telemetry errors, reliable control, discovery, and time sync. Applications
  add user endpoints/types through the runtime APIs, by passing a JSON schema path/bytes to the
  registry, or by letting discovery sync schema entries from peers.
- The raw C ABI is always available through the static runtime-schema header. The C and C++
  convenience wrappers are opt-in CMake targets for projects that want global router/relay helper
  APIs without passing raw handles through every application function.

---

## Setting the device / platform name

Each build of `sedsnet` embeds a **default device identifier**. In v4 packet routing uses compact
addresses on the wire; hostnames/sender names are discovery/config metadata instead of repeated in
every packed frame. Applications can still override the active identifier at runtime.

Rust resolves it using:

```
pub const DEVICE_IDENTIFIER: &str = match option_env!("DEVICE_IDENTIFIER") {
    Some(v) => v,
    None => "TEST_PLATFORM",
};
```

### Set it globally using `.cargo/config.toml` (recommended)

Create:

```
# .cargo/config.toml
[env]
DEVICE_IDENTIFIER = "BASE_STATION_1"
```

After this, any `cargo build`, `cargo run`, or CI build will package `"BASE_STATION_1"` as the default.

No build script changes required.

---

### Setting the name from CMake

```
set(SEDSNET_DEVICE_IDENTIFIER "NODE_MAIN" CACHE STRING "" FORCE)
```

Note: This must be set **before** including the sedsnet CMake as a subdirectory.

Runtime overrides are available in every host binding:

```rust
use sedsnet::config::set_runtime_device_identifier;

set_runtime_device_identifier("BASE_STATION_1")?;
let router = sedsnet::router::Router::new_with_config(
    sedsnet::router::RouterConfig::new().with_sender("NODE_MAIN"),
    Box::new(clock),
);
```

```c
seds_set_runtime_device_identifier("BASE_STATION_1", 17);
seds_router_set_sender_id(router, "NODE_MAIN", 9);
seds_router_configure_address(router, 2, 0x10203040); /* 0=dynamic, 1=requested, 2=static */
```

```python
import sedsnet as seds

seds.set_runtime_device_identifier("BASE_STATION_1")
router = seds.Router(hostname="NODE_MAIN", address_mode=2, requested_address=0x10203040)
router.configure_address(address_mode=1, requested_address=0x10203041)
```

Typical examples:

```cmake
# Flight computer firmware
set(SEDSNET_DEVICE_IDENTIFIER "NODE_MAIN" CACHE STRING "" FORCE)
set(SEDSNET_TARGET "thumbv7em-none-eabihf" CACHE STRING "" FORCE)
set(SEDSNET_EMBEDDED_BUILD ON CACHE BOOL "" FORCE)
set(SEDSNET_MAX_STACK_PAYLOAD "256" CACHE STRING "" FORCE)
set(SEDSNET_MAX_QUEUE_BUDGET "65536" CACHE STRING "" FORCE)
set(SEDSNET_MAX_RECENT_RX_IDS "256" CACHE STRING "" FORCE)

# or

# Ground station app
set(SEDSNET_DEVICE_IDENTIFIER "BASE_1" CACHE STRING "" FORCE)
set(SEDSNET_TARGET "" CACHE STRING "" FORCE)
set(SEDSNET_EMBEDDED_BUILD OFF CACHE BOOL "" FORCE)
set(SEDSNET_MAX_QUEUE_BUDGET "65536" CACHE STRING "" FORCE)
set(SEDSNET_MAX_RECENT_RX_IDS "256" CACHE STRING "" FORCE)
```

### Manually via build.py

```bash
# Host build
./build.py build --release --device-id=GROUND_STATION
# Embedded build
./build.py build --release --target thumbv7em-none-eabihf --device-id=NODE_A --features embedded
```

---

## Runtime telemetry schema

In v4, user telemetry schema is runtime state. `DataEndpoint` and `DataType` are stable numeric IDs
on the wire, but applications should normally look them up by string:

```rust
use sedsnet::{DataEndpoint, DataType};

let radio = DataEndpoint::named("RADIO");
let gps = DataType::named("GPS_DATA");
```

Application names have no built-in wire IDs. By default, each name receives a
stable hash in its endpoint or type namespace, independent of registration order
or which schema subset a node has loaded. A JSON endpoint or type may instead
supply an optional unsigned 32-bit `id` to retain an existing application wire
contract:

```json
{
  "endpoints": [{"rust": "Destination", "name": "CUSTOM_DESTINATION", "id": 100}],
  "types": [{
    "name": "CUSTOM_READING", "id": 101, "class": "Data",
    "element": {"kind": "Dynamic", "data_type": "Binary"},
    "endpoints": ["Destination"], "reliable": "Off"
  }]
}
```

Runtime loading, the embedded flash generator, and the legacy schema macro use
the same identity rules. Only SDK protocol types 0–18 and endpoints 200–202 are
reserved, under their canonical `SEDSNET_` names. Application names such as
`HEARTBEAT`, `IMU_DATA`, `RADIO`, and `SOFTWARE_BUS` are ordinary configured names.
Conflicting IDs or names are rejected; a failed JSON load or fallible schema
merge leaves existing registrations intact. The legacy infallible merge helpers
panic on invalid schemas; use `merge_owned_schema_snapshot_with_budget` when
handling untrusted definitions.

After loading an explicit ID, use `DataType::named` or `DataEndpoint::named` to
retrieve that configured identity. Their `identity(name)` functions compute the
default hash and do not look up a configured override. Deploy matching explicit
IDs across every participant before changing a live schema; old implicit legacy
application IDs are no longer assigned by the SDK.

You can add schema entries directly:

```rust
use sedsnet::{
    config::{register_data_type_id_with_description, register_endpoint_id_with_description},
    DataEndpoint, DataType, MessageClass, MessageDataType, MessageElement, ReliableMode,
};

let radio = register_endpoint_id_with_description(
    DataEndpoint(100),
    "RADIO",
    "Downlink radio",
    false,
)?;

register_data_type_id_with_description(
    DataType(100),
    "GPS_DATA",
    "Latitude, longitude, altitude",
    MessageElement::Static(3, MessageDataType::Float32, MessageClass::Data),
    &[radio],
    ReliableMode::Ordered,
    80,
)?;
```

Or seed from JSON at runtime. Host builds can use:

- `SEDSNET_STATIC_SCHEMA_PATH=/path/to/telemetry_config.json`
- `SEDSNET_STATIC_IPC_SCHEMA_PATH=/path/to/ipc_config.json`
- Rust `register_schema_json_path(...)` / `register_schema_json_bytes(...)`
- C `seds_schema_register_json_file(...)` / `seds_schema_register_json_bytes(...)`
- Python `register_schema_json_file(...)` / `register_schema_json_bytes(...)`

File registration is streamed through a 512-byte buffer rather than reading the whole document into
memory. Embedded `std` builds can override that buffer with the build-time
`SCHEMA_JSON_CHUNK_BYTES` environment variable; `no_std` builds allocate no file-read buffer. JSON
entries are retained only while they fit the schema budget (the packaged
`MAX_QUEUE_BUDGET` by default); oversized input, an oversized resulting schema, or malformed data
returns an error and atomically removes entries added earlier in that load. Rust callers that need
an explicit limit can use `register_schema_json_file_with_budget(...)` or
`register_schema_json_bytes_with_budget(...)`.

Default builds do not compile application JSON into the crate. When an embedded application places
`telemetry_config.json` in the fetched SEDSNet source directory, the build script converts it to
static endpoint and data-type definitions. The metadata then stays in flash and requires no JSON
parse or leaked allocations during startup. Embedded discovery retains names and routing metadata
on the wire but omits documentation-only descriptions to keep the discovery snapshot bounded.

The GUI editor still edits JSON schema files:

```bash
./telemetry_config_editor.py
```

For board-local IPC/software-bus endpoints, seed a second JSON file with
`SEDSNET_STATIC_IPC_SCHEMA_PATH` or the explicit JSON registration API. IPC seed entries are
applied at runtime and treated as link-local when loaded through the IPC path.

Built-in internal endpoint/type names for telemetry errors, reliable control, discovery, and time
sync are reserved. Do not register user handlers for `SEDSNET_DISCOVERY` or `SEDSNET_TIME_SYNC`.

### Network variables and E2E payloads

Network variables are latest-value caches keyed by data type. After registering or seeding schema,
enable a type on the router and use the getter/setter pair:

```rust
let system_state = DataType::named("SYSTEM_STATE");
router.enable_network_variable(system_state, NetworkVariablePermissions::READ_WRITE)?;
router.set_network_variable(pkt)?;
let cached = router.get_network_variable(system_state, Some(1_000))?;
```

The setter commits the value to the network when permissions allow. The getter reads the cached copy
and internally requests the value if the cache has never seen it or is stale; user code does not
register a separate endpoint for network variables. A router with write permission is authoritative
and can answer refresh requests from its cache. Read-only replicas forward those requests toward a
writer, preventing a persisted but stale board value from overriding the current network value.
Replies travel through the normal endpoint handler, so resync still looks like an ordinary update.
Updates from one writer use its sender-local timestamp to reject older packets. Updates from another
writer, including an authoritative value replacing a restored local seed, remain valid; nonce and
packet ID are deduplication identities, not revisions. Register `on_network_variable_update(...)` when code needs
a callback whenever an inbound network update changes a variable cache.

A callback that rejects an inbound observation because application validation or persistence failed
can call `invalidate_network_variable_cache(ty)` before returning an error. Inbound observations
enter the cache before the callback runs, so returning an error alone leaves the rejected value
cached and may suppress a later retry of the same observation. Selective invalidation removes only
that type's cached packet; it keeps read/write permissions, callbacks, and service advertisements.
It sends no replacement value or refresh request and does not allocate or enable local services.
Its boolean result reports whether a cached packet existed.

`clear_network_variable_caches()` returns the number of cached packets removed and has the same
registration-preserving behavior, but affects **every** cached type, including unrelated variables.
Use selective invalidation when rejecting one update. These operations also have C ABI and Python
bindings with the same names (the C functions have the `seds_router_` prefix and optional output
pointers). C callers receive `SEDS_BAD_ARG` for a null router.

Data types can also choose an E2E payload cryptography policy:

- `PreferOff`: plaintext unless the router forces cryptography
- `PreferOn`: encrypt when router crypto support is available
- `RequireOn`: reject send/subscribe paths unless cryptography support is available

Router E2E modes are `Disabled`, `RequiredOnly`, `Preferred`, and `ForceAll`. The default is
`Preferred`. Crypto providers are tried in this order: registered C provider, registered Rust provider, then
registered software fallback key. The provider path is intended for OS crypto, hardware accelerators,
secure elements, and Rust-only embedded projects. Compact managed credential helpers are available
for deployments where a master/root node issues short-lived board credentials instead of users
managing certificate files.

Routers and relays can export JSON memory-layout snapshots to profile queue pressure at runtime,
including shared allocation, per-queue used/allocated bytes, reliable buffers, schema/discovery
state, and network-variable cache bytes.

Topology exports describe the board graph directly: `routers` contains each discovered board and
its connected peers, while `links` contains deduplicated `{source, target}` edges for visual graph
rendering. SEDSnet-owned control endpoints such as `SEDSNET_TIME_SYNC`, `SEDSNET_DISCOVERY`, and
`SEDSNET_ERROR` are filtered out of user endpoint reachability fields.

Routers and relays can also export per-client stats by sender ID. The snapshot reports whether the
client is still connected, which sides currently reach it, last-seen/age timing, named reachable
endpoints, and packet/byte counters aggregated from the side(s) used to reach that client.
Explicit `announce_leave(...)` calls, and best-effort C `free` paths, send a
`SEDSNET_DISCOVERY_LEAVE` control packet so peers can remove a departing sender from topology right
away.

Note: The editor uses Tkinter. On some Linux distros you may need to install it
(e.g. `sudo apt install python3-tk`).

Example application schema JSON:

```json
{
  "endpoints": [
    {
      "rust": "Radio",
      "name": "RADIO",
      "doc": "Downlink radio"
    },
    {
      "rust": "SdCard",
      "name": "SD_CARD",
      "doc": "Onboard logging"
    }
  ],
  "types": [
    {
      "rust": "GpsData",
      "name": "GPS_DATA",
      "doc": "Lat/Lon/Alt",
      "class": "Data",
      "element": {
        "kind": "Static",
        "data_type": "Float32",
        "count": 3
      },
      "endpoints": [
        "Radio",
        "SdCard"
      ]
    }
  ]
}
```

---

## Example CMakeLists.txt

```cmake
cmake_minimum_required(VERSION 3.22)
project(my_app C CXX)

add_executable(my_app
    src/main.c
)

# ---- sedsnet configuration ----
set(SEDSNET_DEVICE_IDENTIFIER "NODE_MAIN" CACHE STRING "" FORCE)
set(SEDSNET_TARGET "thumbv7em-none-eabihf" CACHE STRING "" FORCE)
set(SEDSNET_EMBEDDED_BUILD ON CACHE BOOL "" FORCE)
set(SEDSNET_MAX_STACK_PAYLOAD "256" CACHE STRING "" FORCE)
set(SEDSNET_MAX_QUEUE_BUDGET "65536" CACHE STRING "" FORCE)
set(SEDSNET_MAX_RECENT_RX_IDS "256" CACHE STRING "" FORCE)

# Add the submodule/subtree root (adjust path as needed)
add_subdirectory(${CMAKE_SOURCE_DIR}/sedsnet sedsnet_build)

target_link_libraries(my_app PRIVATE sedsnet::sedsnet)
```

---

## Using this repo as a subtree

```
git remote add sedsnet-upstream https://github.com/Rylan-Meilutis/sedsnet.git
git fetch sedsnet-upstream

git config subtree.sedsnet.remote sedsnet-upstream
git config subtree.sedsnet.branch main

git subtree add --prefix=sedsnet sedsnet-upstream main
```

To Switch branches:

```bash
git config subtree.sedsnet.branch <the-new-branch>
```

Update:

```bash
git subtree pull --prefix=sedsnet sedsnet-upstream main \
    -m "Merge sedsnet upstream main"
```

Helper scripts:

```bash
./subtree_update_no_stash.py
./subtree_update.py            # stash → update → stash-pop
```

---

## Using this repo as a submodule

If you prefer a **submodule** instead of a subtree:

```bash
git submodule add -b main https://github.com/Rylan-Meilutis/sedsnet.git sedsnet

git config submodule.sedsnet.branch main   # (or dev, etc.)
```

Initialize:

```bash
git submodule update --init --recursive
```

Update using helper scripts:

The scripts:

- read `submodule.sedsnet.branch`
- fetch `origin/<branch>`
- fast-forward the submodule repo
- stage & commit the updated submodule pointer in the parent repo

---

## Embedded allocator + lock hook examples (C)

For embedded (`--features embedded`) builds, provide these symbols:

- `void *telemetryMalloc(size_t)`
- `void telemetryFree(void *)`
- `void telemetry_lock(void)`
- `void telemetry_unlock(void)`
- `void seds_error_msg(const char *, size_t)`
- `void telemetry_panic_hook(const char *, size_t)`

Notes:

- `telemetry_lock`/`telemetry_unlock` must be recursive-safe.
- Do not call router/logging APIs from ISR context (hooks may block).
- Keep allocator non-blocking/fail-fast on RTOS targets (`NO_WAIT` style).

```C
// telemetry_hooks.c
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>

/*
 * Rust expects these functions to exist for heap allocations:
 *
 *   void *telemetryMalloc(size_t);
 *   void telemetryFree(void *);
 *   void telemetry_lock(void);
 *   void telemetry_unlock(void);
 *   void seds_error_msg(const char *, const size_t);
 *   void telemetry_panic_hook(const char *, const size_t);
 *
 */

void telemetry_lock(void)
{
    /* Optional on bare metal / single-threaded targets. */
}

void telemetry_unlock(void)
{
    /* Optional on bare metal / single-threaded targets. */
}

void *telemetryMalloc(size_t xSize)
{
    if (xSize == 0) {
        xSize = 1;
    }
    return malloc(xSize);
}

void telemetryFree(void *pv)
{
    free(pv);
}

void seds_error_msg(const char *str, const size_t len)
{
    // Implement your logging mechanism here, for example:
    fwrite(str, 1, len, stderr);
    fwrite("\n", 1, 1, stderr);
}

void telemetry_panic_hook(const char *str, const size_t len)
{
    // Called from Rust panic handler in embedded/no_std builds.
    fwrite("PANIC: ", 1, 7, stderr);
    fwrite(str, 1, len, stderr);
    fwrite("\n", 1, 1, stderr);
}
```

### FreeRTOS example

```C
// telemetry_hooks_freertos.c
#include "FreeRTOS.h"
#include "semphr.h"
#include <stddef.h>
#include <stdio.h>

/* Example allocator backend; replace with heap_4/5 or your own allocator. */
void *pvPortMalloc(size_t xSize);
void vPortFree(void *pv);

static SemaphoreHandle_t g_telemetry_lock = NULL;

void telemetry_init_lock(void)
{
    if (g_telemetry_lock == NULL) {
        g_telemetry_lock = xSemaphoreCreateRecursiveMutex();
    }
}

void telemetry_lock(void)
{
    if (g_telemetry_lock != NULL && xPortIsInsideInterrupt() == pdFALSE) {
        (void)xSemaphoreTakeRecursive(g_telemetry_lock, portMAX_DELAY);
    }
}

void telemetry_unlock(void)
{
    if (g_telemetry_lock != NULL && xPortIsInsideInterrupt() == pdFALSE) {
        (void)xSemaphoreGiveRecursive(g_telemetry_lock);
    }
}

void *telemetryMalloc(size_t xSize)
{
    if (xSize == 0) {
        xSize = 1;
    }
    return pvPortMalloc(xSize);
}

void telemetryFree(void *pv)
{
    vPortFree(pv);
}

void seds_error_msg(const char *str, size_t len)
{
    (void)len;
    printf("%s\r\n", str);
}

void telemetry_panic_hook(const char *str, size_t len)
{
    (void)len;
    printf("PANIC: %s\r\n", str ? str : "(null)");
    taskDISABLE_INTERRUPTS();
    for (;;)
    {
    }
}
```

### ThreadX example

```C
// telemetry_hooks_threadx.c
#include "tx_api.h"
#include <stddef.h>
#include <stdio.h>

static TX_BYTE_POOL *rust_byte_pool_external = NULL;
static TX_MUTEX g_telemetry_mutex;
static UINT g_telemetry_mutex_ready = 0U;
static TX_THREAD *g_telemetry_mutex_owner = TX_NULL;
static UINT g_telemetry_mutex_recursion = 0U;

void telemetry_set_byte_pool(TX_BYTE_POOL *pool)
{
    rust_byte_pool_external = pool;
}

void telemetry_init_lock(void)
{
    if (g_telemetry_mutex_ready == 0U) {
        if (tx_mutex_create(&g_telemetry_mutex, "telemetry_mutex", TX_INHERIT) == TX_SUCCESS) {
            g_telemetry_mutex_ready = 1U;
        }
    }
}

void telemetry_lock(void)
{
    if (g_telemetry_mutex_ready == 0U) {
        return;
    }

    TX_THREAD *self = tx_thread_identify();
    if (self == TX_NULL) {
        /* Not in thread context; do not block in ISR/startup contexts. */
        return;
    }

    if (g_telemetry_mutex_owner == self) {
        g_telemetry_mutex_recursion++;
        return;
    }

    if (tx_mutex_get(&g_telemetry_mutex, TX_WAIT_FOREVER) == TX_SUCCESS) {
        g_telemetry_mutex_owner = self;
        g_telemetry_mutex_recursion = 1U;
    }
}

void telemetry_unlock(void)
{
    if (g_telemetry_mutex_ready == 0U) {
        return;
    }

    TX_THREAD *self = tx_thread_identify();
    if (self == TX_NULL) {
        return;
    }

    if (g_telemetry_mutex_owner != self) {
        return;
    }

    if (g_telemetry_mutex_recursion > 1U) {
        g_telemetry_mutex_recursion--;
        return;
    }

    g_telemetry_mutex_owner = TX_NULL;
    g_telemetry_mutex_recursion = 0U;
    (void)tx_mutex_put(&g_telemetry_mutex);
}

void *telemetryMalloc(size_t xSize)
{
    void *ptr = NULL;
    if (rust_byte_pool_external == NULL) {
        return NULL;
    }

    if (xSize == 0U) {
        xSize = 1U;
    }

    if (tx_byte_allocate(rust_byte_pool_external, &ptr, xSize, TX_NO_WAIT) != TX_SUCCESS) {
        return NULL;
    }
    return ptr;
}

void telemetryFree(void *pv)
{
    if (pv != NULL) {
        (void)tx_byte_release(pv);
    }
}

void seds_error_msg(const char *str, size_t len)
{
    (void)len;
    printf("%s\r\n", str);
}

void telemetry_panic_hook(const char *str, size_t len)
{
    (void)len;
    printf("PANIC: %s\r\n", str ? str : "(null)");
    for (;;)
    {
    }
}
```

Call `telemetry_init_lock()` and `telemetry_set_byte_pool(...)` before any telemetry/router API usage.
