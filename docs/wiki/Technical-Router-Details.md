# Router Details (Technical)

This page dives into the Router internals in
src/router.rs ([source](https://github.com/Rylan-Meilutis/sedsnet/blob/main/src/router.rs)) and its
submodules in src/router/ ([source](https://github.com/Rylan-Meilutis/sedsnet/tree/main/src/router))
and how routing decisions are made.

## Router configuration

`RouterConfig` holds local endpoint handlers:

- `RouterConfig::new(handlers)` stores an `Arc<[EndpointHandler]>`.
- An endpoint is "local" if any handler targets it.
- `RouterConfig::with_reliable_enabled(false)` disables reliable sequencing/ACKs for this router
  (useful when the underlying transport is already reliable, e.g., TCP).

Handlers are typed:

- `EndpointHandlerFn::Packet`: receives `Packet`.
- `EndpointHandlerFn::Packed`: receives raw bytes (already on wire).

## Side model

The router uses **named sides** (UART/CAN/RADIO/etc.) instead of LinkId.

- You register sides with `add_side_packed(...)` or `add_side_packet(...)`.
- Side IDs remain stable after registration; removed sides become inactive tombstones.
- As of v3.0.0, side tracking is internal. Most apps use `rx_packed` / `rx` without
  threading side IDs through their handlers.
- Side-aware RX functions can still tag an ingress side when you must override it:
  `rx_packed_from_side` / `rx_from_side`.
- `Router` now starts from the same full-mesh forwarding model as `Relay`.
- Runtime controls then shape the graph with per-side ingress/egress policy and per-path route
  overrides for `(local TX or source side) -> destination side`.
- Type-specific route overrides can further narrow a source-side path set for a specific
  `DataType`, effectively creating a manual allowlist of destination sides for that packet type.
- With discovery enabled and a known route, forwarding is still limited to matching candidate
  sides after applying the active route policy.

Side TX handlers are either:

```
Fn(&[u8]) -> TelemetryResult<()>
Fn(&Packet) -> TelemetryResult<()>
```

Sides also carry link scope in their options:

- `link_local_enabled: false` (default): normal network-capable side.
- `link_local_enabled: true`: software-bus / IPC side for link-local-only endpoints.

Reliable delivery (`reliable: Ordered` or `reliable: Unordered` in the schema) is only applied when:

- the router config enables reliable (`RouterConfig::with_reliable_enabled(true)`), and
- the side is marked reliable (`RouterSideOptions { reliable_enabled: true }`), and
- the side handler is **packed** (internal reliable control packets travel on the wire).

`RouterSideOptions` defaults to `reliable_enabled: false`, so reliability is opt-in per side.

If a side is already reliable (e.g., TCP), disable reliability on that side to avoid redundant checks.

## Discovery

The router has a built-in internal control path for discovery:

- `SEDSNET_DISCOVERY` endpoint and `SEDSNET_DISCOVERY_ANNOUNCE` type are built in.
- When `timesync` is also enabled, `SEDSNET_DISCOVERY_TIMESYNC_SOURCES` is also built in.
- `SEDSNET_DISCOVERY_TOPOLOGY` is also built in and carries the transitive router graph.
- `SEDSNET_DISCOVERY_ADDRESS` carries hostname/address ownership for P2P service routing.
- `SEDSNET_DISCOVERY_LEAVE` lets a planned shutdown prune topology immediately.
- Discovery packets are handled internally, not through user endpoint handlers.
- The router keeps soft-state reachability data per side:
  reachable endpoints, reachable time source sender IDs, per-announcer router graphs, and
  last-seen timestamps.
- Once discovery topology exists, unknown user-data routes are not blindly flooded. Discovery and
  other control traffic still propagate so routes can be learned after startup, partition, or
  reconnect.

Discovery advertisements are adaptive:

- Side add / learned-route change / route expiry resets the announce cadence to a fast interval.
- Repeated stable announces back off toward a slower interval.
- Apps normally drive this through `periodic(...)`, or can call `poll_discovery()` directly when
  they want explicit control over discovery maintenance. `announce_discovery()` still forces an
  immediate advertise.
- Apps can inspect the current learned topology with `export_topology()`.

The concrete discovery and router-internal payload layouts are documented in
[Technical-Discovery-and-Internal-Formats](Technical-Discovery-and-Internal-Formats).

## Receive pipeline (rx*)

1) Bytes or packets are accepted immediately or queued.
2) For reliable types, sequence headers are processed first and internal `RELIABLE_ACK` /
   `RELIABLE_PARTIAL_ACK` / `RELIABLE_PACKET_REQUEST` control packets are consumed here.
3) Packet ID is computed for dedupe (unreliable / unsequenced frames).
    - Packed bytes use `packet_id_from_wire` when possible.
    - If wire parsing fails, raw bytes are hashed as fallback.
4) Duplicates are dropped: application frames (best-effort and reliable) by their source's
   anti-replay window (see "Duplicate suppression"), control frames and frames without an origin
   by the recent‑ID cache. A relay drops a duplicate before forwarding it, so copies are never
   amplified.
5) Local handlers are invoked with retries.
6) Built-in discovery packets are learned internally when enabled.
7) Packets that require remote forwarding are forwarded according to the active route rules, the
   discovery/path-selection state, and any frozen wire-contract destination holder set carried by
   that packet.

## Forwarding rules

A packet is eligible for forwarding when at least one destination endpoint is not handled purely
locally and the active side policy still leaves an eligible remote path.

With discovery enabled, forwarding also consults the learned side map:

- If candidate sides are known for one or more packet endpoints, the router forwards only to those sides.
- If the packet carries frozen destination sender hashes from its wire contract, local delivery and remote forwarding are further narrowed to only those intended holders.
- Once discovery topology exists, user data with no matching known side is not forwarded by
  fallback. Discovery/control traffic still propagates so routes can be learned, and explicit route
  policy can still intentionally select a side. Before any discovery topology has been learned,
  legacy single-side fallback remains available for simple non-discovery deployments.
- Link-local-only endpoints are only forwarded to sides marked `link_local_enabled: true`.
- P2P service frames (`SEDSNET_P2P_MESSAGE`) use frozen target-sender hashes and service ports
  instead of endpoint overlap, so a bound service can receive byte payloads by hostname/address
  while broadcast telemetry keeps using endpoint subscriptions.
- If typed route overrides exist for `(source side or local TX, packet type)`, only those enabled
  destination sides remain eligible before path selection and discovery matching are applied.
- The router applies that typed policy to `SEDSNET_DISCOVERY_TOPOLOGY` before cloning or encoding
  the detailed graph for a side. Disabling the topology type on a constrained egress avoids that
  transient allocation without disabling the smaller discovery address/reachability packets.
- Reliable packets are sent to all known candidate sides for their endpoints.
- Non-reliable discovered traffic is scheduled frame by frame onto the redundant path with the
  earliest expected delivery (see [Multipath scheduling](#multipath-scheduling)).
- For time sync traffic, exact discovered source IDs win over generic `SEDSNET_TIME_SYNC` endpoint matches
  when the router knows which source it currently wants to talk to.
- Source-side `SEDSNET_TIME_SYNC_RESPONSE` traffic is returned to the requesting ingress side rather than
  broadcast.

## Transmit pipeline (log*, tx*)

- `log*` builds a packet from typed data, validates it, and packs it.
- `tx*` accepts a packet or packed bytes and forwards them.
- Queue variants defer the work until `process_tx_queue()` or `process_all_queues()`.
- `periodic()` bundles the built-in maintenance polling with queue draining.
- `periodic_no_timesync()` skips the time-sync maintenance phase while still running discovery and
  queue draining.
- `announce_discovery()` queues a discovery advertisement immediately.
- `poll_discovery()` queues one only when the adaptive cadence says it is due. On reliable packed
  sides, a newer periodic snapshot is coalesced while any reliable discovery frame from the prior
  snapshot is awaiting its hop ACK; retransmit recovery therefore gets bounded link capacity before
  another topology refresh is admitted.
- Topology changes publish an address/ownership summary and a node delta. Additions and changes
  upsert only their named nodes, removals carry named tombstones, and the idempotent delta is sent
  three times with exponential discovery backoff. An infrequent full snapshot remains as repair
  without treating every change as a blank-slate discovery cycle.
- `export_topology()` snapshots the current learned route map and announce cadence, including
  discovered time source IDs, the top-level `routers` graph, and per-side announcer detail.
- `note_side_link_probe_sample()` seeds adaptive path selection from a transport-measured bring-up
  or runtime probe without emitting synthetic library probe frames.
- `set_side_link_estimate(side, rate_bps, latency_us)` declares a side's serialization rate and
  one-way latency; zero leaves either to learning.
- `export_destination_paths()` (hosted builds) reports one-way latency to individual boards over
  each first-hop side.

## Multipath scheduling

When discovery finds the same destination behind several sides (for example an umbilical UART/CAN
link and a radio to the same board) and no explicit route mode is set, each frame goes on the path
where it is expected to arrive first:

```
arrival(side) = max(now, side backlog end) + (router-held bytes for side + frame) / rate
                + one-way latency + loss penalty
```

The router keeps a small link model per side. Hosted builds (`std`) and embedded builds with the
`path-estimation` feature measure everything below; other embedded builds use the declared rate
and latency, probe samples, blocking handler calls and the modelled driver backlog only (no
per-frame division or queue scan, and less flash than the previous adaptive balancer).

- **Rate** (bytes/s): declared with `set_side_link_estimate`, a transport probe
  (`note_side_link_probe_sample`), blocking handler calls (2 ms or longer), or (estimation) clocked
  from refusals: while a driver keeps answering "side tx busy", the bytes it accepted between refusals
  over the time between them is its real drain rate, which can also lower a declared rate. A handler
  that returns at once only bounds the rate from below and seeds an unknown link.
- **Backlog**: each handoff extends the side's modelled serialization end; with estimation,
  frames the router holds pinned to the side after a refusal are added at selection.
- **One-way latency** (declared, or with estimation measured): half the round trip of hop ACKs (frames acknowledged on their first offer),
  time-sync exchanges answered over the side, or the declared value. Samples are min-biased (fall
  fast, rise slowly) so queueing does not inflate the propagation estimate. With estimation a hop
  round trip is timed from the frame's modelled departure (the end of the backlog ahead of it plus
  its own serialization, at most 5 s after the handoff), not from the handoff.
- **Hop retry timer** (estimation): a hop-reliable frame's retransmit interval also starts at its
  modelled departure. A large frame behind a backlog on a slow link (a 1.7 KB schema frame takes
  0.7 s on a 2.4 kB/s radio) is no longer re-sent while it is still waiting to go out, which used to
  saturate the radio with copies for many seconds. The retry window (8 retries) grows by the same
  amount per attempt, so an Ordered hop stream gives up and resynchronises only after an outage
  that long (about 3 s rather than 2 s for a 2.8 KB schema frame on a 16 kB/s link).
- **Loss** (estimation): hop retransmit timeouts that are not explained by modelled queueing; each 1/1024 of
  loss adds about 1 ms of expected-delivery cost. The estimate halves every 5 s without new evidence,
  so a link that stops carrying reliable traffic (and so gets no ACKs to clear it) is not penalised
  for an old timeout forever.
- **Liveness** (estimation): the smoothed gap between frames from known peers on the side. A chatty link
  (gap under 1 s) that goes quiet for 4 gaps (at least 250 ms), or two hop timeouts in a row,
  is *suspect*: it keeps its traffic but each frame is also offered on the best healthy path (else
  the best other live one), unless that path's modelled backlog exceeds 50 ms: an idle path's
  peer is quiet too, and copies would only delay the backup path's own frames. Quiet
  for 16 gaps (at least 1.5 s) it is *down*: traffic moves off it and one probe copy per second
  goes over it. When it is heard again it keeps backup copies for 500 ms before carrying traffic
  alone. Links whose peers rarely talk are judged by discovery leases only.

Because backlogs only grow as frames are assigned, consecutive frames get non-decreasing expected
arrivals: a burst fills the fast path first and only spills the frames that arrive no later over the
slow path, so a receiver consuming in order is not stalled behind the slow path. Light traffic stays
on the lowest-latency path.

- Urgent-class types (`set_type_scheduling_class(ty, -1)`) go on every path, live ones fastest
  first, then any judged down (a path judged down may only be idle; an urgent frame never depends
  on that judgement). The receiver's duplicate filter keeps the first copy; a copy arriving after
  the filter has forgotten the ID (a slow path's backlog) is delivered again, so urgent handlers
  must be idempotent.
- Ordered types keep one path while frames are in flight on it (hop reliable history or modelled
  backlog), since receivers order per link; they move once the old path has drained
  (estimation; otherwise the monotonic expected arrivals keep their order in the model).
- Frames whose end-to-end receipt contract names a single destination are scheduled like any
  other over the sides reaching it (redundant paths to the same board); a contract naming several
  destinations still goes to every candidate side, since the sides may lead to different boards.
  Receipts and replays recover a loss; a copy of every frame on every path used to saturate the
  slow path (with hop retransmits of the copies) and leave it backlogged when the fast path failed.
- End-to-end replays of a single-destination frame, and the first send of an Ordered frame released
  by its predecessor's receipt, take that destination's route plan at the time of sending: over
  redundant paths the one the scheduler expects to deliver first *now* (with a backup copy while
  it is suspect), not the side the destination was first recorded on. (They used to follow that
  recorded side, which was simply the last discovered one: an Ordered stream over an umbilical and
  a radio sent everything after its first frame over the radio, delivering 28 of 160 frames.) An
  Ordered replay (no receipt within the retry interval) also keeps the recorded side, a second
  path whenever the plan picks another, so the head of the stream does not spend its whole retry
  budget on one dead path and fail the queued tail. Replays of a frame with several destinations
  still go only toward those yet to confirm.
- Ordered end-to-end delivery stays stop-and-wait (one frame of each Ordered type in flight from the
  originating router, see the README): over redundant paths every frame now takes the fast path,
  so its throughput is one frame per fast-path round trip, and during an outage one per round trip
  of the surviving path.
- The router orders its own queue (receipts and urgent frames first), not a driver's: a frame
  handed to a side waits behind whatever that side's driver already holds. Declare slow links
  (`set_side_link_estimate`): with an undeclared radio's rate unknown at start-up, the discovery
  schema exchange can fill its driver for seconds, and with learned estimates the far router may
  route its own traffic over the radio. Receipts then queue behind it there, and an Ordered head
  can exhaust its retries during a failover.
- A frame whose contract names only this router, which delivers it locally, is never forwarded. A
  side "reaching" this router does so through another router on a redundant path, and forwarding
  used to loop frames between the two paths until the duplicate filter had forgotten them, so the
  receiver delivered them again seconds later.
- `RouteSelectionMode::Failover` skips a side judged down (estimation) before its discovery lease
  expires.
  `Fanout` and `Weighted` are unchanged.

Every estimate is visible per side in `export_runtime_stats()` (`adaptive`: `capacity_source`,
`latency_us`, `loss_per_1024`, `backlog_us`, `rx_gap_ms`, `health`, ...). Hosted builds also keep a
bounded table (64 rows) of one-way latency to individual boards per first-hop side, learned from
end-to-end receipts and time-sync exchanges, exported by `export_destination_paths()`.

No wire format changes: every signal is an existing frame (hop ACK, receipt, time-sync response,
ordinary traffic and discovery keepalives).

## Queue variants and processing

The router exposes immediate and queued APIs for both RX and TX:

- Immediate: `rx*`, `rx_packed*`, `log*`, `tx*`.
- Queued: `rx_*_queue`, `rx_packed_queue`, `log_queue*`, `tx_queue*`.

Queues are processed using:

- `process_rx_queue()`
- `process_tx_queue()`
- `process_all_queues()`
- `periodic()`
- `periodic_no_timesync()`

This pattern is useful for interrupt-driven systems and for batching work.

All router queue-backed state shares one dynamic `MAX_QUEUE_BUDGET`: RX work, TX work, recent
packet IDs, reliable buffers/replay state, and discovery route/topology state. Recent packet ID
caches preallocate their final storage and reserve that byte cost immediately. The relay uses the
same budget model for its RX/TX/replay queues, recent IDs, reliable buffers, and discovery
topology. Schema admission reclaims queued packets in priority order before refusing an update.
Existing routes are never eviction victims of incoming traffic; oversized metadata changes
are refused transactionally. Silent-peer expiry and explicit leave messages still remove routes.

## Duplicate suppression

Every application frame, best-effort and reliable, carries its origin (originating router's boot
epoch and origin sequence; see Wire Format, "Origin"). Every copy of a frame has the same
origin: the copy on each redundant path or relay, urgent multipath copies, station and N7
re-transmissions of the same bytes, FEC-recovered frames, hop retransmits, end-to-end replays,
released Ordered successors. A receiver keeps one anti-replay window per source address (as in
IPsec/DTLS), shared by all of the source's frames:

- the highest origin sequence accepted from the source and a ring bitmap (RFC 6479) of the
  `RX_REPLAY_WINDOW` sequences at and below it, moving in 64-frame blocks, so between
  `RX_REPLAY_WINDOW - 63` and `RX_REPLAY_WINDOW` of them are tracked. Sequences are 16 bits,
  1..=65535 then 1 again, compared with serial-number arithmetic: a copy would have to be
  32768 of its source's frames late to be misjudged, minutes at any rate SEDSnet carries;
- a sequence whose bit is set is a **duplicate**: not delivered or forwarded again. A reliable
  one is receipted as before, so a sender that missed the receipt stops retrying; a best-effort
  one is dropped silently;
- a sequence below the window floor is **stale**. It is judged by packet ID (the recent-ID
  caches), as a frame without an origin is: a copy those caches still hold is a duplicate,
  anything else is delivered. Stale is never a drop on its own, because the window is judged
  before any authentication and one injected frame with a victim's source address (a new
  boot epoch, a sequence far ahead, a late timestamp) can move it; were stale frames dropped,
  every genuine frame after it would be dropped until the victim rebooted. The price is that a
  stale copy the ID caches have forgotten (a best-effort copy from before a restart, one
  lagging more than the window, or a recorded plaintext frame replayed later) is delivered once
  more. This holds for every type, plaintext commands included: an application must refuse a
  command that is not valid in its current state (arming, state, permission interlocks). A stale frame is usually a copy of a
  frame accepted long ago or a frame the sender has already resolved: the window covers `RX_REPLAY_WINDOW` frames the source originated after it (any
  type, destination or class), longer than the reliable retry lifetime (12 retries x 400 ms
  plus margin, about 6 s at the N0; 512 frames is 75 frames/s for 6 s, 4096 is 680
  frames/s; build an embedded node that hears a faster source, such as a 100 frame/s N6,
  with `RX_REPLAY_WINDOW=1024`). Best-effort copies (relays, multipath, N7) lag far less. A sender that has not
  seen a receipt within its retries reports the frame exhausted, as for any lost frame;
- a new boot epoch means the source restarted: its window starts again from that frame, with
  no delay. The old window is kept for the epoch before, so that epoch's late copies are still
  duplicates and its unseen frames new (a frame injected with a forged epoch therefore cannot
  silence the genuine one); frames of older epochs count as a new boot. Host routers draw the epoch from the OS; embedded boards
  should call `set_boot_epoch` (`seds_set_boot_epoch`) with a boot counter kept in flash or
  backup RAM, or `set_boot_entropy` (`seds_set_boot_entropy`) with a hardware RNG value, before
  creating routers, so an identical reboot does not reuse an epoch. The value must change at
  every boot: a constant one (a chip unique ID alone, a fixed epoch) repeats AEAD seal nonces at
  every boot, because the seal salt follows from it. A source that
  does come back with its previous epoch is still recognised: every copy keeps the timestamp it
  was stamped with, so a frame judged duplicate or stale but stamped later than every frame
  accepted from the source cannot be a copy; the window restarts at it (`epoch_reuses`), and
  frames stamped at or before the previous run's newest are that run's copies (stale). Until a
  restarted board's clock passes its previous run's newest stamp (a network-time board: once it
  is synchronised again) its frames are judged by packet ID, so give boards entropy;
- this router's own frames coming back (a loop, a reflection: its source address and boot
  epoch) are dropped as `echoes`; its own sends are not recorded anywhere;
- up to `RX_REPLAY_PEERS` sources are tracked (windows allocated as sources appear). A source
  silent for `RX_REPLAY_IDLE_MS` (30 s) may be forgotten to make room. A source arriving while
  every window belongs to a source heard more recently is judged by packet ID (`deferred`), as
  frames without an origin are, rather than evicting a window a late copy may still need;
- a frame whose local handling failed is un-marked, so its re-send is accepted.

Sealed traffic (builds with `cryptography`; without it every frame is judged as above). A
plaintext frame, or a sealed frame that does not open, proves nothing about its source, so it
must not change what a later genuine sealed frame is judged by:

- a sealed frame is opened before its source's window is checked (its packet ID is taken by
  opening it), and only a frame that opens moves the window; one that does not open reaches no
  handler, packed handlers included, and is judged by packet ID (a hash of its sealed section,
  the same for every hop encoding). A frame that opened stays marked whatever happens after
  (a failed onward send cannot make a copy new); a failed local handler un-marks it as above;
- the first frame that opens from a source starts its window again (what plaintext marked
  before is not kept), and the source is remembered as sealing, apart from its window (up to
  `RX_REPLAY_PEERS` sources, kept when the window is given to another source; the list never
  shrinks, and more are counted in `sealed_sources_untracked` and treated as plain sources, with
  none of the protection below). From then on its plaintext frames are judged by packet ID alone
  and move no window;
- plaintext of a `RequireOn` type (every type under `ForceAll`) is judged by packet ID alone,
  reaches no local handler or network variable cache, is never receipted (its retries
  neither), is counted in `plaintext_refused` and returns `PermissionDenied`; it is still
  relayed as it came. Plaintext of a `PreferOn` type from a source that seals is delivered (the
  application decides) and counted in `plaintext_downgrades` (`Preferred` mode only);
- for a source that seals, the epochs whose windows are gone are remembered (the last 4, with
  the newest timestamp accepted in each, kept when the window goes to another source). A frame
  of one stamped no later than that run's newest frame is a recorded frame: it starts no window,
  is judged by packet ID and is counted in `old_epoch_frames`. A later boot that draws such an
  epoch again restarts the window once its frames are stamped later than that run's newest
  (until then its frames are judged by packet ID and delivered); a window started again in a
  remembered epoch (that boot, or the source heard again after its window went to another
  source) judges that remembered run's frames by packet ID, never as new. On a restart the window kept
  besides the new one is the newer of the current and the previous epoch's (by newest
  timestamp), so with network-time stamps frames of earlier boots replayed one after another do
  not push the current run's window out. Delivered reliable frames are kept in the packet-ID
  caches over the senders' re-send window (`E2E_RX_SEEN_SLOTS`) as well as in the recent-ID
  cache;
- replay protection for recorded sealed frames reaches only that far: a recorded frame is
  delivered again once its source's windows no longer cover it, its run is not remembered (one
  the receiver never heard, or more than 4 restarts back) and the ID caches have forgotten it
  (best-effort frames accepted by their window are never in the ID caches: such a frame judged
  by packet ID is delivered again each time the ID caches have forgotten it).
  Such a frame of an unremembered run starts a window as a new boot would; a source stamping
  uptime, or one whose clock stepped back, gives no order between runs, so two such frames in a
  row can discard its current run's window. A receiver that restarts has no windows or caches: every recorded sealed frame of the
  source's current run is delivered again once;
- a relay with this build but without cryptography in use (mode `Disabled`, no provider)
  cannot open sealed frames: it judges them by their window, and confirms a duplicate by the
  frame's sealed section, so a frame played ahead under the next origin does not make the
  genuine one a copy. A relay built without `cryptography` cannot tell sealed from plaintext:
  there each frame played ahead under a source's next (epoch, sequence) silences the genuine
  frame with that origin through that relay, and a stream of them silences the source through
  that relay while it lasts (copies via other paths still arrive);
- relays never seal: a sealed frame is forwarded as its source sealed it (only the hop's
  reliable header is rewritten) and plaintext as it came. A receiver opens only a seal whose
  sealer (named in the nonce) is the frame's source address. The hop's reliable header (flags,
  hop sequence, ACK) is outside the authenticated data by design: a party on a link can alter
  it, which affects hop-by-hop delivery on that link (re-sends, hop receipts), never what is
  delivered;
- a router seals at most 2^32 - 1 frames per process: after that every seal fails with an
  error (never plaintext instead) until the process restarts (no rotation of epoch or salt
  yet);
- a router with `cryptography` that cannot open a sealed frame addressed to one of its own
  endpoints (no key, or another key) returns the error before relaying it: that frame does not
  reach the router's other destinations either (a known limit).

Memory: `RX_REPLAY_WINDOW / 8 + 48` bytes per tracked source, allocated exactly as sources
appear: 112 bytes on embedded (window 512, up to 12 sources), 560 bytes on hosts (window 4096,
up to 64 sources); a source that has changed epoch holds a second window (`RX_REPLAY_WINDOW /
8 + 2` bytes, heap) for its previous epoch. With `cryptography` that window holds 8 bytes
more, and each source a sealed frame has opened from (up to `RX_REPLAY_PEERS`) holds 48 bytes
for its sealing state and remembered epochs. All three limits are build-time constants (`RX_REPLAY_PEERS`, `RX_REPLAY_WINDOW`,
`RX_REPLAY_IDLE_MS`; `build.py --env`, CMake `SEDSNET_ENV_<KEY>`). `export_runtime_stats()`
reports `reliable.anti_replay` (own epoch, tracked sources, duplicates, stale, deferred,
restarts, epoch_reuses, echoes, forgotten, and with `cryptography` plaintext_downgrades,
plaintext_refused, sealed_sources_untracked, old_epoch_frames) in Rust, the C runtime stats JSON and Python.

Every frame keeps duplicate protection. The windows replace the recent‑ID cache for every
application frame; the cache (`MAX_RECENT_RX_IDS`, now 32 IDs on embedded, 128 on hosts,
allocated at construction) remains only for what has no origin, and for the receipt
bookkeeping of delivered reliable frames:

- built-in control frames (types 1..=18: end-to-end receipts, time sync, discovery, managed
  variable requests and values, P2P). Their protocols re-send identical bytes on purpose
  (cached receipt replays, managed GET responses that replay the stored value frame) and
  must see such a copy again once the cache has moved on, which an exact window would refuse
  for good;
- hop ACK-only frames (cumulative and idempotent; no origin field);
- frames an application packed under another sender's name, or sealed before handing them
  over (no router may stamp them), and sources beyond `RX_REPLAY_PEERS`. Reliable ones also
  keep the senders' re-send window (`E2E_RX_SEEN_SLOTS`) and the newest IDs per type
  (`ORDERED_RX_STREAMS`), so an Ordered sender's late head re-send is still recognised. (A
  station that injects copies with `pack_packet` sends such frames: prefer the router's own
  stamped bytes.)

Best-effort frames with an origin and this router's own sends no longer pass through the cache,
so neither their packet ID nor the cache scan is computed on those paths, and the cache keeps
far more history for what still uses it than 128 entries shared with all telemetry did.

## Error handling and retries

Local handlers are invoked via `with_retries`:

- Retries up to the active runtime `max_handler_retries` value.
- On permanent failure, the packet ID is removed from the dedupe cache.
- If a `Packet` or envelope is available, the router emits a `TelemetryError` packet to local handlers.

This makes local handlers idempotent: a resent packet can be processed again after a failure.

## Reliability boundary

Reliable delivery now has two layers:

- per-link reliable sequencing, ACKs, packet requests, buffering, and retransmits
- source-to-destination end-to-end verification

With discovery enabled, a reliable packet is still transmitted reliably to every currently known
candidate side for its endpoints. That preserves the previous multi-path reachability behavior.

On top of that, the source router now records each locally-originated reliable packet until every
currently discovered holder for the packet's target endpoints confirms local delivery. The
confirmation path works like this:

- each destination router that locally delivers the packet emits a dedicated end-to-end
  `ReliableAck`
- routers and relays learn reliable return routes from the ingress side of reliable data packets
- those end-to-end acknowledgements are routed only toward the learned return side for that packet
  id
- unrelated sides do not receive the end-to-end acknowledgement
- a publisher known on the ingress segment, or excluded by current route policy,
  does not use the unknown-publisher sole-link fallback; genuinely unknown legacy
  publishers retain that fallback when exactly one eligible side exists
- if one acknowledgement is lost, the source retransmits only toward the destinations that are
  still outstanding instead of replaying to holders that already confirmed delivery
- if discovery later ages out one of those holders, the source removes that holder from the
  pending set so the transaction can complete cleanly after a topology change
- relays prune their learned holder-ACK map against the same discovery expiry so stale
  confirmations do not keep suppressing later forwarding choices

Reliable TX also no longer blocks a side/type stream on one inflight frame. The router keeps recent
sent history per side/type, requests missing ordered sequences explicitly, and requeues requested
retransmits with elevated priority. Ordered receivers buffer later packets that arrive after a gap,
partial-ACK those buffered packets, and request the missing sequence. A partial ACK suppresses the
normal timeout retransmit for that exact packet, but an explicit `RELIABLE_PACKET_REQUEST` can
still replay it. Once the missing packet arrives, the receiver immediately releases the contiguous
buffered run and sends cumulative ACKs. The end-to-end holder verification layer piggybacks on
that model instead of reintroducing a blocking per-side gate.

### Declared urgency, never names

Only what the application declares changes how a type is treated; SEDSnet never looks at a type's
name (since 11.1.0; until 11.0 `ABORT`, `COMMAND` and `*_COMMAND` were special). A type declared
urgent (`set_type_scheduling_class(ty, -1)`, C `seds_dtype_set_scheduling_class`, Python
`set_data_type_scheduling_class`) is never completed by `complete_reliable`
(`PermissionDenied`), never retired from a pending frame's owners while no one else still owes it
(`forget_peer`, the silent-owner rule), never delta-batched, scheduled above SEDSnet's network
control and re-sent on the handoff clock. Schema priority of at least `COMMAND_SCHEMA_PRIORITY`
(128), the `Error` class or a reliable mode keeps a type out of delta batches. The urgent table is
process-wide and holds 8 types; the call returns `false` when it is full, so check it. Every node
that sends, relays or receives a safety type must declare it, relays included: a relay that does not
batches and retires it like ordinary data.

## Default routing model

`Router` and `Relay` now both start from the same full-mesh side graph.

Runtime calls such as `remove_side`, `set_side_ingress_enabled`, `set_side_egress_enabled`,
`set_route`, `clear_route`, `set_source_route_mode`, `set_route_weight`, and
`set_route_priority` shape that graph without rebuilding the instance.

When discovery reports multiple eligible paths for the same endpoint set:

- `Fanout` keeps the current behavior and sends to every eligible path.
- `Weighted` sends one packet on one eligible path using configured per-route weights.
- `Failover` sends only on the lowest-priority eligible path.

Failover health is driven by the existing discovery reachability TTL plus explicit side removal or
ingress/egress disable state. When a preferred path expires or is removed, routing automatically
uses the next eligible path.

For time-sliced radios, return `TelemetryError::Io("side tx busy")` from the side TX callback while
the radio is in an RX window or otherwise unable to accept a frame. The router/relay keeps the work
queued and retries during later queue processing. If the radio driver measures a bring-up probe or
slot throughput, feed that sample into `note_side_link_probe_sample()` so adaptive routing learns
that the radio has less headroom than Ethernet or other high-rate links.


### Optional latest-value packed egress

`latest-value-egress` remains opt-in for one selected packed side. Fresh,
best-effort unordered reports may replace only never-attempted samples of the
same flow. Commands, receipts, managed values and immutable attempted owners
retain their delivery contracts.

Independent canonical discovery catalogs and fresh reports share byte-counted
service earned by actual callback admission. Controls retain their existing
priority. Catalogs transmit in bulk when no fresh report is waiting. Wrapped
frames with dictionary dependencies retain their serialization barriers.

The side keeps four fragment cursors. New independent catalogs leave one
available for late fragmented work; matching live cursors continue to drain.
Known cursor-capacity refusal retains queued work instead of dropping it. An
SDK-owned cursor classification keeps an admitted fragmented report ahead of
new catalog turns, including after partial callback admission or a policy transition. Side
reset or a genuinely new logical report cannot inherit stale classification.
Transfer keys, assembly expiry and queue budgets remain unchanged. This bounds
bookkeeping; it does not promise a universal latency for arbitrarily large or
over-capacity traffic. Packet and queued-item sizes and the four-cursor allocation are unchanged. Fixed
router metadata grows by eight bytes only with the feature enabled on the
measured 32-bit and 64-bit targets.

### Asynchronous packed transport retry ownership

Hosted Rust drivers can opt into `Router::add_side_packed_leased_with_priority_and_options`.
The callback receives `PackedWriteLease` instead of borrowed bytes and retains it
through physical IO. Existing packed callbacks and the wire format are unchanged;
embedded and `no_std` builds have no tracker API or tracker fields.

Call `admit()` when the external queue accepts the write, before publishing it to a
worker. Before capacity or pacing waits, `discard_if_retired()` can consume an
SDK-authorized retirement. Immediately before the first actual write attempt, call
`try_start()` and preserve the lease across errors and partial writes. Report
`report_drained()` only after the complete frame has physically written and drained.
Callback success and removing an item from an application queue do not establish
physical drain. Clones refer to the same logical write; they cannot represent another
queue owner or retransmission. `try_start_batch()` atomically validates and starts a
same-side group; a retired member starts none of its previously unstarted peers.

The SDK tracks its own retry intent and all frozen owner receipts. It does not expose
receipt callbacks or completion IDs to the driver. Retirement requires a genuine SDK
retry, matching canonical bytes and contract, a prior complete physical drain, current
side generation, and external admission before the final matching receipt. First,
started, partial, encoded, ordered-hop, unknown, and over-budget work remains live.
Admission after that receipt is never cancelled retrospectively.

Keep the returned `RetryTracker` with the physical transport. Invalidate its generation
on a known reconnect, peer restart, or lost progress history. Each side registration
has a distinct identity, including reuse of a numeric side ID. Resetting one side does
not invalidate other sides. Limits bound pending bookkeeping and retained drain
history separately; missing evidence or exhausted capacity disables pruning for that
write. The application remains responsible for its bounded external queue, releasing
reservations exactly once, and ordinary state synchronization after a peer restart.
