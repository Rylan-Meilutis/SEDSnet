# Changelog

## 12.0.0 (unreleased)

### Changed

- CMake: embedded builds (`SEDSNET_EMBEDDED_BUILD=ON`) now default
  `SEDSNET_CRATE_TYPE` to `staticlib`, so `build.py` asks Cargo for the C
  static archive only. The CMake target links only that archive; asking for an
  `rlib` as well made rustc skip the `release-embedded` profile's fat LTO, which
  left core/alloc unoptimised in the archive. Host builds keep the normal output
  set. Set `-DSEDSNET_CRATE_TYPE=` (empty) to emit the normal outputs on an
  embedded build. A build directory configured earlier keeps its cached empty
  value until it is reconfigured from scratch or the value is set.

## 11.1.0

**Rebuild every board and the station together.** Breaking for
applications: SEDSnet no longer treats any type specially because of its
name, so every node must declare its safety types urgent (see "Breaking: no
behaviour by type name"). Breaking on the wire for sealed frames only:
end-to-end sealed frames changed format (their associated data and nonce,
and the built-in software cipher's tags; see "Security"), so sealed frames
of 11.0 and 11.1 do not open each other. Plaintext frames, discovery, batch
and bundle frames keep their format, and no C struct layout, symbol or
calling convention changed (the C ABI is the same; new functions only). The
C header states the real types of some returns and arguments, which C++
code that stored those returns as `SedsResult` must follow (see "Header
changes").

Also in this release: fixes for end-to-end reliable recovery across transit
routers, network variable refreshes for late joiners,
`seds_pkt_pack_len`/`seds_pkt_pack`, the payload compression bit embedded
builds advertise, time sync on extreme remote stamps and same-process
address seniority; security fixes for sealing, replay windows and forged
origins (see "Security"); fixes from a stability audit of hostile input,
with fuzz targets (see "Fixed (stability audit)"); honest zstd capability
for C builds and an announcement on unadvertised zstd (see "Added"); and the
post-quantum crypto back ends, stage 1 (see "Added (post-quantum crypto,
stage 1)"; off by default, nothing changes unless enabled). Embedded routers
seal and open frames only with the new `cryptography` feature (CMake
`SEDSNET_ENABLE_CRYPTOGRAPHY=ON`). Duplicate suppression judges stale frames
by packet ID instead of dropping them, urgent command frames included,
and preferred-sealed plaintext from a sealing source is delivered and
counted rather than refused (see "Security").

### Breaking: no behaviour by type name (migration required)

SEDSnet no longer treats any type specially because of its name. Until
11.0 some rules looked at names: a type named `ABORT` was never completed
by `complete_reliable` (or `seds_router_complete_reliable`), never retired
from a pending frame's owners by `forget_peer` or the silent-owner rule,
kept the handoff-based re-send clock, never had its re-send deferred while
a held queue still carried it, and never waited in a delta batch; a type
named `COMMAND` or ending in `_COMMAND` never waited in a delta batch
either. All of these are gone.
Behaviour now comes only from what the application declares:

- **urgent** (`set_type_scheduling_class(ty, < 0)`, C
  `seds_dtype_set_scheduling_class`, Python `set_data_type_scheduling_class`):
  never completed by `complete_reliable` (`PermissionDenied`), never retired
  from its owners while no one else still owes it, never dropped by the
  silent-owner rule, never delta-batched, scheduled above SEDSnet's network
  control, re-sent on the handoff clock;
- **schema priority** at least `COMMAND_SCHEMA_PRIORITY` (128), or the
  `Error` message class: never delta-batched;
- **reliability** (`Ordered` / `Unordered`): never delta-batched; an
  `Ordered` type also keeps a silent owner.

**Migration: every node (end points, relays and hosts) MUST declare its
safety-critical types urgent at start-up and check each call's result**
(`false` means the 8-entry urgent table is full and the type is not
urgent). This includes any type that relied on the old name rules (named
`ABORT`, `COMMAND` or ending in `_COMMAND`): undeclared, it is now
completed, retired and batched like ordinary data, on relays too. Declare
the same set on every node, since relays apply these rules to the frames
they carry. A type whose frames must never wait in a batch and that is not
urgent needs a schema priority of 128 or more, the `Error` class or a
reliable mode.

### Header changes (ABI unchanged; C++ source may need edits)


- Functions that return a size or count, or a negative `SedsResult` on
  failure, are declared `int32_t` instead of `SedsResult`:
  `seds_pkt_get_typed`, `seds_pkt_header_string`, `seds_pkt_to_string`,
  `seds_error_to_string`, `seds_runtime_device_identifier` and
  `seds_{router,relay}_export_{topology,client_stats,runtime_stats,memory_layout,destination_paths}`.
  Each has an `@return` comment. Same 32-bit value as before; C code is
  unaffected, while C++ code that assigned the result to a `SedsResult`
  needs an `int32_t` (or a cast). The C and C++ wrappers' matching
  functions return `int32_t` as well.
- The `queue` argument of the four `seds_router_log_*_ex` functions is an
  `int` in the library as in the header (it was read as a Rust `bool`, so
  any value other than 0 or 1 was undefined behaviour); 0 sends at once,
  any other value queues.
- Enum-typed arguments are declared with their underlying integer type:
  `profile` is `uint32_t /* SedsSideTransportProfile */` and `mode` is
  `int32_t /* SedsRouteSelectionMode */`. `SedsElemKind` arguments keep the
  enum type (board test mocks declare it) and are documented as 32-bit.
- Host CMake builds define `SEDS_ENABLE_COMPACT_BUNDLE`, as they already
  did `SEDS_ENABLE_FEC`: the host library always exports the compact-bundle
  functions (Cargo default features), but the header hid them unless
  `SEDSNET_COMPACT_BUNDLE=ON`. Embedded builds still need the option.

### Security

- **Build change (embedded):** router end-to-end sealing is feature
  `cryptography`, implied by `std` (hosted builds and Python are
  unchanged) and opt-in on embedded through CMake
  `SEDSNET_ENABLE_CRYPTOGRAPHY=ON` (the option existed but had been a no-op
  since 8.0.0). Everything below that matters only when frames are sealed
  (sealing, opening, the seal nonce counter and salt, plaintext refusal and
  downgrade counting, keeping a sealing source's window for frames that
  open, the software cipher's framing) builds with it, so an embedded image
  that never seals links none of it and pays nothing for it: its image is
  smaller than 11.0's. Without the feature a router takes plaintext of every
  type, forwards sealed frames unchanged (relays need no key), judges every
  frame by its source's window as 11.0 did, and refuses to send `RequireOn`
  types (`BadArg`, as with `Disabled`); the crypto API itself (keys,
  providers, direct seal/open, credentials) is always built. **New:** such a
  build whose compiled schema has a `RequireOn` type, or that registers one
  at run time, says so at start-up through `seds_error_msg` (their
  plaintext is accepted unauthenticated there).
  The perf smoke's default mcu image has no `cryptography`; the
  `mcu[cryptography]` profile gates sealing boards and the crypto.*
  scenarios (also run in CI).
- A single injected frame can no longer silence a source. Duplicate
  suppression runs before any authentication (a sealed frame is judged
  before it is opened, and plaintext has none), and one frame carrying a
  victim's source address and a new boot epoch made the receiver treat the
  victim as restarted: every later genuine frame of the victim, of every
  application type (urgent commands, heartbeats, telemetry), was dropped as
  stale without a receipt until the victim rebooted. A forged sequence far
  ahead, or a forged late timestamp, did the same for up to 32767 of the
  victim's frames. Now, for plaintext and sealed frames alike:
  - a receiver keeps the window of a source's previous epoch when the
    source changes epoch (`RX_REPLAY_WINDOW / 8 + 2` bytes of heap per
    source that ever changed epoch), so frames of that epoch are judged
    exactly: new ones are delivered, copies are duplicates. A genuine
    restart is still accepted at its first frame, with no delay;
  - a frame the window calls stale (below the floor, from a previous run
    with the same epoch, or of the previous epoch with no window) is no
    longer dropped: it is judged by packet ID (the recent-ID caches), as a
    frame without an origin is, on delivery and on the transit path.
  **Behaviour change, plaintext command frames included:** a stale frame is
  delivered (and a reliable one receipted) unless the ID caches still hold
  it. A copy lagging more than the window, a copy from a board's previous
  run that reused its epoch, or a recorded plaintext frame replayed after
  the ID caches forgot it can now be delivered where 11.0 dropped it. This
  applies to every type, launch and abort commands among them: plaintext
  has no authentication, and the application's own interlocks (state,
  arming, permission) must refuse a command that is not valid when it
  arrives. Late copies from before a restart with a new epoch remain
  duplicates. The bytes of plaintext frames are unchanged.
- End-to-end sealing no longer seals one nonce under two associated data.
  The nonce came from the packet alone while the associated data covered
  the hop's reliable header, which the origin writes anew for each side and
  hop sequence and which every relay rewrites; keyed relays also opened and
  sealed frames again. With an AEAD provider such as AES-GCM that leaks the
  authentication key (universal forgery); with ChaCha20-Poly1305 it allows
  forgeries. Now:
  - **Wire change (sealed frames only):** the associated data is the frame
    header without the reliable header (flags, hop sequence, ACK), which is
    per-hop transport state. Everything else, the origin included, stays
    authenticated, and the flags byte still states whether a reliable
    header is present. Sealed frames from earlier versions do not open (and
    the reverse); rebuild the whole stack together.
  - a frame is sealed once, by its origin: a router with the key forwards a
    sealed frame unchanged (only the hop header is rewritten) instead of
    opening and sealing it again under its own key id, also when it
    consumes the frame locally and forwards it on.
  - a receiver refuses a sealed frame whose nonce is not exactly 12 bytes
    before the provider sees it.
- Sealed frames through relays without the key: a reliable frame's hop
  header, rewritten by every relay, made the endpoint's associated data
  differ and the frame failed to open (no test covered reliable sealed
  types through a relay). Fixed by the change above; reliable and
  best-effort sealed frames are now tested through one and two keyless
  relays, with loss and retransmission, and through keyed relays.
- **Wire change (sealed frames only):** seal nonces no longer repeat across
  reboots or backward clock steps. The nonce was the type, source address,
  timestamp and packet nonce, so a board whose clock restarted at boot, a
  clock stepped back, or an application stamping two packets alike sealed
  different plaintext under one nonce. The nonce is now the sealing
  router's source address, its boot epoch and a 48-bit counter that starts
  at a per-boot random salt and advances once per seal; time is not an
  input. Sealing is refused after 2^32 - 1 seals in one process, and on
  embedded builds that called neither `set_boot_epoch` nor
  `set_boot_entropy` before creating the router (their epoch and salt
  would repeat at every identical boot): call one of them before sealing.
  On embedded builds with `set_boot_epoch` (a boot counter) the salt
  follows from the epoch; hosted builds also mix in the operating system's
  randomness, so a process given the same epoch again draws another salt,
  unless the environment variable `SEDSNET_DETERMINISTIC_SEALS` is set
  (test vectors only: the cross-binding runners set it, and the vectors'
  sealed frames are regenerated). When the counter runs out every further
  seal fails with an error (never plaintext instead) until the process
  restarts.
  Packet nonces (the frame's packet-nonce field) are unchanged and never
  rewritten by relays. Each router holds 12 more bytes of RAM.
- Only authenticated frames move a sealing source's anti-replay window
  (builds with `cryptography`; see Router Details, "Sealed traffic"). In an
  earlier 11.1 change the window was judged before a sealed frame was
  opened and put back when it then failed to open; a refused plaintext
  forgery still marked it, and the genuine sealed frame with the same
  (epoch, sequence) arrived as a duplicate: receipted, never delivered,
  which silenced a sealing source, abort commands included. The rollback
  could also be undone by any other check in between, and was applied after
  any error, so a frame delivered before a failed onward send was delivered
  again. Now:
  - a sealed frame is opened before its window is checked (no rollback); a
    frame that does not open is judged by packet ID only and reaches no
    handler, packed handlers included (they used to receive it unopened);
  - the first frame that opens from a source starts its window again, and
    the source is remembered as sealing apart from its window (up to
    `RX_REPLAY_PEERS` sources, kept when the window goes to another source;
    more are counted in `sealed_sources_untracked`). Its plaintext is from
    then on judged by packet ID alone and moves no window;
  - plaintext of a sealed-only type moves no window either, is never
    receipted (its retries neither: a refused retry used to be receipted)
    and updates no network variable;
  - recorded frames of a sealing source's earlier boots no longer discard
    its current run's window. Every frame that opened could start the
    window again, and only one previous epoch's window was kept, so a frame
    of each of two earlier boots, replayed one after the other, discarded
    the current run's window, and most of its frames older than the
    packet-ID caches' horizon could then be replayed. Now, per sealing
    source, the epochs whose windows are gone are remembered (the last 4,
    with the newest timestamp accepted in each, kept when the window goes
    to another source): a frame of one, stamped no later than that run's
    newest frame, starts no window, is judged by packet ID and is counted
    in `old_epoch_frames`. On a restart the window kept besides the new one
    is the newer of the current and the previous epoch's (by newest
    timestamp), not always the current one. A sealing source heard again
    after its window went to another source, or a boot that draws a
    remembered epoch again, starts a window in which that remembered run's
    frames are judged by packet ID, never new;
  - a restart is no longer confirmed by packet ID first (added earlier in
    11.1): it could take the first frame of a board that booted
    identically (same stamp, packet nonce and payload, so the same packet
    ID, under a new epoch) for a copy and receipt it without delivering it.
    Delivered reliable frames are also kept in the re-send-window cache
    (`E2E_RX_SEEN_SLOTS`);
  - a genuine reboot is never stuck: a boot that draws an epoch remembered
    from an earlier run restarts the window once its frames are stamped
    later than that run's newest; until then (a board stamping uptime, no
    network time) its frames are judged by packet ID, delivered, and
    counted in `old_epoch_frames`;
  - **Replay limit, stated plainly:** a recorded sealed frame is
    recognised while its source's current or previous window covers it,
    while its run is remembered, or while the packet-ID caches remember it
    (reliable frames are kept there over the senders' re-send window;
    best-effort frames accepted by their window are not kept there, so a
    recorded best-effort frame judged by packet ID is delivered again each
    time the ID caches have forgotten it).
    Otherwise it is delivered again, and these remain: a frame of a run the
    receiver never heard or no longer remembers (before the receiver
    started, or more than 4 restarts back) starts a window as a new boot
    would; the current run keeps its window when its frames are stamped
    later than the replayed ones (network time), but a source stamping
    uptime has no such order, nor does one whose clock stepped back (its
    recorded frames from before the step can be stamped later than its
    current run), and two such frames in a row can then discard its current
    run's window (as above, before this change). Only `RX_REPLAY_PEERS`
    sealing sources are tracked (12 on embedded, 64 on hosts by default);
    the list never shrinks, and sealing sources beyond it (counted in
    `sealed_sources_untracked`) get none of this: any frame moves their
    window, as for a plaintext source. A receiver
    that restarts has no windows or caches: every recorded sealed frame of
    the source's current run is delivered again once (as in 11.0). The
    application's interlocks must refuse a command that is not valid when
    it arrives, sealed or not;
  - a relay that cannot open sealed frames (this build, mode `Disabled` or
    no provider) confirms a duplicate by the frame's sealed section, so a
    copy played ahead under the source's next origin no longer makes the
    genuine frame a duplicate there (11.0 had this too). **A relay built
    without `cryptography` cannot tell sealed frames apart and keeps 11.0's
    behaviour:** each frame played ahead under a source's next (epoch,
    sequence) silences the genuine frame with that origin through that
    relay, so a stream of them silences the source through that relay for
    as long as it lasts (copies on other paths still arrive). Confirming
    every duplicate by ID would cost those builds speed on every frame, so
    they do not; where this matters, carry sealed traffic over relays built
    with `cryptography`.
- A relay no longer launders plaintext into sealed frames. A keyed relay
  opened another origin's plaintext of a preferred-sealed type and sealed
  it under its own key, so the endpoint accepted the forgery as
  authenticated (and took its source to be sealing). Now a router seals only
  frames it originates (the encoder refuses a seal whose sealer is not the
  frame's source); a relay forwards plaintext as it came. **Wire change
  (sealed frames only):** a receiver opens only a seal whose sealer, named
  in the nonce, is the frame's source address.
- Plaintext where a sealed frame is due is no longer consumed, and no
  longer dropped where it is merely unexpected (authenticate and alarm,
  never drop):
  - plaintext of a `RequireOn` type in every mode, and of every non-control
    type in `ForceAll`, reaches no local handler (`PermissionDenied`,
    counted in `plaintext_refused`); decoded packets from a side are
    refused the same way. It is still relayed to other boards as it came;
  - in `Preferred`, plaintext of a `PreferOn` type from a source a sealed
    frame has opened from is delivered and counted in
    `plaintext_downgrades`, the alarm the application reads before acting
    on such a frame. An earlier 11.1 change refused it.
  `AntiReplayStats` gains `plaintext_downgrades`, `plaintext_refused`,
  `sealed_sources_untracked` and `old_epoch_frames` with `cryptography`
  (Rust, C runtime stats JSON, Python).
- The hop's reliable header (flags, hop sequence, ACK) is outside the
  authenticated data by design (see above): a party on a link can alter it,
  which affects hop-by-hop delivery on that link (re-sends, hop receipts),
  never what is delivered.
- Known limits, for a later release: a router with `cryptography` that
  cannot open a sealed frame addressed to one of its own endpoints (no key,
  or another key) returns the error before relaying it, so that frame does
  not reach the router's other destinations either; and a router whose seal
  counter runs out seals nothing until it restarts (no rotation of epoch or
  salt yet).
- Managed credentials are documented as what they are: the tag is
  HMAC-SHA256 under the root key, a group MAC rather than a signature, so
  every node holding the root key to verify credentials can also issue
  them (Rust, C header, Python and wiki docs; `SECURITY.md`). Signed
  credentials are planned for SEDSnet 12.
- **Wire change (built-in software cipher only):** the software fallback
  cipher now length-frames the nonce, associated data and ciphertext in
  its HMAC inputs (domain labels `SEDS-HMAC-STREAM-2` / `SEDS-HMAC-TAG-2`).
  Without framing, a frame sealed under (nonce, data) opened under any
  other split of the same bytes through the direct seal API. Tags are
  compared with the `subtle` crate (BSD-3-Clause, no_std, new dependency),
  so the comparison cannot be optimised into an early exit. Frames sealed
  with the software key by earlier versions do not open.

### Fixed

- The local time setters (`try_set_local_network_time`, the C
  `seds_router_set_local_network_time`, `_date`, `_time_*` and
  `_datetime*` calls, and the Python `set_local_network_*` methods) return
  `BadArg` (`SEDS_BAD_ARG`; a `RuntimeError` in Python) and change nothing
  when a given field is out of range: month 1..12, day 1 to the month's
  length (February 29 only in a leap year), hour 0..23, minute and second
  0..59, millisecond 0..999, nanosecond below one second. Until now they
  returned success, and a complete date such as day 0 was then dropped when
  the time was read, so the source had no network time and no error. Valid
  dates behave as before. The Rust setters that return nothing now set
  nothing for such a value; `try_set_local_network_time` reports it.
- A receipt lost after a transit router forwarded it is recovered. The
  router answers the publisher's retries from its cache of forwarded
  receipts at most once per `reliable_retransmit_ms` and now up to
  `reliable_max_retries` times per packet (the publisher retries no more)
  instead of a fixed four. After an outage longer than four retry
  intervals behind such a router, the publisher's further retries were
  neither answered nor passed on, so the frame was exhausted after the
  retry limit (lost to an ordered stream as well). The recovery window is
  widened from 4 to `reliable_max_retries` retry intervals. No new traffic:
  each answer still responds to one retry of the publisher.
- A late joiner gets a network variable through a router that forwarded
  the original value without managing the variable. Such a router now
  notes the GET it passes on and lets the replayed value (a duplicate to
  it) through once toward the requester; before, it dropped the replay and
  only a node caching the variable on the joiner's side could answer. Only
  a genuine replay of a frame it accepted before answers: never a stale
  frame (below its source's window or from the source's previous boot) or
  the router's own echo, and a fresh value of the type passing the router
  ends the wait. While no such GET waits, the cost is one atomic load per
  received frame; while one waits, frames skip the plain-transit shortcut
  and take the general receive path. New feature `transit-refresh`
  (implied by `std`; opt-in on embedded with CMake
  `SEDSNET_TRANSIT_REFRESH=ON`): boards that forward between sides (radio
  relays, gateways) enable it to get this fix; single-side boards never
  forward and keep their flash.
- `seds_pkt_pack_len` returns a size that always holds the frame
  `seds_pkt_pack` writes. It counts the packet nonce (up to two bytes) that
  packing adds when the timestamp is not newer than an earlier packet of the
  process, so the packed frame can be up to two bytes shorter, and it no
  longer uses up the timestamp's freshness itself (asking for the size used
  to make the following pack add a nonce).
- `seds_pkt_pack` returns `SEDS_SIZE_MISMATCH` and writes nothing when the
  buffer is smaller than `seds_pkt_pack_len`. It used to return the needed
  size, which callers checking `>= 0` took for success. A NULL buffer or
  length 0 is still a size query and returns the `seds_pkt_pack_len` bound;
  neither the query nor a refused buffer uses up the timestamp's freshness
  any more, so the pack that follows fits.
- Embedded builds advertise zstd payload decoding
  (`LINK_CAPABILITY_PAYLOAD_COMPRESSION`, `0x40`) only after declaring a
  decoder (`init_zstd_workspace` with one, or
  `routing_config::set_zstd_decode_capable(true)`). The `embedded` feature
  now enables `honest-codec-caps`; before, only `batch-delta` and
  `zstd-workspace` did, so every other board advertised the bit, and a
  peer with a payload compression threshold below its frames sent it zstd
  payloads it cannot decode (a G4 board cannot allocate the ~31 KB decoder
  context). Capability bit change: boards without a zstd workspace stop
  advertising `0x40`, and peers send them plain payloads. Hosted builds are
  unchanged. The perf smoke's MCU `leaf.log_text512` baseline moves with it
  (two MCU routers no longer zstd a 512-byte text): 16 % fewer instructions,
  peak heap 32.9 KB -> 2.2 KB, five more allocations per message (more
  fragments).

- Time sync no longer overflows on extreme remote stamps. The exchange
  and the clock fit combined peer-supplied t2/t3 and the monotonic phase
  with plain arithmetic, which panicked in debug builds on corrupt or
  extreme values (for example a huge peer turnaround). It now wraps
  explicitly, as release builds always computed it (no code size or speed
  change there); the exchange's below-minimum deficit stays exact past
  `i64::MAX`, and a responder turnaround span past `i64::MAX` is rejected
  instead of wrapping into range.
- Discovery topology normalisation merges the entries of a duplicated
  sender (the union of their reachable endpoints, time sync sources and
  connections), so the result no longer depends on the input order; before,
  one entry survived, chosen by arrival order and the sort. The duplicate's
  lists move over without copies.
- "Older wins" address and hostname arbitration between routers of one
  process follows creation order. The birth stamp keeps its wire form
  (clock ms * 10^6 + instance sequence) but never falls at or below the
  previous router's, so a router preempted while being created (or on a
  later clock) no longer becomes junior to a router created after it.
  Hosted builds only (a board runs one router; embedded images keep their
  static RAM). Across processes nothing changes.

### Fixed (stability audit)

Malformed or hostile input that a peer, a damaged link or a C caller can
produce. Well-formed frames are unchanged; no frame format, C struct or
symbol changed.

- A compressed payload's logical size (a wire field) is checked against
  what its zstd input can decode to (128 KiB per 3-byte block header)
  before the output is allocated: a 25-byte frame could ask for gigabytes,
  and a size above `isize::MAX` panicked.
- A sealed payload's stated plaintext length above its ciphertext is
  malformed and allocates nothing (it was allocated before the key or tag
  was checked).
- An inline static shape whose byte size overflows (count times element
  size) is a size mismatch: checked builds panicked, release builds wrapped
  and accepted a short payload under the corrupt shape.
- A split FEC repair's announced body length above the largest body a
  sender builds drops the piece; the decoder reserved up to 256 MiB for a
  12-byte piece, on any side, with or without FEC configured.
- C ABI: every entry point accepts NULL for an empty buffer (length 0); it
  called `slice::from_raw_parts(NULL, 0)`, undefined behaviour, including
  for the NULL payload of the header view the library itself hands out.
- C ABI: `seds_fec_decoder_accept_repair` hands rebuilt frames to `out`
  after the decoder is released, so `out` may record them with
  `seds_fec_decoder_accept_source` on the same decoder (aliasing undefined
  behaviour before).
- C ABI: `seds_router_set_sender_id` and `seds_relay_set_sender_id` borrow
  the handle shared like every other entry point; renaming a handle that
  another thread or an ISR was using created an aliasing `&mut`.
- A peer that moves to a new address releases its old one in the address
  book, which kept naming the peer (and stayed allocated) forever.
- A received schema catalog is charged only for what it adds: the merge
  refused any catalog once the registry plus the whole catalog passed the
  budget, even when every entry was already known, so the sender stayed
  without a schema and was asked for its catalog again and again.

### Added

- Honest zstd capability for C builds: CMake option
  `SEDSNET_HONEST_CODEC_CAPS` (Cargo `honest-codec-caps`; always on for
  embedded builds and with batching or the zstd workspace, which imply it)
  and `seds_set_zstd_decode_capable(bool)` / `seds_zstd_decode_capable()`
  (header macro `SEDS_ENABLE_HONEST_CODEC_CAPS`, defined by CMake). An
  embedded board without the zstd workspace that has room on its C heap for
  the ~31 KB decoder context now has a C call to advertise decoding; one
  without room calls nothing and is sent plain payloads. **Behaviour change
  (embedded, from the reliability fixes above):** embedded builds no longer
  advertise zstd decoding until the board says so (or reserves a decoder
  with `seds_init_zstd_workspace`), so peers stop compressing toward boards
  that never declared a decoder.
- A node that receives zstd it does not advertise decoding (a compressed
  payload, or a zstd delta batch) announces itself on every side at its next
  discovery poll, as at start-up. The next waits
  `UNADVERTISED_ZSTD_ANNOUNCE_MS` (1 s); while zstd keeps arriving each wait
  doubles, up to the slow-link full-announcement cadence (120 s), so a sender
  that never learns cannot flood a slow side, and after two quiet waits the
  next episode starts at 1 s again (a clock that steps back also starts
  one). The pending flag shares the capability byte (no static RAM); each
  router keeps 12 bytes of pacing state in its heap. The flag is
  process-wide like the capability: with several routers in one process the
  first to poll announces. This narrows the silent-newcomer
  window on shared buses: a sender that has not heard a node that just
  joined (or whose announcement was lost) learns its capabilities within one
  round trip instead of at the next discovery cadence, and sends plain
  payloads. The payload is still decoded when the node can. Chosen over a
  sender-side grace period, which would delay compression for every node on
  every bus change; this costs one relaxed load per compressed frame
  received, nothing on plain frames, and an announcement only when the
  mismatch happens. Hosted builds without `honest-codec-caps` are unchanged.
- cargo-fuzz targets in `fuzz/` (decoders, discovery payloads, the C entry
  points that take frame buffers, and router/relay RX end to end) and
  `tests/fuzz_regressions.rs`, which replays the committed minimized inputs.

### Added (post-quantum crypto, stage 1)

- Post-quantum crypto back ends, stage 1 of
  `docs/design/pq-crypto-implementation-plan.md` (no wire or router change;
  every feature off by default, 0 B when unused). New module `sedsnet::pq`
  with the `SymmetricBackend`, `KemBackend` and `SignatureBackend` traits,
  `BoardBackend` (RustCrypto SHA-256 / HMAC / ChaCha20-Poly1305, optional
  software AES-256-GCM, optional HASH / AES peripheral callbacks). Features `pq-symmetric`, `pq-aes-gcm-soft`, `pq-kem`
  (ML-KEM-768, vendored mlkem-native v2.1.0), `pq-dsa` / `pq-dsa-verify` /
  `pq-dsa-reduce-ram` (ML-DSA-44, vendored mldsa-native v2.1.0),
  `pq-slh-verify` (SLH-DSA-SHA2-128s, vendored slhdsa-c), `crypto-hw-hash`,
  `crypto-hw-aes` / `crypto-hw-cryp`; matching CMake options
  `SEDSNET_PQ_*` / `SEDSNET_CRYPTO_HW_*`. aws-lc-rs is a dev-dependency used
  only to cross-check the back end in tests; no feature links it into the
  library (AWS-LC's Apache-2.0-only and OpenSSL-licensed parts cannot ship in
  a GPL-2.0-only build). The stage-1 `crypto-aws-lc` feature, its
  `AwsLcBackend` and its operating-system RNG fallback were removed before
  this release (never released).
- Health-checked RNG (`sedsnet::pq::rng`, C `seds_pq_register_trng`,
  `seds_pq_random`, `seds_pq_set_personalization`): TRNG seed and clock
  error flags and health tests (repetition across draws, adaptive
  proportion, a repeated seed) discard bad draws, re-init and retry at most
  three times, then an HMAC-DRBG (SHA-256) produces the output; a failure
  zeroes the output and wipes the DRBG. TRNG, HASH and AES callbacks run
  with no SEDSnet lock held and must not call into SEDSnet. A per-device
  personalisation (device UID, boot counter) separates the streams of two
  boots or devices. The TRNG must deliver at least 4 bits of min-entropy per
  byte (64 bytes per seed); the health tests catch gross failures only.
  There is no operating-system fallback on any target: hosts register an
  entropy source at start-up like boards (Usage-PQ-Crypto shows a
  `getrandom`-backed one), and without one every request fails with
  `RngError::NoSource`.
- The vendored slhdsa-c's global symbols are renamed to `seds_slh_*` at
  build time (`vendor/pq/seds_slhdsa_symbols.txt`), so a firmware function
  such as `sha2_256` cannot replace the verifier's hash at link time;
  `tests/test_pq_symbols.py` checks that no unprefixed global remains.
- Known-answer tests against NIST CAVP / ACVP vectors and the RFC vectors,
  TRNG error-path tests and interoperability tests; `tools/pq-measure/` for
  size, stack and instruction counts on Cortex-M4 / M33 / M7 under QEMU.
  Usage: `docs/wiki/Usage-PQ-Crypto.md`.

### Documented (intended behaviour, now pinned by tests)

- A router whose own handlers serve every endpoint of a type keeps that
  type local; every holder of an endpoint behind different sides gets each
  frame; hostnames two or more hops away resolve to the compact identity
  address; a reliable send with no route fails with `SEDS_IO`; client stats
  exist for hop neighbours only. See Concepts, "Routing rules worth
  knowing", and `tests/routing_semantics.rs`.

### Tests

- The threaded system simulation (`threaded_system_sim_rust`) no longer
  fails at random. It ran its routers and relay on a clock frozen at 0 ms.
  When a sender thread and a worker thread offer frames to the same side at
  once, the side refuses one with a transient "side tx busy" and the router
  requeues it for the next millisecond (`retry_after_ms = now + 1`). A clock
  that never advances never reaches that millisecond, so the frame stayed
  queued; when it was a hop-reliable Ordered frame, the rest of that stream
  stalled behind it (hit counts stopped at 10 or 11). The simulation now uses
  a monotonic clock, as the C system test does, and still requires every
  frame to arrive. The library is unchanged.
- `embedded_dynamic_schema` passes against the repository's test catalog
  and runs in `build.py`. It looked for an application endpoint by an ID
  range from before explicit catalog IDs, and expected a learned definition
  that reuses a compiled ID under another name to replace it. Since 4.3 such
  conflicting identities are rejected, so the test now checks that the merge
  fails with `BadArg` and leaves the compiled entry, its name lookups and the
  retained schema bytes unchanged.
- The varint size test uses a fixed packet nonce instead of the process
  sequence, whose position (one or two varint bytes) depended on test order.
- The unit-test schema registry loads `telemetry_config.test.json` and the
  IPC test schema as it is created, before any test registers types, and
  panics if one fails. It used to load them on first query and drop the
  error, so when the shared fixture ran first the test schema was lost
  silently (it failed with `BadArg` against the fixture's definitions).
- `tests/test_pq_symbols.py` passes on macOS. Mach-O gives every C symbol a
  leading underscore, and the test removed it only from `seds` names, so
  every unprefixed name in the rename list looked stale. On Mach-O objects
  (read from the object file's magic, or on macOS) exactly one leading
  underscore is now removed from every name; ELF handling is unchanged, and
  the name handling is checked with sample `nm` output on every host.

## 11.0.0

**Rebuild every board and the station together; the C ABI and Rust struct
literals changed.**

Major release: router-owned delta batching and zstd from fixed contexts.
Frames that existed in 10.0.x keep their wire format, and a node sends
batches only to peers that advertise them; the version is major because
the C runtime tuning struct and the Rust `RuntimeTuningConfig` grew.

### Breaking changes

- C ABI: `SedsRuntimeTuningConfig` grows by four fields at its end
  (`batch_max_delay_ms`, `batch_bypass_priority`, `batch_max_bytes`,
  `batch_zstd_min_items`) in every build, with or without `batch-delta`.
  `seds_get_runtime_tuning_config` and `seds_set_runtime_tuning_config` read
  and write the new size, so a C or C++ program compiled against the 10.0.x
  header and linked with this library overruns its smaller struct: rebuild
  every C caller against the new header. Code that fills the struct field by
  field must start from `seds_get_runtime_tuning_config` so the new fields
  keep their defaults. Builds without `batch-delta` ignore the four fields
  (they take no RAM there) and read them back as the build defaults.
- Rust: `RuntimeTuningConfig` gains the same four public fields; code that
  builds it with a struct literal needs `..Default::default()` (or
  `config::runtime_tuning_config()` as the starting point).
- Capability bits: with `honest-codec-caps` (implied by `batch-delta` and
  `zstd-workspace`) a node advertises zstd payload decoding only when it can
  do it: hosted builds at once, embedded builds after
  `routing_config::set_zstd_decode_capable(true)` or a successful
  `init_zstd_workspace` with a decoder. Peers then stop sending zstd-compressed
  payloads to embedded nodes that cannot decode them.

### Added

- Router-owned delta batching (feature `batch-delta`, CMake
  `SEDSNET_BATCH_DELTA`): on every side whose live peers all advertise
  `LINK_CAPABILITY_BATCH_DELTA`, data frames wait up to `batch_max_delay_ms`
  (default 0 = off; 50 ms is the radio budget) and leave together in one
  `0x6A` frame of at most `batch_max_bytes` (default 160) and the side's
  `max_frame_bytes`. Items are grouped by stream; later frames of a stream
  are small delta items, and every item is rebuilt byte for byte on receipt,
  so packet IDs, dedupe, hop and end-to-end reliability are unchanged. Outer
  codec per batch: lz-lite (in-tree, no decoder memory), or zstd
  (`batch-zstd`) from `batch_zstd_min_items` (default 32) when both ends can.
  A due batch leaves after the frames already queued in the same service
  pass; a frame that skips the batch sends waiting frames of its type first;
  batches never use the node table; one batch rebuilds at most 8 KiB of
  payload. Relays unpack received batches and batch their own egress per
  side. New APIs: `Router::flush_side_batches`, `Router::side_batch_pending`,
  `Router::next_batch_deadline_ms` (C `seds_router_flush_side_batches`,
  `seds_router_side_batch_pending`, `seds_router_next_batch_deadline_ms`);
  the runtime tuning fields above (also Python `set_runtime_tuning_config`).
  Batches still waiting when a router is dropped are dropped with it: flush
  before shutting down.
- Never batched, so never delayed, whatever the configuration: SEDSnet's own
  control types (acks, discovery, time sync, schema transfer, managed
  variables) by type; reliable types (ordered or unordered); `Error`-class
  types and types named `ABORT`; command types (schema priority at least
  `COMMAND_SCHEMA_PRIORITY` = 128, or a name ending in `_COMMAND`, whatever
  priority a frame was sent with); urgent types; and frames at or above
  `batch_bypass_priority` (default 128; counted as at most 254). The
  per-type exemption is cached; a cached "not exempt" is confirmed against
  the type's reliability and priority, and the router's batch writer refuses
  any frame with a reliable header (`BatchOptions::refuse_reliable`).
- Router ingress refuses group-check batches (bit `0x02`), which no router
  writes, instead of buffering the intact groups of a damaged one.
- zstd contexts from SEDSnet's allocator (feature `zstd-workspace`, CMake
  `SEDSNET_ZSTD_WORKSPACE`): `zstd_codec::init_zstd_workspace` (C
  `seds_init_zstd_workspace`, with `seds_zstd_workspace_sizes` and
  `seds_release_zstd_workspace`) reserves fixed decoder and encoder contexts
  once through zstd's static-context API, sized by an encoder `window_log`;
  zstd no longer calls the C `malloc`. A node advertises zstd decoding only
  with a decoder context and compresses only with an encoder context, so
  boards use zstd where they have the memory for it.
- Honest codec capability bits (feature `honest-codec-caps`) and the batch
  decode bits `LINK_CAPABILITY_BATCH_DELTA`, `_BATCH_LZ`, `_BATCH_ZSTD`.
- `build.py test` checks the batching feature sets and links the
  `zstd-workspace` C API from a build without compact bundles.
- Design: docs/design/batching-and-compression.md (wire format, policy,
  measurements, per-board plan). Compact queue storage is designed and
  approved there (section 16) but not part of this release.

### Fixed

- CMake builds with `SEDSNET_ZSTD_WORKSPACE` but without
  `SEDSNET_COMPACT_BUNDLE` and batching contain the zstd workspace C
  functions their header declares (they failed to link).
- `tests/sole_reference_logger.rs` builds only with time sync, so the
  std-only clippy pass compiles.

### Changed

- Dependency floors: syn 3.0.10 (sedsnet_macros), maturin >= 1.16 (Python
  build requirement), cortex-m-rt 0.7.7 (tools). crc32fast stays at >= 1.5.2.

## 10.0.1

### Fixed

- Relays forward a reliable end-to-end retry whose return route was evicted
  since the previous copy. Other targeted or reliable traffic (a hub
  hears tens to hundreds such frames a second; 32 routes by default) could
  evict the route between retries; the copy relearned it with its replay
  time set to now and the duplicate path then rate-limited the retry against
  that and dropped it, every time, while the churn lasted. A duplicate whose
  route this copy relearns is now forwarded; echoes of a retained route stay
  rate-limited. Test: `origin_stamped_retry_survives_return_route_cache_churn`.

## 10.0.0

Major release: exactly-once delivery for every application frame. SEDSnet 9
suppressed duplicates of reliable frames by origin; best-effort frames
(telemetry, urgent commands, their multipath and relay copies) still relied
on a 128-entry recent-ID cache, which a busy stream outran, so telemetry
could be received twice. Now every application frame carries an origin and
one per-source anti-replay window judges all of a source's frames, replacing
the recent-ID cache for them.

The canonical frame layout changes for every application frame (a new origin
field; the reliable header's origin bit is gone), so 9.x and 10.0 nodes
cannot exchange data frames, and public items change (see Breaking changes).
The whole stack updates together.

### Breaking changes

- Wire: every application frame (every type except the built-in control
  types 1..=18; `TelemetryError`, ID 0, included) carries an origin field
  after the reliable header (or the per-packet fields) and before the
  payload: `epoch: u16 LE`, then `seq: u16 LE` when the epoch is nonzero (an
  unstamped frame carries `00 00`). ACK-only frames never carry one.
  Presence follows from the type ID alone (no flag bit). Reliable header bit
  `0x10` (SEDSnet 9's origin) is now malformed. Compact bundles: elide bit
  `0x80` (`E_ORIGIN_DELTA`) codes an origin as the zigzag delta from the
  previous record's sequence (same epoch). Side-transport COMPACT frames
  carry the field with the payload bytes. Wire vectors are regenerated.
- Cost: 4 bytes per best-effort application frame (reliable frames: same
  size as 9.0, the 4 bytes moved out of the reliable header); about 1 byte
  per record after the first of a source in a compact bundle.
- Behaviour: a duplicate best-effort frame is dropped silently (not
  delivered, not forwarded); a best-effort frame below its source's window
  or from its previous boot epoch is dropped as stale. A relay drops copies
  before forwarding them. A router's own frames that come back to it are
  dropped (`echoes`), and its own sends are no longer recorded for dedupe:
  a frame it originates is new by construction (applications that re-send
  an identical `Packet` get two frames, each with its own origin, as with
  `log`).
- Behaviour: a source arriving while every window is in use is judged by
  packet ID (`deferred`) instead of being dropped unreceipted.
- Rust: `wire_format::rewrite_reliable_header` keeps the origin outside the
  reliable header; `diagnostics::AntiReplayStats` gains `epoch_reuses` and
  `echoes` (exhaustive literals must add them).
- Defaults (embedded): `MAX_RECENT_RX_IDS` 128 -> 32, `E2E_RX_SEEN_SLOTS` 32
  -> 8, `RX_REPLAY_PEERS` 8 -> 12 (every data source now has a window;
  allocated exactly as sources appear). Host defaults are unchanged.

### Migration

- Update every node (boards, ground station, relays) to 10.0 together; a
  9.x node cannot read a 10.0 data frame or the reverse.
- Embedded boards: before creating any router, give the node a boot epoch.
  With a boot counter kept in flash or backup RAM, call
  `seds_set_boot_epoch((uint16_t)(boot_counter % 65535u + 1u))` (Rust
  `sedsnet::router::set_boot_epoch`): every boot is guaranteed an epoch
  different from the previous one. Otherwise call
  `seds_set_boot_entropy(value)` (Rust `set_boot_entropy`) with a hardware
  RNG value, or the MCU unique ID mixed with ADC noise. Without either, a
  rebooted board that draws its previous epoch has its frames dropped as
  copies until their timestamps pass its previous run's newest stamp
  (immediately for a board whose clock is network time once it
  re-synchronises). Both calls share one word of RAM that already existed.
- Ground station and other hosts: nothing to call (host builds draw the
  epoch from the operating system), and the host defaults (4096-sequence
  windows for 64 sources, about 680 frames/s per source) are unchanged.
- Size `RX_REPLAY_WINDOW` per embedded build for the fastest source the node
  receives or relays (that source's combined best-effort and reliable rate x
  about 6 s, plus 64), set with `build.py --env RX_REPLAY_WINDOW=<n>`, CMake
  `SEDSNET_ENV_RX_REPLAY_WINDOW=<n>` or the `RX_REPLAY_WINDOW` environment
  variable at build time. Each tracked source costs `RX_REPLAY_WINDOW / 8 +
  40` bytes of heap.
  - Leaf boards (one path, nothing relayed) may build with
    `RX_REPLAY_WINDOW=256`: 72 B per tracked source, below 9.0's 88 B, so
    with the recent-ID cache (-768 B) and `E2E_RX_SEEN_SLOTS` (-384 B)
    reductions their RAM stays flat or falls. 256 covers about 32 frames/s
    per source for 6 s; frames arriving in order on a single path are
    unaffected by a faster source, only copies lagging more than 192 of
    that source's frames would be dropped as stale.
  - The default 512 (104 B per source) covers about 75 frames/s.
  - The hub, which receives and relays the N6's 100 frames/s, builds
    with `RX_REPLAY_WINDOW=1024` (168 B per source, about 160 frames/s).
- Application-level ingress duplicate filters (for example a radio-ingress
  CRC filter or a handler's packet-ID ring) are no longer needed for frames
  routers originate; keep them only for frames an application packs under
  another sender's name.
- Rust code that builds or exhaustively destructures `AntiReplayStats` adds
  `epoch_reuses` and `echoes`.

### Added

- Origins on best-effort frames: `log`, `tx` and `tx_packed` stamp every
  application frame this router originates (not sealed packed frames, whose
  origin field is authenticated data). `Packet::origin()` (alias of
  `reliable_origin()`), `wire_format::FrameOrigin` (alias of
  `ReliableOrigin`).
- Same-epoch restart recognition: a frame judged duplicate or stale whose
  timestamp is newer than every frame accepted from its source cannot be a
  copy, so the source's window restarts at it (`epoch_reuses`); frames
  stamped at or before the previous run's newest are that run's copies
  (stale). Covers boards that do not call `set_boot_entropy`, once their
  frame timestamps pass their previous run's.
- Runtime stats `reliable.anti_replay.epoch_reuses` and `.echoes` in Rust,
  the C runtime stats JSON and Python.
- `router::set_boot_epoch` (C `seds_set_boot_epoch`, Python
  `set_boot_epoch`): routers created afterwards use exactly that epoch. For
  boards with a boot counter in flash or backup RAM (every boot a different
  epoch, guaranteed), and for reproducible frames (the cross-binding vectors
  use it). It shares the entropy word: no RAM added.

### Changed

- The recent-ID cache now only judges frames without an origin (built-in
  control frames, ACK-only frames, frames packed under another sender's name
  or sealed by the application, deferred sources) and keeps delivered
  reliable IDs for receipts. Best-effort frames with an origin and own sends
  skip it, and their packet ID is no longer computed for dedupe. The
  per-type ordered ID cache (`ORDERED_RX_STREAMS`) likewise only serves
  reliable frames without an origin (a plain `Vec`, allocated only when
  such frames arrive).
- Plain transit (best-effort forwarding) judges frames by origin under the
  same single lock.
- Smaller worst-case stack when a publish must evict from an over-budget
  shared queue (`fair-admission` builds, the boards): the bulk-load scan
  tables are built in their own out-of-line, cold functions (the owner
  scan, the tagged and untagged victim scans) and filled in place instead
  of being returned by value, and hold 16 senders on embedded (32 on host).
  Thumbv7em `release-embedded` (embedded, fair-admission,
  compact-packet-store, zstd-lean), static worst case from
  `make_shared_queue_room_classified`: 4344 -> 2788 B (its own frame 2112 ->
  488 B); from `tx_queue_item_with_flags_at` through it: 5784 -> 3964 B.
  `push_transmit_classified` 992 -> 728 B. Not on the flight computer's
  hot path (no instructions added to logging or receive).
- `tools/wire_v9_to_v10.py` re-encodes captured canonical frames (test
  fixtures) in the SEDSnet 10 layout.

### Measurements

Embedded images (perf-smoke, Cortex-M4, against 9.0.0 measured on the same
toolchain): flash 385728 -> 385280 B (-448, default), 396864 -> 396408
(-456, `fec-xor`), 389008 -> 388576 (-432, `path-estimation`); static RAM
unchanged (708 B; the fixed epoch shares the entropy word). Heap: a new
router 3663 -> 2895 B (-768, the smaller recent-ID cache), a converged pair
23946 -> 22442 B (-6.3 %); per-tracked-source window 88 -> 104 B (timestamp
restart guard). Instructions per operation (default profile; the other two
match within 0.2 point): log -9.6 %, queued log -8.7 %, receive and deliver
-9.6 %, best-effort forwarding -6.2 %, reliable forwarding -8.7 %, backlog
drain -10 %, reliable send and ACK -4.7 %, sealed receive -38 % (no packet
ID, so no extra AEAD open, for dedupe), seal and send -3.4 %; pack +2.6 %,
unpack +1.1 % (the 4-byte field), saturated queue admission +2.5 %, idle
ticks -0.15 %. Two-path simulation (every scenario, declared and learned
links): 0 duplicates in every stream, including the best-effort and urgent
ones (learned urgent under Ordered failover: 4 -> 0).

## 9.0.0

Major release: packet FEC becomes part of the SEDSnet wire standard, and
redundant paths to one node are scheduled per frame by earliest expected
delivery. The whole stack updates together; 8.x nodes are not expected to
interoperate with 9.0 nodes on a side that uses FEC.

### Breaking changes

- Wire: new side-transport frame kinds `0x68` (FEC repair) and `0x69`
  (repair piece), and discovery link capability bits `LINK_CAPABILITY_FEC`
  (`0x0000_0080`, sends repairs from the start) and
  `LINK_CAPABILITY_FEC_DECODE` (`0x0000_0100`, decodes repairs; every FEC
  build sets it). Protected frames themselves are unchanged. A build
  without FEC drops repair frames as unknown kinds.
- Behaviour: packet FEC is on by default on every side of every build with
  the `fec` feature (`default`, `python`, and embedded builds that enable
  it): `SideOptions::fec` defaults to `FecParams::AUTO` (adaptive, sized for
  the link, repairs off until the measured loss reaches 3 %; see Added).
- Rust: `SideOptions` (`RouterSideOptions`, `RelaySideOptions`) has a new
  public field `fec: FecParams` when the `fec` feature is built (it is in
  `default` and `python`). Exhaustive struct literals must add it.
- Rust: `diagnostics::AdaptiveLinkStats` has new public fields
  (`capacity_source`, `latency_us`, `latency_samples`, `loss_per_1024`,
  `backlog_us`, `rx_gap_ms`, `last_rx_ms`, `health`); code that builds or
  exhaustively destructures it must add them.
- New Cargo features: `fec` (in `default` and `python`, opt-in on
  `embedded`), `fec-xor` (implies `fec`), `fec-decode-xor` (receive only)
  and `path-estimation` (implied by `std`, opt-in on `embedded`). CMake:
  `SEDSNET_FEC`, `SEDSNET_FEC_XOR`, `SEDSNET_FEC_DECODE_XOR`,
  `SEDSNET_PATH_ESTIMATION`.
- C: `SEDS_LINK_CAPABILITY_PAYLOAD_COMPRESSION`, `SEDS_LINK_CAPABILITY_FEC`
  and `SEDS_LINK_CAPABILITY_FEC_DECODE` join `SedsLinkCapabilityFlags`; the runtime stats JSON gains per-side
  link-estimate fields.
- Wire: the reliable header of every reliable application frame a router
  originates carries its origin (reliable-header flag `0x10`, then the
  originating router's boot epoch and a per-router origin sequence, `u16`
  LE each: 4 bytes). Receivers suppress duplicates with it (see Fixed). An
  8.x decoder rejects the flag ("reliable header flags").
- Rust: `diagnostics::ReliableRuntimeStats` has a new public field
  `anti_replay: AntiReplayStats`; code that builds or exhaustively
  destructures it must add it. `Packet::data_size` is now the payload
  length itself (the cached field it returned is gone; they were always
  equal).
- Behaviour: redundant discovered paths are no longer balanced by the
  adaptive weighted round robin but scheduled per frame by earliest expected
  delivery (see Changed). Frames whose end-to-end receipt contract names a
  single destination are scheduled instead of copied to every candidate
  path; end-to-end replays and released Ordered successors follow the
  destination's current route plan instead of the side it was first
  recorded on.

### Migration

- Rust: add `#[cfg(feature = "fec")] fec: sedsnet::fec::FecParams::AUTO,`
  (the default) or `FecParams::OFF` to `SideOptions { .. }` literals (or end
  them with `..Default::default()`). `SideOptions::with_fec` exists in every
  build and is ignored without the feature, so it needs no `cfg`.
  `FecParams::default()` is now `FecParams::AUTO` (it was all zeros, `OFF`).
- Embedded boards reachable over more than one path (for example a wired
  link and a radio): enable `path-estimation` (CMake
  `SEDSNET_PATH_ESTIMATION=ON`, about 3.5 KB of flash) and declare each
  link's rate and one-way latency with `set_side_link_estimate`
  (`seds_router_set_side_link_estimate`), at least for radio links. Boards
  with a single path need neither.
- Embedded boards: call `set_boot_entropy` (`seds_set_boot_entropy`) before
  creating routers with a hardware RNG value, ADC noise or a boot counter
  kept in flash. It seeds the boot epoch receivers use to tell a restarted
  board from late copies of its earlier frames; host builds draw it from the
  OS and need nothing.
- FEC is on by default (`FecParams::AUTO`) wherever the `fec` feature is
  built; nothing needs setting. A clean link carries at most one probe
  repair per 8 blocks and per second, and only to a single hop-local peer
  that decodes repairs. To turn it off: per side `with_fec(FecParams::OFF)`
  / `set_side_fec(side, FecParams::OFF)` (C `seds_router_set_side_fec(r,
  side, NULL)`, Python `set_side_fec(side, **sedsnet.FEC_PARAMS_OFF)`); per
  router `set_fec_enabled(false)` (C `seds_router_set_fec_enabled`, Python
  `set_fec_enabled(False)`); per build, leave the feature out.
- Embedded boards choose a build (see `docs/wiki/Build-and-Configure.md`,
  Packet FEC profiles): the radio-relay board `fec-xor` (CMake
  `SEDSNET_FEC_XOR=ON`) and `FecParams::RADIO` on the radio side as before
  (an AUTO compact-bundle side is `RADIO` too); boards that cannot afford
  it keep the `embedded` default without FEC, or `fec-decode-xor` (CMake
  `SEDSNET_FEC_DECODE_XOR=ON`) to rebuild one lost frame per block from a
  peer's repairs without sending any. The flight computer stays without
  FEC (it has about 5.9 KB of flash free).
- Code that counts frames on a side's wire (tests, captures) sees probe
  repairs (`0x68` / `0x69`) on a point-to-point side whose peer decodes
  them; set that side `FecParams::OFF` if it must carry none.
- A writer that sends its own air units (compact bundles) calls
  `fec_protect_frame` (`seds_router_fec_protect_frame`) after each frame it
  writes and `fec_flush_side` (`seds_router_fec_flush_side`) at the end of
  its turn; the router protects the frames it hands a packed side itself.
- C code that uses the FEC API guards it with `SEDS_ENABLE_FEC` (sending:
  `fec` / `fec-xor`) or `SEDS_ENABLE_FEC_DECODE` (counters, decoder and
  helpers: any FEC build), which the CMake interface defines from the
  options (host builds: both).

### Known limitations

- With learned (undeclared) link estimates and a large static schema,
  failover between two paths can still lose frames: Ordered streams, and
  Unordered streams that overload the radio during the outage (330 to 360 of
  360 frames of a 40 Hz stream in the two-path simulation, depending on the
  catalog size and run). None is delivered twice. Declare radio
  links with `set_side_link_estimate`.
- Best-effort urgent frames (no origin) are still recognised by packet ID
  in the recent-ID cache (`MAX_RECENT_RX_IDS`): with learned link estimates
  a copy sent on the path judged down can outlive it and be delivered again
  (as in 8.x; urgent handlers such as ABORT are idempotent). Make a command
  reliable to have every copy suppressed by its origin.

### Added

- Anti-replay windows for reliable application frames: per source, the
  highest origin sequence accepted and a ring bitmap of the
  `RX_REPLAY_WINDOW` before it (as in IPsec/DTLS; RFC 6479). A copy whose
  bit is set is a duplicate (receipted, not delivered); one below the window
  or from the source's previous boot epoch is stale (dropped without a
  receipt); a new epoch restarts the source's window. Build-time constants
  `RX_REPLAY_PEERS` (64 host, 8 embedded), `RX_REPLAY_WINDOW` (4096 host,
  512 embedded; a power of two) and `RX_REPLAY_IDLE_MS` (30000), set with
  `build.py --env` or CMake `SEDSNET_ENV_<KEY>`. RAM: `RX_REPLAY_WINDOW / 8 +
  24` bytes per tracked source (88 bytes embedded, up to 704 bytes; 536
  bytes host), allocated as sources appear. About 3.1 KB of flash on the
  default embedded image; `Packet` keeps its size (the origin replaces the
  cached payload length). Embedded per-operation instructions against 8.1.0+
  the 9.0 changes before it (perf-smoke, Cortex-M4): reliable forwarding
  0.9 % fewer, best-effort logging and receive 0.1 to 0.8 % more, reliable
  send and ACK 0.9 % more, saturated queue admission 1.7 % more.
- `router::set_boot_entropy` (C `seds_set_boot_entropy`, Python
  `set_boot_entropy`), `Packet::reliable_origin` and
  `wire_format::ReliableOrigin`; runtime stats `reliable.anti_replay`
  (own `origin_epoch`, tracked `sources`, `duplicates`, `stale`,
  `deferred`, `restarts`, `forgotten`) in Rust, the C runtime stats JSON and
  Python.
- Packet FEC (`sedsnet::fec`, features `fec` and `fec-xor`): a side sends `r`
  repair frames after every block of `k` frames, and a receiver rebuilds up to
  `r` lost frames per block without a retransmission. Systematic Cauchy
  Reed-Solomon code over GF(2^8) (plain XOR for one repair), tags from each
  frame's own CRC32, rebuilt frames CRC-checked. Hop by hop, outside
  compression, templates, chunking, bundles and E2E sealing; relays rebuild on
  ingress and re-protect on egress with their own parameters and never forward
  repairs. Abort keeps its sticky repetition and is never delayed. See
  `docs/wiki/Packet-FEC.md`.
  - Per-side parameters `FecParams { k, r, flush_ms, window, adaptive }`;
    `FecParams::RADIO` is `k = 2, r = 1, flush_ms = 400`, adaptive.
  - On by default on every link type: every side starts on `FecParams::AUTO`
    (`k = 0, r = 1`, adaptive), resolved per side by
    `FecParams::for_link(max_frame_bytes, compact_bundle)`: compact-bundle
    radio sides `RADIO`; unlimited frames (UART, USB CDC, TCP/UDP) and
    frames of 53 B and up (CAN FD 64 B) `k = 16, r = 1, flush 100 ms`; 29-52 B
    frames a smaller `k` so a repair is two frames; under 29 B (classic CAN)
    off. An AUTO side starts with repairs off and turns them on when the
    measured loss reaches 3 % (back off below 2 %); it sends repairs or
    probes only on a side where discovery shows exactly one live hop-local
    peer that advertises `LINK_CAPABILITY_FEC_DECODE` (a shared bus or a
    peer without FEC gets nothing). Explicit settings (`RADIO`,
    `FecParams::new`) start with their configured repairs as before.
  - Off switches: `FecParams::OFF` per side, `Router::set_fec_enabled(false)`
    / `Relay::set_fec_enabled(false)` per router (C
    `seds_{router,relay}_set_fec_enabled`, `_fec_enabled`; Python
    `set_fec_enabled`, `fec_enabled`), and the build (no `fec` feature).
  - Adaptive repairs (`fec::adapt_repairs`): none below 2 % measured loss
    (probes only), one more above 15 % (full `fec`), none again at 35 % and
    above, from the receiver's own loss estimate or an application hint.
    Probes while repairs are off: at most one per 8 blocks and per second
    (`FEC_PROBE_BLOCKS`, `FEC_PROBE_INTERVAL_MS`), a probe block staying
    open at least 500 ms so a slow link's probe samples several frames; a
    clean CAN FD side carries about 2 probe pieces (under 100 B) per second
    whatever its rate (0.2 % of the frames at 1000 frames/s, 1 % at 200).
    AUTO also reads a short-term estimate over the last ~64 probed frames
    (`FecDecoder::recent_loss_permille`), so repairs come back on within
    about 1-7 s of 5-20 % loss appearing at 200-1000 frames/s (4-15 s at 10
    frames/s); measured in `fec_tests::auto_report`, numbers in the docs.
  - A receiver's loss estimate skips blocks that started before it kept
    frames or were longer than its window at the time (they were neither
    lost nor unrecoverable): a decoder armed by its first repair no longer
    starts with a false 100 % loss sample.
  - `fec-decode-xor` (CMake `SEDSNET_FEC_DECODE_XOR`, C header guard
    `SEDS_ENABLE_FEC_DECODE`): receive-only FEC, rebuilds one lost frame per
    block from any sender's repairs and never sends; `fec_side_stats`, the
    standalone decoder and the helpers only.
  - Split repairs (`0x69`) for sides whose `max_frame_bytes` cannot hold a
    whole repair.
  - `LINK_CAPABILITY_FEC` in discovery arms the receiver before the first
    block.
  - Hop-reliable retransmissions are not protected (the simulation shows
    protecting them costs latency and airtime; see the docs).
  - Every side receive entry runs FEC, including the interrupt entry
    `rx_packed_queue_from_side_isr`: the ISR queues repairs raw (lowest
    priority, no FEC work in the interrupt) and the task-context drain records
    frames and rebuilds lost ones.
  - Rust: `Router`/`Relay` `set_side_fec`, `side_fec`, `fec_side_stats`,
    `set_side_fec_loss_hint`, `fec_protect_frame`, `fec_flush_side`; standalone
    `FecEncoder`/`FecDecoder`.
  - C: `SedsFecParams`, `SedsFecStats`, `seds_{router,relay}_set_side_fec`,
    `_side_fec`, `_fec_side_stats`, `_set_side_fec_loss_hint`,
    `_fec_protect_frame`, `_fec_flush_side`, `_set_fec_enabled`,
    `_fec_enabled`, `seds_fec_encoder_*`, `seds_fec_decoder_*`,
    `seds_fec_is_repair`, `seds_fec_adapt_repairs`, `seds_fec_max_repairs`,
    `seds_fec_params_for_link`, `SEDS_FEC_*` (with
    `SEDS_FEC_PARAMS_{OFF,AUTO,RADIO}_INIT`); CMake `SEDSNET_FEC`,
    `SEDSNET_FEC_XOR`, `SEDSNET_FEC_DECODE_XOR`.
  - Python: the same `Router`/`Relay` methods, `FecEncoder`, `FecDecoder`,
    `fec_is_repair`, `fec_adapt_repairs`, `fec_max_repairs`,
    `fec_params_for_link`, `FEC_*` (with `FEC_PARAMS_{OFF,AUTO,RADIO}`
    dicts for `set_side_fec(side, **...)`), `LINK_CAPABILITY_FEC`,
    `LINK_CAPABILITY_FEC_DECODE`.
  - FEC rows in the cross-binding wire vectors (XOR and Reed-Solomon, whole
    and split), regenerated and decoded by Rust, C and Python.
  - `examples/fec_sim.rs` loss simulation of the radio link (numbers in the
    docs).
  - perf-smoke: `--mcu-features fec-xor` and `--mcu-features fec` profiles
    with their own baseline sections (`mcu[fec-xor]`, `mcu[fec]`) and `fec.*`
    scenarios; `--update` with `--mcu-features` rewrites only that section.
- `Router::set_side_link_estimate(side, rate_bps, latency_us)` / `Relay::set_side_link_estimate`,
  C `seds_router_set_side_link_estimate` / `seds_relay_set_side_link_estimate`, Python
  `set_side_link_estimate` (Router and Relay): declare a side's serialization rate and
  one-way latency (0 leaves either to learning).
- Runtime stats `adaptive` per side: `capacity_source`, `latency_us`, `latency_samples`,
  `loss_per_1024`, `backlog_us`, `rx_gap_ms`, `last_rx_ms`, `health` (Rust
  `AdaptiveLinkStats`, C runtime stats JSON, Python dict).
- Hosted builds: `export_destination_paths()` (Router and Relay; C
  `seds_*_export_destination_paths[_len]`, `[]` without std; Python) reports one-way
  latency to individual boards over each first-hop side from end-to-end receipts and
  time-sync exchanges, with the first hop's capacity estimate (bounded to 64 rows).
- Cargo feature `path-estimation` (CMake `SEDSNET_PATH_ESTIMATION`, build.py
  `--features path-estimation`).
- `src/tests/multipath_sim.rs`: a two-router umbilical-plus-radio simulation reporting path
  use, latency percentiles, head-of-line stall, throughput, failover gap and duplicate
  deliveries (`cargo test --lib multipath_sim::report -- --ignored --nocapture`), with
  regression tests for Ordered bursts and failover, Unordered failover, urgent frames under
  Ordered failover load, and FEC on a lossy radio under failover (Ordered and Unordered
  streams: no duplicates, lost radio frames rebuilt, urgent frames still fastest).

### Changed

- Smaller embedded builds with no slower path: about 4.7 KB less flash on a
  Cortex-M33 board image (4.1 KB on a Cortex-M4 G4 board).
  - The network clock builds its reading in one shared function instead of
    one copy per source filter, choosing each partial field's best source in
    a single pass.
  - Byte rates beyond 18 PB and calendar times beyond year 2554 use one
    out-of-line wide division instead of inline 128-bit divisions.
  - Host names are copied without the core formatting machinery, which no
    longer links into embedded images.
  - The perf-smoke baseline takes the lower flash and instruction counts.
- Redundant discovered paths are scheduled per frame by earliest expected delivery
  (modelled backlog + serialization at the side's rate + one-way latency + loss penalty)
  instead of the adaptive weighted round robin, whose cursor in practice kept every frame on
  the lowest side id. A burst fills the low-latency path and spills only the frames that
  arrive no later over a slower one, so in-order consumers are not held behind the slow
  path; light traffic stays on the lowest-latency path; sustained load uses both paths.
  Urgent-class types go on every path, live ones fastest first, then any judged down.
  Frames whose end-to-end receipt contract names a single destination are scheduled the
  same way; contracts naming several destinations still fan out to every candidate path.
- With `path-estimation` (implied by `std`; opt-in on embedded): one-way latency from
  hop ACK and time-sync round trips (windowed minimum), drain rate clocked from driver
  refusals, loss from hop timeouts, router-held pinned frames counted as backlog, and RX
  liveness: a chatty link gone quiet is suspect (frames also offered on the best healthy
  path), then down (one probe copy per second) until heard again, with a 500 ms backup
  hold on recovery. Ordered types keep one path while frames are in flight on it.
  `RouteSelectionMode::Failover` skips a side judged down before its lease expires.
- Embedded builds without `path-estimation` no longer divide per handed-over frame for a
  non-blocking handler's lower-bound rate (perf smoke: 180-590 fewer Cortex-M4
  instructions per transmit-path operation, receive and idle paths unchanged, image
  424 bytes smaller; each side's link record grows 8 bytes). Enabling
  `path-estimation` on embedded costs about 3.5 KB of flash.
- Embedded cost against 8.1.0 (perf-smoke Cortex-M4 image, same toolchain): the
  default `embedded` image is 4.3 KB smaller (386,920 -> 382,616 B) and takes about
  230-480 fewer instructions per transmit-path operation (`leaf.log_immediate` 25,822 ->
  25,594, `relay.forward_reliable` 145,516 -> 145,035), receive and idle paths within
  0.1 %. `path-estimation` adds 3.5 KB, `fec-xor` 9.7 KB and `fec` 11.3 KB of flash over
  the default image; a side without repairs costs `fec-xor` +47 and `fec` +171
  instructions per logged frame. The perf-smoke baseline takes these numbers (images on
  CI's Arm GNU Toolchain 14.3.rel1, which builds zstd 544 B smaller than GNU Tools for
  STM32 14.3.rel1).
- With FEC and multipath scheduling together, each repair the router sends
  on a side counts in that side's modelled backlog, so the scheduler does not
  keep assigning frames to a radio busy with repairs (two-path simulation,
  radio losing 10 %, umbilical out 3 s, 10 Hz Unordered stream: p50 768 ms ->
  9 ms, p95 2.1 s -> 0.8 s).

### Fixed

- Reliable frames are delivered once however late a copy arrives. The
  receiver used to recognise copies of reliable end-to-end frames in a
  32-entry recently-seen window (`E2E_RX_SEEN_SLOTS`), which a stream of
  about 20 frames/s outran while failing over between two paths. Each copy
  now carries the frame's origin and is judged by its source's anti-replay
  window. Two-path simulation, umbilical out 2 s with urgent commands
  (`multipath_sim::regressions::fast_*_once`):

  | Unordered stream | before (declared / learned links) | after |
  | --- | --- | --- |
  | 4-frame bursts at 10 Hz | 25 / 83 duplicates | 0 / 0 |
  | 40 Hz | 21 / 33 duplicates | 0 / 0 |

  Ordered streams stay at 0. The FEC failover test now runs its Unordered
  stream at 40 Hz (was held at 10 Hz by this limit).

Reliable delivery over redundant paths (umbilical plus radio to the same board). Before/after in
the two-path simulation (`multipath_sim::report`, declared links unless noted):

| case | before | after |
| --- | --- | --- |
| Ordered, 4-frame bursts | 13/160 delivered, p50 2.7 s | 160/160, p50 24 ms, p95 54 ms, all on the umbilical |
| Ordered, saturating | 12/334 | 334/334 (stop-and-wait over the umbilical) |
| Ordered, umbilical out 3 s | 61/180, 40 duplicate deliveries | 180/180 in order, none twice |
| Ordered, same, learned links | 68/180, 40 duplicates | 180/180, none twice |
| Unordered, umbilical out 3 s | p95 3384 ms, head-of-line mean 816 ms, 125 duplicates | p95 794 ms, mean 38 ms, none |
| Unordered, 4-frame bursts | 226 radio copies, 87 duplicates | 1 radio copy, none |

- End-to-end replays, and the first send of an Ordered frame released by its predecessor's
  receipt, followed the side the destination was first recorded on (the last discovered one,
  typically the radio) instead of the scheduler: an Ordered stream sent every frame after its
  first over the radio, with radio round trips per frame, and a replay could stay on a dead path
  until its retries ran out and failed the stream's queued tail. A single-destination frame's
  replays and released successors now take that destination's route plan when sent (the
  earliest expected delivery, with a backup copy while the path is suspect); an Ordered replay
  also keeps the recorded side, a second path whenever the plan picks another.
- Frames with a single-destination end-to-end receipt contract went to every candidate path,
  so the radio carried a copy (and hop retransmits of it) of every frame and was already
  backlogged when the umbilical failed.
- A frame whose contract names only the receiving router was forwarded back toward the sender
  over the other path (the peer reaches this router through it); it looped between the paths
  until the duplicate filter had forgotten it and was delivered again seconds later. It is now
  never forwarded.
- With `path-estimation`, hop retransmit timers and hop round-trip samples start at the frame's
  modelled departure instead of its handoff to the driver (at most 5 s later). A 1.7 KB schema
  frame behind a backlog on a 2.4 kB/s radio was re-sent every 200 ms while still queued, keeping
  the radio saturated through start-up and holding later traffic behind a stale backlog.
  A hop's retry window (8 retries) therefore also grows by each attempt's modelled
  serialization and backlog: about 3 s instead of 2 s for a 2.8 KB schema frame on a
  16 kB/s link, so an Ordered hop stream gives up (and resynchronises) only after a
  correspondingly longer outage. The churn soak's planned reply outage is 6 s (was 3.75 s)
  so it still outlasts that window.
- With `path-estimation`, loss evidence halves every 5 s without new evidence (an idle link got
  no ACKs to clear an old timeout); a suspect path's backup copy goes on the best healthy path,
  else the best other live one, but not onto a path already backlogged more than 50 ms.
- Urgent-class frames also go on paths judged down (a backup radio whose peer is merely quiet
  looks down), so an urgent frame is never left only on a failed path.

## 8.1.0

Wire format unchanged. Rust API, C ABI and Python additions only; nothing
is removed. Python local network-time setters now raise on failure (see
Fixed).

### Added

- Python can register, rotate and remove end-to-end encryption keys:
  `crypto_register_software_key`, `crypto_remove_software_key`,
  `crypto_software_key_registered`, `crypto_clear_software_keys`,
  `crypto_software_available`, `crypto_available`, a Python provider
  (`crypto_register_provider(seal, open)`, `crypto_clear_provider`,
  `crypto_provider_registered`), `crypto_seal`/`crypto_open`, managed
  credentials and the `CRYPTO_*`, `MANAGED_CREDENTIAL_LEN`, `E2E_*` and
  `ROUTER_E2E_*` constants. Keys are `bytes`/`bytearray` only and follow the
  Rust/C limits and errors.
- Rust `crypto::remove_software_key` and `crypto::software_key_registered`;
  `SOFTWARE_KEY_MIN_LEN`, `SOFTWARE_KEY_SLOTS` and `SOFTWARE_TAG_LEN` are public.
  C `seds_crypto_remove_software_key`, `seds_crypto_software_key_registered`,
  `seds_crypto_software_available`, `seds_crypto_provider_registered`,
  `seds_crypto_available` and the `SEDS_CRYPTO_*`/`SEDS_MANAGED_CREDENTIAL_LEN`
  constants.
- C functions the Rust and Python APIs already had: `seds_router_sender_id`,
  `seds_relay_sender_id`, `seds_router_preferred_discovery_master`,
  `seds_router_forget_peer`, `seds_router_request_topology`,
  `seds_router_request_schema`, `seds_router_resolve_address_hostname`,
  `seds_relay_clear_rx_queue`, `seds_relay_clear_tx_queue`,
  `seds_router_configure_timesync_ex`, `seds_router_update_network_time_source`,
  `seds_router_clear_network_time_source`, `seds_router_clear_local_network_time`,
  `seds_router_rx_packed_packet_to_queue[_from_side]_isr` and
  `seds_compact_bundle_unpack`.
- Python methods and functions the Rust and C APIs already had: extra side
  kinds and flags, queue/memory counters, reliable diagnostics, peer and
  discovery management, transport time stamps and side time-sync parameters,
  named network-time sources, `log_string`, schema policy setters, frame
  validation and compact bundles. See `docs/binding-parity.md`.
- Cross-binding wire vectors (`tests/fixtures/cross_binding_vectors.txt`)
  checked by Rust, C and Python tests, and a C/Python API coverage test.

### Fixed

- Relays, and routers with no handler for a frame's endpoints, forward
  E2E-sealed frames unchanged without holding the key; before, a RequireOn
  type failed with `BadArg` at every transit node without crypto.
- Removed and cleared software keys are wiped from memory.
- The Python `RouteSelectionMode` enum was empty (the Rust range had its min
  and max swapped).
- Python local network-time setters raise on failure like the C calls instead
  of ignoring errors; `get_network_variable`'s `stale_after_ms` defaults to
  `None`.
- `sedsnet.pyi` now lists every exported class, method, function and constant.

### Changed

- Embedded builds compile zstd with `ZSTD_DECODER_INTERNAL_BUFFER=1024`
  (in `build.py`'s embedded C flags): the decoder context, allocated for
  each decompression, shrinks from about 94 KiB to 31 KiB. Every valid
  frame still decodes. Opt out with `SEDSNET_EMBEDDED_CFLAGS_AUTO=0`.
- Fewer allocations and instructions per frame: frame headers are built on
  the stack, packed frames are joined with one copy per part, end-to-end
  payloads are sealed in place, owned envelopes allocate once per field,
  route scoring keeps filtered endpoints inline, and link usage rates use
  64-bit division (Cortex-M4: about 7% fewer instructions per logged
  packet and one or two fewer allocations per frame).

### Tooling

- `tools/perf-smoke` builds zstd with the embedded C flags, reports and
  gates the firmware image's flash and static RAM, and `--sizes` checks the
  image without running QEMU.

## 8.0.0

Breaking build change: the `discovery`, `compression` and `cryptography` Cargo
features are removed. Discovery, payload compression and end-to-end payload
cryptography are always built in. Wire format, Rust API and C ABI are
unchanged for builds that already enabled all three (every default, `embedded`
and `python` build).

### Changed

- Discovery, compression and cryptography are no longer optional. Every relay
  computes packet IDs over the logical payload (decompressed and decrypted),
  so a build without them could not de-duplicate or route compressed or
  end-to-end-encrypted frames from its peers; like discovery, they are
  required for routing.
- Manifests that list `features = ["discovery"]`, `"compression"` or
  `"cryptography"` must drop those entries: Cargo rejects unknown features,
  so this is a breaking change for those manifests. The remaining features
  are `std`, `embedded`, `python`, `timesync`, `compact-bundle`, `zstd-lean`,
  `fair-admission`, `latest-value-egress`, `ingress-target-filter`,
  `compact-packet-store` and `compact-packet-compression`.
- `zstd-safe` and `zstd-sys` are regular dependencies. `zstd-lean`,
  `compact-bundle` and `compact-packet-compression` no longer imply
  `compression` or `discovery`.
- CMake: the `SEDSNET_ENABLE_CRYPTOGRAPHY` option is removed. `sedsnet.h`
  always declares the cryptography provider APIs and always defines
  `SEDS_ENABLE_CRYPTOGRAPHY`, so existing `#if defined(SEDS_ENABLE_CRYPTOGRAPHY)`
  code keeps compiling. The C wrapper's default E2E mode is always
  `SEDS_ROUTER_E2E_PREFERRED`.
- `build.py`: `--features cryptography` is no longer accepted. The minimal
  std/discovery-off Clippy checks are replaced by strict `--all-targets`
  Clippy over `--no-default-features` with `std` alone and with `std` plus
  each cheap opt-in feature (timesync, compact-bundle, latest-value-egress,
  ingress-target-filter, fair-admission, compact-packet-store, zstd-lean).

### Removed

- The discovery-off, compression-off and cryptography-off code paths (stub
  codecs, "e2e crypto unsupported" rejections, disabled-E2E fallbacks) and
  the tests that only ran in those builds, including the hop-failure
  contract tests.

### Tests

- The packing/routing memory tests now run in the always-compressing build
  with incompressible payloads. A compression-eligible type pays one
  transient payload-sized zstd output buffer before the frame is built; the
  tests bound it to that one buffer, freed before the frame.
- Tests that use compact bundles or the packet arena are gated on
  `compact-bundle` / `compact-packet-store`, so every minimal std feature
  combination builds warning-free.

## 7.0.3

Patch release: no wire, API or C ABI change; 7.0.x nodes interoperate.

### Fixed

- Frames of one P2P stream leave in the order the application sent them.
  When a side refused a frame ("side tx busy": another thread was inside
  that side's TX callback), the frame was queued for retry and the next
  frame of the stream, sent from another thread once the side was free,
  went out ahead of it: a stream CANCEL refused this way reached the peer
  after the HASH sent behind it. The guard that keeps new frames behind
  queued ones did not see side retries and was skipped for frames sent
  without local delivery, which every P2P send is. Now a refused frame of
  an Ordered type keeps its place toward that side, later frames of the
  type for that side queue behind it, and a direct send also follows a
  frame of the same type already queued (for example by
  `try_queue_prepared_p2p`). This covers every Ordered type without an
  end-to-end receipt owner, including SEDSnet's own Ordered control
  traffic; other types and other sides are not held back, and a refusing
  side is still passed over as in 7.0.1.
- An Ordered hop stream resumes after an outage longer than its retry window
  (8 retries, about 2 s). It used to give up on the frames in flight and then
  stay failed until the side was removed: every later frame of that type on
  that side was refused, one "tx handler failed" error per frame. This hit
  SEDSnet's own Schema and managed-variable streams (and application Ordered
  types on hop-only links); on a radio, a station's Schema stream to a
  hub could stay dead after a few seconds of outage. The exhaustion is
  still reported once and counted, but the stream now asks the receiver where
  it stands (a probe it discards, answered by its cumulative ACK) and resumes
  right after the receiver's last delivered frame once the link is back.
  Frames sent meanwhile wait in the queue in order; nothing is repeated or
  sent into a gap. A frame the side refuses outright and end-to-end sealed
  payloads keep the old failed state.
- The rocket-topology churn soak draws frame loss and outage placement from
  separate random streams, forces an outage longer than the hop retry window,
  and checks that hop streams resume instead of assuming they never give up.

### Changed

- `zstd-lean` supports zstd 1.6.0 as well as 1.5.7: zstd-safe may resolve to
  8.4 and zstd-sys to 2.2 again (held below 8.5 and 2.3). The stubs were
  re-checked against zstd 1.6.0: the replaced structs (`ldmParams_t`,
  `RawSeqStore_t`), prototypes and disabled-state behaviour are unchanged, and
  1.6.0's newly extern LDM gear-hash helpers are only called from
  `zstd_ldm.c`, so that object still stays out of the link. Level-1 frames are
  byte-identical between the two releases, with and without `zstd-lean`; a new
  test decodes frames written by the reference zstd 1.5.7 tool. On
  thumbv7em, an image keeping the whole C API links 336 bytes more flash with
  zstd 1.6.0 than with 1.5.7 under `zstd-lean` (zstd's own growth); the
  feature saves 8.8 KB with 1.6.0 (8.5 KB with 1.5.7).

## 7.0.2

Patch release: no code, wire, API or C ABI change.

### Fixed

- Builds with the `compression`/`zstd-lean` features compile again.
  zstd-sys 2.2.0 (bundling zstd 1.6.0) was published on 2026-11-24 and
  zstd-safe 8.4 requires it; zstd-safe 8.3 also resolves to it. The
  `zstd-lean` stubs are verified against the zstd 1.5.7 internals they
  replace and refuse other versions at compile time, so every fresh build
  with `zstd-lean` (the embedded boards' configuration) failed. zstd-sys is
  now held below 2.2 and zstd-safe below 8.4 until the stubs are re-checked
  against zstd 1.6.

### Changed

- Release workflow: wheels build without sccache (a cache-service outage
  aborted a wheel build), and the Linux i686 wheel is cross-linked with zig
  on the runner instead of inside the manylinux_2_28 i686 container, whose
  package mirror could not be reached.

## 7.0.1

Patch release: no wire, API or C ABI change; 7.0.0 and 7.0.1 nodes
interoperate.

### Fixed

- Router transmission no longer lets one side's refusals starve another
  side. A side handler that refuses a frame (budget, rate limit, a full link)
  left the frame at the head of the queue to be offered again a millisecond
  later; on a slow or loaded CPU each pass's time budget went entirely to
  re-offering those refused frames, so frames for another side behind them
  (for example an umbilical command behind a refused radio backlog) were not
  sent for seconds. Now, once a side's refusals in a pass run longer than
  two clock ticks, the router gives the other sides a turn: one pick that
  passes over the refusing sides' work at or below the refused priority.
  A refusal during the turn extends it and a successful pick ends it; when
  nothing else can go, the refusing side is offered its frames again as
  before. While refusals are cheap the behaviour is unchanged: every frame
  is still offered within the millisecond, higher-priority work is never
  held back by a lower-priority refusal, and order within a side, the
  priority burst and ordered delivery are unchanged. The turn sits outside
  the priority rotation and does not spend or reset the turn owed to lower
  bands.

- A segment proxy (a router that accepted an Ordered end-to-end frame for
  owners behind another side and acknowledged it upstream) no longer drops
  the later frames of that stream when one owner misses every retry of an
  earlier one. Before, the exhausted frame failed its queued tail, as it
  does at the publisher, but the publisher had already been told the
  frames were delivered and never re-sent them: a burst of managed-variable
  writes relayed onto a bus behind one silent or busy owner reached the
  other owners only in part (writes spaced closer than the proxy's retry
  window: 1, 3, 5, 7 of eight writes 1 s apart; only the first of eight
  100 ms apart). Now the owners that missed the exhausted frame are retired
  from the proxy's queued frames of that stream and the rest are delivered,
  in order, to the owners that confirmed it. The exhaustion is still counted
  (`end_to_end_ordered`), the retired owners in
  `silent_owner_retired_ordered`. The publisher's own Ordered streams are
  unchanged: an exhausted frame still fails its tail and reports
  `ordered end-to-end delivery exhausted retries`.

### Changed

- Release workflow: the crates.io step reads every published version from
  the sparse index (falling back to `cargo search`) and treats Cargo's
  "already exists on crates.io index" as already published, so a tag pushed
  after a manual publish no longer fails; Linux i686 wheels build in
  manylinux_2_28 (the manylinux2014 i686 image's CentOS 7 mirrors are gone).
- Tests: fixtures whose behaviour depends on the schema size run against the
  common test schema only, so the full suite passes in any order.

## 7.0.0

Wire format 7: smaller headers for every kind of traffic. **Breaking wire
change:** every node on a network must run 7.0.0 (canonical frames, side
transports, compact bundles, P2P messages and the E2E nonce changed; older
peers reject or misread the new frames). Captured SEDSnet 6 frames can be
re-encoded with `tools/wire_v6_to_v7.py` (same packet IDs).

Measured with the new `tests/wire_overhead_report.rs` (generic schema-hashed
type and endpoint IDs, network-time timestamps, time-base epoch 1), bytes on
the wire per packet:

| Packet | 6.0.3 | 7.0.0 |
|---|---|---|
| telemetry `f32 x3`, canonical (shared CAN bus) | 42 | 37 |
| reliable command `u8 x2`, hop sequence 42 | 36 | 29 |
| reliable command `u8 x2`, end-to-end (unsequenced) | 36 | 28 |
| hop ACK | 24 | 23 |
| time sync announce / request | 39 | 36 |
| time sync response | 55 | 52 |
| discovery topology announce (mean, two-node link) | 64.4 | 60.4 |
| discovery address (mean) | 90.4 | 85.0 |
| telemetry `f32 x3` on a point-to-point templated link (UART/radio, FULL refreshes included) | 37.8 | 22.3 |
| telemetry `f32 x3` in a compact bundle, each record after the first | 18.75 | 15.0 |

Per frame: a COMPACT template frame costs 8-9 bytes besides its payload
(about 24 in 6.0.3: `SDT` magic, kind, flags, a five-byte template id, size,
absolute timestamp, nonce and CRC); a FULL frame adds 3 bytes to the canonical
frame (9 plus a five-byte id); a chunk adds 8 bytes (16 in 6.0.3, 11 in the
unreleased 6.x stream work). On the N5 691-byte / 200 ms radio turn budget,
telemetry `f32 x3` fits 30 packets per turn as templated frames (18 in
6.0.3) and 44 in one compact bundle per turn (35 in 6.0.3; 35 with per-record
CRCs), 220 packets/s. Bulk P2P stream messages over a 192-byte-frame radio
(`tests/p2p_stream_radio_overhead.rs`): 1000 B messages take 1117 bytes on air
in 6 frames (1214.8 in 7 frames in 6.0.3), 2000 B take 2189 (2315).

### Canonical frame

- **Static header first, per-packet fields after.** Type, source address,
  time-base epoch, endpoints and contract (equal for every packet of one
  stream), then timestamp, logical size, nonce and reliable header. Templates
  and bundles replace or elide the static part as a whole.
- **No endpoint count byte.** A schema-default frame carries no count; one
  explicit endpoint is one ULEB128 ID; a counted list carries a ULEB128 count.
  The 32-byte endpoint bitmap encoding is removed.
- **Logical size only when needed.** Written only for compressed or sealed
  payloads; otherwise the payload length is the size.
- **Time-base epoch is a flagged header field** (one byte below 128) instead
  of an epoch-only contract (two bytes). A contract is now carried only for an
  inline shape or frozen targets.
- **Reliable header is always compact** (flags byte plus ULEB128 sequence/ACK
  when nonzero); the "compact reliable header" frame flag is gone. Unknown
  reliable or contract flag bits are rejected.
- **No nonce for fresh timestamps.** A packet created with a timestamp newer
  than every earlier packet of the process carries no nonce; a packet stamped
  in the same millisecond, or with an older stamp, takes the next value of a
  process-wide sequence 1..=16383 (at most two bytes; equal only 16383 packets
  apart). SEDSnet 6 gave every packet a pseudo-random 16-bit nonce (three
  bytes) and could repeat one for two packets in the same millisecond. Time
  sync keeps its own nonce counter.
- **E2E AEAD nonce** now folds in the source address (type XOR rotated source,
  48-bit timestamp, packet nonce), so senders that share a group key never
  depend on random nonces to stay apart. Sealed frames are not compatible with
  6.x.
- The first byte of a canonical frame never has both endpoint-encoding bits
  (`0x60`) set; those values identify side-transport frames. First bytes
  `0xE0..=0xFF` are never used by SEDSnet (reserved for link layers).

### Side transports (UART, radio, CAN)

- **No `SDT` magic.** Side-transport kinds are first-byte values: FULL `0x60`,
  CHUNK `0x61`, BUNDLE `0x62/0x63/0x66/0x67`, COMPACT `0x70..=0x73` (the low
  bits carry the compressed and nonce flags, so the flags byte is gone).
- **Every frame ends in a CRC32 of all its own bytes** (canonical, FULL,
  COMPACT, CHUNK, BUNDLE), so any hop, including a relay or link layer that
  keeps no SEDSnet state, can check it alone; a link layer needs no CRC of its
  own.
- **Small template ids with generations.** Template ids are the lowest free id
  (one byte with the generation for up to 15 templates; 6.0.3 used a five-byte
  hash). A 3-bit generation beside the id changes whenever a FULL frame
  redefines an id or moves its base timestamp, so a receiver holding a stale
  template drops compact frames until the next FULL frame instead of misreading
  them.
- **Timestamp deltas.** A COMPACT frame carries its timestamp as a zigzag
  delta (usually two bytes) from its template's base timestamp, which only a
  FULL frame sets and which moves (with a forced FULL frame) only when a delta
  would exceed about 17 minutes.
- **Templates need a point-to-point side.** Template ids are side-local, so a
  router uses templates only while discovery shows exactly one live hop-local
  peer on the side, or the side is declared point to point
  (`SideOptions::point_to_point`, `with_point_to_point()`,
  `Router::set_side_point_to_point`, C `seds_router_set_side_point_to_point`).
  Shared buses carry canonical frames (as in 6.x once discovery saw a second
  peer; now also before discovery has heard anyone).
- Sides without templates send bare canonical frames instead of FULL wrappers.
- Chunk frames: kind, 16-bit transfer id, one ULEB128 position and the chunk's
  CRC32 (8 bytes).
- Frames with a reliable header never use templates (unchanged), and the
  timestamp-delta and unchanged-timestamp compact kinds of 6.x are gone (the
  omission options are accepted and ignored).

### Compact bundles

- Records follow the v7 frame: an elide byte can drop the flags, type, source,
  and the whole epoch/endpoint/contract group when equal to the previous
  record; a train of one stream costs a length byte, the elide byte, a one- or
  two-byte timestamp delta and the payload per packet.
- **`BundleWriter`**: fills one bundle up to a caller-given byte budget (a link
  MTU or a radio turn) from frames pushed in priority order;
  `wire_bundle::frame_priority(frame)` gives a frame's transport priority. C:
  `seds_compact_bundle_pack_budget(...)`, `seds_frame_priority(...)`.
- **Per-record CRC option** (`BUNDLE_MARKER_RECORD_CRC`): every record also
  carries its canonical CRC32, so a transport that delivers damaged frames
  still gets the intact records. A bundle always ends in its own CRC32.
- A record (or delivered frame) the receiver refuses no longer stops the rest
  of the bundle.
- The node-table check is 16 bits (was 8).

### P2P streams

- **Compact P2P message and stream framing.** The P2P message header is a tag
  byte (format version 2; a stream bit and the stream flags), ULEB128 ports and
  hostname length, the 4-byte source address and the hostname. The body runs to
  the end of the packet payload, so neither layer repeats a length. Stream
  frames are marked by the tag instead of an in-band `SDSP` magic and carry
  ULEB128 stream ids and sequence with no separate magic, version, flags or
  length: 41 to 18 bytes per message (4-character hostname).
- **P2P envelopes omit their endpoint list.** Like the reliability controls,
  `P2pMessage` has a protocol-defined endpoint, so frames carrying a target
  contract no longer repeat it.
- **Compact reliable header omits a zero sequence.** Unsequenced end-to-end
  wrappers on hops without hop reliability are one byte.

### Robustness

Unchanged guarantees, rechecked under test: one CRC32 check per frame per hop
(every frame kind; a damaged compact frame is rejected before it may reclaim
memory or refresh liveness), loss and reboot recovery of template dictionaries
(periodic FULL refresh, generations, unknown templates dropped without a
transport error), schema-change recovery, reliable delivery, priority and
fairness classification (now independent of the removed count byte), and the
bounded-cost queue work of 6.0.3. Time sync is unchanged: over 280 seeded
radio-sim runs the honesty statistics under injected stamp bias are identical
to 6.0.3, and so is the convergence-time distribution after hours-long station
steps (two hard-coded simulation seeds that sat at the edge were replaced or
narrowed; see the test comments).

### API changes

- New `SideOptions::point_to_point` field (struct literals need it or
  `..Default::default()`), `SideOptions::with_point_to_point()`,
  `Router::set_side_point_to_point`, C `seds_router_set_side_point_to_point`.
- New `wire_bundle::BundleWriter`, `wire_bundle::frame_priority`,
  `wire_bundle::BUNDLE_MARKER_RECORD_CRC`; C `seds_compact_bundle_pack_budget`,
  `seds_frame_priority`. `BUNDLE_MARKER`/`BUNDLE_MARKER_TABLE` changed value
  (`0x62`/`0x63`).
- `wire_format::header_size_bytes` now counts the flags byte and the type,
  source, epoch, timestamp and nonce fields (no endpoint count byte; the size
  field is counted by `packet_wire_size` when present).
  `RELIABLE_HEADER_BYTES` remains as the size of the former fixed form.
- `wire_format::rewrite_reliable_header` refuses a rewrite that changes the
  header's encoded size (always the compact form now); use the owned rewrite.
- New `side_peek` classifiers for code that must recognise side-transport
  frames without the former `SDT` magic: `is_side_transport_frame`,
  `is_side_transport_chunk`, `is_side_full_frame`, `is_side_compact_frame`,
  `side_chunk` (CRC checked) and `side_chunk_unchecked` (for frames the node
  built itself), `side_full_frame`, `side_full_frame_prefix`,
  `side_template_id`, and the `SideChunk` view.
- No other public Rust, C or Python signature changed.

### Tools

- `tools/wire_v6_to_v7.py` re-encodes SEDSnet 6 canonical frames and chunk
  transfers in the 7.0.0 layout (same packet IDs); the captured fixtures in
  the test suite were re-encoded with it.

### Embedded size

Linked Release firmware (each board's `origin/dev` firmware image, Cortex-M,
GCC `-Os`, the board's own SEDSnet features) against 6.0.3 and 7.0.0:

| Image | Flash 6.0.3 | Flash 7.0.0 | Change | Static RAM 6.0.3 | 7.0.0 |
|---|---|---|---|---|---|
| N1 flight | 450,284 | 445,908 | -4,376 | 261,352 | 261,352 |
| N1 ground test | 446,896 | 442,516 | -4,380 | 264,460 | 264,460 |
| N2 | 440,504 | 436,152 | -4,352 | 114,216 | 114,216 |
| N3 | 434,316 | 430,124 | -4,192 | 107,036 | 107,036 |
| N6 | 919,112 | 911,096 | -8,016 | 779,648 | 779,648 |
| N8 | 435,136 | 430,848 | -4,288 | 114,296 | 114,296 |
| N5 | 446,936 | 442,656 | -4,280 | 113,908 | 113,908 |
| N4 | 399,500 | 395,336 | -4,164 | 110,496 | 110,496 |

Static RAM is unchanged on every image (16 bytes move from `.data` to
`.bss`): the nonce state is two 32-bit words and the routing-envelope memo's
static shrank to a pointer. Heap: one byte-sized generation per template id
per side.

## 6.0.3

Queue dispatch performance release.

- **Unroutable packets no longer spin the queue.** An accepted reliable packet
  whose destination had no route (for example, the only path to its endpoint
  was down) was put back with a 1 ms retry and re-dispatched in full on every
  pass. Once the pass itself took longer than 1 ms, the retry was always due,
  so every `drain_queues_with_timeout` / `periodic` call spent its whole budget
  re-dispatching it. A node holding 16 such packets spent about 41,000
  instructions per millisecond idle (host count, embedded features); it now
  spends about 1,100. Such packets are now parked:
  - Any routing change (a route learned or expired, a side added or removed,
    route policy changed) makes them eligible at once, so a new route is used
    on the next queue call.
  - As a fallback they are re-checked on a doubling schedule, 1 ms up to
    256 ms.
  - Expiry is unchanged: a re-check never passes the delivery lifetime, so a
    parked packet expires on time. Parked packets keep their queue memory
    charge and priority. Routable traffic is not held behind them.
- **Fewer instructions per forwarded frame.** Measured with the new
  `dispatch_instructions` bench (a relay forwarding a small frame between two
  template links, discovery and time sync on, x86-64 user-space instruction
  counts):

  | Profile | Frame | 6.0.2 | Now |
  |---|---|---|---|
  | embedded features | best effort | 32,100 | 13,000 |
  | embedded features | reliable | 56,000 | 28,000 |
  | embedded features, `opt-level = "z"` | best effort | 44,500 | 17,600 |
  | std | best effort | 39,900 | 15,800 |
  | std | reliable | 69,400 | 35,200 |

  Core locks per forwarded best-effort frame (embedded) went from 49 to 19
  and clock reads from 24 to 9; for a reliable frame 58 to 37 locks and 28 to
  14 clock reads.

  - The routing envelope of a frame was parsed about 20 times on its way
    through the router. Parses are now memoized on the exact header bytes and
    the schema generation, so a frame is parsed about twice. Without `std` the
    memo is one shared try-locked table, allocated on first use (about 300
    bytes of heap).
  - Embedded schema type lookups walked the whole runtime overlay list, twice,
    about ten times per frame. Resolved definitions are now cached per schema
    generation (about 100 bytes of heap, allocated on first use).
  - The queue budget's charge for discovered routes was recomputed over every
    route and announcer on each admission. It is now cached and invalidated by
    any change to the routes.
  - A queue pass whose work empties both queues ends instead of running one more
    idle pass.
  - A plain transit frame (best effort, no owner contract, nothing local to
    deliver) takes a direct path through receive and transmit: one parse,
    no intermediate packet, and the transmit side's admission, statistics and
    encoding each under one lock. Results are identical to the general path
    (differential test).
  - Route plans are cached per frame type, endpoints, owner contract and
    ingress side, and dropped on any change to routes (including expiry by
    time), sides, route policy, schema or this router's name. Plans using
    weighted or adaptive selection, managed variables and reliable packets
    that an owner behind this router already acknowledged are never cached.
    Under test every cached plan is re-derived and compared.
  - A queue pass reads the clock once for its timeout and transmit decisions,
    and its idle checks share locks.
  - Side frame encoding reads the clock once, extracts the link template
    once and builds the frame without temporary allocations.
  - The managed-variable check before routing is a lock-free filter.
- **Bounded cost when the queue budget is full.** Each admission into a full
  shared queue budget used to choose its victim by re-parsing every queued
  frame about three times, so a saturated relay spent 240,000 (embedded) to
  340,000 (`opt-level = "z"`) instructions per received frame and its
  forwarding rate collapsed once frames arrived faster than it could drain
  them. Queued items now keep a cached fairness class (classified once per
  schema generation, held in a lane allocated only while a full queue needs a
  victim and freed when the queue empties, 16 bytes per queued item), and each
  queue keeps a running summary of a single owner's bulk, so a saturated
  admission usually needs no scan. Victim choice is unchanged (differential
  test against classifying every item on the spot).

  | Profile | Saturated admission, 6.0.2 | Now |
  |---|---|---|
  | embedded features | 238,400 | 5,400 |
  | embedded features, `opt-level = "z"` | 339,500 | 7,800 |
  | std | 35,500 | 6,500 |

  The bench's sustained-overload scenario (100 million instructions per
  second, paced clock) at 4,000 offered frames/s: 6.0.2 forwarded 68 (std)
  and 77 (`opt-level = "z"`) frames/s, now 3,998. At 8,000 offered it now
  forwards 2,100-4,600 frames/s (before 10-30).
- Changing the urgent scheduling table now advances the schema generation.
- New internal schema generation counter: every runtime schema change advances
  it, and caches derived from schema lookups compare it before reusing a result.
- Embedded code size: the SEDSnet object grows by about 18.5 KB (thumbv7em,
  `opt-level = "z"`, LTO). Measured in linked Cortex-M firmware it adds about
  10.4 KB of flash over 6.0.2, or about 17.7 KB with `fair-admission`; a
  firmware built at `opt-level = 3` shrank by about 2.3 KB. Static RAM is
  unchanged. Heap: a small
  route plan cache in the router state, one pointer per bounded queue, and
  the victim lane only while a queue is saturated.
- No wire, schema or public API change.

## 6.0.2

Discovery recovery and embedded size release.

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

## 6.0.1

Frame CRC performance release.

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

## 6.0.0

**Breaking wire and API changes (network time steps).** Once network time has
been stepped, frames carry their time-base epoch in the wire contract, which
5.0 decoders reject; every node on a network must update together. Frames
stamped in epoch 0 (no step ever seen) are unchanged. Field fault of
2026-11-16: a station clock 3 h 49 min off was corrected by a 5% slew (76 h),
followers (3% frequency range) fell seconds behind and flickered to
Acquiring, and after a step back a managed network variable refused every later
write as "older".

- A leading node steps instead of slews when a local time source (operator,
  host or GPS time) disagrees by more than `TimeSyncConfig::step_threshold_ms`
  (default 1000 ms), and slews smaller corrections at
  `TimeSyncConfig::reference_slew_ppm` (default 20 ppm, inside the 50 ppm
  drift followers' disciplines allow for) instead of `max_slew_ppm` (5%).
  `max_slew_ppm` now only limits a follower's own phase corrections.
  `Router::set_timesync_steps_allowed(false)` inhibits steps (application-defined phases):
  then even hours are slewed. `set_timesync_step_policy` changes threshold and
  slew in place. `step_local_network_time_ns` returns false while inhibited.
- Network time-base epoch: every step of a leading clock starts a new epoch,
  newer than any it has seen. Followers adopt a newer source epoch at once
  from the first announce or response carrying it and step to the source in
  either direction (a 4 h step: every node, including those behind relays
  and a 30%-loss radio, within 50 ms in under 0.4 s and within 2 ms in about
  4 s in the host sims); relays re-announce it at once, and a node that
  changes epoch sends four announces 150 ms apart. A follower never steps back
  inside an epoch: ahead of its source beyond the threshold it names a newer
  epoch, its requests carry it upstream, and the leader adopts it (a restarted
  station adopts the network's epoch from the first requests; partitions that
  stepped separately under one number reconcile). A follower whose source is
  in an older epoch holds its clock; any packet from a newer epoch makes a
  follower ask its source at once. Exchange stamps never mix time bases.
- `Packet::time_epoch` / `with_time_epoch` / `time_epoch_stated`; routers
  stamp their epoch on the packets they originate (own sender, epoch never
  stated; `with_time_epoch(0)` states epoch 0). C: a nonzero `time_epoch` on a
  view passed in states the epoch. Wire: contract flag `0x08`
  plus a ULEB128 epoch (1..=65534) after the targets, or, when the epoch is
  all the contract carries, a zero contract length followed by the epoch (two
  bytes below epoch 128), folded into the packet
  ID when nonzero; an epoch-only contract freezes nothing (endpoint encoding,
  fairness and latest-value eligibility unchanged). Compact bundles and side
  templates carry it.
- Managed network variables and latest-value egress order one sender's
  updates by `(time_epoch, timestamp)`: a write made after a step back
  supersedes the writer's earlier ones and a late copy stamped before the step
  never re-applies.
- `Router::network_stamp_age_ms(epoch, timestamp)` (`NetworkStampAge`):
  freshness of a stamp translated across the last four epoch changes, or
  `NewerEpoch` / `OlderEpoch`. `network_time_epoch`,
  `network_time_ms_with_epoch`.
- `TimeSyncStatus` adds `epoch`, `newest_seen_epoch`, `holding`, `steps`,
  `last_step` (`TimeSyncLastStep`: delta, `TimeSyncStepReason`, epochs, age)
  and `steps_allowed`; a holding node reports Acquiring.
- C: `SedsPacketView.time_epoch` (filled on views handed out, ignored on views
  passed in), `SedsTimeSyncStatus` epoch/step fields (struct grew),
  `seds_router_set_timesync_step_policy`,
  `seds_router_set_timesync_steps_allowed`,
  `seds_router_get_network_time_ms_with_epoch`,
  `seds_router_network_stamp_age_ms`. Python: `Packet.time_epoch`,
  `Router.timesync_status`, `network_time_epoch`,
  `network_time_ms_with_epoch`, `network_stamp_age_ms`,
  `set_timesync_steps_allowed`, `set_timesync_step_policy`, and
  `configure_timesync(step_threshold_ms=, reference_slew_ppm=)`.
- Command-validity windows: `Router::network_stamp_is_fresh(epoch, ts,
  max_age_ms, max_ahead_ms)` / `NetworkStampAge::is_fresh` (C
  `seds_router_network_stamp_fresh`, Python `network_stamp_is_fresh`).
  `NetworkStampAge::NewerEpoch` now carries `since_ms` (how long ago this node
  first heard of a newer epoch); a newer-epoch stamp is fresh while that is
  inside the window, so a command sent right after a step is not refused by a
  node still re-anchoring. Ordering helpers `compare_network_stamps` (C
  `seds_stamp_cmp`).
  A node with no usable network time of its own (cannot sync, or follows
  unanchored time) judges stamps against the newest plausible-UTC stamp heard
  on any packet, advanced by its monotonic clock, so a node whose source is
  lost still accepts fresh station recovery commands.
- Time sync packets carry a nonce of at most two ULEB128 bytes, so with the
  two-byte epoch a time sync response (its largest time sync frame) grows by at most
  two bytes below epoch 128.
- `Router::raise_network_time_epoch(min)` (C `seds_router_raise_time_epoch`,
  Python `raise_network_time_epoch`): restore an epoch persisted with an
  ordering mark at boot; the network's epoch never falls below it, even after
  every node restarted (step reason `Raised`).
- A leading node adopts an agreeing newer epoch from the first packet it hears
  (a restarted station's own writes order after the network's at once). While
  steps are inhibited, a leader no follower shares a base with yet (a station
  restarted while steps are inhibited) joins the network's time base from a fresh request
  stamp instead of making every follower step (reason `Joined`). A relay that
  passes a follower's newer epoch upstream stamps the request 0 so its own
  clock cannot vouch for that epoch's base.
- Rust API: `TimeSyncConfig` has two new public fields (struct literals need
  `..Default::default()`); `TimeSyncStatus` has new fields;
  `NetworkStampAge::NewerEpoch` is a struct variant; `TimeSyncStepReason`
  gains `Joined` and `Raised`.

## 5.0.0

**Breaking wire changes (time sync and compact bundles).** SEDSnet 4.x and
5.x nodes do not interoperate: the N0, N7 and every board update together.
Time sync uses the same words differently (frames do not grow), and sides
opened with `SideOptions::compact_bundle` carry compact bundles with no
negotiation or fallback. Message schemas, and the framing of sides without
that option, keep their 4.3.14 representations.

- Ask a side for topology as soon as data is heard there from a sender that no
  fresh announcer or topology describes (its route aged out during a cut
  longer than the route TTL), instead of waiting for that sender's next
  discovery packet; while it stays undescribed, ask again after 1 s and 2 s
  (`DISCOVERY_TOPOLOGY_RETRY_MS`, at most three requests), then stop until it
  is described. Announcers still missing their baseline keep the 5 s retry
  (combined round R3-C: the station's ABORT to N1 had no route for 5.6 s and
  N4's latch push was rejected).
- Ask a peer heard again for its topology when no other topology describes it
  with endpoints. A bridge (an N7) that lists a peer it lost with no
  endpoints no longer counts as describing it, so the returning peer is asked
  within the baseline grace and owns the next end-to-end frame for its
  endpoints once its topology arrives (combined round R2-C: N5 addressed its
  Abort push and its readback reply to the N7 alone for 5.4 s after a
  takeover ended).
- A segment proxy acknowledges upstream as soon as it accepts a write and owns
  the downstream delivery as its own contract (own retries, exhaustion and
  silent-owner retirement). A silent or lost downstream owner is the proxy's
  failure, no longer the publisher's. A duplicate that arrives on a side other
  than the first copy's is receipted back on the side it came from, so a
  local owner in a cycle (N0 - umbilical - N1 - CAN - N5 - radio - N0)
  answers the relay that forwarded it.
- `sender_matches_station` / `seds_router_sender_matches_station`: matches a
  fixed station name a board checks by its deterministic compact identity
  when the receiver never learned that address, and refuses when the compact
  value collides with any other name the receiver knows.
  `sender_matches_hostname` is unchanged and still fails closed.
- A writer router answers network-variable requests, replays to new owners
  and re-sends only its own last write (`own_network_variable`), never a
  report it received from another node.
- `side_peek::SideFramePeeker` and `peek_side_frame_type` classify a packed
  side's frames (canonical, FULL, compact, chunk) with their type and
  reliable flags, for egress filters and priority classifiers.
- Reliable deliveries that run out of retries are counted for Ordered and
  Unordered types, end-to-end and per hop (`reliable.exhausted`, C and Python
  runtime-stats JSON); std builds keep the last 8 for
  `take_exhausted_reliable`. Unordered exhaustion still returns no error.
- Time sync frequency uncertainty is bounded by the learned rate plus 1%
  instead of a flat 1%; a follower whose newest sample came from an unsynced
  source widens its holdover the same way, and a source bound above 1 s
  passes through whole. `timesync_status` is a pure read. Under 50% loss the
  reported bound now covers the real error in every state, Acquiring
  included.

- Add `wire_bundle` (feature `compact-bundle`: on by default for std builds,
  opt-in for `embedded`; CMake `SEDSNET_COMPACT_BUNDLE`). A bundle carries
  several canonical frames in one side frame with one CRC32. Each record
  drops header fields equal to the previous record's and carries its
  timestamp and nonce as deltas. Records name sources and frozen target
  hashes by their 1-byte position in a node table that every build shares
  (`set_node_table`, `seds_set_node_table`). A bundle that uses the table
  carries a check byte of the table, and a receiver with a different table,
  or none, drops the bundle rather than guess. The receiver rebuilds every
  canonical frame byte for byte, so packet ids, routing, hop and end-to-end
  reliability and forwarding are unchanged.
- A compact-bundle side hands its writer canonical frames: no header
  templates. Writers pack the frames they already hold, in their own
  priority order, with `pack_bundle` / `seds_compact_bundle_pack`, and keep
  urgent frames (ABORT) standalone. ABORT decodes with no prior state.
- Router receive (`rx_packed_from_side`, `rx_packed_queue_from_side`)
  verifies a whole bundle before it delivers any of its frames.
- Time sync uses NTP interleaved mode in the existing request/response words.
  The response carries the microsecond receive stamp of this request (with the
  responder's sync flag and error-bound code) and the true transmit time of the
  responder's previous response to the same requester. Responder queueing
  becomes turnaround instead of path delay: a 7 s radio queue no longer biases
  the clock. The millisecond 4.x answer and the verified-forward-step path are
  removed.
- Stamps are local bookkeeping: the router stamps time sync frames at handoff
  to the side and at receipt; transports can report the real transmit
  completion (`note_frame_sent`, `seds_router_note_frame_sent`) and receive
  instant (`rx_packed_from_side_at`, `rx_packed_queue_from_side_at`,
  `seds_router_receive_packed_from_side_at`).
- Followers keep 8 samples, reject delay outliers, fit phase and oscillator
  frequency by weighted least squares and slew (they step only before first
  lock or onto a re-anchored source). A 1% HSI is learned and held over.
  Locked followers exchange 4x less often (time sync air at or below 4.3.14).
- `timesync_status` / `seds_router_get_timesync_status`: state (unsynced,
  acquiring, locked, holdover), error bound, pending offset, learned rate,
  stratum, and a one-byte health summary for BOARD_HEALTH spare bits
  (`decode_health_byte`).
- `set_side_timesync_path` / `seds_router_set_side_timesync_path`: per-byte and
  fixed path asymmetry of slow links.
- UTC reference reports: a follower with GPS reports reference UTC minus
  network time in its request (`set_utc_reference_offset`); the source reads
  them (`take_utc_reference_reports`, std). An offset that does not fit is not
  sent.
- `seds_set_clock_us`: an optional microsecond clock for C routers (same epoch
  as the millisecond callback); time sync then stamps at microsecond resolution.
- `step_local_network_time_ns`: a leading station coarse-sets its UTC once.
- A node following a better source keeps its own host time as a candidate
  only; a node disciplined from an anchored source may lead as anchored during
  holdover while its bound is within the lock threshold (N7/N5 bridging).
- Scheduling classes: `set_type_scheduling_class` / `seds_dtype_set_scheduling_class`
  place application types (ABORT, operator commands) above SEDSnet network
  control; time sync, schema and managed variables are 254; acks and route
  discovery stay 255; data is below.
- Reliability: the end-to-end retry interval starts when a leased write
  reports drained, and a held write covers its packet for up to two intervals
  (urgent types, the ABORT class, keep the handoff-based interval: they never
  re-send later than in 4.x);
  `complete_reliable` / `seds_router_complete_reliable` completes one pending
  send on other proof of delivery (never ABORT or urgent types);
  `relayed_frame_satisfied` / `seds_router_relayed_frame_satisfied` lets a
  driver drop a queued relayed copy every owner already acknowledged. A relay
  that receives a duplicate whose every owner already acknowledged answers it
  with the cached receipt (the one back to the sender was lost) instead of
  dropping it: once per retry interval, at most four times per packet.
- Performance: packet timestamps read network time without calendar
  conversions or software 64/128-bit division (Cortex-M4, firmware profile:
  `Router::network_time_ms` 10840 -> about 1800 instructions per call).
  `tools/mcu-icount/count.sh` measures it under QEMU.
- Time sync stamps that contradict the radio: an exchange whose round trip
  measures below the side's physical minimum (beyond twice the stamping
  uncertainty plus 1 ms) proves a stamp wrong and is rejected, never taken as
  a direct crossing; its deficit stays in the error bound while such
  exchanges keep appearing (600 s). `set_side_timesync_stamp_uncertainty` /
  `seds_router_set_side_timesync_stamp_uncertainty` describes each end's
  stamping uncertainty (UART/DMA/ISR latency), which the bound carries.
  Rejections are counted in `RuntimeStatsSnapshot::timesync_sub_minimum_rejects`.
- Time sync over lossy, turn-taking links. The error bound rests on evidence
  only: `set_side_timesync_min_delay` / `seds_router_set_side_timesync_min_delay`
  describes a side's physical minimum one-way delay (besides the per-byte part
  of `set_side_timesync_path`; radio: S6 serial break + 4 ms TX setup), and a
  sample is off by at most half its round trip above that minimum. A window
  with a direct crossing reports a tight bound; one without (every frame
  waited for a turn) reports the half-round-trip bound and Acquiring. A side
  without a described minimum counts every sample as off by its whole half
  round trip. The discipline weights samples by 1/sigma^2 of that error, keeps
  the best (a sample that waited never displaces a direct crossing; equal
  ones rotate; none older than 600 s), and fits frequency and phase with
  worst-case bounds in 64-bit arithmetic. A follower asks twice as often while
  acquiring, at the configured interval while its bound is above 5 ms, four
  times less often only while tighter; never faster than the round trip, and
  a lost exchange no longer forces an immediate request. Host sim
  (`tests/timesync_radio_sim.rs`: N0 - radio - N5 - CAN - N1/N4, crystals
  +160/-90/+45 ppm, turn waits 0-200 ms on half the frames, 0-50% loss): p95
  under 0.6 ms, reported bound 1-6 ms (N5) and 4-6 ms (N1/N4), and in every
  case, including every frame waiting, never below the real error.
- A silent end-to-end owner (a station whose discovery leave was lost) no
  longer holds Unordered deliveries: when an Unordered frame others
  acknowledged runs out of retries, the owners still pending are retired from
  it and from the other pending Unordered frames, and it completes for the
  others. Ordered frames keep their exhaustion semantics (the application
  re-sends from an Ordered exhaustion and the owners that missed it), ABORT and
  urgent frames are never touched, and new frames still go to every owner.
  Counted in `reliable.exhausted` (`silent_owner_*`; the Ordered ones stay 0).
- `Router::forget_peer(hostname)` (discovery, Rust): an application that
  knows a peer is out of range drops its routes now, as a discovery leave
  does, and retires it from every pending end-to-end frame; a frame owed to
  no one else completes. An ABORT or urgent frame is never completed this
  way: owed only to the forgotten peer, it keeps retrying out its span.
- End-to-end dedupe: a reliable end-to-end packet re-sent late (after the
  recent-id ring, 16 ids on boards, has rolled over) is acknowledged again but
  not delivered twice. Each reliable type keeps its last 4 delivered ids
  (16 types, least recently delivered forgotten first), which is exact for
  Ordered streams (one packet in flight per sender), and every reliable
  end-to-end id is also remembered for the senders' re-send window (own retry
  window plus 1 s, at least 6 s) in 32 slots. When those slots are full the
  oldest id is forgotten first, so its late copy can be delivered again as
  before; a new packet is never dropped (an id only matches the same packet).
  A packet whose handling failed is forgotten everywhere, so its retry is
  accepted. Heap per router: at most about 1.2 KB (640 B history, 512 B window).


## 4.3.14

Wire framing, message schemas, configuration fields, C/Python APIs and desktop
behavior retain their 4.3.13 representations. The macro crate remains at 2.2.0.
This release reduces embedded flash so the full `embedded` feature set fits
STM32G491-class boards (measured on a 463.5 KiB application region: from
233,084 bytes over to 6,140 bytes free on stable Rust).

- Build zstd for embedded targets with only the level-1 `fast` block compressor
  and its size-oriented decoder variants (`ZSTD_EXCLUDE_*_BLOCK_COMPRESSOR`,
  `HUF_FORCE_DECOMPRESS_X1`, `ZSTD_FORCE_DECOMPRESS_SEQUENCES_SHORT`,
  `ZSTD_NO_INLINE`, `ZSTD_STRIP_ERROR_STRINGS`, `DYNAMIC_BMI2=0`). Payloads remain
  standard zstd frames and every valid frame still decodes. Opt out with
  `SEDSNET_EMBEDDED_CFLAGS_AUTO=0`.
- Store every crate-internal ordered table in one sorted-`Vec` map/set on
  embedded no_std builds instead of monomorphizing B-tree code per key/value
  pair. Ordering, iteration and entry semantics are unchanged; inserts and
  removals shift entries, which is cheap at embedded table sizes. Desktop/std
  builds keep `BTreeMap`/`BTreeSet`.
- Sort topology boards and links with the existing constant-scratch heapsort on
  embedded builds.
- Add an opt-in nightly route, `SEDSNET_EMBEDDED_BUILD_STD=1` (CMake
  `SEDSNET_EMBEDDED_BUILD_STD=ON`), that rebuilds `core`/`alloc` for size and
  aborts on panic without formatting; it saved a further 36,264 bytes on the
  same board. It is off by default and stable builds are unchanged.


## 4.3.13

Wire framing, message schemas, configuration fields and C event layouts retain their
4.3.12 representations. The macro crate remains at 2.2.0.

- Carry time quality in the announce priority word: bit 63 marks a qualified
  announce, bit 62 marks unanchored (non-UTC) time, bits 36..62 hold the reference
  priority, bits 32..36 the stratum and bits 0..32 the tag of the announcer's own
  source. Numeric order still ranks UTC before unanchored time, then priority, then
  stratum.
- Elect anchored UTC ahead of uptime or other unanchored time regardless of
  configured priority or arrival order. Times before 2020-01-01T00:00:00Z are never
  anchored. Legacy two-word announces with a plain priority are anchored only when
  their time is plausible, at stratum 8.
- Step an unanchored network clock onto UTC from the first anchored announce,
  verified response or local reference; anchored clocks keep the existing slew and
  verified-forward-step policy, and plausible UTC is never steered toward uptime.
- Synchronize hop by hop: routers consume time sync traffic instead of relaying it.
  A node following a remote re-serves it at the next stratum on its other sides only,
  requests time on the side its source announces from, and names that source in the
  upper 32 bits of the request sequence so other servers on a shared segment stay
  silent. Leaf boards do not announce, and upstream links carry one announce,
  request and response per interval.
- Never select a source that names this node as its own source, and stop following
  at stratum 15, so relays fall back to unanchored time when the reference disappears.
- Mixed fleets: 4.3.12 and older nodes read qualified priority words as very large
  plain priorities, so they rank qualified sources behind legacy ones but still follow
  them when no legacy source exists. Legacy priorities at or above 2^63 decode as the
  worst qualified rank.


## 4.3.12

Wire framing, application message identities and C event layouts retain their
4.3.11 representations. The macro crate remains at 2.2.0.

- Expose `sedsnet::packet::sender_address_u32` to compare a sender's existing
  compact wire identity without packing a packet or learning a sender name.
- Document numeric aliases and the distinction between compact wire identity,
  assigned node addresses and authentication. Existing identity values and
  alias handling remain unchanged.
- Add `Router::prepare_targeted_packet` for an explicit frozen logical-hostname
  cohort without enqueueing or sending; return the original packet on refusal.
- Distinguish 64-bit wire-target symbols from 32-bit compact source identities
  and assigned node addresses. Immutable recipient metadata is not authentication,
  freshness or physical-incarnation evidence. Existing wire framing, schemas and
  default features remain unchanged.
- Move internal release helpers under `scripts` while preserving the supported
  build and publisher entrypoints.


## 4.3.11

Wire framing, application message identities and C event layouts retain their
4.3.10 representations. The macro crate remains at 2.2.0.

- Recover network clocks that are more than five seconds behind using a fresh,
  matched response from the currently elected time source. Ordinary announcements
  and source updates retain the configured slew policy.
- Retry expired time requests and reject consumed, stale, malformed or retired-source
  responses before applying a forward correction.
- Preserve normal slew for backward corrections and forward corrections of five
  seconds or less, including the configured no-slew behavior.


## 4.3.10

Packet framing, application message identities and C event layouts retain their
4.3.9 representations. The macro crate remains at 2.2.0.

Publisher-bound schema (`DiscoverySchema`, network type 10) and managed-request
(`ManagedVariableRequest`, network type 13) receipt exchanges require matching
4.3.10 peers. Legacy 4.3.9 control receipts do not complete these exchanges;
wire-layout compatibility does not imply mixed-version delivery parity.

- Add std-only caller-owned managed-value batch preparation and atomic cache/queue
  admission, preserving packet identities and source timestamps. Observation age
  is preserved through preparation, rebase and commit; later dispatch retains
  the existing local-observation age refresh behavior.
- Preserve accepted Ordered owners across transport backpressure and reject
  retired continuations before they can publish stale work.
- Report failure for exhausted hop-ordered channels rather than silently accepting
  traffic stranded behind an unrecoverable sequence gap.
- Bootstrap shared-side announcer metadata without coupling independent senders
  to a single hop sequence. Keep application and schema sequencing unchanged.



## 4.3.9

Wire format, application message identities and C event layouts remain compatible
with 4.3.8. The macro crate remains at 2.2.0.

- Add std-only caller-owned decoded-packet preparation, atomic queued admission
  with a pending-reliable-type fence, and nonwaiting conservative inspection.
  Preserve unadmitted packets on refusal and admit without evicting prior work.
- Add std-only prepared queued P2P stream operations with checked session revisions
  and all-or-nothing refresh-SYN/data admission. Keep callbacks on queue workers.
- Validate incoming stream sender attribution and bound peer tuples. Distinguish
  topology-only compact routing identities from assigned source addresses so
  handshake binding preserves multi-hop routing and legitimate early data.


## 4.3.8

Wire format, application identities, schemas and packet layouts remain compatible
with 4.3.7. The macro crate remains at 2.2.0.

- Add std-only `Router::try_tx_queue` for decoded packets. Attempt admission
  without waiting for the router-core mutex, preserving role checks, managed
  priority and shared queue limits. A busy core returns an error without admitting
  a queue owner; callers retain a packet copy when they need to retry. Validation
  and allocation still apply, and a poisoned core remains fatal.
- Reserve bounded inline enqueue headroom inside the existing shared budget
  while incomplete side transfers are retained. Apply the allowance to local and
  forwarded work without increasing queue limits, changing priorities or granting
  application-origin permission to forwarding-only roles.

## 4.3.7

Wire format, application identities, schemas and packet layouts remain compatible
with 4.3.6. The macro crate remains at 2.2.0.

- Preserve reliable delivery across routing cycles and concurrent duplicate
  ingress. Reserve local admission before committing receipts or child forwarding,
  and retain the frozen downstream cohort until its required receipts arrive.
- Let an explicit network-variable GET recover an unchanged cached observation
  across intermediate routers through bounded refresh forwarding. Preserve the
  original publisher, packet identity, source timestamp and payload; a refresh
  does not turn an old observation into a newly sampled value.
- Inspect retained reliable owners and known queued packed work by cached logical
  type without allocating, materializing payloads or leaving packet-store pins.
  Track known in-flight queued work by logical type with bounded std dispatch
  metadata; unknown types or exhausted tracking slots remain conservative.
- Add sender-to-hostname matching in Rust, C and Python. Compare literal names
  exactly and resolve compact or assigned numeric aliases through retained
  collision-aware discovery identity, preserving assigned-address precedence.
  Unknown or malformed aliases fail closed; identity matching is not authentication.
- Keep builds without the optional time-sync feature independent of time-sync
  helpers while preserving the default and embedded feature bundles.
- Charge eight additional logical bytes per retained reliable return-route record
  and, in std builds, per retained end-to-end owner to shared-budget admission.
  Existing completion-epoch charges remain additional. These charges do not cover
  total allocator overhead or fixed router storage; queue limits remain unchanged.
  The bounded 16-slot std active-dispatch table is additional fixed router storage.
- Require fully spelled publisher flags, reuse package verification within the
  same publication invocation, and make absent CI credentials an explicit upload
  skip while preserving upload failures. Include the i686 C toolchain and select
  the Windows wheel linker by target.

## 4.3.6

Wire format, application identities and packet layouts remain compatible with 4.3.5.

- Add an opt-in static-library-only build output for C clients, allowing Cargo
  to honor the existing release LTO profile while keeping default outputs unchanged.
- Add selective cached network-variable invalidation without changing registered
  permissions, callbacks or service advertisements, so rejected observations can
  be retried without unregistering the variable.
- Add explicit all-variable cache clearing with the same registration-preserving
  behavior, available alongside selective invalidation in Rust, C and Python.

## 4.3.5

Wire format and application identities remain compatible with 4.3.4.

- Scope automatic missing-schema recovery requests to a bounded rotating set of
  network announcers, so already-known peers can omit redundant catalog replies.
- Preserve explicit empty broadcast requests, legacy receivers, pending catalog
  owners, forwarding, retry cadence and existing reliability semantics.
- Retain broadcast recovery for unknown request formats and unaddressable peers.

## 4.3.4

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

## 4.3.3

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

## 4.3.2

Wire format and application identities remain compatible with 4.3.1.

- Decode 32-bit embedded variable-length integers with constant shifts while
  preserving wire values and malformed-input checks.
- Cache a bounded set of immutable compiled-schema definitions while checking
  runtime schema updates on every lookup.
- Retain only endpoint metadata during routing inspection, reducing metadata
  copies without changing packet validation or routing behavior.

- Store retained reliable-delivery records separately from their tree index,
  reducing large contiguous allocations on fragmented embedded heaps.
- Return temporary memory pressure when a reliable record cannot be allocated,
  and retain accepted commands for retry without changing ACK ownership.
- Preserve ordered delivery, retry limits, and existing queue and packet-store
  budgets.

## 4.3.1

Wire format and application identities remain compatible with 4.3.0.

- Accept Linux keyring chains by selecting the first supported OS credential
  store in configured order. Login and later package publication no longer need
  a backend override; plaintext and unsupported child stores remain excluded.
- Pack dispatch completion flags into one byte so the existing stack-size
  assertion holds on i686 Python wheel builds as well as 64-bit hosts and ARM.
  Full qualification now checks i686 Python compilation in both profiles.
- Retain completed proxy delivery in the bounded return-route cache. Delayed
  publisher retries replay the aggregate receipt instead of reopening an ordered
  child cohort, and late child receipts remain consumed by the proxy. Completion
  still requires every frozen child owner; expiry cannot acknowledge delivery.
- Keep reserved control capacity usable while a lower-priority transport
  partition refuses traffic. A refused lower-band opportunity permits another
  bounded control burst while retaining that band's reservation. Bound attempted
  control service so blocked urgent traffic cannot starve independently available
  lower-band capacity. Preserve admissions
  made by reentrant callbacks rather than granting an additional burst over them.
- Cover blocked general traffic, a newly available receipt slot, complete
  fragmented schema recovery, and bounded ordinary service without changing
  queue capacities, wire identities, or allocator requirements.

## 4.3.0

Source release; crates.io and PyPI publication remain separate maintainer actions.

- Reserve schema identities only for network protocol messages and endpoints.
  Application names such as GPS_DATA, IMU_DATA, HEARTBEAT, SD_CARD and RADIO now
  use ordinary name-derived IDs, or explicit IDs supplied by configuration.
  Preserve existing deployments by configuring their old application IDs before
  upgrading. See [the migration guide](docs/migration-4.3.md).
- Give every SDK-owned protocol message its canonical `SEDSNET_` name across
  runtime registration, generated schemas and bindings. Application heartbeats
  follow configured routing and reliability policies without name-based exceptions.
- Share side configuration and the routing engine between Router and Relay.
  Relay retains its compatibility API and disables local application origination
  and services through its role capabilities.
- Validate configured identities consistently in hosted and embedded schemas,
  macro expansion and Python tooling. Accept repeated identical wire definitions
  while rejecting conflicting identities without partially publishing a schema.
- Update the SDK to 4.3.0 and its macro crate to 2.2.0. Package publication remains
  a separate maintainer action after complete validation.

## 4.2.7

Version 4.2.7 is published on crates.io and PyPI. Published artifacts are immutable;
subsequent source changes are being qualified for 4.3.0.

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

## 4.2.6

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

## 4.2.5

Source qualification passed on 2026-10-23; publication is pending. See [qualification results](docs/qualification/4.2.5.md).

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


- Reuse an ingress-local validated routing view for liveness and admission, and
  a dispatch-local view for admission and routing. No validation cache survives
  queueing. Embedded reserved control types use checked direct indexing instead
  of a control-list scan on every application metadata lookup.
- Read priority and reliable mode without cloning/copying the complete metadata
  object. Unknown hosted types no longer allocate fallback strings for these
  queries. Runtime-schema tests compare fast accessors with the merged current
  definition, including deterministic conflict winners. The old implementation
  performs 576 allocations in the new 64-query negative control; the repair
  performs zero. Both packet stores pass the 49 pressure tests.

- Keep transient reassembly fragments in shared slices instead of pinned arena
  containers, reducing per-fragment tree metadata without copying payloads.
  Existing small assemblies use a separately measured insertion estimate;
  new transfers, larger trees, assembly and decoding retain independent guards.
  Router and relay pressure tests cover out-of-order node splits, duplicate
  retries, retained-tree bounds and new-transfer refusal in both stores. The
  application's free-memory safety reserve remains unchanged.

- Share the ready-TX selector between transmit-only and combined queue service,
  preserving deferred retries and protected-control selection while reducing
  duplicated code on flash-constrained N1 builds. Keep RX fairness's cold scan
  free of a second generic iterator instantiation.

- Bound receive-side best-effort priority bursts on routers and relays. A
  continuously active higher-priority data source no longer strands a retained
  low-rate report. Protected command/ACK/discovery traffic remains first, and
  equal-priority reports retain FIFO order. The ordinary dequeue path checks
  only the queue ends; it scans only for a fairness turn. Regression tests fail
  on strict RX ordering and pass for heap and compact stores after the repair.

- Keep the one-byte ULEB128 success path inline on 32-bit targets, with the
  bounded full-width decoder retained for multi-byte values and malformed input.
  Avoid constructing an optional side-header dictionary hash for bounded frames
  from an already discovered peer when canonical transit is sufficient. These
  CPU candidates retain all CRC, schema, cold-source, route and admission checks;
  sustained firmware qualification is still pending.

- Allow bounded canonical forwarding after optional header-cache eviction in
  ordinary embedded builds, matching hosted behavior without requiring the
  fair-admission feature. A real no_std regression covers routers and relays,
  cold/unknown sources, CRC failures and route expiry, with both heap and active
  compact arena storage. The normal build-script test gate runs it too.
- Share atomic schema-delta merging between packed and decoded embedded ingress,
  and reuse the fixed link-capability decoder. This removes redundant code and
  transient catalog copies while preserving runtime schema learning and flash
  limits on constrained N1 builds.

- Refresh unchanged, CRC-validated address summaries using borrowed fields,
  without payload/route clones. Routers consume unchanged summaries without
  allocation admission; transparent relays preserve normal owned forwarding for
  global address-collision arbitration. Changed owners, routes and contested
  restarts retain the transactional path. Malformed/truncated summaries stay
  rejected; regressions cover both packet stores and repeated relay forwarding.
- Avoid redundant registry lookup for bounded scheduling hints and share the
  type/priority envelope during router transmission. Full wire validation remains
  mandatory before dispatch; hints do not authorize traffic.

- Reclaim best-effort backlog before fragment admission, preserve validated
  duplicate chunks without allocation, and expire incomplete transfers from
  their last new fragment rather than allowing retries to pin them forever.
- Assemble fragmented frames with bounded progressive growth when a second full
  working copy would violate allocator headroom. Keep normal decode admission.
- Reuse borrowed routing headers within receive/dispatch and avoid owned type
  definition clones in C metadata queries. Permit compressed payloads to remain
  opaque on fully warmed cached transit paths; preserve normal decoding elsewhere.
- Merge changed embedded schema definitions directly from validated snapshots,
  retaining runtime schema learning without copying the complete known catalog.
  Router and standalone Relay use the same bounded decoder and merge limits.
  These changes remain unreleased pending the stricter field-fidelity soak.

- Retain successful local reliable delivery in the existing bounded return-route
  cache. Best-effort sensor traffic can no longer evict the only duplicate
  record before a lost final receipt is retried, re-executing the application
  handler. Regressions exercise packed/decoded and queued/immediate ingress.
- Borrow immutable embedded type definitions during metadata lookup instead of
  copying complete definitions in the routing hot path. Owned APIs still return
  owned definitions; runtime schema learning remains supported.

## 4.2.4

- Keep C integration assertions and setup active in Release builds; reject disabled checks, register all five CTest programs, and exercise Release through the existing Rust test gate.

- Redact local release credentials from command displays, child output and
  timeout/error reports. Add `publish_crates.py --credential-status` to inspect
  availability without opening credential files or publishing.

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

- Retain partially transmitted packets when allocation admission defers the next
  side-transport fragment. Resume at the first unsent chunk on both Router and
  Relay, and avoid allocating diagnostic strings for memory-pressure refusal.
  Reassembly regressions reproduce the former loss and verify chunk identity,
  ordering, CRCs and payload recovery with heap and active arena storage.

- Reclaim ordinary queued telemetry for CRC-valid small frozen controls even
  when a forwarding proxy neither owns the variable nor assigns it high schema
  priority. Preserve existing control queues and malformed-frame rejection.
- Keep single-side discovery plans on the stack. Apply learned-graph workspace
  admission to full-schema replies too; release relay snapshot buffers before
  constructing schema. Refused workspace preserves the learned routes.

- Admit CRC-validated, empty, untargeted topology/schema recovery requests using the bounded control reserve through ingress and payload decoding. Keep their existing dynamic wire schema, full allocation estimate, legacy-probe behavior and independent reply-workspace admission. Nonempty, corrupt or misaddressed requests retain ordinary admission.

- Share retained peer topology graphs during transactional route copies. Only a
  changed peer detaches its graph; full snapshots take ownership of decoded
  nodes without cloning the old catalog. Rejected growth preserves prior routes.
- Account for map, container, string and vector-growth workspace when a known
  peer sends a small topology update. Resolve compact aliases without allocating
  a hostname before admission. Allocation-metered router/relay regressions catch
  the previous 16.7 KiB working peak admitted with a 10.9 KiB estimate.

- Admit small compact-frame reconstruction using its bounded byte-buffer workspace, then require canonical routing/decoder admission before enqueueing and again at dispatch. Routers and relays retain fair bulk reclamation, legacy-probe behavior and application safety reserves. Pressure regressions cover cold traffic, route expiry and changed local handling.

- Consume CRC-validated, unsequenced topology retries directly from borrowed wire bytes when their canonical full/delta payload exactly matches retained state. Router and Relay allocate nothing for this case; unknown peers, changed graphs, bad CRCs, frozen targets and sequenced/piggyback receipts retain normal processing.
- Permit bounded warmed forwarding of matching inline schema contracts. Preserve full admission for changed/unknown shapes, cold statistics/routes, local managed variables, compressed/encrypted frames and reliable/frozen traffic. Fragmented-pool regressions cover both routers and relays, with negative controls that fail when the optimization is disabled.

- Compare exact canonical topology retries against retained nodes without decoding or cloning the graph. Router and standalone Relay renew liveness and full-baseline receipt in place; changed or malformed updates retain normal transactional admission.

- Keep immutable side-header templates in one shared allocation instead of two general-purpose packet-store handles. Router and Relay retain identical wire bytes and dictionary capacity while reducing retained metadata, clone work and embedded flash.

- Store one traffic direction inline in router/relay per-type statistics; allocate opposite-direction and error counters only when needed. Preserve full-width saturating counters, public snapshots and warmed transit detection.

- Bound sparse managed-value cache leaf allocations; reuse each retained entry on updates without adding allocation churn.

- Keep sparse router/relay side metadata behind pointer-sized B-tree entries, reducing retained leaf capacity and large startup allocations. Runtime-stat exports borrow counter trees instead of cloning them.

- Recheck allocator headroom immediately before each lazy side-transport fragment; refused transfers resume at the first unsent chunk on routers and relays.
- Add allocation-free fixed router memory counters for constrained-device profiling. Hosted memory queries no longer instantiate the schema registry as a side effect.

- Shorten embedded Rust source-path strings when explicit environment compiler flags are supplied, preserving flags and paths with spaces. Disable with `SEDSNET_EMBEDDED_PATH_REMAP_AUTO=0`. Controller factory builds recover flash without removing runtime features.

- Rebuild the CMake static library after schema JSON or proc-macro source changes,
  including an external schema override. A real Ninja regression covers clean,
  cached, schema-created, schema-edited and macro-edited builds.

- Upgrade PyO3 to 0.30.1 and require Python 3.9 or newer for Python bindings.
  Build stable-ABI wheels from Python 3.9 (`cp39-abi3`), retaining Python 3.9
  and 3.10 support while dropping Python 3.8. Embedded/Rust/C wire formats and APIs are unchanged.

- Use Cargo-style build commands and options: `build`, `check`, `test`,
  `--release`, `--features`, `--target`, and named configuration flags.
  Migrate CMake, C integration tests, release tooling, and usage documentation
  together. Runtime APIs, wire format, and firmware build.py flags are unchanged.

## 4.2.3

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

- Apply dominant-sender bulk reclamation before compact-frame reconstruction,
  matching canonical ingress in Router and standalone Relay. Keep full scratch
  estimates and reserve checks; CRC-invalid, frozen and reliable traffic cannot
  become reclamation victims. A real-allocation pressure regression reproduces
  low-rate telemetry refusal behind N6 backlog and verifies both paths.

- Preserve bounded frozen-control priority at Router physical callbacks,
  including foreign proxies and raw/hop retransmission paths. The routed-loss
  matrix verifies the priority delivered to the transport, in addition to
  queue admission and end-to-end receipts. Relay queue classification already
  preserves the same frozen-control class.

- Add allocation-free, paginated pending-delivery diagnostics for Rust and C.
  Callers provide bounded row storage; inspecting packet IDs, owner hashes and
  retry state does not decode payloads or alter routing or retry timing.

- Preserve small protected-control admission through full payload decoding,
  including locally registered low-priority managed values and foreign frozen
  contracts. Reuse the complete conservative ingress estimate rather than
  reclassifying an admitted payload as ordinary work. A regression reproduces
  successful enqueue followed by zero application callbacks under pressure;
  the corrected path drains, applies once, and retains CRC/payload validation.

- Retain bounded downstream delivery cohorts when an intermediate Router resolves
  a frozen next-hop contract. Wait for every child receipt before acknowledging
  the parent, including managed values whose schema reliability is Off. Pin
  active return aliases against unrelated cache churn and preserve publisher
  packet identities so reflected frames remain deduplicated. Standalone Relay
  also forwards retries of these Off-schema frozen contracts.
- Preserve bounded small frozen byte-control priority and protected admission
  through foreign Router/Relay hops that are not themselves managed readers.
  Keep full allocation estimates, CRC validation and existing queue limits.
  Sixty-four routed data/receipt-loss cases cover one/two children, single/dual
  proxy branches, local/foreign readers, two retry intervals, cache churn and CAN echoes; applications execute
  once and parent receipts wait for the complete downstream cohort.
- Resolve best-overlap destination cohorts in one bounded map without a second
  candidate vector or owner-copy/filter pass, reducing allocation and CPU work.

- Keep warm Router/Relay transit eligible after an optional TX header entry is evicted. Under memory pressure, forward the existing canonical shared frame instead of allocating replacement compression state. Require known ingress peers, warm type statistics, existing routes and a frame that fits the transport; cold work retains full admission checks.

- On memory refusal, reclaim queued best-effort payloads from a competing
  dominant sender before refusing a low-rate report. Preserve higher priorities,
  reliable/frozen controls, schema, routes and active replay state. Router and
  standalone Relay share bounded, allocation-free arbitration; a real-allocation
  regression fails before repair and passes with heap and compact storage.
  Hosted builds include this cold path; embedded bridges opt into `fair-admission`
  (`SEDSNET_FAIR_ADMISSION`) without increasing retained RAM or lowering reserves.

- Retain the selected return side in queued Router receipts so packet-id cache
  eviction and reflected data cannot redirect an already queued ACK. Verify the
  same behavior in standalone Relay, which already queues a destination side.
- Remove a repeated reliable-frame/schema classification after the canonical
  encode path has already selected those frames, reducing CPU work and flash.

- Prevent a reflected data packet from redirecting a queued ACK in Router and
  Relay. Preserve the original live ingress during the retry window; permit
  alternate-path learning after that window or when the old side is disabled.
  Add queued-radio-receipt and failover regressions without extra retained state.

- Preserve registered managed-value service priority in threaded receive queues
  and service them ahead of bulk work. Bounded fixed-byte managed controls use
  the existing protected admission class even when application-schema priority
  is low; retain the full working estimate, CRC/shape bounds and allocator checks.

- Preserve managed-value service priority through Router backpressure retries and
  preserve the original queued priority through both Relay drain APIs.

- Keep packets with frozen delivery destinations independent of header-template
  dictionaries, including managed values whose schema uses best-effort delivery.
  This allows transport schedulers to prioritize them without reordering dependent
  templates, and avoids retaining unused dictionary entries for these controls.
- Add an on-demand Rust snapshot of pending reliable transmissions, including
  destination hashes, retries and queue state, without decoding or copying payloads.
- Cover captured embedded hub receipts with numeric sender identities and
  best-effort-schema controls with frozen owners in regression tests.

## 4.2.2

- Stop periodic route-summary and full-topology broadcasts on stable links in Router and Relay. Retain small empty liveness announcements, change-triggered updates, reliable delivery, and requested baseline/schema recovery. Refresh known-peer liveness from validated native and packed application traffic without adding ownership or renewing unrelated peers.

- Return from no-op discovery polls before snapshot admission, so idle maintenance cannot evict queued data for an advertisement that is not due. Count compact-frame liveness from validated retained header identity before payload admission, and space keepalives using their successful send time to avoid delayed-send bursts.

## 4.2.1

- Refresh CRC32, Serde JSON, Zstd bindings, proc-macro parsing and Python binding dependencies. Update Syn to 3 and the macro crate to 2.1.1. Keep PyO3 on the newest 0.29 patch because 0.30 removes the promised Python 3.8 ABI. No wire or application API changes.

## 4.2.0

- Decode ULEB128 with native-width shifts on 32-bit targets, avoiding variable
  64-bit shift helpers and eager error construction. Reject overflowing tenth
  bytes on both 32-bit and 64-bit paths; retain bounded offsets and nonminimal
  zero encodings. Add exhaustive boundary, truncation, overflow and random tests.
- Distinguish bounded small reliable byte controls in extended memory admission,
  preserving the complete working estimate and normal decoding. Router and Relay
  share the classifier; legacy callbacks remain conservative.

- Share the internally synchronized Rust Router directly in Python instead of holding an additional mutex across callbacks. A callback can inspect its originating router or deliver a synchronous reply without deadlocking. A bounded subprocess regression times out against the old wheel and passes after repair; the installed Python system suite exercises the real callback/endpoint/discovery path. Expose canonical endpoint/type identity helpers in Python and include matching type stubs.

- Restore reliable data retry forwarding after return-route cache churn in both Router and Relay. Relearning an evicted route must not restart the replay timer while RX deduplication still retains the packet. Packet and packed regressions reproduce the suppression before repair and verify retry delivery plus immediate-echo suppression afterward.

- Honor the selected external bundled-schema file in combined hosted/embedded builds, matching no_std generation. Process-isolated tests cover hosted, fileless embedded, and hosted-plus-embedded producers/receivers in both directions.

- Keep C type and endpoint identities explicitly 32-bit, preventing large-ID truncation and toolchain-dependent FFI layouts. Coordinate board-owned headers with canonical identities and add short-enum compiler regressions.
- Make initial bounded-queue storage admission-aware and fallible. When a full compact ring cannot fit a contiguous free block, retain a smaller fixed ring instead of aborting. If no storage fits, FIFO and priority insertion report pressure without implicit allocation. Cover fragmented startup and completely refused storage; the linked N6 capture reproduced a failed 12 KiB receive-ring allocation with 35 KiB free overall.
- Derive queue growth ratios with equivalent integer arithmetic, preserving clamp, truncation and NaN behavior while avoiding software floating-point multiplication on Cortex-M.

- Derive automatic schema identities from canonical wire names in both build-time catalogs and runtime registration. Complementary definitions merge their destinations and strongest compatible priority; references can precede endpoint declarations. Embedded runtime registration works with an empty compiled catalog. Application frames retain explicit destination lists and a reliability-header presence bit so schema convergence cannot reinterpret in-flight packets or receipt identities. This wire/API migration requires a coordinated rebuild of v4 consumers; subsequent compatible schema additions do not require hub firmware changes.
- Defer discovery maintenance from queued producer calls to the network worker, keeping sensor-publication stack use bounded during base-station reconnects. Prioritize queued control transmission after control-RX deadlines, while bulk transmission waits for discovery admission. Add the producer/worker scheduling regression.
- Use bounded 32-bit arithmetic within Gregorian eras to reduce Cortex-M calendar conversion cost and flash size. Reject out-of-range timestamps instead of wrapping calendar years; cover leap years, era boundaries and the maximum supported year.

- Apply bulk-only reclamation to compact high-priority ingress before reconstructing its canonical frame, in Router and Relay. Classify from a retained validated template only after wrapper CRC validation; leave controls, routes and schemas intact. Extended raw/compact pressure regressions reproduce rejection before repair and verify corrupt frames cannot reclaim unrelated traffic. Linked validation is tracked in the coordinated firmware qualification report.

- Extend the opt-in warmed-transit admission path to three-destination telemetry in Router and Relay. Measured forwarding scratch remains three allocations / 120 bytes, largest 64 bytes. Pressure regressions reject the previous two-destination limit and preserve cold-metadata, managed-variable and expired-route rejection. Applications select extended admission explicitly; cached-state changes retain conservative fallback.

- Keep immutable embedded schema metadata in flash and index it by stable identity. Charge only retained runtime overlays against the RAM schema budget. Preserve overlay lookup and reserved built-in endpoint precedence. Cover every compiled ID, unknown IDs, unchanged byte-budget accounting, and no-op schema reception under denied decoder headroom.
- Add opt-in hosted receipt diagnostics (`SEDSNET_TRACE_RELIABLE=1`) identifying registration, retries and matching receipts by packet and destination. Disabled by default and compiled out of embedded builds.

- **Schema configuration change:** require a single `reliable` enum (`Off`, `Ordered`, `Unordered`), removing the boolean plus `reliable_mode` pair. Update embedded code generation, runtime/streaming JSON loading, schema macros, editor, and application schema consumers together. No legacy reliability parsing shim is retained. Runtime JSON metadata holds the enum directly rather than allocating a mode string. Binary discovery encoding and numeric reliability APIs remain unchanged.

- Apply normalized topology updates by comparing retained nodes and moving decoded replacement buffers, in Router and Relay. Avoid cloning the old graph solely for change detection. The unchanged-update regression reproduces 19,000 allocations across 1,000 updates before repair and zero afterward; replacement buffers are moved without copying.
- Collect unique topology summary fields before allocation and reuse an outbound snapshot for endpoint/time-source summaries in Router and Relay, avoiding redundant full-graph construction. Add an allocation regression for repeated fields.
- Give managed-variable subscription lease refreshes bounded admission separate from schema decoding. Standalone Relay validates and forwards the request without manufacturing subscription topology state.
- Estimate topology scratch from the unique union of overlapping peer catalogs, matching in-place merge semantics. Count each retained node, endpoint, time source and connection once using borrowed views without a scratch graph. An overlapping-peer recovery regression reproduces the stale downstream-name baseline with the old estimate and passes with union-aware accounting.
- Estimate master-election and per-side topology emission as separate memory peaks. Election needs the global graph but does not retain/serialize four copies of it; preserve full-scope election while bounding the far-side response independently. Add an unknown-preferred-master pressure case that fails with the combined estimate and passes with the phase estimate.
- Reclaim queued bulk payloads before refusing CRC-valid high-priority ingress under allocator pressure, in Router and standalone Relay. Preserve queued controls and every route/schema; classify priority only after an initial admission refusal. Apply the same policy to canonical frames and full header bootstraps. Router/Relay regressions fail before the repair and pass afterward; corrupted high-priority frames cannot trigger eviction.
- Exclude the requesting side from topology-only scratch estimates when a preferred master is already present (Router) or no election is needed (Relay). Retain all-side election headroom when required. Add the pressure/restart case with a larger excluded graph; both implementations fail before the estimate repair and pass after it.
- Bound topology-only recovery scratch to the retained graph size instead of requiring full-schema decoder space for an empty request. Apply request handling and per-side snapshot construction to Router and Relay; retain one cadence update per multi-side relay announcement. Allocation-pressure tests recover all named peers and fail with the old request guard.
- Merge borrowed peer topology views directly into advertisements and check preferred-master presence without first cloning the graph. Avoid a duplicate retained topology copy on Router and Relay.
- Permit warmed two-endpoint best-effort transit in the optional bounded admission path, covering tank-pressure frames addressed to the base station and SD recording. Add allocation and admission regressions for both one- and two-endpoint scalar forwarding.

- Merge topology nodes in place instead of cloning the complete destination into a temporary tree and copying every sender key. A simulator allocation-failure stack traced hub startup exhaustion to that clone. Repeated unchanged merges now allocate zero times, versus 29 allocations per merge before the repair; preserve last-wins destination IDs, union source reachability, and normalization.
- Plan best-effort packed forwarding once, preserving weighted destination selection and avoiding a second routing scratch allocation. Add immediate/queued equal-weight regressions that reproduce the old all-to-one destination behavior.
- Extract transmit header-template metadata as a borrowed view and retain owned buffers only for new dictionary entries. Borrow absent/owned packet targets and route-scoring endpoints instead of copying them. Resolve named IDs directly without constructing owned schema definitions, on hosted and embedded builds. Warm scalar transit measures three allocations totaling 120 bytes with a largest 64-byte block, versus nine before the target/lookup/scoring repair; add zero-allocation named-lookup regressions for both backends.
- Add an optional extended application admission callback for warmed, bounded transit. Recheck route/template/handler state before queued dispatch and fall back to ordinary admission when it changes. Applications opt in by registering the extended callback; it does not replace an allocator or guarantee headroom.

- Send canonical frames directly when header dictionaries are disabled or the link has multiple live announcers, in both Router and Relay. Avoid unused owned template extraction and full-template wrappers; retain receive dictionaries and validate CRCs. Reliable small frames also bypass unused dictionary construction. Default/compiled-schema regressions cover zero-capacity and point-to-point-to-shared-bus transitions.
- Refresh an unchanged known peer across a new boot incarnation without requiring a full discovery snapshot under memory pressure. Preserve normal transactional admission for changed ownership, reachability or contested addresses. The bounded-memory restart regression reproduces rejection with the old incarnation check.

- Keep one owned receive-header template and a hash-to-wire-ID index in both Router and Relay, removing duplicate retained headers. Match transmitter lowest-hash eviction in both receivers; clear obsolete IDs and timestamps on replacement without evicting unrelated headers. Shared default/compact regressions cover differing hash/ID order and alias replacement.

- Keep best-effort telemetry free of end-to-end receipt contracts on single-peer links. The regression bounds its six-float test frame to a 48-byte fragment body without the captured retained-receipt expansion; 64 unacknowledged packets keep the pending receipt count at zero. Actual wire size also depends on identities, destinations and timestamp range. Preserve reliable types, managed variables and explicitly frozen contracts, including across schema removal. The default and compact regressions reproduce the old unintended retention.

- Service retained end-to-end deliveries in place and select ordered successors from the bounded retained order, avoiding temporary key lists and active-type trees on idle passes. The three-packet receipt-wait regression measures zero allocations over 100 passes versus 300 before this change; preserve retry deadlines, ordering, window bounds and exhaustion behavior.

- Canonicalize endpoint sets when calculating local packet IDs: order and duplicate destinations now match the ascending, deduplicated wire bitmap. This repairs a receipt mismatch for unsorted compiled-schema destinations. Keep the common sorted path fast and normalize other sets without allocation. Add exact hosted order/duplicate regressions and embedded encode/decode identity checks; reverting the repair reproduces the mismatch. Coordinated firmware and host updates are required for previously unsorted packets.
- Normalize unsorted static schema destinations in a bounded bitmap instead of a temporary Vec. The actual no_std small-packet decoder now uses two final allocations (numeric sender and endpoints), versus three on the previous unsorted path. Preserve ID validation, deduplication and count checks; an allocator-counted compiled-schema regression detects the old extra buffer.

- Represent absent frozen targets without allocating an empty Arc; decode present target lists directly into final shared storage. Cached-sender host scalar decoding now requires zero allocations, explicit endpoint subsets and frozen receipt targets one each. Reject impossible target counts before allocating, preserving wire bytes, packet layout and identity. Allocation-counted regressions and private reversions cover each removed temporary buffer.

- Reuse validated, sorted schema endpoint storage on hosts and copy static embedded endpoints directly into their retained Arc, avoiding temporary endpoint vectors. Decode explicit bitmaps directly into their final Arc storage. Allocation-counted cached-sender scalar decoding now uses one allocation (previous optimized path: three; original decoder: six); an explicit subset bitmap uses two instead of three. Preserve bitmap ordering, validation, payloads and packet identity.

- Retain decoded sender and endpoint allocations directly in packets instead of copying both again, and decode small payloads directly into inline storage without a temporary Arc. Format numeric embedded sender aliases on the stack. The scalar decode regression measures three allocations with a cached source name, versus six in the original metadata-copying decoder; negative comparisons separately reproduce metadata and payload-copy overhead. Wire encoding and packet identity remain unchanged.

- Calculate queued packet wire lengths without encoding/copying/checksumming a throwaway frame in Router and Relay. Match frozen contracts and default reliability-control endpoint omission; allocation-counted scalar/receipt sizing regressions require zero allocations.
- Hash wire packet identities using borrowed validated endpoint/contract metadata. The captured frozen ACK identity uses zero allocations instead of four per calculation; retain complete CRC, crypto/compression and reliable-header validation.

- Canonicalize packet identity across 32-bit firmware and 64-bit hosts: hash payload length as `u64` to match the wire parser, and preserve the numeric source address of unresolved `@addr:` senders. Add alias/repack/receipt identity regression. Coordinated firmware updates are needed because older 32-bit builds use a different local packet ID.

- Write wire contracts and shapes directly into the packet header, removing temporary buffers. Allocation-counted small-frame regression measures two allocations for a scalar frame and a captured ACK (the earlier ACK encoder uses six), while retaining wire bytes and packet identity.
- Classify queued control packets from a bounded type prefix in Router and Relay instead of checksumming every retained payload during each priority scan. Full dispatch still verifies the envelope and CRC; malformed/truncated-prefix and corrupted-frame regressions preserve rejection.

- Service queued reliability controls before retry timeouts in Router and standalone Relay, within the caller's shared deadline. Permit one ready transmission when control RX exhausts the cooperative budget, preventing ACK reception from starving outgoing work. A received ACK no longer loses a race to ordered retry exhaustion; include packed normal/ISR and relay TX-service regressions. Removing the service-order repair reproduces both failures.

- Omit the redundant 32-byte endpoint bitmap on built-in reliability controls when their endpoints match the protocol defaults. Preserve receipt contracts, packet identity, explicit non-default endpoints and existing decoder compatibility; add routing/decode/size regressions.
- Retry rejected full header-template bootstraps as full frames in Router and standalone Relay. Preserve dictionary eviction history and RX state without allocating during recovery. Both exact first-frame-busy regressions fail without the repair and pass with it.

- Consume CRC-valid, fully known uncompressed broadcast schemas from borrowed packed bytes on embedded Router and Relay before payload allocation/admission. Preserve normal decoding for unknown definitions, compression/encryption, explicit targets, sequencing and piggyback ACKs. Add raw/full-wrapper zero-copy, pressure and malformed-frame regressions; disabling the repair reproduces the captured admission failure.

- Reuse retained payloads when duplicate side fragments arrive. The router also returns explicit transport backpressure after one callback attempt, deferring retained work to a later queue service pass instead of repeating a busy callback synchronously; other handler failures retain their retry budget.
- Check already-known embedded schemas before full decode admission, including standalone relays. Repeated catalogs no longer evict queued work or fail for decoder headroom they do not need; resolve numeric sender aliases without cloning route state. Add a low-headroom regression.
- Decode compact-frame metadata from borrowed input on router and relay paths, removing a temporary full compact-body allocation.
- Preserve packet identity and retry progress when the same schema snapshot is already queued for the same destination. Router and standalone Relay complete partially transmitted catalogs despite repeated announcements; changed schemas still replace stale snapshots. Add one-chunk-per-callback regressions with incompressible payloads.

- Reclaim the oldest unrelated incomplete side-chunk assembly before refusing a fragment at the bounded receive budget. Preserve the active transfer and duplicate fragments; reject transfers that cannot fit by themselves. Router and standalone Relay share the admission helper. Add the captured 16,312-byte saturation regression.

- Defer busy-side queue retries until the next millisecond in Router and Relay, retaining ownership without repeatedly selecting the same refused frame. Continue ready traffic on healthy sides, and avoid replaying already-successful broadcast destinations. Add frozen-clock/backpressure regressions.
- Give hosted C relays an internal monotonic clock when no callback is supplied, matching hosted routers. Embedded clients must supply an advancing monotonic clock.

- Translate a real downstream end-to-end receipt at an intermediate router back to the upstream packet contract; retain bounded aliases so a dropped receipt can be retried.
- Add queue-drain APIs without implicit discovery/time-sync announcements for Router and Relay. Bound discovery reception by the shared service deadline while preserving route-before-transmit ordering.
- Make heap queue growth fallible: refuse unsafe contiguous growth and reuse the allocated ring under the existing priority/drop policy. Add a real allocator-NULL regression that checks continued dispatch and later recovery.
- Avoid rebuilding reliable destination maps during unchanged or empty queue service; retain reconciliation on route changes and expiry. Add an allocation-counted learned-route idle-service regression.
- Use a small embedded identifier sort to reduce routing code size without changing wire order.

- Preserve existing ingress-peer routes when CRC-valid traffic arrives under allocator pressure, before refusing payload admission. Refresh only a known peer on its learned side; invalid frames, unknown sources, ambiguous addresses and traffic on another side do not extend its lifetime.
- Keep small discovery announcements within bounded control headroom, including pressure keepalive construction. Oversized announcements and metadata growth retain normal admission checks.
- Apply both fixes to Router and standalone Relay. Add allocation-counted route-expiry regressions, genuine-silence/invalid-ingress checks and rate-limited keepalive tests. These liveness repairs leave application allocator and scheduler defaults unchanged.

Linked firmware validation and its hardware limits were recorded in a separate qualification report.

## 4.1.3

- Recover end-to-end ACKs on a two-sided bridge after bounded return-route cache churn, including older ACKs without an original-publisher identity. Ambiguous paths remain refused and disabled routes remain disabled.
- Recognize compact ACK identities in standalone Relay, preserve final ACKs on links without hop reliability, and use the frozen publisher identity after return-cache eviction.
- Keep an already-owned heap payload when optional queue parking cannot fit it in the arena. No extra allocation or payload copy is made; normal queue/admission limits still apply. Explicit PacketStore insertion remains strict and bounded.
- Add router/relay cache-churn, selective return-path, and arena-exhaustion ownership regressions. Wire format and scheduler/allocator defaults are unchanged.

## 4.1.2

- Protect retained routes from queue pressure. Admit new peer/topology changes transactionally, leaving existing reachability unchanged if metadata cannot fit.
- Give schema admission first claim on reclaimable RX/TX/replay queues, dropping lowest-priority packets first. Heap decode admission also reclaims queued work before refusing an update. Existing routes, schema, and active reliable receive buffers remain bounded and protected.
- Resume partially accepted chunked side sends at the first refused fragment in Router and Relay, instead of flooding a bounded CAN/serial queue with repeated prefixes. Use four bounded transfer cursors per active chunked side; no duplicate payload storage is retained.
- Keep large fragmented frames self-describing so dictionary changes cannot change their identity during retry. Genuine pauses past the receiver assembly timeout restart the transfer.
- Add Router/Relay regressions for schema queue reclamation, transactional metadata refusal, and one-fragment-per-dispatch transport backpressure. Wire format and allocator/scheduler defaults are unchanged.

## 4.1.1

- Drop queued telemetry before evicting learned routes when discovery metadata grows; apply the policy to Router and Relay.
- Refuse incoming Relay work rather than erase the routes required to deliver it; discard lower-priority queued work first.
- Refresh existing unchanged discovery summaries without cloning topology. During allocator pressure, bounded small keepalives preserve established routes while full snapshots remain guarded.
- Relearn compact address summaries with an ingress-side scratch estimate, and advertise bounded split-horizon summaries when full topology snapshots cannot fit.
- Keep new peers, changed endpoint/identity claims, metadata growth, and silent-peer expiry subject to normal bounds.
- Add Router/Relay regressions for route eviction, five-minute memory-pressure liveness, unknown/changed claim refusal, and genuine peer expiry. Wire format and allocator/scheduler defaults are unchanged.

## 4.1.0

- Add opt-in handle-managed packet/frame arena with pin-aware compaction and fixed queue slabs.
- Add indexed Zstd buffer storage and bounded field-range reads; retain plain storage if compression plus headers would grow it.
- Bound codec memory before allocation using fixed Zstd contexts and reusable chunk-sized scratch; encode directly into the arena in two passes without a packet-sized temporary.
- Add Rust/C initialization and build flags; existing defaults and wire format remain unchanged.
- These features remain experimental and disabled by default. Compaction applies only to unpinned arena buffers; it does not defragment the application heap.
- Native pressure and network churn soaks passed; seven-board ARM/Renode qualification remains incomplete. See [validation and limits](docs/compact-packet-validation.md).

## 4.0.38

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

## 4.0.37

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

## 4.0.36

- Recheck allocator headroom immediately before decoded payload allocation,
  including reassembled frames whose individual fragments passed ingress checks.
  Check decompression scratch and final shared payload storage separately.
- Add an allocation-instrumented regression proving refusal occurs before any
  payload-sized allocation and decoding recovers after pressure clears.
- Includes the 4.0.35 forwarding and dispatch changes below. The 4.0.35 registry
  release was stopped after a hardware soak exposed this missing check; its
  GitHub tag is retained as a prerelease.

## 4.0.35 (prerelease)

- Route packed transit traffic using borrowed metadata; avoid full payload decoding
  in router/relay ACK-route checks and avoid allocating unused metadata fallbacks.
- Encode embedded schema payloads directly into shared storage, stream schema
  fragments without a second full frame, and allocate other fragments lazily.
- Add optional Rust/C allocator-headroom admission with a rejection counter.
  Reject new work before large transient allocations; memory-pressure refusals
  during maintenance no longer prevent dispatch of retained queue entries.
- Add a router TX dispatch API for ingress bursts without generating fresh periodic
  announcements; defer discovery snapshots under pressure and avoid copying side options.
- Keep idle discovery recovery allocation-free while waiting for missing schemas.
- Include the post-4.0.34 shared queue deadline, schema recovery, bounded reassembly,
  selective learned-route forwarding, and managed-variable refresh fixes.
- Add malformed-header, canonical chunk parity, allocation-pressure, dispatch and
  recovery regressions to the release checks. Wire format remains compatible.
- Hardware validation is finite; this release does not claim lossless CAN service
  or indefinite OOM immunity for every board configuration.

## 4.0.34

- Fix side-transport transfer-ID collisions: CRC over a frame including its CRC
  has a constant residue and allowed missing fragments to corrupt later packets
  from the same sender. Use a sender-seeded content hash for routers and relays;
  bound incomplete transfers by count, bytes, and inactivity. Regression
  reproduces the transfer ID observed in an N1 CAN receive failure.
- Keep router and relay discovery liveness independent of outstanding topology
  ACKs. Send bounded lightweight keepalives while retaining the pending baseline;
  do not lengthen route expiry or flood application traffic. Regression covers
  withheld ACKs, retained downstream endpoints, and expiry after real silence.
- Resolve hostname-addressed P2P/OTA targets from retained downstream topology,
  not only link-local address advertisements. Keep unknown/colliding identities
  rejected and expire topology before lookup; no broadcast-routing override.
- Add a regression reproducing the missing downstream OTA targets with no
  direct address-book entry and checking stream initiation and route expiry.
- Validation: full built-in test script passed before release preparation,
  including 376 Rust tests and embedded-memory/API checks. N5 and N1 Release
  factory images built successfully. A two-minute post-flash hardware window
  showed N1 telemetry near 5 Hz with no inter-sample gap above 495 ms; this is
  not a long-duration hardware qualification.

## 4.0.33

- Remove full route-table cloning from idle discovery expiry checks in routers
  and relays. Recompute summaries only when a peer or managed-variable request
  expires; keep active topology and normal discovery cadence unchanged.
- Add a measured idle-maintenance regression: 1,000 unchanged polls perform
  zero allocations while preserving routes, and expired peers are still removed.
  The old router performed 73,000 allocations for that workload.
- Validation: all seven firmware builds and two 600-second full-system soaks
  passed, including repeated base-station-only and mixed avionics restarts,
  all scheduled command/state responses, discovery, and memory thresholds.
  Hardware validation remains separate; finite simulation is not a guarantee
  of indefinite operation.

## 4.0.32

- Recover a missing full topology baseline after restart or packet loss with a
  one-second bootstrap grace period and at most one request per link every five
  seconds. Preserve learned routes and schemas; stop retries after recovery.
- Answer explicit topology requests on the ingress link independently of master
  election, in both routers and relays, without application-data fanout.
- Republish relay topology with split-horizon ownership rather than forwarding
  distant neighbor advertisements as direct peers. Keep global address-allocation
  advertisements forwarded, and canonicalize compact sender aliases.
- Add dropped-baseline, lost-recovery-response, ingress-only reply and relay
  ownership regressions. The full built-in suite passes; hardware qualification
  and a new firmware soak remain separate validation steps.

## 4.0.31

- Bound timestamp-cache retention when compact-template capacity is zero,
  including shared-bus links that disable compression after discovery. Router
  and relay regressions reproduce the old growth and require empty TX/RX caches.

- Avoid retaining unused TX/RX compression templates for reliable frames.
  Use the existing self-describing raw wire path (with normal chunking when
  required), reducing cache churn and transient allocation pressure on relays.

- Preserve TX dictionary entries while marking them for complete-header refresh.
  Clearing only the sender dictionary desynchronized bounded TX/RX eviction,
  including after negotiating a smaller peer capacity. Preserve receive state.
- Keep protocol ACKs, partial ACKs and retransmission requests self-describing
  so a lost compact dictionary cannot stall ordered application streams.
  Reliable application frames also retain complete headers on every hop: the
  compact refresh interval could otherwise outlast their retry budget. Bulk
  best-effort data retains compression. Regressions cover routers and relays.
- Refresh transmit compact-header dictionaries on the requesting link when a
  peer requests discovery topology or schema. A restarted receiver can decode
  the next application/state report without waiting for periodic header refresh.
- Apply the recovery to routers and relays without resetting learned routes,
  receive dictionaries, or unrelated links. Add regressions for both request types.

## 4.0.30

- Preserve discovered endpoint ownership across empty slow-link keepalives in routers and relays.
- Send discovery in self-describing frames and preserve packet identity across compact-frame loss/reordering using absolute timestamps.
- Return an error for reliable application sends with no discovered route so callers can retain and retry state reports.
- Fix recursive error formatting that could overflow host or embedded stacks.
- Add routing/ACK, compact-frame and error-formatting regressions; multibus tests now establish real discovery before sending.
- Validation: full built-in suite and seven-board short/reconnection simulations passed. Ten-minute stability qualification is separate and pending.

## 4.0.29

- Preserve the original publisher identity separately from the acknowledging owner
  in end-to-end ACKs. After bounded return-route cache eviction, routers can use
  discovery to return ACKs to the publisher rather than the acknowledging owner.
- Resolve compact firmware sender addresses through retained discovery identities
  when constructing ACKs. Add named and compact-source cache-pressure regressions.
- Keep ordered delivery and bounded caches intact; ACK recovery does not flood
  unrelated links. Legacy ACKs continue to use learned packet return routes.


## 4.0.28

- Split the monolithic unit-test source into per-suite modules under `src/tests/`,
  preserving test names, feature gates, and shared helpers.

- Preserve receive-side compact-header dictionaries across topology changes.
  Refresh only transmit templates so in-flight compact ACKs remain decodable.
- Avoid independent hop sequence queues for contracted ordered streams; their
  final-destination ACKs provide retry and source-order control across bridges.

- Gate ordered end-to-end streams at their originating router: a later message
  of the same type waits for all contracted destinations to acknowledge its
  predecessor. Shared CAN does not need hop-level ACKs for this mechanism.
  Pending-window exhaustion returns an error instead of evicting a predecessor;
  exhausted retries fail the waiting tail rather than delivering past a gap.
- Forward end-to-end retries through Router intermediaries at a bounded rate;
  duplicate suppression no longer strands a source after a lost final ACK.

- Preserve compact endpoint and time-source reachability across routers and relays
  when detailed topology is incomplete, without fabricating endpoint ownership.
  Ingress split-horizon and route expiry remain enforced.
- Strengthen ordered-delivery tests to check buffering before a missing packet
  arrives and immediate in-order release afterward. Fix isolated unit-test schema
  initialization so this test does not depend on other tests having run first.

## 4.0.27

- Align C construction with the Rust and Python unified-router APIs by removing the obsolete
  `SedsRouterMode` argument and wrapper configuration field. Routing behavior is controlled by
  sides, discovered endpoints, and runtime route rules in every language.
- Resolve compact sender addresses from named connection peers retained in constrained bridge
  topology. The base station can now attribute command acknowledgements and telemetry to boards behind
  Hub or N5 even when their complete node records were elided from a compact snapshot.
- Add an optional preferred discovery master, configurable from Rust, C, and Python. A restarted
  preferred master receives one bounded adjacent snapshot, while an unavailable preference falls
  back to the existing topology election without discarding learned topology or runtime schemas.
- Keep discovery leadership independent of time synchronization and add regressions for the vehicle
  policy of N5 time source first, the base station fallback second, and normal consumer promotion last.

## 4.0.26

- Avoid decoding and allocating owned runtime-schema discovery data when an embedded router
  already knows every advertised endpoint, managed variable, and data type. Unknown schema
  additions still merge normally.
- Reuse the existing reference-counted backing allocation when converting large packed payloads
  into internal small-payload storage, eliminating a second transient allocation on forwarding
  and discovery paths.
- Add no-std and payload regressions covering allocation-free known-schema discovery and shared
  backing storage for large frames.

## 4.0.25

- Preserve unknown endpoint and managed-variable wire IDs in discovery advertisements and
  requests until their runtime-schema fragments arrive. Relays can now advertise and route newly
  introduced board data without every intermediate firmware image already compiling that type.
- Add a regression covering discovery and managed-variable control received before schema merge.

## 4.0.24

- Route managed-variable updates using discovery's advertised variable ownership rather than
  ordinary endpoint overlap. Once detailed topology converges, a similarly named endpoint on one
  segment can no longer narrow a replicated variable to that segment and leave other owners stale.
- Add a two-segment regression that completes detailed topology first and then verifies a rapid
  `1 -> 0 -> 1` managed-variable sequence reaches both segments.
- Make packed shared-bus transport identities collision-safe across producers, disable compact
  template dictionaries after discovering multiple announcers on a side, and aggregate relay
  discovery with split-horizon semantics.

## 4.0.23

- Resolve compact sender hashes using retained multi-hop topology identities, including boards
  behind router and relay nodes whose link-local address advertisements do not cross the link.
  The base station and other edge consumers can now attribute returned telemetry from every discovered
  board without broadcast fanout or manual route overrides.
- Apply collision-safe canonical sender resolution consistently to routers and relays and add a
  topology-only remote-board regression.

## 4.0.22

- Resolve deterministic compact wire sender addresses through the public address-book API, matching
  the router's internal canonical-sender lookup. Hosted consumers such as the base station can now
  attribute routed telemetry to discovered board names without adding broadcast or fanout rules.
- Add a regression covering identity learned from an address packet followed by compact application
  traffic.

## 4.0.21

- Validate all collection counts decoded from discovery address, time-source, topology, incremental
  removal, and runtime-schema packets against the bytes remaining on the wire before reserving
  storage. Corrupt, truncated, or desynchronized frames now return an unpack error instead of
  entering Rust's fatal `capacity overflow` path on embedded boards.
- Use fallible collection reservation for those wire-owned values so temporary memory pressure is
  reported as a normal decode failure and cannot halt a router whose RTOS thread remains alive.
- Add malformed-count regressions for time-source, topology, and schema discovery decoders.

## 4.0.20

- Coalesce superseded queued discovery snapshots per destination, data type, and sender. Repeated
  topology updates no longer consume the complete embedded transmit budget while each distinct
  board's latest advertisement remains available for forwarding.
- Repair the comprehensive reliable compact-link soak so it returns hop acknowledgements to the
  sender and exercises sustained traffic instead of stalling after the first reliable frame.
- Run the publish script as the complete release gate in both GitHub and GitLab CI, including the
  full Rust, Python, no-std, benchmark, and packaging checks before any release job can run.
- Discover every Python unit test during the full suite, including publish and CI contract tests,
  instead of maintaining a partial hard-coded file list.
- Isolate each C-system harness build in a process-specific temporary directory so overlapping or
  repeated release gates cannot delete CMake's active working directory.

## 4.0.19

- Charge embedded runtime-schema synchronization for only the definitions actually retained in
  RAM, rather than the sender's complete overlapping wire snapshot. Heterogeneous boards can now
  learn small schema additions through constrained 8 KiB router pools without rejecting the
  snapshot, emitting transport errors, or leaving network variables undiscoverable.
- Add a no-std regression that merges a small remote schema delta from a full snapshot larger than
  the receiving router's free shared-queue budget.

## 4.0.18

- Propagate topology changes as compact incremental upserts and removals while retaining full
  snapshots for bootstrap and repair. Received runtime schemas are merged rather than discarded.
- Resolve autonomous board names and discovered endpoint owners across multi-hop router links,
  including compact headers that omit hostnames.
- Learn managed-variable subscribers from refresh requests using bounded per-side storage, so
  selective delivery works without static fanout or unbounded embedded topology growth.
- Route commands, acknowledgements, regular endpoint traffic, network variables, and time sync
  through discovered owners across CAN, radio, UART, and I2C/UART bridges.
- Reserve scheduler capacity for discovery first, then network variables and time sync, followed by
  application-configured priority, while preventing control traffic from starving application data.
- Prevent transport-error recursion and reliable-history growth when a board boots without an
  acknowledged CAN peer or a constrained link drops discovery traffic.
- Reduce embedded schema merge allocations, queue churn, and flash cost; support fixed-capacity
  queues when the growth multiplier is `1.0`.
- Negotiate compact side-template dictionary capacity from discovery link capabilities. A sender
  now limits its active templates to the smallest live peer dictionary on that side, preventing
  compact network-variable and command frames from referencing entries a constrained receiver has
  already evicted.
- Shrink an existing transmit dictionary fully when a newly discovered peer advertises a smaller
  capacity, while retaining deterministic eviction and periodic full-frame recovery.
- Add a mismatched-capacity regression with six interleaved flows and an 8-entry sender connected
  to a 4-entry receiver.
- Coalesce periodic discovery while a reliable discovery snapshot is still awaiting its hop ACK.
  This prevents a missing frame on a constrained radio/serial link from filling reliable history
  with newer topology snapshots and starving network variables or application commands.

## 4.0.17

- Order network-variable timestamps only within one authoritative sender and accept equal-time
  updates in arrival order, so rapid toggles and restored local seeds converge correctly.

## 4.0.16

- Prevent an older same-writer network-variable update from replacing a newer cached value.

## 4.0.15

- Preserve SEDSNet logical priority through packed-side callbacks used by asynchronous transports.

## 4.0.14

- Add a priority-aware packed-side callback for asynchronous host transports. Compact and chunked
  frames retain the logical packet priority, so serial backpressure cannot reorder discovery,
  network variables, time sync, or application traffic.

## 4.0.13

- Prevent recursive transport-error reporting when an isolated or unacknowledged CAN side rejects
  a transmission, avoiding stack exhaustion and hard faults when a board boots without peers.
- Promote actual network-variable values to the same reserved scheduling band as time sync while
  keeping discovery and delivery-control traffic highest priority.
- Expose the protocol transport-priority mapping so host transports can preserve SEDSNet ordering
  after packets leave the router's bounded queue.

## 4.0.12

- Resolve compact discovery senders to their canonical embedded board names from the advertised
  wire address, including the initial topology packet before a separate address announcement has
  arrived. This keeps DHCP/DNS-style endpoint discovery autonomous when compact headers omit the
  hostname.
- Re-resolve reliable destinations through current discovery state and preserve learned hostname
  identities across compact router hops, allowing commands, acknowledgements, and network
  variables to traverse multi-sided bridges without static fanout overrides.
- Reserve scheduler priority for reliable discovery traffic, then network variables and time sync,
  while retaining user-defined ordering for application traffic.
- Prevent sustained control traffic from starving queued application data and add regression
  coverage for compact identity resolution, multi-hop discovery, and scheduler fairness.

## 4.0.10

- Make router compact side transport self-healing after packet loss: unknown compact-template
  frames are dropped without tearing down the link, and each active router template is refreshed
  with a full frame after eight compact frames.
- Added a lossy-link regression that drops the initial full template, verifies compact misses stay
  nonfatal, and confirms delivery resumes at the periodic full refresh.

## 4.0.9

- Keep bounded router side-transport template dictionaries synchronized by applying the same
  deterministic hash eviction rule on transmit and receive. This prevents compact radio frames
  from being rejected as an unknown template after several packet shapes cross a constrained
  two-entry router link.
- Added a cycling multi-sender regression that exercises full frames, eviction, and later compact
  frames with a two-template dictionary.

## 4.0.8

- Honor per-side `DiscoveryTopology` route disables before cloning or encoding the detailed graph.
  Constrained embedded bridges can continue advertising the aggregated endpoint/address summary
  needed for hierarchical routing without transient multi-kilobyte topology allocations.
- Added regression coverage proving that disabling detailed topology preserves routable discovery
  address advertisements on the same side.

## 4.0.7

- Fixed explicit fanout routing after discovery. Router and relay source-route overrides now retain
  `Fanout` instead of silently falling back to adaptive single-path routing, so bridge nodes can
  reliably forward discovery, network variables, and commands across every configured side.
- Added regressions for discovered endpoint fanout, two-sided ingress forwarding, reliable command
  route selection, and relay fanout behavior.
- Hardened the release helper so Docker-built wheel and source-distribution artifacts are pruned,
  collected, and uploaded as one complete, version-consistent PyPI release.

## 4.0.6

- Added a fixed-capacity queue mode for embedded targets. Configuring a queue growth multiplier of
  `1.0` now preallocates the configured capacity and prevents later `VecDeque` reallocations.
- Skip building schema advertisement payloads on immutable embedded routers and relays that cannot
  use them, reducing unnecessary allocation and serialization work during discovery.
- Added embedded-memory regression coverage for fixed queue capacity and omitted schema
  advertisements.

## 4.0.5

- Avoid decoding remote discovery schemas on immutable `no_std` nodes. The previous no-op merge
  path transiently allocated the complete remote schema and could exhaust embedded heaps when
  boards connected.
- Added allocator-instrumented lifecycle coverage that repeatedly creates, fills, clears, and drops
  routers, relays, schemas, packets, and failure rollbacks, asserting that live allocation counts
  and bytes return to a stable baseline after every cycle.
- Added a hosted `no_std` regression to the merge/release test route that exercises a 128 KiB remote
  schema packet without decoding or retaining another payload allocation.
- Added single-byte schema streaming coverage to keep JSON loading valid with buffers smaller than
  the 512-byte default on constrained `std` targets.
- Reuse router and relay side-table capacity across link removal/re-addition cycles, avoiding
  unnecessary allocator churn while still releasing all retained capacity when the instance drops.

## 4.0.4

- Fixed Rust 1.98 Clippy compatibility in the default merge/release validation route by removing
  redundant owned-string conversions and updating fixed-width slice iteration without weakening
  `-D warnings`.
- Kept C endpoint/type info name and description views backed by live registry storage instead of
  returning pointers into temporary owned snapshots.

## 4.0.3

- Removed intentionally leaked runtime schema metadata and C/Python router/relay side names;
  removal and replacement now release owned strings and endpoint lists.
- Made JSON schema files stream through a configurable 512-byte default buffer under a hard
  input/schema memory limit, with atomic rollback when parsing, validation, or budget enforcement
  fails. `no_std` builds allocate no file-read buffer.
- Generate embedded schema metadata as static flash-resident definitions instead of reparsing and
  leaking the bundled JSON at runtime. Embedded discovery omits documentation-only descriptions
  from the wire snapshot, keeping initialization within constrained shared pools.
- Made the built-in Cargo test-runner fallback serialize tests that share the runtime schema
  registry, and made compact-wire test fixtures independent of prior allocator state.
- Fixed the Ubuntu merge-test workflow by installing the Tkinter system package required by the
  telemetry config editor tests.
- Added a release gate that runs the full test route and crate package dry-runs before crates.io,
  wheel, or source-distribution jobs can start.
- Made the release helper and GitHub PyPI aggregation remove stale `sedsnet` wheels and source
  distributions while preserving current-version and unrelated artifacts.

## 4.0.2

- Made `pyproject.toml` use maturin's dynamic version metadata so the Python package version is
  derived from the root Cargo package version instead of being edited separately.
- Hardened `publish_crates.py` for crates.io release retries: an already-published macro crate no
  longer waits for delayed index propagation, and index lag after a successful macro upload can be
  treated as a non-fatal publish warning when `--ignore-publish-errors` is used.
- Added a combined multi-node memory exhaustion regression that gives each router a small runtime
  memory pool, injects large discovery topology updates, queues heavy telemetry RX/TX work, and
  asserts exported memory usage never exceeds the configured pool.

## 4.0.1

- Made the remaining prebuilt/host tuning knobs runtime configurable across Rust, C, and Python:
  device identifier, compression threshold, static string/binary sizing, float string precision,
  handler retries, reliable retransmit timing, and reliable cache limits.
- Added runtime router address configuration across bindings, including dynamic, requested, and
  static address modes for discovery-backed P2P routing.
- Updated the checked-in C ABI header and Python type stub so packaged users see the new runtime
  memory, tuning, device identity, and address APIs.
- Added router and relay regression tests that stress small runtime memory budgets and assert the
  exported memory-layout usage never exceeds the configured shared queue budget.
- Updated README and wiki docs for the v4.0.1 release, clarifying that build-time values are
  packaged defaults while runtime APIs configure active nodes. `MAX_STACK_PAYLOAD` remains the
  compile-time inline payload capacity because it changes type layout.

## 4.0.0

- Removed compile-time user schema generation. `build.rs` no longer turns
  `telemetry_config.json` into Rust `DataType` / `DataEndpoint` variants or generated schema
  constants. User endpoints and data types are runtime registry entries.
- Added runtime schema registration and lookup APIs:
    - Rust: `register_endpoint*`, `register_data_type*`, `endpoint_definition_by_name`,
      `data_type_definition_by_name`, `DataEndpoint::named(...)`, and `DataType::named(...)`.
    - C ABI: endpoint/type register, info, info-by-name, JSON registration, and removal functions.
    - Python: matching register, info, info-by-name, JSON registration, and removal functions.
- Endpoint and data type definitions now include human-readable `description` metadata. Runtime
  JSON accepts both `description` and legacy `doc` fields.
- Handler registration now auto-creates missing runtime endpoints. If an endpoint handler is
  registered for an unknown endpoint ID, the registry creates a named placeholder and advertises it
  through schema discovery.
- Added schema discovery sync. Nodes now advertise the current runtime schema, merge compatible
  endpoint/type definitions, and resolve conflicts deterministically when IDs or names collide.
  Type shape conflicts remain rejected by direct registration.
- Schema registry memory is now part of the same shared router/relay queue budget used for RX/TX
  queues, reliable state, recent packet IDs, discovery topology, and other queue-backed state.
- Added network-variable latest-value caching. Routers can mark a data type as network-managed with
  local read/write permissions, set the value for the network, read the cached value, and
  internally request a refresh when the cache is missing or stale. Refreshes can be answered by any
  nearby router that has enabled or seen the variable, and applications can register update
  callbacks for inbound cache changes.
- Added discovery-backed P2P service ports. Routers now advertise compact node addresses and
  hostnames, deconflict duplicate static/requested/dynamic addresses after partitions merge, and
  notify local code when identity changes. Applications can bind a SEDSnet service port and send
  opaque byte payloads to a hostname or address, enabling protocols such as HTTP to run over
  SEDSnet instead of IP while normal endpoint broadcast telemetry remains unchanged.
- Added lightweight P2P stream sessions on top of service ports. Streams exchange local/peer stream
  IDs and expose connect/accept/data/close/reset events while continuing to use discovery-targeted
  ordered `SEDSNET_P2P_MESSAGE` frames.
- Added end-to-end payload encryption policy hooks under the `cryptography` feature:
    - Data types can declare `PreferOff`, `PreferOn`, or `RequireOn`.
    - Routers can run in `Disabled`, `RequiredOnly`, `Preferred`, or `ForceAll` mode.
    - Builds without crypto support reject required encrypted traffic instead of silently
      downgrading it.
- Added process-wide crypto provider support. The provider order is C provider, Rust provider, then a
  software fallback key, so std applications can wrap OS crypto APIs and embedded applications can
  use secure elements or hardware accelerators without changing the router API.
- Added compact 80-byte managed credential helpers for master-root deployments. A master/root key
  can issue short-lived board credentials containing subject, key, epoch, validity window, and
  permission bits; peers verify them before accepting issued session or group keys.
- Added runtime sender ID update APIs and reduced packed header overhead. Canonical packet frames
  now carry a compact source address instead of repeating sender hostnames; sender names are
  discovery/config metadata, and packed sides can still cache header templates for follow-up frames.
- Added fixed-size packed side splitting/reassembly for transports such as CAN, I2C, and
  fixed-frame radio links. Router and relay sides can cap outbound packed chunks without
  changing the user packet/logging API.
- Added link-probe sample APIs for routers and relays so transport bring-up or driver-measured
  throughput can seed adaptive path selection.
- Tightened discovery-aware forwarding for low-bandwidth links. Once topology exists, unknown
  user-data routes are not blindly flooded; discovery/control traffic still propagates and explicit
  route policy can still intentionally select a side.
- Added dynamic control-plane throttling for measured slow links. Routers and relays use recent
  link-probe or driver timing samples to send minimal discovery reachability pings across slow
  sides between infrequent full schema/topology/time-source refreshes, and router-managed time sync
  throttles only the measured slow egress while fast sides keep the configured normal cadence.
- Time-sync source/grandmaster role selection is runtime configuration across bindings. Rust can
  set `TimeSyncConfig` at construction or later, C can call `seds_router_configure_timesync(...)`,
  and Python can pass time-sync role/priority/interval keywords or call
  `router.configure_timesync(...)`.
- Router and relay memory limits are now runtime constructor options as well as compile-time
  defaults. Rust exposes `RuntimeMemoryConfig` through router/relay configs, C exposes
  `seds_router_new_with_memory(...)` and `seds_relay_new_with_memory(...)`, and Python `Router`/
  `Relay` constructors accept queue budget, recent-ID, starting-size, and growth overrides.
- The remaining host/prebuilt tuning defaults are runtime configurable. Rust exposes
  `RuntimeTuningConfig`, `runtime_tuning_config(...)`, `set_runtime_tuning_config(...)`, and
  `set_runtime_device_identifier(...)`; C exposes `SedsRuntimeTuningConfig` plus matching get/set
  functions; Python exposes `runtime_tuning_config(...)`, `set_runtime_tuning_config(...)`, and
  runtime device identifier helpers. These cover compression threshold, static string/binary
  sizing, float string precision, handler retries, reliable retransmit timing, and reliable cache
  limits.
- Router identity/address assignment can be configured at runtime across bindings. Python
  constructors accept `hostname`, `address_mode`, and `requested_address`, and C exposes
  `seds_router_configure_address(...)` for dynamic/requested/static address mode changes.
- Topology exports now include a deduplicated `links` graph, named endpoint fields, side names, and
  filtered SEDSnet control endpoints so graphing tools see user-facing network structure instead of
  router-only internals.
- Added explicit leave announcements. Routers and relays can queue `SEDSNET_DISCOVERY_LEAVE` so
  peers prune topology and client stats immediately during planned shutdown or disconnect.
- Added per-client stats snapshots for routers and relays. Rust exposes typed snapshots, Python
  returns dictionaries, and C/C++ expose JSON exports keyed by sender ID. Packet and byte counters
  are aggregated from the side(s) currently reaching the client.
- Added memory-layout JSON exports for routers and relays, including shared allocation/used bytes,
  queue breakdowns, reliable buffers, schema/discovery state, and network-variable cache usage.
- Static JSON config is now runtime seeding only. `SEDSNET_STATIC_SCHEMA_PATH` and
  `SEDSNET_STATIC_IPC_SCHEMA_PATH` can seed the registry at startup, and explicit path/bytes
  APIs are available for Rust/C/Python. Default `build.py` builds do not include application JSON.
- Embedded builds include `telemetry_config.json` bytes only when an application provides that file
  locally before building, then decode those bytes through the normal runtime JSON parser. Builds
  remain publishable without a required local JSON file, and the repo no longer carries a default
  user schema. Downstream applications can still add and package their own schema files
  intentionally.
- Runtime removal APIs can remove user endpoints or data types by ID or name. Built-in internal
  discovery, time-sync, telemetry-error, and reliable-control entries remain protected.
- The checked-in C header is now static for the runtime-schema ABI. Optional reusable C and C++
  convenience wrappers can be selected from upstream CMake without forcing wrapper code into
  projects that only want the raw ABI.
- Built-in runtime endpoint/type names now use the `SEDSNET_*` prefix for router-owned control
  traffic such as `SEDSNET_DISCOVERY`, `SEDSNET_TIME_SYNC`, and `SEDSNET_ERROR`.
- C API coverage now includes router/relay global helper wrappers, network variables, update
  callbacks, cryptography provider registration, software fallback keys, managed credentials,
  runtime sender IDs, fixed-size packed sides, link-probe samples, leave announcements, memory
  layout, client stats, and topology/runtime-stat exports.
- `./build.py test` now auto-detects `cargo-nextest` for non-doctest Rust suites when installed,
  falls back to `cargo test` when it is not, and keeps doctests covered with Cargo's built-in test
  runner.
- Added release automation for crates.io and PyPI. `publish_crates.py` can dry-run or publish the
  ordered `sedsnet_macros`/`SEDSnet` crates, build Python wheels and sdists, build Linux/macOS/
  Windows wheels through Docker or local macOS tooling, and tolerate already-published artifacts so
  rerunning a release does not fail only because an upload previously succeeded.
- PyPI uploads now use Twine instead of maturin's deprecated upload/publish commands. The release
  helper can validate and reuse ignored local PyPI credentials, checks wheel/sdist artifacts before
  upload, and keeps CI and local release paths on the same upload mechanism.
- Updated package metadata for crates.io and PyPI, including package descriptions, README-backed
  long descriptions, keywords, project URLs, license metadata, and release checklist guidance for
  GitHub/GitLab tag builds.
- Benchmark smoke validation still executes Criterion benchmarks, but now uses a dedicated
  `sedsnet_smoke` baseline, longer timing windows, disabled plots, and a wider smoke-test noise
  threshold so normal host variance does not print alternating regression/improvement noise.
- Updated Rust tests and benches to use readable runtime names such as
  `DataEndpoint::named("RADIO")` and `DataType::named("GPS_DATA")` instead of raw legacy IDs.
- Added regression coverage for schema sync, deterministic conflict resolution, budget accounting,
  runtime string lookups, description metadata, handler construction from endpoint definitions,
  runtime schema removal, network-variable getter/setter/cache/callback behavior, crypto
  credentials/providers, topology graph exports, leave pruning, client stats, memory layout,
  fixed-size side splitting, link probing, slow-link discovery/time-sync throttling, and
  nextest-aware test execution.

## 3.12.0

- Queue sizing now uses one shared dynamic `MAX_QUEUE_BUDGET` across router and relay internals
  instead of fixed per-queue caps.
- The compile-time queue knob has been renamed from `MAX_QUEUE_SIZE` to `MAX_QUEUE_BUDGET` to
  match its current meaning; the old environment name remains accepted as a legacy alias.
- Router and relay receive queues, transmit queues, reliable replay/out-of-order buffers, recent
  packet ID tracking, and discovery topology state now all draw from that same budget.
- Recent packet ID caches now preallocate their final storage at construction and reserve
  `min(MAX_RECENT_RX_IDS * sizeof(u64), MAX_QUEUE_BUDGET)` bytes from the shared queue budget.
- Discovery topology growth is bounded by the shared queue budget, and `std` builds emit a warning
  when topology state has to be evicted because the budget is exhausted.
- Ordered reliable receive paths now partial-ACK out-of-order packets so those packets do not get
  timeout-retransmitted while a gap is being recovered.
- Explicit `RELIABLE_PACKET_REQUEST` retransmits still work for partial-ACKed packets, so a packet
  can be held back from timeout traffic without becoming impossible to request again.
- Buffered reliable packets after a missing sequence are retained under the shared queue budget and
  released immediately once the missing packet arrives.
- Router and relay side-TX contention is now treated as transient backpressure: pending work is
  requeued and retried instead of surfacing an intermittent handler failure.
- Added regression coverage for shared queue-budget accounting, discovery topology budget pressure,
  partial reliable ACK behavior, side-TX busy retry handling, and the previously flaky threaded
  system flow.

## 3.11.1

- Discovery now carries a full transitive router graph with the built-in
  `DISCOVERY_TOPOLOGY` control packet instead of exporting only flattened side reachability.
- Routers and relays now preserve which sender IDs own which endpoints, which time-sync source IDs
  belong to which router, and which routers are connected to each other when that topology is
  forwarded across the network.
- `export_topology()` now exposes:
    - a top-level `routers` list with per-router endpoints, time-sync source IDs, and connections
    - per-side announcer detail so applications can see which upstream router advertised each
      portion of the graph
- Added client-facing topology export parity:
    - Python `Router.export_topology()` / `Relay.export_topology()`
    - C `seds_router_export_topology[_len]` / `seds_relay_export_topology[_len]` JSON exports
- Updated discovery, time-sync, Rust, Python, and C/C++ documentation to describe the richer
  topology model and export surfaces.

## 3.11.0

- Removed `RouterMode` from the active router model and moved router forwarding fully onto the
  same runtime route-rule system already used by `Relay`.
- Routers now default to a full forwarding mesh when no explicit route rules are installed, and
  discovery-driven multi-path routing now defaults to adaptive load balancing for normal traffic.
- Reliable delivery is now end-to-end verified in addition to the existing per-link reliable
  transport. Source routers retain locally-originated reliable packets until every currently
  discovered destination holder confirms local delivery.
- Destination routers now emit directed end-to-end reliable acknowledgements, and routers/relays
  learn return paths from reliable ingress traffic so those acknowledgements are routed only to the
  side that needs them instead of flooding unrelated links.
- When one discovered destination holder has already acknowledged, retries are narrowed to only the
  holders that are still outstanding instead of replaying to all holders again.
- If discovery later ages out one of those holders, the source drops that holder from the
  in-flight obligation set so the transaction completes instead of replaying forever toward a board
  that has disappeared from the topology view.
- Relays now prune their learned per-packet holder-ACK state against the same discovery view, so
  stale holder confirmations do not survive topology expiry or distort later route decisions.
- The end-to-end layer keeps the non-blocking reliable-stream behavior from `3.10.0`: waiting for
  holder ACKs does not stall the side/type lane for newer reliable packets.
- Added regression coverage for the new default routing model, adaptive discovery balancing, route
  disabling in place of sink-mode behavior, end-to-end reliable acknowledgement recovery for both
  single-destination and multi-holder delivery in the Rust system tests, and holder-expiry cleanup
  in both router and relay unit tests.
- Expanded documentation for testing, including unit tests, Rust system tests, C system tests, and
  local code-coverage reporting with `cargo llvm-cov`.

## 3.10.0

- Reworked reliable delivery in both `Router` and `Relay` to use built-in internal
  `RELIABLE_ACK` and `RELIABLE_PACKET_REQUEST` packet types instead of wire-only ACK-only frames.
- Reliable senders no longer block a side/type lane on one inflight packet. New reliable packets can
  continue sending while missing ordered packets are requested and retransmitted.
- Ordered reliable receive paths now buffer out-of-order frames, request the specific missing
  sequence, and release buffered packets once the gap is filled.
- Retransmits are now requeued with temporarily elevated priority instead of being sent as an
  exclusive inflight retry path, which improves recovery under mixed traffic and multi-destination
  fanout.
- Added regression coverage for non-blocking reliable send, router and relay retransmit recovery,
  and the new internal reliable control flow in both unit and system-style tests.
- Updated README and technical docs to describe the new internal reliable control packets and
  non-blocking retransmit behavior.

## 3.9.1

- Reserved the built-in `DISCOVERY` and `TIME_SYNC` endpoints for router-owned control traffic so
  user code can no longer register local handlers that shadow or distort internal discovery and
  time-sync behavior.
- `RouterConfig`, `EndpointHandler`, and the C router constructor now reject attempts to register
  handlers on those internal endpoints.
- Tightened combined queue processing so nonzero timeout budgets are split across TX and RX work,
  while `timeout_ms == 0` still drains both queues fully.
- Added regression coverage for queued discovery route learning, time-sync source learning, queue
  starvation prevention, and reserved-endpoint rejection in both Rust and the C ABI.
- Updated Rust and C/C++ docs to document that discovery and time sync are router-internal and
  not user-overridable.

## 3.9.0

- Added manual `DataType`-specific routing controls for both `Router` and `Relay` across Rust, C,
  and Python.
- Typed route rules now let a deployment restrict a given `(local TX or source side, data type)`
  to one or many explicitly selected destination sides, enabling dedicated links for commands,
  aborts, or other special traffic classes.
- Typed route allowlists layer on top of the existing side-level route policy, ingress/egress
  policy, and discovery/path-selection logic rather than bypassing them.
- Added regression coverage for router and relay typed-route fanout, fallback after clearing typed
  rules, precedence against base route disables, and matching C ABI coverage.
- Updated Rust, Python, C/C++, and technical routing documentation to describe the new typed-route
  APIs and routing precedence.

## 3.8.0

- Added path-selection policies for both `Router` and `Relay` across Rust, C, and Python.
- New source-side route modes let traffic keep current fanout behavior, split across multiple
  discovered paths with weighted round-robin, or use single-active failover routing.
- Per-route weights and priorities can now be configured at runtime, so deployments can do
  non-50/50 load balancing or choose a preferred primary link with ordered backups.
- Path failover now follows discovery liveness, side removal, and side disable state, so traffic
  automatically shifts to remaining eligible paths when a discovered path disappears.
- Added regression coverage for weighted split and failover behavior in both router and relay
  paths, including C ABI coverage.

## 3.7.0

- Added runtime side routing controls for both `Router` and `Relay` across Rust, C, and Python.
- `Relay` now also supports `remove_side(...)`, bringing side lifecycle parity with `Router`
  across Rust, C, and Python while preserving stable side IDs.
- Routers and relays now support per-side `ingress_enabled` and `egress_enabled` policy, so a
  deployment can use many RX sides while limiting TX to one or a selected subset of sides.
- Added runtime route overrides for `(local TX or source side) -> destination side`, enabling
  one-way relay paths such as `A -> B` while blocking `B -> A`, plus selective exclusion of
  specific sides from locally-originated traffic on both routers and relays.
- Default routing behavior still matched the older router model at this point: `RouterMode::Relay`
  initialized as a full side-to-side mesh, while `RouterMode::Sink` kept RX-side forwarding
  disabled unless routing was explicitly enabled.
- Discovery announcements now respect the active per-side egress policy and local route overrides,
  so advertised topology follows the currently allowed output links for both routers and relays.
- Added regression coverage for asymmetric routing, ingress-disabled sides, and the new C ABI
  runtime routing controls, including relay coverage.

## 3.6.0

- Added router-side removal APIs across Rust, C, and Python with stable side IDs preserved for
  surviving sides.
- Removed router sides are now tombstoned internally so stale side IDs stop routing traffic
  without forcing side ID renumbering.
- Removing a side now purges queued ingress/egress work plus reliable/discovery state associated
  with that side.
- Discovery topology changes caused by router side add/remove now immediately reschedule discovery
  announcements so peers learn newly available or remaining endpoint mappings faster.
- Added regression coverage for router-side removal, discovery topology export after removal, and
  the C ABI side-removal path.

## 3.5.2

- Fixed router-managed time sync failover so a consumer clears stale pending sync requests when
  the selected remote source disappears or leadership changes.
- This resolves a reconnection case where a consumer could continue holding over on an old source
  and fail to issue a new `TIME_SYNC_REQUEST` to the replacement source until rebooted.
- Added regression coverage for remote-source failover to ensure the replacement source is
  re-requested and accepted after timeout-driven re-election.

## 3.5.1

- Added consolidated router maintenance helpers: `periodic(timeout_ms)` and
  `periodic_no_timesync(timeout_ms)`. These bundle discovery polling and queue draining, and the
  latter lets applications skip time-sync maintenance for a loop iteration without disabling the
  feature globally.
- Added relay `periodic(timeout_ms)` to bundle discovery polling and queue draining into one main
  loop call.
- Exposed the new periodic APIs through the C ABI and Python bindings so Rust, C, and Python users
  have matching main-loop maintenance entry points.
- Updated Rust, C/C++, Python, and time-sync documentation to prefer the periodic helpers for
  ordinary application loops while keeping `poll_timesync()` / `poll_discovery()` documented as
  lower-level hooks.

## 3.5.0

- Removed schema-level `broadcast_mode` from the active telemetry schema model. Routing is now determined by discovery
  state and link-local scope instead of a per-endpoint broadcast policy.
- Added automatic upgrade handling for older schemas that still include `broadcast_mode`. `Never` now normalizes to
  `link_local_only = true`, while `Default` and `Always` are accepted as legacy no-ops.
- Kept proc-macro schema loading and `build.rs` schema loading behavior aligned so Rust codegen and generated bindings
  interpret legacy schemas the same way.
- Updated relay routing so discovered remote endpoint matches are targeted selectively, while non-local traffic can
  still bootstrap through fallback flooding before discovery converges.
- Restored release-test coverage for the discovery plus timesync path after the routing change;
  `./build.py test release` passes with the new behavior.
- Added `./build.py check`, which runs `cargo clippy -D warnings` across the default, python, and embedded builds, and
  folded that clippy coverage into `./build.py test`.
- Fixed the static C ABI header so the checked-in header includes the current logging entry points, including
  `seds_router_log_typed`, `seds_router_log_queue_typed`, `seds_router_log_bytes`, and `seds_router_log_f32`.
- Moved `C-Headers/sedsnet.h` to a static runtime-schema ABI header so user data types and endpoints are resolved
  by runtime registration instead of generated schema constants.
- Updated Python stub generation and example telemetry code to match the current public ABI and discovery helpers.
