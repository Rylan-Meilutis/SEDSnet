# Post-quantum crypto: staged implementation plan

Status: Rylan's final go given (msg552). Conditions: every Launch/ABORT
item in section 6 still needs its own separate yes before it is written;
fail-first tests; an independent review per stage; per-board size
budgets; the FC (N1) speed gate; each stage offered to the Mac. The design it implements is
[pq-crypto.md](pq-crypto.md) (revision 14; decisions final, Q11 = A); section
numbers below refer to that note. Node names follow the note's example
deployment (N0 station host, N1 speed-critical controller, N2-N4 small CAN
boards, N5 radio relay, N6 large sensor node, N7 backup station, hub, H7).

## 1. Principles

- **Each stage lands on its own and is testable on its own, on the 12.0
  development line** (re-review L5). Stages are not releasable 11.x
  minors: stage 4 removes the 11.x cipher and changes the wire, so
  nothing ships until release 12.0.0 (stage 11). Within the 12.0 line a
  stage keeps every earlier stage working, and every new behaviour is
  behind a feature or a schema declaration that defaults to off.
- **Boards pay only for what they use.** Cargo features (Rust) and build
  flags (C) per capability: `pq-symmetric`, `pq-critical-mac`,
  `pq-commands`, `pq-group`, `pq-authority`, `pq-kem`, `pq-dsa`,
  `pq-recovery`, `pq-ota-verify`, `crypto-hw-*`. A board that declares no
  critical or command type and enables no feature links none of it.
- **N1 speed first.** No stage may slow N1's frame path. N1 gets only
  symmetric features with its HASH peripheral, never KEM, signatures or
  the authority role; every stage carries a `perf_smoke` budget for N1's
  receive and transmit paths, and a stage that misses it does not land.
  N1's high-rate types stay plaintext `data` unless `perf_smoke` passes
  with them declared otherwise (re-review L6).
- **Generic library.** No stage adds a type name, id or special case to
  SEDSnet. Critical and command behaviour comes only from schema
  declarations (14.2); application behaviour goes through hooks (14.3).
- **Tests first.** Every behaviour gets a test that is shown failing
  (against 11.x or a deliberately naive variant) before the code that
  passes it. Every stage runs the existing suites, the loss-counting sims
  with crypto on, interop across Rust, C and Python, and `perf_smoke`.
- **Launch path.** Anything that changes how Launch is sent, accepted or
  timed needs Rylan's explicit yes before it is written (section 6).

### 1.1 Ordering with the radio redesign (SEDSnet 12.0)

Rylan approved the radio redesign (GS repository,
`docs/design/radio-link-classes.md`, branch `gs-radio-agnostic-design`).
Its SEDSnet 12.0 stage 1 and this plan share one 12.0 line, in this order:

1. **Batch levels** (radio design).
2. **Radio item 1.0 together with PQ stage 2**: the shared discovery
   snapshot v4 per-type entry, with **one extensible layout** that both
   designs fill (the radio design's per-type fields and this plan's
   `crypto_class`, `on_auth_failure`, `critical_scope`,
   `critical_senders`); readers skip fields they do not know, so neither
   design needs a second entry format or a later layout change.
3. **Radio items 1.1-1.9.**
4. **The remaining PQ stages** (3-10), then **stage 11, the 12.0.0 tag**.

Stage 0 is not in this list: it lands on its own branch before stage 2
(below). Points where the two designs meet:

- **Radio item 1.6 (anti-replay) and stage-0 H4b dedupe** change the same
  receive path; whichever lands second rebases onto the other, and both
  fail-first test sets run after the rebase.
- **PQ stage 4** turns on the radio design's owner-authenticated
  properties (they need the critical-type MAC).
- **PQ stage 10** provides the authenticated ABORT-stop inputs (S-STOP,
  note 14.6) the radio design relies on; until then the radio design
  treats those inputs as unauthenticated, as today.

## 2. Stages

### Stage 0: library prerequisites (separate branch, already planned)

Fixes C1 (re-seal per hop), C2 (relay AAD rewrite), C3 (nonce reuse
across reboots) and H4b (dedupe before authentication), section 0 of the
note. **Constraint for C3:** it must not reassign the packet nonce of
types later declared critical (callers of `next_packet_nonce_for`:
`src/packet/build.rs:174`, `:193`, `src/router/prepared_p2p.rs:131`).
Tests: the fail-first tests of that branch, plus a **Launch identity
test** (re-review L-a): with no type declared critical or command, Launch
and its acceptance frames are identical to 11.x apart from the fields the
C3 fix defines, and the receiving boards' acceptance, timing and
interlocks are unchanged in the sims. The C3 nonce change and the H4b dedupe change still go to
Rylan before they land (section 6). Lands before any stage below. The
H4b dedupe part and radio item 1.6 (anti-replay) touch the same receive
path: whichever lands second rebases (1.1).

### Stage 1: crypto back end and known-answer harness

- `CryptoBackend` trait (AEAD, hash/HMAC, RNG with health status, optional
  KEM and signatures) with back ends: software (RustCrypto AEAD, HKDF,
  `sha2` compact), boards and hosts (mlkem-native,
  mldsa-native, ST HAL HASH/AES/CRYP/RNG with the TRNG error handling of
  4.3).
- No wire change; the 11.x cipher stays until stage 4 replaces it.
- Tests: NIST ACVP/CAVP known-answer vectors for every primitive on every
  back end, run on target models in Renode for the boards; TRNG
  error-path tests on the G4 back end; constant-time checks (dudect or
  valgrind-based) for the symmetric paths on host.
- Measurements that close open planning numbers: code size, stack and
  cycles of mlkem-native and mldsa-native on G4, H5, U5, H7. The note's
  13.2-13.5 figures are pqm4's; these libraries are C-only on Cortex-M and
  may be larger and slower, so every PQ budget, N4's margin included, is
  provisional until this measurement (re-review L7). Also: the SLH-DSA
  verifier for root-signed release-key rotation (15.5), code size and
  above all bootloader RAM (the 7,856 B signature buffer, or streaming
  from flash); the boot-time cost of the every-boot image hash with the
  HASH peripheral (software SHA-256 about 30 ms on a G4); the
  HASH-peripheral cost of the critical check on N1; and, per part, which
  option bytes and sticky locks software can clear (15.5 table).
- Features: `pq-symmetric`, `pq-kem`, `pq-dsa`, `crypto-hw-*`.

### Stage 2: schema v4 declarations

- `crypto_class` (`data` | `decision` | `command` | `critical`),
  `on_auth_failure`, `critical_scope`, `critical_senders`, parsed and
  validated in Rust, C and Python schema code.
- Lands together with radio item 1.0 (1.1): the declarations travel in
  the shared discovery snapshot v4 per-type entry, one extensible layout
  for both designs, whose readers skip unknown fields. Test: a reader
  built without one design's fields decodes an entry that carries them
  and keeps every field it knows.
- Configuration-time refusals: a sealed, command or critical type with
  managed-variable or targeted-proxy delivery is rejected with an error
  naming the type (6.1).
- No crypto behaviour yet; a declared type behaves as today.
- Tests: no built-in types (an empty schema has no critical or command
  type; arbitrary test types get the declared behaviour; a code search in
  CI finds no type id or name in crypto code); the refusals; schema
  round-trip across languages.

### Stage 3: key store and provisioning (moved ahead of the MAC, re-review M5)

- `KeyStore` trait: write-once provisioning page, double-buffered
  rotating store with sequence numbers and CRC, reserve-ahead counters
  (blocks of 4096 for critical counters), whole-page erase, no writes in
  the critical window (10.6); incarnation handling (7.3); persisted
  critical floors (flash outside the window, backup registers always).
- `crypto::provision`: writes the write-once page and the counter
  reservations at the bench.
- No wire change.
- Tests: store fault injection (torn writes at every offset, power loss
  during erase), no write in the window, reserve-ahead skip after a
  reboot, floors surviving a reboot, write-once page never rewritten.

### Stage 4: critical-type MAC (Q1)

- Per-type sub-keys and 64-bit counters on the stage-3 store; trailer
  between payload and CRC, with the logical payload size field always
  present on critical types (no compression) so the trailer length is
  explicit (N1); counter low part in the nonce; canonical AAD
  (resolved endpoints, origin target set, flag mask 0x10, logical
  payload); replay state per (sender, type): floor, high-water mark,
  64-bit bitmap, seen set (16, or `critical_seen` up to 64), candidates
  searched nearest the mark; trigger budget for network-triggered
  challenges (one per pair per 60 s, only after 10 s without an `ok`
  frame of that (sender, type)), challenges and answers at background
  priority (N2, L-1); malformed critical frames (good CRC, bad size field
  or varint) delivered with the `malformed` verdict (P2);
  verdicts (`auth`, `freshness`); challenge and answer with the
  application payload hook; `resend`, `critical_ack`, `critical_prove`;
  alarm stream.
- Never drop: every critical frame is delivered with its verdict. Critical
  types bypass packet-id and content-hash dedupe; only an exact (sender,
  type, counter, tag) seen-set match after the tag check is suppressed
  (14.3).
- Relay rules: trailer and nonce untouched, no side re-encode for critical
  types, targets decided before any state; for types a router or relay
  cannot classify (no v4 declaration held), the payload region (after the
  last header field it understands, through the trailer) kept as one
  opaque blob: not compressed, re-encoded or length-checked; hop and
  reliable header, wire contract and CRC handled as today (P2, R1).
- The 11.x software cipher and managed credentials are removed here
  (frees about 1-2 KB on every board, 13.5); from here on the line is
  12.0-only (principle 1).
- Feature: `pq-critical-mac` (alone is enough for a board that only
  receives critical frames).
- Turns on the radio design's owner-authenticated properties (1.1).
- Tests: the "Critical and command types" list of the note's section 17
  for critical types, including in-power-cycle replay after a long run
  (fails against the floor-only variant) and a forged frame sent ahead of
  a predictable genuine one (fails against packet-id dedupe); an untagged
  and a wrong-length-trailer frame of a variable-length critical type
  delivering its payload intact (fails against the length-less trailer);
  a size field larger than the bytes present and a malformed varint
  delivered as `malformed` (fail against today's parser, which drops); a
  critical frame through a relay that lacks the declaration arriving
  with payload, size field and trailer unchanged (fails against per-side
  compression of unknown types);
  forged failures and re-prove notices not exceeding the challenge budget
  and never turning a verdict `unproven`; relay tests
  through every relay type; nonce ownership on every router path;
  failed-tag CPU budget; interop.
- `perf_smoke` on N1: critical-frame check with the HASH peripheral within
  a budget fixed in this stage from the stage-1 measurement (target: well
  under 50 us per frame, no change to non-critical frame cost), and the
  CPU cost of a forged critical-frame flood at CAN rate (7.6) measured
  against N1's frame-path budget.

### Stage 5: pairwise command streams (Q2 basis)

- Pairwise stream chains (model a) on the stage-3 store and the `command`
  class with `on_auth_failure` (14.4); replay windows committed after
  verification; no stream re-key in the critical window (8.3).
- Features: `pq-commands` (needs `pq-symmetric`).
- Tests: commands refused or delivered per declaration, commands working
  at once after a reboot, including a reset inside the critical window,
  and unaffected by epochs, authority loss and time steps; interop.

### Stage 6: group lineage, epochs and replay (model b)

- Epoch keys, sender chains and segments, sealed header, replay windows,
  new-incarnation exception, cold start (cases 1-4, widened two-sided
  window and its narrowing), downgrade rule.
- Feature: `pq-group`.
- Tests: the epoch, insider, overnight-convergence, in-window reset and
  replay tests of the note's section 17; loss-counting sims with crypto
  on (naive variant must lose frames, the design none except the scripted
  cases of section 11); timeout watchdog over the inventory of section 12.

### Stage 7: key authority, refresh and KEM (model c)

- `KA_CERT`, `KA_BEACON`, `KA_WRAP`, `KA_WRAP_KEM`, `REJOIN`; rank gate;
  refresh every `R` in every partition and through the critical window;
  merge; KEM renewal; revocation; master eligibility by class (hosts and
  Raspberry Pis, STM32U5, STM32H7; N4 for now).
- Features: `pq-authority` (eligible nodes), `pq-kem`, `pq-dsa`.
- Tests: election and authority tests, forward-secrecy tests, handover
  under load, partition and merge sims with loss counting, airtime budgets
  of 8.5.

### Stage 8: recovery secret (Q7)

- Recovery-secret page pair, `REJOIN_RS` and `RECOVER`, two-step rotation,
  revocation, holders on N0/N7 and optionally a flying eligible master
  (10.7).
- Feature: `pq-recovery`.
- Pending heads committed only on the board's receipt or on any
  authenticated board frame under the new heads; the board resends the
  receipt until the master's first frame under them (N5); nonce cache of
  64 per (board, `g`), persisted on hosts, evicting older incarnations'
  nonces first and then the oldest of the same incarnation (L-2); only
  older incarnations refused, so retries after a lost `RECOVER` are
  answered (N4); "store
  lost" flag in `REJOIN_RS`, fresh stream heads only after a store loss
  (N6);
  `RECOVER` through the `KA_WRAP` rank gate; KEM re-seed of `RS` after an
  OTA replaced compromised software (KEM boards).
- Tests: the recovery tests of section 17 (store loss, in-window reset,
  replay of a recorded `REJOIN_RS` leaving the master's heads unchanged,
  double reset before persist, revoked board, concurrent recovery, retry
  after a lost `RECOVER`, lost receipt, in-window reset keeping the
  persisted stream chain through a second reset,
  lower-rank `RECOVER` refused while N0 or N7 is live); commands and
  Launch-shaped command types never waiting on `REJOIN_RS` after an
  in-window reset.

### Stage 9: signed OTA (Q6)

- Library: manifest format, `ota::verify_manifest`, `ota::verify_image`
  (ML-DSA-44, SHA-256 with the HASH peripheral where present), root-signed
  release-key rotation with a monotonic key version (N8), per-chunk MAC
  under a session key, update commands as `command` types (15.5).
- Firmware (board repositories, outside SEDSnet): two-slot layout, trial
  boot and confirm, minimum security version, slot hash checked against
  the stored manifest at every boot, WRP on the bootloader and key pages,
  option bytes checked and re-applied at every boot and per-reset sticky
  locks per part (N3), double-buffered key page. A failed check always
  falls back to the other slot or stays in the bootloader, in the critical
  window too, and the option-byte re-apply is never deferred (Q11 = A). The
  per-part lock table is pessimistic for the G4 until stage 1 confirms
  which option bytes software can program (P3). Each board's bootloader
  must fit about 15 KB
  of verifier plus 3.5 KB of SHA-256 (to check per board; see section 3);
  a board whose bootloader cannot stays bench-update-only.
- Feature: `pq-ota-verify`.
- Tests: the OTA tests of section 17 (tampered images, wrong board, version
  floor, trial and fallback, forged or replayed commands, every update
  command refused by the board's updater from fill start to Reset and an
  open session aborted at fill start (fail-first against an updater
  without the check; msg553), the station refusing to send update
  commands in that span, release-key rotation refused without the root signature or
  with a key version not higher (replayed rotation), a changed option
  byte restored at the next boot,
  injected chunks refused on arrival, a slot modified after activation
  refused at the next boot).

### Stage 10: deployment adoption (application layer, other repositories)

- Station and boards declare their types: ABORT and the link-supervision
  heartbeat `critical` (group scope, senders N0 and N7); FLIGHT_STATE and
  the abort status readback/push `critical` (group scope, the reporting
  vehicle boards, and N0/N7 for the station's FLIGHT_STATE copy; S-STOP,
  msg556); OTA control `command`.
- Station: keep each ABORT's tagged bytes and re-send them with `resend`;
  stop copies and clear "owed" only on the authenticated `critical_ack`
  (today copies stop on unauthenticated board reports); **S-STOP**
  (msg556): a board status report (FLIGHT_STATE, abort status
  readback/push) stops the general repeats only with verdict `ok`, any
  other verdict is shown with an alarm and stops nothing, and it never
  clears "owed" for an ABORT it does not name. Fail-first test: three
  forged FLIGHT_STATE = aborted frames from a claimed vehicle-board sender
  (plaintext, then bad tag, then missing tag) and a forged abort status
  push leave "owed", the burst copies and the relay node's repeat running;
  it fails against today's station, where the plaintext forgeries clear
  "owed" and stop the copies. This changes how the station's ABORT
  repeats end, so it is an ABORT item: written only after Rylan's own yes
  (section 6). Until it lands, Rylan accepts today's risk with no interim
  GS change. Supply the owed
  list in the challenge-answer payload. Boards: `critical_prove()` at
  arming; act on critical frames whatever the verdict, alarm on non-`ok`
  (Q1).
- The S-STOP rule above is the authenticated ABORT-stop input the radio
  design relies on (1.1).
- **Launch as a `command` type: only after Rylan's yes** (section 6).
- **Radio ABORT tagging depends on the radio redesign** (Q9, re-review
  M6): the tagged radio ABORT (102 B worst case, with the size field) is
  adopted only after the redesign has proved that it fits its slot under
  the new adaptive turn plan. The radio driver's part is frame scheduling
  only.
- **No CAN-only interim** (re-review N1): declarations are schema-wide,
  so ABORT, the heartbeat and the S-STOP status frames stay undeclared (plaintext, as today) on
  every path until every path, the radio included, tags them; they are
  then declared critical everywhere at once.

### Stage 11: release 12.0.0

- After radio items 1.1-1.9 and PQ stages 3-10 (1.1); one 12.0.0 tag for
  both designs.

- Usage and API documentation in the same commits as each stage; release
  through the usual tag flow; boards move to the release from main.

## 3. Per-board budgets

From the note's 13.4-13.5 (software builds; less with HASH/AES
peripherals) and the stage-1 measurements still to come.

| Node | Part | Role | Features | Known now | Waits on |
|---|---|---|---|---|---|
| N1 | H523 | receiver of critical frames, command endpoint, group member | `pq-symmetric`, `pq-critical-mac`, `pq-commands`, `pq-group`, `pq-recovery`, `crypto-hw-hash` | about 3-4 KB flash to free with HASH and the old cipher gone; RAM fits; its high-rate types stay plaintext `data` unless `perf_smoke` passes | N1 flash audit (running), stage-1 cycle counts; `perf_smoke` budget incl. forged-flood cost |
| N2 | G491 | critical receiver, command endpoint, group member | as N1, software hash | flash fits; RAM margin about 0.5 KB, 1 KB headroom advised | stage-1 RAM measurement |
| N3 | G491 | as N2 | as N2 | about 1.5-2 KB flash to free | N3 flash audit, trim list |
| N4 | G491 | as N2, plus master if it flies (for now) | adds `pq-authority`, `pq-kem`, `pq-dsa` | PQ fits with about 7 KB margin | stage-1 mldsa-native size and signing time (margin provisional, pqm4 figure) |
| N5 | G491 | relay-only until room is freed | none (keyless relay) | about 5 KB flash and 1.4 KB RAM to free for critical participation | N5 flash audit, trim list |
| hub | G491 | relay-only until room is freed | none (keyless relay) | about 1.8 KB RAM to free | audit, trim list |
| N6 | U585 | master-eligible | all, `crypto-hw-aes`, `crypto-hw-hash` | fits | - |
| H7 | H735 | master-eligible | all, `crypto-hw-cryp` | fits | - |
| N0, N7 | hosts | authority, critical senders, recovery holders | all (vendored C; `aws-lc-rs` only in tests) | - | - |

OTA bootloader space (about 18.5 KB, more with the SLH-DSA verifier for
root-signed key rotation) is unknown for every board until each
bootloader region is checked; a board without room stays
bench-update-only. All PQ figures in this table are pqm4's and provisional
until stage 1. No feature drop is decided (Q3): the trim
lists go to Rylan after the audits.

### 3.1 Per-part checklist

- [ ] **TRNG entropy (msg571).** The TRNG must deliver at least 4 bits of
  min-entropy per byte (the `rng::fill` seed assumption in
  `Usage-PQ-Crypto.md`; its health tests do not enforce it). Verify it for
  each board part from the part's documentation and a measurement:

  | Part | Status |
  |---|---|
  | STM32G4 | documented, unverified |
  | STM32H7 | documented, unverified |
  | STM32U5 | documented, unverified |
  | STM32H5 | documented, unverified |

## 4. Tests that run at every stage

- The full existing suites (Rust, C, Python) and the stage's fail-first
  tests.
- Loss-counting sims with crypto on (rotation, handover, merge, time-step
  attack, resets), compared with the naive variant (note section 17).
- Interop: Rust, C and Python against each other; host against board
  builds in Renode.
- `perf_smoke`: N1 receive and transmit paths, critical-frame check cost,
  and per-stage budgets for G4 boards; any regression on N1 blocks.
- Fuzzing targets added as each format appears (sealed header, AAD
  builder, trailer, challenge and answer, `KA_*`, `REJOIN`, `REJOIN_RS`,
  manifest).

## 5. Rollout order across boards

Hosts first (N0, N7), then N6 and H7, then N4, then N2 and N3, then N1
after its audit; N5 and hub stay keyless relays until their trims land.
Because the whole stack is updated together, a stage's wire change ships
to all nodes at once in a release; features decide what each board links.

## 6. Changes that need Rylan's yes

- **Launch as an authenticated `command` type** (stage 10; note 14.4): a
  Launch-path change. Nothing about Launch is written before his approval.
- **Second-board acceptance as an authenticated command** between two
  boards (needs a board-to-board pairwise key): part of the same Launch
  change.
- **Board ABORT receive path** (stage 10): adding verification and alarms
  to how N2 and N3 receive ABORT does not change what they do with it (Q1:
  act whatever the verdict), but it touches the abort path, so the change
  goes to Rylan for review before it lands.
- **Heartbeat and link-supervision verification** (stage 10, re-review
  M7): tagging and verifying the link-supervision heartbeat touches the
  link-loss aborts (AB closes at once, VB aborts after 10 s), so it goes
  to Rylan with the ABORT receive path. Heartbeats are counted whatever
  the verdict (Q1); the residual that an outsider can keep supervision
  alive with bad-tag frames, as with today's plaintext, is stated (14.6).
- **Stage 0's C3 nonce change and H4b dedupe change**: they touch every
  frame, Launch included; they go to Rylan with the Launch identity test
  of stage 0 (Launch frames identical apart from the fields the C3 fix
  defines; acceptance, timing and interlocks unchanged) before they land.
- **Q11: decided = A** (msg552): a failed every-boot image check falls
  back or stays in the bootloader as on the ground; no window exception
  (boards are never flashed mid-flight, so a failure there is corruption,
  msg553). OTA is refused from fill start to Reset by the board updater
  and the station (stage 9).
- **Station ABORT repeat and acknowledgement** (stage 10): stopping copies
  only on the authenticated acknowledgement changes the station's ABORT
  behaviour; for review.
- **OTA activation in board bootloaders** (stage 9): firmware changes in
  the board repositories, reviewed and pushed through the usual board
  flow.
