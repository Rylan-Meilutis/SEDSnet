# Post-quantum payload encryption (design note)

Status: decisions final (Q1-Q11); Rylan's final go for the staged
implementation plan given (msg552), with each Launch/ABORT item still
needing its own yes. Revision 15 adds S-STOP (msg556, 14.6). Revision 14 (re-reviews of revisions 9-13 folded in). Revision 9: Rylan's decisions on
every open question (Q1-Q10) folded in, after an independent security review and seven
re-reviews; section 19 maps every finding and decision to the change made
or to a reasoned rejection. Target release: SEDSnet 12.0.0
(section 16). Prototype code was built only to measure code size and stack
use (section 13.3); none of it is committed.

Node names follow the example deployment used in
[batching-and-compression.md](batching-and-compression.md): N0 is the host
base station, N1 a speed-critical controller, N2 to N4 small CAN-only boards,
N5 the radio relay on the vehicle, N6 a large sensor node, N7 a backup base
station (a host) and "hub" a bus hub. "H7" is an STM32H735 prototype board.
A **critical type** is any type the application declares `critical` in
its schema (14.2); the library has no built-in list. In the example
deployment the application declares its ABORT and its link-supervision
heartbeat critical; "Launch" means the deployment's launch command and its
acceptance path, which the application would declare a `command` type
(14.4). In this note "captured" or "compromised" node means one whose
software or keys an attacker controls through the network or an update;
physical access is out of scope (Q6, section 3).

Contents

0. Prerequisites (library fixes landing separately)
1. Requirements
2. Current state (what the code does today)
3. Threat model
4. Algorithms and libraries
5. Key hierarchy
6. Sealed frame format
7. Per-message keys, replay and CPU budget
8. Models (a), (b), (c)
9. The network master: election, handover, partitions
10. Epochs and rotation that never stop
11. Efficiency and loss, per re-key type
12. Timeout inventory and the resync bound
13. Embedded budgets per board
14. Critical types, command authentication and safety
15. Enrolment, provisioning, revocation
16. Versioning and migration
17. Test plan
18. Decisions
19. Review response

---

## 0. Prerequisites (library fixes landing separately)

These defects in the 11.x E2E path are being fixed in the library on their
own; this design assumes them fixed and does not repeat the fixes:

- **C1** Re-sealing on every reliable hop with the same nonce and a new AAD
  (`router/hop_offer.rs:20-27` -> `router/item_routing.rs:270-290`).
- **C2** Keyless relays rewrite the hop header inside a sealed frame's AAD
  (`hop_offer.rs:31`, `side_tx.rs:361`), so the endpoint fails to open it.
- **C3** Nonce reuse across reboots (timestamp + 16-bit counter nonce,
  `wire_format/codec.rs:277-288`). **Constraint on that fix** (re-review
  X-7): it must not reassign or rewrite the packet nonce of critical-class
  types. In 12.0 the critical layer sets that field to the critical counter's
  low part (14.3) when the packet is built, and every router path must
  carry it unchanged. The paths that assign nonces today are the callers
  of `next_packet_nonce_for` (`src/packet.rs:74`): `src/packet/build.rs:174`
  and `:193`, and `src/router/prepared_p2p.rs:131`. Each needs a test that
  a critical-class frame's nonce is the critical layer's value after every
  router, relay and side re-encode path (section 17).
- **H4b** Replay/dedupe state is updated before authentication
  (`router/rx_item.rs:398-405`, `router/replay_window.rs:195-210`): one
  forged frame with a victim's source address and a new origin epoch makes
  every later genuine frame `Stale` until the victim reboots. 12.0 requires
  that no replay window, origin epoch or dedupe entry moves on a frame that
  has not authenticated (section 7.4).

## 1. Requirements

Base requirements:

- **B1** The core encryption is post-quantum: ML-KEM for key establishment,
  ML-DSA or SLH-DSA for signatures, 256-bit symmetric keys. Hardware
  acceleration is used where the chip has it.
- **B2 (model a)** Direct streams between two clients set up their symmetric
  keys with an asymmetric PQ KEM exchange.
- **B3 (model b)** Pub/sub (most traffic) can run on pre-shared keys.
- **B4 (model c)** Or on asymmetric keys plus a host controller (the network
  master, section 9) that the peers trust and that distributes and rotates
  group keys.
- **B5** Keys change regularly. A leaked message key decrypts one message,
  not every message.

Network master (section 9):

- **M1** One network-master role, aligned with SEDSnet's time-sync election,
  not a second competing election.
- **M2** Only enrolled nodes can stand and win; the ranking is deterministic
  so all peers agree without the base station; the base station is
  preferred when present.
- **M3** Handover has no gap; peers accept the previous epoch for a bounded
  grace window; traffic (critical types, commands, time sync) is never
  blocked.
- **M4** Partitions keep working on their own; on reconnect a deterministic
  merge gives one master and one key lineage, with both old lineages
  accepted during the grace window. Time sync converges under its existing
  rules (no network time step from fill start until reset).
- **M5** Master lost in flight: peers keep the current keys and time;
  nothing safety-related waits on keys. A rogue master is limited, can be
  revoked, and cannot win by claiming a rank it does not have.

Rotation continuity (section 10), each with a test in section 17:

- **R1** Rotation continues through master loss, election and partition.
  Bound: the interval between two epoch-key changes on any node is at most
  `P` (rotation period; alignment can only make a change earlier, section 10.1). Master
  loss and election add zero: epochs advance from each node's own
  monotonic clock, with no message from anyone.
- **R2** Reconnected partitions merge automatically to one lineage, with no
  operator action, within the resync bound of section 12 (at most 0.8 s on
  the radio, under 20 ms on CAN).
- **R3** With no master at all (between loss and election, or in a
  partition with no eligible node), epochs and ratchets keep advancing
  locally, so per-message keys still change. Only post-compromise refresh
  (section 10.3) waits for an eligible master.

Efficiency and no loss (section 11):

- **E1** Re-keys are cheap: the default step is a local symmetric ratchet
  step with zero airtime; KEM work happens only for periodic refresh,
  post-compromise recovery and merges, and is never on a frame's path.
- **E2** No frame becomes undecryptable because a key changed: overlap and
  grace windows, the epoch id in every header (3 bytes, section 6),
  bounded skipped-key windows, and receivers keep the previous epoch and
  lineage until they are confirmed superseded.
- **E3** No traffic pause during any re-key.
- **E4** Reliable frames retransmitted across an epoch change still
  decrypt: a retransmit is the same ciphertext, and the keys stay available
  until the ack or the give-up.

Timing (section 12):

- **T1** Election, handover, re-key, merge and reboot cause no gap any
  system timeout can see. Every frame is sealed and opened with keys
  already held; the extra time to decrypt caused by a key change is zero.
- **T2** The resync itself finishes well inside the tightest timeout that
  could be affected (section 12.2).

## 2. Current state (what the code does today)

Read from `origin/dev` at 11.0.0 (`bfc9e14`).

### 2.1 Wire

- Frame flag `0x10` marks an E2E-sealed payload (`src/wire_format.rs:136`,
  `:169`). A sealed payload carries a logical size, then
  (`src/wire_format/codec.rs:292-338`): ULEB128 `key_id`, ULEB128 plaintext
  length, ULEB128 nonce length, the nonce (12 B), a one-byte tag length, the
  tag (at most 32 B, `E2E_TAG_CAP`) and the ciphertext. Overhead is
  32 to 37 B per frame with a 16-byte tag.
- The nonce (`codec.rs:277-288`) is 4 bytes of type XOR rotated source
  address, the low 48 bits of the packet timestamp, and the 16-bit packet
  nonce, sent in full.
- The AAD is every header byte before the payload (`unpack.rs:127`,
  `codec.rs:319`), including the reliable (hop) header and the origin.
- Sealed frames are never bundled or batched (`wire_bundle.rs:56`,
  batching doc section 6).
- A relay with no handler for a sealed type forwards it without the key
  (`router/rx_dispatch.rs:613-622`).

### 2.2 Policy and keys

- Per-type policy `E2eEncryptionPolicy` = `PreferOff` / `PreferOn` /
  `RequireOn` (`src/message_meta.rs:157-165`), carried in schema snapshots
  from version 3. Router modes `Disabled` / `RequiredOnly` / `Preferred`
  (default) / `ForceAll` (`router/item_routing.rs:173-190`). A `RequireOn`
  type with no crypto available is refused at send and at local
  consumption. Internal control types are never sealed.
- One `e2e_key_id` per router (`router/config.rs:131`).
- Key sources, in order (`src/crypto.rs:442-489`): a registered C provider,
  a registered Rust provider, then the software keyring (8 slots of 32 B;
  keys under 16 B refused; other lengths SHA-256 hashed; volatile wipe on
  removal).
- The software cipher is hand-rolled: an HMAC-SHA256 counter-mode keystream
  and a truncated HMAC-SHA256 tag on a hand-written SHA-256
  (`crypto.rs:605-760`). Its HMAC inputs are concatenated without length
  framing (the nonce is variable-length, so `nonce || aad` boundaries are
  ambiguous), and its tag compare is a hand-written loop rather than
  `subtle`. It is removed in 12.0, not repaired.
- `ManagedCredential` (`crypto.rs:281-358`): an 80-byte record "signed"
  with HMAC-SHA256 under a shared root key, so every verifier can mint
  credentials. Removed in 12.0.

### 2.3 Bindings

- C: `seds_crypto_*` (`src/c_api/crypto.rs`): providers, software keys,
  direct seal/open, managed credentials.
- Python (`src/python_api/crypto.rs`): `crypto_register_software_key`,
  `crypto_remove_software_key`, `crypto_software_key_registered`,
  `crypto_clear_software_keys`, `crypto_available`,
  `crypto_register_provider(seal, open)` / `crypto_clear_provider`,
  `crypto_seal` / `crypto_open`, `crypto_issue_managed_credential` /
  `crypto_verify_managed_credential`. Keys only as `bytes`/`bytearray`,
  copies wiped, keys never in errors.
- The docs leave key exchange to the application
  (`docs/wiki/Usage-Python.md:219-223`).

### 2.4 `scripts/release_credentials.py`

Not a runtime keyring: it keeps the PyPI release token in the OS credential
store (plaintext and third-party backends refused), writes only a
non-secret reference file, and migrates a legacy plaintext token only after
a verified secure write. Its pattern is the one the host-side key store in
section 15 follows.

### 2.5 What the deployment uses today

Nothing. The example deployment's schema declares no `e2e_encryption`
policy, no node registers a key or provider, and the base station's tests
build routers with E2E `Disabled`. All traffic, ABORT and Launch included,
is plaintext with a CRC32. Section 14 adds authentication of
application-declared critical and command types (Q1, Q2 decided).

### 2.6 What breaks for 10.x / 11.x nodes

The stack is updated together, so no interop is planned. With 12.0:

- 12.0 sealed frames use a new header and a canonical AAD (section 6); a
  10.x/11.x node rejects them as malformed sealed payloads (the checks in
  `codec.rs:340-379` fail closed), and vice versa.
- Plaintext frames are unchanged, so mixed versions still exchange
  plaintext traffic.
- The schema snapshot moves to version 4 (per-type `crypto_class`,
  section 14.2); 11.x cannot parse it.
- The provider callbacks, software keyring and managed credentials are
  replaced (section 16.2).
- Discovery capability bit 3 is redefined to "12.0 PQ crypto suite"; a new
  bit says "key-authority eligible".

## 3. Threat model

Attackers and capabilities considered:

- **Harvest now, decrypt later.** Everything on the radio and CAN is
  recorded and attacked later with a quantum computer: confidentiality must
  rest on ML-KEM and 256-bit symmetric keys, never on RSA/ECC alone.
- **Active radio attacker (outsider).** Injects, replays, delays and drops
  frames, and can win the unauthenticated time-sync election (time sync is
  owned elsewhere and stays unauthenticated; section 10 makes keys immune to
  it).
- **Physical access: out of scope** (Q6, decided). Boards stay
  reflashable: no RDP level 2, debug ports stay usable at the bench.
  Someone with physical access can read or replace any key; that is
  accepted. The design therefore spends nothing on key-store extraction
  hardening, tamper erasure or anti-readout measures; where such a
  property comes free (the backup registers' tamper erase, SAES on N6) it
  is noted, not relied on. Forward secrecy and post-compromise recovery
  (section 5) remain, against a node compromised through software or
  through its host.
- **Unauthorised network traffic poisoning boards.** The main threat:
  injected, replayed or forged frames that change board state. Covered by
  authenticated critical types (alarm, never drop), authenticated command
  types (refuse on failure), pairwise streams, the authenticated authority
  and replay windows (sections 7, 9, 14).
- **Unauthorised OTA updates.** A malicious image controls the board and
  every key on it. Covered by signed images verified by the bootloader
  before activation, authenticated update commands with replay
  protection, and a rollback and version policy (15.5).
- **Compromised base-station host (N0).** N0 is the rank-0 authority and an
  endpoint for every client and command stream: its compromise is total for
  the network. Mitigations: N7 holds its own, separate keys and roster rank;
  the root signing key stays offline; N0's operational key should live in a
  hardware token or OS credential store, never in a file.
- **Malicious keyless relay.** Can drop, delay, reorder and duplicate
  sealed frames and forge hop ACKs (hop reliability is not authenticated).
  It cannot read or forge sealed payloads. Forged hop ACKs are an
  availability attack; end-to-end receipts are sealed (section 7.5), so
  origins still retransmit until an authentic receipt arrives.
- **Compromised member.** Holds group keys: can read group traffic and
  forge group-keyed frames from any sender (section 8.2 limits this for
  decision-driving types). Cannot forge pairwise streams, claims, wraps or
  revocations (section 9).
- **Clients.** Client authorization (who may send which command) is N0's
  job, not the crypto layer's; crypto only protects the N0-client session.
- **Traffic analysis.** Frame headers (type, source, endpoints, sizes,
  timing) stay in clear for routing. Accepted.
- **Denial of service.** Jamming and dropping cannot be stopped by crypto.
  Crypto must not add new ways to deny service (CPU, airtime amplification,
  replay-window poisoning) and must never make a critical frame wait.
- **Compromised member** (software): see above; a board running
  attacker-controlled software holds its group keys and can forge
  group-tagged critical frames, which receivers deliver (Q1); its pairwise
  streams and command keys are its own only.

## 4. Algorithms and libraries

### 4.1 Choices

| Purpose | Algorithm | Why |
|---|---|---|
| Key establishment | **ML-KEM-768** (FIPS 203) | Every board that can run a KEM fits 768 (section 13). 512 stays a build option. |
| Claims, roster updates, revocations | **ML-DSA-44** (FIPS 204), verified only on hosts and eligible boards | cheap enough to verify on eligible boards; sent rarely (section 9.3) |
| Provisioning root | **SLH-DSA-SHA2-128s** (FIPS 205) | hash-based only; slow signing is fine offline; the 7,856 B signature travels only over the bench link |
| Payload AEAD | **AES-256-GCM** with hardware AES (N6, H7, hosts); **ChaCha20-Poly1305** elsewhere | software AES is slow and large; ChaCha20 is constant-time by construction |
| Critical-type MAC (section 14.3) | HMAC-SHA-256 truncated to 4 or 8 B | 4 B fits the example deployment's radio abort budget best (14.6); static keys per sender, sub-keys per declared type |
| Firmware image signatures (section 15.5) | **ML-DSA-44** under an offline release key | the verifier is already needed on eligible nodes; verification at activation only (8.4 ms on a G4) |
| KDF | **HKDF-SHA-256** with fixed-width, length-prefixed `info` (section 5.1) | N1, N6 and H7 have a SHA-256 HASH peripheral |
| RNG | hardware TRNG with health checks, through a DRBG; OS RNG on hosts | |

### 4.2 Hybrid

Recommendation: **classical hybrid on hosts only.** Host to host (N0, N7,
client sessions through N0) uses X25519 + ML-KEM-768 with an X-Wing-style
combiner; the cost is negligible and it covers an implementation flaw in a
young ML-KEM library.

Boards have no classical hybrid. Revision 1 claimed that mixing the
provisioning PSK made board keys "secure if either holds", equivalent to
hybrid. That was overstated: the PSK is not an independent hard problem but
a secret in flash that a board capture exposes. Stated correctly: on a
KEM-capable board, confidentiality holds if ML-KEM holds, or, if ML-KEM is
broken, for as long as the board's ratcheted secrets were not captured. On a
board without a KEM, confidentiality is exactly the secrecy of its
ratcheted symmetric chain (256-bit, quantum-safe, but lost to a capture
from that point on).

No Ed25519 composite on signatures: the root is hash-based, and ML-DSA
signatures are accepted only from keys the root-signed roster names.

### 4.3 Libraries (no hand-rolled primitives)

Status as read on 2026-12-28; re-check at implementation, including RustSec
advisories for every crate.

**Decided (Q8, msg542; amended msg571/579): mlkem-native and mldsa-native
on boards and hosts; `aws-lc-rs` for tests only.** AWS-LC's Apache-2.0-only
and OpenSSL-licensed parts are incompatible with GPL-2.0-only in a shipped
build, so `aws-lc-rs` is a dev-dependency that cross-checks the back end in
tests and is never linked into the library; hosts use the same vendored C
and seed the RNG by registering an operating-system entropy source. pqm4 figures below stay as benchmark references
for planning; the chosen libraries' cycle counts, stack and code size are
measured on each target in the first implementation stage. RustCrypto
`ml-kem`/`ml-dsa` serve only as an independent implementation in interop
tests; `libcrux` is not used. The table is kept for the record.

| Library | Use | Licence | `no_std` | Review status and notes |
|---|---|---|---|---|
| RustCrypto `ml-kem` 0.3.8, `ml-dsa` 0.1.3 | hosts, tests | Apache-2.0 OR MIT | yes | Pre-1.0 (APIs still change). READMEs: never independently audited. Measured `ml-kem` no-alloc stack 45-55 KB (13.3): unusable on boards. |
| `libcrux-ml-kem` (Cryspen) | hosts | Apache-2.0 | yes | formally verified (hax/F*): panic freedom, correctness, secret independence |
| `aws-lc-rs` (AWS-LC) | hosts: ML-KEM, ML-DSA, X25519, AES-GCM | Apache-2.0 / ISC | no | AWS-LC holds FIPS 140-3 validations including ML-KEM |
| OpenSSL 3.5+ | Python host tools: ML-KEM, ML-DSA, SLH-DSA | Apache-2.0 | no | widely reviewed; FIPS provider |
| pqm4 (`m4fstack`, `m4fspeed`, `m4f`) | Cortex-M ML-KEM, ML-DSA | per implementation, CC0 / public domain / MIT | C, no OS | research reference, not a product audit. **Pin a commit after the 2024 KyberSlash fixes** (secret-dependent division) and run the NIST KATs on the target itself. |
| mlkem-native / mldsa-native (PQ Code Package) | alternative Cortex-M C | Apache-2.0 / ISC / MIT | C | CBMC memory-safety proofs for the C; HOL-Light proofs cover AArch64/x86-64 assembly only, **not Cortex-M**. |
| PQClean `clean` | SLH-DSA verify on eligible boards | CC0 / public domain | C | reference, KAT-tested |
| RustCrypto `chacha20poly1305` 0.11, `aes-gcm` 0.11, `hkdf` 0.13, `sha2` 0.11 (compact), `subtle` | hosts and boards | Apache-2.0 OR MIT | yes | NCC Group audit (2020) of earlier AEAD versions. The software `aes` crate uses constant-time fixslicing and `polyval`/GHASH a constant-time software multiply; on boards with hardware AES the peripheral is used instead. |
| ST HAL CRYP/AES/HASH/RNG drivers | hardware back ends | BSD-3-Clause | C | vendor. TRNG use must check the seed/clock error flags (`SECS`/`CECS`), discard output on error, re-initialise, and feed a DRBG with a continuous health test. |
| `x25519-dalek` / `curve25519-dalek` | host hybrid (aws-lc-rs is tests only) | BSD-3-Clause | yes | Quarkslab audit (2019) |

## 5. Key hierarchy

### 5.1 KDF encoding

Every derivation is `HKDF-SHA-256(salt, ikm, info)` with

```
info = "SEDSnet-pq-v1" || u8(label id) || u64(network id) || u8(suite)
       || u8(key class) || fixed-width fields of that label (u16/u32/u64 LE)
       || u16(len) || variable field (only where unavoidable, length-prefixed)
```

so no two labels or field layouts can collide, and every key is bound to
the network, the suite and its class. MAC keys (claims, beacons, safety
tags, receipts) are derived under their own labels, never reused as AEAD
keys.

### 5.2 Secrets

```
Provisioning root (offline, SLH-DSA-SHA2-128s)
 └─ signs the ROSTER: node id, eligibility, roster rank, ML-DSA and KEM
    public key hashes, roster version; and the operational ML-DSA-44 keys
    of N0 (rank 0) and N7 (rank 1), the only keys allowed to sign
    revocations and roster updates

Per board B, installed at provisioning, then RATCHETED in the rotating
store (section 10.6); only the write-once provisioning page holds static
secrets (the critical keys, and the recovery secret if Rylan chooses one,
section 10.7):
  WK_{M,B,0}       initial wrap-chain head for each eligible master M
                   (installed on B and on M only; the provisioning host
                   does not keep it, section 15.4)
                   WK_{M,B,k+1} = HKDF(WK_{M,B,k}, "wrap-next")
                   wrap k is sealed under WK_k. The member, on opening it,
                   derives WK_{k+1} and keeps WK_k too; it replies with a
                   receipt sealed under a key derived from WK_{k+1}, which
                   proves it moved. The master erases WK_k only on that
                   receipt; the member erases WK_k only when it sees M use
                   k+1 (next wrap or beacon). Until then both links stay,
                   and beacon MACs use the newest link the member has
                   confirmed, so a lost receipt never sticks the chain.
                   A REJOIN states the wrap index j of the newest link the
                   member holds and is MACed under a key derived from
                   WK_{M,B,j}. The master holds k (and k+1 once it has
                   sent wrap k), derives forward from its oldest held link
                   to j (at most one step, never backward) and verifies
                   under the key for j; a j it cannot reach that way is
                   refused and counted, never guessed
  SC_{N0,B,0}, SC_{N7,B,0}   pairwise stream-chain heads (model a),
                   ratcheted and persisted with reserve-ahead (10.6); the
                   incarnation is bound into every stream message key
  SK_{S,B}, SK_{S,G}   static critical-type MAC keys (section 14.3; authenticity
                   only, never confidentiality), write-once page
  KEM keypair      KEM-capable boards only; renewed every R (section 10.3)
  ML-DSA keypair   eligible boards only (claims)

Group (models b/c):
  Lineage L_r      32 B. L_0 = HKDF(group secret); L_{r+1} = HKDF(fresh ||
                   L_r, "refresh"). L_r is erased when L_{r+1} is confirmed
                   (section 10.4) and has a maximum life of R_max epochs
  Epoch key        EK_{r,e} = HKDF(L_r, "epoch", u32 e)   random access:
                   no chain walk, no catch-up cost, O(1) for any epoch
  Sender chain     CK_{r,e,s,i,0} = HKDF(EK_{r,e}, "chain", u32 s, u32 i)
                   (s sender id, i sender incarnation)
  Segment keys     CK_{j+1} = HKDF(CK_j, "seg"), K messages per segment
  Message key      (mk, nonce) = HKDF-Expand(CK_j, "msg", u32 n), 32 + 12 B
```

Forward secrecy, stated plainly (corrects revision 1):

- A leaked message key opens one message (B5).
- A leaked segment key opens the rest of that segment and later segments of
  that sender in that epoch.
- A captured node yields its current lineage and every epoch of it, past
  and future, until the next confirmed refresh; it does not yield earlier
  lineages (erased) or earlier wraps (the wrap chain is ratcheted and its
  old links erased). Forward secrecy against capture is therefore the
  refresh interval `R` for group data, and per-wrap for wrapped secrets.
- A KEM-capable member also gets post-compromise recovery at the next
  refresh, because each refresh is encapsulated to a KEM key renewed every
  `R`. A board without a KEM does not: an attacker who captured its wrap
  chain can follow every later wrap until the board is re-provisioned.

## 6. Sealed frame format

Flag `0x10` stays the "sealed" flag. The sealed payload:

| Field | Size | Notes |
|---|---|---|
| logical size | ULEB128 | as today |
| suite / key class | 1 B | high nibble: suite (1 = ChaCha20-Poly1305, 2 = AES-256-GCM); low nibble: key class (group, pairwise stream, wrap, receipt) plus a bit saying the incarnation is random (below) |
| lineage tag | 1 B | low 8 bits of the lineage counter; a node holds at most 3 lineages |
| epoch | 2 B | u16 LE, low 16 bits; resolved against the receiver's own epoch, which section 10 keeps within one epoch of the truth, so the 16-bit field is never ambiguous (an attacker cannot move a receiver's epoch) |
| incarnation | 2 B | persisted boot counter, committed before the first seal (section 7.3); 6 B random when the store failed (key-class bit set) |
| message counter | ULEB128, 1-3 B | per (sender, incarnation, epoch) |
| tag | 16 B | |
| ciphertext | rest | |

The **epoch id** is the lineage tag plus the epoch: 3 bytes. Typical
overhead is 23-25 B, about 10 B less than today, because the nonce is
derived and not sent.

### 6.1 Canonical AAD

The receiver rebuilds the AAD in a fixed canonical form; the sender
authenticates the same form. It is never "the bytes before the payload":

```
AAD = u8(format version)
   || u8(flags & 0x10)             only FLAG_E2E_ENCRYPTED_PAYLOAD
   || u8(AAD class)                0 sealed frame, 1 critical tag
   || u32(type) || u32(source address) || u16(time epoch or 0)
   || u16(endpoint count) || u32(endpoint id)... (the resolved set:
                                   the type's schema endpoints when the
                                   frame uses the default form, else the
                                   explicit list; sorted, deduplicated)
   || u16(target count) || u64(target sender hash)... (the origin's
                                   frozen target set, sorted; 0 = none)
   || u64(timestamp ms) || u32(logical size) || u16(packet nonce)
   || u16(origin epoch) || u16(origin seq)
   || sealed header fields above, fixed width (suite, lineage tag, u16
      epoch, incarnation as 6 B, u32 counter)
```

**The flag mask is exact** (re-review Y-3), the same for sealed frames
and critical tags. Of the flag bits (`src/wire_format.rs:165-173`) only
0x10 (encrypted payload) is covered. 0x02 (reliable header present) is
added and removed by hops. 0x01 (compressed payload) is toggled per side
by `payload_encoding_for_side` (`src/wire_format/pack.rs:170-240`), so the
AAD and the critical tag cover the **logical (decoded) payload**, never the
encoded bytes. 0x04 (wire contract), 0x08 (packet nonce present), 0x60
(endpoint form) and 0x80 (time epoch present) are presence or encoding
bits of fields that the AAD already carries in fixed width with 0 for
absent (targets as an empty set), so covering them would only bind the
AAD to encoding choices.

Endpoints are canonicalised to the **resolved set** (re-review Z-6): a
router that switches a frame between the schema-default form (endpoint
bits 0x00) and an explicit list of the same endpoints leaves the AAD
unchanged; a router that changes the set itself breaks the tag, which is
intended.

**Target senders are in the AAD; the rest of the wire contract is not**
(re-review Z-3). Receivers act on targets (`item_targets_local_sender`,
`src/router/item_routing.rs:340`, called from `src/router/rx_dispatch.rs:623`
before a packed frame is consumed), so an outsider who could retarget a
genuine sealed or critical frame away from its real recipient would make
that recipient skip it, or, worse, make some node commit replay state and
send a receipt for a frame meant for someone else. Why targets change in
transit today: a frame's owner set is frozen when it is first routed and
is "never rewritten" (`src/router/e2e_destinations.rs:31`), except that a
**targeted proxy** creates a separate downstream contract for the subtree
behind it (`resolve_proxy_segment`, same file, line 59), and
`pack_routed_packet` attaches or preserves the contract on forwarding. For
sealed and critical-class types 12.0 therefore requires:

- The origin freezes the target set before sealing or tagging and it is
  covered by the AAD (above). An untargeted frame (empty set, meaning all
  holders of its endpoints) is covered as empty.
- No router, relay or proxy adds, removes or rewrites targets of a sealed
  or critical-class frame; a proxy forwards such a frame to its subtree by
  endpoint under the origin's set (for critical frames the origin sends them
  untargeted to the vehicle boards). A frame whose targets were changed
  fails its tag and is dropped like any forgery.
- **Targeting is decided before any state is touched**: a receiver checks
  "targets me" on the authenticated target set first; a frame not
  targeting it is forwarded or ignored and changes no replay window,
  origin epoch, dedupe entry, seen set or ratchet, and earns no receipt
  (with prerequisite H4b, nothing moves before authentication either).

**Managed-variable and targeted-proxy delivery are refused for sealed and
critical-class types** (re-review W-1). Managed-variable delivery freezes one
contract per advertising segment, targeted at the announcer router, which
replicates to the owners behind it; a targeted proxy
(`resolve_proxy_segment`) re-resolves the downstream targets. Both change
the target set per segment, so under the rule above they would need a
seal or tag per segment: that contradicts "sealed once at the origin",
and for critical types it would give one counter value several tags,
which the seen set reads as a regression. The design therefore refuses
these types for both delivery modes **at configuration time** (schema
and router configuration are rejected with an error naming the type),
not at run time. The alternative, the origin freezing the final owners
itself with the segment router forwarding under that set, was not
chosen: the origin does not see the owners behind an announcer or proxy
(that is why those modes exist), so it would need the owner lists pushed
to it, and every membership change behind a segment would re-freeze the
set. Trade-off of the choice: sealed and critical types reach owners behind
a segment router only untargeted (by endpoint, all holders) or by an
explicit target list the application gives at the origin; they lose
per-segment fan-out. Nothing current breaks: the critical frames are sent
untargeted to the vehicle boards, and the FLIGHT_STATE copy in the ABORT
pair stays unsealed and untagged (14.6), so it may still use any
delivery mode.

The other contract fields (payload shape) are excluded: a receiver decodes
a sealed or critical-class payload by its own schema shape for that type and
ignores a contract's shape (the whole stack is updated together, so no
migration shape is needed).

Excluded: the reliable (hop) header in full, including its flags byte
(the unordered and unsequenced bits are rewritten by hops, e.g.
`side_tx.rs:361` sets `UNSEQUENCED` on sides without hop reliability), FEC,
bundle and batch containers, and side-transport framing. The origin is
stamped by the originating router before sealing (as `public_io.rs:187`
already keeps a sealed frame's origin); nobody restamps a sealed frame. A
frame is sealed once at its origin; hops, relays, retransmits and batches
never re-seal it.

### 6.2 Nonce and key uniqueness

The AEAD nonce is derived with the message key, and the key is unique
because (lineage, epoch, sender, incarnation, counter) never repeats: the
epoch never goes backward on a node (section 10), the incarnation is
committed to flash before the first seal of a boot (section 7.3), and the
counter is monotonic within it.

## 7. Per-message keys, replay and CPU budget

### 7.1 The ratchet

Each sender keeps one sending chain per epoch (per stream for model a). It
seals message `n` with `mk_n`, erases `mk_n`, and advances to the next
segment every `K` messages, erasing the old segment key. `K` defaults to 16
and is raised per sender so that one epoch has at most 32 segments.

### 7.2 Catch-up without a resend

A receiver that missed `N` messages computes the segment index from the
counter, advances `N / K` steps and derives the one message key it needs.
Epoch keys are random access (section 5.2), so a receiver that joins or
returns mid-epoch derives the epoch key in one step and the chain in at most
32. No resend and no sender state are needed.

### 7.3 Incarnation and brownouts

At boot a node reads the incarnation from the highest valid copy of its
store (10.6), increments it, writes it and reads it back **before** its
first seal. If the write fails (supply dips can brown out a flash write),
it does not reuse the old value: it draws a 6-byte TRNG incarnation and
marks it in the key-class bit. A partial write can therefore cost a random
incarnation, never a repeated one.

### 7.4 Replay windows, updated only after authentication

- State is keyed by (sender, incarnation, epoch): the highest counter seen
  and a 64-bit bitmap, plus the current and previous segment keys.
- Opening a frame works on **temporaries**: the chain is advanced, the key
  derived and the tag checked in scratch state. Only when the tag verifies
  does the receiver commit: advance the stored chain, set the bitmap bit,
  erase skipped keys outside the window, and update the existing origin
  replay window (prerequisite H4b). A frame that fails authentication
  changes no state at all.
- A frame up to `W` counters behind the highest seen opens if its bit is
  clear; older or seen frames are dropped. `W >= rate x (latency allowance
  + RELIABLE_MAX_RETRIES x RELIABLE_RETRANSMIT_MS)`, default 64.
- Epoch acceptance: `e-1`, `e`, `e+1` of every held lineage, relative to the
  receiver's own epoch (section 10), with two bounded exceptions: a sender's
  new incarnation (below), and a receiver that has not aligned since its own
  boot, which uses the cold-start window of 10.1.
- **New-incarnation exception, exact conditions** (re-review M-B):
  1. "New" is judged against the highest incarnation of that sender the
     receiver has authenticated **in RAM since its own boot** (`I_max`),
     not against the persisted mark. The persisted mark is only the
     starting value of `I_max` after the receiver boots. An incarnation
     at or below `I_max` never gets the exception, so a sender incarnation
     the receiver has already seen cannot be "new" twice. **Random
     incarnations** (the 6-byte TRNG fallback of 7.3, marked by the
     key-class bit) have no order (re-review X-6): such an incarnation is
     "new" only if it is absent from a seen-random set of the last 8 random
     incarnations authenticated from that sender (RAM, kept beside
     `I_max`; the oldest leaves when full). After a receiver reset the set
     is empty and every random incarnation is treated as seen (exception
     closed, rule 4), so the set's loss costs frames, never a replay.
     Residual, stated: a sender with more than 8 random incarnations in
     one power cycle of the receiver (more than 8 failed incarnation
     writes) pushes the oldest out of the set, and a recorded frame of an
     evicted one would be "new" again: replayable once per frame inside the
     extended range until the exception closes; group data only.
  2. While the exception is open for (sender, incarnation), the receiver
     accepts that incarnation at `e - N_f - 2 .. e+1` (`e - E_ext .. e+1`
     after a power loss in the critical window, 10.1) and keeps a separate
     replay bitmap and highest counter **for every epoch it has opened in
     that range**, so a frame replayed within the extended range is
     refused like any other replay. Memory is bounded: at most 4 epochs per
     open exception (older ones are dropped with their bitmaps, and frames
     for them are then refused) and at most one open exception per sender.
  3. The exception **closes for good** for that (sender, incarnation) as
     soon as one of its frames authenticates at `e±1`, or after 2 `P`
     without such a frame. A closed exception is recorded (one bit per
     sender, with `I_max`) and is never reopened for that incarnation;
     only a newer incarnation can open a new one.
  4. Receiver reset inside the exception: `I_max` per sender is mirrored
     in the backup registers where the board has them (10.6); the bitmaps
     are not (too large). After a reset the receiver therefore treats the
     incarnation at `I_max` as seen and its exception as closed: that
     sender's frames are accepted only at `e±1` until it aligns (normally
     within 2 s, 10.1), so the reset can cost those frames but never opens
     a replay. After a power loss the receiver starts from its persisted
     marks: frames of that sender recorded since the receiver's last
     persist can then be replayed once each until the sender's next frame
     at `e±1` closes the exception. This exposure is the same one as for
     the receiver's own cold start (below) and is stated, not hidden;
     decision and command types are pairwise (8.2) and keep their own
     stream counters, so the exposure is group data only.
- Coarse per-sender high-water marks (newest incarnation and epoch
  authenticated from each roster sender) are persisted with the floor
  (10.6). After a reboot, frames from an (incarnation, epoch) at or below a
  sender's mark are refused, so recorded traffic from before the last
  persist cannot be replayed; the bitmap of the current epoch is not
  persisted, so frames recorded between the last persist and the reboot can
  be replayed only until the receiver aligns (normally within a second),
  after which they fall outside `e±1`.
- Critical-type frames bypass the packet-id deduplication
  (`packet_id()`, `src/packet.rs:364-419`, built on the non-cryptographic
  `hash_bytes_u64`, `:227`; checked at admission, `src/router/rx_item.rs:77-96`
  and `:398`) and every content-hash cache, because those are forgeable: a
  forged frame with the same fields, or a crafted collision, sent ahead of
  a predictable genuine frame would make the genuine one a "duplicate".
  They are suppressed only on an exact (sender, type, counter, tag) match
  with a seen-set entry, judged after the tag check (14.3). They never
  move a replay window, an origin epoch or a key epoch of the group or
  stream layers.
- Downgrade: per (sender, type) the receiver keeps a sticky "seen sealed"
  bit. Once a type has arrived sealed from a sender, a plaintext frame of
  that type from that sender is treated as unauthenticated: dropped for
  `data` and `command` (unless the type declares `deliver_with_alarm`),
  delivered with a flag and alarm for critical types.
  A sender that lost its store cannot authenticate anything that clears the
  bit, so the bit is cleared only by N0 or N7 (an authority notice after the
  sender's rejoin or re-provisioning, or a new roster version), never by the
  sender itself.

### 7.5 Retransmits and receipts (E4)

The reliable buffers hold the sealed frame; a retransmit sends the same
bytes, only the hop header (outside the AAD) changes. The receiver accepts
the epoch for at least the retransmit span. End-to-end receipts for sealed
frames are themselves sealed (key class "receipt", pairwise or group as the
data was), so a forged receipt cannot stop an origin's retransmissions or
confirm a lineage (section 9.5). Hop ACKs stay hop-local and unauthenticated;
a forged hop ACK can stop one hop's retransmission, and the origin then
retransmits end to end until the sealed receipt arrives.

### 7.6 CPU budget

- Per frame: at most 4 HKDF calls on the receive path; a frame that needs
  more (a long gap) is handed to a low-priority catch-up step. Budgets exist
  only for roster sender ids (frames claiming an unknown id are dropped
  before any derivation), and the board-wide cap is split into a fixed share
  per roster sender (default 32 HKDF per second each), so frames with
  forged ids can exhaust at most the share of the id they impersonate:
  catch-up of that sender's data is delayed, nothing else is.
- Critical-class frames never wait behind crypto work: they are processed
  first and their check (section 14.3) is at most 4 truncated HMACs with a
  static key (one per counter candidate), O(1), no derivation.
- **Failed-tag budget for critical frames** (re-review X-7). Forged frames
  cost up to 4 HMACs each (about 0.2 ms on a G4). Per claimed source id, a
  board allows 20 critical frames per second whose tag failed on all
  candidates; above that, frames from that source are checked against the
  **nearest candidate only** (one HMAC, about 50 us) until a second passes
  without overrun. Every frame is still checked, so a genuine critical
  frame within 16383 values of the floor (every normal case) still
  verifies during a flood; one in the farther candidates during a flood
  from the same claimed source is reported `bad_tag` and still delivered
  (14.3).
  Worst case on CAN (about 1,500 frames per second): 75 ms of CPU per
  second on a G4, under one board's share of the critical task; on N1 with
  its HASH peripheral, roughly a quarter of that (to be measured in the
  first implementation stage); on the radio the link rate bounds it far
  lower. **N1 rule:** N1's high-rate types stay plaintext `data` unless the
  `perf_smoke` budget passes with them declared otherwise.
- KEM and signature work runs in a low-priority task on eligible nodes,
  never on the router's RX/TX path.

### 7.7 Batching, latency allowance, relays

Sealing happens at enqueue on the origin node and costs microseconds; a
frame waiting for its per-type or per-stream latency allowance waits
already sealed. Because the AAD excludes containers, sealed frames may join
bundles and batches as opaque members. Relays route sealed frames without
decrypting unless they are endpoints for that type.

## 8. Models (a), (b), (c)

### 8.1 Model (b): pre-shared group keys

All members hold a group secret; `L_0 = HKDF(group secret, "lineage0")`.
Epochs and ratchets run as in section 7 with no master. Minimal
configuration for boards that cannot run a KEM: per-message keys and epoch
rotation, but no post-compromise recovery.

### 8.2 Who can forge what, and decision-driving types

With group keys any member can forge any sender's group data. That is
acceptable for display telemetry but not for data that drives automated
decisions. Types the deployment marks `crypto_class = command` or
`decision` travel on pairwise streams (model a) from their sender to each
deciding consumer, or carry one extra 8-byte MAC per deciding consumer
under a pairwise key when there are only a few. After a revocation the old
lineage's grace is cut to the retransmit span (4.8 s at most) instead of
the normal grace (section 10.4).

### 8.3 Model (a): direct streams

| Variant | When | Messages (payload bytes) |
|---|---|---|
| a1: chain-authenticated ephemeral ML-KEM | both ends KEM-capable and share a pairwise stream chain | I->R `HELLO` {ids 4, u32 time-free challenge counter 4, nonce 16, ek 1184, MAC 16} = 1,224; R->I `REPLY` {nonce 16, ct 1088, MAC 16} = 1,120 |
| a2: static-static KEM (KK) | hosts with roster KEM keys | I->R {ek 1184, Encaps(pk_R) 1088, nonce 16} = 2,288; R->I {Encaps(ek) 1088, Encaps(pk_I) 1088, MAC 16} = 2,192; hosts add X25519 (+32 B each way) |
| a3: chain only | either end cannot run a KEM | no handshake: both ends advance their persisted stream chain (section 5.2) |

Freshness and DoS (a1/a2): the `HELLO` carries a per-peer monotonic
counter (persisted), its MAC is under the current stream-chain key, and the
responder keeps a replay cache of recent (peer, counter, nonce) and answers
at most one `HELLO` per peer per 10 s; the quota is charged only after the
MAC verifies, so forged `HELLO`s cannot use up a genuine peer's quota. An unauthenticated or replayed
`HELLO` gets no reply, so it cannot be amplified into a 1,120 B radio
answer.

Session keys come from `HKDF(chain key || ss_1 || ..., transcript hash)`;
the first sealed data frame confirms them. Re-key (a1 again every `R` or
after `2^20` messages) runs while the old session carries traffic, **but
never in the critical window** (re-review M1): session keys are RAM-only,
so in the window commands travel on sessions set up before it or on the
persisted hash-ratcheted stream chain (a3), and after a peer's new
incarnation the sender seals commands on the chain until a new session
completes outside the window.

Reboots (T1): stream chains are persisted with reserve-ahead (10.6); after a
reboot the sender skips to its reserved index and the receiver catches up
from the counter in the header, so both ends continue with no handshake and
commands are never refused for a resync, including after a reset inside
the critical window (the chain only ratchets forward from the persisted
link). Only a board that lost its store needs recovery (10.7), and
commands to it are refused (with an
operator-visible error, no automatic retry) until then; that is the one
exception to T1, and it is a fault, not a normal reboot.

### 8.4 Model (c): key authority messages

| Message | Payload | Authentication |
|---|---|---|
| `KA_CERT` | claimant id 2, roster rank 1, roster version 2, lineage counter 4, lineage start epoch 4, current epoch 4, beacon counter base 4, validity in epochs 2, ML-DSA-44 signature 2,420 = 2,443 B | ML-DSA-44 by the claimant's roster key. Sent once per takeover, per refresh, and on request; never periodically. |
| `KA_BEACON` | claimant id 2, beacon counter 4, lineage counter 4, current epoch 4, then per listed member: member id 1 + 6 B MAC | each member's MAC is under its own beacon key derived from the newest `WK_{M,B}` link that member has confirmed; eligible members get a MAC under their pairwise master-master key. The beacon counter is persisted with reserve-ahead (10.6), so a master reboot never reuses or lowers it |
| `KA_WRAP` | member id 2, wrap-chain index 4, new lineage counter 4, start epoch 4, wrapped secret 32 + tag 16 = 62 B | AEAD under wrap-chain link `WK_{M,B,k}`, each link sealing one wrap (nonce derived from the link); the chain moves to k+1 by the two-step rule of 5.2 (keep k until the peer has demonstrably moved). The 12-byte nonce field of revision 6 is withdrawn with the in-window pause (Q4) |
| `KA_WRAP_KEM` | as `KA_WRAP` plus ct 1,088 = 1,150 B | `HKDF(ss, WK_{M,B,k})` |
| `REJOIN` | member id 2, incarnation 2, last lineage counter 4, last wrap index 4, current epoch 4, MAC 16 = 32 B | MAC under a key derived from the link at the stated wrap index, which the master reaches by deriving forward from its oldest held link (5.2); the stated epoch is the authenticated evidence 10.1 uses before a forced refresh; after a store loss or a reset that lost RAM-only keys, the board sends `REJOIN_RS` under its recovery secret instead (10.7). Answered at most once per 5 s per member, with a 62 B wrap: no amplification |
| receipts | sealed (key class receipt) | section 7.5 |

### 8.5 Fragmentation and airtime

Radio: the vehicle link runs RFD900x modems at 64 kbit/s air rate in a 200 ms
turn; the base station's airtime model gives
`air(n) = (n + 20k) x 8 / 64 + 7(k - 1)` ms for `k = ceil(n / 252)` modem
packets. Planning figures: about 45 ms per radio packet and about
5 packets/s per node.

CAN: CAN FD without bit-rate switching (`FDCAN_FRAME_FD_NO_BRS` on N1 and
N2), nominally about 1 Mbit/s judging by the timing registers (kernel clock
not checked; scale linearly): about 0.65 ms per full 64-byte frame carrying
about 60 B of SEDSnet payload.

| Item | Bytes | Modem packets | Air by formula | At 45 ms/packet | CAN frames | CAN time |
|---|---:|---:|---:|---:|---:|---:|
| `KA_BEACON`, 6 members | ~70 | 1 | 11 ms | 45 ms | 2 | 1.3 ms |
| `KA_WRAP` frame, 1 member | ~80 | 1 | 13 ms | 45 ms | 2 | 1.3 ms |
| `KA_WRAP` frame, 6 members | ~390 | 2 | 61 ms | 90 ms | 7 | 4.6 ms |
| `REJOIN` | ~65 | 1 | 11 ms | 45 ms | 2 | 1.3 ms |
| `KA_CERT` (ML-DSA-44) | ~2,480 | 10 | 398 ms | 450 ms | 42 | 27 ms |
| ML-KEM-768 ciphertext frame | ~1,160 | 5 | 185 ms | 225 ms | 20 | 13 ms |
| ML-KEM-768 public key frame | ~1,240 | 5 | 196 ms | 225 ms | 21 | 14 ms |
| SLH-DSA-128s signature | ~7,960 | 32 | 1,292 ms | 1,440 ms | 133 | 86 ms |

Large frames on the radio are written one modem packet per write
opportunity, each after checking for a queued critical frame, so a
critical frame is never behind more than the one packet already on air (about 45 ms; the station
window plan already budgets for a packet in flight). Nothing on a frame's
critical path is larger than one packet.

## 9. The network master: election, handover, partitions

### 9.1 How time sync elects today

`TimeSyncTracker` (`src/timesync/tracker.rs:179-206`, `:234-255`) keeps the
announcing sources heard within `source_timeout_ms` (default 5 s,
`src/timesync.rs:124`; every board sets 5,000 ms), ranks them by
`(!anchored, priority, stratum)` (`src/timesync.rs:194`), tie-breaks on the
sender id, and elects itself (then announces every second) or the best
remote. Only the leader announces. Announces are unauthenticated, and this
design does not change that.

### 9.2 Alignment: one role, two duties (option A)

There is one network master: the time-sync leader, elected exactly as now.
Key authority is a duty assigned by the same rule shape:

- **Same shape, separate authenticated input.** Key rank is
  `(roster rank, node id)`, compared lexicographically as the time rank is,
  over claimants whose `KA_CERT` verified and whose `KA_BEACON` is live.
  Key claims are **not** carried in the time-sync announce (revision 1 put
  them there; the announce is unauthenticated). The time election reads
  nothing from the key layer and the key layer reads nothing from the time
  election, so time-sync behaviour is unchanged.
- **Same liveness rule.** A beacon is live for `source_timeout_ms` (5 s) on
  CAN; on the radio the beacon interval is 5 s and the timeout 15 s. A
  beacon counts only if its counter is greater than the last one accepted
  from that claimant, so a recorded beacon cannot keep a dead master alive.
- **Who does what.** When N0 is present it is both time leader (anchored)
  and key authority (rank 0). Otherwise the time leader keeps time (in
  flight, typically the GPS-anchored N5) and the best-ranked live eligible
  node does keys. With none, there is no authority and nothing stops (R3).

Option B (eligibility in the time rank) is rejected: it would move time
leadership away from the best clock for no key benefit.

### 9.3 Authenticated election (M2)

- **Eligible nodes** accept a claimant only after verifying its `KA_CERT`
  (ML-DSA-44 under a roster key with the eligible bit and that rank), then
  track its liveness through their pairwise MAC in its `KA_BEACON`. A
  captured non-eligible board cannot produce either.
- **Small boards** cannot verify ML-DSA. They accept a claimant only through
  its `KA_BEACON` MAC under their own `WK_{M,B}`-derived beacon key, which
  only `M` and the board hold; the board's roster copy gives `M`'s rank.
- **Rank gate at small boards.** A small board accepts `KA_WRAP` only from
  the best-ranked master it currently hears authentically. A compromised
  low-rank master cannot push a lineage while a better-ranked one is live;
  it can only act when it is legitimately the best live master (residual
  risk, bounded by revocation). Residual risk, stated: a malicious relay
  that drops N0's beacons to some boards, together with a compromised
  low-rank master, makes those boards treat N0 as gone after the beacon
  timeout and accept the low-rank master's lineage. That needs two
  compromises, gives the attacker only group data it already could read
  through the master, and is detected: when N0 is heard again it sees the
  foreign lineage on those boards, raises an alarm naming the master and
  the boards, and refreshes them to a new lineage at once.
- **Revocations and roster updates** are accepted only when signed by the
  rank 0 or rank 1 operational keys (N0, N7). Small boards accept them only
  inside a `KA_WRAP`-style AEAD from N0 or N7 themselves (`WK_{N0,B}`,
  `WK_{N7,B}`), never from another master.
- Ranking: N0 rank 0, N7 rank 1, then eligible boards by configured rank,
  node id last.

### 9.4 Handover with no gap (M3)

The lineage belongs to the network. A new authority sends its `KA_CERT`
once (background, about 0.45 s of radio air; nobody waits for it), then
beacons. It continues the current lineage and epoch; it refreshes when the
lineage age reaches `R`. Nothing is sealed or opened differently during a
handover.

### 9.5 Partitions and merge (M4, R2)

During a split each side keeps advancing epochs and, if it has an eligible
node, refreshing on schedule.

Merge, triggered by the first authenticated frame or beacon from the other
side:

1. If neither side refreshed, both are on the same lineage and their epochs
   agree within one (section 10): nothing to do.
2. Otherwise the winning authority `W` (best key rank) obtains the losing
   lineage from the losing authority under their pairwise key (one wrap), or
   it is the pre-split lineage `W` still retains.
3. `W` derives `J = HKDF(L_W || L_loser, "merge", ids, epoch)` and sends
   `KA_WRAP` to every member of both sides.
4. Members switch to `J` on receipt; both old lineages stay accepted until
   released (section 10.4).

**Sender rule (E2).** A frame is sealed once, at its origin, under the
newest lineage that every member of its destination set (its endpoints and
target senders) has confirmed. Confirmation is only an authenticated frame
from that member in that lineage, or its sealed receipt for the wrap;
hop ACKs and unsealed receipts never confirm. After a reconnect N0 keeps
sealing to the vehicle side under the old lineage until it confirms `J`.

Time sync converges under its existing rules, untouched: the merged network
elects one time leader and followers adopt its time base. The
no-step-from-fill-until-reset hold stays application policy through
`set_timesync_steps_allowed` (base station `backend/src/absolute_time.rs:346`,
`may_step`: no step in states 6..=16; N5 while it leads from GPS:
`Core/Inc/timesync_step_policy.h:13`). Key epochs do not follow time steps
at all (section 10).

### 9.6 Master lost; rogue master (M5)

- Master lost: nothing changes; epochs advance on local clocks, the time
  follower holds its discipline as today. In a partition without an
  eligible node, refresh pauses and rotation continues (R3).
- A compromised master can, while it is the best live master: push a
  lineage (denial of service; it can read that group data anyway), and
  make authority epoch jumps (10.1) on every board that accepts it,
  including the boards whose N0 beacons a malicious relay drops (9.3).
  A forward jump puts those boards' epochs outside `e±1` of the rest of
  the network: their group data is refused both ways (denial of service,
  no key or nonce reuse, because epochs only move forward). It is cleared
  by the refresh N0 makes when it sees the foreign lineage or the epoch
  disagreement (9.3, 10.1), and for good by revocation. It cannot: claim a rank other than its roster rank, act while a better rank
  is live (rank gate), revoke anyone or change the roster (only N0/N7 keys),
  forge pairwise streams, wraps from other masters or critical tags, or learn
  other masters' wrap chains.
- A replayed or forged claim is ignored and counted; two lineages from one
  rank raise an alarm.
- Revocation (15.3) removes it; the next authority refreshes at once.

### 9.7 Cost of standing for master

**Eligibility by board class (decided, Q5, msg542).** Masters are drawn
from three classes: hosts (the stations and any Raspberry Pi node),
STM32U5 boards (TrustZone, SAES, HASH, PKA) and STM32H7 boards (CRYP,
HASH). Every upcoming board is in one of these classes, so a new board of
these classes is eligible by default once its flash check passes (13.4).
Today that means N0 and N7 (hosts), N6 (U585) and H7 (H735). **N4 (G491,
51 KB flash free) may act as master if it flies, "for now"**: ML-KEM and
ML-DSA verify/sign fit, slowly (sign averages 8.9 M cycles, about 52 ms,
with pqm4 `m4fstack`; provisional: mldsa-native is C-only on Cortex-M and
is measured in the first stage). Other G4
boards are not eligible: N1, N2, N3, N5, hub (section 13.4). Airtime: one `KA_BEACON` per 5 s on the radio
(0.2 packets/s), one per second on CAN (about 1.3 ms/s); one `KA_CERT` per
takeover and per refresh (10 radio packets, background).

## 10. Epochs and rotation that never stop

### 10.1 Epoch advance (review H1, re-review N2)

Epoch numbers belong to a lineage, not to wall time. Each node keeps a
32-bit epoch counter `e` per held lineage:

- **Own count.** `e` increases by one every `P` of the node's own monotonic
  clock (default `P` = 30 s), with no message (R1, R3). Call the value the
  node's own clock alone gives since its last anchor `e_own`.
- **Peer inputs are bounded against the node's own count, not per update.**
  Authenticated group frames from peers may move `e` forward only to
  `min(peer epoch, e_own + 1)`. Repeating or multiplying peer inputs cannot
  accumulate: the bound is the node's own count plus one, so an insider who
  forges frames under any sender id (group keys allow that) can shift a
  node's phase by at most one epoch, never run it ahead. The rule is never
  `e_old + elapsed`.
- **Forward jumps only on authority input.** An arbitrary forward jump (and
  re-anchoring `e_own`) is allowed only on a verified `KA_CERT` (eligible
  nodes) or an authentic per-member-MACed `KA_BEACON` from the current
  authority (small boards). A compromised authority could jump the network
  forward; that costs availability only until N0/N7 revoke it, and is
  inside its existing power (it can refresh the lineage anyway).
- **Backward disagreement** (a node ahead of the authority, e.g. after N0's
  store was restored from an old backup) is never resolved by moving a
  lineage's epoch backward. The authority refreshes the affected nodes to a
  new lineage, numbered from the authority's epoch; a new lineage has fresh
  keys, so no key or nonce is reused.
- **A forced refresh acts only on authenticated evidence** (re-review M-D).
  The authority treats a node as ahead only when that node's own
  pairwise-authenticated input says so: the epoch field of its MACed
  `REJOIN` (8.4). A group frame at a higher epoch is **not** evidence
  (re-review M-D detail): any member holding the group lineage can forge
  one in another node's name, and checking it would need a derivation
  outside `e±1`. A node learns that it is ahead from the authority's
  `KA_BEACON`, whose current-epoch field is MACed for that member: when its
  own epoch is above the beacon's `e+1`, it sends a `REJOIN`, which
  supplies the evidence. (Without an authority there is nobody to refresh
  it anyway.) Unauthenticated headers,
  frames that fail their tag, and third-party reports are never evidence. Forced
  refreshes are rate-limited: at most one per node per 60 s and at most
  one network-wide per 5 min (a refresh already scheduled absorbs any
  that fall due meanwhile); evidence beyond the limit raises a counted
  alarm and nothing else. Inside the critical window (10.6) a forced
  refresh is deferred to the window's end like every other refresh; the
  node ahead keeps working in its own epoch range meanwhile, with its group
  data refused by peers outside `e±1` (denial of service, stated).
- **Network time is not used at all for epoch numbers.** It may place the
  boundary within an epoch (sub-epoch phase), nothing more. An outsider who
  wins the unauthenticated time election and steps network time by any
  amount moves no epoch. Receivers derive keys only for `e-1..e+1` (plus the
  bounded windows below), so a forged far-future epoch costs no derivation.
  Because every receiver's epoch stays within the bounds above, the 16-bit
  wire epoch is never ambiguous.
- **No change to time sync.** Announces stay unauthenticated; the time
  election and the step hold are untouched.

**Cold start** (revised for re-review H-C and M-A). What a node knows at
boot depends on what survived:

0. **Optional: reset with the backup domain intact** (decided, Q10,
   msg542: no VBAT supply is added, and the design relies on case 2; case
   0 is an optimisation only where a board's firmware starts the RTC and
   its backup domain is shown to survive resets). The node keeps an epoch anchor in its backup registers: lineage counter,
   epoch `e_a`, the RTC reading at `e_a`, and a check word (16-bit sequence
   and CRC-16 over the other three, re-review X-5) (10.6). An anchor whose
   check word fails, for example a reset in the middle of rewriting it, is
   invalid and the boot is treated as case 2. The RTC is clocked
   from the backup domain and keeps counting through the reset, so the
   node sets `e_own = e_a + floor((RTC_now - RTC_a) / P)` and resumes as if
   it had never stopped: no window, no provisional state, no alarm. Where
   it is not available, the same reset is case 2. Boards without an LSE
   crystal (N6: PC14/PC15 are GPIO in its configuration) clock the RTC
   from LSI, which stops during the reset itself. The anchor is rewritten
   at every epoch step (a register write, no flash), so the only error is
   the reset's own duration plus LSI drift over that gap: inside the `e±1`
   acceptance for any reset shorter than `P`. A longer outage on such a
   board is treated as case 2.
1. **An authority is heard** (certificate or beacon): the node adopts the
   authority's epoch: done.
2. **No authority, no valid anchor** (any reset or power loss on a board
   without case 0; the path the design relies on, Q10). The node boots with its flash
   floor `F` and does not know how long it was off. Its **receive window is
   two-sided**: `[F - N_f - 2, F + E_ext]`, where `E_ext = N_f + 2` outside
   the critical window and `E_ext = W_crit + N_f + 2` when the last flash
   record carries the "critical window open" mark (written once at window
   start, together with `F`; `W_crit` = the window's planned length in
   epochs, default 4 h / `P` = 480). It opens frames in that window from
   senders newer than their marks (7.4) at once, so peers' data reaches it
   from the first frame. For sealing it adopts the **highest** epoch it
   has authenticated in that window, at once on the first authenticated
   frame and upward on every later one, never downward; after 2 s without
   an authority it raises a provisional-alignment alarm and keeps the
   highest value. The two-sided window lets a node with a high floor open
   the frames of peers with lower floors while those peers move up to it.
   **When the window narrows** (re-review X-5): the receive window stays
   wide until it gets **sender-authenticated** evidence of the epoch: an
   authority input (`KA_CERT` or its per-member-MACed `KA_BEACON`), or a
   frame of a pairwise stream (8.3) with N0 or N7 at `e±1` of its adopted
   epoch. Only then does it shrink to `e±1` (plus the new-incarnation
   exception). Group frames never narrow it (re-review Y-4): one insider
   can forge any number of sender ids under the group key, so "two
   distinct senders" would not have meant two nodes. Without such evidence
   (no authority and no N0/N7 stream in reach) the window stays wide
   until the critical window ends. Insider costs, stated: a captured member
   can keep the window wide (the replay exposure below continues) and can
   push the node's adopted epoch up within the window, which makes its own
   group data unreadable to peers (group-data denial of service) until an
   authority input.
   Until it narrows, the node keeps a replay bitmap and highest counter
   per (sender, incarnation, epoch) for every epoch it has opened in the
   window (at most 8 epochs per sender; frames for older ones are then
   refused). Remaining exposure, stated: frames recorded since the node's
   last persist, in epochs it has not opened yet, can be replayed once each
   until the window narrows; group data only, because decision and command
   types are pairwise (8.2) with their own stream counters.
3. **Convergence of a whole network powered off overnight.** Floors differ
   by at most `N_f` (each node persists every `N_f` epochs), so every node's
   two-sided window contains every other node's floor. Each node's epoch
   is monotone non-decreasing and is the maximum it has authenticated;
   every node hears the node with the highest floor (directly or through a
   relay that carries its frames, which keep their origin epoch), so all
   reach the global maximum within one frame of hearing it, in any boot
   order. Example (re-review M-A): floors 100, 101, 110 with `N_f` = 10:
   windows `[88, 122]`, `[89, 123]`, `[98, 132]`; the first two open 110's
   frames and move to 110; 110 opens theirs throughout, and all three seal
   at 110 (plus the epochs their own clocks add meanwhile). The earlier
   "median" rule and the upward-only window did not converge in this
   example; the sim in section 17 spreads floors over `N_f` with random boot
   order and link loss.
4. **Remaining case without an authority**: a node without a valid anchor
   whose flash floor is older than its window can cover, with
   no authority present: off for longer than `N_f` epochs outside the
   critical window (for example a spare board powered on days later while
   the network runs), or, inside the window, a reset later than `W_crit`
   after window start. It keeps receiving critical frames
   (epoch-independent), raises an alarm, and is re-aligned by the first
   authority input; peers drop its group data until then. A reset in the
   window within `W_crit` (case 2, or case 0 where available) and an
   overnight power-off (case 3) are not this case. The in-flight example
   from the re-review (N1 resets hours after preflight while the base
   station is out of range) is case 2: N1 opens N5's position frames from
   the first one, provided no refresh happened since the window opened; if
   one did, N1 needs its recovery secret first (10.3, 10.7).

Until it aligns, the node seals at the epoch it has adopted; receivers
accept a new incarnation per the conditions in 7.4, so its frames are
delivered during the gap (M6, T1). A captured member that sends frames in
other epochs can mislead only a node in case 2, and only within its window;
a node pushed upward that way seals above its peers' `e+1` and loses its
own group data until authority input (denial of service, no reuse).

**Lineage life.** A lineage is valid for `R_max` epochs after its start
epoch (default 4 x `R`); a node with no refresh by then keeps sealing in it
(availability first) and raises an alarm.

### 10.2 The R1 bound

On any node the interval between epoch-key changes is at most `P`: the
node's own monotonic clock advances the epoch every `P`, and alignment can
only bring a change earlier (by at most one epoch), never later. Master
loss, election, partition and time steps add nothing.

### 10.3 Lineage refresh (post-compromise recovery)

The key authority refreshes every `R` (default 15 min), on revocation, and
on merge: `L_{r+1} = HKDF(fresh || L_r, "refresh")`, with `fresh` from the
authority's health-checked TRNG. KEM-capable members receive it inside an
ML-KEM ciphertext to their current KEM key, which they renew every `R`
(keygen about 3.8 ms on a G4; the new public key, 1,184 B, goes up under
their wrap chain). PSK-only members receive it under their next wrap-chain
link. Refresh continues in every partition that has an eligible node; one
without resumes refresh within one beacon timeout plus delivery of an
eligible node becoming live (at most 15 s + 0.8 s on the radio, 5 s + 20 ms
on CAN).

**Refresh continues in the critical window** (decided, Q4, msg542:
`P` = 30 s, `R` = 15 min, `R_max` = 4 x `R`, refresh in every partition,
and keep refreshing from fill to reset). Boards cannot write flash in that
window (10.6), so a lineage, a renewed KEM key or a wrap-chain link that
arrives in the window lives only in RAM. Refresh, KEM renewal, wraps,
revocation and erasure all run exactly as outside the window: wraps
advance the chain by the two-step rule of 5.2, the old lineage is erased
at the grace cap (10.4), and a revocation takes effect for group data
after 4.8 s as everywhere else. The cost moves to resets: **a board that
resets in the window after a refresh** (or after a wrap or KEM renewal)
comes back with its pre-window store, cannot open the current lineage and
cannot answer under its wrap chain, and **recovers through its recovery
secret** (10.7) with one `REJOIN_RS`, not by bench re-provisioning.
Until that answer arrives its group data is lost (at most about 0.4 s on
the radio, about 3 ms on CAN, when N0 or N7 or a recovery-holding master is
in reach; longer if none is). Its critical frames (static keys) keep
working, and so do its pairwise command streams: the stream chain is
hash-ratcheted from a persisted link with reserve-ahead indices, so a
reset never loses it, and no stream re-key runs in the window (8.3).
**Commands, including a Launch acceptance and OTA control, never wait on
`REJOIN_RS` after an in-window reset**; only a lost store needs it. The revision 4-8 pause, its deferred
erasure, in-window wrap nonces and the "receipt-k" key are withdrawn.

### 10.4 Grace, erasure, the sender rule

A node keeps an old lineage until every live roster member has confirmed the
new one and at least two epochs have passed, capped at 10 minutes (4.8 s
after a revocation). At the cap the old lineage is erased everywhere and any
member that still has not confirmed is treated as absent: senders stop
waiting for it (resolving the conflict with the sender rule) and it
recovers through one `REJOIN` (or `REJOIN_RS` after a reset that lost
RAM-only keys, 10.3). A node keeps at most three lineages.

### 10.5 Reboots

Persisted per node (10.6): current lineages, epoch floor, incarnation,
wrap-chain and stream-chain links with their reservations, critical floors
(boards; the critical counters live on the senders, 14.3), beacon counter
(masters), per-sender high-water marks, KEM private key
where present (sealed with SAES on N6). After a reboot the node decrypts at
once and seals at once (10.1 cold start), and its command streams continue
at once (8.3); a node that lost its store, and a node that reset in the
critical window after a refresh (for group data only, 10.3), recover
through `REJOIN_RS` (10.7).

### 10.6 Persistent store (re-review N3)

- **Write-once provisioning page.** Critical keys and the roster MAC key
  live in their own flash page (the recovery secret is not here: it
  rotates, so it has its own page pair, 10.7),
  written at provisioning and never rewritten. A torn write elsewhere can
  never touch them, so critical-type MACs keep working even after the rotating
  store is lost.
- **Rotating store: atomic double buffer.** Two dedicated pages (slots).
  Each record carries a sequence number and a CRC32 over the whole record.
  A write goes to the slot not holding the newest valid record, is read back
  and verified, and only then does it count; at boot the node uses the
  highest-sequence record whose CRC verifies. A torn write leaves the older
  record valid.
- **Reserve ahead, so a rollback never reuses anything.** Counters and
  chain indices (stream-chain index, critical counters on the senders, beacon
  counter) are
  persisted as "reserved up to X". A node uses values below X only, writes
  the next reservation (X + M) when it gets within a margin of X, and does
  not cross X until that write is verified. After a reboot it skips to the
  reservation of the record it booted from. Because a torn write falls back
  to a record whose reservation already covered every value used, a
  rollback skips values, never repeats them. The incarnation is also bound
  into every stream and group message key, so even a skipped-then-reused
  chain index under a new boot gives different keys.
- **What may cross a reservation in RAM, per counter** (re-review M-C).
  The critical window has no fixed end (fill to reset can last longer than
  any reservation sized at preflight), so the rule is per counter:
  - *Incarnation-bound counters* (group and stream message counters,
    segment and stream-chain indices): may run past `X` in RAM inside the
    window. After a reset the node falls back to at most `X`, but under a
    new incarnation: the next value from the backup-register mirror (+1,
    written to the register before the first seal), or, if that mirror is
    lost and flash cannot be written, a 6-byte TRNG incarnation (7.3).
    The incarnation is in every key derivation, so reused counter values
    give different keys and nonces.
  - *Critical counters* (`c_T` per critical type, 14.3) are not
    incarnation-bound. They are reserved in blocks of 4,096 with a verified
    write, the next block written when within 1,024 of `X`; a restart
    resumes at `X`. The block is small on purpose, not `2^32`: a restart
    jumps the counter to `X`, and the boards' candidate range above their
    floor is `4 x 16383` (14.3), so a jump of at most 4,096 stays inside it.
    Host senders (N0 and N7 in the example deployment) have no critical
    window. An MCU critical sender reserves for the window at window start
    and may mirror the counter in a backup register (optional, Q10). A sender never crosses
    `X` while the write path works; if it cannot write, it still sends
    every critical frame (never drop) from the unpersisted range and raises
    a latched alarm; the risk is a reused value after a second restart,
    which receivers report as `regression` and still deliver.
  - *Beacon counters* (MCU masters N4, N6, H7) are not incarnation-bound and
    never cross `X`. The window start writes a reservation for the window
    (default `2^20` values: 12 days at one beacon per second) and the
    current value may be mirrored in a backup register (optional, Q10). A
    master that reaches `X` in the window stops beaconing and steps down
    (availability only: the next-ranked master takes over, 9.4). A master
    that resets in the window without a valid mirror does not stand for
    master until the window ends, because its counter is unknown.
  - *Wrap-chain indices and lineages* advance in RAM in the window (Q4,
    10.3); a reset there loses them and the board recovers through its
    recovery secret (10.7).
- **Optional backup-register mirror (no flash, no stall; Q10).** The
  design does not rely on it. Where the part has RTC backup registers and
  the board's backup domain is shown to survive resets, a node may mirror, at every change: the epoch anchor
  (lineage counter 4 B, epoch 4 B, RTC reading 4 B, check word 4 B), the
  incarnation 4 B,
  the critical floors (14.3: 8 B per (critical sender, critical type);
  32 B for two senders and two types in the example deployment) and
  `I_max` per roster sender (7.4, 2 B each, about 16 B). That is about
  68 B, 17 of the 32 registers of the G491, H523 and U585. Registers already used on origin/dev of the board
  repositories must be left alone: N1 uses BKP30-31 (`Core/Src/cold_ref.c`),
  N2 and N3 use BKP23 and BKP28-31 (thermal power-down marker,
  `Core/Src/board_abort_latch.c`). The mirror survives every system reset
  (watchdog, software, fault, brownout reset) while the backup domain stays
  powered, and is lost on a full power loss without VBAT supply, on a
  backup-domain reset, and on a tamper event (which erases the registers
  by design). RTC start-up code is optional: it is needed only for case 0
  of 10.1, which the design does not rely on.
- **If RTC start-up code is added, it must not reset the backup domain**
  (re-review X-5). Checked on
  origin/dev of the seven board repositories, read only, outside the
  vendor HAL: no call to `__HAL_RCC_BACKUPRESET_FORCE` or write of `BDRST`,
  no `MX_RTC_Init`/`HAL_RTC_Init`, and no `HAL_RCCEx_PeriphCLKConfig` with
  `RCC_PERIPHCLK_RTC`. N1 sets `DBP` (`Core/Src/cold_ref.c:107`) and
  `RTCEN` only to reach the TAMP registers
  (`Core/Src/fc_watchdog_recovery.c:96-107`); N2 and N3 set `DBP`
  (`Core/Src/board_abort_latch.c:24` and `:21`). So no board resets the
  backup domain today, and **no board runs the RTC from LSE today**. RTC
  start-up code is optional (case 0 only); if added, it must not be the
  CubeMX-generated clock set-up as is: the HAL resets the whole backup
  domain when the RTC clock source changes, which would also clear the
  boards' existing abort-latch and thermal markers. It must read the
  current RTC clock source first and select LSE only when none is set
  (first power-up), and never force a backup-domain reset.
- **VBAT: none added (decided, Q10, msg542).** Read from the board
  repositories (origin/dev, read only): N2 and N3 leave VBAT pin 1
  unconnected; N6 ties it to its 3.3 V rail; N1, N4, N5 and hub have no
  schematic in their repositories. The design relies on the firmware
  power-loss path (case 2 of 10.1) on every board and assumes nothing
  survives a reset or supply loss except flash. Backup registers and the
  RTC are used only by the optional case 0 and the optional mirror above.
- **Erasure means page erase.** A record is never "overwritten" in place.
  After a new record is verified, the other slot's page is erased whole, so
  an erased chain link does not remain readable in a log. (Flash remanence
  after erase is out of scope, with physical access, Q6.)
- **Wear.** Writes happen on refresh (every `R` = 15 min), every `N_f` = 10
  epochs (5 min), on reservations (sized so they occur at most every few
  minutes), and at preflight: about 400 records a day. A G491 2 KB page
  holds 64 records of 32 B, so each slot page is erased about 3 times a day:
  well inside the 10,000-cycle endurance for years. Per-epoch or per-frame
  writes are never made.
- **No stalls on the critical path.** On single-bank flash a program or erase
  stalls instruction fetch (a G4 page erase takes about 22 ms). Persistence
  runs in a low-priority task off the RX/TX path, and **no store write or
  erase happens during the application's critical window** (the same window
  as the time-step hold, fill start until reset, signalled by the
  application). The last write before the window carries the
  "critical window open" mark and `F` (10.1); reservations follow the
  per-counter rules above, so nothing depends on the window's length
  except beacon counters, which step down when exhausted. Where the
  part supports dual-bank read-while-write with the store in the other bank,
  the restriction can be relaxed; the design does not depend on it.

### 10.7 Recovery secret (decided, Q7, msg542)

Each board holds a **per-board recovery secret** that lets it rejoin
without a bench re-provision after a store loss or after a reset in the
critical window that lost RAM-only keys (10.3). There is no offline escrow
of any board secret.

- **Storage.** On the board: `RS_{B,M,g}` for each recovery master M
  (N0 and N7; optionally a flying eligible master, below) at generation
  `g`, in its own double-buffered flash page pair, separate from the
  rotating store and from the write-once page, with a sequence number and
  CRC like 10.6, written only outside the critical window. On each
  master: its copy in the host credential store (N0, N7) or the master's
  own store. The provisioning host keeps nothing (15.4). One secret per
  (board, master), so one master's compromise exposes only its copies.
- **Rejoin.** The board sends `REJOIN_RS` (board id, master id, `g`,
  incarnation, current epoch, a "store lost" flag, 16-byte board nonce,
  MAC under `HKDF(RS_{B,M,g}, rs-rejoin)`; 43 B). The master verifies it against
  `g` (and `g+1` while a rotation is unconfirmed), answers at most once per
  5 s per board, and replies `RECOVER`: master nonce, then, sealed under
  `HKDF(RS_{B,M,g}, rs-answer, both nonces)`, the current lineage (counter,
  epoch, secret), a fresh wrap-chain head for that master, fresh
  stream-chain heads **only when the board reports a lost store**, and
  the roster version. After an in-window reset the board's persisted
  stream link is still valid, so its command streams keep their persisted
  chain and never move to RAM-only heads that a second reset would lose
  (re-review N6, keeping M1). Both sides derive the next generation
  `RS_{g+1} = HKDF(RS_g, rs-next, both nonces)`; the board confirms with a
  receipt under `RS_{g+1}`.
- **Replays commit nothing** (re-review H3). The master keeps the answer's
  new heads and `g+1` as **pending** and commits them, replacing its
  current heads for that board, only on the board's receipt under
  `RS_{g+1}`; a newer request replaces a pending answer, and without a
  receipt the master's state for that board is unchanged. It keeps a nonce
  cache per (board, `g`) (persisted on hosts, RAM on an MCU master) and
  refuses a `REJOIN_RS` whose nonce it has seen, or whose incarnation is
  **older** than the last one it accepted from that board (re-review N4):
  a retry after a lost `RECOVER` (same incarnation, new nonce) is
  answered. The cache keeps up to 64 nonces per (board, `g`); entries of
  older incarnations go first (they are refused anyway), then the oldest
  nonce of the same incarnation (re-review L-2): a replay of an evicted
  nonce earns only an answer the board alone can open and a pending state
  that commits nothing without the board's receipt. A
  recorded `REJOIN_RS` replayed in the window therefore cannot move the
  master to heads the board never got.
- **Lost receipt** (re-review N5). The board resends its receipt
  reliably until it sees the master's first frame under the new heads;
  the master also commits on any authenticated frame from the board under
  the new heads or `g+1`, so a lost receipt never leaves the two sides
  apart.
- **Rotation (two-step, like the wrap chain).** Every use ratchets the
  secret (above), so a later compromise of `RS_{g+1}` does not open the
  recorded answer under `RS_g`. The board keeps `RS_g` in flash and
  `RS_{g+1}` in RAM until it can write (outside the window), then persists
  `g+1` and erases `g`; the master keeps both until the board's next
  message under `g+1` after that persist ("persisted" flag in its receipt
  or next `REJOIN_RS`). A board that resets again before persisting still
  rejoins under `g`. This ratchet uses only public nonces as new input,
  so it protects recorded answers against a later leak but gives **no
  post-compromise recovery** (re-review M2): whoever holds `RS_g` can
  follow every later generation.
- **Recovery after a software compromise.** After a signed OTA update has
  replaced the compromised software, a KEM-capable board generates a new
  KEM keypair under the new software and N0 or N7 sends a fresh
  `RS'` encapsulated to it (a `command` on the pair's stream, outside the
  window); that cuts the attacker off. A board without a KEM cannot be
  recovered over the network: it is re-provisioned at the bench.
- **Revocation.** Revoking a board deletes every master's copy of its
  secrets; a revoked board's `REJOIN_RS` is refused and alarmed. Two
  concurrent recoveries for one board raise a conflict alarm naming it.
- **Who answers in flight.** Only masters holding a copy can answer. N0
  and N7 always do. A `RECOVER` passes the same rank gate as `KA_WRAP`
  (9.3): while N0 or N7 is live, a board accepts it only from them
  (re-review L1). A recovery through a lower-rank holder restores the
  current lineage and that holder's own wrap and stream heads only; the
  board's streams with N0 and N7 (which carry Launch and OTA control)
  need their own `REJOIN_RS` to N0 or N7 after a store loss. A flying eligible master (N4, "for now", Q5) may be
  given copies for the vehicle's boards so that an in-flight reset can
  recover out of the stations' reach; the cost is that a software
  compromise of that master exposes those copies (a deployment choice).
- **Threat model fit.** Network attackers cannot produce or open any of
  these messages; unauthorised images cannot run (15.5), so they cannot
  read the secret; physical access is out of scope (Q6). What remains: a
  board compromised through software holds its current secret and could
  rejoin as that board later, until the KEM re-seed above (KEM boards) or
  a bench re-provision (others), or revocation.
- **Critical keys never rotate.** They sit in the write-once page and are
  not recovered or rotated by any network flow; they keep working
  throughout. One board compromised through software exposes its
  pairwise `SK_{S,B}` and the group keys `SK_{S,G}` of every critical
  sender it receives from, so group-tagged critical frames can be forged
  to the whole group until **every** board of that group is re-provisioned
  at the bench (re-review M2).

## 11. Efficiency and loss, per re-key type

CPU figures: pqm4 cycle counts (13.2) and estimates for the symmetric
steps, to be measured (section 17). "G4" is an STM32G491 at 170 MHz without
hash or AES hardware; "H5" N1's STM32H523 at 250 MHz with HASH; "U5/H7" N6/H7
with HASH and AES; "host" a Linux station.

| Re-key type | Radio airtime | CAN | CPU | Worst-case loss window |
|---|---|---|---|---|
| Message key (every frame) | 0 | 0 | HKDF-Expand + AEAD on ~100 B: G4 ~15 k cycles (~90 us); H5 ~5 k (~20 us); U5/H7 ~2-3 k | 0 |
| Segment step (every `K` frames) | 0 | 0 | one HKDF: G4 ~10 k cycles, H5/U5/H7 ~2 k | 0 |
| Epoch step (every `P`) | 0 | 0 | one HKDF per held lineage (random access) | 0 (`e±1` accepted) |
| Handover | one `KA_CERT` (10 packets, background) + beacons | 42 frames once | one ML-DSA-44 verify per eligible node (8.4 ms G4 `m4f`); beacon MAC check ~3 k | 0 |
| Refresh, PSK-only member | 1 packet per up to 4 members (45 ms planning) | 2 frames per member | wrap/unwrap ~5 k cycles each side | 0 for present members |
| Refresh, KEM member | 5 packets (225 ms planning, 185 ms by formula), spread over turns | 20 frames, 13 ms | encaps G4 3.9 ms, U5 4.1 ms, H7 ~1.2 ms, host ~60 us; decaps G4 4.2 ms | 0 |
| KEM key renewal (every `R`) | 5 packets | 21 frames | keygen G4 3.8 ms | 0 |
| Merge, nobody refreshed | 0 | 0 | 0 | 0 |
| Merge after a refresh | 2 packets per side for 6 members (90 ms planning) | 7 frames | 6 wraps ~30 k cycles | 0 for frames sealed after reconnect (sender rule) |
| Reboot with store intact | 0 | 0 | one HKDF per epoch used | 0 |
| Store lost, recovery secret chosen | 2 packets | 4 frames | ~5 k cycles | see below |

Where the loss window cannot be zero, and why:

1. A node that lost its store cannot open data or commands until it is
   recovered through its recovery secret, until its `REJOIN_RS` is answered (at most 0.4 s on the radio, about
   3 ms on CAN). Critical frames still reach it (write-once critical keys).
   A torn write is not a store loss: the double buffer falls back to the
   previous record (10.6).
2. A member that has not confirmed by the grace cap (10 minutes, 4.8 s
   after a revocation) cannot open the first frames after its lineage is
   erased, until its `REJOIN` completes.
3. Frames reordered by more than `W` counters, or outside `e±1`, are dropped
   as replays by design.
4. A node whose flash floor is older than its cold-start window covers
   (off longer than `N_f` epochs outside the critical window, or a reset
   later than `W_crit` after window start), with no authority present,
   cannot have its own data opened by peers until an authority re-aligns
   it (10.1 cold start, case 4). A board that resets in the window after
   a refresh, wrap or KEM renewal also loses group data and commands until
   its `REJOIN_RS` is answered (10.3, 10.7).
5. After a receiver reset, a sender that rebooted and has not aligned yet
   loses frames until it aligns (normally within 2 s), because the
   receiver closes that sender's new-incarnation exception (7.4).

## 12. Timeout inventory and the resync bound

### 12.1 Inventory

From `origin/dev` of each repository on 2026-12-28 (paths relative to each
node's firmware or the base station repository).

| Where | Timeout | Value | Reference |
|---|---|---:|---|
| SEDSnet | reliable retransmit | 200 ms | `src/config/tuning.rs:233` |
| SEDSnet | reliable max retries | 8 (N1 build: 24 = 4.8 s span) | `src/config/tuning.rs:238`; N1 `CMakeLists.txt:191` |
| SEDSnet | time-sync source timeout / announce | 5,000 / 1,000 ms | `src/timesync.rs:124-125` |
| SEDSnet | time-sync fastest request while acquiring | 250 ms | `src/router/timesync_v2.rs:41` |
| SEDSnet | discovery route TTL / fast / slow / topology retry | 30,000 / 250 / 5,000 / 1,000 ms | `src/discovery.rs:35-47` |
| all boards | time-sync source timeout | 5,000 ms | e.g. N1 `Core/Src/telemetry.c:76` |
| all boards | CAN reassembly timeout | 1,000 ms | e.g. N1 `Core/Src/can_bus.c:344` |
| N1 | ground link timeout (`GND_TIMEOUT`) | 3,000 ms | `Core/Inc/fcconfig.h:236`, used `Core/Src/control_thread.c:917` |
| N1 | peer controller timeout / confirmation | 3,000 / 5,000 ms | `Core/Inc/fcconfig.h:235`, `:238` |
| N1 | ABORT push window / unseen | 5,000 / 1,000 ms | `Core/Src/telemetry.c:48`, `:50` |
| N2 | link-loss abort | 10,000 ms | `Core/Src/safety_thread.c:20` |
| N2 | vent link-loss detect / post-launch vent after loss | 5,000 / 150,000 ms | `Core/Inc/vent_countdown.h:44`, `Core/Inc/post_launch_vent_rule.h:23` |
| N2 | telemetry link timeout | 5,000 ms | `Core/Src/telemetry.c:101` |
| N3 | link-loss close | 1,500 ms | `Core/Inc/thread_comm.h:247` |
| N3 | link-loss abort / initial heartbeat | 10,000 / 5,000 ms | `Core/Src/safety_task.c:26-27` |
| N5 | radio TX max age / partial frame | 1,500 / 2,000 ms | `Core/Src/radio.c:84`, `:208` |
| N0 | heartbeat period (default) | 500 ms | `backend/src/telemetry_task/main_loop.rs:29` |
| N0 | radio heartbeat max gap | 1,000 ms | `backend/src/telemetry_task/radio_io/transport.rs:46` |
| N0 | stale time sync / stale telemetry on radio | 500 / 1,500 ms | `backend/src/telemetry_task/radio_io/tx_budget.rs:175`, `:174` |
| N0 | ABORT delivery bound (test) | retry span + 750 ms | `backend/src/telemetry_task/radio_refusal_storm_tests/queue_order.rs:650` |
| N0 | radio turn | 200 ms | `docs/backend/radio-slot-grid.md` |
| N0 | ABORT + flight-state pair budget in the station window | 120 B (one sample measures 112 B; worst case not bounded, 14.6) | `backend/src/comms/slot_grid.rs:68` |
| N7 | RRLS slot, carries its repeat of the station's ABORT | 88 B (one sample measures 79-81 B; worst case not bounded, 14.6) | `backend/src/comms/slot_grid.rs:64` |
| N0 | ABORT gap copies | 4,800 ms | `backend/src/comms/air_turn.rs:372` |
| N0 | link stale | 3,000 ms | `backend/src/link_health.rs:13` |
| N0 | board offline abort trigger / board timeout | 6,000 / 12,000 ms | `backend/src/safety_task.rs:75`, `:74` |
| N0 | network health / radio health | 12,000 / 6,000 ms | `backend/src/network_health.rs:7`, `:12` |
| N0 | board seen | 12,000 ms | `backend/src/state.rs:43` |
| N0 | backup station ABORT egress | 10,000 ms | `backend/src/rrls.rs:174` |
| N0, N5 | time step hold | no step in states 6..=16 | `backend/src/absolute_time.rs:346`; N5 `Core/Inc/timesync_step_policy.h:13` |

### 12.2 The bound

- **Per frame (T1): 0 ms.** No frame waits for a key: keys are already
  held, re-keys run beside traffic, the sender rule keeps every frame in a
  lineage its receivers hold, reboots continue from persisted state, and
  critical frames never queue behind crypto work. The sims of section 17 fail
  if any frame waits on keys.
- **Resync (T2):** merge after a refresh, or a rejoin, completes on the
  radio in at most 4 turns = **0.8 s** (detection within a turn since the
  vehicle transmits every turn; wraps in 1-2 station windows behind any owed
  ABORT; sealed receipt in the vehicle's next burst), typically 0.4 s; on
  CAN in under **20 ms**. A merge where nobody refreshed takes 0 ms.
- The tightest timeouts that could see a stall (200 ms retransmit, 500 ms
  heartbeat period, 1 s heartbeat gap) are untouched: retransmits never need
  new keys and nothing waits for a resync. Even a resync on a frame's path
  (0.8 s) would be under the 1 s gap and far under the 1.5 s close and the
  3 s ground-link timeout.
- KEM and `KA_CERT` traffic on the radio (about 0.2-0.45 s of air, about 1-2 s
  of wall time) is never part of a resync: refresh is activated only after
  delivery and confirmation, with the old lineage in use meanwhile.

## 13. Embedded budgets per board

### 13.1 Parts and hardware crypto

Parts from each board's CubeMX project (`Mcu.CPN`) and linker script;
peripherals from the part's CMSIS device header. Free RAM/flash as supplied
for the current builds.

| Node | MCU | Core, max clock | AES/CRYP | HASH (SHA-2) | PKA | TRNG | RAM free | Flash free |
|---|---|---|---|---|---|---|---:|---:|
| N0, N7 | host (Linux) | - | AES-NI / ARMv8 | yes | - | OS | - | - |
| N1 | STM32H523RET6 | M33, 250 MHz | **no** | yes | yes | yes | 18,336 | **1,260** |
| N2 | STM32G491RET6 | M4, 170 MHz | no | no | no | yes | **2,696** (+3,232 heap) | 27,956 |
| N3 | STM32G491RET6 | M4, 170 MHz | no | no | no | yes | 14,880 | **4,684** |
| N4 | STM32G491CET6 | M4, 170 MHz | no | no | no | yes | 11,968 | 51,436 |
| N5 | STM32G491CET6 | M4, 170 MHz | no | no | no | yes | **848** | **2,464** |
| hub | STM32G491RET6 | M4, 170 MHz | no | no | no | yes | **424** | 29,672 |
| N6 | STM32U585RIT6 | M33, 160 MHz | AES + SAES | yes | yes | yes | 16,648 | ~945 KB |
| H7 | STM32H735IGK6 | M7, 550 MHz | CRYP (AES-GCM) | yes | no | yes | large | ~230 KB |

The G491's CORDIC and FMAC do not help. The H735, unlike an H743, has CRYP
and HASH. No part accelerates SHA-3/SHAKE, most of ML-KEM's and ML-DSA's
time, so KEM and signatures run in software everywhere. Only N6 has secure
key storage (SAES with a hardware-unique key, TrustZone).

### 13.2 Published benchmarks (pqm4, Cortex-M4)

pqm4 measures on an STM32F4 Cortex-M4 at a low clock (no flash wait
states); at 170 MHz from flash add perhaps 10-30 % unless the code runs from
SRAM or cache. Cortex-M33 cycle counts are similar.

| Scheme, implementation | Keygen | Encaps / Sign | Decaps / Verify | Stack (keygen / enc-sign / dec-verify) | Code |
|---|---:|---:|---:|---|---:|
| ML-KEM-512 `m4fstack` | 392 k | 393 k | 430 k | 2,300 / 2,348 / 2,332 B | 13,328 B |
| ML-KEM-768 `m4fspeed` | 642 k | 659 k | 708 k | 5,396 / 6,468 / 6,452 B | 16,016 B |
| ML-KEM-768 `m4fstack` | 644 k | 665 k | 714 k | 2,820 / 2,860 / 2,844 B | 13,320 B |
| ML-DSA-44 `m4f` | 1.43 M | 3.94 M avg (17.0 M max) | 1.42 M | 38,296 / 44,816 / 8,912 B | 19,592 B |
| ML-DSA-44 `m4fstack` | 1.81 M | 8.93 M avg (51.6 M max) | 2.87 M | 4,400 / 5,020 / 2,584 B | 23,724 B |
| ML-DSA-65 `m4f` | 2.52 M | 6.19 M avg | 2.42 M | 60,824 / 68,872 / 9,888 B | 19,328 B |
| SLH-DSA-SHA2-128s `clean` | 1.0 G | 7.66 G | 7.47 M | 3,084 / 2,556 / 1,968 B | 5,264 B |

At 170 MHz: ML-KEM-768 encaps 3.9 ms, decaps 4.2 ms; ML-DSA-44 verify
8.4 ms (`m4f`) or 16.9 ms (`m4fstack`); SLH-DSA-128s verify 44 ms.

### 13.3 Measured here (prototype, not committed)

Built with `opt-level = "s"`, LTO, `panic = "abort"`, linked with
`--gc-sections`.

| Primitive (RustCrypto) | Cortex-M4 | Cortex-M33 |
|---|---:|---:|
| ML-KEM-768 decaps (`ml-kem` 0.3.8) | 13,136 B | 13,240 B |
| ML-KEM-768 keygen + encaps + decaps | 14,066 B | 14,170 B |
| ML-DSA-44 verify (`ml-dsa` 0.1.3) | 15,250 B | 15,344 B |
| ChaCha20-Poly1305 seal + open | 4,456 B | 4,420 B |
| AES-256-GCM open, software AES | 10,608 B | 10,608 B |
| HKDF-SHA-256, default `sha2` backend | 10,200 B | 10,200 B |
| HKDF-SHA-256, `sha2` compact backend | 3,536 B | - |
| HKDF (compact) + ChaCha20-Poly1305 | 6,900 B | - |

`ml-kem` 0.3.8 no-alloc stack on x86-64 (bisected smallest thread stack;
baseline 1.5 KB): keygen ~47 KB, encaps ~45 KB, decaps ~55 KB; host times
80 / 60 / 108 us.

### 13.4 Feasibility

"Symmetric core" = HKDF + ChaCha20-Poly1305 (or hardware AEAD) + ratchet,
replay and wrap-chain state + truncated-HMAC critical-type check: about 7.5 KB
flash in software (less with HASH/AES hardware; 1-2 KB comes back by
deleting the 11.x cipher), about 0.6-1.2 KB static RAM and about 1 KB stack.
"Critical-type MAC only" = SHA-256/HMAC + one static key per critical sender: about
3.5 KB flash in software (under 1 KB with HASH), under 100 B RAM.

| Node | Symmetric core | Critical-type MAC only | ML-KEM-768 | ML-DSA-44 verify | Master-eligible |
|---|---|---|---|---|---|
| N0, N7 | yes | yes | yes | yes | yes (ranks 0, 1) |
| N1 | **no, until ~4-6 KB flash is freed** | **no, until ~1 KB is freed** (HASH peripheral) | no | no | no |
| N2 | yes (RAM tight) | yes | no (2.9 KB stack > 2.7 KB free) | no | no |
| N3 | **no, until ~3 KB flash is freed** | yes | no | no | no |
| N4 | yes | yes | yes (`m4fstack`) | yes; both ~37 KB of 51 KB | yes (lowest rank) |
| N5 | **no** (needs ~7.5 KB flash, ~1.5 KB RAM) | **no, until ~1 KB flash is freed** | no | no | no |
| hub | **no** (RAM) | yes | no | no | no |
| N6 | yes, hardware AES-GCM | yes | yes | yes | yes |
| H7 | yes, hardware AES-GCM | yes | yes | yes | yes |

N1, N2, N3, N5 and hub cannot fit a PQ KEM or signature at all. N5 matters
most: in flight without the base station, N1 gets its position from N5; until
N5 has room its frames to N1 stay plaintext as today.

### 13.5 Space to free first

For the board flash audit. Needs, from 13.2-13.4 (software figures; less
where a HASH or AES peripheral replaces software):

- (a) Symmetric only: ~7.5 KB flash, ~1.2 KB static RAM + ~1 KB stack
  (critical-type MAC alone: ~3.5 KB flash, under 1 KB with HASH; under 0.1 KB RAM).
  Deleting the 11.x software cipher gives back ~1-2 KB on every board.
- (b) PQ eligibility (symmetric core + ML-KEM-768 `m4fstack` 13.3 KB +
  ML-DSA-44 `m4fstack` 23.7 KB for sign and verify): ~44.5 KB flash, ~6.5 KB
  RAM (peak signing stack 5 KB, not concurrent with the KEM, plus per-member
  wrap state).

| Node | (a) flash to free | (a) RAM to free | (b) flash to free | (b) RAM to free | Audit order |
|---|---:|---:|---:|---:|---|
| N1 | ~6.3 KB gross; ~3-4 KB with the HASH peripheral and the old cipher gone (critical-type MAC alone: ~1 KB for headroom) | 0 | ~43 KB | 0 | first |
| N5 | ~5 KB (critical-type MAC alone: ~1.1 KB) | ~1.4 KB (2.2 KB needed, 848 B free) | ~42 KB | ~5.7 KB | second |
| N3 | ~3 KB gross; ~1.5-2 KB with the old cipher gone | 0 | ~40 KB | 0 | third |
| hub | 0 | ~1.8 KB | ~15 KB | ~6 KB | later |
| N2 | 0 | 0, but only ~0.5 KB margin; ~1 KB headroom advised | ~16.5 KB | ~3.8 KB | later |
| N4 | 0 | 0 | 0 (~7 KB margin, provisional) | 0 | - |
| N6, H7 | 0 | 0 | 0 | 0 | - |

These are planning numbers from software builds; the audit should measure
the real deltas on each board's linker map once a prototype exists. The PQ
figures are pqm4's; the chosen mlkem-native and mldsa-native are C-only on
Cortex-M and may be larger and slower, so every PQ figure here, including
N4's ~7 KB margin, is provisional until the first implementation stage
measures them (re-review L7).

**Decided (Q3, msg542): no feature drops yet.** The N1, N5 and N3 flash
audits come first (the N1 audit is running), then a per-board trim list
goes to Rylan. Until room is freed, N5 and the hub stay relay-only: they
forward sealed frames without keys (a keyless relay, 6.1) and take part in
critical types only once their trim lands.

### 13.6 Offload

Boards that cannot run a KEM or signature never do. The authority does the
KEM work and signature checks and delivers lineages under each board's
ratcheted wrap chain. A small board holds its wrap-chain links, stream-chain
links, critical keys, current and previous lineage and per-sender receive
state, and runs HKDF, one AEAD and HMAC. Its keys are quantum-safe 256-bit
symmetric keys; what it cannot get is recovery after its chain is captured,
other than a rotation of its recovery secret after its software is
replaced (10.7).

## 14. Critical types, command authentication and safety

### 14.1 Decisions and rules

Rylan decided (msg539, revision 9):

- **Q1: authenticate and alarm, never drop.** Every type the
  **application declares critical** is authenticated, dispatched at once at
  the highest priority, and on a bad or missing tag, a replay or a counter
  regression it is **delivered with an alarm, never dropped** for crypto
  reasons. This was option "S-alarm" in revisions 2-8; options P1 and S are
  rejected (14.5).
- **SEDSnet stays generic.** The library has no abort framework and no
  built-in type: it does not know ABORT, heartbeats, FLIGHT_STATE or
  Launch. It knows only per-type declarations in the schema (14.2), the
  same rule as the batch levels (no built-in type exemptions). What a
  critical frame means, what counts as "acted on", what is still owed,
  repeat schedules and flight-phase rules belong to the application, which
  gets the library's verdicts and hooks (14.3).
- **Q2: Launch authentication is planned now, generically** (14.4), as an
  application-declared command type with pairwise, sender-authenticated,
  replay-protected delivery. Implementing it is a Launch-path change and
  needs Rylan's approval.
- **Q6: boards stay reflashable** (no RDP level 2); the threat is
  unauthorised network traffic and unauthorised OTA updates, not physical
  access (3, 15.5).

Rylan's rules, as they apply:

- **"A manual abort always goes through."** Kept without exception: a
  frame of a critical type is never dropped by crypto. The only frame the
  library suppresses is an exact copy of one already delivered (same type,
  sender, counter and tag), which the SDK's existing deduplication drops
  today too; a new frame that reuses a counter is delivered with an alarm.
  Critical types are never `RequireOn`, senders never delay or drop them
  for crypto reasons, and their check is O(1) (7.6).
- **An automatic abort never triggers after launch.** Crypto produces
  verdicts and alarms, never events or actions. Because nothing is
  dropped, a key or relay fault cannot make liveness frames stop counting,
  so it cannot trip link-loss rules either (the former case C2 is gone).
- **A lost client never causes an automatic abort.** Keys belong to nodes;
  clients have no critical keys; a client session ending touches only its
  own stream.
- **No needless repeats.** Wraps, rejoins and certificates go once over
  reliable delivery, are resent only after it gave up or the peer was away,
  stop at the sealed receipt, and have at most one outstanding per peer.
  Merges are idempotent. Beacons are presence, not repeats. Application
  re-sends of a critical frame reuse its bytes (14.3). Alarms are
  aggregated per cause, latched, rate-limited and carry counts.
- **Launch is frozen** until Rylan approves the plan in 14.4. **Time is
  untouched** (10.1).

### 14.2 Per-type crypto class (schema v4)

Each type in the schema may declare:

- `crypto_class` = `data` (default) | `decision` | `command` | `critical`.
- For `command`: `on_auth_failure` = `refuse` (default) | `deliver_with_alarm`
  (what the receiver does with a bad or missing tag or a replay), and the
  pairwise scope (sender to each receiver).
- For `critical`: `critical_scope` = `group` (one tag that every holder of
  the sender's group key verifies; needed for broadcast on the radio) |
  `pairwise` (one tag per receiver), and `critical_senders`, the roster ids
  provisioned to send it (14.3). The failure action is fixed: deliver with
  an alarm (Q1).

`decision` and `command` use pairwise authentication (8.2); `command` with
keys missing is refused with an operator-visible error (no automatic
retry). `critical` types get the highest dispatch priority, are never
batched behind other traffic or crypto work, and on the radio are never
behind more than the one modem packet already on air (8.5). The
deployment chooses the classes; the library has no list of types.

### 14.3 The critical-type MAC (generic; independent of lineages, epochs and time)

- **Keys.** Each critical sender S (any roster node the deployment
  provisions as one) shares with each board B a static key `SK_{S,B}`, and
  with a declared group of boards a group key `SK_{S,G}`, in the
  write-once provisioning page (10.6). MAC only, never encryption. Sub-keys
  with distinct label ids in the 5.1 encoding:
  - per declared critical type T: `SK^T_{S,G} = HKDF(SK_{S,G},
    critical-type, u32 T)` (or from `SK_{S,B}` for `pairwise` scope), so
    no type's tag can stand for another's;
  - `SK^C_{S,B} = HKDF(SK_{S,B}, critical-challenge)` for the challenge
    and its answer;
  - `SK^K_{S,B} = HKDF(SK_{S,B}, critical-ack)` for authenticated
    application acknowledgements (below).
- **Counters per (sender, type).** Each sender keeps a 64-bit counter
  `c_T` per critical type; it advances by one per new frame of that type,
  and an application re-send of a frame reuses its counter and its bytes.
  Counters never read a clock. They are persisted with reserve-ahead in
  blocks of 4,096 (10.6): a restart resumes at the reservation top, so it
  moves the counter at most 4,096. If a reservation write fails, the
  sender still sends (never drop) and raises a latched alarm.
- **Tag and trailer.** A 4-byte truncated HMAC-SHA-256 under the type's
  sub-key over: label, canonical AAD (6.1, class "critical", which covers
  type, source, resolved endpoints and the origin's target set), the
  logical payload, and the full counter. The tag sits in a trailer between
  the payload and the frame CRC. An 8-byte tag is a per-type option.
- **Explicit payload length** (re-review N1). Today a plaintext payload
  runs to the CRC (`src/wire_format.rs`, frame layout), so a trailer
  without a length would make an untagged frame read as a truncated
  payload plus a "tag". Every frame of a critical type therefore carries
  the logical payload size field (the existing varint that flags 0x01 and
  0x10 use), present because the schema declares the type critical; no
  flag bit is needed. Critical types are never compressed (like side
  re-encoding, 6.1), so the size is the wire payload length. The bytes
  between the payload and the CRC then decide the trailer: none is
  `missing_tag`, the declared tag length is a tag, any other length is
  `bad_tag`. "Intact" means that no payload byte is ever taken as a tag;
  it does not mean unmodified (the tag check says that). Cost: 1 B for
  payloads under 128 B.
- **Malformed critical frames are delivered, not dropped** (re-review
  P2). Today a size field larger than the bytes present, or a malformed
  varint, fails the parser and the frame is dropped. For a critical type
  the parser instead delivers every byte after the last header field it
  could read, up to the CRC, as the payload, with the verdict
  `malformed` and an alarm. Only a CRC failure still drops a frame (link
  corruption, as today: nothing about it can be trusted, the type id
  included). "Delivered" applies at the node that reads the frame: if the
  endpoint or target fields themselves are unreadable, a relay cannot
  route it, and only a node that receives it directly delivers it (R1).
- **Every hop must handle the form** (re-review P2). Incomplete schemas
  are expected, and a relay without the type's declaration could today
  compress the payload per side (`payload_encoding_for_side`) and write
  its own size field, which would break the form. Rule for 12.0 routers
  and relays: for a type they cannot classify (no v4 declaration held),
  the payload region (from the first byte after the last header field the
  relay understands, through the trailer) is kept as one opaque blob: not
  compressed, not re-encoded and not length-checked against a shape.
  Hop-header handling stays as today: relays still rewrite the hop and
  reliable header per side (`adjust_reliable_for_side`,
  `src/router/side_tx.rs:341-376`), attach or keep the wire contract and
  recompute the CRC. Critical frames then pass through relays that have
  never heard of the type with payload, size field and trailer unchanged
  (re-review R1). The cost is that undeclared data types
  lose per-side compression on such relays; a deployment that wants it
  gives those relays the declarations. (Refusing to forward unclassified
  types was the alternative; it would drop critical frames at relays
  with incomplete schemas, so it is not chosen.)
- **Counter on the wire.** The packet nonce field (u16, already in every
  frame and in the AAD) carries `n = (c_T mod 16383) + 1` (at most 2 B).
  For critical types the nonce is set by this layer and no router or relay
  rewrites it (prerequisite C3 constraint, section 0). The receiver tries
  at most 4 candidates `c_T ≡ n - 1 (mod 16383)`, the ones nearest its
  high-water mark `H_T` (below) first, then the one nearest the floor, one
  HMAC each (forgery chance `2^-30`). Because the search follows `H_T`,
  there is no range that runs out: a sender at 5 frames per second stays
  inside the nearest candidates indefinitely as long as some of its frames
  arrive. If frames claiming a proven sender fail on every candidate 8
  times in a row, the board may re-challenge it, and the answer re-anchors
  `H_T`; that trigger is budgeted below because anyone can send such
  frames.
- **Floor by challenge.** At preflight (signalled by the application), at
  every board boot, after a sender's "re-prove" notice (sent after each
  sender restart), and whenever the application asks (for example at
  arming), each board challenges each critical sender with 16 fresh bytes
  under `SK^C_{S,B}`. The MACed answer carries the challenge, the sender's
  current `c_T` for every critical type (read when the answer is sent), and
  an **application payload** of up to 64 B supplied by the sender's
  application hook (the example deployment lists ABORTs still owed to that
  board there, 14.6). The board sets its floor `F_T = c_T` per type,
  persists the floors (flash outside the critical window, backup registers
  always) and hands the application payload to its own application. An
  answer below the board's persisted floor from an earlier power cycle
  marks the pair "counter regressed" (alarm at preflight; the operator
  advances the counter on the sender; the network never moves it).
  Challenges are rate-limited: one outstanding per pair, at most one answer
  per board per 2 s, cached answers for repeated challenges.
- **Trigger budget** (re-review N2). Challenges triggered by network
  events (the 8 failures above, a "re-prove" notice, which anyone can
  forge) have their own budget: at most one per pair per 60 s, and only
  when no `ok` frame of that (sender, type) has arrived for 10 s. An
  outsider can spend the budget just before a genuine re-challenge is
  needed; that delays re-anchoring by up to 60 s, and frames are still
  delivered (with `bad_tag` verdicts until then). Scheduled
  challenges (board boot, preflight, application request) are outside it.
  Challenges and answers go at background priority, never ahead of a
  critical frame, within the airtime share the radio redesign gives
  background traffic (Q9). A pending challenge changes no verdict: the
  pair stays proven from its last answer until a new one arrives.
- **Replay state per (sender, type)** (re-review H1): a high-water mark
  `H_T` of authenticated counters and a 64-bit bitmap below it, as in 7.4,
  plus the seen set of the last 16 delivered (counter, tag) pairs. Only
  frames whose tag verified update any of them. On each challenge answer
  the board sets `F_T = c_T` and clamps `H_T` the same way the seen set is
  purged: with `H_pre` the mark from frames before the challenge was sent
  and `H_post` from frames after, `H_T = max(F_T, min(H_pre, c_T),
  H_post)`. A forged but validly tagged frame (a compromised group-key
  holder) can push `H_T` up; under Q1 that only turns genuine frames'
  verdicts into `replay` alarms until the next answer, never drops.
- **Verdict per frame, never a drop.** The library classifies every
  critical frame after the tag check and delivers it with its verdict:
  - `auth`: `ok` | `bad_tag` | `missing_tag` | `malformed` (frame
    structure unreadable after the header, P2) | `unproven` (no answered
    challenge this power cycle, or key state missing);
  - `freshness` (for `ok` frames): `duplicate` (exact sender, type,
    counter and tag of a seen-set entry) | `regression` (a seen-set
    counter with a different tag) | `fresh` (above `H_T`, or within 64
    below it with its bit clear, and above `F_T`) | `replay` (at or below
    `F_T`, more than 64 below `H_T`, or its bit already set). For frames
    whose tag did not verify, freshness is `unknown`.
  Everything except `duplicate` is delivered; every verdict other than
  `ok` + `fresh` raises an aggregated alarm.
- **Duplicates, and nothing else, are suppressed** (re-review H2):
  only on an exact (sender, type, counter, tag) match with a seen-set
  entry, judged after the tag check; only `ok` frames enter the seen set.
  Critical types bypass the packet-id and content-hash deduplication
  entirely (7.4), so no forged frame can make a genuine one a duplicate.
  Exact repeats of a `bad_tag` frame (same counter and tag) may be
  counted instead of delivered again: a genuine frame never matches them,
  because its tag differs.
- **Seen set versus bitmap** (re-review N2). The seen set holds 16
  entries and the bitmap covers 64 counters, so a genuine `resend` of a
  frame that was already delivered, arriving after 16 newer frames of
  that (sender, type), finds its bit set and no seen-set entry: it is
  delivered as `replay` with an alarm (never dropped). This is accepted;
  a type that is resent over long spans may declare a longer retention
  (`critical_seen`, up to 64 entries, 12 B of RAM each per pair).
- **Seen-set purge.** On each challenge answer, entries made before the
  challenge was sent with a counter above the answer's `c_T` cannot be
  genuine; they are removed and raise a latched "forged critical frame"
  alarm (a holder of the group key is compromised). Nothing is dropped
  because of the set.
- **Relays.** The tag covers the canonical AAD (with targets and the
  resolved endpoint set, 6.1), the logical payload and the counter, not the
  hop or reliable header. Every relay copies the trailer and nonce
  unchanged; critical types are excluded from side re-encoding
  (`payload_encoding_for_side`) and from managed-variable and
  targeted-proxy delivery (6.1); targets are decided before any state
  (6.1). A relay fault that strips the trailer yields `missing_tag`:
  delivered with an alarm.
- **CPU.** Per claimed source, at most 20 failed-tag critical frames per
  second get the 4-candidate check; beyond that only the nearest candidate
  (7.6). A genuine frame in a farther candidate during such a flood is
  reported `bad_tag`, still delivered.
- **What the library exposes** (generic; 16.2):
  - the schema declarations above;
  - delivery of each critical frame with its verdict (`auth`,
    `freshness`, sender, type, counter) to the application's handler;
  - an alarm stream (aggregated per cause, with counts);
  - `critical_prove()` to make the board challenge now, and the preflight
    signal;
  - on senders, a hook that supplies the challenge-answer application
    payload for a given board and its stated value; on boards, a callback
    that receives it;
  - `resend(handle)`, which re-sends a critical frame's exact tagged bytes;
  - authenticated acknowledgements: a board's application sends
    `critical_ack(sender, type, counter, tag, app_bytes)` under
    `SK^K_{S,B}`; the sender's application receives it verified;
  - the critical-window signal (the time-step hold window) used by 10.6.
- **What stays in the application**: which types are critical; what a
  frame means and what the receiver does with it; whether a non-`ok`
  verdict changes anything (Q1: the deployment acts as if it were `ok` and
  alarms); what counts as acted on, what is owed and when owing ends;
  repeat schedules; flight-phase rules; link supervision.

### 14.4 Command authentication (generic; Launch planned, Q2)

- **Class `command`.** A frame of a command type is authenticated pairwise
  from the sender to each receiver, so only the holder of that pair's key
  can produce it: sender-authenticated, unlike a group tag. It is carried
  on the pair's stream chain (model (a), `SC_{S,B}`, 5.2), which is
  independent of group lineages, epochs, the authority and time sync,
  persisted with reserve-ahead and bound to the incarnation, so it works
  at once after a reboot. It is sealed (AEAD, 16-byte tag) or, where the
  deployment declares `integrity_only`, MACed in the clear with an 8-byte
  tag (for frames whose content must stay readable to relays or loggers).
- **Replay protection.** Per-pair stream counters with the 64-entry window
  of 7.4, committed only after the tag verifies; a recorded command is
  refused as a replay.
- **On failure.** Bad or missing tag, replay, or keys missing: the declared
  `on_auth_failure` applies. `refuse` (default) refuses the frame, raises
  an alarm and reports it to the sender's application where a reverse
  path exists; `deliver_with_alarm` delivers it with the verdict, as for
  critical types.
- **Several receivers.** A command to several boards carries one tag per
  receiver (8 or 16 B each) or is sent once per receiver; the application
  chooses. A command or acceptance between two boards needs a pairwise key
  between them, provisioned at enrolment like the others (a deployment
  choice).
- **Launch in the example deployment (plan, not implemented).** The
  application declares Launch a `command` type with `on_auth_failure =
  refuse`, sent by N0 or N7 to each launch-accepting board on their stream
  chains; if the second-board acceptance is to be authenticated too, those
  two boards get a pairwise key and the acceptance becomes a command type
  between them. Effects: a forged or replayed Launch is refused with an
  alarm; the acceptance interlocks, timing and clock handling stay as they
  are; verification costs one HKDF-Expand and one MAC/AEAD (about 90 us on
  a G4) and waits on nothing; it never waits on `REJOIN_RS` after an
  in-window reset, because the stream chain survives resets (8.3). Only a
  board that lost its store cannot accept Launch until its `REJOIN_RS` to
  N0 or N7 is answered, and the operator sees
  that before arming. **Implementing this changes the Launch path and
  needs Rylan's approval**; until then Launch keeps today's policy and
  stays an accepted residual risk.
- **OTA commands** use the same class (15.5).

### 14.5 Rejected options (Q1)

- **P1 (no authentication of critical frames).** Rejected: forged and
  replayed critical frames, and spoofed liveness, could not even be
  detected.
- **S (drop on a bad tag or replay after a declared phase).** Rejected:
  it breaks "a manual abort always goes through" (a genuine frame is
  dropped after a sender key fault, a counter out of range, a relay that
  strips the tag, or a value planted by a compromised group-key holder),
  and it needed abort-specific state inside the library. Removed with it:
  phase-dependent drops, the re-admission lists, the "highest acted on"
  register, the floor-protection rules for the seen set, the sender-id
  sub-choice and the conflict cases C1/C2 of revisions 3-8 (kept in
  section 19 as history).

### 14.6 Example deployment: declarations, application layer, radio budget

Declarations the example application would make (none of them in the
library):

| Type | Class | Notes |
|---|---|---|
| ABORT | `critical`, group scope, senders N0 and N7 | immediate; delivered whatever the verdict, alarm on non-`ok` |
| Link-supervision heartbeat | `critical`, group scope, senders N0 and N7 | counted for link supervision whatever the verdict, alarm on non-`ok` |
| FLIGHT_STATE (board reports and the station's copy in the abort pair) | `critical`, group scope, senders: the vehicle boards that report it and N0/N7 for the copy | **S-STOP** (msg556): the station may stop ABORT repeats on it only with verdict `ok`; any other verdict alarms and stops nothing |
| Abort status readback / push (the board's report that it holds the ABORT) | `critical`, group scope, senders: the vehicle boards | **S-STOP**, as FLIGHT_STATE |
| Launch | `command`, `refuse` | plan of 14.4, needs approval |
| OTA control | `command`, `refuse` | 15.5 |

ABORT and the heartbeat are declared critical only when every path that
carries them, the radio included, tags them (re-review N1): declarations
are schema-wide, so there is no interim with CAN-side tagging and an
untagged radio form. Until the radio redesign proves the tagged frame
fits (Q9), both stay as today (undeclared, plaintext).

**S-STOP: board status reports never stop repeats unauthenticated**
(Rylan, msg556). Today, with crypto off, three forged plaintext
FLIGHT_STATE frames with the aborted state (value 15), claiming one of the
vehicle boards as sender, make the station stop all its ABORT repeats: the
station's board-abort observer marks the ABORT as held and clears what is
owed, and the "abort shown" state stops the burst copies and the relay
node's repeat. Rylan accepts that risk until the critical-type MAC lands,
with no interim GS change. The design closes it as follows:

- The application declares every board status frame the station uses to
  stop or reduce ABORT repeats `critical` (FLIGHT_STATE, the abort status
  readback/push, and any later report used the same way), so each is
  tagged under the group sub-key of its type (14.3).
- Such a frame is still delivered whatever its verdict (Q1: alarm, never
  drop); the station shows it and raises the alarm, but it is **evidence
  only with verdict `ok`**. A frame with `bad_tag`, `missing_tag`,
  `malformed`, `replay`, `regression` or `unproven` never sets the ABORT
  as held, never clears "owed", never stops burst copies, the relay node's
  repeat or any other repeat. The pairwise `critical_ack` (below) remains
  the only proof for a specific ABORT; a group-tagged `ok` status report
  may stop the general "abort shown" repeats but not clear "owed" for an
  ABORT the report does not name.
- Same rule as ABORT for adoption: declared only when every path that
  carries them, the radio included, tags them (no CAN-only interim), and
  their tagged size is an input to the radio redesign (Q9). Until then the
  stated residual is today's behaviour above.
- Residual: a compromised vehicle board holds the group sub-key and can
  still forge an `ok` status report (as for ABORT, 14.6 last paragraph);
  only `critical_ack` names a specific ABORT.

Application-layer behaviour, built on the hooks of 14.3: the station keeps
each ABORT's tagged frame and re-sends it with `resend` (a rebuilt re-send
would show as a regression alarm; today's untimed manual ABORT is rebuilt,
so that is a GS change, flagged); a board confirms an ABORT it acted on
with `critical_ack`, and only that authenticated acknowledgement may end
the station's copies or its "owed" state (today the station stops copies
on unauthenticated board reports, `abort_sticky_owed` in
`backend/src/comms/air_turn.rs`, so a forged report silences them; a GS
change, flagged); after a board reset the station lists ABORTs still owed
to it in the challenge-answer application payload; boards call
`critical_prove()` at arming. None of this needs library support beyond
14.3.

Residual, stated (re-review L4): because heartbeats are counted whatever
their verdict (Q1), an outsider who sends heartbeat frames with a bad or
missing tag keeps link supervision alive during a real link loss, exactly
as it can with today's plaintext heartbeats; the difference is that every
such frame now raises an alarm.

**Radio budget, worst case** (re-review H-A; replaces the "fits exactly"
statement of revision 3, which rested on one measured sample).

GS origin/dev (`backend/src/comms/slot_grid.rs`): the station's ABORT +
FLIGHT_STATE pair budget is 120 B (`ABORT_PAIR_BYTES`, line 68; measured
pair 112 B), and the RRLS slot, which must carry its repeat of the
station's ABORT, is 88 B (`RRLS_SLOT_BYTES`, line 64; its comment gives
the ABORT alone as 79-81 B). The test
`abort_pair_fits_the_station_window_and_the_abort_fits_the_rrls_slot`
(`slot_grid_tests.rs:136-177`) measures one packet built with
`Packet::new`: 27-byte payload, no time epoch, no packet nonce, the
unsequenced reliable header, no origin, a 2027 timestamp. That is close to
the shortest form of each run-time field, not the longest.

Run-time fields of the station's ABORT frame (SEDSnet
`src/wire_format/pack.rs` `with_packet_frame_parts`, `codec.rs`), with the
most each can add over that sample:

| Field | In the sample | Longest | Adds at most |
|---|---|---|---|
| Payload (manual ABORT marker string, 21 or 22 B, `backend/src/telemetry_task/commands.rs:145-176`) | 27 B | 22 B | -5 B |
| Time epoch (u16 varint; the manual ABORT states it) | absent | 3 B | +3 B |
| Packet nonce (u16 varint; with the counter in it, `1..16383`) | absent | 2 B | +2 B |
| Reliable sequence (u32 varint) | absent | 5 B | +5 B |
| Reliable piggybacked ACK (u32 varint) | absent | 5 B | +5 B |
| Origin (2 B none, 4 B with origin) | 2 B | 4 B | +2 B |
| Timestamp (u64 varint: 6 B up to 2^42 ms, year 2109; 10 B for a clock beyond that) | 6 B | 10 B | +4 B |
| Wire contract (target senders on routed frames) | absent | unbounded by the format | must be absent on the radio ABORT |

Type id, source address and endpoint list are fixed per deployment. The
station's automatic ABORT (a marker string plus a free-text reason) has a
payload the format does not bound; its radio budget needs a cap on the
reason length (an input to the radio redesign, Q9). For the manual ABORT the
plaintext frame is at most `81 + 16 = 97 B` (upper bound: every field at
its longest; a sample that was not at the minimum only lowers it), and
**`102 B` with the 4-byte tag and the size field** (N1). With the counter
carried in the nonce, the tag and the 1-byte size field are the only
additions beyond the nonce itself: where today's ABORT
has no nonce (as in the sample), the counter adds its 1-2 B, which the +2 B
row above already counts (re-review X-7). Neither 97 B nor 102 B is shown to fit the 88 B
RRLS slot, and the pair (with FLIGHT_STATE's own fields at their longest)
is not shown to fit 120 B: the existing budgets are not proven for
today's plaintext worst case either, which is a GS finding for Rylan,
independent of this design. **Decided (Q9, msg542): handled by the
separate radio redesign**, in which the radio driver only schedules
frames and SEDSnet owns order, priority and batching through a size-aware
pull API. The worst-case figures above (97 B plaintext, 102 B tagged for
the manual ABORT, and the pair computed the same way) are inputs to that
redesign; this note no longer carries budget options.

A compromised vehicle board (one whose software an attacker controls) can
forge ABORTs and heartbeats to the others under the group sub-keys (the
budget forces a group tag on the radio); under Q1 those frames are
delivered with a valid tag, so this is a stated residual.

### 14.7 Failure behaviour

| Condition | `data` | `decision` / `command` | `critical` |
|---|---|---|---|
| Sender lacks group/stream key | `RequireOn`: refused; `PreferOn`: plaintext, but receivers that saw the type sealed drop it (7.4) | refused, operator error | unaffected (critical MAC keys are static) |
| Receiver lacks group/stream key | dropped, counted, one `REJOIN` | `command`: per `on_auth_failure` (default refused, alarm); `decision`: dropped, one `REJOIN` | unaffected |
| Critical key missing or pair unproven | - | - | delivered, verdict `unproven`, alarm |
| Tag fails or is missing | dropped, no state change | `command`: per `on_auth_failure`; `decision`: dropped | delivered, verdict `bad_tag`/`missing_tag`, alarm |
| Size field or varint malformed (CRC good) | dropped | dropped / per `on_auth_failure` | delivered, all bytes after the readable header as payload, verdict `malformed`, alarm |
| Replay (at or below the floor, more than 64 below the high-water mark, or bit set) | dropped | `command`: per `on_auth_failure`; `decision`: dropped | delivered, verdict `replay`, alarm |
| Same counter, different valid tag | - | - | delivered, verdict `regression`, alarm |
| Exact copy already delivered | dropped (SDK dedupe) | dropped (SDK dedupe) | suppressed only on an exact (sender, type, counter, tag) seen-set match after the tag check, counted, no alarm; packet-id dedupe bypassed |
| Epoch outside `e±1` | dropped, no derivation | `decision`: dropped; `command`: unaffected (stream chain) | unaffected |
| Ratchet gap beyond the per-frame budget | catch-up step (7.6), else dropped | same | unaffected |
| Authority lost, election, partition, time step | no effect | no effect | no effect |

## 15. Enrolment, provisioning, revocation

### 15.1 Trust roots

The provisioning root (SLH-DSA-SHA2-128s) lives offline. It signs the roster
and the operational ML-DSA-44 keys of N0 and N7. Host-side secrets live in
the OS credential store or a hardware token, following
`scripts/release_credentials.py` (2.4).

### 15.2 Enrolment

At the bench, over the existing programming link:

1. The provisioning host draws, per board, the initial wrap-chain heads
   `WK_{M,B,0}` for each eligible master, the stream-chain heads and the
   critical keys; installs the board's copies on the board and each master's
   copies on that master.
2. KEM- and ML-DSA-capable boards generate their keypairs on the device; the
   host records the public key hashes in the roster.
3. The host signs the roster (root) and installs it on every node; small
   boards store it with a MAC under a provisioning-installed key.
4. The board's bootloader is installed with the release public key
   (15.5). Read-out protection stays at the level that keeps the board
   reflashable (no RDP level 2, Q6).

### 15.3 Revocation

N0's or N7's operational key signs a revocation list (roster version and
revoked ids). Eligible nodes verify it; small boards accept it only from N0
or N7 under their wrap chain. The current authority refreshes at once
without the revoked node, the old lineage's grace drops to 4.8 s (8.2), and
pairwise streams with it close.

### 15.4 Provisioning-host retention

The provisioning host keeps the offline root key (encrypted, offline) and
the roster. It does **not** keep board secrets: wrap-chain heads,
stream-chain heads and critical keys are erased from it once both ends have
confirmed installation. Masters hold only their own wrap chains and their
copies of the boards' recovery secrets (10.7). There is no escrow of any
board secret (Q7): a board whose recovery also fails is re-provisioned
with fresh secrets, never restored.

### 15.5 Authenticated OTA updates (Q6)

- **Signed images.** Each firmware image comes with a manifest: board
  type, image version, security version (a monotonic integer), image
  length, SHA-256 of the image, optional target board ids, and an
  ML-DSA-44 signature over the manifest by an **offline release key**. The
  release public key (1,312 B) sits in the bootloader region, installed at
  enrolment; it is replaced by a manifest signed with the outgoing release
  key (key rotation) or by reflashing at the bench (allowed, Q6). The
  provisioning root (15.1) signs the release key's certificate for hosts
  that distribute images.
- **Release-key rotation and compromise** (re-review M4). A rotation
  manifest must be signed by the offline provisioning root
  (SLH-DSA-SHA2-128s), not only by the outgoing key, so a stolen release
  key cannot rotate itself in. The key page holds a monotonic **key
  version**; a rotation manifest carries the new key's version and is
  refused unless it is higher, so a retired or compromised key cannot be
  reinstalled by replaying its old rotation manifest (re-review N8).
  Boards whose bootloader cannot also hold the SLH-DSA verifier accept
  **no network rotation at all** and treat a release-key compromise as
  "reflash every board at the bench". The SLH-DSA verifier code is a few
  KB, but it needs the 7,856 B signature (buffered, or streamed from flash
  if the verifier allows it): bootloader RAM is the real limit, measured
  in the first stage. The key page is
  double-buffered (two pages with sequence number and CRC; the new page is
  written and verified before the old one is invalidated) and is written
  only by the bootloader.
- **Verified before activation.** The updater writes the image to the
  inactive slot; the bootloader (or updater, on boards whose bootloader
  cannot hold the verifier) checks the manifest signature, the board type
  and target ids, the length and the SHA-256 of the whole slot, and the
  version policy, and only then marks the slot bootable. Costs: ML-DSA-44
  verify about 8.4 ms on a G4 and once per update, SHA-256 of the image
  with the HASH peripheral where present; code about 15 KB for the
  verifier plus 3.5 KB for SHA-256 in the bootloader (13.3), which each
  board's bootloader region must fit (to check per board). **Boards whose
  bootloader cannot fit the verifier stay bench-update-only**; the design
  does not rely on an application-level updater to check signatures
  (re-review M3).
- **Checked at every boot** (re-review M3). The bootloader keeps the
  signed manifest of the active slot and, at every boot, checks the slot's
  SHA-256 against it (HASH peripheral where present) and the version
  against the minimum before jumping; a mismatch falls back to the other
  slot or stays in the bootloader. Boot-time cost: software SHA-256 of a
  whole image is about 30 ms on a G4; the HASH peripheral's figure is
  measured in the first stage.
- **Failed check with the critical window open: decided, Q11 = A**
  (msg552). The bootloader behaves exactly as on the ground: it falls back
  to the other slot or stays in the bootloader. There is no "boot anyway"
  exception and no window mark in the bootloader. Rationale (Rylan,
  msg553): boards are always finished flashing before launch and are
  never flashed mid-flight, so an in-flight boot-check failure can only
  mean firmware corruption, and falling back to a functioning version is
  the only safe bet. (Rejected: option B, booting the active slot anyway
  while a window mark is set.)
- **Write protection** (re-review M3, N3). The bootloader code and the key
  pages are under flash write protection (WRP, which keeps the board
  reflashable at the bench; not RDP level 2). WRP alone is not enough: at
  RDP 0 or 1 (or the H5's open product state) software can reprogram the
  option bytes, WRP, the boot pins' software overrides and the boot
  address included. Two measures, no RDP 2:
  - **Every boot, the bootloader checks the option bytes** (WRP ranges,
    boot address or boot lock, `nBOOT0`/`nSWBOOT0`, RDP level not
    lowered) against the values it expects and re-applies them on a
    mismatch, with an alarm. Re-applying needs an option-byte reload
    (a reset) and is never deferred, in the critical window or not (Q11 = A).
  - **Per-reset sticky locks**, set by the bootloader before it jumps, so
    the application cannot undo them until the next reset:

    | Part | Sticky lock | What software can still clear (to confirm against each reference manual in stage 1) |
    |---|---|---|
    | STM32G4 (G491) | securable memory area over the bootloader and key pages (`SEC_PROT`, set at the jump): hides that memory until the next reset | assumed pessimistically until stage 1 confirms (re-review P3): every option byte, WRP, `nSWBOOT0`/`nBOOT0`, the securable-area size and `BOOT_LOCK` included, is programmable through `OPTKEYR` by any code at RDP 0/1; the securable area hides memory, not these registers. So no sticky protection of the boot configuration; only the every-boot check |
    | STM32H5 (H523) | HDP (hide protection) area with per-reset access disable | option bytes in the open product state; HDP area and boot address only by code running before the access disable |
    | STM32U5 (U585) | TrustZone with a locked secure boot address (`SECBOOTADD0` + `BOOT_LOCK`) and HDP over the secure bootloader | non-secure code cannot change secure option bytes; `BOOT_LOCK` cleared only by regression to RDP 0 (a bench step) |
    | STM32H7 (H735) | secure-access area for the bootloader where the part offers it, otherwise WRP plus the every-boot check | option bytes at RDP 0/1 from any code; the every-boot check is the only protection if no secure area exists |

    A board whose part offers no sticky lock is protected only by the
    every-boot check: compromised application code could change the boot
    configuration until the next boot, which the check then undoes.
- **Rollback and versions.** Two slots: a new image runs on trial and is
  confirmed by the application after it is healthy; an unconfirmed image
  falls back to the previous slot at the next reset. The bootloader keeps
  a minimum security version in flash and refuses any image below it; the
  minimum is raised only when an image with a higher security version is
  confirmed. Older images of the same security version may be installed
  (functional rollback); going below the minimum needs the bench (Q6).
- **Update commands.** Start, chunk transfer control, activate, confirm
  and abort-update are `command` types with `on_auth_failure = refuse`,
  pairwise from N0 or N7 to the board on its stream chain: sender
  authenticated and replay-protected (14.4). Image chunks travel inside an
  update session opened by an authenticated start command, and each chunk
  carries an 8-byte MAC under a session key derived from the pair's stream
  chain at session start, so injected chunks are refused on arrival
  instead of failing the final signature check (re-review L3).
- **No OTA from fill start to Reset** (msg553). Earlier revisions said only
  that a board never starts, activates or confirms an update in the
  critical window; this makes it a rule with two enforcers. On the board,
  the updater refuses every update command (start, chunk transfer,
  activate, confirm) with an operator-visible error while the
  application's critical-window mark is set (set at fill start, cleared
  at Reset), and aborts an open session when the mark is set. On the
  station, update commands are refused from fill start to Reset, so they
  are never sent. Either side alone keeps OTA out of the window.
- **Library scope.** SEDSnet provides the manifest format, the
  verification function (ML-DSA-44 and SHA-256 through the crypto
  backend) and the command class; slot management and activation are the
  bootloader's (firmware outside SEDSnet).

## 16. Versioning and migration

### 16.1 12.0.0, not feature-gated 11.x

The sealed header, AAD, schema snapshot and provider API change; the stack
is updated together, so this is a clean major: **SEDSnet 12.0.0**, after the
prerequisites of section 0. Features keep small boards small:
`pq-symmetric` (embedded default), `pq-ota-verify` (manifest signature
and image hash check, for bootloaders and updaters), `pq-critical-mac`
(alone for boards that
can fit only that), `pq-kem`, `pq-dsa`, `pq-authority`, `crypto-hw-*`.

### 16.2 API sketch

- Rust: `CryptoBackend` (AEAD with a given key, hash/HMAC, RNG with health
  status, optional KEM and signatures) replaces `CryptographyProvider`; a
  `KeyStore` trait persists lineage, epoch floor, incarnation and chain
  links with write-and-verify; `crypto::provision` installs an enrolment
  bundle; `Router::crypto_status()` reports lineage, epoch, authority,
  critical-pair health and counters. Critical types: the handler receives
  each frame with its verdict; `critical_prove()`, `resend(handle)`,
  `critical_ack(...)`, a challenge-answer payload hook on senders and a
  callback on boards, and the alarm stream (14.3). `ota::verify_manifest`
  and `ota::verify_image` (15.5).
- C: `seds_crypto_set_backend`, `seds_crypto_provision`,
  `seds_crypto_status`, `seds_crypto_critical_prove`,
  `seds_crypto_critical_resend`, `seds_crypto_critical_ack`,
  `seds_ota_verify_manifest`; the software-key and
  managed-credential calls go.
- Python: `crypto_provision(bundle: bytes)`, `crypto_status()`,
  `crypto_set_backend(...)`, `crypto_critical_prove()`; providers and
  software keyring calls go. Keys only as `bytes`/`bytearray`, wiped copies,
  nothing secret in errors.
- Usage and API docs change in the same commits as the code.

## 17. Test plan

Each item fails first: written and shown failing (against 11.0 or a
deliberately naive implementation) before the code that passes it.

**Known-answer tests**
- ML-KEM-512/768 (FIPS 203 ACVP, including implicit-rejection decaps),
  ML-DSA-44/65 (FIPS 204 ACVP), SLH-DSA-SHA2-128s verify (FIPS 205 ACVP), for
  every back end, including pqm4/mlkem-native run on target models in
  Renode; AES-256-GCM (CAVP), ChaCha20-Poly1305 (RFC 8439), HKDF-SHA-256
  (RFC 5869), HMAC-SHA-256 and SHA-256 (CAVP) on each hardware back end.
- SEDSnet derivations and the canonical AAD: fixed vectors checked in Rust,
  C and Python; a test that two different `info` field layouts never
  produce the same input.

**Prerequisites (section 0)** are covered by their own fail-first tests in
the library; this suite re-runs them under 12.0 framing.

**Epochs and time (H1)**
- An outsider wins the time election and steps network time forward by
  1 hour, 1 year and 2^15 x `P`: no node's epoch moves by more than one, all
  data and commands keep flowing to and from the anchored N0, no extra HKDF
  work is done.
- Far-future epochs in forged headers cost no derivation.
- A rebooted node opens and seals at once from its persisted floor, and its
  frames are delivered before it aligns (new-incarnation window).
- Insider: a captured member forges frames under many sender ids with
  ever-higher epochs, at high rate, for an hour: no node that hears its own
  clock moves more than one epoch ahead of its own count; a cold-starting
  node is bounded by `F + N_f + 2`.
- The whole network is powered off overnight and booted in any order, with
  and without N0: it converges on one epoch with no operator action.
- Cold-start convergence sim (M-A): floors drawn over `[F, F + N_f]` for
  every node (including the 100/101/110 case), random boot order, random
  link loss and relays, no authority: every node reaches the highest floor
  (plus elapsed epochs) and no node's epoch ever moves down. The revision-3
  rule (median, upward-only window) is run as the naive variant and must
  fail the 100/101/110 case.
- One board is off for longer than `N_f` epochs with no authority present:
  it receives critical frames, raises the alarm, and re-aligns on the first
  authority input.
- In-window resets (H-C, Q4, Q10): with the critical window open for 1, 4
  and 8 h, N1 resets with no authority and the base station out of range:
  case 2 with the widened window, N5's frames opened from the first one,
  sealing aligned within one authenticated frame; at 8 h (past `W_crit`)
  it is case 4, alarmed. Where case 0 is enabled, it resumes at the exact
  epoch from the RTC anchor.
- Refresh in the window (Q4): scheduled refreshes, KEM renewals, wraps and
  a revocation run in the window with no flash write; a board that resets
  after one of them recovers with one `REJOIN_RS` and opens the current
  lineage; a revoked node is cut off from group data after 4.8 s.
- Wide-window narrowing (X-5, Y-4): after a power loss in the window, a
  captured member forging many sender ids under the group key never
  narrows it; the window narrows only on an authority input or an N0/N7
  pairwise stream frame at `e±1`; replays of frames in epochs already opened are
  refused throughout. A corrupted or half-written anchor (check word
  fails) is case 2.
- Random incarnations (X-6): a sender with TRNG incarnations reboots
  repeatedly: each new random one gets the exception once; a recorded
  frame of an earlier random incarnation in the seen-random set gets none;
  after a receiver reset no random incarnation gets it.
- Recovery secret (Q7): a store loss and an in-window reset each recover
  through `REJOIN_RS` and `RECOVER`; a replayed `REJOIN_RS` earns nothing
  usable; a reset before the new generation is persisted still rejoins
  under the old one; a revoked board's request is refused; two concurrent
  recoveries raise the conflict alarm; a recorded `RECOVER` does not open
  with a later generation.
- New-incarnation exception (M-B): a sender reboots and seals at a stale
  epoch; (a) its frames open in the extended range and each replay of them
  within that range is refused, epoch by epoch; (b) after one of its frames
  opens at `e±1`, a frame of that incarnation at the old epoch is refused;
  (c) the exception never reopens for that incarnation, including after
  the receiver persists and reloads its marks; (d) a receiver reset while
  the exception is open closes it (frames until alignment lost, counted,
  none replayed); (e) a receiver power loss: the stated replay exposure is
  bounded to frames recorded since its last persist and ends at the
  sender's first `e±1` frame.
- Reservations (M-C): the window runs past every reservation: stream and
  group counters cross `X` in RAM, a reset gives a new incarnation (mirror
  +1, or random when the mirror is lost) and no key or nonce repeats
  (recording provider); an MCU master's beacon counter reaching `X` steps
  down and never wraps; a critical sender restart resumes at `X`, at most
  4,096 ahead.
- Forced refresh (M-D): forged and unauthenticated "ahead" evidence
  (headers, failed tags, third-party reports, and group frames at a higher
  epoch, even validly sealed by another member) triggers nothing; a MACed
  `REJOIN` with a higher epoch triggers one refresh; a flood of genuine
  evidence triggers at most one per node per 60 s and one network-wide per
  5 min, plus a counted alarm.
- N0 restored from an old backup (epoch behind the boards): the boards are
  refreshed to a new lineage; no key or nonce is reused (checked by a
  recording provider).
- R1: kill the authority, run with no eligible node, partition: every node's
  epoch-key change interval stays within `P`, and per-message keys
  keep changing (R3).

**Election and authority (H2)**
- A captured non-eligible board forges an N0 rank-0 claim: ignored by every
  node. A recorded beacon replayed after the master died: the master times
  out on schedule. A low-rank master pushes a wrap while N0 is live:
  refused by small boards. A low-rank master sends a revocation of N0:
  refused everywhere.

**Forward secrecy (H3)**
- Record all wraps, then capture a board's store at time t: the recorded
  wraps before t do not open with the captured state; KEM members' lineages
  after the next refresh do not open either.
- Provisioning host holds no board secret after enrolment completes.

**Receipts and replay (H4)**
- A forged unsealed receipt or hop ACK neither confirms a lineage nor stops
  end-to-end retransmission. A forged frame with a victim's source and a new
  origin epoch changes no replay state; the victim's later frames deliver.
- Commit-before-verify fuzzing: random corrupt frames never change ratchet,
  bitmap or window state.

**Critical and command types (Q1, Q2)**
- S-STOP (msg556), at the station: three forged FLIGHT_STATE frames with
  the aborted state from a claimed vehicle-board sender, then the same
  with an abort status push, sent (a) plaintext and (b) with a bad or
  missing tag, are delivered with their verdict and an alarm, and the
  station keeps every ABORT repeat (owed stays, burst copies and the relay
  node's repeat continue); a genuine `ok` report then stops the general
  repeats and only a `critical_ack` clears "owed". Fails first against
  today's station, where (a) clears "owed" and stops the copies.
- No built-in types: a library build with an empty schema has no critical
  or command type; a test schema declaring arbitrary types (not named
  ABORT, heartbeat or Launch) gets exactly the behaviour of 14.2-14.4, and
  no library code path tests a type id or name.
- Critical frames with keys missing, unproven, valid, forged, tag
  stripped, replayed (earlier day, earlier in the power cycle, after a
  board reset, after a full power loss in the critical window), regressed
  (same counter, different tag) and duplicated by every path: every one is
  delivered with the verdict of 14.3 and an alarm where 14.3 says so,
  except exact duplicates, which are suppressed and counted; none is ever
  dropped; none waits behind crypto work or behind more than one modem
  packet of a large frame.
- Counter reconstruction: counters at `F_T + 1`, `F_T + 16383`, across
  each of the 4 candidates, and beyond them (verdict `bad_tag`, still
  delivered); sender restarts with and without the re-prove notice.
- Per-type sub-keys: a tag made for one critical type never verifies as
  another's; the challenge-answer and acknowledgement MACs never verify as
  frame tags (label checks); a challenge flood gets at most one answer per
  board per 2 s.
- Seen set: a forged frame above the answer's `c_T` made before the
  challenge raises "forged critical frame" at the next answer; one made
  after it is kept; nothing is dropped either way.
- Hooks: the challenge-answer application payload arrives intact and
  authenticated at the board's callback; `resend` emits identical tagged
  content; `critical_ack` verifies at the sender and a forged or
  group-keyed one does not.
- Relays keep the trailer and nonce: a critical frame through every relay
  type, the RRLS-style verbatim repeat and the side re-encode exclusion
  verifies at the receiver; a relay that drops the trailer yields
  `missing_tag`, delivered with its payload intact; a trailer of the wrong
  length yields `bad_tag` with the payload intact (N1).
- Failed-tag budget: a flood of forged critical frames from one claimed
  source stays within the per-source budget and every frame is delivered.
- Nonce ownership (prerequisite C3): a critical frame built through each
  caller of `next_packet_nonce_for` (`src/packet/build.rs:174`, `:193`,
  `src/router/prepared_p2p.rs:131`) and carried through every router path
  keeps the critical layer's nonce.
- Targets and endpoints (6.1): retargeted copies of a genuine sealed
  command and a genuine critical frame fail authentication and change no
  state; no receipt for a frame not targeting the node; endpoint-form
  switches verify; managed-variable and targeted-proxy configuration of a
  sealed or critical type is rejected at configuration time.
- Command types: a forged, replayed, tag-stripped or keyless command is
  refused with an alarm under `refuse` and delivered with its verdict
  under `deliver_with_alarm`; commands work at once after a reboot and are
  unaffected by authority loss, partitions, epoch changes and time steps;
  a multi-receiver command verifies at each receiver.
- Example deployment (application tests, not library tests): the radio
  ABORT with every run-time field at its longest, and the pinned form,
  with and without the tag, against the budgets of the radio redesign (Q9); the RRLS
  repeat verifies with the station's tag; the planned authenticated Launch
  (once approved) is refused when forged or replayed and accepted with
  unchanged timing when genuine.

**OTA (Q6)**
- A tampered image, a manifest with a bad signature, the wrong board type
  or target id, a wrong length or hash, and a security version below the
  minimum are refused before activation; a valid image runs on trial,
  falls back if unconfirmed, and raises the minimum only when confirmed.
- Forged, replayed or keyless update commands are refused; chunks outside
  an authenticated session are ignored; every update command is refused
  between fill start and Reset (board updater and station), and a session
  open at fill start is aborted.
- Release-key rotation by a manifest signed with the outgoing key; a
  rotation manifest signed by any other key is refused.

**Ratchet, windows, downgrade, DoS**
- Property tests over loss, reorder, duplication: every frame within `W`
  opens once, every replay is refused, no key is used twice.
- Brownout at the incarnation write (fault injection): no repeated
  incarnation, sealing continues with a random one.
- Store (simulated flash model): torn writes at every byte offset of a
  record, rollback to the older slot, and power loss during page erase: the
  node boots from the newest valid record and never repeats a counter,
  chain index or stream key; erased links are not readable from the model's
  pages; no write or erase is issued inside the critical window; an ABORT
  handled while a write is in progress outside the window meets its timing.
- Wear: a 30-day simulated run stays under the endurance budget per page.
- Wrap chain: the receipt for wrap k is lost repeatedly; beacons keep
  verifying and wrap k+1 still opens; neither side erases k early.
- Rank gate under a relay that drops N0's beacons to two boards while a
  compromised low-rank master pushes a lineage: N0 detects it on return,
  alarms and refreshes. A master reboot never lowers its beacon counter.
- Catch-up flood with forged ids: only the impersonated id's share is used.
- Forged HELLOs do not consume a genuine peer's quota.
- Downgrade: plaintext of a type previously seen sealed is dropped or
  flagged.
- CPU flood with forged counters stays within the per-sender budget; HELLO
  and REJOIN floods get no amplified replies.

**Network master, rotation, merge, loss and timing (simulated)**
- R2: the base station drops in flight; N1 + N5 (+N4) continue with position
  and time; the base station refreshes; reconnect: one lineage within 0.8 s
  (radio model) and 20 ms (CAN), no operator call.
- Handover under load: full flight mix while the authority changes three
  times.
- Each sim counts frames lost to crypto. The naive variant (immediate key
  switch, no grace, no sender rule, no previous-epoch acceptance,
  time-derived epochs) must show losses in rotation, handover, merge and the
  time-step attack; the design must show zero except the scripted rejoin
  case, which must match section 11.
- A timeout watchdog models section 12.1; a sim fails if any frame waits on
  a key or any modelled timeout fires in a run that only changes keys.

**Fuzzing**
- `cargo-fuzz` targets: sealed header, canonical AAD builder, `KA_CERT`,
  `KA_BEACON`, `KA_WRAP`, `KA_WRAP_KEM`, `REJOIN`, a1-a2 handshakes, roster,
  revocation list.

**Interop and constant time**
- Rust, C and Python against each other; host against board
  implementations.
- Secret-independence checks of the symmetric paths on host (valgrind-based
  or dudect); TRNG error-path tests on the G4 back end.

## 18. Decisions (final)

1. **Critical types: decided** (msg539): authenticate and alarm, never
   drop, generically for application-declared critical types (14.1-14.3).
2. **Launch: decided to plan** (msg539): authenticated `command` type with
   refuse + alarm (14.4); implementation needs Rylan's approval as a
   Launch-path change.
3. **Flash and RAM: decided** (msg542): no drops yet; audits first (N1
   running, then N5, N3), then a per-board trim list; N5 and hub
   relay-only until room is freed (13.5).
4. **Periods: decided** (msg542): `P` = 30 s, `R` = 15 min, `R_max` =
   4 x `R`; refresh in every partition; keep refreshing from fill to reset
   with RAM-only state; a board reset there recovers through its recovery
   secret (10.3).
5. **N4 as master: decided** (msg542): allowed if it flies, for now;
   eligibility by class (hosts and Raspberry Pis, STM32U5, STM32H7) for
   upcoming boards (9.7).
6. **Read-out protection: decided** (msg539): boards stay reflashable, no
   RDP level 2; physical access is out of scope; authenticated OTA added
   (3, 15.5).
7. **Store loss: decided** (msg542): a per-board recovery secret, no
   offline escrow (10.7).
8. **Libraries: decided** (msg542, amended msg571/579): mlkem-native /
   mldsa-native on boards and hosts; `aws-lc-rs` for tests only (licence:
   not shippable with GPL-2.0-only) (4.3).
9. **Radio budgets: decided** (msg542): handled by the separate radio
   redesign (driver schedules frames; SEDSnet owns order, priority and
   batching through a size-aware pull API) (14.6).
10. **Backup domain: decided** (msg542): no VBAT; the firmware power-loss
    path (case 2) is the design's path; RTC start-up code optional
    (10.1, 10.6).
11. **OTA check fails with the critical window open: decided = A**
    (msg552): fall back to the other slot or stay in the bootloader, as
    on the ground; the option-byte re-apply is never deferred (15.5).
    Rationale (msg553): boards are finished flashing before launch and
    never flashed mid-flight, so an in-flight check failure can only be
    firmware corruption, and falling back to a functioning version is the
    only safe bet. OTA is refused from fill start to Reset, by the board's
    updater and by the station (15.5).
    (Rejected: B, boot the active slot anyway.)

## 19. Review response

Independent security review of revision 1 (`d8bb67a`).

| Finding | Response |
|---|---|
| **H1** Time-derived epochs with unauthenticated time sync: a time step moves epochs permanently; catch-up cost; 16-bit ambiguity | Accepted. Epochs advance from the local monotonic clock, alignment is bounded by `e_new <= e_old + ceil(elapsed/P) + 1` and uses only authenticated inputs (authority certificate/beacon, or two authenticated senders); network time only places the sub-epoch phase. Epoch keys are random access `EK_{r,e} = HKDF(L_r, e)`, forward secrecy comes from lineage refresh (stated as `R`). Receivers never derive outside `e±1`, so neither cost nor ambiguity can be forced. Time sync is not changed and its announces stay unauthenticated (10.1). Alignment rule replaced in revision 3 (N2 below). |
| **H2** Claims forgeable by any member; unauthenticated claim in the announce; beacon replay; wraps/revocations from any eligible master | Accepted. `KA_CERT` is ML-DSA-signed and verified by eligible nodes; small boards track liveness only through a per-member MAC under their own wrap-chain key; beacons carry a strictly increasing counter; no key claim rides in the time announce; small boards rank-gate wraps; revocations and roster updates only from the N0/N7 keys (9.2, 9.3, 8.4). |
| **H3** Forward secrecy and hybrid claims overstated; static `K_{M,B}`; KEM keys renewed daily; provisioning host holds every PSK | Accepted. Wrap and stream chains are ratcheted per use (erasure rule refined in revision 3, N4; persistence specified, N3); no static board secret remains except the MAC-only safety key; member KEM keys are renewed every `R`; the forward-secrecy and hybrid statements are rewritten (4.2, 5.2); the provisioning host keeps no board secrets (15.4). |
| **H4a** Unsealed receipts and hop ACKs confirm lineages and stop retransmission | Accepted. Receipts for sealed frames are sealed; only authenticated frames or sealed receipts confirm a lineage; a forged hop ACK only stops one hop, the origin retransmits until the sealed receipt (7.5, 9.5). |
| **H4b** Dedupe before authentication | Accepted as library prerequisite (section 0); the design requires replay state to change only after authentication and keeps unauthenticated safety frames out of all windows (7.4). |
| **H5** P1 plus an unsealed radio ABORT protects no safety frame | Accepted. Added the epoch-independent safety MAC with preflight proof, the radio tag budget arithmetic (4 B fits with margin, 8 B fits exactly; per-board tags do not fit; replaced by a worst-case bound in revision 4, H-A below), and the options (P1, S-alarm, S) in a table with the conflict against "a manual ABORT always goes through" stated explicitly and the two cases (C1, C2) laid out for Rylan; wording and replay handling revised in revision 3 (N1, N6); Launch written in as accepted residual risk (14.3-14.6). |
| **M1** Plaintext downgrade on `PreferOn`; plaintext `REJOIN` | Accepted: sticky "seen sealed" per (sender, type); `REJOIN` is MACed when possible and its plaintext form only ever earns one encrypted 62 B reply per 5 s (7.4, 8.4). |
| **M2** Any member forges any sender's group data | Accepted: `decision` class on pairwise authentication; grace after revocation cut to 4.8 s (8.2). |
| **M3** Ratchet committed before tag check; CPU budget; safety frames behind crypto | Accepted: temporaries, commit after verify, per-frame and per-sender budgets, safety frames first with an O(1) check (7.4, 7.6). |
| **M4** Boot counter commit, brownouts, window keying, field sizes | Accepted: incarnation written and verified before the first seal, random fallback, windows keyed (sender, incarnation, epoch), fixed incarnation size (6, 7.3). |
| **M5** HELLO/REJOIN freshness, replay cache, rate limits | Accepted (8.3, 8.4). |
| **M6** No sealing before time sync; commands refused after a reboot | Accepted: sealing no longer needs time sync (persisted floor and lineage); stream chains are persisted so commands continue across reboots; the only refusal window is a lost store, stated as a fault (8.3, 10.5). |
| **M7** Threat model gaps | Accepted: RDP levels, debug ports, OTA authenticity, compromised N0, malicious keyless relay, client authorization, traffic analysis (3). |
| **L1** HKDF info framing, binding, separate MAC keys | Accepted (5.1). |
| **L2** Canonical AAD, hop-flag mask, rewritable reliable bits, origin stamping | Accepted (6.1). |
| **L3** Sealed-once vs per-destination lineage; erase cap vs sender rule | Accepted: the lineage is chosen once at the origin for the frame's destination set; at the erase cap unconfirmed members count as absent and rejoin (9.5, 10.4). |
| **L4** Library notes | Accepted: pqm4 pinned after KyberSlash with on-target KATs; mlkem-native proof scope; RustCrypto pre-1.0 and RustSec checks; constant-time AES/GHASH; TRNG health handling (4.3). |
| **L5** Existing cipher: unframed HMAC inputs, hand-rolled compare | Accepted as findings (2.2); the cipher is removed in 12.0 rather than repaired, and new code uses `subtle`. |
| **L6** ABORT behind multi-packet KEM frames; alarm fatigue | Accepted: one modem packet per write opportunity with an owed-ABORT check (8.5); alarms aggregated, latched and rate-limited (14.1). |

Re-review of revision 2 (`f27251d`): H2, H4a, M1-M5 and M7 resolved; H1, H3,
H5 and M6 partial; new findings below. Revision 3 changes:

| Finding | Response |
|---|---|
| **H1 (partial) / N2** Alignment bound underspecified: repeated inputs push epochs forward; a captured member forges the "median of two"; overnight power-off deadlocks | Accepted. Peer inputs are bounded against the node's own monotonic count (`e <= e_own + 1`), never per update; arbitrary forward jumps only on a verified `KA_CERT` or a per-member-MACed `KA_BEACON`; backward disagreement resolved by a refresh to a new lineage, never by moving an epoch back; epochs are per lineage and do not track wall time, so a network powered off overnight converges on its highest floor; cold start specified in four cases, including the one that still needs an authority (10.1). |
| **H3 (partial) / N3** Persistence unspecified: wear, flash stalls, torn writes, rollback reuse, readable "erased" links, store loss | Accepted. Write-once provisioning page for static secrets; atomic double-buffered rotating store with sequence numbers and CRC; reserve-ahead for every counter and chain index so a rollback skips and never repeats; incarnation bound into stream keys; whole-page erase; about 400 writes a day (years of endurance); persistence off the RX/TX path and no writes or erases in the critical window, with reservations sized at preflight (10.6). Store loss: re-provision by default, or a recovery secret with its trade-off stated, as Q7 (10.7). |
| **H5 (partial) / N1** Safety MAC replayable; sender clock regression; replay verdict unstated | Accepted. Time-independent 64-bit safety counter per sender, persisted with reserve-ahead and started at no less than wall-clock milliseconds; per-power-cycle freshness floor set by a board challenge at preflight and persisted; the bounded post-reboot gap stated; a verdict table for every frame kind and option; time/counter regression added as C1b (14.4, 14.5). Wall-clock start withdrawn and counters split in revision 4 (H-B below). |
| **M6 (partial)** A rebooted node sealing at a stale floor is dropped | Accepted. Receivers accept a sender's new incarnation at `e - N_f - 2 .. e+1` until it aligns (no replay possible for a never-seen incarnation); the remaining exception (off longer than `N_f` epochs with no authority) is stated (7.4, 10.1). |
| **N4** Wrap-chain desync between 5.2 and 8.4 | Accepted. One two-step rule: keep link k until the peer has demonstrably moved to k+1 (sealed receipt under k+1 at the master; next use of k+1 at the member); beacons use the newest confirmed link (5.2, 8.4). |
| **N5** Post-reboot window reopens recorded frames | Accepted. Coarse per-sender high-water marks persisted with the floor; the cold-start window is bounded to `[F, F + N_f + 2]`; replay exposure is limited to frames recorded since the last persist, until alignment (7.4). |
| **N6** Section 14 wording | Accepted. 14.1 states the rule as "a manual abort always goes through" and says option S breaks it in C1; S-alarm is "S without items 3 and 4"; no recommendation between options (14.1, 14.5). |
| **N7** Rank gate vs a relay dropping N0's beacons plus a compromised low-rank master; beacon counter reset on master reboot | Accepted as residual risk with detection and immediate refresh by N0 (9.3); beacon counter persisted with reserve-ahead (8.4). |
| Minor: sticky bit cleared by a store-lost sender | Accepted: only N0/N7 clear it (7.4). |
| Minor: catch-up budgets keyed by unauthenticated ids | Accepted: budgets only for roster ids, fixed share per id (7.6). |
| Minor: boot counter from the highest valid copy | Accepted (7.3, 10.6). |
| Minor: HELLO quota charged before the MAC | Accepted: charged after the MAC verifies (8.3). |

Re-review of revision 3 (`4cee6dd`): N4, N6 and the minor gaps resolved;
N3 mostly; N7 accepted as residual risk. Revision 4 changes:

| Finding | Response |
|---|---|
| **H-A** Radio fit rests on one sample; RRLS slot 88 B cannot take 81 + 8 B; the repeat must carry the same tag | Accepted. The "fits exactly" claim is withdrawn. The counter's low part now rides in the existing packet nonce field (`1..16383`, at most 2 B), so the tag (4 B) is the only addition. A field-by-field worst-case bound from SEDSnet's packer gives 97 B plaintext and 101 B tagged for the station's manual ABORT, which neither GS budget is shown to hold (a GS finding that stands without this design); options laid out without a decision: pin the radio form (88 B / 92 B) and/or grow the budgets (Q9). The RRLS repeat is the same bytes and carries the station's tag; every relay must keep the trailer and nonce. Tests use every field at its longest and the RRLS repeat (14.4, 17). |
| **H-B** The strict floor drops genuine copies; ABORT shares key and counter with heartbeats; multiple paths | Accepted. Separate sub-keys (abort, liveness, challenge) and separate counters (`c_A` per command, `c_H` per heartbeat). ABORT acceptance is a set above a floor that only the challenge sets (any unseen value in range, any order), copies are duplicates; the challenge answer names the still-active ABORT so a board reset cannot strand it. C1c shown not to occur; C1d (path without a tag) added; missing-tag rows for ABORT and heartbeats added; C1b split into backward and forward variants, the forward one's clock cause removed by dropping the wall-clock start; sub-choice S-i stated (14.4, 14.5). |
| **H-C** No-write window makes cold-start case 4 normal; in-window refreshes and KEM renewals not persisted | Accepted, both remedies combined. Case 0: an RTC epoch anchor in the backup registers keeps `e_own` exact across every reset. Case 2: after a power loss in the window, a widened two-sided window (`W_crit` + `N_f` + 2). Refresh, KEM renewal and wraps pause in the window (epochs and per-message keys keep rotating), with the post-compromise cost stated; operator revocation still acts, with erasure deferred. Case 4 rewritten: only a lost backup domain plus a floor older than the window, with no authority (10.1, 10.3, 10.6, 11). |
| **M-A** Upward-only cold-start window does not converge (100/101/110) | Accepted. Two-sided receive window, adoption of the highest authenticated epoch, monotone; the example worked through; sim with spread floors and random boot order, with the old rule as the failing naive variant (10.1, 17). |
| **M-B** New-incarnation exception conditions | Accepted. "New" against `I_max` in RAM; per-epoch bitmaps over the extended range (bounded); closes for good at `e±1` or after 2 `P`; receiver reset closes it (loss, no replay); power-loss exposure stated; tests (a)-(e) (7.4, 17). |
| **M-C** Reservation exhaustion when fill to reset exceeds the reservation | Accepted. Rule per counter: incarnation-bound counters may cross `X` in RAM (new incarnation after a reset); safety counters live on hosts (no window), blocks of 4,096 sized to the boards' acceptance range; MCU beacon counters never cross `X` and step down; wrap indices do not move in the window (10.6). |
| **M-D** Forced refresh on "ahead" must use authenticated evidence | Accepted. Only the epoch in a MACed `REJOIN` (new 4-byte field) or a group frame authenticated above `e+1`; at most one per node per 60 s and one network-wide per 5 min; deferred in the window (10.1, 8.4). |
| **L-A** Challenge domain label and rate limit | Accepted: challenge sub-key with its own label, distinct "challenge"/"answer" labels, one outstanding per pair, at most one answer per board per 2 s, cached repeats (14.4). |
| **L-B** Backup registers need VBAT; check each board | Accepted and checked read-only: N2, N3 VBAT unconnected; N6 VBAT on 3.3 V; N1, N4, N5, hub unknown (no schematic), LSE configured on all but N6; existing BKP register users listed; tamper and backup-domain reset clear them (10.6, Q10). |
| **L-C** Later ABORT copies are duplicates, not replays | Accepted: dropped quietly, one aggregate counter, no alarm per copy (14.4, 14.5). |
| **N4 detail** REJOIN under the forward-derived link | Accepted: the REJOIN states its wrap index; the master derives forward from its oldest held link to it (at most one step, never back) and verifies there (5.2, 8.4). |
| **N7 note** Rogue master's epoch jumps | Accepted: stated in 9.6 (denial of service on the affected boards, no reuse, cleared by N0's refresh and by revocation). |

Re-review of revision 4 (`79e8159`): H-A resolved as a design matter (S on
the radio depends on Q9); H-B and H-C mostly; M-A to M-D, L-A to L-C, N4 and
N7 resolved. Revision 5 changes:

| Finding | Response |
|---|---|
| **X-1** Duplicate judged by counter alone drops a genuine new ABORT after C1b-backward, even pre-launch and under S-alarm | Accepted. The seen set holds (counter, tag); a duplicate needs the same counter and the same tag (the same command; relays change only hop headers and the RRLS repeat is the same bytes). The same counter with a different valid tag is a regression: delivered with an alarm before launch and in P1 and S-alarm always; C1b under S after launch. 14.1's "without exception" now holds and says why (14.1, 14.4, 14.5). |
| **X-2** Captured board fills the seen set; eviction raises `F_A` and strands genuine ABORTs | Accepted, both parts. A pair enters the set only after the application accepted the payload as an ABORT, and the set never moves `F_A` (the oldest pair leaves, the floor stays; only a challenge answer moves it). What remains is listed as C1e: value reuse after the vehicle already acted on a forged ABORT (14.4, 14.5). |
| **X-3** In-window revocation does not take effect for group data | Accepted and stated as the deferral's cost: the revoked node can read and forge group data under the previous lineage for up to `W_crit`, cancelling the 4.8 s grace; pairwise decision and command streams close at once. Wraps in the window never advance the chain (unique per-link nonce); an in-window `REJOIN` is answered by re-sending the current RAM lineage under the persisted link. Put to Rylan in Q4 against re-provisioning (10.3). |
| **X-4** `F_A = c_A` on re-challenge cuts off a jammed recent ABORT | Accepted. The board states its `F_A`; the answer lists the counter and tag of the last 4 ABORTs above it, which the board admits once each; this replaces `c_A*` (14.4). |
| **X-5** When the wide window narrows; anchor integrity; backup-domain resets in RTC set-up | Accepted. The window narrows on an authority input or on two distinct roster senders at `e±1`, with per-epoch bitmaps kept until then and the remaining exposure stated (group data only). The anchor gains a check word (sequence + CRC-16); invalid means case 2. Board repos checked read only: no code resets the backup domain and none runs the RTC today; RTC start-up must not use the clock set-up as generated, which resets the domain on a clock-source change (10.1, 10.6). |
| **X-6** Random incarnations have no order | Accepted: "new" means absent from a seen-random set of 8 per sender beside `I_max`; empty after a receiver reset, so every random incarnation is then treated as seen (7.4). |
| **X-7** Nonce ownership vs the C3 fix; per-source budget for failed tags; ABORT growth | Accepted. Section 0 states that the C3 fix must not reassign safety-class nonces, with a test on every `next_packet_nonce_for` caller and router path; failed-tag frames beyond 20 per second per claimed source get the nearest candidate only (genuine ABORTs near the floor still verify); the 1-2 B nonce growth is noted (0, 7.6, 14.4, 17). |
| **X-8** S-i wording | Accepted: dropping ABORTs from other senders is safe only if N0 and N7 are the only origins of manual ABORTs (14.5). |
| **M-D detail** Group frames as "ahead" evidence | Accepted: removed; only the epoch in a MACed `REJOIN` counts. A node that is ahead and sees its frames refused sends one (10.1). |

Re-review of revision 5 (`1e45e7d`): X-1, X-3, X-6, X-7, X-8 and M-D
resolved; P1 and S-alarm keep the rule without exception. Revision 6
changes, all for option S unless noted:

| Finding | Response |
|---|---|
| **Y-1** A captured board plants the station's next counters before launch; a genuine post-launch ABORT then counts as a regression and S drops it | Accepted, both remedies. Every challenge answer purges seen entries above the sender's authenticated `c_A` and raises "forged ABORT detected"; boards also re-challenge at arming; entries record whether they predate launch, and under S a regression against a pre-launch entry is delivered with an alarm. C1e corrected: the "abort already happened" claim is withdrawn for pre-launch plants; only a post-launch plant remains (14.4, 14.5). |
| **Y-2** After an in-flight brownout the owed list can re-admit a pre-launch ABORT that was reset, and a replay is acted on | Accepted, both remedies. `H_A` (highest ABORT acted on) is mirrored in the backup registers and the board states `max(F_A, H_A)`; the station lists only ABORTs still owed to that board (not confirmed by its aborted report, not cleared by an operator reset). The "replayed post-launch ABORT: rejected" row now names its true exceptions (14.4, 14.5, 10.6). |
| **Y-3** Safety AAD covers 0x01 but side re-encode toggles it and would treat the trailer as payload | Accepted. Safety-class types are excluded from side re-encoding; the AAD and tag cover the logical payload; the 6.1 flag mask is now exact for sealed and safety AAD (only 0x10; the wire contract excluded, as routers attach it); side re-encode listed as a C1d path until the library change lands (6.1, 14.4). |
| **Y-4** "Two distinct roster senders" can be one insider | Accepted. The window narrows only on sender-authenticated evidence (authority certificate or beacon, or an N0/N7 pairwise stream frame); otherwise it stays wide; insider replay exposure and group-data denial of service stated (10.1). |
| **Y-5** Restarts plus the failed-tag budget can fail a genuine ABORT | Accepted: noted beside C1b forward (14.5). |
| Minor: re-sends must reuse the same bytes | Accepted: the station keeps each ABORT's tagged frame and re-sends it; a rebuilt re-send would cause a false regression alarm (and under S after launch a drop of a copy the board already acted on); today's untimed GS form is rebuilt, flagged as a GS change (14.4). |
| Minor: `KA_WRAP` nonce and in-window receipt key | Accepted: 12-byte nonce field (74 B; airtime rows updated); in-window receipts sealed under a key from link `k` bound to the lineage counter and nonce (8.4, 8.5, 10.3, 11). |
| Minor: how a node learns it is ahead (M-D) | Accepted: from the authority's per-member-MACed beacon epoch; it then sends a `REJOIN` (10.1). |
| Minor: case 0 on N2/N3 with VBAT unconnected | Accepted: unspecified by ST; to be validated on hardware before relying on it, planned as case 2 until then (10.6). |
| Minor: more than 8 random incarnations | Accepted: residual stated (7.4). |

Re-review of revision 6 (`15b4f62`): Y-3, Y-4, Y-5 and the minors resolved.
Revision 7 changes:

| Finding | Response |
|---|---|
| **Z-1** The purge leaves a planted `H_A`, which after a reset withholds a jammed genuine ABORT | Accepted. Every answer sets `H_A = min(H_A, c_A)` with the purge; the station also clamps a stated floor to its own `c_A` and alarms; `H_A` takes no part in the preflight regression check (persisted `F_A` only), so plants cannot cause a pre-launch denial of service (14.4). |
| **Z-2** 14.1 omits C1e | Accepted: 14.1 lists C1a, C1b, C1d and C1e; the "outcome unchanged" text is stated as impact, not exemption (14.1). |
| **Z-3** Targets outside the AAD; retargeted genuine frames can cost the real delivery | Accepted, both parts. The origin's frozen target set is in the AAD for sealed and safety frames, and no router, relay or proxy may change it (today only a targeted proxy segment and `pack_routed_packet` attach contracts in transit; frozen sets are otherwise never rewritten, `e2e_destinations.rs:31`); targeting is decided on the authenticated set before any replay, dedupe, seen-set or receipt state (6.1). |
| **Z-4** A forged aborted report can clear "owed" | Accepted. Only the board's pairwise `SK^K_{S,B}` acknowledgement, or a `decision`-class report naming the counter, clears it; the inherited GS dependency (copies stop on unauthenticated board reports today, `abort_sticky_owed`) is stated and the GS change flagged (14.4). |
| **Z-5** Purge races a genuine ABORT that overtakes the answer | Accepted: `c_A` read at transmit time; only entries entered before the board sent the challenge are purged (14.4). |
| **Z-6** Endpoint form switches break the AAD | Accepted: the AAD covers the resolved, sorted endpoint set, so default-form and explicit-list encodings match (6.1). |

Re-review of revision 7 (`d98d3f4`): ready for Rylan's decisions; Z-1 to
Z-6 resolved. Revision 8 folds in three last items, nothing else:

| Finding | Response |
|---|---|
| **W-1** Managed-variable delivery and targeted proxies change targets per segment, which sealed and safety frames cannot allow | Chosen: both modes refused for sealed and safety-class types at configuration time; the alternative (origin freezes the final owners) and the trade-off stated; FLIGHT_STATE in the ABORT pair stays unsealed, so nothing current breaks (6.1). |
| **W-2** Clamp `H_A` only over entries made before the challenge | Accepted: `H_A = max(min(H_pre, c_A), H_post)` (14.4). |
| **W-3** Q1 omits C1e | Accepted (18). |

Rylan's decisions (msg539), revision 9:

| Decision | Sections changed |
|---|---|
| **Q1** Authenticate and alarm, never drop; SEDSnet generic, no built-in types | Header, intro terminology; 2.5; 4.1 (MAC row); 6.1 (terminology); 7.4 (downgrade rule); 7.6; 8.5; 10.6 (counters, register mirror); 14 rewritten: 14.1 decisions and rules, 14.2 schema declarations (`critical`, `command` with `on_auth_failure`), 14.3 generic critical-type MAC with per-type sub-keys and counters, verdicts, seen set and the library's hooks, 14.5 rejected options P1 and S, 14.6 example deployment (declarations, application layer, radio budget), 14.7 failure table; 16.2 API; 17 (critical and command tests); 18 Q1. Removed as S-only: post-launch drops, owed and re-admission lists in the library, `H_A`, C1/C2 cases, S-i; application-layer equivalents now go through hooks (14.3, 14.6). |
| **Q2** Plan Launch authentication generically | 14.2 (`command` class), 14.4 (command authentication and the Launch plan, approval needed), 14.6, 17, 18 Q2 |
| **Q6** Reflashable boards; threat is network traffic and OTA, not physical access | Intro terminology; 3 (threat model); 4.1 (image signature row); 15.2 item 4; 15.5 (new: authenticated OTA); 16.1 (`pq-ota-verify`), 16.2; 17 (OTA tests); 18 Q6 and Q7 |

Rylan's decisions (msg542), same revision:

| Decision | Sections changed |
|---|---|
| **Q3** No feature drops yet; audits first; N5 and hub relay-only | 13.5, 18 |
| **Q4** `P` 30 s, `R` 15 min, `R_max` 4R; refresh in every partition and through the critical window with RAM-only state | 10.3 (pause, deferral cost, in-window wraps and receipt key withdrawn), 10.4, 10.6 (counter rules), 8.4/8.5/11 (`KA_WRAP` back to 62 B, airtime rows restored), 11 (loss list), 17, 18. Still needed under Q4: the two-sided widened cold-start window and its narrowing (resets in the window still find a stale flash floor); the RTC anchor becomes optional (Q10) |
| **Q5** N4 may be master for now; eligibility by class (hosts/Pi, U5, H7) | 9.7, 18 |
| **Q7** Per-board recovery secret, no escrow | 10.7 (rewritten: storage, `REJOIN_RS`/`RECOVER`, two-step rotation, revocation, in-flight holders, threat fit), 10.3, 11, 15.4 unchanged (no escrow), 17, 18 |
| **Q8** mlkem-native / mldsa-native on boards and hosts; aws-lc-rs for tests only (msg571/579, licence) | 4.3, 9.7, 18 |
| **Q9** Radio budgets moved to the radio redesign | 14.6, 18 |
| **Q10** No VBAT; rely on case 2; RTC start-up optional | 10.1 (case 0 optional, case 2 wording), 10.6 (mirror optional, VBAT bullet, RTC start-up rule), 18 |

Re-review of revision 9 (`c71991b`) and the plan (`f94f57c`): decisions
applied faithfully, library generic, W-1/W-2 resolved. Revision 10
changes:

| Finding | Response |
|---|---|
| **H1** In-power-cycle replay undetected; candidates only above the floor run out | Accepted: per (sender, type) high-water mark and 64-bit bitmap; candidates searched nearest the mark, then the floor; re-challenge after 8 consecutive all-candidate failures; mark clamped on each answer like the seen set; poisoning causes alarms only (14.3) |
| **H2** "Never drop" relied on forgeable packet-id and content-hash dedupe | Accepted: critical types bypass both; suppression only on an exact (sender, type, counter, tag) seen-set match after the tag check; only `ok` frames enter the set (7.4, 14.3) |
| **H3** Replayed `REJOIN_RS` moves the master to heads the board never got | Accepted: new heads and `g+1` pending until the board's receipt; nonce cache per (board, `g`), persisted on hosts; non-newer incarnations refused (10.7) |
| **M1** Commands and Launch made to wait on recovery after an in-window reset | Accepted: stream chains survive resets; no stream re-key in the window; commands, Launch and OTA never wait on `REJOIN_RS` after an in-window reset (8.3, 10.3, 10.5, 14.4) |
| **M2** Public-nonce ratchet gives no post-compromise recovery | Accepted: stated; KEM boards re-seed through a KEM to a keypair from the new software, others need the bench; critical keys never rotate and one compromised board exposes the group keys until every board of the group is re-provisioned (10.7) |
| **M3** OTA boot-time check, write protection, boards without room | Accepted: slot hash and version checked at every boot; WRP on bootloader and key pages; boards whose bootloader cannot hold the verifier stay bench-update-only (15.5) |
| **M4** Release-key compromise | Accepted: rotation signed by the offline root; boards without room for that verifier reflash at the bench on compromise; key page double-buffered, bootloader-only (15.5) |
| **M5-M7** Plan ordering, radio dependency, approval list | Accepted (implementation plan) |
| **L1** `RECOVER` from a lower-rank holder | Accepted: same rank gate as `KA_WRAP`; it restores only that holder's streams (10.7) |
| **L2** Recovery secret location | Accepted: removed from the write-once page text (10.6) |
| **L3** OTA chunk injection | Accepted: per-chunk MAC under a session key (15.5) |
| **L4** Heartbeat residual | Accepted: stated (14.6) |
| **L5-L6** Plan landing line; N1 rule and flood cost | Accepted (7.6, plan) |
| **L7** PQ sizes are pqm4 figures | Accepted: marked provisional, N4 margin included (9.7, 13.5) |
| **L8** Contents list | Accepted |

Re-review of revision 10 (`705cbb4`) and the plan (`0fbc7f1`): H1, H2, M2,
M5, M7 and L1-L8 resolved; H3, M1, M3, M4 and M6 partial, covered by the
findings below. Revision 11 changes:

| Finding | Response |
|---|---|
| **N1** Trailer without length: an untagged frame of a variable-length critical type reads as a truncated payload plus a "tag"; CAN-only interim creates it | Accepted: every critical frame carries the logical payload size field (schema-implied, no flag bit; critical types never compressed); trailer length decides `missing_tag`/tag/`bad_tag` with the payload intact; radio worst case now 102 B. ABORT and heartbeat stay undeclared until every path, radio included, tags them: no CAN-only interim (14.3, 14.6, 17; plan stage 10) |
| **N2** Anyone can trigger re-challenges; seen set 16 versus bitmap 64 | Accepted: triggered challenges budgeted at one per pair per 60 s and only after 10 s without an `ok` frame; background priority within the radio redesign's airtime share; a pending challenge changes no verdict. Late resends beyond 16 read as `replay` (delivered, alarm), accepted and stated; optional `critical_seen` retention up to 64 (14.3) |
| **N3** WRP alone: software can reprogram option bytes at RDP 0/1 | Accepted: option bytes checked and re-applied every boot (deferred with the window mark set); per-reset sticky locks per part (G4 securable area + `BOOT_LOCK`, H5 HDP, U5 TrustZone with locked secure boot address, H7 secure area where offered) with what software can still clear, to confirm per reference manual (15.5) |
| **N4** Incarnation rule refuses a normal retry | Accepted: only older incarnations refused; the nonce cache (64 per board and generation) stops replays (10.7) |
| **N5** Lost receipt | Accepted: board resends the receipt until the master's first frame under the new heads; master also commits on any authenticated board frame under them (10.7) |
| **N6** `RECOVER` after an in-window reset issued fresh stream heads | Accepted: "store lost" flag in `REJOIN_RS` (43 B); fresh stream heads only after a store loss; otherwise lineage and wrap chain only (10.7) |
| **N7** Failed every-boot check in flight | Proposal stated (boot the active slot with an alarm while the window mark is set) and put to Rylan as Q11; boot-time hash cost measured in stage 1 (15.5, 18) |
| **N8** Root-signed rotation manifests replayable | Accepted: monotonic key version in the double-buffered key page, rotations not higher refused; boards without the SLH-DSA verifier accept no network rotation (15.5) |
| SLH-DSA buffer note | Accepted: 7,856 B signature makes bootloader RAM the limit; stage 1 measures it (15.5; plan stage 1) |
| **L-a** Launch identity test wording | Accepted (plan stage 0 and section 6) |

Re-review of revision 11 (`f0d247a`) and the plan (`8c570be`): N2, N4,
N5, N6, N8, the SLH-DSA note and L-a resolved. Revision 12 changes:

| Finding | Response |
|---|---|
| **P1** Application-writable window mark lets a compromised application run a tampered image | Accepted: Q11 rewritten neutrally as options A and B, with B's cost (bypasses signed OTA and 10.7's claim) next to its in-flight benefit and the mitigations (bootloader-only mark: U5 secure backup register or a bootloader-owned page through a reset handshake; keys kept hidden on a mismatch; a limit on boots per mark); the option-byte deferral is part of the same choice; 10.7 claim qualified (15.5, 18, 10.7) |
| **P2** Malformed size or varint drops the frame; relays without the declaration may re-encode; "intact" overstated | Accepted: critical frames with a good CRC but malformed structure are delivered with the new `malformed` verdict; routers and relays forward types they cannot classify byte for byte (no per-side compression or size change), so the form survives incomplete schemas; "intact" defined as no payload byte taken as a tag (14.3, 14.7) |
| **P3** G4 lock row too optimistic | Accepted: stated pessimistically (all option bytes programmable through `OPTKEYR` at RDP 0/1; the securable area hides memory only) until stage 1 confirms (15.5) |
| **L-1** Trigger condition per sender only; budget can be pre-spent | Accepted: per (sender, type); the up-to-60 s delay stated, frames still delivered (14.3) |
| **L-2** Full nonce cache refused retries | Accepted: oldest nonce of the same incarnation evicted; nothing commits without the receipt (10.7) |
| **L-3** Paragraph broke the 14.6 table | Accepted: moved below the table |

Re-review of revision 12 (`a526004`): ready for Rylan's final go with Q11
as the one decision, after three text edits (revision 13):

| Finding | Response |
|---|---|
| **R1** "Byte for byte" overstated relay behaviour | Reworded: opaque payload region, hop header as today; unreadable endpoints cannot be routed (14.3) |
| **R2** Costs of Q11 option B's mitigations | Stated: fill-start reset and flash write; hidden keys mean `unproven`, refused commands, no Launch (15.5, 18) |
| **L-3** Blank line in the 14.6 table | Removed |

Rylan's decision (msg552) and final go:

| Item | Response |
|---|---|
| **Q11 = A** | Applied: fall back as on the ground, no window exception, option-byte re-apply never deferred; option B recorded as rejected; 10.7's claim unqualified (10.7, 15.5, 18) |
| **S-STOP** (msg556): forged plaintext FLIGHT_STATE = aborted frames stop all station ABORT repeats today | Added (14.6, 17): board status frames used to stop repeats are declared `critical`; only verdict `ok` may stop repeats, any other verdict alarms and stops nothing; only `critical_ack` clears "owed". Risk accepted by Rylan until the MAC lands, no interim GS change. Plan: stage 10 with a fail-first test; the GS change is an ABORT item and needs its own yes |
| **Q11 rationale, OTA window** (msg553) | Rationale recorded; the earlier text only kept update steps out of the critical window, so "no OTA from fill start to Reset" is now a rule enforced by the board updater and the station (15.5, 17, 18) |
