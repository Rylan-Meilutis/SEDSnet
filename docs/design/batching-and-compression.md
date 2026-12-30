# Batching and compression (design, phases 1 and 2)

Status: phase 2 is implemented behind features (`batch-delta`, `batch-zstd`,
`zstd-workspace`, `honest-codec-caps`): the router batches by itself, per side,
and zstd runs on embedded targets from SEDSnet's own allocator. Nothing changes
while these features are off. No board or station change is part of this work;
section 15 lists what each board needs. The decisions (2026-12-26) are in
section 13.

Node names follow an example deployment: N0 is a host base station, N1 a
speed-critical controller, N2 to N4 small CAN-only boards, N5 a radio relay,
N6 a large sensor node, N7 a backup station and "hub" a bus hub. H7 means
STM32H7-class boards.

The request was:

1. enable compression on the boards that have the flash for it;
2. batch the wire format, so several queued items leave as one message;
3. send items of the same type with only the differences in their headers
   and payloads;
4. two layers: same-type items merge into a multi-payload group, groups merge
   into one frame, and that frame is dispatched;
5. store queued items more compactly.

Short answer, from the measurements below:

- Per-frame payload compression (item 1 alone) saves nothing on today's
  telemetry. Payloads are 1 to 24 bytes, and zstd needs about 64 bytes before
  it wins. Enabling `payload_compress_threshold` on boards would cost RAM,
  flash and CPU for 0 % gain.
- The inner layer (items 2 to 4: grouping by stream plus header and payload
  deltas) is where the gain is. On a 160 B radio frame it carries 5.9 to 7.8
  items instead of 1. Bytes per item drop 8 to 27 % against today's downlink
  (header templates), or 21 to 27 % with the node table the radio links use.
  They drop 12 to 20 % against today's compact bundles.
- The outer codec pays only on batched bodies, as expected. The
  lz-lite codec (LZ4 class, in this branch) adds 1-5 % at 8 items, 3-9 % at
  16 and 10-17 % at 64. It needs no decoder memory, 512 B of encoder stack and about 1-2 KB of
  flash. zstd starts to win only at about 32 items (a body of about 600 B).
  On 160 B radio frames it never wins, and it costs 19 KB (encode) plus 31 KB
  (decode) of RAM and 25 KB or more of flash. Keep zstd for big nodes (N0,
  N6, H7) on links without a small frame cap.
- Capability advertising is fixed behind `honest-codec-caps`, which the
  `embedded` feature enables (since 11.1.0). Hosted builds still advertise
  zstd payload decoding. Embedded builds advertise it only after
  `set_zstd_decode_capable(true)` (or `init_zstd_workspace` with a decoder). The new decode bits are
  `LINK_CAPABILITY_BATCH_DELTA`, `_BATCH_LZ` and `_BATCH_ZSTD`.

## 1. Inventory: what exists and what is reused

| Existing piece | What it does | Used by today | Reused here |
|---|---|---|---|
| Canonical frame (SEDSnet 10) | Static header first (flags, type, source, epoch, endpoints, contract), then per-packet fields (ts, size, nonce, reliable header, 4 B origin), payload, CRC32 | every node | the batch rebuilds canonical frames byte for byte, so packet IDs, origins and hop headers do not change |
| Header templates (`FULL`/`COMPACT`, `0x60`/`0x70`) | per-side dictionary: the static header becomes a template id; ts is a delta to a base; FULL every 9th frame | CAN on every board (`ipv6_like`, 4-32 templates); N5 radio side (`ipv6_like`, 192 B frames) | not reused. A batch is stateless (no dictionary to lose). It replaces templates on links that batch. |
| `compact-bundle` (`wire_bundle`, `0x62/63/66/67`) | several canonical frames in one side frame; each record elides header fields equal to the *previous record*; ts/nonce/origin deltas; node table (1 B source); optional per-record CRC | N0 uplink radio writer (`comms.rs`, 160 B, 12 frames); the router receives bundles on any side | **reused**: a batch group's first frame is written as a bundle record (`write_fields`/`read_fields`), and the node table and frame checks are the same |
| `wire_bundle::frame_priority`, `transport_priority`, urgent band (`set_type_scheduling_class`) | 255 = acks, discovery, urgent types; 254 = network control; ≤253 data | N0 writer keeps urgent frames, commands and receipts out of bundles | **reused** for the bypass policy (§6) |
| Payload compression (`size.rs` `compress_if_beneficial`, zstd level 1) | per-frame payload compressed when smaller; flag `0x01` plus logical size | nobody: every board and the N0 set `payload_compress_threshold = SIZE_MAX` (N3 telemetry.c:1128, N4 :707, N5 :1096, N1 :867, hub :1118, N6 :831, N2 :1426; N0 startup_config.rs:16) | kept unchanged. Measured gain on telemetry: 0 % |
| `pack.rs` `payload_encoding_for_side` (relay re-encode) and `payload_codec::Ledger` | a relay decompresses for sides whose peers lack the capability, and compresses only when every live peer advertises it | active, but useless while the capability bit always reads true | **reused**: with honest bits, the ledger now protects RAM-limited boards from zstd frames |
| Discovery `LinkCapabilities.flags` | per-side bits in DiscoveryLinkCapabilities / Address | every node | three new decode bits; `PAYLOAD_COMPRESSION` becomes honest |
| `compact-packet-store` (+ `compact-packet-compression`) | queue payloads parked in a private arena with handles; optional per-chunk zstd with static workspaces (`BoundedPacketCodec`) | every board turns the store on; none turns compression on | the store is the natural home for compact queue items (§8); `BoundedPacketCodec` shows how zstd contexts can be static (no malloc) if zstd is ever used on a board |
| `latest-value-egress` | replaces a queued sample with a newer one of the same stream | N5 (RFD telemetry) | it runs before the batch writer, so they compose |
| FEC (`fec`, `0x68/69`) | repair frames over emitted side frames | radio | a batch is one side frame, so FEC protects it unchanged |
| `zstd_lean` | stubs zstd parts SEDSnet never uses | N6, H7 | n/a |

So item 3 already exists in part: compact bundles elide headers against the
previous record. They lose most of that on interleaved streams (IMU, baro,
IMU...), and they always send payloads whole. The new work is grouping by
stream, per-item deltas (header and payload), the outer codec, honest
negotiation and the policy.

## 2. Measurements

Everything here comes from `src/tests/batch_delta_report.rs`.

```text
cargo test --release --lib --features batch-zstd batch_delta_report -- --ignored --nocapture
```

The Cortex-M4 counts come from `tools/mcu-icount-batch/count.sh`. The
streams are synthetic and shaped like board telemetry, with no recorded or
motor data: ADC- and IMU-count-quantised floats with a few counts of noise,
1 ms scheduling jitter on a third of samples, and one origin counter per
source across all its types. The reliable stream carries hop sequence numbers.

- **N1 flight mix**: IMU 100 Hz f32×6, baro 50 Hz f32×3, GPS 10 Hz f32×3
  (reliable). 160 items/s, 19.5 B payload/item.
- **Pad mix**: N1 IMU and baro; N2 two PTs at 100 Hz plus 8 valve bytes at
  10 Hz; N6 load cell 100 Hz f32×2; N4 battery 10 Hz. 470 items/s, 10.1 B
  payload/item. Run with and without the node table.
- **Slow single stream**: N4 battery 10 Hz f32×2.

"Today: header templates" models the N5 downlink as configured
(`ipv6_like`). It sends FULL first and every 9th frame, COMPACT otherwise, and
reliable frames canonical. "Today: compact bundle" is what the N0 uplink
writer produces.

### 2.1 Bytes on the wire per item, by batch size (N1 flight mix)

| method | n=1 | n=2 | n=4 | n=8 | n=16 | n=32 | n=64 |
|---|---|---|---|---|---|---|---|
| canonical frames | 44.8 | 44.8 | 44.8 | 44.8 | 44.8 | 44.8 | 44.8 |
| canonical + per-frame zstd payloads (request item 1) | 44.8 | 44.8 | 44.8 | 44.8 | 44.8 | 44.8 | 44.8 |
| today: header templates (downlink) | 34.7 | – | – | – | – | – | – |
| today: compact bundle | 44.8 | 38.0 | 32.7 | 29.8 | 28.5 | 27.8 | 27.4 |
| **inner only (delta batch)** | 44.8 | 38.3 | 29.2 | 23.5 | 20.6 | 18.6 | 17.6 |
| inner + outer lz-lite | 44.8 | 37.9 | 28.7 | 22.4 | 18.7 | 16.1 | 14.6 |
| inner + outer zstd | 44.8 | 38.3 | 29.2 | 23.5 | 20.6 | 16.9 | 14.2 |

At n=16 the payload is 43 % of the bytes with canonical frames and 56 % with
templates. It is 68 % with bundles, 95 % with the inner layer and 104 % with
lz-lite (smaller than the raw payloads).

Pad mix (no node table): inner 27.2 / 21.2 / 16.0 / 13.2 / 11.6 B at
n = 4 / 8 / 16 / 32 / 64. That compares with templates 24.6, bundle
26.9 / 24.9 / 23.8 / 23.3 / 23.1 and canonical 35.1. lz-lite: 27.0 / 20.9 /
15.5 / 12.3 / 10.4. zstd: equal to inner up to n=32, 10.9 at n=64.

Slow single stream: inner 15.2 / 11.4 / 9.5 at n = 4 / 8 / 16, against
templates 22.1 and canonical 32.0.

### 2.2 By flush interval (one batch per interval; average items per batch in brackets)

| scenario | method | 10 ms | 20 ms | 50 ms | 100 ms |
|---|---|---|---|---|---|
| N1 mix | templates (today) | 34.7 | 34.7 | 34.7 | 34.7 |
| N1 mix | inner | 41.0 (1.6) | 32.1 (3.2) | 23.5 (8) | 20.6 (16) |
| N1 mix | inner + lz-lite | 40.8 | 31.7 | 22.5 | 18.7 |
| Pad mix + node table | templates (today) | 24.6 | 24.6 | 24.6 | 24.6 |
| Pad mix + node table | bundle (today, uplink) | 23.8 (4.7) | 21.9 (9.4) | 20.8 (23.5) | 20.4 (47) |
| Pad mix + node table | inner | 25.0 | 18.4 | 13.5 | 11.8 |
| Pad mix + node table | inner + lz-lite | 24.9 | 18.3 | 12.9 | 10.8 |
| Pad mix + node table | inner + zstd | 25.0 | 18.4 | 13.4 | 11.7 |

A 10 ms flush is about break-even with templates. From 20 ms the inner layer
wins clearly: 7-25 % at 20 ms, 30-45 % at 50 ms.

### 2.3 Radio frames capped at 160 B (greedy fill: bytes per item, items per frame)

| method | N1 mix | Pad mix | Pad mix + node table | Slow stream |
|---|---|---|---|---|
| canonical | 44.8 / 1 | 35.1 / 1 | 35.1 / 1 | 32.0 / 1 |
| templates (today, downlink) | 34.7 / 1 | 24.6 / 1 | 24.6 / 1 | 22.1 / 1 |
| compact bundle (today, uplink) | 31.8 / 4.7 | 25.7 / 5.7 | 22.7 / 6.6 | 15.3 / 10 |
| **inner** | 25.3 / 5.9 | 22.6 / 6.7 | 19.5 / 7.8 | 9.2 / 16.7 |
| inner + lz-lite | 24.3 / 6.2 | 22.1 / 6.9 | 19.3 / 7.9 | 8.4 / 16.7 |
| inner + zstd | 25.3 / 5.9 | 22.6 / 6.7 | 19.5 / 7.8 | 9.2 / 16.7 |

The slow stream's 16.7 items per frame would mean 1.7 s of delay. The delay
budget (§6), not the frame cap, must end a batch.

### 2.4 Where outer compression starts to pay, against its cost

| codec | starts to pay | gain over inner | encoder RAM | decoder RAM | flash (M4, opt-z, LTO) | extra M4 instructions/item (enc / dec) |
|---|---|---|---|---|---|---|
| lz-lite (this branch) | n ≈ 4 (≤ 2 %) | 3-9 % at n=16, 10-17 % at n=64 | 512 B stack, no heap | none beyond the body (≤ 4 KB cap; ~250-360 B for a 160 B frame) | included in the 7.2 KB of batch code (§10); the codec alone is ~1-2 KB | +1.1-1.7k / +0.2-0.5k |
| zstd level 1 | n ≈ 32 (body ≈ 600 B) | 0 % below n=32 (N1 mix: 9 % at 32); 6-19 % at n=64 | ~18.9 KiB workspace (N2 measurement) | 31,288 B DCtx from the C heap (N2 measurement) | decoder ~25.5 KB (measured here); compressor ~26 KB with zstd C LTO (N2), ~190 KB without | +4.9-5.8k / ±0 (it rarely engaged at n=16) |
| LZ4 (reference, not built here) | like lz-lite | like lz-lite (byte-oriented LZ77) | 16 KB hash table by default, 1-4 KB at `LZ4_MEMORY_USAGE` 10-12 | none | ~1 KB decoder, ~2-3 KB encoder | like lz-lite |
| heatshrink-class (reference, not built here) | n ≈ 4 | slightly better than LZ4 on tiny inputs (bit-level tokens), but slower | 2^(W+1) B plus index (≈ 0.5-1 KB at W=8) | 2^W B window (256 B at W=8) | ~1-2 KB | about 2-3× lz-lite (bit I/O) |

zstd loses on small batches because of its frame overhead: a 4 B magic, the
frame header and a 3 B block header, about 9 B in all. Magicless frames
would save 4 B; that needs the experimental API. The lz-lite format has no
header at all. Its bit-level cousins (heatshrink) are not worth their speed
cost at these sizes. LZ4 proper would match lz-lite, but it is an external
dependency with a 16 KB default table. lz-lite is 160 lines in-tree, fuzzed,
with a 256-entry table.

### 2.5 CPU

Cortex-M4 instructions per item, counted under QEMU `mps2-an386` with the
firmware profile (opt-level z, fat LTO). The run packs and unpacks 8 batches
of 16 frames each; the N1-mix and pad-mix values are shown. "Unpack" includes
rebuilding and CRC-ing every canonical frame:

| path | pack | unpack |
|---|---|---|
| compact bundle (today) | 4,352 / 4,269 | 3,193 / 3,239 |
| delta batch, inner | 7,677 / 7,849 | 4,343 / 3,741 |
| delta batch + lz-lite | 9,338 / 8,982 | 4,811 / 3,954 |
| delta batch + zstd | 13,492 / 12,732 | 4,399 / 3,739 |

At 170 MHz (STM32G4) and about 1.3 cycles per instruction, the inner pack
costs about 60 µs per item. A radio-relay board batching 250 radio items/s spends
about 1.5 % of its CPU on it. A N2 batching its own 210 items/s on CAN would
spend 1.3 %. Unpacking is about as cheap as a bundle, because the validation
pass skips the frame rebuild. The prototype is not tuned: `try_push` re-parses each group's
latest frame and CRC-checks every incoming frame. Boards use a bitwise CRC32,
about 80 instructions per byte, so a router-admitted frame should skip that
check (§11). About 2× less is expected after tuning.

Host (Ryzen 9 7900X, release): bundle 100-150 ns/item each way; inner
encode 150-320 ns and decode 90-180 ns; lz-lite +20-140 ns encode and
+0-40 ns decode; zstd +100-650 ns encode.

### 2.6 RAM

- Writer (prototype): 0.85-2.1 KB of heap at n=16, measured with
  `BatchWriter::heap_bytes`. It keeps three copies of frame state per group.
  An integrated writer encodes straight into the outgoing frame buffer
  (≤ the side's MTU, 160-192 B). It keeps per stream only the previous
  frame's fields (≈ 40-60 B), so about 0.5 KB for 8 live streams.
- Reader: the body, at most 4 KB (`MAX_BATCH_RAW`). It is the frame itself
  without an outer codec, and ~250-360 B for a 160 B lz-lite frame. Add one
  canonical frame of scratch and one previous payload per group, transient.
  The router frees it before handing the frames on.
- zstd: see §2.4. That is the RAM fact that rules zstd out on every G4 board.

## 3. Wire format: the delta batch (`0x6A`)

A new side-transport kind in the reserved range. A canonical flags byte never
has both `0x60` bits set, so the first byte identifies it, as with bundles.
Frames come out byte-identical to the canonical frames that went in.

```text
batch  = 0x6A | bflags | [table check u16 LE, bflags 0x01]
         | [ULEB128(body length), when a codec is set] | body or codec(body)
         | CRC32-LE(all prior bytes)
bflags = 0x01 node table | 0x02 per-group check (no codec only)
         | 0x0C codec: 0x00 none, 0x04 lz-lite, 0x08 zstd
body   = ULEB128(base ts) | group+                       (the "group of groups")
group  = ULEB128(items - 1) | ULEB128(head length) | head | item*
         | [CRC32-LE over the group's canonical frame CRCs, bflags 0x02]
head   = compact-bundle record of the group's first frame, relative to the
         previous group's head (first head: relative to nothing, ts = base)
item   = dflags | [canonical flags, D_FLAGS] | [zigzag ts delta, unless D_TS_STEP]
         | [logical size, compressed payload] | [zigzag nonce delta, nonce flag]
         | [reliable header, unless D_REL_NEXT] | [origin, see dflags]
         | payload part
dflags = 0x01 D_TS_STEP      ts = previous ts + previous item's step (regular sampling: 0 B)
       | 0x02 D_ORIGIN_NEXT  origin seq = previous + 1 (0 B)
       | 0x40 D_ORIGIN_DELTA same origin epoch: zigzag(seq - previous - 1), 1 B
                             (one origin counter per router across all types, so a
                             stream's sequences skip the other streams')
       | (neither)           origin as canonical (epoch u16, seq u16)
       | 0x04 D_REL_NEXT     reliable header = previous with seq + 1 (0 B)
       | 0x80 D_FLAGS        the item's per-packet flag bits (nonce, compression,
                             reliable header) differ from the previous item's
       | 0x30 payload        0x00 raw: ULEB128 length | bytes
                             0x10 same as the previous payload (0 B)
                             0x20 XOR: bitmap of changed bytes (ceil(len/8) B)
                                  | XOR of each changed byte
```

Grouping rules (writer):

- A *stream* is (static flag bits, type, source, epoch, endpoint set,
  contract, origin presence). Per-packet flag bits never split a stream, so
  a nonce on one sample cannot reorder it.
- A stream's frames keep their push order. A group goes where its stream
  first appeared, so streams can come out reordered relative to each other,
  but only inside one batch.
- Hop sequences are per (side, type). A frame with a reliable header joins
  its stream's group only if no other group took a reliable frame of the
  same type since. Otherwise it opens a new group. The receiver therefore
  sees every type's sequence numbers in order
  (`hop_sequences_of_one_type_stay_in_order_across_sources`).
- XOR is chosen per item only when it is smaller than raw. A dynamic
  payload whose length changes goes raw.
- Limits: 64 items (`MAX_BATCH_ITEMS`, as for bundles); 4 KB body
  (`MAX_BATCH_RAW`), which bounds the decoder's allocation for every codec;
  the byte budget is set per writer.

Possible later refinements, not in the prototype:

- Schema-aware deltas. The schema knows element types, so integer elements
  could use zigzag deltas instead of XOR.
- A writer that picks the smaller of bundle and batch when every group has
  one item. A group costs 2 B more than a bundle record, which explains the
  10 ms pad-mix row.
- Outside the SDK: sending raw sensor counts (int16) instead of scaled f32
  would halve most payloads. That is a schema decision for the team, not an
  SDK feature.

## 4. Where compression applies

| layer | what | who may use it |
|---|---|---|
| inner: grouping + header deltas + payload SAME/XOR | arithmetic only; no tables; 7.2 KB flash including lz-lite | every MCU that sends on a batching link |
| outer lz-lite | LZ77 over the body after the inner layer | every MCU (decoder needs no memory; encoder 512 B of stack) |
| outer zstd | zstd level 1 over the body | only nodes with zstd RAM and flash (N0, N6, H7). Only on links whose frames reach ~600 B (no 160 B radio cap): e.g. N6 or hub Ethernet to the N0, or N0 to UI. |
| per-frame payload zstd (existing) | single payload | large payloads only: strings and blobs over ~64 B. Leave it off on boards; the N0 may keep it on for its own links. |

The outer codec is used only when the encoded body is smaller (decided at
`finish`). Codec choice per side = the best codec that (a) the sender's
policy allows, (b) the sender's build can encode, and (c) every live
hop-local peer on the side can decode (§5).

## 5. Capability negotiation (honest, per link)

- **Decode bits are advertised; encode ability is local.** A sender needs
  to know what its receivers can decode; whether it encodes is its own
  configuration. Advertising encode bits would add nothing a receiver acts on.
- Bits (DiscoveryLinkCapabilities `flags`):
  - `PAYLOAD_COMPRESSION` (`0x40`) decodes zstd payloads. With
    `honest-codec-caps` it is set only when `zstd_decode_capable()` is true:
    the default on `std` builds, false on embedded until the firmware calls
    `routing_config::set_zstd_decode_capable(true)`, after sizing its C heap
    for a 31 KB DCtx.
  - `BATCH_DELTA` (`0x200`) decodes `0x6A` without a codec.
  - `BATCH_LZ` (`0x400`) decodes the lz-lite body.
  - `BATCH_ZSTD` (`0x800`) decodes the zstd body: `batch-zstd` build and
    `zstd_decode_capable()`.
- The existing `payload_codec::Ledger` already gates payload compression on
  every live peer's bit. With honest bits it stops relays from sending zstd
  payloads to boards that cannot open them. `pack.rs`
  `payload_encoding_for_side` decompresses for such sides.
- Batches are stateless, so unlike templates they are safe on shared
  buses. The rule: batch on a side only while every live hop-local peer
  advertises `BATCH_DELTA`. Pick the codec from the intersection of the
  peers' bits. A peer appearing without the bit stops batching on that side
  at once (the next frame goes canonical).
- The whole stack updates together, so there is no legacy fallback.
  Honesty is about RAM, not versions.

The phase-1 fix is in `RouterSideOptions::link_capabilities`
(src/routing_config.rs). With the feature off it advertises exactly what it
did before.

## 6. Batching policy

The phase-1 proposal follows. Section 14 is what phase 2 built: router-wide
runtime values instead of per-side options, priority 128 as the bypass line
(so commands of schema priority 200 never wait), no flush behind a bypass
frame (the waiting batch keeps its delay, and the bypass frame goes first),
and no turn trigger yet. After review, reliable types (ordered and
unordered), `Error`-class and urgent types never wait either, and a due
batch leaves after the frames already queued. (11.1.0 removed every rule by
type name: only declarations count, see the list below.)

Per side (`SideOptions`, phase 2): `max_delay_ms`, `max_bytes` (the side's
MTU, 160 B on radio), `max_items` (≤ 64), `codec`.

Flush triggers, whichever comes first:

1. the next item would exceed `max_bytes` or `max_items`;
2. the oldest pending item has waited `max_delay_ms`;
3. on a turn-based link (radio turns), the turn: whatever is waiting
   leaves then, so a turn never goes unused while data waits. A free-running
   link (CAN) waits up to `max_delay_ms` unless the queue passes its
   high-water mark;
4. a bypass frame arrives (below).

Never batched, never delayed. These frames are sent standalone, ahead of
any pending batch, which is then flushed behind them:

- the urgent band (application `set_type_scheduling_class(ty, <0)`:
  the application's safety-critical types), operator commands and their receipts. The N0 writer's existing
  rules (`radio_bundle_class`) carry over;
- reliable-delivery control: `ReliableAck`, `ReliablePartialAck`,
  `ReliablePacketRequest`;
- discovery and time sync. Batching delay would corrupt time sync RTT
  samples, and discovery must decode with no state;
- sealed (E2E) frames, side-wrapped frames, and frames larger than
  `max_bytes / 2`.

Transport priority 255 is the bypass line. Network control at 254 may ride
in a batch that is leaving anyway, but never waits for one.

Delay budget: items carry their own timestamps, so plots stay exact;
batching adds only arrival latency, at most `max_delay_ms`. Suggested start
for the radio downlink: 50 ms (8 items per N1-mix batch, −32 % vs templates).
20 ms is the conservative choice (3 items, −7 %).

## 7. Reliable delivery, acks, dedupe, ordering, relays

Phase 2 note: reliable types never join a router batch (section 14), so the
per-item acks and retransmission below apply to batches built by other
writers; the router's own batches carry best-effort data only.

- **Transparent container.** The receiver rebuilds canonical frames byte for
  byte, with the same packet ID, origin and hop reliable header. Every frame
  then goes through normal ingress one by one (`rx_delta_batch` is
  `rx_compact_bundle`'s twin). Dedupe (origin anti-replay window),
  end-to-end receipts and routing need no change. Test:
  `router_receives_every_frame_of_a_batch` delivers 8 frames, then
  suppresses the same frames when they arrive again in lz-lite and zstd
  batches.
- **Per-item acks.** A batch carries no ack of its own. Each reliable item
  is acked by the receiver as today (one `ReliableAck` per sequence; partial
  acks and packet requests unchanged). Acks are bypass frames on the way
  back. They may join a batch that is leaving anyway, but never wait for one.
- **Partial loss.** One CRC covers the batch, so a damaged batch delivers
  nothing (fuzz test). Reliable items are recovered by hop retransmission;
  best-effort items are lost. That is the same loss unit as a bundle and a
  bigger one than a template frame. The 160 B cap and the delay budget
  bound it. With `BATCH_GROUP_CRC` (no codec), a damaged batch still
  delivers every group before the first damaged one whose rebuilt frames
  match the group check. Test: `group_checks_deliver_intact_groups_of_a_damaged_batch`.
  FEC protects the batch as one frame.
- **Ordering.** Each stream keeps its order. Each type's hop sequences stay
  in order (§3). Different streams can be reordered only within one batch.
  SEDSnet guarantees no order across types today: priorities already
  reorder them.
- **Relays split and merge.** A batch is hop-local. A relay (e.g. N5)
  unpacks it into canonical frames, routes them, and re-batches per outgoing
  side under that side's caps and policy. It may merge items from several
  incoming batches, or split them across sides. Retransmission buffers keep
  canonical frames, so a retransmit can travel in any later batch.
- **Retransmits** are ordinary frames and may be batched. A retransmit of
  a command or receipt is a bypass frame.

## 8. Queue storage in compact form (request item 5)

Today each queued item is a full canonical frame (35-45 B for 10-20 B of
payload) plus a queue slot. Proposal, phase 4, on top of `compact-packet-store`:

- **Stream table + slim items.** Store each stream's static header once (a
  stream table, refcounted). A queued item holds only its per-packet fields
  (ts delta to the stream base, nonce, reliable header, origin delta) and
  its payload. That is the batch item encoding *without* XOR, so items stay
  independent. Removing, coalescing (`latest-value-egress`), priority
  eviction and retransmit never break a delta chain. A slim item is about
  6-8 B plus payload, against 25-30 B plus payload today. N5's 16 KB TX
  queue would hold about 2-2.5× more items, or the same items in 40-50 %
  less RAM.
- The canonical frame is rebuilt on dequeue (the same code as batch
  decode). The packet ID is cached in the item, so dedupe and receipts never
  need the rebuild.
- XOR payloads inside the queue are **not** recommended: one removal would
  force re-encoding its successor, a hidden cost under memory pressure.

## 9. Per-board plan

Phase-1 table; section 15 has the phase 2 table (batching and zstd per board).

Flash free in the newest local builds, as text+data against the app slot
in the linker script; refresh these numbers before enabling anything. RAM
is mostly static pools, so the column gives the pools that SEDSnet
allocations come from.

| board | MCU | flash free | SEDSnet RAM pools | link role | phase 2 recommendation |
|---|---|---|---|---|---|
| N1 | STM32H523 (M33) | 14.3 KB (12-18 build); ~2.5 KB per today's review, so use the lower | 48 KB static + 92 KB tx pool | CAN only (telemetry reaches the N0 via N5) | **No batching code on N1** (speed first: no extra per-item work, no flash). Honest caps only (embedded default: not zstd-capable; ~0 B). |
| N5 | STM32G491 | 5.2 KB (12-19 build) | 64 KB tx pool + 19 KB emergency | **radio downlink batcher**; N0 uplink receiver (bundles) | inner + lz-lite encoder on the radio side (7.2 KB flash with the decoder, a little less encode-only; ~0.5-2 KB RAM). Needs ~2 KB more flash first: drop the zstd compressor as N2 does (3c6a00b), or similar. Replaces radio templates. |
| base-station backend | host | n/a | n/a | decodes everything; uplink writer | decode `0x6A` (automatic through the router); keep uplink bundles; zstd stays capable. |
| N2 | STM32G491 | 1.6 KB now, ~28 KB after 3c6a00b | 40 KB tx pool + 16 KB emergency | CAN only | honest caps now; batching only if CAN load ever matters (it does not today). |
| N3 | STM32G491 | 6.2 KB | 83 KB tx pool | CAN only | honest caps only. |
| N4 | STM32G491 | ~54 KB (12-09 build) | 64 KB tx pool | CAN only | honest caps only. |
| Hub | STM32G491 | 32.4 KB | 64 KB tx pool + 16 KB emergency | bus hub | candidate for inner + lz-lite toward the N0 if its uplink is bandwidth-limited; else honest caps. |
| N6 | STM32U585 | ~945 KB | 196 KB tx pool (768 KB RAM) | pad, to the N0 | inner + lz-lite; zstd (decoder 25 KB flash, 31 KB RAM; compressor 26+ KB) only if its link carries ≥ 32-item batches and a measurement there shows > 10 % over lz-lite. |
| H7 boards | STM32H735 | ~230 KB internal | large (incl. external RAM) | depends on role | same as N6. |
| Thermocouple prototype | small | not measured | not measured | CAN | honest caps only. |

The N1 rule (speed first) is met. N1 gets no new per-item work, and honest
caps cost a few instructions once per discovery announcement.

Request item 1 ("enable compression on the boards that have the flash") then
reads: enable **lz-lite on batches** where a board batches (N5, hub, N6),
and zstd only on N6, H7 and N0 links with large batches. Per-frame payload
zstd stays off on boards because it gains nothing on their payloads.

## 10. Phase 1 contents (this branch)

- `src/wire_bundle/batch.rs`: `BatchWriter`, `pack_batch`, `unpack_batch`,
  `unpack_batch_frames`, `BatchOptions`, `OuterCodec`, `heap_bytes`.
- `src/wire_bundle/lz_lite.rs`: codec, with round-trip and malformed-input
  tests.
- Router RX: `0x6A` frames are unpacked into canonical frames on any side
  (`rx_delta_batch`, feature-gated).
- `honest-codec-caps`: `set_zstd_decode_capable` / `zstd_decode_capable`,
  honest `PAYLOAD_COMPRESSION`; `batch-delta` adds `BATCH_DELTA | BATCH_LZ`,
  and `batch-zstd` adds `BATCH_ZSTD`.
- Tests (`src/tests/batch_delta.rs`): every prefix under every option;
  stream order; reliable sequences and acks; hop-sequence order across
  sources; budgets and item limits; rejection of side frames; damage with
  and without group checks; fuzzing (no panics, nothing invented); honest
  bits; router ingress and dedupe.
- Benchmarks: `src/tests/batch_delta_report.rs` (ignored test) and
  `tools/mcu-icount-batch` (QEMU Cortex-M4 instruction counts and flash).
  Batch code costs 7,176 B of flash on Cortex-M4 (opt-level z, fat LTO):
  39,896 → 47,072 B text over a bundle-only image. The zstd variant adds
  225 KB, because that image links zstd's whole compressor without C LTO.
- Off by default. With the features off, nothing compiles differently
  except the three new capability constants.

## 11. Risks

| risk | mitigation |
|---|---|
| Loss amplification: one lost frame loses N items | 160 B cap; delay budget; group checks; FEC; reliable items retransmit |
| Added latency | bounded by `max_delay_ms`; bypass for urgent, control, acks and time sync; turn-based flush |
| CPU on G4 (bitwise CRC32 at ~80 instructions/byte) | integrated writer takes router-admitted frames without re-checking CRC; cache per-group stream keys; batch only on N5, not N1 |
| A decoder bug delivering wrong frames | rebuilt frames must pass normal ingress (CRC rebuilt, schema checks); fuzz test asserts nothing is invented; per-group checks; prototype stays behind features until sim and radio tests pass |
| Decoder DoS (bombs) | body ≤ 4 KB before any codec; ≤ 64 items; lz-lite bounded to the declared length; zstd output buffer fixed |
| zstd malloc spikes on embedded | zstd outer only on capable nodes; static workspaces (as `BoundedPacketCodec`) if ever used on an MCU |
| Interplay with templates on the same side | a batching side sends batches or canonical frames, never templates (as bundles do today) |
| N0 radio code assumes bundles (`sdk_wire_frames`, per-record transmit stamps, `radio_bundle_class`) | phase 3 teaches it `is_batch` / `unpack_batch_frames`; same structure |
| Cross-type reordering surprises an application | documented; bounded to one batch; per-type order kept |
| `honest_capability_bits` test toggles a process-wide flag | runs only with the feature on; phase 2 should make the flag per router if parallel tests ever race on it |
| The batch tests register their own types in the process-wide schema; under plain `cargo test` (one process) a schema-size-sensitive test, `finite_192_byte_shared_medium_completes_missing_catalog_without_known_reply`, failed once after them. It passes alone and under nextest, `build.py test`'s runner (one process per test) | as for the other tests that register types: keep using nextest; phase 2 can wrap the batch tests in `CommonSchemaOnly` |

## 12. Migration and test plan

1. **Phase 2 (SDK)**:
   - router TX integration: a per-side writer on `SideOptions::with_delta_batch(policy)`, with negotiation from peer bits, the bypass rules, and flush on budget, delay and link pull;
   - writer tuning (unchecked parse, cached keys, direct-to-buffer);
   - C API: `seds_router_set_side_delta_batch`, `seds_set_zstd_decode_capable`, `seds_delta_batch_pack/unpack` like the bundle C API;
   - Python bindings; wiki updates (Technical-Wire-Format kind table, Usage pages, binding parity);
   - tests: the full suite (`python3 build.py test --all --full`), the C system test with batching on a side, the MCU instruction budget in `count.sh`.
2. **Phase 3 (stack)**: base-station backend learns batches in its radio paths. N5
   enables inner + lz-lite on the radio side after its flash headroom.
   Boards call nothing; honest caps default to "no zstd". Validate in
   FirmwareSimulator:
   - radio loss models: i.i.d. 1/5/20 %, bursts, 160 B collision truncation;
   - check: reliable delivery is complete, urgent and command latency is unchanged (bypass), dedupe is exact, the telemetry rate at the N0 is up by the measured factor, time sync is unaffected;
   - run the N0 host application's tests, then a bench radio test before any flight hardware.
3. **Phase 4**: compact queue storage (§8), measured with the existing
   memory-pressure tests and the N5 queue budget.

## 13. Decisions (2026-12-26)

1. **Outer codec: lz-lite.** zstd is kept, for batches of 32 items or more
   where both ends can (section 15).
2. **Delay budget: 50 ms.** Urgent frames, commands, acks and time sync never wait.
3. **Scope: every board and every link at once, owned by SEDSnet.** The
   router decides per link from the capability bits and runtime values;
   boards only set values (section 14). Not per-board code.
4. **Phase 4, compact queue storage: approved**, after phase 2 (section 16).
5. **zstd stays, on every board it can run on.** The next boards (STM32U5,
   STM32H7) have the RAM and flash; the current boards are the dry run.
   Contexts come from SEDSnet's allocator, sized per board, and the bits
   say only what a node can do (section 15).
6. **Radio frame cap: 160 B** unless the data says otherwise. It does not:
   at 50 ms the N1 mix fills about 8 items per 160 B batch, so a larger cap
   would mostly enlarge loss bursts.

The earlier open questions (N5 flash, replacing radio templates, raw sensor
counts) are answered by these: a side whose peers decode batches sends
batches (templates remain for frames that leave alone), and flash is listed
per board in section 15.

## 14. Phase 2: the router batches by itself

Batching is a SEDSnet feature, not board code. It works like payload
compression: the router decides per link from the negotiated capability bits
and a few runtime values, and a board only builds SEDSnet with the feature and
sets `batch_max_delay_ms` (50) in `SedsRuntimeTuningConfig`, next to the
`payload_compress_threshold` line it already has. The delay defaults to 0
(off) so that a build with the feature behaves exactly as before until the
board opts in; the full test suite passes that way with every feature on.

**Build switches** (Cargo feature / CMake option):

| feature | CMake | what it adds |
|---|---|---|
| `batch-delta` | `SEDSNET_BATCH_DELTA` | router batching on every side; receives `0x6A`; lz-lite outer codec; advertises `BATCH_DELTA \| BATCH_LZ` |
| `batch-zstd` | `SEDSNET_BATCH_ZSTD` | the zstd outer codec for large batches; advertises `BATCH_ZSTD` when this node can decode zstd |
| `zstd-workspace` | `SEDSNET_ZSTD_WORKSPACE` | zstd contexts from SEDSnet's allocator (section 15) |
| `honest-codec-caps` | `SEDSNET_HONEST_CODEC_CAPS` | advertise zstd decoding only as declared (`seds_set_zstd_decode_capable`); implied by `embedded`, `batch-delta` and `zstd-workspace` |

**Runtime values** (`RuntimeTuningConfig`, C `SedsRuntimeTuningConfig`,
Python `set_runtime_tuning_config`); defaults can also be set at build time
with the environment variable of the same name in capitals. Builds without
`batch-delta` ignore these fields (they take no RAM there) and read them
back as the build defaults:

| field | default | meaning |
|---|---|---|
| `batch_max_delay_ms` | 0 (off) | longest a data frame waits; 0 turns batching off, so a node that sets nothing does not batch. 50 suits a radio downlink |
| `batch_bypass_priority` | 128 | frames at or above this transport priority never wait |
| `batch_max_bytes` | 160 | largest batch frame; the side's `max_frame_bytes` also applies (the smaller wins); 0 = only the side's limit, and the build default (`BATCH_MAX_BYTES`) when the side has none |
| `batch_zstd_min_items` | 32 | batches with at least this many items use zstd when both ends can; 0 = never |

**Where it sits.** Every first offer of a data frame to a packed side goes
through one decision (`Router::batch_wanted`, src/router/batch_tx.rs): local
sends and relay transit (`side_tx.rs`, `plain_tx.rs`). It is decided before
the frame is encoded for the side, so a batched frame never advances the
side's header-template history. A frame joins the side's pending batch when:

1. `batch_max_delay_ms` is not 0;
2. its type is not exempt. Exempt whatever the configuration, decided by
   SEDSnet from the schema so that no board setting can get it wrong (the
   answer is cached per type and schema generation, so a frame costs one
   atomic load; the cache keeps only 15 bits of the generation, so a cached
   "not exempt" is confirmed against the type's reliability and schema
   priority, one more cached lookup, and a stale entry can only send a frame
   at once):
   - SEDSnet's own control types: acks, discovery, time sync, schema
     transfer and managed variables;
   - reliable types, ordered or unordered. Their hop sequences, acks,
     retransmission timers and round-trip samples assume that a frame left
     when it was offered. With ordered frames waiting, the two-path
     simulations (`multipath_sim`: ordered bursts and failover over an
     umbilical and a radio) delivered late or not at all; with reliable
     frames waiting, round-trip samples read as 0 and skewed the
     umbilical-versus-radio choice;
   - `Error`-class types. (Until 11.0 also any type named `ABORT`, because
     an emergency-stop type of schema priority 0 reached the urgent band only
     on nodes that called `set_type_scheduling_class`. Since 11.1.0 names
     never count: every node, relays included, must declare such a type
     urgent, give it a command priority or make it reliable.)
   - command types: schema priority at least `COMMAND_SCHEMA_PRIORITY`
     (128). (Until 11.0 also a name `COMMAND` or ending in `_COMMAND`.) Commands of schema priority 200
     are also above the default bypass line, but a node that raises
     `batch_bypass_priority`, or a frame sent with a lower priority than its
     schema's, must not delay one; an unreliable command (a DAC set-point,
     say) is not caught by the reliable rule;
   - urgent types (`set_type_scheduling_class` with a negative class);
3. its transport priority is below `batch_bypass_priority`, which counts as
   at most 254 whatever it is set to: acks and
   discovery (255) and time sync and network control (254) are always above
   the default line, and so are commands with a schema priority of 128 or
   more and small addressed byte frames (boosted to 254);
4. it is not part of a latest-value turn (`latest-value-egress`), and the
   side is not an application-bundled side (`compact-bundle`);
5. every live hop-local peer of the side advertises `BATCH_DELTA`, as for
   payload compression; one peer without it stops batching on that side, and
   a batch already waiting is sent first;
6. it is canonical and unsealed, carries no reliable header, and fits the
   frame budget and the payload bound (below). The router's batch writer
   refuses reliable frames itself (`BatchOptions::refuse_reliable`), as a
   second line behind rule 2: such a frame goes out alone after the waiting
   batch.

Everything else goes out at once, exactly as without the feature; the waiting
batch keeps waiting, with one exception that keeps each type in order: a
frame that does not join while frames of its own type wait (a sealed or
oversized frame, a frame boosted past the bypass line because it is
addressed, a latest-value turn item) sends the batch first. If the side
refuses that batch, the frame waits too and is retried like any refused
frame.

**When a batch leaves.** When the next frame would not fit
(`batch_max_bytes`, the side's `max_frame_bytes`, 64 items, 8 KiB of rebuilt
payload), when fewer than 6 bytes of room are left, when its oldest frame has
waited `batch_max_delay_ms`, or when the application calls
`flush_side_batches()` (`seds_router_flush_side_batches`). The delay is
checked at the end of every queue service pass (`process_tx_queue*`,
`process_all_queues*`, `periodic`; one atomic load when nothing waits), after
the frames the pass took from the queue, so a due batch never takes the link
ahead of an urgent frame or a command already queued. A pass that is busy for long
(a large queue drained with no timeout, slow side callbacks) therefore delays
a due batch by up to that pass's length; full batches still leave at once. `next_batch_deadline_ms()`
(`seds_router_next_batch_deadline_ms`) tells a service loop how long it may
sleep before a batch is due. A batch of one frame leaves as that frame,
through the side's normal encoding (templates included), so a lone frame
never costs more than today. Peers are checked again when a batch leaves:
when no live peer of the side takes batches any more, its frames leave one
by one. Batches still waiting when a router is dropped are dropped with it;
flush before shutting down.

**Outer codec per batch.** zstd when every peer advertises `BATCH_ZSTD`, this
node can encode zstd, and the batch has `batch_zstd_min_items` or more items;
else lz-lite when every peer advertises `BATCH_LZ`; else none. Either codec is
used only when the result is smaller. Router batches never use the node table
(`set_node_table`): it is not negotiated, and a receiver whose table differs
rejects the batch.

**Payload bound.** A repeated payload costs one byte per item in a batch, so
without a bound a 4 KiB batch could make a receiver rebuild 64 large frames
(a crafted 3,994 B batch rebuilt 250,816 B). One batch carries at most
8 KiB of payload summed over its rebuilt frames: the writer stops there and
the reader rejects a batch that goes past it before delivering anything.

**Group-check batches.** No router writes them (`BATCH_GROUP_CRC`), and
delivering the intact groups of a damaged one means buffering rebuilt
frames, so router ingress refuses them whole; the wire format keeps the
flag for other writers.

**Backpressure and errors.** A side callback that refuses a batch as busy
keeps it pending (what was already sent of a batch leaving frame by frame is
not sent again); the next pass tries again. A new frame that needs the space
then gets a busy refusal and stays queued, like any refused frame. Any other
callback error drops the batch and counts one handler failure per frame, as
for frames sent alone, so a broken link cannot hold a batch forever.

**Reliability, acks, dedupe, relays.** Reliable frames never wait, so hop
sequences, acks, retransmission and round-trip samples are exactly as
without the feature. Items stay complete canonical frames, so receivers
suppress duplicates per item. A relay unpacks received batches into frames,
routes each one, and batches again on each egress side under that side's own
negotiation; an urgent frame passing through it never waits.

**The rest of the suite with batching on.** With every feature on and the
delay at its default (0) the whole suite passes. Built with
`BATCH_MAX_DELAY_MS=50`, so that every router in every test batches, the
only failures are tests that assert that a data frame leaves in the same
call or pass (`route_plan_cache`, `side_busy_skip`, `unroutable_backoff`,
frozen clocks): it now waits up to 50 ms. The two-path simulations, relays,
reliable delivery, receipts and time sync all pass that way. The batch tests
set their delay for their own thread only, so plain `cargo test`, which runs
tests side by side in one process, is unaffected.

**Tests** (src/tests/batch_router.rs, real discovery between routers, manual
clock): data waits for the delay and arrives in one batch; a command sent
while data waits arrives at once, alone; full batches leave without waiting
and stay within the budget; reliable (ordered and unordered) frames go out at
once while data waits; command types (by schema priority or name) and a
stale cached "not exempt" for reliable and command types are exempt by type;
ABORT-shaped frames (unordered reliable, priority 0,
`Error` class, no scheduling class) and `Error`-class unreliable frames never
wait, on the sender or on a relay holding a batch; a due batch leaves after
the queued command; an addressed frame boosted past the line sends the
waiting frames of its type first; duplicate batches deliver each item once; a
busy side keeps its batch, a broken one drops and counts it; batches carry no
node table; the next deadline counts down; removing a side forgets its
batch; a batch whose peers went away leaves as single frames; a relay
batches its own egress; a peer without the bit gets single frames.
src/tests/batch_delta.rs adds a writer that refuses reliable frames, the
payload bound for the writer and a batch,
built without the bound, that would rebuild 128 KiB, and lz_lite tests a length near
`usize::MAX`.

## 15. zstd on embedded targets

zstd allocated its contexts with the C `malloc` for every call. On the boards
that is the newlib heap (1.2 KB free on N2), so every attempt failed after
using about 4.5 KB of stack, and the boards' capability bits claimed decoding
they could not do.

With `zstd-workspace` every zstd call goes through `src/zstd_codec.rs`:

- `init_zstd_workspace(&ZstdWorkspaceConfig { decode, encode, window_log, level })`
  (C `seds_init_zstd_workspace(decode, encode, window_log)`) reserves the
  contexts once, from SEDSnet's allocator (`telemetryMalloc`), through zstd's
  static-context API (`ZSTD_initStaticDCtx` / `ZSTD_initStaticCCtx`): zstd
  never allocates anything itself. `zstd_workspace_sizes` (C
  `seds_zstd_workspace_sizes`) reports the bytes without reserving them.
- The encoder's window, hash and chain tables follow `window_log` (10 to 17);
  inputs larger than the window still compress, with shorter matches.
- Honest bits: the node advertises zstd payload decoding (`0x40`) and zstd
  batch decoding (`BATCH_ZSTD`) only after a decoder context was reserved; it
  compresses with zstd only with an encoder context. Without either it sends
  plain payloads and lz-lite batches, which every peer decodes.
- Hosts (`std`) without a workspace keep zstd's own allocation, as before.

Measured on Cortex-M4 (QEMU mps2-an386) with the C flags SEDSnet's embedded
builds use (`build.py`: fast strategy only, `ZSTD_DECODER_INTERNAL_BUFFER=1024`,
size-optimised; `tools/mcu-icount-batch/count.sh`, variant `workspace`):

**RAM per context** (zstd's estimators on the target, 8-byte aligned):

| context | bytes |
|---|---|
| decoder (any frame, one-shot into a buffer of the exact size) | 31,288 |
| encoder, `window_log` 10, `hash_log` 9 (smallest useful) | 27,896 |
| encoder, `window_log` 10, `hash_log` 7 | 26,360 |
| encoder, `window_log` 11, `hash_log` 10 (default) | 33,784 |
| encoder, `window_log` 12, `hash_log` 11 | 45,560 |
| encoder, `window_log` 13, `hash_log` 12 | 69,112 |
| encoder, `window_log` 14, `hash_log` 13 | 116,216 |
| encoder, `window_log` 16 | 300,536 |

About 25 KB of every encoder is fixed (entropy tables, block state,
sequence store); the hash table is the part `hash_log` sets. Batches are at
most 4 KB and payloads rarely larger, so `window_log` 10 or 11 loses little:
matches in telemetry are short and near.

**CPU per item** (8 batches of 16 N1-mix items, opt-level z, fat LTO):

| codec | pack | unpack |
|---|---|---|
| none (inner layer only) | 7,710 | 4,347 |
| lz-lite | 9,362 | 4,815 |
| zstd, static contexts (`window_log` 11) | 13,895 | 4,407 |
| zstd, malloc contexts (before) | 14,244 | 4,409 |

zstd decoding costs no more than lz-lite per item; encoding costs about
50 % more than lz-lite. At 16 items zstd saved 0.6 % (2,634 against 2,650
bytes for 128 items) and lz-lite 9.6 % (2,396), as section 2.4 predicts:
zstd pays from about 32 items.

**Flash** (same image, text): bundles only 39,896; plus batches and lz-lite
47,252 (+7,356); plus zstd through zstd's malloc calls 111,688 (+64,436:
level-1 compressor and decoder, zstd built without C LTO); with static
contexts 120,596 (+8,908 more, for the static-context and estimator entry
points). The board images already link zstd (measured in their ELFs: about
18.7 KB of compressor and 18 KB of decoder on N5, N4, hub and N6; the N1
links only the decoder, about 11.6 KB; N2's compressor is now stubbed out),
so on those boards zstd costs RAM, not new code, apart from the static
entry points.

**Which boards can run zstd** (flash free from the newest local builds;
RAM from the SEDSnet pools; G4 = STM32G491, 112 KB SRAM, almost all
statically allocated):

| board | flash free | zstd code linked now | decode (31.3 KB RAM) | encode (27.9 KB RAM, `window_log` 10) | what it needs |
|---|---|---|---|---|---|
| N1 (H523) | ~2.5 KB (14.3 KB in the 12-18 build) | decoder only | RAM yes (272 KB SRAM, pools 48 + 92 KB); flash for the static entry points (a few KB) is the limit | no: the compressor (about 19 KB) does not fit | free ~4 KB of flash, then `SEDSNET_ZSTD_WORKSPACE` and `seds_init_zstd_workspace(true, false, 10)` with 31.3 KB from its pools. Speed: decoding only runs for zstd frames it receives; nothing else changes |
| N5 (G4) | 5.2 KB | both | only by giving 31.3 KB of its 64 KB TX pool (or 19 KB emergency pool plus some TX) | no: 59 KB for both does not fit in 112 KB next to its queues | decode only, if its queue budget can lose 31 KB; batching with lz-lite is the better use of its RAM |
| N2 (G4) | ~28 KB after the stub (55c5e28) | decoder (compressor stubbed) | no: TX pool 40 KB + 16 KB emergency | no | nothing; stays lz-lite |
| N3 (G4) | 6.2 KB | both | possible: 31.3 KB of its 83 KB TX pool | no | decode only, by shrinking its TX pool to about 52 KB |
| N4 (G4) | ~54 KB | both | possible: 31.3 KB of its 64 KB TX pool | not next to the decoder | decode only, as N3 |
| hub (G4) | 32.4 KB | both | possible: from its 64 + 16 KB pools | not next to the decoder | decode only; it relays, so decoding lets it pass zstd frames on as plain ones |
| N6 (U585) | ~945 KB | both | yes (768 KB RAM) | yes, even `window_log` 12-13 | `SEDSNET_ZSTD_WORKSPACE`, `seds_init_zstd_workspace(true, true, 11)` and `SEDSNET_BATCH_ZSTD` |
| H7 (H735) | ~230 KB | (not checked) | yes (564 KB RAM) | yes | as N6 |

The next boards (STM32U5 and STM32H7) are in the N6 and H7 rows: both
contexts fit with room to spare.

**Batching per board.** Every board needs the same two lines: SEDSnet built
with `SEDSNET_BATCH_DELTA=ON`, and `tuning.batch_max_delay_ms = 50;` next to
its `payload_compress_threshold` line in telemetry.c. The cost is about
7.4 KB of flash for the batch writer, reader and lz-lite (measured, fat LTO)
plus about 3 KB of router code (estimated from the unlinked library), so
about 10 KB, plus the compact-bundle code that `batch-delta` needs if the
board does not build it already. RAM: one pending batch per side, a few
hundred bytes to about 1 KB while it waits.

A side batches only while every live peer on it decodes batches, so on the
shared CAN bus one board without the feature keeps the whole bus on single
frames. "All boards at once" therefore means every board on a bus, the N1
included:

| board | flash free | batching needs |
|---|---|---|
| N1 | ~2.5 KB | ~10 KB more flash. It cannot encode zstd anyway, so its decoder is the only zstd it keeps; something else must give way (a review of its largest symbols). Without it, CAN stays on single frames |
| N5 | 5.2 KB | stub its zstd compressor as N2 did (N5 cannot hold an encoder context next to its queues, so the 18.7 KB compressor is dead code): frees room for batching |
| N2 | ~28 KB (after 55c5e28) | fits |
| N3 | 6.2 KB | as N5: stub the compressor (frees ~18.7 KB), then fits |
| N4 | ~54 KB | fits |
| hub | 32.4 KB | fits |
| N6, H7 | hundreds of KB | fit; also `SEDSNET_BATCH_ZSTD` |
| base-station backend | host | build its SEDSnet with `batch-delta` (and `batch-zstd`) so it decodes; it batches only if it sets a delay |

The gain depends on the frame size: the radio's 160 B carries about 8 N1-mix
items per batch at 50 ms; a 64 B CAN FD frame carries 2 or 3, where header
templates already do almost as well. The router needs no per-link setting
for this: a batch of one leaves as the plain (templated) frame.

## 16. Phase 4 plan: compact queue storage (approved)

Order of work after phase 2:

1. **Stream table** in `compact-packet-store`: one refcounted static header
   per stream (flags, type, source, epoch, endpoints, contract), keyed like
   the batch writer's streams.
2. **Slim queue items**: per-packet fields only (timestamp delta to the
   stream base, nonce, reliable header, origin delta, packet ID) plus the
   payload. No XOR between items, so removal, coalescing, eviction and
   retransmission never re-encode a neighbour.
3. **Rebuild on dequeue** with the batch decoder's field code; the cached
   packet ID serves dedupe and receipts without a rebuild.
4. **Batch straight from slim items**: the batch writer takes the slim form
   directly (no canonical rebuild for batched frames).
5. **Measure** with the memory-pressure tests and N5's queue budget: expected
   2 to 2.5 times the items in the same RAM. Gate: no slowdown on the N1's
   queue paths (QEMU instruction counts before and after).
