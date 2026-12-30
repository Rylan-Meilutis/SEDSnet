# Packet FEC (forward error correction)

SEDSnet 9.0 adds a hop-by-hop erasure code across frames. A side can follow
every block of `k` frames it sends with `r` **repair frames**. A receiver that
lost up to `r` frames of a block (or dropped them for a bad CRC) rebuilds them
from the frames it did receive plus the repairs, with no retransmission.

Our links lose whole frames: the RFD900x drops every air packet that fails its
CRC, an overlap truncates a frame and SEDSnet's own CRC32 drops it, and CAN and
Ethernet retransmit or drop in hardware. SEDSnet only ever sees *erasures*, so
in-frame ECC (Reed-Solomon per frame, Golay, Viterbi) would protect bytes that
never arrive. The code is therefore a **systematic erasure code across
frames**: a Cauchy Reed-Solomon code over GF(2^8), which is plain XOR parity
when a block has one repair.

- Protected frames go out **unchanged and without delay** (urgent frames included).
  Only repair frames are new.
- FEC sits **outside** compression, header templates, chunking, compact
  bundles and end-to-end sealing: it codes the bytes the side emits and gives
  back exactly those bytes. A relay repairs sealed frames without the key.
- It is **hop by hop**. Each side protects with its own parameters; a relay
  rebuilds on ingress, forwards the rebuilt frame, and re-protects it on egress
  with the egress side's parameters. Repairs are never forwarded.
- **Receiving needs no configuration.** A side keeps recent frames once its
  peer sent a repair or advertised `LINK_CAPABILITY_FEC` in discovery. A side
  whose peers send neither costs one byte compare and one atomic load per frame.
- **Hop-reliable retransmissions are not protected** (see
  [Retransmissions](#retransmissions)).
- **Urgent traffic** keeps its sticky slot-0 repetition until
  acked. Repetition is FEC with `k = 1` and stays the right code for one
  critical frame; FEC never delays it.

## Build features

| Feature | What it builds | Used by |
|---|---|---|
| (none) | no FEC code; repairs received are dropped as unknown frame kinds | flight computer, CAN-only boards (`embedded` default) |
| `fec-decode-xor` | receive only: rebuilds one lost frame per block (row 0 of any sender's repairs), never sends, advertises `LINK_CAPABILITY_FEC_DECODE` | boards that want repairs from a peer but cannot afford the sender |
| `fec-xor` | one XOR repair per block, no GF(2^8) tables; decodes row 0 of any sender's repairs | radio-relay board |
| `fec` | Reed-Solomon, up to 4 repairs per block | ground station, hosts (in `default` and `python`) |

`fec-xor` implies `fec`; `fec` or `fec-xor` supersede `fec-decode-xor`.
CMake: `SEDSNET_FEC=ON`, `SEDSNET_FEC_XOR=ON` or `SEDSNET_FEC_DECODE_XOR=ON`
for embedded builds (host builds use the default features, which include
`fec`). The C header declares the receive side (counters, decoder, helpers)
under `SEDS_ENABLE_FEC_DECODE` and the sending API under `SEDS_ENABLE_FEC`;
the CMake interface defines them from the options.

`SideOptions::fec` (alias `RouterSideOptions` / `RelaySideOptions`) exists
only with `fec`, so builds without the sender keep the smaller options
struct and pay nothing per frame. `SideOptions::with_fec` exists in every
build and is ignored without the feature. Code that builds `SideOptions`
with an exhaustive struct literal adds `#[cfg(feature = "fec")] fec:
FecParams::AUTO` (or uses `..Default::default()`).

Board selection and flash cost: [Build-and-Configure](Build-and-Configure#packet-fec-profiles).

## Defaults: on everywhere, adaptive

**Every side defaults to `FecParams::AUTO`** (`k = 0, r = 1`, adaptive), on
every link type, in Rust, C (`SEDS_FEC_PARAMS_AUTO_INIT`) and Python
(`sedsnet.FEC_PARAMS_AUTO`). A side resolves AUTO when it is used, from its
`max_frame_bytes` and whether it carries compact bundles
(`FecParams::for_link`, C `seds_fec_params_for_link`, Python
`fec_params_for_link`):

| Link | AUTO parameters | Repair of a full block |
|---|---|---|
| RFD900x radio (compact bundles) | `FecParams::RADIO`: `k = 2, r = 1, flush_ms = 400`, adaptive, repairs on from the start | one frame |
| UART / USB CDC / TCP / UDP (`max_frame_bytes = 0`) | `k = 16, r = 1, flush_ms = 100`, adaptive | one frame, `2k + longest + 12` bytes |
| CAN FD 64 B (and any limit of 53 B and up) | `k = 16, r = 1, flush_ms = 100`, adaptive | two 64-byte pieces |
| CAN FD 32 / 48 B (limits 29-52 B) | `k = (max_frame_bytes - 21) / 2` (5 / 13) | two pieces |
| classic CAN 8 B (limits under 29 B) | `FecParams::OFF` | a repair cannot be split that small |

`flush_ms = 100` keeps a partial block's repair inside the default hop
retransmit timeout (200 ms). An application's own `flush_ms` or `window` on
top of AUTO overrides the link default's.

An AUTO side (other than a radio) differs from an explicit adaptive setting
in two ways:

- **It starts with repairs off** and turns them on only when the measured
  loss reaches 3 %. An explicit setting (`RADIO`, `FecParams::new(..)
  .with_adaptive(true)`) starts with its configured repairs until loss is
  measured, as before.
- **It sends (repairs or probes) only to a decoding point-to-point peer:**
  discovery shows exactly one live hop-local peer on the side and that peer
  advertises `LINK_CAPABILITY_FEC_DECODE` (every FEC build, decode-only
  included). A shared bus (interleaved producers' blocks cannot be told
  apart), a peer without FEC, or a side before discovery has heard its peer
  carries no repairs at all.

**Off switches.**

| Scope | Rust | C | Python |
|---|---|---|---|
| one side | `with_fec(FecParams::OFF)`, `set_side_fec(side, FecParams::OFF)` | `seds_router_set_side_fec(r, side, NULL)` | `set_side_fec(side, **sedsnet.FEC_PARAMS_OFF)` |
| a router or relay (repairs and probes on every side; receiving continues) | `set_fec_enabled(false)` | `seds_router_set_fec_enabled(r, false)` | `set_fec_enabled(False)` |
| the build | no `fec` feature (`embedded` default) | `SEDSNET_FEC*` options OFF | - (Python always has FEC) |

A side with `r = 0` sends nothing extra and still decodes repairs it
receives.

### Adaptive policy

Before each block an adaptive sender picks its repairs with
`fec::adapt_repairs(base_r, current_r, loss)`:

| Measured loss | Repairs per block |
|---|---|
| unknown (fewer than 64 frames measured) | the configured `r` (AUTO: none) |
| below 2 % (resume at 3 %) | 0, plus probe repairs (below) |
| 2 % to 15 % | the configured `r` |
| 15 % to 35 % (keep it down to 12 %) | `r + 1` (full `fec` builds only) |
| 35 % and above (resume below 30 %) | 0 plus probes: no affordable code recovers enough, and the airtime only starves retransmissions |

The loss is the side's own receiver estimate: the frames of the peer's
blocks that were missing when the block's first repair arrived, over about
the last 512 such frames (a link loses roughly the same in both directions;
the probes keep it measured while repairs are off). AUTO sides also read a
short-term estimate over about the last 64 such frames
(`FecDecoder::recent_loss_permille`) and use the larger, so loss that appears
on a clean link is seen within a few probes. Blocks that began before the
receiver kept frames, or were longer than its window at the time, are not
counted. An application with a better measure (the modem's own error
counters, sequence gaps) sets it with `set_side_fec_loss_hint(side,
Some(permille))`.

**Probes.** While its repairs are off, an adaptive sender still sends one
repair for a *probe block* so the peer keeps measuring, at most once every
`FEC_PROBE_BLOCKS` (8) blocks **and** `FEC_PROBE_INTERVAL_MS` (1 s): a slow
radio probes every 8 blocks as before, a fast CAN bus about once a second
whatever its frame rate. A probe block of a side with a flush deadline stays
open at least 500 ms (or until full), so a slow link's probe still samples
several frames. Probing needs a clock: a standalone encoder fed `now_ms = 0`
never probes.

**Clean-link overhead and loss response** of the default, from
`cargo test --release --lib fec_tests::auto_report -- --ignored --nocapture`
(two routers with discovery, one frame each way per period, 60 s clean,
then iid loss on both directions):

| Link, frames/s each way | Clean: repair frames / all frames, bytes/s | Repairs on after loss appears (5 / 10 / 20 %) | Steady repair frames at 0.5 % / 1 % loss |
|---|---|---|---|
| CAN FD 64 B, 1000 | 0.20 %, 94 B/s | 4.9 / 4.7 / 0.9 s | 0.5 % / 0.8 % |
| CAN FD 64 B, 200 | 0.96 %, 93 B/s | 0.9 / 0.9 / 1.1 s | 1.0 % / 1.2 % |
| CAN FD 64 B, 10 | 8.1 %, 54 B/s | 7.5 / 3.9 / 4.8 s | 8.0 % / 14.9 % |
| UART / IP, 200 | 0.48 %, 82 B/s | 4.0 / 6.7 / 1.1 s | 0.5 % / 0.6 % |
| UART / IP, 10 | 7.6 %, 53 B/s | 10.3 / 14.4 / 6.7 s | 7.5 % / 19.4 % |

The clean-link cost is about one probe per second whatever the rate (under 100 B/s; on a
1 Mbit/s CAN FD arbitration phase that is under 0.1 % of the bus), so it is a larger share of
a slow link's few frames. Loss is noticed from the probes alone, so a slow link (few frames
per probe) needs longer; at 1 % loss the short-term estimate occasionally crosses 3 % on a
slow link and turns repairs on for a while. Classic CAN (8 B) carries none.

The probe bound is asserted by `fec_tests::auto_clean_link_sends_only_bounded_probes`
(at most one probe per second, each at most two pieces on CAN FD, under 1 % of
the frames at 200 frames/s), and `auto_lossy_link_turns_repairs_on` asserts
repairs come back within 20 s of 10 % loss at 200 frames/s and switch off
again once the link is clean.

**Turns.** Repairs of a full block go out right after the block's last frame,
inside the same send. `periodic()` closes a partial block after `flush_ms`.
Keep `flush_ms` below the hop RTO minus the ACK delay (N5 550 ms, N0 400 ms),
or ARQ retransmits first. On a compact-bundle radio side the application's
writer sends in turns, so it calls `fec_flush_side` at the end of its turn and
repairs stay inside it (below).

**Receive-only boards** (`fec-decode-xor`) rebuild what a peer's repairs
cover but never send probes, so a peer's AUTO side cannot measure the loss
toward them: an AUTO sender's repairs toward a decode-only board come on only
if the reverse direction shows the loss too, which it cannot (the board
sends nothing to measure). Give the peer's side explicit parameters
(`FecParams::new(16, 1, 100).with_adaptive(true)` with a loss hint, or fixed)
when that board should receive repairs.

## Using it

### Rust

```rust
use sedsnet::fec::FecParams;
use sedsnet::router::RouterSideOptions;

// Radio side: k = 2, r = 1, flush 400 ms, adaptive.
let radio = router.add_side_packed_with_options(
    "RADIO",
    move |frame: &[u8]| uart_write(frame),
    RouterSideOptions::default().with_fec(FecParams::RADIO),
);
// Every other side is on FecParams::AUTO; turn one off, or all of them:
router.set_side_fec(umbilical, FecParams::OFF)?;
router.set_fec_enabled(false); // router-wide; receiving continues
// Later changes, counters and an external loss measure:
router.set_side_fec(radio, FecParams::new(2, 2, 400))?;
let stats = router.fec_side_stats(radio)?; // repairs sent/received, recovered, loss
router.set_side_fec_loss_hint(radio, Some(80))?; // 8 %
```

`Relay` has the same methods (`set_side_fec`, `side_fec`, `fec_side_stats`,
`set_side_fec_loss_hint`, `fec_protect_frame`, `fec_flush_side`).

**Compact-bundle writers.** On a `compact_bundle` side the router hands the
writer canonical frames and the writer packs the bundle that goes on air, so
the router does not protect the canonical frames. The writer protects what it
writes, with the side's own parameters and `max_frame_bytes`:

```rust
uart_write(&bundle);
router.fec_protect_frame(radio, &bundle, |repair| uart_write(repair))?;
// ... at the end of the turn:
router.fec_flush_side(radio, false, |repair| uart_write(repair))?; // true closes the block now
```

Received bytes (bundles and repairs) go to `rx_packed_from_side` as usual; the
router rebuilds lost bundles before unpacking them.

**Every receive entry point gets FEC.** `rx_packed_from_side` and
`rx_packed_queue_from_side` (C `seds_router_receive_packed_from_side`,
`seds_router_rx_packed_packet_to_queue_from_side`) run it when the bytes
arrive. The interrupt entry `rx_packed_queue_from_side_isr` (C
`seds_router_rx_packed_packet_to_queue_from_side_isr`) does no FEC work in the
interrupt: it queues a repair raw at the lowest priority (after the block's
frames), and the task-context drain (`process_rx_queue*`,
`process_all_queues*`, `periodic`) records the frames of sides whose peer
sends repairs and consumes the repairs, re-queueing rebuilt frames. The ISR
cost for ordinary frames is unchanged. The side-less ISR entry
(`rx_packed_queue_isr`) cannot name a side, so it still refuses repairs.

**Standalone codec** (`sedsnet::fec`): `FecEncoder::new(params)`,
`protect(frame, now_ms) -> bool` (block full), `due(now_ms)`,
`emit_repairs(send)` / `emit_repairs_split(max_frame, send)`,
`set_active_repairs(r)`, `stats()`; `FecDecoder::new(window)`,
`accept_source(frame)`, `accept_repair(bytes, out)`, `loss_permille()`,
`stats()`; `is_repair`, `adapt_repairs`, `FEC_*` constants.

### C

```c
#if defined(SEDS_ENABLE_FEC) && SEDS_ENABLE_FEC
/* Every side starts on SEDS_FEC_PARAMS_AUTO_INIT. */
SedsFecParams radio = SEDS_FEC_PARAMS_RADIO_INIT;      /* k 2, r 1, adaptive, 400 ms */
seds_router_set_side_fec(router, side, &radio);
seds_router_set_side_fec(router, can_side, NULL);         /* NULL turns repairs off */
seds_router_set_fec_enabled(router, false);               /* router-wide off switch */
SedsFecStats stats;
seds_router_fec_side_stats(router, side, &stats);         /* loss_permille: SEDS_FEC_LOSS_UNKNOWN until measured */
seds_router_set_side_fec_loss_hint(router, side, 80);     /* negative clears */

/* Compact-bundle writer (radio-relay board radio.c): */
uart_write(bundle, len);
seds_router_fec_protect_frame(router, side, bundle, len, uart_write_cb, NULL);
/* end of the turn: */
seds_router_fec_flush_side(router, side, false, uart_write_cb, NULL);
#endif
```

Relay: `seds_relay_set_side_fec`, `seds_relay_side_fec`,
`seds_relay_fec_side_stats`, `seds_relay_set_side_fec_loss_hint`,
`seds_relay_fec_protect_frame`, `seds_relay_fec_flush_side`. Standalone codec:
`seds_fec_encoder_new/protect/due/emit_repairs/set_active_repairs/stats/free`,
`seds_fec_decoder_new/accept_source/accept_repair/stats/free`,
`seds_fec_is_repair`, `seds_fec_adapt_repairs`, `seds_fec_max_repairs`,
`SEDS_FEC_*` and `SEDS_LINK_CAPABILITY_FEC`.

### Python

```python
router.side_fec(side) == sedsnet.FEC_PARAMS_AUTO   # every side's default
router.set_side_fec(side, **sedsnet.FEC_PARAMS_RADIO)  # k 2, r 1, 400 ms, adaptive
router.set_side_fec(can_side, **sedsnet.FEC_PARAMS_OFF)
router.set_fec_enabled(False)     # router-wide off switch
router.fec_side_stats(side)       # dict; loss_permille is None until measured
router.set_side_fec_loss_hint(side, 80)
for repair in router.fec_protect_frame(side, bundle):
    uart.write(repair)
for repair in router.fec_flush_side(side, force=False):
    uart.write(repair)

enc = sedsnet.FecEncoder(2, 1)    # standalone codec
if enc.protect(frame):
    repairs = enc.emit_repairs(max_frame=64)
dec = sedsnet.FecDecoder()
dec.accept_source(frame)
rebuilt = dec.accept_repair(repair)
```

`Relay` has the same methods. Module: `fec_is_repair`, `fec_adapt_repairs`,
`fec_max_repairs`, `FEC_*`, `LINK_CAPABILITY_FEC`.

## Wire format (SEDSnet 9.0 standard)

Two new side-transport kinds, consumed before side decoding:

```text
0x68 REPAIR  block u8 | k u8 | (r << 4) | j u8 | body | CRC32-LE
0x69 PIECE   block u8 | k u8 | (r << 4) | j u8 | offset ULEB128
             | [offset == 0: body length ULEB128] | body[offset .. offset + n] | CRC32-LE
body         = tag[0] .. tag[k-1] (2 bytes each) | parity
```

- `block` counts the sender's blocks on the side (wrapping). `k` is the number
  of frames in this block (a block closed by `flush_ms` has fewer than the
  configured `k`). `r` is the block's number of repairs and `j` this repair's
  row. Limits: `1 <= k <= 32`, `1 <= r <= 4`, `j < r`.
- `tag[i]` is the last two bytes of source frame `i`: the top half of the
  CRC32 every SEDSnet side frame already ends in. Protected frames carry no FEC
  header; a receiver finds a repair's frames among the ones it recently
  received by these tags. Two frames in the window sharing a tag (about
  `W^2 / 2^17` per window) cost one failed recovery, never a wrong frame.
- Source symbol `i` is `len u16 LE || frame_i || zero padding` to the block's
  longest symbol. `parity` is row `j` of the code applied to the symbols:
  coefficient `c(j, i) = (1 / (x_j + y_i)) / (1 / (x_0 + y_i))` over GF(2^8)
  (polynomial `0x11D`), `x_j = 255 - j`, `y_i = i`. Row 0 is all ones, so a
  block with one repair is plain XOR parity, and an XOR-only receiver uses row
  0 of any sender's repairs. Every square submatrix is invertible (MDS): any
  `m <= r` lost frames are rebuilt from any `m` repairs of the block.
- A rebuilt frame is used only when its own CRC32 checks. The repair itself
  ends in a CRC32 of its prior bytes like every SEDSnet frame.
- A `0x69` piece carries a slice of the body of the `0x68` repair it replaces,
  for a side whose `max_frame_bytes` cannot hold the whole repair (CAN FD,
  small radio frames). The sender cuts each repair into pieces of at most
  `max_frame_bytes` in order; the receiver reassembles them and drops the repair
  when a piece is missing. Repairs are not split below 16-byte frames.
- Bytes per repair: `4 + 2k + (longest frame + 2) + 4`; split, plus a 1-3 byte
  offset per piece and the body length once.

Discovery (wire change): in the link capability flags of
`SEDSNET_DISCOVERY_ADDRESS` and `SEDSNET_DISCOVERY_LINK_CAPABILITIES`,
`LINK_CAPABILITY_FEC = 0x0000_0080` means "this side sends repairs from the
start" (an explicit setting; AUTO sides start with repairs off and do not set
it). A receiver that hears it arms its decoder (8 frames until the first
repair sizes the window to the sender's `k + 4`), so the first block is
covered; otherwise the first repair arms it. `LINK_CAPABILITY_FEC_DECODE =
0x0000_0100` means "this side decodes repairs" (every FEC build, decode-only
included); an AUTO side sends only to a single hop-local peer that sets it.

Builds without the `fec` feature drop `0x68` and `0x69` frames as unknown side
transport kinds. The whole stack updates to 9.0 together, so no 8.x
interoperation is needed.

## Retransmissions

Hop-reliable retransmissions (replays of a sequenced frame after an RTO or a
packet request) are **not protected**: they go out, but do not join a block.
The repair of a block only helps if it arrives before the sender's RTO; a
retransmission is already the slower recovery, and protecting it spends
airtime when the link is at its worst. In the loss simulation (radio, k = 2,
r = 1, 160-byte turn bundles) protecting retransmissions:

| Loss | Retx / frame | p95 latency | Air bytes / frame |
|---|---|---|---|
| 5 % iid | 0.062 -> 0.062 | 98 -> 141 ms | 282 -> 288 |
| 20 % iid | 0.406 -> 0.375 | 644 -> 644 ms | 343 -> 373 |
| 50 % iid | 2.50 -> 2.12 | 3.2 s -> 380 s (link saturated) | 712 -> 844 |

End-to-end retransmissions are new transmissions on each hop and are
protected like any frame.

## Redundant paths

On a node that reaches a peer over two paths (for example a wired link and
a radio), FEC applies per side: only the side with FEC sends repairs. The
multipath scheduler counts each repair the router sends in that side's
modelled backlog, so it does not keep assigning frames to a radio that is
busy with repairs. End-to-end replays take the destination's current route
plan and, on a side with FEC, are protected like any first transmission;
hop-reliable retransmissions stay unprotected. Repairs a compact-bundle
writer sends itself (`fec_protect_frame`, `fec_flush_side`) bypass the
router and are not counted.

## Loss simulation

`cargo run --release --example fec_sim` runs the real codec in an event
simulation of the deployed RFD900x profile: a FIFO transmitter at 3,750 B/s
usable, 16 air bytes per frame, one frame every 200 ms (one turn), whole-frame
loss, ARQ with RTO 550 ms and 8 retries, ACKs after 60 ms on a reverse link
with independent loss, 20,000 frames per run. FEC protects first
transmissions. Air bytes are per delivered frame; latency is creation to
delivery.

One 160-byte bundle per turn (`SIM_UNIFORM=160`):

| Loss | Scheme | Delivered | Air B / frame | Retx / frame | p50 / p95 / p99 ms |
|---|---|---|---|---|---|
| 0 % | ARQ | 100 % | 176 | 0 | 47 / 47 / 47 |
| 0 % | FEC k2 r1 + ARQ | 100 % | 271 | 0 | 47 / 47 / 47 |
| 0 % | **RADIO (adaptive) + ARQ** | 100 % | **176** | 0 | 47 / 47 / 47 |
| 5 % | ARQ | 100 % | 196 | 0.114 | 47 / 644 / 644 |
| 5 % | FEC k8 r2 + ARQ | 100 % | 243 | 0.094 | 47 / 101 / 644 |
| 5 % | FEC k2 r1 + ARQ | 100 % | 282 | 0.062 | 47 / 98 / 298 |
| 5 % | **RADIO (adaptive) + ARQ** | 100 % | 282 | **0.062** | **47 / 98 / 298** |
| 20 % | ARQ | 100 % | 277 | 0.572 | 47 / 735 / 1338 |
| 20 % | FEC k2 r1 + ARQ | 100 % | 343 | 0.406 | 47 / 644 / 1241 |
| 20 % | FEC k2 r2 + ARQ | 100 % | 426 | 0.341 | 47 / 341 / 644 |
| 20 % | **RADIO (adaptive) + ARQ** | 100 % | 425 | **0.340** | **47 / 341 / 644** |
| 50 % | ARQ | 99.8 % | 656 | 2.72 | 437 / 2623 / 4021 |
| 50 % | FEC k2 r1 + ARQ | 99.8 % | 712 | 2.50 | 449 / 3221 / 5568 |
| 50 % | FEC k2 r2 + ARQ | 99.9 % | 766 | 2.27 | 11233 / 54511 / 109242 (saturated) |
| 50 % | **RADIO (adaptive) + ARQ** | 99.8 % | **656** | 2.71 | 512 / 2592 / 4038 |
| BER 1e-4 | ARQ | 100 % | 207 | 0.174 | 47 / 644 / 1241 |
| BER 1e-4 | **RADIO (adaptive) + ARQ** | 100 % | 310 | 0.051 | 47 / 298 / 644 |

Variable 24-190-byte frames (repairs pad to the block's longest frame):

| Loss | Scheme | Air B / frame | Retx / frame | p50 / p95 / p99 ms |
|---|---|---|---|---|
| 0 % | ARQ | 124 | 0 | 33 / 53 / 55 |
| 0 % | RADIO (adaptive) + ARQ | 124 | 0 | 33 / 53 / 55 |
| 5 % | ARQ | 138 | 0.114 | 35 / 579 / 650 |
| 5 % | RADIO (adaptive) + ARQ | 214 | 0.062 | 35 / 75 / 299 |
| 20 % | ARQ | 194 | 0.572 | 44 / 699 / 1302 |
| 20 % | RADIO (adaptive) + ARQ | 332 | 0.343 | 42 / 306 / 642 |
| 50 % | ARQ | 461 | 2.724 | 131 / 2402 / 3624 |
| 50 % | RADIO (adaptive) + ARQ | 462 | 2.718 | 113 / 2389 / 3581 |

What the numbers say:

1. Below about 2 % loss FEC only adds airtime; the adaptive radio default
   sends only probes there (176 vs 271 air bytes per frame at 0 %).
2. At 5-20 % random loss, short blocks with ARQ are the sweet spot:
   retransmissions drop by 40-45 % and p95 latency from 644-735 ms to
   98-341 ms, at +44-55 % airtime. Long blocks (k >= 8 at 5 frames/s) close
   after the RTO, so ARQ retransmits anyway.
3. At 50 % or bursty loss no affordable code recovers enough (recovery needs
   `r / (k + r)` above the loss), and the extra airtime pushes ARQ into
   saturation (the k2 r2 row). The adaptive default stops sending repairs
   there. On ASYNC the extra airtime also raises collisions, which the model
   does not include; the radio MAC (slots, safety slot, ACK bitmaps, sticky
   urgent frames) is the fix for that regime.

## Cost

See [Build-and-Configure](Build-and-Configure#packet-fec-profiles) for the
measured flash and instruction cost of each build.
