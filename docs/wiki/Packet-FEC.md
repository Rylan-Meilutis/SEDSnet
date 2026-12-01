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

- Protected frames go out **unchanged and without delay** (Abort included).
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
- **Abort and urgent traffic** keep their sticky slot-0 repetition until
  acked. Repetition is FEC with `k = 1` and stays the right code for one
  critical frame; FEC never delays it.

## Build features

| Feature | What it builds | Used by |
|---|---|---|
| (none) | no FEC code; repairs received are dropped as unknown frame kinds | flight computer, CAN-only boards (`embedded` default) |
| `fec-xor` | one XOR repair per block, no GF(2^8) tables; decodes row 0 of any sender's repairs | RF board |
| `fec` | Reed-Solomon, up to 4 repairs per block | ground station, hosts (in `default` and `python`) |

`fec-xor` implies `fec`. CMake: `SEDSNET_FEC=ON` or `SEDSNET_FEC_XOR=ON` for
embedded builds (host builds use the default features, which include `fec`);
the header declarations are under `SEDS_ENABLE_FEC`, which the CMake interface
defines whenever the library has the feature.

`SideOptions::fec` (alias `RouterSideOptions` / `RelaySideOptions`) exists
only with the feature, so builds without FEC keep the smaller options struct
and pay nothing per frame. `SideOptions::with_fec` exists in every build and is
ignored without the feature. Code that builds `SideOptions` with an exhaustive
struct literal adds `#[cfg(feature = "fec")] fec: FecParams::OFF` (or uses
`..Default::default()`).

## Defaults per link

| Link | Default | Why |
|---|---|---|
| CAN / CAN FD | `r = 0` (off) | the controller retransmits; CRC-15/17/21 leave a 4.7e-11 residual; repairs would add 14-23 % bytes on a bus whose real loss is congestion |
| Wired UART / USB CDC | `r = 0` | SEDSnet CRC32 plus hop ARQ cover the rare error |
| TCP / Pico-Fi TCP | `r = 0` | TCP is reliable |
| UDP / IP over Wi-Fi | `r = 0`; optional `k = 16, r = 1, flush 100 ms` on long lossy Wi-Fi | bursty drops, low telemetry rate |
| RFD900x radio (ASYNC) | `FecParams::RADIO`: `k = 2, r = 1, flush_ms = 400`, adaptive | best measured trade-off; see the simulation below |

Every side's default is `FecParams::OFF`. A side with `r = 0` sends nothing
extra and still decodes repairs it receives.

**Adaptive** (`FecParams::adaptive`, on in `RADIO`): before each block the
sender picks its repairs with `fec::adapt_repairs(base_r, current_r, loss)`:

| Measured loss | Repairs per block |
|---|---|
| unknown (fewer than 64 frames measured) | the configured `r` |
| below 2 % (resume at 3 %) | 0, plus one probe repair every 8 blocks |
| 2 % to 15 % | the configured `r` |
| 15 % to 35 % (keep it down to 12 %) | `r + 1` (full `fec` builds only) |
| 35 % and above (resume below 30 %) | 0 plus probes: no affordable code recovers enough, and the airtime only starves retransmissions |

The loss is the side's own receiver estimate: the frames of the peer's blocks
that were missing when the block's first repair arrived, over about the last
512 such frames (a half-duplex radio link loses roughly the same in both
directions; the probes keep it measured while repairs are off). An application
with a better measure (the modem's own error counters, sequence gaps) sets it
with `set_side_fec_loss_hint(side, Some(permille))`.

**Turns.** Repairs of a full block go out right after the block's last frame,
inside the same send. `periodic()` closes a partial block after `flush_ms`.
Keep `flush_ms` below the hop RTO minus the ACK delay (RF 550 ms, GS 400 ms),
or ARQ retransmits first. On a compact-bundle radio side the application's
writer sends in turns, so it calls `fec_flush_side` at the end of its turn and
repairs stay inside it (below).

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
SedsFecParams radio = {.k = 2, .r = 1, .window = 0, .adaptive = true, .flush_ms = 400};
seds_router_set_side_fec(router, side, &radio);           /* NULL turns repairs off */
SedsFecStats stats;
seds_router_fec_side_stats(router, side, &stats);         /* loss_permille: SEDS_FEC_LOSS_UNKNOWN until measured */
seds_router_set_side_fec_loss_hint(router, side, 80);     /* negative clears */

/* Compact-bundle writer (RF board radio.c): */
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
router.set_side_fec(side, 2, 1, flush_ms=400, adaptive=True)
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

Discovery (wire change): `LINK_CAPABILITY_FEC = 0x0000_0080` in the link
capability flags of `SEDSNET_DISCOVERY_ADDRESS` and
`SEDSNET_DISCOVERY_LINK_CAPABILITIES` means "this side sends repairs". A
receiver that hears it arms its decoder (8 frames until the first repair sizes
the window to the sender's `k + 4`), so the first block is covered.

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
   Abort) is the fix for that regime.

## Cost

See [Build-and-Configure](Build-and-Configure#packet-fec-profiles) for the
measured flash and instruction cost of each build.
