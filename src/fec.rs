//! Hop-by-hop packet-level forward error correction (erasure coding).
//!
//! A side may follow every block of up to `k` frames it sends with `r`
//! *repair* frames. A receiver that lost (or dropped for a bad CRC) up to `r`
//! frames of a block rebuilds them from the frames it did receive plus the
//! repairs, without a retransmission.
//!
//! The code is systematic: protected frames go on the wire unchanged and
//! without delay, so turning FEC on never adds latency or bytes to the frames
//! themselves (urgent frames included). Only repair frames are new (SEDSnet 9.0):
//!
//! ```text
//! 0x68 REPAIR  block u8 | k u8 | (r << 4) | j u8 | body | CRC32-LE
//! 0x69 PIECE   block u8 | k u8 | (r << 4) | j u8 | offset ULEB128
//!              | [offset == 0: body length ULEB128] | body[offset..offset + n] | CRC32-LE
//! body = tag[0..k] (2 bytes each) | parity
//! ```
//!
//! * `tag[i]` is the last two bytes of source frame `i` (the top half of the
//!   CRC32 every SEDSnet side frame already ends in), so source frames carry
//!   no FEC header; a receiver finds the frames a repair covers among the ones
//!   it recently received by these tags.
//! * Source symbol `i` is `len_le16 || frame || zero padding` to the block's
//!   longest symbol; `parity` is row `j` of a systematic MDS code over
//!   GF(2^8) (polynomial 0x11D): a Cauchy matrix `1 / (x_j + y_i)` with
//!   `x_j = 255 - j`, `y_i = i`, its columns scaled so row 0 is all ones.
//!   Row 0 is therefore plain XOR parity. Any `m <= r` lost frames are
//!   recovered from any `m` repairs of the block.
//! * A recovered frame is used only when its own CRC32 checks.
//! * A `0x69` piece carries a slice of the body of the `0x68` repair it
//!   replaces, for links whose `max_frame_bytes` cannot hold the whole
//!   repair. Pieces of a repair are sent in order; a receiver reassembles
//!   them and drops the repair when one is missing.
//!
//! FEC is outside compression, templates, chunking, bundles and end-to-end
//! sealing: it codes whatever bytes the side emits and gives back exactly
//! those bytes. Wire limits: `1 <= k <= 32`, `1 <= r <= 4`, `j < r`.
//!
//! Build features: `fec` (Reed-Solomon, up to 4 repairs per block),
//! `fec-xor` (one XOR repair per block, no GF(2^8) tables) and
//! `fec-decode-xor` (receive only: rebuilds one lost frame per block, never
//! sends). An XOR-only receiver still uses row 0 of a Reed-Solomon sender's
//! repairs, so it recovers one loss per block from any sender.
//!
//! Every side defaults to [`FecParams::AUTO`]: adaptive repairs sized for
//! the link, which start off and come on only when the measured loss
//! reaches [`FEC_ADAPT_ON_PERMILLE`] (see [`FecParams::for_link`]).

#[cfg(sedsnet_fec_rx)]
use crate::crc32::crc32;
#[cfg(sedsnet_fec_rx)]
use alloc::vec::Vec;

/// First byte of a repair frame (a marker byte no other SEDSnet frame uses).
pub const FEC_REPAIR_MARKER: u8 = 0x68;
/// First byte of a split repair piece (see the module docs).
pub const FEC_REPAIR_PIECE_MARKER: u8 = 0x69;
/// Largest block (source frames per repair group).
pub const FEC_MAX_K: u8 = 32;
/// Largest number of repair frames per block on the wire (the standard).
pub const FEC_WIRE_MAX_R: u8 = 4;
/// Largest number of repair frames per block this build sends and solves
/// (1 with `fec-xor` and `fec-decode-xor`).
#[cfg(not(sedsnet_fec_xor))]
pub const FEC_MAX_R: u8 = 4;
/// Largest number of repair frames per block this build sends and solves
/// (1 with `fec-xor` and `fec-decode-xor`).
#[cfg(sedsnet_fec_xor)]
pub const FEC_MAX_R: u8 = 1;
/// Frames a receiver keeps before it has seen a repair (armed by discovery).
pub const FEC_DEFAULT_WINDOW: u8 = 8;
/// Largest receive window (frames).
pub const FEC_MAX_WINDOW: u8 = 48;
/// Smallest `max_frame_bytes` that repairs are split for; smaller links get
/// whole repairs (and should not send any).
pub const FEC_MIN_SPLIT_FRAME: usize = 16;
/// Adaptive FEC: below this measured loss (per mille) a side sends no repairs
/// (except probe repairs, see [`FEC_PROBE_BLOCKS`]).
pub const FEC_ADAPT_OFF_PERMILLE: u16 = 20;
/// Adaptive FEC: a side that stopped sending repairs resumes at this loss.
pub const FEC_ADAPT_ON_PERMILLE: u16 = 30;
/// Adaptive FEC: above this loss a side sends one more repair per block
/// (up to [`FEC_MAX_R`]).
pub const FEC_ADAPT_HIGH_PERMILLE: u16 = 150;
/// Adaptive FEC: a side with the extra repair drops it below this loss.
pub const FEC_ADAPT_HIGH_EXIT_PERMILLE: u16 = 120;
/// Adaptive FEC: at or above this loss no affordable code recovers enough,
/// and the extra airtime only starves retransmissions: repairs stop (except
/// probes) until the loss falls below [`FEC_ADAPT_SATURATED_EXIT_PERMILLE`].
pub const FEC_ADAPT_SATURATED_PERMILLE: u16 = 350;
/// Adaptive FEC: a side stopped by saturation resumes below this loss.
pub const FEC_ADAPT_SATURATED_EXIT_PERMILLE: u16 = 300;
/// Adaptive FEC: while repairs are off a sender still sends one probe repair
/// so the peer keeps measuring the loss, at most once every this many blocks
/// and [`FEC_PROBE_INTERVAL_MS`]. A slow link probes every 8 blocks, a fast
/// one about once a second, whatever its frame rate.
pub const FEC_PROBE_BLOCKS: u8 = 8;
/// Adaptive FEC: smallest time between probe repairs (see
/// [`FEC_PROBE_BLOCKS`]).
pub const FEC_PROBE_INTERVAL_MS: u64 = 1_000;
/// Adaptive FEC: a probe block of a side with a flush deadline stays open at
/// least this long (or until full), so a slow link's probe still samples
/// several frames.
pub const FEC_PROBE_FLUSH_MS: u32 = 500;
/// [`FecParams::AUTO`] on a link without a frame limit (UART, USB, IP) or
/// with frames of 53 bytes and up: source frames per block.
pub const FEC_LINK_MAX_K: u8 = 16;
/// [`FecParams::AUTO`] on a link with a frame limit: the block size whose
/// repair still fits two frames is below this, so the link gets no repairs
/// (frames under 29 bytes, classic CAN included).
pub const FEC_LINK_MIN_K: u8 = 4;
/// [`FecParams::AUTO`]: a partial block closes after this long, well inside
/// the default hop retransmit timeout (200 ms).
pub const FEC_LINK_FLUSH_MS: u32 = 100;
/// Source frames (of blocks whose repair arrived) a receiver must see before
/// its loss estimate counts.
pub const FEC_LOSS_MIN_FRAMES: u32 = 64;
/// The loss estimate covers about the last this many such frames (its counts
/// halve when they reach it).
pub const FEC_LOSS_MEMORY_FRAMES: u32 = 512;
/// The short-term loss estimate ([`FecDecoder::recent_loss_permille`])
/// covers about the last this many frames and counts from half of it.
/// [`FecParams::AUTO`] turns repairs on when either estimate reaches
/// [`FEC_ADAPT_ON_PERMILLE`], so loss that appears on a link with repairs off
/// is seen within a few dozen probed frames.
pub const FEC_LOSS_RECENT_FRAMES: u16 = 64;
/// `FecStats::loss_permille` when no loss has been measured yet.
pub const FEC_LOSS_UNKNOWN: u16 = u16::MAX;
#[cfg(sedsnet_fec_rx)]
const TAG_BYTES: usize = 2;
#[cfg(sedsnet_fec_rx)]
const LEN_BYTES: usize = 2;
#[cfg(sedsnet_fec_rx)]
const HEAD_BYTES: usize = 4;
#[cfg(sedsnet_fec_rx)]
const CRC_BYTES: usize = 4;

/// Per-side FEC parameters. `r == 0` sends no repairs (receive only);
/// `k == 0` with `r > 0` is [`FecParams::AUTO`], the link default.
///
/// Receiving needs no parameters: any build with FEC (`fec`, `fec-xor`,
/// `fec-decode-xor`) decodes repairs. `window` only raises the number of
/// recent frames a receiver keeps (0 = automatic, `k + 4` of the sender's
/// block).
///
/// The default is [`FecParams::AUTO`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecParams {
    /// Source frames per block (1..=32); 0 with `r > 0` chooses it for the
    /// link ([`FecParams::AUTO`]).
    pub k: u8,
    /// Repair frames per block (0..=[`FEC_MAX_R`]).
    pub r: u8,
    /// Close a partly filled block after this long (ms); 0 = only when full.
    pub flush_ms: u32,
    /// Smallest receive window (frames); 0 = automatic.
    pub window: u8,
    /// Adapt the repairs sent to the measured loss (see [`adapt_repairs`]).
    pub adaptive: bool,
}

impl Default for FecParams {
    fn default() -> Self {
        Self::AUTO
    }
}

impl FecParams {
    /// No repairs: the explicit per-side off switch. The side still decodes
    /// repairs it receives.
    pub const OFF: Self = Self {
        k: 0,
        r: 0,
        flush_ms: 0,
        window: 0,
        adaptive: false,
    };
    /// The RFD900x radio default: k = 2, r = 1, flush after 400 ms, adaptive
    /// (no repairs below 2 % measured loss, two above 15 % when built with
    /// full Reed-Solomon).
    pub const RADIO: Self = Self {
        k: 2,
        r: 1,
        flush_ms: 400,
        window: 0,
        adaptive: true,
    };

    /// The default on every side: adaptive repairs chosen per link when the
    /// side is used ([`Self::for_link`]). Unlike an explicit adaptive setting
    /// it starts with repairs off and turns them on only when the measured
    /// loss reaches [`FEC_ADAPT_ON_PERMILLE`], and it sends (repairs or
    /// probes) only on a side where discovery shows exactly one live
    /// hop-local peer and that peer decodes repairs
    /// ([`crate::discovery::LINK_CAPABILITY_FEC_DECODE`]). A clean link
    /// therefore carries at most one probe repair per [`FEC_PROBE_BLOCKS`]
    /// blocks and [`FEC_PROBE_INTERVAL_MS`], and a shared bus or a peer
    /// without FEC carries none.
    ///
    /// A non-zero `flush_ms` or `window` set on top of `AUTO` overrides the
    /// link default's; `r` is the repairs per block once loss is measured.
    pub const AUTO: Self = Self {
        k: 0,
        r: 1,
        flush_ms: 0,
        window: 0,
        adaptive: true,
    };

    /// `r` repairs after every `k` frames; a partial block closes after
    /// `flush_ms` (0 = only when full). Not adaptive.
    pub const fn new(k: u8, r: u8, flush_ms: u32) -> Self {
        Self {
            k,
            r,
            flush_ms,
            window: 0,
            adaptive: false,
        }
    }

    /// The same parameters, adapting the repairs to the measured loss.
    pub const fn with_adaptive(mut self, adaptive: bool) -> Self {
        self.adaptive = adaptive;
        self
    }

    /// The same parameters with a smallest receive window.
    pub const fn with_window(mut self, window: u8) -> Self {
        self.window = window;
        self
    }

    /// Whether these are [`Self::AUTO`] (`k == 0`, `r > 0`): the link
    /// default, resolved per side with [`Self::resolve`].
    #[inline]
    pub const fn is_auto(&self) -> bool {
        self.k == 0 && self.r > 0
    }

    /// Whether a side with these parameters may send repairs (`r > 0`;
    /// [`Self::AUTO`] included).
    #[inline]
    pub const fn sends_repairs(&self) -> bool {
        self.r > 0
    }

    /// Whether this build can send with these parameters.
    pub const fn validate(&self) -> bool {
        self.k <= FEC_MAX_K && self.r <= FEC_MAX_R && self.window <= FEC_MAX_WINDOW
    }

    /// The [`Self::AUTO`] parameters of a link, from the side's
    /// `max_frame_bytes` (0 = no limit) and whether it carries compact
    /// bundles (a radio):
    ///
    /// | Link | Parameters |
    /// |---|---|
    /// | compact bundles (RFD900x radio) | [`Self::RADIO`] |
    /// | no frame limit (UART, USB CDC, TCP/UDP) or frames of 53 B and up | `k = 16, r = 1, flush 100 ms`, adaptive |
    /// | frames of 29..=52 B | `k = (max_frame_bytes - 21) / 2` (CAN FD 32 B: 5, 48 B: 13), so a repair is two frames |
    /// | frames under 29 B (classic CAN 8 B) | [`Self::OFF`]: a repair cannot be split that small |
    ///
    /// CAN FD 64 B gets `k = 16`: a repair of a full block is two 64-byte
    /// pieces.
    pub const fn for_link(max_frame_bytes: usize, compact_bundle: bool) -> Self {
        if compact_bundle {
            return Self::RADIO;
        }
        let k = if max_frame_bytes == 0 {
            FEC_LINK_MAX_K as usize
        } else {
            // Two pieces carry 2 * max_frame - 19 bytes of a body that is
            // 2k tags plus the longest frame and its 2-byte length.
            let fit = max_frame_bytes.saturating_sub(21) / 2;
            if fit < FEC_LINK_MAX_K as usize {
                fit
            } else {
                FEC_LINK_MAX_K as usize
            }
        };
        if k < FEC_LINK_MIN_K as usize {
            return Self::OFF;
        }
        Self {
            k: k as u8,
            r: 1,
            flush_ms: FEC_LINK_FLUSH_MS,
            window: 0,
            adaptive: true,
        }
    }

    /// The parameters a side uses: [`Self::for_link`] for [`Self::AUTO`]
    /// (with its `r`, and its `flush_ms` and `window` when non-zero), else
    /// `self` unchanged.
    pub const fn resolve(self, max_frame_bytes: usize, compact_bundle: bool) -> Self {
        if !self.is_auto() {
            return self;
        }
        let mut p = Self::for_link(max_frame_bytes, compact_bundle);
        if p.sends_repairs() {
            p.r = if self.r < FEC_MAX_R {
                self.r
            } else {
                FEC_MAX_R
            };
            if self.flush_ms > 0 {
                p.flush_ms = self.flush_ms;
            }
            if self.window > p.window {
                p.window = self.window;
            }
        }
        p
    }
}

/// Counters of one side's FEC sender and receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecStats {
    /// Frames added to a block (first transmissions only).
    pub protected_frames: u32,
    /// Repair frames (and pieces) sent.
    pub repair_frames_sent: u32,
    /// Bytes of repair frames sent.
    pub repair_bytes_sent: u32,
    /// Repairs per block the sender uses now (adaptive senders change it).
    pub active_repairs: u8,
    /// Repair frames (and pieces) received.
    pub repair_frames_received: u32,
    /// Lost frames rebuilt from repairs.
    pub recovered_frames: u32,
    /// Blocks with more losses than repairs received.
    pub unrecoverable_blocks: u32,
    /// Measured loss of the peer's frames (per mille), or
    /// [`FEC_LOSS_UNKNOWN`].
    pub loss_permille: u16,
}

impl Default for FecStats {
    fn default() -> Self {
        Self {
            protected_frames: 0,
            repair_frames_sent: 0,
            repair_bytes_sent: 0,
            active_repairs: 0,
            repair_frames_received: 0,
            recovered_frames: 0,
            unrecoverable_blocks: 0,
            loss_permille: FEC_LOSS_UNKNOWN,
        }
    }
}

/// The repairs an adaptive sender uses for its next block.
///
/// `base` is the configured `r`, `current` the repairs used now and `loss`
/// the measured loss in per mille (`None` = unknown, keep `base`). Below
/// [`FEC_ADAPT_OFF_PERMILLE`] the sender stops (resuming at
/// [`FEC_ADAPT_ON_PERMILLE`]); above [`FEC_ADAPT_HIGH_PERMILLE`] it sends one
/// more repair (dropping it again below [`FEC_ADAPT_HIGH_EXIT_PERMILLE`]); at
/// [`FEC_ADAPT_SATURATED_PERMILLE`] and above it stops again (resuming below
/// [`FEC_ADAPT_SATURATED_EXIT_PERMILLE`]). A stopped sender still sends a
/// probe repair now and then (see [`FEC_PROBE_BLOCKS`]) so the peer keeps
/// measuring.
pub const fn adapt_repairs(base: u8, current: u8, loss: Option<u16>) -> u8 {
    let Some(loss) = loss else {
        return base;
    };
    if base == 0 {
        return 0;
    }
    let (off_below, off_from) = if current == 0 {
        (FEC_ADAPT_ON_PERMILLE, FEC_ADAPT_SATURATED_EXIT_PERMILLE)
    } else {
        (FEC_ADAPT_OFF_PERMILLE, FEC_ADAPT_SATURATED_PERMILLE)
    };
    if loss < off_below || loss >= off_from {
        return 0;
    }
    let high_above = if current > base {
        FEC_ADAPT_HIGH_EXIT_PERMILLE
    } else {
        FEC_ADAPT_HIGH_PERMILLE
    };
    if loss >= high_above && base < FEC_MAX_R {
        return base + 1;
    }
    base
}

/// Is `bytes` a repair frame or piece?
#[inline]
pub fn is_repair(bytes: &[u8]) -> bool {
    matches!(
        bytes.first(),
        Some(&(FEC_REPAIR_MARKER | FEC_REPAIR_PIECE_MARKER))
    )
}

/// Does `frame` end in a CRC32 of its prior bytes (every SEDSnet frame does)?
#[cfg(sedsnet_fec_rx)]
#[inline]
pub fn frame_crc_ok(frame: &[u8]) -> bool {
    frame.len() > CRC_BYTES && {
        let n = frame.len() - CRC_BYTES;
        crc32(&frame[..n]).to_le_bytes() == frame[n..]
    }
}

// ---------------------------------------------------------------- GF(2^8)

#[cfg(all(sedsnet_fec_rx, not(sedsnet_fec_xor)))]
const fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    (exp, log)
}
#[cfg(all(sedsnet_fec_rx, not(sedsnet_fec_xor)))]
static GF: ([u8; 512], [u8; 256]) = gf_tables();

#[cfg(all(sedsnet_fec_rx, not(sedsnet_fec_xor)))]
#[inline(always)]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF.0[GF.1[a as usize] as usize + GF.1[b as usize] as usize]
    }
}
#[cfg(all(sedsnet_fec_rx, not(sedsnet_fec_xor)))]
#[inline]
fn gf_inv(a: u8) -> u8 {
    GF.0[255 - GF.1[a as usize] as usize]
}

/// Coefficient of source `i` in repair row `j`: Cauchy `1/(x_j + y_i)` with
/// `x_j = 255 - j`, `y_i = i`, columns scaled so row 0 is all ones.
#[cfg(all(sedsnet_fec_rx, not(sedsnet_fec_xor)))]
#[inline]
fn coeff(j: u8, i: u8) -> u8 {
    if j == 0 {
        return 1;
    }
    let c = gf_inv((255 - j) ^ i);
    let c0 = gf_inv(255 ^ i);
    gf_mul(c, gf_inv(c0))
}

// XOR-only build: only row 0 (all ones) is used.
#[cfg(sedsnet_fec_xor)]
#[inline(always)]
fn gf_mul(a: u8, _b: u8) -> u8 {
    a
}
#[cfg(sedsnet_fec_xor)]
#[inline(always)]
fn gf_inv(_a: u8) -> u8 {
    1
}
#[cfg(sedsnet_fec_xor)]
#[inline(always)]
fn coeff(_j: u8, _i: u8) -> u8 {
    1
}

/// `acc[..] ^= c * src[..]` (acc at least as long as src).
#[cfg(sedsnet_fec_rx)]
#[inline(never)]
fn mul_add(acc: &mut [u8], src: &[u8], c: u8) {
    #[cfg(sedsnet_fec_xor)]
    let _ = c;
    #[cfg(not(sedsnet_fec_xor))]
    if c != 1 {
        let lc = GF.1[c as usize] as usize;
        for (a, s) in acc.iter_mut().zip(src) {
            if *s != 0 {
                *a ^= GF.0[lc + GF.1[*s as usize] as usize];
            }
        }
        return;
    }
    for (a, s) in acc.iter_mut().zip(src) {
        *a ^= *s;
    }
}

/// `buf[..] = c * buf[..]`.
#[cfg(sedsnet_fec_rx)]
fn scale(buf: &mut [u8], c: u8) {
    if c != 1 {
        for b in buf.iter_mut() {
            *b = gf_mul(*b, c);
        }
    }
}

#[cfg(sedsnet_fec_rx)]
#[inline]
fn tag_of(frame: &[u8]) -> [u8; 2] {
    let n = frame.len();
    if n >= TAG_BYTES {
        [frame[n - 2], frame[n - 1]]
    } else {
        [0, 0]
    }
}

#[cfg(feature = "fec")]
fn put_uleb(out: &mut Vec<u8>, mut v: usize) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

#[cfg(sedsnet_fec_rx)]
fn get_uleb(buf: &[u8], off: &mut usize) -> Option<usize> {
    let mut v = 0usize;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*off)?;
        *off += 1;
        v |= usize::from(b & 0x7F).checked_shl(shift)?;
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 21 {
            return None;
        }
    }
}

#[cfg(feature = "fec")]
fn seal(frame: &mut Vec<u8>) {
    let crc = crc32(frame);
    frame.extend_from_slice(&crc.to_le_bytes());
}

// ---------------------------------------------------------------- encoder

/// Sender half: accumulates parity as frames leave, no source copies kept.
#[cfg(feature = "fec")]
#[derive(Debug)]
pub struct FecEncoder {
    params: FecParams,
    active_r: u8,
    block_r: u8,
    block: u8,
    count: u8,
    opened_ms: u64,
    /// Blocks closed since the last block with repairs (saturating).
    since_probe: u8,
    /// When the last block with repairs opened (or the first frame came).
    probe_ms: Option<u64>,
    /// Send no repairs and no probes from the next block on.
    muted: bool,
    tags: Vec<u8>,
    acc: Vec<Vec<u8>>,
    stats: FecStats,
}

#[cfg(feature = "fec")]
impl FecEncoder {
    /// An encoder for `params` (clamped to this build's limits).
    pub fn new(mut params: FecParams) -> Self {
        params.k = params.k.min(FEC_MAX_K);
        params.r = params.r.min(FEC_MAX_R);
        Self {
            params,
            active_r: params.r,
            block_r: 0,
            block: 0,
            count: 0,
            opened_ms: 0,
            since_probe: 0,
            probe_ms: None,
            muted: false,
            tags: Vec::new(),
            acc: Vec::new(),
            stats: FecStats::default(),
        }
    }

    /// The parameters in use.
    pub fn params(&self) -> FecParams {
        self.params
    }

    /// Frames in the open block.
    pub fn pending(&self) -> u8 {
        self.count
    }

    /// Repairs per block from the next block on (adaptive senders, see
    /// [`adapt_repairs`]); clamped to [`FEC_MAX_R`].
    pub fn set_active_repairs(&mut self, r: u8) {
        self.active_r = r.min(FEC_MAX_R);
    }

    /// Repairs per block the next block uses.
    pub fn active_repairs(&self) -> u8 {
        self.active_r
    }

    /// Whether an adaptive encoder with repairs off would send a probe
    /// repair with a block opened at `now_ms`: at least [`FEC_PROBE_BLOCKS`]
    /// blocks and [`FEC_PROBE_INTERVAL_MS`] after the last block with
    /// repairs (or after the first frame).
    pub fn probe_due(&self, now_ms: u64) -> bool {
        self.params.adaptive
            && self.since_probe >= FEC_PROBE_BLOCKS
            && self
                .probe_ms
                .is_none_or(|at| now_ms.saturating_sub(at) >= FEC_PROBE_INTERVAL_MS)
    }

    /// Send no repairs (and no probes) from the next block on, while
    /// `muted`; blocks are still counted.
    pub fn set_muted(&mut self, muted: bool) {
        self.muted = muted;
    }

    /// Sender counters (the receive fields are zero).
    pub fn stats(&self) -> FecStats {
        FecStats {
            active_repairs: self.active_r,
            ..self.stats
        }
    }

    /// Add a frame just sent. Returns `true` when the block is full and its
    /// repairs should be sent now ([`Self::emit_repairs`]).
    #[inline(never)]
    pub fn protect(&mut self, frame: &[u8], now_ms: u64) -> bool {
        if !self.params.sends_repairs() || frame.len() > u16::MAX as usize || is_repair(frame) {
            return false;
        }
        if self.count == 0 {
            self.opened_ms = now_ms;
            if self.probe_ms.is_none() {
                self.probe_ms = Some(now_ms);
            }
            // An adaptive sender with repairs off still probes, so the
            // peer keeps measuring the loss.
            self.block_r = if self.muted {
                0
            } else if self.active_r == 0 {
                u8::from(self.probe_due(now_ms))
            } else {
                self.active_r
            };
            if self.block_r > 0 {
                self.since_probe = 0;
                self.probe_ms = Some(now_ms);
            }
            if self.acc.len() != usize::from(self.block_r) {
                self.acc.resize_with(usize::from(self.block_r), Vec::new);
            }
        }
        self.stats.protected_frames = self.stats.protected_frames.wrapping_add(1);
        if self.block_r > 0 {
            let sym = LEN_BYTES + frame.len();
            let len = (frame.len() as u16).to_le_bytes();
            let i = self.count;
            for (j, acc) in self.acc.iter_mut().enumerate() {
                if acc.len() < sym {
                    acc.resize(sym, 0);
                }
                let c = coeff(j as u8, i);
                mul_add(&mut acc[..LEN_BYTES], &len, c);
                mul_add(&mut acc[LEN_BYTES..], frame, c);
            }
            self.tags.extend_from_slice(&tag_of(frame));
        }
        self.count += 1;
        self.count >= self.params.k
    }

    /// Whether the open block has repairs that wait for its flush deadline
    /// (a block without repairs simply closes with the next frame).
    pub fn awaits_flush(&self) -> bool {
        self.count > 0 && self.block_r > 0 && self.params.flush_ms > 0
    }

    /// Is a partly filled block past its flush deadline? A probe block
    /// (repairs off) stays open at least [`FEC_PROBE_FLUSH_MS`].
    pub fn due(&self, now_ms: u64) -> bool {
        let mut flush = self.params.flush_ms;
        if self.active_r == 0 && self.block_r > 0 {
            flush = flush.max(FEC_PROBE_FLUSH_MS);
        }
        self.count > 0
            && self.params.flush_ms > 0
            && now_ms.saturating_sub(self.opened_ms) >= u64::from(flush)
    }

    /// Close the open block (full or not) and hand each repair frame to `send`.
    pub fn emit_repairs<E>(&mut self, send: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
        self.emit_repairs_split(0, send)
    }

    /// Like [`Self::emit_repairs`], splitting each repair longer than
    /// `max_frame` bytes into `0x69` pieces of at most `max_frame` bytes
    /// (0 = never split; below [`FEC_MIN_SPLIT_FRAME`] repairs stay whole).
    #[inline(never)]
    pub fn emit_repairs_split<E>(
        &mut self,
        max_frame: usize,
        mut send: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        if self.count == 0 {
            return Ok(());
        }
        let r = self.block_r;
        let mut result = Ok(());
        let mut frame = Vec::new();
        for (j, acc) in self.acc.iter_mut().enumerate() {
            let head = [self.block, self.count, (r << 4) | j as u8];
            let body_len = self.tags.len() + acc.len();
            let whole = HEAD_BYTES + body_len + CRC_BYTES;
            let mut off = 0usize;
            while result.is_ok() && (off < body_len || off == 0) {
                frame.clear();
                let split = max_frame >= FEC_MIN_SPLIT_FRAME && whole > max_frame;
                frame.push(if split {
                    FEC_REPAIR_PIECE_MARKER
                } else {
                    FEC_REPAIR_MARKER
                });
                frame.extend_from_slice(&head);
                let end = if split {
                    put_uleb(&mut frame, off);
                    if off == 0 {
                        put_uleb(&mut frame, body_len);
                    }
                    (off + max_frame - frame.len() - CRC_BYTES).min(body_len)
                } else {
                    body_len
                };
                let tags_len = self.tags.len();
                if off < tags_len {
                    frame.extend_from_slice(&self.tags[off..end.min(tags_len)]);
                }
                if end > tags_len {
                    frame.extend_from_slice(&acc[off.max(tags_len) - tags_len..end - tags_len]);
                }
                seal(&mut frame);
                self.stats.repair_frames_sent = self.stats.repair_frames_sent.wrapping_add(1);
                self.stats.repair_bytes_sent = self
                    .stats
                    .repair_bytes_sent
                    .wrapping_add(frame.len() as u32);
                result = send(&frame);
                off = end.max(1);
            }
            acc.clear();
        }
        self.tags.clear();
        self.count = 0;
        self.block = self.block.wrapping_add(1);
        self.since_probe = self.since_probe.saturating_add(1);
        result
    }
}

// ---------------------------------------------------------------- decoder

#[cfg(sedsnet_fec_rx)]
#[derive(Debug)]
struct Repair {
    row: u8,
    parity: Vec<u8>,
}

/// Reassembly of one split repair (pieces arrive in order).
#[cfg(sedsnet_fec_rx)]
#[derive(Debug)]
struct Pieces {
    head: [u8; 3],
    total: usize,
    body: Vec<u8>,
}

/// Receiver half: keeps recent frames and the open block's repairs.
#[cfg(sedsnet_fec_rx)]
#[derive(Debug)]
pub struct FecDecoder {
    min_window: usize,
    window: usize,
    /// Largest block seen (a flushed partial block is smaller).
    max_k: u8,
    /// Oldest first.
    recent: Vec<Vec<u8>>,
    /// Block key (block, k, first tag) of `repairs` and of the loss sample.
    block_key: u32,
    block_tags: Vec<u8>,
    /// The open block could be seen whole: it counts as a loss sample and,
    /// when it cannot be rebuilt, as unrecoverable.
    block_sampled: bool,
    repairs: Vec<Repair>,
    pieces: Option<Pieces>,
    /// Loss estimate: frames missing when their block's first repair
    /// arrived, out of `expected` (both halve at FEC_LOSS_MEMORY_FRAMES).
    lost: u32,
    expected: u32,
    /// Frames recorded since this decoder started (saturating): a block
    /// with more frames than this may have started before it, so its
    /// missing frames are not a loss sample.
    recorded: u8,
    /// Short-term loss estimate (halves at FEC_LOSS_RECENT_FRAMES).
    recent_lost: u16,
    recent_expected: u16,
    stats: FecStats,
}

#[cfg(sedsnet_fec_rx)]
impl FecDecoder {
    /// A decoder keeping at least `window` recent frames (0 =
    /// [`FEC_DEFAULT_WINDOW`] until the first repair sizes it to `k + 4`).
    pub fn new(window: u8) -> Self {
        let min_window = usize::from(window.min(FEC_MAX_WINDOW));
        Self {
            min_window,
            window: if min_window == 0 {
                usize::from(FEC_DEFAULT_WINDOW)
            } else {
                min_window
            },
            max_k: 0,
            recent: Vec::new(),
            block_key: u32::MAX,
            block_tags: Vec::new(),
            block_sampled: false,
            repairs: Vec::new(),
            pieces: None,
            lost: 0,
            expected: 0,
            recorded: 0,
            recent_lost: 0,
            recent_expected: 0,
            stats: FecStats::default(),
        }
    }

    /// Frames kept for recovery now.
    pub fn window(&self) -> usize {
        self.window
    }

    /// Lost frames rebuilt so far.
    pub fn recovered(&self) -> u32 {
        self.stats.recovered_frames
    }

    /// Blocks with more losses than repairs.
    pub fn unrecoverable(&self) -> u32 {
        self.stats.unrecoverable_blocks
    }

    /// Measured loss of the sender's frames (per mille) over about the last
    /// [`FEC_LOSS_MEMORY_FRAMES`] frames of repaired blocks, once
    /// [`FEC_LOSS_MIN_FRAMES`] were seen.
    pub fn loss_permille(&self) -> Option<u16> {
        (self.expected >= FEC_LOSS_MIN_FRAMES)
            .then(|| (self.lost.saturating_mul(1000) / self.expected).min(1000) as u16)
    }

    /// Measured loss (per mille) over about the last
    /// [`FEC_LOSS_RECENT_FRAMES`] frames of repaired blocks, once half as
    /// many were seen: quick to rise when loss appears, noisy.
    pub fn recent_loss_permille(&self) -> Option<u16> {
        (self.recent_expected >= FEC_LOSS_RECENT_FRAMES / 2).then(|| {
            (u32::from(self.recent_lost) * 1000 / u32::from(self.recent_expected)).min(1000) as u16
        })
    }

    /// Receiver counters (the send fields are zero).
    pub fn stats(&self) -> FecStats {
        FecStats {
            loss_permille: self.loss_permille().unwrap_or(FEC_LOSS_UNKNOWN),
            ..self.stats
        }
    }

    /// Record a received source frame. A frame whose CRC failed is a loss:
    /// do not record it (a damaged frame recorded anyway only makes its own
    /// block unrecoverable, because every rebuilt frame is CRC-checked).
    pub fn accept_source(&mut self, frame: &[u8]) {
        // A rebuilt frame re-enters RX after it was recorded: keep one copy.
        if frame.len() <= TAG_BYTES
            || is_repair(frame)
            || self.recent.last().is_some_and(|f| f[..] == *frame)
        {
            return;
        }
        self.recorded = self.recorded.saturating_add(1);
        if self.recent.len() < self.window {
            self.recent.push(frame.to_vec());
        } else {
            let mut slot = self.recent.remove(0);
            slot.clear();
            slot.extend_from_slice(frame);
            self.recent.push(slot);
        }
    }

    fn find(&self, tag: [u8; 2]) -> Option<&[u8]> {
        // Newest first: the most recent frame with the tag.
        self.recent
            .iter()
            .rev()
            .find(|f| tag_of(f) == tag)
            .map(Vec::as_slice)
    }

    /// Process a repair frame or piece; each rebuilt frame (CRC-checked) goes
    /// to `out`. Other bytes are ignored.
    #[inline(never)]
    pub fn accept_repair(&mut self, bytes: &[u8], mut out: impl FnMut(&[u8])) {
        if !is_repair(bytes) || bytes.len() < HEAD_BYTES + CRC_BYTES || !frame_crc_ok(bytes) {
            return;
        }
        self.stats.repair_frames_received = self.stats.repair_frames_received.wrapping_add(1);
        let head = [bytes[1], bytes[2], bytes[3]];
        let end = bytes.len() - CRC_BYTES;
        if bytes[0] == FEC_REPAIR_MARKER {
            self.pieces = None;
            self.repair(head, &bytes[HEAD_BYTES..end], &mut out);
            return;
        }
        let mut off = HEAD_BYTES;
        let Some(at) = get_uleb(bytes, &mut off) else {
            return;
        };
        if at == 0 {
            let Some(total) = get_uleb(bytes, &mut off) else {
                return;
            };
            // The largest body a sender splits: the tags of a full block,
            // the length and the symbol of a frame `protect` accepts.
            const MAX_BODY: usize = FEC_MAX_K as usize * TAG_BYTES + LEN_BYTES + u16::MAX as usize;
            let mut body = Vec::new();
            if total > MAX_BODY || body.try_reserve_exact(total).is_err() {
                self.pieces = None;
                return;
            }
            self.pieces = Some(Pieces { head, total, body });
        }
        let Some(p) = self.pieces.as_mut() else {
            return;
        };
        if p.head != head || at != p.body.len() || off > end || at + (end - off) > p.total {
            // A piece went missing (or belongs to another repair).
            if at > p.body.len() || p.head != head {
                self.pieces = None;
            }
            return;
        }
        p.body.extend_from_slice(&bytes[off..end]);
        if p.body.len() == p.total
            && let Some(p) = self.pieces.take()
        {
            self.repair(p.head, &p.body, &mut out);
        }
    }

    fn repair(&mut self, head: [u8; 3], body: &[u8], out: &mut dyn FnMut(&[u8])) {
        let [block, k, rj] = head;
        let (r, row) = (rj >> 4, rj & 0x0F);
        let tags_end = usize::from(k) * TAG_BYTES;
        if k == 0
            || k > FEC_MAX_K
            || row >= r
            || r > FEC_WIRE_MAX_R
            || tags_end + LEN_BYTES > body.len()
        {
            return;
        }
        // The window the block's frames arrived in.
        let held = self.window;
        self.max_k = self.max_k.max(k);
        let window = usize::from(self.max_k)
            .saturating_add(4)
            .max(self.min_window)
            .min(usize::from(FEC_MAX_WINDOW));
        if window != self.window {
            self.window = window;
            let excess = self.recent.len().saturating_sub(window);
            self.recent.drain(..excess);
        }
        let (tags, parity) = body.split_at(tags_end);
        let tag = |i: u8| [tags[2 * i as usize], tags[2 * i as usize + 1]];
        // Missing sources of this block (more than FEC_MAX_R cannot be rebuilt).
        let mut missing = [0u8; FEC_MAX_R as usize];
        let mut m = 0usize;
        let mut lost = 0u32;
        for i in 0..k {
            if self.find(tag(i)).is_none() {
                if m < missing.len() {
                    missing[m] = i;
                }
                m += 1;
                lost += 1;
            }
        }
        let key = u32::from_le_bytes([block, k, tags[0], tags[1]]);
        let last_row = row + 1 == r;
        if key != self.block_key || self.block_tags != tags {
            // The first repair of a block: one loss sample, unless the
            // block may have started before this decoder recorded frames
            // (it was started by this very repair) or is longer than the
            // window its frames arrived in (a sender's first larger block):
            // its frames may be missing without being lost.
            self.block_key = key;
            self.block_tags.clear();
            self.block_tags.extend_from_slice(tags);
            self.repairs.clear();
            self.block_sampled = self.recorded >= k && usize::from(k) <= held;
            if self.block_sampled {
                self.lost += lost;
                self.expected += u32::from(k);
                if self.expected >= FEC_LOSS_MEMORY_FRAMES {
                    self.lost /= 2;
                    self.expected /= 2;
                }
                self.recent_lost += lost as u16;
                self.recent_expected += u16::from(k);
                if self.recent_expected >= FEC_LOSS_RECENT_FRAMES {
                    self.recent_lost /= 2;
                    self.recent_expected /= 2;
                }
            }
        }
        if m == 0 {
            self.repairs.clear();
            return;
        }
        if m > missing.len() || row >= FEC_MAX_R || self.repairs.iter().any(|p| p.row == row) {
            if last_row && m > 0 {
                self.note_unrecoverable();
            }
            return;
        }
        self.repairs.push(Repair {
            row,
            parity: parity.to_vec(),
        });
        if self.repairs.len() < m {
            if last_row {
                self.note_unrecoverable();
            }
            return;
        }
        let missing = &missing[..m];
        let mut repairs = core::mem::take(&mut self.repairs);
        let rows = &mut repairs[..m];
        // Residuals: parity minus the received sources' contributions.
        let mut a = [[0u8; FEC_MAX_R as usize]; FEC_MAX_R as usize];
        for (t, p) in rows.iter_mut().enumerate() {
            for i in 0..k {
                if missing.contains(&i) {
                    continue;
                }
                let Some(src) = self.find(tag(i)) else { return };
                if LEN_BYTES + src.len() > p.parity.len() {
                    self.note_unrecoverable();
                    return;
                }
                let c = coeff(p.row, i);
                mul_add(
                    &mut p.parity[..LEN_BYTES],
                    &(src.len() as u16).to_le_bytes(),
                    c,
                );
                mul_add(&mut p.parity[LEN_BYTES..], src, c);
            }
            for (u, &i) in missing.iter().enumerate() {
                a[t][u] = coeff(p.row, i);
            }
        }
        // Solve A x = residual in place (Gauss-Jordan over GF(2^8)).
        for col in 0..m {
            let Some(piv) = (col..m).find(|&t| a[t][col] != 0) else {
                return;
            };
            a.swap(col, piv);
            rows.swap(col, piv);
            let inv = gf_inv(a[col][col]);
            for v in a[col].iter_mut() {
                *v = gf_mul(*v, inv);
            }
            scale(&mut rows[col].parity, inv);
            #[allow(clippy::needless_range_loop)]
            for t in 0..m {
                let f = a[t][col];
                if t == col || f == 0 {
                    continue;
                }
                let pivot = a[col];
                for (x, y) in a[t].iter_mut().zip(pivot) {
                    *x ^= gf_mul(f, y);
                }
                let (lo, hi) = rows.split_at_mut(t.max(col));
                let (dst, src) = if t < col {
                    (&mut lo[t], &hi[0])
                } else {
                    (&mut hi[0], &lo[col])
                };
                mul_add(&mut dst.parity, &src.parity, f);
            }
        }
        let mut bad = false;
        for p in rows.iter() {
            let sym = &p.parity;
            let len = usize::from(u16::from_le_bytes([sym[0], sym[1]]));
            let frame = sym.get(LEN_BYTES..LEN_BYTES + len).unwrap_or(&[]);
            if frame_crc_ok(frame) {
                self.stats.recovered_frames = self.stats.recovered_frames.wrapping_add(1);
                self.accept_source(frame);
                out(frame);
            } else {
                bad = true;
            }
        }
        if bad {
            self.note_unrecoverable();
        }
    }

    fn note_unrecoverable(&mut self) {
        if !self.block_sampled {
            return;
        }
        self.stats.unrecoverable_blocks = self.stats.unrecoverable_blocks.wrapping_add(1);
    }
}

#[cfg(all(test, feature = "fec"))]
mod tests;
