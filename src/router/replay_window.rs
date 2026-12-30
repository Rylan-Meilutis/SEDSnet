//! Per-source anti-replay windows over every application frame.
//!
//! Every application frame, best-effort or reliable, carries its originating
//! router's [`ReliableOrigin`]: a boot epoch and a sequence number from one
//! counter per router (every type, destination and reliability class). A
//! receiver keeps, per source address,
//! the highest sequence it has accepted and a bitmap of the
//! [`RX_REPLAY_WINDOW`](crate::config::RX_REPLAY_WINDOW) sequences at and below
//! it (as in IPsec/DTLS anti-replay). A copy whose bit is set is a duplicate,
//! however late, whichever path, retransmit or replay it came from. A frame
//! below the window floor is stale. A new epoch means the source restarted:
//! its window starts again, and the old one is kept for the previous epoch
//! (one more window per source that ever changed epoch); frames of older
//! epochs are new. (For a source that seals, a build with `cryptography`
//! remembers the epochs of its earlier runs: their recorded frames start
//! nothing, see `SealedSource`.)
//!
//! Stale is not a drop. Plaintext frames carry no authentication, so one
//! injected frame carrying a victim's source address can move its window: a
//! new epoch, a sequence far ahead or a late timestamp. (A build with
//! `cryptography` lets only frames that open move the window of a source
//! that seals, see [`RxTrust`]; this paragraph is about everything else.) Were stale frames
//! dropped, every later genuine frame of the victim would be stale until it
//! rebooted (a forged epoch now only moves the genuine one to the
//! previous-epoch window, where its frames are still new). The router
//! therefore judges a stale frame by its packet ID (the recent-ID caches)
//! like a frame without an origin: a copy it remembers is a duplicate,
//! anything else is delivered. Only a frame whose own (epoch, sequence) is
//! marked is a duplicate by origin. A genuine restart is still recognised at
//! its first frame, with no delay. The cost, for plaintext and sealed frames
//! alike: a stale copy the ID caches no longer hold (one lagging more than
//! the window, a copy from a board's previous run that reused its epoch, or
//! a recorded plaintext frame replayed later) is delivered a second time, so
//! the application's own interlocks must refuse a command that is not valid
//! in its current state.
//!
//! A source that restarts with its previous epoch (an embedded board without
//! boot entropy, see [`set_boot_entropy`]) is recognised by time: every copy
//! of a frame keeps the timestamp it was stamped with, so a frame judged a
//! duplicate or stale whose timestamp is newer than every frame accepted from
//! that source cannot be a copy, and the window restarts at it.

use crate::wire_format::ReliableOrigin;
use alloc::vec::Vec;

const WINDOW: usize = crate::config::RX_REPLAY_WINDOW;
const WORDS: usize = WINDOW / 64;
const _: () = assert!(
    WINDOW >= 128 && WINDOW <= 16_384 && WINDOW.is_power_of_two(),
    "RX_REPLAY_WINDOW must be a power of two from 128 to 16384"
);

/// The verdict on a reliable frame's origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReplayVerdict {
    /// Not seen before: deliver it (now marked).
    New,
    /// Already accepted: do not deliver again; receipt it as before.
    Duplicate,
    /// Below the window floor or from the source's previous epoch: the
    /// caller judges the frame by packet ID (see the module documentation).
    Stale,
    /// Every source slot is in use by a source heard within
    /// `RX_REPLAY_IDLE_MS`: the caller judges the frame by packet ID instead.
    Deferred,
}

/// An application frame's source address, origin and timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RemoteOrigin {
    pub(crate) source: u32,
    pub(crate) origin: ReliableOrigin,
    pub(crate) timestamp_ms: u64,
}

impl RemoteOrigin {
    /// The origin of a parsed frame (`None` when it carries none).
    #[inline]
    pub(crate) fn of_frame(info: &crate::wire_format::RoutingFrameInfo<'_>) -> Option<Self> {
        Some(Self {
            origin: info.origin(&[])?,
            source: info.envelope.source_address,
            timestamp_ms: info.envelope.timestamp_ms,
        })
    }
}

struct ReplayPeer {
    source: u32,
    epoch: u16,
    prev_epoch: u16,
    hwm: u16,
    last_ms: u64,
    /// Newest timestamp of a frame accepted in this epoch.
    max_ts: u64,
    /// After a restart with the same epoch: the previous run's newest
    /// timestamp. Frames stamped at or before it are that run's copies.
    /// 0: none.
    old_run_ts: u64,
    /// Ring bitmap (RFC 6479): sequence `s` is bit `s % 64` of word
    /// `(s / 64) % WORDS`. The word holding `hwm` and the `WORDS - 1` words
    /// before it are live; a sequence in an older block is below the floor.
    bits: [u64; WORDS],
    /// The window of `prev_epoch`, kept when the source changed epoch
    /// (allocated at the first change, reused after): its frames are judged
    /// exactly, so a forged new epoch cannot silence the genuine one and a
    /// genuine restart's late copies stay duplicates.
    prev: Option<alloc::boxed::Box<PrevWindow>>,
}

/// The window of a source's previous epoch.
struct PrevWindow {
    hwm: u16,
    bits: [u64; WORDS],
    /// Newest timestamp of a frame accepted in that epoch.
    #[cfg(feature = "cryptography")]
    max_ts: u64,
}

/// Epochs of a sealing source whose windows are gone, remembered (with the
/// newest timestamp accepted in each) so a recorded frame of one cannot
/// start the source's window again: [`EPOCH_HISTORY`] of them, the oldest
/// forgotten first.
#[cfg(feature = "cryptography")]
const EPOCH_HISTORY: usize = 4;

/// A source a sealed frame has opened from (see `ReplayTable::sealed`).
#[cfg(feature = "cryptography")]
struct SealedSource {
    source: u32,
    /// Remembered epochs; 0 (never drawn) marks a free entry.
    epochs: [u16; EPOCH_HISTORY],
    /// The newest timestamp accepted in each.
    newest: [u64; EPOCH_HISTORY],
    /// The entry written next.
    next: u8,
}

#[cfg(feature = "cryptography")]
impl SealedSource {
    /// Remember that `epoch`'s window, newest timestamp `max_ts`, is gone.
    fn remember(&mut self, epoch: u16, max_ts: u64) {
        if epoch == 0 {
            return;
        }
        if let Some(i) = self.epochs.iter().position(|e| *e == epoch) {
            self.newest[i] = self.newest[i].max(max_ts);
            return;
        }
        self.epochs[usize::from(self.next)] = epoch;
        self.newest[usize::from(self.next)] = max_ts;
        self.next = ((usize::from(self.next) + 1) % EPOCH_HISTORY) as u8;
    }

    /// The newest timestamp of `epoch`'s remembered run (0: not
    /// remembered). A window started again in that epoch takes it as its
    /// `old_run_ts`: that run's frames are judged by packet ID, never new.
    fn run_newest(&self, epoch: u16) -> u64 {
        self.epochs
            .iter()
            .zip(&self.newest)
            .find(|(e, _)| **e == epoch)
            .map_or(0, |(_, newest)| *newest)
    }

    /// Whether a frame of `epoch` stamped `ts` belongs to a remembered run:
    /// one of its epochs, and no newer than anything accepted in it (a
    /// newer frame is a later boot that drew that epoch again).
    fn is_old_run(&self, epoch: u16, ts: u64) -> bool {
        self.epochs
            .iter()
            .zip(&self.newest)
            .any(|(e, newest)| *e == epoch && ts <= *newest)
    }
}

/// The entry of `source` among the sealing sources, if it is one.
#[cfg(feature = "cryptography")]
fn sealing(sealed: &mut [SealedSource], source: u32) -> Option<&mut SealedSource> {
    sealed.iter_mut().find(|s| s.source == source)
}

/// A sequence's 64-frame block; blocks wrap with the sequence (65536 is a
/// multiple of 64).
#[inline]
fn block(seq: u16) -> u16 {
    seq >> 6
}

impl ReplayPeer {
    fn start(source: u32, origin: ReliableOrigin, ts: u64, prev_epoch: u16, now_ms: u64) -> Self {
        let mut peer = Self {
            source,
            epoch: origin.epoch,
            prev_epoch,
            hwm: origin.seq,
            last_ms: now_ms,
            max_ts: ts,
            old_run_ts: 0,
            bits: [0; WORDS],
            prev: None,
        };
        peer.mark(origin.seq);
        peer
    }

    #[inline]
    fn slot(seq: u16) -> (usize, u64) {
        (usize::from(block(seq)) % WORDS, 1u64 << (seq % 64))
    }

    #[inline]
    fn mark(&mut self, seq: u16) {
        let (word, bit) = Self::slot(seq);
        self.bits[word] |= bit;
    }

    fn check(&mut self, seq: u16) -> ReplayVerdict {
        window_check(&mut self.hwm, &mut self.bits, seq)
    }

    fn forget(&mut self, seq: u16) {
        window_forget(self.hwm, &mut self.bits, seq);
    }

    /// The source restarted with `origin`'s new epoch: a fresh window, and
    /// the current one kept as the previous epoch's.
    ///
    /// For a sealing source (`sealing`) the window kept is the one whose
    /// newest frame is newer, the current or the previous epoch's, and the
    /// epoch whose window goes is remembered there: frames stamped with
    /// network time make the genuine current run the newer one, so recorded
    /// frames of two earlier boots in a row cannot push its window out.
    /// This holds only while the source's clock moves forward: a source
    /// stamping uptime, or one whose clock stepped back, can have recorded
    /// frames of a run not remembered here stamped later than its current
    /// run, and two of them in a row push the current run's window out.
    fn restart(
        &mut self,
        origin: ReliableOrigin,
        ts: u64,
        now_ms: u64,
        #[cfg(feature = "cryptography")] sealing: Option<&mut SealedSource>,
    ) {
        // A remembered run of the new epoch (a boot that drew it again)
        // stays judged by packet ID.
        #[cfg(feature = "cryptography")]
        let old_run_ts = sealing.as_ref().map_or(0, |s| s.run_newest(origin.epoch));
        #[cfg(feature = "cryptography")]
        if let Some(sealing) = sealing {
            if self.prev.as_ref().is_some_and(|p| p.max_ts > self.max_ts) {
                // The previous epoch's run is the newer: kept as it is.
                sealing.remember(self.epoch, self.max_ts);
                let prev = self.prev.take();
                let prev_epoch = self.prev_epoch;
                *self = ReplayPeer::start(self.source, origin, ts, prev_epoch, now_ms);
                self.prev = prev;
                self.old_run_ts = old_run_ts;
                return;
            }
            if let Some(prev) = self.prev.as_deref() {
                sealing.remember(self.prev_epoch, prev.max_ts);
            }
        }
        let mut prev = self.prev.take().unwrap_or_else(|| {
            alloc::boxed::Box::new(PrevWindow {
                hwm: 0,
                bits: [0; WORDS],
                #[cfg(feature = "cryptography")]
                max_ts: 0,
            })
        });
        prev.hwm = self.hwm;
        prev.bits = self.bits;
        #[cfg(feature = "cryptography")]
        {
            prev.max_ts = self.max_ts;
        }
        let prev_epoch = self.epoch;
        *self = ReplayPeer::start(self.source, origin, ts, prev_epoch, now_ms);
        self.prev = Some(prev);
        #[cfg(feature = "cryptography")]
        {
            self.old_run_ts = old_run_ts;
        }
    }
}

fn window_check(hwm: &mut u16, bits: &mut [u64; WORDS], seq: u16) -> ReplayVerdict {
    // Serial-number arithmetic (RFC 1982): sequences wrap at 2^16 (0 is
    // never sent, which only shortens one step of the wrap).
    if (seq.wrapping_sub(*hwm) as i16) > 0 {
        // Clear the blocks the window moves into (at most all of them).
        let entered = usize::from(block(seq).wrapping_sub(block(*hwm)) & 0x3FF);
        let mut b = block(*hwm);
        for _ in 0..entered.min(WORDS) {
            b = b.wrapping_add(1);
            bits[usize::from(b & 0x3FF) % WORDS] = 0;
        }
        *hwm = seq;
        let (word, bit) = ReplayPeer::slot(seq);
        bits[word] |= bit;
        return ReplayVerdict::New;
    }
    let behind = usize::from(block(*hwm).wrapping_sub(block(seq)) & 0x3FF);
    if behind >= WORDS {
        return ReplayVerdict::Stale;
    }
    let (word, bit) = ReplayPeer::slot(seq);
    if bits[word] & bit != 0 {
        return ReplayVerdict::Duplicate;
    }
    bits[word] |= bit;
    ReplayVerdict::New
}

fn window_forget(hwm: u16, bits: &mut [u64; WORDS], seq: u16) {
    let behind = usize::from(block(hwm).wrapping_sub(block(seq)) & 0x3FF);
    if (seq.wrapping_sub(hwm) as i16) <= 0 && behind < WORDS {
        let (word, bit) = ReplayPeer::slot(seq);
        bits[word] &= !bit;
    }
}

/// Anti-replay windows of every source this router accepts reliable frames
/// from (at most `RX_REPLAY_PEERS`, allocated as sources appear).
#[derive(Default)]
pub(super) struct ReplayTable {
    peers: Vec<ReplayPeer>,
    pub(super) stats: crate::diagnostics::AntiReplayStats,
    /// Sources a sealed frame has opened from (at most `RX_REPLAY_PEERS`,
    /// kept when their window is given to another source): only their
    /// frames that open move their window (see `RxTrust`). The list never
    /// shrinks: sealing sources beyond it are counted in
    /// `sealed_sources_untracked` and treated as plain sources (any frame
    /// moves their window, no epochs remembered).
    #[cfg(feature = "cryptography")]
    sealed: Vec<SealedSource>,
}

/// How far a received application frame is to be trusted with its source's
/// window (only a build with `cryptography` tells these apart; without it
/// every frame is `Plain`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "cryptography"), allow(dead_code))]
pub(super) enum RxTrust {
    /// Plaintext from a source not known to seal, or any frame in a build
    /// without `cryptography`: judged by its source's window.
    Plain,
    /// Sealed, opened here: authenticated, origin included.
    Opened,
    /// Sealed, and this router has no cryptography to open it (a keyless
    /// relay): judged by the window, but a duplicate verdict is confirmed
    /// by the frame's sealed bytes, so a frame played ahead under the next
    /// origin cannot make the genuine one a copy.
    Unverified,
    /// Must not move any window: plaintext from a source that seals, or of
    /// a type that must be sealed, and sealed frames that do not open here.
    /// Judged by packet ID alone.
    Untrusted,
}

impl ReplayTable {
    #[inline(never)]
    pub(super) fn check(&mut self, remote: RemoteOrigin, now_ms: u64) -> ReplayVerdict {
        let verdict = self.check_inner(remote, now_ms);
        match verdict {
            ReplayVerdict::New => {}
            ReplayVerdict::Duplicate => self.stats.duplicates += 1,
            ReplayVerdict::Stale => self.stats.stale += 1,
            ReplayVerdict::Deferred => self.stats.deferred += 1,
        }
        verdict
    }

    fn check_inner(&mut self, remote: RemoteOrigin, now_ms: u64) -> ReplayVerdict {
        let RemoteOrigin {
            source,
            origin,
            timestamp_ms: ts,
        } = remote;
        if let Some(peer) = self.peers.iter_mut().find(|p| p.source == source) {
            peer.last_ms = now_ms;
            if origin.epoch == peer.epoch {
                if peer.old_run_ts != 0 && ts <= peer.old_run_ts {
                    return ReplayVerdict::Stale;
                }
                let verdict = peer.check(origin.seq);
                if verdict == ReplayVerdict::New {
                    peer.max_ts = peer.max_ts.max(ts);
                    return verdict;
                }
                if ts <= peer.max_ts {
                    return verdict;
                }
                // Newer than anything accepted from the source, so not a
                // copy: it restarted with the same epoch.
                let old_run_ts = peer.max_ts;
                let prev = peer.prev.take();
                *peer = ReplayPeer::start(source, origin, ts, peer.prev_epoch, now_ms);
                peer.prev = prev;
                peer.old_run_ts = old_run_ts;
                self.stats.restarts += 1;
                self.stats.epoch_reuses += 1;
                return ReplayVerdict::New;
            }
            if origin.epoch == peer.prev_epoch {
                // Judged exactly by that epoch's window: late copies of a
                // restarted source stay duplicates, and a genuine source
                // keeps being heard after a forged frame moved it to a new
                // epoch. Stale (no window, or below it) is judged by ID.
                return match peer.prev.as_deref_mut() {
                    Some(prev) => {
                        let verdict = window_check(&mut prev.hwm, &mut prev.bits, origin.seq);
                        #[cfg(feature = "cryptography")]
                        if verdict == ReplayVerdict::New {
                            prev.max_ts = prev.max_ts.max(ts);
                        }
                        verdict
                    }
                    None => ReplayVerdict::Stale,
                };
            }
            #[cfg(feature = "cryptography")]
            let sealing = sealing(&mut self.sealed, source);
            // A recorded frame of a sealing source's earlier run starts
            // nothing: judged by packet ID, and counted.
            #[cfg(feature = "cryptography")]
            if sealing
                .as_ref()
                .is_some_and(|s| s.is_old_run(origin.epoch, ts))
            {
                self.stats.old_epoch_frames += 1;
                return ReplayVerdict::Stale;
            }
            // The source restarted (a new boot epoch).
            peer.restart(
                origin,
                ts,
                now_ms,
                #[cfg(feature = "cryptography")]
                sealing,
            );
            self.stats.restarts += 1;
            return ReplayVerdict::New;
        }
        #[cfg(feature = "cryptography")]
        let mut fresh_old_run_ts = 0;
        #[cfg(feature = "cryptography")]
        if let Some(s) = sealing(&mut self.sealed, source) {
            if s.is_old_run(origin.epoch, ts) {
                self.stats.old_epoch_frames += 1;
                return ReplayVerdict::Stale;
            }
            // A sealing source heard again after its window went to another
            // source: what it sent before is judged by packet ID, never
            // new by a window that no longer holds it.
            fresh_old_run_ts = s.run_newest(origin.epoch);
        }
        #[allow(unused_mut)]
        let mut fresh = ReplayPeer::start(source, origin, ts, 0, now_ms);
        #[cfg(feature = "cryptography")]
        {
            fresh.old_run_ts = fresh_old_run_ts;
        }
        if self.peers.len() < crate::config::RX_REPLAY_PEERS {
            // Exact growth: each window is a few hundred bytes on embedded.
            self.peers.reserve_exact(1);
            self.peers.push(fresh);
            self.stats.sources = self.peers.len();
            return ReplayVerdict::New;
        }
        // Forget the longest-idle source, but only one idle long enough that
        // no copy of its frames can still arrive.
        let idle = crate::config::RX_REPLAY_IDLE_MS;
        match self
            .peers
            .iter_mut()
            .filter(|p| now_ms.saturating_sub(p.last_ms) >= idle)
            .min_by_key(|p| p.last_ms)
        {
            Some(slot) => {
                // A sealing source's epochs outlive its window.
                #[cfg(feature = "cryptography")]
                if let Some(s) = sealing(&mut self.sealed, slot.source) {
                    s.remember(slot.epoch, slot.max_ts);
                    if let Some(prev) = slot.prev.as_deref() {
                        s.remember(slot.prev_epoch, prev.max_ts);
                    }
                }
                *slot = fresh;
                self.stats.forgotten += 1;
                ReplayVerdict::New
            }
            None => ReplayVerdict::Deferred,
        }
    }

    /// Whether `remote` belongs to its source's current run: the epoch of
    /// its window, not before a same-epoch restart, and within the window
    /// (not below its floor). A duplicate outside it is a copy from an
    /// earlier run, judged by the previous epoch's window or by packet ID.
    pub(super) fn in_current_run(&self, remote: RemoteOrigin) -> bool {
        let seq = remote.origin.seq;
        self.peers
            .iter()
            .find(|p| p.source == remote.source)
            .is_some_and(|p| {
                remote.origin.epoch == p.epoch
                    && (p.old_run_ts == 0 || remote.timestamp_ms > p.old_run_ts)
                    && (seq.wrapping_sub(p.hwm) as i16) <= 0
                    && usize::from(block(p.hwm).wrapping_sub(block(seq)) & 0x3FF) < WORDS
            })
    }

    /// Note that a sealed frame from `source` opened here (before its
    /// window is checked). The first one starts the source's window again:
    /// what unauthenticated frames marked before is not kept, and from now
    /// on only its frames that open move it. When `RX_REPLAY_PEERS` sealing
    /// sources are already known, the source is not tracked as sealing
    /// (counted in `sealed_sources_untracked`).
    #[cfg(feature = "cryptography")]
    pub(super) fn note_sealed(&mut self, source: u32) {
        if self.sealed.iter().any(|s| s.source == source) {
            return;
        }
        if self.sealed.len() >= crate::config::RX_REPLAY_PEERS {
            self.stats.sealed_sources_untracked += 1;
            return;
        }
        self.sealed.reserve_exact(1);
        self.sealed.push(SealedSource {
            source,
            epochs: [0; EPOCH_HISTORY],
            newest: [0; EPOCH_HISTORY],
            next: 0,
        });
        if let Some(at) = self.peers.iter().position(|p| p.source == source) {
            self.peers.swap_remove(at);
            self.stats.sources = self.peers.len();
        }
    }

    /// Whether a sealed frame from `source` has opened here.
    #[cfg(feature = "cryptography")]
    pub(super) fn sealed_seen(&self, source: u32) -> bool {
        self.sealed.iter().any(|s| s.source == source)
    }

    /// Un-mark a frame whose local handling failed, so its re-send is
    /// accepted.
    pub(super) fn forget(&mut self, source: u32, origin: ReliableOrigin) {
        if let Some(peer) = self.peers.iter_mut().find(|p| p.source == source) {
            if peer.epoch == origin.epoch {
                peer.forget(origin.seq);
            } else if peer.prev_epoch == origin.epoch
                && let Some(prev) = peer.prev.as_deref_mut()
            {
                window_forget(prev.hwm, &mut prev.bits, origin.seq);
            }
        }
    }
}

/// Entropy mixed into the boot epoch of every router created afterwards
/// (see [`set_boot_entropy`]).
/// Bits 0..16: entropy folded to 16 bits (the epoch has 16), or the fixed
/// epoch when `BOOT_EPOCH_FIXED` is set (one word of RAM for both).
static BOOT_ENTROPY: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
const BOOT_EPOCH_FIXED: u32 = 1 << 16;
/// Set by `set_boot_entropy`: entropy was given (it may fold to 0).
const BOOT_ENTROPY_GIVEN: u32 = 1 << 17;
/// The full 32 bits of every `set_boot_entropy` value, XORed together: mixed
/// into the start of the end-to-end seal nonces (`e2e_salt`).
#[cfg(feature = "cryptography")]
static SEAL_ENTROPY: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Mix board entropy into the boot epoch of routers created after this call
/// (a hardware RNG value, ADC noise, or a boot counter kept in flash).
///
/// A router stamps its application frames with a boot epoch so receivers can
/// tell a restarted source (new epoch: start its window again) from late
/// copies of its earlier frames. Host builds draw the epoch from the
/// operating system's random hasher seed. Embedded builds have no entropy
/// source of their own and mix this value with the clock reading at
/// construction; call it before creating routers so a reboot gets a new epoch
/// (otherwise a board restarting identically might reuse its epoch, and its
/// frames are dropped as copies until their timestamps pass the newest of
/// its previous run, see the module documentation). An embedded build that
/// calls neither this nor [`set_boot_epoch`] before creating a router
/// refuses to seal end-to-end frames: its seal nonces could repeat at every
/// identical boot. The value must differ at every boot: a constant one (such
/// as the chip's unique ID alone) gives the same epoch and seal salt at every
/// boot and so repeats AEAD nonces, which breaks sealing. Mix a unique ID
/// with a boot counter or RNG value.
pub fn set_boot_entropy(entropy: u32) {
    let folded = (entropy ^ (entropy >> 16)) & 0xFFFF;
    // A fixed epoch (`set_boot_epoch`) is kept as given.
    let relaxed = core::sync::atomic::Ordering::Relaxed;
    #[cfg(feature = "cryptography")]
    SEAL_ENTROPY.fetch_xor(entropy, relaxed);
    let mut seed = BOOT_ENTROPY.load(relaxed);
    while seed & BOOT_EPOCH_FIXED == 0 {
        let next = (seed ^ folded) | BOOT_ENTROPY_GIVEN;
        match BOOT_ENTROPY.compare_exchange_weak(seed, next, relaxed, relaxed) {
            Ok(_) => break,
            Err(now) => seed = now,
        }
    }
}

/// Give routers created after this call exactly `epoch` as their boot epoch
/// (0 restores the drawn epoch, see [`set_boot_entropy`]).
///
/// For a board that keeps a boot counter in flash or backup RAM: pass the
/// counter (mod 65535, plus 1) and every boot is guaranteed a different
/// epoch than the one before. Also makes frames reproducible (test vectors).
/// A constant epoch on an embedded board repeats AEAD nonces at every boot
/// (the seal salt follows from it): use it with a boot counter, or for test
/// vectors only.
/// Every router of one node shares it; each router has its own source
/// address, so their sequences never mix.
pub fn set_boot_epoch(epoch: u16) {
    // 0 also forgets entropy given before; give it again after if wanted.
    let seed = if epoch == 0 {
        0
    } else {
        BOOT_EPOCH_FIXED | u32::from(epoch)
    };
    BOOT_ENTROPY.store(seed, core::sync::atomic::Ordering::Relaxed);
}

/// Set in `e2e_salt`'s value when the boot epoch and the salt come from
/// entropy or a boot counter (always on hosted builds).
#[cfg(feature = "cryptography")]
pub(crate) const E2E_SALT_ENTROPY: u64 = 1 << 63;

/// Where a router created now starts its end-to-end seal nonce counter: 48
/// bits from the same sources as the boot epoch (on hosted builds the OS
/// random hasher seed; on embedded builds `set_boot_entropy`, the clock and
/// the boot counter given to `set_boot_epoch`), plus `E2E_SALT_ENTROPY` when
/// those sources make a reboot draw another epoch or salt. An embedded build
/// given neither entropy nor a boot counter would draw the same values at
/// every identical boot, so it does not seal (see `wire_format`'s nonce).
///
/// With a fixed epoch (`set_boot_epoch`) on an embedded build the salt is a
/// function of that epoch and the `set_boot_entropy` values only: the nonce
/// holds the epoch, which a boot counter changes at every boot, and the
/// process-wide seal counter, so nonces repeat only when the same epoch is
/// given again (a boot counter wrapping after 65535 boots, unless
/// `set_boot_entropy` also differs). A hosted build mixes in the operating
/// system's randomness as well (a process given the same epoch twice draws
/// another salt), unless the environment variable
/// `SEDSNET_DETERMINISTIC_SEALS` is set: then sealed frames are
/// reproducible, for test vectors only.
#[cfg(feature = "cryptography")]
pub(super) fn e2e_salt(now_ms: u64, instance_seq: u64) -> u64 {
    let relaxed = core::sync::atomic::Ordering::Relaxed;
    let boot = BOOT_ENTROPY.load(relaxed);
    let given = u64::from(SEAL_ENTROPY.load(relaxed)) << 32 | u64::from(boot);
    if boot & BOOT_EPOCH_FIXED != 0 {
        #[cfg(feature = "std")]
        if std::env::var_os("SEDSNET_DETERMINISTIC_SEALS").is_none() {
            return (draw(given ^ mix(now_ms ^ (instance_seq << 40))) >> 16) | E2E_SALT_ENTROPY;
        }
        return (mix(given ^ 0x5EA1_5A17) >> 16) | E2E_SALT_ENTROPY;
    }
    let seed = given ^ mix(now_ms ^ (instance_seq << 40) ^ 0x5EA1_5A17);
    let sourced = cfg!(feature = "std") || boot & BOOT_ENTROPY_GIVEN != 0;
    (draw(seed) >> 16) | if sourced { E2E_SALT_ENTROPY } else { 0 }
}

fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// `seed` mixed with this boot's other sources: the stack address, and on
/// hosted builds the OS random hasher seed and the wall clock.
fn draw(seed: u64) -> u64 {
    let local = 0u8;
    let seed = seed ^ mix(core::ptr::addr_of!(local) as usize as u64);
    #[cfg(feature = "std")]
    let seed = {
        use core::hash::{BuildHasher, Hasher};
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(seed);
        if let Ok(t) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            hasher.write_u128(t.as_nanos());
        }
        seed ^ hasher.finish()
    };
    mix(seed)
}

/// A nonzero boot epoch for a router created now.
pub(super) fn boot_epoch(now_ms: u64, instance_seq: u64) -> u16 {
    let entropy = BOOT_ENTROPY.load(core::sync::atomic::Ordering::Relaxed);
    if entropy & BOOT_EPOCH_FIXED != 0 {
        return entropy as u16;
    }
    let epoch = (draw(u64::from(entropy) ^ mix(now_ms ^ (instance_seq << 40))) >> 48) as u16;
    if epoch == 0 { 1 } else { epoch }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: u16 = crate::config::RX_REPLAY_WINDOW as u16;

    fn o(epoch: u16, seq: u16) -> ReliableOrigin {
        ReliableOrigin { epoch, seq }
    }

    impl ReplayTable {
        /// `check` of a frame stamped at time 0 (never newer than anything
        /// accepted, so the timestamp restart rule stays out of the way).
        fn chk(&mut self, source: u32, origin: ReliableOrigin, now_ms: u64) -> ReplayVerdict {
            self.chk_at(source, origin, 0, now_ms)
        }

        fn chk_at(
            &mut self,
            source: u32,
            origin: ReliableOrigin,
            timestamp_ms: u64,
            now_ms: u64,
        ) -> ReplayVerdict {
            self.check(
                RemoteOrigin {
                    source,
                    origin,
                    timestamp_ms,
                },
                now_ms,
            )
        }
    }

    #[test]
    fn same_epoch_restart_is_recognised_by_timestamp() {
        // A board without boot entropy restarts with its previous epoch: its
        // new frames reuse sequences the window already holds (duplicates)
        // or lies far behind (stale). Their timestamps are newer than any
        // accepted frame, so they cannot be copies: the window restarts.
        let mut t = ReplayTable::default();
        for seq in 1..=300u16 {
            assert_eq!(
                t.chk_at(9, o(4, seq), 1_000 + u64::from(seq), 0),
                ReplayVerdict::New
            );
        }
        // Late copies keep their stamps: still duplicates.
        assert_eq!(t.chk_at(9, o(4, 120), 1_120, 0), ReplayVerdict::Duplicate);
        // Restart: sequence 1 again, stamped later than frame 300.
        assert_eq!(t.chk_at(9, o(4, 1), 1_400, 0), ReplayVerdict::New);
        assert_eq!(t.chk_at(9, o(4, 2), 1_401, 0), ReplayVerdict::New);
        assert_eq!(t.chk_at(9, o(4, 2), 1_401, 0), ReplayVerdict::Duplicate);
        // A late copy from before the restart (sequence 250 is ahead of the
        // new window) is recognised by its stamp: stale, never redelivered.
        assert_eq!(t.chk_at(9, o(4, 250), 1_250, 0), ReplayVerdict::Stale);
        assert_eq!(t.chk_at(9, o(4, 3), 1_402, 0), ReplayVerdict::New);
        assert_eq!(t.stats.epoch_reuses, 1);
        // Far behind (stale) after a long run: the same rule applies.
        let mut t = ReplayTable::default();
        for seq in 1..=(W + 200) {
            assert_eq!(
                t.chk_at(2, o(7, seq), u64::from(seq), 0),
                ReplayVerdict::New
            );
        }
        assert_eq!(t.chk_at(2, o(7, 1), 1, 0), ReplayVerdict::Stale);
        assert_eq!(
            t.chk_at(2, o(7, 1), u64::from(W) + 500, 0),
            ReplayVerdict::New
        );
        assert_eq!(t.stats.epoch_reuses, 1);
    }

    #[test]
    fn duplicates_late_copies_and_reordering() {
        let mut t = ReplayTable::default();
        assert_eq!(t.chk(7, o(1, 10), 0), ReplayVerdict::New);
        assert_eq!(t.chk(7, o(1, 10), 0), ReplayVerdict::Duplicate);
        // Reordered older frames inside the window are new once.
        assert_eq!(t.chk(7, o(1, 5), 0), ReplayVerdict::New);
        assert_eq!(t.chk(7, o(1, 5), 0), ReplayVerdict::Duplicate);
        // A copy W - 64 frames old is still recognised (the ring keeps
        // between W - 63 and W frames).
        for seq in 11..=10 + W - 64 {
            assert_eq!(t.chk(7, o(1, seq), 0), ReplayVerdict::New);
        }
        assert_eq!(t.chk(7, o(1, 10), 0), ReplayVerdict::Duplicate);
        // W frames later 10 is below the floor: stale, never new again.
        assert_eq!(t.chk(7, o(1, 10 + W), 0), ReplayVerdict::New);
        assert_eq!(t.chk(7, o(1, 10), 0), ReplayVerdict::Stale);
        // Another source is independent.
        assert_eq!(t.chk(8, o(1, 10), 0), ReplayVerdict::New);
        assert_eq!(t.stats.duplicates, 3);
        assert_eq!(t.stats.stale, 1);
    }

    #[test]
    fn large_jumps_clear_the_window() {
        let mut t = ReplayTable::default();
        for seq in [1, 2, 3, 70, 200, 30_000] {
            assert_eq!(t.chk(1, o(9, seq), 0), ReplayVerdict::New);
        }
        assert_eq!(t.chk(1, o(9, 3), 0), ReplayVerdict::Stale);
        assert_eq!(t.chk(1, o(9, 30_000 - 1), 0), ReplayVerdict::New);
        assert_eq!(t.chk(1, o(9, 30_000), 0), ReplayVerdict::Duplicate);
    }

    #[test]
    fn every_shift_keeps_marks_exact() {
        // Mark every third sequence, advancing by varying steps, and check
        // each in-window mark against a reference set.
        let mut t = ReplayTable::default();
        let mut marked = alloc::collections::BTreeSet::new();
        let mut seq = 1u16;
        for step in 1..300u16 {
            seq += step % 67 + 1;
            assert_eq!(t.chk(3, o(2, seq), 0), ReplayVerdict::New);
            marked.insert(seq);
            for back in 0..(W - 64).min(seq) {
                let s = seq - back;
                let expect = if marked.contains(&s) {
                    ReplayVerdict::Duplicate
                } else {
                    continue;
                };
                assert_eq!(t.peers[0].clone_check(s), expect, "seq {s} at hwm {seq}");
            }
        }
    }

    impl ReplayPeer {
        /// `check` without marking.
        fn clone_check(&self, seq: u16) -> ReplayVerdict {
            let (mut hwm, mut bits) = (self.hwm, self.bits);
            window_check(&mut hwm, &mut bits, seq)
        }
    }

    #[test]
    fn sequence_wraparound() {
        // Several full laps of the 16-bit sequence, as the sender produces
        // it (1..=65535, then 1), with late copies and reordering at the
        // wrap: every frame is new exactly once.
        let mut t = ReplayTable::default();
        let mut sender = 65_000u32;
        let next = |n: &mut u32| {
            let seq = (*n % 65_535) as u16 + 1;
            *n += 1;
            seq
        };
        let mut recent = alloc::collections::VecDeque::new();
        for _ in 0..200_000 {
            let seq = next(&mut sender);
            assert_eq!(t.chk(4, o(3, seq), 0), ReplayVerdict::New, "{seq}");
            recent.push_back(seq);
            if recent.len() > 100 {
                recent.pop_front();
            }
            // A late copy of a frame 50 back is recognised across the wrap.
            let late = recent[recent.len().saturating_sub(50)];
            assert_eq!(t.chk(4, o(3, late), 0), ReplayVerdict::Duplicate, "{late}");
        }
        // Out of order around the wrap: 65535 and 1 swapped.
        let mut t = ReplayTable::default();
        for seq in [65_530, 65_531, 1, 65_535, 2, 65_534] {
            assert_eq!(t.chk(5, o(3, seq), 0), ReplayVerdict::New, "{seq}");
        }
        for seq in [65_530, 65_535, 1, 2] {
            assert_eq!(t.chk(5, o(3, seq), 0), ReplayVerdict::Duplicate, "{seq}");
        }
        // A frame further back than the window is stale, not "ahead".
        assert_eq!(
            t.chk(5, o(3, 2u16.wrapping_sub(W + 1)), 0),
            ReplayVerdict::Stale
        );
    }

    #[test]
    fn restart_with_new_epoch_and_stale_old_epoch() {
        let mut t = ReplayTable::default();
        for seq in 1..=500 {
            assert_eq!(t.chk(5, o(100, seq), 0), ReplayVerdict::New);
        }
        // Reboot: a new epoch restarts at 1 and is delivered.
        assert_eq!(t.chk(5, o(200, 1), 0), ReplayVerdict::New);
        assert_eq!(t.chk(5, o(200, 2), 0), ReplayVerdict::New);
        assert_eq!(t.chk(5, o(200, 1), 0), ReplayVerdict::Duplicate);
        // A late copy from before the reboot is a duplicate by the previous
        // epoch's window, not a new boot.
        assert_eq!(t.chk(5, o(100, 499), 0), ReplayVerdict::Duplicate);
        assert_eq!(t.chk(5, o(200, 3), 0), ReplayVerdict::New);
        assert_eq!(t.stats.restarts, 1);
        // Two epochs back: no window, a new boot.
        assert_eq!(t.chk(5, o(300, 1), 0), ReplayVerdict::New);
        assert_eq!(t.chk(5, o(100, 499), 0), ReplayVerdict::New);
        assert_eq!(t.stats.restarts, 3);
    }

    #[test]
    fn a_forged_epoch_leaves_the_genuine_epoch_heard_exactly() {
        // One injected frame with the source's address and a new epoch: the
        // genuine epoch moves to the previous-epoch window, where its later
        // frames are new and their copies duplicates.
        let mut t = ReplayTable::default();
        for seq in 1..=100 {
            assert_eq!(t.chk(6, o(10, seq), 0), ReplayVerdict::New);
        }
        assert_eq!(t.chk(6, o(999, 1), 0), ReplayVerdict::New);
        for seq in 101..=900 {
            assert_eq!(t.chk(6, o(10, seq), 0), ReplayVerdict::New, "{seq}");
            assert_eq!(t.chk(6, o(10, seq), 0), ReplayVerdict::Duplicate);
        }
        // A forgotten frame of the previous epoch is accepted again.
        t.forget(6, o(10, 900));
        assert_eq!(t.chk(6, o(10, 900), 0), ReplayVerdict::New);
        // A forged sequence far ahead in that window makes the genuine
        // frames stale, which the router then judges by packet ID.
        assert_eq!(t.chk(6, o(10, 30_000), 0), ReplayVerdict::New);
        assert_eq!(t.chk(6, o(10, 901), 0), ReplayVerdict::Stale);
    }

    #[test]
    fn only_the_current_run_of_a_source_counts_as_current() {
        let mut t = ReplayTable::default();
        let r = |epoch, seq| RemoteOrigin {
            source: 7,
            origin: o(epoch, seq),
            timestamp_ms: 0,
        };
        assert!(!t.in_current_run(r(1, 1)), "no window yet");
        for seq in 1..=W + 10 {
            assert_eq!(t.chk(7, o(1, seq), 0), ReplayVerdict::New);
        }
        assert!(t.in_current_run(r(1, W + 10)));
        assert!(t.in_current_run(r(1, 200)));
        assert!(!t.in_current_run(r(1, 1)), "below the window");
        assert!(!t.in_current_run(r(1, W + 11)), "ahead of the window");
        // After a restart, the previous epoch is an earlier run.
        assert_eq!(t.chk(7, o(2, 1), 0), ReplayVerdict::New);
        assert_eq!(t.chk(7, o(1, W + 10), 0), ReplayVerdict::Duplicate);
        assert!(!t.in_current_run(r(1, W + 10)));
        assert!(t.in_current_run(r(2, 1)));
    }

    #[test]
    fn forgotten_source_is_relearned_only_after_idle() {
        let mut t = ReplayTable::default();
        let n = crate::config::RX_REPLAY_PEERS as u32;
        for source in 0..n {
            assert_eq!(t.chk(source, o(1, 1), 0), ReplayVerdict::New);
        }
        // All sources active: a new one waits (no receipt; its sender retries).
        assert_eq!(t.chk(n, o(1, 1), 1_000), ReplayVerdict::Deferred);
        // Keep all but source 0 active, then let source 0 go idle.
        let later = crate::config::RX_REPLAY_IDLE_MS;
        for source in 1..n {
            assert_eq!(t.chk(source, o(1, 2), later), ReplayVerdict::New);
        }
        assert_eq!(t.chk(n, o(1, 1), later), ReplayVerdict::New);
        assert_eq!(t.chk(n, o(1, 1), later), ReplayVerdict::Duplicate);
        assert_eq!(t.stats.forgotten, 1);
        // Source 0 comes back: relearned with a fresh window once a slot is
        // idle again.
        let much_later = later * 3;
        assert_eq!(t.chk(0, o(1, 7), much_later), ReplayVerdict::New);
        assert_eq!(t.chk(0, o(1, 7), much_later), ReplayVerdict::Duplicate);
    }

    #[test]
    fn forget_reaccepts_a_failed_frame() {
        let mut t = ReplayTable::default();
        assert_eq!(t.chk(1, o(1, 3), 0), ReplayVerdict::New);
        t.forget(1, o(1, 3));
        assert_eq!(t.chk(1, o(1, 3), 0), ReplayVerdict::New);
        assert_eq!(t.chk(1, o(1, 3), 0), ReplayVerdict::Duplicate);
    }

    /// A sealing source's three boots in a row, A, B and C, the receiver
    /// hearing each (stamped with network time: later boots, later stamps);
    /// C has sent sequences 1 to 5.
    #[cfg(feature = "cryptography")]
    fn three_boots(t: &mut ReplayTable) {
        t.note_sealed(1);
        assert_eq!(t.chk_at(1, o(0xA, 1), 100, 0), ReplayVerdict::New);
        assert_eq!(t.chk_at(1, o(0xB, 1), 200, 0), ReplayVerdict::New);
        for seq in 1..=5 {
            assert_eq!(t.chk_at(1, o(0xC, seq), 300, 0), ReplayVerdict::New);
        }
    }

    #[cfg(feature = "cryptography")]
    #[test]
    fn recorded_frames_of_two_earlier_boots_keep_the_current_window() {
        let mut t = ReplayTable::default();
        three_boots(&mut t);
        // Replayed: A's frame (remembered: starts nothing), then B's (its
        // window is still kept).
        assert_eq!(t.chk_at(1, o(0xA, 1), 100, 0), ReplayVerdict::Stale);
        assert_eq!(t.chk_at(1, o(0xB, 1), 200, 0), ReplayVerdict::Duplicate);
        assert_eq!(t.stats.old_epoch_frames, 1);
        // C's frames are still copies.
        for seq in 1..=5 {
            assert_eq!(t.chk_at(1, o(0xC, seq), 300, 0), ReplayVerdict::Duplicate);
        }
    }

    #[cfg(feature = "cryptography")]
    #[test]
    fn recorded_frames_of_boots_never_heard_keep_the_newer_window() {
        let mut t = ReplayTable::default();
        t.note_sealed(1);
        for seq in 1..=5 {
            assert_eq!(t.chk_at(1, o(0xC, seq), 3_000, 0), ReplayVerdict::New);
        }
        // Frames of two boots before this receiver heard the source: each
        // starts a window, but the current run's is the newer and stays.
        assert_eq!(t.chk_at(1, o(0xA, 1), 1_000, 0), ReplayVerdict::New);
        assert_eq!(t.chk_at(1, o(0xB, 1), 2_000, 0), ReplayVerdict::New);
        for seq in 1..=5 {
            assert_eq!(t.chk_at(1, o(0xC, seq), 3_000, 0), ReplayVerdict::Duplicate);
        }
        // The current run goes on, in the window kept for it.
        assert_eq!(t.chk_at(1, o(0xC, 6), 3_100, 0), ReplayVerdict::New);
    }

    #[cfg(feature = "cryptography")]
    #[test]
    fn a_reboot_that_draws_a_remembered_epoch_again_is_not_stuck() {
        let mut t = ReplayTable::default();
        three_boots(&mut t);
        // A boot drawing epoch A again: its frames are newer than A's run,
        // so it is a restart, and its window works.
        assert_eq!(t.chk_at(1, o(0xA, 1), 400, 0), ReplayVerdict::New);
        assert_eq!(t.chk_at(1, o(0xA, 1), 400, 0), ReplayVerdict::Duplicate);
        assert_eq!(t.chk_at(1, o(0xA, 2), 410, 0), ReplayVerdict::New);
        assert_eq!(t.stats.old_epoch_frames, 0);
    }

    #[cfg(feature = "cryptography")]
    #[test]
    fn a_reboot_stamped_before_a_remembered_run_is_judged_by_packet_id() {
        // A board without network time stamps uptime: a reboot that draws a
        // remembered epoch again looks like that run until its stamps pass
        // it. Its frames start no window but are not copies by origin
        // either (the router judges them by packet ID and delivers them).
        let mut t = ReplayTable::default();
        three_boots(&mut t);
        assert_eq!(t.chk_at(1, o(0xA, 1), 50, 0), ReplayVerdict::Stale);
        assert_eq!(t.chk_at(1, o(0xA, 2), 60, 0), ReplayVerdict::Stale);
        assert_eq!(t.stats.old_epoch_frames, 2);
        // Once its stamps pass that run's, it restarts.
        assert_eq!(t.chk_at(1, o(0xA, 3), 101, 0), ReplayVerdict::New);
        assert_eq!(t.chk_at(1, o(0xA, 3), 101, 0), ReplayVerdict::Duplicate);
    }

    #[cfg(feature = "cryptography")]
    #[test]
    fn a_sealing_source_given_up_for_room_keeps_its_epochs() {
        let mut t = ReplayTable::default();
        three_boots(&mut t);
        // Every slot taken by other sources once source 1 is idle.
        let later = crate::config::RX_REPLAY_IDLE_MS;
        for source in 2..=crate::config::RX_REPLAY_PEERS as u32 + 1 {
            assert_eq!(t.chk(source, o(1, 1), later), ReplayVerdict::New);
        }
        assert!(t.stats.forgotten >= 1);
        // C's and B's runs are remembered: their frames start nothing.
        let much_later = later * 3;
        assert_eq!(
            t.chk_at(1, o(0xC, 1), 300, much_later),
            ReplayVerdict::Stale
        );
        assert_eq!(
            t.chk_at(1, o(0xB, 1), 200, much_later),
            ReplayVerdict::Stale
        );
        // C's next frame is newer than its run: heard again.
        assert_eq!(t.chk_at(1, o(0xC, 6), 310, much_later), ReplayVerdict::New);
        // C's earlier frames are not new in the window started again: they
        // are judged by packet ID.
        for seq in 1..=5 {
            assert_eq!(
                t.chk_at(1, o(0xC, seq), 300, much_later),
                ReplayVerdict::Stale
            );
        }
        assert_eq!(t.chk_at(1, o(0xC, 7), 320, much_later), ReplayVerdict::New);
    }

    #[cfg(feature = "cryptography")]
    #[test]
    fn a_reboot_that_draws_a_remembered_epoch_keeps_that_runs_frames_out() {
        let mut t = ReplayTable::default();
        three_boots(&mut t);
        // A boot drawing epoch A again restarts; A's recorded frame (below
        // the new run's sequences) is judged by packet ID.
        assert_eq!(t.chk_at(1, o(0xA, 5), 400, 0), ReplayVerdict::New);
        assert_eq!(t.chk_at(1, o(0xA, 1), 100, 0), ReplayVerdict::Stale);
        assert_eq!(t.chk_at(1, o(0xA, 6), 410, 0), ReplayVerdict::New);
    }
}
