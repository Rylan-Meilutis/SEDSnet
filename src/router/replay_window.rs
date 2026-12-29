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
//! epochs are new.
//!
//! Stale is not a drop. Frames are judged here before any authentication
//! (a sealed frame before it is opened, a plaintext one never), so one
//! injected frame carrying a victim's source address can move its window: a
//! new epoch, a sequence far ahead or a late timestamp. Were stale frames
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
    /// A sealed frame of this source has opened here (kept across its
    /// restarts): its plaintext of a preferred-sealed type is refused.
    sealed_seen: bool,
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
            sealed_seen: false,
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
    fn restart(&mut self, origin: ReliableOrigin, ts: u64, now_ms: u64) {
        let mut prev = self.prev.take().unwrap_or_else(|| {
            alloc::boxed::Box::new(PrevWindow {
                hwm: 0,
                bits: [0; WORDS],
            })
        });
        prev.hwm = self.hwm;
        prev.bits = self.bits;
        let prev_epoch = self.epoch;
        let sealed_seen = self.sealed_seen;
        *self = ReplayPeer::start(self.source, origin, ts, prev_epoch, now_ms);
        self.prev = Some(prev);
        self.sealed_seen = sealed_seen;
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
    /// Checks made: a snapshot is restored only if no check followed it.
    checks: u32,
    /// The window state saved by the last `snapshot` (allocated at the
    /// first sealed frame and reused): kept here rather than in the
    /// snapshot so the receive path's stack frame does not grow by a
    /// window for every frame.
    saved: Option<alloc::boxed::Box<Saved>>,
}

struct Saved {
    source: u32,
    /// The source's state, `None` when it had no window.
    peer: Option<SavedPeer>,
}

/// A source's window state before one check (`ReplayTable::snapshot`):
/// put back with `ReplayTable::restore` when the frame then fails
/// authentication, so only frames that open move a window. The state itself
/// stays in the table; this names the check it precedes.
pub(super) struct ReplaySnapshot {
    source: u32,
    checks: u32,
}

struct SavedPeer {
    epoch: u16,
    prev_epoch: u16,
    hwm: u16,
    last_ms: u64,
    max_ts: u64,
    old_run_ts: u64,
    bits: [u64; WORDS],
    prev: Option<(u16, [u64; WORDS])>,
}

impl ReplayTable {
    /// The state of `source`'s window before the next check.
    pub(super) fn snapshot(&mut self, source: u32) -> ReplaySnapshot {
        let peer = self
            .peers
            .iter()
            .find(|p| p.source == source)
            .map(|p| SavedPeer {
                epoch: p.epoch,
                prev_epoch: p.prev_epoch,
                hwm: p.hwm,
                last_ms: p.last_ms,
                max_ts: p.max_ts,
                old_run_ts: p.old_run_ts,
                bits: p.bits,
                prev: p.prev.as_deref().map(|w| (w.hwm, w.bits)),
            });
        match self.saved.as_deref_mut() {
            Some(saved) => {
                saved.source = source;
                saved.peer = peer;
            }
            None => self.saved = Some(alloc::boxed::Box::new(Saved { source, peer })),
        }
        ReplaySnapshot {
            source,
            checks: self.checks.wrapping_add(1),
        }
    }

    /// Undo the one check made after `snap` (a frame that failed to open):
    /// the source's window as it was, or no window if it had none. Nothing
    /// is undone if another check came in between (its frame would lose its
    /// mark); an idle source's window forgotten to make room stays forgotten.
    pub(super) fn restore(&mut self, snap: ReplaySnapshot) {
        if self.checks != snap.checks {
            return;
        }
        let Some(saved) = self.saved.as_deref() else {
            return;
        };
        if saved.source != snap.source {
            return;
        }
        let Some(at) = self.peers.iter().position(|p| p.source == snap.source) else {
            return;
        };
        let Some(saved) = saved.peer.as_ref() else {
            self.peers.swap_remove(at);
            self.stats.sources = self.peers.len();
            return;
        };
        let peer = &mut self.peers[at];
        peer.epoch = saved.epoch;
        peer.prev_epoch = saved.prev_epoch;
        peer.hwm = saved.hwm;
        peer.last_ms = saved.last_ms;
        peer.max_ts = saved.max_ts;
        peer.old_run_ts = saved.old_run_ts;
        peer.bits = saved.bits;
        match (saved.prev, peer.prev.as_deref_mut()) {
            (Some((hwm, bits)), Some(prev)) => {
                prev.hwm = hwm;
                prev.bits = bits;
            }
            (None, _) => peer.prev = None,
            // A first epoch change allocates the window it restores into.
            (Some(_), None) => {}
        }
    }

    #[inline(never)]
    pub(super) fn check(&mut self, remote: RemoteOrigin, now_ms: u64) -> ReplayVerdict {
        self.checks = self.checks.wrapping_add(1);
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
                let sealed_seen = peer.sealed_seen;
                *peer = ReplayPeer::start(source, origin, ts, peer.prev_epoch, now_ms);
                peer.prev = prev;
                peer.sealed_seen = sealed_seen;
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
                    Some(prev) => window_check(&mut prev.hwm, &mut prev.bits, origin.seq),
                    None => ReplayVerdict::Stale,
                };
            }
            // The source restarted (a new boot epoch).
            peer.restart(origin, ts, now_ms);
            self.stats.restarts += 1;
            return ReplayVerdict::New;
        }
        let fresh = ReplayPeer::start(source, origin, ts, 0, now_ms);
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

    /// Note that a sealed frame from `source` opened here.
    pub(super) fn note_sealed(&mut self, source: u32) {
        if let Some(peer) = self.peers.iter_mut().find(|p| p.source == source) {
            peer.sealed_seen = true;
        }
    }

    /// Whether a sealed frame from `source` has opened here (while it has a
    /// window).
    pub(super) fn sealed_seen(&self, source: u32) -> bool {
        self.peers
            .iter()
            .any(|p| p.source == source && p.sealed_seen)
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
/// identical boot.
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
}
