//! Per-source anti-replay windows for reliable application frames.
//!
//! Every reliable application frame carries its originating router's
//! [`ReliableOrigin`]: a boot epoch and a sequence number from one counter per
//! router (every type and destination). A receiver keeps, per source address,
//! the highest sequence it has accepted and a bitmap of the
//! [`RX_REPLAY_WINDOW`](crate::config::RX_REPLAY_WINDOW) sequences at and below
//! it (as in IPsec/DTLS anti-replay). A copy whose bit is set is a duplicate,
//! however late, whichever path, retransmit or replay it came from; a frame
//! below the window floor, or from the source's previous epoch, is stale and
//! dropped without a receipt (it is never delivered twice). A new epoch means
//! the source restarted: its window starts again.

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
    /// Below the window floor or from the source's previous epoch: drop it
    /// without delivery and without a receipt.
    Stale,
    /// Every source slot is in use by a source heard within
    /// `RX_REPLAY_IDLE_MS`: drop without a receipt, so the sender retries.
    Deferred,
}

struct ReplayPeer {
    source: u32,
    epoch: u16,
    prev_epoch: u16,
    hwm: u16,
    last_ms: u64,
    /// Ring bitmap (RFC 6479): sequence `s` is bit `s % 64` of word
    /// `(s / 64) % WORDS`. The word holding `hwm` and the `WORDS - 1` words
    /// before it are live; a sequence in an older block is below the floor.
    bits: [u64; WORDS],
}

/// A sequence's 64-frame block; blocks wrap with the sequence (65536 is a
/// multiple of 64).
#[inline]
fn block(seq: u16) -> u16 {
    seq >> 6
}

impl ReplayPeer {
    fn start(source: u32, origin: ReliableOrigin, prev_epoch: u16, now_ms: u64) -> Self {
        let mut peer = Self {
            source,
            epoch: origin.epoch,
            prev_epoch,
            hwm: origin.seq,
            last_ms: now_ms,
            bits: [0; WORDS],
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
        // Serial-number arithmetic (RFC 1982): sequences wrap at 2^16 (0 is
        // never sent, which only shortens one step of the wrap).
        if (seq.wrapping_sub(self.hwm) as i16) > 0 {
            // Clear the blocks the window moves into (at most all of them).
            let entered = usize::from(block(seq).wrapping_sub(block(self.hwm)) & 0x3FF);
            let mut b = block(self.hwm);
            for _ in 0..entered.min(WORDS) {
                b = b.wrapping_add(1);
                self.bits[usize::from(b & 0x3FF) % WORDS] = 0;
            }
            self.hwm = seq;
            self.mark(seq);
            return ReplayVerdict::New;
        }
        let behind = usize::from(block(self.hwm).wrapping_sub(block(seq)) & 0x3FF);
        if behind >= WORDS {
            return ReplayVerdict::Stale;
        }
        let (word, bit) = Self::slot(seq);
        if self.bits[word] & bit != 0 {
            return ReplayVerdict::Duplicate;
        }
        self.bits[word] |= bit;
        ReplayVerdict::New
    }

    fn forget(&mut self, seq: u16) {
        let behind = usize::from(block(self.hwm).wrapping_sub(block(seq)) & 0x3FF);
        if (seq.wrapping_sub(self.hwm) as i16) <= 0 && behind < WORDS {
            let (word, bit) = Self::slot(seq);
            self.bits[word] &= !bit;
        }
    }
}

/// Anti-replay windows of every source this router accepts reliable frames
/// from (at most `RX_REPLAY_PEERS`, allocated as sources appear).
#[derive(Default)]
pub(super) struct ReplayTable {
    peers: Vec<ReplayPeer>,
    pub(super) stats: crate::diagnostics::AntiReplayStats,
}

impl ReplayTable {
    #[inline(never)]
    pub(super) fn check(
        &mut self,
        source: u32,
        origin: ReliableOrigin,
        now_ms: u64,
    ) -> ReplayVerdict {
        let verdict = self.check_inner(source, origin, now_ms);
        match verdict {
            ReplayVerdict::New => {}
            ReplayVerdict::Duplicate => self.stats.duplicates += 1,
            ReplayVerdict::Stale => self.stats.stale += 1,
            ReplayVerdict::Deferred => self.stats.deferred += 1,
        }
        verdict
    }

    fn check_inner(&mut self, source: u32, origin: ReliableOrigin, now_ms: u64) -> ReplayVerdict {
        if let Some(peer) = self.peers.iter_mut().find(|p| p.source == source) {
            peer.last_ms = now_ms;
            if origin.epoch == peer.epoch {
                return peer.check(origin.seq);
            }
            if origin.epoch == peer.prev_epoch {
                return ReplayVerdict::Stale;
            }
            // The source restarted (a new boot epoch).
            *peer = ReplayPeer::start(source, origin, peer.epoch, now_ms);
            self.stats.restarts += 1;
            return ReplayVerdict::New;
        }
        let fresh = ReplayPeer::start(source, origin, 0, now_ms);
        if self.peers.len() < crate::config::RX_REPLAY_PEERS {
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

    /// Un-mark a frame whose local handling failed, so its re-send is
    /// accepted.
    pub(super) fn forget(&mut self, source: u32, origin: ReliableOrigin) {
        if let Some(peer) = self
            .peers
            .iter_mut()
            .find(|p| p.source == source && p.epoch == origin.epoch)
        {
            peer.forget(origin.seq);
        }
    }
}

/// Entropy mixed into the boot epoch of every router created afterwards
/// (see [`set_boot_entropy`]).
static BOOT_ENTROPY: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Mix board entropy into the boot epoch of routers created after this call
/// (a hardware RNG value, ADC noise, or a boot counter kept in flash).
///
/// A router stamps its reliable frames with a boot epoch so receivers can
/// tell a restarted source (new epoch: start its window again) from late
/// copies of its earlier frames. Host builds draw the epoch from the
/// operating system's random hasher seed. Embedded builds have no entropy
/// source of their own and mix this value with the clock reading at
/// construction; call it before creating routers so a reboot gets a new epoch
/// (otherwise a board restarting identically might reuse its epoch, and its
/// first frames could be judged stale until it passes its old sequence).
pub fn set_boot_entropy(entropy: u32) {
    BOOT_ENTROPY.fetch_xor(entropy, core::sync::atomic::Ordering::Relaxed);
}

/// A nonzero boot epoch for a router created now.
pub(super) fn boot_epoch(now_ms: u64, instance_seq: u64) -> u16 {
    fn mix(mut z: u64) -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    let local = 0u8;
    let seed = u64::from(BOOT_ENTROPY.load(core::sync::atomic::Ordering::Relaxed))
        ^ mix(now_ms ^ (instance_seq << 40))
        ^ mix(core::ptr::addr_of!(local) as usize as u64);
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
    let epoch = (mix(seed) >> 48) as u16;
    if epoch == 0 { 1 } else { epoch }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: u16 = crate::config::RX_REPLAY_WINDOW as u16;

    fn o(epoch: u16, seq: u16) -> ReliableOrigin {
        ReliableOrigin { epoch, seq }
    }

    #[test]
    fn duplicates_late_copies_and_reordering() {
        let mut t = ReplayTable::default();
        assert_eq!(t.check(7, o(1, 10), 0), ReplayVerdict::New);
        assert_eq!(t.check(7, o(1, 10), 0), ReplayVerdict::Duplicate);
        // Reordered older frames inside the window are new once.
        assert_eq!(t.check(7, o(1, 5), 0), ReplayVerdict::New);
        assert_eq!(t.check(7, o(1, 5), 0), ReplayVerdict::Duplicate);
        // A copy W - 64 frames old is still recognised (the ring keeps
        // between W - 63 and W frames).
        for seq in 11..=10 + W - 64 {
            assert_eq!(t.check(7, o(1, seq), 0), ReplayVerdict::New);
        }
        assert_eq!(t.check(7, o(1, 10), 0), ReplayVerdict::Duplicate);
        // W frames later 10 is below the floor: stale, never new again.
        assert_eq!(t.check(7, o(1, 10 + W), 0), ReplayVerdict::New);
        assert_eq!(t.check(7, o(1, 10), 0), ReplayVerdict::Stale);
        // Another source is independent.
        assert_eq!(t.check(8, o(1, 10), 0), ReplayVerdict::New);
        assert_eq!(t.stats.duplicates, 3);
        assert_eq!(t.stats.stale, 1);
    }

    #[test]
    fn large_jumps_clear_the_window() {
        let mut t = ReplayTable::default();
        for seq in [1, 2, 3, 70, 200, 30_000] {
            assert_eq!(t.check(1, o(9, seq), 0), ReplayVerdict::New);
        }
        assert_eq!(t.check(1, o(9, 3), 0), ReplayVerdict::Stale);
        assert_eq!(t.check(1, o(9, 30_000 - 1), 0), ReplayVerdict::New);
        assert_eq!(t.check(1, o(9, 30_000), 0), ReplayVerdict::Duplicate);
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
            assert_eq!(t.check(3, o(2, seq), 0), ReplayVerdict::New);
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
            let mut copy = ReplayPeer {
                bits: self.bits,
                ..*self
            };
            copy.check(seq)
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
            assert_eq!(t.check(4, o(3, seq), 0), ReplayVerdict::New, "{seq}");
            recent.push_back(seq);
            if recent.len() > 100 {
                recent.pop_front();
            }
            // A late copy of a frame 50 back is recognised across the wrap.
            let late = recent[recent.len().saturating_sub(50)];
            assert_eq!(
                t.check(4, o(3, late), 0),
                ReplayVerdict::Duplicate,
                "{late}"
            );
        }
        // Out of order around the wrap: 65535 and 1 swapped.
        let mut t = ReplayTable::default();
        for seq in [65_530, 65_531, 1, 65_535, 2, 65_534] {
            assert_eq!(t.check(5, o(3, seq), 0), ReplayVerdict::New, "{seq}");
        }
        for seq in [65_530, 65_535, 1, 2] {
            assert_eq!(t.check(5, o(3, seq), 0), ReplayVerdict::Duplicate, "{seq}");
        }
        // A frame further back than the window is stale, not "ahead".
        assert_eq!(
            t.check(5, o(3, 2u16.wrapping_sub(W + 1)), 0),
            ReplayVerdict::Stale
        );
    }

    #[test]
    fn restart_with_new_epoch_and_stale_old_epoch() {
        let mut t = ReplayTable::default();
        for seq in 1..=500 {
            assert_eq!(t.check(5, o(100, seq), 0), ReplayVerdict::New);
        }
        // Reboot: a new epoch restarts at 1 and is delivered.
        assert_eq!(t.check(5, o(200, 1), 0), ReplayVerdict::New);
        assert_eq!(t.check(5, o(200, 2), 0), ReplayVerdict::New);
        assert_eq!(t.check(5, o(200, 1), 0), ReplayVerdict::Duplicate);
        // A late copy from before the reboot is stale, not a new boot.
        assert_eq!(t.check(5, o(100, 499), 0), ReplayVerdict::Stale);
        assert_eq!(t.check(5, o(200, 3), 0), ReplayVerdict::New);
        assert_eq!(t.stats.restarts, 1);
    }

    #[test]
    fn forgotten_source_is_relearned_only_after_idle() {
        let mut t = ReplayTable::default();
        let n = crate::config::RX_REPLAY_PEERS as u32;
        for source in 0..n {
            assert_eq!(t.check(source, o(1, 1), 0), ReplayVerdict::New);
        }
        // All sources active: a new one waits (no receipt; its sender retries).
        assert_eq!(t.check(n, o(1, 1), 1_000), ReplayVerdict::Deferred);
        // Keep all but source 0 active, then let source 0 go idle.
        let later = crate::config::RX_REPLAY_IDLE_MS;
        for source in 1..n {
            assert_eq!(t.check(source, o(1, 2), later), ReplayVerdict::New);
        }
        assert_eq!(t.check(n, o(1, 1), later), ReplayVerdict::New);
        assert_eq!(t.check(n, o(1, 1), later), ReplayVerdict::Duplicate);
        assert_eq!(t.stats.forgotten, 1);
        // Source 0 comes back: relearned with a fresh window once a slot is
        // idle again.
        let much_later = later * 3;
        assert_eq!(t.check(0, o(1, 7), much_later), ReplayVerdict::New);
        assert_eq!(t.check(0, o(1, 7), much_later), ReplayVerdict::Duplicate);
    }

    #[test]
    fn forget_reaccepts_a_failed_frame() {
        let mut t = ReplayTable::default();
        assert_eq!(t.check(1, o(1, 3), 0), ReplayVerdict::New);
        t.forget(1, o(1, 3));
        assert_eq!(t.check(1, o(1, 3), 0), ReplayVerdict::New);
        assert_eq!(t.check(1, o(1, 3), 0), ReplayVerdict::Duplicate);
    }
}
