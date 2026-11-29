//! Managed types, local services and forwarded-receipt caches.

use super::*;

/// Internal mutable state of the Router, protected by `RouterMutex`.
/// The managed-variable type registry, published as a 32-bit membership
/// filter that `Router::is_managed_variable_type` reads without the core
/// lock. A clear bit proves the type is not managed; a set bit (a member or
/// a hash collision) falls back to the locked lookup. Every change goes
/// through these methods, which republish the filter while the lock is held.
#[derive(Debug)]
pub(super) struct ManagedTypes {
    set: OrdSet<u32>,
    filter: Arc<AtomicU32>,
}

impl Clone for ManagedTypes {
    // A copy is a snapshot: it must never publish over the live filter.
    fn clone(&self) -> Self {
        Self {
            set: self.set.clone(),
            filter: Arc::new(AtomicU32::new(0)),
        }
    }
}

impl ManagedTypes {
    #[inline]
    pub(super) fn filter_bit(ty: u32) -> u32 {
        1 << (ty.wrapping_mul(0x9E37_79B9) >> 27)
    }
    pub(super) fn new(filter: Arc<AtomicU32>) -> Self {
        filter.store(0, Ordering::Release);
        Self {
            set: OrdSet::new(),
            filter,
        }
    }
    fn publish(&self) {
        let bits = self
            .set
            .iter()
            .fold(0, |bits, ty| bits | Self::filter_bit(*ty));
        self.filter.store(bits, Ordering::Release);
    }
    pub(super) fn insert(&mut self, ty: u32) -> bool {
        let inserted = self.set.insert(ty);
        self.publish();
        inserted
    }
    pub(super) fn remove(&mut self, ty: &u32) -> bool {
        let removed = self.set.remove(ty);
        self.publish();
        removed
    }
    #[inline]
    pub(super) fn contains(&self, ty: &u32) -> bool {
        self.set.contains(ty)
    }
    pub(super) fn len(&self) -> usize {
        self.set.len()
    }
    pub(super) fn iter(&self) -> impl Iterator<Item = &u32> + '_ {
        self.set.iter()
    }
    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        self.set.clear();
        self.publish();
    }
    #[cfg(feature = "std")]
    pub(super) fn snapshot(&self) -> OrdSet<u32> {
        self.set.clone()
    }
    #[cfg(feature = "std")]
    pub(super) fn swap_set(&mut self, other: &mut OrdSet<u32>) {
        core::mem::swap(&mut self.set, other);
        self.publish();
    }
}

/// Holds the RX/TX queues and the recent-RX de-duplication set.
#[derive(Debug, Clone)]
/// Application services are allocated only for participating router roles.
/// Forwarding state and all wire ownership remain in the shared engine.
pub(super) struct LocalServicesState {
    #[cfg(feature = "std")]
    pub(super) managed_registration_epoch: u64,
    #[cfg(feature = "std")]
    pub(super) managed_cache_epoch: u64,
    #[cfg(feature = "std")]
    pub(super) managed_registration_dirty: bool,
    pub(super) managed_variable_types: ManagedTypes,
    pub(super) managed_variable_permissions: OrdMap<u32, NetworkVariablePermissions>,
    pub(super) managed_variable_latest: OrdMap<u32, Box<ManagedVariableCacheEntry>>,
    pub(super) network_variable_update_handlers: OrdMap<u32, Vec<NetworkVariableUpdateHandler>>,
    pub(super) p2p_port_handlers: OrdMap<P2pPort, Vec<P2pPortHandler>>,
    pub(super) p2p_stream_handlers: OrdMap<P2pPort, Vec<P2pStreamHandler>>,
    pub(super) p2p_stream_sessions: OrdMap<P2pStreamId, P2pStreamSession>,
    pub(super) next_p2p_stream_id: P2pStreamId,
}

impl LocalServicesState {
    pub(super) fn note_managed_registration(&mut self) {
        #[cfg(feature = "std")]
        {
            self.managed_registration_epoch = self.managed_registration_epoch.saturating_add(1);
        }
    }
    pub(super) fn note_managed_cache(&mut self) {
        #[cfg(feature = "std")]
        {
            self.managed_cache_epoch = self.managed_cache_epoch.saturating_add(1);
        }
    }
}

#[derive(Default)]
pub(super) struct ForwardedReceiptCache {
    pub(super) destinations: OrdMap<u64, OrdSet<u64>>,
    pub(super) order: VecDeque<u64>,
    /// Receipt replays answered for a satisfied duplicate: (last ms, count).
    pub(super) replays: OrdMap<u64, (u64, u8)>,
}

/// A relay answers a duplicate whose every owner already acknowledged at most
/// this many times per packet, once per reliable retransmit interval, with at
/// most `FORWARDED_RECEIPT_REPLAY_OWNERS` cached receipts each time.
pub(super) const FORWARDED_RECEIPT_REPLAY_MAX: u8 = 4;
pub(super) const FORWARDED_RECEIPT_REPLAY_OWNERS: usize = 4;
