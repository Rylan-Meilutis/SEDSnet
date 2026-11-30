//! Queued router items, TX claim flags and per-pass dispatch context.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouterItem {
    Packet(Packet),
    Packed(crate::SharedBytes),
}

#[cfg(feature = "compact-packet-store")]
impl RouterItem {
    pub(super) fn park_for_queue(&mut self) -> TelemetryResult<()> {
        match self {
            Self::Packet(packet) => packet.park_for_queue()?,
            Self::Packed(bytes) => bytes.park_for_queue()?,
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RouterRxItem {
    pub(super) src: Option<RouterSideId>,
    pub(super) data: RouterItem,
    pub(super) priority: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RouterTxItem {
    Broadcast(RouterItem),
    EndToEndReplay {
        packet_id: u64,
    },
    ToSide {
        src: Option<RouterSideId>,
        dst: RouterSideId,
        data: RouterItem,
    },
    ReliableReplay {
        dst: RouterSideId,
        ty: DataType,
        seq: u32,
        bytes: crate::SharedBytes,
    },
}

impl ByteCost for RouterRxItem {
    #[cfg(feature = "compact-packet-store")]
    fn park_for_queue(&mut self) -> TelemetryResult<()> {
        self.data.park_for_queue()
    }
    #[inline]
    fn byte_cost(&self) -> usize {
        match &self.data {
            RouterItem::Packet(pkt) => pkt.byte_cost(),
            RouterItem::Packed(bytes) => size_of::<crate::SharedBytes>() + bytes.len(),
        }
    }
}

impl ByteCost for RouterTxItem {
    #[cfg(feature = "compact-packet-store")]
    fn park_for_queue(&mut self) -> TelemetryResult<()> {
        match self {
            Self::Broadcast(item) | Self::ToSide { data: item, .. } => item.park_for_queue(),
            Self::ReliableReplay { bytes, .. } => bytes.park_for_queue(),
            _ => Ok(()),
        }
    }
    #[inline]
    fn byte_cost(&self) -> usize {
        match self {
            RouterTxItem::Broadcast(data) => match data {
                RouterItem::Packet(pkt) => pkt.byte_cost(),
                RouterItem::Packed(bytes) => size_of::<crate::SharedBytes>() + bytes.len(),
            },
            RouterTxItem::EndToEndReplay { .. } => size_of::<u64>(),
            RouterTxItem::ToSide { data, .. } => match data {
                RouterItem::Packet(pkt) => pkt.byte_cost(),
                RouterItem::Packed(bytes) => size_of::<crate::SharedBytes>() + bytes.len(),
            },
            RouterTxItem::ReliableReplay { bytes, .. } => {
                size_of::<crate::SharedBytes>() + bytes.len()
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum ReplayMarkerKey {
    EndToEnd(u64),
    Hop(RouterSideId, DataType, u32),
}
impl RouterTxItem {
    pub(super) fn replay_marker_key(&self) -> Option<ReplayMarkerKey> {
        match self {
            Self::EndToEndReplay { packet_id } => Some(ReplayMarkerKey::EndToEnd(*packet_id)),
            Self::ReliableReplay { dst, ty, seq, .. } => {
                Some(ReplayMarkerKey::Hop(*dst, *ty, *seq))
            }
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum QueuedDelivery {
    Untracked,
    OrderedTail,
    Ordered,
    DeferredOrdered,
    DeferredUnordered,
    Unordered,
    ClaimedOrdered,
    ClaimedUnordered,
    LocalOrderedSide,
    DeferredLocalOrderedSide,
    ClaimedLocalOrderedSide,
    ClaimedAnchoredLocalOrderedSide,
}

// Append-only private scheduling tags; no wire or retained-record width change.
const _: () = {
    assert!(size_of::<QueuedDelivery>() == size_of::<u8>());
    assert!(QueuedDelivery::Untracked as u8 == 0);
    assert!(QueuedDelivery::ClaimedUnordered as u8 == 7);
};

pub(super) const TX_DISPOSABLE: u8 = 1;
pub(super) const TX_E2E_CHILD: u8 = 8;
#[cfg(feature = "std")]
pub(super) const TX_E2E_RETRY: u8 = 16;
#[cfg(feature = "latest-value-egress")]
pub(super) const TX_LATEST_PENDING: u8 = 2;
#[cfg(feature = "latest-value-egress")]
pub(super) const TX_HISTORY_OWNED: u8 = 4;
#[cfg(feature = "latest-value-egress")]
pub(super) const TX_CANONICAL_OWED: u8 = 32;
#[cfg(feature = "latest-value-egress")]
pub(super) const TX_CANONICAL_SERVED: u8 = 64;
#[cfg(feature = "latest-value-egress")]
pub(super) const TX_CANONICAL_TURN: u8 = TX_CANONICAL_OWED | TX_CANONICAL_SERVED;
#[cfg(feature = "latest-value-egress")]
pub(super) const TX_LATEST_TURN: u8 = 128;
#[cfg(feature = "latest-value-egress")]
pub(super) const TX_FRESH: u8 = TX_DISPOSABLE | TX_LATEST_PENDING;
#[cfg(not(feature = "latest-value-egress"))]
pub(super) const TX_FRESH: u8 = TX_DISPOSABLE;

/// Transmit queue item with flags.
/// Holds a RouterTxItem and a flag to ignore local dispatch.
/// Used internally by the Router transmit queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TxQueued {
    // Cached before queue parking; padding keeps the metadata footprint stable.
    pub(super) disposable: u8,
    pub(super) item: RouterTxItem,
    pub(super) ignore_local: bool,
    pub(super) priority: u8,
    pub(super) delivery_state: QueuedDelivery,
    pub(super) accepted_type: u32,
    pub(super) deferred_since_ms: u64,
    pub(super) retry_after_ms: u64,
}

#[derive(Clone, Copy)]
pub(super) struct TxClaim {
    pub(super) token: u32,
    pub(super) ordered: bool,
    pub(super) side_retry: bool,
}
const _: () = {
    assert!(size_of::<TxClaim>() == size_of::<(u32, bool)>());
    assert!(size_of::<Option<TxClaim>>() == size_of::<Option<(u32, bool)>>());
};
#[derive(Clone, Copy, Default)]
pub(super) struct EgressService {
    #[cfg(feature = "latest-value-egress")]
    pub(super) token: u32,
    #[cfg(feature = "latest-value-egress")]
    pub(super) side: u8,
    #[cfg(feature = "latest-value-egress")]
    pub(super) kind: u8,
}
// Stack-only arguments/results for one existing packed-frame offer. No retained
// owner, queue, wire field or allocation is introduced by this code sharing.
pub(super) struct PackedFrameOffer {
    pub(super) ty: DataType,
    pub(super) priority: u8,
    pub(super) service: EgressService,
}
pub(super) struct PackedFrameOutcome {
    pub(super) result: TelemetryResult<()>,
    pub(super) attempts_total: usize,
    pub(super) sent_bytes: usize,
}

#[derive(Default)]
pub(super) struct DispatchContext {
    // Retain a denied queued replay's service band across side-owned retries.
    pub(super) priority: u8,
    pub(super) claim: Option<TxClaim>,
    /// A deferred original's first deferral time; for a dispatched Ordered
    /// side retry (no claim), its order number, kept when the side refuses
    /// it again (see `RouterInner::ordered_side_retry`).
    pub(super) since: Option<u64>,
    pub(super) completion_flags: u8,
    pub(super) admitted: bool,
    #[cfg(feature = "latest-value-egress")]
    pub(super) latest_service: EgressService,
}
impl DispatchContext {
    const TERMINAL: u8 = 1;
    const OWNER_TRANSFERRED: u8 = 2;
    const REFUSED: u8 = 4;
    pub(super) fn refused(&self) -> bool {
        self.completion_flags & Self::REFUSED != 0
    }
    pub(super) fn mark_refused(&mut self) {
        self.completion_flags |= Self::REFUSED;
    }

    pub(super) fn egress_service(&self) -> EgressService {
        #[cfg(feature = "latest-value-egress")]
        {
            self.latest_service
        }
        #[cfg(not(feature = "latest-value-egress"))]
        {
            EgressService::default()
        }
    }
    pub(super) fn yielded_canonical_turn(&self) -> bool {
        #[cfg(feature = "latest-value-egress")]
        {
            self.latest_service.side != 0
                && self.completion_flags & TX_CANONICAL_OWED != 0
                && self.admitted
        }
        #[cfg(not(feature = "latest-value-egress"))]
        {
            false
        }
    }
    pub(super) fn canonical_turn_flags(&self) -> u8 {
        #[cfg(feature = "latest-value-egress")]
        if self.completion_flags & TX_LATEST_TURN != 0 {
            return TX_LATEST_TURN;
        }
        #[cfg(feature = "latest-value-egress")]
        if self.completion_flags & TX_CANONICAL_OWED != 0 {
            return if self.admitted {
                TX_CANONICAL_SERVED
            } else {
                self.completion_flags & TX_CANONICAL_TURN
            };
        }
        0
    }

    pub(super) fn is_terminal(&self) -> bool {
        self.completion_flags & Self::TERMINAL != 0
    }
    pub(super) fn owner_transferred(&self) -> bool {
        self.completion_flags & Self::OWNER_TRANSFERRED != 0
    }
    pub(super) fn mark_terminal(&mut self) {
        self.completion_flags |= Self::TERMINAL;
    }
    pub(super) fn mark_owner_transferred(&mut self) {
        self.completion_flags |= Self::OWNER_TRANSFERRED;
    }
}
// Pack completion flags so priority fits existing padding on i686 too.
// The dispatch-only priority uses existing stack padding; retained queue,
// reliable maps and packet ownership metadata do not grow.
const _: () = assert!(
    size_of::<DispatchContext>()
        <= size_of::<(Option<TxClaim>, Option<u64>, bool, bool)>() + size_of::<u64>()
);

pub(super) struct TxWork {
    pub(super) queued: TxQueued,
    pub(super) claim: Option<TxClaim>,
    pub(super) owed_turn: bool,
    #[cfg(feature = "latest-value-egress")]
    pub(super) service: EgressService,
}

/// Sides that refused work in the current TX pass, each with the highest
/// queued priority it refused. A refused frame stays queued for its side (as
/// a side retry or child), and the next pick is that side's next frame
/// again. Normally that is right: a refusal costs microseconds, every frame
/// the side has is offered within the millisecond, and a frame it has room
/// for (by size, class or reserve) goes even behind refused ones. On a slow
/// CPU each refusal can cost most of a millisecond, and a busy side's
/// backlog, offered frame by frame, used the pass's whole time budget:
/// frames for idle sides queued behind it waited for seconds.
///
/// So once a side's refusals have run for over a millisecond, the other
/// sides get a turn: one pick passes over work bound for a refusing side at
/// or below the priority it refused. Refusals during that turn add to the
/// record (two busy sides cannot hand the turn back and forth); once a pick
/// goes through without one, or nothing else can go, the record is cleared
/// and the refusing sides are offered their frames again. A turn is one
/// pick, so a steady stream of other work cannot hold a refusing side's
/// frames back for longer, and it is outside the priority rotation. While
/// refusals are cheap nothing changes; when they are slow, other sides get
/// a pick about every millisecond.
/// Order within a side and ordered delivery are unchanged. Pass-local:
/// nothing is retained.
#[derive(Clone, Copy, Default)]
pub(super) struct PassBusySides {
    entries: [(u16, u8); PASS_BUSY_SIDES],
    len: u8,
    /// Priority of the work dispatched since the last pop, if any.
    last_priority: Option<u8>,
    /// The last pick passed over the recorded sides (their turn is owed).
    pub(super) passed_over: bool,
    /// Router time of the first refusal in the current record.
    since_ms: u64,
}
const PASS_BUSY_SIDES: usize = 8;

impl PassBusySides {
    /// Under the pop's lock: attribute handler failures since the previous
    /// pop to the work dispatched in between. Failures from before the pass's
    /// first pop are stale and only cleared. Past the table's capacity a
    /// refusing side is not recorded (it keeps its old turn).
    pub(super) fn take_failures(&mut self, st: &mut RouterInner, now_ms: u64) {
        let mut failed = core::mem::take(&mut st.tx_failed_sides);
        let Some(priority) = self.last_priority.take() else {
            return;
        };
        let passed_over = core::mem::take(&mut self.passed_over);
        if failed == 0 {
            // The other sides had their turn: the refusing sides go again.
            if passed_over {
                self.clear();
            }
            return;
        }
        if self.len == 0 {
            self.since_ms = now_ms;
        }
        while failed != 0 {
            let side = failed.trailing_zeros() as u16;
            failed &= failed - 1;
            let len = usize::from(self.len);
            if let Some(entry) = self.entries[..len].iter_mut().find(|(s, _)| *s == side) {
                entry.1 = entry.1.max(priority);
            } else if len < PASS_BUSY_SIDES {
                self.entries[len] = (side, priority);
                self.len += 1;
            }
        }
    }

    pub(super) fn dispatched(&mut self, work: &TxWork) {
        self.last_priority = Some(work.queued.priority);
    }

    /// The recorded refusals have run for over a millisecond (two clock
    /// ticks, so cheap refusals that happen to straddle one tick do not
    /// count): the other sides are owed a turn.
    pub(super) fn due(&self, now_ms: u64) -> bool {
        self.len != 0 && now_ms >= self.since_ms.saturating_add(2)
    }

    pub(super) fn clear(&mut self) {
        self.len = 0;
    }

    /// Queued work whose side is known and refused at or above its priority
    /// in this pass.
    pub(super) fn passes_over(&self, item: &TxQueued) -> bool {
        if self.len == 0 {
            return false;
        }
        let dst = match &item.item {
            RouterTxItem::ToSide { dst, .. } | RouterTxItem::ReliableReplay { dst, .. } => *dst,
            RouterTxItem::Broadcast(_) | RouterTxItem::EndToEndReplay { .. } => return false,
        };
        let Ok(dst) = u16::try_from(dst) else {
            return false;
        };
        self.entries[..usize::from(self.len)]
            .iter()
            .any(|(side, refused)| *side == dst && item.priority <= *refused)
    }
}

/// Do not allow a continuously replenished stream of control traffic to keep
/// an already-queued application packet from ever reaching a transport.
/// Priorities still determine normal ordering; this only services the oldest
/// lowest-priority item after a bounded high-priority burst.
pub(super) const MAX_PRIORITY_BURST: u8 = 8;
/// Longest fallback re-check interval for a parked unroutable original.
/// Routing changes wake parked originals at once; this bounds the delay if
/// a change arrives through a path that does not signal it.
pub(crate) const UNROUTABLE_RECHECK_MAX_MS: u64 = 256;

/// ByteCost implementation for TxQueued.
// Compare against the complete ownership metadata before the cached bit was
// added. Its padding absorbs that bit on supported ABIs. The older four-field
// tuple has different padding on i686 (u64 alignment 4) and ARM/64-bit targets
// (alignment 8), so its growth is not universally eight bytes.
const _: () = {
    assert!(
        size_of::<TxQueued>()
            == size_of::<(RouterTxItem, bool, u8, QueuedDelivery, u32, u64, u64)>()
    );
    let metadata_bytes = 2 * size_of::<u64>()
        + size_of::<u32>()
        + size_of::<QueuedDelivery>()
        + 2 * size_of::<bool>()
        + size_of::<u8>();
    let alignment = core::mem::align_of::<TxQueued>();
    let expected = (size_of::<RouterTxItem>() + metadata_bytes).div_ceil(alignment) * alignment;
    assert!(size_of::<TxQueued>() == expected);
};

impl TxQueued {
    // Shared with local-side admission: a saturated inner cost must remain MAX.
    #[inline]
    pub(super) fn cost_with_item(item_cost: usize) -> usize {
        item_cost
            .saturating_add(size_of::<bool>())
            .saturating_add(size_of::<u8>())
            .saturating_add(2 * size_of::<u64>())
    }
}

impl ByteCost for TxQueued {
    #[cfg(feature = "compact-packet-store")]
    fn park_for_queue(&mut self) -> TelemetryResult<()> {
        self.item.park_for_queue()
    }
    /// Byte cost is the cost of the inner item plus one bool.
    #[inline]
    fn byte_cost(&self) -> usize {
        Self::cost_with_item(self.item.byte_cost())
    }
}

/// ByteCost implementation for `u64` (used by `recent_rx`).
impl ByteCost for u64 {
    /// Byte cost is size of u64.
    #[inline]
    fn byte_cost(&self) -> usize {
        size_of::<u64>()
    }
}

#[cfg(feature = "std")]
pub(super) const ACTIVE_QUEUED_TYPE_SLOTS: usize = 16;
#[cfg(feature = "std")]
#[derive(Clone, Copy)]
pub(super) struct ActiveQueuedTypeKey {
    pub(super) slot: core::num::NonZeroU8,
    pub(super) kind: u32,
}
#[cfg(feature = "std")]
pub(super) struct QueuedTxActivityGuard<'a> {
    pub(super) router: &'a Router,
    pub(super) key: Option<ActiveQueuedTypeKey>,
}
#[cfg(feature = "std")]
impl Drop for QueuedTxActivityGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.router.state.lock();
        if let Some(key) = self.key {
            let slot = &mut state.active_queued_types[usize::from(key.slot.get() - 1)];
            assert_eq!(slot.0, key.kind, "active queued type guard changed owner");
            slot.1 = slot.1.checked_sub(1).expect("active queued type underflow");
            if slot.1 == 0 {
                slot.0 = 0;
            }
        }
        let total = self
            .router
            .active_queued_tx
            .load(core::sync::atomic::Ordering::Acquire);
        self.router.active_queued_tx.store(
            total.checked_sub(1).expect("active queued TX underflow"),
            core::sync::atomic::Ordering::Release,
        );
    }
}
