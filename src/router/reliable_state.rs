//! Hop-by-hop and end-to-end reliable delivery state.

use super::*;

#[derive(Debug, Clone)]
pub(super) struct ReliableTxState {
    // Zero is a sticky failed Ordered hop (the side refused a frame for
    // good). Never serialized on the wire.
    pub(super) next_seq: u32,
    pub(super) sent_order: VecDeque<u32>,
    pub(super) sent: OrdMap<u32, ReliableSent>,
    /// An Ordered hop that gave up on its frames in flight and is finding
    /// where the receiver stands before it sends again.
    pub(super) resync: Option<HopResync>,
}

/// After an Ordered hop exhausts its retries (an outage longer than the retry
/// window), the receiver may hold any prefix of the frames given up on: their
/// ACKs may be what was lost. The sender keeps one probe in history: the
/// first given-up frame renumbered to the sequence just below it, which the
/// receiver has already passed, so it discards the probe and answers with its
/// cumulative ACK (the last sequence it delivered). Once ACKs have settled
/// for one retry interval the stream resumes right after that ACK; new frames
/// wait meanwhile (the side reports a transient refusal), so nothing is
/// reordered or sent into a gap. A receiver taking network-control receipts
/// instead of hop sequences confirms the probe itself, and the stream resumes
/// where it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HopResync {
    pub(super) probe: u32,
    /// Highest ACK at or above `probe` seen so far, and when.
    pub(super) ack: Option<u32>,
    pub(super) ack_at_ms: u64,
}

/// A tentative ACK has authority only for this exact currently active offer;
/// it is applied after full callback success, never after refusal/partial IO.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FirstHopOffer {
    Complete,
    Pending,
    Active,
    AckedActive,
}
impl FirstHopOffer {
    pub(super) fn pending(self) -> bool {
        self != Self::Complete
    }
    pub(super) fn active(self) -> bool {
        matches!(self, Self::Active | Self::AckedActive)
    }
}

#[derive(Debug, Clone)]
pub(super) struct ReliableSent {
    pub(super) bytes: crate::SharedBytes,
    // Tagged by first_offer.pending(): immutable origin filter before the first
    // complete offer, otherwise the last complete offer time. Never an identity.
    pub(super) offer_stamp: u64,
    pub(super) first_offer: FirstHopOffer,
    pub(super) retries: u32,
    pub(super) queued: bool,
    pub(super) partial_acked: bool,
}

// The std-only cached type grows the native boxed owner by up to one u64
// alignment unit. Reserve/charge that bounded metadata, not just its u32 width.
#[cfg(feature = "std")]
pub(super) const PENDING_TYPE_METADATA_BYTES: usize = size_of::<u64>();

#[derive(Debug, Clone)]
pub(super) struct EndToEndReliableSent {
    #[cfg(feature = "std")]
    pub(super) completion_epoch: u64,
    // std-only ownership inspection must not materialize a retained Packed
    // payload. Zero is unknown provenance and remains conservatively pending.
    #[cfg(feature = "std")]
    pub(super) pending_type: u32,
    pub(super) ordered_type: Option<u32>,
    pub(super) waiting_for_predecessor: bool,
    pub(super) data: RouterItem,
    pub(super) pending_destinations: OrdMap<u64, RouterSideId>,
    pub(super) tracked_destinations: bool,
    pub(super) last_send_ms: u64,
    pub(super) retries: u32,
    pub(super) queued: bool,
}

impl EndToEndReliableSent {
    // Keeping the retained packet inline makes each B-tree leaf several KiB.
    // Small independent records avoid that contiguous allocation on fragmented
    // embedded heaps. A failed record allocation remains retryable pressure.
    pub(super) fn try_box(self) -> TelemetryResult<Box<Self>> {
        let layout = core::alloc::Layout::new::<Self>();
        // SAFETY: layout is nonzero and valid for Self. On failure self drops
        // normally. On success initialize exactly once and transfer ownership
        // to Box, which uses the same global allocator and layout on drop.
        let ptr = unsafe { alloc::alloc::alloc(layout).cast::<Self>() };
        if ptr.is_null() {
            return Err(TelemetryError::Io("memory pressure"));
        }
        unsafe {
            ptr.write(self);
            Ok(Box::from_raw(ptr))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ControlRxMode {
    HopWindow,
    Reserved,
    BoundReceipt,
}

#[derive(Debug, Clone)]
pub(super) struct ReliableRxState {
    pub(super) expected_seq: u32,
    pub(super) buffered: RouterMap<u32, crate::SharedBytes>,
    pub(super) control_mode: ControlRxMode,
    pub(super) control_token: u64,
}

// Logical incremental record growth relative to the prior return-route value.
// This is not the full BTree allocation cost; allocator node deltas are measured
// separately. The fixed RouterInner sequence is part of object footprint.
pub(super) const RELIABLE_RETURN_ROUTE_EXTRA_LOGICAL_BYTES: usize = size_of::<u64>();

#[derive(Debug, Clone)]
pub(super) struct ReliableReturnRouteState {
    pub(super) side: RouterSideId,
    // A final receipt can be lost after local delivery or completion of every
    // child owner. Retain that fact for the lifetime of this bounded route.
    pub(super) delivery_completed: bool,
    pub(super) local_admission_completed: bool,
    pub(super) local_admission_token: u64,
    pub(super) admission_cancelled: bool,
    pub(super) admission_committing: bool,
    pub(super) last_replay_ms: u64,
    // A legacy contract names this router, not its downstream owner.
    // Translate the child receipt back to the router identity and original
    // packet ID that the upstream publisher is awaiting.
    pub(super) upstream_contract: Option<(u64, u64)>,
}

// Same-ID direct RX must not certify a cached observation while its required
// callback is still deciding. This lease never holds state across callbacks.
pub(super) struct ReliableLocalAdmissionGuard<'a> {
    pub(super) router: &'a Router,
    pub(super) packet_id: u64,
    pub(super) token: u64,
    // A duplicate of an already-delivered packet on another side than the
    // one its receipts return to: its receipt also goes back on this side,
    // toward that side's sender (a cycle's other path, e.g. a segment proxy
    // forwarding the same write). The return route itself is unchanged.
    pub(super) cross_side: Option<RouterSideId>,
    // This admission created the return route (none was retained for the
    // packet ID): a copy whose route was evicted relearns it here.
    pub(super) created_route: bool,
}
#[cfg(all(test, feature = "std"))]
std::thread_local! {
    pub(super) static LOCAL_ADMISSION_CHECKS: core::cell::Cell<usize> = const {core::cell::Cell::new(0)};
}
impl ReliableLocalAdmissionGuard<'_> {
    pub(super) fn check_locked(&self, state: &RouterInner) -> TelemetryResult<()> {
        #[cfg(all(test, feature = "std"))]
        LOCAL_ADMISSION_CHECKS.with(|count| count.set(count.get() + 1));
        if state
            .reliable_return_routes
            .get(&self.packet_id)
            .is_some_and(|route| {
                route.local_admission_token == self.token && !route.admission_cancelled
            })
        {
            Ok(())
        } else {
            Err(TelemetryError::Io("side changed during rx"))
        }
    }
    pub(super) fn check(&self) -> TelemetryResult<()> {
        self.check_locked(&self.router.state.lock())
    }
    pub(super) fn begin_commit(&self, local_accepted: bool) -> TelemetryResult<()> {
        let mut state = self.router.state.lock();
        self.check_locked(&state)?;
        let route = state
            .reliable_return_routes
            .get_mut(&self.packet_id)
            .expect("checked lease");
        route.admission_committing = true;
        route.local_admission_completed |= local_accepted;
        Ok(())
    }
    pub(super) fn end_commit(&self) {
        let mut state = self.router.state.lock();
        if let Some(route) = state.reliable_return_routes.get_mut(&self.packet_id)
            && route.local_admission_token == self.token
        {
            route.admission_committing = false;
        }
    }
}

impl Drop for ReliableLocalAdmissionGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.router.state.lock();
        let cancelled = if let Some(route) = state.reliable_return_routes.get_mut(&self.packet_id)
            && route.local_admission_token == self.token
        {
            route.local_admission_token = 0;
            route.admission_committing = false;
            route.admission_cancelled
        } else {
            false
        };
        if cancelled {
            state.reliable_return_routes.remove(&self.packet_id);
            state
                .reliable_return_route_order
                .retain(|id| *id != self.packet_id);
        }
    }
}
