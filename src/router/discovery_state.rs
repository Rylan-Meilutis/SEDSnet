//! Per-sender and per-side discovery state and throttles.

use super::*;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct DiscoverySenderState {
    /// Numeric identity advertised for this hostname. Compact frames may carry
    /// this address instead of the hostname, so routing must accept either.
    pub(super) advertised_address: Option<u32>,
    pub(super) reachable: Vec<DataEndpoint>,
    pub(super) advertised_reachable: Vec<DataEndpoint>,
    pub(super) reachable_network_variables: Vec<DataType>,
    pub(super) reachable_timesync_sources: Vec<String>,
    pub(super) advertised_reachable_timesync_sources: Vec<String>,
    pub(super) link_capabilities: Option<discovery::LinkCapabilities>,
    pub(super) topology_boards: Arc<Vec<TopologyBoardNode>>,
    pub(super) has_full_topology: bool,
    pub(super) has_schema: bool,
    /// Times this node's chunk receive budget refused this peer's catalog,
    /// and the earliest time a missing-schema request may name it again.
    pub(super) schema_refusals: u8,
    pub(super) schema_retry_at_ms: u64,
    // Address/Schema publishers may be behind a transparent relay. Only a
    // validated, nonforwardable hop-local advertisement proves an immediate
    // peer. Its age must not be renewed by forwarded traffic or telemetry.
    pub(super) has_hop_local_evidence: bool,
    pub(super) last_hop_local_ms: u64,
    pub(super) last_seen_ms: u64,
}

impl DiscoverySenderState {
    pub(super) fn observe_hop_local(&mut self, now_ms: u64) {
        self.has_hop_local_evidence = true;
        self.last_hop_local_ms = now_ms;
    }
    pub(super) fn has_live_hop_local_evidence(&self, now_ms: u64) -> bool {
        self.has_hop_local_evidence
            && now_ms.wrapping_sub(self.last_hop_local_ms) <= DISCOVERY_ROUTE_TTL_MS
    }
}

/// `ManagedVariableSubscription::value_id` of a GET this router forwarded
/// without a cached value: the next replayed value of the type from another
/// side passes through once toward the requester.
pub(super) const MANAGED_PASS_THROUGH_GRANT: u64 = 0;

/// Whether this build records and answers `MANAGED_PASS_THROUGH_GRANT`s
/// (feature `transit-refresh`, implied by `std`). Without it the code paths
/// fold away: such a value ID is an ordinary one.
pub(super) const TRANSIT_REFRESH: bool = cfg!(feature = "transit-refresh");

/// One bounded hop-send grant per requested variable and ingress segment.
/// It does not create a new value or a new end-to-end reader cohort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ManagedVariableSubscription {
    pub(super) last_seen_ms: u64,
    pub(super) next_refresh_ms: u64,
    pub(super) request_id: u64,
    pub(super) value_id: u64,
    pub(super) upstream: RouterSideId,
    pub(super) ty: DataType,
    pub(super) requester: u32,
    pub(super) writer: u32,
    pub(super) refresh_pending: bool,
}

pub(super) fn reserve_managed_subscriptions(
    requests: &mut Vec<ManagedVariableSubscription>,
    additional: usize,
) -> TelemetryResult<()> {
    let needed = requests
        .len()
        .checked_add(additional)
        .ok_or(TelemetryError::Io("memory pressure"))?;
    if needed <= requests.capacity() {
        return Ok(());
    }
    let bytes = needed
        .checked_mul(size_of::<ManagedVariableSubscription>())
        .ok_or(TelemetryError::Io("memory pressure"))?;
    crate::memory_admission::check(bytes, bytes)?;
    requests
        .try_reserve_exact(additional)
        .map_err(|_| TelemetryError::Io("memory pressure"))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct DiscoverySideState {
    pub(super) reachable: Vec<DataEndpoint>,
    pub(super) reachable_network_variables: Vec<DataType>,
    pub(super) requested_network_variables: Vec<ManagedVariableSubscription>,
    pub(super) reachable_timesync_sources: Vec<String>,
    pub(super) last_seen_ms: u64,
    pub(super) announcers: OrdMap<String, Box<DiscoverySenderState>>,
}

impl DiscoverySideState {
    pub(super) fn try_clone(&self) -> TelemetryResult<Self> {
        // A refused new record leaves the authoritative route unchanged. Clone
        // pointer values explicitly instead of adding infallible Box::clone
        // allocations to the existing admitted snapshot path.
        let announcers = crate::peer_record::try_clone_map(&self.announcers)?;
        let mut requests = Vec::new();
        reserve_managed_subscriptions(&mut requests, self.requested_network_variables.len())?;
        requests.extend_from_slice(&self.requested_network_variables);
        Ok(Self {
            reachable: self.reachable.clone(),
            reachable_network_variables: self.reachable_network_variables.clone(),
            requested_network_variables: requests,
            reachable_timesync_sources: self.reachable_timesync_sources.clone(),
            last_seen_ms: self.last_seen_ms,
            announcers,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum SchemaResponsePhase {
    #[default]
    Idle,
    PrefixBuilding,
    CatalogWaiting,
    CatalogBuilding,
    Owned,
}

pub(super) const HEARD_REQUESTS_MAX: u8 = 3;

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct HeardSenderState {
    pub(super) undescribed: Option<(u64, u64)>,
    /// Topology requests made for `undescribed`: it stops arming after
    /// HEARD_REQUESTS_MAX (a sender that never announces must not keep asking).
    pub(super) heard_requests: u8,
    pub(super) described: (u32, u64),
    /// The next topology-request interval on this side while something stays
    /// undescribed: 1 s, 2 s, 4 s, then 5 s; back to 1 s once described.
    pub(super) retry_ms: u32,
}

#[inline(never)]
pub(super) fn heard_slot(
    heard: &mut Vec<(RouterSideId, HeardSenderState)>,
    side: RouterSideId,
) -> &mut HeardSenderState {
    let index = match heard.iter().position(|(s, _)| *s == side) {
        Some(index) => index,
        None => {
            heard.push((side, HeardSenderState::default()));
            heard.len() - 1
        }
    };
    &mut heard[index].1
}

#[derive(Debug, Clone, Default)]
pub(super) struct DiscoverySideThrottleState {
    pub(super) next_topology_request_ms: u64,
    pub(super) next_schema_request_ms: u64,
    // Bounded per-side rotation; advance only after query admission.
    pub(super) schema_request_cursor: u32,
    // Request bursts share one active catalog and one fresh pending generation.
    // No payload is retained here: the existing TX queue owns partial transfers.
    pub(super) next_schema_response_ms: u64,
    pub(super) schema_response_packet_id: u64,
    pub(super) schema_response_phase: SchemaResponsePhase,
    pub(super) flags: u8,
    pub(super) next_ping_ms: u64,
    // Scheduled and accepted sends differ when a constrained link is backed up.
    pub(super) last_liveness_tx_ms: u64,
    pub(super) incremental_retries_remaining: u8,
    pub(super) last_topology: Vec<TopologyBoardNode>,
}

impl DiscoverySideThrottleState {
    #[inline]
    fn flag(&self, mask: u8) -> bool {
        self.flags & mask != 0
    }
    #[inline]
    fn set_flag(&mut self, mask: u8, value: bool) {
        if value {
            self.flags |= mask;
        } else {
            self.flags &= !mask;
        }
    }
    #[inline]
    pub(super) fn schema_response_active(&self) -> bool {
        self.flag(1 << 0)
    }
    #[inline]
    pub(super) fn set_schema_response_active(&mut self, value: bool) {
        self.set_flag(1 << 0, value)
    }
    #[inline]
    pub(super) fn schema_response_started(&self) -> bool {
        self.flag(1 << 1)
    }
    #[inline]
    pub(super) fn set_schema_response_started(&mut self, value: bool) {
        self.set_flag(1 << 1, value)
    }
    #[inline]
    pub(super) fn schema_response_pending(&self) -> bool {
        self.flag(1 << 2)
    }
    #[inline]
    pub(super) fn set_schema_response_pending(&mut self, value: bool) {
        self.set_flag(1 << 2, value)
    }
    #[inline]
    pub(super) fn pending_incremental(&self) -> bool {
        self.flag(1 << 3)
    }
    #[inline]
    pub(super) fn set_pending_incremental(&mut self, value: bool) {
        self.set_flag(1 << 3, value)
    }
    #[inline]
    pub(super) fn has_sent_full(&self) -> bool {
        self.flag(1 << 4)
    }
    #[inline]
    pub(super) fn set_has_sent_full(&mut self, value: bool) {
        self.set_flag(1 << 4, value)
    }

    pub(super) fn liveness_due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_ping_ms
            && now_ms.saturating_sub(self.last_liveness_tx_ms)
                >= DISCOVERY_SLOW_LINK_PING_INTERVAL_MS
    }
}

#[cfg(feature = "timesync")]
#[derive(Debug, Clone, Default)]
pub(super) struct TimeSyncSideThrottleState {
    pub(super) next_allowed_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DiscoveryAdvertiseLevel {
    MinimalPing,
    Incremental,
    Full,
}
