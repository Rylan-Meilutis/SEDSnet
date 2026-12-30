//! Heard-sender bookkeeping and periodic discovery announcements.

use super::*;

impl Router {
    /// Data heard on a side from a sender no fresh discovery describes (its
    /// route aged out during a cut longer than the TTL): remember it so the
    /// next poll asks that side for topology instead of waiting for the
    /// sender's next discovery packet (R3-C: 4.7 s).
    #[inline(never)]
    pub(super) fn note_heard_sender(&self, sender: &str, src: Option<RouterSideId>) {
        if src.is_none() || sender.starts_with("E2EACK:") {
            return;
        }
        match sender
            .strip_prefix("@addr:")
            .and_then(|value| value.parse::<u32>().ok())
        {
            Some(address) => self.note_heard_address(address, src),
            None => self.note_heard_name(Self::sender_hash(sender), src),
        }
    }
    #[inline(never)]
    pub(super) fn note_heard_address(&self, address: u32, src: Option<RouterSideId>) {
        let Some(side) = src else { return };
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        if st.discovery_heard.iter().any(|(s, h)| {
            *s == side && h.described.0 == address && now_ms.saturating_sub(h.described.1) < 1_000
        }) {
            return;
        }
        let Some(name) =
            Self::hostname_for_address_borrowed_locked(&st, address).map(Self::sender_hash)
        else {
            return;
        };
        if name == Self::sender_hash(self.sender_arc().as_ref())
            || Self::sender_described_locked(&st, side, name, now_ms)
        {
            heard_slot(&mut st.discovery_heard, side).described = (address, now_ms);
            return;
        }
        let slot = heard_slot(&mut st.discovery_heard, side);
        if slot.undescribed.is_none_or(|(old, _)| old != name) {
            slot.heard_requests = 0;
        }
        slot.undescribed = Some((name, now_ms));
    }
    #[inline(never)]
    fn note_heard_name(&self, name: u64, src: Option<RouterSideId>) {
        let Some(side) = src else { return };
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        if name == Self::sender_hash(self.sender_arc().as_ref())
            || Self::sender_described_locked(&st, side, name, now_ms)
        {
            return;
        }
        let slot = heard_slot(&mut st.discovery_heard, side);
        if slot.undescribed.is_none_or(|(old, _)| old != name) {
            slot.heard_requests = 0;
        }
        slot.undescribed = Some((name, now_ms));
    }

    /// Announce this node on every side as at start-up (its address and link
    /// capabilities, endpoints and topology): a peer sent zstd this node does
    /// not advertise decoding, so that peer has not heard this node.
    #[cfg(feature = "honest-codec-caps")]
    #[cold]
    #[inline(never)]
    fn announce_capabilities_now(&self, now_ms: u64) -> TelemetryResult<()> {
        {
            let mut st = self.state.lock();
            // The flag stays set while the step has not passed, so the next
            // announcement goes out when it has.
            let Some(step) = unadvertised_zstd_step(
                now_ms,
                st.unadvertised_zstd_next_ms,
                st.unadvertised_zstd_step_ms,
            ) else {
                return Ok(());
            };
            st.unadvertised_zstd_step_ms = step;
            st.unadvertised_zstd_next_ms = now_ms.saturating_add(u64::from(step));
            crate::routing_config::clear_unadvertised_zstd();
            for side in 0..st.sides.len() {
                st.discovery_side_throttle
                    .entry(side)
                    .or_default()
                    .set_has_sent_full(false);
            }
        }
        self.queue_discovery_announce(false, false)
    }

    pub(super) fn poll_discovery_announce(&self) -> TelemetryResult<bool> {
        let now_ms = self.clock.now_ms();
        // A peer sent zstd this node does not advertise decoding: it has not
        // heard this node yet (a newcomer on a shared bus, or a lost
        // announcement). Announce now instead of at the next cadence.
        #[cfg(feature = "honest-codec-caps")]
        if crate::routing_config::unadvertised_zstd_pending() {
            self.announce_capabilities_now(now_ms)?;
        }
        // One lock serves the whole poll unless a recovery request has to be
        // sent (sending takes the lock itself).
        let mut st = self.state.lock();
        #[cfg(feature = "std")]
        {
            let dirty = st
                .local_services
                .as_ref()
                .is_some_and(|local| local.managed_registration_dirty);
            if dirty {
                Self::note_discovery_topology_change_locked(&mut st, now_ms);
                if let Some(local) = st.local_services.as_mut() {
                    local.managed_registration_dirty = false;
                }
            }
        }
        // An address/keepalive proves liveness, not receipt of the detailed
        // baseline. Recover a lost bootstrap without waiting 120 seconds or
        // discarding existing routes. Coalesce all missing peers on one side.
        let recovery_sides = {
            let mut due = Vec::new();
            for side in 0..st.sides.len() {
                let (heard, heard_requests) = st
                    .discovery_heard
                    .iter()
                    .find(|(s, _)| *s == side)
                    .map_or((None, 0), |(_, h)| (h.undescribed, h.heard_requests));
                let heard_missing = heard_requests < HEARD_REQUESTS_MAX
                    && heard.is_some_and(|(name, at)| {
                        now_ms.saturating_sub(at) <= DISCOVERY_ROUTE_TTL_MS
                            && !Self::sender_described_locked(&st, side, name, now_ms)
                    });
                // Described now (or aged): forget it. Past its request cap it is
                // kept, so the same silent sender does not re-arm.
                if heard.is_some_and(|(name, at)| {
                    now_ms.saturating_sub(at) > DISCOVERY_ROUTE_TTL_MS
                        || Self::sender_described_locked(&st, side, name, now_ms)
                }) && let Some((_, h)) = st.discovery_heard.iter_mut().find(|(s, _)| *s == side)
                {
                    h.undescribed = None;
                    h.heard_requests = 0;
                }
                let missing = heard_missing
                    || st.discovery_routes.get(&side).is_some_and(|route| {
                        route.announcers.iter().any(|(name, peer)| {
                            !peer.has_full_topology
                                && now_ms.saturating_sub(peer.last_seen_ms) < DISCOVERY_ROUTE_TTL_MS
                                && !route.announcers.values().any(|bridge| {
                                    bridge.has_full_topology
                                        && now_ms.saturating_sub(bridge.last_seen_ms)
                                            < DISCOVERY_ROUTE_TTL_MS
                                        && bridge
                                            .topology_boards
                                            .iter()
                                            // A bridge describes the peer only with its
                                            // endpoints: a backup station lists a primary it lost
                                            // with none (R2-C: the returning primary owned
                                            // no status for 5.4 s).
                                            .any(|board| {
                                                board.sender_id == *name
                                                    && !board.reachable_endpoints.is_empty()
                                            })
                                })
                        })
                    });
                if !missing {
                    if let Some((_, h)) = st.discovery_heard.iter_mut().find(|(s, _)| *s == side) {
                        h.retry_ms = 0;
                    }
                    continue;
                }
                let due_now = {
                    let throttle = st.discovery_side_throttle.entry(side).or_default();
                    if throttle.next_topology_request_ms == 0 {
                        throttle.next_topology_request_ms =
                            now_ms.saturating_add(discovery::DISCOVERY_BASELINE_GRACE_MS);
                        false
                    } else {
                        now_ms >= throttle.next_topology_request_ms
                    }
                };
                if due_now {
                    // Bounded backoff: a lossy slow link must not storm requests
                    // (and the replies they draw) at the retry floor.
                    // Only a heard, undescribed sender (its route aged during a cut)
                    // retries fast, backing off 1 s, 2 s, 4 s and capped at
                    // HEARD_REQUESTS_MAX; an announcer still missing its
                    // baseline keeps the 5 s retry (a lossy slow link otherwise
                    // drew a storm of requests and replies that starved heartbeats).
                    let slot = heard_slot(&mut st.discovery_heard, side);
                    let step = if heard_missing {
                        slot.heard_requests = slot.heard_requests.saturating_add(1);
                        let step = if slot.retry_ms == 0 {
                            discovery::DISCOVERY_TOPOLOGY_RETRY_MS as u32
                        } else {
                            slot.retry_ms
                        };
                        slot.retry_ms = step
                            .saturating_mul(2)
                            .min(discovery::DISCOVERY_BASELINE_RETRY_MS as u32);
                        step
                    } else {
                        discovery::DISCOVERY_BASELINE_RETRY_MS as u32
                    };
                    st.discovery_side_throttle
                        .entry(side)
                        .or_default()
                        .next_topology_request_ms = now_ms.saturating_add(u64::from(step));
                    due.push(side);
                }
            }
            due
        };
        let recovering = !recovery_sides.is_empty();
        if recovering {
            drop(st);
            for side in recovery_sides {
                let pkt = discovery::build_discovery_topology_request(
                    self.sender_arc().as_ref(),
                    now_ms,
                )?;
                self.emit_internal_tx(
                    RouterTxItem::ToSide {
                        src: None,
                        dst: side,
                        data: RouterItem::Packet(pkt),
                    },
                    true,
                    true,
                )?;
            }
            st = self.state.lock();
        }
        let schema_recovery_sides = {
            let mut due = Vec::new();
            for side in 0..st.sides.len() {
                // Eligibility cannot change a future grace/retry deadline. Avoid
                // scanning/sorting all announcers on the embedded poll hot path.
                if st
                    .discovery_side_throttle
                    .get(&side)
                    .is_some_and(|throttle| {
                        throttle.next_schema_request_ms != 0
                            && now_ms < throttle.next_schema_request_ms
                    })
                {
                    continue;
                }
                let (_, count, legacy) = Self::missing_schema_request_targets(&st, side, now_ms);
                let missing = count != 0 || legacy;
                if !missing {
                    continue;
                }
                let throttle = st.discovery_side_throttle.entry(side).or_default();
                if throttle.next_schema_request_ms == 0 {
                    throttle.next_schema_request_ms =
                        now_ms.saturating_add(discovery::DISCOVERY_BASELINE_GRACE_MS);
                } else if now_ms >= throttle.next_schema_request_ms {
                    throttle.next_schema_request_ms =
                        now_ms.saturating_add(discovery::DISCOVERY_BASELINE_RETRY_MS);
                    due.push(side);
                }
            }
            due
        };
        let schema_recovering = !schema_recovery_sides.is_empty();
        let recovering = recovering || schema_recovering;
        if schema_recovering {
            drop(st);
            for side in schema_recovery_sides {
                let (addresses, count, legacy) = {
                    let st = self.state.lock();
                    Self::missing_schema_request_targets(&st, side, now_ms)
                };
                if count == 0 && !legacy {
                    continue;
                }
                let pkt = if legacy {
                    discovery::build_discovery_schema_request(self.sender_arc().as_ref(), now_ms)?
                } else {
                    discovery::build_scoped_discovery_schema_request(
                        self.sender_arc().as_ref(),
                        now_ms,
                        &addresses[..count],
                    )?
                };
                self.emit_internal_tx(
                    RouterTxItem::ToSide {
                        src: None,
                        dst: side,
                        data: RouterItem::Packet(pkt),
                    },
                    true,
                    true,
                )?;
                if !legacy
                    && let Some(throttle) = self.state.lock().discovery_side_throttle.get_mut(&side)
                {
                    throttle.schema_request_cursor = addresses[count - 1];
                }
            }
            st = self.state.lock();
        }
        let due = {
            let removed = Self::prune_discovery_routes_locked(&mut st, now_ms);
            if removed {
                self.reconcile_end_to_end_reliable_destinations_locked(&mut st)?;
                Self::note_discovery_topology_change_locked(&mut st, now_ms);
            }
            st.fit_discovery_budget();
            let has_any = st.sides.iter().enumerate().any(|(side_id, side)| {
                let Some(side) = side.as_ref() else {
                    return false;
                };
                if !self.route_allowed_locked(&st, None, Some(DataType::DiscoveryAnnounce), side_id)
                {
                    return false;
                }
                let _ = side;
                let in_flight = st.reliable_tx.iter().any(|((pending_side, ty), tx_state)| {
                    *pending_side == side_id
                        && !tx_state.sent.is_empty()
                        && DataType::try_from_u32(*ty).is_some_and(discovery::is_discovery_type)
                });
                st.discovery_side_throttle
                    .get(&side_id)
                    .is_none_or(|throttle| {
                        (!in_flight
                            && (!throttle.has_sent_full() || throttle.pending_incremental()))
                            || throttle.liveness_due(now_ms)
                    })
            });
            if st.sides.is_empty() || !has_any {
                return Ok(recovering);
            }
            st.discovery_cadence.due(now_ms)
        };
        drop(st);
        if !due {
            return Ok(recovering);
        }
        // Runtime liveness/topology refreshes must stay small. A full schema
        // is sent by the initial explicit announce and in response to
        // DiscoverySchemaRequest; repeating it at every cadence can starve
        // commands on constrained serial and radio links.
        // A stalled reliable link must not prevent freshly learned routes
        // from propagating across another healthy side. Only omit the side
        // that already has discovery awaiting its hop ACK, except for bounded
        // liveness pings that must not depend on that ACK arriving.
        self.queue_discovery_announce(false, true)?;
        Ok(true)
    }

    pub(super) fn learn_discovery_packet(
        &self,
        pkt: &Packet,
        src: Option<RouterSideId>,
        called_from_queue: bool,
    ) -> TelemetryResult<bool> {
        self.learn_discovery_packet_with_get_admission(pkt, src, called_from_queue, &mut false)
    }
}

/// Pacing of announcements drawn by unadvertised zstd (see
/// `routing_config::note_zstd_received`): `None` while the current step has
/// not passed, else the step to wait after this announcement.
///
/// The first announcement of an episode goes out at once and the next waits
/// `UNADVERTISED_ZSTD_ANNOUNCE_MS`. While zstd keeps arriving each step
/// doubles, up to `DISCOVERY_SLOW_LINK_FULL_INTERVAL_MS` (the slowest
/// regular full announcement), so a sender that never learns cannot hold a
/// slow side at one full announcement a second. Once no announcement was
/// due for two steps the episode is over and the next starts again at the
/// shortest step. A clock that steps back counts as a new episode.
#[cfg(feature = "honest-codec-caps")]
pub(super) fn unadvertised_zstd_step(now_ms: u64, next_ms: u64, step_ms: u32) -> Option<u32> {
    let base = crate::routing_config::UNADVERTISED_ZSTD_ANNOUNCE_MS;
    let cap = crate::discovery::DISCOVERY_SLOW_LINK_FULL_INTERVAL_MS as u32;
    let last_ms = next_ms.saturating_sub(u64::from(step_ms));
    if step_ms == 0 || now_ms < last_ms {
        return Some(base);
    }
    if now_ms < next_ms {
        return None;
    }
    if now_ms - last_ms >= 2 * u64::from(step_ms) {
        return Some(base);
    }
    Some(step_ms.saturating_mul(2).min(cap))
}

#[cfg(all(test, feature = "honest-codec-caps"))]
mod unadvertised_zstd_step_tests {
    use super::unadvertised_zstd_step as step;

    #[test]
    fn steps_double_to_the_slow_link_cadence_and_reset_when_quiet() {
        // First announcement of an episode: at once, then 1 s.
        assert_eq!(step(10_000, 0, 0), Some(1_000));
        // Inside the step: wait.
        assert_eq!(step(10_500, 11_000, 1_000), None);
        // zstd keeps arriving: 2 s, 4 s, ... up to 120 s.
        assert_eq!(step(11_000, 11_000, 1_000), Some(2_000));
        assert_eq!(step(13_000, 13_000, 2_000), Some(4_000));
        assert_eq!(step(200_000, 200_000, 64_000), Some(120_000));
        assert_eq!(step(320_000, 320_000, 120_000), Some(120_000));
        // Quiet for two steps: a new episode starts at 1 s.
        assert_eq!(step(15_000, 13_000, 2_000), Some(1_000));
    }

    #[test]
    fn a_clock_that_steps_back_starts_a_new_episode() {
        // Last announcement at 100 s, next due at 164 s; the clock steps
        // back to 5 s. Without this the node would stay silent ~159 s.
        assert_eq!(step(5_000, 164_000, 64_000), Some(1_000));
        // A small step back still inside the step keeps waiting.
        assert_eq!(step(120_000, 164_000, 64_000), None);
    }
}
