//! Client, reliable and runtime statistics export and queued-TX tracking.

use super::*;

impl Router {
    pub fn client_stats(&self, sender_id: &str) -> Option<ClientStatsSnapshot> {
        let now_ms = self.clock.now_ms();
        let st = self.state.lock();
        let mut side_ids = Vec::new();
        let mut side_names = Vec::new();
        let mut last_seen_ms = None::<u64>;
        let mut reachable_endpoints = Vec::new();
        let mut reachable_timesync_sources = Vec::new();
        let mut packets_sent = 0u64;
        let mut packets_received = 0u64;
        let mut bytes_sent = 0u64;
        let mut bytes_received = 0u64;

        for (side_id, route) in &st.discovery_routes {
            let Some(sender_state) = route.announcers.get(sender_id) else {
                continue;
            };
            side_ids.push(*side_id);
            if let Some(side_name) = st
                .sides
                .get(*side_id)
                .and_then(|side| side.as_ref())
                .map(|side| side.name.clone())
            {
                side_names.push(side_name.to_string());
            }
            last_seen_ms = Some(last_seen_ms.unwrap_or(0).max(sender_state.last_seen_ms));
            reachable_endpoints.extend(sender_state.reachable.iter().copied());
            reachable_timesync_sources
                .extend(sender_state.reachable_timesync_sources.iter().cloned());
            if let Some(stats) = st.side_runtime_stats.get(side_id) {
                packets_sent = packets_sent.saturating_add(stats.tx_packets);
                packets_received = packets_received.saturating_add(stats.rx_packets);
                bytes_sent = bytes_sent.saturating_add(stats.tx_bytes);
                bytes_received = bytes_received.saturating_add(stats.rx_bytes);
            }
        }

        if side_ids.is_empty() {
            return None;
        }
        reachable_endpoints.retain(|ep| !discovery::is_router_control_endpoint(*ep));
        crate::small_sort::sort(&mut reachable_endpoints);
        reachable_endpoints.dedup();
        crate::small_sort::sort(&mut reachable_timesync_sources);
        reachable_timesync_sources.dedup();
        crate::small_sort::sort(&mut side_ids);
        side_ids.dedup();
        crate::small_sort::sort(&mut side_names);
        side_names.dedup();
        let age_ms = last_seen_ms.map(|seen| now_ms.saturating_sub(seen));
        Some(ClientStatsSnapshot {
            sender_id: sender_id.to_string(),
            connected: age_ms.is_some_and(|age| age <= DISCOVERY_ROUTE_TTL_MS),
            side_ids,
            side_names,
            last_seen_ms,
            age_ms,
            reachable_endpoints,
            reachable_timesync_sources,
            packets_sent,
            packets_received,
            bytes_sent,
            bytes_received,
        })
    }

    /// Copy bounded metadata into caller storage without allocating. Returns
    /// the total pending count across all pages. Copy begins at `first`; rows
    /// outside the pending range and unused owner slots are zeroed.
    pub fn copy_reliable_pending_stats(
        &self,
        first: usize,
        rows: &mut [crate::diagnostics::ReliablePendingRow],
    ) -> usize {
        rows.fill(crate::diagnostics::ReliablePendingRow::default());
        let st = self.state.lock();
        for (row, (&id, sent)) in rows
            .iter_mut()
            .zip(st.end_to_end_reliable_tx.iter().skip(first))
        {
            row.packet_id = id;
            row.last_send_ms = sent.last_send_ms;
            row.data_type = Self::item_data_type(&sent.data).map_or(0, DataType::as_u32);
            row.pending_count = sent.pending_destinations.len().min(u32::MAX as usize) as u32;
            row.retries = sent.retries;
            row.flags = u32::from(sent.queued)
                | (u32::from(sent.waiting_for_predecessor) << 1)
                | (u32::from(
                    st.reliable_return_routes
                        .get(&id)
                        .is_some_and(|route| route.upstream_contract.is_some()),
                ) << 2)
                | (u32::from(sent.tracked_destinations) << 3);
            for (out, owner) in row
                .pending_owners
                .iter_mut()
                .zip(sent.pending_destinations.keys())
            {
                *out = *owner;
            }
        }
        st.end_to_end_reliable_tx.len()
    }

    /// Snapshot outstanding reliable deliveries for diagnostics. Allocates
    /// metadata bounded by the existing pending window; never clones payloads
    /// or changes retry timing. Known std owner types use cached metadata;
    /// unknown types and non-std builds retain payload decoding as a fallback.
    /// Not needed in the normal dispatch hot path.
    pub fn export_reliable_pending_stats(&self) -> Vec<crate::diagnostics::ReliablePendingStats> {
        let st = self.state.lock();
        st.end_to_end_reliable_tx
            .iter()
            .filter_map(|(&packet_id, sent)| {
                Some(crate::diagnostics::ReliablePendingStats {
                    packet_id,
                    data_type: {
                        #[cfg(feature = "std")]
                        {
                            if sent.pending_type != 0 {
                                DataType(sent.pending_type)
                            } else {
                                Self::item_data_type(&sent.data).ok()?
                            }
                        }
                        #[cfg(not(feature = "std"))]
                        {
                            Self::item_data_type(&sent.data).ok()?
                        }
                    },
                    pending_destinations: sent.pending_destinations.keys().copied().collect(),
                    retries: sent.retries,
                    queued: sent.queued,
                    waiting_for_predecessor: sent.waiting_for_predecessor,
                    last_send_ms: sent.last_send_ms,
                })
            })
            .collect()
    }

    pub fn export_runtime_stats(&self) -> RuntimeStatsSnapshot {
        let now_ms = self.clock.now_ms();
        #[cfg(feature = "timesync")]
        let timesync_sub_minimum_rejects = self.timesync_sub_minimum_rejects();
        #[cfg(not(feature = "timesync"))]
        let timesync_sub_minimum_rejects = 0;
        let isr_rx = self
            .isr_rx_queue
            .as_ref()
            .and_then(|queue| queue.snapshot())
            .unwrap_or((0, 0));
        let st = self.state.lock();

        let (replay_len, replay_bytes) = if self.cfg.role.local_services() {
            (0, 0)
        } else {
            st.replay_counters()
        };
        let mut sides = Vec::new();
        for (side_id, side) in st.sides.iter().enumerate() {
            let Some(side) = side.as_ref() else { continue };
            let empty_stats = SideRuntimeStatsInner::default();
            let stats = st
                .side_runtime_stats
                .get(&side_id)
                .map(Box::as_ref)
                .unwrap_or(&empty_stats);
            let adaptive = st
                .adaptive_route_stats
                .get(&side_id)
                .cloned()
                .unwrap_or_default()
                .snapshot(now_ms, true);
            let (tx_template_count, rx_template_count) = st
                .side_transport
                .get(&side_id)
                .map(|state| (state.tx_template_count(), state.rx_template_count()))
                .unwrap_or((0, 0));
            let mut data_types: Vec<RuntimeTypeStats> = stats
                .data_types
                .iter()
                .map(|(&ty, item)| {
                    let item = item.counters();
                    RuntimeTypeStats {
                        data_type: DataType(ty),
                        tx_packets: item.tx_packets,
                        tx_bytes: item.tx_bytes,
                        rx_packets: item.rx_packets,
                        rx_bytes: item.rx_bytes,
                        relayed_tx_packets: item.relayed_tx_packets,
                        relayed_tx_bytes: item.relayed_tx_bytes,
                        relayed_rx_packets: item.relayed_rx_packets,
                        relayed_rx_bytes: item.relayed_rx_bytes,
                        tx_retries: item.tx_retries,
                        handler_failures: item.handler_failures,
                    }
                })
                .collect();
            data_types.sort_unstable_by_key(|item| item.data_type.as_u32());
            sides.push(RuntimeSideStats {
                side_id,
                side_name: side.name.to_string(),
                reliable_enabled: side.opts.reliable_enabled,
                link_local_enabled: side.opts.link_local_enabled,
                header_template_enabled: side.opts.header_template_enabled,
                max_frame_bytes: side.opts.max_frame_bytes,
                compact_header_target_bytes: side.opts.compact_header_target_bytes,
                side_transport_profile: side.opts.effective_transport_profile().as_str(),
                ingress_enabled: side.opts.ingress_enabled,
                egress_enabled: side.opts.egress_enabled,
                tx_packets: stats.tx_packets,
                tx_bytes: stats.tx_bytes,
                rx_packets: stats.rx_packets,
                rx_bytes: stats.rx_bytes,
                relayed_tx_packets: stats.relayed_tx_packets,
                relayed_tx_bytes: stats.relayed_tx_bytes,
                relayed_rx_packets: stats.relayed_rx_packets,
                relayed_rx_bytes: stats.relayed_rx_bytes,
                local_delivery_packets: stats.local_delivery_packets,
                tx_retries: stats.tx_retries,
                tx_handler_failures: stats.tx_handler_failures,
                local_handler_failures: stats.local_handler_failures,
                total_handler_retries: stats.total_handler_retries,
                side_transport_full_frames: stats.side_transport_full_frames,
                side_transport_compact_frames: stats.side_transport_compact_frames,
                side_transport_compact_delta_frames: stats.side_transport_compact_delta_frames,
                side_transport_compact_omitted_timestamp_frames: stats
                    .side_transport_compact_omitted_timestamp_frames,
                side_transport_chunk_frames: stats.side_transport_chunk_frames,
                side_transport_chunk_reclaims: st
                    .side_transport
                    .get(&side_id)
                    .map_or(0, |state| u64::from(state.rx_chunk_reclaims)),
                side_transport_raw_bytes: stats.side_transport_raw_bytes,
                side_transport_wire_bytes: stats.side_transport_wire_bytes,
                side_transport_bytes_saved: stats.side_transport_bytes_saved,
                side_transport_min_compact_overhead_bytes: stats
                    .side_transport_min_compact_overhead_bytes,
                side_transport_max_compact_overhead_bytes: stats
                    .side_transport_max_compact_overhead_bytes,
                side_transport_compact_target_misses: stats.side_transport_compact_target_misses,
                side_transport_template_evictions: stats.side_transport_template_evictions,
                side_transport_tx_template_count: tx_template_count,
                side_transport_rx_template_count: rx_template_count,
                max_side_transport_templates: side.opts.max_side_transport_templates,
                adaptive,
                data_types,
            });
        }

        let mut route_modes: Vec<RouteModeStats> = st
            .route_selection_cursors
            .iter()
            .map(|(src, cursor)| RouteModeStats {
                src_side_id: *src,
                selection_mode: st.source_route_modes.get(src).copied(),
                cursor: *cursor,
            })
            .collect();
        for src in st.source_route_modes.keys() {
            if !route_modes.iter().any(|mode| mode.src_side_id == *src) {
                route_modes.push(RouteModeStats {
                    src_side_id: *src,
                    selection_mode: st.source_route_modes.get(src).copied(),
                    cursor: 0,
                });
            }
        }
        route_modes.sort_unstable_by_key(|mode| mode.src_side_id.unwrap_or(usize::MAX));

        let mut route_overrides: Vec<RouteOverrideStats> = st
            .route_overrides
            .iter()
            .map(|((src, dst), enabled)| RouteOverrideStats {
                src_side_id: *src,
                dst_side_id: *dst,
                enabled: *enabled,
            })
            .collect();
        route_overrides.sort_unstable_by_key(|item| {
            (item.src_side_id.unwrap_or(usize::MAX), item.dst_side_id)
        });

        let mut typed_route_overrides: Vec<TypedRouteOverrideStats> = st
            .typed_route_overrides
            .iter()
            .map(|((src, ty, dst), enabled)| TypedRouteOverrideStats {
                src_side_id: *src,
                data_type: DataType(*ty),
                dst_side_id: *dst,
                enabled: *enabled,
            })
            .collect();
        typed_route_overrides.sort_unstable_by_key(|item| {
            (
                item.src_side_id.unwrap_or(usize::MAX),
                item.data_type.as_u32(),
                item.dst_side_id,
            )
        });

        let mut route_weights: Vec<RouteWeightStats> = st
            .route_weights
            .iter()
            .map(|((src, dst), weight)| RouteWeightStats {
                src_side_id: *src,
                dst_side_id: *dst,
                weight: *weight,
            })
            .collect();
        route_weights.sort_unstable_by_key(|item| {
            (item.src_side_id.unwrap_or(usize::MAX), item.dst_side_id)
        });

        let mut route_priorities: Vec<RoutePriorityStats> = st
            .route_priorities
            .iter()
            .map(|((src, dst), priority)| RoutePriorityStats {
                src_side_id: *src,
                dst_side_id: *dst,
                priority: *priority,
            })
            .collect();
        route_priorities.sort_unstable_by_key(|item| {
            (item.src_side_id.unwrap_or(usize::MAX), item.dst_side_id)
        });

        let discovery = DiscoveryRuntimeStats {
            route_count: st.discovery_routes.len(),
            announcer_count: st
                .discovery_routes
                .values()
                .map(|route| route.announcers.len())
                .sum(),
            current_announce_interval_ms: Some(st.discovery_cadence.current_interval_ms),
            next_announce_ms: Some(st.discovery_cadence.next_announce_ms),
        };

        RuntimeStatsSnapshot {
            sides,
            route_modes,
            route_overrides,
            typed_route_overrides,
            route_weights,
            route_priorities,
            queues: QueueRuntimeStats {
                rx_len: isr_rx.0.saturating_add(st.received_queue.len()),
                rx_bytes: isr_rx.1.saturating_add(st.received_queue.bytes_used()),
                tx_len: st.transmit_queue.len().saturating_sub(replay_len),
                tx_bytes: st.transmit_queue.bytes_used().saturating_sub(replay_bytes),
                replay_len,
                replay_bytes,
                recent_rx_len: st.recent_rx.len(),
                recent_rx_bytes: st.recent_rx.bytes_used(),
                reliable_rx_buffered_len: st.reliable_rx_buffer_len(),
                reliable_rx_buffered_bytes: st.reliable_rx_buffered_bytes(),
                shared_queue_bytes_used: st.shared_queue_bytes_used(),
            },
            reliable: ReliableRuntimeStats {
                reliable_return_route_count: st.reliable_return_routes.len(),
                end_to_end_pending_count: st.end_to_end_reliable_tx.len(),
                end_to_end_pending_destination_count: st
                    .end_to_end_reliable_tx
                    .values()
                    .map(|sent| sent.pending_destinations.len())
                    .sum(),
                end_to_end_acked_cache_count: st
                    .forwarded_receipts
                    .as_ref()
                    .map_or(0, |cache| cache.destinations.len()),
                exhausted: st.reliable_exhausted,
                anti_replay: crate::diagnostics::AntiReplayStats {
                    origin_epoch: self.origin_epoch,
                    ..st.rx_replay.stats
                },
            },
            discovery,
            total_handler_failures: st.total_handler_failures,
            total_handler_retries: st.total_handler_retries,
            timesync_sub_minimum_rejects,
        }
    }

    /// Whether SDK delivery ownership remains for a reliable type submitted
    /// through `tx_queue`/`tx_packed_queue`. Includes original/claimed work,
    /// transport retries and reliable owners. A concurrent queued TX dispatch
    /// is exact while its known logical types fit the bounded inline claim table.
    /// Unknown or unrepresented active work stays conservatively pending.
    /// This allocates nothing and changes no queues. Retained end-to-end owners and their
    /// replay markers use the logical type validated when ownership was created,
    /// independent of Packed payload representation. Packed queue work without
    /// a cached type, or an owner with unknown type metadata, is conservatively
    /// pending, without materializing or pinning its payload.
    /// It is NOT an RX-originated ownership or
    /// external transport/modem-drain guarantee.
    #[cfg(feature = "std")]
    pub fn has_pending_reliable_tx_type(&self, ty: DataType) -> bool {
        let st = self.state.lock();
        self.pending_reliable_tx_type_locked(&st, ty)
    }

    #[cfg(feature = "std")]
    pub(super) fn pending_reliable_tx_type_locked(&self, st: &RouterInner, ty: DataType) -> bool {
        let total = self
            .active_queued_tx
            .load(core::sync::atomic::Ordering::Acquire) as u64;
        let known = st
            .active_queued_types
            .iter()
            .try_fold(0u64, |sum, &(kind, count)| {
                if kind == 0 && count != 0 {
                    return None;
                }
                sum.checked_add(u64::from(count))
            });
        // Unknown provenance, exhausted slots, overflow or inconsistent counts
        // remain conservative. No payload is parsed or pinned by inspection.
        if known != Some(total)
            || st
                .active_queued_types
                .iter()
                .any(|&(kind, count)| count != 0 && kind == ty.as_u32())
        {
            return true;
        }
        let matches_data = |data: &RouterItem| match data {
            RouterItem::Packet(packet) => packet.data_type() == ty,
            RouterItem::Packed(_) => true,
        };
        let matches_owner = |owner: &EndToEndReliableSent| {
            owner.pending_type == 0 || owner.pending_type == ty.as_u32()
        };
        st.transmit_queue.iter().any(|queued| {
            if queued.accepted_type != 0 {
                return queued.accepted_type == ty.as_u32();
            }
            match &queued.item {
                RouterTxItem::Broadcast(data) | RouterTxItem::ToSide { data, .. } => {
                    matches_data(data)
                }
                RouterTxItem::ReliableReplay { ty: found, .. } => *found == ty,
                RouterTxItem::EndToEndReplay { packet_id } => st
                    .end_to_end_reliable_tx
                    .get(packet_id)
                    .is_some_and(|owner| matches_owner(owner)),
            }
        }) || st
            .end_to_end_reliable_tx
            .values()
            .any(|owner| matches_owner(owner))
            || st
                .reliable_tx
                .iter()
                .any(|((_, found), owner)| *found == ty.as_u32() && !owner.sent.is_empty())
    }

    // Called only while the same state lock that pops the work is still held.
    // Thus inspection cannot observe a popped retry before this count exists.
    #[cfg(feature = "std")]
    pub(super) fn track_queued_tx<'a>(
        &'a self,
        state: &mut RouterInner,
        work: Option<TxWork>,
    ) -> Option<(TxWork, QueuedTxActivityGuard<'a>)> {
        work.map(|work| {
            let total = self
                .active_queued_tx
                .load(core::sync::atomic::Ordering::Acquire);
            // All three callers check before removing queue ownership. Both
            // registration and release hold state, so this cannot race Drop.
            let next = total.checked_add(1).expect("active queued TX overflow");
            let kind = if work.queued.accepted_type != 0 {
                Some(work.queued.accepted_type)
            } else {
                match &work.queued.item {
                    RouterTxItem::Broadcast(RouterItem::Packet(packet))
                    | RouterTxItem::ToSide {
                        data: RouterItem::Packet(packet),
                        ..
                    } => Some(packet.data_type().as_u32()),
                    RouterTxItem::ReliableReplay { ty, .. } => Some(ty.as_u32()),
                    RouterTxItem::EndToEndReplay { packet_id } => state
                        .end_to_end_reliable_tx
                        .get(packet_id)
                        .map(|owner| owner.pending_type),
                    _ => None,
                }
            }
            .filter(|kind| *kind != 0);
            let key = kind.and_then(|kind| {
                let index = state
                    .active_queued_types
                    .iter()
                    .position(|slot| slot.0 == kind)
                    .or_else(|| {
                        state
                            .active_queued_types
                            .iter()
                            .position(|slot| slot.1 == 0)
                    })?;
                let slot = &mut state.active_queued_types[index];
                let count = slot.1.checked_add(1)?;
                *slot = (kind, count);
                Some(ActiveQueuedTypeKey {
                    slot: core::num::NonZeroU8::new((index + 1) as u8).expect("inline type slot"),
                    kind,
                })
            });
            self.active_queued_tx
                .store(next, core::sync::atomic::Ordering::Release);
            (work, QueuedTxActivityGuard { router: self, key })
        })
    }
}
