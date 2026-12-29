//! Conversion of topology, client and runtime statistics snapshots into Python dicts.

use super::*;

pub(super) fn topology_snapshot_to_pydict(
    py: Python<'_>,
    snap: crate::discovery::TopologySnapshot,
) -> PyResult<Py<PyDict>> {
    fn endpoint_name(names: &BTreeMap<DataEndpoint, String>, ep: DataEndpoint) -> String {
        names
            .get(&ep)
            .map(|name| (*name).to_string())
            .unwrap_or_else(|| format!("endpoint_{}", ep.as_u32()))
    }

    fn endpoint_names(
        names: &BTreeMap<DataEndpoint, String>,
        endpoints: &[DataEndpoint],
    ) -> Vec<String> {
        endpoints
            .iter()
            .copied()
            .map(|ep| endpoint_name(names, ep))
            .collect()
    }

    fn endpoint_ids(endpoints: &[DataEndpoint]) -> Vec<u32> {
        endpoints.iter().map(|ep| ep.as_u32()).collect()
    }

    let endpoint_name_map = known_endpoints()
        .into_iter()
        .map(|def| (def.id, def.name))
        .collect::<BTreeMap<_, _>>();
    let out = PyDict::new(py);
    out.set_item(
        "advertised_endpoints",
        endpoint_names(&endpoint_name_map, &snap.advertised_endpoints),
    )?;
    out.set_item(
        "advertised_endpoint_ids",
        endpoint_ids(&snap.advertised_endpoints),
    )?;
    out.set_item(
        "advertised_timesync_sources",
        snap.advertised_timesync_sources,
    )?;

    let routers = PyList::empty(py);
    for board in snap.routers {
        let item = PyDict::new(py);
        item.set_item("sender_id", board.sender_id)?;
        item.set_item(
            "reachable_endpoints",
            endpoint_names(&endpoint_name_map, &board.reachable_endpoints),
        )?;
        item.set_item(
            "reachable_endpoint_ids",
            endpoint_ids(&board.reachable_endpoints),
        )?;
        item.set_item(
            "reachable_timesync_sources",
            board.reachable_timesync_sources,
        )?;
        item.set_item("connections", board.connections)?;
        routers.append(item)?;
    }
    out.set_item("routers", routers)?;

    let links = PyList::empty(py);
    for link in snap.links {
        let item = PyDict::new(py);
        item.set_item("source", link.source)?;
        item.set_item("target", link.target)?;
        links.append(item)?;
    }
    out.set_item("links", links)?;

    let routes = PyList::empty(py);
    for route in snap.routes {
        let route_dict = PyDict::new(py);
        route_dict.set_item("side_id", route.side_id)?;
        route_dict.set_item("side_name", route.side_name)?;
        route_dict.set_item(
            "reachable_endpoints",
            endpoint_names(&endpoint_name_map, &route.reachable_endpoints),
        )?;
        route_dict.set_item(
            "reachable_endpoint_ids",
            endpoint_ids(&route.reachable_endpoints),
        )?;
        route_dict.set_item(
            "reachable_network_variables",
            route
                .reachable_network_variables
                .iter()
                .map(|ty| ty.as_u32())
                .collect::<Vec<_>>(),
        )?;
        route_dict.set_item(
            "reachable_timesync_sources",
            route.reachable_timesync_sources,
        )?;
        let announcers = PyList::empty(py);
        for announcer in route.announcers {
            let announcer_dict = PyDict::new(py);
            announcer_dict.set_item("sender_id", announcer.sender_id)?;
            announcer_dict.set_item(
                "reachable_endpoints",
                endpoint_names(&endpoint_name_map, &announcer.reachable_endpoints),
            )?;
            announcer_dict.set_item(
                "reachable_endpoint_ids",
                endpoint_ids(&announcer.reachable_endpoints),
            )?;
            announcer_dict.set_item(
                "reachable_network_variables",
                announcer
                    .reachable_network_variables
                    .iter()
                    .map(|ty| ty.as_u32())
                    .collect::<Vec<_>>(),
            )?;
            announcer_dict.set_item(
                "reachable_timesync_sources",
                announcer.reachable_timesync_sources,
            )?;
            let announcer_routers = PyList::empty(py);
            for board in announcer.routers {
                let board_dict = PyDict::new(py);
                board_dict.set_item("sender_id", board.sender_id)?;
                board_dict.set_item(
                    "reachable_endpoints",
                    endpoint_names(&endpoint_name_map, &board.reachable_endpoints),
                )?;
                board_dict.set_item(
                    "reachable_endpoint_ids",
                    endpoint_ids(&board.reachable_endpoints),
                )?;
                board_dict.set_item(
                    "reachable_timesync_sources",
                    board.reachable_timesync_sources,
                )?;
                board_dict.set_item("connections", board.connections)?;
                announcer_routers.append(board_dict)?;
            }
            announcer_dict.set_item("routers", announcer_routers)?;
            announcer_dict.set_item("last_seen_ms", announcer.last_seen_ms)?;
            announcer_dict.set_item("age_ms", announcer.age_ms)?;
            announcers.append(announcer_dict)?;
        }
        route_dict.set_item("announcers", announcers)?;
        route_dict.set_item("last_seen_ms", route.last_seen_ms)?;
        route_dict.set_item("age_ms", route.age_ms)?;
        routes.append(route_dict)?;
    }
    out.set_item("routes", routes)?;
    out.set_item(
        "current_announce_interval_ms",
        snap.current_announce_interval_ms,
    )?;
    out.set_item("next_announce_ms", snap.next_announce_ms)?;
    Ok(out.unbind())
}

pub(super) fn client_stats_snapshot_to_pydict(
    py: Python<'_>,
    stats: crate::discovery::ClientStatsSnapshot,
) -> PyResult<Py<PyDict>> {
    let endpoint_name_map = known_endpoints()
        .into_iter()
        .map(|def| (def.id, def.name))
        .collect::<BTreeMap<_, _>>();
    let out = PyDict::new(py);
    out.set_item("sender_id", stats.sender_id)?;
    out.set_item("connected", stats.connected)?;
    out.set_item("side_ids", stats.side_ids)?;
    out.set_item("side_names", stats.side_names)?;
    out.set_item("last_seen_ms", stats.last_seen_ms)?;
    out.set_item("age_ms", stats.age_ms)?;
    out.set_item(
        "reachable_endpoints",
        stats
            .reachable_endpoints
            .iter()
            .map(|ep| {
                endpoint_name_map
                    .get(ep)
                    .map(|name| (*name).to_string())
                    .unwrap_or_else(|| format!("endpoint_{}", ep.as_u32()))
            })
            .collect::<Vec<_>>(),
    )?;
    out.set_item(
        "reachable_endpoint_ids",
        stats
            .reachable_endpoints
            .iter()
            .map(|ep| ep.as_u32())
            .collect::<Vec<_>>(),
    )?;
    out.set_item(
        "reachable_timesync_sources",
        stats.reachable_timesync_sources,
    )?;
    out.set_item("packets_sent", stats.packets_sent)?;
    out.set_item("packets_received", stats.packets_received)?;
    out.set_item("bytes_sent", stats.bytes_sent)?;
    out.set_item("bytes_received", stats.bytes_received)?;
    Ok(out.unbind())
}

pub(super) fn side_transport_profile_from_name(profile: &str) -> PyResult<SideTransportProfile> {
    match profile {
        "canonical" => Ok(SideTransportProfile::Canonical),
        "template" => Ok(SideTransportProfile::Template),
        "ipv6_like" => Ok(SideTransportProfile::Ipv6Like),
        "ipv4_like" => Ok(SideTransportProfile::Ipv4Like),
        _ => Err(PyValueError::new_err(
            "profile must be canonical, template, ipv6_like, or ipv4_like",
        )),
    }
}

pub(super) fn runtime_stats_snapshot_to_pydict(
    py: Python<'_>,
    snap: crate::diagnostics::RuntimeStatsSnapshot,
) -> PyResult<Py<PyDict>> {
    let out = PyDict::new(py);

    let sides = PyList::empty(py);
    for side in snap.sides {
        let side_dict = PyDict::new(py);
        side_dict.set_item("side_id", side.side_id)?;
        side_dict.set_item("side_name", side.side_name)?;
        side_dict.set_item("reliable_enabled", side.reliable_enabled)?;
        side_dict.set_item("link_local_enabled", side.link_local_enabled)?;
        side_dict.set_item("header_template_enabled", side.header_template_enabled)?;
        side_dict.set_item("max_frame_bytes", side.max_frame_bytes)?;
        side_dict.set_item(
            "compact_header_target_bytes",
            side.compact_header_target_bytes,
        )?;
        side_dict.set_item("side_transport_profile", side.side_transport_profile)?;
        side_dict.set_item("ingress_enabled", side.ingress_enabled)?;
        side_dict.set_item("egress_enabled", side.egress_enabled)?;
        side_dict.set_item("tx_packets", side.tx_packets)?;
        side_dict.set_item("tx_bytes", side.tx_bytes)?;
        side_dict.set_item("rx_packets", side.rx_packets)?;
        side_dict.set_item("rx_bytes", side.rx_bytes)?;
        side_dict.set_item("relayed_tx_packets", side.relayed_tx_packets)?;
        side_dict.set_item("relayed_tx_bytes", side.relayed_tx_bytes)?;
        side_dict.set_item("relayed_rx_packets", side.relayed_rx_packets)?;
        side_dict.set_item("relayed_rx_bytes", side.relayed_rx_bytes)?;
        side_dict.set_item("local_delivery_packets", side.local_delivery_packets)?;
        side_dict.set_item("tx_retries", side.tx_retries)?;
        side_dict.set_item("tx_handler_failures", side.tx_handler_failures)?;
        side_dict.set_item("local_handler_failures", side.local_handler_failures)?;
        side_dict.set_item("total_handler_retries", side.total_handler_retries)?;
        side_dict.set_item(
            "side_transport_full_frames",
            side.side_transport_full_frames,
        )?;
        side_dict.set_item(
            "side_transport_compact_frames",
            side.side_transport_compact_frames,
        )?;
        side_dict.set_item(
            "side_transport_compact_delta_frames",
            side.side_transport_compact_delta_frames,
        )?;
        side_dict.set_item(
            "side_transport_compact_omitted_timestamp_frames",
            side.side_transport_compact_omitted_timestamp_frames,
        )?;
        side_dict.set_item(
            "side_transport_chunk_frames",
            side.side_transport_chunk_frames,
        )?;
        side_dict.set_item(
            "side_transport_chunk_reclaims",
            side.side_transport_chunk_reclaims,
        )?;
        side_dict.set_item("side_transport_raw_bytes", side.side_transport_raw_bytes)?;
        side_dict.set_item("side_transport_wire_bytes", side.side_transport_wire_bytes)?;
        side_dict.set_item(
            "side_transport_bytes_saved",
            side.side_transport_bytes_saved,
        )?;
        side_dict.set_item(
            "side_transport_min_compact_overhead_bytes",
            side.side_transport_min_compact_overhead_bytes,
        )?;
        side_dict.set_item(
            "side_transport_max_compact_overhead_bytes",
            side.side_transport_max_compact_overhead_bytes,
        )?;
        side_dict.set_item(
            "side_transport_compact_target_misses",
            side.side_transport_compact_target_misses,
        )?;
        side_dict.set_item(
            "side_transport_template_evictions",
            side.side_transport_template_evictions,
        )?;
        side_dict.set_item(
            "side_transport_tx_template_count",
            side.side_transport_tx_template_count,
        )?;
        side_dict.set_item(
            "side_transport_rx_template_count",
            side.side_transport_rx_template_count,
        )?;
        side_dict.set_item(
            "max_side_transport_templates",
            side.max_side_transport_templates,
        )?;

        let adaptive = PyDict::new(py);
        adaptive.set_item(
            "auto_balancing_enabled",
            side.adaptive.auto_balancing_enabled,
        )?;
        adaptive.set_item(
            "estimated_capacity_bps",
            side.adaptive.estimated_capacity_bps,
        )?;
        adaptive.set_item("peak_capacity_bps", side.adaptive.peak_capacity_bps)?;
        adaptive.set_item("current_usage_bps", side.adaptive.current_usage_bps)?;
        adaptive.set_item("peak_usage_bps", side.adaptive.peak_usage_bps)?;
        adaptive.set_item(
            "available_headroom_bps",
            side.adaptive.available_headroom_bps,
        )?;
        adaptive.set_item("effective_weight", side.adaptive.effective_weight)?;
        adaptive.set_item("last_observed_ms", side.adaptive.last_observed_ms)?;
        adaptive.set_item("sample_count", side.adaptive.sample_count)?;
        adaptive.set_item("capacity_source", side.adaptive.capacity_source)?;
        adaptive.set_item("latency_us", side.adaptive.latency_us)?;
        adaptive.set_item("latency_samples", side.adaptive.latency_samples)?;
        adaptive.set_item("loss_per_1024", side.adaptive.loss_per_1024)?;
        adaptive.set_item("backlog_us", side.adaptive.backlog_us)?;
        adaptive.set_item("rx_gap_ms", side.adaptive.rx_gap_ms)?;
        adaptive.set_item("last_rx_ms", side.adaptive.last_rx_ms)?;
        adaptive.set_item("health", side.adaptive.health)?;
        side_dict.set_item("adaptive", adaptive)?;

        let data_types = PyList::empty(py);
        for data_type in side.data_types {
            let item = PyDict::new(py);
            item.set_item("data_type", data_type.data_type.as_u32())?;
            item.set_item("tx_packets", data_type.tx_packets)?;
            item.set_item("tx_bytes", data_type.tx_bytes)?;
            item.set_item("rx_packets", data_type.rx_packets)?;
            item.set_item("rx_bytes", data_type.rx_bytes)?;
            item.set_item("relayed_tx_packets", data_type.relayed_tx_packets)?;
            item.set_item("relayed_tx_bytes", data_type.relayed_tx_bytes)?;
            item.set_item("relayed_rx_packets", data_type.relayed_rx_packets)?;
            item.set_item("relayed_rx_bytes", data_type.relayed_rx_bytes)?;
            item.set_item("tx_retries", data_type.tx_retries)?;
            item.set_item("handler_failures", data_type.handler_failures)?;
            data_types.append(item)?;
        }
        side_dict.set_item("data_types", data_types)?;
        sides.append(side_dict)?;
    }
    out.set_item("sides", sides)?;

    let route_modes = PyList::empty(py);
    for mode in snap.route_modes {
        let item = PyDict::new(py);
        item.set_item("src_side_id", mode.src_side_id)?;
        item.set_item(
            "selection_mode",
            mode.selection_mode.map(route_selection_mode_name),
        )?;
        item.set_item("cursor", mode.cursor)?;
        route_modes.append(item)?;
    }
    out.set_item("route_modes", route_modes)?;

    let route_overrides = PyList::empty(py);
    for route in snap.route_overrides {
        let item = PyDict::new(py);
        item.set_item("src_side_id", route.src_side_id)?;
        item.set_item("dst_side_id", route.dst_side_id)?;
        item.set_item("enabled", route.enabled)?;
        route_overrides.append(item)?;
    }
    out.set_item("route_overrides", route_overrides)?;

    let typed_route_overrides = PyList::empty(py);
    for route in snap.typed_route_overrides {
        let item = PyDict::new(py);
        item.set_item("src_side_id", route.src_side_id)?;
        item.set_item("data_type", route.data_type.as_u32())?;
        item.set_item("dst_side_id", route.dst_side_id)?;
        item.set_item("enabled", route.enabled)?;
        typed_route_overrides.append(item)?;
    }
    out.set_item("typed_route_overrides", typed_route_overrides)?;

    let route_weights = PyList::empty(py);
    for weight in snap.route_weights {
        let item = PyDict::new(py);
        item.set_item("src_side_id", weight.src_side_id)?;
        item.set_item("dst_side_id", weight.dst_side_id)?;
        item.set_item("weight", weight.weight)?;
        route_weights.append(item)?;
    }
    out.set_item("route_weights", route_weights)?;

    let route_priorities = PyList::empty(py);
    for priority in snap.route_priorities {
        let item = PyDict::new(py);
        item.set_item("src_side_id", priority.src_side_id)?;
        item.set_item("dst_side_id", priority.dst_side_id)?;
        item.set_item("priority", priority.priority)?;
        route_priorities.append(item)?;
    }
    out.set_item("route_priorities", route_priorities)?;

    let queues = PyDict::new(py);
    queues.set_item("rx_len", snap.queues.rx_len)?;
    queues.set_item("rx_bytes", snap.queues.rx_bytes)?;
    queues.set_item("tx_len", snap.queues.tx_len)?;
    queues.set_item("tx_bytes", snap.queues.tx_bytes)?;
    queues.set_item("replay_len", snap.queues.replay_len)?;
    queues.set_item("replay_bytes", snap.queues.replay_bytes)?;
    queues.set_item("recent_rx_len", snap.queues.recent_rx_len)?;
    queues.set_item("recent_rx_bytes", snap.queues.recent_rx_bytes)?;
    queues.set_item(
        "reliable_rx_buffered_len",
        snap.queues.reliable_rx_buffered_len,
    )?;
    queues.set_item(
        "reliable_rx_buffered_bytes",
        snap.queues.reliable_rx_buffered_bytes,
    )?;
    queues.set_item(
        "shared_queue_bytes_used",
        snap.queues.shared_queue_bytes_used,
    )?;
    out.set_item("queues", queues)?;

    let reliable = PyDict::new(py);
    reliable.set_item(
        "reliable_return_route_count",
        snap.reliable.reliable_return_route_count,
    )?;
    reliable.set_item(
        "end_to_end_pending_count",
        snap.reliable.end_to_end_pending_count,
    )?;
    reliable.set_item(
        "end_to_end_pending_destination_count",
        snap.reliable.end_to_end_pending_destination_count,
    )?;
    reliable.set_item(
        "end_to_end_acked_cache_count",
        snap.reliable.end_to_end_acked_cache_count,
    )?;
    let exhausted = PyDict::new(py);
    exhausted.set_item(
        "end_to_end_ordered",
        snap.reliable.exhausted.end_to_end_ordered,
    )?;
    exhausted.set_item(
        "end_to_end_unordered",
        snap.reliable.exhausted.end_to_end_unordered,
    )?;
    exhausted.set_item("hop_ordered", snap.reliable.exhausted.hop_ordered)?;
    exhausted.set_item("hop_unordered", snap.reliable.exhausted.hop_unordered)?;
    for (key, value) in [
        (
            "silent_owner_retired_ordered",
            snap.reliable.exhausted.silent_owner_retired_ordered,
        ),
        (
            "silent_owner_retired_unordered",
            snap.reliable.exhausted.silent_owner_retired_unordered,
        ),
        (
            "silent_owner_completed_ordered",
            snap.reliable.exhausted.silent_owner_completed_ordered,
        ),
        (
            "silent_owner_completed_unordered",
            snap.reliable.exhausted.silent_owner_completed_unordered,
        ),
    ] {
        exhausted.set_item(key, value)?;
    }
    reliable.set_item("exhausted", exhausted)?;
    let anti_replay = PyDict::new(py);
    let ar = snap.reliable.anti_replay;
    anti_replay.set_item("origin_epoch", ar.origin_epoch)?;
    anti_replay.set_item("sources", ar.sources)?;
    for (key, value) in [
        ("duplicates", ar.duplicates),
        ("stale", ar.stale),
        ("deferred", ar.deferred),
        ("restarts", ar.restarts),
        ("epoch_reuses", ar.epoch_reuses),
        ("echoes", ar.echoes),
        ("forgotten", ar.forgotten),
        ("plaintext_downgrades", ar.plaintext_downgrades),
        ("plaintext_refused", ar.plaintext_refused),
        ("sealed_sources_untracked", ar.sealed_sources_untracked),
        ("old_epoch_frames", ar.old_epoch_frames),
    ] {
        anti_replay.set_item(key, value)?;
    }
    reliable.set_item("anti_replay", anti_replay)?;
    out.set_item("reliable", reliable)?;

    let discovery = PyDict::new(py);
    discovery.set_item("route_count", snap.discovery.route_count)?;
    discovery.set_item("announcer_count", snap.discovery.announcer_count)?;
    discovery.set_item(
        "current_announce_interval_ms",
        snap.discovery.current_announce_interval_ms,
    )?;
    discovery.set_item("next_announce_ms", snap.discovery.next_announce_ms)?;
    out.set_item("discovery", discovery)?;

    out.set_item("total_handler_failures", snap.total_handler_failures)?;
    out.set_item("total_handler_retries", snap.total_handler_retries)?;
    out.set_item(
        "timesync_sub_minimum_rejects",
        snap.timesync_sub_minimum_rejects,
    )?;
    Ok(out.unbind())
}

/// Per-board path estimates (`export_destination_paths`) as a list of dicts.
pub(super) fn destination_paths_to_pylist(
    py: Python<'_>,
    rows: Vec<crate::diagnostics::DestinationPathStats>,
) -> PyResult<Py<PyList>> {
    let out = PyList::empty(py);
    for row in rows {
        let item = PyDict::new(py);
        item.set_item("destination", row.destination)?;
        item.set_item("sender_id", row.sender_id)?;
        item.set_item("side_id", row.side_id)?;
        item.set_item("side_name", row.side_name)?;
        item.set_item("latency_us", row.latency_us)?;
        item.set_item("samples", row.samples)?;
        item.set_item("last_sample_ms", row.last_sample_ms)?;
        item.set_item("first_hop_capacity_bps", row.first_hop_capacity_bps)?;
        item.set_item("source", row.source)?;
        out.append(item)?;
    }
    Ok(out.unbind())
}
