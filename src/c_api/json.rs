//! JSON rendering of topology, client and runtime statistics snapshots for the C API.

use super::*;

fn json_push_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = core::fmt::Write::write_fmt(out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub(super) fn topology_snapshot_to_json(snap: &crate::discovery::TopologySnapshot) -> String {
    fn push_endpoint_name<S: AsRef<str>>(
        out: &mut String,
        names: &OrdMap<DataEndpoint, S>,
        ep: DataEndpoint,
    ) {
        if let Some(name) = names.get(&ep) {
            json_push_escaped(out, name.as_ref());
        } else {
            json_push_escaped(out, &format!("endpoint_{}", ep.as_u32()));
        }
    }

    fn push_endpoint_ids_array(out: &mut String, vals: &[DataEndpoint]) {
        out.push('[');
        for (idx, val) in vals.iter().enumerate() {
            if idx != 0 {
                out.push(',');
            }
            let _ = core::fmt::Write::write_fmt(out, format_args!("{}", val.as_u32()));
        }
        out.push(']');
    }

    fn push_endpoint_names_array<S: AsRef<str>>(
        out: &mut String,
        names: &OrdMap<DataEndpoint, S>,
        vals: &[DataEndpoint],
    ) {
        out.push('[');
        for (idx, val) in vals.iter().enumerate() {
            if idx != 0 {
                out.push(',');
            }
            push_endpoint_name(out, names, *val);
        }
        out.push(']');
    }

    fn push_string_array(out: &mut String, vals: &[String]) {
        push_str_array_iter(out, vals.iter().map(String::as_str));
    }

    fn push_str_array_iter<'a>(out: &mut String, vals: impl Iterator<Item = &'a str>) {
        out.push('[');
        for (idx, val) in vals.enumerate() {
            if idx != 0 {
                out.push(',');
            }
            json_push_escaped(out, val);
        }
        out.push(']');
    }

    fn push_board<S: AsRef<str>>(
        out: &mut String,
        names: &OrdMap<DataEndpoint, S>,
        board: &crate::discovery::TopologyBoardNode,
    ) {
        out.push('{');
        out.push_str("\"sender_id\":");
        json_push_escaped(out, &board.sender_id);
        out.push_str(",\"reachable_endpoints\":");
        push_endpoint_names_array(out, names, &board.reachable_endpoints);
        out.push_str(",\"reachable_endpoint_ids\":");
        push_endpoint_ids_array(out, &board.reachable_endpoints);
        out.push_str(",\"reachable_timesync_sources\":");
        push_string_array(out, &board.reachable_timesync_sources);
        out.push_str(",\"connections\":");
        push_string_array(out, &board.connections);
        out.push('}');
    }

    let endpoint_names = known_endpoints()
        .into_iter()
        .map(|def| (def.id, def.name))
        .collect::<OrdMap<_, _>>();
    let mut out = String::new();
    out.push('{');
    out.push_str("\"advertised_endpoints\":");
    push_endpoint_names_array(&mut out, &endpoint_names, &snap.advertised_endpoints);
    out.push_str(",\"advertised_endpoint_ids\":");
    push_endpoint_ids_array(&mut out, &snap.advertised_endpoints);
    out.push_str(",\"advertised_timesync_sources\":");
    push_string_array(&mut out, &snap.advertised_timesync_sources);
    out.push_str(",\"routers\":[");
    for (idx, board) in snap.routers.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        push_board(&mut out, &endpoint_names, board);
    }
    out.push(']');
    out.push_str(",\"links\":[");
    for (idx, link) in snap.links.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"source\":");
        json_push_escaped(&mut out, &link.source);
        out.push_str(",\"target\":");
        json_push_escaped(&mut out, &link.target);
        out.push('}');
    }
    out.push(']');
    out.push_str(",\"routes\":[");
    for (route_idx, route) in snap.routes.iter().enumerate() {
        if route_idx != 0 {
            out.push(',');
        }
        out.push('{');
        let _ =
            core::fmt::Write::write_fmt(&mut out, format_args!("\"side_id\":{},", route.side_id));
        out.push_str("\"side_name\":");
        json_push_escaped(&mut out, &route.side_name);
        out.push_str(",\"reachable_endpoints\":");
        push_endpoint_names_array(&mut out, &endpoint_names, &route.reachable_endpoints);
        out.push_str(",\"reachable_endpoint_ids\":");
        push_endpoint_ids_array(&mut out, &route.reachable_endpoints);
        out.push_str(",\"reachable_network_variables\":[");
        for (idx, ty) in route.reachable_network_variables.iter().enumerate() {
            if idx != 0 {
                out.push(',');
            }
            let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{}", ty.as_u32()));
        }
        out.push(']');
        out.push_str(",\"reachable_timesync_sources\":");
        push_string_array(&mut out, &route.reachable_timesync_sources);
        out.push_str(",\"announcers\":[");
        for (ann_idx, announcer) in route.announcers.iter().enumerate() {
            if ann_idx != 0 {
                out.push(',');
            }
            out.push('{');
            out.push_str("\"sender_id\":");
            json_push_escaped(&mut out, &announcer.sender_id);
            out.push_str(",\"reachable_endpoints\":");
            push_endpoint_names_array(&mut out, &endpoint_names, &announcer.reachable_endpoints);
            out.push_str(",\"reachable_endpoint_ids\":");
            push_endpoint_ids_array(&mut out, &announcer.reachable_endpoints);
            out.push_str(",\"reachable_network_variables\":[");
            for (idx, ty) in announcer.reachable_network_variables.iter().enumerate() {
                if idx != 0 {
                    out.push(',');
                }
                let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{}", ty.as_u32()));
            }
            out.push(']');
            out.push_str(",\"reachable_timesync_sources\":");
            push_string_array(&mut out, &announcer.reachable_timesync_sources);
            out.push_str(",\"routers\":[");
            for (board_idx, board) in announcer.routers.iter().enumerate() {
                if board_idx != 0 {
                    out.push(',');
                }
                push_board(&mut out, &endpoint_names, board);
            }
            let _ = core::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "],\"last_seen_ms\":{},\"age_ms\":{}",
                    announcer.last_seen_ms, announcer.age_ms
                ),
            );
            out.push('}');
        }
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "],\"last_seen_ms\":{},\"age_ms\":{}",
                route.last_seen_ms, route.age_ms
            ),
        );
        out.push('}');
    }
    let _ = core::fmt::Write::write_fmt(
        &mut out,
        format_args!(
            "],\"current_announce_interval_ms\":{},\"next_announce_ms\":{}",
            snap.current_announce_interval_ms, snap.next_announce_ms
        ),
    );
    out.push('}');
    out
}

pub(super) fn client_stats_snapshot_to_json(
    stats: &crate::discovery::ClientStatsSnapshot,
) -> String {
    fn push_optional_u64(out: &mut String, val: Option<u64>) {
        match val {
            Some(v) => {
                let _ = core::fmt::Write::write_fmt(out, format_args!("{v}"));
            }
            None => out.push_str("null"),
        }
    }

    fn push_usize_array(out: &mut String, vals: &[usize]) {
        out.push('[');
        for (idx, val) in vals.iter().enumerate() {
            if idx != 0 {
                out.push(',');
            }
            let _ = core::fmt::Write::write_fmt(out, format_args!("{val}"));
        }
        out.push(']');
    }

    fn push_string_array(out: &mut String, vals: &[String]) {
        out.push('[');
        for (idx, val) in vals.iter().enumerate() {
            if idx != 0 {
                out.push(',');
            }
            json_push_escaped(out, val);
        }
        out.push(']');
    }

    fn push_endpoint_ids_array(out: &mut String, vals: &[DataEndpoint]) {
        out.push('[');
        for (idx, val) in vals.iter().enumerate() {
            if idx != 0 {
                out.push(',');
            }
            let _ = core::fmt::Write::write_fmt(out, format_args!("{}", val.as_u32()));
        }
        out.push(']');
    }

    fn push_endpoint_names_array<S: AsRef<str>>(
        out: &mut String,
        names: &OrdMap<DataEndpoint, S>,
        vals: &[DataEndpoint],
    ) {
        out.push('[');
        for (idx, val) in vals.iter().enumerate() {
            if idx != 0 {
                out.push(',');
            }
            match names.get(val) {
                Some(name) => json_push_escaped(out, name.as_ref()),
                None => json_push_escaped(out, &format!("endpoint_{}", val.as_u32())),
            }
        }
        out.push(']');
    }

    let endpoint_names = known_endpoints()
        .into_iter()
        .map(|def| (def.id, def.name))
        .collect::<OrdMap<_, _>>();
    let mut out = String::new();
    out.push('{');
    out.push_str("\"sender_id\":");
    json_push_escaped(&mut out, &stats.sender_id);
    out.push_str(",\"connected\":");
    out.push_str(if stats.connected { "true" } else { "false" });
    out.push_str(",\"side_ids\":");
    push_usize_array(&mut out, &stats.side_ids);
    out.push_str(",\"side_names\":");
    out.push('[');
    for (idx, name) in stats.side_names.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        json_push_escaped(&mut out, name);
    }
    out.push(']');
    out.push_str(",\"last_seen_ms\":");
    push_optional_u64(&mut out, stats.last_seen_ms);
    out.push_str(",\"age_ms\":");
    push_optional_u64(&mut out, stats.age_ms);
    out.push_str(",\"reachable_endpoints\":");
    push_endpoint_names_array(&mut out, &endpoint_names, &stats.reachable_endpoints);
    out.push_str(",\"reachable_endpoint_ids\":");
    push_endpoint_ids_array(&mut out, &stats.reachable_endpoints);
    out.push_str(",\"reachable_timesync_sources\":");
    push_string_array(&mut out, &stats.reachable_timesync_sources);
    let _ = core::fmt::Write::write_fmt(
        &mut out,
        format_args!(
            ",\"packets_sent\":{},\"packets_received\":{},\"bytes_sent\":{},\"bytes_received\":{}",
            stats.packets_sent, stats.packets_received, stats.bytes_sent, stats.bytes_received
        ),
    );
    out.push('}');
    out
}

pub(super) fn runtime_stats_snapshot_to_json(
    snap: &crate::diagnostics::RuntimeStatsSnapshot,
) -> String {
    fn push_bool(out: &mut String, val: bool) {
        out.push_str(if val { "true" } else { "false" });
    }

    fn push_optional_usize(out: &mut String, val: Option<usize>) {
        match val {
            Some(v) => {
                let _ = core::fmt::Write::write_fmt(out, format_args!("{v}"));
            }
            None => out.push_str("null"),
        }
    }

    fn push_optional_u64(out: &mut String, val: Option<u64>) {
        match val {
            Some(v) => {
                let _ = core::fmt::Write::write_fmt(out, format_args!("{v}"));
            }
            None => out.push_str("null"),
        }
    }

    fn push_optional_route_mode(out: &mut String, val: Option<RouteSelectionMode>) {
        match val {
            Some(mode) => json_push_escaped(out, route_selection_mode_name(mode)),
            None => out.push_str("null"),
        }
    }

    let mut out = String::new();
    out.push('{');

    out.push_str("\"sides\":[");
    for (side_idx, side) in snap.sides.iter().enumerate() {
        if side_idx != 0 {
            out.push(',');
        }
        out.push('{');
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!("\"side_id\":{},\"side_name\":", side.side_id,),
        );
        json_push_escaped(&mut out, &side.side_name);
        out.push_str(",\"reliable_enabled\":");
        push_bool(&mut out, side.reliable_enabled);
        out.push_str(",\"link_local_enabled\":");
        push_bool(&mut out, side.link_local_enabled);
        out.push_str(",\"header_template_enabled\":");
        push_bool(&mut out, side.header_template_enabled);
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                ",\"max_frame_bytes\":{},\"compact_header_target_bytes\":{},\
                 \"max_side_transport_templates\":{}",
                side.max_frame_bytes,
                side.compact_header_target_bytes,
                side.max_side_transport_templates
            ),
        );
        out.push_str(",\"side_transport_profile\":");
        json_push_escaped(&mut out, side.side_transport_profile);
        out.push_str(",\"ingress_enabled\":");
        push_bool(&mut out, side.ingress_enabled);
        out.push_str(",\"egress_enabled\":");
        push_bool(&mut out, side.egress_enabled);
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                ",\"tx_packets\":{},\"tx_bytes\":{},\"rx_packets\":{},\"rx_bytes\":{},\
                 \"relayed_tx_packets\":{},\"relayed_tx_bytes\":{},\
                 \"relayed_rx_packets\":{},\"relayed_rx_bytes\":{},\
                 \"local_delivery_packets\":{},\"tx_retries\":{},\
                 \"tx_handler_failures\":{},\"local_handler_failures\":{},\
                 \"total_handler_retries\":{},\
                 \"side_transport_full_frames\":{},\
                 \"side_transport_compact_frames\":{},\
                 \"side_transport_compact_delta_frames\":{},\
                 \"side_transport_compact_omitted_timestamp_frames\":{},\
                 \"side_transport_chunk_frames\":{},\
                 \"side_transport_chunk_reclaims\":{},\
                 \"side_transport_raw_bytes\":{},\
                 \"side_transport_wire_bytes\":{},\
                 \"side_transport_bytes_saved\":{},\
                 \"side_transport_compact_target_misses\":{},\
                 \"side_transport_template_evictions\":{},\
                 \"side_transport_tx_template_count\":{},\
                 \"side_transport_rx_template_count\":{}",
                side.tx_packets,
                side.tx_bytes,
                side.rx_packets,
                side.rx_bytes,
                side.relayed_tx_packets,
                side.relayed_tx_bytes,
                side.relayed_rx_packets,
                side.relayed_rx_bytes,
                side.local_delivery_packets,
                side.tx_retries,
                side.tx_handler_failures,
                side.local_handler_failures,
                side.total_handler_retries,
                side.side_transport_full_frames,
                side.side_transport_compact_frames,
                side.side_transport_compact_delta_frames,
                side.side_transport_compact_omitted_timestamp_frames,
                side.side_transport_chunk_frames,
                side.side_transport_chunk_reclaims,
                side.side_transport_raw_bytes,
                side.side_transport_wire_bytes,
                side.side_transport_bytes_saved,
                side.side_transport_compact_target_misses,
                side.side_transport_template_evictions,
                side.side_transport_tx_template_count,
                side.side_transport_rx_template_count
            ),
        );
        out.push_str(",\"side_transport_min_compact_overhead_bytes\":");
        push_optional_usize(&mut out, side.side_transport_min_compact_overhead_bytes);
        out.push_str(",\"side_transport_max_compact_overhead_bytes\":");
        push_optional_usize(&mut out, side.side_transport_max_compact_overhead_bytes);
        out.push_str(",\"adaptive\":{");
        out.push_str("\"auto_balancing_enabled\":");
        push_bool(&mut out, side.adaptive.auto_balancing_enabled);
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                ",\"estimated_capacity_bps\":{},\"peak_capacity_bps\":{},\
                 \"current_usage_bps\":{},\"peak_usage_bps\":{},\
                 \"available_headroom_bps\":{},\"effective_weight\":{},\
                 \"last_observed_ms\":{},\"sample_count\":{},\
                 \"capacity_source\":{},\"latency_us\":{},\"latency_samples\":{},\
                 \"loss_per_1024\":{},\"backlog_us\":{},\"rx_gap_ms\":{},\
                 \"last_rx_ms\":{},\"health\":\"{}\"",
                side.adaptive.estimated_capacity_bps,
                side.adaptive.peak_capacity_bps,
                side.adaptive.current_usage_bps,
                side.adaptive.peak_usage_bps,
                side.adaptive.available_headroom_bps,
                side.adaptive.effective_weight,
                side.adaptive.last_observed_ms,
                side.adaptive.sample_count,
                side.adaptive.capacity_source,
                side.adaptive.latency_us,
                side.adaptive.latency_samples,
                side.adaptive.loss_per_1024,
                side.adaptive.backlog_us,
                side.adaptive.rx_gap_ms,
                side.adaptive.last_rx_ms,
                side.adaptive.health
            ),
        );
        out.push('}');
        out.push_str(",\"data_types\":[");
        for (type_idx, data_type) in side.data_types.iter().enumerate() {
            if type_idx != 0 {
                out.push(',');
            }
            let _ = core::fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "{{\"data_type\":{},\"tx_packets\":{},\"tx_bytes\":{},\
                      \"rx_packets\":{},\"rx_bytes\":{},\
                      \"relayed_tx_packets\":{},\"relayed_tx_bytes\":{},\
                      \"relayed_rx_packets\":{},\"relayed_rx_bytes\":{},\
                      \"tx_retries\":{},\"handler_failures\":{}}}",
                    data_type.data_type.as_u32(),
                    data_type.tx_packets,
                    data_type.tx_bytes,
                    data_type.rx_packets,
                    data_type.rx_bytes,
                    data_type.relayed_tx_packets,
                    data_type.relayed_tx_bytes,
                    data_type.relayed_rx_packets,
                    data_type.relayed_rx_bytes,
                    data_type.tx_retries,
                    data_type.handler_failures
                ),
            );
        }
        out.push_str("]}");
    }
    out.push(']');

    out.push_str(",\"route_modes\":[");
    for (idx, mode) in snap.route_modes.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"src_side_id\":");
        push_optional_usize(&mut out, mode.src_side_id);
        out.push_str(",\"selection_mode\":");
        push_optional_route_mode(&mut out, mode.selection_mode);
        let _ = core::fmt::Write::write_fmt(&mut out, format_args!(",\"cursor\":{}", mode.cursor));
        out.push('}');
    }
    out.push(']');

    out.push_str(",\"route_overrides\":[");
    for (idx, route) in snap.route_overrides.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"src_side_id\":");
        push_optional_usize(&mut out, route.src_side_id);
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!(",\"dst_side_id\":{},\"enabled\":", route.dst_side_id),
        );
        push_bool(&mut out, route.enabled);
        out.push('}');
    }
    out.push(']');

    out.push_str(",\"typed_route_overrides\":[");
    for (idx, route) in snap.typed_route_overrides.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"src_side_id\":");
        push_optional_usize(&mut out, route.src_side_id);
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                ",\"data_type\":{},\"dst_side_id\":{},\"enabled\":",
                route.data_type.as_u32(),
                route.dst_side_id
            ),
        );
        push_bool(&mut out, route.enabled);
        out.push('}');
    }
    out.push(']');

    out.push_str(",\"route_weights\":[");
    for (idx, weight) in snap.route_weights.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"src_side_id\":");
        push_optional_usize(&mut out, weight.src_side_id);
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                ",\"dst_side_id\":{},\"weight\":{}",
                weight.dst_side_id, weight.weight
            ),
        );
        out.push('}');
    }
    out.push(']');

    out.push_str(",\"route_priorities\":[");
    for (idx, priority) in snap.route_priorities.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"src_side_id\":");
        push_optional_usize(&mut out, priority.src_side_id);
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                ",\"dst_side_id\":{},\"priority\":{}",
                priority.dst_side_id, priority.priority
            ),
        );
        out.push('}');
    }
    out.push(']');

    let _ = core::fmt::Write::write_fmt(
        &mut out,
        format_args!(
            ",\"queues\":{{\"rx_len\":{},\"rx_bytes\":{},\"tx_len\":{},\"tx_bytes\":{},\
              \"replay_len\":{},\"replay_bytes\":{},\"recent_rx_len\":{},\"recent_rx_bytes\":{},\
              \"reliable_rx_buffered_len\":{},\"reliable_rx_buffered_bytes\":{},\
              \"shared_queue_bytes_used\":{}}}",
            snap.queues.rx_len,
            snap.queues.rx_bytes,
            snap.queues.tx_len,
            snap.queues.tx_bytes,
            snap.queues.replay_len,
            snap.queues.replay_bytes,
            snap.queues.recent_rx_len,
            snap.queues.recent_rx_bytes,
            snap.queues.reliable_rx_buffered_len,
            snap.queues.reliable_rx_buffered_bytes,
            snap.queues.shared_queue_bytes_used
        ),
    );

    let _ = core::fmt::Write::write_fmt(
        &mut out,
        format_args!(
            ",\"reliable\":{{\"reliable_return_route_count\":{},\
              \"end_to_end_pending_count\":{},\
              \"end_to_end_pending_destination_count\":{},\
              \"end_to_end_acked_cache_count\":{},\
              \"exhausted\":{{\"end_to_end_ordered\":{},\"end_to_end_unordered\":{},\
              \"hop_ordered\":{},\"hop_unordered\":{},\
              \"silent_owner_retired_ordered\":{},\"silent_owner_retired_unordered\":{},\
              \"silent_owner_completed_ordered\":{},\"silent_owner_completed_unordered\":{}}},\
              \"anti_replay\":{{\"origin_epoch\":{},\"sources\":{},\"duplicates\":{},\
              \"stale\":{},\"deferred\":{},\"restarts\":{},\"epoch_reuses\":{},\
              \"echoes\":{},\"forgotten\":{}",
            snap.reliable.reliable_return_route_count,
            snap.reliable.end_to_end_pending_count,
            snap.reliable.end_to_end_pending_destination_count,
            snap.reliable.end_to_end_acked_cache_count,
            snap.reliable.exhausted.end_to_end_ordered,
            snap.reliable.exhausted.end_to_end_unordered,
            snap.reliable.exhausted.hop_ordered,
            snap.reliable.exhausted.hop_unordered,
            snap.reliable.exhausted.silent_owner_retired_ordered,
            snap.reliable.exhausted.silent_owner_retired_unordered,
            snap.reliable.exhausted.silent_owner_completed_ordered,
            snap.reliable.exhausted.silent_owner_completed_unordered,
            snap.reliable.anti_replay.origin_epoch,
            snap.reliable.anti_replay.sources,
            snap.reliable.anti_replay.duplicates,
            snap.reliable.anti_replay.stale,
            snap.reliable.anti_replay.deferred,
            snap.reliable.anti_replay.restarts,
            snap.reliable.anti_replay.epoch_reuses,
            snap.reliable.anti_replay.echoes,
            snap.reliable.anti_replay.forgotten
        ),
    );
    #[cfg(feature = "cryptography")]
    let _ = core::fmt::Write::write_fmt(
        &mut out,
        format_args!(
            ",\"plaintext_downgrades\":{},\"plaintext_refused\":{},\
              \"sealed_sources_untracked\":{},\"old_epoch_frames\":{}",
            snap.reliable.anti_replay.plaintext_downgrades,
            snap.reliable.anti_replay.plaintext_refused,
            snap.reliable.anti_replay.sealed_sources_untracked,
            snap.reliable.anti_replay.old_epoch_frames
        ),
    );
    out.push_str("}}");

    out.push_str(",\"discovery\":{");
    let _ = core::fmt::Write::write_fmt(
        &mut out,
        format_args!(
            "\"route_count\":{},\"announcer_count\":{},\"current_announce_interval_ms\":",
            snap.discovery.route_count, snap.discovery.announcer_count
        ),
    );
    push_optional_u64(&mut out, snap.discovery.current_announce_interval_ms);
    out.push_str(",\"next_announce_ms\":");
    push_optional_u64(&mut out, snap.discovery.next_announce_ms);
    out.push('}');

    let _ = core::fmt::Write::write_fmt(
        &mut out,
        format_args!(
            ",\"total_handler_failures\":{},\"total_handler_retries\":{},\"timesync_sub_minimum_rejects\":{}",
            snap.total_handler_failures,
            snap.total_handler_retries,
            snap.timesync_sub_minimum_rejects
        ),
    );
    out.push('}');
    out
}

#[cfg(feature = "std")]
pub(super) fn destination_paths_to_json(
    rows: &[crate::diagnostics::DestinationPathStats],
) -> String {
    let mut out = String::from("[");
    for (index, row) in rows.iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!("{{\"destination\":{},\"sender_id\":", row.destination),
        );
        match &row.sender_id {
            Some(sender) => json_push_escaped(&mut out, sender),
            None => out.push_str("null"),
        }
        out.push_str(",\"side_name\":");
        json_push_escaped(&mut out, &row.side_name);
        let _ = core::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                ",\"side_id\":{},\"latency_us\":{},\"samples\":{},\
                 \"last_sample_ms\":{},\"first_hop_capacity_bps\":{},\"source\":\"{}\"}}",
                row.side_id,
                row.latency_us,
                row.samples,
                row.last_sample_ms,
                row.first_hop_capacity_bps,
                row.source
            ),
        );
    }
    out.push(']');
    out
}
