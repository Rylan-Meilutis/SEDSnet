//! Borrowed topology scratch views used to build payloads without cloning.

use super::*;

pub(crate) fn topology_payload_is_incremental(payload: &[u8]) -> bool {
    payload.starts_with(&DISCOVERY_TOPOLOGY_DELTA_MARKER.to_le_bytes())
}

pub(crate) fn apply_shared_topology_update(
    retained: &mut Arc<Vec<TopologyBoardNode>>,
    update: DiscoveryTopologyUpdate,
) -> bool {
    if !update.incremental {
        if retained.as_slice() == update.boards {
            return false;
        }
        *retained = Arc::new(update.boards);
        true
    } else {
        apply_topology_update(Arc::make_mut(retained), update)
    }
}

// Transient clone working storage is separate from logical queue accounting.
// Per-allocation slack covers ownership/alignment overhead; application probes
// still enforce their own allocator fragmentation and safety reserves.
#[derive(Default)]
pub(crate) struct CloneScratch {
    pub bytes: usize,
    pub largest: usize,
}
impl CloneScratch {
    pub fn buffer(&mut self, bytes: usize) {
        if bytes != 0 {
            let owned = bytes.saturating_add(32);
            self.bytes = self.bytes.saturating_add(owned);
            self.largest = self.largest.max(owned);
        }
    }
    pub fn strings(&mut self, strings: &[String]) {
        self.buffer(strings.len().saturating_mul(core::mem::size_of::<String>()));
        for value in strings {
            self.buffer(value.len());
        }
    }
    pub fn graph(&mut self, boards: &[TopologyBoardNode], new_nodes: usize) {
        let node_size = core::mem::size_of::<TopologyBoardNode>();
        // COW clone then a geometrically grown node vector can coexist.
        self.buffer(boards.len().saturating_mul(node_size));
        self.buffer(
            boards
                .len()
                .saturating_add(new_nodes)
                .saturating_mul(node_size)
                .saturating_mul(2),
        );
        for board in boards {
            self.buffer(board.sender_id.len());
            self.buffer(board.reachable_endpoints.len().saturating_mul(4));
            self.strings(&board.reachable_timesync_sources);
            self.strings(&board.connections);
        }
    }
}

pub(super) type TopologyScratchPeer<'a> = (
    &'a str,
    &'a [DataEndpoint],
    &'a [String],
    &'a [TopologyBoardNode],
);

/// Conservative scratch for the unique topology union, without constructing
/// an owned graph. Include vector growth and the caller's concurrent copies.
pub(crate) fn topology_snapshot_scratch<'a>(
    sender: &str,
    local_endpoints: usize,
    variables: usize,
    graph_copies: usize,
    include_wire: bool,
    peers: impl Iterator<Item = TopologyScratchPeer<'a>> + Clone,
) -> (usize, usize) {
    topology_snapshot_scratch_impl(
        sender,
        local_endpoints,
        variables,
        graph_copies,
        include_wire,
        &|index| peers.clone().nth(index),
    )
}

#[derive(Clone, Copy)]
pub(super) struct TopologyScratchView<'a> {
    pub(super) name: &'a str,
    pub(super) endpoints: &'a [DataEndpoint],
    pub(super) sources: &'a [String],
    pub(super) connections: &'a [String],
    pub(super) backlink: bool,
}

// Borrowed lazy flattening: cloning never re-fetches the current peer. Like
// FlatMap's fused outer iterator, the first missing peer ends this cursor.
#[derive(Clone)]
pub(super) struct TopologyScratchViews<'a, 'f> {
    peer_at: &'f dyn Fn(usize) -> Option<TopologyScratchPeer<'a>>,
    next_peer: usize,
    current: Option<TopologyScratchPeer<'a>>,
    next_board: usize,
    finished: bool,
}
impl<'a, 'f> TopologyScratchViews<'a, 'f> {
    pub(super) fn new(peer_at: &'f dyn Fn(usize) -> Option<TopologyScratchPeer<'a>>) -> Self {
        Self {
            peer_at,
            next_peer: 0,
            current: None,
            next_board: 0,
            finished: false,
        }
    }
}
impl<'a> Iterator for TopologyScratchViews<'a, '_> {
    type Item = TopologyScratchView<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        loop {
            if let Some((name, endpoints, sources, boards)) = self.current {
                if boards.is_empty() {
                    self.current = None;
                    return Some(TopologyScratchView {
                        name,
                        endpoints,
                        sources,
                        connections: &[],
                        backlink: true,
                    });
                }
                if let Some(board) = boards.get(self.next_board) {
                    self.next_board += 1;
                    return Some(TopologyScratchView {
                        name: &board.sender_id,
                        endpoints: &board.reachable_endpoints,
                        sources: &board.reachable_timesync_sources,
                        connections: &board.connections,
                        backlink: board.sender_id == name,
                    });
                }
                self.current = None;
            }
            let peer = (self.peer_at)(self.next_peer);
            self.next_peer = self.next_peer.saturating_add(1);
            match peer {
                Some(peer) => {
                    self.current = Some(peer);
                    self.next_board = 0;
                }
                None => {
                    self.finished = true;
                    return None;
                }
            }
        }
    }
}

pub(super) enum ScratchPriorQuery<'a> {
    Any,
    Endpoint(&'a DataEndpoint),
    Source(&'a String),
    Connection(&'a String, &'a str),
    Backlink(&'a str),
}
#[cfg_attr(not(feature = "std"), inline(never))]
pub(super) fn prior_scratch_view_matches(
    views: TopologyScratchViews<'_, '_>,
    limit: usize,
    name: &str,
    query: ScratchPriorQuery<'_>,
) -> bool {
    for old in views.take(limit) {
        if old.name != name {
            continue;
        }
        let matches = match query {
            ScratchPriorQuery::Any => true,
            ScratchPriorQuery::Endpoint(endpoint) => old.endpoints.contains(endpoint),
            ScratchPriorQuery::Source(source) => old.sources.contains(source),
            ScratchPriorQuery::Connection(connection, sender) => {
                old.connections.contains(connection) || (old.backlink && connection == sender)
            }
            ScratchPriorQuery::Backlink(sender) => {
                old.backlink || old.connections.iter().any(|value| value == sender)
            }
        };
        if matches {
            return true;
        }
    }
    false
}

#[inline(never)]
pub(super) fn topology_snapshot_scratch_impl<'a>(
    sender: &str,
    local_endpoints: usize,
    variables: usize,
    graph_copies: usize,
    include_wire: bool,
    peer_at: &dyn Fn(usize) -> Option<TopologyScratchPeer<'a>>,
) -> (usize, usize) {
    // One calculation body avoids duplicating nested iterator chains for every
    // caller's routing-table iterator; access remains borrowed and allocation-free.
    let peers = core::iter::from_fn({
        let mut index = 0usize;
        move || {
            let peer = peer_at(index);
            index = index.saturating_add(1);
            peer
        }
    });
    let node_size = core::mem::size_of::<TopologyBoardNode>();
    let string_size = core::mem::size_of::<String>();
    let mut nodes = 1usize;
    let mut graph = node_size
        .saturating_add(sender.len().saturating_mul(2))
        .saturating_add(local_endpoints.saturating_add(1).saturating_mul(4))
        .saturating_add(string_size);
    let mut wire = 24usize
        .saturating_add(sender.len().saturating_mul(2))
        .saturating_add(local_endpoints.saturating_add(1).saturating_mul(4));
    for (index, (name, _, _, _)) in peers.clone().enumerate() {
        if name != sender && !peers.clone().take(index).any(|(old, _, _, _)| old == name) {
            graph = graph.saturating_add(string_size).saturating_add(name.len());
            wire = wire.saturating_add(4).saturating_add(name.len());
        }
    }
    // Mirror the union used by merge_topology_boards without creating owned
    // scratch. Overlapping peer catalogs retain each node and field only once.
    let views = TopologyScratchViews::new(peer_at);
    for (index, node) in views.clone().enumerate() {
        if node.name != sender
            && !prior_scratch_view_matches(views.clone(), index, node.name, ScratchPriorQuery::Any)
        {
            nodes = nodes.saturating_add(1);
            graph = graph
                .saturating_add(node_size)
                .saturating_add(node.name.len());
            wire = wire.saturating_add(20).saturating_add(node.name.len());
        }
        for endpoint in node.endpoints {
            if !prior_scratch_view_matches(
                views.clone(),
                index,
                node.name,
                ScratchPriorQuery::Endpoint(endpoint),
            ) {
                graph = graph.saturating_add(4);
                wire = wire.saturating_add(4);
            }
        }
        for source in node.sources {
            if !prior_scratch_view_matches(
                views.clone(),
                index,
                node.name,
                ScratchPriorQuery::Source(source),
            ) {
                graph = graph
                    .saturating_add(string_size)
                    .saturating_add(source.len());
                wire = wire.saturating_add(4).saturating_add(source.len());
            }
        }
        for connection in node.connections {
            if connection != node.name
                && !prior_scratch_view_matches(
                    views.clone(),
                    index,
                    node.name,
                    ScratchPriorQuery::Connection(connection, sender),
                )
            {
                graph = graph
                    .saturating_add(string_size)
                    .saturating_add(connection.len());
                wire = wire.saturating_add(4).saturating_add(connection.len());
            }
        }
        if node.backlink
            && node.name != sender
            && !node.connections.iter().any(|value| value == sender)
            && !prior_scratch_view_matches(
                views.clone(),
                index,
                node.name,
                ScratchPriorQuery::Backlink(sender),
            )
        {
            graph = graph
                .saturating_add(string_size)
                .saturating_add(sender.len());
            wire = wire.saturating_add(4).saturating_add(sender.len());
        }
    }
    let grow = |bytes: usize| bytes.checked_next_power_of_two().unwrap_or(usize::MAX);
    let largest = 1024usize
        .max(grow(nodes).saturating_mul(node_size))
        .max(if include_wire { grow(wire) } else { 0 });
    // Election and per-side serialization run in separate phases. Account for
    // the live graph copies in this phase, plus geometric vector growth;
    // packet headers, statistics and queue bookkeeping have separate headroom.
    let additional = 2048usize
        .saturating_add(graph.saturating_mul(graph_copies))
        .saturating_add(variables.saturating_mul(32));
    (additional, largest)
}
