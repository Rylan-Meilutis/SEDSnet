//! Cold-path pressure arbitration. No retained state, payload copies or heap scratch.
use crate::{DataType, packet::Packet, wire_format};

pub(crate) fn packet_owner(packet: &Packet, priority: u8) -> Option<u32> {
    let meta = crate::config::try_get_message_meta(packet.data_type())?;
    eligible(
        packet.data_type(),
        priority,
        meta.reliable != crate::ReliableMode::None,
        !packet.wire_target_senders().is_empty(),
    )
    .then(|| wire_format::source_address_for_sender(packet.sender()))
}
pub(crate) fn packed_owner(bytes: &[u8], priority: u8) -> Option<u32> {
    if priority >= 200 {
        return None;
    }
    // Queued items are classified once (see `queue::ItemTag`), usually right
    // after the receive path parsed the same header: use the envelope memo.
    let frame = wire_format::peek_routing_frame_info_unchecked(bytes).ok()?;
    eligible(
        frame.envelope.ty,
        priority,
        frame.envelope.is_reliable || frame.reliable.is_some(),
        frame.envelope.target_senders().len() != 0,
    )
    .then_some(frame.envelope.source_address)
}
pub(crate) fn incoming(bytes: &[u8]) -> Option<(u32, u8)> {
    let ty = wire_format::scheduling_type(bytes)?;
    crate::config::try_get_message_meta(ty)?;
    let priority = crate::scheduler_priority(ty);
    packed_owner(bytes, priority).map(|owner| (owner, priority))
}
/// The full retained header has already been validated.
/// Classify before reconstruction allocates, using no new retained state.
pub(crate) fn compact_incoming(
    template: &crate::side_transport::SideHeaderTemplate,
) -> Option<(u32, u8)> {
    let ty = template.data_type()?;
    let meta = crate::config::try_get_message_meta(ty)?;
    let priority = crate::scheduler_priority(ty);
    if !eligible(
        ty,
        priority,
        meta.reliable != crate::ReliableMode::None,
        template.has_target_contract(),
    ) {
        return None;
    }
    Some((template.source_address()?, priority))
}

fn eligible(ty: DataType, priority: u8, reliable: bool, frozen: bool) -> bool {
    // Unknown runtime fragments cannot allocate UNKNOWN_TYPE fallback metadata
    // while we are deciding which retained payload is safe to reclaim.
    crate::config::try_get_message_meta(ty).is_some()
        && priority < 200
        && crate::transport_priority(ty) < 200
        && ty != DataType::P2pMessage
        && !reliable
        && !frozen
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct Load {
    sender: u32,
    bytes: usize,
    count: usize,
}
/// Senders (or streams) one scan tracks. A scan sees the senders whose bulk
/// is queued on this node; beyond the table it refuses to pick a victim
/// (`overflow`). 16 on embedded keeps a scan's tables small on small task
/// stacks (they live on the stack of the publishing thread).
pub(crate) const LOAD_SLOTS: usize = if cfg!(feature = "std") { 32 } else { 16 };
pub(crate) struct Loads {
    peers: [Load; LOAD_SLOTS],
    len: usize,
    overflow: bool,
}
/// Equal recorded peers, in order (test comparisons only).
#[cfg(test)]
impl PartialEq for Loads {
    fn eq(&self, other: &Self) -> bool {
        self.overflow == other.overflow && self.peers[..self.len] == other.peers[..other.len]
    }
}

impl Default for Loads {
    fn default() -> Self {
        Self::new()
    }
}
impl Loads {
    #[inline(always)]
    pub fn new() -> Self {
        Self {
            peers: [Load::default(); LOAD_SLOTS],
            len: 0,
            overflow: false,
        }
    }
    pub fn record(&mut self, sender: u32, bytes: usize) {
        self.record_run(sender, bytes, 1);
    }
    /// `count` consecutive `record(sender, _)` calls totalling `bytes`.
    pub fn record_run(&mut self, sender: u32, bytes: usize, count: usize) {
        let _ = self.record_slot(sender, bytes, count);
    }
    /// [`Self::record_run`], returning the sender's slot (`None` once the
    /// bounded catalog overflowed for a new sender).
    fn record_slot(&mut self, sender: u32, bytes: usize, count: usize) -> Option<usize> {
        let slot = if let Some(index) = self.peers[..self.len]
            .iter()
            .position(|p| p.sender == sender)
        {
            index
        } else {
            if self.len == self.peers.len() {
                self.overflow = true;
                return None;
            }
            self.peers[self.len].sender = sender;
            self.len += 1;
            self.len - 1
        };
        let peer = &mut self.peers[slot];
        peer.bytes = peer.bytes.saturating_add(bytes);
        peer.count += count;
        Some(slot)
    }
    fn slot_of(&self, sender: u32) -> Option<usize> {
        self.peers[..self.len]
            .iter()
            .position(|p| p.sender == sender)
    }
    /// Queue limits must shed the dominant sender even when that sender is
    /// the producer of the new frame. Otherwise its newest frame repeatedly
    /// evicts the only report retained for a slower peer.
    pub fn queue_victim(&self, incoming: Option<u32>) -> Option<u32> {
        if self.overflow {
            return None;
        }
        self.peers[..self.len]
            .iter()
            .filter(|peer| peer.count > 1)
            .max_by_key(|peer| peer.bytes)
            .map(|peer| peer.sender)
            .or_else(|| {
                incoming.filter(|source| {
                    self.peers[..self.len]
                        .iter()
                        .any(|peer| peer.sender == *source)
                })
            })
    }
    pub fn dominant_other(&self, incoming: u32) -> Option<u32> {
        // Beyond the bounded scratch catalog, refuse rather than guess which
        // peer owns the backlog. This is not a limit on network membership.
        if self.overflow {
            return None;
        }
        let incoming_bytes = self.peers[..self.len]
            .iter()
            .find(|p| p.sender == incoming)
            .map_or(0, |p| p.bytes);
        self.peers[..self.len]
            .iter()
            .filter(|p| p.sender != incoming && p.count > 1 && p.bytes > incoming_bytes)
            .max_by_key(|p| p.bytes)
            .map(|p| p.sender)
    }
}
/// No classification or scratch work until the bounded queue needs a victim.
/// Internal controls retain the ordinary priority selector.
pub(crate) fn queue_victim<T, O, P, S>(
    queue: &crate::queue::BoundedDeque<T>,
    incoming: &T,
    owner: O,
    priority: P,
    stream: S,
    selected: &mut Option<u32>,
) -> Option<usize>
where
    T: crate::queue::ByteCost,
    O: Fn(&T) -> Option<u32>,
    P: Fn(&T) -> u8,
    S: Fn(&T) -> Option<u32>,
{
    victim_in(
        queue.len(),
        || queue.iter(),
        incoming,
        owner,
        priority,
        stream,
        |item: &T| item.byte_cost(),
        selected,
    )
}

/// [`queue_victim`] over a queue's arbitration tags (`front` then `back`, in
/// queue order) and the incoming item's tag, which carry the same owner,
/// stream, priority and cost the classifiers would compute: the same choice
/// without re-parsing every queued frame for every admission.
#[cfg(any(feature = "std", feature = "fair-admission"))]
pub(crate) fn queue_victim_tagged(
    (front, back): (&[crate::queue::ItemTag], &[crate::queue::ItemTag]),
    incoming: crate::queue::ItemTag,
    selected: &mut Option<u32>,
) -> Option<usize> {
    victim_in(
        front.len() + back.len(),
        || front.iter().chain(back.iter()),
        &incoming,
        |tag| tag.owner(),
        |tag| tag.priority(),
        |tag| tag.stream(),
        |tag| tag.cost(),
        selected,
    )
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn victim_in<'a, T: 'a, I, Q, O, P, S, C>(
    len: usize,
    items: Q,
    incoming: &T,
    owner: O,
    priority: P,
    stream: S,
    cost: C,
    selected: &mut Option<u32>,
) -> Option<usize>
where
    Q: Fn() -> I,
    I: Iterator<Item = &'a T>,
    O: Fn(&T) -> Option<u32>,
    P: Fn(&T) -> u8,
    S: Fn(&T) -> Option<u32>,
    C: Fn(&T) -> usize,
{
    let Some(incoming_owner) = owner(incoming) else {
        return len.checked_sub(1);
    };
    let incoming_priority = priority(incoming);
    let victim = if let Some(owner) = *selected {
        owner
    } else {
        let mut loads = Loads::new();
        for item in items() {
            if priority(item) <= incoming_priority
                && let Some(source) = owner(item)
            {
                loads.record(source, cost(item));
            }
        }
        let victim = loads.queue_victim(Some(incoming_owner))?;
        *selected = Some(victim);
        victim
    };
    // One pass over the victim owner's items: the byte load per stream, and
    // the first lowest-priority item overall and per stream (the candidate
    // whichever stream the selector below picks).
    let mut streams = Loads::new();
    let mut best_any: Option<(u8, usize)> = None;
    let mut best_by_stream = [(u8::MAX, usize::MAX); LOAD_SLOTS];
    for (index, item) in items().enumerate() {
        let item_priority = priority(item);
        if item_priority > incoming_priority || owner(item) != Some(victim) {
            continue;
        }
        if best_any.is_none_or(|(p, _)| item_priority < p) {
            best_any = Some((item_priority, index));
        }
        if let Some(ty) = stream(item)
            && let Some(slot) = streams.record_slot(ty, cost(item), 1)
            && (item_priority < best_by_stream[slot].0 || best_by_stream[slot].1 == usize::MAX)
        {
            best_by_stream[slot] = (item_priority, index);
        }
    }
    // Reuse the bounded selector within the selected owner: repeated message
    // types yield first, then this incoming type's previous value, then the
    // ordinary priority fallback. No per-type reservation is retained.
    let stream_victim = streams.queue_victim(
        (victim == incoming_owner)
            .then(|| stream(incoming))
            .flatten(),
    );
    match stream_victim {
        None => best_any.map(|(_, index)| index),
        Some(ty) => streams
            .slot_of(ty)
            .map(|slot| best_by_stream[slot])
            .filter(|&(_, index)| index != usize::MAX)
            .map(|(_, index)| index),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_queues_replace_dominant_producer_before_another_peers_only_report() {
        let mut loads = Loads::new();
        loads.record(1, 50);
        loads.record(2, 100);
        loads.record(2, 100);
        assert_eq!(loads.queue_victim(Some(2)), Some(2));
        assert_eq!(loads.queue_victim(Some(3)), Some(2));
        assert_eq!(loads.queue_victim(None), Some(2));
        let mut singles = Loads::new();
        singles.record(1, 50);
        assert_eq!(singles.queue_victim(Some(2)), None);
        assert_eq!(singles.queue_victim(Some(1)), Some(1));
        assert_eq!(singles.queue_victim(None), None);
    }

    #[test]
    fn protected_and_frozen_packets_never_become_bulk_victims() {
        use alloc::sync::Arc;
        let ep = crate::config::register_endpoint("FAIR_KEEP_ENDPOINT", false).unwrap();
        let register = |name, mode| {
            crate::config::register_data_type_with_description(
                name,
                "",
                crate::MessageElement::Static(
                    4,
                    crate::MessageDataType::UInt8,
                    crate::MessageClass::Data,
                ),
                &[ep],
                mode,
                0,
            )
            .unwrap()
        };
        let plain = register("FAIR_PLAIN_REPORT", crate::ReliableMode::None);
        let reliable = register("FAIR_KEEP_RELIABLE", crate::ReliableMode::Ordered);
        let make = |ty| Packet::new(ty, &[ep], "SOURCE", 1, Arc::<[u8]>::from([1; 4])).unwrap();
        let packet = make(plain);
        assert!(packet_owner(&packet, 0).is_some());
        assert!(packed_owner(&wire_format::pack_packet(&packet), 0).is_some());
        assert!(packed_owner(&wire_format::pack_packet(&packet), 200).is_none());
        let template =
            crate::side_transport::extract_side_header_template(&wire_format::pack_packet(&packet))
                .unwrap()
                .template;
        assert_eq!(
            compact_incoming(&template),
            Some((wire_format::source_address_for_sender("SOURCE"), 0))
        );
        // A time epoch freezes no destination.
        let stepped = make(plain).with_time_epoch(3);
        assert!(packet_owner(&stepped, 0).is_some());
        assert!(packed_owner(&wire_format::pack_packet(&stepped), 0).is_some());
        let template = crate::side_transport::extract_side_header_template(
            &wire_format::pack_packet(&stepped),
        )
        .unwrap()
        .template;
        assert!(compact_incoming(&template).is_some());
        let packet = make(reliable);
        assert!(packet_owner(&packet, 0).is_none());
        assert!(packed_owner(&wire_format::pack_packet(&packet), 0).is_none());
        // A reliable frame carries a reliable header: it never has a template.
        assert!(
            crate::side_transport::extract_side_header_template(&wire_format::pack_packet(&packet))
                .is_err()
        );
        let frozen = Packet::new_with_wire_contract(
            plain,
            &[ep],
            "SOURCE",
            1,
            1,
            Arc::<[u8]>::from([1; 4]),
            None,
            Arc::from([42u64]),
        )
        .unwrap();
        assert!(packet_owner(&frozen, 0).is_none());
        assert!(packed_owner(&wire_format::pack_packet(&frozen), 0).is_none());
        let template =
            crate::side_transport::extract_side_header_template(&wire_format::pack_packet(&frozen))
                .unwrap()
                .template;
        assert!(compact_incoming(&template).is_none());
    }
    #[test]
    fn unknown_large_membership_does_not_guess_an_eviction_victim() {
        let mut loads = Loads::new();
        for source in 1..=33 {
            loads.record(source, 100);
            loads.record(source, 100);
        }
        assert_eq!(loads.dominant_other(100), None);
        assert_eq!(loads.queue_victim(Some(100)), None);
    }
    #[test]
    fn largest_backlog_yields_without_sacrificing_another_peers_only_report() {
        let mut loads = Loads::new();
        loads.record(1, 500);
        loads.record(1, 500);
        loads.record(2, 50);
        loads.record(3, 50);
        assert_eq!(loads.dominant_other(2), Some(1));
        assert_eq!(loads.dominant_other(1), None);
        let mut singles = Loads::new();
        singles.record(1, 500);
        assert_eq!(singles.dominant_other(2), None);
    }
}
