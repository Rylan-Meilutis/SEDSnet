//! Writer priority, native layout charge and compact arena behaviour.

use super::*;

#[test]
fn generic_managed_refresh_large_low_priority_keeps_writer_policy_and_control_progress() {
    let (_, ep) = schema();
    let ty = crate::config::register_data_type_with_description(
        "GENERIC_REFRESH_LARGE_LOW",
        "Large low schema-priority managed observation",
        MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        1,
    )
    .unwrap();
    let control_ep = churn_schema().0;
    let control_ty = crate::config::register_data_type_with_description(
        "GENERIC_REFRESH_INTERACTIVE_CONTROL",
        "Independent reliable small control during bulk refusal",
        MessageElement::Static(1, MessageDataType::UInt8, MessageClass::Data),
        &[control_ep],
        ReliableMode::Ordered,
        200,
    )
    .unwrap();
    let mut f = Fixture::new("large_low", &[(0, 1), (1, 2)], false, ty, ep);
    let mut noise = 0x1357_2468u32;
    let payload: Vec<u8> = (0..1024)
        .map(|_| {
            noise ^= noise << 13;
            noise ^= noise >> 17;
            noise ^= noise << 5;
            noise as u8
        })
        .collect();
    let value =
        crate::packet::Packet::new(ty, &[ep], "writer", 99, Arc::<[u8]>::from(payload.clone()))
            .unwrap()
            .with_nonce(1);
    let id = value.packet_id();
    f.routers[0].set_network_variable(value.clone()).unwrap();
    f.pump(100, 300);
    for r in &f.routers {
        assert_eq!(r.cached_managed_variable(ty).unwrap().payload(), payload);
        assert!(!r.has_pending_reliable_tx_type(ty));
    }
    assert!(!crate::small_frozen_control(ty, 1, None));
    let raw = crate::wire_format::pack_packet(&value);
    let original = super::super::RouterItem::Packed(crate::shared_bytes::convert(raw));
    let writer_priority = f.routers[0].item_service_priority(&original).unwrap();
    assert_eq!(
        f.routers[1].item_service_priority(&original).unwrap(),
        writer_priority
    );
    assert!(
        Router::item_type_priority(&original).unwrap().1 < 200,
        "large original is not a small interactive control"
    );
    f.routers[2].invalidate_network_variable_cache(ty);
    f.routers[2].get_network_variable(ty, None).unwrap();
    f.pump(400, 3);
    assert_eq!(hops(&f, id), 1);
    {
        let state = f.routers[1].state.lock();
        let queued=state.transmit_queue.iter().find(|q|matches!(&q.item,super::super::RouterTxItem::ToSide{data,..}if Router::get_hash(data)==id)).unwrap();
        assert_eq!(
            queued.priority, writer_priority,
            "new hop follows actual writer original-item service policy"
        );
        assert!(
            state.transmit_queue.bytes_used() >= payload.len(),
            "full logical observation is charged, not only its first chunk"
        );
    }
    f.links
        .iter()
        .find(|l| l.from == 1 && l.to == 2)
        .unwrap()
        .blocked
        .store(true, Ordering::Relaxed);
    f.pump(403, 3);
    let source = f.routers[1].sender();
    let target = Router::sender_hash(f.routers[2].sender().as_ref());
    let control = crate::packet::Packet::new_with_wire_contract(
        control_ty,
        &[control_ep],
        source.as_ref(),
        405,
        77,
        Arc::<[u8]>::from([1]),
        None,
        Arc::<[u64]>::from([target]),
    )
    .unwrap();
    let control_id = control.packet_id();
    f.routers[1].tx_queue(control).unwrap();
    f.pump(406, 30);
    let receipt = f.frames.iter().any(|(from, to, bytes)| {
        if *from != 2 || *to != 1 {
            return false;
        }
        let Ok(packet) = crate::wire_format::unpack_packet(bytes) else {
            return false;
        };
        packet.data_type() == DataType::ReliableAck
            && packet.payload() == control_id.to_le_bytes()
            && crate::wire_format::peek_envelope(bytes)
                .is_ok_and(|envelope| envelope.target_senders.first() == Some(&target))
    });
    assert!(
        receipt,
        "genuine independent control reaches its leaf and returns that frozen owner's exact-ID receipt while bulk stays refused"
    );
    {
        let state = f.routers[1].state.lock();
        assert!(!state.end_to_end_reliable_tx.contains_key(&control_id));
        assert!(
            !state
                .transmit_queue
                .iter()
                .any(|queued| match &queued.item {
                    super::super::RouterTxItem::Broadcast(data)
                    | super::super::RouterTxItem::ToSide { data, .. } =>
                        Router::get_hash(data) == control_id,
                    super::super::RouterTxItem::EndToEndReplay { packet_id } =>
                        *packet_id == control_id,
                    super::super::RouterTxItem::ReliableReplay { ty: found, .. } =>
                        *found == control_ty,
                })
        );
    }
    assert!(f.routers[2].cached_managed_variable(ty).is_none());
    assert_eq!(hops(&f, id), 1);
    // A later explicit GET cannot create a second queued copy while the
    // unchanged first hop is still retained by the busy transport.
    f.routers[2].get_network_variable(ty, None).unwrap();
    f.pump(503, 5);
    assert_eq!(hops(&f, id), 1);
    assert_eq!(pending_grants(&f), 0);
    f.links
        .iter()
        .find(|l| l.from == 1 && l.to == 2)
        .unwrap()
        .blocked
        .store(false, Ordering::Relaxed);
    f.pump(508, 300);
    let received = f.routers[2].cached_managed_variable(ty).unwrap();
    assert_eq!(received.payload(), payload);
    assert_eq!(received.packet_id(), id);
    assert_eq!(received.timestamp(), 99);
    assert_eq!(hops(&f, id), 0);
    let priorities = f.priorities.lock().unwrap();
    assert!(
        priorities
            .iter()
            .any(|x| x.from == 0 && x.to == 1 && x.sdt && x.priority == writer_priority)
    );
    assert!(
        priorities
            .iter()
            .any(|x| x.from == 1 && x.to == 2 && x.sdt && x.priority == writer_priority)
    );
    assert!(
        priorities.iter().filter(|x| x.sdt).all(|x| x.len <= 192),
        "large observation keeps actual SDT bounds; opaque chunks do not become canonical interactive frames"
    );
}

#[test]
fn generic_managed_refresh_actual_native_layout_and_queue_charge() {
    struct OldCacheEntry {
        packet: crate::packet::Packet,
        sender_address: u32,
        cached_at_ms: u64,
    }
    let (ty, ep) = schema();
    let packet =
        crate::packet::Packet::new(ty, &[ep], "writer", 99, Arc::<[u8]>::from([1])).unwrap();
    let old = OldCacheEntry {
        packet: packet.clone(),
        sender_address: 1,
        cached_at_ms: 3,
    };
    assert_eq!(old.packet.timestamp(), 99);
    assert_eq!(old.sender_address, 1);
    assert_eq!(old.cached_at_ms, 3);
    let current = super::super::ManagedVariableCacheEntry {
        packet,
        sender_address: 1,
        packet_is_own: true,
        own: None,
        cached_at_ms: 3,
        upstream: None,
    };
    assert_eq!(current.packet.timestamp(), 99);
    let old_size = std::mem::size_of::<OldCacheEntry>();
    let new_size = std::mem::size_of::<super::super::ManagedVariableCacheEntry>();
    // The upstream side plus the router's own value (one pointer, empty
    // unless a received report replaced the router's own write; its flag
    // shares the sender address's padding).
    let field = std::mem::size_of::<Option<core::num::NonZeroUsize>>()
        + std::mem::size_of::<Option<Box<crate::packet::Packet>>>();
    assert!(new_size >= old_size && new_size - old_size <= field);
    let mut route = super::super::DiscoverySideState::default();
    let before = super::super::RouterInner::discovery_route_byte_cost(0, &route);
    super::super::reserve_managed_subscriptions(&mut route.requested_network_variables, 1).unwrap();
    route
        .requested_network_variables
        .push(super::super::ManagedVariableSubscription {
            last_seen_ms: 1,
            next_refresh_ms: 0,
            request_id: 2,
            value_id: 3,
            upstream: 0,
            ty,
            requester: 4,
            writer: 5,
            refresh_pending: true,
        });
    assert_eq!(
        route.requested_network_variables.len(),
        route.requested_network_variables.capacity()
    );
    let row = std::mem::size_of::<super::super::ManagedVariableSubscription>();
    assert_eq!(
        super::super::RouterInner::discovery_route_byte_cost(0, &route) - before,
        row
    );
    eprintln!(
        "LAYOUT old_cached_entry={old_size} new_cached_entry={new_size} upstream_field={field} old_request_row={} new_request_row={row} request_capacity={} exact_charged_growth={row}",
        std::mem::size_of::<(DataType, u64)>(),
        route.requested_network_variables.capacity()
    );
}

#[cfg(feature = "compact-packet-store")]
#[test]
fn generic_managed_refresh_compact_arena_has_no_repeated_pin_or_handle_growth() {
    struct Restore(Option<Arc<crate::packet_store::PacketStore>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::packet_store::set_default_store(self.0.take());
        }
    }
    let _restore = Restore(crate::packet_store::default_store());
    // Same dedicated shared-process arena size as existing compact router
    // regressions. This measures retention, not any MCU's heap headroom.
    let store = crate::packet_store::PacketStore::new(32768, 512, 512).unwrap();
    crate::packet_store::set_default_store(Some(store.clone()));
    let (_, ep) = schema();
    let ty = crate::config::register_data_type_with_description(
        "GENERIC_REFRESH_COMPACT_LARGE",
        "Actual arena retention under repeated observed-value refresh",
        MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        16,
    )
    .unwrap();
    let mut f = Fixture::new("arena", &[(0, 1), (1, 2)], false, ty, ep);
    let mut noise = 0x7351_2468u32;
    let payload: Vec<u8> = (0..1024)
        .map(|_| {
            noise ^= noise << 13;
            noise ^= noise >> 17;
            noise ^= noise << 5;
            noise as u8
        })
        .collect();
    let packet =
        crate::packet::Packet::new(ty, &[ep], "writer", 99, Arc::<[u8]>::from(payload.clone()))
            .unwrap()
            .with_nonce(17);
    let id = packet.packet_id();
    f.routers[0].set_network_variable(packet).unwrap();
    f.pump(100, 300);
    let mut baseline = None;
    for round in 0..17 {
        assert!(f.routers[2].invalidate_network_variable_cache(ty));
        assert!(
            f.routers[2]
                .get_network_variable(ty, None)
                .unwrap()
                .is_none()
        );
        let start = f.clock.load(Ordering::Relaxed) + 1;
        // Stop before the proxy transport callback. Require a real parked
        // queued value, so an idle zero-arena result cannot pass vacuously.
        f.pump(start, 3);
        let owned = store.stats();
        assert!(owned.live_bytes >= payload.len() && owned.live_handles > 0);
        assert_eq!(hops(&f, id), 1);
        let inspected = store.stats();
        for _ in 0..32 {
            assert_eq!(hops(&f, id), 1);
            let again = store.stats();
            assert_eq!(
                (again.live_bytes, again.live_handles, again.pinned_bytes),
                (
                    inspected.live_bytes,
                    inspected.live_handles,
                    inspected.pinned_bytes
                ),
                "repeated inspection of an owned large Packed hop cannot add pins or materializations"
            );
        }
        f.pump(
            start + 3,
            crate::config::runtime_reliable_retransmit_ms() + 5,
        );
        {
            let value = f.routers[2].cached_managed_variable(ty).unwrap();
            assert_eq!(value.packet_id(), id);
            assert_eq!(value.timestamp(), 99);
            assert_eq!(value.payload(), payload);
        }
        let stats = store.stats();
        if let Some((bytes, handles, pins)) = baseline {
            assert_eq!(
                (stats.live_bytes, stats.live_handles, stats.pinned_bytes),
                (bytes, handles, pins),
                "round{round}: repeated hashing/refresh cannot accumulate retained materializations/pins"
            );
        } else {
            baseline = Some((stats.live_bytes, stats.live_handles, stats.pinned_bytes));
        }
    }
    let steady = store.stats();
    drop(f);
    let final_stats = store.stats();
    assert_eq!(
        (
            final_stats.live_bytes,
            final_stats.live_handles,
            final_stats.pinned_bytes
        ),
        (0, 0, 0)
    );
    eprintln!("COMPACT_RETAINED steady={steady:?} after_drop={final_stats:?}");
}

#[test]
fn generic_managed_refresh_known_queued_hop_must_not_claim_abort() {
    let (_, ep) = schema();
    let ty = crate::config::register_data_type_with_description(
        "GENERIC_REFRESH_LARGE_LOW",
        "Large low schema-priority managed observation",
        MessageElement::Dynamic(MessageDataType::UInt8, MessageClass::Data),
        &[ep],
        ReliableMode::Ordered,
        1,
    )
    .unwrap();
    let control_ep = churn_schema().0;
    let control_ty = crate::config::register_data_type_with_description(
        "ABORT",
        "Diagnostic application Stop ownership",
        MessageElement::Dynamic(MessageDataType::String, MessageClass::Error),
        &[control_ep],
        ReliableMode::Unordered,
        0,
    )
    .unwrap();
    let mut f = Fixture::new("large_low", &[(0, 1), (1, 2)], false, ty, ep);
    let mut noise = 0x1357_2468u32;
    let payload: Vec<u8> = (0..1024)
        .map(|_| {
            noise ^= noise << 13;
            noise ^= noise >> 17;
            noise ^= noise << 5;
            noise as u8
        })
        .collect();
    let value =
        crate::packet::Packet::new(ty, &[ep], "writer", 99, Arc::<[u8]>::from(payload.clone()))
            .unwrap()
            .with_nonce(1);
    let id = value.packet_id();
    f.routers[0].set_network_variable(value.clone()).unwrap();
    f.pump(100, 300);
    for r in &f.routers {
        assert_eq!(r.cached_managed_variable(ty).unwrap().payload(), payload);
        assert!(!r.has_pending_reliable_tx_type(ty));
    }
    assert!(!crate::small_frozen_control(ty, 1, None));
    let raw = crate::wire_format::pack_packet(&value);
    let original = super::super::RouterItem::Packed(crate::shared_bytes::convert(raw));
    let writer_priority = f.routers[0].item_service_priority(&original).unwrap();
    assert_eq!(
        f.routers[1].item_service_priority(&original).unwrap(),
        writer_priority
    );
    assert!(
        Router::item_type_priority(&original).unwrap().1 < 200,
        "large original is not a small interactive control"
    );
    assert!(
        !f.routers[1].has_pending_reliable_tx_type(control_ty),
        "settled baseline has no Stop ownership"
    );
    f.routers[2].invalidate_network_variable_cache(ty);
    f.routers[2].get_network_variable(ty, None).unwrap();
    f.pump(400, 3);
    assert_eq!(hops(&f, id), 1);
    {
        let state = f.routers[1].state.lock();
        let queued=state.transmit_queue.iter().find(|q|matches!(&q.item,super::super::RouterTxItem::ToSide{data,..}if Router::get_hash(data)==id)).unwrap();
        assert_eq!(
            queued.priority, writer_priority,
            "new hop follows actual writer original-item service policy"
        );
        assert!(
            state.transmit_queue.bytes_used() >= payload.len(),
            "full logical observation is charged, not only its first chunk"
        );
    }
    f.links
        .iter()
        .find(|l| l.from == 1 && l.to == 2)
        .unwrap()
        .blocked
        .store(true, Ordering::Relaxed);
    f.pump(403, 3);
    let node = &f.routers[1];
    let mut unknown_packed = Vec::new();
    let queue;
    {
        let state = node.state.lock();
        queue = state
            .transmit_queue
            .iter()
            .map(|queued| match &queued.item {
                super::super::RouterTxItem::Broadcast(data)
                | super::super::RouterTxItem::ToSide { data, .. } => {
                    let packet_id = Router::get_hash(data);
                    let logical = Router::item_data_type(data).unwrap();
                    assert_ne!(logical, control_ty);
                    if queued.accepted_type == 0
                        && matches!(data, super::super::RouterItem::Packed(_))
                    {
                        unknown_packed.push(packet_id);
                    }
                    (
                        packet_id,
                        logical.as_u32(),
                        queued.accepted_type,
                        format!("{:?}", queued.delivery_state),
                    )
                }
                super::super::RouterTxItem::EndToEndReplay { .. }
                | super::super::RouterTxItem::ReliableReplay { .. } => {
                    panic!("fixture unexpectedly contains a retry marker")
                }
            })
            .collect::<Vec<_>>();
        assert!(
            state.end_to_end_reliable_tx.is_empty(),
            "retained-owner wildcard is not the cause"
        );
        assert!(
            state
                .reliable_tx
                .iter()
                .all(|((_, found), owner)| *found != control_ty.as_u32() || owner.sent.is_empty())
        );
    }
    assert!(
        unknown_packed.is_empty(),
        "known refresh hop must carry cached type before parking"
    );
    assert_eq!(
        queue,
        vec![(id, ty.as_u32(), ty.as_u32(), "Untracked".to_string())]
    );
    assert_eq!(
        node.active_queued_tx.load(Ordering::Acquire),
        0,
        "no active dispatch wildcard is involved"
    );
    let pending = node.has_pending_reliable_tx_type(control_ty);
    eprintln!(
        "REFRESH_QUEUED_TYPE_CAUSAL: refresh_id={id} refresh_type={} stop_type={} queue={queue:?} active_dispatch=0 end_to_end_owners=0 actual_stop_owners=0 stop_pending={pending}",
        ty.as_u32(),
        control_ty.as_u32()
    );
    assert!(
        !pending,
        "known non-Stop managed refresh must not masquerade as pending ABORT"
    );

    // Positive control: a genuine queued application Stop remains visible.
    let stop = crate::packet::Packet::new_with_nonce(
        control_ty,
        &[control_ep],
        "writer",
        405,
        2,
        Arc::from(&b"stop"[..]),
    )
    .unwrap();
    let stop_id = stop.packet_id();
    node.tx_packed_queue(crate::wire_format::pack_packet(&stop))
        .unwrap();
    {
        let state = node.state.lock();
        assert!(
            state.transmit_queue.iter().any(|queued| {
                matches!(&queued.item, super::super::RouterTxItem::Broadcast(data)
                if Router::get_hash(data) == stop_id
                    && Router::item_data_type(data).is_ok_and(|ty| ty == control_ty))
                    && queued.accepted_type == control_ty.as_u32()
            }),
            "exact Stop packet must have a queued logical owner"
        );
    }
    assert!(node.has_pending_reliable_tx_type(control_ty));
    eprintln!(
        "REFRESH_QUEUED_STOP_CONTROL: exact_stop_id={stop_id} stop_type={} pending=true",
        control_ty.as_u32()
    );
}
