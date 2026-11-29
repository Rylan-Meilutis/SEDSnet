//! Which latest-value owners may be replaced, and budget failures that must not evict.

use super::*;

#[test]
fn disabled_is_lossless_enabled_keeps_newest_in_same_fifo_slot() {
    let (ty, ep) = schema("LATEST_FIFO", crate::ReliableMode::None, 0);
    let (router, side) = setup();
    {
        let mut st = router.state.lock();
        for tick in 1..=3 {
            st.push_transmit(queued(side, packet(ty, &[ep], "GS", tick, 1)))
                .unwrap();
        }
        assert_eq!(ticks(&st), [1, 2, 3]);
    }
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    let mut st = router.state.lock();
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 10, 1)))
        .unwrap();
    st.push_transmit(queued(side, packet(ty, &[ep], "VALVE", 11, 1)))
        .unwrap();
    for tick in 12..=100 {
        st.push_transmit(queued(side, packet(ty, &[ep], "GS", tick, 1)))
            .unwrap();
    }
    assert_eq!(
        ticks(&st),
        [100, 11],
        "replacement retains FIFO turn beside another flow"
    );
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 99, 1)))
        .unwrap();
    assert_eq!(
        ticks(&st),
        [100, 11],
        "stale arrivals do not replace newer timestamp"
    );
    let before = st.transmit_queue.bytes_used();
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 100, 2)))
        .unwrap();
    assert!(st.transmit_queue.bytes_used() >= before);
    assert_eq!(st.transmit_queue.len(), 2);
}
#[test]
fn flow_is_source_type_and_endpoint_multiset_and_selected_side_only() {
    let (ty, ep) = schema("LATEST_FLOW", crate::ReliableMode::None, 0);
    let (other, ep2) = schema("LATEST_FLOW_OTHER", crate::ReliableMode::None, 0);
    let (router, side) = setup();
    let sd = router.add_side_packed("sd", |_| Ok(()));
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    let mut st = router.state.lock();
    for (dst, ty, eps, sender, tick) in [
        (side, ty, vec![ep, ep2], "GS", 1),
        (side, ty, vec![ep2, ep], "GS", 2),
        (side, ty, vec![ep], "GS", 3),
        (side, other, vec![ep2], "GS", 4),
        (side, ty, vec![ep], "VALVE", 5),
        (sd, ty, vec![ep], "GS", 6),
        (sd, ty, vec![ep], "GS", 7),
    ] {
        st.push_transmit(queued(dst, packet(ty, &eps, sender, tick, 1)))
            .unwrap();
    }
    assert_eq!(ticks(&st), [2, 3, 4, 5, 6, 7]);
}
#[test]
fn attempted_retry_partial_and_priority_owners_are_never_replaced() {
    let (ty, ep) = schema("LATEST_ATTEMPT", crate::ReliableMode::None, 0);
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let mut st = router.state.lock();
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 1, 1)))
        .unwrap();
    let work = Router::pop_transmit_queue_locked(&mut st, 0, false).unwrap();
    assert_eq!(work.queued.disposable & TX_LATEST_PENDING, 0);
    st.push_transmit(work.queued).unwrap(); // even immediate callback refusal protects history
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 2, 1)))
        .unwrap();
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 3, 1)))
        .unwrap();
    assert_eq!(ticks(&st), [1, 3]);
    st.side_transport.get_mut(&side).unwrap().tx_chunk_progress = Some(Box::default());
    let progress = st
        .side_transport
        .get_mut(&side)
        .unwrap()
        .tx_chunk_progress
        .as_mut()
        .unwrap();
    progress.begin(123, 0, true).unwrap();
    progress.finish(123, 1, 0, &Err::<(), _>(TelemetryError::Io("side tx busy")));
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 4, 1)))
        .unwrap();
    assert_eq!(ticks(&st), [1, 4]);
    st.side_transport
        .get_mut(&side)
        .unwrap()
        .tx_chunk_progress
        .as_mut()
        .unwrap()
        .finish(123, 2, 0, &Ok(()));
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 5, 1)))
        .unwrap();
    assert_eq!(
        ticks(&st),
        [1, 5],
        "partial cursor owner stays protected while never-attempted pending values coalesce"
    );
    let mut high = queued(side, packet(ty, &[ep], "GS", 6, 1));
    high.priority = 200;
    st.push_transmit(high.clone()).unwrap();
    st.push_transmit(high).unwrap();
    assert_eq!(st.transmit_queue.len(), 4);
}
#[test]
fn queue_budget_failure_never_evicts_the_previously_accepted_sample() {
    let (ty, ep) = schema("LATEST_QUEUE_FIT", crate::ReliableMode::None, 0);
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let mut st = router.state.lock();
    st.transmit_queue = BoundedDeque::new(256, 256, 1.0);
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 1, 1)))
        .unwrap();
    let before = st.transmit_queue.bytes_used();
    assert!(
        st.push_transmit(queued(side, packet(ty, &[ep], "GS", 2, 512)))
            .is_err()
    );
    assert_eq!(ticks(&st), [1]);
    assert_eq!(st.transmit_queue.bytes_used(), before);
}
#[test]
fn discovery_ack_and_ordered_schema_never_enter_latest_policy() {
    let (ordered, ep) = schema("LATEST_ORDERED", crate::ReliableMode::Ordered, 0);
    let (ty, _) = schema("LATEST_ACK", crate::ReliableMode::None, 0);
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let st = router.state.lock();
    assert!(!st.latest_data_eligible(&packet(ordered, &[ep], "GS", 1, 1), 0));
    let discovery = crate::discovery::build_discovery_schema_request("GS", 0).unwrap();
    assert!(!st.latest_data_eligible(&RouterItem::Packet(discovery), 0));
    let ack = wire_format::pack_reliable_ack("GS", ty, 0, 1);
    assert!(!st.latest_data_eligible(&RouterItem::Packed(crate::shared_bytes::convert(ack)), 0));
}
#[test]
fn shared_budget_failure_retains_old_sample_and_exact_accounting() {
    let (ty, ep) = schema("LATEST_FIT", crate::ReliableMode::None, 0);
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let mut st = router.state.lock();
    st.push_transmit(queued(side, packet(ty, &[ep], "GS", 1, 1)))
        .unwrap();
    let old_bytes = st.transmit_queue.bytes_used();
    let old_shared = st.shared_queue_bytes_used();
    st.memory.max_queue_budget = old_shared;
    assert!(
        st.push_transmit(queued(side, packet(ty, &[ep], "GS", 2, 512)))
            .is_err()
    );
    assert_eq!(ticks(&st), [1]);
    assert_eq!(st.transmit_queue.bytes_used(), old_bytes);
    assert_eq!(st.shared_queue_bytes_used(), old_shared);
}
#[test]
fn reliable_managed_frozen_and_internal_owners_are_excluded() {
    let (ty, ep) = schema("LATEST_GUARD", crate::ReliableMode::None, 0);
    let (reliable, rep) = schema("LATEST_RELIABLE", crate::ReliableMode::Unordered, 0);
    let (router, side) = setup();
    router.set_latest_value_side(Some(side)).unwrap();
    let data = packet(ty, &[ep], "GS", 1, 1);
    {
        let st = router.state.lock();
        assert!(st.latest_data_eligible(&data, 0));
        assert!(!st.latest_data_eligible(&packet(reliable, &[rep], "GS", 1, 1), 0));
        let RouterItem::Packet(p) = &data else {
            unreachable!()
        };
        let frozen = wire_format::pack_packet_with_wire_contract(
            p,
            None,
            Some(MessageElement::Dynamic(
                crate::MessageDataType::UInt8,
                crate::MessageClass::Data,
            )),
            &[],
        )
        .unwrap();
        assert!(
            !st.latest_data_eligible(&RouterItem::Packed(crate::shared_bytes::convert(frozen)), 0)
        );
        let mut broken = wire_format::pack_packet(p).to_vec();
        broken[0] |= 0x10;
        assert!(!st.latest_data_eligible(
            &RouterItem::Packed(crate::shared_bytes::convert(Arc::<[u8]>::from(broken))),
            0
        ));
    }
    router.enable_managed_variable(ty).unwrap();
    assert!(!router.state.lock().latest_data_eligible(&data, 0));
    assert!(!router.state.lock().latest_data_eligible(&data, 255));
}
#[test]
fn actual_transport_refusal_keeps_attempted_owner_beside_newest_pending() {
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    };
    let (ty, ep) = schema("LATEST_REFUSAL", crate::ReliableMode::None, 0);
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let router = Router::new_with_clock(
        RouterConfig::new([]).with_sender("GS"),
        Box::new(move || clock.load(Ordering::SeqCst)),
    );
    let denied = Arc::new(AtomicBool::new(true));
    let refuse = denied.clone();
    let received = Arc::new(Mutex::new(Vec::new()));
    let output = received.clone();
    let side = router.add_side_packed("radio", move |raw| {
        if refuse.load(Ordering::SeqCst) {
            return Err(TelemetryError::Io("side tx busy"));
        }
        if let Ok(p) = wire_format::unpack_packet(raw)
            && p.data_type() == ty
        {
            output.lock().unwrap().push(p.timestamp());
        }
        Ok(())
    });
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    router
        .queue_latest_egress(side, None, &packet(ty, &[ep], "GS", 1, 1))
        .unwrap();
    // One callback attempt creates an ordinary protected retry owner.
    let work = Router::pop_transmit_queue_locked(&mut router.state.lock(), 0, false).unwrap();
    router.dispatch_queued_item(work).unwrap();
    for tick in 2..=10 {
        router
            .queue_latest_egress(side, None, &packet(ty, &[ep], "GS", tick, 1))
            .unwrap();
    }
    assert_eq!(ticks(&router.state.lock()), [1, 10]);
    denied.store(false, Ordering::SeqCst);
    now.store(2, Ordering::SeqCst);
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    assert_eq!(
        *received.lock().unwrap(),
        [1, 10],
        "refused encoded history remains deliverable"
    );
}
#[test]
fn partial_sdt_owner_resumes_exactly_while_pending_coalesces_and_control_passes() {
    use std::sync::{
        Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    };
    let (ty, ep) = schema("LATEST_PARTIAL_SDT", crate::ReliableMode::None, 0);
    let (command, command_ep) = schema("LATEST_PARTIAL_CONTROL", crate::ReliableMode::None, 255);
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let router = Router::new_with_clock(
        RouterConfig::new([]).with_sender("GS"),
        Box::new(move || clock.load(Ordering::SeqCst)),
    );
    let allowance = Arc::new(AtomicUsize::new(1));
    let credit = allowance.clone();
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = attempts.clone();
    let accepted = Arc::new(Mutex::new(Vec::<Arc<[u8]>>::new()));
    let frames = accepted.clone();
    let options = RouterSideOptions::default().with_small_packet_transport(64);
    let side = router.add_side_packed_with_priority_and_options(
        "radio",
        move |raw, priority| {
            if priority < 200 {
                count.fetch_add(1, Ordering::SeqCst);
                if credit
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_err()
                {
                    return Err(TelemetryError::Io("side tx busy"));
                }
            }
            frames.lock().unwrap().push(Arc::from(raw));
            Ok(())
        },
        options.clone(),
    );
    let large = |tick| {
        let mut seed = 0x12345678u32;
        let payload = (0..512)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect::<Vec<_>>();
        RouterItem::Packet(Packet::new(ty, &[ep], "GS", tick, Arc::from(payload)).unwrap())
    };
    router.clear_tx_queue();
    router.set_latest_value_side(Some(side)).unwrap();
    router.queue_latest_egress(side, None, &large(0)).unwrap();
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    assert_eq!(accepted.lock().unwrap().len(), 1);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(accepted.lock().unwrap()[0][0], SIDE_TRANSPORT_KIND_CHUNK);
    assert!(
        !router
            .state
            .lock()
            .side_transport
            .get(&side)
            .unwrap()
            .tx_chunk_progress
            .as_ref()
            .unwrap()
            .is_idle()
    );
    for tick in 1..=20 {
        router
            .queue_latest_egress(side, None, &large(tick))
            .unwrap();
        router.dispatch_tx_queue_with_timeout(0).unwrap();
        assert_eq!(router.state.lock().transmit_queue.len(), 2);
    }
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "no fresh history encoded behind a partial owner"
    );
    router
        .tx_item_impl(
            RouterTxItem::ToSide {
                src: None,
                dst: side,
                data: packet(command, &[command_ep], "GS", 30, 1),
            },
            true,
            false,
        )
        .unwrap();
    assert!(
        accepted.lock().unwrap().len() > 1,
        "protected control passes a blocked data prefix"
    );
    allowance.store(1000, Ordering::SeqCst);
    now.store(2, Ordering::SeqCst);
    router.dispatch_tx_queue_with_timeout(0).unwrap();
    assert_eq!(router.state.lock().transmit_queue.len(), 0);
    let received = Arc::new(Mutex::new(Vec::new()));
    let samples = received.clone();
    let handler = EndpointHandler::new_packet_handler(ep, move |p| {
        samples
            .lock()
            .unwrap()
            .push((p.timestamp(), p.payload().to_vec()));
        Ok(())
    });
    let receiver = Router::new_with_clock(
        RouterConfig::new([handler]).with_sender("RECEIVER"),
        Box::new(|| 2),
    );
    let incoming = receiver.add_side_packed_with_options("radio", |_| Ok(()), options);
    for frame in accepted.lock().unwrap().iter() {
        receiver.rx_packed_from_side(frame, incoming).unwrap();
    }
    let values = received.lock().unwrap();
    assert_eq!(
        values.iter().map(|(tick, _)| *tick).collect::<Vec<_>>(),
        [0, 20]
    );
    let RouterItem::Packet(expected) = large(0) else {
        unreachable!()
    };
    assert!(
        values
            .iter()
            .all(|(_, payload)| payload.as_slice() == expected.payload())
    );
}
