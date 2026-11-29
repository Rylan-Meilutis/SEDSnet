//! Wire sequence wrap, peer control rejection and nested budget overflow.

use super::*;

#[test]
fn prepared_p2p_wire_sequence_and_stream_id_wrap_keep_revision_identity() {
    let inside = Arc::new(AtomicBool::new(false));
    let router = local(&inside);
    {
        let mut state = router.state.lock();
        state.local_services.as_mut().unwrap().next_p2p_stream_id = u32::MAX;
    }
    let mut open = router
        .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(0))
        .unwrap();
    assert_eq!(open.stream_id, u32::MAX);
    let id = router.try_queue_prepared_p2p(&mut open).unwrap().stream_id;
    router.process_all_queues().unwrap();
    {
        let mut state = router.state.lock();
        state
            .local_services
            .as_mut()
            .unwrap()
            .p2p_stream_sessions
            .get_mut(&id)
            .unwrap()
            .next_sequence = u32::MAX;
        state.invalidate_prepared_p2p();
    }
    let mut a = router
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"wrap"), Some(0))
        .unwrap();
    let mut stale = router
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"stale"), Some(0))
        .unwrap();
    assert_eq!(
        router.try_queue_prepared_p2p(&mut a).unwrap().sequence,
        u32::MAX
    );
    assert_eq!(
        router
            .state
            .lock()
            .local_services
            .as_ref()
            .unwrap()
            .p2p_stream_sessions[&id]
            .next_sequence,
        1
    );
    assert_eq!(
        router.try_queue_prepared_p2p(&mut stale),
        Err(TryP2pError::Stale)
    );
}

#[test]
fn prepared_p2p_all_controls_busy_leave_live_session_sequence_and_buffers() {
    let inside = Arc::new(AtomicBool::new(false));
    let router = local(&inside);
    let mut open = router
        .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(9000))
        .unwrap();
    let id = router.try_queue_prepared_p2p(&mut open).unwrap().stream_id;
    router.process_all_queues().unwrap();
    for operation in [
        P2pStreamOperation::Data(b"data"),
        P2pStreamOperation::Close,
        P2pStreamOperation::Reset,
    ] {
        let mut prepared = router
            .prepare_p2p_stream_control(id, operation, Some(9001))
            .unwrap();
        let before = snapshot(&router);
        let frozen = bytes(&prepared);
        let held = router.state.lock();
        assert_eq!(
            router.try_queue_prepared_p2p(&mut prepared),
            Err(TryP2pError::Busy)
        );
        drop(held);
        assert_eq!(snapshot(&router), before);
        assert_eq!(bytes(&prepared), frozen);
        drop(prepared);
        assert_eq!(snapshot(&router), before);
    }
}

#[test]
fn prepared_p2p_rejected_peer_controls_do_not_revoke_prepared_owner() {
    use super::super::published_p2p_tuple_causal::Mesh;
    for flags in [P2P_STREAM_DATA, P2P_STREAM_FIN, P2P_STREAM_RST] {
        let mesh = Mesh::new();
        let a = mesh.nodes[0]
            .open_p2p_stream_to_hostname("SERVICE_B", 90, 91)
            .unwrap();
        mesh.pump();
        let c = mesh.nodes[2]
            .open_p2p_stream_to_hostname("SERVICE_B", 90, 91)
            .unwrap();
        mesh.pump();
        assert_eq!(a, c);
        let receiver = &mesh.nodes[1];
        let id = receiver
            .state
            .lock()
            .local_services
            .as_ref()
            .unwrap()
            .p2p_stream_sessions
            .iter()
            .find(|(_, s)| s.peer_hostname.as_ref() == "CLIENT_A")
            .unwrap()
            .0
            .to_owned();
        let mut prepared = receiver
            .prepare_p2p_stream_control(
                id,
                P2pStreamOperation::Data(b"valid-owned-reply"),
                Some(9000),
            )
            .unwrap();
        let frozen = bytes(&prepared);
        let before = snapshot(receiver);
        let frame = Router::encode_p2p_stream_payload(flags, c, id, 1, b"mismatched-peer").unwrap();
        mesh.nodes[2]
            .send_p2p_stream_to_hostname("SERVICE_B", 90, 91, frame.as_ref())
            .unwrap();
        mesh.pump();
        let after = snapshot(receiver);
        assert_eq!(after.0, before.0, "rejected peer revoked preparation");
        assert_eq!(after.1, before.1);
        assert_eq!(after.2, before.2);
        assert_eq!(bytes(&prepared), frozen);
        assert!(
            receiver.try_queue_prepared_p2p(&mut prepared).is_ok(),
            "same current owner can progress after inert rejection"
        );
        mesh.pump();
    }
}
#[test]
fn prepared_p2p_invalid_synack_is_inert_but_identical_valid_retry_is_progress() {
    use super::super::published_p2p_tuple_causal::Mesh;
    let mesh = Mesh::new();
    let id = mesh.nodes[0]
        .open_p2p_stream_to_hostname("SERVICE_B", 90, 91)
        .unwrap();
    mesh.pump();
    let _ = mesh.nodes[2]
        .open_p2p_stream_to_hostname("SERVICE_B", 90, 91)
        .unwrap();
    mesh.pump();
    let receiver = &mesh.nodes[0];
    let peer = receiver
        .state
        .lock()
        .local_services
        .as_ref()
        .unwrap()
        .p2p_stream_sessions[&id]
        .peer_stream_id;
    let mut prepared = receiver
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"pending"), Some(9000))
        .unwrap();
    let before = snapshot(receiver);
    let frozen = bytes(&prepared);
    for (sender, source, src_port, dst_port) in [
        (2, peer, 90, 91),
        (1, peer + 77, 90, 91),
        (1, peer, 92, 91),
        (1, 0, 90, 91),
    ] {
        let frame =
            Router::encode_p2p_stream_payload(P2P_STREAM_SYN | P2P_STREAM_ACK, source, id, 0, &[])
                .unwrap();
        mesh.nodes[sender]
            .send_p2p_stream_to_hostname("CLIENT_A", dst_port, src_port, frame.as_ref())
            .unwrap();
        mesh.pump();
        let after = snapshot(receiver);
        assert_eq!(after.0, before.0);
        assert_eq!(after.2, before.2);
        assert_eq!(bytes(&prepared), frozen);
    }
    // Valid identical SYNACK retries retain the legacy Connected notification;
    // this accepted progress must invalidate an older prepared operation.
    let frame =
        Router::encode_p2p_stream_payload(P2P_STREAM_SYN | P2P_STREAM_ACK, peer, id, 0, &[])
            .unwrap();
    mesh.nodes[1]
        .send_p2p_stream_to_hostname("CLIENT_A", 91, 90, frame.as_ref())
        .unwrap();
    mesh.pump();
    assert!(snapshot(receiver).0 > before.0);
    assert_eq!(
        receiver.try_queue_prepared_p2p(&mut prepared),
        Err(TryP2pError::Stale)
    );
    let mut fresh = receiver
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"fresh"), Some(9000))
        .unwrap();
    assert!(receiver.try_queue_prepared_p2p(&mut fresh).is_ok());
    mesh.pump();
}
#[test]
fn prepared_p2p_inconsistent_packet_name_and_address_never_touch_session() {
    use super::super::published_p2p_tuple_causal::Mesh;
    let mesh = Mesh::new();
    let a = mesh.nodes[0]
        .open_p2p_stream_to_hostname("SERVICE_B", 90, 91)
        .unwrap();
    mesh.pump();
    let receiver = &mesh.nodes[1];
    let id = receiver
        .state
        .lock()
        .local_services
        .as_ref()
        .unwrap()
        .p2p_stream_sessions
        .iter()
        .find(|(_, s)| s.peer_hostname.as_ref() == "CLIENT_A")
        .unwrap()
        .0
        .to_owned();
    let calls = Arc::new(core::sync::atomic::AtomicUsize::new(0));
    let seen = calls.clone();
    receiver
        .bind_p2p_stream_port(90, move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
    let mut prepared = receiver
        .prepare_p2p_stream_control(id, P2pStreamOperation::Data(b"owned"), Some(9000))
        .unwrap();
    let before = snapshot(receiver);
    for (packet_name, address) in [("CLIENT_C", 31), ("CLIENT_A", 999)] {
        let stream =
            Router::encode_p2p_stream_payload(P2P_STREAM_DATA, a, id, 1, b"mismatched-metadata")
                .unwrap();
        let outer = Router::encode_p2p_stream_message("CLIENT_A", address, 91, 90, stream.as_ref())
            .unwrap();
        let packet = Packet::new(
            DataType::P2pMessage,
            &[DataEndpoint::Discovery],
            packet_name,
            9000,
            crate::shared_bytes::convert(outer),
        )
        .unwrap();
        receiver.dispatch_p2p_packet(&packet).unwrap();
        assert_eq!(snapshot(receiver), before);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    assert!(receiver.try_queue_prepared_p2p(&mut prepared).is_ok());
    mesh.pump();
}

#[test]
fn prepared_p2p_zero_source_synack_cannot_establish_unknown_peer() {
    use super::super::published_p2p_tuple_causal::Mesh;
    let mesh = Mesh::new_with_reliable(false);
    let calls = Arc::new(core::sync::atomic::AtomicUsize::new(0));
    let seen = calls.clone();
    mesh.nodes[0]
        .bind_p2p_stream_port(91, move |event| {
            if event.kind == P2pStreamEventKind::Connected {
                seen.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        })
        .unwrap();
    let id = mesh.nodes[0]
        .open_p2p_stream_to_hostname("SERVICE_B", 90, 91)
        .unwrap();
    let pending = { std::mem::take(&mut *mesh.wire.lock().unwrap()) };
    for (to, side, wire) in pending {
        mesh.nodes[to].rx_packed_from_side(&wire, side).unwrap();
    }
    let before = snapshot(&mesh.nodes[0]);
    assert_eq!(
        mesh.nodes[0]
            .state
            .lock()
            .local_services
            .as_ref()
            .unwrap()
            .p2p_stream_sessions[&id]
            .peer_stream_id,
        0
    );
    let frame =
        Router::encode_p2p_stream_payload(P2P_STREAM_SYN | P2P_STREAM_ACK, 0, id, 0, &[]).unwrap();
    mesh.nodes[1]
        .send_p2p_stream_to_hostname("CLIENT_A", 91, 90, frame.as_ref())
        .unwrap();
    let pending = { std::mem::take(&mut *mesh.wire.lock().unwrap()) };
    let mut held = Vec::new();
    let mut delivered = false;
    for (to, side, wire) in pending {
        let zero = wire_format::unpack_packet(&wire)
            .ok()
            .filter(|p| p.data_type() == DataType::P2pMessage)
            .and_then(|p| {
                let message = Router::decode_p2p_payload(p.payload()).ok()?;
                let frame = Router::decode_p2p_stream_payload(&message).ok()??;
                Some(
                    frame.flags == (P2P_STREAM_SYN | P2P_STREAM_ACK) && frame.source_stream_id == 0,
                )
            })
            .unwrap_or(false);
        if to == 0 && zero {
            mesh.nodes[to].rx_packed_from_side(&wire, side).unwrap();
            delivered = true;
        } else {
            held.push((to, side, wire));
        }
    }
    assert!(delivered);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let after = snapshot(&mesh.nodes[0]);
    assert_eq!(after.0, before.0);
    assert_eq!(after.2, before.2);
    assert!(
        !mesh.nodes[0]
            .state
            .lock()
            .local_services
            .as_ref()
            .unwrap()
            .p2p_stream_sessions[&id]
            .connected
    );
    mesh.wire.lock().unwrap().extend(held);
    mesh.pump();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_ne!(
        mesh.nodes[0]
            .state
            .lock()
            .local_services
            .as_ref()
            .unwrap()
            .p2p_stream_sessions[&id]
            .peer_stream_id,
        0
    );
}
fn assert_nested_overflow_preserves_plan(
    r: &Router,
    sides: [RouterSideId; 2],
    plan: &mut PreparedP2p<'_>,
) {
    let protocol = || {
        let st = r.state.lock();
        let services = st.local_services.as_ref().unwrap();
        (
            st.p2p_revision,
            services.next_p2p_stream_id,
            services
                .p2p_stream_sessions
                .iter()
                .map(|(id, s)| {
                    (
                        *id,
                        s.peer_stream_id,
                        s.next_sequence,
                        s.peer_address,
                        s.peer_address_bound,
                        s.connected,
                    )
                })
                .collect::<Vec<_>>(),
            st.transmit_queue.len(),
            st.transmit_queue.bytes_used(),
            st.received_queue.len(),
            st.received_queue.bytes_used(),
        )
    };
    let before = protocol();
    let frozen = bytes(plan);
    {
        let mut st = r.state.lock();
        for side in sides {
            st.side_transport.get_mut(&side).unwrap().rx_chunk_bytes = usize::MAX / 2 + 1;
        }
    }
    assert_eq!(r.try_queue_prepared_p2p(plan), Err(TryP2pError::Capacity));
    assert_eq!(protocol(), before);
    assert!(!plan.admitted);
    assert_eq!(bytes(plan), frozen);
    {
        let mut st = r.state.lock();
        for side in sides {
            st.side_transport.get_mut(&side).unwrap().rx_chunk_bytes = 0;
        }
        let ordinary = st.shared_queue_bytes_used();
        let schema = crate::config::try_prepared_schema_guard().unwrap();
        assert_eq!(st.prepared_shared_queue_bytes_used(&schema), ordinary);
    }
}
#[test]
fn prepared_p2p_nested_budget_overflow_refuses_open_data_fin_rst_without_any_transfer() {
    let inside = Arc::new(AtomicBool::new(false));
    let r = local(&inside);
    let sides = [
        r.add_side_packed("overflow-a", |_| Ok(())),
        r.add_side_packed("overflow-b", |_| Ok(())),
    ];
    r.bind_p2p_stream_port(90, |_| Ok(())).unwrap();
    let mut open = r
        .prepare_p2p_stream_open(P2pTarget::Hostname("LOCAL"), 90, 91, Some(9001))
        .unwrap();
    assert_nested_overflow_preserves_plan(&r, sides, &mut open);
    let id = r.try_queue_prepared_p2p(&mut open).unwrap().stream_id;
    r.process_all_queues().unwrap();
    for operation in [
        P2pStreamOperation::Data(b"unchanged"),
        P2pStreamOperation::Close,
        P2pStreamOperation::Reset,
    ] {
        let mut control = r
            .prepare_p2p_stream_control(id, operation, Some(9002))
            .unwrap();
        assert_nested_overflow_preserves_plan(&r, sides, &mut control);
    }
}

#[test]
fn prepared_p2p_direct_router_prepares_and_admits_without_fixture_schema_initialization() {
    // This intentionally bypasses local(). Preparation may initialize schema
    // metadata; protocol, queues and session ownership must remain inert.
    let r = Router::new_with_clock(
        RouterConfig::new([])
            .with_sender("COLD_DIRECT")
            .with_static_address(11),
        Box::new(|| 10000),
    );
    r.clear_queues();
    let protocol = || {
        let state = r.state.lock();
        let services = state.local_services.as_ref().unwrap();
        (
            state.p2p_revision,
            services.next_p2p_stream_id,
            services.p2p_stream_sessions.len(),
            state.transmit_queue.len(),
            state.transmit_queue.bytes_used(),
            state.received_queue.len(),
            state.received_queue.bytes_used(),
        )
    };
    let before = protocol();
    let mut plan = r
        .prepare_p2p_stream_open(P2pTarget::Hostname("COLD_DIRECT"), 90, 91, Some(0))
        .unwrap();
    assert_eq!(protocol(), before);
    assert!(!plan.admitted);
    let frozen = bytes(&plan);
    assert_eq!(
        wire_format::unpack_packet(&frozen[0]).unwrap().timestamp(),
        0
    );
    let receipt = r.try_queue_prepared_p2p(&mut plan).unwrap();
    assert_eq!(receipt.frames_queued, 1);
    assert_eq!(receipt.sequence, 0);
    assert!(plan.admitted);
    assert!(plan.frames.iter().all(Option::is_none));
    let owned = protocol();
    assert_eq!(owned.0, before.0 + 1);
    assert_eq!(owned.1, receipt.stream_id.wrapping_add(1).max(1));
    assert_eq!(owned.2, before.2 + 1);
    assert_eq!(owned.3, before.3);
    assert_eq!(owned.4, before.4);
    assert_eq!(owned.5, before.5 + 1);
    assert!(owned.6 > before.6);
    {
        let state = r.state.lock();
        let session =
            &state.local_services.as_ref().unwrap().p2p_stream_sessions[&receipt.stream_id];
        assert_eq!(session.next_sequence, 1);
        assert_eq!(session.peer_stream_id, 0);
        assert!(!session.connected);
    }
    drop(plan);
    assert_eq!(protocol(), owned);
}
