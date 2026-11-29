//! Subscription reserves, warm observers, side lifecycle and recent-id eviction.

use super::*;

#[test]
fn generic_managed_subscription_reserve_refusal_is_transactional() {
    static REFUSE: AtomicBool = AtomicBool::new(false);
    extern "C" fn probe(additional: usize, largest: usize) -> bool {
        !(REFUSE.load(Ordering::Relaxed)
            && additional == largest
            && largest == std::mem::size_of::<super::super::ManagedVariableSubscription>())
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
            REFUSE.store(false, Ordering::Relaxed);
        }
    }
    let _reset = Reset;
    let mut route = super::super::DiscoverySideState::default();
    crate::memory_admission::set_probe(Some(probe));
    REFUSE.store(true, Ordering::Relaxed);
    assert!(matches!(
        super::super::reserve_managed_subscriptions(&mut route.requested_network_variables, 1),
        Err(crate::TelemetryError::Io("memory pressure"))
    ));
    assert!(route.requested_network_variables.is_empty());
    assert_eq!(route.requested_network_variables.capacity(), 0);
    REFUSE.store(false, Ordering::Relaxed);
    super::super::reserve_managed_subscriptions(&mut route.requested_network_variables, 1).unwrap();
    route
        .requested_network_variables
        .push(super::super::ManagedVariableSubscription {
            last_seen_ms: 400,
            next_refresh_ms: 0,
            request_id: 7,
            value_id: 8,
            upstream: 0,
            ty: schema().0,
            requester: 1,
            writer: 2,
            refresh_pending: true,
        });
    let original = route.clone();
    let pointer = route.requested_network_variables.as_ptr();
    REFUSE.store(true, Ordering::Relaxed);
    assert!(matches!(
        route.try_clone(),
        Err(crate::TelemetryError::Io("memory pressure"))
    ));
    assert_eq!(route, original);
    assert_eq!(route.requested_network_variables.as_ptr(), pointer);
}

#[test]
fn generic_managed_refresh_cycle_is_bounded_and_keeps_warm_observers() {
    let mut f = committed("cycle", &[(0, 1), (1, 2), (2, 3)], false);
    // Warm every cache and finish the original frozen cohort first. A cold
    // cyclic owner-cohort diagnostic is retained externally; it is a distinct
    // existing delivery question, not refresh admission or loop amplification.
    add_warm_link(&mut f, 3, 1);
    f.pump(400, 100);
    let before: Vec<_> = f
        .observer_callbacks
        .iter()
        .map(|n| n.load(Ordering::Relaxed))
        .collect();
    let frames = f.frames.len();
    invalidate_request_and_assert(&mut f);
    assert_eq!(
        f.observer_callbacks
            .iter()
            .map(|n| n.load(Ordering::Relaxed))
            .collect::<Vec<_>>(),
        before
    );
    let transmissions = f.frames[frames..]
        .iter()
        .filter(|(_, _, b)| crate::wire_format::peek_envelope(b).is_ok_and(|e| e.ty == f.ty))
        .count();
    assert!(
        transmissions <= f.routers.len(),
        "one explicit GET may authorize at most one reply hop per visited router, observed {transmissions}"
    );
    assert!(
        f.routers
            .iter()
            .all(|r| !r.has_pending_reliable_tx_type(f.ty))
    );
}

fn add_warm_link(f: &mut Fixture, left: usize, right: usize) {
    let opts = RouterSideOptions::default()
        .with_small_packet_transport(192)
        .with_point_to_point();
    let a: Wire = Arc::default();
    let b: Wire = Arc::default();
    let out = a.clone();
    let ls = f.routers[left].add_side_packed_with_options(
        "warm-loop",
        move |bytes| {
            out.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    let out = b.clone();
    let rs = f.routers[right].add_side_packed_with_options(
        "warm-loop",
        move |bytes| {
            out.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        opts.clone(),
    );
    f.links.push(Link {
        from: left,
        to: right,
        side: rs,
        wire: a,
        blocked: Arc::new(AtomicBool::new(false)),
    });
    f.links.push(Link {
        from: right,
        to: left,
        side: ls,
        wire: b,
        blocked: Arc::new(AtomicBool::new(false)),
    });
    for (src, dst, side) in [(left, right, rs), (right, left, ls)] {
        let address = f.routers[src].current_address();
        let hostname = f.routers[src].sender();
        let ad = sedsnet::discovery::AddressAdvertisement {
            hostname: hostname.to_string(),
            address,
            requested_address: address,
            mode: 2,
            state: 1,
            birth_ms: 1,
            owner_hash: u64::from(address),
            reachable_endpoints: vec![churn_schema().0],
            reachable_network_variables: vec![f.ty],
            reachable_timesync_sources: vec![],
            link_capabilities: opts.link_capabilities(),
        };
        f.routers[dst]
            .rx_from_side(
                &sedsnet::discovery::build_discovery_address(hostname.as_ref(), 399, &ad).unwrap(),
                side,
            )
            .unwrap();
    }
}

#[test]
fn generic_managed_refresh_side_lifecycle_cancels_old_grant() {
    for remove in [false, true] {
        let mut f = committed("side_lifecycle", &[(0, 1), (1, 2)], false);
        let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
        assert!(f.routers[2].invalidate_network_variable_cache(f.ty));
        f.routers[2].get_network_variable(f.ty, None).unwrap();
        f.pump(400, 2);
        assert_eq!(pending_grants(&f), 1);
        let upstream = f
            .links
            .iter()
            .find(|l| l.from == 0 && l.to == 1)
            .unwrap()
            .side;
        if remove {
            f.routers[1].remove_side(upstream).unwrap();
            let replacement = f.routers[1].add_side_packed("replacement", |_| Ok(()));
            assert_eq!(replacement, upstream);
        } else {
            f.routers[1]
                .set_side_ingress_enabled(upstream, false)
                .unwrap();
            f.routers[1]
                .set_side_ingress_enabled(upstream, true)
                .unwrap();
        }
        assert_eq!(pending_grants(&f), 0);
        f.routers[1]
            .rx_packed_from_side(&crate::wire_format::pack_packet(&original), upstream)
            .unwrap();
        assert_eq!(hops(&f, original.packet_id()), 0);
    }
}

#[test]
fn generic_managed_warm_get_renews_without_row_allocation() {
    static REFUSE: AtomicBool = AtomicBool::new(false);
    extern "C" fn probe(additional: usize, largest: usize) -> bool {
        !(REFUSE.load(Ordering::Relaxed)
            && additional == largest
            && largest == std::mem::size_of::<super::super::ManagedVariableSubscription>())
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe(None);
            REFUSE.store(false, Ordering::Relaxed);
        }
    }
    let mut f = committed("warm_renew", &[(0, 1), (1, 2)], false);
    invalidate_request_and_assert(&mut f);
    let down = f
        .links
        .iter()
        .find(|l| l.from == 2 && l.to == 1)
        .unwrap()
        .side;
    let pointer = f.routers[1].state.lock().discovery_routes[&down]
        .requested_network_variables
        .as_ptr();
    let request = sedsnet::discovery::build_managed_variable_request("refresh-node-2", 5399, f.ty)
        .unwrap()
        .with_nonce(144);
    {
        let _reset = Reset;
        crate::memory_admission::set_probe(Some(probe));
        REFUSE.store(true, Ordering::Relaxed);
        f.routers[1].rx_from_side(&request, down).unwrap();
    }
    let state = f.routers[1].state.lock();
    let rows = &state.discovery_routes[&down].requested_network_variables;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows.as_ptr(), pointer);
    assert_eq!(rows[0].request_id, request.packet_id());
    assert!(rows[0].refresh_pending);
}

fn churn(f: &mut Fixture, reliable: bool, count: usize, first: u64) {
    let (ep, best, ordered) = churn_schema();
    let ty = if reliable { ordered } else { best };
    let upstream = f
        .links
        .iter()
        .find(|l| l.from == 0 && l.to == 1)
        .unwrap()
        .side;
    for i in 0..count {
        let packet = crate::packet::Packet::new(
            ty,
            &[ep],
            "unrelated",
            first + i as u64,
            Arc::<[u8]>::from([0]),
        )
        .unwrap()
        .with_nonce((i as u16).wrapping_add(1));
        f.routers[1].rx_from_side(&packet, upstream).unwrap();
        f.routers[1].process_all_queues_with_timeout(0).unwrap();
    }
}

#[test]
fn generic_managed_refresh_consumed_get_survives_recent_id_eviction() {
    let mut f = committed("evicted_get", &[(0, 1), (1, 2)], false);
    invalidate_request_and_assert(&mut f);
    let request = f
        .frames
        .iter()
        .find_map(|(a, b, bytes)| {
            (*a == 2
                && *b == 1
                && crate::wire_format::peek_envelope(bytes)
                    .is_ok_and(|e| e.ty == DataType::ManagedVariableRequest))
            .then(|| bytes.clone())
        })
        .unwrap();
    let request_id = crate::wire_format::packet_id_from_wire(&request).unwrap();
    let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
    let capacity = f.routers[1].state.lock().memory.max_recent_rx_ids;
    churn(&mut f, false, capacity + 16, 10_000);
    assert!(!f.routers[1].state.lock().recent_rx.contains(&request_id));
    let down = f
        .links
        .iter()
        .find(|l| l.from == 2 && l.to == 1)
        .unwrap()
        .side;
    let up = f
        .links
        .iter()
        .find(|l| l.from == 0 && l.to == 1)
        .unwrap()
        .side;
    f.routers[1].rx_packed_from_side(&request, down).unwrap();
    assert_eq!(
        pending_grants(&f),
        0,
        "same consumed request cannot rearm after real recent-ID eviction"
    );
    f.routers[1]
        .rx_packed_from_side(&crate::wire_format::pack_packet(&original), up)
        .unwrap();
    assert_eq!(hops(&f, original.packet_id()), 0);
}

#[test]
fn generic_managed_refresh_stable_value_survives_return_route_eviction() {
    let mut f = committed("quiet", &[(0, 1), (1, 2)], false);
    let original = f.routers[0].cached_managed_variable(f.ty).unwrap();
    let count = crate::config::runtime_reliable_max_return_routes() + 1;
    assert!(count < f.routers[1].state.lock().memory.max_recent_rx_ids);
    churn(&mut f, true, count, 20_000);
    {
        let state = f.routers[1].state.lock();
        assert!(
            !state
                .reliable_return_routes
                .contains_key(&original.packet_id()),
            "real bounded route insertion must evict stable value ACK path"
        );
        assert!(
            state.recent_rx.contains(&original.packet_id()),
            "keep value recent to isolate proxy refresh rather than new original delivery"
        );
        assert!(
            state
                .local_services
                .as_ref()
                .unwrap()
                .managed_variable_latest[&f.ty.as_u32()]
                .upstream
                .is_some()
        );
    }
    invalidate_request_and_assert(&mut f);
    assert_eq!(
        f.routers[2]
            .cached_managed_variable(f.ty)
            .unwrap()
            .timestamp(),
        99
    );
}

#[test]
fn generic_managed_refresh_alternating_old_gets_have_independent_cooldown() {
    let mut f = committed("alternating", &[(0, 1), (1, 2)], false);
    invalidate_request_and_assert(&mut f);
    let request_a = f
        .frames
        .iter()
        .find_map(|(a, b, bytes)| {
            (*a == 2
                && *b == 1
                && crate::wire_format::peek_envelope(bytes)
                    .is_ok_and(|e| e.ty == DataType::ManagedVariableRequest))
            .then(|| bytes.clone())
        })
        .unwrap();
    f.routers[2].invalidate_network_variable_cache(f.ty);
    f.routers[2].get_network_variable(f.ty, None).unwrap();
    f.pump(5400, 100);
    let request_b = f
        .frames
        .iter()
        .rev()
        .find_map(|(a, b, bytes)| {
            (*a == 2
                && *b == 1
                && crate::wire_format::peek_envelope(bytes)
                    .is_ok_and(|e| e.ty == DataType::ManagedVariableRequest))
            .then(|| bytes.clone())
        })
        .unwrap();
    assert_ne!(request_a, request_b);
    let value = f.routers[0].cached_managed_variable(f.ty).unwrap();
    let raw = crate::wire_format::pack_packet(&value);
    let down = f
        .links
        .iter()
        .find(|l| l.from == 2 && l.to == 1)
        .unwrap()
        .side;
    let up = f
        .links
        .iter()
        .find(|l| l.from == 0 && l.to == 1)
        .unwrap()
        .side;
    let count = f.routers[1].state.lock().memory.max_recent_rx_ids + 16;
    let deadline = f.routers[1].state.lock().discovery_routes[&down].requested_network_variables[0]
        .next_refresh_ms;
    assert!(f.clock.load(Ordering::Relaxed) < deadline);
    for (i, request) in [&request_a, &request_b]
        .into_iter()
        .cycle()
        .take(16)
        .enumerate()
    {
        churn(&mut f, false, count, 30_000 + i as u64 * 1000);
        f.routers[1].rx_packed_from_side(request, down).unwrap();
        f.routers[1].rx_packed_from_side(&raw, up).unwrap();
        assert_eq!(hops(&f, value.packet_id()), 0);
    }
    assert_eq!(
        f.routers[1].state.lock().discovery_routes[&down].requested_network_variables[0]
            .next_refresh_ms,
        deadline,
        "lease renewals never slide the independent cooldown"
    );
    // Continuous arrivals did not impose a quiet-gap requirement. At the
    // deadline exactly one different old GET may authorize one observation.
    f.clock.store(deadline, Ordering::Relaxed);
    churn(&mut f, false, count, 60_000);
    f.routers[1].rx_packed_from_side(&request_a, down).unwrap();
    assert_eq!(pending_grants(&f), 1);
    f.routers[1].rx_packed_from_side(&raw, up).unwrap();
    assert_eq!(hops(&f, value.packet_id()), 1);
    assert_eq!(pending_grants(&f), 0);
    let next = f.routers[1].state.lock().discovery_routes[&down].requested_network_variables[0]
        .next_refresh_ms;
    assert_eq!(
        next,
        deadline + crate::config::runtime_reliable_retransmit_ms()
    );
}
