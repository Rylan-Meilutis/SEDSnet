//! Router packed-frame de-duplication.

use super::*;

// -----------------------------------------------------------------------
// Router dedupe tests
// -----------------------------------------------------------------------

/// Repeatedly calling `rx_packed` with the *same* wire frame must only
/// deliver it once to local handlers.
#[test]
fn router_rx_packed_deduplicates_identical_frames() {
    crate::tests::ensure_common_test_schema();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();

    let handler = EndpointHandler::new_packet_handler(
        DataEndpoint::named("SD_CARD"),
        move |_pkt: &Packet| {
            hits_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    );

    // Router with no TX; only RX + local fan-out.
    let r = Router::new_with_clock(RouterConfig::new(vec![handler]), zero_clock());

    // Build a single wire frame we will reuse.
    let pkt = Packet::from_f32_slice(
        best_effort_type(),
        &[1.0_f32, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD")],
        0,
    )
    .unwrap();
    let wire = wire_format::pack_packet(&pkt);

    // Feed the identical frame many times.
    for _ in 0..5 {
        r.rx_packed(&wire).unwrap();
    }

    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "rx_packed should deliver identical frames only once"
    );
}

/// Even if time advances between deliveries, the same frame must still be
/// deduped (i.e. dedupe is not time-window based).
#[test]
fn router_rx_packed_dedup_persists_across_time_advance() {
    crate::tests::ensure_common_test_schema();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();

    let handler = EndpointHandler::new_packet_handler(
        DataEndpoint::named("SD_CARD"),
        move |_pkt: &Packet| {
            hits_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    );

    // Step clock that advances every time we look at it.
    let clock = StepClock::new_box(0, 1);
    let r = Router::new_with_clock(RouterConfig::new(vec![handler]), clock);

    let pkt = Packet::from_f32_slice(
        best_effort_type(),
        &[1.0_f32, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD")],
        0,
    )
    .unwrap();
    let wire = wire_format::pack_packet(&pkt);

    // First time → delivered.
    r.rx_packed(&wire).unwrap();
    // Time advances inside router via Clock, but dedupe should still drop it.
    r.rx_packed(&wire).unwrap();

    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "dedupe should persist even as clock advances"
    );
}

/// Two *different* frames must both be delivered, never deduped against
/// each other.
#[test]
fn router_rx_packed_does_not_dedupe_different_frames() {
    crate::tests::ensure_common_test_schema();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();

    let handler = EndpointHandler::new_packet_handler(
        DataEndpoint::named("SD_CARD"),
        move |_pkt: &Packet| {
            hits_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    );

    let r = Router::new_with_clock(RouterConfig::new(vec![handler]), zero_clock());

    // Frame A
    let pkt_a = Packet::from_f32_slice(
        best_effort_type(),
        &[1.0_f32, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD")],
        0,
    )
    .unwrap();
    let wire_a = wire_format::pack_packet(&pkt_a);

    // Frame B (different payload)
    let pkt_b = Packet::from_f32_slice(
        best_effort_type(),
        &[4.0_f32, 5.0, 6.0],
        &[DataEndpoint::named("SD_CARD")],
        0,
    )
    .unwrap();
    let wire_b = wire_format::pack_packet(&pkt_b);

    r.rx_packed(&wire_a).unwrap();
    r.rx_packed(&wire_b).unwrap();

    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "different frames must never be deduplicated"
    );
}

#[test]
fn router_rx_packed_does_not_dedupe_same_payload_same_ms_when_nonce_differs() {
    crate::tests::ensure_common_test_schema();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();

    let handler = EndpointHandler::new_packet_handler(
        DataEndpoint::named("SD_CARD"),
        move |_pkt: &Packet| {
            hits_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    );

    let r = Router::new_with_clock(RouterConfig::new(vec![handler]), zero_clock());

    let pkt_a = Packet::from_f32_slice(
        best_effort_type(),
        &[1.0_f32, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD")],
        0,
    )
    .unwrap();
    let pkt_b = Packet::from_f32_slice(
        best_effort_type(),
        &[1.0_f32, 2.0, 3.0],
        &[DataEndpoint::named("SD_CARD")],
        0,
    )
    .unwrap();

    let wire_a = wire_format::pack_packet(&pkt_a);
    let wire_b = wire_format::pack_packet(&pkt_b);

    r.rx_packed(&wire_a).unwrap();
    r.rx_packed(&wire_b).unwrap();

    assert_ne!(pkt_a.nonce(), pkt_b.nonce());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}
