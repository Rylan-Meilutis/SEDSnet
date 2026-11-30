//! Relay per-side de-duplication.

use super::*;

// -----------------------------------------------------------------------
// Relay dedupe tests
// -----------------------------------------------------------------------

/// For a single relay side, repeatedly injecting the *same* packed
/// frame should fan out exactly once to other sides.
#[test]
fn relay_deduplicates_identical_frames_per_side() {
    crate::tests::ensure_common_test_schema();
    let relay = Relay::new(zero_clock());

    let tx_count_b = Arc::new(AtomicUsize::new(0));
    let tx_count_c = Arc::new(AtomicUsize::new(0));

    let tx_b_c = tx_count_b.clone();
    let tx_b = move |bytes: &[u8]| -> TelemetryResult<()> {
        assert!(!bytes.is_empty());
        if packed_frame_type(bytes) == Some(best_effort_type()) {
            tx_b_c.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    };

    let tx_c_c = tx_count_c.clone();
    let tx_c = move |bytes: &[u8]| -> TelemetryResult<()> {
        assert!(!bytes.is_empty());
        if packed_frame_type(bytes) == Some(best_effort_type()) {
            tx_c_c.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    };

    let id_src = relay.add_side_packed("SRC", |_b| Ok(()));
    let _side_b = relay.add_side_packed("B", tx_b);
    let _side_c = relay.add_side_packed("C", tx_c);
    relay
        .set_source_route_mode(Some(id_src), crate::RouteSelectionMode::Fanout)
        .unwrap();
    advertise_side(&relay, _side_b, "SIDE_B");
    advertise_side(&relay, _side_c, "SIDE_C");
    relay.process_all_queues_with_timeout(0).unwrap();

    let frame = wire_for_value(1);

    for _ in 0..5 {
        relay
            .rx_packed_from_side(id_src, frame.as_ref())
            .expect("rx_packed_from_side failed");
    }

    relay
        .process_all_queues_with_timeout(0)
        .expect("process_all_queues_with_timeout failed");

    let forwarded_b = tx_count_b.load(Ordering::SeqCst);
    let forwarded_c = tx_count_c.load(Ordering::SeqCst);
    assert_eq!(
        forwarded_b + forwarded_c,
        2,
        "deduplicated ingress should emit exactly one application frame per selected side"
    );
    assert_eq!(forwarded_b, 1);
    assert_eq!(forwarded_c, 1);
}

/// Even when time advances, identical frames from the same side should
/// still be deduped (no time-based expiry).
#[test]
fn relay_dedup_persists_across_time_advance() {
    let now_ms = Arc::new(AtomicU64::new(0));
    let clock_now = now_ms.clone();
    let clock: Box<dyn Clock + Send + Sync> = Box::new(move || clock_now.load(Ordering::SeqCst));
    let relay = Relay::new(clock);

    let tx_count = Arc::new(AtomicUsize::new(0));
    let txc = tx_count.clone();

    let id_src = relay.add_side_packed("SRC", |_b| Ok(()));
    let _dst = relay.add_side_packed("DST", move |bytes: &[u8]| -> TelemetryResult<()> {
        assert!(!bytes.is_empty());
        if packed_frame_type(bytes) == Some(best_effort_type()) {
            txc.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    advertise_side(&relay, _dst, "DST_SIDE");
    relay.process_all_queues_with_timeout(0).unwrap();

    let frame = wire_for_value(1);

    relay
        .rx_packed_from_side(id_src, frame.as_ref())
        .expect("first rx_packed_from_side failed");
    relay
        .process_all_queues_with_timeout(0)
        .expect("first drain failed");

    now_ms.store(1_000, Ordering::SeqCst);

    relay
        .rx_packed_from_side(id_src, frame.as_ref())
        .expect("second rx_packed_from_side failed");
    relay
        .process_all_queues_with_timeout(0)
        .expect("second drain failed");

    assert_eq!(
        tx_count.load(Ordering::SeqCst),
        1,
        "identical frame from same side should still be deduped after time advance"
    );
}

/// Two different frames from the same side must both be relayed.
#[test]
fn relay_does_not_dedupe_different_frames_from_same_side() {
    let relay = Relay::new(zero_clock());

    let tx_count = Arc::new(AtomicUsize::new(0));
    let txc = tx_count.clone();

    let id_src = relay.add_side_packed("SRC", |_b| Ok(()));
    let _dst = relay.add_side_packed("DST", move |bytes: &[u8]| -> TelemetryResult<()> {
        assert!(!bytes.is_empty());
        if packed_frame_type(bytes) == Some(best_effort_type()) {
            txc.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    advertise_side(&relay, _dst, "DST_SIDE");
    relay.process_all_queues_with_timeout(0).unwrap();

    let frame_a = wire_for_value(1);
    let frame_b = wire_for_value(2);

    relay
        .rx_packed_from_side(id_src, frame_a.as_ref())
        .expect("rx_packed_from_side A failed");
    relay
        .rx_packed_from_side(id_src, frame_b.as_ref())
        .expect("rx_packed_from_side B failed");

    relay
        .process_all_queues_with_timeout(0)
        .expect("drain failed");

    assert_eq!(
        tx_count.load(Ordering::SeqCst),
        2,
        "relay must not dedupe different frames from the same side"
    );
}
