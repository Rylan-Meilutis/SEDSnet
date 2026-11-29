use super::*;
#[test]
fn queued_publication_defers_discovery_to_worker_maintenance() {
    crate::tests::ensure_common_test_schema();
    let ty = DataType::named("GPS_DATA");
    for variant in 0..4 {
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let output = sent.clone();
        let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
        router.add_side_packed("wire", move |bytes| {
            output
                .lock()
                .unwrap()
                .push(wire_format::unpack_packet(bytes)?.data_type());
            Ok(())
        });
        router.clear_queues();
        let packet =
            Packet::from_f32_slice(ty, &[1.0, 2.0, 3.0], message_meta(ty).endpoints_ref(), 42)
                .unwrap();
        match variant {
            0 => router.tx_queue(packet).unwrap(),
            1 => router
                .tx_packed_queue(wire_format::pack_packet(&packet))
                .unwrap(),
            2 => router.log_queue(ty, &[1.0f32, 2.0, 3.0]).unwrap(),
            _ => router.log_queue_ts(ty, 42, &[1.0f32, 2.0, 3.0]).unwrap(),
        }
        assert!(
            sent.lock().unwrap().is_empty(),
            "producer invoked a transport"
        );
        assert_eq!(
            router.state.lock().transmit_queue.len(),
            1,
            "queued API performed discovery on the producer stack (variant {variant})"
        );
        router.periodic(0).unwrap();
        let sent = sent.lock().unwrap();
        assert!(sent.contains(&ty));
        assert!(
            sent.iter().copied().any(discovery::is_discovery_type),
            "worker maintenance must still announce the board"
        );
    }
}
