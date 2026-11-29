use super::*;
use crate::router::{NetworkVariablePermissions, Router, RouterConfig, RouterSideOptions};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

fn control() -> Packet {
    let ep = crate::config::register_endpoint("FROZEN_RELAY_CONTROL", false).unwrap();
    let ty = crate::config::register_data_type_with_description(
        "FROZEN_RELAY_CONTROL",
        "",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::None,
        16,
    )
    .unwrap();
    Packet::new_with_wire_contract(
        ty,
        &[ep],
        "GS",
        1,
        7,
        Arc::<[u8]>::from([1]),
        None,
        Arc::from([Router::sender_hash("FC")]),
    )
    .unwrap()
}

#[test]
fn foreign_frozen_control_retains_priority_and_full_reserved_admission() {
    let packet = control();
    let bytes = wire_format::pack_packet(&packet);
    let relay = Relay::new(Box::new(|| 0u64));
    let side = relay.add_side_packed("radio", |_| Ok(()));
    relay.rx_packed_from_side(side, &bytes).unwrap();
    relay.clear_queues();
    let foreign = Router::new(RouterConfig::new([]).with_sender("FOREIGN"));
    let foreign_side = foreign.add_side_packed("radio", |_| Ok(()));
    foreign
        .rx_packed_queue_from_side(&bytes, foreign_side)
        .unwrap();
    foreign.clear_queues();
    assert_eq!(
        Router::router_item_priority(&RouterItem::Packet(packet)).unwrap(),
        254
    );
    assert_eq!(
        Router::router_item_priority(&RouterItem::Packed(crate::shared_bytes::convert(
            bytes.clone()
        )))
        .unwrap(),
        254
    );
    extern "C" fn protected_only(additional: usize, largest: usize, kind: u32) -> bool {
        kind == crate::memory_admission::WORK_SMALL_PROTECTED
            && (2048..=2432).contains(&additional)
            && largest <= 160
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::memory_admission::set_probe_v2(None);
        }
    }
    let _reset = Reset;
    crate::memory_admission::set_probe_v2(Some(protected_only));
    assert_eq!(wire_format::unpack_packet(&bytes).unwrap().payload(), &[1]);
    relay.rx_packed_from_side(side, &bytes).unwrap();
    foreign
        .rx_packed_queue_from_side(&bytes, foreign_side)
        .unwrap();
    let mut corrupt = bytes.to_vec();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(relay.rx_packed_from_side(side, &corrupt).is_err());
}

#[test]
fn best_effort_schema_frozen_contract_retries_through_standalone_relay() {
    let packet = control();
    let bytes = wire_format::pack_packet(&packet);
    let now = Arc::new(AtomicU64::new(0));
    let clock = now.clone();
    let relay = Relay::new(Box::new(move || clock.load(Ordering::Relaxed)));
    let upstream = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let output = upstream.clone();
    let radio = relay.add_side_packed_with_options(
        "radio",
        move |bytes| {
            output.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RelaySideOptions {
            header_template_enabled: false,
            reliable_enabled: false,
            ..Default::default()
        },
    );
    let downstream = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let output = downstream.clone();
    let can = relay.add_side_packed_with_options(
        "CAN",
        move |bytes| {
            output.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RelaySideOptions {
            header_template_enabled: false,
            reliable_enabled: false,
            ..Default::default()
        },
    );
    relay.set_route(Some(radio), can, true).unwrap();
    relay.set_route(Some(can), radio, true).unwrap();
    let child = Router::new(RouterConfig::new([]).with_sender("FC"));
    child
        .enable_network_variable(packet.data_type(), NetworkVariablePermissions::READ_ONLY)
        .unwrap();
    let effects = Arc::new(AtomicUsize::new(0));
    let count = effects.clone();
    child
        .on_network_variable_update(packet.data_type(), move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
        .unwrap();
    let receipts = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let output = receipts.clone();
    let child_side = child.add_side_packed_with_options(
        "CAN",
        move |bytes| {
            output.lock().unwrap().push(bytes.to_vec());
            Ok(())
        },
        RouterSideOptions {
            header_template_enabled: false,
            reliable_enabled: false,
            ..Default::default()
        },
    );
    relay.clear_queues();
    child.clear_queues();
    for attempt in 0..3 {
        now.store(
            u64::from(crate::config::runtime_tuning_config().reliable_retransmit_ms) * attempt,
            Ordering::Relaxed,
        );
        relay.rx_packed_from_side(radio, &bytes).unwrap();
        relay.drain_queues_with_timeout(0).unwrap();
        let frames = core::mem::take(&mut *downstream.lock().unwrap());
        let values: Vec<_> = frames
            .into_iter()
            .filter(|bytes| wire_format::peek_envelope(bytes).unwrap().ty == packet.data_type())
            .collect();
        assert!(
            !values.is_empty(),
            "frozen Off-schema retry was swallowed by relay dedupe"
        );
        if attempt == 0 {
            continue;
        } // The first data transmission is lost.
        for bytes in values {
            child.rx_packed_queue_from_side(&bytes, child_side).unwrap();
        }
        child.drain_queues_with_timeout(0).unwrap();
        for bytes in core::mem::take(&mut *receipts.lock().unwrap()) {
            relay.rx_packed_from_side(can, &bytes).unwrap();
        }
        relay.drain_queues_with_timeout(0).unwrap();
        assert_eq!(
            effects.load(Ordering::Relaxed),
            1,
            "receipt retry repeated application effect"
        );
        assert!(
            core::mem::take(&mut *upstream.lock().unwrap())
                .iter()
                .any(|bytes| {
                    let ack = wire_format::unpack_packet(bytes).unwrap();
                    ack.data_type() == crate::DataType::ReliableAck
                        && ack.payload() == packet.packet_id().to_le_bytes()
                }),
            "the endpoint receipt did not return through the relay"
        );
    }
}
