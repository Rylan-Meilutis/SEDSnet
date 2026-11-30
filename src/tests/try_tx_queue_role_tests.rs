use super::*;

#[test]
fn relay_role_refuses_application_origin_before_core_admission() {
    let endpoint = crate::config::register_endpoint("TRY_TX_ROLE", false).unwrap();
    let ty = crate::config::register_data_type(
        "TRY_TX_ROLE",
        crate::MessageElement::Static(1, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[endpoint],
        crate::ReliableMode::Unordered,
        128,
    )
    .unwrap();
    let packet = Packet::new(ty, &[endpoint], "producer", 10, Arc::from([1])).unwrap();
    let relay = Router::new(RouterConfig::relay());
    let held = relay.state.lock();
    assert!(matches!(
        relay.try_tx_queue(packet.clone()),
        Err(TelemetryError::PermissionDenied)
    ));
    assert!(matches!(
        relay.tx_queue(packet),
        Err(TelemetryError::PermissionDenied)
    ));
    drop(held);
    assert!(!relay.has_queued_work());
}
