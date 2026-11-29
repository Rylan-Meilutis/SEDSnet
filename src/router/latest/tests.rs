use super::*;
fn schema(name: &str, reliable: crate::ReliableMode, priority: u8) -> (DataType, DataEndpoint) {
    let ep = crate::config::register_endpoint(name, false).unwrap();
    let ty = crate::config::register_data_type(
        name,
        MessageElement::Dynamic(crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        reliable,
        priority,
    )
    .unwrap();
    (ty, ep)
}
fn packet(ty: DataType, ep: &[DataEndpoint], sender: &str, tick: u64, n: usize) -> RouterItem {
    RouterItem::Packet(Packet::new(ty, ep, sender, tick, Arc::from(vec![tick as u8; n])).unwrap())
}
fn queued(side: usize, data: RouterItem) -> TxQueued {
    TxQueued {
        disposable: TX_DISPOSABLE | TX_LATEST_PENDING,
        item: RouterTxItem::ToSide {
            src: None,
            dst: side,
            data,
        },
        ignore_local: true,
        priority: 0,
        delivery_state: QueuedDelivery::Untracked,
        accepted_type: 0,
        deferred_since_ms: 0,
        retry_after_ms: 0,
    }
}
fn setup() -> (Router, usize) {
    let router = Router::new_with_clock(RouterConfig::new([]).with_sender("GS"), Box::new(|| 0));
    let side = router.add_side_packed("radio", |_| Ok(()));
    router.clear_tx_queue();
    (router, side)
}
fn ticks(st: &RouterInner) -> Vec<u64> {
    st.transmit_queue
        .iter()
        .map(|q| {
            let RouterTxItem::ToSide { data, .. } = &q.item else {
                panic!("side owner")
            };
            with_view(data, |v| v.timestamp()).unwrap()
        })
        .collect()
}

mod canonical_catalog;
mod cursor_and_control;
mod eviction_policy;
mod fragmented_reports;
mod report_pressure;
mod turn_credit;
