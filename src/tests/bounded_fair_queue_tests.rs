use super::*;
#[test]
fn small_canonical_reports_survive_fast_senders_fixed_ring_bursts() {
    let ep = crate::config::register_endpoint("ROUTER_SMALL_QUEUE_DEST", false).unwrap();
    let ty = crate::config::register_data_type_with_description(
        "ROUTER_SMALL_QUEUE_REPORT",
        "",
        crate::MessageElement::Static(4, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::None,
        0,
    )
    .unwrap();
    for tx in [false, true] {
        for slow_last in [false, true] {
            let node = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
            let make = |sender| {
                RouterItem::Packed(crate::shared_bytes::convert(wire_format::pack_packet(
                    &Packet::new(ty, &[ep], sender, 1, Arc::<[u8]>::from([1; 4])).unwrap(),
                )))
            };
            let rx = |data| RouterRxItem {
                src: None,
                data,
                priority: 0,
            };
            let tx_item = |data| TxQueued {
                disposable: TX_DISPOSABLE,
                item: RouterTxItem::Broadcast(data),
                ignore_local: true,
                priority: 0,
                delivery_state: QueuedDelivery::Untracked,
                accepted_type: 0,
                deferred_since_ms: 0,
                retry_after_ms: 0,
            };
            let mut st = node.state.lock();
            st.memory.max_queue_budget = usize::MAX;
            if tx {
                st.transmit_queue = BoundedDeque::new(8192, 3 * size_of::<TxQueued>(), 1.0);
            } else {
                st.received_queue = BoundedDeque::new(8192, 3 * size_of::<RouterRxItem>(), 1.0);
            }
            let order = if slow_last {
                ["FAST", "FAST", "SLOW"]
            } else {
                ["SLOW", "FAST", "FAST"]
            };
            for sender in order.into_iter().chain(core::iter::repeat_n("FAST", 32)) {
                if tx {
                    st.push_transmit(tx_item(make(sender))).unwrap();
                } else {
                    st.push_received(rx(make(sender))).unwrap();
                }
            }
            let slow = wire_format::source_address_for_sender("SLOW");
            let retained = if tx {
                st.transmit_queue
                    .iter()
                    .any(|item| RouterInner::tx_bulk_owner(item) == Some(slow))
            } else {
                st.received_queue.iter().any(|item| {
                    RouterInner::fair_bulk_owner(&item.data, item.priority) == Some(slow)
                })
            };
            assert!(
                retained,
                "small report was displaced: tx={tx}, slow_last={slow_last}"
            );
        }
    }
}

#[test]
fn slow_stream_survives_same_board_fast_stream_bursts() {
    let ep = crate::config::register_endpoint("ROUTER_STREAM_QUEUE_DEST", false).unwrap();
    let ty = crate::config::register_data_type_with_description(
        "ROUTER_STREAM_QUEUE_FAST",
        "",
        crate::MessageElement::Static(64, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::None,
        0,
    )
    .unwrap();
    let slow_ty = crate::config::register_data_type_with_description(
        "ROUTER_STREAM_QUEUE_SLOW",
        "",
        crate::MessageElement::Static(64, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::None,
        0,
    )
    .unwrap();
    for mode in 0..3 {
        for tx in [false, true] {
            for slow_last in [false, true] {
                let node = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
                let make = |sender| {
                    let packet = Packet::new(
                        if sender == "SLOW" { slow_ty } else { ty },
                        &[ep],
                        "SAME_BOARD",
                        1,
                        Arc::<[u8]>::from([1; 64]),
                    )
                    .unwrap();
                    if mode == 1 {
                        RouterItem::Packet(packet)
                    } else {
                        RouterItem::Packed(crate::shared_bytes::convert(wire_format::pack_packet(
                            &packet,
                        )))
                    }
                };
                let rx = |data| RouterRxItem {
                    src: None,
                    data,
                    priority: 0,
                };
                let tx_item = |data| TxQueued {
                    disposable: TX_DISPOSABLE,
                    item: RouterTxItem::Broadcast(data),
                    ignore_local: true,
                    priority: 0,
                    delivery_state: QueuedDelivery::Untracked,
                    accepted_type: 0,
                    deferred_since_ms: 0,
                    retry_after_ms: 0,
                };
                let mut st = node.state.lock();
                st.memory.max_queue_budget = usize::MAX;
                if mode == 0 {
                    if tx {
                        st.transmit_queue = BoundedDeque::new(8192, 3 * size_of::<TxQueued>(), 1.0);
                    } else {
                        st.received_queue =
                            BoundedDeque::new(8192, 3 * size_of::<RouterRxItem>(), 1.0);
                    }
                } else if mode == 1 {
                    let cost = if tx {
                        tx_item(make("SLOW")).byte_cost() + 2 * tx_item(make("FAST")).byte_cost()
                    } else {
                        rx(make("SLOW")).byte_cost() + 2 * rx(make("FAST")).byte_cost()
                    };
                    if tx {
                        st.transmit_queue = BoundedDeque::new(cost, cost, 2.0);
                    } else {
                        st.received_queue = BoundedDeque::new(cost, cost, 2.0);
                    }
                }
                let order = if slow_last {
                    ["FAST", "FAST", "SLOW"]
                } else {
                    ["SLOW", "FAST", "FAST"]
                };
                for (index, sender) in order
                    .into_iter()
                    .chain(core::iter::repeat_n("FAST", 32))
                    .enumerate()
                {
                    if mode == 2 && index == 3 {
                        st.memory.max_queue_budget = st.shared_queue_bytes_used();
                    }
                    if tx {
                        st.push_transmit(tx_item(make(sender))).unwrap();
                    } else {
                        st.push_received(rx(make(sender))).unwrap();
                    }
                }
                let is_slow = |data: &RouterItem| match data {
                    RouterItem::Packet(p) => p.data_type() == slow_ty,
                    RouterItem::Packed(b) => {
                        wire_format::scheduling_type(b.as_ref()) == Some(slow_ty)
                    }
                };
                let retained = if tx {
                    st.transmit_queue.iter().any(|item| {
                        let data = match &item.item {
                            RouterTxItem::Broadcast(data) | RouterTxItem::ToSide { data, .. } => {
                                data
                            }
                            _ => return false,
                        };
                        is_slow(data)
                    })
                } else {
                    st.received_queue.iter().any(|item| is_slow(&item.data))
                };
                assert!(
                    retained,
                    "slow stream displaced: mode={mode}, tx={tx}, slow_last={slow_last}"
                );
            }
        }
    }
}

#[test]
fn fast_producer_preserves_slow_reports_at_each_queue_boundary() {
    let ep = crate::config::register_endpoint("QUEUE_FAIR_DEST", false).unwrap();
    let ty = crate::config::register_data_type_with_description(
        "QUEUE_FAIR_REPORT",
        "",
        MessageElement::Static(64, crate::MessageDataType::UInt8, crate::MessageClass::Data),
        &[ep],
        crate::ReliableMode::None,
        0,
    )
    .unwrap();
    for mode in 0..3 {
        for tx in [false, true] {
            for slow_last in [false, true] {
                for next_sender in ["FAST", "NEW_SLOW"] {
                    let router = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
                    let make = |sender| {
                        RouterItem::Packet(
                            Packet::new(ty, &[ep], sender, 1, Arc::<[u8]>::from([1; 64])).unwrap(),
                        )
                    };
                    let rx = |data| RouterRxItem {
                        src: None,
                        data,
                        priority: 0,
                    };
                    let tx_item = |data| TxQueued {
                        disposable: TX_DISPOSABLE,
                        item: RouterTxItem::Broadcast(data),
                        ignore_local: true,
                        priority: 0,
                        delivery_state: QueuedDelivery::Untracked,
                        accepted_type: 0,
                        deferred_since_ms: 0,
                        retry_after_ms: 0,
                    };
                    let order = if slow_last {
                        ["FAST", "FAST", "SLOW"]
                    } else {
                        ["SLOW", "FAST", "FAST"]
                    };
                    let mut st = router.state.lock();
                    st.memory.max_queue_budget = usize::MAX;
                    let cost = if tx {
                        order.iter().map(|s| tx_item(make(s)).byte_cost()).sum()
                    } else {
                        order.iter().map(|s| rx(make(s)).byte_cost()).sum()
                    };
                    if mode == 0 {
                        if tx {
                            st.transmit_queue = BoundedDeque::new(cost, cost, 2.0);
                        } else {
                            st.received_queue = BoundedDeque::new(cost, cost, 2.0);
                        }
                    } else if mode == 1 {
                        if tx {
                            st.transmit_queue =
                                BoundedDeque::new(cost * 10, 3 * size_of::<TxQueued>(), 1.0);
                        } else {
                            st.received_queue =
                                BoundedDeque::new(cost * 10, 3 * size_of::<RouterRxItem>(), 1.0);
                        }
                    }
                    for sender in order {
                        if tx {
                            st.push_transmit(tx_item(make(sender))).unwrap();
                        } else {
                            st.push_received(rx(make(sender))).unwrap();
                        }
                    }
                    if mode == 2 {
                        st.memory.max_queue_budget = st.shared_queue_bytes_used();
                    }
                    if tx {
                        st.push_transmit(tx_item(make(next_sender))).unwrap_or_else(|error| panic!("admit error {error:?}: mode={mode} tx={tx} slow_last={slow_last} incoming={next_sender}"));
                    } else {
                        st.push_received(rx(make(next_sender))).unwrap_or_else(|error| panic!("admit error {error:?}: mode={mode} tx={tx} slow_last={slow_last} incoming={next_sender}"));
                    }
                    let slow = wire_format::source_address_for_sender("SLOW");
                    let retained = if tx {
                        st.transmit_queue
                            .iter()
                            .any(|item| RouterInner::tx_bulk_owner(item) == Some(slow))
                    } else {
                        st.received_queue.iter().any(|item| {
                            RouterInner::fair_bulk_owner(&item.data, item.priority) == Some(slow)
                        })
                    };
                    assert!(
                        retained,
                        "slow report evicted: mode={mode} tx={tx} slow_last={slow_last} incoming={next_sender}"
                    );
                }
            }
        }
    }
}
