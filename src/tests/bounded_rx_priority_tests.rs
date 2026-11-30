use super::*;
#[test]
fn retained_slow_report_cannot_starve_behind_continuous_fast_data() {
    let ep = crate::config::register_endpoint("RouterRxItem_FAIR_EP_RouterInner", false).unwrap();
    let ty = crate::config::register_data_type_with_description(
        "RouterRxItem_FAIR_DATA_RouterInner",
        "",
        crate::MessageElement::Static(
            1,
            crate::MessageDataType::Float32,
            crate::MessageClass::Data,
        ),
        &[ep],
        crate::ReliableMode::None,
        0,
    )
    .unwrap();
    let node = Router::new_with_clock(RouterConfig::default(), Box::new(|| 0));
    let mut st = node.state.lock();
    st.memory.max_queue_budget = 65536;
    st.received_queue = BoundedDeque::new(32768, 16 * size_of::<RouterRxItem>(), 1.0);
    let make = |sender: &str, stamp, priority| {
        let packet = Packet::new(ty, &[ep], sender, stamp, Arc::<[u8]>::from([0; 4])).unwrap();
        RouterRxItem {
            src: None,
            data: RouterItem::Packet(packet),
            priority,
        }
    };
    st.push_received(make("VALVE", 0, 0)).unwrap();
    let mut delivered = false;
    for tick in 1..=32u64 {
        for index in 0..3 {
            st.push_received(make("DAQ", tick * 3 + index, 16)).unwrap();
        }
        let item = st.pop_received_fair().unwrap();
        let sender = match &item.data {
            RouterItem::Packet(packet) => packet.sender(),
            _ => panic!("expected packet"),
        };
        if sender == "VALVE" {
            delivered = true;
            assert!(tick <= u64::from(MAX_PRIORITY_BURST) + 1);
            break;
        }
    }
    assert!(
        delivered,
        "retention alone does not deliver low-rate reports under a continuous higher-priority source"
    );
    st.received_queue.clear();
    st.rx_priority_burst = MAX_PRIORITY_BURST;
    st.push_received(make("VALVE", 100, 0)).unwrap();
    st.push_received(make("VALVE", 101, 0)).unwrap();
    st.push_received(make("DAQ", 102, 16)).unwrap();
    st.push_received(make("COMMAND", 103, 254)).unwrap();
    assert_eq!(
        st.pop_received_fair().unwrap().priority,
        254,
        "a fairness turn must never delay protected control"
    );
    let mut first_slow = None;
    for tick in 0..=MAX_PRIORITY_BURST {
        st.push_received(make("DAQ", 200 + u64::from(tick), 16))
            .unwrap();
        let item = st.pop_received_fair().unwrap();
        if let RouterItem::Packet(packet) = &item.data
            && packet.sender() == "VALVE"
        {
            first_slow = Some(packet.timestamp());
            break;
        }
    }
    assert_eq!(
        first_slow,
        Some(100),
        "fairness preserves same-priority FIFO order"
    );
    st.rx_priority_burst = MAX_PRIORITY_BURST;
    drop(st);
    node.clear_rx_queue();
    assert_eq!(node.state.lock().rx_priority_burst, 0);
}
