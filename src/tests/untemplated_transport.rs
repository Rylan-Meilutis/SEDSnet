use super::*;

// This fixture is included by both Router and the legacy Relay facade. Exercise
// each public receive API with the same owned, original announcement.
trait UntemplatedPhysicalReceive {
    fn receive_physical_announcement(
        &self,
        announcement: Packet,
        side: crate::router::RouterSideId,
    ) -> TelemetryResult<()>;
}
impl UntemplatedPhysicalReceive for crate::router::Router {
    fn receive_physical_announcement(
        &self,
        announcement: Packet,
        side: crate::router::RouterSideId,
    ) -> TelemetryResult<()> {
        self.rx_from_side(&announcement, side)
    }
}
impl UntemplatedPhysicalReceive for crate::relay::Relay {
    fn receive_physical_announcement(
        &self,
        announcement: Packet,
        side: crate::relay::RelaySideId,
    ) -> TelemetryResult<()> {
        self.rx_from_side(side, announcement)?;
        self.process_rx_queue()
    }
}

fn canonical_frame() -> crate::SharedBytes {
    // Use a dedicated best-effort type: the compiled qualification schema
    // configures GPS_DATA as reliable, unlike the fallback unit-test schema.
    let ep = crate::config::register_endpoint_with_description("UNTEMPLATED_TEST_DEST", "", false)
        .unwrap();
    let ty = crate::config::register_data_type_with_description(
        "UNTEMPLATED_TEST_DATA",
        "",
        crate::MessageElement::Static(
            3,
            crate::MessageDataType::Float32,
            crate::MessageClass::Data,
        ),
        &[ep],
        crate::ReliableMode::None,
        0,
    )
    .unwrap();
    let packet = Packet::new(ty, &[ep], "FRAME_SOURCE", 100, Arc::<[u8]>::from([0u8; 12])).unwrap();
    crate::shared_bytes::convert(wire_format::pack_packet(&packet))
}

#[test]
fn discovery_announcement_survives_receiver_restart_without_template_history() {
    let sender = untemplated_test_node();
    let opts = untemplated_test_options();
    let side = sender.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
    for timestamp in 100..104 {
        let packet =
            crate::discovery::build_discovery_announce("DISCOVERY_SOURCE", timestamp, &[]).unwrap();
        let raw: crate::SharedBytes =
            crate::shared_bytes::convert(wire_format::pack_packet(&packet));
        let mut frames = sender
            .encode_side_transport_frames(side, opts.clone(), raw.clone())
            .unwrap();
        assert_eq!(frames.len(), 1);
        // A restarted peer has no dictionary, even though the sender's link
        // and discovery history survived. Its first announcement must work.
        let receiver = untemplated_test_node();
        let rx_side = receiver.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
        let encoded = frames.next().unwrap();
        let decoded = receiver
            .decode_side_transport_frame(rx_side, encoded.as_ref())
            .unwrap()
            .expect("a cold peer must receive discovery without a template refresh");
        assert_eq!(decoded.as_ref(), raw.as_ref());
    }
}

#[test]
fn zero_dictionary_keeps_canonical_bytes_and_rejects_bad_crc() {
    let node = untemplated_test_node();
    let mut opts = untemplated_test_options();
    opts.max_side_transport_templates = 0;
    let side = node.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
    let raw = canonical_frame();
    assert!(raw.len() <= opts.max_frame_bytes);
    for _ in 0..64 {
        let mut frames = node
            .encode_side_transport_frames(side, opts.clone(), raw.clone())
            .unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames.next().unwrap().as_ref(), raw.as_ref());
        assert_eq!(
            node.state.lock().side_transport[&side].tx_template_count(),
            0
        );
    }
    // Egress encodes only admitted frames; a bad CRC is refused where it
    // would enter the router.
    let mut bad = raw.as_ref().to_vec();
    bad[3] ^= 1;
    assert!(matches!(
        node.decode_side_transport_frame(side, &bad),
        Err(TelemetryError::Unpack("crc32 mismatch"))
    ));
}

#[test]
fn shared_bus_switches_to_canonical_frames_without_forgetting_rx_dictionary() {
    let node = untemplated_test_node();
    let opts = untemplated_test_options();
    let side = node.add_side_packed_with_options("wire", |_| Ok(()), opts.clone());
    let raw = canonical_frame();
    // Establish the point-to-point dictionary before a second producer joins.
    node.encode_side_transport_frames(side, opts.clone(), raw.clone())
        .unwrap();
    {
        let mut st = node.state.lock();
        assert_eq!(st.side_transport[&side].tx_template_count(), 1);
        let template = extract_side_header_template(raw.as_ref()).unwrap().template;
        st.side_transport
            .get_mut(&side)
            .unwrap()
            .insert_rx_template(123, template, 8);
    }
    // A shared physical bus requires actual hop-local advertisements. Logical
    // Address17 publishers alone must not change point-to-point framing.
    for peer in ["PEER_A", "PEER_B"] {
        let announcement = crate::discovery::build_discovery_announce(peer, 0, &[]).unwrap();
        node.receive_physical_announcement(announcement, side)
            .unwrap();
    }
    for _ in 0..64 {
        let mut frames = node
            .encode_side_transport_frames(side, opts.clone(), raw.clone())
            .unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames.next().unwrap().as_ref(), raw.as_ref());
    }
    let st = node.state.lock();
    assert_eq!(st.side_transport[&side].tx_template_count(), 0);
    assert_eq!(st.side_transport[&side].rx_template_count(), 1);
    assert!(
        st.side_transport[&side]
            .rx_templates_by_id
            .contains_key(&123)
    );
}
