//! Time sync exchange wire words, packet builders/decoders and sample math.

use super::*;

// ---------------------------------------------------------------------------
// Time sync exchange (SEDSnet 5 wire format; 4.x nodes do not interoperate).
//
// Request  [seq, t1]: seq bits 0..29 are the counter, bit 29 flags a UTC
//          report in t1, bits 32..64 the target tag. Otherwise t1 is the
//          requester's monotonic millisecond cookie; the precise transmit
//          instant is kept locally.
// Response [seq, t1, t2, t3] (NTP interleaved mode):
//          t2 = bits 0..56 responder network time in microseconds when the
//               request was received; bit 63 = responder synced; bits 56..63
//               = responder error bound code (timesync_discipline).
//          t3 = bits 0..56 network microseconds at which the responder's
//               PREVIOUS response to this requester actually left; bits
//               56..64 = low byte of that previous request's counter. 0 when
//               no earlier response is known.
// Responder queueing becomes turnaround, not path delay. No frame grew.
// ---------------------------------------------------------------------------

/// Request seq flag: the t1 word carries an absolute-time (UTC) report.
pub const TIMESYNC_UTC_REPORT: u64 = 1 << 29;
/// Request counter bits of the seq word.
pub const TIMESYNC_SEQ_COUNTER_MASK: u64 = (1 << 29) - 1;
const UTC_REPORT_OFFSET_BITS: u32 = 41;

/// Packs a UTC report into a request's t1 word: bits 0..41 signed offset in
/// microseconds (reference UTC minus the requester's network time, +-12 days),
/// bits 41..48 error code, bits 48..64 a cookie that keeps the word unique.
/// Returns `None` when the offset does not fit (the report is then not sent;
/// it is never wrapped).
pub fn encode_utc_report_word(offset_us: i64, error_code: u8, cookie: u16) -> Option<u64> {
    let limit = 1i64 << (UTC_REPORT_OFFSET_BITS - 1);
    if offset_us <= -limit || offset_us >= limit {
        return None;
    }
    let offset = (offset_us as u64) & ((1 << UTC_REPORT_OFFSET_BITS) - 1);
    Some(
        offset
            | (u64::from(error_code & 0x7F) << UTC_REPORT_OFFSET_BITS)
            | (u64::from(cookie) << 48),
    )
}

/// Unpacks [`encode_utc_report_word`]: (offset microseconds, error code).
pub fn decode_utc_report_word(word: u64) -> (i64, u8) {
    let raw = word & ((1 << UTC_REPORT_OFFSET_BITS) - 1);
    let shift = 64 - UTC_REPORT_OFFSET_BITS;
    (
        ((raw << shift) as i64) >> shift,
        ((word >> UTC_REPORT_OFFSET_BITS) & 0x7F) as u8,
    )
}

/// An absolute-time report a follower sent with its request: the follower's
/// own UTC reference (e.g. GPS) minus network time, as the follower measured
/// it. Followers are synced to this node, so it measures this node's
/// network-time error against that reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcReferenceReport {
    /// [`timesync_sender_tag`] of the reporting follower.
    pub sender_tag: u32,
    /// Reference UTC minus network time, ns.
    pub offset_ns: i64,
    /// Error bound of the report (reference error plus the follower's sync error), ns.
    pub error_ns: u64,
    /// Local monotonic receive instant, ns.
    pub received_mono_ns: u64,
}
const V2_TIME_MASK: u64 = (1 << 56) - 1;

/// Packs a v2 response t2 word.
pub fn encode_v2_receive_word(t2_unix_us: u64, synced: bool, error_code: u8) -> u64 {
    (t2_unix_us & V2_TIME_MASK)
        | (u64::from(error_code & 0x7F) << 56)
        | if synced { 1 << 63 } else { 0 }
}

/// Unpacks a v2 response t2 word: (unix microseconds, synced, error code).
pub fn decode_v2_receive_word(word: u64) -> (u64, bool, u8) {
    (
        word & V2_TIME_MASK,
        word >> 63 == 1,
        ((word >> 56) & 0x7F) as u8,
    )
}

/// Packs a v2 response t3 word for the previous exchange.
pub fn encode_v2_transmit_word(prev_counter: u64, t3_unix_us: u64) -> u64 {
    (t3_unix_us & V2_TIME_MASK) | ((prev_counter & 0xFF) << 56)
}

/// Unpacks a v2 response t3 word: (previous counter low byte, unix microseconds).
/// `None` when the responder had no earlier transmit stamp.
pub fn decode_v2_transmit_word(word: u64) -> Option<(u8, u64)> {
    (word != 0).then_some(((word >> 56) as u8, word & V2_TIME_MASK))
}

/// Computes clock offset and round-trip delay from the standard four timestamps.
pub fn compute_offset_delay(t1_ms: u64, t2_ms: u64, t3_ms: u64, t4_ms: u64) -> TimeSyncSample {
    let t1 = t1_ms as i128;
    let t2 = t2_ms as i128;
    let t3 = t3_ms as i128;
    let t4 = t4_ms as i128;

    let offset = ((t2 - t1) + (t3 - t4)) / 2;
    let delay = (t4 - t1) - (t3 - t2);
    let delay_ms = if delay < 0 { 0 } else { delay as u64 };

    TimeSyncSample {
        offset_ms: offset as i64,
        delay_ms,
    }
}

/// Estimates current network time and one-way delay from a request/response exchange.
pub fn compute_network_time_sample(
    t1_monotonic_ms: u64,
    t2_network_ms: u64,
    t3_network_ms: u64,
    t4_monotonic_ms: u64,
) -> (u64, u64) {
    let round_trip = t4_monotonic_ms.saturating_sub(t1_monotonic_ms);
    let server_processing = t3_network_ms.saturating_sub(t2_network_ms);
    let one_way_delay = round_trip.saturating_sub(server_processing) / 2;
    let estimated_network_ms = t3_network_ms.saturating_add(one_way_delay);
    (estimated_network_ms, one_way_delay)
}

/// Builds a time sync announce packet using the schema-configured sender metadata.
pub fn build_timesync_announce(priority: u64, time_ms: u64) -> TelemetryResult<Packet> {
    let meta = message_meta(DataType::TimeSyncAnnounce);
    Packet::from_u64_slice(
        DataType::TimeSyncAnnounce,
        &[priority, time_ms],
        meta.endpoints_ref(),
        time_ms,
    )
}

/// Builds a time sync announce packet with an explicit sender identifier.
pub fn build_timesync_announce_with_sender(
    sender: &'static str,
    priority: u64,
    time_ms: u64,
) -> TelemetryResult<Packet> {
    let payload = encode_slice_le(&[priority, time_ms]);
    Packet::new(
        DataType::TimeSyncAnnounce,
        &[DataEndpoint::TimeSync],
        sender,
        time_ms,
        payload,
    )
}

/// Queues a time sync announce message through the router telemetry path.
pub fn send_timesync_announce(router: &Router, priority: u64, time_ms: u64) -> TelemetryResult<()> {
    router.log_ts(DataType::TimeSyncAnnounce, time_ms, &[priority, time_ms])
}

/// Builds a time sync request packet.
pub fn build_timesync_request(seq: u64, t1_ms: u64) -> TelemetryResult<Packet> {
    let meta = message_meta(DataType::TimeSyncRequest);
    Packet::from_u64_slice(
        DataType::TimeSyncRequest,
        &[seq, t1_ms],
        meta.endpoints_ref(),
        t1_ms,
    )
}

/// Queues a time sync request message through the router telemetry path.
pub fn send_timesync_request(router: &Router, seq: u64, t1_ms: u64) -> TelemetryResult<()> {
    router.log_ts(DataType::TimeSyncRequest, t1_ms, &[seq, t1_ms])
}

/// Builds a time sync response packet.
pub fn build_timesync_response(
    seq: u64,
    t1_ms: u64,
    t2_ms: u64,
    t3_ms: u64,
) -> TelemetryResult<Packet> {
    let meta = message_meta(DataType::TimeSyncResponse);
    Packet::from_u64_slice(
        DataType::TimeSyncResponse,
        &[seq, t1_ms, t2_ms, t3_ms],
        meta.endpoints_ref(),
        t3_ms,
    )
}

/// Queues a time sync response message through the router telemetry path.
pub fn send_timesync_response(
    router: &Router,
    seq: u64,
    t1_ms: u64,
    t2_ms: u64,
    t3_ms: u64,
) -> TelemetryResult<()> {
    router.log_ts(
        DataType::TimeSyncResponse,
        t3_ms,
        &[seq, t1_ms, t2_ms, t3_ms],
    )
}

fn decode_u64_payload(
    pkt: &Packet,
    expected_ty: DataType,
    expected_words: usize,
) -> TelemetryResult<Vec<u64>> {
    if pkt.data_type() != expected_ty {
        return Err(TelemetryError::InvalidType);
    }

    let vals = pkt.data_as_u64()?;
    if vals.len() != expected_words {
        return Err(TelemetryError::SizeMismatch {
            expected: expected_words * size_of::<u64>(),
            got: vals.len() * size_of::<u64>(),
        });
    }

    Ok(vals)
}

/// Decodes a time sync announce packet into strongly typed fields.
pub fn decode_timesync_announce(pkt: &Packet) -> TelemetryResult<TimeSyncAnnounceFields> {
    let vals = decode_u64_payload(pkt, DataType::TimeSyncAnnounce, TIMESYNC_ANNOUNCE_WORDS)?;
    Ok(TimeSyncAnnounceFields {
        priority: vals[0],
        time_ms: vals[1],
    })
}

/// Decodes a time sync request packet into strongly typed fields.
pub fn decode_timesync_request(pkt: &Packet) -> TelemetryResult<TimeSyncRequestFields> {
    let vals = decode_u64_payload(pkt, DataType::TimeSyncRequest, TIMESYNC_REQUEST_WORDS)?;
    Ok(TimeSyncRequestFields {
        seq: vals[0],
        t1_ms: vals[1],
    })
}

/// Decodes a time sync response packet into strongly typed fields.
pub fn decode_timesync_response(pkt: &Packet) -> TelemetryResult<TimeSyncResponseFields> {
    let vals = decode_u64_payload(pkt, DataType::TimeSyncResponse, TIMESYNC_RESPONSE_WORDS)?;
    Ok(TimeSyncResponseFields {
        seq: vals[0],
        t1_ms: vals[1],
        t2_ms: vals[2],
        t3_ms: vals[3],
    })
}
