//! Endpoint bitmap helpers and frame header parsing.

use super::*;

// ===========================================================================
// Endpoint helpers
// ===========================================================================

pub(crate) fn unique_sorted_endpoints(
    endpoints: &[DataEndpoint],
) -> impl Iterator<Item = DataEndpoint> + '_ {
    let mut previous = None;
    core::iter::from_fn(move || {
        let next = endpoints
            .iter()
            .copied()
            .filter(|endpoint| previous.is_none_or(|previous| *endpoint > previous))
            .min();
        // Retain the last maximum after exhaustion; subsequent calls remain
        // exhausted without a separate state field or restarting the sequence.
        previous = next.or(previous);
        next
    })
}

fn endpoint_arc_from_iter(
    count: usize,
    endpoints: impl Iterator<Item = DataEndpoint>,
) -> TelemetryResult<Arc<[DataEndpoint]>> {
    let mut output = Arc::<[DataEndpoint]>::new_uninit_slice(count);
    let slots = Arc::get_mut(&mut output).unwrap();
    let mut written = 0;
    for endpoint in endpoints {
        if written == count {
            return Err(TelemetryError::Unpack("endpoint count mismatch"));
        }
        slots[written].write(endpoint);
        written += 1;
    }
    if written != count {
        return Err(TelemetryError::Unpack("endpoint count mismatch"));
    }
    // SAFETY: every slot was initialized exactly once above.
    Ok(unsafe { output.assume_init() })
}
pub(super) fn endpoint_list_size(eps: &[DataEndpoint]) -> usize {
    unique_sorted_endpoints(eps)
        .map(|ep| uleb128_size(u64::from(ep.0)))
        .sum()
}
pub(super) fn endpoints_match_schema(ty: DataType, eps: &[DataEndpoint]) -> bool {
    let meta = message_meta(ty);
    unique_sorted_endpoints(eps).eq(unique_sorted_endpoints(meta.endpoints_ref()))
}
fn read_endpoint_list<'a>(r: &mut ByteReader<'a>, count: usize) -> TelemetryResult<&'a [u8]> {
    let start = r.off;
    let mut previous = None;
    for _ in 0..count {
        let id = u32::try_from(read_uleb128(r)?)
            .map_err(|_| TelemetryError::Unpack("endpoint too large"))?;
        if previous.is_some_and(|previous| id <= previous) {
            return Err(TelemetryError::Unpack(
                "endpoint list is not unique and sorted",
            ));
        }
        previous = Some(id);
    }
    Ok(&r.buf[start..r.off])
}
fn endpoint_list_iter(bytes: &[u8]) -> impl Iterator<Item = DataEndpoint> + '_ {
    let mut r = ByteReader::new(bytes);
    core::iter::from_fn(move || {
        if r.remaining() == 0 {
            return None;
        }
        read_uleb128(&mut r)
            .ok()
            .and_then(|id| u32::try_from(id).ok())
            .map(DataEndpoint)
    })
}

#[inline]
fn schema_endpoints_from_type(ty: DataType) -> TelemetryResult<Arc<[DataEndpoint]>> {
    let meta = crate::config::try_get_message_meta(ty).ok_or(TelemetryError::InvalidType)?;
    let schema = meta.endpoints_ref();
    if schema
        .windows(2)
        .all(|pair| pair[0].as_u32() < pair[1].as_u32())
    {
        // Compiled/registered metadata already owns sorted endpoints on hosts;
        // embedded metadata is static. Avoid a temporary Vec in either case.
        #[cfg(feature = "std")]
        return Ok(meta.endpoints);
        #[cfg(not(feature = "std"))]
        return Ok(Arc::from(schema));
    }
    endpoint_arc_from_iter(
        unique_sorted_endpoints(schema).count(),
        unique_sorted_endpoints(schema),
    )
}

/// The endpoint set of a parsed header: its explicit IDs, or the schema
/// default of its type.
pub(super) fn endpoints_of_header(
    header: &FrameHeader<'_>,
    ty: Option<DataType>,
) -> TelemetryResult<Arc<[DataEndpoint]>> {
    match header.endpoint_list {
        Some(bytes) => {
            #[cfg(feature = "std")]
            if let Some(meta) = ty.and_then(crate::config::try_get_message_meta)
                && endpoint_list_iter(bytes).eq(meta.endpoints.iter().copied())
            {
                return Ok(meta.endpoints);
            }
            endpoint_arc_from_iter(header.endpoint_count, endpoint_list_iter(bytes))
        }
        None => schema_endpoints_from_type(ty.ok_or(TelemetryError::InvalidType)?),
    }
}

// ===========================================================================
// Frame header parse
// ===========================================================================

/// Every header field of a canonical frame, borrowed from its bytes. One
/// parser serves unpacking, peeks, packet IDs and side transports.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FrameHeader<'a> {
    pub flags: u8,
    pub ty: u32,
    pub source_address: u32,
    pub time_epoch: u16,
    /// Explicit endpoint IDs (ULEB128, sorted, unique); `None` for the schema
    /// default of the type.
    pub endpoint_list: Option<&'a [u8]>,
    pub endpoint_count: usize,
    /// Contract body (after its length).
    pub contract: Option<&'a [u8]>,
    /// Offset of the timestamp: the end of the static header.
    pub static_end: usize,
    pub timestamp_ms: u64,
    /// Explicit logical payload size (compressed or sealed payloads).
    pub size: Option<usize>,
    pub nonce: u16,
    /// Offset of the reliable header, when present.
    pub reliable_off: usize,
    pub reliable: Option<ReliableHeader>,
    /// Offset of the origin field (the end of the reliable header; equal to
    /// `payload_off` when the frame has no origin field).
    pub origin_off: usize,
    /// The frame's origin (`None`: no origin field, or an unstamped one).
    pub origin: Option<ReliableOrigin>,
    /// Offset of the payload; it runs to the end of the frame data.
    pub payload_off: usize,
}

impl FrameHeader<'_> {
    /// Whether the frame has an origin field (stamped or not).
    #[inline]
    pub(crate) fn has_origin_field(&self) -> bool {
        self.origin_off != self.payload_off
    }

    /// Whether a reliable header follows the nonce.
    #[inline]
    pub(super) fn contract_declares_reliable(&self) -> bool {
        self.contract
            .and_then(|c| c.first())
            .is_some_and(|flags| flags & CONTRACT_FLAG_RELIABLE_HEADER != 0)
    }
}

/// Parse the header of a canonical frame's data (CRC removed).
pub(crate) fn parse_frame_header(data: &[u8]) -> TelemetryResult<FrameHeader<'_>> {
    let mut r = ByteReader::new(data);
    let flags = r.read_bytes(1)?[0];
    if is_marker_byte(flags) {
        return Err(TelemetryError::Unpack("not a canonical frame"));
    }
    let ty = data_type_id_from_wire(read_uleb128(&mut r)?)?;
    let source_address = u32::try_from(read_uleb128(&mut r)?)
        .map_err(|_| TelemetryError::Unpack("source address too large"))?;
    let time_epoch = if flags & FLAG_TIME_EPOCH != 0 {
        match u16::try_from(read_uleb128(&mut r)?) {
            Ok(epoch) if epoch != 0 && epoch <= crate::packet::MAX_TIME_EPOCH => epoch,
            _ => return Err(TelemetryError::Unpack("time epoch")),
        }
    } else {
        0
    };
    let (endpoint_list, endpoint_count) = match flags & FLAG_ENDPOINTS_MASK {
        ENDPOINTS_ONE => (Some(read_endpoint_list(&mut r, 1)?), 1),
        ENDPOINTS_LIST => {
            // One ID has its own encoding (0x20); a list never holds just one.
            let count = usize::try_from(read_uleb128(&mut r)?)
                .ok()
                .filter(|count| *count <= u8::MAX as usize && *count != 1)
                .ok_or(TelemetryError::Unpack("endpoint count"))?;
            (Some(read_endpoint_list(&mut r, count)?), count)
        }
        _ => (None, 0),
    };
    let contract = if flags & FLAG_WIRE_CONTRACT != 0 {
        let len = usize::try_from(read_uleb128(&mut r)?)
            .map_err(|_| TelemetryError::Unpack("wire contract length"))?;
        if len == 0 {
            return Err(TelemetryError::Unpack("wire contract length"));
        }
        Some(r.read_bytes(len)?)
    } else {
        None
    };
    let static_end = r.off;
    let timestamp_ms = read_uleb128(&mut r)?;
    let size = if flags & FLAGS_SIZED_PAYLOAD != 0 {
        Some(
            usize::try_from(read_uleb128(&mut r)?)
                .map_err(|_| TelemetryError::Unpack("payload too large"))?,
        )
    } else {
        None
    };
    let nonce = if flags & FLAG_PACKET_NONCE != 0 {
        u16::try_from(read_uleb128(&mut r)?)
            .map_err(|_| TelemetryError::Unpack("packet nonce too large"))?
    } else {
        0
    };
    let mut header = FrameHeader {
        flags,
        ty,
        source_address,
        time_epoch,
        endpoint_list,
        endpoint_count,
        contract,
        static_end,
        timestamp_ms,
        size,
        nonce,
        reliable_off: r.off,
        reliable: None,
        origin_off: r.off,
        origin: None,
        payload_off: r.off,
    };
    let mut ack_only = false;
    if flags & FLAG_RELIABLE_HEADER_PRESENT != 0 || header.contract_declares_reliable() {
        let reliable = read_reliable_header_encoded(&mut r)?;
        ack_only = reliable.flags & RELIABLE_FLAG_ACK_ONLY != 0;
        header.reliable = Some(reliable);
        header.origin_off = r.off;
    }
    if type_carries_origin(ty) && !ack_only {
        header.origin = read_origin(&mut r)?;
    }
    header.payload_off = r.off;
    if endpoint_count == 0
        && endpoint_list.is_some()
        && header
            .reliable
            .is_none_or(|reliable| reliable.flags & RELIABLE_FLAG_ACK_ONLY == 0)
    {
        return Err(TelemetryError::EmptyEndpoints);
    }
    Ok(header)
}

#[inline]
pub(super) fn data_type_id_from_wire(ty_v: u64) -> TelemetryResult<u32> {
    let ty_u32 = u32::try_from(ty_v).map_err(|_| TelemetryError::Unpack("type too large"))?;
    Ok(ty_u32)
}
