//! Routing envelope decode and the schema-derived envelope memo.

use super::*;

// ===========================================================================
// Peek / envelope-only decode
// ===========================================================================

/// Decode only the routing-relevant envelope of a packed packet.
///
/// This reads enough of the frame to expose type, endpoints, sender, timestamp,
/// and any migration-safe contract metadata without touching payload bytes.
/// That makes it the fast path for routing and other header-only inspection.
///
/// # Parameters
/// - `buf`: Complete packed frame bytes, including the CRC32 trailer.
///
/// # Returns
/// - `Ok(TelemetryEnvelope)` containing the logical packet envelope plus any
///   inline wire-shape and target-sender metadata.
///
/// # Errors
/// - [`TelemetryError::Unpack`] if the frame is malformed or fails CRC.
/// - [`TelemetryError::InvalidType`] if the type ID cannot be resolved.
pub fn peek_envelope(buf: &[u8]) -> TelemetryResult<TelemetryEnvelope> {
    Ok(peek_routing_envelope(buf)?.into_owned())
}

/// [`peek_envelope`] for an admitted frame (CRC already verified).
pub(crate) fn peek_envelope_unchecked(buf: &[u8]) -> TelemetryResult<TelemetryEnvelope> {
    Ok(peek_routing_envelope_unchecked(buf)?.into_owned())
}

/// Validated routing metadata without owned strings or heap-backed arrays.
/// The schema-derived parts of an envelope may be reused by [`envelope_memo`]
/// for byte-identical static headers, but never across a schema generation.
#[derive(Clone, Debug)]
pub(crate) struct RoutingEnvelope<'a> {
    pub ty: DataType,
    endpoint_list: Option<&'a [u8]>,
    #[cfg(feature = "std")]
    pub(super) schema_endpoints: Option<Arc<[DataEndpoint]>>,
    #[cfg(not(feature = "std"))]
    pub(super) schema_endpoints: Option<&'static [DataEndpoint]>,
    pub source_address: u32,
    pub timestamp_ms: u64,
    pub time_epoch: u16,
    pub wire_shape: Option<MessageElement>,
    pub is_reliable: bool,
    pub(super) targets: &'a [u8],
    pub(super) has_reliable_header: bool,
}
#[derive(Clone)]
pub(crate) struct RoutingEndpointIter<'a> {
    envelope: &'a RoutingEnvelope<'a>,
    list_offset: usize,
    previous: Option<DataEndpoint>,
    finished: bool,
}
impl Iterator for RoutingEndpointIter<'_> {
    type Item = DataEndpoint;
    #[inline(never)]
    fn next(&mut self) -> Option<DataEndpoint> {
        if self.finished {
            return None;
        }
        if let Some(bytes) = self.envelope.endpoint_list {
            let mut reader = ByteReader {
                buf: bytes,
                off: self.list_offset,
            };
            if reader.remaining() == 0 {
                self.finished = true;
                return None;
            }
            let endpoint = read_uleb128(&mut reader)
                .ok()
                .and_then(|id| u32::try_from(id).ok())
                .map(DataEndpoint);
            self.list_offset = reader.off;
            return endpoint;
        }
        let next = self
            .envelope
            .schema_endpoints
            .as_ref()
            .and_then(|endpoints| {
                endpoints
                    .iter()
                    .copied()
                    .filter(|ep| self.previous.is_none_or(|previous| *ep > previous))
                    .min()
            });
        self.previous = next;
        self.finished = next.is_none();
        next
    }
}

impl RoutingEnvelope<'_> {
    /// The encoded endpoint list, when the frame carries one: equal bytes
    /// decode to equal endpoint sets.
    pub(crate) fn endpoint_list_bytes(&self) -> Option<&[u8]> {
        self.endpoint_list
    }
    pub fn endpoints(&self) -> RoutingEndpointIter<'_> {
        RoutingEndpointIter {
            envelope: self,
            list_offset: 0,
            previous: None,
            finished: false,
        }
    }
    pub fn target_senders(&self) -> impl ExactSizeIterator<Item = u64> + '_ {
        self.targets
            .as_chunks::<8>()
            .0
            .iter()
            .map(|bytes| u64::from_le_bytes(*bytes))
    }
    pub(super) fn into_owned(self) -> TelemetryEnvelope {
        TelemetryEnvelope {
            ty: self.ty,
            endpoints: self.owned_endpoints(),
            sender: sender_name_for_address(self.source_address),
            source_address: self.source_address,
            timestamp_ms: self.timestamp_ms,
            time_epoch: self.time_epoch,
            wire_shape: self.wire_shape,
            // An empty `Arc<[u64]>` does not allocate.
            target_senders: if self.targets.is_empty() {
                Arc::default()
            } else {
                self.target_senders().collect::<Arc<[_]>>()
            },
        }
    }

    /// The endpoints in one allocation. Collecting the (not exact-size)
    /// iterator into an `Arc` directly builds a `Vec` first and copies it.
    fn owned_endpoints(&self) -> Arc<[DataEndpoint]> {
        // Hosted builds keep the schema's list in an `Arc`; share it when it
        // already is the sorted, distinct sequence the iterator yields.
        #[cfg(feature = "std")]
        if self.endpoint_list.is_none()
            && let Some(endpoints) = &self.schema_endpoints
            && endpoints.is_sorted_by(|a, b| a < b)
        {
            return endpoints.clone();
        }
        Arc::from(&*crate::endpoint_list::EndpointList::collected(
            self.endpoints(),
        ))
    }
}

/// The schema- and contract-derived part of an envelope: a function of the
/// static header bytes and the schema generation only.
#[derive(Clone)]
pub(super) struct StaticEnvelope {
    #[cfg(feature = "std")]
    pub(super) schema_endpoints: Option<Arc<[DataEndpoint]>>,
    #[cfg(not(feature = "std"))]
    pub(super) schema_endpoints: Option<&'static [DataEndpoint]>,
    pub(super) wire_shape: Option<MessageElement>,
    /// Target hashes as (offset, length) in the frame.
    pub(super) targets: (usize, usize),
    pub(super) has_reliable_header: bool,
}

pub(super) fn static_envelope(
    data: &[u8],
    header: &FrameHeader<'_>,
) -> TelemetryResult<StaticEnvelope> {
    let schema_endpoints = if header.endpoint_list.is_none() {
        let meta = crate::config::try_get_message_meta(DataType(header.ty))
            .ok_or(TelemetryError::InvalidType)?;
        if meta.endpoints_ref().is_empty() {
            return Err(TelemetryError::EmptyEndpoints);
        }
        Some(meta.endpoints)
    } else {
        None
    };
    let (wire_shape, targets) = match header.contract {
        Some(contract) => {
            let (shape, targets) = split_contract(contract)?;
            let start = if targets.is_empty() {
                0
            } else {
                targets.as_ptr() as usize - data.as_ptr() as usize
            };
            (shape, (start, targets.len()))
        }
        None => (None, (0, 0)),
    };
    Ok(StaticEnvelope {
        schema_endpoints,
        wire_shape,
        targets,
        has_reliable_header: header.contract_declares_reliable(),
    })
}

/// Parse a frame's routing envelope and header.
///
/// One forwarded frame used to be parsed about twenty times on its way
/// through the router (scheduling, dedupe, routing, encoding). The header
/// itself is a handful of ULEB128 fields; its schema lookup and contract
/// decode are served from [`envelope_memo`] when the same static header was
/// parsed under the current schema generation.
pub(super) fn routing_parts(
    data: &[u8],
) -> TelemetryResult<(RoutingEnvelope<'_>, FrameHeader<'_>)> {
    let header = parse_frame_header(data)?;
    let generation = crate::config::schema_generation();
    let key = &data[..header.static_end];
    let derived = match envelope_memo::lookup(key, generation) {
        Some(derived) => derived,
        None => {
            let derived = static_envelope(data, &header)?;
            envelope_memo::store(key, &derived, generation);
            derived
        }
    };
    let (start, len) = derived.targets;
    let envelope = RoutingEnvelope {
        ty: DataType(header.ty),
        endpoint_list: header.endpoint_list,
        schema_endpoints: derived.schema_endpoints,
        source_address: header.source_address,
        timestamp_ms: header.timestamp_ms,
        time_epoch: header.time_epoch,
        wire_shape: derived.wire_shape,
        is_reliable: header.flags & FLAG_RELIABLE_HEADER_PRESENT != 0,
        targets: data
            .get(start..start + len)
            .ok_or(TelemetryError::Unpack("short buffer"))?,
        has_reliable_header: derived.has_reliable_header,
    };
    Ok((envelope, header))
}

/// Small cache of schema-derived envelope parts, keyed by the exact static
/// header bytes (type, source, epoch, endpoints, contract).
///
/// That part of a parse reads only those bytes and the schema, so two frames
/// with the same static header under the same schema generation derive the
/// same parts; the key is the content, not the buffer's identity, and needs
/// no invalidation when buffers are freed or reused. Every packet of one
/// stream shares its static header, so consecutive frames hit. Headers longer
/// than the key capacity are not cached.
mod envelope_memo {
    use super::StaticEnvelope;

    const KEY_BYTES: usize = 40;
    const SLOTS: usize = 2;

    #[derive(Clone)]
    struct Entry {
        generation: u32,
        len: u8,
        key: [u8; KEY_BYTES],
        derived: StaticEnvelope,
    }

    #[derive(Default)]
    struct Memo {
        slots: [Option<Entry>; SLOTS],
        next: usize,
    }

    impl Memo {
        fn lookup(&self, key: &[u8], generation: u32) -> Option<StaticEnvelope> {
            self.slots
                .iter()
                .flatten()
                .find(|entry| {
                    entry.generation == generation && entry.key[..usize::from(entry.len)] == *key
                })
                .map(|entry| entry.derived.clone())
        }

        fn store(&mut self, key: &[u8], derived: &StaticEnvelope, generation: u32) {
            if key.len() > KEY_BYTES {
                return;
            }
            let mut bytes = [0u8; KEY_BYTES];
            bytes[..key.len()].copy_from_slice(key);
            self.slots[self.next] = Some(Entry {
                generation,
                len: key.len() as u8,
                key: bytes,
                derived: derived.clone(),
            });
            self.next = (self.next + 1) % SLOTS;
        }
    }

    #[cfg(feature = "std")]
    std::thread_local! {
        static MEMO: core::cell::RefCell<Memo> = core::cell::RefCell::new(Memo::default());
    }

    #[cfg(feature = "std")]
    pub(super) fn lookup(key: &[u8], generation: u32) -> Option<StaticEnvelope> {
        MEMO.try_with(|memo| memo.try_borrow().ok()?.lookup(key, generation))
            .ok()
            .flatten()
    }

    #[cfg(feature = "std")]
    pub(super) fn store(key: &[u8], derived: &StaticEnvelope, generation: u32) {
        let _ = MEMO.try_with(|memo| {
            if let Ok(mut memo) = memo.try_borrow_mut() {
                memo.store(key, derived, generation);
            }
        });
    }

    // Without std there is no thread-local storage. One shared memo is taken
    // with a try-lock; a parse that finds it busy (another thread, or an
    // interrupt preempting a holder) simply parses without it.
    #[cfg(all(not(feature = "std"), target_has_atomic = "8"))]
    mod shared {
        use super::Memo;
        use core::cell::UnsafeCell;
        use core::sync::atomic::{AtomicBool, Ordering};

        // Heap-allocated on first use (a few hundred bytes), so images with
        // no spare static RAM do not pay for it in .bss: the static is one
        // pointer and a flag. If that allocation fails the memo stays
        // disabled and every parse is a plain parse.
        struct Shared {
            busy: AtomicBool,
            memo: UnsafeCell<*mut Memo>,
        }
        // SAFETY: `memo` is only accessed while `busy` is held.
        unsafe impl Sync for Shared {}

        static SHARED: Shared = Shared {
            busy: AtomicBool::new(false),
            memo: UnsafeCell::new(core::ptr::null_mut()),
        };

        pub(super) fn with<R>(f: impl FnOnce(&mut Memo) -> R) -> Option<R> {
            SHARED
                .busy
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .ok()?;
            // SAFETY: the try-lock above grants exclusive access.
            let slot = unsafe { &mut *SHARED.memo.get() };
            if slot.is_null() {
                let layout = core::alloc::Layout::new::<Memo>();
                // SAFETY: `Memo` is not zero-sized; a null result is handled.
                let raw = unsafe { alloc::alloc::alloc(layout) }.cast::<Memo>();
                if !raw.is_null() {
                    // SAFETY: `raw` is a fresh allocation for one `Memo`; it is
                    // never freed (one per process, like a static).
                    unsafe { raw.write(Memo::default()) };
                    *slot = raw;
                }
            }
            // SAFETY: a non-null slot points at the initialised memo, used
            // only under the try-lock.
            let result = (!slot.is_null()).then(|| f(unsafe { &mut **slot }));
            SHARED.busy.store(false, Ordering::Release);
            result
        }
    }

    #[cfg(all(not(feature = "std"), target_has_atomic = "8"))]
    pub(super) fn lookup(key: &[u8], generation: u32) -> Option<StaticEnvelope> {
        shared::with(|memo| memo.lookup(key, generation)).flatten()
    }

    #[cfg(all(not(feature = "std"), target_has_atomic = "8"))]
    pub(super) fn store(key: &[u8], derived: &StaticEnvelope, generation: u32) {
        let _ = shared::with(|memo| memo.store(key, derived, generation));
    }

    #[cfg(all(not(feature = "std"), not(target_has_atomic = "8")))]
    pub(super) fn lookup(_key: &[u8], _generation: u32) -> Option<StaticEnvelope> {
        None
    }

    #[cfg(all(not(feature = "std"), not(target_has_atomic = "8")))]
    pub(super) fn store(_key: &[u8], _derived: &StaticEnvelope, _generation: u32) {}
}

/// The packet ID of an admitted frame whose routing frame is parsed, as
/// `packet_id_from_wire_unchecked` computes it, for the common frame without
/// a reliable header, payload compression or encryption. `None` otherwise
/// (and for malformed bounds): use `packet_id_from_wire_unchecked`.
pub(crate) fn plain_packet_id(buf: &[u8], frame: &RoutingFrameInfo<'_>) -> Option<u64> {
    if frame.envelope.is_reliable || frame.envelope.has_reliable_header {
        return None;
    }
    packet_id_with_payload_at(buf, frame)
}

/// The packet ID from a parsed routing frame whose payload starts at its
/// `payload_offset`; `None` for compressed or encrypted payloads.
fn packet_id_with_payload_at(buf: &[u8], frame: &RoutingFrameInfo<'_>) -> Option<u64> {
    let data = admitted_data(buf).ok()?;
    if data.first()? & FLAGS_SIZED_PAYLOAD != 0 {
        return None;
    }
    let payload = data.get(frame.payload_offset..)?;
    Some(packet_identity_hash(
        &frame.envelope,
        frame.nonce,
        payload.len(),
        payload,
    ))
}

/// `plain_packet_id` for a frame that may carry a reliable header (not an
/// ACK-only one), as `packet_id_from_wire_unchecked` computes it.
pub(crate) fn framed_packet_id(buf: &[u8], frame: &RoutingFrameInfo<'_>) -> Option<u64> {
    if frame.ack_only() {
        return None;
    }
    packet_id_with_payload_at(buf, frame)
}

#[cfg(all(test, feature = "std"))]
mod envelope_memo_tests;
