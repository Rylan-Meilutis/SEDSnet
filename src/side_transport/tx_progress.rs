//! Transmit cursors for resumable chunked sends.

use super::*;

#[derive(Clone, Copy, Debug)]
struct SideTxCursor {
    #[cfg(feature = "latest-value-egress")]
    history_dependent: bool,
    #[cfg(feature = "latest-value-egress")]
    latest_owner: bool,
    key: u64,
    next: usize,
    last_progress_ms: u64,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct SideTxProgress {
    slots: [Option<SideTxCursor>; 4],
}
// Keep this optional classification inside the old cursor allocation on every
// target. Comparing actual structs avoids assumptions about tuple/niche layout.
#[cfg(feature = "latest-value-egress")]
const _: () = {
    struct PreviousCursor {
        key: u64,
        next: usize,
        last_progress_ms: u64,
    }
    let previous = PreviousCursor {
        key: 0,
        next: 0,
        last_progress_ms: 0,
    };
    let _ = (previous.key, previous.next, previous.last_progress_ms);
    assert!(
        core::mem::size_of::<SideTxProgress>()
            <= core::mem::size_of::<[Option<PreviousCursor>; 4]>()
    );
};

impl SideTxProgress {
    #[cfg(feature = "latest-value-egress")]
    pub(crate) fn clear_latest_owner(&mut self) {
        for cursor in self.slots.iter_mut().flatten() {
            cursor.latest_owner = false;
        }
    }

    #[cfg(feature = "latest-value-egress")]
    pub(crate) fn has_live_latest_owner(&self, now: u64) -> bool {
        self.slots.iter().flatten().any(|cursor| {
            cursor.latest_owner
                && now.saturating_sub(cursor.last_progress_ms) <= SIDE_TX_PROGRESS_TIMEOUT_MS
        })
    }
    #[cfg(feature = "latest-value-egress")]
    pub(crate) fn has_available_slot(&self, now: u64) -> bool {
        self.slots.iter().any(|slot| {
            slot.is_none_or(|cursor| {
                now.saturating_sub(cursor.last_progress_ms) > SIDE_TX_PROGRESS_TIMEOUT_MS
            })
        })
    }

    #[cfg(feature = "latest-value-egress")]
    pub(crate) fn available_slots(&self, now: u64) -> usize {
        self.slots
            .iter()
            .filter(|slot| {
                slot.is_none_or(|cursor| {
                    now.saturating_sub(cursor.last_progress_ms) > SIDE_TX_PROGRESS_TIMEOUT_MS
                })
            })
            .count()
    }

    #[cfg(feature = "latest-value-egress")]
    pub(crate) fn has_live_key(&self, key: u64, now: u64) -> bool {
        self.slots.iter().flatten().any(|cursor| {
            cursor.key == key
                && now.saturating_sub(cursor.last_progress_ms) <= SIDE_TX_PROGRESS_TIMEOUT_MS
        })
    }

    #[cfg(all(test, feature = "latest-value-egress"))]
    pub(crate) fn is_idle(&self) -> bool {
        self.slots.iter().all(Option::is_none)
    }

    #[cfg(feature = "latest-value-egress")]
    pub(crate) fn blocks_latest(&self) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|cursor| cursor.history_dependent)
    }

    #[cfg(any(test, not(feature = "latest-value-egress")))]
    pub(crate) fn begin(
        &mut self,
        key: u64,
        now: u64,
        _history_dependent: bool,
    ) -> TelemetryResult<usize> {
        self.begin_classified(key, now, _history_dependent, false)
    }

    pub(crate) fn begin_classified(
        &mut self,
        key: u64,
        now: u64,
        _history_dependent: bool,
        _latest_owner: bool,
    ) -> TelemetryResult<usize> {
        for slot in &mut self.slots {
            // Match the receiver's assembly timeout. After a genuine pause,
            // the peer requires a fresh transfer, rather than a missing suffix.
            if slot.is_some_and(|entry| {
                now.saturating_sub(entry.last_progress_ms) > SIDE_TX_PROGRESS_TIMEOUT_MS
            }) {
                *slot = None;
            }
        }
        if let Some(entry) = self
            .slots
            .iter_mut()
            .flatten()
            .find(|entry| entry.key == key)
        {
            #[cfg(feature = "latest-value-egress")]
            {
                entry.history_dependent |= _history_dependent;
                entry.latest_owner |= _latest_owner;
            }
            return Ok(entry.next);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(TelemetryError::Io("side chunk progress saturated"))?;
        *slot = Some(SideTxCursor {
            #[cfg(feature = "latest-value-egress")]
            history_dependent: _history_dependent,
            #[cfg(feature = "latest-value-egress")]
            latest_owner: _latest_owner,
            key,
            next: 0,
            last_progress_ms: now,
        });
        Ok(0)
    }
    pub(crate) fn finish<T>(
        &mut self,
        key: u64,
        next: usize,
        now: u64,
        result: &TelemetryResult<T>,
    ) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.is_some_and(|entry| entry.key == key))
        {
            if result.is_ok() || next == 0 || !matches!(result, Err(TelemetryError::Io(_))) {
                *slot = None;
            } else if let Some(entry) = slot {
                if next > entry.next {
                    entry.last_progress_ms = now;
                }
                entry.next = next;
            }
        }
    }
}

/// Send a large plaintext packet as canonical chunks without assembling an
/// additional full wire frame. Callback errors stop transmission immediately.
pub(crate) fn send_packet_chunks(
    packet: &crate::packet::Packet,
    max_frame_bytes: usize,
    sender: &[u8],
    next_chunk: &mut usize,
    mut send: impl FnMut(&[u8]) -> TelemetryResult<()>,
) -> TelemetryResult<(usize, usize, usize)> {
    if max_frame_bytes <= SIDE_TRANSPORT_CHUNK_OVERHEAD {
        return Err(TelemetryError::BadArg);
    }
    wire_format::with_plain_packet_parts(packet, |header, payload| {
        let mut crc = Crc32Hasher::new();
        crc.update(header);
        crc.update(payload);
        let crc = crc.finalize().to_le_bytes();
        let parts = [header, payload, &crc];
        let len = header.len() + payload.len() + crc.len();
        let (budget, total_u16) = chunk_layout(len, max_frame_bytes)?;
        let total = usize::from(total_u16);
        let mut hash = hash_bytes_u64(0x517C_C1B7_2722_0A95, sender);
        for part in parts {
            hash = hash_bytes_u64(hash, part);
        }
        let transfer = chunk_transfer_id(hash);
        if *next_chunk > total {
            return Err(TelemetryError::BadArg);
        }
        for index in *next_chunk..total {
            let start = index * budget;
            let end = (start + budget).min(len);
            let mut chunk_header = SideHeaderBytes::default();
            chunk_header.push(SIDE_TRANSPORT_KIND_CHUNK);
            chunk_header.push(transfer[0]);
            chunk_header.push(transfer[1]);
            chunk_header.uleb128(chunk_position(index as u16, total_u16));
            let mut slices: [&[u8]; 4] = [chunk_header.as_slice(), &[], &[], &[]];
            let mut offset = 0;
            for (i, part) in parts.iter().enumerate() {
                let low = start.saturating_sub(offset).min(part.len());
                let high = end.saturating_sub(offset).min(part.len());
                slices[i + 1] = &part[low..high];
                offset += part.len();
            }
            crate::memory_admission::check(
                max_frame_bytes.saturating_add(256),
                max_frame_bytes.saturating_add(32),
            )?;
            let chunk = frame_with_crc_from_parts(&slices);
            send(&chunk)?;
            *next_chunk = index + 1;
        }
        Ok((len, len + chunk_wire_overhead(total_u16), total))
    })
}
