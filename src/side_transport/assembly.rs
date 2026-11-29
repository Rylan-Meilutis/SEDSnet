//! Receive-side chunk reassembly slots.

use super::*;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SideChunkAssembly {
    pub(crate) last_seen_ms: u64,
    pub(crate) total: u16,
    // One bounded descriptor allocation replaces repeated B-tree node growth.
    // Payloads remain shared slices; completed frames still use the store.
    pub(crate) received: Vec<Option<Arc<[u8]>>>,
    pub(crate) received_count: u16,
}

impl SideChunkAssembly {
    /// Unique admitted fragments already own the bounded progress clock.
    /// A duplicate cannot extend it; missing first chunks prove no peer/type.
    pub(crate) fn schema_progress_for(&self, address: u32, now: u64) -> bool {
        now.saturating_sub(self.last_seen_ms) <= 2000
            && self
                .received
                .first()
                .and_then(|chunk| chunk.as_ref())
                .and_then(|prefix| wire_format::chunked_schema_source(prefix))
                == Some(address)
    }

    // Arc/allocator bookkeeping and padding, excluding the separately charged
    // descriptor vector. The former 64-byte estimate included B-tree entries.
    const FRAGMENT_OVERHEAD: usize = 48;
    #[inline(never)]
    pub(crate) fn oldest(chunks: &OrdMap<u32, Self>, keep: Option<u32>) -> Option<(u32, u64)> {
        let mut victim = None;
        let mut time = u64::MAX;
        // B-tree iteration already breaks equal-time ties by transfer ID.
        for (&id, assembly) in chunks {
            if keep != Some(id) && (victim.is_none() || assembly.last_seen_ms < time) {
                victim = Some(id);
                time = assembly.last_seen_ms;
            }
        }
        victim.map(|id| (id, time))
    }
    pub(super) fn descriptor_bytes(total: u16) -> usize {
        usize::from(total).saturating_mul(core::mem::size_of::<Option<Arc<[u8]>>>())
    }
    pub(crate) fn received_len(&self) -> usize {
        usize::from(self.received_count)
    }
    pub(crate) fn contains_index(&self, index: u16) -> bool {
        self.received
            .get(usize::from(index))
            .is_some_and(Option::is_some)
    }
    /// Include allocated descriptors even before the last fragment arrives.
    pub(crate) fn byte_cost(&self) -> usize {
        self.received
            .iter()
            .flatten()
            .map(|p| p.len())
            .sum::<usize>()
            .saturating_add(self.received_len().saturating_mul(Self::FRAGMENT_OVERHEAD))
            .saturating_add(
                self.received
                    .capacity()
                    .saturating_mul(core::mem::size_of::<Option<Arc<[u8]>>>()),
            )
    }
    pub(crate) fn insert_with(
        &mut self,
        index: u16,
        now_ms: u64,
        make: impl FnOnce() -> Arc<[u8]>,
    ) -> TelemetryResult<usize> {
        if index >= self.total {
            return Err(TelemetryError::Unpack("invalid side chunk index"));
        }
        if !self.received.is_empty() && self.received.len() != usize::from(self.total) {
            return Err(TelemetryError::Unpack("side chunk total changed"));
        }
        if self.contains_index(index) {
            return Ok(0);
        }
        let mut descriptor_cost = 0;
        if self.received.is_empty() {
            descriptor_cost = Self::descriptor_bytes(self.total);
            crate::memory_admission::check(
                descriptor_cost.saturating_add(128),
                descriptor_cost.saturating_add(32),
            )?;
            self.received
                .try_reserve_exact(usize::from(self.total))
                .map_err(|_| TelemetryError::Unpack("side chunk descriptors allocation failed"))?;
            self.received.resize_with(usize::from(self.total), || None);
        }
        let bytes = make();
        let cost = bytes
            .len()
            .saturating_add(Self::FRAGMENT_OVERHEAD)
            .saturating_add(descriptor_cost);
        self.received[usize::from(index)] = Some(bytes);
        self.received_count += 1;
        // Only newly retained data extends assembly lifetime. Refused or replayed
        // fragments must not keep incomplete transfers alive indefinitely.
        self.last_seen_ms = now_ms;
        Ok(cost)
    }
    #[cfg(test)]
    pub(crate) fn insert(&mut self, index: u16, bytes: crate::SharedBytes) {
        self.insert_with(index, self.last_seen_ms, || {
            crate::shared_bytes::convert(bytes)
        })
        .unwrap();
    }
    #[inline(never)]
    pub(crate) fn remove(
        chunks: &mut OrdMap<u32, Self>,
        buffered: &mut usize,
        id: u32,
    ) -> Option<Self> {
        let value = chunks.remove(&id)?;
        *buffered = buffered.saturating_sub(value.byte_cost());
        Some(value)
    }
    #[inline(never)]
    pub(crate) fn expire(chunks: &mut OrdMap<u32, Self>, buffered: &mut usize, now: u64) -> u32 {
        let mut reclaimed = 0u32;
        // Each link admits at most four assemblies. Reuse ordinary removal
        // rather than linking a second B-tree deletion/retention iterator.
        while let Some(id) = chunks.iter().find_map(|(&id, assembly)| {
            (now.saturating_sub(assembly.last_seen_ms) > 2000).then_some(id)
        }) {
            Self::remove(chunks, buffered, id);
            reclaimed = reclaimed.saturating_add(1);
        }
        reclaimed
    }
    pub(crate) fn make_room(
        chunks: &mut OrdMap<u32, Self>,
        buffered: &mut usize,
        transfer_id: u32,
        index: u16,
        total: u16,
        payload_len: usize,
        budget: usize,
    ) -> TelemetryResult<usize> {
        debug_assert_eq!(
            *buffered,
            chunks.values().map(Self::byte_cost).sum::<usize>()
        );
        let descriptor_cost = if chunks
            .get(&transfer_id)
            .is_none_or(|a| a.received.is_empty())
        {
            Self::descriptor_bytes(total)
        } else {
            0
        };
        let cost = payload_len
            .saturating_add(Self::FRAGMENT_OVERHEAD)
            .saturating_add(descriptor_cost);
        if usize::from(total) > budget / 64 || cost > budget {
            Self::remove(chunks, buffered, transfer_id);
            return Err(TelemetryError::PacketTooLarge("side chunk receive budget"));
        }
        if chunks
            .get(&transfer_id)
            .is_some_and(|a| a.contains_index(index))
        {
            return Ok(0);
        }
        while buffered.saturating_add(cost) > budget {
            let Some((victim, _)) = Self::oldest(chunks, Some(transfer_id)) else {
                Self::remove(chunks, buffered, transfer_id);
                return Err(TelemetryError::PacketTooLarge("side chunk receive budget"));
            };
            Self::remove(chunks, buffered, victim);
        }
        Ok(cost)
    }

    pub(crate) fn assemble(self) -> TelemetryResult<Vec<u8>> {
        if self.received_len() != usize::from(self.total) {
            return Err(TelemetryError::Unpack("side chunk gap"));
        }
        let len = self
            .received
            .iter()
            .flatten()
            .try_fold(0usize, |n, chunk| {
                n.checked_add(chunk.len())
                    .ok_or(TelemetryError::PacketTooLarge("side chunk size overflow"))
            })?;
        // Prefer one allocation when the full scratch fits. Under pressure,
        // retaining all fragments while reserving a second full frame can
        // prevent a bounded schema from ever completing. Grow in at most eight
        // exact steps instead, releasing consumed fragment storage as we copy.
        // Each allocation still passes the original headroom/contiguous guard;
        // no extra reserve or decoder permission is granted by this fallback.
        let eager =
            match crate::memory_admission::check(len.saturating_add(512), len.saturating_add(32)) {
                Ok(()) => true,
                Err(TelemetryError::Io("memory pressure")) => false,
                Err(error) => return Err(error),
            };
        let step = len.div_ceil(8).max(128);
        let mut out = Vec::new();
        if eager {
            out.try_reserve_exact(len)
                .map_err(|_| TelemetryError::Unpack("side chunk assembly allocation failed"))?;
        }
        // A fixed tail lets the descriptor allocation go before the final
        // buffer growth. Otherwise keeping Vec's full descriptor capacity
        // alive regresses fragmented assembly's existing headroom bound.
        // This is 128 bytes of metadata on 32-bit targets, independent of total.
        let mut fragments = self.received.into_iter();
        let tail_count = fragments.len().min(16);
        let mut tail: [Option<Arc<[u8]>>; 16] = core::array::from_fn(|_| None);
        for slot in tail[..tail_count].iter_mut().rev() {
            *slot = fragments.next_back().flatten();
        }
        // Chain drops its exhausted first iterator before requesting the tail.
        let mut fragments = fragments
            .chain(tail.into_iter().take(tail_count))
            .peekable();
        let mut scratch = [0u8; 256];
        let mut append = |bytes: &[u8]| -> TelemetryResult<()> {
            let end = out.len().saturating_add(bytes.len());
            if end > out.capacity() {
                let target = end.div_ceil(step).saturating_mul(step).min(len);
                crate::memory_admission::check(
                    target.saturating_add(128).max(1024),
                    target.saturating_add(32),
                )?;
                out.try_reserve_exact(target - out.len())
                    .map_err(|_| TelemetryError::Unpack("side chunk assembly allocation failed"))?;
            }
            out.extend_from_slice(bytes);
            Ok(())
        };
        while let Some(chunk) = fragments.next() {
            let chunk = chunk.ok_or(TelemetryError::Unpack("side chunk gap"))?;
            if chunk.len() <= scratch.len() {
                let mut used = chunk.len();
                scratch[..used].copy_from_slice(&chunk);
                drop(chunk);
                // Release up to two small payload allocations before growing
                // the output, rather than holding them beside both Vec buffers.
                if fragments.peek().is_some_and(|next| {
                    next.as_ref()
                        .is_some_and(|p| p.len() <= scratch.len() - used)
                }) {
                    let next = fragments
                        .next()
                        .flatten()
                        .ok_or(TelemetryError::Unpack("side chunk gap"))?;
                    scratch[used..used + next.len()].copy_from_slice(&next);
                    used += next.len();
                    drop(next);
                }
                append(&scratch[..used])?;
            } else {
                append(&chunk)?;
            }
        }
        Ok(out)
    }
}

#[cfg(target_pointer_width = "32")]
const _: () = assert!(core::mem::size_of::<SideChunkAssembly>() == 24);
