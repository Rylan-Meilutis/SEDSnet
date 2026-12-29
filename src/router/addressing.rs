//! Hostname/address resolution, address advertisements and E2E ACK sender encoding.

use super::*;

impl Router {
    pub(super) fn decode_end_to_end_reliable_ack(payload: &[u8]) -> TelemetryResult<u64> {
        if payload.len() != 8 {
            return Err(TelemetryError::Unpack("bad reliable e2e ack payload"));
        }
        Ok(u64::from_le_bytes(payload[0..8].try_into().unwrap()))
    }

    #[inline]
    pub(super) fn sender_hash(sender: &str) -> u64 {
        if let Some(address) = sender
            .strip_prefix("@addr:")
            .and_then(|v| v.parse::<u32>().ok())
        {
            return u64::from(address);
        }
        hash_bytes_u64(0x517C_C1B7_2722_0A95, sender.as_bytes())
    }

    #[inline]
    pub(super) fn fallback_address_for_hostname(hostname: &str) -> NodeAddress {
        let hash = Self::sender_hash(hostname);
        let mut address = (hash as u32) ^ ((hash >> 32) as u32);
        if address == 0 {
            address = 1;
        }
        address
    }

    /// Resolve the compact wire header's numeric source back to the stable
    /// hostname learned by address discovery. The DHCP-style assigned address
    /// and the wire address intentionally occupy separate namespaces, so both
    /// forms must be considered here.
    pub(super) fn canonical_sender_locked(st: &RouterInner, sender: &str) -> String {
        let Some(address) = sender
            .strip_prefix("@addr:")
            .and_then(|value| value.parse::<u32>().ok())
        else {
            return sender.to_string();
        };
        Self::hostname_for_address_locked(st, address).unwrap_or_else(|| sender.to_string())
    }

    /// Resolve both assigned node addresses and stable compact wire hashes.
    ///
    /// Remote boards behind a router appear in incremental topology summaries,
    /// but do not send their link-local address advertisement across that
    /// router. Include those retained topology names so application packets
    /// can still be attributed at the far edge of a multi-hop network.
    pub(super) fn hostname_for_address_locked(
        st: &RouterInner,
        address: NodeAddress,
    ) -> Option<String> {
        Self::hostname_for_address_borrowed_locked(st, address).map(str::to_string)
    }

    pub(super) fn hostname_for_address_borrowed_locked<'a>(
        st: &'a RouterInner,
        address: NodeAddress,
    ) -> Option<&'a str> {
        if let Some(hostname) = st.address_by_value.get(&address) {
            return Some(hostname.as_str());
        }

        let mut found: Option<&'a str> = None;
        let mut collision = false;
        let mut consider = |candidate: &'a str| {
            if sender_address_u32(candidate) != address {
                return;
            }
            match found {
                None => found = Some(candidate),
                Some(existing) if existing == candidate => {}
                // Do not guess if two discovered names have the same compact
                // 32-bit wire address. Address discovery must resolve that
                // conflict before callers can safely attribute the packet.
                Some(_) => collision = true,
            }
        };

        for entry in st.address_book.values() {
            consider(entry.hostname.as_ref());
        }
        for route in st.discovery_routes.values() {
            for (announcer, state) in &route.announcers {
                consider(announcer);
                for board in state.topology_boards.iter() {
                    consider(&board.sender_id);
                    // A constrained bridge can retain a remote only as a
                    // named connection on its own topology node.  That name
                    // is still authoritative discovery identity and is
                    // sufficient to resolve the deterministic compact sender
                    // address used by application and ACK packets.
                    for peer in &board.connections {
                        consider(peer);
                    }
                }
            }
        }
        if collision { None } else { found }
    }

    pub(super) fn address_mode_from_code(
        mode: u8,
        requested: NodeAddress,
    ) -> AddressAssignmentMode {
        match mode {
            2 => AddressAssignmentMode::Static(if requested == 0 { 1 } else { requested }),
            1 => AddressAssignmentMode::Requested(if requested == 0 { 1 } else { requested }),
            _ => AddressAssignmentMode::Dynamic,
        }
    }

    fn address_winner_pref(entry: &AddressBookEntry) -> (u8, core::cmp::Reverse<u64>, u64) {
        let rank = match entry.mode {
            AddressAssignmentMode::Static(_) => 2,
            AddressAssignmentMode::Requested(_) => 1,
            AddressAssignmentMode::Dynamic => 0,
        };
        (
            rank,
            core::cmp::Reverse(entry.birth_ms),
            u64::MAX - entry.owner_hash,
        )
    }

    fn identity_winner_pref(entry: &AddressBookEntry) -> (core::cmp::Reverse<u64>, u64) {
        (
            core::cmp::Reverse(entry.birth_ms),
            u64::MAX - entry.owner_hash,
        )
    }

    fn allocate_free_address_locked(st: &RouterInner, seed: NodeAddress) -> NodeAddress {
        let mut candidate = if seed == 0 { 1 } else { seed };
        for _ in 0..u32::MAX {
            if candidate != 0 && !st.address_by_value.contains_key(&candidate) {
                return candidate;
            }
            candidate = candidate.wrapping_add(1);
            if candidate == 0 {
                candidate = 1;
            }
        }
        1
    }

    fn unique_hostname_locked(st: &RouterInner, base: &str, owner_hash: u64) -> String {
        if !st.address_book.contains_key(base) && st.local_address.hostname.as_ref() != base {
            return base.to_string();
        }
        let stem = if base.is_empty() { "node" } else { base };
        let mut candidate = String::from(stem);
        candidate.push('-');
        crate::diag_text::push_hex(&mut candidate, owner_hash, 8);
        let base_len = candidate.len();
        let mut suffix = 1u32;
        while st.address_book.contains_key(&candidate)
            || st.local_address.hostname.as_ref() == candidate
        {
            candidate.truncate(base_len);
            candidate.push('-');
            crate::diag_text::push_dec(&mut candidate, u64::from(suffix));
            suffix = suffix.saturating_add(1);
        }
        candidate
    }

    pub(super) fn update_local_identity_locked(
        &self,
        st: &mut RouterInner,
        mut local: AddressBookEntry,
        reason: AddressChangeReason,
        spare: Option<Box<AddressBookEntry>>,
    ) -> TelemetryResult<AddressChange> {
        #[cfg(feature = "std")]
        st.invalidate_prepared_p2p();
        let old = st.local_address.clone();
        // Relays have no application identity record until explicitly configured
        // or moved by a conflict. Reserve that storage before changing identity.
        let mut record = match st.address_book.remove(old.hostname.as_ref()) {
            Some(record) => record,
            None => spare.ok_or(TelemetryError::Io("local identity changed"))?,
        };
        st.address_by_value.remove(&old.address);
        local.last_seen_ms = self.clock.now_ms();
        st.address_by_value
            .insert(local.address, String::from(&*local.hostname));
        *record = local.clone();
        st.address_book
            .insert(String::from(&*local.hostname), record);
        st.local_address = local.clone();
        *self.sender.lock() = local.hostname.clone();
        {
            st.local_sender_hash = Self::sender_hash(local.hostname.as_ref());
            st.own_source = crate::packet::sender_address_u32(local.hostname.as_ref());
            #[cfg(feature = "cryptography")]
            self.e2e_sealer.store(st.own_source, Ordering::Relaxed);
        }
        Self::note_discovery_topology_change_locked(st, self.clock.now_ms());
        Ok(AddressChange {
            old_hostname: old.hostname,
            new_hostname: local.hostname,
            old_address: old.address,
            new_address: local.address,
            reason,
        })
    }

    pub(super) fn notify_address_change(&self, change: AddressChange) -> TelemetryResult<()> {
        for handler in self.cfg.address_change_handlers().iter() {
            (handler.handler)(change.clone())?;
        }
        Ok(())
    }

    pub(super) fn local_address_advertisement(
        &self,
        reachable_endpoints: Vec<DataEndpoint>,
        reachable_network_variables: Vec<DataType>,
        reachable_timesync_sources: Vec<String>,
        link_capabilities: discovery::LinkCapabilities,
        state: u8,
    ) -> discovery::AddressAdvertisement {
        let st = self.state.lock();
        discovery::AddressAdvertisement {
            hostname: String::from(&*st.local_address.hostname),
            address: st.local_address.address,
            requested_address: st.local_address.requested_address,
            mode: st.local_address.mode.mode_code(),
            state,
            birth_ms: st.local_address.birth_ms,
            owner_hash: st.local_address.owner_hash,
            reachable_endpoints,
            reachable_network_variables,
            reachable_timesync_sources,
            link_capabilities,
        }
    }

    pub(super) fn prepare_address_record(
        st: &RouterInner,
        ad: &discovery::AddressAdvertisement,
        now_ms: u64,
    ) -> TelemetryResult<PreparedAddressRecords> {
        let remote = AddressBookEntry {
            hostname: Arc::from(ad.hostname.as_str()),
            address: ad.address,
            requested_address: ad.requested_address,
            mode: Self::address_mode_from_code(ad.mode, ad.requested_address),
            birth_ms: ad.birth_ms,
            owner_hash: ad.owner_hash,
            last_seen_ms: now_ms,
        };
        let peer = if st
            .address_book
            .get(ad.hostname.as_str())
            .is_some_and(|entry| entry.owner_hash == ad.owner_hash)
        {
            None
        } else {
            Some(crate::peer_record::try_box(remote.clone())?)
        };
        let local = &st.local_address;
        let moves_local = remote.owner_hash != local.owner_hash
            && ((remote.hostname == local.hostname
                && Self::identity_winner_pref(&remote) > Self::identity_winner_pref(local))
                || (remote.address == local.address
                    && Self::address_winner_pref(&remote) > Self::address_winner_pref(local)));
        let spare = if moves_local && !st.address_book.contains_key(local.hostname.as_ref()) {
            Some(crate::peer_record::try_box(local.clone())?)
        } else {
            None
        };
        Ok(PreparedAddressRecords { peer, local: spare })
    }

    #[cfg(all(feature = "timesync", test))]
    pub(super) fn ingest_address_advertisement(
        &self,
        ad: discovery::AddressAdvertisement,
    ) -> TelemetryResult<bool> {
        let prepared = Self::prepare_address_record(&self.state.lock(), &ad, self.clock.now_ms())?;
        self.ingest_prepared_address(ad, prepared)
    }

    pub(super) fn ingest_prepared_address(
        &self,
        ad: discovery::AddressAdvertisement,
        prepared: PreparedAddressRecords,
    ) -> TelemetryResult<bool> {
        let PreparedAddressRecords {
            peer: mut fresh_peer,
            local: mut local_spare,
        } = prepared;
        let now_ms = self.clock.now_ms();
        let mut remote = match fresh_peer.as_ref() {
            Some(record) => record.as_ref().clone(),
            None => AddressBookEntry {
                hostname: Arc::from(ad.hostname.as_str()),
                address: ad.address,
                requested_address: ad.requested_address,
                mode: Self::address_mode_from_code(ad.mode, ad.requested_address),
                birth_ms: ad.birth_ms,
                owner_hash: ad.owner_hash,
                last_seen_ms: now_ms,
            },
        };
        remote.last_seen_ms = now_ms;
        let mut change = None;
        let mut changed = false;
        {
            let mut st = self.state.lock();
            #[cfg(feature = "std")]
            st.invalidate_prepared_p2p();
            let local = st.local_address.clone();
            // Cold storage was reserved before publishing this packet's route.
            // A concurrent identity change must retry instead of allocating
            // after route commit or reusing another owner's identity record.
            if fresh_peer.is_none()
                && !st
                    .address_book
                    .get(remote.hostname.as_ref())
                    .is_some_and(|entry| entry.owner_hash == remote.owner_hash)
            {
                return Err(TelemetryError::Io("peer identity changed"));
            }
            let hostname_conflict =
                remote.hostname == local.hostname && remote.owner_hash != local.owner_hash;
            let address_conflict =
                remote.address == local.address && remote.owner_hash != local.owner_hash;

            if hostname_conflict
                && Self::identity_winner_pref(&remote) > Self::identity_winner_pref(&local)
            {
                let mut next = local.clone();
                next.hostname = Arc::from(Self::unique_hostname_locked(
                    &st,
                    local.hostname.as_ref(),
                    local.owner_hash,
                ));
                change = Some(self.update_local_identity_locked(
                    &mut st,
                    next,
                    AddressChangeReason::HostnameConflict,
                    local_spare.take(),
                )?);
                changed = true;
            } else if address_conflict
                && Self::address_winner_pref(&remote) > Self::address_winner_pref(&local)
            {
                let mut next = local.clone();
                let seed = next
                    .requested_address
                    .max(Self::fallback_address_for_hostname(next.hostname.as_ref()));
                next.address = Self::allocate_free_address_locked(&st, seed);
                let reason = match next.mode {
                    AddressAssignmentMode::Static(_) => AddressChangeReason::StaticConflict,
                    AddressAssignmentMode::Requested(_) => AddressChangeReason::RequestedConflict,
                    AddressAssignmentMode::Dynamic => AddressChangeReason::DynamicConflict,
                };
                change = Some(self.update_local_identity_locked(
                    &mut st,
                    next,
                    reason,
                    local_spare.take(),
                )?);
                changed = true;
            } else if hostname_conflict {
                remote.hostname = Arc::from(Self::unique_hostname_locked(
                    &st,
                    remote.hostname.as_ref(),
                    remote.owner_hash,
                ));
                changed = true;
            } else if address_conflict {
                let seed = remote
                    .requested_address
                    .max(Self::fallback_address_for_hostname(
                        remote.hostname.as_ref(),
                    ));
                remote.address = Self::allocate_free_address_locked(&st, seed);
                changed = true;
            }

            let mut record = fresh_peer.take().unwrap_or_else(|| {
                st.address_book
                    .remove(ad.hostname.as_str())
                    .expect("known peer remains present")
            });
            // A peer that moved releases the address it held.
            let (old_address, old_hostname) = (record.address, record.hostname.clone());
            *record = remote.clone();
            if old_address != remote.address
                && st
                    .address_by_value
                    .get(&old_address)
                    .is_some_and(|holder| holder.as_str() == old_hostname.as_ref())
            {
                st.address_by_value.remove(&old_address);
            }
            st.address_by_value.remove(&remote.address);
            st.address_by_value
                .insert(remote.address, String::from(&*remote.hostname));
            st.address_book
                .insert(String::from(&*remote.hostname), record);
        }
        if let Some(change) = change {
            self.notify_address_change(change)?;
        }
        Ok(changed)
    }

    #[inline]
    fn is_end_to_end_ack_sender(sender: &str) -> bool {
        sender == Self::END_TO_END_ACK_SENDER || sender.starts_with(Self::END_TO_END_ACK_PREFIX)
    }

    fn decode_end_to_end_ack_sender_hash(sender: &str) -> Option<u64> {
        if let Some(ack_sender) = sender.strip_prefix(Self::END_TO_END_ACK_PREFIX)
            && !ack_sender.is_empty()
        {
            return Some(Self::sender_hash(ack_sender));
        }
        None
    }

    /// Return the stable destination key carried by an end-to-end ACK.
    ///
    /// Compact embedded headers encode senders as numeric addresses, so the legacy
    /// `E2EACK:<hostname>` marker cannot survive a firmware hop. New ACKs carry the acknowledging
    /// owner's hash in their frozen target contract; marker decoding remains for older peers.
    pub(super) fn end_to_end_ack_sender_hash(pkt: &Packet) -> Option<u64> {
        if pkt.data_type() != DataType::ReliableAck {
            return None;
        }
        pkt.wire_target_senders()
            .first()
            .copied()
            .or_else(|| Self::decode_end_to_end_ack_sender_hash(pkt.sender()))
    }

    pub(super) fn is_end_to_end_ack_packet(pkt: &Packet) -> bool {
        Self::end_to_end_ack_sender_hash(pkt).is_some()
            && Self::decode_end_to_end_reliable_ack(pkt.payload()).is_ok()
    }

    pub(super) fn encode_end_to_end_ack_sender(&self) -> String {
        let sender = self.sender_arc();
        crate::diag_text::concat(&[Self::END_TO_END_ACK_PREFIX, &sender])
    }

    pub(super) fn is_end_to_end_destination_sender(&self, sender: &str) -> bool {
        sender != self.sender_arc().as_ref() && !Self::is_end_to_end_ack_sender(sender)
    }
}
