//! Address book, P2P port/stream API and address assignment.

use super::*;

impl Router {
    #[inline]
    pub(super) fn sender_arc(&self) -> Arc<str> {
        self.sender.lock().clone()
    }

    #[inline]
    pub fn sender(&self) -> Arc<str> {
        self.sender_arc()
    }

    pub fn current_address(&self) -> NodeAddress {
        self.state.lock().local_address.address
    }

    pub fn hostname(&self) -> Arc<str> {
        self.sender_arc()
    }

    /// Change the preferred discovery master at runtime.
    ///
    /// Passing `None` or an empty hostname restores topology-based election.
    /// This does not alter time-sync leadership or source priority.
    pub fn set_preferred_discovery_master(&self, hostname: Option<&str>) {
        {
            let preferred = hostname
                .filter(|value| !value.is_empty())
                .map(Arc::<str>::from);
            let mut st = self.state.lock();
            if st.preferred_discovery_master != preferred {
                st.preferred_discovery_master = preferred;
                Self::note_discovery_topology_change_locked(&mut st, self.clock.now_ms());
            }
        }
    }

    /// Return the currently configured preferred discovery master.
    pub fn preferred_discovery_master(&self) -> Option<Arc<str>> {
        self.state.lock().preferred_discovery_master.clone()
    }

    /// Match a packet sender to an expected literal hostname without allocating.
    ///
    /// Literal names compare exactly. Numeric `@addr:<u32>` aliases must resolve
    /// through retained assigned-address or collision-aware compact identity
    /// metadata; unknown or ambiguous aliases never match by hash alone.
    /// Existing explicit assigned-address precedence is preserved; this does
    /// not add stronger cross-namespace ambiguity or authenticity guarantees.
    /// Empty names, malformed aliases and embedded NULs fail closed. This is
    /// routing identity attribution, not packet authentication.
    pub fn sender_matches_hostname(&self, sender: &str, expected_hostname: &str) -> bool {
        if sender.is_empty()
            || expected_hostname.is_empty()
            || sender.contains('\0')
            || expected_hostname.contains('\0')
            || expected_hostname.starts_with("@addr:")
        {
            return false;
        }
        let Some(value) = sender.strip_prefix("@addr:") else {
            return sender == expected_hostname;
        };
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        let Ok(address) = value.parse::<u32>() else {
            return false;
        };
        let state = self.state.lock();
        Self::hostname_for_address_borrowed_locked(&state, address) == Some(expected_hostname)
    }

    /// Like `sender_matches_hostname`, for a fixed station name a receiver
    /// checks by its literal name (a primary "STATION_A", a backup "STATION_B"), with one
    /// narrow addition: a compact sender equal to the station name's
    /// deterministic identity (`packet::sender_address_u32`) matches when the
    /// receiver knows no other identity for that address. A board behind a
    /// relay may never have learned a station's address (it rebooted, or never
    /// heard the station before it went out of reach); without this it
    /// refused a backup station takeover's commands while the relay accepted them.
    ///
    /// An address assigned to any name still decides alone, and if any other
    /// name the receiver knows (address book or discovery) has the same
    /// compact identity the match fails closed. Like every name match, this
    /// is identification, not authentication. Does not allocate.
    pub fn sender_matches_station(&self, sender: &str, station: &str) -> bool {
        if sender.is_empty()
            || station.is_empty()
            || sender.contains('\0')
            || station.contains('\0')
            || station.starts_with("@addr:")
        {
            return false;
        }
        let Some(value) = sender.strip_prefix("@addr:") else {
            return sender == station;
        };
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        let Ok(address) = value.parse::<u32>() else {
            return false;
        };
        let state = self.state.lock();
        if let Some(hostname) = state.address_by_value.get(&address) {
            return hostname.as_str() == station;
        }
        sender_address_u32(station) == address
            && !Self::other_name_has_address_locked(&state, address, station)
    }

    /// Whether a name other than `station` that this router knows (address
    /// book or discovery, the names `hostname_for_address_borrowed_locked`
    /// considers) has the compact identity `address`.
    fn other_name_has_address_locked(
        st: &RouterInner,
        address: NodeAddress,
        station: &str,
    ) -> bool {
        let other =
            |candidate: &str| candidate != station && sender_address_u32(candidate) == address;
        for route in st.discovery_routes.values() {
            for (announcer, state) in &route.announcers {
                if other(announcer) {
                    return true;
                }
                for board in state.topology_boards.iter() {
                    if other(&board.sender_id) || board.connections.iter().any(|peer| other(peer)) {
                        return true;
                    }
                }
            }
        }
        st.address_book
            .values()
            .any(|entry| other(entry.hostname.as_ref()))
    }

    pub fn address_book(&self) -> Vec<AddressBookEntry> {
        self.state
            .lock()
            .address_book
            .values()
            .map(|entry| entry.as_ref().clone())
            .collect()
    }

    pub fn resolve_hostname(&self, hostname: &str) -> Option<AddressBookEntry> {
        let now_ms = self.clock.now_ms();
        let mut st = self.state.lock();
        if Self::prune_discovery_routes_locked(&mut st, now_ms) {
            Self::note_discovery_topology_change_locked(&mut st, now_ms);
        }
        if let Some(entry) = st.address_book.get(hostname) {
            return Some(entry.as_ref().clone());
        }
        // Address advertisements are link-local, but topology names cross
        // routers. Mirror resolve_address's topology-only identity support so
        // named P2P messages/OTA streams can reach those downstream devices.
        // Never invent a target merely because an application requested it;
        // the retained topology must resolve its compact identity uniquely.
        let address = sender_address_u32(hostname);
        if Self::hostname_for_address_locked(&st, address).as_deref() != Some(hostname) {
            return None;
        }
        Some(AddressBookEntry {
            hostname: Arc::from(hostname),
            address,
            requested_address: 0,
            mode: AddressAssignmentMode::Dynamic,
            birth_ms: 0,
            owner_hash: Self::sender_hash(hostname),
            last_seen_ms: now_ms,
        })
    }

    pub fn resolve_address(&self, address: NodeAddress) -> Option<AddressBookEntry> {
        let st = self.state.lock();
        let direct = st
            .address_by_value
            .get(&address)
            .and_then(|hostname| st.address_book.get(hostname))
            .map(|entry| entry.as_ref().clone());
        if direct.is_some() {
            return direct;
        }

        let hostname = Self::hostname_for_address_locked(&st, address)?;
        if let Some(entry) = st.address_book.get(&hostname) {
            return Some(entry.as_ref().clone());
        }

        // A topology-only remote has no DHCP-style address record on this
        // link. Return a compact-address identity entry; callers that need to
        // route to it still use discovery, while telemetry consumers can use
        // the stable hostname immediately.
        let hostname: Arc<str> = Arc::from(hostname);
        Some(AddressBookEntry {
            hostname: hostname.clone(),
            address,
            requested_address: 0,
            mode: AddressAssignmentMode::Dynamic,
            birth_ms: 0,
            owner_hash: Self::sender_hash(hostname.as_ref()),
            last_seen_ms: self.clock.now_ms(),
        })
    }

    pub fn bind_p2p_port<F>(&self, port: P2pPort, f: F) -> TelemetryResult<()>
    where
        F: Fn(P2pMessage<'_>) -> TelemetryResult<()> + Send + Sync + 'static,
    {
        if port == 0 {
            return Err(TelemetryError::BadArg);
        }
        let mut st = self.state.lock();
        st.local_services
            .as_mut()
            .expect("local services enabled")
            .p2p_port_handlers
            .entry(port)
            .or_default()
            .push(P2pPortHandler {
                handler: Arc::new(f),
            });
        Ok(())
    }

    pub fn clear_p2p_port(&self, port: P2pPort) {
        self.state
            .lock()
            .local_services
            .as_mut()
            .expect("local services enabled")
            .p2p_port_handlers
            .remove(&port);
    }

    pub fn bind_p2p_stream_port<F>(&self, port: P2pPort, f: F) -> TelemetryResult<()>
    where
        F: Fn(P2pStreamEvent<'_>) -> TelemetryResult<()> + Send + Sync + 'static,
    {
        if port == 0 {
            return Err(TelemetryError::BadArg);
        }
        let mut st = self.state.lock();
        st.local_services
            .as_mut()
            .expect("local services enabled")
            .p2p_stream_handlers
            .entry(port)
            .or_default()
            .push(P2pStreamHandler {
                handler: Arc::new(f),
            });
        Ok(())
    }

    pub fn clear_p2p_stream_port(&self, port: P2pPort) {
        self.state
            .lock()
            .local_services
            .as_mut()
            .expect("local services enabled")
            .p2p_stream_handlers
            .remove(&port);
    }

    fn send_p2p_to_entry(
        &self,
        dst: AddressBookEntry,
        dst_port: P2pPort,
        src_port: P2pPort,
        payload: &[u8],
    ) -> TelemetryResult<()> {
        self.send_p2p_message_to_entry(dst, dst_port, src_port, payload, false)
    }

    /// Send a stream section from [`Self::encode_p2p_stream_payload`].
    pub(super) fn send_p2p_stream_to_entry(
        &self,
        dst: AddressBookEntry,
        dst_port: P2pPort,
        src_port: P2pPort,
        section: &[u8],
    ) -> TelemetryResult<()> {
        self.send_p2p_message_to_entry(dst, dst_port, src_port, section, true)
    }

    /// Send a raw stream section to a hostname (tests forge stream frames).
    #[cfg(test)]
    pub(super) fn send_p2p_stream_to_hostname(
        &self,
        hostname: &str,
        dst_port: P2pPort,
        src_port: P2pPort,
        section: &[u8],
    ) -> TelemetryResult<()> {
        let dst = self
            .resolve_hostname(hostname)
            .ok_or(TelemetryError::BadArg)?;
        self.send_p2p_stream_to_entry(dst, dst_port, src_port, section)
    }

    fn send_p2p_message_to_entry(
        &self,
        dst: AddressBookEntry,
        dst_port: P2pPort,
        src_port: P2pPort,
        payload: &[u8],
        stream_section: bool,
    ) -> TelemetryResult<()> {
        if dst_port == 0 {
            return Err(TelemetryError::BadArg);
        }
        let local = self.state.lock().local_address.clone();
        let payload = Self::encode_p2p_message(
            local.hostname.as_ref(),
            local.address,
            src_port,
            dst_port,
            payload,
            stream_section,
        )?;
        let pkt = Packet::new(
            DataType::P2pMessage,
            &[DataEndpoint::Discovery],
            local.hostname.as_ref(),
            self.packet_timestamp_ms(),
            crate::shared_bytes::convert(payload),
        )?;
        let target = Self::sender_hash(dst.hostname.as_ref());
        let item = self.attach_wire_contract_to_item(RouterItem::Packet(pkt.clone()), &[target])?;
        if target == Self::sender_hash(self.sender_arc().as_ref()) {
            self.dispatch_p2p_packet(&pkt)?;
            return Ok(());
        }
        self.tx_item_impl(RouterTxItem::Broadcast(item), true, false)
    }

    pub fn send_p2p_to_hostname(
        &self,
        hostname: &str,
        dst_port: P2pPort,
        src_port: P2pPort,
        payload: &[u8],
    ) -> TelemetryResult<()> {
        let dst = self
            .resolve_hostname(hostname)
            .ok_or(TelemetryError::BadArg)?;
        self.send_p2p_to_entry(dst, dst_port, src_port, payload)
    }

    pub fn send_p2p_to_address(
        &self,
        address: NodeAddress,
        dst_port: P2pPort,
        src_port: P2pPort,
        payload: &[u8],
    ) -> TelemetryResult<()> {
        let dst = self
            .resolve_address(address)
            .ok_or(TelemetryError::BadArg)?;
        self.send_p2p_to_entry(dst, dst_port, src_port, payload)
    }

    pub(super) fn open_p2p_stream_to_entry(
        &self,
        dst: AddressBookEntry,
        dst_port: P2pPort,
        src_port: P2pPort,
    ) -> TelemetryResult<P2pStreamId> {
        if dst_port == 0 || src_port == 0 {
            return Err(TelemetryError::BadArg);
        }
        let stream_id = {
            let mut st = self.state.lock();
            let peer_address_bound = Self::p2p_target_address_bound_locked(&st, &dst)
                .ok_or(TelemetryError::Io("p2p target identity changed"))?;
            let stream_id = Self::allocate_p2p_stream_id_locked(&mut st);
            if stream_id == 0 {
                return Err(TelemetryError::Io("p2p stream id exhausted"));
            }
            st.local_services
                .as_mut()
                .expect("local services enabled")
                .p2p_stream_sessions
                .insert(
                    stream_id,
                    P2pStreamSession {
                        peer_hostname: dst.hostname.clone(),
                        peer_address: dst.address,
                        local_port: src_port,
                        peer_port: dst_port,
                        peer_stream_id: 0,
                        next_sequence: 1,
                        connected: false,
                        peer_address_bound,
                    },
                );
            stream_id
        };
        let payload = Self::encode_p2p_stream_payload(P2P_STREAM_SYN, stream_id, 0, 0, &[])?;
        self.send_p2p_stream_to_entry(dst, dst_port, src_port, &payload)?;
        Ok(stream_id)
    }

    pub fn open_p2p_stream_to_hostname(
        &self,
        hostname: &str,
        dst_port: P2pPort,
        src_port: P2pPort,
    ) -> TelemetryResult<P2pStreamId> {
        let dst = self
            .resolve_hostname(hostname)
            .ok_or(TelemetryError::BadArg)?;
        self.open_p2p_stream_to_entry(dst, dst_port, src_port)
    }

    pub fn open_p2p_stream_to_address(
        &self,
        address: NodeAddress,
        dst_port: P2pPort,
        src_port: P2pPort,
    ) -> TelemetryResult<P2pStreamId> {
        let dst = self
            .resolve_address(address)
            .ok_or(TelemetryError::BadArg)?;
        self.open_p2p_stream_to_entry(dst, dst_port, src_port)
    }

    fn send_p2p_stream_control(
        &self,
        stream_id: P2pStreamId,
        flags: u8,
        payload: &[u8],
    ) -> TelemetryResult<()> {
        let (dst, dst_port, src_port, peer_stream_id, seq, refresh_syn) = {
            let mut st = self.state.lock();
            #[cfg(feature = "std")]
            st.invalidate_prepared_p2p();
            let Some(session) = st
                .local_services
                .as_mut()
                .expect("local services enabled")
                .p2p_stream_sessions
                .get_mut(&stream_id)
            else {
                return Err(TelemetryError::BadArg);
            };
            let peer_hostname = session.peer_hostname.clone();
            let peer_address = session.peer_address;
            let peer_port = session.peer_port;
            let local_port = session.local_port;
            let peer_stream_id = session.peer_stream_id;
            let refresh_syn = peer_stream_id == 0 && flags & P2P_STREAM_SYN == 0;
            let seq = session.next_sequence;
            session.next_sequence = session.next_sequence.wrapping_add(1).max(1);
            let dst = st
                .address_book
                .get(peer_hostname.as_ref())
                .map(|entry| entry.as_ref().clone())
                .unwrap_or(AddressBookEntry {
                    hostname: peer_hostname.clone(),
                    address: peer_address,
                    requested_address: peer_address,
                    mode: AddressAssignmentMode::Dynamic,
                    birth_ms: self.clock.now_ms(),
                    owner_hash: Self::sender_hash(peer_hostname.as_ref()),
                    last_seen_ms: self.clock.now_ms(),
                });
            (dst, peer_port, local_port, peer_stream_id, seq, refresh_syn)
        };
        if refresh_syn {
            let syn_payload =
                Self::encode_p2p_stream_payload(P2P_STREAM_SYN, stream_id, 0, 0, &[])?;
            self.send_p2p_stream_to_entry(dst.clone(), dst_port, src_port, &syn_payload)?;
        }
        let stream_payload =
            Self::encode_p2p_stream_payload(flags, stream_id, peer_stream_id, seq, payload)?;
        self.send_p2p_stream_to_entry(dst, dst_port, src_port, &stream_payload)?;
        if flags & (P2P_STREAM_FIN | P2P_STREAM_RST) != 0 {
            let mut state = self.state.lock();
            #[cfg(feature = "std")]
            state.invalidate_prepared_p2p();
            state
                .local_services
                .as_mut()
                .expect("local services enabled")
                .p2p_stream_sessions
                .remove(&stream_id);
        }
        Ok(())
    }

    pub fn send_p2p_stream(&self, stream_id: P2pStreamId, payload: &[u8]) -> TelemetryResult<()> {
        self.send_p2p_stream_control(stream_id, P2P_STREAM_DATA, payload)
    }

    pub fn close_p2p_stream(&self, stream_id: P2pStreamId) -> TelemetryResult<()> {
        self.send_p2p_stream_control(stream_id, P2P_STREAM_FIN, &[])
    }

    pub fn reset_p2p_stream(&self, stream_id: P2pStreamId) -> TelemetryResult<()> {
        self.send_p2p_stream_control(stream_id, P2P_STREAM_RST, &[])
    }

    pub fn set_sender<S: AsRef<str>>(&self, sender: S) {
        let hostname: Arc<str> = Arc::from(sender.as_ref());
        if !self.cfg.role.local_services() {
            // A transparent relay renames its protocol sender without claiming
            // a local application address or changing accepted wire owners.
            {
                let mut st = self.state.lock();
                st.local_sender_hash = Self::sender_hash(hostname.as_ref());
                st.own_source = crate::packet::sender_address_u32(hostname.as_ref());
                #[cfg(feature = "cryptography")]
                self.e2e_sealer.store(st.own_source, Ordering::Relaxed);
            }
            *self.sender.lock() = hostname;
            return;
        }
        let mut st = self.state.lock();
        let mut local = st.local_address.clone();
        local.hostname = hostname.clone();
        local.owner_hash = Self::sender_hash(hostname.as_ref());
        if matches!(local.mode, AddressAssignmentMode::Dynamic) {
            local.address = Self::fallback_address_for_hostname(hostname.as_ref());
            local.requested_address = 0;
        }
        let Ok(change) = self.update_local_identity_locked(
            &mut st,
            local,
            AddressChangeReason::Configured,
            None,
        ) else {
            return;
        };
        drop(st);
        let _ = self.notify_address_change(change);
    }

    pub fn set_address_assignment(
        &self,
        mode: AddressAssignmentMode,
    ) -> TelemetryResult<AddressChange> {
        let mut st = self.state.lock();
        let mut local = st.local_address.clone();
        local.mode = mode;
        local.requested_address = mode.requested_address();
        local.address = match mode {
            AddressAssignmentMode::Dynamic => {
                Self::fallback_address_for_hostname(local.hostname.as_ref())
            }
            AddressAssignmentMode::Requested(address) | AddressAssignmentMode::Static(address) => {
                if address == 0 {
                    1
                } else {
                    address
                }
            }
        };
        let spare = if st
            .address_book
            .contains_key(st.local_address.hostname.as_ref())
        {
            None
        } else {
            let record = crate::peer_record::try_box(st.local_address.clone())?;
            Some(record)
        };
        let change = self.update_local_identity_locked(
            &mut st,
            local,
            AddressChangeReason::Configured,
            spare,
        )?;
        drop(st);
        self.notify_address_change(change.clone())?;
        Ok(change)
    }
}
