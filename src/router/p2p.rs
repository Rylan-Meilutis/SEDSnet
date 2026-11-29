//! P2P message and stream encoding, decoding and dispatch.

use super::*;

impl Router {
    /// P2P message (format version 2):
    /// `tag | ULEB dst port | ULEB src port | src address u32 LE |
    /// ULEB hostname length | hostname | body`. The body runs to the end of
    /// the packet payload. `stream_section` (from
    /// [`Self::encode_p2p_stream_payload`]) makes it a stream frame: its flags
    /// byte joins the tag and its fields follow the hostname.
    pub(super) fn encode_p2p_message(
        src_hostname: &str,
        src_address: NodeAddress,
        src_port: P2pPort,
        dst_port: P2pPort,
        payload: &[u8],
        stream_section: bool,
    ) -> TelemetryResult<crate::SharedBytes> {
        let (tag, body) = if stream_section {
            let (&flags, rest) = payload
                .split_first()
                .ok_or(TelemetryError::Pack("p2p stream frame empty"))?;
            if flags & !P2P_STREAM_FLAGS_MASK != 0 {
                return Err(TelemetryError::Pack("p2p stream flags"));
            }
            (P2P_MESSAGE_TAG | P2P_MESSAGE_STREAM | flags, rest)
        } else {
            (P2P_MESSAGE_TAG, payload)
        };
        let mut out = Vec::with_capacity(
            14usize
                .saturating_add(src_hostname.len())
                .saturating_add(body.len()),
        );
        out.push(tag);
        write_uleb128_local(u64::from(dst_port), &mut out);
        write_uleb128_local(u64::from(src_port), &mut out);
        out.extend_from_slice(&src_address.to_le_bytes());
        write_uleb128_local(src_hostname.len() as u64, &mut out);
        out.extend_from_slice(src_hostname.as_bytes());
        out.extend_from_slice(body);
        Ok(out.into())
    }

    /// A plain (non-stream) P2P message.
    #[cfg(test)]
    pub(super) fn encode_p2p_payload(
        src_hostname: &str,
        src_address: NodeAddress,
        src_port: P2pPort,
        dst_port: P2pPort,
        payload: &[u8],
    ) -> TelemetryResult<crate::SharedBytes> {
        Self::encode_p2p_message(
            src_hostname,
            src_address,
            src_port,
            dst_port,
            payload,
            false,
        )
    }

    /// A P2P stream frame carrying `section` from
    /// [`Self::encode_p2p_stream_payload`].
    #[cfg(any(test, feature = "std"))]
    pub(super) fn encode_p2p_stream_message(
        src_hostname: &str,
        src_address: NodeAddress,
        src_port: P2pPort,
        dst_port: P2pPort,
        section: &[u8],
    ) -> TelemetryResult<crate::SharedBytes> {
        Self::encode_p2p_message(src_hostname, src_address, src_port, dst_port, section, true)
    }

    pub(super) fn decode_p2p_payload(payload: &[u8]) -> TelemetryResult<P2pDecoded<'_>> {
        const SHORT: TelemetryError = TelemetryError::Unpack("p2p frame short");
        let (&tag, _) = payload.split_first().ok_or(SHORT)?;
        if tag & P2P_MESSAGE_VERSION_MASK != P2P_MESSAGE_TAG {
            return Err(TelemetryError::Unpack("p2p frame version"));
        }
        let stream_flags = if tag & P2P_MESSAGE_STREAM != 0 {
            Some(tag & P2P_STREAM_FLAGS_MASK)
        } else if tag & P2P_STREAM_FLAGS_MASK != 0 {
            return Err(TelemetryError::Unpack("p2p frame version"));
        } else {
            None
        };
        let mut off = 1usize;
        let port = |off: &mut usize| -> TelemetryResult<P2pPort> {
            P2pPort::try_from(read_uleb128_local(payload, off).map_err(|_| SHORT)?)
                .map_err(|_| TelemetryError::Unpack("p2p port"))
        };
        let destination_port = port(&mut off)?;
        let source_port = port(&mut off)?;
        let address = payload.get(off..off + 4).ok_or(SHORT)?;
        let source_address = u32::from_le_bytes(address.try_into().expect("4-byte address"));
        off += 4;
        let host_len = usize::try_from(read_uleb128_local(payload, &mut off).map_err(|_| SHORT)?)
            .map_err(|_| TelemetryError::Unpack("p2p frame length"))?;
        let host_end = off
            .checked_add(host_len)
            .filter(|&end| end <= payload.len())
            .ok_or(TelemetryError::Unpack("p2p frame length"))?;
        let source_hostname = core::str::from_utf8(&payload[off..host_end])
            .map_err(|_| TelemetryError::Unpack("p2p hostname utf8"))?;
        Ok(P2pDecoded {
            source_hostname,
            source_address,
            source_port,
            destination_port,
            stream_flags,
            payload: &payload[host_end..],
        })
    }

    /// The stream section a P2P stream frame carries:
    /// `flags | ULEB src stream id | ULEB dst stream id | ULEB sequence | body`.
    /// [`Self::encode_p2p_stream_message`] moves `flags` into the message tag;
    /// the body runs to the end of the packet payload.
    pub(super) fn encode_p2p_stream_payload(
        flags: u8,
        source_stream_id: P2pStreamId,
        destination_stream_id: P2pStreamId,
        sequence: u32,
        payload: &[u8],
    ) -> TelemetryResult<crate::SharedBytes> {
        if flags & !P2P_STREAM_FLAGS_MASK != 0 {
            return Err(TelemetryError::Pack("p2p stream flags"));
        }
        let mut out = Vec::with_capacity(16usize.saturating_add(payload.len()));
        out.push(flags);
        write_uleb128_local(u64::from(source_stream_id), &mut out);
        write_uleb128_local(u64::from(destination_stream_id), &mut out);
        write_uleb128_local(u64::from(sequence), &mut out);
        out.extend_from_slice(payload);
        Ok(out.into())
    }

    pub(super) fn decode_p2p_stream_payload<'a>(
        message: &P2pDecoded<'a>,
    ) -> TelemetryResult<Option<P2pStreamDecoded<'a>>> {
        let Some(flags) = message.stream_flags else {
            return Ok(None);
        };
        let payload = message.payload;
        let mut off = 0usize;
        let mut field = || -> TelemetryResult<u32> {
            u32::try_from(
                read_uleb128_local(payload, &mut off)
                    .map_err(|_| TelemetryError::Unpack("p2p stream frame short"))?,
            )
            .map_err(|_| TelemetryError::Unpack("p2p stream frame field"))
        };
        let source_stream_id = field()?;
        let destination_stream_id = field()?;
        let sequence = field()?;
        Ok(Some(P2pStreamDecoded {
            flags,
            source_stream_id,
            destination_stream_id,
            sequence,
            payload: &payload[off..],
        }))
    }

    pub(super) fn allocate_p2p_stream_id_locked(st: &mut RouterInner) -> P2pStreamId {
        #[cfg(feature = "std")]
        st.invalidate_prepared_p2p();
        for _ in 0..u32::MAX {
            let id = st
                .local_services
                .as_ref()
                .expect("local services enabled")
                .next_p2p_stream_id
                .max(1);
            st.local_services
                .as_mut()
                .expect("local services enabled")
                .next_p2p_stream_id = st
                .local_services
                .as_ref()
                .expect("local services enabled")
                .next_p2p_stream_id
                .wrapping_add(1)
                .max(1);
            if !st
                .local_services
                .as_ref()
                .expect("local services enabled")
                .p2p_stream_sessions
                .contains_key(&id)
            {
                return id;
            }
        }
        0
    }

    pub(super) fn dispatch_p2p_packet(&self, pkt: &Packet) -> TelemetryResult<()> {
        if pkt.data_type() != DataType::P2pMessage {
            return Ok(());
        }
        let decoded = Self::decode_p2p_payload(pkt.payload())?;
        if let Some(stream) = Self::decode_p2p_stream_payload(&decoded)? {
            // Routing attribution consistency only, never authentication. A
            // compact alias must resolve through the existing unique matcher.
            if !self.sender_matches_hostname(pkt.sender(), decoded.source_hostname) {
                return Ok(());
            }
            return self.dispatch_p2p_stream_frame(&decoded, &stream);
        }
        let handlers = {
            let st = self.state.lock();
            st.local_services
                .as_ref()
                .expect("local services enabled")
                .p2p_port_handlers
                .get(&decoded.destination_port)
                .cloned()
                .unwrap_or_default()
        };
        for handler in handlers {
            (handler.handler)(P2pMessage {
                source_hostname: decoded.source_hostname,
                source_address: decoded.source_address,
                source_port: decoded.source_port,
                destination_port: decoded.destination_port,
                payload: decoded.payload,
            })?;
        }
        Ok(())
    }

    // Caller owns core. Missing assigned-address metadata is provisional only
    // when the retained, collision-aware topology positively identifies it.
    pub(super) fn p2p_target_address_bound_locked(
        st: &RouterInner,
        peer: &AddressBookEntry,
    ) -> Option<bool> {
        if let Some(current) = st.address_book.get(peer.hostname.as_ref()) {
            return (current.as_ref() == peer).then_some(true);
        }
        let compact = sender_address_u32(peer.hostname.as_ref());
        (peer.address == compact
            && Self::hostname_for_address_borrowed_locked(st, compact)
                == Some(peer.hostname.as_ref()))
        .then_some(false)
    }

    fn p2p_session_tuple_matches(
        st: &RouterInner,
        session: &P2pStreamSession,
        message: &P2pDecoded<'_>,
    ) -> bool {
        let address_matches = if session.peer_address_bound {
            session.peer_address == message.source_address
        } else {
            // A newly learned assigned address constrains even the first
            // handshake. Address zero remains an ordinary declared address.
            st.address_book
                .get(session.peer_hostname.as_ref())
                .is_none_or(|known| known.address == message.source_address)
        };
        session.peer_hostname.as_ref() == message.source_hostname
            && address_matches
            && session.peer_port == message.source_port
            && session.local_port == message.destination_port
    }

    fn dispatch_p2p_stream_frame(
        &self,
        msg: &P2pDecoded<'_>,
        frame: &P2pStreamDecoded<'_>,
    ) -> TelemetryResult<()> {
        let mut events: Vec<PendingP2pStreamEvent> = Vec::new();
        let mut reply: Option<(AddressBookEntry, P2pPort, P2pPort, crate::SharedBytes)> = None;
        {
            let mut st = self.state.lock();
            if frame.flags & P2P_STREAM_SYN != 0 && frame.flags & P2P_STREAM_ACK == 0 {
                let peer_hostname: Arc<str> = Arc::from(msg.source_hostname);
                let existing_id = st
                    .local_services
                    .as_ref()
                    .expect("local services enabled")
                    .p2p_stream_sessions
                    .iter()
                    .find_map(|(id, session)| {
                        (session.peer_stream_id == frame.source_stream_id
                            && session.local_port == msg.destination_port
                            && session.peer_port == msg.source_port
                            && session.peer_address == msg.source_address
                            && session.peer_hostname.as_ref() == msg.source_hostname)
                            .then_some(*id)
                    });
                let local_id = if let Some(local_id) = existing_id {
                    local_id
                } else {
                    let local_id = Self::allocate_p2p_stream_id_locked(&mut st);
                    if local_id == 0 {
                        return Err(TelemetryError::Io("p2p stream id exhausted"));
                    }
                    st.local_services
                        .as_mut()
                        .expect("local services enabled")
                        .p2p_stream_sessions
                        .insert(
                            local_id,
                            P2pStreamSession {
                                peer_hostname: peer_hostname.clone(),
                                peer_address: msg.source_address,
                                local_port: msg.destination_port,
                                peer_port: msg.source_port,
                                peer_stream_id: frame.source_stream_id,
                                next_sequence: 1,
                                connected: true,
                                peer_address_bound: true,
                            },
                        );
                    let handlers = st
                        .local_services
                        .as_ref()
                        .expect("local services enabled")
                        .p2p_stream_handlers
                        .get(&msg.destination_port)
                        .cloned()
                        .unwrap_or_default();
                    events.push(PendingP2pStreamEvent {
                        handlers,
                        kind: P2pStreamEventKind::Accepted,
                        stream_id: local_id,
                        peer_stream_id: frame.source_stream_id,
                        peer_hostname: peer_hostname.clone(),
                        peer_address: msg.source_address,
                        local_port: msg.destination_port,
                        peer_port: msg.source_port,
                    });
                    local_id
                };
                let dst = st
                    .address_book
                    .get(msg.source_hostname)
                    .map(|entry| entry.as_ref().clone())
                    .unwrap_or(AddressBookEntry {
                        hostname: peer_hostname,
                        address: msg.source_address,
                        requested_address: msg.source_address,
                        mode: AddressAssignmentMode::Dynamic,
                        birth_ms: self.clock.now_ms(),
                        owner_hash: Self::sender_hash(msg.source_hostname),
                        last_seen_ms: self.clock.now_ms(),
                    });
                let payload = Self::encode_p2p_stream_payload(
                    P2P_STREAM_SYN | P2P_STREAM_ACK,
                    local_id,
                    frame.source_stream_id,
                    0,
                    &[],
                )?;
                reply = Some((dst, msg.source_port, msg.destination_port, payload));
            } else if frame.flags & P2P_STREAM_SYN != 0 && frame.flags & P2P_STREAM_ACK != 0 {
                let bound = frame.source_stream_id != 0
                    && st
                        .local_services
                        .as_ref()
                        .expect("local services enabled")
                        .p2p_stream_sessions
                        .get(&frame.destination_stream_id)
                        .is_some_and(|session| {
                            Self::p2p_session_tuple_matches(&st, session, msg)
                                && (session.peer_stream_id == 0
                                    || session.peer_stream_id == frame.source_stream_id)
                        });
                if !bound {
                    return Ok(());
                }
                #[cfg(feature = "std")]
                st.invalidate_prepared_p2p();

                if let Some(session) = st
                    .local_services
                    .as_mut()
                    .expect("local services enabled")
                    .p2p_stream_sessions
                    .get_mut(&frame.destination_stream_id)
                {
                    session.peer_address = msg.source_address;
                    session.peer_address_bound = true;
                    session.peer_stream_id = frame.source_stream_id;
                    session.connected = true;
                    let peer_hostname = session.peer_hostname.clone();
                    let peer_address = session.peer_address;
                    let local_port = session.local_port;
                    let peer_port = session.peer_port;
                    let handlers = st
                        .local_services
                        .as_ref()
                        .expect("local services enabled")
                        .p2p_stream_handlers
                        .get(&local_port)
                        .cloned()
                        .unwrap_or_default();
                    events.push(PendingP2pStreamEvent {
                        handlers,
                        kind: P2pStreamEventKind::Connected,
                        stream_id: frame.destination_stream_id,
                        peer_stream_id: frame.source_stream_id,
                        peer_hostname,
                        peer_address,
                        local_port,
                        peer_port,
                    });
                }
            } else if frame.flags & (P2P_STREAM_FIN | P2P_STREAM_RST | P2P_STREAM_DATA) != 0 {
                let kind = if frame.flags & P2P_STREAM_RST != 0 {
                    P2pStreamEventKind::Reset
                } else if frame.flags & P2P_STREAM_FIN != 0 {
                    P2pStreamEventKind::Closed
                } else {
                    P2pStreamEventKind::Data
                };
                let session_id = if frame.destination_stream_id != 0 {
                    Some(frame.destination_stream_id)
                } else {
                    st.local_services
                        .as_ref()
                        .expect("local services enabled")
                        .p2p_stream_sessions
                        .iter()
                        .find_map(|(id, session)| {
                            (session.peer_stream_id == frame.source_stream_id
                                && session.local_port == msg.destination_port
                                && session.peer_port == msg.source_port
                                && session.peer_address == msg.source_address
                                && session.peer_hostname.as_ref() == msg.source_hostname)
                                .then_some(*id)
                        })
                };
                if let Some(session_id) = session_id {
                    let bound = st
                        .local_services
                        .as_ref()
                        .expect("local services enabled")
                        .p2p_stream_sessions
                        .get(&session_id)
                        .is_some_and(|session| {
                            Self::p2p_session_tuple_matches(&st, session, msg)
                                && (session.peer_stream_id == 0
                                    || session.peer_stream_id == frame.source_stream_id)
                        });
                    if !bound {
                        return Ok(());
                    }
                    // A peer-ID0 session may receive legitimate early DATA or
                    // control from its bound tuple; never learn/rebind from it.
                    #[cfg(feature = "std")]
                    st.invalidate_prepared_p2p();
                    let session = st
                        .local_services
                        .as_ref()
                        .expect("local services enabled")
                        .p2p_stream_sessions
                        .get(&session_id)
                        .expect("validated session");
                    let handlers = st
                        .local_services
                        .as_ref()
                        .expect("local services enabled")
                        .p2p_stream_handlers
                        .get(&session.local_port)
                        .cloned()
                        .unwrap_or_default();
                    events.push(PendingP2pStreamEvent {
                        handlers,
                        kind,
                        stream_id: session_id,
                        peer_stream_id: frame.source_stream_id,
                        peer_hostname: session.peer_hostname.clone(),
                        peer_address: if session.peer_address_bound {
                            session.peer_address
                        } else {
                            msg.source_address
                        },
                        local_port: session.local_port,
                        peer_port: session.peer_port,
                    });
                    if matches!(kind, P2pStreamEventKind::Closed | P2pStreamEventKind::Reset) {
                        st.local_services
                            .as_mut()
                            .expect("local services enabled")
                            .p2p_stream_sessions
                            .remove(&session_id);
                    }
                }
            }
        }
        if let Some((dst, dst_port, src_port, payload)) = reply {
            self.send_p2p_stream_to_entry(dst, dst_port, src_port, &payload)?;
        }
        for pending in events {
            for handler in pending.handlers {
                (handler.handler)(P2pStreamEvent {
                    kind: pending.kind,
                    stream_id: pending.stream_id,
                    peer_stream_id: pending.peer_stream_id,
                    sequence: frame.sequence,
                    peer_hostname: pending.peer_hostname.as_ref(),
                    peer_address: pending.peer_address,
                    local_port: pending.local_port,
                    peer_port: pending.peer_port,
                    payload: frame.payload,
                })?;
            }
        }
        Ok(())
    }
}
