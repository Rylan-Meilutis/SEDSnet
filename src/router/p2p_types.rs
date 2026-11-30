//! P2P message/stream, address-assignment and E2E mode types.

use super::*;

/// Router-level E2E cryptography behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterE2eEncryptionMode {
    /// Do not use E2E cryptography. Data types marked `RequireOn` are rejected.
    Disabled,
    /// Use E2E cryptography only for data types that require it.
    RequiredOnly,
    /// Use E2E cryptography for required and preferred data types.
    Preferred,
    /// Require E2E cryptography for every non-control data type.
    ForceAll,
}

pub type NodeAddress = u32;
pub type P2pPort = u16;
pub type P2pStreamId = u32;

/// First byte of a P2P message: format version 2 in bits 6..7. Bit 5 marks a
/// stream frame, whose flags occupy bits 0..4.
pub(super) const P2P_MESSAGE_TAG: u8 = 0x80;
pub(super) const P2P_MESSAGE_VERSION_MASK: u8 = 0xC0;
pub(super) const P2P_MESSAGE_STREAM: u8 = 0x20;
pub(super) const P2P_STREAM_FLAGS_MASK: u8 = 0x1F;
pub(super) const P2P_STREAM_SYN: u8 = 0x01;
pub(super) const P2P_STREAM_ACK: u8 = 0x02;
pub(super) const P2P_STREAM_FIN: u8 = 0x04;
pub(super) const P2P_STREAM_RST: u8 = 0x08;
pub(super) const P2P_STREAM_DATA: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressAssignmentMode {
    Dynamic,
    Requested(NodeAddress),
    Static(NodeAddress),
}

impl AddressAssignmentMode {
    #[inline]
    pub(super) fn mode_code(self) -> u8 {
        match self {
            Self::Dynamic => 0,
            Self::Requested(_) => 1,
            Self::Static(_) => 2,
        }
    }

    #[inline]
    pub(super) fn requested_address(self) -> NodeAddress {
        match self {
            Self::Dynamic => 0,
            Self::Requested(addr) | Self::Static(addr) => addr,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressChangeReason {
    Configured,
    DynamicConflict,
    RequestedConflict,
    StaticConflict,
    HostnameConflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressChange {
    pub old_hostname: Arc<str>,
    pub new_hostname: Arc<str>,
    pub old_address: NodeAddress,
    pub new_address: NodeAddress,
    pub reason: AddressChangeReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressBookEntry {
    pub hostname: Arc<str>,
    pub address: NodeAddress,
    pub requested_address: NodeAddress,
    pub mode: AddressAssignmentMode,
    pub birth_ms: u64,
    pub owner_hash: u64,
    pub last_seen_ms: u64,
}

pub(super) struct PreparedAddressRecords {
    pub(super) peer: Option<Box<AddressBookEntry>>,
    pub(super) local: Option<Box<AddressBookEntry>>,
}

pub struct P2pMessage<'a> {
    pub source_hostname: &'a str,
    pub source_address: NodeAddress,
    pub source_port: P2pPort,
    pub destination_port: P2pPort,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pStreamEventKind {
    Accepted,
    Connected,
    Data,
    Closed,
    Reset,
}

pub struct P2pStreamEvent<'a> {
    pub kind: P2pStreamEventKind,
    pub stream_id: P2pStreamId,
    pub peer_stream_id: P2pStreamId,
    pub sequence: u32,
    pub peer_hostname: &'a str,
    pub peer_address: NodeAddress,
    pub local_port: P2pPort,
    pub peer_port: P2pPort,
    pub payload: &'a [u8],
}

pub(super) struct P2pDecoded<'a> {
    pub(super) source_hostname: &'a str,
    pub(super) source_address: NodeAddress,
    pub(super) source_port: P2pPort,
    pub(super) destination_port: P2pPort,
    /// Stream flags when the message is a stream frame.
    pub(super) stream_flags: Option<u8>,
    pub(super) payload: &'a [u8],
}

#[derive(Debug, Clone)]
pub(super) struct P2pStreamDecoded<'a> {
    pub(super) flags: u8,
    pub(super) source_stream_id: P2pStreamId,
    pub(super) destination_stream_id: P2pStreamId,
    pub(super) sequence: u32,
    pub(super) payload: &'a [u8],
}

type AddressChangeFn = dyn Fn(AddressChange) -> TelemetryResult<()> + Send + Sync + 'static;

#[derive(Clone)]
pub(super) struct AddressChangeHandler {
    pub(super) handler: Arc<AddressChangeFn>,
}

impl Debug for AddressChangeHandler {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("AddressChangeHandler(<handler>)")
    }
}

type P2pPortHandlerFn = dyn Fn(P2pMessage<'_>) -> TelemetryResult<()> + Send + Sync + 'static;

#[derive(Clone)]
pub(super) struct P2pPortHandler {
    pub(super) handler: Arc<P2pPortHandlerFn>,
}

impl Debug for P2pPortHandler {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("P2pPortHandler(<handler>)")
    }
}

type P2pStreamHandlerFn = dyn Fn(P2pStreamEvent<'_>) -> TelemetryResult<()> + Send + Sync + 'static;

#[derive(Clone)]
pub(super) struct P2pStreamHandler {
    pub(super) handler: Arc<P2pStreamHandlerFn>,
}

impl Debug for P2pStreamHandler {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("P2pStreamHandler(<handler>)")
    }
}

#[derive(Debug, Clone)]
pub(super) struct P2pStreamSession {
    pub(super) peer_hostname: Arc<str>,
    pub(super) peer_address: NodeAddress,
    pub(super) local_port: P2pPort,
    pub(super) peer_port: P2pPort,
    pub(super) peer_stream_id: P2pStreamId,
    pub(super) next_sequence: u32,
    pub(super) connected: bool,
    // A topology compact routing identity is not an assigned source address.
    pub(super) peer_address_bound: bool,
}

// Compile this no-growth private-layout witness on hosted and embedded
// targets. Both schemas are private Rust layouts, never serialized or FFI.
const _: () = {
    #[allow(dead_code)]
    struct PriorSessionLayout {
        peer_hostname: Arc<str>,
        peer_address: NodeAddress,
        local_port: P2pPort,
        peer_port: P2pPort,
        peer_stream_id: P2pStreamId,
        next_sequence: u32,
        connected: bool,
    }
    assert!(core::mem::size_of::<P2pStreamSession>() == core::mem::size_of::<PriorSessionLayout>());
    assert!(
        core::mem::align_of::<P2pStreamSession>() == core::mem::align_of::<PriorSessionLayout>()
    );
};

#[derive(Debug, Clone)]
pub(super) struct PendingP2pStreamEvent {
    pub(super) handlers: Vec<P2pStreamHandler>,
    pub(super) kind: P2pStreamEventKind,
    pub(super) stream_id: P2pStreamId,
    pub(super) peer_stream_id: P2pStreamId,
    pub(super) peer_hostname: Arc<str>,
    pub(super) peer_address: NodeAddress,
    pub(super) local_port: P2pPort,
    pub(super) peer_port: P2pPort,
}
