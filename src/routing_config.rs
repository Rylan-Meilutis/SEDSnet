//! Configuration shared by every routing role.

use crate::DataType;
use crate::discovery;
use crate::router::{
    CompactTimestampOmissionPolicy, DEFAULT_SIDE_TRANSPORT_TEMPLATE_LIMIT,
    IPV4_LIKE_COMPACT_HEADER_TARGET_BYTES, IPV6_LIKE_COMPACT_HEADER_TARGET_BYTES,
    SideTransportProfile,
};

#[derive(Clone, Debug)]
pub struct SideOptions {
    /// Enables the router's per-link reliable transport layer on this side.
    ///
    /// When `true` and the side uses a packed TX handler, reliable schema types gain
    /// sequence numbers, ACKs, packet requests, and retransmits on this specific hop.
    /// When `false`, the router strips the reliable framing for that side and sends only the
    /// application packet payload once.
    ///
    /// This setting only affects the hop between this router and the side's TX callback. It does
    /// not change whether a schema `DataType` is defined as reliable, and it does not disable the
    /// router's end-to-end reliable tracking for packets originated elsewhere in the network.
    pub reliable_enabled: bool,
    /// Marks the side as eligible for link-local-only endpoints and discovery routes.
    pub link_local_enabled: bool,
    /// Enables a side-local header-template dictionary for packed transport.
    ///
    /// The first frame for a stable header shape is sent in full. Later frames
    /// on the same side can replace the repeated static header bytes with a
    /// compact template hash plus only the fields that still vary packet to
    /// packet.
    pub header_template_enabled: bool,
    /// Maximum number of bytes to emit per packed TX callback.
    ///
    /// When non-zero and a wrapped packed frame would exceed this size, the
    /// router splits it into ordered chunks and reassembles those chunks on RX
    /// before normal packet processing.
    pub max_frame_bytes: usize,
    /// Target total side-transport overhead for compact follow-up frames.
    ///
    /// This is a profiling/negotiation target rather than a hard limit. The
    /// canonical packet is still reconstructed before normal router handling,
    /// so constrained links should watch runtime stats to confirm compact
    /// frames are meeting their IPv4/IPv6-like overhead budget.
    pub compact_header_target_bytes: usize,
    /// Maximum side-local header templates retained for TX and RX dictionaries.
    ///
    /// This keeps compact-link state bounded. When the dictionary is full, the
    /// oldest deterministic entry is evicted and a later packet with that
    /// shape will refresh the receiver with a full template frame.
    pub max_side_transport_templates: usize,
    /// Omits the timestamp field from compact follow-up frames when it is unchanged.
    ///
    /// The receiver reconstructs the canonical packet from the previous timestamp for that
    /// side-local template. This is only used after a full or compact frame has established
    /// timestamp context.
    pub omit_unchanged_compact_timestamps: bool,
    /// Optional per-data-type timestamp omission policy for compact follow-up frames.
    ///
    /// This allows a side to omit unchanged timestamps only for selected traffic while keeping
    /// absolute/delta timestamps for other data types on the same link.
    pub compact_timestamp_omission_types: CompactTimestampOmissionPolicy,
    /// Declared compact-link profile for stats and future negotiation.
    pub side_transport_profile: SideTransportProfile,
    /// Allows packets received from this side to enter router processing.
    pub ingress_enabled: bool,
    /// Allows the router to transmit packets toward this side.
    pub egress_enabled: bool,
    /// Uses compact bundles on this side (feature `compact-bundle`).
    ///
    /// The router hands this side's writer canonical frames (no header
    /// templates), which the writer packs with
    /// [`crate::wire_bundle::pack_bundle`]. Every node on the link must run a
    /// bundle-capable build: there is no negotiation and no legacy fallback.
    pub compact_bundle: bool,
    /// The application states that this side reaches exactly one peer (a
    /// point-to-point link). Header templates are then used before discovery
    /// has heard that peer. Without it, a side uses templates only once
    /// discovery shows exactly one live hop-local peer on it, because
    /// side-local template ids cannot tell producers on a shared bus apart.
    /// Discovery evidence of a second peer always disables templates.
    /// Declaring a shared bus point to point is a configuration error: until
    /// discovery hears the second producer, two producers' templates under
    /// one id are told apart only by the 3-bit template generation.
    pub point_to_point: bool,
    /// Packet-level FEC this side sends (see [`crate::fec`]): `k` frames per
    /// block, `r` repair frames after each block. Defaults to
    /// [`crate::fec::FecParams::AUTO`] (adaptive, sized for the link, repairs
    /// off until loss is measured); [`crate::fec::FecParams::OFF`] turns it
    /// off. Receiving repairs needs no setting.
    ///
    /// Present only with the `fec` feature (SEDSnet 9.0), so builds without
    /// FEC keep the smaller options struct; [`Self::with_fec`] exists in every
    /// build and is ignored without the feature.
    #[cfg(feature = "fec")]
    pub fec: crate::fec::FecParams,
}

impl Default for SideOptions {
    fn default() -> Self {
        Self {
            reliable_enabled: false,
            link_local_enabled: false,
            header_template_enabled: false,
            max_frame_bytes: 0,
            compact_header_target_bytes: 0,
            max_side_transport_templates: DEFAULT_SIDE_TRANSPORT_TEMPLATE_LIMIT,
            omit_unchanged_compact_timestamps: false,
            compact_timestamp_omission_types: CompactTimestampOmissionPolicy::none(),
            side_transport_profile: SideTransportProfile::Canonical,
            ingress_enabled: true,
            egress_enabled: true,
            compact_bundle: false,
            point_to_point: false,
            #[cfg(feature = "fec")]
            fec: crate::fec::FecParams::AUTO,
        }
    }
}

impl SideOptions {
    /// Convenience preset for compact packed-side transport.
    ///
    /// This enables header-template reuse and, when `max_frame_bytes > 0`,
    /// router-managed chunking/reassembly for fixed-size transports.
    #[inline]
    pub fn with_small_packet_transport(mut self, max_frame_bytes: usize) -> Self {
        self.header_template_enabled = true;
        self.max_frame_bytes = max_frame_bytes;
        self.compact_header_target_bytes = IPV6_LIKE_COMPACT_HEADER_TARGET_BYTES;
        self.side_transport_profile = SideTransportProfile::Ipv6Like;
        self
    }

    #[inline]
    pub fn with_ipv4_like_compact_header_target(mut self) -> Self {
        self.header_template_enabled = true;
        self.compact_header_target_bytes = IPV4_LIKE_COMPACT_HEADER_TARGET_BYTES;
        self.omit_unchanged_compact_timestamps = true;
        self.side_transport_profile = SideTransportProfile::Ipv4Like;
        self
    }

    #[inline]
    pub fn with_ipv6_like_compact_header_target(mut self) -> Self {
        self.header_template_enabled = true;
        self.compact_header_target_bytes = IPV6_LIKE_COMPACT_HEADER_TARGET_BYTES;
        self.side_transport_profile = SideTransportProfile::Ipv6Like;
        self
    }

    /// Declare this side a point-to-point link (see [`Self::point_to_point`]).
    #[inline]
    pub fn with_point_to_point(mut self) -> Self {
        self.point_to_point = true;
        self
    }

    /// Send FEC repairs on this side (see [`crate::fec`]);
    /// `with_fec(FecParams::OFF)` turns them off. Ignored in builds without
    /// the `fec` feature, which send no repairs.
    #[inline]
    #[cfg_attr(not(feature = "fec"), allow(unused_mut))]
    pub fn with_fec(mut self, params: crate::fec::FecParams) -> Self {
        #[cfg(feature = "fec")]
        {
            self.fec = params;
        }
        #[cfg(not(feature = "fec"))]
        let _ = params;
        self
    }

    /// Use compact bundles on this side.
    #[inline]
    pub fn with_compact_bundle(mut self) -> Self {
        self.compact_bundle = true;
        self
    }

    #[inline]
    pub fn with_template_transport(mut self) -> Self {
        self.header_template_enabled = true;
        self.side_transport_profile = SideTransportProfile::Template;
        self
    }

    #[inline]
    pub fn with_omitted_unchanged_compact_timestamps(mut self) -> Self {
        self.header_template_enabled = true;
        self.omit_unchanged_compact_timestamps = true;
        self
    }

    #[inline]
    pub fn with_omitted_unchanged_compact_timestamps_for_type(mut self, ty: DataType) -> Self {
        self.header_template_enabled = true;
        self.compact_timestamp_omission_types.insert(ty);
        self
    }

    #[inline]
    pub fn effective_transport_profile(&self) -> SideTransportProfile {
        if !self.header_template_enabled && self.max_frame_bytes == 0 {
            SideTransportProfile::Canonical
        } else if self.side_transport_profile == SideTransportProfile::Canonical {
            SideTransportProfile::Template
        } else {
            self.side_transport_profile
        }
    }

    #[inline]
    pub fn link_capabilities(&self) -> discovery::LinkCapabilities {
        let mut flags = discovery::LINK_CAPABILITY_END_TO_END_RELIABILITY;
        if self.header_template_enabled {
            flags |= discovery::LINK_CAPABILITY_HEADER_TEMPLATES;
        }
        if self.max_frame_bytes != 0 {
            flags |= discovery::LINK_CAPABILITY_CHUNKING;
        }
        if self.reliable_enabled {
            flags |= discovery::LINK_CAPABILITY_RELIABILITY;
        }
        if self.omit_unchanged_compact_timestamps
            || !self.compact_timestamp_omission_types.is_empty()
        {
            flags |= discovery::LINK_CAPABILITY_OMIT_UNCHANGED_TIMESTAMPS;
        }
        {
            flags |= discovery::LINK_CAPABILITY_CRYPTO;
        }
        #[cfg(not(feature = "honest-codec-caps"))]
        {
            flags |= discovery::LINK_CAPABILITY_PAYLOAD_COMPRESSION;
        }
        #[cfg(feature = "honest-codec-caps")]
        if zstd_decode_capable() {
            flags |= discovery::LINK_CAPABILITY_PAYLOAD_COMPRESSION;
        }
        #[cfg(feature = "batch-delta")]
        {
            flags |= discovery::LINK_CAPABILITY_BATCH_DELTA | discovery::LINK_CAPABILITY_BATCH_LZ;
            #[cfg(feature = "batch-zstd")]
            if zstd_decode_capable() {
                flags |= discovery::LINK_CAPABILITY_BATCH_ZSTD;
            }
        }
        // An AUTO side starts with repairs off (a compact-bundle AUTO side is
        // a radio and sends from the start, like `FecParams::RADIO`).
        #[cfg(feature = "fec")]
        if self.fec.sends_repairs() && (!self.fec.is_auto() || self.compact_bundle) {
            flags |= discovery::LINK_CAPABILITY_FEC;
        }
        #[cfg(sedsnet_fec_rx)]
        {
            flags |= discovery::LINK_CAPABILITY_FEC_DECODE;
        }
        discovery::LinkCapabilities {
            version: 1,
            flags,
            profile: self.effective_transport_profile().discovery_code(),
            max_frame_bytes: self.max_frame_bytes.min(u32::MAX as usize) as u32,
            compact_header_target_bytes: self.compact_header_target_bytes.min(u32::MAX as usize)
                as u32,
            max_side_transport_templates: self.max_side_transport_templates.min(u32::MAX as usize)
                as u32,
        }
    }
}

#[cfg(feature = "honest-codec-caps")]
static ZSTD_DECODE_CAPABLE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(cfg!(feature = "std"));

/// Declare whether this node can decode zstd (feature `honest-codec-caps`).
///
/// Decoding allocates a zstd decoder context (about 31 KB on 32-bit
/// targets) from the C heap. Hosted (`std`) builds start capable; embedded
/// builds start incapable and should call this with `true` only after
/// giving the C heap room for that context. Discovery then advertises
/// [`discovery::LINK_CAPABILITY_PAYLOAD_COMPRESSION`] (and, with
/// `batch-delta`, [`discovery::LINK_CAPABILITY_BATCH_ZSTD`]) honestly, and
/// peers send this node compressed payloads only while it does. Call it at
/// start-up, before sides are added.
#[cfg(feature = "honest-codec-caps")]
pub fn set_zstd_decode_capable(capable: bool) {
    ZSTD_DECODE_CAPABLE.store(capable, core::sync::atomic::Ordering::Relaxed);
}

/// Whether this node advertises zstd decoding (see [`set_zstd_decode_capable`]).
#[cfg(feature = "honest-codec-caps")]
pub fn zstd_decode_capable() -> bool {
    ZSTD_DECODE_CAPABLE.load(core::sync::atomic::Ordering::Relaxed)
}

/// Shortest time between two discovery announcements drawn by zstd this
/// node does not advertise decoding (see [`note_zstd_received`]).
#[cfg(feature = "honest-codec-caps")]
pub const UNADVERTISED_ZSTD_ANNOUNCE_MS: u32 = 1_000;

/// A peer sent zstd this node does not advertise decoding.
#[cfg(feature = "honest-codec-caps")]
static UNADVERTISED_ZSTD: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
/// Wrapping millisecond before which no such announcement is drawn (0: none
/// drawn yet).
#[cfg(feature = "honest-codec-caps")]
static UNADVERTISED_ZSTD_NEXT_MS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// A compressed payload (or zstd batch) arrived. When this node does not
/// advertise zstd decoding, its sender has not heard this node's
/// capabilities: a node that joined a shared bus and has not been heard yet
/// (the silent-newcomer window), or one whose announcement was lost. The
/// router's next discovery poll then announces this node at once, so every
/// sender on the bus learns it and sends plain payloads. One relaxed load
/// per compressed frame; nothing on the plain-frame path.
#[cfg(feature = "honest-codec-caps")]
#[inline]
pub(crate) fn note_zstd_received() {
    if !zstd_decode_capable() {
        note_unadvertised_zstd();
    }
}

/// See [`note_zstd_received`]; for zstd this node can never decode.
#[cfg(feature = "honest-codec-caps")]
#[cold]
#[inline(never)]
pub(crate) fn note_unadvertised_zstd() {
    UNADVERTISED_ZSTD.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Whether an announcement for unadvertised zstd is due now; claims it (at
/// most one per [`UNADVERTISED_ZSTD_ANNOUNCE_MS`]). One relaxed load when
/// none is pending. Process-wide, like the capability itself: in a process
/// with several routers the first to poll announces.
#[cfg(feature = "honest-codec-caps")]
#[inline]
pub(crate) fn take_unadvertised_zstd_announce(now_ms: u64) -> bool {
    UNADVERTISED_ZSTD.load(core::sync::atomic::Ordering::Relaxed)
        && claim_unadvertised_zstd_announce(now_ms)
}

#[cfg(feature = "honest-codec-caps")]
#[cold]
#[inline(never)]
fn claim_unadvertised_zstd_announce(now_ms: u64) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    let now = now_ms as u32;
    let next = UNADVERTISED_ZSTD_NEXT_MS.load(Relaxed);
    if next != 0 && (now.wrapping_sub(next) as i32) < 0 {
        return false;
    }
    UNADVERTISED_ZSTD_NEXT_MS.store(
        now.wrapping_add(UNADVERTISED_ZSTD_ANNOUNCE_MS).max(1),
        Relaxed,
    );
    UNADVERTISED_ZSTD.store(false, Relaxed);
    true
}

/// Immutable internal presets for the shared engine. Public compatibility
/// facades choose a preset; forwarding can never grant application ownership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoutingRole {
    Router,
    Relay,
}
impl RoutingRole {
    pub(crate) fn local_services(self) -> bool {
        self == Self::Router
    }
}
