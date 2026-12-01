//! Typed little-endian logging helpers and diagnostic output.

use super::*;

pub trait LeBytes: Copy + Sized {
    const WIDTH: usize;
    fn write_le(self, out: &mut [u8]);
    fn from_le_slice(bytes: &[u8]) -> Self;
}

impl_letype_num!(u8, 1);
impl_letype_num!(u16, 2);
impl_letype_num!(u32, 4);
impl_letype_num!(u64, 8);
impl_letype_num!(u128, 16);
impl_letype_num!(i8, 1);
impl_letype_num!(i16, 2);
impl_letype_num!(i32, 4);
impl_letype_num!(i64, 8);
impl_letype_num!(i128, 16);
impl_letype_num!(f32, 4);
impl_letype_num!(f64, 8);

/// Encode a slice of `LeBytes` into a contiguous little-endian byte array.
pub(crate) fn encode_slice_le<T: LeBytes>(data: &[T]) -> Arc<[u8]> {
    let total = data.len() * T::WIDTH;
    let mut buf = vec![0u8; total];

    for (i, v) in data.iter().copied().enumerate() {
        let start = i * T::WIDTH;
        v.write_le(&mut buf[start..start + T::WIDTH]);
    }

    Arc::from(buf)
}

/// Build an error payload for `TelemetryError` packets, respecting the
/// static/dynamic sizing rules from `message_meta`.
pub(super) fn make_error_payload(msg: &str) -> crate::SharedBytes {
    let meta = message_meta(DataType::TelemetryError);
    match meta.element {
        MessageElement::Static(_, _, _) => {
            let max = get_needed_message_size(DataType::TelemetryError);
            let bytes = msg.as_bytes();
            let n = core::cmp::min(max, bytes.len());
            let mut buf = vec![0u8; max];
            if n > 0 {
                buf[..n].copy_from_slice(&bytes[..n]);
            }
            crate::shared_bytes::convert(Arc::<[u8]>::from(buf))
        }
        MessageElement::Dynamic(_, _) => {
            crate::shared_bytes::convert(Arc::<[u8]>::from(msg.as_bytes()))
        }
    }
}

/// Generic raw logger function used by Router::log and Router::log_queue.
/// Builds a Packet from the provided data slice and passes it to the
/// provided transmission function.
#[cfg(test)]
pub(super) fn log_raw<T, F>(
    sender: Arc<str>,
    ty: DataType,
    data: &[T],
    timestamp: u64,
    tx_function: F,
) -> TelemetryResult<()>
where
    T: LeBytes,
    F: FnMut(Packet) -> TelemetryResult<()>,
{
    log_raw_with_origin(sender, ty, data, timestamp, &|| None, tx_function)
}

/// `log_raw`, giving a reliable packet `origin()` (decided by the schema
/// lookup the encoding needs anyway; best-effort packets never call it).
pub(super) fn log_raw_with_origin<T, F>(
    sender: Arc<str>,
    ty: DataType,
    data: &[T],
    timestamp: u64,
    origin: &dyn Fn() -> Option<crate::wire_format::ReliableOrigin>,
    mut tx_function: F,
) -> TelemetryResult<()>
where
    T: LeBytes,
    F: FnMut(Packet) -> TelemetryResult<()>,
{
    let meta = message_meta(ty);
    let got = data
        .len()
        .checked_mul(T::WIDTH)
        .ok_or(TelemetryError::PacketTooLarge(
            "typed payload size overflow",
        ))?;
    if T::WIDTH == 0 {
        return Err(TelemetryError::BadArg);
    }

    match meta.element {
        MessageElement::Static(_, _, _) => {
            let expected = crate::data_type_size(meta.element.data_type()) * meta.element;
            if got != expected {
                return Err(TelemetryError::SizeMismatch { expected, got });
            }
        }
        MessageElement::Dynamic(_, _) => {
            // checked_mul above already formed a whole number of typed values.
            // Packet construction still validates the actual schema encoding.
        }
    }

    const INLINE_ENCODE_BYTES: usize = if crate::config::STACK_PAYLOAD_SIZE < u8::MAX as usize {
        crate::config::STACK_PAYLOAD_SIZE
    } else {
        u8::MAX as usize
    };
    let payload = if got <= INLINE_ENCODE_BYTES {
        // Bounded by the same configured inline capacity as Packet. Tiny C/Rust
        // publications need neither a temporary Vec nor a payload Arc.
        let mut bytes = [0u8; INLINE_ENCODE_BYTES];
        for (value, destination) in data
            .iter()
            .copied()
            .zip(bytes[..got].chunks_exact_mut(T::WIDTH))
        {
            value.write_le(destination);
        }
        crate::config::StandardSmallPayload::new(&bytes[..got])
    } else {
        crate::config::StandardSmallPayload::from_arc(encode_slice_le(data))
    };
    let mut pkt = Packet::new_local(ty, meta.endpoints_owned(), sender, timestamp, payload)?;
    if meta.reliable != crate::ReliableMode::None {
        pkt.set_reliable_origin(origin());
    }
    tx_function(pkt)
}

// Hosted diagnostics only: no trace branches, formatting or storage on MCUs.
#[cfg(feature = "std")]
pub(super) fn reliable_trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        matches!(
            std::env::var("SEDSNET_TRACE_RELIABLE").as_deref(),
            Ok("1" | "true")
        )
    })
}

/// Fallback printing for error messages when no local endpoints exist.
/// - With `std`: prints to stderr.
/// - Without `std`: forwards to `seds_error_msg` (platform-provided).
pub(super) fn fallback_stdout(_msg: &str) {
    #[cfg(feature = "std")]
    {
        eprintln!("{}", _msg);
    }
    #[cfg(all(not(feature = "std"), target_os = "none"))]
    {
        // The length-delimited platform callback owns presentation. Forward
        // the existing message without allocating while reporting an error.
        unsafe {
            seds_error_msg(_msg.as_ptr(), _msg.len());
        }
    }
}
