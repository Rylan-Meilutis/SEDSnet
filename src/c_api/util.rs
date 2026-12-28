//! Conversions between C packet views and owned packets, and C string buffer writing.

use super::*;

/// Convert a C `SedsPacketView` into an owned Rust `Packet`.
/// Returns `Err(())` if type/endpoints/sender are invalid or inconsistent.
#[inline]
pub(super) fn view_to_packet(view: &SedsPacketView) -> Result<Packet, ()> {
    view_to_packet_with(view, None)
}

/// `view_to_packet` with an explicit nonce: `Some` sizes or builds a packet
/// without touching the process nonce/timestamp state that `Packet::new`
/// advances (so a size query cannot change what a later pack emits).
#[inline]
pub(super) fn view_to_packet_with(view: &SedsPacketView, nonce: Option<u16>) -> Result<Packet, ()> {
    // Map type
    let ty = DataType::try_from_u32(view.ty).ok_or(())?;

    // Endpoints (u32 → DataEndpoint)
    let eps_u32 = unsafe { slice::from_raw_parts(view.endpoints, view.num_endpoints) };
    let mut eps = Vec::with_capacity(eps_u32.len());
    for &e in eps_u32 {
        let ep = DataEndpoint::try_from_u32(e).ok_or(())?;
        eps.push(ep);
    }

    // Sender as Arc<str>
    let sender_owned: &str = if view.sender.is_null() || view.sender_len == 0 {
        ""
    } else {
        let sb = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(view.sender), view.sender_len) };
        from_utf8(sb).map_err(|_| ())?
    };

    // Payload bytes
    let bytes = unsafe { slice::from_raw_parts(view.payload, view.payload_len) };

    // Optional: keep the C view honest
    if view.data_size != view.payload_len {
        return Err(());
    }

    let payload = Arc::<[u8]>::from(bytes);

    // A nonzero epoch on a view passed in is stated (a stamp taken in that
    // epoch); 0 leaves it to the router, which fills in its current epoch.
    match nonce {
        Some(nonce) => {
            Packet::new_with_nonce(ty, &eps, sender_owned, view.timestamp, nonce, payload)
        }
        None => Packet::new(ty, &eps, sender_owned, view.timestamp, payload),
    }
    .map(|pkt| {
        if view.time_epoch != 0 {
            pkt.with_time_epoch(view.time_epoch)
        } else {
            pkt
        }
    })
    .map_err(|_| ())
}

/// Write a Rust string into a C buffer, respecting "query mode":
///
/// - If `buf` is NULL or `buf_len == 0`, returns the required size
///   (including the NUL terminator) without writing.
/// - If the buffer is too small, writes as much as fits (NUL-terminated)
///   and returns the required size.
/// - On success, returns `SEDS_OK` (0).
#[inline]
pub(super) unsafe fn write_str_to_buf(s: &str, buf: *mut c_char, buf_len: usize) -> i32 {
    if buf.is_null() && buf_len != 0 {
        return status_from_err(TelemetryError::BadArg);
    }
    let needed = s.len() + 1; // include NUL

    // Query mode: tell caller required buffer size (including NUL)
    if buf.is_null() || buf_len == 0 {
        return needed as i32;
    }

    let ncopy = core::cmp::min(s.len(), buf_len.saturating_sub(1));
    unsafe {
        ptr::copy_nonoverlapping(s.as_ptr(), c_char_mut_ptr_as_u8(buf), ncopy);
        *buf.add(ncopy) = 0;
    }

    // If too small, return required size (not success)
    if buf_len < needed {
        return needed as i32;
    }

    status_from_result_code(SedsResult::SedsOk)
}
