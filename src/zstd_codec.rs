//! The one place SEDSnet calls zstd: payload compression and the delta
//! batch outer codec both go through [`compress`] and [`decompress`].
//!
//! Without the `zstd-workspace` feature these are zstd's one-shot calls,
//! whose contexts zstd allocates with the C `malloc` for each call. On a
//! microcontroller that is the small newlib heap, where a decoder context
//! (about 95 KB with zstd's default literal buffer) does not fit.
//!
//! With `zstd-workspace` the application sizes fixed contexts once with
//! [`init_zstd_workspace`]: their memory comes from SEDSnet's own allocator
//! (`telemetryMalloc` on embedded targets), zstd's static-context API keeps
//! zstd from allocating anything itself, and the encoder's window, hash and
//! chain tables follow the chosen `window_log`. The link capability bits
//! then say what this node can really do: decoding is advertised only when
//! a decoder context exists, and this node compresses only with an encoder
//! context. Hosts (`std`) without a workspace keep the one-shot calls.
//!
//! Locking: each context sits behind a [`crate::lock::RouterMutex`], which
//! on embedded targets is the application's `telemetry_lock` /
//! `telemetry_unlock`. zstd runs with that lock held, for as long as one
//! (de)compression takes, so SEDSnet must not be entered from an interrupt
//! handler that can preempt a holder of the lock (the router's ISR entry
//! points only queue bytes and never run zstd). After
//! [`release_zstd_workspace`] an embedded node no longer advertises zstd
//! decoding; peers learn it from its next discovery announcement.

#[cfg(feature = "zstd-workspace")]
pub use workspace::*;

/// Compress `input` into `out` at `level`; `None` when zstd fails, the
/// output does not fit, or this node has no encoder.
pub(crate) fn compress(input: &[u8], out: &mut [u8], level: i32) -> Option<usize> {
    #[cfg(feature = "zstd-workspace")]
    if let Some(n) = workspace::compress_static(input, out) {
        return n;
    }
    if !one_shot_available() {
        return None;
    }
    zstd_safe::compress(out, input, level).ok()
}

/// Decompress the frame `input` into `out`; `None` on any error or when
/// this node has no decoder.
pub(crate) fn decompress(input: &[u8], out: &mut [u8]) -> Option<usize> {
    #[cfg(feature = "zstd-workspace")]
    if let Some(n) = workspace::decompress_static(input, out) {
        return n;
    }
    if !one_shot_available() {
        return None;
    }
    zstd_safe::decompress(out, input).ok()
}

/// Whether zstd's malloc-backed one-shot calls are used when no workspace
/// exists: always on hosts; on embedded targets only without
/// `zstd-workspace` (the previous behaviour).
#[inline]
fn one_shot_available() -> bool {
    cfg!(any(feature = "std", not(feature = "zstd-workspace")))
}

/// Whether this node can compress with zstd now.
pub fn zstd_encode_capable() -> bool {
    #[cfg(feature = "zstd-workspace")]
    if workspace::encoder_ready() {
        return true;
    }
    one_shot_available()
}

#[cfg(feature = "zstd-workspace")]
mod workspace {
    use crate::lock::RouterMutex;
    use crate::{TelemetryError, TelemetryResult};
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, Ordering};
    use zstd_safe::zstd_sys as sys;

    /// What [`init_zstd_workspace`] reserves.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ZstdWorkspaceConfig {
        /// Reserve a decoder context (needed to receive zstd payloads or
        /// zstd batches; advertised to peers).
        pub decode: bool,
        /// Reserve an encoder context (needed to send zstd).
        pub encode: bool,
        /// Encoder window: matches reach back at most `1 << window_log`
        /// bytes. 10 to 17; the encoder's RAM grows with it. Inputs larger
        /// than the window still compress, with shorter matches.
        pub window_log: u32,
        /// Encoder hash table: `1 << hash_log` entries of 4 bytes, the
        /// encoder's largest table. 0 = `window_log - 1`. 6 to `window_log + 1`.
        pub hash_log: u32,
        /// Encoder level (1 = fastest, the level SEDSnet always used; the
        /// embedded builds link only the level-1 strategy).
        pub level: i32,
    }

    impl Default for ZstdWorkspaceConfig {
        fn default() -> Self {
            Self {
                decode: true,
                encode: false,
                window_log: 11,
                hash_log: 0,
                level: 1,
            }
        }
    }

    /// Bytes each context takes (8-byte aligned), from zstd's estimators
    /// for this target.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ZstdWorkspaceSizes {
        pub decoder_bytes: usize,
        pub encoder_bytes: usize,
    }

    impl ZstdWorkspaceSizes {
        pub fn total(&self) -> usize {
            self.decoder_bytes + self.encoder_bytes
        }
    }

    struct Encoder {
        words: Vec<u64>,
    }
    struct Decoder {
        words: Vec<u64>,
    }

    static ENCODER: RouterMutex<Option<Encoder>> = RouterMutex::constant(None);
    static DECODER: RouterMutex<Option<Decoder>> = RouterMutex::constant(None);
    static ENCODER_READY: AtomicBool = AtomicBool::new(false);
    static DECODER_READY: AtomicBool = AtomicBool::new(false);

    fn ok(n: usize) -> Option<usize> {
        // SAFETY: error inspection takes a value only.
        (unsafe { sys::ZSTD_isError(n) } == 0).then_some(n)
    }

    fn params(cfg: &ZstdWorkspaceConfig) -> TelemetryResult<sys::ZSTD_compressionParameters> {
        if !(10..=17).contains(&cfg.window_log) || !(1..=19).contains(&cfg.level) {
            return Err(TelemetryError::BadArg);
        }
        let hash_log = match cfg.hash_log {
            0 => cfg.window_log - 1,
            h if (6..=cfg.window_log + 1).contains(&h) => h,
            _ => return Err(TelemetryError::BadArg),
        };
        let src = 1u64 << cfg.window_log;
        // SAFETY: value-only parameter helpers.
        let mut p = unsafe { sys::ZSTD_getCParams(cfg.level, src, 0) };
        p.windowLog = p.windowLog.min(cfg.window_log);
        p.hashLog = p.hashLog.min(hash_log);
        p.chainLog = p.chainLog.min(cfg.window_log);
        Ok(unsafe { sys::ZSTD_adjustCParams(p, src, 0) })
    }

    fn align(n: usize) -> usize {
        (n + 7) & !7
    }

    /// The bytes `cfg` would reserve, without reserving them.
    pub fn zstd_workspace_sizes(cfg: &ZstdWorkspaceConfig) -> TelemetryResult<ZstdWorkspaceSizes> {
        let mut out = ZstdWorkspaceSizes::default();
        if cfg.encode {
            let p = params(cfg)?;
            // SAFETY: value-only estimator.
            out.encoder_bytes = align(
                ok(unsafe { sys::ZSTD_estimateCCtxSize_usingCParams(p) })
                    .ok_or(TelemetryError::BadArg)?,
            );
        }
        if cfg.decode {
            // SAFETY: value-only estimator.
            out.decoder_bytes =
                align(ok(unsafe { sys::ZSTD_estimateDCtxSize() }).ok_or(TelemetryError::BadArg)?);
        }
        Ok(out)
    }

    fn reserve(bytes: usize) -> TelemetryResult<Vec<u64>> {
        let mut v = Vec::new();
        v.try_reserve_exact(bytes / 8)
            .map_err(|_| TelemetryError::PacketTooLarge("zstd workspace does not fit"))?;
        v.resize(bytes / 8, 0);
        Ok(v)
    }

    /// Reserve the contexts `cfg` asks for, replacing any earlier ones, and
    /// update the advertised capability. On failure nothing is reserved and
    /// this node neither decodes nor encodes zstd (unless it is a host,
    /// which falls back to zstd's own allocation).
    pub fn init_zstd_workspace(cfg: &ZstdWorkspaceConfig) -> TelemetryResult<ZstdWorkspaceSizes> {
        release_zstd_workspace();
        let sizes = zstd_workspace_sizes(cfg)?;
        let mut enc = None;
        if cfg.encode {
            let mut words = reserve(sizes.encoder_bytes)?;
            // SAFETY: 8-byte aligned buffer of the estimated size, owned by
            // `Encoder` for as long as the context is used.
            let c =
                unsafe { sys::ZSTD_initStaticCCtx(words.as_mut_ptr().cast(), sizes.encoder_bytes) };
            if c.is_null() {
                return Err(TelemetryError::PacketTooLarge("zstd encoder workspace"));
            }
            let p = params(cfg)?;
            // SAFETY: valid static context; value parameters.
            ok(unsafe { sys::ZSTD_CCtx_setCParams(c, p) }).ok_or(TelemetryError::BadArg)?;
            enc = Some(Encoder { words });
        }
        let mut dec = None;
        if cfg.decode {
            let mut words = reserve(sizes.decoder_bytes)?;
            // SAFETY: as above.
            let d =
                unsafe { sys::ZSTD_initStaticDCtx(words.as_mut_ptr().cast(), sizes.decoder_bytes) };
            if d.is_null() {
                return Err(TelemetryError::PacketTooLarge("zstd decoder workspace"));
            }
            dec = Some(Decoder { words });
        }
        let has_dec = dec.is_some();
        let has_enc = enc.is_some();
        *ENCODER.lock() = enc;
        ENCODER_READY.store(has_enc, Ordering::Release);
        *DECODER.lock() = dec;
        DECODER_READY.store(has_dec, Ordering::Release);
        crate::routing_config::set_zstd_decode_capable(has_dec || cfg!(feature = "std"));
        Ok(sizes)
    }

    /// Free both contexts. Embedded nodes stop advertising zstd decoding.
    pub fn release_zstd_workspace() {
        ENCODER_READY.store(false, Ordering::Release);
        DECODER_READY.store(false, Ordering::Release);
        *ENCODER.lock() = None;
        *DECODER.lock() = None;
        crate::routing_config::set_zstd_decode_capable(cfg!(feature = "std"));
    }

    /// The contexts reserved now.
    pub fn zstd_workspace_reserved() -> ZstdWorkspaceSizes {
        ZstdWorkspaceSizes {
            decoder_bytes: DECODER.lock().as_ref().map_or(0, |d| d.words.len() * 8),
            encoder_bytes: ENCODER.lock().as_ref().map_or(0, |e| e.words.len() * 8),
        }
    }

    pub(super) fn encoder_ready() -> bool {
        ENCODER_READY.load(Ordering::Acquire)
    }

    /// `Some(result)` when an encoder context exists, `None` otherwise.
    pub(super) fn compress_static(input: &[u8], out: &mut [u8]) -> Option<Option<usize>> {
        if !encoder_ready() {
            return None;
        }
        let mut guard = ENCODER.lock();
        let enc = guard.as_mut()?;
        // SAFETY: the context lives in `enc.words`, initialised by
        // ZSTD_initStaticCCtx; the lock serialises its use; input and output
        // are valid, disjoint slices.
        let n = unsafe {
            sys::ZSTD_compress2(
                enc.words.as_mut_ptr().cast(),
                out.as_mut_ptr().cast(),
                out.len(),
                input.as_ptr().cast(),
                input.len(),
            )
        };
        Some(ok(n))
    }

    /// `Some(result)` when a decoder context exists, `None` otherwise.
    pub(super) fn decompress_static(input: &[u8], out: &mut [u8]) -> Option<Option<usize>> {
        if !DECODER_READY.load(Ordering::Acquire) {
            return None;
        }
        let mut guard = DECODER.lock();
        let dec = guard.as_mut()?;
        // SAFETY: as in `compress_static`, for the decoder context.
        let n = unsafe {
            sys::ZSTD_decompressDCtx(
                dec.words.as_mut_ptr().cast(),
                out.as_mut_ptr().cast(),
                out.len(),
                input.as_ptr().cast(),
                input.len(),
            )
        };
        Some(ok(n))
    }
}
