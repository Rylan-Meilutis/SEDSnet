//! Cortex-M4 instruction counts of compact bundles and delta batches.
//!
//! Runs under `qemu-system-arm -M mps2-an386` with one instruction per
//! translation block; `count.sh` counts executed instructions between the
//! `marker` calls. Each case packs (or unpacks) `K` batches of `ITEMS`
//! canonical frames from the host report's synthetic streams; the per-item
//! count is the difference to an empty loop, divided by `K * ITEMS`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::hint::black_box;
use cortex_m_rt::entry;

const HEAP_BYTES: usize = 3 * 1024 * 1024;
static mut HEAP: [u8; HEAP_BYTES] = [0; HEAP_BYTES];
static mut NEXT: usize = 0;
#[unsafe(no_mangle)]
pub extern "C" fn telemetryMalloc(size: usize) -> *mut core::ffi::c_void {
    unsafe {
        let start = (NEXT + 7) & !7;
        if start + size > HEAP_BYTES {
            return core::ptr::null_mut();
        }
        NEXT = start + size;
        (&raw mut HEAP as *mut u8).add(start).cast()
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn telemetry_lock() {}
#[unsafe(no_mangle)]
pub extern "C" fn telemetry_unlock() {}
#[unsafe(no_mangle)]
pub extern "C" fn telemetryFree(_: *mut core::ffi::c_void) {}
#[unsafe(no_mangle)]
pub extern "C" fn telemetry_panic_hook(_: *const u8, _: usize) {
    exit(1)
}
// zstd's C code allocates with malloc/free/calloc. With `workspace` it must
// never call them: they fail loudly instead.
#[cfg(feature = "workspace")]
#[unsafe(no_mangle)]
pub extern "C" fn malloc(_: usize) -> *mut core::ffi::c_void {
    exit(9)
}
#[cfg(feature = "workspace")]
#[unsafe(no_mangle)]
pub extern "C" fn calloc(_: usize, _: usize) -> *mut core::ffi::c_void {
    exit(9)
}
#[cfg(not(feature = "workspace"))]
#[unsafe(no_mangle)]
pub extern "C" fn malloc(size: usize) -> *mut core::ffi::c_void {
    telemetryMalloc(size)
}
#[cfg(not(feature = "workspace"))]
#[unsafe(no_mangle)]
pub extern "C" fn calloc(n: usize, size: usize) -> *mut core::ffi::c_void {
    let p = telemetryMalloc(n * size);
    if !p.is_null() {
        unsafe { core::ptr::write_bytes(p.cast::<u8>(), 0, n * size) };
    }
    p
}
#[unsafe(no_mangle)]
pub extern "C" fn free(_: *mut core::ffi::c_void) {}

/// Print a line on the semihosting console (QEMU stdout).
#[cfg(feature = "workspace")]
fn print(line: &str) {
    let mut bytes = alloc::vec::Vec::with_capacity(line.len() + 2);
    bytes.extend_from_slice(line.as_bytes());
    bytes.extend_from_slice(b"\n\0");
    unsafe {
        core::arch::asm!("bkpt 0xAB", inout("r0") 0x04u32 => _, in("r1") bytes.as_ptr() as u32);
    }
}

/// Context sizes for this target, then fixed contexts for the zstd cases.
#[cfg(feature = "workspace")]
fn workspace() {
    use sedsnet::zstd_codec::{ZstdWorkspaceConfig, init_zstd_workspace, zstd_workspace_sizes};
    let dec = zstd_workspace_sizes(&ZstdWorkspaceConfig {
        decode: true,
        encode: false,
        ..ZstdWorkspaceConfig::default()
    })
    .unwrap_or_else(|_| exit(7));
    print(&alloc::format!(
        "zstd decoder context: {} B",
        dec.decoder_bytes
    ));
    for window_log in 10..=17 {
        for hash_log in [0, window_log - 3, window_log + 1] {
            let Ok(enc) = zstd_workspace_sizes(&ZstdWorkspaceConfig {
                decode: false,
                encode: true,
                window_log,
                hash_log,
                ..ZstdWorkspaceConfig::default()
            }) else {
                continue;
            };
            print(&alloc::format!(
                "zstd encoder context, window_log {window_log}, hash_log {}: {} B",
                if hash_log == 0 {
                    window_log - 1
                } else {
                    hash_log
                },
                enc.encoder_bytes
            ));
        }
    }
    let window_log = option_env!("ZSTD_WINDOW_LOG")
        .and_then(|v| v.parse().ok())
        .unwrap_or(11);
    init_zstd_workspace(&ZstdWorkspaceConfig {
        decode: true,
        encode: true,
        window_log,
        ..ZstdWorkspaceConfig::default()
    })
    .unwrap_or_else(|_| exit(8));
    print(&alloc::format!(
        "zstd cases use window_log {window_log}, hash_log {}",
        window_log - 1
    ));
}

fn exit(code: u32) -> ! {
    let block = [0x20026u32, code];
    unsafe {
        core::arch::asm!("bkpt 0xAB", in("r0") 0x20u32, in("r1") &block as *const _ as u32);
    }
    loop {}
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn marker(case: u32) {
    black_box(case);
}

static FRAMES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/frames.bin"));
const ITEMS: usize = 16;
const K: usize = 8;

fn frames() -> Vec<&'static [u8]> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 2 <= FRAMES.len() {
        let n = u16::from_le_bytes([FRAMES[i], FRAMES[i + 1]]) as usize;
        out.push(&FRAMES[i + 2..i + 2 + n]);
        i += 2 + n;
    }
    out
}

#[cfg(feature = "batch")]
fn pack(codec: sedsnet::wire_bundle::batch::OuterCodec, g: &[&[u8]]) -> Vec<u8> {
    use sedsnet::wire_bundle::batch::{BatchOptions, BatchWriter};
    let mut w = BatchWriter::new(BatchOptions {
        codec,
        ..BatchOptions::default()
    });
    for f in g {
        if !w.try_push(f).unwrap_or(false) {
            exit(2);
        }
    }
    w.finish().unwrap_or_else(|| exit(3))
}

#[entry]
fn main() -> ! {
    let fr = frames();
    if fr.len() < K * ITEMS {
        exit(4);
    }
    let groups: Vec<&[&[u8]]> = fr.chunks(ITEMS).take(K).collect();
    #[cfg(feature = "workspace")]
    workspace();
    marker(0);
    for g in &groups {
        black_box(g);
    }
    marker(1);
    // Case 1/2: compact bundle pack, unpack.
    let mut bundles = Vec::new();
    for g in &groups {
        bundles.push(sedsnet::wire_bundle::pack_bundle(g).unwrap_or_else(|_| exit(5)));
    }
    marker(2);
    for b in &bundles {
        black_box(sedsnet::wire_bundle::unpack_bundle(b, &mut |f| {
            black_box(f);
            Ok(())
        }))
        .ok();
    }
    marker(3);
    #[cfg(feature = "batch")]
    {
        use sedsnet::wire_bundle::batch::{OuterCodec, unpack_batch};
        let mut codecs = Vec::new();
        codecs.push(OuterCodec::None);
        codecs.push(OuterCodec::LzLite);
        #[cfg(feature = "zstd")]
        codecs.push(OuterCodec::Zstd);
        let mut case = 3;
        for codec in codecs {
            let mut batches = Vec::new();
            for g in &groups {
                batches.push(pack(codec, g));
            }
            #[cfg(feature = "workspace")]
            print(&alloc::format!(
                "zstd-run bytes for {} batches of {ITEMS}, {codec:?}: {}",
                batches.len(),
                batches.iter().map(Vec::len).sum::<usize>()
            ));
            case += 1;
            marker(case);
            for b in &batches {
                if unpack_batch(b, &mut |f| {
                    black_box(f);
                    Ok(())
                })
                .unwrap_or(0)
                    != ITEMS
                {
                    exit(6);
                }
            }
            case += 1;
            marker(case);
        }
    }
    exit(0)
}
