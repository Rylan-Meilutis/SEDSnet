//! Cortex-M4 (no_std, `embedded` feature) performance smoke.
//!
//! Runs under `qemu-system-arm -M mps2-an386 -icount shift=SHIFT`: with
//! icount every guest instruction advances virtual time by exactly
//! 2^SHIFT ns, so the 25 MHz CMSDK timer reads give an exact,
//! host-independent instruction count. The heap comes from a size-class
//! allocator behind the firmware hooks `telemetryMalloc`/`telemetryFree`
//! (constant time, like a board's pool allocator), counted on every call.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "../scenarios.rs"]
mod scenarios;

use core::sync::atomic::{AtomicU32, Ordering};
use cortex_m_rt::entry;

/// Must match the `-icount shift=` argument perf_smoke.py passes.
const ICOUNT_SHIFT: u32 = 7;
/// CMSDK APB timer 0 of mps2-an386, clocked at 25 MHz (40 ns per tick).
const TIMER0: usize = 0x4000_0000;
const TICK_NS: u64 = 40;

// ---------------------------------------------------------------------------
// Semihosting
// ---------------------------------------------------------------------------

fn semihost(op: u32, arg: *const u8) -> u32 {
    let r: u32;
    unsafe {
        core::arch::asm!("bkpt 0xAB", inout("r0") op => r, in("r1") arg);
    }
    r
}

fn write_str(s: &str) {
    // SYS_OPEN(":tt", "w") once for the console handle, then SYS_WRITE.
    static mut HANDLE: u32 = u32::MAX;
    unsafe {
        if HANDLE == u32::MAX {
            let open = [c":tt".as_ptr() as u32, 4, 3];
            HANDLE = semihost(0x01, open.as_ptr().cast());
        }
        let block = [HANDLE, s.as_ptr() as u32, s.len() as u32];
        semihost(0x05, block.as_ptr().cast());
    }
}

fn exit(code: u32) -> ! {
    // SYS_EXIT with ADP_Stopped_ApplicationExit (0x20026) and a status.
    let block = [0x20026u32, code];
    semihost(0x20, block.as_ptr().cast());
    loop {}
}

// ---------------------------------------------------------------------------
// Firmware hooks
// ---------------------------------------------------------------------------

static LOCKS: AtomicU32 = AtomicU32::new(0);

#[unsafe(no_mangle)]
pub extern "C" fn telemetry_lock() {
    LOCKS.fetch_add(1, Ordering::Relaxed);
}
#[unsafe(no_mangle)]
pub extern "C" fn telemetry_unlock() {}

#[unsafe(no_mangle)]
pub extern "C" fn telemetry_panic_hook(msg: *const u8, len: usize) {
    let msg = unsafe { core::slice::from_raw_parts(msg, len) };
    write_str("PERF panic ");
    write_str(core::str::from_utf8(msg).unwrap_or("?"));
    // Code addresses on the stack (return addresses), for symbolizing.
    let sp: usize;
    unsafe { core::arch::asm!("mov {}, sp", out(reg) sp) };
    let mut line = alloc::string::String::from(" stack:");
    for i in 0..256 {
        let word = unsafe { core::ptr::read_volatile((sp + i * 4) as *const u32) };
        if word & 1 == 1 && (0x400..0x40_0000).contains(&word) {
            line.push_str(&alloc::format!(" {word:#x}"));
        }
    }
    write_str(&line);
    write_str("\n");
    exit(1)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_error_msg(msg: *const u8, len: usize) {
    let msg = unsafe { core::slice::from_raw_parts(msg, len) };
    write_str("PERF error ");
    write_str(core::str::from_utf8(msg).unwrap_or("?"));
    write_str("\n");
}

// Size-class allocator: power-of-two blocks from 16 B to 8 MiB, each with
// an 8-byte header (class, requested size). Freed blocks go to their class's
// free list; new blocks are carved from the arena.
// The heap lives in the board's 16 MiB PSRAM (0x2100_0000), leaving the
// 4 MiB SRAM to the program's data and stack.
const ARENA_BASE: usize = 0x2100_0000;
const ARENA_BYTES: usize = 16 * 1024 * 1024;
const CLASSES: usize = 20;
static mut NEXT: usize = 0;
static mut FREE: [usize; CLASSES] = [0; CLASSES];
static mut STATS: scenarios::AllocStats = scenarios::AllocStats {
    allocs: 0,
    bytes: 0,
    live: 0,
    peak: 0,
};

fn class_of(size: usize) -> Option<usize> {
    let block = (size + 8).max(16).next_power_of_two();
    let class = block.trailing_zeros() as usize - 4;
    (class < CLASSES).then_some(class)
}

#[unsafe(no_mangle)]
pub extern "C" fn telemetryMalloc(size: usize) -> *mut core::ffi::c_void {
    let Some(class) = class_of(size) else {
        return core::ptr::null_mut();
    };
    unsafe {
        let base = ARENA_BASE as *mut u8;
        let block = if FREE[class] != 0 {
            let block = FREE[class] as *mut u8;
            FREE[class] = *(block.add(8) as *const usize);
            block
        } else {
            let len = 16usize << class;
            if NEXT + len > ARENA_BYTES {
                return core::ptr::null_mut();
            }
            let block = base.add(NEXT);
            NEXT += len;
            block
        };
        *(block as *mut u32) = class as u32;
        *(block.add(4) as *mut u32) = size as u32;
        let stats = &mut *(&raw mut STATS);
        stats.allocs += 1;
        stats.bytes += size as u64;
        stats.live += size as u64;
        stats.peak = stats.peak.max(stats.live);
        block.add(8).cast()
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn telemetryFree(ptr: *mut core::ffi::c_void) {
    if ptr.is_null() {
        return;
    }
    unsafe {
        let block = ptr.cast::<u8>().sub(8);
        let class = *(block as *const u32) as usize;
        let size = *(block.add(4) as *const u32);
        (&mut *(&raw mut STATS)).live -= u64::from(size);
        *(block.add(8) as *mut usize) = FREE[class];
        FREE[class] = block as usize;
    }
}

// The bundled zstd's C code allocates through libc; a board's libc heap
// is counted here like the SDK's own.
#[unsafe(no_mangle)]
pub extern "C" fn malloc(size: usize) -> *mut core::ffi::c_void {
    telemetryMalloc(size)
}
#[unsafe(no_mangle)]
pub extern "C" fn free(ptr: *mut core::ffi::c_void) {
    telemetryFree(ptr)
}

mod platform {
    use super::*;

    pub fn instructions() -> Option<u64> {
        // The timer counts down from 0xFFFF_FFFF; extend it to 64 bits.
        static mut LAST: u32 = u32::MAX;
        static mut HIGH: u64 = 0;
        unsafe {
            let value = core::ptr::read_volatile((TIMER0 + 4) as *const u32);
            if value > LAST {
                HIGH += 1 << 32;
            }
            LAST = value;
            let ticks = HIGH + u64::from(u32::MAX - value);
            Some((ticks * TICK_NS) >> ICOUNT_SHIFT)
        }
    }

    pub fn alloc_stats() -> scenarios::AllocStats {
        unsafe { *(&raw const STATS) }
    }

    pub fn reset_peak() {
        unsafe {
            let stats = &mut *(&raw mut STATS);
            stats.peak = stats.live;
        }
    }

    pub fn trace_scenario(_name: &str) -> bool {
        false
    }

    pub fn tracing(_on: bool) {}

    pub fn locks() -> u64 {
        u64::from(LOCKS.load(Ordering::Relaxed))
    }

    pub fn emit(line: &str) {
        write_str(line);
        write_str("\n");
    }
}

unsafe extern "C" {
    static mut _stack_start: u32;
}

#[entry]
fn main() -> ! {
    unsafe {
        // Start the free-running timer: reload and value at the top, enable.
        core::ptr::write_volatile((TIMER0 + 8) as *mut u32, u32::MAX);
        core::ptr::write_volatile((TIMER0 + 4) as *mut u32, u32::MAX);
        core::ptr::write_volatile(TIMER0 as *mut u32, 1);
    }
    // Paint the stack below the current frame to measure its high-water.
    let sp: usize;
    unsafe { core::arch::asm!("mov {}, sp", out(reg) sp) };
    let top = &raw const _stack_start as usize;
    let floor = top - 256 * 1024;
    let mut p = floor;
    while p < sp - 64 {
        unsafe { core::ptr::write_volatile(p as *mut u32, 0xA5A5_A5A5) };
        p += 4;
    }
    platform::emit("PERF platform=mcu counter=icount");
    scenarios::run_all();
    let mut p = floor;
    while p < sp && unsafe { core::ptr::read_volatile(p as *const u32) } == 0xA5A5_A5A5 {
        p += 4;
    }
    platform::emit(&alloc::format!(
        "PERF name=stack.high_water ops=1 insns=- allocs=- bytes={0} peak={0} locks=- clock=- max=-",
        top - p
    ));
    exit(0)
}
