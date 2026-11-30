//! Hosted (std) performance smoke.
//!
//! Instructions come from the Linux user-space retired-instruction counter
//! (`perf_event_open`, kernel work excluded). Without it (no PMU, as on most
//! CI virtual machines, or a restrictive `perf_event_paranoid`) only the
//! allocation counts are reported; those are deterministic everywhere.

extern crate alloc;

#[path = "../scenarios.rs"]
mod scenarios;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);

// Allocation tracing (SEDSNET_PERF_TRACE_ALLOCS=<scenario prefix>): prints
// a backtrace of every allocation inside that scenario's measured regions.
static TRACING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
thread_local! { static IN_TRACE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) }; }

fn trace_alloc(size: u64) {
    if !TRACING.load(Ordering::Relaxed) || IN_TRACE.with(|t| t.replace(true)) {
        return;
    }
    let bt = std::backtrace::Backtrace::force_capture().to_string();
    // Frame lines are followed by their "at <file>:<line>" lines; keep the
    // frames located in the SEDSnet sources.
    let mut frames: Vec<String> = Vec::new();
    let mut name = "";
    for line in bt.lines().map(str::trim) {
        if let Some(at) = line.strip_prefix("at ") {
            let in_sdk = at.contains("/src/")
                && !at.contains("/rustc/")
                && !at.contains("/.cargo/")
                && !at.contains("perf-smoke");
            if in_sdk && frames.len() < 10 {
                let short = at.rsplit_once("/src/").map_or(at, |(_, rest)| rest);
                frames.push(format!("{name} ({short})"));
            }
        } else if let Some((_, rest)) = line.split_once(": ") {
            name = rest;
        }
    }
    eprintln!("ALLOC {size} B\n    {}", frames.join("\n    "));
    IN_TRACE.with(|t| t.set(false));
}

fn grew(size: u64) {
    trace_alloc(size);
    ALLOCS.fetch_add(1, Ordering::Relaxed);
    BYTES.fetch_add(size, Ordering::Relaxed);
    let live = LIVE.fetch_add(size, Ordering::Relaxed) + size;
    PEAK.fetch_max(live, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grew(layout.size() as u64);
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        grew(layout.size() as u64);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // A reallocation counts as one allocation of the new size.
        LIVE.fetch_sub(layout.size() as u64, Ordering::Relaxed);
        grew(new_size as u64);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod counter {
    use core::ffi::{c_int, c_long, c_ulong, c_void};
    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    }
    const SYS_PERF_EVENT_OPEN: c_long = 298;
    const PERF_EVENT_IOC_ENABLE: c_ulong = 0x2400;

    /// A running user-space instruction counter, or None.
    pub fn open() -> Option<c_int> {
        // struct perf_event_attr, PERF_ATTR_SIZE_VER5 (112 bytes).
        let mut attr = [0u64; 14];
        attr[0] = 112u64 << 32; // type = PERF_TYPE_HARDWARE (0), size
        attr[1] = 1; // config = PERF_COUNT_HW_INSTRUCTIONS
        // flags: disabled | exclude_kernel | exclude_hv
        attr[5] = 1 | (1 << 5) | (1 << 6);
        let fd = unsafe { syscall(SYS_PERF_EVENT_OPEN, attr.as_ptr(), 0i32, -1i32, -1i32, 0u64) };
        if fd < 0 {
            return None;
        }
        let fd = fd as c_int;
        unsafe { ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) };
        // A virtual PMU may open but never count.
        let probe = |fd| {
            let mut buf = [0u8; 8];
            let n = unsafe { read(fd, buf.as_mut_ptr().cast(), 8) };
            (n == 8).then(|| u64::from_ne_bytes(buf))
        };
        let a = probe(fd)?;
        let mut x = 0u64;
        for i in 0..1000u64 {
            x = core::hint::black_box(x.wrapping_add(i));
        }
        let b = probe(fd)?;
        (b > a + 1000).then_some(fd)
    }

    pub fn value(fd: c_int) -> u64 {
        let mut buf = [0u8; 8];
        let n = unsafe { read(fd, buf.as_mut_ptr().cast(), 8) };
        assert_eq!(n, 8, "perf counter read");
        u64::from_ne_bytes(buf)
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
mod counter {
    pub fn open() -> Option<i32> {
        None
    }
    pub fn value(_fd: i32) -> u64 {
        0
    }
}

mod platform {
    use super::*;
    use std::sync::OnceLock;

    static COUNTER: OnceLock<Option<i32>> = OnceLock::new();

    pub fn instructions() -> Option<u64> {
        let fd = (*COUNTER.get_or_init(|| {
            if std::env::var_os("SEDSNET_PERF_NO_COUNTER").is_some() {
                None
            } else {
                counter::open()
            }
        }))?;
        Some(counter::value(fd))
    }

    pub fn alloc_stats() -> scenarios::AllocStats {
        scenarios::AllocStats {
            allocs: ALLOCS.load(Ordering::Relaxed),
            bytes: BYTES.load(Ordering::Relaxed),
            live: LIVE.load(Ordering::Relaxed),
            peak: PEAK.load(Ordering::Relaxed),
        }
    }

    pub fn reset_peak() {
        PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    pub fn locks() -> u64 {
        0
    }

    pub fn trace_scenario(name: &str) -> bool {
        std::env::var("SEDSNET_PERF_TRACE_ALLOCS")
            .is_ok_and(|p| !p.is_empty() && name.starts_with(p.as_str()))
    }

    pub fn tracing(on: bool) {
        TRACING.store(on, Ordering::Relaxed);
    }

    pub fn emit(line: &str) {
        println!("{line}");
    }
}

fn main() {
    println!(
        "PERF platform=host counter={}",
        if platform::instructions().is_some() {
            "perf_event"
        } else {
            "none"
        }
    );
    scenarios::run_all();
}
