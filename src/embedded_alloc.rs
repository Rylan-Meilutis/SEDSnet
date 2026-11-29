//! Global allocator and panic handler for bare-metal no_std builds.

use core::alloc::{GlobalAlloc, Layout};
use core::mem::size_of;

unsafe extern "C" {
    fn telemetryMalloc(size: usize) -> *mut core::ffi::c_void;
    fn telemetryFree(ptr: *mut core::ffi::c_void);
    fn telemetry_panic_hook(msg: *const u8, len: usize);
}

/// Global allocator that forwards to `telemetryMalloc` / `telemetryFree`
/// provided by the host environment.
struct TelemetryAlloc;

#[inline]
fn align_up(addr: usize, align: usize) -> usize {
    (addr + (align - 1)) & !(align - 1)
}

unsafe impl GlobalAlloc for TelemetryAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(size_of::<usize>());
        let header = size_of::<usize>();
        let total = match layout
            .size()
            .checked_add(align)
            .and_then(|v| v.checked_add(header))
        {
            Some(v) => v,
            None => return core::ptr::null_mut(),
        };

        let raw = unsafe { telemetryMalloc(total) as *mut u8 };
        if raw.is_null() {
            return core::ptr::null_mut();
        }

        let base = raw as usize + header;
        let aligned = align_up(base, align) as *mut u8;

        // Store the original pointer just before the aligned pointer.
        unsafe {
            let slot = (aligned as *mut usize).offset(-1);
            *slot = raw as usize;
        }

        aligned
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }

        let raw = unsafe {
            let slot = (ptr as *mut usize).offset(-1);
            *slot as *mut core::ffi::c_void
        };
        unsafe { telemetryFree(raw) };
    }
}

#[global_allocator]
static A: TelemetryAlloc = TelemetryAlloc;

// Panic handler for embedded
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let msg = b"rust panic";
    unsafe {
        telemetry_panic_hook(msg.as_ptr(), msg.len());
    }

    // Halt forever after panic.
    loop {}
}
