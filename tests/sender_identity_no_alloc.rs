#![cfg(feature = "std")]
use sedsnet::{
    router::{Router, RouterConfig},
    wire_format,
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    ffi::{c_char, c_void},
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
// Exercise the public C ABI symbols; the Rust c_api module stays private.
unsafe extern "C" {
    safe fn seds_router_new(
        now: Option<extern "C" fn(*mut c_void) -> u64>,
        user: *mut c_void,
        handlers: *const c_void,
        count: usize,
    ) -> *mut c_void;
    safe fn seds_router_free(router: *mut c_void);
    safe fn seds_router_add_side_packed(
        router: *mut c_void,
        name: *const c_char,
        len: usize,
        tx: Option<extern "C" fn(*const u8, usize, *mut c_void) -> i32>,
        user: *mut c_void,
        reliable: bool,
    ) -> i32;
    safe fn seds_router_receive_packed_from_side(
        router: *mut c_void,
        side: u32,
        data: *const u8,
        len: usize,
    ) -> i32;
    safe fn seds_router_process_all_queues(router: *mut c_void) -> i32;
    safe fn seds_router_sender_matches_hostname(
        router: *const c_void,
        sender: *const c_char,
        sender_len: usize,
        hostname: *const c_char,
        hostname_len: usize,
    ) -> bool;
    safe fn seds_router_sender_matches_station(
        router: *const c_void,
        sender: *const c_char,
        sender_len: usize,
        station: *const c_char,
        station_len: usize,
    ) -> bool;
}
thread_local! {
    static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
    // Set while a diagnostic backtrace is being captured and printed, so the
    // allocations it makes itself are neither counted nor traced.
    static TRACING: Cell<bool> = const { Cell::new(false) };
}
// Diagnostic, off by default: with SEDSNET_ALLOC_TRACE set, every counted
// allocation prints its backtrace (run with --nocapture to see it).
static TRACE: AtomicBool = AtomicBool::new(false);
/// Start counting this thread's allocations. Reads the environment first,
/// because that read allocates.
fn arm() {
    TRACE.store(
        std::env::var_os("SEDSNET_ALLOC_TRACE").is_some(),
        Ordering::Relaxed,
    );
    COUNT.with(|c| c.set(Some(0)));
}
struct Counting;
#[global_allocator]
static ALLOCATOR: Counting = Counting;
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if !TRACING.try_with(Cell::get).unwrap_or(true) {
            let counted = COUNT
                .try_with(|c| match c.get() {
                    Some(n) => {
                        c.set(Some(n + 1));
                        true
                    }
                    None => false,
                })
                .unwrap_or(false);
            if counted && TRACE.load(Ordering::Relaxed) {
                TRACING.with(|t| t.set(true));
                eprintln!(
                    "SEDSNET_ALLOC_TRACE: counted allocation of {} bytes at\n{}",
                    l.size(),
                    std::backtrace::Backtrace::force_capture()
                );
                TRACING.with(|t| t.set(false));
            }
        }
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}
extern "C" fn discard(_: *const u8, _: usize, _: *mut c_void) -> i32 {
    0
}
#[test]
fn sender_match_rust_and_c_predicates_allocate_nothing() {
    let name = "identity-allocation-source";
    let frames = Arc::new(Mutex::new(Vec::new()));
    let capture = frames.clone();
    let producer = Router::new_with_clock(
        RouterConfig::new([])
            .with_hostname(name)
            .with_static_address(101),
        Box::new(|| 1),
    );
    producer.add_side_packed("wire", move |wire| {
        capture.lock().unwrap().push(wire.to_vec());
        Ok(())
    });
    producer.announce_discovery().unwrap();
    producer.process_all_queues_with_timeout(0).unwrap();
    let frames = frames.lock().unwrap();
    let compact = format!(
        "@addr:{}",
        wire_format::peek_envelope(&frames[0])
            .unwrap()
            .source_address
    );
    let receiver = Router::new_with_clock(
        RouterConfig::new([])
            .with_hostname("identity-allocation-receiver")
            .with_static_address(5000),
        Box::new(|| 1),
    );
    let side = receiver.add_side_packed("source", |_| Ok(()));
    assert!(!receiver.sender_matches_hostname(&compact, name));
    let c = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
    assert!(!c.is_null());
    let c_side = seds_router_add_side_packed(
        c,
        c"source".as_ptr(),
        6,
        Some(discard),
        ptr::null_mut(),
        false,
    );
    assert!(c_side >= 0);
    let expected = name.as_ptr() as *const c_char;
    assert!(!seds_router_sender_matches_hostname(
        c,
        compact.as_ptr() as *const c_char,
        compact.len(),
        expected,
        name.len()
    ));
    for wire in frames.iter() {
        receiver.rx_packed_from_side(wire, side).unwrap();
        assert_eq!(
            seds_router_receive_packed_from_side(c, c_side as u32, wire.as_ptr(), wire.len()),
            0
        );
    }
    receiver.process_all_queues_with_timeout(0).unwrap();
    assert_eq!(seds_router_process_all_queues(c), 0);
    let assigned = "@addr:101";
    let unknown = "@addr:4294967295";
    arm();
    for _ in 0..1000 {
        assert!(receiver.sender_matches_hostname(name, name));
        assert!(receiver.sender_matches_hostname(&compact, name));
        assert!(receiver.sender_matches_hostname(assigned, name));
        assert!(!receiver.sender_matches_hostname(unknown, name));
        assert!(seds_router_sender_matches_hostname(
            c,
            compact.as_ptr() as *const c_char,
            compact.len(),
            expected,
            name.len()
        ));
        assert!(seds_router_sender_matches_hostname(
            c,
            assigned.as_ptr() as *const c_char,
            assigned.len(),
            expected,
            name.len()
        ));
    }
    let allocations = COUNT.with(|c| c.replace(None)).unwrap();
    assert_eq!(allocations, 0);
    seds_router_free(c);
    eprintln!(
        "SENDER_MATCH_ALLOCATION: calls=6000 Rust_and_C allocations={allocations} compact={compact} assigned={assigned}"
    );
}

/// The station predicate, Rust and C, allocates nothing either, and both agree.
#[test]
fn station_match_rust_and_c_predicates_allocate_nothing() {
    let receiver = Router::new_with_clock(
        RouterConfig::new([]).with_hostname("station-allocation-receiver"),
        Box::new(|| 1),
    );
    let c = seds_router_new(None, ptr::null_mut(), ptr::null(), 0);
    assert!(!c.is_null());
    let station = "RRLS";
    let compact = format!("@addr:{}", sedsnet::packet::sender_address_u32(station));
    let other = "GS";
    let round = || {
        assert!(receiver.sender_matches_station(&compact, station));
        assert!(!receiver.sender_matches_station(&compact, other));
        assert!(receiver.sender_matches_station(station, station));
        assert!(seds_router_sender_matches_station(
            c,
            compact.as_ptr() as *const c_char,
            compact.len(),
            station.as_ptr() as *const c_char,
            station.len()
        ));
        assert!(!seds_router_sender_matches_station(
            c,
            compact.as_ptr() as *const c_char,
            compact.len(),
            other.as_ptr() as *const c_char,
            other.len()
        ));
    };
    // Warm up before counting. On macOS (and other targets where std's Mutex
    // is pthread-backed) the first lock of a std::sync::Mutex boxes its
    // pthread_mutex_t, so each router's first state lock allocates once.
    // Linux's futex Mutex never allocates, and no_std builds use
    // telemetry_lock, so the predicates themselves stay allocation-free; this
    // one-time std cost belongs to the router, not to the measured calls.
    round();
    arm();
    for _ in 0..1000 {
        round();
    }
    assert_eq!(COUNT.with(|n| n.replace(None)), Some(0));
    seds_router_free(c);
}
