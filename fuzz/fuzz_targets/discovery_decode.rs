#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| sedsnet_fuzz::discovery_decode(data));
