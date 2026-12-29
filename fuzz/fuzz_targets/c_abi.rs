#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| sedsnet_fuzz::c_abi(data));
