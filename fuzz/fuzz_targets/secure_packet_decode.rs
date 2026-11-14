#![no_main]
use libfuzzer_sys::fuzz_target;
use julyses_core::SecurePacket;

fuzz_target!(|data: &[u8]| {
    let _ = SecurePacket::decode(data);
});
