#![no_main]
use libfuzzer_sys::fuzz_target;

// Any byte string: parse must never panic, and a successful parse must
// serialize back to the exact same bytes.
fuzz_target!(|data: &[u8]| {
    if let Ok(h) = sv_crypto::Header::parse(data) {
        assert_eq!(&h.to_bytes()[..], data);
    }
});
