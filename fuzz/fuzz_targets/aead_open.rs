#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

// Random blobs under a fixed key must be rejected without panicking.
fuzz_target!(|data: &[u8]| {
    static KEY: OnceLock<sv_crypto::SecretKey> = OnceLock::new();
    let key = KEY.get_or_init(sv_crypto::SecretKey::random);
    assert!(sv_crypto::open(sv_crypto::AeadId::Aes256Gcm, key, b"aad", data).is_err());
});
