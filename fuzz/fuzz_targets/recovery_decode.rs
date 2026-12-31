#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    if let Ok(k) = sv_crypto::recovery::decode(data) {
        let text = sv_crypto::recovery::encode(&k);
        assert_eq!(sv_crypto::recovery::decode(&text).unwrap().expose(), k.expose());
    }
});
