#![no_main]
use libfuzzer_sys::fuzz_target;

// Parse must never panic; whatever parses must survive a serialize/parse round trip.
fuzz_target!(|data: &str| {
    if let Ok(pairs) = sv_core::dotenv::parse(data) {
        let text = sv_core::dotenv::to_dotenv(pairs.iter().map(|p| (p.key.as_str(), p.value.as_str())));
        let again = sv_core::dotenv::parse(&text).expect("serialized output must parse");
        assert_eq!(pairs.len(), again.len());
        for (a, b) in pairs.iter().zip(again.iter()) {
            assert_eq!(a.key, b.key);
            assert_eq!(*a.value, *b.value);
        }
    }
});
