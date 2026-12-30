//! The witness's add-checkpoint request body (untrusted, from the log server).
#![no_main]
use libfuzzer_sys::fuzz_target;
use sealstone_core::note::AddCheckpoint;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(r) = AddCheckpoint::parse(s) {
        assert!(r.proof.len() <= 63);
        assert_eq!(r.to_body(), s, "add-checkpoint body did not round-trip");
    }
});
