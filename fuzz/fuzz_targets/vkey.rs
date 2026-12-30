//! Verifier keys are configuration, but witnesses and tools exchange them as text.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sealstone_core::note::NoteVerifier;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(v) = NoteVerifier::from_vkey(s) {
        assert_eq!(NoteVerifier::from_vkey(&v.to_vkey()).unwrap(), v);
    }
});
