//! Identity records arrive from the server for every person you share with.
//! Decoding must be canonical (one byte string per value) and verification
//! must never panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sealstone_core::fixed;
use sealstone_core::identity::IdentityRecord;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = fixed::decode::<IdentityRecord>(data) {
        assert_eq!(fixed::encode(&r), data, "non-canonical identity accepted");
        let _ = r.verify();
        let _ = r.safety_number();
    }
});
