//! Wrapped keyrings come from the server. Opening garbage must fail cleanly.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sealstone_core::crypto::{KemSecret, kem_open, open, SecretKey};

fuzz_target!(|data: &[u8]| {
    let r = KemSecret::from_seed([9; 32]);
    assert!(kem_open(&r, data, b"ctx").is_err(), "random bytes opened as a wrap");
    let k = SecretKey::from_bytes([4; 32]);
    assert!(open(&k, data, b"aad").is_err(), "random bytes opened under a fixed key");
});
