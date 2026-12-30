//! Signed notes and checkpoints come straight from the server and from
//! witnesses. Parsing must never panic, and anything that parses must
//! re-serialize to the same bytes (one encoding per value), and a verified
//! checkpoint must really be signed by the pinned keys.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sealstone_core::crypto::SigningKey;
use sealstone_core::note::{Checkpoint, NoteVerifier, SignedNote, TrustPolicy, VerifierKind};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(n) = SignedNote::parse(s) {
        assert_eq!(n.to_string(), s, "note did not round-trip");
        if let Ok(cp) = Checkpoint::parse_body(&n.text) {
            assert_eq!(cp.body(), n.text, "checkpoint body did not round-trip");
        }
    }
    let log = SigningKey::from_seed([1; 32]);
    let w = SigningKey::from_seed([2; 32]);
    let p = TrustPolicy::new(
        "fuzz.example/log",
        NoteVerifier::new("fuzz.example/log", log.public(), VerifierKind::Ed25519).unwrap(),
        vec![NoteVerifier::new("w.example", w.public(), VerifierKind::Cosignature).unwrap()],
        1,
        u64::MAX,
    )
    .unwrap();
    // Random input can't carry valid signatures from these keys.
    assert!(p.verify(s, 1_000_000).is_err(), "random note verified under the pinned keys");
});
