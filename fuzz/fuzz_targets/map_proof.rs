//! Map proofs come from the server for every lookup and sync. Soundness: a
//! proof that verifies against a real map's root must give the value the
//! map really holds for that key (or absence only when the key is absent).
#![no_main]
use libfuzzer_sys::fuzz_target;
use sealstone_core::api::LogLeaf;
use sealstone_core::fixed;
use sealstone_core::map::{self, Map, MapProof};

fuzz_target!(|input: (Vec<[u8; 32]>, u8, Vec<u8>)| {
    let (spaces, pick, proof_bytes) = input;
    let mut m = Map::default();
    for (i, s) in spaces.iter().take(64).enumerate() {
        let _ = m.apply(i as u64, &LogLeaf::Entry { space: *s, seq: 0, entry_hash: [i as u8; 32], epoch: 0 });
    }
    let root = m.root();
    let key = match spaces.get(pick as usize % spaces.len().max(1)) {
        Some(s) if pick & 0x80 == 0 => map::space_key(s),
        _ => sealstone_core::crypto::sha256(&proof_bytes),
    };
    // The honest proof always verifies to the truth.
    let honest = m.prove(&key);
    assert_eq!(map::verify(&root, &key, &honest).ok(), Some(m.get(&key).cloned()));
    // Any other proof that verifies must agree with it.
    if let Ok(p) = fixed::decode::<MapProof>(&proof_bytes) {
        if let Ok(v) = map::verify(&root, &key, &p) {
            assert_eq!(v.as_ref(), m.get(&key), "a forged map proof verified to a wrong answer");
        }
    }
});
