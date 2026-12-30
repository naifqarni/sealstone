//! Auditing witnesses replay leaves the server sends. Replaying any byte
//! strings must never panic, and an accepted MapRoot must equal the map.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sealstone_core::api::LogLeaf;
use sealstone_core::fixed;
use sealstone_core::map::Auditor;

fuzz_target!(|leaves: Vec<Vec<u8>>| {
    let mut a = Auditor::default();
    for b in leaves.iter().take(256) {
        let before = a.map.root();
        if a.push(b).is_ok() {
            if let Ok(LogLeaf::MapRoot { root, .. }) = fixed::decode::<LogLeaf>(b) {
                assert_eq!(root, before, "a MapRoot that differs from the map was accepted");
            }
        }
    }
});
