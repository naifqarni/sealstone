//! Device state, trust memory and codes people type: decoding must not
//! panic and must round-trip.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sealstone_core::account::{self, DeviceState, RecoveryCode};
use sealstone_core::client::TrustState;

fuzz_target!(|data: &[u8]| {
    if let Ok(t) = TrustState::decode(data) {
        assert_eq!(t.encode(), data, "non-canonical trust state accepted");
    }
    if let Ok(d) = DeviceState::decode(data) {
        assert_eq!(d.encode(), data, "non-canonical device state accepted");
    }
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(c) = RecoveryCode::parse(s) {
            assert_eq!(RecoveryCode::parse(&c.display()).unwrap().display(), c.display());
        }
        if let Ok(c) = account::parse_approval_code(s) {
            assert_eq!(account::parse_approval_code(&account::display_approval_code(&c)).unwrap(), c);
        }
    }
});
