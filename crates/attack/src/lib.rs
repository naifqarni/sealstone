//! Attack tests for Sealstone. Everything here plays the dishonest server,
//! a malicious member or a hostile network, and checks that devices notice.
//! The tests live in `tests/`; this library holds shared attacker helpers.

pub mod ed25519 {
    /// The order of the Ed25519 base point, little-endian.
    pub const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    /// Returns `sig` with `S` replaced by `S + L`: the same signature
    /// mathematically, a different byte string. A strict verifier rejects it.
    pub fn malleate(sig: &[u8; 64]) -> [u8; 64] {
        let mut out = *sig;
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(sig[32 + i]) + u16::from(L[i]) + carry;
            out[32 + i] = v as u8;
            carry = v >> 8;
        }
        out
    }
}
