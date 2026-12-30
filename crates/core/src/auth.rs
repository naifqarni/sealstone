//! Password sign-in with OPAQUE (RFC 9807, via the NCC-audited `opaque-ke`).
//!
//! The password never leaves the device, not even hashed. The server stores
//! a "password file" that cannot be used to check guesses without talking to
//! the server, and both sides end with a shared session key. The client also
//! gets an `export_key`, known only to it, which unlocks the account's keys.

use opaque_ke::CipherSuite;
use opaque_ke::generic_array::{ArrayLength, GenericArray};

use crate::crypto::{self, SecretKey};

/// The OPAQUE configuration both sides use. Changing it locks everyone out.
pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2_010::Sha512>;
    type Ksf = HardenedArgon2;
}

/// Argon2id with RFC 9106's second recommended setting: 64 MiB, 3 passes,
/// 1 lane. Runs on the device, so the server's CPU is not the limit.
#[derive(Default)]
pub struct HardenedArgon2;

pub const ARGON2_M_KIB: u32 = 64 * 1024;
pub const ARGON2_T: u32 = 3;
pub const ARGON2_P: u32 = 1;

impl opaque_ke::ksf::Ksf for HardenedArgon2 {
    fn hash<L: ArrayLength<u8>>(&self, input: GenericArray<u8, L>) -> Result<GenericArray<u8, L>, opaque_ke::errors::InternalError> {
        let params = argon2::Params::new(ARGON2_M_KIB, ARGON2_T, ARGON2_P, Some(L::USIZE))
            .map_err(|_| opaque_ke::errors::InternalError::KsfError)?;
        let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut out = GenericArray::default();
        // OPAQUE's OPRF output is already unique per user, so a fixed salt is
        // what RFC 9807 specifies.
        a.hash_password_into(&input, &[0; argon2::RECOMMENDED_SALT_LEN], &mut out)
            .map_err(|_| opaque_ke::errors::InternalError::KsfError)?;
        Ok(out)
    }
}

/// Fast KSF for tests only (never compiled into a release build of the client).
#[cfg(any(test, feature = "test-fast-ksf"))]
pub struct TestSuite;
#[cfg(any(test, feature = "test-fast-ksf"))]
impl CipherSuite for TestSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2_010::Sha512>;
    type Ksf = opaque_ke::ksf::Identity;
}

/// The OPAQUE context string; binds sign-ins to this product and version.
pub const CONTEXT: &[u8] = b"sealstone/v1/opaque";

/// Turns OPAQUE's export key into the key that seals the account's secrets.
pub fn bundle_key_from_export(export_key: &[u8], username: &str) -> SecretKey {
    crypto::hkdf(export_key, username.as_bytes(), "sealstone/v1/bundle-key/password", &[])
}

/// Random generator for opaque-ke (rand_core 0.6 API, OS randomness).
pub fn rng() -> rand_core_06::OsRng {
    rand_core_06::OsRng
}
