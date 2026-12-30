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
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, opaque_ke::errors::InternalError> {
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
#[cfg(any(test, feature = "insecure-test-fast-ksf"))]
pub struct TestSuite;
#[cfg(any(test, feature = "insecure-test-fast-ksf"))]
impl CipherSuite for TestSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2_010::Sha512>;
    type Ksf = opaque_ke::ksf::Identity;
}

/// The suite clients and servers actually run. With the `insecure-test-fast-ksf`
/// feature (tests only) Argon2 is skipped; release builds refuse that.
#[cfg(not(feature = "insecure-test-fast-ksf"))]
pub type ActiveSuite = Suite;
#[cfg(feature = "insecure-test-fast-ksf")]
pub type ActiveSuite = TestSuite;
#[cfg(all(feature = "insecure-test-fast-ksf", not(debug_assertions)))]
compile_error!(
    "the insecure-test-fast-ksf feature disables password hardening and must never be used in a release build"
);

/// The OPAQUE context string; binds sign-ins to this product and version.
pub const CONTEXT: &[u8] = b"sealstone/v1/opaque";

/// The OPAQUE identities both sides must use. `server_id` is the
/// deployment's log origin (e.g. `drive.example.com/sealstone-log`), so a
/// password file from one server can't be used for another.
pub fn identifiers<'a>(username: &'a str, server_id: &'a str) -> opaque_ke::Identifiers<'a> {
    opaque_ke::Identifiers {
        client: Some(username.as_bytes()),
        server: Some(server_id.as_bytes()),
    }
}

/// Turns OPAQUE's export key into the key that seals the account's secrets.
pub fn bundle_key_from_export(export_key: &[u8], username: &str) -> SecretKey {
    crypto::hkdf(
        export_key,
        username.as_bytes(),
        "sealstone/v1/bundle-key/password",
        &[],
    )
}

/// Random generator for opaque-ke (rand_core 0.6 API, OS randomness).
pub fn rng() -> rand_core_06::OsRng {
    rand_core_06::OsRng
}

#[cfg(test)]
mod tests {
    use super::*;
    use opaque_ke::*;

    /// Full sign-up and sign-in, the way client and server must call it.
    #[test]
    fn opaque_signup_and_login_agree() {
        type S = TestSuite;
        let mut r = rng();
        let setup = ServerSetup::<S>::new(&mut r);
        let (user, server_id, pw) = (
            "sara",
            "drive.example.com/sealstone-log",
            b"correct horse".as_slice(),
        );

        let c = ClientRegistration::<S>::start(&mut r, pw).unwrap();
        let s = ServerRegistration::<S>::start(&setup, c.message, user.as_bytes()).unwrap();
        let fin = c
            .state
            .finish(
                &mut r,
                pw,
                s.message,
                ClientRegistrationFinishParameters::new(identifiers(user, server_id), None),
            )
            .unwrap();
        let file = ServerRegistration::<S>::finish(fin.message);

        let login = |pw: &[u8]| {
            let c = ClientLogin::<S>::start(&mut rng(), pw).unwrap();
            let params = ServerLoginParameters {
                context: Some(CONTEXT),
                identifiers: identifiers(user, server_id),
            };
            let s = ServerLogin::start(
                &mut rng(),
                &setup,
                Some(file.clone()),
                c.message,
                user.as_bytes(),
                params,
            )
            .unwrap();
            let cf = c.state.finish(
                &mut rng(),
                pw,
                s.message,
                ClientLoginFinishParameters::new(Some(CONTEXT), identifiers(user, server_id), None),
            )?;
            let params = ServerLoginParameters {
                context: Some(CONTEXT),
                identifiers: identifiers(user, server_id),
            };
            let sf = s.state.finish(cf.message, params)?;
            Ok::<_, opaque_ke::errors::ProtocolError>((
                cf.export_key,
                cf.session_key,
                sf.session_key,
            ))
        };
        let (export, ck, sk) = login(pw).unwrap();
        assert_eq!(ck, sk);
        assert_eq!(export, fin.export_key);
        assert!(login(b"wrong").is_err());
    }
}
