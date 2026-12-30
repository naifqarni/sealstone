//! Sealing an account's secrets for the server to keep, and recovery codes.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::Error;
use crate::crypto::{self, SecretKey};
use crate::fixed;
use crate::identity::{AccountSecrets, check_username};

const BUNDLE_AAD: &str = "sealstone/v1/bundle";

/// The account's secrets, encrypted. Safe to store on the server.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SealedBundle(#[serde(with = "fixed::vec")] pub Vec<u8>);

fn aad(username: &str, kind: &str) -> Vec<u8> {
    crypto::sha256_parts(BUNDLE_AAD, &[username.as_bytes(), kind.as_bytes()]).to_vec()
}

pub fn seal_bundle(secrets: &AccountSecrets, key: &SecretKey, username: &str, kind: BundleKind) -> SealedBundle {
    let mut plain = fixed::encode(secrets);
    let out = crypto::seal(key, &plain, &aad(username, kind.label()));
    plain.zeroize();
    SealedBundle(out)
}

pub fn open_bundle(sealed: &SealedBundle, key: &SecretKey, username: &str, kind: BundleKind) -> Result<AccountSecrets, Error> {
    let mut plain = crypto::open(key, &sealed.0, &aad(username, kind.label()))?;
    let s = fixed::decode(&plain);
    plain.zeroize();
    s
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleKind {
    Password,
    Recovery,
}

impl BundleKind {
    fn label(self) -> &'static str {
        match self {
            BundleKind::Password => "password",
            BundleKind::Recovery => "recovery",
        }
    }
}

// ---------------------------------------------------------------------------
// Recovery codes: 160 random bits as 32 Crockford base32 characters.
// ---------------------------------------------------------------------------

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const RECOVERY_BYTES: usize = 20;

#[derive(Clone, Zeroize, zeroize::ZeroizeOnDrop, PartialEq, Eq)]
pub struct RecoveryCode([u8; RECOVERY_BYTES]);

impl core::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryCode(..)")
    }
}

impl RecoveryCode {
    pub fn generate() -> Self {
        RecoveryCode(crypto::random())
    }

    /// For display: `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
    pub fn display(&self) -> String {
        let mut bits: u64 = 0;
        let mut nbits = 0;
        let mut out = String::with_capacity(39);
        let mut count = 0;
        for b in self.0 {
            bits = (bits << 8) | u64::from(b);
            nbits += 8;
            while nbits >= 5 {
                nbits -= 5;
                if count > 0 && count % 4 == 0 {
                    out.push('-');
                }
                out.push(CROCKFORD[((bits >> nbits) & 31) as usize] as char);
                count += 1;
            }
        }
        out
    }

    /// Accepts what people type: any case, spaces or dashes, and the
    /// usual look-alikes (O for 0, I and L for 1).
    pub fn parse(s: &str) -> Result<Self, Error> {
        let mut bits: u64 = 0;
        let mut nbits = 0;
        let mut out = Vec::with_capacity(RECOVERY_BYTES);
        let mut chars = 0;
        for c in s.chars() {
            if c == '-' || c.is_whitespace() {
                continue;
            }
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let v = CROCKFORD.iter().position(|&x| x as char == c).ok_or(Error::Invalid("that recovery code has a character that can't be in one"))?;
            bits = (bits << 5) | v as u64;
            nbits += 5;
            chars += 1;
            if nbits >= 8 {
                nbits -= 8;
                out.push((bits >> nbits) as u8);
            }
        }
        if chars != 32 || out.len() != RECOVERY_BYTES {
            return Err(Error::Invalid("a recovery code has 32 characters"));
        }
        Ok(RecoveryCode(out.try_into().expect("length checked")))
    }

    /// The key that seals the recovery copy of the account's secrets. The
    /// code has 160 random bits, so no slow hashing is needed.
    pub fn bundle_key(&self, username: &str) -> Result<SecretKey, Error> {
        check_username(username)?;
        Ok(crypto::hkdf(&self.0, username.as_bytes(), "sealstone/v1/bundle-key/recovery", &[]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_code_roundtrip_and_typing() {
        let c = RecoveryCode::generate();
        let d = c.display();
        assert_eq!(d.len(), 39);
        assert_eq!(RecoveryCode::parse(&d).unwrap(), c);
        assert_eq!(RecoveryCode::parse(&d.to_lowercase().replace('-', " ")).unwrap(), c);
        assert!(RecoveryCode::parse(&d[..30]).is_err());
        assert!(RecoveryCode::parse(&format!("{d}0")).is_err());
        assert!(RecoveryCode::parse("UUUU-UUUU-UUUU-UUUU-UUUU-UUUU-UUUU-UUUU").is_err());
    }

    #[test]
    fn bundles_bind_user_and_kind() {
        let s = AccountSecrets::generate();
        let code = RecoveryCode::generate();
        let k = code.bundle_key("sara").unwrap();
        let b = seal_bundle(&s, &k, "sara", BundleKind::Recovery);
        assert!(open_bundle(&b, &k, "sara", BundleKind::Recovery).is_ok());
        assert!(open_bundle(&b, &k, "sarah", BundleKind::Recovery).is_err());
        assert!(open_bundle(&b, &k, "sara", BundleKind::Password).is_err());
        assert!(open_bundle(&b, &code.bundle_key("ali").unwrap(), "sara", BundleKind::Recovery).is_err());
    }
}
