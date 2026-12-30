//! Accounts' public identities and their private keys.
//!
//! An identity is a username bound to a signing key and a post-quantum
//! encryption key. It signs itself and goes into the transparency log, so a
//! server that hands out a different key for someone does so in public.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;
use crate::crypto::{self, Hash, KEM_PK_LEN, KemSecret, SIG_LEN, SIGN_PK_LEN, SigningKey};
use crate::fixed;

pub const USERNAME_MIN: usize = 3;
pub const USERNAME_MAX: usize = 32;

/// Usernames are ASCII only (no look-alike letters from other scripts):
/// lowercase letters, digits, and `.`, `_`, `-` inside; starting with a letter.
pub fn check_username(u: &str) -> Result<(), Error> {
    let b = u.as_bytes();
    if b.len() < USERNAME_MIN || b.len() > USERNAME_MAX {
        return Err(Error::Invalid("a username has 3 to 32 characters"));
    }
    if !b[0].is_ascii_lowercase() {
        return Err(Error::Invalid("a username starts with a lowercase letter"));
    }
    if !b
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
    {
        return Err(Error::Invalid(
            "a username uses only a-z, 0-9, dot, dash and underscore",
        ));
    }
    if matches!(b[b.len() - 1], b'.' | b'_' | b'-') {
        return Err(Error::Invalid("a username ends with a letter or digit"));
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct PublicIdentity {
    pub username: String,
    #[serde(with = "fixed")]
    pub sign_pk: [u8; SIGN_PK_LEN],
    #[serde(with = "fixed::vec")]
    pub kem_pk: Vec<u8>,
    /// Seconds since the Unix epoch, as claimed by the account's own device.
    pub created_at: u64,
}

/// A self-signed identity, as stored in the transparency log.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct IdentityRecord {
    pub identity: PublicIdentity,
    #[serde(with = "fixed")]
    pub sig: [u8; SIG_LEN],
}

const ID_SIG_LABEL: &str = "sealstone/v1/identity";

impl IdentityRecord {
    pub fn verify(&self) -> Result<(), Error> {
        check_username(&self.identity.username)?;
        if self.identity.kem_pk.len() != KEM_PK_LEN {
            return Err(Error::BadKey);
        }
        crypto::check_sign_pk(&self.identity.sign_pk)?;
        crypto::verify(
            &self.identity.sign_pk,
            ID_SIG_LABEL,
            &fixed::encode(&self.identity),
            &self.sig,
        )
    }

    pub fn hash(&self) -> Hash {
        crypto::sha256_parts("sealstone/v1/identity-hash", &[&fixed::encode(self)])
    }

    /// A 60-digit safety number people can compare in person or by phone,
    /// in 12 groups of 5 digits (the same shape Signal uses).
    pub fn safety_number(&self) -> String {
        safety_number(&self.identity)
    }
}

pub fn safety_number(id: &PublicIdentity) -> String {
    let h = crypto::sha256_parts(
        "sealstone/v1/safety-number",
        &[id.username.as_bytes(), &id.sign_pk, &id.kem_pk],
    );
    let h2 = crypto::sha256_parts("sealstone/v1/safety-number-2", &[&h]);
    let bytes: Vec<u8> = h.iter().chain(h2.iter()).copied().collect();
    let mut groups = Vec::with_capacity(12);
    for i in 0..12 {
        // 5 bytes give 40 bits; reduce mod 100000 (bias below 1e-6).
        let mut v: u64 = 0;
        for b in &bytes[i * 5..i * 5 + 5] {
            v = (v << 8) | u64::from(*b);
        }
        groups.push(format!("{:05}", v % 100_000));
    }
    groups.join(" ")
}

/// The private half of an account. Only ever held by the account's devices.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct AccountSecrets {
    #[serde(with = "fixed")]
    sign_seed: [u8; 32],
    #[serde(with = "fixed")]
    kem_seed: [u8; 32],
}

impl core::fmt::Debug for AccountSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AccountSecrets(..)")
    }
}

impl AccountSecrets {
    pub fn generate() -> Self {
        AccountSecrets {
            sign_seed: crypto::random(),
            kem_seed: crypto::random(),
        }
    }
    pub fn from_seeds(sign_seed: [u8; 32], kem_seed: [u8; 32]) -> Self {
        AccountSecrets {
            sign_seed,
            kem_seed,
        }
    }

    /// The password half of every device key (see `account::DeviceState`).
    pub fn password_key(&self) -> crypto::SecretKey {
        crypto::hkdf(
            &self.sign_seed,
            &self.kem_seed,
            "sealstone/v1/password-key",
            &[],
        )
    }
}

/// Usable account keys, rebuilt from [`AccountSecrets`].
#[derive(Clone, Debug)]
pub struct Account {
    pub username: String,
    pub signing: SigningKey,
    pub kem: KemSecret,
    pub record: IdentityRecord,
}

impl Account {
    /// Creates a brand-new account (new keys).
    pub fn create(username: &str, now: u64) -> Result<(Self, AccountSecrets), Error> {
        check_username(username)?;
        let secrets = AccountSecrets::generate();
        let identity = PublicIdentity {
            username: username.to_string(),
            sign_pk: SigningKey::from_seed(secrets.sign_seed).public(),
            kem_pk: KemSecret::from_seed(secrets.kem_seed).public().to_vec(),
            created_at: now,
        };
        let acct = Self::from_secrets(identity, &secrets)?;
        Ok((acct, secrets))
    }

    /// Rebuilds the account from its secrets and its published identity,
    /// checking that they belong together.
    pub fn from_secrets(identity: PublicIdentity, secrets: &AccountSecrets) -> Result<Self, Error> {
        let signing = SigningKey::from_seed(secrets.sign_seed);
        let kem = KemSecret::from_seed(secrets.kem_seed);
        if signing.public() != identity.sign_pk || kem.public() != identity.kem_pk.as_slice() {
            return Err(Error::Invalid("these keys do not belong to this account"));
        }
        let sig = signing.sign(ID_SIG_LABEL, &fixed::encode(&identity));
        let record = IdentityRecord { identity, sig };
        record.verify()?;
        Ok(Account {
            username: record.identity.username.clone(),
            signing,
            kem,
            record,
        })
    }

    pub fn identity(&self) -> &PublicIdentity {
        &self.record.identity
    }

    pub fn sign_pk(&self) -> [u8; 32] {
        self.signing.public()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        for ok in ["ali", "sara.k", "a1b", "user_name-2"] {
            check_username(ok).unwrap();
        }
        for bad in [
            "al",
            "Ali",
            "1ab",
            "ab.",
            "sаra",
            "a b",
            "ab@c",
            &"a".repeat(33),
        ] {
            assert!(check_username(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn record_signs_itself_and_detects_swaps() {
        let (a, secrets) = Account::create("sara", 1).unwrap();
        a.record.verify().unwrap();
        let mut swapped = a.record.clone();
        swapped.identity.kem_pk = KemSecret::generate().public().to_vec();
        assert!(swapped.verify().is_err());
        let again = Account::from_secrets(a.identity().clone(), &secrets).unwrap();
        assert_eq!(again.record, a.record);
        let (b, _) = Account::create("ali", 1).unwrap();
        assert!(Account::from_secrets(b.identity().clone(), &secrets).is_err());
        assert_ne!(a.record.safety_number(), b.record.safety_number());
        assert_eq!(a.record.safety_number().len(), 12 * 5 + 11);
    }
}
