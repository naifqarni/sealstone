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
    if !b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')) {
        return Err(Error::Invalid("a username uses only a-z, 0-9, dot, dash and underscore"));
    }
    if matches!(b[b.len() - 1], b'.' | b'_' | b'-') {
        return Err(Error::Invalid("a username ends with a letter or digit"));
    }
    Ok(())
}

/// Most devices one account may have at once.
pub const MAX_DEVICES: usize = 32;

/// A device of the account, as published: its id and its own encryption key
/// (new account keys are sealed to it when they are replaced).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DeviceKey {
    #[serde(with = "fixed")]
    pub device_id: [u8; 16],
    #[serde(with = "fixed::vec")]
    pub kem_pk: Vec<u8>,
}

/// One version of an account's public identity. Version 0 is made at
/// sign-up; each later version is signed by the one before it (see
/// [`check_successor`]) and goes into the transparency log, so every change
/// of keys or devices is public and in order.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct PublicIdentity {
    pub username: String,
    pub version: u64,
    /// Hash of the previous version's record (zeros for version 0).
    #[serde(with = "fixed")]
    pub prev: Hash,
    #[serde(with = "fixed")]
    pub sign_pk: [u8; SIGN_PK_LEN],
    #[serde(with = "fixed::vec")]
    pub kem_pk: Vec<u8>,
    /// Keys derived from the recovery code. Only the recovery code can
    /// change them, and a version signed with them always wins.
    #[serde(with = "fixed")]
    pub recovery_sign_pk: [u8; SIGN_PK_LEN],
    #[serde(with = "fixed::vec")]
    pub recovery_kem_pk: Vec<u8>,
    /// Every device that holds this version's keys.
    pub devices: Vec<DeviceKey>,
    /// Seconds since the Unix epoch, as claimed by the account's own device.
    pub created_at: u64,
}

/// Who signed a new version.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub enum Authority {
    /// Version 0: nobody before it.
    Genesis,
    /// The previous version's account key. May not change the recovery keys.
    Account(#[serde(with = "fixed")] [u8; SIG_LEN]),
    /// The previous version's recovery key (someone holding the recovery code).
    Recovery(#[serde(with = "fixed")] [u8; SIG_LEN]),
}

/// A self-signed identity version, as stored in the transparency log.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct IdentityRecord {
    pub identity: PublicIdentity,
    /// By this version's own account key.
    #[serde(with = "fixed")]
    pub sig: [u8; SIG_LEN],
    pub authority: Authority,
}

const ID_SIG_LABEL: &str = "sealstone/v1/identity";
const ID_CHANGE_LABEL: &str = "sealstone/v1/identity-change";

pub fn change_message(identity: &PublicIdentity) -> Vec<u8> {
    fixed::encode(identity)
}

impl IdentityRecord {
    /// Checks the record on its own: format and self-signature. Whether it
    /// may follow the previous version is [`check_successor`].
    pub fn verify(&self) -> Result<(), Error> {
        let id = &self.identity;
        check_username(&id.username)?;
        if id.kem_pk.len() != KEM_PK_LEN || id.recovery_kem_pk.len() != KEM_PK_LEN {
            return Err(Error::BadKey);
        }
        crypto::check_sign_pk(&id.sign_pk)?;
        crypto::check_sign_pk(&id.recovery_sign_pk)?;
        if id.sign_pk == id.recovery_sign_pk {
            return Err(Error::BadKey);
        }
        if id.devices.is_empty() || id.devices.len() > MAX_DEVICES {
            return Err(Error::Invalid("an account has 1 to 32 devices"));
        }
        for (i, d) in id.devices.iter().enumerate() {
            if d.kem_pk.len() != KEM_PK_LEN || id.devices[..i].iter().any(|o| o.device_id == d.device_id || o.kem_pk == d.kem_pk) {
                return Err(Error::Invalid("bad device list"));
            }
        }
        match (&self.authority, id.version) {
            (Authority::Genesis, 0) if id.prev == [0; 32] => {}
            (Authority::Genesis, _) => return Err(Error::Invalid("only version 0 has no authority")),
            (_, 0) => return Err(Error::Invalid("version 0 has no authority")),
            _ => {}
        }
        crypto::verify(&id.sign_pk, ID_SIG_LABEL, &fixed::encode(id), &self.sig)
    }

    pub fn device(&self, id: &[u8; 16]) -> Option<&DeviceKey> {
        self.identity.devices.iter().find(|d| &d.device_id == id)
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

/// May `next` follow `prev` in an account's history? This is the rule the
/// verifiable map applies to every identity leaf (and auditors check):
///
/// * same username, version + 1, `prev` = hash of the previous record;
/// * signed by the previous account key, which may not change the recovery
///   keys, or by the previous recovery key, which may change anything but
///   must also replace the recovery keys (the code has been typed in);
/// * a device leaving means new account keys (it held the old ones).
/// A version signed with the recovery code that also brought new account
/// keys: whoever used the code holds those keys, so other people's devices
/// wait for an owner before trusting them (SEAL-42). A recovery-signed
/// version that keeps the account keys (a new recovery code) gives nobody
/// keys they didn't have, and doesn't count.
pub fn recovery_took_keys(prev: &PublicIdentity, next: &IdentityRecord) -> bool {
    matches!(next.authority, Authority::Recovery(_)) && (next.identity.sign_pk != prev.sign_pk || next.identity.kem_pk != prev.kem_pk)
}

/// [`recovery_took_keys`] for any step of a chain starting after `from`.
/// Every recovery-signed step takes new keys ([`check_successor`]), so this
/// is "any step was signed by the recovery key".
pub fn chain_recovered<'a>(from: &PublicIdentity, chain: impl IntoIterator<Item = &'a IdentityRecord>) -> bool {
    let mut at = from;
    for r in chain {
        if recovery_took_keys(at, r) {
            return true;
        }
        at = &r.identity;
    }
    false
}

pub fn check_successor(prev: &IdentityRecord, next: &IdentityRecord) -> Result<(), Error> {
    next.verify()?;
    let (p, n) = (&prev.identity, &next.identity);
    if n.username != p.username || Some(n.version) != p.version.checked_add(1) || n.prev != prev.hash() {
        return Err(Error::Invalid("this identity version does not follow the previous one"));
    }
    let msg = change_message(n);
    match &next.authority {
        Authority::Genesis => return Err(Error::Invalid("only version 0 has no authority")),
        // Never the recovery keys: then whoever briefly holds a device
        // (stolen unlocked, malware, a talked-into approval) could kill the
        // owner's code and keep the account (SEAL-41). The code is what
        // takes an account back.
        Authority::Account(sig) => {
            crypto::verify(&p.sign_pk, ID_CHANGE_LABEL, &msg, sig)?;
            if n.recovery_sign_pk != p.recovery_sign_pk || n.recovery_kem_pk != p.recovery_kem_pk {
                return Err(Error::Invalid("only the recovery code can change the recovery keys"));
            }
        }
        Authority::Recovery(sig) => {
            crypto::verify(&p.recovery_sign_pk, ID_CHANGE_LABEL, &msg, sig)?;
            if n.recovery_sign_pk == p.recovery_sign_pk || n.recovery_kem_pk == p.recovery_kem_pk {
                return Err(Error::Invalid("recovery must set a new recovery code"));
            }
            // And new account keys: whoever signs with the recovery key could
            // open the recovery bundle and holds the old ones. Without this, a
            // recovery could keep the keys and rotate them later with an
            // account signature, which is never held for owners (SEAL-77).
            if n.sign_pk == p.sign_pk || n.kem_pk == p.kem_pk {
                return Err(Error::Invalid("recovery must set new account keys"));
            }
        }
    }
    let removed = p.devices.iter().any(|d| !n.devices.iter().any(|x| x.device_id == d.device_id && x.kem_pk == d.kem_pk));
    if removed && (n.sign_pk == p.sign_pk || n.kem_pk == p.kem_pk) {
        return Err(Error::Invalid("removing a device must replace the account keys"));
    }
    Ok(())
}

pub fn safety_number(id: &PublicIdentity) -> String {
    let h = crypto::sha256_parts("sealstone/v1/safety-number", &[id.username.as_bytes(), &id.sign_pk, &id.kem_pk]);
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
        AccountSecrets { sign_seed: crypto::random(), kem_seed: crypto::random() }
    }
    pub fn from_seeds(sign_seed: [u8; 32], kem_seed: [u8; 32]) -> Self {
        AccountSecrets { sign_seed, kem_seed }
    }

    /// The password half of every device key (see `account::DeviceState`).
    pub fn password_key(&self) -> crypto::SecretKey {
        crypto::hkdf(&self.sign_seed, &self.kem_seed, "sealstone/v1/password-key", &[])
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

impl AccountSecrets {
    pub fn sign_pk(&self) -> [u8; SIGN_PK_LEN] {
        SigningKey::from_seed(self.sign_seed).public()
    }
    pub fn kem_pk(&self) -> Vec<u8> {
        KemSecret::from_seed(self.kem_seed).public().to_vec()
    }
    pub fn signing(&self) -> SigningKey {
        SigningKey::from_seed(self.sign_seed)
    }
    pub fn kem(&self) -> KemSecret {
        KemSecret::from_seed(self.kem_seed)
    }
}

/// The public keys that go with a recovery code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPublic {
    pub sign_pk: [u8; SIGN_PK_LEN],
    pub kem_pk: Vec<u8>,
}

/// Signs `identity` as a new version. `authority` is who approves it.
pub fn sign_version(identity: PublicIdentity, secrets: &AccountSecrets, authority: impl FnOnce(&[u8]) -> Authority) -> Result<IdentityRecord, Error> {
    let signing = secrets.signing();
    if signing.public() != identity.sign_pk || secrets.kem_pk() != identity.kem_pk {
        return Err(Error::Invalid("these keys do not belong to this account"));
    }
    let msg = change_message(&identity);
    let authority = authority(&msg);
    let sig = signing.sign(ID_SIG_LABEL, &fixed::encode(&identity));
    let record = IdentityRecord { identity, sig, authority };
    record.verify()?;
    Ok(record)
}

/// Signs a change message with an account or recovery signing key.
pub fn sign_change(key: &SigningKey, msg: &[u8]) -> [u8; SIG_LEN] {
    key.sign(ID_CHANGE_LABEL, msg)
}

impl Account {
    /// Creates a brand-new account (new keys) with its first device.
    pub fn create(username: &str, now: u64, recovery: &RecoveryPublic, device: DeviceKey) -> Result<(Self, AccountSecrets), Error> {
        check_username(username)?;
        let secrets = AccountSecrets::generate();
        let identity = PublicIdentity {
            username: username.to_string(),
            version: 0,
            prev: [0; 32],
            sign_pk: secrets.sign_pk(),
            kem_pk: secrets.kem_pk(),
            recovery_sign_pk: recovery.sign_pk,
            recovery_kem_pk: recovery.kem_pk.clone(),
            devices: vec![device],
            created_at: now,
        };
        let record = sign_version(identity, &secrets, |_| Authority::Genesis)?;
        let acct = Self::from_secrets(record, &secrets)?;
        Ok((acct, secrets))
    }

    /// Rebuilds the account from its secrets and its published record,
    /// checking that they belong together.
    pub fn from_secrets(record: IdentityRecord, secrets: &AccountSecrets) -> Result<Self, Error> {
        let signing = secrets.signing();
        let kem = secrets.kem();
        if signing.public() != record.identity.sign_pk || kem.public() != record.identity.kem_pk.as_slice() {
            return Err(Error::Invalid("these keys do not belong to this account"));
        }
        record.verify()?;
        Ok(Account { username: record.identity.username.clone(), signing, kem, record })
    }

    pub fn identity(&self) -> &PublicIdentity {
        &self.record.identity
    }

    pub fn sign_pk(&self) -> [u8; 32] {
        self.signing.public()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn usernames() {
        for ok in ["ali", "sara.k", "a1b", "user_name-2"] {
            check_username(ok).unwrap();
        }
        for bad in ["al", "Ali", "1ab", "ab.", "sаra", "a b", "ab@c", &"a".repeat(33)] {
            assert!(check_username(bad).is_err(), "{bad}");
        }
    }

    pub(crate) fn test_recovery() -> (SigningKey, KemSecret, RecoveryPublic) {
        let (s, k) = (SigningKey::generate(), KemSecret::generate());
        let p = RecoveryPublic { sign_pk: s.public(), kem_pk: k.public().to_vec() };
        (s, k, p)
    }

    pub(crate) fn test_device(i: u8) -> DeviceKey {
        DeviceKey { device_id: [i; 16], kem_pk: KemSecret::from_seed([i; 32]).public().to_vec() }
    }

    #[test]
    fn record_signs_itself_and_detects_swaps() {
        let (_, _, rp) = test_recovery();
        let (a, secrets) = Account::create("sara", 1, &rp, test_device(1)).unwrap();
        a.record.verify().unwrap();
        let mut swapped = a.record.clone();
        swapped.identity.kem_pk = KemSecret::generate().public().to_vec();
        assert!(swapped.verify().is_err());
        let again = Account::from_secrets(a.record.clone(), &secrets).unwrap();
        assert_eq!(again.record, a.record);
        let (b, _) = Account::create("ali", 1, &rp, test_device(2)).unwrap();
        assert!(Account::from_secrets(b.record.clone(), &secrets).is_err());
        assert_ne!(a.record.safety_number(), b.record.safety_number());
        assert_eq!(a.record.safety_number().len(), 12 * 5 + 11);
    }

    #[test]
    fn versions_follow_the_rules() {
        let (rs, _, rp) = test_recovery();
        let (a, s0) = Account::create("sara", 1, &rp, test_device(1)).unwrap();
        let v0 = a.record.clone();
        let next = |prev: &IdentityRecord, f: &dyn Fn(&mut PublicIdentity)| {
            let mut id = prev.identity.clone();
            id.version += 1;
            id.prev = prev.hash();
            f(&mut id);
            id
        };
        // Adding a device with the account key: fine.
        let id1 = next(&v0, &|id| id.devices.push(test_device(2)));
        let v1 = sign_version(id1, &s0, |m| Authority::Account(sign_change(&s0.signing(), m))).unwrap();
        check_successor(&v0, &v1).unwrap();
        // Removing a device without new keys: refused.
        let id2 = next(&v1, &|id| {
            id.devices.pop();
        });
        let bad = sign_version(id2, &s0, |m| Authority::Account(sign_change(&s0.signing(), m))).unwrap();
        assert!(check_successor(&v1, &bad).is_err());
        // Removing it with new keys: fine.
        let s2 = AccountSecrets::generate();
        let id2 = next(&v1, &|id| {
            id.devices.pop();
            id.sign_pk = s2.sign_pk();
            id.kem_pk = s2.kem_pk();
        });
        let v2 = sign_version(id2.clone(), &s2, |m| Authority::Account(sign_change(&s0.signing(), m))).unwrap();
        check_successor(&v1, &v2).unwrap();
        // Signed by someone else, skipping a version, or a wrong prev: refused.
        let x = SigningKey::generate();
        assert!(check_successor(&v1, &sign_version(id2.clone(), &s2, |m| Authority::Account(sign_change(&x, m))).unwrap()).is_err());
        assert!(check_successor(&v0, &v2).is_err());
        // The account key can't change the recovery keys (SEAL-41).
        let (_, _, rp2) = test_recovery();
        let id3 = next(&v2, &|id| {
            id.recovery_sign_pk = rp2.sign_pk;
            id.recovery_kem_pk = rp2.kem_pk.clone();
        });
        assert!(check_successor(&v2, &sign_version(id3.clone(), &s2, |m| Authority::Account(sign_change(&s2.signing(), m))).unwrap()).is_err());
        // The recovery key can, and must.
        // ... only together with new account keys (SEAL-77).
        assert!(check_successor(&v2, &sign_version(id3.clone(), &s2, |m| Authority::Recovery(sign_change(&rs, m))).unwrap()).is_err());
        let s3 = AccountSecrets::generate();
        let mut id3k = id3.clone();
        id3k.sign_pk = s3.sign_pk();
        id3k.kem_pk = s3.kem_pk();
        let v3 = sign_version(id3k, &s3, |m| Authority::Recovery(sign_change(&rs, m))).unwrap();
        check_successor(&v2, &v3).unwrap();
        assert!(chain_recovered(&v2.identity, [&v3]));
        assert!(!chain_recovered(&v1.identity, [&v2]));
        let id3b = next(&v2, &|_| {});
        assert!(check_successor(&v2, &sign_version(id3b, &s2, |m| Authority::Recovery(sign_change(&rs, m))).unwrap()).is_err());
    }

    /// SEAL-41: someone holding a device for a moment makes new keys, keeps
    /// only their own device and tries to set their own recovery code. That
    /// is refused; whatever they can sign, the owner's code still takes the
    /// account back.
    #[test]
    fn a_device_thief_cannot_kill_the_owners_code() {
        let (owner_rs, _, rp) = test_recovery();
        let (a, s0) = Account::create("sara", 1, &rp, test_device(1)).unwrap();
        let v0 = a.record.clone();
        let (_, _, thief_rp) = test_recovery();
        let ts = AccountSecrets::generate();
        let mut id = v0.identity.clone();
        id.version = 1;
        id.prev = v0.hash();
        id.sign_pk = ts.sign_pk();
        id.kem_pk = ts.kem_pk();
        id.devices = vec![test_device(9)];
        let mut with_code = id.clone();
        with_code.recovery_sign_pk = thief_rp.sign_pk;
        with_code.recovery_kem_pk = thief_rp.kem_pk.clone();
        let take = sign_version(with_code, &ts, |m| Authority::Account(sign_change(&s0.signing(), m))).unwrap();
        assert!(check_successor(&v0, &take).is_err());
        // Without touching the code they can rotate and drop the owner's
        // devices, but the owner's code then signs the next version.
        let v1 = sign_version(id, &ts, |m| Authority::Account(sign_change(&s0.signing(), m))).unwrap();
        check_successor(&v0, &v1).unwrap();
        let os = AccountSecrets::generate();
        let (_, _, new_rp) = test_recovery();
        let mut back = v1.identity.clone();
        back.version = 2;
        back.prev = v1.hash();
        back.sign_pk = os.sign_pk();
        back.kem_pk = os.kem_pk();
        back.devices = vec![test_device(1)];
        back.recovery_sign_pk = new_rp.sign_pk;
        back.recovery_kem_pk = new_rp.kem_pk.clone();
        let v2 = sign_version(back, &os, |m| Authority::Recovery(sign_change(&owner_rs, m))).unwrap();
        check_successor(&v1, &v2).unwrap();
    }
}
