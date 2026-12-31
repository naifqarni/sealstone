//! Sealing an account's secrets for the server to keep, device keys, and
//! recovery codes.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::Error;
use crate::crypto::{self, KemSecret, SecretKey, SigningKey};
use crate::fixed;
use crate::identity::{AccountSecrets, DeviceKey, RecoveryPublic, check_username};

const BUNDLE_AAD: &str = "sealstone/v1/bundle";

/// Most older key versions a bundle carries (to read spaces not yet moved
/// to the newest keys).
pub const MAX_OLDER_KEYS: usize = 16;

/// Something encrypted for the server to keep.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SealedBundle(#[serde(with = "fixed::vec")] pub Vec<u8>);

fn aad(username: &str, kind: &str) -> Vec<u8> {
    crypto::sha256_parts(BUNDLE_AAD, &[username.as_bytes(), kind.as_bytes()]).to_vec()
}

/// The account's current secrets and, newest first, the ones they replaced.
#[derive(Clone, Serialize, Deserialize, Zeroize, zeroize::ZeroizeOnDrop)]
pub struct KeyHistory {
    pub current: AccountSecrets,
    pub older: Vec<AccountSecrets>,
}

impl core::fmt::Debug for KeyHistory {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KeyHistory({} older)", self.older.len())
    }
}

impl KeyHistory {
    pub fn new(current: AccountSecrets) -> Self {
        KeyHistory { current, older: Vec::new() }
    }

    /// The history after replacing the current secrets with `next`.
    pub fn rotated(&self, next: AccountSecrets) -> Self {
        let mut older = vec![self.current.clone()];
        older.extend(self.older.iter().cloned());
        older.truncate(MAX_OLDER_KEYS);
        KeyHistory { current: next, older }
    }

    pub fn all(&self) -> impl Iterator<Item = &AccountSecrets> {
        core::iter::once(&self.current).chain(self.older.iter())
    }

    fn encode(&self) -> Vec<u8> {
        fixed::encode(self)
    }

    fn decode(b: &[u8]) -> Result<Self, Error> {
        let h: KeyHistory = fixed::decode(b)?;
        if h.older.len() > MAX_OLDER_KEYS {
            return Err(Error::Malformed("key history"));
        }
        Ok(h)
    }
}

// ---------------------------------------------------------------------------
// Device keys (review finding SEAL-05)
//
// The server must never hold anything that a password guess opens: it can
// run OPAQUE's OPRF itself, so it can guess passwords offline. So account
// secrets are sealed per device, in two layers:
//
// * to the device's own X-Wing key (its secret never leaves the device);
// * under the password key: derived from the account secrets, kept on the
//   server only wrapped under the OPAQUE export key, and released only
//   after a successful (online, rate-limited) sign-in.
//
// The server alone lacks the device key. A copied browser profile alone
// lacks the password key. Both together are needed. Any device holding the
// account secrets can make a bundle for another listed device from its
// public key alone, which is how new keys reach every device.
// ---------------------------------------------------------------------------

/// The password key, wrapped under the OPAQUE export key (server keeps it).
pub fn wrap_password_key(password_key: &SecretKey, export_key: &[u8], username: &str) -> SealedBundle {
    let k = crate::auth::bundle_key_from_export(export_key, username);
    SealedBundle(crypto::seal(&k, password_key.as_bytes(), &aad(username, "password-key")))
}

pub fn unwrap_password_key(wrap: &SealedBundle, export_key: &[u8], username: &str) -> Result<SecretKey, Error> {
    let k = crate::auth::bundle_key_from_export(export_key, username);
    let mut raw = crypto::open(&k, &wrap.0, &aad(username, "password-key"))?;
    let out: Result<[u8; 32], _> = raw.as_slice().try_into();
    raw.zeroize();
    Ok(SecretKey::from_bytes(out.map_err(|_| Error::Malformed("password key"))?))
}

fn device_context(username: &str, device_id: &[u8; 16]) -> Vec<u8> {
    crypto::sha256_parts("sealstone/v1/device-bundle", &[username.as_bytes(), device_id]).to_vec()
}

fn device_inner_key(password_key: &SecretKey, username: &str, device_id: &[u8; 16]) -> SecretKey {
    password_key.derive("sealstone/v1/bundle-key/device", &[username.as_bytes(), device_id])
}

/// Seals `keys` for one listed device.
pub fn seal_for_device(keys: &KeyHistory, device: &DeviceKey, username: &str) -> Result<SealedBundle, Error> {
    let k = device_inner_key(&keys.current.password_key(), username, &device.device_id);
    let mut plain = keys.encode();
    let inner = crypto::seal(&k, &plain, &aad(username, "device"));
    plain.zeroize();
    Ok(SealedBundle(crypto::kem_seal(&device.kem_pk, &inner, &device_context(username, &device.device_id))?))
}

fn recovery_context(username: &str) -> Vec<u8> {
    crypto::sha256_parts("sealstone/v1/recovery-bundle", &[username.as_bytes()]).to_vec()
}

/// Seals `keys` for the recovery code (to its public key).
pub fn seal_for_recovery(keys: &KeyHistory, recovery_kem_pk: &[u8], username: &str) -> Result<SealedBundle, Error> {
    let mut plain = keys.encode();
    let out = crypto::kem_seal(recovery_kem_pk, &plain, &recovery_context(username));
    plain.zeroize();
    Ok(SealedBundle(out?))
}

/// What a device keeps locally (the web app: IndexedDB, wrapped by a
/// non-extractable WebCrypto key). Never sent to the server.
#[derive(Clone, Serialize, Deserialize, Zeroize, zeroize::ZeroizeOnDrop, PartialEq, Eq)]
pub struct DeviceState {
    pub username: String,
    #[serde(with = "fixed")]
    pub device_id: [u8; 16],
    #[serde(with = "fixed")]
    secret: [u8; 32],
}

impl core::fmt::Debug for DeviceState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DeviceState({}, {})", self.username, hex::encode(self.device_id))
    }
}

impl DeviceState {
    pub fn generate(username: &str) -> Self {
        DeviceState { username: username.into(), device_id: crypto::random(), secret: crypto::random() }
    }

    pub fn encode(&self) -> Vec<u8> {
        fixed::encode(self)
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let s: DeviceState = fixed::decode(b)?;
        check_username(&s.username)?;
        Ok(s)
    }

    fn kem(&self) -> KemSecret {
        let k = crypto::hkdf(&self.secret, &self.device_id, "sealstone/v1/device-kem", &[]);
        KemSecret::from_seed(*k.as_bytes())
    }

    /// The device's sign-in key (REV-04): proves at sign-in that this
    /// browser holds the device, not only its id. Its own label, so it
    /// shares nothing with the bundle key.
    pub fn login_key(&self) -> crypto::SigningKey {
        let k = crypto::hkdf(&self.secret, &self.device_id, "sealstone/v1/device-login-key", &[]);
        crypto::SigningKey::from_seed(*k.as_bytes())
    }

    pub fn login_pk(&self) -> [u8; 32] {
        self.login_key().public()
    }

    /// Opens a device-claim challenge (`/devices/claim/start`), for a device
    /// approved before devices had login keys.
    pub fn open_claim(&self, sealed: &[u8]) -> Result<[u8; 32], Error> {
        let n = crypto::kem_open(&self.kem(), sealed, &crate::api::claim_context(&self.username, &self.device_id))?;
        n.as_slice().try_into().map_err(|_| Error::Malformed("claim nonce"))
    }

    /// Seals the reload key (REV-05) under this device's secret and the
    /// session's reload secret, which exists only while the session does:
    /// a copied browser profile opens nothing once the session ends, and
    /// the server's secret alone opens nothing either.
    pub fn seal_reload(&self, session_secret: &[u8; 32], reload_key: &[u8; 32]) -> Vec<u8> {
        crypto::seal(&self.reload_seal_key(session_secret), reload_key, &self.device_id)
    }

    pub fn open_reload(&self, session_secret: &[u8; 32], sealed: &[u8]) -> Result<[u8; 32], Error> {
        let k = crypto::open(&self.reload_seal_key(session_secret), sealed, &self.device_id)?;
        k.as_slice().try_into().map_err(|_| Error::Malformed("reload key"))
    }

    fn reload_seal_key(&self, session_secret: &[u8; 32]) -> crypto::SecretKey {
        crypto::hkdf(&self.secret, session_secret, "sealstone/v1/reload-seal", &[self.username.as_bytes(), &self.device_id])
    }

    /// The public half, as listed in the account's identity.
    pub fn public(&self) -> DeviceKey {
        DeviceKey { device_id: self.device_id, kem_pk: self.kem().public().to_vec() }
    }

    /// Opens this device's bundle with the password key.
    pub fn open(&self, bundle: &SealedBundle, password_key: &SecretKey) -> Result<KeyHistory, Error> {
        let inner = crypto::kem_open(&self.kem(), &bundle.0, &device_context(&self.username, &self.device_id))?;
        let k = device_inner_key(password_key, &self.username, &self.device_id);
        let mut plain = crypto::open(&k, &inner, &aad(&self.username, "device"))?;
        let h = KeyHistory::decode(&plain);
        plain.zeroize();
        h
    }
}

/// The code a new device shows, and the device approving it types in. It is
/// a hash of the request, so a server that swaps the new device's key (or
/// its name) changes the code; 128 bits can't be matched by grinding.
/// Covers everything the server stores for the new device, so what the
/// approver compares is what is kept: its keys (KEM and login) and name.
pub fn approval_code(username: &str, request_id: &[u8; 16], device_id: &[u8; 16], kem_pk: &[u8], login_pk: &[u8; 32], name: &str) -> [u8; 16] {
    let h = crypto::sha256_parts("sealstone/v1/device-code", &[username.as_bytes(), request_id, device_id, kem_pk, login_pk, name.as_bytes()]);
    h[..16].try_into().expect("16 bytes")
}

/// For display: 26 characters in groups (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX`).
pub fn display_approval_code(code: &[u8; 16]) -> String {
    crockford_encode(code)
}

pub fn parse_approval_code(s: &str) -> Result<[u8; 16], Error> {
    let v = crockford_decode(s, 26).ok_or(Error::Invalid("a device code has 26 letters and digits"))?;
    v.try_into().map_err(|_| Error::Invalid("a device code has 26 letters and digits"))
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
        crockford_encode(&self.0)
    }

    /// Accepts what people type: any case, spaces or dashes, and the
    /// usual look-alikes (O for 0, I and L for 1).
    pub fn parse(s: &str) -> Result<Self, Error> {
        let v = crockford_decode(s, 32).ok_or(Error::Invalid("a recovery code has 32 letters and digits"))?;
        Ok(RecoveryCode(v.try_into().map_err(|_| Error::Invalid("a recovery code has 32 letters and digits"))?))
    }

    /// Sign-up asks the person to type one group back (1-based, 1..=8), so
    /// the code can't be skipped: a lost device and a lost code lose the
    /// account.
    pub fn confirm_group(&self, group: usize, typed: &str) -> bool {
        let d = self.display();
        let Some(want) = d.split('-').nth(group.wrapping_sub(1)) else {
            return false;
        };
        let typed: String = typed.chars().filter(|c| !c.is_whitespace() && *c != '-').map(normalize).collect();
        crypto::ct_eq(typed.as_bytes(), want.as_bytes())
    }

    /// The recovery keys this code stands for. The code has 160 random
    /// bits, so no slow hashing is needed.
    fn keys(&self, username: &str) -> Result<(SigningKey, KemSecret), Error> {
        check_username(username)?;
        let s = crypto::hkdf(&self.0, username.as_bytes(), "sealstone/v1/recovery/sign", &[]);
        let k = crypto::hkdf(&self.0, username.as_bytes(), "sealstone/v1/recovery/kem", &[]);
        Ok((SigningKey::from_seed(*s.as_bytes()), KemSecret::from_seed(*k.as_bytes())))
    }

    pub fn public(&self, username: &str) -> Result<RecoveryPublic, Error> {
        let (s, k) = self.keys(username)?;
        Ok(RecoveryPublic { sign_pk: s.public(), kem_pk: k.public().to_vec() })
    }

    /// The signing key that approves a recovery (`Authority::Recovery`).
    pub fn signing_key(&self, username: &str) -> Result<SigningKey, Error> {
        Ok(self.keys(username)?.0)
    }

    /// Opens the recovery bundle.
    pub fn open(&self, bundle: &SealedBundle, username: &str) -> Result<KeyHistory, Error> {
        let (_, k) = self.keys(username)?;
        let mut plain = crypto::kem_open(&k, &bundle.0, &recovery_context(username))?;
        let h = KeyHistory::decode(&plain);
        plain.zeroize();
        h
    }
}

fn normalize(c: char) -> char {
    match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        c => c,
    }
}

fn crockford_encode(bytes: &[u8]) -> String {
    let mut bits: u64 = 0;
    let mut nbits = 0;
    let mut out = String::new();
    let mut count = 0;
    let mut push = |v: u64, out: &mut String| {
        if count > 0 && count % 4 == 0 {
            out.push('-');
        }
        out.push(CROCKFORD[(v & 31) as usize] as char);
        count += 1;
    };
    for &b in bytes {
        bits = (bits << 8) | u64::from(b);
        nbits += 8;
        while nbits >= 5 {
            nbits -= 5;
            push(bits >> nbits, &mut out);
        }
    }
    if nbits > 0 {
        push(bits << (5 - nbits), &mut out);
    }
    out
}

/// Decodes exactly `chars` characters; padding bits must be zero.
fn crockford_decode(s: &str, chars: usize) -> Option<Vec<u8>> {
    let mut bits: u64 = 0;
    let mut nbits = 0;
    let mut out = Vec::new();
    let mut n = 0;
    for c in s.chars() {
        if c == '-' || c.is_whitespace() {
            continue;
        }
        let v = CROCKFORD.iter().position(|&x| x as char == normalize(c))?;
        bits = (bits << 5) | v as u64;
        nbits += 5;
        n += 1;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
        }
    }
    if n != chars || bits & ((1 << nbits) - 1) != 0 {
        return None;
    }
    Some(out)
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
        let g3 = d.split('-').nth(2).unwrap().to_lowercase();
        assert!(c.confirm_group(3, &g3));
        assert!(!c.confirm_group(4, &g3) || d.split('-').nth(3).unwrap().eq_ignore_ascii_case(&g3));
        assert!(!c.confirm_group(0, &g3) && !c.confirm_group(9, &g3));
    }

    #[test]
    fn approval_codes() {
        let code = approval_code("sara", &[1; 16], &[2; 16], b"pk", &[3; 32], "Laptop");
        let d = display_approval_code(&code);
        assert_eq!(d.replace('-', "").len(), 26);
        assert_eq!(parse_approval_code(&d.to_lowercase()).unwrap(), code);
        // Changing any part changes the code.
        assert_ne!(code, approval_code("sara", &[1; 16], &[2; 16], b"pk2", &[3; 32], "Laptop"));
        assert_ne!(code, approval_code("sara", &[1; 16], &[2; 16], b"pk", &[4; 32], "Laptop"));
        assert_ne!(code, approval_code("sara", &[1; 16], &[2; 16], b"pk", &[3; 32], "Phone"));
        assert_ne!(code, approval_code("sarah", &[1; 16], &[2; 16], b"pk", &[3; 32], "Laptop"));
        // Non-zero padding bits are refused (one code, one spelling).
        let mut bad: Vec<char> = d.replace('-', "").chars().collect();
        let last = CROCKFORD.iter().position(|&x| x as char == bad[25]).unwrap();
        bad[25] = CROCKFORD[last | 1] as char;
        if last & 1 == 0 {
            assert!(parse_approval_code(&bad.iter().collect::<String>()).is_err());
        }
    }

    #[test]
    fn device_bundle_needs_both_halves() {
        let keys = KeyHistory::new(AccountSecrets::generate());
        let dev = DeviceState::generate("sara");
        let b = seal_for_device(&keys, &dev.public(), "sara").unwrap();
        let pk = keys.current.password_key();
        assert!(dev.open(&b, &pk).is_ok());
        // Without the password key (stolen profile) or the device key (server): no.
        assert!(dev.open(&b, &SecretKey::generate()).is_err());
        assert!(DeviceState::generate("sara").open(&b, &pk).is_err());
        let export = [7u8; 64];
        let w = wrap_password_key(&pk, &export, "sara");
        assert_eq!(unwrap_password_key(&w, &export, "sara").unwrap().as_bytes(), pk.as_bytes());
        assert!(unwrap_password_key(&w, &[8u8; 64], "sara").is_err());
        assert!(unwrap_password_key(&w, &export, "sarah").is_err());
        assert_eq!(DeviceState::decode(&dev.encode()).unwrap(), dev);
        // History keeps older keys, newest first, capped.
        let mut h = keys.clone();
        for _ in 0..20 {
            h = h.rotated(AccountSecrets::generate());
        }
        assert_eq!(h.older.len(), MAX_OLDER_KEYS);
    }

    #[test]
    fn recovery_bundles_bind_user() {
        let keys = KeyHistory::new(AccountSecrets::generate());
        let code = RecoveryCode::generate();
        let b = seal_for_recovery(&keys, &code.public("sara").unwrap().kem_pk, "sara").unwrap();
        assert!(code.open(&b, "sara").is_ok());
        assert!(code.open(&b, "sarah").is_err());
        assert!(RecoveryCode::generate().open(&b, "sara").is_err());
    }
}
