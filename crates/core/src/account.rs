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

pub fn seal_bundle(
    secrets: &AccountSecrets,
    key: &SecretKey,
    username: &str,
    kind: BundleKind,
) -> SealedBundle {
    let mut plain = fixed::encode(secrets);
    let out = crypto::seal(key, &plain, &aad(username, kind.label()));
    plain.zeroize();
    SealedBundle(out)
}

pub fn open_bundle(
    sealed: &SealedBundle,
    key: &SecretKey,
    username: &str,
    kind: BundleKind,
) -> Result<AccountSecrets, Error> {
    let mut plain = crypto::open(key, &sealed.0, &aad(username, kind.label()))?;
    let s = fixed::decode(&plain);
    plain.zeroize();
    s
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleKind {
    /// Sealed under a device key (device secret plus password key).
    Device,
    /// Sealed under the recovery code.
    Recovery,
}

impl BundleKind {
    fn label(self) -> &'static str {
        match self {
            BundleKind::Device => "device",
            BundleKind::Recovery => "recovery",
        }
    }
}

// ---------------------------------------------------------------------------
// Device keys (review finding SEAL-05)
//
// The server must never hold anything that a password guess opens: it can
// run OPAQUE's OPRF itself, so it can guess passwords offline. So account
// secrets are sealed per device, under a key made of two halves:
//
// * the device secret: 256 random bits that never leave the device;
// * the password key: derived from the account secrets, kept on the server
//   only wrapped under the OPAQUE export key, and released only after a
//   successful (online, rate-limited) sign-in.
//
// The server alone lacks the device secret. A copied browser profile alone
// lacks the password key. Both together are needed.
// ---------------------------------------------------------------------------

/// The password key, wrapped under the OPAQUE export key (server keeps it).
pub fn wrap_password_key(
    password_key: &SecretKey,
    export_key: &[u8],
    username: &str,
) -> SealedBundle {
    let k = crate::auth::bundle_key_from_export(export_key, username);
    SealedBundle(crypto::seal(
        &k,
        password_key.as_bytes(),
        &aad(username, "password-key"),
    ))
}

pub fn unwrap_password_key(
    wrap: &SealedBundle,
    export_key: &[u8],
    username: &str,
) -> Result<SecretKey, Error> {
    let k = crate::auth::bundle_key_from_export(export_key, username);
    let mut raw = crypto::open(&k, &wrap.0, &aad(username, "password-key"))?;
    let out: Result<[u8; 32], _> = raw.as_slice().try_into();
    raw.zeroize();
    Ok(SecretKey::from_bytes(
        out.map_err(|_| Error::Malformed("password key"))?,
    ))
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
        write!(
            f,
            "DeviceState({}, {})",
            self.username,
            hex::encode(self.device_id)
        )
    }
}

impl DeviceState {
    pub fn generate(username: &str) -> Self {
        DeviceState {
            username: username.into(),
            device_id: crypto::random(),
            secret: crypto::random(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        fixed::encode(self)
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let s: DeviceState = fixed::decode(b)?;
        check_username(&s.username)?;
        Ok(s)
    }

    /// The key that seals this device's copy of the account secrets.
    pub fn bundle_key(&self, password_key: &SecretKey) -> SecretKey {
        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(&self.secret);
        ikm[32..].copy_from_slice(password_key.as_bytes());
        let k = crypto::hkdf(
            &ikm,
            self.username.as_bytes(),
            "sealstone/v1/bundle-key/device",
            &[&self.device_id],
        );
        ikm.zeroize();
        k
    }

    pub fn seal(&self, secrets: &AccountSecrets) -> SealedBundle {
        seal_bundle(
            secrets,
            &self.bundle_key(&secrets.password_key()),
            &self.username,
            BundleKind::Device,
        )
    }

    pub fn open(
        &self,
        bundle: &SealedBundle,
        password_key: &SecretKey,
    ) -> Result<AccountSecrets, Error> {
        open_bundle(
            bundle,
            &self.bundle_key(password_key),
            &self.username,
            BundleKind::Device,
        )
    }
}

/// The code a new device shows, and the device approving it types in. It is
/// a hash of the request, so a server that swaps the new device's key (or
/// its name) changes the code; 128 bits can't be matched by grinding.
pub fn approval_code(
    username: &str,
    request_id: &[u8; 16],
    device_id: &[u8; 16],
    kem_pk: &[u8],
    name: &str,
) -> [u8; 16] {
    let h = crypto::sha256_parts(
        "sealstone/v1/device-code",
        &[
            username.as_bytes(),
            request_id,
            device_id,
            kem_pk,
            name.as_bytes(),
        ],
    );
    h[..16].try_into().expect("16 bytes")
}

/// For display: 26 characters in groups (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX`).
pub fn display_approval_code(code: &[u8; 16]) -> String {
    crockford_encode(code)
}

pub fn parse_approval_code(s: &str) -> Result<[u8; 16], Error> {
    let v =
        crockford_decode(s, 26).ok_or(Error::Invalid("a device code has 26 letters and digits"))?;
    v.try_into()
        .map_err(|_| Error::Invalid("a device code has 26 letters and digits"))
}

/// KEM context for the account secrets sent to a new device.
pub fn approval_context(username: &str, request_id: &[u8; 16], device_id: &[u8; 16]) -> Vec<u8> {
    crypto::sha256_parts(
        "sealstone/v1/device-approval",
        &[username.as_bytes(), request_id, device_id],
    )
    .to_vec()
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
        let v = crockford_decode(s, 32)
            .ok_or(Error::Invalid("a recovery code has 32 letters and digits"))?;
        Ok(RecoveryCode(v.try_into().map_err(|_| {
            Error::Invalid("a recovery code has 32 letters and digits")
        })?))
    }

    /// Sign-up asks the person to type one group back (1-based, 1..=8), so
    /// the code can't be skipped: a lost device and a lost code lose the
    /// account.
    pub fn confirm_group(&self, group: usize, typed: &str) -> bool {
        let d = self.display();
        let Some(want) = d.split('-').nth(group.wrapping_sub(1)) else {
            return false;
        };
        let typed: String = typed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(normalize)
            .collect();
        crypto::ct_eq(typed.as_bytes(), want.as_bytes())
    }

    /// The key that seals the recovery copy of the account's secrets. The
    /// code has 160 random bits, so no slow hashing is needed.
    pub fn bundle_key(&self, username: &str) -> Result<SecretKey, Error> {
        check_username(username)?;
        Ok(crypto::hkdf(
            &self.0,
            username.as_bytes(),
            "sealstone/v1/bundle-key/recovery",
            &[],
        ))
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
        assert_eq!(
            RecoveryCode::parse(&d.to_lowercase().replace('-', " ")).unwrap(),
            c
        );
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
        let code = approval_code("sara", &[1; 16], &[2; 16], b"pk", "Laptop");
        let d = display_approval_code(&code);
        assert_eq!(d.replace('-', "").len(), 26);
        assert_eq!(parse_approval_code(&d.to_lowercase()).unwrap(), code);
        // Changing any part changes the code.
        assert_ne!(
            code,
            approval_code("sara", &[1; 16], &[2; 16], b"pk2", "Laptop")
        );
        assert_ne!(
            code,
            approval_code("sara", &[1; 16], &[2; 16], b"pk", "Phone")
        );
        assert_ne!(
            code,
            approval_code("sarah", &[1; 16], &[2; 16], b"pk", "Laptop")
        );
        // Non-zero padding bits are refused (one code, one spelling).
        let mut bad: Vec<char> = d.replace('-', "").chars().collect();
        let last = CROCKFORD
            .iter()
            .position(|&x| x as char == bad[25])
            .unwrap();
        bad[25] = CROCKFORD[last | 1] as char;
        if last & 1 == 0 {
            assert!(parse_approval_code(&bad.iter().collect::<String>()).is_err());
        }
    }

    #[test]
    fn device_bundle_needs_both_halves() {
        let s = AccountSecrets::generate();
        let dev = DeviceState::generate("sara");
        let b = dev.seal(&s);
        assert!(dev.open(&b, &s.password_key()).is_ok());
        // Without the password key (stolen profile) or the device secret (server): no.
        assert!(dev.open(&b, &SecretKey::generate()).is_err());
        assert!(
            DeviceState::generate("sara")
                .open(&b, &s.password_key())
                .is_err()
        );
        let export = [7u8; 64];
        let w = wrap_password_key(&s.password_key(), &export, "sara");
        assert_eq!(
            unwrap_password_key(&w, &export, "sara").unwrap().as_bytes(),
            s.password_key().as_bytes()
        );
        assert!(unwrap_password_key(&w, &[8u8; 64], "sara").is_err());
        assert!(unwrap_password_key(&w, &export, "sarah").is_err());
        assert_eq!(DeviceState::decode(&dev.encode()).unwrap(), dev);
    }

    #[test]
    fn bundles_bind_user_and_kind() {
        let s = AccountSecrets::generate();
        let code = RecoveryCode::generate();
        let k = code.bundle_key("sara").unwrap();
        let b = seal_bundle(&s, &k, "sara", BundleKind::Recovery);
        assert!(open_bundle(&b, &k, "sara", BundleKind::Recovery).is_ok());
        assert!(open_bundle(&b, &k, "sarah", BundleKind::Recovery).is_err());
        assert!(open_bundle(&b, &k, "sara", BundleKind::Device).is_err());
        assert!(
            open_bundle(
                &b,
                &code.bundle_key("ali").unwrap(),
                "sara",
                BundleKind::Recovery
            )
            .is_err()
        );
    }
}
