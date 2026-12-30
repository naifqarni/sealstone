//! Thin, misuse-resistant wrappers over formally verified primitives.
//!
//! Every primitive here comes from Cryspen's libcrux, whose implementations
//! are verified for memory safety, functional correctness and (for the
//! HACL*-derived ones) secret independence. Nothing in this file implements
//! cryptography itself; it fixes parameters, adds domain separation and
//! makes the APIs hard to misuse.
//!
//! * Signatures: Ed25519 (RFC 8032).
//! * Key encapsulation: X-Wing (X25519 + ML-KEM-768 hybrid, draft-connolly-cfrg-xwing-kem-06),
//!   so data wrapped today stays safe against a future quantum computer.
//! * Authenticated encryption: XChaCha20-Poly1305 with random 192-bit nonces.
//! * Hashing: SHA-256. Key derivation: HKDF-SHA-256 (RFC 5869).

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;

pub const HASH_LEN: usize = 32;
pub const KEY_LEN: usize = 32;
pub const SIG_LEN: usize = 64;
pub const SIGN_PK_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const KEM_PK_LEN: usize = 1216;
pub const KEM_CT_LEN: usize = 1120;

pub type Hash = [u8; HASH_LEN];

/// Fills `buf` from the operating system (or the browser's `crypto.getRandomValues`).
pub fn random_fill(buf: &mut [u8]) {
    // A machine without a working random source cannot run Sealstone safely.
    getrandom::fill(buf).expect("system random number generator unavailable");
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    random_fill(&mut b);
    b
}

pub fn sha256(data: &[u8]) -> Hash {
    libcrux_sha2::sha256(data)
}

/// SHA-256 over several parts, each prefixed with its length so that
/// different splits of the same bytes never collide.
pub fn sha256_parts(label: &str, parts: &[&[u8]]) -> Hash {
    let mut buf = Vec::with_capacity(64 + parts.iter().map(|p| p.len() + 8).sum::<usize>());
    push_framed(&mut buf, label.as_bytes());
    for p in parts {
        push_framed(&mut buf, p);
    }
    sha256(&buf)
}

fn push_framed(buf: &mut Vec<u8>, part: &[u8]) {
    buf.extend_from_slice(&(part.len() as u64).to_be_bytes());
    buf.extend_from_slice(part);
}

/// HKDF-SHA-256 extract-and-expand into a 32-byte key.
pub fn hkdf(ikm: &[u8], salt: &[u8], info_label: &str, info_parts: &[&[u8]]) -> SecretKey {
    let mut info = Vec::new();
    push_framed(&mut info, info_label.as_bytes());
    for p in info_parts {
        push_framed(&mut info, p);
    }
    let mut okm = [0u8; KEY_LEN];
    libcrux_hkdf::hkdf(libcrux_hkdf::Algorithm::Sha256, &mut okm, salt, ikm, &info).expect("32 bytes is a valid HKDF-SHA-256 output length");
    SecretKey(okm)
}

/// A 256-bit symmetric key, wiped from memory when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct SecretKey(pub(crate) [u8; KEY_LEN]);

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

impl SecretKey {
    pub fn generate() -> Self {
        SecretKey(random())
    }
    pub fn from_bytes(b: [u8; KEY_LEN]) -> Self {
        SecretKey(b)
    }
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
    /// Derives an independent subkey for one purpose.
    pub fn derive(&self, label: &str, parts: &[&[u8]]) -> SecretKey {
        hkdf(&self.0, b"sealstone/v1/subkey", label, parts)
    }
}

/// Encrypts `plaintext`; output is `nonce || ciphertext || tag`.
/// `aad` is authenticated but not encrypted; the same `aad` must be given to [`open`].
pub fn seal(key: &SecretKey, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE_LEN] = random();
    let mut out = vec![0u8; NONCE_LEN + plaintext.len() + TAG_LEN];
    out[..NONCE_LEN].copy_from_slice(&nonce);
    libcrux_chacha20poly1305::xchacha20_poly1305::encrypt(&key.0, plaintext, &mut out[NONCE_LEN..], aad, &nonce)
        .expect("output buffer has room for ciphertext and tag");
    out
}

pub fn open(key: &SecretKey, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::Decrypt);
    }
    let nonce: [u8; NONCE_LEN] = sealed[..NONCE_LEN].try_into().expect("length checked");
    let ct = &sealed[NONCE_LEN..];
    let mut out = vec![0u8; ct.len() - TAG_LEN];
    libcrux_chacha20poly1305::xchacha20_poly1305::decrypt(&key.0, &mut out, ct, aad, &nonce).map_err(|_| Error::Decrypt)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SigningKey {
    seed: [u8; 32],
    #[zeroize(skip)]
    public: [u8; SIGN_PK_LEN],
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SigningKey({})", hex::encode(self.public))
    }
}

impl SigningKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut public = [0u8; SIGN_PK_LEN];
        libcrux_ed25519::secret_to_public(&mut public, &seed);
        SigningKey { seed, public }
    }
    pub fn generate() -> Self {
        Self::from_seed(random())
    }
    pub fn public(&self) -> [u8; SIGN_PK_LEN] {
        self.public
    }
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }
    /// Signs `msg` under a domain-separation `label`.
    pub fn sign(&self, label: &str, msg: &[u8]) -> [u8; SIG_LEN] {
        libcrux_ed25519::sign(&labelled(label, msg), &self.seed).expect("Ed25519 signing cannot fail for a valid key")
    }
    /// Signs raw bytes with no label. Only for externally specified formats
    /// (C2SP signed notes) that do their own domain separation.
    pub fn sign_raw(&self, msg: &[u8]) -> [u8; SIG_LEN] {
        libcrux_ed25519::sign(msg, &self.seed).expect("Ed25519 signing cannot fail for a valid key")
    }
}

pub fn verify(public: &[u8; SIGN_PK_LEN], label: &str, msg: &[u8], sig: &[u8; SIG_LEN]) -> Result<(), Error> {
    check_sign_pk(public)?;
    libcrux_ed25519::verify(&labelled(label, msg), public, sig).map_err(|_| Error::BadSignature)
}

pub fn verify_raw(public: &[u8; SIGN_PK_LEN], msg: &[u8], sig: &[u8; SIG_LEN]) -> Result<(), Error> {
    check_sign_pk(public)?;
    libcrux_ed25519::verify(msg, public, sig).map_err(|_| Error::BadSignature)
}

/// Rejects Ed25519 public keys that are not canonical encodings or that are
/// points of small order. With such a key one signature can verify for many
/// messages ("Taming the many EdDSAs", Brendel et al. 2020).
pub fn check_sign_pk(pk: &[u8; SIGN_PK_LEN]) -> Result<(), Error> {
    // y must be below p = 2^255 - 19 (ignore the sign bit of x).
    let mut y = *pk;
    y[31] &= 0x7f;
    const P: [u8; 32] = {
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        p
    };
    let mut ge = true; // y >= p, compared from the most significant byte
    for i in (0..32).rev() {
        if y[i] != P[i] {
            ge = y[i] > P[i];
            break;
        }
    }
    if ge {
        return Err(Error::BadKey);
    }
    // The 8 points of small order, both sign bits.
    const SMALL: [&str; 8] = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    ];
    for h in SMALL {
        let mut k = [0u8; 32];
        hex::decode_to_slice(h, &mut k).expect("constant");
        let mut k2 = k;
        k2[31] ^= 0x80;
        if *pk == k || *pk == k2 {
            return Err(Error::BadKey);
        }
    }
    Ok(())
}

fn labelled(label: &str, msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(label.len() + 9 + msg.len());
    v.extend_from_slice(b"sealstone-sig\0");
    push_framed(&mut v, label.as_bytes());
    v.extend_from_slice(msg);
    v
}

// ---------------------------------------------------------------------------
// Post-quantum signatures (ML-DSA-44, FIPS 204), for witness cosignatures
// ---------------------------------------------------------------------------

pub const MLDSA44_PK_LEN: usize = libcrux_ml_dsa::ml_dsa_44::MLDSA44VerificationKey::len();
pub const MLDSA44_SIG_LEN: usize = libcrux_ml_dsa::ml_dsa_44::MLDSA44Signature::len();
const MLDSA44_SK_LEN: usize = libcrux_ml_dsa::ml_dsa_44::MLDSA44SigningKey::len();

/// An ML-DSA-44 signing key, kept as its 32-byte FIPS 204 seed (xi) plus
/// the expanded key. Signing is hedged (fresh randomness per signature).
#[derive(Clone)]
struct MlDsa44Secret(Box<libcrux_ml_dsa::ml_dsa_44::MLDSA44SigningKey>);

impl Zeroize for MlDsa44Secret {
    fn zeroize(&mut self) {
        self.0.as_ref_mut().zeroize();
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlDsa44Key {
    seed: [u8; 32],
    sk: MlDsa44Secret,
    #[zeroize(skip)]
    public: Box<[u8; MLDSA44_PK_LEN]>,
}

impl core::fmt::Debug for MlDsa44Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MlDsa44Key({})", hex::encode(&sha256(&self.public[..])[..8]))
    }
}

impl MlDsa44Key {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut kp = libcrux_ml_dsa::ml_dsa_44::generate_key_pair(seed);
        // Built on the heap so signing needs no stack copy of the key.
        let mut sk = MlDsa44Secret(Box::new(libcrux_ml_dsa::ml_dsa_44::MLDSA44SigningKey::new([0u8; MLDSA44_SK_LEN])));
        sk.0.as_ref_mut().copy_from_slice(kp.signing_key.as_slice());
        kp.signing_key.as_ref_mut().zeroize();
        let mut public = Box::new([0u8; MLDSA44_PK_LEN]);
        public.copy_from_slice(kp.verification_key.as_slice());
        MlDsa44Key { seed, sk, public }
    }
    pub fn generate() -> Self {
        Self::from_seed(random())
    }
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }
    pub fn public(&self) -> &[u8; MLDSA44_PK_LEN] {
        &self.public
    }
    /// Pure ML-DSA-44 with an empty context, as c2sp.org/tlog-cosignature uses.
    pub fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        let sig = libcrux_ml_dsa::ml_dsa_44::sign(&self.sk.0, msg, b"", random()).expect("ML-DSA-44 signing with an empty context cannot fail");
        sig.as_slice().to_vec()
    }
}

pub fn verify_mldsa44(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let pk: [u8; MLDSA44_PK_LEN] = public.try_into().map_err(|_| Error::BadKey)?;
    let sig: [u8; MLDSA44_SIG_LEN] = sig.try_into().map_err(|_| Error::BadSignature)?;
    libcrux_ml_dsa::ml_dsa_44::verify(
        &libcrux_ml_dsa::ml_dsa_44::MLDSA44VerificationKey::new(pk),
        msg,
        b"",
        &libcrux_ml_dsa::ml_dsa_44::MLDSA44Signature::new(sig),
    )
    .map_err(|_| Error::BadSignature)
}

// ---------------------------------------------------------------------------
// Hybrid post-quantum key encapsulation (X-Wing)
// ---------------------------------------------------------------------------

const XWING: libcrux_kem::Algorithm = libcrux_kem::Algorithm::XWingKemDraft06;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KemSecret {
    seed: [u8; 32],
    #[zeroize(skip)]
    public: Vec<u8>,
}

impl core::fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KemSecret(..)")
    }
}

impl KemSecret {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let (_sk, pk) = libcrux_kem::key_gen_derand(XWING, &seed).expect("X-Wing accepts any 32-byte seed");
        KemSecret { seed, public: pk.encode() }
    }
    pub fn generate() -> Self {
        Self::from_seed(random())
    }
    pub fn public(&self) -> &[u8] {
        &self.public
    }
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }
}

/// Seals `plaintext` so that only the holder of the secret for `recipient_pk`
/// can open it (KEM-DEM: X-Wing, then HKDF, then XChaCha20-Poly1305).
/// `context` is bound into both the key derivation and the AEAD.
pub fn kem_seal(recipient_pk: &[u8], plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    if recipient_pk.len() != KEM_PK_LEN {
        return Err(Error::BadKey);
    }
    // Decoding validates the ML-KEM public key (FIPS 203 modulus check).
    let pk = libcrux_kem::PublicKey::decode(XWING, recipient_pk).map_err(|_| Error::BadKey)?;
    let mut eseed: [u8; 64] = random();
    let (ss, ct) = pk.encapsulate_derand(&eseed).map_err(|_| Error::BadKey)?;
    eseed.zeroize();
    let ct = ct.encode();
    let mut ss = ss.encode();
    let key = hkdf(&ss, &sha256(recipient_pk), "sealstone/v1/kem-seal", &[&ct, context]);
    ss.zeroize();
    let body = seal(&key, plaintext, context);
    let mut out = ct;
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn kem_open(secret: &KemSecret, sealed: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    if sealed.len() < KEM_CT_LEN + NONCE_LEN + TAG_LEN {
        return Err(Error::Decrypt);
    }
    let (ct_bytes, body) = sealed.split_at(KEM_CT_LEN);
    let ct = libcrux_kem::Ct::decode(XWING, ct_bytes).map_err(|_| Error::Decrypt)?;
    let (sk, _pk) = libcrux_kem::key_gen_derand(XWING, &secret.seed).map_err(|_| Error::BadKey)?;
    let ss = ct.decapsulate(&sk).map_err(|_| Error::Decrypt)?;
    let mut ss = ss.encode();
    let key = hkdf(&ss, &sha256(&secret.public), "sealstone/v1/kem-seal", &[ct_bytes, context]);
    ss.zeroize();
    open(&key, body, context)
}

/// Constant-time equality for secrets and MACs.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    // Prevent the compiler from short-circuiting the loop.
    core::hint::black_box(d) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_roundtrip_and_tamper() {
        let k = SecretKey::generate();
        let c = seal(&k, b"hello", b"ctx");
        assert_eq!(open(&k, &c, b"ctx").unwrap(), b"hello");
        assert!(open(&k, &c, b"other").is_err());
        let mut bad = c.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open(&k, &bad, b"ctx").is_err());
        assert!(open(&SecretKey::generate(), &c, b"ctx").is_err());
        assert!(open(&k, &c[..10], b"ctx").is_err());
    }

    #[test]
    fn signatures_are_label_bound() {
        let k = SigningKey::generate();
        let s = k.sign("a", b"msg");
        assert!(verify(&k.public(), "a", b"msg", &s).is_ok());
        assert!(verify(&k.public(), "b", b"msg", &s).is_err());
        assert!(verify(&k.public(), "a", b"msh", &s).is_err());
        assert!(verify(&SigningKey::generate().public(), "a", b"msg", &s).is_err());
    }

    #[test]
    fn kem_roundtrip() {
        let r = KemSecret::generate();
        assert_eq!(r.public().len(), KEM_PK_LEN);
        let c = kem_seal(r.public(), b"keyring", b"ctx").unwrap();
        assert_eq!(kem_open(&r, &c, b"ctx").unwrap(), b"keyring");
        assert!(kem_open(&r, &c, b"other").is_err());
        assert!(kem_open(&KemSecret::generate(), &c, b"ctx").is_err());
        let mut bad = c.clone();
        bad[5] ^= 1;
        assert!(kem_open(&r, &bad, b"ctx").is_err());
        assert!(kem_seal(&r.public()[..100], b"x", b"").is_err());
    }

    #[test]
    fn deterministic_from_seed() {
        let a = KemSecret::from_seed([7; 32]);
        let b = KemSecret::from_seed([7; 32]);
        assert_eq!(a.public(), b.public());
        assert_eq!(SigningKey::from_seed([1; 32]).public(), SigningKey::from_seed([1; 32]).public());
    }

    #[test]
    fn weak_ed25519_keys_rejected() {
        let mut id = [0u8; 32];
        id[0] = 1;
        assert!(check_sign_pk(&id).is_err());
        // The identity key "verifies" a crafted signature for any message
        // under a lenient verifier; we refuse the key outright.
        assert!(verify(&id, "a", b"anything", &[0; 64]).is_err());
        assert!(check_sign_pk(&[0xff; 32]).is_err()); // non-canonical
        assert!(check_sign_pk(&SigningKey::generate().public()).is_ok());
    }

    #[test]
    fn framing_separates_parts() {
        assert_ne!(sha256_parts("l", &[b"ab", b"c"]), sha256_parts("l", &[b"a", b"bc"]));
    }
}
