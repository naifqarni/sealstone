//! Checkpoints and witness cosignatures in the open C2SP formats
//! (c2sp.org/signed-note, c2sp.org/tlog-checkpoint, c2sp.org/tlog-cosignature,
//! c2sp.org/tlog-witness), so that existing witness software and outside
//! parties can witness a Sealstone log.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

use crate::Error;
use crate::crypto::{Hash, MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MlDsa44Key, SIG_LEN, SIGN_PK_LEN, SigningKey, sha256, verify_mldsa44, verify_raw};

const SIG_TYPE_ED25519: u8 = 0x01;
const SIG_TYPE_COSIGNATURE_V1: u8 = 0x04;
const SIG_TYPE_MLDSA44_COSIGNATURE: u8 = 0x06;
const EM_DASH_PREFIX: &str = "\u{2014} ";

/// A public key that may sign notes or cosignatures, with its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteVerifier {
    pub name: String,
    /// 32 bytes for the Ed25519 kinds, 1312 for ML-DSA-44.
    pub key: Vec<u8>,
    pub kind: VerifierKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierKind {
    /// A log's own Ed25519 note signature.
    Ed25519,
    /// A witness's timestamped Ed25519 cosignature (cosignature/v1).
    Cosignature,
    /// A witness's timestamped ML-DSA-44 cosignature (post-quantum,
    /// c2sp.org/tlog-cosignature over the `CosignedSubtree` structure).
    MlDsa44Cosignature,
}

impl NoteVerifier {
    /// An Ed25519 verifier (`Ed25519` or `Cosignature`).
    pub fn new(name: &str, key: [u8; SIGN_PK_LEN], kind: VerifierKind) -> Result<Self, Error> {
        check_key_name(name)?;
        if kind == VerifierKind::MlDsa44Cosignature {
            return Err(Error::BadKey);
        }
        crate::crypto::check_sign_pk(&key)?;
        Ok(NoteVerifier { name: name.to_string(), key: key.to_vec(), kind })
    }

    /// An ML-DSA-44 cosignature verifier.
    pub fn new_mldsa44(name: &str, key: &[u8]) -> Result<Self, Error> {
        check_key_name(name)?;
        check_cosigner_name(name)?;
        if key.len() != MLDSA44_PK_LEN {
            return Err(Error::BadKey);
        }
        Ok(NoteVerifier { name: name.to_string(), key: key.to_vec(), kind: VerifierKind::MlDsa44Cosignature })
    }

    fn sig_type(&self) -> u8 {
        match self.kind {
            VerifierKind::Ed25519 => SIG_TYPE_ED25519,
            VerifierKind::Cosignature => SIG_TYPE_COSIGNATURE_V1,
            VerifierKind::MlDsa44Cosignature => SIG_TYPE_MLDSA44_COSIGNATURE,
        }
    }

    pub fn key_id(&self) -> [u8; 4] {
        key_id(&self.name, self.sig_type(), &self.key)
    }

    /// The `name+hash+base64` vkey string used by C2SP tools.
    pub fn to_vkey(&self) -> String {
        let mut k = vec![self.sig_type()];
        k.extend_from_slice(&self.key);
        format!("{}+{}+{}", self.name, hex::encode(self.key_id()), B64.encode(k))
    }

    pub fn from_vkey(vkey: &str) -> Result<Self, Error> {
        let mut parts = vkey.splitn(3, '+');
        let (Some(name), Some(id), Some(k)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(Error::Malformed("verifier key"));
        };
        let k = B64.decode(k).map_err(|_| Error::Malformed("verifier key base64"))?;
        let (kind, len) = match k.first() {
            Some(&SIG_TYPE_ED25519) => (VerifierKind::Ed25519, SIGN_PK_LEN),
            Some(&SIG_TYPE_COSIGNATURE_V1) => (VerifierKind::Cosignature, SIGN_PK_LEN),
            Some(&SIG_TYPE_MLDSA44_COSIGNATURE) => (VerifierKind::MlDsa44Cosignature, MLDSA44_PK_LEN),
            _ => return Err(Error::Malformed("verifier key type")),
        };
        if k.len() != 1 + len {
            return Err(Error::Malformed("verifier key length"));
        }
        let v = match kind {
            VerifierKind::MlDsa44Cosignature => NoteVerifier::new_mldsa44(name, &k[1..])?,
            _ => NoteVerifier::new(name, k[1..].try_into().expect("length checked"), kind)?,
        };
        if hex::encode(v.key_id()) != id {
            return Err(Error::Malformed("verifier key hash"));
        }
        Ok(v)
    }
}

fn key_id(name: &str, sig_type: u8, key: &[u8]) -> [u8; 4] {
    let mut b = Vec::with_capacity(name.len() + 2 + key.len());
    b.extend_from_slice(name.as_bytes());
    b.push(b'\n');
    b.push(sig_type);
    b.extend_from_slice(key);
    sha256(&b)[..4].try_into().expect("4 bytes")
}

fn check_key_name(name: &str) -> Result<(), Error> {
    if name.is_empty() || name.contains('+') || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Error::Malformed("note key name"));
    }
    Ok(())
}

/// The body of a checkpoint: which log, how many entries, and their root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: Hash,
}

impl Checkpoint {
    pub fn body(&self) -> String {
        format!("{}\n{}\n{}\n", self.origin, self.size, B64.encode(self.root))
    }

    pub fn parse_body(text: &str) -> Result<Self, Error> {
        let mut lines = text.split('\n');
        let origin = lines.next().ok_or(Error::Malformed("checkpoint origin"))?;
        let size = lines.next().ok_or(Error::Malformed("checkpoint size"))?;
        let root = lines.next().ok_or(Error::Malformed("checkpoint root"))?;
        if origin.is_empty() || origin.chars().any(|c| c.is_control()) {
            return Err(Error::Malformed("checkpoint origin"));
        }
        // Decimal without sign or leading zeros (except "0").
        if size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) || (size.len() > 1 && size.starts_with('0')) {
            return Err(Error::Malformed("checkpoint size"));
        }
        let size: u64 = size.parse().map_err(|_| Error::Malformed("checkpoint size"))?;
        let root = B64.decode(root).map_err(|_| Error::Malformed("checkpoint root"))?;
        let root: Hash = root.try_into().map_err(|_| Error::Malformed("checkpoint root length"))?;
        if !text.ends_with('\n') {
            return Err(Error::Malformed("checkpoint must end with a newline"));
        }
        // Sealstone uses no extension lines: nothing may follow the root.
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(Error::Malformed("unexpected checkpoint extension lines"));
        }
        Ok(Checkpoint { origin: origin.to_string(), size, root })
    }
}

/// One signature line of a note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteSig {
    pub name: String,
    pub key_id: [u8; 4],
    pub sig: Vec<u8>,
}

impl NoteSig {
    pub fn line(&self) -> String {
        let mut b = self.key_id.to_vec();
        b.extend_from_slice(&self.sig);
        format!("{EM_DASH_PREFIX}{} {}\n", self.name, B64.encode(b))
    }

    pub fn parse_line(line: &str) -> Result<Self, Error> {
        let rest = line.strip_prefix(EM_DASH_PREFIX).ok_or(Error::Malformed("note signature line"))?;
        let (name, b64) = rest.split_once(' ').ok_or(Error::Malformed("note signature line"))?;
        check_key_name(name)?;
        let b = B64.decode(b64.trim_end_matches('\n')).map_err(|_| Error::Malformed("note signature base64"))?;
        if b.len() < 5 {
            return Err(Error::Malformed("note signature too short"));
        }
        Ok(NoteSig { name: name.to_string(), key_id: b[..4].try_into().expect("4 bytes"), sig: b[4..].to_vec() })
    }
}

/// A note: text plus signatures, as serialized by c2sp.org/signed-note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedNote {
    pub text: String,
    pub sigs: Vec<NoteSig>,
}

const MAX_NOTE_LEN: usize = 1 << 20;
const MAX_NOTE_SIGS: usize = 100;

impl SignedNote {
    pub fn to_string(&self) -> String {
        let mut s = self.text.clone();
        s.push('\n');
        for sig in &self.sigs {
            s.push_str(&sig.line());
        }
        s
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        if s.len() > MAX_NOTE_LEN {
            return Err(Error::Malformed("note too large"));
        }
        let split = s.rfind("\n\n").ok_or(Error::Malformed("note has no signature block"))?;
        let text = &s[..split + 1];
        let sigblock = &s[split + 2..];
        if text.chars().any(|c| c.is_control() && c != '\n') {
            return Err(Error::Malformed("note text has control characters"));
        }
        if !sigblock.ends_with('\n') {
            return Err(Error::Malformed("note must end with a newline"));
        }
        let mut sigs = Vec::new();
        for line in sigblock[..sigblock.len() - 1].split('\n') {
            sigs.push(NoteSig::parse_line(line)?);
            if sigs.len() > MAX_NOTE_SIGS {
                return Err(Error::Malformed("too many note signatures"));
            }
        }
        if sigs.is_empty() {
            return Err(Error::Malformed("note has no signatures"));
        }
        Ok(SignedNote { text: text.to_string(), sigs })
    }
}

/// Signs a checkpoint as the log (Ed25519 note signature).
pub fn sign_checkpoint(cp: &Checkpoint, log_name: &str, key: &SigningKey) -> Result<SignedNote, Error> {
    check_key_name(log_name)?;
    let text = cp.body();
    let sig = key.sign_raw(text.as_bytes());
    Ok(SignedNote { text, sigs: vec![NoteSig { name: log_name.to_string(), key_id: key_id(log_name, SIG_TYPE_ED25519, &key.public()), sig: sig.to_vec() }] })
}

fn cosignature_message(text: &str, timestamp: u64) -> String {
    format!("cosignature/v1\ntime {timestamp}\n{text}")
}

/// Makes a witness cosignature line over a checkpoint text.
pub fn cosign(text: &str, witness_name: &str, key: &SigningKey, timestamp: u64) -> Result<NoteSig, Error> {
    check_key_name(witness_name)?;
    let sig = key.sign_raw(cosignature_message(text, timestamp).as_bytes());
    let mut body = timestamp.to_be_bytes().to_vec();
    body.extend_from_slice(&sig);
    Ok(NoteSig { name: witness_name.to_string(), key_id: key_id(witness_name, SIG_TYPE_COSIGNATURE_V1, &key.public()), sig: body })
}

fn ed_key(v: &NoteVerifier) -> Result<[u8; SIGN_PK_LEN], Error> {
    v.key.as_slice().try_into().map_err(|_| Error::BadKey)
}

/// Cosigner names and log origins in the binary cosignature format are
/// 1 to 255 bytes (c2sp.org/tlog-cosignature).
fn check_cosigner_name(name: &str) -> Result<(), Error> {
    if name.is_empty() || name.len() > 255 {
        return Err(Error::Malformed("cosigner name must be 1 to 255 bytes"));
    }
    Ok(())
}

/// The `CosignedSubtree` message ML-DSA-44 cosignatures sign
/// (c2sp.org/tlog-cosignature). For checkpoint cosignatures start = 0 and
/// end = the tree size.
pub fn subtree_message(cosigner: &str, timestamp: u64, origin: &str, start: u64, end: u64, hash: &Hash) -> Result<Vec<u8>, Error> {
    check_cosigner_name(cosigner)?;
    check_cosigner_name(origin)?;
    if start != 0 && timestamp != 0 {
        return Err(Error::Malformed("subtree cosignatures carry no timestamp"));
    }
    if start > end || timestamp > i64::MAX as u64 {
        return Err(Error::Malformed("subtree range"));
    }
    let mut m = Vec::with_capacity(12 + 1 + cosigner.len() + 8 + 1 + origin.len() + 16 + 32);
    m.extend_from_slice(b"subtree/v1\n\0");
    m.push(cosigner.len() as u8);
    m.extend_from_slice(cosigner.as_bytes());
    m.extend_from_slice(&timestamp.to_be_bytes());
    m.push(origin.len() as u8);
    m.extend_from_slice(origin.as_bytes());
    m.extend_from_slice(&start.to_be_bytes());
    m.extend_from_slice(&end.to_be_bytes());
    m.extend_from_slice(hash);
    Ok(m)
}

/// Makes a post-quantum (ML-DSA-44) witness cosignature line over a
/// checkpoint text.
pub fn cosign_mldsa44(text: &str, witness_name: &str, key: &MlDsa44Key, timestamp: u64) -> Result<NoteSig, Error> {
    check_key_name(witness_name)?;
    let cp = Checkpoint::parse_body(text)?;
    let msg = subtree_message(witness_name, timestamp, &cp.origin, 0, cp.size, &cp.root)?;
    let mut body = timestamp.to_be_bytes().to_vec();
    body.extend_from_slice(&key.sign_raw(&msg));
    Ok(NoteSig { name: witness_name.to_string(), key_id: key_id(witness_name, SIG_TYPE_MLDSA44_COSIGNATURE, key.public()), sig: body })
}

/// Verifies one signature line against one verifier. Returns the cosignature
/// timestamp for witnesses, 0 for the log's own signature.
pub fn verify_sig(text: &str, sig: &NoteSig, v: &NoteVerifier) -> Result<u64, Error> {
    if sig.name != v.name || sig.key_id != v.key_id() {
        return Err(Error::BadSignature);
    }
    match v.kind {
        VerifierKind::Ed25519 => {
            let s: [u8; SIG_LEN] = sig.sig.as_slice().try_into().map_err(|_| Error::BadSignature)?;
            verify_raw(&ed_key(v)?, text.as_bytes(), &s)?;
            Ok(0)
        }
        VerifierKind::Cosignature => {
            if sig.sig.len() != 8 + SIG_LEN {
                return Err(Error::BadSignature);
            }
            let ts = u64::from_be_bytes(sig.sig[..8].try_into().expect("8 bytes"));
            let s: [u8; SIG_LEN] = sig.sig[8..].try_into().expect("64 bytes");
            verify_raw(&ed_key(v)?, cosignature_message(text, ts).as_bytes(), &s)?;
            Ok(ts)
        }
        VerifierKind::MlDsa44Cosignature => {
            if sig.sig.len() != 8 + MLDSA44_SIG_LEN {
                return Err(Error::BadSignature);
            }
            let ts = u64::from_be_bytes(sig.sig[..8].try_into().expect("8 bytes"));
            let cp = Checkpoint::parse_body(text).map_err(|_| Error::BadSignature)?;
            let msg = subtree_message(&v.name, ts, &cp.origin, 0, cp.size, &cp.root)?;
            verify_mldsa44(&v.key, &msg, &sig.sig[8..])?;
            Ok(ts)
        }
    }
}

/// Which log a device trusts and which witnesses it needs. This is built
/// into the client, never fetched from the server. Build it with
/// [`TrustPolicy::new`], which refuses policies where one key could count twice.
#[derive(Clone, Debug)]
pub struct TrustPolicy {
    pub origin: String,
    pub log: NoteVerifier,
    pub witnesses: Vec<NoteVerifier>,
    /// How many distinct witnesses must cosign.
    pub quorum: usize,
    /// A checkpoint whose quorum-th newest cosignature is older than this is
    /// refused as stale (the server may be freezing the log).
    pub max_age_secs: u64,
    /// Witnesses (by name) that replay the whole log with `map::Auditor`
    /// before cosigning, and how many of them must be among the cosigners.
    /// A plain witness only proves "no fork"; an auditor also proves the map
    /// matches the log (SEAL-29). Production builds must set at least one.
    pub auditors: Vec<String>,
    pub audit_quorum: usize,
}

/// A checkpoint that passed the trust policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    pub checkpoint: Checkpoint,
    /// The quorum-th newest witness timestamp among the counted cosignatures.
    pub witnessed_at: u64,
    /// Names of the witnesses whose cosignatures verified.
    pub witnesses: Vec<String>,
}

/// Allowed clock difference for cosignatures from the future.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

impl TrustPolicy {
    pub fn new(origin: &str, log: NoteVerifier, witnesses: Vec<NoteVerifier>, quorum: usize, max_age_secs: u64) -> Result<Self, Error> {
        let p = TrustPolicy { origin: origin.to_string(), log, witnesses, quorum, max_age_secs, auditors: Vec::new(), audit_quorum: 0 };
        p.check()?;
        Ok(p)
    }

    /// How many witnesses can collude with the server without it being able
    /// to show two devices different histories: 2q - n - 1 (two quorums
    /// overlap in at least 2q - n witnesses, and an honest witness cosigns
    /// only one history). 0 means any one colluding witness is enough, as
    /// with a single witness or 2 of 3.
    ///
    /// Plain witnesses never check the map, so a lying map needs only
    /// `audit_quorum` colluding auditors and no fork: the answer is also at
    /// most `audit_quorum - 1` (0 with no auditors, when the server alone
    /// can lie about the map) (REV-06).
    pub fn colluders_tolerated(&self) -> usize {
        let split = (2 * self.quorum).saturating_sub(self.witness_names().len() + 1);
        split.min(self.audit_quorum.saturating_sub(1))
    }

    /// True when one colluding witness, with the server, can hide changes
    /// (for example a single auditing witness). Say so wherever the policy
    /// is shown.
    pub fn single_point_of_trust(&self) -> bool {
        self.colluders_tolerated() == 0
    }

    /// Requires `audit_quorum` of the named auditing witnesses to cosign.
    pub fn with_auditors(mut self, auditors: Vec<String>, audit_quorum: usize) -> Result<Self, Error> {
        self.auditors = auditors;
        self.audit_quorum = audit_quorum;
        self.check()?;
        Ok(self)
    }

    fn check(&self) -> Result<(), Error> {
        for (i, a) in self.auditors.iter().enumerate() {
            if !self.witnesses.iter().any(|w| &w.name == a) || self.auditors[..i].contains(a) {
                return Err(Error::Invalid("an auditor must be a listed witness, once"));
            }
        }
        if self.audit_quorum > self.auditors.len() {
            return Err(Error::Invalid("audit quorum is not satisfiable"));
        }
        // One auditor and the server can pass a false map (REV-06): when two
        // or more are named, require at least two of them.
        if !self.auditors.is_empty() && self.audit_quorum == 0 {
            return Err(Error::Invalid("auditors are named, so at least one must cosign"));
        }
        if self.auditors.len() >= 2 && self.audit_quorum == 1 {
            return Err(Error::Invalid("with two or more auditors, at least two must cosign"));
        }
        if self.log.kind != VerifierKind::Ed25519 {
            return Err(Error::Invalid("the log key must be a note signing key"));
        }
        if self.quorum == 0 || self.quorum > self.witness_names().len() {
            return Err(Error::Invalid("witness quorum is not satisfiable"));
        }
        // Two different histories each need a quorum, so they share at
        // least 2q - n witnesses: with q at or below half of n, honest
        // witnesses alone could cosign both (formal analysis, F1).
        if 2 * self.quorum <= self.witness_names().len() {
            return Err(Error::Invalid("witness quorum must be more than half of the witnesses"));
        }
        for (i, w) in self.witnesses.iter().enumerate() {
            if w.kind == VerifierKind::Ed25519 {
                return Err(Error::Invalid("witness keys must be cosignature keys"));
            }
            if w.key == self.log.key || w.name == self.log.name {
                return Err(Error::Invalid("a witness may not use the log's key or name"));
            }
            for o in &self.witnesses[..i] {
                // A witness may have one Ed25519 and one ML-DSA-44 key under
                // its name, and then must sign with both. Anything else is
                // the same witness listed twice.
                if o.key == w.key || (o.name == w.name && o.kind == w.kind) {
                    return Err(Error::Invalid("the same witness is listed twice"));
                }
            }
        }
        Ok(())
    }

    /// Distinct witness names, in policy order.
    fn witness_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = Vec::new();
        for w in &self.witnesses {
            if !names.contains(&w.name.as_str()) {
                names.push(&w.name);
            }
        }
        names
    }

    /// Verifies a checkpoint note, its freshness against `now` (seconds since
    /// the Unix epoch), and the witness quorum.
    pub fn verify(&self, note: &str, now: u64) -> Result<VerifiedCheckpoint, Error> {
        self.check()?;
        let n = SignedNote::parse(note)?;
        let cp = Checkpoint::parse_body(&n.text)?;
        if cp.origin != self.origin {
            return Err(Error::Proof("checkpoint is for a different log"));
        }
        let known = |s: &NoteSig| core::iter::once(&self.log).chain(self.witnesses.iter()).find(|v| v.name == s.name && v.key_id() == s.key_id);
        // A known key with a bad signature spoils the whole note (c2sp signed-note).
        let mut log_ok = false;
        for s in &n.sigs {
            if let Some(v) = known(s) {
                verify_sig(&n.text, s, v).map_err(|_| Error::Proof("a known key's signature on the checkpoint is invalid"))?;
                if v == &self.log {
                    log_ok = true;
                }
            }
        }
        if !log_ok {
            return Err(Error::Proof("checkpoint is not signed by the log"));
        }
        let mut names = Vec::new();
        let mut times = Vec::new();
        for name in self.witness_names() {
            // A witness counts once, and only if every key it has in the
            // policy (Ed25519, and ML-DSA-44 if listed) signed. Its time is
            // the older of its keys' newest lines. A cosignature dated in the
            // future (a witness with a wrong clock) is not counted, but
            // doesn't sink the others (SEAL-16).
            let mut witness_ts: Option<u64> = None;
            let mut all = true;
            for w in self.witnesses.iter().filter(|w| w.name == name) {
                let best = n.sigs.iter().filter_map(|s| verify_sig(&n.text, s, w).ok()).filter(|ts| *ts <= now.saturating_add(MAX_CLOCK_SKEW_SECS)).max();
                match best {
                    Some(ts) => witness_ts = Some(witness_ts.map_or(ts, |t| t.min(ts))),
                    None => all = false,
                }
            }
            if let (true, Some(ts)) = (all, witness_ts) {
                names.push(name.to_string());
                times.push(ts);
            }
        }
        if names.len() < self.quorum {
            return Err(Error::Proof("not enough witnesses cosigned the checkpoint"));
        }
        if names.iter().filter(|n| self.auditors.contains(n)).count() < self.audit_quorum {
            return Err(Error::Proof("not enough auditing witnesses checked the log"));
        }
        // The quorum-th newest time: one colluding witness can't make an old
        // checkpoint look fresh.
        times.sort_unstable_by(|a, b| b.cmp(a));
        let witnessed_at = times[self.quorum - 1];
        if now.saturating_sub(witnessed_at) > self.max_age_secs {
            return Err(Error::Proof("the witnesses have not confirmed the log recently; the server may be holding back changes"));
        }
        Ok(VerifiedCheckpoint { checkpoint: cp, witnessed_at, witnesses: names })
    }
}

// ---------------------------------------------------------------------------
// tlog-witness add-checkpoint request body
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddCheckpoint {
    pub old_size: u64,
    pub proof: Vec<Hash>,
    pub checkpoint: String,
}

impl AddCheckpoint {
    pub fn to_body(&self) -> String {
        let mut s = format!("old {}\n", self.old_size);
        for h in &self.proof {
            s.push_str(&B64.encode(h));
            s.push('\n');
        }
        s.push('\n');
        s.push_str(&self.checkpoint);
        s
    }

    pub fn parse(body: &str) -> Result<Self, Error> {
        if body.len() > MAX_NOTE_LEN {
            return Err(Error::Malformed("request too large"));
        }
        let (head, checkpoint) = body.split_once("\n\n").ok_or(Error::Malformed("add-checkpoint body"))?;
        let mut lines = head.split('\n');
        let old = lines.next().and_then(|l| l.strip_prefix("old ")).ok_or(Error::Malformed("add-checkpoint old size"))?;
        if old.is_empty() || !old.bytes().all(|b| b.is_ascii_digit()) || (old.len() > 1 && old.starts_with('0')) {
            return Err(Error::Malformed("add-checkpoint old size"));
        }
        let old_size = old.parse().map_err(|_| Error::Malformed("add-checkpoint old size"))?;
        let mut proof = Vec::new();
        for l in lines {
            let h = B64.decode(l).map_err(|_| Error::Malformed("proof hash"))?;
            proof.push(h.try_into().map_err(|_| Error::Malformed("proof hash length"))?);
            if proof.len() > 63 {
                return Err(Error::Malformed("proof too long"));
            }
        }
        Ok(AddCheckpoint { old_size, proof, checkpoint: checkpoint.to_string() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (SigningKey, Vec<SigningKey>, TrustPolicy) {
        let log = SigningKey::from_seed([1; 32]);
        let ws: Vec<SigningKey> = (0..3).map(|i| SigningKey::from_seed([10 + i; 32])).collect();
        let policy = TrustPolicy::new(
            "example.com/log",
            NoteVerifier::new("example.com/log", log.public(), VerifierKind::Ed25519).unwrap(),
            ws.iter().enumerate().map(|(i, w)| NoteVerifier::new(&format!("w{i}.example"), w.public(), VerifierKind::Cosignature).unwrap()).collect(),
            2,
            3600,
        )
        .unwrap();
        (log, ws, policy)
    }

    #[test]
    fn quorum_rules() {
        let (log, ws, policy) = setup();
        let cp = Checkpoint { origin: "example.com/log".into(), size: 7, root: [3; 32] };
        let mut n = sign_checkpoint(&cp, "example.com/log", &log).unwrap();
        let now = 10_000;
        assert!(policy.verify(&n.to_string(), now).is_err());
        n.sigs.push(cosign(&n.text, "w0.example", &ws[0], 9_000).unwrap());
        // The same witness twice still counts once.
        n.sigs.push(cosign(&n.text, "w0.example", &ws[0], 9_990).unwrap());
        assert!(policy.verify(&n.to_string(), now).is_err());
        n.sigs.push(cosign(&n.text, "w2.example", &ws[2], 9_500).unwrap());
        let v = policy.verify(&n.to_string(), now).unwrap();
        assert_eq!(v.checkpoint, cp);
        // Quorum 2: the second newest time counts, not the newest.
        assert_eq!(v.witnessed_at, 9_500);
        // Stale: an hour after the second-newest cosignature.
        assert!(policy.verify(&n.to_string(), 9_500 + 3601).is_err());
        // Dated in the future: not counted, and doesn't sink the others.
        let mut fut = n.clone();
        fut.sigs.push(cosign(&fut.text, "w1.example", &ws[1], now + 1000).unwrap());
        let v = policy.verify(&fut.to_string(), now).unwrap();
        assert!(!v.witnesses.iter().any(|w| w == "w1.example"));
        let mut fut2 = sign_checkpoint(&cp, "example.com/log", &log).unwrap();
        fut2.sigs.push(cosign(&fut2.text, "w0.example", &ws[0], 9_990).unwrap());
        fut2.sigs.push(cosign(&fut2.text, "w1.example", &ws[1], now + 1000).unwrap());
        assert!(policy.verify(&fut2.to_string(), now).is_err());
        // A witness signing under another witness's name: a known key with a
        // bad signature rejects the whole note.
        let mut forged = sign_checkpoint(&cp, "example.com/log", &log).unwrap();
        forged.sigs.push(cosign(&forged.text, "w0.example", &ws[0], 9_999).unwrap());
        forged.sigs.push(cosign(&forged.text, "w1.example", &ws[0], 9_999).unwrap());
        assert!(policy.verify(&forged.to_string(), now).is_err());
    }

    #[test]
    fn auditors_are_required() {
        let (log, ws, policy) = setup();
        let cp = Checkpoint { origin: "example.com/log".into(), size: 7, root: [3; 32] };
        let mut n = sign_checkpoint(&cp, "example.com/log", &log).unwrap();
        n.sigs.push(cosign(&n.text, "w0.example", &ws[0], 9_990).unwrap());
        n.sigs.push(cosign(&n.text, "w1.example", &ws[1], 9_990).unwrap());
        let now = 10_000;
        assert!(policy.verify(&n.to_string(), now).is_ok());
        let strict = policy.clone().with_auditors(vec!["w2.example".into()], 1).unwrap();
        assert!(strict.verify(&n.to_string(), now).is_err());
        n.sigs.push(cosign(&n.text, "w2.example", &ws[2], 9_990).unwrap());
        assert!(strict.verify(&n.to_string(), now).is_ok());
        assert!(policy.clone().with_auditors(vec!["nobody.example".into()], 1).is_err());
        assert!(policy.clone().with_auditors(vec!["w2.example".into()], 2).is_err());
        // One auditor: allowed, but marked as a single point of trust.
        assert!(strict.single_point_of_trust());
        // Two or more auditors need at least two cosigning (REV-06).
        assert!(policy.clone().with_auditors(vec!["w1.example".into(), "w2.example".into()], 1).is_err());
        assert!(policy.clone().with_auditors(vec!["w2.example".into()], 0).is_err());
        let two = policy.clone().with_auditors(vec!["w1.example".into(), "w2.example".into()], 2).unwrap();
        assert_eq!(two.audit_quorum, 2);
    }

    #[test]
    fn tampered_checkpoint_rejected() {
        let (log, ws, policy) = setup();
        let cp = Checkpoint { origin: "example.com/log".into(), size: 7, root: [3; 32] };
        let mut n = sign_checkpoint(&cp, "example.com/log", &log).unwrap();
        n.sigs.push(cosign(&n.text, "w0.example", &ws[0], 1).unwrap());
        n.sigs.push(cosign(&n.text, "w1.example", &ws[1], 1).unwrap());
        let s = n.to_string().replacen("\n7\n", "\n8\n", 1);
        assert!(policy.verify(&s, 1).is_err());
        let other = Checkpoint { origin: "evil.com/log".into(), ..cp };
        let n2 = sign_checkpoint(&other, "example.com/log", &log).unwrap();
        assert!(policy.verify(&n2.to_string(), 1).is_err());
        assert!(Checkpoint::parse_body("o\n1\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nextra\n").is_err());
        assert!(Checkpoint::parse_body("o\n1\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n").is_ok());
    }

    #[test]
    fn policy_refuses_double_counting() {
        let (log, ws, p) = setup();
        let w0 = p.witnesses[0].clone();
        let lv = p.log.clone();
        assert!(TrustPolicy::new("o", lv.clone(), vec![w0.clone(), w0.clone()], 1, 60).is_err());
        let renamed = NoteVerifier::new("other.example", ws[0].public(), VerifierKind::Cosignature).unwrap();
        assert!(TrustPolicy::new("o", lv.clone(), vec![w0.clone(), renamed], 1, 60).is_err());
        let as_log = NoteVerifier::new("w.example", log.public(), VerifierKind::Cosignature).unwrap();
        assert!(TrustPolicy::new("o", lv.clone(), vec![as_log], 1, 60).is_err());
        assert!(TrustPolicy::new("o", lv, vec![w0], 2, 60).is_err());
    }

    #[test]
    fn formats_roundtrip() {
        let (log, ws, _) = setup();
        let cp = Checkpoint { origin: "example.com/log".into(), size: 0, root: [0; 32] };
        let mut n = sign_checkpoint(&cp, "example.com/log", &log).unwrap();
        n.sigs.push(cosign(&n.text, "w0.example", &ws[0], 5).unwrap());
        assert_eq!(SignedNote::parse(&n.to_string()).unwrap(), n);
        let v = NoteVerifier::new("w0.example", ws[0].public(), VerifierKind::Cosignature).unwrap();
        assert_eq!(NoteVerifier::from_vkey(&v.to_vkey()).unwrap(), v);
        let req = AddCheckpoint { old_size: 3, proof: vec![[1; 32], [2; 32]], checkpoint: n.to_string() };
        assert_eq!(AddCheckpoint::parse(&req.to_body()).unwrap(), req);
        assert!(Checkpoint::parse_body("o\n01\nAAAA\n").is_err());
        assert!(Checkpoint::parse_body("o\n-1\nAAAA\n").is_err());
    }
}
