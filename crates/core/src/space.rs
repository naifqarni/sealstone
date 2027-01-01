//! Spaces: shared folder trees whose whole state is a signed, encrypted,
//! hash-chained log. Devices replay the log to build what they show.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use sealstone_policy as policy;
pub use sealstone_policy::Role;

use crate::Error;
use crate::crypto::{self, Hash, SIG_LEN, SecretKey};
use crate::fixed;
use crate::identity::{Account, IdentityRecord, PublicIdentity};

pub type SpaceId = [u8; 32];
pub type NodeId = [u8; 16];

/// Entries are written in version 2: a key change wraps only the new key to
/// members who already hold the older ones, and the whole keyring only to
/// someone new (AddMember, the new keys in ReplaceMember, Create). Version 1
/// entries (every wrap holds the whole keyring) are still read, so spaces
/// made before keep working.
pub const ENTRY_VERSION: u8 = 2;
const OLDEST_ENTRY_VERSION: u8 = 1;

/// What a version 2 wrap holds: the keys for epochs `first`, `first + 1`, …
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct KeyRun {
    first: u64,
    keys: Vec<KeyBytes>,
}

/// A version 2 entry body. Changes to membership and keys are signed but not
/// encrypted, so every member (and the server, which keeps the same access
/// list anyway) applies the same rules to them whether or not a key reached
/// it (SEAL-48). The space name and files stay encrypted.
#[derive(Serialize, Deserialize)]
enum Body {
    Open(#[serde(with = "fixed::vec")] Vec<u8>),
    Sealed {
        /// A rename of the space (owners only) rather than a content change.
        settings: bool,
        #[serde(with = "fixed::vec")]
        ct: Vec<u8>,
    },
    /// As `Sealed`, with the operation padded before it is encrypted
    /// (0x80, then zeros, up to [`padded_body_len`]), so the entry's length
    /// no longer shows how long a name is or how many chunks a file has.
    /// What devices write now; `Sealed` entries are still read.
    Padded {
        settings: bool,
        #[serde(with = "fixed::vec")]
        ct: Vec<u8>,
    },
}

/// Smallest padded operation: most single changes look the same.
const MIN_PADDED_BODY: usize = 512;

/// Padded length of an encoded operation of `len` bytes, end mark included.
fn padded_body_len(len: usize) -> usize {
    // Kept well under MAX_ENTRY_BYTES, which also has to hold the wraps.
    let cap = MAX_ENTRY_BYTES / 2;
    crate::content::padme(len + 1).max(MIN_PADDED_BODY).min(cap).max(len + 1)
}

impl Op {
    /// Membership and key changes: open in version 2 entries.
    fn is_open(&self) -> bool {
        matches!(self, Op::AddMember { .. } | Op::SetRole { .. } | Op::RemoveMember { .. } | Op::Rekey { .. } | Op::ReplaceMember { .. })
    }
}
/// Upper bound on an entry's encoded size (a large member list plus wraps).
pub const MAX_ENTRY_BYTES: usize = 4 << 20;
pub const MAX_NAME_BYTES: usize = 255;

const ENTRY_SIG_LABEL: &str = "sealstone/v1/entry";

// ---------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct EntryHeader {
    pub version: u8,
    #[serde(with = "fixed")]
    pub space: SpaceId,
    pub seq: u64,
    #[serde(with = "fixed")]
    pub prev: Hash,
    #[serde(with = "fixed")]
    pub author: [u8; 32],
    pub epoch: u64,
    /// Commitment to the epoch key, so every member provably holds the same
    /// key (XChaCha20-Poly1305 alone does not commit to its key).
    #[serde(with = "fixed")]
    pub key_commit: Hash,
    pub wraps: Vec<Wrap>,
    #[serde(with = "fixed::vec")]
    pub body: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Wrap(#[serde(with = "fixed::vec")] pub Vec<u8>);

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SignedEntry {
    pub header: EntryHeader,
    #[serde(with = "fixed")]
    pub sig: [u8; SIG_LEN],
}

impl SignedEntry {
    pub fn encode(&self) -> Vec<u8> {
        fixed::encode(self)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() > MAX_ENTRY_BYTES {
            return Err(Error::Malformed("entry too large"));
        }
        fixed::decode(b)
    }
    pub fn hash(&self) -> Hash {
        entry_hash(&self.encode())
    }
    pub fn verify_signature(&self) -> Result<(), Error> {
        crypto::verify(&self.header.author, ENTRY_SIG_LABEL, &fixed::encode(&self.header), &self.sig)
    }
}

pub fn entry_hash(encoded: &[u8]) -> Hash {
    crypto::sha256_parts("sealstone/v1/entry", &[encoded])
}

/// What the server needs to know about a space's current end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaceHead {
    pub space: SpaceId,
    /// The seq the next entry must have (0 for a space that doesn't exist yet).
    pub next_seq: u64,
    /// Hash of the last entry (zeros for a new space).
    pub head: Hash,
}

/// Server-side checks before accepting an entry. The server cannot read the
/// body, so this is format, signature and position only; devices enforce
/// the rules.
pub fn check_append(head: &SpaceHead, entry_bytes: &[u8], author_pk: &[u8; 32]) -> Result<(SignedEntry, Hash), Error> {
    let e = SignedEntry::decode(entry_bytes)?;
    let h = &e.header;
    if !(OLDEST_ENTRY_VERSION..=ENTRY_VERSION).contains(&h.version) {
        return Err(Error::Malformed("entry version"));
    }
    if h.space != head.space {
        return Err(Error::Invalid("entry is for another space"));
    }
    if h.seq != head.next_seq || h.prev != head.head {
        return Err(Error::Invalid("entry does not follow the current head"));
    }
    if &h.author != author_pk {
        return Err(Error::Invalid("entry author is not the signed-in account"));
    }
    if h.seq == 0 && h.prev != [0; 32] {
        return Err(Error::Malformed("first entry must have a zero prev"));
    }
    if h.wraps.len() > policy_max_members() {
        return Err(Error::Malformed("too many wraps"));
    }
    e.verify_signature()?;
    Ok((e, entry_hash(entry_bytes)))
}

const fn policy_max_members() -> usize {
    1000
}

// ---------------------------------------------------------------------------
// Ops (encrypted inside the body)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub enum Op {
    Create {
        name: String,
        owner: IdentityRecord,
        personal: bool,
    },
    AddMember {
        member: IdentityRecord,
        role: Role,
        log_index: u64,
    },
    SetRole {
        #[serde(with = "fixed")]
        member: [u8; 32],
        role: Role,
    },
    RemoveMember {
        #[serde(with = "fixed")]
        member: [u8; 32],
        recipients: Vec<Recipient>,
    },
    Rekey {
        recipients: Vec<Recipient>,
    },
    /// A member's account keys were replaced: `new` (a later version of the
    /// same account, at `log_index` in the transparency log) takes the place
    /// of the member signing with `old`, and everyone gets a new epoch key.
    /// `between` holds the versions in between, so every device checks the
    /// whole chain of signed changes itself (no server or member can
    /// invent one).
    ReplaceMember {
        #[serde(with = "fixed")]
        old: [u8; 32],
        between: Vec<IdentityRecord>,
        new: IdentityRecord,
        log_index: u64,
        recipients: Vec<Recipient>,
    },
    Rename {
        name: String,
    },
    Content(ContentOp),
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub struct Recipient(#[serde(with = "fixed")] pub [u8; 32]);

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub enum ContentOp {
    NewFolder {
        #[serde(with = "fixed")]
        id: NodeId,
        parent: Option<Parent>,
        name: String,
    },
    /// A new file, or a new version of `id` if it exists.
    PutFile {
        #[serde(with = "fixed")]
        id: NodeId,
        parent: Option<Parent>,
        name: String,
        version: FileVersion,
    },
    Rename {
        #[serde(with = "fixed")]
        id: NodeId,
        name: String,
    },
    Move {
        #[serde(with = "fixed")]
        id: NodeId,
        parent: Option<Parent>,
    },
    Trash {
        #[serde(with = "fixed")]
        id: NodeId,
    },
    Restore {
        #[serde(with = "fixed")]
        id: NodeId,
    },
    /// Permanently remove a trashed node (and its subtree).
    Purge {
        #[serde(with = "fixed")]
        id: NodeId,
    },
    /// An item of another space shown here, in place (personal spaces
    /// only): what a shared file or folder leaves behind in its owner's
    /// files. It names the space and the item at its top; who may read
    /// that space is decided by that space alone.
    Link {
        #[serde(with = "fixed")]
        id: NodeId,
        parent: Option<Parent>,
        name: String,
        #[serde(with = "fixed")]
        space: SpaceId,
        #[serde(with = "fixed")]
        node: NodeId,
    },
    /// Several changes as one: checked in order, and kept only if every one
    /// is fine. Batches don't nest.
    Batch(Vec<ContentOp>),
}

/// Most changes one batch may hold.
pub const MAX_BATCH: usize = 4096;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord, Hash)]
pub struct Parent(#[serde(with = "fixed")] pub NodeId);

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct FileVersion {
    pub size: u64,
    pub mime: String,
    /// When the file was last changed, as claimed by the uploader (seconds).
    pub modified: u64,
    pub chunks: Vec<ChunkRef>,
    #[serde(with = "fixed")]
    pub key: [u8; 32],
    /// SHA-256 of the whole plaintext.
    #[serde(with = "fixed")]
    pub sha256: Hash,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ChunkRef {
    /// Blob id: SHA-256 of the encrypted chunk.
    #[serde(with = "fixed")]
    pub blob: Hash,
    /// Plaintext length.
    pub size: u32,
}

// ---------------------------------------------------------------------------
// Keyring
// ---------------------------------------------------------------------------

/// All epoch keys of a space up to some epoch; index = epoch.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Keyring(Vec<KeyBytes>);

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct KeyBytes(#[serde(with = "fixed")] [u8; 32]);

impl core::fmt::Debug for KeyBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key(..)")
    }
}

impl core::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Keyring({} epochs)", self.0.len())
    }
}

impl Keyring {
    pub fn epochs(&self) -> u64 {
        self.0.len() as u64
    }
    fn key(&self, epoch: u64) -> Option<SecretKey> {
        self.0.get(usize::try_from(epoch).ok()?).map(|k| SecretKey::from_bytes(k.0))
    }
    fn push(&mut self, k: &SecretKey) {
        self.0.push(KeyBytes(*k.as_bytes()));
    }
}

fn body_key(epoch_key: &SecretKey, space: &SpaceId) -> SecretKey {
    epoch_key.derive("sealstone/v1/entry-body", &[space])
}

fn body_aad(h: &EntryHeader) -> Hash {
    let wraps = fixed::encode(&h.wraps);
    crypto::sha256_parts(
        "sealstone/v1/entry-aad",
        &[&[h.version], &h.space, &h.seq.to_be_bytes(), &h.prev, &h.author, &h.epoch.to_be_bytes(), &h.key_commit, &crypto::sha256(&wraps)],
    )
}

fn key_commit(space: &SpaceId, epoch: u64, key: &SecretKey) -> Hash {
    crypto::sha256_parts("sealstone/v1/key-commit", &[space, &epoch.to_be_bytes(), key.as_bytes()])
}

fn wrap_context(space: &SpaceId, seq: u64, prev: &Hash, author: &[u8; 32], recipient: &[u8; 32]) -> Hash {
    crypto::sha256_parts("sealstone/v1/wrap", &[space, &seq.to_be_bytes(), prev, author, recipient])
}

// ---------------------------------------------------------------------------
// Building entries
// ---------------------------------------------------------------------------

/// Everything needed to write the next entry.
pub struct Writer<'a> {
    pub account: &'a Account,
    pub space: SpaceId,
    pub next_seq: u64,
    pub head: Hash,
    pub epoch: u64,
    pub keyring: &'a Keyring,
}

#[allow(clippy::too_many_arguments)]
fn build(
    account: &Account,
    space: SpaceId,
    seq: u64,
    prev: Hash,
    epoch: u64,
    keyring: &Keyring,
    wrap_to: &[&PublicIdentity],
    full_to: &[[u8; 32]],
    op: &Op,
) -> Result<SignedEntry, Error> {
    build_as(ENTRY_VERSION, account, space, seq, prev, epoch, keyring, wrap_to, full_to, op)
}

#[allow(clippy::too_many_arguments)]
fn build_as(
    version: u8,
    account: &Account,
    space: SpaceId,
    seq: u64,
    prev: Hash,
    epoch: u64,
    keyring: &Keyring,
    wrap_to: &[&PublicIdentity],
    full_to: &[[u8; 32]],
    op: &Op,
) -> Result<SignedEntry, Error> {
    let author = account.sign_pk();
    // Everyone new gets every epoch's key; existing members only this one.
    let (full, newest) = if version == 1 {
        (fixed::encode(keyring), fixed::encode(keyring))
    } else {
        (
            fixed::encode(&KeyRun { first: 0, keys: keyring.0.clone() }),
            fixed::encode(&KeyRun { first: epoch, keys: keyring.0.get(epoch as usize).cloned().into_iter().collect() }),
        )
    };
    let mut wraps = Vec::with_capacity(wrap_to.len());
    for r in wrap_to {
        let ctx = wrap_context(&space, seq, &prev, &author, &r.sign_pk);
        let plain = if full_to.contains(&r.sign_pk) { &full } else { &newest };
        wraps.push(Wrap(crypto::kem_seal(&r.kem_pk, plain, &ctx)?));
    }
    let key = keyring.key(epoch).ok_or(Error::Invalid("no key for this epoch"))?;
    let key_commit = key_commit(&space, epoch, &key);
    let mut header = EntryHeader { version, space, seq, prev, author, epoch, key_commit, wraps, body: Vec::new() };
    let plain = fixed::encode(op);
    header.body = if version == 1 {
        crypto::seal(&body_key(&key, &space), &plain, &body_aad(&header))
    } else if op.is_open() {
        fixed::encode(&Body::Open(plain))
    } else {
        let mut padded = plain;
        let target = padded_body_len(padded.len());
        padded.push(0x80);
        padded.resize(target, 0);
        let ct = crypto::seal(&body_key(&key, &space), &padded, &body_aad(&header));
        fixed::encode(&Body::Padded { settings: matches!(op, Op::Rename { .. }), ct })
    };
    let sig = account.signing.sign(ENTRY_SIG_LABEL, &fixed::encode(&header));
    Ok(SignedEntry { header, sig })
}

/// Creates a new space. Returns its first entry and the space's keyring.
pub fn create_space(account: &Account, name: &str, personal: bool) -> Result<(SignedEntry, Keyring), Error> {
    check_name(name)?;
    let space: SpaceId = crypto::random();
    let mut ring = Keyring::default();
    ring.push(&SecretKey::generate());
    let op = Op::Create { name: name.to_string(), owner: account.record.clone(), personal };
    let e = build(account, space, 0, [0; 32], 0, &ring, &[account.identity()], &[account.sign_pk()], &op)?;
    Ok((e, ring))
}

impl Writer<'_> {
    /// Content and rename entries: no wraps, current epoch.
    pub fn op(&self, op: &Op) -> Result<SignedEntry, Error> {
        build(self.account, self.space, self.next_seq, self.head, self.epoch, self.keyring, &[], &[], op)
    }

    /// Adds a member: wraps the current keyring to them.
    pub fn add_member(&self, member: &IdentityRecord, role: Role, log_index: u64) -> Result<SignedEntry, Error> {
        member.verify()?;
        let op = Op::AddMember { member: member.clone(), role, log_index };
        build(self.account, self.space, self.next_seq, self.head, self.epoch, self.keyring, &[&member.identity], &[member.identity.sign_pk], &op)
    }

    /// Removes a member and moves everyone else to a fresh key. `remaining`
    /// must be every other member (the rules reject anything else).
    pub fn remove_member(&self, member: &[u8; 32], remaining: &[&PublicIdentity]) -> Result<(SignedEntry, Keyring), Error> {
        self.rotate(Some(*member), remaining)
    }

    pub fn rekey(&self, members: &[&PublicIdentity]) -> Result<(SignedEntry, Keyring), Error> {
        self.rotate(None, members)
    }

    /// Puts `new` in the place of the member signing with `old`, and moves
    /// everyone to a fresh key. `members` is the member list after the swap.
    /// Signed by this writer's account: the new keys themselves, or an owner.
    pub fn replace_member(
        &self,
        old: &[u8; 32],
        between: &[IdentityRecord],
        new: &IdentityRecord,
        log_index: u64,
        members: &[&PublicIdentity],
    ) -> Result<(SignedEntry, Keyring), Error> {
        new.verify()?;
        if between.len() > MAX_CHAIN {
            return Err(Error::Invalid("too many versions in between"));
        }
        let mut ring = self.keyring.clone();
        if ring.epochs() != self.epoch + 1 {
            return Err(Error::Invalid("keyring does not match the current epoch"));
        }
        ring.push(&SecretKey::generate());
        let recipients: Vec<Recipient> = members.iter().map(|p| Recipient(p.sign_pk)).collect();
        let op = Op::ReplaceMember { old: *old, between: between.to_vec(), new: new.clone(), log_index, recipients };
        let e = build(self.account, self.space, self.next_seq, self.head, self.epoch + 1, &ring, members, &[new.identity.sign_pk], &op)?;
        Ok((e, ring))
    }

    fn rotate(&self, removed: Option<[u8; 32]>, to: &[&PublicIdentity]) -> Result<(SignedEntry, Keyring), Error> {
        let mut ring = self.keyring.clone();
        if ring.epochs() != self.epoch + 1 {
            return Err(Error::Invalid("keyring does not match the current epoch"));
        }
        ring.push(&SecretKey::generate());
        let recipients: Vec<Recipient> = to.iter().map(|p| Recipient(p.sign_pk)).collect();
        let op = match removed {
            Some(member) => Op::RemoveMember { member, recipients },
            None => Op::Rekey { recipients },
        };
        let e = build(self.account, self.space, self.next_seq, self.head, self.epoch + 1, &ring, to, &[], &op)?;
        Ok((e, ring))
    }
}

/// Unicode format characters (category Cf) and other invisible marks that
/// can disguise a name, e.g. U+202E RIGHT-TO-LEFT OVERRIDE ("txt.exe").
pub fn is_format_char(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x061C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180B..=0x180F
        | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F
        | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB | 0x0600..=0x0605 | 0x06DD | 0x070F | 0x08E2
        | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A
        | 0xE0000..=0xE0FFF)
}

pub fn check_name(name: &str) -> Result<(), Error> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(Error::Invalid("a name has 1 to 255 bytes"));
    }
    // Slashes that look like '/' (fullwidth, division, fraction, big solidus).
    if name.chars().any(|c| matches!(c, '\u{FF0F}' | '\u{2215}' | '\u{2044}' | '\u{29F8}' | '\u{FF3C}' | '\u{29F9}')) {
        return Err(Error::Invalid("a name may not contain slashes, control or invisible characters"));
    }
    if name == "." || name == ".." || name.contains('/') || name.contains('\\') || name.chars().any(|c| c.is_control() || is_format_char(c)) {
        return Err(Error::Invalid("a name may not contain slashes, control or invisible characters"));
    }
    if name.trim() != name {
        return Err(Error::Invalid("a name may not start or end with spaces"));
    }
    // One spelling per name: "é" as one character or as "e" plus an accent
    // would otherwise look the same and differ (SEAL-14).
    if !unicode_normalization::is_nfc(name) {
        return Err(Error::Invalid("a name must be in Unicode NFC form"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Replaying a space
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub id: NodeId,
    pub parent: Option<NodeId>,
    pub name: String,
    pub kind: NodeKind,
    pub trashed: bool,
    pub created_by: [u8; 32],
    pub created_seq: u64,
    pub changed_by: [u8; 32],
    pub changed_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Folder,
    /// Versions, oldest first.
    File(Vec<VersionInfo>),
    /// An item of another space shown here ([`ContentOp::Link`]).
    Link {
        space: SpaceId,
        node: NodeId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionInfo {
    pub version: FileVersion,
    pub author: [u8; 32],
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub seq: u64,
    pub author: [u8; 32],
    pub reason: String,
}

/// Most identity versions a ReplaceMember may skip over.
pub const MAX_CHAIN: usize = 64;

/// The keys a device reads spaces with: its account's current keys first,
/// then older ones (for spaces not yet moved to the new keys).
pub struct ReaderKeys {
    pub keys: Vec<(crate::identity::AccountSecrets, [u8; 32])>,
}

impl ReaderKeys {
    pub fn from_account(account: &Account) -> Self {
        let s = crate::identity::AccountSecrets::from_seeds(*account.signing.seed(), *account.kem.seed());
        ReaderKeys { keys: vec![(s, account.sign_pk())] }
    }

    pub fn from_history(h: &crate::account::KeyHistory) -> Self {
        ReaderKeys { keys: h.all().map(|s| (s.clone(), s.sign_pk())).collect() }
    }

    pub fn is_mine(&self, pk: &[u8; 32]) -> bool {
        self.keys.iter().any(|(_, k)| k == pk)
    }
}

/// A space as one device sees it after checking every entry.
#[derive(Clone, Debug)]
pub struct SpaceView {
    pub id: SpaceId,
    pub name: String,
    pub personal: bool,
    /// The signing key that made the space (its Create entry's author).
    /// Use this, not the username in the Create op, to tell whose a space
    /// is: the creator writes that username themselves.
    pub creator: Option<[u8; 32]>,
    pub members: Vec<(PublicIdentity, Role)>,
    pub epoch: u64,
    pub next_seq: u64,
    pub head: Hash,
    pub nodes: BTreeMap<NodeId, Node>,
    /// Entries that were skipped and why.
    pub problems: Vec<Problem>,
    /// True if this account was removed: entries after that can't be read.
    pub access_ended_at: Option<u64>,
    /// After access ended, a later entry wrapped keys to this account (it
    /// may have been added back). Replay with [`SpaceView::restart`] and
    /// adopt the replay only if [`SpaceView::settle`] says it was.
    pub maybe_rejoined: bool,
    /// Replaying after a possible rejoin: our removal is noted in
    /// `removed_at` instead of stopping, and an accepted re-add clears it.
    keep_reading: bool,
    removed_at: Option<u64>,
    readded: bool,
    /// Entries already checked, with their hashes and header epochs (for
    /// transparency checks).
    pub entry_hashes: Vec<Hash>,
    pub entry_epochs: Vec<u64>,
    /// Keys whose commitment matched a signed entry, by epoch.
    verified: BTreeMap<u64, KeyBytes>,
    /// Keys received in wraps but not yet matched to a commitment.
    candidates: BTreeMap<u64, Vec<KeyBytes>>,
    /// Each epoch's key commitment, from the accepted entry that started it.
    commits: BTreeMap<u64, Hash>,
    /// Entries the device refuses after checking them against the log, with
    /// the reason (SEAL-52): skipped like any bad entry.
    rejected: BTreeMap<u64, String>,
    /// Accepted entries that made a record a member: (seq, record, the log
    /// index the entry claims for it). The device checks each against the
    /// log before keeping the view.
    claims: Vec<(u64, IdentityRecord, u64)>,
    /// The entry that brought in each member's current record.
    record_seq: BTreeMap<[u8; 32], u64>,
    /// A version 2 entry was accepted: older-format entries are refused from
    /// then on (their rules end access when a key is missing).
    saw_v2: bool,
    policy: Option<policy::SpaceState>,
    ids: Interner,
    /// Identity records of current and past members, by signing key.
    identities: BTreeMap<[u8; 32], IdentityRecord>,
    /// Where each member's record is in the transparency log, as the entry
    /// that added it claims (the device proves it).
    pub log_indices: BTreeMap<[u8; 32], u64>,
    /// Members removed so far: identity, role before, and the entry's seq.
    pub removed_members: Vec<(PublicIdentity, Role, u64)>,
}

#[derive(Clone, Debug, Default)]
struct Interner {
    by_key: BTreeMap<[u8; 32], u64>,
}

impl Interner {
    fn id(&mut self, k: &[u8; 32]) -> u64 {
        let next = self.by_key.len() as u64 + 1;
        *self.by_key.entry(*k).or_insert(next)
    }
}

impl SpaceView {
    pub fn new(id: SpaceId) -> Self {
        SpaceView {
            id,
            name: String::new(),
            personal: false,
            creator: None,
            members: Vec::new(),
            epoch: 0,
            next_seq: 0,
            head: [0; 32],
            nodes: BTreeMap::new(),
            problems: Vec::new(),
            access_ended_at: None,
            maybe_rejoined: false,
            keep_reading: false,
            removed_at: None,
            readded: false,
            entry_hashes: Vec::new(),
            entry_epochs: Vec::new(),
            verified: BTreeMap::new(),
            candidates: BTreeMap::new(),
            commits: BTreeMap::new(),
            rejected: BTreeMap::new(),
            claims: Vec::new(),
            record_seq: BTreeMap::new(),
            saw_v2: false,
            policy: None,
            ids: Interner::default(),
            identities: BTreeMap::new(),
            log_indices: BTreeMap::new(),
            removed_members: Vec::new(),
        }
    }

    /// A fresh view of the same space for a replay after a rejoin: keeps the
    /// keys received so far (the rejoin's wrap holds every epoch), and keeps
    /// reading past our own earlier removal.
    pub fn restart(&self) -> SpaceView {
        let mut v = SpaceView::new(self.id);
        v.candidates = self.candidates.clone();
        v.rejected = self.rejected.clone();
        v.keep_reading = true;
        v
    }

    /// Refuse entry `seq` when it is applied (to a view that hasn't reached
    /// it yet).
    pub fn reject(&mut self, seq: u64, reason: &str) {
        self.rejected.insert(seq, reason.to_string());
    }

    /// Entries refused after checking them against the log.
    pub fn rejected_count(&self) -> usize {
        self.rejected.len()
    }

    /// Records made members by accepted entries from `seq` on, with the
    /// log index each entry names for its record.
    pub fn claims_since(&self, seq: u64) -> impl Iterator<Item = &(u64, IdentityRecord, u64)> {
        self.claims.iter().filter(move |c| c.0 >= seq)
    }

    /// The entry that brought in the record a member is shown with.
    pub fn record_seq(&self, sign_pk: &[u8; 32]) -> Option<u64> {
        self.record_seq.get(sign_pk).copied()
    }

    /// Ends a replay from [`SpaceView::restart`]. True if an accepted entry
    /// added our keys back after a removal (SEAL-46); then the view is used,
    /// with access ended again if a later removal stands. False: keep the
    /// old view (nothing really added us back).
    pub fn settle(&mut self) -> bool {
        self.keep_reading = false;
        if !self.readded {
            return false;
        }
        self.readded = false;
        if let Some(r) = self.removed_at.take() {
            self.access_ended_at = Some(r);
        }
        true
    }

    /// The verified keyring for epochs 0..=current, if this device has all of it.
    pub fn keyring(&self) -> Option<Keyring> {
        let mut r = Keyring::default();
        for e in 0..=self.epoch {
            r.0.push(self.verified.get(&e)?.clone());
        }
        Some(r)
    }

    /// True if this device holds the verified key for `epoch`.
    pub fn has_key(&self, epoch: u64) -> bool {
        self.verified.contains_key(&epoch)
    }

    /// The keyring with a random stand-in for any epoch whose key never
    /// reached this device (SEAL-48). Stand-ins match no commitment, so a
    /// newcomer given one simply lacks that epoch too. Writing at an epoch
    /// needs its real key: check [`SpaceView::has_key`] first.
    pub fn keyring_with_gaps(&self) -> Keyring {
        let mut r = Keyring::default();
        for e in 0..=self.epoch {
            match self.verified.get(&e) {
                Some(k) => r.0.push(k.clone()),
                None => r.push(&SecretKey::generate()),
            }
        }
        r
    }

    /// The identity record a member was added (or last replaced) with.
    pub fn member_record(&self, sign_pk: &[u8; 32]) -> Option<&IdentityRecord> {
        self.identities.get(sign_pk)
    }

    pub fn role_of(&self, key: &[u8; 32]) -> Option<Role> {
        self.members.iter().find(|(p, _)| &p.sign_pk == key).map(|(_, r)| *r)
    }

    pub fn identity(&self, key: &[u8; 32]) -> Option<&IdentityRecord> {
        self.identities.get(key)
    }

    /// A writer for the next entry, if this account may still write.
    pub fn writer<'a>(&self, account: &'a Account, keyring: &'a Keyring) -> Writer<'a> {
        Writer { account, space: self.id, next_seq: self.next_seq, head: self.head, epoch: self.epoch, keyring }
    }

    /// Children of a folder (None = the space's top level), trashed or not.
    pub fn children(&self, parent: Option<NodeId>) -> impl Iterator<Item = &Node> {
        self.nodes.values().filter(move |n| n.parent == parent)
    }

    /// True if `id` or any of its ancestors is trashed.
    pub fn is_hidden(&self, id: &NodeId) -> bool {
        let mut cur = Some(*id);
        let mut steps = 0;
        while let Some(c) = cur {
            let Some(n) = self.nodes.get(&c) else {
                return true;
            };
            if n.trashed {
                return true;
            }
            cur = n.parent;
            steps += 1;
            if steps > self.nodes.len() {
                return true;
            }
        }
        false
    }

    /// Checks and applies new entries, in order. `account` is the reader.
    /// Stops at the first entry that breaks the chain (the server is lying);
    /// skips entries that break the rules (a member misbehaved).
    pub fn apply_entries(&mut self, account: &ReaderKeys, entries: &[Vec<u8>]) -> Result<(), Error> {
        // First pick up any keyring wrapped to us in this batch, so entries
        // from before we joined can be read.
        for raw in entries {
            if let Ok(e) = SignedEntry::decode(raw) {
                self.try_take_keyring(account, &e);
            }
        }
        for raw in entries {
            self.apply_one(account, raw)?;
        }
        Ok(())
    }

    /// Collects keys wrapped to us in `e`; true if any wrap opened.
    fn try_take_keyring(&mut self, account: &ReaderKeys, e: &SignedEntry) -> bool {
        let h = &e.header;
        let mut opened = false;
        if h.space != self.id {
            return false;
        }
        for (secrets, me) in &account.keys {
            let kem = secrets.kem();
            let ctx = wrap_context(&h.space, h.seq, &h.prev, &h.author, me);
            for w in &h.wraps {
                let Ok(bytes) = crypto::kem_open(&kem, &w.0, &ctx) else {
                    continue;
                };
                // Version 1: the whole keyring. Version 2: a run of epochs.
                let run = if h.version == 1 {
                    fixed::decode::<Keyring>(&bytes).ok().map(|r| KeyRun { first: 0, keys: r.0.clone() })
                } else {
                    fixed::decode::<KeyRun>(&bytes).ok()
                };
                let Some(run) = run else {
                    continue;
                };
                opened = true;
                for (i, k) in run.keys.iter().enumerate() {
                    let Some(epoch) = run.first.checked_add(i as u64) else {
                        break;
                    };
                    let list = self.candidates.entry(epoch).or_default();
                    // No cap: junk keys can't match a commitment, and a cap would
                    // let a member crowd out the real key.
                    if !list.iter().any(|c| crypto::ct_eq(&c.0, &k.0)) {
                        list.push(k.clone());
                    }
                }
            }
        }
        opened
    }

    /// A received key for `epoch` matching `commit`, if any.
    fn candidate(&self, space: &SpaceId, epoch: u64, commit: &Hash) -> Option<KeyBytes> {
        self.candidates.get(&epoch)?.iter().find(|c| key_commit(space, epoch, &SecretKey::from_bytes(c.0)) == *commit).cloned()
    }

    fn apply_one(&mut self, account: &ReaderKeys, raw: &[u8]) -> Result<(), Error> {
        let e = SignedEntry::decode(raw).map_err(|_| Error::Proof("the server sent a malformed entry"))?;
        let h = &e.header;
        if h.space != self.id || h.seq != self.next_seq || h.prev != self.head || !(OLDEST_ENTRY_VERSION..=ENTRY_VERSION).contains(&h.version) {
            return Err(Error::Proof("the space's history does not chain: entries are missing, reordered or changed"));
        }
        if h.seq == 0 && h.prev != [0; 32] {
            return Err(Error::Proof("bad first entry"));
        }
        let hash = entry_hash(raw);
        let seq = h.seq;
        let author = h.author;
        // From here on the chain is intact, so the entry counts as seen.
        self.next_seq = seq + 1;
        self.head = hash;
        self.entry_hashes.push(hash);
        self.entry_epochs.push(h.epoch);
        if self.access_ended_at.is_some() {
            if self.try_take_keyring(account, &e) && !self.keep_reading {
                self.maybe_rejoined = true;
            }
            return Ok(());
        }
        let checked = if let Some(reason) = self.rejected.get(&seq) {
            Err(Skip::Bad(reason.clone()))
        } else if h.version == 1 {
            if self.saw_v2 { Err(Skip::Bad("an older-format entry after newer ones".into())) } else { self.check_and_apply(account, &e) }
        } else {
            self.check_and_apply_v2(account, &e)
        };
        match checked {
            Ok(()) => {}
            Err(Skip::NoKey) => {
                self.access_ended_at = Some(seq);
            }
            Err(Skip::Bad(reason)) => {
                if seq == 0 {
                    return Err(Error::Policy(format!("the space's first entry is invalid: {reason}")));
                }
                self.problems.push(Problem { seq, author, reason });
                // The proven skip step: the number is used up, nothing else changes.
                if let Some(p) = &self.policy {
                    self.policy = Some(policy::skip(p).map_err(|_| Error::Invalid("space is full"))?);
                }
            }
        }
        Ok(())
    }

    fn check_and_apply(&mut self, account: &ReaderKeys, e: &SignedEntry) -> Result<(), Skip> {
        let h = &e.header;
        // 1. Who wrote it.
        e.verify_signature().map_err(|_| Skip::Bad("signature does not verify".into()))?;
        let author_id = self.ids.id(&h.author);
        // 2. What they may do, from the state before this entry, so nobody
        //    without the right role can affect keys or access.
        let author_role = self.policy.as_ref().map(|p| p.members.iter().find(|m| m.id == author_id).map(|m| m.role));
        // 3. Which key: only the current epoch's (already verified), or, for
        //    an owner's rotation, a received key matching the commitment.
        let key = match (&self.policy, author_role) {
            (None, _) => {
                if h.epoch != 0 {
                    return Err(Skip::Bad("the first entry must use epoch 0".into()));
                }
                self.candidate(&h.space, 0, &h.key_commit).ok_or(Skip::NoKey)?
            }
            // Not a member: only a member's replaced keys may write (a key
            // replacement signed by the new keys), and it starts a new epoch.
            (Some(p), Some(None)) => {
                if p.epoch.checked_add(1) != Some(h.epoch) {
                    return Err(Skip::Bad("the author is not a member".into()));
                }
                let _ = self.try_take_keyring(account, e);
                self.candidate(&h.space, h.epoch, &h.key_commit).ok_or(Skip::Bad("the author is not a member".into()))?
            }
            (Some(p), Some(Some(role))) => {
                if h.epoch == p.epoch {
                    let k = self.verified.get(&h.epoch).ok_or(Skip::NoKey)?.clone();
                    if key_commit(&h.space, h.epoch, &SecretKey::from_bytes(k.0)) != h.key_commit {
                        return Err(Skip::Bad("the entry claims a different key for this epoch".into()));
                    }
                    k
                } else if p.epoch.checked_add(1) == Some(h.epoch) && role == Role::Owner {
                    // Our own wrap in this entry first, then keys received earlier.
                    let _ = self.try_take_keyring(account, e);
                    self.candidate(&h.space, h.epoch, &h.key_commit).ok_or(Skip::NoKey)?
                } else {
                    return Err(Skip::Bad("wrong key epoch".into()));
                }
            }
            (Some(_), None) => unreachable!("author_role is Some when policy is"),
        };
        let skey = SecretKey::from_bytes(key.0);
        let plain = crypto::open(&body_key(&skey, &h.space), &h.body, &body_aad(h)).map_err(|_| Skip::Bad("cannot decrypt".into()))?;
        let op: Op = fixed::decode(&plain).map_err(|_| Skip::Bad("malformed operation".into()))?;
        let action = self.to_action(h, &op)?;
        let step = policy::Step { seq: h.seq, author: author_id, action };
        let next = match &self.policy {
            None => policy::genesis(&step),
            Some(s) => policy::apply(s, &step),
        }
        .map_err(|r| Skip::Bad(format!("not allowed: {r:?}")))?;
        // Content checks happen before anything is committed.
        if let Op::Content(c) = &op {
            self.check_content_mut(c, h)?;
        }
        if let Op::Rename { name } | Op::Create { name, .. } = &op {
            check_name(name).map_err(|e| Skip::Bad(e.to_string()))?;
        }
        // 4. Accepted: only now does the key count as verified.
        self.verified.entry(h.epoch).or_insert(key);
        self.commits.entry(h.epoch).or_insert(h.key_commit);
        self.policy = Some(next);
        self.epoch = self.policy.as_ref().map(|p| p.epoch).unwrap_or(0);
        self.commit(account, h, op);
        Ok(())
    }

    /// Version 2 entries. The rules are applied from what every member can
    /// read: the signature, the header, and the open membership change (or,
    /// for a sealed entry, its kind). A key that didn't reach this device
    /// leaves a gap and a problem naming the author; it never ends access by
    /// itself and never makes this device disagree with others about who is
    /// a member (SEAL-48). Access ends only on an accepted removal of our keys.
    fn check_and_apply_v2(&mut self, account: &ReaderKeys, e: &SignedEntry) -> Result<(), Skip> {
        let h = &e.header;
        let bad = |s: &str| Skip::Bad(s.to_string());
        // 1. Who wrote it.
        e.verify_signature().map_err(|_| bad("signature does not verify"))?;
        let author_id = self.ids.id(&h.author);
        let body: Body = fixed::decode(&h.body).map_err(|_| bad("malformed body"))?;
        // 2. Which epoch: the current one with its recorded commitment, or
        //    the next one (the rules decide who may start it).
        let new_epoch = match self.policy.as_ref().map(|p| p.epoch) {
            None => {
                if h.epoch != 0 {
                    return Err(bad("the first entry must use epoch 0"));
                }
                true
            }
            Some(c) if h.epoch == c => {
                if self.commits.get(&c) != Some(&h.key_commit) {
                    return Err(bad("the entry claims a different key for this epoch"));
                }
                false
            }
            Some(c) if c.checked_add(1) == Some(h.epoch) => true,
            Some(_) => return Err(bad("wrong key epoch")),
        };
        // 3. What it does.
        let mut genesis_key = None;
        let padded = matches!(body, Body::Padded { .. });
        let op = match body {
            Body::Open(plain) => {
                let op: Op = fixed::decode(&plain).map_err(|_| bad("malformed operation"))?;
                if !op.is_open() || self.policy.is_none() {
                    return Err(bad("this change must be encrypted"));
                }
                Some(op)
            }
            Body::Sealed { settings, ct } | Body::Padded { settings, ct } => {
                let key = if self.policy.is_none() {
                    let _ = self.try_take_keyring(account, e);
                    // The first entry: without its key there is nothing to read.
                    let k = self.candidate(&h.space, 0, &h.key_commit).ok_or(Skip::NoKey)?;
                    genesis_key = Some(k.clone());
                    Some(k)
                } else {
                    if new_epoch {
                        return Err(bad("only membership changes may start an epoch"));
                    }
                    self.verified.get(&h.epoch).cloned()
                };
                match key {
                    // A gap: the rules still apply to the kind of change.
                    None => {
                        if !h.wraps.is_empty() {
                            return Err(bad("unexpected keys"));
                        }
                        let action = if settings { policy::Action::Settings { epoch: h.epoch } } else { policy::Action::Content { epoch: h.epoch } };
                        let step = policy::Step { seq: h.seq, author: author_id, action };
                        let p = self.policy.as_ref().ok_or_else(|| bad("no space"))?;
                        let next = policy::apply(p, &step).map_err(|r| Skip::Bad(format!("not allowed: {r:?}")))?;
                        self.policy = Some(next);
                        self.saw_v2 = true;
                        return Ok(());
                    }
                    Some(k) => {
                        let skey = SecretKey::from_bytes(k.0);
                        let mut plain = crypto::open(&body_key(&skey, &h.space), &ct, &body_aad(h)).map_err(|_| bad("cannot decrypt"))?;
                        if padded {
                            plain = crate::content::unpad(plain).map_err(|_| bad("malformed padding"))?;
                        }
                        let op: Op = fixed::decode(&plain).map_err(|_| bad("malformed operation"))?;
                        if op.is_open() || matches!(op, Op::Rename { .. }) != settings {
                            return Err(bad("the entry's kind does not match its contents"));
                        }
                        Some(op)
                    }
                }
            }
        };
        let op = op.ok_or_else(|| bad("no operation"))?;
        let action = self.to_action(h, &op)?;
        let step = policy::Step { seq: h.seq, author: author_id, action };
        let next = match &self.policy {
            None => policy::genesis(&step),
            Some(s) => policy::apply(s, &step),
        }
        .map_err(|r| Skip::Bad(format!("not allowed: {r:?}")))?;
        if let Op::Content(c) = &op {
            self.check_content_mut(c, h)?;
        }
        if let Op::Rename { name } | Op::Create { name, .. } = &op {
            check_name(name).map_err(|e| Skip::Bad(e.to_string()))?;
        }
        // 4. Accepted. Keys for a new epoch: our own wrap, or one received
        //    earlier (a full keyring), matching the signed commitment.
        let key = if new_epoch {
            if genesis_key.is_none() {
                let _ = self.try_take_keyring(account, e);
            }
            genesis_key.or_else(|| self.candidate(&h.space, h.epoch, &h.key_commit))
        } else {
            None
        };
        self.policy = Some(next);
        self.epoch = self.policy.as_ref().map(|p| p.epoch).unwrap_or(0);
        self.saw_v2 = true;
        if new_epoch {
            self.commits.insert(h.epoch, h.key_commit);
            if let Some(k) = key {
                self.verified.insert(h.epoch, k);
            }
        }
        let (seq, author) = (h.seq, h.author);
        // An entry that adds our keys must bring the current key (SEAL-49).
        let adds_us = match &op {
            Op::AddMember { member, .. } => account.is_mine(&member.identity.sign_pk),
            Op::ReplaceMember { new, .. } => account.is_mine(&new.identity.sign_pk),
            _ => false,
        };
        self.commit(account, h, op);
        let member = self.members.iter().any(|(p, _)| account.is_mine(&p.sign_pk));
        if (new_epoch || adds_us) && member && !self.has_key(self.epoch) && self.access_ended_at.is_none() {
            self.problems.push(Problem {
                seq,
                author,
                reason: "this key change didn't give this device a working key, so newer files can't be opened until an owner changes the keys again".into(),
            });
        }
        Ok(())
    }

    /// Maps an op to what the rules check, and checks the header agrees.
    fn to_action(&mut self, h: &EntryHeader, op: &Op) -> Result<policy::Action, Skip> {
        let bad = |s: &str| Skip::Bad(s.to_string());
        let cur = self.epoch;
        match op {
            Op::Create { owner, .. } => {
                owner.verify().map_err(|_| bad("owner identity does not verify"))?;
                if owner.identity.sign_pk != h.author || h.epoch != 0 || h.wraps.len() != 1 {
                    return Err(bad("bad first entry"));
                }
                Ok(policy::Action::Create)
            }
            Op::AddMember { member, role, .. } => {
                // A personal space is only ever its owner's (REV-01).
                if self.personal {
                    return Err(bad("a personal space can't be shared"));
                }
                member.verify().map_err(|_| bad("member identity does not verify"))?;
                if h.epoch != cur || h.wraps.len() != 1 {
                    return Err(bad("adding a member must wrap the current keys to them alone"));
                }
                let id = self.ids.id(&member.identity.sign_pk);
                Ok(policy::Action::AddMember { member: id, role: *role, recipients: vec![id] })
            }
            Op::SetRole { member, role } => {
                if h.epoch != cur || !h.wraps.is_empty() {
                    return Err(bad("unexpected keys in a role change"));
                }
                Ok(policy::Action::SetRole { member: self.ids.id(member), role: *role })
            }
            Op::RemoveMember { member, recipients } => {
                self.check_wraps(h, recipients)?;
                let ids = recipients.iter().map(|r| self.ids.id(&r.0)).collect();
                Ok(policy::Action::RemoveMember { member: self.ids.id(member), new_epoch: h.epoch, recipients: ids })
            }
            Op::Rekey { recipients } => {
                self.check_wraps(h, recipients)?;
                let ids = recipients.iter().map(|r| self.ids.id(&r.0)).collect();
                Ok(policy::Action::Rekey { new_epoch: h.epoch, recipients: ids })
            }
            Op::ReplaceMember { old, between, new, recipients, .. } => {
                let Some(prev) = self.identities.get(old) else {
                    return Err(bad("no such member"));
                };
                // The device also checks the log shows the new version
                // (client::Session::check_members).
                if between.len() > MAX_CHAIN {
                    return Err(bad("too many versions in between"));
                }
                // Every step from the member's version to the new one must
                // follow the identity rules (signed by the previous account
                // key or recovery key). The policy refuses the step without
                // this fact, and decides who may author it (SEAL-43).
                let mut at = prev;
                let mut successor = true;
                for next in between.iter().chain(core::iter::once(new)) {
                    successor &= crate::identity::check_successor(at, next).is_ok();
                    at = next;
                }
                let recovered = crate::identity::chain_recovered(&prev.identity, between.iter().chain(core::iter::once(new)));
                if new.identity.sign_pk == prev.identity.sign_pk {
                    return Err(bad("the member's keys did not change"));
                }
                self.check_wraps(h, recipients)?;
                let ids = recipients.iter().map(|r| self.ids.id(&r.0)).collect();
                Ok(policy::Action::ReplaceMember {
                    old: self.ids.id(old),
                    new: self.ids.id(&new.identity.sign_pk),
                    new_epoch: h.epoch,
                    recipients: ids,
                    successor,
                    recovered,
                })
            }
            Op::Rename { .. } => {
                if !h.wraps.is_empty() {
                    return Err(bad("unexpected keys"));
                }
                Ok(policy::Action::Settings { epoch: h.epoch })
            }
            Op::Content(_) => {
                if !h.wraps.is_empty() {
                    return Err(bad("unexpected keys"));
                }
                Ok(policy::Action::Content { epoch: h.epoch })
            }
        }
    }

    fn check_wraps(&self, h: &EntryHeader, recipients: &[Recipient]) -> Result<(), Skip> {
        if h.wraps.len() != recipients.len() {
            return Err(Skip::Bad("one key wrap per recipient is required".into()));
        }
        Ok(())
    }

    fn check_content(&self, c: &ContentOp, h: &EntryHeader) -> Result<(), Skip> {
        let bad = |s: &str| Err(Skip::Bad(s.to_string()));
        let parent_ok = |p: &Option<Parent>| -> bool {
            match p {
                None => true,
                Some(Parent(pid)) => {
                    matches!(self.nodes.get(pid), Some(n) if n.kind == NodeKind::Folder && !self.is_hidden(pid))
                }
            }
        };
        let name_free = |parent: Option<NodeId>, name: &str, except: Option<NodeId>| -> bool {
            !self.children(parent).any(|n| Some(n.id) != except && !n.trashed && n.name.to_lowercase() == name.to_lowercase())
        };
        match c {
            ContentOp::NewFolder { id, parent, name } => {
                if self.nodes.contains_key(id) {
                    return bad("node id already used");
                }
                if check_name(name).is_err() || !parent_ok(parent) || !name_free(parent.map(|p| p.0), name, None) {
                    return bad("bad folder name or place");
                }
            }
            ContentOp::PutFile { id, parent, name, version } => {
                check_version(version).map_err(|e| Skip::Bad(e.to_string()))?;
                match self.nodes.get(id) {
                    Some(n) => {
                        if !matches!(n.kind, NodeKind::File(_)) || n.trashed || n.parent != parent.map(|p| p.0) || &n.name != name {
                            return bad("a new version must keep the file's place and name");
                        }
                    }
                    None => {
                        if check_name(name).is_err() || !parent_ok(parent) || !name_free(parent.map(|p| p.0), name, None) {
                            return bad("bad file name or place");
                        }
                    }
                }
            }
            ContentOp::Rename { id, name } => {
                let Some(n) = self.nodes.get(id) else {
                    return bad("no such item");
                };
                if n.trashed || check_name(name).is_err() || !name_free(n.parent, name, Some(*id)) {
                    return bad("bad name");
                }
            }
            ContentOp::Move { id, parent } => {
                let Some(n) = self.nodes.get(id) else {
                    return bad("no such item");
                };
                if n.trashed || !parent_ok(parent) || !name_free(parent.map(|p| p.0), &n.name, Some(*id)) {
                    return bad("cannot move there");
                }
                // No folder may move into itself or below itself.
                let mut cur = parent.map(|p| p.0);
                while let Some(c) = cur {
                    if &c == id {
                        return bad("cannot move a folder into itself");
                    }
                    cur = self.nodes.get(&c).and_then(|n| n.parent);
                }
            }
            ContentOp::Trash { id } => {
                if !matches!(self.nodes.get(id), Some(n) if !n.trashed) {
                    return bad("nothing to trash");
                }
            }
            ContentOp::Restore { id } => {
                let Some(n) = self.nodes.get(id) else {
                    return bad("no such item");
                };
                // Out of a folder that is itself in the trash, it comes back
                // at the top: the name must be free where it lands (REV-12).
                let lands = if n.parent.is_some_and(|p| self.is_hidden(&p)) { None } else { n.parent };
                if !n.trashed || !name_free(lands, &n.name, Some(*id)) {
                    return bad("cannot restore");
                }
            }
            ContentOp::Purge { id } => {
                if !matches!(self.nodes.get(id), Some(n) if n.trashed) {
                    return bad("only items in the trash can be deleted for good");
                }
            }
            ContentOp::Link { id, parent, name, space, .. } => {
                if !self.personal {
                    return bad("links belong in personal spaces only");
                }
                if space == &self.id {
                    return bad("a link must name another space");
                }
                if self.nodes.contains_key(id) {
                    return bad("node id already used");
                }
                if check_name(name).is_err() || !parent_ok(parent) || !name_free(parent.map(|p| p.0), name, None) {
                    return bad("bad link name or place");
                }
            }
            // Checked with the tree changing as it goes: check_content_mut.
            ContentOp::Batch(_) => return bad("batch checked elsewhere"),
        }
        let _ = h;
        Ok(())
    }

    /// Like check_content, and a batch is checked change by change on the
    /// tree itself, each seeing the ones before, then put back as it was:
    /// only the nodes it touches are saved (not a copy of the whole tree).
    fn check_content_mut(&mut self, c: &ContentOp, h: &EntryHeader) -> Result<(), Skip> {
        let ContentOp::Batch(ops) = c else { return self.check_content(c, h) };
        if ops.is_empty() || ops.len() > MAX_BATCH {
            return Err(Skip::Bad("a batch holds 1 to 4096 changes".into()));
        }
        let mut undo: Vec<(NodeId, Option<Node>)> = Vec::new();
        let mut result = Ok(());
        for op in ops {
            if matches!(op, ContentOp::Batch(_)) {
                result = Err(Skip::Bad("batches don't nest".into()));
                break;
            }
            if let Err(e) = self.check_content(op, h) {
                result = Err(e);
                break;
            }
            let touched: Vec<NodeId> = match op {
                ContentOp::Purge { id } => {
                    let mut doomed = vec![*id];
                    let mut i = 0;
                    while i < doomed.len() {
                        let d = doomed[i];
                        doomed.extend(self.nodes.values().filter(|n| n.parent == Some(d)).map(|n| n.id));
                        i += 1;
                    }
                    doomed
                }
                ContentOp::NewFolder { id, .. }
                | ContentOp::PutFile { id, .. }
                | ContentOp::Rename { id, .. }
                | ContentOp::Move { id, .. }
                | ContentOp::Trash { id }
                | ContentOp::Restore { id }
                | ContentOp::Link { id, .. } => vec![*id],
                ContentOp::Batch(_) => vec![],
            };
            for t in touched {
                undo.push((t, self.nodes.get(&t).cloned()));
            }
            self.commit_content(op.clone(), h.seq, h.author);
        }
        for (id, old) in undo.into_iter().rev() {
            match old {
                Some(n) => {
                    self.nodes.insert(id, n);
                }
                None => {
                    self.nodes.remove(&id);
                }
            }
        }
        result
    }

    fn commit(&mut self, account: &ReaderKeys, h: &EntryHeader, op: Op) {
        let (seq, author) = (h.seq, h.author);
        match op {
            Op::Create { name, owner, personal } => {
                self.name = name;
                self.personal = personal;
                self.creator = Some(h.author);
                self.identities.insert(owner.identity.sign_pk, owner.clone());
                self.record_seq.insert(owner.identity.sign_pk, seq);
                self.members = vec![(owner.identity, Role::Owner)];
            }
            Op::AddMember { member, role, log_index } => {
                if self.removed_at.is_some() && account.is_mine(&member.identity.sign_pk) {
                    self.removed_at = None;
                    self.readded = true;
                }
                self.log_indices.insert(member.identity.sign_pk, log_index);
                self.record_seq.insert(member.identity.sign_pk, seq);
                self.claims.push((seq, member.clone(), log_index));
                self.identities.insert(member.identity.sign_pk, member.clone());
                self.members.push((member.identity, role));
            }
            Op::SetRole { member, role } => {
                for (p, r) in &mut self.members {
                    if p.sign_pk == member {
                        *r = role;
                    }
                }
            }
            Op::RemoveMember { member, .. } => {
                if let Some((p, r)) = self.members.iter().find(|(p, _)| p.sign_pk == member) {
                    self.removed_members.push((p.clone(), *r, seq));
                }
                self.members.retain(|(p, _)| p.sign_pk != member);
                if account.is_mine(&member) {
                    if self.keep_reading {
                        self.removed_at = Some(seq);
                    } else {
                        self.access_ended_at = Some(seq);
                    }
                }
            }
            Op::ReplaceMember { old, new, log_index, between: _, .. } => {
                if self.removed_at.is_some() && account.is_mine(&new.identity.sign_pk) {
                    self.removed_at = None;
                    self.readded = true;
                }
                for (p, _) in &mut self.members {
                    if p.sign_pk == old {
                        *p = new.identity.clone();
                    }
                }
                self.log_indices.insert(new.identity.sign_pk, log_index);
                self.record_seq.insert(new.identity.sign_pk, seq);
                self.claims.push((seq, new.clone(), log_index));
                self.identities.insert(new.identity.sign_pk, new);
            }
            Op::Rekey { .. } => {}
            Op::Rename { name } => self.name = name,
            Op::Content(c) => self.commit_content(c, seq, author),
        }
    }

    fn commit_content(&mut self, c: ContentOp, seq: u64, by: [u8; 32]) {
        let mk = |id, parent: Option<Parent>, name, kind| Node {
            id,
            parent: parent.map(|p| p.0),
            name,
            kind,
            trashed: false,
            created_by: by,
            created_seq: seq,
            changed_by: by,
            changed_seq: seq,
        };
        match c {
            ContentOp::NewFolder { id, parent, name } => {
                self.nodes.insert(id, mk(id, parent, name, NodeKind::Folder));
            }
            ContentOp::PutFile { id, parent, name, version } => {
                let v = VersionInfo { version, author: by, seq };
                if let Some(n) = self.nodes.get_mut(&id) {
                    if let NodeKind::File(vs) = &mut n.kind {
                        vs.push(v);
                    }
                    n.changed_by = by;
                    n.changed_seq = seq;
                } else {
                    self.nodes.insert(id, mk(id, parent, name, NodeKind::File(vec![v])));
                }
            }
            ContentOp::Rename { id, name } => self.touch(&id, seq, by, |n| n.name = name),
            ContentOp::Move { id, parent } => self.touch(&id, seq, by, |n| n.parent = parent.map(|p| p.0)),
            ContentOp::Trash { id } => self.touch(&id, seq, by, |n| n.trashed = true),
            ContentOp::Restore { id } => {
                let parent_hidden = self.nodes.get(&id).and_then(|n| n.parent).map(|p| self.is_hidden(&p)).unwrap_or(false);
                self.touch(&id, seq, by, |n| {
                    n.trashed = false;
                    if parent_hidden {
                        n.parent = None;
                    }
                });
            }
            ContentOp::Purge { id } => {
                let mut doomed = vec![id];
                let mut i = 0;
                while i < doomed.len() {
                    let d = doomed[i];
                    doomed.extend(self.nodes.values().filter(|n| n.parent == Some(d)).map(|n| n.id));
                    i += 1;
                }
                for d in doomed {
                    self.nodes.remove(&d);
                }
            }
            ContentOp::Link { id, parent, name, space, node } => {
                self.nodes.insert(id, mk(id, parent, name, NodeKind::Link { space, node }));
            }
            ContentOp::Batch(ops) => {
                for op in ops {
                    self.commit_content(op, seq, by);
                }
            }
        }
    }

    fn touch(&mut self, id: &NodeId, seq: u64, by: [u8; 32], f: impl FnOnce(&mut Node)) {
        if let Some(n) = self.nodes.get_mut(id) {
            f(n);
            n.changed_by = by;
            n.changed_seq = seq;
        }
    }

    /// Blob ids no longer referenced by any node (after a purge), so an
    /// owner can delete them from the server.
    pub fn live_blobs(&self) -> std::collections::BTreeSet<Hash> {
        let mut s = std::collections::BTreeSet::new();
        for n in self.nodes.values() {
            if let NodeKind::File(vs) = &n.kind {
                for v in vs {
                    for c in &v.version.chunks {
                        s.insert(c.blob);
                    }
                }
            }
        }
        s
    }
}

enum Skip {
    NoKey,
    Bad(String),
}

/// Changes that make a copy of `node` (and, for a folder, everything in it)
/// under `parent` with `name`, in another space or this one: new ids, every
/// version of every file, the same file keys and chunks (nothing is
/// encrypted again). Items in the trash are left out unless
/// `with_trashed`. Fails if the subtree holds a link: something already
/// shared can't go inside something else shared.
pub fn copy_plan(v: &SpaceView, node: NodeId, parent: Option<NodeId>, name: &str, with_trashed: bool) -> Result<CopyPlan, Error> {
    let top = v.nodes.get(&node).ok_or(Error::Malformed("no such item"))?;
    let mut plan = CopyPlan { ops: Vec::new(), top: crypto::random(), blobs: std::collections::BTreeSet::new() };
    // (old id, new id, new parent, name)
    let mut queue = std::collections::VecDeque::from([(top.id, plan.top, parent, name.to_string())]);
    while let Some((old, new, under, name)) = queue.pop_front() {
        let Some(n) = v.nodes.get(&old) else { continue };
        let under = under.map(Parent);
        match &n.kind {
            NodeKind::Link { .. } => return Err(Error::Policy("this holds something that is already shared".into())),
            NodeKind::Folder => {
                plan.ops.push(ContentOp::NewFolder { id: new, parent: under, name });
                let mut kids: Vec<&Node> = v.children(Some(old)).filter(|c| with_trashed || !c.trashed).collect();
                // Trashed ones first: a live item may since have taken the
                // name, and a trashed one doesn't hold it once trashed.
                kids.sort_by_key(|c| (!c.trashed, c.created_seq));
                for c in kids {
                    queue.push_back((c.id, crypto::random(), Some(new), c.name.clone()));
                }
            }
            NodeKind::File(vs) => {
                for x in vs {
                    plan.blobs.extend(x.version.chunks.iter().map(|c| c.blob));
                    plan.ops.push(ContentOp::PutFile { id: new, parent: under, name: name.clone(), version: x.version.clone() });
                }
            }
        }
        if n.trashed && old != top.id {
            plan.ops.push(ContentOp::Trash { id: new });
        }
    }
    Ok(plan)
}

pub struct CopyPlan {
    pub ops: Vec<ContentOp>,
    /// The copy's id.
    pub top: NodeId,
    /// Every chunk the copy refers to.
    pub blobs: std::collections::BTreeSet<Hash>,
}

/// Splits changes into batches small enough for one entry each (a single
/// change is sent as itself), keeping their order.
pub fn into_batches(ops: Vec<ContentOp>) -> Vec<ContentOp> {
    const TARGET: usize = 1 << 20;
    let mut out = Vec::new();
    let mut cur: Vec<ContentOp> = Vec::new();
    let mut size = 0;
    for op in ops {
        let n = fixed::encode(&op).len();
        if !cur.is_empty() && (size + n > TARGET || cur.len() >= MAX_BATCH) {
            out.push(std::mem::take(&mut cur));
            size = 0;
        }
        size += n;
        cur.push(op);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out.into_iter().map(|mut b| if b.len() == 1 { b.pop().unwrap() } else { ContentOp::Batch(b) }).collect()
}

/// A name like `name` that no live item under `parent` uses (case
/// ignored): "name", then "name (2)", "name (3)", … before the extension.
pub fn free_name(v: &SpaceView, parent: Option<NodeId>, name: &str, taken: &std::collections::BTreeSet<String>) -> String {
    let used = |s: &str| {
        let l = s.to_lowercase();
        taken.contains(&l) || v.children(parent).any(|n| !n.trashed && n.name.to_lowercase() == l)
    };
    if !used(name) {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (2..).map(|k| format!("{stem} ({k}){ext}")).find(|c| !used(c) && check_name(c).is_ok()).unwrap_or_else(|| name.to_string())
}

pub fn check_version(v: &FileVersion) -> Result<(), Error> {
    let total: u64 = v.chunks.iter().map(|c| u64::from(c.size)).sum();
    if total != v.size {
        return Err(Error::Invalid("chunk sizes do not add up to the file size"));
    }
    // Data first, in full chunks but the last one holding data; then only
    // padding (size 0), no more of it than the padded size calls for.
    // Files from before whole-file padding have no padding chunks.
    let full = crate::content::CHUNK_SIZE as u32;
    let data = v.chunks.iter().take_while(|c| c.size > 0).count();
    if v.chunks[data..].iter().any(|c| c.size != 0)
        || v.chunks[..data].iter().any(|c| c.size > full)
        || v.chunks[..data.saturating_sub(1)].iter().any(|c| c.size != full)
    {
        return Err(Error::Invalid("bad chunk size"));
    }
    if v.chunks.len() > crate::content::padded_chunk_count(v.size)? as usize {
        return Err(Error::Invalid("too many chunks for the file size"));
    }
    if v.mime.len() > 255 || !v.mime.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::Invalid("bad media type"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
