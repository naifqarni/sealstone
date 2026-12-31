//! The verifiable map: for every username its one identity, and for every
//! space its latest head. It is a pure function of the transparency log, so
//! anyone holding the log's leaves can recompute it (see [`Auditor`]).
//!
//! The log's last leaf at every published checkpoint is a
//! [`LogLeaf::MapRoot`] committing to the map of all leaves before it.
//! A device verifies that leaf's inclusion at `size - 1`, then checks map
//! proofs against its root. This is what stops a server from hiding a
//! space's newest entries (for example a removal) or serving a second
//! identity for a username: the log alone can prove presence, not absence.
//!
//! The tree is a sparse Merkle tree over 256-bit keys with single-leaf
//! subtrees collapsed (as in Diem's Jellyfish Merkle tree), so proofs have
//! about log2(n) hashes.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::api::LogLeaf;
use crate::crypto::{self, Hash};
use crate::fixed;
use crate::identity::IdentityRecord;
use crate::space::SpaceId;

pub const EMPTY: Hash = [0; 32];

pub fn user_key(username: &str) -> Hash {
    crypto::sha256_parts("sealstone/v1/map-key/user", &[username.as_bytes()])
}

pub fn space_key(space: &SpaceId) -> Hash {
    crypto::sha256_parts("sealstone/v1/map-key/space", &[space])
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub enum MapValue {
    /// The username's newest identity version (its hash and number) and
    /// where it is in the log.
    User {
        #[serde(with = "fixed")]
        record_hash: Hash,
        log_index: u64,
        version: u64,
    },
    /// A space's newest entry.
    Space {
        next_seq: u64,
        #[serde(with = "fixed")]
        head: Hash,
        /// Key epoch of the newest entry's header.
        last_epoch: u64,
    },
}

impl MapValue {
    pub fn hash(&self) -> Hash {
        crypto::sha256_parts("sealstone/v1/map-value", &[&fixed::encode(self)])
    }
}

fn leaf_node(key: &Hash, value_hash: &Hash) -> Hash {
    crypto::sha256_parts("sealstone/v1/map-leaf", &[key, value_hash])
}

fn inner_node(l: &Hash, r: &Hash) -> Hash {
    crypto::sha256_parts("sealstone/v1/map-node", &[l, r])
}

fn bit(k: &Hash, depth: usize) -> bool {
    (k[depth / 8] >> (7 - depth % 8)) & 1 == 1
}

/// The end of a proof's path: an empty slot, or the one leaf there.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub enum Terminal {
    Empty,
    Leaf {
        #[serde(with = "fixed")]
        key: Hash,
        value: MapValue,
    },
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct MapProof {
    /// Sibling hashes from the root down.
    pub siblings: Vec<crate::api::HashBytes>,
    pub terminal: Terminal,
}

/// Verifies `proof` for `key` against `root`. Returns the value if the key
/// is present, None if the proof shows it absent.
pub fn verify(root: &Hash, key: &Hash, proof: &MapProof) -> Result<Option<MapValue>, Error> {
    if proof.siblings.len() > 256 {
        return Err(Error::Proof("map proof too long"));
    }
    let d = proof.siblings.len();
    let (mut h, found) = match &proof.terminal {
        Terminal::Empty => (EMPTY, None),
        Terminal::Leaf { key: k2, value } => {
            // The leaf must really sit on our key's path.
            for i in 0..d {
                if bit(k2, i) != bit(key, i) {
                    return Err(Error::Proof("map proof leaf is off the key's path"));
                }
            }
            (leaf_node(k2, &value.hash()), if k2 == key { Some(value.clone()) } else { None })
        }
    };
    for i in (0..d).rev() {
        let s = &proof.siblings[i].0;
        h = if bit(key, i) { inner_node(s, &h) } else { inner_node(&h, s) };
    }
    if !crypto::ct_eq(&h, root) {
        return Err(Error::Proof("map proof does not match the root"));
    }
    Ok(found)
}

/// One node of the persistent tree. Subtrees are shared between versions,
/// so a clone is O(1) and an update copies only one path.
#[derive(Debug)]
enum Node {
    Empty,
    /// `record`: the full identity record behind a User value, kept so the
    /// next version can be checked against it (not part of any hash).
    Leaf {
        key: Hash,
        value: MapValue,
        hash: Hash,
        record: Option<Arc<IdentityRecord>>,
    },
    Inner {
        left: Arc<Node>,
        right: Arc<Node>,
        hash: Hash,
    },
}

impl Node {
    fn hash(&self) -> Hash {
        match self {
            Node::Empty => EMPTY,
            Node::Leaf { hash, .. } | Node::Inner { hash, .. } => *hash,
        }
    }

    fn leaf(key: Hash, value: MapValue, record: Option<Arc<IdentityRecord>>) -> Arc<Node> {
        let hash = leaf_node(&key, &value.hash());
        Arc::new(Node::Leaf { key, value, hash, record })
    }

    fn inner(left: Arc<Node>, right: Arc<Node>) -> Arc<Node> {
        let hash = inner_node(&left.hash(), &right.hash());
        Arc::new(Node::Inner { left, right, hash })
    }
}

/// Inserts or replaces `key` under `node` at `depth`; returns the new node.
fn insert(node: &Arc<Node>, depth: usize, key: Hash, value: MapValue, record: Option<Arc<IdentityRecord>>) -> Arc<Node> {
    match &**node {
        Node::Empty => Node::leaf(key, value, record),
        Node::Leaf { key: k2, .. } if *k2 == key => Node::leaf(key, value, record),
        Node::Leaf { key: k2, .. } => {
            // Split: both leaves go down until their bits differ.
            let (k2, old) = (*k2, node.clone());
            split(depth, old, k2, Node::leaf(key, value, record), key)
        }
        Node::Inner { left, right, .. } => {
            if bit(&key, depth) {
                Node::inner(left.clone(), insert(right, depth + 1, key, value, record))
            } else {
                Node::inner(insert(left, depth + 1, key, value, record), right.clone())
            }
        }
    }
}

fn split(depth: usize, a: Arc<Node>, ka: Hash, b: Arc<Node>, kb: Hash) -> Arc<Node> {
    let empty = Arc::new(Node::Empty);
    match (bit(&ka, depth), bit(&kb, depth)) {
        (false, true) => Node::inner(a, b),
        (true, false) => Node::inner(b, a),
        (false, false) => Node::inner(split(depth + 1, a, ka, b, kb), empty),
        (true, true) => Node::inner(empty, split(depth + 1, a, ka, b, kb)),
    }
}

/// The map itself (server and auditors). Persistent: `clone` is O(1), and
/// `root`, `get`, `prove` and `apply` take O(log n) hashes.
#[derive(Clone, Debug)]
pub struct Map {
    root: Arc<Node>,
    len: usize,
}

impl Default for Map {
    fn default() -> Self {
        Map { root: Arc::new(Node::Empty), len: 0 }
    }
}

/// Why a log is not a valid Sealstone log. Any of these means the server
/// misbehaved; an auditing witness refuses to cosign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Misbehavior {
    DuplicateUsername {
        index: u64,
    },
    /// An identity version that doesn't follow the one before it.
    BadIdentityChange {
        index: u64,
    },
    SpaceForkOrGap {
        index: u64,
    },
    WrongMapRoot {
        index: u64,
    },
    BadLeaf {
        index: u64,
    },
}

impl Map {
    pub fn get(&self, key: &Hash) -> Option<&MapValue> {
        self.find(key).map(|(v, _)| v)
    }

    /// The newest identity record for `username`.
    pub fn identity(&self, username: &str) -> Option<&IdentityRecord> {
        self.find(&user_key(username)).and_then(|(_, r)| r.as_deref())
    }

    fn find(&self, key: &Hash) -> Option<(&MapValue, &Option<Arc<IdentityRecord>>)> {
        let mut n = &self.root;
        let mut depth = 0;
        loop {
            match &**n {
                Node::Empty => return None,
                Node::Leaf { key: k, value, record, .. } => return (k == key).then_some((value, record)),
                Node::Inner { left, right, .. } => {
                    n = if bit(key, depth) { right } else { left };
                    depth += 1;
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn set(&mut self, key: Hash, value: MapValue, record: Option<Arc<IdentityRecord>>) {
        if self.get(&key).is_none() {
            self.len += 1;
        }
        self.root = insert(&self.root, 0, key, value, record);
    }

    /// Applies one log leaf at `index`. MapRoot leaves are checked against
    /// the map so far. On error the map is unchanged.
    pub fn apply(&mut self, index: u64, leaf: &LogLeaf) -> Result<(), Misbehavior> {
        match leaf {
            LogLeaf::Identity(rec) => {
                if rec.verify().is_err() {
                    return Err(Misbehavior::BadLeaf { index });
                }
                let k = user_key(&rec.identity.username);
                match self.find(&k) {
                    // A new account starts at version 0.
                    None if rec.identity.version == 0 => {}
                    None => return Err(Misbehavior::BadIdentityChange { index }),
                    Some((_, Some(prev))) => {
                        if rec.identity.version == 0 {
                            return Err(Misbehavior::DuplicateUsername { index });
                        }
                        if crate::identity::check_successor(prev, rec).is_err() {
                            return Err(Misbehavior::BadIdentityChange { index });
                        }
                    }
                    Some((_, None)) => return Err(Misbehavior::BadLeaf { index }),
                }
                self.set(k, MapValue::User { record_hash: rec.hash(), log_index: index, version: rec.identity.version }, Some(Arc::new(rec.clone())));
            }
            LogLeaf::Entry { space, seq, entry_hash, epoch } => {
                let k = space_key(space);
                let next = match self.get(&k) {
                    Some(MapValue::Space { next_seq, .. }) => *next_seq,
                    None => 0,
                    Some(_) => return Err(Misbehavior::BadLeaf { index }),
                };
                if *seq != next {
                    return Err(Misbehavior::SpaceForkOrGap { index });
                }
                self.set(k, MapValue::Space { next_seq: next + 1, head: *entry_hash, last_epoch: *epoch }, None);
            }
            LogLeaf::MapRoot { root, covers } => {
                if *covers != index || *root != self.root() {
                    return Err(Misbehavior::WrongMapRoot { index });
                }
            }
        }
        Ok(())
    }

    /// Checks a leaf without changing the map.
    pub fn check(&self, index: u64, leaf: &LogLeaf) -> Result<(), Misbehavior> {
        self.applied(index, leaf).map(|_| ())
    }

    /// The map after `leaf`, leaving `self` as it is (commit it once the
    /// database write has gone through).
    pub fn applied(&self, index: u64, leaf: &LogLeaf) -> Result<Map, Misbehavior> {
        let mut m = self.clone();
        m.apply(index, leaf)?;
        Ok(m)
    }

    /// The root over all keys.
    pub fn root(&self) -> Hash {
        self.root.hash()
    }

    pub fn prove(&self, key: &Hash) -> MapProof {
        let mut siblings = Vec::new();
        let mut n = &self.root;
        let mut depth = 0;
        loop {
            match &**n {
                Node::Empty => return MapProof { siblings, terminal: Terminal::Empty },
                Node::Leaf { key: k, value, .. } => return MapProof { siblings, terminal: Terminal::Leaf { key: *k, value: value.clone() } },
                Node::Inner { left, right, .. } => {
                    if bit(key, depth) {
                        siblings.push(crate::api::HashBytes(left.hash()));
                        n = right;
                    } else {
                        siblings.push(crate::api::HashBytes(right.hash()));
                        n = left;
                    }
                    depth += 1;
                }
            }
        }
    }
}

/// Root of a sorted run of keys (the plain definition; tests check the
/// persistent tree against it).
#[cfg(test)]
fn subtree(items: &[(&Hash, Hash)], depth: usize) -> Hash {
    match items.len() {
        0 => EMPTY,
        1 => leaf_node(items[0].0, &items[0].1),
        _ => {
            let split = items.partition_point(|(k, _)| !bit(k, depth));
            inner_node(&subtree(&items[..split], depth + 1), &subtree(&items[split..], depth + 1))
        }
    }
}

/// Replays a whole log and checks every rule, including every MapRoot.
/// Run by auditing witnesses; anyone may run it.
#[derive(Default)]
pub struct Auditor {
    pub map: Map,
    pub leaves: Vec<Hash>,
}

impl Auditor {
    /// Adds the next leaf (its encoded bytes, as stored in the log).
    pub fn push(&mut self, leaf_bytes: &[u8]) -> Result<(), Misbehavior> {
        let index = self.leaves.len() as u64;
        let leaf: LogLeaf = fixed::decode(leaf_bytes).map_err(|_| Misbehavior::BadLeaf { index })?;
        self.map.apply(index, &leaf)?;
        self.leaves.push(crate::merkle::leaf_hash(leaf_bytes));
        Ok(())
    }

    /// True if a checkpoint of this size is allowed: it ends on a MapRoot.
    pub fn may_checkpoint(&self, size: u64, last_leaf: &LogLeaf) -> bool {
        size > 0 && size == self.leaves.len() as u64 && matches!(last_leaf, LogLeaf::MapRoot { covers, .. } if *covers == size - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sk(i: u8) -> SpaceId {
        [i; 32]
    }

    #[test]
    fn proofs_for_present_and_absent_keys() {
        let mut m = Map::default();
        assert_eq!(m.root(), EMPTY);
        for i in 0..50u8 {
            m.apply(i as u64, &LogLeaf::Entry { space: sk(i), seq: 0, entry_hash: [i; 32], epoch: 0 }).unwrap();
        }
        let root = m.root();
        for i in 0..60u8 {
            let k = space_key(&sk(i));
            let p = m.prove(&k);
            let got = verify(&root, &k, &p).unwrap();
            if i < 50 {
                assert_eq!(got, Some(MapValue::Space { next_seq: 1, head: [i; 32], last_epoch: 0 }));
            } else {
                assert_eq!(got, None);
            }
            // A proof for one key does not work for another.
            let other = space_key(&sk(i.wrapping_add(1)));
            assert!(verify(&root, &other, &p).map(|v| v.is_none()).unwrap_or(true));
        }
    }

    #[test]
    fn lies_are_caught() {
        let mut m = Map::default();
        for i in 0..20u8 {
            m.apply(i as u64, &LogLeaf::Entry { space: sk(i), seq: 0, entry_hash: [i; 32], epoch: 0 }).unwrap();
        }
        let root = m.root();
        let k = space_key(&sk(3));
        let mut p = m.prove(&k);
        // Claiming an older head.
        if let Terminal::Leaf { value, .. } = &mut p.terminal {
            *value = MapValue::Space { next_seq: 0, head: [9; 32], last_epoch: 0 };
        }
        assert!(verify(&root, &k, &p).is_err());
        // Claiming the key is absent.
        let mut p2 = m.prove(&k);
        p2.terminal = Terminal::Empty;
        assert!(verify(&root, &k, &p2).is_err());
        // Forks and gaps are misbehavior.
        assert_eq!(m.apply(20, &LogLeaf::Entry { space: sk(3), seq: 0, entry_hash: [1; 32], epoch: 0 }), Err(Misbehavior::SpaceForkOrGap { index: 20 }));
        assert_eq!(m.apply(20, &LogLeaf::Entry { space: sk(3), seq: 2, entry_hash: [1; 32], epoch: 0 }), Err(Misbehavior::SpaceForkOrGap { index: 20 }));
        // A wrong MapRoot is misbehavior.
        assert_eq!(m.apply(20, &LogLeaf::MapRoot { root: [1; 32], covers: 20 }), Err(Misbehavior::WrongMapRoot { index: 20 }));
        assert!(m.apply(20, &LogLeaf::MapRoot { root, covers: 20 }).is_ok());
    }

    #[test]
    fn persistent_tree_matches_the_plain_definition() {
        let mut m = Map::default();
        let mut plain: std::collections::BTreeMap<Hash, MapValue> = Default::default();
        for i in 0..300u64 {
            let s = sk((i % 97) as u8);
            let next = match plain.get(&space_key(&s)) {
                Some(MapValue::Space { next_seq, .. }) => *next_seq,
                _ => 0,
            };
            let before = m.clone();
            m.apply(i, &LogLeaf::Entry { space: s, seq: next, entry_hash: [i as u8; 32], epoch: i }).unwrap();
            plain.insert(space_key(&s), MapValue::Space { next_seq: next + 1, head: [i as u8; 32], last_epoch: i });
            let items: Vec<(&Hash, Hash)> = plain.iter().map(|(k, v)| (k, v.hash())).collect();
            assert_eq!(m.root(), subtree(&items, 0));
            assert_eq!(m.len(), plain.len());
            // Old versions are untouched, and check() changes nothing.
            assert_ne!(before.root(), m.root());
            let r = m.root();
            assert!(m.check(i + 1, &LogLeaf::Entry { space: s, seq: 0, entry_hash: [0; 32], epoch: 0 }).is_err() || next == 0);
            assert_eq!(m.root(), r);
        }
        for k in plain.keys() {
            assert_eq!(verify(&m.root(), k, &m.prove(k)).unwrap().as_ref(), plain.get(k));
        }
    }

    #[test]
    fn one_identity_per_username() {
        let (rs, _, rp) = crate::identity::tests::test_recovery();
        let d = crate::identity::tests::test_device(1);
        let (a, sa) = crate::identity::Account::create("sara", 1, &rp, d.clone()).unwrap();
        let (b, _) = crate::identity::Account::create("sara", 2, &rp, d.clone()).unwrap();
        let mut m = Map::default();
        m.apply(0, &LogLeaf::Identity(a.record.clone())).unwrap();
        assert_eq!(m.apply(1, &LogLeaf::Identity(b.record.clone())), Err(Misbehavior::DuplicateUsername { index: 1 }));
        let k = user_key("sara");
        let v = verify(&m.root(), &k, &m.prove(&k)).unwrap().unwrap();
        assert_eq!(v, MapValue::User { record_hash: a.record.hash(), log_index: 0, version: 0 });
        // A proper next version replaces it; a forged one is misbehavior.
        let mut id = a.record.identity.clone();
        id.version = 1;
        id.prev = a.record.hash();
        id.devices.push(crate::identity::tests::test_device(2));
        let v1 =
            crate::identity::sign_version(id.clone(), &sa, |m| crate::identity::Authority::Account(crate::identity::sign_change(&sa.signing(), m))).unwrap();
        let x = crate::crypto::SigningKey::generate();
        let forged = crate::identity::sign_version(id, &sa, |m| crate::identity::Authority::Account(crate::identity::sign_change(&x, m))).unwrap();
        assert_eq!(m.apply(1, &LogLeaf::Identity(forged)), Err(Misbehavior::BadIdentityChange { index: 1 }));
        m.apply(1, &LogLeaf::Identity(v1.clone())).unwrap();
        assert_eq!(m.identity("sara"), Some(&v1));
        assert!(m.apply(2, &LogLeaf::Identity(v1.clone())).is_err());
        // A recovery-signed version that keeps the account keys is refused in
        // replay too, so a server never starts on such a log (SEAL-77).
        let (_, _, rp2) = crate::identity::tests::test_recovery();
        let mut id2 = v1.identity.clone();
        id2.version = 2;
        id2.prev = v1.hash();
        id2.recovery_sign_pk = rp2.sign_pk;
        id2.recovery_kem_pk = rp2.kem_pk.clone();
        let keep = crate::identity::sign_version(id2, &sa, |m| crate::identity::Authority::Recovery(crate::identity::sign_change(&rs, m))).unwrap();
        assert_eq!(m.apply(2, &LogLeaf::Identity(keep)), Err(Misbehavior::BadIdentityChange { index: 2 }));
    }
}
