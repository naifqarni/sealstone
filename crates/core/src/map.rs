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

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::api::LogLeaf;
use crate::crypto::{self, Hash};
use crate::fixed;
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
    /// The username's identity record (its hash) and where it is in the log.
    User {
        #[serde(with = "fixed")]
        record_hash: Hash,
        log_index: u64,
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
            (
                leaf_node(k2, &value.hash()),
                if k2 == key { Some(value.clone()) } else { None },
            )
        }
    };
    for i in (0..d).rev() {
        let s = &proof.siblings[i].0;
        h = if bit(key, i) {
            inner_node(s, &h)
        } else {
            inner_node(&h, s)
        };
    }
    if !crypto::ct_eq(&h, root) {
        return Err(Error::Proof("map proof does not match the root"));
    }
    Ok(found)
}

/// The map itself (server and auditors).
#[derive(Clone, Debug, Default)]
pub struct Map {
    entries: BTreeMap<Hash, MapValue>,
}

/// Why a log is not a valid Sealstone log. Any of these means the server
/// misbehaved; an auditing witness refuses to cosign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Misbehavior {
    DuplicateUsername { index: u64 },
    SpaceForkOrGap { index: u64 },
    WrongMapRoot { index: u64 },
    BadLeaf { index: u64 },
}

impl Map {
    pub fn get(&self, key: &Hash) -> Option<&MapValue> {
        self.entries.get(key)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Applies one log leaf at `index`. MapRoot leaves are checked against
    /// the map so far.
    pub fn apply(&mut self, index: u64, leaf: &LogLeaf) -> Result<(), Misbehavior> {
        match leaf {
            LogLeaf::Identity(rec) => {
                if rec.verify().is_err() {
                    return Err(Misbehavior::BadLeaf { index });
                }
                let k = user_key(&rec.identity.username);
                if self.entries.contains_key(&k) {
                    return Err(Misbehavior::DuplicateUsername { index });
                }
                self.entries.insert(
                    k,
                    MapValue::User {
                        record_hash: rec.hash(),
                        log_index: index,
                    },
                );
            }
            LogLeaf::Entry {
                space,
                seq,
                entry_hash,
                epoch,
            } => {
                let k = space_key(space);
                let next = match self.entries.get(&k) {
                    Some(MapValue::Space { next_seq, .. }) => *next_seq,
                    None => 0,
                    Some(_) => return Err(Misbehavior::BadLeaf { index }),
                };
                if *seq != next {
                    return Err(Misbehavior::SpaceForkOrGap { index });
                }
                self.entries.insert(
                    k,
                    MapValue::Space {
                        next_seq: next + 1,
                        head: *entry_hash,
                        last_epoch: *epoch,
                    },
                );
            }
            LogLeaf::MapRoot { root, covers } => {
                if *covers != index || *root != self.root() {
                    return Err(Misbehavior::WrongMapRoot { index });
                }
            }
        }
        Ok(())
    }

    /// The root over all keys.
    pub fn root(&self) -> Hash {
        let items: Vec<(&Hash, Hash)> = self.entries.iter().map(|(k, v)| (k, v.hash())).collect();
        subtree(&items, 0)
    }

    pub fn prove(&self, key: &Hash) -> MapProof {
        let items: Vec<(&Hash, Hash)> = self.entries.iter().map(|(k, v)| (k, v.hash())).collect();
        let mut siblings = Vec::new();
        let mut set: &[(&Hash, Hash)] = &items;
        let mut depth = 0;
        loop {
            match set.len() {
                0 => {
                    return MapProof {
                        siblings,
                        terminal: Terminal::Empty,
                    };
                }
                1 => {
                    let k = *set[0].0;
                    return MapProof {
                        siblings,
                        terminal: Terminal::Leaf {
                            key: k,
                            value: self.entries[&k].clone(),
                        },
                    };
                }
                _ => {
                    let split = set.partition_point(|(k, _)| !bit(k, depth));
                    let (l, r) = set.split_at(split);
                    if bit(key, depth) {
                        siblings.push(crate::api::HashBytes(subtree(l, depth + 1)));
                        set = r;
                    } else {
                        siblings.push(crate::api::HashBytes(subtree(r, depth + 1)));
                        set = l;
                    }
                    depth += 1;
                }
            }
        }
    }
}

/// Root of a sorted run of keys that agree on their first `depth` bits.
fn subtree(items: &[(&Hash, Hash)], depth: usize) -> Hash {
    match items.len() {
        0 => EMPTY,
        1 => leaf_node(items[0].0, &items[0].1),
        _ => {
            let split = items.partition_point(|(k, _)| !bit(k, depth));
            inner_node(
                &subtree(&items[..split], depth + 1),
                &subtree(&items[split..], depth + 1),
            )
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
        let leaf: LogLeaf =
            fixed::decode(leaf_bytes).map_err(|_| Misbehavior::BadLeaf { index })?;
        self.map.apply(index, &leaf)?;
        self.leaves.push(crate::merkle::leaf_hash(leaf_bytes));
        Ok(())
    }

    /// True if a checkpoint of this size is allowed: it ends on a MapRoot.
    pub fn may_checkpoint(&self, size: u64, last_leaf: &LogLeaf) -> bool {
        size > 0
            && size == self.leaves.len() as u64
            && matches!(last_leaf, LogLeaf::MapRoot { covers, .. } if *covers == size - 1)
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
            m.apply(
                i as u64,
                &LogLeaf::Entry {
                    space: sk(i),
                    seq: 0,
                    entry_hash: [i; 32],
                    epoch: 0,
                },
            )
            .unwrap();
        }
        let root = m.root();
        for i in 0..60u8 {
            let k = space_key(&sk(i));
            let p = m.prove(&k);
            let got = verify(&root, &k, &p).unwrap();
            if i < 50 {
                assert_eq!(
                    got,
                    Some(MapValue::Space {
                        next_seq: 1,
                        head: [i; 32],
                        last_epoch: 0
                    })
                );
            } else {
                assert_eq!(got, None);
            }
            // A proof for one key does not work for another.
            let other = space_key(&sk(i.wrapping_add(1)));
            assert!(
                verify(&root, &other, &p)
                    .map(|v| v.is_none())
                    .unwrap_or(true)
            );
        }
    }

    #[test]
    fn lies_are_caught() {
        let mut m = Map::default();
        for i in 0..20u8 {
            m.apply(
                i as u64,
                &LogLeaf::Entry {
                    space: sk(i),
                    seq: 0,
                    entry_hash: [i; 32],
                    epoch: 0,
                },
            )
            .unwrap();
        }
        let root = m.root();
        let k = space_key(&sk(3));
        let mut p = m.prove(&k);
        // Claiming an older head.
        if let Terminal::Leaf { value, .. } = &mut p.terminal {
            *value = MapValue::Space {
                next_seq: 0,
                head: [9; 32],
                last_epoch: 0,
            };
        }
        assert!(verify(&root, &k, &p).is_err());
        // Claiming the key is absent.
        let mut p2 = m.prove(&k);
        p2.terminal = Terminal::Empty;
        assert!(verify(&root, &k, &p2).is_err());
        // Forks and gaps are misbehavior.
        assert_eq!(
            m.apply(
                20,
                &LogLeaf::Entry {
                    space: sk(3),
                    seq: 0,
                    entry_hash: [1; 32],
                    epoch: 0
                }
            ),
            Err(Misbehavior::SpaceForkOrGap { index: 20 })
        );
        assert_eq!(
            m.apply(
                20,
                &LogLeaf::Entry {
                    space: sk(3),
                    seq: 2,
                    entry_hash: [1; 32],
                    epoch: 0
                }
            ),
            Err(Misbehavior::SpaceForkOrGap { index: 20 })
        );
        // A wrong MapRoot is misbehavior.
        assert_eq!(
            m.apply(
                20,
                &LogLeaf::MapRoot {
                    root: [1; 32],
                    covers: 20
                }
            ),
            Err(Misbehavior::WrongMapRoot { index: 20 })
        );
        assert!(m.apply(20, &LogLeaf::MapRoot { root, covers: 20 }).is_ok());
    }

    #[test]
    fn one_identity_per_username() {
        let (a, _) = crate::identity::Account::create("sara", 1).unwrap();
        let (b, _) = crate::identity::Account::create("sara", 2).unwrap();
        let mut m = Map::default();
        m.apply(0, &LogLeaf::Identity(a.record.clone())).unwrap();
        assert_eq!(
            m.apply(1, &LogLeaf::Identity(b.record.clone())),
            Err(Misbehavior::DuplicateUsername { index: 1 })
        );
        let k = user_key("sara");
        let v = verify(&m.root(), &k, &m.prove(&k)).unwrap().unwrap();
        assert_eq!(
            v,
            MapValue::User {
                record_hash: a.record.hash(),
                log_index: 0
            }
        );
    }
}
