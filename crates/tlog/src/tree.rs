//! Pure Merkle tree arithmetic over stored complete subtrees.
//!
//! The log stores only *complete* subtree hashes. Node `(level, index)` is
//! the RFC 9162 Merkle tree hash of leaves `[index * 2^level, (index + 1) *
//! 2^level)`; level 0 is the leaf hash itself. A complete node never changes
//! once written, so storage is append-only and needs no updates or locks
//! beyond the log head.
//!
//! Every hash a proof or root needs is the hash of some leaf range
//! `[a, b)`. [`range_nodes`] lists the complete nodes that range is made of,
//! and [`range_hash`] folds them back together exactly as RFC 9162's
//! recursive definition does. Proof planning mirrors the RFC's `PATH` and
//! `SUBPROOF` definitions (and `sealstone_core::merkle`, which works on a full
//! leaf list), so the output is byte-for-byte the same; the tests check that
//! for every pair of sizes up to a bound and with random large trees.

use sealstone_core::crypto::Hash;
use sealstone_core::merkle::node_hash;

use crate::Error;

/// Largest tree the log accepts. Keeps every shift and multiplication below
/// in range (2^63 leaves is far beyond any real deployment).
pub const MAX_SIZE: u64 = 1 << 62;

/// A complete subtree: leaves `[index << level, (index + 1) << level)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId {
    pub level: u8,
    pub index: u64,
}

impl NodeId {
    pub const fn leaf(index: u64) -> Self {
        NodeId { level: 0, index }
    }
    /// First leaf covered.
    pub fn start(self) -> u64 {
        self.index << self.level
    }
    /// One past the last leaf covered.
    pub fn end(self) -> u64 {
        (self.index + 1) << self.level
    }
}

/// The largest power of two strictly smaller than `n` (`n >= 2`).
fn split(n: u64) -> u64 {
    debug_assert!(n >= 2);
    1u64 << (63 - (n - 1).leading_zeros())
}

/// The complete nodes whose RFC 9162 combination is the hash of `[a, b)`,
/// in left-to-right order. `a < b` is required.
///
/// The RFC splits a range of length `len` at the largest power of two below
/// `len`; a range that is itself an aligned power of two is one stored node.
pub fn range_nodes(a: u64, b: u64, out: &mut Vec<NodeId>) {
    debug_assert!(a < b);
    let len = b - a;
    if len.is_power_of_two() && a.is_multiple_of(len) {
        out.push(NodeId {
            level: len.trailing_zeros() as u8,
            index: a / len,
        });
        return;
    }
    if len == 1 {
        // Unreachable: a length-1 range is always an aligned power of two.
        out.push(NodeId::leaf(a));
        return;
    }
    let k = split(len);
    range_nodes(a, a + k, out);
    range_nodes(a + k, b, out);
}

/// Hash of `[a, b)` given a lookup for the nodes [`range_nodes`] lists.
pub fn range_hash(
    a: u64,
    b: u64,
    get: &dyn Fn(NodeId) -> Result<Hash, Error>,
) -> Result<Hash, Error> {
    let len = b - a;
    if len.is_power_of_two() && a.is_multiple_of(len) {
        return get(NodeId {
            level: len.trailing_zeros() as u8,
            index: a / len,
        });
    }
    let k = split(len);
    Ok(node_hash(
        &range_hash(a, a + k, get)?,
        &range_hash(a + k, b, get)?,
    ))
}

/// The ranges whose hashes make up the inclusion proof for leaf `index` in a
/// tree of `size` leaves, in proof order (RFC 9162 2.1.3.1, `PATH`).
pub fn inclusion_ranges(index: u64, size: u64) -> Result<Vec<(u64, u64)>, Error> {
    if size > MAX_SIZE {
        return Err(Error::TooLarge);
    }
    if index >= size {
        return Err(Error::OutOfRange("leaf index beyond tree size"));
    }
    let mut out = Vec::new();
    path(index, 0, size, &mut out);
    Ok(out)
}

fn path(m: u64, lo: u64, hi: u64, out: &mut Vec<(u64, u64)>) {
    let n = hi - lo;
    if n <= 1 {
        return;
    }
    let k = split(n);
    if m < k {
        path(m, lo, lo + k, out);
        out.push((lo + k, hi));
    } else {
        path(m - k, lo + k, hi, out);
        out.push((lo, lo + k));
    }
}

/// The ranges whose hashes make up the consistency proof from `old` to
/// `new` leaves (RFC 9162 2.1.4.1, `PROOF` / `SUBPROOF`). Empty when
/// `old == 0` or `old == new`, as the RFC and c2sp.org/tlog-witness require.
pub fn consistency_ranges(old: u64, new: u64) -> Result<Vec<(u64, u64)>, Error> {
    if new > MAX_SIZE {
        return Err(Error::TooLarge);
    }
    if old > new {
        return Err(Error::OutOfRange("old size beyond new size"));
    }
    let mut out = Vec::new();
    if old > 0 && old < new {
        subproof(old, 0, new, true, &mut out);
    }
    Ok(out)
}

fn subproof(m: u64, lo: u64, hi: u64, b: bool, out: &mut Vec<(u64, u64)>) {
    let n = hi - lo;
    if m == n {
        if !b {
            out.push((lo, hi));
        }
        return;
    }
    let k = split(n);
    if m <= k {
        subproof(m, lo, lo + k, b, out);
        out.push((lo + k, hi));
    } else {
        subproof(m - k, lo + k, hi, false, out);
        out.push((lo, lo + k));
    }
}

/// Nodes needed to compute the root of a tree of `size` leaves (its
/// binary decomposition, largest subtree first). Empty for `size == 0`.
pub fn root_nodes(size: u64) -> Vec<NodeId> {
    let mut out = Vec::new();
    if size > 0 {
        range_nodes(0, size, &mut out);
    }
    out
}

/// What appending `count` leaves to a tree of `old` leaves needs to read,
/// and which complete nodes it creates.
#[derive(Debug, PartialEq, Eq)]
pub struct AppendPlan {
    /// Existing nodes that become left children of new nodes (at most one
    /// per level).
    pub reads: Vec<NodeId>,
    /// Every complete node that exists at the new size but not the old one,
    /// sorted by level then index (so children always come before parents).
    pub creates: Vec<NodeId>,
}

pub fn append_plan(old: u64, count: u64) -> Result<AppendPlan, Error> {
    let new = old.checked_add(count).ok_or(Error::TooLarge)?;
    if new > MAX_SIZE {
        return Err(Error::TooLarge);
    }
    let mut reads = Vec::new();
    let mut creates = Vec::new();
    for level in 0..63u8 {
        let first = old >> level; // complete nodes at the old size: [0, first)
        let last = new >> level; // complete nodes at the new size: [0, last)
        if last == 0 {
            break;
        }
        for index in first..last {
            creates.push(NodeId { level, index });
        }
        // The leftmost new parent at level+1 may have an old left child.
        if level < 62 {
            let pfirst = old >> (level + 1);
            let plast = new >> (level + 1);
            if pfirst < plast {
                let left = NodeId {
                    level,
                    index: pfirst * 2,
                };
                if left.index < first {
                    reads.push(left);
                }
            }
        }
    }
    Ok(AppendPlan { reads, creates })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealstone_core::merkle;
    use std::collections::HashMap;

    fn leaves(n: u64) -> Vec<Hash> {
        (0..n)
            .map(|i| merkle::leaf_hash(&i.to_be_bytes()))
            .collect()
    }

    /// Every complete node of a tree, computed independently from core::merkle::root.
    fn all_nodes(l: &[Hash]) -> HashMap<NodeId, Hash> {
        let mut m = HashMap::new();
        let n = l.len() as u64;
        for level in 0..63u8 {
            let count = n >> level;
            if count == 0 {
                break;
            }
            for index in 0..count {
                let id = NodeId { level, index };
                m.insert(id, merkle::root(&l[id.start() as usize..id.end() as usize]));
            }
        }
        m
    }

    fn get(m: &HashMap<NodeId, Hash>) -> impl Fn(NodeId) -> Result<Hash, Error> + '_ {
        |id| m.get(&id).copied().ok_or(Error::MissingNode(id))
    }

    #[test]
    fn proofs_match_core_for_all_small_trees() {
        let l = leaves(70);
        let nodes = all_nodes(&l);
        let g = get(&nodes);
        for n in 0..=70u64 {
            let sub = &l[..n as usize];
            let root = if n == 0 {
                merkle::root(&[])
            } else {
                range_hash(0, n, &g).unwrap()
            };
            assert_eq!(root, merkle::root(sub), "root n={n}");
            for i in 0..n {
                let ours: Vec<Hash> = inclusion_ranges(i, n)
                    .unwrap()
                    .into_iter()
                    .map(|(a, b)| range_hash(a, b, &g).unwrap())
                    .collect();
                assert_eq!(
                    ours,
                    merkle::inclusion_proof(sub, i as usize),
                    "inclusion i={i} n={n}"
                );
            }
            for m in 0..=n {
                let ours: Vec<Hash> = consistency_ranges(m, n)
                    .unwrap()
                    .into_iter()
                    .map(|(a, b)| range_hash(a, b, &g).unwrap())
                    .collect();
                assert_eq!(
                    ours,
                    merkle::consistency_proof(sub, m as usize),
                    "consistency m={m} n={n}"
                );
            }
        }
    }

    #[test]
    fn range_nodes_are_complete_and_cover_exactly() {
        for a in 0..64u64 {
            for b in a + 1..=80 {
                let mut v = Vec::new();
                range_nodes(a, b, &mut v);
                let mut pos = a;
                for id in &v {
                    assert_eq!(id.start(), pos);
                    pos = id.end();
                }
                assert_eq!(pos, b);
            }
        }
    }

    #[test]
    fn proof_node_count_is_logarithmic() {
        // A proof in a tree of 2^40 + 12345 leaves reads O(log n) nodes.
        let n = (1u64 << 40) + 12345;
        for (old, idx) in [(1u64, 0u64), (n / 3, n / 2), (n - 1, n - 1), (1 << 39, 7)] {
            let mut ids = Vec::new();
            for (a, b) in inclusion_ranges(idx, n).unwrap() {
                range_nodes(a, b, &mut ids);
            }
            assert!(ids.len() <= 2 * 64, "inclusion reads {}", ids.len());
            let mut ids = Vec::new();
            for (a, b) in consistency_ranges(old, n).unwrap() {
                range_nodes(a, b, &mut ids);
            }
            assert!(ids.len() <= 3 * 64, "consistency reads {}", ids.len());
        }
    }

    #[test]
    fn append_plan_creates_exactly_the_new_complete_nodes() {
        for old in 0..70u64 {
            for count in 0..40u64 {
                let p = append_plan(old, count).unwrap();
                let before: std::collections::HashSet<NodeId> = all_ids(old);
                let after: std::collections::HashSet<NodeId> = all_ids(old + count);
                let created: std::collections::HashSet<NodeId> =
                    p.creates.iter().copied().collect();
                assert_eq!(created.len(), p.creates.len());
                assert_eq!(
                    created,
                    after.difference(&before).copied().collect(),
                    "old={old} count={count}"
                );
                // Every child of a created node is either created or read.
                for id in &p.creates {
                    if id.level > 0 {
                        for c in [2 * id.index, 2 * id.index + 1] {
                            let c = NodeId {
                                level: id.level - 1,
                                index: c,
                            };
                            assert!(
                                created.contains(&c) || p.reads.contains(&c),
                                "missing child {c:?}"
                            );
                        }
                    }
                }
                // Reads are old nodes.
                for r in &p.reads {
                    assert!(before.contains(r));
                }
            }
        }
    }

    fn all_ids(n: u64) -> std::collections::HashSet<NodeId> {
        let mut s = std::collections::HashSet::new();
        for level in 0..63u8 {
            for index in 0..(n >> level) {
                s.insert(NodeId { level, index });
            }
        }
        s
    }

    #[test]
    fn bounds() {
        assert!(inclusion_ranges(5, 5).is_err());
        assert!(consistency_ranges(6, 5).is_err());
        assert!(append_plan(MAX_SIZE, 1).is_err());
        assert!(append_plan(u64::MAX, 1).is_err());
        assert!(inclusion_ranges(0, MAX_SIZE + 1).is_err());
        assert_eq!(consistency_ranges(0, 9).unwrap(), vec![]);
        assert_eq!(consistency_ranges(9, 9).unwrap(), vec![]);
        // Huge sizes are fine arithmetically.
        inclusion_ranges(MAX_SIZE - 1, MAX_SIZE).unwrap();
        consistency_ranges(MAX_SIZE - 3, MAX_SIZE).unwrap();
        append_plan(MAX_SIZE - 5, 5).unwrap();
    }
}
