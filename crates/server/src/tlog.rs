//! The global transparency log, stored in Postgres (DESIGN section 8).
//!
//! Layout (as in Trillian/Tessera): every complete subtree hash is stored
//! once under (level, index), covering leaves [index*2^level, (index+1)*2^level).
//! Appends write O(log n) nodes; proofs read O(log n) nodes. Output matches
//! `sealstone_core::merkle` byte for byte (tested below).
//!
//! Appends run inside the caller's transaction while it holds the
//! `tlog_head` row lock, so leaf indexes are dense and never fork.

use std::collections::HashMap;

use sealstone_core::crypto::Hash;
use sealstone_core::merkle;
use sqlx::PgConnection;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId {
    pub level: u8,
    pub index: u64,
}

/// Where node hashes live. Postgres in production, a map in tests.
pub trait NodeStore {
    async fn get_nodes(&mut self, ids: &[NodeId]) -> anyhow::Result<Vec<Hash>>;
    async fn put_nodes(&mut self, nodes: &[(NodeId, Hash)]) -> anyhow::Result<()>;
}

/// Largest power of two strictly less than n (n >= 2).
fn split(n: u64) -> u64 {
    debug_assert!(n >= 2);
    1u64 << (63 - (n - 1).leading_zeros())
}

/// The perfect subtrees that make up leaves [lo, hi), left to right.
fn subtrees(lo: u64, hi: u64, out: &mut Vec<NodeId>) {
    let mut lo = lo;
    while lo < hi {
        // Largest aligned power-of-two block starting at lo that fits.
        let align = if lo == 0 { 63 } else { lo.trailing_zeros() };
        let mut level = align.min(63 - (hi - lo).leading_zeros());
        while (1u64 << level) > hi - lo {
            level -= 1;
        }
        out.push(NodeId { level: level as u8, index: lo >> level });
        lo += 1u64 << level;
    }
}

/// RFC 9162 MTH over [lo, hi), where the range is a node of the RFC's
/// recursive split (so its left part is always aligned).
fn range_hash(lo: u64, hi: u64, get: &mut impl FnMut(NodeId) -> Hash) -> Hash {
    let n = hi - lo;
    if n.is_power_of_two() && lo % n == 0 {
        return get(NodeId { level: n.trailing_zeros() as u8, index: lo >> n.trailing_zeros() });
    }
    let k = split(n);
    let l = range_hash(lo, lo + k, get);
    let r = range_hash(lo + k, hi, get);
    merkle::node_hash(&l, &r)
}

fn inclusion_path(m: u64, lo: u64, hi: u64, get: &mut impl FnMut(NodeId) -> Hash, out: &mut Vec<Hash>) {
    let n = hi - lo;
    if n <= 1 {
        return;
    }
    let k = split(n);
    if m < k {
        inclusion_path(m, lo, lo + k, get, out);
        out.push(range_hash(lo + k, hi, get));
    } else {
        inclusion_path(m - k, lo + k, hi, get, out);
        out.push(range_hash(lo, lo + k, get));
    }
}

/// RFC 9162 section 2.1.4.1 SUBPROOF.
fn subproof(m: u64, lo: u64, hi: u64, b: bool, get: &mut impl FnMut(NodeId) -> Hash, out: &mut Vec<Hash>) {
    let n = hi - lo;
    if m == n {
        if !b {
            out.push(range_hash(lo, hi, get));
        }
        return;
    }
    let k = split(n);
    if m <= k {
        subproof(m, lo, lo + k, b, get, out);
        out.push(range_hash(lo + k, hi, get));
    } else {
        subproof(m - k, lo + k, hi, false, get, out);
        out.push(range_hash(lo, lo + k, get));
    }
}

/// Runs `f` twice: once to learn which nodes it reads, then with them fetched
/// in a single round trip.
async fn with_nodes<S: NodeStore, T>(store: &mut S, mut f: impl FnMut(&mut dyn FnMut(NodeId) -> Hash) -> T) -> anyhow::Result<T> {
    let mut wanted = Vec::new();
    f(&mut |id| {
        wanted.push(id);
        [0u8; 32]
    });
    wanted.sort();
    wanted.dedup();
    let hashes = store.get_nodes(&wanted).await?;
    let map: HashMap<NodeId, Hash> = wanted.into_iter().zip(hashes).collect();
    Ok(f(&mut |id| map[&id]))
}

pub async fn root<S: NodeStore>(store: &mut S, size: u64) -> anyhow::Result<Hash> {
    if size == 0 {
        return Ok(merkle::root(&[]));
    }
    with_nodes(store, |get| range_hash(0, size, &mut |id| get(id))).await
}

pub async fn inclusion_proof<S: NodeStore>(store: &mut S, index: u64, size: u64) -> anyhow::Result<Vec<Hash>> {
    anyhow::ensure!(index < size, "index out of range");
    with_nodes(store, |get| {
        let mut out = Vec::new();
        inclusion_path(index, 0, size, &mut |id| get(id), &mut out);
        out
    })
    .await
}

pub async fn consistency_proof<S: NodeStore>(store: &mut S, old: u64, new: u64) -> anyhow::Result<Vec<Hash>> {
    anyhow::ensure!(old <= new, "old size is larger than new size");
    if old == 0 || old == new {
        return Ok(Vec::new());
    }
    with_nodes(store, |get| {
        let mut out = Vec::new();
        subproof(old, 0, new, true, &mut |id| get(id), &mut out);
        out
    })
    .await
}

/// Appends leaf hashes to a tree of `old_size` leaves. Returns the new size and root.
pub async fn append<S: NodeStore>(store: &mut S, old_size: u64, leaf_hashes: &[Hash]) -> anyhow::Result<(u64, Hash)> {
    let mut new_nodes: Vec<(NodeId, Hash)> = Vec::new();
    // Frontier: the perfect subtrees of the current tree (at most 64).
    let mut frontier_ids = Vec::new();
    subtrees(0, old_size, &mut frontier_ids);
    let frontier_hashes = store.get_nodes(&frontier_ids).await?;
    let mut stack: Vec<(NodeId, Hash)> = frontier_ids.into_iter().zip(frontier_hashes).collect();

    let mut size = old_size;
    for leaf in leaf_hashes {
        let mut node = (NodeId { level: 0, index: size }, *leaf);
        new_nodes.push(node);
        // Merge with the left neighbour while they are siblings.
        while let Some(&(lid, lh)) = stack.last() {
            if lid.level == node.0.level && lid.index + 1 == node.0.index && lid.index % 2 == 0 {
                stack.pop();
                let parent = (NodeId { level: lid.level + 1, index: lid.index / 2 }, merkle::node_hash(&lh, &node.1));
                new_nodes.push(parent);
                node = parent;
            } else {
                break;
            }
        }
        stack.push(node);
        size += 1;
    }
    store.put_nodes(&new_nodes).await?;
    // Root: fold the frontier right to left.
    let root = match stack.split_last() {
        None => merkle::root(&[]),
        Some((last, rest)) => rest.iter().rev().fold(last.1, |acc, (_, h)| merkle::node_hash(h, &acc)),
    };
    Ok((size, root))
}

/// Node store over a Postgres connection (normally inside a transaction).
pub struct PgNodes<'a>(pub &'a mut PgConnection);

impl NodeStore for PgNodes<'_> {
    async fn get_nodes(&mut self, ids: &[NodeId]) -> anyhow::Result<Vec<Hash>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let levels: Vec<i16> = ids.iter().map(|i| i.level as i16).collect();
        let idxs: Vec<i64> = ids.iter().map(|i| i64::try_from(i.index)).collect::<Result<_, _>>()?;
        let rows: Vec<(i16, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT n.level, n.idx, n.hash FROM tlog_nodes n
               JOIN unnest($1::SMALLINT[], $2::BIGINT[]) AS w(level, idx) ON n.level = w.level AND n.idx = w.idx",
        )
        .bind(&levels)
        .bind(&idxs)
        .fetch_all(&mut *self.0)
        .await?;
        let map: HashMap<(i16, i64), Vec<u8>> = rows.into_iter().map(|(l, i, h)| ((l, i), h)).collect();
        ids.iter()
            .map(|id| {
                let h = map
                    .get(&(id.level as i16, id.index as i64))
                    .ok_or_else(|| anyhow::anyhow!("transparency log node {:?} is missing", id))?;
                <Hash>::try_from(h.as_slice()).map_err(|_| anyhow::anyhow!("bad node hash"))
            })
            .collect()
    }

    async fn put_nodes(&mut self, nodes: &[(NodeId, Hash)]) -> anyhow::Result<()> {
        if nodes.is_empty() {
            return Ok(());
        }
        let levels: Vec<i16> = nodes.iter().map(|(i, _)| i.level as i16).collect();
        let idxs: Vec<i64> = nodes.iter().map(|(i, _)| i64::try_from(i.index)).collect::<Result<_, _>>()?;
        let hashes: Vec<Vec<u8>> = nodes.iter().map(|(_, h)| h.to_vec()).collect();
        // Plain INSERT: a conflict would mean a fork, which must fail loudly.
        sqlx::query("INSERT INTO tlog_nodes (level, idx, hash) SELECT * FROM unnest($1::SMALLINT[], $2::BIGINT[], $3::BYTEA[])")
            .bind(&levels)
            .bind(&idxs)
            .bind(&hashes)
            .execute(&mut *self.0)
            .await?;
        Ok(())
    }
}

/// Locks the log head for the rest of the transaction and returns (size, root).
pub async fn lock_head(tx: &mut PgConnection) -> anyhow::Result<(u64, Hash)> {
    let (size, root): (i64, Vec<u8>) = sqlx::query_as("SELECT size, root FROM tlog_head WHERE id = 1 FOR UPDATE").fetch_one(&mut *tx).await?;
    Ok((size as u64, root.as_slice().try_into()?))
}

/// Appends one leaf (postcard of `LogLeaf`) inside `tx`. Returns its index.
/// The caller must have called [`lock_head`] in the same transaction.
pub async fn append_leaf(tx: &mut PgConnection, size: u64, leaf: &[u8]) -> anyhow::Result<(u64, Hash)> {
    let index = size;
    sqlx::query("INSERT INTO tlog_leaves (idx, leaf) VALUES ($1, $2)").bind(index as i64).bind(leaf).execute(&mut *tx).await?;
    let (new_size, root) = append(&mut PgNodes(&mut *tx), size, &[merkle::leaf_hash(leaf)]).await?;
    sqlx::query("UPDATE tlog_head SET size = $1, root = $2 WHERE id = 1").bind(new_size as i64).bind(&root[..]).execute(&mut *tx).await?;
    Ok((index, root))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[derive(Default)]
    pub struct MemNodes(pub HashMap<NodeId, Hash>);

    impl NodeStore for MemNodes {
        async fn get_nodes(&mut self, ids: &[NodeId]) -> anyhow::Result<Vec<Hash>> {
            ids.iter().map(|i| self.0.get(i).copied().ok_or_else(|| anyhow::anyhow!("missing {i:?}"))).collect()
        }
        async fn put_nodes(&mut self, nodes: &[(NodeId, Hash)]) -> anyhow::Result<()> {
            for (i, h) in nodes {
                anyhow::ensure!(self.0.insert(*i, *h).is_none(), "node {i:?} written twice");
            }
            Ok(())
        }
    }

    fn leaf(i: u64) -> Hash {
        merkle::leaf_hash(&i.to_le_bytes())
    }

    #[tokio::test]
    async fn matches_core_merkle() {
        let mut store = MemNodes::default();
        let mut leaves = Vec::new();
        let mut size = 0;
        // Append in uneven batches.
        for batch in [1usize, 1, 2, 3, 5, 8, 13, 1, 1, 30] {
            let new: Vec<Hash> = (0..batch).map(|j| leaf((leaves.len() + j) as u64)).collect();
            let (s, r) = append(&mut store, size, &new).await.unwrap();
            leaves.extend(new);
            size = s;
            assert_eq!(size as usize, leaves.len());
            assert_eq!(r, merkle::root(&leaves));
            assert_eq!(root(&mut store, size).await.unwrap(), r);
        }
        for n in 1..=size {
            let pre = &leaves[..n as usize];
            assert_eq!(root(&mut store, n).await.unwrap(), merkle::root(pre), "root at {n}");
            for i in 0..n {
                let p = inclusion_proof(&mut store, i, n).await.unwrap();
                assert_eq!(p, merkle::inclusion_proof(pre, i as usize), "inclusion {i} in {n}");
                merkle::verify_inclusion(&leaves[i as usize], i, n, &p, &merkle::root(pre)).unwrap();
            }
            for m in 0..=n {
                let p = consistency_proof(&mut store, m, n).await.unwrap();
                if m > 0 && m < n {
                    assert_eq!(p, merkle::consistency_proof(pre, m as usize), "consistency {m}->{n}");
                    merkle::verify_consistency(m, n, &merkle::root(&leaves[..m as usize]), &merkle::root(pre), &p).unwrap();
                }
            }
        }
    }

    #[test]
    fn subtrees_cover_exactly() {
        for n in 0..200u64 {
            let mut v = Vec::new();
            subtrees(0, n, &mut v);
            assert!(v.len() <= 64);
            assert_eq!(v.iter().map(|i| 1u64 << i.level).sum::<u64>(), n);
            assert_eq!(v.len() as u32, n.count_ones());
        }
    }
}
