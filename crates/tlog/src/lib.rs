//! Sealstone's transparency log, server side.
//!
//! One append-only RFC 9162 Merkle log per deployment. Leaves are opaque
//! bytes to this crate (the server stores postcard of
//! `sealstone_core::api::LogLeaf`); only their leaf hashes come here.
//!
//! * [`append`], [`root`], [`inclusion_proof`] and [`consistency_proof`] work
//!   over any [`NodeStore`]: the server implements it on its Postgres
//!   transaction, so a log append commits atomically with the data it
//!   records. Each call reads `O(log n)` stored nodes, never the whole tree.
//! * [`publish::Publisher`] signs checkpoints and collects witness
//!   cosignatures over c2sp.org/tlog-witness.
//!
//! Verification is not here: devices verify with `sealstone_core::merkle`
//! and `sealstone_core::note`, which this crate's output is tested against.

pub mod mem;
pub mod publish;
pub mod tree;

use std::collections::BTreeMap;

use sealstone_core::crypto::Hash;
use sealstone_core::merkle;

pub use tree::{MAX_SIZE, NodeId};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("tree size limit reached")]
    TooLarge,
    #[error("out of range: {0}")]
    OutOfRange(&'static str),
    #[error("node {0:?} is missing from storage")]
    MissingNode(NodeId),
    #[error("storage returned {got} nodes for {want} ids")]
    StorageMismatch { want: usize, got: usize },
    #[error("storage: {0}")]
    Storage(String),
    #[error(transparent)]
    Core(#[from] sealstone_core::Error),
}

/// Complete-subtree storage. Implementations must return hashes in the
/// same order as `ids` and fail with [`Error::MissingNode`] (or another
/// error) for any id they don't hold; they must never invent a hash.
///
/// `put_nodes` is only ever called with nodes that didn't exist before.
/// Writing must be part of the same transaction that moves the log head,
/// and that transaction must hold an exclusive lock on the head, so that
/// two appends never build on the same old size.
#[allow(async_fn_in_trait)]
pub trait NodeStore {
    async fn get_nodes(&mut self, ids: &[NodeId]) -> Result<Vec<Hash>, Error>;
    async fn put_nodes(&mut self, nodes: &[(NodeId, Hash)]) -> Result<(), Error>;
}

async fn fetch<S: NodeStore>(
    store: &mut S,
    ids: Vec<NodeId>,
) -> Result<BTreeMap<NodeId, Hash>, Error> {
    let mut ids = ids;
    ids.sort();
    ids.dedup();
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let hashes = store.get_nodes(&ids).await?;
    if hashes.len() != ids.len() {
        return Err(Error::StorageMismatch {
            want: ids.len(),
            got: hashes.len(),
        });
    }
    Ok(ids.into_iter().zip(hashes).collect())
}

fn lookup(m: &BTreeMap<NodeId, Hash>) -> impl Fn(NodeId) -> Result<Hash, Error> + '_ {
    |id| m.get(&id).copied().ok_or(Error::MissingNode(id))
}

/// Root hash of the tree of `size` leaves.
pub async fn root<S: NodeStore>(store: &mut S, size: u64) -> Result<Hash, Error> {
    if size > MAX_SIZE {
        return Err(Error::TooLarge);
    }
    if size == 0 {
        return Ok(merkle::root(&[]));
    }
    let m = fetch(store, tree::root_nodes(size)).await?;
    tree::range_hash(0, size, &lookup(&m))
}

/// Appends leaves (by leaf hash) to a tree of `old_size` leaves. Returns
/// the new size and root. The caller stores both in its head record in the
/// same transaction.
pub async fn append<S: NodeStore>(
    store: &mut S,
    old_size: u64,
    leaf_hashes: &[Hash],
) -> Result<(u64, Hash), Error> {
    let count = leaf_hashes.len() as u64;
    let plan = tree::append_plan(old_size, count)?;
    let new_size = old_size + count;
    let mut known = fetch(store, plan.reads.clone()).await?;
    let mut created = Vec::with_capacity(plan.creates.len());
    for id in &plan.creates {
        let h = if id.level == 0 {
            leaf_hashes[(id.index - old_size) as usize]
        } else {
            let l = NodeId {
                level: id.level - 1,
                index: 2 * id.index,
            };
            let r = NodeId {
                level: id.level - 1,
                index: 2 * id.index + 1,
            };
            let lh = *known.get(&l).ok_or(Error::MissingNode(l))?;
            let rh = *known.get(&r).ok_or(Error::MissingNode(r))?;
            merkle::node_hash(&lh, &rh)
        };
        known.insert(*id, h);
        created.push((*id, h));
    }
    if !created.is_empty() {
        store.put_nodes(&created).await?;
    }
    // The new root only needs complete nodes at the new size; most were
    // just created, the rest are fetched.
    let need: Vec<NodeId> = tree::root_nodes(new_size)
        .into_iter()
        .filter(|id| !known.contains_key(id))
        .collect();
    known.extend(fetch(store, need).await?);
    let root = if new_size == 0 {
        merkle::root(&[])
    } else {
        tree::range_hash(0, new_size, &lookup(&known))?
    };
    Ok((new_size, root))
}

async fn proof_from_ranges<S: NodeStore>(
    store: &mut S,
    ranges: Vec<(u64, u64)>,
) -> Result<Vec<Hash>, Error> {
    let mut ids = Vec::new();
    for &(a, b) in &ranges {
        tree::range_nodes(a, b, &mut ids);
    }
    let m = fetch(store, ids).await?;
    ranges
        .into_iter()
        .map(|(a, b)| tree::range_hash(a, b, &lookup(&m)))
        .collect()
}

/// RFC 9162 inclusion proof for leaf `index` in the tree of `size` leaves.
pub async fn inclusion_proof<S: NodeStore>(
    store: &mut S,
    index: u64,
    size: u64,
) -> Result<Vec<Hash>, Error> {
    proof_from_ranges(store, tree::inclusion_ranges(index, size)?).await
}

/// RFC 9162 consistency proof from `old` to `new` leaves.
pub async fn consistency_proof<S: NodeStore>(
    store: &mut S,
    old: u64,
    new: u64,
) -> Result<Vec<Hash>, Error> {
    proof_from_ranges(store, tree::consistency_ranges(old, new)?).await
}

#[cfg(test)]
mod tests;
