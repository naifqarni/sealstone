//! The global transparency log, stored in Postgres (DESIGN section 8).
//!
//! Tree logic lives in `sealstone_tlog` (shared with the witness thread and
//! tested against `sealstone_core::merkle`); this module stores its nodes:
//! every complete subtree hash once under (level, index). Appends write
//! O(log n) nodes; proofs read O(log n) nodes.
//!
//! Appends run inside the caller's transaction while it holds the
//! `tlog_head` row lock, so leaf indexes are dense and never fork.

use std::collections::HashMap;

use sealstone_core::crypto::Hash;
use sealstone_core::merkle;
use sealstone_tlog::Error as TlogError;
use sqlx::PgConnection;

fn db_err(e: impl std::fmt::Display) -> TlogError {
    TlogError::Storage(e.to_string())
}

pub use sealstone_tlog::{NodeId, NodeStore, consistency_proof, inclusion_proof, root};

/// Node store over a Postgres connection (normally inside a transaction).
pub struct PgNodes<'a>(pub &'a mut PgConnection);

impl NodeStore for PgNodes<'_> {
    async fn get_nodes(&mut self, ids: &[NodeId]) -> Result<Vec<Hash>, TlogError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let levels: Vec<i16> = ids.iter().map(|i| i.level as i16).collect();
        let idxs: Vec<i64> = ids.iter().map(|i| i64::try_from(i.index)).collect::<Result<_, _>>().map_err(db_err)?;
        let rows: Vec<(i16, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT n.level, n.idx, n.hash FROM tlog_nodes n
               JOIN unnest($1::SMALLINT[], $2::BIGINT[]) AS w(level, idx) ON n.level = w.level AND n.idx = w.idx",
        )
        .bind(&levels)
        .bind(&idxs)
        .fetch_all(&mut *self.0)
        .await
        .map_err(db_err)?;
        let map: HashMap<(i16, i64), Vec<u8>> = rows.into_iter().map(|(l, i, h)| ((l, i), h)).collect();
        ids.iter()
            .map(|id| {
                let h = map.get(&(id.level as i16, id.index as i64)).ok_or(TlogError::MissingNode(*id))?;
                <Hash>::try_from(h.as_slice()).map_err(|_| TlogError::Storage("bad node hash length".into()))
            })
            .collect()
    }

    async fn put_nodes(&mut self, nodes: &[(NodeId, Hash)]) -> Result<(), TlogError> {
        if nodes.is_empty() {
            return Ok(());
        }
        let levels: Vec<i16> = nodes.iter().map(|(i, _)| i.level as i16).collect();
        let idxs: Vec<i64> = nodes.iter().map(|(i, _)| i64::try_from(i.index)).collect::<Result<_, _>>().map_err(db_err)?;
        let hashes: Vec<Vec<u8>> = nodes.iter().map(|(_, h)| h.to_vec()).collect();
        // Plain INSERT: a conflict would mean a fork, which must fail loudly.
        sqlx::query("INSERT INTO tlog_nodes (level, idx, hash) SELECT * FROM unnest($1::SMALLINT[], $2::BIGINT[], $3::BYTEA[])")
            .bind(&levels)
            .bind(&idxs)
            .bind(&hashes)
            .execute(&mut *self.0)
            .await
            .map_err(db_err)?;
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
    let (new_size, root) = sealstone_tlog::append(&mut PgNodes(&mut *tx), size, &[merkle::leaf_hash(leaf)]).await?;
    sqlx::query("UPDATE tlog_head SET size = $1, root = $2 WHERE id = 1").bind(new_size as i64).bind(&root[..]).execute(&mut *tx).await?;
    Ok((index, root))
}

