//! Writes to the transparency log, kept in step with the verifiable map
//! (`sealstone_core::map`).
//!
//! Every leaf goes through [`LogWriter::append`], which first runs
//! `Map::applied` on a working copy: a leaf that breaks a log rule (a second
//! identity for a username, a gap or fork in a space) is refused before it
//! is written. The copy replaces the live map only once the database
//! transaction commits, so a rollback leaves the map matching the log.
//!
//! The checkpoint task closes each batch with a `LogLeaf::MapRoot`, so every
//! published checkpoint ends on one, and snapshots of the map at those sizes
//! answer `POST /map/proofs`. `Map` is a persistent tree: a clone shares
//! its nodes, so snapshots cost little.
//!
//! Lock order, everywhere: space row (if any) -> this mutex -> `tlog_head`
//! row. Only holders of this mutex lock `tlog_head`.

use std::collections::BTreeMap;

use sealstone_core::api::LogLeaf;
use sealstone_core::fixed;
use sealstone_core::map::Map;
use sqlx::PgConnection;
use tokio::sync::{Mutex, MutexGuard};

use crate::error::{ApiError, ApiResult};
use crate::tlog;

/// Snapshots kept besides those at or after the newest served checkpoint
/// (kept while witnesses lag; a snapshot costs only the paths it changed).
const SNAPSHOTS: usize = 32;

struct Inner {
    map: Map,
    /// Leaves applied to `map`.
    size: u64,
    /// The log ends on a MapRoot (or is empty).
    closed: bool,
    /// Size of the newest checkpoint served to devices.
    served: u64,
    snapshots: BTreeMap<u64, Map>,
}

pub struct LogMap(Mutex<Inner>);

impl Default for LogMap {
    fn default() -> Self {
        LogMap(Mutex::new(Inner { map: Map::default(), size: 0, closed: true, served: 0, snapshots: BTreeMap::new() }))
    }
}

/// Holds the map mutex and the `tlog_head` row lock (in the caller's
/// transaction). Call [`LogWriter::committed`] once the commit succeeded;
/// dropping it otherwise discards what it applied.
pub struct LogWriter<'a> {
    g: MutexGuard<'a, Inner>,
    map: Map,
    size: u64,
    closed: bool,
}

async fn load_leaves(tx: &mut PgConnection, from: u64, to: u64) -> anyhow::Result<Vec<(u64, Vec<u8>)>> {
    let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as("SELECT idx, leaf FROM tlog_leaves WHERE idx >= $1 AND idx < $2 ORDER BY idx")
        .bind(from as i64)
        .bind(to as i64)
        .fetch_all(&mut *tx)
        .await?;
    if rows.len() as u64 != to - from || rows.iter().enumerate().any(|(k, (i, _))| *i as u64 != from + k as u64) {
        anyhow::bail!("log leaves {from}..{to} are incomplete");
    }
    Ok(rows.into_iter().map(|(i, l)| (i as u64, l)).collect())
}

fn prune(g: &mut Inner) {
    let served = g.served;
    let newest: Vec<u64> = g.snapshots.keys().rev().take(SNAPSHOTS).copied().collect();
    g.snapshots.retain(|s, _| *s >= served || newest.contains(s));
}

impl LogMap {
    /// Takes the log write lock inside `tx` and brings the map up to the
    /// stored log (written by an earlier run, or by another instance).
    pub async fn lock<'a>(&'a self, tx: &mut PgConnection) -> ApiResult<LogWriter<'a>> {
        let mut g = self.0.lock().await;
        let (size, _) = tlog::lock_head(&mut *tx).await?;
        if g.size > size {
            return Err(ApiError::Internal(anyhow::anyhow!("the stored log is shorter than the one in memory")));
        }
        const CHUNK: u64 = 10_000;
        while g.size < size {
            let to = (g.size + CHUNK).min(size);
            for (i, bytes) in load_leaves(&mut *tx, g.size, to).await? {
                let leaf: LogLeaf = fixed::decode(&bytes).map_err(|e| anyhow::anyhow!("stored leaf {i}: {e:?}"))?;
                // Every rule is checked again, MapRoots included: a stored
                // log that breaks one is never served from.
                g.map.apply(i, &leaf).map_err(|m| anyhow::anyhow!("the stored log breaks the map rules: {m:?}"))?;
                g.closed = matches!(leaf, LogLeaf::MapRoot { .. });
                g.size = i + 1;
                // While replaying a long log keep only what proofs can be
                // asked for: the served size and what comes after it.
                if g.closed && g.size >= g.served {
                    let (s, snap) = (g.size, g.map.clone());
                    g.snapshots.insert(s, snap);
                }
            }
        }
        prune(&mut g);
        let (map, closed) = (g.map.clone(), g.closed);
        Ok(LogWriter { g, map, size, closed })
    }

    /// The map at a published size, for proofs. None: not kept (409 stale_map).
    pub async fn snapshot(&self, size: u64) -> Option<Map> {
        self.0.lock().await.snapshots.get(&size).cloned()
    }

    /// Records that devices are now served the checkpoint of `size`.
    pub async fn served(&self, size: u64) {
        let mut g = self.0.lock().await;
        g.served = g.served.max(size);
        prune(&mut g);
    }
}

impl LogWriter<'_> {
    pub fn size(&self) -> u64 {
        self.size
    }

    /// True if the log is empty or already ends on a MapRoot.
    pub fn closed(&self) -> bool {
        self.closed
    }

    /// Checks `leaf` against the map, then appends it. Returns its index.
    pub async fn append(&mut self, tx: &mut PgConnection, leaf: &LogLeaf) -> ApiResult<u64> {
        let index = self.size;
        let next = self.map.applied(index, leaf).map_err(|m| {
            // The database checks should have refused this first.
            tracing::error!(?m, index, "refused a log leaf that breaks the map rules");
            ApiError::Conflict("log_rule")
        })?;
        tlog::append_leaf(&mut *tx, index, &leaf.encode()).await?;
        self.map = next;
        self.size = index + 1;
        self.closed = matches!(leaf, LogLeaf::MapRoot { .. });
        Ok(index)
    }

    /// Appends the MapRoot that closes the current batch. Returns the
    /// checkpoint size it makes.
    pub async fn close_batch(&mut self, tx: &mut PgConnection) -> ApiResult<u64> {
        let leaf = LogLeaf::MapRoot { root: self.map.root(), covers: self.size };
        self.append(tx, &leaf).await?;
        Ok(self.size)
    }

    /// Call once the transaction committed.
    pub fn committed(mut self) {
        let changed = self.size != self.g.size;
        self.g.size = self.size;
        self.g.closed = self.closed;
        self.g.map = self.map.clone();
        if changed && self.closed {
            let size = self.size;
            let snap = self.map.clone();
            self.g.snapshots.insert(size, snap);
            prune(&mut self.g);
        }
    }
}
