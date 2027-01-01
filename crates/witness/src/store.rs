//! Witness state: the latest cosigned checkpoint per log.
//!
//! Losing or rolling back this state is the one thing that can make an
//! honest witness cosign a fork, so the SQLite store:
//! * commits every update with `synchronous=FULL` before the cosignature is
//!   returned;
//! * moves a log's state forward only with a compare-and-set on the old
//!   size, inside an IMMEDIATE transaction;
//! * refuses to open a database it didn't create (`open` vs `create`), so a
//!   lost file isn't silently replaced by an empty one;
//! * keeps a history row for every cosignature (an append-only audit trail)
//!   and the evidence of every validly signed but inconsistent checkpoint.

use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::{Error, RootHash};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    pub size: u64,
    pub root: RootHash,
    /// Timestamp of our cosignature.
    pub timestamp: u64,
    /// The cosigned checkpoint note (log signatures plus ours).
    pub note: String,
}

pub trait Store: Send {
    fn latest(&mut self, origin: &str) -> Result<Option<Stored>, Error>;
    /// Moves `origin` from `old_size` (None: never cosigned) to `new`
    /// atomically. Returns false, changing nothing, if the stored size is
    /// no longer `old_size`.
    fn update(&mut self, origin: &str, old_size: Option<u64>, new: &Stored) -> Result<bool, Error>;
    fn record_evidence(&mut self, origin: &str, request: &str, reason: &str, now: u64) -> Result<(), Error>;

    // Auditing mode (see crate::audit). Verified leaves are the log's leaves
    // [0, n) checked against a signed checkpoint; staged leaves follow them
    // and are not yet checked.
    fn audit_leaves(&mut self, origin: &str) -> Result<Vec<Vec<u8>>, Error>;
    fn staged_leaves(&mut self, origin: &str) -> Result<Vec<Vec<u8>>, Error>;
    fn stage_leaves(&mut self, origin: &str, start: u64, leaves: &[Vec<u8>]) -> Result<(), Error>;
    fn clear_staged(&mut self, origin: &str) -> Result<(), Error>;
    /// In one transaction: staged leaves below `new.size` become verified,
    /// and the head moves from `old_size` to `new` (compare-and-set).
    fn commit_audited(&mut self, origin: &str, old_size: Option<u64>, new: &Stored) -> Result<bool, Error>;
    fn misbehaved(&mut self, origin: &str) -> Result<Option<String>, Error>;
    fn mark_misbehaved(&mut self, origin: &str, reason: &str, now: u64) -> Result<(), Error>;
}

/// History rows keep only the UTC day of a cosignature: the trail of which
/// tree was cosigned, in order, stays, without showing the hour the log
/// grew (which, with the leaves, would show when each space changed). The
/// latest checkpoint keeps its exact, signed timestamp.
pub fn history_day(timestamp: u64) -> u64 {
    timestamp - timestamp % 86_400
}

/// Bounds the evidence table so a misbehaving log can't fill the disk.
const MAX_EVIDENCE_ROWS: i64 = 10_000;
const SCHEMA_VERSION: i64 = 1;

pub struct SqliteStore {
    conn: Connection,
}

fn e(err: rusqlite::Error) -> Error {
    Error::Store(err.to_string())
}

impl SqliteStore {
    /// Creates a new state database. Fails if the file exists.
    pub fn create(path: &Path) -> Result<Self, Error> {
        if path.exists() {
            return Err(Error::Store(format!("{} already exists", path.display())));
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(e)?;
        Self::pragmas(&conn)?;
        conn.execute_batch(
            "BEGIN;
             CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
             CREATE TABLE checkpoint (
               origin TEXT PRIMARY KEY,
               size INTEGER NOT NULL CHECK (size >= 0),
               root BLOB NOT NULL CHECK (length(root) = 32),
               timestamp INTEGER NOT NULL,
               note TEXT NOT NULL
             ) STRICT;
             CREATE TABLE history (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               origin TEXT NOT NULL, size INTEGER NOT NULL, root BLOB NOT NULL, timestamp INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE audit_leaf (
               origin TEXT NOT NULL, idx INTEGER NOT NULL, bytes BLOB NOT NULL, PRIMARY KEY (origin, idx)
             ) STRICT;
             CREATE TABLE audit_staged (
               origin TEXT NOT NULL, idx INTEGER NOT NULL, bytes BLOB NOT NULL, PRIMARY KEY (origin, idx)
             ) STRICT;
             -- A log found misbehaving is refused for good.
             CREATE TABLE misbehaved (origin TEXT PRIMARY KEY, reason TEXT NOT NULL, found INTEGER NOT NULL) STRICT;
             CREATE TRIGGER misbehaved_sticky_u BEFORE UPDATE ON misbehaved
               BEGIN SELECT RAISE(ABORT, 'misbehaviour records are permanent'); END;
             CREATE TRIGGER misbehaved_sticky_d BEFORE DELETE ON misbehaved
               BEGIN SELECT RAISE(ABORT, 'misbehaviour records are permanent'); END;
             CREATE TRIGGER audit_leaf_append_only_u BEFORE UPDATE ON audit_leaf
               BEGIN SELECT RAISE(ABORT, 'verified leaves are append-only'); END;
             CREATE TRIGGER audit_leaf_append_only_d BEFORE DELETE ON audit_leaf
               BEGIN SELECT RAISE(ABORT, 'verified leaves are append-only'); END;
             CREATE TABLE evidence (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               origin TEXT NOT NULL, received INTEGER NOT NULL, reason TEXT NOT NULL, request TEXT NOT NULL
             ) STRICT;
             -- Sizes may never shrink, whatever code runs.
             CREATE TRIGGER checkpoint_monotonic BEFORE UPDATE ON checkpoint
               WHEN NEW.size < OLD.size OR (NEW.size = OLD.size AND NEW.root != OLD.root)
               BEGIN SELECT RAISE(ABORT, 'witness state may not roll back'); END;
             CREATE TRIGGER checkpoint_no_delete BEFORE DELETE ON checkpoint
               BEGIN SELECT RAISE(ABORT, 'witness state may not be deleted'); END;
             CREATE TRIGGER history_append_only_u BEFORE UPDATE ON history
               BEGIN SELECT RAISE(ABORT, 'history is append-only'); END;
             CREATE TRIGGER history_append_only_d BEFORE DELETE ON history
               BEGIN SELECT RAISE(ABORT, 'history is append-only'); END;
             COMMIT;",
        )
        .map_err(e)?;
        conn.execute("INSERT INTO meta (key, value) VALUES ('schema', ?1)", params![SCHEMA_VERSION.to_string()]).map_err(e)?;
        Ok(SqliteStore { conn })
    }

    /// Opens an existing state database. Fails if it doesn't exist.
    pub fn open(path: &Path) -> Result<Self, Error> {
        if !path.exists() {
            return Err(Error::Store(format!(
                "{} does not exist. If this is a new witness, run `sealstone-witness init`. If the file was lost, do NOT re-create it with the same key: generate a new key and tell the log operators.",
                path.display()
            )));
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(e)?;
        Self::pragmas(&conn)?;
        let v: String = conn.query_row("SELECT value FROM meta WHERE key = 'schema'", [], |r| r.get(0)).map_err(e)?;
        if v != SCHEMA_VERSION.to_string() {
            return Err(Error::Store(format!("unsupported state schema {v}")));
        }
        let ok: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).map_err(e)?;
        if ok != "ok" {
            return Err(Error::Store(format!("state database is corrupt: {ok}")));
        }
        Ok(SqliteStore { conn })
    }

    fn pragmas(conn: &Connection) -> Result<(), Error> {
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;").map_err(e)?;
        // Another process holding the same database would defeat the
        // in-process lock; take an exclusive lock for our lifetime.
        conn.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE; COMMIT;").map_err(e)?;
        Ok(())
    }

    /// The witness's whole cosigning history for a log (for auditors).
    pub fn history(&self, origin: &str) -> Result<Vec<(u64, RootHash, u64)>, Error> {
        let mut st = self.conn.prepare("SELECT size, root, timestamp FROM history WHERE origin = ?1 ORDER BY id").map_err(e)?;
        let rows = st
            .query_map(params![origin], |r| {
                let root: Vec<u8> = r.get(1)?;
                Ok((r.get::<_, i64>(0)? as u64, root.try_into().unwrap_or([0; 32]), r.get::<_, i64>(2)? as u64))
            })
            .map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    pub fn evidence_count(&self) -> Result<u64, Error> {
        self.conn.query_row("SELECT count(*) FROM evidence", [], |r| r.get::<_, i64>(0)).map(|n| n as u64).map_err(e)
    }
}

fn to_i64(v: u64) -> Result<i64, Error> {
    i64::try_from(v).map_err(|_| Error::Store("value out of range".into()))
}

impl Store for SqliteStore {
    fn latest(&mut self, origin: &str) -> Result<Option<Stored>, Error> {
        let row = self
            .conn
            .query_row("SELECT size, root, timestamp, note FROM checkpoint WHERE origin = ?1", params![origin], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?))
            })
            .optional()
            .map_err(e)?;
        match row {
            None => Ok(None),
            Some((size, root, ts, note)) => Ok(Some(Stored {
                size: u64::try_from(size).map_err(|_| Error::Store("negative size".into()))?,
                root: root.try_into().map_err(|_| Error::Store("bad root".into()))?,
                timestamp: u64::try_from(ts).map_err(|_| Error::Store("negative timestamp".into()))?,
                note,
            })),
        }
    }

    fn update(&mut self, origin: &str, old_size: Option<u64>, new: &Stored) -> Result<bool, Error> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(e)?;
        let changed = match old_size {
            None => tx
                .execute(
                    "INSERT INTO checkpoint (origin, size, root, timestamp, note) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (origin) DO NOTHING",
                    params![origin, to_i64(new.size)?, new.root.as_slice(), to_i64(new.timestamp)?, new.note],
                )
                .map_err(e)?,
            Some(old) => tx
                .execute(
                    "UPDATE checkpoint SET size = ?2, root = ?3, timestamp = ?4, note = ?5 WHERE origin = ?1 AND size = ?6",
                    params![origin, to_i64(new.size)?, new.root.as_slice(), to_i64(new.timestamp)?, new.note, to_i64(old)?],
                )
                .map_err(e)?,
        };
        if changed != 1 {
            return Ok(false);
        }
        // A refresh of the same tree only moves the timestamp: the history
        // keeps one row per tree, not one per refresh.
        if old_size != Some(new.size) {
            tx.execute(
                "INSERT INTO history (origin, size, root, timestamp) VALUES (?1, ?2, ?3, ?4)",
                params![origin, to_i64(new.size)?, new.root.as_slice(), to_i64(history_day(new.timestamp))?],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)?;
        Ok(true)
    }

    fn record_evidence(&mut self, origin: &str, request: &str, reason: &str, now: u64) -> Result<(), Error> {
        let n: i64 = self.conn.query_row("SELECT count(*) FROM evidence", [], |r| r.get(0)).map_err(e)?;
        if n >= MAX_EVIDENCE_ROWS {
            return Ok(());
        }
        self.conn
            .execute("INSERT INTO evidence (origin, received, reason, request) VALUES (?1, ?2, ?3, ?4)", params![origin, to_i64(now)?, reason, request])
            .map_err(e)?;
        Ok(())
    }

    fn audit_leaves(&mut self, origin: &str) -> Result<Vec<Vec<u8>>, Error> {
        let mut st = self.conn.prepare("SELECT idx, bytes FROM audit_leaf WHERE origin = ?1 ORDER BY idx").map_err(e)?;
        let rows = st.query_map(params![origin], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))).map_err(e)?;
        let mut out = Vec::new();
        for row in rows {
            let (idx, b) = row.map_err(e)?;
            if idx != out.len() as i64 {
                return Err(Error::Store("verified leaves have a gap".into()));
            }
            out.push(b);
        }
        Ok(out)
    }

    fn staged_leaves(&mut self, origin: &str) -> Result<Vec<Vec<u8>>, Error> {
        let mut st = self.conn.prepare("SELECT bytes FROM audit_staged WHERE origin = ?1 ORDER BY idx").map_err(e)?;
        let rows = st.query_map(params![origin], |r| r.get::<_, Vec<u8>>(0)).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    fn stage_leaves(&mut self, origin: &str, start: u64, leaves: &[Vec<u8>]) -> Result<(), Error> {
        let tx = self.conn.transaction().map_err(e)?;
        {
            let mut st = tx.prepare("INSERT INTO audit_staged (origin, idx, bytes) VALUES (?1, ?2, ?3)").map_err(e)?;
            for (i, b) in leaves.iter().enumerate() {
                st.execute(params![origin, to_i64(start + i as u64)?, b]).map_err(e)?;
            }
        }
        tx.commit().map_err(e)
    }

    fn clear_staged(&mut self, origin: &str) -> Result<(), Error> {
        self.conn.execute("DELETE FROM audit_staged WHERE origin = ?1", params![origin]).map_err(e)?;
        Ok(())
    }

    fn commit_audited(&mut self, origin: &str, old_size: Option<u64>, new: &Stored) -> Result<bool, Error> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(e)?;
        let size = to_i64(new.size)?;
        tx.execute(
            "INSERT INTO audit_leaf (origin, idx, bytes) SELECT origin, idx, bytes FROM audit_staged WHERE origin = ?1 AND idx < ?2",
            params![origin, size],
        )
        .map_err(e)?;
        tx.execute("DELETE FROM audit_staged WHERE origin = ?1 AND idx < ?2", params![origin, size]).map_err(e)?;
        let n: i64 = tx.query_row("SELECT count(*) FROM audit_leaf WHERE origin = ?1", params![origin], |r| r.get(0)).map_err(e)?;
        if n != size {
            return Ok(false);
        }
        let changed = match old_size {
            None => tx
                .execute(
                    "INSERT INTO checkpoint (origin, size, root, timestamp, note) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (origin) DO NOTHING",
                    params![origin, size, new.root.as_slice(), to_i64(new.timestamp)?, new.note],
                )
                .map_err(e)?,
            Some(old) => tx
                .execute(
                    "UPDATE checkpoint SET size = ?2, root = ?3, timestamp = ?4, note = ?5 WHERE origin = ?1 AND size = ?6",
                    params![origin, size, new.root.as_slice(), to_i64(new.timestamp)?, new.note, to_i64(old)?],
                )
                .map_err(e)?,
        };
        if changed != 1 {
            return Ok(false);
        }
        // A refresh of the same tree only moves the timestamp: the history
        // keeps one row per tree, not one per refresh.
        if old_size != Some(new.size) {
            tx.execute(
                "INSERT INTO history (origin, size, root, timestamp) VALUES (?1, ?2, ?3, ?4)",
                params![origin, size, new.root.as_slice(), to_i64(history_day(new.timestamp))?],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)?;
        Ok(true)
    }

    fn misbehaved(&mut self, origin: &str) -> Result<Option<String>, Error> {
        self.conn.query_row("SELECT reason FROM misbehaved WHERE origin = ?1", params![origin], |r| r.get(0)).optional().map_err(e)
    }

    fn mark_misbehaved(&mut self, origin: &str, reason: &str, now: u64) -> Result<(), Error> {
        self.conn
            .execute(
                "INSERT INTO misbehaved (origin, reason, found) VALUES (?1, ?2, ?3) ON CONFLICT (origin) DO NOTHING",
                params![origin, reason, to_i64(now)?],
            )
            .map_err(e)?;
        Ok(())
    }
}

#[cfg(test)]
impl SqliteStore {
    pub(crate) fn conn_for_tests(&mut self) -> &mut Connection {
        &mut self.conn
    }
}
