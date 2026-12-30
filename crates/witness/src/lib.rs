//! A transparency log witness (c2sp.org/tlog-witness).
//!
//! A witness remembers, for each log it follows, the latest checkpoint it
//! cosigned. It cosigns a new checkpoint only if the log proves the new tree
//! contains the old one unchanged (an RFC 9162 consistency proof). An honest
//! witness therefore never cosigns two different histories of the same log,
//! which is what lets devices detect a server that shows people different
//! histories: each history needs a quorum of witness cosignatures, and the
//! quorums overlap.
//!
//! The protocol logic is [`Witness::add_checkpoint`], a pure function of
//! the request, the configuration and the stored state, so the rules are
//! easy to test exhaustively. [`store`] keeps the state in SQLite with
//! synchronous commits; [`server`] is the HTTP front.

pub mod config;
pub mod server;
pub mod store;

use std::collections::BTreeMap;
use std::sync::Mutex;

use sealstone_core::crypto::{Hash, MlDsa44Key, SigningKey, sha256};
use sealstone_core::merkle::{root as merkle_root, verify_consistency};
use sealstone_core::note::{
    AddCheckpoint, Checkpoint, NoteSig, NoteVerifier, SignedNote, VerifierKind, cosign,
    cosign_mldsa44, verify_sig,
};
use sealstone_witness_rules as rules;

pub use store::{SqliteStore, Store, Stored};

/// Largest request body accepted (a checkpoint with many post-quantum
/// signatures plus 63 proof hashes fits easily).
pub const MAX_BODY: usize = 256 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("configuration: {0}")]
    Config(String),
    #[error("storage: {0}")]
    Store(String),
    #[error(transparent)]
    Core(#[from] sealstone_core::Error),
}

/// One log this witness follows.
#[derive(Clone, Debug)]
pub struct LogConfig {
    pub origin: String,
    /// The log's keys. A checkpoint needs a valid signature from at least
    /// one, and none of them may be invalid.
    pub keys: Vec<NoteVerifier>,
}

/// An HTTP reply, independent of the web framework.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Reply {
    fn text(status: u16, msg: &str) -> Self {
        Reply {
            status,
            content_type: "text/plain; charset=utf-8",
            body: format!("{msg}\n").into_bytes(),
        }
    }
}

pub struct Witness<S> {
    name: String,
    key: SigningKey,
    /// Post-quantum key; when set, every cosignature is given twice (Ed25519
    /// for existing tools, ML-DSA-44 as c2sp.org/tlog-witness recommends).
    pq_key: Option<MlDsa44Key>,
    logs: BTreeMap<String, LogConfig>,
    store: Mutex<S>,
}

impl<S: Store> Witness<S> {
    pub fn new(
        name: &str,
        key: SigningKey,
        pq_key: Option<MlDsa44Key>,
        logs: Vec<LogConfig>,
        store: S,
    ) -> Result<Self, Error> {
        // Validates the name the same way note verifiers do.
        NoteVerifier::new(name, key.public(), VerifierKind::Cosignature)?;
        if let Some(k) = &pq_key {
            NoteVerifier::new_mldsa44(name, k.public())?;
        }
        let mut map = BTreeMap::new();
        for l in logs {
            if l.origin.is_empty()
                || l.origin.len() > 255
                || l.origin.contains('+')
                || l.origin
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(Error::Config(format!("invalid log origin {:?}", l.origin)));
            }
            if l.keys.is_empty() {
                return Err(Error::Config(format!("log {} has no keys", l.origin)));
            }
            for k in &l.keys {
                if k.key == key.public() || pq_key.as_ref().is_some_and(|p| k.key == p.public()) {
                    return Err(Error::Config("a log key equals the witness key".into()));
                }
            }
            if map.insert(l.origin.clone(), l).is_some() {
                return Err(Error::Config("a log is configured twice".into()));
            }
        }
        Ok(Witness {
            name: name.to_string(),
            key,
            pq_key,
            logs: map,
            store: Mutex::new(store),
        })
    }

    /// The witness's cosignature verifier key (vkey), to put in trust policies.
    pub fn verifiers(&self) -> Vec<NoteVerifier> {
        let mut v = vec![
            NoteVerifier::new(&self.name, self.key.public(), VerifierKind::Cosignature)
                .expect("checked in new"),
        ];
        if let Some(k) = &self.pq_key {
            v.push(NoteVerifier::new_mldsa44(&self.name, k.public()).expect("checked in new"));
        }
        v
    }

    /// `POST <prefix>/add-checkpoint`, exactly as c2sp.org/tlog-witness
    /// specifies, including its status codes. `now` is POSIX seconds.
    pub fn add_checkpoint(&self, body: &[u8], now: u64) -> Reply {
        if body.len() > MAX_BODY {
            return Reply::text(413, "request too large");
        }
        let Ok(body) = std::str::from_utf8(body) else {
            return Reply::text(400, "request is not UTF-8");
        };
        let req = match AddCheckpoint::parse(body) {
            Ok(r) => r,
            Err(e) => return Reply::text(400, &format!("malformed request: {e}")),
        };
        let note = match SignedNote::parse(&req.checkpoint) {
            Ok(n) => n,
            Err(e) => return Reply::text(400, &format!("malformed checkpoint note: {e}")),
        };
        if !strict_checkpoint_text(&note.text) {
            return Reply::text(400, "malformed checkpoint text");
        }
        let cp = match Checkpoint::parse_body(&note.text) {
            Ok(c) => c,
            Err(e) => return Reply::text(400, &format!("malformed checkpoint: {e}")),
        };
        let Some(log) = self.logs.get(&cp.origin) else {
            return Reply::text(404, "unknown log origin");
        };

        // Signatures: ignore unknown keys; every line under a known key must
        // verify; at least one must.
        let mut log_sigs: Vec<NoteSig> = Vec::new();
        for sig in &note.sigs {
            let Some(v) = log
                .keys
                .iter()
                .find(|k| k.name == sig.name && k.key_id() == sig.key_id)
            else {
                continue;
            };
            if verify_sig(&note.text, sig, v).is_err() {
                return Reply::text(403, "a signature from a known log key does not verify");
            }
            if !log_sigs.contains(sig) {
                log_sigs.push(sig.clone());
            }
        }
        if log_sigs.is_empty() {
            return Reply::text(403, "checkpoint is not signed by the log");
        }

        // From here to the end, the stored state may not change under us
        // (the rollback race in the spec). The store also checks the old
        // size again inside its own transaction.
        let mut store = match self.store.lock() {
            Ok(s) => s,
            Err(_) => return Reply::text(500, "internal error"),
        };
        let prev = match store.latest(&cp.origin) {
            Ok(p) => p,
            Err(_) => return Reply::text(500, "storage error"),
        };
        // The decision itself is the Verus-verified rule
        // (crates/witness-rules): it never cosigns a fork.
        let head = prev.as_ref().map(|p| rules::Head {
            size: p.size,
            root: p.root,
            timestamp: p.timestamp,
        });
        let proof_verifies = match &prev {
            // The proof is always checked from the size and root *we*
            // stored, never from anything the request claims.
            Some(p) => verify_consistency(p.size, cp.size, &p.root, &cp.root, &req.proof).is_ok(),
            None => false,
        };
        let rreq = rules::Request {
            old_size: req.old_size,
            size: cp.size,
            root: cp.root,
            has_proof: !req.proof.is_empty(),
            root_is_empty_tree: cp.root == merkle_root(&[]),
            proof_verifies,
        };
        let ts = match rules::decide(head, rreq, now) {
            rules::Decision::Cosign { timestamp } => timestamp,
            rules::Decision::ClockBehind => {
                eprintln!(
                    "sealstone-witness: ERROR: the system clock ({now}) is behind the last cosignature for {} ({}); refusing to sign until the clock is fixed",
                    cp.origin,
                    prev.as_ref().map_or(0, |p| p.timestamp)
                );
                return Reply::text(503, "witness clock is behind its last signature; try later");
            }
            rules::Decision::BadRequest => {
                return Reply::text(400, "old size is larger than the checkpoint size");
            }
            rules::Decision::Conflict { size } => {
                return Reply {
                    status: 409,
                    content_type: "text/x.tlog.size",
                    body: format!("{size}\n").into_bytes(),
                };
            }
            rules::Decision::Unprocessable => {
                // Validly signed but not consistent with what we cosigned:
                // keep it as evidence of log misbehaviour.
                let why = if cp.size == 0 && !rreq.root_is_empty_tree {
                    "a size-zero checkpoint must have the empty tree's root"
                } else if prev.is_none() {
                    "no consistency proof is expected from size zero"
                } else {
                    "consistency proof does not verify"
                };
                let _ = store.record_evidence(&cp.origin, body, why, now);
                return Reply::text(422, why);
            }
        };
        let mut ours = match cosign(&note.text, &self.name, &self.key, ts) {
            Ok(s) => vec![s],
            Err(_) => return Reply::text(500, "internal error"),
        };
        if let Some(k) = &self.pq_key {
            // Checkpoints the binary format can't express (an origin over
            // 255 bytes) get only the Ed25519 line.
            if let Ok(s) = cosign_mldsa44(&note.text, &self.name, k, ts) {
                ours.push(s);
            }
        }
        let mut kept = SignedNote {
            text: note.text.clone(),
            sigs: log_sigs,
        };
        kept.sigs.extend(ours.iter().cloned());
        let new = Stored {
            size: cp.size,
            root: cp.root,
            timestamp: ts,
            note: kept.to_string(),
        };
        match store.update(&cp.origin, prev.as_ref().map(|p| p.size), &new) {
            Ok(true) => {}
            Ok(false) => return Reply::text(409, "concurrent update"),
            Err(_) => return Reply::text(500, "storage error"),
        }
        drop(store);
        Reply {
            status: 200,
            content_type: "text/plain; charset=utf-8",
            body: ours
                .iter()
                .map(|s| s.line())
                .collect::<String>()
                .into_bytes(),
        }
    }

    /// `GET <prefix>/<hex sha256(origin)>/checkpoint`: the latest
    /// checkpoint this witness cosigned for that log.
    pub fn get_checkpoint(&self, origin_hash: &str) -> Reply {
        let Some(log) = self
            .logs
            .keys()
            .find(|o| hex::encode(sha256(o.as_bytes())) == origin_hash)
        else {
            return Reply::text(404, "unknown log");
        };
        let Ok(mut store) = self.store.lock() else {
            return Reply::text(500, "internal error");
        };
        match store.latest(log) {
            Ok(Some(s)) => Reply {
                status: 200,
                content_type: "text/plain; charset=utf-8",
                body: s.note.into_bytes(),
            },
            Ok(None) => Reply::text(404, "no checkpoint cosigned for this log yet"),
            Err(_) => Reply::text(500, "storage error"),
        }
    }

    pub fn logs(&self) -> impl Iterator<Item = &LogConfig> {
        self.logs.values()
    }
}

/// Checkpoint text lines must all be non-empty (c2sp.org/tlog-checkpoint:
/// at least three lines, extension lines non-empty).
fn strict_checkpoint_text(text: &str) -> bool {
    let Some(body) = text.strip_suffix('\n') else {
        return false;
    };
    let lines: Vec<&str> = body.split('\n').collect();
    lines.len() >= 3 && lines.iter().all(|l| !l.is_empty())
}

/// Hash type re-exported for the store.
pub type RootHash = Hash;

#[cfg(test)]
mod tests;
