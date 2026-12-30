//! Auditing mode: the witness replays the log's leaves and refuses a log
//! that breaks Sealstone's rules (finding SEAL-29).

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use sealstone_core::api::LogLeaf;
use sealstone_core::map::Map;
use sealstone_core::merkle::{consistency_proof, leaf_hash, root};
use sealstone_core::note::sign_checkpoint;

const ORIGIN: &str = "drive.example.com/sealstone-log";
const WNAME: &str = "witness.example.org/auditor";

/// Serves a log's leaves the way the server's `GET /log/leaves` does.
struct Source {
    leaves: Mutex<Vec<Vec<u8>>>,
    batch: usize,
    fail: std::sync::atomic::AtomicBool,
    fetched: AtomicUsize,
}

impl Source {
    fn new(leaves: Vec<Vec<u8>>, batch: usize) -> Arc<Self> {
        Arc::new(Source { leaves: Mutex::new(leaves), batch, fail: false.into(), fetched: AtomicUsize::new(0) })
    }
}

impl audit::LeafSource for Source {
    fn fetch(&self, start: u64, end: u64) -> Result<Vec<Vec<u8>>, String> {
        if self.fail.load(Ordering::SeqCst) {
            return Err("connection refused".into());
        }
        let l = self.leaves.lock().unwrap();
        let end = (end as usize).min(l.len()).min(start as usize + self.batch);
        let out: Vec<_> = l.get(start as usize..end).unwrap_or_default().to_vec();
        self.fetched.fetch_add(out.len(), Ordering::SeqCst);
        Ok(out)
    }
}

/// A log builder that writes honest leaves (with a MapRoot where asked).
#[derive(Default)]
struct Log {
    leaves: Vec<Vec<u8>>,
    map: Map,
    seq: BTreeMap<u8, u64>,
}

impl Log {
    fn push(&mut self, leaf: LogLeaf) {
        let i = self.leaves.len() as u64;
        let _ = self.map.apply(i, &leaf);
        self.leaves.push(leaf.encode());
    }
    fn entry(&mut self, space: u8) {
        let seq = self.seq.entry(space).or_insert(0);
        let leaf = LogLeaf::Entry { space: [space; 32], seq: *seq, entry_hash: [space ^ (*seq as u8); 32], epoch: 0 };
        *seq += 1;
        self.push(leaf);
    }
    fn map_root(&mut self) {
        let covers = self.leaves.len() as u64;
        self.push(LogLeaf::MapRoot { root: self.map.root(), covers });
    }
    fn hashes(&self) -> Vec<Hash> {
        self.leaves.iter().map(|b| leaf_hash(b)).collect()
    }
}

struct T {
    log_key: SigningKey,
    path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn setup() -> T {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    SqliteStore::create(&path).unwrap();
    T { log_key: SigningKey::from_seed([7; 32]), path, _dir: dir }
}

impl T {
    fn witness(&self, source: Option<Arc<Source>>) -> Witness<SqliteStore> {
        let cfg = LogConfig {
            origin: ORIGIN.into(),
            keys: vec![NoteVerifier::new(ORIGIN, self.log_key.public(), VerifierKind::Ed25519).unwrap()],
            audit: source.map(|s| s as Arc<dyn audit::LeafSource>),
        };
        Witness::new(WNAME, SigningKey::from_seed([9; 32]), None, vec![cfg], SqliteStore::open(&self.path).unwrap()).unwrap()
    }
    fn req(&self, old: usize, new: usize, h: &[Hash]) -> Vec<u8> {
        let cp = Checkpoint { origin: ORIGIN.into(), size: new as u64, root: root(&h[..new]) };
        let note = sign_checkpoint(&cp, ORIGIN, &self.log_key).unwrap().to_string();
        AddCheckpoint { old_size: old as u64, proof: consistency_proof(&h[..new], old), checkpoint: note }.to_body().into_bytes()
    }
}

fn audited(w: &Witness<SqliteStore>) -> i64 {
    w.with_store(|s| s.conn_for_tests().query_row("SELECT count(*) FROM audit_leaf", [], |r| r.get(0)).unwrap())
}

fn body(r: &Reply) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

/// An honest log of `n` rounds; each round adds two entries and a MapRoot.
fn honest(rounds: usize) -> Log {
    let mut l = Log::default();
    for r in 0..rounds {
        l.entry(1);
        l.entry(2 + (r % 3) as u8);
        l.map_root();
    }
    l
}

#[test]
fn honest_log_is_cosigned_and_audited_incrementally() {
    let t = setup();
    let log = honest(4);
    let h = log.hashes();
    let src = Source::new(log.leaves.clone(), 2);
    let w = t.witness(Some(src.clone()));
    let r = w.add_checkpoint(&t.req(0, 3, &h), 1000);
    assert_eq!(r.status, 200, "{}", body(&r));
    let r = w.add_checkpoint(&t.req(3, 9, &h), 1001);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert_eq!(src.fetched.load(Ordering::SeqCst), 9, "each leaf fetched once");
    assert_eq!(audited(&w), 9);
    drop(w);

    // After a restart the state is replayed from disk: only new leaves are
    // fetched.
    let w = t.witness(Some(src.clone()));
    let r = w.add_checkpoint(&t.req(9, 12, &h), 1002);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert_eq!(src.fetched.load(Ordering::SeqCst), 12);
    // The same checkpoint again needs nothing new.
    assert_eq!(w.add_checkpoint(&t.req(12, 12, &h), 1003).status, 200);
    assert_eq!(src.fetched.load(Ordering::SeqCst), 12);
}

#[test]
fn checkpoint_not_ending_on_the_map_root_is_refused_for_good() {
    let t = setup();
    let mut log = honest(1);
    log.entry(5);
    let h = log.hashes();
    let w = t.witness(Some(Source::new(log.leaves.clone(), 100)));
    let r = w.add_checkpoint(&t.req(0, 4, &h), 1000);
    assert_eq!(r.status, 422, "{}", body(&r));
    assert!(body(&r).contains("map root"));
    // Refused for good, even for a checkpoint that would be fine, and
    // across restarts.
    let r = w.add_checkpoint(&t.req(0, 3, &h), 1001);
    assert_eq!(r.status, 422);
    drop(w);
    let w = t.witness(Some(Source::new(log.leaves.clone(), 100)));
    assert_eq!(w.add_checkpoint(&t.req(0, 3, &h), 1002).status, 422);
    assert!(w.with_store(|s| s.evidence_count().unwrap()) >= 1);
}

#[test]
fn hidden_entry_and_wrong_map_root_are_misbehavior() {
    // A space's entry skipped (a hidden member removal shows up as a gap).
    let t = setup();
    let mut log = honest(1);
    log.push(LogLeaf::Entry { space: [1; 32], seq: 3, entry_hash: [0; 32], epoch: 0 });
    log.map_root();
    let h = log.hashes();
    let w = t.witness(Some(Source::new(log.leaves.clone(), 100)));
    let r = w.add_checkpoint(&t.req(0, h.len(), &h), 1000);
    assert_eq!(r.status, 422, "{}", body(&r));

    // A MapRoot that doesn't commit to the real map.
    let t = setup();
    let mut log = honest(1);
    log.entry(4);
    log.push(LogLeaf::MapRoot { root: [0xaa; 32], covers: 4 });
    let h = log.hashes();
    let w = t.witness(Some(Source::new(log.leaves.clone(), 100)));
    let r = w.add_checkpoint(&t.req(0, h.len(), &h), 1000);
    assert_eq!(r.status, 422, "{}", body(&r));
    assert_eq!(audited(&w), 0);
}

#[test]
fn wrong_or_missing_leaves_are_not_evidence() {
    let t = setup();
    let log = honest(3);
    let h = log.hashes();
    // The server serves leaves that don't hash to the signed root.
    let mut forged = log.leaves.clone();
    forged[4] = LogLeaf::Entry { space: [9; 32], seq: 0, entry_hash: [9; 32], epoch: 0 }.encode();
    let src = Source::new(forged, 100);
    let w = t.witness(Some(src.clone()));
    let r = w.add_checkpoint(&t.req(0, 6, &h), 1000);
    assert_eq!(r.status, 503, "{}", body(&r));
    // Unreachable leaves: also "try later".
    src.fail.store(true, Ordering::SeqCst);
    assert_eq!(w.add_checkpoint(&t.req(0, 6, &h), 1001).status, 503);
    // Once it serves the real leaves, all is well: nothing was held against
    // the log.
    src.fail.store(false, Ordering::SeqCst);
    *src.leaves.lock().unwrap() = log.leaves.clone();
    let r = w.add_checkpoint(&t.req(0, 6, &h), 1002);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert_eq!(audited(&w), 6);
}

#[test]
fn audited_witness_never_skips_the_consistency_rules() {
    let t = setup();
    let log = honest(3);
    let h = log.hashes();
    let src = Source::new(log.leaves.clone(), 100);
    let w = t.witness(Some(src.clone()));
    assert_eq!(w.add_checkpoint(&t.req(0, 3, &h), 1000).status, 200);
    // Wrong old size: 409, no leaves fetched.
    let before = src.fetched.load(Ordering::SeqCst);
    assert_eq!(w.add_checkpoint(&t.req(0, 6, &h), 1001).status, 409);
    assert_eq!(src.fetched.load(Ordering::SeqCst), before);
    // A fork (a different history of size 6) fails the proof first.
    let other = honest(2);
    let mut o = other.leaves.clone();
    o[0] = LogLeaf::Entry { space: [7; 32], seq: 0, entry_hash: [7; 32], epoch: 0 }.encode();
    let oh: Vec<Hash> = o.iter().map(|b| leaf_hash(b)).collect();
    let mut body_ = t.req(3, 6, &oh);
    // Use the real proof shape but a forked tree: the proof can't verify.
    assert_eq!(w.add_checkpoint(&body_, 1002).status, 422);
    body_.clear();
    assert_eq!(src.fetched.load(Ordering::SeqCst), before);
}

#[test]
fn turning_auditing_on_later_checks_the_history_already_cosigned() {
    let t = setup();
    let log = honest(4);
    let h = log.hashes();
    let w = t.witness(None);
    assert_eq!(w.add_checkpoint(&t.req(0, 6, &h), 1000).status, 200);
    drop(w);

    // The server now serves a different first six leaves that still form a
    // valid log ending at the new root? It can't: the leaves must hash to
    // the root we cosigned before. Forged early leaves are refused.
    let mut forged = log.leaves.clone();
    forged[1] = LogLeaf::Entry { space: [8; 32], seq: 0, entry_hash: [8; 32], epoch: 0 }.encode();
    let src = Source::new(forged, 100);
    let w = t.witness(Some(src.clone()));
    assert_eq!(w.add_checkpoint(&t.req(6, 12, &h), 1001).status, 503);
    *src.leaves.lock().unwrap() = log.leaves.clone();
    let r = w.add_checkpoint(&t.req(6, 12, &h), 1002);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert_eq!(audited(&w), 12);
}

#[test]
fn tampered_audit_database_is_refused_at_start() {
    let t = setup();
    let log = honest(2);
    let h = log.hashes();
    let w = t.witness(Some(Source::new(log.leaves.clone(), 100)));
    assert_eq!(w.add_checkpoint(&t.req(0, 6, &h), 1000).status, 200);
    drop(w);
    let mut s = SqliteStore::open(&t.path).unwrap();
    // The append-only triggers refuse edits...
    assert!(s.conn_for_tests().execute("UPDATE audit_leaf SET bytes = x'00' WHERE idx = 1", []).is_err());
    assert!(s.conn_for_tests().execute("DELETE FROM audit_leaf WHERE idx = 5", []).is_err());
    drop(s);
    // ...and a hand-made row past the cosigned size stops the witness.
    let mut s = SqliteStore::open(&t.path).unwrap();
    s.conn_for_tests().execute("INSERT INTO audit_leaf (origin, idx, bytes) VALUES (?1, 6, x'00')", [ORIGIN]).unwrap();
    drop(s);
    let cfg = LogConfig {
        origin: ORIGIN.into(),
        keys: vec![NoteVerifier::new(ORIGIN, t.log_key.public(), VerifierKind::Ed25519).unwrap()],
        audit: Some(Source::new(log.leaves.clone(), 100) as Arc<dyn audit::LeafSource>),
    };
    assert!(Witness::new(WNAME, SigningKey::from_seed([9; 32]), None, vec![cfg], SqliteStore::open(&t.path).unwrap()).is_err());
}

#[test]
fn http_leaf_source_sends_the_token_and_reads_batches() {
    use axum::extract::{RawQuery, State};
    use axum::http::{HeaderMap, StatusCode};
    use sealstone_core::api::{LeafBatch, LeafBytes};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef-token";
    async fn leaves(State(l): State<Arc<Vec<Vec<u8>>>>, h: HeaderMap, RawQuery(q): RawQuery) -> Result<Vec<u8>, StatusCode> {
        if h.get("authorization").and_then(|v| v.to_str().ok()) != Some(&format!("Bearer {TOKEN}")) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let q = q.unwrap_or_default();
        let get = |k: &str| q.split('&').find_map(|kv| kv.strip_prefix(k)?.strip_prefix('=')?.parse::<usize>().ok()).ok_or(StatusCode::BAD_REQUEST);
        let (start, end) = (get("start")?, get("end")?);
        // Caps batches at 4, like a server with a small limit.
        let end = end.min(l.len()).min(start + 4);
        let batch = LeafBatch { leaves: l[start..end].iter().map(|b| LeafBytes(b.clone())).collect() };
        Ok(sealstone_core::fixed::encode(&batch))
    }

    let log = honest(5);
    let h = log.hashes();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().route("/api/v1/log/leaves", axum::routing::get(leaves)).with_state(Arc::new(log.leaves.clone()));
    rt.spawn(async move { axum::serve(listener, app).await.unwrap() });
    let url = format!("http://127.0.0.1:{}/api/v1/log/leaves", addr.port());

    let t = setup();
    let mk = |token: Option<&str>| {
        let src = audit::HttpLeafSource::new(&url, token.map(|s| zeroize::Zeroizing::new(s.to_string()))).unwrap();
        let cfg = LogConfig {
            origin: ORIGIN.into(),
            keys: vec![NoteVerifier::new(ORIGIN, t.log_key.public(), VerifierKind::Ed25519).unwrap()],
            audit: Some(Arc::new(src) as Arc<dyn audit::LeafSource>),
        };
        Witness::new(WNAME, SigningKey::from_seed([9; 32]), None, vec![cfg], SqliteStore::open(&t.path).unwrap()).unwrap()
    };
    // Without the token the server says 401: "try later", nothing held
    // against the log.
    let w = mk(None);
    assert_eq!(w.add_checkpoint(&t.req(0, 15, &h), 1000).status, 503);
    assert_eq!(w.with_store(|s| s.evidence_count().unwrap()), 0);
    assert_eq!(w.with_store(|s| s.misbehaved(ORIGIN).unwrap()), None);
    drop(w);
    let w = mk(Some(TOKEN));
    let r = w.add_checkpoint(&t.req(0, 15, &h), 1001);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert_eq!(audited(&w), 15);

    // Tokens never go over plain http to the internet; a private network
    // (a compose service name, a private address) is allowed.
    assert!(audit::HttpLeafSource::new("http://drive.example.com/api/v1/log/leaves", None).is_err());
    assert!(audit::HttpLeafSource::new("http://8.8.8.8/api/v1/log/leaves", None).is_err());
    assert!(audit::HttpLeafSource::new("http://server:8080/api/v1/log/leaves", None).is_ok());
    assert!(audit::HttpLeafSource::new("http://10.1.2.3:8080/api/v1/log/leaves", None).is_ok());
    assert!(audit::HttpLeafSource::new("http://user@server/api/v1/log/leaves", None).is_err());
    assert!(audit::HttpLeafSource::new("https://drive.example.com/api/v1/log/leaves?x=1", None).is_err());
    assert!(audit::HttpLeafSource::new("https://drive.example.com/api/v1/log/leaves", None).is_ok());
}

#[test]
fn audit_token_config() {
    let log = SigningKey::from_seed([7; 32]);
    let vkey = NoteVerifier::new(ORIGIN, log.public(), VerifierKind::Ed25519).unwrap().to_vkey();
    let cfg = |extra: &str| {
        format!(
            "name = \"{WNAME}\"\nkey_file = \"k\"\ndatabase = \"d\"\n[[log]]\norigin = \"{ORIGIN}\"\nkeys = [\"{vkey}\"]\naudit_url = \"http://server:8080/api/v1/log/leaves\"\n{extra}"
        )
    };
    let f = config::File::parse(&cfg("audit_token = \"0123456789abcdef0123456789abcdef\"\n")).unwrap();
    assert!(!format!("{f:?}").contains("0123456789abcdef"), "the token is never printed");
    assert!(f.log_configs().unwrap()[0].audit.is_some());
    assert!(config::File::parse(&cfg("audit_token = \"short\"\n")).unwrap().log_configs().is_err());

    // A config holding a token must be private.
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("w.toml");
    std::fs::write(&p, cfg("audit_token = \"0123456789abcdef0123456789abcdef\"\n")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(config::File::load(&p).is_err());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(config::File::load(&p).is_ok());
}
