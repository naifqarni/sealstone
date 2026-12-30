use super::*;
use crate::mem::MemStore;
use crate::{append, root};
use sealstone_core::merkle::leaf_hash;
use sealstone_witness::{LogConfig, SqliteStore, Witness};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const ORIGIN: &str = "drive.example.com/sealstone-log";

type W = Arc<Witness<SqliteStore>>;

/// Routes requests to in-process witnesses by URL; can also simulate
/// outages and lying witnesses.
#[derive(Clone, Default)]
struct Fake {
    ws: Arc<Mutex<HashMap<String, W>>>,
    down: Arc<Mutex<Vec<String>>>,
    forge: Arc<Mutex<Vec<String>>>,
    now: u64,
}

impl WitnessTransport for Fake {
    async fn post(&self, url: &str, body: String) -> Result<Response, String> {
        let base = url.trim_end_matches("/add-checkpoint").to_string();
        if self.down.lock().unwrap().contains(&base) {
            return Err("connection refused".into());
        }
        let w = self
            .ws
            .lock()
            .unwrap()
            .get(&base)
            .cloned()
            .ok_or("no such host")?;
        let r = w.add_checkpoint(body.as_bytes(), self.now);
        let mut body = r.body;
        if self.forge.lock().unwrap().contains(&base) && r.status == 200 {
            // Flip a bit in the signature (base64 char after the key id).
            let s = String::from_utf8(body).unwrap();
            let i = s.len() - 10;
            let mut b = s.into_bytes();
            b[i] = if b[i] == b'A' { b'B' } else { b'A' };
            body = b;
        }
        Ok(Response {
            status: r.status,
            content_type: Some(r.content_type.to_string()),
            body,
        })
    }
}

#[derive(Default)]
struct State(HashMap<String, u64>);
impl WitnessState for State {
    async fn witness_size(&mut self, id: &str) -> Result<Option<u64>, Error> {
        Ok(self.0.get(id).copied())
    }
    async fn set_witness_size(&mut self, id: &str, size: u64) -> Result<(), Error> {
        self.0.insert(id.to_string(), size);
        Ok(())
    }
}

struct Env {
    log: SigningKey,
    fake: Fake,
    cfgs: Vec<WitnessConfig>,
    policy: TrustPolicy,
    _dirs: Vec<tempfile::TempDir>,
}

fn env(n: usize, quorum: usize) -> Env {
    let log = SigningKey::from_seed([3; 32]);
    let logv = NoteVerifier::new(ORIGIN, log.public(), VerifierKind::Ed25519).unwrap();
    let fake = Fake {
        now: 1_800_000_000,
        ..Default::default()
    };
    let mut cfgs = Vec::new();
    let mut dirs = Vec::new();
    for i in 0..n {
        let d = tempfile::tempdir().unwrap();
        let store = SqliteStore::create(&d.path().join("w.db")).unwrap();
        let w = Witness::new(
            &format!("w{i}.example"),
            SigningKey::from_seed([40 + i as u8; 32]),
            // Odd witnesses are post-quantum too: mixed deployments work.
            (i % 2 == 1).then(|| sealstone_core::crypto::MlDsa44Key::from_seed([60 + i as u8; 32])),
            vec![LogConfig {
                origin: ORIGIN.into(),
                keys: vec![logv.clone()],
            }],
            store,
        )
        .unwrap();
        let url = format!("https://w{i}.example/witness");
        cfgs.push(WitnessConfig {
            name: format!("w{i}.example"),
            verifiers: w.verifiers(),
            url: url.clone(),
        });
        fake.ws.lock().unwrap().insert(url, Arc::new(w));
        dirs.push(d);
    }
    let policy = TrustPolicy::new(
        ORIGIN,
        logv,
        cfgs.iter().flat_map(|c| c.verifiers.clone()).collect(),
        quorum,
        3600,
    )
    .unwrap();
    Env {
        log,
        fake,
        cfgs,
        policy,
        _dirs: dirs,
    }
}

fn publisher(e: &Env) -> Publisher<Fake> {
    Publisher::new(
        ORIGIN,
        e.log.clone(),
        e.cfgs.clone(),
        e.policy.clone(),
        e.fake.clone(),
    )
    .unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
}

fn leaves(from: u64, n: u64) -> Vec<Hash> {
    (from..from + n)
        .map(|i| leaf_hash(&i.to_be_bytes()))
        .collect()
}

#[test]
fn grows_and_meets_quorum() {
    rt().block_on(async {
        let e = env(3, 2);
        let p = publisher(&e);
        let mut nodes = MemStore::new();
        let mut st = State::default();
        let mut size = 0;
        for batch in [1u64, 5, 30, 2] {
            let (n, r) = append(&mut nodes, size, &leaves(size, batch))
                .await
                .unwrap();
            size = n;
            let rep = p
                .publish(&mut nodes, &mut st, n, r, e.fake.now)
                .await
                .unwrap();
            assert!(
                rep.outcomes
                    .iter()
                    .all(|(_, o)| matches!(o, Outcome::Cosigned { .. })),
                "{:?}",
                rep.outcomes
            );
            let v = e
                .policy
                .verify(rep.note.as_ref().unwrap(), e.fake.now)
                .unwrap();
            assert_eq!(v.checkpoint.size, n);
            assert_eq!(v.witnesses.len(), 3);
        }
        // Refreshing an unchanged tree works too.
        let r = root(&mut nodes, size).await.unwrap();
        assert!(
            p.publish(&mut nodes, &mut st, size, r, e.fake.now + 60)
                .await
                .unwrap()
                .note
                .is_some()
        );
    });
}

#[test]
fn one_witness_down_still_meets_quorum_and_catches_up_later() {
    rt().block_on(async {
        let e = env(3, 2);
        let p = publisher(&e);
        let (mut nodes, mut st) = (MemStore::new(), State::default());
        let (n, r) = append(&mut nodes, 0, &leaves(0, 10)).await.unwrap();
        p.publish(&mut nodes, &mut st, n, r, e.fake.now)
            .await
            .unwrap();
        e.fake
            .down
            .lock()
            .unwrap()
            .push("https://w1.example/witness".into());
        let (n2, r2) = append(&mut nodes, n, &leaves(n, 10)).await.unwrap();
        let rep = p
            .publish(&mut nodes, &mut st, n2, r2, e.fake.now)
            .await
            .unwrap();
        assert!(rep.note.is_some());
        assert!(matches!(rep.outcomes[1].1, Outcome::Failed(_)));
        e.fake.down.lock().unwrap().clear();
        let (n3, r3) = append(&mut nodes, n2, &leaves(n2, 3)).await.unwrap();
        let rep = p
            .publish(&mut nodes, &mut st, n3, r3, e.fake.now)
            .await
            .unwrap();
        assert!(
            matches!(rep.outcomes[1].1, Outcome::Cosigned { .. }),
            "w1 catches up from size 10: {:?}",
            rep.outcomes[1]
        );
    });
}

#[test]
fn below_quorum_is_not_served() {
    rt().block_on(async {
        let e = env(3, 2);
        let p = publisher(&e);
        e.fake.down.lock().unwrap().extend([
            "https://w0.example/witness".to_string(),
            "https://w2.example/witness".to_string(),
        ]);
        let (mut nodes, mut st) = (MemStore::new(), State::default());
        let (n, r) = append(&mut nodes, 0, &leaves(0, 4)).await.unwrap();
        let rep = p
            .publish(&mut nodes, &mut st, n, r, e.fake.now)
            .await
            .unwrap();
        assert!(rep.note.is_none());
        assert!(rep.partial.contains("w1.example"));
    });
}

#[test]
fn lost_witness_state_recovers_via_409() {
    rt().block_on(async {
        let e = env(2, 2);
        let p = publisher(&e);
        let mut nodes = MemStore::new();
        let (n, r) = append(&mut nodes, 0, &leaves(0, 17)).await.unwrap();
        p.publish(&mut nodes, &mut State::default(), n, r, e.fake.now)
            .await
            .unwrap();
        let (n2, r2) = append(&mut nodes, n, &leaves(n, 9)).await.unwrap();
        // A fresh state (we forgot what the witnesses saw): they answer 409 17, we retry.
        let rep = p
            .publish(&mut nodes, &mut State::default(), n2, r2, e.fake.now)
            .await
            .unwrap();
        assert!(rep.note.is_some(), "{:?}", rep.outcomes);
    });
}

#[test]
fn rolled_back_log_raises_alarm() {
    rt().block_on(async {
        let e = env(2, 1);
        let p = publisher(&e);
        let mut nodes = MemStore::new();
        let (n, r) = append(&mut nodes, 0, &leaves(0, 20)).await.unwrap();
        p.publish(&mut nodes, &mut State::default(), n, r, e.fake.now)
            .await
            .unwrap();
        // The database is restored from a backup with 12 leaves.
        let mut restored = MemStore::new();
        let (n12, r12) = append(&mut restored, 0, &leaves(0, 12)).await.unwrap();
        let rep = p
            .publish(&mut restored, &mut State::default(), n12, r12, e.fake.now)
            .await
            .unwrap();
        assert!(rep.note.is_none());
        assert_eq!(rep.alarms().count(), 2, "{:?}", rep.outcomes);
        // Even after growing past 20 with different leaves, the fork is caught.
        let (n25, r25) = append(&mut restored, n12, &leaves(1000, 13)).await.unwrap();
        let mut st = State::default();
        let rep = p
            .publish(&mut restored, &mut st, n25, r25, e.fake.now)
            .await
            .unwrap();
        assert!(rep.note.is_none());
        assert_eq!(rep.alarms().count(), 2, "{:?}", rep.outcomes);
    });
}

#[test]
fn forged_cosignatures_are_dropped() {
    rt().block_on(async {
        let e = env(2, 2);
        let p = publisher(&e);
        e.fake
            .forge
            .lock()
            .unwrap()
            .push("https://w0.example/witness".into());
        let (mut nodes, mut st) = (MemStore::new(), State::default());
        let (n, r) = append(&mut nodes, 0, &leaves(0, 3)).await.unwrap();
        let rep = p
            .publish(&mut nodes, &mut st, n, r, e.fake.now)
            .await
            .unwrap();
        assert!(rep.note.is_none());
        assert!(
            matches!(&rep.outcomes[0].1, Outcome::Failed(m) if m.contains("does not verify")),
            "{:?}",
            rep.outcomes[0]
        );
        assert!(!rep.partial.contains("w0.example"));
    });
}

#[test]
fn rejects_mismatched_policy() {
    let e = env(2, 2);
    let mut bad = e.policy.clone();
    bad.origin = "other/log".into();
    assert!(Publisher::new(ORIGIN, e.log.clone(), e.cfgs.clone(), bad, e.fake.clone()).is_err());
    let mut bad = e.policy.clone();
    bad.quorum = 3;
    assert!(Publisher::new(ORIGIN, e.log.clone(), e.cfgs.clone(), bad, e.fake.clone()).is_err());
    assert!(
        Publisher::new(
            ORIGIN,
            SigningKey::from_seed([1; 32]),
            e.cfgs.clone(),
            e.policy.clone(),
            e.fake.clone()
        )
        .is_err()
    );
    let mut cfgs = e.cfgs.clone();
    cfgs.pop();
    assert!(
        Publisher::new(
            ORIGIN,
            e.log.clone(),
            cfgs,
            e.policy.clone(),
            e.fake.clone()
        )
        .is_err()
    );
}
