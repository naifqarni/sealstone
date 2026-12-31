//! Fresh review, Dec 31: a replayed checkpoint must not grow the witness's
//! history (SEAL-66), and the trust policy must count the audit quorum (SEAL-59).

use sealstone_core::api::LogLeaf;
use sealstone_core::crypto::SigningKey;
use sealstone_core::map::{self, Map};
use sealstone_core::merkle::{consistency_proof, root};
use sealstone_core::note::{AddCheckpoint, Checkpoint, NoteVerifier, SignedNote, TrustPolicy, VerifierKind, cosign, sign_checkpoint};
use sealstone_witness::{LogConfig, SqliteStore, Witness};

const ORIGIN: &str = "drive.example.com/sealstone-log";

fn witness(dir: &std::path::Path, name: &str, seed: u8, log: &SigningKey) -> (Witness<SqliteStore>, std::path::PathBuf) {
    let path = dir.join(format!("{seed}.db"));
    let store = SqliteStore::create(&path).unwrap();
    let logcfg = LogConfig { origin: ORIGIN.into(), keys: vec![NoteVerifier::new(ORIGIN, log.public(), VerifierKind::Ed25519).unwrap()], audit: None };
    (Witness::new(name, SigningKey::from_seed([seed; 32]), None, vec![logcfg], store).unwrap(), path)
}

/// Anyone (no log key, no auth) can replay the public latest checkpoint to a
/// witness: every replay is a 200, a fresh cosignature, an fsync'd write and
/// one more permanent `history` row.
#[test]
fn seal66_replayed_checkpoint_does_not_grow_witness_history() {
    let dir = tempfile::tempdir().unwrap();
    let log = SigningKey::from_seed([7; 32]);
    let (w, path) = witness(dir.path(), "w.example/a", 9, &log);
    let leaves: Vec<_> = (0..5u64).map(|i| sealstone_core::merkle::leaf_hash(&i.to_be_bytes())).collect();
    let note = sign_checkpoint(&Checkpoint { origin: ORIGIN.into(), size: 5, root: root(&leaves) }, ORIGIN, &log).unwrap().to_string();
    let first = AddCheckpoint { old_size: 0, proof: vec![], checkpoint: note.clone() }.to_body();
    assert_eq!(w.add_checkpoint(first.as_bytes(), 1000).status, 200);
    // The attacker only needs the note text (public at /log/checkpoint or the
    // witness's own GET .../checkpoint) and the size.
    let replay = AddCheckpoint { old_size: 5, proof: vec![], checkpoint: note }.to_body();
    for i in 0..500 {
        let _ = w.add_checkpoint(replay.as_bytes(), 1001 + i);
    }
    drop(w);
    let s = SqliteStore::open(&path).unwrap();
    let h = s.history(ORIGIN).unwrap();
    println!("history rows after 500 unauthenticated replays: {}", h.len());
    assert!(h.len() <= 2, "500 unauthenticated replays left {} permanent history rows", h.len());
}

/// A 3-of-3 policy with one auditor and audit_quorum 1 reports
/// colluders_tolerated() == 2, yet ONE colluding witness (the auditor) lets
/// the server publish a map that hides a space's newest entry (say, a
/// removal): no fork is needed, so the honest plain witnesses cosign it.
#[test]
fn seal59_colluders_tolerated_counts_the_audit_quorum() {
    let dir = tempfile::tempdir().unwrap();
    let log = SigningKey::from_seed([7; 32]);
    let (w1, _) = witness(dir.path(), "w1.example/a", 11, &log);
    let (w2, _) = witness(dir.path(), "w2.example/a", 12, &log);
    let auditor = SigningKey::from_seed([13; 32]);

    let space = [5u8; 32];
    let e0 = LogLeaf::Entry { space, seq: 0, entry_hash: [1; 32], epoch: 0 };
    let e1 = LogLeaf::Entry { space, seq: 1, entry_hash: [2; 32], epoch: 1 }; // the removal
    let mut lying = Map::default();
    lying.apply(0, &e0).unwrap(); // deliberately leave e1 out
    let mr = LogLeaf::MapRoot { root: lying.root(), covers: 2 };
    let raw: Vec<Vec<u8>> = vec![e0.encode(), e1.encode(), mr.encode()];
    let hashes: Vec<_> = raw.iter().map(|b| sealstone_core::merkle::leaf_hash(b)).collect();
    // An honest auditor would refuse this log:
    let mut a = map::Auditor::default();
    assert!(a.push(&raw[0]).is_ok() && a.push(&raw[1]).is_ok());
    assert!(a.push(&raw[2]).is_err());

    let cp = Checkpoint { origin: ORIGIN.into(), size: 3, root: root(&hashes) };
    let signed = sign_checkpoint(&cp, ORIGIN, &log).unwrap();
    let body = AddCheckpoint { old_size: 0, proof: consistency_proof(&hashes, 0), checkpoint: signed.to_string() }.to_body();
    let now = 10_000;
    let mut full = signed.clone();
    for w in [&w1, &w2] {
        let r = w.add_checkpoint(body.as_bytes(), now);
        assert_eq!(r.status, 200);
        let lines = String::from_utf8(r.body).unwrap();
        for l in lines.lines() {
            full.sigs.push(sealstone_core::note::NoteSig::parse_line(l).unwrap());
        }
    }
    full.sigs.push(cosign(&signed.text, "aud.example/a", &auditor, now).unwrap());

    let vs = vec![
        NoteVerifier::new("w1.example/a", SigningKey::from_seed([11; 32]).public(), VerifierKind::Cosignature).unwrap(),
        NoteVerifier::new("w2.example/a", SigningKey::from_seed([12; 32]).public(), VerifierKind::Cosignature).unwrap(),
        NoteVerifier::new("aud.example/a", auditor.public(), VerifierKind::Cosignature).unwrap(),
    ];
    let policy = TrustPolicy::new(ORIGIN, NoteVerifier::new(ORIGIN, log.public(), VerifierKind::Ed25519).unwrap(), vs, 3, 3600)
        .unwrap()
        .with_auditors(vec!["aud.example/a".into()], 1);
    // Fixed means either audit quorum 1 is refused, or the policy admits that
    // no colluder is tolerated (one auditor alone can pass a lying map).
    let Ok(policy) = policy else { return };
    assert_eq!(policy.colluders_tolerated(), 0, "the policy claims colluders are tolerated, yet one colluding auditor passes a lying map");
    let v = policy.verify(&SignedNote::to_string(&full), now).unwrap();
    assert_eq!(v.checkpoint.size, 3);
    // The device then reads the map root from leaf size-1 and asks for the
    // space: the map proves next_seq = 1, i.e. the removal "doesn't exist".
    let k = map::space_key(&space);
    let got = map::verify(&lying.root(), &k, &lying.prove(&k)).unwrap();
    println!("device sees: {got:?}");
    assert!(matches!(got, Some(map::MapValue::Space { next_seq: 1, .. })));
}
