//! Fresh review, Dec 31: a replayed checkpoint must not grow the witness's
//! history (SEAL-66).

use sealstone_core::crypto::SigningKey;
use sealstone_core::merkle::root;
use sealstone_core::note::{AddCheckpoint, Checkpoint, NoteVerifier, VerifierKind, sign_checkpoint};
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
