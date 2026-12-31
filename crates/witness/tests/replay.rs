//! Replaying the public checkpoint to a witness (no log key, no auth needed)
//! must not make it write to disk each time (review REV-13).

use sealstone_core::crypto::SigningKey;
use sealstone_core::merkle::root;
use sealstone_core::note::{AddCheckpoint, Checkpoint, NoteVerifier, VerifierKind, sign_checkpoint};
use sealstone_witness::{LogConfig, SAME_TREE_MIN_SECS, SqliteStore, Store, Witness};

const ORIGIN: &str = "drive.example.com/sealstone-log";

#[test]
fn replaying_the_public_checkpoint_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("w.db");
    let log = SigningKey::from_seed([7; 32]);
    let logcfg = LogConfig { origin: ORIGIN.into(), keys: vec![NoteVerifier::new(ORIGIN, log.public(), VerifierKind::Ed25519).unwrap()], audit: None };
    let w = Witness::new("w.example/a", SigningKey::from_seed([9; 32]), None, vec![logcfg], SqliteStore::create(&path).unwrap()).unwrap();

    let leaves: Vec<_> = (0..5u64).map(|i| sealstone_core::merkle::leaf_hash(&i.to_be_bytes())).collect();
    let note = sign_checkpoint(&Checkpoint { origin: ORIGIN.into(), size: 5, root: root(&leaves) }, ORIGIN, &log).unwrap().to_string();
    let first = AddCheckpoint { old_size: 0, proof: vec![], checkpoint: note.clone() }.to_body();
    let r = w.add_checkpoint(first.as_bytes(), 1000);
    assert_eq!(r.status, 200);
    let first_sig = r.body;

    // Within the window every replay still gets a valid answer: the stored
    // cosignature, unchanged.
    let replay = AddCheckpoint { old_size: 5, proof: vec![], checkpoint: note }.to_body();
    for i in 0..500 {
        let r = w.add_checkpoint(replay.as_bytes(), 1000 + (i % SAME_TREE_MIN_SECS));
        assert_eq!(r.status, 200);
        assert_eq!(r.body, first_sig, "a replay inside the window must not re-sign with a new time");
    }
    // After the window a refresh moves the timestamp, as publishers need.
    let r = w.add_checkpoint(replay.as_bytes(), 1000 + SAME_TREE_MIN_SECS);
    assert_eq!(r.status, 200);
    assert_ne!(r.body, first_sig);
    drop(w);

    // One history row per tree, not one per refresh.
    let mut s = SqliteStore::open(&path).unwrap();
    let h = s.history(ORIGIN).unwrap();
    assert_eq!(h.len(), 1, "history: {h:?}");
    assert_eq!(s.latest(ORIGIN).unwrap().unwrap().timestamp, 1000 + SAME_TREE_MIN_SECS);
}
