//! Conformance tests for c2sp.org/tlog-witness add-checkpoint, one per rule.

use super::*;
use sealstone_core::merkle::{consistency_proof, leaf_hash, root};
use sealstone_core::note::{TrustPolicy, sign_checkpoint};

const ORIGIN: &str = "drive.example.com/sealstone-log";
const WNAME: &str = "witness.example.org/w1";

struct T {
    log: SigningKey,
    w: Witness<SqliteStore>,
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
}

fn setup() -> T {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let store = SqliteStore::create(&path).unwrap();
    let log = SigningKey::from_seed([7; 32]);
    let logcfg = LogConfig {
        origin: ORIGIN.into(),
        keys: vec![NoteVerifier::new(ORIGIN, log.public(), VerifierKind::Ed25519).unwrap()],
    };
    let w = Witness::new(
        WNAME,
        SigningKey::from_seed([9; 32]),
        Some(sealstone_core::crypto::MlDsa44Key::from_seed([8; 32])),
        vec![logcfg],
        store,
    )
    .unwrap();
    T {
        log,
        w,
        _dir: dir,
        path,
    }
}

fn leaves(n: usize) -> Vec<Hash> {
    (0..n)
        .map(|i| leaf_hash(&(i as u64).to_be_bytes()))
        .collect()
}

fn note(log: &SigningKey, size: usize, l: &[Hash]) -> String {
    sign_checkpoint(
        &Checkpoint {
            origin: ORIGIN.into(),
            size: size as u64,
            root: root(&l[..size]),
        },
        ORIGIN,
        log,
    )
    .unwrap()
    .to_string()
}

fn req(old: usize, new: usize, l: &[Hash], note: &str) -> Vec<u8> {
    AddCheckpoint {
        old_size: old as u64,
        proof: consistency_proof(&l[..new], old),
        checkpoint: note.to_string(),
    }
    .to_body()
    .into_bytes()
}

#[test]
fn happy_path_and_cosignature_verifies_under_client_policy() {
    let t = setup();
    let l = leaves(20);
    let n5 = note(&t.log, 5, &l);
    let r = t.w.add_checkpoint(&req(0, 5, &l, &n5), 1000);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    // The response is signature lines only; appended to the note they make
    // a checkpoint that a device's trust policy accepts.
    let full = format!("{}{}", n5, String::from_utf8(r.body).unwrap());
    let policy = TrustPolicy::new(
        ORIGIN,
        NoteVerifier::new(ORIGIN, t.log.public(), VerifierKind::Ed25519).unwrap(),
        t.w.verifiers(),
        1,
        3600,
    )
    .unwrap();
    let v = policy.verify(&full, 1000).unwrap();
    assert_eq!(v.witnessed_at, 1000);
    assert_eq!(v.checkpoint.size, 5);

    let n12 = note(&t.log, 12, &l);
    assert_eq!(t.w.add_checkpoint(&req(5, 12, &l, &n12), 1001).status, 200);
    // Same size and root again (refreshing the timestamp) is fine.
    assert_eq!(t.w.add_checkpoint(&req(12, 12, &l, &n12), 1002).status, 200);
}

#[test]
fn unknown_origin_is_404() {
    let t = setup();
    let other = SigningKey::from_seed([1; 32]);
    let cp = Checkpoint {
        origin: "evil.example/log".into(),
        size: 0,
        root: root(&[]),
    };
    let n = sign_checkpoint(&cp, "evil.example/log", &other)
        .unwrap()
        .to_string();
    let body = AddCheckpoint {
        old_size: 0,
        proof: vec![],
        checkpoint: n,
    }
    .to_body();
    assert_eq!(t.w.add_checkpoint(body.as_bytes(), 1).status, 404);
}

#[test]
fn signatures_403() {
    let t = setup();
    let l = leaves(4);
    // Signed by a key the witness doesn't trust under the right name: the
    // key id differs, so the line is "unknown" and no trusted signature remains.
    let impostor = SigningKey::from_seed([2; 32]);
    let n = note(&impostor, 4, &l);
    assert_eq!(t.w.add_checkpoint(&req(0, 4, &l, &n), 1).status, 403);
    // A line with the trusted name and key id whose signature is bad.
    let good = note(&t.log, 4, &l);
    let mut sn = SignedNote::parse(&good).unwrap();
    sn.sigs[0].sig[0] ^= 1;
    assert_eq!(
        t.w.add_checkpoint(&req(0, 4, &l, &sn.to_string()), 1)
            .status,
        403
    );
    // A good signature plus a bad one under the same trusted key: still 403.
    let mut sn2 = SignedNote::parse(&good).unwrap();
    let mut bad = sn2.sigs[0].clone();
    bad.sig[5] ^= 1;
    sn2.sigs.push(bad);
    assert_eq!(
        t.w.add_checkpoint(&req(0, 4, &l, &sn2.to_string()), 1)
            .status,
        403
    );
    // Text changed after signing.
    let tampered = good.replacen("\n4\n", "\n3\n", 1);
    assert_eq!(t.w.add_checkpoint(&req(0, 3, &l, &tampered), 1).status, 403);
    // Extra unknown signatures are ignored.
    let mut sn3 = SignedNote::parse(&good).unwrap();
    sn3.sigs.push(NoteSig {
        name: "someone.else/x".into(),
        key_id: [1, 2, 3, 4],
        sig: vec![0; 64],
    });
    assert_eq!(
        t.w.add_checkpoint(&req(0, 4, &l, &sn3.to_string()), 1)
            .status,
        200
    );
}

#[test]
fn old_size_larger_than_new_is_400() {
    let t = setup();
    let l = leaves(9);
    let n = note(&t.log, 3, &l);
    let body = AddCheckpoint {
        old_size: 5,
        proof: vec![],
        checkpoint: n,
    }
    .to_body();
    assert_eq!(t.w.add_checkpoint(body.as_bytes(), 1).status, 400);
}

#[test]
fn wrong_old_size_is_409_with_our_size() {
    let t = setup();
    let l = leaves(20);
    assert_eq!(
        t.w.add_checkpoint(&req(0, 7, &l, &note(&t.log, 7, &l)), 1)
            .status,
        200
    );
    let r =
        t.w.add_checkpoint(&req(3, 10, &l, &note(&t.log, 10, &l)), 2);
    assert_eq!(r.status, 409);
    assert_eq!(r.content_type, "text/x.tlog.size");
    assert_eq!(r.body, b"7\n");
    // Starting from 0 after we've cosigned something is also a 409 (this is
    // how a log with no memory learns our size).
    let r =
        t.w.add_checkpoint(&req(0, 10, &l, &note(&t.log, 10, &l)), 2);
    assert_eq!((r.status, r.body.as_slice()), (409, b"7\n".as_slice()));
}

#[test]
fn inconsistent_checkpoints_are_422_and_never_cosigned() {
    let t = setup();
    let l = leaves(20);
    assert_eq!(
        t.w.add_checkpoint(&req(0, 8, &l, &note(&t.log, 8, &l)), 1)
            .status,
        200
    );

    // A fork: a tree of 12 whose first 8 leaves differ.
    let mut fork = l.clone();
    fork[3] = leaf_hash(b"rewritten");
    let fork_note = note(&t.log, 12, &fork);
    let r = t.w.add_checkpoint(&req(8, 12, &fork, &fork_note), 2);
    assert_eq!(r.status, 422);
    // Same size, different root.
    let r =
        t.w.add_checkpoint(&req(8, 8, &fork, &note(&t.log, 8, &fork)), 3);
    assert_eq!(r.status, 422);
    // Wrong proof for an honest tree.
    let mut body = AddCheckpoint {
        old_size: 8,
        proof: consistency_proof(&l[..12], 8),
        checkpoint: note(&t.log, 12, &l),
    };
    body.proof[0][0] ^= 1;
    assert_eq!(t.w.add_checkpoint(body.to_body().as_bytes(), 4).status, 422);
    // Truncated proof.
    let mut body2 = AddCheckpoint {
        old_size: 8,
        proof: consistency_proof(&l[..12], 8),
        checkpoint: note(&t.log, 12, &l),
    };
    body2.proof.pop();
    assert_eq!(
        t.w.add_checkpoint(body2.to_body().as_bytes(), 4).status,
        422
    );
    // Evidence was kept, and the state did not move.
    drop(t.w);
    let s = SqliteStore::open(&t.path).unwrap();
    assert_eq!(s.evidence_count().unwrap(), 4);
    assert_eq!(s.history(ORIGIN).unwrap().len(), 1);
}

#[test]
fn proof_from_zero_must_be_empty_and_empty_tree_root_checked() {
    let t = setup();
    let l = leaves(6);
    let n = note(&t.log, 6, &l);
    let body = AddCheckpoint {
        old_size: 0,
        proof: vec![[1; 32]],
        checkpoint: n,
    }
    .to_body();
    assert_eq!(t.w.add_checkpoint(body.as_bytes(), 1).status, 422);
    let bad_empty = sign_checkpoint(
        &Checkpoint {
            origin: ORIGIN.into(),
            size: 0,
            root: [5; 32],
        },
        ORIGIN,
        &t.log,
    )
    .unwrap()
    .to_string();
    let body = AddCheckpoint {
        old_size: 0,
        proof: vec![],
        checkpoint: bad_empty,
    }
    .to_body();
    assert_eq!(t.w.add_checkpoint(body.as_bytes(), 1).status, 422);
    let good_empty = sign_checkpoint(
        &Checkpoint {
            origin: ORIGIN.into(),
            size: 0,
            root: root(&[]),
        },
        ORIGIN,
        &t.log,
    )
    .unwrap()
    .to_string();
    let body = AddCheckpoint {
        old_size: 0,
        proof: vec![],
        checkpoint: good_empty,
    }
    .to_body();
    assert_eq!(t.w.add_checkpoint(body.as_bytes(), 1).status, 200);
}

#[test]
fn malformed_requests_are_400() {
    let t = setup();
    let l = leaves(3);
    let n = note(&t.log, 3, &l);
    for body in [
        "".to_string(),
        "old 0\n".to_string(),
        format!("old 00\n\n{n}"),
        format!("old -0\n\n{n}"),
        format!("old 0 \n\n{n}"),
        format!("old 0\nnot-base64!\n\n{n}"),
        format!("old 0\n\n{}", n.replace("\n\n", "\n")),
        format!("old 0\n\n{}", n.replacen("\n3\n", "\n03\n", 1)),
        format!("old 0\n\n{}", n.replacen("\n3\n", "\n3\n\n", 1)),
        format!("old 0\n\n{}", n.trim_end()),
        format!(
            "old 0\n\n{}",
            n.replacen(ORIGIN, &format!("{ORIGIN}\u{7}"), 1)
        ),
    ] {
        let r = t.w.add_checkpoint(body.as_bytes(), 1);
        assert!(
            r.status == 400 || r.status == 403,
            "{body:?} -> {}",
            r.status
        );
        assert_ne!(r.status, 200);
    }
    assert_eq!(t.w.add_checkpoint(&[0xff, 0xfe], 1).status, 400);
    assert_eq!(t.w.add_checkpoint(&vec![b'a'; MAX_BODY + 1], 1).status, 413);
    // 64 proof lines are too many.
    let many = format!(
        "old 1\n{}\n{n}",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n".repeat(64)
    );
    assert_eq!(t.w.add_checkpoint(many.as_bytes(), 1).status, 400);
}

#[test]
fn clock_far_behind_refuses_instead_of_signing_future_times() {
    let t = setup();
    let l = leaves(5);
    let n = note(&t.log, 5, &l);
    assert_eq!(t.w.add_checkpoint(&req(0, 5, &l, &n), 10_000).status, 200);
    // Within the 5-minute allowance: signs with the last time.
    assert_eq!(t.w.add_checkpoint(&req(5, 5, &l, &n), 10_000 - 300).status, 200);
    // Further behind: refuses, and the state doesn't move.
    assert_eq!(t.w.add_checkpoint(&req(5, 5, &l, &n), 10_000 - 301).status, 503);
    assert_eq!(t.w.add_checkpoint(&req(5, 5, &l, &n), 10_001).status, 200);
}

#[test]
fn timestamps_never_go_back() {
    let t = setup();
    let l = leaves(5);
    let n = note(&t.log, 5, &l);
    assert_eq!(t.w.add_checkpoint(&req(0, 5, &l, &n), 5000).status, 200);
    let r = t.w.add_checkpoint(&req(5, 5, &l, &n), 4800);
    let line = String::from_utf8(r.body).unwrap();
    let sig = NoteSig::parse_line(line.lines().next().unwrap()).unwrap();
    assert_eq!(line.lines().count(), 2, "Ed25519 and ML-DSA-44 lines");
    let pq = NoteSig::parse_line(line.lines().nth(1).unwrap()).unwrap();
    assert_eq!(u64::from_be_bytes(pq.sig[..8].try_into().unwrap()), 5000);
    assert_eq!(u64::from_be_bytes(sig.sig[..8].try_into().unwrap()), 5000);
}

#[test]
fn state_survives_restart_and_db_rejects_rollback() {
    let t = setup();
    let l = leaves(10);
    assert_eq!(
        t.w.add_checkpoint(&req(0, 10, &l, &note(&t.log, 10, &l)), 1)
            .status,
        200
    );
    drop(t.w);
    let mut s = SqliteStore::open(&t.path).unwrap();
    let cur = s.latest(ORIGIN).unwrap().unwrap();
    assert_eq!(cur.size, 10);
    // Even direct writes can't move the state back.
    let back = Stored {
        size: 4,
        root: root(&l[..4]),
        timestamp: 2,
        note: String::new(),
    };
    assert!(
        s.conn_for_tests()
            .execute("UPDATE checkpoint SET size = 4", [])
            .is_err()
    );
    assert!(
        s.conn_for_tests()
            .execute("DELETE FROM checkpoint", [])
            .is_err()
    );
    assert!(!s.update(ORIGIN, Some(4), &back).unwrap());
    // A second process can't open the same database while one holds it.
    assert!(SqliteStore::open(&t.path).is_err());
    drop(s);
    assert!(SqliteStore::open(&t.path).is_ok());
    // Creating over an existing database is refused; opening a missing one too.
    assert!(SqliteStore::create(&t.path).is_err());
    assert!(SqliteStore::open(&t.path.with_extension("missing")).is_err());
}

#[test]
fn monitoring_endpoint() {
    let t = setup();
    let l = leaves(5);
    let h = hex::encode(sha256(ORIGIN.as_bytes()));
    assert_eq!(t.w.get_checkpoint(&h).status, 404);
    assert_eq!(
        t.w.add_checkpoint(&req(0, 5, &l, &note(&t.log, 5, &l)), 1)
            .status,
        200
    );
    let r = t.w.get_checkpoint(&h);
    assert_eq!(r.status, 200);
    let n = SignedNote::parse(std::str::from_utf8(&r.body).unwrap()).unwrap();
    assert_eq!(n.sigs.len(), 3, "log signature plus our two");
    assert_eq!(t.w.get_checkpoint("00").status, 404);
}

#[test]
fn concurrent_requests_never_roll_back() {
    // The race from the spec: many threads submitting different sizes.
    let t = setup();
    let l = leaves(64);
    let w = std::sync::Arc::new(t.w);
    std::thread::scope(|sc| {
        for k in 0..8usize {
            let w = w.clone();
            let l = l.clone();
            let log = t.log.clone();
            sc.spawn(move || {
                for step in 0..40usize {
                    let new = ((k * 7 + step * 3) % 64) + 1;
                    // Find out the current size, then try to move to `new`.
                    let probe = w.add_checkpoint(&req(0, new, &l, &note(&log, new, &l)), 1);
                    let cur: usize = if probe.status == 200 {
                        new
                    } else {
                        String::from_utf8_lossy(&probe.body)
                            .trim()
                            .parse()
                            .unwrap_or(0)
                    };
                    if new >= cur {
                        let _ = w.add_checkpoint(&req(cur, new, &l, &note(&log, new, &l)), 1);
                    }
                }
            });
        }
    });
    drop(w);
    let s = SqliteStore::open(&t.path).unwrap();
    let h = s.history(ORIGIN).unwrap();
    for pair in h.windows(2) {
        assert!(pair[1].0 >= pair[0].0, "history went back: {:?}", h);
    }
}

mod fuzz {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig { cases: 400, .. ProptestConfig::default() })]

        /// Random byte edits to an honest request: the witness never panics,
        /// and whenever it cosigns, what it stored is the honest tree (a
        /// mutation can't make it cosign anything else).
        #[test]
        fn mutated_requests_never_cosign_anything_dishonest(
            edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>(), 0u8..3), 1..6),
            old in 0usize..6, new in 6usize..30,
        ) {
            let t = setup();
            let l = leaves(40);
            if old > 0 {
                prop_assert_eq!(t.w.add_checkpoint(&req(0, old, &l, &note(&t.log, old, &l)), 1).status, 200);
            }
            let mut body = req(old, new, &l, &note(&t.log, new, &l));
            for (idx, byte, op) in edits {
                let i = idx.index(body.len());
                match op {
                    0 => body[i] = byte,
                    1 => { body.insert(i, byte); }
                    _ => { body.remove(i); }
                }
            }
            let r = t.w.add_checkpoint(&body, 2);
            prop_assert!([200, 400, 403, 404, 409, 413, 422].contains(&r.status), "status {}", r.status);
            if r.status == 200 {
                let h = hex::encode(sha256(ORIGIN.as_bytes()));
                let stored = t.w.get_checkpoint(&h);
                let n = SignedNote::parse(std::str::from_utf8(&stored.body).unwrap()).unwrap();
                let cp = Checkpoint::parse_body(&n.text).unwrap();
                prop_assert_eq!(cp.root, root(&l[..cp.size as usize]), "cosigned a tree that isn't the honest one");
            }
        }

        /// Arbitrary bytes never panic or cosign.
        #[test]
        fn garbage_never_cosigns(body in proptest::collection::vec(any::<u8>(), 0..600)) {
            let t = setup();
            prop_assert_ne!(t.w.add_checkpoint(&body, 1).status, 200);
        }
    }
}
