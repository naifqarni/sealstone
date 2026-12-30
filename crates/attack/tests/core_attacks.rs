//! Attacks on the shared core's primitives and parsers.
//!
//! Tests marked `#[ignore = "open finding SEAL-.."]` describe the secure
//! behaviour we want and currently fail; CI runs them in a separate,
//! non-blocking job so the list of open findings is always visible.
//! Remove the `ignore` when the owning thread fixes the finding.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sealstone_attack::ed25519;
use sealstone_core::crypto::{self, SigningKey};
use sealstone_core::merkle;
use sealstone_core::note::{self, Checkpoint, NoteVerifier, SignedNote, TrustPolicy, VerifierKind};

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

/// A server that can re-encode a signature without the key could give one
/// entry two different hashes (the entry hash covers the signature).
#[test]
fn ed25519_rejects_malleated_s() {
    let k = SigningKey::from_seed([42; 32]);
    let sig = k.sign("sealstone/v1/entry", b"entry bytes");
    crypto::verify(&k.public(), "sealstone/v1/entry", b"entry bytes", &sig).unwrap();
    let bad = ed25519::malleate(&sig);
    assert_ne!(bad, sig);
    assert!(
        crypto::verify(&k.public(), "sealstone/v1/entry", b"entry bytes", &bad).is_err(),
        "S + L accepted: signatures are malleable"
    );
    assert!(crypto::verify_raw(&k.public(), b"x", &ed25519::malleate(&k.sign_raw(b"x"))).is_err());
}

/// The identity point as a public key with R = identity and S = 0 verifies
/// every message under a lax verifier. A server could publish such a key
/// for an account and "sign" anything.
#[test]
#[ignore = "open finding SEAL-06: small-order Ed25519 public keys are accepted"]
fn ed25519_rejects_small_order_key_universal_forgery() {
    let mut pk = [0u8; 32];
    pk[0] = 1; // encoding of the neutral element
    let mut sig = [0u8; 64];
    sig[0] = 1; // R = neutral element, S = 0
    for msg in [&b"anything"[..], b"", b"sealstone"] {
        assert!(
            crypto::verify(&pk, "sealstone/v1/entry", msg, &sig).is_err(),
            "small-order key forged a signature"
        );
        assert!(
            crypto::verify_raw(&pk, msg, &sig).is_err(),
            "small-order key forged a raw signature"
        );
    }
}

/// The same weakness through the public API: a self-signed identity record
/// whose signing key is the neutral element "verifies", and so does every
/// entry anyone writes in its name.
#[test]
#[ignore = "open finding SEAL-06: small-order Ed25519 public keys are accepted"]
fn identity_record_with_small_order_key_is_rejected() {
    use sealstone_core::identity::{IdentityRecord, PublicIdentity};
    let mut pk = [0u8; 32];
    pk[0] = 1;
    let mut sig = [0u8; 64];
    sig[0] = 1;
    let rec = IdentityRecord {
        identity: PublicIdentity {
            username: "sara".into(),
            sign_pk: pk,
            kem_pk: crypto::KemSecret::from_seed([3; 32]).public().to_vec(),
            created_at: 1,
        },
        sig,
    };
    assert!(
        rec.verify().is_err(),
        "a key anyone can sign for was accepted as an identity"
    );
}

// ---------------------------------------------------------------------------
// Witness checkpoints
// ---------------------------------------------------------------------------

fn policy(quorum: usize) -> (SigningKey, Vec<SigningKey>, TrustPolicy) {
    let log = SigningKey::from_seed([1; 32]);
    let ws: Vec<SigningKey> = (0..3)
        .map(|i| SigningKey::from_seed([10 + i; 32]))
        .collect();
    let p = TrustPolicy::new(
        "example.com/log",
        NoteVerifier::new("example.com/log", log.public(), VerifierKind::Ed25519).unwrap(),
        ws.iter()
            .enumerate()
            .map(|(i, w)| {
                NoteVerifier::new(
                    &format!("w{i}.example"),
                    w.public(),
                    VerifierKind::Cosignature,
                )
                .unwrap()
            })
            .collect(),
        quorum,
        u64::MAX,
    )
    .unwrap();
    (log, ws, p)
}

/// Freeze attack with ONE colluding witness (below quorum): the server keeps
/// serving an old checkpoint that honest witnesses cosigned long ago, and
/// asks its colluding witness for a fresh timestamp. `witnessed_at` must
/// reflect what a quorum vouched for (the quorum-th newest timestamp), not
/// the newest single timestamp, or devices never notice they are frozen.
#[test]
fn freshness_needs_a_quorum_not_one_witness() {
    let (log, ws, p) = policy(2);
    let cp = Checkpoint {
        origin: "example.com/log".into(),
        size: 10,
        root: [7; 32],
    };
    let mut n = note::sign_checkpoint(&cp, "example.com/log", &log).unwrap();
    let old = 1_000;
    let now = 1_000_000;
    n.sigs
        .push(note::cosign(&n.text, "w0.example", &ws[0], old).unwrap());
    n.sigs
        .push(note::cosign(&n.text, "w1.example", &ws[1], old).unwrap());
    n.sigs
        .push(note::cosign(&n.text, "w2.example", &ws[2], now).unwrap()); // colluding
    let v = p.verify(&n.to_string(), now).unwrap();
    assert_eq!(
        v.witnessed_at, old,
        "one colluding witness made a stale checkpoint look fresh"
    );
}

/// One witness (below quorum) dating its cosignature in the future must
/// not make the checkpoint unusable when the quorum is met by the others:
/// that would let a single faulty or hostile witness stop every device.
#[test]
#[ignore = "open finding SEAL-16: one future-dated cosignature rejects the whole checkpoint"]
fn one_future_dated_witness_does_not_block_a_quorum() {
    let (log, ws, p) = policy(2);
    let now = 1_000_000;
    let cp = Checkpoint {
        origin: "example.com/log".into(),
        size: 1,
        root: [1; 32],
    };
    let mut n = note::sign_checkpoint(&cp, "example.com/log", &log).unwrap();
    n.sigs
        .push(note::cosign(&n.text, "w0.example", &ws[0], now).unwrap());
    n.sigs
        .push(note::cosign(&n.text, "w1.example", &ws[1], now).unwrap());
    n.sigs
        .push(note::cosign(&n.text, "w2.example", &ws[2], u64::MAX).unwrap());
    assert!(p.verify(&n.to_string(), now).is_ok());
}

/// Two future-dated cosignatures (a quorum) are never trusted.
#[test]
fn quorum_of_future_timestamps_is_rejected() {
    let (log, ws, p) = policy(2);
    let cp = Checkpoint {
        origin: "example.com/log".into(),
        size: 1,
        root: [1; 32],
    };
    let mut n = note::sign_checkpoint(&cp, "example.com/log", &log).unwrap();
    n.sigs
        .push(note::cosign(&n.text, "w0.example", &ws[0], u64::MAX).unwrap());
    n.sigs
        .push(note::cosign(&n.text, "w1.example", &ws[1], u64::MAX).unwrap());
    assert!(p.verify(&n.to_string(), 1_000).is_err());
}

/// Stale checkpoints are refused once max_age passes.
#[test]
fn stale_checkpoint_is_refused() {
    let log = SigningKey::from_seed([1; 32]);
    let ws: Vec<SigningKey> = (0..2)
        .map(|i| SigningKey::from_seed([10 + i; 32]))
        .collect();
    let p = TrustPolicy::new(
        "example.com/log",
        NoteVerifier::new("example.com/log", log.public(), VerifierKind::Ed25519).unwrap(),
        ws.iter()
            .enumerate()
            .map(|(i, w)| {
                NoteVerifier::new(
                    &format!("w{i}.example"),
                    w.public(),
                    VerifierKind::Cosignature,
                )
                .unwrap()
            })
            .collect(),
        2,
        600,
    )
    .unwrap();
    let cp = Checkpoint {
        origin: "example.com/log".into(),
        size: 1,
        root: [1; 32],
    };
    let mut n = note::sign_checkpoint(&cp, "example.com/log", &log).unwrap();
    n.sigs
        .push(note::cosign(&n.text, "w0.example", &ws[0], 10_000).unwrap());
    n.sigs
        .push(note::cosign(&n.text, "w1.example", &ws[1], 10_000).unwrap());
    assert!(p.verify(&n.to_string(), 10_500).is_ok());
    assert!(p.verify(&n.to_string(), 10_601).is_err());
}

#[test]
fn checkpoint_signed_under_wrong_kind_is_not_counted() {
    // The log key signing a cosignature line, or a witness signing as the
    // log, must not satisfy the policy.
    let (log, ws, p) = policy(1);
    let cp = Checkpoint {
        origin: "example.com/log".into(),
        size: 3,
        root: [2; 32],
    };
    let n = note::sign_checkpoint(&cp, "example.com/log", &ws[0]).unwrap(); // witness signs as log
    let mut n2 = n.clone();
    n2.sigs
        .push(note::cosign(&n2.text, "w0.example", &ws[0], 1).unwrap());
    assert!(p.verify(&n2.to_string(), 1).is_err());
    let mut n3 = note::sign_checkpoint(&cp, "example.com/log", &log).unwrap();
    n3.sigs
        .push(note::cosign(&n3.text, "example.com/log", &log, 1).unwrap()); // log as witness
    assert!(p.verify(&n3.to_string(), 1).is_err());
}

#[test]
fn checkpoint_text_variants_are_rejected() {
    let (log, ws, p) = policy(1);
    let good = |body: &str| {
        // Sign whatever text we are given, as a fully malicious log would.
        let sig = log.sign_raw(body.as_bytes());
        let v = &p.log;
        let mut b = v.key_id().to_vec();
        b.extend_from_slice(&sig);
        let line = format!("\u{2014} {} {}\n", v.name, B64.encode(b));
        let mut n = SignedNote::parse(&format!("{body}\n{line}")).ok()?;
        n.sigs
            .push(note::cosign(&n.text, "w0.example", &ws[0], 5).unwrap());
        p.verify(&n.to_string(), 5).ok()
    };
    let root = B64.encode([9u8; 32]);
    assert!(good(&format!("example.com/log\n5\n{root}\n")).is_some());
    for bad in [
        format!("example.com/log\n05\n{root}\n"),
        format!("example.com/log\n+5\n{root}\n"),
        format!("example.com/log\n 5\n{root}\n"),
        format!("example.com/log\n18446744073709551616\n{root}\n"),
        format!("example.com/log\n5\n{}\n", B64.encode([9u8; 31])),
        format!("example.com/log\n5\n{}\n", B64.encode([9u8; 33])),
        format!("example.com/log \n5\n{root}\n"),
        format!("example.com/log\r\n5\n{root}\n"),
        format!("other.example/log\n5\n{root}\n"),
    ] {
        assert!(good(&bad).is_none(), "accepted bad checkpoint body {bad:?}");
    }
}

// ---------------------------------------------------------------------------
// Merkle proofs: differential checks against recomputed roots
// ---------------------------------------------------------------------------

fn leaves(n: usize, salt: u8) -> Vec<crypto::Hash> {
    (0..n)
        .map(|i| merkle::leaf_hash(&[salt, i as u8, (i >> 8) as u8]))
        .collect()
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]

    /// A consistency proof between two trees that are NOT prefixes of each
    /// other (a fork) must never verify, whatever proof the server sends.
    #[test]
    fn fork_never_proves_consistent(n in 2usize..200, m_frac in 0.0f64..1.0, salt in 1u8..255, which in 0usize..3) {
        let m = 1 + ((n - 1) as f64 * m_frac) as usize; // 1..n
        let real = leaves(n, 0);
        let mut forked_old = real[..m].to_vec();
        forked_old[m - 1] = merkle::leaf_hash(&[salt, 0xff]);
        let new_root = merkle::root(&real);
        let old_root = merkle::root(&forked_old);
        // Proofs the attacker might try: the honest one, one from the forked
        // tree, or one from a tree with the forked prefix extended.
        let mut ext = forked_old.clone();
        ext.extend_from_slice(&real[m..]);
        let proof = match which {
            0 => merkle::consistency_proof(&real, m),
            1 => merkle::consistency_proof(&ext, m),
            _ => merkle::consistency_proof(&forked_old, m.saturating_sub(1).max(1)),
        };
        if m < n {
            proptest::prop_assert!(merkle::verify_consistency(m as u64, n as u64, &old_root, &new_root, &proof).is_err());
        }
    }

    /// An inclusion proof for one leaf never proves a different leaf or index.
    #[test]
    fn inclusion_is_bound_to_index(n in 1usize..300, i in 0usize..300, j in 0usize..300) {
        let i = i % n;
        let j = j % n;
        let l = leaves(n, 3);
        let r = merkle::root(&l);
        let p = merkle::inclusion_proof(&l, i);
        proptest::prop_assert!(merkle::verify_inclusion(&l[i], i as u64, n as u64, &p, &r).is_ok());
        if l[i] != l[j] {
            proptest::prop_assert!(merkle::verify_inclusion(&l[j], i as u64, n as u64, &p, &r).is_err());
        }
        if i != j {
            proptest::prop_assert!(merkle::verify_inclusion(&l[i], j as u64, n as u64, &p, &r).is_err());
        }
        // (A different claimed size can share the same path shape; the
        // checkpoint's root binds the size, so that is not tested here.)
    }
}

#[test]
fn proofs_with_extreme_sizes_do_not_panic() {
    let h = [0u8; 32];
    let proof = vec![h; 64];
    for (a, b) in [
        (0, u64::MAX),
        (u64::MAX, u64::MAX),
        (u64::MAX - 1, u64::MAX),
        (1, u64::MAX),
        (1 << 63, u64::MAX),
    ] {
        let _ = merkle::verify_consistency(a, b, &h, &h, &proof);
        let _ = merkle::verify_inclusion(&h, a, b, &proof, &h);
    }
    let _ = merkle::verify_inclusion(&h, u64::MAX, u64::MAX, &proof, &h);
}

// ---------------------------------------------------------------------------
// Canonical encoding
// ---------------------------------------------------------------------------

#[test]
fn decode_rejects_overlong_varints_and_trailing_bytes() {
    use sealstone_core::fixed;
    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct T {
        a: u64,
        b: Vec<u8>,
    }
    let good = fixed::encode(&T {
        a: 5,
        b: vec![1, 2],
    });
    assert_eq!(
        fixed::decode::<T>(&good).unwrap(),
        T {
            a: 5,
            b: vec![1, 2]
        }
    );
    // 5 as an over-long varint (0x85 0x00).
    let mut overlong = vec![0x85, 0x00];
    overlong.extend_from_slice(&good[1..]);
    assert!(fixed::decode::<T>(&overlong).is_err());
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(fixed::decode::<T>(&trailing).is_err());
    // A length prefix larger than the input must fail cleanly, not allocate.
    let huge = vec![0x05, 0xff, 0xff, 0xff, 0xff, 0x0f];
    assert!(fixed::decode::<T>(&huge).is_err());
}

// ---------------------------------------------------------------------------
// Key wrapping
// ---------------------------------------------------------------------------

#[test]
fn kem_open_rejects_truncation_extension_and_context_swap() {
    let r = crypto::KemSecret::from_seed([5; 32]);
    let c = crypto::kem_seal(r.public(), b"keyring", b"space=A;recipient=1;epoch=3").unwrap();
    assert!(crypto::kem_open(&r, &c, b"space=B;recipient=1;epoch=3").is_err());
    assert!(crypto::kem_open(&r, &c[..c.len() - 1], b"space=A;recipient=1;epoch=3").is_err());
    let mut longer = c.clone();
    longer.push(0);
    assert!(crypto::kem_open(&r, &longer, b"space=A;recipient=1;epoch=3").is_err());
    for i in [0, 600, 1119, 1120, 1143, c.len() - 1] {
        let mut bad = c.clone();
        bad[i] ^= 0x80;
        assert!(
            crypto::kem_open(&r, &bad, b"space=A;recipient=1;epoch=3").is_err(),
            "flip at {i} accepted"
        );
    }
    // Garbage of every short length fails without panicking.
    for len in 0..1200 {
        let _ = crypto::kem_open(&r, &vec![0u8; len], b"");
    }
}
