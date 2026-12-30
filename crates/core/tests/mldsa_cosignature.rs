//! Post-quantum (ML-DSA-44) witness cosignatures, checked against vectors
//! made by Go's reference implementation (filippo.io/torchwood +
//! crypto/mldsa; regenerate with `go run ./interop/go/vectors`).

use sealstone_core::crypto::{MlDsa44Key, SigningKey};
use sealstone_core::note::{Checkpoint, NoteVerifier, SignedNote, TrustPolicy, VerifierKind, cosign, cosign_mldsa44, sign_checkpoint, verify_sig};

fn vectors() -> (String, String, String) {
    let text = include_str!("vectors/torchwood-cosignatures.txt");
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).unwrap().to_string();
    let note: String = get("NOTE").trim_matches('"').replace("\\n", "\n");
    (get("MLDSA_VKEY"), get("ED_VKEY"), note)
}

#[test]
fn go_reference_cosignatures_verify() {
    let (mv, ev, note) = vectors();
    let mv = NoteVerifier::from_vkey(&mv).unwrap();
    let ev = NoteVerifier::from_vkey(&ev).unwrap();
    assert_eq!(mv.kind, VerifierKind::MlDsa44Cosignature);
    assert_eq!(ev.kind, VerifierKind::Cosignature);
    let n = SignedNote::parse(&note).unwrap();
    let ml = n.sigs.iter().find(|s| s.key_id == mv.key_id()).unwrap();
    let ed = n.sigs.iter().find(|s| s.key_id == ev.key_id()).unwrap();
    let t1 = verify_sig(&n.text, ml, &mv).unwrap();
    let t2 = verify_sig(&n.text, ed, &ev).unwrap();
    assert!(t1 > 1_700_000_000 && t2 > 1_700_000_000);
    // Any change to the checkpoint breaks the ML-DSA signature.
    let other = n.text.replacen("12345", "12346", 1);
    assert!(verify_sig(&other, ml, &mv).is_err());
    let mut bad = ml.clone();
    bad.sig[100] ^= 1;
    assert!(verify_sig(&n.text, &bad, &mv).is_err());
    // The timestamp is signed too.
    let mut bad = ml.clone();
    bad.sig[7] ^= 1;
    assert!(verify_sig(&n.text, &bad, &mv).is_err());
}

#[test]
fn our_keys_match_go_key_derivation() {
    // Same FIPS 204 seed -> same public key and vkey as Go's crypto/mldsa.
    let (mv, ev, _) = vectors();
    let k = MlDsa44Key::from_seed([0x11; 32]);
    assert_eq!(NoteVerifier::new_mldsa44("witness.vectors.test/pq", k.public()).unwrap().to_vkey(), mv);
    let e = SigningKey::from_seed([0x22; 32]);
    assert_eq!(NoteVerifier::new("witness.vectors.test/pq", e.public(), VerifierKind::Cosignature).unwrap().to_vkey(), ev);
}

#[test]
fn our_cosignatures_verify_and_policy_needs_both_keys() {
    let origin = "drive.example.com/log";
    let log = SigningKey::from_seed([1; 32]);
    let (e1, m1) = (SigningKey::from_seed([2; 32]), MlDsa44Key::from_seed([3; 32]));
    let (e2, m2) = (SigningKey::from_seed([4; 32]), MlDsa44Key::from_seed([5; 32]));
    let vs = vec![
        NoteVerifier::new("w1.example", e1.public(), VerifierKind::Cosignature).unwrap(),
        NoteVerifier::new_mldsa44("w1.example", m1.public()).unwrap(),
        NoteVerifier::new("w2.example", e2.public(), VerifierKind::Cosignature).unwrap(),
        NoteVerifier::new_mldsa44("w2.example", m2.public()).unwrap(),
    ];
    let p = TrustPolicy::new(origin, NoteVerifier::new(origin, log.public(), VerifierKind::Ed25519).unwrap(), vs.clone(), 2, 3600).unwrap();
    let cp = Checkpoint { origin: origin.into(), size: 9, root: [7; 32] };
    let base = sign_checkpoint(&cp, origin, &log).unwrap();
    let now = 2_000_000_000;

    let mut full = base.clone();
    full.sigs.push(cosign(&full.text, "w1.example", &e1, now).unwrap());
    full.sigs.push(cosign_mldsa44(&full.text, "w1.example", &m1, now).unwrap());
    full.sigs.push(cosign(&full.text, "w2.example", &e2, now).unwrap());
    full.sigs.push(cosign_mldsa44(&full.text, "w2.example", &m2, now - 10).unwrap());
    let v = p.verify(&full.to_string(), now).unwrap();
    assert_eq!(v.witnesses.len(), 2);
    assert_eq!(v.witnessed_at, now - 10, "a witness's time is the older of its two lines");
    assert!(verify_sig(&full.text, &full.sigs[2], &vs[1]).is_ok());

    // w2 without its post-quantum line doesn't count: quorum fails.
    let mut half = base.clone();
    half.sigs.push(cosign(&half.text, "w1.example", &e1, now).unwrap());
    half.sigs.push(cosign_mldsa44(&half.text, "w1.example", &m1, now).unwrap());
    half.sigs.push(cosign(&half.text, "w2.example", &e2, now).unwrap());
    assert!(p.verify(&half.to_string(), now).is_err());

    // Policies: one name may have one key of each kind, never two of one
    // kind, and the quorum counts names, not keys.
    let mut dup = vs.clone();
    dup.push(NoteVerifier::new_mldsa44("w1.example", MlDsa44Key::from_seed([9; 32]).public()).unwrap());
    assert!(TrustPolicy::new(origin, p.log.clone(), dup, 2, 3600).is_err());
    assert!(TrustPolicy::new(origin, p.log.clone(), vs.clone(), 3, 3600).is_err());
    // vkey round trip for ML-DSA keys.
    assert_eq!(NoteVerifier::from_vkey(&vs[1].to_vkey()).unwrap(), vs[1]);
}
