//! Proof verification with attacker-chosen sizes, indexes and paths. Must
//! not panic, and must agree with recomputing the tree when the input is a
//! real tree.
#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sealstone_core::merkle;

#[derive(Arbitrary, Debug)]
struct In {
    n: u8,
    m: u8,
    idx: u8,
    old_size: u64,
    new_size: u64,
    index: u64,
    proof: Vec<[u8; 32]>,
    a: [u8; 32],
    b: [u8; 32],
    tweak: Option<(u8, u8)>,
}

fuzz_target!(|i: In| {
    // Arbitrary garbage never panics.
    let _ = merkle::verify_inclusion(&i.a, i.index, i.new_size, &i.proof, &i.b);
    let _ = merkle::verify_consistency(i.old_size, i.new_size, &i.a, &i.b, &i.proof);

    // Real trees: honest proofs verify; any one-byte change to the proof fails.
    let n = usize::from(i.n).max(1);
    let leaves: Vec<[u8; 32]> = (0..n).map(|k| merkle::leaf_hash(&[k as u8, i.a[k % 32]])).collect();
    let root = merkle::root(&leaves);
    let idx = usize::from(i.idx) % n;
    let mut p = merkle::inclusion_proof(&leaves, idx);
    merkle::verify_inclusion(&leaves[idx], idx as u64, n as u64, &p, &root).unwrap();
    if let Some((pos, bit)) = i.tweak {
        if !p.is_empty() {
            let k = usize::from(pos) % p.len();
            p[k][usize::from(bit) % 32] ^= 1 << (bit % 8);
            assert!(merkle::verify_inclusion(&leaves[idx], idx as u64, n as u64, &p, &root).is_err());
        }
    }
    let m = usize::from(i.m) % (n + 1);
    let mut c = merkle::consistency_proof(&leaves, m);
    let old = merkle::root(&leaves[..m]);
    merkle::verify_consistency(m as u64, n as u64, &old, &root, &c).unwrap();
    if let Some((pos, bit)) = i.tweak {
        if !c.is_empty() {
            let k = usize::from(pos) % c.len();
            c[k][usize::from(bit) % 32] ^= 1 << (bit % 8);
            assert!(merkle::verify_consistency(m as u64, n as u64, &old, &root, &c).is_err());
        }
    }
});
