//! The append-only Merkle tree of RFC 9162 (Certificate Transparency v2),
//! the same structure Go's checksum database and C2SP logs use.
//!
//! Proof generation works on the list of leaf hashes; verification follows
//! RFC 9162 sections 2.1.3.2 and 2.1.4.2 step by step.

use crate::Error;
use crate::crypto::{Hash, sha256};

pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut b = Vec::with_capacity(1 + data.len());
    b.push(0x00);
    b.extend_from_slice(data);
    sha256(&b)
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut b = [0u8; 65];
    b[0] = 0x01;
    b[1..33].copy_from_slice(left);
    b[33..].copy_from_slice(right);
    sha256(&b)
}

/// The largest power of two strictly smaller than `n` (n >= 2).
fn split(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1usize;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// MTH(D[n]) over leaf hashes. The empty tree hashes to SHA-256("").
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => sha256(&[]),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// PATH(index, D[n]).
pub fn inclusion_proof(leaves: &[Hash], index: usize) -> Vec<Hash> {
    assert!(index < leaves.len(), "index out of range");
    let mut out = Vec::new();
    path(leaves, index, &mut out);
    out
}

fn path(d: &[Hash], m: usize, out: &mut Vec<Hash>) {
    let n = d.len();
    if n <= 1 {
        return;
    }
    let k = split(n);
    if m < k {
        path(&d[..k], m, out);
        out.push(root(&d[k..]));
    } else {
        path(&d[k..], m - k, out);
        out.push(root(&d[..k]));
    }
}

/// PROOF(old_size, D[n]).
pub fn consistency_proof(leaves: &[Hash], old_size: usize) -> Vec<Hash> {
    assert!(old_size <= leaves.len(), "old size beyond tree");
    let mut out = Vec::new();
    if old_size > 0 && old_size < leaves.len() {
        subproof(old_size, leaves, true, &mut out);
    }
    out
}

fn subproof(m: usize, d: &[Hash], b: bool, out: &mut Vec<Hash>) {
    let n = d.len();
    if m == n {
        if !b {
            out.push(root(d));
        }
        return;
    }
    let k = split(n);
    if m <= k {
        subproof(m, &d[..k], b, out);
        out.push(root(&d[k..]));
    } else {
        subproof(m - k, &d[k..], false, out);
        out.push(root(&d[..k]));
    }
}

/// RFC 9162 2.1.3.2: does `leaf` sit at `index` in the tree of `size` with `root`?
pub fn verify_inclusion(
    leaf: &Hash,
    index: u64,
    size: u64,
    proof: &[Hash],
    root: &Hash,
) -> Result<(), Error> {
    if index >= size {
        return Err(Error::Proof("leaf index beyond tree size"));
    }
    let (mut fnn, mut snn) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if snn == 0 {
            return Err(Error::Proof("inclusion proof too long"));
        }
        if fnn & 1 == 1 || fnn == snn {
            r = node_hash(p, &r);
            if fnn & 1 == 0 {
                while fnn & 1 == 0 && fnn != 0 {
                    fnn >>= 1;
                    snn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fnn >>= 1;
        snn >>= 1;
    }
    if snn != 0 {
        return Err(Error::Proof("inclusion proof too short"));
    }
    if !crate::crypto::ct_eq(&r, root) {
        return Err(Error::Proof("inclusion proof does not reach the root"));
    }
    Ok(())
}

/// RFC 9162 2.1.4.2: is the tree (`new_size`, `new_root`) an extension of
/// (`old_size`, `old_root`), with nothing changed or removed?
pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> Result<(), Error> {
    if old_size > new_size {
        return Err(Error::Proof("new tree is smaller than the old one"));
    }
    if old_size == new_size {
        if !proof.is_empty() {
            return Err(Error::Proof("unexpected proof for equal sizes"));
        }
        return if old_root == new_root {
            Ok(())
        } else {
            Err(Error::Proof("same size, different roots"))
        };
    }
    if old_size == 0 {
        // Every tree extends the empty tree.
        return if proof.is_empty() {
            Ok(())
        } else {
            Err(Error::Proof("unexpected proof from empty tree"))
        };
    }
    let mut path: Vec<Hash> = Vec::with_capacity(proof.len() + 1);
    if old_size.is_power_of_two() {
        path.push(*old_root);
    }
    path.extend_from_slice(proof);
    if path.is_empty() {
        return Err(Error::Proof("empty consistency proof"));
    }
    let (mut fnn, mut snn) = (old_size - 1, new_size - 1);
    while fnn & 1 == 1 {
        fnn >>= 1;
        snn >>= 1;
    }
    let (mut fr, mut sr) = (path[0], path[0]);
    for c in &path[1..] {
        if snn == 0 {
            return Err(Error::Proof("consistency proof too long"));
        }
        if fnn & 1 == 1 || fnn == snn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            if fnn & 1 == 0 {
                while fnn & 1 == 0 && fnn != 0 {
                    fnn >>= 1;
                    snn >>= 1;
                }
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fnn >>= 1;
        snn >>= 1;
    }
    if snn != 0 {
        return Err(Error::Proof("consistency proof too short"));
    }
    if fr != *old_root || sr != *new_root {
        return Err(Error::Proof("consistency proof does not match the roots"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n)
            .map(|i| leaf_hash(&(i as u64).to_be_bytes()))
            .collect()
    }

    #[test]
    fn rfc_empty_and_single() {
        // Known answer: the empty tree's root is SHA-256 of nothing.
        assert_eq!(
            hex::encode(root(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // Known answer from RFC 6962 test vectors: leaf hash of the empty string.
        assert_eq!(
            hex::encode(leaf_hash(b"")),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
    }

    #[test]
    fn rfc6962_vectors() {
        // The 8-leaf tree from the Certificate Transparency reference tests.
        let data: [&[u8]; 8] = [
            b"",
            &[0x00],
            &[0x10],
            &[0x20, 0x21],
            &[0x30, 0x31],
            &[0x40, 0x41, 0x42, 0x43],
            &[0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57],
            &[
                0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
                0x6e, 0x6f,
            ],
        ];
        let l: Vec<Hash> = data.iter().map(|d| leaf_hash(d)).collect();
        assert_eq!(
            hex::encode(root(&l)),
            "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"
        );
        assert_eq!(
            hex::encode(root(&l[..3])),
            "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77"
        );
    }

    #[test]
    fn every_inclusion_proof_verifies_and_tampering_fails() {
        for n in 1..=40usize {
            let l = leaves(n);
            let r = root(&l);
            for i in 0..n {
                let p = inclusion_proof(&l, i);
                verify_inclusion(&l[i], i as u64, n as u64, &p, &r).unwrap();
                if n > 1 {
                    assert!(verify_inclusion(&l[(i + 1) % n], i as u64, n as u64, &p, &r).is_err());
                    let mut bad = p.clone();
                    bad[0][0] ^= 1;
                    assert!(verify_inclusion(&l[i], i as u64, n as u64, &bad, &r).is_err());
                    assert!(
                        verify_inclusion(&l[i], i as u64, n as u64, &p[..p.len() - 1], &r).is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn every_consistency_proof_verifies_and_tampering_fails() {
        for n in 1..=40usize {
            let l = leaves(n);
            let rn = root(&l);
            for m in 0..=n {
                let rm = root(&l[..m]);
                let p = consistency_proof(&l, m);
                verify_consistency(m as u64, n as u64, &rm, &rn, &p).unwrap();
                if m > 0 && m < n {
                    // A forked old tree is detected.
                    let mut forked = l[..m].to_vec();
                    forked[m - 1][0] ^= 1;
                    assert!(
                        verify_consistency(m as u64, n as u64, &root(&forked), &rn, &p).is_err()
                    );
                    let mut bad = p.clone();
                    let last = bad.len() - 1;
                    bad[last][3] ^= 1;
                    assert!(verify_consistency(m as u64, n as u64, &rm, &rn, &bad).is_err());
                }
            }
        }
    }
}
