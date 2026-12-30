use super::*;
use crate::mem::MemStore;
use proptest::prelude::*;
use sealstone_core::merkle::{leaf_hash, verify_consistency, verify_inclusion};

fn leaves(n: u64) -> Vec<Hash> {
    (0..n).map(|i| leaf_hash(&i.to_le_bytes())).collect()
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn incremental_appends_match_core_and_verify() {
    block_on(async {
        let all = leaves(150);
        let mut s = MemStore::new();
        let mut size = 0u64;
        let mut roots = vec![merkle::root(&[])];
        // Appends in uneven batches: 1, 2, 3, ...
        let mut batch = 1usize;
        while (size as usize) < all.len() {
            let end = (size as usize + batch).min(all.len());
            let (n, r) = append(&mut s, size, &all[size as usize..end])
                .await
                .unwrap();
            assert_eq!(n as usize, end);
            assert_eq!(r, merkle::root(&all[..end]));
            for k in size + 1..=n {
                roots.resize(k as usize + 1, [0; 32]);
                roots[k as usize] = merkle::root(&all[..k as usize]);
            }
            size = n;
            batch += 1;
        }
        assert_eq!(root(&mut s, size).await.unwrap(), merkle::root(&all));
        for n in [1u64, 2, 3, 7, 8, 9, 64, 100, 150] {
            for i in (0..n).step_by(7) {
                let p = inclusion_proof(&mut s, i, n).await.unwrap();
                assert_eq!(p, merkle::inclusion_proof(&all[..n as usize], i as usize));
                verify_inclusion(&all[i as usize], i, n, &p, &roots[n as usize]).unwrap();
            }
            for m in 0..=n {
                let p = consistency_proof(&mut s, m, n).await.unwrap();
                verify_consistency(m, n, &roots[m as usize], &roots[n as usize], &p).unwrap();
            }
        }
    });
}

#[test]
fn reads_are_logarithmic() {
    block_on(async {
        let mut s = MemStore::new();
        let (n, _) = append(&mut s, 0, &leaves(5000)).await.unwrap();
        s.reads = 0;
        let _ = append(&mut s, n, &leaves(1)).await.unwrap();
        assert!(s.reads <= 64, "append read {}", s.reads);
        s.reads = 0;
        inclusion_proof(&mut s, 1234, 5001).await.unwrap();
        assert!(s.reads <= 2 * 13 + 2, "inclusion read {}", s.reads);
        s.reads = 0;
        consistency_proof(&mut s, 3333, 5001).await.unwrap();
        assert!(s.reads <= 3 * 13 + 3, "consistency read {}", s.reads);
    });
}

#[test]
fn errors_not_panics() {
    block_on(async {
        let mut s = MemStore::new();
        // Asking about leaves that don't exist is an error, never a panic or a made-up hash.
        assert!(matches!(root(&mut s, 3).await, Err(Error::MissingNode(_))));
        assert!(inclusion_proof(&mut s, 3, 3).await.is_err());
        assert!(consistency_proof(&mut s, 4, 3).await.is_err());
        assert!(
            append(&mut s, 5, &leaves(1)).await.is_err(),
            "append past a gap must fail"
        );
        assert_eq!(
            append(&mut s, 0, &[]).await.unwrap(),
            (0, merkle::root(&[]))
        );
    });
}

#[test]
fn storage_rejects_rewriting_history() {
    block_on(async {
        let mut s = MemStore::new();
        append(&mut s, 0, &leaves(4)).await.unwrap();
        // A buggy caller appending at an old size with different leaves.
        let other: Vec<Hash> = (0..2).map(|i| leaf_hash(&[i, 9])).collect();
        assert!(append(&mut s, 2, &other).await.is_err());
    });
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, .. ProptestConfig::default() })]
    #[test]
    fn random_batches(batches in proptest::collection::vec(1usize..300, 1..12), seed in any::<u64>()) {
        block_on(async {
            let total: usize = batches.iter().sum();
            let all: Vec<Hash> = (0..total as u64).map(|i| leaf_hash(&(i ^ seed).to_be_bytes())).collect();
            let mut s = MemStore::new();
            let mut size = 0u64;
            let mut prev = (0u64, merkle::root(&[]));
            for b in batches {
                let (n, r) = append(&mut s, size, &all[size as usize..size as usize + b]).await.unwrap();
                prop_assert_eq!(r, merkle::root(&all[..n as usize]));
                let p = consistency_proof(&mut s, prev.0, n).await.unwrap();
                prop_assert!(verify_consistency(prev.0, n, &prev.1, &r, &p).is_ok());
                let i = seed % n;
                let p = inclusion_proof(&mut s, i, n).await.unwrap();
                prop_assert!(verify_inclusion(&all[i as usize], i, n, &p, &r).is_ok());
                prev = (n, r);
                size = n;
            }
            Ok(())
        })?;
    }
}
