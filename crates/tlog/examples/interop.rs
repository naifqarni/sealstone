//! Interop check: publish checkpoints from this crate to any running
//! c2sp.org/tlog-witness (e.g. litewitness) and check every answer.
//!
//!   cargo run -p sealstone-tlog --example interop -- vkey ORIGIN
//!   cargo run -p sealstone-tlog --example interop -- run ORIGIN URL WITNESS_VKEY [WITNESS_VKEY2]
//!
//! The log key is derived from a fixed test seed; never use it for real.

use std::collections::HashMap;
use std::time::Duration;

use sealstone_core::crypto::SigningKey;
use sealstone_core::merkle::leaf_hash;
use sealstone_core::note::{NoteVerifier, TrustPolicy, VerifierKind};
use sealstone_tlog::mem::MemStore;
use sealstone_tlog::publish::{HttpTransport, Outcome, Publisher, WitnessConfig, WitnessState};
use sealstone_tlog::{Error, append};

#[derive(Default)]
struct St(HashMap<String, u64>);
impl WitnessState for St {
    async fn witness_size(&mut self, id: &str) -> Result<Option<u64>, Error> {
        Ok(self.0.get(id).copied())
    }
    async fn set_witness_size(&mut self, id: &str, s: u64) -> Result<(), Error> {
        self.0.insert(id.into(), s);
        Ok(())
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let log = SigningKey::from_seed([0x5e; 32]);
    let origin = args.get(2).expect("origin").clone();
    if args[1] == "vkey" {
        println!(
            "{}",
            NoteVerifier::new(&origin, log.public(), VerifierKind::Ed25519)
                .unwrap()
                .to_vkey()
        );
        return;
    }
    let url = args[3].clone();
    let wvs: Vec<NoteVerifier> = args[4..]
        .iter()
        .map(|a| NoteVerifier::from_vkey(a).expect("witness vkey"))
        .collect();
    let wname = wvs[0].name.clone();
    let logv = NoteVerifier::new(&origin, log.public(), VerifierKind::Ed25519).unwrap();
    let policy = TrustPolicy::new(&origin, logv, wvs.clone(), 1, 3600).unwrap();
    let p = Publisher::new(
        &origin,
        log,
        vec![WitnessConfig {
            name: wname.clone(),
            verifiers: wvs,
            url,
        }],
        policy.clone(),
        HttpTransport::new(Duration::from_secs(10)).unwrap(),
    )
    .unwrap();

    let leaves = |a: u64, n: u64, salt: u8| {
        (a..a + n)
            .map(|i| leaf_hash(&[&i.to_be_bytes()[..], &[salt]].concat()))
            .collect::<Vec<_>>()
    };
    let mut nodes = MemStore::new();
    let mut st = St::default();
    let mut size = 0;
    for batch in [0u64, 5, 7, 0, 100] {
        let (n, r) = append(&mut nodes, size, &leaves(size, batch, 0))
            .await
            .unwrap();
        size = n;
        let rep = p.publish(&mut nodes, &mut st, n, r, now()).await.unwrap();
        let note = rep
            .note
            .unwrap_or_else(|| panic!("size {n}: no quorum: {:?}", rep.outcomes));
        policy.verify(&note, now()).unwrap();
        println!("ok: size {n} cosigned");
    }
    // Forget our per-witness state: the witness's 409 tells us its size.
    let (n, r) = append(&mut nodes, size, &leaves(size, 3, 0)).await.unwrap();
    let rep = p
        .publish(&mut nodes, &mut St::default(), n, r, now())
        .await
        .unwrap();
    assert!(
        rep.note.is_some(),
        "409 recovery failed: {:?}",
        rep.outcomes
    );
    println!("ok: recovered from lost witness state via 409");
    // A rolled-back database (fewer leaves) and a fork (same size, other leaves).
    let mut back = MemStore::new();
    let (bn, br) = append(&mut back, 0, &leaves(0, 50, 0)).await.unwrap();
    let rep = p
        .publish(&mut back, &mut St::default(), bn, br, now())
        .await
        .unwrap();
    assert!(
        rep.note.is_none() && matches!(rep.outcomes[0].1, Outcome::Alarm(_)),
        "{:?}",
        rep.outcomes
    );
    println!("ok: rollback raised an alarm: {:?}", rep.outcomes[0].1);
    let mut fork = MemStore::new();
    let (fn_, fr) = append(&mut fork, 0, &leaves(0, n + 10, 1)).await.unwrap();
    let mut fst = St::default();
    fst.0.insert(wname.clone(), n);
    let rep = p
        .publish(&mut fork, &mut fst, fn_, fr, now())
        .await
        .unwrap();
    assert!(
        rep.note.is_none() && matches!(rep.outcomes[0].1, Outcome::Alarm(_)),
        "{:?}",
        rep.outcomes
    );
    println!("ok: fork raised an alarm: {:?}", rep.outcomes[0].1);
}
