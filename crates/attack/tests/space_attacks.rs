//! Attacks on space replay (`sealstone_core::space::SpaceView`) by a
//! misbehaving member. The server can't read bodies, so it can't filter
//! these: every device must cope on its own.

use sealstone_core::crypto::{self, Hash};
use sealstone_core::fixed;
use sealstone_core::identity::Account;
use sealstone_core::space::{
    self, ContentOp, EntryHeader, NodeId, Op, Role, SignedEntry, SpaceId, SpaceView, Wrap,
};

fn acct(name: &str) -> Account {
    Account::create(name, 1).unwrap().0
}

struct Log {
    id: SpaceId,
    raw: Vec<Vec<u8>>,
}

impl Log {
    fn new(owner: &Account) -> Self {
        let (e, _) = space::create_space(owner, "Finance", false).unwrap();
        Log {
            id: e.header.space,
            raw: vec![e.encode()],
        }
    }
    fn view(&self, who: &Account) -> SpaceView {
        let mut v = SpaceView::new(self.id);
        v.apply_entries(who, &self.raw).unwrap();
        v
    }
    fn push(&mut self, e: SignedEntry) {
        self.raw.push(e.encode());
    }
    fn head(&self) -> (u64, Hash) {
        (
            self.raw.len() as u64,
            space::entry_hash(self.raw.last().unwrap()),
        )
    }
}

fn folder(name: &str) -> Op {
    let id: NodeId = crypto::random();
    Op::Content(ContentOp::NewFolder {
        id,
        parent: None,
        name: name.into(),
    })
}

/// A correctly chained, correctly signed entry with junk inside: what a
/// misbehaving member can always send.
fn junk_entry(
    log: &Log,
    author: &Account,
    epoch: u64,
    key_commit: Hash,
    wraps: Vec<Wrap>,
) -> SignedEntry {
    let (seq, prev) = log.head();
    let header = EntryHeader {
        version: 1,
        space: log.id,
        seq,
        prev,
        author: author.sign_pk(),
        epoch,
        key_commit,
        wraps,
        body: vec![0; 64],
    };
    let sig = author
        .signing
        .sign("sealstone/v1/entry", &fixed::encode(&header));
    SignedEntry { header, sig }
}

/// Owner, editor Bob, viewer Vera, all able to read.
fn setup() -> (Account, Account, Account, Log) {
    let (owner, bob, vera) = (acct("owner"), acct("bob"), acct("vera"));
    let mut log = Log::new(&owner);
    for (who, role) in [(&bob, Role::Editor), (&vera, Role::Viewer)] {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        log.push(
            v.writer(&owner, &ring)
                .add_member(&who.record, role, 1)
                .unwrap(),
        );
    }
    for who in [&owner, &bob, &vera] {
        assert_eq!(log.view(who).access_ended_at, None);
    }
    (owner, bob, vera, log)
}

/// The owner keeps working after a member's junk entry, and nobody's
/// access silently ends.
fn assert_space_still_works(owner: &Account, others: &[&Account], log: &mut Log) {
    for who in std::iter::once(owner).chain(others.iter().copied()) {
        let v = log.view(who);
        assert_eq!(
            v.access_ended_at, None,
            "{}'s access to the space ended because of another member's junk entry",
            who.username
        );
    }
    let v = log.view(owner);
    let ring = v.keyring().expect("owner lost the keyring");
    log.push(v.writer(owner, &ring).op(&folder("after")).unwrap());
    let v = log.view(owner);
    assert!(
        v.nodes.values().any(|n| n.name == "after"),
        "owner's entry after the junk was not applied"
    );
}

/// A VIEWER writes one entry at the current epoch with a wrong key
/// commitment. Every device treats it as "I no longer have the key", ends
/// its own access to the space, and ignores every later entry.
#[test]
#[ignore = "open finding SEAL-13: any member can end every member's access to a space"]
fn viewer_bad_key_commit_ends_everyones_access() {
    let (owner, bob, vera, mut log) = setup();
    let epoch = log.view(&owner).epoch;
    log.push(junk_entry(&log, &vera, epoch, [0xAA; 32], vec![]));
    assert_space_still_works(&owner, &[&bob, &vera], &mut log);
}

/// Same, with a fake next epoch: no device has a key for epoch + 1.
#[test]
#[ignore = "open finding SEAL-13: any member can end every member's access to a space"]
fn viewer_fake_next_epoch_ends_everyones_access() {
    let (owner, bob, vera, mut log) = setup();
    let epoch = log.view(&owner).epoch;
    log.push(junk_entry(&log, &vera, epoch + 1, [0xBB; 32], vec![]));
    assert_space_still_works(&owner, &[&bob, &vera], &mut log);
}

/// An editor poisons the next epoch: it wraps its own key to everyone with
/// a matching commitment at epoch + 1. The entry is rejected by the rules,
/// but devices have already stored the editor's key as the verified key for
/// epoch + 1, so the owner's real rotation later looks like "no key".
#[test]
#[ignore = "open finding SEAL-13: any member can end every member's access to a space"]
fn editor_poisons_next_epoch_key() {
    let (owner, bob, vera, mut log) = setup();
    let v = log.view(&owner);
    let epoch = v.epoch;
    let fake = crypto::SecretKey::generate();
    let commit = crypto::sha256_parts(
        "sealstone/v1/key-commit",
        &[&log.id, &(epoch + 1).to_be_bytes(), fake.as_bytes()],
    );
    let ring_bytes = {
        // The keyring format: a Vec of 32-byte keys, here epochs 0..=epoch+1,
        // using the real keys bob holds for the old epochs.
        let real = log.view(&bob).keyring().unwrap();
        let mut keys: Vec<[u8; 32]> = Vec::new();
        let enc = fixed::encode(&real);
        // Decode the real ring as a list of byte arrays.
        #[derive(serde::Deserialize, serde::Serialize)]
        struct K(#[serde(with = "sealstone_core::fixed")] [u8; 32]);
        let list: Vec<K> = fixed::decode(&enc).unwrap();
        keys.extend(list.into_iter().map(|k| k.0));
        keys.push(*fake.as_bytes());
        fixed::encode(&keys.into_iter().map(K).collect::<Vec<_>>())
    };
    let (seq, prev) = log.head();
    let mut wraps = Vec::new();
    for who in [&owner, &bob, &vera] {
        let ctx = crypto::sha256_parts(
            "sealstone/v1/wrap",
            &[
                &log.id,
                &seq.to_be_bytes(),
                &prev,
                &bob.sign_pk(),
                &who.sign_pk(),
            ],
        );
        wraps.push(Wrap(
            crypto::kem_seal(who.identity().kem_pk.as_slice(), &ring_bytes, &ctx).unwrap(),
        ));
    }
    log.push(junk_entry(&log, &bob, epoch + 1, commit, wraps));
    // The owner now rotates for real (e.g. to remove someone later).
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    let members: Vec<_> = v.members.iter().map(|(p, _)| p.clone()).collect();
    let refs: Vec<_> = members.iter().collect();
    let (e, _) = v.writer(&owner, &ring).rekey(&refs).unwrap();
    log.push(e);
    assert_space_still_works(&owner, &[&bob, &vera], &mut log);
}

/// Sanity: junk from a member that is plainly against the rules (a viewer
/// writing content at the right epoch with the right commitment) is skipped
/// and later entries still apply. This one passes today.
#[test]
fn viewer_content_is_skipped_not_fatal() {
    let (owner, bob, vera, mut log) = setup();
    let v = log.view(&vera);
    let ring = v.keyring().unwrap();
    log.push(
        v.writer(&vera, &ring)
            .op(&folder("viewer wrote this"))
            .unwrap(),
    );
    let v = log.view(&owner);
    assert!(!v.nodes.values().any(|n| n.name == "viewer wrote this"));
    assert_eq!(v.problems.len(), 1);
    assert_space_still_works(&owner, &[&bob, &vera], &mut log);
}

/// Names that look like something else in the file list.
#[test]
#[ignore = "open finding SEAL-14: names may contain bidi controls and invisible characters"]
fn file_names_reject_bidi_and_invisible_characters() {
    for name in [
        "invoice\u{202E}fdp.exe",
        "a\u{200B}b",
        "\u{2066}x",
        "\u{FEFF}report",
        "x\u{2028}y",
    ] {
        assert!(
            space::check_name(name).is_err(),
            "accepted spoofable name {name:?}"
        );
    }
}
