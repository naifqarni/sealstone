use super::*;
use crate::identity::Account;

fn acct(name: &str) -> Account {
    let (_, _, rp) = crate::identity::tests::test_recovery();
    Account::create(name, 1, &rp, crate::identity::tests::test_device(1)).unwrap().0
}

struct Log {
    id: SpaceId,
    raw: Vec<Vec<u8>>,
}

impl Log {
    fn view(&self, who: &Account) -> SpaceView {
        let mut v = SpaceView::new(self.id);
        v.apply_entries(&ReaderKeys::from_account(who), &self.raw).unwrap();
        v
    }
    fn push(&mut self, e: SignedEntry) {
        self.raw.push(e.encode());
    }
}

fn file(name: &str) -> (NodeId, ContentOp) {
    let id: NodeId = crypto::random();
    let mut enc = crate::content::Encryptor::new(3).unwrap();
    enc.next_chunk(b"abc").unwrap();
    let version = enc.finish("text/plain", 5).unwrap();
    (id, ContentOp::PutFile { id, parent: None, name: name.into(), version })
}

fn new_space(owner: &Account) -> Log {
    let (e, _ring) = create_space(owner, "Finance", false).unwrap();
    Log { id: e.header.space, raw: vec![e.encode()] }
}

#[test]
fn owner_creates_adds_member_and_member_reads_history() {
    let (owner, bob) = (acct("owner"), acct("bob"));
    let mut log = new_space(&owner);
    let v = log.view(&owner);
    let (_, put) = file("a.txt");
    let ring = v.keyring().unwrap();
    log.push(v.writer(&owner, &ring).op(&Op::Content(put)).unwrap());
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    log.push(v.writer(&owner, &ring).add_member(&bob.record, Role::Editor, 7).unwrap());

    let bv = log.view(&bob);
    assert!(bv.problems.is_empty(), "{:?}", bv.problems);
    assert_eq!(bv.name, "Finance");
    assert_eq!(bv.members.len(), 2);
    assert_eq!(bv.nodes.len(), 1, "bob sees the file written before he joined");
    assert_eq!(bv.role_of(&bob.sign_pk()), Some(Role::Editor));
}

#[test]
fn removed_member_cannot_read_after_removal_and_others_can() {
    let (owner, bob, carol) = (acct("owner"), acct("bob"), acct("carol"));
    let mut log = new_space(&owner);
    for (m, r) in [(&bob, Role::Editor), (&carol, Role::Viewer)] {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        log.push(v.writer(&owner, &ring).add_member(&m.record, r, 0).unwrap());
    }
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    let (e, _new_ring) = v.writer(&owner, &ring).remove_member(&bob.sign_pk(), &[owner.identity(), carol.identity()]).unwrap();
    log.push(e);
    let v = log.view(&owner);
    assert_eq!(v.epoch, 1);
    let ring = v.keyring().unwrap();
    let (_, put) = file("secret.txt");
    log.push(v.writer(&owner, &ring).op(&Op::Content(put)).unwrap());

    let bv = log.view(&bob);
    assert_eq!(bv.access_ended_at, Some(3));
    assert!(bv.nodes.is_empty(), "bob must not see the file added after his removal");
    let cv = log.view(&carol);
    assert_eq!(cv.nodes.len(), 1);
    assert!(cv.problems.is_empty(), "{:?}", cv.problems);
    // Bob still tries to write with the old key: rejected by everyone.
    let (_, put) = file("bob.txt");
    let old = Keyring(ring.0[..1].to_vec());
    let w = Writer { account: &bob, space: log.id, next_seq: cv.next_seq, head: cv.head, epoch: 0, keyring: &old };
    log.push(w.op(&Op::Content(put)).unwrap());
    let cv = log.view(&carol);
    assert_eq!(cv.nodes.len(), 1);
    assert_eq!(cv.problems.len(), 1);
}

#[test]
fn removal_that_leaves_someone_out_or_includes_the_removed_is_rejected() {
    let (owner, bob, carol) = (acct("owner"), acct("bob"), acct("carol"));
    let mut log = new_space(&owner);
    for m in [&bob, &carol] {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        log.push(v.writer(&owner, &ring).add_member(&m.record, Role::Editor, 0).unwrap());
    }
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    // Includes bob, the removed member.
    let (bad, _) = v.writer(&owner, &ring).remove_member(&bob.sign_pk(), &[owner.identity(), carol.identity(), bob.identity()]).unwrap();
    let mut l2 = Log { id: log.id, raw: log.raw.clone() };
    l2.push(bad);
    let cv = l2.view(&carol);
    assert_eq!(cv.problems.len(), 1);
    assert_eq!(cv.members.len(), 3, "the bad removal did not happen");
    assert_eq!(cv.epoch, 0);
}

#[test]
fn viewer_and_outsider_writes_are_skipped() {
    let (owner, viewer, eve) = (acct("owner"), acct("viewer"), acct("eve"));
    let mut log = new_space(&owner);
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    log.push(v.writer(&owner, &ring).add_member(&viewer.record, Role::Viewer, 0).unwrap());
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    let (_, put) = file("v.txt");
    log.push(v.writer(&viewer, &ring).op(&Op::Content(put)).unwrap());
    let v = log.view(&owner);
    let (_, put) = file("e.txt");
    log.push(v.writer(&eve, &ring).op(&Op::Content(put)).unwrap());
    let v = log.view(&owner);
    assert!(v.nodes.is_empty());
    assert_eq!(v.problems.len(), 2);
}

#[test]
fn tampering_breaks_the_chain() {
    let owner = acct("owner");
    let mut log = new_space(&owner);
    for n in ["a", "b"] {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        let (_, put) = file(n);
        log.push(v.writer(&owner, &ring).op(&Op::Content(put)).unwrap());
    }
    // Dropping a middle entry.
    let mut v = SpaceView::new(log.id);
    assert!(v.apply_entries(&ReaderKeys::from_account(&owner), &[log.raw[0].clone(), log.raw[2].clone()]).is_err());
    // Changing a byte of an entry: the next entry no longer chains (or the
    // changed entry fails to decode).
    let mut raw = log.raw.clone();
    let n = raw[1].len();
    raw[1][n - 70] ^= 1;
    let mut v = SpaceView::new(log.id);
    assert!(v.apply_entries(&ReaderKeys::from_account(&owner), &raw).is_err() || !v.problems.is_empty());
    // Replaying an entry twice.
    let mut v = SpaceView::new(log.id);
    assert!(v.apply_entries(&ReaderKeys::from_account(&owner), &[log.raw[0].clone(), log.raw[1].clone(), log.raw[1].clone()]).is_err());
    // An entry from another space.
    let other = new_space(&owner);
    let mut v = SpaceView::new(log.id);
    assert!(v.apply_entries(&ReaderKeys::from_account(&owner), &other.raw).is_err());
}

#[test]
fn forged_signature_is_skipped() {
    let (owner, eve) = (acct("owner"), acct("eve"));
    let mut log = new_space(&owner);
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    let (_, put) = file("x");
    // Eve signs but claims the owner wrote it.
    let mut e = v.writer(&eve, &ring).op(&Op::Content(put)).unwrap();
    e.header.author = owner.sign_pk();
    log.push(e);
    let v = log.view(&owner);
    assert!(v.nodes.is_empty());
    assert_eq!(v.problems.len(), 1);
}

#[test]
fn folder_rules() {
    let owner = acct("owner");
    let mut log = new_space(&owner);
    let a: NodeId = [1; 16];
    let b: NodeId = [2; 16];
    let ops = [
        ContentOp::NewFolder { id: a, parent: None, name: "A".into() },
        ContentOp::NewFolder { id: b, parent: Some(Parent(a)), name: "B".into() },
        // Duplicate name (case-insensitive) is refused.
        ContentOp::NewFolder { id: [3; 16], parent: None, name: "a".into() },
        // Moving A into its own child is refused.
        ContentOp::Move { id: a, parent: Some(Parent(b)) },
        ContentOp::Trash { id: a },
        // B's parent is trashed: B is hidden but kept.
        ContentOp::Restore { id: b },
        ContentOp::Purge { id: a },
    ];
    for op in ops {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        log.push(v.writer(&owner, &ring).op(&Op::Content(op)).unwrap());
    }
    let v = log.view(&owner);
    assert_eq!(v.problems.iter().map(|p| p.seq).collect::<Vec<_>>(), vec![3, 4, 6]);
    assert!(v.nodes.is_empty(), "purging A removes B too");
}

#[test]
fn server_append_checks() {
    let (owner, eve) = (acct("owner"), acct("eve"));
    let (e, _) = create_space(&owner, "S", true).unwrap();
    let raw = e.encode();
    let head = SpaceHead { space: e.header.space, next_seq: 0, head: [0; 32] };
    let (_, h) = check_append(&head, &raw, &owner.sign_pk()).unwrap();
    assert_eq!(h, e.hash());
    assert!(check_append(&head, &raw, &eve.sign_pk()).is_err());
    let later = SpaceHead { next_seq: 1, ..head };
    assert!(check_append(&later, &raw, &owner.sign_pk()).is_err());
    let mut forged = e.clone();
    forged.header.body.push(0);
    assert!(check_append(&head, &forged.encode(), &owner.sign_pk()).is_err());
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(check_append(&head, &trailing, &owner.sign_pk()).is_err());
}

#[test]
fn names_refuse_disguises() {
    for bad in ["report\u{202E}fdp.exe", "a\u{200B}b", "", " lead", "trail ", "a/b", "..", "\u{FEFF}x", "a\u{2028}b", "a\u{2029}b", "cafe\u{301}"] {
        assert!(check_name(bad).is_err(), "{bad:?}");
    }
    for good in ["تقرير ٢٠٢٦.pdf", "Q4 report.xlsx", "naïve résumé.docx"] {
        check_name(good).unwrap();
    }
}

/// `who`'s next version with new keys, signed by `signer` (their old key
/// for a real rotation, someone else's for a forgery).
fn rotated(who: &Account, signer: &crate::crypto::SigningKey) -> (Account, crate::identity::AccountSecrets) {
    use crate::identity::{AccountSecrets, Authority, sign_change, sign_version};
    let s = AccountSecrets::generate();
    let mut id = who.record.identity.clone();
    id.version += 1;
    id.prev = who.record.hash();
    id.sign_pk = s.sign_pk();
    id.kem_pk = s.kem_pk();
    let rec = sign_version(id, &s, |m| Authority::Account(sign_change(signer, m))).unwrap();
    (Account::from_secrets(rec, &s).unwrap(), s)
}

#[test]
fn member_moves_to_new_keys_and_old_keys_stop_reading() {
    let (owner, bob, carol) = (acct("owner"), acct("bob"), acct("carol"));
    let mut log = new_space(&owner);
    for m in [&bob, &carol] {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        log.push(v.writer(&owner, &ring).add_member(&m.record, Role::Editor, 3).unwrap());
    }
    let (bob2, _) = rotated(&bob, &bob.signing);
    // Bob's new keys replace his old ones (he signs with the new key).
    let v = log.view(&bob);
    let ring = v.keyring().unwrap();
    let after = [owner.identity(), bob2.identity(), carol.identity()];
    let (e, _) = v.writer(&bob2, &ring).replace_member(&bob.sign_pk(), &[], &bob2.record, 9, &after).unwrap();
    log.push(e);
    let v = log.view(&owner);
    assert!(v.problems.is_empty(), "{:?}", v.problems);
    assert_eq!(v.epoch, 1);
    assert_eq!(v.role_of(&bob2.sign_pk()), Some(Role::Editor));
    assert_eq!(v.role_of(&bob.sign_pk()), None);
    assert_eq!(v.log_indices.get(&bob2.sign_pk()), Some(&9));
    let ring = v.keyring().unwrap();
    let (_, put) = file("after.txt");
    log.push(v.writer(&owner, &ring).op(&Op::Content(put)).unwrap());
    // The new keys read everything; the old keys alone get nothing new.
    let mut nv = SpaceView::new(log.id);
    nv.apply_entries(&ReaderKeys::from_account(&bob2), &log.raw).unwrap();
    assert_eq!(nv.nodes.len(), 1);
    let ov = log.view(&bob);
    assert!(ov.nodes.is_empty());
}

#[test]
fn forged_or_unauthorised_replacements_are_skipped() {
    let (owner, bob, carol, eve) = (acct("owner"), acct("bob"), acct("carol"), acct("eve"));
    let mut log = new_space(&owner);
    for m in [&bob, &carol] {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        log.push(v.writer(&owner, &ring).add_member(&m.record, Role::Editor, 0).unwrap());
    }
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    // Eve makes "bob v1" signed with her own key, and writes it herself.
    let (fake, _) = rotated(&bob, &eve.signing);
    let after = [owner.identity(), fake.identity(), carol.identity()];
    let (e1, _) = v.writer(&fake, &ring).replace_member(&bob.sign_pk(), &[], &fake.record, 0, &after).unwrap();
    // Carol (not an owner) swaps in Bob's real new keys for him.
    let (bob2, _) = rotated(&bob, &bob.signing);
    let after = [owner.identity(), bob2.identity(), carol.identity()];
    let (e2, _) = v.writer(&carol, &ring).replace_member(&bob.sign_pk(), &[], &bob2.record, 0, &after).unwrap();
    for e in [e1, e2] {
        let mut l2 = Log { id: log.id, raw: log.raw.clone() };
        l2.push(e);
        let ov = l2.view(&owner);
        assert_eq!(ov.problems.len(), 1, "{:?}", ov.problems);
        assert_eq!(ov.role_of(&bob.sign_pk()), Some(Role::Editor));
        assert_eq!(ov.epoch, 0);
    }
    // An owner may do it.
    let (e3, _) = v.writer(&owner, &ring).replace_member(&bob.sign_pk(), &[], &bob2.record, 0, &after).unwrap();
    log.push(e3);
    let ov = log.view(&owner);
    assert!(ov.problems.is_empty(), "{:?}", ov.problems);
    assert_eq!(ov.role_of(&bob2.sign_pk()), Some(Role::Editor));
}

#[test]
fn recovered_member_needs_an_owner_to_get_back_in() {
    use crate::identity::{AccountSecrets, Authority, sign_change, sign_version};
    let owner = acct("owner");
    let (rs, _, rp) = crate::identity::tests::test_recovery();
    let (bob, _) = Account::create("bob", 1, &rp, crate::identity::tests::test_device(1)).unwrap();
    let mut log = new_space(&owner);
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    log.push(v.writer(&owner, &ring).add_member(&bob.record, Role::Editor, 0).unwrap());
    // Someone with Bob's recovery code makes new keys.
    let s = AccountSecrets::generate();
    let (_, _, rp2) = crate::identity::tests::test_recovery();
    let mut id = bob.record.identity.clone();
    id.version = 1;
    id.prev = bob.record.hash();
    id.sign_pk = s.sign_pk();
    id.kem_pk = s.kem_pk();
    id.recovery_sign_pk = rp2.sign_pk;
    id.recovery_kem_pk = rp2.kem_pk.clone();
    let rec = sign_version(id, &s, |m| Authority::Recovery(sign_change(&rs, m))).unwrap();
    let bob2 = Account::from_secrets(rec.clone(), &s).unwrap();
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    let after = [owner.identity(), bob2.identity()];
    // Not by himself (he wasn't an owner here)...
    let (e, _) = v.writer(&bob2, &ring).replace_member(&bob.sign_pk(), &[], &rec, 0, &after).unwrap();
    let mut l2 = Log { id: log.id, raw: log.raw.clone() };
    l2.push(e);
    let ov = l2.view(&owner);
    assert_eq!(ov.problems.len(), 1, "{:?}", ov.problems);
    assert_eq!(ov.role_of(&bob.sign_pk()), Some(Role::Editor));
    // ...but an owner may let him in.
    let (e, _) = v.writer(&owner, &ring).replace_member(&bob.sign_pk(), &[], &rec, 0, &after).unwrap();
    log.push(e);
    let ov = log.view(&owner);
    assert!(ov.problems.is_empty(), "{:?}", ov.problems);
    assert_eq!(ov.role_of(&bob2.sign_pk()), Some(Role::Editor));
}

/// Replays like a device does after a possible rejoin (SEAL-46).
fn device_view(log: &Log, who: &Account) -> SpaceView {
    let keys = ReaderKeys::from_account(who);
    let mut v = SpaceView::new(log.id);
    v.apply_entries(&keys, &log.raw).unwrap();
    if v.maybe_rejoined {
        let mut r = v.restart();
        r.apply_entries(&keys, &log.raw).unwrap();
        if r.settle() {
            return r;
        }
        v.maybe_rejoined = false;
    }
    v
}

#[test]
fn junk_wrap_after_removal_does_not_bring_access_back() {
    let (owner, bob, vic) = (acct("owner"), acct("bob"), acct("vic"));
    let mut log = new_space(&owner);
    for (m, r) in [(&bob, Role::Editor), (&vic, Role::Viewer)] {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        log.push(v.writer(&owner, &ring).add_member(&m.record, r, 0).unwrap());
    }
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    let (e, _) = v.writer(&owner, &ring).remove_member(&bob.sign_pk(), &[owner.identity(), vic.identity()]).unwrap();
    log.push(e);
    // Vic (a viewer) writes a refused rekey that wraps junk keys to Bob.
    let v = log.view(&owner);
    let junk = Keyring(vec![KeyBytes(crypto::random()), KeyBytes(crypto::random())]);
    let w = Writer { account: &vic, space: log.id, next_seq: v.next_seq, head: v.head, epoch: v.epoch, keyring: &junk };
    let (e, _) = w.rotate(None, &[owner.identity(), vic.identity(), bob.identity()]).unwrap();
    log.push(e);
    let bv = device_view(&log, &bob);
    assert_eq!(bv.access_ended_at, Some(3));
}

#[test]
fn removed_readded_removed_again_ends_access_twice() {
    let (owner, bob) = (acct("owner"), acct("bob"));
    let mut log = new_space(&owner);
    let add = |log: &mut Log| {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        log.push(v.writer(&owner, &ring).add_member(&bob.record, Role::Editor, 0).unwrap());
    };
    let remove = |log: &mut Log| {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        let (e, _) = v.writer(&owner, &ring).remove_member(&bob.sign_pk(), &[owner.identity()]).unwrap();
        log.push(e);
    };
    let put = |log: &mut Log, n: &str| {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        let (id, op) = file(n);
        log.push(v.writer(&owner, &ring).op(&Op::Content(op)).unwrap());
        id
    };
    add(&mut log);
    remove(&mut log);
    let gap = put(&mut log, "while-out");
    add(&mut log);
    let back = put(&mut log, "back");
    let bv = device_view(&log, &bob);
    assert_eq!(bv.access_ended_at, None);
    assert!(bv.nodes.contains_key(&gap) && bv.nodes.contains_key(&back));
    assert!(bv.problems.is_empty(), "{:?}", bv.problems);
    remove(&mut log);
    let later = put(&mut log, "later");
    let bv = device_view(&log, &bob);
    assert_eq!(bv.access_ended_at, Some(6));
    assert!(!bv.nodes.contains_key(&later));
}

#[test]
fn key_changes_stay_small_and_old_entries_still_read() {
    let owner = acct("owner");
    let members: Vec<Account> = (0..5).map(|i| acct(&format!("member{i}"))).collect();
    // A space written the old way (version 1: whole keyring in every wrap).
    let mut ring = Keyring::default();
    ring.push(&SecretKey::generate());
    let space: SpaceId = crypto::random();
    let op = Op::Create { name: "Old".into(), owner: owner.record.clone(), personal: false };
    let e = build_as(1, &owner, space, 0, [0; 32], 0, &ring, &[owner.identity()], &[], &op).unwrap();
    let mut log = Log { id: space, raw: vec![e.encode()] };
    for m in &members {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        let op = Op::AddMember { member: m.record.clone(), role: Role::Editor, log_index: 0 };
        log.push(build_as(1, &owner, space, v.next_seq, v.head, v.epoch, &ring, &[m.identity()], &[], &op).unwrap());
    }
    let (_, put) = file("old.txt");
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    log.push(v.writer(&owner, &ring).op(&Op::Content(put)).unwrap());
    // Now many key changes in the new format: wraps stay one key long.
    let mut sizes = Vec::new();
    for _ in 0..12 {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        let all: Vec<&PublicIdentity> = std::iter::once(owner.identity()).chain(members.iter().map(|m| m.identity())).collect();
        let (e, _) = v.writer(&owner, &ring).rekey(&all).unwrap();
        sizes.push(e.header.wraps[1].0.len());
        log.push(e);
    }
    assert_eq!(sizes.first(), sizes.last(), "a wrap must not grow with the number of epochs");
    // A member added late gets every epoch and reads the old file.
    let late = acct("late");
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    log.push(v.writer(&owner, &ring).add_member(&late.record, Role::Viewer, 0).unwrap());
    for who in [&owner, &members[2], &late] {
        let v = log.view(who);
        assert!(v.problems.is_empty(), "{:?}", v.problems);
        assert_eq!(v.epoch, 12);
        assert_eq!(v.nodes.len(), 1);
    }
}

/// A rekey whose wraps hold a working key only for its author (`co`).
fn junk_rekey(log: &Log, co: &Account, members: &[&PublicIdentity]) -> (SignedEntry, Keyring) {
    let v = log.view(co);
    let mut ring = v.keyring().unwrap();
    ring.push(&SecretKey::generate());
    let epoch = v.epoch + 1;
    let (space, seq, prev, author) = (v.id, v.next_seq, v.head, co.sign_pk());
    let real = fixed::encode(&KeyRun { first: epoch, keys: vec![ring.0[epoch as usize].clone()] });
    let mut junk_ring = Keyring::default();
    junk_ring.push(&SecretKey::generate());
    let junk = fixed::encode(&KeyRun { first: epoch, keys: junk_ring.0.clone() });
    let wraps = members
        .iter()
        .map(|r| {
            Wrap(crypto::kem_seal(&r.kem_pk, if r.sign_pk == author { &real } else { &junk }, &wrap_context(&space, seq, &prev, &author, &r.sign_pk)).unwrap())
        })
        .collect();
    let key = ring.key(epoch).unwrap();
    let op = Op::Rekey { recipients: members.iter().map(|p| Recipient(p.sign_pk)).collect() };
    let mut header =
        EntryHeader { version: ENTRY_VERSION, space, seq, prev, author, epoch, key_commit: key_commit(&space, epoch, &key), wraps, body: Vec::new() };
    header.body = fixed::encode(&Body::Open(fixed::encode(&op)));
    let sig = co.signing.sign(ENTRY_SIG_LABEL, &fixed::encode(&header));
    (SignedEntry { header, sig }, ring)
}

/// SEAL-48: a member's key change with keys that don't open leaves a gap
/// and a problem naming them. Nobody loses access, everyone still agrees on
/// the members and the epoch, and an owner's next key change heals it.
#[test]
fn junk_key_change_leaves_a_gap_not_a_lockout() {
    let (owner, co, bob) = (acct("owner"), acct("cora"), acct("bobby"));
    let mut log = new_space(&owner);
    for (m, r) in [(&co, Role::Owner), (&bob, Role::Editor)] {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        log.push(v.writer(&owner, &ring).add_member(&m.record, r, 0).unwrap());
    }
    let (e, co_ring) = junk_rekey(&log, &co, &[owner.identity(), co.identity(), bob.identity()]);
    let bad_seq = e.header.seq;
    log.push(e);
    // The author writes a file at the epoch only they can read.
    let cv = log.view(&co);
    log.push(cv.writer(&co, &co_ring).op(&Op::Content(ContentOp::NewFolder { id: [7; 16], parent: None, name: "x".into() })).unwrap());
    for who in [&owner, &bob] {
        let v = log.view(who);
        assert_eq!(v.access_ended_at, None);
        assert_eq!(v.epoch, 1);
        assert_eq!(v.next_seq, 5);
        assert!(!v.has_key(1));
        assert_eq!(v.members.len(), 3);
        assert!(v.nodes.is_empty());
        assert_eq!(v.problems.len(), 1);
        assert_eq!((v.problems[0].seq, v.problems[0].author), (bad_seq, co.sign_pk()));
    }
    // The owner moves everyone to a new key without having the missing one.
    let ov = log.view(&owner);
    let ring = ov.keyring_with_gaps();
    let all: Vec<&PublicIdentity> = ov.members.iter().map(|(p, _)| p).collect();
    let (e, _) = ov.writer(&owner, &ring).rekey(&all).unwrap();
    log.push(e);
    for who in [&owner, &bob, &co] {
        let v = log.view(who);
        assert_eq!(v.epoch, 2);
        assert!(v.has_key(2), "everyone has the new key");
        assert_eq!(v.access_ended_at, None);
    }
    // And can remove the member who sent the junk.
    let ov = log.view(&owner);
    let ring = ov.keyring_with_gaps();
    let rest: Vec<&PublicIdentity> = ov.members.iter().filter(|(p, _)| p.sign_pk != co.sign_pk()).map(|(p, _)| p).collect();
    let (e, _) = ov.writer(&owner, &ring).remove_member(&co.sign_pk(), &rest).unwrap();
    log.push(e);
    assert_eq!(log.view(&bob).epoch, 3);
    assert!(log.view(&bob).has_key(3));
    assert!(log.view(&co).access_ended_at.is_some());
    // A newcomer gets a stand-in for the missing epoch and the rest for real.
    let dan = acct("danny");
    let ov = log.view(&owner);
    let ring = ov.keyring_with_gaps();
    log.push(ov.writer(&owner, &ring).add_member(&dan.record, Role::Viewer, 0).unwrap());
    let dv = log.view(&dan);
    assert_eq!(dv.access_ended_at, None);
    assert!(dv.has_key(3) && dv.has_key(2) && !dv.has_key(1) && dv.has_key(0));
    assert!(dv.problems.is_empty(), "the current key arrived");
    // SEAL-49: an add whose wrap lacks the current key is reported.
    let eve = acct("evelyn");
    let ov = log.view(&owner);
    let ring = ov.keyring_with_gaps();
    let mut e = ov.writer(&owner, &ring).add_member(&eve.record, Role::Viewer, 0).unwrap();
    // Every key real except the current one.
    let mut junk = ov.keyring_with_gaps();
    junk.0.pop();
    junk.push(&SecretKey::generate());
    let h = &e.header;
    let ctx = wrap_context(&h.space, h.seq, &h.prev, &h.author, &eve.sign_pk());
    e.header.wraps = vec![Wrap(crypto::kem_seal(&eve.identity().kem_pk, &fixed::encode(&KeyRun { first: 0, keys: junk.0.clone() }), &ctx).unwrap())];
    e.sig = owner.signing.sign(ENTRY_SIG_LABEL, &fixed::encode(&e.header));
    log.push(e);
    let ev = log.view(&eve);
    assert_eq!(ev.access_ended_at, None);
    assert_eq!(ev.problems.len(), 1);
}

/// SEAL-48: once a space has newer entries, an older-format entry (whose
/// rules end access when a key is missing) is refused.
#[test]
fn older_format_entry_after_newer_ones_is_refused() {
    let (owner, bob) = (acct("owner"), acct("bobby"));
    let mut log = new_space(&owner);
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    log.push(v.writer(&owner, &ring).add_member(&bob.record, Role::Owner, 0).unwrap());
    let v = log.view(&bob);
    let mut ring = v.keyring().unwrap();
    ring.push(&SecretKey::generate());
    let op = Op::Rekey { recipients: vec![Recipient(owner.sign_pk()), Recipient(bob.sign_pk())] };
    let e = build_as(1, &bob, v.id, v.next_seq, v.head, v.epoch + 1, &ring, &[owner.identity(), bob.identity()], &[], &op).unwrap();
    log.push(e);
    let ov = log.view(&owner);
    assert_eq!(ov.epoch, 0);
    assert_eq!(ov.problems.len(), 1);
    assert_eq!(ov.access_ended_at, None);
}

/// REV-01: a "personal" space made by someone else can't take us in.
#[test]
fn nobody_can_be_added_to_a_personal_space() {
    let (eve, bob) = (acct("eveline"), acct("bobby"));
    let (e, _) = create_space(&eve, "A", true).unwrap();
    let mut log = Log { id: e.header.space, raw: vec![e.encode()] };
    let v = log.view(&eve);
    let ring = v.keyring().unwrap();
    log.push(v.writer(&eve, &ring).add_member(&bob.record, Role::Editor, 0).unwrap());
    let ev = log.view(&eve);
    assert_eq!(ev.members.len(), 1);
    assert_eq!(ev.problems.len(), 1);
    let bv = log.view(&bob);
    assert!(bv.members.iter().all(|(p, _)| p.sign_pk != bob.sign_pk()), "bob is never a member");
}

fn write(log: &mut Log, who: &Account, c: ContentOp) {
    let v = log.view(who);
    let ring = v.keyring().unwrap();
    log.push(v.writer(who, &ring).op(&Op::Content(c)).unwrap());
}

#[test]
fn batches_are_all_or_nothing_and_in_order() {
    let owner = acct("owner");
    let mut log = new_space(&owner);
    let dir: NodeId = crypto::random();
    let (fid, put) = file("a.txt");
    let ContentOp::PutFile { version, .. } = put else { unreachable!() };
    // A folder, then a file inside it: the second sees the first.
    write(
        &mut log,
        &owner,
        ContentOp::Batch(vec![
            ContentOp::NewFolder { id: dir, parent: None, name: "Docs".into() },
            ContentOp::PutFile { id: fid, parent: Some(Parent(dir)), name: "a.txt".into(), version: version.clone() },
        ]),
    );
    let v = log.view(&owner);
    assert!(v.problems.is_empty(), "{:?}", v.problems);
    assert_eq!(v.children(Some(dir)).count(), 1);
    // One bad change sinks the whole batch: the rename before it is not kept.
    write(&mut log, &owner, ContentOp::Batch(vec![ContentOp::Rename { id: dir, name: "Renamed".into() }, ContentOp::Purge { id: fid }]));
    let v = log.view(&owner);
    assert_eq!(v.problems.len(), 1);
    assert_eq!(v.nodes[&dir].name, "Docs");
    // Nested and empty batches are refused.
    write(&mut log, &owner, ContentOp::Batch(vec![ContentOp::Batch(vec![ContentOp::Trash { id: fid }])]));
    write(&mut log, &owner, ContentOp::Batch(vec![]));
    let v = log.view(&owner);
    assert_eq!(v.problems.len(), 3);
    assert!(!v.nodes[&fid].trashed);
    // Trash and purge in one go.
    write(&mut log, &owner, ContentOp::Batch(vec![ContentOp::Trash { id: dir }, ContentOp::Purge { id: dir }]));
    let v = log.view(&owner);
    assert_eq!(v.problems.len(), 3);
    assert!(v.nodes.is_empty());
}

#[test]
fn links_only_in_personal_spaces_and_never_as_folders() {
    let owner = acct("owner");
    let target: SpaceId = crypto::random();
    let link = |id, parent: Option<NodeId>, name: &str, space| ContentOp::Link { id, parent: parent.map(Parent), name: name.into(), space, node: [1; 16] };
    // A shared space refuses links.
    let mut shared = new_space(&owner);
    write(&mut shared, &owner, link(crypto::random(), None, "x", target));
    assert_eq!(shared.view(&owner).problems.len(), 1);

    let (e, _) = create_space(&owner, "Mine", true).unwrap();
    let mut mine = Log { id: e.header.space, raw: vec![e.encode()] };
    let own_id = mine.id;
    // Whose a space is comes from the Create entry's signature.
    assert_eq!(mine.view(&owner).creator, Some(owner.sign_pk()));
    let l: NodeId = crypto::random();
    write(&mut mine, &owner, link(l, None, "Reports", target));
    let v = mine.view(&owner);
    assert!(v.problems.is_empty(), "{:?}", v.problems);
    assert_eq!(v.nodes[&l].kind, NodeKind::Link { space: target, node: [1; 16] });
    // Its name is taken, it can't hold things, it can't point at its own space.
    write(&mut mine, &owner, link(crypto::random(), None, "reports", target));
    write(&mut mine, &owner, ContentOp::NewFolder { id: crypto::random(), parent: Some(Parent(l)), name: "in".into() });
    write(&mut mine, &owner, link(crypto::random(), None, "Self", own_id));
    let v = mine.view(&owner);
    assert_eq!(v.problems.len(), 3);
    // It renames, moves, trashes and purges like anything else.
    write(&mut mine, &owner, ContentOp::Rename { id: l, name: "Q1".into() });
    write(&mut mine, &owner, ContentOp::Batch(vec![ContentOp::Trash { id: l }, ContentOp::Purge { id: l }]));
    let v = mine.view(&owner);
    assert_eq!(v.problems.len(), 3);
    assert!(v.nodes.is_empty());
}

#[test]
fn copy_plan_keeps_versions_and_leaves_out_the_trash() {
    let owner = acct("owner");
    let mut log = new_space(&owner);
    let dir: NodeId = crypto::random();
    write(&mut log, &owner, ContentOp::NewFolder { id: dir, parent: None, name: "Docs".into() });
    let (f, put) = file("a.txt");
    let ContentOp::PutFile { version, .. } = put else { unreachable!() };
    for _ in 0..2 {
        write(&mut log, &owner, ContentOp::PutFile { id: f, parent: Some(Parent(dir)), name: "a.txt".into(), version: version.clone() });
    }
    let (g, put) = file("gone.txt");
    let ContentOp::PutFile { version: gv, .. } = put else { unreachable!() };
    write(&mut log, &owner, ContentOp::PutFile { id: g, parent: Some(Parent(dir)), name: "gone.txt".into(), version: gv });
    write(&mut log, &owner, ContentOp::Trash { id: g });
    let v = log.view(&owner);
    let plan = copy_plan(&v, dir, None, "Docs", false).unwrap();
    assert_eq!(plan.ops.len(), 3, "folder + two versions, no trashed file");
    assert_eq!(plan.blobs.len(), 1);
    // Replayed into a fresh space, it makes the same tree.
    let mut other = new_space(&owner);
    for op in into_batches(plan.ops) {
        write(&mut other, &owner, op);
    }
    let o = other.view(&owner);
    assert!(o.problems.is_empty(), "{:?}", o.problems);
    assert_eq!(o.children(Some(plan.top)).count(), 1);
    let with = copy_plan(&v, dir, None, "Docs", true).unwrap();
    assert_eq!(with.ops.len(), 5, "and with the trash: the trashed file, trashed");
    assert_eq!(free_name(&v, Some(dir), "a.txt", &Default::default()), "a (2).txt");
    assert_eq!(free_name(&v, Some(dir), "gone.txt", &Default::default()), "gone.txt");
}

#[test]
fn a_failed_batch_leaves_the_tree_exactly_as_it_was() {
    let owner = acct("owner");
    let mut log = new_space(&owner);
    let dir: NodeId = crypto::random();
    let (f, put) = file("a.txt");
    let ContentOp::PutFile { version, .. } = put else { unreachable!() };
    write(&mut log, &owner, ContentOp::NewFolder { id: dir, parent: None, name: "Docs".into() });
    write(&mut log, &owner, ContentOp::PutFile { id: f, parent: Some(Parent(dir)), name: "a.txt".into(), version });
    let before = log.view(&owner).nodes;
    // Trash and purge the folder (its file too), make a new one, then fail.
    let n: NodeId = crypto::random();
    write(
        &mut log,
        &owner,
        ContentOp::Batch(vec![
            ContentOp::Trash { id: dir },
            ContentOp::Purge { id: dir },
            ContentOp::NewFolder { id: n, parent: None, name: "New".into() },
            ContentOp::Rename { id: f, name: "gone.txt".into() },
        ]),
    );
    let v = log.view(&owner);
    assert_eq!(v.problems.len(), 1);
    assert_eq!(v.nodes, before);
}

fn put_named(name: &str, size: usize) -> ContentOp {
    let mut enc = crate::content::Encryptor::new(size as u64).unwrap();
    let data = vec![1u8; size];
    for part in data.chunks(crate::content::CHUNK_SIZE) {
        enc.next_chunk(part).unwrap();
    }
    while let Some(b) = enc.next_padding() {
        b.unwrap();
    }
    ContentOp::PutFile { id: crypto::random(), parent: None, name: name.into(), version: enc.finish("text/plain", 5).unwrap() }
}

/// The server can't tell names of different lengths, or small files of
/// different sizes, apart by an entry's length; members still read them.
#[test]
fn entry_length_hides_name_length_and_size() {
    let owner = acct("owner");
    let mut log = new_space(&owner);
    let mut lens = Vec::new();
    for (name, size) in [("a", 0usize), ("a much longer file name.txt", 3000), ("report-final-v2.pdf", 1)] {
        let v = log.view(&owner);
        let ring = v.keyring().unwrap();
        let e = v.writer(&owner, &ring).op(&Op::Content(put_named(name, size))).unwrap();
        lens.push(e.encode().len());
        log.push(e);
    }
    assert!(lens.windows(2).all(|w| w[0] == w[1]), "{lens:?}");
    let v = log.view(&owner);
    assert!(v.problems.is_empty(), "{:?}", v.problems);
    let mut names: Vec<_> = v.nodes.values().map(|n| n.name.clone()).collect();
    names.sort();
    assert_eq!(names, ["a", "a much longer file name.txt", "report-final-v2.pdf"]);
}

/// Entries written before padding (Body::Sealed) still read, next to new ones.
#[test]
fn unpadded_entries_from_before_still_read() {
    let owner = acct("owner");
    let mut log = new_space(&owner);
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    let (space, seq, prev, author) = (v.id, v.next_seq, v.head, owner.sign_pk());
    let epoch = v.epoch;
    let key = ring.key(epoch).unwrap();
    let op = Op::Content(put_named("old.txt", 10));
    let mut header =
        EntryHeader { version: ENTRY_VERSION, space, seq, prev, author, epoch, key_commit: key_commit(&space, epoch, &key), wraps: vec![], body: Vec::new() };
    let ct = crypto::seal(&body_key(&key, &space), &fixed::encode(&op), &body_aad(&header));
    header.body = fixed::encode(&Body::Sealed { settings: false, ct });
    let sig = owner.signing.sign(ENTRY_SIG_LABEL, &fixed::encode(&header));
    log.push(SignedEntry { header, sig });
    let v = log.view(&owner);
    let ring = v.keyring().unwrap();
    log.push(v.writer(&owner, &ring).op(&Op::Content(put_named("new.txt", 10))).unwrap());
    let v = log.view(&owner);
    assert!(v.problems.is_empty(), "{:?}", v.problems);
    assert_eq!(v.nodes.len(), 2);
}
