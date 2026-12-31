//! The real client (`sealstone_core::client::Session`) against a server
//! that lies. Each test switches on one lie and checks the client notices.
//! Tests for lies the client does not catch yet are marked with the open
//! finding they demonstrate.

mod evil;

use evil::{advance_clock, device, login, new_server, new_server_audited, now, run, signup};
use sealstone_core::api::LogLeaf;
use sealstone_core::client::{ClientError, TrustState};
use sealstone_core::crypto;
use sealstone_core::identity::Account;
use sealstone_core::space::Role;

/// Sara owns "Finance" with one file; Ali is an editor. Returns the server,
/// config, both sessions with their devices, and the space id.
macro_rules! two_people {
    ($srv:ident, $cfg:ident, $sara:ident, $sd:ident, $ali:ident, $ad:ident, $fin:ident) => {
        two_people!($srv, $cfg, $sara, $sd, $ali, $ad, $fin, _sara_dev);
    };
    ($srv:ident, $cfg:ident, $sara:ident, $sd:ident, $ali:ident, $ad:ident, $fin:ident, $sdev:ident) => {
        let ($srv, $cfg) = new_server();
        let ($sd, $ad) = (device(&$srv), device(&$srv));
        #[allow(unused_mut)]
        let (mut $sara, $sdev) = signup(&$sd, &$cfg, "sara").await;
        #[allow(unused_mut)]
        let (mut $ali, _) = signup(&$ad, &$cfg, "ali").await;
        let $fin = $sara.create_space(&$sd, "Finance").await.unwrap();
        $sara.upload(&$sd, &$fin, None, "a.txt", "text/plain", 1, b"first").await.unwrap();
        $sara.share(&$sd, &$fin, "ali", Role::Editor).await.unwrap();
        $ali.sync_all(&$ad).await.unwrap();
    };
}

// ---------------------------------------------------------------------------
// Lies the client catches today
// ---------------------------------------------------------------------------

#[test]
fn reordered_entries_are_refused() {
    run(async {
        two_people!(srv, cfg, sara, sd, _ali, _ad, fin, sdev);
        sara.upload(&sd, &fin, None, "b.txt", "text/plain", 1, b"b").await.unwrap();
        let d = device(&srv);
        let mut fresh = login(&d, &cfg, "sara", &sdev).await.unwrap();
        srv.borrow_mut().evil.reorder_for.insert("sara".into(), vec![0, 2, 1, 3]);
        assert!(fresh.sync_space(&d, &fin).await.is_err(), "reordered history accepted");
    });
}

#[test]
fn duplicated_entry_is_refused() {
    run(async {
        two_people!(srv, cfg, _sara, _sd, _ali, _ad, fin, sdev);
        let d = device(&srv);
        let mut fresh = login(&d, &cfg, "sara", &sdev).await.unwrap();
        srv.borrow_mut().evil.duplicate_entry = Some(1);
        assert!(fresh.sync_space(&d, &fin).await.is_err(), "replayed entry accepted");
    });
}

#[test]
fn dropped_entry_is_refused() {
    run(async {
        two_people!(srv, cfg, _sara, _sd, _ali, _ad, fin, sdev);
        let d = device(&srv);
        let mut fresh = login(&d, &cfg, "sara", &sdev).await.unwrap();
        srv.borrow_mut().evil.drop_entry = Some(1);
        assert!(fresh.sync_space(&d, &fin).await.is_err(), "hole in history accepted");
    });
}

#[test]
fn lying_about_log_indices_is_refused() {
    run(async {
        two_people!(srv, cfg, _sara, _sd, _ali, _ad, fin, sdev);
        let d = device(&srv);
        let mut fresh = login(&d, &cfg, "sara", &sdev).await.unwrap();
        // Shift indices by one: every inclusion proof is for the wrong leaf.
        srv.borrow_mut().evil.index_offset = 1;
        assert!(fresh.sync_space(&d, &fin).await.is_err(), "entries proven at the wrong log positions");
    });
}

#[test]
fn swapped_blob_is_refused() {
    run(async {
        two_people!(srv, cfg, sara, sd, ali, ad, fin);
        let b = sara.upload(&sd, &fin, None, "b.txt", "text/plain", 1, b"second file").await.unwrap();
        ali.sync_space(&ad, &fin).await.unwrap();
        let va = ali.space(&fin).unwrap().nodes.values().find(|n| n.name == "a.txt").unwrap().id;
        let a_ver = ali.file_version(&fin, &va, None).unwrap();
        let b_ver = ali.file_version(&fin, &b, None).unwrap();
        srv.borrow_mut().evil.swap_blob = Some((a_ver.chunks[0].blob, b_ver.chunks[0].blob));
        let mut got = Vec::new();
        assert!(ali.download(&ad, &fin, &a_ver, |c| got.extend(c)).await.is_err(), "another file's chunk accepted");
        assert!(got.is_empty(), "plaintext from a wrong chunk reached the app");
    });
}

#[test]
fn stale_witness_view_is_refused() {
    run(async {
        let (srv, cfg) = new_server();
        let d = device(&srv);
        let (mut sara, _) = signup(&d, &cfg, "sara").await;
        srv.borrow_mut().evil.cosign_time = Some(now() - 10 * 3600);
        assert!(sara.refresh_log(&d).await.is_err(), "a checkpoint witnessed 10 hours ago was accepted as current");
    });
}

#[test]
fn log_rollback_within_a_session_is_refused() {
    run(async {
        two_people!(srv, cfg, sara, sd, _ali, _ad, fin);
        let _ = fin;
        sara.refresh_log(&sd).await.unwrap();
        let size = srv.borrow().leaves.len();
        srv.borrow_mut().evil.checkpoint_size = Some(size - 1);
        assert!(sara.refresh_log(&sd).await.is_err(), "the log went backwards and the client accepted it");
    });
}

#[test]
fn forked_checkpoint_is_refused() {
    run(async {
        two_people!(srv, cfg, sara, sd, _ali, _ad, _fin);
        sara.refresh_log(&sd).await.unwrap();
        srv.borrow_mut().evil.fork_checkpoint = true;
        assert!(sara.refresh_log(&sd).await.is_err());
    });
}

#[test]
fn someone_elses_account_at_sign_in_is_refused() {
    run(async {
        two_people!(srv, cfg, _sara, sd, _ali, _ad, _fin, sdev);
        srv.borrow_mut().evil.login_as = Some("ali".into());
        assert!(login(&sd, &cfg, "sara", &sdev).await.is_err());
    });
}

#[test]
fn unlogged_fake_identity_is_refused() {
    run(async {
        two_people!(srv, cfg, sara, sd, _ali, _ad, fin);
        signup(&device(&srv), &cfg, "omar").await;
        // A fresh key for "omar" that the server holds, never logged.
        let (fake, _) = fake_account("omar");
        srv.borrow_mut().evil.swap_identity_of = Some(("omar".into(), fake.record.clone(), 3));
        assert!(sara.share(&sd, &fin, "omar", Role::Viewer).await.is_err());
    });
}

// ---------------------------------------------------------------------------
// Lies the client does not catch yet (open findings)
// ---------------------------------------------------------------------------

/// SEAL-01: the server logs a second identity record for "omar" (its own
/// keys), so the inclusion proof is real, but leaves the map pointing at the
/// real one. Sara shares with "omar": the map check must refuse.
#[test]
fn logged_second_identity_is_refused() {
    run(async {
        two_people!(srv, cfg, sara, sd, _ali, _ad, fin);
        signup(&device(&srv), &cfg, "omar").await;
        let (fake, _) = fake_account("omar");
        let idx = srv.borrow_mut().push_raw(LogLeaf::Identity(fake.record.clone()));
        let size = srv.borrow().leaves.len() as u64;
        let mr = LogLeaf::MapRoot { root: srv.borrow().map.root(), covers: size };
        srv.borrow_mut().push_raw(mr);
        let m = srv.borrow().map.clone();
        let n = srv.borrow().leaves.len() as u64;
        srv.borrow_mut().maps.insert(n, m);
        srv.borrow_mut().evil.swap_identity_of = Some(("omar".into(), fake.record.clone(), idx));
        let r = sara.share(&sd, &fin, "omar", Role::Viewer).await;
        assert!(r.is_err(), "Sara wrapped the space's keys to a key the server made for omar");
    });
}

/// SEAL-29: the same, but the server also publishes a map built as if
/// omar's real identity leaf were not there. With an auditing witness in
/// the trust policy, the auditor refuses to cosign and Sara's share fails.
#[test]
fn lying_map_for_a_second_identity_is_refused() {
    run(async {
        let (srv, cfg) = new_server_audited();
        let (sd, od) = (device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        signup(&od, &cfg, "omar").await;
        let real = srv.borrow().users["omar"].log_index;
        let (fake, _) = fake_account("omar");
        let idx = srv.borrow_mut().push_raw(LogLeaf::Identity(fake.record.clone()));
        srv.borrow_mut().publish_map_skipping(real);
        srv.borrow_mut().evil.swap_identity_of = Some(("omar".into(), fake.record.clone(), idx));
        let r = sara.share(&sd, &fin, "omar", Role::Viewer).await;
        assert!(r.is_err(), "Sara wrapped the space's keys to a key the server made for omar (map lied)");
    });
}

/// SEAL-29 without an auditor: Sara alone can't tell, but omar's own device
/// notices at its next sync (check_own_identity in sync_all).
#[test]
fn lying_map_is_noticed_by_the_victim_without_an_auditor() {
    run(async {
        let (srv, cfg) = new_server();
        let (sd, od) = (device(&srv), device(&srv));
        let (_sara, _) = signup(&sd, &cfg, "sara").await;
        let (mut omar, _) = signup(&od, &cfg, "omar").await;
        let real = srv.borrow().users["omar"].log_index;
        let (fake, _) = fake_account("omar");
        let idx = srv.borrow_mut().push_raw(LogLeaf::Identity(fake.record.clone()));
        srv.borrow_mut().publish_map_skipping(real);
        // The server answers omar's own lookups honestly; only the map lies.
        let _ = idx;
        assert!(omar.sync_all(&od).await.is_err(), "omar's device did not notice the map no longer shows its key");
    });
}

/// The auditing witness must not get in the way of an honest server.
/// `/log/update` must not let a server leave out the checkpoint's last leaf
/// (its MapRoot): the empty map would prove every user and space absent.
#[test]
fn log_update_without_its_last_leaf_is_refused() {
    run(async {
        two_people!(srv, cfg, sara, sd, ali, ad, fin);
        srv.borrow_mut().evil.update_without_leaf = true;
        sara.upload(&sd, &fin, None, "b.txt", "text/plain", 1, b"b").await.ok();
        let e = sara.refresh_log(&sd).await.err().expect("refused");
        assert!(matches!(e, ClientError::Check(_)), "{e:?}");
        let _ = (&ali, &ad);
    });
}

/// Servers from before `/log/update` (404) keep working through the
/// separate checkpoint and proof routes.
#[test]
fn server_without_log_update_still_works() {
    run(async {
        let (srv, cfg) = new_server();
        srv.borrow_mut().evil.no_log_update = true;
        let (sd, ad) = (device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let (mut ali, _) = signup(&ad, &cfg, "ali").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        sara.upload(&sd, &fin, None, "a.txt", "text/plain", 1, b"a").await.unwrap();
        sara.share(&sd, &fin, "ali", Role::Editor).await.unwrap();
        ali.sync_all(&ad).await.unwrap();
        assert!(ali.space(&fin).unwrap().nodes.values().any(|n| n.name == "a.txt"));
    });
}

#[test]
fn audited_honest_server_works() {
    run(async {
        let (srv, cfg) = new_server_audited();
        let (sd, ad) = (device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let (mut ali, _) = signup(&ad, &cfg, "ali").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        sara.upload(&sd, &fin, None, "a.txt", "text/plain", 1, b"a").await.unwrap();
        sara.share(&sd, &fin, "ali", Role::Editor).await.unwrap();
        ali.sync_all(&ad).await.unwrap();
        assert!(ali.space(&fin).unwrap().nodes.values().any(|n| n.name == "a.txt"));
    });
}

/// SEAL-01, the confidentiality half: Sara removes Ali, but the server keeps
/// serving Bob the space as it was before the removal. Bob keeps writing
/// under the old epoch key, which Ali still has.
#[test]
fn hidden_removal_is_detected_before_writing() {
    run(async {
        let (srv, cfg) = new_server();
        let (sd, bd, ad) = (device(&srv), device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let (mut bob, _) = signup(&bd, &cfg, "bob").await;
        let (mut ali, _) = signup(&ad, &cfg, "ali").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        sara.share(&sd, &fin, "bob", Role::Editor).await.unwrap();
        sara.share(&sd, &fin, "ali", Role::Editor).await.unwrap();
        bob.sync_all(&bd).await.unwrap();
        ali.sync_all(&ad).await.unwrap();
        let before = srv.borrow().spaces[&fin].entries.len() as u64;
        // From now on Bob only sees the space up to here.
        srv.borrow_mut().evil.freeze_for.insert("bob".into(), (fin, before));
        sara.remove_member(&sd, &fin, "ali").await.unwrap();
        // Bob's next write goes to a private fork that Ali can read.
        srv.borrow_mut().evil.shadow_appends_from.insert("bob".into(), vec!["ali".into()]);
        let wrote = bob.upload(&bd, &fin, None, "salaries.xlsx", "application/octet-stream", 1, b"secret numbers").await;
        if wrote.is_ok() {
            // Show the leak: Ali, removed, replays the frozen prefix plus
            // Bob's forked entry with the keys she still has.
            let s = srv.borrow();
            let mut raw: Vec<Vec<u8>> = s.spaces[&fin].entries[..before as usize].iter().map(|(b, _)| b.clone()).collect();
            raw.extend(s.shadow.entries[&fin].iter().map(|(_, b)| b.clone()));
            let mut view = sealstone_core::space::SpaceView::new(fin);
            view.apply_entries(&sealstone_core::space::ReaderKeys::from_account(&ali.account), &raw).unwrap();
            let leaked = view.nodes.values().any(|n| n.name == "salaries.xlsx");
            panic!("Bob encrypted a new file for a space whose removal the server hid from him; removed member can read it: {leaked}");
        }
    });
}

/// SEAL-50 (formal F2): the server keeps serving a writer the last
/// checkpoint from before a removal. It is still fresh (cosigned two
/// minutes ago, inside max_age), extends what the writer saw, and its map
/// agrees with the writer's view, so the writer encrypts a new file with
/// the old epoch key. The writer is told the change wasn't confirmed, but
/// the removed member already has the entry and the chunks.
#[test]
fn seal50_stale_checkpoint_hides_a_removal_from_a_writer() {
    run(async {
        let (srv, cfg) = new_server();
        let (sd, bd, ad) = (device(&srv), device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let (mut bob, _) = signup(&bd, &cfg, "bob").await;
        let (mut ali, _) = signup(&ad, &cfg, "ali").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        sara.share(&sd, &fin, "bob", Role::Editor).await.unwrap();
        sara.share(&sd, &fin, "ali", Role::Editor).await.unwrap();
        bob.sync_all(&bd).await.unwrap();
        ali.sync_all(&ad).await.unwrap();
        let (before, log_before) = {
            let s = srv.borrow();
            (s.spaces[&fin].entries.len() as u64, s.leaves.len())
        };
        // Sara removes Ali; the removal is logged and witnessed, two minutes
        // after Bob last looked.
        advance_clock(120);
        sara.remove_member(&sd, &fin, "ali").await.unwrap();
        // From now on the server shows Bob the log and space from before it,
        // with cosignatures from two minutes ago, and forks his writes to Ali.
        {
            let mut s = srv.borrow_mut();
            s.evil.checkpoint_size = Some(log_before);
            s.evil.cosign_time = Some(now() - 120);
            s.evil.freeze_for.insert("bob".into(), (fin, before));
            s.evil.shadow_appends_from.insert("bob".into(), vec!["ali".into()]);
        }
        let wrote = bob.upload(&bd, &fin, None, "salaries.xlsx", "application/octet-stream", 1, b"secret numbers").await;
        let s = srv.borrow();
        let Some(forked) = s.shadow.entries.get(&fin) else {
            return; // Bob's device refused to write: fixed.
        };
        let mut raw: Vec<Vec<u8>> = s.spaces[&fin].entries[..before as usize].iter().map(|(b, _)| b.clone()).collect();
        raw.extend(forked.iter().map(|(_, b)| b.clone()));
        let mut view = sealstone_core::space::SpaceView::new(fin);
        view.apply_entries(&sealstone_core::space::ReaderKeys::from_account(&ali.account), &raw).unwrap();
        let leaked = view.nodes.values().any(|n| n.name == "salaries.xlsx");
        assert!(!leaked, "a removed member reads a file written after her removal (writer was told: {:?})", wrote.err());
    });
}

/// SEAL-52 (formal F3): any editor, against an honest server, logs a normal
/// key change and then a ReplaceMember to a second, unlogged record with
/// the same version and keys. Every member's member check then fails on
/// each sync, so nobody can write and the owner can't remove them.
#[test]
fn seal52_unlogged_successor_does_not_brick_the_space() {
    run(async {
        use sealstone_core::identity::{Account, AccountSecrets, Authority, sign_change, sign_version};
        let (srv, cfg) = new_server();
        let (sd, ad) = (device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let (mut ali, _) = signup(&ad, &cfg, "ali").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        sara.share(&sd, &fin, "ali", Role::Editor).await.unwrap();
        ali.sync_all(&ad).await.unwrap();
        sara.sync_all(&sd).await.unwrap();
        // Ali (an ordinary editor running his own client) logs a normal
        // key change, as /identity/rotate would accept it.
        let v0 = ali.account.record.clone();
        let fs = AccountSecrets::generate();
        let mut id = v0.identity.clone();
        id.version += 1;
        id.prev = v0.hash();
        id.sign_pk = fs.sign_pk();
        id.kem_pk = fs.kem_pk();
        let v1 = sign_version(id.clone(), &fs, |m| Authority::Account(sign_change(&ali.account.signing, m))).unwrap();
        srv.borrow_mut().new_version("ali", v1.clone(), vec![]).unwrap();
        // A second, unlogged version 1 with the same keys.
        id.created_at += 1;
        let fork = sign_version(id, &fs, |m| Authority::Account(sign_change(&ali.account.signing, m))).unwrap();
        assert_ne!(fork, v1);
        let fork_acct = Account::from_secrets(fork.clone(), &fs).unwrap();
        let v = ali.space(&fin).unwrap();
        let ring = v.keyring().unwrap();
        let old = v0.identity.sign_pk;
        let after: Vec<_> = v.members.iter().map(|(p, _)| if p.sign_pk == old { fork.identity.clone() } else { p.clone() }).collect();
        let refs: Vec<_> = after.iter().collect();
        let (e, _) = v.writer(&fork_acct, &ring).replace_member(&old, &[], &fork, 0, &refs).unwrap();
        let req = sealstone_core::api::AppendEntry { entry: e.encode(), acl: None };
        let _: Vec<u8> =
            sealstone_core::client::Transport::post(&ad, &format!("/spaces/{}/entries", hex::encode(fin)), sealstone_core::fixed::encode(&req)).await.unwrap();
        // The honest server took it (author = Ali's current key).
        let r = sara.sync_all(&sd).await;
        eprintln!("sara sync: {:?}", r.as_ref().err());
        let r2 = sara.upload(&sd, &fin, None, "x.txt", "text/plain", 1, b"x").await;
        eprintln!("sara upload: {:?}", r2.as_ref().err());
        let r3 = sara.remove_member(&sd, &fin, "ali").await;
        eprintln!("sara remove ali: {:?}", r3.as_ref().err());
        assert!(r.is_ok() && r2.is_ok() && r3.is_ok(), "one editor made the space unusable for its owner");
    });
}

/// SEAL-52 follow-up: the member posts the ReplaceMember first and logs the
/// new version only after an owner's device has refused the entry. A device
/// that syncs later sees the record logged and accepts it: the two disagree
/// on members and epoch from then on.
#[test]
fn seal52_logging_the_record_later_does_not_split_members() {
    run(async {
        use sealstone_core::identity::{Account, AccountSecrets, Authority, sign_change, sign_version};
        let (srv, cfg) = new_server();
        let (sd, ad, bd) = (device(&srv), device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let (mut ali, _) = signup(&ad, &cfg, "ali").await;
        let (mut bob, _) = signup(&bd, &cfg, "bob").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        sara.share(&sd, &fin, "ali", Role::Editor).await.unwrap();
        sara.share(&sd, &fin, "bob", Role::Editor).await.unwrap();
        ali.sync_all(&ad).await.unwrap();
        sara.sync_all(&sd).await.unwrap();
        let v0 = ali.account.record.clone();
        let fs = AccountSecrets::generate();
        let mut id = v0.identity.clone();
        id.version += 1;
        id.prev = v0.hash();
        id.sign_pk = fs.sign_pk();
        id.kem_pk = fs.kem_pk();
        let v1 = sign_version(id, &fs, |m| Authority::Account(sign_change(&ali.account.signing, m))).unwrap();
        let acct = Account::from_secrets(v1.clone(), &fs).unwrap();
        ali.sync_space(&ad, &fin).await.unwrap();
        let v = ali.space(&fin).unwrap();
        let ring = v.keyring().unwrap();
        let old = v0.identity.sign_pk;
        let after: Vec<_> = v.members.iter().map(|(p, _)| if p.sign_pk == old { v1.identity.clone() } else { p.clone() }).collect();
        let refs: Vec<_> = after.iter().collect();
        // The ReplaceMember goes in before version 1 is logged (the server
        // takes an entry signed by keys it hasn't logged yet).
        let (e, _) = v.writer(&acct, &ring).replace_member(&old, &[], &v1, 0, &refs).unwrap();
        let req = sealstone_core::api::AppendEntry { entry: e.encode(), acl: None };
        let logged = std::mem::replace(&mut srv.borrow_mut().users.get_mut("ali").unwrap().identity, v1.clone());
        let _: Vec<u8> =
            sealstone_core::client::Transport::post(&ad, &format!("/spaces/{}/entries", hex::encode(fin)), sealstone_core::fixed::encode(&req)).await.unwrap();
        srv.borrow_mut().users.get_mut("ali").unwrap().identity = logged;
        // Sara's device judges it now: unlogged, so refused.
        let r = sara.sync_all(&sd).await;
        eprintln!("sara first sync {:?} rejected {} epoch {}", r.as_ref().err(), sara.space(&fin).unwrap().rejected_count(), sara.space(&fin).unwrap().epoch);
        // Sara keeps working on her view meanwhile.
        let up = sara.upload(&sd, &fin, None, "while-refused.txt", "text/plain", 1, b"w").await;
        eprintln!("sara upload while refusing: {:?}", up.as_ref().err());
        // Now Ali logs version 1, exactly the record in the entry.
        srv.borrow_mut().new_version("ali", v1.clone(), vec![]).unwrap();
        // Bob syncs for the first time and Sara again.
        let _ = bob.sync_all(&bd).await;
        let _ = sara.sync_all(&sd).await;
        // Sara (an owner) may have moved Ali to the logged version meanwhile:
        // compare once both have seen everything.
        let _ = bob.sync_all(&bd).await;
        let (sv, bv) = (sara.space(&fin).unwrap(), bob.space(&fin).unwrap());
        let keys = |v: &sealstone_core::space::SpaceView| v.members.iter().map(|(p, _)| p.sign_pk).collect::<Vec<_>>();
        eprintln!("sara epoch {} bob epoch {}", sv.epoch, bv.epoch);
        assert_eq!((sv.epoch, keys(sv)), (bv.epoch, keys(bv)), "two members' devices disagree on the space's members and key epoch");
        if let Ok(f) = up {
            assert!(
                sv.nodes.contains_key(&f) && bv.nodes.contains_key(&f),
                "a file saved while one device refused the entry is lost: sara {} bob {}",
                sv.nodes.contains_key(&f),
                bv.nodes.contains_key(&f)
            );
        }
    });
}

/// SEAL-17: an entry the witnesses never confirm is not applied, and the
/// writer is told the change may not have been saved.
#[test]
fn unconfirmed_entries_are_not_built_upon() {
    run(async {
        two_people!(srv, cfg, sara, sd, ali, ad, fin);
        // Ali's next entry goes to a fork only Sara sees; it is never logged.
        srv.borrow_mut().evil.shadow_appends_from.insert("ali".into(), vec!["sara".into()]);
        let wrote = ali.new_folder(&ad, &fin, None, "only on a fork").await;
        assert!(wrote.is_err(), "an append no witness confirmed was reported as saved");
        let _ = sara.sync_space(&sd, &fin).await;
        let shown = sara.space(&fin).unwrap().nodes.values().any(|n| n.name == "only on a fork");
        assert!(!shown, "an entry no witness has seen is shown as part of the space");
        // Ali's own view must not have it either.
        let mine = ali.space(&fin).unwrap().nodes.values().any(|n| n.name == "only on a fork");
        assert!(!mine, "the writer's own view applied an unconfirmed entry");
    });
}

/// SEAL-18: a returning device remembers the log it saw (export_trust /
/// import_trust), so a server that serves it an older, still fresh-looking
/// checkpoint is caught.
#[test]
fn rollback_across_sessions_is_refused() {
    run(async {
        two_people!(srv, cfg, sara, sd, _ali, _ad, fin, sdev);
        sara.upload(&sd, &fin, None, "c.txt", "text/plain", 1, b"c").await.unwrap();
        sara.sync_all(&sd).await.unwrap();
        let saved = TrustState::decode(&sara.export_trust().encode()).unwrap();
        let size = srv.borrow().leaves.len();
        // Sara signs in again on the same device; the server serves an
        // older size (still ending on a MapRoot).
        srv.borrow_mut().evil.checkpoint_size = Some(size - 2);
        let mut again = login(&sd, &cfg, "sara", &sdev).await.unwrap();
        again.import_trust(&saved).unwrap();
        let r = again.refresh_log(&sd).await;
        assert!(matches!(r, Err(ClientError::Check(_))), "a returning device accepted an older log than it had seen");
    });
}

/// A fresh account the server could make up for `name` (never logged).
fn fake_account(name: &str) -> (Account, sealstone_core::identity::AccountSecrets) {
    use sealstone_core::identity::{DeviceKey, RecoveryPublic};
    let rp = RecoveryPublic { sign_pk: crypto::SigningKey::generate().public(), kem_pk: crypto::KemSecret::generate().public().to_vec() };
    let dev = DeviceKey { device_id: crypto::random(), kem_pk: crypto::KemSecret::generate().public().to_vec() };
    Account::create(name, now(), &rp, dev).unwrap()
}
