//! The core's client flows (crates/core/tests/client_flow.rs) against the
//! real server: Postgres, disk storage, two real witnesses, HTTP.

mod common;

use common::{TestDevice as Device, TestServer, now};
use sealstone_core::account::DeviceState;
use sealstone_core::api;
use sealstone_core::client::{ClientConfig, ClientError, Login, Result, Session, TrustState};
use sealstone_core::space::Role;

const PW: &str = "copper lantern quietly orbits 77";
const PW2: &str = "violet harbor dances under 9 moons";
const PW3: &str = "seven pebbles whisper to the glacier";

async fn signup(d: &Device, cfg: &ClientConfig, name: &str) -> (Session, DeviceState) {
    let su = Session::signup(d, cfg.clone(), name, PW, None, "Laptop", now()).await.unwrap();
    (su.session, su.device)
}

fn ready(l: Result<Login>) -> Session {
    match l.unwrap() {
        Login::Ready(s) => s,
        Login::NeedsApproval(_) => panic!("expected an approved device"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_flow_two_people() {
    let srv = TestServer::start().await;
    let cfg = srv.cfg.clone();
    let (sara_dev, ali_dev) = (srv.device(), srv.device());
    let (mut sara, _) = signup(&sara_dev, &cfg, "sara").await;
    let (mut ali, _) = signup(&ali_dev, &cfg, "ali").await;
    sara.check_own_identity(&sara_dev).await.unwrap();

    // Personal space works.
    let mine = sara.personal_space;
    sara.sync_all(&sara_dev).await.unwrap();
    let f = sara.upload(&sara_dev, &mine, None, "notes.txt", "text/plain", 1, b"hello").await.unwrap();
    let v = sara.file_version(&mine, &f, None).unwrap();
    let mut got = Vec::new();
    sara.download(&sara_dev, &mine, &v, |c| got.extend(c)).await.unwrap();
    assert_eq!(got, b"hello");

    // Shared space with a member.
    let fin = sara.create_space(&sara_dev, "Finance").await.unwrap();
    let big: Vec<u8> = (0..(5 << 20)).map(|i| (i % 253) as u8).collect();
    let report = sara.upload(&sara_dev, &fin, None, "report.bin", "application/octet-stream", 1, &big).await.unwrap();
    sara.share(&sara_dev, &fin, "ali", Role::Editor).await.unwrap();

    let ids = ali.sync_all(&ali_dev).await.unwrap();
    assert!(ids.contains(&fin));
    let v = ali.space(&fin).unwrap();
    assert_eq!(v.name, "Finance");
    assert!(v.problems.is_empty());
    let fv = ali.file_version(&fin, &report, None).unwrap();
    let mut got = Vec::new();
    ali.download(&ali_dev, &fin, &fv, |c| got.extend(c)).await.unwrap();
    assert_eq!(got, big);
    let st = ali.space_status(&fin).unwrap();
    assert_eq!(st.pending, 0);
    assert_eq!(st.witnesses.len(), 2);

    // Ali writes; Sara sees it.
    let folder = ali.new_folder(&ali_dev, &fin, None, "Q4").await.unwrap();
    sara.sync_space(&sara_dev, &fin).await.unwrap();
    assert!(sara.space(&fin).unwrap().nodes.contains_key(&folder));

    // An editor can't add members.
    assert!(matches!(ali.share(&ali_dev, &fin, "sara", Role::Viewer).await, Err(ClientError::NotAllowed { .. })));

    // Sara removes Ali; Ali can't read what comes after.
    sara.remove_member(&sara_dev, &fin, "ali").await.unwrap();
    let after = sara.upload(&sara_dev, &fin, None, "after.txt", "text/plain", 1, b"secret").await.unwrap();
    assert!(ali.sync_space(&ali_dev, &fin).await.is_err() || !ali.space(&fin).unwrap().nodes.contains_key(&after));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_reload_password_change_and_recovery() {
    let srv = TestServer::start().await;
    let cfg = srv.cfg.clone();
    let d = srv.device();
    let su = Session::signup(&d, cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    let code = su.recovery_code.display();
    assert!(su.recovery_code.confirm_group(2, &code[5..9]));
    let (s, laptop) = (su.session, su.device);

    // Reload: reopen from the device state, the tab's key and the cookie.
    let key = s.reload_key();
    let again = Session::resume(&d, cfg.clone(), &laptop, &key).await.unwrap();
    assert_eq!(again.username(), "sara");
    // What the browser keeps is sealed to this session (REV-05): it opens
    // while the session lasts, and not once it has ended.
    let sealed = again.sealed_reload_key(&d).await.unwrap();
    assert!(!sealed.windows(32).any(|w| w == key));
    let back = Session::resume_sealed(&d, cfg.clone(), &laptop, &sealed).await.unwrap();
    assert_eq!(back.username(), "sara");
    {
        let d3 = srv.device();
        let mut s3 = ready(Session::login(&d3, cfg.clone(), "sara", PW, Some(&laptop)).await);
        s3.sync_all(&d3).await.unwrap();
        let sealed3 = s3.sealed_reload_key(&d3).await.unwrap();
        assert!(Session::resume_sealed(&d3, cfg.clone(), &laptop, &sealed).await.is_err(), "another session's record");
        s3.logout(&d3).await.unwrap();
        assert!(Session::resume_sealed(&d3, cfg.clone(), &laptop, &sealed3).await.is_err(), "after sign-out");
    }
    // Another browser's cookie doesn't open this device's bundle.
    let d2 = srv.device();
    let Login::NeedsApproval(mut pending) = Session::login(&d2, cfg.clone(), "sara", PW, None).await.unwrap() else { panic!("new browser must need approval") };
    assert!(Session::resume(&d2, cfg.clone(), &laptop, &key).await.is_err());
    // A copied device state alone (no password) opens nothing; with the
    // password it signs in as that device.
    let mut s = ready(Session::login(&srv.device(), cfg.clone(), "sara", PW, Some(&laptop)).await);

    // A new browser asks; the laptop approves with the code it shows.
    let shown = pending.request_device(&d2, "Phone").await.unwrap();
    assert!(pending.poll(&d2).await.unwrap().is_none());
    let reqs = s.pending_devices(&d).await.unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].name, "Phone");
    // A wrong code (say, from a phisher's own request) is refused.
    let other = sealstone_core::account::display_approval_code(&[9; 16]);
    assert!(matches!(s.approve_device(&d, &reqs[0], &other).await, Err(ClientError::NotAllowed { code: "device_code_mismatch", .. })));
    // A server that swaps the new device's key changes the code.
    let mut swapped = reqs[0].clone();
    swapped.kem_pk = sealstone_core::crypto::KemSecret::generate().public().to_vec();
    assert!(s.approve_device(&d, &swapped, &shown).await.is_err());
    s.approve_device(&d, &reqs[0], &shown.to_lowercase()).await.unwrap();
    let (phone_s, phone) = pending.poll(&d2).await.unwrap().unwrap();
    assert_eq!(phone_s.account.record, s.account.record);
    assert_eq!(s.devices(&d).await.unwrap().devices.len(), 2);
    ready(Session::login(&srv.device(), cfg.clone(), "sara", PW, Some(&phone)).await);

    // Wrong password.
    assert!(matches!(Session::login(&srv.device(), cfg.clone(), "sara", "not the password!!", Some(&laptop)).await, Err(ClientError::WrongPassword)));
    // Weak passwords are refused before anything is sent.
    assert!(matches!(s.change_password(&d, PW, "password123456").await, Err(ClientError::NotAllowed { code: "password_weak", .. })));
    // The current password is re-checked.
    assert!(matches!(s.change_password(&d, "wrong current password", PW2).await, Err(ClientError::WrongPassword)));
    // Unknown user looks the same.
    assert!(matches!(Session::login(&srv.device(), cfg.clone(), "nobody", PW, None).await, Err(ClientError::WrongPassword)));

    // Password change: every device keeps working with the new password.
    s.change_password(&d, PW, PW2).await.unwrap();
    assert!(Session::login(&srv.device(), cfg.clone(), "sara", PW, Some(&laptop)).await.is_err());
    ready(Session::login(&srv.device(), cfg.clone(), "sara", PW2, Some(&laptop)).await);
    ready(Session::login(&srv.device(), cfg.clone(), "sara", PW2, Some(&phone)).await);

    // The device list is in the logged identity.
    assert_eq!(s.account.record.identity.devices.len(), 2);
    assert_eq!(s.account.record.identity.version, 1);
    // This device can't remove itself.
    assert!(s.remove_devices(&d, PW2, &[laptop.device_id]).await.is_err());
    // Removing the phone: new account keys, logged; the phone can't
    // open the account any more, the laptop gets the new keys.
    let old_safety = s.safety_number();
    s.remove_devices(&d, PW2, &[phone.device_id]).await.unwrap();
    assert_ne!(s.safety_number(), old_safety);
    assert_eq!(s.account.record.identity.devices.len(), 1);
    assert!(matches!(Session::login(&srv.device(), cfg.clone(), "sara", PW2, Some(&phone)).await, Ok(Login::NeedsApproval(_))));
    let mut l2 = ready(Session::login(&srv.device(), cfg.clone(), "sara", PW2, Some(&laptop)).await);
    assert_eq!(l2.account.record, s.account.record);
    // A session opened before a change elsewhere notices it.
    let dd = srv.device();
    let mut l3 = ready(Session::login(&dd, cfg.clone(), "sara", PW2, Some(&laptop)).await);
    l3.sync_all(&dd).await.unwrap();
    s.rotate_keys(&d, PW2, &[]).await.unwrap();
    assert!(matches!(l3.sync_all(&dd).await, Err(ClientError::AccountChanged { by_recovery: false }) | Err(ClientError::Server { status: 401, .. })));
    drop(l2.sync_all(&srv.device()).await);

    // Recovery with the code: new keys, new code, this browser becomes
    // the only device (the laptop is removed).
    let d3 = srv.device();
    let r = Session::recover(&d3, cfg.clone(), "sara", &code, PW3, "Desktop", false).await.unwrap();
    assert_ne!(r.recovery_code.display(), code);
    assert!(matches!(r.session.account.record.authority, sealstone_core::identity::Authority::Recovery(_)));
    ready(Session::login(&srv.device(), cfg.clone(), "sara", PW3, Some(&r.device)).await);
    assert!(matches!(Session::login(&srv.device(), cfg.clone(), "sara", PW3, Some(&laptop)).await, Ok(Login::NeedsApproval(_))));
    // The old code no longer works.
    assert!(Session::recover(&srv.device(), cfg.clone(), "sara", &code, PW2, "x", true).await.is_err());
    // Keeping the other devices: they get the new keys.
    let code2 = r.recovery_code.display();
    let r2 = Session::recover(&srv.device(), cfg.clone(), "sara", &code2, PW, "Tablet", true).await.unwrap();
    assert_eq!(r2.session.account.record.identity.devices.len(), 2);
    ready(Session::login(&srv.device(), cfg.clone(), "sara", PW, Some(&r.device)).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation_moves_spaces_and_others_follow() {
    let srv = TestServer::start().await;
    let cfg = srv.cfg.clone();
    let (sd, ad, cd) = (srv.device(), srv.device(), srv.device());
    let (mut sara, _) = signup(&sd, &cfg, "sara").await;
    let (mut ali, _) = signup(&ad, &cfg, "ali").await;
    let (mut cem, cem_dev) = signup(&cd, &cfg, "cem").await;
    let fin = sara.create_space(&sd, "Finance").await.unwrap();
    let doc = sara.upload(&sd, &fin, None, "a.txt", "text/plain", 1, b"before").await.unwrap();
    sara.share(&sd, &fin, "ali", Role::Editor).await.unwrap();
    sara.share(&sd, &fin, "cem", Role::Editor).await.unwrap();
    ali.sync_all(&ad).await.unwrap();
    cem.sync_all(&cd).await.unwrap();
    let old_epoch = ali.space(&fin).unwrap().epoch;

    // Ali thinks his keys leaked: new keys; he moves himself in every
    // space (and the old files stay readable).
    let old_ali = ali.account.sign_pk();
    ali.rotate_keys(&ad, PW, &[]).await.unwrap();
    let v = ali.space(&fin).unwrap();
    assert!(v.problems.is_empty(), "{:?}", v.problems);
    assert!(v.epoch > old_epoch);
    assert_eq!(v.role_of(&ali.account.sign_pk()), Some(Role::Editor));
    assert_eq!(v.role_of(&old_ali), None);
    let fv = ali.file_version(&fin, &doc, None).unwrap();
    let mut got = Vec::new();
    ali.download(&ad, &fin, &fv, |c| got.extend(c)).await.unwrap();
    assert_eq!(got, b"before");

    // Sara sees the change, with the new safety number to compare.
    sara.sync_all(&sd).await.unwrap();
    let ch = sara.key_changes().to_vec();
    assert_eq!(ch.len(), 1, "{ch:?}");
    assert_eq!(ch[0].username, "ali");
    assert!(!ch[0].by_recovery);
    assert_eq!(ch[0].new_safety_number, ali.safety_number());
    let after = sara.upload(&sd, &fin, None, "b.txt", "text/plain", 1, b"after").await.unwrap();
    ali.sync_space(&ad, &fin).await.unwrap();
    assert!(ali.space(&fin).unwrap().nodes.contains_key(&after));

    // Cem rotates too; Sara's next sync sees it, and his other sign-in
    // still reads the space.
    let old_cem = cem.account.sign_pk();
    cem.rotate_keys(&cd, PW, &[]).await.unwrap();
    sara.sync_all(&sd).await.unwrap();
    let v = sara.space(&fin).unwrap();
    assert_eq!(v.role_of(&old_cem), None);
    assert_eq!(v.role_of(&cem.account.sign_pk()), Some(Role::Editor));
    let d = srv.device();
    let mut cem2 = ready(Session::login(&d, cfg.clone(), "cem", PW, Some(&cem_dev)).await);
    cem2.sync_all(&d).await.unwrap();
    assert!(cem2.space(&fin).unwrap().nodes.contains_key(&after));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_between_sign_ins() {
    let srv = TestServer::start().await;
    let cfg = srv.cfg.clone();
    let d = srv.device();
    let (mut sara, laptop) = signup(&d, &cfg, "sara").await;
    let fin = sara.create_space(&d, "Finance").await.unwrap();
    sara.upload(&d, &fin, None, "a", "text/plain", 1, b"a").await.unwrap();
    sara.sync_all(&d).await.unwrap();
    let saved = TrustState::decode(&sara.export_trust().encode()).unwrap();
    assert!(saved.log.is_some() && !saved.heads.is_empty());

    // Next visit: consistent state loads and syncs.
    let mut next = ready(Session::login(&d, cfg.clone(), "sara", PW, Some(&laptop)).await);
    next.import_trust(&saved).unwrap();
    next.sync_all(&d).await.unwrap();

    // A log that is shorter than what this device saw is a rollback.
    let mut rolled = saved.clone();
    rolled.log = rolled.log.map(|(n, r)| (n + 10, r));
    let mut s2 = ready(Session::login(&d, cfg.clone(), "sara", PW, Some(&laptop)).await);
    s2.import_trust(&rolled).unwrap();
    assert!(s2.sync_all(&d).await.is_err());

    // A space whose history differs from what this device saw.
    let mut forked = saved.clone();
    for h in forked.heads.iter_mut() {
        h.2 = api::HashBytes([7; 32]);
    }
    let mut s3 = ready(Session::login(&d, cfg.clone(), "sara", PW, Some(&laptop)).await);
    s3.import_trust(&forked).unwrap();
    // Only those spaces are marked; sync and sign-in carry on.
    s3.sync_all(&d).await.unwrap();
    assert!(forked.heads.iter().all(|h| s3.space_error(&h.0.0).is_some() && s3.space(&h.0.0).is_none()));
    assert_eq!(s3.broken_spaces().count(), forked.heads.len());
}
