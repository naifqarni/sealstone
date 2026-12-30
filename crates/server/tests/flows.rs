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
    assert!(matches!(s.change_password(&d, PW, "password123456", false).await, Err(ClientError::NotAllowed { code: "password_weak", .. })));
    // The current password is re-checked.
    assert!(matches!(s.change_password(&d, "wrong current password", PW2, false).await, Err(ClientError::WrongPassword)));
    // Unknown user looks the same.
    assert!(matches!(Session::login(&srv.device(), cfg.clone(), "nobody", PW, None).await, Err(ClientError::WrongPassword)));

    // Password change: every device keeps working with the new password.
    s.change_password(&d, PW, PW2, false).await.unwrap();
    assert!(Session::login(&srv.device(), cfg.clone(), "sara", PW, Some(&laptop)).await.is_err());
    ready(Session::login(&srv.device(), cfg.clone(), "sara", PW2, Some(&laptop)).await);
    ready(Session::login(&srv.device(), cfg.clone(), "sara", PW2, Some(&phone)).await);

    // Removing the phone: it can't open the account any more.
    s.remove_device(&d, &phone.device_id).await.unwrap();
    assert!(matches!(Session::login(&srv.device(), cfg.clone(), "sara", PW2, Some(&phone)).await, Ok(Login::NeedsApproval(_))));

    // Recovery with the code makes a new device; the laptop still works.
    let d3 = srv.device();
    let r = Session::recover(&d3, cfg.clone(), "sara", &code, PW3, "Desktop").await.unwrap();
    assert_ne!(r.recovery_code.display(), code);
    ready(Session::login(&srv.device(), cfg.clone(), "sara", PW3, Some(&r.device)).await);
    ready(Session::login(&srv.device(), cfg.clone(), "sara", PW3, Some(&laptop)).await);
    // The old code no longer works.
    assert!(Session::recover(&srv.device(), cfg.clone(), "sara", &code, PW2, "x").await.is_err());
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
    assert!(s3.sync_all(&d).await.is_err());
}
