//! The core's client flows (crates/core/tests/client_flow.rs) against the
//! real server: Postgres, disk storage, two real witnesses, HTTP.

mod common;

use common::{TestServer, now};
use sealstone_core::client::{ClientError, Session};
use sealstone_core::space::Role;

const PW: &str = "copper lantern quietly orbits 77";
const PW2: &str = "violet harbor dances under 9 moons";
const PW3: &str = "seven pebbles whisper to the glacier";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_flow_two_people() {
    let srv = TestServer::start().await;
    let cfg = srv.cfg.clone();
    let (sara_dev, ali_dev) = (srv.device(), srv.device());
    let mut sara = Session::signup(&sara_dev, cfg.clone(), "sara", PW, None, now()).await.unwrap().session;
    let mut ali = Session::signup(&ali_dev, cfg.clone(), "ali", PW, None, now()).await.unwrap().session;
    srv.wait_witnessed().await;
    sara.check_own_identity(&sara_dev).await.unwrap();

    let mine = sara.personal_space;
    sara.sync_all(&sara_dev).await.unwrap();
    let f = sara.upload(&sara_dev, &mine, None, "notes.txt", "text/plain", 1, b"hello").await.unwrap();
    let v = sara.file_version(&mine, &f, None).unwrap();
    let mut got = Vec::new();
    sara.download(&sara_dev, &mine, &v, |c| got.extend(c)).await.unwrap();
    assert_eq!(got, b"hello");

    let fin = sara.create_space(&sara_dev, "Finance").await.unwrap();
    let big: Vec<u8> = (0..(5 << 20)).map(|i| (i % 253) as u8).collect();
    let report = sara.upload(&sara_dev, &fin, None, "report.bin", "application/octet-stream", 1, &big).await.unwrap();
    srv.wait_witnessed().await;
    sara.share(&sara_dev, &fin, "ali", Role::Editor).await.unwrap();
    srv.wait_witnessed().await;

    let ids = ali.sync_all(&ali_dev).await.unwrap();
    assert!(ids.contains(&fin));
    let view = ali.space(&fin).unwrap();
    assert_eq!(view.name, "Finance");
    assert!(view.problems.is_empty(), "{:?}", view.problems);
    let fv = ali.file_version(&fin, &report, None).unwrap();
    let mut got = Vec::new();
    ali.download(&ali_dev, &fin, &fv, |c| got.extend(c)).await.unwrap();
    assert_eq!(got, big);
    let st = ali.space_status(&fin).unwrap();
    assert_eq!(st.pending, 0);
    assert_eq!(st.witnesses.len(), 2);

    let folder = ali.new_folder(&ali_dev, &fin, None, "Q4").await.unwrap();
    srv.wait_witnessed().await;
    sara.sync_space(&sara_dev, &fin).await.unwrap();
    assert!(sara.space(&fin).unwrap().nodes.contains_key(&folder));

    // An editor can't add members.
    assert!(matches!(ali.share(&ali_dev, &fin, "sara", Role::Viewer).await, Err(ClientError::NotAllowed { .. })));

    sara.remove_member(&sara_dev, &fin, "ali").await.unwrap();
    let after = sara.upload(&sara_dev, &fin, None, "after.txt", "text/plain", 1, b"secret").await.unwrap();
    srv.wait_witnessed().await;
    // The server's ACL now refuses Ali outright, and the keys would anyway.
    assert!(ali.sync_space(&ali_dev, &fin).await.is_err() || !ali.space(&fin).unwrap().nodes.contains_key(&after));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_password_change_and_recovery() {
    let srv = TestServer::start().await;
    let cfg = srv.cfg.clone();
    let d = srv.device();
    let su = Session::signup(&d, cfg.clone(), "sara", PW, None, now()).await.unwrap();
    let code = su.recovery_code.display();
    let s = su.session;
    srv.wait_witnessed().await;

    let local = s.local_unlock();
    let again = Session::resume(&d, cfg.clone(), &local).await.unwrap();
    assert_eq!(again.username(), "sara");
    let d2 = srv.device();
    let _other = Session::login(&d2, cfg.clone(), "sara", PW).await.unwrap();
    assert!(Session::resume(&d2, cfg.clone(), &local).await.is_err());

    assert!(matches!(Session::login(&srv.device(), cfg.clone(), "sara", "not the password!!").await, Err(ClientError::WrongPassword)));
    assert!(matches!(Session::login(&srv.device(), cfg.clone(), "nobody", PW).await, Err(ClientError::WrongPassword)));

    let mut s = s;
    assert!(matches!(s.change_password(&d, PW, "password123456", false).await, Err(ClientError::NotAllowed { code: "password_weak", .. })));
    assert!(matches!(s.change_password(&d, "wrong current password", PW2, false).await, Err(ClientError::WrongPassword)));
    s.change_password(&d, PW, PW2, false).await.unwrap();
    assert!(Session::login(&srv.device(), cfg.clone(), "sara", PW).await.is_err());
    Session::login(&srv.device(), cfg.clone(), "sara", PW2).await.unwrap();
    // The other session (d2) was signed out by the change.
    assert!(Session::resume(&d2, cfg.clone(), &_other.local_unlock()).await.is_err());

    let d3 = srv.device();
    let r = Session::recover(&d3, cfg.clone(), "sara", &code, PW3).await.unwrap();
    assert_ne!(r.recovery_code.display(), code);
    Session::login(&srv.device(), cfg.clone(), "sara", PW3).await.unwrap();
    assert!(Session::recover(&srv.device(), cfg.clone(), "sara", &code, PW2).await.is_err());
}
