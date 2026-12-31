//! Fresh review, Dec 31: regression tests for the server findings fixed in
//! PR 29 (SEAL-57, 62, 63). Each asserts the fixed behaviour.

mod common;

use common::{TestServer, now};
use sealstone_core::api;
use sealstone_core::client::{ClientError, Login, Session, Transport};
use sealstone_core::fixed;
use sealstone_core::space::{EntryHeader, SignedEntry};

const PW: &str = "copper lantern quietly orbits 77";

fn status(r: sealstone_core::client::Result<Vec<u8>>) -> u16 {
    match r {
        Ok(_) => 200,
        Err(ClientError::Server { status, .. }) => status,
        Err(e) => panic!("unexpected {e:?}"),
    }
}

/// OPAQUE sign-in over raw HTTP with a chosen device id (no device secret).
async fn password_only_login(srv: &TestServer, username: &str, device_id: Option<api::DeviceId>) -> (u16, Option<String>, Option<api::SessionInfo>) {
    use opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};
    use sealstone_core::auth::{self, ActiveSuite as S};
    let http = reqwest::Client::new();
    let url = |p: &str| format!("{}{}{}", srv.base, api::API_PREFIX, p);
    let c = ClientLogin::<S>::start(&mut auth::rng(), PW.as_bytes()).unwrap();
    let body = fixed::encode(&api::LoginStart { username: username.into(), credential_request: c.message.serialize().to_vec() });
    let r = http.post(url("/login/start")).header(api::CSRF_HEADER, "1").header("content-type", api::CONTENT_TYPE).body(body).send().await.unwrap();
    if r.status() != 200 {
        return (r.status().as_u16(), None, None);
    }
    let st: api::LoginStartResponse = fixed::decode(&r.bytes().await.unwrap()).unwrap();
    let resp = CredentialResponse::<S>::deserialize(&st.credential_response).unwrap();
    let fin = c
        .state
        .finish(
            &mut auth::rng(),
            PW.as_bytes(),
            resp,
            ClientLoginFinishParameters::new(Some(auth::CONTEXT), auth::identifiers(username, common::ORIGIN_LOG), None),
        )
        .unwrap();
    let body =
        fixed::encode(&api::LoginFinish { login_id: st.login_id, credential_finalization: fin.message.serialize().to_vec(), device_id, device_proof: None });
    let r = http.post(url("/login/finish")).header(api::CSRF_HEADER, "1").header("content-type", api::CONTENT_TYPE).body(body).send().await.unwrap();
    let code = r.status().as_u16();
    let cookie = r.headers().get("set-cookie").map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string());
    let info = if code == 200 { Some(fixed::decode(&r.bytes().await.unwrap()).unwrap()) } else { None };
    (code, cookie, info)
}

/// R-1: the password alone (plus a device id read from the unauthenticated
/// recovery endpoint) yields a full device session: list/revoke the owner's
/// sessions, read every space, and delete the owner's blobs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal57_password_alone_gets_no_device_session() {
    let srv = TestServer::start().await;
    let d = srv.device();
    let su = Session::signup(&d, srv.cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    let sara = su.session;
    srv.wait_witnessed().await;
    let sp = hex::encode(sara.personal_space);
    // Sara stores an encrypted chunk.
    let chunk = vec![9u8; 1000];
    let bid = hex::encode(sealstone_core::crypto::sha256(&chunk));
    assert_eq!(status(d.put(&format!("/spaces/{sp}/blobs/{bid}"), chunk).await), 200);

    // The device id is public (it is in the logged identity).
    let dev = *sara.device_id();

    // Attacker knows only the password; claims Sara's device id.
    let (code, _cookie, info) = password_only_login(&srv, "sara", Some(dev)).await;
    let bound = code == 200 && info.and_then(|i| i.device).is_some();
    assert!(!bound, "the server bound a password-only sign-in to a device it never authenticated");
    let _ = (bid, d);
}

/// R-2: the per-username sign-in bucket (30/min, burst 20) is charged before
/// anything else and is not bypassed by known-device cookies, so a stranger
/// sending one garbage /login/start every 2 s locks the owner out of
/// sign-in, re-auth (password change, key rotation) and recovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal62_stranger_cannot_lock_owner_out_of_sign_in() {
    let srv = TestServer::start().await;
    let d = srv.device();
    let su = Session::signup(&d, srv.cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    let sara_state = su.device;
    srv.wait_witnessed().await;
    // Sara signs in once from this browser so it holds a known-device cookie.
    let Login::Ready(_s) = Session::login(&d, srv.cfg.clone(), "sara", PW, Some(&sara_state)).await.unwrap() else { panic!() };

    // Stranger: garbage login starts (no password knowledge needed).
    let anon = srv.device();
    let garbage = fixed::encode(&api::LoginStart { username: "sara".into(), credential_request: vec![0; 96] });
    for _ in 0..25 {
        let _ = anon.post("/login/start", garbage.clone()).await;
    }
    // Simulate the stranger being on another address: clear the per-source
    // failure counter (it is keyed by (user, ip); the test has one IP).
    srv.state.limits.failures.succeeded("sara", "127.0.0.1".parse().unwrap());

    // The owner, on a known device, with the right password: refused.
    let r = Session::login(&d, srv.cfg.clone(), "sara", PW, Some(&sara_state)).await;
    assert!(r.is_ok(), "a stranger's garbage sign-ins locked the owner out: {:?}", r.err());
}

/// R-3: space entries are not charged to any quota. With a 1 MiB quota an
/// account stores many MiB of entries (and permanent log leaves).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal63_entries_count_against_the_storage_quota() {
    let srv = TestServer::start_with(common::Opts { quota_mib: 1, ..Default::default() }).await;
    let d = srv.device();
    let su = Session::signup(&d, srv.cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    let sara = su.session;
    srv.wait_witnessed().await;
    let key = &sara.account.signing;
    let mut total = 0usize;
    let mut refused = false;
    for i in 0..4u8 {
        // A fresh space per entry (seq 0), each nearly 4 MiB.
        let mut space = [0u8; 32];
        space[0] = 0xee;
        space[1] = i;
        let header = EntryHeader {
            version: sealstone_core::space::ENTRY_VERSION,
            space,
            seq: 0,
            prev: [0; 32],
            author: key.public(),
            epoch: 0,
            key_commit: [0; 32],
            wraps: vec![],
            body: vec![0x41; (4 << 20) - 1024],
        };
        let sig = key.sign("sealstone/v1/entry", &fixed::encode(&header));
        let e = SignedEntry { header, sig }.encode();
        total += e.len();
        let r = d.post(&format!("/spaces/{}/entries", hex::encode(space)), fixed::encode(&api::AppendEntry { entry: e, acl: None })).await;
        if status(r) != 200 {
            refused = true;
            break;
        }
    }
    let (used,): (i64,) = sqlx::query_as("SELECT storage_used FROM accounts WHERE username = 'sara'").fetch_one(&srv.state.db).await.unwrap();
    assert!(refused || used as usize >= total, "{total} bytes of entries stored against a 1 MiB quota, {used} charged");
}

/// Public log endpoints with edge inputs must not panic or 500.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_log_edges() {
    let srv = TestServer::start().await;
    let d = srv.device();
    Session::signup(&d, srv.cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    srv.wait_witnessed().await;
    let anon = srv.device();
    for q in ["old=0&new=0", "old=0&new=1", "old=1&new=1", "old=18446744073709551615&new=18446744073709551615", "old=2&new=1"] {
        let s = status(anon.get(&format!("/log/consistency?{q}")).await);
        assert!(s == 200 || s == 400, "{q}: {s}");
    }
}
