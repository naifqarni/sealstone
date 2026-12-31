//! Device sign-in, sign-in limits and storage accounting.

mod common;

use common::{TestServer, now};
use sealstone_core::account::DeviceState;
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

/// OPAQUE sign-in over raw HTTP with a chosen device id and proof.
async fn raw_login(
    srv: &TestServer,
    username: &str,
    device_id: Option<api::DeviceId>,
    proof: impl FnOnce(&[u8; 16]) -> Option<[u8; 64]>,
) -> (u16, Option<api::SessionInfo>) {
    use opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};
    use sealstone_core::auth::{self, ActiveSuite as S};
    let http = reqwest::Client::new();
    let url = |p: &str| format!("{}{}{}", srv.base, api::API_PREFIX, p);
    let c = ClientLogin::<S>::start(&mut auth::rng(), PW.as_bytes()).unwrap();
    let body = fixed::encode(&api::LoginStart { username: username.into(), credential_request: c.message.serialize().to_vec() });
    let r = http.post(url("/login/start")).header(api::CSRF_HEADER, "1").header("content-type", api::CONTENT_TYPE).body(body).send().await.unwrap();
    assert_eq!(r.status(), 200);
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
    let body = fixed::encode(&api::LoginFinish {
        login_id: st.login_id,
        credential_finalization: fin.message.serialize().to_vec(),
        device_id,
        device_proof: proof(&st.login_id),
    });
    let r = http.post(url("/login/finish")).header(api::CSRF_HEADER, "1").header("content-type", api::CONTENT_TYPE).body(body).send().await.unwrap();
    let code = r.status().as_u16();
    let info = if code == 200 { Some(fixed::decode(&r.bytes().await.unwrap()).unwrap()) } else { None };
    (code, info)
}

async fn signup(srv: &TestServer) -> (common::TestDevice, Session, DeviceState) {
    let d = srv.device();
    let su = Session::signup(&d, srv.cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    srv.wait_witnessed().await;
    (d, su.session, su.device)
}

/// A session is bound to a device only with that device's login key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_session_needs_the_device_key() {
    let srv = TestServer::start().await;
    let (_d, _s, dev) = signup(&srv).await;
    let id = dev.device_id;

    // The password and the device id, without a proof: a plain session.
    let (code, info) = raw_login(&srv, "sara", Some(id), |_| None).await;
    assert_eq!(code, 200);
    assert!(info.unwrap().device.is_none());

    // A proof by some other key: a plain session.
    let other = sealstone_core::crypto::SigningKey::from_seed([5; 32]);
    let (_, info) = raw_login(&srv, "sara", Some(id), |l| Some(api::device_login_proof(&other, "sara", l, &id, common::ORIGIN_LOG))).await;
    assert!(info.unwrap().device.is_none());

    // A proof for another server: a plain session.
    let (_, info) = raw_login(&srv, "sara", Some(id), |l| Some(api::device_login_proof(&dev.login_key(), "sara", l, &id, "elsewhere.example/log"))).await;
    assert!(info.unwrap().device.is_none());

    // The device itself: bound.
    let (_, info) = raw_login(&srv, "sara", Some(id), |l| Some(api::device_login_proof(&dev.login_key(), "sara", l, &id, common::ORIGIN_LOG))).await;
    assert!(info.unwrap().device.is_some());

    // And through the client.
    let Login::Ready(_) = Session::login(&srv.device(), srv.cfg.clone(), "sara", PW, Some(&dev)).await.unwrap() else { panic!("device") };
}

/// A device stored before devices had login keys proves itself once with
/// its device key from the logged identity, then signs in as before. A
/// browser with only the password can't.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn older_device_claims_its_login_key_once() {
    let srv = TestServer::start().await;
    let (_d, _s, dev) = signup(&srv).await;
    sqlx::query("UPDATE devices SET login_pk = NULL").execute(&srv.state.db).await.unwrap();

    // Password only: the claim nonce is sealed to the device, so it can't be answered.
    let anon = srv.device();
    let Login::NeedsApproval(_) = Session::login(&anon, srv.cfg.clone(), "sara", PW, None).await.unwrap() else { panic!("no device") };
    let c: api::DeviceClaimChallenge =
        fixed::decode(&anon.post("/devices/claim/start", fixed::encode(&api::DeviceClaimStart { device_id: dev.device_id })).await.unwrap()).unwrap();
    assert!(!c.sealed.is_empty());
    let fake = sealstone_core::crypto::SigningKey::from_seed([6; 32]);
    let nonce = [0u8; 32];
    let proof = api::device_login_proof(&fake, "sara", nonce[..16].try_into().unwrap(), &dev.device_id, common::ORIGIN_LOG);
    let r = anon.post("/devices/claim", fixed::encode(&api::DeviceClaim { device_id: dev.device_id, nonce, login_pk: fake.public(), proof })).await;
    assert_eq!(status(r), 403);
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM devices WHERE login_pk IS NOT NULL").fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(n, 0);

    // The device itself: claimed during sign-in, and bound.
    let Login::Ready(_) = Session::login(&srv.device(), srv.cfg.clone(), "sara", PW, Some(&dev)).await.unwrap() else { panic!("device") };
    let (pk,): (Vec<u8>,) = sqlx::query_as("SELECT login_pk FROM devices").fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(pk, dev.login_pk());
    // Only once: a claimed device has nothing left to claim.
    let r = anon.post("/devices/claim/start", fixed::encode(&api::DeviceClaimStart { device_id: dev.device_id })).await;
    assert_eq!(status(r), 404);
    let Login::Ready(_) = Session::login(&srv.device(), srv.cfg.clone(), "sara", PW, Some(&dev)).await.unwrap() else { panic!("device") };
}

/// Malformed sign-in starts from elsewhere don't use up the owner's sign-ins.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_sign_ins_do_not_block_the_owner() {
    let srv = TestServer::start().await;
    let (d, _s, dev) = signup(&srv).await;
    let Login::Ready(_s) = Session::login(&d, srv.cfg.clone(), "sara", PW, Some(&dev)).await.unwrap() else { panic!() };
    let anon = srv.device();
    let garbage = fixed::encode(&api::LoginStart { username: "sara".into(), credential_request: vec![0; 96] });
    for _ in 0..25 {
        let _ = anon.post("/login/start", garbage.clone()).await;
    }
    srv.state.limits.failures.succeeded("sara", "127.0.0.1".parse().unwrap());
    let r = Session::login(&d, srv.cfg.clone(), "sara", PW, Some(&dev)).await;
    assert!(r.is_ok(), "{:?}", r.err());
}

/// Space entries count against the storage quota.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entries_count_against_the_storage_quota() {
    let srv = TestServer::start_with(common::Opts { quota_mib: 1, ..Default::default() }).await;
    let (d, sara, _) = signup(&srv).await;
    let key = &sara.account.signing;
    let mut total = 0usize;
    let mut refused = false;
    for i in 0..4u8 {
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
    assert!(refused || used as usize >= total, "{total} bytes of entries, {used} charged");
    assert!(used <= 1 << 20);
}

/// The reload secret is the same for one session, differs between
/// sessions, and is gone once the session ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_secret_lives_with_the_session() {
    let srv = TestServer::start().await;
    let (d, s, dev) = signup(&srv).await;
    let a: api::ReloadSecret = fixed::decode(&d.get("/session/reload-secret").await.unwrap()).unwrap();
    let a2: api::ReloadSecret = fixed::decode(&d.get("/session/reload-secret").await.unwrap()).unwrap();
    assert_eq!(a.secret, a2.secret);
    let d2 = srv.device();
    let Login::Ready(_) = Session::login(&d2, srv.cfg.clone(), "sara", PW, Some(&dev)).await.unwrap() else { panic!("device") };
    let b: api::ReloadSecret = fixed::decode(&d2.get("/session/reload-secret").await.unwrap()).unwrap();
    assert_ne!(a.secret, b.secret);
    s.logout(&d).await.unwrap();
    assert_eq!(status(d.get("/session/reload-secret").await), 401);
    assert_eq!(status(srv.device().get("/session/reload-secret").await), 401);
}

async fn start(t: &common::TestDevice, id: api::DeviceId) -> sealstone_core::client::Result<Vec<u8>> {
    t.post("/devices/claim/start", fixed::encode(&api::DeviceClaimStart { device_id: id })).await
}

/// A claim works once, only with the nonce it was given, and only for a
/// device without a login key that is still in the logged identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_claim_rules() {
    let srv = TestServer::start().await;
    let (_d, _s, dev) = signup(&srv).await;
    let finish = |nonce: [u8; 32]| {
        let proof = api::device_claim_proof(&dev.login_key(), "sara", &nonce, &dev.device_id, common::ORIGIN_LOG);
        fixed::encode(&api::DeviceClaim { device_id: dev.device_id, nonce, login_pk: dev.login_pk(), proof })
    };
    // A device that already has a login key: nothing to claim.
    let anon = srv.device();
    let Login::NeedsApproval(_) = Session::login(&anon, srv.cfg.clone(), "sara", PW, None).await.unwrap() else { panic!() };
    assert_eq!(status(start(&anon, dev.device_id).await), 404);
    // A device id that isn't in the identity.
    sqlx::query("UPDATE devices SET login_pk = NULL").execute(&srv.state.db).await.unwrap();
    assert_eq!(status(start(&anon, [9; 16]).await), 404);

    // The right nonce once; a second use or a stale nonce is refused.
    let c: api::DeviceClaimChallenge = fixed::decode(&start(&anon, dev.device_id).await.unwrap()).unwrap();
    let nonce = dev.open_claim(&c.sealed).unwrap();
    assert_eq!(status(anon.post("/devices/claim", finish([1; 32])).await), 403);
    assert_eq!(status(anon.post("/devices/claim", finish(nonce)).await), 403, "the failed try used the claim up");
    let c: api::DeviceClaimChallenge = fixed::decode(&start(&anon, dev.device_id).await.unwrap()).unwrap();
    let nonce = dev.open_claim(&c.sealed).unwrap();
    sqlx::query("UPDATE device_claims SET expires_at = now() - interval '1 second'").execute(&srv.state.db).await.unwrap();
    assert_eq!(status(anon.post("/devices/claim", finish(nonce)).await), 403, "expired");
    // A sign-in proof can't stand in for a claim proof.
    let c: api::DeviceClaimChallenge = fixed::decode(&start(&anon, dev.device_id).await.unwrap()).unwrap();
    let nonce = dev.open_claim(&c.sealed).unwrap();
    let login_proof = api::device_login_proof(&dev.login_key(), "sara", nonce[..16].try_into().unwrap(), &dev.device_id, common::ORIGIN_LOG);
    let body = fixed::encode(&api::DeviceClaim { device_id: dev.device_id, nonce, login_pk: dev.login_pk(), proof: login_proof });
    assert_eq!(status(anon.post("/devices/claim", body).await), 403);
    // And the real thing.
    let c: api::DeviceClaimChallenge = fixed::decode(&start(&anon, dev.device_id).await.unwrap()).unwrap();
    let nonce = dev.open_claim(&c.sealed).unwrap();
    let info: api::SessionInfo = fixed::decode(&anon.post("/devices/claim", finish(nonce)).await.unwrap()).unwrap();
    assert!(info.device.is_some());
    // Now claimed: another browser can't claim it again.
    let other = srv.device();
    let Login::NeedsApproval(_) = Session::login(&other, srv.cfg.clone(), "sara", PW, None).await.unwrap() else { panic!() };
    assert_eq!(status(start(&other, dev.device_id).await), 404);
}
