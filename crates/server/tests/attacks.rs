//! Contract and attack tests: every route, called the wrong way.

mod common;

use common::{Opts, TestDevice as Device, TestServer, now};
use sealstone_core::account::DeviceState;
use sealstone_core::api::{self, AclChange};
use sealstone_core::client::{ClientError, Login, Session, Transport};
use sealstone_core::fixed;
use sealstone_core::space::{self, Role};
use sealstone_server::config::SignupMode;

const PW: &str = "copper lantern quietly orbits 77";

async fn user(srv: &TestServer, name: &str) -> (Device, Session) {
    let (d, s, _) = user_dev(srv, name).await;
    (d, s)
}

async fn user_dev(srv: &TestServer, name: &str) -> (Device, Session, DeviceState) {
    let d = srv.device();
    let su = Session::signup(&d, srv.cfg.clone(), name, PW, None, "Laptop", now()).await.unwrap();
    (d, su.session, su.device)
}

fn hex(b: &[u8]) -> String {
    hex::encode(b)
}

fn status(r: sealstone_core::client::Result<Vec<u8>>) -> u16 {
    match r {
        Ok(_) => 200,
        Err(ClientError::Server { status, .. }) => status,
        Err(e) => panic!("unexpected {e:?}"),
    }
}

fn code(r: sealstone_core::client::Result<Vec<u8>>) -> String {
    match r {
        Err(ClientError::Server { code, .. }) => code,
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csrf_and_origin_checks() {
    let srv = TestServer::start().await;
    let (d, _s) = user(&srv, "sara").await;
    let url = d.url("/logout");
    // No CSRF header.
    let r = d.http.post(&url).header("origin", &d.base).send().await.unwrap();
    assert_eq!(r.status(), 403);
    // Wrong origin.
    let r = d.http.post(&url).header(api::CSRF_HEADER, "1").header("origin", "https://evil.example").send().await.unwrap();
    assert_eq!(r.status(), 403);
    // "null" origin (sandboxed iframes, file://).
    let r = d.http.post(&url).header(api::CSRF_HEADER, "1").header("origin", "null").send().await.unwrap();
    assert_eq!(r.status(), 403);
    // Cross-site fetch metadata.
    let r = d.http.post(&url).header(api::CSRF_HEADER, "1").header("sec-fetch-site", "cross-site").send().await.unwrap();
    assert_eq!(r.status(), 403);
    // The real thing still works.
    assert_eq!(status(d.post("/logout", vec![]).await), 200);
    // And the session is gone afterwards.
    assert_eq!(status(d.get("/session").await), 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_out_requests_are_refused() {
    let srv = TestServer::start().await;
    let (owner_dev, owner) = user(&srv, "sara").await;
    let _ = owner_dev;
    let anon = srv.device();
    let sp = hex(&owner.personal_space);
    for p in [
        "/session",
        "/sessions",
        "/spaces",
        &format!("/spaces/{sp}"),
        &format!("/spaces/{sp}/entries"),
        "/identities/sara",
        &format!("/spaces/{sp}/blobs/{}", hex(&[0; 32])),
    ] {
        assert_eq!(status(anon.get(p).await), 401, "GET {p}");
    }
    let inc = fixed::encode(&api::InclusionRequest { size: 1, indices: vec![0] });
    assert_eq!(status(anon.post("/log/inclusion", inc).await), 401);
    assert_eq!(status(anon.put(&format!("/spaces/{sp}/blobs/{}", hex(&sealstone_core::crypto::sha256(b"x"))), b"x".to_vec()).await), 401);
    assert_eq!(status(anon.post("/logout", vec![]).await), 401);
    // A made-up cookie is no better.
    let fake = reqwest::Client::new();
    let r = fake.get(anon.url("/spaces")).header("cookie", format!("sealstone_dev={}", hex(&[9; 32]))).send().await.unwrap();
    assert_eq!(r.status(), 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_and_roles() {
    let srv = TestServer::start().await;
    let (sd, mut sara) = user(&srv, "sara").await;
    let (ad, mut ali) = user(&srv, "ali").await;
    let (md, _mallory) = user(&srv, "mallory").await;
    srv.wait_witnessed().await;
    let fin = sara.create_space(&sd, "Finance").await.unwrap();
    sara.upload(&sd, &fin, None, "a.txt", "text/plain", 1, b"hello").await.unwrap();
    srv.wait_witnessed().await;
    sara.share(&sd, &fin, "ali", Role::Viewer).await.unwrap();
    srv.wait_witnessed().await;
    ali.sync_all(&ad).await.unwrap();
    let sp = hex(&fin);
    let blob = sealstone_core::crypto::sha256(b"some ciphertext");

    // A stranger sees nothing, and can't tell the space exists.
    assert_eq!(status(md.get(&format!("/spaces/{sp}/entries")).await), 404);
    assert_eq!(status(md.get(&format!("/spaces/{sp}")).await), 404);
    assert_eq!(status(md.get(&format!("/spaces/{}/entries", hex(&[7; 32]))).await), 404);
    assert_eq!(status(md.put(&format!("/spaces/{sp}/blobs/{}", hex(&blob)), b"some ciphertext".to_vec()).await), 404);
    let e = fixed::decode::<api::EntryBatch>(&sd.get(&format!("/spaces/{sp}/entries")).await.unwrap()).unwrap();
    let replay = fixed::encode(&api::AppendEntry { entry: e.entries[1].bytes.clone(), acl: None });
    assert_eq!(status(md.post(&format!("/spaces/{sp}/entries"), replay.clone()).await), 404);
    // Malformed ids are not found either (no oracle on the id format).
    assert_eq!(status(md.get("/spaces/ZZ/entries").await), 404);
    assert_eq!(status(md.get(&format!("/spaces/{}/entries", sp.to_uppercase())).await), 404);

    // A viewer reads but can't write.
    assert_eq!(status(ad.get(&format!("/spaces/{sp}/entries")).await), 200);
    assert_eq!(status(ad.put(&format!("/spaces/{sp}/blobs/{}", hex(&blob)), b"some ciphertext".to_vec()).await), 403);
    assert_eq!(status(ad.post(&format!("/spaces/{sp}/entries"), replay.clone()).await), 403);

    // Replaying an old entry as the owner is not the head.
    assert_eq!(code(sd.post(&format!("/spaces/{sp}/entries"), replay).await), "not_head");

    // An editor can write blobs but can't delete them or change members.
    sara.set_role(&sd, &fin, "ali", Role::Editor).await.unwrap();
    assert_eq!(status(ad.put(&format!("/spaces/{sp}/blobs/{}", hex(&blob)), b"some ciphertext".to_vec()).await), 200);
    assert_eq!(status(ad.delete(&format!("/spaces/{sp}/blobs/{}", hex(&blob))).await), 403);
    assert_eq!(status(ad.get(&format!("/spaces/{sp}/blobs/{}", hex(&blob))).await), 200);
    let view = ali.sync_space(&ad, &fin).await.unwrap().clone();
    let kr = view.keyring().unwrap();
    let w = view.writer(&ali.account, &kr);
    let rename = w.op(&space::Op::Rename { name: "Mine now".into() }).unwrap();
    let req = fixed::encode(&api::AppendEntry { entry: rename.encode(), acl: Some(AclChange::Add { username: "mallory".into(), role: Role::Owner }) });
    assert_eq!(status(ad.post(&format!("/spaces/{sp}/entries"), req).await), 403);
    assert_eq!(status(md.get(&format!("/spaces/{sp}/entries")).await), 404, "mallory must not have been added");

    // The owner deletes; the blob is gone.
    assert_eq!(status(sd.delete(&format!("/spaces/{sp}/blobs/{}", hex(&blob))).await), 200);
    assert_eq!(status(sd.get(&format!("/spaces/{sp}/blobs/{}", hex(&blob))).await), 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entries_must_be_signed_by_the_caller_and_follow_the_head() {
    let srv = TestServer::start().await;
    let (sd, mut sara) = user(&srv, "sara").await;
    let (md, mallory) = user(&srv, "mallory").await;
    srv.wait_witnessed().await;
    // Mallory posts a new space signed by her own key while signed in as herself: fine.
    let (genesis, _) = space::create_space(&mallory.account, "M", false).unwrap();
    let id = genesis.header.space;
    // Sara can't post Mallory-signed entries.
    let req = fixed::encode(&api::AppendEntry { entry: genesis.encode(), acl: None });
    assert_eq!(status(sd.post(&format!("/spaces/{}/entries", hex(&id)), req.clone()).await), 400);
    // Path and entry must name the same space.
    assert_eq!(status(md.post(&format!("/spaces/{}/entries", hex(&[1; 32])), req.clone()).await), 400);
    assert_eq!(status(md.post(&format!("/spaces/{}/entries", hex(&id)), req.clone()).await), 200);
    // Creating it twice is refused.
    assert_eq!(status(md.post(&format!("/spaces/{}/entries", hex(&id)), req).await), 409);

    // A tampered signature is refused.
    let fin = sara.create_space(&sd, "Finance").await.unwrap();
    let view = sara.sync_space(&sd, &fin).await.unwrap().clone();
    let kr = view.keyring().unwrap();
    let w = view.writer(&sara.account, &kr);
    let mut e = w.op(&space::Op::Rename { name: "x".into() }).unwrap();
    e.sig[0] ^= 1;
    let req = fixed::encode(&api::AppendEntry { entry: e.encode(), acl: None });
    assert_eq!(status(sd.post(&format!("/spaces/{}/entries", hex(&fin)), req).await), 400);
    // Trailing garbage after a valid entry is refused (canonical encoding only).
    let mut bytes = w.op(&space::Op::Rename { name: "y".into() }).unwrap().encode();
    bytes.push(0);
    let req = fixed::encode(&api::AppendEntry { entry: bytes, acl: None });
    assert_eq!(status(sd.post(&format!("/spaces/{}/entries", hex(&fin)), req).await), 400);
    // Wrong content type.
    let r = sd
        .http
        .post(sd.url(&format!("/spaces/{}/entries", hex(&fin))))
        .header(api::CSRF_HEADER, "1")
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acl_rules() {
    let srv = TestServer::start().await;
    let (sd, mut sara) = user(&srv, "sara").await;
    let (_ad, _ali) = user(&srv, "ali").await;
    srv.wait_witnessed().await;
    // The personal space can't be shared.
    let mine = sara.personal_space;
    let view = sara.sync_space(&sd, &mine).await.unwrap().clone();
    let kr = view.keyring().unwrap();
    let w = view.writer(&sara.account, &kr);
    let e = w.op(&space::Op::Rename { name: "My files".into() }).unwrap();
    let req = fixed::encode(&api::AppendEntry { entry: e.encode(), acl: Some(AclChange::Add { username: "ali".into(), role: Role::Viewer }) });
    assert_eq!(status(sd.post(&format!("/spaces/{}/entries", hex(&mine)), req).await), 400);
    // The last owner can't remove themselves.
    let fin = sara.create_space(&sd, "Finance").await.unwrap();
    let view = sara.sync_space(&sd, &fin).await.unwrap().clone();
    let kr = view.keyring().unwrap();
    let w = view.writer(&sara.account, &kr);
    let e = w.op(&space::Op::Rename { name: "F".into() }).unwrap();
    let req = fixed::encode(&api::AppendEntry { entry: e.encode(), acl: Some(AclChange::Remove { username: "sara".into() }) });
    assert_eq!(status(sd.post(&format!("/spaces/{}/entries", hex(&fin)), req).await), 400);
    // Unknown accounts can't be added.
    let req = fixed::encode(&api::AppendEntry { entry: e.encode(), acl: Some(AclChange::Add { username: "nobody".into(), role: Role::Viewer }) });
    assert_eq!(status(sd.post(&format!("/spaces/{}/entries", hex(&fin)), req).await), 400);
    // A refused ACL change also refuses its entry (the head didn't move).
    let (next,) = fixed::decode::<api::SpaceSummary>(&sd.get(&format!("/spaces/{}", hex(&fin))).await.unwrap()).map(|s| (s.next_seq,)).unwrap();
    assert_eq!(next, view.entry_hashes.len() as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blob_checks_and_quota() {
    let srv = TestServer::start_with(Opts { quota_mib: 1, ..Default::default() }).await;
    let (sd, sara) = user(&srv, "sara").await;
    let sp = hex(&sara.personal_space);
    // Name must be the hash of the bytes.
    assert_eq!(status(sd.put(&format!("/spaces/{sp}/blobs/{}", hex(&[0; 32])), b"abc".to_vec()).await), 400);
    // Too large.
    let big = vec![7u8; sealstone_core::content::MAX_BLOB_BYTES + 1];
    let r = sd.put(&format!("/spaces/{sp}/blobs/{}", hex(&sealstone_core::crypto::sha256(&big))), big).await;
    assert_eq!(status(r), 413);
    // Quota: 1 MiB.
    let a = vec![1u8; 700 * 1024];
    let b = vec![2u8; 700 * 1024];
    assert_eq!(status(sd.put(&format!("/spaces/{sp}/blobs/{}", hex(&sealstone_core::crypto::sha256(&a))), a.clone()).await), 200);
    // Same chunk again: idempotent, not charged twice.
    assert_eq!(status(sd.put(&format!("/spaces/{sp}/blobs/{}", hex(&sealstone_core::crypto::sha256(&a))), a.clone()).await), 200);
    assert_eq!(code(sd.put(&format!("/spaces/{sp}/blobs/{}", hex(&sealstone_core::crypto::sha256(&b))), b.clone()).await), "quota_exceeded");
    // Deleting frees the quota.
    assert_eq!(status(sd.delete(&format!("/spaces/{sp}/blobs/{}", hex(&sealstone_core::crypto::sha256(&a)))).await), 200);
    assert_eq!(status(sd.put(&format!("/spaces/{sp}/blobs/{}", hex(&sealstone_core::crypto::sha256(&b))), b).await), 200);
    // Log entries count too (REV-10): the blob plus a few small entries.
    let (used,): (i64,) = sqlx::query_as("SELECT storage_used FROM accounts WHERE username = 'sara'").fetch_one(&srv.state.db).await.unwrap();
    assert!((700 * 1024..700 * 1024 + 64 * 1024).contains(&used), "{used}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signup_modes_and_invites() {
    let srv = TestServer::start_with(Opts { signup: SignupMode::Invite, ..Default::default() }).await;
    let d = srv.device();
    // The page shows the invite field on these codes, so they must be exact.
    let code_of = |r: sealstone_core::client::Result<sealstone_core::client::Signup>| match r {
        Err(ClientError::Server { status: 403, code, .. }) => code,
        other => panic!("expected a 403, got {:?}", other.err()),
    };
    assert_eq!(code_of(Session::signup(&d, srv.cfg.clone(), "sara", PW, None, "Laptop", now()).await), "invite_required");
    assert_eq!(code_of(Session::signup(&d, srv.cfg.clone(), "sara", PW, Some("0000-bad".into()), "Laptop", now()).await), "invite_invalid");
    let code = sealstone_server::auth::create_invite(&srv.state, 1, "test").await.unwrap();
    // Spaces around a pasted code don't matter.
    Session::signup(&d, srv.cfg.clone(), "sara", PW, Some(format!(" {code} ")), "Laptop", now()).await.unwrap();
    // Single use.
    assert_eq!(code_of(Session::signup(&srv.device(), srv.cfg.clone(), "ali", PW, Some(code), "Laptop", now()).await), "invite_invalid");

    let closed = TestServer::start_with(Opts { signup: SignupMode::Closed, ..Default::default() }).await;
    assert_eq!(code_of(Session::signup(&closed.device(), closed.cfg.clone(), "sara", PW, None, "Laptop", now()).await), "signup_closed");

    // Taken usernames.
    let open = TestServer::start().await;
    Session::signup(&open.device(), open.cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    assert!(Session::signup(&open.device(), open.cfg.clone(), "sara", PW, None, "Laptop", now()).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_attempts_are_single_use_and_throttled() {
    let srv = TestServer::start().await;
    let (_d, _s) = user(&srv, "sara").await;
    // An unknown username still gets an OPAQUE answer of the same shape.
    let start = |u: &str| fixed::encode(&api::LoginStart { username: u.into(), credential_request: vec![0; 96] });
    let anon = srv.device();
    let a = anon.post("/login/start", start("sara")).await;
    let b = anon.post("/login/start", start("nobody")).await;
    // A garbage request is refused the same way for both, and isn't
    // counted against the account (REV-09).
    assert_eq!(status(a), status(b));

    // Finishing an unknown or reused attempt fails.
    let fin = fixed::encode(&api::LoginFinish { login_id: [0; 16], credential_finalization: vec![0; 64], device_id: None, device_proof: None });
    assert_eq!(status(anon.post("/login/finish", fin).await), 401);

    // Unfinished or failed sign-ins count (OPAQUE detects a wrong password on
    // the device). After ten, even the right password waits; other users don't.
    for _ in 0..10 {
        assert!(matches!(Session::login(&srv.device(), srv.cfg.clone(), "sara", "wrong password here 1", None).await, Err(ClientError::WrongPassword)));
    }
    let (_d2, _ali) = user(&srv, "ali").await;
    Session::login(&srv.device(), srv.cfg.clone(), "ali", PW, None).await.unwrap();
    let r = Session::login(&srv.device(), srv.cfg.clone(), "sara", PW, None).await;
    assert!(matches!(r, Err(ClientError::Server { status: 429, .. })), "{:?}", r.err());
    // The throttle is per source; that's what keeps strangers from locking the owner out.
    let n: u32 = sealstone_server::limits::FailureCounter::PER_SOURCE;
    assert_eq!(n, 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_address_trying_many_accounts_is_slowed() {
    let srv = TestServer::start_with(Opts { signin_failures_per_ip: 5, ..Default::default() }).await;
    let (d, _s) = user(&srv, "sara").await;
    // One common password on many accounts from one address. Signing in to
    // one's own account between guesses gives nothing back, and right
    // passwords cost nothing.
    for i in 0..5 {
        Session::login(&srv.device(), srv.cfg.clone(), "sara", PW, None).await.unwrap();
        let r = Session::login(&srv.device(), srv.cfg.clone(), &format!("user{i}"), "summer holiday 2027 common", None).await;
        assert!(matches!(r, Err(ClientError::WrongPassword)), "{:?}", r.err());
    }
    // Full: new browsers at that address wait, even with the right password.
    let r = Session::login(&srv.device(), srv.cfg.clone(), "user9", "summer holiday 2027 common", None).await;
    assert!(matches!(r, Err(ClientError::Server { status: 429, .. })), "{:?}", r.err());
    let r = Session::login(&srv.device(), srv.cfg.clone(), "sara", PW, None).await;
    assert!(matches!(r, Err(ClientError::Server { status: 429, .. })), "{:?}", r.err());
    // A browser that signed in to the account before isn't locked out.
    Session::login(&d, srv.cfg.clone(), "sara", PW, None).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_does_not_reveal_accounts() {
    let srv = TestServer::start().await;
    let (_d, _s) = user(&srv, "sara").await;
    let anon = srv.device();
    let ask = |u: &str| fixed::encode(&api::RecoveryStart { username: u.into() });
    // /recovery/start shows nothing about the account (REV-11): only a challenge.
    let real = anon.post("/recovery/start", ask("sara")).await.unwrap();
    let fake = anon.post("/recovery/start", ask("nobody")).await.unwrap();
    assert_eq!(real.len(), fake.len());
    let real: api::Challenge = fixed::decode(&real).unwrap();
    let fake: api::Challenge = fixed::decode(&fake).unwrap();
    assert_ne!(real.challenge, fake.challenge);
    // A wrong code and an unknown name get the same answer.
    let open = |u: &str, c: [u8; 32]| fixed::encode(&api::RecoveryOpen { username: u.into(), challenge: c, signature: [7; 64] });
    let r = anon.post("/recovery/open", open("sara", real.challenge)).await;
    let f = anon.post("/recovery/open", open("nobody", fake.challenge)).await;
    assert!(matches!(&r, Err(ClientError::Server { status: 403, code, .. }) if code == "recovery_code_wrong"), "{r:?}");
    assert!(matches!(&f, Err(ClientError::Server { status: 403, code, .. }) if code == "recovery_code_wrong"), "{f:?}");
    // Many recovery requests by strangers don't touch the account's challenges.
    for _ in 0..10 {
        anon.post("/recovery/start", ask("sara")).await.unwrap();
    }
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM pending_registrations WHERE purpose = 'recovery'").fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(n, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_list_and_revoke() {
    let srv = TestServer::start().await;
    let (d1, s1, laptop) = user_dev(&srv, "sara").await;
    let d2 = srv.device();
    let Login::Ready(s2) = Session::login(&d2, srv.cfg.clone(), "sara", PW, Some(&laptop)).await.unwrap() else { panic!("device") };
    let list = s1.sessions(&d1).await.unwrap();
    assert_eq!(list.sessions.len(), 2);
    assert_eq!(list.sessions.iter().filter(|s| s.current).count(), 1);
    s1.revoke_session(&d1, &s2.session_id).await.unwrap();
    assert_eq!(status(d2.get("/session").await), 401);
    // Someone else's session id can't be revoked.
    let (d3, s3) = user(&srv, "ali").await;
    let _ = s3;
    assert_eq!(status(d3.delete(&format!("/sessions/{}", hex(&s1.session_id))).await), 404);
    assert_eq!(status(d1.get("/session").await), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_endpoints() {
    let srv = TestServer::start().await;
    let (d, mut s) = user(&srv, "sara").await;
    srv.wait_witnessed().await;
    let cp = String::from_utf8(d.get("/log/checkpoint").await.unwrap()).unwrap();
    let v = srv.cfg.trust.verify(&cp, now()).unwrap();
    assert_eq!(v.witnesses.len(), 2);
    let size = v.checkpoint.size;
    // Out-of-range proofs.
    let inc = |size: u64, idx: u64| fixed::encode(&api::InclusionRequest { size, indices: vec![idx] });
    assert_eq!(status(d.post("/log/inclusion", inc(size, size)).await), 400);
    assert_eq!(status(d.post("/log/inclusion", inc(size + 100, 0)).await), 400);
    assert_eq!(status(d.post("/log/inclusion", fixed::encode(&api::InclusionRequest { size, indices: vec![0; 257] })).await), 400);
    assert_eq!(status(d.get(&format!("/log/consistency?old={}&new=1", size)).await), if size > 1 { 400 } else { 200 });
    assert_eq!(status(d.get(&format!("/log/consistency?old=0&new={}", size + 1)).await), 400);
    assert_eq!(status(d.get(&format!("/log/consistency?old=1&new={size}")).await), 200);
    // The client's own log refresh works against it.
    s.refresh_log(&d).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn security_headers_and_unknown_paths() {
    let srv = TestServer::start().await;
    let d = srv.device();
    let r = d.http.get(d.url("/log/checkpoint")).send().await.unwrap();
    let h = r.headers();
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["cache-control"], "no-store");
    assert!(h["content-security-policy"].to_str().unwrap().contains("default-src 'none'"));
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["referrer-policy"], "no-referrer");
    let r = d.http.get(d.url("/nope")).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let r = d.http.get(format!("{}/healthz", d.base)).send().await.unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identities() {
    let srv = TestServer::start().await;
    let (d, mut s) = user(&srv, "sara").await;
    let (_a, ali) = user(&srv, "ali").await;
    srv.wait_witnessed().await;
    let l: api::IdentityLookup = fixed::decode(&d.get("/identities/ali").await.unwrap()).unwrap();
    assert_eq!(l.record, ali.account.record);
    assert_eq!(status(d.get("/identities/nobody").await), 404);
    assert_eq!(status(d.get("/identities/..%2f..").await), 404);
    s.lookup(&d, "ali").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_updates_socket() {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, http::HeaderValue};
    let srv = TestServer::start().await;
    let (d, mut s, dev) = user_dev(&srv, "sara").await;
    // Wrong origin is refused before the upgrade.
    let ws_url = format!("{}/api/v1/events", srv.base.replace("http://", "ws://"));
    let mut req = ws_url.clone().into_client_request().unwrap();
    req.headers_mut().insert("origin", HeaderValue::from_static("https://evil.example"));
    assert!(tokio_tungstenite::connect_async(req).await.is_err());

    // Signed-in socket with the right origin gets a notice when a space changes.
    let (token, _) = mint_session(&srv, "sara", Some(&dev)).await;
    let mut req = ws_url.into_client_request().unwrap();
    req.headers_mut().insert("origin", HeaderValue::from_str(&srv.base).unwrap());
    req.headers_mut().insert("cookie", HeaderValue::from_str(&format!("sealstone_dev={token}")).unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mine = s.personal_space;
    s.sync_all(&d).await.unwrap();
    s.new_folder(&d, &mine, None, "Live").await.unwrap();
    let got = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(m) = ws.next().await {
            if let Ok(tokio_tungstenite::tungstenite::Message::Binary(b)) = m {
                let ev: api::Event = fixed::decode(&b).unwrap();
                if let api::Event::SpaceChanged { space, .. } = ev {
                    return space;
                }
            }
        }
        panic!("socket closed");
    })
    .await
    .unwrap();
    assert_eq!(got, mine);
}

/// The browser extension: its listed origin passes the cross-site checks,
/// any other extension's doesn't, and its event stream opens with a ticket
/// (browsers send no SameSite cookie on an extension's WebSocket).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extension_origin_and_event_ticket() {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, http::HeaderValue};
    let srv = TestServer::start().await;
    let (d, mut s, dev) = user_dev(&srv, "sara").await;
    let (token, _) = mint_session(&srv, "sara", Some(&dev)).await;
    let http = reqwest::Client::new();
    // The extension keeps its own cookie beside the website's: a website
    // cookie sent from the extension's origin opens nothing.
    let r = http
        .post(format!("{}/api/v1/events/ticket", srv.base))
        .header("origin", common::EXTENSION_ORIGIN)
        .header(api::CSRF_HEADER, "1")
        .header("cookie", format!("sealstone_dev={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let cookie = format!("sealstone_ext_dev={token}");
    let ticket_from = |origin: &'static str, cookie: String| {
        http.post(format!("{}/api/v1/events/ticket", srv.base))
            .header("origin", origin)
            .header("sec-fetch-site", "none")
            .header(api::CSRF_HEADER, "1")
            .header("cookie", cookie)
            .send()
    };
    // Another extension (or a web page) is refused before the handler.
    let r = ticket_from("chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba", cookie.clone()).await.unwrap();
    assert_eq!(r.status(), 403);
    let r = ticket_from("https://evil.example", cookie.clone()).await.unwrap();
    assert_eq!(r.status(), 403);
    // No session, no ticket.
    let r = ticket_from(common::EXTENSION_ORIGIN, String::new()).await.unwrap();
    assert_eq!(r.status(), 401);
    let get_ticket = || async {
        let r = ticket_from(common::EXTENSION_ORIGIN, cookie.clone()).await.unwrap();
        assert_eq!(r.status(), 200);
        let b = r.bytes().await.unwrap();
        assert_eq!(b.len(), 72);
        hex::encode(b)
    };
    let ws_url = format!("{}/api/v1/events", srv.base.replace("http://", "ws://"));
    let connect = |origin: &'static str, protocols: String| {
        let mut req = ws_url.clone().into_client_request().unwrap();
        req.headers_mut().insert("origin", HeaderValue::from_static(origin));
        req.headers_mut().insert("sec-websocket-protocol", HeaderValue::from_str(&protocols).unwrap());
        tokio_tungstenite::connect_async(req)
    };

    // Without cookie or ticket the stream is refused.
    let mut req = ws_url.clone().into_client_request().unwrap();
    req.headers_mut().insert("origin", HeaderValue::from_static(common::EXTENSION_ORIGIN));
    assert!(tokio_tungstenite::connect_async(req).await.is_err());

    // A ticket from the right origin opens the stream, once.
    let t = get_ticket().await;
    let (mut ws, resp) = connect(common::EXTENSION_ORIGIN, format!("sealstone.v1, sealstone-ticket.{t}")).await.unwrap();
    assert_eq!(resp.headers()["sec-websocket-protocol"], "sealstone.v1");
    assert!(connect(common::EXTENSION_ORIGIN, format!("sealstone.v1, sealstone-ticket.{t}")).await.is_err(), "ticket used twice");
    let mine = s.personal_space;
    s.sync_all(&d).await.unwrap();
    s.new_folder(&d, &mine, None, "Live").await.unwrap();
    let got = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(m) = ws.next().await {
            if let Ok(tokio_tungstenite::tungstenite::Message::Binary(b)) = m
                && let api::Event::SpaceChanged { space, .. } = fixed::decode(&b).unwrap()
            {
                return space;
            }
        }
        panic!("socket closed");
    })
    .await
    .unwrap();
    assert_eq!(got, mine);

    // A good ticket from a page of another origin is refused.
    let t = get_ticket().await;
    assert!(connect("https://evil.example", format!("sealstone.v1, sealstone-ticket.{t}")).await.is_err());
    // A changed ticket is refused: each part is covered by the server's key.
    let t = get_ticket().await;
    for i in [0, 20, 40, 70] {
        let mut b = hex::decode(&t).unwrap();
        b[i] ^= 1;
        assert!(connect(common::EXTENSION_ORIGIN, format!("sealstone.v1, sealstone-ticket.{}", hex::encode(b))).await.is_err(), "byte {i}");
    }
    // Two tickets, or a short one, are a malformed handshake.
    assert!(connect(common::EXTENSION_ORIGIN, format!("sealstone-ticket.{t}, sealstone-ticket.{t}")).await.is_err());
    assert!(connect(common::EXTENSION_ORIGIN, format!("sealstone-ticket.{}", &t[..100])).await.is_err());
    // A ticket dies with its session.
    let r = http
        .post(format!("{}/api/v1/logout", srv.base))
        .header("origin", common::EXTENSION_ORIGIN)
        .header(api::CSRF_HEADER, "1")
        .header("cookie", cookie.clone())
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    assert!(connect(common::EXTENSION_ORIGIN, format!("sealstone.v1, sealstone-ticket.{t}")).await.is_err(), "ticket outlived its session");
}

/// The website and the extension in one browser: each has its own session
/// cookie, chosen by Origin when sent and otherwise by the extension's
/// client header, so signing in to one doesn't replace the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extension_and_website_keep_separate_cookies() {
    let srv = TestServer::start().await;
    let (_d, _s, dev) = user_dev(&srv, "sara").await;
    let (web, _) = mint_session(&srv, "sara", Some(&dev)).await;
    let (ext, _) = mint_session(&srv, "sara", Some(&dev)).await;
    let both = format!("sealstone_dev={web}; sealstone_ext_dev={ext}");
    let http = reqwest::Client::new();
    let session_id = |headers: Vec<(&'static str, &'static str)>| {
        let mut r = http.get(format!("{}/api/v1/session", srv.base)).header("cookie", both.clone());
        for (k, v) in headers {
            r = r.header(k, v);
        }
        async move {
            let r = r.send().await.unwrap();
            assert_eq!(r.status(), 200);
            let info: api::SessionInfo = fixed::decode(&r.bytes().await.unwrap()).unwrap();
            info.session_id
        }
    };
    let w = session_id(vec![]).await;
    let e = session_id(vec![("x-sealstone-client", "extension"), ("sec-fetch-site", "none")]).await;
    assert_ne!(w, e, "the extension's GETs use its own cookie");
    // Script on the website adding the header still gets the website's.
    assert_eq!(session_id(vec![("x-sealstone-client", "extension"), ("sec-fetch-site", "same-origin")]).await, w);
    assert_eq!(session_id(vec![("x-sealstone-client", "extension"), ("sec-fetch-site", "cross-site")]).await, w);
    assert_eq!(session_id(vec![("origin", common::EXTENSION_ORIGIN)]).await, e);
    // The website's own origin decides over the header.
    assert_eq!(session_id(vec![("origin", Box::leak(srv.base.clone().into_boxed_str())), ("x-sealstone-client", "extension")]).await, w);
    // Another extension's origin gets the website's cookie name, and its
    // writes are refused anyway.
    assert_eq!(session_id(vec![("origin", "chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba")]).await, w);

    // Signing in from the extension sets the extension's cookie; signing out
    // from it clears only that one.
    let r = http
        .post(format!("{}/api/v1/logout", srv.base))
        .header("origin", common::EXTENSION_ORIGIN)
        .header(api::CSRF_HEADER, "1")
        .header("cookie", both.clone())
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let set = r.headers()["set-cookie"].to_str().unwrap();
    assert!(set.starts_with("sealstone_ext_dev=;"), "{set}");
    // Signing in from the extension's origin sets the extension's cookie.
    let (_, _) = mint_session_from(&srv, "sara", Some(&dev), Some(common::EXTENSION_ORIGIN), "sealstone_ext_dev=").await;
    assert_eq!(session_id(vec![]).await, w, "the website stays signed in");
}

/// Signs in over raw HTTP and returns the cookie token (hex) and session info.
async fn mint_session(srv: &TestServer, username: &str, device: Option<&sealstone_core::account::DeviceState>) -> (String, api::SessionInfo) {
    mint_session_from(srv, username, device, None, "sealstone_dev=").await
}

/// As [`mint_session`], from a browser Origin, expecting the session
/// cookie with this name (`name=`).
async fn mint_session_from(
    srv: &TestServer,
    username: &str,
    device: Option<&sealstone_core::account::DeviceState>,
    origin: Option<&str>,
    cookie_name: &str,
) -> (String, api::SessionInfo) {
    use opaque_ke::{ClientLogin, ClientLoginFinishParameters, CredentialResponse};
    use sealstone_core::auth::{self, ActiveSuite as S};
    let http = reqwest::Client::new();
    let url = |p: &str| format!("{}{}{}", srv.base, api::API_PREFIX, p);
    let c = ClientLogin::<S>::start(&mut auth::rng(), PW.as_bytes()).unwrap();
    let body = fixed::encode(&api::LoginStart { username: username.into(), credential_request: c.message.serialize().to_vec() });
    let post = |u: String| {
        let r = http.post(u).header(api::CSRF_HEADER, "1");
        match origin {
            Some(o) => r.header("origin", o),
            None => r,
        }
    };
    let r = post(url("/login/start")).header("content-type", api::CONTENT_TYPE).body(body).send().await.unwrap();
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
    let device_id = device.map(|d| d.device_id);
    let device_proof = device.map(|d| api::device_login_proof(&d.login_key(), username, &st.login_id, &d.device_id, common::ORIGIN_LOG));
    let body = fixed::encode(&api::LoginFinish { login_id: st.login_id, credential_finalization: fin.message.serialize().to_vec(), device_id, device_proof });
    let r = post(url("/login/finish")).header("content-type", api::CONTENT_TYPE).body(body).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let cookie = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .find(|c| c.starts_with(cookie_name))
        .expect("session cookie with that name");
    let token = cookie.split(';').next().unwrap().split_once('=').unwrap().1.to_string();
    let info = fixed::decode(&r.bytes().await.unwrap()).unwrap();
    (token, info)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_ends_on_map_roots_and_proves_absence() {
    use sealstone_core::api::LogLeaf;
    use sealstone_core::map;
    let srv = TestServer::start().await;
    let (d, _s) = user(&srv, "sara").await;
    srv.wait_witnessed().await;
    let cp = String::from_utf8(d.get("/log/checkpoint").await.unwrap()).unwrap();
    let size = srv.cfg.trust.verify(&cp, now()).unwrap().checkpoint.size;
    // The served checkpoint's last leaf is a MapRoot covering everything before it.
    let raw: api::LeafBytes = fixed::decode(&d.get(&format!("/log/leaf?index={}", size - 1)).await.unwrap()).unwrap();
    let LogLeaf::MapRoot { root, covers } = fixed::decode(&raw.0).unwrap() else { panic!("not a map root") };
    assert_eq!(covers, size - 1);
    // Every leaf replays under the map rules (what an auditing witness does).
    let batch: api::LeafBatch = fixed::decode(&d.get(&format!("/log/leaves?start=0&end={size}")).await.unwrap()).unwrap();
    let mut a = map::Auditor::default();
    for l in &batch.leaves {
        a.push(&l.0).unwrap();
    }
    assert_eq!(a.map.root(), root);
    // Proofs: sara present, a stranger absent.
    let keys = vec![api::HashBytes(map::user_key("sara")), api::HashBytes(map::user_key("nobody"))];
    let r: api::MapProofResponse =
        fixed::decode(&d.post("/map/proofs", fixed::encode(&api::MapProofRequest { size, keys: keys.clone() })).await.unwrap()).unwrap();
    assert!(map::verify(&root, &keys[0].0, &r.proofs[0]).unwrap().is_some());
    assert!(map::verify(&root, &keys[1].0, &r.proofs[1]).unwrap().is_none());
    // Sizes the server never published, and bounds.
    assert_eq!(status(d.post("/map/proofs", fixed::encode(&api::MapProofRequest { size: size - 1, keys: keys.clone() })).await), 409);
    assert_eq!(status(d.post("/map/proofs", fixed::encode(&api::MapProofRequest { size, keys: vec![keys[0]; 257] })).await), 400);
    assert_eq!(status(d.get(&format!("/log/leaf?index={size}")).await), 404);
    assert_eq!(status(d.get(&format!("/log/leaves?start=0&end={}", size + 1)).await), 400);
    assert_eq!(status(d.get("/log/leaves?start=0&end=1001").await), 400);
    // Leaves name users: a device session or an auditor token (SEAL-30).
    let anon = srv.device();
    assert_eq!(status(anon.get("/log/leaves?start=0&end=1").await), 401);
    assert_eq!(status(anon.get("/log/leaf?index=0").await), 401);
    let url = anon.url("/log/leaves?start=0&end=1");
    let r = anon.http.get(&url).bearer_auth(common::AUDITOR_TOKEN).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let r = anon.http.get(&url).bearer_auth("wrong-token-wrong-token-wrong-token").send().await.unwrap();
    assert_eq!(r.status(), 401);
    // /log/update: the same checkpoint and proofs in one answer, device only.
    let u: api::LogUpdate = fixed::decode(&d.get("/log/update?old=1").await.unwrap()).unwrap();
    let v = srv.cfg.trust.verify(&u.checkpoint, now()).unwrap();
    assert_eq!(v.checkpoint.size, size);
    assert_eq!(u.last_leaf.as_ref().unwrap().0, raw.0);
    let inc: Vec<_> = u.inclusion.iter().map(|h| h.0).collect();
    sealstone_core::merkle::verify_inclusion(&sealstone_core::merkle::leaf_hash(&raw.0), size - 1, size, &inc, &v.checkpoint.root).unwrap();
    let old_root = sealstone_core::merkle::root(&[sealstone_core::merkle::leaf_hash(&batch.leaves[0].0)]);
    let cons: Vec<_> = u.consistency.iter().map(|h| h.0).collect();
    sealstone_core::merkle::verify_consistency(1, size, &old_root, &v.checkpoint.root, &cons).unwrap();
    let u0: api::LogUpdate = fixed::decode(&d.get(&format!("/log/update?old={}", size + 5)).await.unwrap()).unwrap();
    assert!(u0.consistency.is_empty());
    assert_eq!(status(anon.get("/log/update?old=0").await), 401);
    // Checkpoints and consistency stay public.
    assert_eq!(status(anon.get("/log/checkpoint").await), 200);
    assert_eq!(status(anon.post("/map/proofs", fixed::encode(&api::MapProofRequest { size, keys })).await), 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_need_approval_and_requests_are_private() {
    let srv = TestServer::start().await;
    let (laptop_d, mut laptop, laptop_state) = user_dev(&srv, "sara").await;
    srv.wait_witnessed().await;

    // The password alone: a session with no device. It can ask for the
    // keys and nothing else.
    let phone_d = srv.device();
    let Login::NeedsApproval(mut pending) = Session::login(&phone_d, srv.cfg.clone(), "sara", PW, None).await.unwrap() else { panic!("needs approval") };
    for path in ["/spaces", "/devices", "/devices/requests", "/sessions", "/identities/sara", "/log/leaf?index=0"] {
        assert_eq!(status(phone_d.get(path).await), 403, "{path}");
    }
    let mine = laptop.personal_space;
    assert_eq!(status(phone_d.get(&format!("/spaces/{}/entries", hex(&mine))).await), 403);

    // Logging in with a device id that isn't this account's binds nothing.
    let other = srv.device();
    let (ali_d, _, ali_state) = user_dev(&srv, "ali").await;
    let mut wrong = laptop_state.clone();
    wrong.device_id = ali_state.device_id;
    assert!(matches!(Session::login(&other, srv.cfg.clone(), "sara", PW, Some(&wrong)).await.unwrap(), Login::NeedsApproval(_)));

    let code = pending.request_device(&phone_d, "Phone").await.unwrap();
    let reqs = laptop.pending_devices(&laptop_d).await.unwrap();
    assert_eq!(reqs.len(), 1);
    let rid = hex(&reqs[0].request_id);
    // Another session of the same account can't poll, or register with, it.
    assert_eq!(status(other.get(&format!("/devices/requests/{rid}")).await), 404);
    // An approval must be the next identity version, adding exactly this
    // device: the current version again, or another account's, is refused.
    let bundle = sealstone_core::account::SealedBundle(vec![1; 100]);
    let approve = |record: sealstone_core::identity::IdentityRecord| fixed::encode(&api::DeviceApproval { record, bundle: bundle.clone() });
    let url = format!("/devices/requests/{rid}/approve");
    assert_eq!(status(laptop_d.post(&url, approve(laptop.account.record.clone())).await), 400);
    // Someone else's device can't approve it.
    assert_eq!(status(ali_d.post(&url, approve(laptop.account.record.clone())).await), 404);
    // Not a device yet: the phone's own session can't approve itself.
    assert_eq!(status(phone_d.post(&url, approve(laptop.account.record.clone())).await), 403);
    laptop.approve_device(&laptop_d, &reqs[0], &code).await.unwrap();
    // Approval works once.
    assert_eq!(status(laptop_d.post(&url, approve(laptop.account.record.clone())).await), 404);
    let (phone, phone_state) = pending.poll(&phone_d).await.unwrap().unwrap();
    // Collected once: a second poll finds nothing.
    assert_eq!(status(phone_d.get(&format!("/devices/requests/{rid}")).await), 404);
    // Now a device session: spaces work.
    assert_eq!(status(phone_d.get("/spaces").await), 200);
    assert_eq!(phone.devices(&phone_d).await.unwrap().devices.len(), 2);
    let _ = phone_state;

    // At most five pending per account; a new one evicts the oldest, so
    // the owner's new browser is never locked out (SEAL-31).
    for i in 0..7 {
        let dn = srv.device();
        let Login::NeedsApproval(mut p) = Session::login(&dn, srv.cfg.clone(), "sara", PW, None).await.unwrap() else { panic!() };
        p.request_device(&dn, &format!("Extra {i}")).await.unwrap();
    }
    let left = laptop.pending_devices(&laptop_d).await.unwrap();
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM device_requests").fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(n, 5);
    assert!(left.iter().any(|r| r.name == "Extra 6"));

    // Removing the phone (new account keys, logged) signs it out.
    laptop.remove_devices(&laptop_d, PW, &[*phone.device_id()]).await.unwrap();
    assert_eq!(status(phone_d.get("/session").await), 401);
    // The history has every version, each at its log index.
    let h: api::IdentityHistory = fixed::decode(&laptop_d.get("/identities/sara/history?from=0").await.unwrap()).unwrap();
    assert_eq!(h.records.iter().map(|l| l.record.identity.version).collect::<Vec<_>>(), vec![1, 2]);
    let v1: api::IdentityLookup = fixed::decode(&laptop_d.get("/identities/sara?version=1").await.unwrap()).unwrap();
    assert_eq!(v1.record, h.records[0].record);
    // The old device routes are gone.
    assert_eq!(status(laptop_d.delete(&format!("/devices/{}", hex(phone.device_id()))).await), 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_in_traffic_is_limited_by_account_and_forged_cookies_buy_nothing() {
    let srv = TestServer::start().await;
    let (d, _s) = user(&srv, "sara").await;
    // A busy signed-in browser goes well past the per-address limit (burst 300).
    for i in 0..600 {
        assert_eq!(status(d.get("/session").await), 200, "request {i}");
    }
    // A made-up session cookie is charged to the per-address limit, and once
    // that is used up it is refused before any handler runs: past the limit,
    // sign-in starts store no login attempts.
    let forged = reqwest::Client::new();
    let cookie = format!("{}={}", sealstone_server::session::COOKIE_DEV, "00".repeat(32));
    let attempts = || async {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM login_attempts").fetch_one(&srv.state.db).await.unwrap();
        n
    };
    let mut limited = 0;
    for _ in 0..400 {
        let r = forged.get(d.url("/log/checkpoint")).header("cookie", &cookie).send().await.unwrap();
        if r.status().as_u16() == 429 {
            limited += 1;
        }
    }
    assert!(limited >= 50, "forged cookies were limited only {limited} times");
    // The bucket refills slowly while this runs, so count: every refused
    // start must have stored nothing, every served one exactly one attempt.
    let before = attempts().await;
    let start = {
        use sealstone_core::auth::{self, ActiveSuite as S};
        let c = opaque_ke::ClientLogin::<S>::start(&mut auth::rng(), PW.as_bytes()).unwrap();
        fixed::encode(&api::LoginStart { username: "sara".into(), credential_request: c.message.serialize().to_vec() })
    };
    let mut refused = 0;
    let mut served = 0;
    for _ in 0..40 {
        let r = forged
            .post(d.url("/login/start"))
            .header("cookie", &cookie)
            .header(api::CSRF_HEADER, api::CSRF_VALUE)
            .header("content-type", api::CONTENT_TYPE)
            .body(start.clone())
            .send()
            .await
            .unwrap();
        match r.status().as_u16() {
            429 => refused += 1,
            _ => served += 1,
        }
    }
    assert!(refused >= 20, "only {refused} of 40 refused");
    assert_eq!(attempts().await - before, served, "refused requests did work");
    // The account's own budget is separate from that address's.
    assert_eq!(status(d.get("/session").await), 200);
}
