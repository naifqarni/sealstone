//! Sign-in history: sealed records, places, failed tries, flood caps,
//! retention, and reading after a key change.

mod common;

use common::{Opts, TestServer, now};
use sealstone_core::client::{ClientError, Login, Session};
use sealstone_core::history::Kind;
use sealstone_server::history as h;

const PW: &str = "copper lantern quietly orbits 77";
/// London in MaxMind's test database.
const LONDON: &str = "81.2.69.142";
const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0";

async fn server() -> TestServer {
    TestServer::start_with(Opts { trusted_proxies: vec!["127.0.0.1".into()], ..Default::default() }).await
}

async fn kinds(s: &Session, d: &common::TestDevice) -> Vec<Kind> {
    let page = s.signin_history(d, None).await.unwrap();
    page.records.iter().map(|(_, r)| r.as_ref().expect("every record opens").kind).collect()
}

/// Lets the sweep see the given sign-in attempts as expired, then runs it.
async fn expire_attempts_and_sweep(srv: &TestServer) {
    sqlx::query("UPDATE login_attempts SET expires_at = now() - interval '1 second'").execute(&srv.state.db).await.unwrap();
    h::sweep(&srv.state).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sign_ins_are_sealed_with_address_place_and_browser() {
    let srv = server().await;
    let d = srv.device_at(LONDON, UA);
    let su = Session::signup(&d, srv.cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    srv.wait_witnessed().await;
    let d2 = srv.device_at(LONDON, UA);
    let Login::Ready(s) = Session::login(&d2, srv.cfg.clone(), "sara", PW, Some(&su.device)).await.unwrap() else { panic!("device") };

    let page = s.signin_history(&d2, None).await.unwrap();
    assert_eq!(page.keep_days, h::KEEP_DAYS);
    assert_eq!(page.place_source, "MaxMind test data");
    let events: Vec<_> = page.records.iter().map(|(_, r)| r.clone().unwrap()).collect();
    assert_eq!(events.iter().map(|e| e.kind).collect::<Vec<_>>(), vec![Kind::SignIn, Kind::SignUp]);
    let e = &events[0];
    assert_eq!(e.from[0].ip, LONDON);
    let place = e.from[0].place.as_ref().unwrap();
    assert_eq!((place.country.as_str(), place.city.as_str()), ("GB", "London"));
    assert_eq!(e.user_agent, UA);
    assert_eq!(e.session, Some(s.session_id));
    assert_eq!(e.device, Some(su.device.device_id));
    assert!(e.at.abs_diff(now()) < 60);

    // The stored rows say nothing readable: no address, browser or exact time.
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT sealed FROM signin_history").fetch_all(&srv.state.db).await.unwrap();
    assert_eq!(rows.len(), 2);
    for (b,) in rows {
        let hay = String::from_utf8_lossy(&b);
        assert!(!hay.contains(LONDON) && !hay.contains("Firefox") && !hay.contains("London"));
    }
    // Sessions no longer keep an address at all.
    let cols: Vec<(String,)> =
        sqlx::query_as("SELECT column_name::text FROM information_schema.columns WHERE table_name = 'sessions'").fetch_all(&srv.state.db).await.unwrap();
    assert!(!cols.iter().any(|(c,)| c == "ip"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_passwords_show_as_unfinished_sign_ins() {
    let srv = server().await;
    let d = srv.device_at(LONDON, UA);
    let su = Session::signup(&d, srv.cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    srv.wait_witnessed().await;

    let stranger = srv.device_at("203.0.113.9", "curl/8.0");
    let r = Session::login(&stranger, srv.cfg.clone(), "sara", "not the password at all", None).await;
    assert!(matches!(r, Err(ClientError::WrongPassword)), "wrong password expected");
    // A made-up name leaves nothing anywhere.
    let _ = Session::login(&stranger, srv.cfg.clone(), "nobody-here", "whatever it is 123", None).await;
    expire_attempts_and_sweep(&srv).await;

    let s = su.session;
    let page = s.signin_history(&d, None).await.unwrap();
    let e = page.records[0].1.clone().unwrap();
    assert_eq!(e.kind, Kind::SignInNotFinished);
    assert!(e.kind.is_failure());
    assert_eq!(e.from[0].ip, "203.0.113.9");
    assert!(e.from[0].place.is_none());
    assert_eq!(e.user_agent, "curl/8.0");
    assert_eq!(e.session, None);
    // Stamped with when the try started, not when the sweep saw it.
    let started = now() - 1 - sealstone_server::config::limits::LOGIN_ATTEMPT_TTL_SECS as u64;
    assert!(e.at.abs_diff(started) < 15, "at {} vs {started}", e.at);

    // A finish the server refused is kept as a failed attempt (the same one
    // INSERT for a made-up name) and recorded by the sweep.
    let (account,): (i64,) = sqlx::query_as("SELECT id FROM accounts WHERE username = 'sara'").fetch_one(&srv.state.db).await.unwrap();
    for (acct, name) in [(Some(account), "sara"), (None, "nobody-here")] {
        sqlx::query(
            "INSERT INTO login_attempts (id, username, account_id, state, purpose, expires_at, ip, user_agent, failed)
             VALUES (uuid_send(gen_random_uuid()), $1, $2, ''::bytea, 'login', now(), '192.0.2.1', 'x', TRUE)",
        )
        .bind(name)
        .bind(acct)
        .execute(&srv.state.db)
        .await
        .unwrap();
    }
    h::sweep(&srv.state).await.unwrap();
    let page = s.signin_history(&d, None).await.unwrap();
    let e = page.records[0].1.clone().unwrap();
    assert_eq!(e.kind, Kind::SignInFailed);
    assert!(e.at.abs_diff(now()) < 15);
    let (left,): (i64,) = sqlx::query_as("SELECT count(*) FROM login_attempts").fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(left, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_cannot_flood_the_history() {
    let srv = server().await;
    let d = srv.device_at(LONDON, UA);
    let su = Session::signup(&d, srv.cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    srv.wait_witnessed().await;
    let (account,): (i64,) = sqlx::query_as("SELECT id FROM accounts WHERE username = 'sara'").fetch_one(&srv.state.db).await.unwrap();

    // 35 failed tries from three addresses (straight to the recorder: the
    // sign-in limits would stop a real flood sooner).
    for i in 0..35 {
        let ip = ["198.51.100.1", "198.51.100.2", LONDON][i % 3];
        h::failure(&srv.state, account, "login_not_finished", Kind::SignInNotFinished, &h::Seen::ip(ip.parse().unwrap())).await;
    }
    let listed = kinds(&su.session, &d).await.iter().filter(|k| **k == Kind::SignInNotFinished).count();
    assert_eq!(listed as i64, h::LISTED_FAILURES_PER_DAY);

    // The rest wait, then become one summary.
    h::sweep(&srv.state).await.unwrap();
    assert!(!kinds(&su.session, &d).await.contains(&Kind::ManyFailed), "not before the hour");
    sqlx::query("UPDATE audit_events SET at = at - interval '2 hours' WHERE pending").execute(&srv.state.db).await.unwrap();
    h::sweep(&srv.state).await.unwrap();
    let page = su.session.signin_history(&d, None).await.unwrap();
    let many = page.records.iter().map(|(_, r)| r.clone().unwrap()).find(|e| e.kind == Kind::ManyFailed).unwrap();
    assert_eq!(many.count as i64, 35 - h::LISTED_FAILURES_PER_DAY);
    assert_eq!(many.from.iter().map(|o| o.count).sum::<u32>(), many.count);
    assert!(many.until >= many.at);
    let (left,): (i64,) = sqlx::query_as("SELECT count(*) FROM audit_events WHERE pending").fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(left, 0);

    // Records per account are capped.
    for _ in 0..3 {
        h::store(&mut srv.state.db.acquire().await.unwrap(), account, sealstone_core::history::Event::new(Kind::SignIn, now())).await;
    }
    sqlx::query("INSERT INTO signin_history (account_id, day, key_id, sealed) SELECT account_id, day, key_id, sealed FROM signin_history, generate_series(1, $1) WHERE account_id = $2 LIMIT $1")
        .bind(h::MAX_RECORDS)
        .bind(account)
        .execute(&srv.state.db)
        .await
        .unwrap();
    h::store(&mut srv.state.db.acquire().await.unwrap(), account, sealstone_core::history::Event::new(Kind::SignIn, now())).await;
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM signin_history WHERE account_id = $1").bind(account).fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(n, h::MAX_RECORDS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readable_copies_expire_and_sealed_records_after_90_days() {
    let srv = server().await;
    let d = srv.device_at(LONDON, UA);
    let su = Session::signup(&d, srv.cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    srv.wait_witnessed().await;
    let (account,): (i64,) = sqlx::query_as("SELECT id FROM accounts WHERE username = 'sara'").fetch_one(&srv.state.db).await.unwrap();
    h::failure(&srv.state, account, "login_not_finished", Kind::SignInNotFinished, &h::Seen::ip(LONDON.parse().unwrap())).await;

    let count = |kind: &'static str| {
        let db = srv.state.db.clone();
        async move {
            let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM audit_events WHERE kind = $1").bind(kind).fetch_one(&db).await.unwrap();
            n
        }
    };
    assert_eq!(count("signup").await, 1);
    // A day on: the ordinary event's readable copy goes, the failed try's stays.
    sqlx::query("UPDATE audit_events SET at = now() - interval '25 hours'").execute(&srv.state.db).await.unwrap();
    h::sweep(&srv.state).await.unwrap();
    assert_eq!(count("signup").await, 0);
    assert_eq!(count("login_not_finished").await, 1);
    // A week on: that goes too.
    sqlx::query("UPDATE audit_events SET at = now() - interval '8 days'").execute(&srv.state.db).await.unwrap();
    h::sweep(&srv.state).await.unwrap();
    assert_eq!(count("login_not_finished").await, 0);

    // The sealed records stay for 90 days, then go.
    assert_eq!(kinds(&su.session, &d).await.len(), 2);
    sqlx::query("UPDATE signin_history SET day = day - 91").execute(&srv.state.db).await.unwrap();
    h::sweep(&srv.state).await.unwrap();
    assert!(kinds(&su.session, &d).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn history_needs_an_approved_device_and_survives_new_keys() {
    let srv = server().await;
    let d = srv.device_at(LONDON, UA);
    let su = Session::signup(&d, srv.cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
    srv.wait_witnessed().await;
    let mut s = su.session;

    // A browser with only the password gets nothing.
    let other = srv.device();
    let Login::NeedsApproval(_) = Session::login(&other, srv.cfg.clone(), "sara", PW, None).await.unwrap() else { panic!("not a device") };
    match sealstone_core::client::Transport::get(&other, "/history").await {
        Err(ClientError::Server { status, .. }) => assert_eq!(status, 403),
        r => panic!("{r:?}"),
    }

    // New account keys: older records still open (the device keeps older keys),
    // newer ones are sealed to the new key.
    s.rotate_keys(&d, PW, &[]).await.unwrap();
    srv.wait_witnessed().await;
    let got = kinds(&s, &d).await;
    assert_eq!(got.first(), Some(&Kind::KeysRotated));
    assert!(got.contains(&Kind::PasswordNewBrowser) && got.contains(&Kind::SignUp));
    let ids: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT DISTINCT key_id FROM signin_history").fetch_all(&srv.state.db).await.unwrap();
    assert_eq!(ids.len(), 2);

    // Paging: newest first, `before` continues.
    let first = s.signin_history(&d, None).await.unwrap();
    let last_id = first.records.last().unwrap().0;
    let next = s.signin_history(&d, Some(last_id)).await.unwrap();
    assert!(next.records.is_empty() && !next.more);
}
