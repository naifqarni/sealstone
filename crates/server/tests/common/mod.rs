//! Test harness: a real server on a real Postgres database, two real C2SP
//! witnesses, and the core's client talking HTTP to it.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sealstone_core::api;
use sealstone_core::client::{ClientConfig, ClientError, Result, Transport};
use sealstone_core::crypto::SigningKey;
use sealstone_core::note::{NoteVerifier, TrustPolicy};
use sealstone_server::config::{Config, SignupMode};
use sealstone_server::state::AppState;

pub const ORIGIN_LOG: &str = "test.sealstone.local/log";
/// The extension origin the test server lets through (a made-up id).
pub const EXTENSION_ORIGIN: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";

pub fn admin_url() -> String {
    std::env::var("SEALSTONE_TEST_DATABASE_URL").unwrap_or_else(|_| "postgres://postgres@127.0.0.1:5432/postgres".into())
}

pub struct TestServer {
    pub state: AppState,
    pub base: String,
    pub cfg: ClientConfig,
    pub db_name: String,
    _dirs: Vec<tempfile::TempDir>,
    witnesses: Vec<tokio::task::JoinHandle<()>>,
}

async fn fresh_database() -> (String, String) {
    use sqlx::Connection;
    let admin = admin_url();
    let mut c = sqlx::PgConnection::connect(&admin).await.expect("test Postgres (set SEALSTONE_TEST_DATABASE_URL)");
    let name = format!("sealstone_t_{}", hex::encode(sealstone_core::crypto::random::<6>()));
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut c).await.unwrap();
    let url = match admin.rsplit_once('/') {
        Some((base, _)) => format!("{base}/{name}"),
        None => panic!("bad admin url"),
    };
    (name, url)
}

/// A real witness. With `audit` (the server's leaves URL) it audits: it
/// replays every leaf under the map rules before cosigning, and has an
/// ML-DSA-44 key as well.
async fn start_witness(
    name: &str,
    log_key: &NoteVerifier,
    dir: &std::path::Path,
    audit: Option<String>,
) -> (Vec<NoteVerifier>, String, tokio::task::JoinHandle<()>) {
    use sealstone_witness::{LogConfig, Witness, audit::HttpLeafSource, server, store::SqliteStore};
    let key = SigningKey::generate();
    let store = SqliteStore::create(&dir.join(format!("{name}.db"))).unwrap();
    let source = audit.map(|u| {
        Arc::new(HttpLeafSource::new(&u, Some(zeroize::Zeroizing::new(AUDITOR_TOKEN.to_string()))).unwrap()) as Arc<dyn sealstone_witness::audit::LeafSource>
    });
    let pq = source.as_ref().map(|_| sealstone_core::crypto::MlDsa44Key::generate());
    let w = Arc::new(Witness::new(name, key, pq, vec![LogConfig { origin: ORIGIN_LOG.into(), keys: vec![log_key.clone()], audit: source }], store).unwrap());
    let v = w.verifiers();
    let app = server::router(w, "");
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let h = tokio::spawn(async move {
        axum::serve(l, app).await.unwrap();
    });
    (v, url, h)
}

pub struct Opts {
    pub signup: SignupMode,
    pub quota_mib: u64,
    pub witnesses: usize,
    pub quorum: usize,
    pub auth_rate: u32,
    /// Whose X-Forwarded-For is believed (tests of client addresses).
    pub trusted_proxies: Vec<String>,
    /// Failed sign-ins per address (the real default; 0 turns it off).
    pub signin_failures_per_ip: u32,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            signup: SignupMode::Open,
            quota_mib: 1024,
            witnesses: 2,
            quorum: 2,
            auth_rate: 10_000,
            signin_failures_per_ip: sealstone_server::limits::IpFailureBucket::DEFAULT_CAPACITY,
            trusted_proxies: vec![],
        }
    }
}

pub const AUDITOR_TOKEN: &str = "test-auditor-token-0123456789abcdef";

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

impl TestServer {
    pub async fn start() -> TestServer {
        Self::start_with(Opts::default()).await
    }

    pub async fn start_with(o: Opts) -> TestServer {
        // RUST_LOG=... shows server and witness logs when debugging a test.
        let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
        let (db_name, db_url) = fresh_database().await;
        let keys = tempfile::tempdir().unwrap();
        let blobs = tempfile::tempdir().unwrap();
        let wdir = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");

        // The log key is made on first load; load once to learn it for the witnesses.
        let log_key = sealstone_server::keys::ServerKeys::load_or_create(keys.path(), ORIGIN_LOG).unwrap().log_verifier;
        let mut wspecs = Vec::new();
        let mut wverifiers = Vec::new();
        let mut handles = Vec::new();
        for i in 0..o.witnesses {
            let audit = (i == 0).then(|| format!("{base}/api/v1/log/leaves"));
            let (vs, url, h) = start_witness(&format!("w{i}.test"), &log_key, wdir.path(), audit).await;
            let keys: Vec<String> = vs.iter().map(|v| v.to_vkey()).collect();
            wspecs.push(format!("{}={}", keys.join(" "), url));
            wverifiers.extend(vs);
            handles.push(h);
        }

        let cfg = Config {
            database_url: db_url,
            listen: addr,
            public_origin: base.clone(),
            key_dir: keys.path().to_path_buf(),
            storage: blobs.path().to_string_lossy().into_owned(),
            log_origin: ORIGIN_LOG.into(),
            witnesses: wspecs,
            witness_quorum: o.quorum,
            witness_max_age_secs: 3600,
            auditors: if o.witnesses > 0 { vec!["w0.test".into()] } else { vec![] },
            audit_quorum: usize::from(o.witnesses > 0 && o.quorum > 0),
            auditor_tokens: vec![AUDITOR_TOKEN.into()],
            checkpoint_interval_ms: 200,
            signup: o.signup,
            default_quota_mib: o.quota_mib,
            session_idle_min: 30,
            session_max_hours: 12,
            auth_rate_per_min: o.auth_rate,
            signin_failures_per_ip: o.signin_failures_per_ip,
            trusted_proxies: o.trusted_proxies.clone(),
            web_dir: None,
            extension_origins: vec![EXTENSION_ORIGIN.into()],
            geoip_db: std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/GeoIP2-City-Test.mmdb").to_string_lossy().into_owned(),
            geoip_source: "MaxMind test data".into(),
            insecure_dev: true,
        };
        let state = sealstone_server::build_state(cfg).await.unwrap();
        sealstone_server::spawn_background(&state);
        let app = sealstone_server::app::router(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
        let quorum = o.quorum.max(1).min(wverifiers.len().max(1));
        let has = !wverifiers.is_empty();
        let trust = TrustPolicy::new(ORIGIN_LOG, log_key, wverifiers, quorum, 3600)
            .and_then(|p| if has { p.with_auditors(vec!["w0.test".into()], 1) } else { Ok(p) })
            .unwrap_or_else(|_| TrustPolicy {
                origin: ORIGIN_LOG.into(),
                log: state.keys.log_verifier.clone(),
                witnesses: vec![],
                quorum: 1,
                max_age_secs: 3600,
                auditors: vec![],
                audit_quorum: 0,
            });
        TestServer { state, base, cfg: ClientConfig { trust, now }, db_name, _dirs: vec![keys, blobs, wdir], witnesses: handles }
    }

    pub fn device(&self) -> TestDevice {
        TestDevice::new(&self.base)
    }

    /// A browser that says it is `user_agent` and, through a trusted proxy
    /// (Opts::trusted_proxies has 127.0.0.1), comes from `ip`.
    pub fn device_at(&self, ip: &str, user_agent: &str) -> TestDevice {
        let mut h = reqwest::header::HeaderMap::new();
        h.insert("x-forwarded-for", ip.parse().unwrap());
        h.insert(reqwest::header::USER_AGENT, user_agent.parse().unwrap());
        let http = reqwest::Client::builder().cookie_store(true).default_headers(h).build().unwrap();
        TestDevice { http, base: self.base.clone() }
    }

    /// Waits until a witnessed checkpoint covers the whole log.
    pub async fn wait_witnessed(&self) {
        for _ in 0..100 {
            let (size,): (i64,) = sqlx::query_as("SELECT size FROM tlog_head").fetch_one(&self.state.db).await.unwrap();
            let (cp,): (Option<i64>,) = sqlx::query_as("SELECT max(size) FROM tlog_checkpoints").fetch_one(&self.state.db).await.unwrap();
            if cp == Some(size) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("log was not witnessed in time");
    }
}

/// One browser: its own cookie jar, sends the CSRF header and its Origin.
pub struct TestDevice {
    pub http: reqwest::Client,
    pub base: String,
}

impl TestDevice {
    pub fn new(base: &str) -> TestDevice {
        let http = reqwest::Client::builder().cookie_store(true).build().unwrap();
        TestDevice { http, base: base.to_string() }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}{}", self.base, api::API_PREFIX, path)
    }

    async fn send(&self, rb: reqwest::RequestBuilder, mutating: bool) -> Result<Vec<u8>> {
        let rb =
            if mutating { rb.header(api::CSRF_HEADER, api::CSRF_VALUE).header("origin", &self.base).header("content-type", api::CONTENT_TYPE) } else { rb };
        let r = rb.send().await.map_err(|e| ClientError::Network(e.to_string()))?;
        let status = r.status().as_u16();
        let body = r.bytes().await.map_err(|e| ClientError::Network(e.to_string()))?.to_vec();
        if (200..300).contains(&status) {
            return Ok(body);
        }
        let e: api::ApiError =
            sealstone_core::fixed::decode(&body).unwrap_or(api::ApiError { code: "unknown".into(), message: String::from_utf8_lossy(&body).into() });
        Err(ClientError::Server { status, code: e.code, message: e.message })
    }
}

impl Transport for TestDevice {
    async fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.send(self.http.get(self.url(path)), false).await
    }
    async fn post(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        self.send(self.http.post(self.url(path)).body(body), true).await
    }
    async fn put(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        self.send(self.http.put(self.url(path)).body(body), true).await
    }
    async fn delete(&self, path: &str) -> Result<Vec<u8>> {
        self.send(self.http.delete(self.url(path)), true).await
    }
}
