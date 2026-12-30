//! Smoke test for a running deployment, through its public HTTPS address,
//! using the same client core the web app runs:
//!
//!   cargo run -p sealstone-server --example smoke -- \
//!     --url https://drive.example.com --trust deploy/trust.txt --invite CODE
//!
//! Signs up two throwaway accounts, uploads a file, shares a space, downloads
//! as the other person, and checks every answer against the witnessed log.

use std::net::SocketAddr;

use sealstone_core::api;
use sealstone_core::client::{ClientConfig, ClientError, Result, Session, Transport};
use sealstone_core::note::{NoteVerifier, TrustPolicy};
use sealstone_core::space::Role;

struct Http {
    c: reqwest::Client,
    base: String,
}

impl Http {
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
    fn url(&self, p: &str) -> String {
        format!("{}{}{}", self.base, api::API_PREFIX, p)
    }
}

impl Transport for Http {
    async fn get(&self, p: &str) -> Result<Vec<u8>> {
        self.send(self.c.get(self.url(p)), false).await
    }
    async fn post(&self, p: &str, b: Vec<u8>) -> Result<Vec<u8>> {
        self.send(self.c.post(self.url(p)).body(b), true).await
    }
    async fn put(&self, p: &str, b: Vec<u8>) -> Result<Vec<u8>> {
        self.send(self.c.put(self.url(p)).body(b), true).await
    }
    async fn delete(&self, p: &str) -> Result<Vec<u8>> {
        self.send(self.c.delete(self.url(p)), true).await
    }
}

fn parse_trust(text: &str) -> anyhow::Result<TrustPolicy> {
    let (mut origin, mut log, mut ws, mut quorum, mut age) = (None, None, vec![], None, None);
    let (mut auditors, mut aq) = (Vec::new(), 0usize);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (k, v) = line.split_once(' ').ok_or_else(|| anyhow::anyhow!("bad line {line:?}"))?;
        match k {
            "origin" => origin = Some(v.to_string()),
            "log" => log = Some(NoteVerifier::from_vkey(v)?),
            "witness" => ws.push(NoteVerifier::from_vkey(v)?),
            "quorum" => quorum = Some(v.parse()?),
            "max-age" => age = Some(v.parse()?),
            "auditor" => auditors.push(v.to_string()),
            "audit-quorum" => aq = v.parse()?,
            _ => anyhow::bail!("unknown key {k}"),
        }
    }
    Ok(TrustPolicy::new(
        &origin.ok_or_else(|| anyhow::anyhow!("no origin"))?,
        log.ok_or_else(|| anyhow::anyhow!("no log"))?,
        ws,
        quorum.ok_or_else(|| anyhow::anyhow!("no quorum"))?,
        age.ok_or_else(|| anyhow::anyhow!("no max-age"))?,
    )?
    .with_auditors(auditors, aq)?)
}

trait Ce<T> {
    fn ce(self) -> anyhow::Result<T>;
}
impl<T> Ce<T> for Result<T> {
    fn ce(self) -> anyhow::Result<T> {
        self.map_err(|e| anyhow::anyhow!("{e:?}"))
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn arg(name: &str) -> Option<String> {
    let mut it = std::env::args();
    while let Some(a) = it.next() {
        if a == name {
            return it.next();
        }
    }
    None
}

fn device(base: &str) -> anyhow::Result<Http> {
    let mut b = reqwest::Client::builder().cookie_store(true);
    if let Some(ip) = arg("--resolve") {
        let host = base.trim_start_matches("https://").split(['/', ':']).next().unwrap_or("").to_string();
        b = b.resolve(&host, SocketAddr::new(ip.parse()?, 443));
    }
    if let Some(ca) = arg("--ca") {
        b = b.add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(ca)?)?);
    }
    Ok(Http { c: b.build()?, base: base.to_string() })
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let base = arg("--url").ok_or_else(|| anyhow::anyhow!("--url https://drive.example.com"))?;
    let trust = parse_trust(&std::fs::read_to_string(arg("--trust").unwrap_or("deploy/trust.txt".into()))?)?;
    let invites: Vec<String> = arg("--invite").map(|s| s.split(',').map(str::to_string).collect()).unwrap_or_default();
    let cfg = ClientConfig { trust, now };
    let tag = hex::encode(sealstone_core::crypto::random::<3>());
    let (a_name, b_name) = (format!("smoke-a-{tag}"), format!("smoke-b-{tag}"));
    let pw = "smoke test passphrase with enough words 42";

    let (da, db) = (device(&base)?, device(&base)?);
    let mut a = Session::signup(&da, cfg.clone(), &a_name, pw, invites.first().cloned(), "Laptop", now()).await.ce()?.session;
    let mut b = Session::signup(&db, cfg.clone(), &b_name, pw, invites.get(1).cloned(), "Laptop", now()).await.ce()?.session;
    println!("signed up {a_name} and {b_name}");
    // Wait for witnesses to cosign the new identities.
    for _ in 0..40 {
        if a.refresh_log(&da).await.is_ok() && a.check_own_identity(&da).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    a.check_own_identity(&da).await.ce()?;
    let space = a.create_space(&da, "Smoke test").await.ce()?;
    let data: Vec<u8> = (0..(6 << 20)).map(|i| (i * 7 % 251) as u8).collect();
    let file = a.upload(&da, &space, None, "big.bin", "application/octet-stream", now(), &data).await.ce()?;
    println!("uploaded 6 MiB");
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    a.share(&da, &space, &b_name, Role::Viewer).await.ce()?;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    b.sync_all(&db).await.ce()?;
    let v = b.file_version(&space, &file, None).ce()?;
    let mut got = Vec::new();
    b.download(&db, &space, &v, |c| got.extend(c)).await.ce()?;
    anyhow::ensure!(got == data, "downloaded bytes differ");
    let st = b.space_status(&space).ok_or_else(|| anyhow::anyhow!("no status"))?;
    println!("shared and downloaded; witnessed by {:?}, {} entries unconfirmed", st.witnesses, st.pending);
    println!("OK");
    Ok(())
}
