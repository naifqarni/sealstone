//! Server configuration, read from the environment (12-factor style) or flags.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, ValueEnum};
use ipnet::IpNet;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum SignupMode {
    /// Anyone can create an account.
    Open,
    /// An invite code from `sealstone-server invite` is needed.
    Invite,
    /// No new accounts.
    Closed,
}

#[derive(Args, Clone, Debug)]
pub struct Config {
    /// Postgres connection string.
    #[arg(long, env = "DATABASE_URL")]
    pub database_url: String,

    /// Address to listen on. Put a TLS-terminating proxy (e.g. Caddy) in front.
    #[arg(long, env = "SEALSTONE_LISTEN", default_value = "127.0.0.1:8080")]
    pub listen: SocketAddr,

    /// The public origin browsers use, e.g. https://drive.example.com.
    /// State-changing requests from any other Origin are refused.
    #[arg(long, env = "SEALSTONE_PUBLIC_ORIGIN")]
    pub public_origin: String,

    /// Directory holding the server's own secret keys (log key, OPAQUE setup).
    /// Created with mode 0700 if missing; keys are made on first start.
    #[arg(long, env = "SEALSTONE_KEY_DIR", default_value = "/var/lib/sealstone/keys")]
    pub key_dir: PathBuf,

    /// Where encrypted chunks go: a local directory path, or s3://bucket/prefix
    /// (credentials and endpoint from the usual AWS_* variables).
    #[arg(long, env = "SEALSTONE_STORAGE", default_value = "/var/lib/sealstone/blobs")]
    pub storage: String,

    /// Origin line of the transparency log's checkpoints (C2SP tlog-checkpoint),
    /// e.g. drive.example.com/sealstone-log. Must never change once used.
    #[arg(long, env = "SEALSTONE_LOG_ORIGIN")]
    pub log_origin: String,

    /// Witnesses, comma separated, each `vkey=URL` where vkey is the witness's
    /// C2SP verifier key and URL its tlog-witness base URL.
    #[arg(long, env = "SEALSTONE_WITNESSES", default_value = "", value_delimiter = ',')]
    pub witnesses: Vec<String>,

    /// How many witness cosignatures a checkpoint needs before it is served.
    /// 0 serves log-signed checkpoints right away (only for setups without witnesses).
    #[arg(long, env = "SEALSTONE_WITNESS_QUORUM", default_value_t = 1)]
    pub witness_quorum: usize,

    /// Names of the witnesses that audit the log (replay every leaf under the
    /// map rules before cosigning), comma separated; each must be one of
    /// SEALSTONE_WITNESSES.
    #[arg(long, env = "SEALSTONE_AUDITORS", default_value = "", value_delimiter = ',')]
    pub auditors: Vec<String>,

    /// Bearer tokens (comma separated, at least 32 characters each) that let
    /// auditors read /log/leaf and /log/leaves without a device session.
    #[arg(long, env = "SEALSTONE_AUDITOR_TOKENS", default_value = "", value_delimiter = ',', hide_env_values = true)]
    pub auditor_tokens: Vec<String>,

    /// How many auditing witnesses must cosign. Release web builds need >= 1.
    #[arg(long, env = "SEALSTONE_AUDIT_QUORUM", default_value_t = 0)]
    pub audit_quorum: usize,

    /// Devices refuse checkpoints whose witness cosignatures are older than
    /// this (must match the web app's trust policy).
    #[arg(long, env = "SEALSTONE_WITNESS_MAX_AGE_SECS", default_value_t = 3600)]
    pub witness_max_age_secs: u64,

    /// How often to sign a new checkpoint when the log grew.
    #[arg(long, env = "SEALSTONE_CHECKPOINT_INTERVAL_MS", default_value_t = 2000)]
    pub checkpoint_interval_ms: u64,

    #[arg(long, env = "SEALSTONE_SIGNUP", value_enum, default_value_t = SignupMode::Invite)]
    pub signup: SignupMode,

    /// Storage quota for new accounts, in MiB.
    #[arg(long, env = "SEALSTONE_DEFAULT_QUOTA_MIB", default_value_t = 10 * 1024)]
    pub default_quota_mib: u64,

    /// Sign out after this many minutes without a request.
    #[arg(long, env = "SEALSTONE_SESSION_IDLE_MIN", default_value_t = 30)]
    pub session_idle_min: u64,

    /// Sign out this many hours after sign-in, whatever happens.
    #[arg(long, env = "SEALSTONE_SESSION_MAX_HOURS", default_value_t = 12)]
    pub session_max_hours: u64,

    /// Sign-up, sign-in and recovery requests allowed per client address per
    /// minute (a sign-in is two). Each username also gets at most 30 sign-in
    /// starts a minute from one address (known devices are exempt).
    #[arg(long, env = "SEALSTONE_AUTH_RATE_PER_MIN", default_value_t = 120)]
    pub auth_rate_per_min: u32,

    /// Failed sign-ins one client address may have outstanding, across all
    /// usernames, before new browsers there must wait; one clears every 2
    /// minutes and a successful sign-in clears its own. Stops one address
    /// trying a common password on many accounts. 0 turns it off.
    #[arg(long, env = "SEALSTONE_SIGNIN_FAILURES_PER_IP", default_value_t = 30)]
    pub signin_failures_per_ip: u32,

    /// Reverse proxies whose X-Forwarded-For is believed (CIDRs, comma separated).
    /// Empty: the TCP peer address is the client address.
    #[arg(long, env = "SEALSTONE_TRUSTED_PROXIES", default_value = "", value_delimiter = ',')]
    pub trusted_proxies: Vec<String>,

    /// Serve the built web app from this directory (index.html at /).
    #[arg(long, env = "SEALSTONE_WEB_DIR")]
    pub web_dir: Option<PathBuf>,

    /// Origins of the Sealstone browser extension builds made for this server
    /// (docs/EXTENSION.md), comma separated, each `chrome-extension://<id>`.
    /// Their requests are let through the cross-site checks like the public
    /// origin's. Empty: only the website works.
    #[arg(long, env = "SEALSTONE_EXTENSION_ORIGINS", default_value = "", value_delimiter = ',')]
    pub extension_origins: Vec<String>,
    /// An IP location database in MaxMind DB format (.mmdb: DB-IP Lite,
    /// GeoLite2, IPinfo Lite...) for the rough place shown in each
    /// person's sign-in history. Read from disk; addresses never leave the
    /// server. Unset: no places, only addresses.
    /// (A plain string: an empty value, as compose passes for an unset
    /// variable, means none; clap refuses an empty path.)
    #[arg(long, env = "SEALSTONE_GEOIP_DB", default_value = "")]
    pub geoip_db: String,

    /// Credit line the IP database's licence asks for, shown under the
    /// sign-in history (DB-IP Lite: "IP geolocation by DB-IP").
    #[arg(long, env = "SEALSTONE_GEOIP_SOURCE", default_value = "")]
    pub geoip_source: String,

    /// Development only: allow a plain-http public origin and non-Secure cookies.
    #[arg(long, env = "SEALSTONE_INSECURE_DEV", default_value_t = false)]
    pub insecure_dev: bool,
}

/// Fixed limits. Chosen to fit the core's chunking (4 MiB chunks plus padding
/// and AEAD overhead) and the largest realistic membership entry.
pub mod limits {
    pub const MAX_BLOB: usize = sealstone_core::content::MAX_BLOB_BYTES;
    /// Entry plus the AppendEntry envelope.
    pub const MAX_ENTRY_BODY: usize = sealstone_core::space::MAX_ENTRY_BYTES + 4096;
    pub const MAX_BUNDLE: usize = 16 * 1024;
    pub const MAX_SMALL_BODY: usize = 64 * 1024;
    /// A chunk-copy request: at most 256 ids of 33 bytes, plus framing.
    pub const MAX_COPY_BODY: usize = 16 * 1024;
    pub const MAX_ENTRIES_PAGE: i64 = 1000;
    /// Bytes of entries in one page (at least one entry is always sent).
    pub const MAX_ENTRIES_PAGE_BYTES: i64 = 16 << 20;
    pub const MAX_SPACES_PER_ACCOUNT: i64 = 10_000;
    pub const MAX_MEMBERS_PER_SPACE: i64 = 5_000;
    pub const MAX_DEVICES_PER_ACCOUNT: i64 = 50;
    pub const MAX_DEVICE_REQUESTS_PENDING: i64 = 5;
    pub const DEVICE_REQUEST_TTL_SECS: i64 = 600;
    pub const MAX_SESSIONS_PER_ACCOUNT: i64 = 50;
    pub const MAX_EVENT_STREAMS_PER_ACCOUNT: usize = 20;
    pub const LOGIN_ATTEMPT_TTL_SECS: i64 = 120;
    pub const REQUEST_TIMEOUT_SECS: u64 = 60;
    pub const MAX_CONCURRENT_REQUESTS: usize = 1024;
}

impl Config {
    /// The IP location database, if one is set.
    pub fn geoip_path(&self) -> Option<PathBuf> {
        let p = self.geoip_db.trim();
        (!p.is_empty()).then(|| PathBuf::from(p))
    }

    pub fn session_idle(&self) -> Duration {
        Duration::from_secs(self.session_idle_min * 60)
    }

    pub fn session_max(&self) -> Duration {
        Duration::from_secs(self.session_max_hours * 3600)
    }

    pub fn default_quota_bytes(&self) -> i64 {
        (self.default_quota_mib.saturating_mul(1024 * 1024)).min(i64::MAX as u64) as i64
    }

    pub fn trusted_proxy_nets(&self) -> anyhow::Result<Vec<IpNet>> {
        self.trusted_proxies
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                let s = s.trim();
                s.parse::<IpNet>()
                    .or_else(|_| s.parse::<std::net::IpAddr>().map(IpNet::from))
                    .map_err(|_| anyhow::anyhow!("SEALSTONE_TRUSTED_PROXIES: {s:?} is not an IP or CIDR"))
            })
            .collect()
    }

    /// Whether a browser Origin header names this server's own web app or one
    /// of its extension builds. Compared byte for byte: browsers send origins
    /// serialized, and nothing else may pass.
    pub fn origin_allowed(&self, origin: &[u8]) -> bool {
        origin == self.public_origin.as_bytes() || self.extension_origins.iter().map(|e| e.trim()).any(|e| !e.is_empty() && e.as_bytes() == origin)
    }

    /// Whether cookies get the Secure attribute and the `__Host-` prefix.
    pub fn secure_cookies(&self) -> bool {
        !self.insecure_dev
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let o = self.public_origin.trim_end_matches('/');
        if o != self.public_origin {
            anyhow::bail!("SEALSTONE_PUBLIC_ORIGIN must not end with '/'");
        }
        let rest = if let Some(r) = o.strip_prefix("https://") {
            r
        } else if let Some(r) = o.strip_prefix("http://") {
            if !self.insecure_dev {
                anyhow::bail!("SEALSTONE_PUBLIC_ORIGIN must be https:// (set SEALSTONE_INSECURE_DEV=1 only for local development)");
            }
            r
        } else {
            anyhow::bail!("SEALSTONE_PUBLIC_ORIGIN must start with https://");
        };
        if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
            anyhow::bail!("SEALSTONE_PUBLIC_ORIGIN must be scheme://host[:port] only");
        }
        if self.log_origin.is_empty() || self.log_origin.chars().any(|c| c.is_control() || c == '+' || c.is_whitespace()) {
            anyhow::bail!("SEALSTONE_LOG_ORIGIN must be a non-empty line without spaces or '+'");
        }
        let witnesses = self.witnesses.iter().filter(|w| !w.trim().is_empty()).count();
        if self.auditor_tokens.iter().any(|t| !t.trim().is_empty() && t.trim().len() < 32) {
            anyhow::bail!("each SEALSTONE_AUDITOR_TOKENS entry must be at least 32 characters");
        }
        if self.witness_quorum > witnesses {
            anyhow::bail!("SEALSTONE_WITNESS_QUORUM ({}) is larger than the number of witnesses ({witnesses})", self.witness_quorum);
        }
        if self.witness_quorum > 0 && self.witness_max_age_secs <= sealstone_tlog::publish::REFRESH_SECS {
            anyhow::bail!("SEALSTONE_WITNESS_MAX_AGE_SECS must be above {}", sealstone_tlog::publish::REFRESH_SECS);
        }
        if self.session_idle_min == 0 || self.session_max_hours == 0 {
            anyhow::bail!("session timeouts must be at least 1");
        }
        self.trusted_proxy_nets()?;
        for e in self.extension_origins.iter().map(|e| e.trim()).filter(|e| !e.is_empty()) {
            if !is_extension_origin(e) {
                anyhow::bail!("SEALSTONE_EXTENSION_ORIGINS: {e:?} must be chrome-extension:// and the 32-letter extension id (a to p)");
            }
        }
        Ok(())
    }
}

/// `chrome-extension://` plus a Chromium extension id: 32 letters a to p
/// (the first 128 bits of the SHA-256 of the extension's public key). Firefox
/// gives each install its own random origin, so it can't be listed here.
pub fn is_extension_origin(s: &str) -> bool {
    s.strip_prefix("chrome-extension://").is_some_and(|id| id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b)))
}

#[cfg(test)]
mod tests {
    use super::Config;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        cfg: Config,
    }

    #[test]
    fn extension_origins() {
        use super::is_extension_origin as ok;
        assert!(ok("chrome-extension://abcdefghijklmnopabcdefghijklmnop"));
        assert!(!ok("chrome-extension://abcdefghijklmnopabcdefghijklmnoq"));
        assert!(!ok("chrome-extension://abcdefghijklmnopabcdefghijklmno"));
        assert!(!ok("chrome-extension://abcdefghijklmnopabcdefghijklmnop/"));
        assert!(!ok("chrome-extension://ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP"));
        assert!(!ok("moz-extension://abcdefghijklmnopabcdefghijklmnop"));
        assert!(!ok("https://abcdefghijklmnopabcdefghijklmnop"));
        assert!(!ok("*"));
        assert!(!ok(""));
    }

    /// Compose passes `${VAR:-}` as an empty value: every optional setting
    /// must start with one, not stop the server.
    #[test]
    fn empty_optional_values_start() {
        let base = ["x", "--database-url", "postgres://x", "--public-origin", "https://d.example", "--log-origin", "d.example/log", "--witness-quorum", "0"];
        let empty = ["--geoip-db", "", "--geoip-source", "", "--auditors", "", "--auditor-tokens", "", "--trusted-proxies", "", "--extension-origins", ""];
        let c = Cli::try_parse_from(base.iter().chain(empty.iter())).unwrap().cfg;
        assert!(c.geoip_path().is_none());
        c.validate().unwrap();
        let c = Cli::try_parse_from(base.iter().chain(["--geoip-db", "/geoip/x.mmdb"].iter())).unwrap().cfg;
        assert_eq!(c.geoip_path().unwrap(), std::path::Path::new("/geoip/x.mmdb"));
    }
}
