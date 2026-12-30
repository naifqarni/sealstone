//! Witness configuration file and key file.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use sealstone_core::crypto::{MlDsa44Key, SigningKey};
use sealstone_core::note::{NoteVerifier, VerifierKind};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{Error, LogConfig};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    /// The witness's cosigner name, e.g. `witness.example.org/sealstone`.
    pub name: String,
    /// Ed25519 cosigning key (needed by today's tools).
    pub key_file: PathBuf,
    /// ML-DSA-44 cosigning key (post-quantum; recommended).
    #[serde(default)]
    pub mldsa_key_file: Option<PathBuf>,
    pub database: PathBuf,
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// URL path prefix the endpoints live under (e.g. "/witness").
    #[serde(default)]
    pub prefix: String,
    #[serde(default, rename = "log")]
    pub logs: Vec<LogEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    pub origin: String,
    /// The log's verifier keys (vkeys), as printed by the log operator.
    pub keys: Vec<String>,
    /// Auditing mode: the log's leaves endpoint, for a Sealstone server
    /// `https://<host>/log/leaves`. The witness then checks every entry
    /// against Sealstone's rules before cosigning. Sealstone devices require
    /// auditing witnesses, so set this unless you know you don't need it.
    #[serde(default)]
    pub audit_url: Option<String>,
    /// The auditor token the server operator gave you (at least 32
    /// characters), sent as `Authorization: Bearer` when fetching leaves.
    /// Leaves list every username, so servers require one. When set, the
    /// config file must be readable by its owner only.
    #[serde(default)]
    pub audit_token: Option<Token>,
}

/// A secret string from the config: wiped from memory when dropped and
/// never printed.
#[derive(Clone, Deserialize)]
#[serde(from = "String")]
pub struct Token(Zeroizing<String>);

impl From<String> for Token {
    fn from(s: String) -> Self {
        Token(Zeroizing::new(s))
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(redacted)")
    }
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:7380".parse().expect("valid address")
}

impl File {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?);
        let f = Self::parse(&text)?;
        if f.logs.iter().any(|l| l.audit_token.is_some()) {
            check_private(path)?;
        }
        Ok(f)
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        let f: File = toml::from_str(text).map_err(|e| Error::Config(e.to_string()))?;
        if !f.prefix.is_empty() && (!f.prefix.starts_with('/') || f.prefix.ends_with('/')) {
            return Err(Error::Config("prefix must start with '/' and not end with one".into()));
        }
        Ok(f)
    }

    pub fn log_configs(&self) -> Result<Vec<LogConfig>, Error> {
        self.logs
            .iter()
            .map(|l| {
                let keys = l
                    .keys
                    .iter()
                    .map(|k| NoteVerifier::from_vkey(k).map_err(|e| Error::Config(format!("log {}: bad key {k:?}: {e}", l.origin))))
                    .collect::<Result<Vec<_>, _>>()?;
                let audit = match &l.audit_url {
                    None if l.audit_token.is_some() => return Err(Error::Config(format!("log {}: audit_token needs audit_url", l.origin))),
                    None => None,
                    Some(u) => {
                        let token = match &l.audit_token {
                            Some(t) if t.0.len() < 32 || !t.0.bytes().all(|b| b.is_ascii_graphic()) => {
                                return Err(Error::Config(format!("log {}: audit_token must be at least 32 visible characters", l.origin)));
                            }
                            t => t.as_ref().map(|t| t.0.clone()),
                        };
                        let src = crate::audit::HttpLeafSource::new(u, token).map_err(|e| Error::Config(format!("log {}: {e}", l.origin)))?;
                        Some(std::sync::Arc::new(src) as std::sync::Arc<dyn crate::audit::LeafSource>)
                    }
                };
                Ok(LogConfig { origin: l.origin.clone(), keys, audit })
            })
            .collect()
    }
}

const KEY_HEADER: &str = "sealstone-witness-ed25519-v1";
const MLDSA_KEY_HEADER: &str = "sealstone-witness-mldsa44-v1";

/// Writes a new random 32-byte seed. Refuses to overwrite, and creates the
/// file readable by its owner only.
fn write_seed(path: &Path, header: &str, seed: &[u8; 32]) -> Result<(), Error> {
    let text = Zeroizing::new(format!("{header}\n{}\n", hex::encode(seed)));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    use std::io::Write;
    f.write_all(text.as_bytes()).and_then(|_| f.sync_all()).map_err(|e| Error::Config(e.to_string()))
}

fn check_private(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Config(format!("{} must not be readable by group or others (chmod 600)", path.display())));
        }
    }
    Ok(())
}

fn read_seed(path: &Path, header: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    check_private(path)?;
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?);
    let mut lines = text.lines();
    if lines.next() != Some(header) {
        return Err(Error::Config(format!("{} is not a {header} key file", path.display())));
    }
    let hexseed = lines.next().ok_or_else(|| Error::Config("key file has no key".into()))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(hexseed, seed.as_mut()).map_err(|_| Error::Config("key file is corrupt".into()))?;
    if lines.next().is_some() {
        return Err(Error::Config("key file has trailing data".into()));
    }
    Ok(seed)
}

pub fn write_new_key(path: &Path) -> Result<SigningKey, Error> {
    let key = SigningKey::generate();
    write_seed(path, KEY_HEADER, key.seed())?;
    Ok(key)
}

pub fn read_key(path: &Path) -> Result<SigningKey, Error> {
    Ok(SigningKey::from_seed(*read_seed(path, KEY_HEADER)?))
}

pub fn write_new_mldsa_key(path: &Path) -> Result<MlDsa44Key, Error> {
    let key = MlDsa44Key::generate();
    write_seed(path, MLDSA_KEY_HEADER, key.seed())?;
    Ok(key)
}

pub fn read_mldsa_key(path: &Path) -> Result<MlDsa44Key, Error> {
    Ok(MlDsa44Key::from_seed(*read_seed(path, MLDSA_KEY_HEADER)?))
}

pub fn vkey(name: &str, key: &SigningKey) -> Result<String, Error> {
    Ok(NoteVerifier::new(name, key.public(), VerifierKind::Cosignature)?.to_vkey())
}

pub fn mldsa_vkey(name: &str, key: &MlDsa44Key) -> Result<String, Error> {
    Ok(NoteVerifier::new_mldsa44(name, key.public())?.to_vkey())
}
