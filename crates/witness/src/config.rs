//! Witness configuration file and key file.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use sealstone_core::crypto::SigningKey;
use sealstone_core::note::{NoteVerifier, VerifierKind};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{Error, LogConfig};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    /// The witness's cosigner name, e.g. `witness.example.org/sealstone`.
    pub name: String,
    pub key_file: PathBuf,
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
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:7380".parse().expect("valid address")
}

impl File {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        let f: File = toml::from_str(text).map_err(|e| Error::Config(e.to_string()))?;
        if !f.prefix.is_empty() && (!f.prefix.starts_with('/') || f.prefix.ends_with('/')) {
            return Err(Error::Config(
                "prefix must start with '/' and not end with one".into(),
            ));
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
                    .map(|k| {
                        NoteVerifier::from_vkey(k).map_err(|e| {
                            Error::Config(format!("log {}: bad key {k:?}: {e}", l.origin))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(LogConfig {
                    origin: l.origin.clone(),
                    keys,
                })
            })
            .collect()
    }
}

const KEY_HEADER: &str = "sealstone-witness-ed25519-v1";

/// Writes a new random key. Refuses to overwrite, and creates the file
/// readable by its owner only.
pub fn write_new_key(path: &Path) -> Result<SigningKey, Error> {
    let key = SigningKey::generate();
    let text = Zeroizing::new(format!("{KEY_HEADER}\n{}\n", hex::encode(key.seed())));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    use std::io::Write;
    f.write_all(text.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| Error::Config(e.to_string()))?;
    Ok(key)
}

pub fn read_key(path: &Path) -> Result<SigningKey, Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path)
            .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Config(format!(
                "{} must not be readable by group or others (chmod 600)",
                path.display()
            )));
        }
    }
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?,
    );
    let mut lines = text.lines();
    if lines.next() != Some(KEY_HEADER) {
        return Err(Error::Config("not a sealstone witness key file".into()));
    }
    let hexseed = lines
        .next()
        .ok_or_else(|| Error::Config("key file has no key".into()))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(hexseed, seed.as_mut())
        .map_err(|_| Error::Config("key file is corrupt".into()))?;
    if lines.next().is_some() {
        return Err(Error::Config("key file has trailing data".into()));
    }
    Ok(SigningKey::from_seed(*seed))
}

pub fn vkey(name: &str, key: &SigningKey) -> Result<String, Error> {
    Ok(NoteVerifier::new(name, key.public(), VerifierKind::Cosignature)?.to_vkey())
}
