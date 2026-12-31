//! The server's own secrets: the transparency log signing key and the OPAQUE
//! server setup. Neither can decrypt user data. Losing the log key means
//! starting a new log (clients would refuse it); losing the OPAQUE setup
//! means nobody can sign in. Back up the key directory.

use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::Context;
use opaque_ke::ServerSetup;
use sealstone_core::auth::ActiveSuite as Suite;
use sealstone_core::crypto::{self, SigningKey};
use sealstone_core::note::{NoteVerifier, VerifierKind};
use zeroize::Zeroizing;

pub struct ServerKeys {
    pub log_key: SigningKey,
    pub log_verifier: NoteVerifier,
    pub opaque: ServerSetup<Suite>,
    /// For values only this server must be able to make: known-device
    /// cookies and the decoy recovery key.
    pub secret: Zeroizing<[u8; 32]>,
    /// When the keys were first made.
    pub created_at: u64,
    /// A key nobody holds: /recovery/open checks unknown names against it,
    /// so they cost the same as a wrong code.
    pub decoy_recovery_pk: [u8; 32],
}

const LOG_KEY_FILE: &str = "log.key";
const OPAQUE_FILE: &str = "opaque.setup";
const SECRET_FILE: &str = "server.secret";
/// When this install's keys were made (8 bytes, little-endian Unix time).
const CREATED_FILE: &str = "created.at";

impl ServerKeys {
    /// Loads the keys, making any that are missing. `log_origin` names the log
    /// in its verifier key.
    pub fn load_or_create(dir: &Path, log_origin: &str) -> anyhow::Result<Self> {
        ensure_private_dir(dir)?;
        let seed = read_or_create(&dir.join(LOG_KEY_FILE), || Zeroizing::new(crypto::random::<32>().to_vec()))?;
        let seed: [u8; 32] = seed.as_slice().try_into().context("log.key must be 32 bytes")?;
        let log_key = SigningKey::from_seed(seed);
        let opaque_bytes = read_or_create(&dir.join(OPAQUE_FILE), || {
            let setup = ServerSetup::<Suite>::new(&mut sealstone_core::auth::rng());
            Zeroizing::new(setup.serialize().to_vec())
        })?;
        let opaque = ServerSetup::<Suite>::deserialize(&opaque_bytes).map_err(|e| anyhow::anyhow!("opaque.setup is corrupt: {e:?}"))?;
        let log_verifier = NoteVerifier::new(log_origin, log_key.public(), VerifierKind::Ed25519).map_err(|e| anyhow::anyhow!("log verifier: {e}"))?;
        let secret = read_or_create(&dir.join(SECRET_FILE), || Zeroizing::new(crypto::random::<32>().to_vec()))?;
        let secret = Zeroizing::new(<[u8; 32]>::try_from(secret.as_slice()).context("server.secret must be 32 bytes")?);
        let created = read_or_create(&dir.join(CREATED_FILE), || {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            Zeroizing::new(now.to_le_bytes().to_vec())
        })?;
        let created_at = u64::from_le_bytes(created.as_slice().try_into().context("created.at must be 8 bytes")?);
        let decoy_seed = *crypto::hkdf(secret.as_slice(), b"sealstone/v1/server-prf", "sealstone/v1/decoy-recovery-open", &[]).as_bytes();
        let decoy_recovery_pk = SigningKey::from_seed(decoy_seed).public();
        Ok(ServerKeys { log_key, log_verifier, opaque, secret, created_at, decoy_recovery_pk })
    }
}

fn ensure_private_dir(dir: &Path) -> anyhow::Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).with_context(|| format!("restricting {}", dir.display()))?;
    }
    Ok(())
}

fn read_or_create(path: &Path, make: impl FnOnce() -> Zeroizing<Vec<u8>>) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    match fs::read(path) {
        Ok(b) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(path)?.permissions().mode();
                if mode & 0o077 != 0 {
                    anyhow::bail!("{} is readable by other users (mode {:o}); run chmod 600", path.display(), mode & 0o777);
                }
            }
            Ok(Zeroizing::new(b))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let bytes = make();
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(path).with_context(|| format!("creating {}", path.display()))?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            tracing::warn!(path = %path.display(), "created a new server key; back it up");
            Ok(bytes)
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

impl ServerKeys {
    /// A keyed pseudo-random value for `label` and `parts` (HKDF-SHA-256).
    pub fn prf(&self, label: &str, parts: &[&[u8]]) -> [u8; 32] {
        *crypto::hkdf(self.secret.as_slice(), b"sealstone/v1/server-prf", label, parts).as_bytes()
    }
}
