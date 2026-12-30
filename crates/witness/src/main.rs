//! `sealstone-witness`: run a transparency log witness.

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use sealstone_witness::{SqliteStore, Witness, config};

#[derive(Parser)]
#[command(
    version,
    about = "A C2SP tlog-witness for Sealstone (and any C2SP log)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new key file and print its verifier key (vkey).
    /// Create new key files (Ed25519, and ML-DSA-44 unless --no-mldsa)
    /// and print their verifier keys (vkeys), one per line.
    Keygen {
        /// Cosigner name, e.g. witness.example.org/sealstone
        #[arg(long)]
        name: String,
        #[arg(long)]
        key: PathBuf,
        /// Post-quantum key file (recommended by c2sp.org/tlog-witness).
        #[arg(long)]
        mldsa_key: Option<PathBuf>,
    },
    /// Print the verifier keys for existing key files.
    Vkey {
        #[arg(long)]
        name: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        mldsa_key: Option<PathBuf>,
    },
    /// Create a new, empty state database (once, at installation).
    Init {
        #[arg(long)]
        config: PathBuf,
    },
    /// Serve the witness HTTP API.
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
    /// Print what this witness has cosigned for a log (for audits).
    History {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        origin: String,
    },
}

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("sealstone-witness: {e}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.cmd {
        Cmd::Keygen {
            name,
            key,
            mldsa_key,
        } => {
            // Validate the name before writing anything.
            config::vkey(
                &name,
                &sealstone_core::crypto::SigningKey::from_seed([1; 32]),
            )?;
            let k = config::write_new_key(&key)?;
            println!("{}", config::vkey(&name, &k)?);
            if let Some(p) = mldsa_key {
                let m = config::write_new_mldsa_key(&p)?;
                println!("{}", config::mldsa_vkey(&name, &m)?);
            }
        }
        Cmd::Vkey {
            name,
            key,
            mldsa_key,
        } => {
            let k = config::read_key(&key)?;
            println!("{}", config::vkey(&name, &k)?);
            if let Some(p) = mldsa_key {
                println!(
                    "{}",
                    config::mldsa_vkey(&name, &config::read_mldsa_key(&p)?)?
                );
            }
        }
        Cmd::Init { config: path } => {
            let f = config::File::load(&path)?;
            SqliteStore::create(&f.database)?;
            println!("created {}", f.database.display());
        }
        Cmd::History {
            config: path,
            origin,
        } => {
            let f = config::File::load(&path)?;
            let s = SqliteStore::open(&f.database)?;
            for (size, root, ts) in s.history(&origin)? {
                println!("{ts} {size} {}", base64_root(&root));
            }
        }
        Cmd::Serve { config: path } => {
            let f = config::File::load(&path)?;
            let key = config::read_key(&f.key_file)?;
            let pq = f
                .mldsa_key_file
                .as_deref()
                .map(config::read_mldsa_key)
                .transpose()?;
            let store = SqliteStore::open(&f.database)?;
            let w = Arc::new(Witness::new(&f.name, key, pq, f.log_configs()?, store)?);
            eprintln!(
                "sealstone-witness: {} listening on {} with {} log(s)",
                w.verifiers()
                    .iter()
                    .map(|v| v.to_vkey())
                    .collect::<Vec<_>>()
                    .join(" "),
                f.listen,
                w.logs().count()
            );
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(async move {
                let app = sealstone_witness::server::router(w, &f.prefix);
                let listener = tokio::net::TcpListener::bind(f.listen).await?;
                axum::serve(listener, app)
                    .with_graceful_shutdown(shutdown())
                    .await?;
                Ok::<_, std::io::Error>(())
            })?;
        }
    }
    Ok(())
}

fn base64_root(r: &[u8; 32]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(r)
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}
