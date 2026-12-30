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
    Keygen {
        /// Cosigner name, e.g. witness.example.org/sealstone
        #[arg(long)]
        name: String,
        #[arg(long)]
        key: PathBuf,
    },
    /// Print the verifier key for an existing key file.
    Vkey {
        #[arg(long)]
        name: String,
        #[arg(long)]
        key: PathBuf,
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
        Cmd::Keygen { name, key } => {
            let k = config::write_new_key(&key)?;
            println!("{}", config::vkey(&name, &k)?);
        }
        Cmd::Vkey { name, key } => {
            let k = config::read_key(&key)?;
            println!("{}", config::vkey(&name, &k)?);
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
            let store = SqliteStore::open(&f.database)?;
            let w = Arc::new(Witness::new(&f.name, key, f.log_configs()?, store)?);
            eprintln!(
                "sealstone-witness: {} listening on {} with {} log(s)",
                w.verifier().to_vkey(),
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
