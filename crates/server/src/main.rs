use std::net::SocketAddr;

use clap::{Parser, Subcommand};
use sealstone_server::config::Config;

#[derive(Parser)]
#[command(name = "sealstone-server", version, about = "Sealstone server: stores and orders encrypted data it cannot read")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server.
    Serve(Config),
    /// Make the server keys if needed and print the log's verifier key.
    LogKey(KeyArgs),
    /// Print the trust policy file the web app is built with (SEALSTONE_TRUST).
    TrustPolicy(KeyArgs),
    /// Create a one-time sign-up invite code.
    Invite {
        #[command(flatten)]
        cfg: Config,
        /// Days until the code expires.
        #[arg(long, default_value_t = 7)]
        days: u32,
        /// A note for your own records (who it is for).
        #[arg(long, default_value = "")]
        note: String,
    },
}

#[derive(clap::Args)]
struct KeyArgs {
    #[arg(long, env = "SEALSTONE_KEY_DIR", default_value = "/var/lib/sealstone/keys")]
    key_dir: std::path::PathBuf,
    #[arg(long, env = "SEALSTONE_LOG_ORIGIN")]
    log_origin: String,
    #[arg(long, env = "SEALSTONE_WITNESSES", default_value = "", value_delimiter = ',')]
    witnesses: Vec<String>,
    #[arg(long, env = "SEALSTONE_WITNESS_QUORUM", default_value_t = 1)]
    witness_quorum: usize,
    #[arg(long, env = "SEALSTONE_WITNESS_MAX_AGE_SECS", default_value_t = 3600)]
    witness_max_age_secs: u64,
    #[arg(long, env = "SEALSTONE_AUDITORS", default_value = "", value_delimiter = ',')]
    auditors: Vec<String>,
    #[arg(long, env = "SEALSTONE_AUDIT_QUORUM", default_value_t = 0)]
    audit_quorum: usize,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn".into()))
        .json()
        // Logs on stderr; stdout is for values commands print (keys, invites).
        .with_writer(std::io::stderr)
        .init();
    match Cli::parse().cmd {
        Cmd::Serve(cfg) => {
            let listen = cfg.listen;
            let state = sealstone_server::build_state(cfg).await?;
            tracing::info!(vkey = %state.keys.log_verifier.to_vkey(), "transparency log key");
            sealstone_server::spawn_background(&state);
            let app = sealstone_server::app::router(state);
            let listener = tokio::net::TcpListener::bind(listen).await?;
            tracing::info!(%listen, "listening");
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(shutdown()).await?;
        }
        Cmd::LogKey(k) => {
            // Makes the keys if they don't exist yet; needs no database.
            let keys = sealstone_server::keys::ServerKeys::load_or_create(&k.key_dir, &k.log_origin)?;
            println!("{}", keys.log_verifier.to_vkey());
        }
        Cmd::TrustPolicy(k) => {
            let keys = sealstone_server::keys::ServerKeys::load_or_create(&k.key_dir, &k.log_origin)?;
            print!(
                "{}",
                sealstone_server::checkpoints::trust_policy_file(
                    &keys.log_verifier,
                    &k.log_origin,
                    &k.witnesses,
                    k.witness_quorum,
                    k.witness_max_age_secs,
                    &k.auditors,
                    k.audit_quorum
                )?
            );
        }
        Cmd::Invite { cfg, days, note } => {
            let state = sealstone_server::build_state(cfg).await?;
            let code = sealstone_server::auth::create_invite(&state, days, &note).await?;
            println!("{code}");
        }
    }
    Ok(())
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}
