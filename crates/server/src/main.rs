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
    /// Print the transparency log's verifier key.
    LogKey(Config),
    /// Print the trust policy file the web app is built with (SEALSTONE_TRUST).
    TrustPolicy(Config),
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn".into()))
        .json()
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
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(shutdown())
                .await?;
        }
        Cmd::LogKey(cfg) => {
            let state = sealstone_server::build_state(cfg).await?;
            println!("{}", state.keys.log_verifier.to_vkey());
        }
        Cmd::TrustPolicy(cfg) => {
            let state = sealstone_server::build_state(cfg).await?;
            print!("{}", sealstone_server::checkpoints::trust_policy_file(&state)?);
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
