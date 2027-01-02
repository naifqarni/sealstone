//! Sealstone server library: the binary in `main.rs` is a thin wrapper, and
//! integration tests drive the router directly.

pub mod acl;
pub mod app;
pub mod auth;
pub mod blobs;
pub mod body;
pub mod checkpoints;
pub mod config;
pub mod devices;
pub mod error;
pub mod events;
pub mod history;
pub mod identities;
pub mod keys;
pub mod limits;
pub mod log;
pub mod logmap;
pub mod session;
pub mod spaces;
pub mod state;
pub mod storage;
pub mod tlog;

use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::PgPoolOptions;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Builds the shared state: connects to Postgres, runs migrations, loads keys.
pub async fn build_state(cfg: config::Config) -> anyhow::Result<state::AppState> {
    cfg.validate()?;
    let db = PgPoolOptions::new().max_connections(32).acquire_timeout(Duration::from_secs(10)).connect(&cfg.database_url).await?;
    MIGRATOR.run(&db).await?;
    let keys = keys::ServerKeys::load_or_create(&cfg.key_dir, &cfg.log_origin)?;
    let blobs = storage::BlobStore::from_config(&cfg.storage)?;
    let cookie = if cfg.secure_cookies() { [session::COOKIE_SECURE, session::COOKIE_EXT_SECURE] } else { [session::COOKIE_DEV, session::COOKIE_EXT_DEV] };
    let limits = Arc::new(
        limits::Limiters::new(cfg.trusted_proxy_nets()?, cfg.auth_rate_per_min)
            .with_signin_failures_per_ip(cfg.signin_failures_per_ip)
            .with_session_cookie(cookie),
    );
    let geoip = match cfg.geoip_path() {
        Some(p) => history::GeoIp::open(&p, &cfg.geoip_source)?,
        None => history::GeoIp::none(),
    };
    let (events, _) = tokio::sync::broadcast::channel(4096);
    let state = state::AppState(Arc::new(state::Inner {
        cfg,
        db,
        keys,
        blobs,
        limits,
        geoip,
        events,
        log_grew: tokio::sync::Notify::new(),
        log: crate::logmap::LogMap::default(),
        served: tokio::sync::watch::Sender::new(0),
        streams: dashmap::DashMap::new(),
        used_tickets: dashmap::DashMap::new(),
    }));
    // The newest checkpoint devices are served, before any request arrives.
    let newest: Option<(i64,)> = sqlx::query_as("SELECT size FROM tlog_checkpoints WHERE cosigners >= $1 ORDER BY size DESC LIMIT 1")
        .bind(state.cfg.witness_quorum as i32)
        .fetch_optional(&state.db)
        .await?;
    if let Some((n,)) = newest {
        checkpoints::mark_served(&state, n as u64).await;
    }
    // Replay the whole stored log against this build's rules now, before
    // anything is served or sent to a witness: a log an older build wrote
    // that this one's rules refuse must stop the start, with a clear reason,
    // not show up later as a witness refusing the log for good.
    {
        let mut tx = state.db.begin().await?;
        if let Err(e) = state.log.lock(&mut tx).await {
            anyhow::bail!(
                "the stored log doesn't pass this build's rules ({e:?}). Don't start this build on this data: start the previous build again and ask for a fix."
            );
        }
        tx.rollback().await?;
    }
    Ok(state)
}

/// Starts the background tasks: event fan-out, checkpoint signing and witnessing, sweeping.
pub fn spawn_background(state: &state::AppState) {
    tokio::spawn(events::listen(state.clone()));
    tokio::spawn(checkpoints::run(state.clone()));
    let st = state.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(60));
        loop {
            t.tick().await;
            st.limits.shrink();
            if let Err(e) = session::sweep(&st).await {
                tracing::warn!(error = %e, "session sweep failed");
            }
            if let Err(e) = history::sweep(&st).await {
                tracing::warn!(error = %e, "sign-in history sweep failed");
            }
        }
    });
}
