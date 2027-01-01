use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::{Notify, broadcast};

use crate::config::Config;
use crate::events::Event;
use crate::keys::ServerKeys;
use crate::limits::Limiters;
use crate::storage::BlobStore;

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

pub struct Inner {
    pub cfg: Config,
    pub db: PgPool,
    pub keys: ServerKeys,
    pub blobs: BlobStore,
    pub limits: Arc<Limiters>,
    /// IP location database for sign-in history places.
    pub geoip: crate::history::GeoIp,
    /// Fan-out of change notices to connected devices (fed from Postgres LISTEN).
    pub events: broadcast::Sender<Event>,
    /// Wakes the checkpoint task early after an append.
    pub log_grew: Notify,
    /// Log writes and the verifiable map.
    pub log: crate::logmap::LogMap,
    /// Size of the newest checkpoint served to devices (witnessed).
    pub served: tokio::sync::watch::Sender<u64>,
    /// Open event streams per account.
    pub streams: dashmap::DashMap<i64, usize>,
    /// Event-stream ticket nonces already used, with their expiry (unix s).
    pub used_tickets: dashmap::DashMap<[u8; 16], u64>,
}

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}
