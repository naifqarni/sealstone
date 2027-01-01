//! Sign-in history: each sign-in, failed try and account-security change,
//! with its address, rough place, browser and time, sealed at once to the
//! account's own key (`sealstone_core::history`). Only the account's
//! devices open it, for [`KEEP_DAYS`].
//!
//! The server keeps a readable copy in `audit_events` only as long as it
//! needs one to act against attackers: [`READABLE_HOURS`] for ordinary
//! events, [`READABLE_FAILED_DAYS`] for failed tries. Blocking itself uses
//! the in-memory counters in `limits`, so pruning the rows weakens nothing.
//!
//! Strangers can start sign-ins for any username. So that they can't fill
//! someone's history, at most [`LISTED_FAILURES_PER_DAY`] failed tries a
//! day are sealed one by one; the rest wait (readable, in `audit_events`)
//! and are sealed as one summary an hour later, with the busiest
//! addresses. Each account keeps at most [`MAX_RECORDS`] records.
//!
//! Failed tries are recorded by the sweep, never in the request, so a
//! sign-in to an existing name costs the same as one to a made-up name.
//!
//! Places come from a local IP database (MaxMind DB format: DB-IP Lite,
//! GeoLite2, IPinfo Lite...), read from disk; no address is sent anywhere.

use std::net::IpAddr;
use std::path::Path;

use axum::extract::{Query, State};
use sealstone_core::api;
use sealstone_core::fixed;
use sealstone_core::history::{self, Event, Kind, Origin, Place};
use sealstone_core::identity::IdentityRecord;
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::body::Pc;
use crate::error::{ApiError, ApiResult};
use crate::session::Device;
use crate::state::AppState;

pub const KEEP_DAYS: u32 = 90;
pub const READABLE_HOURS: i64 = 24;
pub const READABLE_FAILED_DAYS: i64 = 7;
pub const LISTED_FAILURES_PER_DAY: i64 = 20;
/// Strangers can add about 44 records a day (20 listed failures, 24 hourly
/// summaries), about 4000 in [`KEEP_DAYS`]; this leaves as many again for
/// real events, so a flood can't push a real sign-in out before 90 days.
pub const MAX_RECORDS: i64 = 8000;
/// Expired sign-in attempts handled per sweep transaction.
const SWEEP_BATCH: i64 = 200;
/// Waiting failed tries are sealed as one summary once the oldest is this old.
pub const SUMMARY_AFTER_SECS: i64 = 3600;

/// `audit_events` kinds that are failed tries (kept longer, and capped).
pub const FAILURE_KINDS: &[&str] = &["login_failed", "login_not_finished", "reauth_failed", "reauth_not_finished"];

// ---------------------------------------------------------------------------
// Place lookup
// ---------------------------------------------------------------------------

/// The server's IP location database, if one is configured.
pub struct GeoIp {
    reader: Option<maxminddb::Reader<Vec<u8>>>,
    pub source: String,
}

/// Both common layouts: GeoIP2-style (MaxMind, DB-IP, IPinfo's GeoIP2
/// builds) and the flat one of the ip-location-db builds.
#[derive(Deserialize, Default)]
struct GeoRecord<'a> {
    #[serde(borrow, default)]
    country: Option<GeoCountry<'a>>,
    #[serde(borrow, default)]
    city: Option<GeoCity<'a>>,
    #[serde(borrow, default)]
    subdivisions: Option<Vec<GeoNamed<'a>>>,
    #[serde(default)]
    country_code: Option<&'a str>,
    #[serde(default)]
    state1: Option<&'a str>,
}

#[derive(Deserialize)]
struct GeoCountry<'a> {
    #[serde(default)]
    iso_code: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum GeoCity<'a> {
    Named(GeoNamed<'a>),
    Flat(&'a str),
}

#[derive(Deserialize)]
struct GeoNamed<'a> {
    #[serde(borrow, default)]
    names: Option<GeoNames<'a>>,
}

#[derive(Deserialize)]
struct GeoNames<'a> {
    #[serde(default)]
    en: Option<&'a str>,
}

impl GeoNamed<'_> {
    fn en(&self) -> &str {
        self.names.as_ref().and_then(|n| n.en).unwrap_or("")
    }
}

impl GeoIp {
    pub fn none() -> Self {
        GeoIp { reader: None, source: String::new() }
    }

    pub fn open(path: &Path, source: &str) -> anyhow::Result<Self> {
        let reader = maxminddb::Reader::open_readfile(path).map_err(|e| anyhow::anyhow!("SEALSTONE_GEOIP_DB {}: {e}", path.display()))?;
        Ok(GeoIp { reader: Some(reader), source: source.trim().to_string() })
    }

    /// A rough place for `ip`, or None (no database, private address, not listed).
    pub fn place(&self, ip: IpAddr) -> Option<Place> {
        let r = self.reader.as_ref()?;
        let rec: GeoRecord = r.lookup(ip).ok()?.decode().ok()??;
        let country = rec.country.as_ref().and_then(|c| c.iso_code).or(rec.country_code).unwrap_or("").to_string();
        let region = match (&rec.subdivisions, rec.state1) {
            (Some(s), _) if !s.is_empty() => s[0].en().to_string(),
            (_, Some(s)) => s.to_string(),
            _ => String::new(),
        };
        let city = match &rec.city {
            Some(GeoCity::Named(n)) => n.en().to_string(),
            Some(GeoCity::Flat(s)) => s.to_string(),
            None => String::new(),
        };
        let p = Place { country, region, city };
        (!p.is_empty()).then_some(p)
    }
}

// ---------------------------------------------------------------------------
// Writing records
// ---------------------------------------------------------------------------

/// What the request knew: its address, browser, session and device.
pub struct Seen<'a> {
    pub ip: IpAddr,
    pub user_agent: &'a str,
    pub session: Option<Uuid>,
    pub device: Option<[u8; 16]>,
}

impl<'a> Seen<'a> {
    pub fn ip(ip: IpAddr) -> Self {
        Seen { ip, user_agent: "", session: None, device: None }
    }
    pub fn session(ip: IpAddr, s: &crate::session::Session) -> Self {
        Seen { ip, user_agent: "", session: Some(s.id), device: s.device }
    }
    pub fn ua(mut self, ua: &'a str) -> Self {
        self.user_agent = ua;
        self
    }
}

fn now() -> u64 {
    OffsetDateTime::now_utc().unix_timestamp().max(0) as u64
}

pub fn event(state: &AppState, kind: Kind, seen: &Seen<'_>) -> Event {
    let mut e = Event::new(kind, now());
    e.from.push(Origin { ip: seen.ip.to_string(), place: state.geoip.place(seen.ip), count: 1 });
    e.user_agent = seen.user_agent.to_string();
    e.session = seen.session.map(|s| *s.as_bytes());
    e.device = seen.device;
    e
}
/// Seals `event` to the account's current key and stores it. Best effort,
/// like the audit log: a failure is logged and the request goes on. Runs in
/// a savepoint, so a failed write can't leave the caller's transaction
/// aborted (its COMMIT would then silently roll back).
pub async fn store(conn: &mut sqlx::PgConnection, account_id: i64, event: Event) {
    use sqlx::Connection;
    let r = async {
        let mut sp = conn.begin().await?;
        try_store(&mut sp, account_id, event).await?;
        sp.commit().await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "sign-in history write failed");
    }
}

async fn try_store(conn: &mut sqlx::PgConnection, account_id: i64, event: Event) -> anyhow::Result<()> {
    let (rec,): (Vec<u8>,) = sqlx::query_as("SELECT identity_record FROM accounts WHERE id = $1").bind(account_id).fetch_one(&mut *conn).await?;
    let record: IdentityRecord = fixed::decode(&rec).map_err(|_| anyhow::anyhow!("stored identity"))?;
    let id = &record.identity;
    let event = event.tidy();
    let sealed = history::seal(&id.kem_pk, &id.username, &event).map_err(|e| anyhow::anyhow!("seal: {e}"))?;
    sqlx::query("INSERT INTO signin_history (account_id, day, key_id, sealed) VALUES ($1, (now() AT TIME ZONE 'UTC')::date, $2, $3)")
        .bind(account_id)
        .bind(&history::key_id(&id.kem_pk)[..])
        .bind(&sealed)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "DELETE FROM signin_history WHERE account_id = $1 AND id <= (SELECT id FROM signin_history WHERE account_id = $1 ORDER BY id DESC OFFSET $2 LIMIT 1)",
    )
    .bind(account_id)
    .bind(MAX_RECORDS)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Records one event for the account, with the same readable note in the
/// audit log (kept only for the short time above).
pub async fn note(conn: &mut sqlx::PgConnection, state: &AppState, account_id: i64, audit_kind: &str, kind: Kind, seen: &Seen<'_>, detail: &str) {
    use sqlx::Connection;
    // The audit write in its own savepoint too (see `store`).
    match conn.begin().await {
        Ok(mut sp) => {
            crate::auth::audit(&mut *sp, Some(account_id), audit_kind, &crate::limits::ClientIp(seen.ip), detail).await;
            if let Err(e) = sp.commit().await {
                tracing::warn!(error = %e, "audit write failed");
            }
        }
        Err(e) => tracing::warn!(error = %e, "audit write failed"),
    }
    store(conn, account_id, event(state, kind, seen)).await;
}

/// A failed try, recorded now (tests and callers outside the sweep).
pub async fn failure(state: &AppState, account_id: i64, audit_kind: &str, kind: Kind, seen: &Seen<'_>) {
    let r = async {
        let mut tx = state.db.begin().await?;
        try_failure(&mut tx, state, account_id, audit_kind, kind, seen, OffsetDateTime::now_utc()).await?;
        tx.commit().await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "sign-in history failure write failed");
    }
}

/// A failed try at `at`: listed one by one while the account had fewer
/// than [`LISTED_FAILURES_PER_DAY`] in the last day, else held for the
/// summary. Call inside a transaction.
async fn try_failure(
    tx: &mut sqlx::PgConnection,
    state: &AppState,
    account_id: i64,
    audit_kind: &str,
    kind: Kind,
    seen: &Seen<'_>,
    at: OffsetDateTime,
) -> anyhow::Result<()> {
    // One writer per account at a time, so two failures can't both pass the count.
    sqlx::query("SELECT pg_advisory_xact_lock(7311, $1::int)").bind((account_id & 0x7fff_ffff) as i32).execute(&mut *tx).await?;
    let (listed,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM audit_events WHERE account_id = $1 AND kind = ANY($2) AND NOT pending AND at > now() - interval '1 day'")
            .bind(account_id)
            .bind(FAILURE_KINDS)
            .fetch_one(&mut *tx)
            .await?;
    let pending = listed >= LISTED_FAILURES_PER_DAY;
    sqlx::query("INSERT INTO audit_events (account_id, kind, ip, pending, at) VALUES ($1, $2, $3, $4, $5)")
        .bind(account_id)
        .bind(audit_kind)
        .bind(seen.ip.to_string())
        .bind(pending)
        .bind(at)
        .execute(&mut *tx)
        .await?;
    if !pending {
        let mut ev = event(state, kind, seen);
        ev.at = at.unix_timestamp().max(0) as u64;
        ev.until = ev.at;
        try_store(&mut *tx, account_id, ev).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Sweeping
// ---------------------------------------------------------------------------

/// Run with the session sweep: prunes, records sign-ins that failed or
/// never finished, and seals waiting failures into summaries. Pruning runs
/// first and on its own, so no other error can keep readable addresses.
pub async fn sweep(state: &AppState) -> anyhow::Result<()> {
    let pruned = prune(state).await;
    let recorded = record_attempts(state).await;
    let summed = summarize(state).await;
    pruned.and(recorded).and(summed)
}

async fn prune(state: &AppState) -> anyhow::Result<()> {
    // Readable copies: a day for ordinary events, a week for failed tries.
    sqlx::query(
        "DELETE FROM audit_events WHERE NOT pending AND (at < now() - make_interval(days => $2::int) OR (at < now() - make_interval(hours => $1::int) AND NOT kind = ANY($3)))",
    )
    .bind(READABLE_HOURS as i32)
    .bind(READABLE_FAILED_DAYS as i32)
    .bind(FAILURE_KINDS)
    .execute(&state.db)
    .await?;
    // Waiting rows are sealed within the hour; this only bounds a backlog.
    sqlx::query("DELETE FROM audit_events WHERE at < now() - make_interval(days => $1::int)").bind(READABLE_FAILED_DAYS as i32 + 1).execute(&state.db).await?;
    sqlx::query("DELETE FROM signin_history WHERE day < (now() AT TIME ZONE 'UTC')::date - $1::int").bind(KEEP_DAYS as i32).execute(&state.db).await?;
    Ok(())
}

/// Expired sign-in attempts: ones that never finished (with OPAQUE, usually
/// a wrong password) and ones whose finish failed (kept with `failed`, so
/// the request did the same work for known and unknown names). Each batch
/// is recorded and deleted in one transaction, so a crash loses nothing.
/// Unknown usernames have no account and are just dropped.
async fn record_attempts(state: &AppState) -> anyhow::Result<()> {
    type Stale = (Vec<u8>, Option<i64>, String, String, String, bool, OffsetDateTime);
    loop {
        let mut tx = state.db.begin().await?;
        let rows: Vec<Stale> = sqlx::query_as(
            "SELECT id, account_id, ip, user_agent, purpose, failed, expires_at FROM login_attempts WHERE expires_at <= now()
             ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED",
        )
        .bind(SWEEP_BATCH)
        .fetch_all(&mut *tx)
        .await?;
        let n = rows.len() as i64;
        for (id, account, ip, ua, purpose, failed, expires) in rows {
            sqlx::query("DELETE FROM login_attempts WHERE id = $1").bind(&id).execute(&mut *tx).await?;
            let (Some(account), Ok(ip)) = (account, ip.parse::<IpAddr>()) else { continue };
            let (audit_kind, kind) = match (failed, purpose == "reauth") {
                (true, true) => ("reauth_failed", Kind::ReauthFailed),
                (true, false) => ("login_failed", Kind::SignInFailed),
                (false, true) => ("reauth_not_finished", Kind::ReauthFailed),
                (false, false) => ("login_not_finished", Kind::SignInNotFinished),
            };
            // A failed finish is kept with expires_at = when it happened;
            // an unfinished one started a TTL before it expired.
            let at = if failed { expires } else { expires - time::Duration::seconds(crate::config::limits::LOGIN_ATTEMPT_TTL_SECS) };
            try_failure(&mut tx, state, account, audit_kind, kind, &Seen::ip(ip).ua(&ua), at).await?;
        }
        tx.commit().await?;
        if n < SWEEP_BATCH {
            return Ok(());
        }
    }
}

/// Seals each account's waiting failed tries into one `ManyFailed` record
/// once the oldest has waited [`SUMMARY_AFTER_SECS`]. One account's error
/// is logged and the others go on.
async fn summarize(state: &AppState) -> anyhow::Result<()> {
    let due: Vec<(i64,)> = sqlx::query_as(
        "SELECT account_id FROM audit_events WHERE pending AND account_id IS NOT NULL GROUP BY account_id HAVING min(at) <= now() - make_interval(secs => $1::double precision) LIMIT 500",
    )
    .bind(SUMMARY_AFTER_SECS as f64)
    .fetch_all(&state.db)
    .await?;
    for (account,) in due {
        if let Err(e) = summarize_one(state, account).await {
            tracing::warn!(error = %e, account, "sign-in history summary failed");
        }
    }
    Ok(())
}

async fn summarize_one(state: &AppState, account: i64) -> anyhow::Result<()> {
    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(7311, $1::int)").bind((account & 0x7fff_ffff) as i32).execute(&mut *tx).await?;
    let groups: Vec<(String, OffsetDateTime)> =
        sqlx::query_as("UPDATE audit_events SET pending = FALSE WHERE account_id = $1 AND pending RETURNING ip, at").bind(account).fetch_all(&mut *tx).await?;
    if groups.is_empty() {
        return Ok(());
    }
    let mut by_ip: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    let (mut first, mut last) = (groups[0].1, groups[0].1);
    for (ip, at) in &groups {
        *by_ip.entry(ip.clone()).or_default() += 1;
        first = first.min(*at);
        last = last.max(*at);
    }
    let mut top: Vec<(String, u32)> = by_ip.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut e = Event::new(Kind::ManyFailed, first.unix_timestamp().max(0) as u64);
    e.until = last.unix_timestamp().max(0) as u64;
    e.count = groups.len() as u32;
    e.from = top
        .into_iter()
        .take(history::MAX_ORIGINS)
        .map(|(ip, count)| {
            let place = ip.parse::<IpAddr>().ok().and_then(|a| state.geoip.place(a));
            Origin { ip, place, count }
        })
        .collect();
    try_store(&mut tx, account, e).await?;
    tx.commit().await?;
    Ok(())
}
// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct PageQuery {
    before: Option<i64>,
    limit: Option<usize>,
}

/// GET /history: the account's sealed records, newest first. Only an
/// approved device (it holds the keys that open them).
pub async fn list(State(state): State<AppState>, Device(s): Device, Query(q): Query<PageQuery>) -> ApiResult<Pc<api::HistoryPage>> {
    let limit = q.limit.unwrap_or(100).clamp(1, api::MAX_HISTORY_PAGE) as i64;
    let rows: Vec<(i64, Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT id, key_id, sealed FROM signin_history WHERE account_id = $1 AND ($2::bigint IS NULL OR id < $2) ORDER BY id DESC LIMIT $3")
            .bind(s.account_id)
            .bind(q.before)
            .bind(limit + 1)
            .fetch_all(&state.db)
            .await?;
    let more = rows.len() as i64 > limit;
    let items = rows
        .into_iter()
        .take(limit as usize)
        .map(|(id, key_id, sealed)| {
            Ok(api::HistoryItem { id: id as u64, key_id: key_id.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("key id")))?, sealed })
        })
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Pc(api::HistoryPage { items, more, keep_days: KEEP_DAYS, place_source: state.geoip.source.clone() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn place_from_the_test_database() {
        let db = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/GeoIP2-City-Test.mmdb");
        let g = GeoIp::open(&db, "test").unwrap();
        let p = g.place("81.2.69.142".parse().unwrap()).unwrap();
        assert_eq!(p.country, "GB");
        assert_eq!(p.city, "London");
        assert_eq!(p.region, "England");
        assert!(g.place("10.0.0.1".parse().unwrap()).is_none());
        assert!(GeoIp::none().place("81.2.69.142".parse().unwrap()).is_none());
    }
}
