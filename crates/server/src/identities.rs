//! Identity versions: lookup, history, and logging a new version (device
//! approval, key rotation, recovery). Every change is checked against the
//! current version with `identity::check_successor` (the same rule the
//! verifiable map and auditors apply) and goes into the transparency log.

use axum::extract::{Path, Query, State};
use sealstone_core::identity::{self, Authority, IdentityRecord};
use sealstone_core::{api, fixed, space};
use sqlx::PgConnection;

use crate::body::Pc;
use crate::error::{ApiError, ApiResult};
use crate::logmap::LogWriter;
use crate::session::Device;
use crate::state::AppState;
use sealstone_core::api::LogLeaf;

fn decode(rec: &[u8]) -> ApiResult<IdentityRecord> {
    fixed::decode(rec).map_err(|_| ApiError::Internal(anyhow::anyhow!("stored identity")))
}

/// The account's current version, with its row locked: identity changes of
/// one account happen one at a time. Lock order: this row, then the log.
pub async fn current_for_update(tx: &mut PgConnection, account_id: i64) -> ApiResult<IdentityRecord> {
    let (rec,): (Vec<u8>,) = sqlx::query_as("SELECT identity_record FROM accounts WHERE id = $1 FOR UPDATE").bind(account_id).fetch_one(&mut *tx).await?;
    decode(&rec)
}

/// Records version 0 (sign-up).
pub async fn store_first(tx: &mut PgConnection, account_id: i64, record: &IdentityRecord, log_index: u64) -> ApiResult<()> {
    sqlx::query("INSERT INTO identity_versions (account_id, version, record, log_index) VALUES ($1, 0, $2, $3)")
        .bind(account_id)
        .bind(fixed::encode(record))
        .bind(log_index as i64)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

/// Which key may sign a new version on a route.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Signer {
    Account,
    Recovery,
    /// `/identity/rotate`: new keys (account key) or a new recovery code
    /// (signed with the current code).
    Either,
}

/// Checks `next` follows `prev` and was signed by the expected authority,
/// logs it and makes it the account's current version. Returns its index.
pub async fn log_successor(
    tx: &mut PgConnection,
    log: &mut LogWriter<'_>,
    account_id: i64,
    prev: &IdentityRecord,
    next: &IdentityRecord,
    signer: Signer,
) -> ApiResult<u64> {
    match (&next.authority, signer) {
        (Authority::Account(_), Signer::Account | Signer::Either) | (Authority::Recovery(_), Signer::Recovery | Signer::Either) => {}
        _ => return Err(ApiError::BadRequest("identity signed by the wrong key")),
    }
    identity::check_successor(prev, next).map_err(|_| ApiError::BadRequest("identity does not follow the current version"))?;
    let index = log.append(tx, &LogLeaf::Identity(next.clone())).await?;
    let n = &next.identity;
    sqlx::query("UPDATE accounts SET sign_pk = $2, identity_record = $3, identity_log_index = $4 WHERE id = $1")
        .bind(account_id)
        .bind(&n.sign_pk[..])
        .bind(fixed::encode(next))
        .bind(index as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(d) if d.is_unique_violation() => ApiError::Conflict("key_in_use"),
            _ => e.into(),
        })?;
    sqlx::query("INSERT INTO identity_versions (account_id, version, record, log_index) VALUES ($1, $2, $3, $4)")
        .bind(account_id)
        .bind(n.version as i64)
        .bind(fixed::encode(next))
        .bind(index as i64)
        .execute(&mut *tx)
        .await?;
    Ok(index)
}

#[derive(serde::Deserialize)]
pub struct VersionQuery {
    version: Option<u64>,
}

/// GET /identities/{username}[?version=v]
pub async fn lookup(
    State(state): State<AppState>,
    _s: Device,
    Path(username): Path<String>,
    Query(q): Query<VersionQuery>,
) -> ApiResult<Pc<api::IdentityLookup>> {
    identity::check_username(&username).map_err(|_| ApiError::NotFound)?;
    let row: Option<(Vec<u8>, i64)> = match q.version {
        None => {
            sqlx::query_as("SELECT identity_record, identity_log_index FROM accounts WHERE username = $1").bind(&username).fetch_optional(&state.db).await?
        }
        Some(v) => {
            let v = i64::try_from(v).map_err(|_| ApiError::NotFound)?;
            sqlx::query_as(
                "SELECT v.record, v.log_index FROM identity_versions v JOIN accounts a ON a.id = v.account_id WHERE a.username = $1 AND v.version = $2",
            )
            .bind(&username)
            .bind(v)
            .fetch_optional(&state.db)
            .await?
        }
    };
    let (rec, idx) = row.ok_or(ApiError::NotFound)?;
    Ok(Pc(api::IdentityLookup { record: decode(&rec)?, log_index: idx as u64 }))
}

#[derive(serde::Deserialize)]
pub struct HistoryQuery {
    from: u64,
}

/// GET /identities/{username}/history?from=v: every version after v, oldest
/// first, ending with the current one.
pub async fn history(
    State(state): State<AppState>,
    _s: Device,
    Path(username): Path<String>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Pc<api::IdentityHistory>> {
    identity::check_username(&username).map_err(|_| ApiError::NotFound)?;
    let from = i64::try_from(q.from).map_err(|_| ApiError::BadRequest("from"))?;
    let max = (space::MAX_CHAIN + 1) as i64;
    let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT v.record, v.log_index FROM identity_versions v JOIN accounts a ON a.id = v.account_id
          WHERE a.username = $1 AND v.version > $2 ORDER BY v.version LIMIT $3",
    )
    .bind(&username)
    .bind(from)
    .bind(max + 1)
    .fetch_all(&state.db)
    .await?;
    if rows.len() as i64 > max {
        return Err(ApiError::Conflict("too_many_versions"));
    }
    if rows.is_empty() {
        let known: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM accounts WHERE username = $1").bind(&username).fetch_optional(&state.db).await?;
        known.ok_or(ApiError::NotFound)?;
    }
    let records = rows.into_iter().map(|(r, i)| Ok(api::IdentityLookup { record: decode(&r)?, log_index: i as u64 })).collect::<ApiResult<Vec<_>>>()?;
    Ok(Pc(api::IdentityHistory { records }))
}
