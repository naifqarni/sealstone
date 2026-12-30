//! Reads of the global transparency log: the witnessed checkpoint and proofs.

use axum::extract::{Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use sealstone_core::api;
use serde::Deserialize;
use sha2::Digest;

use crate::body::Pc;
use crate::error::{ApiError, ApiResult};
use crate::session::Device;
use crate::state::AppState;
use crate::tlog::{self, PgNodes};

pub const MAX_PROOFS_PER_REQUEST: usize = 256;

/// Largest tree size proofs are given for: the newest served checkpoint, so
/// nobody gets proofs about a tree state the witnesses haven't seen.
async fn tree_size(db: &mut sqlx::PgConnection) -> ApiResult<u64> {
    let (size,): (Option<i64>,) = sqlx::query_as("SELECT max(size) FROM tlog_checkpoints").fetch_one(&mut *db).await?;
    Ok(size.unwrap_or(0) as u64)
}

/// GET /log/checkpoint: the newest checkpoint with enough witness cosignatures.
pub async fn checkpoint(State(state): State<AppState>) -> ApiResult<Response> {
    let row: Option<(String,)> = sqlx::query_as("SELECT note FROM tlog_checkpoints WHERE cosigners >= $1 ORDER BY size DESC LIMIT 1")
        .bind(state.cfg.witness_quorum as i32)
        .fetch_optional(&state.db)
        .await?;
    let (note,) = row.ok_or(ApiError::Unavailable("no witnessed checkpoint yet"))?;
    Ok(([(header::CONTENT_TYPE, api::CHECKPOINT_CONTENT_TYPE)], note).into_response())
}

/// POST /log/inclusion: proofs for several leaves against the tree of `size`.
pub async fn inclusion(State(state): State<AppState>, _s: Device, Pc(req): Pc<api::InclusionRequest>) -> ApiResult<Pc<api::InclusionResponse>> {
    if req.indices.len() > MAX_PROOFS_PER_REQUEST {
        return Err(ApiError::BadRequest("too many indices"));
    }
    let mut conn = state.db.acquire().await?;
    let size = tree_size(&mut conn).await?;
    if req.size == 0 || req.size > size || req.indices.iter().any(|&i| i >= req.size) {
        return Err(ApiError::BadRequest("index or size out of range"));
    }
    let mut proofs = Vec::with_capacity(req.indices.len());
    for &i in &req.indices {
        let p = tlog::inclusion_proof(&mut PgNodes(&mut conn), i, req.size).await?;
        proofs.push(p.into_iter().map(api::HashBytes).collect());
    }
    Ok(Pc(api::InclusionResponse { proofs }))
}

#[derive(Deserialize)]
pub struct ConsistencyQuery {
    old: u64,
    new: u64,
}

/// GET /log/consistency?old=&new=
pub async fn consistency(State(state): State<AppState>, Query(q): Query<ConsistencyQuery>) -> ApiResult<Pc<api::ConsistencyResponse>> {
    let mut conn = state.db.acquire().await?;
    let size = tree_size(&mut conn).await?;
    if q.old > q.new || q.new > size {
        return Err(ApiError::BadRequest("sizes out of range"));
    }
    let p = tlog::consistency_proof(&mut PgNodes(&mut conn), q.old, q.new).await?;
    Ok(Pc(api::ConsistencyResponse { proof: p.into_iter().map(api::HashBytes).collect() }))
}

#[derive(Deserialize)]
pub struct UpdateQuery {
    old: u64,
}

/// GET /log/update?old=: the newest witnessed checkpoint with its
/// consistency proof from `old`, its last leaf and that leaf's inclusion
/// proof, so a device refreshes in one round trip. Needs a device session,
/// like `/log/leaf`. Proofs are for the checkpoint returned, not the head.
pub async fn update(State(state): State<AppState>, _s: Device, Query(q): Query<UpdateQuery>) -> ApiResult<Pc<api::LogUpdate>> {
    let mut conn = state.db.acquire().await?;
    let row: Option<(i64, String)> = sqlx::query_as("SELECT size, note FROM tlog_checkpoints WHERE cosigners >= $1 ORDER BY size DESC LIMIT 1")
        .bind(state.cfg.witness_quorum as i32)
        .fetch_optional(&mut *conn)
        .await?;
    let (size, checkpoint) = row.ok_or(ApiError::Unavailable("no witnessed checkpoint yet"))?;
    let size = size as u64;
    let consistency = if q.old > 0 && q.old < size { tlog::consistency_proof(&mut PgNodes(&mut conn), q.old, size).await? } else { Vec::new() };
    let (last_leaf, inclusion) = if size == 0 {
        (None, Vec::new())
    } else {
        let (b,): (Vec<u8>,) = sqlx::query_as("SELECT leaf FROM tlog_leaves WHERE idx = $1").bind((size - 1) as i64).fetch_one(&mut *conn).await?;
        (Some(api::LeafBytes(b)), tlog::inclusion_proof(&mut PgNodes(&mut conn), size - 1, size).await?)
    };
    Ok(Pc(api::LogUpdate {
        checkpoint,
        consistency: consistency.into_iter().map(api::HashBytes).collect(),
        last_leaf,
        inclusion: inclusion.into_iter().map(api::HashBytes).collect(),
    }))
}

#[derive(Deserialize)]
pub struct LeafQuery {
    index: u64,
}

/// Leaves carry usernames, so reading them needs a device session or an
/// auditor's bearer token (SEAL-30). Checkpoints and consistency proofs
/// stay public.
/// `auditor`: an auditing witness, which must see the leaves of a
/// checkpoint before it cosigns, so it may read up to the log's head.
/// Devices read only within the served (witnessed) tree.
pub struct LeafReader {
    auditor: bool,
}

impl LeafReader {
    async fn bound(&self, conn: &mut sqlx::PgConnection) -> ApiResult<u64> {
        if self.auditor {
            let (size,): (i64,) = sqlx::query_as("SELECT size FROM tlog_head WHERE id = 1").fetch_one(&mut *conn).await?;
            Ok(size as u64)
        } else {
            tree_size(conn).await
        }
    }
}

impl axum::extract::FromRequestParts<AppState> for LeafReader {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut axum::http::request::Parts, state: &AppState) -> Result<Self, ApiError> {
        if let Some(t) = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")) {
            let t = sha2::Sha256::digest(t.trim().as_bytes());
            let mut ok = subtle::Choice::from(0);
            for k in state.cfg.auditor_tokens.iter().map(|k| k.trim()).filter(|k| k.len() >= 32) {
                ok |= subtle::ConstantTimeEq::ct_eq(&sha2::Sha256::digest(k.as_bytes())[..], &t[..]);
            }
            return if bool::from(ok) { Ok(LeafReader { auditor: true }) } else { Err(ApiError::Unauthorized) };
        }
        Device::from_request_parts(parts, state).await.map(|_| LeafReader { auditor: false })
    }
}

/// GET /log/leaf?index=: one leaf's bytes (devices fetch each checkpoint's
/// last leaf, its MapRoot).
pub async fn leaf(State(state): State<AppState>, r: LeafReader, Query(q): Query<LeafQuery>) -> ApiResult<Pc<api::LeafBytes>> {
    let mut conn = state.db.acquire().await?;
    if q.index >= r.bound(&mut conn).await? {
        return Err(ApiError::NotFound);
    }
    let (b,): (Vec<u8>,) = sqlx::query_as("SELECT leaf FROM tlog_leaves WHERE idx = $1").bind(q.index as i64).fetch_one(&mut *conn).await?;
    Ok(Pc(api::LeafBytes(b)))
}

pub const MAX_LEAVES_PER_REQUEST: u64 = 1000;

#[derive(Deserialize)]
pub struct LeavesQuery {
    start: u64,
    end: u64,
}

/// GET /log/leaves?start=&end= (at most 1000), within the served tree.
pub async fn leaves(State(state): State<AppState>, r: LeafReader, Query(q): Query<LeavesQuery>) -> ApiResult<Pc<api::LeafBatch>> {
    let mut conn = state.db.acquire().await?;
    let size = r.bound(&mut conn).await?;
    if q.end < q.start || q.end - q.start > MAX_LEAVES_PER_REQUEST || q.end > size {
        return Err(ApiError::BadRequest("range out of bounds"));
    }
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT leaf FROM tlog_leaves WHERE idx >= $1 AND idx < $2 ORDER BY idx")
        .bind(q.start as i64)
        .bind(q.end as i64)
        .fetch_all(&mut *conn)
        .await?;
    Ok(Pc(api::LeafBatch { leaves: rows.into_iter().map(|(b,)| api::LeafBytes(b)).collect() }))
}

pub const MAX_MAP_KEYS_PER_REQUEST: usize = 256;

/// POST /map/proofs: proofs against the MapRoot that ends the checkpoint of
/// `size`. 409 stale_map when that map is no longer kept: refresh first.
pub async fn map_proofs(State(state): State<AppState>, _s: Device, Pc(req): Pc<api::MapProofRequest>) -> ApiResult<Pc<api::MapProofResponse>> {
    if req.keys.len() > MAX_MAP_KEYS_PER_REQUEST {
        return Err(ApiError::BadRequest("too many keys"));
    }
    let map = if req.size == 0 { Some(sealstone_core::map::Map::default()) } else { state.log.snapshot(req.size).await };
    let map = map.ok_or(ApiError::Conflict("stale_map"))?;
    Ok(Pc(api::MapProofResponse { proofs: req.keys.iter().map(|k| map.prove(&k.0)).collect() }))
}
