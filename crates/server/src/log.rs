//! Reads of the global transparency log: the witnessed checkpoint and proofs.

use axum::extract::{Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use sealstone_core::api;
use serde::Deserialize;

use crate::body::Pc;
use crate::error::{ApiError, ApiResult};
use crate::session::Session;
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
pub async fn inclusion(State(state): State<AppState>, _s: Session, Pc(req): Pc<api::InclusionRequest>) -> ApiResult<Pc<api::InclusionResponse>> {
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
