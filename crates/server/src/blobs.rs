//! Encrypted file chunks. The client names each chunk by the SHA-256 of its
//! ciphertext; the server checks that name and the size, charges the space's
//! quota, and otherwise treats the bytes as opaque.

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};

use crate::acl::{self, Role};
use crate::body::Pc;
use crate::error::{ApiError, ApiResult};
use crate::limits;
use crate::session::Device;
use crate::state::AppState;
use sealstone_core::api;
use sealstone_core::content::MAX_BLOB_BYTES as MAX_BLOB;

/// Locks are taken space first, then account, as an append takes them: the
/// other order (account, then the space row the new blob row refers to)
/// deadlocks against an append to the same space.
async fn lock_space(tx: &mut sqlx::PgConnection, space: &[u8; 32]) -> ApiResult<()> {
    sqlx::query("SELECT 1 FROM spaces WHERE id = $1 FOR KEY SHARE").bind(&space[..]).fetch_optional(&mut *tx).await?;
    Ok(())
}

/// PUT /api/v1/spaces/{space}/blobs/{blob}
pub async fn put(State(state): State<AppState>, Device(s): Device, Path((space_hex, blob_hex)): Path<(String, String)>, body: Body) -> ApiResult<StatusCode> {
    let space = acl::parse_id(&space_hex)?;
    let blob = acl::parse_id(&blob_hex)?;
    limits::check(&state.limits.writes_per_account, &s.account_id)?;
    let role = acl::role(&state.db, &space, s.account_id).await?;
    if !acl::can_write(role) {
        return Err(ApiError::Forbidden);
    }

    // Already stored: idempotent success without re-reading the body.
    let exists: Option<(i64,)> =
        sqlx::query_as("SELECT size FROM blobs WHERE space_id = $1 AND blob_id = $2").bind(&space[..]).bind(&blob[..]).fetch_optional(&state.db).await?;
    if exists.is_some() {
        return Ok(StatusCode::OK);
    }

    // Read at most MAX_BLOB bytes while hashing.
    let mut hasher = Sha256::new();
    let mut buf = Vec::with_capacity(64 * 1024);
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ApiError::BadRequest("upload interrupted"))?;
        if buf.len() + chunk.len() > MAX_BLOB {
            return Err(ApiError::TooLarge);
        }
        hasher.update(&chunk);
        buf.extend_from_slice(&chunk);
    }
    let got: [u8; 32] = hasher.finalize().into();
    if !sealstone_core::crypto::ct_eq(&got, &blob) {
        return Err(ApiError::BadRequest("chunk does not match its id"));
    }
    let size = buf.len() as i64;

    // Reserve quota on the space's billing account first, atomically.
    let mut tx = state.db.begin().await?;
    lock_space(&mut tx, &space).await?;
    let reserved: Option<(i64,)> = sqlx::query_as(
        "UPDATE accounts SET storage_used = storage_used + $2
          WHERE id = (SELECT billing_account FROM spaces WHERE id = $1)
            AND storage_used + $2 <= storage_quota
        RETURNING id",
    )
    .bind(&space[..])
    .bind(size)
    .fetch_optional(&mut *tx)
    .await?;
    if reserved.is_none() {
        return Err(ApiError::QuotaExceeded);
    }
    let inserted = sqlx::query("INSERT INTO blobs (space_id, blob_id, size, uploader) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING")
        .bind(&space[..])
        .bind(&blob[..])
        .bind(size)
        .bind(s.account_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if inserted == 0 {
        // A concurrent upload of the same chunk won; don't charge twice.
        tx.rollback().await?;
        return Ok(StatusCode::OK);
    }
    // Write the bytes before committing, so a committed row always has its object.
    // A crash between the two leaves an unreferenced object, never a dangling row.
    state.blobs.put(&space, &blob, Bytes::from(buf)).await?;
    tx.commit().await?;
    Ok(StatusCode::CREATED)
}

/// POST /api/v1/spaces/{space}/blobs/copy
///
/// Copies chunks from a space the caller can read into one they can write,
/// so a file moves between spaces (sharing an item makes a space for it)
/// without its ciphertext travelling twice. Same rules as downloading each
/// chunk and uploading it again: read access to `from`, write access here,
/// and the quota of this space's billing account pays.
pub async fn copy(
    State(state): State<AppState>,
    Device(s): Device,
    Path(space_hex): Path<String>,
    Pc(req): Pc<api::CopyBlobs>,
) -> ApiResult<Pc<api::CopyBlobsResult>> {
    let space = acl::parse_id(&space_hex)?;
    limits::check(&state.limits.writes_per_account, &s.account_id)?;
    if req.blobs.is_empty() || req.blobs.len() > api::MAX_COPY_BLOBS {
        return Err(ApiError::BadRequest("name 1 to 256 chunks"));
    }
    if req.from == space {
        return Err(ApiError::BadRequest("copy from another space"));
    }
    if !acl::can_write(acl::role(&state.db, &space, s.account_id).await?) {
        return Err(ApiError::Forbidden);
    }
    // Not a member of the source: the same answer as for a space that doesn't exist.
    acl::role(&state.db, &req.from, s.account_id).await?;
    let mut copied = 0u64;
    for api::Blob32(blob) in req.blobs {
        let src: Option<(i64,)> =
            sqlx::query_as("SELECT size FROM blobs WHERE space_id = $1 AND blob_id = $2").bind(&req.from[..]).bind(&blob[..]).fetch_optional(&state.db).await?;
        let Some((size,)) = src else { return Err(ApiError::NotFound) };
        let mut tx = state.db.begin().await?;
        lock_space(&mut tx, &space).await?;
        let reserved: Option<(i64,)> = sqlx::query_as(
            "UPDATE accounts SET storage_used = storage_used + $2
              WHERE id = (SELECT billing_account FROM spaces WHERE id = $1)
                AND storage_used + $2 <= storage_quota
            RETURNING id",
        )
        .bind(&space[..])
        .bind(size)
        .fetch_optional(&mut *tx)
        .await?;
        if reserved.is_none() {
            return Err(ApiError::QuotaExceeded);
        }
        let inserted = sqlx::query("INSERT INTO blobs (space_id, blob_id, size, uploader) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING")
            .bind(&space[..])
            .bind(&blob[..])
            .bind(size)
            .bind(s.account_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if inserted == 0 {
            // Already here: nothing to copy or charge.
            tx.rollback().await?;
            continue;
        }
        // A server-side copy moves no bytes over the network, so it costs
        // less than an upload: one write per 16 chunks copied (the request
        // itself paid for the first). Chunks already here cost nothing, so
        // a request retried after "slow down" makes progress.
        if copied > 0
            && copied.is_multiple_of(16)
            && let Err(e) = limits::check(&state.limits.writes_per_account, &s.account_id)
        {
            tx.rollback().await?;
            return Err(e);
        }
        // As in put: the object exists before its row is committed.
        state.blobs.copy(&req.from, &space, &blob).await?;
        tx.commit().await?;
        copied += 1;
    }
    Ok(Pc(api::CopyBlobsResult { copied }))
}

/// GET /api/v1/spaces/{space}/blobs/{blob}
pub async fn get(State(state): State<AppState>, Device(s): Device, Path((space_hex, blob_hex)): Path<(String, String)>) -> ApiResult<Response> {
    let space = acl::parse_id(&space_hex)?;
    let blob = acl::parse_id(&blob_hex)?;
    acl::role(&state.db, &space, s.account_id).await?;
    let known: Option<(i64,)> =
        sqlx::query_as("SELECT size FROM blobs WHERE space_id = $1 AND blob_id = $2").bind(&space[..]).bind(&blob[..]).fetch_optional(&state.db).await?;
    if known.is_none() {
        return Err(ApiError::NotFound);
    }
    let data = state.blobs.get(&space, &blob).await?.ok_or(ApiError::NotFound)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            // Content-addressed: safe to cache privately forever.
            (header::CACHE_CONTROL, "private, max-age=31536000, immutable"),
        ],
        data,
    )
        .into_response())
}

/// DELETE /api/v1/spaces/{space}/blobs/{blob} (owners only)
pub async fn delete(State(state): State<AppState>, Device(s): Device, Path((space_hex, blob_hex)): Path<(String, String)>) -> ApiResult<StatusCode> {
    let space = acl::parse_id(&space_hex)?;
    let blob = acl::parse_id(&blob_hex)?;
    limits::check(&state.limits.writes_per_account, &s.account_id)?;
    let mut tx = state.db.begin().await?;
    if acl::role(&mut *tx, &space, s.account_id).await? != Role::Owner {
        return Err(ApiError::Forbidden);
    }
    let gone: Option<(i64,)> = sqlx::query_as("DELETE FROM blobs WHERE space_id = $1 AND blob_id = $2 RETURNING size")
        .bind(&space[..])
        .bind(&blob[..])
        .fetch_optional(&mut *tx)
        .await?;
    let Some((size,)) = gone else { return Err(ApiError::NotFound) };
    sqlx::query("UPDATE accounts SET storage_used = GREATEST(storage_used - $2, 0) WHERE id = (SELECT billing_account FROM spaces WHERE id = $1)")
        .bind(&space[..])
        .bind(size)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    // Remove the object after the row: a failure here leaves garbage, not a broken reference.
    if let Err(e) = state.blobs.delete(&space, &blob).await {
        tracing::warn!(error = %e, "blob object delete failed; it is unreferenced now");
    }
    Ok(StatusCode::NO_CONTENT)
}
