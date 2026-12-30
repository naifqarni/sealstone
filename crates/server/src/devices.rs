//! Devices (DESIGN, review finding SEAL-05).
//!
//! Each approved device keeps its own sealed copy of the account secrets,
//! opened only with that device's secret and the password key, so the
//! password alone opens nothing. A new browser that signed in with the
//! password asks for the keys; an approved device of the same account,
//! after the person compares a 128-bit code shown on both, seals the keys
//! to the new browser's one-time KEM key. The server only relays: it can't
//! read the approval, and it can't register a device without a signature
//! by the account key.
//!
//! Server-side rules (defense in depth; the cryptography is what protects):
//! only the session that made a request may collect it, each works once,
//! at most five are pending per account, each lasts ten minutes; only
//! sessions on an approved device may list, approve or remove devices.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use sealstone_core::api;
use sealstone_core::crypto;
use sealstone_core::fixed;
use time::OffsetDateTime;

use crate::acl::parse_hex;
use crate::auth::{audit, check_device, put_device, session_info};
use crate::body::Pc;
use crate::config::limits;
use crate::error::{ApiError, ApiResult};
use crate::limits::{ClientIp, check};
use crate::session::Session;
use crate::state::AppState;

fn unix(t: OffsetDateTime) -> u64 {
    t.unix_timestamp().max(0) as u64
}

fn need_device(s: &Session) -> ApiResult<[u8; 16]> {
    s.device.ok_or(ApiError::Denied("not_a_device"))
}

/// POST /devices/request
pub async fn request(State(state): State<AppState>, s: Session, ip: ClientIp, Pc(req): Pc<api::DeviceRequest>) -> ApiResult<Pc<api::DeviceRequestCreated>> {
    check(&state.limits.writes_per_account, &s.account_id)?;
    if s.device.is_some() {
        return Err(ApiError::Conflict("already_a_device"));
    }
    sealstone_core::space::check_name(&req.name).map_err(|_| ApiError::BadRequest("device name"))?;
    if req.name.chars().count() > 64 {
        return Err(ApiError::BadRequest("device name"));
    }
    if req.kem_pk.len() != crypto::KEM_PK_LEN {
        return Err(ApiError::BadRequest("kem_pk"));
    }
    let mut tx = state.db.begin().await?;
    // Serialize requests per account so the pending cap holds.
    sqlx::query("SELECT id FROM accounts WHERE id = $1 FOR UPDATE").bind(s.account_id).execute(&mut *tx).await?;
    // A new request from the same browser replaces its earlier one.
    sqlx::query("DELETE FROM device_requests WHERE session_id = $1 OR expires_at <= now()").bind(s.id).execute(&mut *tx).await?;
    let (pending,): (i64,) = sqlx::query_as("SELECT count(*) FROM device_requests WHERE account_id = $1").bind(s.account_id).fetch_one(&mut *tx).await?;
    if pending >= limits::MAX_DEVICE_REQUESTS_PENDING {
        // Evict the oldest rather than refuse (SEAL-31): someone holding
        // only the password can't keep the owner's new browser out.
        sqlx::query(
            "DELETE FROM device_requests WHERE id IN
               (SELECT id FROM device_requests WHERE account_id = $1 ORDER BY created_at LIMIT $2)",
        )
        .bind(s.account_id)
        .bind(pending - limits::MAX_DEVICE_REQUESTS_PENDING + 1)
        .execute(&mut *tx)
        .await?;
    }
    let taken: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM devices WHERE account_id = $1 AND device_id = $2")
        .bind(s.account_id)
        .bind(&req.device_id[..])
        .fetch_optional(&mut *tx)
        .await?;
    if taken.is_some() {
        return Err(ApiError::Conflict("device_exists"));
    }
    let id = crypto::random::<16>();
    let expires = OffsetDateTime::now_utc() + time::Duration::seconds(limits::DEVICE_REQUEST_TTL_SECS);
    sqlx::query("INSERT INTO device_requests (id, account_id, session_id, device_id, name, kem_pk, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(&id[..])
        .bind(s.account_id)
        .bind(s.id)
        .bind(&req.device_id[..])
        .bind(&req.name)
        .bind(&req.kem_pk)
        .bind(expires)
        .execute(&mut *tx)
        .await?;
    audit(&mut *tx, Some(s.account_id), "device_requested", &ip, "").await;
    tx.commit().await?;
    Ok(Pc(api::DeviceRequestCreated { request_id: id, expires_at: unix(expires) }))
}

/// GET /devices/requests: pending requests, for approved devices.
pub async fn pending(State(state): State<AppState>, s: Session) -> ApiResult<Pc<api::PendingDeviceList>> {
    need_device(&s)?;
    type Row = (Vec<u8>, Vec<u8>, String, Vec<u8>, OffsetDateTime, OffsetDateTime);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, device_id, name, kem_pk, created_at, expires_at FROM device_requests
          WHERE account_id = $1 AND approval_sealed IS NULL AND expires_at > now() ORDER BY created_at",
    )
    .bind(s.account_id)
    .fetch_all(&state.db)
    .await?;
    let mut requests = Vec::with_capacity(rows.len());
    for (id, dev, name, kem_pk, c, e) in rows {
        requests.push(api::PendingDevice {
            request_id: id.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("request id")))?,
            device_id: dev.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("device id")))?,
            name,
            kem_pk,
            created_at: unix(c),
            expires_at: unix(e),
        });
    }
    Ok(Pc(api::PendingDeviceList { requests }))
}

/// POST /devices/requests/{id}/approve
pub async fn approve(State(state): State<AppState>, s: Session, ip: ClientIp, Path(id): Path<String>, Pc(req): Pc<api::DeviceApproval>) -> ApiResult<Pc<()>> {
    need_device(&s)?;
    let id: [u8; 16] = parse_hex(&id)?;
    if req.sealed.is_empty() || req.sealed.len() > limits::MAX_BUNDLE {
        return Err(ApiError::BadRequest("sealed approval size"));
    }
    let n = sqlx::query(
        "UPDATE device_requests SET approval_sealed = $3
          WHERE id = $1 AND account_id = $2 AND approval_sealed IS NULL AND expires_at > now()",
    )
    .bind(&id[..])
    .bind(s.account_id)
    .bind(&req.sealed)
    .execute(&state.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    audit(&state.db, Some(s.account_id), "device_approved", &ip, "").await;
    Ok(Pc(()))
}

/// GET /devices/requests/{id}: polled by the requesting session only. The
/// approval is handed out once.
pub async fn status(State(state): State<AppState>, s: Session, Path(id): Path<String>) -> ApiResult<Pc<api::DeviceRequestStatus>> {
    let id: [u8; 16] = parse_hex(&id)?;
    let row: Option<(Option<Vec<u8>>, bool)> =
        sqlx::query_as("SELECT approval_sealed, collected FROM device_requests WHERE id = $1 AND session_id = $2 AND expires_at > now()")
            .bind(&id[..])
            .bind(s.id)
            .fetch_optional(&state.db)
            .await?;
    let Some((sealed, collected)) = row.filter(|(_, c)| !c) else { return Err(ApiError::NotFound) };
    let _ = collected;
    let Some(sealed) = sealed else { return Ok(Pc(api::DeviceRequestStatus { sealed: None })) };
    // Exactly one poll gets it.
    let n = sqlx::query("UPDATE device_requests SET collected = TRUE WHERE id = $1 AND session_id = $2 AND NOT collected")
        .bind(&id[..])
        .bind(s.id)
        .execute(&state.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(Pc(api::DeviceRequestStatus { sealed: Some(api::Bytes(sealed)) }))
}

/// POST /devices/register: the session whose request was approved and
/// collected registers its bundle, signed by the account key, and becomes
/// a device session.
pub async fn register(State(state): State<AppState>, s: Session, ip: ClientIp, Pc(req): Pc<api::DeviceRegister>) -> ApiResult<Pc<api::SessionInfo>> {
    if s.device.is_some() {
        return Err(ApiError::Conflict("already_a_device"));
    }
    check_device(&req.device)?;
    let mut tx = state.db.begin().await?;
    let row: Option<(Vec<u8>, String)> =
        sqlx::query_as("DELETE FROM device_requests WHERE id = $1 AND session_id = $2 AND collected AND expires_at > now() RETURNING device_id, name")
            .bind(&req.request_id[..])
            .bind(s.id)
            .fetch_optional(&mut *tx)
            .await?;
    let (dev, name) = row.ok_or(ApiError::Denied("not_approved"))?;
    if dev.as_slice() != req.device.device_id.as_slice() || name != req.device.name {
        return Err(ApiError::BadRequest("device differs from the request"));
    }
    let challenge = crypto::sha256(&req.request_id);
    api::verify_account_proof(&s.sign_pk, &s.username, &challenge, "device-register", &fixed::encode(&req.device), &req.signature)
        .map_err(|_| ApiError::Denied("bad_proof"))?;
    put_device(&mut tx, s.account_id, &req.device).await?;
    sqlx::query("UPDATE sessions SET device_id = $2 WHERE id = $1").bind(s.id).bind(&req.device.device_id[..]).execute(&mut *tx).await?;
    audit(&mut *tx, Some(s.account_id), "device_registered", &ip, "").await;
    let info = session_info(&mut tx, s.account_id, s.id).await?;
    tx.commit().await?;
    Ok(Pc(info))
}

/// GET /devices
pub async fn list(State(state): State<AppState>, s: Session) -> ApiResult<Pc<api::DeviceList>> {
    // Device names are for the account's own devices only (SEAL-31).
    need_device(&s)?;
    let rows: Vec<(Vec<u8>, String, OffsetDateTime, OffsetDateTime)> =
        sqlx::query_as("SELECT device_id, name, created_at, last_seen_at FROM devices WHERE account_id = $1 ORDER BY created_at")
            .bind(s.account_id)
            .fetch_all(&state.db)
            .await?;
    let mut devices = Vec::with_capacity(rows.len());
    for (id, name, c, l) in rows {
        let device_id: [u8; 16] = id.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("device id")))?;
        devices.push(api::DeviceSummary { device_id, name, created_at: unix(c), last_seen: unix(l), current: s.device == Some(device_id) });
    }
    Ok(Pc(api::DeviceList { devices }))
}

/// DELETE /devices/{id}: deletes the device's bundle; its sessions end with it.
pub async fn remove(State(state): State<AppState>, s: Session, ip: ClientIp, Path(id): Path<String>) -> ApiResult<StatusCode> {
    // A password-only session must not be able to lock the owner out.
    need_device(&s)?;
    let id: [u8; 16] = parse_hex(&id)?;
    let n =
        sqlx::query("DELETE FROM devices WHERE account_id = $1 AND device_id = $2").bind(s.account_id).bind(&id[..]).execute(&state.db).await?.rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    audit(&state.db, Some(s.account_id), "device_removed", &ip, "").await;
    Ok(StatusCode::NO_CONTENT)
}
