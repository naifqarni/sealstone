//! Devices (DESIGN, review finding SEAL-05).
//!
//! Each approved device keeps its own sealed copy of the account secrets,
//! opened only with that device's secret and the password key, so the
//! password alone opens nothing. A new browser that signed in with the
//! password asks for the keys; an approved device of the same account,
//! after the person compares a 128-bit code shown on both, seals the keys
//! to the new browser's own KEM key and logs a new identity version that
//! lists it. The server can't read the bundle, and it can't add a device:
//! only a version signed by the account key, checked against the current
//! one, does. Devices are removed only by new account keys
//! (POST /identity/rotate).
//!
//! Server-side rules (defense in depth; the cryptography is what protects):
//! only the session that made a request may poll it, each works once, at
//! most five are pending per account, each lasts ten minutes; only sessions
//! on an approved device may list devices or approve requests.

use axum::extract::{Path, State};
use sealstone_core::{api, crypto, identity};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::acl::parse_hex;
use crate::auth::{audit, check_bundle, put_device};
use crate::body::Pc;
use crate::config::limits;
use crate::error::{ApiError, ApiResult};
use crate::limits::{ClientIp, check};
use crate::session::{Device, Session};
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
    crypto::check_sign_pk(&req.login_pk).map_err(|_| ApiError::BadRequest("login_pk"))?;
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
    sqlx::query("INSERT INTO device_requests (id, account_id, session_id, device_id, name, kem_pk, expires_at, login_pk) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(&id[..])
        .bind(s.account_id)
        .bind(s.id)
        .bind(&req.device_id[..])
        .bind(&req.name)
        .bind(&req.kem_pk)
        .bind(expires)
        .bind(&req.login_pk[..])
        .execute(&mut *tx)
        .await?;
    crate::history::note(
        &mut tx,
        &state,
        s.account_id,
        "device_requested",
        sealstone_core::history::Kind::DeviceRequested,
        &crate::history::Seen::session(ip.0, &s),
        "",
    )
    .await;
    tx.commit().await?;
    Ok(Pc(api::DeviceRequestCreated { request_id: id, expires_at: unix(expires) }))
}

/// GET /devices/requests: pending requests, for approved devices.
pub async fn pending(State(state): State<AppState>, s: Session) -> ApiResult<Pc<api::PendingDeviceList>> {
    need_device(&s)?;
    type Row = (Vec<u8>, Vec<u8>, String, Vec<u8>, Vec<u8>, OffsetDateTime, OffsetDateTime);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, device_id, name, kem_pk, login_pk, created_at, expires_at FROM device_requests
          WHERE account_id = $1 AND NOT approved AND login_pk IS NOT NULL AND expires_at > now() ORDER BY created_at",
    )
    .bind(s.account_id)
    .fetch_all(&state.db)
    .await?;
    let mut requests = Vec::with_capacity(rows.len());
    for (id, dev, name, kem_pk, login_pk, c, e) in rows {
        requests.push(api::PendingDevice {
            request_id: id.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("request id")))?,
            device_id: dev.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("device id")))?,
            name,
            kem_pk,
            login_pk: login_pk.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("login_pk")))?,
            created_at: unix(c),
            expires_at: unix(e),
        });
    }
    Ok(Pc(api::PendingDeviceList { requests }))
}

/// POST /devices/requests/{id}/approve: logs the identity version that adds
/// exactly the requested device, stores its bundle and binds the
/// requesting session to it. Answered once the witnesses confirm it.
pub async fn approve(
    State(state): State<AppState>,
    Device(s): Device,
    ip: ClientIp,
    Path(id): Path<String>,
    Pc(req): Pc<api::DeviceApproval>,
) -> ApiResult<Pc<api::IdentityUpdated>> {
    let id: [u8; 16] = parse_hex(&id)?;
    check_bundle(&req.bundle)?;
    let mut tx = state.db.begin().await?;
    let prev = crate::identities::current_for_update(&mut tx, s.account_id).await?;
    type RequestRow = (Uuid, Vec<u8>, String, Vec<u8>, Option<Vec<u8>>);
    let row: Option<RequestRow> = sqlx::query_as(
        "SELECT session_id, device_id, name, kem_pk, login_pk FROM device_requests
          WHERE id = $1 AND account_id = $2 AND NOT approved AND expires_at > now() FOR UPDATE",
    )
    .bind(&id[..])
    .bind(s.account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let (session_id, device_id, name, kem_pk, login_pk) = row.ok_or(ApiError::NotFound)?;
    let device_id: [u8; 16] = device_id.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("device id")))?;
    // Requests made before login keys existed have none: they must ask again.
    let login_pk: [u8; 32] = login_pk.and_then(|k| k.try_into().ok()).ok_or(ApiError::NotFound)?;
    // The new version is the current one plus this device at the end, with
    // the same account keys: nothing else may change on an approval.
    let (p, n) = (&prev.identity, &req.record.identity);
    if prev.device(&device_id).is_some() {
        return Err(ApiError::Conflict("device_exists"));
    }
    let mut want = p.devices.clone();
    want.push(identity::DeviceKey { device_id, kem_pk });
    if n.devices != want || n.sign_pk != p.sign_pk || n.kem_pk != p.kem_pk || n.recovery_sign_pk != p.recovery_sign_pk || n.recovery_kem_pk != p.recovery_kem_pk
    {
        return Err(ApiError::BadRequest("the new version must add exactly the requested device"));
    }
    let mut log = state.log.lock(&mut tx).await?;
    let index = crate::identities::log_successor(&mut tx, &mut log, s.account_id, &prev, &req.record, crate::identities::Signer::Account).await?;
    put_device(&mut tx, s.account_id, &api::DeviceRegistration { device_id, name, bundle: req.bundle, login_pk }).await?;
    let bound = sqlx::query("UPDATE sessions SET device_id = $3 WHERE id = $1 AND account_id = $2 AND device_id IS NULL")
        .bind(session_id)
        .bind(s.account_id)
        .bind(&device_id[..])
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if bound != 1 {
        return Err(ApiError::NotFound);
    }
    sqlx::query("UPDATE device_requests SET approved = TRUE WHERE id = $1").bind(&id[..]).execute(&mut *tx).await?;
    crate::history::note(
        &mut tx,
        &state,
        s.account_id,
        "device_approved",
        sealstone_core::history::Kind::DeviceApproved,
        &crate::history::Seen::session(ip.0, &s),
        "",
    )
    .await;
    tx.commit().await?;
    log.committed();
    crate::spaces::confirmed(&state, index).await?;
    Ok(Pc(api::IdentityUpdated { log_index: index }))
}

/// GET /devices/requests/{id}: polled by the requesting session only. Once
/// it reports the approval, the request is gone (the bundle comes from
/// GET /session).
pub async fn status(State(state): State<AppState>, s: Session, Path(id): Path<String>) -> ApiResult<Pc<api::DeviceRequestStatus>> {
    let id: [u8; 16] = parse_hex(&id)?;
    let row: Option<(bool,)> = sqlx::query_as("SELECT approved FROM device_requests WHERE id = $1 AND session_id = $2 AND expires_at > now()")
        .bind(&id[..])
        .bind(s.id)
        .fetch_optional(&state.db)
        .await?;
    let (approved,) = row.ok_or(ApiError::NotFound)?;
    if approved {
        sqlx::query("DELETE FROM device_requests WHERE id = $1 AND session_id = $2").bind(&id[..]).bind(s.id).execute(&state.db).await?;
    }
    Ok(Pc(api::DeviceRequestStatus { approved }))
}

/// GET /devices
pub async fn list(State(state): State<AppState>, s: Session) -> ApiResult<Pc<api::DeviceList>> {
    // Device names are for the account's own devices only (SEAL-31).
    need_device(&s)?;
    let rows: Vec<(Vec<u8>, String, OffsetDateTime, OffsetDateTime)> =
        sqlx::query_as("SELECT device_id, name, created_at, last_seen_at FROM devices WHERE account_id = $1 ORDER BY created_at, device_id")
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

/// POST /devices/claim/start (REV-04): for a device approved before
/// devices had login keys. A password-only session asks for a nonce sealed
/// to that device's key in the logged identity; only the device itself can
/// open it, so the password and the public device id are not enough.
pub async fn claim_start(State(state): State<AppState>, s: Session, Pc(req): Pc<api::DeviceClaimStart>) -> ApiResult<Pc<api::DeviceClaimChallenge>> {
    check(&state.limits.writes_per_account, &s.account_id)?;
    if s.device.is_some() {
        return Err(ApiError::Conflict("already_a_device"));
    }
    let mut tx = state.db.begin().await?;
    let current = crate::identities::current_for_update(&mut tx, s.account_id).await?;
    let unclaimed: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM devices WHERE account_id = $1 AND device_id = $2 AND login_pk IS NULL")
        .bind(s.account_id)
        .bind(&req.device_id[..])
        .fetch_optional(&mut *tx)
        .await?;
    let key = current.device(&req.device_id).filter(|_| unclaimed.is_some()).ok_or(ApiError::NotFound)?;
    let nonce = crypto::random::<32>();
    let sealed = crypto::kem_seal(&key.kem_pk, &nonce, &api::claim_context(&s.username, &req.device_id))
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("claim seal: {e}")))?;
    let expires = OffsetDateTime::now_utc() + time::Duration::seconds(limits::LOGIN_ATTEMPT_TTL_SECS);
    sqlx::query(
        "INSERT INTO device_claims (session_id, device_id, nonce, expires_at) VALUES ($1,$2,$3,$4)
         ON CONFLICT (session_id) DO UPDATE SET device_id = EXCLUDED.device_id, nonce = EXCLUDED.nonce, expires_at = EXCLUDED.expires_at",
    )
    .bind(s.id)
    .bind(&req.device_id[..])
    .bind(&nonce[..])
    .bind(expires)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Pc(api::DeviceClaimChallenge { sealed }))
}

/// POST /devices/claim: the opened nonce plus the device's new login key.
/// Stores the key (once: only while the device has none) and binds this
/// session to the device.
pub async fn claim(State(state): State<AppState>, s: Session, ip: ClientIp, Pc(req): Pc<api::DeviceClaim>) -> ApiResult<Pc<api::SessionInfo>> {
    check(&state.limits.writes_per_account, &s.account_id)?;
    if s.device.is_some() {
        return Err(ApiError::Conflict("already_a_device"));
    }
    crypto::check_sign_pk(&req.login_pk).map_err(|_| ApiError::BadRequest("login_pk"))?;
    let mut tx = state.db.begin().await?;
    // Single use, whatever happens next.
    let row: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as("DELETE FROM device_claims WHERE session_id = $1 AND expires_at > now() RETURNING device_id, nonce")
        .bind(s.id)
        .fetch_optional(&mut *tx)
        .await?;
    let ok = row.is_some_and(|(d, n)| crypto::ct_eq(&d, &req.device_id) & crypto::ct_eq(&n, &req.nonce));
    if !ok || api::verify_device_claim(&req.login_pk, &s.username, &req.nonce, &req.device_id, &state.cfg.log_origin, &req.proof).is_err() {
        tx.commit().await?;
        return Err(ApiError::Denied("claim_failed"));
    }
    // Still in the current logged identity (not removed since the start).
    let current = crate::identities::current_for_update(&mut tx, s.account_id).await?;
    let listed = current.device(&req.device_id).is_some();
    let set = sqlx::query("UPDATE devices SET login_pk = $3, last_seen_at = sealstone_today() WHERE account_id = $1 AND device_id = $2 AND login_pk IS NULL")
        .bind(s.account_id)
        .bind(&req.device_id[..])
        .bind(&req.login_pk[..])
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let bound = sqlx::query("UPDATE sessions SET device_id = $2 WHERE id = $1 AND device_id IS NULL")
        .bind(s.id)
        .bind(&req.device_id[..])
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if !listed || set != 1 || bound != 1 {
        // Keep the claim used up, but change nothing else.
        drop(tx);
        sqlx::query("DELETE FROM device_claims WHERE session_id = $1").bind(s.id).execute(&state.db).await?;
        return Err(ApiError::NotFound);
    }
    audit(&mut *tx, Some(s.account_id), "device_claimed", &ip, "").await;
    let info = crate::auth::session_info(&mut tx, s.account_id, s.id).await?;
    tx.commit().await?;
    Ok(Pc(info))
}
