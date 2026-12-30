//! Sign-up, sign-in, sessions, password change and recovery.
//!
//! Passwords never reach the server: OPAQUE (RFC 9807) gives the server a
//! password file it cannot test guesses against offline. The account's
//! private keys travel only inside bundles the device sealed. Changing the
//! password or recovering needs a signature by the account key, so a stolen
//! session cookie alone cannot take an account over.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use opaque_ke::{CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload, ServerLogin, ServerLoginParameters, ServerRegistration};
use sealstone_core::account::SealedBundle;
use sealstone_core::api::{self, LogLeaf};
use sealstone_core::auth::{self as cauth, ActiveSuite as Suite};
use sealstone_core::crypto;
use sealstone_core::fixed;
use sealstone_core::identity::{self, IdentityRecord};
use sealstone_core::space::{self, SpaceHead};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::body::Pc;
use crate::config::{SignupMode, limits};
use crate::error::{ApiError, ApiResult};
use crate::limits::{ClientIp, check, rate_key};
use crate::session::{self, Device, Session};
use crate::state::AppState;

const CHALLENGE_TTL_SECS: i64 = 600;

fn server_id(state: &AppState) -> &str {
    &state.cfg.log_origin
}

fn user_agent(h: &HeaderMap) -> String {
    h.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

pub fn check_bundle(b: &SealedBundle) -> ApiResult<()> {
    if b.0.is_empty() || b.0.len() > limits::MAX_BUNDLE {
        return Err(ApiError::BadRequest("sealed bundle size"));
    }
    Ok(())
}

/// Checks a device registration the client sent (name rules as in the core).
pub fn check_device(d: &api::DeviceRegistration) -> ApiResult<()> {
    space::check_name(&d.name).map_err(|_| ApiError::BadRequest("device name"))?;
    if d.name.chars().count() > 64 {
        return Err(ApiError::BadRequest("device name"));
    }
    check_bundle(&d.bundle)
}

/// Stores (or, from the account key's signed recovery, replaces) a device.
pub async fn put_device(tx: &mut sqlx::PgConnection, account_id: i64, d: &api::DeviceRegistration) -> ApiResult<()> {
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM devices WHERE account_id = $1 AND device_id <> $2")
        .bind(account_id)
        .bind(&d.device_id[..])
        .fetch_one(&mut *tx)
        .await?;
    if n >= limits::MAX_DEVICES_PER_ACCOUNT {
        return Err(ApiError::Conflict("too_many_devices"));
    }
    sqlx::query(
        "INSERT INTO devices (account_id, device_id, name, bundle_sealed) VALUES ($1,$2,$3,$4)
         ON CONFLICT (account_id, device_id) DO UPDATE SET name = EXCLUDED.name, bundle_sealed = EXCLUDED.bundle_sealed, last_seen_at = now()",
    )
    .bind(account_id)
    .bind(&d.device_id[..])
    .bind(&d.name)
    .bind(&d.bundle.0)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

pub async fn audit(db: impl sqlx::PgExecutor<'_>, account: Option<i64>, kind: &str, ip: &ClientIp, detail: &str) {
    let r = sqlx::query("INSERT INTO audit_events (account_id, kind, ip, detail) VALUES ($1,$2,$3,$4)")
        .bind(account)
        .bind(kind)
        .bind(ip.0.to_string())
        .bind(detail)
        .execute(db)
        .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, kind, "audit write failed");
    }
}

fn hash_invite(code: &str) -> [u8; 32] {
    Sha256::digest(code.trim().to_ascii_lowercase().as_bytes()).into()
}

/// Makes a single-use invite code (shown once; only its hash is stored).
pub async fn create_invite(state: &AppState, days: u32, note: &str) -> anyhow::Result<String> {
    let raw = crypto::random::<16>();
    let code = hex::encode(raw);
    let code = format!("{}-{}-{}-{}", &code[0..8], &code[8..16], &code[16..24], &code[24..32]);
    let expires = OffsetDateTime::now_utc() + time::Duration::days(days.clamp(1, 365) as i64);
    sqlx::query("INSERT INTO invites (code_hash, expires_at, note) VALUES ($1,$2,$3)")
        .bind(&hash_invite(&code)[..])
        .bind(expires)
        .bind(note)
        .execute(&state.db)
        .await?;
    Ok(code)
}

async fn invite_ok(state: &AppState, invite: &Option<String>) -> ApiResult<()> {
    match state.cfg.signup {
        SignupMode::Open => Ok(()),
        SignupMode::Closed => Err(ApiError::Denied("signup_closed")),
        SignupMode::Invite => {
            // Distinct codes so the page can say what is wrong; neither says
            // anything about other accounts.
            let code = invite.as_deref().map(str::trim).filter(|c| !c.is_empty()).ok_or(ApiError::Denied("invite_required"))?;
            if code.len() > 64 {
                return Err(ApiError::Denied("invite_invalid"));
            }
            let ok: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM invites WHERE code_hash = $1 AND used_by IS NULL AND expires_at > now()")
                .bind(&hash_invite(code)[..])
                .fetch_optional(&state.db)
                .await?;
            ok.map(|_| ()).ok_or(ApiError::Denied("invite_invalid"))
        }
    }
}

fn opaque_err<E>(_: E) -> ApiError {
    ApiError::BadRequest("malformed OPAQUE message")
}

// ---------------------------------------------------------------------------
// Sign-up
// ---------------------------------------------------------------------------

pub async fn signup_start(State(state): State<AppState>, ip: ClientIp, Pc(req): Pc<api::SignupStart>) -> ApiResult<Pc<api::OpaqueResponse>> {
    check(&state.limits.auth_per_ip, &rate_key(ip.0))?;
    identity::check_username(&req.username)?;
    invite_ok(&state, &req.invite).await?;
    let taken: Option<(i64,)> = sqlx::query_as("SELECT id FROM accounts WHERE username = $1").bind(&req.username).fetch_optional(&state.db).await?;
    if taken.is_some() {
        return Err(ApiError::Conflict("username_taken"));
    }
    let msg = RegistrationRequest::<Suite>::deserialize(&req.registration_request).map_err(opaque_err)?;
    let r = ServerRegistration::<Suite>::start(&state.keys.opaque, msg, req.username.as_bytes()).map_err(opaque_err)?;
    Ok(Pc(api::OpaqueResponse { message: r.message.serialize().to_vec() }))
}

pub async fn signup_finish(State(state): State<AppState>, ip: ClientIp, headers: HeaderMap, Pc(req): Pc<api::SignupFinish>) -> ApiResult<Response> {
    check(&state.limits.auth_per_ip, &rate_key(ip.0))?;
    identity::check_username(&req.username)?;
    invite_ok(&state, &req.invite).await?;
    req.identity.verify()?;
    if req.identity.identity.username != req.username {
        return Err(ApiError::BadRequest("identity is for another username"));
    }
    if req.identity.identity.version != 0 || !matches!(req.identity.authority, identity::Authority::Genesis) {
        return Err(ApiError::BadRequest("sign-up needs identity version 0"));
    }
    if req.identity.identity.devices.len() != 1 || req.identity.identity.devices[0].device_id != req.device.device_id {
        return Err(ApiError::BadRequest("version 0 lists exactly the signing-up device"));
    }
    check_bundle(&req.password_wrap)?;
    check_bundle(&req.recovery_bundle)?;
    check_device(&req.device)?;
    let upload = RegistrationUpload::<Suite>::deserialize(&req.registration_upload).map_err(opaque_err)?;
    let file = ServerRegistration::<Suite>::finish(upload).serialize().to_vec();
    let sign_pk = req.identity.identity.sign_pk;

    // The personal space's first entry, signed by the new account.
    let genesis = SignedEntry0::check(&req.personal_space, &sign_pk)?;

    let mut tx = state.db.begin().await?;
    if state.cfg.signup == SignupMode::Invite {
        // Consumed below once the account id exists; lock it now so two sign-ups can't share it.
        let code = req.invite.as_deref().unwrap_or_default().trim();
        let locked: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM invites WHERE code_hash = $1 AND used_by IS NULL AND expires_at > now() FOR UPDATE")
            .bind(&hash_invite(code)[..])
            .fetch_optional(&mut *tx)
            .await?;
        if locked.is_none() {
            // Used by someone else a moment ago.
            return Err(ApiError::Denied("invite_invalid"));
        }
    }
    let taken: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM accounts WHERE username = $1 OR sign_pk = $2").bind(&req.username).bind(&sign_pk[..]).fetch_optional(&mut *tx).await?;
    if taken.is_some() {
        return Err(ApiError::Conflict("username_taken"));
    }
    let space_taken: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM spaces WHERE id = $1").bind(&genesis.space[..]).fetch_optional(&mut *tx).await?;
    if space_taken.is_some() {
        return Err(ApiError::Conflict("space_exists"));
    }

    let mut log = state.log.lock(&mut tx).await?;
    let id_index = log.append(&mut tx, &LogLeaf::Identity(req.identity.clone())).await?;

    let account_id: (i64,) = sqlx::query_as(
        "INSERT INTO accounts (username, sign_pk, identity_record, identity_log_index, opaque_file, password_wrap_sealed, recovery_bundle_sealed, storage_quota)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id",
    )
    .bind(&req.username)
    .bind(&sign_pk[..])
    .bind(fixed::encode(&req.identity))
    .bind(id_index as i64)
    .bind(&file)
    .bind(&req.password_wrap.0)
    .bind(&req.recovery_bundle.0)
    .bind(state.cfg.default_quota_bytes())
    .fetch_one(&mut *tx)
    .await?;
    let account_id = account_id.0;
    crate::identities::store_first(&mut tx, account_id, &req.identity, id_index).await?;

    if state.cfg.signup == SignupMode::Invite {
        let code = req.invite.as_deref().unwrap_or_default().trim();
        sqlx::query("UPDATE invites SET used_by = $2, used_at = now() WHERE code_hash = $1")
            .bind(&hash_invite(code)[..])
            .bind(account_id)
            .execute(&mut *tx)
            .await?;
    }

    sqlx::query("INSERT INTO spaces (id, billing_account, personal, head_hash) VALUES ($1,$2,TRUE,$3)")
        .bind(&genesis.space[..])
        .bind(account_id)
        .bind(&[0u8; 32][..])
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO space_members (space_id, account_id, role) VALUES ($1,$2,'owner')")
        .bind(&genesis.space[..])
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    let entry_index = crate::spaces::store_entry(&mut tx, &mut log, &genesis.space, 0, genesis.epoch, &req.personal_space, &genesis.hash, account_id).await?;
    put_device(&mut tx, account_id, &req.device).await?;

    let ua = user_agent(&headers);
    let ns = session::create(&state, &mut tx, account_id, Some(req.device.device_id), &ua, &ip.0.to_string()).await?;
    audit(&mut *tx, Some(account_id), "signup", &ip, "").await;
    let known = session::known_device_cookie(&state, &req.username);
    let info = session_info(&mut tx, account_id, ns.id).await?;
    tx.commit().await?;
    log.committed();
    // The new identity and "My files" must be witnessed before the device
    // can use them. If the witnesses are slow the account still exists and
    // the device must get its cookie: it waits for confirmation itself.
    if crate::spaces::confirmed(&state, entry_index).await.is_err() {
        tracing::warn!("sign-up answered before the witnesses confirmed it");
    }

    let mut resp = with_cookie(&state, &ns.token, info);
    resp.headers_mut().append(header::SET_COOKIE, known);
    Ok(resp)
}

/// The checked first entry of a new space.
pub struct SignedEntry0 {
    pub space: [u8; 32],
    pub hash: [u8; 32],
    pub epoch: u64,
}

impl SignedEntry0 {
    pub fn check(bytes: &[u8], author: &[u8; 32]) -> ApiResult<SignedEntry0> {
        let e = space::SignedEntry::decode(bytes)?;
        let head = SpaceHead { space: e.header.space, next_seq: 0, head: [0; 32] };
        let (e, hash) = space::check_append(&head, bytes, author)?;
        Ok(SignedEntry0 { space: e.header.space, hash, epoch: e.header.epoch })
    }
}

fn unix(t: OffsetDateTime) -> u64 {
    t.unix_timestamp().max(0) as u64
}

fn with_cookie(state: &AppState, token: &[u8; 32], info: api::SessionInfo) -> Response {
    let mut resp = Pc(info).into_response();
    resp.headers_mut().append(header::SET_COOKIE, session::set_cookie(state, token));
    resp
}

// ---------------------------------------------------------------------------
// Sign-in
// ---------------------------------------------------------------------------

async fn opaque_login_start(
    state: &AppState,
    ip: &ClientIp,
    known_device: bool,
    req: &api::LoginStart,
    purpose: &str,
    session: Option<Uuid>,
) -> ApiResult<api::LoginStartResponse> {
    check(&state.limits.auth_per_user, &req.username)?;
    // With OPAQUE a wrong password is detected on the device, which then never
    // finishes; so every start counts as a failure until a finish succeeds.
    state.limits.failures.check(&req.username, ip.0, known_device)?;
    state.limits.failures.failed(&req.username, ip.0);
    let row: Option<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT id, opaque_file FROM accounts WHERE username = $1 AND NOT disabled").bind(&req.username).fetch_optional(&state.db).await?;
    let (account_id, file) = match row {
        Some((id, f)) => {
            (Some(id), Some(ServerRegistration::<Suite>::deserialize(&f).map_err(|e| ApiError::Internal(anyhow::anyhow!("password file: {e:?}")))?))
        }
        // Unknown name: opaque-ke answers with a fake record, indistinguishable from a real one.
        None => (None, None),
    };
    let msg = CredentialRequest::<Suite>::deserialize(&req.credential_request).map_err(opaque_err)?;
    let params = ServerLoginParameters { context: Some(cauth::CONTEXT), identifiers: cauth::identifiers(&req.username, server_id(state)) };
    let r = ServerLogin::start(&mut cauth::rng(), &state.keys.opaque, file, msg, req.username.as_bytes(), params).map_err(opaque_err)?;
    let login_id = crypto::random::<16>();
    let expires = OffsetDateTime::now_utc() + time::Duration::seconds(limits::LOGIN_ATTEMPT_TTL_SECS);
    sqlx::query("INSERT INTO login_attempts (id, username, account_id, state, purpose, session_id, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(&login_id[..])
        .bind(&req.username)
        .bind(account_id)
        .bind(r.state.serialize().to_vec())
        .bind(purpose)
        .bind(session)
        .bind(expires)
        .execute(&state.db)
        .await?;
    Ok(api::LoginStartResponse { login_id, credential_response: r.message.serialize().to_vec() })
}

/// Finishes an OPAQUE login. Returns the account id if the password was right.
/// The attempt is deleted whatever happens (single use).
async fn opaque_login_finish(state: &AppState, ip: &ClientIp, req: &api::LoginFinish, purpose: &str, session: Option<Uuid>) -> ApiResult<i64> {
    type AttemptRow = (String, Option<i64>, Vec<u8>, String, Option<Uuid>);
    let row: Option<AttemptRow> =
        sqlx::query_as("DELETE FROM login_attempts WHERE id = $1 AND expires_at > now() RETURNING username, account_id, state, purpose, session_id")
            .bind(&req.login_id[..])
            .fetch_optional(&state.db)
            .await?;
    let Some((username, account_id, st, p, sess)) = row else { return Err(ApiError::Unauthorized) };
    if p != purpose || sess != session {
        return Err(ApiError::Unauthorized);
    }
    let server_login = ServerLogin::<Suite>::deserialize(&st).map_err(|e| ApiError::Internal(anyhow::anyhow!("login state: {e:?}")))?;
    let fin = CredentialFinalization::<Suite>::deserialize(&req.credential_finalization).map_err(|_| ApiError::Unauthorized)?;
    let params = ServerLoginParameters { context: Some(cauth::CONTEXT), identifiers: cauth::identifiers(&username, server_id(state)) };
    let ok = server_login.finish(fin, params).is_ok();
    let Some(account_id) = account_id.filter(|_| ok) else {
        audit(&state.db, account_id, if purpose == "reauth" { "reauth_failed" } else { "login_failed" }, ip, "").await;
        return Err(ApiError::Unauthorized);
    };
    state.limits.failures.succeeded(&username, ip.0);
    Ok(account_id)
}

pub async fn login_start(
    State(state): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    Pc(req): Pc<api::LoginStart>,
) -> ApiResult<Pc<api::LoginStartResponse>> {
    check(&state.limits.auth_per_ip, &rate_key(ip.0))?;
    // Reject malformed names without touching the per-user bucket table.
    identity::check_username(&req.username).map_err(|_| ApiError::BadRequest("username"))?;
    let known = session::is_known_device(&state, &headers, &req.username);
    Ok(Pc(opaque_login_start(&state, &ip, known, &req, "login", None).await?))
}

pub async fn login_finish(State(state): State<AppState>, ip: ClientIp, headers: HeaderMap, Pc(req): Pc<api::LoginFinish>) -> ApiResult<Response> {
    check(&state.limits.auth_per_ip, &rate_key(ip.0))?;
    let account_id = opaque_login_finish(&state, &ip, &req, "login", None).await?;
    let mut tx = state.db.begin().await?;
    // Bind the session to the device only if it is one of this account's.
    let device = match req.device_id {
        Some(d) => sqlx::query_as::<_, (i32,)>("SELECT 1 FROM devices WHERE account_id = $1 AND device_id = $2")
            .bind(account_id)
            .bind(&d[..])
            .fetch_optional(&mut *tx)
            .await?
            .map(|_| d),
        None => None,
    };
    let ns = session::create(&state, &mut tx, account_id, device, &user_agent(&headers), &ip.0.to_string()).await?;
    audit(&mut *tx, Some(account_id), "login", &ip, if device.is_some() { "" } else { "new device" }).await;
    let info = session_info(&mut tx, account_id, ns.id).await?;
    tx.commit().await?;
    let mut resp = with_cookie(&state, &ns.token, info);
    resp.headers_mut().append(header::SET_COOKIE, session::known_device_cookie(&state, &info_username(&state, account_id).await?));
    Ok(resp)
}

async fn info_username(state: &AppState, account_id: i64) -> ApiResult<String> {
    let (u,): (String,) = sqlx::query_as("SELECT username FROM accounts WHERE id = $1").bind(account_id).fetch_one(&state.db).await?;
    Ok(u)
}

/// POST /reauth/start: the signed-in person types their password again
/// (before a password change), so a stolen cookie alone isn't enough.
pub async fn reauth_start(State(state): State<AppState>, s: Session, ip: ClientIp, Pc(req): Pc<api::LoginStart>) -> ApiResult<Pc<api::LoginStartResponse>> {
    check(&state.limits.auth_per_ip, &rate_key(ip.0))?;
    if req.username != s.username {
        return Err(ApiError::Forbidden);
    }
    // A signed-in session counts as a known device.
    Ok(Pc(opaque_login_start(&state, &ip, true, &req, "reauth", Some(s.id)).await?))
}

/// POST /reauth/finish: on the right password, a single-use challenge for
/// /password/start and /password/finish, bound to this session.
pub async fn reauth_finish(State(state): State<AppState>, s: Session, ip: ClientIp, Pc(req): Pc<api::LoginFinish>) -> ApiResult<Pc<api::Challenge>> {
    check(&state.limits.auth_per_ip, &rate_key(ip.0))?;
    let account_id = opaque_login_finish(&state, &ip, &req, "reauth", Some(s.id)).await?;
    if account_id != s.account_id {
        return Err(ApiError::Forbidden);
    }
    Ok(Pc(api::Challenge { challenge: new_challenge(&state, "password", s.account_id, Some(s.id)).await? }))
}

pub async fn session_info(db: &mut sqlx::PgConnection, account_id: i64, session_id: Uuid) -> ApiResult<api::SessionInfo> {
    type InfoRow = (Vec<u8>, i64, Vec<u8>, Vec<u8>, OffsetDateTime, Option<Vec<u8>>, Option<Vec<u8>>);
    let (rec, idx, wrap, space, expires, device_id, bundle): InfoRow = sqlx::query_as(
        "SELECT a.identity_record, a.identity_log_index, a.password_wrap_sealed, sp.id, s.expires_at, d.device_id, d.bundle_sealed
           FROM accounts a
           JOIN spaces sp ON sp.billing_account = a.id AND sp.personal
           JOIN sessions s ON s.id = $2 AND s.account_id = a.id
           LEFT JOIN devices d ON d.account_id = a.id AND d.device_id = s.device_id
          WHERE a.id = $1",
    )
    .bind(account_id)
    .bind(session_id)
    .fetch_one(&mut *db)
    .await?;
    let identity: IdentityRecord = fixed::decode(&rec).map_err(|_| ApiError::Internal(anyhow::anyhow!("stored identity")))?;
    let device = match (device_id, bundle) {
        (Some(id), Some(b)) => {
            Some(api::DeviceBundle { device_id: id.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("device id")))?, bundle: SealedBundle(b) })
        }
        _ => None,
    };
    Ok(api::SessionInfo {
        identity,
        identity_log_index: idx as u64,
        password_wrap: SealedBundle(wrap),
        device,
        session_id: *session_id.as_bytes(),
        expires_at: unix(expires),
        personal_space: space.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("space id")))?,
    })
}

/// GET /session: the same answer as sign-in, for a page reload.
pub async fn session_info_handler(State(state): State<AppState>, s: Session) -> ApiResult<Pc<api::SessionInfo>> {
    let mut conn = state.db.acquire().await?;
    Ok(Pc(session_info(&mut conn, s.account_id, s.id).await?))
}

pub async fn logout(State(state): State<AppState>, s: Session) -> ApiResult<Response> {
    sqlx::query("DELETE FROM sessions WHERE id = $1").bind(s.id).execute(&state.db).await?;
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut().append(header::SET_COOKIE, session::clear_cookie(&state));
    // Cache only: the device's own keys live in its storage and must survive
    // signing out (removing a device is a separate action).
    r.headers_mut().insert("clear-site-data", axum::http::HeaderValue::from_static("\"cache\""));
    Ok(r)
}

pub async fn list_sessions(State(state): State<AppState>, Device(s): Device) -> ApiResult<Pc<api::SessionList>> {
    let rows: Vec<(Uuid, OffsetDateTime, OffsetDateTime, String)> =
        sqlx::query_as("SELECT id, created_at, last_seen_at, user_agent FROM sessions WHERE account_id = $1 AND expires_at > now() ORDER BY last_seen_at DESC")
            .bind(s.account_id)
            .fetch_all(&state.db)
            .await?;
    Ok(Pc(api::SessionList {
        sessions: rows
            .into_iter()
            .map(|(id, c, l, ua)| api::SessionSummary { id: *id.as_bytes(), created_at: unix(c), last_seen: unix(l), user_agent: ua, current: id == s.id })
            .collect(),
    }))
}

pub async fn revoke_session(State(state): State<AppState>, Device(s): Device, ip: ClientIp, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let mut b = [0u8; 16];
    if id.len() != 32 || hex::decode_to_slice(&id, &mut b).is_err() {
        return Err(ApiError::NotFound);
    }
    let n = sqlx::query("DELETE FROM sessions WHERE id = $1 AND account_id = $2")
        .bind(Uuid::from_bytes(b))
        .bind(s.account_id)
        .execute(&state.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::NotFound);
    }
    audit(&state.db, Some(s.account_id), "session_revoked", &ip, "").await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Password change (signed in, and proving the account key)
// ---------------------------------------------------------------------------

async fn new_challenge(state: &AppState, purpose: &str, account_id: i64, session: Option<Uuid>) -> ApiResult<[u8; 32]> {
    let c = crypto::random::<32>();
    // At most a handful outstanding per account and purpose, so recovery
    // requests by strangers can't evict the owner's password change.
    sqlx::query(
        "DELETE FROM pending_registrations WHERE account_id = $1 AND purpose = $2 AND challenge NOT IN
           (SELECT challenge FROM pending_registrations WHERE account_id = $1 AND purpose = $2 ORDER BY expires_at DESC LIMIT 3)",
    )
    .bind(account_id)
    .bind(purpose)
    .execute(&state.db)
    .await?;
    sqlx::query("INSERT INTO pending_registrations (challenge, purpose, account_id, session_id, expires_at) VALUES ($1,$2,$3,$4,$5)")
        .bind(&c[..])
        .bind(purpose)
        .bind(account_id)
        .bind(session)
        .bind(OffsetDateTime::now_utc() + time::Duration::seconds(CHALLENGE_TTL_SECS))
        .execute(&state.db)
        .await?;
    Ok(c)
}

async fn find_challenge(db: impl sqlx::PgExecutor<'_>, c: &[u8; 32], purpose: &str, account_id: i64, consume: bool) -> ApiResult<Option<Uuid>> {
    let sql = if consume {
        "DELETE FROM pending_registrations WHERE challenge = $1 AND purpose = $2 AND account_id = $3 AND expires_at > now() RETURNING session_id"
    } else {
        "SELECT session_id FROM pending_registrations WHERE challenge = $1 AND purpose = $2 AND account_id = $3 AND expires_at > now()"
    };
    let row: Option<(Option<Uuid>,)> = sqlx::query_as(sql).bind(&c[..]).bind(purpose).bind(account_id).fetch_optional(db).await?;
    row.map(|(s,)| s).ok_or(ApiError::Forbidden)
}

pub async fn password_start(State(state): State<AppState>, s: Session, Pc(req): Pc<api::PasswordStart>) -> ApiResult<Pc<api::OpaqueResponse>> {
    let sess = find_challenge(&state.db, &req.challenge, "password", s.account_id, false).await?;
    if sess != Some(s.id) {
        return Err(ApiError::Forbidden);
    }
    api::verify_account_proof(&s.sign_pk, &s.username, &req.challenge, "password-start", &req.registration_request, &req.signature)
        .map_err(|_| ApiError::Forbidden)?;
    let msg = RegistrationRequest::<Suite>::deserialize(&req.registration_request).map_err(opaque_err)?;
    let r = ServerRegistration::<Suite>::start(&state.keys.opaque, msg, s.username.as_bytes()).map_err(opaque_err)?;
    Ok(Pc(api::OpaqueResponse { message: r.message.serialize().to_vec() }))
}

pub async fn password_finish(State(state): State<AppState>, s: Session, ip: ClientIp, Pc(req): Pc<api::PasswordFinish>) -> ApiResult<StatusCode> {
    check_bundle(&req.password_wrap)?;
    if let Some(r) = &req.recovery_bundle {
        check_bundle(r)?;
    }
    let payload = fixed::encode(&(&req.registration_upload, &req.password_wrap, &req.recovery_bundle));
    api::verify_account_proof(&s.sign_pk, &s.username, &req.challenge, "password-finish", &payload, &req.signature).map_err(|_| ApiError::Forbidden)?;
    let upload = RegistrationUpload::<Suite>::deserialize(&req.registration_upload).map_err(opaque_err)?;
    let file = ServerRegistration::<Suite>::finish(upload).serialize().to_vec();
    let mut tx = state.db.begin().await?;
    let sess = find_challenge(&mut *tx, &req.challenge, "password", s.account_id, true).await?;
    if sess != Some(s.id) {
        return Err(ApiError::Forbidden);
    }
    sqlx::query("UPDATE accounts SET opaque_file = $2, password_wrap_sealed = $3, recovery_bundle_sealed = COALESCE($4, recovery_bundle_sealed) WHERE id = $1")
        .bind(s.account_id)
        .bind(&file)
        .bind(&req.password_wrap.0)
        .bind(req.recovery_bundle.as_ref().map(|b| b.0.clone()))
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE account_id = $1 AND id <> $2").bind(s.account_id).bind(s.id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM pending_registrations WHERE account_id = $1").bind(s.account_id).execute(&mut *tx).await?;
    audit(&mut *tx, Some(s.account_id), "password_changed", &ip, if req.recovery_bundle.is_some() { "with new recovery code" } else { "" }).await;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Recovery (no session: the recovery code opens the account key, which signs)
// ---------------------------------------------------------------------------

async fn account_by_name(state: &AppState, username: &str) -> ApiResult<(i64, [u8; 32], Vec<u8>, Vec<u8>)> {
    type AccountRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>);
    let row: Option<AccountRow> =
        sqlx::query_as("SELECT id, sign_pk, identity_record, recovery_bundle_sealed FROM accounts WHERE username = $1 AND NOT disabled")
            .bind(username)
            .fetch_optional(&state.db)
            .await?;
    let (id, pk, rec, bundle) = row.ok_or(ApiError::NotFound)?;
    Ok((id, pk.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("sign_pk")))?, rec, bundle))
}

pub async fn recovery_start(State(state): State<AppState>, ip: ClientIp, Pc(req): Pc<api::RecoveryStart>) -> ApiResult<Pc<api::RecoveryChallenge>> {
    check(&state.limits.auth_per_ip, &rate_key(ip.0))?;
    identity::check_username(&req.username).map_err(|_| ApiError::NotFound)?;
    check(&state.limits.auth_per_user, &req.username)?;
    let (id, _, rec, bundle) = match account_by_name(&state, &req.username).await {
        Ok(a) => a,
        // Unknown names get a decoy of the same shape, stable per name, so
        // this route can't be used to list accounts.
        Err(ApiError::NotFound) => return Ok(Pc(decoy_recovery(&state, &req.username)?)),
        Err(e) => return Err(e),
    };
    let challenge = new_challenge(&state, "recovery", id, None).await?;
    audit(&state.db, Some(id), "recovery_started", &ip, "").await;
    Ok(Pc(api::RecoveryChallenge {
        challenge,
        identity: fixed::decode(&rec).map_err(|_| ApiError::Internal(anyhow::anyhow!("stored identity")))?,
        recovery_bundle: SealedBundle(bundle),
    }))
}

fn decoy_recovery(state: &AppState, username: &str) -> ApiResult<api::RecoveryChallenge> {
    let u = username.as_bytes();
    let secrets =
        sealstone_core::identity::AccountSecrets::from_seeds(state.keys.prf("sealstone/v1/decoy-sign", &[u]), state.keys.prf("sealstone/v1/decoy-kem", &[u]));
    let created = u64::from_le_bytes(state.keys.prf("sealstone/v1/decoy-time", &[u])[..8].try_into().expect("8 bytes"));
    // Anchored to when this install's keys were made, never to the clock, so
    // the decoy is as unchanging as a real record (SEAL-39).
    let created_at = state.keys.created_at.saturating_sub(created % (365 * 24 * 3600));
    let sign_pk = sealstone_core::crypto::SigningKey::from_seed(state.keys.prf("sealstone/v1/decoy-sign", &[u])).public();
    let kem_pk = sealstone_core::crypto::KemSecret::from_seed(state.keys.prf("sealstone/v1/decoy-kem", &[u])).public().to_vec();
    // A version 0 record, as a real account has until it changes keys.
    let rseed = |label: &str| state.keys.prf(label, &[u]);
    let recovery_sign_pk = sealstone_core::crypto::SigningKey::from_seed(rseed("sealstone/v1/decoy-recovery-sign")).public();
    let recovery_kem_pk = sealstone_core::crypto::KemSecret::from_seed(rseed("sealstone/v1/decoy-recovery-kem")).public().to_vec();
    let device = identity::DeviceKey {
        device_id: rseed("sealstone/v1/decoy-device")[..16].try_into().expect("16 bytes"),
        kem_pk: sealstone_core::crypto::KemSecret::from_seed(rseed("sealstone/v1/decoy-device-kem")).public().to_vec(),
    };
    let id = identity::PublicIdentity {
        username: username.to_string(),
        version: 0,
        prev: [0; 32],
        sign_pk,
        kem_pk,
        recovery_sign_pk,
        recovery_kem_pk: recovery_kem_pk.clone(),
        devices: vec![device],
        created_at,
    };
    let record = identity::sign_version(id, &secrets, |_| identity::Authority::Genesis).map_err(|e| ApiError::Internal(anyhow::anyhow!("decoy: {e}")))?;
    // A real account answers with the same stored bundle every time, so the
    // decoy must be stable too: pseudo-random bytes of a real bundle's length.
    let len = sealstone_core::account::seal_for_recovery(&sealstone_core::account::KeyHistory::new(secrets), &recovery_kem_pk, username)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("decoy: {e}")))?
        .0
        .len();
    let mut bytes = Vec::with_capacity(len);
    let mut block = 0u32;
    while bytes.len() < len {
        bytes.extend_from_slice(&state.keys.prf("sealstone/v1/decoy-bundle", &[u, &block.to_le_bytes()]));
        block += 1;
    }
    bytes.truncate(len);
    Ok(api::RecoveryChallenge { challenge: crypto::random(), identity: record, recovery_bundle: SealedBundle(bytes) })
}

pub async fn recovery_register(State(state): State<AppState>, ip: ClientIp, Pc(req): Pc<api::RecoveryRegisterStart>) -> ApiResult<Pc<api::OpaqueResponse>> {
    check(&state.limits.auth_per_ip, &rate_key(ip.0))?;
    identity::check_username(&req.username).map_err(|_| ApiError::Forbidden)?;
    let (id, pk, _, _) = account_by_name(&state, &req.username).await.map_err(|_| ApiError::Forbidden)?;
    find_challenge(&state.db, &req.challenge, "recovery", id, false).await?;
    api::verify_account_proof(&pk, &req.username, &req.challenge, "recovery-start", &req.registration_request, &req.signature)
        .map_err(|_| ApiError::Forbidden)?;
    let msg = RegistrationRequest::<Suite>::deserialize(&req.registration_request).map_err(opaque_err)?;
    let r = ServerRegistration::<Suite>::start(&state.keys.opaque, msg, req.username.as_bytes()).map_err(opaque_err)?;
    Ok(Pc(api::OpaqueResponse { message: r.message.serialize().to_vec() }))
}

pub async fn recovery_finish(State(state): State<AppState>, ip: ClientIp, headers: HeaderMap, Pc(req): Pc<api::RecoveryRegisterFinish>) -> ApiResult<Response> {
    check(&state.limits.auth_per_ip, &rate_key(ip.0))?;
    identity::check_username(&req.username).map_err(|_| ApiError::Forbidden)?;
    check_bundle(&req.password_wrap)?;
    check_bundle(&req.recovery_bundle)?;
    check_device(&req.device)?;
    for b in &req.bundles {
        check_bundle(&b.bundle)?;
    }
    let (id, _, _, _) = account_by_name(&state, &req.username).await.map_err(|_| ApiError::Forbidden)?;
    // Signed by the new account key: whoever holds the recovery code made
    // this record (its recovery signature is checked against the current
    // version below).
    let payload = fixed::encode(&(&req.registration_upload, &req.record, &req.password_wrap, &req.recovery_bundle, &req.device, &req.bundles));
    api::verify_account_proof(&req.record.identity.sign_pk, &req.username, &req.challenge, "recovery-finish", &payload, &req.signature)
        .map_err(|_| ApiError::Forbidden)?;
    // The record lists this browser and exactly the kept devices, one bundle each.
    let listed = &req.record.identity.devices;
    if !listed.iter().any(|d| d.device_id == req.device.device_id)
        || !same_devices(listed.iter().filter(|d| d.device_id != req.device.device_id).map(|d| d.device_id), &req.bundles)
    {
        return Err(ApiError::BadRequest("the device list and the bundles differ"));
    }
    let upload = RegistrationUpload::<Suite>::deserialize(&req.registration_upload).map_err(opaque_err)?;
    let file = ServerRegistration::<Suite>::finish(upload).serialize().to_vec();
    let mut tx = state.db.begin().await?;
    let prev = crate::identities::current_for_update(&mut tx, id).await?;
    find_challenge(&mut *tx, &req.challenge, "recovery", id, true).await?;
    kept_unchanged(&prev, &req.record, &req.bundles)?;
    keep_only_devices(&mut tx, id, &req.bundles).await?;
    let mut log = state.log.lock(&mut tx).await?;
    let index = crate::identities::log_successor(&mut tx, &mut log, id, &prev, &req.record, crate::identities::Signer::Recovery).await?;
    sqlx::query("UPDATE accounts SET opaque_file = $2, password_wrap_sealed = $3, recovery_bundle_sealed = $4 WHERE id = $1")
        .bind(id)
        .bind(&file)
        .bind(&req.password_wrap.0)
        .bind(&req.recovery_bundle.0)
        .execute(&mut *tx)
        .await?;
    // Everyone else is out: whoever had the old password no longer has a session.
    sqlx::query("DELETE FROM sessions WHERE account_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM pending_registrations WHERE account_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM device_requests WHERE account_id = $1").bind(id).execute(&mut *tx).await?;
    put_device(&mut tx, id, &req.device).await?;
    let ns = session::create(&state, &mut tx, id, Some(req.device.device_id), &user_agent(&headers), &ip.0.to_string()).await?;
    audit(&mut *tx, Some(id), "recovered", &ip, "").await;
    let info = session_info(&mut tx, id, ns.id).await?;
    tx.commit().await?;
    log.committed();
    crate::spaces::confirmed(&state, index).await?;
    Ok(with_cookie(&state, &ns.token, info))
}

/// Do `ids` and the bundles name the same devices, each once?
fn same_devices(ids: impl Iterator<Item = [u8; 16]>, bundles: &[api::DeviceBundle]) -> bool {
    let mut a: Vec<[u8; 16]> = ids.collect();
    let mut b: Vec<[u8; 16]> = bundles.iter().map(|b| b.device_id).collect();
    a.sort_unstable();
    b.sort_unstable();
    let n = b.len();
    b.dedup();
    b.len() == n && a == b
}

/// Every kept device (one with a bundle) is a device of the current version,
/// listed with the same key.
fn kept_unchanged(prev: &IdentityRecord, next: &IdentityRecord, bundles: &[api::DeviceBundle]) -> ApiResult<()> {
    for b in bundles {
        match (prev.device(&b.device_id), next.device(&b.device_id)) {
            (Some(p), Some(n)) if p == n => {}
            _ => return Err(ApiError::BadRequest("only existing devices can be kept, with their keys")),
        }
    }
    Ok(())
}

/// Deletes the account's devices not in `bundles` (their sessions end with
/// them) and gives the others their new bundles. Every bundle must be for a
/// stored device.
async fn keep_only_devices(tx: &mut sqlx::PgConnection, account_id: i64, bundles: &[api::DeviceBundle]) -> ApiResult<()> {
    let keep: Vec<Vec<u8>> = bundles.iter().map(|b| b.device_id.to_vec()).collect();
    sqlx::query("DELETE FROM devices WHERE account_id = $1 AND NOT (device_id = ANY($2))").bind(account_id).bind(&keep).execute(&mut *tx).await?;
    for b in bundles {
        let n = sqlx::query("UPDATE devices SET bundle_sealed = $3 WHERE account_id = $1 AND device_id = $2")
            .bind(account_id)
            .bind(&b.device_id[..])
            .bind(&b.bundle.0)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n != 1 {
            return Err(ApiError::BadRequest("bundle for an unknown device"));
        }
    }
    Ok(())
}

/// POST /identity/rotate, after /reauth: new account keys and device list.
pub async fn rotate(State(state): State<AppState>, Device(s): Device, ip: ClientIp, Pc(req): Pc<api::IdentityRotate>) -> ApiResult<Pc<api::IdentityUpdated>> {
    check_bundle(&req.password_wrap)?;
    check_bundle(&req.recovery_bundle)?;
    for b in &req.bundles {
        check_bundle(&b.bundle)?;
    }
    let payload = fixed::encode(&(&req.record, &req.password_wrap, &req.recovery_bundle, &req.bundles));
    api::verify_account_proof(&req.record.identity.sign_pk, &s.username, &req.challenge, "identity-rotate", &payload, &req.signature)
        .map_err(|_| ApiError::Forbidden)?;
    if !same_devices(req.record.identity.devices.iter().map(|d| d.device_id), &req.bundles) {
        return Err(ApiError::BadRequest("the device list and the bundles differ"));
    }
    // This device stays: removing itself would sign this session out mid-call.
    if !req.bundles.iter().any(|b| Some(b.device_id) == s.device) {
        return Err(ApiError::BadRequest("remove this device from another one"));
    }
    let mut tx = state.db.begin().await?;
    let prev = crate::identities::current_for_update(&mut tx, s.account_id).await?;
    // The re-entered password's challenge, for this session, used once.
    if find_challenge(&mut *tx, &req.challenge, "password", s.account_id, true).await? != Some(s.id) {
        return Err(ApiError::Forbidden);
    }
    kept_unchanged(&prev, &req.record, &req.bundles)?;
    keep_only_devices(&mut tx, s.account_id, &req.bundles).await?;
    let mut log = state.log.lock(&mut tx).await?;
    let index = crate::identities::log_successor(&mut tx, &mut log, s.account_id, &prev, &req.record, crate::identities::Signer::Either).await?;
    sqlx::query("UPDATE accounts SET password_wrap_sealed = $2, recovery_bundle_sealed = $3 WHERE id = $1")
        .bind(s.account_id)
        .bind(&req.password_wrap.0)
        .bind(&req.recovery_bundle.0)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM pending_registrations WHERE account_id = $1").bind(s.account_id).execute(&mut *tx).await?;
    let removed = prev.identity.devices.len().saturating_sub(req.bundles.len());
    audit(&mut *tx, Some(s.account_id), "keys_rotated", &ip, &format!("{removed} devices removed")).await;
    tx.commit().await?;
    log.committed();
    crate::spaces::confirmed(&state, index).await?;
    Ok(Pc(api::IdentityUpdated { log_index: index }))
}

// ---------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------
