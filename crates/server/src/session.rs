//! Sessions: a random 256-bit token in an HttpOnly, Secure, SameSite=Strict
//! `__Host-` cookie. The database keeps only its SHA-256, so a database leak
//! does not hand out live sessions. Sessions end after an idle period and
//! after a fixed maximum, whichever comes first (OWASP Session Management).

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::response::{IntoResponse, Response};
use sealstone_core::crypto;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub const COOKIE_SECURE: &str = "__Host-sealstone";
/// Name used only with SEALSTONE_INSECURE_DEV (browsers refuse `__Host-` without Secure).
pub const COOKIE_DEV: &str = "sealstone_dev";
/// The browser extension's session cookie. The extension and the website
/// share one browser's cookies for the server, so each keeps its own, or
/// signing in to one would sign the other out.
pub const COOKIE_EXT_SECURE: &str = "__Host-sealstone-ext";
pub const COOKIE_EXT_DEV: &str = "sealstone_ext_dev";
/// Header the extension sends on every request. Browsers send no Origin on
/// an extension's GET, so this is what tells its requests apart; when an
/// Origin is sent, it decides instead. A cross-site page can't add it
/// without a CORS preflight, which is never answered, and the website's
/// own script is told apart by Sec-Fetch-Site (see [`cookie_name`]).
pub const CLIENT_HEADER: &str = "x-sealstone-client";

/// Header every state-changing request must carry. Browsers can't add a
/// custom header cross-origin without a CORS preflight, which we never
/// answer, so this blocks CSRF even if SameSite were bypassed.
pub const CSRF_HEADER: &str = "x-sealstone";

/// Don't write last_seen_at more often than this.
const TOUCH_EVERY_SECS: i64 = 60;

pub fn token_hash(token: &[u8]) -> [u8; 32] {
    Sha256::digest(token).into()
}

/// The session cookie this request's app uses: the website's, or the
/// browser extension's.
pub fn cookie_name(state: &AppState, headers: &HeaderMap) -> &'static str {
    let ext = match headers.get(header::ORIGIN) {
        Some(o) => o.as_bytes() != state.cfg.public_origin.as_bytes() && state.cfg.origin_allowed(o.as_bytes()),
        // Page script on the website can add the header to its own GETs
        // too, but it can't change Sec-Fetch-Site, which browsers set to
        // "same-origin" there and to "none" for the extension.
        None => {
            state.cfg.extension_origins.iter().any(|e| !e.trim().is_empty())
                && headers.get(CLIENT_HEADER).is_some_and(|v| v.as_bytes() == b"extension")
                && headers.get("sec-fetch-site").is_none_or(|v| v.as_bytes() == b"none")
        }
    };
    match (ext, state.cfg.secure_cookies()) {
        (false, true) => COOKIE_SECURE,
        (false, false) => COOKIE_DEV,
        (true, true) => COOKIE_EXT_SECURE,
        (true, false) => COOKIE_EXT_DEV,
    }
}

pub struct NewSession {
    pub id: Uuid,
    pub token: [u8; 32],
}

/// Creates a session row. Caller sets the cookie with [`set_cookie`].
pub async fn create(
    state: &AppState,
    tx: &mut sqlx::PgConnection,
    account_id: i64,
    device: Option<[u8; 16]>,
    user_agent: &str,
) -> Result<NewSession, ApiError> {
    let token = crypto::random::<32>();
    let id = Uuid::new_v4();
    let expires = OffsetDateTime::now_utc() + state.cfg.session_max();
    let ua: String = user_agent.chars().filter(|c| !c.is_control()).take(200).collect();
    sqlx::query("INSERT INTO sessions (id, token_hash, account_id, device_id, expires_at, user_agent) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(id)
        .bind(&token_hash(&token)[..])
        .bind(account_id)
        .bind(device.map(|d| d.to_vec()))
        .bind(expires)
        .bind(ua)
        .execute(&mut *tx)
        .await?;
    // Keep at most N sessions per account: drop the oldest.
    sqlx::query("DELETE FROM sessions WHERE account_id = $1 AND id NOT IN (SELECT id FROM sessions WHERE account_id = $1 ORDER BY created_at DESC LIMIT $2)")
        .bind(account_id)
        .bind(crate::config::limits::MAX_SESSIONS_PER_ACCOUNT)
        .execute(&mut *tx)
        .await?;
    Ok(NewSession { id, token })
}

pub fn set_cookie(state: &AppState, headers: &HeaderMap, token: &[u8; 32]) -> HeaderValue {
    let max_age = state.cfg.session_max().as_secs();
    let secure = if state.cfg.secure_cookies() { "; Secure" } else { "" };
    let v = format!("{}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}", cookie_name(state, headers), hex::encode(token));
    HeaderValue::from_str(&v).expect("cookie is ASCII")
}

pub fn clear_cookie(state: &AppState, headers: &HeaderMap) -> HeaderValue {
    let secure = if state.cfg.secure_cookies() { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}", cookie_name(state, headers))).expect("cookie is ASCII")
}

fn read_cookie(headers: &HeaderMap, name: &str) -> Option<[u8; 32]> {
    for v in headers.get_all(header::COOKIE) {
        let Ok(s) = v.to_str() else { continue };
        for part in s.split(';') {
            let part = part.trim();
            if let Some(val) = part.strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
                let mut out = [0u8; 32];
                if val.len() == 64 && hex::decode_to_slice(val, &mut out).is_ok() {
                    return Some(out);
                }
            }
        }
    }
    None
}

/// A signed-in account. Using this extractor is what makes a route need a session.
#[derive(Clone, Debug)]
pub struct Session {
    pub id: Uuid,
    pub account_id: i64,
    pub username: String,
    pub sign_pk: [u8; 32],
    /// The approved device this session runs on, if any.
    pub device: Option<[u8; 16]>,
}

impl FromRequestParts<AppState> for Session {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        // The rate-limit middleware resolves the session before routing.
        if let Some(s) = parts.extensions.get::<Session>() {
            return Ok(s.clone());
        }
        let s = resolve(state, &parts.headers).await?.ok_or(ApiError::Unauthorized)?;
        parts.extensions.insert(s.clone());
        Ok(s)
    }
}

/// The live session named by the request's cookie, if any.
pub async fn resolve(state: &AppState, headers: &HeaderMap) -> Result<Option<Session>, ApiError> {
    let Some(token) = read_cookie(headers, cookie_name(state, headers)) else { return Ok(None) };
    lookup(state, "s.token_hash = $1", &token_hash(&token)[..]).await
}

/// The live session with this id (an event-stream ticket names it).
pub async fn resolve_id(state: &AppState, id: Uuid) -> Result<Option<Session>, ApiError> {
    lookup(state, "s.id = $1", id).await
}

async fn lookup<'a, K>(state: &AppState, by: &'static str, key: K) -> Result<Option<Session>, ApiError>
where
    K: 'a + Send + sqlx::Encode<'a, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
{
    let idle = state.cfg.session_idle().as_secs() as i64;
    type Row = (Uuid, i64, String, Vec<u8>, Option<Vec<u8>>, i64);
    let sql = format!(
        "SELECT s.id, s.account_id, a.username, a.sign_pk, s.device_id,
                EXTRACT(EPOCH FROM (now() - s.last_seen_at))::BIGINT
           FROM sessions s JOIN accounts a ON a.id = s.account_id
          WHERE {by} AND s.expires_at > now()
            AND s.last_seen_at > now() - make_interval(secs => $2)
            AND NOT a.disabled"
    );
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(sql)).bind(key).bind(idle as f64).fetch_optional(&state.db).await?;
    let Some((id, account_id, username, sign_pk, device, since)) = row else {
        return Ok(None);
    };
    if since >= TOUCH_EVERY_SECS {
        sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE id = $1").bind(id).execute(&state.db).await?;
        if let Some(d) = &device {
            sqlx::query("UPDATE devices SET last_seen_at = sealstone_today() WHERE account_id = $1 AND device_id = $2 AND last_seen_at < sealstone_today()")
                .bind(account_id)
                .bind(d)
                .execute(&state.db)
                .await?;
        }
    }
    let device: Option<[u8; 16]> = device.map(|d: Vec<u8>| d.try_into()).transpose().map_err(|_| ApiError::Internal(anyhow::anyhow!("bad device id")))?;
    let sign_pk: [u8; 32] = sign_pk.try_into().map_err(|_| ApiError::Internal(anyhow::anyhow!("bad sign_pk")))?;
    Ok(Some(Session { id, account_id, username, sign_pk, device }))
}

/// Middleware for every /api request: state-changing methods need the CSRF
/// header and, when the browser says where it came from, our own origin.
pub async fn csrf_layer(axum::extract::State(state): axum::extract::State<AppState>, req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD);
    if !safe {
        let h = req.headers();
        let has_header = h.get(CSRF_HEADER).is_some_and(|v| v.as_bytes() == b"1");
        let origin_ok = match h.get(header::ORIGIN) {
            None => true,
            Some(o) => state.cfg.origin_allowed(o.as_bytes()),
        };
        let site_ok = match h.get("sec-fetch-site") {
            None => true,
            Some(v) => v.as_bytes() == b"same-origin" || v.as_bytes() == b"none",
        };
        if !(has_header && origin_ok && site_ok) {
            // Usually a proxy or SEALSTONE_PUBLIC_ORIGIN mismatch when it
            // happens to everyone: say what was seen (docs/SERVER.md).
            tracing::warn!(
                origin = ?h.get(header::ORIGIN),
                expected = %state.cfg.public_origin,
                sec_fetch_site = ?h.get("sec-fetch-site"),
                csrf_header = has_header,
                "refused a state-changing request as cross-site"
            );
            return crate::error::ApiError::Denied("cross_site").into_response();
        }
    }
    next.run(req).await
}

/// Removes expired sessions and stale challenges; run periodically.
/// Stale login attempts are `history::sweep`'s (they are failed tries).
pub async fn sweep(state: &AppState) -> anyhow::Result<()> {
    let idle = state.cfg.session_idle().as_secs() as f64;
    sqlx::query("DELETE FROM sessions WHERE expires_at <= now() OR last_seen_at <= now() - make_interval(secs => $1)").bind(idle).execute(&state.db).await?;
    sqlx::query("DELETE FROM pending_registrations WHERE expires_at <= now()").execute(&state.db).await?;
    sqlx::query("DELETE FROM device_requests WHERE expires_at <= now()").execute(&state.db).await?;
    sqlx::query("DELETE FROM recovery_challenges WHERE expires_at <= now()").execute(&state.db).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Known-device cookies (OWASP "device cookies" for login throttling)
// ---------------------------------------------------------------------------

const KNOWN_MAX_AGE_SECS: u64 = 180 * 24 * 3600;

fn known_cookie_name(state: &AppState, username: &str) -> String {
    let tag = state.keys.prf("sealstone/v1/known-device-name", &[username.as_bytes()]);
    let prefix = if state.cfg.secure_cookies() { "__Host-sealstone-known-" } else { "sealstone_known_" };
    format!("{prefix}{}", hex::encode(&tag[..6]))
}

/// A cookie proving this browser signed in to `username` before. It holds no
/// session and opens nothing; it only exempts the browser from the
/// account-wide sign-in throttle.
/// What a known-device cookie is bound to besides the name: the stored
/// password file, so a password change or recovery ends every cookie.
pub async fn password_tag(db: impl sqlx::PgExecutor<'_>, username: &str) -> ApiResult<[u8; 32]> {
    let f: Option<(Vec<u8>,)> = sqlx::query_as("SELECT opaque_file FROM accounts WHERE username = $1").bind(username).fetch_optional(db).await?;
    Ok(f.map(|(f,)| crypto::sha256(&f)).unwrap_or([0; 32]))
}

pub fn known_device_cookie(state: &AppState, username: &str, password_tag: &[u8; 32]) -> HeaderValue {
    let nonce = crypto::random::<16>();
    let tag = state.keys.prf("sealstone/v1/known-device", &[username.as_bytes(), &nonce, password_tag]);
    let mut v = nonce.to_vec();
    v.extend_from_slice(&tag);
    let secure = if state.cfg.secure_cookies() { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={KNOWN_MAX_AGE_SECS}{secure}",
        known_cookie_name(state, username),
        hex::encode(v)
    ))
    .expect("cookie is ASCII")
}

pub fn is_known_device(state: &AppState, headers: &HeaderMap, username: &str, password_tag: &[u8; 32]) -> bool {
    let name = known_cookie_name(state, username);
    for v in headers.get_all(header::COOKIE) {
        let Ok(s) = v.to_str() else { continue };
        for part in s.split(';') {
            let Some(val) = part.trim().strip_prefix(name.as_str()).and_then(|r| r.strip_prefix('=')) else { continue };
            let mut b = [0u8; 48];
            if val.len() != 96 || hex::decode_to_slice(val, &mut b).is_err() {
                continue;
            }
            let want = state.keys.prf("sealstone/v1/known-device", &[username.as_bytes(), &b[..16], password_tag]);
            if crypto::ct_eq(&want, &b[16..]) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        let tok = [7u8; 32];
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("a=b; {COOKIE_SECURE}={}; c=d", hex::encode(tok))).unwrap());
        assert_eq!(read_cookie(&h, COOKIE_SECURE), Some(tok));
        // Prefix confusion: a cookie whose name merely starts with ours is ignored.
        let mut h2 = HeaderMap::new();
        h2.insert(header::COOKIE, HeaderValue::from_str(&format!("{COOKIE_SECURE}x={}", hex::encode(tok))).unwrap());
        assert_eq!(read_cookie(&h2, COOKIE_SECURE), None);
        let mut h3 = HeaderMap::new();
        h3.insert(header::COOKIE, HeaderValue::from_static("__Host-sealstone=zz"));
        assert_eq!(read_cookie(&h3, COOKIE_SECURE), None);
    }
}

/// A session on an approved device. Reading or writing spaces needs one: a
/// browser that only knows the password gets nothing but the device
/// approval routes (defense in depth; it couldn't decrypt anyway).
#[derive(Clone)]
pub struct Device(pub Session);

impl FromRequestParts<AppState> for Device {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let s = Session::from_request_parts(parts, state).await?;
        if s.device.is_none() {
            return Err(ApiError::Denied("not_a_device"));
        }
        Ok(Device(s))
    }
}
