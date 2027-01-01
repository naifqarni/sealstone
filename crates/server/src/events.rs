//! Live change notices for connected devices, over a WebSocket.
//!
//! Notices carry no content, only "space X has entries up to seq N" and
//! "a new checkpoint of size N exists". Devices then fetch and verify as
//! usual, so a lying notice can only cause a wasted fetch. Notices travel
//! through Postgres NOTIFY so several server processes can share one database.

use std::collections::HashSet;
use std::time::Duration;

use axum::extract::State;
use sealstone_core::api;
use sqlx::postgres::PgListener;
use tokio::sync::broadcast;

use crate::config::limits;
use crate::error::{ApiError, ApiResult};
use crate::session::{Device, Session};

use crate::state::AppState;

pub const CHANNEL: &str = "sealstone_events";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A space's log grew; `next_seq` is its new length.
    Entry { space: [u8; 32], next_seq: u64 },
    /// A new checkpoint is being served.
    Checkpoint { size: u64 },
    /// An account was added to or removed from a space.
    Membership { space: [u8; 32], account: i64 },
}

impl Event {
    pub fn encode(&self) -> String {
        match self {
            Event::Entry { space, next_seq } => format!("e:{}:{next_seq}", hex::encode(space)),
            Event::Checkpoint { size } => format!("c:{size}"),
            Event::Membership { space, account } => format!("m:{}:{account}", hex::encode(space)),
        }
    }

    pub fn decode(s: &str) -> Option<Event> {
        let mut it = s.split(':');
        let kind = it.next()?;
        let ev = match kind {
            "e" => Event::Entry { space: space(it.next()?)?, next_seq: it.next()?.parse().ok()? },
            "c" => Event::Checkpoint { size: it.next()?.parse().ok()? },
            "m" => Event::Membership { space: space(it.next()?)?, account: it.next()?.parse().ok()? },
            _ => return None,
        };
        if it.next().is_some() {
            return None;
        }
        Some(ev)
    }
}

fn space(h: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(h, &mut out).ok()?;
    Some(out)
}

/// Queues a notice in the caller's transaction; Postgres delivers it on commit.
pub async fn notify(tx: &mut sqlx::PgConnection, ev: &Event) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, $2)").bind(CHANNEL).bind(ev.encode()).execute(&mut *tx).await?;
    Ok(())
}

/// Forwards Postgres notices into the in-process broadcast channel. Reconnects on failure.
pub async fn listen(state: AppState) {
    loop {
        match PgListener::connect_with(&state.db).await {
            Ok(mut l) => {
                if let Err(e) = l.listen(CHANNEL).await {
                    tracing::warn!(error = %e, "LISTEN failed");
                } else {
                    loop {
                        match l.recv().await {
                            Ok(n) => {
                                if let Some(ev) = Event::decode(n.payload()) {
                                    if let Event::Checkpoint { size } = ev {
                                        // Possibly published by another instance.
                                        crate::checkpoints::mark_served(&state, size).await;
                                    }
                                    let _ = state.events.send(ev);
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "event listener lost its connection");
                                break;
                            }
                        }
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "event listener cannot connect"),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn member_spaces(state: &AppState, account: i64) -> Result<HashSet<[u8; 32]>, sqlx::Error> {
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT space_id FROM space_members WHERE account_id = $1").bind(account).fetch_all(&state.db).await?;
    Ok(rows.into_iter().filter_map(|(v,)| v.try_into().ok()).collect())
}

struct StreamGuard {
    state: AppState,
    account: i64,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let mut remove = false;
        if let Some(mut n) = self.state.streams.get_mut(&self.account) {
            *n = n.saturating_sub(1);
            remove = *n == 0;
        }
        if remove {
            self.state.streams.remove_if(&self.account, |_, n| *n == 0);
        }
    }
}

/// How long an event-stream ticket can be used after it was issued.
pub const TICKET_SECS: u64 = 30;
/// WebSocket subprotocol the server answers with; a ticket rides beside it.
pub const WS_PROTOCOL: &str = "sealstone.v1";
const TICKET_PREFIX: &str = "sealstone-ticket.";
const TICKET_LEN: usize = 16 + 8 + 16 + 32;

fn ticket_tag(state: &AppState, session: &[u8; 16], expires: &[u8; 8], nonce: &[u8; 16]) -> [u8; 32] {
    state.keys.prf("sealstone/v1/event-ticket", &[session, expires, nonce])
}

/// POST /api/v1/events/ticket: a short-lived pass for this session's event
/// stream, for the browser extension. Browsers send no SameSite cookie on a
/// WebSocket that an extension page opens, so the extension asks for a ticket
/// over an ordinary request (which carries the cookie and passes the CSRF
/// checks) and hands it over in Sec-WebSocket-Protocol rather than the URL
/// (the bundled Caddy config drops that header from its access log). The
/// ticket is bound to the session, keyed with the server's secret, expires
/// after 30 s and is accepted once per server process (used nonces are kept
/// in memory; Sealstone runs as one process).
pub async fn ticket(State(state): State<AppState>, Device(s): Device) -> impl axum::response::IntoResponse {
    let sid = *s.id.as_bytes();
    let expires = (time::OffsetDateTime::now_utc().unix_timestamp() as u64 + TICKET_SECS).to_be_bytes();
    let nonce = sealstone_core::crypto::random::<16>();
    let tag = ticket_tag(&state, &sid, &expires, &nonce);
    let mut out = Vec::with_capacity(TICKET_LEN);
    out.extend_from_slice(&sid);
    out.extend_from_slice(&expires);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&tag);
    ([(axum::http::header::CONTENT_TYPE, "application/octet-stream"), (axum::http::header::CACHE_CONTROL, "no-store")], out)
}

/// The ticket in a WebSocket handshake's offered subprotocols, if any.
fn offered_ticket(headers: &axum::http::HeaderMap) -> Option<[u8; TICKET_LEN]> {
    let mut found = None;
    for v in headers.get_all(axum::http::header::SEC_WEBSOCKET_PROTOCOL) {
        for p in v.to_str().ok()?.split(',') {
            if let Some(h) = p.trim().strip_prefix(TICKET_PREFIX) {
                let mut b = [0u8; TICKET_LEN];
                // More than one ticket is a malformed handshake.
                if found.is_some() || h.len() != TICKET_LEN * 2 || hex::decode_to_slice(h, &mut b).is_err() {
                    return None;
                }
                found = Some(b);
            }
        }
    }
    found
}

/// Checks a ticket and returns the live session it names.
async fn redeem(state: &AppState, t: &[u8; TICKET_LEN]) -> ApiResult<Session> {
    let sid: [u8; 16] = t[..16].try_into().expect("16");
    let expires: [u8; 8] = t[16..24].try_into().expect("8");
    let nonce: [u8; 16] = t[24..40].try_into().expect("16");
    if !sealstone_core::crypto::ct_eq(&ticket_tag(state, &sid, &expires, &nonce), &t[40..]) {
        return Err(ApiError::Unauthorized);
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
    let exp = u64::from_be_bytes(expires);
    // A few seconds of clock difference between server processes is fine.
    if now >= exp || exp > now + TICKET_SECS + 5 {
        return Err(ApiError::Unauthorized);
    }
    {
        // Once per process: forget used nonces after they expire.
        state.used_tickets.retain(|_, e| *e > now);
        if state.used_tickets.insert(nonce, exp).is_some() {
            return Err(ApiError::Unauthorized);
        }
    }
    let id = uuid::Uuid::from_bytes(sid);
    let s = crate::session::resolve_id(state, id).await?.ok_or(ApiError::Unauthorized)?;
    if s.device.is_none() {
        return Err(ApiError::Denied("not_a_device"));
    }
    Ok(s)
}

/// GET /api/v1/events: a WebSocket of binary postcard `api::Event` frames.
///
/// Browsers send Origin on every WebSocket handshake and SameSite doesn't
/// cover them, so the Origin check here is what stops cross-site WebSocket
/// hijacking. The session comes from the cookie (the website) or from a
/// ticket (the browser extension, see [`ticket`]).
pub async fn stream(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    known: Option<axum::Extension<Session>>,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> ApiResult<axum::response::Response> {
    let origin_ok = headers.get(axum::http::header::ORIGIN).is_some_and(|o| state.cfg.origin_allowed(o.as_bytes()));
    if !origin_ok {
        return Err(ApiError::Forbidden);
    }
    let ticket = offered_ticket(&headers);
    // The rate-limit middleware has usually resolved the cookie already.
    let cookie = match known {
        Some(axum::Extension(s)) => Some(s),
        None => crate::session::resolve(&state, &headers).await?,
    };
    let s = match cookie {
        Some(s) if ticket.is_none() => {
            if s.device.is_none() {
                return Err(ApiError::Denied("not_a_device"));
            }
            s
        }
        _ => match ticket {
            Some(t) => redeem(&state, &t).await?,
            None => return Err(ApiError::Unauthorized),
        },
    };
    let ws = if ticket.is_some() { ws.protocols([WS_PROTOCOL]) } else { ws };
    {
        let mut n = state.streams.entry(s.account_id).or_insert(0);
        if *n >= limits::MAX_EVENT_STREAMS_PER_ACCOUNT {
            return Err(ApiError::RateLimited { retry_after_secs: 30 });
        }
        *n += 1;
    }
    let guard = StreamGuard { state: state.clone(), account: s.account_id };
    let spaces = match member_spaces(&state, s.account_id).await {
        Ok(sp) => sp,
        Err(e) => {
            drop(guard);
            return Err(e.into());
        }
    };
    Ok(ws.max_message_size(1024).max_frame_size(1024).on_upgrade(move |socket| run_socket(state, s, spaces, socket, guard)))
}

fn frame(ev: &api::Event) -> axum::extract::ws::Message {
    axum::extract::ws::Message::Binary(sealstone_core::fixed::encode(ev).into())
}

async fn run_socket(state: AppState, s: Session, mut spaces: HashSet<[u8; 32]>, mut socket: axum::extract::ws::WebSocket, _guard: StreamGuard) {
    use axum::extract::ws::Message;
    let mut rx = state.events.subscribe();
    let mut recheck = tokio::time::interval(Duration::from_secs(60));
    recheck.tick().await;
    let mut ping = tokio::time::interval(Duration::from_secs(25));
    ping.tick().await;
    loop {
        let out: Option<api::Event> = tokio::select! {
            incoming = socket.recv() => match incoming {
                // Devices send nothing but pongs and close frames.
                Some(Ok(Message::Pong(_))) | Some(Ok(Message::Ping(_))) => None,
                _ => break,
            },
            r = rx.recv() => match r {
                Ok(Event::Entry { space, next_seq }) => spaces.contains(&space).then_some(api::Event::SpaceChanged { space, next_seq }),
                Ok(Event::Checkpoint { size }) => Some(api::Event::Checkpoint { size }),
                Ok(Event::Membership { account, .. }) if account == s.account_id => {
                    match member_spaces(&state, s.account_id).await { Ok(sp) => spaces = sp, Err(_) => break }
                    Some(api::Event::SpacesChanged)
                }
                Ok(Event::Membership { .. }) => None,
                // Missed notices: tell the device to re-sync everything.
                Err(broadcast::error::RecvError::Lagged(_)) => Some(api::Event::SpacesChanged),
                Err(broadcast::error::RecvError::Closed) => break,
            },
            _ = ping.tick() => {
                if socket.send(Message::Ping(Default::default())).await.is_err() { break; }
                None
            }
            _ = recheck.tick() => {
                // End the stream once the session ends (sign-out, expiry,
                // revocation) or sits idle: an open socket doesn't count as use.
                let idle = state.cfg.session_idle().as_secs() as f64;
                let alive: Option<(i32,)> = sqlx::query_as(
                    "SELECT 1 FROM sessions WHERE id = $1 AND expires_at > now() AND last_seen_at > now() - make_interval(secs => $2)",
                )
                .bind(s.id).bind(idle).fetch_optional(&state.db).await.ok().flatten();
                if alive.is_none() { break; }
                match member_spaces(&state, s.account_id).await { Ok(sp) => spaces = sp, Err(_) => break }
                None
            }
        };
        if let Some(ev) = out
            && socket.send(frame(&ev)).await.is_err()
        {
            break;
        }
    }
    let _ = socket.send(Message::Close(None)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for ev in [Event::Entry { space: [3; 32], next_seq: 9 }, Event::Checkpoint { size: 12 }, Event::Membership { space: [1; 32], account: 77 }] {
            assert_eq!(Event::decode(&ev.encode()), Some(ev));
        }
        assert_eq!(Event::decode("e:zz:1"), None);
        assert_eq!(Event::decode("c:1:2"), None);
    }
}
