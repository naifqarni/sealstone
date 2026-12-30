//! HTTP front end (axum). All protocol decisions are in [`crate::Witness`].

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;

use crate::{MAX_BODY, Reply, Store, Witness};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn respond(r: Reply) -> Response {
    let mut resp = (
        StatusCode::from_u16(r.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        r.body,
    )
        .into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(r.content_type),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// The witness's routes under `prefix` ("" or "/something").
pub fn router<S: Store + 'static>(w: Arc<Witness<S>>, prefix: &str) -> Router {
    let add = {
        let w = w.clone();
        move |body: Bytes| {
            let w = w.clone();
            async move {
                // SQLite commits with fsync: keep it off the async workers.
                match tokio::task::spawn_blocking(move || w.add_checkpoint(&body, now())).await {
                    Ok(r) => respond(r),
                    Err(_) => respond(Reply::text(500, "internal error")),
                }
            }
        }
    };
    let get_cp = {
        let w = w.clone();
        move |Path(hash): Path<String>| {
            let w = w.clone();
            async move {
                match tokio::task::spawn_blocking(move || w.get_checkpoint(&hash)).await {
                    Ok(r) => respond(r),
                    Err(_) => respond(Reply::text(500, "internal error")),
                }
            }
        }
    };
    let info = {
        let vkeys: String = w
            .verifiers()
            .iter()
            .map(|v| format!("vkey {}\n", v.to_vkey()))
            .collect();
        let logs: Vec<String> = w.logs().map(|l| l.origin.clone()).collect();
        move || {
            let body = format!(
                "sealstone-witness {}\n{vkeys}{}",
                env!("CARGO_PKG_VERSION"),
                logs.iter()
                    .map(|o| format!("log {o}\n"))
                    .collect::<String>()
            );
            async move {
                respond(Reply {
                    status: 200,
                    content_type: "text/plain; charset=utf-8",
                    body: body.into_bytes(),
                })
            }
        }
    };
    let routes = Router::new()
        .route("/add-checkpoint", post(add))
        .route("/{origin_hash}/checkpoint", get(get_cp))
        .route("/", get(info));
    let routes: Router = if prefix.is_empty() {
        routes
    } else {
        Router::new().nest(prefix, routes)
    };
    routes.layer(
        ServiceBuilder::new()
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .layer(tower_http::timeout::TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                Duration::from_secs(30),
            ))
            .layer(ConcurrencyLimitLayer::new(64)),
    )
}
