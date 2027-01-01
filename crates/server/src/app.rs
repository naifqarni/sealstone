//! HTTP routing and cross-cutting protections.

use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::config::limits;
use crate::state::AppState;
use crate::{auth, blobs, devices, events, history, identities, limits as rate, log, session, spaces};

/// Content-Security-Policy for the web app: only our own scripts, WASM
/// allowed, nothing inline, no framing, no plugins.
/// Agreed with the web app thread; the build has no inline scripts or styles.
/// Trusted Types (SEAL-23, SEAL-33): only two policies: "sealstone" (the
/// worker loader, one same-origin URL) and "default" (static markup Leptos
/// templates, no script-capable elements or URLs; refuses all scripts).
pub const WEB_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'; img-src 'self' blob:; style-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types sealstone default";
/// API responses are never documents.
pub const API_CSP: &str = "default-src 'none'; frame-ancestors 'none'; sandbox";

pub fn router(state: AppState) -> Router {
    let small = DefaultBodyLimit::max(limits::MAX_SMALL_BODY);

    let api = Router::new()
        .route("/signup/start", post(auth::signup_start))
        .route("/signup/finish", post(auth::signup_finish))
        .route("/login/start", post(auth::login_start))
        .route("/login/finish", post(auth::login_finish))
        .route("/logout", post(auth::logout))
        .route("/session", get(auth::session_info_handler))
        .route("/session/reload-secret", get(auth::reload_secret))
        .route("/events/ticket", post(events::ticket))
        .route("/sessions", get(auth::list_sessions))
        .route("/sessions/{id}", axum::routing::delete(auth::revoke_session))
        .route("/history", get(history::list))
        .route("/reauth/start", post(auth::reauth_start))
        .route("/reauth/finish", post(auth::reauth_finish))
        .route("/password/start", post(auth::password_start))
        .route("/password/finish", post(auth::password_finish))
        .route("/recovery/start", post(auth::recovery_start))
        .route("/recovery/open", post(auth::recovery_open))
        .route("/recovery/register-start", post(auth::recovery_register))
        .route("/recovery/register-finish", post(auth::recovery_finish))
        .route("/identities/{username}", get(identities::lookup))
        .route("/identities/{username}/history", get(identities::history))
        .route("/identity/rotate", post(auth::rotate))
        .route("/spaces", get(spaces::list))
        .route("/spaces/{space}", get(spaces::info))
        .route("/log/inclusion", post(log::inclusion))
        .route("/log/consistency", get(log::consistency))
        .route("/log/leaf", get(log::leaf))
        .route("/log/update", get(log::update))
        .route("/log/leaves", get(log::leaves))
        .route("/map/proofs", post(log::map_proofs))
        .route("/devices", get(devices::list))
        .route("/devices/request", post(devices::request))
        .route("/devices/claim/start", post(devices::claim_start))
        .route("/devices/claim", post(devices::claim))
        .route("/devices/requests", get(devices::pending))
        .route("/devices/requests/{id}", get(devices::status))
        .route("/devices/requests/{id}/approve", post(devices::approve))
        .route_layer(small)
        // Larger bodies, set per route.
        .route("/spaces/{space}/entries", get(spaces::entries).post(spaces::append).layer(DefaultBodyLimit::max(limits::MAX_ENTRY_BODY)))
        .route("/spaces/{space}/blobs/copy", post(blobs::copy).layer(DefaultBodyLimit::max(limits::MAX_COPY_BODY)))
        .route("/spaces/{space}/blobs/{blob}", put(blobs::put).get(blobs::get).delete(blobs::delete).layer(DefaultBodyLimit::max(limits::MAX_BLOB)))
        .route("/log/checkpoint", get(log::checkpoint))
        .layer(middleware::from_fn_with_state(state.clone(), session::csrf_layer))
        .layer(
            ServiceBuilder::new()
                .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store")))
                .layer(SetResponseHeaderLayer::overriding(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(API_CSP))),
        );

    // Long-lived stream: no request timeout.
    let streams = Router::new().route("/events", get(events::stream));

    let timed = Router::new()
        .nest("/api/v1", api)
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(limits::REQUEST_TIMEOUT_SECS)));

    let mut app = Router::new().merge(timed).nest("/api/v1", streams.layer(middleware::from_fn_with_state(state.clone(), session::csrf_layer)));

    if let Some(dir) = &state.cfg.web_dir {
        let index = dir.join("index.html");
        let serve = tower_http::services::ServeDir::new(dir).precompressed_br().precompressed_gzip().fallback(tower_http::services::ServeFile::new(index));
        app = app.fallback_service(
            ServiceBuilder::new()
                .layer(middleware::from_fn(web_headers))
                .layer(SetResponseHeaderLayer::overriding(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(WEB_CSP)))
                .service(serve),
        );
    } else {
        app = app.fallback(|| async { StatusCode::NOT_FOUND });
    }

    let hsts = if state.cfg.secure_cookies() { "max-age=63072000; includeSubDomains" } else { "max-age=0" };
    app.layer(
        ServiceBuilder::new()
            .layer(CatchPanicLayer::new())
            .layer(TraceLayer::new_for_http())
            // Full: answer 503 at once rather than queue, so a slow flood
            // can't hold requests waiting outside the request timeout.
            .layer(axum::error_handling::HandleErrorLayer::new(|_: tower::BoxError| async { StatusCode::SERVICE_UNAVAILABLE }))
            .layer(tower::load_shed::LoadShedLayer::new())
            .layer(tower::limit::ConcurrencyLimitLayer::new(limits::MAX_CONCURRENT_REQUESTS))
            .layer(middleware::from_fn_with_state(state.clone(), rate::per_ip_layer))
            .layer(SetResponseHeaderLayer::overriding(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static(hsts)))
            .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
            .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")))
            .layer(SetResponseHeaderLayer::overriding(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")))
            .layer(SetResponseHeaderLayer::overriding(HeaderName::from_static("cross-origin-opener-policy"), HeaderValue::from_static("same-origin")))
            .layer(SetResponseHeaderLayer::overriding(HeaderName::from_static("cross-origin-resource-policy"), HeaderValue::from_static("same-origin")))
            .layer(SetResponseHeaderLayer::overriding(HeaderName::from_static("cross-origin-embedder-policy"), HeaderValue::from_static("require-corp")))
            .layer(SetResponseHeaderLayer::overriding(
                HeaderName::from_static("permissions-policy"),
                HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
            )),
    )
    .with_state(state)
}

/// Trunk names build outputs `name-<16+ hex>.ext`; those never change, so
/// cache them for a year. Everything else (index.html, the worker) is
/// revalidated each load so a new release takes effect at once.
fn is_hashed_asset(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or("");
    let stem = file.split('.').next().unwrap_or("");
    // wasm-bindgen's module sits next to its glue as `name-<hash>_bg.wasm`.
    let stem = stem.strip_suffix("_bg").unwrap_or(stem);
    match stem.rsplit_once('-') {
        Some((_, h)) => h.len() >= 16 && h.bytes().all(|b| b.is_ascii_hexdigit()),
        None => false,
    }
}

async fn web_headers(req: axum::extract::Request, next: middleware::Next) -> axum::response::Response {
    let path = req.uri().path().to_string();
    if path == "/api" || path.starts_with("/api/") {
        // Unknown API paths must not fall through to the app's index.html.
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut resp = next.run(req).await;
    let cache = if is_hashed_asset(&path) && resp.status().is_success() { "public, max-age=31536000, immutable" } else { "no-cache" };
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    // ServeDir picks .gz/.br copies by Accept-Encoding; caches must key on it.
    resp.headers_mut().insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    resp
}

async fn readyz(axum::extract::State(state): axum::extract::State<AppState>) -> StatusCode {
    match sqlx::query("SELECT 1").execute(&state.db).await {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn hashed_assets() {
        assert!(super::is_hashed_asset("/sealstone-web-3f2a9c0d1e2b3c4d.wasm"));
        assert!(super::is_hashed_asset("/x/app-0123456789abcdef0123.js"));
        assert!(super::is_hashed_asset("/sealstone-web-b3a8fb0a7e456138_bg.wasm"));
        assert!(!super::is_hashed_asset("/sealstone-worker_bg.wasm"));
        assert!(!super::is_hashed_asset("/index.html"));
        assert!(!super::is_hashed_asset("/worker.js"));
        assert!(!super::is_hashed_asset("/fonts/inter-regular.woff2"));
    }
}
