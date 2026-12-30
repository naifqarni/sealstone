//! HTTP routing and cross-cutting protections.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware;
use axum::routing::{get, post, put};
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::config::limits;
use crate::state::AppState;
use crate::{auth, blobs, events, limits as rate, log, session, spaces};

/// Content-Security-Policy for the web app: only our own scripts, WASM
/// allowed, nothing inline, no framing, no plugins.
pub const WEB_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; font-src 'self'; connect-src 'self'; worker-src 'self' blob:; manifest-src 'self'; frame-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; require-trusted-types-for 'script'";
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
        .route("/sessions", get(auth::list_sessions))
        .route("/sessions/{id}", axum::routing::delete(auth::revoke_session))
        .route("/password/challenge", post(auth::password_challenge))
        .route("/password/start", post(auth::password_start))
        .route("/password/finish", post(auth::password_finish))
        .route("/recovery/start", post(auth::recovery_start))
        .route("/recovery/register-start", post(auth::recovery_register))
        .route("/recovery/register-finish", post(auth::recovery_finish))
        .route("/identities/{username}", get(auth::identity))
        .route("/spaces", get(spaces::list))
        .route("/spaces/{space}", get(spaces::info))
        .route("/log/inclusion", post(log::inclusion))
        .route("/log/consistency", get(log::consistency))
        .route_layer(small)
        // Larger bodies, set per route.
        .route(
            "/spaces/{space}/entries",
            get(spaces::entries).post(spaces::append).layer(DefaultBodyLimit::max(limits::MAX_ENTRY_BODY)),
        )
        .route(
            "/spaces/{space}/blobs/{blob}",
            put(blobs::put).get(blobs::get).delete(blobs::delete).layer(DefaultBodyLimit::max(limits::MAX_BLOB)),
        )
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
        let serve = tower_http::services::ServeDir::new(dir)
            .precompressed_br()
            .precompressed_gzip()
            .not_found_service(tower_http::services::ServeFile::new(index));
        app = app.fallback_service(
            ServiceBuilder::new()
                .layer(SetResponseHeaderLayer::overriding(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(WEB_CSP)))
                .layer(SetResponseHeaderLayer::if_not_present(header::CACHE_CONTROL, HeaderValue::from_static("no-cache")))
                .service(serve),
        );
    }

    let hsts = if state.cfg.secure_cookies() { "max-age=63072000; includeSubDomains" } else { "max-age=0" };
    app.layer(
        ServiceBuilder::new()
            .layer(CatchPanicLayer::new())
            .layer(TraceLayer::new_for_http())
            .layer(tower::limit::ConcurrencyLimitLayer::new(limits::MAX_CONCURRENT_REQUESTS))
            .layer(middleware::from_fn_with_state(Arc::clone(&state.limits), rate::per_ip_layer))
            .layer(SetResponseHeaderLayer::overriding(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static(hsts)))
            .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
            .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")))
            .layer(SetResponseHeaderLayer::overriding(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")))
            .layer(SetResponseHeaderLayer::overriding(
                HeaderName::from_static("cross-origin-opener-policy"),
                HeaderValue::from_static("same-origin"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                HeaderName::from_static("cross-origin-resource-policy"),
                HeaderValue::from_static("same-origin"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                HeaderName::from_static("cross-origin-embedder-policy"),
                HeaderValue::from_static("require-corp"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                HeaderName::from_static("permissions-policy"),
                HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"),
            )),
    )
    .with_state(state)
}

async fn readyz(axum::extract::State(state): axum::extract::State<AppState>) -> StatusCode {
    match sqlx::query("SELECT 1").execute(&state.db).await {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}
