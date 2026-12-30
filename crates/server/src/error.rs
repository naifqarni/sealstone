//! API errors. Messages are safe to show and never echo secrets or internals.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("sign in first")]
    Unauthorized,
    #[error("not allowed")]
    Forbidden,
    /// 403 with a specific code.
    #[error("not allowed: {0}")]
    Denied(&'static str),
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error("too large")]
    TooLarge,
    #[error("storage quota exceeded")]
    QuotaExceeded,
    #[error("too many requests")]
    RateLimited { retry_after_secs: u64 },
    #[error("unavailable: {0}")]
    Unavailable(&'static str),
    #[error("internal error")]
    Internal(#[from] anyhow::Error),
}

impl ApiError {
    pub fn status(&self) -> StatusCode {
        match self {
            ApiError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ApiError::Unauthorized => StatusCode::UNAUTHORIZED,
            ApiError::Forbidden | ApiError::Denied(_) => StatusCode::FORBIDDEN,
            ApiError::NotFound => StatusCode::NOT_FOUND,
            ApiError::Conflict(_) => StatusCode::CONFLICT,
            ApiError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            ApiError::QuotaExceeded => StatusCode::INSUFFICIENT_STORAGE,
            ApiError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            ApiError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            ApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        ApiError::Internal(e.into())
    }
}

impl From<sealstone_tlog::Error> for ApiError {
    fn from(e: sealstone_tlog::Error) -> Self {
        match e {
            sealstone_tlog::Error::OutOfRange(m) => ApiError::BadRequest(m),
            other => ApiError::Internal(other.into()),
        }
    }
}

impl From<sealstone_core::Error> for ApiError {
    fn from(e: sealstone_core::Error) -> Self {
        use sealstone_core::Error as E;
        ApiError::BadRequest(match e {
            E::BadSignature => "signature does not verify",
            E::BadKey => "malformed key",
            E::Malformed(m) | E::Proof(m) | E::Invalid(m) => m,
            E::Decrypt => "could not decrypt",
            E::Policy(_) => "breaks the space rules",
        })
    }
}

impl ApiError {
    /// Stable machine code for clients (`sealstone_core::api::ApiError::code`).
    pub fn code(&self) -> &'static str {
        match self {
            ApiError::BadRequest(_) => "bad_request",
            ApiError::Unauthorized => "unauthorized",
            ApiError::Forbidden => "forbidden",
            ApiError::Denied(code) => code,
            ApiError::NotFound => "not_found",
            ApiError::Conflict(code) => code,
            ApiError::TooLarge => "too_large",
            ApiError::QuotaExceeded => "quota_exceeded",
            ApiError::RateLimited { .. } => "rate_limited",
            ApiError::Unavailable(_) => "unavailable",
            ApiError::Internal(_) => "internal",
        }
    }

    fn message(&self) -> String {
        match self {
            ApiError::Conflict("not_head") => "Someone else changed this space first. Refresh and try again.".into(),
            ApiError::Conflict("username_taken") => "That username is taken.".into(),
            ApiError::Conflict(c) => format!("conflict: {c}"),
            other => other.to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status();
        if let ApiError::Internal(e) = &self {
            tracing::error!(error = ?e, "internal error");
        }
        let body = sealstone_core::fixed::encode(&sealstone_core::api::ApiError { code: self.code().to_string(), message: self.message() });
        let mut resp = (status, [(header::CONTENT_TYPE, sealstone_core::api::CONTENT_TYPE)], body).into_response();
        if let ApiError::RateLimited { retry_after_secs } = self
            && let Ok(v) = HeaderValue::from_str(&retry_after_secs.max(1).to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        resp
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
