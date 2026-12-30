//! Postcard request and response bodies (DESIGN section 4).

use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::ApiError;

/// A postcard-encoded body. Decoding is canonical (no trailing bytes).
pub struct Pc<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned + Serialize> FromRequest<S> for Pc<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let ct_ok = req
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes() == b"application/octet-stream");
        if !ct_ok {
            return Err(ApiError::BadRequest("Content-Type must be application/octet-stream"));
        }
        let bytes = Bytes::from_request(req, state).await.map_err(|_| ApiError::TooLarge)?;
        let v = sealstone_core::fixed::decode::<T>(&bytes).map_err(|_| ApiError::BadRequest("malformed body"))?;
        Ok(Pc(v))
    }
}

impl<T: Serialize> IntoResponse for Pc<T> {
    fn into_response(self) -> Response {
        let body = sealstone_core::fixed::encode(&self.0);
        ([(header::CONTENT_TYPE, "application/octet-stream")], body).into_response()
    }
}
