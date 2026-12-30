//! `Transport` over the worker's `fetch`: same origin, session cookie,
//! CSRF header on writes, postcard error bodies.

use js_sys::Uint8Array;
use sealstone_core::api::ApiError;
use sealstone_core::client::{ClientError, Result, Transport};
use sealstone_core::fixed;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

pub struct Fetch {
    base: String,
}

impl Fetch {
    pub fn new() -> Self {
        let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        Self { base: format!("{}/api/v1", scope.location().origin()) }
    }

    async fn send(&self, method: &str, path: &str, body: Option<Vec<u8>>) -> Result<Vec<u8>> {
        // Paths come from the core and never carry another origin.
        if !path.starts_with('/') || path.starts_with("//") {
            return Err(ClientError::Network("bad path".into()));
        }
        let init = web_sys::RequestInit::new();
        init.set_method(method);
        init.set_credentials(web_sys::RequestCredentials::SameOrigin);
        init.set_redirect(web_sys::RequestRedirect::Error);
        init.set_cache(web_sys::RequestCache::NoStore);
        let headers = web_sys::Headers::new().map_err(|_| ClientError::Network("headers".into()))?;
        if method != "GET" {
            let _ = headers.set("X-Sealstone", "1");
            let _ = headers.set("Content-Type", "application/octet-stream");
        }
        init.set_headers(&headers);
        if let Some(b) = body {
            let arr = Uint8Array::from(b.as_slice());
            init.set_body(&arr);
        }
        let url = format!("{}{}", self.base, path);
        let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        let resp = JsFuture::from(scope.fetch_with_str_and_init(&url, &init))
            .await
            .map_err(|_| ClientError::Network("unreachable".into()))?;
        let resp: web_sys::Response = resp.unchecked_into();
        let buf = JsFuture::from(resp.array_buffer().map_err(|_| ClientError::Network("body".into()))?)
            .await
            .map_err(|_| ClientError::Network("body".into()))?;
        let bytes = Uint8Array::new(&buf).to_vec();
        let status = resp.status();
        if (200..300).contains(&status) {
            return Ok(bytes);
        }
        let (code, message) = match fixed::decode::<ApiError>(&bytes) {
            Ok(e) => (e.code, e.message),
            Err(_) => ("http".into(), format!("The server answered {status}.")),
        };
        Err(ClientError::Server { status, code, message })
    }
}

impl Transport for Fetch {
    async fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.send("GET", path, None).await
    }
    async fn post(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        self.send("POST", path, Some(body)).await
    }
    async fn put(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        self.send("PUT", path, Some(body)).await
    }
    async fn delete(&self, path: &str) -> Result<Vec<u8>> {
        self.send("DELETE", path, None).await
    }
}
