//! `Transport` over the worker's `fetch`: same origin (or, in the browser
//! extension, the one server it was built for), session cookie,
//! CSRF header on writes, postcard error bodies.

use js_sys::Uint8Array;
use sealstone_core::api::ApiError;
use sealstone_core::client::{ClientError, Result, Transport};
use sealstone_core::fixed;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

pub struct Fetch {
    base: String,
    /// Aborts this transport's requests (a cancelled transfer).
    signal: Option<web_sys::AbortSignal>,
}

impl Fetch {
    pub fn new() -> Self {
        let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        let origin = crate::server_origin(|| Some(scope.location().origin()));
        Self { base: format!("{origin}/api/v1"), signal: None }
    }

    pub fn with_signal(signal: web_sys::AbortSignal) -> Self {
        Self { signal: Some(signal), ..Self::new() }
    }

    /// Sends, and when the server says "slow down" (429) waits as long as it
    /// asks (Retry-After, 1 to 20 s) and tries again, up to 3 times. A
    /// refused request had no effect, so trying again is safe for writes too.
    async fn send(&self, method: &str, path: &str, body: Option<Vec<u8>>) -> Result<Vec<u8>> {
        // The body goes as a Blob: Chromium sends a typed-array body through
        // a slow copy path (about 170 ms per 4 MiB, and parallel requests
        // queue behind each other), while a Blob is handed to the network
        // stack whole (about 12 ms). Made once, it also serves every retry.
        let body = match body {
            Some(b) => Some(to_blob(&b)?),
            None => None,
        };
        let mut tries = 0;
        loop {
            match self.send_inner(method, path, body.as_ref()).await {
                Err((_, Some(secs))) if tries < 3 => {
                    tries += 1;
                    let ms = (secs.clamp(1, 20) * 1000) as u32 + (js_sys::Math::random() * 500.0) as u32;
                    gloo_timers::future::TimeoutFuture::new(ms).await;
                }
                Err((e, _)) => return Err(e),
                Ok(r) => return Ok(r),
            }
        }
    }

    /// One try. On 429 the error carries the wait the server asked for.
    async fn send_inner(&self, method: &str, path: &str, body: Option<&web_sys::Blob>) -> std::result::Result<Vec<u8>, (ClientError, Option<u64>)> {
        // Paths come from the core and never carry another origin.
        if !path.starts_with('/') || path.starts_with("//") {
            return Err((ClientError::Network("bad path".into()), None));
        }
        let init = web_sys::RequestInit::new();
        init.set_method(method);
        // The extension's pages are on their own origin, so the session
        // cookie only goes along when asked for; its host permission covers
        // exactly the one server it was built for.
        init.set_credentials(if crate::is_extension() { web_sys::RequestCredentials::Include } else { web_sys::RequestCredentials::SameOrigin });
        init.set_redirect(web_sys::RequestRedirect::Error);
        init.set_cache(web_sys::RequestCache::NoStore);
        if let Some(sig) = &self.signal {
            if sig.aborted() {
                return Err((ClientError::Network("aborted".into()), None));
            }
            init.set_signal(Some(sig));
        }
        let headers = web_sys::Headers::new().map_err(|_| (ClientError::Network("headers".into()), None))?;
        if crate::is_extension() {
            // The extension keeps its own session cookie beside the
            // website's in the same browser; this says which one to use
            // (browsers send no Origin on its GETs).
            let _ = headers.set("X-Sealstone-Client", "extension");
        }
        if method != "GET" {
            let _ = headers.set("X-Sealstone", "1");
            let _ = headers.set("Content-Type", "application/octet-stream");
        }
        init.set_headers(&headers);
        if let Some(b) = body {
            init.set_body(b);
        }
        let url = format!("{}{}", self.base, path);
        let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        let resp = JsFuture::from(scope.fetch_with_str_and_init(&url, &init)).await.map_err(|_| (ClientError::Network("unreachable".into()), None))?;
        let resp: web_sys::Response = resp.unchecked_into();
        let buf = JsFuture::from(resp.array_buffer().map_err(|_| (ClientError::Network("body".into()), None))?)
            .await
            .map_err(|_| (ClientError::Network("body".into()), None))?;
        let bytes = Uint8Array::new(&buf).to_vec();
        let status = resp.status();
        if (200..300).contains(&status) {
            return Ok(bytes);
        }
        let (code, message) = match fixed::decode::<ApiError>(&bytes) {
            Ok(e) => (e.code, e.message),
            Err(_) => ("http".into(), format!("The server answered {status}.")),
        };
        let wait = (status == 429).then(|| resp.headers().get("Retry-After").ok().flatten().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(2));
        Err((ClientError::Server { status, code, message }, wait))
    }
}

fn to_blob(bytes: &[u8]) -> Result<web_sys::Blob> {
    let parts = js_sys::Array::of1(&Uint8Array::from(bytes));
    web_sys::Blob::new_with_u8_array_sequence(&parts).map_err(|_| ClientError::Network("body".into()))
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
