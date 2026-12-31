pub mod agent;
pub mod auth;
pub mod device;
pub mod drive;
pub mod settings;
pub mod share;
pub mod shared;
pub mod shell;
pub mod trash;

use wasm_bindgen::JsCast;

/// Hands decrypted bytes to the browser as a download.
pub fn save_bytes(bytes: &[u8], name: &str, mime: &str) {
    let Some(url) = blob_url(bytes, mime) else { return };
    let doc = leptos::prelude::document();
    if let Ok(a) = doc.create_element("a") {
        let a: web_sys::HtmlAnchorElement = a.unchecked_into();
        a.set_href(&url);
        a.set_download(name);
        a.set_rel("noopener");
        a.click();
    }
    // Give the download a moment to start before freeing the bytes.
    let u = url.clone();
    leptos::task::spawn_local(async move {
        gloo_timers::future::TimeoutFuture::new(30_000).await;
        let _ = web_sys::Url::revoke_object_url(&u);
    });
}

/// Saves a Blob as a download. The Blob's parts may live on disk, so a large
/// file is never copied into one buffer here.
pub fn save_blob(blob: &web_sys::Blob, name: &str) {
    let Ok(url) = web_sys::Url::create_object_url_with_blob(blob) else { return };
    let doc = leptos::prelude::document();
    if let Ok(a) = doc.create_element("a") {
        let a: web_sys::HtmlAnchorElement = a.unchecked_into();
        a.set_href(&url);
        a.set_download(name);
        a.set_rel("noopener");
        a.click();
    }
    // The browser holds its own reference once the download has started.
    leptos::task::spawn_local(async move {
        gloo_timers::future::TimeoutFuture::new(60_000).await;
        let _ = web_sys::Url::revoke_object_url(&url);
    });
}

pub fn blob_url(bytes: &[u8], mime: &str) -> Option<String> {
    let arr = js_sys::Uint8Array::from(bytes);
    let parts = js_sys::Array::new();
    parts.push(&arr.buffer());
    let opts = web_sys::BlobPropertyBag::new();
    opts.set_type(mime);
    let blob = web_sys::Blob::new_with_buffer_source_sequence_and_options(&parts, &opts).ok()?;
    web_sys::Url::create_object_url_with_blob(&blob).ok()
}

/// Types the preview may show. Everything else is download-only, so a
/// hostile file never runs in the page that holds the session.
pub fn previewable(mime: &str) -> Option<Preview> {
    match mime {
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/avif" => Some(Preview::Image),
        m if m.starts_with("text/") || m == "application/json" => Some(Preview::Text),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Preview {
    Image,
    Text,
}

/// Best-effort type from the name, when the browser gives none.
pub fn guess_mime(name: &str, given: &str) -> String {
    if !given.is_empty() {
        return given.to_string();
    }
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "txt" | "md" | "csv" | "log" => "text/plain",
        "json" => "application/json",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn svg_and_html_are_never_previewed() {
        assert_eq!(previewable("image/svg+xml"), None);
        assert_eq!(previewable("text/html"), Some(Preview::Text)); // shown as plain text, never rendered
        assert_eq!(previewable("application/pdf"), None);
        assert_eq!(previewable("image/png"), Some(Preview::Image));
    }
}
