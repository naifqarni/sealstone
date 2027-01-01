//! Sealstone web app: Leptos screens (page) and the key-holding worker.
//!
//! Two binaries are built from this crate. `sealstone-web` is the page: it
//! draws screens and holds no keys. `sealstone-worker` runs the Sealstone
//! core in a dedicated Web Worker: keys, encryption and every check live
//! there, and the page only ever receives display data (see `protocol`).

pub mod app;

/// Set only when the app is built into the browser extension
/// (extension/build.sh): the one server that build talks to. The website
/// build leaves it unset and talks to the origin that served it.
pub const API_ORIGIN: Option<&str> = option_env!("SEALSTONE_API_ORIGIN");

/// Whether this is the browser extension build.
pub fn is_extension() -> bool {
    API_ORIGIN.is_some()
}

/// The server's web address: where the API is, and where links for other
/// devices (approval) should point, since those may not have the extension.
pub fn server_origin(own: impl FnOnce() -> Option<String>) -> String {
    match API_ORIGIN {
        Some(o) => o.to_string(),
        None => own().unwrap_or_default(),
    }
}
pub mod client;
pub mod i18n;
pub mod pages;
pub mod protocol;
pub mod trusted;
pub mod ui;
pub mod worker;
