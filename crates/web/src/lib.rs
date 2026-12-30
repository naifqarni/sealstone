//! Sealstone web app: Leptos screens (page) and the key-holding worker.
//!
//! Two binaries are built from this crate. `sealstone-web` is the page: it
//! draws screens and holds no keys. `sealstone-worker` runs the Sealstone
//! core in a dedicated Web Worker: keys, encryption and every check live
//! there, and the page only ever receives display data (see `protocol`).

pub mod app;
pub mod client;
pub mod i18n;
pub mod pages;
pub mod protocol;
pub mod trusted;
pub mod ui;
pub mod worker;
