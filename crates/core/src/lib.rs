//! Sealstone core: everything a device needs to trust nothing but its own keys.
//!
//! The same code runs on the server (for format checks only), in the browser
//! (compiled to WebAssembly) and in tests. The server never holds a key that
//! can read a file, a file name or a folder.

pub mod account;
pub mod api;
pub mod auth;
pub mod client;
pub mod content;
pub mod crypto;
pub mod fixed;
pub mod history;
pub mod identity;
pub mod map;
pub mod merkle;
pub mod note;
pub mod space;

/// The product's display name. Change it here only.
pub const PRODUCT_NAME: &str = "Sealstone";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("could not decrypt: wrong key or the data was changed")]
    Decrypt,
    #[error("signature does not verify")]
    BadSignature,
    #[error("malformed or unsupported key")]
    BadKey,
    #[error("malformed data: {0}")]
    Malformed(&'static str),
    #[error("the transparency log proof does not verify: {0}")]
    Proof(&'static str),
    #[error("the log entry breaks the space's rules: {0}")]
    Policy(String),
    #[error("{0}")]
    Invalid(&'static str),
}
