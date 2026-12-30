//! The server's own access list for spaces. Defense in depth: it keeps
//! strangers from reading ciphertext or flooding a space. Devices never
//! trust it; the signed space log is the real rule book.

use crate::error::ApiError;

pub use sealstone_core::space::Role;

pub fn role_str(r: Role) -> &'static str {
    match r {
        Role::Owner => "owner",
        Role::Editor => "editor",
        Role::Viewer => "viewer",
    }
}

pub fn parse_role(s: &str) -> Option<Role> {
    Some(match s {
        "owner" => Role::Owner,
        "editor" => Role::Editor,
        "viewer" => Role::Viewer,
        _ => return None,
    })
}

pub fn can_write(r: Role) -> bool {
    matches!(r, Role::Owner | Role::Editor)
}

/// The caller's role in a space, or NotFound (never Forbidden, so outsiders
/// can't probe which space ids exist).
pub async fn role<'e, E: sqlx::PgExecutor<'e>>(db: E, space: &[u8; 32], account: i64) -> Result<Role, ApiError> {
    let r: Option<(String,)> =
        sqlx::query_as("SELECT role FROM space_members WHERE space_id = $1 AND account_id = $2").bind(&space[..]).bind(account).fetch_optional(db).await?;
    r.and_then(|(s,)| parse_role(&s)).ok_or(ApiError::NotFound)
}

/// Parses a 32-byte id written as 64 lower-case hex digits (one spelling per id).
pub fn parse_id(hex_id: &str) -> Result<[u8; 32], ApiError> {
    parse_hex(hex_id)
}

/// N bytes from exactly 2N lowercase hex digits; anything else is 404.
pub fn parse_hex<const N: usize>(hex_id: &str) -> Result<[u8; N], ApiError> {
    let mut out = [0u8; N];
    if hex_id.len() != 2 * N || !hex_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) || hex::decode_to_slice(hex_id, &mut out).is_err() {
        return Err(ApiError::NotFound);
    }
    Ok(out)
}
