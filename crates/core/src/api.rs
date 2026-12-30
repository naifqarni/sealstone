//! Types exchanged between the web app and the server (`/api/v1`).
//!
//! Bodies are postcard (`fixed::encode`), content type
//! `application/octet-stream`, except blobs (raw bytes) and checkpoints
//! (C2SP text). OPAQUE messages travel as opaque-ke's own serialization.

use serde::{Deserialize, Serialize};

use crate::account::SealedBundle;
use crate::crypto::{self, Hash};
use crate::fixed;
use crate::identity::IdentityRecord;
use crate::merkle;
use crate::space::{Role, SpaceId};

pub const API_PREFIX: &str = "/api/v1";
/// Required on every state-changing request (CSRF defense).
pub const CSRF_HEADER: &str = "x-sealstone";
pub const CSRF_VALUE: &str = "1";
pub const SESSION_COOKIE: &str = "__Host-sealstone";
pub const CONTENT_TYPE: &str = "application/octet-stream";
pub const CHECKPOINT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

// ---------------------------------------------------------------------------
// Transparency log leaves
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub enum LogLeaf {
    Identity(IdentityRecord),
    Entry {
        #[serde(with = "fixed")]
        space: SpaceId,
        seq: u64,
        #[serde(with = "fixed")]
        entry_hash: Hash,
    },
}

impl LogLeaf {
    pub fn encode(&self) -> Vec<u8> {
        fixed::encode(self)
    }
    /// RFC 9162 leaf hash of the encoded leaf.
    pub fn leaf_hash(&self) -> Hash {
        merkle::leaf_hash(&self.encode())
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Error body for any non-2xx answer.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ApiError {
    /// Stable machine code, e.g. `not_head`, `username_taken`, `rate_limited`.
    pub code: String,
    /// Plain-language message safe to show to a person.
    pub message: String,
}

// ---------------------------------------------------------------------------
// Sign-up and sign-in (OPAQUE)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SignupStart {
    pub username: String,
    /// Invite code, if the server requires one.
    pub invite: Option<String>,
    #[serde(with = "fixed::vec")]
    pub registration_request: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OpaqueResponse {
    #[serde(with = "fixed::vec")]
    pub message: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SignupFinish {
    pub username: String,
    pub invite: Option<String>,
    #[serde(with = "fixed::vec")]
    pub registration_upload: Vec<u8>,
    pub identity: IdentityRecord,
    pub password_bundle: SealedBundle,
    pub recovery_bundle: SealedBundle,
    /// First entry of the personal space ("My files"), as `SignedEntry` bytes.
    #[serde(with = "fixed::vec")]
    pub personal_space: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LoginStart {
    pub username: String,
    #[serde(with = "fixed::vec")]
    pub credential_request: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LoginStartResponse {
    #[serde(with = "fixed")]
    pub login_id: [u8; 16],
    #[serde(with = "fixed::vec")]
    pub credential_response: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LoginFinish {
    #[serde(with = "fixed")]
    pub login_id: [u8; 16],
    #[serde(with = "fixed::vec")]
    pub credential_finalization: Vec<u8>,
}

/// Returned by sign-up, sign-in, recovery and `GET /session`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SessionInfo {
    pub identity: IdentityRecord,
    pub identity_log_index: u64,
    pub password_bundle: SealedBundle,
    /// Per-session secret; with the sealed copy the device keeps, it reopens
    /// the account after a page reload. Never logged.
    #[serde(with = "fixed")]
    pub unlock_secret: [u8; 32],
    #[serde(with = "fixed")]
    pub session_id: [u8; 16],
    pub expires_at: u64,
    /// The account's personal space ("My files").
    #[serde(with = "fixed")]
    pub personal_space: SpaceId,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SessionSummary {
    #[serde(with = "fixed")]
    pub id: [u8; 16],
    pub created_at: u64,
    pub last_seen: u64,
    pub user_agent: String,
    pub current: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SessionList {
    pub sessions: Vec<SessionSummary>,
}

/// `POST /reauth/finish` answer (after `POST /reauth/start` with a
/// [`LoginStart`] for the signed-in user, then a [`LoginFinish`]): a
/// single-use 32-byte challenge, valid 10 minutes, for a password change.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Challenge {
    #[serde(with = "fixed")]
    pub challenge: [u8; 32],
}

/// Password change while signed in, step 1 (`POST /password/start`).
/// A stolen session cookie alone can't change the password: the account
/// key must sign.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PasswordStart {
    #[serde(with = "fixed")]
    pub challenge: [u8; 32],
    #[serde(with = "fixed::vec")]
    pub registration_request: Vec<u8>,
    /// `account_proof(username, challenge, "password-start", registration_request)`.
    #[serde(with = "fixed")]
    pub signature: [u8; 64],
}

/// Step 2 (`POST /password/finish`). Other sessions are signed out.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PasswordFinish {
    #[serde(with = "fixed")]
    pub challenge: [u8; 32],
    #[serde(with = "fixed::vec")]
    pub registration_upload: Vec<u8>,
    pub password_bundle: SealedBundle,
    /// Optional new recovery copy (when the person also makes a new code).
    pub recovery_bundle: Option<SealedBundle>,
    /// `account_proof(username, challenge, "password-finish", encode(&(registration_upload, password_bundle, recovery_bundle)))`.
    #[serde(with = "fixed")]
    pub signature: [u8; 64],
}

// ---------------------------------------------------------------------------
// Recovery: prove you hold the account key, then set a new password.
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RecoveryStart {
    pub username: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RecoveryChallenge {
    /// Single use, expires after 10 minutes.
    #[serde(with = "fixed")]
    pub challenge: [u8; 32],
    pub identity: IdentityRecord,
    pub recovery_bundle: SealedBundle,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RecoveryRegisterStart {
    pub username: String,
    #[serde(with = "fixed")]
    pub challenge: [u8; 32],
    #[serde(with = "fixed::vec")]
    pub registration_request: Vec<u8>,
    /// `account_proof(username, challenge, "recovery-start", registration_request)`.
    #[serde(with = "fixed")]
    pub signature: [u8; 64],
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RecoveryRegisterFinish {
    pub username: String,
    #[serde(with = "fixed")]
    pub challenge: [u8; 32],
    #[serde(with = "fixed::vec")]
    pub registration_upload: Vec<u8>,
    pub password_bundle: SealedBundle,
    pub recovery_bundle: SealedBundle,
    /// `account_proof(username, challenge, "recovery-finish", encode(&(registration_upload, password_bundle, recovery_bundle)))`.
    #[serde(with = "fixed")]
    pub signature: [u8; 64],
}

pub const ACCOUNT_PROOF_LABEL: &str = "sealstone/v1/account-proof";

fn account_proof_message(username: &str, challenge: &[u8; 32], step: &str, payload: &[u8]) -> Vec<u8> {
    crypto::sha256_parts(ACCOUNT_PROOF_LABEL, &[username.as_bytes(), challenge, step.as_bytes(), payload]).to_vec()
}

/// Client: signs a password-change or recovery step with the account key.
pub fn account_proof(key: &crypto::SigningKey, username: &str, challenge: &[u8; 32], step: &str, payload: &[u8]) -> [u8; 64] {
    key.sign(ACCOUNT_PROOF_LABEL, &account_proof_message(username, challenge, step, payload))
}

/// Server: checks such a signature against the account's identity key.
pub fn verify_account_proof(
    sign_pk: &[u8; 32],
    username: &str,
    challenge: &[u8; 32],
    step: &str,
    payload: &[u8],
    sig: &[u8; 64],
) -> Result<(), crate::Error> {
    crypto::verify(sign_pk, ACCOUNT_PROOF_LABEL, &account_proof_message(username, challenge, step, payload), sig)
}

// ---------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------

/// `GET /identities/{username}`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IdentityLookup {
    pub record: IdentityRecord,
    pub log_index: u64,
}

// ---------------------------------------------------------------------------
// Spaces
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SpaceSummary {
    #[serde(with = "fixed")]
    pub id: SpaceId,
    /// The server's ACL role: advisory only, devices check the log.
    pub role: Role,
    pub next_seq: u64,
}

/// `GET /spaces`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SpaceList {
    pub spaces: Vec<SpaceSummary>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct StoredEntry {
    /// `SignedEntry` bytes exactly as appended.
    #[serde(with = "fixed::vec")]
    pub bytes: Vec<u8>,
    pub log_index: u64,
}

/// `GET /spaces/{id}/entries?from={seq}&limit={n}` (limit at most 1000).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EntryBatch {
    pub entries: Vec<StoredEntry>,
    /// The space's next seq on the server, so a device knows if more exist.
    pub next_seq: u64,
}

/// Changes the server's ACL alongside a membership entry. The server can't
/// read the entry, so it applies this if the author is an owner in its ACL.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum AclChange {
    Add { username: String, role: Role },
    SetRole { username: String, role: Role },
    Remove { username: String },
}

/// `POST /spaces/{id}/entries`. A seq-0 entry creates the space, with the
/// author as its only owner.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AppendEntry {
    #[serde(with = "fixed::vec")]
    pub entry: Vec<u8>,
    pub acl: Option<AclChange>,
}

/// Answer to an append. `409` with code `not_head` if another entry won.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AppendResult {
    pub seq: u64,
    pub log_index: u64,
}

// ---------------------------------------------------------------------------
// Transparency log reads
// ---------------------------------------------------------------------------

/// `POST /log/inclusion` (batch). Proofs are against the tree of `size`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct InclusionRequest {
    pub size: u64,
    pub indices: Vec<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct InclusionResponse {
    /// One proof per requested index, in order.
    pub proofs: Vec<Vec<HashBytes>>,
}

/// `GET /log/consistency?old={m}&new={n}`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ConsistencyResponse {
    pub proof: Vec<HashBytes>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct HashBytes(#[serde(with = "fixed")] pub Hash);

/// Pushed on the live-update socket (`GET /events`, WebSocket, binary
/// postcard frames). A hint only: devices always fetch and check.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Event {
    SpaceChanged {
        #[serde(with = "fixed")]
        space: SpaceId,
        next_seq: u64,
    },
    SpacesChanged,
    Checkpoint { size: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_encoding_is_stable() {
        let l = LogLeaf::Entry { space: [1; 32], seq: 2, entry_hash: [3; 32] };
        let b = l.encode();
        assert_eq!(fixed::decode::<LogLeaf>(&b).unwrap(), l);
        // Variant tag, then 32 bytes with length prefix, seq, 32 bytes.
        assert_eq!(b.len(), 1 + 1 + 32 + 1 + 1 + 32);
    }
}
