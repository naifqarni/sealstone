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
        /// The entry header's key epoch (the server sees it anyway).
        epoch: u64,
    },
    /// Root of the verifiable map (`core::map`) over leaves `0..covers`.
    /// Every published checkpoint's last leaf is one of these, at index
    /// `covers` = size - 1.
    MapRoot {
        #[serde(with = "fixed")]
        root: Hash,
        covers: u64,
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
    /// The password key wrapped under the OPAQUE export key.
    pub password_wrap: SealedBundle,
    pub recovery_bundle: SealedBundle,
    /// This browser, the account's first device.
    pub device: DeviceRegistration,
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
    /// The device signing in, if it has been approved before. The server
    /// ties the session to it and returns its bundle only with a valid
    /// `device_proof`. Ignored by `/reauth/finish`.
    pub device_id: Option<DeviceId>,
    /// [`device_login_proof`] by the device's login key: proves the browser
    /// holds the device, not just its (public) id (REV-04).
    #[serde(with = "fixed::option")]
    pub device_proof: Option<[u8; 64]>,
}

pub const DEVICE_LOGIN_LABEL: &str = "sealstone/v1/device-login";

/// What a device signs at sign-in: the server's one-time `login_id`, the
/// account, the device and the server.
pub fn device_login_message(username: &str, login_id: &[u8; 16], device_id: &DeviceId, server_id: &str) -> Vec<u8> {
    crate::fixed::encode(&(username, login_id, device_id, server_id))
}

pub fn device_login_proof(key: &crypto::SigningKey, username: &str, login_id: &[u8; 16], device_id: &DeviceId, server_id: &str) -> [u8; 64] {
    key.sign(DEVICE_LOGIN_LABEL, &device_login_message(username, login_id, device_id, server_id))
}

pub fn verify_device_login(
    login_pk: &[u8; 32],
    username: &str,
    login_id: &[u8; 16],
    device_id: &DeviceId,
    server_id: &str,
    sig: &[u8; 64],
) -> Result<(), crate::Error> {
    crypto::verify(login_pk, DEVICE_LOGIN_LABEL, &device_login_message(username, login_id, device_id, server_id), sig)
}

/// `GET /session/reload-secret`: a value that exists only while this
/// session does. The web app seals its reload key under it, so a copied
/// browser profile opens nothing once the session ends (REV-05).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ReloadSecret {
    #[serde(with = "fixed")]
    pub secret: [u8; 32],
}

/// `POST /devices/claim/start`, by a password-only session: for a device
/// approved before devices had login keys. The server seals a nonce to the
/// device's key in the logged identity; only that device can open it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceClaimStart {
    #[serde(with = "fixed")]
    pub device_id: DeviceId,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceClaimChallenge {
    /// `kem_seal(device kem_pk, nonce, claim_context(username, device_id))`.
    #[serde(with = "fixed::vec")]
    pub sealed: Vec<u8>,
}

/// `POST /devices/claim`: the opened nonce and the device's login key,
/// which signs [`device_claim_message`]. Works once per device, only while
/// it has no login key.
/// Answered with the session's [`SessionInfo`], now bound to the device.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceClaim {
    #[serde(with = "fixed")]
    pub device_id: DeviceId,
    #[serde(with = "fixed")]
    pub nonce: [u8; 32],
    #[serde(with = "fixed")]
    pub login_pk: [u8; 32],
    #[serde(with = "fixed")]
    pub proof: [u8; 64],
}

pub const DEVICE_CLAIM_LABEL: &str = "sealstone/v1/device-claim-proof";

/// What a device signs to claim its login key: its own label, so a claim
/// signature never passes as a sign-in proof or the reverse, and it binds
/// the key being registered.
pub fn device_claim_message(username: &str, nonce: &[u8; 32], device_id: &DeviceId, login_pk: &[u8; 32], server_id: &str) -> Vec<u8> {
    crate::fixed::encode(&(username, nonce, device_id, login_pk, server_id))
}

pub fn device_claim_proof(key: &crypto::SigningKey, username: &str, nonce: &[u8; 32], device_id: &DeviceId, server_id: &str) -> [u8; 64] {
    key.sign(DEVICE_CLAIM_LABEL, &device_claim_message(username, nonce, device_id, &key.public(), server_id))
}

pub fn verify_device_claim(
    login_pk: &[u8; 32],
    username: &str,
    nonce: &[u8; 32],
    device_id: &DeviceId,
    server_id: &str,
    sig: &[u8; 64],
) -> Result<(), crate::Error> {
    crypto::verify(login_pk, DEVICE_CLAIM_LABEL, &device_claim_message(username, nonce, device_id, login_pk, server_id), sig)
}

pub fn claim_context(username: &str, device_id: &DeviceId) -> Vec<u8> {
    crypto::sha256_parts("sealstone/v1/device-claim", &[username.as_bytes(), device_id]).to_vec()
}

pub type DeviceId = [u8; 16];

/// Returned by sign-up, sign-in, recovery and `GET /session`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SessionInfo {
    pub identity: IdentityRecord,
    pub identity_log_index: u64,
    /// The password key wrapped under the OPAQUE export key.
    pub password_wrap: SealedBundle,
    /// The session's device and its sealed copy of the account secrets.
    /// None: this browser is not an approved device yet (see `/devices/request`),
    /// or the device was removed.
    pub device: Option<DeviceBundle>,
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
    /// The same password key, wrapped under the new export key.
    pub password_wrap: SealedBundle,
    /// Optional new recovery copy (when the person also makes a new code).
    pub recovery_bundle: Option<SealedBundle>,
    /// `account_proof(username, challenge, "password-finish", encode(&(registration_upload, password_wrap, recovery_bundle)))`.
    #[serde(with = "fixed")]
    pub signature: [u8; 64],
}

// ---------------------------------------------------------------------------
// Recovery: prove you hold the account key, then set a new password.
// ---------------------------------------------------------------------------

/// `POST /recovery/start`, answered with a [`Challenge`] for any username,
/// known or not: nothing about the account is shown before the recovery
/// code is proven (REV-11).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RecoveryStart {
    pub username: String,
}

/// `POST /recovery/open`: proves the recovery code. Answered with a
/// [`RecoveryChallenge`]; a wrong code and an unknown username both get
/// 403 `recovery_code_wrong`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RecoveryOpen {
    pub username: String,
    #[serde(with = "fixed")]
    pub challenge: [u8; 32],
    /// `account_proof(username, challenge, "recovery-open", &[])` by the
    /// recovery code's signing key (`RecoveryCode::signing_key`).
    #[serde(with = "fixed")]
    pub signature: [u8; 64],
}

/// The account's current identity and recovery bundle, after `/recovery/open`.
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
    /// The next identity version, signed with the recovery key
    /// (`Authority::Recovery`): new account keys, new recovery keys, and
    /// the device list (this browser, plus any kept devices).
    pub record: IdentityRecord,
    pub password_wrap: SealedBundle,
    pub recovery_bundle: SealedBundle,
    /// This browser, a new device.
    pub device: DeviceRegistration,
    /// Bundles for the kept devices (every other device in `record`).
    pub bundles: Vec<DeviceBundle>,
    /// `account_proof(username, challenge, "recovery-finish", encode(&(registration_upload, record, password_wrap, recovery_bundle, device, bundles)))`,
    /// by the new account key.
    #[serde(with = "fixed")]
    pub signature: [u8; 64],
}

/// `POST /identity/rotate`, after `/reauth`: new account keys (for example
/// to remove a device). The server checks `record` follows the current
/// version (`identity::check_successor`, via `map::Map`), logs it, replaces
/// every device's bundle, deletes devices no longer listed and signs out
/// their sessions. Answered once a witnessed checkpoint covers the record.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IdentityRotate {
    #[serde(with = "fixed")]
    pub challenge: [u8; 32],
    pub record: IdentityRecord,
    pub password_wrap: SealedBundle,
    pub recovery_bundle: SealedBundle,
    /// One per device in `record`.
    pub bundles: Vec<DeviceBundle>,
    /// `account_proof(username, challenge, "identity-rotate", encode(&(record, password_wrap, recovery_bundle, bundles)))`, by the new account key.
    #[serde(with = "fixed")]
    pub signature: [u8; 64],
}

/// Answer to an identity change: where the new version is in the log.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IdentityUpdated {
    pub log_index: u64,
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
pub fn verify_account_proof(sign_pk: &[u8; 32], username: &str, challenge: &[u8; 32], step: &str, payload: &[u8], sig: &[u8; 64]) -> Result<(), crate::Error> {
    crypto::verify(sign_pk, ACCOUNT_PROOF_LABEL, &account_proof_message(username, challenge, step, payload), sig)
}

// ---------------------------------------------------------------------------
// Devices (review finding SEAL-05). All need a session cookie.
// ---------------------------------------------------------------------------

/// A device's sealed copy of the account secrets.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DeviceBundle {
    #[serde(with = "fixed")]
    pub device_id: DeviceId,
    pub bundle: SealedBundle,
}

/// A new device's name and bundle (sign-up and recovery). Its public key is
/// in the identity record.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DeviceRegistration {
    #[serde(with = "fixed")]
    pub device_id: DeviceId,
    /// Shown in the device list, at most 64 characters (check_name rules).
    pub name: String,
    pub bundle: SealedBundle,
    /// The device's login key (`DeviceState::login_pk`), checked at sign-in.
    #[serde(with = "fixed")]
    pub login_pk: [u8; 32],
}

/// `POST /devices/request`, from a signed-in session with no device: asks
/// the account's other devices for the keys. The server answers with a
/// [`DeviceRequestCreated`]. At most 5 pending per account; 10 minutes.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceRequest {
    #[serde(with = "fixed")]
    pub device_id: DeviceId,
    pub name: String,
    /// The new device's own X-Wing public key.
    #[serde(with = "fixed::vec")]
    pub kem_pk: Vec<u8>,
    /// Its login key, stored when the request is approved.
    #[serde(with = "fixed")]
    pub login_pk: [u8; 32],
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceRequestCreated {
    #[serde(with = "fixed")]
    pub request_id: [u8; 16],
    pub expires_at: u64,
}

/// `GET /devices/requests`: pending requests, for sessions on an approved device.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PendingDevice {
    #[serde(with = "fixed")]
    pub request_id: [u8; 16],
    #[serde(with = "fixed")]
    pub device_id: DeviceId,
    pub name: String,
    #[serde(with = "fixed::vec")]
    pub kem_pk: Vec<u8>,
    #[serde(with = "fixed")]
    pub login_pk: [u8; 32],
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PendingDeviceList {
    pub requests: Vec<PendingDevice>,
}

/// `POST /devices/requests/{request_id}/approve`, from an approved device.
/// Works once. The server checks `record` is the next identity version and
/// adds exactly this request's device (id and key), logs it, stores
/// `bundle` for the device, and binds the requesting session to it.
/// Answered with [`IdentityUpdated`] once a witnessed checkpoint covers it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceApproval {
    pub record: IdentityRecord,
    pub bundle: SealedBundle,
}

/// `GET /devices/requests/{request_id}`, polled by the session that made
/// the request (and only it). Once approved, `GET /session` returns the
/// device's bundle; the request is then gone.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceRequestStatus {
    pub approved: bool,
}

/// A byte string (postcard bytes).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Bytes(#[serde(with = "fixed::vec")] pub Vec<u8>);

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeviceSummary {
    #[serde(with = "fixed")]
    pub device_id: DeviceId,
    pub name: String,
    pub created_at: u64,
    pub last_seen: u64,
    pub current: bool,
}

/// `GET /devices`. Devices are removed only by `POST /identity/rotate`
/// (new account keys, logged).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceList {
    pub devices: Vec<DeviceSummary>,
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

/// `GET /identities/{username}/history?from={v}`: every logged version
/// after `v`, oldest first, up to the current one (at most
/// [`crate::space::MAX_CHAIN`] + 1). `GET /identities/{username}?version={v}`
/// answers one version as an [`IdentityLookup`].
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IdentityHistory {
    pub records: Vec<IdentityLookup>,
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

/// Answer to an append, sent only once a witnessed checkpoint (ending in a
/// MapRoot) covers the entry: devices use only confirmed entries, so an
/// earlier answer would make the writer's next sync fail. `409` with code
/// `not_head` if another entry won.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AppendResult {
    pub seq: u64,
    pub log_index: u64,
}

/// `POST /spaces/{id}/blobs/copy`: copies chunks the caller may read in
/// `from` into this space (which the caller may write), so a file can move
/// between spaces without its encrypted bytes travelling twice. It gives no
/// one anything they couldn't do by downloading and uploading the chunks.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CopyBlobs {
    #[serde(with = "fixed")]
    pub from: [u8; 32],
    pub blobs: Vec<Blob32>,
}

/// Most chunks one copy request may name.
pub const MAX_COPY_BLOBS: usize = 256;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Blob32(#[serde(with = "fixed")] pub [u8; 32]);

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CopyBlobsResult {
    /// Chunks newly stored here (the rest were here already).
    pub copied: u64,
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

/// `POST /map/proofs`: map proofs against the MapRoot at the end of the
/// checkpoint of `size`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MapProofRequest {
    pub size: u64,
    pub keys: Vec<HashBytes>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MapProofResponse {
    /// One per key, in order.
    pub proofs: Vec<crate::map::MapProof>,
}

/// `GET /log/leaves?start={a}&end={b}` (at most 1000): raw leaf bytes, for
/// auditors and monitors.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LeafBatch {
    pub leaves: Vec<LeafBytes>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LeafBytes(#[serde(with = "fixed::vec")] pub Vec<u8>);

/// `GET /log/update?old={m}`: what a device needs to move from the tree of
/// size `m` to the newest witnessed checkpoint, in one round trip. Each part
/// is what `/log/checkpoint`, `/log/consistency`, `/log/leaf` and
/// `/log/inclusion` return; the client checks the checkpoint's signatures
/// first and every proof against it, exactly as with the separate calls.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LogUpdate {
    /// The checkpoint note text.
    pub checkpoint: String,
    /// Consistency proof from `old` to the checkpoint's size (empty when
    /// `old` is 0 or not smaller than the size).
    pub consistency: Vec<HashBytes>,
    /// The checkpoint's last leaf (its MapRoot), unless the tree is empty.
    pub last_leaf: Option<LeafBytes>,
    /// Inclusion proof of `last_leaf` in the checkpoint's tree.
    pub inclusion: Vec<HashBytes>,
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
    Checkpoint {
        size: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_encoding_is_stable() {
        let l = LogLeaf::Entry { space: [1; 32], seq: 2, entry_hash: [3; 32], epoch: 4 };
        let b = l.encode();
        assert_eq!(fixed::decode::<LogLeaf>(&b).unwrap(), l);
        // Variant tag, then 32 bytes with length prefix, seq, 32 bytes, epoch.
        assert_eq!(b.len(), 1 + 1 + 32 + 1 + 1 + 32 + 1);
    }
}

// ---------------------------------------------------------------------------
// Sign-in history (`core::history`)
// ---------------------------------------------------------------------------

/// Most records in one page of `GET /history`.
pub const MAX_HISTORY_PAGE: usize = 200;

/// One stored record: sealed to the account key with id `key_id`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HistoryItem {
    pub id: u64,
    #[serde(with = "fixed")]
    pub key_id: [u8; crate::history::KEY_ID_LEN],
    #[serde(with = "fixed::vec")]
    pub sealed: Vec<u8>,
}

/// `GET /history?before=<id>&limit=<n>`: newest first.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HistoryPage {
    pub items: Vec<HistoryItem>,
    /// Older records exist past this page.
    pub more: bool,
    /// Days the server keeps records.
    pub keep_days: u32,
    /// Credit the server's IP location database asks for (may be empty).
    pub place_source: String,
}
