//! Everything a device does, in one place, behind a [`Transport`] the app
//! provides (fetch in the browser, reqwest or an in-process router in tests).
//!
//! Rule of this module: nothing the server says is believed until it is
//! checked. Identities and entries must be in the witnessed transparency
//! log; entries must chain and pass the space rules; files must decrypt and
//! match their signed hashes.

use std::collections::{BTreeMap, BTreeSet};

use opaque_ke::{ClientLogin, ClientLoginFinishParameters, ClientRegistration, ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse};

use crate::Error;
use crate::account::{self, DeviceState, KeyHistory, RecoveryCode, SealedBundle};
use crate::api::{self, AclChange, LogLeaf};
use crate::auth::{self, ActiveSuite as Suite};
use crate::content::{CHUNK_SIZE, Decryptor, Encryptor};
use crate::crypto::{self, Hash, SecretKey};
use crate::fixed;
use crate::identity::{Account, Authority, IdentityRecord, PublicIdentity};
use crate::map::MapValue;
use crate::merkle;
use crate::note::{TrustPolicy, VerifiedCheckpoint};
use crate::space::{self, ContentOp, FileVersion, NodeId, NodeKind, Op, Parent, Role, SignedEntry, SpaceId, SpaceView};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// Could not reach the server.
    Network(String),
    /// The server answered with an error.
    Server { status: u16, code: String, message: String },
    /// Something did not check out. Treat as an attack or a bug, never retry blindly.
    Check(Error),
    /// Someone's published keys changed since this device last saw them.
    KeyChanged { username: String },
    /// Wrong password (or unknown user: OPAQUE does not say which).
    WrongPassword,
    /// Not allowed (checked locally before sending). `code` is stable for
    /// translations; `message` is the English text.
    NotAllowed { code: &'static str, message: &'static str },
    /// The item does not exist (or is not visible).
    NotFound,
    /// This account's keys or device list changed elsewhere (another
    /// device rotated them, or the recovery code was used). Sign in again;
    /// if nobody you trust did this, recover the account now.
    AccountChanged { by_recovery: bool },
}

impl From<Error> for ClientError {
    fn from(e: Error) -> Self {
        ClientError::Check(e)
    }
}

impl core::fmt::Display for ClientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ClientError::Network(m) => write!(f, "Can't reach the server: {m}"),
            ClientError::Server { message, .. } => f.write_str(message),
            ClientError::Check(e) => write!(f, "A security check failed: {e}"),
            ClientError::KeyChanged { username } => write!(f, "{username}'s security keys changed. Check their safety number before you share."),
            ClientError::WrongPassword => f.write_str("That username and password don't match."),
            ClientError::NotAllowed { message, .. } => f.write_str(message),
            ClientError::NotFound => f.write_str("Not found."),
            ClientError::AccountChanged { by_recovery: true } => {
                f.write_str("Your account was recovered with its recovery code. If that wasn't you, use your recovery code now.")
            }
            ClientError::AccountChanged { by_recovery: false } => f.write_str("Your account's keys changed on another device. Sign in again."),
        }
    }
}

pub type Result<T> = core::result::Result<T, ClientError>;

/// How the device talks to its server. Paths are relative to `/api/v1`.
/// Implementations must send the CSRF header on POST, PUT and DELETE, send
/// credentials (the session cookie), and map non-2xx answers to
/// [`ClientError::Server`] using the [`api::ApiError`] body.
#[allow(async_fn_in_trait)]
pub trait Transport {
    async fn get(&self, path: &str) -> Result<Vec<u8>>;
    async fn post(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>>;
    async fn put(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>>;
    async fn delete(&self, path: &str) -> Result<Vec<u8>>;
}

async fn call<T: Transport, Req: serde::Serialize, Resp: serde::de::DeserializeOwned + serde::Serialize>(t: &T, path: &str, req: &Req) -> Result<Resp> {
    let b = t.post(path, fixed::encode(req)).await?;
    Ok(fixed::decode(&b)?)
}

async fn fetch<T: Transport, Resp: serde::de::DeserializeOwned + serde::Serialize>(t: &T, path: &str) -> Result<Resp> {
    let b = t.get(path).await?;
    Ok(fixed::decode(&b)?)
}

fn hex(b: &[u8]) -> String {
    hex::encode(b)
}

/// A page of [`Session::signin_history`].
#[derive(Debug)]
pub struct SigninHistory {
    /// (record id, the record or why it doesn't open), newest first.
    pub records: Vec<(u64, core::result::Result<crate::history::Event, Error>)>,
    pub more: bool,
    pub keep_days: u32,
    pub place_source: String,
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Built into the app at build time. Never taken from the server.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub trust: TrustPolicy,
    /// Seconds since the Unix epoch (the browser's clock).
    pub now: fn() -> u64,
}

impl ClientConfig {
    /// OPAQUE's server identity is the log origin.
    pub fn server_id(&self) -> &str {
        &self.trust.origin
    }
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// A signed-in, unlocked account on this device.
pub struct Session {
    pub config: ClientConfig,
    pub account: Account,
    /// The personal space the server names. Not checked: ask
    /// [`Session::is_personal`] before treating any space as "My files".
    pub personal_space: SpaceId,
    pub session_id: [u8; 16],
    pub expires_at: u64,
    identity_log_index: u64,
    /// The account's secrets, current and older (for spaces not yet moved
    /// to the newest keys).
    keys: KeyHistory,
    /// The password half of the device key; kept so the app can reopen the
    /// account after a reload (see [`Session::reload_key`]).
    password_key: SecretKey,
    device: DeviceState,
    checkpoint: Option<VerifiedCheckpoint>,
    /// Root of the verifiable map at the current checkpoint (proven by the
    /// checkpoint's last leaf).
    map_root: Hash,
    /// When `checkpoint` was fetched (device clock), for reuse.
    checked_at: u64,
    /// The map root at which our own identity was last confirmed.
    own_checked_root: Option<Hash>,
    /// From an earlier sign-in on this device ([`Session::import_trust`]):
    /// the log must extend it.
    pinned_log: Option<(u64, Hash)>,
    pinned_heads: BTreeMap<SpaceId, (u64, Hash)>,
    lost_spaces: Vec<LostSpace>,
    lost_reported: BTreeSet<SpaceId>,
    spaces: BTreeMap<SpaceId, SpaceSync>,
    /// People whose keys this device has seen, by username (pinned).
    contacts: BTreeMap<String, IdentityRecord>,
    /// Contacts whose keys changed (a newer logged version) since this
    /// device last saw them; the screens tell the person.
    key_changes: Vec<KeyChange>,
    /// Devices added elsewhere during this session.
    new_devices: Vec<api::DeviceId>,
    /// Recovered members waiting for an owner here.
    held: Vec<HeldReplacement>,
    /// (space, removed member) pairs already checked by `find_suspended`.
    suspend_checked: std::collections::BTreeSet<(SpaceId, [u8; 32])>,
    /// Leaf hashes already proven to be in the log, by index.
    proven: BTreeMap<u64, Hash>,
    /// Reuse a checkpoint this many seconds old instead of fetching again.
    checkpoint_reuse_secs: u64,
    /// Map values proven against `map_cache_root` (None: proven absent).
    map_cache: BTreeMap<Hash, Option<MapValue>>,
    map_cache_root: Option<Hash>,
    /// Spaces whose checks failed at the last `sync_all`, with the reason.
    space_errors: BTreeMap<SpaceId, ClientError>,
    /// (version, when this device first saw it) for its own current
    /// version while not yet logged. Kept across reloads by the app
    /// ([`Session::own_pending`]).
    own_pending_since: Option<(u64, u64)>,
}

/// A version of our own account must be in the witnessed log within this
/// many seconds of this device first seeing it unlogged (REV-03): several
/// witness rounds.
pub const OWN_LOGGING_DEADLINE_SECS: u64 = 300;

/// At most this many passes refusing entries in one batch of a space.
const MAX_REFUSALS_PER_BATCH: usize = 16;

/// Writes need a checkpoint witnessed this recently (seconds). Witnesses
/// cosign about every minute (tlog publish), so this leaves room for one
/// late round and a little clock difference, and bounds how long a server
/// can hide a removal or key change from a writer (SEAL-50).
pub const WRITE_MAX_AGE_SECS: u64 = 90;

/// The server's limit on keys per `/map/proofs` call (MAX_MAP_KEYS_PER_REQUEST).
const MAP_KEYS_PER_REQUEST: usize = 256;
/// Values kept for one map root before the cache starts over.
const MAP_CACHE_MAX: usize = 20_000;

/// A member's account was recovered with its recovery code. Their old keys
/// were taken out of the space (whoever used the code holds them too); an
/// owner lets the new keys in with [`Session::let_back_in`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldReplacement {
    pub space: SpaceId,
    pub username: String,
    pub old_sign_pk: [u8; 32],
    pub new_safety_number: String,
    /// Their role before; they get it back with [`Session::let_back_in`].
    pub role: Role,
}

/// Someone's account keys changed (a later version is in the log).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyChange {
    pub username: String,
    pub old_safety_number: String,
    pub new_safety_number: String,
    /// Recovery was used (rather than one of their devices).
    pub by_recovery: bool,
}

/// A space this device could open that the server stopped listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LostSpace {
    pub id: SpaceId,
    /// Known if it was opened in this session.
    pub name: Option<String>,
}

struct SpaceSync {
    view: SpaceView,
    /// Log index of each entry, by seq.
    log_indices: Vec<u64>,
    /// Identities of members already checked against the log.
    checked_members: BTreeMap<[u8; 32], bool>,
    /// Members whose keys changed since they were added: (old sign key, username).
    stale: Vec<([u8; 32], String)>,
    /// The map root `checked_members` was last brought up to date at.
    checked_root: Option<Hash>,
    /// Checkpoint (size, root), map root and device time of the last
    /// complete `sync_space`. Every check it ran is a function of those and
    /// of entries the map pinned, so within the reuse window a sync at the
    /// same checkpoint and map root would fetch and prove exactly the same
    /// things again (see [`Session::sync_space`]).
    synced: Option<(u64, Hash, Hash, u64)>,
}

/// What [`Session::space_status`] reports for the screens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustStatus {
    /// Entries proven to be in the witnessed log.
    pub confirmed: u64,
    /// Entries newer than the latest witnessed checkpoint.
    pub pending: u64,
    /// When witnesses last confirmed the log (seconds since epoch).
    pub witnessed_at: u64,
    pub witnesses: Vec<String>,
}

/// What signing up or recovering returns. Show the recovery code once (and
/// have the person type a group back, [`RecoveryCode::confirm_group`]);
/// keep `device` on this device.
pub struct Signup {
    pub session: Session,
    pub recovery_code: RecoveryCode,
    pub device: DeviceState,
}

/// The result of signing in.
pub enum Login {
    /// This device is approved: the account is open.
    Ready(Session),
    /// Signed in, but this browser holds no keys yet. Ask another device to
    /// approve it ([`Pending::request_device`]), or use the recovery code.
    NeedsApproval(Pending),
}

/// Signed in with the password, waiting for another device's approval.
pub struct Pending {
    config: ClientConfig,
    password_key: SecretKey,
    username: String,
    request: Option<PendingRequest>,
}

struct PendingRequest {
    id: [u8; 16],
    device: DeviceState,
    code: String,
    expires_at: u64,
}

/// Saved between sign-ins on one device, so a server can't roll the log
/// back, swap a key or rewind a space between visits (review finding
/// SEAL-18). Keep it with the [`DeviceState`].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct TrustState {
    pub log: Option<(u64, api::HashBytes)>,
    pub contacts: Vec<IdentityRecord>,
    pub heads: Vec<(api::HashBytes, u64, api::HashBytes)>,
}

impl TrustState {
    pub fn encode(&self) -> Vec<u8> {
        fixed::encode(self)
    }
    pub fn decode(b: &[u8]) -> core::result::Result<Self, Error> {
        fixed::decode(b)
    }
}

fn device_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.chars().count() > 64 {
        return Err(Error::Invalid("a device name has at most 64 characters").into());
    }
    space::check_name(name)?;
    Ok(name.into())
}

/// The next version of `prev` with `f` applied.
fn next_identity(prev: &IdentityRecord, now: u64, f: impl FnOnce(&mut PublicIdentity)) -> PublicIdentity {
    let mut id = prev.identity.clone();
    id.version += 1;
    id.prev = prev.hash();
    id.created_at = now;
    f(&mut id);
    id
}

fn bundles_for(keys: &KeyHistory, record: &IdentityRecord, except: Option<&api::DeviceId>) -> Result<Vec<api::DeviceBundle>> {
    let mut out = Vec::new();
    for d in &record.identity.devices {
        if Some(&d.device_id) != except {
            out.push(api::DeviceBundle { device_id: d.device_id, bundle: account::seal_for_device(keys, d, &record.identity.username)? });
        }
    }
    Ok(out)
}

impl Session {
    // ----- sign-up, sign-in, resume -------------------------------------

    pub async fn signup<T: Transport>(
        t: &T,
        config: ClientConfig,
        username: &str,
        password: &str,
        invite: Option<String>,
        device_name_: &str,
        now: u64,
    ) -> Result<Signup> {
        check_password(password, username)?;
        let name = device_name(device_name_)?;
        let recovery_code = RecoveryCode::generate();
        let rp = recovery_code.public(username)?;
        let device = DeviceState::generate(username);
        let (acct, secrets) = Account::create(username, now, &rp, device.public())?;
        let keys = KeyHistory::new(secrets);
        let mut rng = auth::rng();
        let start = ClientRegistration::<Suite>::start(&mut rng, password.as_bytes()).map_err(|_| Error::Invalid("password could not be processed"))?;
        let resp: api::OpaqueResponse = call(
            t,
            "/signup/start",
            &api::SignupStart { username: username.into(), invite: invite.clone(), registration_request: start.message.serialize().to_vec() },
        )
        .await?;
        let resp = RegistrationResponse::<Suite>::deserialize(&resp.message).map_err(|_| Error::Malformed("registration response"))?;
        let fin = start
            .state
            .finish(&mut rng, password.as_bytes(), resp, ClientRegistrationFinishParameters::new(auth::identifiers(username, config.server_id()), None))
            .map_err(|_| Error::Invalid("registration failed"))?;
        let password_key = keys.current.password_key();
        let (personal, _ring) = space::create_space(&acct, "My files", true)?;
        let req = api::SignupFinish {
            username: username.into(),
            invite,
            registration_upload: fin.message.serialize().to_vec(),
            identity: acct.record.clone(),
            password_wrap: account::wrap_password_key(&password_key, &fin.export_key, username),
            recovery_bundle: account::seal_for_recovery(&keys, &rp.kem_pk, username)?,
            device: api::DeviceRegistration {
                device_id: device.device_id,
                name,
                bundle: account::seal_for_device(&keys, &device.public(), username)?,
                login_pk: device.login_pk(),
            },
            personal_space: personal.encode(),
        };
        let info: api::SessionInfo = call(t, "/signup/finish", &req).await?;
        if info.identity != acct.record || info.personal_space != personal.header.space {
            return Err(Error::Invalid("the server changed the new account").into());
        }
        let session = Session::open(config, info, password_key, device.clone(), username)?;
        Ok(Signup { session, recovery_code, device })
    }

    /// Signs in. Pass this device's saved [`DeviceState`] if it has one
    /// (for this username); without it the result needs approval.
    pub async fn login<T: Transport>(t: &T, config: ClientConfig, username: &str, password: &str, device: Option<&DeviceState>) -> Result<Login> {
        crate::identity::check_username(username).map_err(|_| ClientError::WrongPassword)?;
        let device = device.filter(|d| d.username == username);
        let (info, export) = opaque_login(t, &config, username, password, "/login", device).await?;
        let mut info: api::SessionInfo = fixed::decode(&info).map_err(|_| Error::Malformed("session"))?;
        // A device approved before devices had login keys proves itself
        // once with its device key from the logged identity (REV-04).
        if let Some(d) = device
            && info.device.is_none()
            && info.identity.device(&d.device_id) == Some(&d.public())
            && let Ok(c) = call::<_, _, api::DeviceClaimChallenge>(t, "/devices/claim/start", &api::DeviceClaimStart { device_id: d.device_id }).await
        {
            let nonce = d.open_claim(&c.sealed)?;
            let proof = api::device_claim_proof(&d.login_key(), username, &nonce, &d.device_id, config.server_id());
            info = call(t, "/devices/claim", &api::DeviceClaim { device_id: d.device_id, nonce, login_pk: d.login_pk(), proof }).await?;
        }
        if info.identity.identity.username != username {
            return Err(Error::Invalid("the server returned someone else's account").into());
        }
        let password_key = account::unwrap_password_key(&info.password_wrap, &export, username)?;
        match (device, &info.device) {
            (Some(d), Some(b)) if b.device_id == d.device_id => Ok(Login::Ready(Session::open(config, info, password_key, d.clone(), username)?)),
            _ => Ok(Login::NeedsApproval(Pending { config, password_key, username: username.into(), request: None })),
        }
    }

    fn open(config: ClientConfig, info: api::SessionInfo, password_key: SecretKey, device: DeviceState, username: &str) -> Result<Session> {
        if info.identity.identity.username != username || device.username != username {
            return Err(Error::Invalid("the server returned someone else's account").into());
        }
        let Some(b) = info.device.as_ref().filter(|b| b.device_id == device.device_id) else {
            return Err(ClientError::NotAllowed { code: "device_removed", message: "This device was removed from the account. Sign in again." });
        };
        if info.identity.device(&device.device_id) != Some(&device.public()) {
            return Err(ClientError::NotAllowed { code: "device_removed", message: "This device was removed from the account. Sign in again." });
        }
        let keys = device.open(&b.bundle, &password_key)?;
        // The keys must match the published identity, or the server swapped one.
        let acct = Account::from_secrets(info.identity.clone(), &keys.current)?;
        let mut contacts = BTreeMap::new();
        contacts.insert(acct.username.clone(), acct.record.clone());
        Ok(Session {
            config,
            account: acct,
            personal_space: info.personal_space,
            session_id: info.session_id,
            expires_at: info.expires_at,
            identity_log_index: info.identity_log_index,
            keys,
            password_key,
            device,
            checkpoint: None,
            map_root: crate::map::EMPTY,
            checked_at: 0,
            own_checked_root: None,
            pinned_log: None,
            pinned_heads: BTreeMap::new(),
            lost_spaces: Vec::new(),
            lost_reported: BTreeSet::new(),
            spaces: BTreeMap::new(),
            contacts,
            key_changes: Vec::new(),
            new_devices: Vec::new(),
            held: Vec::new(),
            suspend_checked: Default::default(),
            proven: BTreeMap::new(),
            checkpoint_reuse_secs: 0,
            map_cache: BTreeMap::new(),
            map_cache_root: None,
            space_errors: BTreeMap::new(),
            own_pending_since: None,
        })
    }

    /// 32 bytes the app may keep for this browser tab only (wrapped by a
    /// non-extractable, session-only WebCrypto key) to reopen the account
    /// after a reload. Alone it opens nothing: it needs the device state
    /// and the session cookie too.
    pub fn reload_key(&self) -> [u8; 32] {
        *self.password_key.as_bytes()
    }

    /// [`Session::reload_key`] sealed for this browser and this session
    /// only (REV-05): keep this, never the key itself.
    pub async fn sealed_reload_key<T: Transport>(&self, t: &T) -> Result<Vec<u8>> {
        let s: api::ReloadSecret = fetch(t, "/session/reload-secret").await?;
        Ok(self.device.seal_reload(&s.secret, &self.reload_key()))
    }

    /// [`Session::resume`] from what [`Session::sealed_reload_key`] gave.
    /// Fails once the session has ended.
    pub async fn resume_sealed<T: Transport>(t: &T, config: ClientConfig, device: &DeviceState, sealed: &[u8]) -> Result<Session> {
        let s: api::ReloadSecret = fetch(t, "/session/reload-secret").await?;
        let key = device.open_reload(&s.secret, sealed)?;
        Self::resume(t, config, device, &key).await
    }

    /// Reopens the account after a reload, from the saved device state and
    /// [`Session::reload_key`], using the session cookie.
    pub async fn resume<T: Transport>(t: &T, config: ClientConfig, device: &DeviceState, reload_key: &[u8; 32]) -> Result<Session> {
        let info: api::SessionInfo = fetch(t, "/session").await?;
        let username = device.username.clone();
        Self::open(config, info, SecretKey::from_bytes(*reload_key), device.clone(), &username)
    }

    pub async fn logout<T: Transport>(self, t: &T) -> Result<()> {
        t.post("/logout", Vec::new()).await?;
        Ok(())
    }

    pub fn username(&self) -> &str {
        &self.account.username
    }

    pub fn device_id(&self) -> &api::DeviceId {
        &self.device.device_id
    }

    pub fn safety_number(&self) -> String {
        self.account.record.safety_number()
    }

    /// Devices another of this account's devices added during this
    /// session. Show them ("New device: Phone, added just now").
    pub fn new_devices(&self) -> &[api::DeviceId] {
        &self.new_devices
    }

    /// Contacts whose keys changed since this device last saw them.
    pub fn key_changes(&self) -> &[KeyChange] {
        &self.key_changes
    }

    pub fn clear_key_changes(&mut self) {
        self.key_changes.clear();
    }

    /// Spaces that stopped being listed since they were opened in this
    /// session; show each once, then [`Session::clear_lost_spaces`].
    pub fn lost_spaces(&self) -> &[LostSpace] {
        &self.lost_spaces
    }

    pub fn clear_lost_spaces(&mut self) {
        self.lost_spaces.clear();
    }

    /// Lets syncs reuse a witnessed checkpoint fetched within `secs`
    /// seconds (the app refreshes on the server's events). Never above the
    /// trust policy's `max_age_secs`. Writes always fetch a fresh one.
    pub fn set_checkpoint_reuse(&mut self, secs: u64) {
        self.checkpoint_reuse_secs = secs.min(self.config.trust.max_age_secs);
    }

    fn reader(&self) -> space::ReaderKeys {
        space::ReaderKeys::from_history(&self.keys)
    }

    // ----- what this device remembers between sign-ins ------------------

    /// The state to save after each sync (log position, pinned contacts,
    /// space heads).
    pub fn export_trust(&self) -> TrustState {
        let log =
            self.checkpoint.as_ref().map(|c| (c.checkpoint.size, api::HashBytes(c.checkpoint.root))).or(self.pinned_log.map(|(n, r)| (n, api::HashBytes(r))));
        let mut heads: BTreeMap<SpaceId, (u64, Hash)> = self.pinned_heads.clone();
        for (id, s) in &self.spaces {
            // A space whose end of access we saw needs no pin: it would only
            // be reported as no longer listed at the next visit.
            if s.view.access_ended_at.is_some() {
                heads.remove(id);
            } else if s.view.next_seq > 0 {
                heads.insert(*id, (s.view.next_seq, s.view.head));
            }
        }
        TrustState {
            log,
            contacts: self.contacts.values().cloned().collect(),
            heads: heads.into_iter().map(|(id, (n, h))| (api::HashBytes(id), n, api::HashBytes(h))).collect(),
        }
    }

    /// Loads what [`Session::export_trust`] saved, right after sign-in and
    /// before the first sync. Fails if it conflicts with this account.
    pub fn import_trust(&mut self, state: &TrustState) -> Result<()> {
        if self.checkpoint.is_some() {
            return Err(Error::Invalid("trust state must be loaded before the first sync").into());
        }
        for rec in &state.contacts {
            rec.verify()?;
            let u = rec.identity.username.clone();
            if u == self.account.username {
                let mine = &self.account.record.identity;
                if rec.identity.version > mine.version || (rec.identity.version == mine.version && rec != &self.account.record) {
                    return Err(ClientError::KeyChanged { username: u });
                }
                continue;
            }
            self.contacts.insert(u, rec.clone());
        }
        self.pinned_log = state.log.map(|(n, r)| (n, r.0));
        self.pinned_heads = state.heads.iter().filter(|(_, n, _)| *n > 0).map(|(id, n, h)| (id.0, (*n, h.0))).collect();
        Ok(())
    }

    // ----- password and recovery ------------------------------------------

    /// Changes the password. Keys stay the same, and every device keeps
    /// working.
    pub async fn change_password<T: Transport>(&mut self, t: &T, current_password: &str, new_password: &str) -> Result<()> {
        check_password(new_password, &self.account.username)?;
        let user = self.account.username.clone();
        let (challenge, _) = self.reauth(t, current_password).await?;
        let (upload, export) = register(t, &self.config, &self.account.signing, &user, new_password, &challenge, "password-start", "/password/start").await?;
        let password_wrap = account::wrap_password_key(&self.password_key, &export, &user);
        let recovery_bundle: Option<SealedBundle> = None;
        let payload = fixed::encode(&(&upload, &password_wrap, &recovery_bundle));
        let signature = api::account_proof(&self.account.signing, &user, &challenge, "password-finish", &payload);
        let _: () =
            call(t, "/password/finish", &api::PasswordFinish { challenge, registration_upload: upload, password_wrap, recovery_bundle, signature }).await?;
        Ok(())
    }

    /// Re-checks the current password (OPAQUE, no new session). Returns a
    /// single-use challenge for a sensitive change, and the export key.
    pub async fn reauth<T: Transport>(&self, t: &T, password: &str) -> Result<([u8; 32], Vec<u8>)> {
        let user = self.account.username.clone();
        let (resp, export) = opaque_login(t, &self.config, &user, password, "/reauth", None).await?;
        let api::Challenge { challenge } = fixed::decode(&resp).map_err(|_| Error::Malformed("challenge"))?;
        Ok((challenge, export))
    }

    /// Lost password, or keys you no longer trust: opens the account with
    /// the recovery code, sets a new password, **new account keys** and a
    /// new recovery code, and makes this browser a device. With
    /// `keep_other_devices` the other devices get the new keys; without it
    /// they are removed. Spaces move to the new keys on the next sync.
    pub async fn recover<T: Transport>(
        t: &T,
        config: ClientConfig,
        username: &str,
        code: &str,
        new_password: &str,
        device_name_: &str,
        keep_other_devices: bool,
    ) -> Result<Signup> {
        check_password(new_password, username)?;
        let name = device_name(device_name_)?;
        let code = RecoveryCode::parse(code)?;
        // Nothing about the account is shown until the code is proven (REV-11).
        let start: api::Challenge = call(t, "/recovery/start", &api::RecoveryStart { username: username.into() }).await?;
        let signature = api::account_proof(&code.signing_key(username)?, username, &start.challenge, "recovery-open", &[]);
        let ch: api::RecoveryChallenge =
            match call(t, "/recovery/open", &api::RecoveryOpen { username: username.into(), challenge: start.challenge, signature }).await {
                Err(ClientError::Server { status: 403, .. }) => {
                    return Err(ClientError::NotAllowed { code: "recovery_code_wrong", message: "That recovery code doesn't open this account." });
                }
                r => r?,
            };
        if ch.challenge != start.challenge {
            return Err(Error::Invalid("the server changed the recovery challenge").into());
        }
        if ch.identity.identity.username != username || ch.identity.identity.recovery_sign_pk != code.public(username)?.sign_pk {
            return Err(ClientError::NotAllowed { code: "recovery_code_wrong", message: "That recovery code doesn't open this account." });
        }
        ch.identity.verify()?;
        let old = code
            .open(&ch.recovery_bundle, username)
            .map_err(|_| ClientError::NotAllowed { code: "recovery_code_wrong", message: "That recovery code doesn't open this account." })?;
        // The bundle must hold the keys of the current version.
        let old_acct = Account::from_secrets(ch.identity.clone(), &old.current)?;
        let keys = old.rotated(crate::identity::AccountSecrets::generate());
        let new_code = RecoveryCode::generate();
        let rp = new_code.public(username)?;
        let device = DeviceState::generate(username);
        let now = (config.now)();
        let id = next_identity(&ch.identity, now, |id| {
            id.sign_pk = keys.current.sign_pk();
            id.kem_pk = keys.current.kem_pk();
            id.recovery_sign_pk = rp.sign_pk;
            id.recovery_kem_pk = rp.kem_pk.clone();
            if !keep_other_devices {
                id.devices.clear();
            }
            id.devices.retain(|d| d.device_id != device.device_id);
            // Room for this browser first: it must never be the one dropped (REV-16).
            id.devices.truncate(crate::identity::MAX_DEVICES - 1);
            id.devices.push(device.public());
        });
        let rkey = code.signing_key(username)?;
        let record = crate::identity::sign_version(id, &keys.current, |m| Authority::Recovery(crate::identity::sign_change(&rkey, m)))?;
        crate::identity::check_successor(&ch.identity, &record)?;
        let new_acct = Account::from_secrets(record.clone(), &keys.current)?;
        // OPAQUE re-registration is signed by the old account key (the
        // server checks it against the current version).
        let (upload, export) =
            register(t, &config, &old_acct.signing, username, new_password, &ch.challenge, "recovery-start", "/recovery/register-start").await?;
        let password_key = keys.current.password_key();
        let password_wrap = account::wrap_password_key(&password_key, &export, username);
        let recovery_bundle = account::seal_for_recovery(&keys, &rp.kem_pk, username)?;
        let reg = api::DeviceRegistration {
            device_id: device.device_id,
            name,
            bundle: account::seal_for_device(&keys, &device.public(), username)?,
            login_pk: device.login_pk(),
        };
        let bundles = bundles_for(&keys, &record, Some(&device.device_id))?;
        let payload = fixed::encode(&(&upload, &record, &password_wrap, &recovery_bundle, &reg, &bundles));
        let signature = api::account_proof(&new_acct.signing, username, &ch.challenge, "recovery-finish", &payload);
        let info: api::SessionInfo = call(
            t,
            "/recovery/register-finish",
            &api::RecoveryRegisterFinish {
                username: username.into(),
                challenge: ch.challenge,
                registration_upload: upload,
                record,
                password_wrap,
                recovery_bundle,
                device: reg,
                bundles,
                signature,
            },
        )
        .await?;
        let session = Self::open(config, info, password_key, device.clone(), username)?;
        Ok(Signup { session, recovery_code: new_code, device })
    }

    pub async fn sessions<T: Transport>(&self, t: &T) -> Result<api::SessionList> {
        fetch(t, "/sessions").await
    }

    pub async fn revoke_session<T: Transport>(&self, t: &T, id: &[u8; 16]) -> Result<()> {
        t.delete(&format!("/sessions/{}", hex(id))).await?;
        Ok(())
    }

    /// One page of the sign-in history, newest first, opened with this
    /// device's current or older account keys. Records sealed to a key the
    /// device no longer holds (more key changes than it keeps) come back as
    /// errors, so the app can say so rather than hide them.
    pub async fn signin_history<T: Transport>(&self, t: &T, before: Option<u64>) -> Result<SigninHistory> {
        let path = match before {
            Some(b) => format!("/history?before={b}"),
            None => "/history".to_string(),
        };
        let page: api::HistoryPage = fetch(t, &path).await?;
        let username = &self.account.record.identity.username;
        let keys: Vec<_> = self.keys.all().map(|k| (crate::history::key_id(&k.kem_pk()), k.kem())).collect();
        let records = page
            .items
            .iter()
            .map(|it| {
                let opened = match keys.iter().find(|(id, _)| *id == it.key_id) {
                    Some((_, k)) => crate::history::open(k, username, &it.sealed),
                    None => Err(Error::BadKey),
                };
                (it.id, opened)
            })
            .collect();
        Ok(SigninHistory { records, more: page.more, keep_days: page.keep_days, place_source: page.place_source })
    }

    // ----- devices and key rotation -------------------------------------------

    /// Devices with their names. The authoritative list is in the logged
    /// identity ([`Session::account`]`.record.identity.devices`); the
    /// server's list must match it.
    pub async fn devices<T: Transport>(&self, t: &T) -> Result<api::DeviceList> {
        let l: api::DeviceList = fetch(t, "/devices").await?;
        let listed = &self.account.record.identity.devices;
        if l.devices.len() != listed.len() || !l.devices.iter().all(|d| listed.iter().any(|x| x.device_id == d.device_id)) {
            return Err(Error::Proof("the server's device list differs from the logged one").into());
        }
        Ok(l)
    }

    /// Removes devices: makes new account keys, publishes them with the
    /// shorter device list, gives them to the remaining devices, and moves
    /// every space to them. A removed device keeps only keys that no longer
    /// open anything new. Needs the password.
    pub async fn remove_devices<T: Transport>(&mut self, t: &T, password: &str, remove: &[api::DeviceId]) -> Result<()> {
        if remove.contains(&self.device.device_id) {
            return Err(ClientError::NotAllowed { code: "remove_this_device", message: "Remove this device from another one, or sign out here." });
        }
        self.rotate_keys(t, password, remove).await
    }

    /// New account keys (also with nothing removed: "I think my keys
    /// leaked"). Needs the password.
    pub async fn rotate_keys<T: Transport>(&mut self, t: &T, password: &str, remove: &[api::DeviceId]) -> Result<()> {
        // Every space must be readable now, to move it to the new keys.
        self.sync_all(t).await?;
        let user = self.account.username.clone();
        let (challenge, export) = self.reauth(t, password).await?;
        let keys = self.keys.rotated(crate::identity::AccountSecrets::generate());
        let now = (self.config.now)();
        let id = next_identity(&self.account.record, now, |id| {
            id.sign_pk = keys.current.sign_pk();
            id.kem_pk = keys.current.kem_pk();
            id.devices.retain(|d| !remove.contains(&d.device_id));
        });
        let old_signing = self.account.signing.clone();
        let record = crate::identity::sign_version(id, &keys.current, |m| Authority::Account(crate::identity::sign_change(&old_signing, m)))?;
        crate::identity::check_successor(&self.account.record, &record)?;
        let acct = Account::from_secrets(record.clone(), &keys.current)?;
        let password_key = keys.current.password_key();
        let password_wrap = account::wrap_password_key(&password_key, &export, &user);
        let recovery_bundle = account::seal_for_recovery(&keys, &record.identity.recovery_kem_pk, &user)?;
        let bundles = bundles_for(&keys, &record, None)?;
        let payload = fixed::encode(&(&record, &password_wrap, &recovery_bundle, &bundles));
        let signature = api::account_proof(&acct.signing, &user, &challenge, "identity-rotate", &payload);
        let r: api::IdentityUpdated =
            call(t, "/identity/rotate", &api::IdentityRotate { challenge, record: record.clone(), password_wrap, recovery_bundle, bundles, signature }).await?;
        self.adopt(acct, keys, password_key, r.log_index);
        self.refresh_log(t).await?;
        self.check_own_identity(t).await?;
        self.move_spaces_to_new_keys(t).await
    }

    /// Replaces a recovery code that may have been seen: needs the password
    /// **and the current code** (a device alone must never change the code,
    /// SEAL-41). The old code stops working at once. The same version also
    /// brings new account keys, since whoever opened the recovery bundle with
    /// the old code held the old ones (REV-08). Like any recovery-signed
    /// change, owners of other people's spaces let the account back in
    /// (SEAL-42, 77). This account's other sessions are told the code was
    /// used.
    pub async fn new_recovery_code<T: Transport>(&mut self, t: &T, password: &str, current_code: &str) -> Result<RecoveryCode> {
        // Every space must be readable now, to move it to the new keys.
        self.sync_all(t).await?;
        self.sync_identity(t).await?;
        let user = self.account.username.clone();
        let old = RecoveryCode::parse(current_code)?;
        if old.public(&user)?.sign_pk != self.account.record.identity.recovery_sign_pk {
            return Err(ClientError::NotAllowed { code: "recovery_code_wrong", message: "That recovery code doesn't open this account." });
        }
        let (challenge, export) = self.reauth(t, password).await?;
        let rkey = old.signing_key(&user)?;
        let code = RecoveryCode::generate();
        let rp = code.public(&user)?;
        let keys = self.keys.rotated(crate::identity::AccountSecrets::generate());
        let now = (self.config.now)();
        let id = next_identity(&self.account.record, now, |id| {
            id.sign_pk = keys.current.sign_pk();
            id.kem_pk = keys.current.kem_pk();
            id.recovery_sign_pk = rp.sign_pk;
            id.recovery_kem_pk = rp.kem_pk.clone();
        });
        let record = crate::identity::sign_version(id, &keys.current, |m| Authority::Recovery(crate::identity::sign_change(&rkey, m)))?;
        crate::identity::check_successor(&self.account.record, &record)?;
        let acct = Account::from_secrets(record.clone(), &keys.current)?;
        let password_key = keys.current.password_key();
        let password_wrap = account::wrap_password_key(&password_key, &export, &user);
        let recovery_bundle = account::seal_for_recovery(&keys, &rp.kem_pk, &user)?;
        let bundles = bundles_for(&keys, &record, None)?;
        let payload = fixed::encode(&(&record, &password_wrap, &recovery_bundle, &bundles));
        let signature = api::account_proof(&acct.signing, &user, &challenge, "identity-rotate", &payload);
        let r: api::IdentityUpdated =
            call(t, "/identity/rotate", &api::IdentityRotate { challenge, record: record.clone(), password_wrap, recovery_bundle, bundles, signature }).await?;
        self.adopt(acct, keys, password_key, r.log_index);
        // The code has changed now; moving spaces can be finished by any
        // later sync (owners rekey on sync), so it doesn't fail the call.
        if self.refresh_log(t).await.is_ok() && self.check_own_identity(t).await.is_ok() {
            let _ = self.move_spaces_to_new_keys(t).await;
        }
        Ok(code)
    }

    /// Brings this session's own record up to date before a change.
    async fn sync_identity<T: Transport>(&mut self, t: &T) -> Result<()> {
        self.fresh_log(t).await?;
        self.check_own_identity(t).await
    }

    fn adopt(&mut self, acct: Account, keys: KeyHistory, password_key: SecretKey, log_index: u64) {
        self.contacts.insert(acct.username.clone(), acct.record.clone());
        self.account = acct;
        self.keys = keys;
        self.password_key = password_key;
        self.identity_log_index = log_index;
        self.own_checked_root = None;
        self.own_pending_since = None;
        self.forget_syncs();
    }

    /// Makes the next `sync_space` of every space fetch and check again.
    pub fn forget_syncs(&mut self) {
        for s in self.spaces.values_mut() {
            s.synced = None;
        }
    }

    /// Size of the witnessed checkpoint this session holds (0 if none yet).
    pub fn log_size(&self) -> u64 {
        self.checkpoint.as_ref().map(|c| c.checkpoint.size).unwrap_or(0)
    }

    /// Devices waiting for approval.
    pub async fn pending_devices<T: Transport>(&self, t: &T) -> Result<Vec<api::PendingDevice>> {
        let l: api::PendingDeviceList = fetch(t, "/devices/requests").await?;
        Ok(l.requests)
    }

    /// Approves a new device. `typed_code` is what the person reads off the
    /// new device's screen (or its QR code). Only approve a code shown on a
    /// device you are holding right now. The device is added to the logged
    /// identity.
    pub async fn approve_device<T: Transport>(&mut self, t: &T, req: &api::PendingDevice, typed_code: &str) -> Result<()> {
        let typed = account::parse_approval_code(typed_code)?;
        let user = self.account.username.clone();
        let want = account::approval_code(&user, &req.request_id, &req.device_id, &req.kem_pk, &req.login_pk, &req.name);
        if !crypto::ct_eq(&typed, &want) {
            return Err(ClientError::NotAllowed { code: "device_code_mismatch", message: "That code doesn't match this request. Don't approve it." });
        }
        if req.expires_at <= (self.config.now)() {
            return Err(ClientError::NotAllowed { code: "device_request_expired", message: "This request has expired. Ask again on the new device." });
        }
        self.sync_identity(t).await?;
        if self.account.record.identity.devices.len() >= crate::identity::MAX_DEVICES {
            return Err(ClientError::NotAllowed { code: "too_many_devices", message: "This account has the most devices it can have. Remove one first." });
        }
        let dk = crate::identity::DeviceKey { device_id: req.device_id, kem_pk: req.kem_pk.clone() };
        let now = (self.config.now)();
        let id = next_identity(&self.account.record, now, |id| id.devices.push(dk.clone()));
        let signing = self.account.signing.clone();
        let record = crate::identity::sign_version(id, &self.keys.current, |m| Authority::Account(crate::identity::sign_change(&signing, m)))?;
        crate::identity::check_successor(&self.account.record, &record)?;
        let bundle = account::seal_for_device(&self.keys, &dk, &user)?;
        let r: api::IdentityUpdated =
            call(t, &format!("/devices/requests/{}/approve", hex(&req.request_id)), &api::DeviceApproval { record: record.clone(), bundle }).await?;
        let acct = Account::from_secrets(record, &self.keys.current)?;
        let (keys, pk) = (self.keys.clone(), self.password_key.clone());
        self.adopt(acct, keys, pk, r.log_index);
        Ok(())
    }

    /// Moves every space where this account still appears under older keys
    /// to the current ones (after a rotation or recovery; also run by
    /// `sync_all` to finish an interrupted one).
    async fn move_spaces_to_new_keys<T: Transport>(&mut self, t: &T) -> Result<()> {
        let mine: Vec<[u8; 32]> = self.keys.older.iter().map(|s| s.sign_pk()).collect();
        let ids: Vec<SpaceId> = self.spaces.keys().copied().collect();
        for id in ids {
            let Some(old) = self.spaces[&id].view.members.iter().find(|(p, _)| mine.contains(&p.sign_pk)).map(|(p, _)| p.sign_pk) else {
                continue;
            };
            if self.spaces[&id].view.access_ended_at.is_some() {
                continue;
            }
            // After recovery we may move ourselves only where we were an
            // owner; elsewhere an owner lets us back in (SEAL-42).
            let owner = self.spaces[&id].view.role_of(&old) == Some(Role::Owner);
            self.replace_member_in(t, &id, old, owner).await?;
        }
        Ok(())
    }

    /// Every logged version of `username` after `from`, each proven to be
    /// in the log, ending with the current one (proven in the map).
    async fn identity_chain<T: Transport>(&mut self, t: &T, username: &str, from: u64) -> Result<Vec<(IdentityRecord, u64)>> {
        let (cur, cur_idx) =
            if username == self.account.username { (self.account.record.clone(), self.identity_log_index) } else { self.lookup_proven(t, username).await? };
        let h: api::IdentityHistory = fetch(t, &format!("/identities/{username}/history?from={from}")).await?;
        if h.records.len() > space::MAX_CHAIN + 1 {
            return Err(ClientError::NotAllowed { code: "too_many_versions", message: "This member's keys changed too many times to update here." });
        }
        let mut leaves = Vec::new();
        for (n, l) in h.records.iter().enumerate() {
            l.record.verify()?;
            if l.record.identity.username != username || l.record.identity.version != from + 1 + n as u64 {
                return Err(Error::Invalid("the server returned a broken version history").into());
            }
            leaves.push((l.log_index, LogLeaf::Identity(l.record.clone()).leaf_hash()));
        }
        if h.records.is_empty() && cur.identity.version == from {
            return Ok(Vec::new());
        }
        if h.records.last().map(|l| (&l.record, l.log_index)) != Some((&cur, cur_idx)) {
            return Err(Error::Proof("the version history does not end at the current keys").into());
        }
        if self.checkpoint.as_ref().is_none_or(|c| leaves.iter().any(|(i, _)| *i >= c.checkpoint.size)) {
            self.refresh_log(t).await?;
        }
        self.prove(t, &leaves).await?;
        if leaves.iter().any(|(i, h)| self.proven.get(i) != Some(h)) {
            return Err(Error::Proof("a version of these keys is not in the witnessed log").into());
        }
        Ok(h.records.into_iter().map(|l| (l.record, l.log_index)).collect())
    }

    /// Removes the member signing with `old` (suspended after recovery).
    async fn suspend<T: Transport>(&mut self, t: &T, id: &SpaceId, old: [u8; 32], user: &str) -> Result<()> {
        let user = user.to_string();
        self.append(t, id, |v, a| {
            if v.role_of(&old).is_none() {
                return Err(ClientError::NotAllowed { code: "already_replaced", message: "Already done." });
            }
            let rest: Vec<&PublicIdentity> = v.members.iter().filter(|(p, _)| p.sign_pk != old).map(|(p, _)| p).collect();
            let ring = v.keyring_with_gaps();
            let (e, _) = v.writer(a, &ring).remove_member(&old, &rest)?;
            Ok((e, Some(AclChange::Remove { username: user.clone() })))
        })
        .await
        .map(|_| ())
        .or_else(|e| if matches!(e, ClientError::NotAllowed { code: "already_replaced", .. }) { Ok(()) } else { Err(e) })
    }

    /// Swaps the member signing with `old` for their current keys. Unless
    /// `allow_recovered`, a chain with a recovery-signed step is not used:
    /// returns the new safety number instead (held for an owner).
    async fn replace_member_in<T: Transport>(&mut self, t: &T, id: &SpaceId, old: [u8; 32], allow_recovered: bool) -> Result<Option<String>> {
        let Some(prev) = self.spaces[id].view.member_record(&old).cloned() else {
            return Ok(None);
        };
        let mut chain = self.identity_chain(t, &prev.identity.username, prev.identity.version).await?;
        let recovered = crate::identity::chain_recovered(&prev.identity, chain.iter().map(|(r, _)| r));
        let Some((new, log_index)) = chain.pop() else {
            return Ok(None);
        };
        if recovered && !allow_recovered {
            return Ok(Some(new.safety_number()));
        }
        let between: Vec<IdentityRecord> = chain.into_iter().map(|(r, _)| r).collect();
        self.append(t, id, |v, a| {
            if !v.members.iter().any(|(p, _)| p.sign_pk == old) {
                return Err(ClientError::NotAllowed { code: "already_replaced", message: "Already done." });
            }
            let ring = v.keyring_with_gaps();
            let after: Vec<PublicIdentity> = v.members.iter().map(|(p, _)| if p.sign_pk == old { new.identity.clone() } else { p.clone() }).collect();
            let refs: Vec<&PublicIdentity> = after.iter().collect();
            let (e, _) = v.writer(a, &ring).replace_member(&old, &between, &new, log_index, &refs)?;
            Ok((e, None))
        })
        .await
        .map(|_| None)
        .or_else(|e| if matches!(e, ClientError::NotAllowed { code: "already_replaced", .. }) { Ok(None) } else { Err(e) })
    }
}

impl Pending {
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Asks the account's other devices for the keys. Returns the code to
    /// show (also as a QR code): `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX`.
    pub async fn request_device<T: Transport>(&mut self, t: &T, name: &str) -> Result<String> {
        let name = device_name(name)?;
        let device = DeviceState::generate(&self.username);
        let kem_pk = device.public().kem_pk;
        let r: api::DeviceRequestCreated = call(
            t,
            "/devices/request",
            &api::DeviceRequest { device_id: device.device_id, name: name.clone(), kem_pk: kem_pk.clone(), login_pk: device.login_pk() },
        )
        .await?;
        let code =
            account::display_approval_code(&account::approval_code(&self.username, &r.request_id, &device.device_id, &kem_pk, &device.login_pk(), &name));
        self.request = Some(PendingRequest { id: r.request_id, device, code: code.clone(), expires_at: r.expires_at });
        Ok(code)
    }

    /// The code from the last [`Pending::request_device`], and when it expires.
    pub fn code(&self) -> Option<(&str, u64)> {
        self.request.as_ref().map(|r| (r.code.as_str(), r.expires_at))
    }

    /// Checks whether another device approved. On approval, returns the
    /// open account and the state to keep on this device.
    pub async fn poll<T: Transport>(&mut self, t: &T) -> Result<Option<(Session, DeviceState)>> {
        let Some(r) = &self.request else { return Err(Error::Invalid("no device request yet").into()) };
        let st: api::DeviceRequestStatus = match fetch(t, &format!("/devices/requests/{}", hex(&r.id))).await {
            Ok(s) => s,
            Err(ClientError::NotFound) | Err(ClientError::Server { status: 404, .. }) => {
                return Err(ClientError::NotAllowed { code: "device_request_expired", message: "This request has expired. Ask again." });
            }
            Err(e) => return Err(e),
        };
        if !st.approved {
            return Ok(None);
        }
        let info: api::SessionInfo = fetch(t, "/session").await?;
        let device = r.device.clone();
        let user = self.username.clone();
        let session = Session::open(self.config.clone(), info, self.password_key.clone(), device.clone(), &user)?;
        self.request = None;
        Ok(Some((session, device)))
    }
}

/// OPAQUE login at `{prefix}/start` and `{prefix}/finish`; returns the
/// finish answer's bytes and the export key.
async fn opaque_login<T: Transport>(
    t: &T,
    config: &ClientConfig,
    username: &str,
    password: &str,
    prefix: &str,
    device: Option<&DeviceState>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut rng = auth::rng();
    let start = ClientLogin::<Suite>::start(&mut rng, password.as_bytes()).map_err(|_| Error::Invalid("password could not be processed"))?;
    let resp: api::LoginStartResponse =
        call(t, &format!("{prefix}/start"), &api::LoginStart { username: username.into(), credential_request: start.message.serialize().to_vec() }).await?;
    let cr = CredentialResponse::<Suite>::deserialize(&resp.credential_response).map_err(|_| Error::Malformed("credential response"))?;
    let fin = start
        .state
        .finish(&mut rng, password.as_bytes(), cr, ClientLoginFinishParameters::new(Some(auth::CONTEXT), auth::identifiers(username, config.server_id()), None))
        .map_err(|_| ClientError::WrongPassword)?;
    let device_id = device.map(|d| d.device_id);
    let device_proof = device.map(|d| api::device_login_proof(&d.login_key(), username, &resp.login_id, &d.device_id, config.server_id()));
    let body = fixed::encode(&api::LoginFinish { login_id: resp.login_id, credential_finalization: fin.message.serialize().to_vec(), device_id, device_proof });
    let out = t.post(&format!("{prefix}/finish"), body).await?;
    Ok((out, fin.export_key.to_vec()))
}

/// OPAQUE re-registration, signed by the account key.
#[allow(clippy::too_many_arguments)]
async fn register<T: Transport>(
    t: &T,
    config: &ClientConfig,
    signing: &crypto::SigningKey,
    user: &str,
    password: &str,
    challenge: &[u8; 32],
    step: &str,
    path: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut rng = auth::rng();
    let start = ClientRegistration::<Suite>::start(&mut rng, password.as_bytes()).map_err(|_| Error::Invalid("password could not be processed"))?;
    let request = start.message.serialize().to_vec();
    let signature = api::account_proof(signing, user, challenge, step, &request);
    let resp: api::OpaqueResponse = if step == "password-start" {
        call(t, path, &api::PasswordStart { challenge: *challenge, registration_request: request, signature }).await?
    } else {
        call(t, path, &api::RecoveryRegisterStart { username: user.into(), challenge: *challenge, registration_request: request, signature }).await?
    };
    let resp = RegistrationResponse::<Suite>::deserialize(&resp.message).map_err(|_| Error::Malformed("registration response"))?;
    let fin = start
        .state
        .finish(&mut rng, password.as_bytes(), resp, ClientRegistrationFinishParameters::new(auth::identifiers(user, config.server_id()), None))
        .map_err(|_| Error::Invalid("registration failed"))?;
    Ok((fin.message.serialize().to_vec(), fin.export_key.to_vec()))
}

impl Session {
    // ----- transparency ---------------------------------------------------

    /// Refreshes the log unless the checkpoint was fetched within the reuse
    /// window ([`Session::set_checkpoint_reuse`]).
    /// Before encrypting to a space's key or choosing whom to wrap keys to:
    /// a checkpoint witnessed within [`WRITE_MAX_AGE_SECS`]. A server could
    /// otherwise answer with an older checkpoint that is still within
    /// `max_age` (from before a removal or a key change) and have the write
    /// encrypted for someone already gone (formal analysis, F2). Reads keep
    /// the longer `max_age`.
    /// Returns true if it had to fetch a newer checkpoint.
    async fn fresh_for_write<T: Transport>(&mut self, t: &T) -> Result<bool> {
        if self.write_fresh() {
            return Ok(false);
        }
        self.refresh_log(t).await?;
        if !self.write_fresh() {
            return Err(Self::stale_for_write());
        }
        Ok(true)
    }

    fn write_fresh(&self) -> bool {
        let limit = WRITE_MAX_AGE_SECS.min(self.config.trust.max_age_secs);
        self.checkpoint.as_ref().is_some_and(|c| (self.config.now)().saturating_sub(c.witnessed_at) <= limit)
    }

    fn stale_for_write() -> ClientError {
        Error::Proof(
            "the witnesses haven't confirmed the log in the last minute or two, so nothing was written; check this device's clock, or try again shortly",
        )
        .into()
    }

    async fn fresh_log<T: Transport>(&mut self, t: &T) -> Result<()> {
        let now = (self.config.now)();
        if self.checkpoint.is_none() || self.checkpoint_reuse_secs == 0 || now.saturating_sub(self.checked_at) >= self.checkpoint_reuse_secs {
            self.refresh_log(t).await?;
        }
        Ok(())
    }

    /// Fetches the newest witnessed checkpoint and checks it extends the
    /// last one this device saw.
    pub async fn refresh_log<T: Transport>(&mut self, t: &T) -> Result<&VerifiedCheckpoint> {
        let prev = self.checkpoint.as_ref().map(|c| (c.checkpoint.size, c.checkpoint.root)).or(self.pinned_log);
        let old = prev.map(|(m, _)| m).unwrap_or(0);
        // One round trip (`/log/update`): the checkpoint and the proofs that
        // go with it. The signatures are checked first, then every proof
        // against the checkpoint, exactly as with the separate calls, which
        // stay as the fallback for servers without the endpoint.
        let (v, consistency, last_leaf) = match fetch::<_, api::LogUpdate>(t, &format!("/log/update?old={old}")).await {
            Ok(u) => {
                let v = self.config.trust.verify(&u.checkpoint, (self.config.now)())?;
                (v, Ok(Some(u.consistency)), Ok(u.last_leaf.map(|l| (Ok(l), Ok(u.inclusion)))))
            }
            Err(ClientError::Server { status: 404, .. }) => self.log_parts_separately(t, prev).await?,
            Err(e) => return Err(e),
        };
        let size = v.checkpoint.size;
        // The log must extend what this device saw last, in this sign-in or
        // an earlier one (SEAL-18).
        if let Some((m, old_root)) = prev {
            let n = size;
            if n < m {
                return Err(Error::Proof("the log went backwards").into());
            }
            if n > m {
                let p = consistency?.ok_or(Error::Proof("missing consistency proof"))?;
                let proof: Vec<Hash> = p.iter().map(|h| h.0).collect();
                merkle::verify_consistency(m, n, &old_root, &v.checkpoint.root, &proof)?;
            } else if old_root != v.checkpoint.root {
                return Err(Error::Proof("two different logs of the same size: the server is showing different histories").into());
            }
        }
        // The last leaf of every checkpoint commits to the map of everything
        // before it; without it, absence (hidden entries, a second identity)
        // could not be proven.
        // An empty tree has no leaf; any other must come with its last one
        // (a server leaving it out must not get the empty map accepted).
        let map_root = match last_leaf? {
            None if size == 0 => crate::map::EMPTY,
            None => return Err(Error::Proof("the checkpoint's last leaf is missing").into()),
            Some(_) if size == 0 => return Err(Error::Proof("a leaf for an empty log").into()),
            Some((raw, resp)) => {
                let raw = raw?;
                let leaf: LogLeaf = fixed::decode(&raw.0).map_err(|_| Error::Malformed("log leaf"))?;
                let LogLeaf::MapRoot { root, covers } = leaf else {
                    return Err(Error::Proof("the checkpoint does not end with a map root").into());
                };
                if covers != size - 1 {
                    return Err(Error::Proof("the map root covers the wrong part of the log").into());
                }
                let p: Vec<Hash> = resp?.iter().map(|x| x.0).collect();
                merkle::verify_inclusion(&merkle::leaf_hash(&raw.0), size - 1, size, &p, &v.checkpoint.root)?;
                root
            }
        };
        self.checkpoint = Some(v);
        self.map_root = map_root;
        self.checked_at = (self.config.now)();
        Ok(self.checkpoint.as_ref().expect("just set"))
    }

    /// `refresh_log`'s parts from the separate endpoints (servers before
    /// `/log/update`). The checkpoint is checked before its size is used;
    /// the three proofs depend only on that size, so they are fetched
    /// together.
    #[allow(clippy::type_complexity)]
    async fn log_parts_separately<T: Transport>(
        &self,
        t: &T,
        prev: Option<(u64, Hash)>,
    ) -> Result<(VerifiedCheckpoint, Result<Option<Vec<api::HashBytes>>>, Result<Option<(Result<api::LeafBytes>, Result<Vec<api::HashBytes>>)>>)> {
        let text = t.get("/log/checkpoint").await?;
        let text = String::from_utf8(text).map_err(|_| Error::Malformed("checkpoint"))?;
        let v = self.config.trust.verify(&text, (self.config.now)())?;
        let size = v.checkpoint.size;
        let consistency = async {
            match prev {
                Some((m, _)) if size > m => {
                    fetch::<_, api::ConsistencyResponse>(t, &format!("/log/consistency?old={m}&new={size}")).await.map(|r| Some(r.proof))
                }
                _ => Ok(None),
            }
        };
        let last_leaf = async {
            if size == 0 {
                return Ok(None);
            }
            let path = format!("/log/leaf?index={}", size - 1);
            let req = api::InclusionRequest { size, indices: vec![size - 1] };
            let leaf = fetch::<_, api::LeafBytes>(t, &path);
            let incl = call::<_, _, api::InclusionResponse>(t, "/log/inclusion", &req);
            let (leaf, incl) = futures_util::future::join(leaf, incl).await;
            let incl = incl
                .and_then(|r| <[Vec<api::HashBytes>; 1]>::try_from(r.proofs).map(|[p]| p).map_err(|_| Error::Proof("wrong number of inclusion proofs").into()));
            Ok(Some((leaf, incl)))
        };
        let (consistency, last_leaf) = futures_util::future::join(consistency, last_leaf).await;
        Ok((v, consistency, last_leaf))
    }

    /// Map values for `keys` at the current checkpoint, each proven against
    /// the witnessed map root. None means the map proves the key absent.
    async fn map_values<T: Transport>(&mut self, t: &T, keys: &[Hash]) -> Result<Vec<Option<MapValue>>> {
        if self.checkpoint.is_none() {
            self.refresh_log(t).await?;
        }
        for attempt in 0..2 {
            // Values already proven against this exact map root are reused;
            // a new root starts afresh.
            if self.map_cache_root != Some(self.map_root) || self.map_cache.len() > MAP_CACHE_MAX {
                self.map_cache.clear();
                self.map_cache_root = Some(self.map_root);
            }
            let mut missing: Vec<Hash> = keys.iter().copied().filter(|k| !self.map_cache.contains_key(k)).collect();
            missing.sort_unstable();
            missing.dedup();
            let size = self.checkpoint.as_ref().map(|c| c.checkpoint.size).unwrap_or(0);
            let mut stale = false;
            for batch in missing.chunks(MAP_KEYS_PER_REQUEST) {
                let req = api::MapProofRequest { size, keys: batch.iter().map(|k| api::HashBytes(*k)).collect() };
                match call::<_, _, api::MapProofResponse>(t, "/map/proofs", &req).await {
                    Ok(resp) => {
                        if resp.proofs.len() != batch.len() {
                            return Err(Error::Proof("wrong number of map proofs").into());
                        }
                        for (k, p) in batch.iter().zip(&resp.proofs) {
                            let v = crate::map::verify(&self.map_root, k, p)?;
                            self.map_cache.insert(*k, v);
                        }
                    }
                    // The server no longer keeps the map at our size: catch up.
                    Err(ClientError::Server { status: 409, .. }) if attempt == 0 => {
                        stale = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            if stale {
                self.refresh_log(t).await?;
                continue;
            }
            return Ok(keys.iter().map(|k| self.map_cache.get(k).cloned().flatten()).collect());
        }
        Err(ClientError::Server { status: 409, code: "stale_map".into(), message: "The server is busy. Try again.".into() })
    }

    /// The map must say `record` (at `log_index`) is the current identity
    /// for its username. Returns false if the map does not cover it yet.
    async fn check_user_in_map<T: Transport>(&mut self, t: &T, record: &IdentityRecord, log_index: u64) -> Result<bool> {
        let username = record.identity.username.clone();
        let [v] = <[Option<MapValue>; 1]>::try_from(self.map_values(t, &[crate::map::user_key(&username)]).await?).expect("one key");
        let size = self.checkpoint.as_ref().map(|c| c.checkpoint.size).unwrap_or(0);
        match v {
            Some(MapValue::User { record_hash, log_index: i, version })
                if record_hash == record.hash() && i == log_index && version == record.identity.version =>
            {
                Ok(true)
            }
            // A newer version, not yet in the map we hold.
            Some(MapValue::User { version, .. }) if version < record.identity.version && log_index >= size => Ok(false),
            Some(MapValue::User { .. }) => Err(ClientError::KeyChanged { username }),
            Some(_) => Err(Error::Proof("the map holds the wrong kind of value").into()),
            None if log_index >= size => Ok(false),
            None => Err(Error::Proof("the server shows an identity that the witnessed map does not have").into()),
        }
    }

    /// Proves the given leaves are in the log at the current checkpoint.
    /// Leaves at or past the checkpoint size are left for later.
    /// Whether log leaf `i` (under the current checkpoint) is exactly
    /// `leaf`. A proof for the claimed leaf that fails is not taken as an
    /// answer: the leaf actually there is fetched and proven, so a server
    /// can't make a true claim look false (or the reverse).
    async fn log_holds<T: Transport>(&mut self, t: &T, i: u64, leaf: &LogLeaf) -> Result<bool> {
        let size = self.checkpoint.as_ref().map(|c| c.checkpoint.size).unwrap_or(0);
        if i >= size {
            return Ok(false);
        }
        let want = leaf.leaf_hash();
        if self.proven.get(&i) == Some(&want) || self.prove(t, &[(i, want)]).await.is_ok() && self.proven.get(&i) == Some(&want) {
            return Ok(true);
        }
        let raw: api::LeafBytes = fetch(t, &format!("/log/leaf?index={i}")).await?;
        let got = merkle::leaf_hash(&raw.0);
        self.prove(t, &[(i, got)]).await?;
        if self.proven.get(&i) != Some(&got) {
            return Err(Error::Proof("a log leaf could not be proven").into());
        }
        Ok(got == want)
    }

    async fn prove<T: Transport>(&mut self, t: &T, leaves: &[(u64, Hash)]) -> Result<()> {
        let Some(cp) = &self.checkpoint else {
            return Ok(());
        };
        let (size, root) = (cp.checkpoint.size, cp.checkpoint.root);
        let todo: Vec<(u64, Hash)> = leaves.iter().copied().filter(|(i, h)| *i < size && self.proven.get(i) != Some(h)).collect();
        for batch in todo.chunks(200) {
            let req = api::InclusionRequest { size, indices: batch.iter().map(|(i, _)| *i).collect() };
            let resp: api::InclusionResponse = call(t, "/log/inclusion", &req).await?;
            if resp.proofs.len() != batch.len() {
                return Err(Error::Proof("wrong number of inclusion proofs").into());
            }
            for ((i, h), p) in batch.iter().zip(resp.proofs) {
                let p: Vec<Hash> = p.iter().map(|x| x.0).collect();
                merkle::verify_inclusion(h, *i, size, &p, &root)?;
                self.proven.insert(*i, *h);
            }
        }
        Ok(())
    }

    /// Checks that this account's own published identity is the one in the
    /// log and the witnessed map (so the server isn't showing others a
    /// different key, or a device list we didn't make). Skipped when the
    /// map hasn't changed since the last check.
    pub async fn check_own_identity<T: Transport>(&mut self, t: &T) -> Result<()> {
        if self.checkpoint.is_none() {
            self.refresh_log(t).await?;
        }
        if self.own_checked_root == Some(self.map_root) {
            return Ok(());
        }
        let u = self.account.username.clone();
        let l: api::IdentityLookup = fetch(t, &format!("/identities/{u}")).await?;
        if l.record.identity.username != u {
            return Err(Error::Invalid("the server returned someone else's account").into());
        }
        if l.record.identity.version > self.account.record.identity.version {
            // Changed elsewhere: believe it only once it is logged, and
            // check every step from our version.
            l.record.verify()?;
            let leaf = LogLeaf::Identity(l.record.clone()).leaf_hash();
            self.prove(t, &[(l.log_index, leaf)]).await?;
            if self.proven.get(&l.log_index) != Some(&leaf) || !self.check_user_in_map(t, &l.record, l.log_index).await? {
                return Err(Error::Proof("the server shows a change to your account that the witnesses have not confirmed").into());
            }
            let from = self.account.record.identity.version;
            let h: api::IdentityHistory = fetch(t, &format!("/identities/{u}/history?from={from}")).await?;
            let mut at = self.account.record.clone();
            let mut by_recovery = false;
            for (n, x) in h.records.iter().enumerate() {
                if x.record.identity.version != from + 1 + n as u64 {
                    return Err(Error::Invalid("the server returned a broken version history").into());
                }
                crate::identity::check_successor(&at, &x.record)?;
                by_recovery |= matches!(x.record.authority, Authority::Recovery(_));
                at = x.record.clone();
            }
            if at != l.record {
                return Err(Error::Proof("the version history does not end at the current keys").into());
            }
            // Another of our devices added a device: same keys, same code,
            // this device still listed. Carry on, and tell the person which
            // devices are new (an approval they don't recognise is an
            // attack: remove the device, then rotate).
            let same_keys = at.identity.sign_pk == self.account.record.identity.sign_pk && at.identity.kem_pk == self.account.record.identity.kem_pk;
            if same_keys && !by_recovery && at.device(&self.device.device_id) == Some(&self.device.public()) {
                let before = &self.account.record.identity.devices;
                let added: Vec<api::DeviceId> = at.identity.devices.iter().filter(|d| !before.contains(d)).map(|d| d.device_id).collect();
                self.new_devices.extend(added);
                let acct = Account::from_secrets(at, &self.keys.current)?;
                let (keys, pk) = (self.keys.clone(), self.password_key.clone());
                self.adopt(acct, keys, pk, l.log_index);
                self.own_checked_root = Some(self.map_root);
                return Ok(());
            }
            return Err(ClientError::AccountChanged { by_recovery });
        }
        if l.record != self.account.record || l.log_index != self.identity_log_index {
            return Err(ClientError::KeyChanged { username: u });
        }
        let leaf = LogLeaf::Identity(self.account.record.clone()).leaf_hash();
        let idx = self.identity_log_index;
        self.prove(t, &[(idx, leaf)]).await?;
        let record = self.account.record.clone();
        if self.proven.get(&idx) == Some(&leaf) && self.check_user_in_map(t, &record, idx).await? {
            self.own_checked_root = Some(self.map_root);
            self.own_pending_since = None;
        } else if self.checkpoint.as_ref().is_some_and(|c| idx < c.checkpoint.size) {
            return Err(Error::Proof("your own identity is not in the witnessed map").into());
        } else {
            // Not logged yet. The server picks the index, so a far-off one
            // would hide a device removal or key change forever: it must be
            // logged within OWN_LOGGING_DEADLINE_SECS of being seen (REV-03).
            let now = (self.config.now)();
            let v = self.account.record.identity.version;
            let since = match self.own_pending_since {
                Some((pv, since)) if pv == v => since,
                _ => {
                    self.own_pending_since = Some((v, now));
                    now
                }
            };
            if now.saturating_sub(since) > OWN_LOGGING_DEADLINE_SECS {
                return Err(Error::Proof("your latest key or device change still isn't in the witnessed log: the server may be hiding it").into());
            }
        }
        Ok(())
    }

    /// Looks someone up, checks their identity is in the log and the map,
    /// and pins it.
    pub async fn lookup<T: Transport>(&mut self, t: &T, username: &str) -> Result<IdentityRecord> {
        Ok(self.lookup_proven(t, username).await?.0)
    }

    /// The record and the log index it was proven at (use this index, never
    /// a second answer from the server: SEAL-15). A newer logged version
    /// than the pinned one is accepted and reported in
    /// [`Session::key_changes`]; an older one, or a different record with
    /// the same version, is refused.
    async fn lookup_proven<T: Transport>(&mut self, t: &T, username: &str) -> Result<(IdentityRecord, u64)> {
        crate::identity::check_username(username).map_err(|_| ClientError::NotFound)?;
        let l: api::IdentityLookup = fetch(t, &format!("/identities/{username}")).await?;
        l.record.verify()?;
        if l.record.identity.username != username {
            return Err(Error::Invalid("the server returned a different person").into());
        }
        if let Some(pinned) = self.contacts.get(username) {
            let (pv, nv) = (pinned.identity.version, l.record.identity.version);
            if nv < pv {
                return Err(Error::Proof("the server shows an older version of this person's keys").into());
            }
            if nv == pv && pinned != &l.record {
                return Err(ClientError::KeyChanged { username: username.into() });
            }
        }
        if self.checkpoint.as_ref().is_none_or(|c| c.checkpoint.size <= l.log_index) {
            self.refresh_log(t).await?;
        }
        let leaf = LogLeaf::Identity(l.record.clone()).leaf_hash();
        self.prove(t, &[(l.log_index, leaf)]).await?;
        if self.proven.get(&l.log_index) != Some(&leaf) || !self.check_user_in_map(t, &l.record, l.log_index).await? {
            return Err(Error::Proof("this person's keys are not yet confirmed by the witnesses; try again in a moment").into());
        }
        if let Some(pinned) = self.contacts.get(username).cloned() {
            let changed = pinned.identity.sign_pk != l.record.identity.sign_pk || pinned.identity.kem_pk != l.record.identity.kem_pk;
            if changed && username != self.account.username {
                // Any version in between may have been the recovery, not
                // only the newest (REV-17): walk them, checking each step.
                // A walk the server makes fail warns as a recovery, so it
                // can't stop lookups this way.
                let by_recovery = self.recovered_between(t, username, &pinned, &l.record).await.unwrap_or(true);
                self.key_changes.push(KeyChange {
                    username: username.into(),
                    old_safety_number: pinned.safety_number(),
                    new_safety_number: l.record.safety_number(),
                    by_recovery,
                });
            }
        }
        self.contacts.insert(username.into(), l.record.clone());
        Ok((l.record, l.log_index))
    }

    /// Whether the versions after `from` up to `to` include a recovery,
    /// each one proven in the log and following the one before. Past
    /// MAX_WALK versions it is assumed, so the warning is never too mild.
    async fn recovered_between<T: Transport>(&mut self, t: &T, username: &str, from: &IdentityRecord, to: &IdentityRecord) -> Result<bool> {
        const MAX_WALK: u64 = 64;
        let (a, b) = (from.identity.version, to.identity.version);
        if b <= a || b - a > MAX_WALK {
            return Ok(true);
        }
        let mut chain = Vec::new();
        let mut at = from.clone();
        for v in a + 1..b {
            let r = self.lookup_version(t, username, v).await?;
            crate::identity::check_successor(&at, &r)?;
            chain.push(r.clone());
            at = r;
        }
        crate::identity::check_successor(&at, to)?;
        chain.push(to.clone());
        Ok(crate::identity::chain_recovered(&from.identity, chain.iter()))
    }

    /// An older version of someone's identity, proven to be in the log.
    async fn lookup_version<T: Transport>(&mut self, t: &T, username: &str, version: u64) -> Result<IdentityRecord> {
        let l: api::IdentityLookup = fetch(t, &format!("/identities/{username}?version={version}")).await?;
        l.record.verify()?;
        if l.record.identity.username != username || l.record.identity.version != version {
            return Err(Error::Invalid("the server returned a different identity").into());
        }
        let leaf = LogLeaf::Identity(l.record.clone()).leaf_hash();
        self.prove(t, &[(l.log_index, leaf)]).await?;
        if self.proven.get(&l.log_index) != Some(&leaf) {
            return Err(Error::Proof("this identity is not in the witnessed log").into());
        }
        Ok(l.record)
    }

    // ----- spaces -----------------------------------------------------------

    /// Lists the spaces this account belongs to and brings each up to date.
    /// Call it right after sign-in or resume and then regularly: it also
    /// checks that the witnessed map still holds this account's own identity
    /// (a server showing others a second key for us fails here, SEAL-29).
    pub async fn sync_all<T: Transport>(&mut self, t: &T) -> Result<Vec<SpaceId>> {
        self.fresh_log(t).await?;
        self.check_own_identity(t).await?;
        let list: api::SpaceList = fetch(t, "/spaces").await?;
        let mut ids = Vec::new();
        for s in list.spaces {
            // One space failing its checks (a lying server, or a member
            // record that doesn't match the log) is marked and the rest go
            // on: one shared space must not stop every other one, or sign-in
            // (REV-02).
            match self.sync_space(t, &s.id).await {
                Ok(_) | Err(ClientError::Check(_) | ClientError::KeyChanged { .. }) => {}
                Err(e) => return Err(e),
            }
            ids.push(s.id);
        }
        // A space this session had that is no longer listed, with no end of
        // access in its history: someone removed us, or the server is
        // withholding it. Either way it is said once, never dropped silently
        // (REV-17). Its pin stays, so if it comes back it can't be rewound.
        let gone: Vec<SpaceId> = self.spaces.iter().filter(|(id, s)| !ids.contains(*id) && s.view.access_ended_at.is_none()).map(|(id, _)| *id).collect();
        for id in gone {
            let s = self.spaces.remove(&id).expect("listed above");
            if s.view.next_seq > 0 {
                self.pinned_heads.insert(id, (s.view.next_seq, s.view.head));
            }
            if self.lost_reported.insert(id) {
                self.lost_spaces.push(LostSpace { id, name: Some(s.view.name.clone()) });
            }
        }
        // And one pinned at an earlier visit that isn't listed now: a server
        // could otherwise just wait for the next sign-in.
        let pinned_gone: Vec<SpaceId> = self.pinned_heads.keys().filter(|id| !ids.contains(*id) && !self.spaces.contains_key(*id)).copied().collect();
        for id in pinned_gone {
            if self.lost_reported.insert(id) {
                self.lost_spaces.push(LostSpace { id, name: None });
            }
        }
        // Finish moving to new keys (ours, after a rotation elsewhere was
        // interrupted) and, as an owner, swap in members' new keys.
        self.move_spaces_to_new_keys(t).await?;
        self.replace_stale_members(t).await?;
        self.find_suspended(t).await?;
        self.replace_missing_keys(t).await;
        Ok(ids)
    }

    /// As an owner, moves a space to a fresh key when the current one never
    /// reached this device (a member sent a key change with keys that don't
    /// open, SEAL-48). Everyone gets the new key; the author shows in the
    /// space's problems so an owner can remove them.
    async fn replace_missing_keys<T: Transport>(&mut self, t: &T) {
        let me = self.account.sign_pk();
        let todo: Vec<SpaceId> = self
            .spaces
            .iter()
            .filter(|(_, s)| s.view.access_ended_at.is_none() && s.view.role_of(&me) == Some(Role::Owner) && !s.view.has_key(s.view.epoch))
            .map(|(id, _)| *id)
            .collect();
        for id in todo {
            // One space failing must not stop the sync (as SEAL-47).
            let _ = self
                .append(t, &id, |v, a| {
                    if v.has_key(v.epoch) {
                        return Err(ClientError::NotAllowed { code: "already_done", message: "Already done." });
                    }
                    let all: Vec<&PublicIdentity> = v.members.iter().map(|(p, _)| p).collect();
                    let ring = v.keyring_with_gaps();
                    let (e, _) = v.writer(a, &ring).rekey(&all)?;
                    Ok((e, None))
                })
                .await;
        }
    }

    /// Owners replace members whose keys changed (a newer logged version),
    /// so a leaked old key stops working in the space.
    ///
    /// Only changes signed by the member's devices are swapped in
    /// automatically. A change signed with the member's recovery code (which
    /// someone may have found) waits in [`Session::held_replacements`] until
    /// an owner checks the new safety number and calls
    /// [`Session::let_back_in`] (SEAL-42).
    async fn replace_stale_members<T: Transport>(&mut self, t: &T) -> Result<()> {
        let me = self.account.sign_pk();
        let todo: Vec<(SpaceId, [u8; 32], String)> = self
            .spaces
            .iter()
            .filter(|(_, s)| s.view.access_ended_at.is_none() && s.view.role_of(&me) == Some(Role::Owner))
            .flat_map(|(id, s)| s.stale.iter().map(move |(pk, u)| (*id, *pk, u.clone())))
            .collect();
        for (id, old, user) in todo {
            if self.held.iter().any(|h| h.space == id && h.old_sign_pk == old) {
                continue;
            }
            // One member's broken history must not stop the owner's sync
            // (SEAL-47): leave them stale and try again next time.
            let Ok(r) = self.replace_member_in(t, &id, old, false).await else {
                continue;
            };
            match r {
                Some(new_safety_number) => {
                    // Suspend: the old keys came with the recovery bundle, so
                    // whoever used the code holds them too. Take them out
                    // (new epoch to everyone else) until an owner lets the
                    // person back in (SEAL-44).
                    let role = self.spaces[&id].view.role_of(&old).unwrap_or(Role::Viewer);
                    if self.suspend(t, &id, old, &user).await.is_err() {
                        continue;
                    }
                    self.held.push(HeldReplacement { space: id, username: user, old_sign_pk: old, new_safety_number, role });
                }
                None => {
                    if let Some(s) = self.spaces.get_mut(&id) {
                        s.stale.retain(|(pk, _)| *pk != old);
                    }
                }
            }
        }
        Ok(())
    }

    /// Rebuilds the held list after a reload: a member removed from a space
    /// we own after their account was recovered (a recovery-signed version
    /// logged before the removal) and not back since. Each removed member
    /// is looked at once per session.
    async fn find_suspended<T: Transport>(&mut self, t: &T) -> Result<()> {
        let me = self.account.sign_pk();
        let mut todo = Vec::new();
        for (id, s) in &self.spaces {
            if s.view.access_ended_at.is_some() || s.view.role_of(&me) != Some(Role::Owner) {
                continue;
            }
            for (p, role, seq) in &s.view.removed_members {
                let back = s.view.members.iter().any(|(m, _)| m.username == p.username);
                let known = self.held.iter().any(|h| h.space == *id && h.old_sign_pk == p.sign_pk);
                if !back && !known && !self.suspend_checked.contains(&(*id, p.sign_pk)) && p.username != self.account.username {
                    todo.push((*id, p.clone(), *role, s.log_indices.get(*seq as usize).copied().unwrap_or(u64::MAX)));
                }
            }
        }
        for (id, p, role, removed_at) in todo {
            self.suspend_checked.insert((id, p.sign_pk));
            // One member's history failing must not stop the sync; try
            // again next time.
            let chain = match self.identity_chain(t, &p.username, p.version).await {
                Ok(c) => c,
                Err(_) => {
                    self.suspend_checked.remove(&(id, p.sign_pk));
                    continue;
                }
            };
            let recovered_before = crate::identity::chain_recovered(&p, chain.iter().filter(|(_, i)| *i < removed_at).map(|(r, _)| r));
            if let (true, Some((last, _))) = (recovered_before, chain.last()) {
                self.held.push(HeldReplacement {
                    space: id,
                    username: p.username.clone(),
                    old_sign_pk: p.sign_pk,
                    new_safety_number: last.safety_number(),
                    role,
                });
            }
        }
        Ok(())
    }

    /// Members whose account was recovered with its recovery code, waiting
    /// for an owner here to let them back in. Show the new safety number and
    /// ask the owner to compare it with the person (in person or by phone).
    pub fn held_replacements(&self) -> &[HeldReplacement] {
        &self.held
    }

    /// Lets a recovered member back into a space with their new keys and
    /// their old role (after the owner compared the safety number).
    pub async fn let_back_in<T: Transport>(&mut self, t: &T, space: &SpaceId, old_sign_pk: &[u8; 32]) -> Result<()> {
        Self::require(&self.spaces.get(space).ok_or(ClientError::NotFound)?.view, &self.account.sign_pk(), true)?;
        let h = self.held.iter().find(|h| h.space == *space && h.old_sign_pk == *old_sign_pk).cloned().ok_or(ClientError::NotFound)?;
        self.share(t, space, &h.username, h.role).await?;
        self.held.retain(|h| !(h.space == *space && h.old_sign_pk == *old_sign_pk));
        if let Some(s) = self.spaces.get_mut(space) {
            s.stale.retain(|(pk, _)| pk != old_sign_pk);
        }
        Ok(())
    }

    /// Fetches new entries of a space, checks them, proves them in the log,
    /// and checks the newest one against the witnessed map.
    ///
    /// With checkpoint reuse on ([`Session::set_checkpoint_reuse`]), a space
    /// already synced completely at the checkpoint and map root this session
    /// still holds, within the same reuse window, is not fetched again: the
    /// map pinned its head at that root, and only entries under that
    /// checkpoint are ever used, so a repeat would prove the same view. Newer
    /// changes show up once the checkpoint is refreshed (on the server's
    /// events, or when the window ends), exactly as with reused checkpoints.
    /// Writes re-sync for real afterwards ([`Session::append`]).
    /// A space that fails its checks keeps failing every read and write
    /// until a clean sync (REV-02): see [`Session::space_error`].
    pub async fn sync_space<T: Transport>(&mut self, t: &T, id: &SpaceId) -> Result<&SpaceView> {
        if self.synced_now(id) && !self.space_errors.contains_key(id) {
            return Ok(&self.spaces[id].view);
        }
        match self.sync_space_fresh(t, id).await.map(|_| ()) {
            Ok(()) => {
                self.space_errors.remove(id);
                Ok(&self.spaces[id].view)
            }
            Err(e @ (ClientError::Check(_) | ClientError::KeyChanged { .. })) => {
                self.space_errors.insert(*id, e.clone());
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    /// The space's checked view, or the error it failed with.
    fn usable(&self, id: &SpaceId) -> Result<&SpaceView> {
        if let Some(e) = self.space_errors.get(id) {
            return Err(e.clone());
        }
        self.spaces.get(id).map(|s| &s.view).ok_or(ClientError::NotFound)
    }

    fn sync_key(&self) -> Option<(u64, Hash, Hash)> {
        self.checkpoint.as_ref().map(|c| (c.checkpoint.size, c.checkpoint.root, self.map_root))
    }

    fn synced_now(&self, id: &SpaceId) -> bool {
        if self.checkpoint_reuse_secs == 0 {
            return false;
        }
        let (Some(key), Some(s)) = (self.sync_key(), self.spaces.get(id)) else { return false };
        let Some((n, r, m, at)) = s.synced else { return false };
        let now = (self.config.now)();
        (n, r, m) == key && now >= at && now - at < self.checkpoint_reuse_secs
    }

    async fn sync_space_fresh<T: Transport>(&mut self, t: &T, id: &SpaceId) -> Result<&SpaceView> {
        if let Some(s) = self.spaces.get_mut(id) {
            s.synced = None;
        }
        self.fetch_space(t, id).await?;
        // Ask the map once for what the checks below will look up at this
        // root: the space's head, its members when the map moved since they
        // were checked, and our own identity. Each value is still checked by
        // its own caller; this only puts the proofs in one request.
        let mut keys = vec![crate::map::space_key(id)];
        if self.spaces[id].checked_root != Some(self.map_root) {
            keys.extend(self.spaces[id].view.members.iter().map(|(p, _)| crate::map::user_key(&p.username)));
        }
        if self.own_checked_root != Some(self.map_root) {
            keys.push(crate::map::user_key(&self.account.username));
        }
        self.map_values(t, &keys).await?;
        if !self.check_head_in_map(t, id).await? {
            // The map knows newer entries: fetch once more, then give up.
            self.fetch_space(t, id).await?;
            if !self.check_head_in_map(t, id).await? {
                return Err(Error::Proof("the server is holding back newer changes to this space").into());
            }
        }
        self.check_members(t, id).await?;
        let key = self.sync_key();
        let now = (self.config.now)();
        let s = self.spaces.get_mut(id).expect("synced");
        s.synced = key.map(|(n, r, m)| (n, r, m, now));
        Ok(&self.spaces[id].view)
    }

    async fn fetch_space<T: Transport>(&mut self, t: &T, id: &SpaceId) -> Result<()> {
        let (mut from, mut new_raw, mut new_idx) = {
            let s = self.spaces.get(id);
            (s.map(|s| s.view.next_seq).unwrap_or(0), Vec::new(), Vec::new())
        };
        loop {
            let b: api::EntryBatch = fetch(t, &format!("/spaces/{}/entries?from={from}&limit=1000", hex(id))).await?;
            if b.entries.is_empty() {
                break;
            }
            from += b.entries.len() as u64;
            for e in b.entries {
                new_raw.push(e.bytes);
                new_idx.push(e.log_index);
            }
            if from >= b.next_seq {
                break;
            }
        }
        // Only entries under a witnessed checkpoint are used (SEAL-17): an
        // unconfirmed entry could be a private fork that never reaches the
        // log, so it is neither shown nor built on.
        let have_idx = self.spaces.get(id).and_then(|s| s.log_indices.last().copied());
        let mut prev = have_idx;
        for i in &new_idx {
            if prev.is_some_and(|p| *i <= p) {
                return Err(Error::Proof("the server gave this space's entries out of log order").into());
            }
            prev = Some(*i);
        }
        if new_idx.last().is_some_and(|i| self.checkpoint.as_ref().is_none_or(|c| *i >= c.checkpoint.size)) {
            self.refresh_log(t).await?;
        }
        let size = self.checkpoint.as_ref().map(|c| c.checkpoint.size).unwrap_or(0);
        let confirmed = new_idx.partition_point(|i| *i < size);
        new_raw.truncate(confirmed);
        new_idx.truncate(confirmed);
        let reader = self.reader();
        let sync = self.spaces.entry(*id).or_insert_with(|| SpaceSync {
            view: SpaceView::new(*id),
            log_indices: Vec::new(),
            checked_members: BTreeMap::new(),
            stale: Vec::new(),
            checked_root: None,
            synced: None,
        });
        if new_raw.is_empty() {
            return Ok(());
        }
        // Applied to a copy, which replaces the view only once every new
        // entry is proven in the log (SEAL-17): a batch that breaks partway
        // or doesn't prove leaves nothing behind, and the view and its log
        // indices always move together (REV-07).
        let start = sync.view.next_seq as usize;
        let base = sync.view.clone();
        let mut view = base.clone();
        view.apply_entries(&reader, &new_raw)?;
        // An entry that makes a record a member stands only if the log holds
        // exactly that record at the index it names, logged before the entry
        // itself. Facts of the log, so every device decides the same, at any
        // time (SEAL-52, SEAL-53). Others are refused and the batch applied
        // again without them.
        let mut settled = false;
        for _ in 0..MAX_REFUSALS_PER_BATCH {
            let claims: Vec<(u64, IdentityRecord, u64)> = view.claims_since(start as u64).cloned().collect();
            // One batch for the usual case where every claim holds.
            let batch: Vec<(u64, Hash)> = claims.iter().map(|(_, r, i)| (*i, LogLeaf::Identity(r.clone()).leaf_hash())).collect();
            let _ = self.prove(t, &batch).await;
            let mut refused = Vec::new();
            for (seq, rec, idx) in claims {
                let entry_idx = new_idx[(seq as usize) - start];
                if idx >= entry_idx || !self.log_holds(t, idx, &LogLeaf::Identity(rec)).await? {
                    refused.push(seq);
                }
            }
            if refused.is_empty() {
                settled = true;
                break;
            }
            view = base.clone();
            for seq in refused {
                view.reject(seq, "this entry makes someone a member with a record that isn't in the log before it");
            }
            view.apply_entries(&reader, &new_raw)?;
        }
        if !settled {
            return Err(Error::Proof("too many entries in this space name members the log doesn't hold").into());
        }
        let sync = self.spaces.get_mut(id).expect("exists");
        // Possibly added back after a removal: the re-add's wrap holds
        // every epoch's key, so replay the whole history with it, and use
        // the replay only if an accepted entry really added us back
        // (SEAL-46).
        if view.maybe_rejoined {
            view.maybe_rejoined = false;
            let fresh = SpaceSync {
                view: view.restart(),
                log_indices: Vec::new(),
                checked_members: BTreeMap::new(),
                stale: Vec::new(),
                checked_root: None,
                synced: None,
            };
            let old = core::mem::replace(sync, fresh);
            if let Err(e) = Box::pin(self.fetch_space(t, id)).await {
                self.spaces.insert(*id, old);
                return Err(e);
            }
            let s = self.spaces.get_mut(id).expect("exists");
            if !s.view.settle() {
                // Not really added back: keep the old view, now with this
                // batch (the replay just proved every entry of it).
                let mut old = old;
                old.view = view;
                old.log_indices.extend(new_idx);
                *s = old;
            }
            return Ok(());
        }
        if view.next_seq as usize != start + new_idx.len() {
            return Err(Error::Proof("the space's entries did not all apply").into());
        }
        let leaves: Vec<(u64, Hash)> = (start..view.entry_hashes.len())
            .map(|seq| {
                let leaf = LogLeaf::Entry { space: *id, seq: seq as u64, entry_hash: view.entry_hashes[seq], epoch: view.entry_epochs[seq] }.leaf_hash();
                (new_idx[seq - start], leaf)
            })
            .collect();
        self.prove(t, &leaves).await?;
        if leaves.iter().any(|(i, h)| self.proven.get(i) != Some(h)) {
            return Err(Error::Proof("an entry is not in the witnessed log").into());
        }
        let s = self.spaces.get_mut(id).expect("exists");
        s.view = view;
        s.log_indices.extend(new_idx);
        Ok(())
    }

    /// The witnessed map holds each space's newest entry. A server that hides
    /// entries (say, a removal) or forks the space is caught here.
    /// Returns false if the map knows entries this device hasn't fetched.
    async fn check_head_in_map<T: Transport>(&mut self, t: &T, id: &SpaceId) -> Result<bool> {
        let [v] = <[Option<MapValue>; 1]>::try_from(self.map_values(t, &[crate::map::space_key(id)]).await?).expect("one key");
        let s = &self.spaces[id];
        let size = self.checkpoint.as_ref().map(|c| c.checkpoint.size).unwrap_or(0);
        let have = s.view.next_seq;
        // Every entry this device holds is confirmed, so the map must end
        // exactly where the view ends.
        match v {
            None if have == 0 => {}
            None => {
                return Err(Error::Proof("the server shows entries that the witnessed map does not have").into());
            }
            Some(MapValue::Space { next_seq, head, last_epoch }) => {
                if next_seq == 0 {
                    return Err(Error::Proof("the map holds an empty space").into());
                }
                if next_seq > have {
                    return Ok(false);
                }
                let m = (next_seq - 1) as usize;
                if next_seq < have || s.view.entry_hashes[m] != head || s.view.entry_epochs[m] != last_epoch || s.log_indices[m] >= size {
                    return Err(Error::Proof("this space's history differs from the witnessed one").into());
                }
            }
            Some(_) => return Err(Error::Proof("the map holds the wrong kind of value").into()),
        }
        // And it must extend what this device saw at its last sign-in.
        if let Some((n, h)) = self.pinned_heads.get(id).copied() {
            if have < n || s.view.entry_hashes[(n - 1) as usize] != h {
                return Err(Error::Proof("this space went back to an older or different history since your last visit").into());
            }
            self.pinned_heads.remove(id);
        }
        Ok(true)
    }

    /// Every member's identity must be a logged version for that username:
    /// the current one, or an older one with other keys (then the member is
    /// stale, and an owner replaces them on the next `sync_all`).
    async fn check_members<T: Transport>(&mut self, t: &T, id: &SpaceId) -> Result<()> {
        let members: Vec<PublicIdentity> = self.spaces[id].view.members.iter().map(|(p, _)| p.clone()).collect();
        // When the map moved, one batched proof says whose identity changed
        // since we checked them; only those are looked at again.
        if self.spaces[id].checked_root != Some(self.map_root) {
            let keys: Vec<Hash> = members.iter().map(|m| crate::map::user_key(&m.username)).collect();
            let vals = self.map_values(t, &keys).await?;
            let s = self.spaces.get_mut(id).expect("exists");
            for (m, v) in members.iter().zip(vals) {
                let current = matches!(v, Some(MapValue::User { version, .. }) if version == m.version);
                if !current {
                    s.checked_members.remove(&m.sign_pk);
                }
            }
            s.checked_root = Some(self.map_root);
        }
        for m in members {
            if self.spaces[id].checked_members.contains_key(&m.sign_pk) {
                continue;
            }
            let rec = if m.username == self.account.username {
                self.account.record.clone()
            } else {
                // Pin the version this space shows before looking up the
                // current one, so a later change is reported in
                // key_changes even for members someone else added.
                // Only a record proven to be in the log: whoever added the
                // member wrote it (SEAL-45).
                if !self.contacts.contains_key(&m.username) {
                    let shown = self.spaces[id].view.member_record(&m.sign_pk).cloned();
                    let idx = self.spaces[id].view.log_indices.get(&m.sign_pk).copied();
                    if let (Some(r), Some(i)) = (shown, idx) {
                        let leaf = LogLeaf::Identity(r.clone()).leaf_hash();
                        // A proof that doesn't fit means the log holds
                        // something else there: then nothing is pinned, and
                        // the record is judged against the log below (F3).
                        let _ = self.prove(t, &[(i, leaf)]).await;
                        if self.proven.get(&i) == Some(&leaf) {
                            self.contacts.insert(m.username.clone(), r);
                        }
                    }
                }
                self.lookup(t, &m.username).await?
            };
            let same_keys = rec.identity.sign_pk == m.sign_pk && rec.identity.kem_pk == m.kem_pk;
            let stale = if rec.identity == m {
                false
            } else if m.version >= rec.identity.version {
                return Err(ClientError::KeyChanged { username: m.username });
            } else {
                let old = self.lookup_version(t, &m.username, m.version).await?;
                if old.identity != m {
                    return Err(ClientError::KeyChanged { username: m.username });
                }
                !same_keys
            };
            let s = self.spaces.get_mut(id).expect("exists");
            s.checked_members.insert(m.sign_pk, true);
            if stale && m.username != self.account.username && !s.stale.iter().any(|(pk, _)| *pk == m.sign_pk) {
                s.stale.push((m.sign_pk, m.username.clone()));
            }
        }
        Ok(())
    }

    /// Our own version still waiting to be logged, and since when: save it
    /// with the trust state, so a reload doesn't restart the deadline.
    pub fn own_pending(&self) -> Option<(u64, u64)> {
        self.own_pending_since
    }

    /// Loads what [`Session::own_pending`] saved. Only an earlier time for
    /// the current version is taken.
    pub fn restore_own_pending(&mut self, (version, since): (u64, u64)) {
        let now = (self.config.now)();
        if version == self.account.record.identity.version && since <= now && self.own_pending_since.is_none_or(|(v, s)| v != version || since < s) {
            self.own_pending_since = Some((version, since));
        }
    }

    /// Why a space failed its checks at the last [`Session::sync_all`], if it did.
    pub fn space_error(&self, id: &SpaceId) -> Option<&ClientError> {
        self.space_errors.get(id)
    }

    /// Every space failing its checks, including ones never synced cleanly
    /// (they have no view, so [`Session::spaces`] can't list them).
    pub fn broken_spaces(&self) -> impl Iterator<Item = (&SpaceId, &ClientError)> {
        self.space_errors.iter()
    }

    /// Whether a signing key is one of this account's, current or earlier.
    pub fn is_my_key(&self, pk: &[u8; 32]) -> bool {
        self.reader().is_mine(pk)
    }

    /// True only for this account's own personal space: created as personal
    /// by this account, and this account its only member (no one else can
    /// be added to it). Anyone can mark a space they make as personal and
    /// list us in the server's access list; this is what the screens must
    /// use, never the flag alone (REV-01).
    pub fn is_personal(&self, id: &SpaceId) -> bool {
        self.space(id).is_some_and(|v| {
            v.personal
                && v.access_ended_at.is_none()
                && v.members.len() == 1
                && v.members[0].0.username == self.account.username
                && self.reader().is_mine(&v.members[0].0.sign_pk)
        })
    }

    /// None for a space that failed its checks ([`Session::space_error`]).
    pub fn space(&self, id: &SpaceId) -> Option<&SpaceView> {
        self.usable(id).ok()
    }

    /// Spaces whose last sync checked out; see [`Session::broken_spaces`].
    pub fn spaces(&self) -> impl Iterator<Item = &SpaceView> {
        self.spaces.iter().filter(|(id, _)| !self.space_errors.contains_key(*id)).map(|(_, s)| &s.view)
    }

    /// How much of a space the witnesses have confirmed.
    pub fn space_status(&self, id: &SpaceId) -> Option<TrustStatus> {
        let s = self.spaces.get(id)?;
        let cp = self.checkpoint.as_ref();
        let confirmed = s
            .view
            .entry_hashes
            .iter()
            .enumerate()
            .filter(|(seq, h)| {
                let idx = s.log_indices[*seq];
                self.proven.get(&idx) == Some(&LogLeaf::Entry { space: *id, seq: *seq as u64, entry_hash: **h, epoch: s.view.entry_epochs[*seq] }.leaf_hash())
            })
            .count() as u64;
        Some(TrustStatus {
            confirmed,
            pending: s.view.entry_hashes.len() as u64 - confirmed,
            witnessed_at: cp.map(|c| c.witnessed_at).unwrap_or(0),
            witnesses: cp.map(|c| c.witnesses.clone()).unwrap_or_default(),
        })
    }

    /// Writes one entry, retrying (after re-syncing) if someone else wrote first.
    async fn append<T: Transport>(
        &mut self,
        t: &T,
        id: &SpaceId,
        mut make: impl FnMut(&SpaceView, &Account) -> core::result::Result<(SignedEntry, Option<AclChange>), ClientError>,
    ) -> Result<u64> {
        for attempt in 0..4 {
            // Someone wrote first (409): fetch for real before trying again.
            if attempt == 0 {
                self.sync_space(t, id).await?;
            } else {
                self.sync_space_fresh(t, id).await?;
            }
            // The view we write from must rest on a recent checkpoint (SEAL-50).
            if self.fresh_for_write(t).await? {
                self.sync_space_fresh(t, id).await?;
                if !self.write_fresh() {
                    return Err(Self::stale_for_write());
                }
            }
            let view = &self.spaces[id].view;
            if view.access_ended_at.is_some() {
                return Err(ClientError::NotAllowed { code: "access_ended", message: "You no longer have access to this space." });
            }
            let (entry, acl) = make(view, &self.account)?;
            let seq = entry.header.seq;
            let req = api::AppendEntry { entry: entry.encode(), acl };
            match call::<_, _, api::AppendResult>(t, &format!("/spaces/{}/entries", hex(id)), &req).await {
                Ok(r) => {
                    // The server answers once a witnessed checkpoint covers
                    // the entry, so it must now be confirmed, exactly as we
                    // wrote it.
                    self.sync_space_fresh(t, id).await?;
                    let v = &self.spaces[id].view;
                    if v.entry_hashes.get(seq as usize) != Some(&entry.hash()) {
                        return Err(Error::Proof("the witnesses have not confirmed our change; it may not have been saved").into());
                    }
                    if let Some(p) = v.problems.iter().find(|p| p.seq == seq) {
                        return Err(ClientError::Check(Error::Policy(p.reason.clone())));
                    }
                    return Ok(r.seq);
                }
                Err(ClientError::Server { status: 409, .. }) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(ClientError::Server { status: 409, code: "busy".into(), message: "Others are changing this space right now. Try again.".into() })
    }

    /// The keyring for writing at the current epoch: needs its real key.
    /// Key changes use [`SpaceView::keyring_with_gaps`] instead, so an owner
    /// missing a key (SEAL-48) can still move everyone to a new one.
    fn keyring(view: &SpaceView) -> Result<space::Keyring> {
        if !view.has_key(view.epoch) {
            return Err(ClientError::NotAllowed {
                code: "no_keys",
                message: "This device doesn't have this space's current key. An owner needs to change the keys.",
            });
        }
        Ok(view.keyring_with_gaps())
    }

    fn require(view: &SpaceView, me: &[u8; 32], need_owner: bool) -> Result<()> {
        match view.role_of(me) {
            Some(Role::Owner) => Ok(()),
            Some(Role::Editor) if !need_owner => Ok(()),
            Some(_) if need_owner => Err(ClientError::NotAllowed { code: "owner_only", message: "Only owners can do that." }),
            Some(_) => Err(ClientError::NotAllowed { code: "view_only", message: "You can only view this space." }),
            None => Err(ClientError::NotAllowed { code: "not_member", message: "You are not a member of this space." }),
        }
    }

    pub async fn create_space<T: Transport>(&mut self, t: &T, name: &str) -> Result<SpaceId> {
        let (e, _) = space::create_space(&self.account, name, false)?;
        let id = e.header.space;
        let _: api::AppendResult = call(t, &format!("/spaces/{}/entries", hex(&id)), &api::AppendEntry { entry: e.encode(), acl: None }).await?;
        self.sync_space(t, &id).await?;
        Ok(id)
    }

    async fn content<T: Transport>(&mut self, t: &T, id: &SpaceId, op: ContentOp) -> Result<u64> {
        self.append(t, id, |v, a| {
            Self::require(v, &a.sign_pk(), false)?;
            let ring = Self::keyring(v)?;
            Ok((v.writer(a, &ring).op(&Op::Content(op.clone()))?, None))
        })
        .await
    }

    pub async fn new_folder<T: Transport>(&mut self, t: &T, id: &SpaceId, parent: Option<NodeId>, name: &str) -> Result<NodeId> {
        space::check_name(name)?;
        let node: NodeId = crypto::random();
        self.content(t, id, ContentOp::NewFolder { id: node, parent: parent.map(Parent), name: name.into() }).await?;
        Ok(node)
    }

    pub async fn rename<T: Transport>(&mut self, t: &T, id: &SpaceId, node: NodeId, name: &str) -> Result<()> {
        space::check_name(name)?;
        self.content(t, id, ContentOp::Rename { id: node, name: name.into() }).await.map(|_| ())
    }

    pub async fn move_node<T: Transport>(&mut self, t: &T, id: &SpaceId, node: NodeId, parent: Option<NodeId>) -> Result<()> {
        self.content(t, id, ContentOp::Move { id: node, parent: parent.map(Parent) }).await.map(|_| ())
    }

    pub async fn trash<T: Transport>(&mut self, t: &T, id: &SpaceId, node: NodeId) -> Result<()> {
        self.content(t, id, ContentOp::Trash { id: node }).await.map(|_| ())
    }

    pub async fn restore<T: Transport>(&mut self, t: &T, id: &SpaceId, node: NodeId) -> Result<()> {
        self.content(t, id, ContentOp::Restore { id: node }).await.map(|_| ())
    }

    /// Deletes a trashed item for good, then (owners only) its chunks.
    pub async fn purge<T: Transport>(&mut self, t: &T, id: &SpaceId, node: NodeId) -> Result<()> {
        let before = self.space(id).map(|v| v.live_blobs()).unwrap_or_default();
        self.content(t, id, ContentOp::Purge { id: node }).await?;
        let v = &self.spaces[id].view;
        if v.role_of(&self.account.sign_pk()) == Some(Role::Owner) {
            let after = v.live_blobs();
            for b in before.difference(&after) {
                // Best effort: a chunk left behind costs space, not secrecy.
                let _ = t.delete(&format!("/spaces/{}/blobs/{}", hex(id), hex(b))).await;
            }
        }
        Ok(())
    }

    // ----- sharing an item ---------------------------------------------------

    /// Sends a batch (or a single change) of content changes.
    pub async fn content_batch<T: Transport>(&mut self, t: &T, id: &SpaceId, ops: Vec<ContentOp>) -> Result<()> {
        for op in space::into_batches(ops) {
            self.content(t, id, op).await?;
        }
        Ok(())
    }

    /// Copies chunks this account may read in `from` into `to` on the
    /// server, without downloading them.
    pub async fn copy_blobs<T: Transport>(&self, t: &T, from: &SpaceId, to: &SpaceId, blobs: &BTreeSet<Hash>) -> Result<()> {
        let all: Vec<api::Blob32> = blobs.iter().map(|b| api::Blob32(*b)).collect();
        for part in all.chunks(api::MAX_COPY_BLOBS) {
            let _: api::CopyBlobsResult = call(t, &format!("/spaces/{}/blobs/copy", hex(to)), &api::CopyBlobs { from: *from, blobs: part.to_vec() }).await?;
        }
        Ok(())
    }

    /// Shares an item of the personal space: it becomes the one item of a
    /// new space (only this account in it, for now), and a link takes its
    /// place, so it stays where it was. File keys and chunks are reused, so
    /// nothing is encrypted or uploaded again; the new space has its own
    /// keys and history, which is what members get. Items in its trash stay
    /// in the personal space's trash. Returns the new space and the item's
    /// id there.
    pub async fn share_item<T: Transport>(&mut self, t: &T, personal: &SpaceId, node: NodeId) -> Result<(SpaceId, NodeId)> {
        if !self.is_personal(personal) {
            return Err(ClientError::NotAllowed { code: "not_personal", message: "Only items in your own files can be shared this way." });
        }
        self.sync_space(t, personal).await?;
        let v = &self.spaces[personal].view;
        let n = v.nodes.get(&node).filter(|_| !v.is_hidden(&node)).ok_or(ClientError::NotFound)?.clone();
        if matches!(n.kind, NodeKind::Link { .. }) {
            return Err(ClientError::NotAllowed { code: "already_shared", message: "This is already shared." });
        }
        let holds_shared = |_| ClientError::NotAllowed { code: "holds_shared", message: "Something inside is already shared." };
        let plan = space::copy_plan(v, node, None, &n.name, false).map_err(holds_shared)?;

        // Trashed items inside it stay behind, in the trash, at the top
        // (where restoring something whose folder is gone puts it anyway).
        let mut keep: Vec<space::CopyPlan> = Vec::new();
        let mut taken = BTreeSet::new();
        if n.parent.is_none() {
            taken.insert(n.name.to_lowercase());
        }
        let mut stack = vec![node];
        while let Some(f) = stack.pop() {
            for c in v.children(Some(f)) {
                if c.trashed {
                    let name = space::free_name(v, None, &c.name, &taken);
                    let mut p = space::copy_plan(v, c.id, None, &name, true).map_err(holds_shared)?;
                    p.ops.push(ContentOp::Trash { id: p.top });
                    keep.push(p);
                } else if c.kind == NodeKind::Folder {
                    stack.push(c.id);
                }
            }
        }

        // 1. The new space, its content, its chunks.
        let (e, _) = space::create_space(&self.account, &n.name, false)?;
        let sid = e.header.space;
        let _: api::AppendResult = call(t, &format!("/spaces/{}/entries", hex(&sid)), &api::AppendEntry { entry: e.encode(), acl: None }).await?;
        self.sync_space(t, &sid).await?;
        let filled = async {
            self.copy_blobs(t, personal, &sid, &plan.blobs).await?;
            self.content_batch(t, &sid, plan.ops.clone()).await
        }
        .await;
        if let Err(e) = filled {
            // Best effort: the empty space shows nowhere; its chunks cost space.
            for b in &plan.blobs {
                let _ = t.delete(&format!("/spaces/{}/blobs/{}", hex(&sid), hex(b))).await;
            }
            return Err(e);
        }

        // 2. In one change, the item goes and the link comes in its place.
        let link: NodeId = crypto::random();
        self.content(
            t,
            personal,
            ContentOp::Batch(vec![
                ContentOp::Trash { id: node },
                ContentOp::Link { id: link, parent: n.parent.map(Parent), name: n.name.clone(), space: sid, node: plan.top },
            ]),
        )
        .await?;

        // 3. Its trashed items back in the trash, then the old copy gone.
        let mut rest: Vec<ContentOp> = keep.into_iter().flat_map(|p| p.ops).collect();
        rest.push(ContentOp::Purge { id: node });
        let before = self.spaces[personal].view.live_blobs();
        self.content_batch(t, personal, rest).await?;
        let after = self.spaces[personal].view.live_blobs();
        for b in before.difference(&after) {
            let _ = t.delete(&format!("/spaces/{}/blobs/{}", hex(personal), hex(b))).await;
        }
        Ok((sid, plan.top))
    }

    // ----- files ----------------------------------------------------------

    /// Starts an upload of `size` bytes; feed chunks of [`CHUNK_SIZE`] to
    /// [`Session::upload_chunk`], then call [`Session::finish_upload`]
    /// (which sends any padding-only chunks still due).
    pub fn begin_upload(&self, size: u64) -> Result<Encryptor> {
        Ok(Encryptor::new(size)?)
    }

    pub async fn upload_chunk<T: Transport>(&self, t: &T, id: &SpaceId, enc: &mut Encryptor, data: &[u8]) -> Result<()> {
        let (blob, ct) = enc.next_chunk(data)?;
        t.put(&format!("/spaces/{}/blobs/{}", hex(id), hex(&blob)), ct).await?;
        Ok(())
    }

    /// Records the uploaded file (or a new version of `existing`).
    pub async fn finish_upload<T: Transport>(
        &mut self,
        t: &T,
        id: &SpaceId,
        parent: Option<NodeId>,
        name: &str,
        existing: Option<NodeId>,
        enc: Encryptor,
        mime: &str,
        modified: u64,
    ) -> Result<NodeId> {
        space::check_name(name)?;
        let mut enc = enc;
        // Padding-only chunks not sent yet (see content::padded_size).
        while let Some(b) = enc.next_padding() {
            let (blob, ct) = b?;
            t.put(&format!("/spaces/{}/blobs/{}", hex(id), hex(&blob)), ct).await?;
        }
        let version = enc.finish(mime, modified)?;
        let node = existing.unwrap_or_else(crypto::random);
        self.content(t, id, ContentOp::PutFile { id: node, parent: parent.map(Parent), name: name.into(), version }).await?;
        Ok(node)
    }

    /// Uploads a whole file held in memory.
    pub async fn upload<T: Transport>(
        &mut self,
        t: &T,
        id: &SpaceId,
        parent: Option<NodeId>,
        name: &str,
        mime: &str,
        modified: u64,
        data: &[u8],
    ) -> Result<NodeId> {
        let mut enc = self.begin_upload(data.len() as u64)?;
        for part in data.chunks(CHUNK_SIZE) {
            self.upload_chunk(t, id, &mut enc, part).await?;
        }
        self.finish_upload(t, id, parent, name, None, enc, mime, modified).await
    }

    /// The newest version of a file, as checked from the log.
    pub fn file_version(&self, id: &SpaceId, node: &NodeId, version: Option<usize>) -> Result<FileVersion> {
        let v = self.usable(id)?;
        let n = v.nodes.get(node).ok_or(ClientError::NotFound)?;
        let NodeKind::File(vs) = &n.kind else {
            return Err(ClientError::NotFound);
        };
        let i = version.unwrap_or(vs.len() - 1);
        Ok(vs.get(i).ok_or(ClientError::NotFound)?.version.clone())
    }

    /// Downloads chunk by chunk, calling `sink` with each checked piece.
    /// Nothing reaches `sink` that failed its checks; the final whole-file
    /// check runs before this returns Ok.
    pub async fn download<T: Transport>(&self, t: &T, id: &SpaceId, version: &FileVersion, mut sink: impl FnMut(Vec<u8>)) -> Result<()> {
        self.usable(id)?;
        let mut dec = Decryptor::new(version)?;
        while let Some(blob) = dec.next_blob() {
            let bytes = t.get(&format!("/spaces/{}/blobs/{}", hex(id), hex(&blob))).await?;
            sink(dec.next_chunk(&bytes)?);
        }
        dec.finish()?;
        Ok(())
    }

    // ----- sharing ----------------------------------------------------------

    pub async fn share<T: Transport>(&mut self, t: &T, id: &SpaceId, username: &str, role: Role) -> Result<()> {
        if self.space(id).is_some_and(|v| v.personal) {
            return Err(ClientError::NotAllowed {
                code: "personal_not_shareable",
                message: "Your personal space can't be shared. Make a shared space instead.",
            });
        }
        // The person's current keys, not ones from before a rotation (F2).
        self.fresh_for_write(t).await?;
        let (rec, log_index) = self.lookup_proven(t, username).await?;
        let user = username.to_string();
        self.append(t, id, |v, a| {
            Self::require(v, &a.sign_pk(), true)?;
            if v.role_of(&rec.identity.sign_pk).is_some() {
                return Err(ClientError::NotAllowed { code: "already_member", message: "They are already a member." });
            }
            let ring = Self::keyring(v)?;
            let e = v.writer(a, &ring).add_member(&rec, role, log_index)?;
            Ok((e, Some(AclChange::Add { username: user.clone(), role })))
        })
        .await?;
        Ok(())
    }

    pub async fn set_role<T: Transport>(&mut self, t: &T, id: &SpaceId, username: &str, role: Role) -> Result<()> {
        let user = username.to_string();
        self.append(t, id, |v, a| {
            Self::require(v, &a.sign_pk(), true)?;
            let (p, _) = v.members.iter().find(|(p, _)| p.username == user).ok_or(ClientError::NotFound)?;
            let ring = Self::keyring(v)?;
            let e = v.writer(a, &ring).op(&Op::SetRole { member: p.sign_pk, role })?;
            Ok((e, Some(AclChange::SetRole { username: user.clone(), role })))
        })
        .await?;
        Ok(())
    }

    /// Removes someone and moves everyone else to a new key at once.
    pub async fn remove_member<T: Transport>(&mut self, t: &T, id: &SpaceId, username: &str) -> Result<()> {
        let user = username.to_string();
        self.append(t, id, |v, a| {
            Self::require(v, &a.sign_pk(), true)?;
            let (gone, _) = v.members.iter().find(|(p, _)| p.username == user).ok_or(ClientError::NotFound)?;
            if gone.sign_pk == a.sign_pk() {
                return Err(ClientError::NotAllowed { code: "no_self_removal", message: "Ask another owner to remove you." });
            }
            let rest: Vec<&PublicIdentity> = v.members.iter().filter(|(p, _)| p.sign_pk != gone.sign_pk).map(|(p, _)| p).collect();
            let ring = v.keyring_with_gaps();
            let (e, _) = v.writer(a, &ring).remove_member(&gone.sign_pk, &rest)?;
            Ok((e, Some(AclChange::Remove { username: user.clone() })))
        })
        .await?;
        Ok(())
    }

    pub async fn rename_space<T: Transport>(&mut self, t: &T, id: &SpaceId, name: &str) -> Result<()> {
        space::check_name(name)?;
        let name = name.to_string();
        self.append(t, id, |v, a| {
            Self::require(v, &a.sign_pk(), true)?;
            let ring = Self::keyring(v)?;
            Ok((v.writer(a, &ring).op(&Op::Rename { name: name.clone() })?, None))
        })
        .await?;
        Ok(())
    }

    /// Public identity of a member, for showing safety numbers.
    pub fn member_identity(&self, id: &SpaceId, sign_pk: &[u8; 32]) -> Option<&IdentityRecord> {
        self.space(id)?.identity(sign_pk)
    }

    /// Username for a signing key, from any space this device knows.
    pub fn username_of(&self, sign_pk: &[u8; 32]) -> Option<&str> {
        self.spaces.values().find_map(|s| s.view.identity(sign_pk)).map(|r| r.identity.username.as_str())
    }
}

/// Password rules. Whoever runs the server holds what's needed to guess
/// passwords offline (as with any password-based end-to-end encryption),
/// so a password must resist that: at least 12 characters and an estimated
/// 10^10 guesses or more (zxcvbn score 4), with Argon2id (64 MiB) per guess.
pub fn check_password(p: &str, username: &str) -> Result<()> {
    if p.chars().count() < 12 {
        return Err(ClientError::NotAllowed { code: "password_too_short", message: "Use at least 12 characters. A short sentence works well." });
    }
    if p.len() > 1024 {
        return Err(ClientError::NotAllowed { code: "password_too_long", message: "That password is too long." });
    }
    if zxcvbn::zxcvbn(p, &[username, "sealstone"]).score() < zxcvbn::Score::Four {
        return Err(ClientError::NotAllowed { code: "password_weak", message: "That password is too easy to guess. Add a few uncommon words." });
    }
    Ok(())
}
