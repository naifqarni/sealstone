//! Everything a device does, in one place, behind a [`Transport`] the app
//! provides (fetch in the browser, reqwest or an in-process router in tests).
//!
//! Rule of this module: nothing the server says is believed until it is
//! checked. Identities and entries must be in the witnessed transparency
//! log; entries must chain and pass the space rules; files must decrypt and
//! match their signed hashes.

use std::collections::BTreeMap;

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration, ClientRegistrationFinishParameters, CredentialResponse,
    RegistrationResponse,
};

use crate::account::{self, BundleKind, RecoveryCode, SealedBundle};
use crate::api::{self, AclChange, LogLeaf};
use crate::auth::{self, ActiveSuite as Suite};
use crate::content::{Decryptor, Encryptor, CHUNK_SIZE};
use crate::crypto::{self, Hash, SecretKey};
use crate::fixed;
use crate::identity::{Account, IdentityRecord, PublicIdentity};
use crate::merkle;
use crate::note::{TrustPolicy, VerifiedCheckpoint};
use crate::space::{self, ContentOp, FileVersion, NodeId, NodeKind, Op, Parent, Role, SignedEntry, SpaceId, SpaceView};
use crate::Error;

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

async fn call<T: Transport, Req: serde::Serialize, Resp: serde::de::DeserializeOwned + serde::Serialize>(
    t: &T,
    path: &str,
    req: &Req,
) -> Result<Resp> {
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
    pub personal_space: SpaceId,
    pub session_id: [u8; 16],
    pub expires_at: u64,
    identity_log_index: u64,
    /// Key that opens the password-sealed bundle; kept so the device can
    /// stay unlocked across reloads (see [`Session::local_unlock`]).
    bundle_key: SecretKey,
    unlock_secret: [u8; 32],
    checkpoint: Option<VerifiedCheckpoint>,
    spaces: BTreeMap<SpaceId, SpaceSync>,
    /// People whose keys this device has seen, by username (pinned).
    contacts: BTreeMap<String, IdentityRecord>,
    /// Leaf hashes already proven to be in the log, by index.
    proven: BTreeMap<u64, Hash>,
}

struct SpaceSync {
    view: SpaceView,
    /// Log index of each entry, by seq.
    log_indices: Vec<u64>,
    /// Identities of members already checked against the log.
    checked_members: BTreeMap<[u8; 32], bool>,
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

/// What signing up returns: the session, and the recovery code to show once.
pub struct Signup {
    pub session: Session,
    pub recovery_code: RecoveryCode,
}

impl Session {
    // ----- sign-up, sign-in, resume -------------------------------------

    pub async fn signup<T: Transport>(t: &T, config: ClientConfig, username: &str, password: &str, invite: Option<String>, now: u64) -> Result<Signup> {
        check_password(password, username)?;
        let (acct, secrets) = Account::create(username, now)?;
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
        let bundle_key = auth::bundle_key_from_export(&fin.export_key, username);
        let recovery_code = RecoveryCode::generate();
        let (personal, _ring) = space::create_space(&acct, "My files", true)?;
        let req = api::SignupFinish {
            username: username.into(),
            invite,
            registration_upload: fin.message.serialize().to_vec(),
            identity: acct.record.clone(),
            password_bundle: account::seal_bundle(&secrets, &bundle_key, username, BundleKind::Password),
            recovery_bundle: account::seal_bundle(&secrets, &recovery_code.bundle_key(username)?, username, BundleKind::Recovery),
            personal_space: personal.encode(),
        };
        let info: api::SessionInfo = call(t, "/signup/finish", &req).await?;
        if info.identity != acct.record || info.personal_space != personal.header.space {
            return Err(Error::Invalid("the server changed the new account").into());
        }
        let session = Session::from_info(config, acct, info, bundle_key);
        Ok(Signup { session, recovery_code })
    }

    pub async fn login<T: Transport>(t: &T, config: ClientConfig, username: &str, password: &str) -> Result<Session> {
        crate::identity::check_username(username).map_err(|_| ClientError::WrongPassword)?;
        let mut rng = auth::rng();
        let start = ClientLogin::<Suite>::start(&mut rng, password.as_bytes()).map_err(|_| Error::Invalid("password could not be processed"))?;
        let resp: api::LoginStartResponse =
            call(t, "/login/start", &api::LoginStart { username: username.into(), credential_request: start.message.serialize().to_vec() }).await?;
        let cr = CredentialResponse::<Suite>::deserialize(&resp.credential_response).map_err(|_| Error::Malformed("credential response"))?;
        let fin = start
            .state
            .finish(
                &mut rng,
                password.as_bytes(),
                cr,
                ClientLoginFinishParameters::new(Some(auth::CONTEXT), auth::identifiers(username, config.server_id()), None),
            )
            .map_err(|_| ClientError::WrongPassword)?;
        let info: api::SessionInfo =
            call(t, "/login/finish", &api::LoginFinish { login_id: resp.login_id, credential_finalization: fin.message.serialize().to_vec() }).await?;
        let bundle_key = auth::bundle_key_from_export(&fin.export_key, username);
        Self::unlock(config, info, bundle_key, username)
    }

    fn unlock(config: ClientConfig, info: api::SessionInfo, bundle_key: SecretKey, username: &str) -> Result<Session> {
        if info.identity.identity.username != username {
            return Err(Error::Invalid("the server returned someone else's account").into());
        }
        let secrets = account::open_bundle(&info.password_bundle, &bundle_key, username, BundleKind::Password)?;
        // The keys must match the published identity, or the server swapped one.
        let acct = Account::from_secrets(info.identity.identity.clone(), &secrets)?;
        Ok(Session::from_info(config, acct, info, bundle_key))
    }

    fn from_info(config: ClientConfig, account: Account, info: api::SessionInfo, bundle_key: SecretKey) -> Session {
        let mut contacts = BTreeMap::new();
        contacts.insert(account.username.clone(), account.record.clone());
        Session {
            config,
            account,
            personal_space: info.personal_space,
            session_id: info.session_id,
            expires_at: info.expires_at,
            identity_log_index: info.identity_log_index,
            bundle_key,
            unlock_secret: info.unlock_secret,
            checkpoint: None,
            spaces: BTreeMap::new(),
            contacts,
            proven: BTreeMap::new(),
        }
    }

    /// Bytes the app may keep in `sessionStorage` to reopen the account after
    /// a reload. Useless without this session's server-held unlock secret.
    pub fn local_unlock(&self) -> Vec<u8> {
        let k = SecretKey::from_bytes(self.unlock_secret).derive("sealstone/v1/local-unlock", &[&self.session_id]);
        let mut v = self.account.username.as_bytes().to_vec();
        v.push(0);
        v.extend_from_slice(&crypto::seal(&k, self.bundle_key.as_bytes(), self.account.username.as_bytes()));
        v
    }

    /// Reopens the account after a reload, from [`Session::local_unlock`].
    pub async fn resume<T: Transport>(t: &T, config: ClientConfig, local: &[u8]) -> Result<Session> {
        let split = local.iter().position(|&b| b == 0).ok_or(Error::Malformed("local unlock"))?;
        let username = core::str::from_utf8(&local[..split]).map_err(|_| Error::Malformed("local unlock"))?.to_string();
        let info: api::SessionInfo = fetch(t, "/session").await?;
        let k = SecretKey::from_bytes(info.unlock_secret).derive("sealstone/v1/local-unlock", &[&info.session_id]);
        let raw = crypto::open(&k, &local[split + 1..], username.as_bytes())?;
        let bundle_key = SecretKey::from_bytes(raw.try_into().map_err(|_| Error::Malformed("local unlock"))?);
        Self::unlock(config, info, bundle_key, &username)
    }

    pub async fn logout<T: Transport>(self, t: &T) -> Result<()> {
        t.post("/logout", Vec::new()).await?;
        Ok(())
    }

    pub fn username(&self) -> &str {
        &self.account.username
    }

    pub fn safety_number(&self) -> String {
        self.account.record.safety_number()
    }

    // ----- password and recovery ------------------------------------------

    /// Changes the password (keys stay the same). With `new_recovery`, also
    /// replaces the recovery code and returns the new one.
    pub async fn change_password<T: Transport>(&mut self, t: &T, current_password: &str, new_password: &str, new_recovery: bool) -> Result<Option<RecoveryCode>> {
        check_password(new_password, &self.account.username)?;
        let user = self.account.username.clone();
        let challenge = self.reauth(t, current_password).await?;
        let (upload, export) = self.register(t, &user, new_password, &challenge, "password-start", "/password/start").await?;
        let bundle_key = auth::bundle_key_from_export(&export, &user);
        let secrets = self.secrets();
        let password_bundle = account::seal_bundle(&secrets, &bundle_key, &user, BundleKind::Password);
        let code = new_recovery.then(RecoveryCode::generate);
        let recovery_bundle = match &code {
            Some(c) => Some(account::seal_bundle(&secrets, &c.bundle_key(&user)?, &user, BundleKind::Recovery)),
            None => None,
        };
        let payload = fixed::encode(&(&upload, &password_bundle, &recovery_bundle));
        let signature = api::account_proof(&self.account.signing, &user, &challenge, "password-finish", &payload);
        let _: () = call(t, "/password/finish", &api::PasswordFinish { challenge, registration_upload: upload, password_bundle, recovery_bundle, signature }).await?;
        self.bundle_key = bundle_key;
        Ok(code)
    }

    /// Re-checks the current password (OPAQUE, no new session) and returns
    /// a single-use challenge for a sensitive change.
    pub async fn reauth<T: Transport>(&self, t: &T, password: &str) -> Result<[u8; 32]> {
        let user = &self.account.username;
        let mut rng = auth::rng();
        let start = ClientLogin::<Suite>::start(&mut rng, password.as_bytes()).map_err(|_| Error::Invalid("password could not be processed"))?;
        let resp: api::LoginStartResponse = call(t, "/reauth/start", &api::LoginStart { username: user.clone(), credential_request: start.message.serialize().to_vec() }).await?;
        let cr = CredentialResponse::<Suite>::deserialize(&resp.credential_response).map_err(|_| Error::Malformed("credential response"))?;
        let fin = start
            .state
            .finish(&mut rng, password.as_bytes(), cr, ClientLoginFinishParameters::new(Some(auth::CONTEXT), auth::identifiers(user, self.config.server_id()), None))
            .map_err(|_| ClientError::WrongPassword)?;
        let api::Challenge { challenge } =
            call(t, "/reauth/finish", &api::LoginFinish { login_id: resp.login_id, credential_finalization: fin.message.serialize().to_vec() }).await?;
        Ok(challenge)
    }

    async fn register<T: Transport>(&self, t: &T, user: &str, password: &str, challenge: &[u8; 32], step: &str, path: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut rng = auth::rng();
        let start = ClientRegistration::<Suite>::start(&mut rng, password.as_bytes()).map_err(|_| Error::Invalid("password could not be processed"))?;
        let request = start.message.serialize().to_vec();
        let signature = api::account_proof(&self.account.signing, user, challenge, step, &request);
        let resp: api::OpaqueResponse = if step == "password-start" {
            call(t, path, &api::PasswordStart { challenge: *challenge, registration_request: request, signature }).await?
        } else {
            call(t, path, &api::RecoveryRegisterStart { username: user.into(), challenge: *challenge, registration_request: request, signature }).await?
        };
        let resp = RegistrationResponse::<Suite>::deserialize(&resp.message).map_err(|_| Error::Malformed("registration response"))?;
        let fin = start
            .state
            .finish(&mut rng, password.as_bytes(), resp, ClientRegistrationFinishParameters::new(auth::identifiers(user, self.config.server_id()), None))
            .map_err(|_| Error::Invalid("registration failed"))?;
        Ok((fin.message.serialize().to_vec(), fin.export_key.to_vec()))
    }

    fn secrets(&self) -> crate::identity::AccountSecrets {
        crate::identity::AccountSecrets::from_seeds(*self.account.signing.seed(), *self.account.kem.seed())
    }

    /// Lost password: opens the account with the recovery code, sets a new
    /// password and a new recovery code. Every other session is signed out.
    pub async fn recover<T: Transport>(t: &T, config: ClientConfig, username: &str, code: &str, new_password: &str) -> Result<Signup> {
        check_password(new_password, username)?;
        let code = RecoveryCode::parse(code)?;
        let ch: api::RecoveryChallenge = call(t, "/recovery/start", &api::RecoveryStart { username: username.into() }).await?;
        if ch.identity.identity.username != username {
            return Err(Error::Invalid("the server returned someone else's account").into());
        }
        let secrets = account::open_bundle(&ch.recovery_bundle, &code.bundle_key(username)?, username, BundleKind::Recovery)
            .map_err(|_| ClientError::NotAllowed { code: "recovery_code_wrong", message: "That recovery code doesn't open this account." })?;
        let acct = Account::from_secrets(ch.identity.identity.clone(), &secrets)?;
        // A throwaway session object, only to reuse the registration code.
        let tmp = Session::from_info(
            config.clone(),
            acct.clone(),
            api::SessionInfo {
                identity: acct.record.clone(),
                identity_log_index: 0,
                password_bundle: SealedBundle(Vec::new()),
                unlock_secret: [0; 32],
                session_id: [0; 16],
                expires_at: 0,
                personal_space: [0; 32],
            },
            SecretKey::generate(),
        );
        let (upload, export) = tmp.register(t, username, new_password, &ch.challenge, "recovery-start", "/recovery/register-start").await?;
        let bundle_key = auth::bundle_key_from_export(&export, username);
        let new_code = RecoveryCode::generate();
        let password_bundle = account::seal_bundle(&secrets, &bundle_key, username, BundleKind::Password);
        let recovery_bundle = account::seal_bundle(&secrets, &new_code.bundle_key(username)?, username, BundleKind::Recovery);
        let payload = fixed::encode(&(&upload, &password_bundle, &recovery_bundle));
        let signature = api::account_proof(&acct.signing, username, &ch.challenge, "recovery-finish", &payload);
        let info: api::SessionInfo = call(
            t,
            "/recovery/register-finish",
            &api::RecoveryRegisterFinish { username: username.into(), challenge: ch.challenge, registration_upload: upload, password_bundle, recovery_bundle, signature },
        )
        .await?;
        let session = Self::unlock(config, info, bundle_key, username)?;
        Ok(Signup { session, recovery_code: new_code })
    }

    pub async fn sessions<T: Transport>(&self, t: &T) -> Result<api::SessionList> {
        fetch(t, "/sessions").await
    }

    pub async fn revoke_session<T: Transport>(&self, t: &T, id: &[u8; 16]) -> Result<()> {
        t.delete(&format!("/sessions/{}", hex(id))).await?;
        Ok(())
    }

    // ----- transparency ---------------------------------------------------

    /// Fetches the newest witnessed checkpoint and checks it extends the
    /// last one this device saw.
    pub async fn refresh_log<T: Transport>(&mut self, t: &T) -> Result<&VerifiedCheckpoint> {
        let text = t.get("/log/checkpoint").await?;
        let text = String::from_utf8(text).map_err(|_| Error::Malformed("checkpoint"))?;
        let v = self.config.trust.verify(&text, (self.config.now)())?;
        if let Some(old) = &self.checkpoint {
            let (m, n) = (old.checkpoint.size, v.checkpoint.size);
            if n < m {
                return Err(Error::Proof("the log went backwards").into());
            }
            if n > m {
                let p: api::ConsistencyResponse = fetch(t, &format!("/log/consistency?old={m}&new={n}")).await?;
                let proof: Vec<Hash> = p.proof.iter().map(|h| h.0).collect();
                merkle::verify_consistency(m, n, &old.checkpoint.root, &v.checkpoint.root, &proof)?;
            } else if old.checkpoint.root != v.checkpoint.root {
                return Err(Error::Proof("two different logs of the same size: the server is showing different histories").into());
            }
        }
        self.checkpoint = Some(v);
        Ok(self.checkpoint.as_ref().expect("just set"))
    }

    /// Proves the given leaves are in the log at the current checkpoint.
    /// Leaves at or past the checkpoint size are left for later.
    async fn prove<T: Transport>(&mut self, t: &T, leaves: &[(u64, Hash)]) -> Result<()> {
        let Some(cp) = &self.checkpoint else { return Ok(()) };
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
    /// log (so the server isn't showing others a different key for us).
    pub async fn check_own_identity<T: Transport>(&mut self, t: &T) -> Result<()> {
        let leaf = LogLeaf::Identity(self.account.record.clone()).leaf_hash();
        let idx = self.identity_log_index;
        self.prove(t, &[(idx, leaf)]).await?;
        let u = self.account.username.clone();
        let l: api::IdentityLookup = fetch(t, &format!("/identities/{u}")).await?;
        if l.record != self.account.record {
            return Err(ClientError::KeyChanged { username: u });
        }
        Ok(())
    }

    /// Looks someone up, checks their identity is in the log, and pins it.
    pub async fn lookup<T: Transport>(&mut self, t: &T, username: &str) -> Result<IdentityRecord> {
        crate::identity::check_username(username).map_err(|_| ClientError::NotFound)?;
        let l: api::IdentityLookup = fetch(t, &format!("/identities/{username}")).await?;
        l.record.verify()?;
        if l.record.identity.username != username {
            return Err(Error::Invalid("the server returned a different person").into());
        }
        if let Some(pinned) = self.contacts.get(username) {
            if pinned != &l.record {
                return Err(ClientError::KeyChanged { username: username.into() });
            }
        }
        if self.checkpoint.as_ref().is_none_or(|c| c.checkpoint.size <= l.log_index) {
            self.refresh_log(t).await?;
        }
        let leaf = LogLeaf::Identity(l.record.clone()).leaf_hash();
        self.prove(t, &[(l.log_index, leaf)]).await?;
        if self.proven.get(&l.log_index) != Some(&leaf) {
            return Err(Error::Proof("this person's keys are not yet confirmed by the witnesses; try again in a moment").into());
        }
        self.contacts.insert(username.into(), l.record.clone());
        Ok(l.record)
    }

    // ----- spaces -----------------------------------------------------------

    /// Lists the spaces this account belongs to and brings each up to date.
    pub async fn sync_all<T: Transport>(&mut self, t: &T) -> Result<Vec<SpaceId>> {
        self.refresh_log(t).await?;
        let list: api::SpaceList = fetch(t, "/spaces").await?;
        let mut ids = Vec::new();
        for s in list.spaces {
            self.sync_space(t, &s.id).await?;
            ids.push(s.id);
        }
        Ok(ids)
    }

    /// Fetches new entries of a space, checks them, and proves them in the log.
    pub async fn sync_space<T: Transport>(&mut self, t: &T, id: &SpaceId) -> Result<&SpaceView> {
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
        let account = self.account.clone();
        let sync = self.spaces.entry(*id).or_insert_with(|| SpaceSync { view: SpaceView::new(*id), log_indices: Vec::new(), checked_members: BTreeMap::new() });
        let start = sync.view.next_seq as usize;
        if !new_raw.is_empty() {
            // A device removed and later re-added needs the whole history again.
            if sync.view.access_ended_at.is_some() {
                *sync = SpaceSync { view: SpaceView::new(*id), log_indices: Vec::new(), checked_members: BTreeMap::new() };
                return Box::pin(self.sync_space(t, id)).await;
            }
            sync.view.apply_entries(&account, &new_raw)?;
            sync.log_indices.extend(new_idx);
        }
        let leaves: Vec<(u64, Hash)> = sync
            .view
            .entry_hashes
            .iter()
            .enumerate()
            .skip(start.saturating_sub(0))
            .map(|(seq, h)| (sync.log_indices[seq], LogLeaf::Entry { space: *id, seq: seq as u64, entry_hash: *h }.leaf_hash()))
            .collect();
        if self.checkpoint.as_ref().is_none_or(|c| leaves.iter().any(|(i, _)| *i >= c.checkpoint.size)) {
            self.refresh_log(t).await?;
        }
        self.prove(t, &leaves).await?;
        self.check_members(t, id).await?;
        Ok(&self.spaces[id].view)
    }

    /// Every member's identity must be the one in the log for that username.
    async fn check_members<T: Transport>(&mut self, t: &T, id: &SpaceId) -> Result<()> {
        let members: Vec<PublicIdentity> = self.spaces[id].view.members.iter().map(|(p, _)| p.clone()).collect();
        for m in members {
            if self.spaces[id].checked_members.contains_key(&m.sign_pk) {
                continue;
            }
            let rec = self.lookup(t, &m.username).await?;
            if rec.identity != m {
                return Err(ClientError::KeyChanged { username: m.username });
            }
            self.spaces.get_mut(id).expect("exists").checked_members.insert(m.sign_pk, true);
        }
        Ok(())
    }

    pub fn space(&self, id: &SpaceId) -> Option<&SpaceView> {
        self.spaces.get(id).map(|s| &s.view)
    }

    pub fn spaces(&self) -> impl Iterator<Item = &SpaceView> {
        self.spaces.values().map(|s| &s.view)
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
                self.proven.get(&idx) == Some(&LogLeaf::Entry { space: *id, seq: *seq as u64, entry_hash: **h }.leaf_hash())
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
        for _ in 0..4 {
            self.sync_space(t, id).await?;
            let view = &self.spaces[id].view;
            if view.access_ended_at.is_some() {
                return Err(ClientError::NotAllowed { code: "access_ended", message: "You no longer have access to this space." });
            }
            let (entry, acl) = make(view, &self.account)?;
            let seq = entry.header.seq;
            let req = api::AppendEntry { entry: entry.encode(), acl };
            match call::<_, _, api::AppendResult>(t, &format!("/spaces/{}/entries", hex(id)), &req).await {
                Ok(r) => {
                    self.sync_space(t, id).await?;
                    // Our entry must now be in the space exactly as we wrote it.
                    let v = &self.spaces[id].view;
                    if v.entry_hashes.get(seq as usize) != Some(&entry.hash()) {
                        return Err(Error::Proof("the server did not keep our entry").into());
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

    fn keyring(view: &SpaceView) -> Result<space::Keyring> {
        view.keyring().ok_or(ClientError::NotAllowed { code: "no_keys", message: "This device doesn't have this space's keys." })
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

    // ----- files ----------------------------------------------------------

    /// Starts an upload of `size` bytes; feed chunks of [`CHUNK_SIZE`] to
    /// [`Session::upload_chunk`], then call [`Session::finish_upload`].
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
        let version = enc.finish(mime, modified)?;
        let node = existing.unwrap_or_else(crypto::random);
        self.content(t, id, ContentOp::PutFile { id: node, parent: parent.map(Parent), name: name.into(), version }).await?;
        Ok(node)
    }

    /// Uploads a whole file held in memory.
    pub async fn upload<T: Transport>(&mut self, t: &T, id: &SpaceId, parent: Option<NodeId>, name: &str, mime: &str, modified: u64, data: &[u8]) -> Result<NodeId> {
        let mut enc = self.begin_upload(data.len() as u64)?;
        for part in data.chunks(CHUNK_SIZE) {
            self.upload_chunk(t, id, &mut enc, part).await?;
        }
        self.finish_upload(t, id, parent, name, None, enc, mime, modified).await
    }

    /// The newest version of a file, as checked from the log.
    pub fn file_version(&self, id: &SpaceId, node: &NodeId, version: Option<usize>) -> Result<FileVersion> {
        let v = self.space(id).ok_or(ClientError::NotFound)?;
        let n = v.nodes.get(node).ok_or(ClientError::NotFound)?;
        let NodeKind::File(vs) = &n.kind else { return Err(ClientError::NotFound) };
        let i = version.unwrap_or(vs.len() - 1);
        Ok(vs.get(i).ok_or(ClientError::NotFound)?.version.clone())
    }

    /// Downloads chunk by chunk, calling `sink` with each checked piece.
    /// Nothing reaches `sink` that failed its checks; the final whole-file
    /// check runs before this returns Ok.
    pub async fn download<T: Transport>(&self, t: &T, id: &SpaceId, version: &FileVersion, mut sink: impl FnMut(Vec<u8>)) -> Result<()> {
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
            return Err(ClientError::NotAllowed { code: "personal_not_shareable", message: "Your personal space can't be shared. Make a shared space instead." });
        }
        let rec = self.lookup(t, username).await?;
        let l: api::IdentityLookup = fetch(t, &format!("/identities/{username}")).await?;
        if l.record != rec {
            return Err(ClientError::KeyChanged { username: username.into() });
        }
        let log_index = l.log_index;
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
            let ring = Self::keyring(v)?;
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
