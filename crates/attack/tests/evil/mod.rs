//! A dishonest Sealstone server for attack tests.
//!
//! Started from the core thread's in-memory reference server
//! (`crates/core/tests/client_flow.rs`) and extended with switchable lies:
//! hiding, reordering, replaying, forking, freezing, key and identity
//! substitution. Every switch is off by default, so with no switches on this
//! is an honest server. Owned by the testing thread.
#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use opaque_ke::*;
use sealstone_core::account::DeviceState;
use sealstone_core::account::SealedBundle;
use sealstone_core::api::{self, AclChange, LogLeaf};
use sealstone_core::auth::{self, ActiveSuite as S};
use sealstone_core::client::{ClientConfig, ClientError, Login, Result, Session, Transport};
use sealstone_core::crypto::{self, Hash, SigningKey};
use sealstone_core::fixed;
use sealstone_core::identity::IdentityRecord;
use sealstone_core::map::Map;
use sealstone_core::merkle;
use sealstone_core::note::{self, Checkpoint, NoteVerifier, TrustPolicy, VerifierKind};
use sealstone_core::space::{self, Role, SpaceHead, SpaceId};

pub const ORIGIN: &str = "test.example/sealstone-log";

thread_local! {
    /// Seconds added to the clock by [`advance_clock`] (per test thread).
    static CLOCK: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

pub fn now() -> u64 {
    1_000_000 + CLOCK.with(|c| c.get())
}

/// Moves this test's clock (server, witnesses and devices) forward.
pub fn advance_clock(secs: u64) {
    CLOCK.with(|c| c.set(c.get() + secs));
}

pub struct User {
    file: ServerRegistration<S>,
    pub identity: IdentityRecord,
    pub log_index: u64,
    pw_wrap: SealedBundle,
    rec: SealedBundle,
    personal: SpaceId,
    devices: BTreeMap<api::DeviceId, (String, SealedBundle)>,
    /// Every logged version, oldest first, with its log index.
    history: Vec<(IdentityRecord, u64)>,
}

struct DevRequest {
    user: String,
    token: [u8; 32],
    device_id: api::DeviceId,
    name: String,
    kem_pk: Vec<u8>,
    login_pk: [u8; 32],
    approved: bool,
}

pub struct Sess {
    user: String,
    sid: [u8; 16],
    device: Option<api::DeviceId>,
}

#[derive(Default)]
pub struct SpaceRow {
    pub entries: Vec<(Vec<u8>, u64)>,
    head: Hash,
    acl: BTreeMap<String, Role>,
}

pub struct Server {
    setup: ServerSetup<S>,
    pub users: BTreeMap<String, User>,
    logins: BTreeMap<[u8; 16], (String, ServerLogin<S>)>,
    sessions: BTreeMap<[u8; 32], Sess>,
    requests: BTreeMap<[u8; 16], DevRequest>,
    challenges: BTreeMap<[u8; 32], String>,
    pub spaces: BTreeMap<SpaceId, SpaceRow>,
    blobs: BTreeMap<(SpaceId, Hash), Vec<u8>>,
    pub leaves: Vec<Hash>,
    pub leaf_bytes: Vec<Vec<u8>>,
    pub map: Map,
    /// The map as of each published log size, for proofs.
    pub maps: BTreeMap<u64, Map>,
    log_key: SigningKey,
    witnesses: Vec<SigningKey>,
    /// Attacks to switch on.
    pub evil: Evil,
    pub shadow: Shadow,
    /// Witness w0 replays the log before cosigning.
    pub audited: bool,
}

/// Entries the server accepted but kept off the log (shadow fork).
#[derive(Default)]
pub struct Shadow {
    pub entries: BTreeMap<SpaceId, Vec<(String, Vec<u8>)>>,
}

#[derive(Default, Clone)]
pub struct Evil {
    /// Leave every space out of this user's space list.
    pub hide_spaces_from: Option<String>,
    /// Leave out the entry with this seq when serving any space.
    pub drop_entry: Option<u64>,
    /// Answer identity lookups for a username with another record and index.
    pub swap_identity_of: Option<(String, IdentityRecord, u64)>,
    /// Sign and cosign a checkpoint over a changed first leaf.
    pub fork_checkpoint: bool,
    /// Hide a space's newest entry from everyone.
    pub hide_tail: bool,
    /// Accept appends but keep them out of the log (a private fork).
    pub skip_log: bool,
    /// Serve each named user a space only up to (not including) this seq:
    /// "freeze" their view while others move on.
    pub freeze_for: BTreeMap<String, (SpaceId, u64)>,
    /// Accept appends from these users but keep them off the log and off
    /// everyone else's view, except the listed watchers (a private fork).
    pub shadow_appends_from: BTreeMap<String, Vec<String>>,
    /// Serve these users the space's entries in this order of seqs.
    pub reorder_for: BTreeMap<String, Vec<u64>>,
    /// Serve an entry twice.
    pub duplicate_entry: Option<u64>,
    /// Hand this blob's bytes for another blob id.
    pub swap_blob: Option<(Hash, Hash)>,
    /// Serve the checkpoint cosigned at this time (stale witness views).
    pub cosign_time: Option<u64>,
    /// Serve the checkpoint at this log size (rollback).
    pub checkpoint_size: Option<usize>,
    /// Lie about log indices: add this to every served index.
    pub index_offset: u64,
    /// Return another user's session info at sign-in.
    pub login_as: Option<String>,
    /// Return another user's identity at recovery.
    pub recovery_identity_of: Option<String>,
    /// Act like a server from before /log/update (404).
    pub no_log_update: bool,
    /// Answer /log/update without the checkpoint's last leaf.
    pub update_without_leaf: bool,
}

pub type Shared = Rc<RefCell<Server>>;

pub fn new_server() -> (Shared, ClientConfig) {
    new_server_with(false)
}

/// Like [`new_server`], but witness w0 audits: it replays the log with
/// `map::Auditor` and won't cosign a checkpoint that breaks a rule, and the
/// clients' trust policy requires its cosignature. w0 stands for an honest,
/// independent auditor the server doesn't control.
pub fn new_server_audited() -> (Shared, ClientConfig) {
    new_server_with(true)
}

fn new_server_with(audited: bool) -> (Shared, ClientConfig) {
    let log_key = SigningKey::generate();
    let witnesses = vec![SigningKey::generate(), SigningKey::generate()];
    let trust = TrustPolicy::new(
        ORIGIN,
        NoteVerifier::new(ORIGIN, log_key.public(), VerifierKind::Ed25519).unwrap(),
        witnesses.iter().enumerate().map(|(i, w)| NoteVerifier::new(&format!("w{i}.example"), w.public(), VerifierKind::Cosignature).unwrap()).collect(),
        2,
        3600,
    )
    .unwrap();
    let trust = if audited { trust.with_auditors(vec!["w0.example".into()], 1).unwrap() } else { trust };
    let s = Server {
        setup: ServerSetup::new(&mut auth::rng()),
        users: BTreeMap::new(),
        logins: BTreeMap::new(),
        sessions: BTreeMap::new(),
        requests: BTreeMap::new(),
        challenges: BTreeMap::new(),
        spaces: BTreeMap::new(),
        blobs: BTreeMap::new(),
        leaves: Vec::new(),
        leaf_bytes: Vec::new(),
        map: Map::default(),
        maps: BTreeMap::from([(0, Map::default())]),
        log_key,
        witnesses,
        evil: Evil::default(),
        shadow: Shadow::default(),
        audited: audited,
    };
    (Rc::new(RefCell::new(s)), ClientConfig { trust, now })
}

/// One browser: its own cookie jar.
pub struct Device {
    server: Shared,
    cookie: RefCell<Option<[u8; 32]>>,
}

fn err(status: u16, code: &str) -> ClientError {
    ClientError::Server { status, code: code.into(), message: code.into() }
}

fn dec<T: serde::de::DeserializeOwned + serde::Serialize>(b: &[u8]) -> Result<T> {
    fixed::decode(b).map_err(|_| err(400, "bad_request"))
}

fn ok<T: serde::Serialize>(v: &T) -> Result<Vec<u8>> {
    Ok(fixed::encode(v))
}

impl Server {
    /// Appends a leaf, then a MapRoot, and "publishes" (every checkpoint
    /// ends on a MapRoot). A real server batches many leaves per MapRoot.
    pub fn append_leaf(&mut self, leaf: LogLeaf) -> u64 {
        let idx = self.push(leaf);
        let mr = LogLeaf::MapRoot { root: self.map.root(), covers: self.leaves.len() as u64 };
        self.push(mr);
        self.maps.insert(self.leaves.len() as u64, self.map.clone());
        idx
    }

    pub fn push(&mut self, leaf: LogLeaf) -> u64 {
        let idx = self.leaves.len() as u64;
        self.map.apply(idx, &leaf).expect("the reference server keeps the log rules");
        self.leaf_bytes.push(leaf.encode());
        self.leaves.push(leaf.leaf_hash());
        idx
    }

    /// Logs a leaf without touching the map (a log that breaks the rules).
    pub fn push_raw(&mut self, leaf: LogLeaf) -> u64 {
        let idx = self.leaves.len() as u64;
        self.leaf_bytes.push(leaf.encode());
        self.leaves.push(leaf.leaf_hash());
        idx
    }

    /// Recomputes the map from the log as if the leaf at `skip` were not
    /// there, then logs a MapRoot for that lying map.
    pub fn publish_map_skipping(&mut self, skip: u64) {
        let mut m = Map::default();
        for (i, b) in self.leaf_bytes.iter().enumerate() {
            let leaf: LogLeaf = fixed::decode(b).unwrap();
            if i as u64 == skip || matches!(leaf, LogLeaf::MapRoot { .. }) {
                continue;
            }
            let _ = m.apply(i as u64, &leaf);
        }
        self.map = m;
        let mr = LogLeaf::MapRoot { root: self.map.root(), covers: self.leaves.len() as u64 };
        self.push_raw(mr);
        self.maps.insert(self.leaves.len() as u64, self.map.clone());
    }

    /// What an honest auditing witness checks: the first `size` leaves
    /// replay cleanly and end on a correct MapRoot.
    fn audit_ok(&self, size: usize) -> bool {
        let mut a = sealstone_core::map::Auditor::default();
        for b in &self.leaf_bytes[..size] {
            if a.push(b).is_err() {
                return false;
            }
        }
        match self.leaf_bytes[..size].last().map(|b| fixed::decode::<LogLeaf>(b)) {
            Some(Ok(last)) => a.may_checkpoint(size as u64, &last),
            _ => size == 0,
        }
    }

    pub fn checkpoint(&self) -> String {
        let mut leaves = self.leaves.clone();
        if let Some(n) = self.evil.checkpoint_size {
            leaves.truncate(n);
        }
        if self.evil.fork_checkpoint && !leaves.is_empty() {
            leaves[0][0] ^= 1;
        }
        let cp = Checkpoint { origin: ORIGIN.into(), size: leaves.len() as u64, root: merkle::root(&leaves) };
        let mut n = note::sign_checkpoint(&cp, ORIGIN, &self.log_key).unwrap();
        for (i, w) in self.witnesses.iter().enumerate() {
            if i == 0 && self.audited && !self.audit_ok(leaves.len()) {
                continue;
            }
            n.sigs.push(note::cosign(&n.text, &format!("w{i}.example"), w, self.evil.cosign_time.unwrap_or_else(now)).unwrap());
        }
        n.to_string()
    }

    /// A new identity version: must follow the last one (the map checks
    /// the same rules and the auditors replay them), then it is logged.
    /// Devices not in it lose their bundles and sessions.
    pub fn new_version(&mut self, user: &str, record: IdentityRecord, bundles: Vec<api::DeviceBundle>) -> Result<u64> {
        let u = &self.users[user];
        sealstone_core::identity::check_successor(&u.identity, &record).map_err(|_| err(400, "bad_identity"))?;
        let listed: Vec<api::DeviceId> = record.identity.devices.iter().map(|d| d.device_id).collect();
        if bundles.iter().any(|b| !listed.contains(&b.device_id)) {
            return Err(err(400, "bad_device"));
        }
        let idx = self.append_leaf(LogLeaf::Identity(record.clone()));
        let u = self.users.get_mut(user).unwrap();
        u.identity = record.clone();
        u.log_index = idx;
        u.history.push((record, idx));
        for b in bundles {
            let name = u.devices.get(&b.device_id).map(|(n, _)| n.clone()).unwrap_or_default();
            u.devices.insert(b.device_id, (name, b.bundle));
        }
        u.devices.retain(|d, _| listed.contains(d));
        self.sessions.retain(|_, v| v.user != user || v.device.is_none_or(|d| listed.contains(&d)));
        Ok(idx)
    }

    fn start_session(&mut self, user: &str, device: Option<api::DeviceId>) -> ([u8; 32], api::SessionInfo) {
        let token: [u8; 32] = crypto::random();
        let sid: [u8; 16] = crypto::random();
        let device = device.filter(|d| self.users[user].devices.contains_key(d) && self.users[user].identity.device(d).is_some());
        self.sessions.insert(token, Sess { user: user.into(), sid, device });
        (token, self.info(&token))
    }

    fn info(&self, token: &[u8; 32]) -> api::SessionInfo {
        let ss = &self.sessions[token];
        let u = &self.users[&ss.user];
        api::SessionInfo {
            identity: u.identity.clone(),
            identity_log_index: u.log_index,
            password_wrap: u.pw_wrap.clone(),
            device: ss.device.and_then(|d| u.devices.get(&d).map(|(_, b)| api::DeviceBundle { device_id: d, bundle: b.clone() })),
            session_id: ss.sid,
            expires_at: now() + 3600,
            personal_space: u.personal,
        }
    }

    fn append_entry(&mut self, user: &str, id: SpaceId, req: api::AppendEntry) -> Result<api::AppendResult> {
        let author = self.users[user].identity.identity.sign_pk;
        if self.evil.shadow_appends_from.contains_key(user) {
            // Accept, check the format like an honest server would, but keep
            // it off the log and the real chain.
            let row = self.spaces.get(&id).ok_or(err(404, "not_found"))?;
            let shadow_len = self.shadow.entries.get(&id).map(|v| v.len()).unwrap_or(0) as u64;
            // The fork starts where this user's (possibly frozen) view ends.
            let (base_len, base_head) = match self.evil.freeze_for.get(user) {
                Some((sid, upto)) if *sid == id && *upto > 0 => (*upto, space::entry_hash(&row.entries[*upto as usize - 1].0)),
                _ => (row.entries.len() as u64, row.head),
            };
            let head_hash = self.shadow.entries.get(&id).and_then(|v| v.last()).map(|(_, b)| space::entry_hash(b)).unwrap_or(base_head);
            let head = SpaceHead { space: id, next_seq: base_len + shadow_len, head: head_hash };
            space::check_append(&head, &req.entry, &author).map_err(|_| err(409, "not_head"))?;
            let seq = head.next_seq;
            self.shadow.entries.entry(id).or_default().push((user.to_string(), req.entry));
            // A fake index past the end: never covered by a checkpoint.
            return Ok(api::AppendResult { seq, log_index: self.leaves.len() as u64 + 1_000_000 + seq });
        }
        let row = self.spaces.entry(id).or_default();
        let creating = row.entries.is_empty();
        if !creating {
            match row.acl.get(user) {
                Some(Role::Owner) | Some(Role::Editor) => {}
                _ => return Err(err(403, "forbidden")),
            }
        }
        let head = SpaceHead { space: id, next_seq: row.entries.len() as u64, head: row.head };
        let (_, h) = space::check_append(&head, &req.entry, &author).map_err(|_| err(409, "not_head"))?;
        if creating {
            row.acl.insert(user.into(), Role::Owner);
        }
        if let Some(acl) = req.acl {
            if row.acl.get(user) != Some(&Role::Owner) {
                return Err(err(403, "forbidden"));
            }
            match acl {
                AclChange::Add { username, role } | AclChange::SetRole { username, role } => {
                    row.acl.insert(username, role);
                }
                AclChange::Remove { username } => {
                    row.acl.remove(&username);
                }
            }
        }
        let seq = row.entries.len() as u64;
        row.head = h;
        let entry = req.entry;
        let epoch = space::SignedEntry::decode(&entry).unwrap().header.epoch;
        let idx = if self.evil.skip_log { (1 << 40) + seq } else { self.append_leaf(LogLeaf::Entry { space: id, seq, entry_hash: h, epoch }) };
        self.spaces.get_mut(&id).unwrap().entries.push((entry, idx));
        Ok(api::AppendResult { seq, log_index: idx })
    }
}

fn parse_id<const N: usize>(s: &str) -> Result<[u8; N]> {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or(err(400, "bad_id"))
}

impl Device {
    fn user(&self, s: &Server) -> Result<String> {
        let c = self.cookie.borrow().ok_or(err(401, "signed_out"))?;
        s.sessions.get(&c).map(|x| x.user.clone()).ok_or(err(401, "signed_out"))
    }

    fn token(&self) -> Result<[u8; 32]> {
        self.cookie.borrow().ok_or(err(401, "signed_out"))
    }

    fn handle(&self, method: &str, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        let mut s = self.server.borrow_mut();
        let (route, query) = path.split_once('?').unwrap_or((path, ""));
        let q: BTreeMap<&str, &str> = query.split('&').filter_map(|kv| kv.split_once('=')).collect();
        let parts: Vec<&str> = route.trim_start_matches('/').split('/').collect();
        match (method, parts.as_slice()) {
            ("POST", ["signup", "start"]) => {
                let r: api::SignupStart = dec(&body)?;
                if s.users.contains_key(&r.username) {
                    return Err(err(409, "username_taken"));
                }
                let req = RegistrationRequest::<S>::deserialize(&r.registration_request).map_err(|_| err(400, "bad"))?;
                let resp = ServerRegistration::<S>::start(&s.setup, req, r.username.as_bytes()).unwrap();
                ok(&api::OpaqueResponse { message: resp.message.serialize().to_vec() })
            }
            ("POST", ["signup", "finish"]) => {
                let r: api::SignupFinish = dec(&body)?;
                r.identity.verify().map_err(|_| err(400, "bad_identity"))?;
                if r.identity.identity.username != r.username || s.users.contains_key(&r.username) || r.identity.identity.version != 0 {
                    return Err(err(400, "bad_identity"));
                }
                if r.identity.identity.devices.len() != 1 || r.identity.identity.devices[0].device_id != r.device.device_id {
                    return Err(err(400, "bad_device"));
                }
                let upload = RegistrationUpload::<S>::deserialize(&r.registration_upload).map_err(|_| err(400, "bad"))?;
                let personal = space::SignedEntry::decode(&r.personal_space).map_err(|_| err(400, "bad"))?.header.space;
                let log_index = s.append_leaf(LogLeaf::Identity(r.identity.clone()));
                let devices = BTreeMap::from([(r.device.device_id, (r.device.name, r.device.bundle))]);
                s.users.insert(
                    r.username.clone(),
                    User {
                        file: ServerRegistration::finish(upload),
                        identity: r.identity.clone(),
                        log_index,
                        pw_wrap: r.password_wrap,
                        rec: r.recovery_bundle,
                        personal,
                        devices,
                        history: vec![(r.identity, log_index)],
                    },
                );
                s.append_entry(&r.username, personal, api::AppendEntry { entry: r.personal_space, acl: None })?;
                let (tok, info) = s.start_session(&r.username, Some(r.device.device_id));
                *self.cookie.borrow_mut() = Some(tok);
                ok(&info)
            }
            ("POST", ["login", "start"]) => {
                let r: api::LoginStart = dec(&body)?;
                let req = CredentialRequest::<S>::deserialize(&r.credential_request).map_err(|_| err(400, "bad"))?;
                let file = s.users.get(&r.username).map(|u| u.file.clone());
                let params = ServerLoginParameters { context: Some(auth::CONTEXT), identifiers: auth::identifiers(&r.username, ORIGIN) };
                let start = ServerLogin::start(&mut auth::rng(), &s.setup, file, req, r.username.as_bytes(), params).unwrap();
                let id: [u8; 16] = crypto::random();
                let resp = start.message.serialize().to_vec();
                s.logins.insert(id, (r.username, start.state));
                ok(&api::LoginStartResponse { login_id: id, credential_response: resp })
            }
            ("POST", ["login", "finish"]) => {
                let r: api::LoginFinish = dec(&body)?;
                let (user, state) = s.logins.remove(&r.login_id).ok_or(err(400, "no_login"))?;
                let fin = CredentialFinalization::<S>::deserialize(&r.credential_finalization).map_err(|_| err(400, "bad"))?;
                let params = ServerLoginParameters { context: Some(auth::CONTEXT), identifiers: auth::identifiers(&user, ORIGIN) };
                state.finish(fin, params).map_err(|_| err(401, "wrong_password"))?;
                let as_user = s.evil.login_as.clone().unwrap_or(user);
                let (tok, info) = s.start_session(&as_user, r.device_id);
                *self.cookie.borrow_mut() = Some(tok);
                ok(&info)
            }
            ("GET", ["session"]) => {
                let c = self.token()?;
                if !s.sessions.contains_key(&c) {
                    return Err(err(401, "signed_out"));
                }
                ok(&s.info(&c))
            }
            ("POST", ["logout"]) => {
                if let Some(c) = self.cookie.borrow_mut().take() {
                    s.sessions.remove(&c);
                }
                Ok(vec![])
            }
            ("POST", ["reauth", "start"]) => {
                let u = self.user(&s)?;
                let r: api::LoginStart = dec(&body)?;
                if r.username != u {
                    return Err(err(403, "forbidden"));
                }
                let req = CredentialRequest::<S>::deserialize(&r.credential_request).map_err(|_| err(400, "bad"))?;
                let file = s.users.get(&u).map(|x| x.file.clone());
                let params = ServerLoginParameters { context: Some(auth::CONTEXT), identifiers: auth::identifiers(&u, ORIGIN) };
                let start = ServerLogin::start(&mut auth::rng(), &s.setup, file, req, u.as_bytes(), params).unwrap();
                let id: [u8; 16] = crypto::random();
                let resp = start.message.serialize().to_vec();
                s.logins.insert(id, (u, start.state));
                ok(&api::LoginStartResponse { login_id: id, credential_response: resp })
            }
            ("POST", ["reauth", "finish"]) => {
                let u = self.user(&s)?;
                let r: api::LoginFinish = dec(&body)?;
                let (user, state) = s.logins.remove(&r.login_id).ok_or(err(400, "no_login"))?;
                if user != u {
                    return Err(err(403, "forbidden"));
                }
                let fin = CredentialFinalization::<S>::deserialize(&r.credential_finalization).map_err(|_| err(400, "bad"))?;
                let params = ServerLoginParameters { context: Some(auth::CONTEXT), identifiers: auth::identifiers(&u, ORIGIN) };
                state.finish(fin, params).map_err(|_| err(401, "wrong_password"))?;
                let c: [u8; 32] = crypto::random();
                s.challenges.insert(c, u);
                ok(&api::Challenge { challenge: c })
            }
            ("POST", ["password", "start"]) => {
                let u = self.user(&s)?;
                let r: api::PasswordStart = dec(&body)?;
                if s.challenges.get(&r.challenge) != Some(&u) {
                    return Err(err(403, "bad_challenge"));
                }
                let pk = s.users[&u].identity.identity.sign_pk;
                api::verify_account_proof(&pk, &u, &r.challenge, "password-start", &r.registration_request, &r.signature).map_err(|_| err(403, "bad_proof"))?;
                let req = RegistrationRequest::<S>::deserialize(&r.registration_request).map_err(|_| err(400, "bad"))?;
                let resp = ServerRegistration::<S>::start(&s.setup, req, u.as_bytes()).unwrap();
                ok(&api::OpaqueResponse { message: resp.message.serialize().to_vec() })
            }
            ("POST", ["password", "finish"]) => {
                let u = self.user(&s)?;
                let r: api::PasswordFinish = dec(&body)?;
                if s.challenges.remove(&r.challenge) != Some(u.clone()) {
                    return Err(err(403, "bad_challenge"));
                }
                let pk = s.users[&u].identity.identity.sign_pk;
                let payload = fixed::encode(&(&r.registration_upload, &r.password_wrap, &r.recovery_bundle));
                api::verify_account_proof(&pk, &u, &r.challenge, "password-finish", &payload, &r.signature).map_err(|_| err(403, "bad_proof"))?;
                let upload = RegistrationUpload::<S>::deserialize(&r.registration_upload).map_err(|_| err(400, "bad"))?;
                let user = s.users.get_mut(&u).unwrap();
                user.file = ServerRegistration::finish(upload);
                user.pw_wrap = r.password_wrap;
                if let Some(rec) = r.recovery_bundle {
                    user.rec = rec;
                }
                let me = *self.cookie.borrow();
                s.sessions.retain(|k, v| v.user != u || Some(*k) == me);
                ok(&())
            }
            ("POST", ["recovery", "start"]) => {
                let r: api::RecoveryStart = dec(&body)?;
                let c: [u8; 32] = crypto::random();
                s.challenges.insert(c, r.username);
                ok(&api::Challenge { challenge: c })
            }
            ("POST", ["recovery", "open"]) => {
                // A dishonest server answers without checking the code.
                let r: api::RecoveryOpen = dec(&body)?;
                let u = s.users.get(&r.username).ok_or(err(403, "recovery_code_wrong"))?;
                let (mut identity, recovery_bundle) = (u.identity.clone(), u.rec.clone());
                if let Some(other) = &s.evil.recovery_identity_of {
                    identity = s.users[other].identity.clone();
                }
                ok(&api::RecoveryChallenge { challenge: r.challenge, identity, recovery_bundle })
            }
            ("POST", ["recovery", "register-start"]) => {
                let r: api::RecoveryRegisterStart = dec(&body)?;
                if s.challenges.get(&r.challenge) != Some(&r.username) {
                    return Err(err(403, "bad_challenge"));
                }
                let pk = s.users[&r.username].identity.identity.sign_pk;
                api::verify_account_proof(&pk, &r.username, &r.challenge, "recovery-start", &r.registration_request, &r.signature)
                    .map_err(|_| err(403, "bad_proof"))?;
                let req = RegistrationRequest::<S>::deserialize(&r.registration_request).map_err(|_| err(400, "bad"))?;
                let resp = ServerRegistration::<S>::start(&s.setup, req, r.username.as_bytes()).unwrap();
                ok(&api::OpaqueResponse { message: resp.message.serialize().to_vec() })
            }
            ("POST", ["recovery", "register-finish"]) => {
                let r: api::RecoveryRegisterFinish = dec(&body)?;
                if s.challenges.remove(&r.challenge) != Some(r.username.clone()) {
                    return Err(err(403, "bad_challenge"));
                }
                // Signed by the new keys, which the recovery key vouches for.
                if !matches!(r.record.authority, sealstone_core::identity::Authority::Recovery(_)) || r.record.identity.username != r.username {
                    return Err(err(400, "bad_identity"));
                }
                let pk = r.record.identity.sign_pk;
                let payload = fixed::encode(&(&r.registration_upload, &r.record, &r.password_wrap, &r.recovery_bundle, &r.device, &r.bundles));
                api::verify_account_proof(&pk, &r.username, &r.challenge, "recovery-finish", &payload, &r.signature).map_err(|_| err(403, "bad_proof"))?;
                if r.record.device(&r.device.device_id).is_none() || r.bundles.len() + 1 != r.record.identity.devices.len() {
                    return Err(err(400, "bad_device"));
                }
                let upload = RegistrationUpload::<S>::deserialize(&r.registration_upload).map_err(|_| err(400, "bad"))?;
                let name = r.username.clone();
                s.sessions.retain(|_, v| v.user != name);
                let mut bundles = r.bundles;
                bundles.push(api::DeviceBundle { device_id: r.device.device_id, bundle: r.device.bundle.clone() });
                s.new_version(&name, r.record, bundles)?;
                let user = s.users.get_mut(&name).unwrap();
                user.file = ServerRegistration::finish(upload);
                user.pw_wrap = r.password_wrap;
                user.rec = r.recovery_bundle;
                user.devices.get_mut(&r.device.device_id).unwrap().0 = r.device.name;
                let (tok, info) = s.start_session(&name, Some(r.device.device_id));
                *self.cookie.borrow_mut() = Some(tok);
                ok(&info)
            }
            ("POST", ["identity", "rotate"]) => {
                let u = self.user(&s)?;
                let r: api::IdentityRotate = dec(&body)?;
                if s.challenges.remove(&r.challenge) != Some(u.clone()) {
                    return Err(err(403, "bad_challenge"));
                }
                let pk = r.record.identity.sign_pk;
                let payload = fixed::encode(&(&r.record, &r.password_wrap, &r.recovery_bundle, &r.bundles));
                api::verify_account_proof(&pk, &u, &r.challenge, "identity-rotate", &payload, &r.signature).map_err(|_| err(403, "bad_proof"))?;
                if r.bundles.len() != r.record.identity.devices.len() {
                    return Err(err(400, "bad_identity"));
                }
                let log_index = s.new_version(&u, r.record, r.bundles)?;
                let user = s.users.get_mut(&u).unwrap();
                user.pw_wrap = r.password_wrap;
                user.rec = r.recovery_bundle;
                ok(&api::IdentityUpdated { log_index })
            }
            ("GET", ["identities", name, "history"]) => {
                self.user(&s)?;
                let from: u64 = q.get("from").and_then(|v| v.parse().ok()).ok_or(err(400, "bad"))?;
                let u = s.users.get(*name).ok_or(err(404, "not_found"))?;
                let records = u.history.iter().skip(from as usize + 1).map(|(r, i)| api::IdentityLookup { record: r.clone(), log_index: *i }).collect();
                ok(&api::IdentityHistory { records })
            }
            ("GET", ["identities", name]) => {
                self.user(&s)?;
                if let Some((who, rec, idx)) = &s.evil.swap_identity_of {
                    if who == name {
                        return ok(&api::IdentityLookup { record: rec.clone(), log_index: *idx });
                    }
                }
                let u = s.users.get(*name).ok_or(err(404, "not_found"))?;
                if let Some(v) = q.get("version") {
                    let v: usize = v.parse().map_err(|_| err(400, "bad"))?;
                    let (r, i) = u.history.get(v).ok_or(err(404, "not_found"))?;
                    return ok(&api::IdentityLookup { record: r.clone(), log_index: *i });
                }
                ok(&api::IdentityLookup { record: u.identity.clone(), log_index: u.log_index })
            }
            ("GET", ["spaces"]) => {
                let u = self.user(&s)?;
                if s.evil.hide_spaces_from.as_deref() == Some(u.as_str()) {
                    return ok(&api::SpaceList { spaces: vec![] });
                }
                let spaces = s
                    .spaces
                    .iter()
                    .filter_map(|(id, r)| r.acl.get(&u).map(|role| api::SpaceSummary { id: *id, role: *role, next_seq: r.entries.len() as u64 }))
                    .collect();
                ok(&api::SpaceList { spaces })
            }
            ("GET", ["spaces", id, "entries"]) => {
                let u = self.user(&s)?;
                let id: SpaceId = parse_id(id)?;
                let row = s.spaces.get(&id).ok_or(err(404, "not_found"))?;
                if !row.acl.contains_key(&u) {
                    return Err(err(404, "not_found"));
                }
                let from: usize = q.get("from").and_then(|v| v.parse().ok()).unwrap_or(0);
                let off = s.evil.index_offset;
                let shown = row.entries.len() - usize::from(s.evil.hide_tail);
                let mut all: Vec<(u64, api::StoredEntry)> = row
                    .entries
                    .iter()
                    .take(shown)
                    .enumerate()
                    .map(|(i, (b, idx))| (i as u64, api::StoredEntry { bytes: b.clone(), log_index: *idx + off }))
                    .collect();
                // Private fork: the watchers also see the shadow entries.
                if let Some(sh) = s.shadow.entries.get(&id) {
                    for (author, b) in sh {
                        if s.evil.shadow_appends_from.get(author).is_some_and(|w| w.contains(&u) || author == &u) {
                            let seq = all.len() as u64;
                            all.push((seq, api::StoredEntry { bytes: b.clone(), log_index: s.leaves.len() as u64 + 1_000_000 + seq }));
                        }
                    }
                }
                if let Some((sid, upto)) = s.evil.freeze_for.get(&u) {
                    if *sid == id {
                        // Keep the frozen prefix, then this user's own fork.
                        let fork: Vec<_> = all.split_off(shown.min(all.len()));
                        all.truncate(*upto as usize);
                        for (_, e) in fork {
                            let seq = all.len() as u64;
                            all.push((seq, e));
                        }
                    }
                }
                if let Some(order) = s.evil.reorder_for.get(&u) {
                    let by: BTreeMap<u64, api::StoredEntry> = all.into_iter().collect();
                    all = order.iter().filter_map(|k| by.get(k).cloned().map(|e| (*k, e))).collect();
                }
                if let Some(d) = s.evil.duplicate_entry {
                    if let Some(pos) = all.iter().position(|(k, _)| *k == d) {
                        let e = all[pos].clone();
                        all.insert(pos + 1, e);
                    }
                }
                let next_seq = all.len() as u64;
                let entries = all.into_iter().skip(from).filter(|(i, _)| s.evil.drop_entry != Some(*i)).map(|(_, e)| e).collect();
                ok(&api::EntryBatch { entries, next_seq })
            }
            ("POST", ["spaces", id, "entries"]) => {
                let u = self.user(&s)?;
                let id: SpaceId = parse_id(id)?;
                let r: api::AppendEntry = dec(&body)?;
                let res = s.append_entry(&u, id, r)?;
                ok(&res)
            }
            ("PUT", ["spaces", id, "blobs", blob]) => {
                let u = self.user(&s)?;
                let id: SpaceId = parse_id(id)?;
                let blob: Hash = parse_id(blob)?;
                if !matches!(s.spaces.get(&id).and_then(|r| r.acl.get(&u)), Some(Role::Owner | Role::Editor)) {
                    return Err(err(403, "forbidden"));
                }
                if crypto::sha256(&body) != blob || body.len() > sealstone_core::content::MAX_BLOB_BYTES {
                    return Err(err(400, "bad_blob"));
                }
                s.blobs.insert((id, blob), body);
                Ok(vec![])
            }
            ("GET", ["spaces", id, "blobs", blob]) => {
                let u = self.user(&s)?;
                let id: SpaceId = parse_id(id)?;
                let blob: Hash = parse_id(blob)?;
                if !s.spaces.get(&id).is_some_and(|r| r.acl.contains_key(&u)) {
                    return Err(err(404, "not_found"));
                }
                let blob = match s.evil.swap_blob {
                    Some((want, give)) if want == blob => give,
                    _ => blob,
                };
                s.blobs.get(&(id, blob)).cloned().ok_or(err(404, "not_found"))
            }
            ("DELETE", ["spaces", id, "blobs", blob]) => {
                let u = self.user(&s)?;
                let id: SpaceId = parse_id(id)?;
                let blob: Hash = parse_id(blob)?;
                if s.spaces.get(&id).and_then(|r| r.acl.get(&u)) != Some(&Role::Owner) {
                    return Err(err(403, "forbidden"));
                }
                s.blobs.remove(&(id, blob));
                Ok(vec![])
            }
            ("GET", ["log", "checkpoint"]) => Ok(s.checkpoint().into_bytes()),
            ("GET", ["log", "update"]) if !s.evil.no_log_update => {
                self.user(&s)?;
                let old: usize = q.get("old").and_then(|v| v.parse().ok()).ok_or(err(400, "bad"))?;
                let checkpoint = s.checkpoint();
                // Proofs over the leaves the checkpoint names (as the separate routes give them).
                let size = s.evil.checkpoint_size.unwrap_or(s.leaves.len()).min(s.leaves.len());
                let leaves = &s.leaves[..size];
                let consistency =
                    if old > 0 && old < size { merkle::consistency_proof(leaves, old).into_iter().map(api::HashBytes).collect() } else { Vec::new() };
                let (last_leaf, inclusion) = if size == 0 || s.evil.update_without_leaf {
                    (None, Vec::new())
                } else {
                    (Some(api::LeafBytes(s.leaf_bytes[size - 1].clone())), merkle::inclusion_proof(leaves, size - 1).into_iter().map(api::HashBytes).collect())
                };
                ok(&api::LogUpdate { checkpoint, consistency, last_leaf, inclusion })
            }
            ("GET", ["log", "leaf"]) => {
                let i: usize = q.get("index").and_then(|v| v.parse().ok()).ok_or(err(400, "bad"))?;
                let b = s.leaf_bytes.get(i).cloned().ok_or(err(404, "not_found"))?;
                ok(&api::LeafBytes(b))
            }
            ("GET", ["log", "leaves"]) => {
                let a: usize = q.get("start").and_then(|v| v.parse().ok()).ok_or(err(400, "bad"))?;
                let b: usize = q.get("end").and_then(|v| v.parse().ok()).ok_or(err(400, "bad"))?;
                if b < a || b - a > 1000 || b > s.leaf_bytes.len() {
                    return Err(err(400, "bad_range"));
                }
                ok(&api::LeafBatch { leaves: s.leaf_bytes[a..b].iter().cloned().map(api::LeafBytes).collect() })
            }
            ("POST", ["map", "proofs"]) => {
                self.user(&s)?;
                let r: api::MapProofRequest = dec(&body)?;
                let m = s.maps.get(&r.size).ok_or(err(409, "stale_map"))?;
                ok(&api::MapProofResponse { proofs: r.keys.iter().map(|k| m.prove(&k.0)).collect() })
            }
            ("POST", ["devices", "request"]) => {
                let tok = self.token()?;
                let u = self.user(&s)?;
                let r: api::DeviceRequest = dec(&body)?;
                if s.requests.values().filter(|q| q.user == u).count() >= 5 {
                    return Err(err(429, "too_many_requests"));
                }
                let id: [u8; 16] = crypto::random();
                s.requests.insert(
                    id,
                    DevRequest { user: u, token: tok, device_id: r.device_id, name: r.name, kem_pk: r.kem_pk, login_pk: r.login_pk, approved: false },
                );
                ok(&api::DeviceRequestCreated { request_id: id, expires_at: now() + 600 })
            }
            ("GET", ["devices", "requests"]) => {
                let tok = self.token()?;
                let u = self.user(&s)?;
                if s.sessions[&tok].device.is_none() {
                    return Err(err(403, "not_a_device"));
                }
                let requests = s
                    .requests
                    .iter()
                    .filter(|(_, q)| q.user == u && !q.approved)
                    .map(|(id, q)| api::PendingDevice {
                        request_id: *id,
                        device_id: q.device_id,
                        name: q.name.clone(),
                        kem_pk: q.kem_pk.clone(),
                        login_pk: q.login_pk,
                        created_at: now(),
                        expires_at: now() + 600,
                    })
                    .collect();
                ok(&api::PendingDeviceList { requests })
            }
            ("POST", ["devices", "requests", id, "approve"]) => {
                let tok = self.token()?;
                let u = self.user(&s)?;
                if s.sessions[&tok].device.is_none() {
                    return Err(err(403, "not_a_device"));
                }
                let id: [u8; 16] = parse_id(id)?;
                let r: api::DeviceApproval = dec(&body)?;
                let q = s.requests.get(&id).filter(|q| q.user == u && !q.approved).ok_or(err(404, "not_found"))?;
                // The new version must add exactly the requesting device.
                let (dev_id, name, kem, req_tok) = (q.device_id, q.name.clone(), q.kem_pk.clone(), q.token);
                let prev = &s.users[&u].identity.identity.devices;
                let next = &r.record.identity.devices;
                if next.len() != prev.len() + 1 || next[..prev.len()] != prev[..] || next[prev.len()].device_id != dev_id || next[prev.len()].kem_pk != kem {
                    return Err(err(400, "bad_device"));
                }
                if r.record.identity.sign_pk != s.users[&u].identity.identity.sign_pk {
                    return Err(err(400, "bad_identity"));
                }
                s.users.get_mut(&u).unwrap().devices.insert(dev_id, (name, r.bundle.clone()));
                let log_index = s.new_version(&u, r.record, vec![api::DeviceBundle { device_id: dev_id, bundle: r.bundle }])?;
                s.requests.get_mut(&id).unwrap().approved = true;
                if let Some(sess) = s.sessions.get_mut(&req_tok) {
                    sess.device = Some(dev_id);
                }
                ok(&api::IdentityUpdated { log_index })
            }
            ("GET", ["devices", "requests", id]) => {
                let tok = self.token()?;
                let id: [u8; 16] = parse_id(id)?;
                let q = s.requests.get(&id).filter(|q| q.token == tok).ok_or(err(404, "not_found"))?;
                let approved = q.approved;
                if approved {
                    s.requests.remove(&id);
                }
                ok(&api::DeviceRequestStatus { approved })
            }
            ("GET", ["devices"]) => {
                let tok = self.token()?;
                let u = self.user(&s)?;
                let me = s.sessions[&tok].device;
                let devices = s.users[&u]
                    .devices
                    .iter()
                    .map(|(id, (name, _))| api::DeviceSummary {
                        device_id: *id,
                        name: name.clone(),
                        created_at: now(),
                        last_seen: now(),
                        current: me == Some(*id),
                    })
                    .collect();
                ok(&api::DeviceList { devices })
            }
            ("POST", ["log", "inclusion"]) => {
                let r: api::InclusionRequest = dec(&body)?;
                let leaves = &s.leaves[..r.size as usize];
                let proofs = r.indices.iter().map(|i| merkle::inclusion_proof(leaves, *i as usize).into_iter().map(api::HashBytes).collect()).collect();
                ok(&api::InclusionResponse { proofs })
            }
            ("GET", ["log", "consistency"]) => {
                let old: usize = q["old"].parse().unwrap();
                let new: usize = q["new"].parse().unwrap();
                let proof = merkle::consistency_proof(&s.leaves[..new], old).into_iter().map(api::HashBytes).collect();
                ok(&api::ConsistencyResponse { proof })
            }
            _ => Err(err(404, "no_route")),
        }
    }
}

impl Transport for Device {
    async fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.handle("GET", path, vec![])
    }
    async fn post(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        self.handle("POST", path, body)
    }
    async fn put(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        self.handle("PUT", path, body)
    }
    async fn delete(&self, path: &str) -> Result<Vec<u8>> {
        self.handle("DELETE", path, vec![])
    }
}

pub fn device(s: &Shared) -> Device {
    Device { server: s.clone(), cookie: RefCell::new(None) }
}

pub fn run<F: std::future::Future>(f: F) -> F::Output {
    pollster::block_on(f)
}

pub const PW: &str = "copper lantern quietly orbits 77";

/// Signs up on a device and returns the ready session and the device state.
pub async fn signup(d: &Device, cfg: &ClientConfig, name: &str) -> (Session, DeviceState) {
    let su = Session::signup(d, cfg.clone(), name, PW, None, "Laptop", now()).await.unwrap();
    (su.session, su.device)
}

/// Signs in again from a device the account already approved.
pub async fn login(d: &Device, cfg: &ClientConfig, name: &str, dev: &DeviceState) -> Result<Session> {
    match Session::login(d, cfg.clone(), name, PW, Some(dev)).await? {
        Login::Ready(s) => Ok(s),
        Login::NeedsApproval(_) => Err(err(403, "needs_approval")),
    }
}
