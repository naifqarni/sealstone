//! End-to-end client flows against an in-memory reference server with a
//! real transparency log and two witnesses. Also a reference for what the
//! real server must do. Run: `cargo test -p sealstone-core --features insecure-test-fast-ksf`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use opaque_ke::*;
use sealstone_core::account::DeviceState;
use sealstone_core::account::SealedBundle;
use sealstone_core::api::{self, AclChange, LogLeaf};
use sealstone_core::auth::{self, ActiveSuite as S};
use sealstone_core::client::{ClientConfig, ClientError, Login, Result, Session, Signup, Transport, TrustState};
use sealstone_core::crypto::{self, Hash, SigningKey};
use sealstone_core::fixed;
use sealstone_core::identity::IdentityRecord;
use sealstone_core::map::Map;
use sealstone_core::merkle;
use sealstone_core::note::{self, Checkpoint, NoteVerifier, TrustPolicy, VerifierKind};
use sealstone_core::space::{self, Role, SpaceHead, SpaceId};

const ORIGIN: &str = "test.example/sealstone-log";

fn now() -> u64 {
    1_000_000
}

struct User {
    file: ServerRegistration<S>,
    identity: IdentityRecord,
    log_index: u64,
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

struct Sess {
    user: String,
    sid: [u8; 16],
    device: Option<api::DeviceId>,
}

#[derive(Default)]
struct SpaceRow {
    entries: Vec<(Vec<u8>, u64)>,
    head: Hash,
    acl: BTreeMap<String, Role>,
}

struct Server {
    setup: ServerSetup<S>,
    users: BTreeMap<String, User>,
    logins: BTreeMap<[u8; 16], (String, ServerLogin<S>)>,
    sessions: BTreeMap<[u8; 32], Sess>,
    requests: BTreeMap<[u8; 16], DevRequest>,
    challenges: BTreeMap<[u8; 32], String>,
    spaces: BTreeMap<SpaceId, SpaceRow>,
    blobs: BTreeMap<(SpaceId, Hash), Vec<u8>>,
    leaves: Vec<Hash>,
    leaf_bytes: Vec<Vec<u8>>,
    map: Map,
    /// The map as of each published log size, for proofs.
    maps: BTreeMap<u64, Map>,
    log_key: SigningKey,
    witnesses: Vec<SigningKey>,
    /// Attacks to switch on.
    evil: Evil,
}

#[derive(Default, Clone)]
struct Evil {
    drop_entry: Option<u64>,
    swap_identity_of: Option<(String, IdentityRecord)>,
    fork_checkpoint: bool,
    /// Hide a space's newest entry from everyone.
    hide_tail: bool,
    /// Accept appends but keep them out of the log (a private fork).
    skip_log: bool,
    /// Leave every space out of this user's space list.
    hide_spaces_from: Option<String>,
    /// Append a copy of the newest entry to every batch (breaks the chain).
    garbage_tail: bool,
}

type Shared = Rc<RefCell<Server>>;

fn new_server() -> (Shared, ClientConfig) {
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
    };
    (Rc::new(RefCell::new(s)), ClientConfig { trust, now })
}

/// One browser: its own cookie jar.
struct Device {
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
    fn append_leaf(&mut self, leaf: LogLeaf) -> u64 {
        let idx = self.push(leaf);
        let mr = LogLeaf::MapRoot { root: self.map.root(), covers: self.leaves.len() as u64 };
        self.push(mr);
        self.maps.insert(self.leaves.len() as u64, self.map.clone());
        idx
    }

    fn push(&mut self, leaf: LogLeaf) -> u64 {
        let idx = self.leaves.len() as u64;
        self.map.apply(idx, &leaf).expect("the reference server keeps the log rules");
        self.leaf_bytes.push(leaf.encode());
        self.leaves.push(leaf.leaf_hash());
        idx
    }

    fn checkpoint(&self) -> String {
        let mut leaves = self.leaves.clone();
        if self.evil.fork_checkpoint && !leaves.is_empty() {
            leaves[0][0] ^= 1;
        }
        let cp = Checkpoint { origin: ORIGIN.into(), size: leaves.len() as u64, root: merkle::root(&leaves) };
        let mut n = note::sign_checkpoint(&cp, ORIGIN, &self.log_key).unwrap();
        for (i, w) in self.witnesses.iter().enumerate() {
            n.sigs.push(note::cosign(&n.text, &format!("w{i}.example"), w, now()).unwrap());
        }
        n.to_string()
    }

    /// A new identity version: must follow the last one (the map checks
    /// the same rules and the auditors replay them), then it is logged.
    /// Devices not in it lose their bundles and sessions.
    fn new_version(&mut self, user: &str, record: IdentityRecord, bundles: Vec<api::DeviceBundle>) -> Result<u64> {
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
                let (tok, info) = s.start_session(&user, r.device_id);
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
                let r: api::RecoveryOpen = dec(&body)?;
                let wrong = || err(403, "recovery_code_wrong");
                if s.challenges.get(&r.challenge) != Some(&r.username) {
                    return Err(wrong());
                }
                let u = s.users.get(&r.username).ok_or_else(wrong)?;
                api::verify_account_proof(&u.identity.identity.recovery_sign_pk, &r.username, &r.challenge, "recovery-open", &[], &r.signature)
                    .map_err(|_| wrong())?;
                ok(&api::RecoveryChallenge { challenge: r.challenge, identity: u.identity.clone(), recovery_bundle: u.rec.clone() })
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
                if let Some((who, rec)) = &s.evil.swap_identity_of {
                    if who == name {
                        return ok(&api::IdentityLookup { record: rec.clone(), log_index: 0 });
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
                let shown = row.entries.len() - usize::from(s.evil.hide_tail);
                let entries = row
                    .entries
                    .iter()
                    .take(shown)
                    .enumerate()
                    .skip(from)
                    .filter(|(i, _)| s.evil.drop_entry != Some(*i as u64))
                    .map(|(_, (b, idx))| api::StoredEntry { bytes: b.clone(), log_index: *idx })
                    .collect::<Vec<_>>();
                let mut entries = entries;
                if s.evil.garbage_tail
                    && let Some(last) = entries.last().cloned()
                {
                    entries.push(api::StoredEntry { bytes: last.bytes, log_index: last.log_index + 1 });
                }
                ok(&api::EntryBatch { entries, next_seq: shown as u64 })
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

fn device(s: &Shared) -> Device {
    Device { server: s.clone(), cookie: RefCell::new(None) }
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    pollster::block_on(f)
}

const PW: &str = "copper lantern quietly orbits 77";
const PW2: &str = "violet harbor dances under 9 moons";
const PW3: &str = "seven pebbles whisper to the glacier";

async fn signup(d: &Device, cfg: &ClientConfig, name: &str) -> (Session, DeviceState) {
    let su = Session::signup(d, cfg.clone(), name, PW, None, "Laptop", now()).await.unwrap();
    (su.session, su.device)
}

fn ready(l: Result<Login>) -> Session {
    match l.unwrap() {
        Login::Ready(s) => s,
        Login::NeedsApproval(_) => panic!("expected an approved device"),
    }
}

#[test]
fn full_flow_two_people() {
    run(async {
        let (srv, cfg) = new_server();
        let (sara_dev, ali_dev) = (device(&srv), device(&srv));
        let (mut sara, _) = signup(&sara_dev, &cfg, "sara").await;
        let (mut ali, _) = signup(&ali_dev, &cfg, "ali").await;
        sara.check_own_identity(&sara_dev).await.unwrap();

        // Personal space works.
        let mine = sara.personal_space;
        sara.sync_all(&sara_dev).await.unwrap();
        let f = sara.upload(&sara_dev, &mine, None, "notes.txt", "text/plain", 1, b"hello").await.unwrap();
        let v = sara.file_version(&mine, &f, None).unwrap();
        let mut got = Vec::new();
        sara.download(&sara_dev, &mine, &v, |c| got.extend(c)).await.unwrap();
        assert_eq!(got, b"hello");

        // Shared space with a member.
        let fin = sara.create_space(&sara_dev, "Finance").await.unwrap();
        let big: Vec<u8> = (0..(5 << 20)).map(|i| (i % 253) as u8).collect();
        let report = sara.upload(&sara_dev, &fin, None, "report.bin", "application/octet-stream", 1, &big).await.unwrap();
        sara.share(&sara_dev, &fin, "ali", Role::Editor).await.unwrap();

        let ids = ali.sync_all(&ali_dev).await.unwrap();
        assert!(ids.contains(&fin));
        let v = ali.space(&fin).unwrap();
        assert_eq!(v.name, "Finance");
        assert!(v.problems.is_empty());
        let fv = ali.file_version(&fin, &report, None).unwrap();
        let mut got = Vec::new();
        ali.download(&ali_dev, &fin, &fv, |c| got.extend(c)).await.unwrap();
        assert_eq!(got, big);
        let st = ali.space_status(&fin).unwrap();
        assert_eq!(st.pending, 0);
        assert_eq!(st.witnesses.len(), 2);

        // Ali writes; Sara sees it.
        let folder = ali.new_folder(&ali_dev, &fin, None, "Q4").await.unwrap();
        sara.sync_space(&sara_dev, &fin).await.unwrap();
        assert!(sara.space(&fin).unwrap().nodes.contains_key(&folder));

        // An editor can't add members.
        assert!(matches!(ali.share(&ali_dev, &fin, "sara", Role::Viewer).await, Err(ClientError::NotAllowed { .. })));

        // Sara removes Ali; Ali can't read what comes after.
        sara.remove_member(&sara_dev, &fin, "ali").await.unwrap();
        let after = sara.upload(&sara_dev, &fin, None, "after.txt", "text/plain", 1, b"secret").await.unwrap();
        assert!(ali.sync_space(&ali_dev, &fin).await.is_err() || !ali.space(&fin).unwrap().nodes.contains_key(&after));
        sara.sync_all(&sara_dev).await.expect("owner sync after removing a member");
        assert!(sara.held_replacements().is_empty());
    });
}

#[test]
fn devices_reload_password_change_and_recovery() {
    run(async {
        let (srv, cfg) = new_server();
        let d = device(&srv);
        let su = Session::signup(&d, cfg.clone(), "sara", PW, None, "Laptop", now()).await.unwrap();
        let code = su.recovery_code.display();
        assert!(su.recovery_code.confirm_group(2, &code[5..9]));
        let (s, laptop) = (su.session, su.device);

        // Reload: reopen from the device state, the tab's key and the cookie.
        let key = s.reload_key();
        let again = Session::resume(&d, cfg.clone(), &laptop, &key).await.unwrap();
        assert_eq!(again.username(), "sara");
        // Another browser's cookie doesn't open this device's bundle.
        let d2 = device(&srv);
        let Login::NeedsApproval(mut pending) = Session::login(&d2, cfg.clone(), "sara", PW, None).await.unwrap() else {
            panic!("new browser must need approval")
        };
        assert!(Session::resume(&d2, cfg.clone(), &laptop, &key).await.is_err());
        // A copied device state alone (no password) opens nothing; with the
        // password it signs in as that device.
        let mut s = ready(Session::login(&device(&srv), cfg.clone(), "sara", PW, Some(&laptop)).await);

        // A new browser asks; the laptop approves with the code it shows.
        let shown = pending.request_device(&d2, "Phone").await.unwrap();
        assert!(pending.poll(&d2).await.unwrap().is_none());
        let reqs = s.pending_devices(&d).await.unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].name, "Phone");
        // A wrong code (say, from a phisher's own request) is refused.
        let other = sealstone_core::account::display_approval_code(&[9; 16]);
        assert!(matches!(s.approve_device(&d, &reqs[0], &other).await, Err(ClientError::NotAllowed { code: "device_code_mismatch", .. })));
        // A server that swaps the new device's key changes the code.
        let mut swapped = reqs[0].clone();
        swapped.kem_pk = sealstone_core::crypto::KemSecret::generate().public().to_vec();
        assert!(s.approve_device(&d, &swapped, &shown).await.is_err());
        s.approve_device(&d, &reqs[0], &shown.to_lowercase()).await.unwrap();
        let (phone_s, phone) = pending.poll(&d2).await.unwrap().unwrap();
        assert_eq!(phone_s.account.record, s.account.record);
        assert_eq!(s.devices(&d).await.unwrap().devices.len(), 2);
        ready(Session::login(&device(&srv), cfg.clone(), "sara", PW, Some(&phone)).await);
        // A session opened before the approval follows the new version
        // (same keys, still listed) instead of failing.
        let mut again = again;
        again.sync_all(&d).await.unwrap();
        assert_eq!(again.account.record, s.account.record);
        assert_eq!(again.new_devices(), &[phone.device_id]);

        // Wrong password.
        assert!(matches!(Session::login(&device(&srv), cfg.clone(), "sara", "not the password!!", Some(&laptop)).await, Err(ClientError::WrongPassword)));
        // Weak passwords are refused before anything is sent.
        assert!(matches!(s.change_password(&d, PW, "password123456").await, Err(ClientError::NotAllowed { code: "password_weak", .. })));
        // The current password is re-checked.
        assert!(matches!(s.change_password(&d, "wrong current password", PW2).await, Err(ClientError::WrongPassword)));
        // Unknown user looks the same.
        assert!(matches!(Session::login(&device(&srv), cfg.clone(), "nobody", PW, None).await, Err(ClientError::WrongPassword)));

        // Password change: every device keeps working with the new password.
        s.change_password(&d, PW, PW2).await.unwrap();
        assert!(Session::login(&device(&srv), cfg.clone(), "sara", PW, Some(&laptop)).await.is_err());
        ready(Session::login(&device(&srv), cfg.clone(), "sara", PW2, Some(&laptop)).await);
        ready(Session::login(&device(&srv), cfg.clone(), "sara", PW2, Some(&phone)).await);

        // The device list is in the logged identity.
        assert_eq!(s.account.record.identity.devices.len(), 2);
        assert_eq!(s.account.record.identity.version, 1);
        // This device can't remove itself.
        assert!(s.remove_devices(&d, PW2, &[laptop.device_id]).await.is_err());
        // Removing the phone: new account keys, logged; the phone can't
        // open the account any more, the laptop gets the new keys.
        let old_safety = s.safety_number();
        s.remove_devices(&d, PW2, &[phone.device_id]).await.unwrap();
        assert_ne!(s.safety_number(), old_safety);
        assert_eq!(s.account.record.identity.devices.len(), 1);
        assert!(matches!(Session::login(&device(&srv), cfg.clone(), "sara", PW2, Some(&phone)).await, Ok(Login::NeedsApproval(_))));
        let mut l2 = ready(Session::login(&device(&srv), cfg.clone(), "sara", PW2, Some(&laptop)).await);
        assert_eq!(l2.account.record, s.account.record);
        // A session opened before a change elsewhere notices it.
        let dd = device(&srv);
        let mut l3 = ready(Session::login(&dd, cfg.clone(), "sara", PW2, Some(&laptop)).await);
        l3.sync_all(&dd).await.unwrap();
        s.rotate_keys(&d, PW2, &[]).await.unwrap();
        assert!(matches!(l3.sync_all(&dd).await, Err(ClientError::AccountChanged { by_recovery: false }) | Err(ClientError::Server { status: 401, .. })));
        drop(l2.sync_all(&device(&srv)).await);

        // Recovery with the code: new keys, new code, this browser becomes
        // the only device (the laptop is removed).
        let d3 = device(&srv);
        let r = Session::recover(&d3, cfg.clone(), "sara", &code, PW3, "Desktop", false).await.unwrap();
        assert_ne!(r.recovery_code.display(), code);
        assert!(matches!(r.session.account.record.authority, sealstone_core::identity::Authority::Recovery(_)));
        ready(Session::login(&device(&srv), cfg.clone(), "sara", PW3, Some(&r.device)).await);
        assert!(matches!(Session::login(&device(&srv), cfg.clone(), "sara", PW3, Some(&laptop)).await, Ok(Login::NeedsApproval(_))));
        // The old code no longer works.
        assert!(Session::recover(&device(&srv), cfg.clone(), "sara", &code, PW2, "x", true).await.is_err());
        // A new code from a signed-in device: the old one stops working.
        let mut rs = r.session;
        assert!(rs.new_recovery_code(&d3, PW3, &code).await.is_err(), "a device alone can't change the code");
        let keys_before = rs.account.record.identity.sign_pk;
        let code_b = rs.new_recovery_code(&d3, PW3, &r.recovery_code.display()).await.unwrap();
        // REV-08: the account keys are replaced as well.
        assert_ne!(rs.account.record.identity.sign_pk, keys_before);
        assert!(Session::recover(&device(&srv), cfg.clone(), "sara", &r.recovery_code.display(), PW2, "x", true).await.is_err());
        let r = Signup { session: rs, recovery_code: code_b, device: r.device };
        // Keeping the other devices: they get the new keys.
        let code2 = r.recovery_code.display();
        let r2 = Session::recover(&device(&srv), cfg.clone(), "sara", &code2, PW, "Tablet", true).await.unwrap();
        assert_eq!(r2.session.account.record.identity.devices.len(), 2);
        ready(Session::login(&device(&srv), cfg.clone(), "sara", PW, Some(&r.device)).await);
    });
}

#[test]
fn lying_server_is_caught() {
    run(async {
        let (srv, cfg) = new_server();
        let (d, e) = (device(&srv), device(&srv));
        let (mut sara, laptop) = signup(&d, &cfg, "sara").await;
        let (mallory, _) = signup(&e, &cfg, "mallory").await;
        signup(&device(&srv), &cfg, "ali").await;
        let fin = sara.create_space(&d, "Finance").await.unwrap();
        sara.upload(&d, &fin, None, "a", "text/plain", 1, b"a").await.unwrap();
        sara.upload(&d, &fin, None, "b", "text/plain", 1, b"b").await.unwrap();

        // Hiding an entry from a fresh device breaks the chain.
        srv.borrow_mut().evil.drop_entry = Some(1);
        let d4 = device(&srv);
        let mut fresh = ready(Session::login(&d4, cfg.clone(), "sara", PW, Some(&laptop)).await);
        assert!(fresh.sync_space(&d4, &fin).await.is_err());
        srv.borrow_mut().evil.drop_entry = None;

        // Hiding the newest entry (say, a removal): the witnessed map knows.
        srv.borrow_mut().evil.hide_tail = true;
        let d5 = device(&srv);
        let mut fresh = ready(Session::login(&d5, cfg.clone(), "sara", PW, Some(&laptop)).await);
        let e = fresh.sync_space(&d5, &fin).await.err().expect("hidden entry must be caught");
        assert!(e.to_string().contains("holding back"), "{e}");
        srv.borrow_mut().evil.hide_tail = false;

        // Handing out Mallory's key as "ali".
        srv.borrow_mut().evil.swap_identity_of = Some(("ali".into(), mallory.account.record.clone()));
        assert!(sara.share(&d, &fin, "ali", Role::Editor).await.is_err());
        srv.borrow_mut().evil.swap_identity_of = None;

        // A private fork: the server takes a write but never logs it. The
        // writer is told, and nobody builds on it.
        srv.borrow_mut().evil.skip_log = true;
        let e = sara.upload(&d, &fin, None, "c", "text/plain", 1, b"c").await.err().expect("unlogged write must fail");
        assert!(e.to_string().contains("not confirmed"), "{e}");
        srv.borrow_mut().evil.skip_log = false;

        // A forked log: same size, different root.
        sara.refresh_log(&d).await.unwrap();
        srv.borrow_mut().evil.fork_checkpoint = true;
        assert!(sara.refresh_log(&d).await.is_err());
        srv.borrow_mut().evil.fork_checkpoint = false;
    });
}

#[test]
fn memory_between_sign_ins() {
    run(async {
        let (srv, cfg) = new_server();
        let d = device(&srv);
        let (mut sara, laptop) = signup(&d, &cfg, "sara").await;
        let fin = sara.create_space(&d, "Finance").await.unwrap();
        sara.upload(&d, &fin, None, "a", "text/plain", 1, b"a").await.unwrap();
        sara.sync_all(&d).await.unwrap();
        let saved = TrustState::decode(&sara.export_trust().encode()).unwrap();
        assert!(saved.log.is_some() && !saved.heads.is_empty());

        // Next visit: consistent state loads and syncs.
        let mut next = ready(Session::login(&d, cfg.clone(), "sara", PW, Some(&laptop)).await);
        next.import_trust(&saved).unwrap();
        next.sync_all(&d).await.unwrap();

        // A log that is shorter than what this device saw is a rollback.
        let mut rolled = saved.clone();
        rolled.log = rolled.log.map(|(n, r)| (n + 10, r));
        let mut s2 = ready(Session::login(&d, cfg.clone(), "sara", PW, Some(&laptop)).await);
        s2.import_trust(&rolled).unwrap();
        assert!(s2.sync_all(&d).await.is_err());

        // A space whose history differs from what this device saw.
        let mut forked = saved.clone();
        for h in forked.heads.iter_mut() {
            h.2 = api::HashBytes([7; 32]);
        }
        let mut s3 = ready(Session::login(&d, cfg.clone(), "sara", PW, Some(&laptop)).await);
        s3.import_trust(&forked).unwrap();
        // Only that space is marked; the others (and sign-in) carry on.
        s3.sync_all(&d).await.unwrap();
        assert!(s3.space_error(&fin).is_some());
        assert!(s3.sync_space(&d, &fin).await.is_err());
    });
}

#[test]
fn rotation_moves_spaces_and_others_follow() {
    run(async {
        let (srv, cfg) = new_server();
        let (sd, ad, cd) = (device(&srv), device(&srv), device(&srv));
        let (mut sara, sara_dev) = signup(&sd, &cfg, "sara").await;
        let (mut ali, _) = signup(&ad, &cfg, "ali").await;
        let (mut cem, cem_dev) = signup(&cd, &cfg, "cem").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        let doc = sara.upload(&sd, &fin, None, "a.txt", "text/plain", 1, b"before").await.unwrap();
        sara.share(&sd, &fin, "ali", Role::Editor).await.unwrap();
        sara.share(&sd, &fin, "cem", Role::Editor).await.unwrap();
        ali.sync_all(&ad).await.unwrap();
        cem.sync_all(&cd).await.unwrap();
        let old_epoch = ali.space(&fin).unwrap().epoch;

        // Ali thinks his keys leaked: new keys; he moves himself in every
        // space (and the old files stay readable).
        let old_ali = ali.account.sign_pk();
        ali.rotate_keys(&ad, PW, &[]).await.unwrap();
        let v = ali.space(&fin).unwrap();
        assert!(v.problems.is_empty(), "{:?}", v.problems);
        assert!(v.epoch > old_epoch);
        assert_eq!(v.role_of(&ali.account.sign_pk()), Some(Role::Editor));
        assert_eq!(v.role_of(&old_ali), None);
        let fv = ali.file_version(&fin, &doc, None).unwrap();
        let mut got = Vec::new();
        ali.download(&ad, &fin, &fv, |c| got.extend(c)).await.unwrap();
        assert_eq!(got, b"before");

        // Cem never looked Ali up (Sara added both), but still hears of it.
        cem.sync_all(&cd).await.unwrap();
        assert!(cem.key_changes().iter().any(|c| c.username == "ali" && !c.by_recovery), "{:?}", cem.key_changes());
        // Sara sees the change, with the new safety number to compare.
        sara.sync_all(&sd).await.unwrap();
        let ch = sara.key_changes().to_vec();
        assert_eq!(ch.len(), 1, "{ch:?}");
        assert_eq!(ch[0].username, "ali");
        assert!(!ch[0].by_recovery);
        assert_eq!(ch[0].new_safety_number, ali.safety_number());
        let after = sara.upload(&sd, &fin, None, "b.txt", "text/plain", 1, b"after").await.unwrap();
        ali.sync_space(&ad, &fin).await.unwrap();
        assert!(ali.space(&fin).unwrap().nodes.contains_key(&after));

        // Cem rotates while the server hides the space from him: he can't
        // move himself there, so Sara (an owner) swaps in his new keys.
        srv.borrow_mut().evil.hide_spaces_from = Some("cem".into());
        let old_cem = cem.account.sign_pk();
        cem.rotate_keys(&cd, PW, &[]).await.unwrap();
        // Cem is told the space is no longer given to him (REV-17).
        assert!(cem.lost_spaces().iter().any(|l| l.id == fin && l.name.as_deref() == Some("Finance")));
        assert!(cem.space(&fin).is_none());
        srv.borrow_mut().evil.hide_spaces_from = None;
        sara.sync_all(&sd).await.unwrap();
        let v = sara.space(&fin).unwrap();
        assert_eq!(v.role_of(&old_cem), None);
        assert_eq!(v.role_of(&cem.account.sign_pk()), Some(Role::Editor));
        let d = device(&srv);
        let mut cem2 = ready(Session::login(&d, cfg.clone(), "cem", PW, Some(&cem_dev)).await);
        cem2.sync_all(&d).await.unwrap();
        assert!(cem2.space(&fin).unwrap().nodes.contains_key(&after));

        // Dana's recovery code is used (by her, or by someone who found
        // it): her own space moves, but Sara's space waits for Sara to
        // compare the new safety number (SEAL-42).
        let dd = device(&srv);
        let su = Session::signup(&dd, cfg.clone(), "dana", PW, None, "Laptop", now()).await.unwrap();
        let dana_code = su.recovery_code.display();
        let mut dana = su.session;
        let dmine = dana.personal_space;
        dana.upload(&dd, &dmine, None, "d.txt", "text/plain", 1, b"d").await.unwrap();
        sara.share(&sd, &fin, "dana", Role::Editor).await.unwrap();
        dana.sync_all(&dd).await.unwrap();
        let old_dana = dana.account.sign_pk();
        let d2 = device(&srv);
        let mut dana = Session::recover(&d2, cfg.clone(), "dana", &dana_code, PW3, "New laptop", false).await.unwrap().session;
        dana.sync_all(&d2).await.unwrap();
        assert_eq!(dana.space(&dmine).unwrap().role_of(&dana.account.sign_pk()), Some(Role::Owner));
        assert_eq!(dana.space(&fin).unwrap().role_of(&old_dana), Some(Role::Editor), "not let in by herself");
        sara.sync_all(&sd).await.unwrap();
        let held = sara.held_replacements().to_vec();
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(held[0].username, "dana");
        assert_eq!(held[0].new_safety_number, dana.safety_number());
        assert!(sara.key_changes().iter().any(|c| c.username == "dana" && c.by_recovery));
        // Suspended: the old keys (which the code also opened) are out, so
        // whoever used the code reads nothing new (SEAL-44).
        assert_eq!(sara.space(&fin).unwrap().role_of(&old_dana), None);
        assert_eq!(held[0].role, Role::Editor);
        let secret = sara.upload(&sd, &fin, None, "while-held.txt", "text/plain", 1, b"s").await.unwrap();
        let _ = dana.sync_all(&d2).await;
        assert!(dana.space(&fin).is_none_or(|v| !v.nodes.contains_key(&secret)), "the recovered session must not read new files while held");
        // After a reload (a new session) the card comes back.
        let saved = sara.export_trust();
        let sd2 = device(&srv);
        let mut sara = ready(Session::login(&sd2, cfg.clone(), "sara", PW, Some(&sara_dev)).await);
        sara.import_trust(&saved).unwrap();
        sara.sync_all(&sd2).await.unwrap();
        assert_eq!(sara.held_replacements(), &held[..]);
        let sd = sd2;
        sara.let_back_in(&sd, &fin, &held[0].old_sign_pk).await.unwrap();
        assert!(sara.held_replacements().is_empty());
        dana.sync_all(&d2).await.unwrap();
        assert_eq!(dana.space(&fin).unwrap().role_of(&dana.account.sign_pk()), Some(Role::Editor));
        assert!(dana.space(&fin).unwrap().nodes.contains_key(&after));
        assert!(dana.space(&fin).unwrap().nodes.contains_key(&secret));

        // A server can't roll Ali back to his old keys for Sara.
        let old_rec = srv.borrow().users["ali"].history[0].0.clone();
        srv.borrow_mut().evil.swap_identity_of = Some(("ali".into(), old_rec));
        assert!(sara.lookup(&sd, "ali").await.is_err());
        srv.borrow_mut().evil.swap_identity_of = None;
    });
}

#[test]
fn a_forged_member_record_does_not_poison_contacts() {
    run(async {
        use sealstone_core::identity::{Account, AccountSecrets, Authority, sign_change, sign_version};
        let (srv, cfg) = new_server();
        let (sd, cd) = (device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let (mut cem, _) = signup(&cd, &cfg, "cem").await;
        signup(&device(&srv), &cfg, "ali").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        sara.share(&sd, &fin, "cem", Role::Editor).await.unwrap();
        // Sara (a malicious owner) adds a made-up "ali" at version 1000.
        let real = sara.lookup(&sd, "ali").await.unwrap();
        let fs = AccountSecrets::generate();
        let mut id = real.identity.clone();
        id.version = 1000;
        id.prev = [7; 32];
        id.sign_pk = fs.sign_pk();
        id.kem_pk = fs.kem_pk();
        let forged = sign_version(id, &fs, |m| Authority::Account(sign_change(&fs.signing(), m))).unwrap();
        let _ = Account::from_secrets(forged.clone(), &fs).unwrap();
        sara.sync_space(&sd, &fin).await.unwrap();
        let v = sara.space(&fin).unwrap();
        let ring = v.keyring().unwrap();
        let e = v.writer(&sara.account, &ring).add_member(&forged, Role::Editor, 0).unwrap();
        let req = api::AppendEntry { entry: e.encode(), acl: None };
        let _: Vec<u8> = sealstone_core::client::Transport::post(&sd, &format!("/spaces/{}/entries", hex::encode(fin)), fixed::encode(&req)).await.unwrap();
        // Cem's device refuses the entry (the log holds no such record), and
        // the real ali still checks out.
        cem.sync_all(&cd).await.unwrap();
        let v = cem.space(&fin).unwrap();
        assert!(v.members.iter().all(|(p, _)| p.sign_pk != forged.identity.sign_pk));
        assert_eq!(v.problems.len(), 1);
        let got = cem.lookup(&cd, "ali").await.unwrap();
        assert_eq!(got, real);
        assert!(cem.export_trust().contacts.iter().all(|r| r != &forged));
    });
}

/// F3 (formal analysis): an editor signs a second, unlogged version of
/// their account and moves the space to it.

#[test]
fn an_unlogged_successor_is_refused_and_the_space_keeps_working() {
    run(async {
        use sealstone_core::identity::{Account, AccountSecrets, Authority, sign_change, sign_version};
        let (srv, cfg) = new_server();
        let (sd, ad) = (device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let (mut ali, _) = signup(&ad, &cfg, "ali").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        sara.share(&sd, &fin, "ali", Role::Editor).await.unwrap();
        ali.sync_all(&ad).await.unwrap();
        sara.sync_all(&sd).await.unwrap();
        // Ali (an ordinary editor running his own client) logs a normal
        // key change, as /identity/rotate would accept it.
        let v0 = ali.account.record.clone();
        let fs = AccountSecrets::generate();
        let mut id = v0.identity.clone();
        id.version += 1;
        id.prev = v0.hash();
        id.sign_pk = fs.sign_pk();
        id.kem_pk = fs.kem_pk();
        let v1 = sign_version(id.clone(), &fs, |m| Authority::Account(sign_change(&ali.account.signing, m))).unwrap();
        srv.borrow_mut().new_version("ali", v1.clone(), vec![]).unwrap();
        // A second, unlogged version 1 with the same keys.
        id.created_at += 1;
        let fork = sign_version(id, &fs, |m| Authority::Account(sign_change(&ali.account.signing, m))).unwrap();
        assert_ne!(fork, v1);
        let fork_acct = Account::from_secrets(fork.clone(), &fs).unwrap();
        let v = ali.space(&fin).unwrap();
        let ring = v.keyring().unwrap();
        let old = v0.identity.sign_pk;
        let after: Vec<_> = v.members.iter().map(|(p, _)| if p.sign_pk == old { fork.identity.clone() } else { p.clone() }).collect();
        let refs: Vec<_> = after.iter().collect();
        let (e, _) = v.writer(&fork_acct, &ring).replace_member(&old, &[], &fork, 0, &refs).unwrap();
        let req = api::AppendEntry { entry: e.encode(), acl: None };
        let _: Vec<u8> = sealstone_core::client::Transport::post(&ad, &format!("/spaces/{}/entries", hex::encode(fin)), fixed::encode(&req)).await.unwrap();
        // The honest server took it (author = Ali's current key).
        // F3: the entry is refused (the log holds another version 1), so the
        // space keeps working and the owner can still act.
        sara.sync_all(&sd).await.unwrap();
        assert!(sara.space(&fin).unwrap().problems.iter().any(|p| p.author == fork.identity.sign_pk));
        assert!(sara.space(&fin).unwrap().members.iter().all(|(p, _)| p != &fork.identity));
        sara.upload(&sd, &fin, None, "x.txt", "text/plain", 1, b"x").await.unwrap();
        sara.remove_member(&sd, &fin, "ali").await.unwrap();
        assert!(sara.space(&fin).unwrap().members.iter().all(|(p, _)| p.username != "ali"));
    });
}

/// REV-17: a recovery followed by an ordinary key change still warns as a
/// recovery; the newest version alone would say it wasn't one.
#[test]
fn a_recovery_before_the_newest_version_still_counts() {
    run(async {
        let (srv, cfg) = new_server();
        let (sd, dd) = (device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let su = Session::signup(&dd, cfg.clone(), "dana", PW, None, "Laptop", now()).await.unwrap();
        let code = su.recovery_code.display();
        sara.lookup(&sd, "dana").await.unwrap();
        let d2 = device(&srv);
        let mut dana = Session::recover(&d2, cfg.clone(), "dana", &code, PW3, "New laptop", false).await.unwrap().session;
        dana.sync_all(&d2).await.unwrap();
        dana.rotate_keys(&d2, PW3, &[]).await.unwrap();
        assert!(matches!(dana.account.record.authority, sealstone_core::identity::Authority::Account(_)));
        sara.lookup(&sd, "dana").await.unwrap();
        assert!(sara.key_changes().iter().any(|c| c.username == "dana" && c.by_recovery), "{:?}", sara.key_changes());
    });
}

/// REV-17: a space this device opened before, withheld at the next sign-in,
/// is reported too, not only one lost during a session.
#[test]
fn a_space_withheld_across_sign_ins_is_reported() {
    run(async {
        let (srv, cfg) = new_server();
        let (sd, ad) = (device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let (mut ali, ali_dev) = signup(&ad, &cfg, "ali").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        sara.share(&sd, &fin, "ali", Role::Editor).await.unwrap();
        ali.sync_all(&ad).await.unwrap();
        let saved = ali.export_trust();
        srv.borrow_mut().evil.hide_spaces_from = Some("ali".into());
        let d = device(&srv);
        let mut ali2 = ready(Session::login(&d, cfg.clone(), "ali", PW, Some(&ali_dev)).await);
        ali2.import_trust(&saved).unwrap();
        ali2.sync_all(&d).await.unwrap();
        assert!(ali2.lost_spaces().iter().any(|l| l.id == fin && l.name.is_none()), "{:?}", ali2.lost_spaces());
        // Once per session.
        ali2.clear_lost_spaces();
        ali2.sync_all(&d).await.unwrap();
        assert!(ali2.lost_spaces().is_empty());
    });
}

// ---------------------------------------------------------------------------
// Findings from the fresh review, Dec 31, fixed in PR 31: regression tests.
// Each asserts the fixed behaviour.
// ---------------------------------------------------------------------------

/// SEAL-55 (REV-02): a stranger shares a space and adds a self-signed,
/// never-logged record of the victim; the victim must still sync and sign in.
#[test]
fn seal55_stranger_cannot_lock_victim_out_of_sync_all() {
    run(async {
        use sealstone_core::identity::{AccountSecrets, Authority, sign_change, sign_version};
        let (srv, cfg) = new_server();
        let (md, vd) = (device(&srv), device(&srv));
        let (mut mallory, _) = signup(&md, &cfg, "mallory").await;
        let (mut victim, _) = signup(&vd, &cfg, "victim").await;
        // The victim works normally.
        victim.sync_all(&vd).await.unwrap();
        let mine = victim.personal_space;
        victim.upload(&vd, &mine, None, "a.txt", "text/plain", 1, b"x").await.unwrap();
        victim.sync_all(&vd).await.unwrap();

        // Mallory, a stranger, shares a space with the victim (no consent
        // needed) and then adds a self-signed record claiming to be the
        // victim, one version ahead of the real one (never logged).
        let sp = mallory.create_space(&md, "Hi").await.unwrap();
        mallory.share(&md, &sp, "victim", Role::Viewer).await.unwrap();
        let real = mallory.lookup(&md, "victim").await.unwrap();
        let fs = AccountSecrets::generate();
        let mut id = real.identity.clone();
        id.version += 1;
        id.prev = [7; 32];
        id.sign_pk = fs.sign_pk();
        id.kem_pk = fs.kem_pk();
        let forged = sign_version(id, &fs, |m| Authority::Account(sign_change(&fs.signing(), m))).unwrap();
        mallory.sync_space(&md, &sp).await.unwrap();
        let v = mallory.space(&sp).unwrap();
        let ring = v.keyring().unwrap();
        let e = v.writer(&mallory.account, &ring).add_member(&forged, Role::Viewer, 0).unwrap();
        let req = api::AppendEntry { entry: e.encode(), acl: None };
        let _: Vec<u8> = sealstone_core::client::Transport::post(&md, &format!("/spaces/{}/entries", hex::encode(sp)), fixed::encode(&req)).await.unwrap();

        // The victim's syncs and a fresh sign-in keep working.
        let r = victim.sync_all(&vd).await;
        assert!(r.is_ok(), "a stranger's forged record of the victim stops the victim's sync: {r:?}");
        let d2 = device(&srv);
        let l = Session::login(&d2, cfg.clone(), "victim", PW, None).await;
        if let Ok(Login::Ready(mut s)) = l {
            assert!(s.sync_all(&d2).await.is_ok(), "a fresh sign-in can't sync either");
        }
    });
}

/// SEAL-65 (REV-12): restoring out of a trashed folder must not leave two
/// live items with one name.
#[test]
fn seal65_restore_out_of_trashed_folder_keeps_names_unique() {
    run(async {
        let (srv, cfg) = new_server();
        let d = device(&srv);
        let (mut s, _) = signup(&d, &cfg, "sara").await;
        let sp = s.create_space(&d, "Team").await.unwrap();
        let folder = s.new_folder(&d, &sp, None, "Old").await.unwrap();
        let inner = s.upload(&d, &sp, Some(folder), "invoice.pdf", "application/pdf", 1, b"old").await.unwrap();
        s.trash(&d, &sp, inner).await.unwrap();
        s.trash(&d, &sp, folder).await.unwrap();
        let top = s.upload(&d, &sp, None, "invoice.pdf", "application/pdf", 1, b"new").await.unwrap();
        // Restoring the inner file moves it to the top level (its folder is
        // in the trash), but the name check ran against the old folder.
        let _ = s.restore(&d, &sp, inner).await;
        let v = s.space(&sp).unwrap();
        let same: Vec<_> = v.children(None).filter(|n| !n.trashed && n.name == "invoice.pdf").map(|n| n.id).collect();
        assert!(same.len() <= 1, "two live items with one name at the top level: {same:?}");
        let _ = top;
    });
}

/// SEAL-54 (REV-01): a stranger's space marked personal must not become the
/// victim's "My files" (or any personal space other than the victim's own).
#[test]
fn seal54_stranger_cannot_plant_a_personal_space() {
    run(async {
        let (srv, cfg) = new_server();
        let (md, vd) = (device(&srv), device(&srv));
        let (mut mallory, _) = signup(&md, &cfg, "mallory").await;
        let (mut victim, _) = signup(&vd, &cfg, "victim").await;
        // Mallory makes a space whose encrypted Create says personal = true.
        // The server can't read that and records it as an ordinary space.
        let (e, _) = space::create_space(&mallory.account, "A", true).unwrap();
        let sp = e.header.space;
        let _: Vec<u8> = sealstone_core::client::Transport::post(
            &md,
            &format!("/spaces/{}/entries", hex::encode(sp)),
            fixed::encode(&api::AppendEntry { entry: e.encode(), acl: None }),
        )
        .await
        .unwrap();
        // Session::share refuses a personal space locally, so write the
        // AddMember by hand (the server allows it: the space isn't personal there).
        mallory.sync_space(&md, &sp).await.unwrap();
        let (rec, idx) = {
            let r = mallory.lookup(&md, "victim").await.unwrap();
            (r, 0u64)
        };
        let _ = idx;
        let v = mallory.space(&sp).unwrap();
        let ring = v.keyring().unwrap();
        // The log index of victim's record: v0 is the first leaf written for them.
        let li = srv.borrow().users["victim"].log_index;
        let add = v.writer(&mallory.account, &ring).add_member(&rec, Role::Editor, li).unwrap();
        let req = api::AppendEntry { entry: add.encode(), acl: Some(AclChange::Add { username: "victim".into(), role: Role::Editor }) };
        let _: Vec<u8> = sealstone_core::client::Transport::post(&md, &format!("/spaces/{}/entries", hex::encode(sp)), fixed::encode(&req)).await.unwrap();

        // The victim's device must not treat it as personal.
        let _ = victim.sync_all(&vd).await;
        let personal: Vec<SpaceId> = victim.spaces().map(|v| v.id).filter(|id| victim.is_personal(id)).collect();
        assert_eq!(personal, vec![victim.personal_space], "a space a stranger made shows as the victim's personal space");
    });
}

/// SEAL-60 (REV-07): a batch whose chain breaks partway must leave nothing
/// applied, and the next sync must work.
#[test]
fn seal60_chain_break_mid_batch_applies_nothing() {
    run(async {
        let (srv, cfg) = new_server();
        let (sd, ad) = (device(&srv), device(&srv));
        let (mut sara, _) = signup(&sd, &cfg, "sara").await;
        let (mut ali, _) = signup(&ad, &cfg, "ali").await;
        let sp = sara.create_space(&sd, "Team").await.unwrap();
        sara.share(&sd, &sp, "ali", Role::Editor).await.unwrap();
        ali.sync_space(&ad, &sp).await.unwrap();
        sara.upload(&sd, &sp, None, "one.txt", "text/plain", 1, b"1").await.unwrap();
        sara.upload(&sd, &sp, None, "two.txt", "text/plain", 1, b"2").await.unwrap();
        // The server appends junk after the two real new entries.
        srv.borrow_mut().evil.garbage_tail = true;
        assert!(ali.sync_space(&ad, &sp).await.is_err());
        assert!(ali.space(&sp).is_none_or(|v| v.nodes.is_empty()), "entries from a batch that failed its checks are shown");
        srv.borrow_mut().evil.garbage_tail = false;
        ali.sync_space(&ad, &sp).await.unwrap();
        assert_eq!(ali.space(&sp).unwrap().nodes.len(), 2);
    });
}
