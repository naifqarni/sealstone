//! End-to-end client flows against an in-memory reference server with a
//! real transparency log and two witnesses. Also a reference for what the
//! real server must do. Run: `cargo test -p sealstone-core --features insecure-test-fast-ksf`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use opaque_ke::*;
use sealstone_core::account::SealedBundle;
use sealstone_core::api::{self, AclChange, LogLeaf};
use sealstone_core::auth::{self, ActiveSuite as S};
use sealstone_core::client::{ClientConfig, ClientError, Result, Session, Transport};
use sealstone_core::crypto::{self, Hash, SigningKey};
use sealstone_core::fixed;
use sealstone_core::identity::IdentityRecord;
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
    pw: SealedBundle,
    rec: SealedBundle,
    personal: SpaceId,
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
    sessions: BTreeMap<[u8; 32], (String, [u8; 16], [u8; 32])>,
    challenges: BTreeMap<[u8; 32], String>,
    spaces: BTreeMap<SpaceId, SpaceRow>,
    blobs: BTreeMap<(SpaceId, Hash), Vec<u8>>,
    leaves: Vec<Hash>,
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
        challenges: BTreeMap::new(),
        spaces: BTreeMap::new(),
        blobs: BTreeMap::new(),
        leaves: Vec::new(),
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
    fn append_leaf(&mut self, leaf: LogLeaf) -> u64 {
        self.leaves.push(leaf.leaf_hash());
        self.leaves.len() as u64 - 1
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

    fn start_session(&mut self, user: &str) -> ([u8; 32], api::SessionInfo) {
        let token: [u8; 32] = crypto::random();
        let sid: [u8; 16] = crypto::random();
        let unlock: [u8; 32] = crypto::random();
        self.sessions.insert(token, (user.into(), sid, unlock));
        (token, self.info(user, sid, unlock))
    }

    fn info(&self, user: &str, sid: [u8; 16], unlock: [u8; 32]) -> api::SessionInfo {
        let u = &self.users[user];
        api::SessionInfo {
            identity: u.identity.clone(),
            identity_log_index: u.log_index,
            password_bundle: u.pw.clone(),
            unlock_secret: unlock,
            session_id: sid,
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
        let idx = self.append_leaf(LogLeaf::Entry { space: id, seq, entry_hash: h });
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
        s.sessions.get(&c).map(|x| x.0.clone()).ok_or(err(401, "signed_out"))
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
                if r.identity.identity.username != r.username || s.users.contains_key(&r.username) {
                    return Err(err(400, "bad_identity"));
                }
                let upload = RegistrationUpload::<S>::deserialize(&r.registration_upload).map_err(|_| err(400, "bad"))?;
                let personal = space::SignedEntry::decode(&r.personal_space).map_err(|_| err(400, "bad"))?.header.space;
                let log_index = s.append_leaf(LogLeaf::Identity(r.identity.clone()));
                s.users.insert(
                    r.username.clone(),
                    User { file: ServerRegistration::finish(upload), identity: r.identity, log_index, pw: r.password_bundle, rec: r.recovery_bundle, personal },
                );
                s.append_entry(&r.username, personal, api::AppendEntry { entry: r.personal_space, acl: None })?;
                let (tok, info) = s.start_session(&r.username);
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
                let (tok, info) = s.start_session(&user);
                *self.cookie.borrow_mut() = Some(tok);
                ok(&info)
            }
            ("GET", ["session"]) => {
                let c = self.cookie.borrow().ok_or(err(401, "signed_out"))?;
                let (u, sid, unlock) = s.sessions.get(&c).cloned().ok_or(err(401, "signed_out"))?;
                ok(&s.info(&u, sid, unlock))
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
                let payload = fixed::encode(&(&r.registration_upload, &r.password_bundle, &r.recovery_bundle));
                api::verify_account_proof(&pk, &u, &r.challenge, "password-finish", &payload, &r.signature).map_err(|_| err(403, "bad_proof"))?;
                let upload = RegistrationUpload::<S>::deserialize(&r.registration_upload).map_err(|_| err(400, "bad"))?;
                let user = s.users.get_mut(&u).unwrap();
                user.file = ServerRegistration::finish(upload);
                user.pw = r.password_bundle;
                if let Some(rec) = r.recovery_bundle {
                    user.rec = rec;
                }
                let me = *self.cookie.borrow();
                s.sessions.retain(|k, v| v.0 != u || Some(*k) == me);
                ok(&())
            }
            ("POST", ["recovery", "start"]) => {
                let r: api::RecoveryStart = dec(&body)?;
                let u = s.users.get(&r.username).ok_or(err(404, "not_found"))?;
                let (identity, recovery_bundle) = (u.identity.clone(), u.rec.clone());
                let c: [u8; 32] = crypto::random();
                s.challenges.insert(c, r.username);
                ok(&api::RecoveryChallenge { challenge: c, identity, recovery_bundle })
            }
            ("POST", ["recovery", "register-start"]) => {
                let r: api::RecoveryRegisterStart = dec(&body)?;
                if s.challenges.get(&r.challenge) != Some(&r.username) {
                    return Err(err(403, "bad_challenge"));
                }
                let pk = s.users[&r.username].identity.identity.sign_pk;
                api::verify_account_proof(&pk, &r.username, &r.challenge, "recovery-start", &r.registration_request, &r.signature).map_err(|_| err(403, "bad_proof"))?;
                let req = RegistrationRequest::<S>::deserialize(&r.registration_request).map_err(|_| err(400, "bad"))?;
                let resp = ServerRegistration::<S>::start(&s.setup, req, r.username.as_bytes()).unwrap();
                ok(&api::OpaqueResponse { message: resp.message.serialize().to_vec() })
            }
            ("POST", ["recovery", "register-finish"]) => {
                let r: api::RecoveryRegisterFinish = dec(&body)?;
                if s.challenges.remove(&r.challenge) != Some(r.username.clone()) {
                    return Err(err(403, "bad_challenge"));
                }
                let pk = s.users[&r.username].identity.identity.sign_pk;
                let payload = fixed::encode(&(&r.registration_upload, &r.password_bundle, &r.recovery_bundle));
                api::verify_account_proof(&pk, &r.username, &r.challenge, "recovery-finish", &payload, &r.signature).map_err(|_| err(403, "bad_proof"))?;
                let upload = RegistrationUpload::<S>::deserialize(&r.registration_upload).map_err(|_| err(400, "bad"))?;
                let user = s.users.get_mut(&r.username).unwrap();
                user.file = ServerRegistration::finish(upload);
                user.pw = r.password_bundle;
                user.rec = r.recovery_bundle;
                let name = r.username.clone();
                s.sessions.retain(|_, v| v.0 != name);
                let (tok, info) = s.start_session(&name);
                *self.cookie.borrow_mut() = Some(tok);
                ok(&info)
            }
            ("GET", ["identities", name]) => {
                self.user(&s)?;
                if let Some((who, rec)) = &s.evil.swap_identity_of {
                    if who == name {
                        return ok(&api::IdentityLookup { record: rec.clone(), log_index: 0 });
                    }
                }
                let u = s.users.get(*name).ok_or(err(404, "not_found"))?;
                ok(&api::IdentityLookup { record: u.identity.clone(), log_index: u.log_index })
            }
            ("GET", ["spaces"]) => {
                let u = self.user(&s)?;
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
                let entries = row
                    .entries
                    .iter()
                    .enumerate()
                    .skip(from)
                    .filter(|(i, _)| s.evil.drop_entry != Some(*i as u64))
                    .map(|(_, (b, idx))| api::StoredEntry { bytes: b.clone(), log_index: *idx })
                    .collect();
                ok(&api::EntryBatch { entries, next_seq: row.entries.len() as u64 })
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

#[test]
fn full_flow_two_people() {
    run(async {
        let (srv, cfg) = new_server();
        let (sara_dev, ali_dev) = (device(&srv), device(&srv));
        let mut sara = Session::signup(&sara_dev, cfg.clone(), "sara", PW, None, now()).await.unwrap().session;
        let mut ali = Session::signup(&ali_dev, cfg.clone(), "ali", PW, None, now()).await.unwrap().session;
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

        // Ali can't share personal space, and an editor can't add members.
        assert!(matches!(ali.share(&ali_dev, &fin, "sara", Role::Viewer).await, Err(ClientError::NotAllowed { .. })));

        // Sara removes Ali; Ali can't read what comes after.
        sara.remove_member(&sara_dev, &fin, "ali").await.unwrap();
        let after = sara.upload(&sara_dev, &fin, None, "after.txt", "text/plain", 1, b"secret").await.unwrap();
        assert!(ali.sync_space(&ali_dev, &fin).await.is_err() || !ali.space(&fin).unwrap().nodes.contains_key(&after));
    });
}

#[test]
fn reload_password_change_and_recovery() {
    run(async {
        let (srv, cfg) = new_server();
        let d = device(&srv);
        let su = Session::signup(&d, cfg.clone(), "sara", PW, None, now()).await.unwrap();
        let code = su.recovery_code.display();
        let mut s = su.session;

        // Reload: reopen from what the page kept.
        let local = s.local_unlock();
        let again = Session::resume(&d, cfg.clone(), &local).await.unwrap();
        assert_eq!(again.username(), "sara");
        // Kept bytes from another session don't open anything.
        let d2 = device(&srv);
        let other = Session::login(&d2, cfg.clone(), "sara", PW).await.unwrap();
        assert!(Session::resume(&d2, cfg.clone(), &local).await.is_err());
        drop(other);

        // Wrong password.
        assert!(matches!(Session::login(&device(&srv), cfg.clone(), "sara", "not the password!!").await, Err(ClientError::WrongPassword)));
        // Weak passwords are refused before anything is sent.
        assert!(matches!(s.change_password(&d, PW, "password123456", false).await, Err(ClientError::NotAllowed { code: "password_weak", .. })));
        // The current password is re-checked.
        assert!(matches!(s.change_password(&d, "wrong current password", PW2, false).await, Err(ClientError::WrongPassword)));
        // Unknown user looks the same.
        assert!(matches!(Session::login(&device(&srv), cfg.clone(), "nobody", PW).await, Err(ClientError::WrongPassword)));

        // Password change.
        s.change_password(&d, PW, PW2, false).await.unwrap();
        assert!(Session::login(&device(&srv), cfg.clone(), "sara", PW).await.is_err());
        Session::login(&device(&srv), cfg.clone(), "sara", PW2).await.unwrap();

        // Recovery with the code, then the new password works.
        let d3 = device(&srv);
        let r = Session::recover(&d3, cfg.clone(), "sara", &code, PW3).await.unwrap();
        assert_ne!(r.recovery_code.display(), code);
        Session::login(&device(&srv), cfg.clone(), "sara", PW3).await.unwrap();
        // The old code no longer works.
        assert!(Session::recover(&device(&srv), cfg.clone(), "sara", &code, PW2).await.is_err());
    });
}

#[test]
fn lying_server_is_caught() {
    run(async {
        let (srv, cfg) = new_server();
        let (d, e) = (device(&srv), device(&srv));
        let mut sara = Session::signup(&d, cfg.clone(), "sara", PW, None, now()).await.unwrap().session;
        let mallory = Session::signup(&e, cfg.clone(), "mallory", PW, None, now()).await.unwrap().session;
        Session::signup(&device(&srv), cfg.clone(), "ali", PW, None, now()).await.unwrap();
        let fin = sara.create_space(&d, "Finance").await.unwrap();
        sara.upload(&d, &fin, None, "a", "text/plain", 1, b"a").await.unwrap();
        sara.upload(&d, &fin, None, "b", "text/plain", 1, b"b").await.unwrap();

        // Hiding an entry from a fresh device breaks the chain.
        srv.borrow_mut().evil.drop_entry = Some(1);
        let mut fresh = Session::login(&device(&srv), cfg.clone(), "sara", PW).await.unwrap();
        let d4 = device(&srv);
        let mut fresh2 = Session::login(&d4, cfg.clone(), "sara", PW).await.unwrap();
        assert!(fresh2.sync_space(&d4, &fin).await.is_err());
        srv.borrow_mut().evil.drop_entry = None;
        let _ = &mut fresh;

        // Handing out Mallory's key as "ali".
        srv.borrow_mut().evil.swap_identity_of = Some(("ali".into(), mallory.account.record.clone()));
        assert!(sara.share(&d, &fin, "ali", Role::Editor).await.is_err());
        srv.borrow_mut().evil.swap_identity_of = None;

        // A forked log: same size, different root.
        sara.refresh_log(&d).await.unwrap();
        srv.borrow_mut().evil.fork_checkpoint = true;
        assert!(sara.refresh_log(&d).await.is_err());
    });
}
