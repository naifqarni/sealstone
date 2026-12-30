//! The key-holding side. Runs in a dedicated Web Worker: the Sealstone
//! core's `Session` (keys, encryption, every check) lives here and nowhere
//! else. The page sends `protocol::Request`s and gets display data back.

mod store;
mod transport;

use crate::protocol::{self as p, Cmd, Event, Reply, Request};
use js_sys::{Array, Object, Reflect, Uint8Array};
use sealstone_core::client::{self as core, ClientConfig, Session};
use sealstone_core::note::{NoteVerifier, TrustPolicy};
use sealstone_core::space::{NodeKind, Role, SpaceView};
use std::cell::RefCell;
use std::collections::BTreeMap;

use transport::Fetch;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;

/// The trust policy baked in at build time (see build.rs). Never fetched.
const TRUST: &str = include_str!(concat!(env!("OUT_DIR"), "/trust.conf"));

fn now() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

pub fn parse_trust(text: &str) -> Result<TrustPolicy, String> {
    let (mut origin, mut log, mut witnesses, mut quorum, mut max_age) = (None, None, vec![], None, 86_400u64);
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (k, v) = line.split_once(' ').ok_or("bad line")?;
        let v = v.trim();
        match k {
            "origin" => origin = Some(v.to_string()),
            "log" => log = Some(NoteVerifier::from_vkey(v).map_err(|e| e.to_string())?),
            "witness" => witnesses.push(NoteVerifier::from_vkey(v).map_err(|e| e.to_string())?),
            "quorum" => quorum = Some(v.parse().map_err(|_| "bad quorum")?),
            "max-age" => max_age = v.parse().map_err(|_| "bad max-age")?,
            _ => return Err(format!("unknown key {k}")),
        }
    }
    let origin = origin.ok_or("no origin")?;
    TrustPolicy::new(&origin, log.ok_or("no log key")?, witnesses, quorum.ok_or("no quorum")?, max_age).map_err(|e| e.to_string())
}

fn config() -> Result<ClientConfig, p::ClientError> {
    let trust = parse_trust(TRUST).map_err(|e| p::ClientError::Other(format!("trust config: {e}")))?;
    Ok(ClientConfig { trust, now })
}

struct State {
    session: Option<Session>,
    /// Spaces whose history failed a check, with the reason.
    broken: BTreeMap<[u8; 32], String>,
}

thread_local! {
    static STATE: RefCell<State> = const { RefCell::new(State { session: None, broken: BTreeMap::new() }) };
}

/// One command at a time: the core's session is not shared across awaits.
struct Queue {
    busy: bool,
    waiting: Vec<(Request, JsValue)>,
}

thread_local! {
    static QUEUE: RefCell<Queue> = const { RefCell::new(Queue { busy: false, waiting: Vec::new() }) };
}

pub fn start() {
    console_error_panic_hook::set_once();
    let scope: web_sys::DedicatedWorkerGlobalScope = js_sys::global().unchecked_into();
    let onmessage = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |e: web_sys::MessageEvent| {
        let data = e.data();
        let Some(bytes) = Reflect::get(&data, &"m".into()).ok().and_then(|m| m.dyn_into::<Uint8Array>().ok()) else { return };
        let Some(req) = p::decode::<Request>(&bytes.to_vec()) else { return };
        let file = Reflect::get(&data, &"f".into()).unwrap_or(JsValue::UNDEFINED);
        QUEUE.with(|q| q.borrow_mut().waiting.push((req, file)));
        pump();
    });
    scope.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));
    onmessage.forget();
    // Messages the page sent before this point were lost; it waits for this.
    post(&Event::Ready, None);
}

fn pump() {
    let next = QUEUE.with(|q| {
        let mut q = q.borrow_mut();
        if q.busy || q.waiting.is_empty() {
            return None;
        }
        q.busy = true;
        Some(q.waiting.remove(0))
    });
    let Some((req, file)) = next else { return };
    wasm_bindgen_futures::spawn_local(async move {
        let id = req.id;
        let (result, extra) = handle(id, req.cmd, file).await;
        post(&Event::Answer { id, result }, extra);
        QUEUE.with(|q| q.borrow_mut().busy = false);
        pump();
    });
}

fn post(ev: &Event, extra: Option<js_sys::ArrayBuffer>) {
    let scope: web_sys::DedicatedWorkerGlobalScope = js_sys::global().unchecked_into();
    let msg = Object::new();
    let bytes = Uint8Array::from(p::encode(ev).as_slice());
    let _ = Reflect::set(&msg, &"m".into(), &bytes);
    let transfer = Array::of1(&bytes.buffer());
    if let Some(b) = extra {
        let _ = Reflect::set(&msg, &"b".into(), &b);
        transfer.push(&b);
    }
    let _ = scope.post_message_with_transfer(&msg, &transfer);
}

// ----- mapping core results to what the screens show -----------------------

fn map_err(e: core::ClientError) -> p::ClientError {
    use core::ClientError as C;
    match e {
        C::Network(_) => p::ClientError::Offline,
        C::Server { status: 401, .. } => p::ClientError::SignedOut,
        C::Server { code, message, .. } => match code.as_str() {
            "username_taken" => p::ClientError::UsernameTaken,
            "bad_username" => p::ClientError::BadUsername,
            "not_found" | "unknown_user" => p::ClientError::UnknownPerson,
            "forbidden" => p::ClientError::NotAllowed,
            // The server's own text is never shown: a lying server could
            // put instructions in Sealstone's screens (SEAL-27). The page
            // maps the code to its own words.
            _ => {
                let _ = message;
                p::ClientError::Refused { code, message: String::new() }
            }
        },
        C::Check(_) => p::ClientError::IntegrityFailure,
        C::KeyChanged { username } => p::ClientError::KeyChanged(username),
        C::WrongPassword => p::ClientError::BadCredentials,
        C::NotAllowed { code, message } => p::ClientError::Refused { code: code.into(), message: message.into() },
        C::NotFound => p::ClientError::Other("not found".into()),
    }
}

fn role(r: Role) -> p::Role {
    match r {
        Role::Owner => p::Role::Owner,
        Role::Editor => p::Role::Editor,
        _ => p::Role::Viewer,
    }
}

fn core_role(r: p::Role) -> Role {
    match r {
        p::Role::Owner => Role::Owner,
        p::Role::Editor => Role::Editor,
        p::Role::Viewer => Role::Viewer,
    }
}

fn account(s: &Session) -> p::Account {
    p::Account { username: s.username().to_string(), safety_number: s.safety_number() }
}

fn id32(s: &str) -> Result<[u8; 32], p::ClientError> {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or(p::ClientError::Other("bad id".into()))
}

fn id16(s: &str) -> Result<[u8; 16], p::ClientError> {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or(p::ClientError::Other("bad id".into()))
}

fn opt16(s: &Option<String>) -> Result<Option<[u8; 16]>, p::ClientError> {
    s.as_deref().map(id16).transpose()
}

fn space_summary(s: &Session, v: &SpaceView) -> p::Space {
    let me = s.account.signing.public();
    p::Space {
        id: hex::encode(v.id),
        name: v.name.clone(),
        personal: v.personal,
        your_role: v.role_of(&me).map(role).unwrap_or(p::Role::Viewer),
        member_count: v.members.len(),
    }
}

fn item(s: &Session, v: &SpaceView, n: &sealstone_core::space::Node) -> p::Item {
    let who = |k: &[u8; 32]| v.identity(k).map(|r| r.identity.username.clone()).or_else(|| s.username_of(k).map(String::from)).unwrap_or_else(|| hex::encode(&k[..4]));
    let (kind, modified, by) = match &n.kind {
        NodeKind::File(vs) => {
            let last = vs.last();
            (
                p::ItemKind::File {
                    size: last.map(|x| x.version.size).unwrap_or(0),
                    mime: last.map(|x| x.version.mime.clone()).unwrap_or_default(),
                },
                last.map(|x| x.version.modified).unwrap_or(0),
                last.map(|x| who(&x.author)).unwrap_or_else(|| who(&n.changed_by)),
            )
        }
        _ => (p::ItemKind::Folder, 0, who(&n.changed_by)),
    };
    p::Item { id: hex::encode(n.id), space: hex::encode(v.id), name: n.name.clone(), kind, modified, modified_by: by }
}

// ----- commands ---------------------------------------------------------------

type Out = (p::Result<Reply>, Option<js_sys::ArrayBuffer>);

async fn handle(id: u32, cmd: Cmd, file: JsValue) -> Out {
    let t = Fetch::new();
    match cmd {
        Cmd::Download { space, node } => match download(&t, &space, &node).await {
            Ok(buf) => (Ok(Reply::Bytes), Some(buf)),
            Err(e) => (Err(e), None),
        },
        Cmd::Upload { space, parent, name, mime, modified } => (upload(&t, id, &space, parent, &name, &mime, modified, file).await, None),
        other => (run(&t, other).await, None),
    }
}

/// Takes the session out for the length of one command, so no RefCell
/// borrow is held across an await. Commands run one at a time (`pump`).
fn take() -> Result<Session, p::ClientError> {
    STATE.with(|s| s.borrow_mut().session.take()).ok_or(p::ClientError::SignedOut)
}

fn put(s: Session) {
    STATE.with(|st| st.borrow_mut().session = Some(s));
}

async fn with_session<R>(f: impl AsyncFnOnce(&mut Session) -> Result<R, p::ClientError>) -> Result<R, p::ClientError> {
    let mut s = take()?;
    let r = f(&mut s).await;
    if !matches!(r, Err(p::ClientError::SignedOut)) {
        put(s);
    } else {
        let _ = store::clear().await;
    }
    r
}

async fn sync(t: &Fetch, s: &mut Session, space: &[u8; 32]) -> Result<(), p::ClientError> {
    match s.sync_space(t, space).await {
        Ok(_) => {
            STATE.with(|st| st.borrow_mut().broken.remove(space));
            Ok(())
        }
        Err(core::ClientError::Check(e)) => {
            STATE.with(|st| st.borrow_mut().broken.insert(*space, e.to_string()));
            Err(p::ClientError::IntegrityFailure)
        }
        Err(e) => Err(map_err(e)),
    }
}

async fn signed_in(s: Session) -> p::Account {
    let a = account(&s);
    let _ = store::save(&s.local_unlock()).await;
    put(s);
    a
}

async fn run(t: &Fetch, cmd: Cmd) -> p::Result<Reply> {
    match cmd {
        Cmd::Current => {
            if let Some(a) = STATE.with(|s| s.borrow().session.as_ref().map(account)) {
                return Ok(Reply::Account(Some(a)));
            }
            let Ok(Some(local)) = store::load().await else { return Ok(Reply::Account(None)) };
            match Session::resume(t, config()?, &local).await {
                Ok(s) => {
                    let a = account(&s);
                    put(s);
                    Ok(Reply::Account(Some(a)))
                }
                Err(_) => {
                    let _ = store::clear().await;
                    Ok(Reply::Account(None))
                }
            }
        }
        Cmd::Signup { username, password } => {
            sealstone_core::identity::check_username(&username).map_err(|_| p::ClientError::BadUsername)?;
            let r = Session::signup(t, config()?, &username, &password, None, now()).await.map_err(map_err)?;
            let code = r.recovery_code.display();
            Ok(Reply::AccountAndCode(signed_in(r.session).await, code))
        }
        Cmd::Login { username, password } => {
            if sealstone_core::identity::check_username(&username).is_err() {
                return Err(p::ClientError::BadCredentials);
            }
            let s = Session::login(t, config()?, &username, &password).await.map_err(map_err)?;
            Ok(Reply::Account(Some(signed_in(s).await)))
        }
        Cmd::Recover { username, code, new_password } => {
            let r = Session::recover(t, config()?, &username, &code, &new_password).await.map_err(|e| match e {
                core::ClientError::WrongPassword | core::ClientError::NotFound => p::ClientError::BadCode,
                e => map_err(e),
            })?;
            let code = r.recovery_code.display();
            Ok(Reply::AccountAndCode(signed_in(r.session).await, code))
        }
        Cmd::Logout => {
            if let Ok(s) = take() {
                let _ = s.logout(t).await;
            }
            let _ = store::clear().await;
            STATE.with(|st| st.borrow_mut().broken.clear());
            Ok(Reply::Done)
        }
        Cmd::Sessions => with_session(async |s| {
            let l = s.sessions(t).await.map_err(map_err)?;
            Ok(Reply::Sessions(
                l.sessions
                    .into_iter()
                    .map(|x| p::Session { id: hex::encode(x.id), label: x.user_agent, started: x.created_at, last_seen: x.last_seen, this_one: x.current })
                    .collect(),
            ))
        })
        .await,
        Cmd::EndSession { id } => with_session(async |s| {
            s.revoke_session(t, &id16(&id)?).await.map_err(map_err)?;
            Ok(Reply::Done)
        })
        .await,
        Cmd::NewRecoveryCode { password } => with_session(async |s| {
            let c = s.change_password(t, &password, &password, true).await.map_err(map_err)?;
            let c = c.ok_or(p::ClientError::Other("no code".into()))?.display();
            let local = s.local_unlock();
            let _ = store::save(&local).await;
            Ok(Reply::Code(c))
        })
        .await,
        Cmd::ChangePassword { old, new } => with_session(async |s| {
            s.change_password(t, &old, &new, false).await.map_err(map_err)?;
            let _ = store::save(&s.local_unlock()).await;
            Ok(Reply::Done)
        })
        .await,
        Cmd::CheckPassword { password, username } => {
            let score = zxcvbn::zxcvbn(&password, &[&username, "sealstone"]).score() as u8;
            Ok(Reply::Strength { score, ok: core::check_password(&password, &username).is_ok() })
        }
        Cmd::FindPerson { username } => with_session(async |s| {
            let u = username.trim().to_lowercase();
            if sealstone_core::identity::check_username(&u).is_err() {
                return Err(p::ClientError::UnknownPerson);
            }
            let r = s.lookup(t, &u).await.map_err(|e| match e {
                core::ClientError::NotFound | core::ClientError::Server { status: 404, .. } => p::ClientError::UnknownPerson,
                core::ClientError::Check(_) => p::ClientError::KeyNotProven,
                e => map_err(e),
            })?;
            Ok(Reply::Person(p::Person { username: r.identity.username.clone(), safety_number: r.safety_number() }))
        })
        .await,
        Cmd::Spaces => with_session(async |s| {
            if let Err(e) = s.sync_all(t).await {
                match e {
                    core::ClientError::Check(_) => {} // the broken space is marked when opened
                    e => return Err(map_err(e)),
                }
            }
            let mut v: Vec<p::Space> = s.spaces().filter(|v| v.access_ended_at.is_none()).map(|v| space_summary(s, v)).collect();
            v.sort_by(|a, b| b.personal.cmp(&a.personal).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
            Ok(Reply::Spaces(v))
        })
        .await,
        Cmd::CreateSpace { name } => with_session(async |s| {
            let id = s.create_space(t, name.trim()).await.map_err(map_err)?;
            let v = s.space(&id).ok_or(p::ClientError::Other("space".into()))?;
            Ok(Reply::Space(space_summary(s, v)))
        })
        .await,
        Cmd::List { space, folder } => with_session(async |s| {
            let sid = id32(&space)?;
            sync(t, s, &sid).await?;
            let parent = opt16(&folder)?;
            let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
            let mut items: Vec<p::Item> = v.children(parent).filter(|n| !v.is_hidden(&n.id)).map(|n| item(s, v, n)).collect();
            items.sort_by(|a, b| b.is_folder().cmp(&a.is_folder()).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
            Ok(Reply::Items(items))
        })
        .await,
        Cmd::Path { space, folder } => with_session(async |s| {
            let sid = id32(&space)?;
            let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
            let mut out = vec![];
            let mut cur = opt16(&folder)?;
            let mut guard = 0;
            while let Some(id) = cur {
                let Some(n) = v.nodes.get(&id) else { break };
                out.push(p::Crumb { id: Some(hex::encode(id)), name: n.name.clone() });
                cur = n.parent;
                guard += 1;
                if guard > 256 {
                    break;
                }
            }
            out.push(p::Crumb { id: None, name: if v.personal { "My files".into() } else { v.name.clone() } });
            out.reverse();
            Ok(Reply::Path(out))
        })
        .await,
        Cmd::NewFolder { space, parent, name } => with_session(async |s| {
            let sid = id32(&space)?;
            let parent = opt16(&parent)?;
            let name = name.trim().to_string();
            if s.space(&sid).is_some_and(|v| v.children(parent).any(|n| !v.is_hidden(&n.id) && n.name == name)) {
                return Err(p::ClientError::NameTaken);
            }
            let nid = s.new_folder(t, &sid, parent, &name).await.map_err(map_err)?;
            let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
            let n = v.nodes.get(&nid).ok_or(p::ClientError::Other("folder".into()))?;
            Ok(Reply::Item(item(s, v, n)))
        })
        .await,
        Cmd::Rename { space, node, name } => with_session(async |s| {
            let sid = id32(&space)?;
            let nid = id16(&node)?;
            let name = name.trim().to_string();
            if let Some(v) = s.space(&sid) {
                let parent = v.nodes.get(&nid).and_then(|n| n.parent);
                if v.children(parent).any(|n| n.id != nid && !v.is_hidden(&n.id) && n.name == name) {
                    return Err(p::ClientError::NameTaken);
                }
            }
            s.rename(t, &sid, nid, &name).await.map_err(map_err)?;
            Ok(Reply::Done)
        })
        .await,
        Cmd::Move { space, node, folder } => with_session(async |s| {
            let sid = id32(&space)?;
            s.move_node(t, &sid, id16(&node)?, opt16(&folder)?).await.map_err(map_err)?;
            Ok(Reply::Done)
        })
        .await,
        Cmd::Trash { space, node } => with_session(async |s| {
            let sid = id32(&space)?;
            s.trash(t, &sid, id16(&node)?).await.map_err(map_err)?;
            Ok(Reply::Done)
        })
        .await,
        Cmd::Integrity { space } => with_session(async |s| {
            let sid = id32(&space)?;
            let broken = STATE.with(|st| st.borrow().broken.contains_key(&sid));
            let total = s.config.trust.witnesses.len() as u32;
            let st = s.space_status(&sid);
            let v = s.space(&sid);
            let refused = v
                .map(|v| {
                    v.problems
                        .iter()
                        .map(|pr| p::Refused {
                            seq: pr.seq,
                            author: v.identity(&pr.author).map(|r| r.identity.username.clone()).unwrap_or_else(|| hex::encode(&pr.author[..4])),
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(Reply::Integrity(p::Integrity {
                ok: !broken && st.is_some(),
                witnesses_signed: st.as_ref().map(|x| x.witnesses.len() as u32).unwrap_or(0),
                witnesses_total: total,
                checked: st.as_ref().map(|x| x.witnessed_at).unwrap_or(0),
                pending: st.as_ref().map(|x| x.pending).unwrap_or(0),
                refused,
            }))
        })
        .await,
        Cmd::Members { space } => with_session(async |s| {
            let sid = id32(&space)?;
            let me = s.account.signing.public();
            let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
            let mut m: Vec<p::Member> = v
                .members
                .iter()
                .map(|(id, r)| p::Member {
                    username: id.username.clone(),
                    safety_number: sealstone_core::identity::safety_number(id),
                    role: role(*r),
                    you: id.sign_pk == me,
                })
                .collect();
            m.sort_by(|a, b| b.you.cmp(&a.you).then(a.username.cmp(&b.username)));
            Ok(Reply::Members(m))
        })
        .await,
        Cmd::AddMember { space, username, role: r } => with_session(async |s| {
            let sid = id32(&space)?;
            s.share(t, &sid, &username, core_role(r)).await.map_err(|e| match e {
                core::ClientError::NotFound | core::ClientError::Server { status: 404, .. } => p::ClientError::UnknownPerson,
                e => map_err(e),
            })?;
            Ok(Reply::Done)
        })
        .await,
        Cmd::ChangeRole { space, username, role: r } => with_session(async |s| {
            s.set_role(t, &id32(&space)?, &username, core_role(r)).await.map_err(map_err)?;
            Ok(Reply::Done)
        })
        .await,
        Cmd::RemoveMember { space, username } => with_session(async |s| {
            s.remove_member(t, &id32(&space)?, &username).await.map_err(map_err)?;
            Ok(Reply::Done)
        })
        .await,
        Cmd::Download { .. } | Cmd::Upload { .. } => Err(p::ClientError::Other("routed elsewhere".into())),
    }
}

async fn download(t: &Fetch, space: &str, node: &str) -> Result<js_sys::ArrayBuffer, p::ClientError> {
    with_session(async |s| {
        let sid = id32(space)?;
        let version = s.file_version(&sid, &id16(node)?, None).map_err(map_err)?;
        let out = Uint8Array::new_with_length(version.size as u32);
        let mut at = 0u32;
        s.download(t, &sid, &version, |chunk| {
            out.subarray(at, at + chunk.len() as u32).copy_from(&chunk);
            at += chunk.len() as u32;
        })
        .await
        .map_err(map_err)?;
        Ok(out.buffer())
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn upload(t: &Fetch, id: u32, space: &str, parent: Option<String>, name: &str, mime: &str, modified: u64, file: JsValue) -> p::Result<Reply> {
    let file: web_sys::Blob = file.dyn_into().map_err(|_| p::ClientError::Other("no file".into()))?;
    let name = name.to_string();
    with_session(async |s| {
        let sid = id32(space)?;
        let parent = opt16(&parent)?;
        sync(t, s, &sid).await?;
        // Same name in the same folder: a new version of that file.
        let existing = s.space(&sid).and_then(|v| {
            v.children(parent).find(|n| !v.is_hidden(&n.id) && n.name == name && matches!(n.kind, NodeKind::File(_))).map(|n| n.id)
        });
        if s.space(&sid).is_some_and(|v| v.children(parent).any(|n| !v.is_hidden(&n.id) && n.name == name && !matches!(n.kind, NodeKind::File(_)))) {
            return Err(p::ClientError::NameTaken);
        }
        let size = file.size() as u64;
        let mut enc = s.begin_upload(size).map_err(map_err)?;
        let chunk = sealstone_core::content::CHUNK_SIZE as u64;
        let mut at = 0u64;
        loop {
            let end = (at + chunk).min(size);
            let part = file.slice_with_f64_and_f64(at as f64, end as f64).map_err(|_| p::ClientError::Other("read".into()))?;
            let buf = wasm_bindgen_futures::JsFuture::from(part.array_buffer()).await.map_err(|_| p::ClientError::Other("read".into()))?;
            let bytes = Uint8Array::new(&buf).to_vec();
            s.upload_chunk(t, &sid, &mut enc, &bytes).await.map_err(map_err)?;
            at = end;
            post(&Event::Progress { id, done: if size == 0 { 1.0 } else { at as f64 / size as f64 } }, None);
            if at >= size {
                break;
            }
        }
        let nid = s.finish_upload(t, &sid, parent, &name, existing, enc, mime, modified).await.map_err(map_err)?;
        let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
        let n = v.nodes.get(&nid).ok_or(p::ClientError::Other("file".into()))?;
        Ok(Reply::Item(item(s, v, n)))
    })
    .await
}

#[cfg(test)]
mod tests {
    #[test]
    fn trust_config_rejects_unknown_keys() {
        assert!(super::parse_trust("origin a\nfoo b\n").is_err());
        assert!(super::parse_trust("").is_err());
    }
}
