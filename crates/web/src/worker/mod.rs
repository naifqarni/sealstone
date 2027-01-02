//! The key-holding side. Runs in a dedicated Web Worker: the Sealstone
//! core's `Session` (keys, encryption, every check) lives here and nowhere
//! else. The page sends `protocol::Request`s and gets display data back.

mod live;
mod store;
mod transport;
pub mod zip;

use crate::protocol::{self as p, Cmd, Event, Reply, Request};
use js_sys::{Array, Object, Reflect, Uint8Array};
use sealstone_core::account::{DeviceState, RecoveryCode};
use sealstone_core::client::{self as core, ClientConfig, Login, Pending, Session, Transport, TrustState};
use sealstone_core::note::{NoteVerifier, TrustPolicy};
use sealstone_core::space::{NodeKind, Role, SpaceView};
use std::cell::RefCell;
use std::collections::BTreeMap;
use unicode_normalization::UnicodeNormalization;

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
    let (mut auditors, mut audit_quorum) = (Vec::new(), None::<usize>);
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (k, v) = line.split_once(' ').ok_or("bad line")?;
        let v = v.trim();
        match k {
            "origin" => origin = Some(v.to_string()),
            "log" => log = Some(NoteVerifier::from_vkey(v).map_err(|e| e.to_string())?),
            "witness" => witnesses.push(NoteVerifier::from_vkey(v).map_err(|e| e.to_string())?),
            "quorum" => quorum = Some(v.parse().map_err(|_| "bad quorum")?),
            "max-age" => max_age = v.parse().map_err(|_| "bad max-age")?,
            "auditor" => auditors.push(v.to_string()),
            "audit-quorum" => audit_quorum = Some(v.parse().map_err(|_| "bad audit-quorum")?),
            _ => return Err(format!("unknown key {k}")),
        }
    }
    let origin = origin.ok_or("no origin")?;
    let audit_quorum = audit_quorum.ok_or("no audit-quorum")?;
    // An auditing witness replays the whole log, so the map of usernames
    // and space heads is proven, not just "no fork" (SEAL-29). Only a
    // development build may run without one.
    if audit_quorum == 0 && !cfg!(debug_assertions) {
        return Err("a release build needs at least one auditing witness".into());
    }
    TrustPolicy::new(&origin, log.ok_or("no log key")?, witnesses, quorum.ok_or("no quorum")?, max_age)
        .and_then(|p| p.with_auditors(auditors, audit_quorum))
        .map_err(|e| e.to_string())
}

fn config() -> Result<ClientConfig, p::ClientError> {
    let trust = parse_trust(TRUST).map_err(|e| p::ClientError::Other(format!("trust config: {e}")))?;
    Ok(ClientConfig { trust, now })
}

pub(crate) struct State {
    pub(crate) session: Option<Session>,
    /// Signed in with the password, waiting for another device's approval.
    pending: Option<Pending>,
    /// The recovery code just shown, until the person confirms a group.
    shown_code: Option<(RecoveryCode, u8)>,
    /// Spaces whose history failed a check, with the reason.
    broken: BTreeMap<[u8; 32], String>,
    /// The server said the log grew: fetch a new checkpoint before the next
    /// command instead of reusing the cached one.
    pub(crate) stale_log: bool,
    /// Size of the checkpoint the session held after its last command, for
    /// telling a checkpoint notice we already have from a newer one.
    pub(crate) log_size: u64,
    /// Largest checkpoint size announced by the server since the last command.
    pub(crate) announced: u64,
    /// Space notices that came while a command held the session: (space, entries).
    pub(crate) announced_spaces: Vec<([u8; 32], u64)>,
    /// The password key last saved for reloads.
    reload_key: Option<[u8; 32]>,
}

thread_local! {
    pub(crate) static STATE: RefCell<State> =
        const { RefCell::new(State { session: None, pending: None, shown_code: None, broken: BTreeMap::new(), stale_log: false, log_size: 0, announced: 0, announced_spaces: Vec::new(), reload_key: None }) };
}

/// One command at a time: the core's session is not shared across awaits.
/// A transfer waits here only for its short start and end steps (a `Turn`),
/// never while its chunks move.
struct Queue {
    busy: bool,
    waiting: std::collections::VecDeque<Job>,
}

enum Job {
    Request(Request, JsValue),
    Turn(futures_channel::oneshot::Sender<Turn>),
}

thread_local! {
    static QUEUE: RefCell<Queue> = const { RefCell::new(Queue { busy: false, waiting: std::collections::VecDeque::new() }) };
}

// Running transfers by ticket, so `Cancel` can abort their requests.
// A ticket cancelled before its transfer started is kept as `None`.
thread_local! {
    static TRANSFERS: RefCell<std::collections::HashMap<u32, Option<web_sys::AbortController>>> = RefCell::new(Default::default());
}

pub fn start() {
    console_error_panic_hook::set_once();
    let scope: web_sys::DedicatedWorkerGlobalScope = js_sys::global().unchecked_into();
    let onmessage = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |e: web_sys::MessageEvent| {
        let data = e.data();
        let Some(bytes) = Reflect::get(&data, &"m".into()).ok().and_then(|m| m.dyn_into::<Uint8Array>().ok()) else { return };
        let Some(req) = p::decode::<Request>(&bytes.to_vec()) else { return };
        let mut file = Reflect::get(&data, &"f".into()).unwrap_or(JsValue::UNDEFINED);
        // A download's stream port comes as the message's transferred port.
        if matches!(req.cmd, Cmd::Download { .. } | Cmd::DownloadZip { .. })
            && let Ok(port) = e.ports().get(0).dyn_into::<web_sys::MessagePort>()
        {
            file = port.into();
        }
        match req.cmd {
            Cmd::Cancel { ticket } => {
                cancel(ticket);
                post(&Event::Answer { id: req.id, result: Ok(Reply::Done) }, None);
            }
            Cmd::Upload { .. } | Cmd::Download { .. } | Cmd::DownloadZip { .. } => {
                wasm_bindgen_futures::spawn_local(async move {
                    let id = req.id;
                    let (result, extra) = handle(id, req.cmd, file).await;
                    post(&Event::Answer { id, result }, extra);
                });
            }
            _ => {
                // Signing out stops every transfer of that account.
                if matches!(req.cmd, Cmd::Logout { .. }) {
                    cancel_all();
                }
                QUEUE.with(|q| q.borrow_mut().waiting.push_back(Job::Request(req, file)));
                pump();
            }
        }
    });
    scope.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));
    onmessage.forget();
    // Messages the page sent before this point were lost; it waits for this.
    post(&Event::Ready, None);
}

fn pump() {
    loop {
        let next = QUEUE.with(|q| {
            let mut q = q.borrow_mut();
            if q.busy {
                return None;
            }
            let job = q.waiting.pop_front()?;
            q.busy = true;
            Some(job)
        });
        match next {
            None => return,
            Some(Job::Request(req, file)) => {
                wasm_bindgen_futures::spawn_local(async move {
                    let id = req.id;
                    let (result, extra) = handle(id, req.cmd, file).await;
                    post(&Event::Answer { id, result }, extra);
                    release();
                });
                return;
            }
            Some(Job::Turn(tx)) => match tx.send(Turn(())) {
                Ok(()) => return,
                // Its transfer is gone: the turn passes straight on. The
                // Turn that came back must not run its Drop (a deferred
                // release would free the queue for whichever job is next).
                Err(t) => {
                    std::mem::forget(t);
                    QUEUE.with(|q| q.borrow_mut().busy = false);
                    continue;
                }
            },
        }
    }
}

fn release() {
    QUEUE.with(|q| q.borrow_mut().busy = false);
    pump();
}

/// Holds the queue for a transfer's short session step; dropping it lets
/// the next command run.
struct Turn(());

impl Drop for Turn {
    fn drop(&mut self) {
        // Deferred, so a drop inside pump (unwanted turn) can't re-enter it.
        wasm_bindgen_futures::spawn_local(async { release() });
    }
}

async fn turn() -> Turn {
    let (tx, rx) = futures_channel::oneshot::channel();
    QUEUE.with(|q| q.borrow_mut().waiting.push_back(Job::Turn(tx)));
    pump();
    // The sender is only ever consumed by a send in pump, so this resolves.
    // (Never make a spare Turn here: dropping it would free the queue
    // while another job holds it.)
    match rx.await {
        Ok(t) => t,
        Err(_) => unreachable!("turn sender dropped without a send"),
    }
}

/// Tickets the page hands out are below this; the worker numbers transfers
/// the page gave no ticket (previews) from here, so logout reaches them too.
const OWN_TICKETS: u32 = 0x8000_0000;

thread_local! {
    static OWN_NEXT: std::cell::Cell<u32> = const { std::cell::Cell::new(OWN_TICKETS) };
}

fn cancel(ticket: u32) {
    if ticket == 0 || ticket >= OWN_TICKETS {
        return;
    }
    TRANSFERS.with(|t| match t.borrow_mut().entry(ticket) {
        std::collections::hash_map::Entry::Occupied(e) => {
            if let Some(c) = e.get() {
                c.abort();
            }
        }
        std::collections::hash_map::Entry::Vacant(e) => {
            e.insert(None);
        }
    });
}

fn cancel_all() {
    TRANSFERS.with(|t| {
        let mut t = t.borrow_mut();
        for c in t.values().flatten() {
            c.abort();
        }
        // Early cancels for tickets that never started (or had finished).
        t.retain(|_, c| c.is_some());
    });
}

/// A transfer's abort switch, removed from the registry when dropped.
struct Ticket {
    ticket: u32,
    ctl: web_sys::AbortController,
}

impl Ticket {
    fn new(ticket: u32) -> Result<Self, p::ClientError> {
        let ctl = web_sys::AbortController::new().map_err(|_| p::ClientError::Other("abort".into()))?;
        let ticket = if ticket == 0 || ticket >= OWN_TICKETS {
            OWN_NEXT.with(|n| {
                let v = n.get();
                n.set(v.wrapping_add(1).max(OWN_TICKETS));
                v
            })
        } else {
            ticket
        };
        let early = TRANSFERS.with(|t| {
            let mut t = t.borrow_mut();
            let early = matches!(t.get(&ticket), Some(None));
            t.insert(ticket, Some(ctl.clone()));
            early
        });
        if early {
            ctl.abort();
        }
        Ok(Self { ticket, ctl })
    }
    fn signal(&self) -> web_sys::AbortSignal {
        self.ctl.signal()
    }
    fn cancelled(&self) -> bool {
        self.ctl.signal().aborted()
    }
    /// Cancelled wins over whatever error the aborted request gave.
    fn check<T>(&self, r: Result<T, p::ClientError>) -> Result<T, p::ClientError> {
        if self.cancelled() { Err(p::ClientError::Cancelled) } else { r }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        TRANSFERS.with(|t| t.borrow_mut().remove(&self.ticket));
    }
}

pub(crate) fn post(ev: &Event, extra: Option<JsValue>) {
    let scope: web_sys::DedicatedWorkerGlobalScope = js_sys::global().unchecked_into();
    let msg = Object::new();
    let bytes = Uint8Array::from(p::encode(ev).as_slice());
    let _ = Reflect::set(&msg, &"m".into(), &bytes);
    let transfer = Array::of1(&bytes.buffer());
    if let Some(b) = extra {
        let _ = Reflect::set(&msg, &"b".into(), &b);
        // Buffers move; a Blob is passed by reference (no copy either way).
        if b.is_instance_of::<js_sys::ArrayBuffer>() {
            transfer.push(&b);
        }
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
        C::AccountChanged { by_recovery } => p::ClientError::AccountChanged(by_recovery),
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

/// The page's view of one opened (or unopenable) history record.
fn signin_record(id: u64, r: Result<sealstone_core::history::Event, sealstone_core::Error>) -> p::SigninRecord {
    use p::SigninKind as S;
    use sealstone_core::history::Kind as H;
    let Ok(e) = r else {
        return p::SigninRecord { id, kind: S::Unreadable, at: 0, until: 0, count: 0, from: Vec::new(), user_agent: String::new(), session: None };
    };
    let kind = match e.kind {
        H::SignUp => S::SignUp,
        H::SignIn => S::SignIn,
        H::PasswordNewBrowser => S::PasswordNewBrowser,
        H::SignInNotFinished => S::SignInNotFinished,
        H::SignInFailed => S::SignInFailed,
        H::ReauthFailed => S::ReauthFailed,
        H::ManyFailed => S::ManyFailed,
        H::RecoveryCodeUsed => S::RecoveryCodeUsed,
        H::Recovered => S::Recovered,
        H::PasswordChanged => S::PasswordChanged,
        H::DeviceRequested => S::DeviceRequested,
        H::DeviceApproved => S::DeviceApproved,
        H::KeysRotated => S::KeysRotated,
        H::SessionEnded => S::SessionEnded,
    };
    p::SigninRecord {
        id,
        kind,
        at: e.at,
        until: e.until,
        count: e.count,
        from: e
            .from
            .into_iter()
            .map(|o| {
                let pl = o.place.unwrap_or_default();
                p::SigninFrom { ip: o.ip, country: pl.country, region: pl.region, city: pl.city, count: o.count }
            })
            .collect(),
        user_agent: e.user_agent,
        session: e.session.map(hex::encode),
    }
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
        personal: s.is_personal(&v.id),
        your_role: v.role_of(&me).map(role).unwrap_or(p::Role::Viewer),
        member_count: v.members.len(),
        broken: false,
    }
}

fn item(s: &Session, v: &SpaceView, n: &sealstone_core::space::Node) -> p::Item {
    let who = |k: &[u8; 32]| {
        v.identity(k).map(|r| r.identity.username.clone()).or_else(|| s.username_of(k).map(String::from)).unwrap_or_else(|| hex::encode(&k[..4]))
    };
    let (kind, modified, by) = match &n.kind {
        NodeKind::File(vs) => {
            let last = vs.last();
            (
                p::ItemKind::File { size: last.map(|x| x.version.size).unwrap_or(0), mime: last.map(|x| x.version.mime.clone()).unwrap_or_default() },
                last.map(|x| x.version.modified).unwrap_or(0),
                last.map(|x| who(&x.author)).unwrap_or_else(|| who(&n.changed_by)),
            )
        }
        _ => (p::ItemKind::Folder, 0, who(&n.changed_by)),
    };
    p::Item { id: hex::encode(n.id), space: hex::encode(v.id), name: n.name.clone(), kind, modified, modified_by: by, shared: None }
}

// ----- sharing in place -------------------------------------------------------
//
// Sharing an item gives it a space of its own; a link in My files keeps its
// place. Spaces still show by who made them: your own appear in My files
// (through their link, or at the top if none), others' in Shared with me.

fn is_broken(sid: &[u8; 32]) -> bool {
    STATE.with(|st| st.borrow().broken.contains_key(sid))
}

fn shared_info(s: &Session, v: &SpaceView) -> p::Shared {
    let me = s.account.signing.public();
    p::Shared {
        people: v.members.iter().filter(|(m, _)| m.sign_pk != me).count(),
        // Who shared it: an owner from the checked member list (never the
        // name the creator wrote into the space themselves).
        by: v.members.iter().find(|(_, r)| *r == Role::Owner).map(|(m, _)| m.username.clone()).unwrap_or_default(),
        role: v.role_of(&me).map(role).unwrap_or(p::Role::Viewer),
        broken: false,
    }
}

/// Links in My files: (link, its space, the item there).
fn links(s: &Session) -> Vec<(sealstone_core::space::Node, [u8; 32], [u8; 16])> {
    let Some(v) = s.space(&s.personal_space) else { return vec![] };
    v.nodes
        .values()
        .filter_map(|n| match n.kind {
            NodeKind::Link { space, node } => Some((n.clone(), space, node)),
            _ => None,
        })
        .collect()
}

/// The link in My files that shows `node` of space `sid`, if any.
fn link_to(s: &Session, sid: &[u8; 32], node: Option<&[u8; 16]>) -> Option<sealstone_core::space::Node> {
    links(s).into_iter().find(|(_, sp, n)| sp == sid && node.is_none_or(|x| x == n)).map(|(l, _, _)| l)
}

fn broken_item(id: String, space: String, name: String) -> p::Item {
    p::Item {
        id,
        space,
        name,
        kind: p::ItemKind::Folder,
        modified: 0,
        modified_by: String::new(),
        shared: Some(p::Shared { people: 0, by: String::new(), role: p::Role::Viewer, broken: true }),
    }
}

/// How a link shows: the item in its space, with who has it. None if that
/// item is in the trash or gone.
fn link_item(s: &Session, link: &sealstone_core::space::Node, sid: &[u8; 32], node: &[u8; 16]) -> Option<p::Item> {
    if let Some(v) = s.space(sid).filter(|v| !is_broken(sid) && v.access_ended_at.is_none() && made_by_me(s, v)) {
        match v.nodes.get(node) {
            Some(_) if v.is_hidden(node) => return None,
            Some(n) => return Some(p::Item { shared: Some(shared_info(s, v)), ..item(s, v, n) }),
            None => {}
        }
    }
    // Its space failed its checks, isn't ours, or the item is gone: marked,
    // and standing for the link itself, so it can be deleted.
    Some(broken_item(hex::encode(link.id), hex::encode(s.personal_space), link.name.clone()))
}

/// A space shown as one item: its single top item (what sharing an item
/// makes), or the space itself as a folder (id empty) if it holds several.
/// None if it holds nothing to show.
fn space_item(s: &Session, v: &SpaceView) -> Option<p::Item> {
    let tops: Vec<&sealstone_core::space::Node> = v.children(None).collect();
    let info = shared_info(s, v);
    match tops.as_slice() {
        [] => None,
        [one] => (!v.is_hidden(&one.id)).then(|| p::Item { shared: Some(info), ..item(s, v, one) }),
        _ if tops.iter().all(|n| n.trashed) => None,
        _ => Some(p::Item {
            id: String::new(),
            space: hex::encode(v.id),
            name: v.name.clone(),
            kind: p::ItemKind::Folder,
            modified: 0,
            modified_by: info.by.clone(),
            shared: Some(info),
        }),
    }
}

/// Made by this account: its Create entry was signed with one of our keys
/// (a username can be written by anyone; a signature can't).
fn made_by_me(s: &Session, v: &SpaceView) -> bool {
    v.creator.is_some_and(|k| s.is_my_key(&k))
}

/// Items of My files' top that have no link: your own spaces, made before
/// sharing in place or left by an interrupted share.
fn own_unlinked(s: &Session) -> Vec<p::Item> {
    let linked: std::collections::BTreeSet<[u8; 32]> = links(s).into_iter().map(|(_, sp, _)| sp).collect();
    s.spaces()
        .filter(|v| !s.is_personal(&v.id) && v.access_ended_at.is_none() && made_by_me(s, v) && !linked.contains(&v.id) && !is_broken(&v.id))
        .filter_map(|v| space_item(s, v))
        .collect()
}

/// Links under (and including) `node` in My files.
fn links_under(s: &Session, node: &[u8; 16]) -> Vec<(sealstone_core::space::Node, [u8; 32], [u8; 16])> {
    let Some(v) = s.space(&s.personal_space) else { return vec![] };
    links(s)
        .into_iter()
        .filter(|(l, _, _)| {
            let mut cur = Some(l.id);
            let mut guard = 0;
            while let Some(c) = cur {
                if &c == node {
                    return true;
                }
                cur = v.nodes.get(&c).and_then(|n| n.parent);
                guard += 1;
                if guard > 256 {
                    break;
                }
            }
            false
        })
        .collect()
}

fn sort_items(items: &mut [p::Item]) {
    items.sort_by(|a, b| b.is_folder().cmp(&a.is_folder()).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
}

// ----- commands ---------------------------------------------------------------

type Out = (p::Result<Reply>, Option<JsValue>);

async fn handle(id: u32, cmd: Cmd, file: JsValue) -> Out {
    let t = Fetch::new();
    match cmd {
        Cmd::Download { space, node, ticket } => match file.dyn_into::<web_sys::MessagePort>() {
            Ok(port) => (download_stream(id, ticket, &space, &node, port).await.map(|_| Reply::Done), None),
            Err(_) => match download(id, ticket, &space, &node).await {
                Ok(blob) => (Ok(Reply::Bytes), Some(blob.into())),
                Err(e) => (Err(e), None),
            },
        },
        Cmd::DownloadZip { space, nodes, ticket } => {
            let port = file.dyn_into::<web_sys::MessagePort>().ok();
            match download_zip(id, ticket, &space, &nodes, port).await {
                Ok(Some(blob)) => (Ok(Reply::Bytes), Some(blob.into())),
                Ok(None) => (Ok(Reply::Done), None),
                Err(e) => (Err(e), None),
            }
        }
        Cmd::Upload { space, parent, name, mime, modified, ticket } => (upload(id, ticket, &space, parent, &name, &mime, modified, file).await, None),
        other => (run(&t, other).await, None),
    }
}

/// Takes the session out for the length of one command, so no RefCell
/// borrow is held across an await. Commands run one at a time (`pump`).
fn take() -> Result<Session, p::ClientError> {
    STATE.with(|s| s.borrow_mut().session.take()).ok_or(p::ClientError::SignedOut)
}

fn put(s: Session) {
    STATE.with(|st| {
        let mut st = st.borrow_mut();
        st.log_size = s.log_size();
        st.session = Some(s);
    });
}

async fn with_session<R>(f: impl AsyncFnOnce(&mut Session) -> Result<R, p::ClientError>) -> Result<R, p::ClientError> {
    let mut s = take()?;
    let r = async {
        let (stale, announced, spaces) = STATE.with(|st| {
            let mut st = st.borrow_mut();
            (std::mem::take(&mut st.stale_log), std::mem::take(&mut st.announced), std::mem::take(&mut st.announced_spaces))
        });
        // A notice about entries this session already holds (usually its own
        // write, announced while that command ran) needs no new checkpoint.
        let newer = spaces.iter().any(|(id, n)| s.space(id).is_none_or(|v| v.next_seq < *n));
        if stale || newer || announced > s.log_size() {
            s.refresh_log(&Fetch::new()).await.map_err(map_err)?;
        }
        f(&mut s).await
    }
    .await;
    let r = match r {
        Err(p::ClientError::KeyChanged(u)) if u == s.username() => Err(p::ClientError::Impersonation),
        r => r,
    };
    if matches!(r, Err(p::ClientError::Impersonation | p::ClientError::TrustConflict | p::ClientError::SignedOut | p::ClientError::AccountChanged(_))) {
        live::stop();
    }
    if matches!(r, Err(p::ClientError::AccountChanged(_))) {
        // The account moved on without this session: keep what was proven
        // (so the new keys can't be rolled back), end the session, and make
        // the person sign in again.
        let _ = store::put(&format!("trust/{}", s.username()), &s.export_trust().encode()).await;
        let _ = store::delete("reload").await;
        let _ = s.logout(&Fetch::new()).await;
        return r;
    }
    if matches!(r, Err(p::ClientError::Impersonation | p::ClientError::TrustConflict)) {
        // Stop here: no more requests with this session.
        let _ = store::delete("reload").await;
        return r;
    }
    if matches!(r, Err(p::ClientError::SignedOut)) {
        let _ = store::delete("reload").await;
        return r;
    }
    // Keep contacts' key changes until the person dismisses them: the
    // export below pins the new keys, so they won't be reported again.
    save_changes(&mut s).await;
    save_lost(&mut s).await;
    // Remember what this device has now seen, so it can't be rolled back.
    save_trust(&s).await;
    // New account keys come with a new password key, which reopens the
    // keys after a page reload: keep the saved one in step.
    if STATE.with(|st| st.borrow().reload_key != Some(s.reload_key())) {
        save_reload(&s).await;
    }
    put(s);
    r
}

/// Saves what reopens the account after a page reload: the reload key,
/// sealed under this device's secret and a secret the server gives only
/// while this session lasts, so a copied browser profile opens nothing once
/// the session ends (REV-05). The key itself is never stored.
async fn save_reload(s: &Session) {
    let key = s.reload_key();
    let Ok(sealed) = s.sealed_reload_key(&Fetch::new()).await else {
        // Without it a reload just asks for the password again.
        let _ = store::delete("reload").await;
        return;
    };
    let mut rec = s.username().as_bytes().to_vec();
    rec.push(0);
    rec.extend_from_slice(&sealed);
    let _ = store::put("reload", &rec).await;
    STATE.with(|st| st.borrow_mut().reload_key = Some(key));
}

/// NFC, as the core requires for every name.
fn nfc(s: &str) -> String {
    s.trim().nfc().collect()
}

fn device_label() -> String {
    let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    crate::pages::agent::label_for(&scope.navigator().user_agent().unwrap_or_default(), crate::is_extension())
}

async fn load_device(username: &str) -> Option<DeviceState> {
    let b = store::get(&format!("device/{username}")).await.ok()??;
    DeviceState::decode(&b).ok()
}

async fn save_device(d: &DeviceState) {
    let _ = store::put(&format!("device/{}", d.username), &d.encode()).await;
}

/// Saves what this device has proven, and how long its own latest change
/// has waited to be logged (REV-03).
async fn save_trust(s: &Session) {
    let user = s.username();
    let _ = store::put(&format!("trust/{user}"), &s.export_trust().encode()).await;
    match s.own_pending().and_then(|x| postcard::to_allocvec(&x).ok()) {
        Some(b) => {
            let _ = store::put(&format!("pending/{user}"), &b).await;
        }
        None => {
            let _ = store::delete(&format!("pending/{user}")).await;
        }
    }
}

/// The account is open on this device: load what it remembered, keep the
/// reload key for this browser session, and hold the session.
async fn opened(mut s: Session, fresh_device: bool) -> Result<p::Account, p::ClientError> {
    let user = s.username().to_string();
    // What this browser proved before is loaded even for a device that was
    // just approved, so its pins are kept, not overwritten (REV-15).
    let _ = fresh_device;
    {
        if let Ok(Some(b)) = store::get(&format!("trust/{user}")).await {
            let state = TrustState::decode(&b).map_err(|_| p::ClientError::TrustConflict)?;
            s.import_trust(&state).map_err(|_| p::ClientError::TrustConflict)?;
        }
        if let Some(x) = store::get(&format!("pending/{user}")).await.ok().flatten().and_then(|b| postcard::from_bytes::<(u64, u64)>(&b).ok()) {
            s.restore_own_pending(x);
        }
    }
    // A checkpoint fetched in the last 5 s is reused: one folder upload
    // would otherwise fetch and check the log for every request. Live
    // notices mark it stale sooner (live.rs).
    s.set_checkpoint_reuse(5);
    // Check the log, and that the server still shows this account's own
    // keys, before any file is shown (SEAL-29).
    match s.sync_all(&Fetch::new()).await {
        Ok(_) => {}
        Err(core::ClientError::KeyChanged { username }) if username == user => return Err(p::ClientError::Impersonation),
        Err(core::ClientError::Network(_)) => return Err(p::ClientError::Offline),
        Err(core::ClientError::AccountChanged { by_recovery }) => {
            let _ = store::put(&format!("trust/{user}"), &s.export_trust().encode()).await;
            let _ = s.logout(&Fetch::new()).await;
            return Err(p::ClientError::AccountChanged(by_recovery));
        }
        // A single space that fails its check is shown as such in the drive.
        Err(core::ClientError::Check(_)) => {}
        Err(e) => return Err(map_err(e)),
    }
    save_changes(&mut s).await;
    save_lost(&mut s).await;
    save_trust(&s).await;
    save_reload(&s).await;
    let a = account(&s);
    put(s);
    live::start();
    Ok(a)
}

fn keep_code(code: RecoveryCode) -> (String, u8) {
    let mut b = [0u8; 1];
    let _ = getrandom_byte(&mut b);
    let group = 1 + b[0] % 8;
    let shown = code.display();
    STATE.with(|st| st.borrow_mut().shown_code = Some((code, group)));
    (shown, group)
}

fn getrandom_byte(b: &mut [u8; 1]) -> Option<()> {
    let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    let arr = Uint8Array::new_with_length(1);
    scope.crypto().ok()?.get_random_values_with_array_buffer_view(&arr).ok()?;
    b[0] = arr.get_index(0);
    Some(())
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

async fn run(t: &Fetch, cmd: Cmd) -> p::Result<Reply> {
    match cmd {
        Cmd::Current => {
            if let Some(a) = STATE.with(|s| s.borrow().session.as_ref().map(account)) {
                return Ok(Reply::Account(Some(a)));
            }
            let Ok(Some(rec)) = store::get("reload").await else { return Ok(Reply::Account(None)) };
            let Some(split) = rec.iter().position(|&b| b == 0) else { return Ok(Reply::Account(None)) };
            let user = String::from_utf8_lossy(&rec[..split]).into_owned();
            let sealed = &rec[split + 1..];
            let Some(device) = load_device(&user).await else { return Ok(Reply::Account(None)) };
            match Session::resume_sealed(t, config()?, &device, sealed).await {
                Ok(s) => Ok(Reply::Account(Some(opened(s, false).await?))),
                // Only a record that can't open, or a session that ended, is
                // dropped: a bad connection keeps it for the next try.
                Err(core::ClientError::Network(_)) => Err(p::ClientError::Offline),
                Err(core::ClientError::Server { status, .. }) if status >= 500 => Err(p::ClientError::Offline),
                Err(_) => {
                    let _ = store::delete("reload").await;
                    Ok(Reply::Account(None))
                }
            }
        }
        Cmd::Signup { username, password, invite } => {
            sealstone_core::identity::check_username(&username).map_err(|_| p::ClientError::BadUsername)?;
            let invite = invite.map(|i| i.trim().to_string()).filter(|i| !i.is_empty());
            let r = Session::signup(t, config()?, &username, &password, invite, &device_label(), now()).await.map_err(|e| match e {
                core::ClientError::Server { code, .. } if code == "invite_required" || code == "invite_invalid" || code == "bad_invite" => {
                    p::ClientError::InviteNeeded
                }
                e => map_err(e),
            })?;
            save_device(&r.device).await;
            let a = opened(r.session, true).await?;
            let (code, group) = keep_code(r.recovery_code);
            Ok(Reply::AccountAndCode(a, code, group))
        }
        Cmd::ConfirmCode { group, typed } => {
            let ok = STATE.with(|st| {
                let mut st = st.borrow_mut();
                let ok = st.shown_code.as_ref().is_some_and(|(c, g)| *g == group && c.confirm_group(group as usize, &typed));
                if ok {
                    st.shown_code = None;
                }
                ok
            });
            Ok(Reply::Confirmed(ok))
        }
        Cmd::Login { username, password } => {
            let username = username.trim().to_lowercase();
            if sealstone_core::identity::check_username(&username).is_err() {
                return Err(p::ClientError::BadCredentials);
            }
            let device = load_device(&username).await;
            match Session::login(t, config()?, &username, &password, device.as_ref()).await.map_err(map_err)? {
                Login::Ready(s) => Ok(Reply::SignedIn(p::SignedIn::Ready(opened(s, false).await?))),
                Login::NeedsApproval(pending) => {
                    STATE.with(|st| st.borrow_mut().pending = Some(pending));
                    Ok(Reply::SignedIn(p::SignedIn::NeedsApproval { username }))
                }
            }
        }
        Cmd::RequestDevice => {
            let mut pending = STATE.with(|st| st.borrow_mut().pending.take()).ok_or(p::ClientError::SignedOut)?;
            let r = pending.request_device(t, &device_label()).await;
            let expires = pending.code().map(|(_, e)| e).unwrap_or(0);
            STATE.with(|st| st.borrow_mut().pending = Some(pending));
            Ok(Reply::ApprovalCode { code: r.map_err(map_err)?, expires })
        }
        Cmd::PollDevice => {
            let mut pending = STATE.with(|st| st.borrow_mut().pending.take()).ok_or(p::ClientError::SignedOut)?;
            match pending.poll(t).await {
                Ok(Some((s, device))) => {
                    save_device(&device).await;
                    Ok(Reply::Account(Some(opened(s, true).await?)))
                }
                Ok(None) => {
                    STATE.with(|st| st.borrow_mut().pending = Some(pending));
                    Ok(Reply::Account(None))
                }
                Err(e) => {
                    // Keep waiting through network blips; give up on anything else.
                    if matches!(e, core::ClientError::Network(_)) {
                        STATE.with(|st| st.borrow_mut().pending = Some(pending));
                    }
                    Err(map_err(e))
                }
            }
        }
        Cmd::CancelPending => {
            STATE.with(|st| st.borrow_mut().pending = None);
            let _ = t.post("/logout", Vec::new()).await;
            Ok(Reply::Done)
        }
        Cmd::Recover { username, code, new_password, keep_devices } => {
            let username = username.trim().to_lowercase();
            let r = Session::recover(t, config()?, &username, &code, &new_password, &device_label(), keep_devices).await.map_err(|e| match e {
                core::ClientError::WrongPassword | core::ClientError::NotFound => p::ClientError::BadCode,
                e => map_err(e),
            })?;
            save_device(&r.device).await;
            let a = opened(r.session, false).await?;
            let (code, group) = keep_code(r.recovery_code);
            Ok(Reply::AccountAndCode(a, code, group))
        }
        Cmd::Logout { forget } => {
            live::stop();
            STATE.with(|st| st.borrow_mut().pending = None);
            if let Ok(s) = take() {
                let user = s.username().to_string();
                let _ = store::put(&format!("trust/{user}"), &s.export_trust().encode()).await;
                if forget {
                    // The device's sealed keys are deleted here, so this
                    // browser can't open the account again. Taking it off the
                    // logged device list needs new account keys, which another
                    // device does with the password (Settings, Devices).
                    let _ = store::delete(&format!("device/{user}")).await;
                    let _ = store::delete(&format!("trust/{user}")).await;
                    let _ = store::delete(&format!("changes/{user}")).await;
                }
                let _ = s.logout(t).await;
            }
            let _ = store::delete("reload").await;
            STATE.with(|st| {
                let mut st = st.borrow_mut();
                st.broken.clear();
                st.reload_key = None;
                st.shown_code = None;
            });
            Ok(Reply::Done)
        }
        Cmd::Devices => {
            with_session(async |s| {
                let l = s.devices(t).await.map_err(map_err)?;
                let fresh = s.new_devices().to_vec();
                Ok(Reply::Devices(
                    l.devices
                        .into_iter()
                        .map(|d| p::Device {
                            id: hex::encode(d.device_id),
                            name: d.name,
                            added: d.created_at,
                            last_seen: d.last_seen,
                            this_one: d.current,
                            new_here: fresh.contains(&d.device_id),
                        })
                        .collect(),
                ))
            })
            .await
        }
        Cmd::RemoveDevice { id, password } => {
            with_session(async |s| {
                let id = id16(&id)?;
                if &id == s.device_id() {
                    return Err(p::ClientError::NotAllowed);
                }
                s.remove_devices(t, &password, &[id]).await.map_err(map_err)?;
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::RotateKeys { password } => {
            with_session(async |s| {
                s.rotate_keys(t, &password, &[]).await.map_err(map_err)?;
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::KeyChanges => {
            let user = session_user()?;
            Ok(Reply::KeyChanges(load_changes(&user).await))
        }
        Cmd::Held => {
            with_session(async |s| {
                Ok(Reply::Held(
                    s.held_replacements()
                        .iter()
                        .map(|h| p::Held {
                            space: hex::encode(h.space),
                            space_name: s.space(&h.space).map(|v| v.name.clone()).unwrap_or_default(),
                            username: h.username.clone(),
                            old: hex::encode(h.old_sign_pk),
                            new_safety_number: h.new_safety_number.clone(),
                        })
                        .collect(),
                ))
            })
            .await
        }
        Cmd::LetBackIn { space, old } => {
            with_session(async |s| {
                s.let_back_in(t, &id32(&space)?, &id32(&old)?).await.map_err(map_err)?;
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::Notices => {
            let changes = load_changes(&session_user()?).await;
            let lost: Vec<LostNotice> = load_lost(&session_user()?).await.into_iter().filter(|l| !l.dismissed).collect();
            with_session(async |s| {
                Ok(Reply::Notices(p::Notices {
                    key_changes: changes.len(),
                    held: s.held_replacements().len(),
                    new_devices: s.new_devices().len(),
                    first_changed: changes.first().map(|k| k.username.clone()),
                    first_held: s.held_replacements().first().map(|h| h.username.clone()),
                    lost_spaces: lost.len(),
                    first_lost: lost.first().and_then(|l| l.name.clone()),
                }))
            })
            .await
        }
        Cmd::ClearLostSpaces => {
            let user = session_user()?;
            let mut v = load_lost(&user).await;
            for l in v.iter_mut() {
                l.dismissed = true;
            }
            store_lost(&user, &v).await;
            Ok(Reply::Done)
        }
        Cmd::ClearKeyChanges => {
            with_session(async |s| {
                s.clear_key_changes();
                let _ = store::delete(&format!("changes/{}", s.username())).await;
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::DeviceRequests => {
            with_session(async |s| {
                let l = s.pending_devices(t).await.map_err(map_err)?;
                Ok(Reply::DeviceRequests(
                    l.into_iter()
                        .map(|r| p::DeviceRequest { id: hex::encode(r.request_id), name: r.name, asked: r.created_at, expires: r.expires_at })
                        .collect(),
                ))
            })
            .await
        }
        Cmd::ApproveDevice { id, code } => {
            with_session(async |s| {
                let rid = id16(&id)?;
                let reqs = s.pending_devices(t).await.map_err(map_err)?;
                let req = reqs.iter().find(|r| r.request_id == rid).ok_or(p::ClientError::Refused {
                    code: "device_request_expired".into(),
                    message: "This request has expired. Ask again on the new device.".into(),
                })?;
                s.approve_device(t, req, &code).await.map_err(map_err)?;
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::Sessions => {
            with_session(async |s| {
                let l = s.sessions(t).await.map_err(map_err)?;
                Ok(Reply::Sessions(
                    l.sessions
                        .into_iter()
                        .map(|x| p::Session { id: hex::encode(x.id), label: x.user_agent, started: x.created_at, last_seen: x.last_seen, this_one: x.current })
                        .collect(),
                ))
            })
            .await
        }
        Cmd::SigninHistory { before } => {
            with_session(async |s| {
                let h = s.signin_history(t, before).await.map_err(map_err)?;
                Ok(Reply::SigninHistory(p::SigninPage {
                    records: h.records.into_iter().map(|(id, r)| signin_record(id, r)).collect(),
                    more: h.more,
                    keep_days: h.keep_days,
                    place_source: h.place_source,
                }))
            })
            .await
        }
        Cmd::EndSession { id } => {
            with_session(async |s| {
                s.revoke_session(t, &id16(&id)?).await.map_err(map_err)?;
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::NewRecoveryCode { password, current_code } => {
            with_session(async |s| {
                let c = s.new_recovery_code(t, &password, &current_code).await.map_err(map_err)?;
                let (code, group) = keep_code(c);
                Ok(Reply::CodeToConfirm(code, group))
            })
            .await
        }
        Cmd::ChangePassword { old, new } => {
            with_session(async |s| {
                s.change_password(t, &old, &new).await.map_err(map_err)?;
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::CheckPassword { password, username } => {
            let score = zxcvbn::zxcvbn(&password, &[&username, "sealstone"]).score() as u8;
            Ok(Reply::Strength { score, ok: core::check_password(&password, &username).is_ok() })
        }
        Cmd::FindPerson { username } => {
            with_session(async |s| {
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
            .await
        }
        Cmd::Spaces => {
            with_session(async |s| {
                if let Err(e) = s.sync_all(t).await {
                    match e {
                        core::ClientError::Check(_) => {} // the broken space is marked when opened
                        e => return Err(map_err(e)),
                    }
                }
                // Spaces that failed their checks are marked, not hidden (REV-02).
                // That includes ones never synced cleanly, which have no view.
                let failed: Vec<([u8; 32], String)> = s.broken_spaces().map(|(id, e)| (*id, e.to_string())).collect();
                STATE.with(|st| {
                    for (id, e) in &failed {
                        st.borrow_mut().broken.insert(*id, e.clone());
                    }
                });
                let mut v: Vec<p::Space> = s.spaces().filter(|v| v.access_ended_at.is_none()).map(|v| space_summary(s, v)).collect();
                v.extend(failed.iter().map(|(id, _)| p::Space {
                    id: hex::encode(id),
                    // The page names it in the reader's language.
                    name: String::new(),
                    personal: false,
                    your_role: p::Role::Viewer,
                    member_count: 0,
                    broken: true,
                }));
                v.sort_by(|a, b| b.personal.cmp(&a.personal).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
                Ok(Reply::Spaces(v))
            })
            .await
        }
        Cmd::CreateSpace { name } => {
            with_session(async |s| {
                let id = s.create_space(t, &nfc(&name)).await.map_err(map_err)?;
                let v = s.space(&id).ok_or(p::ClientError::Other("space".into()))?;
                Ok(Reply::Space(space_summary(s, v)))
            })
            .await
        }
        Cmd::SharedWithMe => {
            with_session(async |s| {
                let _ = s.sync_all(t).await;
                let failed: Vec<[u8; 32]> = s.broken_spaces().map(|(id, _)| *id).collect();
                let linked: std::collections::BTreeSet<[u8; 32]> = links(s).into_iter().map(|(_, sp, _)| sp).collect();
                let mut items: Vec<p::Item> = s
                    .spaces()
                    .filter(|v| !s.is_personal(&v.id) && v.access_ended_at.is_none() && !made_by_me(s, v) && !linked.contains(&v.id) && !is_broken(&v.id))
                    .filter_map(|v| space_item(s, v))
                    .collect();
                // Ones that failed their checks are marked, not hidden (REV-02).
                items.extend(failed.iter().filter(|id| !linked.contains(*id)).map(|id| broken_item(String::new(), hex::encode(id), String::new())));
                sort_items(&mut items);
                Ok(Reply::Items(items))
            })
            .await
        }
        Cmd::ShareItem { space, node, username, role: r } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                let nid = id16(&node)?;
                let u = username.trim().to_lowercase();
                // The person first: nothing moves for someone who isn't there.
                if sealstone_core::identity::check_username(&u).is_err() || u == s.account.username {
                    return Err(p::ClientError::UnknownPerson);
                }
                s.lookup(t, &u).await.map_err(|e| match e {
                    core::ClientError::NotFound | core::ClientError::Server { status: 404, .. } => p::ClientError::UnknownPerson,
                    core::ClientError::Check(_) => p::ClientError::KeyNotProven,
                    e => map_err(e),
                })?;
                let (new, _) = s.share_item(t, &sid, nid).await.map_err(map_err)?;
                s.share(t, &new, &u, core_role(r)).await.map_err(map_err)?;
                let v = s.space(&new).ok_or(p::ClientError::NotAllowed)?;
                Ok(Reply::Space(space_summary(s, v)))
            })
            .await
        }
        Cmd::List { space, folder } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                sync(t, s, &sid).await?;
                let parent = opt16(&folder)?;
                if s.is_personal(&sid) {
                    // Shared items show through their links: their spaces must be current too.
                    let _ = s.sync_all(t).await;
                }
                let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
                let mut items: Vec<p::Item> = v
                    .children(parent)
                    .filter(|n| !v.is_hidden(&n.id))
                    .filter_map(|n| match &n.kind {
                        NodeKind::Link { space, node } => link_item(s, n, space, node),
                        _ => Some(item(s, v, n)),
                    })
                    .collect();
                if parent.is_none() && s.is_personal(&sid) {
                    items.extend(own_unlinked(s));
                }
                sort_items(&mut items);
                Ok(Reply::Items(items))
            })
            .await
        }
        Cmd::Path { space, folder } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
                let crumbs = |v: &SpaceView, from: Option<[u8; 16]>, stop: Option<[u8; 16]>, space: Option<String>| {
                    let mut out = vec![];
                    let mut cur = from;
                    let mut guard = 0;
                    while let Some(id) = cur {
                        let Some(n) = v.nodes.get(&id) else { break };
                        out.push(p::Crumb { id: Some(hex::encode(id)), name: n.name.clone(), space: space.clone(), shared_root: false });
                        if Some(id) == stop {
                            return (out, true);
                        }
                        cur = n.parent;
                        guard += 1;
                        if guard > 256 {
                            break;
                        }
                    }
                    (out, false)
                };
                let folder = opt16(&folder)?;
                let mine = s.personal_space;
                let my_files = || p::Crumb { id: None, name: "My files".into(), space: Some(hex::encode(mine)), shared_root: false };
                if s.is_personal(&sid) {
                    let (mut out, _) = crumbs(v, folder, None, None);
                    out.push(my_files());
                    out.reverse();
                    return Ok(Reply::Path(out));
                }
                // A shared item's path starts where it is shown: in My files
                // through its link, or under Shared with me.
                let single = match v.children(None).collect::<Vec<_>>().as_slice() {
                    [one] => Some(one.id),
                    _ => None,
                };
                let link = link_to(s, &sid, None);
                let top = match (&link, &v.nodes) {
                    (Some(l), _) => match l.kind {
                        NodeKind::Link { node, .. } => Some(node),
                        _ => None,
                    },
                    _ => single,
                };
                let (mut out, reached) = crumbs(v, folder, top, None);
                if !reached {
                    // At the space's own top (or a path that doesn't lead to the item).
                    if top.is_none() || folder.is_none() {
                        out.push(p::Crumb { id: None, name: v.name.clone(), space: None, shared_root: false });
                    }
                }
                match link {
                    Some(l) => {
                        let pv = s.space(&mine).ok_or(p::ClientError::NotAllowed)?;
                        let (before, _) = crumbs(pv, l.parent, None, Some(hex::encode(mine)));
                        out.extend(before);
                        out.push(my_files());
                    }
                    None if made_by_me(s, v) => out.push(my_files()),
                    None => out.push(p::Crumb { id: None, name: "Shared with me".into(), space: None, shared_root: true }),
                }
                out.reverse();
                Ok(Reply::Path(out))
            })
            .await
        }
        Cmd::NewFolder { space, parent, name } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                let parent = opt16(&parent)?;
                let name = nfc(&name);
                if s.space(&sid).is_some_and(|v| v.children(parent).any(|n| !v.is_hidden(&n.id) && n.name == name)) {
                    return Err(p::ClientError::NameTaken);
                }
                let nid = s.new_folder(t, &sid, parent, &name).await.map_err(map_err)?;
                let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
                let n = v.nodes.get(&nid).ok_or(p::ClientError::Other("folder".into()))?;
                Ok(Reply::Item(item(s, v, n)))
            })
            .await
        }
        Cmd::Rename { space, node, name } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                let nid = id16(&node)?;
                let name = nfc(&name);
                if let Some(v) = s.space(&sid) {
                    let parent = v.nodes.get(&nid).and_then(|n| n.parent);
                    if v.children(parent).any(|n| n.id != nid && !v.is_hidden(&n.id) && n.name == name) {
                        return Err(p::ClientError::NameTaken);
                    }
                }
                let link = (!s.is_personal(&sid)).then(|| link_to(s, &sid, Some(&nid))).flatten();
                if let (Some(l), Some(pv)) = (&link, s.space(&s.personal_space)) {
                    if pv.children(l.parent).any(|n| n.id != l.id && !pv.is_hidden(&n.id) && n.name == name) {
                        return Err(p::ClientError::NameTaken);
                    }
                }
                s.rename(t, &sid, nid, &name).await.map_err(map_err)?;
                if let Some(l) = link {
                    let mine = s.personal_space;
                    let _ = s.rename(t, &mine, l.id, &name).await;
                    // The space's own name follows, for those it is shared with.
                    let _ = s.rename_space(t, &sid, &name).await;
                }
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::Move { space, node, folder } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                let nid = id16(&node)?;
                // A shared item shown in My files moves by its link.
                if let Some(l) = (!s.is_personal(&sid)).then(|| link_to(s, &sid, Some(&nid))).flatten() {
                    let mine = s.personal_space;
                    s.move_node(t, &mine, l.id, opt16(&folder)?).await.map_err(map_err)?;
                    return Ok(Reply::Done);
                }
                s.move_node(t, &sid, nid, opt16(&folder)?).await.map_err(map_err)?;
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::Trash { space, node } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                let nid = id16(&node)?;
                s.trash(t, &sid, nid).await.map_err(map_err)?;
                if s.is_personal(&sid) {
                    // Shared items inside go to the trash with it, for everyone.
                    for (_, sp, top) in links_under(s, &nid) {
                        if s.space(&sp).is_some_and(|v| made_by_me(s, v) && v.nodes.get(&top).is_some_and(|n| !n.trashed)) {
                            let _ = s.trash(t, &sp, top).await;
                        }
                    }
                }
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::Trashed { space } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                sync(t, s, &sid).await?;
                let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
                // Top-level trashed items: trashed, and nothing above them is.
                let mut items: Vec<p::Item> = v
                    .nodes
                    .values()
                    .filter(|n| n.trashed && n.parent.is_none_or(|p| !v.is_hidden(&p)) && !matches!(n.kind, NodeKind::Link { .. }))
                    .map(|n| item(s, v, n))
                    .collect();
                if s.is_personal(&sid) {
                    // Your shared items in the trash, through their links.
                    let _ = s.sync_all(t).await;
                    for (l, sp, top) in links(s) {
                        let lv = s.space(&s.personal_space);
                        if lv.is_some_and(|lv| lv.is_hidden(&l.id) && !lv.nodes.get(&l.id).is_some_and(|x| x.trashed)) {
                            continue; // in a trashed folder: that folder is what shows
                        }
                        if let Some(sv) = s.space(&sp).filter(|sv| made_by_me(s, sv)) {
                            if let Some(n) = sv.nodes.get(&top).filter(|n| n.trashed) {
                                items.push(p::Item { shared: Some(shared_info(s, sv)), ..item(s, sv, n) });
                            }
                        }
                    }
                }
                items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                Ok(Reply::Items(items))
            })
            .await
        }
        Cmd::Restore { space, node } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                let nid = id16(&node)?;
                if let Some(v) = s.space(&sid) {
                    let Some(n) = v.nodes.get(&nid) else { return Err(p::ClientError::Other("not found".into())) };
                    // It goes back where it was, or to the top if that folder is gone.
                    let parent = n.parent.filter(|p| !v.is_hidden(p));
                    if v.children(parent).any(|o| o.id != nid && !v.is_hidden(&o.id) && o.name == n.name) {
                        return Err(p::ClientError::NameTaken);
                    }
                }
                s.restore(t, &sid, nid).await.map_err(map_err)?;
                if s.is_personal(&sid) {
                    let me_pk = s.account.signing.public();
                    for (_, sp, top) in links_under(s, &nid) {
                        // Only what this account put in the trash (the cascade did), not
                        // what someone else deleted on purpose.
                        if s.space(&sp).is_some_and(|v| v.nodes.get(&top).is_some_and(|n| n.trashed && n.changed_by == me_pk)) {
                            let _ = s.restore(t, &sp, top).await;
                        }
                    }
                }
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::Purge { space, node } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                let nid = id16(&node)?;
                let inside = if s.is_personal(&sid) { links_under(s, &nid) } else { vec![] };
                s.purge(t, &sid, nid).await.map_err(map_err)?;
                // Deleting a folder for good deletes the shared items in it too.
                for (_, sp, top) in inside {
                    if !s.space(&sp).is_some_and(|v| made_by_me(s, v)) {
                        continue;
                    }
                    let Some(n) = s.space(&sp).and_then(|v| v.nodes.get(&top)).cloned() else { continue };
                    if !n.trashed && s.trash(t, &sp, top).await.is_err() {
                        continue;
                    }
                    let _ = s.purge(t, &sp, top).await;
                }
                // A shared item deleted for good takes its link with it.
                if !s.is_personal(&sid) {
                    if let Some(l) = link_to(s, &sid, Some(&nid)) {
                        let mine = s.personal_space;
                        let mut ops = vec![];
                        if !l.trashed {
                            ops.push(sealstone_core::space::ContentOp::Trash { id: l.id });
                        }
                        ops.push(sealstone_core::space::ContentOp::Purge { id: l.id });
                        s.content_batch(t, &mine, ops).await.map_err(map_err)?;
                    }
                }
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::EnsureFolder { space, parent, name } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                let parent = opt16(&parent)?;
                let name = nfc(&name);
                sync(t, s, &sid).await?;
                let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
                if let Some(n) = v.children(parent).find(|n| !v.is_hidden(&n.id) && n.name == name) {
                    return match n.kind {
                        NodeKind::Folder => Ok(Reply::Item(item(s, v, n))),
                        _ => Err(p::ClientError::NameTaken),
                    };
                }
                let nid = s.new_folder(t, &sid, parent, &name).await.map_err(map_err)?;
                let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
                let n = v.nodes.get(&nid).ok_or(p::ClientError::Other("folder".into()))?;
                Ok(Reply::Item(item(s, v, n)))
            })
            .await
        }
        Cmd::Integrity { space } => {
            with_session(async |s| {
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
                    single_witness: s.config.trust.single_point_of_trust(),
                }))
            })
            .await
        }
        Cmd::Members { space } => {
            with_session(async |s| {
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
            .await
        }
        Cmd::AddMember { space, username, role: r } => {
            with_session(async |s| {
                let sid = id32(&space)?;
                s.share(t, &sid, &username, core_role(r)).await.map_err(|e| match e {
                    core::ClientError::NotFound | core::ClientError::Server { status: 404, .. } => p::ClientError::UnknownPerson,
                    e => map_err(e),
                })?;
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::ChangeRole { space, username, role: r } => {
            with_session(async |s| {
                s.set_role(t, &id32(&space)?, &username, core_role(r)).await.map_err(map_err)?;
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::RemoveMember { space, username } => {
            with_session(async |s| {
                s.remove_member(t, &id32(&space)?, &username).await.map_err(map_err)?;
                Ok(Reply::Done)
            })
            .await
        }
        Cmd::ZipPlan { space, nodes } => {
            let sid = id32(&space)?;
            let ids = nodes.iter().map(|n| id16(n)).collect::<Result<Vec<_>, _>>()?;
            let entries = with_session(async |s| zip_entries(s, &sid, &ids)).await?;
            let list: Vec<zip::Entry> = entries.into_iter().map(|(e, _)| e).collect();
            Ok(Reply::ZipPlan { files: list.iter().filter(|e| !e.folder).count() as u64, size: zip::size(&list) })
        }
        Cmd::Download { .. } | Cmd::DownloadZip { .. } | Cmd::Upload { .. } | Cmd::Cancel { .. } => Err(p::ClientError::Other("routed elsewhere".into())),
    }
}

/// Chunks in flight at once, each way. Like Proton's web client (several
/// blocks per file), so a transfer is not one round trip per 4 MiB and the
/// next chunk's crypto overlaps the network. Three keeps memory at about
/// 12 MiB per transfer above the file itself.
const IN_FLIGHT: usize = 3;

fn blob_path(space: &[u8; 32], blob: &[u8; 32]) -> String {
    format!("/spaces/{}/blobs/{}", hex::encode(space), hex::encode(blob))
}

/// The signed-in account, to make sure a transfer ends in the account it
/// started in (someone may sign out and in as another person meanwhile).
fn signer(s: &Session) -> [u8; 32] {
    s.account.signing.public()
}

/// Looks the file's newest version up. The only step of a download that
/// needs the session.
async fn version_of(tk: &Ticket, space: &str, node: &str) -> Result<([u8; 32], sealstone_core::space::FileVersion), p::ClientError> {
    let sid = id32(space)?;
    let nid = id16(node)?;
    let _turn = turn().await;
    tk.check(Ok(()))?;
    let v = with_session(async |s| s.file_version(&sid, &nid, None).map_err(map_err)).await?;
    Ok((sid, v))
}

/// Fetches a version's chunks (IN_FLIGHT ahead) and hands each one to
/// `sink` once it has passed its checks, in order; then runs the
/// whole-file check. Every chunk is checked by the decryptor (hash, AEAD,
/// size) exactly as in Session::download; only the fetching runs ahead.
/// Progress is reported as (`base` + bytes so far) / `total`.
async fn fetch_checked(
    t: &Fetch,
    id: u32,
    sid: &[u8; 32],
    version: &sealstone_core::space::FileVersion,
    (base, total): (u64, u64),
    mut sink: impl AsyncFnMut(Vec<u8>) -> Result<(), p::ClientError>,
) -> Result<(), p::ClientError> {
    use futures_util::stream::{self, StreamExt, TryStreamExt};
    let mut dec = sealstone_core::content::Decryptor::new(version).map_err(|e| map_err(e.into()))?;
    let size = total.max(1) as f64;
    let mut got = base as f64;
    let blobs: Vec<[u8; 32]> = version.chunks.iter().map(|c| c.blob).collect();
    let mut fetched = stream::iter(blobs.iter().map(|b| {
        let path = blob_path(sid, b);
        async move { t.get(&path).await }
    }))
    .buffered(IN_FLIGHT);
    while let Some(bytes) = fetched.try_next().await.map_err(map_err)? {
        let chunk = dec.next_chunk(&bytes).map_err(|e| map_err(e.into()))?;
        // Padding-only chunks (checked above) carry nothing to pass on.
        if chunk.is_empty() {
            continue;
        }
        got += chunk.len() as f64;
        sink(chunk).await?;
        post(&Event::Progress { id, done: got / size }, None);
    }
    dec.finish().map_err(|e| map_err(e.into()))
}

async fn download(id: u32, ticket: u32, space: &str, node: &str) -> Result<web_sys::Blob, p::ClientError> {
    let tk = Ticket::new(ticket)?;
    let t = Fetch::with_signal(tk.signal());
    // Only looking the file up needs the session; the chunks then move
    // while other commands run.
    let (sid, version) = version_of(&tk, space, node).await?;
    // Checked chunks are kept as Blob parts, never as one big buffer, so
    // the browser may keep a large file on disk instead of in memory.
    let parts = Array::new();
    let r = fetch_checked(&t, id, &sid, &version, (0, version.size), async |chunk| {
        parts.push(&Uint8Array::from(chunk.as_slice()));
        Ok(())
    })
    .await;
    tk.check(r)?;
    let opts = web_sys::BlobPropertyBag::new();
    opts.set_type("application/octet-stream");
    web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &opts).map_err(|_| p::ClientError::Other("blob".into()))
}

/// The worker's end of a download stream to the service worker: it says
/// "more" when it wants the next chunk, or "cancel".
struct Pipe {
    port: web_sys::MessagePort,
    state: std::rc::Rc<RefCell<PipeState>>,
    _onmessage: Closure<dyn FnMut(web_sys::MessageEvent)>,
}

#[derive(Default)]
struct PipeState {
    wanted: u32,
    cancelled: bool,
    wake: Option<futures_channel::oneshot::Sender<()>>,
}

impl Pipe {
    fn new(port: web_sys::MessagePort) -> Self {
        let state: std::rc::Rc<RefCell<PipeState>> = Default::default();
        let st = state.clone();
        let onmessage = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |e: web_sys::MessageEvent| {
            let t = Reflect::get(&e.data(), &"t".into()).ok().and_then(|v| v.as_string()).unwrap_or_default();
            let mut s = st.borrow_mut();
            match t.as_str() {
                "more" => s.wanted += 1,
                _ => s.cancelled = true,
            }
            if let Some(w) = s.wake.take() {
                let _ = w.send(());
            }
        });
        port.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));
        Self { port, state, _onmessage: onmessage }
    }

    /// Waits until the stream asks for another chunk. Gives up if the
    /// download was cancelled in the browser, or nobody asked for `ms`.
    async fn wanted(&self, tk: &Ticket, ms: u32) -> Result<(), p::ClientError> {
        use futures_util::future::{Either, select};
        loop {
            let rx = {
                let mut s = self.state.borrow_mut();
                if s.cancelled {
                    tk.ctl.abort();
                    return Err(p::ClientError::Cancelled);
                }
                if s.wanted > 0 {
                    s.wanted -= 1;
                    return Ok(());
                }
                let (tx, rx) = futures_channel::oneshot::channel();
                s.wake = Some(tx);
                rx
            };
            let timeout = gloo_timers::future::TimeoutFuture::new(ms);
            if let Either::Right(_) = select(rx, timeout).await {
                return Err(p::ClientError::Other("download not started".into()));
            }
        }
    }

    fn send(&self, msg: &Object, transfer: &Array) {
        let _ = self.port.post_message_with_transferable(msg, transfer);
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        self.port.set_onmessage(None);
        self.port.close();
    }
}

fn pipe_msg(t: &str) -> Object {
    let m = Object::new();
    let _ = Reflect::set(&m, &"t".into(), &t.into());
    m
}

/// A download saved as it arrives: each checked chunk goes to the download
/// service worker when it asks for one, so at most a few chunks are in
/// memory however big the file is. The end is signalled only after the
/// whole-file check; on any failure the service worker fails the download.
async fn download_stream(id: u32, ticket: u32, space: &str, node: &str, port: web_sys::MessagePort) -> p::Result<()> {
    let pipe = Pipe::new(port);
    let r = async {
        let tk = Ticket::new(ticket)?;
        let t = Fetch::with_signal(tk.signal());
        let (sid, version) = version_of(&tk, space, node).await?;
        // The browser may first ask where to save: wait for it a while.
        let mut first = true;
        let r = fetch_checked(&t, id, &sid, &version, (0, version.size), async |chunk| {
            pipe.wanted(&tk, if first { 300_000 } else { 120_000 }).await?;
            first = false;
            let buf = Uint8Array::from(chunk.as_slice()).buffer();
            let m = pipe_msg("chunk");
            let _ = Reflect::set(&m, &"b".into(), &buf);
            pipe.send(&m, &Array::of1(&buf));
            Ok(())
        })
        .await;
        tk.check(r)
    }
    .await;
    pipe.send(&pipe_msg(if r.is_ok() { "end" } else { "error" }), &Array::new());
    r
}

/// Most entries one zip may hold.
const ZIP_MAX_ENTRIES: usize = 20_000;

/// The zip's entries: each picked file, and each picked folder with all it
/// holds (trashed items left out), named by their path below the folder
/// the items were picked in. Names were checked when they were logged
/// (no slashes, no "." or ".."), so a path can't climb out of the archive.
type ZipFile = Option<([u8; 32], sealstone_core::space::FileVersion)>;

fn zip_entries(s: &Session, sid: &[u8; 32], picked: &[[u8; 16]]) -> Result<Vec<(zip::Entry, ZipFile)>, p::ClientError> {
    let mut out = Vec::new();
    let mut used = std::collections::HashSet::new();
    // A shared item inside a folder (a link) is followed into its own space.
    let mut todo: Vec<([u8; 32], [u8; 16], String, usize)> = picked.iter().rev().map(|id| (*sid, *id, String::new(), 0)).collect();
    while let Some((sid, id, dir, depth)) = todo.pop() {
        let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
        if out.len() >= ZIP_MAX_ENTRIES {
            return Err(p::ClientError::Refused { code: "too_many_files".into(), message: String::new() });
        }
        let n = v.nodes.get(&id).ok_or(p::ClientError::Other("not found".into()))?;
        if v.is_hidden(&n.id) {
            continue;
        }
        if depth > 64 {
            // Refused rather than skipped, so a zip is never quietly short.
            return Err(p::ClientError::Refused { code: "too_many_files".into(), message: "folders are nested too deep".into() });
        }
        if let NodeKind::Link { space, node } = &n.kind {
            if s.space(space).is_some_and(|t| t.nodes.contains_key(node) && !t.is_hidden(node)) {
                todo.push((*space, *node, dir, depth + 1));
                continue;
            }
            return Err(p::ClientError::NotAllowed);
        }
        let path = zip::unique(format!("{dir}{}", zip::safe_name(&n.name)), &mut used);
        match &n.kind {
            NodeKind::File(vs) => {
                let Some(last) = vs.last() else { continue };
                let ver = last.version.clone();
                out.push((zip::Entry { path, size: ver.size, folder: false, modified: ver.modified }, Some((sid, ver))));
            }
            _ => {
                out.push((zip::Entry { path: path.clone(), size: 0, folder: true, modified: 0 }, None));
                let mut kids: Vec<&sealstone_core::space::Node> = v.children(Some(n.id)).collect();
                kids.sort_by(|a, b| a.name.cmp(&b.name));
                for k in kids.into_iter().rev() {
                    todo.push((sid, k.id, format!("{path}/"), depth + 1));
                }
            }
        }
    }
    Ok(out)
}

/// Where a download's bytes go: the service worker's stream, or Blob parts.
enum Sink<'a> {
    Pipe { pipe: &'a Pipe, tk: &'a Ticket, first: bool, buf: Vec<u8> },
    Parts(Array),
}

impl Sink<'_> {
    /// Small pieces (zip headers) are gathered and sent with the next
    /// chunk, so each stream message is about one chunk.
    async fn write(&mut self, bytes: &[u8]) -> Result<(), p::ClientError> {
        match self {
            Sink::Parts(parts) => {
                parts.push(&Uint8Array::from(bytes));
                Ok(())
            }
            Sink::Pipe { buf, .. } => {
                buf.extend_from_slice(bytes);
                if buf.len() >= 1 << 20 { self.flush().await } else { Ok(()) }
            }
        }
    }

    async fn flush(&mut self) -> Result<(), p::ClientError> {
        let Sink::Pipe { pipe, tk, first, buf } = self else { return Ok(()) };
        if buf.is_empty() {
            return Ok(());
        }
        // The browser may first ask where to save: wait for it a while.
        pipe.wanted(tk, if *first { 300_000 } else { 120_000 }).await?;
        *first = false;
        let b = Uint8Array::from(buf.as_slice()).buffer();
        buf.clear();
        let m = pipe_msg("chunk");
        let _ = Reflect::set(&m, &"b".into(), &b);
        pipe.send(&m, &Array::of1(&b));
        Ok(())
    }
}

/// Several items as one zip. Each file is fetched and checked exactly as
/// a single download; the stream's end is sent only after the last file's
/// whole-file check, and any failure fails the whole download.
async fn download_zip(
    id: u32,
    ticket: u32,
    space: &str,
    nodes: &[String],
    port: Option<web_sys::MessagePort>,
) -> Result<Option<web_sys::Blob>, p::ClientError> {
    let pipe = port.map(Pipe::new);
    let r = async {
        let tk = Ticket::new(ticket)?;
        let t = Fetch::with_signal(tk.signal());
        let sid = id32(space)?;
        let ids = nodes.iter().map(|n| id16(n)).collect::<Result<Vec<_>, _>>()?;
        let list = {
            let _turn = turn().await;
            tk.check(Ok(()))?;
            with_session(async |s| zip_entries(s, &sid, &ids)).await?
        };
        let (entries, versions): (Vec<zip::Entry>, Vec<_>) = list.into_iter().unzip();
        let total = zip::size(&entries);
        let mut w = zip::Writer::new(entries);
        let mut sink = match &pipe {
            Some(pipe) => Sink::Pipe { pipe, tk: &tk, first: true, buf: Vec::new() },
            None => Sink::Parts(Array::new()),
        };
        let mut done = 0u64;
        let r = async {
            for (i, ver) in versions.iter().enumerate() {
                let head = w.begin(i);
                done += head.len() as u64;
                sink.write(&head).await?;
                let mut crc = zip::Crc::new();
                if let Some((fsid, ver)) = ver {
                    fetch_checked(&t, id, fsid, ver, (done, total), async |chunk| {
                        crc.update(&chunk);
                        sink.write(&chunk).await
                    })
                    .await?;
                    done += ver.size;
                }
                let tail = w.end(i, crc.finish());
                done += tail.len() as u64;
                sink.write(&tail).await?;
            }
            sink.write(&w.finish()).await?;
            sink.flush().await
        }
        .await;
        tk.check(r)?;
        Ok(match sink {
            Sink::Parts(parts) => {
                let opts = web_sys::BlobPropertyBag::new();
                opts.set_type("application/zip");
                Some(web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &opts).map_err(|_| p::ClientError::Other("blob".into()))?)
            }
            Sink::Pipe { .. } => None,
        })
    }
    .await;
    if let Some(pipe) = &pipe {
        pipe.send(&pipe_msg(if r.is_ok() { "end" } else { "error" }), &Array::new());
    }
    r
}

#[allow(clippy::too_many_arguments)]
async fn upload(id: u32, ticket: u32, space: &str, parent: Option<String>, name: &str, mime: &str, modified: u64, file: JsValue) -> p::Result<Reply> {
    use futures_util::stream::{FuturesOrdered, StreamExt};
    let file: web_sys::Blob = file.dyn_into().map_err(|_| p::ClientError::Other("no file".into()))?;
    let tk = Ticket::new(ticket)?;
    let t = Fetch::with_signal(tk.signal());
    let name = nfc(name);
    let sid = id32(space)?;
    let parent = opt16(&parent)?;
    let size = file.size() as u64;
    // Session steps never use the abortable transport: an abort halfway
    // through a sync or a log write must not leave the session half-done.
    // Cancel is checked before each of them instead.
    let plain = Fetch::new();
    // Start: check the name against a fresh view. Takes one turn.
    let (who, mut enc) = {
        let _turn = turn().await;
        tk.check(Ok(()))?;
        with_session(async |s| {
            sync(&plain, s, &sid).await?;
            if s.space(&sid).is_some_and(|v| v.children(parent).any(|n| !v.is_hidden(&n.id) && n.name == name && !matches!(n.kind, NodeKind::File(_)))) {
                return Err(p::ClientError::NameTaken);
            }
            Ok((signer(s), s.begin_upload(size).map_err(map_err)?))
        })
        .await?
    };
    let chunk = sealstone_core::content::CHUNK_SIZE as u64;
    let mut at = 0u64;
    let mut sent = 0u64;
    // Up to IN_FLIGHT chunks are uploading while the next one is read and
    // encrypted, outside the queue. Blobs are named by their hash, so their
    // order on the wire does not matter; the log entry (finish_upload) lists
    // them in order and is written only after every one has been stored.
    let r: p::Result<()> = async {
        let mut puts = FuturesOrdered::new();
        let t = &t;
        let put = |path: String, ct: Vec<u8>, len: u64| async move { t.put(&path, ct).await.map(|_| len) };
        loop {
            if at < size {
                if tk.cancelled() {
                    return Err(p::ClientError::Cancelled);
                }
                let end = (at + chunk).min(size);
                let part = file.slice_with_f64_and_f64(at as f64, end as f64).map_err(|_| p::ClientError::Other("read".into()))?;
                let buf = wasm_bindgen_futures::JsFuture::from(part.array_buffer()).await.map_err(|_| p::ClientError::Other("read".into()))?;
                let bytes = Uint8Array::new(&buf).to_vec();
                let (blob, ct) = enc.next_chunk(&bytes).map_err(|e| map_err(e.into()))?;
                puts.push_back(put(blob_path(&sid, &blob), ct, end - at));
                at = end;
                if puts.len() < IN_FLIGHT && at < size {
                    continue;
                }
            } else if let Some(b) = enc.next_padding() {
                if tk.cancelled() {
                    return Err(p::ClientError::Cancelled);
                }
                // Padding-only chunks, so the server sees only the padded
                // size (core content::padded_size).
                let (blob, ct) = b.map_err(|e| map_err(e.into()))?;
                puts.push_back(put(blob_path(&sid, &blob), ct, 0));
                if puts.len() < IN_FLIGHT {
                    continue;
                }
            }
            match puts.next().await {
                Some(r) => {
                    sent += r.map_err(map_err)?;
                    post(&Event::Progress { id, done: if size == 0 { 1.0 } else { sent as f64 / size as f64 } }, None);
                }
                None => return Ok(()),
            }
        }
    }
    .await;
    tk.check(r)?;
    // End: record the file in the space's log. Takes one more turn. The
    // name is looked up again: the folder may have changed meanwhile. Past
    // this check the upload can no longer be cancelled.
    let _turn = turn().await;
    tk.check(Ok(()))?;
    with_session(async |s| {
        if signer(s) != who {
            return Err(p::ClientError::SignedOut);
        }
        sync(&plain, s, &sid).await?;
        let v = s.space(&sid).ok_or(p::ClientError::NotAllowed)?;
        if v.children(parent).any(|n| !v.is_hidden(&n.id) && n.name == name && !matches!(n.kind, NodeKind::File(_))) {
            return Err(p::ClientError::NameTaken);
        }
        // Same name in the same folder: a new version of that file.
        let existing = v.children(parent).find(|n| !v.is_hidden(&n.id) && n.name == name && matches!(n.kind, NodeKind::File(_))).map(|n| n.id);
        let nid = s.finish_upload(&plain, &sid, parent, &name, existing, enc, mime, modified).await.map_err(map_err)?;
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

fn session_user() -> Result<String, p::ClientError> {
    STATE.with(|st| st.borrow().session.as_ref().map(|s| s.username().to_string())).ok_or(p::ClientError::SignedOut)
}

/// Contacts' key changes this browser hasn't dismissed yet.
async fn load_changes(user: &str) -> Vec<p::KeyChange> {
    store::get(&format!("changes/{user}")).await.ok().flatten().and_then(|b| postcard::from_bytes(&b).ok()).unwrap_or_default()
}

/// Moves the session's new key changes into storage, one entry per person:
/// the first number they had before, and the newest one now.
/// A space the server stopped listing (REV-17). Kept, dismissed or not, so
/// the same space is announced once per browser, not at every sign-in.
#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct LostNotice {
    id: [u8; 32],
    name: Option<String>,
    dismissed: bool,
}

async fn load_lost(user: &str) -> Vec<LostNotice> {
    store::get(&format!("lost/{user}")).await.ok().flatten().and_then(|b| postcard::from_bytes(&b).ok()).unwrap_or_default()
}

async fn store_lost(user: &str, v: &[LostNotice]) {
    if let Ok(b) = postcard::to_allocvec(v) {
        let _ = store::put(&format!("lost/{user}"), &b).await;
    }
}

/// Records spaces the core reports as no longer listed, and forgets a
/// space once it is listed again.
async fn save_lost(s: &mut Session) {
    let user = s.username().to_string();
    let mut v = load_lost(&user).await;
    let before = v.len();
    let listed: Vec<[u8; 32]> = s.spaces().map(|x| x.id).chain(s.broken_spaces().map(|(id, _)| *id)).collect();
    v.retain(|l| !listed.contains(&l.id));
    let mut changed = v.len() != before;
    for l in s.lost_spaces() {
        if let Some(e) = v.iter_mut().find(|e| e.id == l.id) {
            if e.name.is_none() && l.name.is_some() {
                e.name = l.name.clone();
                changed = true;
            }
        } else {
            if v.len() >= 200 {
                v.remove(0);
            }
            v.push(LostNotice { id: l.id, name: l.name.clone(), dismissed: false });
            changed = true;
        }
    }
    s.clear_lost_spaces();
    if changed {
        store_lost(&user, &v).await;
    }
}

async fn save_changes(s: &mut Session) {
    if s.key_changes().is_empty() {
        return;
    }
    let user = s.username().to_string();
    let mut v = load_changes(&user).await;
    for k in s.key_changes() {
        if let Some(e) = v.iter_mut().find(|e| e.username == k.username) {
            e.new_safety_number = k.new_safety_number.clone();
            e.by_recovery |= k.by_recovery;
        } else {
            // Full: drop the oldest, never the newest warning.
            if v.len() >= 200 {
                v.remove(0);
            }
            v.push(p::KeyChange {
                username: k.username.clone(),
                old_safety_number: k.old_safety_number.clone(),
                new_safety_number: k.new_safety_number.clone(),
                by_recovery: k.by_recovery,
            });
        }
    }
    if let Ok(b) = postcard::to_allocvec(&v) {
        if store::put(&format!("changes/{user}"), &b).await.is_ok() {
            s.clear_key_changes();
        }
    }
}
