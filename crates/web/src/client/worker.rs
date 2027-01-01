//! The page's side of the key-holding worker: sends commands, waits for
//! answers. Holds no keys itself.

use super::*;
use futures_channel::oneshot;
use js_sys::{Array, Object, Reflect, Uint8Array};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;

type Answer = (Result<Reply>, Option<JsValue>);

struct Pending {
    tx: oneshot::Sender<Answer>,
    progress: Option<Rc<dyn Fn(f64)>>,
}

pub struct WorkerClient {
    worker: web_sys::Worker,
    /// Messages held until the worker says it's ready.
    ready: Rc<Cell<bool>>,
    held: Rc<RefCell<Vec<(Object, Array)>>>,
    pending: Rc<RefCell<HashMap<u32, Pending>>>,
    next: Cell<u32>,
    _onmessage: Closure<dyn FnMut(web_sys::MessageEvent)>,
}

impl WorkerClient {
    pub fn new(url: &str) -> std::result::Result<Self, JsValue> {
        let worker = new_worker(url)?;
        let pending: Rc<RefCell<HashMap<u32, Pending>>> = Rc::default();
        let p2 = pending.clone();
        let ready = Rc::new(Cell::new(false));
        let held: Rc<RefCell<Vec<(Object, Array)>>> = Rc::default();
        let (r2, h2, w2) = (ready.clone(), held.clone(), worker.clone());
        let onmessage = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |e: web_sys::MessageEvent| {
            let data = e.data();
            let Some(bytes) = Reflect::get(&data, &"m".into()).ok().and_then(|m| m.dyn_into::<Uint8Array>().ok()) else {
                return;
            };
            let Some(ev) = decode::<Event>(&bytes.to_vec()) else { return };
            match ev {
                Event::Ready => {
                    r2.set(true);
                    for (msg, transfer) in h2.borrow_mut().drain(..) {
                        let _ = w2.post_message_with_transfer(&msg, &transfer);
                    }
                }
                Event::Progress { id, done } => {
                    if let Some(f) = p2.borrow().get(&id).and_then(|p| p.progress.clone()) {
                        f(done);
                    }
                }
                Event::Changed { space } => super::changed(space),
                Event::Answer { id, result } => {
                    let extra = Reflect::get(&data, &"b".into()).ok().filter(|v| !v.is_undefined());
                    if let Err(e) = &result {
                        super::raise(e);
                    }
                    if let Some(p) = p2.borrow_mut().remove(&id) {
                        let _ = p.tx.send((result, extra));
                    }
                }
            }
        });
        worker.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));
        Ok(Self { worker, ready, held, pending, next: Cell::new(1), _onmessage: onmessage })
    }

    async fn send_with(&self, cmd: Cmd, file: Option<&web_sys::File>, progress: Option<Rc<dyn Fn(f64)>>) -> Answer {
        self.send_full(cmd, file, None, progress).await
    }

    /// `port` is transferred with the message (a download's stream).
    async fn send_full(&self, cmd: Cmd, file: Option<&web_sys::File>, port: Option<web_sys::MessagePort>, progress: Option<Rc<dyn Fn(f64)>>) -> Answer {
        let id = self.next.get();
        self.next.set(id.wrapping_add(1));
        let (tx, rx) = oneshot::channel();
        self.pending.borrow_mut().insert(id, Pending { tx, progress });
        let msg = Object::new();
        let bytes = Uint8Array::from(encode(&Request { id, cmd }).as_slice());
        let _ = Reflect::set(&msg, &"m".into(), &bytes);
        if let Some(f) = file {
            let _ = Reflect::set(&msg, &"f".into(), f);
        }
        let transfer = Array::of1(&bytes.buffer());
        if let Some(p) = port {
            transfer.push(&p);
        }
        if !self.ready.get() {
            self.held.borrow_mut().push((msg, transfer));
        } else if self.worker.post_message_with_transfer(&msg, &transfer).is_err() {
            self.pending.borrow_mut().remove(&id);
            return (Err(ClientError::Other("worker".into())), None);
        }
        rx.await.unwrap_or((Err(ClientError::Other("worker stopped".into())), None))
    }

    async fn send(&self, cmd: Cmd) -> Result<Reply> {
        self.send_with(cmd, None, None).await.0
    }
}

fn unexpected<T>() -> Result<T> {
    Err(ClientError::Other("unexpected answer".into()))
}

macro_rules! expect {
    ($e:expr, $p:pat => $v:expr) => {
        match $e? {
            $p => Ok($v),
            _ => unexpected(),
        }
    };
}

#[async_trait(?Send)]
impl DriveClient for WorkerClient {
    async fn current(&self) -> Option<Account> {
        match self.send(Cmd::Current).await {
            Ok(Reply::Account(a)) => a,
            _ => None,
        }
    }
    async fn create_account(&self, username: &str, password: &str, invite: Option<&str>) -> Result<(Account, String, u8)> {
        expect!(self.send(Cmd::Signup { username: username.into(), password: password.into(), invite: invite.map(Into::into) }).await,
            Reply::AccountAndCode(a, c, g) => (a, c, g))
    }
    async fn confirm_code(&self, group: u8, typed: &str) -> bool {
        matches!(self.send(Cmd::ConfirmCode { group, typed: typed.into() }).await, Ok(Reply::Confirmed(true)))
    }
    async fn sign_in(&self, username: &str, password: &str) -> Result<SignedIn> {
        expect!(self.send(Cmd::Login { username: username.into(), password: password.into() }).await, Reply::SignedIn(s) => s)
    }
    async fn request_device(&self) -> Result<(String, u64)> {
        expect!(self.send(Cmd::RequestDevice).await, Reply::ApprovalCode { code, expires } => (code, expires))
    }
    async fn poll_device(&self) -> Result<Option<Account>> {
        expect!(self.send(Cmd::PollDevice).await, Reply::Account(a) => a)
    }
    async fn cancel_pending(&self) {
        let _ = self.send(Cmd::CancelPending).await;
    }
    async fn recover(&self, username: &str, code: &str, new_password: &str, keep_devices: bool) -> Result<(Account, String, u8)> {
        expect!(self.send(Cmd::Recover { username: username.into(), code: code.into(), new_password: new_password.into(), keep_devices }).await,
            Reply::AccountAndCode(a, c, g) => (a, c, g))
    }
    async fn sign_out(&self, forget: bool) {
        let _ = self.send(Cmd::Logout { forget }).await;
    }
    async fn devices(&self) -> Result<Vec<Device>> {
        expect!(self.send(Cmd::Devices).await, Reply::Devices(v) => v)
    }
    async fn remove_device(&self, id: &str, password: &str) -> Result<()> {
        expect!(self.send(Cmd::RemoveDevice { id: id.into(), password: password.into() }).await, Reply::Done => ())
    }
    async fn rotate_keys(&self, password: &str) -> Result<()> {
        expect!(self.send(Cmd::RotateKeys { password: password.into() }).await, Reply::Done => ())
    }
    async fn key_changes(&self) -> Result<Vec<KeyChange>> {
        expect!(self.send(Cmd::KeyChanges).await, Reply::KeyChanges(v) => v)
    }
    async fn held(&self) -> Result<Vec<Held>> {
        expect!(self.send(Cmd::Held).await, Reply::Held(v) => v)
    }
    async fn let_back_in(&self, space: &str, old: &str) -> Result<()> {
        expect!(self.send(Cmd::LetBackIn { space: space.into(), old: old.into() }).await, Reply::Done => ())
    }
    async fn notices(&self) -> Result<Notices> {
        expect!(self.send(Cmd::Notices).await, Reply::Notices(n) => n)
    }
    async fn clear_key_changes(&self) {
        let _ = self.send(Cmd::ClearKeyChanges).await;
    }
    async fn clear_lost_spaces(&self) {
        let _ = self.send(Cmd::ClearLostSpaces).await;
    }
    async fn device_requests(&self) -> Result<Vec<DeviceRequest>> {
        expect!(self.send(Cmd::DeviceRequests).await, Reply::DeviceRequests(v) => v)
    }
    async fn approve_device(&self, id: &str, code: &str) -> Result<()> {
        expect!(self.send(Cmd::ApproveDevice { id: id.into(), code: code.into() }).await, Reply::Done => ())
    }
    async fn sessions(&self) -> Result<Vec<Session>> {
        expect!(self.send(Cmd::Sessions).await, Reply::Sessions(v) => v)
    }
    async fn end_session(&self, id: &str) -> Result<()> {
        expect!(self.send(Cmd::EndSession { id: id.into() }).await, Reply::Done => ())
    }
    async fn signin_history(&self, before: Option<u64>) -> Result<SigninPage> {
        expect!(self.send(Cmd::SigninHistory { before }).await, Reply::SigninHistory(v) => v)
    }
    async fn new_recovery_code(&self, password: &str, current_code: &str) -> Result<(String, u8)> {
        expect!(self.send(Cmd::NewRecoveryCode { password: password.into(), current_code: current_code.into() }).await, Reply::CodeToConfirm(c, g) => (c, g))
    }
    async fn change_password(&self, old: &str, new: &str) -> Result<()> {
        expect!(self.send(Cmd::ChangePassword { old: old.into(), new: new.into() }).await, Reply::Done => ())
    }
    async fn password_strength(&self, password: &str, username: &str) -> (u8, bool) {
        match self.send(Cmd::CheckPassword { password: password.into(), username: username.into() }).await {
            Ok(Reply::Strength { score, ok }) => (score, ok),
            _ => (0, false),
        }
    }
    async fn find_person(&self, username: &str) -> Result<Person> {
        expect!(self.send(Cmd::FindPerson { username: username.into() }).await, Reply::Person(p) => p)
    }
    async fn spaces(&self) -> Result<Vec<Space>> {
        expect!(self.send(Cmd::Spaces).await, Reply::Spaces(v) => v)
    }
    async fn create_space(&self, name: &str) -> Result<Space> {
        expect!(self.send(Cmd::CreateSpace { name: name.into() }).await, Reply::Space(s) => s)
    }
    async fn shared_with_me(&self) -> Result<Vec<Item>> {
        expect!(self.send(Cmd::SharedWithMe).await, Reply::Items(v) => v)
    }
    async fn share_item(&self, item: &Item, username: &str, role: Role) -> Result<Space> {
        expect!(self.send(Cmd::ShareItem { space: item.space.clone(), node: item.id.clone(), username: username.into(), role }).await, Reply::Space(s) => s)
    }
    async fn list(&self, space: &str, folder: Option<&str>) -> Result<Vec<Item>> {
        expect!(self.send(Cmd::List { space: space.into(), folder: folder.map(Into::into) }).await, Reply::Items(v) => v)
    }
    async fn path(&self, space: &str, folder: Option<&str>) -> Result<Vec<Crumb>> {
        expect!(self.send(Cmd::Path { space: space.into(), folder: folder.map(Into::into) }).await, Reply::Path(v) => v)
    }
    async fn create_folder(&self, space: &str, parent: Option<&str>, name: &str) -> Result<Item> {
        expect!(self.send(Cmd::NewFolder { space: space.into(), parent: parent.map(Into::into), name: name.into() }).await, Reply::Item(i) => i)
    }
    async fn upload(&self, _: &str, _: Option<&str>, _: &str, _: &str, _: Vec<u8>, _: Rc<dyn Fn(f64)>) -> Result<Item> {
        // The page hands the worker the File itself (see upload_file).
        unexpected()
    }
    async fn upload_file(&self, space: &str, parent: Option<&str>, file: web_sys::File, progress: Rc<dyn Fn(f64)>, ticket: u32) -> Result<Item> {
        let cmd = Cmd::Upload {
            space: space.into(),
            parent: parent.map(Into::into),
            name: file.name(),
            mime: crate::pages::guess_mime(&file.name(), &file.type_()),
            modified: (file.last_modified() / 1000.0) as u64,
            ticket,
        };
        let (r, _) = self.send_with(cmd, Some(&file), Some(progress)).await;
        expect!(r, Reply::Item(i) => i)
    }
    async fn download(&self, item: &Item) -> Result<Vec<u8>> {
        let blob = self.download_blob(item, Rc::new(|_| {}), 0).await?;
        let buf = wasm_bindgen_futures::JsFuture::from(blob.array_buffer()).await.map_err(|_| ClientError::Other("no data".into()))?;
        Ok(Uint8Array::new(&buf).to_vec())
    }
    async fn download_blob(&self, item: &Item, progress: Rc<dyn Fn(f64)>, ticket: u32) -> Result<web_sys::Blob> {
        let cmd = Cmd::Download { space: item.space.clone(), node: item.id.clone(), ticket };
        let (r, extra) = self.send_with(cmd, None, Some(progress)).await;
        r?;
        extra.and_then(|b| b.dyn_into::<web_sys::Blob>().ok()).ok_or(ClientError::Other("no data".into()))
    }
    async fn download_stream(&self, item: &Item, port: web_sys::MessagePort, progress: Rc<dyn Fn(f64)>, ticket: u32) -> Result<()> {
        let cmd = Cmd::Download { space: item.space.clone(), node: item.id.clone(), ticket };
        let (r, _) = self.send_full(cmd, None, Some(port), Some(progress)).await;
        expect!(r, Reply::Done => ())
    }
    async fn zip_plan(&self, space: &str, nodes: &[String]) -> Result<(u64, u64)> {
        expect!(self.send(Cmd::ZipPlan { space: space.into(), nodes: nodes.to_vec() }).await, Reply::ZipPlan { files, size } => (files, size))
    }
    async fn download_zip(
        &self,
        space: &str,
        nodes: &[String],
        port: Option<web_sys::MessagePort>,
        progress: Rc<dyn Fn(f64)>,
        ticket: u32,
    ) -> Result<Option<web_sys::Blob>> {
        let streamed = port.is_some();
        let cmd = Cmd::DownloadZip { space: space.into(), nodes: nodes.to_vec(), ticket };
        let (r, extra) = self.send_full(cmd, None, port, Some(progress)).await;
        match r? {
            Reply::Done if streamed => Ok(None),
            Reply::Bytes => extra.and_then(|b| b.dyn_into::<web_sys::Blob>().ok()).map(Some).ok_or(ClientError::Other("no data".into())),
            _ => unexpected(),
        }
    }
    fn cancel(&self, ticket: u32) {
        if ticket == 0 {
            return;
        }
        // Fire and forget: the transfer itself answers Cancelled. Not held
        // behind other messages, so it reaches the worker straight away.
        let id = self.next.get();
        self.next.set(id.wrapping_add(1));
        let msg = Object::new();
        let bytes = Uint8Array::from(encode(&Request { id, cmd: Cmd::Cancel { ticket } }).as_slice());
        let _ = Reflect::set(&msg, &"m".into(), &bytes);
        let transfer = Array::of1(&bytes.buffer());
        if self.ready.get() {
            let _ = self.worker.post_message_with_transfer(&msg, &transfer);
        } else {
            self.held.borrow_mut().push((msg, transfer));
        }
    }
    async fn rename(&self, item: &Item, name: &str) -> Result<()> {
        expect!(self.send(Cmd::Rename { space: item.space.clone(), node: item.id.clone(), name: name.into() }).await, Reply::Done => ())
    }
    async fn move_to(&self, item: &Item, folder: Option<&str>) -> Result<()> {
        expect!(self.send(Cmd::Move { space: item.space.clone(), node: item.id.clone(), folder: folder.map(Into::into) }).await, Reply::Done => ())
    }
    async fn delete(&self, item: &Item) -> Result<()> {
        expect!(self.send(Cmd::Trash { space: item.space.clone(), node: item.id.clone() }).await, Reply::Done => ())
    }
    async fn trashed(&self, space: &str) -> Result<Vec<Item>> {
        expect!(self.send(Cmd::Trashed { space: space.into() }).await, Reply::Items(v) => v)
    }
    async fn restore(&self, item: &Item) -> Result<()> {
        expect!(self.send(Cmd::Restore { space: item.space.clone(), node: item.id.clone() }).await, Reply::Done => ())
    }
    async fn purge(&self, item: &Item) -> Result<()> {
        expect!(self.send(Cmd::Purge { space: item.space.clone(), node: item.id.clone() }).await, Reply::Done => ())
    }
    async fn ensure_folder(&self, space: &str, parent: Option<&str>, name: &str) -> Result<Item> {
        expect!(self.send(Cmd::EnsureFolder { space: space.into(), parent: parent.map(Into::into), name: name.into() }).await, Reply::Item(i) => i)
    }
    async fn integrity(&self, space: &str) -> Result<Integrity> {
        expect!(self.send(Cmd::Integrity { space: space.into() }).await, Reply::Integrity(i) => i)
    }
    async fn members(&self, space: &str) -> Result<Vec<Member>> {
        expect!(self.send(Cmd::Members { space: space.into() }).await, Reply::Members(v) => v)
    }
    async fn add_member(&self, space: &str, username: &str, role: Role) -> Result<()> {
        expect!(self.send(Cmd::AddMember { space: space.into(), username: username.into(), role }).await, Reply::Done => ())
    }
    async fn change_role(&self, space: &str, username: &str, role: Role) -> Result<()> {
        expect!(self.send(Cmd::ChangeRole { space: space.into(), username: username.into(), role }).await, Reply::Done => ())
    }
    async fn remove_member(&self, space: &str, username: &str) -> Result<()> {
        expect!(self.send(Cmd::RemoveMember { space: space.into(), username: username.into() }).await, Reply::Done => ())
    }
}

/// The download service worker's script (assets/dl/sw.js); its scope is /dl/.
pub const SW_URL: &str = "/dl/sw.js";

thread_local! {
    /// The one "sealstone" policy (the CSP allows it to be made once).
    static POLICY: std::cell::RefCell<Option<JsValue>> = const { std::cell::RefCell::new(None) };
}

/// Turns one of exactly two same-origin URLs, the worker loader and the
/// download service worker, into a script URL under Trusted Types
/// (SEAL-33); anything else throws. Browsers without Trusted Types get the
/// plain URL.
pub(crate) fn script_url(url: &str, worker_loader: &str) -> std::result::Result<JsValue, JsValue> {
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("no window"))?;
    let origin = window.location().origin()?;
    let abs = |u: &str| -> std::result::Result<String, JsValue> {
        let x = web_sys::Url::new_with_base(u, &origin)?;
        if x.origin() != origin {
            return Err(JsValue::from_str("script must be on this origin"));
        }
        Ok(x.href())
    };
    let wanted = abs(url)?;
    let allowed = [abs(worker_loader)?, abs(SW_URL)?];
    if !allowed.contains(&wanted) {
        return Err(JsValue::from_str("script URL not allowed"));
    }
    let tt = Reflect::get(&window, &"trustedTypes".into())?;
    if tt.is_undefined() || tt.is_null() {
        return Ok(wanted.into());
    }
    let policy = match POLICY.with(|p| p.borrow().clone()) {
        Some(p) => p,
        None => {
            let check = Closure::<dyn Fn(String) -> std::result::Result<String, JsValue>>::new({
                let origin = origin.clone();
                move |u: String| {
                    let abs = web_sys::Url::new_with_base(&u, &origin).map(|x| x.href()).unwrap_or_default();
                    if allowed.contains(&abs) { Ok(abs) } else { Err(js_sys::TypeError::new("script URL not allowed").into()) }
                }
            });
            let rules = Object::new();
            Reflect::set(&rules, &"createScriptURL".into(), check.as_ref())?;
            check.forget(); // the policy keeps it for the page's lifetime
            let create: js_sys::Function = Reflect::get(&tt, &"createPolicy".into())?.dyn_into()?;
            let p = create.call2(&tt, &"sealstone".into(), &rules)?;
            POLICY.with(|x| *x.borrow_mut() = Some(p.clone()));
            p
        }
    };
    let make: js_sys::Function = Reflect::get(&policy, &"createScriptURL".into())?.dyn_into()?;
    make.call1(&policy, &wanted.into())
}

thread_local! {
    static LOADER: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// The worker loader's URL, once the worker has started.
pub(crate) fn loader_url() -> String {
    LOADER.with(|l| l.borrow().clone())
}

/// Starts the worker under Trusted Types (SEAL-33).
fn new_worker(url: &str) -> std::result::Result<web_sys::Worker, JsValue> {
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("no window"))?;
    LOADER.with(|l| *l.borrow_mut() = url.to_string());
    let script_url = script_url(url, url)?;
    let ctor: js_sys::Function = Reflect::get(&window, &"Worker".into())?.dyn_into()?;
    Reflect::construct(&ctor, &Array::of1(&script_url))?.dyn_into()
}
