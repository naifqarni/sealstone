//! Saving large downloads as they arrive, the way Proton Drive's web client
//! does: the key-holding worker sends each chunk, once it has passed its
//! checks, to a service worker (assets/dl/sw.js, scope /dl/ only), which
//! hands the bytes to the browser as an ordinary download. The browser's
//! own download bar shows progress at once, and memory use stays at a few
//! chunks however large the file is.
//!
//! The page only connects the two ends: it announces a download to the
//! service worker under a random id with a message port, gives the other
//! end of that port to the worker, and opens /dl/<id>. Where any of this is
//! missing (no service worker yet, Safari, private windows that disallow
//! them) the download falls back to a Blob made after the whole-file check.

use js_sys::{Array, Function, Object, Reflect};
use std::cell::{Cell, RefCell};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;

/// Files at least this big are streamed; smaller ones are saved from a Blob
/// (no service worker round trip, and nothing reaches disk before the
/// whole-file check).
pub const STREAM_MIN: u64 = 16 * 1024 * 1024;

thread_local! {
    static REG: RefCell<Option<JsValue>> = const { RefCell::new(None) };
    static SKIP_UNLOAD: Cell<bool> = const { Cell::new(false) };
}

fn get(o: &JsValue, k: &str) -> JsValue {
    Reflect::get(o, &k.into()).unwrap_or(JsValue::UNDEFINED)
}

fn present(v: &JsValue) -> bool {
    !v.is_undefined() && !v.is_null()
}

fn container() -> Option<JsValue> {
    let w = web_sys::window()?;
    let c = get(&w.navigator(), "serviceWorker");
    present(&c).then_some(c)
}

/// Browsers where a streamed service-worker download is known to work:
/// Chromium-based ones and Firefox. Safari falls back to the Blob.
pub fn supported() -> bool {
    let Some(w) = web_sys::window() else { return false };
    if !w.is_secure_context() || container().is_none() {
        return false;
    }
    let nav = w.navigator();
    present(&get(&nav, "userAgentData")) || nav.user_agent().is_ok_and(|ua| ua.contains("Firefox/"))
}

async fn call(o: &JsValue, method: &str, args: &Array) -> Option<JsValue> {
    let f: Function = get(o, method).dyn_into().ok()?;
    let p = f.apply(o, args).ok()?;
    wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&p)).await.ok()
}

/// Registers the download service worker (once per page load; the browser
/// keeps it, and checks for a new version each time without its cache).
pub fn register() {
    // The extension's own background service worker does this job
    // (extension/bg.js loads dl/sw.js), and extension pages can't register
    // another one.
    if !supported() || crate::is_extension() {
        return;
    }
    leptos::task::spawn_local(async {
        let Some(c) = container() else { return };
        let Ok(url) = super::worker::script_url(super::worker::SW_URL, &super::worker::loader_url()) else { return };
        let opts = Object::new();
        let _ = Reflect::set(&opts, &"scope".into(), &"/dl/".into());
        let _ = Reflect::set(&opts, &"updateViaCache".into(), &"none".into());
        if let Some(reg) = call(&c, "register", &Array::of2(&url, &opts)).await {
            REG.with(|r| *r.borrow_mut() = Some(reg));
        }
    });
}

/// The running service worker, waiting a little for a fresh install.
async fn active() -> Option<JsValue> {
    for _ in 0..30 {
        let reg = match REG.with(|r| r.borrow().clone()) {
            Some(r) => Some(r),
            None => match container() {
                Some(c) => call(&c, "getRegistration", &Array::of1(&"/dl/".into())).await.filter(present),
                None => None,
            },
        };
        if let Some(sw) = reg.as_ref().map(|r| get(r, "active")).filter(present) {
            return Some(sw);
        }
        gloo_timers::future::TimeoutFuture::new(100).await;
    }
    None
}

fn random_id() -> Option<String> {
    let mut b = [0u8; 16];
    web_sys::window()?.crypto().ok()?.get_random_values_with_u8_array(&mut b).ok()?;
    Some(hex::encode(b))
}

/// Announces a download to the service worker. Returns its id and the port
/// the worker sends the checked chunks to, or None to fall back.
pub async fn open(name: &str, size: u64) -> Option<(String, web_sys::MessagePort)> {
    use futures_util::future::{Either, select};
    let sw = active().await?;
    let id = random_id()?;
    let data = web_sys::MessageChannel::new().ok()?;
    let ack = web_sys::MessageChannel::new().ok()?;
    let msg = Object::new();
    Reflect::set(&msg, &"t".into(), &"dl".into()).ok()?;
    Reflect::set(&msg, &"id".into(), &id.clone().into()).ok()?;
    Reflect::set(&msg, &"name".into(), &name.into()).ok()?;
    Reflect::set(&msg, &"size".into(), &(size as f64).into()).ok()?;
    let (tx, rx) = futures_channel::oneshot::channel::<()>();
    let tx = RefCell::new(Some(tx));
    let on_ack = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |e: web_sys::MessageEvent| {
        if get(&e.data(), "t").as_string().as_deref() == Some("ok")
            && let Some(tx) = tx.borrow_mut().take()
        {
            let _ = tx.send(());
        }
    });
    ack.port2().set_onmessage(Some(on_ack.as_ref().unchecked_ref()));
    let post: Function = get(&sw, "postMessage").dyn_into().ok()?;
    post.call2(&sw, &msg, &Array::of2(&data.port1(), &ack.port1())).ok()?;
    let ok = matches!(select(rx, gloo_timers::future::TimeoutFuture::new(3000)).await, Either::Left((Ok(()), _)));
    ack.port2().set_onmessage(None);
    ack.port2().close();
    drop(on_ack);
    ok.then(|| (id, data.port2()))
}

/// Opens /dl/<id>: the service worker answers it as a download, so the
/// page stays where it is. The transfers panel's "leave this page?" check
/// is skipped for this one navigation.
pub fn start(id: &str) {
    let Some(w) = web_sys::window() else { return };
    SKIP_UNLOAD.with(|s| s.set(true));
    let _ = w.location().assign(&format!("/dl/{id}"));
    leptos::task::spawn_local(async {
        gloo_timers::future::TimeoutFuture::new(1000).await;
        SKIP_UNLOAD.with(|s| s.set(false));
    });
}

pub fn skip_unload() -> bool {
    SKIP_UNLOAD.with(|s| s.get())
}
