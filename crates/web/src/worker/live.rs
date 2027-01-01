//! Live updates: the server's `/api/v1/events` WebSocket.
//!
//! Notices carry no content, only "space X now has N entries". A notice is
//! never trusted: it only makes the page reload the list, and every reload
//! fetches and checks the space's log as usual. So a lying or replayed
//! notice can cost a fetch, nothing more.

use super::{STATE, post};
use crate::protocol::Event;
use sealstone_core::api;
use std::cell::{Cell, RefCell};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;

thread_local! {
    static SOCKET: RefCell<Option<web_sys::WebSocket>> = const { RefCell::new(None) };
    /// Bumped on every start and stop, so a stale reconnect does nothing.
    static GENERATION: Cell<u32> = const { Cell::new(0) };
    static FAILURES: Cell<u32> = const { Cell::new(0) };
}

fn url() -> Option<String> {
    if let Some(o) = crate::API_ORIGIN {
        let (scheme, host) = match o.split_once("://")? {
            ("https", h) => ("wss", h),
            ("http", h) => ("ws", h),
            _ => return None,
        };
        return Some(format!("{scheme}://{host}/api/v1/events"));
    }
    let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    let loc = scope.location();
    let scheme = if loc.protocol() == "https:" { "wss" } else { "ws" };
    Some(format!("{scheme}://{}/api/v1/events", loc.host()))
}

/// The extension's stream carries no cookie (browsers send no SameSite
/// cookie on an extension page's WebSocket), so it asks the server for a
/// 30-second ticket first and offers it as a subprotocol, beside the one
/// the server answers with.
async fn protocols() -> Option<js_sys::Array> {
    use sealstone_core::client::Transport;
    let t = super::transport::Fetch::new().post("/events/ticket", Vec::new()).await.ok()?;
    if t.len() != 72 {
        return None;
    }
    Some(js_sys::Array::of2(&"sealstone.v1".into(), &format!("sealstone-ticket.{}", hex::encode(t)).into()))
}

/// Opens the stream (closing any old one). Called once a session is open.
pub fn start() {
    stop();
    let generation = GENERATION.with(|g| g.get());
    connect(generation);
}

/// Closes the stream for good (sign-out, alarm).
pub fn stop() {
    GENERATION.with(|g| g.set(g.get().wrapping_add(1)));
    FAILURES.with(|f| f.set(0));
    if let Some(ws) = SOCKET.with(|s| s.borrow_mut().take()) {
        ws.set_onmessage(None);
        ws.set_onclose(None);
        let _ = ws.close();
    }
}

fn connect(generation: u32) {
    if GENERATION.with(|g| g.get()) != generation {
        return;
    }
    if !crate::is_extension() {
        return open(generation, None);
    }
    wasm_bindgen_futures::spawn_local(async move {
        match protocols().await {
            Some(p) if GENERATION.with(|g| g.get()) == generation => open(generation, Some(p)),
            Some(_) => {}
            None => retry(generation),
        }
    });
}

fn open(generation: u32, protocols: Option<js_sys::Array>) {
    let Some(u) = url() else { return };
    let ws = match &protocols {
        Some(p) => web_sys::WebSocket::new_with_str_sequence(&u, p),
        None => web_sys::WebSocket::new(&u),
    };
    let Ok(ws) = ws else { return retry(generation) };
    ws.set_binary_type(web_sys::BinaryType::Arraybuffer);
    let onmessage = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |e: web_sys::MessageEvent| {
        FAILURES.with(|f| f.set(0));
        let Ok(buf) = e.data().dyn_into::<js_sys::ArrayBuffer>() else { return };
        let bytes = js_sys::Uint8Array::new(&buf).to_vec();
        if bytes.len() > 1024 {
            return;
        }
        let Ok(ev) = sealstone_core::fixed::decode::<api::Event>(&bytes) else { return };
        match ev {
            api::Event::SpaceChanged { space, next_seq } => {
                // Skip notices for entries this device already has (often its own).
                let have = STATE.with(|st| {
                    let mut st = st.borrow_mut();
                    match st.session.as_ref() {
                        Some(s) => Some(s.space(&space).is_some_and(|v| v.next_seq >= next_seq)),
                        None => {
                            // A command holds the session: the next one decides.
                            if st.announced_spaces.len() < 256 {
                                st.announced_spaces.push((space, next_seq));
                            } else {
                                st.stale_log = true;
                            }
                            None
                        }
                    }
                });
                match have {
                    Some(true) => return,
                    Some(false) => mark_stale(),
                    None => {}
                }
                post(&Event::Changed { space: Some(hex::encode(space)) }, None);
            }
            api::Event::SpacesChanged => {
                mark_stale();
                post(&Event::Changed { space: None }, None)
            }
            // Costs nothing now: the next command fetches the new checkpoint
            // if it is larger than the one the session holds by then (often
            // the one its own write just waited for). Notices are hints
            // only: skipping one never skips a check.
            api::Event::Checkpoint { size } => STATE.with(|st| {
                let mut st = st.borrow_mut();
                if size > st.log_size {
                    st.announced = st.announced.max(size);
                }
            }),
        }
    });
    let onclose = Closure::<dyn FnMut(web_sys::CloseEvent)>::new(move |_| {
        SOCKET.with(|s| s.borrow_mut().take());
        retry(generation);
    });
    ws.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));
    ws.set_onclose(Some(onclose.as_ref().unchecked_ref()));
    // The socket keeps these until it's dropped; they're small and few.
    onmessage.forget();
    onclose.forget();
    SOCKET.with(|s| *s.borrow_mut() = Some(ws));
}

/// Reconnects with backoff: 2 s, 4 s, ... up to 60 s, plus jitter.
fn retry(generation: u32) {
    if GENERATION.with(|g| g.get()) != generation {
        return;
    }
    let n = FAILURES.with(|f| {
        let n = f.get().saturating_add(1);
        f.set(n);
        n
    });
    let base = (2u32.saturating_pow(n.min(6))).min(60) * 1000;
    let jitter = (js_sys::Math::random() * 1000.0) as u32;
    wasm_bindgen_futures::spawn_local(async move {
        gloo_timers::future::TimeoutFuture::new(base + jitter).await;
        // Something may have changed while the stream was down.
        if GENERATION.with(|g| g.get()) == generation {
            post(&Event::Changed { space: None }, None);
        }
        connect(generation);
    });
}

fn mark_stale() {
    STATE.with(|st| st.borrow_mut().stale_log = true);
}
