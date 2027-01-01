use sealstone_web::{app, client};
use std::rc::Rc;

fn main() {
    console_error_panic_hook::set_once();
    if sealstone_web::is_extension() {
        // The toolbar button opens /index.html; the screens live at /.
        if let Some(w) = web_sys::window()
            && w.location().pathname().as_deref() == Ok("/index.html")
            && let Ok(h) = w.history()
        {
            let _ = h.replace_state_with_url(&wasm_bindgen::JsValue::NULL, "", Some("/"));
        }
    }
    if sealstone_web::trusted::install().is_err() {
        web_sys::console::error_1(&"Trusted Types policy could not be installed".into());
    }
    let client: client::Client = match option_env!("SEALSTONE_FAKE") {
        // Development only: an in-memory stand-in with no cryptography.
        // Never in a release build (REV-22).
        Some("1") if cfg!(debug_assertions) => Rc::new(client::fake::FakeClient::new()),
        _ => Rc::new(client::worker::WorkerClient::new(&worker_url()).expect("worker")),
    };
    leptos::mount::mount_to_body(move || leptos::view! { <app::App client=client.clone()/> });
}

/// The worker script's hashed name, written into the page by the build.
fn worker_url() -> String {
    let doc = leptos::prelude::document();
    doc.query_selector("link[rel=sealstone-worker]")
        .ok()
        .flatten()
        .and_then(|l| l.get_attribute("href"))
        .unwrap_or_else(|| "/sealstone-worker_loader.js".into())
}
