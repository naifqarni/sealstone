//! A new browser asking for the account's keys, the approving side, and
//! the alarm shown when the server contradicts what this browser saw.

use super::auth::LangSwitch;
use crate::app::use_app;
use crate::client::DeviceRequest;
use crate::i18n::{K, err_text, tr, use_i18n, when};
use crate::ui::icons::{I, Icon};
use crate::ui::{ConfirmDialog, CopyButton, Field, Spinner, Toasts};
use leptos::prelude::*;
use leptos_router::components::{A, Redirect};
use leptos_router::hooks::use_navigate;

/// A QR code drawn as one SVG path (no inline styles, no innerHTML).
#[component]
pub fn Qr(text: String) -> impl IntoView {
    let Ok(code) = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M) else {
        return ().into_any();
    };
    let w = code.width();
    let colors = code.to_colors();
    let mut d = String::new();
    for (n, c) in colors.iter().enumerate() {
        if *c == qrcode::Color::Dark {
            let (x, y) = (n % w + 4, n / w + 4);
            d.push_str(&format!("M{x} {y}h1v1h-1z"));
        }
    }
    let size = w + 8;
    view! {
        <svg class="qr" viewBox=format!("0 0 {size} {size}") role="img" aria-label="QR" shape-rendering="crispEdges">
            <rect width=size.to_string() height=size.to_string() class="qr-bg"/>
            <path d=d class="qr-fg"/>
        </svg>
    }
    .into_any()
}

#[component]
pub fn NewDevice() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let Some(username) = app.waiting.get_untracked() else {
        return view! { <Redirect path="/signin"/> }.into_any();
    };
    let code = RwSignal::new(None::<(String, u64)>);
    let error = RwSignal::new(None::<String>);
    let alive = RwSignal::new(true);
    on_cleanup(move || {
        let _ = alive.try_set(false);
    });
    let navigate = use_navigate();
    let ask = {
        let app = app.clone();
        move || {
            let app = app.clone();
            leptos::task::spawn_local(async move {
                error.try_set(None);
                match app.client().request_device().await {
                    Ok(c) => {
                        code.try_set(Some(c));
                    }
                    Err(e) => {
                        error.try_set(Some(err_text(i, &e)));
                    }
                }
            });
        }
    };
    ask();
    // Ask every two seconds whether another device has said yes.
    {
        let app = app.clone();
        let navigate = navigate.clone();
        leptos::task::spawn_local(async move {
            loop {
                gloo_timers::future::TimeoutFuture::new(2000).await;
                if alive.try_get_untracked() != Some(true) {
                    return;
                }
                if code.try_get_untracked().flatten().is_none() {
                    continue;
                }
                match app.client().poll_device().await {
                    Ok(Some(a)) => {
                        app.waiting.set(None);
                        app.account.set(Some(a));
                        navigate("/", Default::default());
                        return;
                    }
                    Ok(None) => {}
                    Err(crate::client::ClientError::TrustConflict | crate::client::ClientError::Impersonation) => return,
                    Err(crate::client::ClientError::Offline) => {}
                    Err(e) => {
                        code.try_set(None);
                        error.try_set(Some(err_text(i, &e)));
                    }
                }
            }
        });
    }
    let cancel = {
        let app = app.clone();
        let navigate = navigate.clone();
        move |_| {
            let app = app.clone();
            let navigate = navigate.clone();
            leptos::task::spawn_local(async move {
                app.client().cancel_pending().await;
                app.waiting.set(None);
                navigate("/signin", Default::default());
            });
        }
    };
    // The website's address, also in the extension: the other device may not have it.
    // The app's own address: in the extension, the link opens the approval
    // screen in the extension on the other device too, so the approving side
    // also runs code the server can't change. The code alone works anywhere.
    let origin = StoredValue::new(web_sys::window().and_then(|w| w.location().origin().ok()).unwrap_or_default());
    let recover_href = format!("/recover?u={username}");
    let ask2 = StoredValue::new(ask.clone());
    view! {
        <div class="center-page">
            <div class="auth-top wide"><div class="brand"><I icon=Icon::Seal class="brand-mark"/><span translate="no">"Sealstone"</span></div><LangSwitch/></div>
            <main class="device-card">
                <h1>{tr(K::ApproveThisTitle)}</h1>
                <p class="muted">{tr(K::ApproveThisBody)}</p>
                {move || match code.get() {
                    Some((c, expires)) => {
                        let link = format!("{}/approve#{}", origin.get_value(), c);
                        view! {
                            <div class="device-code">
                                <Qr text=link/>
                                <div class="device-code-text">
                                    <ol class="steps">
                                        <li>{tr(K::ApproveStep1)}</li>
                                        <li>{tr(K::ApproveStep2)}</li>
                                        <li>{tr(K::ApproveStep3)}</li>
                                    </ol>
                                    <div class="bigcode" dir="ltr" translate="no">{c.split('-').map(|g| view! { <span>{g.to_string()}</span> }).collect_view()}</div>
                                    <CopyButton text=Signal::stored(c.clone()) label=K::CopyCode small=true ghost=true secret=true/>
                                    <p class="muted small waiting"><Spinner/>{move || i.f(K::WaitingUntil, &[&when(i.lang.get(), expires)])}</p>
                                </div>
                            </div>
                        }.into_any()
                    }
                    None => view! {
                        <div class="center pad">
                            {move || match error.get() {
                                Some(e) => view! {
                                    <p class="error-text">{e}</p>
                                    <button class="secondary" on:click=move |_| ask2.with_value(|a| a())>{tr(K::AskAgain)}</button>
                                }.into_any(),
                                None => view! { <Spinner/> }.into_any(),
                            }}
                        </div>
                    }.into_any(),
                }}
                <div class="auth-links">
                    <A href=recover_href>{tr(K::NoOtherDevice)}</A>
                    <button class="link" on:click=cancel>{tr(K::Cancel)}</button>
                </div>
            </main>
        </div>
    }
    .into_any()
}

/// On a signed-in device: approve a browser that is asking for the keys.
#[component]
pub fn Approve() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    // A scanned QR code opens /approve#CODE; the fragment never reaches the server.
    let from_link = web_sys::window().and_then(|w| w.location().hash().ok()).map(|h| h.trim_start_matches('#').to_string()).unwrap_or_default();
    if !from_link.is_empty() {
        if let Some(w) = web_sys::window() {
            let _ = w.history().and_then(|h| h.replace_state_with_url(&wasm_bindgen::JsValue::NULL, "", Some("/approve")));
        }
    }
    // A code from a link is filled in, but the request is never picked for
    // the person then: a link can come from someone else.
    let came_from_link = !from_link.is_empty();
    let typed = RwSignal::new(from_link);
    let confirming = RwSignal::new(false);
    let picked = RwSignal::new(None::<String>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let done = RwSignal::new(None::<String>);
    let tick = RwSignal::new(0u32);
    let alive = RwSignal::new(true);
    on_cleanup(move || {
        let _ = alive.try_set(false);
    });
    let list = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            tick.track();
            async move { app.client().device_requests().await }
        })
    };
    leptos::task::spawn_local(async move {
        loop {
            gloo_timers::future::TimeoutFuture::new(3000).await;
            if alive.try_get_untracked() != Some(true) {
                return;
            }
            tick.try_update(|n| *n += 1);
        }
    });
    // With one request waiting, pick it for the person.
    Effect::new(move |_| {
        if let Some(Ok(v)) = list.get() {
            if !came_from_link && picked.get_untracked().is_none() && v.len() == 1 {
                picked.set(Some(v[0].id.clone()));
            }
        }
    });
    let picked_request = move || {
        let id = picked.get()?;
        list.get().and_then(|r| r.ok()).and_then(|v| v.into_iter().find(|r| r.id == id))
    };
    // Enter on the code field only opens the confirmation.
    let ask_confirm = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if picked.get_untracked().is_some() && !typed.get_untracked().trim().is_empty() {
            error.set(None);
            confirming.set(true);
        }
    };
    let approve = {
        let app = StoredValue::new(app.clone());
        Callback::new(move |_| {
            let Some(id) = picked.get_untracked() else { return };
            if busy.get_untracked() {
                return;
            }
            let name = list.get_untracked().and_then(|r| r.ok()).and_then(|v| v.into_iter().find(|r| r.id == id)).map(|r| r.name);
            busy.set(true);
            error.set(None);
            let app = app.get_value();
            leptos::task::spawn_local(async move {
                match app.client().approve_device(&id, &typed.get_untracked()).await {
                    Ok(()) => {
                        done.try_set(Some(name.unwrap_or_default()));
                        toasts.push(i.t(K::Approved).into(), false);
                    }
                    Err(e) => {
                        error.try_set(Some(err_text(i, &e)));
                    }
                }
                confirming.try_set(false);
                busy.try_set(false);
            });
        })
    };
    view! {
        <super::shell::Shell>
            <section class="settings">
                <header class="toolbar"><h1 class="crumb-current">{tr(K::ApproveTitle)}</h1></header>
                <div class="settings-body">
                    {move || match done.get() {
                        Some(name) => view! {
                            <section class="card">
                                <div class="recovery-icon ok"><I icon=Icon::Check/></div>
                                <h2>{i.f(K::ApprovedName, &[&name])}</h2>
                                <p class="muted">{tr(K::ApprovedBody)}</p>
                                <A href="/settings" attr:class="button secondary">{tr(K::Done)}</A>
                            </section>
                        }.into_any(),
                        None => view! {
                            <section class="card">
                                <p class="caution"><I icon=Icon::Alert/>{tr(K::ApproveWarning)}</p>
                                <Suspense fallback=|| view! { <Spinner/> }>
                                    {move || list.get().map(|r| match r {
                                        Err(e) => view! { <p class="error-text">{err_text(i, &e)}</p> }.into_any(),
                                        Ok(v) if v.is_empty() => view! { <p class="muted">{tr(K::NoRequests)}</p> }.into_any(),
                                        Ok(v) => view! { <RequestList list=v picked=picked/> }.into_any(),
                                    })}
                                </Suspense>
                                {came_from_link.then(|| view! { <p class="muted small from-link"><I icon=Icon::Alert/>{tr(K::FromLinkNote)}</p> })}
                                <Show when=move || picked.get().is_some()>
                                    <p class="approving-who strong">{move || picked_request().map(|r| i.f(K::ApprovingWho, &[&r.name, &when(i.lang.get(), r.asked)]))}</p>
                                    <form class="narrow" on:submit=ask_confirm novalidate>
                                        <Field label=K::TheirCode value=typed hint=K::TheirCodeHint ltr=true mono=true autocomplete="off" autofocus=true id="approve-code"
                                            error=Signal::derive(move || error.get())/>
                                        <button class="primary" type="submit" disabled=move || busy.get() || typed.get().trim().is_empty()>
                                            <I icon=Icon::Key/>{tr(K::ApproveButton)}
                                        </button>
                                    </form>
                                </Show>
                                <ConfirmDialog open=confirming deliberate=true confirm=K::ApproveButton on_confirm=approve
                                    title=Signal::derive(move || picked_request().map(|r| i.f(K::ApproveConfirmTitle, &[&r.name])).unwrap_or_default())
                                    body=Signal::derive(move || i.t(K::ApproveConfirmBody).to_string())
                                    busy=Signal::derive(move || busy.get())/>
                            </section>
                        }.into_any(),
                    }}
                </div>
            </section>
        </super::shell::Shell>
    }
}

#[component]
fn RequestList(list: Vec<DeviceRequest>, picked: RwSignal<Option<String>>) -> impl IntoView {
    let i = use_i18n();
    view! {
        <ul class="session-list requests" role="radiogroup">
            {list.into_iter().map(|r| {
                let id = r.id.clone();
                let id2 = id.clone();
                view! {
                    <li class:on=move || picked.get().as_deref() == Some(id.as_str())>
                        <label class="pick">
                            <input type="radio" name="request" prop:checked=move || picked.get().as_deref() == Some(id2.as_str())
                                on:change={let id = r.id.clone(); move |_| picked.set(Some(id.clone()))}/>
                            <span class="row-icon"><I icon=Icon::Lock/></span>
                            <div>
                                <p class="strong">{r.name.clone()}</p>
                                <p class="muted small">{move || i.f(K::AskedAt, &[&when(i.lang.get(), r.asked)])}</p>
                            </div>
                        </label>
                    </li>
                }
            }).collect_view()}
        </ul>
    }
}

/// Shown when this browser's memory of the server contradicts the server.
#[component]
pub fn Alarm(kind: crate::client::Alarm) -> impl IntoView {
    let body = match kind {
        crate::client::Alarm::History => K::AlarmBody,
        crate::client::Alarm::Identity => K::AlarmIdentity,
        crate::client::Alarm::AccountChanged(by_recovery) => return view! { <AccountChanged by_recovery/> }.into_any(),
    };
    view! {
        <div class="center-page alarm" role="alert">
            <main class="device-card">
                <div class="recovery-icon bad"><I icon=Icon::Alert/></div>
                <h1>{tr(K::AlarmTitle)}</h1>
                <p>{tr(body)}</p>
                <p class="muted">{tr(K::AlarmWhat)}</p>
            </main>
        </div>
    }
    .into_any()
}

/// The account changed on another device (new keys, this browser removed,
/// or the recovery code used). Not an attack by itself, so this is calm,
/// unless the recovery code was used and that might not have been you.
#[component]
fn AccountChanged(by_recovery: bool) -> impl IntoView {
    // A full reload starts a fresh worker with nothing left of this session.
    let go = |path: &'static str| {
        move |_| {
            if let Some(w) = web_sys::window() {
                let _ = w.location().assign(path);
            }
        }
    };
    view! {
        <div class="center-page" role="alert">
            <main class="device-card">
                <div class=if by_recovery { "recovery-icon bad" } else { "recovery-icon" }>
                    <I icon=if by_recovery { Icon::Alert } else { Icon::Key }/>
                </div>
                <h1>{tr(if by_recovery { K::AccountRecoveredTitle } else { K::AccountChangedTitle })}</h1>
                <p>{tr(if by_recovery { K::AccountRecoveredBody } else { K::AccountChangedBody })}</p>
                <div class="actions center">
                    {by_recovery.then(|| view! { <button class="secondary" on:click=go("/recover")>{tr(K::UseRecoveryCode)}</button> })}
                    <button class="primary" on:click=go("/signin")>{tr(K::SignInAgain)}</button>
                </div>
            </main>
        </div>
    }
}
