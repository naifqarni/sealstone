use super::auth::{RecoveryCodePanel, password_problem};
use super::shell::Shell;
use crate::app::{Theme, use_app};
use crate::i18n::{K, Lang, err_text, tr, use_i18n, when};
use crate::ui::icons::{I, Icon};
use crate::ui::{ConfirmDialog, CopyButton, Field, Modal, SafetyDigits, Spinner, Toasts};
use leptos::prelude::*;
use leptos_router::components::A;

/// Scrolls a section into view (the sidebar nav and the banners' #links).
fn scroll_to(id: &str) {
    if let Some(el) = web_sys::window().and_then(|w| w.document()).and_then(|d| d.get_element_by_id(id)) {
        el.scroll_into_view();
    }
}

const SECTIONS: [(&str, K); 4] = [("account", K::Account), ("security", K::SecurityGroup), ("recovery", K::RecoveryGroup), ("appearance", K::Appearance)];

#[component]
pub fn Settings() -> impl IntoView {
    let i = use_i18n();
    // Links such as /settings#devices: the cards load after the page, so
    // scroll once they had a moment to appear.
    let hash = web_sys::window().and_then(|w| w.location().hash().ok()).map(|h| h.trim_start_matches('#').to_string()).filter(|h| !h.is_empty());
    if let Some(h) = hash {
        leptos::task::spawn_local(async move {
            gloo_timers::future::TimeoutFuture::new(350).await;
            scroll_to(&h);
        });
    }
    view! {
        <Shell>
            <section class="settings">
                <header class="toolbar"><h1 class="crumb-current">{tr(K::Settings)}</h1></header>
                <div class="settings-layout">
                    <nav class="settings-nav" aria-label=move || i.t(K::SettingsNav)>
                        {SECTIONS.into_iter().map(|(id, k)| view! {
                            <button type="button" class="ghost" on:click=move |_| scroll_to(id)>{tr(k)}</button>
                        }).collect_view()}
                    </nav>
                    <div class="settings-body">
                        <HeldCard/>
                        <KeyChanges/>
                        <section class="settings-section" id="account" aria-labelledby="sg-account">
                            <h2 class="settings-group" id="sg-account">{tr(K::Account)}</h2>
                            <AccountCard/>
                        </section>
                        <section class="settings-section" id="security" aria-labelledby="sg-security">
                            <h2 class="settings-group" id="sg-security">{tr(K::SecurityGroup)}</h2>
                            <Devices/>
                            <Sessions/>
                            <SigninHistory/>
                            <PasswordCard/>
                        </section>
                        <section class="settings-section" id="recovery" aria-labelledby="sg-recovery">
                            <h2 class="settings-group" id="sg-recovery">{tr(K::RecoveryGroup)}</h2>
                            <RecoveryCard/>
                            <NewKeysCard/>
                        </section>
                        <section class="settings-section" id="appearance" aria-labelledby="sg-appearance">
                            <h2 class="settings-group" id="sg-appearance">{tr(K::Appearance)}</h2>
                            <AppearanceCard/>
                        </section>
                    </div>
                </div>
            </section>
        </Shell>
    }
}

/// Username, and the safety number behind a reveal with how to use it. The
/// number is public (others see it too), so no password is asked; it is
/// folded away because 60 bare digits mean nothing without the explanation.
#[component]
fn AccountCard() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let acct = app.account;
    let username = Signal::derive(move || acct.get().map(|a| a.username).unwrap_or_default());
    let number = Signal::derive(move || acct.get().map(|a| a.safety_number).unwrap_or_default());
    let shown = RwSignal::new(false);
    view! {
        <section class="card">
            <div class="setting-row">
                <span class="row-icon"><I icon=Icon::People/></span>
                <div class="setting-text">
                    <p class="muted small">{tr(K::Username)}</p>
                    <p class="strong"><bdi dir="ltr" translate="no">{username}</bdi></p>
                </div>
                <CopyButton text=username small=true ghost=true id="copy-username"/>
            </div>
            <div class="setting-row">
                <span class="row-icon"><I icon=Icon::Shield/></span>
                <div class="setting-text">
                    <h3>{tr(K::YourSafety)}</h3>
                    <p class="muted small">{tr(K::YourSafetyHelp)}</p>
                </div>
                <button type="button" class="secondary small" id="safety-toggle" aria-expanded=move || shown.get().to_string()
                    aria-controls="safety-detail" on:click=move |_| shown.update(|s| *s = !*s)>
                    {move || if shown.get() { view! { <I icon=Icon::EyeOff/>{i.t(K::Hide)} }.into_any() }
                             else { view! { <I icon=Icon::Eye/>{i.t(K::Show)} }.into_any() }}
                    <span class="visually-hidden">{move || i.t(K::SafetyNumber)}</span>
                </button>
            </div>
            <Show when=move || shown.get()>
                <div class="safety-detail" id="safety-detail">
                    <SafetyDigits number=number.get_untracked()/>
                    <p class="muted small">{tr(K::SafetyHowTo)}</p>
                    <CopyButton text=number label=K::CopyNumber small=true/>
                </div>
            </Show>
        </section>
    }
}

fn device_icon(name: &str) -> Icon {
    if ["iPhone", "Android", "iPad"].iter().any(|p| name.contains(p)) { Icon::Phone } else { Icon::Laptop }
}

#[component]
fn Devices() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let reload = RwSignal::new(0u32);
    let removing = RwSignal::new(None::<crate::client::Device>);
    let dialog = RwSignal::new(false);
    let list = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            reload.track();
            async move {
                app.client().devices().await.map(|mut v| {
                    v.sort_by_key(|d| (!d.this_one, std::cmp::Reverse(d.last_seen)));
                    v
                })
            }
        })
    };
    let password = RwSignal::new(String::new());
    let pw_err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    Effect::new(move |_| {
        if !dialog.get() {
            removing.set(None);
            pw_err.set(None);
        }
    });
    let remove = Callback::new(move |_| {
        let Some(d) = removing.get_untracked() else { return };
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        pw_err.set(None);
        let app = app.clone();
        leptos::task::spawn_local(async move {
            match app.client().remove_device(&d.id, &password.get_untracked()).await {
                Ok(()) => {
                    toasts.push(i.f(K::DeviceRemoved, &[&d.name]), false);
                    dialog.try_set(false);
                    reload.try_update(|n| *n += 1);
                    app.changed();
                }
                Err(crate::client::ClientError::BadCredentials) => {
                    pw_err.try_set(Some(i.t(K::ErrWrongPassword).into()));
                }
                Err(e) => {
                    toasts.push(err_text(i, &e), true);
                    dialog.try_set(false);
                }
            }
            busy.try_set(false);
        });
    });
    view! {
        <section class="card" id="devices">
            <h3 class="card-title">{tr(K::Devices)}</h3>
            <p class="muted">{tr(K::DevicesHelp)}</p>
            <Suspense fallback=|| view! { <Spinner/> }>
                {move || list.get().map(|r| match r {
                    Err(e) => view! { <p class="error-text">{err_text(i, &e)}</p> }.into_any(),
                    Ok(v) => view! {
                        <ul class="session-list">
                            {v.into_iter().map(|d| {
                                let dd = d.clone();
                                let name = d.name.clone();
                                view! {
                                    <li class:current=d.this_one>
                                        <span class="row-icon"><I icon=device_icon(&d.name)/></span>
                                        <div>
                                            <p class="strong">{d.name.clone()}{d.this_one.then(|| view! { <span class="tag">{tr(K::ThisBrowser)}</span> })}{d.new_here.then(|| view! { <span class="tag warn">{tr(K::NewTag)}</span> })}</p>
                                            {d.new_here.then(|| view! { <p class="small warn-text">{tr(K::NewDeviceNote)}</p> })}
                                            <p class="muted small">{move || format!("{} · {}", i.f(K::Added, &[&when(i.lang.get(), d.added)]), i.f(K::LastActive, &[&when(i.lang.get(), d.last_seen)]))}</p>
                                        </div>
                                        {(!d.this_one).then(|| view! {
                                            <button class="secondary small" aria-label=move || i.f(K::RemoveDeviceAria, &[&name])
                                                on:click=move |_| { removing.set(Some(dd.clone())); dialog.set(true); }>{tr(K::Remove)}</button>
                                        })}
                                    </li>
                                }
                            }).collect_view()}
                        </ul>
                    }.into_any(),
                })}
            </Suspense>
            <A href="/approve" attr:class="button secondary"><I icon=Icon::Plus/>{tr(K::ApproveNew)}</A>
            <ConfirmDialog open=dialog danger=true confirm=K::Remove on_confirm=remove
                title=Signal::derive(move || removing.get().map(|d| i.f(K::RemoveDeviceTitle, &[&d.name])).unwrap_or_default())
                body=Signal::derive(move || i.t(K::RemoveDeviceBody).to_string())
                password=password password_id="rd-pw" error=Signal::derive(move || pw_err.get()) busy=Signal::derive(move || busy.get())/>
        </section>
    }
}

#[component]
fn Sessions() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let reload = RwSignal::new(0u32);
    let ending = RwSignal::new(Vec::<String>::new());
    let all_open = RwSignal::new(false);
    let all_busy = RwSignal::new(false);
    let list = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            reload.track();
            async move {
                app.client().sessions().await.map(|mut v| {
                    v.sort_by_key(|s| (!s.this_one, std::cmp::Reverse(s.last_seen)));
                    v
                })
            }
        })
    };
    let end = {
        let app = app.clone();
        move |id: String| {
            if ending.get_untracked().contains(&id) {
                return;
            }
            ending.update(|v| v.push(id.clone()));
            let app = app.clone();
            leptos::task::spawn_local(async move {
                match app.client().end_session(&id).await {
                    Ok(()) => {
                        toasts.push(i.t(K::SignedOutThere).into(), false);
                    }
                    Err(e) => {
                        toasts.push(err_text(i, &e), true);
                    }
                }
                ending.try_update(|v| v.retain(|x| *x != id));
                reload.try_update(|n| *n += 1);
            });
        }
    };
    let end = StoredValue::new(end);
    let end_all = Callback::new(move |_| {
        if all_busy.get_untracked() {
            return;
        }
        let others: Vec<String> = list.get_untracked().and_then(|r| r.ok()).unwrap_or_default().into_iter().filter(|s| !s.this_one).map(|s| s.id).collect();
        all_busy.set(true);
        let app = app.clone();
        leptos::task::spawn_local(async move {
            let mut failed = None;
            for id in others {
                if let Err(e) = app.client().end_session(&id).await {
                    failed = Some(e);
                }
            }
            match failed {
                None => toasts.push(i.t(K::SignedOutOthers).into(), false),
                Some(e) => toasts.push(err_text(i, &e), true),
            };
            all_busy.try_set(false);
            all_open.try_set(false);
            reload.try_update(|n| *n += 1);
        });
    });
    view! {
        <section class="card" id="sessions">
            <h3 class="card-title">{tr(K::Sessions)}</h3>
            <p class="muted">{tr(K::SessionsHelp)}</p>
            <Suspense fallback=|| view! { <Spinner/> }>
                {move || list.get().map(|r| match r {
                    Err(e) => view! { <p class="error-text">{err_text(i, &e)}</p> }.into_any(),
                    Ok(v) => {
                        let others = v.iter().filter(|s| !s.this_one).count();
                        view! {
                            <ul class="session-list">
                                {v.into_iter().map(|s| {
                                    let id = s.id.clone();
                                    let id2 = s.id.clone();
                                    let label = super::agent::label(&s.label);
                                    let label2 = label.clone();
                                    view! {
                                        <li class:current=s.this_one>
                                            <span class="row-icon"><I icon=device_icon(&label)/></span>
                                            <div>
                                                <p class="strong">{label.clone()}{s.this_one.then(|| view! { <span class="tag">{tr(K::ThisBrowser)}</span> })}</p>
                                                <p class="muted small">{move || format!("{} · {}", i.f(K::SignedInAt, &[&when(i.lang.get(), s.started)]), i.f(K::LastActive, &[&when(i.lang.get(), s.last_seen)]))}</p>
                                            </div>
                                            {(!s.this_one).then(|| view! {
                                                <button class="secondary small" aria-label=move || i.f(K::SignOutAria, &[&label2])
                                                    disabled=move || ending.get().contains(&id2)
                                                    on:click=move |_| end.with_value(|f| f(id.clone()))>{tr(K::SignOutThere)}</button>
                                            })}
                                        </li>
                                    }
                                }).collect_view()}
                            </ul>
                            {if others == 0 {
                                view! { <p class="muted small">{tr(K::OnlyThisBrowser)}</p> }.into_any()
                            } else if others > 1 {
                                view! { <button class="secondary" on:click=move |_| all_open.set(true)><I icon=Icon::SignOut/>{tr(K::SignOutOthers)}</button> }.into_any()
                            } else {
                                ().into_any()
                            }}
                        }.into_any()
                    }
                })}
            </Suspense>
            <ConfirmDialog open=all_open confirm=K::SignOutOthers on_confirm=end_all
                title=Signal::derive(move || i.t(K::SignOutOthers).to_string())
                body=Signal::derive(move || i.t(K::SignOutOthersBody).to_string())
                busy=Signal::derive(move || all_busy.get())/>
        </section>
    }
}

/// "1 Jan 2027, 23:40" in the page's language: a security log needs the
/// real time, not "3 days ago".
fn exact_time(lang: Lang, secs: u64) -> String {
    let locales = js_sys::Array::of1(&lang.code().into());
    let opts = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&opts, &"dateStyle".into(), &"medium".into());
    let _ = js_sys::Reflect::set(&opts, &"timeStyle".into(), &"short".into());
    if lang == Lang::Ar {
        let _ = js_sys::Reflect::set(&opts, &"numberingSystem".into(), &"arab".into());
    }
    let dtf = js_sys::Intl::DateTimeFormat::new(&locales, &opts);
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(secs as f64 * 1000.0));
    dtf.format().call1(&dtf, &d).ok().and_then(|v| v.as_string()).unwrap_or_default()
}

/// A country's name from its ISO code, in the page's language (the
/// browser's own list); the code itself if the browser has none.
fn country_name(lang: Lang, code: &str) -> String {
    use wasm_bindgen::JsCast;
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
        return String::new();
    }
    let name = (|| {
        let intl = js_sys::Reflect::get(&js_sys::global(), &"Intl".into()).ok()?;
        let ctor: js_sys::Function = js_sys::Reflect::get(&intl, &"DisplayNames".into()).ok()?.dyn_into().ok()?;
        let opts = js_sys::Object::new();
        js_sys::Reflect::set(&opts, &"type".into(), &"region".into()).ok()?;
        let args = js_sys::Array::of2(&js_sys::Array::of1(&lang.code().into()), &opts);
        let dn = js_sys::Reflect::construct(&ctor, &args).ok()?;
        let of: js_sys::Function = js_sys::Reflect::get(&dn, &"of".into()).ok()?.dyn_into().ok()?;
        of.call1(&dn, &code.to_ascii_uppercase().into()).ok()?.as_string()
    })();
    name.unwrap_or_else(|| code.to_ascii_uppercase())
}

/// "Riyadh, Riyadh Region, Saudi Arabia" (parts the database didn't know are left out).
fn place_text(lang: Lang, f: &crate::client::SigninFrom) -> String {
    let country = country_name(lang, &f.country);
    let mut parts: Vec<&str> = Vec::new();
    for p in [f.city.as_str(), f.region.as_str(), country.as_str()] {
        if !p.is_empty() && !parts.contains(&p) {
            parts.push(p);
        }
    }
    parts.join(if lang == Lang::Ar { "، " } else { ", " })
}

fn signin_title(k: crate::client::SigninKind) -> K {
    use crate::client::SigninKind as S;
    match k {
        S::SignUp => K::HistSignUp,
        S::SignIn => K::HistSignIn,
        S::PasswordNewBrowser => K::HistNewBrowser,
        S::SignInNotFinished => K::HistNotFinished,
        S::SignInFailed => K::HistFailed,
        S::ReauthFailed => K::HistReauthFailed,
        S::ManyFailed => K::HistManyFailed,
        S::RecoveryCodeUsed => K::HistRecoveryCode,
        S::Recovered => K::HistRecovered,
        S::PasswordChanged => K::HistPasswordChanged,
        S::DeviceRequested => K::HistDeviceRequested,
        S::DeviceApproved => K::HistDeviceApproved,
        S::KeysRotated => K::HistKeysRotated,
        S::SessionEnded => K::HistSessionEnded,
        S::Unreadable => K::HistUnreadable,
    }
}

/// Where and when the account was used: each record sealed by the server to
/// the account key and opened here. Sign out a session that's still on.
#[component]
fn SigninHistory() -> impl IntoView {
    use crate::client::{SigninKind, SigninRecord};
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let records = RwSignal::new(Vec::<SigninRecord>::new());
    let more = RwSignal::new(false);
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let meta = RwSignal::new((90u32, String::new()));
    // Sessions still on (id -> this browser?), to offer "Sign out".
    let live = RwSignal::new(Vec::<(String, bool)>::new());
    let ending = RwSignal::new(Vec::<String>::new());

    let load = {
        let app = app.clone();
        move |before: Option<u64>| {
            let app = app.clone();
            loading.set(true);
            error.set(None);
            leptos::task::spawn_local(async move {
                if before.is_none() {
                    if let Ok(v) = app.client().sessions().await {
                        live.try_set(v.into_iter().map(|s| (s.id, s.this_one)).collect());
                    }
                }
                match app.client().signin_history(before).await {
                    Ok(p) => {
                        records.try_update(|r| {
                            if before.is_none() {
                                r.clear();
                            }
                            r.extend(p.records);
                        });
                        more.try_set(p.more);
                        meta.try_set((p.keep_days, p.place_source));
                    }
                    Err(e) => {
                        error.try_set(Some(err_text(i, &e)));
                    }
                }
                loading.try_set(false);
            });
        }
    };
    let load = StoredValue::new(load);
    load.with_value(|f| f(None));

    let end = {
        let app = app.clone();
        move |id: String| {
            if ending.get_untracked().contains(&id) {
                return;
            }
            ending.update(|v| v.push(id.clone()));
            let app = app.clone();
            leptos::task::spawn_local(async move {
                match app.client().end_session(&id).await {
                    Ok(()) => {
                        toasts.push(i.t(K::SignedOutThere).into(), false);
                        live.try_update(|v| v.retain(|(s, _)| *s != id));
                    }
                    Err(e) => {
                        toasts.push(err_text(i, &e), true);
                    }
                }
                ending.try_update(|v| v.retain(|x| *x != id));
            });
        }
    };
    let end = StoredValue::new(end);

    let row = move |r: SigninRecord| {
        let lang = i.lang.get();
        let failed = r.kind.is_failure();
        let unreadable = r.kind == SigninKind::Unreadable;
        let title = if r.kind == SigninKind::ManyFailed {
            i.f(K::HistManyFailed, &[&crate::i18n::digits(lang, &r.count.to_string())])
        } else {
            i.t(signin_title(r.kind)).to_string()
        };
        let browser = (!r.user_agent.is_empty()).then(|| super::agent::label(&r.user_agent));
        let icon = if failed {
            Icon::Alert
        } else if unreadable {
            Icon::Lock
        } else if matches!(r.kind, SigninKind::SignIn | SigninKind::PasswordNewBrowser | SigninKind::SignUp | SigninKind::Recovered) {
            device_icon(browser.as_deref().unwrap_or(""))
        } else {
            Icon::Shield
        };
        let when_text = if unreadable {
            String::new()
        } else if r.until > r.at + 60 {
            format!("{} – {}", exact_time(lang, r.at), exact_time(lang, r.until))
        } else {
            exact_time(lang, r.at)
        };
        let many = r.kind == SigninKind::ManyFailed;
        // Address left to right, place in its own direction: Arabic place
        // names next to an address must not reorder each other.
        let from: Vec<(String, String, Option<String>)> = r
            .from
            .iter()
            .map(|f| (f.ip.clone(), place_text(lang, f), many.then(|| crate::i18n::digits(lang, &f.count.to_string()))))
            .collect();
        let session = r.session.clone().and_then(|id| live.with(|v| v.iter().find(|(s, _)| *s == id).cloned()));
        let label = browser.clone().unwrap_or_default();
        view! {
            <li class:failed=failed class:unreadable=unreadable>
                <span class="row-icon"><I icon=icon/></span>
                <div>
                    <p class="strong">{title}{matches!(session, Some((_, true))).then(|| view! { <span class="tag">{tr(K::ThisBrowser)}</span> })}</p>
                    {if unreadable {
                        view! { <p class="muted small">{tr(K::HistUnreadableBody)}</p> }.into_any()
                    } else {
                        view! {
                            <p class="small hist-from">{from.into_iter().map(|(ip, place, n)| view! {
                                <span><bdi dir="ltr" class="ip">{ip}</bdi>{(!place.is_empty()).then(|| view! { " · " <bdi>{place}</bdi> })}{n.map(|n| format!(" ({n})"))}</span>
                            }).collect_view()}</p>
                            <p class="muted small">{browser.map(|b| format!("{b} · ")).unwrap_or_default()}<time>{when_text}</time></p>
                        }.into_any()
                    }}
                </div>
                {match session {
                    Some((id, false)) => {
                        let id2 = id.clone();
                        Some(view! {
                            <button class="secondary small" aria-label=move || i.f(K::SignOutAria, &[&label])
                                disabled=move || ending.get().contains(&id2)
                                on:click=move |_| end.with_value(|f| f(id.clone()))>{tr(K::SignOutThere)}</button>
                        })
                    }
                    _ => None,
                }}
            </li>
        }
    };

    view! {
        <section class="card" id="signin-history">
            <h3 class="card-title">{tr(K::SigninHistory)}</h3>
            <p class="muted">{move || i.f(K::SigninHistoryHelp, &[&crate::i18n::digits(i.lang.get(), &meta.get().0.to_string())])}</p>
            {move || error.get().map(|e| view! { <p class="error-text">{e}</p> })}
            {move || {
                let v = records.get();
                if v.is_empty() && loading.get() {
                    view! { <Spinner/> }.into_any()
                } else if v.is_empty() && error.get().is_none() {
                    view! { <p class="muted small">{tr(K::HistEmpty)}</p> }.into_any()
                } else {
                    view! { <ul class="session-list hist-list">{v.into_iter().map(row).collect_view()}</ul> }.into_any()
                }
            }}
            {move || (more.get() && !records.get().is_empty()).then(|| view! {
                <button class="secondary" disabled=move || loading.get()
                    on:click=move |_| {
                        let last = records.get_untracked().last().map(|r| r.id);
                        load.with_value(|f| f(last));
                    }>{tr(K::HistOlder)}</button>
            })}
            <p class="muted small hist-note">
                {tr(K::HistNote)}
                {move || { let s = meta.get().1; (!s.is_empty()).then(|| format!(" {s}.")) }}
            </p>
        </section>
    }
}

#[component]
fn PasswordCard() -> impl IntoView {
    let app = use_app();
    let me = app.account.get_untracked().map(|a| a.username).unwrap_or_default();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let old = RwSignal::new(String::new());
    let new = RwSignal::new(String::new());
    let repeat = RwSignal::new(String::new());
    let old_err = RwSignal::new(None::<String>);
    let new_err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        old_err.set(None);
        new_err.set(password_problem(i, &new.get_untracked(), &repeat.get_untracked()));
        if new_err.get_untracked().is_some() || busy.get_untracked() {
            return;
        }
        busy.set(true);
        let app = app.clone();
        leptos::task::spawn_local(async move {
            match app.client().change_password(&old.get_untracked(), &new.get_untracked()).await {
                Ok(()) => {
                    for s in [old, new, repeat] {
                        s.try_set(String::new());
                    }
                    toasts.push(i.t(K::PasswordChanged).into(), false);
                }
                Err(e) => {
                    old_err.try_set(Some(err_text(i, &e)));
                }
            }
            busy.try_set(false);
        });
    };
    view! {
        <section class="card" id="password">
            <h3 class="card-title">{tr(K::ChangePassword)}</h3>
            <p class="muted">{tr(K::ChangePasswordHelp)}</p>
            <form on:submit=submit class="narrow" novalidate>
                // Lets password managers file the new password under the right account.
                <input type="text" class="visually-hidden" autocomplete="username" prop:value=me.clone() readonly tabindex="-1" aria-hidden="true"/>
                <Field label=K::CurrentPassword value=old kind="password" autocomplete="current-password" id="pw-old"
                    error=Signal::derive(move || old_err.get())/>
                <Field label=K::NewPassword value=new kind="password" hint=K::PasswordHint autocomplete="new-password" id="pw-new"/>
                <super::auth::Strength password=new username=Signal::derive(move || me.clone())/>
                <Field label=K::RepeatPassword value=repeat kind="password" autocomplete="new-password" id="pw-repeat"
                    error=Signal::derive(move || new_err.get())/>
                <button class="secondary" type="submit"
                    disabled=move || busy.get() || old.get().is_empty() || new.get().is_empty() || repeat.get().is_empty()>
                    {move || if busy.get() { view! { <Spinner/>{i.t(K::ChangePassword)} }.into_any() } else { i.t(K::ChangePassword).into_any() }}
                </button>
            </form>
        </section>
    }
}

#[component]
fn RecoveryCard() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let open = RwSignal::new(false);
    let password = RwSignal::new(String::new());
    let current = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let code = RwSignal::new(None::<(String, u8)>);
    let busy = RwSignal::new(false);
    Effect::new(move |_| {
        if !open.get() {
            password.set(String::new());
            current.set(String::new());
            error.set(None);
            code.set(None);
            busy.set(false);
        }
    });
    let username = app.account.get_untracked().map(|a| a.username).unwrap_or_default();
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(None);
        let app = app.clone();
        leptos::task::spawn_local(async move {
            match app.client().new_recovery_code(&password.get_untracked(), &current.get_untracked()).await {
                Ok(c) => {
                    code.try_set(Some(c));
                }
                Err(e) => {
                    error.try_set(Some(err_text(i, &e)));
                }
            }
            busy.try_set(false);
        });
    };
    view! {
        <section class="card" id="recovery-code">
            <h3 class="card-title">{tr(K::Recovery)}</h3>
            <p class="status-line"><I icon=Icon::Shield/>{tr(K::RecoveryStatus)}</p>
            <p class="muted">{tr(K::RecoveryHelp)}</p>
            <button class="secondary" on:click=move |_| open.set(true)><I icon=Icon::Key/>{tr(K::ReplaceCode)}</button>
            <Modal open=open title=Signal::derive(move || i.t(K::ReplaceCode).to_string())>
                {
                    let username = username.clone();
                    let submit = submit.clone();
                    move || match code.get() {
                        None => view! {
                            <form on:submit=submit.clone() novalidate>
                                <p class="muted">{tr(K::ConfirmWithPassword)}</p>
                                <Field label=K::RecoveryCode value=current ltr=true mono=true autocomplete="off" id="rc-current"/>
                                <Field label=K::Password value=password kind="password" autocomplete="current-password" id="rc-pw"
                                    error=Signal::derive(move || error.get())/>
                                <div class="actions">
                                    <button type="button" class="secondary" on:click=move |_| open.set(false)>{tr(K::Cancel)}</button>
                                    <button type="submit" class="primary" disabled=move || busy.get() || password.get().is_empty() || current.get().is_empty()>
                                        {move || if busy.get() { view! { <Spinner/>{i.t(K::Continue)} }.into_any() } else { i.t(K::Continue).into_any() }}
                                    </button>
                                </div>
                            </form>
                        }.into_any(),
                        Some((c, g)) => view! {
                            <RecoveryCodePanel code=c username=username.clone() group=g on_done=Callback::new(move |_| open.set(false))/>
                        }.into_any(),
                    }
                }
            </Modal>
        </section>
    }
}

/// "My keys may have leaked": new account keys, every space moved to them.
#[component]
fn NewKeysCard() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let open = RwSignal::new(false);
    let password = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    Effect::new(move |_| {
        if !open.get() {
            error.set(None);
        }
    });
    let submit = Callback::new(move |_| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        error.set(None);
        let app = app.clone();
        leptos::task::spawn_local(async move {
            match app.client().rotate_keys(&password.get_untracked()).await {
                Ok(()) => {
                    open.try_set(false);
                    toasts.push(i.t(K::NewKeysDone).into(), false);
                    // The safety number changed.
                    if let Some(a) = app.client().current().await {
                        app.account.try_set(Some(a));
                    }
                    app.changed();
                }
                Err(crate::client::ClientError::BadCredentials) => {
                    error.try_set(Some(i.t(K::ErrWrongPassword).into()));
                }
                Err(e) => {
                    error.try_set(Some(err_text(i, &e)));
                }
            }
            busy.try_set(false);
        });
    });
    view! {
        <section class="card caution-card" id="account-keys">
            <h3 class="card-title">{tr(K::NewKeys)}</h3>
            <p class="muted">{tr(K::NewKeysHelp)}</p>
            <button class="secondary" on:click=move |_| open.set(true)><I icon=Icon::Key/>{tr(K::MakeNewKeys)}</button>
            <ConfirmDialog open=open danger=true confirm=K::MakeNewKeys on_confirm=submit
                title=Signal::derive(move || i.t(K::MakeNewKeys).to_string())
                body=Signal::derive(move || i.t(K::NewKeysBody).to_string())
                password=password password_id="nk-pw" error=Signal::derive(move || error.get()) busy=Signal::derive(move || busy.get())/>
        </section>
    }
}

#[component]
fn AppearanceCard() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    view! {
        <section class="card">
            <h3 class="card-title">{tr(K::Theme)}</h3>
            <div class="segmented" role="radiogroup" aria-label=move || i.t(K::Theme)>
                {[(Theme::Light, K::Light), (Theme::Dark, K::Dark), (Theme::System, K::MatchDevice)].into_iter().map(|(t, k)| view! {
                    <button role="radio" aria-checked=move || (app.theme.get() == t).to_string()
                        class:on=move || app.theme.get() == t on:click=move |_| app.theme.set(t)>{tr(k)}</button>
                }).collect_view()}
            </div>
            <h3>{tr(K::Language)}</h3>
            <div class="segmented" role="radiogroup" aria-label=move || i.t(K::Language)>
                {[(Lang::En, "English"), (Lang::Ar, "العربية")].into_iter().map(|(l, label)| view! {
                    <button role="radio" lang=l.code() aria-checked=move || (i.lang.get() == l).to_string()
                        class:on=move || i.lang.get() == l on:click=move |_| i.lang.set(l)>{label}</button>
                }).collect_view()}
            </div>
        </section>
    }
}

/// People whose keys changed since you last looked, with both numbers, so
/// you can compare the new one with them in person.
#[component]
fn KeyChanges() -> impl IntoView {
    let app = use_app();
    let list = {
        let app = app.clone();
        let changes = app.changes;
        LocalResource::new(move || {
            let app = app.clone();
            changes.track();
            async move { app.client().key_changes().await.unwrap_or_default() }
        })
    };
    let clear = move |_| {
        let app = app.clone();
        leptos::task::spawn_local(async move {
            app.client().clear_key_changes().await;
            app.notices.try_update(|n| n.key_changes = 0);
            list.refetch();
        });
    };
    view! {
        {move || list.get().filter(|v| !v.is_empty()).map(|v| view! {
            <section class="card notice-card" id="key-changes">
                <h2><I icon=Icon::Alert/>{tr(K::KeyChangesTitle)}</h2>
                <p class="muted">{tr(K::KeyChangesHelp)}</p>
                <ul class="key-changes">
                    {v.into_iter().map(|k| view! {
                        <li>
                            <p class="strong" dir="ltr">{k.username.clone()}</p>
                            {k.by_recovery.then(|| view! { <p class="small warn-text">{tr(K::KeyChangeByRecovery)}</p> })}
                            <div class="safety-pair">
                                <div><p class="muted small">{tr(K::OldNumber)}</p><SafetyDigits number=k.old_safety_number.clone()/></div>
                                <div><p class="muted small">{tr(K::NewNumber)}</p><SafetyDigits number=k.new_safety_number.clone()/></div>
                            </div>
                        </li>
                    }).collect_view()}
                </ul>
                <button class="secondary" on:click=clear.clone()><I icon=Icon::Check/>{tr(K::MarkChecked)}</button>
            </section>
        })}
    }
}

/// Members who used their recovery code: held out of your spaces until you
/// compare their new safety number with them (SEAL-42).
#[component]
fn HeldCard() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let busy = RwSignal::new(None::<String>);
    let list = {
        let app = app.clone();
        let changes = app.changes;
        LocalResource::new(move || {
            let app = app.clone();
            changes.track();
            async move { app.client().held().await.unwrap_or_default() }
        })
    };
    let let_in = move |h: crate::client::Held| {
        let app = app.clone();
        busy.set(Some(h.old.clone() + &h.space));
        leptos::task::spawn_local(async move {
            match app.client().let_back_in(&h.space, &h.old).await {
                Ok(()) => {
                    toasts.push(i.f(K::LetBackInDone, &[&h.username, &h.space_name]), false);
                }
                Err(e) => {
                    toasts.push(err_text(i, &e), true);
                }
            }
            busy.try_set(None);
            app.changed();
        });
    };
    view! {
        {move || list.get().filter(|v| !v.is_empty()).map(|v| view! {
            <section class="card notice-card" id="held">
                <h2><I icon=Icon::Alert/>{tr(K::HeldTitle)}</h2>
                <p class="muted">{tr(K::HeldHelp)}</p>
                <ul class="key-changes">
                    {v.into_iter().map(|h| {
                        let key = h.old.clone() + &h.space;
                        let hh = h.clone();
                        let let_in = let_in.clone();
                        view! {
                            <li>
                                <p class="strong">{i.f(K::HeldWho, &[&h.username, &h.space_name])}</p>
                                <div class="safety-pair">
                                    <div><p class="muted small">{tr(K::TheirNumber)}</p><SafetyDigits number=h.new_safety_number.clone()/></div>
                                </div>
                                <button class="secondary" disabled=move || busy.get().as_deref() == Some(key.as_str()) on:click=move |_| let_in(hh.clone())>
                                    <I icon=Icon::Check/>{tr(K::LetBackIn)}
                                </button>
                            </li>
                        }
                    }).collect_view()}
                </ul>
            </section>
        })}
    }
}
