//! The signed-in frame: sidebar with spaces, and the main area.

use crate::app::use_app;
use crate::client::{Role, Space};
use crate::i18n::{K, err_text, tr, use_i18n};
use crate::ui::icons::{I, Icon};
use crate::ui::{Field, Modal, Spinner, Toasts, dismissable, menu_keys};
use leptos::prelude::*;
use leptos_router::components::A;
use leptos_router::hooks::{use_location, use_navigate};

#[component]
pub fn Shell(children: Children) -> impl IntoView {
    let app = use_app();
    let app_kc = app.clone();
    let i = use_i18n();
    let nav_open = RwSignal::new(false);
    let new_space = RwSignal::new(false);
    let spaces = app.spaces;
    let location = use_location();
    // Close the drawer after moving to another page.
    Effect::new(move |_| {
        location.pathname.track();
        nav_open.set(false);
    });
    let username = {
        let app = app.clone();
        move || app.account.get().map(|a| a.username).unwrap_or_default()
    };
    let out_menu = RwSignal::new(false);
    let sign_out = {
        let app = app.clone();
        let navigate = use_navigate();
        move |forget: bool| {
            let app = app.clone();
            let navigate = navigate.clone();
            leptos::task::spawn_local(async move {
                app.client().sign_out(forget).await;
                app.account.set(None);
                navigate("/signin", Default::default());
            });
        }
    };
    let (so1, so2) = (sign_out.clone(), sign_out.clone());
    let out_wrap = NodeRef::<leptos::html::Div>::new();
    dismissable(out_menu, out_wrap);
    // Say so when the connection drops, instead of letting changes fail
    // one by one.
    let online = RwSignal::new(web_sys::window().map(|w| w.navigator().on_line()).unwrap_or(true));
    let on_up = window_event_listener(leptos::ev::online, move |_| online.set(true));
    let on_down = window_event_listener(leptos::ev::offline, move |_| online.set(false));
    on_cleanup(move || {
        on_up.remove();
        on_down.remove();
    });
    let link = move |s: Space| {
        let href = format!("/s/{}", s.id);
        let h2 = href.clone();
        let active = move || {
            let p = location.pathname.get();
            p == h2 || p.starts_with(&format!("{h2}/"))
        };
        let count = s.member_count;
        view! {
            <A href=href attr:class=move || format!("nav-item{}{}", if active() { " active" } else { "" }, if s.broken { " broken" } else { "" })
                attr:title=s.broken.then(|| i.t(K::BrokenSpaceHint))>
                {if s.broken { view! { <I icon=Icon::Alert/> }.into_any() } else if s.personal { view! { <I icon=Icon::Lock/> }.into_any() } else { view! { <I icon=Icon::People/> }.into_any() }}
                <span class="nav-label">{if s.broken { i.t(K::BrokenSpace).to_string() } else if s.personal { i.t(K::MyFiles).to_string() } else { s.name.clone() }}</span>
                {(!s.personal && s.your_role == Role::Viewer).then(|| view! { <span class="tag">{tr(K::ViewOnly)}</span> })}
                {(!s.personal && count > 1).then(|| view! { <span class="count">{move || crate::i18n::digits(i.lang.get(), &count.to_string())}</span> })}
            </A>
        }
    };
    view! {
        <div class="shell" class:nav-open=move || nav_open.get()>
            <div class="nav-scrim" on:click=move |_| nav_open.set(false)></div>
            <nav class="sidebar" aria-label=move || i.t(K::Menu)>
                <A href="/" attr:class="brand"><I icon=Icon::Seal class="brand-mark"/><span translate="no">"Sealstone"</span></A>
                <Suspense fallback=|| view! { <div class="nav-loading"><Spinner/></div> }>
                    {move || spaces.get().map(|list| {
                        let (mine, shared): (Vec<_>, Vec<_>) = list.into_iter().partition(|s| s.personal);
                        let empty = shared.is_empty();
                        view! {
                            <div class="nav-group">{mine.into_iter().map(link).collect_view()}</div>
                            <div class="nav-heading">
                                <span>{tr(K::SharedSpaces)}</span>
                                <button class="ghost icon-only small" on:click=move |_| new_space.set(true)
                                    aria-label=move || i.t(K::NewSpace) title=move || i.t(K::NewSpace)><I icon=Icon::Plus/></button>
                            </div>
                            <div class="nav-group">
                                {shared.into_iter().map(link).collect_view()}
                                {empty.then(|| view! {
                                    <button class="nav-empty" on:click=move |_| new_space.set(true)>
                                        <I icon=Icon::Plus/><span>{tr(K::NewSpace)}</span>
                                    </button>
                                })}
                            </div>
                        }
                    })}
                </Suspense>
                <div class="nav-foot">
                    <A href="/settings" attr:class=move || if location.pathname.get() == "/settings" { "nav-item active" } else { "nav-item" }>
                        <span class="avatar" aria-hidden="true">{move || username().chars().next().map(|c| c.to_ascii_uppercase().to_string()).unwrap_or_default()}</span>
                        <span class="nav-label" dir="ltr">{username}</span>
                        <I icon=Icon::Gear/>
                    </A>
                    <div class="menu-wrap up" node_ref=out_wrap>
                        <button class="nav-item" aria-haspopup="menu" aria-expanded=move || out_menu.get().to_string()
                            on:click=move |_| out_menu.update(|o| *o = !*o)>
                            <I icon=Icon::SignOut/><span class="nav-label">{tr(K::SignOut)}</span>
                        </button>
                        <Show when=move || out_menu.get()>
                            <div class="menu" role="menu" on:keydown=menu_keys>
                                <button role="menuitem" on:click={let f = so1.clone(); move |_| f(false)}><I icon=Icon::SignOut/>{tr(K::SignOut)}</button>
                                <button role="menuitem" class="danger" on:click={let f = so2.clone(); move |_| f(true)}><I icon=Icon::Trash/>{tr(K::SignOutForget)}</button>
                            </div>
                        </Show>
                    </div>
                </div>
            </nav>
            <div class="main">
                <Show when=move || !online.get()>
                    <div class="banner offline" role="status"><I icon=Icon::Offline/><span>{tr(K::Offline)}</span></div>
                </Show>
                <button class="ghost icon-only menu-button" on:click=move |_| nav_open.set(true) aria-label=move || i.t(K::Menu)>
                    <I icon=Icon::Menu/>
                </button>
                {move || {
                    // The most pressing one only: one calm line, not a stack.
                    let n = app_kc.notices.get();
                    let num = |x: usize| crate::i18n::digits(i.lang.get(), &x.to_string());
                    let (href, text) = if n.held == 1 {
                        ("/settings#held", i.f(K::HeldBannerOne, &[n.first_held.as_deref().unwrap_or_default()]))
                    } else if n.held > 0 {
                        ("/settings#held", i.f(K::HeldBanner, &[&num(n.held)]))
                    } else if n.new_devices > 0 {
                        ("/settings#devices", i.t(K::NewDeviceBanner).to_string())
                    } else if n.lost_spaces > 0 {
                        // Shown once per space; a click dismisses it (REV-17).
                        let text = match (n.lost_spaces, n.first_lost.as_deref()) {
                            (1, Some(name)) => i.f(K::LostSpaceBannerOne, &[name]),
                            (1, None) => i.t(K::LostSpaceBannerUnnamed).to_string(),
                            (k, _) => i.f(K::LostSpacesBanner, &[&num(k)]),
                        };
                        let app = app_kc.clone();
                        return Some(view! {
                            <button class="banner warn" on:click=move |_| {
                                let app = app.clone();
                                leptos::task::spawn_local(async move {
                                    app.client().clear_lost_spaces().await;
                                    app.changes.update(|c| *c += 1);
                                });
                            }><I icon=Icon::Alert/><span>{text}</span></button>
                        }
                        .into_any());
                    } else if n.key_changes == 1 {
                        ("/settings#key-changes", i.f(K::KeyChangesBannerOne, &[n.first_changed.as_deref().unwrap_or_default()]))
                    } else if n.key_changes > 0 {
                        ("/settings#key-changes", i.f(K::KeyChangesBanner, &[&num(n.key_changes)]))
                    } else {
                        return None;
                    };
                    Some(view! {
                        <A href=href attr:class="banner warn"><I icon=Icon::Alert/><span>{text}</span></A>
                    }
                    .into_any())
                }}
                {children()}
            </div>
            <NewSpaceDialog open=new_space/>
        </div>
    }
}

#[component]
fn NewSpaceDialog(open: RwSignal<bool>) -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let name = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let navigate = use_navigate();
    let toasts = expect_context::<Toasts>();
    Effect::new(move |_| {
        if open.get() {
            name.set(String::new());
            error.set(None);
            busy.set(false);
        }
    });
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let n = name.get_untracked().trim().to_string();
        if n.is_empty() || busy.get_untracked() {
            return;
        }
        busy.set(true);
        let app = app.clone();
        let navigate = navigate.clone();
        leptos::task::spawn_local(async move {
            match app.client().create_space(&n).await {
                Ok(s) => {
                    open.try_set(false);
                    app.changed();
                    navigate(&format!("/s/{}", s.id), Default::default());
                }
                Err(e) => {
                    busy.try_set(false);
                    toasts.push(err_text(i, &e), true);
                }
            }
        });
    };
    view! {
        <Modal open=open title=Signal::derive(move || i.t(K::NewSpace).to_string())>
            <form on:submit=submit.clone()>
                <p class="muted">{tr(K::NewSpaceBody)}</p>
                <Field label=K::Name value=name id="space-name" error=Signal::derive(move || error.get())/>
                <div class="actions">
                    <button type="button" class="secondary" on:click=move |_| open.set(false)>{tr(K::Cancel)}</button>
                    <button type="submit" class="primary" disabled=move || busy.get() || name.get().trim().is_empty()>{tr(K::Create)}</button>
                </div>
            </form>
        </Modal>
    }
}
