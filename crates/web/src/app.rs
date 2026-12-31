use crate::client::{Account, Client};
use crate::i18n::{I18n, K, Lang, use_i18n};
use crate::pages;
use crate::ui::{ToastStack, Toasts};
use leptos::prelude::*;
use leptos_router::components::{Redirect, Route, Router, Routes};
use leptos_router::path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Theme {
    Light,
    Dark,
    System,
}

impl Theme {
    fn code(self) -> &'static str {
        match self {
            Theme::Light => "light",
            Theme::Dark => "dark",
            Theme::System => "system",
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub client: StoredValue<Client, LocalStorage>,
    pub account: RwSignal<Option<Account>>,
    pub theme: RwSignal<Theme>,
    /// Bumped after any change, so open lists reload.
    pub changes: RwSignal<u64>,
    /// The recovery code waiting to be shown once, after sign-up or
    /// recovery, and the group the person must type back.
    pub pending_code: RwSignal<Option<(String, u8)>>,
    /// Signed in with the password, waiting for another device's approval.
    pub waiting: RwSignal<Option<String>>,
    /// This browser caught the server contradicting what it saw before.
    pub alarm: RwSignal<Option<crate::client::Alarm>>,
    /// The spaces you're in, loaded once for every screen that needs them.
    pub spaces: RwSignal<Option<Vec<crate::client::Space>>>,
    /// Contacts' key changes, members held out after recovery, and devices
    /// added elsewhere, for the banner.
    pub notices: RwSignal<crate::client::Notices>,
    /// A reload is already scheduled (see `changed`).
    queued: StoredValue<bool>,
}

impl AppState {
    pub fn client(&self) -> Client {
        self.client.get_value()
    }
    /// Something changed: reload what's on screen. Calls within 250 ms are
    /// folded into one reload, since each reload fetches and checks the log
    /// (a folder upload would otherwise reload after every file).
    pub fn changed(&self) {
        if self.queued.try_get_value().unwrap_or(true) {
            return;
        }
        self.queued.set_value(true);
        let (changes, queued, account) = (self.changes, self.queued, self.account);
        leptos::task::spawn_local(async move {
            gloo_timers::future::TimeoutFuture::new(250).await;
            queued.try_set_value(false);
            if account.try_get_untracked().flatten().is_some() {
                changes.try_update(|n| *n += 1);
            }
        });
    }
}

pub fn use_app() -> AppState {
    expect_context::<AppState>()
}

/// Display preferences only; nothing secret is kept in localStorage.
pub fn pref(key: &str) -> Option<String> {
    web_sys::window()?.local_storage().ok()??.get_item(key).ok()?
}

pub fn set_pref(key: &str, value: &str) {
    if let Some(s) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = s.set_item(key, value);
    }
}

fn initial_lang() -> Lang {
    if let Some(l) = pref("sealstone.lang").and_then(|l| Lang::from_code(&l)) {
        return l;
    }
    let nav = web_sys::window().map(|w| w.navigator().language().unwrap_or_default()).unwrap_or_default();
    if nav.starts_with("ar") { Lang::Ar } else { Lang::En }
}

fn initial_theme() -> Theme {
    match pref("sealstone.theme").as_deref() {
        Some("dark") => Theme::Dark,
        Some("system") => Theme::System,
        // Light unless the person picked otherwise.
        _ => Theme::Light,
    }
}

#[component]
pub fn App(client: Client) -> impl IntoView {
    let i18n = I18n { lang: RwSignal::new(initial_lang()) };
    provide_context(i18n);
    let state = AppState {
        client: StoredValue::new_local(client),
        account: RwSignal::new(None),
        theme: RwSignal::new(initial_theme()),
        changes: RwSignal::new(0),
        pending_code: RwSignal::new(None),
        waiting: RwSignal::new(None),
        alarm: RwSignal::new(None),
        spaces: RwSignal::new(None),
        notices: RwSignal::new(Default::default()),
        queued: StoredValue::new(false),
    };
    provide_context(state.clone());
    provide_context(Toasts::new());
    crate::ui::transfers::Transfers::new(state.clone());
    crate::client::stream::register();

    // Keep <html lang dir data-theme> in step with the preferences.
    Effect::new(move |_| {
        let lang = i18n.lang.get();
        if let Some(el) = document().document_element() {
            let _ = el.set_attribute("lang", lang.code());
            let _ = el.set_attribute("dir", lang.dir());
        }
        set_pref("sealstone.lang", lang.code());
    });
    let theme = state.theme;
    Effect::new(move |_| {
        let t = theme.get();
        if let Some(el) = document().document_element() {
            let _ = el.set_attribute("data-theme", t.code());
        }
        set_pref("sealstone.theme", t.code());
    });

    // Restore a session that is still unlocked (the core keeps it).
    let ready = RwSignal::new(false);
    let alarm = state.alarm;
    {
        // Someone else changed something: reload what's on screen.
        let state = state.clone();
        crate::client::on_change(std::rc::Rc::new(move |_space| state.changed()));
    }
    {
        // One list of spaces for the sidebar and every page.
        let state = state.clone();
        let res = LocalResource::new({
            let state = state.clone();
            move || {
                let state = state.clone();
                state.changes.track();
                let signed_in = state.account.with(|a| a.is_some());
                async move {
                    if !signed_in {
                        return (None, Default::default());
                    }
                    // Spaces first: loading them is what finds key changes.
                    let spaces = state.client().spaces().await.ok();
                    let notices = state.client().notices().await.unwrap_or_default();
                    (spaces, notices)
                }
            }
        });
        Effect::new(move |_| {
            if let Some((v, n)) = res.get() {
                state.spaces.set(v);
                state.notices.set(n);
            }
        });
    }
    crate::client::on_alarm(std::rc::Rc::new(move |k| {
        let _ = alarm.try_set(Some(k));
    }));
    {
        let state = state.clone();
        leptos::task::spawn_local(async move {
            let acct = state.client().current().await;
            state.account.set(acct);
            ready.set(true);
        });
    }

    view! {
        <Router>
            <Show when=move || alarm.get().is_none() fallback=move || view! { <pages::device::Alarm kind=alarm.get().unwrap_or(crate::client::Alarm::History)/> }>
            <Show when=move || ready.get() fallback=|| view! { <Boot/> }>
                <Routes fallback=|| view! { <NotFound/> }>
                    <Route path=path!("/") view=|| view! { <Home/> }/>
                    <Route path=path!("/signin") view=pages::auth::SignIn/>
                    <Route path=path!("/signup") view=pages::auth::SignUp/>
                    <Route path=path!("/recover") view=pages::auth::Recover/>
                    <Route path=path!("/recovery-code") view=pages::auth::ShowRecoveryCode/>
                    <Route path=path!("/new-device") view=pages::device::NewDevice/>
                    <Route path=path!("/approve") view=|| view! { <Guard><pages::device::Approve/></Guard> }/>
                    <Route path=path!("/s/:space") view=|| view! { <Guard><pages::drive::Drive/></Guard> }/>
                    <Route path=path!("/s/:space/:folder") view=|| view! { <Guard><pages::drive::Drive/></Guard> }/>
                    <Route path=path!("/shared") view=|| view! { <Guard><pages::shared::SharedWithMe/></Guard> }/>
                    <Route path=path!("/trash/:space") view=|| view! { <Guard><pages::trash::Trash/></Guard> }/>
                    <Route path=path!("/settings") view=|| view! { <Guard><pages::settings::Settings/></Guard> }/>
                </Routes>
            </Show>
            </Show>
            <crate::ui::transfers::TransferPanel/>
            <ToastStack/>
        </Router>
    }
}

/// Sends people who aren't signed in to the sign-in page.
#[component]
fn Guard(children: ChildrenFn) -> impl IntoView {
    let app = use_app();
    let children = StoredValue::new(children);
    view! {
        <Show when=move || app.account.get().is_some() fallback=|| view! { <Redirect path="/signin"/> }>
            {move || children.with_value(|c| c())}
        </Show>
    }
}

/// `/` goes to the personal space when signed in.
#[component]
fn Home() -> impl IntoView {
    let app = use_app();
    let target = LocalResource::new(move || {
        let app = app.clone();
        async move {
            if app.account.get_untracked().is_none() {
                return "/signin".to_string();
            }
            match app.client().spaces().await {
                Ok(s) => s.iter().find(|s| s.personal).map(|s| format!("/s/{}", s.id)).unwrap_or("/settings".into()),
                Err(_) => "/signin".into(),
            }
        }
    });
    view! {
        <Suspense fallback=|| view! { <Boot/> }>
            {move || target.get().map(|p| view! { <Redirect path=p/> })}
        </Suspense>
    }
}

/// The first thing on screen while the app starts and checks the log.
#[component]
fn Boot() -> impl IntoView {
    let i = use_i18n();
    view! {
        <div class="boot" role="status">
            <crate::ui::icons::I icon=crate::ui::icons::Icon::Seal class="boot-mark"/>
            <p class="muted">{move || i.t(K::Opening)}</p>
        </div>
    }
}

#[component]
fn NotFound() -> impl IntoView {
    let i = use_i18n();
    view! {
        <main class="notfound">
            <crate::ui::icons::I icon=crate::ui::icons::Icon::Seal class="boot-mark still"/>
            <h1>{move || i.t(K::NotFoundTitle)}</h1>
            <p class="muted">{move || i.t(K::NotFoundBody)}</p>
            <a class="button primary" href="/">{move || i.t(K::GoHome)}</a>
        </main>
    }
}
