use crate::app::use_app;
use crate::client::SignedIn;
use crate::i18n::{K, Lang, err_text, tr, use_i18n};
use crate::ui::icons::{I, Icon};
use crate::ui::{CodeBox, Field, Spinner};
use leptos::prelude::*;
use leptos_router::components::{A, Redirect};
use leptos_router::hooks::{use_navigate, use_query_map};

pub const MIN_PASSWORD: usize = 12;

#[component]
pub fn LangSwitch() -> impl IntoView {
    let i = use_i18n();
    view! {
        <button class="ghost lang-switch" lang=move || if i.lang.get() == Lang::En { "ar" } else { "en" }
            on:click=move |_| i.lang.update(|l| *l = if *l == Lang::En { Lang::Ar } else { Lang::En })>
            {move || if i.lang.get() == Lang::En { "العربية" } else { "English" }}
        </button>
    }
}

/// The calm two-part frame of every signed-out page.
#[component]
fn AuthShell(children: Children) -> impl IntoView {
    view! {
        <div class="auth">
            <aside class="auth-art" aria-hidden="true">
                <div class="brand"><I icon=Icon::Seal class="brand-mark"/><span translate="no">"Sealstone"</span></div>
                <SealArt/>
                <div class="auth-copy">
                    <p class="lead">{tr(K::Tagline)}</p>
                    <ul class="points">
                        <li><I icon=Icon::Key/>{tr(K::PointKeys)}</li>
                        <li><I icon=Icon::Pencil/>{tr(K::PointSigned)}</li>
                        <li><I icon=Icon::People/>{tr(K::PointWitness)}</li>
                    </ul>
                </div>
            </aside>
            <main class="auth-main">
                <div class="auth-top">
                    <div class="brand small-only"><I icon=Icon::Seal class="brand-mark"/><span translate="no">"Sealstone"</span></div>
                    <LangSwitch/>
                </div>
                <div class="auth-card">{children()}</div>
            </main>
        </div>
    }
}

/// Concentric rings pressed like a wax seal: the one decorative image.
#[component]
fn SealArt() -> impl IntoView {
    let rings = (0..7).map(|n| {
        let r = 46.0 + n as f64 * 22.0;
        let dash = format!("{} {}", 2.0 + n as f64, 6.0 + n as f64 * 1.5);
        view! { <circle cx="200" cy="200" r=r.to_string() stroke-dasharray=dash/> }
    });
    view! {
        <svg class="seal-art" viewBox="0 0 400 400" fill="none">
            <g class="rings">{rings.collect_view()}</g>
            <g transform="translate(200 200) scale(4.6) translate(-12 -12)">
                <path class="core" d="M12 2.8l1.9 1.4 2.3-.3 1 2.1 2.1 1-.3 2.3 1.4 1.9-1.4 1.9.3 2.3-2.1 1-1 2.1-2.3-.3L12 21.2l-1.9-1.4-2.3.3-1-2.1-2.1-1 .3-2.3L3.6 12l1.4-1.9-.3-2.3 2.1-1 1-2.1 2.3.3z"/>
                <circle class="inner" cx="12" cy="12" r="5.6"/>
                <path class="mark" d="M9.6 12.1l1.7 1.7 3.2-3.4"/>
            </g>
        </svg>
    }
}

fn friendly(i: crate::i18n::I18n, e: &crate::client::ClientError) -> String {
    err_text(i, e)
}

#[component]
pub fn SignIn() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    if app.account.get_untracked().is_some() {
        return view! { <Redirect path="/"/> }.into_any();
    }
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let navigate = use_navigate();
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let (u, p) = (username.get_untracked().trim().to_lowercase(), password.get_untracked());
        if u.is_empty() || p.is_empty() {
            error.set(Some(i.t(K::ErrBadCredentials).into()));
            return;
        }
        busy.set(true);
        error.set(None);
        let app = app.clone();
        let navigate = navigate.clone();
        leptos::task::spawn_local(async move {
            match app.client().sign_in(&u, &p).await {
                Ok(SignedIn::Ready(a)) => {
                    app.account.set(Some(a));
                    navigate("/", Default::default());
                }
                Ok(SignedIn::NeedsApproval { username }) => {
                    app.waiting.set(Some(username));
                    navigate("/new-device", Default::default());
                }
                Err(crate::client::ClientError::TrustConflict | crate::client::ClientError::Impersonation) => {}
                Err(e) => {
                    error.try_set(Some(friendly(i, &e)));
                    busy.try_set(false);
                }
            }
        });
    };
    view! {
        <AuthShell>
            <h1>{tr(K::SignInTitle)}</h1>
            <form on:submit=submit novalidate>
                <Field label=K::Username value=username autocomplete="username" autofocus=true ltr=true id="username"/>
                <Field label=K::Password value=password kind="password" autocomplete="current-password" id="password"
                    error=Signal::derive(move || error.get())/>
                <button class="primary block" type="submit" disabled=move || busy.get()>
                    {move || if busy.get() { view! { <Spinner/>{i.t(K::Unlocking)} }.into_any() } else { i.t(K::SignIn).into_any() }}
                </button>
                <p class="assure"><I icon=Icon::Lock/>{tr(K::PasswordStays)}</p>
            </form>
            <div class="auth-links">
                <A href="/recover">{tr(K::Forgot)}</A>
                <span>{tr(K::NewHere)}" "<A href="/signup">{tr(K::SignUp)}</A></span>
            </div>
        </AuthShell>
    }
    .into_any()
}

/// A quiet four-step bar under a new password, scored by the worker.
#[component]
pub fn Strength(password: RwSignal<String>, #[prop(into)] username: Signal<String>) -> impl IntoView {
    let app = use_app();
    let score = RwSignal::new(None::<(u8, bool)>);
    let seq = RwSignal::new(0u32);
    Effect::new(move |_| {
        let pw = password.get();
        let user = username.get();
        let n = seq.get_untracked() + 1;
        seq.set(n);
        if pw.is_empty() {
            score.set(None);
            return;
        }
        let app = app.clone();
        leptos::task::spawn_local(async move {
            // Wait for a pause in typing; drop answers that are out of date.
            gloo_timers::future::TimeoutFuture::new(180).await;
            if seq.try_get_untracked() != Some(n) {
                return;
            }
            let r = app.client().password_strength(&pw, &user).await;
            if seq.try_get_untracked() == Some(n) {
                score.try_set(Some(r));
            }
        });
    });
    let label = move || {
        score.get().map(|(s, _)| match s {
            0 => K::Strength0,
            1 => K::Strength1,
            2 => K::Strength2,
            3 => K::Strength3,
            _ => K::Strength4,
        })
    };
    let i = use_i18n();
    view! {
        <div class="strength" class:shown=move || score.get().is_some() aria-live="polite"
            data-score=move || score.get().map(|(s, _)| s.to_string()).unwrap_or_default()>
            <div class="strength-bar" aria-hidden="true"><span></span><span></span><span></span><span></span></div>
            <span class="strength-label">{move || label().map(|k| i.t(k)).unwrap_or("")}</span>
        </div>
    }
}

pub fn password_problem(i: crate::i18n::I18n, p: &str, repeat: &str) -> Option<String> {
    if p.chars().count() < MIN_PASSWORD {
        Some(i.t(K::PasswordShort).into())
    } else if p != repeat {
        Some(i.t(K::PasswordsDiffer).into())
    } else {
        None
    }
}

#[component]
pub fn SignUp() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    if app.account.get_untracked().is_some() {
        return view! { <Redirect path="/"/> }.into_any();
    }
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let repeat = RwSignal::new(String::new());
    let user_err = RwSignal::new(None::<String>);
    let pass_err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    // An invite link carries ?invite=…; otherwise the field appears if the server asks.
    let query = use_query_map();
    let invite = RwSignal::new(query.with_untracked(|q| q.get("invite")).unwrap_or_default());
    let need_invite = RwSignal::new(!invite.get_untracked().is_empty());
    let invite_err = RwSignal::new(None::<String>);
    let navigate = use_navigate();
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        invite_err.set(None);
        let inv = invite.get_untracked();
        let u = username.get_untracked().trim().to_string();
        let p = password.get_untracked();
        user_err.set(None);
        pass_err.set(password_problem(i, &p, &repeat.get_untracked()));
        if let Err(e) = crate::client::fake::check_username(&u) {
            user_err.set(Some(friendly(i, &e)));
        }
        if user_err.get_untracked().is_some() || pass_err.get_untracked().is_some() {
            return;
        }
        busy.set(true);
        let app = app.clone();
        let navigate = navigate.clone();
        leptos::task::spawn_local(async move {
            let inv = Some(inv.trim()).filter(|v| !v.is_empty());
            match app.client().create_account(&u, &p, inv).await {
                Ok((acct, code, group)) => {
                    app.pending_code.set(Some((code, group)));
                    app.account.set(Some(acct));
                    navigate("/recovery-code", Default::default());
                }
                Err(e) => {
                    let msg = friendly(i, &e);
                    match e {
                        crate::client::ClientError::UsernameTaken | crate::client::ClientError::BadUsername => {
                            user_err.try_set(Some(msg));
                        }
                        crate::client::ClientError::InviteNeeded => {
                            need_invite.try_set(true);
                            invite_err.try_set(Some(msg));
                        }
                        _ => {
                            pass_err.try_set(Some(msg));
                        }
                    }
                    busy.try_set(false);
                }
            }
        });
    };
    view! {
        <AuthShell>
            <h1>{tr(K::SignUpTitle)}</h1>
            <form on:submit=submit novalidate>
                <Field label=K::Username value=username hint=K::UsernameHint autocomplete="username" autofocus=true ltr=true
                    id="username" error=Signal::derive(move || user_err.get())/>
                <Field label=K::Password value=password kind="password" hint=K::PasswordHint autocomplete="new-password" id="password"/>
                <Strength password=password username=Signal::derive(move || username.get())/>
                <Field label=K::RepeatPassword value=repeat kind="password" autocomplete="new-password" id="repeat"
                    error=Signal::derive(move || pass_err.get())/>
                <Show when=move || need_invite.get()>
                    <Field label=K::InviteCode value=invite hint=K::InviteHint ltr=true mono=true autocomplete="off" id="invite"
                        error=Signal::derive(move || invite_err.get())/>
                </Show>
                <button class="primary block" type="submit" disabled=move || busy.get()>
                    {move || if busy.get() { view! { <Spinner/>{i.t(K::Creating)} }.into_any() } else { i.t(K::SignUp).into_any() }}
                </button>
                <p class="assure"><I icon=Icon::Lock/>{tr(K::PasswordStays)}</p>
            </form>
            <div class="auth-links">
                <span>{tr(K::HaveAccount)}" "<A href="/signin">{tr(K::SignIn)}</A></span>
            </div>
        </AuthShell>
    }
    .into_any()
}

/// Shown once after sign-up or recovery.
#[component]
pub fn ShowRecoveryCode() -> impl IntoView {
    let app = use_app();
    let Some((code, group)) = app.pending_code.get_untracked() else {
        return view! { <Redirect path="/"/> }.into_any();
    };
    let navigate = use_navigate();
    let done = {
        let app = app.clone();
        Callback::new(move |_| {
            app.pending_code.set(None);
            navigate("/", Default::default());
        })
    };
    view! {
        <AuthShell>
            <RecoveryCodePanel code=code username=app.account.get_untracked().map(|a| a.username).unwrap_or_default() group=group on_done=done/>
        </AuthShell>
    }
    .into_any()
}

/// The code, ways to keep it, then one group typed back to show it was
/// kept (the core requires this step).
#[component]
pub fn RecoveryCodePanel(code: String, username: String, group: u8, on_done: Callback<()>) -> impl IntoView {
    let i = use_i18n();
    let app = use_app();
    let copied = RwSignal::new(false);
    let saved = RwSignal::new(false);
    let checking = RwSignal::new(false);
    let typed = RwSignal::new(String::new());
    let wrong = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let c1 = code.clone();
    let copy = move |_| {
        if let Some(w) = web_sys::window() {
            let _ = w.navigator().clipboard().write_text(&c1);
            copied.set(true);
            // Don't leave the code on the clipboard (REV-19).
            leptos::task::spawn_local(async move {
                gloo_timers::future::TimeoutFuture::new(60_000).await;
                if let Some(w) = web_sys::window() {
                    let _ = w.navigator().clipboard().write_text("");
                }
            });
        }
    };
    let c2 = code.clone();
    let download = move |_| {
        let body =
            format!("{}\n\n{}: {}\n{}: {}\n\n{}\n", i.t(K::RecoveryFileHead), i.t(K::Username), username, i.t(K::RecoveryCode), c2, i.t(K::RecoveryFileNote));
        crate::pages::save_bytes(body.as_bytes(), "sealstone-recovery-code.txt", "text/plain;charset=utf-8");
    };
    let check = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        let app = app.clone();
        leptos::task::spawn_local(async move {
            let ok = app.client().confirm_code(group, &typed.get_untracked()).await;
            busy.try_set(false);
            if ok {
                on_done.run(());
            } else {
                wrong.try_set(Some(i.t(K::GroupWrong).into()));
            }
        });
    };
    let ordinal = move || crate::i18n::digits(i.lang.get(), &group.to_string());
    view! {
        <div class="recovery">
            <Show when=move || !checking.get() fallback=move || view! {
                <div class="recovery-icon"><I icon=Icon::Check/></div>
                <h1>{tr(K::ConfirmTitle)}</h1>
                <p class="muted">{move || i.f(K::ConfirmBody, &[&ordinal()])}</p>
                <form on:submit=check.clone() novalidate>
                    <Field label=K::GroupLabel value=typed ltr=true mono=true autocomplete="off" autofocus=true id="group"
                        error=Signal::derive(move || wrong.get())/>
                    <div class="actions">
                        <button type="button" class="secondary" on:click=move |_| { checking.set(false); wrong.set(None); }>{tr(K::Back)}</button>
                        <button type="submit" class="primary" disabled=move || busy.get() || typed.get().trim().is_empty()>{tr(K::Continue)}</button>
                    </div>
                </form>
            }>
                <div class="recovery-icon"><I icon=Icon::Key/></div>
                <h1>{tr(K::RecoveryTitle)}</h1>
                <p class="muted">{tr(K::RecoveryBody)}</p>
                <CodeBox code=code.clone() highlight=0/>
                <div class="hstack">
                    <button class="secondary" on:click=copy.clone()>
                        {move || if copied.get() { view! { <I icon=Icon::Check/>{i.t(K::Copied)} }.into_any() }
                                 else { view! { <I icon=Icon::Copy/>{i.t(K::Copy)} }.into_any() }}
                    </button>
                    <button class="secondary" on:click=download.clone()><I icon=Icon::Download/>{tr(K::DownloadFile)}</button>
                </div>
                <label class="check">
                    <input type="checkbox" prop:checked=move || saved.get() on:change=move |e| saved.set(event_target_checked(&e))/>
                    <span>{tr(K::SavedCheck)}</span>
                </label>
                <button class="primary block" disabled=move || !saved.get() on:click=move |_| checking.set(true)>{tr(K::Continue)}</button>
            </Show>
        </div>
    }
}

#[component]
pub fn Recover() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let query = use_query_map();
    let username = RwSignal::new(query.with_untracked(|q| q.get("u")).unwrap_or_default());
    let code = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let repeat = RwSignal::new(String::new());
    let code_err = RwSignal::new(None::<String>);
    let pass_err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    // Off by default: recovery usually means a device was lost, and a lost
    // device shouldn't keep working (best practice at Apple and 1Password).
    let keep = RwSignal::new(false);
    let navigate = use_navigate();
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let u = username.get_untracked().trim().to_lowercase();
        let c = code.get_untracked();
        let p = password.get_untracked();
        code_err.set(None);
        pass_err.set(password_problem(i, &p, &repeat.get_untracked()));
        if pass_err.get_untracked().is_some() {
            return;
        }
        busy.set(true);
        let app = app.clone();
        let navigate = navigate.clone();
        leptos::task::spawn_local(async move {
            match app.client().recover(&u, &c, &p, keep.get_untracked()).await {
                Ok((acct, fresh, group)) => {
                    app.pending_code.set(Some((fresh, group)));
                    app.account.set(Some(acct));
                    navigate("/recovery-code", Default::default());
                }
                Err(e) => {
                    code_err.try_set(Some(friendly(i, &e)));
                    busy.try_set(false);
                }
            }
        });
    };
    view! {
        <AuthShell>
            <h1>{tr(K::RecoverTitle)}</h1>
            <p class="muted">{tr(K::RecoverBody)}</p>
            <form on:submit=submit novalidate>
                <Field label=K::Username value=username autocomplete="username" autofocus=true ltr=true id="username"/>
                <Field label=K::RecoveryCode value=code ltr=true mono=true autocomplete="off" id="code"
                    error=Signal::derive(move || code_err.get())/>
                <Field label=K::NewPassword value=password kind="password" hint=K::PasswordHint autocomplete="new-password" id="password"/>
                <Strength password=password username=Signal::derive(move || username.get())/>
                <Field label=K::RepeatPassword value=repeat kind="password" autocomplete="new-password" id="repeat"
                    error=Signal::derive(move || pass_err.get())/>
                <label class="check">
                    <input type="checkbox" prop:checked=move || keep.get() on:change=move |e| keep.set(event_target_checked(&e))/>
                    <span>{tr(K::KeepDevices)}<span class="muted small block">{tr(K::KeepDevicesHint)}</span></span>
                </label>
                <button class="primary block" type="submit" disabled=move || busy.get()>
                    {move || if busy.get() { view! { <Spinner/>{i.t(K::Unlocking)} }.into_any() } else { i.t(K::RecoverButton).into_any() }}
                </button>
            </form>
            <div class="auth-links"><A href="/signin">{tr(K::BackToSignIn)}</A></div>
        </AuthShell>
    }
}
