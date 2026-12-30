use super::auth::{RecoveryCodePanel, password_problem};
use super::shell::Shell;
use crate::app::{Theme, use_app};
use crate::i18n::{K, Lang, err_text, tr, use_i18n, when};
use crate::ui::icons::{I, Icon};
use crate::ui::{Field, Modal, SafetyDigits, Spinner, Toasts};
use leptos::prelude::*;
use leptos_router::components::A;

#[component]
pub fn Settings() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let acct = app.account.get_untracked();
    view! {
        <Shell>
            <section class="settings">
                <header class="toolbar"><h1 class="crumb-current">{tr(K::Settings)}</h1></header>
                <div class="settings-body">
                    <section class="card">
                        <h2>{tr(K::Account)}</h2>
                        <p class="strong" dir="ltr">{acct.as_ref().map(|a| a.username.clone())}</p>
                        <h3>{tr(K::YourSafety)}</h3>
                        <p class="muted">{tr(K::YourSafetyHelp)}</p>
                        {acct.map(|a| view! { <SafetyDigits number=a.safety_number/> })}
                    </section>
                    <HeldCard/>
                    <KeyChanges/>
                    <Devices/>
                    <Sessions/>
                    <PasswordCard/>
                    <RecoveryCard/>
                    <NewKeysCard/>
                    <section class="card">
                        <h2>{tr(K::Appearance)}</h2>
                        <div class="segmented" role="radiogroup" aria-label=move || i.t(K::Appearance)>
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
                </div>
            </section>
        </Shell>
    }
}

#[component]
fn Devices() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let reload = RwSignal::new(0u32);
    let removing = RwSignal::new(None::<crate::client::Device>);
    let list = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            reload.track();
            async move { app.client().devices().await }
        })
    };
    let password = RwSignal::new(String::new());
    let pw_err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    Effect::new(move |_| {
        if removing.get().is_none() {
            password.set(String::new());
            pw_err.set(None);
        }
    });
    let remove = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let Some(d) = removing.get_untracked() else { return };
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        let app = app.clone();
        leptos::task::spawn_local(async move {
            match app.client().remove_device(&d.id, &password.get_untracked()).await {
                Ok(()) => {
                    toasts.push(i.f(K::DeviceRemoved, &[&d.name]), false);
                    removing.try_set(None);
                    reload.try_update(|n| *n += 1);
                    app.changed();
                }
                Err(crate::client::ClientError::BadCredentials) => {
                    pw_err.try_set(Some(i.t(K::ErrWrongPassword).into()));
                }
                Err(e) => {
                    toasts.push(err_text(i, &e), true);
                    removing.try_set(None);
                }
            }
            busy.try_set(false);
        });
    };
    view! {
        <section class="card" id="devices">
            <h2>{tr(K::Devices)}</h2>
            <p class="muted">{tr(K::DevicesHelp)}</p>
            <Suspense fallback=|| view! { <Spinner/> }>
                {move || list.get().map(|r| match r {
                    Err(e) => view! { <p class="error-text">{err_text(i, &e)}</p> }.into_any(),
                    Ok(v) => view! {
                        <ul class="session-list">
                            {v.into_iter().map(|d| {
                                let dd = d.clone();
                                view! {
                                    <li>
                                        <span class="row-icon"><I icon=Icon::Key/></span>
                                        <div>
                                            <p class="strong">{d.name.clone()}{d.this_one.then(|| view! { <span class="tag">{tr(K::ThisBrowser)}</span> })}{d.new_here.then(|| view! { <span class="tag warn">{tr(K::NewTag)}</span> })}</p>
                                            {d.new_here.then(|| view! { <p class="small warn-text">{tr(K::NewDeviceNote)}</p> })}
                                            <p class="muted small">{move || format!("{} · {}", i.f(K::Added, &[&when(i.lang.get(), d.added)]), i.f(K::LastActive, &[&when(i.lang.get(), d.last_seen)]))}</p>
                                        </div>
                                        {(!d.this_one).then(|| view! {
                                            <button class="secondary small" on:click=move |_| removing.set(Some(dd.clone()))>{tr(K::Remove)}</button>
                                        })}
                                    </li>
                                }
                            }).collect_view()}
                        </ul>
                    }.into_any(),
                })}
            </Suspense>
            {move || removing.get().map(|d| view! {
                <div class="confirm" role="alertdialog">
                    <p class="strong">{i.f(K::RemoveDeviceTitle, &[&d.name])}</p>
                    <p class="muted">{tr(K::RemoveDeviceBody)}</p>
                    <form on:submit=remove.clone() class="narrow">
                        <Field label=K::Password value=password kind="password" autocomplete="current-password" id="rd-pw" autofocus=true
                            error=Signal::derive(move || pw_err.get())/>
                        <div class="actions">
                            <button type="button" class="secondary" on:click=move |_| removing.set(None)>{tr(K::Cancel)}</button>
                            <button type="submit" class="danger-solid" disabled=move || busy.get() || password.get().is_empty()>
                                {move || if busy.get() { view! { <Spinner/>{i.t(K::Remove)} }.into_any() } else { i.t(K::Remove).into_any() }}
                            </button>
                        </div>
                    </form>
                </div>
            })}
            <A href="/approve" attr:class="button secondary"><I icon=Icon::Plus/>{tr(K::ApproveNew)}</A>
        </section>
    }
}

#[component]
fn Sessions() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let reload = RwSignal::new(0u32);
    let list = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            reload.track();
            async move { app.client().sessions().await }
        })
    };
    let end = move |id: String| {
        let app = app.clone();
        leptos::task::spawn_local(async move {
            if let Err(e) = app.client().end_session(&id).await {
                toasts.push(err_text(i, &e), true);
            }
            reload.try_update(|n| *n += 1);
        });
    };
    let end = StoredValue::new(end);
    view! {
        <section class="card">
            <h2>{tr(K::Sessions)}</h2>
            <p class="muted">{tr(K::SessionsHelp)}</p>
            <Suspense fallback=|| view! { <Spinner/> }>
                {move || list.get().map(|r| match r {
                    Err(e) => view! { <p class="error-text">{err_text(i, &e)}</p> }.into_any(),
                    Ok(v) => view! {
                        <ul class="session-list">
                            {v.into_iter().map(|s| {
                                let id = s.id.clone();
                                view! {
                                    <li>
                                        <span class="row-icon"><I icon=Icon::Lock/></span>
                                        <div>
                                            <p class="strong">{if s.this_one { format!("{} · {}", i.t(K::ThisBrowser), super::agent::label(&s.label)) } else { super::agent::label(&s.label) }}</p>
                                            <p class="muted small">{i.f(K::LastActive, &[&when(i.lang.get(), s.last_seen)])}</p>
                                        </div>
                                        {(!s.this_one).then(|| view! {
                                            <button class="secondary small" on:click=move |_| end.with_value(|f| f(id.clone()))>{tr(K::SignOutThere)}</button>
                                        })}
                                    </li>
                                }
                            }).collect_view()}
                        </ul>
                    }.into_any(),
                })}
            </Suspense>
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
        <section class="card">
            <h2>{tr(K::ChangePassword)}</h2>
            <p class="muted">{tr(K::ChangePasswordHelp)}</p>
            <form on:submit=submit class="narrow">
                <Field label=K::CurrentPassword value=old kind="password" autocomplete="current-password" id="pw-old"
                    error=Signal::derive(move || old_err.get())/>
                <Field label=K::NewPassword value=new kind="password" hint=K::PasswordHint autocomplete="new-password" id="pw-new"/>
                <super::auth::Strength password=new username=Signal::derive(move || me.clone())/>
                <Field label=K::RepeatPassword value=repeat kind="password" autocomplete="new-password" id="pw-repeat"
                    error=Signal::derive(move || new_err.get())/>
                <button class="secondary" type="submit" disabled=move || busy.get()>{tr(K::ChangePassword)}</button>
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
        <section class="card">
            <h2>{tr(K::Recovery)}</h2>
            <p class="muted">{tr(K::RecoveryHelp)}</p>
            <button class="secondary" on:click=move |_| open.set(true)><I icon=Icon::Key/>{tr(K::MakeNewCode)}</button>
            <Modal open=open title=Signal::derive(move || i.t(K::MakeNewCode).to_string())>
                {
                    let username = username.clone();
                    let submit = submit.clone();
                    move || match code.get() {
                        None => view! {
                            <form on:submit=submit.clone()>
                                <p class="muted">{tr(K::ConfirmWithPassword)}</p>
                                <Field label=K::RecoveryCode value=current ltr=true mono=true autocomplete="off" id="rc-current"/>
                                <Field label=K::Password value=password kind="password" autocomplete="current-password" id="rc-pw"
                                    error=Signal::derive(move || error.get())/>
                                <div class="actions">
                                    <button type="button" class="secondary" on:click=move |_| open.set(false)>{tr(K::Cancel)}</button>
                                    <button type="submit" class="primary" disabled=move || busy.get() || password.get().is_empty() || current.get().is_empty()>{tr(K::Continue)}</button>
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
            password.set(String::new());
            error.set(None);
        }
    });
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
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
    };
    view! {
        <section class="card">
            <h2>{tr(K::NewKeys)}</h2>
            <p class="muted">{tr(K::NewKeysHelp)}</p>
            <button class="secondary" on:click=move |_| open.set(true)><I icon=Icon::Key/>{tr(K::MakeNewKeys)}</button>
            <Modal open=open title=Signal::derive(move || i.t(K::MakeNewKeys).to_string())>
                {let submit = submit.clone(); move || view! {
                <form on:submit=submit.clone()>
                    <p class="muted">{tr(K::NewKeysBody)}</p>
                    <Field label=K::Password value=password kind="password" autocomplete="current-password" id="nk-pw"
                        error=Signal::derive(move || error.get())/>
                    <div class="actions">
                        <button type="button" class="secondary" on:click=move |_| open.set(false)>{tr(K::Cancel)}</button>
                        <button type="submit" class="primary" disabled=move || busy.get() || password.get().is_empty()>
                            {move || if busy.get() { view! { <Spinner/>{i.t(K::MakeNewKeys)} }.into_any() } else { i.t(K::MakeNewKeys).into_any() }}
                        </button>
                    </div>
                </form>
                }}
            </Modal>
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
