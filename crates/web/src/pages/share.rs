//! Who is in a space: add by username (identity proven first), change
//! roles, remove (with an honest note about what removal can't undo).

use crate::app::use_app;
use crate::client::{ClientError, Item, Member, Person, Role, Space};
use crate::i18n::{K, err_key, err_text, tr, use_i18n};
use crate::ui::icons::{I, Icon};
use crate::ui::{SafetyDigits, Spinner, Toasts};
use leptos::prelude::*;

fn role_key(r: Role) -> K {
    match r {
        Role::Owner => K::Owner,
        Role::Editor => K::Editor,
        Role::Viewer => K::Viewer,
    }
}

/// What each role may do, in one line under the role picker.
fn role_help(r: Role) -> K {
    match r {
        Role::Owner => K::OwnerHelp,
        Role::Editor => K::EditorHelp,
        Role::Viewer => K::ViewerHelp,
    }
}

fn role_code(r: Role) -> &'static str {
    match r {
        Role::Owner => "owner",
        Role::Editor => "editor",
        Role::Viewer => "viewer",
    }
}

fn role_from(s: &str) -> Role {
    match s {
        "owner" => Role::Owner,
        "viewer" => Role::Viewer,
        _ => Role::Editor,
    }
}

/// Who has a shared item, or (with `item`, an item of your own files not
/// shared yet) who to share it with: the first person added shares it.
#[component]
pub fn People(space: Space, #[prop(optional)] item: Option<Item>, on_close: Callback<()>) -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let _ = on_close;
    // Not shared yet: nobody to list, and adding someone shares it.
    let unshared = RwSignal::new(item.filter(|_| space.personal));
    if space.personal && unshared.get_untracked().is_none() {
        return view! { <p class="muted">{tr(K::PersonalNoShare)}</p> }.into_any();
    }
    let owner = space.personal || space.your_role == Role::Owner;
    let sid = RwSignal::new(space.id.clone());
    let reload = RwSignal::new(0u32);
    let members = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            let sid = sid.get();
            let first = unshared.get().is_some();
            reload.track();
            async move { if first { Ok(vec![]) } else { app.client().members(&sid).await } }
        })
    };

    // Adding: look the person up (the core checks their identity's
    // inclusion proof), show who it is, then add.
    let who = RwSignal::new(String::new());
    let role = RwSignal::new(Role::Editor);
    let found = RwSignal::new(None::<Person>);
    let add_err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let lookup = {
        let app = app.clone();
        move |ev: leptos::ev::SubmitEvent| {
            ev.prevent_default();
            let u = who.get_untracked().trim().trim_start_matches('@').to_lowercase();
            if u.is_empty() || busy.get_untracked() {
                return;
            }
            busy.set(true);
            add_err.set(None);
            found.set(None);
            let app = app.clone();
            leptos::task::spawn_local(async move {
                match app.client().find_person(&u).await {
                    Ok(p) => {
                        found.try_set(Some(p));
                    }
                    Err(e) => {
                        add_err.try_set(Some(err_text(i, &e)));
                    }
                }
                busy.try_set(false);
            });
        }
    };
    let confirm_add = {
        let app = app.clone();
        move |_| {
            let Some(p) = found.get_untracked() else { return };
            busy.set(true);
            let app = app.clone();
            let sid_now = sid.get_untracked();
            leptos::task::spawn_local(async move {
                let r = match unshared.get_untracked() {
                    Some(it) => app.client().share_item(&it, &p.username, role.get_untracked()).await.map(|sp| {
                        sid.try_set(sp.id);
                        unshared.try_set(None);
                    }),
                    None => app.client().add_member(&sid_now, &p.username, role.get_untracked()).await,
                };
                match r {
                    Ok(()) => {
                        found.try_set(None);
                        who.try_set(String::new());
                        reload.try_update(|n| *n += 1);
                        app.changed();
                    }
                    Err(e) => {
                        add_err.try_set(Some(err_text(i, &e)));
                    }
                }
                busy.try_set(false);
            });
        }
    };

    let removing = RwSignal::new(None::<Member>);
    // The question appears under the list: bring it into view and put focus
    // on Cancel, the safe answer.
    let confirm_box = NodeRef::<leptos::html::Div>::new();
    Effect::new(move |_| {
        if let Some(el) = confirm_box.get() {
            el.scroll_into_view();
            if let Some(b) = el.query_selector("button.secondary").ok().flatten() {
                if let Ok(b) = wasm_bindgen::JsCast::dyn_into::<web_sys::HtmlElement>(b) {
                    let _ = b.focus();
                }
            }
        }
    });
    let do_remove = {
        let app = app.clone();
        move |_| {
            let Some(m) = removing.get_untracked() else { return };
            let app = app.clone();
            let sid = sid.get_untracked();
            leptos::task::spawn_local(async move {
                match app.client().remove_member(&sid, &m.username).await {
                    Ok(()) => {
                        removing.try_set(None);
                        reload.try_update(|n| *n += 1);
                        app.changed();
                    }
                    Err(e) => {
                        removing.try_set(None);
                        toasts.push(err_text(i, &e), true);
                    }
                }
            });
        }
    };
    let set_role = {
        let app = app.clone();
        move |username: String, r: Role| {
            let app = app.clone();
            let sid = sid.get_untracked();
            leptos::task::spawn_local(async move {
                if let Err(e) = app.client().change_role(&sid, &username, r).await {
                    let k = if e == ClientError::NotAllowed { K::LastOwner } else { err_key(&e) };
                    toasts.push(i.t(k).into(), true);
                }
                reload.try_update(|n| *n += 1);
                app.changed();
            });
        }
    };
    let set_role = StoredValue::new(set_role);

    view! {
        <div class="people">
            {owner.then(|| view! {
                <form class="add-person" on:submit=lookup>
                    <label for="add-who" class="label">{tr(K::AddPerson)}</label>
                    <div class="hstack">
                        <input id="add-who" dir="ltr" autocomplete="off" spellcheck="false" autocapitalize="off"
                            placeholder=move || i.t(K::UsernamePlaceholder) aria-describedby="add-who-hint"
                            prop:value=move || who.get() on:input=move |e| { who.set(event_target_value(&e)); found.set(None); }/>
                        <select aria-label=move || i.t(K::Role) on:change=move |e| role.set(role_from(&event_target_value(&e)))>
                            <option value="editor" selected=true>{tr(K::Editor)}</option>
                            <option value="viewer">{tr(K::Viewer)}</option>
                            <option value="owner">{tr(K::Owner)}</option>
                        </select>
                        <button type="submit" class="secondary" disabled=move || busy.get() || who.get().trim().is_empty()>
                            {move || if busy.get() && found.get().is_none() { view! { <Spinner/> }.into_any() } else { i.t(K::Add).into_any() }}
                        </button>
                    </div>
                    <p class="hint" id="add-who-hint">{move || i.t(role_help(role.get()))}</p>
                    <Show when=move || add_err.get().is_some()>
                        <p class="error-text" role="alert">{move || add_err.get().unwrap_or_default()}</p>
                    </Show>
                    {move || found.get().map(|p| view! {
                        <div class="found">
                            <div class="found-head">
                                <span class="avatar">{p.username.chars().next().map(|c| c.to_ascii_uppercase().to_string()).unwrap_or_default()}</span>
                                <div>
                                    <p class="strong" dir="ltr">{p.username.clone()}</p>
                                    <p class="proven"><I icon=Icon::Seal/>{tr(K::IdentityProven)}</p>
                                </div>
                            </div>
                            <details>
                                <summary>{tr(K::SafetyNumber)}</summary>
                                <SafetyDigits number=p.safety_number.clone()/>
                                <p class="muted small">{i.f(K::CompareHint, &[&p.username])}</p>
                            </details>
                            <p class="muted small">{tr(K::AddNote)}</p>
                            <div class="actions">
                                <button type="button" class="secondary" on:click=move |_| found.set(None)>{tr(K::Cancel)}</button>
                                <button type="button" class="primary" disabled=move || busy.get() on:click=confirm_add.clone()>
                                    {move || format!("{} · {}", i.t(K::Add), i.t(role_key(role.get())))}
                                </button>
                            </div>
                        </div>
                    })}
                </form>
            })}
            {(!owner).then(|| view! { <p class="muted small">{tr(K::OnlyOwners)}</p> })}
            <Show when=move || unshared.get().is_some()>
                <p class="muted small share-first">{move || i.f(K::ShareFirstNote, &[&unshared.get().map(|it| it.name).unwrap_or_default()])}</p>
            </Show>
            <Suspense fallback=|| view! { <crate::ui::SkeletonRows rows=2/> }>
                {move || members.get().map(|r| match r {
                    Err(e) => view! { <crate::ui::ErrorState text=err_text(i, &e) retry=Callback::new(move |_| reload.update(|n| *n += 1))/> }.into_any(),
                    Ok(list) => view! {
                        <ul class="member-list">
                            {list.into_iter().map(|m| {
                                let name = m.username.clone();
                                let n2 = name.clone();
                                let mm = m.clone();
                                view! {
                                    <li>
                                        <span class="avatar">{name.chars().next().map(|c| c.to_ascii_uppercase().to_string()).unwrap_or_default()}</span>
                                        <div class="member-who">
                                            <p class="strong"><bdi dir="ltr">{name.clone()}</bdi>{m.you.then(|| view! { <span class="tag">{tr(K::You)}</span> })}</p>
                                            <details>
                                                <summary class="small">{tr(K::SafetyNumber)}</summary>
                                                <SafetyDigits number=m.safety_number.clone()/>
                                            </details>
                                        </div>
                                        {if owner && !m.you {
                                            view! {
                                                <select aria-label={let n = n2.clone(); move || format!("{} · {}", i.t(K::Role), n)}
                                                    on:change={let n = n2.clone(); move |e| set_role.with_value(|f| f(n.clone(), role_from(&event_target_value(&e))))}>
                                                    {[Role::Owner, Role::Editor, Role::Viewer].into_iter().map(|r| view! {
                                                        <option value=role_code(r) selected=r == m.role>{tr(role_key(r))}</option>
                                                    }).collect_view()}
                                                </select>
                                                <button class="ghost icon-only" aria-label={let n = mm.username.clone(); move || format!("{} {}", i.t(K::Remove), n)}
                                                    on:click={let mm = mm.clone(); move |_| removing.set(Some(mm.clone()))}><I icon=Icon::Close/></button>
                                            }.into_any()
                                        } else {
                                            view! { <span class="role muted">{tr(role_key(m.role))}</span> }.into_any()
                                        }}
                                    </li>
                                }
                            }).collect_view()}
                        </ul>
                    }.into_any(),
                })}
            </Suspense>
            {move || removing.get().map(|m| view! {
                <div class="confirm" role="alertdialog" aria-labelledby="rm-title" node_ref=confirm_box>
                    <p class="strong" id="rm-title">{i.f(K::RemoveTitle, &[&m.username])}</p>
                    <p class="muted">{tr(K::RemoveBody)}</p>
                    <div class="actions">
                        <button class="secondary" on:click=move |_| removing.set(None)>{tr(K::Cancel)}</button>
                        <button class="danger-solid" on:click=do_remove.clone()>{tr(K::Remove)}</button>
                    </div>
                </div>
            })}
        </div>
    }
    .into_any()
}
