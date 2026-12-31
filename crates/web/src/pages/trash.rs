//! A space's trash: items deleted by anyone in the space, until someone
//! restores them or deletes them for good.

use super::shell::Shell;
use crate::app::use_app;
use crate::client::{ClientError, Item, ItemKind, Role};
use crate::i18n::{K, err_text, tr, use_i18n, when};
use crate::ui::icons::{I, Icon, file_kind};
use crate::ui::{EmptyState, ErrorState, Modal, SkeletonRows, Toasts, human_size};
use leptos::prelude::*;
use leptos_router::components::A;
use leptos_router::hooks::use_params_map;

#[derive(Clone)]
enum Ask {
    None,
    Purge(Item),
    Empty(Vec<Item>),
}

#[component]
pub fn Trash() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let params = use_params_map();
    let space = Memo::new(move |_| params.with(|p| p.get("space").unwrap_or_default()));
    let ask = RwSignal::new(Ask::None);
    let busy = RwSignal::new(false);

    let spaces = app.spaces;
    let info = Signal::derive(move || {
        let s = space.get();
        spaces.with(|v| v.as_ref().and_then(|v| v.iter().find(|x| x.id == s).cloned()))
    });
    let can_write = Signal::derive(move || info.get().is_some_and(|s| s.your_role != Role::Viewer));
    let title = Signal::derive(move || info.get().map(|s| if s.personal { i.t(K::MyFiles).to_string() } else { s.name }).unwrap_or_default());
    let items = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            let s = space.get();
            app.changes.track();
            async move { app.client().trashed(&s).await }
        })
    };

    let restore = {
        let app = app.clone();
        move |item: Item| {
            let app = app.clone();
            leptos::task::spawn_local(async move {
                match app.client().restore(&item).await {
                    Ok(()) => {
                        toasts.push(i.f(K::Restored, &[&item.name]), false);
                        app.changed();
                    }
                    Err(ClientError::NameTaken) => {
                        toasts.push(i.f(K::RestoreNameTaken, &[&item.name]), true);
                    }
                    Err(e) => {
                        toasts.push(err_text(i, &e), true);
                    }
                }
            });
        }
    };
    let restore = StoredValue::new(restore);
    // Everything back where it was. Items whose name is taken stay in the
    // trash and are counted in the note.
    let restore_all = {
        let app = app.clone();
        move |_| {
            let Some(Ok(list)) = items.get_untracked() else { return };
            busy.set(true);
            let app = app.clone();
            leptos::task::spawn_local(async move {
                let (mut done, mut taken) = (0usize, 0usize);
                for it in &list {
                    match app.client().restore(it).await {
                        Ok(()) => done += 1,
                        Err(ClientError::NameTaken) => taken += 1,
                        Err(e) => {
                            toasts.push(err_text(i, &e), true);
                            break;
                        }
                    }
                }
                busy.try_set(false);
                if done > 0 {
                    toasts.push(i.f(K::RestoredMany, &[&crate::i18n::digits(i.lang.get_untracked(), &done.to_string())]), false);
                }
                if taken > 0 {
                    toasts.push(i.f(K::RestoreSomeTaken, &[&crate::i18n::digits(i.lang.get_untracked(), &taken.to_string())]), true);
                }
                app.changed();
            });
        }
    };
    let confirm = {
        let app = app.clone();
        move |_| {
            let list = match ask.get_untracked() {
                Ask::Purge(it) => vec![it],
                Ask::Empty(v) => v,
                Ask::None => return,
            };
            busy.set(true);
            let app = app.clone();
            leptos::task::spawn_local(async move {
                for it in list {
                    if let Err(e) = app.client().purge(&it).await {
                        toasts.push(err_text(i, &e), true);
                        break;
                    }
                }
                busy.try_set(false);
                ask.try_set(Ask::None);
                app.changed();
            });
        }
    };
    let back = move || format!("/s/{}", space.get());
    // The dialog is open while there's a question; closing it drops the question.
    let open = RwSignal::new(false);
    Effect::new(move |_| {
        let want = !matches!(ask.get(), Ask::None);
        if open.get_untracked() != want {
            open.set(want);
        }
    });
    Effect::new(move |_| {
        if !open.get() && !matches!(ask.get_untracked(), Ask::None) {
            ask.set(Ask::None);
        }
    });
    let head = Signal::derive(move || match ask.get() {
        Ask::None => String::new(),
        Ask::Purge(it) => i.f(K::PurgeTitle, &[&it.name]),
        Ask::Empty(_) => i.t(K::EmptyTrashTitle).to_string(),
    });
    let body = move || match ask.get() {
        Ask::None => String::new(),
        Ask::Purge(_) => i.t(K::PurgeBody).to_string(),
        Ask::Empty(v) => i.f(K::EmptyTrashBody, &[&crate::i18n::digits(i.lang.get(), &v.len().to_string())]),
    };

    view! {
        <Shell>
            <section class="drive trash">
                <header class="toolbar">
                    <nav class="crumbs" aria-label="Breadcrumb">
                        <A href=back attr:class="crumb">{move || title.get()}</A>
                        <I icon=Icon::ChevronEnd class="sep"/>
                        <h1 class="crumb-current">{tr(K::Trash)}</h1>
                    </nav>
                    <div class="toolbar-actions">
                        <Show when=move || { can_write.get() && items.get().is_some_and(|r| r.as_ref().is_ok_and(|v| v.len() > 1)) }>
                            <button class="secondary" disabled=move || busy.get() on:click=restore_all.clone()>
                                <I icon=Icon::Restore/><span class="btn-label">{tr(K::RestoreAll)}</span>
                            </button>
                        </Show>
                        <Show when=move || can_write.get() && items.get().is_some_and(|r| r.as_ref().is_ok_and(|v| !v.is_empty()))>
                            <button class="secondary danger-text" on:click=move |_| {
                                if let Some(Ok(v)) = items.get_untracked() { ask.set(Ask::Empty(v)) }
                            }><I icon=Icon::Trash/><span class="btn-label">{tr(K::EmptyTrash)}</span></button>
                        </Show>
                    </div>
                </header>
                <div class="content">
                    <div class="listing">
                        <Suspense fallback=|| view! { <SkeletonRows rows=4/> }>
                            {move || items.get().map(|r| match r {
                                Err(e) => view! { <ErrorState text=err_text(i, &e) retry=Callback::new(move |_| items.refetch())/> }.into_any(),
                                Ok(v) if v.is_empty() => view! {
                                    <EmptyState icon=Icon::Trash title=K::TrashEmpty tone="quiet"
                                        body=Signal::derive(move || i.t(K::TrashEmptyBody).to_string())/>
                                }.into_any(),
                                Ok(v) => view! {
                                    <p class="muted small trash-note">{tr(K::TrashNote)}</p>
                                    <ul class="items" role="list">
                                        {v.into_iter().map(|item| {
                                            let (icon, tint, size) = match &item.kind {
                                                ItemKind::Folder => (Icon::Folder, "", None),
                                                ItemKind::File { size, mime } => {
                                                    let (ic, t) = file_kind(&item.name, mime);
                                                    (ic, t, Some(*size))
                                                }
                                            };
                                            let folder = item.is_folder();
                                            let (r, p) = (item.clone(), item.clone());
                                            view! {
                                                <li class="row trashed">
                                                    <div class="row-main">
                                                        <span class=format!("row-icon {tint}") class:is-folder=folder><I icon=icon/></span>
                                                        <span class="col-name name"><span class="name-text" dir="auto">{item.name.clone()}</span></span>
                                                        <span class="col-mod muted">{move || when(i.lang.get(), item.modified)}<span class="by">" · "<bdi>{item.modified_by.clone()}</bdi></span></span>
                                                        <span class="col-size muted">{move || size.map(|s| human_size(i.lang.get(), s)).unwrap_or_else(|| "—".into())}</span>
                                                    </div>
                                                    <Show when=move || can_write.get()>
                                                        <div class="row-actions">
                                                            <button class="secondary small" on:click={let r = r.clone(); move |_| restore.with_value(|f| f(r.clone()))}>
                                                                <I icon=Icon::Restore/><span class="btn-label">{tr(K::Restore)}</span>
                                                            </button>
                                                            <button class="ghost icon-only danger-text" aria-label={let n = p.name.clone(); move || format!("{} · {}", i.t(K::DeleteForever), n)}
                                                                title=move || i.t(K::DeleteForever)
                                                                on:click={let p = p.clone(); move |_| ask.set(Ask::Purge(p.clone()))}>
                                                                <I icon=Icon::Close/>
                                                            </button>
                                                        </div>
                                                    </Show>
                                                </li>
                                            }
                                        }).collect_view()}
                                    </ul>
                                }.into_any(),
                            })}
                        </Suspense>
                    </div>
                </div>
            </section>
            <Modal open=open title=head>
                <p>{body}</p>
                <div class="actions">
                    <button class="secondary" on:click=move |_| ask.set(Ask::None)>{tr(K::Cancel)}</button>
                    <button class="danger-solid" disabled=move || busy.get() on:click=confirm.clone()>{tr(K::DeleteForever)}</button>
                </div>
            </Modal>
        </Shell>
    }
}
