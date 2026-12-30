//! A space's folder view: list, open, upload, download, rename, move, delete.

use super::shell::Shell;
use super::{Preview, blob_url, previewable, save_bytes};
use crate::app::{AppState, use_app};
use crate::client::{Crumb, Integrity, Item, ItemKind, Role, Space};
use crate::i18n::{I18n, K, err_text, tr, use_i18n, when};
use crate::ui::icons::{I, Icon, icon_for};
use crate::ui::{Field, Modal, Spinner, Toasts, human_size};
use leptos::ev;
use leptos::html;
use leptos::prelude::*;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_params_map};
use std::rc::Rc;

#[derive(Clone, PartialEq)]
enum Dialog {
    None,
    NewFolder,
    Rename(Item),
    Move(Item),
    Delete(Item),
    Share,
}

#[derive(Clone)]
struct Ctx {
    space: Memo<String>,
    folder: Memo<Option<String>>,
    dialog: RwSignal<Dialog>,
    open_file: RwSignal<Option<Item>>,
    can_write: Signal<bool>,
}

fn report(i: I18n, toasts: Toasts, e: &crate::client::ClientError) {
    toasts.push(err_text(i, e), true);
}

#[component]
pub fn Drive() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let params = use_params_map();
    let space = Memo::new(move |_| params.with(|p| p.get("space").unwrap_or_default()));
    let folder = Memo::new(move |_| params.with(|p| p.get("folder")));
    let dialog = RwSignal::new(Dialog::None);
    let open_file = RwSignal::new(None::<Item>);
    let filter = RwSignal::new(String::new());
    let toasts = expect_context::<Toasts>();

    let info = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            let s = space.get();
            app.changes.track();
            async move {
                let spaces = app.client().spaces().await.unwrap_or_default();
                spaces.into_iter().find(|x| x.id == s)
            }
        })
    };
    let this_space = Signal::derive(move || info.get().flatten());
    let can_write = Signal::derive(move || this_space.get().is_some_and(|s| s.your_role != Role::Viewer));
    let ctx = Ctx { space, folder, dialog, open_file, can_write };
    provide_context(ctx.clone());

    let listing = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            let (s, f) = (space.get(), folder.get());
            app.changes.track();
            async move {
                let items = app.client().list(&s, f.as_deref()).await;
                let path = app.client().path(&s, f.as_deref()).await.unwrap_or_default();
                (items, path)
            }
        })
    };
    let integrity = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            let s = space.get();
            app.changes.track();
            async move { app.client().integrity(&s).await.ok() }
        })
    };
    // Leaving the folder closes the preview and clears the filter.
    Effect::new(move |_| {
        folder.track();
        space.track();
        open_file.set(None);
        filter.set(String::new());
    });

    let file_input = NodeRef::<html::Input>::new();
    let dragging = RwSignal::new(0i32);
    let start_uploads = {
        let app = app.clone();
        move |files: web_sys::FileList| {
            let list: Vec<web_sys::File> = (0..files.length()).filter_map(|n| files.item(n)).collect();
            upload_batch(app.clone(), i, toasts, space.get_untracked(), folder.get_untracked(), list);
        }
    };
    let on_pick = {
        let start = start_uploads.clone();
        move |_| {
            if let Some(inp) = file_input.get() {
                if let Some(files) = inp.files() {
                    start(files);
                }
                inp.set_value("");
            }
        }
    };
    let on_drop = {
        let start = start_uploads.clone();
        move |e: ev::DragEvent| {
            e.prevent_default();
            dragging.set(0);
            if !can_write.get_untracked() {
                return;
            }
            if let Some(files) = e.data_transfer().and_then(|d| d.files()) {
                start(files);
            }
        }
    };

    view! {
        <Shell>
            <section class="drive"
                on:dragenter=move |e: ev::DragEvent| { e.prevent_default(); if can_write.get_untracked() { dragging.update(|n| *n += 1) } }
                on:dragover=move |e: ev::DragEvent| e.prevent_default()
                on:dragleave=move |_| dragging.update(|n| *n = (*n - 1).max(0))
                on:drop=on_drop>
                <header class="toolbar">
                    <Breadcrumbs listing=listing/>
                    <div class="toolbar-actions">
                        <IntegrityChip integrity=integrity/>
                        {move || this_space.get().filter(|s| !s.personal).map(|s| view! { <MembersButton space=s/> })}
                        <Show when=move || can_write.get()>
                            <button class="secondary" on:click=move |_| dialog.set(Dialog::NewFolder)>
                                <I icon=Icon::FolderPlus/><span class="label">{tr(K::NewFolder)}</span>
                            </button>
                            <button class="primary" on:click=move |_| { if let Some(f) = file_input.get() { f.click() } }>
                                <I icon=Icon::Upload/><span class="label">{tr(K::Upload)}</span>
                            </button>
                        </Show>
                        <input type="file" multiple class="visually-hidden" node_ref=file_input on:change=on_pick tabindex="-1" aria-hidden="true"/>
                    </div>
                </header>
                <div class="content" class:with-preview=move || open_file.get().is_some()>
                    <div class="listing">
                        <Suspense fallback=|| view! { <div class="list-loading"><Spinner/></div> }>
                            {move || listing.get().map(|(items, _)| match items {
                                Ok(items) => view! { <ItemList items=items filter=filter/> }.into_any(),
                                Err(e) => view! { <div class="empty"><I icon=Icon::Alert/><p>{err_text(i, &e)}</p></div> }.into_any(),
                            })}
                        </Suspense>
                    </div>
                    {move || open_file.get().map(|item| view! { <FilePreview item=item/> })}
                </div>
                <Show when=move || { dragging.get() > 0 }>
                    <div class="dropzone"><div><I icon=Icon::Upload/><p>{tr(K::DropHere)}</p></div></div>
                </Show>
            </section>
            <Dialogs space_info=this_space/>
        </Shell>
    }
}

/// Uploads a batch with one quiet progress note, not one per file.
fn upload_batch(app: AppState, i: I18n, toasts: Toasts, space: String, folder: Option<String>, files: Vec<web_sys::File>) {
    if files.is_empty() {
        return;
    }
    let n = files.len();
    let first = files[0].name();
    let title = move |k: K, done: usize| {
        if n == 1 {
            format!("{} · {}", i.t(k), first)
        } else {
            let count = crate::i18n::digits(i.lang.get_untracked(), &format!("{done}/{n}"));
            format!("{} · {}", i.t(k), i.f(K::FilesCount, &[&count]))
        }
    };
    let tid = toasts.progress(title(K::Encrypting, 0));
    let sizes: Vec<f64> = files.iter().map(|f| f.size().max(1.0)).collect();
    let total: f64 = sizes.iter().sum();
    leptos::task::spawn_local(async move {
        let mut done_bytes = 0.0;
        let mut failed = None;
        for (k, f) in files.into_iter().enumerate() {
            let base = done_bytes;
            let share = sizes[k];
            let progress: Rc<dyn Fn(f64)> = Rc::new(move |p| toasts.set_progress(tid, (base + p * share) / total));
            match app.client().upload_file(&space, folder.as_deref(), f, progress).await {
                Ok(_) => app.changed(),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
            done_bytes += share;
            if n > 1 {
                toasts.list.try_update(|l| {
                    if let Some(t) = l.iter_mut().find(|t| t.id == tid) {
                        t.text = title(K::Encrypting, k + 1);
                    }
                });
            }
        }
        match failed {
            None => toasts.finish(tid, title(K::Uploaded, n)),
            Some(e) => {
                toasts.dismiss(tid);
                report(i, toasts, &e);
            }
        }
    });
}

#[component]
fn Breadcrumbs(listing: LocalResource<(crate::client::Result<Vec<Item>>, Vec<Crumb>)>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let i = use_i18n();
    let href = move |c: &Crumb| match &c.id {
        Some(id) => format!("/s/{}/{}", ctx.space.get_untracked(), id),
        None => format!("/s/{}", ctx.space.get_untracked()),
    };
    view! {
        <nav class="crumbs" aria-label="Breadcrumb">
            <Suspense fallback=|| view! { <h1 class="crumb-current">"\u{00a0}"</h1> }>
                {move || listing.get().map(|(_, path)| {
                    let personal_root = |n: usize, c: &Crumb| n == 0 && c.name == "My files";
                    let last = path.len().saturating_sub(1);
                    path.iter().enumerate().map(|(n, c)| {
                        let label = if personal_root(n, c) { i.t(K::MyFiles).to_string() } else { c.name.clone() };
                        if n == last {
                            view! { <h1 class="crumb-current" aria-current="page">{label}</h1> }.into_any()
                        } else {
                            view! { <A href=href(c) attr:class="crumb">{label}</A><I icon=Icon::ChevronEnd class="sep"/> }.into_any()
                        }
                    }).collect_view()
                })}
            </Suspense>
        </nav>
    }
}

#[component]
fn IntegrityChip(integrity: LocalResource<Option<Integrity>>) -> impl IntoView {
    let i = use_i18n();
    let open = RwSignal::new(false);
    let handle = window_event_listener(ev::keydown, move |e| {
        if e.key() == "Escape" {
            open.set(false);
        }
    });
    on_cleanup(move || handle.remove());
    view! {
        <Suspense fallback=|| ()>
            {move || integrity.get().flatten().map(|g| {
                let ok = g.ok;
                let warn = ok && !g.refused.is_empty();
                let refused = g.refused.clone();
                let detail = if ok {
                    i.f(K::VerifiedDetail, &[&crate::i18n::digits(i.lang.get(), &g.witnesses_signed.to_string()),
                                            &crate::i18n::digits(i.lang.get(), &g.witnesses_total.to_string())])
                } else { i.t(K::TamperedDetail).to_string() };
                view! {
                    <div class="chip-wrap">
                        <button class="chip" class:ok=ok && !warn class:warn=warn class:bad=!ok aria-expanded=move || open.get().to_string()
                            on:click=move |_| open.update(|o| *o = !*o)>
                            {if ok { view! { <I icon=Icon::Seal/> }.into_any() } else { view! { <I icon=Icon::Alert/> }.into_any() }}
                            <span>{if ok { i.t(K::Verified) } else { i.t(K::Tampered) }}</span>
                        </button>
                        <Show when=move || open.get()>
                            <div class="popover" role="dialog">
                                <p class="pop-title">{if ok { i.t(K::Verified) } else { i.t(K::Tampered) }}</p>
                                <p>{detail.clone()}</p>
                                {ok.then(|| view! { <p class="muted">{tr(K::VerifiedMore)}</p> })}
                                {warn.then(|| view! {
                                    <div class="refused">
                                        <p class="pop-title">{tr(K::RefusedTitle)}</p>
                                        <p class="muted">{tr(K::RefusedBody)}</p>
                                        <ul>{refused.iter().map(|r| view! {
                                            <li>{i.f(K::RefusedItem, &[&r.seq.to_string(), &r.author])}</li>
                                        }).collect_view()}</ul>
                                    </div>
                                })}
                                {(g.pending > 0).then(|| view! { <p class="muted small">{i.f(K::PendingChanges, &[&crate::i18n::digits(i.lang.get(), &g.pending.to_string())])}</p> })}
                                <p class="muted small">{i.f(K::Checked, &[&when(i.lang.get(), g.checked)])}</p>
                            </div>
                        </Show>
                    </div>
                }
            })}
        </Suspense>
    }
}

#[component]
fn MembersButton(space: Space) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let i = use_i18n();
    let n = space.member_count;
    view! {
        <button class="secondary" on:click=move |_| ctx.dialog.set(Dialog::Share)>
            <I icon=Icon::People/>
            <span class="label">{move || if n <= 1 { i.t(K::Share).to_string() } else {
                i.f(K::Members, &[&crate::i18n::digits(i.lang.get(), &n.to_string())]) }}</span>
        </button>
    }
}

#[component]
fn ItemList(items: Vec<Item>, filter: RwSignal<String>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let i = use_i18n();
    let total = items.len();
    let items = StoredValue::new(items);
    let shown = move || {
        let q = filter.get().to_lowercase();
        items.with_value(|v| v.iter().filter(|it| q.is_empty() || it.name.to_lowercase().contains(&q)).cloned().collect::<Vec<_>>())
    };
    if total == 0 {
        return view! {
            <div class="empty">
                <div class="empty-art"><I icon=Icon::Folder/></div>
                <h2>{tr(K::EmptyTitle)}</h2>
                <Show when=move || ctx.can_write.get()><p class="muted">{tr(K::EmptyBody)}</p></Show>
            </div>
        }
        .into_any();
    }
    view! {
        <div class="list-head">
            <span class="col-name">{tr(K::Name)}</span>
            <span class="col-mod">{tr(K::Modified)}</span>
            <span class="col-size">{tr(K::Size)}</span>
            {(total > 8).then(|| view! {
                <label class="filter">
                    <I icon=Icon::Search/>
                    <input type="search" placeholder=move || i.t(K::Filter) aria-label=move || i.t(K::Filter)
                        prop:value=move || filter.get() on:input=move |e| filter.set(event_target_value(&e))/>
                </label>
            })}
        </div>
        <ul class="items" role="list">
            <For each=shown key=|it| (it.id.clone(), it.name.clone(), it.modified.clone()) let:item>
                <Row item=item/>
            </For>
        </ul>
        <Show when=move || shown().is_empty()><p class="muted center pad">{tr(K::NoMatch)}</p></Show>
    }
    .into_any()
}

#[component]
fn Row(item: Item) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let navigate = use_navigate();
    let menu = RwSignal::new(false);
    let (icon, size) = match &item.kind {
        ItemKind::Folder => (Icon::Folder, None),
        ItemKind::File { size, mime } => (icon_for(&item.name, mime), Some(*size)),
    };
    let folder = item.is_folder();
    let it = item.clone();
    let open = move |_: leptos::ev::MouseEvent| {
        if it.is_folder() {
            navigate(&format!("/s/{}/{}", it.space, it.id), Default::default());
        } else {
            ctx.open_file.set(Some(it.clone()));
        }
    };
    let selected = {
        let id = item.id.clone();
        move || ctx.open_file.get().is_some_and(|f| f.id == id)
    };
    let dl = {
        let it = item.clone();
        let app = app.clone();
        move |_: leptos::ev::MouseEvent| {
            menu.set(false);
            download(app.clone(), i, toasts, it.clone());
        }
    };
    let set = move |d: Dialog| {
        menu.set(false);
        ctx.dialog.set(d);
    };
    let (r, m, d) = (item.clone(), item.clone(), item.clone());
    let handle = window_event_listener(ev::click, move |_| menu.set(false));
    on_cleanup(move || handle.remove());
    view! {
        <li class="row" class:selected=selected class:folder=folder>
            <button class="row-main" on:click=open>
                <span class="row-icon" class:is-folder=folder><I icon=icon/></span>
                <span class="col-name name">{item.name.clone()}</span>
                <span class="col-mod muted">{move || when(i.lang.get(), item.modified)}<span class="by">" · "<bdi>{item.modified_by.clone()}</bdi></span></span>
                <span class="col-size muted">{move || size.map(|s| human_size(i.lang.get(), s)).unwrap_or_else(|| "—".into())}</span>
            </button>
            <div class="col-menu menu-wrap">
                <button class="ghost icon-only" aria-haspopup="menu" aria-expanded=move || menu.get().to_string()
                    aria-label={let n = item.name.clone(); move || format!("{} · {}", i.t(K::More), n)}
                    on:click=move |e| { e.stop_propagation(); menu.update(|m| *m = !*m) }>
                    <I icon=Icon::More/>
                </button>
                {move || { let (r, m, d, dl) = (r.clone(), m.clone(), d.clone(), dl.clone()); menu.get().then(move || view! {
                    <div class="menu" role="menu" on:click=|e| e.stop_propagation()>
                        {(!folder).then(|| view! { <button role="menuitem" on:click=dl.clone()><I icon=Icon::Download/>{tr(K::Download)}</button> })}
                        {ctx.can_write.get_untracked().then(|| view! {
                            <button role="menuitem" on:click=move |_| set(Dialog::Rename(r.clone()))><I icon=Icon::Pencil/>{tr(K::Rename)}</button>
                            <button role="menuitem" on:click=move |_| set(Dialog::Move(m.clone()))><I icon=Icon::Move/>{tr(K::Move)}</button>
                            <button role="menuitem" class="danger" on:click=move |_| set(Dialog::Delete(d.clone()))><I icon=Icon::Trash/>{tr(K::Delete)}</button>
                        })}
                    </div>
                }) }}
            </div>
        </li>
    }
}

fn download(app: AppState, i: I18n, toasts: Toasts, item: Item) {
    if item.is_folder() {
        return;
    }
    leptos::task::spawn_local(async move {
        match app.client().download(&item).await {
            // Always saved as a download with a neutral type, never opened
            // in this page.
            Ok(bytes) => save_bytes(&bytes, &item.name, "application/octet-stream"),
            Err(e) => report(i, toasts, &e),
        }
    });
}

#[component]
fn FilePreview(item: Item) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let ItemKind::File { size, mime } = item.kind.clone() else { return ().into_any() };
    let kind = previewable(&mime);
    let content = {
        let app = app.clone();
        let item = item.clone();
        let mime = mime.clone();
        LocalResource::new(move || {
            let app = app.clone();
            let item = item.clone();
            let mime = mime.clone();
            async move {
                let Some(kind) = kind else { return Ok(None) };
                let bytes = app.client().download(&item).await?;
                Ok::<_, crate::client::ClientError>(Some(match kind {
                    Preview::Image => PreviewData::Image(blob_url(&bytes, &mime).unwrap_or_default()),
                    Preview::Text => {
                        let cut = &bytes[..bytes.len().min(256 * 1024)];
                        PreviewData::Text(String::from_utf8_lossy(cut).into_owned())
                    }
                }))
            }
        })
    };
    // Free the image's object URL when the preview goes away.
    on_cleanup(move || {
        if let Some(Ok(Some(PreviewData::Image(u)))) = content.get_untracked() {
            let _ = web_sys::Url::revoke_object_url(&u);
        }
    });
    let dl = {
        let item = item.clone();
        move |_| download(app.clone(), i, toasts, item.clone())
    };
    let item_name = item.name.clone();
    view! {
        <aside class="preview" aria-label=item_name>
            <header>
                <h2 class="name">{item.name.clone()}</h2>
                <button class="ghost icon-only" aria-label=move || i.t(K::Close) on:click=move |_| ctx.open_file.set(None)><I icon=Icon::Close/></button>
            </header>
            <div class="preview-body">
                <Suspense fallback=move || view! { <div class="center pad"><Spinner/><p class="muted">{i.t(K::Decrypting)}</p></div> }>
                    {move || content.get().map(|r| match r {
                        Ok(Some(PreviewData::Image(u))) => view! { <img src=u alt=""/> }.into_any(),
                        Ok(Some(PreviewData::Text(t))) => view! { <pre dir="auto">{t}</pre> }.into_any(),
                        Ok(None) => view! { <div class="no-preview"><I icon=icon_for(&item.name, &mime)/><p class="muted">{tr(K::NoPreview)}</p></div> }.into_any(),
                        Err(e) => view! { <p class="error-text">{err_text(i, &e)}</p> }.into_any(),
                    })}
                </Suspense>
            </div>
            <dl class="facts">
                <div><dt>{tr(K::Size)}</dt><dd>{move || human_size(i.lang.get(), size)}</dd></div>
                <div><dt>{tr(K::Modified)}</dt><dd>{move || when(i.lang.get(), item.modified)}" · "<bdi>{item.modified_by.clone()}</bdi></dd></div>
            </dl>
            <button class="primary block" on:click=dl><I icon=Icon::Download/>{tr(K::Download)}</button>
        </aside>
    }
    .into_any()
}

#[derive(Clone)]
enum PreviewData {
    Image(String),
    Text(String),
}

#[component]
fn Dialogs(space_info: Signal<Option<Space>>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let i = use_i18n();
    let open = RwSignal::new(false);
    // Keep the modal's open flag and the dialog choice in step, writing
    // only on a real change so the two effects can't feed each other.
    Effect::new(move |_| {
        let want = ctx.dialog.get() != Dialog::None;
        if open.get_untracked() != want {
            open.set(want);
        }
    });
    Effect::new(move |_| {
        if !open.get() && ctx.dialog.get_untracked() != Dialog::None {
            ctx.dialog.set(Dialog::None);
        }
    });
    let title = Signal::derive(move || match ctx.dialog.get() {
        Dialog::NewFolder => i.t(K::NewFolder).to_string(),
        Dialog::Rename(_) => i.t(K::Rename).to_string(),
        Dialog::Move(it) => i.f(K::MoveTitle, &[&it.name]),
        Dialog::Delete(it) => i.f(K::DeleteTitle, &[&it.name]),
        Dialog::Share => i.f(K::PeopleIn, &[&space_info.get().map(|s| s.name).unwrap_or_default()]),
        Dialog::None => String::new(),
    });
    let wide = Signal::derive(move || matches!(ctx.dialog.get(), Dialog::Share));
    view! {
        <Show when=move || !wide.get()>
            <Modal open=open title=title>
                {move || match ctx.dialog.get() {
                    Dialog::NewFolder => view! { <NameForm item=None/> }.into_any(),
                    Dialog::Rename(it) => view! { <NameForm item=Some(it)/> }.into_any(),
                    Dialog::Move(it) => view! { <MoveForm item=it/> }.into_any(),
                    Dialog::Delete(it) => view! { <DeleteForm item=it/> }.into_any(),
                    _ => ().into_any(),
                }}
            </Modal>
        </Show>
        <Show when=move || wide.get()>
            <Modal open=open title=title wide=true>
                {move || space_info.get().map(|s| view! { <super::share::People space=s on_close=Callback::new(move |_| open.set(false))/> })}
            </Modal>
        </Show>
    }
}

/// New folder (item = None) or rename.
#[component]
fn NameForm(item: Option<Item>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let app = use_app();
    let i = use_i18n();
    let name = RwSignal::new(item.as_ref().map(|i| i.name.clone()).unwrap_or_default());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let is_new = item.is_none();
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let n = name.get_untracked().trim().to_string();
        if n.is_empty() || busy.get_untracked() {
            return;
        }
        if n.contains('/') || n == "." || n == ".." {
            error.set(Some(i.t(K::ErrOther).into()));
            return;
        }
        busy.set(true);
        let app = app.clone();
        let item = item.clone();
        leptos::task::spawn_local(async move {
            let r = match &item {
                None => app.client().create_folder(&ctx.space.get_untracked(), ctx.folder.get_untracked().as_deref(), &n).await.map(|_| ()),
                Some(it) => app.client().rename(it, &n).await,
            };
            busy.try_set(false);
            match r {
                Ok(()) => {
                    app.changed();
                    ctx.dialog.try_set(Dialog::None);
                }
                Err(e) => { error.try_set(Some(err_text(i, &e))); }
            }
        });
    };
    view! {
        <form on:submit=submit>
            <Field label=K::Name value=name id="item-name" error=Signal::derive(move || error.get())/>
            <div class="actions">
                <button type="button" class="secondary" on:click=move |_| ctx.dialog.set(Dialog::None)>{tr(K::Cancel)}</button>
                <button type="submit" class="primary" disabled=move || busy.get() || name.get().trim().is_empty()>
                    {move || if is_new { i.t(K::Create) } else { i.t(K::Save) }}
                </button>
            </div>
        </form>
    }
}

#[component]
fn DeleteForm(item: Item) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let busy = RwSignal::new(false);
    let folder = item.is_folder();
    let go = move |_| {
        busy.set(true);
        let app = app.clone();
        let item = item.clone();
        leptos::task::spawn_local(async move {
            match app.client().delete(&item).await {
                Ok(()) => {
                    if ctx.open_file.get_untracked().is_some_and(|f| f.id == item.id) {
                        ctx.open_file.try_set(None);
                    }
                    app.changed();
                    ctx.dialog.try_set(Dialog::None);
                }
                Err(e) => {
                    busy.try_set(false);
                    report(i, toasts, &e);
                }
            }
        });
    };
    view! {
        <p>{if folder { tr(K::DeleteFolderBody)() } else { tr(K::DeleteBody)() }}</p>
        <div class="actions">
            <button class="secondary" on:click=move |_| ctx.dialog.set(Dialog::None)>{tr(K::Cancel)}</button>
            <button class="danger-solid" disabled=move || busy.get() on:click=go><I icon=Icon::Trash/>{tr(K::Delete)}</button>
        </div>
    }
}

/// Browse folders of the same space and pick where the item goes.
#[component]
fn MoveForm(item: Item) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let at = RwSignal::new(ctx.folder.get_untracked());
    let busy = RwSignal::new(false);
    let data = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            let f = at.get();
            let s = ctx.space.get_untracked();
            async move {
                let items = app.client().list(&s, f.as_deref()).await.unwrap_or_default();
                let path = app.client().path(&s, f.as_deref()).await.unwrap_or_default();
                (items.into_iter().filter(|x| x.is_folder()).collect::<Vec<_>>(), path)
            }
        })
    };
    let moving = item.id.clone();
    let here_ok = {
        let item = item.clone();
        move || {
            let cur = at.get();
            // Not into itself, and not where it already is.
            cur.as_deref() != Some(item.id.as_str()) && cur != ctx.folder.get_untracked()
        }
    };
    let go = move |_| {
        busy.set(true);
        let app = app.clone();
        let item = item.clone();
        leptos::task::spawn_local(async move {
            match app.client().move_to(&item, at.get_untracked().as_deref()).await {
                Ok(()) => {
                    app.changed();
                    ctx.dialog.try_set(Dialog::None);
                }
                Err(e) => {
                    busy.try_set(false);
                    report(i, toasts, &e);
                }
            }
        });
    };
    view! {
        <div class="picker">
            <Suspense fallback=|| view! { <div class="center pad"><Spinner/></div> }>
                {move || data.get().map(|(folders, path)| {
                    let moving = moving.clone();
                    view! {
                        <div class="picker-path">
                            {path.iter().enumerate().map(|(n, c)| {
                                let id = c.id.clone();
                                let label = if n == 0 && c.name == "My files" { i.t(K::MyFiles).to_string() } else { c.name.clone() };
                                view! {
                                    {(n > 0).then(|| view! { <I icon=Icon::ChevronEnd class="sep"/> })}
                                    <button class="link" on:click=move |_| at.set(id.clone())>{label}</button>
                                }
                            }).collect_view()}
                        </div>
                        <ul class="picker-list">
                            {folders.into_iter().filter(|f| f.id != moving).map(|f| {
                                let id = f.id.clone();
                                view! {
                                    <li><button on:click=move |_| at.set(Some(id.clone()))>
                                        <I icon=Icon::Folder/><span>{f.name.clone()}</span><I icon=Icon::ChevronEnd class="end"/>
                                    </button></li>
                                }
                            }).collect_view()}
                        </ul>
                    }
                })}
            </Suspense>
        </div>
        <div class="actions">
            <button class="secondary" on:click=move |_| ctx.dialog.set(Dialog::None)>{tr(K::Cancel)}</button>
            <button class="primary" disabled=move || busy.get() || !here_ok() on:click=go>{tr(K::MoveHere)}</button>
        </div>
    }
}
