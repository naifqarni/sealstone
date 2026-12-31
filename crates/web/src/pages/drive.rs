//! A space's folder view: list, open, upload, download, rename, move, delete.

use super::shell::Shell;
use super::{Preview, blob_url, previewable, save_blob};
use crate::app::{AppState, use_app};
use crate::client::{Crumb, Integrity, Item, ItemKind, Role, Space};
use crate::i18n::{I18n, K, err_text, tr, use_i18n, when};
use crate::ui::icons::{I, Icon, file_kind};
use crate::ui::transfers::{Dir, Run, transfers};
use crate::ui::{EmptyState, ErrorState, Field, Modal, SkeletonRows, Spinner, Toasts, dismissable, human_size, menu_keys};
use leptos::ev;
use leptos::html;
use leptos::prelude::*;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_params_map, use_query_map};
use std::rc::Rc;
use wasm_bindgen::{JsCast, JsValue};

#[derive(Clone, PartialEq)]
enum Dialog {
    None,
    NewFolder,
    Rename(Item),
    Move(Vec<Item>),
    /// Who has it: the folder's own space (None), or an item.
    Share(Option<Item>),
}

#[derive(Clone, PartialEq)]
enum ListState {
    Loading,
    Failed(crate::client::ClientError),
    Ready,
}

#[derive(Clone, Copy)]
struct Ctx {
    space: Memo<String>,
    folder: Memo<Option<String>>,
    dialog: RwSignal<Dialog>,
    open_file: RwSignal<Option<Item>>,
    can_write: Signal<bool>,
    /// Opens the file picker (or the folder picker).
    pick_files: Callback<()>,
    pick_folder: Callback<()>,
    /// Ticked items, by id, in the order they were ticked.
    selected: RwSignal<Vec<String>>,
    /// The last item ticked or clicked, for Shift+click ranges.
    anchor: RwSignal<Option<String>>,
    /// What's on screen: the folder's items, filtered and sorted.
    visible: Memo<Vec<Item>>,
    filter: RwSignal<String>,
    sort: RwSignal<Sort>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SortBy {
    Name,
    Modified,
    Size,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Sort {
    by: SortBy,
    desc: bool,
}

impl Sort {
    fn code(self) -> String {
        let by = match self.by {
            SortBy::Name => "name",
            SortBy::Modified => "modified",
            SortBy::Size => "size",
        };
        format!("{by}-{}", if self.desc { "desc" } else { "asc" })
    }
    fn from_code(s: &str) -> Self {
        let (by, dir) = s.split_once('-').unwrap_or(("name", "asc"));
        let by = match by {
            "modified" => SortBy::Modified,
            "size" => SortBy::Size,
            _ => SortBy::Name,
        };
        Sort { by, desc: dir == "desc" }
    }
    /// Clicking a column: the same one flips the order; a new one starts
    /// where people expect (A to Z, newest first, largest first).
    fn toggle(self, by: SortBy) -> Self {
        if self.by == by { Sort { by, desc: !self.desc } } else { Sort { by, desc: by != SortBy::Name } }
    }
}

fn size_of(it: &Item) -> u64 {
    match &it.kind {
        ItemKind::File { size, .. } => *size,
        ItemKind::Folder => 0,
    }
}

/// Folders first, then the chosen order; names compare without case and
/// with numbers in order ("file 2" before "file 10").
fn sort_items(v: &mut [Item], sort: Sort) {
    v.sort_by(|a, b| {
        let folders = b.is_folder().cmp(&a.is_folder());
        let by = match sort.by {
            SortBy::Name => natural_cmp(&a.name, &b.name),
            SortBy::Modified => a.modified.cmp(&b.modified).then_with(|| natural_cmp(&a.name, &b.name)),
            SortBy::Size => size_of(a).cmp(&size_of(b)).then_with(|| natural_cmp(&a.name, &b.name)),
        };
        folders.then(if sort.desc { by.reverse() } else { by })
    });
}

fn natural_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (mut x, mut y) = (a.chars().peekable(), b.chars().peekable());
    loop {
        match (x.peek().copied(), y.peek().copied()) {
            (None, None) => return a.cmp(b),
            (None, _) => return Ordering::Less,
            (_, None) => return Ordering::Greater,
            (Some(c), Some(d)) if c.is_ascii_digit() && d.is_ascii_digit() => {
                let mut n = String::new();
                while let Some(c) = x.peek().copied().filter(char::is_ascii_digit) {
                    n.push(c);
                    x.next();
                }
                let mut m = String::new();
                while let Some(d) = y.peek().copied().filter(char::is_ascii_digit) {
                    m.push(d);
                    y.next();
                }
                let (n2, m2) = (n.trim_start_matches('0'), m.trim_start_matches('0'));
                let o = n2.len().cmp(&m2.len()).then_with(|| n2.cmp(m2));
                if o != Ordering::Equal {
                    return o;
                }
            }
            (Some(c), Some(d)) => {
                let o = c.to_lowercase().cmp(d.to_lowercase());
                if o != Ordering::Equal {
                    return o;
                }
                x.next();
                y.next();
            }
        }
    }
}

/// True while typing in a field, so list shortcuts stay out of the way.
fn typing() -> bool {
    document().active_element().is_some_and(|e| match e.tag_name().as_str() {
        "TEXTAREA" | "SELECT" => true,
        "INPUT" => !matches!(e.get_attribute("type").as_deref(), Some("checkbox" | "radio" | "button")),
        _ => false,
    })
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

    let spaces = app.spaces;
    let this_space = Signal::derive(move || {
        let s = space.get();
        spaces.with(|v| v.as_ref().and_then(|v| v.iter().find(|x| x.id == s).cloned()))
    });
    let can_write = Signal::derive(move || this_space.get().is_some_and(|s| s.your_role != Role::Viewer));

    let listing = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            let (s, f) = (space.get(), folder.get());
            app.changes.track();
            async move {
                let items = app.client().list(&s, f.as_deref()).await;
                let path = app.client().path(&s, f.as_deref()).await.unwrap_or_default();
                // Syncing a space is what finds members' key changes and
                // people held out after recovery: refresh the banner now.
                if let Ok(n) = app.client().notices().await {
                    if app.notices.try_get_untracked().as_ref() != Some(&n) {
                        app.notices.try_set(n);
                    }
                }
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
    // The list stays mounted across reloads, so a reload (someone else's
    // change arriving live) doesn't close an open menu or lose focus.
    let items_now = RwSignal::new(Vec::<Item>::new());
    let list_state = RwSignal::new(ListState::Loading);
    Effect::new(move |_| {
        if let Some((r, _)) = listing.get() {
            match r {
                Ok(v) => {
                    if items_now.with_untracked(|old| old != &v) {
                        items_now.set(v);
                    }
                    if list_state.with_untracked(|s| *s != ListState::Ready) {
                        list_state.set(ListState::Ready);
                    }
                }
                Err(e) => list_state.set(ListState::Failed(e)),
            }
        }
    });
    Effect::new(move |_| {
        space.track();
        folder.track();
        list_state.set(ListState::Loading);
    });
    // "?open=<id>" (a shared file opened from Shared with me) shows that file.
    let query = use_query_map();
    Effect::new(move |_| {
        let Some(want) = query.with(|q| q.get("open")) else { return };
        if let Some(it) = items_now.with(|v| v.iter().find(|it| it.id == want && !it.is_folder()).cloned()) {
            if open_file.get_untracked().as_ref().map(|f| &f.id) != Some(&it.id) {
                open_file.set(Some(it));
            }
        }
    });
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
        move |files: Vec<Upload>| {
            upload_batch(app.clone(), i, toasts, space.get_untracked(), folder.get_untracked(), files);
        }
    };
    let on_pick = {
        let start = start_uploads.clone();
        move |_| {
            if let Some(inp) = file_input.get() {
                if let Some(files) = inp.files() {
                    start(from_list(&files, false));
                }
                inp.set_value("");
            }
        }
    };
    let folder_input = NodeRef::<html::Input>::new();
    let on_pick_folder = {
        let start = start_uploads.clone();
        move |_| {
            if let Some(inp) = folder_input.get() {
                if let Some(files) = inp.files() {
                    start(from_list(&files, true));
                }
                inp.set_value("");
            }
        }
    };
    // The folder picker is a plain file input with webkitdirectory set.
    Effect::new(move |_| {
        if let Some(inp) = folder_input.get() {
            let _ = inp.set_attribute("webkitdirectory", "");
        }
    });
    let upload_menu = RwSignal::new(false);
    let upload_wrap = NodeRef::<html::Div>::new();
    dismissable(upload_menu, upload_wrap);
    let pick_files = Callback::new(move |_| {
        if let Some(f) = file_input.get_untracked() {
            f.click()
        }
    });
    let pick_folder = Callback::new(move |_| {
        if let Some(f) = folder_input.get_untracked() {
            f.click()
        }
    });
    let sort = RwSignal::new(Sort::from_code(&crate::app::pref("sealstone.sort").unwrap_or_default()));
    Effect::new(move |_| crate::app::set_pref("sealstone.sort", &sort.get().code()));
    let visible = Memo::new(move |_| {
        let q = filter.get().to_lowercase();
        let mut v: Vec<Item> = items_now.with(|v| v.iter().filter(|it| q.is_empty() || it.name.to_lowercase().contains(&q)).cloned().collect());
        sort_items(&mut v, sort.get());
        v
    });
    let selected = RwSignal::new(Vec::<String>::new());
    let anchor = RwSignal::new(None::<String>);
    // Ticks follow the items: gone items drop out, a new folder starts clear.
    Effect::new(move |_| {
        let ids: std::collections::HashSet<String> = visible.with(|v| v.iter().map(|it| it.id.clone()).collect());
        if selected.with_untracked(|s| s.iter().any(|id| !ids.contains(id))) {
            selected.update(|s| s.retain(|id| ids.contains(id)));
        }
    });
    Effect::new(move |_| {
        space.track();
        folder.track();
        selected.set(vec![]);
        anchor.set(None);
    });
    let ctx = Ctx { space, folder, dialog, open_file, can_write, pick_files, pick_folder, selected, anchor, visible, filter, sort };
    provide_context(ctx);
    // List shortcuts: Ctrl/Cmd+A ticks everything, Delete moves the ticked
    // items to the trash, Escape clears the ticks.
    let keys = {
        let app = app.clone();
        window_event_listener(ev::keydown, move |e| {
            if typing() || ctx.dialog.get_untracked() != Dialog::None || open_file.get_untracked().is_some() || e.default_prevented() {
                return;
            }
            let k = e.key();
            if (e.ctrl_key() || e.meta_key()) && k.eq_ignore_ascii_case("a") {
                e.prevent_default();
                selected.set(visible.with_untracked(|v| v.iter().map(|it| it.id.clone()).collect()));
            } else if k == "Escape" && !selected.with_untracked(Vec::is_empty) {
                selected.set(vec![]);
            } else if (k == "Delete" || (k == "Backspace" && (e.ctrl_key() || e.meta_key()))) && can_write.get_untracked() {
                let picked = picked_items(ctx);
                if !picked.is_empty() {
                    e.prevent_default();
                    move_to_trash(app.clone(), ctx, i, toasts, picked);
                }
            }
        })
    };
    on_cleanup(move || keys.remove());
    // Escape closes the preview when no dialog or menu is open.
    let esc = window_event_listener(ev::keydown, move |e| {
        if e.key() == "Escape" && ctx.dialog.get_untracked() == Dialog::None && !e.default_prevented() {
            if open_file.get_untracked().is_some() {
                open_file.set(None);
            }
        }
    });
    on_cleanup(move || esc.remove());
    let on_drop = {
        let start = start_uploads.clone();
        move |e: ev::DragEvent| {
            e.prevent_default();
            dragging.set(0);
            if !can_write.get_untracked() {
                return;
            }
            let Some(dt) = e.data_transfer() else { return };
            // Entries must be taken during the drop event; reading them can wait.
            let entries = dropped_entries(&dt);
            if entries.is_empty() {
                if let Some(files) = dt.files() {
                    start(from_list(&files, false));
                }
                return;
            }
            let start = start.clone();
            leptos::task::spawn_local(async move {
                let mut out = Vec::new();
                for en in entries {
                    walk(en, Vec::new(), &mut out).await;
                }
                start(out);
            });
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
                        <Show when=move || { items_now.with(|v| v.len() > 8) || !filter.with(String::is_empty) }>
                            <label class="filter">
                                <I icon=Icon::Search/>
                                <input type="search" placeholder=move || i.t(K::Filter) aria-label=move || i.t(K::Filter)
                                    prop:value=move || filter.get() on:input=move |e| filter.set(event_target_value(&e))
                                    on:keydown=move |e: ev::KeyboardEvent| if e.key() == "Escape" && !filter.get_untracked().is_empty() { e.prevent_default(); filter.set(String::new()) }/>
                            </label>
                        </Show>
                        <IntegrityChip integrity=integrity/>
                        {move || this_space.get().filter(|s| !s.personal && !s.broken).map(|s| view! { <MembersButton space=s/> })}
                        <Show when=move || can_write.get()>
                            <button class="secondary" data-act="new-folder" on:click=move |_| dialog.set(Dialog::NewFolder)>
                                <I icon=Icon::FolderPlus/><span class="btn-label">{tr(K::NewFolder)}</span>
                            </button>
                            <div class="split menu-wrap" node_ref=upload_wrap>
                                <button class="primary" on:click=move |_| { if let Some(f) = file_input.get() { f.click() } }>
                                    <I icon=Icon::Upload/><span class="btn-label">{tr(K::Upload)}</span>
                                </button>
                                <button class="primary caret" aria-haspopup="menu" aria-expanded=move || upload_menu.get().to_string()
                                    aria-label=move || i.t(K::UploadFolder)
                                    on:click=move |e| { e.stop_propagation(); upload_menu.update(|o| *o = !*o) }>
                                    <I icon=Icon::ChevronDown/>
                                </button>
                                <Show when=move || upload_menu.get()>
                                    <div class="menu" role="menu" on:keydown=menu_keys>
                                        <button role="menuitem" on:click=move |_| { upload_menu.set(false); if let Some(f) = file_input.get() { f.click() } }>
                                            <I icon=Icon::File/>{tr(K::UploadFiles)}
                                        </button>
                                        <button role="menuitem" on:click=move |_| { upload_menu.set(false); if let Some(f) = folder_input.get() { f.click() } }>
                                            <I icon=Icon::Folder/>{tr(K::UploadFolder)}
                                        </button>
                                    </div>
                                </Show>
                            </div>
                        </Show>
                        <A href=move || format!("/trash/{}", space.get()) attr:class="button ghost icon-only" attr:title=move || i.t(K::Trash) attr:aria-label=move || i.t(K::Trash)>
                            <I icon=Icon::Trash/>
                        </A>
                        <input type="file" multiple class="visually-hidden" node_ref=file_input on:change=on_pick tabindex="-1" aria-hidden="true"/>
                        <input type="file" multiple class="visually-hidden" node_ref=folder_input on:change=on_pick_folder tabindex="-1" aria-hidden="true"/>
                    </div>
                </header>
                <div class="content" class:with-preview=move || open_file.get().is_some()>
                    <div class="listing">
                            {move || match list_state.get() {
                                ListState::Loading => view! { <SkeletonRows/> }.into_any(),
                                ListState::Failed(e) => {
                                    let text = err_text(i, &e);
                                    view! { <ErrorState text=text retry=Callback::new(move |_| { list_state.set(ListState::Loading); listing.refetch() })/> }.into_any()
                                }
                                ListState::Ready => view! { <ItemList/> }.into_any(),
                            }}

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

/// Puts every file of a batch in the transfers panel. Folders are made on
/// the way, once each, before the files that go in them.
fn upload_batch(app: AppState, i: I18n, toasts: Toasts, space: String, folder: Option<String>, files: Vec<Upload>) {
    if files.is_empty() {
        return;
    }
    if files.len() > MAX_BATCH {
        toasts.push(i.f(K::TooManyFiles, &[&crate::i18n::digits(i.lang.get_untracked(), &MAX_BATCH.to_string())]), true);
        return;
    }
    let tr = transfers();
    let made: Made = Rc::new(futures_util::lock::Mutex::new(std::collections::HashMap::from([(Vec::new(), folder)])));
    let last_shown = Rc::new(std::cell::Cell::new(js_sys::Date::now()));
    let space = Rc::new(space);
    for u in files {
        let dirs = Rc::new(u.dirs);
        let Some(f) = u.file else {
            // An empty folder: just make it.
            let (app, space, made) = (app.clone(), space.clone(), made.clone());
            leptos::task::spawn_local(async move {
                if let Err(e) = folder_for(&app, &space, &made, &dirs).await {
                    report(i, toasts, &e);
                }
            });
            continue;
        };
        let (name, size) = (f.name(), f.size() as u64);
        let (app, space, made, last_shown) = (app.clone(), space.clone(), made.clone(), last_shown.clone());
        let run: Run = Rc::new(move |progress, ticket| {
            let (app, space, made, last_shown, dirs, f) = (app.clone(), space.clone(), made.clone(), last_shown.clone(), dirs.clone(), f.clone());
            Box::pin(async move {
                let parent = folder_for(&app, &space, &made, &dirs).await?;
                app.client().upload_file(&space, parent.as_deref(), f, progress, ticket).await?;
                // Show new files every few seconds, not after each one.
                if js_sys::Date::now() - last_shown.get() > 3000.0 {
                    last_shown.set(js_sys::Date::now());
                    app.changed();
                }
                Ok(())
            })
        });
        tr.add(Dir::Up, name, size, run);
    }
}

/// Folders made so far in one batch, by path below the folder it went to.
type Made = Rc<futures_util::lock::Mutex<std::collections::HashMap<Vec<String>, Option<String>>>>;

/// The folder at `dirs` below the batch's folder, made if needed. One at a
/// time per batch, so files uploading side by side never make it twice.
async fn folder_for(app: &AppState, space: &str, made: &Made, dirs: &[String]) -> crate::client::Result<Option<String>> {
    let mut made = made.lock().await;
    for depth in 1..=dirs.len() {
        let path = dirs[..depth].to_vec();
        if made.contains_key(&path) {
            continue;
        }
        let parent = made.get(&dirs[..depth - 1]).cloned().flatten();
        let f = app.client().ensure_folder(space, parent.as_deref(), &dirs[depth - 1]).await?;
        made.insert(path, Some(f.id));
    }
    Ok(made.get(dirs).cloned().flatten())
}

#[component]
fn Breadcrumbs(listing: LocalResource<(crate::client::Result<Vec<Item>>, Vec<Crumb>)>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let i = use_i18n();
    let href = move |c: &Crumb| {
        let space = c.space.clone().unwrap_or_else(|| ctx.space.get_untracked());
        match (&c.id, c.shared_root) {
            (_, true) => "/shared".to_string(),
            (Some(id), _) => format!("/s/{space}/{id}"),
            (None, _) => format!("/s/{space}"),
        }
    };
    view! {
        <nav class="crumbs" aria-label="Breadcrumb">
            <Suspense fallback=|| view! { <h1 class="crumb-current">"\u{00a0}"</h1> }>
                {move || listing.get().map(|(_, path)| {
                    let personal_root = |n: usize, c: &Crumb| n == 0 && c.name == "My files";
                    let last = path.len().saturating_sub(1);
                    path.iter().enumerate().map(|(n, c)| {
                        let label = if personal_root(n, c) { i.t(K::MyFiles).to_string() } else if c.shared_root { i.t(K::SharedWithMe).to_string() } else { c.name.clone() };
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
    let wrap = NodeRef::<html::Div>::new();
    dismissable(open, wrap);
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
                    <div class="chip-wrap" node_ref=wrap>
                        <button class="chip" aria-haspopup="dialog" class:ok=ok && !warn class:warn=warn class:bad=!ok aria-expanded=move || open.get().to_string()
                            on:click=move |_| open.update(|o| *o = !*o)>
                            {if ok { view! { <I icon=Icon::Seal/> }.into_any() } else { view! { <I icon=Icon::Alert/> }.into_any() }}
                            <span>{if ok { i.t(K::Verified) } else { i.t(K::Tampered) }}</span>
                        </button>
                        <Show when=move || open.get()>
                            <div class="popover" role="dialog">
                                <p class="pop-title">{if ok { i.t(K::Verified) } else { i.t(K::Tampered) }}</p>
                                <p>{detail.clone()}</p>
                                {ok.then(|| view! { <p class="muted">{tr(K::VerifiedMore)}</p> })}
                                {g.single_witness.then(|| view! { <p class="muted">{tr(K::SingleWitnessNote)}</p> })}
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
        <button class="secondary" on:click=move |_| ctx.dialog.set(Dialog::Share(None))>
            <I icon=Icon::People/>
            <span class="btn-label">{move || if n <= 1 { i.t(K::Share).to_string() } else {
                i.f(K::Members, &[&crate::i18n::digits(i.lang.get(), &n.to_string())]) }}</span>
        </button>
    }
}

/// The ticked items, in screen order.
fn picked_items(ctx: Ctx) -> Vec<Item> {
    let sel = ctx.selected.get_untracked();
    ctx.visible.with_untracked(|v| v.iter().filter(|it| sel.contains(&it.id)).cloned().collect())
}

#[component]
fn SortHead(by: SortBy, label: K, class: &'static str) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let on = move || ctx.sort.get().by == by;
    let aria = move || match (on(), ctx.sort.get().desc) {
        (false, _) => "none",
        (true, false) => "ascending",
        (true, true) => "descending",
    };
    view! {
        <span class=class role="columnheader" aria-sort=aria>
            <button class="sort" class:on=on on:click=move |_| ctx.sort.update(|s| *s = s.toggle(by))>
                {tr(label)}
                {move || on().then(|| if ctx.sort.get().desc { view! { <I icon=Icon::ArrowDown/> } } else { view! { <I icon=Icon::ArrowUp/> } })}
            </button>
        </span>
    }
}

#[component]
fn ItemList() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let i = use_i18n();
    let items = ctx.visible;
    let filter = ctx.filter;
    let empty = Memo::new(move |_| items.with(|v| v.is_empty()) && filter.with(String::is_empty));
    let count = Memo::new(move |_| ctx.selected.with(Vec::len));
    let all = Memo::new(move |_| {
        let n = count.get();
        n > 0 && n == items.with(Vec::len)
    });
    let toggle_all = move |_| {
        if all.get_untracked() {
            ctx.selected.set(vec![]);
        } else {
            ctx.selected.set(items.with_untracked(|v| v.iter().map(|it| it.id.clone()).collect()));
        }
    };
    move || {
        if empty.get() {
            view! {
                <EmptyState icon=Icon::Folder title=K::EmptyTitle
                    body=Signal::derive(move || if ctx.can_write.get() { i.t(K::EmptyBody).to_string() } else { i.t(K::EmptyViewOnly).to_string() })>
                    <Show when=move || ctx.can_write.get()>
                        <button class="primary" on:click=move |_| ctx.pick_files.run(())><I icon=Icon::Upload/>{tr(K::UploadFiles)}</button>
                        <button class="secondary" on:click=move |_| ctx.pick_folder.run(())><I icon=Icon::Folder/>{tr(K::UploadFolder)}</button>
                    </Show>
                </EmptyState>
            }
            .into_any()
        } else {
            view! {
                <div class="list" class:selecting=move || { count.get() > 0 } role="grid" aria-multiselectable="true">
                <div class="list-head" role="row">
                    <label class="row-check head-check" title=move || i.t(K::SelectAll)>
                        <input type="checkbox" aria-label=move || i.t(K::SelectAll) prop:checked=move || all.get()
                            prop:indeterminate=move || { count.get() > 0 && !all.get() } on:change=toggle_all/>
                    </label>
                    <Show when=move || count.get() == 0 fallback=move || view! { <BulkBar/> }>
                        <SortHead by=SortBy::Name label=K::Name class="col-name"/>
                        <SortHead by=SortBy::Modified label=K::Modified class="col-mod"/>
                        <SortHead by=SortBy::Size label=K::Size class="col-size"/>
                    </Show>
                </div>
                <ul class="items" role="list">
                    <For each=move || items.get() key=|it| (it.id.clone(), it.space.clone(), it.name.clone(), it.modified, it.shared.as_ref().map(|s| s.people)) let:item>
                        <Row item=item/>
                    </For>
                </ul>
                <Show when=move || items.with(Vec::is_empty)><p class="muted center pad">{tr(K::NoMatch)}</p></Show>
                </div>
            }
            .into_any()
        }
    }
}

/// What can be done with the ticked items, in place of the column heads.
#[component]
fn BulkBar() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let n = move || crate::i18n::digits(i.lang.get(), &ctx.selected.with(Vec::len).to_string());
    let n_picked = move || ctx.selected.with(Vec::len);
    let app2 = app.clone();
    view! {
        <div class="bulk" role="toolbar" aria-label=move || i.f(K::SelectedCount, &[&n()])>
            <span class="bulk-count" aria-live="polite">{move || i.f(K::SelectedCount, &[&n()])}</span>
            <div class="bulk-actions">
                <Show when=move || (n_picked() > 0)>
                    <button class="ghost small" on:click={let app = app.clone(); move |_| download_many(app.clone(), i, toasts, picked_items(ctx))}>
                        <I icon=Icon::Download/><span class="btn-label">{tr(K::Download)}</span>
                    </button>
                </Show>
                <Show when=move || ctx.can_write.get()>
                    <button class="ghost small" on:click=move |_| ctx.dialog.set(Dialog::Move(picked_items(ctx)))>
                        <I icon=Icon::Move/><span class="btn-label">{tr(K::Move)}</span>
                    </button>
                    <button class="ghost small danger-text" on:click={let app = app2.clone(); move |_| move_to_trash(app.clone(), ctx, i, toasts, picked_items(ctx))}>
                        <I icon=Icon::Trash/><span class="btn-label">{tr(K::Delete)}</span>
                    </button>
                </Show>
                <button class="ghost icon-only small" aria-label=move || i.t(K::ClearSelection) title=move || i.t(K::ClearSelection)
                    on:click=move |_| ctx.selected.set(vec![])><I icon=Icon::Close/></button>
            </div>
        </div>
    }
}

#[component]
fn Row(item: Item) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let app = use_app();
    let i = use_i18n();
    let toasts = expect_context::<Toasts>();
    let navigate = use_navigate();
    let menu = RwSignal::new(false);
    // Where a right-click opened the menu; None when the ⋮ button did.
    let at = RwSignal::new(None::<(i32, i32)>);
    let (icon, tint, size) = match &item.kind {
        ItemKind::Folder => (Icon::Folder, "", None),
        ItemKind::File { size, mime } => {
            let (ic, t) = file_kind(&item.name, mime);
            (ic, t, Some(*size))
        }
    };
    let folder = item.is_folder();
    let id = item.id.clone();
    let checked = {
        let id = id.clone();
        Memo::new(move |_| ctx.selected.with(|s| s.contains(&id)))
    };
    let toggle = {
        let id = id.clone();
        move |range: bool| {
            let id = id.clone();
            if range {
                if let Some(a) = ctx.anchor.get_untracked() {
                    let ids: Vec<String> = ctx.visible.with_untracked(|v| v.iter().map(|it| it.id.clone()).collect());
                    if let (Some(x), Some(y)) = (ids.iter().position(|k| *k == a), ids.iter().position(|k| *k == id)) {
                        let (lo, hi) = (x.min(y), x.max(y));
                        ctx.selected.update(|s| {
                            for k in &ids[lo..=hi] {
                                if !s.contains(k) {
                                    s.push(k.clone());
                                }
                            }
                        });
                        return;
                    }
                }
            }
            ctx.selected.update(|s| {
                if let Some(p) = s.iter().position(|k| *k == id) {
                    s.remove(p);
                } else {
                    s.push(id.clone());
                }
            });
            ctx.anchor.set(Some(id));
        }
    };
    let it = item.clone();
    let open_it = StoredValue::new({
        let it = it.clone();
        let navigate = navigate.clone();
        move || {
            if it.is_folder() && it.id.is_empty() {
                navigate(&format!("/s/{}", it.space), Default::default());
            } else if it.shared.as_ref().is_some_and(|s| s.broken) {
                navigate(&format!("/s/{}", it.space), Default::default());
            } else if it.is_folder() {
                navigate(&format!("/s/{}/{}", it.space, it.id), Default::default());
            } else {
                ctx.open_file.set(Some(it.clone()));
            }
        }
    });
    let open = {
        let toggle = toggle.clone();
        move |e: leptos::ev::MouseEvent| {
            // Ctrl/Cmd+click ticks, Shift+click ticks a range, a plain
            // click opens (one click to open, as people asked for).
            if e.ctrl_key() || e.meta_key() || e.shift_key() || !ctx.selected.with_untracked(Vec::is_empty) {
                e.prevent_default();
                toggle(e.shift_key());
            } else {
                open_it.with_value(|f| f());
            }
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
            download_many(app.clone(), i, toasts, vec![it.clone()]);
        }
    };
    let set = move |d: Dialog| {
        menu.set(false);
        ctx.dialog.set(d);
    };
    let (r, m, d) = (item.clone(), item.clone(), item.clone());
    let sh = StoredValue::new(item.clone());
    let broken = item.shared.as_ref().is_some_and(|s| s.broken);
    let shared_badge = item.shared.clone().filter(|s| !s.broken).map(|s| {
        let me = use_app().account.get_untracked().map(|a| a.username).unwrap_or_default();
        let title = move || {
            if !s.by.is_empty() && s.by != me {
                i.f(K::SharedBy, &[&s.by])
            } else if s.people == 0 {
                i.t(K::SharedOnlyYou).to_string()
            } else if s.people == 1 {
                i.t(K::SharedWithOne).to_string()
            } else {
                i.f(K::SharedWithCount, &[&crate::i18n::digits(i.lang.get(), &s.people.to_string())])
            }
        };
        view! { <span class="shared-tag" title=title.clone() aria-label=title><I icon=Icon::People/></span> }
    });
    let app_row = StoredValue::new(app.clone());
    let menu_close = move || menu.set(false);
    let menu_wrap = NodeRef::<html::Div>::new();
    let menu_el = NodeRef::<html::Div>::new();
    dismissable(menu, menu_wrap);
    crate::ui::focus_first_item(menu_el);
    // A right-click menu opens where the pointer is, kept on screen.
    Effect::new(move |_| {
        let (Some(el), Some((x, y))) = (menu_el.get(), at.get()) else { return };
        let w = window();
        let vw = w.inner_width().ok().and_then(|v| v.as_f64()).unwrap_or(1024.0) as i32;
        let vh = w.inner_height().ok().and_then(|v| v.as_f64()).unwrap_or(768.0) as i32;
        let r = el.get_bounding_client_rect();
        let (mw, mh) = (r.width() as i32, r.height() as i32);
        let rtl = document().document_element().and_then(|e| e.get_attribute("dir")).as_deref() == Some("rtl");
        let left = if rtl { (x - mw).max(8) } else { x.min(vw - mw - 8).max(8) };
        let top = if y + mh + 8 > vh { (y - mh).max(8) } else { y };
        let st = web_sys::HtmlElement::style(&el);
        let _ = st.set_property("left", &format!("{left}px"));
        let _ = st.set_property("top", &format!("{top}px"));
    });
    let on_context = move |e: leptos::ev::MouseEvent| {
        e.prevent_default();
        at.set(Some((e.client_x(), e.client_y())));
        menu.set(true);
    };
    let toggle_box = toggle.clone();
    let toggle_menu = toggle.clone();
    let name_for_check = item.name.clone();
    view! {
        <li class="row" class:broken=broken class:selected=selected class:checked=move || checked.get() class:folder=folder on:contextmenu=on_context
            aria-selected=move || checked.get().to_string()>
            <label class="row-check" on:click=|e| e.stop_propagation()>
                <input type="checkbox" prop:checked=move || checked.get()
                    aria-label=move || i.f(K::SelectItem, &[&name_for_check])
                    on:click=move |e: leptos::ev::MouseEvent| { e.prevent_default(); toggle_box(e.shift_key()) }/>
            </label>
            <button class="row-main" on:click=open>
                <span class=format!("row-icon {tint}") class:is-folder=folder><I icon=icon/></span>
                <span class="col-name name"><span class="name-text" dir="auto">{if broken { i.t(K::BrokenSpace).to_string() } else { item.name.clone() }}</span>{shared_badge}</span>
                <span class="col-mod muted">{move || when(i.lang.get(), item.modified)}<span class="by">" · "<bdi>{item.modified_by.clone()}</bdi></span></span>
                <span class="col-size muted">{move || size.map(|s| human_size(i.lang.get(), s)).unwrap_or_else(|| "—".into())}</span>
            </button>
            <div class="col-menu menu-wrap" node_ref=menu_wrap>
                <button class="ghost icon-only" aria-haspopup="menu" aria-expanded=move || menu.get().to_string()
                    aria-label={let n = item.name.clone(); move || format!("{} · {}", i.t(K::More), n)}
                    on:click=move |e| { e.stop_propagation(); at.set(None); menu.update(|m| *m = !*m) }>
                    <I icon=Icon::More/>
                </button>
                {move || { let (r, m, d, dl, tm) = (r.clone(), m.clone(), d.clone(), dl.clone(), toggle_menu.clone()); menu.get().then(move || view! {
                    <div class="menu" class:at-pointer=move || at.get().is_some() role="menu" on:keydown=menu_keys node_ref=menu_el>
                        <button role="menuitem" on:click=move |_| { menu.set(false); tm(false) }>
                            <I icon=Icon::Check/>{tr(K::Select)}
                        </button>
                        <button role="menuitem" on:click=move |_| { menu.set(false); open_it.with_value(|f| f()) }>
                            {if folder { view! { <I icon=Icon::Open/> } } else { view! { <I icon=Icon::Eye/> } }}
                            {if folder { tr(K::Open) } else { tr(K::Preview) }}
                        </button>
                        <button role="menuitem" on:click=dl.clone()><I icon=Icon::Download/>{tr(K::Download)}</button>
                        {(!broken).then(|| view! {
                            <button role="menuitem" data-act="share" on:click=move |_| set(Dialog::Share(Some(sh.get_value())))><I icon=Icon::People/>{tr(K::Share)}</button>
                        })}
                        {ctx.can_write.get_untracked().then(|| view! {
                            <button role="menuitem" on:click=move |_| set(Dialog::Rename(r.clone()))><I icon=Icon::Pencil/>{tr(K::Rename)}</button>
                            <button role="menuitem" on:click=move |_| set(Dialog::Move(vec![m.clone()]))><I icon=Icon::Move/>{tr(K::Move)}</button>
                            <div class="menu-sep" role="separator"></div>
                            <button role="menuitem" class="danger" on:click=move |_| { menu_close(); move_to_trash(app_row.get_value(), ctx, i, toasts, vec![d.clone()]) }><I icon=Icon::Trash/>{tr(K::Delete)}</button>
                        })}
                    </div>
                }) }}
            </div>
        </li>
    }
}

/// Queues a file in the transfers panel. It is fetched and checked chunk by
/// chunk, and saved as a download only once the whole file has passed.
fn download(app: AppState, i: I18n, toasts: Toasts, item: Item) {
    let _ = (i, toasts);
    let ItemKind::File { size, .. } = item.kind else { return };
    let name = item.name.clone();
    let run: Run = Rc::new(move |progress, ticket| {
        let (app, item) = (app.clone(), item.clone());
        Box::pin(async move {
            // Large files go to disk as they arrive, where the browser can.
            if size >= crate::client::stream::STREAM_MIN && crate::client::stream::supported() {
                if let Some((id, port)) = crate::client::stream::open(&item.name, size).await {
                    crate::client::stream::start(&id);
                    return app.client().download_stream(&item, port, progress, ticket).await;
                }
            }
            let blob = app.client().download_blob(&item, progress, ticket).await?;
            // Always saved as a download with a neutral type, never opened
            // in this page.
            save_blob(&blob, &item.name);
            Ok(())
        })
    });
    transfers().add(Dir::Down, name, size, run);
}

/// Full-size viewer, as in mature drives: the file large in the middle,
/// previous and next with the arrow keys, details beside it. Files that
/// can't be shown safely get a card with Download instead.
/// Several items, or a folder, as one zip in the transfers panel (a single
/// file downloads as itself). Every file in it is checked as in download().
pub(crate) fn download_many(app: AppState, i: I18n, toasts: Toasts, items: Vec<Item>) {
    let Some(first) = items.first().cloned() else { return };
    if items.len() == 1 && !first.is_folder() {
        return download(app, i, toasts, first);
    }
    let space = first.space.clone();
    let ids: Vec<String> = items.iter().filter(|it| it.space == space).map(|it| it.id.clone()).collect();
    let name = if items.len() == 1 {
        format!("{}.zip", first.name)
    } else {
        let day: String = String::from(js_sys::Date::new_0().to_iso_string()).chars().take(10).collect();
        format!("Sealstone {day}.zip")
    };
    leptos::task::spawn_local(async move {
        let size = match app.client().zip_plan(&space, &ids).await {
            Ok((_, size)) => size,
            Err(e) => return report(i, toasts, &e),
        };
        let (space, ids) = (Rc::new(space), Rc::new(ids));
        let zip_name = name.clone();
        let run: Run = Rc::new(move |progress, ticket| {
            let (app, space, ids, name) = (app.clone(), space.clone(), ids.clone(), zip_name.clone());
            Box::pin(async move {
                if size >= crate::client::stream::STREAM_MIN && crate::client::stream::supported() {
                    if let Some((id, port)) = crate::client::stream::open(&name, size).await {
                        crate::client::stream::start(&id);
                        return app.client().download_zip(&space, &ids, Some(port), progress, ticket).await.map(|_| ());
                    }
                }
                let blob = app.client().download_zip(&space, &ids, None, progress, ticket).await?;
                if let Some(blob) = blob {
                    save_blob(&blob, &name);
                }
                Ok(())
            })
        });
        transfers().add(Dir::Down, name, size, run);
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
    // Neighbours among the files on screen (folders are skipped).
    let files = Memo::new(move |_| ctx.visible.with(|v| v.iter().filter(|it| !it.is_folder()).cloned().collect::<Vec<_>>()));
    let pos = {
        let id = item.id.clone();
        Memo::new(move |_| files.with(|f| f.iter().position(|it| it.id == id)))
    };
    let step = move |d: i32| {
        let (Some(p), n) = (pos.get_untracked(), files.with_untracked(Vec::len)) else { return };
        let q = p as i32 + d;
        if q >= 0 && (q as usize) < n {
            ctx.open_file.set(files.with_untracked(|f| f.get(q as usize).cloned()));
        }
    };
    let rtl = move || i.lang.get().dir() == "rtl";
    let keys = window_event_listener(ev::keydown, move |e| {
        if ctx.dialog.get_untracked() != Dialog::None || typing() {
            return;
        }
        // The arrow that points to the next file follows the reading direction.
        let fwd = if rtl() { "ArrowLeft" } else { "ArrowRight" };
        let back = if rtl() { "ArrowRight" } else { "ArrowLeft" };
        let k = e.key();
        if k == fwd {
            e.prevent_default();
            step(1);
        } else if k == back {
            e.prevent_default();
            step(-1);
        }
    });
    on_cleanup(move || keys.remove());
    // The page behind doesn't scroll while the viewer is up.
    if let Some(b) = document().body() {
        let _ = b.class_list().add_1("viewer-open");
    }
    on_cleanup(|| {
        if let Some(b) = document().body() {
            let _ = b.class_list().remove_1("viewer-open");
        }
    });
    let close_btn = NodeRef::<html::Button>::new();
    Effect::new(move |_| {
        if let Some(b) = close_btn.get() {
            let _ = b.focus();
        }
    });
    // Details beside the file by default on wide screens; on phones the
    // file gets the room unless the person asked for details.
    let wide = window().inner_width().ok().and_then(|v| v.as_f64()).unwrap_or(1024.0) > 900.0;
    let details = RwSignal::new(match crate::app::pref("sealstone.details").as_deref() {
        Some("off") => false,
        Some("on") => true,
        _ => wide,
    });
    let first = StoredValue::new(true);
    Effect::new(move |_| {
        let d = details.get();
        // Only a person's own click is remembered.
        if first.get_value() {
            first.set_value(false);
        } else {
            crate::app::set_pref("sealstone.details", if d { "on" } else { "off" });
        }
    });
    let dl = {
        let item = item.clone();
        let app = app.clone();
        move |_| download(app.clone(), i, toasts, item.clone())
    };
    let dl2 = dl.clone();
    let item_name = item.name.clone();
    let (ic, tint) = file_kind(&item.name, &mime);
    let type_text = crate::ui::icons::type_label(&item.name).unwrap_or_else(|| "—".into());
    let counter = move || {
        let n = files.with(Vec::len);
        pos.get().map(|p| i.f(K::NOfM, &[&crate::i18n::digits(i.lang.get(), &(p + 1).to_string()), &crate::i18n::digits(i.lang.get(), &n.to_string())]))
    };
    view! {
        <aside class="preview viewer" class:with-details=move || details.get() role="dialog" aria-modal="true" aria-label=item_name>
            <header>
                <button class="ghost icon-only close" node_ref=close_btn aria-label=move || i.t(K::Close) on:click=move |_| ctx.open_file.set(None)><I icon=Icon::Close/></button>
                <span class=format!("row-icon {tint}")><I icon=ic/></span>
                <h2 class="name" dir="auto">{item.name.clone()}</h2>
                <div class="viewer-actions">
                    <span class="muted small counter">{counter}</span>
                    <button class="ghost icon-only" aria-label=move || i.t(K::Previous) title=move || i.t(K::Previous)
                        disabled=move || pos.get().is_none_or(|p| p == 0) on:click=move |_| step(-1)><I icon=Icon::ChevronEnd class="rev"/></button>
                    <button class="ghost icon-only" aria-label=move || i.t(K::Next) title=move || i.t(K::Next)
                        disabled=move || pos.get().is_none_or(|p| p + 1 >= files.with(Vec::len)) on:click=move |_| step(1)><I icon=Icon::ChevronEnd/></button>
                    <button class="ghost icon-only" aria-label=move || i.t(K::Details) title=move || i.t(K::Details)
                        aria-pressed=move || details.get().to_string() on:click=move |_| details.update(|d| *d = !*d)><I icon=Icon::Info/></button>
                    <button class="primary" on:click=dl><I icon=Icon::Download/><span class="btn-label">{tr(K::Download)}</span></button>
                </div>
            </header>
            <div class="viewer-main">
                <div class="preview-body">
                    <Suspense fallback=move || view! { <div class="center pad"><Spinner/><p class="muted">{i.t(K::Decrypting)}</p></div> }>
                        {move || content.get().map(|r| match r {
                            Ok(Some(PreviewData::Image(u))) => view! { <img src=u alt=""/> }.into_any(),
                            Ok(Some(PreviewData::Text(t))) => view! { <pre dir="auto">{t}</pre> }.into_any(),
                            Ok(None) => {
                                let dl = dl2.clone();
                                view! {
                                    <div class="no-preview">
                                        <span class=format!("row-icon big {tint}")><I icon=ic/></span>
                                        <p class="strong">{tr(K::NoPreview)}</p>
                                        <p class="muted small">{tr(K::NoPreviewBody)}</p>
                                        <button class="secondary" on:click=dl><I icon=Icon::Download/>{tr(K::Download)}</button>
                                    </div>
                                }.into_any()
                            }
                            Err(e) => view! { <ErrorState text=err_text(i, &e) retry=Callback::new(move |_| content.refetch())/> }.into_any(),
                        })}
                    </Suspense>
                </div>
                <Show when=move || details.get()>
                    <dl class="facts">
                        <div><dt>{tr(K::Type)}</dt><dd>{type_text.clone()}</dd></div>
                        <div><dt>{tr(K::Size)}</dt><dd>{move || human_size(i.lang.get(), size)}</dd></div>
                        <div><dt>{tr(K::Modified)}</dt><dd>{move || when(i.lang.get(), item.modified)}</dd></div>
                        <div><dt>{tr(K::ModifiedBy)}</dt><dd><bdi>{item.modified_by.clone()}</bdi></dd></div>
                        <p class="muted small facts-note"><I icon=Icon::Lock/>{tr(K::DecryptedHere)}</p>
                    </dl>
                </Show>
            </div>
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
        Dialog::Move(v) if v.len() == 1 => i.f(K::MoveTitle, &[&v[0].name]),
        Dialog::Move(v) => i.f(K::MoveManyTitle, &[&crate::i18n::digits(i.lang.get(), &v.len().to_string())]),
        Dialog::Share(Some(it)) => i.f(K::PeopleIn, &[&it.name]),
        Dialog::Share(None) => i.f(K::PeopleIn, &[&space_info.get().map(|s| s.name).unwrap_or_default()]),
        Dialog::None => String::new(),
    });
    let wide = Signal::derive(move || matches!(ctx.dialog.get(), Dialog::Share(_)));
    let spaces = use_app().spaces;
    // An item already shared opens its own space's people; one of your own
    // files not shared yet opens the form that shares it.
    // Read once per opening: the dialog keeps its own state while sharing
    // changes the lists underneath it.
    let target = Memo::new(move |_| match ctx.dialog.get() {
        Dialog::Share(Some(it)) if it.shared.is_some() => {
            spaces.with_untracked(|v| v.as_ref().and_then(|v| v.iter().find(|s| s.id == it.space).cloned())).map(|s| (s, None))
        }
        Dialog::Share(Some(it)) => space_info.get_untracked().map(|s| if s.personal { (s, Some(it)) } else { (s, None) }),
        Dialog::Share(None) => space_info.get_untracked().map(|s| (s, None)),
        _ => None,
    });
    view! {
        <Show when=move || !wide.get()>
            <Modal open=open title=title>
                {move || match ctx.dialog.get() {
                    Dialog::NewFolder => view! { <NameForm item=None/> }.into_any(),
                    Dialog::Rename(it) => view! { <NameForm item=Some(it)/> }.into_any(),
                    Dialog::Move(v) => view! { <MoveForm items=v/> }.into_any(),
                    _ => ().into_any(),
                }}
            </Modal>
        </Show>
        <Show when=move || wide.get()>
            <Modal open=open title=title wide=true>
                {move || target.get().map(|(s, item)| match item {
                    Some(item) => view! { <super::share::People space=s item=item on_close=Callback::new(move |_| open.set(false))/> }.into_any(),
                    None => view! { <super::share::People space=s on_close=Callback::new(move |_| open.set(false))/> }.into_any(),
                })}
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
                Err(e) => {
                    error.try_set(Some(err_text(i, &e)));
                }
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

/// Moves items to the trash at once, with Undo on the note: nothing is
/// lost until someone empties the trash, so no question first.
fn move_to_trash(app: AppState, ctx: Ctx, i: I18n, toasts: Toasts, items: Vec<Item>) {
    if items.is_empty() {
        return;
    }
    leptos::task::spawn_local(async move {
        let mut done = Vec::new();
        let mut failed = None;
        for item in items {
            match app.client().delete(&item).await {
                Ok(()) => done.push(item),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        if !done.is_empty() {
            // The page may be gone by now (the person moved on): use try_*.
            if ctx.open_file.try_get_untracked().flatten().is_some_and(|f| done.iter().any(|d| d.id == f.id)) {
                ctx.open_file.try_set(None);
            }
            ctx.selected.try_update(|s| s.retain(|id| !done.iter().any(|d| d.id == *id)));
            app.changed();
            let text = if done.len() == 1 {
                i.f(K::MovedToTrash, &[&done[0].name])
            } else {
                i.f(K::MovedManyToTrash, &[&crate::i18n::digits(i.lang.get_untracked(), &done.len().to_string())])
            };
            let undo = {
                let app = app.clone();
                Callback::new(move |_| {
                    let app = app.clone();
                    let done = done.clone();
                    leptos::task::spawn_local(async move {
                        for item in &done {
                            if let Err(e) = app.client().restore(item).await {
                                report(i, toasts, &e);
                                break;
                            }
                        }
                        app.changed();
                    });
                })
            };
            toasts.with_action(text, i.t(K::Undo).into(), undo);
        }
        if let Some(e) = failed {
            report(i, toasts, &e);
        }
    });
}

/// Browse folders of the same space and pick where the item goes.
#[component]
fn MoveForm(items: Vec<Item>) -> impl IntoView {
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
                // Only folders of this space: a shared folder shown here is a space of its own.
                let path: Vec<Crumb> = path.into_iter().filter(|c| !c.shared_root && c.space.as_ref().is_none_or(|x| *x == s)).collect();
                (items.into_iter().filter(|x| x.is_folder() && x.space == s && x.shared.is_none()).collect::<Vec<_>>(), path)
            }
        })
    };
    let moving: Vec<String> = items.iter().map(|it| it.id.clone()).collect();
    let here_ok = {
        let moving = moving.clone();
        move || {
            let cur = at.get();
            // Not into itself, and not where it already is.
            !cur.as_ref().is_some_and(|c| moving.contains(c)) && cur != ctx.folder.get_untracked()
        }
    };
    let go = move |_| {
        busy.set(true);
        let app = app.clone();
        let items = items.clone();
        leptos::task::spawn_local(async move {
            let to = at.get_untracked();
            let mut failed = None;
            for item in &items {
                if let Err(e) = app.client().move_to(item, to.as_deref()).await {
                    failed = Some(e);
                    break;
                }
            }
            app.changed();
            match failed {
                None => {
                    ctx.selected.try_set(vec![]);
                    ctx.dialog.try_set(Dialog::None);
                }
                Some(e) => {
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
                            {folders.into_iter().filter(|f| !moving.contains(&f.id)).map(|f| {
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

/// At most this many files and folders in one upload.
const MAX_BATCH: usize = 10_000;

/// One thing to upload: a file (or, with no file, an empty folder) and the
/// folders it sits in below the folder it was dropped on.
pub struct Upload {
    dirs: Vec<String>,
    file: Option<web_sys::File>,
}

/// A folder name from the person's computer, or None if it can't be one.
fn dir_name(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty() && s != "." && s != ".." && s.chars().count() <= 255).then(|| s.to_string())
}

/// Files from a file input; with `folders`, keeps each file's folder path.
fn from_list(files: &web_sys::FileList, folders: bool) -> Vec<Upload> {
    (0..files.length())
        .filter_map(|n| files.item(n))
        .filter_map(|f| {
            let mut dirs = Vec::new();
            if folders {
                let rel = js_sys::Reflect::get(&f, &"webkitRelativePath".into()).ok().and_then(|v| v.as_string()).unwrap_or_default();
                let mut parts: Vec<&str> = rel.split('/').collect();
                parts.pop(); // the file's own name
                for p in parts {
                    dirs.push(dir_name(p)?);
                }
            }
            Some(Upload { dirs, file: Some(f) })
        })
        .collect()
}

/// Entries of a drop (files and folders), taken while the event lasts.
fn dropped_entries(dt: &web_sys::DataTransfer) -> Vec<JsValue> {
    let items = dt.items();
    let mut out = Vec::new();
    for n in 0..items.length() {
        let Some(item) = items.get(n) else { continue };
        if item.kind() != "file" {
            continue;
        }
        let get = js_sys::Reflect::get(&item, &"webkitGetAsEntry".into()).ok().and_then(|f| f.dyn_into::<js_sys::Function>().ok());
        if let Some(entry) = get.and_then(|f| f.call0(&item).ok()).filter(|e| !e.is_null() && !e.is_undefined()) {
            out.push(entry);
        }
    }
    out
}

/// Calls `obj.method(success, error)` and waits for the callback.
async fn callback(obj: &JsValue, method: &str) -> Option<JsValue> {
    let f: js_sys::Function = js_sys::Reflect::get(obj, &method.into()).ok()?.dyn_into().ok()?;
    let obj = obj.clone();
    let p = js_sys::Promise::new(&mut |ok, err| {
        let _ = f.call2(&obj, &ok, &err);
    });
    wasm_bindgen_futures::JsFuture::from(p).await.ok()
}

/// Walks a dropped file or folder, depth first.
fn walk<'a>(entry: JsValue, dirs: Vec<String>, out: &'a mut Vec<Upload>) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'a>> {
    Box::pin(async move {
        if out.len() > MAX_BATCH {
            return;
        }
        let flag = |k: &str| js_sys::Reflect::get(&entry, &k.into()).ok().and_then(|v| v.as_bool()).unwrap_or(false);
        let name = js_sys::Reflect::get(&entry, &"name".into()).ok().and_then(|v| v.as_string()).unwrap_or_default();
        if flag("isFile") {
            if let Some(f) = callback(&entry, "file").await.and_then(|f| f.dyn_into::<web_sys::File>().ok()) {
                out.push(Upload { dirs, file: Some(f) });
            }
        } else if flag("isDirectory") {
            let Some(name) = dir_name(&name) else { return };
            let mut here = dirs;
            here.push(name);
            out.push(Upload { dirs: here.clone(), file: None });
            let Some(reader) = js_sys::Reflect::get(&entry, &"createReader".into())
                .ok()
                .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
                .and_then(|f| f.call0(&entry).ok())
            else {
                return;
            };
            // readEntries hands back a batch at a time until it returns none.
            loop {
                let Some(batch) = callback(&reader, "readEntries").await else { break };
                let batch: js_sys::Array = batch.unchecked_into();
                if batch.length() == 0 || out.len() > MAX_BATCH {
                    break;
                }
                for e in batch.iter() {
                    walk(e, here.clone(), out).await;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, size: u64, modified: u64) -> Item {
        Item {
            id: name.into(),
            space: "s".into(),
            name: name.into(),
            kind: ItemKind::File { size, mime: String::new() },
            modified,
            modified_by: "a".into(),
            shared: None,
        }
    }

    #[test]
    fn names_sort_like_people_expect() {
        let mut v = vec![file("file 10", 1, 1), file("File 2", 1, 1), file("a", 1, 1)];
        v.push(Item { kind: ItemKind::Folder, ..file("zeta", 0, 0) });
        sort_items(&mut v, Sort { by: SortBy::Name, desc: false });
        let names: Vec<_> = v.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["zeta", "a", "File 2", "file 10"]);
    }

    #[test]
    fn size_and_date_sort_keep_folders_first() {
        let mut v = vec![file("small", 1, 9), file("big", 9, 1), Item { kind: ItemKind::Folder, ..file("dir", 0, 0) }];
        sort_items(&mut v, Sort { by: SortBy::Size, desc: true });
        assert_eq!(v.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["dir", "big", "small"]);
        sort_items(&mut v, Sort { by: SortBy::Modified, desc: true });
        assert_eq!(v.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["dir", "small", "big"]);
    }

    #[test]
    fn sort_choice_round_trips() {
        for s in [Sort { by: SortBy::Size, desc: true }, Sort { by: SortBy::Name, desc: false }] {
            assert_eq!(Sort::from_code(&s.code()), s);
        }
        assert_eq!(Sort::from_code("junk"), Sort { by: SortBy::Name, desc: false });
        assert_eq!(Sort { by: SortBy::Name, desc: false }.toggle(SortBy::Modified), Sort { by: SortBy::Modified, desc: true });
    }
}
