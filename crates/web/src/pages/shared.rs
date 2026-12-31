//! Shared with me: files and folders other people shared with you. What
//! you share yourself stays where it is in My files, marked as shared.

use super::shell::Shell;
use crate::app::use_app;
use crate::client::{Item, ItemKind, Role};
use crate::i18n::{K, err_text, tr, use_i18n, when};
use crate::ui::icons::{I, Icon, file_kind};
use crate::ui::{EmptyState, ErrorState, SkeletonRows, human_size};
use leptos::prelude::*;
use leptos_router::components::A;

/// Where an item opens: a folder's page, or its folder's page with the
/// file shown.
fn href(it: &Item) -> String {
    match (&it.kind, it.id.is_empty() || it.shared.as_ref().is_some_and(|s| s.broken)) {
        (_, true) => format!("/s/{}", it.space),
        (ItemKind::Folder, false) => format!("/s/{}/{}", it.space, it.id),
        (ItemKind::File { .. }, false) => format!("/s/{}?open={}", it.space, it.id),
    }
}

#[component]
pub fn SharedWithMe() -> impl IntoView {
    let app = use_app();
    let i = use_i18n();
    let items = {
        let app = app.clone();
        LocalResource::new(move || {
            let app = app.clone();
            app.changes.track();
            async move { app.client().shared_with_me().await }
        })
    };
    view! {
        <Shell>
            <section class="drive shared-page">
                <header class="toolbar">
                    <nav class="crumbs" aria-label="Breadcrumb"><h1 class="crumb-current" aria-current="page">{tr(K::SharedWithMe)}</h1></nav>
                </header>
                <div class="content"><div class="listing">
                    <Suspense fallback=|| view! { <SkeletonRows/> }>
                        {move || items.get().map(|r| match r {
                            Err(e) => view! { <ErrorState text=err_text(i, &e) retry=Callback::new(move |_| items.refetch())/> }.into_any(),
                            Ok(v) if v.is_empty() => view! {
                                <EmptyState icon=Icon::People title=K::SharedWithMe body=Signal::derive(move || i.t(K::SharedWithMeEmpty).to_string())/>
                            }.into_any(),
                            Ok(v) => view! {
                                <div class="list" role="grid">
                                    <div class="list-head" role="row">
                                        <span class="col-name" role="columnheader">{tr(K::Name)}</span>
                                        <span class="col-mod" role="columnheader">{tr(K::Modified)}</span>
                                        <span class="col-size" role="columnheader">{tr(K::Size)}</span>
                                    </div>
                                    <ul class="items" role="list">
                                        {v.into_iter().map(|it| {
                                            let broken = it.shared.as_ref().is_some_and(|s| s.broken);
                                            let (icon, tint, size) = match &it.kind {
                                                ItemKind::Folder => (Icon::Folder, "", None),
                                                ItemKind::File { size, mime } => {
                                                    let (ic, t) = file_kind(&it.name, mime);
                                                    (ic, t, Some(*size))
                                                }
                                            };
                                            let folder = it.is_folder();
                                            let by = it.shared.as_ref().map(|s| s.by.clone()).unwrap_or_default();
                                            let view_only = it.shared.as_ref().is_some_and(|s| s.role == Role::Viewer);
                                            let name = if broken { i.t(K::BrokenSpace).to_string() } else { it.name.clone() };
                                            let modified = it.modified;
                                            view! {
                                                <li class="row" class:folder=folder class:broken=broken>
                                                    <A href=href(&it) attr:class="row-main">
                                                        <span class=format!("row-icon {tint}") class:is-folder=folder><I icon=if broken { Icon::Alert } else { icon }/></span>
                                                        <span class="col-name name">
                                                            <span class="name-text" dir="auto">{name}</span>
                                                            {view_only.then(|| view! { <span class="tag">{tr(K::ViewOnly)}</span> })}
                                                        </span>
                                                        <span class="col-mod muted">
                                                            {move || if modified > 0 { when(i.lang.get(), modified) } else { String::new() }}
                                                            {(!by.is_empty()).then(|| { let by = by.clone(); view! { <span class="by">" · "{move || i.f(K::SharedBy, &[&by])}</span> } })}
                                                        </span>
                                                        <span class="col-size muted">{move || size.map(|s| human_size(i.lang.get(), s)).unwrap_or_else(|| "—".into())}</span>
                                                    </A>
                                                </li>
                                            }
                                        }).collect_view()}
                                    </ul>
                                </div>
                            }.into_any(),
                        })}
                    </Suspense>
                </div></div>
            </section>
        </Shell>
    }
}
