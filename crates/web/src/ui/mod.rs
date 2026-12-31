pub mod icons;
pub mod transfers;

use crate::i18n::{K, tr, use_i18n};
use icons::{I, Icon};
use leptos::ev;
use leptos::html;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

/// A labelled text field with an optional hint and error.
#[component]
pub fn Field(
    label: K,
    value: RwSignal<String>,
    #[prop(default = "text")] kind: &'static str,
    #[prop(optional)] hint: Option<K>,
    #[prop(optional, into)] error: Signal<Option<String>>,
    #[prop(optional)] autocomplete: &'static str,
    #[prop(optional)] autofocus: bool,
    #[prop(optional)] ltr: bool,
    #[prop(optional)] mono: bool,
    #[prop(optional)] id: &'static str,
) -> impl IntoView {
    let id = if id.is_empty() { format!("f-{:?}", label).to_lowercase() } else { id.to_string() };
    let hint_id = format!("{id}-hint");
    let err_id = format!("{id}-err");
    let shown = RwSignal::new(false);
    let is_password = kind == "password";
    // Caps Lock warning on password fields, as most sign-in pages do.
    let caps = RwSignal::new(false);
    let watch_caps = move |e: ev::KeyboardEvent| {
        if is_password {
            caps.set(e.get_modifier_state("CapsLock"));
        }
    };
    let input_type = move || if is_password && shown.get() { "text" } else { kind };
    let describedby = {
        let (h, e) = (hint_id.clone(), err_id.clone());
        move || {
            let mut v = vec![];
            if hint.is_some() {
                v.push(h.clone());
            }
            if error.get().is_some() {
                v.push(e.clone());
            }
            v.join(" ")
        }
    };
    let input_ref = NodeRef::<html::Input>::new();
    if autofocus {
        Effect::new(move |_| {
            if let Some(el) = input_ref.get() {
                let _ = el.focus();
            }
        });
    }
    let i = use_i18n();
    view! {
        <div class="field" class:invalid=move || error.get().is_some()>
            <label for=id.clone()>{tr(label)}</label>
            <div class="input-wrap">
                <input
                    node_ref=input_ref
                    id=id.clone()
                    type=input_type
                    dir=if ltr { "ltr" } else { "auto" }
                    class:mono=mono
                    autocomplete=autocomplete
                    spellcheck="false"
                    autocapitalize="off"
                    aria-invalid=move || error.get().is_some().to_string()
                    aria-describedby=describedby
                    prop:value=move || value.get()
                    on:input=move |e| value.set(event_target_value(&e))
                    on:keydown=watch_caps
                    on:keyup=watch_caps
                    on:blur=move |_| caps.set(false)
                />
                {is_password.then(|| view! {
                    <button type="button" class="reveal" on:click=move |_| shown.update(|s| *s = !*s)
                        aria-label=move || if shown.get() { i.t(K::Hide) } else { i.t(K::Show) }
                        aria-pressed=move || shown.get().to_string()>
                        {move || if shown.get() { view! { <I icon=Icon::EyeOff/> } } else { view! { <I icon=Icon::Eye/> } }}
                    </button>
                })}
            </div>
            <Show when=move || caps.get()>
                <p class="hint caps-on"><I icon=Icon::Alert/>{tr(K::CapsLockOn)}</p>
            </Show>
            {hint.map(|h| view! { <p class="hint" id=hint_id.clone()>{tr(h)}</p> })}
            <Show when=move || error.get().is_some()>
                <p class="error-text" id=err_id.clone() role="alert">{move || error.get().unwrap_or_default()}</p>
            </Show>
        </div>
    }
}

#[component]
pub fn Spinner() -> impl IntoView {
    view! { <span class="spinner" aria-hidden="true"></span> }
}

/// A modal dialog. Escape and the backdrop close it; focus moves inside,
/// Tab stays inside, the page behind doesn't scroll, and focus goes back
/// to whatever opened it. On phones it rises from the bottom as a sheet.
#[component]
pub fn Modal(open: RwSignal<bool>, title: Signal<String>, children: ChildrenFn, #[prop(optional)] wide: bool) -> impl IntoView {
    let panel = NodeRef::<html::Div>::new();
    let i = use_i18n();
    let title_id = "modal-title";
    // The element that had focus before the dialog opened.
    let opener = StoredValue::new_local(None::<web_sys::HtmlElement>);
    let was_open = StoredValue::new(false);
    Effect::new(move |_| {
        let now = open.get();
        let before = was_open.get_value();
        was_open.set_value(now);
        let body = document().body();
        if now && !before {
            opener.set_value(document().active_element().and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok()));
            if let Some(b) = &body {
                let _ = b.class_list().add_1("modal-open");
            }
        } else if !now && before {
            if let Some(b) = &body {
                let _ = b.class_list().remove_1("modal-open");
            }
            if let Some(el) = opener.get_value() {
                if el.is_connected() {
                    let _ = el.focus();
                }
            }
        }
    });
    Effect::new(move |_| {
        if open.get() {
            if let Some(el) = panel.get() {
                // Focus the first field; with none, the safe choice (Cancel),
                // else the close button. Never the button that acts, so a
                // stray Enter can't confirm anything (WAI-ARIA dialog pattern).
                let target = el
                    .query_selector(".modal-body input:not([type=hidden]), .modal-body select, .modal-body textarea")
                    .ok()
                    .flatten()
                    .or_else(|| el.query_selector(".modal-body button.secondary").ok().flatten())
                    .or_else(|| el.query_selector("button").ok().flatten());
                if let Some(t) = target.and_then(|t| t.dyn_into::<web_sys::HtmlElement>().ok()) {
                    let _ = t.focus();
                }
            }
        }
    });
    on_cleanup(move || {
        if was_open.try_get_value().unwrap_or(false) {
            if let Some(b) = document().body() {
                let _ = b.class_list().remove_1("modal-open");
            }
        }
    });
    let handle = window_event_listener(ev::keydown, move |e| {
        if !open.get_untracked() {
            return;
        }
        if e.key() == "Escape" {
            open.set(false);
        } else if e.key() == "Tab" {
            if let Some(el) = panel.get_untracked() {
                trap_tab(&el, &e);
            }
        }
    });
    on_cleanup(move || handle.remove());
    let children = StoredValue::new(children);
    view! {
        <Show when=move || open.get()>
            <div class="backdrop" on:click=move |_| open.set(false)></div>
            <div class="modal" class:wide=wide role="dialog" aria-modal="true" aria-labelledby=title_id node_ref=panel>
                <header>
                    <h2 id=title_id>{move || title.get()}</h2>
                    <button class="ghost icon-only" on:click=move |_| open.set(false) aria-label=move || i.t(K::Close)>
                        <I icon=Icon::Close/>
                    </button>
                </header>
                <div class="modal-body">{move || children.with_value(|c| c())}</div>
            </div>
        </Show>
    }
}

const FOCUSABLE: &str = "a[href], button:not([disabled]), input:not([disabled]):not([type=hidden]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex='-1'])";

/// Keeps Tab and Shift+Tab inside `root`.
fn trap_tab(root: &web_sys::HtmlElement, e: &web_sys::KeyboardEvent) {
    let Ok(list) = root.query_selector_all(FOCUSABLE) else { return };
    let items: Vec<web_sys::HtmlElement> = (0..list.length())
        .filter_map(|n| list.item(n))
        .filter_map(|n| n.dyn_into::<web_sys::HtmlElement>().ok())
        .filter(|el| el.offset_parent().is_some())
        .collect();
    let (Some(first), Some(last)) = (items.first(), items.last()) else { return };
    let active = document().active_element();
    let at = |el: &web_sys::HtmlElement| active.as_ref().is_some_and(|a| a == el.unchecked_ref::<web_sys::Element>());
    let inside = active.as_ref().is_some_and(|a| root.contains(Some(a)));
    if e.shift_key() && (at(first) || !inside) {
        e.prevent_default();
        let _ = last.focus();
    } else if !e.shift_key() && (at(last) || !inside) {
        e.prevent_default();
        let _ = first.focus();
    }
}

/// Closes a menu or popover on a press outside `wrap` (which holds both the
/// button that opens it and the menu itself) and on Escape, which also
/// puts focus back on the button.
pub fn dismissable(open: RwSignal<bool>, wrap: NodeRef<html::Div>) {
    let down = window_event_listener(ev::pointerdown, move |e| {
        if !open.get_untracked() {
            return;
        }
        let Some(el) = wrap.get_untracked() else { return };
        let inside = e.target().and_then(|t| t.dyn_into::<web_sys::Node>().ok()).is_some_and(|t| el.contains(Some(&t)));
        if !inside {
            open.set(false);
        }
    });
    let key = window_event_listener(ev::keydown, move |e| {
        if open.get_untracked() && e.key() == "Escape" {
            open.set(false);
            if let Some(btn) = wrap.get_untracked().and_then(|w| w.query_selector("[aria-haspopup], [aria-expanded]").ok().flatten()) {
                if let Ok(b) = btn.dyn_into::<web_sys::HtmlElement>() {
                    let _ = b.focus();
                }
            }
        }
    });
    on_cleanup(move || {
        down.remove();
        key.remove();
    });
}

/// Arrow keys, Home and End move between a menu's items. Put it on the
/// element with role="menu".
pub fn menu_keys(e: web_sys::KeyboardEvent) {
    let key = e.key();
    if !matches!(key.as_str(), "ArrowDown" | "ArrowUp" | "Home" | "End") {
        return;
    }
    let Some(menu) = e.current_target().and_then(|t| t.dyn_into::<web_sys::Element>().ok()) else { return };
    let Ok(list) = menu.query_selector_all("[role=menuitem]:not([disabled])") else { return };
    let items: Vec<web_sys::HtmlElement> = (0..list.length()).filter_map(|n| list.item(n)).filter_map(|n| n.dyn_into().ok()).collect();
    if items.is_empty() {
        return;
    }
    e.prevent_default();
    let active = document().active_element();
    let pos = items.iter().position(|el| active.as_ref().is_some_and(|a| a == el.unchecked_ref::<web_sys::Element>()));
    let n = items.len();
    let next = match (key.as_str(), pos) {
        ("Home", _) => 0,
        ("End", _) => n - 1,
        ("ArrowDown", Some(p)) => (p + 1) % n,
        ("ArrowDown", None) => 0,
        ("ArrowUp", Some(p)) => (p + n - 1) % n,
        _ => n - 1,
    };
    let _ = items[next].focus();
}

/// Moves focus to a menu's first item once it is on the page.
pub fn focus_first_item(menu: NodeRef<html::Div>) {
    Effect::new(move |_| {
        if let Some(m) = menu.get() {
            if let Some(b) = m.query_selector("[role=menuitem]").ok().flatten().and_then(|b| b.dyn_into::<web_sys::HtmlElement>().ok()) {
                let _ = b.focus();
            }
        }
    });
}

/// Grey placeholder rows shaped like the list, while it loads.
#[component]
pub fn SkeletonRows(#[prop(default = 6)] rows: usize) -> impl IntoView {
    let i = use_i18n();
    view! {
        <div class="skeleton" role="status" aria-label=move || i.t(K::Loading)>
            {(0..rows).map(|n| view! {
                <div class="skel-row" aria-hidden="true">
                    <span class="skel skel-icon"></span>
                    <span class="skel skel-name" data-w=(n % 3).to_string()></span>
                    <span class="skel skel-mod"></span>
                    <span class="skel skel-size"></span>
                </div>
            }).collect_view()}
        </div>
    }
}

/// A calm "nothing here" block: picture, title, a line, and any buttons.
#[component]
pub fn EmptyState(
    icon: Icon,
    title: K,
    #[prop(optional, into)] body: Option<Signal<String>>,
    #[prop(optional)] tone: &'static str,
    #[prop(optional)] children: Option<Children>,
) -> impl IntoView {
    view! {
        <div class="empty">
            <div class=format!("empty-art {tone}")><I icon=icon/></div>
            <h2>{tr(title)}</h2>
            {body.map(|b| view! { <p class="muted">{move || b.get()}</p> })}
            {children.map(|c| view! { <div class="empty-actions">{c()}</div> })}
        </div>
    }
}

/// Something failed to load: say so in our words, with Try again.
#[component]
pub fn ErrorState(#[prop(into)] text: Signal<String>, #[prop(optional)] retry: Option<Callback<()>>) -> impl IntoView {
    view! {
        <div class="empty" role="alert">
            <div class="empty-art bad"><I icon=Icon::Alert/></div>
            <h2>{tr(K::LoadFailed)}</h2>
            <p class="muted">{move || text.get()}</p>
            {retry.map(|f| view! {
                <div class="empty-actions">
                    <button class="secondary" on:click=move |_| f.run(())><I icon=Icon::Restore/>{tr(K::TryAgain)}</button>
                </div>
            })}
        </div>
    }
}

thread_local! {
    /// Counts every copy made by any CopyButton, so a delayed clear never
    /// wipes something copied later inside the page.
    static COPIES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// A button that copies text and says "Copied" for a moment. With
/// `secret`, the clipboard is emptied a minute later if it still holds the
/// text (checked when the browser lets us read it; otherwise only if focus
/// never left the page, so nothing copied elsewhere is wiped).
#[component]
pub fn CopyButton(
    #[prop(into)] text: Signal<String>,
    #[prop(default = K::Copy)] label: K,
    #[prop(optional)] small: bool,
    #[prop(optional)] ghost: bool,
    #[prop(optional)] secret: bool,
    #[prop(optional)] id: &'static str,
) -> impl IntoView {
    let i = use_i18n();
    let copied = RwSignal::new(false);
    let failed = RwSignal::new(false);
    let seq = RwSignal::new(0u32);
    // Counts the times the window lost focus, to know whether the person
    // may have copied something else since.
    let blurs = RwSignal::new(0u32);
    if secret {
        let h = window_event_listener(ev::blur, move |_| blurs.update(|n| *n += 1));
        on_cleanup(move || h.remove());
    }
    let copy = move |_| {
        let Some(w) = web_sys::window() else { return };
        let value = text.get_untracked();
        let promise = w.navigator().clipboard().write_text(&value);
        let n = seq.get_untracked() + 1;
        seq.set(n);
        let blurs_at = blurs.get_untracked();
        let copy_no = COPIES.with(|c| {
            c.set(c.get() + 1);
            c.get()
        });
        leptos::task::spawn_local(async move {
            let ok = wasm_bindgen_futures::JsFuture::from(promise).await.is_ok();
            copied.try_set(ok);
            failed.try_set(!ok);
            gloo_timers::future::TimeoutFuture::new(if secret { 4000 } else { 2200 }).await;
            if seq.try_get_untracked() == Some(n) {
                copied.try_set(false);
                failed.try_set(false);
            }
            if secret && ok {
                gloo_timers::future::TimeoutFuture::new(56_000).await;
                let no_copy_since = COPIES.with(|c| c.get()) == copy_no;
                clear_clipboard_if(&value, no_copy_since && blurs.try_get_untracked() == Some(blurs_at)).await;
            }
        });
    };
    let class = match (ghost, small) {
        (true, true) => "ghost small copy-button",
        (true, false) => "ghost copy-button",
        (false, true) => "secondary small copy-button",
        (false, false) => "secondary copy-button",
    };
    view! {
        <button type="button" class=class id=(!id.is_empty()).then_some(id) on:click=copy aria-live="polite">
            {move || if copied.get() { view! { <I icon=Icon::Check/>{i.t(if secret { K::CopiedBriefly } else { K::Copied })} }.into_any() }
                     else if failed.get() { view! { <I icon=Icon::Alert/>{i.t(K::CopyFailed)} }.into_any() }
                     else { view! { <I icon=Icon::Copy/>{i.t(label)} }.into_any() }}
        </button>
    }
}

/// Empties the clipboard if it still holds `value`. Reads it only when the
/// browser already granted that (no prompt); otherwise clears only when
/// `still_here` (focus never left the page and nothing else was copied
/// here since).
async fn clear_clipboard_if(value: &str, still_here: bool) {
    use wasm_bindgen::JsCast;
    let Some(w) = web_sys::window() else { return };
    let nav = w.navigator();
    let granted = async {
        let perms = js_sys::Reflect::get(&nav, &"permissions".into()).ok().filter(|p| !p.is_undefined())?;
        let query = js_sys::Reflect::get(&perms, &"query".into()).ok()?.dyn_into::<js_sys::Function>().ok()?;
        let arg = js_sys::Object::new();
        js_sys::Reflect::set(&arg, &"name".into(), &"clipboard-read".into()).ok()?;
        let p = query.call1(&perms, &arg).ok()?.dyn_into::<js_sys::Promise>().ok()?;
        let status = wasm_bindgen_futures::JsFuture::from(p).await.ok()?;
        Some(js_sys::Reflect::get(&status, &"state".into()).ok()?.as_string()? == "granted")
    }
    .await
    .unwrap_or(false);
    let holds = if granted {
        match wasm_bindgen_futures::JsFuture::from(nav.clipboard().read_text()).await {
            Ok(t) => t.as_string().is_some_and(|t| t == value),
            Err(_) => still_here,
        }
    } else {
        still_here
    };
    if holds {
        let _ = wasm_bindgen_futures::JsFuture::from(nav.clipboard().write_text("")).await;
    }
}

/// A confirmation dialog for actions that are hard to undo, with an
/// optional password field. The caller runs the action in `on_confirm` and
/// closes `open` when it is done.
#[component]
pub fn ConfirmDialog(
    open: RwSignal<bool>,
    #[prop(into)] title: Signal<String>,
    #[prop(into)] body: Signal<String>,
    confirm: K,
    on_confirm: Callback<()>,
    #[prop(optional)] danger: bool,
    #[prop(optional)] password: Option<RwSignal<String>>,
    #[prop(optional)] password_id: &'static str,
    #[prop(optional, into)] error: Signal<Option<String>>,
    #[prop(optional, into)] busy: Signal<bool>,
    /// The confirm button acts only on a click, never on Enter.
    #[prop(optional)]
    deliberate: bool,
) -> impl IntoView {
    let i = use_i18n();
    let pw_id = if password_id.is_empty() { "confirm-pw" } else { password_id };
    // Never keep a typed password once the dialog closes.
    Effect::new(move |_| {
        if !open.get() {
            if let Some(p) = password {
                p.set(String::new());
            }
        }
    });
    let go = move || {
        if busy.get_untracked() || password.is_some_and(|p| p.get_untracked().is_empty()) {
            return;
        }
        on_confirm.run(());
    };
    let submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !deliberate {
            go();
        }
    };
    view! {
        <Modal open=open title=title>
            <form class="confirm-dialog" on:submit=submit novalidate>
                <p class="muted">{move || body.get()}</p>
                {password.map(|p| view! {
                    <Field label=K::Password value=p kind="password" autocomplete="current-password" id=pw_id error=error/>
                })}
                {password.is_none().then(|| view! {
                    <Show when=move || error.get().is_some()>
                        <p class="error-text" role="alert">{move || error.get().unwrap_or_default()}</p>
                    </Show>
                })}
                <div class="actions">
                    <button type="button" class="secondary" on:click=move |_| open.set(false)>{tr(K::Cancel)}</button>
                    <button type=if deliberate { "button" } else { "submit" } class=if danger { "danger-solid" } else { "primary" }
                        on:click=move |_| if deliberate { go() }
                        disabled=move || busy.get() || password.is_some_and(|p| p.get().is_empty())>
                        {move || if busy.get() { view! { <Spinner/>{i.t(confirm)} }.into_any() } else { i.t(confirm).into_any() }}
                    </button>
                </div>
            </form>
        </Modal>
    }
}

/// A recovery code, shown in groups, always left to right.
#[component]
pub fn CodeBox(code: String, #[prop(optional)] highlight: usize) -> impl IntoView {
    let groups: Vec<String> = code.split('-').map(String::from).collect();
    view! {
        <div class="codebox" dir="ltr" translate="no" aria-label=code.clone()>
            {groups.into_iter().enumerate().map(|(n, g)| view! { <span class:hl=n + 1 == highlight>{g}</span> }).collect_view()}
        </div>
    }
}

/// A 60-digit safety number in twelve groups of five.
#[component]
pub fn SafetyDigits(number: String) -> impl IntoView {
    // The core gives 12 groups of 5 digits separated by spaces.
    let groups: Vec<String> = number.split_whitespace().map(str::to_string).collect();
    view! {
        <div class="safety" dir="ltr" translate="no">
            {groups.into_iter().map(|g| view! { <span>{g}</span> }).collect_view()}
        </div>
    }
}

#[derive(Clone)]
pub struct Toast {
    pub id: u64,
    pub text: String,
    pub progress: Option<f64>,
    pub error: bool,
    /// A button on the note, such as Undo.
    pub action: Option<(String, Callback<()>)>,
}

#[derive(Clone, Copy)]
pub struct Toasts {
    pub list: RwSignal<Vec<Toast>>,
    next: RwSignal<u64>,
}

impl Toasts {
    pub fn new() -> Self {
        Self { list: RwSignal::new(vec![]), next: RwSignal::new(0) }
    }
    pub fn push(&self, text: String, error: bool) -> u64 {
        let id = self.next.get_untracked() + 1;
        self.next.set(id);
        self.list.update(|l| l.push(Toast { id, text, progress: None, error, action: None }));
        if !error {
            let me = *self;
            leptos::task::spawn_local(async move {
                gloo_timers::future::TimeoutFuture::new(4000).await;
                me.dismiss(id);
            });
        }
        id
    }
    pub fn progress(&self, text: String) -> u64 {
        let id = self.next.get_untracked() + 1;
        self.next.set(id);
        self.list.update(|l| l.push(Toast { id, text, progress: Some(0.0), error: false, action: None }));
        id
    }
    pub fn set_progress(&self, id: u64, p: f64) {
        self.list.update(|l| {
            if let Some(t) = l.iter_mut().find(|t| t.id == id) {
                t.progress = Some(p);
            }
        });
    }
    pub fn finish(&self, id: u64, text: String) {
        self.list.update(|l| {
            if let Some(t) = l.iter_mut().find(|t| t.id == id) {
                t.progress = None;
                t.text = text;
            }
        });
        let me = *self;
        leptos::task::spawn_local(async move {
            gloo_timers::future::TimeoutFuture::new(3000).await;
            me.dismiss(id);
        });
    }
    /// A note with a button (such as Undo) that stays a little longer.
    pub fn with_action(&self, text: String, label: String, f: Callback<()>) -> u64 {
        let id = self.next.get_untracked() + 1;
        self.next.set(id);
        self.list.update(|l| l.push(Toast { id, text, progress: None, error: false, action: Some((label, f)) }));
        let me = *self;
        leptos::task::spawn_local(async move {
            gloo_timers::future::TimeoutFuture::new(8000).await;
            me.dismiss(id);
        });
        id
    }
    pub fn dismiss(&self, id: u64) {
        self.list.update(|l| l.retain(|t| t.id != id));
    }
}

#[component]
pub fn ToastStack() -> impl IntoView {
    let toasts = expect_context::<Toasts>();
    let i = use_i18n();
    view! {
        <div class="toasts" role="status" aria-live="polite">
            <For each=move || toasts.list.get() key=|t| (t.id, t.text.clone(), t.progress.map(|p| (p * 100.0) as u32)) let:t>
                <div class="toast" class:error=t.error>
                    {if t.error { view! { <I icon=Icon::Alert/> }.into_any() }
                     else if t.progress.is_some() { view! { <Spinner/> }.into_any() }
                     else { view! { <I icon=Icon::Check/> }.into_any() }}
                    <div class="toast-text">
                        <span>{t.text.clone()}</span>
                        {t.progress.map(|p| view! { <progress class="bar" max="1" value=p.to_string()></progress> })}
                    </div>
                    {t.action.clone().map(|(label, f)| view! {
                        <button class="toast-action" on:click=move |_| { toasts.dismiss(t.id); f.run(()) }>{label}</button>
                    })}
                    <button class="ghost icon-only small" aria-label=move || i.t(K::Close)
                        on:click=move |_| toasts.dismiss(t.id)><I icon=Icon::Close/></button>
                </div>
            </For>
        </div>
    }
}

pub fn human_size(lang: crate::i18n::Lang, n: u64) -> String {
    let (v, unit_en, unit_ar) = if n < 1024 {
        (n as f64, "B", "بايت")
    } else if n < 1024 * 1024 {
        (n as f64 / 1024.0, "KB", "ك.ب")
    } else if n < 1024 * 1024 * 1024 {
        (n as f64 / 1048576.0, "MB", "م.ب")
    } else {
        (n as f64 / 1073741824.0, "GB", "ج.ب")
    };
    let num = if n < 1024 || v >= 10.0 { format!("{v:.0}") } else { format!("{v:.1}") };
    match lang {
        crate::i18n::Lang::En => format!("{num} {unit_en}"),
        crate::i18n::Lang::Ar => format!("{} {unit_ar}", crate::i18n::digits(lang, &num)),
    }
}

#[cfg(test)]
mod css_tests {
    /// Three threads add blocks to one stylesheet; a lost closing brace
    /// silently nests everything after it inside a media query.
    #[test]
    fn stylesheet_braces_balance() {
        let css = include_str!("../../style/main.css");
        let mut depth = 0i32;
        for (n, line) in css.lines().enumerate() {
            depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
            assert!(depth >= 0, "extra closing brace at main.css line {}", n + 1);
            if line.starts_with("@media") || line.starts_with("/* ----") {
                assert_eq!(depth - line.matches('{').count() as i32, 0, "main.css line {} starts inside an unclosed block", n + 1);
            }
        }
        assert_eq!(depth, 0, "main.css has an unclosed block");
    }
}
