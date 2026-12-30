pub mod icons;

use crate::i18n::{K, tr, use_i18n};
use icons::{I, Icon};
use leptos::ev;
use leptos::html;
use leptos::prelude::*;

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
                />
                {is_password.then(|| view! {
                    <button type="button" class="reveal" on:click=move |_| shown.update(|s| *s = !*s)
                        aria-label=move || if shown.get() { i.t(K::Hide) } else { i.t(K::Show) }
                        aria-pressed=move || shown.get().to_string()>
                        {move || if shown.get() { view! { <I icon=Icon::EyeOff/> } } else { view! { <I icon=Icon::Eye/> } }}
                    </button>
                })}
            </div>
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

/// A modal dialog. Escape and the backdrop close it; focus moves inside.
#[component]
pub fn Modal(
    open: RwSignal<bool>,
    title: Signal<String>,
    children: ChildrenFn,
    #[prop(optional)] wide: bool,
) -> impl IntoView {
    let panel = NodeRef::<html::Div>::new();
    let i = use_i18n();
    let title_id = "modal-title";
    Effect::new(move |_| {
        if open.get() {
            if let Some(el) = panel.get() {
                // Focus the first field or button inside.
                let target = el
                    .query_selector("input, select, textarea, button.primary, button")
                    .ok()
                    .flatten();
                if let Some(t) = target.and_then(|t| wasm_bindgen::JsCast::dyn_into::<web_sys::HtmlElement>(t).ok()) {
                    let _ = t.focus();
                }
            }
        }
    });
    let handle = window_event_listener(ev::keydown, move |e| {
        if open.get_untracked() && e.key() == "Escape" {
            open.set(false);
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
