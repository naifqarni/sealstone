//! The transfers panel: every upload and download with its progress,
//! speed and time left, Cancel and Try again, and why one failed. Like the
//! transfer managers of Proton Drive and Google Drive: a card at the bottom
//! corner (a bottom sheet on phones) that can be folded to one line, runs a
//! few transfers at once and queues the rest, and asks before the page is
//! closed with transfers still running.
//!
//! The panel only schedules. What a transfer does (encrypt and upload,
//! fetch, check and save) is the closure it was given, which runs in the
//! key-holding worker through the client; nothing here sees keys.

use crate::app::AppState;
use crate::client::ClientError;
use crate::i18n::{I18n, K, digits, err_text, use_i18n};
use crate::ui::human_size;
use crate::ui::icons::{I, Icon};
use leptos::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;

/// Files moving at once. Each moves up to three chunks at a time (see the
/// worker), so this keeps about nine requests in flight: enough to fill
/// the line, and few enough that many small files don't flood the server.
pub const MAX_ACTIVE: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    Up,
    Down,
}

#[derive(Clone, PartialEq, Debug)]
pub enum State {
    Waiting,
    Running,
    Done,
    Failed(ClientError),
    Cancelled,
}

impl State {
    pub fn active(&self) -> bool {
        matches!(self, State::Waiting | State::Running)
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Row {
    pub id: u64,
    pub dir: Dir,
    pub name: String,
    pub size: u64,
    /// 0 to 1.
    pub done: f64,
    pub state: State,
    /// Bytes per second, smoothed. 0 until measured.
    pub speed: f64,
}

pub type Progress = Rc<dyn Fn(f64)>;
/// Starts (or restarts, for Try again) one transfer with a fresh ticket.
pub type Run = Rc<dyn Fn(Progress, u32) -> Pin<Box<dyn Future<Output = Result<(), ClientError>>>>>;

struct Job {
    run: Run,
    ticket: u32,
    /// Last speed sample: (time in ms, fraction done).
    sample: (f64, f64),
}

#[derive(Clone, Copy)]
pub struct Transfers {
    pub rows: RwSignal<Vec<Row>>,
    pub expanded: RwSignal<bool>,
    /// "Stop every transfer?" is showing.
    asking: RwSignal<bool>,
    app: StoredValue<AppState, LocalStorage>,
}

thread_local! {
    static JOBS: RefCell<HashMap<u64, Job>> = RefCell::new(HashMap::new());
    static NEXT: Cell<u64> = const { Cell::new(1) };
    static TICKET: Cell<u32> = const { Cell::new(1) };
    static CURRENT: RefCell<Option<Transfers>> = const { RefCell::new(None) };
}

/// The app's transfers (made once by the app).
pub fn transfers() -> Transfers {
    CURRENT.with(|c| c.borrow().expect("transfers set up by the app"))
}

fn now() -> f64 {
    js_sys::Date::now()
}

impl Transfers {
    pub fn new(app: AppState) -> Self {
        let me = Self { rows: RwSignal::new(vec![]), expanded: RwSignal::new(true), asking: RwSignal::new(false), app: StoredValue::new_local(app.clone()) };
        CURRENT.with(|c| *c.borrow_mut() = Some(me));
        // Closing or reloading the page would stop running transfers: the
        // browser asks first (it shows its own words).
        let warn = Closure::<dyn Fn(web_sys::BeforeUnloadEvent)>::new(move |e: web_sys::BeforeUnloadEvent| {
            if !crate::client::stream::skip_unload() && me.rows.try_with_untracked(|v| v.iter().any(|r| r.state.active())).unwrap_or(false) {
                e.prevent_default();
                e.set_return_value("x");
            }
        });
        if let Some(w) = web_sys::window() {
            let _ = w.add_event_listener_with_callback("beforeunload", warn.as_ref().unchecked_ref());
        }
        warn.forget();
        // Signing out stops and forgets every transfer.
        let account = app.account;
        Effect::new(move |was: Option<bool>| {
            let signed_in = account.with(|a| a.is_some());
            if was == Some(true) && !signed_in {
                me.cancel_all();
                me.rows.set(vec![]);
                JOBS.with(|j| j.borrow_mut().clear());
            }
            signed_in
        });
        me
    }

    /// Queues a transfer; it starts when one of the MAX_ACTIVE places frees up.
    pub fn add(&self, dir: Dir, name: String, size: u64, run: Run) -> u64 {
        let id = NEXT.with(|n| {
            let id = n.get();
            n.set(id + 1);
            id
        });
        JOBS.with(|j| j.borrow_mut().insert(id, Job { run, ticket: 0, sample: (0.0, 0.0) }));
        self.rows.update(|v| v.push(Row { id, dir, name, size, done: 0.0, state: State::Waiting, speed: 0.0 }));
        self.expanded.set(true);
        self.pump();
        id
    }

    fn set(&self, id: u64, f: impl FnOnce(&mut Row)) {
        self.rows.try_update(|v| {
            if let Some(r) = v.iter_mut().find(|r| r.id == id) {
                f(r);
            }
        });
    }

    fn state(&self, id: u64) -> Option<State> {
        self.rows.try_with_untracked(|v| v.iter().find(|r| r.id == id).map(|r| r.state.clone())).flatten()
    }

    fn pump(&self) {
        loop {
            let (running, next) = self
                .rows
                .try_with_untracked(|v| (v.iter().filter(|r| r.state == State::Running).count(), v.iter().find(|r| r.state == State::Waiting).map(|r| r.id)))
                .unwrap_or((MAX_ACTIVE, None));
            match next {
                Some(id) if running < MAX_ACTIVE => self.start(id),
                _ => return,
            }
        }
    }

    /// On a phone the open panel covers most of the list, so once every
    /// transfer has finished without a problem it folds to its header line
    /// (as Proton and Google Drive do). A failure keeps it open.
    fn fold_when_finished(&self) {
        let settled = self.rows.try_with_untracked(|v| !v.is_empty() && v.iter().all(|r| matches!(r.state, State::Done | State::Cancelled))).unwrap_or(false);
        let phone = web_sys::window().and_then(|w| w.match_media("(max-width: 640px)").ok().flatten()).is_some_and(|m| m.matches());
        if settled && phone {
            self.expanded.set(false);
        }
    }

    fn start(&self, id: u64) {
        let ticket = TICKET.with(|t| {
            let n = t.get();
            t.set(n.wrapping_add(1).max(1));
            n
        });
        let Some(run) = JOBS.with(|j| {
            let mut j = j.borrow_mut();
            let job = j.get_mut(&id)?;
            job.ticket = ticket;
            job.sample = (now(), 0.0);
            Some(job.run.clone())
        }) else {
            return;
        };
        self.set(id, |r| {
            r.state = State::Running;
            r.done = 0.0;
            r.speed = 0.0;
        });
        let me = *self;
        let progress: Progress = Rc::new(move |p: f64| me.progress(id, ticket, p));
        let fut = run(progress, ticket);
        leptos::task::spawn_local(async move {
            let r = fut.await;
            // A newer try (or a cleared row) owns the row now.
            let current = JOBS.with(|j| j.borrow().get(&id).map(|j| j.ticket)) == Some(ticket);
            if current && me.state(id) == Some(State::Running) {
                let dir = me.rows.try_with_untracked(|v| v.iter().find(|r| r.id == id).map(|r| r.dir)).flatten();
                me.set(id, |row| {
                    row.speed = 0.0;
                    row.state = match r {
                        Ok(()) => {
                            row.done = 1.0;
                            State::Done
                        }
                        Err(ClientError::Cancelled) => State::Cancelled,
                        Err(e) => State::Failed(e),
                    }
                });
                // The last upload of a burst: show the new files now.
                if dir == Some(Dir::Up) && !me.rows.with_untracked(|v| v.iter().any(|r| r.dir == Dir::Up && r.state.active())) {
                    me.app.with_value(|a| a.changed());
                }
            }
            me.pump();
            me.fold_when_finished();
        });
    }

    fn progress(&self, id: u64, ticket: u32, p: f64) {
        let p = p.clamp(0.0, 1.0);
        let t = now();
        let size = self.rows.try_with_untracked(|v| v.iter().find(|r| r.id == id).map(|r| r.size as f64)).flatten().unwrap_or(0.0);
        // Speed: bytes since the last sample at least half a second ago,
        // smoothed so the time left doesn't jump around.
        let inst = JOBS.with(|j| {
            let mut j = j.borrow_mut();
            let job = j.get_mut(&id).filter(|job| job.ticket == ticket)?;
            let (t0, p0) = job.sample;
            let dt = (t - t0) / 1000.0;
            if dt < 0.5 {
                return Some(None);
            }
            job.sample = (t, p);
            Some(Some(((p - p0) * size / dt).max(0.0)))
        });
        let Some(inst) = inst else { return };
        self.set(id, |r| {
            if r.state != State::Running {
                return;
            }
            r.done = r.done.max(p);
            if let Some(v) = inst {
                r.speed = if r.speed == 0.0 { v } else { 0.7 * r.speed + 0.3 * v };
            }
        });
    }

    pub fn cancel(&self, id: u64) {
        match self.state(id) {
            Some(State::Waiting) => self.set(id, |r| r.state = State::Cancelled),
            Some(State::Running) => {
                let ticket = JOBS.with(|j| j.borrow().get(&id).map(|j| j.ticket)).unwrap_or(0);
                // The transfer answers Cancelled (or Done, if it was already
                // being recorded); the row follows that answer.
                self.app.with_value(|a| a.client().cancel(ticket));
            }
            _ => {}
        }
    }

    pub fn cancel_all(&self) {
        let ids: Vec<u64> = self.rows.with_untracked(|v| v.iter().filter(|r| r.state.active()).map(|r| r.id).collect());
        // Waiting ones first, so none of them starts as the running ones stop.
        for id in ids.iter().copied().filter(|id| self.state(*id) == Some(State::Waiting)) {
            self.cancel(id);
        }
        for id in ids {
            self.cancel(id);
        }
    }

    pub fn retry(&self, id: u64) {
        if matches!(self.state(id), Some(State::Failed(_) | State::Cancelled)) {
            self.set(id, |r| {
                r.state = State::Waiting;
                r.done = 0.0;
                r.speed = 0.0;
            });
            self.pump();
        }
    }

    pub fn retry_all(&self) {
        let ids: Vec<u64> = self.rows.with_untracked(|v| v.iter().filter(|r| matches!(r.state, State::Failed(_))).map(|r| r.id).collect());
        for id in ids {
            self.retry(id);
        }
    }

    /// Forgets finished, failed and cancelled rows.
    pub fn clear(&self) {
        let gone: Vec<u64> = self.rows.with_untracked(|v| v.iter().filter(|r| !r.state.active()).map(|r| r.id).collect());
        JOBS.with(|j| {
            let mut j = j.borrow_mut();
            for id in &gone {
                j.remove(id);
            }
        });
        self.rows.update(|v| v.retain(|r| r.state.active()));
    }
}

fn duration(i: I18n, secs: f64) -> String {
    let lang = i.lang.get_untracked();
    let n = |v: f64| digits(lang, &format!("{}", v.ceil().max(1.0) as u64));
    if secs < 60.0 {
        i.f(K::TrSecs, &[&n(secs)])
    } else if secs < 3600.0 {
        i.f(K::TrMins, &[&n(secs / 60.0)])
    } else {
        i.f(K::TrHours, &[&n(secs / 3600.0)])
    }
}

/// One row's second line.
fn meta(i: I18n, r: &Row) -> String {
    let lang = i.lang.get();
    let size = human_size(lang, r.size);
    match &r.state {
        State::Waiting => format!("{} · {}", i.t(K::TrWaiting), size),
        State::Running if r.done <= 0.0 => i.t(K::TrStarting).to_string(),
        State::Running => {
            let mut s = i.f(K::TrSizeOf, &[&human_size(lang, (r.done * r.size as f64) as u64), &size]);
            if r.speed > 0.0 {
                s.push_str(" · ");
                s.push_str(&i.f(K::TrPerSec, &[&human_size(lang, r.speed as u64)]));
                let left = (1.0 - r.done) * r.size as f64 / r.speed;
                s.push_str(" · ");
                s.push_str(&i.f(K::TrLeft, &[&duration(i, left)]));
            }
            s
        }
        State::Done => format!("{} · {}", i.t(if r.dir == Dir::Up { K::TrUploaded } else { K::TrDownloaded }), size),
        // A chunk or the whole file failed its checks: nothing was kept.
        State::Failed(ClientError::IntegrityFailure) if r.dir == Dir::Down => i.t(K::TrBadFile).to_string(),
        State::Failed(e) => err_text(i, e),
        State::Cancelled => i.t(K::TrCancelled).to_string(),
    }
}

/// The header's words: what's happening across every row.
fn summary(i: I18n, rows: &[Row]) -> String {
    let lang = i.lang.get();
    let counted: Vec<&Row> = rows.iter().filter(|r| r.state != State::Cancelled).collect();
    let active = rows.iter().any(|r| r.state.active());
    if active {
        let done = counted.iter().filter(|r| r.state == State::Done).count();
        let total = counted.len();
        let ups = counted.iter().any(|r| r.dir == Dir::Up);
        let downs = counted.iter().any(|r| r.dir == Dir::Down);
        let k = match (ups, downs) {
            (true, false) => K::TrUploadingOf,
            (false, true) => K::TrDownloadingOf,
            _ => K::TrTransferringOf,
        };
        let a = digits(lang, &(done + 1).min(total).to_string());
        let b = digits(lang, &total.to_string());
        return i.f(k, &[&a, &b]);
    }
    let failed = rows.iter().filter(|r| matches!(r.state, State::Failed(_))).count();
    if failed > 0 { i.f(K::TrSomeFailed, &[&digits(lang, &failed.to_string())]) } else { i.t(K::TrAllDone).to_string() }
}

/// Overall fraction done and time left, over the rows still counted.
fn overall(rows: &[Row]) -> (f64, Option<f64>) {
    let counted = rows.iter().filter(|r| r.state.active() || r.state == State::Done);
    let (mut total, mut done, mut speed) = (0.0, 0.0, 0.0);
    for r in counted {
        let size = (r.size as f64).max(1.0);
        total += size;
        done += r.done * size;
        speed += r.speed;
    }
    if total == 0.0 {
        return (1.0, None);
    }
    let left = (speed > 0.0).then(|| (total - done) / speed);
    (done / total, left)
}

#[component]
pub fn TransferPanel() -> impl IntoView {
    let tr = transfers();
    let i = use_i18n();
    let rows = tr.rows;
    let visible = Memo::new(move |_| rows.with(|v| !v.is_empty()));
    let any_active = Memo::new(move |_| rows.with(|v| v.iter().any(|r| r.state.active())));
    let any_failed = Memo::new(move |_| rows.with(|v| v.iter().any(|r| matches!(r.state, State::Failed(_)))));
    let any_finished = Memo::new(move |_| rows.with(|v| v.iter().any(|r| !r.state.active())));
    let ids = Memo::new(move |_| rows.with(|v| v.iter().map(|r| r.id).collect::<Vec<_>>()));
    let panel = NodeRef::<leptos::html::Section>::new();
    let ask = tr.asking;

    // Keeps the notes (toasts) above the panel instead of under it.
    Effect::new(move |_| {
        rows.track();
        tr.expanded.track();
        let shown = visible.get();
        request_animation_frame(move || {
            let Some(root) = document().document_element() else { return };
            let root: web_sys::HtmlElement = root.unchecked_into();
            let h = panel.get_untracked().filter(|_| shown).map(|p| p.offset_height()).unwrap_or(0);
            let _ = root.style().set_property("--transfers-h", &format!("{h}px"));
            let _ = root.class_list().toggle_with_force("has-transfers", shown);
        });
    });

    view! {
        <Show when=move || visible.get()>
            <section class="transfers" node_ref=panel aria-label=move || i.t(K::Transfers) class:folded=move || !tr.expanded.get()>
                <header class="transfers-head">
                    <div class="transfers-title">
                        <span class="transfers-summary" role="status" aria-live="polite">{move || rows.with(|v| summary(i, v))}</span>
                        <Show when=move || any_active.get()>
                            <span class="transfers-left" aria-hidden="true">{move || rows.with(|v| {
                                let lang = i.lang.get();
                                let (p, left) = overall(v);
                                let pct = digits(lang, &format!("{}%", (p * 100.0).floor() as u32));
                                match left { Some(s) => format!("{pct} · {}", i.f(K::TrLeft, &[&duration(i, s)])), None => pct }
                            })}</span>
                        </Show>
                    </div>
                    <Show when=move || any_failed.get() && !any_active.get()>
                        <button class="ghost small" on:click=move |_| tr.retry_all()>{move || i.t(K::TrRetryAll)}</button>
                    </Show>
                    <button class="ghost icon-only small" aria-expanded=move || tr.expanded.get().to_string()
                        aria-label=move || i.t(if tr.expanded.get() { K::TrCollapse } else { K::TrExpand })
                        on:click=move |_| tr.expanded.update(|e| *e = !*e)>
                        <span class="transfers-fold"><I icon=Icon::ChevronDown/></span>
                    </button>
                    <button class="ghost icon-only small"
                        aria-label=move || i.t(if any_active.get() { K::TrCancelAll } else { K::Close })
                        on:click=move |_| if any_active.get_untracked() { ask.set(true); tr.expanded.set(true) } else { tr.clear() }>
                        <I icon=Icon::Close/>
                    </button>
                </header>
                <Show when=move || any_active.get()>
                    <progress class="transfers-bar" max="1" aria-hidden="true" value=move || rows.with(|v| overall(v).0.to_string())></progress>
                </Show>
                <Show when=move || ask.get() && any_active.get()>
                    <div class="transfers-ask" role="alertdialog" aria-label=move || i.t(K::TrCancelAllAsk)>
                        <span>{move || i.t(K::TrCancelAllAsk)}</span>
                        <div class="transfers-ask-actions">
                            <button class="ghost small" on:click=move |_| ask.set(false)>{move || i.t(K::TrKeepGoing)}</button>
                            <button class="danger-solid small" on:click=move |_| { ask.set(false); tr.cancel_all() }>{move || i.t(K::TrCancelAll)}</button>
                        </div>
                    </div>
                </Show>
                <Show when=move || tr.expanded.get()>
                    <ul class="transfers-list">
                        <For each=move || ids.get() key=|id| *id let:id>
                            <TransferRow id=id/>
                        </For>
                    </ul>
                    <Show when=move || any_finished.get() && any_active.get()>
                        <div class="transfers-foot">
                            <button class="ghost small" on:click=move |_| tr.clear()>{move || i.t(K::TrClear)}</button>
                        </div>
                    </Show>
                </Show>
            </section>
        </Show>
    }
}

#[component]
fn TransferRow(id: u64) -> impl IntoView {
    let tr = transfers();
    let i = use_i18n();
    let row = Memo::new(move |_| tr.rows.with(|v| v.iter().find(|r| r.id == id).cloned()));
    let state = Memo::new(move |_| row.with(|r| r.as_ref().map(|r| r.state.clone())));
    let name = move || row.with(|r| r.as_ref().map(|r| r.name.clone()).unwrap_or_default());
    let dir = row.get_untracked().map(|r| r.dir).unwrap_or(Dir::Up);
    view! {
        <li class="transfer"
            class:done=move || state.get() == Some(State::Done)
            class:failed=move || matches!(state.get(), Some(State::Failed(_)))
            class:cancelled=move || state.get() == Some(State::Cancelled)>
            <span class="transfer-icon" aria-hidden="true">
                {move || match state.get() {
                    Some(State::Done) => view! { <I icon=Icon::Check/> }.into_any(),
                    Some(State::Failed(_)) => view! { <I icon=Icon::Alert/> }.into_any(),
                    _ => view! { <I icon=if dir == Dir::Up { Icon::Upload } else { Icon::Download }/> }.into_any(),
                }}
            </span>
            <div class="transfer-main">
                <span class="transfer-name" title=name>{name}</span>
                <span class="transfer-meta">{move || row.with(|r| r.as_ref().map(|r| meta(i, r)).unwrap_or_default())}</span>
                <Show when=move || state.get() == Some(State::Running)>
                    <progress class="transfer-bar" max="1" aria-label=name
                        value=move || row.with(|r| r.as_ref().map(|r| r.done).unwrap_or(0.0).to_string())></progress>
                </Show>
            </div>
            {move || match state.get() {
                Some(State::Waiting | State::Running) => view! {
                    <button class="ghost icon-only small" aria-label=move || format!("{} · {}", i.t(K::Cancel), name())
                        on:click=move |_| tr.cancel(id)><I icon=Icon::Close/></button>
                }.into_any(),
                Some(State::Failed(_) | State::Cancelled) => view! {
                    <button class="ghost icon-only small" aria-label=move || format!("{} · {}", i.t(K::TrRetry), name())
                        title=move || i.t(K::TrRetry)
                        on:click=move |_| tr.retry(id)><I icon=Icon::Restore/></button>
                }.into_any(),
                _ => ().into_any(),
            }}
        </li>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(size: u64, done: f64, state: State, speed: f64) -> Row {
        Row { id: 0, dir: Dir::Up, name: String::new(), size, done, state, speed }
    }

    #[test]
    fn overall_counts_bytes_not_files_and_skips_cancelled() {
        let rows =
            vec![row(100, 1.0, State::Done, 0.0), row(300, 0.5, State::Running, 50.0), row(1000, 0.0, State::Cancelled, 0.0), row(0, 0.0, State::Waiting, 0.0)];
        let (p, left) = overall(&rows);
        // 100 + 150 of 100 + 300 + 1 (an empty file still counts a little).
        assert!((p - 250.0 / 401.0).abs() < 1e-9);
        assert!((left.unwrap() - 151.0 / 50.0).abs() < 1e-9);
    }

    #[test]
    fn overall_without_speed_has_no_time_left() {
        let (p, left) = overall(&[row(10, 0.0, State::Waiting, 0.0)]);
        assert_eq!(p, 0.0);
        assert!(left.is_none());
        assert_eq!(overall(&[]), (1.0, None));
    }
}
