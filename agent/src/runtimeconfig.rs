use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{OnceLock, RwLock};
use tokio::sync::Notify;

pub const DEFAULT_REPORT_INTERVAL: f64 = 3.0;

#[derive(Debug, Clone, PartialEq)]
pub struct State {
    pub month_rotate: i32,
    pub month_rotate_time: String,
    pub month_rotate_timezone: String,
    pub interval: f64,
    pub include_nics: String,
    pub exclude_nics: String,
    pub include_mountpoints: String,
    pub memory_include_cache: bool,
    pub enable_gpu: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            month_rotate: 0,
            month_rotate_time: String::new(),
            month_rotate_timezone: String::new(),
            interval: DEFAULT_REPORT_INTERVAL,
            include_nics: String::new(),
            exclude_nics: String::new(),
            include_mountpoints: String::new(),
            memory_include_cache: false,
            enable_gpu: false,
        }
    }
}

struct ChangeSignal {
    pending: AtomicBool,
    notify: Notify,
}

impl ChangeSignal {
    fn new() -> Self {
        Self {
            pending: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn notify(&self) {
        self.pending.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    fn drain(&self) {
        self.pending.store(false, Ordering::Release);
    }

    async fn wait(&self) {
        loop {
            if self.pending.swap(false, Ordering::AcqRel) {
                return;
            }
            let fut = self.notify.notified();
            tokio::pin!(fut);
            // Register waiter before re-checking pending so notify_waiters() cannot be missed.
            fut.as_mut().enable();
            if self.pending.swap(false, Ordering::AcqRel) {
                return;
            }
            fut.await;
        }
    }
}

static CURRENT_STATE: OnceLock<RwLock<State>> = OnceLock::new();
static CHANGES: OnceLock<ChangeSignal> = OnceLock::new();

fn state_lock() -> &'static RwLock<State> {
    CURRENT_STATE.get_or_init(|| RwLock::new(State::default()))
}

fn change_signal() -> &'static ChangeSignal {
    CHANGES.get_or_init(ChangeSignal::new)
}

fn valid_interval(interval: f64) -> bool {
    interval.is_finite()
        && interval >= 1.0
        && std::time::Duration::try_from_secs_f64(interval).is_ok()
}

pub fn initialize(mut state: State) {
    if !valid_interval(state.interval) {
        state.interval = DEFAULT_REPORT_INTERVAL;
    }
    let mut guard = state_lock().write().unwrap();
    *guard = state;
    drop(guard);
    change_signal().drain();
}

pub fn snapshot() -> State {
    state_lock().read().unwrap().clone()
}

pub fn set(mut state: State) -> bool {
    if !valid_interval(state.interval) {
        state.interval = DEFAULT_REPORT_INTERVAL;
    }
    let mut guard = state_lock().write().unwrap();
    if *guard == state {
        return false;
    }
    *guard = state;
    drop(guard);
    change_signal().notify();
    true
}

pub async fn wait_changed() {
    change_signal().wait().await;
}

pub fn month_rotate_day() -> i32 {
    snapshot().month_rotate
}

pub fn month_rotate_time() -> String {
    snapshot().month_rotate_time
}

pub fn month_rotate_timezone() -> String {
    snapshot().month_rotate_timezone
}

pub fn set_month_rotate_day(day: i32) {
    let mut state = snapshot();
    state.month_rotate = day;
    set(state);
}

pub fn report_interval() -> f64 {
    snapshot().interval
}

pub fn include_nics() -> String {
    snapshot().include_nics
}

pub fn exclude_nics() -> String {
    snapshot().exclude_nics
}

pub fn include_mountpoints() -> String {
    snapshot().include_mountpoints
}

pub fn memory_include_cache() -> bool {
    snapshot().memory_include_cache
}

pub fn gpu_enabled() -> bool {
    snapshot().enable_gpu
}
