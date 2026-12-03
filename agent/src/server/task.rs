use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::cmd::flags;
use crate::protocol::v2;
use crate::server::decode_output::decode_command_output;
use crate::server::v2_http;
use crate::tasklog::{self, Entry, TaskLog, TaskLogError};
use crate::terminal::CancelToken;

pub const DEFAULT_RECOVER_WORKER_COUNT: usize = 4;
pub const DEFAULT_FINISH_PERSIST_MAX_ATTEMPTS: usize = 5;
pub const RECOVER_MAX_BACKOFF: Duration = Duration::from_secs(5 * 60);

pub type TaskResultUploader =
    Arc<dyn Fn(&str, &str, i32, DateTime<Utc>, &str) -> bool + Send + Sync>;
pub type FinishRetryDelayFn = Arc<dyn Fn(usize) -> Duration + Send + Sync>;

static EXEC_LOG: OnceLock<Mutex<Option<TaskLog>>> = OnceLock::new();
static UPLOAD_HOOK: OnceLock<Mutex<Option<TaskResultUploader>>> = OnceLock::new();
static FINISH_DELAY_HOOK: OnceLock<Mutex<Option<FinishRetryDelayFn>>> = OnceLock::new();
static RECOVERY_STATE: OnceLock<Mutex<RecoveryState>> = OnceLock::new();

static RECOVER_WORKER_COUNT: AtomicUsize = AtomicUsize::new(DEFAULT_RECOVER_WORKER_COUNT);
static FINISH_PERSIST_MAX_ATTEMPTS: AtomicUsize =
    AtomicUsize::new(DEFAULT_FINISH_PERSIST_MAX_ATTEMPTS);
static RECOVER_MIN_SLEEP_MS: AtomicU64 = AtomicU64::new(1000);

struct RecoveryState {
    started: bool,
    cancel: Option<CancelToken>,
}

fn exec_log_lock() -> &'static Mutex<Option<TaskLog>> {
    EXEC_LOG.get_or_init(|| Mutex::new(None))
}

fn upload_hook_lock() -> &'static Mutex<Option<TaskResultUploader>> {
    UPLOAD_HOOK.get_or_init(|| Mutex::new(None))
}

fn finish_delay_lock() -> &'static Mutex<Option<FinishRetryDelayFn>> {
    FINISH_DELAY_HOOK.get_or_init(|| Mutex::new(None))
}

fn recovery_state_lock() -> &'static Mutex<RecoveryState> {
    RECOVERY_STATE.get_or_init(|| {
        Mutex::new(RecoveryState {
            started: false,
            cancel: None,
        })
    })
}

pub fn set_task_log(store: Option<TaskLog>) {
    *exec_log_lock().lock().unwrap() = store;
}

pub fn current_task_log() -> Option<TaskLog> {
    exec_log_lock().lock().unwrap().clone()
}

pub fn set_upload_task_result_hook_for_test(hook: Option<TaskResultUploader>) {
    *upload_hook_lock().lock().unwrap() = hook;
}

pub fn set_finish_persist_config_for_test(
    max_attempts: usize,
    delay_hook: Option<FinishRetryDelayFn>,
) {
    FINISH_PERSIST_MAX_ATTEMPTS.store(max_attempts.max(1), Ordering::Relaxed);
    *finish_delay_lock().lock().unwrap() = delay_hook;
}

pub fn set_recover_config_for_test(worker_count: usize, min_sleep: Duration) {
    RECOVER_WORKER_COUNT.store(worker_count, Ordering::Relaxed);
    let ms = min_sleep.as_millis().min(u64::MAX as u128) as u64;
    RECOVER_MIN_SLEEP_MS.store(ms.max(1), Ordering::Relaxed);
}

pub fn start_task_recovery() {
    let cancel = CancelToken::new();
    start_task_recovery_with_cancel(cancel);
}

pub fn start_task_recovery_with_cancel(cancel: CancelToken) {
    let store = match current_task_log() {
        Some(s) => s,
        None => return,
    };
    let mut state = recovery_state_lock().lock().unwrap();
    if state.started {
        return;
    }
    state.started = true;
    state.cancel = Some(cancel.clone());
    drop(state);
    tokio::spawn(recover_loop(cancel, store));
}

pub fn stop_task_recovery() {
    let mut state = recovery_state_lock().lock().unwrap();
    if let Some(cancel) = state.cancel.take() {
        cancel.cancel();
    }
    state.started = false;
}

async fn recover_loop(cancel: CancelToken, store: TaskLog) {
    let mut backoff = recover_backoff(0);
    loop {
        if cancel.is_cancelled() {
            return;
        }
        if flags::global().token.trim().is_empty() {
            if !sleep_cancel(&cancel, backoff).await {
                return;
            }
            backoff = next_recover_backoff(backoff);
            continue;
        }
        recover_pending_reports_with(&cancel, &store, |id, res, code, ts, st| async move {
            upload_task_result_bool(&id, &res, code, ts, &st).await
        })
        .await;
        if store.pending_reports().is_empty() {
            backoff = recover_backoff(0);
        } else {
            backoff = next_recover_backoff(backoff);
        }
        if !sleep_cancel(&cancel, backoff).await {
            return;
        }
    }
}

fn recover_min_sleep() -> Duration {
    Duration::from_millis(RECOVER_MIN_SLEEP_MS.load(Ordering::Relaxed).max(1))
}

fn recover_backoff(attempt: usize) -> Duration {
    let reconnect = flags::global().reconnect_interval;
    let mut delay = if reconnect > 0 {
        Duration::from_secs(reconnect as u64)
    } else {
        recover_min_sleep()
    };
    for _ in 0..attempt {
        delay = delay.saturating_mul(2);
        if delay > RECOVER_MAX_BACKOFF {
            return RECOVER_MAX_BACKOFF;
        }
    }
    delay
}

fn next_recover_backoff(current: Duration) -> Duration {
    if current.is_zero() {
        return recover_backoff(0);
    }
    let next = current.saturating_mul(2);
    if next > RECOVER_MAX_BACKOFF {
        RECOVER_MAX_BACKOFF
    } else {
        next
    }
}

async fn sleep_cancel(cancel: &CancelToken, delay: Duration) -> bool {
    let d = if delay.is_zero() {
        Duration::from_secs(1)
    } else {
        delay
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        _ = tokio::time::sleep(d) => true,
    }
}

pub async fn recover_interrupted_tasks_with_uploader(store: &TaskLog, upload: TaskResultUploader) {
    let cancel = CancelToken::new();
    recover_pending_reports_with(&cancel, store, move |id, res, code, ts, st| {
        let upload = Arc::clone(&upload);
        async move {
            tokio::task::spawn_blocking(move || upload(&id, &res, code, ts, &st))
                .await
                .unwrap_or(false)
        }
    })
    .await;
}

async fn recover_pending_reports_with<F, Fut>(cancel: &CancelToken, store: &TaskLog, upload: F)
where
    F: Fn(String, String, i32, DateTime<Utc>, String) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = bool> + Send,
{
    let entries = store.pending_reports();
    if entries.is_empty() {
        return;
    }
    let workers = RECOVER_WORKER_COUNT
        .load(Ordering::Relaxed)
        .clamp(2, 4);
    let queue = Arc::new(Mutex::new(VecDeque::<Entry>::from(entries)));
    let upload = Arc::new(upload);
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let queue = Arc::clone(&queue);
        let store = store.clone();
        let cancel = cancel.clone();
        let upload = Arc::clone(&upload);
        handles.push(tokio::spawn(async move {
            loop {
                if cancel.is_cancelled() {
                    return;
                }
                let next = queue.lock().unwrap().pop_front();
                let Some(entry) = next else {
                    return;
                };
                let finished_at = entry.finished_at.unwrap_or_else(Utc::now);
                let mut summary = entry.summary;
                let status = if entry.state == tasklog::STATE_FINISHED {
                    v2::TASK_RESULT_STATUS_FINISHED
                } else {
                    if summary.is_empty() {
                        summary = "execution status unknown".to_string();
                    }
                    v2::TASK_RESULT_STATUS_INTERRUPTED
                };
                if !upload(
                    entry.task_id.clone(),
                    summary,
                    entry.exit_code,
                    finished_at,
                    status.to_string(),
                )
                .await
                {
                    continue;
                }
                if let Err(err) = store.ack(&entry.task_id) {
                    eprintln!("task log ack {}: {err}", entry.task_id);
                }
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }
}

pub async fn accept_task(task_id: &str) -> (bool, bool) {
    if task_id.is_empty() {
        return (false, false);
    }
    let Some(store) = current_task_log() else {
        return (true, true);
    };
    match store.begin(task_id) {
        Ok(_) => (true, true),
        Err((Some(entry), TaskLogError::AlreadyFinished)) => {
            if !entry.acked {
                let finished_at = entry.finished_at.unwrap_or_else(Utc::now);
                if upload_task_result_bool(
                    task_id,
                    &entry.summary,
                    entry.exit_code,
                    finished_at,
                    v2::TASK_RESULT_STATUS_FINISHED,
                )
                .await
                {
                    if let Err(err) = store.ack(task_id) {
                        eprintln!("task log ack {task_id}: {err}");
                    }
                }
            }
            (false, true)
        }
        Err((_, TaskLogError::AlreadyStarted)) => (false, true),
        Err((Some(entry), TaskLogError::Interrupted)) => {
            if !entry.acked {
                let summary = if entry.summary.is_empty() {
                    "execution status unknown".to_string()
                } else {
                    entry.summary
                };
                let finished_at = entry.finished_at.unwrap_or_else(Utc::now);
                if upload_task_result_bool(
                    task_id,
                    &summary,
                    entry.exit_code,
                    finished_at,
                    v2::TASK_RESULT_STATUS_INTERRUPTED,
                )
                .await
                {
                    if let Err(err) = store.ack(task_id) {
                        eprintln!("task log ack {task_id}: {err}");
                    }
                }
            }
            (false, true)
        }
        Err((_, TaskLogError::LogFull)) => {
            eprintln!("task log begin {task_id}: task log is full");
            (false, false)
        }
        Err((_, err)) => {
            eprintln!("task log begin {task_id}: {err}");
            (false, false)
        }
    }
}

pub async fn new_task(task_id: String, command: String) {
    let (run, _) = accept_task(&task_id).await;
    if !run {
        return;
    }
    execute_accepted_task(task_id, command).await;
}

pub async fn execute_accepted_task(task_id: String, command: String) {
    if command.trim().is_empty() {
        finish_task(&task_id, "No command provided", 0).await;
        return;
    }
    if !flags::remote_control_enabled() {
        finish_task(&task_id, "Remote control is disabled.", -1).await;
        return;
    }
    if command.len() > 64 << 10 {
        finish_task(&task_id, "Command is too long", -1).await;
        return;
    }
    eprintln!("Executing task {task_id}");
    let (result, exit_code) = tokio::task::spawn_blocking(move || run_task_command(&command))
        .await
        .unwrap_or_else(|e| (e.to_string(), -1));
    finish_task(&task_id, &result, exit_code).await;
}

pub async fn finish_task(task_id: &str, result: &str, exit_code: i32) {
    let mut finished_at = Utc::now();
    let mut persisted = false;
    let store = current_task_log();
    if let Some(ref store) = store {
        match persist_task_finish(store, task_id, result, exit_code).await {
            Ok(entry) => {
                persisted = true;
                if let Some(ts) = entry.finished_at {
                    finished_at = ts;
                }
            }
            Err(_) => {
                eprintln!("task log finish {task_id}: 本地完成状态持久化失败");
            }
        }
    }
    if upload_task_result_bool(
        task_id,
        result,
        exit_code,
        finished_at,
        v2::TASK_RESULT_STATUS_FINISHED,
    )
    .await
        && persisted
    {
        if let Some(ref store) = store {
            if let Err(err) = store.ack(task_id) {
                eprintln!("task log ack {task_id}: {err}");
            }
        }
    }
}

async fn persist_task_finish(
    store: &TaskLog,
    task_id: &str,
    result: &str,
    exit_code: i32,
) -> Result<Entry, TaskLogError> {
    let max_attempts = FINISH_PERSIST_MAX_ATTEMPTS.load(Ordering::Relaxed).max(1);
    let mut last_err = TaskLogError::Io("finish persist failed".to_string());
    for attempt in 0..max_attempts {
        match store.finish(task_id, result, exit_code) {
            Ok(entry) => return Ok(entry),
            Err(err) => {
                eprintln!("task log finish {task_id} attempt {}: {err}", attempt + 1);
                last_err = err;
                let delay = finish_retry_sleep(attempt);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    Err(last_err)
}

fn finish_retry_sleep(attempt: usize) -> Duration {
    if let Some(hook) = finish_delay_lock().lock().unwrap().clone() {
        return hook(attempt);
    }
    let reconnect = flags::global().reconnect_interval;
    let mut delay = if reconnect > 0 {
        Duration::from_secs(reconnect as u64)
    } else {
        Duration::from_secs(1)
    };
    for _ in 0..attempt {
        delay = delay.saturating_mul(2);
        if delay > Duration::from_secs(30) {
            return Duration::from_secs(30);
        }
    }
    delay
}

pub struct TempScriptGuard {
    path: Option<PathBuf>,
}

impl Drop for TempScriptGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn build_task_command(
    command: &str,
) -> Result<(Command, TempScriptGuard, Option<Vec<u8>>), String> {
    if cfg!(windows) {
        let dir = std::env::temp_dir();
        let (mut file, script_path) = create_temp_ps1(&dir)?;
        let guard = TempScriptGuard {
            path: Some(script_path.clone()),
        };
        let mut content = Vec::with_capacity(command.len() + 160);
        content.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        content.extend_from_slice(
            b"$nativeEncoding = [System.Text.Encoding]::Default\n[Console]::OutputEncoding = $nativeEncoding\n$OutputEncoding = [System.Text.Encoding]::UTF8\n",
        );
        content.extend_from_slice(command.as_bytes());
        file.write_all(&content).map_err(|e| e.to_string())?;
        drop(file);
        let mut cmd = Command::new("powershell");
        cmd.arg("-NoProfile")
            .arg("-ExecutionPolicy")
            .arg("Bypass")
            .arg("-File")
            .arg(&script_path);
        Ok((cmd, guard, None))
    } else {
        let mut cmd = Command::new("sh");
        cmd.arg("-s");
        Ok((
            cmd,
            TempScriptGuard { path: None },
            Some(command.as_bytes().to_vec()),
        ))
    }
}

fn create_temp_ps1(dir: &PathBuf) -> Result<(fs::File, PathBuf), String> {
    for _ in 0..32 {
        let bytes: [u8; 8] = rand::random();
        let mut hex = String::with_capacity(16);
        for b in bytes {
            hex.push_str(&format!("{b:02x}"));
        }
        let path = dir.join(format!("lite-agent-task-{hex}.ps1"));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(f) => return Ok((f, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("failed to create temporary powershell task script".to_string())
}

fn run_task_command(command: &str) -> (String, i32) {
    let (mut cmd, _guard, stdin_bytes) = match build_task_command(command) {
        Ok(parts) => parts,
        Err(err) => return (err, -1),
    };
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => return (err.to_string(), -1),
    };

    let stdin_handle = if let (Some(bytes), Some(mut stdin)) = (stdin_bytes, child.stdin.take()) {
        Some(std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        }))
    } else {
        None
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let wait_res = child.wait();
    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let stdout_raw = stdout_handle.join().unwrap_or_default();
    let stderr_raw = stderr_handle.join().unwrap_or_default();

    let mut result = decode_command_output(&stdout_raw);
    if !stderr_raw.is_empty() {
        result = append_error_result(result, &decode_command_output(&stderr_raw));
    }
    result = result.replace("\r\n", "\n");

    const MAX_RESULT_BYTES: usize = 1 << 20;
    if result.len() > MAX_RESULT_BYTES {
        let mut cut = MAX_RESULT_BYTES;
        while cut > 0 && !result.is_char_boundary(cut) {
            cut -= 1;
        }
        result.truncate(cut);
        result.push_str("\n[truncated]");
    }

    let exit_code = match wait_res {
        Ok(status) => status.code().unwrap_or(-1),
        Err(err) => {
            result = append_error_result(result, &err.to_string());
            -1
        }
    };
    (result, exit_code)
}

pub(crate) fn append_error_result(result: String, err: &str) -> String {
    if result.is_empty() {
        err.to_string()
    } else {
        format!("{result}\n{err}")
    }
}

pub async fn upload_task_result_bool(
    task_id: &str,
    result: &str,
    exit_code: i32,
    finished_at: DateTime<Utc>,
    status: &str,
) -> bool {
    let hook = upload_hook_lock().lock().unwrap().clone();
    if let Some(hook) = hook {
        let id = task_id.to_string();
        let res = result.to_string();
        let st = status.to_string();
        return tokio::task::spawn_blocking(move || hook(&id, &res, exit_code, finished_at, &st))
            .await
            .unwrap_or(false);
    }
    default_upload_task_result(task_id, result, exit_code, finished_at, status).await
}

pub async fn default_upload_task_result(
    task_id: &str,
    result: &str,
    exit_code: i32,
    finished_at: DateTime<Utc>,
    status: &str,
) -> bool {
    let cfg = flags::global();
    if cfg.token.trim().is_empty() {
        return false;
    }
    let payload = v2::build_task_result_payload(task_id, result, exit_code, finished_at, status);
    let max_retries = cfg.max_retries.max(0) as usize;
    let mut last_err = String::new();
    for attempt in 0..=max_retries {
        match v2_http::post_v2_rpc(&payload).await {
            Ok(()) => return true,
            Err(err) => {
                last_err = err.to_string();
                if attempt == max_retries {
                    break;
                }
                let mut delay = if cfg.reconnect_interval > 0 {
                    Duration::from_secs(cfg.reconnect_interval as u64)
                } else {
                    Duration::from_secs(1)
                };
                for _ in 0..attempt {
                    if delay >= Duration::from_secs(15) {
                        break;
                    }
                    delay = delay.saturating_mul(2);
                }
                if delay > Duration::from_secs(15) {
                    delay = Duration::from_secs(15);
                }
                let jitter_range = (delay.as_nanos() / 2) as u64;
                if jitter_range > 0 {
                    let jitter = rand::random::<u64>() % jitter_range;
                    delay += Duration::from_nanos(jitter);
                }
                tokio::time::sleep(delay).await;
            }
        }
    }
    eprintln!("Failed to upload task result: {last_err}");
    false
}
