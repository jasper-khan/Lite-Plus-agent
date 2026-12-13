use std::collections::HashMap;
use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Datelike, Timelike, Utc};
use serde_json::Value;

use crate::cmd::flags;
use crate::protocol::v2;
use crate::server::decode_output::decode_command_output;
use crate::server::task::{accept_task, append_error_result, build_task_command, finish_task};
use crate::terminal::mcp_file::{close_mcp_file_session, execute_mcp_file_for_lease};
use crate::terminal::CancelToken;

pub const MCP_OUTPUT_LIMIT: usize = 16 << 20;
const MCP_REVOKE_MEMORY_TTL: Duration = Duration::from_secs(2 * 60 * 60);
const MCP_REVOKE_MEMORY_MAX: usize = 4096;
const MCP_CANCEL_MEMORY_TTL: Duration = Duration::from_secs(30 * 60);

struct McpRun {
    cancel: CancelToken,
    lease_id: String,
    expired: bool,
}

struct McpLeaseHold {
    deadline: Option<DateTime<Utc>>,
    cancels: HashMap<String, CancelToken>,
}

struct McpState {
    runs: HashMap<String, McpRun>,
    leases: HashMap<String, McpLeaseHold>,
    revoked: HashMap<String, DateTime<Utc>>,
    cancelled: HashMap<String, DateTime<Utc>>,
}

static MCP_STATE: OnceLock<Mutex<McpState>> = OnceLock::new();

fn mcp_state() -> &'static Mutex<McpState> {
    MCP_STATE.get_or_init(|| {
        Mutex::new(McpState {
            runs: HashMap::new(),
            leases: HashMap::new(),
            revoked: HashMap::new(),
            cancelled: HashMap::new(),
        })
    })
}

pub fn parse_mcp_deadline(values: &[&str]) -> Option<DateTime<Utc>> {
    let mut earliest: Option<DateTime<Utc>> = None;
    for raw in values {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(parsed) = DateTime::parse_from_rfc3339(trimmed) else {
            continue;
        };
        let utc = parsed.with_timezone(&Utc);
        // Match Go time.Time.IsZero() ("0001-01-01T00:00:00Z") so unset server deadlines never expire immediately.
        if utc.year() <= 1
            && utc.month() == 1
            && utc.day() == 1
            && utc.hour() == 0
            && utc.minute() == 0
            && utc.second() == 0
            && utc.nanosecond() == 0
        {
            continue;
        }
        match earliest {
            None => earliest = Some(utc),
            Some(prev) if utc < prev => earliest = Some(utc),
            _ => {}
        }
    }
    earliest
}

pub async fn accept_mcp_exec(params: &v2::MCPExecParams) -> (bool, bool) {
    let task_id = first_non_empty(&[&params.task_id, &params.operation_id]);
    if task_id.is_empty() || params.command.trim().is_empty() {
        return (false, false);
    }
    if !flags::remote_control_enabled() {
        finish_task(&task_id, "remote control is disabled.", -1).await;
        return (false, true);
    }
    if let Some(start_by) = parse_mcp_deadline(&[&params.execution_lease_deadline]) {
        if Utc::now() >= start_by {
            finish_task(&task_id, "MCP execution lease has expired", -1).await;
            return (false, true);
        }
    }
    if mcp_lease_revoked(&params.lease_id) {
        finish_task(&task_id, "MCP execution lease has expired", -1).await;
        return (false, true);
    }
    if mcp_operation_cancelled(&task_id) {
        finish_task(&task_id, "cancelled", 130).await;
        return (false, true);
    }
    accept_task(&task_id).await
}

pub async fn execute_mcp_exec(params: v2::MCPExecParams) {
    let task_id = first_non_empty(&[&params.task_id, &params.operation_id]);
    if !flags::remote_control_enabled() {
        finish_task(&task_id, "remote control is disabled.", -1).await;
        return;
    }
    if params.command.len() > 64 << 10 {
        finish_task(&task_id, "Command is too long", -1).await;
        return;
    }
    if reject_mcp_run(&task_id, &params.lease_id).await {
        return;
    }
    let deadline = parse_mcp_deadline(&[&params.operation_deadline, &params.expires_at]);
    let timeout = match deadline {
        Some(dl) => match (dl - Utc::now()).to_std() {
            Ok(d) if !d.is_zero() => d,
            _ => {
                finish_task(&task_id, "MCP execution deadline exceeded", -1).await;
                return;
            }
        },
        None => Duration::from_secs(5 * 60),
    };

    let cancel = CancelToken::new();
    let lease_deadline = parse_mcp_deadline(&[
        &params.execution_lease_deadline,
        &params.operation_deadline,
        &params.expires_at,
    ]);
    register_mcp_run(&task_id, &params.lease_id, cancel.clone(), lease_deadline);

    let (result, exit_code, timed_out, cancelled) =
        run_mcp_command(&cancel, timeout, &params.command, &params.cwd).await;

    let expired = mcp_run_expired(&task_id);
    let was_cancelled = cancelled || cancel.is_cancelled();
    cancel.cancel();
    unregister_mcp_run(&task_id);

    if was_cancelled && !timed_out {
        if expired || mcp_lease_revoked(&params.lease_id) {
            finish_task(&task_id, "MCP execution lease has expired", 124).await;
            return;
        }
        finish_task(&task_id, "cancelled", 130).await;
        return;
    }
    if timed_out {
        finish_task(&task_id, "MCP execution deadline exceeded", 124).await;
        return;
    }
    finish_task(&task_id, &result, exit_code).await;
}

fn mcp_file_request_bytes(req: &Value) -> Vec<u8> {
    if req.is_null() {
        return Vec::new();
    }
    serde_json::to_vec(req).unwrap_or_default()
}

pub async fn accept_mcp_file(params: &v2::MCPFileParams) -> (bool, bool) {
    let task_id = first_non_empty(&[&params.task_id, &params.operation_id]);
    let payload = mcp_file_request_bytes(&params.request);
    if task_id.is_empty() || payload.is_empty() {
        return (false, false);
    }
    if !flags::remote_control_enabled() {
        finish_task(&task_id, "remote control is disabled.", -1).await;
        return (false, true);
    }
    if let Some(start_by) = parse_mcp_deadline(&[
        &params.execution_lease_deadline,
        &params.operation_deadline,
        &params.expires_at,
    ]) {
        if Utc::now() >= start_by {
            finish_task(&task_id, "MCP file deadline exceeded", -1).await;
            return (false, true);
        }
    }
    if mcp_lease_revoked(&params.lease_id) {
        finish_task(&task_id, "MCP execution lease has expired", -1).await;
        return (false, true);
    }
    if mcp_operation_cancelled(&task_id) {
        finish_task(&task_id, "cancelled", 130).await;
        return (false, true);
    }
    accept_task(&task_id).await
}

pub async fn execute_mcp_file(params: v2::MCPFileParams) {
    let task_id = first_non_empty(&[&params.task_id, &params.operation_id]);
    if task_id.is_empty() {
        return;
    }
    if !flags::remote_control_enabled() {
        finish_task(&task_id, "remote control is disabled.", -1).await;
        return;
    }
    let payload = mcp_file_request_bytes(&params.request);
    if payload.is_empty() {
        finish_task(&task_id, "invalid file request", -1).await;
        return;
    }
    if reject_mcp_run(&task_id, &params.lease_id).await {
        return;
    }
    let deadline = parse_mcp_deadline(&[&params.operation_deadline, &params.expires_at]);
    let timeout = match deadline {
        Some(dl) => match (dl - Utc::now()).to_std() {
            Ok(d) if !d.is_zero() => d,
            _ => {
                finish_task(&task_id, "MCP file deadline exceeded", -1).await;
                return;
            }
        },
        None => Duration::from_secs(45),
    };

    let cancel = CancelToken::new();
    let lease_deadline = parse_mcp_deadline(&[
        &params.execution_lease_deadline,
        &params.operation_deadline,
        &params.expires_at,
    ]);
    register_mcp_run(&task_id, &params.lease_id, cancel.clone(), lease_deadline);

    let timed_out = Arc::new(AtomicBool::new(false));
    let outcome = tokio::select! {
        res = execute_mcp_file_for_lease(&cancel, &params.lease_id, &payload) => Some(res),
        _ = tokio::time::sleep(timeout) => {
            timed_out.store(true, Ordering::Release);
            cancel.cancel();
            None
        }
    };

    let expired = mcp_run_expired(&task_id);
    let was_cancelled = cancel.is_cancelled() && !timed_out.load(Ordering::Acquire);
    cancel.cancel();
    unregister_mcp_run(&task_id);

    if timed_out.load(Ordering::Acquire) {
        finish_task(&task_id, "MCP file deadline exceeded", 124).await;
        return;
    }
    if was_cancelled {
        if expired || mcp_lease_revoked(&params.lease_id) {
            finish_task(&task_id, "MCP execution lease has expired", 124).await;
            return;
        }
        finish_task(&task_id, "cancelled", 130).await;
        return;
    }
    match outcome {
        Some(Ok(val)) => match serde_json::to_string(&val) {
            Ok(encoded) => finish_task(&task_id, &encoded, 0).await,
            Err(err) => finish_task(&task_id, &err.to_string(), -1).await,
        },
        Some(Err(err)) => finish_task(&task_id, &err, -1).await,
        None => finish_task(&task_id, "MCP file deadline exceeded", 124).await,
    }
}

pub fn cancel_mcp_operation(operation_id: &str) -> bool {
    let op = operation_id.trim();
    if op.is_empty() {
        return false;
    }
    let cancel = {
        let mut st = mcp_state().lock().unwrap();
        remember_cancelled_locked(&mut st, op);
        st.runs.get(op).map(|r| r.cancel.clone())
    };
    if let Some(cancel) = cancel {
        cancel.cancel();
    }
    true
}

pub fn renew_mcp_lease(lease_id: &str, deadline_str: &str) {
    let deadline = parse_mcp_deadline(&[deadline_str]);
    renew_mcp_lease_at(lease_id, deadline);
}

pub fn renew_mcp_lease_at(lease_id: &str, deadline: Option<DateTime<Utc>>) {
    let lease_id = lease_id.trim();
    if lease_id.is_empty() {
        return;
    }
    let Some(dl) = deadline else {
        return;
    };
    let mut st = mcp_state().lock().unwrap();
    if lease_revoked_locked(&mut st, lease_id) {
        return;
    }
    let Some(hold) = st.leases.get_mut(lease_id) else {
        return;
    };
    if hold.deadline.map(|prev| dl > prev).unwrap_or(true) {
        hold.deadline = Some(dl);
    }
}

pub fn revoke_mcp_lease(lease_id: &str) {
    let lease_id = lease_id.trim();
    if lease_id.is_empty() {
        return;
    }
    {
        let mut st = mcp_state().lock().unwrap();
        let mut until = Utc::now()
            + chrono::Duration::from_std(MCP_REVOKE_MEMORY_TTL)
                .unwrap_or_else(|_| chrono::Duration::hours(2));
        if let Some(hold) = st.leases.get(lease_id) {
            if let Some(dl) = hold.deadline {
                if dl > until {
                    until = dl;
                }
            }
        }
        remember_revoked_locked(&mut st, lease_id, until);
    }
    expire_mcp_lease(lease_id);
    close_mcp_file_session(lease_id);
}

async fn reject_mcp_run(task_id: &str, lease_id: &str) -> bool {
    if mcp_lease_revoked(lease_id) {
        finish_task(task_id, "MCP execution lease has expired", -1).await;
        return true;
    }
    if mcp_operation_cancelled(task_id) {
        finish_task(task_id, "cancelled", 130).await;
        return true;
    }
    false
}

pub fn register_mcp_run(
    task_id: &str,
    lease_id: &str,
    cancel: CancelToken,
    lease_deadline: Option<DateTime<Utc>>,
) {
    let task_id = task_id.trim();
    let lease_id = lease_id.trim();
    if task_id.is_empty() {
        return;
    }
    let mut spawn_watcher = false;
    {
        let mut st = mcp_state().lock().unwrap();
        if lease_revoked_locked(&mut st, lease_id) || operation_cancelled_locked(&mut st, task_id) {
            drop(st);
            cancel.cancel();
            return;
        }
        st.runs.insert(
            task_id.to_string(),
            McpRun {
                cancel: cancel.clone(),
                lease_id: lease_id.to_string(),
                expired: false,
            },
        );
        if !lease_id.is_empty() {
            let entry = st.leases.entry(lease_id.to_string()).or_insert_with(|| {
                spawn_watcher = true;
                McpLeaseHold {
                    deadline: None,
                    cancels: HashMap::new(),
                }
            });
            entry.cancels.insert(task_id.to_string(), cancel);
            if let Some(dl) = lease_deadline {
                if entry.deadline.map(|prev| dl > prev).unwrap_or(true) {
                    entry.deadline = Some(dl);
                }
            }
        }
    }
    if spawn_watcher {
        let lease_owned = lease_id.to_string();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(watch_mcp_lease(lease_owned));
        }
    }
}

pub fn unregister_mcp_run(task_id: &str) {
    let task_id = task_id.trim();
    let mut st = mcp_state().lock().unwrap();
    if let Some(run) = st.runs.remove(task_id) {
        if !run.lease_id.is_empty() {
            if let Some(hold) = st.leases.get_mut(&run.lease_id) {
                hold.cancels.remove(task_id);
            }
        }
    }
}

pub fn mcp_run_expired(task_id: &str) -> bool {
    let st = mcp_state().lock().unwrap();
    st.runs
        .get(task_id.trim())
        .map(|r| r.expired)
        .unwrap_or(false)
}

pub fn mcp_lease_deadline_for_test(lease_id: &str) -> Option<DateTime<Utc>> {
    let st = mcp_state().lock().unwrap();
    st.leases.get(lease_id.trim()).and_then(|h| h.deadline)
}

pub fn mcp_run_exists_for_test(task_id: &str) -> bool {
    let st = mcp_state().lock().unwrap();
    st.runs.contains_key(task_id.trim())
}

pub fn reset_mcp_state_for_test() {
    let mut st = mcp_state().lock().unwrap();
    st.runs.clear();
    st.leases.clear();
    st.revoked.clear();
    st.cancelled.clear();
}

async fn watch_mcp_lease(lease_id: String) {
    loop {
        let deadline = {
            let mut st = mcp_state().lock().unwrap();
            let empty_or_missing = st
                .leases
                .get(&lease_id)
                .map(|h| h.cancels.is_empty())
                .unwrap_or(true);
            if empty_or_missing {
                st.leases.remove(&lease_id);
                return;
            }
            st.leases.get(&lease_id).and_then(|h| h.deadline)
        };
        let Some(dl) = deadline else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let remain = dl - Utc::now();
        if remain <= chrono::Duration::zero() {
            expire_mcp_lease(&lease_id);
            return;
        }
        let sleep_dur = remain
            .to_std()
            .unwrap_or(Duration::from_secs(1))
            .min(Duration::from_secs(1));
        tokio::time::sleep(sleep_dur).await;
    }
}

pub fn expire_mcp_lease(lease_id: &str) {
    let cancels: Vec<CancelToken> = {
        let mut st = mcp_state().lock().unwrap();
        let Some(hold) = st.leases.remove(lease_id) else {
            return;
        };
        let mut out = Vec::with_capacity(hold.cancels.len());
        for (id, cancel) in hold.cancels {
            if let Some(run) = st.runs.get_mut(&id) {
                run.expired = true;
            }
            out.push(cancel);
        }
        out
    };
    for cancel in cancels {
        cancel.cancel();
    }
}

async fn run_mcp_command(
    cancel: &CancelToken,
    timeout: Duration,
    command: &str,
    cwd: &str,
) -> (String, i32, bool, bool) {
    if cancel.is_cancelled() {
        return (String::new(), 130, false, true);
    }
    let cmd_str = command.to_string();
    let cwd_str = cwd.trim().to_string();
    let (mut cmd, guard, stdin_bytes) = match build_task_command(&cmd_str) {
        Ok(parts) => parts,
        Err(err) => return (err, -1, false, false),
    };
    if !cwd_str.is_empty() {
        cmd.current_dir(&cwd_str);
    }
    set_mcp_sys_proc_attr(&mut cmd);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => return (err.to_string(), -1, false, false),
    };
    let pid = child.id();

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
        let mut lw = LimitedWriter::new(MCP_OUTPUT_LIMIT);
        if let Some(mut r) = stdout_pipe {
            let _ = io::copy(&mut r, &mut lw);
        }
        lw
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut lw = LimitedWriter::new(MCP_OUTPUT_LIMIT);
        if let Some(mut r) = stderr_pipe {
            let _ = io::copy(&mut r, &mut lw);
        }
        lw
    });

    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<io::Result<std::process::ExitStatus>>();
    std::thread::spawn(move || {
        let _keep_script_until_exit = guard;
        let res = child.wait();
        let _ = done_tx.send(res);
    });

    let mut timed_out = false;
    let mut cancelled = false;
    let wait_res = tokio::select! {
        biased;
        res = &mut done_rx => res.unwrap_or_else(|_| Err(io::Error::other("waiter dropped"))),
        _ = cancel.cancelled() => {
            cancelled = true;
            kill_mcp_process(pid);
            done_rx.await.unwrap_or_else(|_| Err(io::Error::other("cancelled")))
        }
        _ = tokio::time::sleep(timeout) => {
            timed_out = true;
            kill_mcp_process(pid);
            done_rx.await.unwrap_or_else(|_| Err(io::Error::other("deadline exceeded")))
        }
    };

    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let stdout_lw = stdout_handle
        .join()
        .unwrap_or_else(|_| LimitedWriter::new(MCP_OUTPUT_LIMIT));
    let stderr_lw = stderr_handle
        .join()
        .unwrap_or_else(|_| LimitedWriter::new(MCP_OUTPUT_LIMIT));

    let mut result = decode_command_output(&stdout_lw.bytes());
    if !stderr_lw.is_empty() {
        result = append_error_result(result, &decode_command_output(&stderr_lw.bytes()));
    }
    result = result.replace("\r\n", "\n");

    let exit_code = if timed_out {
        124
    } else if cancelled {
        result = append_error_result(result, "cancelled");
        130
    } else {
        match wait_res {
            Ok(status) => status.code().unwrap_or(-1),
            Err(err) => {
                result = append_error_result(result, &err.to_string());
                -1
            }
        }
    };
    (result, exit_code, timed_out, cancelled)
}

#[cfg(unix)]
fn set_mcp_sys_proc_attr(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(unix)]
fn kill_mcp_process(pid: u32) {
    if pid == 0 {
        return;
    }
    let pgid = pid as libc::pid_t;
    unsafe {
        libc::kill(-pgid, libc::SIGKILL);
    }
}

#[cfg(windows)]
fn set_mcp_sys_proc_attr(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
}

#[cfg(windows)]
fn kill_mcp_process(pid: u32) {
    if pid == 0 {
        return;
    }
    const PROCESS_TERMINATE: u32 = 0x0001;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
        fn TerminateProcess(h_process: isize, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle != 0 {
            TerminateProcess(handle, 1);
            CloseHandle(handle);
        }
    }
}

/// Draining output buffer that caps retained bytes at `limit` while still accepting
/// all subsequent writes so child process pipes never deadlock.
pub struct LimitedWriter {
    buf: Vec<u8>,
    limit: usize,
    truncated: bool,
}

impl LimitedWriter {
    pub fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            truncated: false,
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        if !self.truncated {
            return self.buf.clone();
        }
        let mut trimmed = self.buf.clone();
        let mut cont = 0usize;
        while cont < 3
            && cont < trimmed.len()
            && (trimmed[trimmed.len() - 1 - cont] & 0xc0) == 0x80
        {
            cont += 1;
        }
        if cont < trimmed.len() {
            let lead_idx = trimmed.len() - 1 - cont;
            let lead = trimmed[lead_idx];
            let expected = if lead < 0x80 {
                1
            } else if (lead & 0xe0) == 0xc0 {
                2
            } else if (lead & 0xf0) == 0xe0 {
                3
            } else if (lead & 0xf8) == 0xf0 {
                4
            } else {
                0
            };
            let actual = trimmed.len() - lead_idx;
            if expected == 0 || actual < expected {
                trimmed.truncate(lead_idx);
            }
        } else if cont > 0 {
            trimmed.truncate(trimmed.len() - cont);
        }
        trimmed.extend_from_slice(b"\n[truncated]");
        trimmed
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

impl Write for LimitedWriter {
    fn write(&mut self, p: &[u8]) -> io::Result<usize> {
        if self.limit == 0 {
            return Ok(p.len());
        }
        let remain = self.limit.saturating_sub(self.buf.len());
        if remain == 0 {
            self.truncated = true;
            return Ok(p.len());
        }
        if p.len() > remain {
            self.truncated = true;
            self.buf.extend_from_slice(&p[..remain]);
            return Ok(p.len());
        }
        self.buf.extend_from_slice(p);
        Ok(p.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn first_non_empty(values: &[&str]) -> String {
    for v in values {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    String::new()
}

fn mcp_lease_revoked(lease_id: &str) -> bool {
    let mut st = mcp_state().lock().unwrap();
    lease_revoked_locked(&mut st, lease_id)
}

fn mcp_operation_cancelled(task_id: &str) -> bool {
    let mut st = mcp_state().lock().unwrap();
    operation_cancelled_locked(&mut st, task_id)
}

fn remember_revoked_locked(st: &mut McpState, lease_id: &str, until: DateTime<Utc>) {
    prune_revoked_locked(st, Utc::now());
    if lease_id.is_empty() {
        return;
    }
    st.revoked.insert(lease_id.to_string(), until);
    while st.revoked.len() > MCP_REVOKE_MEMORY_MAX {
        let oldest = st
            .revoked
            .iter()
            .min_by_key(|(_, exp)| *exp)
            .map(|(id, _)| id.clone());
        match oldest {
            Some(id) => {
                st.revoked.remove(&id);
            }
            None => break,
        }
    }
}

fn remember_cancelled_locked(st: &mut McpState, task_id: &str) {
    let now = Utc::now();
    st.cancelled.retain(|_, until| *until > now);
    if task_id.is_empty() {
        return;
    }
    let ttl = chrono::Duration::from_std(MCP_CANCEL_MEMORY_TTL)
        .unwrap_or_else(|_| chrono::Duration::minutes(30));
    st.cancelled.insert(task_id.to_string(), now + ttl);
}

fn lease_revoked_locked(st: &mut McpState, lease_id: &str) -> bool {
    let lease_id = lease_id.trim();
    if lease_id.is_empty() {
        return false;
    }
    let Some(&until) = st.revoked.get(lease_id) else {
        return false;
    };
    if until <= Utc::now() {
        st.revoked.remove(lease_id);
        return false;
    }
    true
}

fn operation_cancelled_locked(st: &mut McpState, task_id: &str) -> bool {
    let task_id = task_id.trim();
    if task_id.is_empty() {
        return false;
    }
    let Some(&until) = st.cancelled.get(task_id) else {
        return false;
    };
    if until <= Utc::now() {
        st.cancelled.remove(task_id);
        return false;
    }
    true
}

fn prune_revoked_locked(st: &mut McpState, now: DateTime<Utc>) {
    st.revoked.retain(|_, until| *until > now);
}
